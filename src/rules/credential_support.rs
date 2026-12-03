//! Whether a policy expression can be true for a caller holding no
//! credential, judged conservatively with every declared credential `NULL`.

use std::{borrow::Cow, cell::RefCell, ops::ControlFlow, ptr};

use sql_traits::{
    errors::LookupError,
    structs::{
        Assumption, ColumnDefinition, ExpressionContext, ExpressionScope, IdentifierCase, Outcomes,
        WrittenCall,
    },
    traits::{ColumnLike, DatabaseLike, FunctionLike, PolicyLike, Relation, TableLike, ViewLike},
    utils::identifier_resolution::SearchPath,
    utils::walk::{walk, walk_expressions, walk_mut},
};
use sqlparser::ast::{
    ArgMode, BinaryOperator, CastKind, Cte, DataType, Distinct, Expr, Function, FunctionArg,
    FunctionArgExpr, FunctionArguments, GroupByExpr, Ident, InTarget, Join, JoinConstraint,
    JoinOperator, ObjectName, ObjectNamePart, OrderBy, Query, Select, SelectItem,
    SelectItemQualifiedWildcardKind, SetExpr, SetOperator, TableAlias, TableFactor,
    TableFunctionArgs, TableWithJoins, UnaryOperator, Value, Visitor, VisitorMut,
    WildcardAdditionalOptions, With,
};
use sqlparser_plpgsql::embedded::{Node, NodeKind};

use crate::rules::null_support::strictness;
use crate::{
    deployment::Deployment,
    engine::Engine,
    rules::{
        closed_set_support::same_identity,
        cte_support::{
            RecursiveItem, item_columns, output_expression, same_name, stored_relation,
            stored_table,
        },
        function_reach_support::calls_builtin,
        key_support::no_inheritors,
        plpgsql_flow_support::{FlowVisitor, Untracked, plpgsql_block, rows_query, walk_block},
        policy_support::{may_aggregate, sql_query_body, sql_set_body, unnested},
        row_equality_support::{RowEqualities, TableFacts},
        type_support::parse_type,
    },
};

/// Finds a declared credential.
pub(crate) struct CredentialTerm<'a>(pub(crate) &'a Deployment);

impl Visitor for CredentialTerm<'_> {
    type Break = ();

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        if self.0.is_credential(expression) {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

/// Finds, by their positions in post-order, the expressions outside nested
/// queries that read otherwise when every credential is `NULL`, with what
/// they read then: `NULL` for those that are `NULL`, and the constant a
/// call passes a parameter of the body being read. With `columns` set, it
/// also writes each column of the `FROM` item `columns` maps as the outer
/// column holding its value, and turns `opaque` at a nested query, a
/// placeholder it leaves, or a name reading anything else.
struct Rewrites<'j, 's, 'q, 'a, DB: DatabaseLike> {
    judge: &'j CredentialJudge<'a, DB>,
    scope: &'j Scope<'s, 'q, 'a, DB>,
    columns: Option<&'j ColumnMap<'j, 'a, DB>>,
    depth: usize,
    visited: usize,
    found: Vec<(usize, Expr)>,
    opaque: bool,
}

impl<DB: DatabaseLike> Visitor for Rewrites<'_, '_, '_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.depth += 1;
        self.opaque |= self.columns.is_some();
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        let position = self.visited;
        self.visited += 1;
        if self.depth == 0 {
            match self.rewrite(expression) {
                Ok(Some(written)) => self.found.push((position, written)),
                Ok(None) => {}
                Err(error) => return ControlFlow::Break(error),
            }
        }
        ControlFlow::Continue(())
    }
}

impl<DB: DatabaseLike> Rewrites<'_, '_, '_, '_, DB> {
    /// What `expression` reads when every credential is `NULL`, or `None`
    /// when it reads as written.
    fn rewrite(&mut self, expression: &Expr) -> Result<Option<Expr>, LookupError> {
        if self.judge.is_null(expression, self.scope)? {
            return Ok(Some(Expr::Value(Value::Null.into())));
        }
        if let Some(constant) = self.judge.bound_constant(expression, self.scope)? {
            return Ok(Some(constant));
        }
        let Some(columns) = self.columns else {
            return Ok(None);
        };
        Ok(match expression {
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                let outer = columns.outer(expression, self.scope)?;
                self.opaque |= outer.is_none();
                outer
            }
            Expr::Value(literal) if matches!(literal.value, Value::Placeholder(_)) => {
                self.opaque = true;
                None
            }
            _ => None,
        })
    }
}

/// Writes the expressions [`Rewrites`] found, at the same post-order
/// positions of the same expression.
struct Rewriting {
    found: Vec<(usize, Expr)>,
    visited: usize,
}

impl VisitorMut for Rewriting {
    type Break = ();

    fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
        if let Ok(index) = self
            .found
            .binary_search_by_key(&self.visited, |(position, _)| *position)
        {
            *expression =
                std::mem::replace(&mut self.found[index].1, Expr::Value(Value::Null.into()));
        }
        self.visited += 1;
        ControlFlow::Continue(())
    }
}

/// An expression as [`Rewrites`] reads it.
struct Rewritten {
    expression: Expr,
    /// Whether it reads something [`Rewrites`] cannot carry.
    opaque: bool,
}

/// The columns of one `FROM` item of a set a membership test reads, each
/// paired with the reference to the column of the tested row holding the
/// same value.
struct ColumnMap<'m, 'a, DB: DatabaseLike> {
    factor: &'m TableFactor,
    pairs: Vec<(&'a DB::Column, Expr)>,
}

impl<DB: DatabaseLike> ColumnMap<'_, '_, DB> {
    /// The reference to the tested row's column holding the value
    /// `reference` reads, `None` when it reads no column of the item or one
    /// no column of the tested row holds.
    fn outer(
        &self,
        reference: &Expr,
        scope: &Scope<'_, '_, '_, DB>,
    ) -> Result<Option<Expr>, LookupError> {
        let Some((ColumnDefinition::Base { column, .. }, binding)) =
            scope.types.reference(reference)?
        else {
            return Ok(None);
        };
        if !binding
            .entry()
            .is_some_and(|entry| ptr::eq(entry.factor(), self.factor))
        {
            return Ok(None);
        }
        Ok(self
            .pairs
            .iter()
            .find(|(read, _)| ptr::eq(*read, column))
            .map(|(_, outer)| outer.clone()))
    }
}

/// The `FROM` items [`CredentialJudge::checks_refuse_filter`] reads, the
/// filters it adds for the relations it read as their stored tables or
/// whose inner join it moved into the `WHERE`, the names of the relations
/// it left out, and whether a name in its filters may read one of those or
/// a column a relation read as its stored table widens.
struct CheckedFrom {
    from: Vec<TableWithJoins>,
    conjuncts: Vec<Expr>,
    dropped: Vec<Ident>,
    stray: bool,
}

/// The row a membership test `tested IN (query)` tests: the table its
/// `FROM` item reads, its columns the test names, in order, the name the
/// item goes by, and the search path in reach where the test is read.
struct Member<'m, 'a, DB: DatabaseLike> {
    table: &'a DB::Table,
    columns: Vec<&'m DB::Column>,
    relation: Ident,
    path: Option<SearchPath<'a>>,
}

/// What a call passes the input parameters of a function when every
/// credential is `NULL`, by their positions.
#[derive(Default)]
struct Passed {
    /// The positions of the parameters passed `NULL`.
    nulls: Vec<usize>,
    /// The parameters passed a constant, with the constant.
    constants: Vec<(usize, Expr)>,
}

/// The `WITH` items a judged query can read, innermost clause first.
struct Items<'s> {
    clause: &'s With,
    /// How many items, from the first, the query sees.
    visible: usize,
    outer: Option<&'s Items<'s>>,
}

/// Where a judged node is read: the `WITH` items in reach, `None` outside
/// every `WITH`, and the context typing the nodes of the policy expression,
/// function body or view definition holding it.
struct Scope<'s, 'q, 'a, DB: DatabaseLike> {
    items: Option<&'s Items<'s>>,
    types: &'s ExpressionContext<'q, 'a, DB>,
}

impl<'s, 'q, 'a, DB: DatabaseLike> Scope<'s, 'q, 'a, DB> {
    /// Calls `judge` with the scope of `query`, which sees its own `WITH`
    /// items before those in reach here.
    fn within<R>(&self, query: &'s Query, judge: impl FnOnce(&Scope<'_, 'q, 'a, DB>) -> R) -> R {
        match &query.with {
            Some(clause) => judge(&Scope {
                items: Some(&Items {
                    clause,
                    visible: clause.cte_tables.len(),
                    outer: self.items,
                }),
                types: self.types,
            }),
            None => judge(self),
        }
    }
}

impl<'s> Items<'s> {
    /// The item `name` reads and the scope of its body, which sees the items
    /// before it, or every item under `WITH RECURSIVE`, as PostgreSQL scopes
    /// them. A schema-qualified name never reads an item.
    fn read_by(&'s self, name: &ObjectName) -> Option<(&'s Cte, Self)> {
        let [ObjectNamePart::Identifier(written)] = name.0.as_slice() else {
            return None;
        };
        let mut frame = Some(self);
        while let Some(items) = frame {
            if let Some(position) = items.clause.cte_tables[..items.visible]
                .iter()
                .position(|item| same_name(&item.alias.name, written))
            {
                let body = Items {
                    clause: items.clause,
                    visible: if items.clause.recursive {
                        items.clause.cte_tables.len()
                    } else {
                        position
                    },
                    outer: items.outer,
                };
                return Some((&items.clause.cte_tables[position], body));
            }
            frame = items.outer;
        }
        None
    }
}

/// A function body or view definition being read, whose calls and names
/// resolve against the database.
struct Reading<'a, F> {
    /// The function whose body is read, or [`None`] for a view.
    function: Option<&'a F>,
    /// The search path the function sets.
    path: Option<SearchPath<'a>>,
    /// What the call passes the input parameters, each constant cast to
    /// the type the parameter declares.
    passed: Passed,
}

/// Judges the expressions of one policy against the declared credentials.
pub(crate) struct CredentialJudge<'a, DB: DatabaseLike> {
    database: &'a DB,
    policy: &'a DB::Policy,
    deployment: &'a Deployment,
    /// Function bodies and view definitions being read, so a recursive
    /// function is not read again.
    reading: RefCell<Vec<Reading<'a, DB::Function>>>,
    /// Queries of `WITH` items and views being judged, by address, each
    /// taken to return no row where it reads itself.
    judging: RefCell<Vec<*const Query>>,
    /// Queries of `WITH` items whose rows [`Self::item_arm`] is describing,
    /// by address, so that an item reading itself through another is not
    /// read again.
    describing: RefCell<Vec<*const Query>>,
}

impl<'a, DB: DatabaseLike> CredentialJudge<'a, DB> {
    pub(crate) fn new(
        database: &'a DB,
        policy: &'a DB::Policy,
        deployment: &'a Deployment,
    ) -> Self {
        Self {
            database,
            policy,
            deployment,
            reading: RefCell::default(),
            judging: RefCell::default(),
            describing: RefCell::default(),
        }
    }

    /// Whether the expression cannot be true when every credential is
    /// `NULL`.
    pub(crate) fn requires(&self, expression: &Expr) -> Result<bool, LookupError> {
        let table = ExpressionScope::Table(self.policy.table(self.database)?);
        let types = ExpressionContext::for_expression(
            expression,
            &table,
            self.database,
            IdentifierCase::Folded,
        )?;
        self.requires_within(
            expression,
            &Scope {
                items: None,
                types: &types,
            },
        )
    }

    /// Whether the expression is `NULL` when every credential is `NULL`.
    fn is_null(
        &self,
        expression: &Expr,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        if self.deployment.is_credential(expression)
            || self.reads_null_argument(expression, scope)?
        {
            return Ok(true);
        }
        Ok(match expression {
            Expr::Nested(inner)
            | Expr::Cast { expr: inner, .. }
            | Expr::Collate { expr: inner, .. }
            | Expr::UnaryOp {
                op: UnaryOperator::Minus | UnaryOperator::Plus | UnaryOperator::Not,
                expr: inner,
            } => self.is_null(inner, scope)?,
            Expr::Value(literal) => matches!(literal.value, Value::Null),
            Expr::BinaryOp { left, op, right } => {
                let (left_strict, right_strict) =
                    strictness(self.database, scope.types, expression, op)?;
                (left_strict && self.is_null(left, scope)?)
                    || (right_strict && self.is_null(right, scope)?)
            }
            Expr::Like { expr, pattern, .. }
            | Expr::ILike { expr, pattern, .. }
            | Expr::SimilarTo { expr, pattern, .. } => {
                self.is_null(expr, scope)? || self.is_null(pattern, scope)?
            }
            Expr::Trim {
                expr, trim_what, ..
            } => {
                self.is_null(expr, scope)?
                    || match trim_what {
                        Some(characters) => self.is_null(characters, scope)?,
                        None => false,
                    }
            }
            Expr::AnyOp {
                right, compare_op, ..
            } => match right.as_ref() {
                Expr::Subquery(_) => false,
                Expr::Array(array) => {
                    strictness(self.database, scope.types, expression, compare_op)?.1
                        && self.all_null(&array.elem, scope)?
                }
                _ => self.is_null(right, scope)?,
            },
            Expr::In {
                expr,
                target: InTarget::List(_),
                ..
            } => self.is_null(expr, scope)?,
            Expr::Case {
                conditions,
                else_result,
                ..
            } => {
                self.all_null(conditions.iter().map(|arm| &arm.result), scope)?
                    && match else_result {
                        Some(otherwise) => self.is_null(otherwise, scope)?,
                        None => true,
                    }
            }
            Expr::Function(call) => {
                if let Some(arguments) = keyword_arguments(call, "nullif") {
                    self.all_null(arguments.take(1), scope)?
                } else if let Some(arguments) = keyword_arguments(call, "coalesce") {
                    self.all_null(arguments, scope)?
                } else {
                    self.call_is_null(call, scope)?
                }
            }
            Expr::Subquery(query) => self.query_is_null(query, scope)?,
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                match scope.types.reference(expression)? {
                    Some((definition, _)) => self.column_is_null(&definition, scope)?,
                    None => false,
                }
            }
            _ => false,
        })
    }

    /// Whether the column `definition` defines is `NULL` in every row its
    /// relation returns when every credential is `NULL`. An expression
    /// defining it counts only where `scope` types it and it holds no nested
    /// query.
    fn column_is_null(
        &self,
        definition: &ColumnDefinition<'_, '_, 'a, DB>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        Ok(match definition {
            ColumnDefinition::Expression { expression, .. } => {
                walk(*expression, &mut NestedQuery).is_continue()
                    && match scope.types.reference(expression) {
                        Err(LookupError::ExpressionNotInQuery { .. }) => false,
                        result => {
                            result?;
                            self.is_null(expression, scope)?
                        }
                    }
            }
            ColumnDefinition::Values { rows } => {
                for row in rows.iter() {
                    if !self.column_is_null(&row.definition(), scope)? {
                        return Ok(false);
                    }
                }
                true
            }
            ColumnDefinition::SetOperation {
                operator,
                left,
                right,
            } => match operator {
                SetOperator::Union => {
                    self.column_is_null(&left.definition(), scope)?
                        && self.column_is_null(&right.definition(), scope)?
                }
                SetOperator::Intersect => {
                    self.column_is_null(&left.definition(), scope)?
                        || self.column_is_null(&right.definition(), scope)?
                }
                SetOperator::Except | SetOperator::Minus => {
                    self.column_is_null(&left.definition(), scope)?
                }
            },
            _ => false,
        })
    }

    /// Whether a scalar subquery, or the body of a scalar `LANGUAGE sql`
    /// function, is `NULL` when every credential is `NULL`, because each row
    /// it returns holds `NULL` or it returns none.
    fn query_is_null(
        &self,
        query: &Query,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        Ok(self.projects_null(query, scope)?
            || scope.within(query, |scope| match single_select(query) {
                Some(select)
                    if !self.may_yield_row_from_no_input(
                        select,
                        query.order_by.as_ref(),
                        scope,
                    )? =>
                {
                    self.select_returns_no_row(select, scope)
                }
                _ => Ok(false),
            })?)
    }

    /// Whether the expression cannot be true when every credential is
    /// `NULL`, read where `scope` is in reach.
    fn requires_within(
        &self,
        expression: &Expr,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        if self.is_null(expression, scope)? {
            return Ok(true);
        }
        Ok(match expression {
            Expr::Nested(inner) | Expr::IsTrue(inner) => self.requires_within(inner, scope)?,
            Expr::BinaryOp {
                left,
                op: BinaryOperator::And,
                right,
            } => self.requires_within(left, scope)? || self.requires_within(right, scope)?,
            Expr::BinaryOp {
                left,
                op: BinaryOperator::Or,
                right,
            } => self.requires_within(left, scope)? && self.requires_within(right, scope)?,
            Expr::BinaryOp {
                left,
                op: BinaryOperator::Eq,
                right,
            } => match (left.as_ref(), right.as_ref()) {
                (Expr::Tuple(left), Expr::Tuple(right)) if left.len() == right.len() => {
                    let mut paired_with_null = false;
                    for (left, right) in left.iter().zip(right) {
                        if self.is_null(left, scope)? || self.is_null(right, scope)? {
                            paired_with_null = true;
                            break;
                        }
                    }
                    paired_with_null
                }
                _ => false,
            },
            Expr::IsNotNull { expr: inner, .. } => self.is_null(inner, scope)?,
            Expr::Value(literal) => matches!(literal.value, Value::Boolean(false)),
            Expr::IsDistinctFrom(left, right) => {
                self.is_null(left, scope)? && self.is_null(right, scope)?
            }
            Expr::AnyOp { left, right, .. } => {
                self.is_null(left, scope)?
                    || match right.as_ref() {
                        Expr::Function(Function {
                            name,
                            args: FunctionArguments::Subquery(subquery),
                            ..
                        }) if name
                            .0
                            .last()
                            .and_then(|part| part.as_ident())
                            .is_some_and(|ident| ident.value.eq_ignore_ascii_case("array")) =>
                        {
                            self.subquery_requires(subquery, scope)?
                                || self.projects_null(subquery, scope)?
                        }
                        Expr::Subquery(subquery) => {
                            self.subquery_requires(subquery, scope)?
                                || self.projects_null(subquery, scope)?
                        }
                        _ => false,
                    }
            }
            Expr::In {
                target: InTarget::List(list),
                ..
            } => self.all_null(list, scope)?,
            Expr::Exists {
                subquery,
                negated: false,
            } => self.subquery_requires(subquery, scope)?,
            Expr::In {
                expr,
                target: InTarget::Subquery(subquery),
                negated: false,
                ..
            } => {
                self.is_null(expr, scope)?
                    || self.subquery_requires(subquery, scope)?
                    || self.projects_null(subquery, scope)?
            }
            Expr::Case {
                conditions,
                else_result,
                ..
            } => {
                self.all_require(conditions.iter().map(|arm| &arm.result), scope)?
                    && match else_result {
                        Some(otherwise) => self.requires_within(otherwise, scope)?,
                        None => true,
                    }
            }
            Expr::Function(call) => match keyword_arguments(call, "coalesce") {
                Some(arguments) => self.all_require(arguments, scope)?,
                None => false,
            },
            _ => false,
        })
    }

    /// The sub-expression that lets a caller without a credential through:
    /// the first `OR` operand that does not require one, followed down.
    pub(crate) fn witness<'e>(&self, expression: &'e Expr) -> Result<&'e Expr, LookupError> {
        match expression {
            Expr::Nested(inner) => self.witness(inner),
            Expr::BinaryOp {
                left,
                op: BinaryOperator::Or,
                right,
            } => {
                if self.requires(left)? {
                    self.witness(right)
                } else {
                    self.witness(left)
                }
            }
            _ => Ok(expression),
        }
    }

    /// The operand through which a caller without a credential passes
    /// `expression` while it reads a declared credential, such as
    /// `auth.uid() IS NULL` in `auth.uid() IS NULL OR owner = auth.uid()`.
    /// `None` when the expression requires a credential or only passes
    /// without one through operands that read none, such as `is_public`.
    pub(crate) fn absence_admitter<'e>(
        &self,
        expression: &'e Expr,
    ) -> Result<Option<&'e Expr>, LookupError> {
        if self.requires(expression)?
            || walk(expression, &mut CredentialTerm(self.deployment)).is_continue()
        {
            return Ok(None);
        }
        match expression {
            Expr::Nested(inner) => self.absence_admitter(inner),
            Expr::BinaryOp {
                left,
                op: BinaryOperator::Or | BinaryOperator::And,
                right,
            } => match self.absence_admitter(left)? {
                Some(operand) => Ok(Some(operand)),
                None => self.absence_admitter(right),
            },
            _ => Ok(Some(expression)),
        }
    }

    /// Whether there is at least one of `expressions` and each is `NULL`
    /// when every credential is `NULL`.
    fn all_null<'e>(
        &self,
        expressions: impl IntoIterator<Item = &'e Expr>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        let mut any = false;
        for expression in expressions {
            if !self.is_null(expression, scope)? {
                return Ok(false);
            }
            any = true;
        }
        Ok(any)
    }

    /// Whether there is at least one of `expressions` and none can be true
    /// when every credential is `NULL`.
    fn all_require<'e>(
        &self,
        expressions: impl IntoIterator<Item = &'e Expr>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        let mut any = false;
        for expression in expressions {
            if !self.requires_within(expression, scope)? {
                return Ok(false);
            }
            any = true;
        }
        Ok(any)
    }

    /// What the positional `arguments` pass when every credential is
    /// `NULL`.
    fn passed(
        &self,
        arguments: &[FunctionArg],
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Passed, LookupError> {
        let mut passed = Passed::default();
        for (index, argument) in arguments.iter().enumerate() {
            let FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) = argument else {
                continue;
            };
            if self.is_null(argument, scope)? {
                passed.nulls.push(index);
            } else if let Some(constant) = self.constant(argument, scope)? {
                passed.constants.push((index, constant));
            }
        }
        Ok(passed)
    }

    /// The constant `expression` is when every credential is `NULL`: a
    /// literal other than `NULL`, a cast of one, or a parameter of the body
    /// being read that the call passes one.
    fn constant(
        &self,
        expression: &Expr,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<Expr>, LookupError> {
        Ok(match expression {
            Expr::Value(literal)
                if !matches!(literal.value, Value::Null | Value::Placeholder(_)) =>
            {
                Some(expression.clone())
            }
            Expr::Nested(inner) => self.constant(inner, scope)?,
            Expr::Cast {
                kind,
                expr,
                data_type,
                format: None,
            } => self.constant(expr, scope)?.map(|inner| Expr::Cast {
                kind: kind.clone(),
                expr: Box::new(inner),
                data_type: data_type.clone(),
                format: None,
            }),
            _ => self.bound_constant(expression, scope)?,
        })
    }

    /// The constant the call passes the parameter `expression` reads of the
    /// function whose body is read, cast to the type the parameter declares.
    fn bound_constant(
        &self,
        expression: &Expr,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<Expr>, LookupError> {
        let reading = self.reading.borrow();
        let Some(Reading {
            function: Some(function),
            passed,
            ..
        }) = reading.last()
        else {
            return Ok(None);
        };
        if passed.constants.is_empty() {
            return Ok(None);
        }
        let Some(position) = self.parameter_position(function, expression, scope)? else {
            return Ok(None);
        };
        Ok(passed
            .constants
            .iter()
            .find(|(at, _)| *at == position)
            .map(|(_, constant)| constant.clone()))
    }

    /// Whether `expression` reads an input parameter of the function whose
    /// body is read that the call passes a `NULL` credential to.
    fn reads_null_argument(
        &self,
        expression: &Expr,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        let reading = self.reading.borrow();
        let Some(Reading {
            function: Some(function),
            passed,
            ..
        }) = reading.last()
        else {
            return Ok(false);
        };
        if passed.nulls.is_empty() {
            return Ok(false);
        }
        Ok(self
            .parameter_position(function, expression, scope)?
            .is_some_and(|position| passed.nulls.contains(&position)))
    }

    /// The position among the input parameters of `function`, whose body is
    /// read, of the one `expression` reads by its position, its name or its
    /// name qualified by the function's, where no column of the body's
    /// relations takes the name first.
    fn parameter_position(
        &self,
        function: &'a DB::Function,
        expression: &Expr,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<usize>, LookupError> {
        Ok(match expression {
            Expr::Value(literal) => match &literal.value {
                Value::Placeholder(placeholder) => placeholder
                    .strip_prefix('$')
                    .and_then(|number| number.parse::<usize>().ok())
                    .and_then(|number| number.checked_sub(1)),
                _ => None,
            },
            Expr::Identifier(name) if scope.types.reference(expression)?.is_none() => {
                self.input_position(function, name)
            }
            Expr::CompoundIdentifier(parts)
                if let [qualifier, name] = parts.as_slice()
                    && folded(qualifier) == function.stored_name()
                    && scope.types.reference(expression)?.is_none() =>
            {
                self.input_position(function, name)
            }
            _ => None,
        })
    }

    /// The type the input parameter of `function` at `position` declares.
    fn input_type(&self, function: &'a DB::Function, position: usize) -> Option<DataType> {
        function
            .argument_modes()
            .zip(function.argument_type_names(self.database))
            .filter(|(mode, _)| !matches!(mode, ArgMode::Out))
            .nth(position)
            .and_then(|(_, name)| parse_type(&name))
    }

    /// The position among the input parameters of `function` of the one
    /// named `name`.
    fn input_position(&self, function: &'a DB::Function, name: &Ident) -> Option<usize> {
        let name = folded(name);
        function
            .argument_modes()
            .zip(function.stored_argument_names(self.database))
            .filter(|(mode, _)| !matches!(mode, ArgMode::Out))
            .position(|(_, stored)| stored.as_deref() == Some(name.as_ref()))
    }

    /// Whether every function the call may reach returns `NULL` when every
    /// credential is `NULL`, as a strict one does for a positional argument
    /// that is `NULL` then and a scalar `LANGUAGE sql` one does when its body
    /// is `NULL` then.
    fn call_is_null(
        &self,
        call: &Function,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        let FunctionArguments::List(list) = &call.args else {
            return Ok(false);
        };
        let passed = self.passed(&list.args, scope)?;
        let mut reached_any = false;
        for function in self.reached(call)? {
            reached_any = true;
            if !passed
                .nulls
                .iter()
                .any(|&index| function.returns_null_on_null_argument(self.database, index))
                && !self.body_is_null(function, &passed)?
            {
                return Ok(false);
            }
        }
        Ok(reached_any)
    }

    /// Whether every row the query returns holds `NULL` in its one column
    /// when every credential is `NULL`.
    fn projects_null(
        &self,
        query: &Query,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        scope.within(query, |scope| {
            match single_select(query).map(|select| select.projection.as_slice()) {
                Some(
                    [
                        SelectItem::UnnamedExpr(item)
                        | SelectItem::ExprWithAlias { expr: item, .. },
                    ],
                ) => self.is_null(item, scope),
                _ => Ok(false),
            }
        })
    }

    /// Whether a subquery returns no row when every credential is `NULL`.
    fn subquery_requires(
        &self,
        query: &Query,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        scope.within(query, |scope| {
            self.set_requires(&query.body, query.order_by.as_ref(), scope)
        })
    }

    /// Whether a query body, ordered by `order_by`, returns no row when
    /// every credential is `NULL`, which a `UNION` does when every arm does,
    /// an `INTERSECT` when one arm does and an `EXCEPT` when its left arm
    /// does.
    fn set_requires(
        &self,
        body: &SetExpr,
        order_by: Option<&OrderBy>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        Ok(match body {
            SetExpr::Select(select) => {
                !self.may_yield_row_from_no_input(select, order_by, scope)?
                    && (self.select_returns_no_row(select, scope)?
                        || self.projects_no_row(select, scope)?)
            }
            SetExpr::Query(query) => self.subquery_requires(query, scope)?,
            SetExpr::SetOperation {
                op: SetOperator::Union,
                left,
                right,
                ..
            } => self.set_requires(left, None, scope)? && self.set_requires(right, None, scope)?,
            SetExpr::SetOperation {
                op: SetOperator::Intersect,
                left,
                right,
                ..
            } => self.set_requires(left, None, scope)? || self.set_requires(right, None, scope)?,
            SetExpr::SetOperation {
                op: SetOperator::Except,
                left,
                ..
            } => self.set_requires(left, None, scope)?,
            _ => false,
        })
    }

    /// Whether a `SELECT` projects one set-returning call that returns no row
    /// when every credential is `NULL`, so no row survives.
    fn projects_no_row(
        &self,
        select: &Select,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        let [
            SelectItem::UnnamedExpr(Expr::Function(
                call @ Function {
                    args: FunctionArguments::List(list),
                    ..
                },
            ))
            | SelectItem::ExprWithAlias {
                expr:
                    Expr::Function(
                        call @ Function {
                            args: FunctionArguments::List(list),
                            ..
                        },
                    ),
                ..
            },
        ] = select.projection.as_slice()
        else {
            return Ok(false);
        };
        let passed = self.passed(&list.args, scope)?;
        self.call_returns_no_row(call, &passed)
    }

    /// Whether a call reaches a function and every function it may reach
    /// returns no row when every credential is `NULL`, given what the call
    /// passes then. A strict set-returning function returns none for a
    /// `NULL` argument, and a set-returning `LANGUAGE sql` one none when its
    /// body returns none with those parameters.
    fn call_returns_no_row<'c>(
        &self,
        call: impl Into<WrittenCall<'c>>,
        passed: &Passed,
    ) -> Result<bool, LookupError> {
        let mut reached = false;
        for function in self.reached(call)? {
            reached = true;
            let strict_on_null = function.returns_set()
                && passed
                    .nulls
                    .iter()
                    .any(|&index| function.returns_null_on_null_argument(self.database, index));
            if !strict_on_null && !self.body_returns_no_row(function, passed)? {
                return Ok(false);
            }
        }
        Ok(reached)
    }

    /// Functions a call may reach, resolved by the policy, or by the database
    /// for a call in a function body or view definition being read.
    fn reached<'c>(
        &self,
        call: impl Into<WrittenCall<'c>>,
    ) -> Result<impl Iterator<Item = &'a DB::Function>, LookupError> {
        let call = call.into();
        let in_body = !self.reading.borrow().is_empty();
        let from_policy = if in_body {
            None
        } else {
            Some(self.policy.functions_reached_by(call, self.database)?)
        };
        let from_body = if in_body {
            Some(
                self.database
                    .functions_reached_by(call, IdentifierCase::Folded)?,
            )
        } else {
            None
        };
        Ok(from_policy
            .into_iter()
            .flatten()
            .chain(from_body.into_iter().flatten()))
    }

    /// Whether a set-returning `LANGUAGE sql` function's body, one query,
    /// returns no row when every credential is `NULL`, with the input
    /// parameters holding what `passed` tells.
    fn body_returns_no_row(
        &self,
        function: &'a DB::Function,
        passed: &Passed,
    ) -> Result<bool, LookupError> {
        let Some(query) = sql_set_body(self.database, function)? else {
            return Ok(false);
        };
        self.read_body(function, &query, passed, false, |query, scope| {
            self.subquery_requires(query, scope)
        })
    }

    /// Whether a function returning one value returns `NULL` when every
    /// credential is `NULL`: a `LANGUAGE sql` function whose body is one
    /// query or a `RETURN` expression, with the input parameters holding
    /// what `passed` tells, or a PL/pgSQL function each of whose `RETURN`s
    /// returns a value `NULL` whatever its parameters and variables hold.
    fn body_is_null(
        &self,
        function: &'a DB::Function,
        passed: &Passed,
    ) -> Result<bool, LookupError> {
        if function.returns_set() {
            return Ok(false);
        }
        if let Some(block) = plpgsql_block(function) {
            let mut returned = Returned(Some(Vec::new()));
            walk_block(&mut returned, &block, Untracked);
            let Some(values) = returned.0.filter(|values| !values.is_empty()) else {
                return Ok(false);
            };
            for value in &values {
                let null = self.read_body(
                    function,
                    value,
                    &Passed::default(),
                    false,
                    |query, scope| self.query_is_null(query, scope),
                )?;
                if !null {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let query = match sql_query_body(self.database, function)? {
            Some(query) => query,
            None => match function.body_expression(self.database)? {
                Some(returned) => Cow::Owned(rows_query(
                    vec![SelectItem::UnnamedExpr(returned.into_owned())],
                    Vec::new(),
                    None,
                )),
                None => return Ok(false),
            },
        };
        self.read_body(function, &query, passed, false, |query, scope| {
            self.query_is_null(query, scope)
        })
    }

    /// What `judge` answers for `query`, the body of `function`, read under
    /// the function's search path with the input parameters holding what
    /// `passed` tells, each constant cast to the type its parameter
    /// declares. A body already being read answers `recursive`, so a
    /// recursive function is not read again.
    fn read_body<R>(
        &self,
        function: &'a DB::Function,
        query: &Query,
        passed: &Passed,
        recursive: R,
        judge: impl FnOnce(&Query, &Scope<'_, '_, 'a, DB>) -> Result<R, LookupError>,
    ) -> Result<R, LookupError> {
        let reading = self
            .reading
            .borrow()
            .iter()
            .any(|reading| reading.function.is_some_and(|read| ptr::eq(read, function)));
        if reading {
            return Ok(recursive);
        }
        let types = ExpressionContext::new(query, self.database, IdentifierCase::Folded)?;
        let path = function.search_path(self.database)?;
        let constants = passed
            .constants
            .iter()
            .filter_map(|(position, constant)| {
                let data_type = self.input_type(function, *position)?;
                Some((
                    *position,
                    Expr::Cast {
                        kind: CastKind::DoubleColon,
                        expr: Box::new(constant.clone()),
                        data_type,
                        format: None,
                    },
                ))
            })
            .collect();
        self.reading.borrow_mut().push(Reading {
            function: Some(function),
            path,
            passed: Passed {
                nulls: passed.nulls.clone(),
                constants,
            },
        });
        let answer = judge(
            query,
            &Scope {
                items: None,
                types: &types,
            },
        );
        self.reading.borrow_mut().pop();
        answer
    }

    /// Whether a `SELECT`'s filter or one of the relations every output row
    /// needs removes every row when every credential is `NULL`.
    fn select_returns_no_row(
        &self,
        select: &Select,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        Ok(self.filter_requires(select, scope)?
            || self.reads_no_row(select, scope)?
            || self.checks_refuse_filter(select, scope)?)
    }

    /// Whether the checks of the tables a `SELECT` reads keep every row from
    /// making its `WHERE` and the `ON` of its inner joins true when every
    /// credential is `NULL`, as `CHECK (audience <> 'everyone' OR role <>
    /// 'admin')` keeps `role = 'admin' AND (grantee = auth.uid() OR audience
    /// = 'everyone')` from passing without a credential.
    ///
    /// The filters are read again as [`Self::without_credential`] writes
    /// them, over the same tables named by their schemas, and assumed true,
    /// so that the checks meet the values the filters leave each column
    /// rather than every value of its type. Where every join is inner, a
    /// relation other than a stored table is read as [`Self::flattened`]
    /// writes it, or else left out when the filters read none of its
    /// columns, both of which only add rows. Otherwise the `SELECT` is not
    /// read.
    fn checks_refuse_filter(
        &self,
        select: &Select,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        let Some(CheckedFrom {
            from,
            conjuncts,
            dropped,
            stray,
        }) = self.checked_from(select, scope)?
        else {
            return Ok(false);
        };
        let mut selection = match &select.selection {
            Some(selection) => self.without_credential(selection, select, scope)?,
            None => Expr::Value(Value::Boolean(true).into()),
        };
        for conjunct in conjuncts {
            selection = Expr::BinaryOp {
                left: Box::new(selection),
                op: BinaryOperator::And,
                right: Box::new(conjunct),
            };
        }
        let query = rows_query(Vec::new(), from, Some(selection));
        if stray
            && walk(
                &query,
                &mut StrayRead {
                    dropped: &dropped,
                    depth: 0,
                },
            )
            .is_break()
        {
            return Ok(false);
        }
        let read = query.body.as_select();
        let selection = read.and_then(|read| read.selection.as_ref());
        let assumptions: Vec<Assumption<'_, DB>> = read
            .into_iter()
            .flat_map(|read| &read.from)
            .flat_map(|table| &table.joins)
            .filter_map(|join| match &join.join_operator {
                JoinOperator::Join(JoinConstraint::On(condition))
                | JoinOperator::Inner(JoinConstraint::On(condition)) => Some(condition),
                _ => None,
            })
            .chain(selection)
            .map(|expression| Assumption::Expression {
                expression,
                outcomes: Outcomes::TRUE,
            })
            .collect();
        let types = ExpressionContext::new(&query, self.database, IdentifierCase::Folded)?;
        selection.map_or(Ok(false), |selection| {
            Ok(!types.truth_under(selection, &assumptions)?.outcomes.truth)
        })
    }

    /// The `FROM` items of a `SELECT` as [`Self::checks_refuse_filter`]
    /// reads them, the `ON` of each inner join written as
    /// [`Self::without_credential`] writes it, or `None` when a relation
    /// cannot be read so.
    fn checked_from(
        &self,
        select: &Select,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<CheckedFrom>, LookupError> {
        let inner = select
            .from
            .iter()
            .flat_map(|table| &table.joins)
            .all(|join| {
                matches!(
                    join.join_operator,
                    JoinOperator::Join(_) | JoinOperator::Inner(_) | JoinOperator::CrossJoin(_)
                )
            });
        let mut from = Vec::with_capacity(select.from.len());
        let mut conjuncts = Vec::new();
        let mut dropped = Vec::new();
        let mut left_out = false;
        let mut flattened = false;
        for table in &select.from {
            let mut relation = None;
            let mut joins = Vec::with_capacity(table.joins.len());
            let factors = std::iter::once((&table.relation, None))
                .chain(table.joins.iter().map(|join| (&join.relation, Some(join))));
            for (factor, join) in factors {
                let read = match self.stored_factor(factor, None, scope)? {
                    Some((stored, _)) => Some(stored),
                    None if inner => self.flattened(factor, scope)?.map(|(read, filter)| {
                        flattened = true;
                        conjuncts.extend(filter);
                        read
                    }),
                    None => return Ok(None),
                };
                let Some(read) = read else {
                    let exposed = match factor {
                        TableFactor::Derived { alias, .. } => {
                            Some(alias.as_ref().map(|alias| alias.name.clone()))
                        }
                        TableFactor::Table { name, alias, .. }
                        | TableFactor::Function { name, alias, .. } => {
                            exposed_name(name, alias.as_ref()).map(Some)
                        }
                        _ => None,
                    };
                    let Some(exposed) = exposed else {
                        return Ok(None);
                    };
                    dropped.extend(exposed);
                    left_out = true;
                    continue;
                };
                let Some(join) = join else {
                    relation = Some(read);
                    continue;
                };
                let join_operator = match &join.join_operator {
                    JoinOperator::Join(JoinConstraint::On(condition)) => JoinOperator::Join(
                        JoinConstraint::On(self.without_credential(condition, select, scope)?),
                    ),
                    JoinOperator::Inner(JoinConstraint::On(condition)) => JoinOperator::Inner(
                        JoinConstraint::On(self.without_credential(condition, select, scope)?),
                    ),
                    operator => operator.clone(),
                };
                if relation.is_some() {
                    joins.push(Join {
                        relation: read,
                        global: join.global,
                        join_operator,
                    });
                } else {
                    relation = Some(read);
                    if let JoinOperator::Join(JoinConstraint::On(condition))
                    | JoinOperator::Inner(JoinConstraint::On(condition)) = join_operator
                    {
                        conjuncts.push(condition);
                    }
                }
            }
            if let Some(relation) = relation {
                from.push(TableWithJoins { relation, joins });
            }
        }
        let factors: usize = from.iter().map(|table| 1 + table.joins.len()).sum();
        Ok(Some(CheckedFrom {
            from,
            conjuncts,
            dropped,
            stray: left_out || (flattened && factors > 1),
        }))
    }

    /// A derived table, `WITH` item or view `factor` reads, written as the
    /// stored table its query reads under the name `factor` exposes, with
    /// the query's `WHERE` moved onto that name as [`Self::implied`] moves
    /// it, or `None` unless the query is one `SELECT` of columns of one
    /// stored table, unrenamed, and grouping no rows. Each row the relation
    /// returns is then a row of the table meeting the `WHERE`.
    fn flattened(
        &self,
        factor: &TableFactor,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<(TableFactor, Option<Expr>)>, LookupError> {
        match factor {
            TableFactor::Derived {
                subquery,
                alias: Some(alias),
                ..
            } if alias.columns.is_empty() => scope.within(subquery, |inner| {
                self.flattened_query(subquery, &alias.name, inner)
            }),
            TableFactor::Table {
                name,
                alias,
                args: None,
                ..
            } if alias.as_ref().is_none_or(|alias| alias.columns.is_empty()) => {
                let exposed = exposed_name(name, alias.as_ref());
                if let Some((item, body)) = scope.items.and_then(|items| items.read_by(name)) {
                    let Some(exposed) = exposed.filter(|_| item.alias.columns.is_empty()) else {
                        return Ok(None);
                    };
                    return Scope {
                        items: Some(&body),
                        types: scope.types,
                    }
                    .within(&item.query, |inner| {
                        self.flattened_query(&item.query, &exposed, inner)
                    });
                }
                let relation =
                    self.under_reading_path(|path| stored_relation(self.database, name, path))?;
                let (Some(exposed), Some(Relation::View(view))) = (exposed, relation) else {
                    return Ok(None);
                };
                if view.is_materialized() || !view.declared_column_names().is_empty() {
                    return Ok(None);
                }
                let definition = view.definition();
                let types =
                    ExpressionContext::new(definition, self.database, IdentifierCase::Folded)?;
                self.reading.borrow_mut().push(Reading {
                    function: None,
                    path: None,
                    passed: Passed::default(),
                });
                let flattened = Scope {
                    items: None,
                    types: &types,
                }
                .within(definition, |inner| {
                    self.flattened_query(definition, &exposed, inner)
                });
                self.reading.borrow_mut().pop();
                flattened
            }
            _ => Ok(None),
        }
    }

    /// [`Self::flattened`] of `query`, read where `scope` is in reach, under
    /// the name `exposed`.
    fn flattened_query(
        &self,
        query: &Query,
        exposed: &Ident,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<(TableFactor, Option<Expr>)>, LookupError> {
        let SetExpr::Select(select) = query.body.as_ref() else {
            return Ok(None);
        };
        let [TableWithJoins { relation, joins }] = select.from.as_slice() else {
            return Ok(None);
        };
        let groups = !matches!(
            &select.group_by,
            GroupByExpr::Expressions(items, modifiers) if items.is_empty() && modifiers.is_empty()
        );
        if !joins.is_empty() || groups || select.having.is_some() {
            return Ok(None);
        }
        for item in &select.projection {
            match item {
                SelectItem::Wildcard(options)
                | SelectItem::QualifiedWildcard(
                    SelectItemQualifiedWildcardKind::ObjectName(_),
                    options,
                ) if keeps_columns(options) => {}
                SelectItem::UnnamedExpr(
                    column @ (Expr::Identifier(_) | Expr::CompoundIdentifier(_)),
                ) => {
                    let Some((ColumnDefinition::Base { .. }, binding)) =
                        scope.types.reference(column)?
                    else {
                        return Ok(None);
                    };
                    if !binding
                        .entry()
                        .is_some_and(|entry| ptr::eq(entry.factor(), relation))
                    {
                        return Ok(None);
                    }
                }
                _ => return Ok(None),
            }
        }
        let Some((stored, table)) = self.stored_factor(relation, Some(exposed), scope)? else {
            return Ok(None);
        };
        let columns = ColumnMap {
            factor: relation,
            pairs: table
                .columns(self.database)?
                .map(|column| {
                    (
                        column,
                        Expr::CompoundIdentifier(vec![
                            exposed.clone(),
                            Ident::with_quote('"', column.stored_column_name()),
                        ]),
                    )
                })
                .collect(),
        };
        let filter = match &select.selection {
            Some(filter) => Some(self.implied(filter, &columns, scope)?),
            None => None,
        };
        Ok(Some((stored, filter)))
    }

    /// `filter`, read in `select`, as it reads when every credential is
    /// `NULL`. Each operand of its `AND` and `OR` that cannot be true then
    /// is written `FALSE`, which leaves whether the filter can be true
    /// unchanged since no `NOT` sits above it, and each other operand as
    /// [`Rewrites`] reads it, a membership test also stating what
    /// [`Self::membership_implies`] tells of the tested row.
    fn without_credential(
        &self,
        filter: &Expr,
        select: &Select,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Expr, LookupError> {
        Ok(match filter {
            Expr::Nested(inner) => {
                Expr::Nested(Box::new(self.without_credential(inner, select, scope)?))
            }
            Expr::BinaryOp {
                left,
                op: op @ (BinaryOperator::And | BinaryOperator::Or),
                right,
            } => Expr::BinaryOp {
                left: Box::new(self.without_credential(left, select, scope)?),
                op: op.clone(),
                right: Box::new(self.without_credential(right, select, scope)?),
            },
            _ if self.requires_within(filter, scope)? => Expr::Value(Value::Boolean(false).into()),
            _ => {
                let written = self.rewritten(filter, scope, None)?;
                let implied = match filter {
                    Expr::In {
                        expr: tested,
                        target: InTarget::Subquery(query),
                        negated: false,
                        ..
                    } => self.membership_implies(tested, query, select, scope)?,
                    _ => None,
                };
                match implied {
                    Some(implied) => Expr::BinaryOp {
                        left: Box::new(written.expression),
                        op: BinaryOperator::And,
                        right: Box::new(implied),
                    },
                    None => written.expression,
                }
            }
        })
    }

    /// What a membership test `tested IN (query)` in the filter of `select`
    /// tells of the tested row when every credential is `NULL`: that it
    /// meets what one row the query may return then meets, as
    /// [`Self::select_arm`] moves it onto the tested row. `None` when the
    /// tested columns are not columns of one `FROM` item of `select`, or a
    /// row the query may return comes from elsewhere than
    /// [`Self::select_arm`] reads.
    fn membership_implies(
        &self,
        tested: &Expr,
        query: &Query,
        select: &Select,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<Expr>, LookupError> {
        let fields = match tested {
            Expr::Tuple(fields) => fields.as_slice(),
            single => std::slice::from_ref(single),
        };
        let mut item: Option<(Option<&TableFactor>, *const DB::Table, Option<Ident>)> = None;
        let mut one_item = true;
        let mut read = Vec::with_capacity(fields.len());
        for field in fields {
            let Some((ColumnDefinition::Base { table, column, .. }, binding)) =
                scope.types.reference(field)?
            else {
                return Ok(None);
            };
            let factor = binding.entry().map(|entry| entry.factor());
            let (first, ..) = item.get_or_insert_with(|| {
                let relation = binding.relation().map(|(name, quoted)| {
                    if quoted {
                        Ident::with_quote('"', name)
                    } else {
                        Ident::new(name)
                    }
                });
                (factor, ptr::from_ref(table), relation)
            });
            one_item &= first
                .zip(factor)
                .is_some_and(|(first, factor)| ptr::eq(first, factor));
            read.push(column);
        }
        let in_select = |factor: &TableFactor| {
            select.from.iter().any(|from| {
                ptr::eq(&raw const from.relation, factor)
                    || from
                        .joins
                        .iter()
                        .any(|join| ptr::eq(&raw const join.relation, factor))
            })
        };
        let found = item.and_then(|(factor, table, relation)| {
            factor.filter(|factor| one_item && in_select(factor))?;
            let table = self
                .database
                .tables()
                .find(|stored| ptr::eq(*stored, table))?;
            Some((table, relation?))
        });
        let Some((table, relation)) = found else {
            return Ok(None);
        };
        let member = Member {
            table,
            columns: read,
            relation,
            path: self
                .reading
                .borrow()
                .last()
                .and_then(|reading| reading.path.clone()),
        };
        Ok(self.member_arms(query, &member, scope)?.and_then(|arms| {
            arms.into_iter().reduce(|left, right| Expr::BinaryOp {
                left: Box::new(left),
                op: BinaryOperator::Or,
                right: Box::new(right),
            })
        }))
    }

    /// What each row `query` may return when every credential is `NULL`
    /// meets, moved onto the tested row of `member`, or `None` when a row
    /// may come from elsewhere than [`Self::select_arm`] reads.
    fn member_arms(
        &self,
        query: &Query,
        member: &Member<'_, 'a, DB>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<Vec<Expr>>, LookupError> {
        scope.within(query, |scope| self.set_arms(&query.body, member, scope))
    }

    /// [`Self::member_arms`] of a query body, which a `UNION` answers with
    /// the conditions of both arms and an arm returning no row when every
    /// credential is `NULL` with none.
    fn set_arms(
        &self,
        body: &SetExpr,
        member: &Member<'_, 'a, DB>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<Vec<Expr>>, LookupError> {
        match body {
            SetExpr::Query(query) => self.member_arms(query, member, scope),
            SetExpr::SetOperation {
                op: SetOperator::Union,
                left,
                right,
                ..
            } => {
                let (Some(mut left), Some(right)) = (
                    self.set_arms(left, member, scope)?,
                    self.set_arms(right, member, scope)?,
                ) else {
                    return Ok(None);
                };
                left.extend(right);
                Ok(Some(left))
            }
            _ if self.set_requires(body, None, scope)? => Ok(Some(Vec::new())),
            SetExpr::Select(select) => self.select_arm(select, member, scope),
            _ => Ok(None),
        }
    }

    /// What a row a `SELECT` returns meets when every credential is `NULL`,
    /// moved onto the tested row of `member`.
    ///
    /// A `SELECT` of columns of one stored table returns rows of that table
    /// equal to the tested row in those columns, which PostgreSQL holds to
    /// as many as the test names.
    /// Where those equalities, the foreign keys PostgreSQL checks at the end
    /// of every statement and the keys telling rows apart force a column of
    /// the tested row to hold the value of a column of the table, as
    /// [`RowEqualities`] reads them, the `SELECT`'s `WHERE` moves onto the
    /// tested row: each operand of its `AND` and `OR` that cannot be true
    /// then is written `FALSE`, and each other operand reading only such
    /// columns, constants and the parts [`Rewrites`] writes is written over
    /// the tested row's columns, or `TRUE` otherwise, and each column of the
    /// table the tested row shares, generated from an expression reading no
    /// column, holds that expression's value on the tested row when no table
    /// inherits from the table. The table is read under the search path in
    /// reach at the test. A `SELECT` of every
    /// column of a set-returning `LANGUAGE sql` helper returns what each
    /// body the call may reach returns, and one of every column of a `WITH`
    /// item what [`Self::item_arm`] tells.
    fn select_arm(
        &self,
        select: &Select,
        member: &Member<'_, 'a, DB>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<Vec<Expr>>, LookupError> {
        let [TableWithJoins { relation, joins }] = select.from.as_slice() else {
            return Ok(None);
        };
        if !joins.is_empty() {
            return Ok(None);
        }
        let arguments = match relation {
            TableFactor::Table {
                name,
                alias,
                args: None,
                ..
            } => {
                return match scope.items.and_then(|items| items.read_by(name)) {
                    Some((item, body)) => {
                        self.item_arm(select, alias.as_ref(), item, &body, member, scope)
                    }
                    None => self.table_arm(select, relation, name, member, scope),
                };
            }
            TableFactor::Table {
                args:
                    Some(TableFunctionArgs {
                        args: arguments, ..
                    }),
                ..
            }
            | TableFactor::Function {
                args: arguments, ..
            } => arguments,
            _ => return Ok(None),
        };
        let (Some(call), [SelectItem::Wildcard(_)]) = (
            WrittenCall::relation(relation),
            select.projection.as_slice(),
        ) else {
            return Ok(None);
        };
        let passed = self.passed(arguments, scope)?;
        let mut arms = Vec::new();
        let mut reached = false;
        for function in self.reached(call)? {
            reached = true;
            let Some(body) = sql_set_body(self.database, function)? else {
                return Ok(None);
            };
            let Some(read) = self.read_body(function, &body, &passed, None, |query, scope| {
                self.member_arms(query, member, scope)
            })?
            else {
                return Ok(None);
            };
            arms.extend(read);
        }
        Ok(reached.then_some(arms))
    }

    /// [`Self::select_arm`] of a `SELECT` returning every column of the
    /// `WITH` item `item`, in order, from its one `FROM` item, which reads
    /// the item under `alias`.
    /// The item's body sees the items of `body`. Its rows meet what
    /// [`Self::member_arms`] tells of the item's query, and those of a
    /// recursive item what it tells of the non-recursive term, when
    /// [`RecursiveItem::first_round`] returns no row with every credential
    /// `NULL`. `None` for another recursive item or an item read again
    /// while its rows are described.
    fn item_arm(
        &self,
        select: &Select,
        alias: Option<&TableAlias>,
        item: &Cte,
        body: &Items<'_>,
        member: &Member<'_, 'a, DB>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<Vec<Expr>>, LookupError> {
        let query = ptr::from_ref(item.query.as_ref());
        if !returns_columns(select, alias, item)
            || self
                .describing
                .borrow()
                .iter()
                .any(|described| ptr::eq(*described, query))
        {
            return Ok(None);
        }
        let within = Scope {
            items: Some(body),
            types: scope.types,
        };
        self.describing.borrow_mut().push(query);
        let arms = match RecursiveItem::split(item).filter(|_| body.clause.recursive) {
            Some(recursive) => within
                .within(&item.query, |inner| {
                    self.set_arms(recursive.seed, member, inner)
                })
                .and_then(|arms| match arms {
                    Some(arms) if self.adds_no_row(item, &recursive, body)? => Ok(Some(arms)),
                    _ => Ok(None),
                }),
            None => self.member_arms(&item.query, member, &within),
        };
        self.describing.borrow_mut().pop();
        arms
    }

    /// Whether the recursive term of `item`, split as `recursive`, adds no
    /// row to the rows of its non-recursive term when every credential is
    /// `NULL`, read as [`RecursiveItem::first_round`] writes it. The item's
    /// `WITH` clause, in `body`, must be the outermost one in reach, which
    /// the written query alone holds.
    fn adds_no_row(
        &self,
        item: &Cte,
        recursive: &RecursiveItem<'_>,
        body: &Items<'_>,
    ) -> Result<bool, LookupError> {
        let Some(query) = body
            .outer
            .is_none()
            .then(|| recursive.first_round(item, body.clause))
            .flatten()
        else {
            return Ok(false);
        };
        let types = ExpressionContext::new(&query, self.database, IdentifierCase::Folded)?;
        self.subquery_requires(
            &query,
            &Scope {
                items: None,
                types: &types,
            },
        )
    }

    /// [`Self::select_arm`] of a `SELECT` reading `name`, its one `FROM`
    /// item `relation`.
    fn table_arm(
        &self,
        select: &Select,
        relation: &TableFactor,
        name: &ObjectName,
        member: &Member<'_, 'a, DB>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<Vec<Expr>>, LookupError> {
        let (table, same_path) = self.under_reading_path(|path| {
            (
                stored_table(self.database, name, path),
                path == member.path.as_deref(),
            )
        });
        let (Some(table), true) = (table?, same_path) else {
            return Ok(None);
        };
        let stored: Vec<&'a DB::Column> = table.columns(self.database)?.collect();
        let mut returned = Vec::with_capacity(member.columns.len());
        for item in &select.projection {
            match item {
                SelectItem::Wildcard(_) => returned.extend(stored.iter().copied()),
                SelectItem::UnnamedExpr(expression)
                | SelectItem::ExprWithAlias {
                    expr: expression, ..
                } => {
                    let Some((ColumnDefinition::Base { column, .. }, binding)) =
                        scope.types.reference(expression)?
                    else {
                        return Ok(None);
                    };
                    let own = stored
                        .iter()
                        .copied()
                        .find(|stored| ptr::eq(*stored, column));
                    match own {
                        Some(own)
                            if binding
                                .entry()
                                .is_some_and(|entry| ptr::eq(entry.factor(), relation)) =>
                        {
                            returned.push(own);
                        }
                        _ => return Ok(None),
                    }
                }
                _ => return Ok(None),
            }
        }
        let facts = TableFacts::new(self.database, self.deployment);
        let mut rows = RowEqualities::new(&facts);
        let tested = rows.add(member.table);
        let read = rows.add(table);
        for (outer, own) in member.columns.iter().zip(&returned) {
            if !same_identity(self.database, *outer, *own)? {
                return Ok(None);
            }
            rows.equate(
                tested,
                &outer.stored_column_name(),
                read,
                &own.stored_column_name(),
            )?;
        }
        rows.close()?;
        let pairs = rows
            .shared_columns(read, tested)?
            .into_iter()
            .map(|(own, outer)| {
                (
                    own,
                    Expr::CompoundIdentifier(vec![
                        member.relation.clone(),
                        Ident::with_quote('"', outer.stored_column_name()),
                    ]),
                )
            })
            .collect();
        let columns = ColumnMap {
            factor: relation,
            pairs,
        };
        let filtered = match &select.selection {
            Some(filter) => self.implied(filter, &columns, scope)?,
            None => Expr::Value(Value::Boolean(true).into()),
        };
        if !no_inheritors(self.database, table)? {
            return Ok(Some(vec![filtered]));
        }
        Ok(Some(vec![columns.pairs.iter().fold(
            filtered,
            |left, (own, outer)| match own.generation_expression() {
                Some(value) if reads_no_column(value) => Expr::BinaryOp {
                    left: Box::new(left),
                    op: BinaryOperator::And,
                    right: Box::new(Expr::BinaryOp {
                        left: Box::new(outer.clone()),
                        op: BinaryOperator::Eq,
                        right: Box::new(Expr::Nested(Box::new(value.clone()))),
                    }),
                },
                _ => left,
            },
        )]))
    }

    /// `filter`, the `WHERE` of a `SELECT` whose `FROM` item `columns` maps,
    /// moved onto the tested row as [`Self::select_arm`] tells.
    fn implied(
        &self,
        filter: &Expr,
        columns: &ColumnMap<'_, 'a, DB>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Expr, LookupError> {
        Ok(match filter {
            Expr::Nested(inner) => self.implied(inner, columns, scope)?,
            Expr::BinaryOp {
                left,
                op: op @ (BinaryOperator::And | BinaryOperator::Or),
                right,
            } => Expr::BinaryOp {
                left: Box::new(self.implied(left, columns, scope)?),
                op: op.clone(),
                right: Box::new(self.implied(right, columns, scope)?),
            },
            _ if self.requires_within(filter, scope)? => Expr::Value(Value::Boolean(false).into()),
            _ => {
                let written = self.rewritten(filter, scope, Some(columns))?;
                if written.opaque {
                    Expr::Value(Value::Boolean(true).into())
                } else {
                    written.expression
                }
            }
        })
    }

    /// What `read` answers of the search path the function being read sets,
    /// `None` outside a function or for one setting no path.
    fn under_reading_path<T>(&self, read: impl FnOnce(Option<&[(Cow<'a, str>, bool)]>) -> T) -> T {
        let reading = self.reading.borrow();
        read(reading.last().and_then(|reading| reading.path.as_deref()))
    }

    /// `factor` naming the stored table it reads by its schema, so that a
    /// query outside the `WITH` items and the search path in reach reads the
    /// same table, with that table, or `None` when it reads anything else.
    /// The factor exposes its columns under `exposed` when set, and under
    /// its own alias otherwise.
    fn stored_factor(
        &self,
        factor: &TableFactor,
        exposed: Option<&Ident>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<Option<(TableFactor, &'a DB::Table)>, LookupError> {
        let TableFactor::Table {
            name,
            alias,
            args: None,
            with_hints,
            version,
            with_ordinality,
            partitions,
            json_path,
            sample,
            index_directives,
            inheritance,
        } = factor
        else {
            return Ok(None);
        };
        if scope.items.and_then(|items| items.read_by(name)).is_some() {
            return Ok(None);
        }
        let Some(table) =
            self.under_reading_path(|path| stored_table(self.database, name, path))?
        else {
            return Ok(None);
        };
        let qualified = ObjectName(
            table
                .stored_table_schema()
                .into_iter()
                .chain([table.stored_table_name()])
                .map(|part| ObjectNamePart::Identifier(Ident::with_quote('"', part)))
                .collect(),
        );
        if !stored_table(self.database, &qualified, None)?.is_some_and(|read| ptr::eq(read, table))
        {
            return Ok(None);
        }
        let alias = match exposed {
            Some(exposed) => Some(TableAlias {
                explicit: true,
                name: exposed.clone(),
                columns: Vec::new(),
                at: None,
            }),
            None => alias.clone(),
        };
        Ok(Some((
            TableFactor::Table {
                name: qualified,
                alias,
                args: None,
                with_hints: with_hints.clone(),
                version: version.clone(),
                with_ordinality: *with_ordinality,
                partitions: partitions.clone(),
                json_path: json_path.clone(),
                sample: sample.clone(),
                index_directives: index_directives.clone(),
                inheritance: *inheritance,
            },
            table,
        )))
    }

    /// `expression` as [`Rewrites`] reads it, moving the columns `columns`
    /// maps onto the tested row when set.
    fn rewritten(
        &self,
        expression: &Expr,
        scope: &Scope<'_, '_, 'a, DB>,
        columns: Option<&ColumnMap<'_, 'a, DB>>,
    ) -> Result<Rewritten, LookupError> {
        let mut rewrites = Rewrites {
            judge: self,
            scope,
            columns,
            depth: 0,
            visited: 0,
            found: Vec::new(),
            opaque: false,
        };
        if let ControlFlow::Break(error) = walk(expression, &mut rewrites) {
            return Err(error);
        }
        let mut written = expression.clone();
        if !rewrites.found.is_empty() {
            let _ = walk_mut(
                &mut written,
                &mut Rewriting {
                    found: rewrites.found,
                    visited: 0,
                },
            );
        }
        Ok(Rewritten {
            expression: written,
            opaque: rewrites.opaque,
        })
    }

    /// Whether the `WHERE` or the `ON` of an inner join requires a
    /// credential, so no row survives.
    fn filter_requires(
        &self,
        select: &Select,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        if let Some(selection) = &select.selection
            && self.requires_within(selection, scope)?
        {
            return Ok(true);
        }
        for table in &select.from {
            for join in &table.joins {
                if let JoinOperator::Join(JoinConstraint::On(condition))
                | JoinOperator::Inner(JoinConstraint::On(condition)) = &join.join_operator
                    && self.requires_within(condition, scope)?
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether one of a `SELECT`'s `FROM` items returns no row when every
    /// credential is `NULL`.
    fn reads_no_row(
        &self,
        select: &Select,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        for table in &select.from {
            if self.joined_returns_no_row(table, scope)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a `FROM` item returns no row when every credential is `NULL`,
    /// because it joins a relation returning none through joins that keep no
    /// row of an empty side.
    fn joined_returns_no_row(
        &self,
        table: &TableWithJoins,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        let mut empty = self.relation_returns_no_row(&table.relation, scope)?;
        for join in &table.joins {
            empty = match join.join_operator {
                JoinOperator::Join(_) | JoinOperator::Inner(_) | JoinOperator::CrossJoin(_) => {
                    empty || self.relation_returns_no_row(&join.relation, scope)?
                }
                JoinOperator::Left(_) | JoinOperator::LeftOuter(_) => empty,
                JoinOperator::Right(_) | JoinOperator::RightOuter(_) => {
                    self.relation_returns_no_row(&join.relation, scope)?
                }
                _ => false,
            };
        }
        Ok(empty)
    }

    /// Whether `factor` returns no row when every credential is `NULL`, as a
    /// derived table, a parenthesized join, a `WITH` item or a view whose
    /// query returns none does, or a call to helpers whose bodies return none.
    fn relation_returns_no_row(
        &self,
        factor: &TableFactor,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        match factor {
            TableFactor::Derived { subquery, .. } => self.subquery_requires(subquery, scope),
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => self.joined_returns_no_row(table_with_joins, scope),
            TableFactor::Table {
                name, args: None, ..
            } => {
                if let Some((item, body)) = scope.items.and_then(|items| items.read_by(name)) {
                    return self.defined_returns_no_row(
                        &item.query,
                        &Scope {
                            items: Some(&body),
                            types: scope.types,
                        },
                    );
                }
                let relation =
                    self.under_reading_path(|path| stored_relation(self.database, name, path))?;
                match relation {
                    Some(Relation::View(view)) => {
                        let definition = view.definition();
                        let types = ExpressionContext::new(
                            definition,
                            self.database,
                            IdentifierCase::Folded,
                        )?;
                        self.reading.borrow_mut().push(Reading {
                            function: None,
                            path: None,
                            passed: Passed::default(),
                        });
                        let requires = self.defined_returns_no_row(
                            definition,
                            &Scope {
                                items: None,
                                types: &types,
                            },
                        );
                        self.reading.borrow_mut().pop();
                        requires
                    }
                    _ => Ok(false),
                }
            }
            TableFactor::Table {
                args:
                    Some(TableFunctionArgs {
                        args: arguments, ..
                    }),
                ..
            }
            | TableFactor::Function {
                args: arguments, ..
            } => {
                let passed = self.passed(arguments, scope)?;
                WrittenCall::relation(factor)
                    .map_or(Ok(false), |call| self.call_returns_no_row(call, &passed))
            }
            _ => Ok(false),
        }
    }

    /// Whether the query defining a `WITH` item or a view returns no row
    /// when every credential is `NULL`.
    ///
    /// A query read inside itself counts as returning none, which judges a
    /// recursive item by its non-recursive term, since PostgreSQL feeds the
    /// recursive term only the rows the non-recursive term returns.
    fn defined_returns_no_row(
        &self,
        query: &Query,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        if self
            .judging
            .borrow()
            .iter()
            .any(|judged| ptr::eq(*judged, query))
        {
            return Ok(true);
        }
        self.judging.borrow_mut().push(query);
        let requires = self.subquery_requires(query, scope);
        self.judging.borrow_mut().pop();
        requires
    }

    /// Whether the query can return a row though its filter removes every
    /// input row, which an aggregating query does when its grouping sets
    /// include the empty one and its `HAVING` can pass. A query without
    /// `GROUP BY` groups by the empty set alone, and aggregates when it has a
    /// `HAVING` or calls an aggregate in its projection, its `DISTINCT ON`,
    /// its named windows or its `ORDER BY`, here `order_by`.
    ///
    /// A call without `OVER` counts as an aggregate when a function it may
    /// reach is one, or when it reaches no known function, unless the call
    /// is a declared credential.
    fn may_yield_row_from_no_input(
        &self,
        select: &Select,
        order_by: Option<&OrderBy>,
        scope: &Scope<'_, '_, 'a, DB>,
    ) -> Result<bool, LookupError> {
        let grouping = match &select.group_by {
            GroupByExpr::Expressions(grouping, _) if grouping.iter().all(may_group_by_nothing) => {
                grouping
            }
            _ => return Ok(false),
        };
        if let Some(having) = &select.having {
            return Ok(!self.requires_within(having, scope)?);
        }
        if !grouping.is_empty() {
            return Ok(true);
        }
        let mut finder = AggregateCall {
            judge: self,
            depth: 0,
        };
        let projected = select.projection.iter().filter_map(|item| match item {
            SelectItem::UnnamedExpr(expression)
            | SelectItem::ExprWithAlias {
                expr: expression, ..
            } => Some(expression),
            _ => None,
        });
        let distinct_on = match &select.distinct {
            Some(Distinct::On(expressions)) => expressions.as_slice(),
            _ => &[],
        };
        let mut found = projected
            .chain(distinct_on)
            .try_for_each(|expression| walk(expression, &mut finder));
        if found.is_continue() {
            found = walk(&select.named_window, &mut finder);
        }
        if found.is_continue()
            && let Some(order_by) = order_by
        {
            found = walk(order_by, &mut finder);
        }
        match found {
            ControlFlow::Break(outcome) => outcome.map(|()| true),
            ControlFlow::Continue(()) => Ok(false),
        }
    }
}

/// Whether a `GROUP BY` item can add no column to a grouping set, as `()`,
/// `ROLLUP`, `CUBE` and a `GROUPING SETS` listing such a set can.
fn may_group_by_nothing(item: &Expr) -> bool {
    match item {
        Expr::Tuple(columns) => columns.is_empty(),
        Expr::Rollup(_) | Expr::Cube(_) => true,
        Expr::GroupingSets(sets) => sets.iter().any(|set| set.iter().all(may_group_by_nothing)),
        _ => false,
    }
}

/// Stops at a nested query.
struct NestedQuery;

impl Visitor for NestedQuery {
    type Break = ();

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        ControlFlow::Break(())
    }
}

/// The value each `RETURN` of a PL/pgSQL body returns, `None` once a
/// `RETURN` returns none.
struct Returned(Option<Vec<Query>>);

impl FlowVisitor for Returned {
    type State = Untracked;

    fn step(&mut self, node: &Node, _state: &mut Untracked) {
        let NodeKind::Return { value } = &node.kind else {
            return;
        };
        match (value, &mut self.0) {
            (Some(value), Some(values)) => values.push(Query::clone(value)),
            _ => self.0 = None,
        }
    }
}

/// Whether a wildcard with `options` returns its columns unrenamed and
/// unchanged.
fn keeps_columns(options: &WildcardAdditionalOptions) -> bool {
    options.opt_rename.is_none() && options.opt_replace.is_none() && options.opt_alias.is_none()
}

/// The name a `FROM` item reading `name` as `alias` exposes its columns
/// under, `None` for a name whose last part is not an identifier.
fn exposed_name(name: &ObjectName, alias: Option<&TableAlias>) -> Option<Ident> {
    match alias {
        Some(alias) => Some(alias.name.clone()),
        None => name.0.last()?.as_ident().cloned(),
    }
}

/// Stops at a nested query, an unqualified name, or a name qualified by
/// one of `dropped`, in the query [`CredentialJudge::checks_refuse_filter`]
/// writes, where any of them may read a relation that query leaves out or
/// one whose columns it widens.
struct StrayRead<'d> {
    dropped: &'d [Ident],
    depth: usize,
}

impl Visitor for StrayRead<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        self.depth += 1;
        if self.depth > 1 {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        match expression {
            Expr::Identifier(_) => ControlFlow::Break(()),
            Expr::CompoundIdentifier(parts)
                if parts.split_last().is_some_and(|(_, qualifiers)| {
                    qualifiers
                        .iter()
                        .any(|qualifier| self.dropped.iter().any(|name| same_name(qualifier, name)))
                }) =>
            {
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        }
    }
}

/// Finds an aggregate call in the clauses of one query level, outside
/// nested subqueries.
struct AggregateCall<'j, 'a, DB: DatabaseLike> {
    judge: &'j CredentialJudge<'a, DB>,
    depth: usize,
}

impl<DB: DatabaseLike> Visitor for AggregateCall<'_, '_, DB> {
    type Break = Result<(), LookupError>;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        let Expr::Function(call) = expression else {
            return ControlFlow::Continue(());
        };
        if self.depth != 0 || call.over.is_some() || self.judge.deployment.is_credential(expression)
        {
            return ControlFlow::Continue(());
        }
        match self.judge.may_aggregate(call) {
            Ok(false) => ControlFlow::Continue(()),
            outcome => ControlFlow::Break(outcome.map(drop)),
        }
    }
}

impl<DB: DatabaseLike> CredentialJudge<'_, DB> {
    /// Whether a call may run an aggregate: a function it reaches is one, or
    /// it reaches no known function.
    fn may_aggregate(&self, call: &Function) -> Result<bool, LookupError> {
        may_aggregate(self.database, self.reached(call)?)
    }
}

/// The query's single `SELECT`, when it has no set operation.
fn single_select(query: &Query) -> Option<&Select> {
    match query.body.as_ref() {
        SetExpr::Select(select) => Some(select),
        _ => None,
    }
}

/// Whether `select` returns every column of the `WITH` item `item`, in
/// order, from its `FROM` item reading the item under `alias`, through a
/// wildcard or a reference to each column by the name the alias gives it.
fn returns_columns(select: &Select, alias: Option<&TableAlias>, item: &Cte) -> bool {
    let exposed = alias.map_or(&item.alias.name, |alias| &alias.name);
    let mut columns = item_columns(item);
    for (column, renamed) in columns
        .iter_mut()
        .zip(alias.into_iter().flat_map(|alias| &alias.columns))
    {
        *column = Some(&renamed.name);
    }
    match select.projection.as_slice() {
        [SelectItem::Wildcard(_)] => true,
        projection => {
            projection.len() == columns.len()
                && projection
                    .iter()
                    .zip(&columns)
                    .all(|(output, column)| reads_column(output, *column, exposed))
        }
    }
}

/// Whether `output` returns the column named `column` of the `FROM` item
/// exposed as `exposed`, unqualified or qualified by that name.
fn reads_column(output: &SelectItem, column: Option<&Ident>, exposed: &Ident) -> bool {
    column
        .zip(output_expression(output))
        .is_some_and(|(column, expression)| match unnested(expression) {
            Expr::Identifier(read) => same_name(read, column),
            Expr::CompoundIdentifier(parts) => matches!(
                parts.as_slice(),
                [table, read] if same_name(table, exposed) && same_name(read, column)
            ),
            _ => false,
        })
}

/// Whether `expression` reads no column.
fn reads_no_column(expression: &Expr) -> bool {
    walk_expressions(expression, |read| match read {
        Expr::Identifier(_) | Expr::CompoundIdentifier(_) => ControlFlow::Break(()),
        _ => ControlFlow::Continue(()),
    })
    .is_continue()
}

/// The arguments of `call` when PostgreSQL's grammar reads it as the
/// expression `keyword`, which it does for a bare unquoted name such as
/// `coalesce` or `nullif`, rather than as a call to a function. `None` when
/// an argument is no plain expression, as a whole row `t.*` is.
fn keyword_arguments<'c>(
    call: &'c Function,
    keyword: &str,
) -> Option<impl Iterator<Item = &'c Expr>> {
    let FunctionArguments::List(list) = &call.args else {
        return None;
    };
    let readable = |argument: &'c FunctionArg| match argument {
        FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) => Some(argument),
        _ => None,
    };
    (calls_builtin(call, keyword, Engine::PostgreSql)
        && list
            .args
            .iter()
            .all(|argument| readable(argument).is_some()))
    .then(|| list.args.iter().filter_map(readable))
}

/// The name PostgreSQL stores for `name`, folded to lowercase unless
/// quoted.
fn folded(name: &Ident) -> Cow<'_, str> {
    match name.quote_style {
        Some(_) => Cow::Borrowed(&name.value),
        None => Cow::Owned(name.value.to_lowercase()),
    }
}

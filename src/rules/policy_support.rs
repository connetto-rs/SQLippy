//! Facts about row-level security policies shared by the policy rules.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use sqlparser_expr_eval::{
    predicate::{conjuncts, is_column_reference, keeps_existence},
    syntax::unnest,
};
use std::{borrow::Cow, collections::BTreeSet, mem, ops::ControlFlow, ptr};

use sql_traits::{
    errors::LookupError,
    structs::{
        ActingRole, ColumnDefinition, ColumnDefinitionScope, ColumnScope, ExpressionContext,
        ExpressionScope, ExpressionTruth, FunctionKind, IdentifierCase, Operand,
        OperatorResolution, Outcomes, PolicyExpression, Raising, RowGate, SelectedOperator,
        WrittenCall,
    },
    traits::{
        ColumnLike, DataTypeLike, DatabaseLike, FunctionLike, OperatorLike, PolicyLike, Relation,
        RoleLike, RoleMembershipLike, TableLike, ViewLike,
    },
    utils::identifier_resolution::normalize_identifier,
    utils::walk::walk,
};
use sqlparser::{
    ast::{
        BinaryOperator, CreatePolicyCommand, Expr, FunctionArguments, FunctionSecurity,
        GroupByExpr, ObjectName, Owner, Query, Select, SetExpr, Statement, TableFactor, Visitor,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::rules::{
    authority_support::is_literal,
    cte_support::{WithScopes, stored_relation, view_column_names},
    statement_support::OwnLevel,
    volatility_support::runs_volatile,
    walk_support::holds_subquery,
};
use crate::{deployment::Deployment, error::PolicyClause};

/// Statement command whose policies PostgreSQL applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    Select,
    Insert,
    Update,
    Delete,
}

impl Command {
    pub(crate) const ALL: [Self; 4] = [Self::Select, Self::Insert, Self::Update, Self::Delete];

    /// Returns whether a policy declared `FOR command` applies to `self`.
    pub(crate) fn covered_by(self, command: CreatePolicyCommand) -> bool {
        matches!(
            (command, self),
            (CreatePolicyCommand::All, _)
                | (CreatePolicyCommand::Select, Self::Select)
                | (CreatePolicyCommand::Insert, Self::Insert)
                | (CreatePolicyCommand::Update, Self::Update)
                | (CreatePolicyCommand::Delete, Self::Delete)
        )
    }
}

/// Stage of a command at which a policy expression is evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Existing rows are filtered.
    Filter,
    /// New rows are checked.
    Check,
}

/// One expression PostgreSQL evaluates for a policy and a command.
pub(crate) struct Applied<'db> {
    pub(crate) stage: Stage,
    pub(crate) clause: PolicyClause,
    pub(crate) expression: &'db Expr,
}

/// Expressions of `policy` PostgreSQL evaluates for `command`, following
/// "Policies Applied by Command Type" in the `CREATE POLICY` documentation.
pub(crate) fn applied<'db, DB: DatabaseLike>(
    database: &'db DB,
    policy: &'db DB::Policy,
    command: Command,
) -> Result<Vec<Applied<'db>>, LookupError> {
    let using = policy.using_expression(database)?;
    let check = policy.check_expression(database)?;
    let filter = using.map(|expression| Applied {
        stage: Stage::Filter,
        clause: PolicyClause::Using,
        expression,
    });
    let new_rows = match check {
        Some(expression) => Some(Applied {
            stage: Stage::Check,
            clause: PolicyClause::WithCheck,
            expression,
        }),
        None => using.map(|expression| Applied {
            stage: Stage::Check,
            clause: PolicyClause::Using,
            expression,
        }),
    };
    match command {
        Command::Select | Command::Delete => Ok(filter.into_iter().collect()),
        Command::Insert => Ok(new_rows.into_iter().collect()),
        Command::Update => Ok(filter.into_iter().chain(new_rows).collect()),
    }
}

/// The `USING` and `WITH CHECK` clauses of `policy`, each for a walk of the
/// relations, subqueries and calls it holds, stored when every literal of it
/// could be read and written when one could not.
pub(crate) fn walked_clauses<'db, DB: DatabaseLike>(
    database: &'db DB,
    policy: &'db DB::Policy,
) -> Result<[(PolicyClause, Option<&'db Expr>); 2], LookupError> {
    Ok([
        (
            PolicyClause::Using,
            policy
                .using_clause(database)?
                .as_ref()
                .map(PolicyExpression::expression),
        ),
        (
            PolicyClause::WithCheck,
            policy
                .check_clause(database)?
                .as_ref()
                .map(PolicyExpression::expression),
        ),
    ])
}

/// Normalized name of a policy role.
pub(crate) fn owner_name(owner: &Owner) -> String {
    match owner {
        Owner::Ident(ident) => {
            normalize_identifier(&ident.value, ident.quote_style.is_some()).into_owned()
        }
        Owner::CurrentRole => "CURRENT_ROLE".to_owned(),
        Owner::CurrentUser => "CURRENT_USER".to_owned(),
        Owner::SessionUser => "SESSION_USER".to_owned(),
    }
}

/// Normalized roles a policy applies to, or `None` for `PUBLIC`.
pub(crate) fn policy_roles<DB: DatabaseLike>(
    database: &DB,
    policy: &DB::Policy,
) -> Option<Vec<String>> {
    (!policy.applies_to_public()).then(|| policy.roles(database).map(owner_name).collect())
}

/// Roles whose privileges `role` holds, itself included, following the
/// memberships granted with the `INHERIT` option.
pub(crate) fn held_roles<DB: DatabaseLike>(database: &DB, role: &DB::Role) -> BTreeSet<String> {
    let mut held = BTreeSet::from([role.stored_name().into_owned()]);
    let mut frontier = vec![role];
    while let Some(member) = frontier.pop() {
        for membership in member.memberships(database) {
            if membership.inherit_option()
                && held.insert(membership.stored_role_name().into_owned())
                && let Some(parent) = membership.role(database)
            {
                frontier.push(parent);
            }
        }
    }
    held
}

/// Roles whose privileges the named role holds, or the name alone when the
/// schema does not declare it.
pub(crate) fn held_by_name<DB: DatabaseLike>(database: &DB, role: &str) -> BTreeSet<String> {
    database.role(role).map_or_else(
        || BTreeSet::from([role.to_owned()]),
        |role| held_roles(database, role),
    )
}

/// Whether a policy reaches a caller acting as `role`, or as a role no policy
/// names when `role` is `None`.
pub(crate) fn reaches<DB: DatabaseLike>(
    database: &DB,
    policy: &DB::Policy,
    role: Option<&str>,
) -> bool {
    match (policy_roles(database, policy), role) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(names), Some(role)) => {
            let held = held_by_name(database, role);
            names.iter().any(|name| held.contains(name))
        }
    }
}

/// The callers worth telling `policies` apart for: each role one of them
/// names, then `None` for a caller acting as a role none of them names.
pub(crate) fn policy_callers<'p, DB: DatabaseLike + 'p>(
    database: &DB,
    policies: impl IntoIterator<Item = &'p DB::Policy>,
) -> Vec<Option<String>> {
    let mut callers: Vec<Option<String>> = policies
        .into_iter()
        .filter_map(|policy| policy_roles(database, policy))
        .flatten()
        .map(Some)
        .collect();
    callers.push(None);
    callers
}

/// The roles each anonymous caller holds: one set per declared anonymous
/// role, with the roles it inherits, and an empty set for a caller holding
/// only `PUBLIC`.
pub(crate) fn anonymous_callers<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
) -> Vec<BTreeSet<String>> {
    deployment
        .anonymous_roles()
        .map(|role| held_by_name(database, role))
        .chain([BTreeSet::new()])
        .collect()
}

/// The client roles of `deployment` the schema declares, its app roles then
/// its anonymous roles, each with the name a message gives it, followed by
/// `PUBLIC` as `None`.
pub(crate) fn client_roles<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
) -> Vec<(String, Option<&'db DB::Role>)> {
    let mut roles: Vec<(String, Option<&DB::Role>)> = deployment
        .app_roles()
        .chain(deployment.anonymous_roles())
        .filter_map(|name| {
            database
                .role(name)
                .map(|role| (format!("'{name}'"), Some(role)))
        })
        .collect();
    roles.push(("PUBLIC".to_owned(), None));
    roles
}

/// The acting role for a declared role, or `PUBLIC` for `None`.
pub(crate) fn acting<R>(role: Option<&R>) -> ActingRole<'_, R> {
    role.map_or(ActingRole::Public, ActingRole::Declared)
}

/// Whether `policy` applies to a caller holding the roles `held`.
pub(crate) fn applies_to<DB: DatabaseLike>(
    database: &DB,
    policy: &DB::Policy,
    held: &BTreeSet<String>,
) -> bool {
    policy_roles(database, policy).is_none_or(|roles| roles.iter().any(|role| held.contains(role)))
}

/// Returns whether a policy for `deciding` roles applies to every role of
/// `policy`, either role list being `None` for `PUBLIC`.
pub(crate) fn covers<DB: DatabaseLike>(
    database: &DB,
    deciding: Option<&[String]>,
    policy: Option<&[String]>,
) -> bool {
    match (deciding, policy) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(deciding), Some(policy)) => policy.iter().all(|role| {
            held_by_name(database, role)
                .iter()
                .any(|held| deciding.contains(held))
        }),
    }
}

/// The statement of a body of statements, when it is one.
fn single_statement(mut statements: Vec<Statement>) -> Option<Statement> {
    match (statements.pop(), statements.is_empty()) {
        (Some(statement), true) => Some(statement),
        _ => None,
    }
}

/// Whether `function` sets no configuration parameter besides
/// `search_path`.
pub(crate) fn sets_only_search_path<F: FunctionLike>(function: &F) -> bool {
    function.configuration_parameters().iter().all(|parameter| {
        parameter
            .name
            .to_string()
            .eq_ignore_ascii_case("search_path")
    })
}

/// The statements a `LANGUAGE sql` function runs in order, written as a
/// string or as a `BEGIN ATOMIC` block, when its body parses.
pub(crate) fn sql_statements_body<'f, F: FunctionLike>(
    database: &F::DB,
    function: &'f F,
) -> Result<Option<Cow<'f, [Statement]>>, LookupError> {
    if function
        .stored_language()
        .is_some_and(|language| language != "sql")
    {
        return Ok(None);
    }
    if let Some(body) = function.body() {
        return Ok(Parser::parse_sql(&PostgreSqlDialect {}, body)
            .ok()
            .map(Cow::Owned));
    }
    function.atomic_statements(database)
}

/// The statement a `LANGUAGE sql` function runs, when its body is one
/// statement written as a string or as a `BEGIN ATOMIC` block.
pub(crate) fn sql_statement_body<'f, F: FunctionLike>(
    database: &F::DB,
    function: &'f F,
) -> Result<Option<Cow<'f, Statement>>, LookupError> {
    Ok(match sql_statements_body(database, function)? {
        Some(Cow::Borrowed([statement])) => Some(Cow::Borrowed(statement)),
        Some(Cow::Owned(statements)) => single_statement(statements).map(Cow::Owned),
        _ => None,
    })
}

/// The query a `LANGUAGE sql` function runs, when its body is one query
/// written as a string or as a `BEGIN ATOMIC` block.
pub(crate) fn sql_query_body<'f, F: FunctionLike>(
    database: &F::DB,
    function: &'f F,
) -> Result<Option<Cow<'f, Query>>, LookupError> {
    Ok(match sql_statement_body(database, function)? {
        Some(Cow::Borrowed(Statement::Query(query))) => Some(Cow::Borrowed(query.as_ref())),
        Some(Cow::Owned(Statement::Query(query))) => Some(Cow::Owned(*query)),
        _ => None,
    })
}

/// The query a set-returning `LANGUAGE sql` function runs, when its body is
/// one query.
pub(crate) fn sql_set_body<'f, F: FunctionLike>(
    database: &F::DB,
    function: &'f F,
) -> Result<Option<Cow<'f, Query>>, LookupError> {
    if !function.returns_set() {
        return Ok(None);
    }
    sql_query_body(database, function)
}

/// Whether the expression holds a sublink or a call with arguments.
pub(crate) fn holds_sublink_or_call(expression: &Expr) -> bool {
    struct Found;
    impl Visitor for Found {
        type Break = ();
        fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
            ControlFlow::Break(())
        }
        fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
            match expression {
                Expr::Function(call) if !matches!(call.args, FunctionArguments::None) => {
                    ControlFlow::Break(())
                }
                _ => ControlFlow::Continue(()),
            }
        }
    }
    walk(expression, &mut Found).is_break()
}

/// Finds a column reference to the policy's table, or to one of its columns,
/// outside sublinks or anywhere in a sublink, its `WITH` items and nested
/// sublinks included, that the sublink's own relations do not resolve.
struct RowReferences<'db, DB: DatabaseLike> {
    database: &'db DB,
    table: ColumnScope<'db, 'db, DB>,
    column: Option<&'db DB::Column>,
    depth: usize,
}

impl<'db, DB: DatabaseLike> RowReferences<'db, DB> {
    /// References to `table`, to `column` alone when given.
    fn new(database: &'db DB, table: &'db DB::Table, column: Option<&'db DB::Column>) -> Self {
        Self {
            database,
            table: ColumnScope::for_table(table, database, IdentifierCase::Folded),
            column,
            depth: 0,
        }
    }

    fn reads_table(&self, expression: &Expr) -> Result<bool, LookupError> {
        Ok(self
            .table
            .resolve_column_definition(expression)?
            .is_some_and(|definition| {
                self.column.is_none_or(|wanted| {
                    matches!(definition, ColumnDefinition::Base { column, .. } if column == wanted)
                })
            }))
    }

    /// Whether the sublink `query`, whose relations `local` resolves, reads
    /// the row.
    fn sublink_reads(
        &self,
        query: &Query,
        local: &ColumnScope<'_, 'db, DB>,
    ) -> Result<bool, LookupError> {
        self.reads_from(query, local, Vec::new())
    }

    /// Whether `node`, standing in `scopes` of the sublink `local` resolves,
    /// reads the row.
    fn reads_from<'query, 'scope, V: Walk + ?Sized>(
        &self,
        node: &V,
        local: &'scope ColumnScope<'query, 'db, DB>,
        scopes: Vec<Option<ColumnDefinitionScope<'scope, 'query, 'db, DB>>>,
    ) -> Result<bool, LookupError> {
        found(walk(
            node,
            &mut SublinkReferences {
                outer: self,
                local,
                scopes,
            },
        ))
    }
}

/// References anywhere in one sublink, each resolved in the `SELECT` holding
/// it, so a `WITH` item or a nested sublink reading the checked row counts.
struct SublinkReferences<'outer, 'db, 'query, 'scope, DB: DatabaseLike> {
    outer: &'outer RowReferences<'db, DB>,
    local: &'scope ColumnScope<'query, 'db, DB>,
    /// One entry per query and per `SELECT` the walk stands in, innermost
    /// last, `None` for a query's own clauses or a `SELECT` without a scope.
    scopes: Vec<Option<ColumnDefinitionScope<'scope, 'query, 'db, DB>>>,
}

impl<DB: DatabaseLike> Visitor for SublinkReferences<'_, '_, '_, '_, DB> {
    type Break = Result<(), LookupError>;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.push(None);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        self.scopes.push(self.local.scope_for_select(select));
        ControlFlow::Continue(())
    }

    fn post_visit_select(&mut self, _select: &Select) -> ControlFlow<Self::Break> {
        self.scopes.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if !is_column_reference(expression) {
            return ControlFlow::Continue(());
        }
        let local = match self.scopes.as_slice() {
            [.., Some(select)] => select.resolve_column_definition(expression),
            [None] => self.local.resolve_column_definition(expression),
            _ => return ControlFlow::Continue(()),
        };
        decide(local.and_then(|local| match local {
            Some(_) => Ok(false),
            None => self.outer.reads_table(expression),
        }))
    }
}

/// Stops the traversal on a row reference or a lookup failure.
fn decide(reads_row: Result<bool, LookupError>) -> ControlFlow<Result<(), LookupError>> {
    match reads_row {
        Ok(false) => ControlFlow::Continue(()),
        Ok(true) => ControlFlow::Break(Ok(())),
        Err(error) => ControlFlow::Break(Err(error)),
    }
}

/// Whether a traversal [`decide`] steers met a row reference.
fn found(outcome: ControlFlow<Result<(), LookupError>>) -> Result<bool, LookupError> {
    match outcome {
        ControlFlow::Continue(()) => Ok(false),
        ControlFlow::Break(outcome) => outcome.map(|()| true),
    }
}

impl<DB: DatabaseLike> Visitor for RowReferences<'_, DB> {
    type Break = Result<(), LookupError>;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.depth += 1;
        if self.depth > 1 {
            return ControlFlow::Continue(());
        }
        decide(
            ColumnScope::from_query(query, self.database, IdentifierCase::Folded)
                .and_then(|local| self.sublink_reads(query, &local)),
        )
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.depth != 0 || !is_column_reference(expression) {
            return ControlFlow::Continue(());
        }
        decide(self.reads_table(expression))
    }
}

/// Calls `found` with each outermost sublink of a policy expression PostgreSQL
/// runs again for each row checked.
struct PerRowSublinks<'e, 'db, DB: DatabaseLike, F> {
    references: RowReferences<'db, DB>,
    table: &'db DB::Table,
    /// The policy expression.
    root: &'e Expr,
    depth: usize,
    /// The sublink of the last `EXISTS` met.
    tested: *const Query,
    found: F,
}

impl<'db, DB: DatabaseLike, F> PerRowSublinks<'_, 'db, DB, F> {
    fn runs_per_row(&self, query: &Query) -> Result<bool, LookupError> {
        let local =
            ColumnScope::from_query(query, self.references.database, IdentifierCase::Folded)?;
        Ok(self.references.sublink_reads(query, &local)?
            && !(ptr::eq(self.tested, query) && self.runs_once(query, &local)?))
    }

    /// Whether PostgreSQL can run `query`, the sublink of an `EXISTS`, once
    /// for all rows, as `simplify_EXISTS_query` and `convert_EXISTS_to_ANY`
    /// of its planner decide. It drops the select list, `GROUP BY`,
    /// `DISTINCT` and `ORDER BY`, and hashes the values the `WHERE` equates
    /// with the row, when nothing else reads the row.
    fn runs_once<'query>(
        &self,
        query: &'query Query,
        local: &ColumnScope<'query, 'db, DB>,
    ) -> Result<bool, LookupError> {
        let body = match query.body.as_ref() {
            SetExpr::Select(select) => local.scope_for_select(select).zip(Some(select)),
            _ => None,
        };
        let Some((scope, select)) = body else {
            return Ok(false);
        };
        if !self.keeps_only_existence(query, select)?
            || self.references.reads_from(&query.with, local, vec![None])?
            || self
                .references
                .reads_from(&select.from, local, vec![Some(scope)])?
        {
            return Ok(false);
        }
        let Some(selection) = &select.selection else {
            return Ok(true);
        };
        let context = ExpressionContext::for_expression(
            self.root,
            &ExpressionScope::Table(self.table),
            self.references.database,
            IdentifierCase::Folded,
        )?;
        if runs_volatile(&context, selection)? {
            return Ok(false);
        }
        let reads_row = |expression: &Expr| {
            self.references
                .reads_from(expression, local, vec![Some(scope)])
        };
        for conjunct in conjuncts(selection) {
            if reads_row(conjunct)? && !self.hashes(&context, &scope, conjunct, &reads_row)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether `query`, whose body is `select`, returns a row exactly when its
    /// `FROM` and `WHERE` do, as PostgreSQL proves it. A `FETCH` and a call of
    /// an unknown function count as changing that.
    fn keeps_only_existence(&self, query: &Query, select: &Select) -> Result<bool, LookupError> {
        let plain_groups = matches!(
            &select.group_by,
            GroupByExpr::Expressions(keys, modifiers)
                if modifiers.is_empty()
                    && !keys.iter().any(|key| {
                        matches!(
                            key,
                            Expr::GroupingSets(_) | Expr::Cube(_) | Expr::Rollup(_) | Expr::Tuple(_)
                        )
                    })
        );
        if !plain_groups
            || select.having.is_some()
            || !keeps_existence(query)
            || query.fetch.is_some()
            || !query.locks.is_empty()
        {
            return Ok(false);
        }
        let database = self.references.database;
        let mut row_wise = true;
        let mut calls = OwnLevel::new(|expression: &Expr| {
            if let Expr::Function(call) = expression {
                let reached: Vec<_> = database
                    .functions_reached_by(call, IdentifierCase::Folded)?
                    .collect();
                row_wise &= call.over.is_none()
                    && !reached.iter().any(|function| function.returns_set())
                    && !may_aggregate(database, reached)?;
            }
            Ok(())
        });
        calls.over(&select.projection)?;
        calls.over(&query.order_by)?;
        Ok(row_wise)
    }

    /// Whether `conjunct` only equates values of the row with values of the
    /// sublink through operators PostgreSQL hashes.
    fn hashes(
        &self,
        context: &ExpressionContext<'_, '_, DB>,
        scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
        conjunct: &Expr,
        reads_row: &dyn Fn(&Expr) -> Result<bool, LookupError>,
    ) -> Result<bool, LookupError> {
        if !matches!(unnest(conjunct), Expr::BinaryOp { .. }) {
            return Ok(false);
        }
        let Some(applications) = context.operators(conjunct)? else {
            return Ok(false);
        };
        for application in &applications {
            if let (Some(left), Operand::Node(right), OperatorResolution::Selected(selected)) = (
                application.left(),
                application.right(),
                application.resolution(),
            ) && self.hashes_operands(context, scope, selected, left, right, reads_row)?
            {
                continue;
            }
            return Ok(false);
        }
        Ok(true)
    }

    /// Whether `left` and `right`, which `selected` compares, leave the row
    /// unread, or PostgreSQL can hash the one that reads it against the other.
    fn hashes_operands(
        &self,
        context: &ExpressionContext<'_, '_, DB>,
        scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
        selected: &SelectedOperator<'_, DB>,
        left: &Expr,
        right: &Expr,
        reads_row: &dyn Fn(&Expr) -> Result<bool, LookupError>,
    ) -> Result<bool, LookupError> {
        let (row, other) = match (reads_row(left)?, reads_row(right)?) {
            (true, false) => (left, right),
            (false, true) => (right, left),
            (reads, _) => return Ok(!reads),
        };
        // PostgreSQL folds `flag = true` to `flag`, which equates nothing.
        let folded = selected.right().target().name() == "bool" && is_literal(other);
        Ok(!folded
            && selected.operator().can_hash()
            && !self.compares_unhashable(context, row)?
            && !self.compares_unhashable(context, other)?
            && !holds_subquery(row)
            && !reads_scope(scope, row)?)
    }

    /// Whether `operand` is a column of a type whose equality PostgreSQL
    /// cannot hash, as an array of `money`, whose operator hashes other
    /// arrays.
    fn compares_unhashable(
        &self,
        context: &ExpressionContext<'_, '_, DB>,
        operand: &Expr,
    ) -> Result<bool, LookupError> {
        let database = self.references.database;
        Ok(context
            .reference(unnest(operand))?
            .is_some_and(|(definition, _)| {
                matches!(definition, ColumnDefinition::Base { column, .. }
                    if column.data_type(database).hashes_equality(database) == Some(false))
            }))
    }
}

/// Whether `expression` reads a column `scope` resolves, outside sublinks.
fn reads_scope<DB: DatabaseLike>(
    scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
    expression: &Expr,
) -> Result<bool, LookupError> {
    let mut reads = false;
    OwnLevel::new(|expression: &Expr| {
        reads |= is_column_reference(expression)
            && scope.resolve_column_definition(expression)?.is_some();
        Ok(())
    })
    .over(expression)?;
    Ok(reads)
}

impl<DB: DatabaseLike, F: FnMut(&Query) -> Result<(), LookupError>> Visitor
    for PerRowSublinks<'_, '_, DB, F>
{
    type Break = LookupError;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.depth += 1;
        if self.depth > 1 {
            return ControlFlow::Continue(());
        }
        self.runs_per_row(query)
            .and_then(|per_row| if per_row { (self.found)(query) } else { Ok(()) })
            .map_or_else(ControlFlow::Break, ControlFlow::Continue)
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Exists { subquery, .. } = expression {
            self.tested = ptr::from_ref(subquery.as_ref());
        }
        ControlFlow::Continue(())
    }
}

/// Whether a call that reaches the functions `reached` may run an aggregate:
/// one of them is an aggregate, or it reaches no known function.
///
/// # Errors
///
/// Returns the first lookup failure of a function's kind.
pub(crate) fn may_aggregate<'db, DB: DatabaseLike>(
    database: &DB,
    reached: impl IntoIterator<Item = &'db DB::Function>,
) -> Result<bool, LookupError>
where
    DB::Function: 'db,
{
    let mut known = false;
    for function in reached {
        known = true;
        if function.kind(database)? == FunctionKind::Aggregate {
            return Ok(true);
        }
    }
    Ok(!known)
}

/// The operand pairs the equality `conjunct` equates, one for `left =
/// right` and one per field for a row-value equality `(l1, ..., ln) = (r1,
/// ..., rn)`, which holds exactly when every pair of fields is equal.
/// Empty for any other conjunct.
pub(crate) fn equated(conjunct: &Expr) -> Vec<(&Expr, &Expr)> {
    let mut pairs = Vec::new();
    push_equated(conjunct, &mut pairs);
    pairs
}

/// Appends the operand pairs [`equated`] reads from `conjunct`, returning
/// whether it is an equality.
fn push_equated<'e>(conjunct: &'e Expr, pairs: &mut Vec<(&'e Expr, &'e Expr)>) -> bool {
    let Expr::BinaryOp {
        left,
        op: BinaryOperator::Eq,
        right,
    } = unnest(conjunct)
    else {
        return false;
    };
    fields(left, right, pairs);
    true
}

/// Appends the pairs of fields comparing `left` with `right` compares,
/// through rows of rows.
fn fields<'e>(left: &'e Expr, right: &'e Expr, pairs: &mut Vec<(&'e Expr, &'e Expr)>) {
    match (unnest(left), unnest(right)) {
        (Expr::Tuple(lefts), Expr::Tuple(rights)) if lefts.len() == rights.len() => {
            for (left, right) in lefts.iter().zip(rights) {
                fields(left, right, pairs);
            }
        }
        _ => pairs.push((left, right)),
    }
}

/// The pairs of fields comparing `left` with `right` compares, one per field
/// for rows of equal width, through rows of rows, and the operands
/// themselves otherwise.
pub(crate) fn compared_fields<'e>(left: &'e Expr, right: &'e Expr) -> Vec<(&'e Expr, &'e Expr)> {
    let mut pairs = Vec::new();
    fields(left, right, &mut pairs);
    pairs
}

/// The operand pairs the equalities of the `AND` chain of an expression
/// equate, as [`equated`] reads each conjunct.
pub(crate) fn equalities(expression: &Expr) -> Vec<(&Expr, &Expr)> {
    let mut pairs = Vec::new();
    for conjunct in conjuncts(expression) {
        push_equated(conjunct, &mut pairs);
    }
    pairs
}

/// The operand pairs the `AND` chain of an expression equates, as
/// [`equated`] reads each conjunct, or `None` when one of its conjuncts is
/// not an equality.
pub(crate) fn only_equalities(expression: &Expr) -> Option<Vec<(&Expr, &Expr)>> {
    let mut pairs = Vec::new();
    conjuncts(expression)
        .into_iter()
        .all(|conjunct| push_equated(conjunct, &mut pairs))
        .then_some(pairs)
}

/// Whether the expression reads the current or session role, `user` being
/// PostgreSQL's spelling of `current_user`.
pub(crate) fn is_role_read(expression: &Expr) -> bool {
    is_call_to(
        expression,
        &["current_user", "current_role", "session_user", "user"],
        true,
    )
}

/// Whether the expression calls one of `names`, written without parentheses
/// when `bare`.
fn is_call_to(expression: &Expr, names: &[&str], bare: bool) -> bool {
    let Expr::Function(function) = expression else {
        return false;
    };
    matches!(function.args, FunctionArguments::None) == bare
        && function
            .name
            .0
            .last()
            .and_then(|part| part.as_ident())
            .is_some_and(|ident| {
                names
                    .iter()
                    .any(|name| ident.value.eq_ignore_ascii_case(name))
            })
}

/// Finds a term identifying the caller.
struct CallerTerm<'a>(&'a Deployment);

impl Visitor for CallerTerm<'_> {
    type Break = ();

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        if self.0.is_credential(expression)
            || is_role_read(expression)
            || is_call_to(expression, &["current_setting"], false)
        {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

/// Whether the node holds a term identifying the caller: a declared
/// credential, a `current_setting` call or a read of the current role.
pub(crate) fn holds_caller<V: Walk>(deployment: &Deployment, node: &V) -> bool {
    walk(node, &mut CallerTerm(deployment)).is_break()
}

/// Whether a policy operand on `table` is derived from the caller alone,
/// holding a caller term and no reference to the row being checked.
pub(crate) fn derives_from_caller<DB: DatabaseLike, V: Walk>(
    database: &DB,
    table: &DB::Table,
    deployment: &Deployment,
    node: &V,
) -> Result<bool, LookupError> {
    Ok(holds_caller(deployment, node) && !reads_row(database, table, None, node)?)
}

/// Returns whether a policy expression on `table` depends on the row it is
/// evaluated for, or on its `column` alone when given.
pub(crate) fn reads_row<'db, DB: DatabaseLike, V: Walk>(
    database: &'db DB,
    table: &'db DB::Table,
    column: Option<&'db DB::Column>,
    node: &V,
) -> Result<bool, LookupError> {
    found(walk(node, &mut RowReferences::new(database, table, column)))
}

/// Calls `found` with every outermost sublink of a policy expression on
/// `table` that PostgreSQL runs again for each row checked. It references the
/// row, and is not the sublink of an `EXISTS` PostgreSQL can hash.
pub(crate) fn per_row_subqueries<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    expression: &Expr,
    found: impl FnMut(&Query) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    let mut sublinks = PerRowSublinks {
        references: RowReferences::new(database, table, None),
        table,
        root: expression,
        depth: 0,
        tested: ptr::null(),
        found,
    };
    walk(expression, &mut sublinks)
        .break_value()
        .map_or(Ok(()), Err)
}

/// Returns whether PostgreSQL can prove the expression true for every row.
pub(crate) fn is_tautology<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    table: &DB::Table,
    expression: &Expr,
) -> Result<bool, LookupError> {
    Ok(admits_every_row(truths.expression_truth(
        table,
        expression,
        IdentifierCase::AsWritten,
    )?))
}

/// Returns whether PostgreSQL can prove the expression never true for any
/// row.
pub(crate) fn is_contradiction<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    table: &DB::Table,
    expression: &Expr,
) -> Result<bool, LookupError> {
    Ok(admits_no_row(truths.expression_truth(
        table,
        expression,
        IdentifierCase::AsWritten,
    )?))
}

/// Whether a policy clause of this truth admits every row, being true
/// without raising.
pub(crate) fn admits_every_row(truth: ExpressionTruth) -> bool {
    truth.outcomes == Outcomes::TRUE && truth.raising == Raising::Never
}

/// Whether a policy clause of this truth admits no row, being never true.
pub(crate) fn admits_no_row(truth: ExpressionTruth) -> bool {
    !truth.outcomes.truth
}

/// Whether `role`, `PUBLIC` for `None`, may select every column of `table`.
pub(crate) fn selects_every_column<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    role: Option<&DB::Role>,
) -> Result<bool, LookupError> {
    let held = table.privileges(acting(role), database)?;
    for column in table.columns(database)? {
        if !held.select.on_column(column) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `role`, `PUBLIC` for `None`, may select every column of `view`.
pub(crate) fn selects_every_view_column<DB: DatabaseLike>(
    database: &DB,
    view: &DB::View,
    role: Option<&DB::Role>,
) -> Result<bool, LookupError> {
    let select = view.privileges(acting(role), database)?.select;
    if select.on_table() {
        return Ok(true);
    }
    Ok(view_column_names(database, view)?
        .is_some_and(|names| (0..names.len()).all(|position| select.on_column(position))))
}

/// Whether `caller` may evaluate every term of `gates`, executing every
/// function the terms call and selecting every column of every table and
/// view they read, and so for every function running as its caller and every
/// view they read in turn, whose tables PostgreSQL checks against the view's
/// owner unless it is a `security_invoker` view. PostgreSQL raises a
/// permission error otherwise, which admits no row. A policy names a relation
/// as the schema's search path resolves it.
pub(crate) fn evaluates_every_term<DB: DatabaseLike>(
    database: &DB,
    caller: Option<&DB::Role>,
    gates: &[RowGate<'_, DB::Policy>],
) -> Result<bool, LookupError> {
    let mut evaluating = Evaluating::new(database, caller, None);
    for term in gates
        .iter()
        .flat_map(|gate| gate.permissive().iter().chain(gate.restrictive()))
    {
        if !evaluating.evaluates(term.expression().expression())? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The walk for whether a role may evaluate a policy term.
struct Evaluating<'p, 'a, DB: DatabaseLike> {
    database: &'a DB,
    /// The role evaluating the term, `None` standing for `PUBLIC`.
    caller: Option<&'a DB::Role>,
    /// The search path the names of the walked term resolve on.
    path: Option<&'p [(Cow<'p, str>, bool)]>,
    /// The `WITH` items of the queries the walk stands in.
    items: WithScopes,
    /// Whether the walk stands in the query of a view running with its
    /// owner's rights, whose relations that owner reads.
    owned: bool,
    /// The functions running as the caller whose bodies are walked.
    reading: Vec<*const DB::Function>,
}

impl<'p, 'a, DB: DatabaseLike> Evaluating<'p, 'a, DB> {
    /// The walk over a term whose names resolve on `path`.
    fn new(
        database: &'a DB,
        caller: Option<&'a DB::Role>,
        path: Option<&'p [(Cow<'p, str>, bool)]>,
    ) -> Self {
        Self {
            database,
            caller,
            path,
            items: WithScopes::default(),
            owned: false,
            reading: Vec::new(),
        }
    }

    /// Whether the caller may evaluate `node`.
    fn evaluates<N: Walk + ?Sized>(&mut self, node: &N) -> Result<bool, LookupError> {
        match walk(node, self) {
            ControlFlow::Continue(()) => Ok(true),
            ControlFlow::Break(found) => found.map_or(Ok(false), Err),
        }
    }

    /// Whether the caller may execute every function `call` may reach, and
    /// evaluate the `LANGUAGE sql` body of one running as its caller.
    fn executes<'c>(&mut self, call: impl Into<WrittenCall<'c>>) -> Result<bool, LookupError> {
        let database = self.database;
        for function in database.functions_reached_by(call, IdentifierCase::Folded)? {
            let executes = match self.caller {
                Some(role) => function.can_execute(role, database)?,
                None => function.is_executable_by_public(database)?,
            };
            if !executes {
                return Ok(false);
            }
            let address = ptr::from_ref(function);
            if function.security_mode() == FunctionSecurity::Definer
                || self.reading.contains(&address)
            {
                continue;
            }
            let Some(query) = sql_query_body(database, function)? else {
                continue;
            };
            let path = function.search_path(database)?;
            let mut within = Evaluating::new(database, self.caller, path.as_deref());
            within.reading = mem::take(&mut self.reading);
            within.reading.push(address);
            let evaluates = within.evaluates(query.as_ref());
            self.reading = within.reading;
            if !evaluates? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the caller may select every column of the stored table or
    /// view `name` names, when no `WITH` item of the walked queries does, and
    /// evaluate the query of that view.
    fn selects(&mut self, name: &ObjectName) -> Result<bool, LookupError> {
        if self.items.binding(name).is_some() {
            return Ok(true);
        }
        match stored_relation(self.database, name, self.path)? {
            Some(Relation::Table(table)) => {
                Ok(self.owned || selects_every_column(self.database, table, self.caller)?)
            }
            Some(Relation::View(view)) => {
                if !self.owned && !selects_every_view_column(self.database, view, self.caller)? {
                    return Ok(false);
                }
                let mut within = Evaluating::new(self.database, self.caller, None);
                within.owned = self.owned || !view.is_security_invoker();
                within.reading = mem::take(&mut self.reading);
                let evaluates = within.evaluates(view.definition());
                self.reading = within.reading;
                evaluates
            }
            _ => Ok(true),
        }
    }

    /// The walk's step for whether the caller may evaluate a call or read.
    fn verdict(outcome: Result<bool, LookupError>) -> ControlFlow<Option<LookupError>> {
        match outcome {
            Ok(true) => ControlFlow::Continue(()),
            Ok(false) => ControlFlow::Break(None),
            Err(error) => ControlFlow::Break(Some(error)),
        }
    }
}

impl<DB: DatabaseLike> Visitor for Evaluating<'_, '_, DB> {
    type Break = Option<LookupError>;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.items.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.items.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        match expression {
            Expr::Function(call) => Self::verdict(self.executes(call)),
            _ => ControlFlow::Continue(()),
        }
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table {
            name, args: None, ..
        } = factor
        {
            return Self::verdict(self.selects(name));
        }
        WrittenCall::relation(factor).map_or(ControlFlow::Continue(()), |call| {
            Self::verdict(self.executes(call))
        })
    }
}

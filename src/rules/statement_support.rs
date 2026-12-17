//! Walks over the queries of a statement an application sends, shared by the
//! query rules.

use sql_traits::utils::walk::Walk;
use std::{borrow::Cow, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    structs::{ColumnDefinitionScope, ColumnScope, IdentifierCase},
    traits::DatabaseLike,
    utils::identifier_resolution::normalize_identifier,
    utils::walk::walk,
};
use sqlparser::{
    ast::{
        Delete, Expr, FromTable, Insert, LimitClause, Query, Select, SetExpr, Statement, Update,
        UpdateTableFromKind, Visitor, With,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::{error::Interruption, traits::Reporter};

/// A `SELECT` over `relations` with `projection` and `selection` under
/// `with`, parsed from its rendering, which gives the expressions of an
/// `UPDATE` or `DELETE` the query scope they resolve in.
fn select_over(
    with: Option<&With>,
    projection: &str,
    relations: &[String],
    selection: Option<&Expr>,
) -> Option<Query> {
    let with = with.map_or_else(String::new, |with| format!("{with} "));
    let filter = selection.map_or_else(String::new, |selection| format!(" WHERE {selection}"));
    let sql = format!(
        "{with}SELECT {projection} FROM {}{filter}",
        relations.join(", ")
    );
    let mut parser = Parser::new(&PostgreSqlDialect {}).try_with_sql(&sql).ok()?;
    parser.parse_query().ok().map(|query| *query)
}

/// The query whose expressions the query rules read. For `SELECT` and
/// `INSERT … SELECT` it is the statement's own query, and for `UPDATE` and
/// `DELETE` a `SELECT` over the same relations, assigned values and
/// `WHERE`, under the `WITH` clause the statement carries.
pub(crate) fn root_query(statement: &Statement) -> Option<Cow<'_, Query>> {
    statement_root(statement, None)
}

/// The query whose expressions the query rules read for `query`: `query`
/// itself, or for a query whose body is a data-modifying statement, that
/// statement's query under the `WITH` clause `query` carries.
pub(crate) fn query_root(query: &Query) -> Option<Cow<'_, Query>> {
    match query.body.as_ref() {
        SetExpr::Update(inner) | SetExpr::Delete(inner) | SetExpr::Insert(inner) => {
            statement_root(inner, query.with.as_ref())
        }
        _ => Some(Cow::Borrowed(query)),
    }
}

/// The query of `statement` written under `with`, the `WITH` clause of a
/// query whose body is the data-modifying statement or that declares it as
/// one of its items.
pub(crate) fn statement_root<'s>(
    statement: &'s Statement,
    with: Option<&With>,
) -> Option<Cow<'s, Query>> {
    match statement {
        Statement::Query(query) => query_root(query),
        Statement::Insert(Insert {
            source: Some(query),
            ..
        }) => Some(with.map_or(Cow::Borrowed(query.as_ref()), |with| {
            let mut query = query.as_ref().clone();
            query.with.get_or_insert_with(|| with.clone());
            Cow::Owned(query)
        })),
        Statement::Update(Update {
            table,
            assignments,
            from,
            selection,
            ..
        }) => {
            let mut relations = vec![table.to_string()];
            if let Some(
                UpdateTableFromKind::BeforeSet(from) | UpdateTableFromKind::AfterSet(from),
            ) = from
            {
                relations.extend(from.iter().map(ToString::to_string));
            }
            let values: Vec<String> = assignments
                .iter()
                .map(|assignment| assignment.value.to_string())
                .collect();
            select_over(with, &values.join(", "), &relations, selection.as_ref()).map(Cow::Owned)
        }
        Statement::Delete(Delete {
            from: FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables),
            using,
            selection,
            ..
        }) => {
            let relations: Vec<String> = tables
                .iter()
                .chain(using.iter().flatten())
                .map(ToString::to_string)
                .collect();
            select_over(with, "1", &relations, selection.as_ref()).map(Cow::Owned)
        }
        _ => None,
    }
}

/// Calls `check` with every expression a `SELECT` holds at its own level,
/// outside its nested queries, and stops at the first error.
pub(crate) struct OwnLevel<F> {
    depth: usize,
    check: F,
}

impl<F: FnMut(&Expr) -> Result<(), LookupError>> OwnLevel<F> {
    pub(crate) fn new(check: F) -> Self {
        Self { depth: 0, check }
    }

    /// Runs `check` over one clause of the `SELECT`.
    pub(crate) fn over<V: Walk + ?Sized>(&mut self, part: &V) -> Result<(), LookupError> {
        walk(part, self).break_value().map_or(Ok(()), Err)
    }

    /// Runs `check` over every clause of `select` that holds expressions:
    /// the select list, `FROM`, `WHERE`, `GROUP BY` and `HAVING`.
    pub(crate) fn over_select(&mut self, select: &Select) -> Result<(), LookupError> {
        self.over(&select.projection)?;
        self.over(&select.from)?;
        self.over(&select.selection)?;
        self.over(&select.group_by)?;
        self.over(&select.having)
    }
}

impl<F: FnMut(&Expr) -> Result<(), LookupError>> Visitor for OwnLevel<F> {
    type Break = LookupError;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        if self.depth > 0 {
            return ControlFlow::Continue(());
        }
        (self.check)(expression).map_or_else(ControlFlow::Break, ControlFlow::Continue)
    }
}

/// The `SELECT`s a query body combines through set operations, leaving
/// parenthesized queries to the visitor that reaches them.
pub(crate) fn selects(body: &SetExpr) -> Vec<&Select> {
    match body {
        SetExpr::Select(select) => vec![select],
        SetExpr::SetOperation { left, right, .. } => {
            let mut found = selects(left);
            found.extend(selects(right));
            found
        }
        _ => Vec::new(),
    }
}

/// The `LIMIT` of a query, as written.
pub(crate) fn row_limit(query: &Query) -> Option<String> {
    match query.limit_clause.as_ref()? {
        LimitClause::LimitOffset {
            limit: Some(limit), ..
        }
        | LimitClause::OffsetCommaLimit { limit, .. } => Some(format!("LIMIT {limit}")),
        LimitClause::LimitOffset { limit: None, .. } => None,
    }
}

/// Whether `subquery` reads a column of the enclosing relation the query
/// refers to as `relation`: a reference no relation of the subquery's own
/// resolves and the statement's scope `full` resolves to `relation`.
///
/// # Errors
///
/// Returns the first lookup failure of either scope.
pub(crate) fn reads_outer<DB: DatabaseLike>(
    database: &DB,
    full: &ColumnScope<'_, '_, DB>,
    subquery: &Query,
    relation: &str,
) -> Result<bool, LookupError> {
    let local = ColumnScope::from_query(subquery, database, IdentifierCase::Folded)?;
    let mut reads = false;
    walk(
        subquery,
        &mut Queries {
            check: |query: &Query, _| {
                selects(&query.body).into_iter().try_for_each(|select| {
                    let scopes = local
                        .scope_for_select(select)
                        .zip(full.scope_for_select(select));
                    scopes.map_or(Ok(()), |(inner, outer)| {
                        OwnLevel::new(|expression: &Expr| {
                            if sqlparser_expr_eval::predicate::is_column_reference(expression)
                                && inner.resolve_column_definition(expression)?.is_none()
                            {
                                reads |= outer
                                    .resolve_column_binding(expression)?
                                    .and_then(|(_, binding)| binding.relation())
                                    .is_some_and(|(name, quoted)| {
                                        normalize_identifier(name, quoted) == relation
                                    });
                            }
                            Ok(())
                        })
                        .over_select(select)
                    })
                })
            },
            existence: Vec::new(),
        },
    )
    .break_value()
    .map_or(Ok(()), Err)?;
    Ok(reads)
}
/// Whether `expression` calls `random`.
pub(crate) fn is_random(expression: &Expr) -> bool {
    matches!(expression, Expr::Function(function) if function
        .name
        .0
        .last()
        .and_then(|part| part.as_ident())
        .is_some_and(|name| name.value.eq_ignore_ascii_case("random")))
}

/// Calls its function with every query of a statement's root query, and
/// whether that query is the body of an `EXISTS`.
struct Queries<F> {
    check: F,
    existence: Vec<*const Query>,
}

impl<F: FnMut(&Query, bool) -> Result<(), LookupError>> Visitor for Queries<F> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        if let Expr::Exists { subquery, .. } = expression {
            self.existence.push(std::ptr::from_ref(subquery.as_ref()));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<LookupError> {
        let existence = self.existence.contains(&std::ptr::from_ref(query));
        (self.check)(query, existence).map_or_else(ControlFlow::Break, ControlFlow::Continue)
    }
}

/// Calls `check` with every query of a statement, from its root query down,
/// together with the root query's scope and whether the query is the body of
/// an `EXISTS`, which only asks whether it yields a row.
///
/// # Errors
///
/// Returns the first lookup failure of the scope or of `check`.
pub(crate) fn check_queries<DB: DatabaseLike>(
    database: &DB,
    statement: &Statement,
    check: impl FnMut(&ColumnScope<'_, '_, DB>, &Query, bool) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    let Some(root) = root_query(statement) else {
        return Ok(());
    };
    check_tree(database, &root, check)
}

/// Calls `check` with every query of `root`, from `root` down, together with
/// `root`'s scope and whether the query is the body of an `EXISTS`.
fn check_tree<DB: DatabaseLike>(
    database: &DB,
    root: &Query,
    mut check: impl FnMut(&ColumnScope<'_, '_, DB>, &Query, bool) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    let scope = ColumnScope::from_query(root, database, IdentifierCase::Folded)?;
    walk(
        root,
        &mut Queries {
            check: |query: &Query, existence| check(&scope, query, existence),
            existence: Vec::new(),
        },
    )
    .break_value()
    .map_or(Ok(()), Err)
}

/// Calls `check` with every `SELECT` of a statement, the query it belongs to,
/// the scope its names resolve in, and the statement's scope, which also
/// resolves the names inside the subqueries it holds.
///
/// # Errors
///
/// Returns the first lookup failure of the scope or of `check`.
pub(crate) fn check_scoped_selects<DB: DatabaseLike>(
    database: &DB,
    statement: &Statement,
    check: impl FnMut(
        &ColumnScope<'_, '_, DB>,
        &ColumnDefinitionScope<'_, '_, '_, DB>,
        &Query,
        &Select,
    ) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    let Some(root) = root_query(statement) else {
        return Ok(());
    };
    check_query_selects(database, &root, check)
}

/// Calls `check` with every `SELECT` of `root` and of the queries it nests,
/// the query it belongs to, the scope its names resolve in, and `root`'s
/// scope, which also resolves the names inside the subqueries it holds.
///
/// # Errors
///
/// Returns the first lookup failure of the scope or of `check`.
pub(crate) fn check_query_selects<DB: DatabaseLike>(
    database: &DB,
    root: &Query,
    mut check: impl FnMut(
        &ColumnScope<'_, '_, DB>,
        &ColumnDefinitionScope<'_, '_, '_, DB>,
        &Query,
        &Select,
    ) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    check_tree(database, root, |full, query, _| {
        selects(&query.body).into_iter().try_for_each(|select| {
            full.scope_for_select(select)
                .map_or(Ok(()), |local| check(full, &local, query, select))
        })
    })
}

/// Calls `check` with every `SELECT` of a statement, the query it belongs to
/// and the scope its names resolve in.
///
/// # Errors
///
/// Returns the first lookup failure of the scope or of `check`.
pub(crate) fn check_selects<DB: DatabaseLike>(
    database: &DB,
    statement: &Statement,
    mut check: impl FnMut(
        &ColumnDefinitionScope<'_, '_, '_, DB>,
        &Query,
        &Select,
    ) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    check_scoped_selects(database, statement, |_, local, query, select| {
        check(local, query, select)
    })
}

/// Calls `check` with every expression of every `SELECT` in a statement, at
/// each `SELECT`'s own level, together with the scope its names resolve in.
///
/// # Errors
///
/// Returns the first lookup failure of the scope or of `check`.
pub(crate) fn check_select_expressions<DB: DatabaseLike>(
    database: &DB,
    statement: &Statement,
    mut check: impl FnMut(&ColumnDefinitionScope<'_, '_, '_, DB>, &Expr) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    check_selects(database, statement, |local, _, select| {
        OwnLevel::new(|expression: &Expr| check(local, expression)).over_select(select)
    })
}

/// A finding of a query rule: the text of the statement it names, what the
/// text does, and how to fix it.
#[derive(PartialEq)]
pub(crate) struct Finding {
    pub(crate) object: String,
    pub(crate) message: String,
    pub(crate) resolution: String,
}

/// Reports every finding `find` pushes while it reads `statement`, in the
/// order it pushes them.
///
/// # Errors
///
/// Returns the first lookup failure of `find`, or the interruption the
/// reporter asks for.
pub(crate) fn report<DB: DatabaseLike>(
    statement: &Statement,
    reporter: &mut Reporter<'_, DB>,
    find: impl FnOnce(&mut Vec<Finding>) -> Result<(), LookupError>,
) -> Result<(), Interruption> {
    let mut found = Vec::new();
    find(&mut found)?;
    for finding in found {
        reporter.statement(
            statement,
            finding.object,
            finding.message,
            finding.resolution,
        )?;
    }
    Ok(())
}

//! Which comparisons an index can serve and which columns lead an index,
//! shared by the rules that ask whether PostgreSQL can find rows without
//! reading a whole table.

use sqlparser_expr_eval::predicate::is_column_reference;
use sqlparser_expr_eval::syntax::unnest;
use std::ops::ControlFlow;

use sql_traits::{
    errors::LookupError,
    structs::{ColumnBinding, IdentifierCase, TargetName},
    traits::{
        ColumnLike, DataTypeLike, DatabaseLike, DialectLike, IndexLike, TableIndexLike, TableLike,
    },
    utils::columns_in_expression,
    utils::identifier_resolution::identifiers_match,
    utils::walk::walk_expressions_mut,
};
use sqlparser::ast::{
    BinaryOperator, DataType, Expr, Ident, InTarget, ObjectName, ObjectNamePart, Query, TableFactor,
};

use crate::rules::{policy_support::equated, statement_support::OwnLevel};

/// The name an index's expressions qualify the columns of `table` with.
pub(crate) fn index_target<DB: DatabaseLike>(table: &DB::Table) -> TargetName<'_> {
    let target = TargetName::new(table.table_name(), table.table_name_is_quoted());
    match table.table_schema() {
        Some(schema) => target.with_schema(schema, table.table_schema_is_quoted()),
        None => target,
    }
}

/// The columns `index` reads in its key and its predicate, or `None` when
/// either names a column its table does not declare.
pub(crate) fn read_columns<'db, DB: DatabaseLike, I: TableIndexLike<DB = DB>>(
    database: &'db DB,
    index: &'db I,
) -> Result<Option<Vec<&'db DB::Column>>, LookupError> {
    let table = TableIndexLike::table(index, database);
    let declared: Vec<&DB::Column> = table.columns(database)?.collect();
    let target = index_target::<DB>(table);
    let mut read = Vec::new();
    for expression in [Some(index.expression(database)?), index.predicate()]
        .into_iter()
        .flatten()
    {
        let Ok(columns) = columns_in_expression(
            expression,
            database.catalog_name(),
            &target,
            &declared,
            database.identifier_case(),
            database.dialect().sqlparser_dialect(),
        ) else {
            return Ok(None);
        };
        read.extend(columns);
    }
    Ok(Some(read))
}

/// Calls `visit` with each column side and other side a comparison an index
/// can serve may have, a row-value equality as one equality per field.
pub(crate) fn comparison_sides(
    expression: &Expr,
    mut visit: impl FnMut(&Expr, Side<'_>) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    match expression {
        Expr::BinaryOp {
            op: BinaryOperator::Eq,
            ..
        } => {
            for (left, right) in equated(expression) {
                visit(left, Side::Expr(right))?;
                visit(right, Side::Expr(left))?;
            }
            Ok(())
        }
        Expr::BinaryOp {
            left,
            op:
                BinaryOperator::Lt | BinaryOperator::LtEq | BinaryOperator::Gt | BinaryOperator::GtEq,
            right,
        } => {
            visit(left, Side::Expr(right))?;
            visit(right, Side::Expr(left))
        }
        Expr::AnyOp {
            left,
            compare_op: BinaryOperator::Eq,
            right,
            ..
        } => visit(left, Side::Expr(right)),
        Expr::In {
            expr,
            target: InTarget::List(list),
            negated: false,
            ..
        } => visit(expr, Side::List(list)),
        Expr::In {
            expr,
            target: InTarget::Subquery(subquery),
            negated: false,
            ..
        } => visit(expr, Side::Query(subquery)),
        _ => Ok(()),
    }
}

/// The side of a comparison facing the column.
#[derive(Clone, Copy)]
pub(crate) enum Side<'e> {
    Expr(&'e Expr),
    List(&'e Vec<Expr>),
    Query(&'e Query),
}

/// The first element of an index, unwrapped from parentheses.
pub(crate) fn leading(expression: &Expr) -> &Expr {
    match expression {
        Expr::Nested(inner) => leading(inner),
        Expr::Tuple(elements) => elements.first().map_or(expression, leading),
        _ => expression,
    }
}

/// The column each entry of `index` names bare, in key order, and `None` for
/// an entry over an expression. Parentheses keep a column bare, since
/// PostgreSQL stores `((a))` as the key column `a`.
pub(crate) fn entry_columns<'db, DB: DatabaseLike, I: TableIndexLike<DB = DB>>(
    database: &'db DB,
    index: &'db I,
) -> Result<Vec<Option<&'db DB::Column>>, LookupError> {
    let entries: Vec<&Expr> = match index.expression(database)? {
        Expr::Tuple(entries) => entries.iter().collect(),
        entry => vec![entry],
    };
    let columns: Vec<&DB::Column> = index.columns(database)?.collect();
    Ok(entries
        .into_iter()
        .map(|entry| {
            let name = match unnest(entry) {
                Expr::Identifier(name) => name,
                Expr::CompoundIdentifier(parts) => parts.last()?,
                _ => return None,
            };
            columns.iter().copied().find(|column| {
                IdentifierCase::AsWritten.identifiers_match(
                    column.column_name(),
                    column.column_name_is_quoted(),
                    &name.value,
                    name.quote_style.is_some(),
                )
            })
        })
        .collect())
}

/// Whether an index without a predicate lists `column` right after leading
/// columns that are all in `pinned`.
fn serves<DB: DatabaseLike, I: TableIndexLike<DB = DB>>(
    database: &DB,
    index: &I,
    column: &DB::Column,
    pinned: &[&DB::Column],
) -> Result<bool, LookupError> {
    if index.predicate().is_some() {
        return Ok(false);
    }
    for entry in entry_columns(database, index)? {
        match entry {
            Some(entry) if entry == column => return Ok(true),
            Some(entry) if pinned.contains(&entry) => {}
            _ => return Ok(false),
        }
    }
    Ok(false)
}

/// Whether an index without a predicate, a unique constraint or the primary
/// key of `table` leads with `column`.
pub(crate) fn indexed<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    column: &DB::Column,
) -> Result<bool, LookupError> {
    indexed_behind(database, table, column, &[])
}

/// Whether an index without a predicate on the materialized view `view`
/// leads with its output column `name`, quoted when `quoted`.
pub(crate) fn snapshot_indexed<DB: DatabaseLike>(
    database: &DB,
    view: &DB::MaterializedView,
    name: &str,
    quoted: bool,
) -> Result<bool, LookupError> {
    for index in database.indexes_on_materialized_view(view)? {
        if index.predicate().is_some() {
            continue;
        }
        let Expr::Identifier(entry) = unnest(leading(index.expression(database)?)) else {
            continue;
        };
        if identifiers_match(name, quoted, &entry.value, entry.quote_style.is_some()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether an index without a predicate, a unique constraint or the primary
/// key of `table` lists `column` right after leading columns that are all in
/// `pinned`, the columns of `table` a filter fixes to one value each.
pub(crate) fn indexed_behind<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    column: &DB::Column,
    pinned: &[&DB::Column],
) -> Result<bool, LookupError> {
    for index in table.indices(database)? {
        if serves(database, index, column, pinned)? {
            return Ok(true);
        }
    }
    for index in table.unique_indices(database)? {
        if serves(database, index, column, pinned)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The `FROM` item a column resolved through, which tells two readings of
/// one table apart, or `None` when the binding names no single item, as for
/// the policy's own row.
pub(crate) fn relation(binding: &ColumnBinding<'_>) -> Option<*const TableFactor> {
    binding
        .entry()
        .map(|entry| std::ptr::from_ref(entry.factor()))
}

/// `expression` rendered the way PostgreSQL compares an index expression:
/// parentheses unwrapped, columns by their name alone, and unquoted names
/// folded to lower case.
pub(crate) fn shape(expression: &Expr) -> String {
    let mut expression = leading(expression).clone();
    let fold = |ident: &Ident| Ident {
        value: ident
            .quote_style
            .map_or_else(|| ident.value.to_lowercase(), |_| ident.value.clone()),
        ..ident.clone()
    };
    let _ = walk_expressions_mut(&mut expression, |node| {
        match node {
            Expr::Identifier(ident) => *ident = fold(ident),
            Expr::CompoundIdentifier(parts) => {
                let unqualified = parts.last().map(|name| Expr::Identifier(fold(name)));
                *node = unqualified.unwrap_or_else(|| node.clone());
            }
            Expr::Function(function) => {
                function.name = ObjectName::from(
                    function
                        .name
                        .0
                        .iter()
                        .filter_map(ObjectNamePart::as_ident)
                        .map(fold)
                        .collect::<Vec<Ident>>(),
                );
            }
            _ => {}
        }
        ControlFlow::<()>::Continue(())
    });
    expression.to_string()
}

/// Whether an index of `table` without a predicate leads with the
/// expression `expression`.
pub(crate) fn expression_indexed<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    expression: &Expr,
) -> Result<bool, LookupError> {
    let wanted = shape(expression);
    for index in table.indices(database)? {
        if index.predicate().is_none() && shape(index.expression(database)?) == wanted {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The side of a comparison unwrapped from parentheses, with the one column
/// reference of its own level it wraps in a function, a cast or arithmetic,
/// when it wraps exactly one and is not that column bare.
pub(crate) fn wrapping(side: &Expr) -> Result<Option<(&Expr, Expr)>, LookupError> {
    let wrapper = leading(side);
    if is_column_reference(wrapper) {
        return Ok(None);
    }
    let (mut reference, mut count) = (None, 0_usize);
    OwnLevel::new(|node: &Expr| {
        if is_column_reference(node) {
            count += 1;
            if count == 1 {
                reference = Some(node.clone());
            }
        }
        Ok(())
    })
    .over(wrapper)?;
    Ok(reference
        .filter(|_| count == 1)
        .map(|reference| (wrapper, reference)))
}

/// Whether `wrapper`, around `column` of `table`, keeps PostgreSQL from the
/// index that leads with the column: one does, no index leads with
/// `wrapper` itself, and `wrapper` is not a cast of a textual column to
/// text, which keeps the index.
pub(crate) fn defeats_index<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    column: &DB::Column,
    wrapper: &Expr,
) -> Result<bool, LookupError> {
    let coercible = match wrapper {
        Expr::Cast {
            expr,
            data_type: DataType::Text | DataType::Varchar(_) | DataType::String(_),
            ..
        } => is_column_reference(expr) && column.data_type(database).is_textual(database),
        _ => false,
    };
    Ok(!coercible
        && indexed(database, table, column)?
        && !expression_indexed(database, table, wrapper)?)
}

//! Columns outside a unique key that every row colliding with a written row
//! on the key holds the written row's values of.
//!
//! A foreign key from key columns onto a unique key of another table fixes
//! the rest of its columns in every stored row, but in the written row only
//! once PostgreSQL checks the foreign key, after it checks unique keys. A
//! `BEFORE` row trigger raising unless the written row matches the row its
//! key columns reference fixes them before the unique check.

use crate::rules::truth_support::Truths;
use sql_traits::{
    errors::LookupError,
    structs::ColumnPrivilege,
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, TableLike},
};
use sqlparser::ast::{Expr, GroupByExpr, Ident, ObjectNamePart, SelectItem, SetExpr, TableFactor};
use sqlparser_expr_eval::predicate::{conjuncts, unwrapped};

use crate::{
    deployment::Deployment,
    rules::{
        closed_set_support::same_identity,
        cte_support::{stored_column, stored_table},
        key_check_guard_support::{KeyCheck, KeyWrite, key_check, rewritten_key_columns},
        key_support::{
            KeyPairs, checked_each_statement, identifying_keys, key_pairs, no_inheritors,
        },
        null_support::may_hold_null,
        policy_support::equated,
        row_equality_support::TableFacts,
        trigger_support::stored,
    },
};

/// The command writing the rows whose columns are verified.
pub(crate) enum Writing<'p, 'db, DB: DatabaseLike> {
    Insert,
    /// An `UPDATE` by a role holding this privilege on the table.
    Update(&'p ColumnPrivilege<&'db DB::Column>),
}

/// What one foreign key verifies of a key.
pub(crate) struct Verified<'db, DB: DatabaseLike> {
    /// The columns of the foreign key whose values a stored row shares with
    /// a written row colliding with it, when neither holds `NULL` in
    /// `nullable`, those of the key among them.
    pub(crate) columns: Vec<&'db DB::Column>,
    /// The columns of the foreign key a row may hold `NULL` in, which
    /// PostgreSQL then leaves unchecked.
    pub(crate) nullable: Vec<&'db DB::Column>,
}

/// The columns of `table` outside `key` that every stored row holding the
/// values `writing` writes into `key` also holds the written row's values
/// of, by the foreign key verifying them and beside its key columns.
///
/// A column counts when a foreign key of `table` maps it and key columns
/// onto one row of a table nothing inherits from, its key columns reaching
/// every column of a unique key there that leaves out the column's own
/// target, each pair comparing only identical values as equal. The foreign
/// key must be enforced and validated, so that every stored row holding
/// no `NULL` in its columns meets it, and a deferrable one counts through
/// the pairs [`TableFacts::committed_pairs`] keeps. Every row the command
/// writes must reach the unique check matching that row, which holds when
/// it leaves the foreign key's columns as stored, or when the `BEFORE`
/// row triggers that [`key_check`] reads hold it to `EXISTS` over the
/// referenced table equating, in a top-level `AND` term of its `WHERE`,
/// the referenced columns of these pairs with `NEW`'s. That query reads
/// the referenced table alone, without joins, grouping or aggregates, so
/// that a row it yields is one row of the table holding those values.
pub(crate) fn verified_columns<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    deployment: &Deployment,
    table: &'db DB::Table,
    key: &[&'db DB::Column],
    writing: &Writing<'_, 'db, DB>,
) -> Result<Vec<Verified<'db, DB>>, LookupError> {
    let database = truths.database();
    let table_facts = TableFacts::new(truths, deployment);
    let mut found = Vec::new();
    for foreign_key in table.foreign_keys(database)? {
        let parent = foreign_key.referenced_table(database)?;
        if !no_inheritors(database, parent)? {
            continue;
        }
        let kept = if checked_each_statement(database, foreign_key)? {
            None
        } else if let Some(kept) = table_facts.committed_pairs(foreign_key)? {
            Some(kept)
        } else {
            continue;
        };
        let hosts: Vec<&DB::Column> = foreign_key.host_columns(database)?.collect();
        if hosts.iter().all(|host| key.contains(host))
            || !hosts.iter().any(|host| key.contains(host))
        {
            continue;
        }
        let write = match writing {
            Writing::Insert => KeyWrite::Insert,
            Writing::Update(privilege) => KeyWrite::update(
                &hosts,
                privilege,
                rewritten_key_columns(database, deployment, foreign_key)?,
            ),
        };
        let mut pairs = Vec::new();
        for (index, (host, referenced)) in key_pairs(database, foreign_key)?.into_iter().enumerate()
        {
            if kept.as_ref().is_none_or(|kept| kept[index])
                && same_identity(database, host, referenced)?
            {
                pairs.push((host, referenced));
            }
        }
        let matched = match write {
            KeyWrite::Update(0) => vec![hosts.clone()],
            write => match key_check(database, foreign_key, write)? {
                KeyCheck::Skipped => vec![hosts.clone()],
                KeyCheck::Meeting(facts) => {
                    let mut matched = Vec::with_capacity(facts.len());
                    for fact in &facts {
                        matched.push(matched_columns(database, table, parent, &pairs, fact)?);
                    }
                    matched
                }
            },
        };
        let unique_keys = identifying_keys(truths, parent)?;
        let mut verified = Vec::new();
        for matched in &matched {
            for &(column, target) in &pairs {
                if key.contains(&column) || verified.contains(&column) || !matched.contains(&column)
                {
                    continue;
                }
                let pinned = unique_keys.iter().any(|unique| {
                    !unique.contains(&target)
                        && unique.iter().all(|referenced| {
                            pairs.iter().any(|&(host, paired)| {
                                paired == *referenced
                                    && key.contains(&host)
                                    && matched.contains(&host)
                            })
                        })
                });
                if pinned {
                    verified.push(column);
                }
            }
        }
        if verified.is_empty() {
            continue;
        }
        let mut nullable = Vec::new();
        for &host in &hosts {
            if may_hold_null(truths, host)? {
                nullable.push(host);
            }
        }
        found.push(Verified {
            columns: hosts
                .into_iter()
                .filter(|host| key.contains(host) || verified.contains(host))
                .collect(),
            nullable,
        });
    }
    Ok(found)
}

/// The host columns of `pairs` whose referenced column of `parent` the
/// `EXISTS` of `fact` equates with the column of `table` holding `NEW`'s
/// value, as [`key_check`] writes it, in a top-level `AND` term of its
/// `WHERE`.
fn matched_columns<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &DB::Table,
    parent: &'db DB::Table,
    pairs: &KeyPairs<'db, DB>,
    fact: &Expr,
) -> Result<Vec<&'db DB::Column>, LookupError> {
    let mut matched = Vec::new();
    let Expr::Exists {
        subquery,
        negated: false,
    } = unwrapped(fact)
    else {
        return Ok(matched);
    };
    let SetExpr::Select(select) = subquery.body.as_ref() else {
        return Ok(matched);
    };
    let ([from], Some(selection), None) = (
        select.from.as_slice(),
        select.selection.as_ref(),
        select.having.as_ref(),
    ) else {
        return Ok(matched);
    };
    let TableFactor::Table {
        name,
        alias,
        args: None,
        ..
    } = &from.relation
    else {
        return Ok(matched);
    };
    let ungrouped =
        matches!(&select.group_by, GroupByExpr::Expressions(items, _) if items.is_empty());
    let exposed = match alias {
        Some(alias) => Some(stored(&alias.name)),
        None => name.0.last().and_then(ObjectNamePart::as_ident).map(stored),
    };
    let (Some(exposed), true, true, true, true) = (
        exposed,
        subquery.with.is_none(),
        from.joins.is_empty(),
        ungrouped,
        select.projection.iter().all(aggregates_nothing),
    ) else {
        return Ok(matched);
    };
    if stored_table(database, name, None)? != Some(parent) {
        return Ok(matched);
    }
    let table_name = table.stored_table_name();
    for conjunct in conjuncts(selection) {
        for (left, right) in equated(conjunct) {
            for (referenced, written) in [(left, right), (right, left)] {
                let column = match referenced_ident(referenced, &exposed) {
                    Some(ident) => stored_column(database, parent, alias.as_ref(), ident)?,
                    None => None,
                };
                if let (Some(column), Some(field)) = (column, written_field(written, &table_name)) {
                    for &(host, paired) in pairs {
                        if paired == column
                            && host.stored_column_name() == field
                            && !matched.contains(&host)
                        {
                            matched.push(host);
                        }
                    }
                }
            }
        }
    }
    Ok(matched)
}

/// The column name `expression` reads from the relation exposed as
/// `exposed`, bare or qualified by that name.
fn referenced_ident<'e>(expression: &'e Expr, exposed: &str) -> Option<&'e Ident> {
    match reference_parts(expression)? {
        [ident] => Some(ident),
        [.., qualifier, ident] if stored(qualifier) == exposed => Some(ident),
        _ => None,
    }
}

/// The parts of the name `expression` reads under parentheses when it is a
/// column reference.
fn reference_parts(expression: &Expr) -> Option<&[Ident]> {
    match expression {
        Expr::Nested(inner) => reference_parts(inner),
        Expr::Identifier(ident) => Some(std::slice::from_ref(ident)),
        Expr::CompoundIdentifier(parts) => Some(parts),
        _ => None,
    }
}

/// The field of `NEW` that `expression` names as the column of the table
/// whose stored name is `table`, the quoted qualifier [`key_check`] writes.
fn written_field<'e>(expression: &'e Expr, table: &str) -> Option<std::borrow::Cow<'e, str>> {
    match reference_parts(expression)? {
        [qualifier, field] if qualifier.quote_style == Some('"') && qualifier.value == table => {
            Some(stored(field))
        }
        _ => None,
    }
}

/// Whether `item` yields a column or a literal, so that the query yields a
/// row only for a row its `FROM` and `WHERE` keep, which an aggregate would
/// yield over none.
fn aggregates_nothing(item: &SelectItem) -> bool {
    match item {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias {
            expr: expression, ..
        }
        | SelectItem::ExprWithAliases {
            expr: expression, ..
        } => {
            matches!(unwrapped(expression), Expr::Value(_)) || reference_parts(expression).is_some()
        }
        SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..) => true,
    }
}

//! Unique keys, foreign keys and the equalities of a `SELECT`, shared by the
//! rules that ask whether an equality pins rows down.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use std::{iter, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    structs::{ColumnDefinitionScope, ColumnScope, ConstraintDeferral, IdentifierCase, TargetName},
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, IndexLike, TableIndexLike, TableLike},
    utils::identifier_resolution::normalize_identifier,
    utils::walk::walk,
};
use sqlparser::ast::{
    Distinct, Expr, GroupByExpr, InTarget, OrderBy, OrderByKind, Query, Select, SelectItem,
    SelectItemQualifiedWildcardKind, TableFactor, Value, ValueWithSpan, Visitor,
};

use crate::rules::{
    null_support::{may_hold_null, may_hold_null_beside},
    policy_support,
    statement_support::{OwnLevel, reads_outer},
};

/// A column a `SELECT` names: the folded name its relation goes by in the
/// query, and the column's stored name.
pub(crate) type Named = (String, String);

/// One relation a `SELECT`'s `FROM` names.
pub(crate) struct Instance<'db, DB: DatabaseLike> {
    /// The folded name the query refers to it by.
    pub(crate) name: String,
    /// The catalog table.
    pub(crate) table: &'db DB::Table,
    /// The position of the comma-separated `FROM` item holding it.
    pub(crate) item: usize,
}

impl<DB: DatabaseLike> Instance<'_, DB> {
    /// Whether `expression` names a column of this relation, resolved in
    /// `scope`.
    pub(crate) fn names(
        &self,
        scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
        expression: &Expr,
    ) -> Result<bool, LookupError> {
        Ok(named(scope, expression)?.is_some_and(|(relation, _)| relation == self.name))
    }

    /// Whether `part` reads a column of this relation, itself or through a
    /// subquery it holds, resolved in `scope` and, inside the subquery, in
    /// the statement's scope `full`.
    pub(crate) fn read_in<V: Walk + ?Sized>(
        &self,
        database: &DB,
        full: &ColumnScope<'_, '_, DB>,
        scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
        part: &V,
    ) -> Result<bool, LookupError> {
        let mut read = false;
        OwnLevel::new(|node: &Expr| {
            read |= self.names(scope, node)?;
            if let Expr::Subquery(query)
            | Expr::Exists {
                subquery: query, ..
            }
            | Expr::In {
                target: InTarget::Subquery(query),
                ..
            } = node
            {
                read |= reads_outer(database, full, query, &self.name)?;
            }
            Ok(())
        })
        .over(part)?;
        Ok(read)
    }
}

/// The relations a `SELECT`'s `FROM` names, or `None` when one of them is
/// not a plain catalog table, such as a derived table or a function. The
/// statement's scope resolves these names first, so a name that fails to
/// resolve here never reaches a rule.
pub(crate) fn instances<'db, DB: DatabaseLike>(
    database: &'db DB,
    select: &Select,
) -> Option<Vec<Instance<'db, DB>>> {
    let mut found = Vec::new();
    for (item, from) in select.from.iter().enumerate() {
        for factor in iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
        {
            let resolved = match factor {
                TableFactor::Table {
                    name,
                    alias,
                    args: None,
                    ..
                } => {
                    let exposed = alias
                        .as_ref()
                        .map(|alias| &alias.name)
                        .or_else(|| name.0.last().and_then(|part| part.as_ident()));
                    let rendered = name.to_string();
                    TargetName::parse(&rendered)
                        .ok()
                        .and_then(|target| {
                            database
                                .resolve_target_table(target, IdentifierCase::Folded)
                                .ok()
                                .flatten()
                        })
                        .zip(exposed)
                }
                _ => None,
            };
            let (table, exposed) = resolved?;
            found.push(Instance {
                name: normalize_identifier(&exposed.value, exposed.quote_style.is_some())
                    .into_owned(),
                table,
                item,
            });
        }
    }
    Some(found)
}

/// The column `expression` names, resolved in `scope`.
pub(crate) fn named<DB: DatabaseLike>(
    scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
    expression: &Expr,
) -> Result<Option<Named>, LookupError> {
    if !matches!(
        expression,
        Expr::Identifier(_) | Expr::CompoundIdentifier(_)
    ) {
        return Ok(None);
    }
    Ok(scope
        .resolve_column_binding(expression)?
        .and_then(|(_, binding)| binding.relation().zip(binding.exposed()))
        .map(|((relation, relation_quoted), (column, column_quoted))| {
            (
                normalize_identifier(relation, relation_quoted).into_owned(),
                normalize_identifier(column, column_quoted).into_owned(),
            )
        }))
}

/// The columns of one unique key.
pub(crate) type Key<'db, DB> = Vec<&'db <DB as DatabaseLike>::Column>;

/// An unconditional unique key of a table over plain columns.
struct PlainKey<'db, DB: DatabaseLike> {
    columns: Key<'db, DB>,
    /// Whether several of its rows can hold a `NULL` in the key.
    distinct_nulls: bool,
    /// Whether its check may wait until later in the transaction, so the
    /// key may hold duplicate rows until then.
    deferrable: bool,
}

/// The unconditional unique keys of a table over plain columns.
fn plain_unique_keys<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    table: &'db DB::Table,
) -> Result<Vec<PlainKey<'db, DB>>, LookupError> {
    fn usable<'db, DB: DatabaseLike, I: TableIndexLike<DB = DB>>(
        truths: Truths<'db, DB>,
        index: &'db I,
    ) -> Result<Option<PlainKey<'db, DB>>, LookupError> {
        let database = truths.database();
        if index.predicate().is_some() || !index.is_simple(database)? {
            return Ok(None);
        }
        let columns: Vec<&DB::Column> = index.columns(database)?.collect();
        let mut nullable = false;
        for column in &columns {
            nullable |= may_hold_null(truths, *column)?;
        }
        Ok(Some(PlainKey {
            columns,
            distinct_nulls: nullable && index.nulls_distinct(),
            deferrable: index.deferral(database).is_deferrable(),
        }))
    }
    let database = truths.database();
    let mut keys = Vec::new();
    for index in table.unique_indices(database)? {
        keys.extend(usable(truths, index)?);
    }
    for index in table.indices(database)?.filter(|index| index.is_unique()) {
        keys.extend(usable(truths, index)?);
    }
    Ok(keys)
}

/// The unique keys of a table that tell its rows apart: unconditional,
/// over plain columns, over columns that cannot hold distinct `NULL`s, and
/// not deferrable, since a deferrable key may hold duplicates until its
/// check runs.
pub(crate) fn unique_keys<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    table: &'db DB::Table,
) -> Result<Vec<Key<'db, DB>>, LookupError> {
    Ok(plain_unique_keys(truths, table)?
        .into_iter()
        .filter_map(|key| (!key.distinct_nulls && !key.deferrable).then_some(key.columns))
        .collect())
}

/// The unique keys of a table through which an equality on every key column
/// matches at most one row: unconditional, over plain columns, nullable
/// ones included, since an equality never matches a `NULL`, and not
/// deferrable, since a deferrable key may hold duplicates until its check
/// runs.
pub(crate) fn equality_keys<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    table: &'db DB::Table,
) -> Result<Vec<Key<'db, DB>>, LookupError> {
    Ok(plain_unique_keys(truths, table)?
        .into_iter()
        .filter_map(|key| (!key.deferrable).then_some(key.columns))
        .collect())
}

/// The unconditional unique keys of a table over plain columns whose index
/// an equality on every key column reads, deferrable ones included, since
/// a deferrable key keeps its index.
pub(crate) fn indexed_keys<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    table: &'db DB::Table,
) -> Result<Vec<Key<'db, DB>>, LookupError> {
    Ok(plain_unique_keys(truths, table)?
        .into_iter()
        .map(|key| key.columns)
        .collect())
}

/// The host columns of `foreign_key` its rows may hold `NULL` in. With at
/// most one, `MATCH SIMPLE` checks the whole key or the row references
/// nothing.
pub(crate) fn nullable_host_columns<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    foreign_key: &'db DB::ForeignKey,
) -> Result<Vec<&'db DB::Column>, LookupError> {
    let database = truths.database();
    let mut nullable = Vec::new();
    for column in foreign_key.host_columns(database)? {
        if may_hold_null(truths, column)? {
            nullable.push(column);
        }
    }
    Ok(nullable)
}

/// Collects the expressions a node holds at its top, outside the
/// expressions they nest.
#[derive(Default)]
struct TopLevel {
    depth: usize,
    found: Vec<Expr>,
}

impl Visitor for TopLevel {
    type Break = ();

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        if self.depth == 0 {
            self.found.push(expression.clone());
        }
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, _expression: &Expr) -> ControlFlow<()> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }
}

/// The conditions of a `SELECT`: its `WHERE` and its join conditions.
fn conditions(select: &Select) -> Vec<Expr> {
    let mut top = TopLevel::default();
    for from in &select.from {
        for join in &from.joins {
            let _ = walk(&join.join_operator, &mut top);
        }
    }
    select.selection.iter().cloned().chain(top.found).collect()
}

/// The column equalities of a `SELECT`'s `WHERE` and join conditions, and
/// the columns they pin to a value.
#[derive(Default)]
pub(crate) struct Equalities {
    pub(crate) pairs: Vec<(Named, Named)>,
    pub(crate) pinned: Vec<Named>,
}

/// Whether `expression` stands for one value for the whole statement.
fn is_value(expression: &Expr) -> bool {
    // Expression evaluator: only literals and bind parameters pin a column.
    // The evaluator decides which expressions are constant for the
    // statement, such as `lower($1)`.
    matches!(expression, Expr::Value(_))
}

/// The equalities of `select`, resolved in `scope`, a row-value equality as
/// one per field.
pub(crate) fn equalities<DB: DatabaseLike>(
    scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
    select: &Select,
) -> Result<Equalities, LookupError> {
    let mut equalities = Equalities::default();
    for condition in conditions(select) {
        for (left, right) in policy_support::equalities(&condition) {
            match (named(scope, left)?, named(scope, right)?) {
                (Some(left), Some(right)) => equalities.pairs.push((left, right)),
                (Some(column), None) if is_value(right) => equalities.pinned.push(column),
                (None, Some(column)) if is_value(left) => equalities.pinned.push(column),
                _ => {}
            }
        }
    }
    Ok(equalities)
}

/// The expressions a query orders by.
pub(crate) fn order_of(query: &Query) -> Vec<&Expr> {
    let Some(OrderBy {
        kind: OrderByKind::Expressions(keys),
        ..
    }) = &query.order_by
    else {
        return Vec::new();
    };
    keys.iter().map(|key| &key.expr).collect()
}

/// Whether every expression of `keys` is ordered by, as written or as a
/// column `known` holds.
fn covers<DB: DatabaseLike>(
    scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
    keys: &[&Expr],
    order: &[&Expr],
    known: &[Named],
) -> Result<bool, LookupError> {
    for key in keys {
        let written = key.to_string();
        if !order.iter().any(|ordered| ordered.to_string() == written)
            && !named(scope, key)?.is_some_and(|column| known.contains(&column))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The select-list expression an `ORDER BY` or `GROUP BY` key names, the
/// way PostgreSQL reads a bare key: an ordinal names the output at that
/// position, and a name an output alias carries names that output. Any other
/// key, and an ordinal past a wildcard, stands for itself.
fn target<'s>(select: &'s Select, key: &'s Expr) -> &'s Expr {
    let output = |item: &'s SelectItem| match item {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias {
            expr: expression, ..
        } => Some(expression),
        _ => None,
    };
    match key {
        Expr::Value(ValueWithSpan {
            value: Value::Number(number, _),
            ..
        }) => number
            .parse::<usize>()
            .ok()
            .and_then(|position| select.projection.get(..position))
            .and_then(|before| before.iter().map(output).collect::<Option<Vec<_>>>())
            .and_then(|outputs| outputs.last().copied())
            .unwrap_or(key),
        Expr::Identifier(name) => select
            .projection
            .iter()
            .find_map(|item| match item {
                SelectItem::ExprWithAlias { expr, alias }
                    if normalize_identifier(&alias.value, alias.quote_style.is_some())
                        == normalize_identifier(&name.value, name.quote_style.is_some()) =>
                {
                    Some(expr)
                }
                _ => None,
            })
            .unwrap_or(key),
        _ => key,
    }
}

/// The relations whose columns the select list of `select` reads.
fn projected<DB: DatabaseLike>(
    scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
    select: &Select,
    instances: &[Instance<'_, DB>],
) -> Result<Vec<String>, LookupError> {
    let mut read = Vec::new();
    for item in &select.projection {
        match item {
            SelectItem::Wildcard(_) => {
                read.extend(instances.iter().map(|instance| instance.name.clone()));
            }
            SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::ObjectName(name), _) => {
                read.extend(name.0.last().and_then(|part| part.as_ident()).map(|ident| {
                    normalize_identifier(&ident.value, ident.quote_style.is_some()).into_owned()
                }));
            }
            _ => OwnLevel::new(|expression: &Expr| {
                read.extend(named(scope, expression)?.map(|(relation, _)| relation));
                Ok(())
            })
            .over(item)?,
        }
    }
    Ok(read)
}

/// Whether `order` gives every row of `select` its own position: each
/// relation the select list reads pinned by a unique key that the order or
/// the equalities cover, or the group keys or the `DISTINCT` list covered.
/// Rows that differ only in relations the select list does not read look
/// the same in the result, so those relations need no pin. `None` when a
/// `FROM` item is not a plain catalog table.
pub(crate) fn determined<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
    select: &Select,
    order: &[&Expr],
) -> Result<Option<bool>, LookupError> {
    let database = truths.database();
    let Some(instances) = instances(database, select) else {
        return Ok(None);
    };
    let order: Vec<&Expr> = order.iter().map(|key| target(select, key)).collect();
    let equalities = equalities(scope, select)?;
    let mut known = equalities.pinned;
    for expression in &order {
        known.extend(named(scope, expression)?);
    }
    if let GroupByExpr::Expressions(keys, _) = &select.group_by
        && !keys.is_empty()
    {
        let keys: Vec<&Expr> = keys.iter().map(|key| target(select, key)).collect();
        return covers(scope, &keys, &order, &known).map(Some);
    }
    if let Some(Distinct::Distinct) = select.distinct {
        let listed: Vec<&Expr> = select
            .projection
            .iter()
            .filter_map(|item| match item {
                SelectItem::UnnamedExpr(expression)
                | SelectItem::ExprWithAlias {
                    expr: expression, ..
                } => Some(expression),
                _ => None,
            })
            .collect();
        if listed.len() == select.projection.len() && covers(scope, &listed, &order, &known)? {
            return Ok(Some(true));
        }
    }
    let read = projected(scope, select, &instances)?;
    let mut pinned: Vec<bool> = instances
        .iter()
        .map(|instance| !read.contains(&instance.name))
        .collect();
    let mut changed = true;
    while changed {
        changed = false;
        for (index, instance) in instances.iter().enumerate() {
            if pinned[index] {
                continue;
            }
            let covered = unique_keys(truths, instance.table)?.iter().any(|key| {
                key.iter().all(|column| {
                    known.contains(&(
                        instance.name.clone(),
                        column.stored_column_name().into_owned(),
                    ))
                })
            });
            if covered {
                pinned[index] = true;
                changed = true;
                for column in instance.table.columns(database)? {
                    known.push((
                        instance.name.clone(),
                        column.stored_column_name().into_owned(),
                    ));
                }
            }
        }
        for (left, right) in &equalities.pairs {
            match (known.contains(left), known.contains(right)) {
                (true, false) => known.push(right.clone()),
                (false, true) => known.push(left.clone()),
                _ => continue,
            }
            changed = true;
        }
    }
    Ok(Some(pinned.into_iter().all(|pinned| pinned)))
}

/// The `(child column, parent column)` pairs of one foreign key.
pub(crate) type KeyPairs<'db, DB> = Vec<(
    &'db <DB as DatabaseLike>::Column,
    &'db <DB as DatabaseLike>::Column,
)>;

/// The `(child column, parent column)` pairs of `foreign_key`.
pub(crate) fn key_pairs<'db, DB: DatabaseLike>(
    database: &'db DB,
    foreign_key: &'db DB::ForeignKey,
) -> Result<KeyPairs<'db, DB>, LookupError> {
    Ok(foreign_key
        .host_columns(database)?
        .zip(foreign_key.referenced_columns(database)?)
        .collect())
}

/// A reference from columns of one table into a table, through a foreign
/// key of the schema or one the deployment declares.
pub(crate) struct Reference<'db, DB: DatabaseLike> {
    /// The `(child column, parent column)` pairs, in key order.
    pub(crate) pairs: KeyPairs<'db, DB>,
    /// The table the parent columns belong to.
    pub(crate) referenced: &'db DB::Table,
}

impl<'db, DB: DatabaseLike> Reference<'db, DB> {
    /// The reference `foreign_key` makes.
    pub(crate) fn of(
        database: &'db DB,
        foreign_key: &'db DB::ForeignKey,
    ) -> Result<Self, LookupError> {
        Ok(Self {
            pairs: key_pairs(database, foreign_key)?,
            referenced: foreign_key.referenced_table(database)?,
        })
    }

    /// The child columns, in key order.
    pub(crate) fn host_columns(&self) -> impl Iterator<Item = &'db DB::Column> + '_ {
        self.pairs.iter().map(|&(host, _)| host)
    }
}

/// The columns whose values `columns` fix: `columns` themselves, and the host
/// columns of every reference whose fixed columns land on a unique key of
/// the table it references, followed until no reference fixes more.
pub(crate) fn determined_by<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    references: &[Reference<'db, DB>],
    columns: &[&'db DB::Column],
) -> Result<Vec<&'db DB::Column>, LookupError> {
    let mut determined = columns.to_vec();
    let mut pending: Vec<&Reference<'db, DB>> = references.iter().collect();
    loop {
        let before = pending.len();
        let mut remaining = Vec::with_capacity(before);
        for reference in pending {
            let reached: Vec<&DB::Column> = reference
                .pairs
                .iter()
                .filter(|(host, _)| determined.contains(host))
                .map(|&(_, referenced)| referenced)
                .collect();
            if identifying_keys(truths, reference.referenced)?
                .iter()
                .any(|key| key.iter().all(|column| reached.contains(column)))
            {
                for host in reference.host_columns() {
                    if !determined.contains(&host) {
                        determined.push(host);
                    }
                }
            } else {
                remaining.push(reference);
            }
        }
        if remaining.len() == before {
            return Ok(determined);
        }
        pending = remaining;
    }
}

/// The unique keys of `table` through which an equality matches at most one
/// row, its primary key included.
pub(crate) fn identifying_keys<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    table: &'db DB::Table,
) -> Result<Vec<Key<'db, DB>>, LookupError> {
    let database = truths.database();
    let mut keys = equality_keys(truths, table)?;
    keys.push(table.primary_key_columns(database)?.collect());
    keys.retain(|key| !key.is_empty());
    Ok(keys)
}

/// Whether `foreign_key` checks every row in which no column of `columns` is
/// `NULL`, which an enforced key does under `MATCH FULL` or when no row may
/// hold `NULL` in another host column while every column of `columns` holds
/// a value, since `MATCH SIMPLE` skips a row with a `NULL` in its key. A
/// `NOT ENFORCED` key checks no row.
pub(crate) fn checked_whenever_set<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    foreign_key: &DB::ForeignKey,
    columns: &[&DB::Column],
) -> Result<bool, LookupError> {
    let database = truths.database();
    if !foreign_key.is_enforced(database) {
        return Ok(false);
    }
    if foreign_key.match_full(database) {
        return Ok(true);
    }
    for host in foreign_key.host_columns(database)? {
        if !columns.contains(&host) && may_hold_null_beside(truths, host, columns)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether every row of the table holding `foreign_key` with a value in
/// `column` references a row at the end of every statement.
pub(crate) fn binds<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    foreign_key: &DB::ForeignKey,
    column: &DB::Column,
) -> Result<bool, LookupError> {
    let database = truths.database();
    Ok(checked_each_statement(database, foreign_key)?
        && checked_whenever_set(truths, foreign_key, &[column])?)
}

/// Whether every row of the table holding `foreign_key` that the key checks
/// references a row at the end of every statement, as an enforced,
/// validated and not deferrable key of a table nothing inherits from does.
pub(crate) fn checked_each_statement<DB: DatabaseLike>(
    database: &DB,
    foreign_key: &DB::ForeignKey,
) -> Result<bool, LookupError> {
    Ok(foreign_key.is_enforced(database)
        && foreign_key.deferral(database) == ConstraintDeferral::NotDeferrable
        && foreign_key.is_validated(database)?
        && no_inheritors(database, foreign_key.host_table(database))?)
}

/// Whether no table inherits from `table`, whose keys and constraints would
/// leave the rows of such a table unchecked although a read of `table`
/// yields them.
pub(crate) fn no_inheritors<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
) -> Result<bool, LookupError> {
    Ok(table.inheritors(database)?.next().is_none())
}

/// Whether `holds` is true of `column` or of a column its non-`NULL` values
/// must equal, followed along chains of foreign keys that
/// [`checked_whenever_set`] forces that equality through.
pub(crate) fn holds_through_references<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    column: &'db DB::Column,
    holds: impl Fn(&DB::Column) -> Result<bool, LookupError>,
) -> Result<bool, LookupError> {
    let database = truths.database();
    let mut pending = vec![column];
    let mut visited = Vec::new();
    while let Some(current) = pending.pop() {
        if visited.contains(&current) {
            continue;
        }
        visited.push(current);
        if holds(current)? {
            return Ok(true);
        }
        for foreign_key in current.foreign_keys(database)? {
            if !checked_whenever_set(truths, foreign_key, &[current])? {
                continue;
            }
            pending.extend(
                key_pairs(database, foreign_key)?
                    .into_iter()
                    .filter_map(|(host, referenced)| (host == current).then_some(referenced)),
            );
        }
    }
    Ok(false)
}

/// Whether `wider` checks every row `narrower` holds against the same
/// referenced columns: it is enforced, its column pairs contain those of
/// `narrower`, and no extra column of `wider` may hold `NULL` while a column
/// of `narrower` holds a value, since `MATCH SIMPLE` lets a row with a
/// `NULL` extra column escape it.
pub(crate) fn checks_every_row_of<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    wider: &DB::ForeignKey,
    narrower: &DB::ForeignKey,
) -> Result<bool, LookupError> {
    let database = truths.database();
    if !wider.is_enforced(database) {
        return Ok(false);
    }
    let wider_pairs = key_pairs(database, wider)?;
    let narrower_pairs = key_pairs(database, narrower)?;
    if !narrower_pairs.iter().all(|pair| wider_pairs.contains(pair)) {
        return Ok(false);
    }
    if wider.match_full(database) {
        return Ok(true);
    }
    let narrower_hosts: Vec<&DB::Column> = narrower_pairs.iter().map(|(host, _)| *host).collect();
    for (host_column, _) in &wider_pairs {
        if narrower_hosts.contains(host_column) {
            continue;
        }
        let mut set_beside = false;
        for narrower_host in &narrower_hosts {
            if !may_hold_null_beside(truths, host_column, &[*narrower_host])? {
                set_beside = true;
                break;
            }
        }
        if !set_beside {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The column pairs of each foreign key of `child` that references
/// `parent`.
pub(crate) fn references<'db, DB: DatabaseLike>(
    database: &'db DB,
    child: &'db DB::Table,
    parent: &'db DB::Table,
) -> Result<Vec<KeyPairs<'db, DB>>, LookupError> {
    let mut found = Vec::new();
    for foreign_key in child.foreign_keys(database)? {
        if foreign_key.referenced_table(database)? == parent {
            found.push(key_pairs(database, foreign_key)?);
        }
    }
    Ok(found)
}

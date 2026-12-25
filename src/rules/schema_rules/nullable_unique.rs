//! Submodule providing the `NullableUniqueColumn` rule.

use crate::rules::truth_support::Truths;
use sql_traits::{
    errors::LookupError,
    traits::{ColumnLike, DatabaseLike, IndexLike, TableIndexLike, TableLike},
};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        external_key_support::external_references,
        key_support::{Key, Reference, nullable_host_columns, unique_keys},
        null_support::{may_hold_null, may_hold_null_where, null_together},
    },
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

/// Whether `column` is a nullable column of a foreign key of its table,
/// local or among its `external` references, whose nullable columns the
/// table's enforced and validated checks keep `NULL` together, so a `NULL`
/// there means the row references nothing.
fn is_optional_reference<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    external: &[Reference<'_, DB>],
    column: &DB::Column,
) -> Result<bool, LookupError> {
    let database = truths.database();
    let table = column.table(database);
    for foreign_key in column.foreign_keys(database)? {
        let nullable = nullable_host_columns(truths, foreign_key)?;
        if null_together(truths, table, &nullable)? {
            return Ok(true);
        }
    }
    for reference in external
        .iter()
        .filter(|reference| reference.host_columns().any(|host| host == column))
    {
        let mut nullable = Vec::new();
        for host in reference.host_columns() {
            if may_hold_null(truths, host)? {
                nullable.push(host);
            }
        }
        if null_together(truths, table, &nullable)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The columns of a unique index that treats nulls as distinct whose
/// indexed rows, those its predicate holds true on, may hold `NULL`, other
/// than optional references, none when its columns span one of the table's
/// `keys` and so already tell its rows apart.
fn nullable_columns<DB: DatabaseLike, I: TableIndexLike<DB = DB>>(
    truths: Truths<'_, DB>,
    external: &[Reference<'_, DB>],
    keys: &[Key<'_, DB>],
    index: &I,
) -> Result<Vec<String>, LookupError> {
    let database = truths.database();
    if !index.nulls_distinct() {
        return Ok(Vec::new());
    }
    let columns: Vec<&DB::Column> = index.columns(database)?.collect();
    if keys
        .iter()
        .any(|key| key.iter().all(|column| columns.contains(column)))
    {
        return Ok(Vec::new());
    }
    let predicate = index.predicate();
    let mut nullable = Vec::new();
    for column in columns {
        if may_hold_null_where(truths, column, predicate.as_slice())?
            && !is_optional_reference(truths, external, column)?
        {
            nullable.push(format!("'{}'", column.column_name()));
        }
    }
    Ok(nullable)
}

schema_rule!(
    /// Struct defining a rule that reports a unique constraint or unique
    /// index over a nullable column without `NULLS NOT DISTINCT`. A column
    /// that the table's enforced and validated checks keep from `NULL`, as
    /// `CHECK (slug IS NOT NULL)` does, counts as `NOT NULL`. So does a
    /// column that the predicate of a partial unique index keeps from `NULL`
    /// in every row the index holds. Under `WHERE repeat_id IS NOT NULL`
    /// that is `repeat_id`, and also `repeat_namespace_id` when
    /// `CHECK ((repeat_namespace_id IS NULL) = (repeat_id IS NULL))` keeps
    /// the two `NULL` together.
    ///
    /// An optional reference, a foreign key column whose `NULL` means the
    /// row references nothing, is exempt, since distinct `NULL`s there let
    /// many rows reference nothing. That holds for the one nullable column
    /// of a key, such as `invitation_id` under
    /// `FOREIGN KEY (tenant_id, invitation_id)` with `tenant_id` `NOT NULL`,
    /// and for each nullable column of a key whose nullable columns the
    /// table's enforced and validated checks keep `NULL` together, such as
    /// `invitation_namespace_id` and `invitation_id` under
    /// `CHECK ((invitation_namespace_id IS NULL) = (invitation_id IS NULL))`.
    /// A foreign key the deployment declares
    /// with [`Deployment::with_external_foreign_key`](crate::deployment::Deployment::with_external_foreign_key)
    /// exempts its columns the same way. A constraint spanning a unique key
    /// that already tells rows apart is exempt too, such as
    /// `UNIQUE (id, parent_id)` beside `id` `PRIMARY KEY` as the target of a
    /// foreign key into `(id, parent_id)`.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = NullableUniqueColumn::default().into();
    /// let distinct = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (email TEXT UNIQUE);").unwrap();
    /// assert!(constrainer.validate_schema(&distinct).is_err());
    /// let not_distinct = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (email TEXT UNIQUE NULLS NOT DISTINCT);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&not_distinct).is_ok());
    /// ```
    NullableUniqueColumn,
    LintGroup::Pedantic,
    "A unique constraint treats every NULL as distinct by default, so rows that hold NULL in a constrained column can repeat everything else.",
    Some("https://www.postgresql.org/docs/current/ddl-constraints.html"),
    RuleExample {
        bad: "CREATE TABLE users (email TEXT UNIQUE);",
        good: "CREATE TABLE users (email TEXT UNIQUE NULLS NOT DISTINCT);",
    }
);

impl<DB: DatabaseLike> SchemaRule for NullableUniqueColumn<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let truths = reporter.truths();
        let deployment = reporter.deployment();
        for table in database.tables() {
            let external = external_references(database, deployment, table)?;
            let keys = unique_keys(truths, table)?;
            let mut found: Vec<(Option<&str>, Vec<String>)> = Vec::new();
            for index in table.unique_indices(database)? {
                found.push((
                    index.name(),
                    nullable_columns(truths, &external, &keys, index)?,
                ));
            }
            for index in table.indices(database)?.filter(|index| index.is_unique()) {
                found.push((
                    index.name(),
                    nullable_columns(truths, &external, &keys, index)?,
                ));
            }
            let name = table.table_name();
            for (index, columns) in found.into_iter().filter(|(_, columns)| !columns.is_empty()) {
                let columns = columns.join(", ");
                let index = index.map_or_else(
                    || format!("unique ({columns})"),
                    |index| format!("'{index}'"),
                );
                reporter.table(
                    table,
                    format!("Unique constraint {index} on '{name}' covers nullable {columns} and treats NULLs as distinct, so rows with a NULL there can repeat the rest."),
                    match Engine::of(database) {
                        Engine::PostgreSql => "Add NULLS NOT DISTINCT, or declare the columns NOT NULL, unless repeated NULLs are intended.",
                        Engine::Sqlite => "Declare the columns NOT NULL, unless repeated NULLs are intended.",
                    }.to_owned(),
                )?;
            }
        }
        Ok(())
    }
}

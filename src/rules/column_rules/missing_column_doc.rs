//! Submodule providing the `MissingColumnDoc` rule.

use sql_traits::traits::{ColumnLike, DatabaseLike, TableLike};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{ColumnRule, Constrainer, GenericConstrainer, Reporter},
};

rule_definition!(
    /// Struct defining a rule that reports a column without documentation,
    /// except a column of a partition, which PostgreSQL does not give its
    /// parent's column comments.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MissingColumnDoc::default().into();
    ///
    /// let undocumented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (
    ///          -- The note's identifier.
    ///          id INT PRIMARY KEY,
    ///          body TEXT NOT NULL
    ///      );",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&undocumented).is_err());
    ///
    /// let documented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (
    ///          -- The note's identifier.
    ///          id INT PRIMARY KEY,
    ///          -- What the note says.
    ///          body TEXT NOT NULL
    ///      );",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&documented).is_ok());
    /// ```
    MissingColumnDoc,
    register_column_rule,
    LintGroup::Restriction,
    "A column without documentation leaves its meaning, unit and allowed values to be guessed from its name and type.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TABLE notes (\n\
    -- The note's identifier.\n\
    id INT PRIMARY KEY,\n\
    body TEXT NOT NULL\n\
);",
        good: "CREATE TABLE notes (\n\
    -- The note's identifier.\n\
    id INT PRIMARY KEY,\n\
    -- What the note says.\n\
    body TEXT NOT NULL\n\
);",
    }
);

impl<DB: DatabaseLike> ColumnRule for MissingColumnDoc<DB> {
    type Database = DB;

    fn check_column(
        &self,
        database: &Self::Database,
        column: &<Self::Database as DatabaseLike>::Column,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let table = column.table(database);
        if column.column_doc(database)?.is_some() || table.is_partition(database)? {
            return Ok(());
        }
        let column_name = column.column_name();
        let table_name = table.table_name();
        reporter.column(
            column,
            format!("Column '{column_name}' of table '{table_name}' has no documentation."),
            format!(
                "Document column '{column_name}' with a comment block above it or with COMMENT ON COLUMN."
            ),
        )?;
        Ok(())
    }
}

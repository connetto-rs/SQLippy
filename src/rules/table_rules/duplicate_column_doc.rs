//! Submodule providing the `DuplicateColumnDoc` rule.

use sql_traits::traits::{ColumnLike, DatabaseLike, TableLike};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::documentation_support::repeated_documentation,
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

rule_definition!(
    /// Struct defining a rule that reports a column documented with the same
    /// words as an earlier column of its table.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = DuplicateColumnDoc::default().into();
    ///
    /// let copied = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (
    ///          -- When the note was written.
    ///          created_at TIMESTAMPTZ NOT NULL,
    ///          -- When the note was written.
    ///          updated_at TIMESTAMPTZ NOT NULL
    ///      );",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&copied).is_err());
    ///
    /// let distinct = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (
    ///          -- When the note was written.
    ///          created_at TIMESTAMPTZ NOT NULL,
    ///          -- When the note was last edited.
    ///          updated_at TIMESTAMPTZ NOT NULL
    ///      );",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&distinct).is_ok());
    /// ```
    DuplicateColumnDoc,
    register_table_rule,
    LintGroup::Suspicious,
    "Two columns of one table documented with the same words usually means a comment was copied and not rewritten for the second column.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TABLE notes (\n\
    id INT PRIMARY KEY,\n\
    -- When the note was written.\n\
    created_at TIMESTAMPTZ NOT NULL,\n\
    -- When the note was written.\n\
    updated_at TIMESTAMPTZ NOT NULL\n\
);",
        good: "CREATE TABLE notes (\n\
    id INT PRIMARY KEY,\n\
    -- When the note was written.\n\
    created_at TIMESTAMPTZ NOT NULL,\n\
    -- When the note was last edited.\n\
    updated_at TIMESTAMPTZ NOT NULL\n\
);",
    }
);

impl<DB: DatabaseLike> TableRule for DuplicateColumnDoc<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let mut documented = Vec::new();
        for column in table.columns(database)? {
            if let Some(documentation) = column.column_doc(database)? {
                documented.push((column, documentation));
            }
        }
        let table_name = table.table_name();
        for (later, earlier) in repeated_documentation(documented) {
            let later_name = later.column_name();
            let earlier_name = earlier.column_name();
            reporter.column(
                later,
                format!(
                    "Column '{later_name}' of table '{table_name}' has the same documentation as column '{earlier_name}'."
                ),
                format!(
                    "Rewrite the documentation of column '{later_name}' to describe that column."
                ),
            )?;
        }
        Ok(())
    }
}

//! Submodule providing the `MissingTableDoc` rule.

use sql_traits::traits::{DatabaseLike, TableLike};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

rule_definition!(
    /// Struct defining a rule that reports a table without documentation,
    /// except a partition, which PostgreSQL does not give its parent's
    /// comment and which rows reach through its parent.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MissingTableDoc::default().into();
    ///
    /// let undocumented =
    ///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE notes (id INT PRIMARY KEY);").unwrap();
    /// assert!(constrainer.validate_schema(&undocumented).is_err());
    ///
    /// let documented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- Notes users write.
    ///      CREATE TABLE notes (id INT PRIMARY KEY);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&documented).is_ok());
    /// ```
    MissingTableDoc,
    register_table_rule,
    LintGroup::Restriction,
    "A table without documentation leaves what one of its rows stands for to be guessed from its name.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TABLE notes (id INT PRIMARY KEY);",
        good: "-- Notes users write.\nCREATE TABLE notes (id INT PRIMARY KEY);",
    }
);

impl<DB: DatabaseLike> TableRule for MissingTableDoc<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        if table.table_doc(database)?.is_some() || table.is_partition(database)? {
            return Ok(());
        }
        let table_name = table.table_name();
        reporter.table(
            table,
            format!("Table '{table_name}' has no documentation."),
            format!(
                "Document table '{table_name}' with a comment block above its CREATE TABLE or with COMMENT ON TABLE."
            ),
        )?;
        Ok(())
    }
}

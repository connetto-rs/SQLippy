//! Submodule providing the `DuplicateTableDoc` rule.

use std::collections::BTreeMap;

use sql_traits::traits::{DatabaseLike, TableLike};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::documentation_support::repeated_documentation,
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

schema_rule!(
    /// Struct defining a rule that reports a table documented with the same
    /// words as an earlier table of its schema, except partitions, whose
    /// documentation often names only their parent.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = DuplicateTableDoc::default().into();
    ///
    /// let copied = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- Notes users write.
    ///      CREATE TABLE notes (id INT PRIMARY KEY);
    ///      -- Notes users write.
    ///      CREATE TABLE tags (id INT PRIMARY KEY);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&copied).is_err());
    ///
    /// let distinct = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- Notes users write.
    ///      CREATE TABLE notes (id INT PRIMARY KEY);
    ///      -- Labels users attach to notes.
    ///      CREATE TABLE tags (id INT PRIMARY KEY);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&distinct).is_ok());
    /// ```
    DuplicateTableDoc,
    LintGroup::Suspicious,
    "Two tables of one schema documented with the same words usually means a comment was copied and not rewritten for the second table.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "-- Notes users write.\n\
CREATE TABLE notes (id INT PRIMARY KEY);\n\
-- Notes users write.\n\
CREATE TABLE tags (id INT PRIMARY KEY);",
        good: "-- Notes users write.\n\
CREATE TABLE notes (id INT PRIMARY KEY);\n\
-- Labels users attach to notes.\n\
CREATE TABLE tags (id INT PRIMARY KEY);",
    }
);

impl<DB: DatabaseLike> SchemaRule for DuplicateTableDoc<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let mut schemas: BTreeMap<Option<&str>, Vec<_>> = BTreeMap::new();
        for table in database.tables() {
            if let Some(documentation) = table.table_doc(database)?
                && !table.is_partition(database)?
            {
                schemas
                    .entry(table.table_schema())
                    .or_default()
                    .push((table, documentation));
            }
        }
        for documented in schemas.into_values() {
            for (later, earlier) in repeated_documentation(documented) {
                let later_name = later.table_name();
                let earlier_name = earlier.table_name();
                reporter.table(
                    later,
                    format!(
                        "Table '{later_name}' has the same documentation as table '{earlier_name}'."
                    ),
                    format!(
                        "Rewrite the documentation of table '{later_name}' to describe that table."
                    ),
                )?;
            }
        }
        Ok(())
    }
}

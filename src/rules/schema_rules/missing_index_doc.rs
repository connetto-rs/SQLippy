//! Submodule providing the `MissingIndexDoc` rule.

use sql_traits::traits::{DatabaseLike, IndexLike, TableIndexLike, TableLike, ViewLike};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

schema_rule!(
    /// Struct defining a rule that reports an index created with
    /// `CREATE INDEX` without documentation. The index behind a primary key,
    /// unique or exclusion constraint is not reported, since the constraint
    /// documents why it exists. Indexes on partitions are not reported
    /// either, as PostgreSQL creates one on each partition for an index on
    /// the partitioned table and gives it none of that index's documentation.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MissingIndexDoc::default().into();
    ///
    /// let undocumented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, author INT);
    ///      CREATE INDEX notes_author ON notes (author);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&undocumented).is_err());
    ///
    /// let documented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, author INT);
    ///      -- Lists an author's notes on their profile page.
    ///      CREATE INDEX notes_author ON notes (author);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&documented).is_ok());
    /// ```
    MissingIndexDoc,
    LintGroup::Restriction,
    "An index without documentation leaves which queries it serves to be guessed, so nobody can tell whether dropping it is safe.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TABLE notes (id INT PRIMARY KEY, author INT);\n\
CREATE INDEX notes_author ON notes (author);",
        good: "CREATE TABLE notes (id INT PRIMARY KEY, author INT);\n\
-- Lists an author's notes on their profile page.\n\
CREATE INDEX notes_author ON notes (author);",
    }
);

impl<DB: DatabaseLike> SchemaRule for MissingIndexDoc<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for index in database.indexes() {
            let table = index.table(database);
            if index.index_doc(database)?.is_some() || table.is_partition(database)? {
                continue;
            }
            let table_name = table.table_name();
            let index_name = index.name().unwrap_or("unnamed");
            reporter.index(
                index,
                format!("Index '{index_name}' on '{table_name}' has no documentation."),
                format!(
                    "Document index '{index_name}' with a comment block above its CREATE INDEX or with COMMENT ON INDEX, naming the queries it serves."
                ),
            )?;
        }
        for view in database.materialized_views() {
            let view_name = view.view_name();
            for index in database.indexes_on_materialized_view(view)? {
                if index.index_doc(database)?.is_some() {
                    continue;
                }
                let index_name = index.name().unwrap_or("unnamed");
                reporter.materialized_view(
                    view,
                    format!(
                        "Index '{index_name}' on materialized view '{view_name}' has no documentation."
                    ),
                    format!(
                        "Document index '{index_name}' with a comment block above its CREATE INDEX or with COMMENT ON INDEX, naming the queries it serves."
                    ),
                )?;
            }
        }
        Ok(())
    }
}

//! Submodule providing the `MissingViewDoc` rule.

use sql_traits::traits::{DatabaseLike, ViewLike};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

schema_rule!(
    /// Struct defining a rule that reports a view or materialized view
    /// without documentation.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MissingViewDoc::default().into();
    ///
    /// let undocumented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);
    ///      CREATE VIEW drafts AS SELECT id FROM notes WHERE body IS NULL;",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&undocumented).is_err());
    ///
    /// let documented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);
    ///      -- Notes nobody has written yet.
    ///      CREATE VIEW drafts AS SELECT id FROM notes WHERE body IS NULL;",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&documented).is_ok());
    /// ```
    MissingViewDoc,
    LintGroup::Restriction,
    "A view without documentation leaves which rows it selects, and why, to be read from its query.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);\n\
CREATE VIEW drafts AS SELECT id FROM notes WHERE body IS NULL;",
        good: "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);\n\
-- Notes nobody has written yet.\n\
CREATE VIEW drafts AS SELECT id FROM notes WHERE body IS NULL;",
    }
);

impl<DB: DatabaseLike> SchemaRule for MissingViewDoc<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for view in database.views() {
            if view.view_doc(database)?.is_some() {
                continue;
            }
            let view_name = view.view_name();
            reporter.view(
                view,
                format!("View '{view_name}' has no documentation."),
                format!(
                    "Document view '{view_name}' with a comment block above its CREATE VIEW or with COMMENT ON VIEW."
                ),
            )?;
        }
        for view in database.materialized_views() {
            if view.view_doc(database)?.is_some() {
                continue;
            }
            let view_name = view.view_name();
            reporter.materialized_view(
                view,
                format!("Materialized view '{view_name}' has no documentation."),
                format!(
                    "Document materialized view '{view_name}' with a comment block above its CREATE MATERIALIZED VIEW or with COMMENT ON MATERIALIZED VIEW."
                ),
            )?;
        }
        Ok(())
    }
}

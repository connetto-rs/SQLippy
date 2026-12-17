//! Submodule providing the `MissingTriggerDoc` rule.

use sql_traits::traits::{DatabaseLike, TriggerLike};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::trigger_support::triggered_relations,
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

schema_rule!(
    /// Struct defining a rule that reports a trigger without documentation,
    /// except the copy PostgreSQL keeps of a partitioned table's trigger on
    /// each partition.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MissingTriggerDoc::default().into();
    ///
    /// let undocumented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);
    ///      CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
    ///      CREATE TRIGGER notes_touch BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&undocumented).is_err());
    ///
    /// let documented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);
    ///      CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
    ///      -- Stamps the edit time.
    ///      CREATE TRIGGER notes_touch BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&documented).is_ok());
    /// ```
    MissingTriggerDoc,
    LintGroup::Restriction,
    "A trigger without documentation leaves why a write to its table does more than the statement says to be read from its function body.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);\n\
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';\n\
CREATE TRIGGER notes_touch BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();",
        good: "CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);\n\
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';\n\
-- Stamps the edit time.\n\
CREATE TRIGGER notes_touch BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();",
    }
);

impl<DB: DatabaseLike> SchemaRule for MissingTriggerDoc<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for triggered in triggered_relations(database)? {
            let relation_name = triggered.name;
            for trigger in &triggered.triggers {
                if trigger.trigger_doc(database)?.is_some()
                    || trigger.parent_trigger(database)?.is_some()
                {
                    continue;
                }
                let trigger_name = trigger.name();
                triggered.report(
                    reporter,
                    format!("Trigger '{trigger_name}' on '{relation_name}' has no documentation."),
                    format!(
                        "Document trigger '{trigger_name}' with a comment block above its CREATE TRIGGER."
                    ),
                )?;
            }
        }
        Ok(())
    }
}

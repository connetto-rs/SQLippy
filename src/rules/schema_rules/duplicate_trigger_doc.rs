//! Submodule providing the `DuplicateTriggerDoc` rule.

use sql_traits::traits::{DatabaseLike, TriggerLike};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{documentation_support::repeated_documentation, trigger_support::triggered_relations},
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

schema_rule!(
    /// Struct defining a rule that reports a trigger documented with the same
    /// words as an earlier trigger on its table or view.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = DuplicateTriggerDoc::default().into();
    ///
    /// let copied = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);
    ///      CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
    ///      -- Stamps the edit time.
    ///      CREATE TRIGGER notes_insert BEFORE INSERT ON notes FOR EACH ROW EXECUTE FUNCTION touch();
    ///      -- Stamps the edit time.
    ///      CREATE TRIGGER notes_update BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&copied).is_err());
    ///
    /// let distinct = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);
    ///      CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
    ///      -- Stamps the creation time.
    ///      CREATE TRIGGER notes_insert BEFORE INSERT ON notes FOR EACH ROW EXECUTE FUNCTION touch();
    ///      -- Stamps the edit time.
    ///      CREATE TRIGGER notes_update BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&distinct).is_ok());
    /// ```
    DuplicateTriggerDoc,
    LintGroup::Suspicious,
    "Two triggers on one table documented with the same words usually means a comment was copied and not rewritten for the second trigger.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);\n\
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';\n\
-- Stamps the edit time.\n\
CREATE TRIGGER notes_insert BEFORE INSERT ON notes FOR EACH ROW EXECUTE FUNCTION touch();\n\
-- Stamps the edit time.\n\
CREATE TRIGGER notes_update BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();",
        good: "CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);\n\
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';\n\
-- Stamps the creation time.\n\
CREATE TRIGGER notes_insert BEFORE INSERT ON notes FOR EACH ROW EXECUTE FUNCTION touch();\n\
-- Stamps the edit time.\n\
CREATE TRIGGER notes_update BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();",
    }
);

impl<DB: DatabaseLike> SchemaRule for DuplicateTriggerDoc<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for triggered in triggered_relations(database)? {
            let mut documented = Vec::new();
            for trigger in triggered.triggers.iter().copied() {
                if let Some(documentation) = trigger.trigger_doc(database)? {
                    documented.push((trigger, documentation));
                }
            }
            let relation_name = triggered.name;
            for (later, earlier) in repeated_documentation(documented) {
                let later_name = later.name();
                let earlier_name = earlier.name();
                triggered.report(
                    reporter,
                    format!(
                        "Trigger '{later_name}' on '{relation_name}' has the same documentation as trigger '{earlier_name}'."
                    ),
                    format!(
                        "Rewrite the documentation of trigger '{later_name}' to describe that trigger."
                    ),
                )?;
            }
        }
        Ok(())
    }
}

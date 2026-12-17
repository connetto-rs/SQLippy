//! Submodule providing the `MomentStoredAsText` rule.

use sql_traits::{traits::DatabaseLike, utils::scalar_family::ScalarFamily};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::name_support::{NameHint, names_moment},
    traits::{ColumnRule, Constrainer, GenericConstrainer, Reporter},
};

/// A column named for a moment or a day and stored as text.
pub(super) const HINT: NameHint = NameHint {
    families: &[ScalarFamily::String],
    names: names_moment,
    holds: "a moment or a day",
    flaw: "which accepts impossible dates such as `2026-02-30` and orders `2026-1-9` after `2026-01-10`",
    resolution: "Declare it `timestamptz` for a moment, `date` for a day or `time` for a time of day, which refuse impossible values and order by time.",
};

rule_definition!(
    /// Struct defining a rule that reports a column whose name ends with a
    /// moment word, such as `created_at` or `start_date`, and whose type is
    /// text.
    ///
    /// The last word of the name is matched against the deployment's
    /// vocabularies, English unless it selects others, and the type is read
    /// through arrays and domains. [`ClientChosenTimestamp`](crate::rules::ClientChosenTimestamp)
    /// leaves the columns this rule reports to it.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MomentStoredAsText::default().into();
    /// let text = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (start_date TEXT);").unwrap();
    /// assert!(constrainer.validate_schema(&text).is_err());
    /// let date = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (start_date DATE);").unwrap();
    /// assert!(constrainer.validate_schema(&date).is_ok());
    /// ```
    MomentStoredAsText,
    register_column_rule,
    LintGroup::Pedantic,
    "Text compares a date by its characters, so impossible dates are stored and `2026-1-9` sorts after `2026-01-10` unless a check holds every value to one canonical spelling.",
    Some("https://www.postgresql.org/docs/current/datatype-datetime.html"),
    RuleExample {
        bad: "CREATE TABLE t (start_date TEXT);",
        good: "CREATE TABLE t (start_date DATE);",
    },
    Basis::Names
);

impl<DB: DatabaseLike> ColumnRule for MomentStoredAsText<DB> {
    type Database = DB;

    fn check_column(
        &self,
        database: &Self::Database,
        column: &<Self::Database as DatabaseLike>::Column,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        match Engine::of(database) {
            Engine::PostgreSql => HINT.check(database, column, reporter),
            Engine::Sqlite => NameHint {
                resolution: "Use canonical UTC `TEXT` with `CHECK (date(col) IS col)` for a day or `CHECK (datetime(col) IS col)` for a moment, replacing `col` with this column name.",
                ..HINT
            }
            .check_unless_constrained(database, column, reporter),
        }
    }
}

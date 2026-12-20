//! Submodule providing the `DuplicateFunctionDoc` rule.

use sql_traits::traits::{DatabaseLike, FunctionLike};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{documentation_support::repeated_documentation, function_reach_support::is_builtin},
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule, reporter::signature},
};

rule_definition!(
    /// Struct defining a rule that reports a function documented with the
    /// same words as an earlier function of its schema with another name.
    /// Overloads of one name often share their documentation, as all six
    /// overloads of PostgreSQL's `abs` read `absolute value`, so they are not
    /// compared with each other. PostgreSQL's own functions and the functions
    /// an extension creates are not reported.
    ///
    /// The rule does not run on SQLite, which has no stored functions.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = DuplicateFunctionDoc::default().into();
    ///
    /// let copied = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- Doubles its argument.
    ///      CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';
    ///      -- Doubles its argument.
    ///      CREATE FUNCTION thrice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 3';",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&copied).is_err());
    ///
    /// let overloads = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- Doubles its argument.
    ///      CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';
    ///      -- Doubles its argument.
    ///      CREATE FUNCTION twice(a NUMERIC) RETURNS NUMERIC LANGUAGE sql AS 'SELECT a * 2';",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&overloads).is_ok());
    /// ```
    DuplicateFunctionDoc,
    register_schema_rule,
    LintGroup::Pedantic,
    "Two functions of one schema with different names documented with the same words usually means a comment was copied and not rewritten for the second function.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "-- Doubles its argument.\n\
CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';\n\
-- Doubles its argument.\n\
CREATE FUNCTION thrice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 3';",
        good: "-- Doubles its argument.\n\
CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';\n\
-- Triples its argument.\n\
CREATE FUNCTION thrice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 3';",
    },
    Basis::Declared,
    &[Engine::PostgreSql]
);

impl<DB: DatabaseLike> SchemaRule for DuplicateFunctionDoc<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let mut schemas: Vec<Vec<(&DB::Function, &str)>> = Vec::new();
        for function in database.functions() {
            let target = function.target_name();
            if is_builtin(database, function) {
                continue;
            }
            let Some(documentation) = function.function_doc(database)? else {
                continue;
            };
            match schemas
                .iter_mut()
                .find(|documented| documented[0].0.target_name().schema() == target.schema())
            {
                Some(documented) => documented.push((function, documentation)),
                None => schemas.push(vec![(function, documentation)]),
            }
        }
        for documented in schemas {
            for (later, earlier) in repeated_documentation(documented) {
                if later.name() == earlier.name() {
                    continue;
                }
                let later_signature = signature(later, database);
                let earlier_signature = signature(earlier, database);
                reporter.function(
                    later,
                    format!(
                        "Function '{later_signature}' has the same documentation as function '{earlier_signature}'."
                    ),
                    format!(
                        "Rewrite the documentation of function '{later_signature}' to describe that function."
                    ),
                )?;
            }
        }
        Ok(())
    }
}

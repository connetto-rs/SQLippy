//! Submodule providing the `MissingFunctionDoc` rule.

use sql_traits::{
    structs::FunctionKind,
    traits::{DatabaseLike, FunctionLike},
};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, FunctionRule, GenericConstrainer, Reporter, reporter::signature},
};

rule_definition!(
    /// Struct defining a rule that reports a function or procedure without
    /// documentation. PostgreSQL's own functions in `pg_catalog` and the
    /// functions an extension creates are not reported.
    ///
    /// The rule does not run on SQLite, which has no stored functions.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MissingFunctionDoc::default().into();
    ///
    /// let undocumented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&undocumented).is_err());
    ///
    /// let documented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- Doubles its argument.
    ///      CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&documented).is_ok());
    /// ```
    MissingFunctionDoc,
    register_function_rule,
    LintGroup::Restriction,
    "A function without documentation leaves what it computes and when to call it to be read from its body.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';",
        good: "-- Doubles its argument.\nCREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';",
    },
    Basis::Declared,
    &[Engine::PostgreSql]
);

impl<DB: DatabaseLike> FunctionRule for MissingFunctionDoc<DB> {
    type Database = DB;

    fn check_function(
        &self,
        database: &Self::Database,
        function: &<Self::Database as DatabaseLike>::Function,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        if function.target_name().schema() == Some("pg_catalog")
            || function.function_doc(database)?.is_some()
        {
            return Ok(());
        }
        let (noun, command) = if function.kind(database)? == FunctionKind::Procedure {
            ("Procedure", "PROCEDURE")
        } else {
            ("Function", "FUNCTION")
        };
        let signature = signature(function, database);
        reporter.function(
            function,
            format!("{noun} '{signature}' has no documentation."),
            format!(
                "Document {signature} with a comment block above its CREATE {command} or with COMMENT ON {command} {signature} IS '...'."
            ),
        )?;
        Ok(())
    }
}

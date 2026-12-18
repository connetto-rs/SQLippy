//! Submodule providing the `DefinerWithoutOwner` rule.

use sql_traits::{
    structs::FunctionKind,
    traits::{DatabaseLike, FunctionLike},
};
use sqlparser::ast::FunctionSecurity;

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, FunctionRule, GenericConstrainer, Reporter, reporter::signature},
};

/// Struct defining a rule that reports a `SECURITY DEFINER` function whose
/// owner the schema never names.
///
/// PostgreSQL makes the role running `CREATE FUNCTION` the owner, so a
/// function no `ALTER FUNCTION ... OWNER TO` hands over, and that the schema
/// creates under no role `SET ROLE` or `SET SESSION AUTHORIZATION` names,
/// runs with the rights of whoever applies the schema.
///
/// The rule does not run on SQLite, which has no stored functions.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = DefinerWithoutOwner::default().into();
/// let function = "CREATE FUNCTION answer() RETURNS INT LANGUAGE sql SECURITY DEFINER
///     SET search_path = pg_catalog, pg_temp AS 'SELECT 42';";
///
/// let unowned = ParserDB::parse(&PostgreSqlDialect {}, function).unwrap();
/// assert!(constrainer.validate_schema(&unowned).is_err());
///
/// let owned = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "CREATE ROLE answerer NOLOGIN; {function} ALTER FUNCTION answer() OWNER TO answerer;"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&owned).is_ok());
/// ```
pub struct DefinerWithoutOwner<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for DefinerWithoutOwner<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<DefinerWithoutOwner<DB>> for GenericConstrainer<DB> {
    fn from(rule: DefinerWithoutOwner<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_function_rule(Box::new(rule));
        constrainer
    }
}

impl<DB> Rule for DefinerWithoutOwner<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(DefinerWithoutOwner),
            group: LintGroup::Suspicious,
            rationale: "A `SECURITY DEFINER` function whose owner the schema never names is owned by the role that applies the schema, often a superuser or the database owner, so its body bypasses row-level security and every grant written for its job.",
            source: Some(
                "https://www.postgresql.org/docs/current/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE FUNCTION answer() RETURNS INT LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT 42';",
                good: "CREATE ROLE answerer NOLOGIN;\n\
CREATE FUNCTION answer() RETURNS INT LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT 42';\n\
ALTER FUNCTION answer() OWNER TO answerer;",
            },
        };
        &METADATA
    }

    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }
}

impl<DB: DatabaseLike> FunctionRule for DefinerWithoutOwner<DB> {
    type Database = DB;

    fn check_function(
        &self,
        database: &Self::Database,
        function: &<Self::Database as DatabaseLike>::Function,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        if function.security_mode() != FunctionSecurity::Definer
            || function.owner(database)?.is_some()
        {
            return Ok(());
        }
        let (noun, command) = if function.kind(database)? == FunctionKind::Procedure {
            ("procedure", "PROCEDURE")
        } else {
            ("function", "FUNCTION")
        };
        let signature = signature(function, database);
        reporter.function(
            function,
            format!(
                "`SECURITY DEFINER` {noun} '{signature}' has no owner the schema names, so it runs with the rights of the role the schema runs as."
            ),
            format!(
                "ALTER {command} {signature} OWNER TO a role the schema creates and grants only what the body needs."
            ),
        )
    }
}

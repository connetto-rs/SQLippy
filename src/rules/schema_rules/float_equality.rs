//! Submodule providing the `FloatEquality` rule.

use sql_traits::traits::DatabaseLike;
use sqlparser::ast::Statement;

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::float_equality_support::{Operands, check_schema, check_statement},
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports exact equality on `real` or `double
/// precision` values that are all stored columns, parameters or literals.
///
/// Such values round-trip to the same bits, so `d = 0.3` usually holds for
/// the row that stored `0.3`, yet it still rests on two values matching to
/// the last bit, which a value computed elsewhere before it was stored need
/// not. Equality and its exemptions are those of
/// [`ComputedFloatEquality`](crate::rules::ComputedFloatEquality), which
/// reports an equality once one of its values is computed. The rule reads
/// views, materialized views, policies, table check constraints, SQL and
/// PL/pgSQL function bodies and, as a query rule, statements.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = FloatEquality::default().into();
/// let stored = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE m (id INT, d FLOAT8); CREATE VIEW v AS SELECT id FROM m WHERE d = 0.3;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&stored).is_err());
/// let exact = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE m (id INT, n NUMERIC); CREATE VIEW v AS SELECT id FROM m WHERE n = 0.3;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&exact).is_ok());
/// ```
pub struct FloatEquality<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for FloatEquality<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<FloatEquality<DB>> for GenericConstrainer<DB> {
    fn from(rule: FloatEquality<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(FloatEquality::default()));
        constrainer
    }
}

impl<DB> Rule for FloatEquality<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql, Engine::Sqlite]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(FloatEquality),
            group: LintGroup::Pedantic,
            rationale: "Exact equality on floating-point values holds only for values that match to the last bit, which a value rounded anywhere before it was stored need not.",
            source: Some(
                "https://www.postgresql.org/docs/current/datatype-numeric.html#DATATYPE-FLOAT",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE m (id INT PRIMARY KEY, d DOUBLE PRECISION);\n\
SELECT id FROM m WHERE d = 0.3;",
                good: "CREATE TABLE m (id INT PRIMARY KEY, n NUMERIC);\n\
SELECT id FROM m WHERE n = 0.3;",
            },
        };
        &METADATA
    }
}

impl<DB: DatabaseLike> SchemaRule for FloatEquality<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_schema(Operands::Stored, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for FloatEquality<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(Operands::Stored, database, statement, reporter)
    }
}

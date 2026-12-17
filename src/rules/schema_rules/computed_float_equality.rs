//! Submodule providing the `ComputedFloatEquality` rule.

use sql_traits::traits::DatabaseLike;
use sqlparser::ast::Statement;

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::float_equality_support::{Operands, check_schema, check_statement},
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports exact equality on a computed `real`
/// or `double precision` value.
///
/// Floating-point arithmetic rounds, so `d * 3 = 0.3` and `avg(d) = 2.5` can
/// be false for values that are equal in exact arithmetic. A value is
/// computed when arithmetic, an aggregate such as `sum` or `avg`, a function
/// returning a float, or a cast from another type or from `double
/// precision` to `real` produces it, and a column of a subquery or a CTE is
/// computed when the expression defining it is. Signs, `abs` and the
/// functions returning one of their arguments, such as `coalesce`, `min` and
/// `lag`, compute nothing. Equality covers `=`, `<>`, `IN`, `= ANY`, `<>
/// ALL`, a simple `CASE`, `NULLIF`, `IS [NOT] DISTINCT FROM`, `GROUP BY`,
/// `DISTINCT`, `DISTINCT ON`, an aggregate's `DISTINCT`, `PARTITION BY`, the
/// ties of `rank()`, `dense_rank()`, `percent_rank()` and `cume_dist()`, and
/// `UNION`, `INTERSECT` and `EXCEPT` other than `UNION ALL`. Ordering
/// operators are not equality. A comparison with `'NaN'`, `'Infinity'` or
/// `'-Infinity'` is exact and passes, and so does one with the literal `0`
/// unless the other operand is computed, since a computed difference
/// compared with zero is the classic failure. An equality whose values are
/// all stored, parameters or literals is left to
/// [`FloatEquality`](crate::rules::FloatEquality). The rule reads views,
/// materialized views, policies, table check constraints, SQL and PL/pgSQL
/// function bodies and, as a query rule, statements.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = ComputedFloatEquality::default().into();
/// let computed = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE m (id INT, d FLOAT8); CREATE VIEW v AS SELECT id FROM m WHERE d * 3 = 0.3;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&computed).is_err());
/// let tolerance = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE m (id INT, d FLOAT8); CREATE VIEW v AS SELECT id FROM m WHERE abs(d * 3 - 0.3) < 1e-9;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&tolerance).is_ok());
/// ```
pub struct ComputedFloatEquality<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for ComputedFloatEquality<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<ComputedFloatEquality<DB>> for GenericConstrainer<DB> {
    fn from(rule: ComputedFloatEquality<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(ComputedFloatEquality::default()));
        constrainer
    }
}

impl<DB> Rule for ComputedFloatEquality<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql, Engine::Sqlite]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(ComputedFloatEquality),
            group: LintGroup::Suspicious,
            rationale: "Floating-point arithmetic rounds, so a computed value compared by exact equality can differ from a value that is equal in exact arithmetic, as 0.1 + 0.2 = 0.3 is false.",
            source: Some(
                "https://www.postgresql.org/docs/current/datatype-numeric.html#DATATYPE-FLOAT",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE m (id INT PRIMARY KEY, d DOUBLE PRECISION);\n\
SELECT id FROM m WHERE d * 3 = 0.3;",
                good: "CREATE TABLE m (id INT PRIMARY KEY, d DOUBLE PRECISION);\n\
SELECT id FROM m WHERE abs(d * 3 - 0.3) < 1e-9;",
            },
        };
        &METADATA
    }
}

impl<DB: DatabaseLike> SchemaRule for ComputedFloatEquality<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_schema(Operands::Computed, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for ComputedFloatEquality<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(Operands::Computed, database, statement, reporter)
    }
}

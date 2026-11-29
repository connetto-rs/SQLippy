//! Submodule providing the `CurrentTimeEquality` rule.

use sql_traits::{errors::LookupError, structs::ExpressionContext, traits::DatabaseLike};
use sqlparser::ast::{Expr, Query, Statement};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        clock_support::{Reading, reading},
        datetime_support::{
            Finder, Findings, Judge, check_statement, compared_columns, equalities,
        },
        typed_site_support::{TypedFinding, check_typed_sites},
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports a value compared for equality with
/// the current time.
///
/// How long the current time stays fixed depends on the engine. PostgreSQL
/// fixes `now()` and `CURRENT_TIMESTAMP` for the transaction, SQLite fixes
/// `'now'` for one step of a statement, and MySQL fixes `NOW()` for one
/// statement. Measured on PostgreSQL 18.7, `at = now()` counted the row the
/// same transaction wrote and none after it committed, and on SQLite 3.51.1
/// `at = CURRENT_TIMESTAMP` counted none a second later in the same
/// transaction.
///
/// The current time is read on PostgreSQL by `now()`,
/// `CURRENT_TIMESTAMP`, `LOCALTIMESTAMP`, `transaction_timestamp()`,
/// `statement_timestamp()`, `clock_timestamp()`, `timeofday()`,
/// `CURRENT_TIME` and `LOCALTIME`, and on SQLite by `CURRENT_TIMESTAMP`,
/// `CURRENT_TIME` and `datetime`, `time`, `julianday`, `unixepoch` and a
/// `strftime` writing a time field, called with `'now'` or with no time
/// value. A cast, a constant added or subtracted and a truncation finer than
/// a day keep it the current time. A current time reduced to a day, such as
/// `CURRENT_DATE`, `now()::date`, `date_trunc('day', now())` or
/// `date('now')`, stays fixed for the day and is not reported.
///
/// Equality means `=`, `<>`, `IN`, `ANY`, a simple `CASE`, `NULLIF`, `IS
/// [NOT] DISTINCT FROM` and the set operations that compare rows. Ordering,
/// such as `at > now() - INTERVAL '1 hour'`, is not reported. The rule
/// reads views, materialized views, policies, SQL and PL/pgSQL function
/// bodies and, as a query rule, statements, and leaves table check
/// constraints to `time_dependent_check`.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
///
/// let constrainer: GenericConstrainer<ParserDB> = CurrentTimeEquality::default().into();
/// let database =
///     ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE t (at TIMESTAMPTZ);").unwrap();
/// let check = |sql: &str| {
///     let statement = &Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap()[0];
///     constrainer.validate_statement(&database, statement)
/// };
/// assert!(check("SELECT 1 FROM t WHERE at = now()").is_err());
/// assert!(check("SELECT 1 FROM t WHERE at > now() - INTERVAL '1 hour'").is_ok());
/// ```
pub struct CurrentTimeEquality<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for CurrentTimeEquality<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<CurrentTimeEquality<DB>> for GenericConstrainer<DB> {
    fn from(rule: CurrentTimeEquality<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(CurrentTimeEquality::default()));
        constrainer
    }
}

impl<DB> Rule for CurrentTimeEquality<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(CurrentTimeEquality),
            group: LintGroup::Suspicious,
            rationale: "The current time stays fixed for a transaction on PostgreSQL and for one statement step on SQLite, so a value equal to it is one written in that same moment, and the same SQL matches different rows on each engine.",
            source: Some(
                "https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-CURRENT",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE events (occurred_at TIMESTAMPTZ);\n\
SELECT occurred_at FROM events WHERE occurred_at = now();",
                good: "CREATE TABLE events (occurred_at TIMESTAMPTZ);\n\
SELECT occurred_at FROM events WHERE occurred_at > now() - INTERVAL '1 hour';",
            },
        };
        &METADATA
    }
}

/// The finding of `site`, which compares `other` with the current time
/// `clock` on `engine`.
fn finding(
    site: &dyn std::fmt::Display,
    other: &Expr,
    clock: &Expr,
    engine: Engine,
) -> TypedFinding {
    let range = match engine {
        Engine::PostgreSql => format!("`{other} > {clock} - INTERVAL '1 hour'`"),
        Engine::Sqlite => format!("`{other} > datetime('now', '-1 hour')`"),
    };
    TypedFinding {
        found: format!("`{site}`, which compares `{other}` with the current time `{clock}`"),
        resolution: format!(
            "Bound the value by a range ending at the current time, as {range}, or compare with the value the writing statement returned."
        ),
    }
}

/// The current time `left` or `right` reads, with the other operand.
fn clocked<'n>(left: &'n Expr, right: &'n Expr, engine: Engine) -> Option<(&'n Expr, &'n Expr)> {
    if reading(right, engine) == Reading::Moving {
        Some((left, right))
    } else if reading(left, engine) == Reading::Moving {
        Some((right, left))
    } else {
        None
    }
}

/// Finds values compared for equality with the current time.
struct Clock;

impl Judge for Clock {
    fn reads_checks(&self) -> bool {
        false
    }

    fn problem(&self) -> &'static str {
        "which PostgreSQL fixes for the transaction and SQLite for one statement step, so only values written in that same moment match"
    }

    fn expression<DB: DatabaseLike>(
        &self,
        database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        expression: &Expr,
        findings: &mut Findings,
    ) -> Result<(), LookupError> {
        let engine = Engine::of(database);
        for equality in equalities(database, context, expression)? {
            if let Some((other, clock)) = clocked(equality.left, equality.right, engine) {
                findings.record(expression, finding(expression, other, clock, engine));
            }
        }
        Ok(())
    }

    fn query<DB: DatabaseLike>(
        &self,
        database: &DB,
        _context: &ExpressionContext<'_, '_, DB>,
        query: &Query,
        findings: &mut Findings,
    ) -> Result<(), LookupError> {
        let engine = Engine::of(database);
        for (operation, first, second) in compared_columns(&query.body) {
            if let Some((other, clock)) = clocked(first, second, engine) {
                findings.record(operation, finding(operation, other, clock, engine));
            }
        }
        Ok(())
    }
}

impl<DB: DatabaseLike> SchemaRule for CurrentTimeEquality<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&Finder(Clock), database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for CurrentTimeEquality<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(&Clock, database, statement, reporter)
    }
}

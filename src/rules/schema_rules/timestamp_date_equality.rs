//! Submodule providing the `TimestampDateEquality` rule.

use sql_traits::{
    errors::LookupError,
    structs::{ExpressionContext, JoinComparison, OperatorResolution},
    traits::DatabaseLike,
};
use sqlparser::ast::{Expr, Join, Query, Statement};
use sqlparser_expr_eval::DateTimeText as SqliteText;

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        datetime_support::{
            Finder, Findings, Judge, Temporal, check_statement, compared_columns, equalities,
            is_midnight, sqlite_column, sqlite_date,
        },
        typed_site_support::{TypedFinding, check_typed_sites},
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports a timestamp compared for equality with
/// a date, which stands for midnight.
///
/// PostgreSQL converts the date to the midnight that starts it, so
/// `created_at = DATE '2026-01-01'` holds only for a value at exactly
/// midnight. Measured on PostgreSQL 18.7, `TIMESTAMP '2026-01-01 09:30' =
/// DATE '2026-01-01'` is false. On SQLite a date and time and a date alone
/// are texts never equal, so `at = day` matches no row, a row stored at
/// midnight included, as measured on SQLite 3.51.1.
///
/// The date side is a `date` value, a date or a date-only literal such as
/// `'2026-01-01'` cast to a timestamp, a value `date_trunc` truncates to a
/// day or coarser, and the current day. On SQLite it is a call to `date`,
/// `CURRENT_DATE`, a `strftime` writing date fields alone, a date-only
/// literal, or a column declared `DATE` or filled by default with one of
/// those, while a date and time comes from `datetime`, `CURRENT_TIMESTAMP`,
/// a `strftime` writing a time field, or a column declared `DATETIME` or
/// `TIMESTAMP` or filled by default with one of those. A `start of`
/// modifier makes a date and time the midnight starting a period, and so
/// does a `datetime` of a date moved by whole days, months or years.
///
/// Equality means `=`, `<>`, `IN`, `ANY`, a simple `CASE`, `NULLIF`, `IS
/// [NOT] DISTINCT FROM`, the set operations that compare rows and the
/// columns a `USING` or `NATURAL` join compares. Ordering
/// is not reported, since `at >= day AND at < day + 1` is the fix. Both
/// sides at day precision, such as `date_trunc('day', at) = day`, are not
/// reported either. The rule reads views, materialized views, policies,
/// table check constraints, SQL and PL/pgSQL function bodies and, as a
/// query rule, statements.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
///
/// let constrainer: GenericConstrainer<ParserDB> = TimestampDateEquality::default().into();
/// let database =
///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (at TIMESTAMP, day DATE);").unwrap();
/// let check = |sql: &str| {
///     let statement = &Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap()[0];
///     constrainer.validate_statement(&database, statement)
/// };
/// assert!(check("SELECT 1 FROM t WHERE at = day").is_err());
/// assert!(check("SELECT 1 FROM t WHERE at::date = day").is_ok());
/// assert!(check("SELECT 1 FROM t WHERE at >= day AND at < day + 1").is_ok());
/// ```
pub struct TimestampDateEquality<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for TimestampDateEquality<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<TimestampDateEquality<DB>> for GenericConstrainer<DB> {
    fn from(rule: TimestampDateEquality<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(TimestampDateEquality::default()));
        constrainer
    }
}

impl<DB> Rule for TimestampDateEquality<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(TimestampDateEquality),
            group: LintGroup::Suspicious,
            rationale: "A date compared for equality with a timestamp stands for midnight, so only values at exactly midnight match, and on SQLite a date and time never equals a date alone.",
            source: Some("https://www.postgresql.org/docs/current/functions-datetime.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE events (occurred_at TIMESTAMPTZ);\n\
SELECT occurred_at FROM events WHERE occurred_at = DATE '2026-01-01';",
                good: "CREATE TABLE events (occurred_at TIMESTAMPTZ);\n\
SELECT occurred_at FROM events WHERE occurred_at >= '2026-01-01 00:00+00' AND occurred_at < '2026-01-02 00:00+00';",
            },
        };
        &METADATA
    }
}

/// What one side of an equality is, as far as midnight goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    /// A date, or a timestamp standing for the midnight starting a day or a
    /// coarser period.
    Day,
    /// A timestamp of the family carrying a time of day.
    Instant(Temporal),
    /// Any other value.
    Other,
}

/// The side `node` is on PostgreSQL, where it takes a type of `family`.
fn side<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    node: &Expr,
    family: Temporal,
) -> Result<Side, LookupError> {
    Ok(match family {
        Temporal::Date => Side::Day,
        Temporal::Timestamp | Temporal::TimestampTz if is_midnight(context, node)? => Side::Day,
        Temporal::Timestamp | Temporal::TimestampTz => Side::Instant(family),
        Temporal::Time | Temporal::Other => Side::Other,
    })
}

/// Where a SQLite equality between a date and time and a day misses.
struct SqliteMismatch {
    /// Whether the left side holds the date and time.
    instant_on_left: bool,
    /// Whether the day is a date alone, rather than the midnight starting a
    /// period.
    date_only: bool,
}

/// The miss of a SQLite equality between the texts `left` and `right`, or
/// `None` when a value of one can equal a value of the other.
fn sqlite_mismatch(left: Option<SqliteText>, right: Option<SqliteText>) -> Option<SqliteMismatch> {
    let (instant_on_left, date_only) = match (left?, right?) {
        (SqliteText::Date, SqliteText::DateTime | SqliteText::StartOfPeriod) => (false, true),
        (SqliteText::DateTime | SqliteText::StartOfPeriod, SqliteText::Date) => (true, true),
        (SqliteText::StartOfPeriod, SqliteText::DateTime) => (false, false),
        (SqliteText::DateTime, SqliteText::StartOfPeriod) => (true, false),
        _ => return None,
    };
    Some(SqliteMismatch {
        instant_on_left,
        date_only,
    })
}

/// The finding of `site`, which compares `left` and `right` for equality,
/// the operator taking them as `types` when PostgreSQL selects one.
fn judged<DB: DatabaseLike>(
    database: &DB,
    context: &ExpressionContext<'_, '_, DB>,
    site: &dyn std::fmt::Display,
    (left, right): (&Expr, &Expr),
    types: Option<(Temporal, Temporal)>,
) -> Result<Option<TypedFinding>, LookupError> {
    if Engine::of(database) == Engine::Sqlite {
        return Ok(
            sqlite_mismatch(sqlite_date(context, left)?, sqlite_date(context, right)?).map(
                |mismatch| {
                    let (instant, day) = if mismatch.instant_on_left {
                        (left, right)
                    } else {
                        (right, left)
                    };
                    sqlite_finding(site, instant, day, mismatch.date_only)
                },
            ),
        );
    }
    let (left_family, right_family) = match types {
        Some(types) => types,
        None => (
            Temporal::of(&context.type_of(left)?),
            Temporal::of(&context.type_of(right)?),
        ),
    };
    Ok(
        match (
            side(context, left, left_family)?,
            side(context, right, right_family)?,
        ) {
            (Side::Day, Side::Instant(family)) => {
                Some(postgresql_finding(site, right, left, family))
            }
            (Side::Instant(family), Side::Day) => {
                Some(postgresql_finding(site, left, right, family))
            }
            _ => None,
        },
    )
}

/// The finding of the column `comparison` the `USING` or `NATURAL` join
/// `join` compares on `engine`, if one side holds a time of day the other
/// cannot.
fn joined<DB: DatabaseLike>(
    engine: Engine,
    join: &Join,
    comparison: &JoinComparison<'_, '_, '_, DB>,
) -> Result<Option<TypedFinding>, LookupError> {
    let (name, _) = comparison.name();
    if engine == Engine::Sqlite {
        return Ok(sqlite_mismatch(
            sqlite_column(&comparison.left().definition())?,
            sqlite_column(&comparison.right().definition())?,
        )
        .map(|mismatch| {
            let day = if mismatch.date_only {
                "the date alone of the other, a text SQLite never finds equal, not even at midnight"
            } else {
                "the midnight starting a period of the other"
            };
            TypedFinding {
                found: format!(
                    "`{join}`, which compares the date and time `{name}` of the {} side with {day}",
                    if mismatch.instant_on_left { "left" } else { "right" }
                ),
                resolution: format!(
                    "Join ON the dates of both `{name}` columns, each read through `date(...)`, or on a half-open range from that day to the next."
                ),
            }
        }));
    }
    let (left, right) = match comparison.operator() {
        OperatorResolution::Selected(selected) => (
            selected.left().map_or(Temporal::Other, |left| {
                Temporal::named(left.target().name())
            }),
            Temporal::named(selected.right().target().name()),
        ),
        _ => return Ok(None),
    };
    let (family, instant_side) = match (left, right) {
        (Temporal::Timestamp | Temporal::TimestampTz, Temporal::Date) => (left, "left"),
        (Temporal::Date, Temporal::Timestamp | Temporal::TimestampTz) => (right, "right"),
        _ => return Ok(None),
    };
    let cast = if family == Temporal::TimestampTz {
        format!("`({name} AT TIME ZONE 'UTC')::date` in a named zone")
    } else {
        format!("`{name}::date`")
    };
    Ok(Some(TypedFinding {
        found: format!(
            "`{join}`, which compares the {} `{name}` of the {instant_side} side with the date of the other, a date standing for midnight",
            family.shown()
        ),
        resolution: format!(
            "Join ON the dates, reading the timestamp side as {cast}, or on a half-open range from the date's midnight to the next."
        ),
    }))
}

/// The finding of `site`, which compares the PostgreSQL timestamp `instant`
/// of `family` with `day`.
fn postgresql_finding(
    site: &dyn std::fmt::Display,
    instant: &Expr,
    day: &Expr,
    family: Temporal,
) -> TypedFinding {
    let resolution = if family == Temporal::TimestampTz {
        format!(
            "Compare dates in a named zone, as `({instant} AT TIME ZONE 'UTC')::date = {day}`, or bound `{instant}` by a half-open range from that midnight to the next."
        )
    } else {
        format!(
            "Compare dates, as `({instant})::date = {day}`, or bound `{instant}` by a half-open range from that midnight to the next."
        )
    };
    TypedFinding {
        found: format!(
            "`{site}`, which compares a {} with `{day}`, a date standing for midnight",
            family.shown()
        ),
        resolution,
    }
}

/// The finding of `site`, which compares the SQLite date and time `instant`
/// with `day`, a date alone when `date_only` holds and the midnight starting
/// a period otherwise.
fn sqlite_finding(
    site: &dyn std::fmt::Display,
    instant: &Expr,
    day: &Expr,
    date_only: bool,
) -> TypedFinding {
    let found = if date_only {
        format!(
            "`{site}`, which compares the date and time `{instant}` with the date alone `{day}`, texts SQLite never finds equal, not even at midnight"
        )
    } else {
        format!(
            "`{site}`, which compares the date and time `{instant}` with `{day}`, the midnight starting a period"
        )
    };
    TypedFinding {
        found,
        resolution: format!(
            "Compare dates, as `date({instant}) = date({day})`, or bound `{instant}` by a half-open range from that day to the next."
        ),
    }
}

/// Finds timestamps compared for equality with dates.
struct Midnight;

impl Judge for Midnight {
    fn reads_checks(&self) -> bool {
        true
    }

    fn problem(&self) -> &'static str {
        "so the date meets at most the one instant of its midnight"
    }

    fn expression<DB: DatabaseLike>(
        &self,
        database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        expression: &Expr,
        findings: &mut Findings,
    ) -> Result<(), LookupError> {
        for equality in equalities(database, context, expression)? {
            if let Some(finding) = judged(
                database,
                context,
                expression,
                (equality.left, equality.right),
                equality.types,
            )? {
                findings.record(expression, finding);
            }
        }
        Ok(())
    }

    fn query<DB: DatabaseLike>(
        &self,
        database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        query: &Query,
        findings: &mut Findings,
    ) -> Result<(), LookupError> {
        for (operation, first, second) in compared_columns(&query.body) {
            if let Some(mut finding) = judged(database, context, operation, (first, second), None)?
            {
                "Select dates on both sides, casting the timestamp column to `date` in its `SELECT`, or timestamps on both sides.".clone_into(&mut finding.resolution);
                findings.record(operation, finding);
            }
        }
        Ok(())
    }

    fn join<DB: DatabaseLike>(
        &self,
        database: &DB,
        join: &Join,
        comparisons: &[JoinComparison<'_, '_, '_, DB>],
        findings: &mut Findings,
    ) -> Result<(), LookupError> {
        let engine = Engine::of(database);
        for comparison in comparisons {
            if let Some(finding) = joined(engine, join, comparison)? {
                findings.record(join, finding);
            }
        }
        Ok(())
    }
}

impl<DB: DatabaseLike> SchemaRule for TimestampDateEquality<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&Finder(Midnight), database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for TimestampDateEquality<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(&Midnight, database, statement, reporter)
    }
}

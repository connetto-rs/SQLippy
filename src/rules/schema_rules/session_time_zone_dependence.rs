//! Submodule providing the `SessionTimeZoneDependence` rule.

use sql_traits::{
    errors::LookupError,
    structs::{
        AssignmentResolution, CallResolution, CoercionStep, CommonTypeApplication,
        CommonTypeResolution, ExpressionContext, JoinComparison, OperatorResolution,
    },
    traits::{CastLike, DatabaseLike},
};
use sqlparser::ast::{Expr, Join, Query, SetExpr, Statement};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        clock_support::called,
        datetime_support::{Finder, Findings, Judge, Temporal, check_statement, set_operations},
        ladder_support::listed_arguments,
        typed_site_support::{TypedFinding, check_typed_sites},
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports a time result that depends on the
/// session's `TimeZone` setting.
///
/// PostgreSQL converts between `timestamp with time zone` and `timestamp
/// without time zone`, `date` or `time` in the session's `TimeZone`. The
/// rule reports every such conversion, written as a cast such as
/// `at::date` or `local_at::timestamptz` or made implicitly where the
/// values meet, as an operand, an argument, a stored value, a `CASE`
/// result, a `COALESCE` argument, an `ARRAY[...]` element, a `VALUES` cell
/// or a set operation column. It reports the comparisons PostgreSQL makes
/// across the two families, such as `local_at < now()`, `at >= day`, `at IN
/// (local_at)` and a `USING` or `NATURAL` join merging a `timestamp with
/// time zone` column with one of the others, and the two-argument `date_trunc` over a `timestamp
/// with time zone`. Measured on PostgreSQL 17.11, 18.6 and 18.7, an event at
/// `2026-01-01 23:30+00` gave Jan 1 and 23:30 under UTC and Jan 2 and 08:30
/// under Tokyo for `::date`, `::time` and `date_trunc('day', …)`, and
/// `TIMESTAMPTZ '2026-01-01 23:30+00' >= DATE '2026-01-02'` flipped between
/// the two zones. `AT TIME ZONE` and the three-argument `date_trunc` gave
/// the same answer under both and are not reported. The rule reads views,
/// materialized views, policies, table check constraints, SQL and PL/pgSQL
/// function bodies and, as a query rule, statements. It does not run on
/// SQLite, which has no session time zone.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
///
/// let constrainer: GenericConstrainer<ParserDB> = SessionTimeZoneDependence::default().into();
/// let database =
///     ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE t (at TIMESTAMPTZ);").unwrap();
/// let check = |sql: &str| {
///     let statement = &Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap()[0];
///     constrainer.validate_statement(&database, statement)
/// };
/// assert!(check("SELECT at::date FROM t").is_err());
/// assert!(check("SELECT (at AT TIME ZONE 'UTC')::date FROM t").is_ok());
/// ```
pub struct SessionTimeZoneDependence<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for SessionTimeZoneDependence<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<SessionTimeZoneDependence<DB>> for GenericConstrainer<DB> {
    fn from(rule: SessionTimeZoneDependence<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(SessionTimeZoneDependence::default()));
        constrainer
    }
}

impl<DB> Rule for SessionTimeZoneDependence<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(SessionTimeZoneDependence),
            group: LintGroup::Suspicious,
            rationale: "PostgreSQL converts between timestamp with and without time zone in the session's TimeZone, so the result changes with that setting.",
            source: Some("https://www.postgresql.org/docs/current/datatype-datetime.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE events (occurred_at TIMESTAMPTZ);\n\
SELECT occurred_at::date FROM events;",
                good: "CREATE TABLE events (occurred_at TIMESTAMPTZ);\n\
SELECT (occurred_at AT TIME ZONE 'UTC')::date FROM events;",
            },
        };
        &METADATA
    }
}

const RESOLUTION: &str = "Name the zone with AT TIME ZONE or the three-argument date_trunc, or bring both values to the same type explicitly in a named zone.";

/// Whether converting a value of `source` to `target` reads the session's
/// `TimeZone`.
fn crosses(source: Temporal, target: Temporal) -> bool {
    matches!(
        (source, target),
        (
            Temporal::TimestampTz,
            Temporal::Timestamp | Temporal::Date | Temporal::Time
        ) | (Temporal::Timestamp | Temporal::Date, Temporal::TimestampTz)
    )
}

/// The finding of `site`, which converts `source` to `target`.
fn converts(site: &dyn std::fmt::Display, source: Temporal, target: Temporal) -> TypedFinding {
    TypedFinding {
        found: format!(
            "`{site}`, which converts a {} to a {} in the session's TimeZone",
            source.shown(),
            target.shown()
        ),
        resolution: RESOLUTION.to_owned(),
    }
}

/// The conversion among `steps` that reads the session's `TimeZone`, its
/// source and target families.
fn crossing<DB: DatabaseLike>(
    database: &DB,
    steps: &[CoercionStep<'_, DB>],
) -> Option<(Temporal, Temporal)> {
    steps.iter().find_map(|step| match step {
        CoercionStep::Function(cast) | CoercionStep::InOut(cast) => {
            let source = Temporal::named(cast.source_type(database).name());
            let target = Temporal::named(cast.target_type(database).name());
            crosses(source, target).then_some((source, target))
        }
        CoercionStep::Array { element } => crossing(database, element),
        _ => None,
    })
}

/// Records at `site` the conversion of each value `resolution` brings to
/// one type that reads the session's `TimeZone`.
fn record_common<DB: DatabaseLike>(
    database: &DB,
    site: &dyn std::fmt::Display,
    resolution: &CommonTypeResolution<'_, DB>,
    findings: &mut Findings,
) {
    if let CommonTypeResolution::Selected { inputs, .. } = resolution {
        for input in inputs {
            if let Some((source, target)) = crossing(database, input.conversion()) {
                findings.record(site, converts(site, source, target));
            }
        }
    }
}

/// Records at `site` the conversion of each value `applications` bring to
/// one type that reads the session's `TimeZone`.
fn record_met<DB: DatabaseLike>(
    database: &DB,
    site: &dyn std::fmt::Display,
    applications: &[CommonTypeApplication<'_, '_, DB>],
    findings: &mut Findings,
) {
    for application in applications {
        record_common(database, site, application.resolution(), findings);
    }
}

/// Records at `site` the comparison across the two families the operator
/// `resolution` makes and each operand conversion it applies that reads
/// the session's `TimeZone`.
fn record_operator<DB: DatabaseLike>(
    database: &DB,
    site: &dyn std::fmt::Display,
    resolution: &OperatorResolution<'_, DB>,
    findings: &mut Findings,
) {
    let OperatorResolution::Selected(selected) = resolution else {
        return;
    };
    let right = selected.right();
    if let Some(left) = selected.left() {
        let (left_family, right_family) = (
            Temporal::named(left.target().name()),
            Temporal::named(right.target().name()),
        );
        if crosses(left_family, right_family) || crosses(right_family, left_family) {
            let (instant, zoned) = if left_family == Temporal::TimestampTz {
                (right_family, left_family)
            } else {
                (left_family, right_family)
            };
            findings.record(
                site,
                TypedFinding {
                    found: format!(
                        "`{site}`, which compares a {} with a {}, which PostgreSQL converts in the session's TimeZone",
                        instant.shown(),
                        zoned.shown()
                    ),
                    resolution: RESOLUTION.to_owned(),
                },
            );
        }
        if let Some((source, target)) = crossing(database, left.conversion()) {
            findings.record(site, converts(site, source, target));
        }
    }
    if let Some((source, target)) = crossing(database, right.conversion()) {
        findings.record(site, converts(site, source, target));
    }
}

/// Finds results that depend on the session's `TimeZone`.
struct Zone;

impl Zone {
    /// The finding of the cast or the two-argument `date_trunc` `expression`
    /// is, if it reads the session's `TimeZone`.
    fn written<DB: DatabaseLike>(
        context: &ExpressionContext<'_, '_, DB>,
        expression: &Expr,
    ) -> Result<Option<TypedFinding>, LookupError> {
        Ok(match expression {
            Expr::Cast { expr, .. } => {
                let source = Temporal::of(&context.type_of(expr)?);
                let target = Temporal::of(&context.type_of(expression)?);
                crosses(source, target).then(|| converts(expression, source, target))
            }
            Expr::Function(call) if called(call).as_deref() == Some("date_trunc") => {
                match listed_arguments(call).unwrap_or_default().as_slice() {
                    [_, truncated]
                        if Temporal::of(&context.type_of(truncated)?) == Temporal::TimestampTz =>
                    {
                        Some(TypedFinding {
                            found: format!(
                                "`{expression}`, which truncates a timestamp with time zone in the session's TimeZone"
                            ),
                            resolution: RESOLUTION.to_owned(),
                        })
                    }
                    _ => None,
                }
            }
            _ => None,
        })
    }
}

impl Judge for Zone {
    fn reads_checks(&self) -> bool {
        true
    }

    fn problem(&self) -> &'static str {
        "so the result changes with that setting"
    }

    fn expression<DB: DatabaseLike>(
        &self,
        database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        expression: &Expr,
        findings: &mut Findings,
    ) -> Result<(), LookupError> {
        if let Some(finding) = Self::written(context, expression)? {
            findings.record(expression, finding);
        }
        for application in context.operators(expression)?.unwrap_or_default() {
            record_operator(database, expression, application.resolution(), findings);
        }
        if let Some(call) = context.call(expression)?
            && let CallResolution::Selected(selected) = call.resolution()
        {
            for argument in selected.arguments() {
                if let Some((source, target)) = crossing(database, argument.evidence().conversion())
                {
                    findings.record(expression, converts(expression, source, target));
                }
            }
        }
        if let Some(application) = context.common_type(expression)? {
            record_met(
                database,
                expression,
                std::slice::from_ref(&application),
                findings,
            );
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
        for (operation, _) in set_operations(&query.body) {
            if let Some(columns) = context.set_operation_common_types(operation)? {
                record_met(database, operation, &columns, findings);
            }
        }
        let mut pending = vec![query.body.as_ref()];
        while let Some(body) = pending.pop() {
            match body {
                SetExpr::Values(values) => {
                    if let Some(columns) = context.values_common_types(values)? {
                        record_met(database, values, &columns, findings);
                    }
                }
                SetExpr::SetOperation { left, right, .. } => {
                    pending.push(left);
                    pending.push(right);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn statement<DB: DatabaseLike>(
        &self,
        database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        statement: &Statement,
        findings: &mut Findings,
    ) -> Result<(), LookupError> {
        if !matches!(
            statement,
            Statement::Insert(_) | Statement::Update(_) | Statement::Merge(_)
        ) {
            return Ok(());
        }
        for assignment in context.assignments(statement)?.unwrap_or_default() {
            if let AssignmentResolution::Converted(evidence) = assignment.resolution()
                && let Some((source, target)) = crossing(database, evidence.conversion())
            {
                let column = assignment.column().0;
                findings.record(
                    &column,
                    TypedFinding {
                        found: format!(
                            "a {} stored in column `{column}`, which converts it to a {} in the session's TimeZone",
                            source.shown(),
                            target.shown()
                        ),
                        resolution: RESOLUTION.to_owned(),
                    },
                );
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
        for comparison in comparisons {
            record_operator(database, join, comparison.operator(), findings);
            record_common(database, join, comparison.common_type(), findings);
        }
        Ok(())
    }
}

impl<DB: DatabaseLike> SchemaRule for SessionTimeZoneDependence<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&Finder(Zone), database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for SessionTimeZoneDependence<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(&Zone, database, statement, reporter)
    }
}

//! Calls reading the current time and the upper bounds they set.

use std::ops::ControlFlow;

use sqlparser::ast::{BinaryOperator, DataType, Expr, Function, Visitor};

use crate::engine::Engine;
use crate::rules::function_reach_support::calls_catalog;
use crate::rules::ladder_support::listed_arguments;
use crate::rules::literal_support::text_literal;
use crate::rules::policy_support::is_column_reference;
use crate::rules::walk_support::walk;

/// Whether the expression calls a function reading the current time on
/// `engine`, a `pg_catalog` function on PostgreSQL and a name in any case
/// on SQLite.
pub(crate) fn is_clock(expression: &Expr, engine: Engine) -> bool {
    let Expr::Function(call) = expression else {
        return false;
    };
    let mut clocks = std::iter::once("current_date").chain(POSTGRESQL_MOVING);
    match engine {
        Engine::PostgreSql => clocks.any(|name| calls_catalog(call, name)),
        Engine::Sqlite => called(call).is_some_and(|called| clocks.any(|name| name == called)),
    }
}

/// Whether the expression reads no column and calls nothing.
fn is_constant(expression: &Expr) -> bool {
    struct Found;
    impl Visitor for Found {
        type Break = ();
        fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
            if is_column_reference(expression) || matches!(expression, Expr::Function(_)) {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }
    }
    walk(expression, &mut Found).is_continue()
}

/// The clock call an upper bound by the current time reads on `engine`,
/// with an optional constant tolerance added or subtracted and casts around
/// it.
pub(crate) fn bound_clock(expression: &Expr, engine: Engine) -> Option<&Expr> {
    match expression {
        Expr::Nested(inner) | Expr::Cast { expr: inner, .. } => bound_clock(inner, engine),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Plus | BinaryOperator::Minus,
            right,
        } if is_constant(right) => bound_clock(left, engine),
        _ => is_clock(expression, engine).then_some(expression),
    }
}

/// The value and its upper bound when the comparison bounds a value from
/// above, as `value < bound`, `value <= bound` or the mirrored `>` and `>=`.
pub(crate) fn upper_bound(expression: &Expr) -> Option<(&Expr, &Expr)> {
    let Expr::BinaryOp { left, op, right } = expression else {
        return None;
    };
    match op {
        BinaryOperator::Lt | BinaryOperator::LtEq => Some((left, right)),
        BinaryOperator::Gt | BinaryOperator::GtEq => Some((right, left)),
        _ => None,
    }
}

/// How an expression reads the current time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reading {
    /// The current time to a fraction of a day, which moves within the day.
    Moving,
    /// The current day, a date or the midnight that starts a day or a
    /// coarser period.
    Day,
    /// No current time, or a SQLite one kept to the hour or the minute.
    Unread,
}

/// PostgreSQL functions reading the current time to a fraction of a day.
const POSTGRESQL_MOVING: [&str; 9] = [
    "now",
    "current_timestamp",
    "localtimestamp",
    "transaction_timestamp",
    "statement_timestamp",
    "clock_timestamp",
    "timeofday",
    "current_time",
    "localtime",
];

const COARSE_UNITS: [&str; 8] = [
    "day",
    "week",
    "month",
    "quarter",
    "year",
    "decade",
    "century",
    "millennium",
];

const SQLITE_TIME_FIELDS: &str = "fHIJklMpPRsST";

const SQLITE_SECOND_FIELDS: &str = "fJsST";

/// The lowercase name `call` calls, without its schema.
pub(crate) fn called(call: &Function) -> Option<String> {
    call.name
        .0
        .last()
        .and_then(|part| part.as_ident())
        .map(|ident| ident.value.to_ascii_lowercase())
}

/// Whether the `date_trunc` unit `unit` is a day or coarser.
pub(crate) fn is_coarse(unit: &Expr) -> bool {
    text_literal(unit).is_some_and(|unit| {
        COARSE_UNITS
            .iter()
            .any(|coarse| unit.eq_ignore_ascii_case(coarse))
    })
}

/// How `expression` reads the current time on `engine`, through
/// parentheses, casts, `AT TIME ZONE`, a constant added or subtracted and
/// `date_trunc`.
pub(crate) fn reading(expression: &Expr, engine: Engine) -> Reading {
    match expression {
        Expr::Nested(inner) => reading(inner, engine),
        Expr::Cast {
            expr, data_type, ..
        } => match (reading(expr, engine), data_type) {
            (Reading::Moving, DataType::Date) => Reading::Day,
            (read, _) => read,
        },
        Expr::AtTimeZone { timestamp, .. } => reading(timestamp, engine),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Plus | BinaryOperator::Minus,
            right,
        } if is_constant(right) => reading(left, engine),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Plus,
            right,
        } if is_constant(left) => reading(right, engine),
        Expr::Function(call) => match engine {
            Engine::PostgreSql => postgresql_reading(call),
            Engine::Sqlite => sqlite_reading(call),
        },
        _ => Reading::Unread,
    }
}

/// How the PostgreSQL call `call` reads the current time.
fn postgresql_reading(call: &Function) -> Reading {
    if calls_catalog(call, "current_date") {
        return Reading::Day;
    }
    if POSTGRESQL_MOVING
        .iter()
        .any(|name| calls_catalog(call, name))
    {
        return Reading::Moving;
    }
    match listed_arguments(call).unwrap_or_default().as_slice() {
        [unit, truncated, ..] if calls_catalog(call, "date_trunc") => {
            match reading(truncated, Engine::PostgreSql) {
                Reading::Moving if is_coarse(unit) => Reading::Day,
                read => read,
            }
        }
        _ => Reading::Unread,
    }
}

/// How the SQLite call `call` reads the current time, as a date and time
/// function called with `'now'` or with no time value, or as
/// `CURRENT_TIME`, `CURRENT_DATE` and `CURRENT_TIMESTAMP`. A `strftime`
/// moves only when its format keeps seconds or finer.
fn sqlite_reading(call: &Function) -> Reading {
    let name = called(call).unwrap_or_default();
    match name.as_str() {
        "current_timestamp" | "current_time" => return Reading::Moving,
        "current_date" => return Reading::Day,
        "strftime" | "date" | "datetime" | "time" | "julianday" | "unixepoch" => {}
        _ => return Reading::Unread,
    }
    let values = sqlite_values(call);
    let reads_now = values.first().is_none_or(|value| {
        text_literal(value).is_some_and(|value| value.eq_ignore_ascii_case("now"))
    });
    if !reads_now {
        return Reading::Unread;
    }
    if starts_a_period(&values) || sqlite_text(call) == Some(SqliteText::Date) {
        return Reading::Day;
    }
    if name == "strftime"
        && !sqlite_format(call).is_some_and(|format| writes_field(format, SQLITE_SECOND_FIELDS))
    {
        return Reading::Unread;
    }
    Reading::Moving
}

/// The text a SQLite date and time call builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SqliteText {
    /// A date alone, such as `2026-01-01`.
    Date,
    /// A date and a time.
    DateTime,
    /// A date and the midnight that starts a day, a month or a year.
    StartOfPeriod,
}

/// The text the SQLite call `call` builds, if it builds a date. That is
/// `date`, `datetime` and `strftime` by the fields of its format, a `start
/// of` modifier moving a date and time to midnight, and `CURRENT_DATE` and
/// `CURRENT_TIMESTAMP`.
pub(crate) fn sqlite_text(call: &Function) -> Option<SqliteText> {
    let time = match called(call)?.as_str() {
        "current_date" | "date" => return Some(SqliteText::Date),
        "current_timestamp" => return Some(SqliteText::DateTime),
        "datetime" => true,
        "strftime" => writes_field(sqlite_format(call)?, SQLITE_TIME_FIELDS),
        _ => return None,
    };
    Some(match (time, starts_a_period(&sqlite_values(call))) {
        (false, _) => SqliteText::Date,
        (true, true) => SqliteText::StartOfPeriod,
        (true, false) => SqliteText::DateTime,
    })
}

/// The time value and the modifiers the SQLite date and time call `call`
/// passes, after the format of a `strftime`.
pub(crate) fn sqlite_values(call: &Function) -> Vec<&Expr> {
    let skipped = usize::from(called(call).as_deref() == Some("strftime"));
    listed_arguments(call)
        .unwrap_or_default()
        .into_iter()
        .skip(skipped)
        .collect()
}

/// The format the SQLite `strftime` call `call` writes, when a literal.
fn sqlite_format(call: &Function) -> Option<&str> {
    listed_arguments(call)?
        .first()
        .copied()
        .and_then(text_literal)
}

/// Whether the modifiers among the SQLite date and time function arguments
/// `values`, the time value first, move the value to the start of a day, a
/// month or a year and only by whole days, months or years after it.
fn starts_a_period(values: &[&Expr]) -> bool {
    let modifiers = values.get(1..).unwrap_or_default();
    let Some(start) = modifiers
        .iter()
        .rposition(|modifier| text_literal(modifier).is_some_and(is_start_of))
    else {
        return false;
    };
    keeps_midnight(&modifiers[start + 1..])
}

/// Whether each of the SQLite modifiers `modifiers` keeps a midnight a
/// midnight, as a `start of` modifier or a move by whole days, months or
/// years.
pub(crate) fn keeps_midnight(modifiers: &[&Expr]) -> bool {
    modifiers.iter().all(|modifier| {
        text_literal(modifier)
            .map(str::trim)
            .is_some_and(|modifier| is_start_of(modifier) || shifts_whole_days(modifier))
    })
}

/// Whether the SQLite modifier `modifier` moves a value to the start of a
/// day, a month or a year.
fn is_start_of(modifier: &str) -> bool {
    modifier
        .trim()
        .get(..8)
        .is_some_and(|start| start.eq_ignore_ascii_case("start of"))
}

/// Whether the SQLite modifier `modifier` moves a value by whole days,
/// months or years, or to a weekday, keeping its time of day.
fn shifts_whole_days(modifier: &str) -> bool {
    let lowered = modifier.to_ascii_lowercase();
    if let Some(day) = lowered.strip_prefix("weekday ") {
        return day.trim().parse::<u8>().is_ok();
    }
    let Some((amount, unit)) = lowered.split_once(char::is_whitespace) else {
        return false;
    };
    let amount = amount.strip_prefix(['+', '-']).unwrap_or(amount);
    !amount.is_empty()
        && amount.bytes().all(|byte| byte.is_ascii_digit())
        && matches!(
            unit.trim(),
            "day" | "days" | "month" | "months" | "year" | "years"
        )
}

/// Whether the SQLite `strftime` format `format` writes one of the fields
/// `fields`.
fn writes_field(format: &str, fields: &str) -> bool {
    let mut parts = format.split('%').skip(1);
    let mut written = false;
    while let Some(part) = parts.next() {
        match part.chars().next() {
            Some(letter) => written |= fields.contains(letter),
            None => {
                parts.next();
            }
        }
    }
    written
}

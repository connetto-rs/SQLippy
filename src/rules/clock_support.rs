//! Calls reading the current time and the upper bounds they set.

use std::ops::ControlFlow;

use sqlparser::ast::{BinaryOperator, DataType, Expr, Function, Visitor};

use crate::engine::Engine;
use crate::rules::ladder_support::listed_arguments;
use crate::rules::literal_support::text_literal;
use crate::rules::policy_support::is_column_reference;
use crate::rules::walk_support::walk;

/// Whether the expression calls a function reading the current time.
pub(crate) fn is_clock(expression: &Expr) -> bool {
    matches!(expression, Expr::Function(call) if called(call)
        .is_some_and(|name| name == "current_date" || POSTGRESQL_MOVING.contains(&name.as_str())))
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

/// The clock call an upper bound by the current time reads, with an
/// optional constant tolerance added or subtracted and casts around it.
pub(crate) fn bound_clock(expression: &Expr) -> Option<&Expr> {
    match expression {
        Expr::Nested(inner) | Expr::Cast { expr: inner, .. } => bound_clock(inner),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Plus | BinaryOperator::Minus,
            right,
        } if is_constant(right) => bound_clock(left),
        _ => is_clock(expression).then_some(expression),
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
    /// No current time.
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
    let Some(name) = called(call) else {
        return Reading::Unread;
    };
    if name == "current_date" {
        return Reading::Day;
    }
    if POSTGRESQL_MOVING.contains(&name.as_str()) {
        return Reading::Moving;
    }
    match (
        name.as_str(),
        listed_arguments(call).unwrap_or_default().as_slice(),
    ) {
        ("date_trunc", [unit, truncated, ..]) => match reading(truncated, Engine::PostgreSql) {
            Reading::Moving if is_coarse(unit) => Reading::Day,
            read => read,
        },
        _ => Reading::Unread,
    }
}

/// How the SQLite call `call` reads the current time, as a date and time
/// function called with `'now'` or with no time value, or as
/// `CURRENT_TIME`, `CURRENT_DATE` and `CURRENT_TIMESTAMP`.
fn sqlite_reading(call: &Function) -> Reading {
    let Some(name) = called(call) else {
        return Reading::Unread;
    };
    let arguments = listed_arguments(call).unwrap_or_default();
    let values = match name.as_str() {
        "current_timestamp" | "current_time" => return Reading::Moving,
        "current_date" => return Reading::Day,
        "strftime" => arguments.get(1..).unwrap_or_default(),
        "date" | "datetime" | "time" | "julianday" | "unixepoch" => arguments.as_slice(),
        _ => return Reading::Unread,
    };
    let reads_now = values.first().is_none_or(|value| {
        text_literal(value).is_some_and(|value| value.eq_ignore_ascii_case("now"))
    });
    if !reads_now {
        return Reading::Unread;
    }
    if starts_a_period(values) || sqlite_text(call) == Some(SqliteText::Date) {
        return Reading::Day;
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
    let name = called(call)?;
    let arguments = listed_arguments(call).unwrap_or_default();
    let (time, values) = match name.as_str() {
        "current_date" | "date" => return Some(SqliteText::Date),
        "current_timestamp" => return Some(SqliteText::DateTime),
        "datetime" => (true, arguments.as_slice()),
        "strftime" => {
            let (format, values) = arguments.split_first()?;
            (has_time_field(text_literal(format)?), values)
        }
        _ => return None,
    };
    Some(match (time, starts_a_period(values)) {
        (false, _) => SqliteText::Date,
        (true, true) => SqliteText::StartOfPeriod,
        (true, false) => SqliteText::DateTime,
    })
}

/// Whether the modifiers among the SQLite date and time function arguments
/// `values`, the time value first, move the value to the start of a day, a
/// month or a year and only by whole days, months or years after it.
fn starts_a_period(values: &[&Expr]) -> bool {
    let modifiers: Vec<Option<&str>> = values
        .iter()
        .skip(1)
        .map(|modifier| text_literal(modifier).map(str::trim))
        .collect();
    let Some(start) = modifiers.iter().rposition(|modifier| {
        modifier.is_some_and(|modifier| {
            modifier
                .get(..8)
                .is_some_and(|start| start.eq_ignore_ascii_case("start of"))
        })
    }) else {
        return false;
    };
    modifiers[start + 1..]
        .iter()
        .all(|modifier| modifier.is_some_and(shifts_whole_days))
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

/// Whether the SQLite `strftime` format `format` writes a field finer than
/// a day.
fn has_time_field(format: &str) -> bool {
    let mut fields = format.split('%').skip(1);
    let mut time = false;
    while let Some(field) = fields.next() {
        match field.chars().next() {
            Some(letter) => time |= SQLITE_TIME_FIELDS.contains(letter),
            None => {
                fields.next();
            }
        }
    }
    time
}

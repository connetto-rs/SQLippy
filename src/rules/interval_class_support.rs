//! The unit classes PostgreSQL keeps apart in an interval, its months, its
//! days and its clock time, as interval literals, declared types, checks
//! and expressions restrict them.
//!
//! An interval stores three fields, so a value applied to a date moves it by
//! calendar months, calendar days and elapsed time. Comparing two intervals
//! counts a month as 30 days and a day as 24 hours instead, so two values
//! whose fields fall in different classes can compare equal while moving a
//! date to different instants.

use sql_traits::{
    errors::LookupError,
    structs::{ColumnDefinition, ExpressionContext, OperandType, TargetName},
    traits::{
        CheckConstraintLike, ColumnLike, DataTypeLike, DatabaseLike, DomainLike, IntervalFields,
    },
    utils::{identifier_resolution::stored_ident_name, scalar_family::ScalarFamily},
};
use sqlparser::ast::{
    self, ArrayElemTypeDef, BinaryOperator, CharacterLength, DataType, DateTimeField, Expr,
    FunctionArg, FunctionArgExpr, FunctionArguments, ObjectNamePart, UnaryOperator,
};

use crate::engine::Engine;
use crate::rules::{
    closed_set_support::names_column,
    function_reach_support::{calls_builtin, names_catalog},
    literal_support::{number_literal, string_value, text_literal},
    policy_support::{conjuncts, unnested},
};

/// The unit classes an interval's values may hold a non-zero amount of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Classes {
    months: bool,
    days: bool,
    clock: bool,
}

impl Classes {
    pub(crate) const ALL: Self = Self {
        months: true,
        days: true,
        clock: true,
    };
    const MONTHS: Self = Self {
        months: true,
        days: false,
        clock: false,
    };
    const DAYS: Self = Self {
        months: false,
        days: true,
        clock: false,
    };
    const CLOCK: Self = Self {
        months: false,
        days: false,
        clock: true,
    };

    /// The classes either holds.
    pub(crate) const fn union(self, other: Self) -> Self {
        Self {
            months: self.months || other.months,
            days: self.days || other.days,
            clock: self.clock || other.clock,
        }
    }

    /// The classes both hold.
    const fn within(self, kept: Self) -> Self {
        Self {
            months: self.months && kept.months,
            days: self.days && kept.days,
            clock: self.clock && kept.clock,
        }
    }

    /// The classes `self` holds and `zeroed` does not.
    const fn without(self, zeroed: Self) -> Self {
        Self {
            months: self.months && !zeroed.months,
            days: self.days && !zeroed.days,
            clock: self.clock && !zeroed.clock,
        }
    }

    /// The classes a fraction of a value of these classes reaches, as
    /// multiplying or dividing spills a fraction of a month into days and
    /// time, and a fraction of a day into time.
    const fn spilled(self) -> Self {
        Self {
            months: self.months,
            days: self.days || self.months,
            clock: self.clock || self.days || self.months,
        }
    }

    /// Whether no class is held, as by a zero interval or `NULL`.
    pub(crate) const fn is_empty(self) -> bool {
        !(self.months || self.days || self.clock)
    }

    /// Whether more than one class is held.
    pub(crate) fn mixes(self) -> bool {
        u8::from(self.months) + u8::from(self.days) + u8::from(self.clock) > 1
    }

    /// The names of the classes held.
    fn names(self) -> Vec<&'static str> {
        [
            (self.months, "months"),
            (self.days, "days"),
            (self.clock, "clock time"),
        ]
        .into_iter()
        .filter_map(|(held, name)| held.then_some(name))
        .collect()
    }

    /// The classes held, joined as a sentence lists them, as `months, days
    /// and clock time`.
    pub(crate) fn listed(self) -> String {
        let names = self.names();
        match names.split_last() {
            Some((last, init)) if !init.is_empty() => format!("{} and {last}", init.join(", ")),
            _ => names.concat(),
        }
    }

    /// The classes held as a comparison sets them against each other, as
    /// `months with days`.
    pub(crate) fn compared(self) -> String {
        match self.names().as_slice() {
            [first, second] => format!("{first} with {second}"),
            _ => self.listed(),
        }
    }

    /// What PostgreSQL assumes to compare values of these classes, as `a
    /// month as 30 days and a day as 24 hours`.
    pub(crate) fn assumption(self) -> String {
        let month = (self.months && (self.days || self.clock)).then_some("a month as 30 days");
        let day = (self.clock && (self.days || self.months)).then_some("a day as 24 hours");
        [month, day]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" and ")
    }
}

/// A unit PostgreSQL reads in interval input, `date_trunc` and `extract`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    Millennium,
    Century,
    Decade,
    Year,
    Quarter,
    Month,
    Week,
    Day,
    Hour,
    Minute,
    Second,
    Millisecond,
    Microsecond,
}

impl Unit {
    /// The unit a word names, matched as PostgreSQL's `deltatktbl` matches
    /// it, on its first ten characters.
    fn named(word: &str) -> Option<Self> {
        let word = word.to_ascii_lowercase();
        Some(match word.get(..10).unwrap_or(&word) {
            "millennium" | "millennia" | "mil" | "mils" => Self::Millennium,
            "century" | "centuries" | "cent" | "c" => Self::Century,
            "decade" | "decades" | "dec" | "decs" => Self::Decade,
            "year" | "years" | "y" | "yr" | "yrs" => Self::Year,
            "quarter" | "qtr" => Self::Quarter,
            "month" | "months" | "mon" | "mons" => Self::Month,
            "week" | "weeks" | "w" => Self::Week,
            "day" | "days" | "d" => Self::Day,
            "hour" | "hours" | "h" | "hr" | "hrs" => Self::Hour,
            "minute" | "minutes" | "m" | "min" | "mins" => Self::Minute,
            "second" | "seconds" | "s" | "sec" | "secs" => Self::Second,
            "millisecon" | "msecond" | "mseconds" | "ms" | "msec" | "msecs" => Self::Millisecond,
            "microsecon" | "usecond" | "useconds" | "us" | "usec" | "usecs" => Self::Microsecond,
            _ => return None,
        })
    }

    /// The unit `extract` reads for `field`.
    fn extracted(field: &DateTimeField) -> Option<Self> {
        Some(match field {
            DateTimeField::Year | DateTimeField::Years => Self::Year,
            DateTimeField::Month | DateTimeField::Months => Self::Month,
            DateTimeField::Day | DateTimeField::Days => Self::Day,
            DateTimeField::Hour | DateTimeField::Hours => Self::Hour,
            DateTimeField::Minute | DateTimeField::Minutes => Self::Minute,
            DateTimeField::Second | DateTimeField::Seconds => Self::Second,
            DateTimeField::Millisecond | DateTimeField::Milliseconds => Self::Millisecond,
            DateTimeField::Microsecond | DateTimeField::Microseconds => Self::Microsecond,
            DateTimeField::Custom(name) => return Self::named(&name.value),
            _ => return None,
        })
    }

    /// Whether the unit counts months.
    const fn counts_months(self) -> bool {
        matches!(
            self,
            Self::Millennium
                | Self::Century
                | Self::Decade
                | Self::Year
                | Self::Quarter
                | Self::Month
        )
    }
}

/// The fields an interval qualifier spans, by its leading and its last
/// field, such as `DAY TO HOUR`.
#[derive(Clone, Copy)]
struct Qualifier {
    leading: Unit,
    last: Unit,
}

impl Qualifier {
    /// The qualifier a type declares.
    fn declared(fields: IntervalFields) -> Self {
        let (leading, last) = match fields {
            IntervalFields::Year => (Unit::Year, Unit::Year),
            IntervalFields::Month => (Unit::Month, Unit::Month),
            IntervalFields::Day => (Unit::Day, Unit::Day),
            IntervalFields::Hour => (Unit::Hour, Unit::Hour),
            IntervalFields::Minute => (Unit::Minute, Unit::Minute),
            IntervalFields::Second => (Unit::Second, Unit::Second),
            IntervalFields::YearToMonth => (Unit::Year, Unit::Month),
            IntervalFields::DayToHour => (Unit::Day, Unit::Hour),
            IntervalFields::DayToMinute => (Unit::Day, Unit::Minute),
            IntervalFields::DayToSecond => (Unit::Day, Unit::Second),
            IntervalFields::HourToMinute => (Unit::Hour, Unit::Minute),
            IntervalFields::HourToSecond => (Unit::Hour, Unit::Second),
            IntervalFields::MinuteToSecond => (Unit::Minute, Unit::Second),
        };
        Self { leading, last }
    }

    /// The qualifier a parsed type declares.
    fn parsed(fields: ast::IntervalFields) -> Self {
        Self::declared(match fields {
            ast::IntervalFields::Year => IntervalFields::Year,
            ast::IntervalFields::Month => IntervalFields::Month,
            ast::IntervalFields::Day => IntervalFields::Day,
            ast::IntervalFields::Hour => IntervalFields::Hour,
            ast::IntervalFields::Minute => IntervalFields::Minute,
            ast::IntervalFields::Second => IntervalFields::Second,
            ast::IntervalFields::YearToMonth => IntervalFields::YearToMonth,
            ast::IntervalFields::DayToHour => IntervalFields::DayToHour,
            ast::IntervalFields::DayToMinute => IntervalFields::DayToMinute,
            ast::IntervalFields::DayToSecond => IntervalFields::DayToSecond,
            ast::IntervalFields::HourToMinute => IntervalFields::HourToMinute,
            ast::IntervalFields::HourToSecond => IntervalFields::HourToSecond,
            ast::IntervalFields::MinuteToSecond => IntervalFields::MinuteToSecond,
        })
    }

    /// The qualifier an `INTERVAL '...' leading [TO last]` literal writes,
    /// `None` when it writes none or one PostgreSQL has no grammar for.
    fn written(interval: &ast::Interval) -> Option<Self> {
        let leading = Unit::extracted(interval.leading_field.as_ref()?)?;
        let last = match &interval.last_field {
            Some(last) => Unit::extracted(last)?,
            None => leading,
        };
        Some(Self { leading, last })
    }

    /// Whether the qualifier is `MINUTE TO SECOND`.
    fn is_minute_to_second(self) -> bool {
        self.leading == Unit::Minute && self.last == Unit::Second
    }

    /// The classes a value of `classes` keeps under the qualifier, which
    /// drops the fields below its last.
    const fn truncated(self, classes: Classes) -> Classes {
        if self.last.counts_months() {
            classes.within(Classes::MONTHS)
        } else if matches!(self.last, Unit::Day | Unit::Week) {
            classes.without(Classes::CLOCK)
        } else {
            classes
        }
    }
}

/// The type modifier of an interval, its qualifier and the fractional
/// digits it keeps of the seconds.
#[derive(Clone, Copy, Default)]
struct Typmod {
    qualifier: Option<Qualifier>,
    precision: Option<u64>,
}

impl Typmod {
    /// The type modifier a parsed `INTERVAL [fields] [(precision)]` type
    /// declares.
    fn parsed(fields: Option<ast::IntervalFields>, precision: Option<u64>) -> Self {
        Self {
            qualifier: fields.map(Qualifier::parsed),
            precision,
        }
    }

    /// The type modifier an `INTERVAL '...' leading [TO last]` literal
    /// writes, `None` for a qualifier PostgreSQL has no grammar for. The
    /// precision of `SECOND(p)` is its fractional digits in PostgreSQL.
    fn written(interval: &ast::Interval) -> Option<Self> {
        let qualifier = match interval.leading_field {
            Some(_) => Some(Qualifier::written(interval)?),
            None => None,
        };
        let precision = interval.fractional_seconds_precision.or_else(|| {
            matches!(interval.leading_field, Some(DateTimeField::Second))
                .then_some(interval.leading_precision)
                .flatten()
        });
        Some(Self {
            qualifier,
            precision,
        })
    }

    /// Applies the type modifier to `amounts` as PostgreSQL's
    /// `AdjustIntervalForTypmod` does, dropping the fields below the
    /// qualifier's last and rounding the time half away from zero to the
    /// precision.
    fn adjust(self, amounts: &mut Amounts) {
        const SCALES: [i64; 6] = [1_000_000, 100_000, 10_000, 1_000, 100, 10];
        if let Some(qualifier) = self.qualifier {
            amounts.truncate(qualifier.last);
        }
        if let Some(&scale) = self
            .precision
            .and_then(|digits| usize::try_from(digits).ok())
            .and_then(|digits| SCALES.get(digits))
        {
            let rounded = amounts
                .microseconds
                .saturating_abs()
                .saturating_add(scale / 2);
            amounts.microseconds = amounts.microseconds.signum() * (rounded - rounded % scale);
        }
    }
}

/// The amounts an interval stores in its three fields.
#[derive(Default)]
struct Amounts {
    months: i64,
    days: i64,
    microseconds: i64,
}

const MICROSECONDS_PER_DAY: f64 = 86_400_000_000.0;

/// The integer part of `value`, as C keeps it converting a `double` to an
/// integer.
#[expect(
    clippy::cast_possible_truncation,
    reason = "PostgreSQL's interval input truncates each double it converts to an integer"
)]
const fn truncated(value: f64) -> i64 {
    value as i64
}

impl Amounts {
    /// Adds `number` counted in `unit` as PostgreSQL's interval input adds
    /// a field, rounding a fraction of a year to months and carrying a
    /// fraction of a month or a week to days and time. `None` past the
    /// range of an `i64` or for a quarter, which interval input refuses.
    fn add(&mut self, number: Number, unit: Unit) -> Option<()> {
        let Number { whole, fraction } = number;
        let microseconds_per: u32 = match unit {
            Unit::Millennium => return self.add_years(number, 1_000),
            Unit::Century => return self.add_years(number, 100),
            Unit::Decade => return self.add_years(number, 10),
            Unit::Year => return self.add_years(number, 1),
            Unit::Quarter => return None,
            Unit::Month => {
                self.months = self.months.checked_add(whole)?;
                return self.add_fraction_of_days(fraction * 30.0);
            }
            Unit::Week => {
                self.days = self.days.checked_add(whole.checked_mul(7)?)?;
                return self.add_fraction_of_days(fraction * 7.0);
            }
            Unit::Day => {
                self.days = self.days.checked_add(whole)?;
                return self.add_fraction_of_microseconds(fraction * MICROSECONDS_PER_DAY);
            }
            Unit::Hour => 3_600_000_000,
            Unit::Minute => 60_000_000,
            Unit::Second => 1_000_000,
            Unit::Millisecond => 1_000,
            Unit::Microsecond => 1,
        };
        self.add_microseconds(whole.checked_mul(i64::from(microseconds_per))?)?;
        self.add_fraction_of_microseconds(fraction * f64::from(microseconds_per))
    }

    /// Adds `number` years counted `scale` at a time, as PostgreSQL's
    /// `AdjustFractYears` rounds a fraction of them to months.
    fn add_years(&mut self, number: Number, scale: i32) -> Option<()> {
        let months = number.whole.checked_mul(i64::from(scale) * 12)?;
        let fraction = truncated((number.fraction * f64::from(scale) * 12.0).round_ties_even());
        self.months = self.months.checked_add(months)?.checked_add(fraction)?;
        Some(())
    }

    /// Adds `days`, a fraction carried from a larger unit, as whole days
    /// and the rest as time, as PostgreSQL's `AdjustFractDays` does.
    fn add_fraction_of_days(&mut self, days: f64) -> Option<()> {
        self.days = self.days.checked_add(truncated(days))?;
        self.add_fraction_of_microseconds((days - days.trunc()) * MICROSECONDS_PER_DAY)
    }

    /// Adds `microseconds`, rounding a fraction of a microsecond away only
    /// past one half, as PostgreSQL's `AdjustFractMicroseconds` does.
    fn add_fraction_of_microseconds(&mut self, microseconds: f64) -> Option<()> {
        let rest = microseconds - microseconds.trunc();
        let rounding = if rest > 0.5 {
            1
        } else if rest < -0.5 {
            -1
        } else {
            0
        };
        self.add_microseconds(truncated(microseconds).checked_add(rounding)?)
    }

    /// Adds `microseconds` to the time.
    fn add_microseconds(&mut self, microseconds: i64) -> Option<()> {
        self.microseconds = self.microseconds.checked_add(microseconds)?;
        Some(())
    }

    /// The amounts a qualifier ending at `last` keeps.
    const fn truncate(&mut self, last: Unit) {
        match last {
            Unit::Millennium | Unit::Century | Unit::Decade | Unit::Year => {
                self.months -= self.months % 12;
                self.days = 0;
                self.microseconds = 0;
            }
            Unit::Quarter | Unit::Month => {
                self.days = 0;
                self.microseconds = 0;
            }
            Unit::Week | Unit::Day => self.microseconds = 0,
            Unit::Hour => self.microseconds -= self.microseconds % 3_600_000_000,
            Unit::Minute => self.microseconds -= self.microseconds % 60_000_000,
            Unit::Second | Unit::Millisecond | Unit::Microsecond => {}
        }
    }

    /// The classes holding a non-zero amount.
    const fn classes(&self) -> Classes {
        Classes {
            months: self.months != 0,
            days: self.days != 0,
            clock: self.microseconds != 0,
        }
    }
}

/// A number PostgreSQL's interval input reads, its integer part and the
/// fraction beyond it, both of the number's sign.
#[derive(Clone, Copy)]
struct Number {
    whole: i64,
    fraction: f64,
}

/// The integer `text` writes in decimal digits alone.
fn digits(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The fraction `.ddd` writes, as PostgreSQL's `ParseFraction` reads the
/// digits after an integer, `.` alone writing zero.
fn fraction(text: &str) -> Option<f64> {
    let digits = text.strip_prefix('.')?;
    if digits.is_empty() {
        return Some(0.0);
    }
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

impl Number {
    /// The number a field of the interval input writes, as PostgreSQL's
    /// `DecodeInterval` reads it, the integer and the digits after its `.`
    /// apart.
    fn field(token: &str) -> Option<Self> {
        let unsigned = token.strip_prefix(['-', '+']).unwrap_or(token);
        let (whole, rest) = unsigned.split_at(unsigned.find('.').unwrap_or(unsigned.len()));
        if whole.is_empty() && (rest.is_empty() || unsigned.len() < token.len()) {
            return None;
        }
        let whole = if whole.is_empty() { 0 } else { digits(whole)? };
        let fraction = if rest.is_empty() {
            0.0
        } else {
            fraction(rest)?
        };
        Some(if token.starts_with('-') {
            Self {
                whole: -whole,
                fraction: -fraction,
            }
        } else {
            Self { whole, fraction }
        })
    }

    /// The number at the start of `text` an ISO 8601 interval writes and
    /// the text after it, as PostgreSQL's `ParseISO8601Number` reads one
    /// double and parts it.
    fn iso(text: &str) -> Option<(Self, &str)> {
        let bytes = text.as_bytes();
        let digits_from = |start: usize| {
            start
                + bytes[start..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_digit())
                    .count()
        };
        let sign = usize::from(bytes.first() == Some(&b'-'));
        let mut end = digits_from(sign);
        let mut read = end > sign;
        if bytes.get(end) == Some(&b'.') {
            let after = digits_from(end + 1);
            read |= after > end + 1;
            end = after;
        }
        if !read {
            return None;
        }
        if bytes.get(end) == Some(&b'e') {
            let exponent = end + 1 + usize::from(matches!(bytes.get(end + 1), Some(b'+' | b'-')));
            let after = digits_from(exponent);
            if after > exponent {
                end = after;
            }
        }
        let value: f64 = text[..end].parse().ok()?;
        if !(-1.0e15..=1.0e15).contains(&value) {
            return None;
        }
        Some((
            Self {
                whole: truncated(value),
                fraction: value - value.trunc(),
            },
            &text[end..],
        ))
    }

    /// An integer with no fraction.
    const fn whole(whole: i64) -> Self {
        Self {
            whole,
            fraction: 0.0,
        }
    }
}

/// The microseconds a `[-]h:m[:s]` token writes, two parts read as `m:s`
/// when the second has a fraction or the qualifier is `MINUTE TO SECOND`,
/// as PostgreSQL's `DecodeTimeCommon` reads them.
fn clock_token(token: &str, qualifier: Option<Qualifier>) -> Option<i64> {
    let unsigned = token.strip_prefix(['-', '+']).unwrap_or(token);
    let mut parts = unsigned.split(':');
    let (first, second, third) = (parts.next()?, parts.next()?, parts.next());
    if parts.next().is_some() {
        return None;
    }
    let (hours, minutes, seconds) = match third {
        Some(third) => (Some(first), second, Some(third)),
        None if second.contains('.') || qualifier.is_some_and(Qualifier::is_minute_to_second) => {
            (None, first, Some(second))
        }
        None => (Some(first), second, None),
    };
    let hours = hours.map_or(Some(0), digits)?;
    let minutes = digits(minutes)?;
    let (seconds, fraction) = match seconds {
        Some(seconds) => {
            let (whole, rest) = seconds.split_at(seconds.find('.').unwrap_or(seconds.len()));
            let fraction = if rest.is_empty() {
                0.0
            } else {
                fraction(rest)?
            };
            (
                digits(whole)?,
                truncated((fraction * 1_000_000.0).round_ties_even()),
            )
        }
        None => (0, 0),
    };
    if minutes > 59 || seconds > 60 {
        return None;
    }
    let microseconds = hours
        .checked_mul(3_600_000_000)?
        .checked_add(minutes * 60_000_000 + seconds * 1_000_000 + fraction)?;
    Some(if token.starts_with('-') {
        -microseconds
    } else {
        microseconds
    })
}

/// The months a `[-]y-m` year-month token writes, its months below 12.
fn year_month_token(token: &str) -> Option<i64> {
    let unsigned = token.strip_prefix(['-', '+']).unwrap_or(token);
    let (years, months) = unsigned.split_once('-')?;
    let months = digits(months).filter(|&months| months < 12)?;
    let total = digits(years)?.checked_mul(12)?.checked_add(months)?;
    Some(if token.starts_with('-') {
        -total
    } else {
        total
    })
}

/// The tokens of PostgreSQL's interval input, each number split from a
/// unit written against it, as `1day`.
fn tokens(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    for word in text.split_whitespace() {
        let split = word
            .char_indices()
            .skip(1)
            .find(|&(_, character)| character.is_ascii_alphabetic())
            .map(|(index, _)| index)
            .filter(|&index| Number::field(&word[..index]).is_some());
        match split {
            Some(index) => tokens.extend([&word[..index], &word[index..]]),
            None => tokens.push(word),
        }
    }
    tokens
}

/// The width of the integer at the start of an ISO 8601 field, after its
/// sign, as PostgreSQL's `ISO8601IntegerWidth` counts it.
fn iso_integer_width(field: &str) -> usize {
    field
        .strip_prefix('-')
        .unwrap_or(field)
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count()
}

/// Reads the date of the ISO 8601 alternative format starting with
/// `years`, `0001-02-03` or `00010203` as `width` tells apart, and returns
/// the text after it, empty or at its `t`.
fn iso_alternative_date<'t>(
    amounts: &mut Amounts,
    years: Number,
    width: usize,
    rest: &'t str,
) -> Option<&'t str> {
    if width == 8 && matches!(rest.bytes().next(), None | Some(b't')) {
        let Number { whole, fraction } = years;
        amounts.add(Number::whole(whole / 10_000), Unit::Year)?;
        amounts.add(Number::whole(whole / 100 % 100), Unit::Month)?;
        amounts.add(
            Number {
                whole: whole % 100,
                fraction,
            },
            Unit::Day,
        )?;
        return Some(rest);
    }
    amounts.add(years, Unit::Year)?;
    let mut text = rest;
    for unit in [Unit::Month, Unit::Day] {
        let Some(field) = text.strip_prefix('-') else {
            break;
        };
        let (number, after) = Number::iso(field)?;
        amounts.add(number, unit)?;
        text = after;
    }
    (text.is_empty() || text.starts_with('t')).then_some(text)
}

/// Reads the time of the ISO 8601 alternative format starting with
/// `hours`, `04:05:06` or `040506` as `width` tells apart, through the end
/// of the text.
fn iso_alternative_time(
    amounts: &mut Amounts,
    hours: Number,
    width: usize,
    rest: &str,
) -> Option<()> {
    if width == 6 && rest.is_empty() {
        let Number { whole, fraction } = hours;
        amounts.add(Number::whole(whole / 10_000), Unit::Hour)?;
        amounts.add(Number::whole(whole / 100 % 100), Unit::Minute)?;
        amounts.add(Number::whole(whole % 100), Unit::Second)?;
        return amounts.add(Number { whole: 0, fraction }, Unit::Microsecond);
    }
    amounts.add(hours, Unit::Hour)?;
    let mut text = rest;
    for unit in [Unit::Minute, Unit::Second] {
        let Some(field) = text.strip_prefix(':') else {
            break;
        };
        let (number, after) = Number::iso(field)?;
        amounts.add(number, unit)?;
        text = after;
    }
    text.is_empty().then_some(())
}

/// The amounts of an ISO 8601 interval after its `p`, in the format with
/// designators such as `1y2m3dt4h` or the alternative format such as
/// `0001-02-03t04:05:06`, as PostgreSQL's `DecodeISO8601Interval` reads
/// them.
fn iso_amounts(mut text: &str) -> Option<Amounts> {
    let mut amounts = Amounts::default();
    let mut in_date = true;
    let mut has_field = false;
    while !text.is_empty() {
        if let Some(rest) = text.strip_prefix('t') {
            in_date = false;
            has_field = false;
            text = rest;
            continue;
        }
        let width = iso_integer_width(text);
        let (number, rest) = Number::iso(text)?;
        match (in_date, rest.bytes().next()) {
            (true, Some(b'y')) => amounts.add(number, Unit::Year)?,
            (true, Some(b'm')) => amounts.add(number, Unit::Month)?,
            (true, Some(b'w')) => amounts.add(number, Unit::Week)?,
            (true, Some(b'd')) => amounts.add(number, Unit::Day)?,
            (true, None | Some(b't' | b'-')) if !has_field => {
                text = iso_alternative_date(&mut amounts, number, width, rest)?;
                continue;
            }
            (false, Some(b'h')) => amounts.add(number, Unit::Hour)?,
            (false, Some(b'm')) => amounts.add(number, Unit::Minute)?,
            (false, Some(b's')) => amounts.add(number, Unit::Second)?,
            (false, None | Some(b':')) if !has_field => {
                iso_alternative_time(&mut amounts, number, width, rest)?;
                return Some(amounts);
            }
            _ => return None,
        }
        text = &rest[1..];
        has_field = true;
    }
    Some(amounts)
}

/// The amounts PostgreSQL's interval input reads from `text`, lowercase and
/// in no ISO 8601 format, under `qualifier`.
///
/// The fields are read right to left, as PostgreSQL's `DecodeInterval`
/// reads them. A unit names the number before it, and a bare number takes
/// the unit the field after it left, days after hours or a clock time, and
/// otherwise the qualifier's last field or seconds.
fn fields(text: &str, qualifier: Option<Qualifier>) -> Option<Amounts> {
    let text = text.strip_prefix('@').unwrap_or(text);
    let mut amounts = Amounts::default();
    let mut unit = None;
    for token in tokens(text).into_iter().rev() {
        if token == "ago" {
            continue;
        }
        if let Some(named) = Unit::named(token) {
            unit = Some(named);
        } else if token.contains(':') {
            amounts.add_microseconds(clock_token(token, qualifier)?)?;
            unit = Some(Unit::Day);
        } else if let Some(months) = year_month_token(token) {
            amounts.months = amounts.months.checked_add(months)?;
            unit = Some(Unit::Month);
        } else {
            let read = unit
                .or(qualifier.map(|qualifier| qualifier.last))
                .unwrap_or(Unit::Second);
            amounts.add(Number::field(token)?, read)?;
            unit = Some(if read == Unit::Hour { Unit::Day } else { read });
        }
    }
    Some(amounts)
}

/// The amounts PostgreSQL's interval input stores for `text` under
/// `typmod`, or `None` for an infinite interval or a spelling this does not
/// read.
fn amounts(text: &str, typmod: Typmod) -> Option<Amounts> {
    let text = text.trim().to_ascii_lowercase();
    let mut amounts = match text.strip_prefix('p') {
        Some(iso) => iso_amounts(iso)?,
        None => fields(&text, typmod.qualifier)?,
    };
    typmod.adjust(&mut amounts);
    Some(amounts)
}

/// An interval literal as PostgreSQL's interval input reads it.
enum Literal {
    /// The amounts the literal stores.
    Stored(Amounts),
    /// An infinite interval or a spelling this does not read.
    Unread,
}

impl Literal {
    /// The literal `text` writes under `typmod`.
    fn read(text: &str, typmod: Typmod) -> Self {
        amounts(text, typmod).map_or(Self::Unread, Self::Stored)
    }

    /// The classes the literal holds, `None` when it is not read.
    const fn classes(&self) -> Option<Classes> {
        match self {
            Self::Stored(amounts) => Some(amounts.classes()),
            Self::Unread => None,
        }
    }
}

/// The interval literal `expression` writes, as `INTERVAL '1 day'`,
/// `'1 day'::INTERVAL`, a cast of another interval literal, also through
/// text, or, with `untyped`, a string read as an interval. `None` when it
/// writes none.
fn interval_literal(expression: &Expr, untyped: bool) -> Option<Literal> {
    match expression {
        Expr::Nested(inner) => interval_literal(inner, untyped),
        Expr::Interval(interval) => {
            let typmod = Typmod::written(interval)?;
            let Expr::Value(value) = interval.value.as_ref() else {
                return None;
            };
            let text = string_value(&value.value)?;
            Some(Literal::read(text, typmod))
        }
        Expr::Cast {
            expr: inner,
            data_type: DataType::Interval { fields, precision },
            ..
        } => {
            let typmod = Typmod::parsed(*fields, *precision);
            if let Expr::Value(value) = unnested(inner)
                && !matches!(value.value, ast::Value::NationalStringLiteral(_))
            {
                return Some(Literal::read(string_value(&value.value)?, typmod));
            }
            let mut literal = match kept_text(inner) {
                Some(text) => Literal::read(text, Typmod::default()),
                None => interval_literal(through_text(inner), false)?,
            };
            if let Literal::Stored(stored) = &mut literal {
                typmod.adjust(stored);
            }
            Some(literal)
        }
        Expr::Value(value) if untyped => Some(Literal::read(
            string_value(&value.value)?,
            Typmod::default(),
        )),
        _ => None,
    }
}

/// The text the string literal under `expression` passes on through
/// parentheses and casts to text types, as PostgreSQL keeps it, `None` for
/// any other expression.
fn kept_text(expression: &Expr) -> Option<&str> {
    match expression {
        Expr::Nested(inner) => kept_text(inner),
        Expr::Value(value) => string_value(&value.value),
        Expr::TypedString(typed) => kept(&typed.data_type, string_value(&typed.value.value)?),
        Expr::Cast {
            expr: inner,
            data_type,
            ..
        } => kept(data_type, kept_text(inner)?),
        _ => None,
    }
}

/// What a cast to `data_type` keeps of `text`, `None` when `data_type` is
/// no text type. `VARCHAR(n)` and `CHAR(n)` keep the first `n` characters,
/// a bare `CHAR` keeps one, and `name` keeps 63 bytes.
fn kept<'t>(data_type: &DataType, text: &'t str) -> Option<&'t str> {
    if keeps_whole(data_type) {
        return Some(text);
    }
    let characters = match data_type {
        DataType::Varchar(Some(length))
        | DataType::CharacterVarying(Some(length))
        | DataType::CharVarying(Some(length))
        | DataType::Char(Some(length))
        | DataType::Character(Some(length)) => match length {
            CharacterLength::IntegerLength { length, .. } => usize::try_from(*length).ok()?,
            CharacterLength::Max => return None,
        },
        DataType::Char(None) | DataType::Character(None) => 1,
        DataType::Custom(name, modifiers)
            if modifiers.is_empty() && names_catalog(name, "name") =>
        {
            return Some(&text[..text.floor_char_boundary(63)]);
        }
        _ => return None,
    };
    Some(
        text.char_indices()
            .nth(characters)
            .map_or(text, |(end, _)| &text[..end]),
    )
}

/// Whether a cast to `data_type` keeps any text whole, as `TEXT`, `bpchar`
/// and `VARCHAR` without a length do.
fn keeps_whole(data_type: &DataType) -> bool {
    match data_type {
        DataType::Text
        | DataType::Varchar(None)
        | DataType::CharacterVarying(None)
        | DataType::CharVarying(None) => true,
        DataType::Custom(name, modifiers) => modifiers.is_empty() && names_catalog(name, "bpchar"),
        _ => false,
    }
}

/// `expression` under parentheses and casts that keep its text whole.
fn through_text(mut expression: &Expr) -> &Expr {
    loop {
        match expression {
            Expr::Nested(inner) => expression = inner,
            Expr::Cast {
                expr: inner,
                data_type,
                ..
            } if keeps_whole(data_type) => expression = inner,
            _ => return expression,
        }
    }
}

/// The fields one conjunct of a check holds at zero. It zeroes some classes
/// whole, pins the `extract` of some units at zero, a class zeroed once all
/// of its units are, and links pairs of classes whose amounts it holds to
/// cancel, either zeroed once the other is.
///
/// Interval `=` compares `months * 30 + days` days plus the time, so
/// `date_trunc('month', v) = v` admits `'1 day -24 hours'` and
/// `date_trunc('day', v) = INTERVAL '0'` admits `'1 mon -30 days'`, and
/// each zeroes one class only once the other class is zeroed.
#[derive(Default)]
struct Pinned {
    zeroed: Classes,
    extracted: Vec<Unit>,
    linked: Vec<(Classes, Classes)>,
}

/// The arguments of a call to the PostgreSQL built-in function `name`, when
/// every argument is a positional expression.
pub(crate) fn called<'e>(expression: &'e Expr, name: &str) -> Option<Vec<&'e Expr>> {
    let Expr::Function(
        call @ ast::Function {
            args: FunctionArguments::List(list),
            ..
        },
    ) = expression
    else {
        return None;
    };
    if !calls_builtin(call, name, Engine::PostgreSql) || call.over.is_some() {
        return None;
    }
    list.args
        .iter()
        .map(|argument| match argument {
            FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) => Some(argument),
            _ => None,
        })
        .collect()
}

/// The unit and the subject of `date_trunc('unit', subject)`.
fn truncation(expression: &Expr) -> Option<(Unit, &Expr)> {
    let [unit, subject] = called(unnested(expression), "date_trunc")?[..] else {
        return None;
    };
    Some((Unit::named(text_literal(unit)?)?, subject))
}

/// The unit and the subject of `extract(unit FROM subject)` or
/// `date_part('unit', subject)`.
fn extraction(expression: &Expr) -> Option<(Unit, &Expr)> {
    match unnested(expression) {
        Expr::Extract { field, expr, .. } => Some((Unit::extracted(field)?, expr)),
        expression => {
            let [unit, subject] = called(expression, "date_part")?[..] else {
                return None;
            };
            Some((Unit::named(text_literal(unit)?)?, subject))
        }
    }
}

/// What the equality `left = right` pins of `subject`.
fn pinned(left: &Expr, right: &Expr, subject: &str) -> Pinned {
    let mut pinned = Pinned::default();
    for (call, other) in [(left, right), (right, left)] {
        if let Some((unit, truncated)) = truncation(call)
            && names_column(truncated, subject)
        {
            if names_column(other, subject) {
                if unit == Unit::Month {
                    pinned.linked.push((Classes::DAYS, Classes::CLOCK));
                } else if unit == Unit::Day {
                    pinned.zeroed = pinned.zeroed.union(Classes::CLOCK);
                }
            } else if interval_literal(other, true)
                .and_then(|literal| literal.classes())
                .is_some_and(Classes::is_empty)
            {
                if unit == Unit::Month {
                    pinned.zeroed = pinned.zeroed.union(Classes::MONTHS);
                } else if unit == Unit::Day {
                    pinned.linked.push((Classes::MONTHS, Classes::DAYS));
                }
            }
        }
        if let Some((unit, extracted)) = extraction(call)
            && names_column(extracted, subject)
            && number_literal(other).is_some_and(|digits| {
                digits
                    .trim_start_matches(['-', '+'])
                    .chars()
                    .all(|character| character == '0' || character == '.')
            })
        {
            match unit {
                Unit::Day => pinned.zeroed = pinned.zeroed.union(Classes::DAYS),
                Unit::Year | Unit::Month | Unit::Hour | Unit::Minute => pinned.extracted.push(unit),
                Unit::Second | Unit::Millisecond | Unit::Microsecond => {
                    pinned.extracted.push(Unit::Second);
                }
                _ => {}
            }
        }
    }
    pinned
}

/// The classes `checks`, each over `subject`, hold at zero through the
/// `AND` of their conjuncts, `dropped` zero already as a qualifier drops it.
fn zeroed<'e>(
    checks: impl IntoIterator<Item = &'e Expr>,
    subject: &str,
    dropped: Classes,
) -> Classes {
    let mut total = Pinned::default();
    for check in checks {
        for conjunct in conjuncts(check) {
            if let Expr::BinaryOp {
                left,
                op: BinaryOperator::Eq,
                right,
            } = unnested(conjunct)
            {
                let found = pinned(left, right, subject);
                total.zeroed = total.zeroed.union(found.zeroed);
                total.extracted.extend(found.extracted);
                total.linked.extend(found.linked);
            }
        }
    }
    let pinned = |units: &[Unit]| units.iter().all(|unit| total.extracted.contains(unit));
    let mut zeroed = total.zeroed.union(dropped);
    if pinned(&[Unit::Year, Unit::Month]) {
        zeroed = zeroed.union(Classes::MONTHS);
    }
    if pinned(&[Unit::Hour, Unit::Minute, Unit::Second]) {
        zeroed = zeroed.union(Classes::CLOCK);
    }
    loop {
        let before = zeroed;
        for &(one, other) in &total.linked {
            if zeroed.within(one) == one {
                zeroed = zeroed.union(other);
            }
            if zeroed.within(other) == other {
                zeroed = zeroed.union(one);
            }
        }
        if zeroed == before {
            return zeroed;
        }
    }
}

/// The classes a value of `data_type` may hold, read through arrays,
/// domains and their checks and the qualifier of the interval at the base,
/// or `None` when the base is no interval.
pub(crate) fn type_classes<'db, DB: DatabaseLike>(
    database: &'db DB,
    mut data_type: &'db DB::DataType,
) -> Option<Classes> {
    while let Some(element) = data_type.array_element(database) {
        data_type = element;
    }
    if let Some(domain) = data_type.domain(database) {
        return domain_classes(database, domain);
    }
    if data_type.scalar_family(database) != Some(ScalarFamily::Interval) {
        return None;
    }
    Some(
        data_type
            .interval_fields(database)
            .map_or(Classes::ALL, |fields| {
                Qualifier::declared(fields).truncated(Classes::ALL)
            }),
    )
}

/// The classes a value of `column` may hold, through its type and, for a
/// column holding no array, the checks of its table, or `None` when it
/// holds no interval.
///
/// # Errors
///
/// Returns the lookup error reading the checks of the column's table
/// raised.
pub(crate) fn column_classes<DB: DatabaseLike>(
    database: &DB,
    column: &DB::Column,
) -> Result<Option<Classes>, LookupError> {
    let data_type = column.data_type(database);
    let Some(kept) = type_classes(database, data_type) else {
        return Ok(None);
    };
    if data_type.array_element(database).is_some() {
        return Ok(Some(kept));
    }
    let name = column.stored_column_name();
    let checks: Vec<&Expr> = column
        .check_constraints(database)?
        .filter(|check| check.is_enforced())
        .map(|check| check.expression(database))
        .collect();
    Ok(Some(kept.without(zeroed(
        checks,
        &name,
        Classes::ALL.without(kept),
    ))))
}

/// The classes a value of `domain` may hold, through its checks and its
/// type, or `None` when it holds no interval.
pub(crate) fn domain_classes<DB: DatabaseLike>(
    database: &DB,
    domain: &DB::Domain,
) -> Option<Classes> {
    let base = domain.data_type(database);
    let kept = type_classes(database, base)?;
    if base.array_element(database).is_some() {
        return Some(kept);
    }
    Some(kept.without(zeroed(
        domain.check_expressions(),
        "value",
        Classes::ALL.without(kept),
    )))
}

/// The domain the folded `name` names, in the folded `schema` when one is
/// written.
fn domain_named<'db, DB: DatabaseLike>(
    database: &'db DB,
    name: &str,
    schema: Option<&str>,
) -> Option<&'db DB::Domain> {
    database.domains().find(|domain| {
        domain.stored_name() == name
            && schema.is_none_or(|schema| {
                domain.stored_schema().as_deref().unwrap_or("public") == schema
            })
    })
}

/// Reads the unit classes of the expressions one context binds and types.
pub(crate) struct ClassReader<'c, 'q, 'db, DB: DatabaseLike> {
    pub(crate) database: &'db DB,
    pub(crate) context: &'c ExpressionContext<'q, 'db, DB>,
}

impl<DB: DatabaseLike> ClassReader<'_, '_, '_, DB> {
    /// The classes a value of the type `operand_type` names may hold,
    /// `None` for a type that is no interval, an array of them or a domain
    /// over either.
    fn named_type(&self, operand_type: &OperandType<'_>) -> Option<Classes> {
        let OperandType::Known { type_name, typmod } = operand_type else {
            return None;
        };
        self.type_named(type_name, *typmod)
    }

    /// The classes a value of `type_name` carrying `typmod` may hold, `None`
    /// for a type that is no interval, an array of them or a domain over
    /// either.
    pub(crate) fn type_named(
        &self,
        type_name: &TargetName<'_>,
        typmod: Option<i32>,
    ) -> Option<Classes> {
        let name = type_name.name();
        if matches!(name, "interval" | "_interval") {
            const MONTH: i32 = 1 << 1;
            const YEAR: i32 = 1 << 2;
            const DAY: i32 = 1 << 3;
            let range = typmod.map(|typmod| (typmod >> 16) & 0x7fff);
            return Some(match range {
                Some(range) if range & !(YEAR | MONTH) == 0 => Classes::MONTHS,
                Some(DAY) => Classes::ALL.without(Classes::CLOCK),
                _ => Classes::ALL,
            });
        }
        let domain = domain_named(
            self.database,
            name.strip_prefix('_').unwrap_or(name),
            type_name.schema(),
        )?;
        domain_classes(self.database, domain)
    }

    /// Whether `expression` takes an interval, an array of them or a domain
    /// over either.
    ///
    /// # Errors
    ///
    /// Returns the lookup error typing `expression` raised.
    pub(crate) fn is_interval(&self, expression: &Expr) -> Result<bool, LookupError> {
        Ok(self
            .named_type(&self.context.type_of(expression)?)
            .is_some())
    }

    /// The classes the type of `expression` restricts it to, `None` when
    /// it restricts it to none, as an unqualified interval does.
    fn typed(&self, expression: &Expr) -> Result<Option<Classes>, LookupError> {
        Ok(self
            .named_type(&self.context.type_of(expression)?)
            .filter(|classes| *classes != Classes::ALL))
    }

    /// The classes the values of the column `definition` defines may hold,
    /// read at `operand_type`, the type the column takes, when the
    /// definition does not restrict them. `None` when they are not known or
    /// the column takes no interval.
    ///
    /// A column a `USING` or `NATURAL` join merges holds the classes of
    /// both its sides. A column a view defines by an expression of its
    /// stored query, which this context does not type, holds what its
    /// declared type admits.
    ///
    /// # Errors
    ///
    /// Returns the lookup error binding or typing a node raised.
    pub(crate) fn column(
        &self,
        definition: &ColumnDefinition<'_, '_, '_, DB>,
        operand_type: &OperandType<'_>,
    ) -> Result<Option<Classes>, LookupError> {
        let Some(declared) = self.named_type(operand_type) else {
            return Ok(None);
        };
        let defined = match *definition {
            ColumnDefinition::Base {
                column, database, ..
            } => column_classes(database, column)?,
            ColumnDefinition::Expression { expression, .. } => match self.classes(expression) {
                Err(LookupError::ExpressionNotInQuery { .. }) => None,
                result => result?,
            },
            ColumnDefinition::Merged { left, right, .. } => {
                match (
                    self.column(&left.definition(), operand_type)?,
                    self.column(&right.definition(), operand_type)?,
                ) {
                    (Some(left), Some(right)) => Some(left.union(right)),
                    _ => None,
                }
            }
            _ => None,
        };
        Ok(Some(defined.unwrap_or(declared)).filter(|classes| *classes != Classes::ALL))
    }

    /// The classes the values of `expression`, an interval, may hold, or
    /// `None` when they are not known, as for an unrestricted column or a
    /// call.
    ///
    /// # Errors
    ///
    /// Returns the lookup error binding or typing a node raised.
    pub(crate) fn classes(&self, expression: &Expr) -> Result<Option<Classes>, LookupError> {
        if let Some(literal) = interval_literal(expression, true) {
            return Ok(literal.classes());
        }
        Ok(match expression {
            Expr::Nested(inner)
            | Expr::UnaryOp {
                op: UnaryOperator::Minus | UnaryOperator::Plus,
                expr: inner,
            } => self.classes(inner)?,
            Expr::Value(value) => matches!(value.value, ast::Value::Null).then(Classes::default),
            Expr::Cast {
                expr: inner,
                data_type,
                ..
            } => self.cast(inner, data_type)?,
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                match self.context.reference(expression)? {
                    Some((definition, _)) => {
                        self.column(&definition, &self.context.type_of(expression)?)?
                    }
                    None => self.typed(expression)?,
                }
            }
            Expr::BinaryOp {
                left,
                op: BinaryOperator::Plus | BinaryOperator::Minus,
                right,
            } => self.union([left.as_ref(), right.as_ref()])?,
            Expr::BinaryOp {
                left,
                op: op @ (BinaryOperator::Multiply | BinaryOperator::Divide),
                right,
            } => {
                let (interval, factor) = if self.is_interval(left)? {
                    (left, right)
                } else {
                    (right, left)
                };
                let whole = *op == BinaryOperator::Multiply
                    && matches!(
                        self.context.type_of(factor)?,
                        OperandType::Known { type_name, .. }
                            if matches!(type_name.name(), "int2" | "int4" | "int8")
                    );
                self.classes(interval)?
                    .map(|classes| if whole { classes } else { classes.spilled() })
            }
            Expr::Case {
                conditions,
                else_result,
                ..
            } => self.union(
                conditions
                    .iter()
                    .map(|condition| &condition.result)
                    .chain(else_result.as_deref()),
            )?,
            Expr::Array(array) => self.union(array.elem.iter())?,
            _ => {
                if let Some(arguments) = ["coalesce", "greatest", "least"]
                    .into_iter()
                    .find_map(|name| called(expression, name))
                {
                    self.union(arguments)?
                } else if let Some(arguments) = called(expression, "nullif") {
                    arguments
                        .first()
                        .map(|first| self.classes(first))
                        .transpose()?
                        .flatten()
                } else {
                    self.typed(expression)?
                }
            }
        })
    }

    /// The classes of `expression` cast to `data_type`.
    fn cast(
        &self,
        expression: &Expr,
        data_type: &DataType,
    ) -> Result<Option<Classes>, LookupError> {
        match data_type {
            DataType::Interval { fields, .. } => {
                let classes = self.classes(expression)?;
                Ok(match fields.map(Qualifier::parsed) {
                    Some(qualifier) => Some(qualifier.truncated(classes.unwrap_or(Classes::ALL)))
                        .filter(|classes| *classes != Classes::ALL),
                    None => classes,
                })
            }
            DataType::Custom(name, _) if names_catalog(name, "interval") => {
                self.classes(expression)
            }
            DataType::Custom(name, _) => {
                let (schema, domain) = match name.0.as_slice() {
                    [ObjectNamePart::Identifier(domain)] => (None, stored_ident_name(domain)),
                    [
                        ObjectNamePart::Identifier(schema),
                        ObjectNamePart::Identifier(domain),
                    ] => (Some(stored_ident_name(schema)), stored_ident_name(domain)),
                    _ => return Ok(None),
                };
                let Some(domain) = domain_named(self.database, &domain, schema.as_deref()) else {
                    return Ok(None);
                };
                let restricted = domain_classes(self.database, domain);
                Ok(match (restricted, self.classes(expression)?) {
                    (Some(kept), Some(classes)) => Some(classes.within(kept)),
                    (Some(kept), None) => Some(kept).filter(|kept| *kept != Classes::ALL),
                    (None, _) => None,
                })
            }
            DataType::Array(
                ArrayElemTypeDef::AngleBracket(element)
                | ArrayElemTypeDef::SquareBracket(element, _)
                | ArrayElemTypeDef::Parenthesis(element)
                | ArrayElemTypeDef::ParenthesisNotNull(element)
                | ArrayElemTypeDef::Qualified(element, _),
            ) => self.cast(expression, element),
            DataType::Array(ArrayElemTypeDef::None) => self.classes(expression),
            _ => Ok(None),
        }
    }

    /// The classes any of `expressions` may hold, `None` when one is not
    /// known.
    fn union<'e>(
        &self,
        expressions: impl IntoIterator<Item = &'e Expr>,
    ) -> Result<Option<Classes>, LookupError> {
        let mut union = Classes::default();
        for expression in expressions {
            let Some(classes) = self.classes(expression)? else {
                return Ok(None);
            };
            union = union.union(classes);
        }
        Ok(Some(union))
    }
}

#[cfg(test)]
mod tests {
    use super::{Classes, Qualifier, Typmod, amounts, column_classes, interval_literal, zeroed};
    use sql_traits::prelude::*;
    use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};

    /// Invalid catalog calls cannot prove an interval restriction.
    #[test]
    fn invalid_interval_checks_do_not_pin_classes() {
        for check in [
            "date_trunc('day') = period",
            "date_part('day') = 0",
            "date_part(field => 'day', source => period) = 0",
        ] {
            let expression = Parser::new(&PostgreSqlDialect {})
                .try_with_sql(check)
                .and_then(|mut parser| parser.parse_expr())
                .expect("check expression");
            assert_eq!(
                zeroed([&expression], "period", Classes::default()),
                Classes::default(),
                "{check}"
            );
        }
    }

    /// Non-interval columns have no interval unit classes.
    #[test]
    fn non_interval_columns_have_no_classes() {
        let database = ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE counts (amount INT);")
            .expect("valid integer column");
        let table = database.tables().next().expect("one table");
        let column = table
            .columns(&database)
            .expect("table columns")
            .next()
            .expect("one column");
        assert!(matches!(column_classes(&database, column), Ok(None)));
    }

    /// The listed classes name the fields a literal stores.
    #[test]
    fn interval_class_names_describe_stored_fields() {
        for (text, names) in [
            ("0", ""),
            ("1 month", "months"),
            ("1 day", "days"),
            ("1 second", "clock time"),
            ("1 month 1 day", "months and days"),
            ("1 month 1 day 1 second", "months, days and clock time"),
        ] {
            assert_eq!(classes(text).expect("finite interval").listed(), names);
        }
    }

    /// The classes PostgreSQL stores for `text` read as an unqualified
    /// interval.
    fn classes(text: &str) -> Option<Classes> {
        amounts(text, Typmod::default()).map(|amounts| amounts.classes())
    }

    /// The classes PostgreSQL stores for `text` read under the qualifier
    /// `fields`.
    fn qualified(text: &str, fields: IntervalFields) -> Option<Classes> {
        let typmod = Typmod {
            qualifier: Some(Qualifier::declared(fields)),
            precision: None,
        };
        amounts(text, typmod).map(|amounts| amounts.classes())
    }

    /// The classes the interval literal the SQL expression `sql` writes holds.
    fn literal(sql: &str) -> Option<Classes> {
        let expression = Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .and_then(|mut parser| parser.parse_expr())
            .expect("valid interval expression");
        interval_literal(&expression, true).and_then(|literal| literal.classes())
    }

    #[test]
    fn literals_hold_the_fields_postgresql_stores() {
        for (text, held) in [
            ("1 century", Classes::MONTHS),
            ("1 decade", Classes::MONTHS),
            ("-0.6 microseconds", Classes::CLOCK),
            ("1. seconds", Classes::CLOCK),
            ("-01:30", Classes::CLOCK),
            ("-1-2", Classes::MONTHS),
            ("P1e2Y", Classes::MONTHS),
            ("PT1M", Classes::CLOCK),
            ("PT1S", Classes::CLOCK),
            ("PT04", Classes::CLOCK),
            ("PT04:05", Classes::CLOCK),
            ("P1", Classes::MONTHS),
            ("1 month", Classes::MONTHS),
            ("1 mon", Classes::MONTHS),
            ("2 years 3 months", Classes::MONTHS),
            ("1.01 years", Classes::MONTHS),
            ("1-2", Classes::MONTHS),
            ("P1Y2M", Classes::MONTHS),
            ("30 days", Classes::DAYS),
            ("2 weeks", Classes::DAYS),
            ("P2W", Classes::DAYS),
            ("1day", Classes::DAYS),
            ("24 hours", Classes::CLOCK),
            ("5min", Classes::CLOCK),
            ("1 m", Classes::CLOCK),
            ("01:30", Classes::CLOCK),
            ("5", Classes::CLOCK),
            ("PT1.5H", Classes::CLOCK),
            ("1.5 months", Classes::MONTHS.union(Classes::DAYS)),
            ("1.2 months", Classes::MONTHS.union(Classes::DAYS)),
            ("0.0416666666666666667 years", Classes::default()),
            ("0.5 microseconds", Classes::default()),
            ("0.6 microseconds", Classes::CLOCK),
            ("5 usecond", Classes::CLOCK),
            ("5 msecond", Classes::CLOCK),
            ("5 microseconds", Classes::CLOCK),
            ("1 millenniums", Classes::MONTHS),
            ("P1.2M", Classes::ALL),
            ("P-1-12", Classes::default()),
            ("P-1-11", Classes::MONTHS),
            ("P00010203T040506", Classes::ALL),
            ("PT010203", Classes::CLOCK),
            ("0.01 months", Classes::CLOCK),
            ("1.5 days", Classes::DAYS.union(Classes::CLOCK)),
            ("1 2:03:04", Classes::DAYS.union(Classes::CLOCK)),
            ("1 day -24 hours", Classes::DAYS.union(Classes::CLOCK)),
            ("2 1 hour", Classes::DAYS.union(Classes::CLOCK)),
            ("86400 -24 hours", Classes::DAYS.union(Classes::CLOCK)),
            ("1 day 2", Classes::DAYS.union(Classes::CLOCK)),
            ("@ 1 mon 1 day ago", Classes::MONTHS.union(Classes::DAYS)),
            ("P0001-02-03T04:05:06", Classes::ALL),
            ("0", Classes::default()),
            ("00:00:00", Classes::default()),
            ("1 year -12 months", Classes::default()),
        ] {
            assert_eq!(classes(text), Some(held), "{text}");
        }
        assert_eq!(classes("infinity"), None);
        assert_eq!(classes("soon"), None);
        for text in [
            "1 quarter",
            "1.2.3 seconds",
            "-.5 seconds",
            "P.Y",
            "P1e16Y",
            "01:02:03:04",
            "01:60",
            "P1Q",
            "P1eY",
        ] {
            assert_eq!(classes(text), None, "{text}");
        }
    }

    #[test]
    fn a_qualifier_drops_the_fields_below_its_last() {
        assert_eq!(
            qualified("1 month 3 days 4 hours", IntervalFields::YearToMonth),
            Some(Classes::MONTHS)
        );
        assert_eq!(
            qualified("30 days", IntervalFields::YearToMonth),
            Some(Classes::default())
        );
        assert_eq!(
            qualified("1 month 3 days 4 hours", IntervalFields::Day),
            Some(Classes::MONTHS.union(Classes::DAYS))
        );
        assert_eq!(qualified("1", IntervalFields::Day), Some(Classes::DAYS));
        assert_eq!(
            qualified("1", IntervalFields::YearToMonth),
            Some(Classes::MONTHS)
        );
        assert_eq!(
            qualified("1 2", IntervalFields::DayToHour),
            Some(Classes::DAYS.union(Classes::CLOCK))
        );
        assert_eq!(
            qualified("0:30", IntervalFields::Minute),
            Some(Classes::CLOCK)
        );
        assert_eq!(
            qualified("PT1H", IntervalFields::Day),
            Some(Classes::default())
        );
        assert_eq!(
            qualified("P1D", IntervalFields::YearToMonth),
            Some(Classes::default())
        );
        assert_eq!(
            qualified("P1Y2M3DT4H", IntervalFields::Month),
            Some(Classes::MONTHS)
        );
        assert_eq!(
            qualified("0:30.0", IntervalFields::HourToMinute),
            Some(Classes::default())
        );
    }

    #[test]
    fn literals_keep_what_their_casts_and_precision_store() {
        for (fields, held) in [
            ("YEAR", Classes::MONTHS),
            ("MONTH", Classes::MONTHS),
            ("DAY", Classes::MONTHS.union(Classes::DAYS)),
            ("HOUR", Classes::ALL),
            ("MINUTE", Classes::ALL),
            ("SECOND", Classes::ALL),
            ("YEAR TO MONTH", Classes::MONTHS),
            ("DAY TO HOUR", Classes::ALL),
            ("DAY TO MINUTE", Classes::ALL),
            ("DAY TO SECOND", Classes::ALL),
            ("HOUR TO MINUTE", Classes::ALL),
            ("HOUR TO SECOND", Classes::ALL),
            ("MINUTE TO SECOND", Classes::ALL),
        ] {
            assert_eq!(
                literal(&format!(
                    "'1 year 2 mons 3 days 04:05:06'::INTERVAL {fields}"
                )),
                Some(held),
                "{fields}"
            );
        }
        for (sql, held) in [
            ("('1 day'::INTERVAL)", Classes::DAYS),
            ("'1 day'", Classes::DAYS),
            ("INTERVAL '0.4' SECOND(0)", Classes::default()),
            ("INTERVAL '0.6' SECOND(0)", Classes::CLOCK),
            ("'0.4 seconds'::INTERVAL(0)", Classes::default()),
            (
                "INTERVAL '1 day 0.04 seconds' DAY TO SECOND(1)",
                Classes::DAYS,
            ),
            ("('1 day 3 hours'::INTERVAL DAY)::INTERVAL", Classes::DAYS),
            (
                "CAST(INTERVAL '1 year 2 days' AS INTERVAL YEAR TO MONTH)",
                Classes::MONTHS,
            ),
            (
                "'1 day 3 hours'::TEXT::INTERVAL",
                Classes::DAYS.union(Classes::CLOCK),
            ),
            ("'1'::TEXT::INTERVAL DAY", Classes::default()),
            ("'1'::INTERVAL DAY", Classes::DAYS),
            ("N'1'::INTERVAL DAY", Classes::default()),
            ("'1'::INTERVAL MONTH::TEXT::INTERVAL DAY", Classes::MONTHS),
            ("'1'::INTERVAL DAY::TEXT::INTERVAL", Classes::DAYS),
            ("TEXT '0'::INTERVAL", Classes::default()),
            ("VARCHAR '1 day'::INTERVAL", Classes::DAYS),
            ("('1 day'::bpchar)::INTERVAL", Classes::DAYS),
            ("('1 day'::name)::INTERVAL", Classes::DAYS),
            ("'1 day'::CHARACTER VARYING::INTERVAL", Classes::DAYS),
            ("'1 day'::CHAR VARYING::INTERVAL", Classes::DAYS),
            ("'1 year -12 months'::VARCHAR(6)::INTERVAL", Classes::MONTHS),
            (
                "'1 year -12 months'::CHARACTER VARYING(6)::INTERVAL",
                Classes::MONTHS,
            ),
            ("'1 day'::CHAR VARYING(10)::INTERVAL", Classes::DAYS),
            ("'1 year -12 months'::CHAR(6)::INTERVAL", Classes::MONTHS),
            ("'1 day'::CHARACTER(10)::INTERVAL", Classes::DAYS),
            ("'1 year'::CHAR::INTERVAL", Classes::CLOCK),
            ("'1 year'::CHARACTER::INTERVAL", Classes::CLOCK),
            ("'1 day'::INTERVAL::bpchar::INTERVAL", Classes::DAYS),
        ] {
            assert_eq!(literal(sql), Some(held), "{sql}");
        }
        assert_eq!(literal("'infinity'::INTERVAL DAY"), None);
        assert_ne!(
            literal("INTERVAL '24 hours'::TIME::INTERVAL"),
            Some(Classes::CLOCK)
        );
        assert_eq!(literal("'1'::VARCHAR(MAX)::INTERVAL"), None);
        let clipped = format!("'1 day{}é'::name::INTERVAL", " ".repeat(57));
        assert_eq!(literal(&clipped), Some(Classes::DAYS));
        assert_eq!(
            literal("'1'::VARCHAR::INTERVAL DAY"),
            Some(Classes::default())
        );
        assert_eq!(literal("('infinity'::INTERVAL)::INTERVAL DAY"), None);
        assert_eq!(literal("INTERVAL period"), None);
    }
}

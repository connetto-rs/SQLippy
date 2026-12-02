//! Interval columns, domains and function signatures open to more than one
//! of months, days and clock time. Each restriction was measured on
//! PostgreSQL 18.7.

use crate::common::parse;
use sqlippy::prelude::*;

/// Objects, messages and resolutions of the findings in the schema `sql`.
fn advised(sql: &str) -> Vec<(String, String, String)> {
    GenericConstrainer::from(UnrestrictedIntervalUnits::default())
        .diagnostics(&parse(sql))
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => (
                violation.object().to_owned(),
                violation.message().to_owned(),
                violation.resolution().to_owned(),
            ),
            other => panic!("unexpected failure {other}"),
        })
        .collect()
}

/// Objects and messages of the findings in the schema `sql`.
fn findings(sql: &str) -> Vec<(String, String)> {
    advised(sql)
        .into_iter()
        .map(|(object, message, _)| (object, message))
        .collect()
}

/// Objects of the findings in the schema `sql`.
fn objects(sql: &str) -> Vec<String> {
    findings(sql)
        .into_iter()
        .map(|(object, _)| object)
        .collect()
}

#[test]
fn unrestricted_interval_columns_are_reported() {
    for declared in [
        "INTERVAL NOT NULL",
        "INTERVAL DAY",
        "INTERVAL DAY TO SECOND",
        "INTERVAL HOUR TO SECOND",
        "INTERVAL(3)",
        "INTERVAL[]",
        "INTERVAL CHECK (justify_days(period) = period)",
        "INTERVAL CHECK (date_trunc('day', period) = INTERVAL '0' OR period IS NULL)",
        "INTERVAL CHECK (date_trunc('hour', period) = period)",
        "INTERVAL CHECK (extract(year FROM period) = 0 AND extract(day FROM period) = 0)",
        "INTERVAL CHECK (extract(epoch FROM period) = 0)",
        // Each admits the value written above it, whose fields cancel under interval `=`.
        // '1 day -24 hours'
        "INTERVAL CHECK (date_trunc('month', period) = period)",
        // '1 mon -30 days'
        "INTERVAL CHECK (date_trunc('year', period) = period)",
        // '1 mon -30 days'
        "INTERVAL NOT NULL CHECK (date_trunc('day', period) = INTERVAL '0')",
        // '1 mon -30 days'
        "INTERVAL CHECK (date_trunc('hour', period) = INTERVAL '0')",
        // '1 mon -30 days'
        "INTERVAL CHECK (date_trunc('microseconds', period) = INTERVAL '0')",
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE TABLE plans (id INT PRIMARY KEY, period {declared});"
            )),
            ["plans.period"],
            "{declared}"
        );
    }
}

#[test]
fn columns_restricted_to_one_class_pass() {
    for declared in [
        "INTERVAL YEAR TO MONTH NOT NULL",
        "INTERVAL YEAR",
        "INTERVAL MONTH",
        "INTERVAL YEAR TO MONTH[]",
        "INTERVAL NOT NULL CHECK (date_trunc('month', period) = INTERVAL '0' AND date_trunc('day', period) = INTERVAL '0')",
        "INTERVAL CHECK (date_trunc('month', period) = period AND date_trunc('day', period) = period)",
        "INTERVAL DAY CHECK (date_trunc('month', period) = INTERVAL '0')",
        "INTERVAL DAY CHECK (date_trunc('month', period) = period)",
        "INTERVAL CHECK (date_trunc('day', period) = period AND date_trunc('month', period) = INTERVAL '0')",
        "INTERVAL CHECK (period = date_trunc('day', period) AND '0'::INTERVAL = date_trunc('month', period))",
        "INTERVAL CHECK (extract(day FROM period) = 0 AND extract(hour FROM period) = 0 AND extract(minute FROM period) = 0 AND extract(second FROM period) = 0)",
        "INTERVAL CHECK (date_part('year', period) = 0 AND date_part('month', period) = 0 AND date_part('day', period) = 0)",
        "INTERVAL CHECK ((date_part('year', period), date_part('month', period), date_part('day', period)) = (0, 0, 0))",
        "INTERVAL CHECK (extract(year FROM period) = 0 AND extract(month FROM period) = 0 AND date_trunc('day', period) = period)",
        "INTERVAL CHECK (extract(day FROM period) = 0 AND extract(hour FROM period) = 0 AND extract(minute FROM period) = 0 AND extract(milliseconds FROM period) = 0)",
        "INTERVAL CHECK (extract(day FROM period) = 0 AND extract(hour FROM period) = 0 AND extract(minute FROM period) = 0 AND extract(microseconds FROM period) = 0)",
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE TABLE plans (id INT PRIMARY KEY, period {declared});"
            )),
            Vec::<String>::new(),
            "{declared}"
        );
    }
}

#[test]
fn a_table_check_restricts_its_column() {
    assert_eq!(
        objects(
            "CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL,
                CONSTRAINT period_in_days CHECK (date_trunc('day', period) = period AND date_trunc('month', period) = INTERVAL '0'));"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn the_finding_names_the_classes_a_column_admits() {
    assert_eq!(
        findings("CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL CHECK (date_trunc('month', period) = INTERVAL '0'));"),
        [(
            "plans.period".to_owned(),
            "Column 'plans.period' is an interval admitting days and clock time together, which PostgreSQL compares by counting a day as 24 hours.".to_owned()
        )]
    );
    assert_eq!(
        findings("CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL);"),
        [(
            "plans.period".to_owned(),
            "Column 'plans.period' is an interval admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.".to_owned()
        )]
    );
}

#[test]
fn arrays_are_restricted_through_their_element_type() {
    let found = advised(
        "CREATE DOMAIN spans AS INTERVAL[];
         CREATE TABLE plans (id INT PRIMARY KEY, periods INTERVAL[]);",
    );
    let resolution = "Keep one class by declaring `INTERVAL YEAR TO MONTH[]` for months, or an array of a domain restricted to one class, such as `CREATE DOMAIN days_span AS INTERVAL CHECK (date_trunc('day', VALUE) = VALUE AND date_trunc('month', VALUE) = INTERVAL '0')`, since `date_trunc` takes no array.";
    assert_eq!(
        found,
        [
            (
                "plans.periods".to_owned(),
                "Column 'plans.periods' is an interval array admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.".to_owned(),
                resolution.to_owned(),
            ),
            (
                "spans".to_owned(),
                "Domain 'spans' is an interval array admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.".to_owned(),
                resolution.to_owned(),
            ),
        ]
    );
}

#[test]
fn domains_carry_the_finding_for_their_columns() {
    assert_eq!(
        objects(
            "CREATE DOMAIN span AS INTERVAL;
             CREATE DOMAIN spans AS INTERVAL[];
             CREATE DOMAIN months_span AS INTERVAL YEAR TO MONTH;
             CREATE DOMAIN clock_span AS INTERVAL
                 CHECK (date_trunc('month', VALUE) = INTERVAL '0' AND date_trunc('day', VALUE) = INTERVAL '0');
             CREATE DOMAIN wide_span AS span;
             CREATE DOMAIN month_span AS INTERVAL DAY CHECK (date_trunc('month', VALUE) = VALUE);
             CREATE TABLE plans (
                 id INT PRIMARY KEY, a span, b months_span, c clock_span, d span[], f month_span,
                 e span CHECK (date_trunc('month', e) = INTERVAL '0' AND date_trunc('day', e) = INTERVAL '0')
             );"
        ),
        ["span", "spans"]
    );
}

#[test]
fn function_signatures_need_a_restricted_domain() {
    let found = findings(
        "CREATE DOMAIN months_span AS INTERVAL YEAR TO MONTH;
         CREATE FUNCTION a(p INTERVAL) RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION b(p INT) RETURNS INTERVAL LANGUAGE sql AS 'SELECT INTERVAL ''1 day''';
         CREATE FUNCTION c() RETURNS TABLE (d INTERVAL YEAR TO MONTH) LANGUAGE sql AS 'SELECT INTERVAL ''1 month''';
         CREATE FUNCTION e(p months_span) RETURNS months_span LANGUAGE sql AS 'SELECT p';
         CREATE FUNCTION f(p INTERVAL[]) RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Function 'a(INTERVAL)' declares parameter `p` as an interval, admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.",
            "Function 'b(INT)' declares its return type as an interval, admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.",
            "Function 'c()' declares returned column `d` as an interval, admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.",
            "Function 'f(INTERVAL[])' declares parameter `p` as an interval array, admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.",
        ]
    );
}

/// Argument modes remain visible in findings for interval signatures.
#[test]
fn unrestricted_argument_modes_are_reported() {
    assert_eq!(
        findings(
            "CREATE FUNCTION a(INOUT period INTERVAL) LANGUAGE sql AS 'SELECT period';
             CREATE FUNCTION b(VARIADIC periods INTERVAL[]) RETURNS INT LANGUAGE sql AS 'SELECT cardinality(periods)';"
        ),
        [
            (
                "a(INTERVAL)".to_owned(),
                "Function 'a(INTERVAL)' declares INOUT parameter `period` as an interval, admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.".to_owned(),
            ),
            (
                "b(INTERVAL[])".to_owned(),
                "Function 'b(INTERVAL[])' declares VARIADIC parameter `periods` as an interval array, admitting months, days and clock time together, which PostgreSQL compares by counting a month as 30 days and a day as 24 hours.".to_owned(),
            ),
        ]
    );
}

/// Checks pinning only part of a class, truncating to the hour or the month,
/// or comparing with text a cast shortens leave several classes open.
#[test]
fn partial_checks_leave_interval_classes_open() {
    for check in [
        "extract('century' FROM period) = 0",
        "date_part('decade', period) = 0",
        "date_trunc('hour', period) = INTERVAL '0'",
        "date_trunc('month', period) = INTERVAL '1 month'",
        "date_trunc('day', period) = period AND date_trunc('month', period) = '1 year -12 months'::VARCHAR(6)::INTERVAL",
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE TABLE plans (period INTERVAL CHECK ({check}));"
            )),
            ["plans.period"],
            "{check}"
        );
    }
}

#[test]
fn other_types_pass() {
    assert_eq!(
        objects("CREATE TABLE t (id INT PRIMARY KEY, at TIMESTAMPTZ, n NUMERIC, d DATE);"),
        Vec::<String>::new()
    );
}

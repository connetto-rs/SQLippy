//! Rules judging how date and time values meet, which report a timestamp
//! compared for equality with a date, a value compared for equality with the
//! current time, and conversions that read the session's `TimeZone`. The behaviour
//! each rule cites was measured on PostgreSQL 18.7 and SQLite 3.51.1.

use crate::rule_findings::{check_query_rule, findings, query_rule, statement_objects};
use sqlippy::prelude::*;
use sqlparser::{dialect::SQLiteDialect, parser::Parser};

const EVENTS: &str = "CREATE TABLE events (
    id INT PRIMARY KEY,
    at TIMESTAMPTZ,
    local_at TIMESTAMP,
    day DATE,
    slot TIME,
    ats TIMESTAMPTZ[]
);";

const SQLITE_EVENTS: &str = "CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    at TIMESTAMP,
    stamped TEXT DEFAULT CURRENT_TIMESTAMP,
    day DATE,
    opened TEXT DEFAULT (date('now')),
    due TEXT DEFAULT ('soon'),
    note TEXT
);";

/// Object of every violation `rule` raises on the SQLite statement `sql`
/// against `schema`.
fn sqlite_objects<R: QueryRule<Database = ParserDB> + 'static>(
    rule: R,
    schema: &str,
    sql: &str,
) -> Vec<String> {
    let database = ParseOptions::default()
        .with_identifier_case(IdentifierCase::Folded)
        .parse(&SQLiteDialect {}, schema)
        .expect("schema parses");
    let [statement] = Parser::parse_sql(&SQLiteDialect {}, sql)
        .expect("statement parses")
        .try_into()
        .expect("one statement");
    query_rule(rule)
        .statement_diagnostics(&database, &statement)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

#[test]
fn timestamps_compared_for_equality_with_dates_are_reported() {
    check_query_rule(
        EVENTS,
        TimestampDateEquality::default(),
        &[
            (
                "SELECT id FROM events WHERE local_at = DATE '2026-01-01'",
                &["local_at = DATE '2026-01-01'"],
            ),
            (
                "SELECT id FROM events WHERE local_at = day",
                &["local_at = day"],
            ),
            ("SELECT id FROM events WHERE at <> day", &["at <> day"]),
            (
                "SELECT id FROM events WHERE local_at = ANY (ARRAY[day, local_at])",
                &["local_at = ANY(ARRAY[day, local_at])"],
            ),
            (
                "SELECT id FROM events WHERE local_at IN (day, $1)",
                &["local_at IN (day, $1)"],
            ),
            (
                "SELECT id FROM events WHERE local_at = '2026-01-01'",
                &["local_at = '2026-01-01'"],
            ),
            (
                "SELECT id FROM events WHERE local_at = day::TIMESTAMP",
                &["local_at = day::TIMESTAMP"],
            ),
            (
                "SELECT id FROM events WHERE local_at = date_trunc('day', now())",
                &["local_at = date_trunc('day', now())"],
            ),
            (
                "SELECT id FROM events WHERE local_at = CURRENT_DATE",
                &["local_at = CURRENT_DATE"],
            ),
            (
                "SELECT id FROM events WHERE at IN (CURRENT_DATE)",
                &["at IN (CURRENT_DATE)"],
            ),
            (
                "SELECT id FROM events WHERE local_at IS DISTINCT FROM day",
                &["local_at IS DISTINCT FROM day"],
            ),
            (
                "SELECT NULLIF(local_at, day) FROM events",
                &["NULLIF(local_at, day)"],
            ),
            (
                "SELECT CASE local_at WHEN day THEN 1 END FROM events",
                &["CASE local_at WHEN day THEN 1 END"],
            ),
            (
                "SELECT local_at FROM events INTERSECT SELECT day FROM events",
                &["SELECT local_at FROM events INTERSECT SELECT day FROM events"],
            ),
            (
                "SELECT local_at FROM events UNION SELECT local_at FROM events UNION SELECT day FROM events",
                &[
                    "SELECT local_at FROM events UNION SELECT local_at FROM events UNION SELECT day FROM events",
                ],
            ),
            (
                "SELECT local_at FROM events EXCEPT (SELECT day FROM events)",
                &["SELECT local_at FROM events EXCEPT (SELECT day FROM events)"],
            ),
            (
                "SELECT id FROM events WHERE local_at = date_trunc('day', now()) AT TIME ZONE 'UTC'",
                &["local_at = date_trunc('day', now()) AT TIME ZONE 'UTC'"],
            ),
            (
                "SELECT id FROM events WHERE local_at = ('2026-01-01')",
                &["local_at = ('2026-01-01')"],
            ),
            (
                "SELECT id FROM events WHERE local_at IN (VALUES (day))",
                &["local_at IN (VALUES (day))"],
            ),
        ],
    );
}

#[test]
fn explicit_midnight_timestamp_literals_are_reported() {
    check_query_rule(
        EVENTS,
        TimestampDateEquality::default(),
        &[(
            "SELECT id FROM events WHERE local_at = '2026-01-01 00:00'",
            &["local_at = '2026-01-01 00:00'"],
        )],
    );
}

#[test]
fn named_month_midnight_literals_are_reported() {
    check_query_rule(
        EVENTS,
        TimestampDateEquality::default(),
        &[(
            "SELECT id FROM events WHERE local_at = 'January 1, 2026'",
            &["local_at = 'January 1, 2026'"],
        )],
    );
}

#[test]
fn non_midnight_and_infinite_timestamp_literals_are_not_reported() {
    check_query_rule(
        EVENTS,
        TimestampDateEquality::default(),
        &[
            ("SELECT id FROM events WHERE local_at = 'infinity'", &[]),
            ("SELECT id FROM events WHERE local_at = '-infinity'", &[]),
            (
                "SELECT id FROM events WHERE local_at = '2026-01-01 10:00'",
                &[],
            ),
        ],
    );
}

#[test]
fn sqlite_literals_keep_their_written_date_shape() {
    for sql in [
        "SELECT id FROM events WHERE at = 'January 1, 2026'",
        "SELECT id FROM events WHERE at = '2026-01-01 00:00'",
    ] {
        assert!(
            sqlite_objects(TimestampDateEquality::default(), SQLITE_EVENTS, sql).is_empty(),
            "{sql}"
        );
    }
}

#[test]
fn same_day_tests_and_ordering_are_not_reported() {
    check_query_rule(
        EVENTS,
        TimestampDateEquality::default(),
        &[
            (
                "SELECT id FROM events WHERE local_at = CURRENT_DATE + TIME '09:00'",
                &[],
            ),
            (
                "SELECT id FROM events WHERE local_at >= day AND local_at < day + 1",
                &[],
            ),
            ("SELECT id FROM events WHERE local_at::date = day", &[]),
            (
                "SELECT id FROM events WHERE date_trunc('day', local_at) = day",
                &[],
            ),
            (
                "SELECT id FROM events WHERE date_trunc('day', local_at) = date_trunc('day', now())",
                &[],
            ),
            (
                "SELECT id FROM events WHERE local_at = '2026-01-01 09:30'",
                &[],
            ),
            ("SELECT id FROM events WHERE local_at = $1", &[]),
            (
                "SELECT local_at FROM events UNION ALL SELECT day FROM events",
                &[],
            ),
            ("SELECT id FROM events WHERE day = now()::date", &[]),
        ],
    );
}

#[test]
fn sqlite_dates_compared_with_dates_and_times_are_reported() {
    let check = |sql: &str| sqlite_objects(TimestampDateEquality::default(), SQLITE_EVENTS, sql);
    assert_eq!(check("SELECT id FROM events WHERE at = day"), ["at = day"]);
    assert_eq!(
        check("SELECT id FROM events WHERE stamped = date('now')"),
        ["stamped = date('now')"]
    );
    assert_eq!(
        check("SELECT id FROM events WHERE at = opened"),
        ["at = opened"]
    );
    assert_eq!(
        check("SELECT id FROM events WHERE at = '2026-01-01'"),
        ["at = '2026-01-01'"]
    );
    assert_eq!(
        check("SELECT id FROM events WHERE at = datetime('now', 'start of day')"),
        ["at = datetime('now', 'start of day')"]
    );
    for (sql, object) in [
        (
            "SELECT id FROM events WHERE at = datetime(day, 'start of month', '+1 month')",
            "at = datetime(day, 'start of month', '+1 month')",
        ),
        (
            "SELECT id FROM events WHERE datetime('now', 'start of day') = at",
            "datetime('now', 'start of day') = at",
        ),
        (
            "SELECT id FROM events WHERE at = datetime('now', 'start of day', 'weekday 1')",
            "at = datetime('now', 'start of day', 'weekday 1')",
        ),
        (
            "SELECT id FROM events WHERE at = datetime(day)",
            "at = datetime(day)",
        ),
        (
            "SELECT id FROM events WHERE at = datetime('2026-01-01', '+1 day')",
            "at = datetime('2026-01-01', '+1 day')",
        ),
        (
            "SELECT id FROM events WHERE at = (date('now'))",
            "at = (date('now'))",
        ),
        (
            "SELECT id FROM events WHERE at = strftime('%Y-%m-%d %%H', 'now')",
            "at = strftime('%Y-%m-%d %%H', 'now')",
        ),
    ] {
        assert_eq!(check(sql), [object], "{sql}");
    }
    assert_eq!(
        check("SELECT id FROM events WHERE strftime('%Y-%m-%d', at) IN (stamped)"),
        ["strftime('%Y-%m-%d', at) IN (stamped)"]
    );
    for silent in [
        "SELECT id FROM events WHERE date(at) = day",
        "SELECT id FROM events WHERE at >= day AND at < date(day, '+1 day')",
        "SELECT id FROM events WHERE at = stamped",
        "SELECT id FROM events WHERE day = date('now')",
        "SELECT id FROM events WHERE note = day",
        "SELECT id FROM events WHERE at = datetime(day, 'start of day', '+9 hours')",
        "SELECT id FROM events WHERE at = datetime('now', 'start of day', 'utc')",
        "SELECT id FROM events WHERE at = note || ''",
        "SELECT id FROM events WHERE at = due",
        "SELECT 1 FROM (SELECT note AS t FROM events) AS s WHERE s.t = date('now')",
        "WITH s AS (SELECT note AS t FROM events) SELECT 1 FROM s WHERE t = date('now')",
        "SELECT note AS t FROM events WHERE t = date('now')",
        "SELECT 1 FROM json_each('[]') AS j WHERE j.value = date('now')",
    ] {
        assert_eq!(check(silent), Vec::<String>::new(), "{silent}");
    }
}

#[test]
fn values_compared_for_equality_with_the_current_time_are_reported() {
    check_query_rule(
        EVENTS,
        CurrentTimeEquality::default(),
        &[
            ("SELECT id FROM events WHERE at = now()", &["at = now()"]),
            (
                "SELECT id FROM events WHERE clock_timestamp() <> at",
                &["clock_timestamp() <> at"],
            ),
            (
                "SELECT id FROM events WHERE at = CURRENT_TIMESTAMP",
                &["at = CURRENT_TIMESTAMP"],
            ),
            (
                "SELECT id FROM events WHERE local_at = LOCALTIMESTAMP",
                &["local_at = LOCALTIMESTAMP"],
            ),
            (
                "SELECT id FROM events WHERE at IN (now(), clock_timestamp())",
                &["at IN (now(), clock_timestamp())"],
            ),
            (
                "SELECT id FROM events WHERE at = ANY (ARRAY[now()])",
                &["at = ANY(ARRAY[now()])"],
            ),
            (
                "SELECT id FROM events WHERE at = now() - INTERVAL '1 day'",
                &["at = now() - INTERVAL '1 day'"],
            ),
            (
                "SELECT id FROM events WHERE local_at = now()::TIMESTAMP(0)",
                &["local_at = now()::TIMESTAMP(0)"],
            ),
            (
                "SELECT id FROM events WHERE at = date_trunc('minute', now())",
                &["at = date_trunc('minute', now())"],
            ),
            (
                "SELECT id FROM events WHERE slot = CURRENT_TIME",
                &["slot = CURRENT_TIME"],
            ),
            (
                "SELECT id FROM events WHERE at = timeofday()::TIMESTAMPTZ",
                &["at = timeofday()::TIMESTAMPTZ"],
            ),
            (
                "SELECT CASE at WHEN statement_timestamp() THEN 1 END FROM events",
                &["CASE at WHEN statement_timestamp() THEN 1 END"],
            ),
            (
                "SELECT id FROM events WHERE at = INTERVAL '1 hour' + now()",
                &["at = INTERVAL '1 hour' + now()"],
            ),
            (
                "SELECT id FROM events WHERE at > now() - INTERVAL '1 hour'",
                &[],
            ),
            ("SELECT id FROM events WHERE day = CURRENT_DATE", &[]),
            ("SELECT id FROM events WHERE day = now()::date", &[]),
            (
                "SELECT id FROM events WHERE at = date_trunc('day', now())",
                &[],
            ),
            (
                "SELECT id FROM events WHERE local_at = now() AT TIME ZONE 'UTC'",
                &["local_at = now() AT TIME ZONE 'UTC'"],
            ),
            (
                "SELECT at FROM events UNION SELECT at FROM events UNION SELECT now()",
                &["SELECT at FROM events UNION SELECT at FROM events UNION SELECT now()"],
            ),
            ("SELECT id FROM events WHERE at = $1", &[]),
        ],
    );
}

#[test]
fn catalog_clock_names_respect_function_qualification() {
    let schema = format!(
        "{EVENTS}
         CREATE SCHEMA \"PG_CATALOG\";
         CREATE FUNCTION public.now() RETURNS timestamptz LANGUAGE sql AS 'SELECT TIMESTAMPTZ ''2000-01-01 12:00+00''';
         CREATE FUNCTION \"NOW\"() RETURNS timestamptz LANGUAGE sql AS 'SELECT TIMESTAMPTZ ''2000-01-01 12:00+00''';
         CREATE FUNCTION \"PG_CATALOG\".now() RETURNS timestamptz LANGUAGE sql AS 'SELECT TIMESTAMPTZ ''2000-01-01 12:00+00''';
         CREATE FUNCTION public.date_trunc(text, timestamptz) RETURNS timestamptz LANGUAGE sql AS 'SELECT $2';
         CREATE FUNCTION \"DATE_TRUNC\"(text, timestamptz) RETURNS timestamptz LANGUAGE sql AS 'SELECT $2';
         CREATE FUNCTION \"current_timestamp\"() RETURNS timestamptz LANGUAGE sql AS 'SELECT TIMESTAMPTZ ''2000-01-01 12:00+00''';
         CREATE FUNCTION \"localtimestamp\"() RETURNS timestamptz LANGUAGE sql AS 'SELECT TIMESTAMPTZ ''2000-01-01 12:00+00''';"
    );
    check_query_rule(
        &schema,
        CurrentTimeEquality::default(),
        &[
            ("SELECT at = public.now() FROM events", &[]),
            ("SELECT at = \"NOW\"() FROM events", &[]),
            ("SELECT at = \"PG_CATALOG\".now() FROM events", &[]),
            ("SELECT at = \"current_timestamp\"() FROM events", &[]),
            ("SELECT at = \"localtimestamp\"() FROM events", &[]),
            (
                "SELECT at = public.date_trunc('minute', now()) FROM events",
                &[],
            ),
            (
                "SELECT at = \"DATE_TRUNC\"('minute', now()) FROM events",
                &[],
            ),
            (
                "SELECT at = pg_catalog.now() FROM events",
                &["at = pg_catalog.now()"],
            ),
            (
                "SELECT at = \"pg_catalog\".\"now\"() FROM events",
                &["at = \"pg_catalog\".\"now\"()"],
            ),
            ("SELECT at = now() FROM events", &["at = now()"]),
        ],
    );
    check_query_rule(
        &schema,
        TimestampDateEquality::default(),
        &[
            ("SELECT at = public.date_trunc('day', at) FROM events", &[]),
            ("SELECT at = \"DATE_TRUNC\"('day', at) FROM events", &[]),
            (
                "SELECT at = pg_catalog.date_trunc('day', at) FROM events",
                &["at = pg_catalog.date_trunc('day', at)"],
            ),
            (
                "SELECT at = date_trunc('day', at) FROM events",
                &["at = date_trunc('day', at)"],
            ),
        ],
    );
    check_query_rule(
        &schema,
        SessionTimeZoneDependence::default(),
        &[
            ("SELECT public.date_trunc('day', at) FROM events", &[]),
            ("SELECT \"DATE_TRUNC\"('day', at) FROM events", &[]),
            (
                "SELECT pg_catalog.date_trunc('day', at) FROM events",
                &["pg_catalog.date_trunc('day', at)"],
            ),
            (
                "SELECT date_trunc('day', at) FROM events",
                &["date_trunc('day', at)"],
            ),
        ],
    );
}

#[test]
fn user_functions_do_not_cancel_session_zone_conversions() {
    let schema = format!(
        "{EVENTS}
         CREATE FUNCTION public.to_char(timestamptz, text) RETURNS text LANGUAGE sql AS 'SELECT $1::text';
         CREATE FUNCTION \"TO_CHAR\"(timestamptz, text) RETURNS text LANGUAGE sql AS 'SELECT $1::text';
         CREATE FUNCTION public.date_part(text, timestamptz) RETURNS double precision LANGUAGE sql AS 'SELECT extract(epoch FROM $2)';
         CREATE FUNCTION \"DATE_PART\"(text, timestamptz) RETURNS double precision LANGUAGE sql AS 'SELECT extract(epoch FROM $2)';
         CREATE FUNCTION public.date_trunc(text, timestamptz) RETURNS timestamptz LANGUAGE sql AS 'SELECT $2 + INTERVAL ''12 hours''';"
    );
    check_query_rule(
        &schema,
        SessionTimeZoneDependence::default(),
        &[
            (
                "SELECT public.to_char(day::timestamptz, 'YYYY') FROM events",
                &["day::TIMESTAMPTZ"],
            ),
            (
                "SELECT \"TO_CHAR\"(day::timestamptz, 'YYYY') FROM events",
                &["day::TIMESTAMPTZ"],
            ),
            (
                "SELECT public.date_part('year', day::timestamptz) FROM events",
                &["day::TIMESTAMPTZ"],
            ),
            (
                "SELECT \"DATE_PART\"('year', day::timestamptz) FROM events",
                &["day::TIMESTAMPTZ"],
            ),
            (
                "SELECT public.date_trunc('day', day::timestamptz)::date FROM events",
                &[
                    "public.date_trunc('day', day::TIMESTAMPTZ)::DATE",
                    "day::TIMESTAMPTZ",
                ],
            ),
            (
                "SELECT pg_catalog.to_char(day::timestamptz, 'YYYY') FROM events",
                &[],
            ),
            (
                "SELECT pg_catalog.date_part('year', day::timestamptz) FROM events",
                &[],
            ),
            (
                "SELECT pg_catalog.date_trunc('day', day::timestamptz)::date FROM events",
                &[],
            ),
        ],
    );
}

/// A type the schema declares is never one of PostgreSQL's date and time
/// types, even when its name is spelled like one, so a cast the schema
/// declares from it converts nothing in the session's `TimeZone`.
#[test]
fn stored_values_of_declared_types_are_not_reported() {
    use pg_diesel::PgDieselDatabase;

    let (_container, database) = crate::live_catalog::catalog(
        "public",
        "CREATE TYPE mood AS ENUM ('calm', 'tense');
         CREATE TYPE public.\"timestamp\" AS (year INT, second_of_year INT);
         CREATE FUNCTION mood_instant(mood) RETURNS TIMESTAMPTZ LANGUAGE sql IMMUTABLE
             AS 'SELECT TIMESTAMPTZ ''2026-01-01 00:00+00''';
         CREATE FUNCTION stamp_instant(public.\"timestamp\") RETURNS TIMESTAMPTZ LANGUAGE sql IMMUTABLE
             AS 'SELECT TIMESTAMPTZ ''2026-01-01 00:00+00''';
         CREATE CAST (mood AS TIMESTAMPTZ) WITH FUNCTION mood_instant(mood) AS ASSIGNMENT;
         CREATE CAST (public.\"timestamp\" AS TIMESTAMPTZ)
             WITH FUNCTION stamp_instant(public.\"timestamp\") AS ASSIGNMENT;
         CREATE TABLE plans (
             id INT PRIMARY KEY,
             mood mood,
             stamp public.\"timestamp\",
             local_at TIMESTAMP,
             at TIMESTAMPTZ
         );
         CREATE FUNCTION settle_mood() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC UPDATE plans SET at = mood; END;
         CREATE FUNCTION settle_stamp() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC UPDATE plans SET at = stamp; END;
         CREATE FUNCTION settle_local() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC UPDATE plans SET at = local_at; END;",
    );
    let constrainer: GenericConstrainer<PgDieselDatabase> =
        SessionTimeZoneDependence::default().into();
    let functions: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected diagnostic {other}"),
        })
        .collect();
    assert_eq!(functions, ["settle_local()"]);
}

#[test]
fn sqlite_values_compared_with_the_current_time_are_reported() {
    let check = |sql: &str| sqlite_objects(CurrentTimeEquality::default(), SQLITE_EVENTS, sql);
    for (sql, object) in [
        (
            "SELECT id FROM events WHERE stamped = CURRENT_TIMESTAMP",
            "stamped = CURRENT_TIMESTAMP",
        ),
        (
            "SELECT id FROM events WHERE at = datetime('now')",
            "at = datetime('now')",
        ),
        (
            "SELECT id FROM events WHERE at = datetime()",
            "at = datetime()",
        ),
        (
            "SELECT id FROM events WHERE at = datetime('now', '-1 day')",
            "at = datetime('now', '-1 day')",
        ),
        (
            "SELECT id FROM events WHERE at IS julianday('now')",
            "at IS julianday('now')",
        ),
        (
            "SELECT id FROM events WHERE note = strftime('%H:%M:%S', 'now')",
            "note = strftime('%H:%M:%S', 'now')",
        ),
        (
            "SELECT id FROM events WHERE at = datetime('now', 'start of day', 'utc')",
            "at = datetime('now', 'start of day', 'utc')",
        ),
        (
            "SELECT NULLIF(at, unixepoch()) FROM events",
            "NULLIF(at, unixepoch())",
        ),
        (
            "SELECT id FROM events WHERE at = datetime('now', 'start of day', '+9 hours')",
            "at = datetime('now', 'start of day', '+9 hours')",
        ),
        (
            "SELECT at FROM events UNION SELECT at FROM events UNION SELECT datetime('now')",
            "SELECT at FROM events UNION SELECT at FROM events UNION SELECT datetime('now')",
        ),
    ] {
        assert_eq!(check(sql), [object], "{sql}");
    }
    for silent in [
        "SELECT id FROM events WHERE day = date('now')",
        "SELECT id FROM events WHERE day = CURRENT_DATE",
        "SELECT id FROM events WHERE day = strftime('%Y-%m-%d', 'now')",
        "SELECT id FROM events WHERE at = datetime('now', 'start of day')",
        "SELECT id FROM events WHERE at = datetime('now', 'start of month', '+1 day')",
        "SELECT id FROM events WHERE at = datetime(day)",
        "SELECT id FROM events WHERE at > datetime('now', '-1 hour')",
        "SELECT id FROM events WHERE note = strftime('%H:%M', 'now')",
        "SELECT id FROM events WHERE strftime('%H', 'now') = '09'",
        "SELECT id FROM events WHERE at = lower(note)",
    ] {
        assert_eq!(check(silent), Vec::<String>::new(), "{silent}");
    }
}

#[test]
fn stored_expressions_are_judged_like_statements() {
    let schema =
        "CREATE TABLE events (id INT PRIMARY KEY, at TIMESTAMPTZ, local_at TIMESTAMP, day DATE, \
                  CHECK (local_at <> day), CHECK (at <> now()), CHECK (at >= day));
                  CREATE TABLE shifts (id INT PRIMARY KEY, day TIMESTAMP);
                  CREATE VIEW today AS SELECT id FROM events WHERE local_at = CAST(now() AS DATE);
                  CREATE VIEW recent AS SELECT id FROM events WHERE at = now();
                  CREATE VIEW zoned AS SELECT at::date FROM events;
                  CREATE VIEW merged AS SELECT id FROM events JOIN shifts USING (id, day);";
    let objects = |constrainer: GenericConstrainer<ParserDB>, rule: &str| {
        let mut objects: Vec<String> = findings(&constrainer, rule, schema)
            .into_iter()
            .map(|(_, object, _)| object)
            .collect();
        objects.sort();
        objects
    };
    assert_eq!(
        objects(
            TimestampDateEquality::default().into(),
            "timestamp_date_equality"
        ),
        ["events", "merged", "today"]
    );
    assert_eq!(
        objects(
            CurrentTimeEquality::default().into(),
            "current_time_equality"
        ),
        ["recent"]
    );
    assert_eq!(
        objects(
            SessionTimeZoneDependence::default().into(),
            "session_time_zone_dependence"
        ),
        ["events", "today", "zoned"]
    );
}

#[test]
fn conversions_that_read_the_session_time_zone_are_reported() {
    let constrainer = query_rule(SessionTimeZoneDependence::default());
    let database = crate::common::parse(EVENTS);
    for (sql, expected) in [
        ("SELECT id FROM events WHERE at >= day", &["at >= day"][..]),
        (
            "SELECT id FROM events WHERE at IN (local_at)",
            &["at IN (local_at)"],
        ),
        (
            "SELECT NULLIF(at, local_at) FROM events",
            &["NULLIF(at, local_at)"],
        ),
        (
            "SELECT COALESCE(local_at, at) FROM events",
            &["COALESCE(local_at, at)"],
        ),
        (
            "SELECT CASE WHEN id > 0 THEN day ELSE at END FROM events",
            &["CASE WHEN id > 0 THEN day ELSE at END"],
        ),
        (
            "SELECT local_at FROM events UNION ALL SELECT at FROM events",
            &["SELECT local_at FROM events UNION ALL SELECT at FROM events"],
        ),
        (
            "SELECT age(at, local_at) FROM events",
            &["age(at, local_at)"],
        ),
        (
            "SELECT local_at::TIMESTAMPTZ FROM events",
            &["local_at::TIMESTAMPTZ"],
        ),
        ("SELECT day::TIMESTAMPTZ FROM events", &["day::TIMESTAMPTZ"]),
        ("SELECT at::TIMESTAMP FROM events", &["at::TIMESTAMP"]),
        ("UPDATE events SET local_at = at", &["local_at"]),
        (
            "SELECT ARRAY[local_at, at] FROM events",
            &["ARRAY[local_at, at]"],
        ),
        (
            "SELECT local_at FROM events UNION SELECT local_at FROM events UNION SELECT at FROM events",
            &[
                "SELECT local_at FROM events UNION SELECT local_at FROM events UNION SELECT at FROM events",
            ],
        ),
        (
            "SELECT x FROM (VALUES (TIMESTAMP '2026-01-01'), (TIMESTAMPTZ '2026-01-01 00:00+00')) AS v(x)",
            &["VALUES (TIMESTAMP '2026-01-01'), (TIMESTAMPTZ '2026-01-01 00:00+00')"],
        ),
        ("SELECT id FROM events WHERE local_at >= day", &[]),
        ("SELECT COALESCE(at, now()) FROM events", &[]),
        (
            "SELECT (local_at AT TIME ZONE 'UTC') FROM events WHERE at > now()",
            &[],
        ),
        ("SELECT local_at - at FROM events", &["local_at - at"]),
        ("SELECT at - local_at FROM events", &["at - local_at"]),
        (
            "SELECT id FROM events WHERE at = ANY (ARRAY[local_at])",
            &["at = ANY(ARRAY[local_at])"],
        ),
        ("SELECT COALESCE(at, id) FROM events", &[]),
        (
            "SELECT date_trunc('month', day) FROM events",
            &["date_trunc('month', day)"],
        ),
        ("SELECT to_char(day, 'YYYY-MM-DD') FROM events", &[]),
        (
            "SELECT to_char(day, 'Day \"at\" HH24') FROM events",
            &["to_char(day, 'Day \"at\" HH24')"],
        ),
        (
            "SELECT to_char(date_trunc('week', day), 'IYYY-IW \"of\" Mon') FROM events",
            &[],
        ),
        ("SELECT date_trunc('month', day)::DATE FROM events", &[]),
        ("SELECT (local_at::TIMESTAMPTZ)::DATE FROM events", &[]),
        ("SELECT extract(DAY FROM day::TIMESTAMPTZ) FROM events", &[]),
        (
            "SELECT date_part('dow', local_at::TIMESTAMPTZ) FROM events",
            &[],
        ),
        ("SELECT at::DATE FROM events", &["at::DATE"]),
        ("SELECT CAST('2026-01-01' AS DATE) FROM events", &[]),
        (
            "SELECT date_trunc('hour', day)::DATE FROM events",
            &["date_trunc('hour', day)::DATE", "date_trunc('hour', day)"],
        ),
        ("UPDATE events SET ats = ARRAY[local_at]", &["ats"]),
    ] {
        assert_eq!(
            statement_objects(&constrainer, &database, sql),
            expected,
            "{sql}"
        );
    }
}

/// Under America/Santiago `DATE '2026-09-06'::timestamptz` is `01:00-03`,
/// so a time of day read back from a converted date depends on the zone.
#[test]
fn times_of_day_read_back_from_converted_dates_are_reported() {
    let constrainer = query_rule(SessionTimeZoneDependence::default());
    let database = crate::common::parse(EVENTS);
    for (sql, expected) in [
        (
            "SELECT extract(HOUR FROM day::TIMESTAMPTZ) FROM events",
            &["day::TIMESTAMPTZ"][..],
        ),
        (
            "SELECT to_char(day, 'YYYY-MM-DD HH24:MI') FROM events",
            &["to_char(day, 'YYYY-MM-DD HH24:MI')"],
        ),
        (
            "SELECT date_part('epoch', day::TIMESTAMPTZ) FROM events",
            &["day::TIMESTAMPTZ"],
        ),
        (
            "SELECT (day::TIMESTAMPTZ)::TIMESTAMP FROM events",
            &["(day::TIMESTAMPTZ)::TIMESTAMP", "day::TIMESTAMPTZ"],
        ),
    ] {
        assert_eq!(
            statement_objects(&constrainer, &database, sql),
            expected,
            "{sql}"
        );
    }
}

#[test]
fn columns_a_join_merges_are_compared_for_equality() {
    let schema = "CREATE TABLE events (id INT PRIMARY KEY, at TIMESTAMPTZ, local_at TIMESTAMP, day DATE, doc JSON);
                  CREATE TABLE shifts (id INT PRIMARY KEY, at TIMESTAMP, local_at TIMESTAMP, day TIMESTAMP);
                  CREATE TABLE rotas (id INT PRIMARY KEY, at DATE, doc JSON);";
    let database = crate::common::parse(schema);
    let midnight = query_rule(TimestampDateEquality::default());
    let zone = query_rule(SessionTimeZoneDependence::default());
    for (sql, midnights, zones) in [
        (
            "SELECT 1 FROM events JOIN shifts USING (day)",
            &["JOIN shifts USING(day)"][..],
            &[][..],
        ),
        (
            "SELECT 1 FROM events JOIN shifts USING (at)",
            &[],
            &["JOIN shifts USING(at)"],
        ),
        (
            "SELECT 1 FROM shifts JOIN events USING (day)",
            &["JOIN events USING(day)"],
            &[],
        ),
        (
            "SELECT 1 FROM events JOIN rotas USING (at)",
            &["JOIN rotas USING(at)"],
            &["JOIN rotas USING(at)"],
        ),
        ("SELECT 1 FROM events JOIN rotas USING (doc)", &[], &[]),
        (
            "SELECT 1 FROM events NATURAL JOIN shifts",
            &["NATURAL JOIN shifts"],
            &["NATURAL JOIN shifts"],
        ),
        (
            "SELECT 1 FROM (events LEFT JOIN shifts USING (day))",
            &["LEFT JOIN shifts USING(day)"],
            &[],
        ),
        (
            "SELECT 1 FROM events WHERE id IN (SELECT events.id FROM events JOIN shifts USING (day))",
            &["JOIN shifts USING(day)"],
            &[],
        ),
        (
            "SELECT 1 FROM events WHERE day IN (SELECT day FROM shifts)",
            &["day IN (SELECT day FROM shifts)"],
            &[],
        ),
        (
            "UPDATE events SET id = 1 FROM events e JOIN shifts USING (day)",
            &["JOIN shifts USING(day)"],
            &[],
        ),
        (
            "DELETE FROM events USING events e JOIN shifts USING (day)",
            &["JOIN shifts USING(day)"],
            &[],
        ),
        (
            "SELECT 1 FROM events JOIN shifts USING (local_at)",
            &[],
            &[],
        ),
        ("SELECT 1 FROM events JOIN shifts USING (id)", &[], &[]),
        (
            "SELECT 1 FROM events JOIN shifts ON events.day = shifts.day::date",
            &[],
            &[],
        ),
    ] {
        assert_eq!(
            statement_objects(&midnight, &database, sql),
            midnights,
            "{sql}"
        );
        assert_eq!(statement_objects(&zone, &database, sql), zones, "{sql}");
    }

    let sqlite_schema = "CREATE TABLE events (id INTEGER PRIMARY KEY, at TIMESTAMP, day DATE, opened DATETIME);
                         CREATE TABLE shifts (id INTEGER PRIMARY KEY, at DATETIME, day DATETIME, opened TEXT DEFAULT (datetime('now', 'start of day')));";
    let check = |sql: &str| sqlite_objects(TimestampDateEquality::default(), sqlite_schema, sql);
    for (sql, objects) in [
        (
            "SELECT 1 FROM events JOIN shifts USING (day)",
            &["JOIN shifts USING(day)"][..],
        ),
        (
            "SELECT 1 FROM events JOIN shifts USING (opened)",
            &["JOIN shifts USING(opened)"],
        ),
        ("SELECT 1 FROM events JOIN shifts USING (at)", &[]),
        (
            "SELECT 1 FROM events JOIN shifts USING (at) WHERE at = date('now')",
            &["at = date('now')"],
        ),
    ] {
        assert_eq!(check(sql), objects, "{sql}");
    }
}

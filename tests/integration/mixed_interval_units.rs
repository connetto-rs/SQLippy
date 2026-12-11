//! Interval comparisons whose operands mix months, days and clock time,
//! which PostgreSQL equates by counting a month as 30 days and a day as 24
//! hours. Each equality was measured on PostgreSQL 18.7.

use crate::{
    common::parse,
    rule_findings::{statement, statement_objects},
};
use sqlippy::prelude::*;

const SCHEMA: &str = "CREATE DOMAIN months_span AS INTERVAL YEAR TO MONTH;
CREATE DOMAIN span AS INTERVAL;
CREATE DOMAIN count_value AS INTEGER;
CREATE DOMAIN day_span AS INTERVAL
    CHECK (date_trunc('day', VALUE) = VALUE AND date_trunc('month', VALUE) = INTERVAL '0');
CREATE TABLE m (
    id INT PRIMARY KEY,
    iv INTERVAL,
    months INTERVAL YEAR TO MONTH,
    days INTERVAL CHECK (date_trunc('day', days) = days AND date_trunc('month', days) = INTERVAL '0'),
    clock INTERVAL CHECK (date_trunc('month', clock) = INTERVAL '0' AND INTERVAL '0' = date_trunc('day', clock)),
    billing months_span,
    stay day_span,
    extracted INTERVAL CHECK (extract(day FROM extracted) = 0 AND date_part('hour', extracted) = 0
        AND extract(minute FROM extracted) = 0 AND extract(second FROM extracted) = 0),
    spans INTERVAL YEAR TO MONTH[],
    day_part INTERVAL DAY CHECK (date_trunc('month', day_part) = INTERVAL '0'),
    quantity INT,
    note TEXT,
    at TIMESTAMPTZ
);
CREATE TABLE n (
    id INT PRIMARY KEY,
    months day_span,
    clock INTERVAL YEAR TO MONTH,
    iv INTERVAL YEAR TO MONTH
);
CREATE VIEW totals AS SELECT id, months, months + stay AS total FROM m;";

/// Builds the mixed interval comparison rule.
fn constrainer() -> GenericConstrainer<ParserDB> {
    MixedIntervalUnitComparison::default().into()
}

/// Objects of the findings in the statement `sql`.
fn objects(sql: &str) -> Vec<String> {
    statement_objects(&constrainer(), &parse(SCHEMA), sql)
}

/// Messages of the findings in the statement `sql`.
fn messages(sql: &str) -> Vec<String> {
    constrainer()
        .statement_diagnostics(&parse(SCHEMA), &statement(sql))
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.message().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect()
}

/// Objects of the findings in the schema `sql` declares after `SCHEMA`.
fn schema_objects(sql: &str) -> Vec<String> {
    constrainer()
        .diagnostics(&parse(&format!("{SCHEMA} {sql}")))
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect()
}

#[test]
fn refused_interval_inputs_do_not_prove_mixed_classes() {
    for text in ["1 day 1 day", "p1d", "2147483648 days"] {
        let sql = format!("SELECT INTERVAL '{text}' = INTERVAL '1 month'");
        assert!(objects(&sql).is_empty(), "{sql}");
    }
}

#[test]
fn omitted_clock_minutes_still_prove_mixed_classes() {
    assert_eq!(
        objects("SELECT INTERVAL '1:' = INTERVAL '1 day'"),
        ["INTERVAL '1:' = INTERVAL '1 day'"]
    );
}

#[test]
fn interval_precision_overflow_does_not_prove_mixed_classes() {
    for expression in [
        "INTERVAL '9223372036854775807 usecs' SECOND(0)",
        "(INTERVAL '9223372036854775807 usecs')::INTERVAL(0)",
    ] {
        let sql = format!("SELECT {expression} = INTERVAL '1 day'");
        assert!(objects(&sql).is_empty(), "{sql}");
    }
}

#[test]
fn infinite_interval_fields_do_not_prove_mixed_classes() {
    for text in [
        "infinity",
        "-infinity",
        "2147483647 mons 2147483647 days 9223372036854775807 microseconds",
    ] {
        let sql = format!("SELECT INTERVAL '{text}' = INTERVAL '1 day'");
        assert!(objects(&sql).is_empty(), "{sql}");
    }
}

#[test]
fn qualifiers_without_postgres_grammar_do_not_prove_mixed_classes() {
    for qualifier in ["MONTH TO DAY", "YEAR TO SECOND", "DAY TO MONTH"] {
        let sql = format!("SELECT INTERVAL '1 month 1 day' {qualifier} = INTERVAL '1 day'");
        assert!(objects(&sql).is_empty(), "{sql}");
    }
}

#[test]
fn comparisons_mixing_classes_are_reported() {
    for (sql, object) in [
        (
            "SELECT INTERVAL '1 month' = INTERVAL '30 days'",
            "INTERVAL '1 month' = INTERVAL '30 days'",
        ),
        (
            "SELECT INTERVAL '1 day' = INTERVAL '24 hours'",
            "INTERVAL '1 day' = INTERVAL '24 hours'",
        ),
        (
            "SELECT INTERVAL '1 year' = INTERVAL '360 days'",
            "INTERVAL '1 year' = INTERVAL '360 days'",
        ),
        (
            "SELECT INTERVAL '1 day 1 hour' = INTERVAL '25 hours'",
            "INTERVAL '1 day 1 hour' = INTERVAL '25 hours'",
        ),
        (
            "SELECT id FROM m WHERE months = INTERVAL '30 days'",
            "months = INTERVAL '30 days'",
        ),
        (
            "SELECT id FROM m WHERE stay < INTERVAL '48 hours'",
            "stay < INTERVAL '48 hours'",
        ),
        (
            "SELECT id FROM m WHERE days >= INTERVAL '1 month'",
            "days >= INTERVAL '1 month'",
        ),
        (
            "SELECT id FROM m WHERE months = '30 days'",
            "months = '30 days'",
        ),
        ("SELECT id FROM m WHERE billing <> stay", "billing <> stay"),
        (
            "SELECT id FROM m WHERE extracted = INTERVAL '1.5 months'",
            "extracted = INTERVAL '1.5 months'",
        ),
        (
            "SELECT id FROM m WHERE clock < INTERVAL '1' DAY",
            "clock < INTERVAL '1' DAY",
        ),
        (
            "SELECT id FROM m WHERE months = 'P30D'::INTERVAL",
            "months = 'P30D'::INTERVAL",
        ),
        (
            "SELECT id FROM m WHERE months + stay > months",
            "months + stay > months",
        ),
        (
            "SELECT id FROM m WHERE months * 1.5 = months",
            "months * 1.5 = months",
        ),
        (
            "SELECT id FROM m WHERE months / 2 < months",
            "months / 2 < months",
        ),
        (
            "SELECT id FROM m WHERE months = CAST(iv AS INTERVAL DAY)",
            "months = CAST(iv AS INTERVAL DAY)",
        ),
        (
            "SELECT id FROM m WHERE months = day_part",
            "months = day_part",
        ),
    ] {
        assert_eq!(objects(sql), [object], "{sql}");
    }
}

#[test]
fn implicit_equalities_mixing_classes_are_reported() {
    for (sql, object) in [
        (
            "SELECT id FROM m WHERE months IN (INTERVAL '1 month', INTERVAL '30 days')",
            "months IN (INTERVAL '1 month', INTERVAL '30 days')",
        ),
        (
            "SELECT id FROM m WHERE months BETWEEN INTERVAL '1 month' AND INTERVAL '45 days'",
            "months BETWEEN INTERVAL '1 month' AND INTERVAL '45 days'",
        ),
        (
            "SELECT id FROM m WHERE months IS DISTINCT FROM clock",
            "months IS DISTINCT FROM clock",
        ),
        ("SELECT NULLIF(months, stay) FROM m", "NULLIF(months, stay)"),
        (
            "SELECT CASE months WHEN INTERVAL '30 days' THEN 1 END FROM m",
            "CASE months WHEN INTERVAL '30 days' THEN 1 END",
        ),
        (
            "SELECT id FROM m WHERE months = ANY (ARRAY[INTERVAL '30 days'])",
            "months = ANY(ARRAY[INTERVAL '30 days'])",
        ),
        (
            "SELECT id FROM m WHERE months = ANY (ARRAY[iv, INTERVAL '30 days'])",
            "months = ANY(ARRAY[iv, INTERVAL '30 days'])",
        ),
        (
            "SELECT id FROM m WHERE months <> ALL (ARRAY[iv, INTERVAL '30 days'])",
            "months <> ALL(ARRAY[iv, INTERVAL '30 days'])",
        ),
        (
            "SELECT id FROM m WHERE months IN (SELECT stay FROM m)",
            "months IN (SELECT stay FROM m)",
        ),
        (
            "SELECT id FROM m WHERE (months, id) = (INTERVAL '30 days', 1)",
            "(months, id) = (INTERVAL '30 days', 1)",
        ),
        (
            "SELECT spans = ARRAY[INTERVAL '30 days'] FROM m",
            "spans = ARRAY[INTERVAL '30 days']",
        ),
        (
            "SELECT GREATEST(months, stay) FROM m",
            "GREATEST(months, stay)",
        ),
        ("SELECT LEAST(months, stay) FROM m", "LEAST(months, stay)"),
        (
            "SELECT id FROM m WHERE (months, id) IS DISTINCT FROM (INTERVAL '30 days', 1)",
            "(months, id) IS DISTINCT FROM (INTERVAL '30 days', 1)",
        ),
        (
            "SELECT id FROM m WHERE (months, id) IN ((INTERVAL '30 days', 1))",
            "(months, id) IN ((INTERVAL '30 days', 1))",
        ),
        (
            "SELECT id FROM m WHERE (months, id) IN (SELECT stay, id FROM m)",
            "(months, id) IN (SELECT stay, id FROM m)",
        ),
        (
            "SELECT id FROM totals WHERE months = INTERVAL '30 days'",
            "months = INTERVAL '30 days'",
        ),
    ] {
        assert_eq!(objects(sql), [object], "{sql}");
    }
}

#[test]
fn array_searches_and_range_frames_mixing_classes_are_reported() {
    for (sql, object) in [
        (
            "SELECT spans @> ARRAY[INTERVAL '30 days'] FROM m",
            "spans @> ARRAY[INTERVAL '30 days']",
        ),
        (
            "SELECT spans <@ ARRAY[INTERVAL '30 days'] FROM m",
            "spans <@ ARRAY[INTERVAL '30 days']",
        ),
        (
            "SELECT spans && ARRAY[INTERVAL '30 days'] FROM m",
            "spans && ARRAY[INTERVAL '30 days']",
        ),
        (
            "SELECT id FROM m WHERE spans = CAST(ARRAY[INTERVAL '1 year 2 days'] AS INTERVAL DAY[])",
            "spans = CAST(ARRAY[INTERVAL '1 year 2 days'] AS INTERVAL DAY[])",
        ),
        (
            "SELECT array_position(spans, INTERVAL '30 days') FROM m",
            "array_position(spans, INTERVAL '30 days')",
        ),
        (
            "SELECT array_positions(spans, INTERVAL '30 days') FROM m",
            "array_positions(spans, INTERVAL '30 days')",
        ),
        (
            "SELECT array_remove(spans, INTERVAL '30 days') FROM m",
            "array_remove(spans, INTERVAL '30 days')",
        ),
        (
            "SELECT array_replace(spans, INTERVAL '30 days', INTERVAL '1 month') FROM m",
            "array_replace(spans, INTERVAL '30 days', INTERVAL '1 month')",
        ),
        (
            "SELECT count(*) OVER (ORDER BY months RANGE BETWEEN INTERVAL '30 days' PRECEDING AND CURRENT ROW) FROM m",
            "INTERVAL '30 days'",
        ),
        (
            "SELECT count(*) OVER (ORDER BY months RANGE BETWEEN CURRENT ROW AND INTERVAL '30 days' FOLLOWING) FROM m",
            "INTERVAL '30 days'",
        ),
        (
            "SELECT count(*) OVER (w RANGE BETWEEN INTERVAL '30 days' PRECEDING AND CURRENT ROW) FROM m WINDOW w AS (ORDER BY months)",
            "INTERVAL '30 days'",
        ),
        (
            "SELECT count(*) OVER v FROM m WINDOW w AS (ORDER BY months), v AS (w RANGE BETWEEN INTERVAL '30 days' PRECEDING AND CURRENT ROW)",
            "INTERVAL '30 days'",
        ),
        (
            "SELECT id FROM m WINDOW w AS (ORDER BY months) ORDER BY count(*) OVER (w RANGE BETWEEN INTERVAL '30 days' PRECEDING AND CURRENT ROW), id",
            "INTERVAL '30 days'",
        ),
        (
            "(SELECT id FROM m WINDOW w AS (ORDER BY months)) ORDER BY count(*) OVER (w RANGE BETWEEN INTERVAL '30 days' PRECEDING AND CURRENT ROW)",
            "INTERVAL '30 days'",
        ),
    ] {
        assert_eq!(objects(sql), [object], "{sql}");
    }
}

#[test]
fn values_of_one_expression_spanning_classes_are_reported_where_they_meet() {
    for (sql, object) in [
        (
            "SELECT months + stay FROM m GROUP BY months + stay",
            "months + stay",
        ),
        ("SELECT DISTINCT months + stay FROM m", "months + stay"),
        (
            "SELECT DISTINCT ON (months + stay) id FROM m",
            "months + stay",
        ),
        (
            "SELECT months + stay AS total FROM m ORDER BY (1)",
            "months + stay",
        ),
        (
            "SELECT months + stay AS total FROM m ORDER BY -(-1)",
            "months + stay",
        ),
        ("SELECT id FROM m ORDER BY months + stay", "months + stay"),
        (
            "SELECT months + stay AS total FROM m ORDER BY 1",
            "months + stay",
        ),
        (
            "SELECT months + stay AS total FROM m ORDER BY total",
            "months + stay",
        ),
        (
            "SELECT rank() OVER (ORDER BY months + stay) FROM m",
            "months + stay",
        ),
        (
            "SELECT count(*) OVER (PARTITION BY months + stay) FROM m",
            "months + stay",
        ),
        (
            "SELECT rank() OVER w FROM m WINDOW w AS (ORDER BY months + stay)",
            "months + stay",
        ),
        ("SELECT max(months + stay) FROM m", "months + stay"),
        (
            "SELECT count(DISTINCT months + stay) FROM m",
            "months + stay",
        ),
        (
            "SELECT string_agg(note, ',' ORDER BY months + stay) FROM m",
            "months + stay",
        ),
        (
            "SELECT DISTINCT INTERVAL '1 day 2 hours' FROM m",
            "INTERVAL '1 day 2 hours'",
        ),
        (
            "SELECT max(months + stay) OVER (PARTITION BY id) FROM m",
            "months + stay",
        ),
        (
            "SELECT count(*) FROM m GROUP BY ROLLUP (months + stay)",
            "months + stay",
        ),
        (
            "SELECT count(*) FROM m GROUP BY CUBE (months + stay)",
            "months + stay",
        ),
        (
            "SELECT count(*) FROM m GROUP BY GROUPING SETS ((months + stay), ())",
            "months + stay",
        ),
    ] {
        assert_eq!(objects(sql), [object], "{sql}");
    }
}

#[test]
fn set_operations_merging_classes_are_reported() {
    for sql in [
        "SELECT months FROM m UNION SELECT stay FROM m",
        "SELECT months FROM m INTERSECT SELECT INTERVAL '30 days'",
        "SELECT months FROM m EXCEPT ALL SELECT clock FROM m",
        "SELECT months FROM m UNION SELECT months FROM m UNION SELECT stay FROM m",
        "SELECT INTERVAL '1 month'::span UNION SELECT INTERVAL '30 days'::span",
    ] {
        assert_eq!(objects(sql).len(), 1, "{sql}");
    }
}

#[test]
fn comparisons_within_one_class_pass() {
    for sql in [
        "SELECT INTERVAL '1 month' < INTERVAL '2 months'",
        "SELECT INTERVAL '1 day' < INTERVAL '1 week'",
        "SELECT INTERVAL '1 hour' = INTERVAL '60 minutes'",
        "SELECT id FROM m WHERE billing = months",
        "SELECT id FROM m WHERE stay = days",
        "SELECT id FROM m WHERE clock < INTERVAL '48 hours'",
        "SELECT id FROM m WHERE extracted > INTERVAL '1 year 2 months'",
        "SELECT id FROM m WHERE months = INTERVAL '1' YEAR",
        "SELECT id FROM m WHERE months = INTERVAL '1-2'",
        "SELECT id FROM m WHERE days = INTERVAL 'P2W'",
        "SELECT id FROM m WHERE months * 2 = months",
        "SELECT id FROM m WHERE months * quantity = months",
        "SELECT months * quantity FROM m ORDER BY 1",
        "SELECT months + stay AS total FROM m ORDER BY 1::INT",
        "SELECT months + stay AS total FROM m ORDER BY +1",
        "SELECT id FROM m WHERE day_part = days",
        "SELECT id FROM m WHERE months = CAST(iv AS INTERVAL YEAR TO MONTH)",
        "SELECT id FROM m WHERE months IN (INTERVAL '1 month', INTERVAL '1 year')",
        "SELECT DISTINCT months FROM m",
        "SELECT months FROM m GROUP BY months",
        "SELECT months FROM m UNION ALL SELECT stay FROM m",
        "SELECT months FROM m UNION SELECT billing FROM m",
        "SELECT DISTINCT '1 day 2 hours' FROM m",
        "SELECT id FROM m WHERE at > now() - INTERVAL '30 days'",
        "SELECT id FROM m WHERE spans = CAST(ARRAY[INTERVAL '1 year 2 days'] AS INTERVAL YEAR TO MONTH[])",
        "SELECT id FROM m WHERE spans = ARRAY[INTERVAL '1 year 2 days']::months_span[]",
        "SELECT ARRAY[1] && ARRAY[2] FROM m",
        "SELECT '{}'::jsonb @> '{}'::jsonb FROM m",
        "SELECT id, (SELECT x.id FROM m x WINDOW w AS (ORDER BY x.stay) ORDER BY count(*) OVER (w RANGE BETWEEN INTERVAL '30 days' PRECEDING AND CURRENT ROW) DESC, x.id LIMIT 1) FROM m WINDOW w AS (ORDER BY months)",
    ] {
        assert_eq!(objects(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn a_zero_or_an_infinite_side_passes() {
    for sql in [
        "SELECT id FROM m WHERE stay > INTERVAL '0'",
        "SELECT id FROM m WHERE months + stay > INTERVAL '0'",
        "SELECT id FROM m WHERE months > '00:00:00'",
        "SELECT id FROM m WHERE months < 'infinity'",
        "SELECT id FROM m WHERE months IS DISTINCT FROM NULL",
    ] {
        assert_eq!(objects(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn operands_of_unknown_classes_pass() {
    for sql in [
        "SELECT id FROM m WHERE iv = INTERVAL '30 days'",
        "SELECT id FROM m WHERE iv < INTERVAL '1 month'",
        "SELECT iv, count(*) FROM m GROUP BY iv",
        "SELECT id FROM m WHERE months + iv > months",
        "SELECT id FROM m WHERE justify_days(stay) = months",
        "SELECT id FROM m WHERE now() - at > INTERVAL '1 day'",
    ] {
        assert_eq!(objects(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn joins_merging_columns_of_different_classes_are_reported() {
    for (sql, found) in [
        ("SELECT m.id FROM m JOIN n USING (months)", 1),
        ("SELECT m.id FROM m NATURAL JOIN n", 2),
        ("SELECT 1 FROM (m JOIN n USING (months))", 1),
        (
            "SELECT 1 FROM m AS a JOIN m AS b USING (months) JOIN n USING (months)",
            1,
        ),
        (
            "SELECT 1 FROM (SELECT INTERVAL '1 month' AS span) AS a
             JOIN (SELECT INTERVAL '30 days' AS span) AS b USING (span)",
            1,
        ),
        (
            "SELECT months = INTERVAL '30 days' FROM m AS a JOIN m AS b USING (months)",
            1,
        ),
        ("UPDATE m SET id = 1 FROM m AS a JOIN n USING (months)", 1),
        ("DELETE FROM m USING m AS a JOIN n USING (months)", 1),
        (
            "MERGE INTO m USING (m AS a JOIN n USING (months)) ON m.id = a.id WHEN MATCHED THEN DELETE",
            1,
        ),
    ] {
        assert_eq!(objects(sql).len(), found, "{sql}");
    }
    for sql in [
        "SELECT 1 FROM m AS a JOIN m AS b USING (months)",
        "SELECT 1 FROM m AS a JOIN m AS b USING (stay, extracted)",
        "SELECT 1 FROM m JOIN n USING (iv)",
        "SELECT 1 FROM m JOIN n ON m.id = n.id",
        "SELECT id FROM totals WHERE months = INTERVAL '1 month'",
        "SELECT id FROM totals WHERE total = INTERVAL '1 month'",
        "SELECT count(*) OVER (ORDER BY at RANGE BETWEEN INTERVAL '1 day' PRECEDING AND CURRENT ROW) FROM m",
        "SELECT count(*) OVER (ORDER BY months RANGE BETWEEN INTERVAL '1 year' PRECEDING AND CURRENT ROW) FROM m",
    ] {
        assert_eq!(objects(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn the_finding_names_the_classes_it_mixes() {
    assert_eq!(
        messages("SELECT id FROM m WHERE months = INTERVAL '30 days'"),
        [
            "The statement uses `months = INTERVAL '30 days'`, which compares months with days, so PostgreSQL decides it by counting a month as 30 days, which a calendar does not."
        ]
    );
    assert_eq!(
        messages("SELECT id FROM m WHERE stay < INTERVAL '48 hours'"),
        [
            "The statement uses `stay < INTERVAL '48 hours'`, which compares days with clock time, so PostgreSQL decides it by counting a day as 24 hours, which a calendar does not."
        ]
    );
    assert_eq!(
        messages("SELECT DISTINCT INTERVAL '1 month 1 day 1 hour' FROM m"),
        [
            "The statement uses `INTERVAL '1 month 1 day 1 hour'` in `DISTINCT`, whose values mix months, days and clock time, so PostgreSQL decides it by counting a month as 30 days and a day as 24 hours, which a calendar does not."
        ]
    );
    assert_eq!(
        messages("SELECT m.id FROM m JOIN n USING (months)"),
        [
            "The statement uses `JOIN n USING(months)`, which compares months with days in `months`, so PostgreSQL decides it by counting a month as 30 days, which a calendar does not."
        ]
    );
}

#[test]
fn views_policies_checks_and_function_bodies_are_read() {
    assert_eq!(schema_objects(""), Vec::<String>::new());
    for sql in [
        "CREATE VIEW v AS SELECT id FROM m WHERE months = INTERVAL '30 days';",
        "CREATE TABLE c (months INTERVAL YEAR TO MONTH CHECK (months <> INTERVAL '30 days'));",
        "CREATE POLICY p ON m USING (months = INTERVAL '30 days');",
        "CREATE FUNCTION f() RETURNS BOOLEAN LANGUAGE sql AS $$ SELECT INTERVAL '1 day' = INTERVAL '24 hours' $$;",
        "CREATE FUNCTION g(p months_span) RETURNS BOOLEAN LANGUAGE plpgsql AS $$ BEGIN RETURN p = INTERVAL '30 days'; END $$;",
    ] {
        assert_eq!(schema_objects(sql).len(), 1, "{sql}");
    }
}

/// Expression wrappers preserve the interval classes their values can hold.
#[test]
fn wrapped_interval_classes_are_compared() {
    for (sql, object) in [
        (
            "SELECT -months = INTERVAL '-30 days' FROM m",
            "-months = INTERVAL '-30 days'",
        ),
        (
            "SELECT 2 * months = INTERVAL '60 days' FROM m",
            "2 * months = INTERVAL '60 days'",
        ),
        (
            "SELECT CASE WHEN id = 1 THEN months ELSE stay END = INTERVAL '30 days' FROM m",
            "CASE WHEN id = 1 THEN months ELSE stay END = INTERVAL '30 days'",
        ),
        (
            "SELECT coalesce(NULL, months) = INTERVAL '30 days' FROM m",
            "coalesce(NULL, months) = INTERVAL '30 days'",
        ),
        (
            "SELECT nullif(months, INTERVAL '2 months') = INTERVAL '30 days' FROM m",
            "nullif(months, INTERVAL '2 months') = INTERVAL '30 days'",
        ),
        (
            "SELECT months::interval = INTERVAL '30 days' FROM m",
            "months::INTERVAL = INTERVAL '30 days'",
        ),
        (
            "SELECT months::public.months_span = INTERVAL '30 days' FROM m",
            "months::public.months_span = INTERVAL '30 days'",
        ),
        (
            "SELECT iv::months_span = INTERVAL '30 days' FROM m",
            "iv::months_span = INTERVAL '30 days'",
        ),
        (
            "SELECT iv::PUBLIC.MONTHS_SPAN = INTERVAL '30 days' FROM m",
            "iv::PUBLIC.MONTHS_SPAN = INTERVAL '30 days'",
        ),
        (
            "SELECT months IN ((SELECT stay FROM m)) FROM m",
            "months IN ((SELECT stay FROM m))",
        ),
        (
            "SELECT months::span = INTERVAL '30 days' FROM m",
            "months::span = INTERVAL '30 days'",
        ),
        ("SELECT ((months = stay)) FROM m", "months = stay"),
        ("SELECT MIN(months + stay) FROM m", "months + stay"),
        (
            "SELECT months = '30 days'::pg_catalog.interval FROM m",
            "months = '30 days'::pg_catalog.interval",
        ),
        (
            "SELECT months = '30 days'::\"interval\" FROM m",
            "months = '30 days'::\"interval\"",
        ),
    ] {
        assert_eq!(objects(sql), [object], "{sql}");
    }
}

/// Unknown classes and non-interval outputs do not imply a mixed comparison.
#[test]
fn unsupported_or_unknown_comparison_outputs_pass() {
    for sql in [
        "SELECT months IN (SELECT * FROM (SELECT iv FROM m) AS selected) FROM m",
        "SELECT months IN (SELECT iv FROM m UNION ALL SELECT stay FROM m) FROM m",
        "SELECT months IN (VALUES (iv)) FROM m",
        "SELECT months FROM m UNION SELECT iv FROM m",
        "SELECT NULL UNION SELECT NULL",
        "SELECT DISTINCT * FROM m",
        "SELECT count(*) OVER (RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) FROM m",
        "SELECT count(*) OVER w FROM m WINDOW w AS (ORDER BY id)",
        "SELECT count(*) OVER w FROM m WINDOW w AS ()",
        "SELECT count(*) OVER (w RANGE BETWEEN INTERVAL '1 month' PRECEDING AND CURRENT ROW) FROM m WINDOW unrelated AS (), w AS (ORDER BY months)",
        "SELECT iv = INTERVAL '30 days' FROM m JOIN n USING (iv)",
        "SELECT count(DISTINCT m.*) FROM m",
        "SELECT json_arrayagg(id NULL ON NULL) FROM m",
        "SELECT count(*) OVER (w RANGE BETWEEN INTERVAL '1 month' PRECEDING AND CURRENT ROW) FROM m WINDOW unrelated AS (), base AS (ORDER BY months), w AS (base)",
        "SELECT CURRENT_TIMESTAMP FROM m",
    ] {
        assert_eq!(objects(sql), Vec::<String>::new(), "{sql}");
    }
}

/// Domains named with unquoted capitals or past 63 bytes are found under
/// the names PostgreSQL stores, in casts and in column types.
#[test]
fn domains_named_with_capitals_are_found() {
    let long = format!(
        "CREATE DOMAIN {} AS INTERVAL YEAR TO MONTH;
         CREATE VIEW v AS SELECT iv::{} = INTERVAL '30 days' AS same FROM m;",
        "a".repeat(70),
        "A".repeat(70)
    );
    for sql in [
        "CREATE DOMAIN Upper_Span AS INTERVAL YEAR TO MONTH;
         CREATE VIEW v AS SELECT iv::upper_span = INTERVAL '30 days' AS same FROM m;",
        "CREATE SCHEMA Units; CREATE DOMAIN Units.Span AS INTERVAL YEAR TO MONTH;
         CREATE VIEW v AS SELECT iv::units.span = INTERVAL '30 days' AS same FROM m;",
        "CREATE DOMAIN Upper_Span AS INTERVAL YEAR TO MONTH;
         CREATE TABLE p (period Upper_Span);
         CREATE VIEW v AS SELECT period = INTERVAL '30 days' AS same FROM p;",
        &long,
    ] {
        assert_eq!(schema_objects(sql).len(), 1, "{sql}");
    }
}

/// A user function named `max` outside `pg_catalog` is a scalar call whose
/// argument meets no other row.
#[test]
fn user_functions_named_like_aggregates_pass() {
    for sql in [
        "CREATE FUNCTION public.max(p INTERVAL) RETURNS INTERVAL LANGUAGE sql AS 'SELECT p';
         CREATE VIEW v AS SELECT public.max(months + stay) AS top FROM m;",
        "CREATE FUNCTION \"MAX\"(p INTERVAL) RETURNS INTERVAL LANGUAGE sql AS 'SELECT p';
         CREATE VIEW v AS SELECT \"MAX\"(months + stay) AS top FROM m;",
    ] {
        assert_eq!(schema_objects(sql), Vec::<String>::new(), "{sql}");
    }
}

/// PostgreSQL reads `coalesce`, `greatest`, `least` and `nullif` as keywords
/// only unqualified and unquoted, so any other spelling calls a user
/// function whose result has no known class.
#[test]
fn user_functions_named_like_keyword_functions_pass() {
    for sql in [
        "CREATE FUNCTION \"coalesce\"(a INTERVAL, b INTERVAL) RETURNS INTERVAL LANGUAGE sql AS 'SELECT b';
         CREATE VIEW v AS SELECT \"coalesce\"(NULL, months) = INTERVAL '30 days' AS same FROM m;",
        "CREATE FUNCTION \"greatest\"(a INTERVAL, b INTERVAL) RETURNS INTERVAL LANGUAGE sql AS 'SELECT b';
         CREATE VIEW v AS SELECT \"greatest\"(months, months) = INTERVAL '30 days' AS same FROM m;",
        "CREATE FUNCTION \"nullif\"(a INTERVAL, b INTERVAL) RETURNS INTERVAL LANGUAGE sql AS 'SELECT b';
         CREATE VIEW v AS SELECT \"nullif\"(months, INTERVAL '2 months') = INTERVAL '30 days' AS same FROM m;",
    ] {
        assert_eq!(schema_objects(sql), Vec::<String>::new(), "{sql}");
    }
}

/// Ambiguous references stop the statement with a lookup diagnostic.
#[test]
fn a_lookup_error_is_reported_and_stops_the_statement() {
    for sql in [
        "SELECT months = INTERVAL '30 days' FROM m, m AS other",
        "SELECT count(*) FROM m, m AS other WINDOW w AS (ORDER BY months)",
        "SELECT months FROM m UNION SELECT count(*) FROM m, m AS other WINDOW w AS (ORDER BY months)",
        "SELECT CAST(CASE WHEN true THEN months END AS INTERVAL YEAR TO MONTH) = INTERVAL '30 days' FROM m, m AS other",
        "SELECT CAST(nullif(months, INTERVAL '2 months') AS INTERVAL YEAR TO MONTH) = INTERVAL '30 days' FROM m, m AS other",
    ] {
        let diagnostics = constrainer().statement_diagnostics(&parse(SCHEMA), &statement(sql));
        assert!(
            matches!(diagnostics.as_slice(), [Error::Lookup(_)]),
            "{sql}: {diagnostics:?}"
        );
    }
}

/// Rejected comparisons do not produce mixed interval findings.
#[test]
fn invalid_comparisons_have_no_mixed_interval_finding() {
    for sql in [
        "SELECT (INTERVAL '1 month', 1) = (INTERVAL '30 days', 1, 2)",
        "SELECT INTERVAL '1 month' = 1::integer",
        "SELECT INTERVAL '1 month' UNION SELECT 1",
        "SELECT months = '30 days'::missing_span FROM m",
        "SELECT months = '30 days'::\"MONTHS_SPAN\" FROM m",
        "SELECT months = '30 days'::other.public.months_span FROM m",
        "SELECT months = missing FROM m",
        "SELECT months = quantity::count_value FROM m",
    ] {
        assert_eq!(objects(sql), Vec::<String>::new(), "{sql}");
    }
}

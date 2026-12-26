//! Operands and arguments PostgreSQL converts implicitly, or compares across
//! two types of one family, judged as Rust judges mixed types.

use crate::{common::parse, rule_findings::statement};
use sqlippy::prelude::*;
use sqlparser::dialect::SQLiteDialect;

const SCHEMA: &str = "CREATE DOMAIN email AS TEXT;
CREATE DOMAIN positive AS INT4 CHECK (VALUE > 0);
CREATE TABLE t (
    id INT4, big INT8, small INT2, amount NUMERIC, ratio FLOAT8, fraction FLOAT4,
    label TEXT, code VARCHAR(10), padded CHAR(4), mail email, labels TEXT[],
    codes VARCHAR(10)[], ints INT4[],
    day DATE, at TIMESTAMP, atz TIMESTAMPTZ, data JSONB, flag BOOLEAN, ident UUID
);
CREATE FUNCTION widened(n BIGINT) RETURNS BIGINT LANGUAGE sql IMMUTABLE RETURN n;
CREATE FUNCTION counted(p positive) RETURNS INT4 LANGUAGE sql IMMUTABLE RETURN 1;
CREATE FUNCTION mailed(e email) RETURNS BOOLEAN LANGUAGE sql IMMUTABLE RETURN true;
CREATE FUNCTION listed(v TEXT[]) RETURNS INT4 LANGUAGE sql IMMUTABLE RETURN 1;
CREATE FUNCTION summed(v FLOAT8[]) RETURNS INT4 LANGUAGE sql IMMUTABLE RETURN 1;";

const PROBLEM: &str = "so its meaning rests on an implicit conversion the SQL does not show";

fn constrainer() -> GenericConstrainer<ParserDB> {
    ImplicitConversion::default().into()
}

/// Messages of the findings in the schema `sql` declares after `SCHEMA`.
fn schema_messages(sql: &str) -> Vec<String> {
    messages(constrainer().diagnostics(&parse(&format!("{SCHEMA} {sql}"))))
}

/// Messages of the findings in the statement `sql`.
fn statement_messages(sql: &str) -> Vec<String> {
    messages(constrainer().statement_diagnostics(&parse(SCHEMA), &statement(sql)))
}

fn messages(diagnostics: Vec<Error<ParserDB>>) -> Vec<String> {
    diagnostics
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.message().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect()
}

#[test]
fn mixed_operands_are_reported() {
    for (expression, found) in [
        (
            "id = big",
            "`id = big`, whose operands are `int4` and `int8`",
        ),
        (
            "small < id",
            "`small < id`, whose operands are `int2` and `int4`",
        ),
        (
            "day < at",
            "`day < at`, whose operands are `date` and `timestamp`",
        ),
        (
            "at < atz",
            "`at < atz`, whose operands are `timestamp` and `timestamptz`",
        ),
        (
            "id + ratio > ratio",
            "`id + ratio`, which converts `id` from `int4` to `float8`",
        ),
        (
            "amount * 2 > amount",
            "`amount * 2`, which converts `2` from `int4` to `numeric`",
        ),
        (
            "amount > 0",
            "`amount > 0`, which converts `0` from `int4` to `numeric`",
        ),
        (
            "padded = label",
            "`padded = label`, which converts `padded` from `bpchar` to `text`",
        ),
        (
            "label || id = 'x'",
            "`label || id`, which converts `id` from `int4` to `text`",
        ),
        (
            "'a' || 1 = label",
            "`'a' || 1`, which converts `1` from `int4` to `text`",
        ),
        (
            "atz > '2026-01-01'",
            "`atz > '2026-01-01'`, which reads the string `'2026-01-01'` as `timestamptz`",
        ),
        (
            "data @> '{\"a\": 1}'",
            "`data @> '{\"a\": 1}'`, which reads the string `'{\"a\": 1}'` as `jsonb`",
        ),
        (
            "round(id, 2) > amount",
            "`round(id, 2)`, which converts `id` from `int4` to `numeric`",
        ),
        (
            "widened(id) > 0",
            "`widened(id)`, which converts `id` from `int4` to `int8`",
        ),
        (
            "id IN (big, 2)",
            "`id IN (big, 2)`, whose operands are `int4` and `int8`",
        ),
        (
            "id BETWEEN 1 AND big",
            "`id BETWEEN 1 AND big`, whose operands are `int4` and `int8`",
        ),
        (
            "data #>> '{a,b}' = label",
            "`data #>> '{a,b}'`, which reads the string `'{a,b}'` as `text[]`",
        ),
        (
            "counted(id) > 0",
            "`counted(id)`, which converts `id` from `int4` to `positive`",
        ),
        (
            "counted(5) > 0",
            "`counted(5)`, which converts `5` from `int4` to `positive`",
        ),
        (
            "mailed(label)",
            "`mailed(label)`, which converts `label` from `text` to `email`",
        ),
        (
            "mailed('a@b.c')",
            "`mailed('a@b.c')`, which reads the string `'a@b.c'` as `email`",
        ),
        (
            "padded IN (SELECT label FROM t)",
            "`padded IN (SELECT label FROM t)`, which converts `padded` from `bpchar` to `text`",
        ),
    ] {
        let sql = format!("SELECT 1 FROM t WHERE {expression}");
        assert_eq!(
            statement_messages(&sql),
            [format!("The statement uses {found}, {PROBLEM}.")],
            "{sql}"
        );
    }
}

/// Array arguments convert element by element, and one conversion an
/// expression applies twice is reported once.
#[test]
fn array_arguments_and_repeated_operands_are_reported_once() {
    for (expression, found) in [
        (
            "id IN (big, big)",
            "`id IN (big, big)`, whose operands are `int4` and `int8`",
        ),
        (
            "summed(ints) > 0",
            "`summed(ints)`, which converts `ints` from `int4[]` to `float8[]`",
        ),
    ] {
        let sql = format!("SELECT 1 FROM t WHERE {expression}");
        assert_eq!(
            statement_messages(&sql),
            [format!("The statement uses {found}, {PROBLEM}.")],
            "{sql}"
        );
    }
}

#[test]
fn same_typed_operands_and_adapting_literals_pass() {
    for expression in [
        "big > 5",
        "small = 5",
        "-5 < big",
        "amount * 2.0 > amount",
        "ratio * 2.5 > ratio",
        "label = 'x'",
        "code = label",
        "code || 'x' = label",
        "mail = label",
        "length(mail) > 3",
        "mail = 'a@b.c'",
        "atz > TIMESTAMPTZ '2026-01-01 00:00+00'",
        "atz > now()",
        "atz - INTERVAL '1 day' < atz",
        "day + 1 > day",
        "data ->> 'a' = label",
        "data -> 0 IS NOT NULL",
        "id = $1",
        "flag = true",
        "round(amount, 2) > amount",
        "id::NUMERIC * amount > amount",
        "ident = 'x'::UUID",
        "label IS NULL",
        "amount = NULL",
        "jsonb_build_object('a', id) = data",
        "json_build_array('a', 1) IS NOT NULL",
        "concat('a', label) = label",
        "pg_typeof('x') IS NOT NULL",
        "labels || label = labels",
        "label || labels = labels",
        "code SIMILAR TO 'a%'",
        "code LIKE 'a!%' ESCAPE '!'",
        "listed(codes) > 0",
        "id IN (1, 2)",
        "widened(ident) IS NULL",
    ] {
        let sql = format!("SELECT 1 FROM t WHERE {expression}");
        assert_eq!(statement_messages(&sql), Vec::<String>::new(), "{sql}");
    }
}

/// PostgreSQL types a decimal literal as `numeric` and computes an operator
/// over it and a `real` in `double precision`, widening the `real`.
#[test]
fn decimal_literals_beside_a_real_operand_are_reported() {
    for (expression, found) in [
        (
            "fraction + 0.1 > ratio",
            "`fraction + 0.1`, whose operands are `float4` and `float8`",
        ),
        (
            "fraction * 2.5 > ratio",
            "`fraction * 2.5`, whose operands are `float4` and `float8`",
        ),
        (
            "fraction = 0.1",
            "`fraction = 0.1`, whose operands are `float4` and `float8`",
        ),
        (
            "-1e-3 < fraction",
            "`-1e-3 < fraction`, whose operands are `float8` and `float4`",
        ),
        (
            "fraction BETWEEN 0.1 AND 0.2",
            "`fraction BETWEEN 0.1 AND 0.2`, whose operands are `float4` and `float8`",
        ),
    ] {
        let sql = format!("SELECT 1 FROM t WHERE {expression}");
        assert_eq!(
            statement_messages(&sql),
            [format!("The statement uses {found}, {PROBLEM}.")],
            "{sql}"
        );
    }
}

/// A decimal literal stored in a `real` column or meeting a `real` at one
/// type takes the `real` type, so nothing is widened.
#[test]
fn decimal_literals_taking_the_real_type_pass() {
    for sql in [
        "SELECT 1 FROM t WHERE fraction + 0.1::REAL > fraction",
        "SELECT 1 FROM t WHERE ratio + 0.1 > ratio",
        "SELECT 1 FROM t WHERE fraction IN (0.1, 0.2)",
        "SELECT GREATEST(fraction, 0.5) FROM t",
        "SELECT COALESCE(fraction, 0.5) FROM t",
        "SELECT CASE WHEN flag THEN fraction ELSE 0.5 END FROM t",
        "SELECT fraction FROM t UNION SELECT 0.5",
        "UPDATE t SET fraction = 0.1",
        "INSERT INTO t (fraction) VALUES (2.5)",
    ] {
        assert_eq!(statement_messages(sql), Vec::<String>::new(), "{sql}");
    }
}

/// An operator over an array PostgreSQL builds meets the left operand with
/// the array's element type, as a binary operator meets its two operands.
#[test]
fn mixed_operands_of_built_arrays_are_reported() {
    for (expression, found) in [
        (
            "fraction = ANY(ARRAY[0.1])",
            "`fraction = ANY(ARRAY[0.1])`, whose operands are `float4` and `float8`",
        ),
        (
            "fraction = ALL(ARRAY[0.1, 0.2])",
            "`fraction = ALL(ARRAY[0.1, 0.2])`, whose operands are `float4` and `float8`",
        ),
        (
            "fraction = ANY(ARRAY[1])",
            "`fraction = ANY(ARRAY[1])`, whose operands are `float4` and `float8`",
        ),
        (
            "id = ANY(ARRAY[big])",
            "`id = ANY(ARRAY[big])`, whose operands are `int4` and `int8`",
        ),
        (
            "id = ANY(ARRAY[1, big])",
            "`id = ANY(ARRAY[1, big])`, whose operands are `int4` and `int8`",
        ),
        (
            "day < ANY(ARRAY[at])",
            "`day < ANY(ARRAY[at])`, whose operands are `date` and `timestamp`",
        ),
        (
            "id IN (1, 2::INT8)",
            "`id IN (1, 2::INT8)`, whose operands are `int4` and `int8`",
        ),
    ] {
        let sql = format!("SELECT 1 FROM t WHERE {expression}");
        assert_eq!(
            statement_messages(&sql),
            [format!("The statement uses {found}, {PROBLEM}.")],
            "{sql}"
        );
    }
}

#[test]
fn built_arrays_of_the_left_operand_type_pass() {
    for expression in [
        "id = ANY(ARRAY[1, 2])",
        "big = ANY(ARRAY[1, 2])",
        "small = ANY(ARRAY[1])",
        "fraction = ANY(ARRAY[0.1::REAL])",
        "ratio = ANY(ARRAY[0.1])",
        "label = ANY(ARRAY['a', 'b'])",
        "fraction IN (0.1, 0.2)",
        "big IN (1, 2)",
        "summed(ARRAY[1.5]) > 0",
    ] {
        let sql = format!("SELECT 1 FROM t WHERE {expression}");
        assert_eq!(statement_messages(&sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn conversions_are_reported_wherever_the_schema_writes_them() {
    assert_eq!(
        schema_messages(
            "CREATE VIEW v AS SELECT id FROM t WHERE id = big;
             CREATE POLICY p ON t USING (id + ratio > ratio);
             ALTER TABLE t ADD CONSTRAINT bounded CHECK (amount * 2 > amount);
             CREATE FUNCTION f(n INT4) RETURNS SETOF INT4 LANGUAGE sql
               AS $$ SELECT id FROM t WHERE big = n $$;
             CREATE FUNCTION g(n INT8) RETURNS VOID LANGUAGE sql
               AS $$ UPDATE t SET id = n $$;
             CREATE FUNCTION h(INT8) RETURNS VOID LANGUAGE sql
               AS $$ UPDATE t SET id = $1 $$;"
        ),
        [
            format!("View 'v' uses `id = big`, whose operands are `int4` and `int8`, {PROBLEM}."),
            format!(
                "Policy 'p' on 't' uses `id + ratio`, which converts `id` from `int4` to `float8` in its USING clause, {PROBLEM}."
            ),
            format!(
                "Check `amount * 2 > amount` on 't' uses `amount * 2`, which converts `2` from `int4` to `numeric`, {PROBLEM}."
            ),
            format!(
                "Function 'f(INT4)' uses `big = n`, whose operands are `int8` and `int4`, {PROBLEM}."
            ),
            format!(
                "Function 'g(INT8)' uses `n` stored in column `id`, which converts it from `int8` to `int4`, {PROBLEM}."
            ),
            format!(
                "Function 'h(INT8)' uses `$1` stored in column `id`, which converts it from `int8` to `int4`, {PROBLEM}."
            ),
        ]
    );
}

const SQLITE_SCHEMA: &str =
    "CREATE TABLE s (id INTEGER, label TEXT, ratio REAL, data BLOB, amount NUMERIC);";

/// Messages of the findings of a SQLite view filtering `s` by `condition`.
fn sqlite_messages(condition: &str) -> Vec<String> {
    let database = ParserDB::parse(
        &SQLiteDialect {},
        &format!("{SQLITE_SCHEMA} CREATE VIEW v AS SELECT id FROM s WHERE {condition};"),
    )
    .unwrap();
    messages(constrainer().diagnostics(&database))
}

#[test]
fn sqlite_conversions_are_reported() {
    for (condition, found) in [
        (
            "id = label",
            "`id = label`, which converts `label` from `TEXT` to `NUMERIC`",
        ),
        (
            "id + ratio > ratio",
            "`id + ratio`, which converts `id` from `INTEGER` to `REAL`",
        ),
        (
            "label + 1 > 0",
            "`label + 1`, which converts `label` from `TEXT` to `NUMERIC`",
        ),
        (
            "id = '5'",
            "`id = '5'`, which converts `'5'` from `TEXT` to `NUMERIC`",
        ),
        (
            "length(id) > 0",
            "`length(id)`, which converts `id` from `INTEGER` to `TEXT`",
        ),
        (
            "abs(label) > 0",
            "`abs(label)`, which converts `label` from `TEXT` to `NUMERIC`",
        ),
        (
            "hex(label) <> ''",
            "`hex(label)`, which converts `label` from `TEXT` to `BLOB`",
        ),
    ] {
        assert_eq!(
            sqlite_messages(condition),
            [format!("View 'v' uses {found}, {PROBLEM}.")],
            "{condition}"
        );
    }
}

#[test]
fn sqlite_values_of_the_class_read_pass() {
    for condition in [
        "id = 5",
        "label = 'x'",
        "ratio > 1.5",
        "ratio * 2 > 0",
        "id + 1 > 0",
        "label || 'x' = label",
        "id IS NULL",
        "amount = id",
        "length(label) > 0",
    ] {
        assert_eq!(
            sqlite_messages(condition),
            Vec::<String>::new(),
            "{condition}"
        );
    }
}

/// Messages of the findings in the statement `sql` over `SQLITE_SCHEMA`.
fn sqlite_statement_messages(sql: &str) -> Vec<String> {
    let database = ParserDB::parse(&SQLiteDialect {}, SQLITE_SCHEMA).unwrap();
    messages(constrainer().statement_diagnostics(&database, &statement(sql)))
}

#[test]
fn sqlite_values_stored_under_another_affinity_are_reported() {
    for (sql, found) in [
        (
            "INSERT INTO s (id) VALUES ('5')",
            "`'5'` stored in column `id`, which converts it from `TEXT` to `INTEGER`",
        ),
        (
            "UPDATE s SET label = id",
            "`id` stored in column `label`, which converts it from `INTEGER` to `TEXT`",
        ),
        (
            "INSERT INTO s (ratio) SELECT id FROM s",
            "`id` stored in column `ratio`, which converts it from `INTEGER` to `REAL`",
        ),
    ] {
        assert_eq!(
            sqlite_statement_messages(sql),
            [format!("The statement uses {found}, {PROBLEM}.")],
            "{sql}"
        );
    }
}

#[test]
fn sqlite_values_stored_as_the_affinity_keeps_them_pass() {
    for sql in [
        "INSERT INTO s (ratio) VALUES (1)",
        "INSERT INTO s (id, label, data) VALUES (1, 'x', X'00')",
        "UPDATE s SET amount = id",
        "INSERT INTO s (data) VALUES ('x')",
    ] {
        assert_eq!(
            sqlite_statement_messages(sql),
            Vec::<String>::new(),
            "{sql}"
        );
    }
}

#[test]
fn stored_values_are_reported() {
    for (sql, found) in [
        (
            "UPDATE t SET mail = label",
            "`label` stored in column `mail`, which converts it from `text` to `email`",
        ),
        (
            "INSERT INTO t (mail) VALUES ('a@b.c')",
            "the string `'a@b.c'` stored in column `mail`, which reads it as `email`",
        ),
        (
            "INSERT INTO t (amount) VALUES (0)",
            "`0` stored in column `amount`, which converts it from `int4` to `numeric`",
        ),
        (
            "INSERT INTO t (id) SELECT big FROM t",
            "`big` stored in column `id`, which converts it from `int8` to `int4`",
        ),
        (
            "INSERT INTO t (amount) VALUES (1) LIMIT 1",
            "output 1 of `VALUES (1) LIMIT 1` stored in column `amount`, which converts it from `int4` to `numeric`",
        ),
        (
            "INSERT INTO t (id) SELECT * FROM (SELECT big FROM t) AS s",
            "output 1 of `SELECT * FROM (SELECT big FROM t) AS s` stored in column `id`, which converts it from `int8` to `int4`",
        ),
        (
            "UPDATE t SET id = big",
            "`big` stored in column `id`, which converts it from `int8` to `int4`",
        ),
        (
            "UPDATE t SET (small, id) = (1, big)",
            "`big` stored in column `id`, which converts it from `int8` to `int4`",
        ),
        (
            "INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET label = t.id",
            "`t.id` stored in column `label`, which converts it from `int4` to `text`",
        ),
        (
            "MERGE INTO t USING t AS s ON t.id = s.id WHEN MATCHED THEN UPDATE SET big = s.id",
            "`s.id` stored in column `big`, which converts it from `int4` to `int8`",
        ),
        (
            "WITH moved AS (UPDATE t SET id = big RETURNING id) SELECT id FROM moved",
            "`big` stored in column `id`, which converts it from `int8` to `int4`",
        ),
    ] {
        assert_eq!(
            statement_messages(sql),
            [format!("The statement uses {found}, {PROBLEM}.")],
            "{sql}"
        );
    }
}

#[test]
fn values_stored_as_the_column_takes_them_pass() {
    for sql in [
        "INSERT INTO t (id, big, small, label, code, amount, ratio, flag) \
         VALUES (1, 2, 3, 'x', 'y', 2.5, 2.5, true)",
        "UPDATE t SET code = label, label = code, mail = mail",
        "INSERT INTO t (mail) VALUES (NULL)",
        "INSERT INTO t (id) VALUES (DEFAULT)",
        "INSERT INTO missing (a) VALUES (1)",
        "INSERT INTO t (atz) VALUES (now())",
        "INSERT INTO t (labels) VALUES (ARRAY['a'])",
        "INSERT INTO t (id, label) SELECT id, label FROM t",
    ] {
        assert_eq!(statement_messages(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn values_meeting_at_a_common_type_are_reported() {
    for (expression, found) in [
        (
            "CASE WHEN flag THEN id ELSE amount END",
            "`CASE WHEN flag THEN id ELSE amount END`, which converts `id` from `int4` to `numeric`",
        ),
        (
            "COALESCE(id, big)",
            "`COALESCE(id, big)`, which converts `id` from `int4` to `int8`",
        ),
        (
            "GREATEST(ratio, 1)",
            "`GREATEST(ratio, 1)`, which converts `1` from `int4` to `float8`",
        ),
        (
            "ARRAY[id, big]",
            "`ARRAY[id, big]`, which converts `id` from `int4` to `int8`",
        ),
        (
            "CASE id WHEN big THEN 1 END",
            "`CASE id WHEN big THEN 1 END`, whose operands are `int4` and `int8`",
        ),
        (
            "CASE amount WHEN 1 THEN 1 END",
            "`CASE amount WHEN 1 THEN 1 END`, which converts `1` from `int4` to `numeric`",
        ),
    ] {
        let sql = format!("SELECT {expression} FROM t");
        assert_eq!(
            statement_messages(&sql),
            [format!("The statement uses {found}, {PROBLEM}.")],
            "{sql}"
        );
    }
    for sql in [
        "SELECT n FROM (VALUES (1), (2.5)) AS v (n)",
        "SELECT n FROM (VALUES (1), (2.5) UNION ALL VALUES (2.5)) AS v (n)",
    ] {
        assert_eq!(
            statement_messages(sql),
            [format!(
                "The statement uses `VALUES (1), (2.5)`, which converts `1` from `int4` to `numeric`, {PROBLEM}."
            )],
            "{sql}"
        );
    }
}

#[test]
fn values_meeting_at_their_own_type_pass() {
    for expression in [
        "CASE WHEN flag THEN id END",
        "CASE WHEN flag THEN big ELSE 0 END",
        "COALESCE(label, 'x')",
        "COALESCE(code, label)",
        "ARRAY[1, 2]",
        "CASE big WHEN 1 THEN 'a' WHEN small::INT8 THEN 'b' END",
    ] {
        let sql = format!("SELECT {expression} FROM t");
        assert_eq!(statement_messages(&sql), Vec::<String>::new(), "{sql}");
    }
    for sql in [
        "SELECT n FROM (VALUES (1), (2)) AS v (n)",
        "SELECT n FROM (VALUES (1), (true)) AS v (n)",
    ] {
        assert_eq!(statement_messages(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn set_operation_columns_converted_to_their_common_type_are_reported() {
    for (sql, found) in [
        (
            "SELECT id FROM t UNION SELECT amount FROM t",
            "`SELECT id FROM t UNION SELECT amount FROM t`, which converts `id` from `int4` to `numeric`",
        ),
        (
            "SELECT big FROM t INTERSECT SELECT id FROM t",
            "`SELECT big FROM t INTERSECT SELECT id FROM t`, which converts `id` from `int4` to `int8`",
        ),
        (
            "SELECT 1 EXCEPT SELECT 2.5",
            "`SELECT 1 EXCEPT SELECT 2.5`, which converts `1` from `int4` to `numeric`",
        ),
        (
            "SELECT id FROM t UNION SELECT id FROM t UNION SELECT big FROM t",
            "`SELECT id FROM t UNION SELECT id FROM t UNION SELECT big FROM t`, which converts output 1 of `SELECT id FROM t UNION SELECT id FROM t` to `int8`",
        ),
        (
            "INSERT INTO t (id) SELECT big FROM t UNION SELECT big FROM t",
            "output 1 of `SELECT big FROM t UNION SELECT big FROM t` stored in column `id`, which converts it from `int8` to `int4`",
        ),
    ] {
        assert_eq!(
            statement_messages(sql),
            [format!("The statement uses {found}, {PROBLEM}.")],
            "{sql}"
        );
    }
}

#[test]
fn set_operation_columns_of_one_type_pass() {
    for sql in [
        "SELECT id FROM t UNION SELECT id FROM t",
        "SELECT label FROM t UNION SELECT 'x'",
        "SELECT code FROM t UNION SELECT label FROM t",
        "SELECT big FROM t UNION ALL SELECT 1",
        "SELECT * FROM t UNION SELECT * FROM t",
        "SELECT id FROM t UNION SELECT id, big FROM t",
    ] {
        assert_eq!(statement_messages(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn a_lookup_error_is_reported_and_stops_the_statement() {
    let diagnostics = constrainer().statement_diagnostics(
        &parse(SCHEMA),
        &statement("SELECT 1 FROM t, t AS u WHERE id = big"),
    );
    assert!(
        matches!(diagnostics.as_slice(), [Error::Lookup(_)]),
        "{diagnostics:?}"
    );
}

#[test]
fn a_declared_plpgsql_variable_is_compared_by_its_type() {
    let reported = |declared: &str| {
        schema_messages(&format!(
            "CREATE FUNCTION f() RETURNS SETOF INT LANGUAGE plpgsql AS $$
             DECLARE wanted {declared} := 1;
             BEGIN RETURN QUERY SELECT id FROM t WHERE id = wanted; END $$;"
        ))
        .len()
    };
    assert_eq!(reported("NUMERIC"), 1);
    assert_eq!(reported("INT"), 0);
}

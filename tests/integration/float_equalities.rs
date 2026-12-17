//! Exact equality on `real` and `double precision` values, reported by
//! `computed_float_equality` when a compared value is computed and by
//! `float_equality` when every value is stored, a parameter or a literal.

use crate::{common::parse, rule_findings::statement};
use sqlippy::prelude::*;
use sqlparser::dialect::SQLiteDialect;

const SCHEMA: &str = "CREATE TABLE m (
    id INT PRIMARY KEY, r REAL, d DOUBLE PRECISION, n NUMERIC, i INT
);";

const COMPUTED: &str =
    "so values equal in exact arithmetic can compare unequal once rounding has run";

const STORED: &str = "so it holds only for values that match to the last bit";

fn computed() -> GenericConstrainer<ParserDB> {
    ComputedFloatEquality::default().into()
}

fn stored() -> GenericConstrainer<ParserDB> {
    FloatEquality::default().into()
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

/// Messages of the findings `constrainer` raises in the statement `sql`.
fn statement_messages(constrainer: &GenericConstrainer<ParserDB>, sql: &str) -> Vec<String> {
    messages(constrainer.statement_diagnostics(&parse(SCHEMA), &statement(sql)))
}

/// Asserts that each statement of `cases` raises the one computed finding
/// paired with it and no stored one.
fn assert_computed(cases: &[(&str, &str)]) {
    for (sql, found) in cases {
        assert_eq!(
            statement_messages(&computed(), sql),
            [format!("The statement uses {found}, {COMPUTED}.")],
            "{sql}"
        );
        assert_eq!(
            statement_messages(&stored(), sql),
            Vec::<String>::new(),
            "{sql}"
        );
    }
}

#[test]
fn comparisons_of_computed_values_are_suspicious() {
    assert_computed(&[
        (
            "SELECT id FROM m WHERE d * 3 = 0.3",
            "`d * 3 = 0.3`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE d + 0.1 = 0.3",
            "`d + 0.1 = 0.3`, which compares the computed floating-point value `d + 0.1` by exact equality",
        ),
        (
            "SELECT avg(d) = 2.5 FROM m",
            "`avg(d) = 2.5`, which compares the computed floating-point value `avg(d)` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE d - 1 = 0",
            "`d - 1 = 0`, which compares the computed floating-point value `d - 1` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE 0.3 <> sqrt(d)",
            "`0.3 <> sqrt(d)`, which compares the computed floating-point value `sqrt(d)` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE d * 3 IN (0.3, 0.6)",
            "`d * 3 IN (0.3, 0.6)`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE d = ANY(ARRAY[0.1, d / 3])",
            "`d = ANY(ARRAY[0.1, d / 3])`, which compares the computed floating-point value `d / 3` by exact equality",
        ),
        (
            "SELECT nullif(d * 3, 0.3) FROM m",
            "`nullif(d * 3, 0.3)`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT CASE d * 3 WHEN 0.3 THEN 1 END FROM m",
            "`CASE d * 3 WHEN 0.3 THEN 1 END`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE d * 3 IS NOT DISTINCT FROM 0.3",
            "`d * 3 IS NOT DISTINCT FROM 0.3`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE d = n::FLOAT8",
            "`d = n::FLOAT8`, which compares the computed floating-point value `n::FLOAT8` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE r = d::REAL",
            "`r = d::REAL`, which compares the computed floating-point value `d::REAL` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE coalesce(d * 3, r) = 0.3",
            "`coalesce(d * 3, r) = 0.3`, which compares the computed floating-point value `coalesce(d * 3, r)` by exact equality",
        ),
        (
            "SELECT s.id FROM (SELECT id, avg(d) AS a FROM m GROUP BY id) AS s WHERE a = 2.5",
            "`a = 2.5`, which compares the computed floating-point value `a` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE 0 = d - 1",
            "`0 = d - 1`, which compares the computed floating-point value `d - 1` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE CASE WHEN i > 0 THEN d * 3 ELSE d END = 0.3",
            "`CASE WHEN i > 0 THEN d * 3 ELSE d END = 0.3`, which compares the computed floating-point value `CASE WHEN i > 0 THEN d * 3 ELSE d END` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE (SELECT avg(d) FROM m) = 0.3",
            "`(SELECT avg(d) FROM m) = 0.3`, which compares the computed floating-point value `(SELECT avg(d) FROM m)` by exact equality",
        ),
        (
            "SELECT d * 3 = 0.3 FROM m WHERE d * 3 = 0.3",
            "`d * 3 = 0.3`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE (d * 3 = 0.3)",
            "`d * 3 = 0.3`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE 0.3 IN (SELECT d * 3 FROM m)",
            "`0.3 IN (SELECT d * 3 FROM m)`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE d * 3 = ANY (SELECT d FROM m UNION ALL SELECT r FROM m)",
            "`d * 3 = ANY(SELECT d FROM m UNION ALL SELECT r FROM m)`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
    ]);
}

#[test]
fn clauses_over_computed_values_are_suspicious() {
    assert_computed(&[
        (
            "SELECT DISTINCT d * 3 FROM m",
            "`DISTINCT` over `d * 3`, which removes duplicate rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT d * 3 AS t, count(*) FROM m GROUP BY d * 3",
            "`GROUP BY d * 3`, which groups rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT d * 3 AS t, count(*) FROM m GROUP BY 1",
            "`GROUP BY 1`, which groups rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT d * 3 AS t, count(*) FROM m GROUP BY -(-1)",
            "`GROUP BY -(-1)`, which groups rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT d * 3 AS t, count(*) FROM m GROUP BY t",
            "`GROUP BY t`, which groups rows by exact equality of the computed floating-point value `t`",
        ),
        (
            "SELECT count(*) FROM m GROUP BY ROLLUP (d * 3)",
            "`GROUP BY d * 3`, which groups rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT count(DISTINCT d / 3) FROM m",
            "`count(DISTINCT d / 3)`, which removes duplicate arguments by exact equality of the computed floating-point value `d / 3`",
        ),
        (
            "SELECT DISTINCT ON (d * 3) id FROM m",
            "`DISTINCT ON (d * 3)`, which removes duplicate rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT sum(i) OVER (PARTITION BY d * 3) FROM m",
            "`PARTITION BY d * 3`, which partitions rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT rank() OVER (ORDER BY d * 3) FROM m",
            "`rank() OVER (ORDER BY d * 3)`, which ranks rows as tied by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT dense_rank() OVER w FROM m WINDOW w AS (ORDER BY d * 3)",
            "`dense_rank() OVER w`, which ranks rows as tied by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT d * 3 FROM m UNION SELECT d FROM m",
            "output 1 of `SELECT d * 3 FROM m UNION SELECT d FROM m`, which matches rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT d FROM m EXCEPT (SELECT d FROM m UNION ALL SELECT d / 3 FROM m)",
            "output 1 of `SELECT d FROM m EXCEPT (SELECT d FROM m UNION ALL SELECT d / 3 FROM m)`, which matches rows by exact equality of the computed floating-point value `d / 3`",
        ),
        (
            "SELECT d * 3 FROM m UNION VALUES (0.5::FLOAT8)",
            "output 1 of `SELECT d * 3 FROM m UNION VALUES (0.5::FLOAT8)`, which matches rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT rank() OVER (w) FROM m WINDOW w AS (ORDER BY d * 3)",
            "`rank() OVER (w)`, which ranks rows as tied by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT rank() OVER b FROM m WINDOW a AS (PARTITION BY i), b AS (ORDER BY d * 3)",
            "`rank() OVER b`, which ranks rows as tied by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT sum(i) OVER w FROM m WINDOW w AS (PARTITION BY d * 3)",
            "`PARTITION BY d * 3`, which partitions rows by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT rank() OVER w, (SELECT count(*) FROM m) FROM m WINDOW w AS (ORDER BY d * 3)",
            "`rank() OVER w`, which ranks rows as tied by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT rank() OVER b FROM m WINDOW a AS (ORDER BY d * 3), b AS (a)",
            "`rank() OVER b`, which ranks rows as tied by exact equality of the computed floating-point value `d * 3`",
        ),
        (
            "SELECT DISTINCT * FROM (SELECT d * 3 AS t FROM m) AS s",
            "`DISTINCT` over `t`, which removes duplicate rows by exact equality of the computed floating-point value `t`",
        ),
        (
            "SELECT count(DISTINCT s.*) FROM (SELECT id, d * 3 AS t, d FROM m) AS s",
            "`count(DISTINCT s.*)`, which removes duplicate arguments by exact equality of the computed floating-point value `t`",
        ),
        (
            "SELECT * FROM (SELECT id, d FROM m) AS s UNION SELECT id, d / 3 FROM m",
            "output 2 of `SELECT * FROM (SELECT id, d FROM m) AS s UNION SELECT id, d / 3 FROM m`, which matches rows by exact equality of the computed floating-point value `d / 3`",
        ),
        (
            "SELECT DISTINCT * FROM (SELECT d * 3 FROM m) AS s",
            "`DISTINCT` over `?column?`, which removes duplicate rows by exact equality of the computed floating-point value `?column?`",
        ),
        (
            "SELECT DISTINCT *, m.d * 3 FROM (TABLE m) AS s, m",
            "`DISTINCT` over `m.d * 3`, which removes duplicate rows by exact equality of the computed floating-point value `m.d * 3`",
        ),
    ]);
}

#[test]
fn equalities_on_stored_values_are_pedantic() {
    for (sql, found) in [
        (
            "SELECT id FROM m WHERE d = 0.3",
            "`d = 0.3`, which compares the floating-point value `d` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE 0.1 = r",
            "`0.1 = r`, which compares the floating-point value `r` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE r = d",
            "`r = d`, which compares the floating-point value `r` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE d = $1",
            "`d = $1`, which compares the floating-point value `d` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE -d IN (0.3, 0.6)",
            "`-d IN (0.3, 0.6)`, which compares the floating-point value `-d` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE coalesce(d, r) = 0.5::FLOAT8",
            "`coalesce(d, r) = 0.5::FLOAT8`, which compares the floating-point value `coalesce(d, r)` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE r::FLOAT8 = d",
            "`r::FLOAT8 = d`, which compares the floating-point value `r::FLOAT8` by exact equality",
        ),
        (
            "SELECT d, count(*) FROM m GROUP BY d",
            "`GROUP BY d`, which groups rows by exact equality of the floating-point value `d`",
        ),
        (
            "SELECT DISTINCT d FROM m",
            "`DISTINCT` over `d`, which removes duplicate rows by exact equality of the floating-point value `d`",
        ),
        (
            "SELECT d FROM m INTERSECT ALL SELECT d FROM m",
            "output 1 of `SELECT d FROM m INTERSECT ALL SELECT d FROM m`, which matches rows by exact equality of the floating-point value `d`",
        ),
        (
            "SELECT id FROM m WHERE i = d",
            "`i = d`, which compares the floating-point value `d` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE CASE WHEN i > 0 THEN d ELSE 0.5 END = 0.3",
            "`CASE WHEN i > 0 THEN d ELSE 0.5 END = 0.3`, which compares the floating-point value `CASE WHEN i > 0 THEN d ELSE 0.5 END` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE (SELECT max(d) FROM m) = 0.3",
            "`(SELECT max(d) FROM m) = 0.3`, which compares the floating-point value `(SELECT max(d) FROM m)` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE (SELECT d FROM m UNION ALL SELECT r FROM m LIMIT 1) = 0.3",
            "`(SELECT d FROM m UNION ALL SELECT r FROM m LIMIT 1) = 0.3`, which compares the floating-point value `(SELECT d FROM m UNION ALL SELECT r FROM m LIMIT 1)` by exact equality",
        ),
        (
            "SELECT i, d FROM m UNION SELECT 1, 0.5",
            "output 2 of `SELECT i, d FROM m UNION SELECT 1, 0.5`, which matches rows by exact equality of the floating-point value `d`",
        ),
        (
            "SELECT id FROM m WHERE 0.5 NOT IN (SELECT d FROM m)",
            "`0.5 NOT IN (SELECT d FROM m)`, which compares the floating-point value `d` by exact equality",
        ),
        (
            "SELECT DISTINCT * FROM (SELECT id, d FROM m) AS s",
            "`DISTINCT` over `d`, which removes duplicate rows by exact equality of the floating-point value `d`",
        ),
        (
            "SELECT count(DISTINCT s.*) FROM (SELECT id, d FROM m) AS s",
            "`count(DISTINCT s.*)`, which removes duplicate arguments by exact equality of the floating-point value `d`",
        ),
        (
            "SELECT * FROM (SELECT id, d FROM m) AS s INTERSECT SELECT * FROM (SELECT id, d FROM m) AS s",
            "output 2 of `SELECT * FROM (SELECT id, d FROM m) AS s INTERSECT SELECT * FROM (SELECT id, d FROM m) AS s`, which matches rows by exact equality of the floating-point value `d`",
        ),
    ] {
        assert_eq!(
            statement_messages(&stored(), sql),
            [format!("The statement uses {found}, {STORED}.")],
            "{sql}"
        );
        assert_eq!(
            statement_messages(&computed(), sql),
            Vec::<String>::new(),
            "{sql}"
        );
    }
}

#[test]
fn exact_comparisons_and_other_types_pass() {
    for sql in [
        "SELECT id FROM m WHERE d = 0",
        "SELECT id FROM m WHERE d <> -0.0",
        "SELECT id FROM m WHERE d = 'NaN'",
        "SELECT id FROM m WHERE d * 3 = 'Infinity'::FLOAT8",
        "SELECT id FROM m WHERE d IN ('NaN', 0)",
        "SELECT id FROM m WHERE n * 3 = 0.3",
        "SELECT id FROM m WHERE i = 3",
        "SELECT id FROM m WHERE abs(d * 3 - 0.3) < 1e-9",
        "SELECT id FROM m WHERE d * 3 < 0.3",
        "SELECT id FROM m WHERE d BETWEEN 0.1 AND 0.3",
        "SELECT d FROM m UNION ALL SELECT d * 3 FROM m",
        "SELECT d FROM m ORDER BY d * 3",
        "SELECT rank() OVER w FROM m WINDOW w AS (PARTITION BY i)",
        "SELECT rank() OVER w FROM m WINDOW v AS (ORDER BY d * 3)",
        "SELECT rank() OVER a FROM m WINDOW a AS (b), b AS (a)",
        "SELECT row_number() OVER (ORDER BY d * 3) FROM m",
        "SELECT avg(i) = 2.5 FROM m",
        "SELECT DISTINCT id, n FROM m",
        "SELECT DISTINCT * FROM (SELECT id, n FROM m) AS s",
        "SELECT DISTINCT 0.5::FLOAT8, * FROM (SELECT 0.5::FLOAT8 AS c) AS s",
        "SELECT count(DISTINCT s.*) FROM (SELECT id, n, 0.5::FLOAT8 AS c FROM m) AS s",
        "SELECT * FROM (SELECT id, n FROM m) AS s EXCEPT SELECT id, n FROM m",
        "SELECT * FROM (TABLE m) AS s, m UNION SELECT *, d * 3 FROM (TABLE m) AS s, m",
        "SELECT *, 0.5::FLOAT8 * i FROM (SELECT i, n FROM m) AS s GROUP BY 1, 2",
        "SELECT max(d) * 3 AS t, count(*) FROM m GROUP BY 1::INT",
        "SELECT max(d) * 3 AS t, count(*) FROM m GROUP BY +1",
    ] {
        assert_eq!(
            statement_messages(&computed(), sql),
            Vec::<String>::new(),
            "{sql}"
        );
        assert_eq!(
            statement_messages(&stored(), sql),
            Vec::<String>::new(),
            "{sql}"
        );
    }
}

#[test]
fn view_columns_answer_for_their_definitions() {
    let database = parse(&format!(
        "{SCHEMA}
        CREATE VIEW vc AS SELECT CAST(i AS DOUBLE PRECISION) AS x, d * 3 AS y,
            CAST(d AS REAL) AS z, coalesce(d, r) AS c FROM m;"
    ));
    let found = |constrainer: GenericConstrainer<ParserDB>, sql: &str| {
        messages(constrainer.statement_diagnostics(&database, &statement(sql)))
    };
    for (sql, column) in [
        ("SELECT 1 FROM vc WHERE x = 0.3", "x"),
        ("SELECT 1 FROM vc WHERE y = 0.3", "y"),
        ("SELECT 1 FROM vc WHERE z = 0.3::REAL", "z"),
    ] {
        assert_eq!(
            found(computed(), sql),
            [format!(
                "The statement uses `{}`, which compares the computed floating-point value `{column}` by exact equality, {COMPUTED}.",
                &sql[23..]
            )],
            "{sql}"
        );
    }
    assert_eq!(
        found(stored(), "SELECT 1 FROM vc WHERE c = 0.3"),
        [format!(
            "The statement uses `c = 0.3`, which compares the floating-point value `c` by exact equality, {STORED}."
        )]
    );
}

#[test]
fn schema_objects_are_read() {
    let database = parse(&format!(
        "{SCHEMA}
        CREATE VIEW v AS SELECT id FROM m WHERE d * 3 = 0.3;
        CREATE TABLE c (x DOUBLE PRECISION CHECK (x / 2 <> 0.5));
        CREATE FUNCTION f(p DOUBLE PRECISION) RETURNS BIGINT LANGUAGE sql
            RETURN (SELECT count(*) FROM m WHERE d = p);"
    ));
    assert_eq!(
        messages(computed().diagnostics(&database)),
        [
            format!(
                "View 'v' uses `d * 3 = 0.3`, which compares the computed floating-point value `d * 3` by exact equality, {COMPUTED}."
            ),
            format!(
                "Check `x / 2 <> 0.5` on 'c' uses `x / 2 <> 0.5`, which compares the computed floating-point value `x / 2` by exact equality, {COMPUTED}."
            ),
        ]
    );
    assert_eq!(
        messages(stored().diagnostics(&database)),
        [format!(
            "Function 'f(DOUBLE PRECISION)' uses `d = p`, which compares the floating-point value `d` by exact equality, {STORED}."
        )]
    );
}

const SQLITE_SCHEMA: &str =
    "CREATE TABLE m (id INTEGER PRIMARY KEY, d REAL, n NUMERIC, i INTEGER);";

/// Messages of the findings `constrainer` raises in a SQLite view
/// selecting `sql` over `SQLITE_SCHEMA`.
fn sqlite_messages(constrainer: &GenericConstrainer<ParserDB>, sql: &str) -> Vec<String> {
    let database = ParserDB::parse(
        &SQLiteDialect {},
        &format!("{SQLITE_SCHEMA} CREATE VIEW v AS {sql};"),
    )
    .unwrap();
    messages(constrainer.diagnostics(&database))
}

#[test]
fn sqlite_equalities_are_split_by_computed_values() {
    for (sql, found) in [
        (
            "SELECT id FROM m WHERE d * 3 = 0.3",
            "`d * 3 = 0.3`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE sqrt(d) IN (0.3, 0.6)",
            "`sqrt(d) IN (0.3, 0.6)`, which compares the computed floating-point value `sqrt(d)` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE CAST(i AS REAL) = 0.5",
            "`CAST(i AS REAL) = 0.5`, which compares the computed floating-point value `CAST(i AS REAL)` by exact equality",
        ),
        (
            "SELECT d / 3, count(*) FROM m GROUP BY d / 3",
            "`GROUP BY d / 3`, which groups rows by exact equality of the computed floating-point value `d / 3`",
        ),
        (
            "SELECT avg(d) = 0.7 FROM m",
            "`avg(d) = 0.7`, which compares the computed floating-point value `avg(d)` by exact equality",
        ),
        (
            "SELECT id FROM m GROUP BY id HAVING total(i) = 0.5",
            "`total(i) = 0.5`, which compares the computed floating-point value `total(i)` by exact equality",
        ),
        (
            "SELECT id FROM m WHERE i = d * 3",
            "`i = d * 3`, which compares the computed floating-point value `d * 3` by exact equality",
        ),
        (
            "SELECT 1 FROM (SELECT d * 3 AS t FROM m) AS s JOIN (SELECT d AS t FROM m) AS r USING (t)",
            "`JOIN (SELECT d AS t FROM m) AS r USING(t)`, which joins rows by exact equality of the computed floating-point value `t`",
        ),
    ] {
        assert_eq!(
            sqlite_messages(&computed(), sql),
            [format!("View 'v' uses {found}, {COMPUTED}.")],
            "{sql}"
        );
        assert_eq!(
            sqlite_messages(&stored(), sql),
            Vec::<String>::new(),
            "{sql}"
        );
    }
    for (sql, found) in [
        (
            "SELECT id FROM m WHERE d = 0.3",
            "`d = 0.3`, which compares the floating-point value `d` by exact equality",
        ),
        (
            "SELECT DISTINCT d FROM m",
            "`DISTINCT` over `d`, which removes duplicate rows by exact equality of the floating-point value `d`",
        ),
        (
            "SELECT id FROM m WHERE i = d",
            "`i = d`, which compares the floating-point value `d` by exact equality",
        ),
        (
            "SELECT 1 FROM m JOIN m AS o USING (d)",
            "`JOIN m AS o USING(d)`, which joins rows by exact equality of the floating-point value `d`",
        ),
    ] {
        assert_eq!(
            sqlite_messages(&stored(), sql),
            [format!("View 'v' uses {found}, {STORED}.")],
            "{sql}"
        );
        assert_eq!(
            sqlite_messages(&computed(), sql),
            Vec::<String>::new(),
            "{sql}"
        );
    }
    for sql in [
        "SELECT id FROM m WHERE d = 0",
        "SELECT id FROM m WHERE d * 3 < 0.3",
        "SELECT id FROM m WHERE i = 3",
        "SELECT 1 FROM m JOIN m AS o USING (i)",
    ] {
        assert_eq!(
            sqlite_messages(&computed(), sql),
            Vec::<String>::new(),
            "{sql}"
        );
        assert_eq!(
            sqlite_messages(&stored(), sql),
            Vec::<String>::new(),
            "{sql}"
        );
    }
}

#[test]
fn postgresql_output_ordinals_take_every_integer_spelling() {
    for position in ["0x1", "0X1", "0o1", "0b1", "0_1", "0x_1"] {
        let sql = format!("SELECT d * 3 AS t, count(*) FROM m GROUP BY {position}");
        assert_eq!(
            statement_messages(&computed(), &sql),
            [format!(
                "The statement uses `GROUP BY {position}`, which groups rows by exact equality of the computed floating-point value `d * 3`, {COMPUTED}."
            )],
            "{sql}"
        );
    }
}

#[test]
fn sqlite_output_ordinals_follow_its_spellings() {
    for position in [
        "+1",
        "-(-1)",
        "0_1",
        "1 COLLATE NOCASE",
        "(-(-1)) COLLATE BINARY",
    ] {
        let sql = format!("SELECT d / 3, count(*) FROM m GROUP BY {position}");
        assert_eq!(
            sqlite_messages(&computed(), &sql),
            [format!(
                "View 'v' uses `GROUP BY {position}`, which groups rows by exact equality of the computed floating-point value `d / 3`, {COMPUTED}."
            )],
            "{sql}"
        );
    }
    for constant in ["CAST(1 AS INTEGER)", "'a'", "-(-1 COLLATE NOCASE)"] {
        let sql = format!("SELECT d / 3, count(*) FROM m GROUP BY {constant}");
        assert_eq!(
            sqlite_messages(&computed(), &sql),
            Vec::<String>::new(),
            "{sql}"
        );
    }
}

/// Asserts that the statement `sql` raises the findings `computed_found`
/// of `computed_float_equality` and `stored_found` of `float_equality`.
fn assert_split(sql: &str, computed_found: &[&str], stored_found: &[&str]) {
    let expected = |found: &[&str], problem: &str| {
        found
            .iter()
            .map(|found| format!("The statement uses {found}, {problem}."))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        statement_messages(&computed(), sql),
        expected(computed_found, COMPUTED),
        "{sql}"
    );
    assert_eq!(
        statement_messages(&stored(), sql),
        expected(stored_found, STORED),
        "{sql}"
    );
}

#[test]
fn joins_merging_floating_point_columns_compare_them() {
    assert_split(
        "SELECT 1 FROM m JOIN m AS o USING (d)",
        &[],
        &[
            "`JOIN m AS o USING(d)`, which joins rows by exact equality of the floating-point value `d`",
        ],
    );
    assert_split(
        "SELECT 1 FROM m NATURAL JOIN m AS o",
        &[],
        &[
            "`NATURAL JOIN m AS o`, which joins rows by exact equality of the floating-point value `r`",
            "`NATURAL JOIN m AS o`, which joins rows by exact equality of the floating-point value `d`",
        ],
    );
    assert_split(
        "SELECT 1 FROM (SELECT d * 3 AS t FROM m) AS s JOIN (SELECT d AS t FROM m) AS r USING (t)",
        &[
            "`JOIN (SELECT d AS t FROM m) AS r USING(t)`, which joins rows by exact equality of the computed floating-point value `t`",
        ],
        &[],
    );
    assert_split(
        "SELECT 1 FROM m NATURAL JOIN (SELECT id, d / 3 AS d FROM m) AS s",
        &[
            "`NATURAL JOIN (SELECT id, d / 3 AS d FROM m) AS s`, which joins rows by exact equality of the computed floating-point value `d`",
        ],
        &[],
    );
    assert_split(
        "SELECT 1 FROM (SELECT d * 3 AS t FROM m) AS s JOIN ((SELECT d AS t FROM m) AS r JOIN (SELECT d AS t FROM m) AS q USING (t)) USING (t)",
        &[
            "`JOIN ((SELECT d AS t FROM m) AS r JOIN (SELECT d AS t FROM m) AS q USING(t)) USING(t)`, which joins rows by exact equality of the computed floating-point value `t`",
        ],
        &[
            "`JOIN (SELECT d AS t FROM m) AS q USING(t)`, which joins rows by exact equality of the floating-point value `t`",
        ],
    );
    assert_split(
        "SELECT DISTINCT t FROM (SELECT d * 3 AS t FROM m) AS s JOIN (SELECT 0.5::FLOAT8 AS t) AS r USING (t)",
        &[
            "`JOIN (SELECT 0.5::FLOAT8 AS t) AS r USING(t)`, which joins rows by exact equality of the computed floating-point value `t`",
            "`DISTINCT` over `t`, which removes duplicate rows by exact equality of the computed floating-point value `t`",
        ],
        &[],
    );
    assert_split(
        "SELECT 1 FROM (SELECT d * 3 AS t FROM m) AS s JOIN (SELECT 0 AS t) AS r USING (t)",
        &[
            "`JOIN (SELECT 0 AS t) AS r USING(t)`, which joins rows by exact equality of the computed floating-point value `t`",
        ],
        &[],
    );
    for sql in [
        "SELECT 1 FROM m JOIN m AS o USING (id, n, i)",
        "SELECT 1 FROM m JOIN (SELECT 0 AS d) AS z USING (d)",
        "SELECT 1 FROM (SELECT d * 3 AS t FROM m) AS s JOIN (SELECT 'NaN'::FLOAT8 AS t) AS r USING (t)",
        "SELECT 1 FROM m CROSS JOIN m AS o",
    ] {
        assert_split(sql, &[], &[]);
    }
}

#[test]
fn a_lookup_error_is_reported_and_stops_the_statement() {
    for rule in [computed(), stored()] {
        for sql in [
            "SELECT 1 FROM m, m AS n WHERE d * 3 = 0.3",
            "SELECT count(*) FROM m, m AS n GROUP BY d",
            "SELECT d FROM m UNION SELECT d * 3 FROM m, m AS n",
        ] {
            let diagnostics = rule.statement_diagnostics(&parse(SCHEMA), &statement(sql));
            assert!(
                matches!(diagnostics.as_slice(), [Error::Lookup(_)]),
                "{sql}: {diagnostics:?}"
            );
        }
    }
}

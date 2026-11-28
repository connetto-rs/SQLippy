//! Membership tests in the rows of a set-returning call spelled other than
//! `IN (SELECT * FROM f())`. Measured on PostgreSQL 18: `id IN (SELECT
//! ids(owner))` and `id IN (SELECT * FROM ids(owner))` kept the same rows, and
//! `(role, id) IN (SELECT p.permission, p.resource_id FROM pairs(owner) AS p)`
//! kept the rows `(id, role) IN (SELECT * FROM pairs(owner) AS p)` kept.

use crate::{common::parse, rule_findings::statement};
use sqlippy::prelude::*;

const SCHEMA: &str = "CREATE TABLE t (id INT, owner INT, role TEXT);
    CREATE FUNCTION pairs(u INT) RETURNS TABLE (resource_id INT, permission TEXT) LANGUAGE sql
      AS $$ SELECT 1, 'viewer' $$;
    CREATE FUNCTION ids(u INT) RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;
    CREATE FUNCTION one(u INT) RETURNS INT LANGUAGE sql AS $$ SELECT 1 $$;
    CREATE FUNCTION rows_of() RETURNS SETOF record LANGUAGE sql AS $$ SELECT 1, 'viewer' $$;";

const PROBLEM: &str = "a membership test in the rows of a set-returning call spelled other than as IN (SELECT * FROM the call)";

fn constrainer() -> GenericConstrainer<ParserDB> {
    SetCallSpelling::default().into()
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
fn a_call_in_the_select_list_is_reported_with_the_standard_form() {
    for (written, standard) in [
        (
            "id IN (SELECT ids(owner))",
            "id IN (SELECT * FROM ids(owner))",
        ),
        (
            "id NOT IN (SELECT ids(owner))",
            "id NOT IN (SELECT * FROM ids(owner))",
        ),
        (
            "id IN (SELECT ids(owner) AS i)",
            "id IN (SELECT * FROM ids(owner))",
        ),
    ] {
        assert_eq!(
            statement_messages(&format!("SELECT id FROM t WHERE {written}")),
            [format!(
                "The statement uses `{written}` in place of `{standard}`, {PROBLEM}."
            )],
        );
    }
}

#[test]
fn a_projected_list_of_every_returned_column_is_reported() {
    for (written, standard) in [
        (
            "(id, role) IN (SELECT p.resource_id, p.permission FROM pairs(owner) AS p)",
            "(id, role) IN (SELECT * FROM pairs(owner) AS p)",
        ),
        (
            "(id, role) IN (SELECT resource_id, permission FROM pairs(owner))",
            "(id, role) IN (SELECT * FROM pairs(owner))",
        ),
        (
            "(id, role) IN (SELECT pairs.resource_id, pairs.permission FROM pairs(owner))",
            "(id, role) IN (SELECT * FROM pairs(owner))",
        ),
        (
            "id IN (SELECT i FROM ids(owner) AS i)",
            "id IN (SELECT * FROM ids(owner) AS i)",
        ),
        (
            "(id, role) IN (SELECT p.x, p.y FROM pairs(owner) AS p (x, y))",
            "(id, role) IN (SELECT * FROM pairs(owner) AS p (x, y))",
        ),
    ] {
        assert_eq!(
            statement_messages(&format!("SELECT id FROM t WHERE {written}")),
            [format!(
                "The statement uses `{written}` in place of `{standard}`, {PROBLEM}."
            )],
        );
    }
}

#[test]
fn a_reordered_list_is_reported_with_the_tested_row_reordered() {
    let written = "(role, id) NOT IN (SELECT p.permission, p.resource_id FROM pairs(owner) AS p)";
    assert_eq!(
        statement_messages(&format!("SELECT id FROM t WHERE {written}")),
        [format!(
            "The statement uses `{written}` in place of `(id, role) NOT IN (SELECT * FROM pairs(owner) AS p)`, {PROBLEM}."
        )],
    );
}

#[test]
fn a_projected_subset_names_the_untested_columns() {
    let written = "id IN (SELECT p.resource_id FROM pairs(owner) AS p)";
    assert_eq!(
        statement_messages(&format!("SELECT id FROM t WHERE {written}")),
        [format!(
            "The statement uses `{written}`, which leaves `permission` of the columns of `pairs(owner) AS p` untested, {PROBLEM}."
        )],
    );
}

#[test]
fn the_standard_form_and_other_subqueries_are_not_reported() {
    for condition in [
        "id IN (SELECT * FROM ids(owner))",
        "(id, role) IN (SELECT * FROM pairs(owner) AS p)",
        "id IN (SELECT one(owner))",
        "id IN (SELECT id FROM t)",
        "id IN (SELECT p.resource_id + 1 FROM pairs(owner) AS p)",
        "id IN (SELECT CAST(p.resource_id AS BIGINT) FROM pairs(owner) AS p)",
        "id IN (SELECT abs(p.resource_id) FROM pairs(owner) AS p)",
        "id IN (SELECT p.resource_id FROM pairs(owner) AS p WHERE p.permission = 'viewer')",
        "id IN (SELECT DISTINCT p.resource_id FROM pairs(owner) AS p)",
        "id IN (SELECT p.resource_id FROM pairs(owner) AS p LIMIT 1)",
        "id IN (SELECT p.resource_id FROM pairs(owner) AS p ORDER BY 1)",
        "id IN (SELECT p.resource_id FROM pairs(owner) AS p, t AS u)",
        "id IN (SELECT p.resource_id FROM pairs(owner) AS p JOIN t AS u ON u.id = p.resource_id)",
        "(id, owner) IN (SELECT p.resource_id, p.resource_id FROM pairs(owner) AS p)",
        "id IN (SELECT ids(owner) FROM t)",
        "id IN (SELECT ids(owner) LIMIT 1)",
        "id IN (SELECT count(*) FROM ids(owner))",
        "id IN (SELECT ids FROM ids(owner) WITH ORDINALITY)",
        "id IN (SELECT ids(owner) UNION SELECT 1)",
        "id IN (SELECT missing(owner))",
        "id IN (SELECT m.a FROM missing(owner) AS m)",
        "(id, role) IN (SELECT p.resource_id FROM pairs(owner) AS p)",
        "id IN (SELECT ids(DISTINCT owner))",
        "id IN (SELECT ids(owner) OVER ())",
        "id IN (SELECT r.a FROM rows_of() AS r)",
    ] {
        assert_eq!(
            statement_messages(&format!("SELECT id FROM t WHERE {condition}")),
            Vec::<String>::new(),
            "{condition}"
        );
    }
}

#[test]
fn spellings_are_reported_wherever_the_schema_writes_them() {
    assert_eq!(
        schema_messages(
            "CREATE VIEW v AS SELECT id FROM t WHERE id IN (SELECT ids(owner));
             CREATE MATERIALIZED VIEW mv AS SELECT id FROM t WHERE id IN (SELECT ids(owner));
             CREATE POLICY p ON t USING (id IN (SELECT ids(owner)));
             CREATE FUNCTION f() RETURNS SETOF INT LANGUAGE sql
               AS $$ SELECT id FROM t WHERE id IN (SELECT ids(owner)) $$;
             CREATE FUNCTION g(y INT) RETURNS BOOLEAN LANGUAGE sql RETURN y IN (SELECT ids(y));
             CREATE FUNCTION h(y INT) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
             BEGIN
               RETURN y IN (SELECT ids(y));
             END $$;"
        ),
        [
            format!(
                "View 'v' uses `id IN (SELECT ids(owner))` in place of `id IN (SELECT * FROM ids(owner))`, {PROBLEM}."
            ),
            format!(
                "Materialized view 'mv' uses `id IN (SELECT ids(owner))` in place of `id IN (SELECT * FROM ids(owner))`, {PROBLEM}."
            ),
            format!(
                "Policy 'p' on 't' uses `id IN (SELECT ids(owner))` in place of `id IN (SELECT * FROM ids(owner))` in its USING clause, {PROBLEM}."
            ),
            format!(
                "Function 'f()' uses `id IN (SELECT ids(owner))` in place of `id IN (SELECT * FROM ids(owner))`, {PROBLEM}."
            ),
            format!(
                "Function 'g(INT)' uses `y IN (SELECT ids(y))` in place of `y IN (SELECT * FROM ids(y))`, {PROBLEM}."
            ),
            format!(
                "Function 'h(INT)' uses `y IN (SELECT ids(y))` in place of `y IN (SELECT * FROM ids(y))`, {PROBLEM}."
            ),
        ]
    );
}

#[test]
fn a_name_no_function_can_have_fails_the_lookup() {
    let found = constrainer().statement_diagnostics(
        &parse(SCHEMA),
        &statement("SELECT id FROM t WHERE id IN (SELECT a.b.c.d(owner))"),
    );
    assert!(matches!(found.as_slice(), [Error::Lookup(_)]));
}

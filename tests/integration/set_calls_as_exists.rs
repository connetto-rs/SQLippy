//! `EXISTS` checks over the rows of a set-returning call. Measured on
//! PostgreSQL 18: `EXISTS (SELECT 1 FROM pairs(owner) AS p WHERE
//! p.resource_id = t.id AND p.permission = 'viewer')` kept the rows `(t.id,
//! 'viewer') IN (SELECT * FROM pairs(owner) AS p)` kept, outer rows holding
//! `NULL` and calls returning `NULL` among them.

use crate::{common::parse, rule_findings::statement};
use sqlippy::prelude::*;

const SCHEMA: &str = "CREATE TABLE t (id INT, owner INT, role TEXT);
    CREATE TABLE u (id INT, role TEXT);
    CREATE FUNCTION pairs(u INT) RETURNS TABLE (resource_id INT, permission TEXT) LANGUAGE sql
      AS $$ SELECT 1, 'viewer' $$;
    CREATE FUNCTION ids(u INT) RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;
    CREATE FUNCTION one(u INT) RETURNS INT LANGUAGE sql AS $$ SELECT 1 $$;";

const PROBLEM: &str = "an existence check spelling membership in the rows of a set-returning call";

fn constrainer() -> GenericConstrainer<ParserDB> {
    SetCallAsExists::default().into()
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
fn a_check_matching_every_returned_column_is_reported_with_the_row_test() {
    for (written, standard) in [
        (
            "EXISTS (SELECT 1 FROM pairs(owner) AS p WHERE p.resource_id = t.id AND p.permission = 'viewer')",
            "(t.id, 'viewer') IN (SELECT * FROM pairs(owner) AS p)",
        ),
        (
            "EXISTS (SELECT 1 FROM pairs(owner) AS p WHERE (p.resource_id, p.permission) = (t.id, 'viewer'))",
            "(t.id, 'viewer') IN (SELECT * FROM pairs(owner) AS p)",
        ),
        (
            "EXISTS (SELECT * FROM pairs(owner) AS p WHERE 'viewer' = permission AND (t.id = p.resource_id))",
            "(t.id, 'viewer') IN (SELECT * FROM pairs(owner) AS p)",
        ),
        (
            "EXISTS (SELECT 1 FROM pairs(owner) WHERE resource_id = id AND permission = role)",
            "(id, role) IN (SELECT * FROM pairs(owner))",
        ),
        (
            "EXISTS (SELECT 1 FROM ids(owner) WHERE ids = id)",
            "id IN (SELECT * FROM ids(owner))",
        ),
        (
            "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = t.id)",
            "t.id IN (SELECT * FROM ids(owner) AS i)",
        ),
        (
            "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = 1::INT)",
            "1::INT IN (SELECT * FROM ids(owner) AS i)",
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
fn a_check_matching_some_returned_columns_names_the_unmatched_ones() {
    let written = "EXISTS (SELECT 1 FROM pairs(owner) AS p WHERE p.resource_id = t.id)";
    assert_eq!(
        statement_messages(&format!("SELECT id FROM t WHERE {written}")),
        [format!(
            "The statement uses `{written}`, which leaves `permission` of the columns of `pairs(owner) AS p` unmatched, {PROBLEM}."
        )],
    );
}

#[test]
fn other_checks_are_not_reported() {
    for condition in [
        "NOT EXISTS (SELECT 1 FROM pairs(owner) AS p WHERE p.resource_id = t.id AND p.permission = 'viewer')",
        "NOT (EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = t.id))",
        "EXISTS (SELECT 1 FROM u WHERE u.id = t.id AND u.role = t.role)",
        "EXISTS (SELECT 1 FROM ids(owner) AS i)",
        "EXISTS (SELECT 1 FROM one(owner) AS o WHERE o = t.id)",
        "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = t.id AND t.role = 'viewer')",
        "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = t.id OR i = t.owner)",
        "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i > t.id)",
        "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = abs(t.id))",
        "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = NULL)",
        "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = t.id AND i = t.owner)",
        "EXISTS (SELECT 1 FROM pairs(owner) AS p WHERE p.resource_id = p.permission)",
        "EXISTS (SELECT 1 FROM pairs(owner) AS p WHERE p = t.id)",
        "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = t.id LIMIT 1)",
        "EXISTS (SELECT 1 FROM ids(owner) AS i, u WHERE i = u.id)",
        "EXISTS (SELECT 1 FROM ids(owner) AS i JOIN u ON u.id = i WHERE i = t.id)",
        "EXISTS (SELECT count(*) FROM ids(owner) AS i WHERE i = t.id)",
        "EXISTS (SELECT 1 FROM ids(owner) WITH ORDINALITY AS i WHERE i.ids = t.id)",
        "EXISTS (SELECT 1 FROM missing(owner) AS m WHERE m = t.id)",
    ] {
        assert_eq!(
            statement_messages(&format!("SELECT id FROM t WHERE {condition}")),
            Vec::<String>::new(),
            "{condition}"
        );
    }
}

#[test]
fn checks_are_reported_wherever_the_schema_writes_them() {
    let check = "EXISTS (SELECT 1 FROM ids(owner) AS i WHERE i = t.id)";
    let standard = "t.id IN (SELECT * FROM ids(owner) AS i)";
    let in_body = "EXISTS (SELECT 1 FROM ids(y) AS i WHERE i = y)";
    let body_standard = "y IN (SELECT * FROM ids(y) AS i)";
    assert_eq!(
        schema_messages(&format!(
            "CREATE VIEW v AS SELECT id FROM t WHERE {check};
             CREATE MATERIALIZED VIEW mv AS SELECT id FROM t WHERE {check};
             CREATE POLICY p ON t USING ({check});
             CREATE FUNCTION f() RETURNS SETOF INT LANGUAGE sql
               AS $$ SELECT id FROM t WHERE {check} $$;
             CREATE FUNCTION g(y INT) RETURNS BOOLEAN LANGUAGE sql RETURN {in_body};
             CREATE FUNCTION h(y INT) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
             BEGIN
               RETURN {in_body};
             END $$;"
        )),
        [
            format!("View 'v' uses `{check}` in place of `{standard}`, {PROBLEM}."),
            format!("Materialized view 'mv' uses `{check}` in place of `{standard}`, {PROBLEM}."),
            format!(
                "Policy 'p' on 't' uses `{check}` in place of `{standard}` in its USING clause, {PROBLEM}."
            ),
            format!("Function 'f()' uses `{check}` in place of `{standard}`, {PROBLEM}."),
            format!("Function 'g(INT)' uses `{in_body}` in place of `{body_standard}`, {PROBLEM}."),
            format!("Function 'h(INT)' uses `{in_body}` in place of `{body_standard}`, {PROBLEM}."),
        ]
    );
}

#[test]
fn a_name_no_function_can_have_fails_the_lookup() {
    let found = constrainer().statement_diagnostics(
        &parse(SCHEMA),
        &statement(
            "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM a.b.c.d(owner) AS m WHERE m = t.id)",
        ),
    );
    assert!(matches!(found.as_slice(), [Error::Lookup(_)]));
}

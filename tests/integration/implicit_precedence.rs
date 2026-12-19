//! Explicit grouping of mixed operators.

use crate::{common::parse, rule_findings::statement};
use sqlippy::prelude::*;
use sqlparser::dialect::SQLiteDialect;

const SCHEMA: &str = "CREATE TABLE t (a INT, b INT, c INT, x INT, y INT, ts TIMESTAMP);";

/// Returns the messages for a query filtering on `expression`.
fn messages(expression: &str) -> Vec<String> {
    let constrainer: GenericConstrainer<ParserDB> = ImplicitPrecedence::default().into();
    let query = format!("SELECT a FROM t WHERE {expression}");
    constrainer
        .statement_diagnostics(&parse(SCHEMA), &statement(&query))
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.message().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect()
}

/// Mixed operators require grouping in statements.
#[test]
fn mixed_operators_are_reported_in_statements() {
    for expression in [
        "a AND b OR c",
        "a OR b AND c",
        "NOT a = b",
        "'a' || 1 + 2",
        "a::TEXT || b::TEXT = c::TEXT",
        "x::JSONB ->> 'k' = y::TEXT",
        "x::JSONB ->> 'k' + 1",
        "a & b + c",
        "a & b | c",
        "a = b = TRUE",
        "a < b = TRUE",
        "a IS NULL = TRUE",
        "-a ^ b",
        "ts AT TIME ZONE 'UTC' = x::TIMESTAMP",
        "a + b || c::TEXT",
        "a BETWEEN b & c AND x",
        "a::TEXT || b::TEXT IN (c::TEXT)",
        "a::TEXT || b::TEXT LIKE 'x'",
        "a % b * c",
        "a * b % c",
        "a::TEXT || b::TEXT IS JSON",
        "a::TEXT || b::TEXT IS NOT JSON",
        "a::TEXT || b::TEXT IS NORMALIZED",
        "a::TEXT || b::TEXT IS NOT NFC NORMALIZED",
    ] {
        assert!(!messages(expression).is_empty(), "{expression}");
    }
}

/// Exempt operator layers and syntactic delimiters need no grouping.
#[test]
fn exempt_layers_and_delimiters_are_accepted() {
    for expression in [
        "a AND b AND c",
        "a::TEXT || b::TEXT || c::TEXT",
        "a + b - c",
        "a * b / c",
        "a + b * c",
        "a * b + c",
        "-a + +b",
        "a * -b",
        "-a = +b",
        "a + b > c * x",
        "a = b AND b < c",
        "a IS NULL OR b IS NOT NULL",
        "NOT a AND b",
        "a OR NOT b",
        "(a AND b) OR c",
        "NOT (a = b)",
        "(a::TEXT || b::TEXT) = c::TEXT",
        "(x::JSONB ->> 'k')::INT + 1",
        "a & (b + c)",
        "(-a) ^ b",
        "x::JSONB -> 'a' ->> 'b'",
        "x::JSONB #> '{a}' #>> '{b}'",
        "x::JSONB -> 'a' #>> '{b}'",
        "a + b IS NULL",
        "a + b IS NOT TRUE",
        "a + b IS FALSE",
        "a + b IS NOT FALSE",
        "a + b IS UNKNOWN",
        "a + b IS NOT UNKNOWN",
        "a + b IS TRUE",
        "a + b IS NOT NULL",
        "a + b IS DISTINCT FROM c",
        "a + b IS NOT DISTINCT FROM c",
        "a + b NOT BETWEEN c - x AND y * 2",
        "a::TEXT NOT IN (c::TEXT || x::TEXT)",
        "a + b NOT IN (c & x, y & 1)",
        "a + b = ANY(ARRAY[c])",
        "a + b > ALL(ARRAY[c])",
        "LENGTH(a::TEXT || b::TEXT) + x",
        "CASE WHEN a = b THEN c | x ELSE y END + 1",
        "ARRAY[a | b, c & x]",
        "(SELECT a | b FROM t) + 1",
        "a::INT + b",
        "CAST(a AS INT) + b",
        "a::TEXT COLLATE \"C\" || b::TEXT",
    ] {
        assert!(messages(expression).is_empty(), "{expression}");
    }
}

/// The suggested grouping preserves the parsed expression.
#[test]
fn finding_names_both_operators_and_explicit_grouping() {
    let found = messages("a AND b OR c");
    assert_eq!(found.len(), 1);
    for fragment in ["`a AND b OR c`", "`AND`", "`OR`", "`(a AND b) OR c`"] {
        assert!(found[0].contains(fragment), "{found:?}");
    }
}

/// Every ungrouped operand of one operator is parenthesized in one suggestion.
#[test]
fn one_finding_groups_every_operand() {
    let found = messages("a AND b OR c AND x");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("`(a AND b) OR (c AND x)`"), "{found:?}");
}

/// Text function bodies are read, and the sites a catalog prints are not.
#[test]
fn text_bodies_are_read_and_printed_sites_are_not() {
    let constrainer: GenericConstrainer<ParserDB> = ImplicitPrecedence::default().into();
    let database = parse(&format!(
        "{SCHEMA}
        CREATE MATERIALIZED VIEW mv AS SELECT a & b + c FROM t;
        CREATE POLICY p ON t USING (a AND b OR c);
        ALTER TABLE t ADD CONSTRAINT checked CHECK (a AND b OR c);
        CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS $$ SELECT a & b + c FROM t $$;
        CREATE FUNCTION g(a INT, b INT, c INT) RETURNS INT LANGUAGE plpgsql AS $$
        BEGIN RETURN a & b + c; END $$;"
    ));
    assert_eq!(constrainer.diagnostics(&database).len(), 2);
}

/// SQLite pattern operators and binary `IS` share the comparison exemptions.
#[test]
fn sqlite_pattern_operators_follow_comparison_layers() {
    let constrainer: GenericConstrainer<ParserDB> = ImplicitPrecedence::default().into();
    let database = ParserDB::parse(&SQLiteDialect {}, SCHEMA).unwrap();
    for comparison in [
        "GLOB",
        "IS",
        "IS NOT",
        "MATCH",
        "REGEXP",
        "NOT REGEXP",
        "NOT LIKE",
        "ILIKE",
        "SIMILAR TO",
    ] {
        for (expression, expected) in [
            (format!("a + b {comparison} 'x'"), 0),
            (format!("a {comparison} 'x' AND b = c"), 0),
            (format!("a || b {comparison} 'x'"), 1),
            (format!("a {comparison} b = c"), 1),
        ] {
            let query = format!("SELECT a FROM t WHERE {expression}");
            let statements =
                sqlparser::parser::Parser::parse_sql(&SQLiteDialect {}, &query).unwrap();
            assert_eq!(
                constrainer
                    .statement_diagnostics(&database, &statements[0])
                    .len(),
                expected,
                "{expression}"
            );
        }
    }
}

/// A live catalog hands back views, policies, checks and bound bodies as the
/// server prints them, so only the text body is read.
#[test]
fn a_live_catalog_is_read_in_its_text_bodies_alone() {
    use pg_diesel::PgDieselDatabase;

    let (_container, database) = crate::live_catalog::catalog(
        "public",
        "CREATE TABLE t (a BOOL, b BOOL, c BOOL, CHECK (a AND b OR c));
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY p ON t USING (a AND b OR c);
         CREATE VIEW v AS SELECT a AND b OR c FROM t;
         CREATE FUNCTION bound(a BOOL, b BOOL, c BOOL) RETURNS BOOL LANGUAGE sql
           RETURN a AND b OR c;
         CREATE FUNCTION text(a BOOL, b BOOL, c BOOL) RETURNS BOOL LANGUAGE sql
           AS $$ SELECT a AND b OR c $$;",
    );
    let constrainer: GenericConstrainer<PgDieselDatabase> = ImplicitPrecedence::default().into();
    let found: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect();
    assert_eq!(found, ["text(boolean, boolean, boolean)"]);
}

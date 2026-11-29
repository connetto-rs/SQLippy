//! Comparisons of PostgreSQL geometric values that rank shapes by one
//! measure, and the equality operators that use a fixed tolerance.

use crate::{common::parse, rule_findings::statement};
use sqlippy::prelude::*;

const SCHEMA: &str = "CREATE DOMAIN area_box AS BOX;
CREATE TABLE m (
    id INT PRIMARY KEY, b BOX, c CIRCLE, p PATH, l LSEG, ln LINE, pt POINT, pg POLYGON,
    framed area_box
);";

/// Messages of the findings `rule` raises on the statement `sql`.
fn statement_messages(rule: impl Into<GenericConstrainer<ParserDB>>, sql: &str) -> Vec<String> {
    messages(
        rule.into()
            .statement_diagnostics(&parse(SCHEMA), &statement(sql)),
    )
}

/// Messages of the findings `rule` raises on the schema `sql` declares after
/// `SCHEMA`.
fn schema_messages(rule: impl Into<GenericConstrainer<ParserDB>>, sql: &str) -> Vec<String> {
    messages(rule.into().diagnostics(&parse(&format!("{SCHEMA} {sql}"))))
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
fn comparisons_by_a_measure_are_reported() {
    for (condition, found) in [
        (
            "b = box '(1,1),(0,0)'",
            "`b = box '(1,1),(0,0)'`, whose `box = box` compares areas",
        ),
        (
            "b < box '(1,1),(0,0)'",
            "`b < box '(1,1),(0,0)'`, whose `box < box` compares areas",
        ),
        (
            "c > circle '<(0,0),1>'",
            "`c > circle '<(0,0),1>'`, whose `circle > circle` compares areas",
        ),
        (
            "c <> circle '<(0,0),1>'",
            "`c <> circle '<(0,0),1>'`, whose `circle <> circle` compares areas",
        ),
        (
            "p = path '[(0,0),(1,1)]'",
            "`p = path '[(0,0),(1,1)]'`, whose `path = path` compares point counts",
        ),
        (
            "l <= lseg '[(0,0),(1,1)]'",
            "`l <= lseg '[(0,0),(1,1)]'`, whose `lseg <= lseg` compares lengths",
        ),
        (
            "b = '(1,1),(0,0)'",
            "`b = '(1,1),(0,0)'`, whose `box = box` compares areas",
        ),
        (
            "framed = b",
            "`framed = b`, whose `box = box` compares areas",
        ),
        (
            "b IN (box '(1,1),(0,0)', box '(2,2),(0,0)')",
            "`b IN (box '(1,1),(0,0)', box '(2,2),(0,0)')`, whose `box = box` compares areas",
        ),
        (
            "b IS DISTINCT FROM box '(1,1),(0,0)'",
            "`b IS DISTINCT FROM box '(1,1),(0,0)'`, whose `box = box` compares areas",
        ),
        (
            "b = ANY (ARRAY[box '(1,1),(0,0)'])",
            "`b = ANY(ARRAY[box '(1,1),(0,0)'])`, whose `box = box` compares areas",
        ),
        (
            "b BETWEEN box '(1,1),(0,0)' AND box '(2,2),(0,0)'",
            "`b BETWEEN box '(1,1),(0,0)' AND box '(2,2),(0,0)'`, whose `box >= box` compares areas",
        ),
        (
            "CASE b WHEN box '(1,1),(0,0)' THEN true END",
            "`CASE b WHEN box '(1,1),(0,0)' THEN true END`, whose `box = box` compares areas",
        ),
        (
            "NULLIF(b, box '(1,1),(0,0)') IS NULL",
            "`NULLIF(b, box '(1,1),(0,0)')`, whose `box = box` compares areas",
        ),
    ] {
        assert_eq!(
            statement_messages(
                GeometricMeasureComparison::default(),
                &format!("SELECT id FROM m WHERE {condition}"),
            ),
            [format!(
                "The statement uses {found}, so two different shapes of the same size compare equal and ordering ranks shapes by size."
            )],
            "{condition}"
        );
    }
}

#[test]
fn explicit_measures_and_other_types_are_not_reported_as_measures() {
    for condition in [
        "area(b) = area(box '(1,1),(0,0)')",
        "length(l) < length(lseg '[(0,0),(1,1)]')",
        "npoints(p) = 2",
        "b ~= box '(1,1),(0,0)'",
        "l = lseg '[(0,0),(1,1)]'",
        "pt ~= point '(0,0)'",
        "b && box '(1,1),(0,0)'",
        "id = 1",
    ] {
        assert_eq!(
            statement_messages(
                GeometricMeasureComparison::default(),
                &format!("SELECT id FROM m WHERE {condition}"),
            ),
            Vec::<String>::new(),
            "{condition}"
        );
    }
}

#[test]
fn fuzzy_equality_is_reported() {
    for (condition, found) in [
        (
            "pt ~= point '(0,0)'",
            "`pt ~= point '(0,0)'`, whose `point ~= point`",
        ),
        (
            "pt <> point(0, 0)",
            "`pt <> point(0, 0)`, whose `point <> point`",
        ),
        (
            "b ~= box '(1,1),(0,0)'",
            "`b ~= box '(1,1),(0,0)'`, whose `box ~= box`",
        ),
        (
            "c ~= circle '<(0,0),1>'",
            "`c ~= circle '<(0,0),1>'`, whose `circle ~= circle`",
        ),
        (
            "pg ~= polygon '((0,0),(1,1),(1,0))'",
            "`pg ~= polygon '((0,0),(1,1),(1,0))'`, whose `polygon ~= polygon`",
        ),
        (
            "l = lseg '[(0,0),(1,1)]'",
            "`l = lseg '[(0,0),(1,1)]'`, whose `lseg = lseg`",
        ),
        (
            "l <> lseg '[(0,0),(1,1)]'",
            "`l <> lseg '[(0,0),(1,1)]'`, whose `lseg <> lseg`",
        ),
        (
            "ln = line '{1,-1,0}'",
            "`ln = line '{1,-1,0}'`, whose `line = line`",
        ),
        (
            "l IN (lseg '[(0,0),(1,1)]')",
            "`l IN (lseg '[(0,0),(1,1)]')`, whose `lseg = lseg`",
        ),
    ] {
        assert_eq!(
            statement_messages(
                FuzzyGeometricEquality::default(),
                &format!("SELECT id FROM m WHERE {condition}"),
            ),
            [format!(
                "The statement uses {found} compares within a fixed tolerance of 1e-6, so the tolerance ignores the scale of the values and equality is not transitive."
            )],
            "{condition}"
        );
    }
}

#[test]
fn distances_and_measures_are_not_reported_as_fuzzy() {
    for condition in [
        "pt <-> point '(0,0)' < 0.001",
        "b = box '(1,1),(0,0)'",
        "area(b) = 1",
        "id = 1",
    ] {
        assert_eq!(
            statement_messages(
                FuzzyGeometricEquality::default(),
                &format!("SELECT id FROM m WHERE {condition}"),
            ),
            Vec::<String>::new(),
            "{condition}"
        );
    }
}

#[test]
fn schema_sites_are_reported() {
    assert_eq!(
        schema_messages(
            GeometricMeasureComparison::default(),
            "CREATE VIEW same_size AS SELECT id FROM m WHERE b = box '(1,1),(0,0)';",
        ),
        [
            "View 'same_size' uses `b = box '(1,1),(0,0)'`, whose `box = box` compares areas, so two different shapes of the same size compare equal and ordering ranks shapes by size."
        ]
    );
    assert_eq!(
        schema_messages(
            FuzzyGeometricEquality::default(),
            "CREATE FUNCTION at_origin(target POINT) RETURNS BOOLEAN LANGUAGE sql IMMUTABLE RETURN target ~= point '(0,0)';",
        ),
        [
            "Function 'at_origin(POINT)' uses `target ~= point '(0,0)'`, whose `point ~= point` compares within a fixed tolerance of 1e-6, so the tolerance ignores the scale of the values and equality is not transitive."
        ]
    );
}

#[test]
fn only_the_catalog_operators_are_reported() {
    let database = parse(&format!(
        "{SCHEMA}
CREATE FUNCTION box_eq(left_box BOX, right_box BOX) RETURNS BOOLEAN LANGUAGE sql IMMUTABLE
    RETURN area(left_box) = area(right_box);
CREATE OPERATOR public.= (LEFTARG = BOX, RIGHTARG = BOX, FUNCTION = public.box_eq);"
    ));
    let constrainer: GenericConstrainer<ParserDB> = GeometricMeasureComparison::default().into();
    let count = |sql: &str| {
        constrainer
            .statement_diagnostics(&database, &statement(sql))
            .len()
    };
    assert_eq!(
        count("SELECT id FROM m WHERE b OPERATOR(pg_catalog.=) box '(1,1),(0,0)'"),
        1
    );
    assert_eq!(
        count("SELECT id FROM m WHERE b OPERATOR(public.=) box '(1,1),(0,0)'"),
        0
    );
}

#[test]
fn a_lookup_error_is_reported_and_stops_the_statement() {
    for rule in [
        GenericConstrainer::from(GeometricMeasureComparison::default()),
        GenericConstrainer::from(FuzzyGeometricEquality::default()),
    ] {
        let diagnostics = rule.statement_diagnostics(
            &parse(SCHEMA),
            &statement("SELECT 1 FROM m, m AS n WHERE b = box '(1,1),(0,0)'"),
        );
        assert!(
            matches!(diagnostics.as_slice(), [Error::Lookup(_)]),
            "{diagnostics:?}"
        );
    }
}

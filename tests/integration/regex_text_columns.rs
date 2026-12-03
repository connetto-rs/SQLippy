//! Text columns a check holds to a PostgreSQL regular expression. A `~`
//! match the empty string fails, or a `!~` non-match it passes, keeps the
//! empty string out of the column, so `empty_text_allowed` stays silent.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

/// Objects of every `empty_text_allowed` finding over `sql`, sorted.
fn raised(sql: &str) -> Vec<String> {
    let database = ParserDB::parse::<PostgreSqlDialect>(sql).expect("schema parses");
    let constrainer: GenericConstrainer<ParserDB> = EmptyTextAllowed::default().into();
    let mut objects: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected failure: {other}"),
        })
        .collect();
    objects.sort();
    objects
}

#[test]
fn a_match_the_empty_string_fails_rejects_it() {
    assert_eq!(
        raised(
            r"CREATE TABLE entries (
                table_name TEXT NOT NULL CHECK (table_name ~ '^[a-z_][a-z0-9_]*$'),
                code TEXT CHECK (code ~* '^(?:[[:alpha:]]|\d){2,}$'),
                tag VARCHAR(20) CHECK (tag::text ~ '[^]]')
            );
            CREATE TABLE endpoints (
                wake_url TEXT NOT NULL CHECK ((wake_url ~ '^https://[^[:space:]/?#]+') AND length(wake_url) <= 2048)
            );"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_non_match_the_empty_string_passes_rejects_it() {
    assert_eq!(
        raised(
            r"CREATE TABLE users (
                name TEXT CHECK (name !~ '^\s*$'),
                nick TEXT CHECK (nick !~* '^(|\Y)$')
            );"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_pattern_the_empty_string_may_match_leaves_the_column_open() {
    assert_eq!(
        raised(
            r"CREATE TABLE entries (
                starred TEXT CHECK (starred ~ '^[a-z]*$'),
                optional TEXT CHECK (optional ~ '^(?:[a-z]+)?$'),
                alternative TEXT CHECK (alternative ~ '^a$|^$'),
                bounded TEXT CHECK (bounded ~ '^x{0,3}$'),
                ahead TEXT CHECK (ahead ~ '^(?!a)'),
                negated TEXT CHECK (negated !~ '^a')
            );"
        ),
        [
            "entries.ahead",
            "entries.alternative",
            "entries.bounded",
            "entries.negated",
            "entries.optional",
            "entries.starred",
        ]
    );
}

#[test]
fn a_pattern_the_analysis_cannot_read_leaves_the_column_open() {
    assert_eq!(
        raised(
            r"CREATE TABLE entries (
                options TEXT CHECK (options ~ '(?x) a'),
                backreference TEXT CHECK (backreference ~ '(a*)\1'),
                unclosed TEXT CHECK (unclosed ~ '[a-z'),
                computed TEXT CHECK (computed ~ ('^' || 'a'))
            );"
        ),
        [
            "entries.backreference",
            "entries.computed",
            "entries.options",
            "entries.unclosed",
        ]
    );
}

#[test]
fn an_or_holds_only_when_every_arm_rejects_the_empty_string() {
    assert_eq!(
        raised(
            r"CREATE TABLE entries (
                both_arms TEXT CHECK (both_arms ~ '^a' OR both_arms ~ '^b'),
                one_arm TEXT CHECK (one_arm ~ '^a' OR one_arm ~ 'b*'),
                other_column TEXT CHECK (both_arms ~ '^a' AND other_column IS NOT NULL)
            );"
        ),
        ["entries.one_arm", "entries.other_column"]
    );
}

#[test]
fn an_unenforced_pattern_leaves_the_column_open() {
    assert_eq!(
        raised("CREATE TABLE entries (name TEXT CHECK (name ~ '^a') NOT ENFORCED);"),
        ["entries.name"]
    );
}

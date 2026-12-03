//! Text columns a check holds to a PostgreSQL regular expression. A `~`
//! match the empty string fails, or a `!~` non-match it passes, keeps the
//! empty string out of the column, so `empty_text_allowed` stays silent. A
//! `~` match against a pattern anchored at both ends whose longest match is
//! finite bounds the length of the column, so `unbounded_text_column` stays
//! silent. On a SQLite replica a call to the function the deployment declares
//! standing for `~` reads as that match.

use sqlippy::prelude::*;
use sqlparser::dialect::{Dialect, PostgreSqlDialect, SQLiteDialect};

/// Objects of every finding of `constrainer` over `sql`, parsed in dialect
/// `D`, sorted.
fn raised<D: Dialect + Default + 'static>(
    constrainer: &GenericConstrainer<ParserDB>,
    sql: &str,
) -> Vec<String> {
    let database = ParserDB::parse::<D>(sql).expect("schema parses");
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

/// Objects of every `empty_text_allowed` finding over `sql`, sorted.
fn empty_allowed(sql: &str) -> Vec<String> {
    raised::<PostgreSqlDialect>(&EmptyTextAllowed::default().into(), sql)
}

/// Objects of every `unbounded_text_column` finding over `sql`, sorted.
fn unbounded(sql: &str) -> Vec<String> {
    raised::<PostgreSqlDialect>(&UnboundedTextColumn::default().into(), sql)
}

/// Objects of every finding of `rule` over the SQLite replica `sql`, sorted,
/// under a deployment declaring `pg_regex_match` the function standing for
/// `~` when `declared` is set.
fn raised_on_replica(
    rule: impl Into<GenericConstrainer<ParserDB>>,
    declared: bool,
    sql: &str,
) -> Vec<String> {
    let mut constrainer = rule.into();
    if declared {
        constrainer.set_deployment(Deployment::default().with_regex_function("pg_regex_match"));
    }
    raised::<SQLiteDialect>(&constrainer, sql)
}

const REPLICA_REJECTING_EMPTY: &str = r"CREATE TABLE app_list_entries (
    table_name TEXT NOT NULL CHECK (pg_regex_match(table_name, '^[a-z_][a-z0-9_]*$') AND length(table_name) <= 63),
    name TEXT CHECK (NOT pg_regex_match(name, '^\s*$')),
    shouted TEXT CHECK (PG_REGEX_MATCH(shouted, '^a')),
    missing TEXT CHECK (missing IS NULL OR (pg_regex_match(missing, '^a')))
);";

#[test]
fn a_declared_function_reads_as_the_match_it_stands_for() {
    assert_eq!(
        raised_on_replica(EmptyTextAllowed::default(), true, REPLICA_REJECTING_EMPTY),
        Vec::<String>::new()
    );
    assert_eq!(
        raised_on_replica(EmptyTextAllowed::default(), false, REPLICA_REJECTING_EMPTY),
        [
            "app_list_entries.missing",
            "app_list_entries.name",
            "app_list_entries.shouted",
            "app_list_entries.table_name",
        ]
    );
}

#[test]
fn a_call_other_than_the_declared_match_leaves_the_column_open() {
    assert_eq!(
        raised_on_replica(
            EmptyTextAllowed::default(),
            true,
            r"CREATE TABLE entries (
                other_function TEXT CHECK (regexp_like(other_function, '^a')),
                swapped TEXT CHECK (pg_regex_match('^a', swapped)),
                negated TEXT CHECK (NOT pg_regex_match(negated, '^a')),
                extra TEXT CHECK (pg_regex_match(extra, '^a', 'i')),
                computed TEXT CHECK (pg_regex_match(computed, '^' || 'a'))
            );"
        ),
        [
            "entries.computed",
            "entries.extra",
            "entries.negated",
            "entries.other_function",
            "entries.swapped",
        ]
    );
}

#[test]
fn a_declared_function_match_bounds_the_column() {
    let replica = r"CREATE TABLE login_providers (
        provider TEXT NOT NULL CHECK (pg_regex_match(provider, '^[a-z][a-z0-9_]{0,62}$')),
        negated TEXT CHECK (NOT pg_regex_match(negated, '^[a-z]{0,8}$'))
    );";
    assert_eq!(
        raised_on_replica(UnboundedTextColumn::default(), true, replica),
        ["login_providers.negated"]
    );
    assert_eq!(
        raised_on_replica(UnboundedTextColumn::default(), false, replica),
        ["login_providers.negated", "login_providers.provider"]
    );
}

#[test]
fn a_match_the_empty_string_fails_rejects_it() {
    assert_eq!(
        empty_allowed(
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
        empty_allowed(
            r"CREATE TABLE users (
                name TEXT CHECK (name !~ '^\s*$'),
                nick TEXT CHECK (nick !~* '^(|\Y)$'),
                denied TEXT CHECK (NOT (denied ~ '^\s*$'))
            );"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_pattern_the_empty_string_may_match_leaves_the_column_open() {
    assert_eq!(
        empty_allowed(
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
        empty_allowed(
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
        empty_allowed(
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
        empty_allowed("CREATE TABLE entries (name TEXT CHECK (name ~ '^a') NOT ENFORCED);"),
        ["entries.name"]
    );
}

#[test]
fn an_anchored_pattern_with_a_finite_longest_match_bounds_the_column() {
    assert_eq!(
        unbounded(
            r"CREATE TABLE account_events (
                provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{0,62}$'),
                folded TEXT NOT NULL CHECK (folded ~* '^(ab|c){1,4}$'),
                branches TEXT CHECK (branches ~ '\Aa\Z|^(?:bc)?$'),
                directed TEXT CHECK (directed ~ '***:^\d{3}$'),
                missing TEXT CHECK (missing IS NULL OR missing ~ '^[0-9]{4}$'),
                joined TEXT CHECK (length(joined) > 0 AND joined ~ '^[a-z]{1,8}$')
            );
            CREATE TABLE providers (name TEXT PRIMARY KEY CHECK (name ~ '^[a-z]{1,8}$'));
            CREATE TABLE login_sessions (
                id INT PRIMARY KEY,
                provider TEXT NOT NULL REFERENCES providers (name)
            );"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_pattern_admitting_longer_strings_leaves_the_column_unbounded() {
    assert_eq!(
        unbounded(
            r"CREATE TABLE entries (
                open_end TEXT CHECK (open_end ~ '^[a-z]{1,8}'),
                open_start TEXT CHECK (open_start ~ '[a-z]{1,8}$'),
                starred TEXT CHECK (starred ~ '^[a-z]*$'),
                at_least TEXT CHECK (at_least ~ '^[a-z]{2,}$'),
                negated TEXT CHECK (negated !~ '^[a-z]{0,8}$'),
                multiline TEXT CHECK (multiline ~ '(?n)^[a-z]{1,8}$'),
                one_branch TEXT CHECK (one_branch ~ '^(a$|ab)'),
                literal TEXT CHECK (literal ~ '***=^a$'),
                one_arm TEXT CHECK (one_arm ~ '^a$' OR one_arm ~ '^a')
            );"
        ),
        [
            "entries.at_least",
            "entries.literal",
            "entries.multiline",
            "entries.negated",
            "entries.one_arm",
            "entries.one_branch",
            "entries.open_end",
            "entries.open_start",
            "entries.starred",
        ]
    );
}

#[test]
fn a_pattern_the_analysis_cannot_bound_leaves_the_column_unbounded() {
    assert_eq!(
        unbounded(
            r"CREATE TABLE entries (
                backreference TEXT CHECK (backreference ~ '^([a-z])\1$'),
                invalid_count TEXT CHECK (invalid_count ~ '^a{0,256}$'),
                computed TEXT CHECK (computed ~ ('^a' || '$')),
                unenforced TEXT CHECK (unenforced ~ '^a$') NOT ENFORCED
            );"
        ),
        [
            "entries.backreference",
            "entries.computed",
            "entries.invalid_count",
            "entries.unenforced",
        ]
    );
}

//! Row-independent calls in policies observed through the public constrainer
//! API. The costs the rule cites were measured on PostgreSQL 16.8 over
//! 300,000 rows: `current_setting` 49 ms unwrapped against 16 ms wrapped, a
//! `STABLE` plpgsql helper 277 against 17, and a `VOLATILE` plpgsql helper
//! 347 against 1.8 ms with an index on the compared column. An
//! `ARRAY(SELECT call)` runs once per statement as an initPlan on PostgreSQL
//! 17.11 and 18.6.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "
    CREATE SCHEMA auth;
    CREATE FUNCTION auth.uid() RETURNS TEXT LANGUAGE sql STABLE
      AS 'SELECT current_setting(''app.user_id'', true)';
    CREATE FUNCTION auth.uid_volatile() RETURNS TEXT LANGUAGE plpgsql
      AS 'BEGIN RETURN current_setting(''app.user_id'', true); END';
    CREATE FUNCTION auth.uid_inlined() RETURNS TEXT LANGUAGE sql
      AS 'SELECT current_setting(''app.user_id'', true)';
    CREATE FUNCTION auth.uid_sublink() RETURNS TEXT LANGUAGE sql
      AS 'SELECT (SELECT current_setting(''app.user_id'', true))';
    CREATE FUNCTION can_read(o TEXT, u TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE AS 'SELECT o = u';
    CREATE TABLE members (team INT, member TEXT);
    CREATE TABLE docs (owner TEXT, team INT);
    ALTER TABLE docs ENABLE ROW LEVEL SECURITY;";

/// Level, reported call and whether the message names the volatility, for
/// every finding of the rule.
fn findings<C: Constrainer<Database = ParserDB>>(
    constrainer: &C,
    policies: &str,
) -> Vec<(Level, String, bool)> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!("{SCHEMA}{policies}"))
        .expect("schema parses");
    let mut found: Vec<_> = constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) if violation.rule().name == "uncached_policy_call" => {
                let Location::Policies(sites) = violation.location() else {
                    panic!("a policy finding is located on policies");
                };
                Some((
                    violation.level(),
                    sites[0].expression().to_owned(),
                    violation.message().contains("VOLATILE"),
                ))
            }
            Error::Violation(_) | Error::Inactive(_) => None,
            other => panic!("unexpected failure: {other}"),
        })
        .collect();
    found.sort();
    found
}

fn calls(policies: &str) -> Vec<(String, bool)> {
    findings(
        &GenericConstrainer::from(UncachedPolicyCall::default()),
        policies,
    )
    .into_iter()
    .map(|(_, call, volatile)| (call, volatile))
    .collect()
}

#[test]
fn row_independent_calls_outside_sublinks_are_reported_once_each() {
    assert_eq!(
        calls(
            "CREATE POLICY setting ON docs USING (owner = current_setting('app.user_id', true));
             CREATE POLICY helper ON docs USING (owner = auth.uid());
             CREATE POLICY nested ON docs USING (owner = lower(current_setting('app.user_id', true)));
             CREATE POLICY argument ON docs USING (can_read(owner, auth.uid()));",
        ),
        [
            ("auth.uid()".to_owned(), false),
            ("auth.uid()".to_owned(), false),
            ("current_setting('app.user_id', true)".to_owned(), false),
            (
                "lower(current_setting('app.user_id', true))".to_owned(),
                false
            ),
        ]
    );
}

#[test]
fn only_a_volatile_call_postgresql_cannot_inline_is_said_to_block_an_index() {
    assert_eq!(
        calls(
            "CREATE POLICY volatile ON docs USING (owner = auth.uid_volatile());
             CREATE POLICY inlined ON docs USING (owner = auth.uid_inlined());
             CREATE POLICY sublink ON docs USING (owner = auth.uid_sublink());",
        ),
        [
            ("auth.uid_inlined()".to_owned(), false),
            ("auth.uid_sublink()".to_owned(), true),
            ("auth.uid_volatile()".to_owned(), true),
        ]
    );
}

#[test]
fn an_immutable_call_over_a_volatile_operator_is_reported_as_volatile() {
    assert_eq!(
        calls(
            "CREATE SCHEMA app;
             CREATE FUNCTION app.toss(a INT, b INT) RETURNS INT LANGUAGE sql VOLATILE AS 'SELECT a + b';
             CREATE OPERATOR app.<?> (LEFTARG = INT, RIGHTARG = INT, FUNCTION = app.toss);
             CREATE FUNCTION auth.label(n INT) RETURNS TEXT LANGUAGE sql IMMUTABLE AS 'SELECT n::text';
             CREATE POLICY tossed ON docs USING (owner = auth.label(1 OPERATOR(app.<?>) 1));",
        ),
        [("auth.label(1 OPERATOR(app.<?>) 1)".to_owned(), true)]
    );
}

#[test]
fn wrapped_row_dependent_constant_and_sublink_calls_pass() {
    assert_eq!(
        calls(
            "CREATE POLICY wrapped ON docs USING (owner = (SELECT auth.uid()));
             CREATE POLICY row ON docs USING (can_read(owner, owner));
             CREATE POLICY constant ON docs USING (owner = lower('ADMIN'));
             CREATE POLICY value_function ON docs USING (owner = current_user);
             CREATE POLICY sublink ON docs USING (
               team IN (SELECT team FROM members WHERE member = current_setting('app.user_id', true)));
             CREATE POLICY array_sublink ON docs USING (owner = ANY (ARRAY(SELECT auth.uid())));",
        ),
        Vec::<(String, bool)>::new()
    );
}

#[test]
fn row_constructors_are_not_calls_but_calls_inside_them_are_reported() {
    assert_eq!(
        calls(
            "CREATE POLICY compared ON docs USING (ROW(owner, team) < ROW('a', 1));
             CREATE POLICY tested ON docs USING (ROW('a', 1) IS NOT NULL);
             CREATE POLICY holding ON docs USING (ROW(owner, team) = ROW(current_setting('app.user_id', true), 1));",
        ),
        [("current_setting('app.user_id', true)".to_owned(), false)]
    );
}

#[test]
fn a_stored_row_comparison_is_not_reported() {
    let (_container, database) = crate::live_catalog::catalog(
        "public",
        "CREATE TABLE t (a INT, b INT); ALTER TABLE t ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON t USING ((a, b) < (1, 2));",
    );
    let constrainer: GenericConstrainer<pg_diesel::PgDieselDatabase> =
        UncachedPolicyCall::default().into();
    let diagnostics: Vec<String> = constrainer
        .diagnostics(&database)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(diagnostics, Vec::<String>::new());
}

#[test]
fn a_call_beside_a_literal_without_a_known_stored_value_is_still_reported() {
    assert_eq!(
        calls(
            "CREATE TABLE exp (owner TEXT, expires TIMESTAMPTZ);
             ALTER TABLE exp ENABLE ROW LEVEL SECURITY;
             CREATE POLICY p ON exp USING (owner = current_setting('app.user_id', true) AND expires > '2026-01-01 09:00');"
        ),
        [("current_setting('app.user_id', true)".to_owned(), false)]
    );
}

#[test]
fn the_default_constrainer_warns() {
    let found = findings(
        &DefaultConstrainer::<ParserDB>::default(),
        "CREATE POLICY p ON docs USING (owner = auth.uid());",
    );
    assert_eq!(found, [(Level::Warn, "auth.uid()".to_owned(), false)]);
}

#[test]
fn volatile_sql_helpers_are_said_to_block_an_index_unless_postgresql_inlines_them() {
    assert_eq!(
        calls(
            "CREATE FUNCTION auth.tagged(u TEXT) RETURNS TEXT LANGUAGE sql STRICT AS 'SELECT u || ''@''';
             CREATE FUNCTION auth.constant(u TEXT) RETURNS TEXT LANGUAGE sql STRICT AS 'SELECT ''x''';
             CREATE FUNCTION auth.null_tested(u TEXT) RETURNS TEXT LANGUAGE sql STRICT
               AS 'SELECT CASE WHEN u IS NULL THEN ''x'' ELSE u END';
             CREATE FUNCTION auth.undeclared(u TEXT) RETURNS TEXT LANGUAGE sql STRICT AS 'SELECT auth.missing(u)';
             CREATE FUNCTION auth.windowed(u TEXT) RETURNS TEXT LANGUAGE sql AS 'SELECT max(u) OVER ()';
             CREATE FUNCTION auth.limited(u TEXT) RETURNS TEXT LANGUAGE sql AS 'SELECT u LIMIT 1';
             CREATE FUNCTION auth.valued(u TEXT) RETURNS TEXT LANGUAGE sql AS 'VALUES (u)';
             CREATE FUNCTION auth.twice(u TEXT) RETURNS TEXT LANGUAGE sql AS 'SELECT u; SELECT u';
             CREATE FUNCTION auth.membership(u TEXT) RETURNS members LANGUAGE sql AS 'SELECT 1, u';
             CREATE POLICY tagged ON docs USING (owner = auth.tagged('a'));
             CREATE POLICY constant ON docs USING (owner = auth.constant('a'));
             CREATE POLICY null_tested ON docs USING (owner = auth.null_tested('a'));
             CREATE POLICY undeclared ON docs USING (owner = auth.undeclared('a'));
             CREATE POLICY windowed ON docs USING (owner = auth.windowed('a'));
             CREATE POLICY limited ON docs USING (owner = auth.limited('a'));
             CREATE POLICY valued ON docs USING (owner = auth.valued('a'));
             CREATE POLICY twice ON docs USING (owner = auth.twice('a'));
             CREATE POLICY membership ON docs USING (owner = (auth.membership('a')).member);",
        ),
        [
            ("auth.constant('a')".to_owned(), true),
            ("auth.limited('a')".to_owned(), true),
            ("auth.membership('a')".to_owned(), true),
            ("auth.null_tested('a')".to_owned(), true),
            ("auth.tagged('a')".to_owned(), false),
            ("auth.twice('a')".to_owned(), true),
            ("auth.undeclared('a')".to_owned(), true),
            ("auth.valued('a')".to_owned(), true),
            ("auth.windowed('a')".to_owned(), true),
        ]
    );
}

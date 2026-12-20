//! Policy clauses using a credential as a match pattern.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "
CREATE TABLE docs (owner_email TEXT);
CREATE TABLE members (email TEXT, doc_owner TEXT);
";

const EMAIL: &str = "current_setting('app.email', true)";

fn messages(clause: &str) -> Vec<String> {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!("{SCHEMA} CREATE POLICY own ON docs {clause};"),
    )
    .expect("schema parses");
    let mut constrainer: GenericConstrainer<ParserDB> = CredentialPatternPolicy::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_credential(EMAIL)
            .expect("credential parses"),
    );
    constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.message().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect()
}

#[test]
fn a_credential_pattern_names_the_match() {
    for (clause, matched) in [
        (
            format!("USING (owner_email LIKE {EMAIL})"),
            format!("owner_email LIKE {EMAIL}"),
        ),
        (
            format!("USING (owner_email ILIKE {EMAIL})"),
            format!("owner_email ILIKE {EMAIL}"),
        ),
        (
            format!("USING (owner_email SIMILAR TO {EMAIL})"),
            format!("owner_email SIMILAR TO {EMAIL}"),
        ),
        (
            format!("USING (owner_email ~ {EMAIL})"),
            format!("owner_email ~ {EMAIL}"),
        ),
        (
            format!("USING (owner_email ~* {EMAIL})"),
            format!("owner_email ~* {EMAIL}"),
        ),
        (
            format!("USING (owner_email LIKE ({EMAIL})::TEXT)"),
            format!("owner_email LIKE ({EMAIL})::TEXT"),
        ),
        (
            format!("FOR INSERT WITH CHECK (owner_email LIKE {EMAIL})"),
            format!("owner_email LIKE {EMAIL}"),
        ),
        (
            format!(
                "USING (EXISTS (SELECT 1 FROM members WHERE doc_owner = owner_email AND email LIKE {EMAIL}))"
            ),
            format!("email LIKE {EMAIL}"),
        ),
    ] {
        assert_eq!(
            messages(&clause),
            [format!(
                "Policy 'own' on 'docs' matches against the credential as a pattern in `{matched}`, so wildcards in the credential match rows meant for other callers."
            )],
            "{clause}"
        );
    }
}

#[test]
fn every_clause_of_a_policy_is_one_finding() {
    let found = messages(&format!(
        "FOR UPDATE USING (owner_email LIKE {EMAIL}) WITH CHECK (owner_email ~ {EMAIL})"
    ));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains(&format!(
            "`owner_email LIKE {EMAIL}`, `owner_email ~ {EMAIL}`"
        )),
        "{found:?}"
    );
}

#[test]
fn other_uses_of_the_credential_are_not_reported() {
    for clause in [
        format!("USING (owner_email = {EMAIL})"),
        format!("USING ({EMAIL} LIKE owner_email)"),
        format!("USING (owner_email NOT LIKE {EMAIL})"),
        format!("USING (owner_email NOT ILIKE {EMAIL})"),
        format!("USING (owner_email !~ {EMAIL})"),
        format!("USING (owner_email !~* {EMAIL})"),
        format!("USING (owner_email LIKE replace({EMAIL}, '%', '\\%'))"),
        "USING (owner_email LIKE '%@example.com')".to_owned(),
    ] {
        assert_eq!(messages(&clause), Vec::<String>::new(), "{clause}");
    }
}

/// PostgreSQL stores `LIKE`, `ILIKE`, `SIMILAR TO` and `ESCAPE` as operators
/// and calls, which a live catalog hands back, and the negated forms stay
/// unreported there.
#[test]
fn stored_spellings_of_a_live_catalog_are_reported() {
    use pg_diesel::PgDieselDatabase;

    const STORED_EMAIL: &str = "current_setting('app.email'::TEXT, true)";
    let (_container, database) = crate::live_catalog::catalog(
        "public",
        &format!(
            "CREATE TABLE docs (owner_email TEXT);
             CREATE POLICY a ON docs USING (owner_email LIKE {EMAIL});
             CREATE POLICY b ON docs USING (owner_email ILIKE {EMAIL});
             CREATE POLICY c ON docs USING (owner_email SIMILAR TO {EMAIL});
             CREATE POLICY d ON docs USING (owner_email LIKE {EMAIL} ESCAPE '#');
             CREATE POLICY e ON docs USING (owner_email SIMILAR TO {EMAIL} ESCAPE '#');
             CREATE POLICY f ON docs USING (owner_email ~* {EMAIL});
             CREATE POLICY g ON docs USING (owner_email NOT LIKE {EMAIL});
             CREATE POLICY h ON docs USING (owner_email NOT ILIKE {EMAIL});
             CREATE POLICY i ON docs USING (owner_email NOT SIMILAR TO {EMAIL});"
        ),
    );
    let mut constrainer: GenericConstrainer<PgDieselDatabase> =
        CredentialPatternPolicy::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_credential(STORED_EMAIL)
            .expect("credential parses"),
    );
    let mut found: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.message().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect();
    found.sort();
    let expected: Vec<String> = [
        ("a", format!("owner_email ~~ {STORED_EMAIL}")),
        ("b", format!("owner_email ~~* {STORED_EMAIL}")),
        ("c", format!("owner_email ~ similar_to_escape({STORED_EMAIL})")),
        (
            "d",
            format!("owner_email ~~ like_escape({STORED_EMAIL}, '#'::TEXT)"),
        ),
        (
            "e",
            format!("owner_email ~ similar_to_escape({STORED_EMAIL}, '#'::TEXT)"),
        ),
        ("f", format!("owner_email ~* {STORED_EMAIL}")),
    ]
    .into_iter()
    .map(|(policy, matched)| {
        format!(
            "Policy '{policy}' on 'docs' matches against the credential as a pattern in `{matched}`, so wildcards in the credential match rows meant for other callers."
        )
    })
    .collect();
    assert_eq!(found, expected);
}

/// A credential among the patterns of `LIKE ANY` or `ILIKE ANY` over an
/// array is matched as a pattern too, and the negated forms are not reported.
#[test]
fn a_credential_in_a_quantified_array_is_reported() {
    for (clause, matched) in [
        (
            format!("USING (owner_email LIKE ANY (ARRAY[{EMAIL}]))"),
            format!("owner_email LIKE ANY (ARRAY[{EMAIL}])"),
        ),
        (
            format!("USING (owner_email ILIKE ANY (ARRAY[{EMAIL}]))"),
            format!("owner_email ILIKE ANY (ARRAY[{EMAIL}])"),
        ),
        (
            format!("USING (owner_email LIKE ANY (ARRAY['%@example.com', ({EMAIL})::TEXT]))"),
            format!("owner_email LIKE ANY (ARRAY['%@example.com', ({EMAIL})::TEXT])"),
        ),
        (
            format!("USING (owner_email ~~ ANY (ARRAY[{EMAIL}]))"),
            format!("owner_email ~~ ANY(ARRAY[{EMAIL}])"),
        ),
        (
            format!("USING (owner_email ~~* ALL (ARRAY[{EMAIL}]))"),
            format!("owner_email ~~* ALL(ARRAY[{EMAIL}])"),
        ),
    ] {
        assert_eq!(
            messages(&clause),
            [format!(
                "Policy 'own' on 'docs' matches against the credential as a pattern in `{matched}`, so wildcards in the credential match rows meant for other callers."
            )],
            "{clause}"
        );
    }
    for clause in [
        format!("USING (owner_email NOT LIKE ANY (ARRAY[{EMAIL}]))"),
        format!("USING (owner_email !~~ ANY (ARRAY[{EMAIL}]))"),
        format!("USING (owner_email !~~* ALL (ARRAY[{EMAIL}]))"),
        format!("USING (owner_email = ANY (ARRAY[{EMAIL}]))"),
        "USING (owner_email LIKE ANY (ARRAY['%@example.com', '%@example.org']))".to_owned(),
    ] {
        assert_eq!(messages(&clause), Vec::<String>::new(), "{clause}");
    }
}

/// PostgreSQL stores `LIKE ANY`, `ILIKE ANY` and `LIKE ALL` over an array as
/// `~~` and `~~*` under `ANY` and `ALL`, which a live catalog hands back.
#[test]
fn stored_quantified_matches_of_a_live_catalog_are_reported() {
    use pg_diesel::PgDieselDatabase;

    const STORED_EMAIL: &str = "current_setting('app.email'::TEXT, true)";
    let (_container, database) = crate::live_catalog::catalog(
        "public",
        &format!(
            "CREATE TABLE docs (owner_email TEXT);
             CREATE POLICY a ON docs USING (owner_email LIKE ANY (ARRAY[{EMAIL}]));
             CREATE POLICY b ON docs USING (owner_email ILIKE ANY (ARRAY['%@example.com', {EMAIL}]));
             CREATE POLICY c ON docs USING (owner_email LIKE ALL (ARRAY[{EMAIL}]));
             CREATE POLICY d ON docs USING (owner_email NOT LIKE ANY (ARRAY[{EMAIL}]));
             CREATE POLICY e ON docs USING (owner_email NOT ILIKE ALL (ARRAY[{EMAIL}]));"
        ),
    );
    let mut constrainer: GenericConstrainer<PgDieselDatabase> =
        CredentialPatternPolicy::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_credential(STORED_EMAIL)
            .expect("credential parses"),
    );
    let mut found: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.message().to_owned(),
            other => panic!("unexpected failure {other}"),
        })
        .collect();
    found.sort();
    let expected: Vec<String> = [
        ("a", format!("owner_email ~~ ANY(ARRAY[{STORED_EMAIL}])")),
        (
            "b",
            format!("owner_email ~~* ANY(ARRAY['%@example.com'::TEXT, {STORED_EMAIL}])"),
        ),
        ("c", format!("owner_email ~~ ALL(ARRAY[{STORED_EMAIL}])")),
    ]
    .into_iter()
    .map(|(policy, matched)| {
        format!(
            "Policy '{policy}' on 'docs' matches against the credential as a pattern in `{matched}`, so wildcards in the credential match rows meant for other callers."
        )
    })
    .collect();
    assert_eq!(found, expected);
}

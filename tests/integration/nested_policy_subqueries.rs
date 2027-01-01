//! Policy subqueries joined to the checked row reading tables whose own
//! policies hold subqueries, observed through the public constrainer API.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "
    CREATE ROLE readers;
    CREATE ROLE admins_role;
    CREATE TABLE docs (team INT, owner TEXT);
    CREATE TABLE members (team INT, member TEXT);
    CREATE TABLE admins (member TEXT);
    ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
    CREATE FUNCTION my_teams() RETURNS SETOF INT LANGUAGE sql STABLE
      AS 'SELECT team FROM public.members';
    CREATE VIEW member_teams AS SELECT team, member FROM members;";

const DOCS: &str = "CREATE POLICY docs_p ON docs TO readers USING (
    owner IN (SELECT member FROM members WHERE members.team = docs.team));";

/// Level and site of every finding of the rule.
fn findings<C: Constrainer<Database = ParserDB>>(
    constrainer: &C,
    sql: &str,
) -> Vec<(Level, String)> {
    let database =
        ParserDB::parse(&PostgreSqlDialect {}, &format!("{SCHEMA}{sql}")).expect("schema parses");
    constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) if violation.rule().name == "nested_policy_subquery" => {
                Some((violation.level(), violation.object().to_owned()))
            }
            Error::Violation(_) | Error::Inactive(_) => None,
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

fn reported(sql: &str) -> Vec<String> {
    findings(
        &GenericConstrainer::from(NestedPolicySubquery::default()),
        sql,
    )
    .into_iter()
    .map(|(_, site)| site)
    .collect()
}

#[test]
fn a_subquery_reading_a_table_whose_select_policy_holds_a_subquery_is_reported() {
    for members in [
        "CREATE POLICY members_p ON members USING (member IN (SELECT member FROM admins));",
        "CREATE POLICY members_p ON members FOR SELECT TO readers
           USING (EXISTS (SELECT 1 FROM admins WHERE admins.member = members.member));",
    ] {
        assert_eq!(
            reported(&format!(
                "ALTER TABLE members ENABLE ROW LEVEL SECURITY; {members} {DOCS}"
            )),
            ["docs.docs_p"],
            "{members}"
        );
    }
    assert_eq!(
        reported(
            "ALTER TABLE members ENABLE ROW LEVEL SECURITY;
             CREATE POLICY members_p ON members USING (member IN (SELECT member FROM admins));
             CREATE POLICY docs_p ON docs USING (
               owner IN (SELECT member FROM members
                 WHERE members.team = docs.team AND member IN (SELECT member FROM admins)));"
        ),
        ["docs.docs_p"]
    );
}

/// A subquery that does not reference the checked row runs once per statement,
/// as a hashed subplan or an initplan, so the read table's policies are not
/// applied again for each row.
#[test]
fn subqueries_not_joined_to_the_checked_row_pass() {
    for docs in [
        "CREATE POLICY docs_p ON docs USING (
           team IN (SELECT team FROM members WHERE member = current_user));",
        "CREATE POLICY docs_p ON docs USING (team = ANY (ARRAY(SELECT team FROM members)));",
        "CREATE POLICY docs_p ON docs USING (
           EXISTS (SELECT 1 FROM members WHERE members.team = team));",
        "CREATE POLICY docs_p ON docs FOR INSERT WITH CHECK (
           team IN (SELECT members.team FROM members));",
    ] {
        assert_eq!(
            reported(&format!(
                "ALTER TABLE members ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY members_p ON members USING (member IN (SELECT member FROM admins));
                 {docs}"
            )),
            Vec::<String>::new(),
            "{docs}"
        );
    }
}

/// PostgreSQL 18 scans `members` once, its own policy applied, and hashes the
/// teams it finds.
#[test]
fn an_exists_postgresql_hashes_passes() {
    for members in [
        "member IN (SELECT member FROM admins)",
        "EXISTS (SELECT 1 FROM admins WHERE admins.member < members.member)",
    ] {
        let docs = |operator: &str| {
            reported(&format!(
                "ALTER TABLE members ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY members_p ON members USING ({members});
                 CREATE POLICY docs_p ON docs USING (
                   EXISTS (SELECT 1 FROM members WHERE members.team {operator} docs.team));"
            ))
        };
        assert_eq!(docs("="), Vec::<String>::new(), "{members}");
        assert_eq!(docs("<"), ["docs.docs_p"], "{members}");
    }
}

#[test]
fn flat_policies_writes_other_roles_unprotected_tables_and_calls_pass() {
    let cases = [
        "ALTER TABLE members ENABLE ROW LEVEL SECURITY;
         CREATE POLICY members_p ON members USING (member = current_user);",
        "ALTER TABLE members ENABLE ROW LEVEL SECURITY;
         CREATE POLICY members_p ON members FOR INSERT WITH CHECK (member IN (SELECT member FROM admins));",
        "ALTER TABLE members ENABLE ROW LEVEL SECURITY;
         CREATE POLICY members_p ON members TO admins_role USING (member IN (SELECT member FROM admins));",
        "CREATE POLICY members_p ON members USING (member IN (SELECT member FROM admins));",
    ];
    for members in cases {
        assert_eq!(
            reported(&format!("{members} {DOCS}")),
            Vec::<String>::new(),
            "{members}"
        );
    }
    for docs in [
        "team IN (SELECT my_teams() WHERE docs.owner = current_user)",
        "owner IN (SELECT member FROM member_teams WHERE member_teams.team = docs.team)",
    ] {
        assert_eq!(
            reported(&format!(
                "ALTER TABLE members ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY members_p ON members USING (member IN (SELECT member FROM admins));
                 CREATE POLICY docs_p ON docs USING ({docs});"
            )),
            Vec::<String>::new(),
            "{docs}"
        );
    }
}

#[test]
fn the_default_constrainer_warns() {
    assert_eq!(
        findings(
            &DefaultConstrainer::<ParserDB>::default(),
            &format!(
                "ALTER TABLE members ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY members_p ON members USING (member IN (SELECT member FROM admins));
                 {DOCS}"
            ),
        ),
        [(Level::Warn, "docs.docs_p".to_owned())]
    );
}

//! Tables enabling row-level security with no policy, observed through the
//! public constrainer API. Every flagged and passing shape below was measured
//! on PostgreSQL 18.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const AUDIT: &str = "
    CREATE ROLE app;
    CREATE TABLE audit (id INT PRIMARY KEY, note TEXT);
    ALTER TABLE audit ENABLE ROW LEVEL SECURITY;";

/// Objects of every violation the rule raises once `privileges` ran on
/// `audit`.
fn findings(privileges: &str) -> Vec<String> {
    let constrainer: GenericConstrainer<ParserDB> =
        RowLevelSecurityWithoutPolicies::default().into();
    constrainer
        .diagnostics(
            &ParserDB::parse(&PostgreSqlDialect {}, &format!("{AUDIT} {privileges}"))
                .expect("schema parses"),
        )
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => {
                assert_eq!(violation.rule().name, "row_level_security_without_policies");
                violation.object().to_owned()
            }
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

#[test]
fn a_table_closed_by_privileges_is_not_reported() {
    for privileges in [
        "REVOKE ALL ON audit FROM PUBLIC, app;",
        "REVOKE ALL ON audit FROM PUBLIC, app; GRANT TRUNCATE, REFERENCES ON audit TO app;",
        "CREATE ROLE admin BYPASSRLS; REVOKE ALL ON audit FROM PUBLIC, app;",
        "CREATE ROLE migrator; ALTER TABLE audit OWNER TO migrator;
         REVOKE ALL ON audit FROM PUBLIC, app;",
    ] {
        assert_eq!(findings(privileges), Vec::<String>::new(), "{privileges}");
    }
}

#[test]
fn a_table_a_policy_bound_caller_may_reach_is_reported() {
    for privileges in [
        "",
        "REVOKE ALL ON audit FROM app;",
        "REVOKE ALL ON audit FROM PUBLIC;",
        "REVOKE ALL ON audit FROM PUBLIC, app; GRANT SELECT ON audit TO app;",
        "REVOKE ALL ON audit FROM PUBLIC, app; GRANT UPDATE (note) ON audit TO app;",
        "REVOKE ALL ON audit FROM PUBLIC, app; GRANT DELETE ON audit TO PUBLIC;",
        "REVOKE SELECT, INSERT, UPDATE ON audit FROM PUBLIC, app;",
        "CREATE ROLE member; GRANT app TO member; REVOKE ALL ON audit FROM PUBLIC, app;",
    ] {
        assert_eq!(findings(privileges), ["audit"], "{privileges}");
    }
}

#[test]
fn a_forced_table_is_reported_while_its_owner_may_reach_it() {
    let owned = "CREATE ROLE migrator; ALTER TABLE audit OWNER TO migrator;
         ALTER TABLE audit FORCE ROW LEVEL SECURITY;
         REVOKE ALL ON audit FROM PUBLIC, app";
    assert_eq!(findings(&format!("{owned};")), ["audit"]);
    assert_eq!(
        findings(&format!("{owned}, migrator;")),
        Vec::<String>::new()
    );
}

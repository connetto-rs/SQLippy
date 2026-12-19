//! Grants that hand client roles operations row-level security does not
//! govern, observed through the public constrainer API.

use crate::common::{ROLES, finding, findings, parse, supabase};
use sqlippy::prelude::*;

#[test]
fn a_table_without_row_level_security_granted_to_a_client_role_is_reachable() {
    for grantee in ["PUBLIC", "anon", "authenticated"] {
        assert_eq!(
            findings(
                ReachableTableWithoutRowLevelSecurity::default(),
                supabase(),
                &format!("CREATE TABLE secrets (id INT); GRANT SELECT ON secrets TO {grantee};"),
            ),
            [finding(
                "reachable_table_without_row_level_security",
                Level::Warn,
                "secrets"
            )],
            "{grantee}"
        );
    }
}

#[test]
fn a_grant_to_a_role_a_client_role_inherits_reaches_the_client() {
    assert_eq!(
        findings(
            ReachableTableWithoutRowLevelSecurity::default(),
            Deployment::default().with_app_role("app_user"),
            "CREATE ROLE readers;
             CREATE ROLE app_user IN ROLE readers;
             CREATE TABLE secrets (id INT);
             GRANT SELECT ON secrets TO readers;",
        ),
        [finding(
            "reachable_table_without_row_level_security",
            Level::Warn,
            "secrets"
        )]
    );
}

#[test]
fn a_table_without_row_level_security_left_to_other_roles_is_not_reachable() {
    for sql in [
        "CREATE TABLE secrets (id INT); GRANT SELECT ON secrets TO reporting;",
        "CREATE TABLE secrets (id INT); GRANT SELECT ON secrets TO anon; REVOKE SELECT ON secrets FROM anon;",
        "CREATE TABLE secrets (id INT); ALTER TABLE secrets ENABLE ROW LEVEL SECURITY; GRANT SELECT ON secrets TO anon;",
    ] {
        assert_eq!(
            findings(
                ReachableTableWithoutRowLevelSecurity::default(),
                supabase(),
                sql
            ),
            [],
            "{sql}"
        );
    }
}

#[test]
fn a_table_without_row_level_security_in_an_exposed_schema_is_reachable_without_a_grant() {
    let sql =
        "CREATE SCHEMA api; CREATE TABLE api.secrets (id INT); CREATE TABLE internal (id INT);";
    assert_eq!(
        findings(
            ReachableTableWithoutRowLevelSecurity::default(),
            supabase().with_exposed_schema("api"),
            sql,
        ),
        [finding(
            "reachable_table_without_row_level_security",
            Level::Warn,
            "secrets"
        )]
    );
    assert_eq!(
        findings(
            ReachableTableWithoutRowLevelSecurity::default(),
            supabase(),
            sql
        ),
        []
    );
}

#[test]
fn foreign_tables_a_client_role_reaches_are_reported() {
    let foreign = "CREATE SCHEMA api;
        CREATE FOREIGN TABLE sales (id INT, amount INT) SERVER warehouse;
        CREATE FOREIGN TABLE api.rates (id INT) SERVER warehouse;
        CREATE FOREIGN TABLE costs (id INT, amount INT) SERVER warehouse;
        CREATE FOREIGN TABLE kept (id INT) SERVER warehouse;
        CREATE TABLE plain (id INT);
        GRANT SELECT ON sales TO anon;
        GRANT SELECT (amount) ON costs TO authenticated;
        GRANT SELECT ON kept TO reporting;
        GRANT SELECT (id) ON kept TO reporting;
        GRANT SELECT ON plain TO anon;";
    assert_eq!(
        findings(
            ReachableForeignTable::default(),
            supabase().with_exposed_schema("api"),
            foreign,
        ),
        [
            finding("reachable_foreign_table", Level::Warn, "costs"),
            finding("reachable_foreign_table", Level::Warn, "sales"),
            finding("reachable_foreign_table", Level::Warn, "rates"),
        ]
    );
}

#[test]
fn an_unqualified_table_sits_in_the_public_schema() {
    assert_eq!(
        findings(
            ReachableTableWithoutRowLevelSecurity::default(),
            supabase().with_exposed_schema("public"),
            "CREATE TABLE secrets (id INT);",
        ),
        [finding(
            "reachable_table_without_row_level_security",
            Level::Warn,
            "secrets"
        )]
    );
}

const PROTECTED: &str = "
    CREATE TABLE docs (id INT PRIMARY KEY, email TEXT);
    ALTER TABLE docs ENABLE ROW LEVEL SECURITY;";

#[test]
fn truncate_granted_to_an_anonymous_role_is_denied() {
    for grant in [
        "GRANT TRUNCATE ON docs TO PUBLIC;",
        "GRANT TRUNCATE ON docs TO anon;",
        "GRANT ALL ON docs TO anon;",
    ] {
        assert_eq!(
            findings(
                TruncateGrantedToAnonymousRole::default(),
                supabase(),
                &format!("{PROTECTED}{grant}"),
            ),
            [finding(
                "truncate_granted_to_anonymous_role",
                Level::Deny,
                "docs"
            )],
            "{grant}"
        );
    }
}

#[test]
fn truncate_granted_to_an_app_role_warns_once_and_not_for_anonymous_grants() {
    assert_eq!(
        findings(
            TruncateGrantedToAppRole::default(),
            supabase(),
            &format!("{PROTECTED}GRANT TRUNCATE ON docs TO authenticated;"),
        ),
        [finding("truncate_granted_to_app_role", Level::Warn, "docs")]
    );
    assert_eq!(
        findings(
            TruncateGrantedToAppRole::default(),
            supabase(),
            &format!("{PROTECTED}GRANT TRUNCATE ON docs TO PUBLIC;"),
        ),
        []
    );
}

#[test]
fn truncate_on_a_table_without_row_level_security_or_to_other_roles_is_not_reported() {
    for sql in [
        "CREATE TABLE docs (id INT); GRANT TRUNCATE ON docs TO anon, authenticated;",
        &format!("{PROTECTED}GRANT TRUNCATE ON docs TO reporting;"),
        &format!("{PROTECTED}GRANT DELETE ON docs TO anon, authenticated;"),
    ] {
        let mut constrainer: GenericConstrainer<ParserDB> =
            TruncateGrantedToAnonymousRole::default().into();
        constrainer.register_table_rule(Box::new(TruncateGrantedToAppRole::default()));
        assert_eq!(findings(constrainer, supabase(), sql), [], "{sql}");
    }
}

#[test]
fn references_granted_to_a_client_role_on_a_protected_table_is_reported() {
    for grant in [
        "GRANT REFERENCES ON docs TO anon;",
        "GRANT REFERENCES (email) ON docs TO authenticated;",
        "GRANT ALL PRIVILEGES ON docs TO PUBLIC;",
    ] {
        assert_eq!(
            findings(
                ReferencesGrantedToClientRole::default(),
                supabase(),
                &format!("{PROTECTED}{grant}"),
            ),
            [finding(
                "references_granted_to_client_role",
                Level::Warn,
                "docs"
            )],
            "{grant}"
        );
    }
}

#[test]
fn references_without_row_level_security_or_to_other_roles_is_not_reported() {
    for sql in [
        "CREATE TABLE docs (id INT PRIMARY KEY); GRANT REFERENCES ON docs TO anon;",
        &format!("{PROTECTED}GRANT REFERENCES ON docs TO reporting;"),
        &format!("{PROTECTED}GRANT SELECT (email) ON docs TO anon;"),
    ] {
        assert_eq!(
            findings(ReferencesGrantedToClientRole::default(), supabase(), sql),
            [],
            "{sql}"
        );
    }
}

#[test]
fn a_grant_option_handed_to_a_client_role_is_reported() {
    for grant in [
        "GRANT SELECT ON docs TO authenticated WITH GRANT OPTION;",
        "GRANT UPDATE (email) ON docs TO anon WITH GRANT OPTION;",
        "GRANT SELECT ON docs TO PUBLIC WITH GRANT OPTION;",
    ] {
        assert_eq!(
            findings(
                GrantOptionToClientRole::default(),
                supabase(),
                &format!("CREATE TABLE docs (id INT, email TEXT);{grant}"),
            ),
            [finding("grant_option_to_client_role", Level::Warn, "docs")],
            "{grant}"
        );
    }
}

#[test]
fn a_grant_option_kept_from_client_roles_is_not_reported() {
    for grant in [
        "GRANT SELECT ON docs TO reporting WITH GRANT OPTION;",
        "GRANT SELECT ON docs TO authenticated;",
        "GRANT SELECT ON docs TO anon WITH GRANT OPTION; REVOKE GRANT OPTION FOR SELECT ON docs FROM anon;",
    ] {
        assert_eq!(
            findings(
                GrantOptionToClientRole::default(),
                supabase(),
                &format!("CREATE TABLE docs (id INT, email TEXT);{grant}"),
            ),
            [],
            "{grant}"
        );
    }
}

const HELPER: &str =
    "CREATE FUNCTION helper() RETURNS INT LANGUAGE sql AS 'SELECT 1'; CREATE ROLE privileged;";

/// Measured on PostgreSQL 16.8: a role holding `EXECUTE` with the grant
/// option granted it on to another role, and one holding `ADMIN OPTION`
/// granted the membership on.
#[test]
fn execute_with_grant_option_or_admin_option_handed_to_a_client_role_is_reported() {
    for (grant, object) in [
        (
            "GRANT EXECUTE ON FUNCTION helper() TO authenticated WITH GRANT OPTION;",
            "helper()",
        ),
        (
            "GRANT EXECUTE ON FUNCTION helper() TO anon WITH GRANT OPTION;",
            "helper()",
        ),
        (
            "GRANT privileged TO authenticated WITH ADMIN OPTION;",
            "privileged",
        ),
    ] {
        assert_eq!(
            findings(
                GrantOptionToClientRole::default(),
                supabase(),
                &format!("{HELPER}{grant}"),
            ),
            [finding("grant_option_to_client_role", Level::Warn, object)],
            "{grant}"
        );
    }
}

#[test]
fn execute_and_membership_kept_from_passing_on_are_not_reported() {
    for grant in [
        "GRANT EXECUTE ON FUNCTION helper() TO authenticated;",
        "GRANT EXECUTE ON FUNCTION helper() TO reporting WITH GRANT OPTION;",
        "GRANT EXECUTE ON FUNCTION helper() TO anon WITH GRANT OPTION;
         REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION helper() FROM anon;",
        "ALTER FUNCTION helper() OWNER TO authenticated;",
        "GRANT privileged TO authenticated;",
        "GRANT privileged TO reporting WITH ADMIN OPTION;",
    ] {
        assert_eq!(
            findings(
                GrantOptionToClientRole::default(),
                supabase(),
                &format!("{HELPER}{grant}"),
            ),
            [],
            "{grant}"
        );
    }
}

#[test]
fn a_rule_missing_its_declaration_is_listed_once_and_never_runs() {
    let mut constrainer: GenericConstrainer<ParserDB> = TruncateGrantedToAppRole::default().into();
    let database = parse(&format!(
        "{ROLES}{PROTECTED}GRANT TRUNCATE ON docs TO authenticated;"
    ));

    let diagnostics = constrainer.diagnostics(&database);
    assert_eq!(diagnostics.len(), 1);
    let Error::Inactive(inactive) = &diagnostics[0] else {
        panic!("expected an inactive rule, got {}", diagnostics[0]);
    };
    assert_eq!(
        (inactive.rule().name, inactive.missing()),
        ("truncate_granted_to_app_role", Declaration::AppRoles)
    );
    let shown = diagnostics[0].to_string();
    assert!(
        shown.contains("truncate_granted_to_app_role") && shown.contains("app roles"),
        "{shown}"
    );
    assert!(constrainer.validate_schema(&database).is_ok());

    constrainer.set_rule_level("truncate_granted_to_app_role", Level::Allow);
    assert!(constrainer.inactive_rules(Engine::PostgreSql).is_empty());
}

#[test]
fn the_default_constrainer_runs_the_grant_rules_at_their_group_levels() {
    let mut constrainer = DefaultConstrainer::<ParserDB>::default();
    assert_eq!(
        constrainer
            .inactive_rules(Engine::PostgreSql)
            .iter()
            .map(|inactive| inactive.rule().name)
            .collect::<Vec<_>>(),
        [
            "credential_pattern_policy",
            "truncate_granted_to_app_role",
            "role_keyed_policy_when_pooled",
            "credential_free_write",
            "null_credential_read",
            "nullable_tenant_key",
            "unstreamable_replica_identity",
            "binary_send_failure",
            "unknown_binary_send",
            "undeletable_reference",
            "tenant_local_reference",
            "unscoped_unique_constraint_on_row_level_security_table",
            "client_role_bypasses_row_level_security",
            "settable_membership_in_bypassing_role",
            "client_role_time_zone",
            "self_asserted_claim_policy",
            "self_granting_write",
            "subject_settable_attribute",
            "authority_attribute_writable_below_threshold",
            "cross_tenant_cap",
            "definer_maintained_column_client_writable",
            "monotonic_flag_reset",
            "credential_setting_write",
        ]
    );
    constrainer.set_deployment(supabase());
    assert_eq!(
        constrainer
            .inactive_rules(Engine::PostgreSql)
            .iter()
            .map(|inactive| inactive.rule().name)
            .collect::<Vec<_>>(),
        [
            "credential_pattern_policy",
            "role_keyed_policy_when_pooled",
            "credential_free_write",
            "null_credential_read",
            "nullable_tenant_key",
            "unstreamable_replica_identity",
            "binary_send_failure",
            "unknown_binary_send",
            "tenant_local_reference",
            "unscoped_unique_constraint_on_row_level_security_table",
            "self_asserted_claim_policy",
            "self_granting_write",
            "subject_settable_attribute",
            "authority_attribute_writable_below_threshold",
            "cross_tenant_cap",
            "monotonic_flag_reset",
            "credential_setting_write"
        ]
    );
    let database = parse(&format!(
        "{ROLES}{PROTECTED}
         CREATE TABLE open_data (id INT PRIMARY KEY);
         GRANT TRUNCATE, REFERENCES ON docs TO anon WITH GRANT OPTION;
         GRANT SELECT ON open_data TO anon;"
    ));
    let mut raised: Vec<(String, Level)> = constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) => {
                Some((violation.rule().name.to_owned(), violation.level()))
            }
            _ => None,
        })
        .filter(|(rule, _)| {
            [
                "reachable_table_without_row_level_security",
                "truncate_granted_to_anonymous_role",
                "references_granted_to_client_role",
                "grant_option_to_client_role",
            ]
            .contains(&rule.as_str())
        })
        .collect();
    raised.sort();
    assert_eq!(
        raised,
        [
            ("grant_option_to_client_role".to_owned(), Level::Warn),
            (
                "reachable_table_without_row_level_security".to_owned(),
                Level::Warn
            ),
            ("truncate_granted_to_anonymous_role".to_owned(), Level::Deny),
        ]
    );
}

#[test]
fn a_deployment_declaring_every_fact_empty_leaves_no_rule_inactive() {
    let mut constrainer = DefaultConstrainer::<ParserDB>::default();
    constrainer.set_deployment(
        Deployment::default()
            .without_anonymous_roles()
            .without_app_roles()
            .without_credentials()
            .without_self_asserted_sources()
            .without_tenant_keys()
            .without_irreversible_columns()
            .without_audit_functions()
            .without_binary_replication_tables()
            .with_pooled(false)
            .with_cluster_bootstrap(&parse("")),
    );
    assert!(
        constrainer.inactive_rules(Engine::PostgreSql).is_empty(),
        "{:?}",
        constrainer
            .inactive_rules(Engine::PostgreSql)
            .iter()
            .map(|inactive| inactive.rule().name)
            .collect::<Vec<_>>()
    );
}

//! Materialized views, cascades, child tables, bypassing roles and role-keyed
//! policies that get around row-level security, observed through the public
//! constrainer API.

use crate::{
    common::{finding, findings, parse, supabase},
    rule_findings::inactive_declarations,
};
use sqlippy::prelude::*;

const DOCS: &str = "
    CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
    ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
    CREATE TABLE plain (id INT PRIMARY KEY);";

#[test]
fn a_materialized_view_over_a_protected_table_reached_by_a_client_is_reported() {
    for sql in [
        "CREATE MATERIALIZED VIEW doc_owners AS SELECT owner FROM docs; GRANT SELECT ON doc_owners TO anon;",
        "CREATE MATERIALIZED VIEW doc_owners AS SELECT owner FROM docs; GRANT SELECT ON doc_owners TO PUBLIC;",
        "CREATE MATERIALIZED VIEW doc_owners AS SELECT p.id FROM plain p JOIN docs d ON d.id = p.id;
         GRANT SELECT ON doc_owners TO authenticated;",
        "CREATE VIEW doc_view AS SELECT owner FROM docs;
         CREATE MATERIALIZED VIEW doc_owners AS SELECT owner FROM doc_view;
         GRANT SELECT ON doc_owners TO anon;",
    ] {
        assert_eq!(
            findings(ReachableMaterializedView::default(), supabase(), &format!("{DOCS}{sql}")),
            [finding("reachable_materialized_view", Level::Warn, "doc_owners")],
            "{sql}"
        );
    }
}

#[test]
fn a_materialized_view_in_an_exposed_schema_is_reached_without_a_grant() {
    let sql = format!("{DOCS}CREATE MATERIALIZED VIEW doc_owners AS SELECT owner FROM docs;");
    assert_eq!(
        findings(
            ReachableMaterializedView::default(),
            supabase().with_exposed_schema("public"),
            &sql,
        ),
        [finding(
            "reachable_materialized_view",
            Level::Warn,
            "doc_owners"
        )]
    );
    assert_eq!(
        findings(ReachableMaterializedView::default(), supabase(), &sql),
        []
    );
}

#[test]
fn a_materialized_view_kept_from_clients_or_over_open_tables_is_not_reported() {
    for sql in [
        "CREATE MATERIALIZED VIEW doc_owners AS SELECT owner FROM docs; GRANT SELECT ON doc_owners TO reporting;",
        "CREATE MATERIALIZED VIEW doc_owners AS SELECT id FROM plain; GRANT SELECT ON doc_owners TO anon;",
        "CREATE VIEW doc_owners AS SELECT owner FROM docs; GRANT SELECT ON doc_owners TO anon;",
    ] {
        assert_eq!(
            findings(
                ReachableMaterializedView::default(),
                supabase(),
                &format!("{DOCS}{sql}")
            ),
            [],
            "{sql}"
        );
    }
}

const PARENTS: &str = "CREATE TABLE parents (id INT PRIMARY KEY, name TEXT);
    GRANT DELETE, UPDATE ON parents TO authenticated;";

#[test]
fn a_cascading_delete_into_a_table_with_a_delete_policy_is_reported() {
    for policy in [
        "CREATE POLICY kids_delete ON kids FOR DELETE USING (false);",
        "CREATE POLICY kids_all ON kids USING (false);",
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &format!(
                    "{PARENTS}
                     CREATE TABLE kids (id INT, parent_id INT REFERENCES parents (id) ON DELETE CASCADE);
                     ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
                     {policy}"
                ),
            ),
            [finding(
                "cascade_into_row_level_security_table",
                Level::Warn,
                "kids.kids_parent_id_fkey ON DELETE"
            )],
            "{policy}"
        );
    }
}

#[test]
fn every_referential_action_that_rewrites_rows_past_their_policies_is_reported() {
    for (action, policy, event) in [
        (
            "ON DELETE SET NULL",
            "FOR UPDATE USING (false)",
            "ON DELETE",
        ),
        (
            "ON DELETE SET DEFAULT",
            "FOR UPDATE USING (false)",
            "ON DELETE",
        ),
        ("ON UPDATE CASCADE", "FOR UPDATE USING (false)", "ON UPDATE"),
        (
            "ON UPDATE SET NULL",
            "FOR UPDATE USING (false)",
            "ON UPDATE",
        ),
        ("ON UPDATE SET DEFAULT", "USING (false)", "ON UPDATE"),
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &format!(
                    "{PARENTS}
                     CREATE TABLE kids (id INT, parent_id INT DEFAULT 0 REFERENCES parents (id) {action});
                     ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
                     CREATE POLICY kids_write ON kids {policy};"
                ),
            ),
            [finding(
                "cascade_into_row_level_security_table",
                Level::Warn,
                &format!("kids.kids_parent_id_fkey {event}")
            )],
            "{action}"
        );
    }
}

#[test]
fn an_action_whose_command_has_no_policy_is_not_reported() {
    for (action, policy) in [
        ("ON DELETE SET NULL", "FOR DELETE USING (false)"),
        ("ON UPDATE CASCADE", "FOR DELETE USING (false)"),
        ("ON DELETE CASCADE", "FOR UPDATE USING (false)"),
        ("ON DELETE RESTRICT ON UPDATE RESTRICT", "USING (false)"),
        ("ON DELETE CASCADE NOT ENFORCED", "FOR DELETE USING (false)"),
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &format!(
                    "{PARENTS}
                     CREATE TABLE kids (id INT, parent_id INT REFERENCES parents (id) {action});
                     ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
                     CREATE POLICY kids_write ON kids {policy};"
                ),
            ),
            [],
            "{action} with {policy}"
        );
    }
}

#[test]
fn a_foreign_key_that_cascades_past_no_delete_policy_is_not_reported() {
    for sql in [
        "CREATE TABLE kids (id INT, parent_id INT REFERENCES parents (id));
         ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
         CREATE POLICY kids_delete ON kids FOR DELETE USING (false);",
        "CREATE TABLE kids (id INT, parent_id INT REFERENCES parents (id) ON DELETE CASCADE);
         CREATE POLICY kids_delete ON kids FOR DELETE USING (false);",
        "CREATE TABLE kids (id INT, parent_id INT REFERENCES parents (id) ON DELETE CASCADE);
         ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
         CREATE POLICY kids_read ON kids FOR SELECT USING (true);",
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &format!("{PARENTS}{sql}"),
            ),
            [],
            "{sql}"
        );
    }
}

#[test]
fn a_cascade_only_a_client_role_may_set_off_is_reported() {
    for grant in [
        "GRANT DELETE ON parents TO PUBLIC;",
        "CREATE ROLE deleter; GRANT DELETE ON parents TO deleter; GRANT deleter TO anon;",
        "GRANT ALL ON parents TO authenticated;",
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &format!(
                    "CREATE TABLE parents (id INT PRIMARY KEY);
                     {grant}
                     CREATE TABLE kids (parent_id INT REFERENCES parents (id) ON DELETE CASCADE);
                     ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
                     CREATE POLICY kids_delete ON kids FOR DELETE USING (false);"
                ),
            ),
            [finding(
                "cascade_into_row_level_security_table",
                Level::Warn,
                "kids.kids_parent_id_fkey ON DELETE"
            )],
            "{grant}"
        );
    }
}

#[test]
fn a_cascade_no_client_role_may_set_off_is_not_reported() {
    for (action, grant) in [
        ("ON DELETE CASCADE", ""),
        ("ON DELETE CASCADE", "GRANT DELETE ON parents TO reporting;"),
        (
            "ON DELETE CASCADE",
            "GRANT SELECT, INSERT, UPDATE ON parents TO authenticated;",
        ),
        (
            "ON DELETE SET NULL",
            "GRANT UPDATE ON parents TO authenticated;",
        ),
        (
            "ON UPDATE CASCADE",
            "GRANT DELETE, UPDATE (name) ON parents TO authenticated;",
        ),
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &format!(
                    "CREATE TABLE parents (id INT PRIMARY KEY, name TEXT);
                     {grant}
                     CREATE TABLE kids (parent_id INT REFERENCES parents (id) {action});
                     ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
                     CREATE POLICY kids_write ON kids USING (false);"
                ),
            ),
            [],
            "{action} with {grant}"
        );
    }
}

#[test]
fn an_update_of_a_column_a_generated_referenced_column_reads_is_reported() {
    let schema = |grant: &str| {
        format!(
            "CREATE TABLE parents (
               id INT PRIMARY KEY,
               name TEXT,
               archived_at TIMESTAMPTZ,
               archived BOOLEAN GENERATED ALWAYS AS (archived_at IS NOT NULL) STORED NOT NULL,
               UNIQUE (id, archived)
             );
             {grant}
             CREATE TABLE kids (
               parent_id INT NOT NULL,
               parent_archived BOOLEAN NOT NULL,
               FOREIGN KEY (parent_id, parent_archived) REFERENCES parents (id, archived) ON UPDATE CASCADE
             );
             ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
             CREATE POLICY kids_update ON kids FOR UPDATE USING (NOT parent_archived);"
        )
    };
    for grant in [
        "GRANT SELECT, UPDATE (archived_at) ON parents TO authenticated;",
        "GRANT UPDATE (name, archived_at) ON parents TO anon;",
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &schema(grant),
            ),
            [finding(
                "cascade_into_row_level_security_table",
                Level::Warn,
                "kids.kids_parent_id_parent_archived_fkey ON UPDATE"
            )],
            "{grant}"
        );
    }
    for grant in [
        "GRANT SELECT, UPDATE (name) ON parents TO authenticated;",
        "GRANT UPDATE (archived_at) ON parents TO reporting;",
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &schema(grant),
            ),
            [],
            "{grant}"
        );
    }
}

/// Parents whose `archived` flag `kids` copies along with `org` through a
/// superkey, granted by `grant`, with `action` on the key and `policies` on
/// `kids`.
fn archive_copy(grant: &str, action: &str, policies: &str) -> String {
    format!(
        "CREATE TABLE parents (
           id INT PRIMARY KEY,
           org TEXT NOT NULL,
           archived_at TIMESTAMPTZ,
           archived BOOLEAN GENERATED ALWAYS AS (archived_at IS NOT NULL) STORED NOT NULL,
           UNIQUE (id, org, archived)
         );
         {grant}
         CREATE TABLE kids (
           id INT PRIMARY KEY,
           parent_id INT NOT NULL,
           org TEXT NOT NULL DEFAULT '',
           archived BOOLEAN NOT NULL DEFAULT false,
           FOREIGN KEY (parent_id, org, archived) REFERENCES parents (id, org, archived) {action}
         );
         ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
         {policies}"
    )
}

const ARCHIVE_GRANT: &str =
    "GRANT SELECT, DELETE, UPDATE (archived_at) ON parents TO authenticated;";

const ARCHIVE_VETO: &str = "CREATE POLICY kids_write ON kids USING (true);
    CREATE POLICY kids_archived ON kids AS RESTRICTIVE USING (NOT archived) WITH CHECK (NOT archived);";

#[test]
fn an_update_cascade_into_columns_only_restrictive_policies_read_is_not_reported() {
    for (grant, policies) in [
        (ARCHIVE_GRANT, ARCHIVE_VETO),
        (
            ARCHIVE_GRANT,
            "CREATE POLICY kids_update ON kids FOR UPDATE USING (true);
             CREATE POLICY kids_archived ON kids AS RESTRICTIVE FOR UPDATE USING (NOT archived);
             CREATE POLICY kids_read ON kids FOR SELECT USING (org = current_user);",
        ),
        (
            "GRANT UPDATE (archived_at) ON parents TO authenticated, anon;",
            ARCHIVE_VETO,
        ),
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &archive_copy(grant, "ON UPDATE CASCADE", policies),
            ),
            [],
            "{grant} {policies}"
        );
    }
}

#[test]
fn an_update_cascade_into_columns_a_permissive_or_no_policy_reads_is_reported() {
    for (grant, policies) in [
        (
            ARCHIVE_GRANT,
            "CREATE POLICY kids_update ON kids FOR UPDATE USING (NOT archived);
             CREATE POLICY kids_archived ON kids AS RESTRICTIVE FOR UPDATE USING (NOT archived);",
        ),
        (
            "GRANT UPDATE (org, archived_at) ON parents TO authenticated;",
            "CREATE POLICY kids_update ON kids FOR UPDATE USING (true);
             CREATE POLICY kids_archived ON kids AS RESTRICTIVE FOR UPDATE USING (NOT archived);
             CREATE POLICY kids_read ON kids FOR SELECT USING (org = current_user);",
        ),
        (
            ARCHIVE_GRANT,
            "CREATE POLICY kids_update ON kids FOR UPDATE USING (true);
             CREATE POLICY kids_owned ON kids AS RESTRICTIVE FOR UPDATE USING (id > 0);",
        ),
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &archive_copy(grant, "ON UPDATE CASCADE", policies),
            ),
            [finding(
                "cascade_into_row_level_security_table",
                Level::Warn,
                "kids.kids_parent_id_org_archived_fkey ON UPDATE"
            )],
            "{grant} {policies}"
        );
    }
}

#[test]
fn a_delete_or_a_nulling_update_action_into_restrictive_only_columns_is_reported() {
    for (action, event) in [
        ("ON DELETE CASCADE ON UPDATE CASCADE", "ON DELETE"),
        ("ON UPDATE SET NULL", "ON UPDATE"),
        ("ON UPDATE SET DEFAULT", "ON UPDATE"),
    ] {
        assert_eq!(
            findings(
                CascadeIntoRowLevelSecurityTable::default(),
                supabase(),
                &archive_copy(ARCHIVE_GRANT, action, ARCHIVE_VETO),
            ),
            [finding(
                "cascade_into_row_level_security_table",
                Level::Warn,
                &format!("kids.kids_parent_id_org_archived_fkey {event}")
            )],
            "{action}"
        );
    }
}

#[test]
fn an_extension_key_no_client_may_delete_the_parent_of_cascades_unreported() {
    let mut constrainer: GenericConstrainer<ParserDB> =
        CascadeIntoRowLevelSecurityTable::default().into();
    constrainer.register_foreign_key_rule(Box::new(ExtensionForeignKeyOnDeleteCascade::default()));
    assert_eq!(
        findings(
            constrainer,
            supabase(),
            "CREATE ROLE writer;
             CREATE TABLE parents (id INT PRIMARY KEY);
             GRANT SELECT ON parents TO authenticated;
             GRANT DELETE ON parents TO writer;
             CREATE TABLE kids (id INT PRIMARY KEY, FOREIGN KEY (id) REFERENCES parents (id) ON DELETE CASCADE);
             ALTER TABLE kids ENABLE ROW LEVEL SECURITY;
             GRANT SELECT, DELETE ON kids TO authenticated;
             CREATE POLICY kids_select ON kids FOR SELECT TO authenticated USING (true);
             CREATE POLICY kids_delete ON kids FOR DELETE TO authenticated USING (id > 0);"
        ),
        []
    );
}

#[test]
fn a_child_without_row_level_security_under_a_protected_ancestor_is_reported() {
    let parents = "
        CREATE TABLE events (at DATE, owner TEXT) PARTITION BY RANGE (at);
        ALTER TABLE events ENABLE ROW LEVEL SECURITY;
        CREATE TABLE logs (at DATE, owner TEXT);
        ALTER TABLE logs ENABLE ROW LEVEL SECURITY;";
    assert_eq!(
        findings(
            ChildWithoutRowLevelSecurity::default(),
            Deployment::default(),
            &format!(
                "{parents}
                 CREATE TABLE events_2026 PARTITION OF events
                     FOR VALUES FROM ('2026-01-01') TO ('2027-01-01') PARTITION BY RANGE (at);
                 CREATE TABLE events_2026_h1 PARTITION OF events_2026
                     FOR VALUES FROM ('2026-01-01') TO ('2026-07-01');
                 CREATE TABLE logs_child () INHERITS (logs);
                 CREATE FOREIGN TABLE events_2025 PARTITION OF events
                     FOR VALUES FROM ('2025-01-01') TO ('2026-01-01') SERVER archive;
                 CREATE FOREIGN TABLE logs_remote () INHERITS (logs_child) SERVER archive;"
            ),
        ),
        [
            finding(
                "child_without_row_level_security",
                Level::Warn,
                "events_2026"
            ),
            finding(
                "child_without_row_level_security",
                Level::Warn,
                "events_2026_h1"
            ),
            finding(
                "child_without_row_level_security",
                Level::Warn,
                "logs_child"
            ),
            finding(
                "child_without_row_level_security",
                Level::Warn,
                "events_2025"
            ),
            finding(
                "child_without_row_level_security",
                Level::Warn,
                "logs_remote"
            ),
        ]
    );
}

#[test]
fn a_protected_child_or_a_child_of_an_open_parent_is_not_reported() {
    assert_eq!(
        findings(
            ChildWithoutRowLevelSecurity::default(),
            Deployment::default(),
            "CREATE TABLE logs (at DATE, owner TEXT);
             ALTER TABLE logs ENABLE ROW LEVEL SECURITY;
             CREATE TABLE logs_child () INHERITS (logs);
             ALTER TABLE logs_child ENABLE ROW LEVEL SECURITY;
             CREATE TABLE notes (at DATE);
             CREATE TABLE notes_child () INHERITS (notes);
             CREATE TABLE drafts () INHERITS (notes);
             CREATE TABLE notes_draft () INHERITS (notes_child, drafts);
             CREATE FOREIGN TABLE notes_remote () INHERITS (notes) SERVER archive;
             CREATE FOREIGN TABLE standalone (id INT) SERVER archive;",
        ),
        []
    );
}

#[test]
fn a_client_role_that_bypasses_row_level_security_is_denied() {
    for attribute in ["BYPASSRLS", "SUPERUSER"] {
        assert_eq!(
            findings(
                ClientRoleBypassesRowLevelSecurity::default(),
                Deployment::default().with_app_role("app_user"),
                &format!("CREATE ROLE app_user {attribute}; CREATE ROLE migrator BYPASSRLS;"),
            ),
            [finding(
                "client_role_bypasses_row_level_security",
                Level::Deny,
                "app_user"
            )],
            "{attribute}"
        );
    }
}

#[test]
fn a_client_role_that_can_set_a_bypassing_role_is_reported() {
    assert_eq!(
        findings(
            SettableMembershipInBypassingRole::default(),
            Deployment::default().with_app_role("app_user"),
            "CREATE ROLE bypasser BYPASSRLS;
             CREATE ROLE staff NOINHERIT IN ROLE bypasser;
             CREATE ROLE app_user IN ROLE staff;
             CREATE ROLE other IN ROLE bypasser;",
        ),
        [finding(
            "settable_membership_in_bypassing_role",
            Level::Warn,
            "app_user"
        )]
    );
    assert_eq!(
        findings(
            SettableMembershipInBypassingRole::default(),
            Deployment::default().with_app_role("app_user"),
            "CREATE ROLE staff;
             CREATE ROLE readers IN ROLE staff;
             CREATE ROLE writers IN ROLE staff;
             CREATE ROLE app_user IN ROLE readers, writers;",
        ),
        []
    );
}

#[test]
fn bypass_attributes_changed_by_alter_role_decide_the_finding() {
    for (sql, denied) in [
        ("CREATE ROLE app_user; ALTER ROLE app_user BYPASSRLS;", true),
        (
            "CREATE ROLE app_user; ALTER ROLE app_user WITH SUPERUSER;",
            true,
        ),
        (
            "CREATE ROLE app_user BYPASSRLS; ALTER ROLE app_user NOBYPASSRLS;",
            false,
        ),
        (
            "CREATE ROLE app_user SUPERUSER; ALTER ROLE app_user NOSUPERUSER;",
            false,
        ),
    ] {
        let expected: &[(String, Level, String)] = if denied {
            &[finding(
                "client_role_bypasses_row_level_security",
                Level::Deny,
                "app_user",
            )]
        } else {
            &[]
        };
        assert_eq!(
            findings(
                ClientRoleBypassesRowLevelSecurity::default(),
                Deployment::default().with_app_role("app_user"),
                sql,
            ),
            expected,
            "{sql}"
        );
    }
}

#[test]
fn a_role_made_bypassing_by_alter_role_is_reported_through_settable_membership() {
    assert_eq!(
        findings(
            SettableMembershipInBypassingRole::default(),
            Deployment::default().with_app_role("app_user"),
            "CREATE ROLE staff;
             CREATE ROLE app_user IN ROLE staff;
             ALTER ROLE staff BYPASSRLS;",
        ),
        [finding(
            "settable_membership_in_bypassing_role",
            Level::Warn,
            "app_user"
        )]
    );
}

#[test]
fn bypass_rules_wait_for_a_declared_client_role() {
    let mut constrainer: GenericConstrainer<ParserDB> =
        ClientRoleBypassesRowLevelSecurity::default().into();
    constrainer.register_schema_rule(Box::new(SettableMembershipInBypassingRole::default()));
    constrainer.register_foreign_key_rule(Box::new(CascadeIntoRowLevelSecurityTable::default()));
    assert_eq!(
        inactive_declarations(&constrainer),
        [
            (
                "cascade_into_row_level_security_table",
                Declaration::ClientRoles
            ),
            (
                "client_role_bypasses_row_level_security",
                Declaration::ClientRoles
            ),
            (
                "settable_membership_in_bypassing_role",
                Declaration::ClientRoles
            ),
        ]
    );
    let shown = constrainer.inactive_rules(Engine::PostgreSql)[0].to_string();
    assert!(shown.contains("anonymous or app roles"), "{shown}");
    constrainer.set_deployment(Deployment::default().with_anonymous_role("anon"));
    assert!(constrainer.inactive_rules(Engine::PostgreSql).is_empty());
}

#[test]
fn a_policy_to_the_creating_role_names_its_to_list() {
    let mut constrainer: GenericConstrainer<ParserDB> = PolicyToCreatingRole::default().into();
    constrainer.set_deployment(Deployment::default());
    let diagnostics = constrainer.diagnostics(&parse(&format!(
        "{DOCS}CREATE POLICY mine ON docs TO CURRENT_USER USING (true);"
    )));
    let [Error::Violation(violation)] = diagnostics.as_slice() else {
        panic!("expected one violation");
    };
    let Location::Policies(sites) = violation.location() else {
        panic!("expected policy sites");
    };
    assert_eq!(
        sites
            .iter()
            .map(|site| (site.clause(), site.expression()))
            .collect::<Vec<_>>(),
        [(PolicyClause::To, "CURRENT_USER")]
    );
    assert!(
        sites[0].to_string().contains("TO: CURRENT_USER"),
        "{}",
        sites[0]
    );
}

#[test]
fn a_policy_to_the_creating_role_is_reported_in_any_deployment() {
    for role in ["CURRENT_USER", "SESSION_USER", "CURRENT_ROLE"] {
        assert_eq!(
            findings(
                PolicyToCreatingRole::default(),
                Deployment::default(),
                &format!("{DOCS}CREATE POLICY mine ON docs TO {role} USING (true);"),
            ),
            [finding("policy_to_creating_role", Level::Warn, "docs.mine")],
            "{role}"
        );
    }
    assert_eq!(
        findings(
            PolicyToCreatingRole::default(),
            Deployment::default(),
            &format!("{DOCS}CREATE POLICY mine ON docs TO authenticated USING (true);"),
        ),
        []
    );
}

#[test]
fn a_role_keyed_clause_is_reported_only_when_the_deployment_is_pooled() {
    let sql = format!(
        "{DOCS}CREATE POLICY mine ON docs USING (owner = current_user);
         CREATE POLICY ours ON docs FOR SELECT USING (owner = user);
         CREATE POLICY theirs ON docs FOR UPDATE USING (true) WITH CHECK (owner = session_user);"
    );
    assert_eq!(
        findings(
            RoleKeyedPolicyWhenPooled::default(),
            Deployment::default().with_pooled(true),
            &sql,
        ),
        [
            finding("role_keyed_policy_when_pooled", Level::Warn, "docs.mine"),
            finding("role_keyed_policy_when_pooled", Level::Warn, "docs.ours"),
            finding("role_keyed_policy_when_pooled", Level::Warn, "docs.theirs"),
        ]
    );
    assert_eq!(
        findings(
            RoleKeyedPolicyWhenPooled::default(),
            Deployment::default().with_pooled(false),
            &sql,
        ),
        []
    );
    let constrainer: GenericConstrainer<ParserDB> = RoleKeyedPolicyWhenPooled::default().into();
    assert_eq!(
        constrainer
            .inactive_rules(Engine::PostgreSql)
            .iter()
            .map(InactiveRule::missing)
            .collect::<Vec<_>>(),
        [Declaration::Pooled]
    );
    let shown = constrainer.inactive_rules(Engine::PostgreSql)[0].to_string();
    assert!(shown.contains("pooled"), "{shown}");
}

#[test]
fn a_credential_keyed_clause_is_not_role_keyed() {
    assert_eq!(
        findings(
            RoleKeyedPolicyWhenPooled::default(),
            Deployment::default().with_pooled(true),
            &format!(
                "{DOCS}CREATE POLICY mine ON docs USING (owner = current_setting('app.user_id', true));"
            ),
        ),
        []
    );
}

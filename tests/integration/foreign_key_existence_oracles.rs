//! Foreign keys that tell a client role whether a row it cannot read exists,
//! observed through the public constrainer API.

use crate::common::{
    GRANTED_RESOURCES, KINDED_SOURCE, MATERIALIZED_SOURCE, chained_items, edited,
    itemized_granted_resources, joined_resources, kinded_source_excluding,
    kinded_source_leaving_open, materialized_source_left_open, materialized_source_reading,
    organizations_item,
};
use crate::rule_findings::findings;
use sql_traits::errors::LookupError;
use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SECRETS: &str = "CREATE ROLE app;
    CREATE TABLE secrets (id INT PRIMARY KEY);
    ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
    CREATE POLICY secrets_none ON secrets FOR SELECT TO app USING (false);";

const NOTES: &str = "CREATE TABLE notes (
        id INT PRIMARY KEY,
        secret_id INT CONSTRAINT notes_secret REFERENCES secrets (id)
    );";

/// Object and message of every finding on `sql`, after the secrets table.
fn reported(sql: &str) -> Vec<(String, String)> {
    let mut constrainer: GenericConstrainer<ParserDB> = ForeignKeyExistenceOracle::default().into();
    constrainer.set_deployment(Deployment::default().with_app_role("app"));
    findings(
        &constrainer,
        "foreign_key_existence_oracle",
        &format!("{SECRETS} {sql}"),
    )
    .into_iter()
    .map(|(_, object, message)| (object, message))
    .collect()
}

/// Objects of every finding on `sql`, after the secrets table.
fn objects(sql: &str) -> Vec<String> {
    reported(sql)
        .into_iter()
        .map(|(object, _)| object)
        .collect()
}

#[test]
fn a_key_the_writer_may_insert_into_hidden_rows_is_reported() {
    let findings = reported(&format!("{NOTES} GRANT INSERT ON notes TO app;"));
    assert_eq!(findings.len(), 1);
    let (object, message) = &findings[0];
    assert_eq!(object, "notes.notes_secret");
    assert!(message.contains("'app'"), "{message}");
    assert!(message.contains("INSERT"), "{message}");
    assert_eq!(
        objects(
            "CREATE TABLE notes (id INT PRIMARY KEY,
               secret_id INT CONSTRAINT notes_secret REFERENCES secrets (id) NOT ENFORCED);
             GRANT INSERT ON notes TO app;"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_parent_read_through_policies_the_writer_cannot_evaluate_hides_every_row() {
    for (granted, expected) in [
        ("GRANT SELECT ON flags TO app;", vec![]),
        ("", vec!["refs.refs_shown"]),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE TABLE flags (id INT);
                 CREATE TABLE shown (id INT PRIMARY KEY);
                 ALTER TABLE shown ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON shown TO app;
                 CREATE POLICY shown_all ON shown FOR SELECT TO app USING (true);
                 CREATE POLICY shown_flagged ON shown FOR SELECT TO app
                   USING (EXISTS (SELECT 1 FROM flags));
                 CREATE TABLE refs (id INT PRIMARY KEY,
                   shown_id INT CONSTRAINT refs_shown REFERENCES shown (id));
                 GRANT INSERT ON refs TO app;
                 {granted}"
            )),
            expected,
            "{granted}"
        );
    }
}

#[test]
fn updating_the_key_columns_alone_is_enough() {
    assert_eq!(
        objects(&format!(
            "{NOTES} GRANT UPDATE (secret_id) ON notes TO app;"
        )),
        ["notes.notes_secret"]
    );
    assert_eq!(
        objects(&format!("{NOTES} GRANT INSERT ON notes TO PUBLIC;")),
        ["notes.notes_secret"]
    );
}

#[test]
fn a_writer_that_cannot_set_the_key_is_clean() {
    assert_eq!(objects(NOTES), Vec::<String>::new());
    assert_eq!(
        objects(&format!(
            "{NOTES} GRANT INSERT (id), UPDATE (id), SELECT ON notes TO app;"
        )),
        Vec::<String>::new()
    );
    let composite = "CREATE TABLE pairs (a INT, b INT, PRIMARY KEY (a, b));
        ALTER TABLE pairs ENABLE ROW LEVEL SECURITY;
        CREATE TABLE links (a INT, b INT, CONSTRAINT links_pair FOREIGN KEY (a, b) REFERENCES pairs (a, b));
        GRANT INSERT (a) ON links TO app;";
    assert_eq!(objects(composite), Vec::<String>::new());
}

#[test]
fn a_referenced_table_the_writer_reads_whole_is_clean() {
    assert_eq!(
        objects(&format!(
            "CREATE POLICY secrets_all ON secrets FOR SELECT TO app USING (true);
             {NOTES} GRANT INSERT ON notes TO app;"
        )),
        Vec::<String>::new()
    );
    let open = "CREATE TABLE shown (id INT PRIMARY KEY);
        CREATE TABLE refs (shown_id INT CONSTRAINT refs_shown REFERENCES shown (id));
        GRANT INSERT ON refs TO app;";
    assert_eq!(objects(open), Vec::<String>::new());
    assert_eq!(
        objects(&format!(
            "CREATE POLICY secrets_all ON secrets FOR SELECT TO app USING (true);
             CREATE POLICY secrets_any ON secrets AS RESTRICTIVE FOR SELECT TO app USING (true);
             {NOTES} GRANT INSERT ON notes TO app;"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn an_owner_reads_every_row_and_a_recursive_read_hides_them_all() {
    assert_eq!(
        objects(&format!(
            "ALTER TABLE secrets OWNER TO app;
             {NOTES} GRANT INSERT ON notes TO app;"
        )),
        Vec::<String>::new()
    );
    assert_eq!(
        objects(&format!(
            "CREATE POLICY secrets_self ON secrets FOR SELECT TO app
               USING (id IN (SELECT id FROM secrets));
             {NOTES} GRANT INSERT ON notes TO app;"
        )),
        ["notes.notes_secret"]
    );
    assert_eq!(
        objects(&format!(
            "CREATE POLICY secrets_self ON secrets FOR SELECT TO app
               USING (id IN (SELECT id FROM secrets));
             {NOTES} GRANT INSERT ON notes TO app;
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK (true);"
        )),
        ["notes.notes_secret"]
    );
}

#[test]
fn a_restrictive_policy_still_hides_rows_behind_a_true_one() {
    assert_eq!(
        objects(&format!(
            "CREATE POLICY secrets_all ON secrets FOR SELECT TO app USING (true);
             CREATE POLICY secrets_mine ON secrets AS RESTRICTIVE FOR SELECT TO app USING (id > 0);
             {NOTES} GRANT INSERT ON notes TO app;"
        )),
        ["notes.notes_secret"]
    );
}

#[test]
fn row_security_refusing_the_write_is_clean() {
    assert_eq!(
        objects(&format!(
            "{NOTES} GRANT INSERT, UPDATE ON notes TO app;
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             CREATE POLICY notes_read ON notes FOR SELECT TO app USING (true);"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_write_whose_policies_the_schema_cannot_settle_is_not_reported() {
    assert_eq!(
        objects(&format!(
            "{NOTES} GRANT INSERT ON notes TO app;
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             CREATE POLICY notes_write ON notes FOR INSERT TO CURRENT_USER WITH CHECK (true);"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_check_confining_the_key_to_rows_the_writer_reads_is_clean() {
    for check in [
        "secret_id IN (SELECT id FROM secrets)",
        "secret_id = ANY (ARRAY(SELECT id FROM secrets)) AND id > 0",
        "secret_id IN (SELECT id FROM secrets) OR (id > 0 AND secret_id = (SELECT id FROM secrets))",
        "EXISTS (SELECT 1 FROM secrets s WHERE s.id = notes.secret_id)",
        "EXISTS (SELECT 1 FROM secrets s WHERE s.id = notes.secret_id AND s.id > 0)",
    ] {
        assert_eq!(
            objects(&format!(
                "{NOTES} GRANT INSERT ON notes TO app;
                 ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK ({check});"
            )),
            Vec::<String>::new(),
            "{check}"
        );
    }
}

#[test]
fn a_function_confines_the_key_to_the_rows_the_referenced_policies_admit_through_it() {
    let named = "CREATE POLICY secrets_named ON secrets FOR SELECT TO app
        USING (id = ANY (ARRAY(SELECT allowed_secrets())) OR id = caller_secret());";
    for check in [
        "secret_id = ANY (ARRAY(SELECT allowed_secrets()))",
        "secret_id IN (SELECT allowed_secrets())",
        "secret_id = (SELECT caller_secret())",
        "secret_id = caller_secret() AND id > 0",
        "caller_secret() = secret_id",
        "secret_id = caller_secret() OR secret_id = ANY (ARRAY(SELECT allowed_secrets()))",
    ] {
        for (policies, expected) in [(named, vec![]), ("", vec!["notes.notes_secret"])] {
            assert_eq!(
                objects(&format!(
                    "CREATE FUNCTION allowed_secrets() RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;
                     CREATE FUNCTION caller_secret() RETURNS INT LANGUAGE sql AS $$ SELECT 1 $$;
                     {policies}
                     {NOTES} GRANT INSERT ON notes TO app;
                     ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
                     CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK ({check});"
                )),
                expected,
                "{check} after {policies}"
            );
        }
    }
}

#[test]
fn a_check_leaving_the_key_free_is_reported() {
    for policies in [
        "CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK (id > 0);",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK (secret_id = id);",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (secret_id = ANY (ARRAY(SELECT id FROM notes)));",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (secret_id NOT IN (SELECT id FROM secrets));",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (secret_id IN (SELECT id FROM secrets) OR id > 0);",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (secret_id IN (SELECT id FROM secrets UNION SELECT id FROM notes));",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK ((secret_id, id) IN (SELECT secret_id, 1));",
        // A second permissive arm admits the row without confining the key.
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (secret_id IN (SELECT id FROM secrets));
         CREATE POLICY notes_admin ON notes FOR INSERT TO app WITH CHECK (true);",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK (secret_id = abs(secret_id));",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (secret_id = coalesce(secret_id, 0));",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (secret_id IN (SELECT s FROM generate_series(secret_id, secret_id) AS s));",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (EXISTS (SELECT 1 FROM notes n WHERE n.id = notes.secret_id));",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (EXISTS (SELECT 1 FROM secrets));",
        "CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (EXISTS (SELECT 1 FROM secrets s WHERE s.id = notes.secret_id UNION SELECT 1));",
    ] {
        assert_eq!(
            objects(&format!(
                "{NOTES} GRANT INSERT ON notes TO app;
                 ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
                 {policies}"
            )),
            ["notes.notes_secret"],
            "{policies}"
        );
    }
}

const PAIRS: &str = "CREATE TABLE pairs (a INT, b INT, PRIMARY KEY (a, b));
    ALTER TABLE pairs ENABLE ROW LEVEL SECURITY;";

#[test]
fn a_composite_key_needs_every_column_confined() {
    for (check, expected) in [
        ("a IN (SELECT a FROM pairs)", vec!["links.links_pair"]),
        (
            "b = ANY (ARRAY(SELECT b FROM pairs))",
            vec!["links.links_pair"],
        ),
        ("(a, b) IN (SELECT a, b FROM pairs)", vec![]),
        (
            "a IN (SELECT a FROM pairs) AND b IN (SELECT b FROM pairs)",
            vec![],
        ),
        ("(a, b) = (SELECT a, b FROM pairs LIMIT 1)", vec![]),
        (
            "a = (SELECT a FROM pairs LIMIT 1) AND b = (SELECT b FROM pairs LIMIT 1)",
            vec![],
        ),
        (
            "(a, b) = ((SELECT a FROM pairs LIMIT 1), (SELECT b FROM pairs LIMIT 1))",
            vec![],
        ),
        (
            "EXISTS (SELECT 1 FROM pairs p WHERE p.a = links.a AND p.b = links.b)",
            vec![],
        ),
        (
            "EXISTS (SELECT 1 FROM pairs p WHERE (p.a, p.b) = (links.a, links.b))",
            vec![],
        ),
        (
            "EXISTS (SELECT 1 FROM pairs p WHERE (p.a, p.b, 1) = (links.a, links.b, 1))",
            vec![],
        ),
        (
            "(a, b) IN (SELECT a, b FROM pairs) OR a IN (SELECT a FROM pairs)",
            vec!["links.links_pair"],
        ),
    ] {
        assert_eq!(
            objects(&format!(
                "{PAIRS}
                 CREATE TABLE links (a INT, b INT, CONSTRAINT links_pair FOREIGN KEY (a, b) REFERENCES pairs (a, b));
                 GRANT INSERT ON links TO app;
                 ALTER TABLE links ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY links_write ON links FOR INSERT TO app WITH CHECK ({check});"
            )),
            expected,
            "{check}"
        );
    }
}

#[test]
fn updating_one_column_of_a_key_completed_by_a_stored_one_is_reported() {
    for (a, expected) in [
        ("a INT NOT NULL", vec!["links.links_pair"]),
        ("a INT", vec![]),
    ] {
        assert_eq!(
            objects(&format!(
                "{PAIRS}
                 CREATE TABLE links ({a}, b INT, CONSTRAINT links_pair FOREIGN KEY (a, b) REFERENCES pairs (a, b));
                 GRANT UPDATE (b) ON links TO app;"
            )),
            expected,
            "{a}"
        );
    }
}

#[test]
fn a_restrictive_check_confines_every_arm() {
    assert_eq!(
        objects(&format!(
            "{NOTES} GRANT INSERT ON notes TO app;
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK (true);
             CREATE POLICY notes_key ON notes AS RESTRICTIVE FOR INSERT TO app
               WITH CHECK (secret_id IN (SELECT id FROM secrets));"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn an_update_reported_through_its_own_check() {
    assert_eq!(
        objects(&format!(
            "{NOTES} GRANT INSERT, UPDATE ON notes TO app;
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             CREATE POLICY notes_insert ON notes FOR INSERT TO app
               WITH CHECK (secret_id IN (SELECT id FROM secrets));
             CREATE POLICY notes_update ON notes FOR UPDATE TO app USING (true);"
        )),
        ["notes.notes_secret"]
    );
}

const RESOURCES: &str = "CREATE TABLE resources (
        id INT PRIMARY KEY,
        organization_id INT NOT NULL,
        owner_id INT NOT NULL,
        UNIQUE (organization_id, id)
    );
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    CREATE POLICY resources_select ON resources FOR SELECT TO app USING (owner_id = 1);
    CREATE TABLE grants (
        id INT PRIMARY KEY,
        organization_id INT NOT NULL,
        resource_id INT NOT NULL,
        CONSTRAINT grants_resource FOREIGN KEY (organization_id, resource_id)
            REFERENCES resources (organization_id, id)
    );
    GRANT INSERT ON grants TO app;
    ALTER TABLE grants ENABLE ROW LEVEL SECURITY;";

#[test]
fn a_check_pinning_a_unique_referenced_column_to_a_readable_row_is_clean() {
    for (check, expected) in [
        ("resource_id IN (SELECT id FROM resources)", vec![]),
        (
            "resource_id IN (SELECT resource.id FROM resources resource WHERE resource.owner_id = 1)",
            vec![],
        ),
        (
            "resource_id = ANY (ARRAY(SELECT id FROM resources))",
            vec![],
        ),
        ("resource_id = ANY (SELECT id FROM resources)", vec![]),
        (
            "resource_id = ANY (ARRAY[1, 2])",
            vec!["grants.grants_resource"],
        ),
        ("resource_id = (SELECT id FROM resources LIMIT 1)", vec![]),
        ("(resource_id, id) IN (SELECT id, 1 FROM resources)", vec![]),
        // The wildcard expands to three columns, so `resource_id` meets `organization_id`.
        (
            "(id, resource_id, id, id) IN (SELECT *, id FROM resources)",
            vec!["grants.grants_resource"],
        ),
        (
            "id > 0 AND resource_id IN (SELECT id FROM resources)",
            vec![],
        ),
        (
            "EXISTS (SELECT 1 FROM resources resource WHERE resource.id = grants.resource_id)",
            vec![],
        ),
        (
            "resource_id IN (SELECT owner_id FROM resources)",
            vec!["grants.grants_resource"],
        ),
        (
            "organization_id IN (SELECT organization_id FROM resources)",
            vec!["grants.grants_resource"],
        ),
        (
            "resource_id IN (SELECT id FROM grants)",
            vec!["grants.grants_resource"],
        ),
        (
            "resource_id IN (SELECT id FROM resources UNION SELECT 1)",
            vec!["grants.grants_resource"],
        ),
        // The projected name resolves to the written row, which resources lacks.
        (
            "resource_id IN (SELECT resource_id FROM resources)",
            vec!["grants.grants_resource"],
        ),
        (
            "EXISTS (SELECT 1 FROM resources resource WHERE resource.owner_id = grants.resource_id)",
            vec!["grants.grants_resource"],
        ),
    ] {
        assert_eq!(
            objects(&format!(
                "{RESOURCES}
                 CREATE POLICY grants_insert ON grants FOR INSERT TO app WITH CHECK ({check});"
            )),
            expected,
            "{check}"
        );
    }
}

#[test]
fn a_composite_unique_subset_is_pinned_only_from_one_row() {
    for (deferral, check, expected) in [
        ("", "(a, b) IN (SELECT a, b FROM slots)", vec![]),
        (
            " DEFERRABLE INITIALLY DEFERRED",
            "(a, b) IN (SELECT a, b FROM slots)",
            vec!["uses.uses_slot"],
        ),
        ("", "(b, a) IN (SELECT s.b, s.a FROM slots s)", vec![]),
        (
            "",
            "EXISTS (SELECT 1 FROM slots s WHERE s.a = uses.a AND uses.b = s.b)",
            vec![],
        ),
        (
            "",
            "(a, b) IN (SELECT b, a FROM slots)",
            vec!["uses.uses_slot"],
        ),
        (
            "",
            "a IN (SELECT a FROM slots) AND b IN (SELECT b FROM slots)",
            vec!["uses.uses_slot"],
        ),
        (
            "",
            "(a, b) IN (SELECT x.a, y.b FROM slots x, slots y)",
            vec!["uses.uses_slot"],
        ),
        (
            "",
            "EXISTS (SELECT 1 FROM slots x, slots y WHERE x.a = uses.a AND y.b = uses.b)",
            vec!["uses.uses_slot"],
        ),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE TABLE slots (a INT, b INT, c INT, UNIQUE (a, b){deferral}, UNIQUE (a, b, c));
                 ALTER TABLE slots ENABLE ROW LEVEL SECURITY;
                 CREATE TABLE uses (a INT, b INT, c INT,
                     CONSTRAINT uses_slot FOREIGN KEY (a, b, c) REFERENCES slots (a, b, c));
                 GRANT INSERT ON uses TO app;
                 ALTER TABLE uses ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY uses_write ON uses FOR INSERT TO app WITH CHECK ({check});"
            )),
            expected,
            "{deferral} {check}"
        );
    }
}

#[test]
fn an_arm_forcing_a_key_column_null_checks_nothing() {
    for match_kind in ["", "MATCH SIMPLE", "MATCH FULL"] {
        for (check, expected) in [
            (
                "invitation_id IS NULL OR (organization_id, invitation_id) IN (SELECT organization_id, id FROM invitations)",
                vec![],
            ),
            ("invitation_id IS NULL", vec![]),
            (
                "invitation_id IS NULL OR id > 0",
                vec!["memberships.memberships_invitation"],
            ),
            (
                "note IS NULL OR (organization_id, invitation_id) IN (SELECT organization_id, id FROM invitations)",
                vec!["memberships.memberships_invitation"],
            ),
            (
                "invitation_id IS NOT NULL OR (organization_id, invitation_id) IN (SELECT organization_id, id FROM invitations)",
                vec!["memberships.memberships_invitation"],
            ),
            (
                "(invitation_id IS NULL AND id > 0) OR (note = 'x' AND invitation_id IS NULL)",
                vec![],
            ),
            (
                "(invitation_id IS NULL AND id > 0) OR note = 'x'",
                vec!["memberships.memberships_invitation"],
            ),
            ("invitation_id = id AND id < 0 AND id > 0", vec![]),
            (
                "invitation_id IS NULL AND id IN (SELECT id FROM invitations)",
                vec![],
            ),
            (
                "id > 0 AND id IN (SELECT id FROM invitations)",
                vec!["memberships.memberships_invitation"],
            ),
            ("note = 'x' AND note = 'y'", vec![]),
        ] {
            assert_eq!(
                objects(&format!(
                    "CREATE TABLE invitations (organization_id INT, id INT, PRIMARY KEY (organization_id, id));
                     ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
                     CREATE TABLE memberships (id INT PRIMARY KEY, organization_id INT NOT NULL, invitation_id INT, note TEXT,
                         CONSTRAINT memberships_invitation FOREIGN KEY (organization_id, invitation_id)
                             REFERENCES invitations (organization_id, id) {match_kind});
                     GRANT INSERT ON memberships TO app;
                     ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
                     CREATE POLICY memberships_write ON memberships FOR INSERT TO app WITH CHECK ({check});"
                )),
                expected,
                "{match_kind} {check}"
            );
        }
    }
}

#[test]
fn an_arm_whose_table_checks_force_a_key_column_null_checks_nothing() {
    let pinned = "(kind IN ('folder', 'project') AND id > 0)
        OR (kind = 'owned' AND created_by_id = caller_id())
        OR kind = 'root'";
    let discriminated = "CHECK ((kind = 'owned') = (created_by_id IS NOT NULL))";
    for (kind, check, policy, expected) in [
        ("kind TEXT NOT NULL", discriminated, pinned, vec![]),
        ("kind TEXT", discriminated, pinned, vec![]),
        (
            "kind TEXT NOT NULL",
            "CHECK (kind = 'owned' OR created_by_id IS NULL)",
            pinned,
            vec![],
        ),
        (
            "kind TEXT NOT NULL",
            discriminated,
            "kind IN ('folder', 'owned') OR (kind = 'owned' AND created_by_id = caller_id())",
            vec!["items.items_creator"],
        ),
        (
            "kind TEXT NOT NULL",
            "CHECK ((kind = 'owned') = (created_by_id IS NOT NULL)) NOT ENFORCED",
            pinned,
            vec!["items.items_creator"],
        ),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE FUNCTION caller_id() RETURNS INT LANGUAGE sql STABLE AS
                   $$ SELECT current_setting('app.user_id')::int $$;
                 CREATE TABLE people (id INT PRIMARY KEY);
                 ALTER TABLE people ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY people_select ON people FOR SELECT TO app USING (id = caller_id());
                 CREATE TABLE items (id INT PRIMARY KEY, {kind},
                   created_by_id INT CONSTRAINT items_creator REFERENCES people (id), {check});
                 ALTER TABLE items ENABLE ROW LEVEL SECURITY;
                 GRANT INSERT ON items TO app;
                 CREATE POLICY items_insert ON items FOR INSERT TO app WITH CHECK ({policy});"
            )),
            expected,
            "{kind} {check} {policy}"
        );
    }
}

#[test]
fn an_arm_whose_table_checks_force_one_column_of_a_composite_key_null_checks_nothing() {
    for (check, expected) in [
        ("kind = 'owned' OR owner_id IS NULL", vec![]),
        ("kind = 'owned' OR owner_id > 0", vec!["items.items_owner"]),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE TABLE members (team_id INT, id INT, PRIMARY KEY (team_id, id));
                 ALTER TABLE members ENABLE ROW LEVEL SECURITY;
                 CREATE TABLE items (id INT PRIMARY KEY, kind TEXT NOT NULL, team_id INT, owner_id INT,
                   CONSTRAINT items_owner FOREIGN KEY (team_id, owner_id) REFERENCES members (team_id, id),
                   CHECK ({check}));
                 ALTER TABLE items ENABLE ROW LEVEL SECURITY;
                 GRANT INSERT ON items TO app;
                 CREATE POLICY items_insert ON items FOR INSERT TO app WITH CHECK (kind = 'folder');"
            )),
            expected,
            "{check}"
        );
    }
}

const SLOTS_READ: &str = "template_id = ANY (ARRAY(SELECT readable('reader')))";

/// A typed template whose slot key reaches slots `readable` admits, after a
/// restrictive policy hiding blocked organizations, with the objects
/// `helpers` defines ahead of the tables.
fn slot_schema(readable: &str, check: &str, key: &str, referenced: &str, helpers: &str) -> String {
    format!(
        "CREATE ROLE app;
         CREATE FUNCTION readable(level TEXT) RETURNS SETOF INT LANGUAGE sql STABLE AS $$ SELECT 1 $$;
         CREATE FUNCTION reader_ids() RETURNS INT[] LANGUAGE sql STABLE AS $$ SELECT ARRAY[1] $$;
         CREATE FUNCTION blocking() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ SELECT 1 $$;
         {helpers}
         CREATE TABLE slots (id INT PRIMARY KEY, template_id INT NOT NULL, organization_id INT NOT NULL,
             UNIQUE (id, template_id), UNIQUE (id, template_id, organization_id));
         ALTER TABLE slots ENABLE ROW LEVEL SECURITY;
         CREATE POLICY slots_select ON slots FOR SELECT TO app USING ({readable});
         CREATE POLICY slots_blocked ON slots AS RESTRICTIVE FOR ALL TO app
             USING (NOT (organization_id = ANY (ARRAY(SELECT blocking()))));
         CREATE TABLE typed_templates (id INT PRIMARY KEY, organization_id INT NOT NULL, slot_id INT NOT NULL,
             CONSTRAINT typed_slot FOREIGN KEY ({key}) REFERENCES slots ({referenced}));
         ALTER TABLE typed_templates ENABLE ROW LEVEL SECURITY;
         CREATE POLICY typed_insert ON typed_templates FOR INSERT TO app WITH CHECK ({check});
         CREATE POLICY typed_blocked ON typed_templates AS RESTRICTIVE FOR ALL TO app
             USING (NOT (organization_id = ANY (ARRAY(SELECT blocking()))))
             WITH CHECK (NOT (organization_id = ANY (ARRAY(SELECT blocking()))));
         GRANT SELECT ON slots TO app;
         GRANT INSERT ON typed_templates TO app;"
    )
}

#[test]
fn a_key_column_confined_to_the_set_its_referenced_rows_are_read_through_is_clean() {
    let whole = (
        "slot_id, id, organization_id",
        "id, template_id, organization_id",
    );
    for (check, (key, referenced), declared, expected) in [
        (
            "id = ANY (ARRAY(SELECT readable('reader')))",
            whole,
            false,
            vec![],
        ),
        ("id IN (SELECT readable('reader'))", whole, false, vec![]),
        (
            "id IS NULL OR id = ANY (ARRAY(SELECT readable('reader')))",
            whole,
            false,
            vec![],
        ),
        (
            "slot_id IS NULL OR id = ANY (ARRAY(SELECT readable('reader')))",
            whole,
            false,
            vec![],
        ),
        (
            "id IS NOT NULL OR id = ANY (ARRAY(SELECT readable('reader')))",
            whole,
            false,
            vec!["typed_templates.typed_slot"],
        ),
        (
            "id = ANY (ARRAY(SELECT readable('writer')))",
            whole,
            true,
            vec![],
        ),
        (
            "id = ANY (ARRAY(SELECT readable('writer')))",
            whole,
            false,
            vec!["typed_templates.typed_slot"],
        ),
        (
            "id = ANY (ARRAY(SELECT readable('reader')))",
            ("slot_id, id", "id, template_id"),
            false,
            vec!["typed_templates.typed_slot"],
        ),
        (
            "id = ANY (ARRAY(SELECT readable('any')))",
            whole,
            true,
            vec!["typed_templates.typed_slot"],
        ),
        (
            "id = ANY (ARRAY(SELECT readable('reader'))) OR id > 0",
            whole,
            false,
            vec!["typed_templates.typed_slot"],
        ),
    ] {
        let mut deployment = Deployment::default().with_app_role("app");
        if declared {
            deployment = deployment
                .with_set_within("readable('writer')", "readable('editor')")
                .unwrap()
                .with_set_within("readable('editor')", "readable('reader')")
                .unwrap();
        }
        let mut constrainer: GenericConstrainer<ParserDB> =
            ForeignKeyExistenceOracle::default().into();
        constrainer.set_deployment(deployment);
        let objects: Vec<String> = findings(
            &constrainer,
            "foreign_key_existence_oracle",
            &slot_schema(SLOTS_READ, check, key, referenced, ""),
        )
        .into_iter()
        .map(|(_, object, _)| object)
        .collect();
        assert_eq!(objects, expected, "{check} on ({key})");
    }
}

#[test]
fn a_referenced_policy_implied_through_the_key_part_by_part_is_clean() {
    let blocked = "NOT (organization_id = ANY (ARRAY(SELECT blocking())))";
    let both = format!("({SLOTS_READ}) AND ({blocked})");
    let reader = "id = ANY (ARRAY(SELECT readable('reader')))";
    for (readable, check, expected) in [
        (both.as_str(), reader.to_owned(), vec![]),
        (both.as_str(), format!("{reader} AND {blocked}"), vec![]),
        (
            "(template_id = ANY (reader_ids()))",
            "id = ANY (reader_ids())".to_owned(),
            vec![],
        ),
        (
            "template_id IN (SELECT readable('reader') LIMIT 1)",
            "id IN (SELECT readable('reader'))".to_owned(),
            vec!["typed_templates.typed_slot"],
        ),
    ] {
        let mut constrainer: GenericConstrainer<ParserDB> =
            ForeignKeyExistenceOracle::default().into();
        constrainer.set_deployment(Deployment::default().with_app_role("app"));
        let objects: Vec<String> = findings(
            &constrainer,
            "foreign_key_existence_oracle",
            &slot_schema(
                readable,
                &check,
                "slot_id, id, organization_id",
                "id, template_id, organization_id",
                "",
            ),
        )
        .into_iter()
        .map(|(_, object, _)| object)
        .collect();
        assert_eq!(objects, expected, "{check} into {readable}");
    }
}

/// The typed templates [`slot_schema`] reports under `readable` and `check`,
/// beside `walk()`, a helper selecting `body` over `steps`, which links each
/// template to the templates below it, `seeded()`, a walk from
/// `readable('reader')`, and `leveled(level)`, a walk from `readable(level)`.
fn walked_slots(readable: &str, body: &str, check: &str) -> Vec<String> {
    let seeded = walk_from("SELECT readable('reader')", "SELECT walked.id FROM walked");
    let leveled = walk_from("SELECT readable(level)", "SELECT walked.id FROM walked");
    let sql = slot_schema(
        readable,
        check,
        "slot_id, id, organization_id",
        "id, template_id, organization_id",
        &format!(
            "CREATE TABLE steps (parent_id INT NOT NULL, child_id INT NOT NULL);
             GRANT SELECT ON steps TO app;
             CREATE FUNCTION readable_rows(level TEXT) RETURNS TABLE (template INT)
               LANGUAGE sql STABLE AS $$ SELECT 1 $$;
             CREATE FUNCTION readable_pairs(level TEXT) RETURNS TABLE (template INT, organization INT)
               LANGUAGE sql STABLE AS $$ SELECT 1, 1 $$;
             CREATE FUNCTION seeded() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ {seeded} $$;
             CREATE FUNCTION leveled(level TEXT) RETURNS SETOF INT LANGUAGE sql STABLE AS $$ {leveled} $$;
             CREATE FUNCTION walk() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ {body} $$;"
        ),
    );
    let mut constrainer: GenericConstrainer<ParserDB> = ForeignKeyExistenceOracle::default().into();
    constrainer.set_deployment(Deployment::default().with_app_role("app"));
    findings(&constrainer, "foreign_key_existence_oracle", &sql)
        .into_iter()
        .map(|(_, object, _)| object)
        .collect()
}

const WALKED: &str = "template_id = ANY (ARRAY(SELECT walk()))";

/// A recursive walk over `steps` from the arms `seeds`, reselected by
/// `outer`.
fn walk_from(seeds: &str, outer: &str) -> String {
    format!(
        "WITH RECURSIVE walked (id) AS ({seeds} UNION SELECT step.child_id FROM steps step
         JOIN walked ON walked.id = step.parent_id) {outer}"
    )
}

const READER: &str = "id = ANY (ARRAY(SELECT readable('reader')))";

const PAIRS_TEMPLATE: &str =
    "id IN (SELECT granted.template FROM readable_pairs('reader') granted)";

#[test]
fn a_key_confined_to_the_seed_of_a_recursive_helper_the_referenced_rows_are_read_through_is_clean()
{
    let aliased = "SELECT granted.id FROM readable('reader') granted (id)";
    let outer = "SELECT walked.id FROM walked";
    for (body, check) in [
        (aliased.to_owned(), READER),
        (walk_from("SELECT readable('reader')", outer), READER),
        (walk_from(aliased, outer), READER),
        (
            walk_from(&format!("SELECT readable('writer') UNION {aliased}"), outer),
            READER,
        ),
        (walk_from("(SELECT readable('reader'))", outer), READER),
        (walk_from(aliased, "SELECT id FROM walked"), READER),
        (walk_from(aliased, "SELECT * FROM walked"), READER),
        (
            walk_from(aliased, "SELECT renamed.other FROM walked renamed (other)"),
            READER,
        ),
        (
            format!(
                "WITH RECURSIVE unread (id) AS (SELECT 1),
                 walked (id) AS ({aliased} UNION SELECT step.child_id FROM steps step
                 JOIN walked ON walked.id = step.parent_id) {outer}"
            ),
            READER,
        ),
        (walk_from("SELECT seeded()", outer), READER),
        (format!("SELECT readable('writer') UNION {aliased}"), READER),
        (
            format!("SELECT step.child_id FROM steps step UNION ({aliased})"),
            READER,
        ),
        (
            "SELECT granted.id FROM readable_rows('reader') granted (id)".to_owned(),
            "id IN (SELECT readable_rows('reader'))",
        ),
        (
            "SELECT granted.id FROM readable_pairs('reader') granted (id)".to_owned(),
            PAIRS_TEMPLATE,
        ),
        (
            "SELECT granted.id FROM readable_pairs('reader') granted (id, organization)".to_owned(),
            PAIRS_TEMPLATE,
        ),
    ] {
        assert_eq!(
            walked_slots(WALKED, &body, check),
            Vec::<String>::new(),
            "{body} under {check}"
        );
    }
    assert_eq!(
        walked_slots(
            "template_id = ANY (ARRAY(SELECT leveled('reader')))",
            aliased,
            READER
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_key_a_recursive_helper_may_not_reach_is_reported() {
    let seed = "SELECT readable('reader')";
    for (readable, body, check) in [
        (
            WALKED,
            walk_from("SELECT readable('writer')", "SELECT walked.id FROM walked"),
            READER,
        ),
        (
            WALKED,
            walk_from(seed, "SELECT walked.id FROM walked WHERE walked.id > 0"),
            READER,
        ),
        (
            WALKED,
            walk_from(seed, "SELECT walked.id FROM walked LIMIT 1"),
            READER,
        ),
        (
            WALKED,
            walk_from(seed, "SELECT step.child_id FROM steps step"),
            READER,
        ),
        (WALKED, walk_from(seed, "VALUES (1)"), READER),
        (
            WALKED,
            walk_from(seed, "SELECT walked.id FROM walked, steps"),
            READER,
        ),
        (
            WALKED,
            walk_from(
                seed,
                "SELECT walked.id FROM walked TABLESAMPLE BERNOULLI (50)",
            ),
            READER,
        ),
        (
            WALKED,
            walk_from(seed, "SELECT walked.id + 1 FROM walked"),
            READER,
        ),
        (
            WALKED,
            "WITH RECURSIVE walked (id) AS (SELECT readable('reader') INTERSECT
             SELECT step.child_id FROM steps step) SELECT walked.id FROM walked"
                .to_owned(),
            READER,
        ),
        (
            WALKED,
            "WITH RECURSIVE walked (id) AS (SELECT step.child_id FROM steps step UNION
             SELECT granted.id FROM readable('reader') granted (id) JOIN walked ON walked.id = granted.id)
             SELECT walked.id FROM walked"
                .to_owned(),
            READER,
        ),
        (
            WALKED,
            "SELECT granted.id FROM readable('reader') granted (id) WHERE granted.id > 0".to_owned(),
            READER,
        ),
        (
            WALKED,
            "SELECT granted.id FROM reader_ids() granted (id)".to_owned(),
            "id = ANY (reader_ids())",
        ),
        (
            WALKED,
            "SELECT granted.organization FROM readable_pairs('reader') granted (id, organization)"
                .to_owned(),
            PAIRS_TEMPLATE,
        ),
        (
            WALKED,
            "SELECT granted.id FROM readable_pairs('reader') granted (organization, id)".to_owned(),
            PAIRS_TEMPLATE,
        ),
        (
            SLOTS_READ,
            walk_from(seed, "SELECT walked.id FROM walked"),
            "id = ANY (ARRAY(SELECT walk()))",
        ),
        (
            "template_id = ANY (ARRAY(SELECT leveled('writer')))",
            walk_from(seed, "SELECT walked.id FROM walked"),
            READER,
        ),
        (
            WALKED,
            "SELECT readable('reader') INTERSECT SELECT step.child_id FROM steps step".to_owned(),
            READER,
        ),
    ] {
        assert_eq!(
            walked_slots(readable, &body, check),
            vec!["typed_templates.typed_slot"],
            "{body} under {check}"
        );
    }
}

/// The slots `typed` reaches by pairs, read through `readable()`, a walk
/// over `steps` from the arm `seed`, under a check drawing the pair from
/// `resources_with('writer')`, declared within `resources_with('reader')`.
fn paired_walk(seed: &str) -> Vec<String> {
    objects_under(
        Deployment::default()
            .with_app_role("app")
            .with_set_within("resources_with('writer')", "resources_with('reader')")
            .unwrap(),
        &format!(
            "CREATE ROLE app;
             CREATE FUNCTION resources_with(min_role TEXT) RETURNS TABLE (namespace_id INT, id INT)
               LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT 1, 1 $$;
             CREATE TABLE steps (parent_namespace_id INT, child_namespace_id INT, parent_id INT, child_id INT);
             CREATE FUNCTION readable() RETURNS TABLE (namespace_id INT, id INT)
               LANGUAGE sql STABLE SECURITY DEFINER AS $$
               WITH RECURSIVE readable (namespace_id, id) AS (
                 {seed}
                 UNION
                 SELECT step.child_namespace_id, step.child_id FROM steps step
                 JOIN readable ON (readable.namespace_id, readable.id) = (step.parent_namespace_id, step.parent_id)
               )
               SELECT readable.namespace_id, readable.id FROM readable $$;
             CREATE TABLE slots (namespace_id INT NOT NULL, id INT NOT NULL, PRIMARY KEY (namespace_id, id),
               template_namespace_id INT NOT NULL, template_id INT NOT NULL,
               UNIQUE (namespace_id, id, template_namespace_id, template_id));
             ALTER TABLE slots ENABLE ROW LEVEL SECURITY;
             CREATE POLICY slots_select ON slots FOR SELECT TO app
               USING ((template_namespace_id, template_id) IN (SELECT * FROM readable()));
             GRANT SELECT ON slots TO app;
             CREATE TABLE typed (namespace_id INT NOT NULL, id INT NOT NULL, PRIMARY KEY (namespace_id, id),
               slot_namespace_id INT NOT NULL, slot_id INT NOT NULL,
               CONSTRAINT typed_slot FOREIGN KEY (slot_namespace_id, slot_id, namespace_id, id)
                 REFERENCES slots (namespace_id, id, template_namespace_id, template_id));
             ALTER TABLE typed ENABLE ROW LEVEL SECURITY;
             CREATE POLICY typed_insert ON typed FOR INSERT TO app
               WITH CHECK ((namespace_id, id) IN (SELECT * FROM resources_with('writer')));
             GRANT INSERT ON typed TO app;"
        ),
    )
}

#[test]
fn a_key_pair_confined_to_the_seed_of_a_recursive_helper_is_clean() {
    for seed in [
        "SELECT granted.namespace_id, granted.id FROM resources_with('reader') granted (namespace_id, id)",
        "SELECT granted.namespace, granted.resource FROM resources_with('reader') granted (namespace, resource)",
        "SELECT granted.namespace, granted.id FROM resources_with('reader') granted (namespace)",
        "SELECT granted.namespace_id, granted.id FROM resources_with('reader') granted",
        "SELECT * FROM resources_with('reader')",
    ] {
        assert_eq!(paired_walk(seed), Vec::<String>::new(), "{seed}");
    }
}

#[test]
fn a_key_pair_a_recursive_helper_may_not_seed_is_reported() {
    for seed in [
        "SELECT granted.id, granted.namespace_id FROM resources_with('reader') granted (namespace_id, id)",
        "SELECT granted.namespace_id, granted.id FROM resources_with('reader') granted (id, namespace_id)",
        "SELECT granted.id, granted.namespace FROM resources_with('reader') granted (namespace)",
        "SELECT granted.namespace_id, granted.id FROM resources_with('owner') granted (namespace_id, id)",
        "SELECT granted.namespace_id, granted.id FROM resources_with('reader') granted (namespace_id, id)
         WHERE granted.id > 0",
        "SELECT granted.id, granted.id FROM resources_with('reader') granted (id)",
        "SELECT granted.a, granted.b FROM resources_with('reader') granted (a, b, c)",
    ] {
        assert_eq!(paired_walk(seed), vec!["typed.typed_slot"], "{seed}");
    }
}

/// The keys of resources onto organizations `app` reports, inserting a
/// resource where its organization is among the rows `check` yields and
/// reading an organization where it is among the rows `read` yields, each a
/// subquery over `organizations_with('admin')`.
fn organization_resources(read: &str, check: &str) -> Vec<String> {
    objects_under(
        Deployment::default().with_app_role("app"),
        &format!(
            "CREATE ROLE app;
             CREATE TABLE memberships (organization_namespace_id uuid NOT NULL,
               organization_id uuid NOT NULL, user_id text NOT NULL, role text NOT NULL,
               PRIMARY KEY (organization_namespace_id, organization_id, user_id));
             CREATE FUNCTION organizations_with(wanted text) RETURNS TABLE (namespace_id uuid, id uuid)
               LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
               SELECT membership.organization_namespace_id, membership.organization_id
               FROM public.memberships membership
               WHERE membership.user_id = current_setting('app.user_id', true) AND membership.role = wanted
             $$;
             CREATE TABLE organizations (namespace_id uuid NOT NULL, id uuid NOT NULL,
               PRIMARY KEY (namespace_id, id));
             ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
             CREATE POLICY readable ON organizations FOR SELECT TO app
               USING ((namespace_id, id) IN ({read}));
             GRANT SELECT ON organizations TO app;
             CREATE TABLE resources (id uuid PRIMARY KEY, organization_namespace_id uuid NOT NULL,
               organization_id uuid NOT NULL,
               CONSTRAINT resources_organization FOREIGN KEY (organization_namespace_id, organization_id)
                 REFERENCES organizations (namespace_id, id));
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             CREATE POLICY writable ON resources FOR INSERT TO app
               WITH CHECK ((organization_namespace_id, organization_id) IN ({check}));
             GRANT INSERT ON resources TO app;"
        ),
    )
}

#[test]
fn a_key_confined_by_every_helper_column_projected_by_name_is_clean() {
    for helper in [
        "SELECT * FROM organizations_with('admin')",
        "SELECT namespace_id, id FROM organizations_with('admin')",
        "SELECT namespace_id, id FROM organizations_with('admin') organizations_with(namespace_id, id)",
        "SELECT organizations_with.namespace_id, organizations_with.id FROM organizations_with('admin'::text) organizations_with(namespace_id, id)",
    ] {
        assert_eq!(
            organization_resources(helper, helper),
            Vec::<String>::new(),
            "{helper}"
        );
    }
    assert_eq!(
        organization_resources(
            "SELECT * FROM organizations_with('admin')",
            "SELECT id, namespace_id FROM organizations_with('admin')"
        ),
        ["resources.resources_organization"]
    );
}

/// The typed templates [`slot_schema`] reports when the slots policy states
/// `readable`, the check states `check` and `helpers` defines the helpers
/// both read.
fn read_through(readable: &str, check: &str, helpers: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> = ForeignKeyExistenceOracle::default().into();
    constrainer.set_deployment(Deployment::default().with_app_role("app"));
    findings(
        &constrainer,
        "foreign_key_existence_oracle",
        &slot_schema(
            readable,
            check,
            "slot_id, id, organization_id",
            "id, template_id, organization_id",
            helpers,
        ),
    )
    .into_iter()
    .map(|(_, object, _)| object)
    .collect()
}

/// `walk()` selecting `body`, declared with `header` before `AS`.
fn walk(header: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION walk() RETURNS SETOF INT LANGUAGE sql STABLE {header} AS $$ {body} $$;"
    )
}

#[test]
fn a_helper_body_is_read_only_where_it_yields_what_the_check_reads() {
    let reader = "SELECT readable('reader')";
    let counted = "SELECT readable((SELECT count(*) FROM levels)::text)";
    let levels = "CREATE TABLE levels (id INT); GRANT SELECT ON levels TO app;";
    let counted_check = format!("id = ANY (ARRAY({counted}))");
    let rows = "CREATE FUNCTION readable_rows(level TEXT) RETURNS TABLE (template INT)
        LANGUAGE sql STABLE AS $$ SELECT 1 $$;";
    let rows_read = "template_id IN (SELECT share.template FROM readable_rows('reader') share)";
    let rows_check = "id IN (SELECT readable_rows('reader'))";
    let walked = WALKED;
    for (readable, check, helpers, expected) in [
        (walked, READER, walk("", reader), vec![]),
        (
            walked,
            READER,
            walk("SET work_mem = '64kB'", reader),
            vec!["typed_templates.typed_slot"],
        ),
        (
            walked,
            READER,
            walk("SET search_path = public, pg_temp", reader),
            vec![],
        ),
        (
            walked,
            READER,
            walk("SET search_path = pg_catalog, pg_temp", reader),
            vec!["typed_templates.typed_slot"],
        ),
        (
            walked,
            counted_check.as_str(),
            format!("{levels} {}", walk("", counted)),
            vec![],
        ),
        (
            walked,
            counted_check.as_str(),
            format!("{levels} {}", walk("SECURITY DEFINER", counted)),
            vec!["typed_templates.typed_slot"],
        ),
        (rows_read, rows_check, rows.to_owned(), vec![]),
        (
            rows_read,
            rows_check,
            format!(
                "{rows} CREATE FUNCTION readable_rows(level INT) RETURNS TABLE (template INT)
                   LANGUAGE sql STABLE AS $$ SELECT 1 $$;"
            ),
            vec!["typed_templates.typed_slot"],
        ),
    ] {
        assert_eq!(
            read_through(readable, check, &helpers),
            expected,
            "{helpers} under {check}"
        );
    }
}

const GRANTEES: &str = "CREATE TABLE grantees (id INT, kind TEXT, PRIMARY KEY (id, kind));
    ALTER TABLE grantees ENABLE ROW LEVEL SECURITY;";

const USERS: &str = "CREATE TABLE users (
        id INT PRIMARY KEY,
        kind TEXT NOT NULL,
        CONSTRAINT users_grantee FOREIGN KEY (id, kind) REFERENCES grantees (id, kind)
    );
    GRANT INSERT ON users TO app;";

const WRITTEN: &str =
    "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind) ON CONFLICT (id, kind) DO NOTHING;";

const BEFORE_INSERT: &str = "CREATE TRIGGER write_grantee BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION write_grantee();";

/// A trigger function on `users` running `body` and returning `NEW`.
fn writer(body: &str) -> String {
    format!(
        "CREATE FUNCTION write_grantee() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
         BEGIN {body} RETURN NEW; END $$;"
    )
}

/// A `BEFORE INSERT` trigger on `users` named `name` that sets `NEW.kind`.
fn kind_rewriter(name: &str) -> String {
    format!(
        "CREATE FUNCTION {name}() RETURNS TRIGGER LANGUAGE plpgsql AS $$
         BEGIN NEW.kind := 'team'; RETURN NEW; END $$;
         CREATE TRIGGER {name} BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION {name}();"
    )
}

#[test]
fn a_before_trigger_writing_the_referenced_row_from_new_is_clean() {
    for body in [
        WRITTEN,
        "INSERT INTO public.grantees (kind, id) VALUES (NEW.kind, NEW.id) ON CONFLICT DO NOTHING;",
        "INSERT INTO grantees (id, kind) VALUES ((NEW.id), NEW.kind)
           ON CONFLICT ON CONSTRAINT grantees_pkey DO NOTHING;",
        "IF NEW.id < 0 THEN RETURN NULL; END IF; INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind)
           ON CONFLICT (kind, id) DO NOTHING; NEW.created := true;",
        "INSERT INTO grantees VALUES (NEW.id, 'user'), (NEW.id, NEW.kind) ON CONFLICT DO NOTHING;",
        &format!("FOR i IN 1..2 LOOP NULL; END LOOP; WHILE false LOOP NULL; END LOOP; {WRITTEN}"),
    ] {
        assert_eq!(
            objects(&format!(
                "{GRANTEES} {USERS} ALTER TABLE users ADD COLUMN created BOOLEAN;
                 {} {BEFORE_INSERT}",
                writer(body)
            )),
            Vec::<String>::new(),
            "{body}"
        );
    }
    // Triggers fire in name order, so this rewrite reaches the written row.
    assert_eq!(
        objects(&format!(
            "{GRANTEES} {USERS} {} {BEFORE_INSERT} {}",
            writer(WRITTEN),
            kind_rewriter("rewrite_kind")
        )),
        Vec::<String>::new()
    );
    // An AFTER trigger and a plain index on the parent leave the written row alone.
    assert_eq!(
        objects(&format!(
            "{GRANTEES} {USERS} {} {BEFORE_INSERT}
             CREATE INDEX grantees_kind ON grantees (kind);
             CREATE FUNCTION note_grantee() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN RETURN NULL; END $$;
             CREATE TRIGGER note_grantee AFTER INSERT ON grantees FOR EACH ROW EXECUTE FUNCTION note_grantee();",
            writer(WRITTEN)
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_trigger_write_that_can_fail_or_miss_the_key_is_reported() {
    for body in [
        "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind);",
        "INSERT INTO grantees (id, kind) VALUES (NEW.id, 'user') ON CONFLICT DO NOTHING;",
        "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind::varchar(1)) ON CONFLICT DO NOTHING;",
        "INSERT INTO grantees (id, kind) (SELECT NEW.id, NEW.kind) ON CONFLICT DO NOTHING;",
        "INSERT INTO grantees (id, kind) SELECT id, kind FROM grantees ON CONFLICT DO NOTHING;",
        &format!("IF NEW.kind = 'user' THEN {WRITTEN} END IF;"),
        &format!("{WRITTEN} NEW.kind := 'team';"),
        &format!("{WRITTEN} SELECT 'team' INTO NEW.kind;"),
        &format!("{WRITTEN} DELETE FROM grantees WHERE id = NEW.id;"),
        &format!("BEGIN {WRITTEN} PERFORM 1 / 0; EXCEPTION WHEN division_by_zero THEN NULL; END;"),
        "EXECUTE 'INSERT INTO grantees VALUES ($1, $2) ON CONFLICT DO NOTHING' USING NEW.id, NEW.kind;",
        &format!("DECLARE new RECORD; BEGIN {WRITTEN} END;"),
        &format!("FOR new IN 1..1 LOOP {WRITTEN} END LOOP;"),
        &format!("{WRITTEN} FOR NEW.kind IN SELECT 'team' LOOP NULL; END LOOP;"),
        &format!(
            "DECLARE cur CURSOR FOR SELECT 'team'; BEGIN {WRITTEN} OPEN cur; FETCH cur INTO NEW.kind; CLOSE cur; END;"
        ),
        &format!("{WRITTEN} GET DIAGNOSTICS NEW.kind = ROW_COUNT;"),
    ] {
        assert_eq!(
            objects(&format!(
                "{GRANTEES} {USERS} {} {BEFORE_INSERT}",
                writer(body)
            )),
            ["users.users_grantee"],
            "{body}"
        );
    }
    assert_eq!(
        objects(&format!(
            "{GRANTEES} {USERS}
             CREATE FUNCTION forget_grantee(target INT) RETURNS VOID LANGUAGE plpgsql AS $$
             BEGIN DELETE FROM grantees WHERE id = target; END $$;
             {} {BEFORE_INSERT}",
            writer(&format!("{WRITTEN} PERFORM forget_grantee(NEW.id);"))
        )),
        ["users.users_grantee"]
    );
}

#[test]
fn a_parent_that_can_refuse_or_skip_the_written_row_is_reported() {
    let skipping = "CREATE FUNCTION skip_grantee() RETURNS TRIGGER LANGUAGE plpgsql AS $$
        BEGIN RETURN NULL; END $$;
        CREATE TRIGGER skip_grantee BEFORE INSERT ON grantees FOR EACH ROW EXECUTE FUNCTION skip_grantee();";
    for (parent, body) in [
        ("CREATE UNIQUE INDEX grantees_id ON grantees (id);", WRITTEN),
        (
            "CREATE UNIQUE INDEX grantees_id ON grantees (id);",
            "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind) ON CONFLICT DO NOTHING;",
        ),
        (
            "CREATE UNIQUE INDEX grantees_kind ON grantees (lower(kind), id);",
            WRITTEN,
        ),
        (skipping, WRITTEN),
    ] {
        assert_eq!(
            objects(&format!(
                "{GRANTEES} {parent} {USERS} {} {BEFORE_INSERT}",
                writer(body)
            )),
            ["users.users_grantee"],
            "{parent} {body}"
        );
    }
}

#[test]
fn a_trigger_that_may_not_write_the_row_first_is_reported() {
    let rewriting = format!("{BEFORE_INSERT} {}", kind_rewriter("write_kind"));
    for (users, trigger) in [
        (
            USERS,
            "CREATE TRIGGER write_grantee AFTER INSERT ON users FOR EACH ROW EXECUTE FUNCTION write_grantee();",
        ),
        (
            USERS,
            "CREATE TRIGGER write_grantee BEFORE INSERT ON users FOR EACH ROW
               WHEN (NEW.kind = 'user') EXECUTE FUNCTION write_grantee();",
        ),
        (USERS, rewriting.as_str()),
        (
            "CREATE TABLE users (
                 id INT PRIMARY KEY,
                 kind TEXT GENERATED ALWAYS AS ('user') STORED,
                 CONSTRAINT users_grantee FOREIGN KEY (id, kind) REFERENCES grantees (id, kind)
             );
             GRANT INSERT ON users TO app;",
            BEFORE_INSERT,
        ),
    ] {
        assert_eq!(
            objects(&format!("{GRANTEES} {users} {} {trigger}", writer(WRITTEN))),
            ["users.users_grantee"],
            "{users} {trigger}"
        );
    }
}

#[test]
fn a_trigger_covers_the_writes_it_fires_on() {
    let update_only = ["'app' through UPDATE whether"];
    for (events, expected) in [
        ("INSERT", &update_only[..]),
        ("INSERT OR UPDATE", &[]),
        ("INSERT OR UPDATE OF kind", &update_only),
        ("INSERT OR UPDATE OF kind, id", &[]),
    ] {
        let findings = reported(&format!(
            "{GRANTEES} {USERS} GRANT UPDATE ON users TO app; {}
             CREATE TRIGGER write_grantee BEFORE {events} ON users FOR EACH ROW
               EXECUTE FUNCTION write_grantee();",
            writer(WRITTEN)
        ));
        assert_eq!(findings.len(), expected.len(), "{events}: {findings:?}");
        for ((_, message), probe) in findings.iter().zip(expected) {
            assert!(message.contains(probe), "{events}: {message}");
        }
    }
}

const PERFORMED_RUNS: &str = "CREATE FUNCTION caller_id() RETURNS INT LANGUAGE sql STABLE AS
        $$ SELECT current_setting('app.user_id')::int $$;
    CREATE TABLE people (id INT PRIMARY KEY);
    ALTER TABLE people ENABLE ROW LEVEL SECURITY;
    CREATE POLICY people_select ON people FOR SELECT TO app USING (id = caller_id());
    CREATE TABLE runs (
        id INT PRIMARY KEY,
        performed_by_id INT CONSTRAINT runs_performer REFERENCES people (id),
        note TEXT
    );
    ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
    CREATE POLICY runs_select ON runs FOR SELECT TO app USING (true);
    CREATE POLICY runs_update ON runs FOR UPDATE TO app USING (true) WITH CHECK (true);
    GRANT SELECT, UPDATE (performed_by_id, note) ON runs TO app;";

const NAMES_OTHER: &str = "IF NEW.performed_by_id IS DISTINCT FROM caller_id() THEN
        RAISE EXCEPTION 'performer % is not the caller', NEW.performed_by_id;
    END IF;";

const PERFORMER_SET: &str = "WHEN (NEW.performed_by_id IS DISTINCT FROM OLD.performed_by_id AND NEW.performed_by_id IS NOT NULL)";

/// Objects of every finding on the runs schema, with `extra` after it and a
/// trigger `runs_performer` firing `BEFORE {events}` for each row under
/// `when`, running `body` before it returns `NEW` with `header` on its
/// function.
fn confined_runs(header: &str, body: &str, events: &str, when: &str, extra: &str) -> Vec<String> {
    objects(&format!(
        "{PERFORMED_RUNS} {extra}
         CREATE FUNCTION require_performer() RETURNS TRIGGER LANGUAGE plpgsql {header} AS $$
         BEGIN {body} RETURN NEW; END $$;
         CREATE TRIGGER runs_performer BEFORE {events} ON runs FOR EACH ROW {when}
           EXECUTE FUNCTION require_performer();"
    ))
}

#[test]
fn a_before_trigger_confining_the_key_to_readable_rows_is_clean() {
    let unchanged_first = format!(
        "IF NEW.performed_by_id IS NOT DISTINCT FROM OLD.performed_by_id THEN RETURN NEW; END IF; {NAMES_OTHER}"
    );
    for (body, events, when) in [
        (NAMES_OTHER, "UPDATE OF performed_by_id", PERFORMER_SET),
        (NAMES_OTHER, "UPDATE OF performed_by_id, note", ""),
        (NAMES_OTHER, "INSERT OR UPDATE", "WHEN (NEW.performed_by_id IS NOT NULL)"),
        (
            "IF NEW.performed_by_id IS NOT NULL AND NEW.performed_by_id IS DISTINCT FROM caller_id() THEN
               RAISE EXCEPTION 'not the caller';
             END IF;",
            "UPDATE",
            "",
        ),
        (
            "IF NEW.performed_by_id IS NULL OR NEW.performed_by_id = caller_id() THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not the caller';",
            "UPDATE",
            "",
        ),
        (unchanged_first.as_str(), "UPDATE OF performed_by_id", ""),
        (
            "IF NEW.performed_by_id IS DISTINCT FROM caller_id() THEN RETURN NULL; END IF;",
            "UPDATE",
            "",
        ),
        (
            &format!("NEW.note := trim(NEW.note); {NAMES_OTHER} RAISE NOTICE 'checked';"),
            "UPDATE",
            "",
        ),
        (
            "IF NOT (NEW.performed_by_id IS DISTINCT FROM caller_id()) THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not the caller';",
            "UPDATE",
            "",
        ),
        (
            &format!("FOR i IN 1..2 LOOP NULL; END LOOP; ASSERT NEW.note IS NOT NULL; {NAMES_OTHER}"),
            "DELETE OR UPDATE",
            "WHEN ((OLD.performed_by_id) IS DISTINCT FROM NEW.performed_by_id)",
        ),
        (
            "IF NEW.performed_by_id IS DISTINCT FROM caller_id() AND NEW.performed_by_id IS NOT NULL THEN
               RAISE EXCEPTION 'not the caller';
             END IF;",
            "UPDATE",
            "",
        ),
        (
            "IF NEW.performed_by_id = caller_id() THEN RETURN NEW; END IF;
             IF NEW.performed_by_id IS NULL THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not the caller';",
            "UPDATE",
            "",
        ),
        (
            &format!(
                "DECLARE note_row RECORD;
                 BEGIN FOR note_row IN SELECT note FROM runs LOOP NULL; END LOOP; END;
                 {NAMES_OTHER}"
            ),
            "UPDATE",
            "",
        ),
    ] {
        assert_eq!(
            confined_runs("", body, events, when, ""),
            Vec::<String>::new(),
            "{events} {when} {body}"
        );
    }
    let inserting = "CREATE POLICY runs_insert ON runs FOR INSERT TO app
          WITH CHECK (performed_by_id IS NULL OR performed_by_id = caller_id());
        GRANT INSERT ON runs TO app;";
    assert_eq!(
        confined_runs(
            "",
            NAMES_OTHER,
            "UPDATE OF performed_by_id",
            PERFORMER_SET,
            inserting
        ),
        Vec::<String>::new()
    );
    // A trigger confines an insert the same way, the insert check letting any key through.
    let unchecked_insert = "CREATE POLICY runs_insert ON runs FOR INSERT TO app WITH CHECK (true);
        GRANT INSERT ON runs TO app;";
    for (events, expected) in [
        ("INSERT OR UPDATE", Vec::<String>::new()),
        ("UPDATE", vec!["runs.runs_performer".to_owned()]),
    ] {
        assert_eq!(
            confined_runs("", NAMES_OTHER, events, "", unchecked_insert),
            expected,
            "{events}"
        );
    }
}

#[test]
fn a_before_trigger_keeping_unchecked_rows_on_their_own_paths_is_clean() {
    for (body, events, when) in [
        ("RAISE EXCEPTION 'runs are closed';", "UPDATE", ""),
        (
            "IF NEW.performed_by_id IS NULL THEN RETURN NEW; END IF; RAISE EXCEPTION 'performers are fixed';",
            "UPDATE",
            "",
        ),
        (
            "IF NEW.performed_by_id IS NULL THEN
               IF NEW.note IS NULL THEN RETURN NEW; END IF;
               RETURN NEW;
             END IF;
             RAISE EXCEPTION 'performers are fixed';",
            "UPDATE",
            "",
        ),
        (
            "IF (NEW.performed_by_id IS NULL) THEN RETURN NEW; END IF;
             IF NEW.performed_by_id = caller_id() THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not the caller';",
            "UPDATE",
            "",
        ),
        (
            "IF NEW.performed_by_id IS NULL AND NEW.note IS NULL THEN RETURN NEW; END IF;
             IF NEW.performed_by_id = caller_id() THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not the caller';",
            "UPDATE",
            "",
        ),
        (
            "IF NOT NEW.performed_by_id IS NOT NULL THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'performers are fixed';",
            "UPDATE",
            "",
        ),
    ] {
        assert_eq!(
            confined_runs("", body, events, when, ""),
            Vec::<String>::new(),
            "{body}"
        );
    }
}

#[test]
fn a_before_trigger_pinned_to_its_path_or_repeated_is_clean() {
    assert_eq!(
        confined_runs("SET search_path = public", NAMES_OTHER, "UPDATE", "", ""),
        Vec::<String>::new()
    );
    assert_eq!(
        objects(&format!(
            "{PERFORMED_RUNS}
             CREATE FUNCTION require_performer() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN {NAMES_OTHER} RETURN NEW; END $$;
             CREATE TRIGGER runs_performer BEFORE UPDATE ON runs FOR EACH ROW
               EXECUTE FUNCTION require_performer();
             CREATE TRIGGER runs_performer_again BEFORE UPDATE ON runs FOR EACH ROW
               EXECUTE FUNCTION require_performer();"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_trigger_off_the_checked_write_may_rewrite_the_key() {
    let reassign = "CREATE FUNCTION reassign() RETURNS TRIGGER LANGUAGE plpgsql AS $$
        BEGIN NEW.performed_by_id := 2; RETURN NEW; END $$;";
    for trigger in [
        "AFTER UPDATE ON runs FOR EACH ROW",
        "BEFORE UPDATE ON runs FOR EACH STATEMENT",
        "BEFORE INSERT OR DELETE ON runs FOR EACH ROW",
    ] {
        let extra = format!(
            "{reassign} CREATE TRIGGER runs_reassign {trigger} EXECUTE FUNCTION reassign();"
        );
        assert_eq!(
            confined_runs("", NAMES_OTHER, "UPDATE", "", &extra),
            Vec::<String>::new(),
            "{trigger}"
        );
    }
    let disabled = format!(
        "{reassign} CREATE TRIGGER runs_reassign BEFORE UPDATE ON runs FOR EACH ROW
           EXECUTE FUNCTION reassign();
         ALTER TABLE runs DISABLE TRIGGER runs_reassign;"
    );
    assert_eq!(
        confined_runs("", NAMES_OTHER, "UPDATE", "", &disabled),
        Vec::<String>::new()
    );
}

#[test]
fn a_before_trigger_that_lets_another_key_through_is_reported() {
    let rewriter = "CREATE FUNCTION reassign() RETURNS TRIGGER LANGUAGE plpgsql AS $$
        BEGIN NEW.performed_by_id := 2; RETURN NEW; END $$;
        CREATE TRIGGER runs_reassign BEFORE UPDATE ON runs FOR EACH ROW EXECUTE FUNCTION reassign();";
    for (header, body, events, when, extra) in [
        (
            "",
            "IF NEW.performed_by_id <> caller_id() THEN RAISE EXCEPTION 'not the caller'; END IF;".to_owned(),
            "UPDATE",
            "",
            "",
        ),
        (
            "",
            "IF NOT (NEW.performed_by_id = caller_id()) THEN RAISE EXCEPTION 'not the caller'; END IF;".to_owned(),
            "UPDATE",
            "",
            "",
        ),
        (
            "",
            "ASSERT NEW.performed_by_id IS NOT DISTINCT FROM caller_id();".to_owned(),
            "UPDATE",
            "",
            "",
        ),
        (
            "",
            "IF NEW.performed_by_id IS DISTINCT FROM 1 THEN RAISE EXCEPTION 'not the first'; END IF;".to_owned(),
            "UPDATE",
            "",
            "",
        ),
        (
            "",
            "IF NEW.performed_by_id IS DISTINCT FROM caller_id() THEN RAISE NOTICE 'not the caller'; END IF;".to_owned(),
            "UPDATE",
            "",
            "",
        ),
        (
            "",
            format!("BEGIN {NAMES_OTHER} EXCEPTION WHEN raise_exception THEN NULL; END;"),
            "UPDATE",
            "",
            "",
        ),
        (
            "",
            format!("{NAMES_OTHER} NEW.performed_by_id := NEW.performed_by_id + 1;"),
            "UPDATE",
            "",
            "",
        ),
        (
            "",
            format!("IF NEW.note IS NULL THEN RETURN NEW; END IF; {NAMES_OTHER}"),
            "UPDATE",
            "",
            "",
        ),
        ("", NAMES_OTHER.to_owned(), "UPDATE OF note", "", ""),
        (
            "",
            NAMES_OTHER.to_owned(),
            "UPDATE",
            "WHEN (NEW.performed_by_id <> OLD.performed_by_id)",
            "",
        ),
        ("", NAMES_OTHER.to_owned(), "UPDATE", "WHEN (NEW.note IS NOT NULL)", ""),
        ("", NAMES_OTHER.to_owned(), "INSERT", "", ""),
        (
            "",
            format!("FOR new IN 1..1 LOOP NULL; END LOOP; {NAMES_OTHER}"),
            "UPDATE",
            "",
            "",
        ),
        ("SECURITY DEFINER", NAMES_OTHER.to_owned(), "UPDATE", "", ""),
        ("SET app.user_id = '1'", NAMES_OTHER.to_owned(), "UPDATE", "", ""),
        ("", NAMES_OTHER.to_owned(), "UPDATE", "", rewriter),
    ] {
        assert_eq!(
            confined_runs(header, &body, events, when, extra),
            ["runs.runs_performer"],
            "{header} {events} {when} {body} {extra}"
        );
    }
}

#[test]
fn a_before_trigger_reading_the_key_only_in_part_is_reported() {
    for (header, body, when, extra) in [
        ("", NAMES_OTHER, "WHEN (NEW.performed_by_id = caller_id())", ""),
        (
            "",
            "IF NEW.performed_by_id = caller_id() OR NEW.performed_by_id = 0 THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not the caller';",
            "",
            "",
        ),
        (
            "",
            "IF NEW.note IS NULL AND NEW.performed_by_id IS DISTINCT FROM caller_id() THEN
               RAISE EXCEPTION 'not the caller';
             END IF;",
            "",
            "",
        ),
        (
            "",
            "IF NEW.performed_by_id = caller_id() AND NEW.performed_by_id > 0 THEN
               RAISE EXCEPTION 'the caller';
             END IF;",
            "",
            "",
        ),
        (
            "",
            "IF NEW.performed_by_id IS NULL OR NEW.note IS NULL THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'performers are fixed';",
            "",
            "",
        ),
        (
            "",
            "DECLARE new runs;
             BEGIN
               IF new.performed_by_id IS DISTINCT FROM caller_id() THEN RAISE EXCEPTION 'not the caller'; END IF;
             END;",
            "",
            "",
        ),
        (
            "",
            "IF NEW.performed_by_id IS DISTINCT FROM OLD.id THEN RAISE EXCEPTION 'not the run'; END IF;",
            "",
            "",
        ),
        (
            "",
            "IF NEW.performed_by_id IS NOT DISTINCT FROM NEW.performed_by_id THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not the run';",
            "",
            "",
        ),
        (
            "SET search_path = shadow, public",
            NAMES_OTHER,
            "",
            "CREATE SCHEMA shadow;
             CREATE FUNCTION shadow.caller_id() RETURNS INT LANGUAGE sql STABLE AS $$ SELECT 1 $$;",
        ),
        (
            "",
            NAMES_OTHER,
            "",
            "CREATE FUNCTION native_stamp() RETURNS TRIGGER LANGUAGE c AS 'stamp', 'native_stamp';
             CREATE TRIGGER runs_stamp BEFORE UPDATE ON runs FOR EACH ROW EXECUTE FUNCTION native_stamp();",
        ),
        (
            "",
            NAMES_OTHER,
            "",
            "CREATE TRIGGER runs_suppress BEFORE UPDATE ON runs FOR EACH ROW
               EXECUTE FUNCTION suppress_redundant_updates_trigger();",
        ),
    ] {
        assert_eq!(
            confined_runs(header, body, "UPDATE", when, extra),
            ["runs.runs_performer"],
            "{header} {when} {body} {extra}"
        );
    }
}

#[test]
fn a_before_trigger_writing_the_key_after_testing_it_is_reported() {
    for write in [
        "SELECT 2 INTO NEW.performed_by_id;",
        "EXECUTE 'SELECT 1';",
        "DECLARE performers CURSOR FOR SELECT 2;
         BEGIN OPEN performers; FETCH performers INTO NEW.performed_by_id; END;",
        "GET DIAGNOSTICS NEW.performed_by_id = ROW_COUNT;",
    ] {
        assert_eq!(
            confined_runs("", &format!("{NAMES_OTHER} {write}"), "UPDATE", "", ""),
            ["runs.runs_performer"],
            "{write}"
        );
    }
}

/// A body raising unless `test`, false where `NULL`, holds of `NEW`.
fn requiring(test: &str) -> String {
    format!(
        "IF NOT coalesce({test}, false) THEN
           RAISE EXCEPTION 'performer % is not readable', NEW.performed_by_id;
         END IF;"
    )
}

#[test]
fn a_before_trigger_confining_the_key_to_rows_its_query_reads_is_clean() {
    for (header, body) in [
        (
            "",
            requiring("NEW.performed_by_id IN (SELECT person.id FROM people person)"),
        ),
        (
            "SET search_path = pg_catalog, pg_temp",
            requiring("NEW.performed_by_id IN (SELECT person.id FROM public.people person)"),
        ),
        (
            "",
            requiring("NEW.performed_by_id IN (SELECT id FROM people WHERE id > 0)"),
        ),
        (
            "",
            requiring("NEW.performed_by_id = ANY (ARRAY(SELECT person.id FROM people person))"),
        ),
        (
            "",
            requiring(
                "(NEW.performed_by_id IN (SELECT person.id FROM people person))
                 OR (NEW.performed_by_id IS NULL AND NEW.note IS NOT NULL)",
            ),
        ),
        (
            "",
            "IF NOT EXISTS (SELECT 1 FROM people person WHERE person.id = NEW.performed_by_id) THEN
               RAISE EXCEPTION 'not readable';
             END IF;"
                .to_owned(),
        ),
        (
            "",
            "IF NEW.performed_by_id IN (SELECT person.id FROM people person) THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not readable';"
                .to_owned(),
        ),
        (
            "",
            requiring(
                "EXISTS (SELECT 1 FROM people person WHERE person.id = NEW.performed_by_id
                   AND person.id IN (SELECT other.id FROM people other))",
            ),
        ),
        (
            "",
            requiring("NEW.performed_by_id IN (SELECT person.id FROM people person ORDER BY person.id)"),
        ),
        (
            "",
            format!(
                "{} {}",
                requiring("NEW.performed_by_id IN (SELECT person.id FROM people person)"),
                requiring("EXISTS (SELECT 1 FROM people person WHERE person.id = NEW.performed_by_id)"),
            ),
        ),
    ] {
        assert_eq!(
            confined_runs(
                header,
                &body,
                "UPDATE OF performed_by_id",
                PERFORMER_SET,
                ""
            ),
            Vec::<String>::new(),
            "{header} {body}"
        );
    }
}

#[test]
fn a_before_trigger_whose_query_reads_otherwise_than_a_check_is_reported() {
    for (header, body, extra) in [
        (
            "",
            format!(
                "DECLARE performed_by_id INT := 2;
                 BEGIN {} END;",
                requiring("EXISTS (SELECT 1 FROM people person WHERE person.id = performed_by_id)")
            ),
            "",
        ),
        (
            "",
            format!(
                "DECLARE id INT := 2;
                 BEGIN {} END;",
                requiring("NEW.performed_by_id IN (SELECT id FROM people)")
            ),
            "",
        ),
        (
            "",
            requiring("NEW.performed_by_id IN (SELECT run.performed_by_id FROM runs run)"),
            "",
        ),
        (
            "",
            requiring("NEW.performed_by_id IN (SELECT NEW.performed_by_id FROM people)"),
            "",
        ),
        (
            "SET search_path = shadow, public",
            requiring("NEW.performed_by_id IN (SELECT person.id FROM people person)"),
            "CREATE SCHEMA shadow;
             CREATE TABLE shadow.people (id INT PRIMARY KEY);",
        ),
        (
            "SECURITY DEFINER",
            requiring("NEW.performed_by_id IN (SELECT person.id FROM people person)"),
            "",
        ),
        (
            "",
            requiring(
                "EXISTS (SELECT 1 FROM people person WHERE person.id = NEW.performed_by_id
                   AND person.id IN (SELECT other.id FROM
                     (SELECT * FROM people UNION SELECT * FROM generate_series(1, 1)) other))",
            ),
            "",
        ),
        (
            "",
            requiring(
                "EXISTS (SELECT 1 FROM people person WHERE person.id = NEW.performed_by_id
                   AND person.id IN (SELECT other.id FROM people other ORDER BY other.id))",
            ),
            "",
        ),
    ] {
        assert_eq!(
            confined_runs(
                header,
                &body,
                "UPDATE OF performed_by_id",
                PERFORMER_SET,
                extra
            ),
            ["runs.runs_performer"],
            "{header} {body} {extra}"
        );
    }
}

#[test]
fn a_before_trigger_query_naming_an_unresolvable_relation_or_column_fails_the_lookup() {
    let invalid_name: fn(&LookupError) -> bool =
        |error| matches!(error, LookupError::InvalidObjectName { .. });
    let ambiguous: fn(&LookupError) -> bool =
        |error| matches!(error, LookupError::AmbiguousTableLookup { .. });
    for (test, expected) in [
        (
            "NEW.performed_by_id IN (SELECT person.id FROM elsewhere.public.people person)",
            invalid_name,
        ),
        (
            "NEW.performed_by_id IN (SELECT id FROM people person, people other)",
            ambiguous,
        ),
    ] {
        let mut constrainer: GenericConstrainer<ParserDB> =
            ForeignKeyExistenceOracle::default().into();
        constrainer.set_deployment(Deployment::default().with_app_role("app"));
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            &format!(
                "{SECRETS} {PERFORMED_RUNS}
             CREATE FUNCTION require_performer() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN {} RETURN NEW; END $$;
             CREATE TRIGGER runs_performer BEFORE UPDATE OF performed_by_id ON runs FOR EACH ROW
               {PERFORMER_SET} EXECUTE FUNCTION require_performer();",
                requiring(test)
            ),
        )
        .expect("schema parses");
        let diagnostics = constrainer.diagnostics(&database);
        assert!(
            matches!(diagnostics.as_slice(), [Error::Lookup(error)] if expected(error)),
            "{test}: {diagnostics:?}"
        );
    }
}

#[test]
fn a_key_column_named_like_its_referenced_column_reads_the_written_row() {
    let holders = |test: &str| {
        objects(&format!(
            "CREATE TABLE holders (holder_id INT PRIMARY KEY);
             ALTER TABLE holders ENABLE ROW LEVEL SECURITY;
             CREATE POLICY holders_read ON holders FOR SELECT TO app USING (holder_id = 1);
             GRANT SELECT ON holders TO app;
             CREATE TABLE holdings (
                 id INT PRIMARY KEY,
                 holder_id INT CONSTRAINT holdings_holder REFERENCES holders (holder_id)
             );
             ALTER TABLE holdings ENABLE ROW LEVEL SECURITY;
             CREATE POLICY holdings_read ON holdings FOR SELECT TO app USING (true);
             CREATE POLICY holdings_update ON holdings FOR UPDATE TO app USING (true) WITH CHECK (true);
             GRANT SELECT, UPDATE ON holdings TO app;
             CREATE FUNCTION require_holder() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN
                 IF NOT coalesce({test}, false) THEN RAISE EXCEPTION 'holder is not readable'; END IF;
                 RETURN NEW;
             END $$;
             CREATE TRIGGER holdings_holder BEFORE UPDATE OF holder_id ON holdings FOR EACH ROW
               WHEN (NEW.holder_id IS DISTINCT FROM OLD.holder_id AND NEW.holder_id IS NOT NULL)
               EXECUTE FUNCTION require_holder();"
        ))
    };
    for (test, expected) in [
        (
            "EXISTS (SELECT 1 FROM holders holder WHERE holder.holder_id = NEW.holder_id)",
            vec![],
        ),
        (
            "NEW.holder_id IN (SELECT holder.holder_id FROM holders holder)",
            vec![],
        ),
        (
            "NEW.holder_id IN (SELECT NEW.holder_id FROM holders)",
            vec!["holdings.holdings_holder"],
        ),
        (
            "NEW.holder_id IN (SELECT NEW.holder_id FROM holders holdings)",
            vec!["holdings.holdings_holder"],
        ),
    ] {
        assert_eq!(holders(test), expected, "{test}");
    }
}

#[test]
fn a_before_trigger_query_must_yield_a_whole_unique_key_of_a_readable_row() {
    let installed = |test: &str| {
        objects(&format!(
            "CREATE TABLE installations (
                 namespace_id INT,
                 id INT,
                 organization_id INT,
                 PRIMARY KEY (namespace_id, id),
                 UNIQUE (organization_id, namespace_id, id)
             );
             ALTER TABLE installations ENABLE ROW LEVEL SECURITY;
             CREATE POLICY installations_read ON installations FOR SELECT TO app
               USING (organization_id = 1);
             GRANT SELECT ON installations TO app;
             CREATE TABLE jobs (
                 id INT PRIMARY KEY,
                 organization_id INT NOT NULL,
                 installation_namespace_id INT,
                 installation_id INT,
                 CONSTRAINT jobs_installation
                   FOREIGN KEY (organization_id, installation_namespace_id, installation_id)
                   REFERENCES installations (organization_id, namespace_id, id)
             );
             ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
             CREATE POLICY jobs_read ON jobs FOR SELECT TO app USING (true);
             CREATE POLICY jobs_update ON jobs FOR UPDATE TO app USING (true) WITH CHECK (true);
             GRANT SELECT, UPDATE (installation_namespace_id, installation_id) ON jobs TO app;
             CREATE FUNCTION require_installation() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN
                 IF NOT coalesce({test}, false) THEN RAISE EXCEPTION 'installation is not readable'; END IF;
                 RETURN NEW;
             END $$;
             CREATE TRIGGER jobs_installation BEFORE UPDATE OF installation_namespace_id, installation_id
               ON jobs FOR EACH ROW
               WHEN ((NEW.installation_namespace_id, NEW.installation_id)
                   IS DISTINCT FROM (OLD.installation_namespace_id, OLD.installation_id)
                 AND NEW.installation_id IS NOT NULL)
               EXECUTE FUNCTION require_installation();"
        ))
    };
    for (test, expected) in [
        (
            "(NEW.installation_namespace_id, NEW.installation_id)
               IN (SELECT installation.namespace_id, installation.id FROM installations installation)",
            vec![],
        ),
        (
            "NEW.installation_id IN (SELECT installation.id FROM installations installation)",
            vec!["jobs.jobs_installation"],
        ),
    ] {
        assert_eq!(installed(test), expected, "{test}");
    }
}

#[test]
fn a_trigger_testing_one_column_of_a_composite_key_leaves_it_checked() {
    for (when, probe) in [
        ("", "'app' through INSERT whether"),
        (
            "WHEN (NEW.id IS DISTINCT FROM OLD.id)",
            "'app' through INSERT and UPDATE whether",
        ),
    ] {
        let findings = reported(&format!(
            "{GRANTEES} {USERS} GRANT UPDATE ON users TO app;
             CREATE FUNCTION require_grantee() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'grantees are fixed'; RETURN NEW; END $$;
             CREATE TRIGGER users_grantee BEFORE UPDATE ON users FOR EACH ROW {when}
               EXECUTE FUNCTION require_grantee();"
        ));
        assert_eq!(findings.len(), 1, "{when}: {findings:?}");
        assert!(findings[0].1.contains(probe), "{when}: {}", findings[0].1);
    }
}

const INSTALLED_RUNS: &str = "CREATE FUNCTION caller_id() RETURNS INT LANGUAGE sql STABLE AS
        $$ SELECT current_setting('app.user_id')::int $$;
    CREATE FUNCTION installation_namespace() RETURNS INT LANGUAGE sql STABLE AS
        $$ SELECT current_setting('app.installation_namespace')::int $$;
    CREATE FUNCTION installation_id() RETURNS INT LANGUAGE sql STABLE AS
        $$ SELECT current_setting('app.installation_id')::int $$;
    CREATE TABLE people (id INT PRIMARY KEY);
    ALTER TABLE people ENABLE ROW LEVEL SECURITY;
    CREATE POLICY people_select ON people FOR SELECT TO app USING (id = caller_id());
    CREATE TABLE installations (owner_id INT, namespace_id INT, id INT, PRIMARY KEY (owner_id, namespace_id, id));
    ALTER TABLE installations ENABLE ROW LEVEL SECURITY;
    CREATE POLICY installations_select ON installations FOR SELECT TO app
        USING (owner_id = caller_id() AND namespace_id = installation_namespace() AND id = installation_id());
    CREATE TABLE runs (
        id INT PRIMARY KEY,
        owner_id INT NOT NULL,
        performed_by_id INT CONSTRAINT runs_user REFERENCES people (id),
        installation_namespace_id INT,
        installation_id INT,
        note TEXT,
        CONSTRAINT runs_installation FOREIGN KEY (owner_id, installation_namespace_id, installation_id)
            REFERENCES installations (owner_id, namespace_id, id)
    );
    ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
    CREATE POLICY runs_select ON runs FOR SELECT TO app USING (true);
    CREATE POLICY runs_update ON runs FOR UPDATE TO app USING (true) WITH CHECK (owner_id = caller_id());";

const USER_CHECK: &str =
    "IF NEW.performed_by_id IS NOT NULL AND NEW.performed_by_id IS DISTINCT FROM caller_id() THEN
        RAISE EXCEPTION 'not the caller';
    END IF;";

const INSTALLATION_CHECK: &str = "IF NEW.installation_namespace_id IS NOT NULL AND (
        NEW.owner_id IS DISTINCT FROM caller_id()
        OR NEW.installation_namespace_id IS DISTINCT FROM installation_namespace()
        OR NEW.installation_id IS DISTINCT FROM installation_id()
    ) THEN
        RAISE EXCEPTION 'not the installation';
    END IF;";

const PERFORMERS: &str = "performed_by_id, installation_namespace_id, installation_id";

const PERFORMERS_SET: &str =
    "WHEN ((NEW.performed_by_id, NEW.installation_namespace_id, NEW.installation_id)
    IS DISTINCT FROM (OLD.performed_by_id, OLD.installation_namespace_id, OLD.installation_id)
    AND (NEW.performed_by_id IS NOT NULL OR NEW.installation_namespace_id IS NOT NULL))";

const INSTALLATION_SET: &str = "WHEN ((NEW.installation_namespace_id, NEW.installation_id)
    IS DISTINCT FROM (OLD.installation_namespace_id, OLD.installation_id)
    AND NEW.installation_namespace_id IS NOT NULL)";

/// Objects of every finding on the installed runs schema, with `extra` after
/// it, where `app` may update `updatable`, with a trigger firing `BEFORE
/// UPDATE OF` the columns, under the `WHEN` and running the body of each of
/// `triggers`.
fn guarded_runs(extra: &str, updatable: &str, triggers: &[(&str, &str, &str)]) -> Vec<String> {
    use std::fmt::Write;
    let mut sql =
        format!("{INSTALLED_RUNS} {extra} GRANT SELECT, UPDATE ({updatable}) ON runs TO app;");
    for (position, (columns, when, body)) in triggers.iter().enumerate() {
        write!(
            sql,
            "CREATE FUNCTION guard_{position}() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN {body} RETURN NEW; END $$;
             CREATE TRIGGER guard_{position} BEFORE UPDATE OF {columns} ON runs FOR EACH ROW {when}
               EXECUTE FUNCTION guard_{position}();"
        )
        .expect("a `String` takes every write");
    }
    objects(&sql)
}

#[test]
fn a_before_trigger_guarding_the_updatable_columns_of_several_keys_is_clean() {
    let updatable = format!("{PERFORMERS}, note");
    let both = format!("{USER_CHECK} {INSTALLATION_CHECK}");
    let unchanged_first = format!(
        "IF (NEW.installation_namespace_id, NEW.installation_id)
           IS NOT DISTINCT FROM (OLD.installation_namespace_id, OLD.installation_id) THEN
           RETURN NEW;
         END IF;
         {INSTALLATION_CHECK}"
    );
    for triggers in [
        &[(PERFORMERS, PERFORMERS_SET, both.as_str())][..],
        &[
            ("performed_by_id", PERFORMER_SET, USER_CHECK),
            (
                "installation_namespace_id, installation_id",
                INSTALLATION_SET,
                INSTALLATION_CHECK,
            ),
        ],
        &[
            ("performed_by_id", PERFORMER_SET, USER_CHECK),
            (
                "installation_id, installation_namespace_id",
                "WHEN (NEW.installation_namespace_id IS DISTINCT FROM OLD.installation_namespace_id
                   OR NEW.installation_id IS DISTINCT FROM OLD.installation_id)",
                INSTALLATION_CHECK,
            ),
        ],
        &[
            ("performed_by_id", PERFORMER_SET, USER_CHECK),
            (
                "installation_namespace_id, installation_id",
                "",
                &unchanged_first,
            ),
        ],
    ] {
        assert_eq!(
            guarded_runs("", &updatable, triggers),
            Vec::<String>::new(),
            "{triggers:?}"
        );
    }
}

#[test]
fn a_before_trigger_letting_an_updatable_key_column_change_unguarded_is_reported() {
    let updatable = format!("{PERFORMERS}, note");
    let with_owner = format!("owner_id, {updatable}");
    let both = format!("{USER_CHECK} {INSTALLATION_CHECK}");
    let (updatable, with_owner) = (updatable.as_str(), with_owner.as_str());
    let user = ("performed_by_id", PERFORMER_SET, USER_CHECK);
    for (updatable, triggers) in [
        (
            with_owner,
            vec![(
                "owner_id, performed_by_id, installation_namespace_id, installation_id",
                PERFORMERS_SET,
                both.as_str(),
            )],
        ),
        (
            with_owner,
            vec![user, ("owner_id, installation_namespace_id, installation_id", INSTALLATION_SET, INSTALLATION_CHECK)],
        ),
        (
            updatable,
            vec![user, ("installation_namespace_id", INSTALLATION_SET, INSTALLATION_CHECK)],
        ),
        (
            updatable,
            vec![
                user,
                (
                    "installation_namespace_id, installation_id",
                    "WHEN (NEW.installation_namespace_id IS DISTINCT FROM OLD.installation_namespace_id
                       AND NEW.installation_id IS DISTINCT FROM OLD.installation_id)",
                    INSTALLATION_CHECK,
                ),
            ],
        ),
        (
            updatable,
            vec![
                user,
                (
                    "installation_namespace_id, installation_id",
                    "WHEN ((NEW.installation_namespace_id, NEW.installation_id)
                       IS DISTINCT FROM (OLD.installation_id, OLD.installation_namespace_id))",
                    INSTALLATION_CHECK,
                ),
            ],
        ),
        (
            updatable,
            vec![
                user,
                (
                    "installation_namespace_id, installation_id",
                    "WHEN (NEW.installation_namespace_id IS DISTINCT FROM OLD.installation_namespace_id)",
                    INSTALLATION_CHECK,
                ),
            ],
        ),
    ] {
        assert_eq!(
            guarded_runs("", updatable, &triggers),
            ["runs.runs_installation"],
            "{updatable} {triggers:?}"
        );
    }
}

#[test]
fn a_key_column_another_key_may_rewrite_needs_a_guard_of_its_own() {
    let updatable = format!("{PERFORMERS}, note");
    let both = format!("{USER_CHECK} {INSTALLATION_CHECK}");
    let combined = [(PERFORMERS, PERFORMERS_SET, both.as_str())];
    let with_owner = [(
        "owner_id, performed_by_id, installation_namespace_id, installation_id",
        "WHEN ((NEW.owner_id, NEW.performed_by_id, NEW.installation_namespace_id, NEW.installation_id)
            IS DISTINCT FROM (OLD.owner_id, OLD.performed_by_id, OLD.installation_namespace_id, OLD.installation_id)
            AND (NEW.performed_by_id IS NOT NULL OR NEW.installation_namespace_id IS NOT NULL))",
        both.as_str(),
    )];
    for (action, grant, triggers, reported) in [
        (
            "ON UPDATE CASCADE",
            "GRANT UPDATE (id) ON owners TO app;",
            &combined,
            true,
        ),
        (
            "ON UPDATE SET DEFAULT",
            "GRANT UPDATE ON owners TO app;",
            &combined,
            true,
        ),
        (
            "ON DELETE SET DEFAULT",
            "GRANT DELETE ON owners TO app;",
            &combined,
            true,
        ),
        (
            "ON UPDATE CASCADE",
            "GRANT UPDATE (id) ON owners TO app;",
            &with_owner,
            false,
        ),
        (
            "ON UPDATE CASCADE",
            "GRANT UPDATE (name) ON owners TO app;",
            &combined,
            false,
        ),
        (
            "ON UPDATE SET NULL",
            "GRANT UPDATE, DELETE ON owners TO app;",
            &combined,
            false,
        ),
        (
            "ON DELETE SET DEFAULT",
            "GRANT UPDATE ON owners TO app;",
            &combined,
            false,
        ),
    ] {
        let extra = format!(
            "CREATE TABLE owners (id INT PRIMARY KEY, name TEXT);
             ALTER TABLE runs ADD CONSTRAINT runs_owner FOREIGN KEY (owner_id) REFERENCES owners (id) {action};
             {grant}"
        );
        let expected: &[&str] = if reported {
            &["runs.runs_installation"]
        } else {
            &[]
        };
        assert_eq!(
            guarded_runs(&extra, &updatable, triggers),
            expected,
            "{action} {grant} {triggers:?}"
        );
    }
}

#[test]
fn a_negated_guard_confines_the_key_only_under_an_operand_never_null() {
    for (body, reported) in [
        (
            "IF NOT coalesce(NEW.performed_by_id = caller_id(), false) THEN
               RAISE EXCEPTION 'not the caller';
             END IF;",
            false,
        ),
        (
            "IF coalesce(NEW.performed_by_id = caller_id(), false) THEN RETURN NEW; END IF;
             RAISE EXCEPTION 'not the caller';",
            false,
        ),
        (
            "IF NOT (NEW.performed_by_id IS NOT DISTINCT FROM caller_id()) THEN
               RAISE EXCEPTION 'not the caller';
             END IF;",
            false,
        ),
        (
            "IF NOT coalesce(NEW.performed_by_id = caller_id(), true) THEN
               RAISE EXCEPTION 'not the caller';
             END IF;",
            true,
        ),
        (
            "IF NOT coalesce(NEW.performed_by_id = caller_id(), NEW.note IS NULL, false) THEN
               RAISE EXCEPTION 'not the caller';
             END IF;",
            true,
        ),
        (
            "IF NOT \"coalesce\"(NEW.performed_by_id = caller_id(), false) THEN
               RAISE EXCEPTION 'not the caller';
             END IF;",
            true,
        ),
    ] {
        let expected: &[&str] = if reported {
            &["runs.runs_performer"]
        } else {
            &[]
        };
        assert_eq!(
            confined_runs("", body, "UPDATE", "", ""),
            expected,
            "{body}"
        );
    }
}

const EITHER_PERFORMER: &str =
    "(NEW.performed_by_id = caller_id() AND NEW.installation_namespace_id IS NULL)
    OR (NEW.performed_by_id IS NULL AND NEW.owner_id = caller_id()
        AND NEW.installation_namespace_id = installation_namespace()
        AND NEW.installation_id = installation_id())";

#[test]
fn a_negated_guard_confines_either_performer_only_under_a_false_coalesce() {
    let updatable = format!("{PERFORMERS}, note");
    for (body, reported) in [
        (
            format!(
                "IF NOT coalesce({EITHER_PERFORMER}, false) THEN RAISE EXCEPTION 'not a performer'; END IF;"
            ),
            false,
        ),
        (
            format!(
                "IF coalesce({EITHER_PERFORMER}, false) THEN RETURN NEW; END IF; RAISE EXCEPTION 'not a performer';"
            ),
            false,
        ),
        (
            format!("IF NOT ({EITHER_PERFORMER}) THEN RAISE EXCEPTION 'not a performer'; END IF;"),
            true,
        ),
        (
            format!(
                "IF NOT coalesce({EITHER_PERFORMER}, true) THEN RAISE EXCEPTION 'not a performer'; END IF;"
            ),
            true,
        ),
    ] {
        let expected: &[&str] = if reported {
            &["runs.runs_user", "runs.runs_installation"]
        } else {
            &[]
        };
        assert_eq!(
            guarded_runs("", &updatable, &[(PERFORMERS, PERFORMERS_SET, &body)]),
            expected,
            "{body}"
        );
    }
}

/// Object of every finding of the rule on `sql`, under `deployment`.
fn objects_under(deployment: Deployment, sql: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> = ForeignKeyExistenceOracle::default().into();
    constrainer.set_deployment(deployment);
    findings(&constrainer, "foreign_key_existence_oracle", sql)
        .into_iter()
        .map(|(_, object, _)| object)
        .collect()
}

/// Grants whose resource key a definer helper hands out, with `body` as the
/// helper's query and `readable` as the security of the set function.
fn sharable_schema(readable: &str, header: &str, body: &str, check: &str) -> String {
    format!(
        "CREATE ROLE app;
         CREATE FUNCTION readable(level TEXT) RETURNS SETOF INT LANGUAGE sql STABLE {readable}
           AS $$ SELECT id FROM resources WHERE level = current_setting('app.level') $$;
         CREATE FUNCTION sharable() RETURNS TABLE (resource_id INT, role TEXT)
         LANGUAGE sql STABLE SECURITY DEFINER {header} AS $$ {body} $$;
         CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL, UNIQUE (organization_id, id));
         ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
         CREATE POLICY resources_read ON resources FOR SELECT TO app USING (id IN (SELECT readable('reader')));
         CREATE TABLE grants (organization_id INT, resource_id INT, role TEXT,
           CONSTRAINT grants_resource FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id));
         ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
         CREATE POLICY grants_write ON grants FOR INSERT TO app WITH CHECK ({check});
         GRANT SELECT ON resources TO app;
         GRANT INSERT ON grants TO app;"
    )
}

#[test]
fn a_key_column_a_definer_helper_draws_from_a_readable_set_is_clean() {
    let writer = "SELECT resource.id, 'writer'::text FROM readable('writer') resource(id)";
    let filtered = "SELECT resource.id, 'reader'::text FROM resources resource
        WHERE resource.organization_id > 0 AND resource.id IN (SELECT readable('writer'))";
    let paired =
        "(resource_id, role) IN (SELECT share.resource_id, share.role FROM sharable() share)";
    let definer = "SECURITY DEFINER";
    let path = "SET search_path = pg_catalog, public, pg_temp";
    let expanded = "SELECT resource.id, allowed.role FROM readable('writer') resource(id)
        CROSS JOIN unnest(ARRAY['writer', 'reader']) allowed(role) WHERE now() IS NOT NULL";
    for (readable, header, body, check, expected) in [
        (definer, "", writer, paired, vec![]),
        (definer, path, writer, paired, vec![]),
        // Built-ins resolve to the catalog, and an array expansion reads no key.
        (definer, path, expanded, paired, vec![]),
        (
            definer,
            "",
            &format!("{writer} UNION {filtered}"),
            paired,
            vec![],
        ),
        (
            definer,
            "",
            writer,
            "(resource_id, role) IN (SELECT * FROM sharable())",
            vec![],
        ),
        (
            definer,
            "",
            writer,
            "resource_id IN (SELECT share.resource_id FROM sharable() share WHERE share.role = 'writer')",
            vec![],
        ),
        // An arm drawing from every resource leaves the key unconfined.
        (
            definer,
            "",
            &format!("{writer} UNION SELECT resource.id, 'reader' FROM resources resource"),
            paired,
            vec!["grants.grants_resource"],
        ),
        // Inside the definer, an invoker set runs as the helper's owner.
        ("", "", writer, paired, vec!["grants.grants_resource"]),
        // A setting the helper changes may change what the set yields.
        (
            definer,
            "SET app.level = 'admin'",
            writer,
            paired,
            vec!["grants.grants_resource"],
        ),
        // A search path that leaves out the set's schema reaches another set.
        (
            definer,
            "SET search_path = pg_catalog",
            writer,
            paired,
            vec!["grants.grants_resource"],
        ),
        (
            definer,
            "",
            "SELECT 1, 'writer'::text FROM readable('writer') resource(id)",
            paired,
            vec!["grants.grants_resource"],
        ),
        (
            definer,
            "",
            "SELECT resource.id, 'writer'::text FROM readable('writer') resource(id) LIMIT 1",
            paired,
            vec![],
        ),
        (
            definer,
            "",
            "SELECT resource.id, 'writer'::text FROM readable('any') resource(id)",
            paired,
            vec!["grants.grants_resource"],
        ),
    ] {
        let deployment = Deployment::default()
            .with_app_role("app")
            .with_set_within("readable('writer')", "readable('reader')")
            .unwrap();
        assert_eq!(
            objects_under(deployment, &sharable_schema(readable, header, body, check)),
            expected,
            "{readable} {header} {body} under {check}"
        );
    }
}

/// The key column paired with the role, which no set confines, leaves the
/// key unconfined, the role numbered so the swapped comparison is well typed.
#[test]
fn a_key_column_paired_with_an_unconfined_column_is_reported() {
    let deployment = Deployment::default()
        .with_app_role("app")
        .with_set_within("readable('writer')", "readable('reader')")
        .unwrap();
    let schema = sharable_schema(
        "SECURITY DEFINER",
        "",
        "SELECT resource.id, 2 FROM readable('writer') resource(id)",
        "(role, resource_id) IN (SELECT share.resource_id, share.role FROM sharable() share)",
    )
    .replace("role TEXT", "role INT");
    assert_eq!(
        objects_under(deployment, &schema),
        ["grants.grants_resource"]
    );
}

#[test]
fn a_definer_helper_without_a_declared_relation_between_sets_is_reported() {
    let writer = "SELECT resource.id, 'writer'::text FROM readable('writer') resource(id)";
    let paired =
        "(resource_id, role) IN (SELECT share.resource_id, share.role FROM sharable() share)";
    assert_eq!(
        objects_under(
            Deployment::default().with_app_role("app"),
            &sharable_schema("SECURITY DEFINER", "", writer, paired)
        ),
        ["grants.grants_resource"]
    );
}

#[test]
fn a_key_confined_to_a_helper_called_with_a_higher_role_is_clean() {
    let schema = |comparison: &str| {
        format!(
            "CREATE ROLE app;
             CREATE TYPE level AS ENUM ('reader', 'writer', 'admin');
             CREATE TABLE grants (resource_id INT, level level);
             CREATE FUNCTION readable(minimum level) RETURNS SETOF INT LANGUAGE sql STABLE AS $$
               SELECT permission.resource_id FROM grants permission WHERE {comparison} $$;
             CREATE TABLE resources (id INT PRIMARY KEY);
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             CREATE POLICY resources_read ON resources FOR SELECT TO app
               USING (id IN (SELECT readable('reader')));
             CREATE TABLE notes (id INT PRIMARY KEY,
               resource_id INT NOT NULL CONSTRAINT notes_resource REFERENCES resources (id));
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             CREATE POLICY notes_insert ON notes FOR INSERT TO app
               WITH CHECK (resource_id IN (SELECT readable('writer')));
             GRANT SELECT ON resources, grants TO app;
             GRANT INSERT ON notes TO app;"
        )
    };
    let deployment = || Deployment::default().with_app_role("app");
    assert_eq!(
        objects_under(deployment(), &schema("permission.level >= minimum")),
        Vec::<String>::new()
    );
    assert_eq!(
        objects_under(deployment(), &schema("permission.level <= minimum")),
        ["notes.notes_resource"]
    );
}

#[test]
fn a_definer_helper_calling_a_name_another_schema_declares_is_reported() {
    let schema = sharable_schema(
        "SECURITY DEFINER",
        "SET search_path = public, other",
        "SELECT resource.id, 'writer'::text FROM readable('writer') resource(id)",
        "(resource_id, role) IN (SELECT share.resource_id, share.role FROM sharable() share)",
    );
    let deployment = || {
        Deployment::default()
            .with_app_role("app")
            .with_set_within("readable('writer')", "readable('reader')")
            .unwrap()
    };
    assert_eq!(objects_under(deployment(), &schema), Vec::<String>::new());
    assert_eq!(
        objects_under(
            deployment(),
            &format!(
                "{schema} CREATE SCHEMA other;
                 CREATE FUNCTION other.readable(level INT) RETURNS SETOF INT LANGUAGE sql STABLE AS $$ SELECT 2 $$;"
            )
        ),
        ["grants.grants_resource"]
    );
}

/// Memberships whose organization and invitation a definer helper hands out
/// from the invitations addressed to the caller.
fn pending_schema(email: &str, pending: &str, organizations_read: &str) -> String {
    format!(
        "CREATE ROLE app;
         CREATE FUNCTION founded() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT 1 $$;
         CREATE FUNCTION caller_email() RETURNS TEXT LANGUAGE sql STABLE {email} AS $$ SELECT current_user::TEXT $$;
         CREATE FUNCTION blocking() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT 1 $$;
         CREATE FUNCTION capped(level TEXT) RETURNS TABLE (organization_id INT, kind TEXT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT 1, 'organization' $$;
         CREATE TABLE organizations (id INT PRIMARY KEY);
         CREATE TABLE invitations (organization_id INT REFERENCES organizations (id), id INT PRIMARY KEY,
           email TEXT, accepted BOOLEAN, UNIQUE (organization_id, id));
         CREATE FUNCTION pending() RETURNS TABLE (organization_id INT, id INT)
         LANGUAGE sql STABLE SECURITY DEFINER AS $$ {pending} $$;
         ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
         ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
         CREATE POLICY invitations_read ON invitations FOR SELECT TO app
           USING (email = (SELECT caller_email())
             AND (organization_id, 'organization') IN (SELECT * FROM capped('reader')));
         CREATE POLICY invitations_blocked ON invitations AS RESTRICTIVE FOR ALL TO app
           USING (NOT (organization_id = ANY (ARRAY(SELECT blocking()))));
         CREATE POLICY organizations_read ON organizations FOR SELECT TO app
           USING (id = ANY (ARRAY(SELECT founded()))
             OR id = ANY (ARRAY(SELECT invitation.organization_id FROM invitations invitation {organizations_read})));
         CREATE POLICY organizations_blocked ON organizations AS RESTRICTIVE FOR ALL TO app
           USING (NOT (id = ANY (ARRAY(SELECT blocking()))));
         CREATE TABLE memberships (organization_id INT, invitation_id INT,
           CONSTRAINT memberships_organization FOREIGN KEY (organization_id) REFERENCES organizations (id),
           CONSTRAINT memberships_invitation FOREIGN KEY (organization_id, invitation_id) REFERENCES invitations (organization_id, id));
         ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
         CREATE POLICY memberships_write ON memberships FOR INSERT TO app
           WITH CHECK ((organization_id = ANY (ARRAY(SELECT founded())) AND invitation_id IS NULL)
             OR ((organization_id, invitation_id) IN (SELECT * FROM pending())
               AND (organization_id, 'organization') IN (SELECT * FROM capped('writer'))));
         CREATE POLICY memberships_blocked ON memberships AS RESTRICTIVE FOR ALL TO app
           USING (NOT (organization_id = ANY (ARRAY(SELECT blocking()))))
           WITH CHECK (NOT (organization_id = ANY (ARRAY(SELECT blocking()))));
         GRANT SELECT ON organizations, invitations TO app;
         GRANT INSERT ON memberships TO app;"
    )
}

#[test]
fn a_key_a_definer_helper_draws_from_one_readable_row_is_clean() {
    let caller = "SELECT invitation.organization_id, invitation.id FROM invitations invitation
        WHERE invitation.email = caller_email() AND invitation.accepted IS NULL";
    let open = "WHERE invitation.accepted IS NULL";
    let definer = "SECURITY DEFINER";
    let both = vec![
        "memberships.memberships_organization",
        "memberships.memberships_invitation",
    ];
    for (email, pending, organizations_read, capped, expected) in [
        (definer, caller, open, true, vec![]),
        (definer, caller, "", true, vec![]),
        // The capped set the check confines the organization to is not within the one reads test.
        (definer, caller, open, false, both.clone()),
        // An invitation addressed to anyone is not one the caller reads.
        (
            definer,
            "SELECT invitation.organization_id, invitation.id FROM invitations invitation
             WHERE invitation.accepted IS NULL",
            open,
            true,
            both.clone(),
        ),
        // Inside the definer, the invoker email function runs as the helper's owner.
        ("", caller, open, true, both.clone()),
        // The organization's read needs an unaccepted invitation, which the helper leaves open.
        (
            definer,
            "SELECT invitation.organization_id, invitation.id FROM invitations invitation
             WHERE invitation.email = caller_email()",
            open,
            true,
            vec!["memberships.memberships_organization"],
        ),
        // The organization comes from another invitation than the one the key names, which no
        // organization read covers. The invitation key still matches only the caller's invitation.
        (
            definer,
            "SELECT other.organization_id, invitation.id FROM invitations invitation, invitations other
             WHERE invitation.email = caller_email() AND invitation.accepted IS NULL",
            open,
            true,
            vec!["memberships.memberships_organization"],
        ),
        // An expansion whose columns are not listed shifts every output after it.
        (
            definer,
            "SELECT number.*, invitation.organization_id FROM unnest(ARRAY[2]) number, invitations invitation
             WHERE invitation.email = caller_email() AND invitation.accepted IS NULL",
            open,
            true,
            both.clone(),
        ),
    ] {
        let mut deployment = Deployment::default().with_app_role("app");
        if capped {
            deployment = deployment
                .with_set_within("capped('writer')", "capped('reader')")
                .unwrap();
        }
        assert_eq!(
            objects_under(deployment, &pending_schema(email, pending, organizations_read)),
            expected,
            "{email} {pending} reading {organizations_read}"
        );
    }
}

/// Memberships whose organization pair a definer helper draws as `pending`
/// from invitations, under an organizations read of `organizations_read`.
fn pending_pair_schema(pending: &str, organizations_read: &str) -> String {
    format!(
        "CREATE ROLE app;
         CREATE FUNCTION caller_email() RETURNS TEXT LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT 'caller' $$;
         CREATE TABLE organizations (namespace_id INT, id INT, PRIMARY KEY (namespace_id, id));
         CREATE TABLE invitations (id INT PRIMARY KEY, organization_namespace_id INT, organization_id INT,
           email TEXT, accepted BOOLEAN,
           FOREIGN KEY (organization_namespace_id, organization_id) REFERENCES organizations (namespace_id, id));
         CREATE FUNCTION pending() RETURNS TABLE (organization_namespace_id INT, organization_id INT, id INT)
         LANGUAGE sql STABLE SECURITY DEFINER AS $$ {pending} $$;
         ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
         ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
         CREATE POLICY invitations_read ON invitations FOR SELECT TO app
           USING (email = (SELECT caller_email()));
         CREATE POLICY organizations_read ON organizations FOR SELECT TO app USING ({organizations_read});
         CREATE TABLE memberships (organization_namespace_id INT, organization_id INT, invitation_id INT,
           CONSTRAINT memberships_organization FOREIGN KEY (organization_namespace_id, organization_id)
             REFERENCES organizations (namespace_id, id));
         ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
         CREATE POLICY memberships_write ON memberships FOR INSERT TO app
           WITH CHECK ((organization_namespace_id, organization_id, invitation_id) IN (SELECT * FROM pending()));
         GRANT SELECT ON organizations, invitations TO app;
         GRANT INSERT ON memberships TO app;"
    )
}

#[test]
fn a_key_pair_a_policy_row_value_reads_from_one_readable_row_is_clean() {
    let caller = "SELECT invitation.organization_namespace_id, invitation.organization_id, invitation.id
        FROM invitations invitation WHERE invitation.email = caller_email() AND invitation.accepted IS NULL";
    let pair = "(namespace_id, id) IN (SELECT invitation.organization_namespace_id, invitation.organization_id
        FROM invitations invitation WHERE invitation.accepted IS NULL)";
    let reported = vec!["memberships.memberships_organization"];
    for (pending, organizations_read, expected) in [
        (caller, pair, vec![]),
        (
            caller,
            "(id, namespace_id) IN (SELECT organization_id, organization_namespace_id FROM invitations)",
            vec![],
        ),
        // The read projects the pair from the very rows of the helper the check draws it from.
        (
            caller,
            "(namespace_id, id) IN (SELECT invitation.organization_namespace_id, invitation.organization_id
             FROM pending() invitation)",
            vec![],
        ),
        (
            caller,
            "(namespace_id, id) IN (SELECT invitation.organization_id, invitation.organization_namespace_id
             FROM pending() invitation)",
            reported.clone(),
        ),
        // The row value pairs its columns by position, so swapped columns admit another organization.
        (
            caller,
            "(namespace_id, id) IN (SELECT organization_id, organization_namespace_id FROM invitations)",
            reported.clone(),
        ),
        // The organization's read needs an unaccepted invitation, which the helper leaves open.
        (
            "SELECT invitation.organization_namespace_id, invitation.organization_id, invitation.id
             FROM invitations invitation WHERE invitation.email = caller_email()",
            pair,
            reported.clone(),
        ),
        // Two readable invitations combine into the key of an organization neither names.
        (
            "SELECT other.organization_namespace_id, invitation.organization_id, invitation.id
             FROM invitations invitation, invitations other
             WHERE invitation.email = caller_email() AND invitation.accepted IS NULL
               AND other.email = caller_email() AND other.accepted IS NULL",
            pair,
            reported.clone(),
        ),
        // A tested value outside the key leaves the read unproven.
        (
            caller,
            "(namespace_id, id, 1) IN (SELECT organization_namespace_id, organization_id, id FROM invitations)",
            reported.clone(),
        ),
        // A projection the reading cannot pair with the tested columns leaves the read unproven.
        (
            caller,
            "(namespace_id, id) IN (SELECT * FROM (SELECT organization_namespace_id, organization_id FROM invitations) invitation)",
            reported.clone(),
        ),
        (
            caller,
            "id IN (SELECT * FROM (SELECT organization_id FROM invitations) invitation)",
            reported.clone(),
        ),
        (
            caller,
            "(namespace_id, id) IN (SELECT organization_namespace_id, organization_id + 0 FROM invitations)",
            reported.clone(),
        ),
    ] {
        assert_eq!(
            objects_under(
                Deployment::default().with_app_role("app"),
                &pending_pair_schema(pending, organizations_read)
            ),
            expected,
            "{pending} reading {organizations_read}"
        );
    }
}

/// Resources each of whose kinds a child table covers, through reverse keys
/// on generated columns, with `edge` as the kinds the edges cover.
fn covered_schema(reverse: &str, edge: &str, privileges: &str) -> String {
    format!(
        "CREATE ROLE app;
         CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL, kind TEXT NOT NULL,
           CHECK (kind IN ('ownable', 'folder', 'project')), UNIQUE (organization_id, id, kind),
           ownable_id INT GENERATED ALWAYS AS (CASE WHEN kind = 'ownable' THEN id END) STORED,
           edge_id INT GENERATED ALWAYS AS (CASE WHEN kind IN ({edge}) THEN id END) STORED);
         ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
         CREATE POLICY resources_read ON resources FOR SELECT TO app USING (false);
         CREATE TABLE ownables (id INT PRIMARY KEY, organization_id INT NOT NULL,
           kind TEXT GENERATED ALWAYS AS ('ownable'::text) STORED NOT NULL,
           CONSTRAINT ownables_resource FOREIGN KEY (organization_id, id, kind)
             REFERENCES resources (organization_id, id, kind) DEFERRABLE INITIALLY DEFERRED);
         CREATE TABLE resource_parents (id INT PRIMARY KEY, organization_id INT NOT NULL,
           resource_kind TEXT NOT NULL CHECK (resource_kind IN ('folder', 'project')),
           CONSTRAINT edges_resource FOREIGN KEY (organization_id, id, resource_kind)
             REFERENCES resources (organization_id, id, kind) DEFERRABLE INITIALLY DEFERRED);
         ALTER TABLE resources ADD CONSTRAINT resources_ownable FOREIGN KEY (ownable_id) REFERENCES ownables (id) {reverse};
         ALTER TABLE resources ADD CONSTRAINT resources_edge FOREIGN KEY (edge_id) REFERENCES resource_parents (id) {reverse};
         GRANT SELECT ON resources TO app;
         {privileges}"
    )
}

#[test]
fn a_key_whose_every_matchable_row_its_primary_key_already_holds_is_clean_on_insert() {
    let insert = "GRANT INSERT ON ownables, resource_parents TO app;";
    let both = vec![
        "ownables.ownables_resource",
        "resource_parents.edges_resource",
    ];
    for (reverse, edge, privileges, expected) in [
        ("", "'folder', 'project'", insert.to_owned(), vec![]),
        ("NOT DEFERRABLE", "'folder', 'project'", insert.to_owned(), vec![]),
        // A deferred reverse key lets a transaction leave a hidden row uncovered.
        ("DEFERRABLE", "'folder', 'project'", insert.to_owned(), both.clone()),
        // An unvalidated reverse key leaves the rows it predates uncovered.
        ("NOT VALID", "'folder', 'project'", insert.to_owned(), both.clone()),
        // A reverse key PostgreSQL never checks covers no row.
        ("NOT ENFORCED", "'folder', 'project'", insert.to_owned(), both.clone()),
        // A project has no edge, so a hidden project answers the edge's key.
        (
            "",
            "'folder'",
            insert.to_owned(),
            vec!["resource_parents.edges_resource"],
        ),
        // Deleting a covering row and inserting it again in one statement reaches the key.
        (
            "",
            "'folder', 'project'",
            format!("{insert} GRANT SELECT, DELETE ON ownables TO app;"),
            vec!["ownables.ownables_resource"],
        ),
        // A delete confined to rows whose resource the deleter reads still moves a covering row aside.
        (
            "",
            "'folder', 'project'",
            format!(
                "{insert} GRANT SELECT, DELETE ON ownables TO app;
                 ALTER TABLE ownables ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY ownables_insert ON ownables FOR INSERT TO app WITH CHECK (true);
                 CREATE POLICY ownables_delete ON ownables FOR DELETE TO app
                   USING ((organization_id, id, kind) IN (SELECT organization_id, id, kind FROM resources));"
            ),
            vec!["ownables.ownables_resource"],
        ),
        // The covering key does not reach an update of the key.
        (
            "",
            "'folder', 'project'",
            format!("{insert} GRANT UPDATE (organization_id) ON ownables TO app;"),
            vec!["ownables.ownables_resource"],
        ),
        // A cascade from another table removes a covering row only after the statement's unique check.
        (
            "",
            "'folder', 'project'",
            format!(
                "{insert} CREATE TABLE owners (id INT PRIMARY KEY);
                 ALTER TABLE ownables ADD CONSTRAINT ownables_owner FOREIGN KEY (organization_id)
                   REFERENCES owners (id) ON DELETE CASCADE;
                 GRANT SELECT, DELETE ON owners TO app;"
            ),
            vec![],
        ),
    ] {
        assert_eq!(
            objects_under(
                Deployment::default().with_app_role("app"),
                &covered_schema(reverse, edge, &privileges)
            ),
            expected,
            "{reverse} over {edge} with {privileges}"
        );
    }
    assert_eq!(
        objects_under(
            Deployment::default().with_app_role("app"),
            &covered_schema("", "'folder', 'project'", insert).replace(
                "CHECK (resource_kind IN ('folder', 'project'))",
                "CHECK (resource_kind IN ('folder', 'project')) NOT ENFORCED"
            )
        ),
        ["resource_parents.edges_resource"]
    );
    // Moving a covering row's key away and inserting it again in one statement reaches the key.
    let mut constrainer: GenericConstrainer<ParserDB> = ForeignKeyExistenceOracle::default().into();
    constrainer.set_deployment(Deployment::default().with_app_role("app"));
    let messages: Vec<String> = findings(
        &constrainer,
        "foreign_key_existence_oracle",
        &covered_schema(
            "",
            "'folder', 'project'",
            "GRANT INSERT ON ownables, resource_parents TO app; GRANT UPDATE (id) ON ownables TO app;",
        ),
    )
    .into_iter()
    .map(|(_, _, message)| message)
    .collect();
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(messages[0].contains("INSERT and UPDATE"), "{}", messages[0]);
}

#[test]
fn a_reverse_key_column_generated_under_a_row_value_equality_covers_its_kind() {
    let sql = covered_schema(
        "",
        "'folder', 'project'",
        "GRANT INSERT ON ownables, resource_parents TO app;",
    )
    .replace(
        "CASE WHEN kind = 'ownable' THEN id END",
        "CASE WHEN (kind, organization_id) = ('ownable', organization_id) THEN id END",
    )
    .replace(
        "CASE WHEN kind IN ('folder', 'project') THEN id END",
        "CASE WHEN (kind, organization_id) <> ('ownable', organization_id) THEN id END",
    );
    let found = objects_under(Deployment::default().with_app_role("app"), &sql);
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_key_whose_matchable_rows_no_reverse_key_covers_is_reported() {
    let uncovered = "CREATE ROLE app;
        CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL, kind TEXT NOT NULL,
          UNIQUE (organization_id, id, kind));
        ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
        CREATE TABLE ownables (id INT PRIMARY KEY, organization_id INT NOT NULL,
          kind TEXT GENERATED ALWAYS AS ('ownable'::text) STORED,
          CONSTRAINT ownables_resource FOREIGN KEY (organization_id, id, kind)
            REFERENCES resources (organization_id, id, kind));
        GRANT INSERT ON ownables TO app;";
    assert_eq!(
        objects_under(Deployment::default().with_app_role("app"), uncovered),
        ["ownables.ownables_resource"]
    );
    // A kind compared by value, which `'01'` matches as `1`, leaves its resource uncovered.
    let numeric = "CREATE ROLE app;
        CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL, kind INT NOT NULL,
          UNIQUE (organization_id, id, kind),
          ownable_id INT GENERATED ALWAYS AS (CASE WHEN kind = '01' THEN NULL ELSE id END) STORED);
        ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
        CREATE TABLE ownables (id INT PRIMARY KEY, organization_id INT NOT NULL,
          kind INT NOT NULL CHECK (kind IN ('1')),
          CONSTRAINT ownables_resource FOREIGN KEY (organization_id, id, kind)
            REFERENCES resources (organization_id, id, kind) DEFERRABLE INITIALLY DEFERRED);
        ALTER TABLE resources ADD CONSTRAINT resources_ownable FOREIGN KEY (ownable_id) REFERENCES ownables (id);
        GRANT INSERT ON ownables TO app;";
    assert_eq!(
        objects_under(Deployment::default().with_app_role("app"), numeric),
        ["ownables.ownables_resource"]
    );
}

const RUNS: &str = "CREATE ROLE app;
    CREATE ROLE authz_owner;
    CREATE SCHEMA authz;
    CREATE TABLE organization_blocks (organization_id UUID NOT NULL, principal_id UUID NOT NULL,
      PRIMARY KEY (organization_id, principal_id));
    ALTER TABLE organization_blocks ENABLE ROW LEVEL SECURITY;
    ALTER TABLE organization_blocks FORCE ROW LEVEL SECURITY;
    CREATE TABLE resources (id UUID PRIMARY KEY, organization_id UUID NOT NULL,
      UNIQUE (organization_id, id));
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    ALTER TABLE resources FORCE ROW LEVEL SECURITY;
    CREATE TABLE grants (resource_id UUID NOT NULL REFERENCES resources (id), grantee_id UUID NOT NULL,
      role TEXT NOT NULL, PRIMARY KEY (resource_id, grantee_id));
    ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
    ALTER TABLE grants FORCE ROW LEVEL SECURITY;
    CREATE FUNCTION authz.caller_id() RETURNS UUID LANGUAGE sql STABLE
      SET search_path = pg_catalog, pg_temp AS $$ SELECT current_setting('app.user_id')::uuid $$;
    CREATE FUNCTION authz.blocking_organizations() RETURNS SETOF UUID
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT block.organization_id FROM public.organization_blocks block
      WHERE block.principal_id = authz.caller_id() $$;
    CREATE FUNCTION authz.readable_resources() RETURNS SETOF UUID
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT resource.id FROM public.resources resource
      WHERE resource.id IN (SELECT grant_row.resource_id FROM public.grants grant_row
          WHERE grant_row.grantee_id = authz.caller_id())
        AND NOT (resource.organization_id = ANY (ARRAY(SELECT authz.blocking_organizations()))) $$;
    ALTER FUNCTION authz.blocking_organizations() OWNER TO authz_owner;
    ALTER FUNCTION authz.readable_resources() OWNER TO authz_owner;
    REVOKE EXECUTE ON FUNCTION authz.blocking_organizations(), authz.readable_resources() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION authz.blocking_organizations(), authz.readable_resources() TO app;
    GRANT SELECT ON organization_blocks, resources, grants TO authz_owner;
    CREATE POLICY resources_select ON resources FOR SELECT TO app
      USING (id = ANY (ARRAY(SELECT authz.readable_resources())));
    CREATE POLICY resources_blocked ON resources AS RESTRICTIVE FOR ALL TO app
      USING (NOT (organization_id = ANY (ARRAY(SELECT authz.blocking_organizations()))));
    CREATE TABLE templates (id UUID PRIMARY KEY, organization_id UUID NOT NULL,
      FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id));
    ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
    ALTER TABLE templates FORCE ROW LEVEL SECURITY;
    CREATE POLICY templates_select ON templates FOR SELECT TO app
      USING (id = ANY (ARRAY(SELECT authz.readable_resources())));
    CREATE POLICY templates_blocked ON templates AS RESTRICTIVE FOR ALL TO app
      USING (NOT (organization_id = ANY (ARRAY(SELECT authz.blocking_organizations()))))
      WITH CHECK (NOT (organization_id = ANY (ARRAY(SELECT authz.blocking_organizations()))));
    CREATE TABLE runs (id UUID PRIMARY KEY, organization_id UUID NOT NULL,
      template_id UUID NOT NULL,
      CONSTRAINT runs_template_id_fkey FOREIGN KEY (template_id) REFERENCES templates (id),
      CONSTRAINT runs_resource FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id));
    CREATE INDEX ON runs (template_id);
    ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
    ALTER TABLE runs FORCE ROW LEVEL SECURITY;
    CREATE POLICY runs_select ON runs FOR SELECT TO app
      USING (id = ANY (ARRAY(SELECT authz.readable_resources())));
    CREATE POLICY runs_insert ON runs FOR INSERT TO app
      WITH CHECK (id = ANY (ARRAY(SELECT authz.readable_resources()))
        AND template_id = ANY (ARRAY(SELECT authz.readable_resources())));
    CREATE POLICY runs_blocked ON runs AS RESTRICTIVE FOR ALL TO app
      USING (NOT (organization_id = ANY (ARRAY(SELECT authz.blocking_organizations()))))
      WITH CHECK (NOT (organization_id = ANY (ARRAY(SELECT authz.blocking_organizations()))));
    GRANT SELECT ON templates, runs TO app;
    GRANT INSERT ON runs TO app;";

const RESOURCES_WITH: [(&str, &str); 4] = [
    (
        "authz.readable_resources() RETURNS",
        "authz.resources_with(min_role TEXT) RETURNS",
    ),
    (
        "WHERE grant_row.grantee_id = authz.caller_id())",
        "WHERE grant_row.grantee_id = authz.caller_id() AND grant_row.role = min_role)",
    ),
    ("authz.readable_resources()", "authz.resources_with(TEXT)"),
    (
        "SELECT authz.resources_with(TEXT)",
        "SELECT authz.resources_with('reader')",
    ),
];

const IN_SUBQUERY: [(&str, &str); 1] = [(
    "template_id = ANY (ARRAY(SELECT authz.readable_resources()))",
    "template_id IN (SELECT authz.readable_resources())",
)];

/// Objects of every finding on [`RUNS`] after the edits of `spelling`, then
/// of `helper`, then `extra`, each replacing every occurrence of its text.
fn runs_findings(
    spelling: &[(&str, &str)],
    helper: &[(&str, &str)],
    extra: &[(&str, &str)],
) -> Vec<String> {
    let mut sql = RUNS.to_owned();
    for (from, to) in spelling.iter().chain(helper).chain(extra) {
        assert!(sql.contains(from), "{from}");
        sql = sql.replace(from, to);
    }
    objects_under(Deployment::default().with_app_role("app"), &sql)
}

#[test]
fn a_key_a_helper_confines_to_rows_whose_restrictive_read_it_implies_is_clean() {
    for spelling in [&[][..], &IN_SUBQUERY] {
        for helper in [&[][..], &RESOURCES_WITH] {
            assert_eq!(
                runs_findings(spelling, helper, &[]),
                Vec::<String>::new(),
                "{spelling:?} {helper:?}"
            );
        }
    }
}

#[test]
fn a_key_a_helper_confines_to_rows_a_restrictive_read_may_hide_is_reported() {
    let unblocked = (
        "\n        AND NOT (resource.organization_id = ANY (ARRAY(SELECT authz.blocking_organizations())))",
        "",
    );
    for spelling in [&[][..], &IN_SUBQUERY] {
        for helper in [&[][..], &RESOURCES_WITH] {
            assert_eq!(
                runs_findings(spelling, helper, &[unblocked]),
                ["runs.runs_template_id_fkey"],
                "{spelling:?} {helper:?}"
            );
        }
    }
}

#[test]
fn a_deferred_key_of_the_referenced_row_pins_a_restrictive_read() {
    let deferred = (
        "REFERENCES resources (organization_id, id));\n    ALTER TABLE templates",
        "REFERENCES resources (organization_id, id) DEFERRABLE INITIALLY DEFERRED);\n    ALTER TABLE templates",
    );
    for (extra, expected) in [
        ("", Vec::<&str>::new()),
        (
            "GRANT UPDATE (organization_id) ON resources TO app;",
            vec!["runs.runs_template_id_fkey"],
        ),
    ] {
        assert_eq!(
            runs_findings(
                &[deferred],
                &[],
                &[(
                    "GRANT INSERT ON runs TO app;",
                    &format!("GRANT INSERT ON runs TO app; {extra}")
                )]
            ),
            expected,
            "{extra}"
        );
    }
}

const OWNED_TEMPLATES: &str =
    "CREATE TABLE templates (id UUID PRIMARY KEY, organization_id UUID NOT NULL,";
const UNOWNED_TEMPLATES: (&str, &str) = (
    OWNED_TEMPLATES,
    "CREATE TABLE templates (id UUID PRIMARY KEY, organization_id UUID,",
);
const SHARED_TEMPLATES: (&str, &str) = (
    OWNED_TEMPLATES,
    "CREATE TABLE templates (id UUID PRIMARY KEY, kind TEXT NOT NULL, organization_id UUID,
      CHECK ((kind = 'shared') = (organization_id IS NULL)),",
);
const TEMPLATES_BLOCKED: &str = "ON templates AS RESTRICTIVE FOR ALL TO app\n      USING (NOT (";
const UNOWNED_READ: (&str, &str) = (
    TEMPLATES_BLOCKED,
    "ON templates AS RESTRICTIVE FOR ALL TO app
      USING (organization_id IS NULL OR NOT (",
);
const SHARED_READ: (&str, &str) = (
    TEMPLATES_BLOCKED,
    "ON templates AS RESTRICTIVE FOR ALL TO app
      USING (kind = 'shared' OR NOT (",
);

#[test]
fn a_key_of_the_referenced_row_that_skips_only_readable_rows_pins_its_read() {
    let deferred = (
        "REFERENCES resources (organization_id, id));\n    ALTER TABLE templates",
        "REFERENCES resources (organization_id, id) DEFERRABLE INITIALLY DEFERRED);\n    ALTER TABLE templates",
    );
    // One permissive policy reads the unowned templates, another the owned.
    let apart = (
        "ON templates FOR SELECT TO app
      USING (id = ANY (ARRAY(SELECT authz.readable_resources())));",
        "ON templates FOR SELECT TO app
      USING (NOT (organization_id = ANY (ARRAY(SELECT authz.blocking_organizations()))));
    CREATE POLICY templates_unowned ON templates FOR SELECT TO app
      USING (organization_id IS NULL);",
    );
    for edits in [
        &[UNOWNED_TEMPLATES, UNOWNED_READ][..],
        &[SHARED_TEMPLATES, UNOWNED_READ],
        &[SHARED_TEMPLATES, SHARED_READ],
        &[UNOWNED_TEMPLATES, UNOWNED_READ, deferred],
        &[UNOWNED_TEMPLATES, UNOWNED_READ, apart],
    ] {
        for helper in [&[][..], &RESOURCES_WITH] {
            if edits.contains(&apart) && !helper.is_empty() {
                continue;
            }
            assert_eq!(
                runs_findings(edits, helper, &[]),
                Vec::<String>::new(),
                "{edits:?} {helper:?}"
            );
        }
    }
}

#[test]
fn a_helper_reading_the_referenced_row_itself_follows_its_key_past_readable_rows() {
    let helper = (
        "    ALTER TABLE templates ENABLE ROW LEVEL SECURITY;",
        "    ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
    CREATE FUNCTION authz.readable_templates() RETURNS SETOF UUID
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT template.id FROM public.templates template
      WHERE template.id IN (SELECT authz.readable_resources()) $$;
    GRANT EXECUTE ON FUNCTION authz.readable_templates() TO app;",
    );
    let drawn = (
        "template_id = ANY (ARRAY(SELECT authz.readable_resources()))",
        "template_id = ANY (ARRAY(SELECT authz.readable_templates()))",
    );
    for (edits, expected) in [
        (&[][..], Vec::<&str>::new()),
        (&[UNOWNED_TEMPLATES, UNOWNED_READ], vec![]),
        (&[SHARED_TEMPLATES, SHARED_READ], vec![]),
        (&[UNOWNED_TEMPLATES], vec!["runs.runs_template_id_fkey"]),
        (&[SHARED_TEMPLATES], vec!["runs.runs_template_id_fkey"]),
    ] {
        assert_eq!(
            runs_findings(&[helper, drawn], edits, &[]),
            expected,
            "{edits:?}"
        );
    }
}

#[test]
fn a_key_of_the_referenced_row_that_skips_hidden_rows_pins_nothing() {
    let unchecked = (
        OWNED_TEMPLATES,
        "CREATE TABLE templates (id UUID PRIMARY KEY, kind TEXT NOT NULL, organization_id UUID,",
    );
    // A template of no section names its organization in no checked key.
    let sectioned = (
        "FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id));\n    ALTER TABLE templates",
        "section UUID,
      FOREIGN KEY (organization_id, id, section) REFERENCES resources (organization_id, id, section));
    ALTER TABLE templates",
    );
    let sections = (
        "UNIQUE (organization_id, id));",
        "section UUID, UNIQUE (organization_id, id), UNIQUE (organization_id, id, section));",
    );
    for edits in [
        &[UNOWNED_TEMPLATES][..],
        &[SHARED_TEMPLATES],
        &[unchecked, SHARED_READ],
        &[UNOWNED_TEMPLATES, UNOWNED_READ, sections, sectioned],
    ] {
        assert_eq!(
            runs_findings(edits, &[], &[]),
            ["runs.runs_template_id_fkey"],
            "{edits:?}"
        );
    }
}

const PINNED: &str = "namespace_id = (SELECT authz.caller_namespace())";

/// Teams whose subtype key into the grantees `app` reads only through its
/// teams, with `check` the insert check of `app`, each `(from, to)` of
/// `edits` applied and `extra` appended.
fn subtype_schema(check: &str, edits: &[(&str, &str)], extra: &str) -> String {
    let mut sql = format!(
        "CREATE ROLE app;
         CREATE SCHEMA authz;
         CREATE TABLE namespaces (id UUID PRIMARY KEY, user_id UUID UNIQUE NOT NULL);
         CREATE FUNCTION authz.caller_namespace() RETURNS UUID LANGUAGE sql STABLE AS $$
             SELECT namespace.id FROM namespaces namespace
             WHERE namespace.user_id = NULLIF(current_setting('app.user_id', true), '')::UUID
         $$;
         CREATE TABLE grantees (
             namespace_id UUID NOT NULL,
             id UUID NOT NULL,
             kind TEXT NOT NULL,
             PRIMARY KEY (namespace_id, id),
             UNIQUE (namespace_id, id, kind)
         );
         ALTER TABLE grantees ENABLE ROW LEVEL SECURITY;
         CREATE TABLE teams (
             namespace_id UUID NOT NULL,
             id UUID NOT NULL,
             kind TEXT NOT NULL DEFAULT 'team' CHECK (kind = 'team'),
             member_id UUID NOT NULL,
             PRIMARY KEY (namespace_id, id),
             CONSTRAINT teams_grantee FOREIGN KEY (namespace_id, id, kind)
                 REFERENCES grantees (namespace_id, id, kind)
         );
         ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON grantees TO app;
         GRANT SELECT, INSERT ON teams TO app;
         CREATE POLICY teams_select ON teams FOR SELECT TO app
             USING (member_id = NULLIF(current_setting('app.user_id', true), '')::UUID);
         CREATE POLICY teams_insert ON teams FOR INSERT TO app WITH CHECK ({check});
         CREATE POLICY grantees_select ON grantees FOR SELECT TO app
             USING ((namespace_id, id) IN (SELECT team.namespace_id, team.id FROM teams team));
         {extra}"
    );
    for (from, to) in edits {
        assert!(sql.contains(from), "{from}");
        sql = sql.replace(from, to);
    }
    sql
}

/// Objects of every finding on [`subtype_schema`], under a deployment
/// declaring `authz.caller_namespace()` a principal accessor.
fn pinned_subtypes(check: &str, edits: &[(&str, &str)], extra: &str) -> Vec<String> {
    objects_under(
        Deployment::default()
            .with_app_role("app")
            .with_principal_accessor("authz.caller_namespace()")
            .unwrap(),
        &subtype_schema(check, edits, extra),
    )
}

#[test]
fn a_key_pinned_to_the_writers_principal_matches_only_its_own_rows() {
    assert_eq!(
        objects_under(
            Deployment::default().with_app_role("app"),
            &subtype_schema(PINNED, &[], "")
        ),
        ["teams.teams_grantee"]
    );
    for extra in [
        "",
        "CREATE POLICY teams_pinned ON teams AS RESTRICTIVE FOR INSERT TO app
             WITH CHECK (authz.caller_namespace() = teams.namespace_id);",
        &format!(
            "GRANT UPDATE (namespace_id, id) ON teams TO app;
             CREATE POLICY teams_update ON teams FOR UPDATE TO app
                 USING (true) WITH CHECK ({PINNED});"
        ),
        &format!(
            "GRANT INSERT ON grantees TO app;
             CREATE POLICY grantees_insert ON grantees FOR INSERT TO app
                 WITH CHECK ({PINNED});"
        ),
        "CREATE FUNCTION insert_grantee() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
         BEGIN
             INSERT INTO grantees (namespace_id, id, kind) VALUES (NEW.namespace_id, NEW.id, NEW.kind)
                 ON CONFLICT (namespace_id, id, kind) DO NOTHING;
             RETURN NEW;
         END
         $$;
         CREATE TRIGGER teams_grantee AFTER INSERT ON teams
             FOR EACH ROW EXECUTE FUNCTION insert_grantee();",
    ] {
        assert_eq!(pinned_subtypes(PINNED, &[], extra), Vec::<String>::new(), "{extra}");
    }
    assert_eq!(
        pinned_subtypes(
            "true",
            &[],
            &format!(
                "CREATE POLICY teams_pinned ON teams AS RESTRICTIVE FOR INSERT TO app
                 WITH CHECK ({PINNED});"
            )
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_key_that_may_match_rows_of_another_principal_is_reported() {
    for check in [
        "namespace_id IS NOT NULL",
        "namespace_id = (SELECT authz.caller_namespace()) OR member_id IS NOT NULL",
    ] {
        assert_eq!(
            pinned_subtypes(check, &[], ""),
            ["teams.teams_grantee"],
            "{check}"
        );
    }
    for extra in [
        "GRANT INSERT ON grantees TO app;
         CREATE POLICY grantees_insert ON grantees FOR INSERT TO app WITH CHECK (true);",
        "GRANT UPDATE (namespace_id) ON grantees TO app;
         CREATE POLICY grantees_move ON grantees FOR UPDATE TO app USING (true);",
        "GRANT UPDATE (namespace_id) ON teams TO app;
         CREATE POLICY teams_move ON teams FOR UPDATE TO app USING (true);",
    ] {
        assert_eq!(
            pinned_subtypes(PINNED, &[], extra),
            ["teams.teams_grantee"],
            "{extra}"
        );
    }
    let outside_the_key = [
        (
            "member_id UUID NOT NULL,",
            "member_id UUID NOT NULL,\n             grantee_namespace_id UUID NOT NULL,",
        ),
        (
            "FOREIGN KEY (namespace_id, id, kind)",
            "FOREIGN KEY (grantee_namespace_id, id, kind)",
        ),
    ];
    let unlike = [
        (
            "CREATE SCHEMA authz;",
            "CREATE SCHEMA authz;
             CREATE COLLATION folded (provider = icu, locale = 'und-u-ks-level2', deterministic = false);",
        ),
        ("RETURNS UUID", "RETURNS TEXT"),
        (
            "namespace_id UUID NOT NULL",
            "namespace_id TEXT COLLATE folded NOT NULL",
        ),
    ];
    for edits in [&outside_the_key[..], &unlike] {
        assert_eq!(
            pinned_subtypes(PINNED, edits, ""),
            ["teams.teams_grantee"],
            "{edits:?}"
        );
    }
}

/// Resources read through arms by authority, none of which holds every row
/// a reader is granted, and parameters archived with their template.
const ARMED_RESOURCES: &str = "CREATE ROLE app;
    CREATE ROLE anon;
    CREATE TABLE resources (namespace_id INT NOT NULL, id INT NOT NULL, organization_id INT NOT NULL,
      kind TEXT NOT NULL, archived BOOLEAN NOT NULL, PRIMARY KEY (namespace_id, id),
      UNIQUE (organization_id, namespace_id, id, archived));
    CREATE FUNCTION resources_with(min_role TEXT) RETURNS TABLE (namespace_id INT, id INT)
      LANGUAGE sql STABLE SECURITY DEFINER AS $$
      SELECT namespace_id, id FROM resources WHERE min_role = current_setting('app.role') $$;
    CREATE FUNCTION organization_readers() RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT organization_id FROM resources WHERE kind = 'organization' $$;
    CREATE FUNCTION residual_reads() RETURNS TABLE (namespace_id INT, id INT)
      LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT namespace_id, id FROM resources WHERE kind <> 'organization' $$;
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    CREATE POLICY resources_select ON resources FOR SELECT TO app
      USING ((kind = 'ownable' AND organization_id IN (SELECT organization_readers()))
        OR (namespace_id, id) IN (SELECT * FROM residual_reads()));
    GRANT SELECT ON resources TO app, anon;
    CREATE TABLE parameters (namespace_id INT NOT NULL, id INT NOT NULL, PRIMARY KEY (namespace_id, id),
      organization_id INT NOT NULL, template_namespace_id INT NOT NULL, template_id INT NOT NULL,
      archived BOOLEAN NOT NULL DEFAULT false,
      CONSTRAINT parameters_archive FOREIGN KEY (organization_id, template_namespace_id, template_id, archived)
        REFERENCES resources (organization_id, namespace_id, id, archived) ON UPDATE CASCADE);
    ALTER TABLE parameters ENABLE ROW LEVEL SECURITY;
    CREATE POLICY parameters_insert ON parameters FOR INSERT TO app, anon
      WITH CHECK ((template_namespace_id, template_id) IN (SELECT * FROM resources_with('writer')));
    GRANT INSERT ON parameters TO app, anon;";

/// The reader's rows of `resources`, as the deployment declares them.
const READER_ROWS: &str = "(namespace_id, id) IN (SELECT * FROM resources_with('reader'))";

/// Object and message of every finding on `sql` under `deployment`, with
/// `app` an app role and `anon` an anonymous one.
fn armed_findings(deployment: Deployment, sql: &str) -> Vec<(String, String)> {
    let mut constrainer: GenericConstrainer<ParserDB> = ForeignKeyExistenceOracle::default().into();
    constrainer.set_deployment(deployment.with_app_role("app").with_anonymous_role("anon"));
    findings(&constrainer, "foreign_key_existence_oracle", sql)
        .into_iter()
        .map(|(_, object, message)| (object, message))
        .collect()
}

/// The deployment declaring the writer's resources within the reader's, and
/// the reader's readable through `resources_select` when `readable` is set.
fn armed_deployment(readable: Option<(&str, &str, &str)>) -> Deployment {
    let deployment = Deployment::default()
        .with_set_within("resources_with('writer')", "resources_with('reader')")
        .unwrap();
    match readable {
        Some((schema, table, condition)) => deployment
            .with_readable_rows(schema, table, condition)
            .unwrap(),
        None => deployment,
    }
}

#[test]
fn a_key_within_rows_declared_readable_is_clean_for_a_role_meeting_a_permissive_policy() {
    let reporting = |deployment: Deployment, sql: &str| -> Vec<String> {
        armed_findings(deployment, sql)
            .into_iter()
            .map(|(object, message)| {
                assert!(message.contains("'anon'"), "{message}");
                format!("{object} {}", message.contains("'app'"))
            })
            .collect()
    };
    assert_eq!(
        reporting(armed_deployment(None), ARMED_RESOURCES),
        ["parameters.parameters_archive true"]
    );
    assert_eq!(
        reporting(
            armed_deployment(Some(("public", "resources", READER_ROWS))),
            ARMED_RESOURCES
        ),
        ["parameters.parameters_archive false"]
    );
    for (readable, sql) in [
        (
            ("public", "parameters", READER_ROWS),
            ARMED_RESOURCES.to_owned(),
        ),
        (
            ("other", "resources", READER_ROWS),
            ARMED_RESOURCES.to_owned(),
        ),
        (
            (
                "public",
                "resources",
                "(namespace_id, id) IN (SELECT * FROM resources_with('owner'))",
            ),
            ARMED_RESOURCES.to_owned(),
        ),
        (
            ("public", "resources", READER_ROWS),
            format!(
                "{ARMED_RESOURCES} CREATE POLICY resources_live ON resources AS RESTRICTIVE
                   FOR SELECT TO app USING (NOT archived);"
            ),
        ),
    ] {
        assert_eq!(
            reporting(armed_deployment(Some(readable)), &sql),
            ["parameters.parameters_archive true"],
            "{readable:?} {sql}"
        );
    }
}

const REACHED: &str = "CREATE SCHEMA authz;
     CREATE TABLE organizations (id UUID PRIMARY KEY);
     CREATE TABLE resources (id UUID PRIMARY KEY,
       organization_id UUID NOT NULL REFERENCES organizations, UNIQUE (id, organization_id));
     CREATE TABLE blocked (id UUID PRIMARY KEY REFERENCES organizations);
     CREATE TABLE allowed (resource_id UUID PRIMARY KEY, organization_id UUID NOT NULL,
       FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));
     GRANT SELECT ON organizations, blocked, allowed TO app;
     GRANT SELECT, INSERT ON resources TO app;
     CREATE FUNCTION authz.blocking_organizations() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.blocked $$;
     CREATE FUNCTION authz.granted_resources() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT resource_id FROM public.allowed
       WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;
     CREATE FUNCTION authz.granted_organizations() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.organizations
       WHERE id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;
     CREATE FUNCTION authz.resources_with() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.resources
       WHERE id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;
     CREATE FUNCTION authz.organizations_reaching() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT organization_id FROM public.resources
       WHERE id IN (SELECT * FROM authz.resources_with()) $$;
     ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
     CREATE POLICY organizations_select ON organizations FOR SELECT TO app
       USING (id IN (SELECT * FROM authz.organizations_reaching()));
     CREATE POLICY organizations_blocked ON organizations AS RESTRICTIVE FOR SELECT TO app
       USING (id NOT IN (SELECT * FROM authz.blocking_organizations()));
     ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
     CREATE POLICY resources_select ON resources FOR SELECT TO app USING (true);
     CREATE POLICY resources_insert ON resources FOR INSERT TO app
       WITH CHECK (organization_id IN (SELECT * FROM authz.organizations_reaching()));";

/// Whether the foreign key of `resources` into `organizations` is reported
/// on `sql`.
fn reports_organization_key(sql: &str) -> bool {
    objects(sql).contains(&"resources.resources_organization_id_fkey".to_owned())
}

/// Whether the organization key of resources is reported on [`REACHED`]
/// after `edits`, as [`edited`] applies them.
fn reports_reached_key(edits: &[(&str, &str)]) -> bool {
    reports_organization_key(&edited(REACHED, edits))
}

#[test]
fn a_restrictive_read_every_source_of_a_helper_excludes_is_clean_on_the_referenced_row() {
    for edits in [
        &[][..],
        &[(
            "\n         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;",
            " $$;",
        )],
    ] {
        assert!(!reports_reached_key(edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_a_source_of_a_helper_leaves_open_is_reported_on_the_referenced_row() {
    for edits in [
        &[(
            "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
            "$$;",
        )][..],
        &[(
            "WHERE id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
            "$$;",
        )],
        &[(
            "FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));",
            "FOREIGN KEY (resource_id) REFERENCES resources (id));",
        )],
    ] {
        assert!(reports_reached_key(edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_every_source_of_a_helper_reading_with_items_excludes_is_clean_on_the_referenced_row()
 {
    let from = format!("{GRANTED_RESOURCES} $$;");
    for body in itemized_granted_resources() {
        let to = format!("{body} $$;");
        assert!(!reports_reached_key(&[(&from, &to)]), "{body}");
    }
}

#[test]
fn a_restrictive_read_a_source_of_a_helper_reading_with_items_leaves_open_is_reported_on_the_referenced_row()
 {
    let from = format!("{GRANTED_RESOURCES} $$;");
    for body in itemized_granted_resources() {
        let to = format!("{body} $$;");
        for open in [
            "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
            "WHERE id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
        ] {
            assert!(
                reports_reached_key(&[(&from, &to), (open, "$$;")]),
                "{body} {open}"
            );
        }
    }
}

#[test]
fn a_restrictive_read_a_helper_selecting_a_materialized_item_excludes_is_clean_on_the_referenced_row()
 {
    assert!(!reports_organization_key(MATERIALIZED_SOURCE));
}

#[test]
fn a_restrictive_read_a_helper_selecting_a_materialized_item_leaves_open_is_reported_on_the_referenced_row()
 {
    assert!(reports_organization_key(&materialized_source_left_open()));
}

#[test]
fn a_restrictive_read_a_helper_naming_its_item_after_a_table_excludes_is_clean_on_the_referenced_row()
 {
    assert!(!reports_organization_key(&organizations_item(
        MATERIALIZED_SOURCE
    )));
}

#[test]
fn a_restrictive_read_a_helper_naming_its_item_after_a_table_leaves_open_is_reported_on_the_referenced_row()
 {
    assert!(reports_organization_key(&organizations_item(
        &materialized_source_left_open()
    )));
}

#[test]
fn a_restrictive_read_a_helper_joining_rows_that_exclude_is_clean_on_the_referenced_row() {
    for body in joined_resources(true) {
        assert!(
            !reports_organization_key(&materialized_source_reading(&body)),
            "{body}"
        );
    }
}

#[test]
fn a_restrictive_read_a_helper_joining_rows_that_leave_open_is_reported_on_the_referenced_row() {
    for body in joined_resources(false) {
        assert!(
            reports_organization_key(&materialized_source_reading(&body)),
            "{body}"
        );
    }
}

#[test]
fn a_restrictive_read_a_helper_joining_an_item_of_an_excluding_item_is_clean_on_the_referenced_row()
{
    assert!(!reports_organization_key(&chained_items(true)));
}

#[test]
fn a_restrictive_read_a_helper_joining_an_item_of_an_open_item_is_reported_on_the_referenced_row() {
    assert!(reports_organization_key(&chained_items(false)));
}

#[test]
fn a_restrictive_read_a_caller_kind_wrapper_excludes_is_clean_on_the_referenced_row() {
    for edits in kinded_source_excluding() {
        assert!(
            !reports_organization_key(&edited(KINDED_SOURCE, &edits)),
            "{edits:?}"
        );
    }
}

#[test]
fn a_restrictive_read_a_caller_kind_wrapper_leaves_open_is_reported_on_the_referenced_row() {
    for edit in kinded_source_leaving_open() {
        assert!(
            reports_organization_key(&edited(KINDED_SOURCE, &[edit])),
            "{edit:?}"
        );
    }
}

const INVITED_MEMBERSHIPS: &str = "CREATE SCHEMA authz; CREATE SCHEMA authz_private;
    CREATE TABLE organizations (namespace_id INT, id INT, PRIMARY KEY (namespace_id, id));
    CREATE TABLE invitations (namespace_id INT, id INT,
        organization_namespace_id INT NOT NULL, organization_id INT NOT NULL, email TEXT NOT NULL,
        PRIMARY KEY (namespace_id, id),
        FOREIGN KEY (organization_namespace_id, organization_id) REFERENCES organizations (namespace_id, id));
    CREATE TABLE memberships (id INT PRIMARY KEY,
        organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
        invitation_namespace_id INT NOT NULL, invitation_id INT NOT NULL,
        CONSTRAINT memberships_organization FOREIGN KEY (organization_namespace_id, organization_id)
          REFERENCES organizations (namespace_id, id),
        CONSTRAINT memberships_invitation FOREIGN KEY (invitation_namespace_id, invitation_id)
          REFERENCES invitations (namespace_id, id));
    ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
    ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
    ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
    CREATE FUNCTION authz.caller_kind() RETURNS TEXT LANGUAGE sql STABLE AS $$ SELECT current_setting('role') $$;
    CREATE FUNCTION authz_private.pending_invitations(caller_kind TEXT)
      RETURNS TABLE (organization_namespace_id INT, organization_id INT, namespace_id INT, id INT)
      LANGUAGE sql STABLE SECURITY DEFINER AS $$
      SELECT invitation.organization_namespace_id, invitation.organization_id, invitation.namespace_id, invitation.id
      FROM public.invitations invitation WHERE invitation.email = current_setting('app.email') $$;
    CREATE FUNCTION authz.pending_invitations()
      RETURNS TABLE (organization_namespace_id INT, organization_id INT, namespace_id INT, id INT)
      LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT * FROM authz_private.pending_invitations(authz.caller_kind()) $$;
    CREATE POLICY memberships_insert ON memberships FOR INSERT TO app
      WITH CHECK ((organization_namespace_id, organization_id, invitation_namespace_id, invitation_id)
        IN (SELECT * FROM authz.pending_invitations()));
    GRANT INSERT ON memberships TO app;";

#[test]
fn a_read_through_a_projection_of_the_check_call_admits_the_key() {
    let public_projection = "CREATE FUNCTION authz.invited_organizations()
          RETURNS TABLE (namespace_id INT, id INT) LANGUAGE sql STABLE SECURITY DEFINER AS $$
          SELECT invitation.organization_namespace_id, invitation.organization_id
          FROM authz.pending_invitations() invitation $$;";
    let private_projection = "CREATE FUNCTION authz_private.invited_organizations(caller_kind TEXT)
          RETURNS TABLE (namespace_id INT, id INT) LANGUAGE sql STABLE SECURITY DEFINER AS $$
          SELECT invitation.organization_namespace_id, invitation.organization_id
          FROM authz_private.pending_invitations(caller_kind) invitation $$;
        CREATE FUNCTION authz.invited_organizations()
          RETURNS TABLE (namespace_id INT, id INT) LANGUAGE sql STABLE SECURITY DEFINER AS $$
          SELECT * FROM authz_private.invited_organizations(authz.caller_kind()) $$;";
    let through_helper = "CREATE POLICY organizations_select ON organizations FOR SELECT TO app
          USING ((namespace_id, id) IN (SELECT * FROM authz.invited_organizations()));";
    let variants = [
        (
            "inline projection",
            String::from(
                "CREATE POLICY organizations_select ON organizations FOR SELECT TO app
                  USING ((namespace_id, id) IN (SELECT invitation.organization_namespace_id,
                    invitation.organization_id FROM authz.pending_invitations() invitation));",
            ),
        ),
        ("public projection helper", format!("{public_projection} {through_helper}")),
        ("caller-kind wrapper over a private projection", format!("{private_projection} {through_helper}")),
        (
            "public helper projecting the private call",
            format!(
                "CREATE FUNCTION authz.invited_organizations()
                  RETURNS TABLE (namespace_id INT, id INT) LANGUAGE sql STABLE SECURITY DEFINER AS $$
                  SELECT invitation.organization_namespace_id, invitation.organization_id
                  FROM authz_private.pending_invitations(authz.caller_kind()) invitation $$; {through_helper}"
            ),
        ),
        (
            "private projection called with a literal",
            format!(
                "{private_projection} CREATE POLICY organizations_select ON organizations FOR SELECT TO app
                  USING ((namespace_id, id) IN (SELECT * FROM authz_private.invited_organizations('app')));"
            ),
        ),
        (
            "control hiding every row",
            String::from("CREATE POLICY organizations_select ON organizations FOR SELECT TO app USING (false);"),
        ),
    ];
    let outcomes: Vec<(&str, bool)> = variants
        .iter()
        .map(|(name, policy)| {
            let reported = reported(&format!("{INVITED_MEMBERSHIPS} {policy}"))
                .into_iter()
                .any(|(object, _)| object == "memberships.memberships_organization");
            (*name, reported)
        })
        .collect();
    assert_eq!(
        outcomes,
        vec![
            ("inline projection", false),
            ("public projection helper", false),
            ("caller-kind wrapper over a private projection", false),
            ("public helper projecting the private call", false),
            ("private projection called with a literal", true),
            ("control hiding every row", true),
        ]
    );
}

/// Whether the key of `templates` into itself is reported when the writer
/// inserts and updates rows meeting `check` and reads only its own rows.
fn reports_first_version(table: &str, check: &str) -> bool {
    reported(&format!(
        "CREATE TABLE templates (
           namespace_id INT NOT NULL,
           id INT NOT NULL,
           organization_id INT NOT NULL,
           owner TEXT NOT NULL,
           first_version_namespace_id INT NOT NULL,
           first_version_id INT NOT NULL,
           {table}
         );
         ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
         GRANT SELECT, INSERT, UPDATE ON templates TO app;
         CREATE POLICY templates_select ON templates FOR SELECT TO app USING (owner = current_user);
         CREATE POLICY templates_insert ON templates FOR INSERT TO app WITH CHECK ({check});
         CREATE POLICY templates_update ON templates FOR UPDATE TO app
           USING (owner = current_user) WITH CHECK ({check});"
    ))
    .into_iter()
    .any(|(object, _)| object == "templates.templates_first_version")
}

#[test]
fn a_key_held_to_the_written_rows_own_key_matches_that_row() {
    let composite = "PRIMARY KEY (namespace_id, id),
        UNIQUE (organization_id, namespace_id, id),
        CONSTRAINT templates_first_version
          FOREIGN KEY (organization_id, first_version_namespace_id, first_version_id)
          REFERENCES templates (organization_id, namespace_id, id)";
    let single = "PRIMARY KEY (id),
        CONSTRAINT templates_first_version FOREIGN KEY (first_version_id) REFERENCES templates (id)";
    let id_unique = format!("{composite}, UNIQUE (id)");
    let id_deferrable = format!("{composite}, UNIQUE (id) DEFERRABLE");
    let tables = [
        ("single", single),
        ("composite", composite),
        ("composite with unique id", id_unique.as_str()),
        (
            "composite with deferrable unique id",
            id_deferrable.as_str(),
        ),
    ];
    let cases = [
        ("single", "first_version_id = id", false),
        ("single", "templates.first_version_id = templates.id", false),
        (
            "single",
            "first_version_id = id OR first_version_id IN (SELECT id FROM templates)",
            false,
        ),
        (
            "composite",
            "(first_version_namespace_id, first_version_id) = (namespace_id, id)",
            false,
        ),
        (
            "composite",
            "first_version_namespace_id = namespace_id AND id = first_version_id",
            false,
        ),
        (
            "composite",
            "(first_version_namespace_id, first_version_id) = (namespace_id, id)
             OR (first_version_namespace_id, first_version_id) IN (SELECT namespace_id, id FROM templates)",
            false,
        ),
        ("composite with unique id", "first_version_id = id", false),
        ("single", "first_version_id = id OR first_version_id > 0", true),
        ("single", "first_version_id = organization_id", true),
        ("single", "first_version_id::REAL = id::REAL", true),
        ("composite", "first_version_id = id", true),
        ("composite with deferrable unique id", "first_version_id = id", true),
        (
            "composite",
            "(first_version_namespace_id, first_version_id) = (id, namespace_id)",
            true,
        ),
        (
            "composite",
            "first_version_namespace_id = namespace_id OR first_version_id = id",
            true,
        ),
    ];
    let outcomes: Vec<(&str, &str, bool)> = cases
        .iter()
        .map(|(name, check, _)| {
            let (_, table) = tables.iter().find(|(label, _)| label == name).unwrap();
            (*name, *check, reports_first_version(table, check))
        })
        .collect();
    let expected: Vec<(&str, &str, bool)> = cases
        .iter()
        .map(|(name, check, reported)| (*name, *check, *reported))
        .collect();
    assert_eq!(outcomes, expected);
}

#[test]
fn a_key_into_another_table_held_to_the_written_rows_key_is_reported() {
    assert_eq!(
        objects(&format!(
            "{NOTES} ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT INSERT ON notes TO app;
             CREATE POLICY notes_insert ON notes FOR INSERT TO app WITH CHECK (secret_id = id);"
        )),
        vec!["notes.notes_secret"]
    );
}

/// Whether the key of `templates` into itself is reported when the writer
/// inserts rows meeting the policies `inserts` and reads the rows granted to
/// it.
fn reports_granted_first_version(inserts: &str) -> bool {
    reported(&format!(
        "CREATE TABLE grants (namespace_id INT NOT NULL, id INT NOT NULL, grantee TEXT NOT NULL);
         GRANT SELECT ON grants TO app;
         CREATE TABLE templates (
           namespace_id INT NOT NULL,
           id INT NOT NULL,
           organization_id INT NOT NULL,
           first_version_namespace_id INT NOT NULL,
           first_version_id INT NOT NULL,
           PRIMARY KEY (namespace_id, id),
           UNIQUE (namespace_id, id, organization_id),
           CONSTRAINT templates_first_version
             FOREIGN KEY (first_version_namespace_id, first_version_id, organization_id)
             REFERENCES templates (namespace_id, id, organization_id)
         );
         ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
         GRANT SELECT, INSERT ON templates TO app;
         CREATE POLICY templates_select ON templates FOR SELECT TO app
           USING ((namespace_id, id) IN (SELECT namespace_id, id FROM grants WHERE grantee = current_user));
         {inserts}"
    ))
    .into_iter()
    .any(|(object, _)| object == "templates.templates_first_version")
}

#[test]
fn each_arm_of_a_check_may_be_excused_by_another_proof() {
    let own = "(first_version_namespace_id, first_version_id) = (namespace_id, id)";
    let granted = "(first_version_namespace_id, first_version_id)
        IN (SELECT namespace_id, id FROM grants WHERE grantee = current_user)";
    let hidden = "(first_version_namespace_id, first_version_id)
        IN (SELECT namespace_id, id FROM grants)";
    let insert = |check: &str| {
        format!(
            "CREATE POLICY templates_insert ON templates FOR INSERT TO app WITH CHECK ({check});"
        )
    };
    let cases = [
        (insert(&format!("{own} OR {granted}")), false),
        (insert(&format!("{granted} OR {own}")), false),
        (
            insert(&format!("organization_id > 0 AND ({own} OR {granted}) AND id > 0")),
            false,
        ),
        (
            insert(&format!(
                "first_version_namespace_id = namespace_id
                 AND (first_version_id = id OR {granted})"
            )),
            false,
        ),
        (
            insert(&format!("({own} OR {granted}) AND (id > 0 OR id < 0)")),
            false,
        ),
        (
            format!(
                "CREATE POLICY templates_own ON templates FOR INSERT TO app WITH CHECK ({own});
                 CREATE POLICY templates_granted ON templates FOR INSERT TO app WITH CHECK ({granted});"
            ),
            false,
        ),
        (insert(&format!("{own} OR {hidden}")), true),
        (insert(&format!("{granted} OR {hidden}")), true),
        (
            insert(&format!("({own} OR {granted}) AND (id > 0 OR {hidden})")),
            false,
        ),
        (
            insert(&format!("({own} OR {hidden}) AND (id > 0 OR {granted})")),
            true,
        ),
        (insert("first_version_id = id OR first_version_id > 0"), true),
        (
            format!(
                "CREATE POLICY templates_own ON templates FOR INSERT TO app WITH CHECK ({own});
                 CREATE POLICY templates_hidden ON templates FOR INSERT TO app WITH CHECK ({hidden});"
            ),
            true,
        ),
    ];
    let outcomes: Vec<(&str, bool)> = cases
        .iter()
        .map(|(inserts, _)| (inserts.as_str(), reports_granted_first_version(inserts)))
        .collect();
    let expected: Vec<(&str, bool)> = cases
        .iter()
        .map(|(inserts, reported)| (inserts.as_str(), *reported))
        .collect();
    assert_eq!(outcomes, expected);
}

/// Templates and the fields referencing them that `app` may insert.
const TEMPLATES: &str = "CREATE TABLE templates (id INT PRIMARY KEY, visible BOOLEAN NOT NULL);
    CREATE TABLE fields (
        id INT PRIMARY KEY,
        template_id INT NOT NULL CONSTRAINT fields_template REFERENCES templates (id)
    );
    ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
    ALTER TABLE fields ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON templates TO app;
    GRANT INSERT ON fields TO app;";

const VISIBLE: &str = "CREATE FUNCTION visible_templates() RETURNS TABLE (id INT)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT template.id FROM public.templates template WHERE template.visible
    $$;";

/// Whether the key of `fields` into `templates` is reported when `app`
/// reads the templates `visible` declares `visible_templates()` to yield,
/// inserts into `fields` are checked with `check`, and `body` selects the
/// templates `readable_template(target)` yields.
fn reports_bound_helper(visible: &str, body: &str, check: &str) -> bool {
    let reported = objects(&format!(
        "{TEMPLATES} {visible}
         CREATE POLICY templates_read ON templates FOR SELECT TO app
           USING (id IN (SELECT * FROM visible_templates()));
         CREATE FUNCTION readable_template(target INT) RETURNS TABLE (id INT)
         LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ {body} $$;
         CREATE POLICY fields_insert ON fields FOR INSERT TO app WITH CHECK ({check});"
    ));
    assert!(
        reported
            .iter()
            .all(|object| object == "fields.fields_template"),
        "{reported:?}"
    );
    !reported.is_empty()
}

#[test]
fn a_key_passed_to_a_helper_is_read_through_its_body_bound_to_the_key() {
    let named = "SELECT template.id FROM public.templates template
        WHERE template.visible AND (target IS NULL OR template.id = target)";
    let exists = "EXISTS (SELECT FROM readable_template(template_id))";
    let cases = [
        (named, exists, false),
        (
            named,
            "EXISTS (SELECT 1 FROM readable_template(template_id) AS readable)",
            false,
        ),
        (
            named,
            "template_id IN (SELECT * FROM readable_template(template_id))",
            false,
        ),
        (
            "SELECT template.id FROM public.templates template
             WHERE target = template.id AND template.visible",
            exists,
            false,
        ),
        (named, "true", true),
        (named, "EXISTS (SELECT FROM readable_template(id))", true),
        (named, "EXISTS (SELECT FROM abs(template_id))", true),
        (
            named,
            "EXISTS (SELECT FROM readable_template(template_id) WITH ORDINALITY)",
            true,
        ),
        (
            "SELECT field.template_id FROM public.fields field
             WHERE field.template_id = target OR field.id = target",
            exists,
            true,
        ),
        (
            named,
            "EXISTS (SELECT count(*) FROM readable_template(template_id))",
            true,
        ),
        (
            named,
            "EXISTS (SELECT FROM readable_template(template_id) ORDER BY count(*))",
            true,
        ),
        (
            "SELECT max(template.id) FROM public.templates template
             WHERE template.visible AND template.id = target",
            exists,
            true,
        ),
        (
            "SELECT 1 FROM public.templates template
             WHERE template.visible AND template.id = target HAVING count(*) >= 0",
            exists,
            true,
        ),
        (
            "SELECT 1 FROM public.templates template
             WHERE template.visible AND template.id = target ORDER BY count(*)",
            exists,
            true,
        ),
        (
            "SELECT template.id FROM public.templates template WHERE template.visible",
            exists,
            true,
        ),
        (
            "SELECT template.id FROM public.templates template WHERE template.id = target",
            exists,
            true,
        ),
        (
            "SELECT template.id FROM public.templates template
             WHERE template.visible OR template.id = target",
            exists,
            true,
        ),
        (
            "SELECT template.id FROM public.templates template
             WHERE template.visible AND template.id = target
             UNION SELECT template.id FROM public.templates template WHERE template.id = target",
            exists,
            true,
        ),
    ];
    let outcomes: Vec<(&str, &str, bool)> = cases
        .iter()
        .map(|(body, check, _)| (*body, *check, reports_bound_helper(VISIBLE, body, check)))
        .collect();
    assert_eq!(outcomes, cases);
}

#[test]
fn a_row_a_policy_reads_through_a_helper_counts_where_the_helper_reads_every_row() {
    let named = "SELECT template.id FROM public.templates template
        WHERE template.visible AND template.id = target";
    let exists = "EXISTS (SELECT FROM readable_template(template_id))";
    let owned = |owner: &str| {
        format!(
            "CREATE ROLE helper_owner {owner}; {VISIBLE}
             ALTER FUNCTION visible_templates() OWNER TO helper_owner;"
        )
    };
    let cases = [
        (owned("BYPASSRLS"), false),
        (owned(""), true),
        (
            VISIBLE.replace("SECURITY DEFINER", "SECURITY INVOKER"),
            true,
        ),
        (
            VISIBLE.replace(
                "WHERE template.visible",
                "WHERE template.id = 0
                 UNION SELECT template.id FROM public.templates template WHERE template.visible",
            ),
            false,
        ),
        (
            VISIBLE.replace(
                "WHERE template.visible",
                "WHERE template.visible AND template.id > 0",
            ),
            true,
        ),
        (
            VISIBLE.replace(
                "WHERE template.visible",
                "WHERE template.visible AND current_user = 'app'",
            ),
            true,
        ),
        (
            format!(
                "{VISIBLE} CREATE POLICY templates_listed ON templates FOR SELECT TO app
                   USING (id IN (SELECT 1 UNION SELECT 2));"
            ),
            false,
        ),
    ];
    let outcomes: Vec<(&str, bool)> = cases
        .iter()
        .map(|(visible, _)| {
            (
                visible.as_str(),
                reports_bound_helper(visible, named, exists),
            )
        })
        .collect();
    let expected: Vec<(&str, bool)> = cases
        .iter()
        .map(|(visible, reported)| (visible.as_str(), *reported))
        .collect();
    assert_eq!(outcomes, expected);
}

#[test]
fn a_row_a_definer_helper_reads_for_a_policy_counts_only_where_its_owner_reads_every_row() {
    let granted = |owner: &str| {
        format!(
            "CREATE ROLE helper_owner {owner};
             CREATE TABLE grants (template_id INT NOT NULL);
             ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
             CREATE POLICY grants_read ON grants FOR SELECT TO app USING (true);
             GRANT SELECT ON grants TO app, helper_owner;
             CREATE FUNCTION visible_templates() RETURNS TABLE (id INT)
             LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
               SELECT template_id FROM public.grants
             $$;
             ALTER FUNCTION visible_templates() OWNER TO helper_owner;"
        )
    };
    let body = "SELECT granted.template_id FROM public.grants granted
        WHERE granted.template_id = target";
    let exists = "EXISTS (SELECT FROM readable_template(template_id))";
    assert!(!reports_bound_helper(&granted("BYPASSRLS"), body, exists));
    assert!(reports_bound_helper(&granted(""), body, exists));
}

/// Whether the key of `fields` into `templates` is reported when one
/// helper taking `parameters`, marked `strictness` and selecting the
/// templates `body` yields, both confines the key in the check `check` and
/// makes the templates `readable_templates()` yields readable.
fn reports_defaulted_helper(parameters: &str, strictness: &str, body: &str, check: &str) -> bool {
    let reported = objects(&format!(
        "{TEMPLATES}
         CREATE FUNCTION readable_templates({parameters}) RETURNS TABLE (id INT)
         LANGUAGE sql STABLE {strictness} SECURITY DEFINER SET search_path = pg_catalog, pg_temp
         AS $$ {body} $$;
         CREATE POLICY templates_read ON templates FOR SELECT TO app
           USING (id IN (SELECT * FROM readable_templates()));
         CREATE POLICY fields_insert ON fields FOR INSERT TO app WITH CHECK ({check});"
    ));
    assert!(
        reported
            .iter()
            .all(|object| object == "fields.fields_template"),
        "{reported:?}"
    );
    !reported.is_empty()
}

#[test]
fn a_call_leaving_a_parameter_to_its_default_is_read_with_the_default_bound() {
    let nullable = "target INT DEFAULT NULL";
    let any_or_one = "SELECT template.id FROM public.templates template
        WHERE template.visible AND (target IS NULL OR template.id = target)";
    let exists = "EXISTS (SELECT FROM readable_templates(template_id))";
    let cases = [
        (nullable, "", any_or_one, exists, false),
        (
            nullable,
            "",
            any_or_one,
            "template_id IN (SELECT * FROM readable_templates(template_id))",
            false,
        ),
        (
            "target INT DEFAULT NULL, shown BOOLEAN DEFAULT true",
            "",
            "SELECT template.id FROM public.templates template
             WHERE template.visible = shown AND (target IS NULL OR template.id = target)",
            exists,
            false,
        ),
        // A key equal to the sentinel finds every visible template.
        (
            "target INT DEFAULT 0",
            "",
            "SELECT template.id FROM public.templates template
             WHERE template.visible AND (target = 0 OR template.id = target)",
            exists,
            true,
        ),
        (nullable, "STRICT", any_or_one, exists, true),
        (
            nullable,
            "",
            "SELECT template.id FROM public.templates template
             WHERE template.visible AND template.id = target",
            exists,
            true,
        ),
    ];
    let outcomes: Vec<(&str, &str, &str, &str, bool)> = cases
        .iter()
        .map(|(parameters, strictness, body, check, _)| {
            (
                *parameters,
                *strictness,
                *body,
                *check,
                reports_defaulted_helper(parameters, strictness, body, check),
            )
        })
        .collect();
    assert_eq!(outcomes, cases);
}

/// [`MATERIALIZED_SOURCE`] with savepoints under forks, proposals naming a
/// savepoint and a submission under one fork, and `resources_with` yielding
/// each savepoint a proposal of an unblocked submission names.
fn proposed_savepoints() -> String {
    edited(
        MATERIALIZED_SOURCE,
        &[
            (
                "CREATE TABLE resources (id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations, UNIQUE (id, organization_id));",
                "CREATE TABLE resources (id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations, kind TEXT NOT NULL,
      parent_id UUID, parent_kind TEXT,
      UNIQUE (id, organization_id), UNIQUE (organization_id, id, kind), UNIQUE (id, parent_id),
      CHECK ((kind = 'organization') = (parent_id IS NULL)),
      CHECK ((kind = 'organization') = (parent_kind IS NULL)),
      CONSTRAINT resources_parent_fkey FOREIGN KEY (organization_id, parent_id, parent_kind)
        REFERENCES resources (organization_id, id, kind));
    CREATE TABLE savepoints (id UUID PRIMARY KEY, fork_id UUID NOT NULL, UNIQUE (id, fork_id),
      CONSTRAINT savepoints_fork_fkey FOREIGN KEY (id, fork_id) REFERENCES resources (id, parent_id));
    CREATE TABLE proposals (id UUID PRIMARY KEY, submission_id UUID NOT NULL,
      fork_id UUID NOT NULL, savepoint_id UUID NOT NULL,
      CONSTRAINT proposals_fork_fkey FOREIGN KEY (submission_id, fork_id)
        REFERENCES resources (id, parent_id),
      CONSTRAINT proposals_savepoint_fkey FOREIGN KEY (savepoint_id, fork_id)
        REFERENCES savepoints (id, fork_id));
    GRANT SELECT ON savepoints, proposals TO owner;",
            ),
            (
                "WITH granted AS MATERIALIZED (
        SELECT id FROM public.resources WHERE organization_id NOT IN (SELECT authz.blocking())
      ) SELECT * FROM granted",
                "WITH submissions AS MATERIALIZED (
        SELECT id FROM public.resources WHERE organization_id NOT IN (SELECT authz.blocking())
      )
      SELECT resource.id FROM public.resources resource
      JOIN public.proposals proposal ON proposal.savepoint_id = resource.id
      WHERE proposal.submission_id IN (SELECT * FROM submissions)",
            ),
        ],
    )
}

/// Whether the tag key of labels, confined to the rows `resources_with`
/// yields, is reported on `schema`.
fn reports_label_key(schema: &str) -> bool {
    objects(&format!(
        "{schema}
    CREATE TABLE labels (id UUID PRIMARY KEY, tag_id UUID NOT NULL REFERENCES tags);
    GRANT SELECT, INSERT ON labels TO app;
    ALTER TABLE labels ENABLE ROW LEVEL SECURITY;
    CREATE POLICY labels_select ON labels FOR SELECT TO app USING (true);
    CREATE POLICY labels_insert ON labels FOR INSERT TO app
      WITH CHECK (tag_id IN (SELECT authz.resources_with()));"
    ))
    .contains(&"labels.labels_tag_id_fkey".to_owned())
}

#[test]
fn a_restrictive_read_a_helper_joining_its_row_to_keys_meeting_at_a_parent_excludes_is_clean_on_the_referenced_row()
 {
    assert!(!reports_label_key(&proposed_savepoints()));
}

#[test]
fn a_restrictive_read_a_helper_joining_its_row_to_keys_meeting_at_a_parent_leaves_open_is_reported_on_the_referenced_row()
 {
    for edit in [
        (
            "SELECT id FROM public.resources WHERE organization_id NOT IN (SELECT authz.blocking())",
            "SELECT id FROM public.resources",
        ),
        (
            "CONSTRAINT resources_parent_fkey FOREIGN KEY (organization_id, parent_id, parent_kind)
        REFERENCES resources (organization_id, id, kind)",
            "CONSTRAINT resources_parent_fkey FOREIGN KEY (parent_id) REFERENCES resources (id)",
        ),
        (
            "FOREIGN KEY (id, fork_id) REFERENCES resources (id, parent_id)",
            "FOREIGN KEY (id) REFERENCES resources (id)",
        ),
        (
            "FOREIGN KEY (submission_id, fork_id)
        REFERENCES resources (id, parent_id)",
            "FOREIGN KEY (submission_id) REFERENCES resources (id)",
        ),
        (
            "FOREIGN KEY (savepoint_id, fork_id)
        REFERENCES savepoints (id, fork_id)",
            "FOREIGN KEY (savepoint_id) REFERENCES savepoints (id)",
        ),
        (
            "JOIN public.proposals proposal ON proposal.savepoint_id = resource.id",
            "JOIN public.proposals proposal ON proposal.id = resource.id",
        ),
    ] {
        assert!(
            reports_label_key(&edited(&proposed_savepoints(), &[edit])),
            "{edit:?}"
        );
    }
}

/// A key into `resources` whose insert check calls `called`, defined among
/// `helpers`, beside a restrictive read policy testing `scoped`.
fn scoped_resources(helpers: &str, scoped: &str, called: &str) -> String {
    format!(
        "CREATE FUNCTION caller_id() RETURNS INT LANGUAGE sql STABLE AS $$ SELECT 1 $$;
         CREATE FUNCTION allowed() RETURNS BOOLEAN LANGUAGE sql STABLE
           AS $$ SELECT current_setting('app.allow', true)::boolean $$;
         CREATE FUNCTION allowed_for(verb TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE
           AS $$ SELECT current_setting('app.allow_' || verb, true)::boolean $$;
         {helpers}
         CREATE TABLE resources (id INT PRIMARY KEY);
         ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON resources TO app;
         CREATE POLICY read_resources ON resources FOR SELECT TO app USING (id = caller_id());
         CREATE POLICY scoped_resources ON resources AS RESTRICTIVE FOR SELECT TO app
           USING ({scoped});
         CREATE TABLE refs (resource_id INT CONSTRAINT refs_resource REFERENCES resources (id));
         ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
         GRANT INSERT ON refs TO app;
         CREATE POLICY insert_refs ON refs FOR INSERT TO app
           WITH CHECK (resource_id = caller_id() AND {called});"
    )
}

#[test]
fn a_check_calling_a_scalar_helper_reads_as_the_helper_body() {
    const SCOPED: &str = "CREATE FUNCTION scope_allows() RETURNS BOOLEAN LANGUAGE sql STABLE";
    const VERBED: &str =
        "CREATE FUNCTION scope_allows(verb TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE";
    for (helper, scoped, called, expected) in [
        (
            format!("{SCOPED} AS $$ SELECT allowed() $$;"),
            "allowed()",
            "scope_allows()",
            vec![],
        ),
        (
            format!("{SCOPED} AS $$ SELECT (SELECT allowed()) $$;"),
            "allowed()",
            "scope_allows()",
            vec![],
        ),
        (
            format!("{SCOPED} SECURITY DEFINER AS $$ SELECT allowed() $$;"),
            "allowed()",
            "scope_allows()",
            vec![],
        ),
        (
            format!("{VERBED} AS $$ SELECT allowed_for(verb) $$;"),
            "allowed_for('insert')",
            "scope_allows('insert')",
            vec![],
        ),
        (
            format!("{VERBED} AS $$ SELECT allowed_for(verb) $$;"),
            "allowed_for('insert')",
            "scope_allows('update')",
            vec!["refs.refs_resource"],
        ),
        (
            format!("{VERBED} AS $$ SELECT allowed_for($2) $$;"),
            "allowed_for('insert')",
            "scope_allows('insert')",
            vec!["refs.refs_resource"],
        ),
        (
            format!("{VERBED} AS $$ SELECT allowed_for(missing) $$;"),
            "allowed_for('insert')",
            "scope_allows('insert')",
            vec!["refs.refs_resource"],
        ),
        (
            format!("{SCOPED} SET search_path = public AS $$ SELECT allowed() $$;"),
            "allowed()",
            "scope_allows()",
            vec![],
        ),
        (
            format!(
                "CREATE SCHEMA other;
                 CREATE FUNCTION other.allowed() RETURNS BOOLEAN LANGUAGE sql STABLE
                   AS $$ SELECT true $$;
                 {SCOPED} SET search_path = other AS $$ SELECT allowed() $$;"
            ),
            "allowed()",
            "scope_allows()",
            vec!["refs.refs_resource"],
        ),
        (
            format!("{SCOPED} AS $$ SELECT true $$;"),
            "allowed()",
            "scope_allows()",
            vec!["refs.refs_resource"],
        ),
        (
            "CREATE FUNCTION scope_allows() RETURNS BOOLEAN LANGUAGE sql VOLATILE
               AS $$ SELECT allowed() $$;"
                .to_owned(),
            "allowed()",
            "scope_allows()",
            vec!["refs.refs_resource"],
        ),
        (
            format!("{SCOPED} AS $$ SELECT has_table_privilege('resources', 'SELECT') $$;"),
            "has_table_privilege('resources', 'SELECT')",
            "scope_allows()",
            vec![],
        ),
        (
            format!(
                "{SCOPED} SECURITY DEFINER
                   AS $$ SELECT has_table_privilege('resources', 'SELECT') $$;"
            ),
            "has_table_privilege('resources', 'SELECT')",
            "scope_allows()",
            vec!["refs.refs_resource"],
        ),
    ] {
        assert_eq!(
            objects(&scoped_resources(&helper, scoped, called)),
            expected,
            "{helper}"
        );
    }
}

#[test]
fn a_check_matching_a_read_policy_through_a_scalar_identity_helper_is_clean() {
    for (returned, body, expected) in [
        (
            "INT",
            "nullif(current_setting('app.installation', true), '')::int",
            vec![],
        ),
        (
            "INT",
            "nullif(current_setting('app.other', true), '')::int",
            vec!["refs.refs_installation"],
        ),
        (
            "BIGINT",
            "nullif(current_setting('app.installation', true), '')::int",
            vec!["refs.refs_installation"],
        ),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE FUNCTION installation_id() RETURNS {returned} LANGUAGE sql STABLE
                   AS $$ SELECT {body} $$;
                 CREATE TABLE installations (id INT PRIMARY KEY);
                 ALTER TABLE installations ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON installations TO app;
                 CREATE POLICY read_installations ON installations FOR SELECT TO app
                   USING (id = nullif(current_setting('app.installation', true), '')::int);
                 CREATE TABLE refs (installation INT
                   CONSTRAINT refs_installation REFERENCES installations (id));
                 ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
                 GRANT INSERT ON refs TO app;
                 CREATE POLICY insert_refs ON refs FOR INSERT TO app
                   WITH CHECK (installation = installation_id());"
            )),
            expected,
            "{returned} {body}"
        );
    }
}

#[test]
fn a_guard_admitting_a_key_under_a_caller_kind_the_helper_never_returns_is_clean() {
    for (kind, expected) in [
        ("authenticated", vec![]),
        ("bot_installation", vec!["refs.refs_installation"]),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE FUNCTION caller_kind() RETURNS TEXT LANGUAGE sql STABLE
                   AS $$ SELECT '{kind}'::text $$;
                 CREATE TABLE installations (id INT PRIMARY KEY);
                 ALTER TABLE installations ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON installations TO app;
                 CREATE POLICY read_installations ON installations FOR SELECT TO app
                   USING (false);
                 CREATE TABLE refs (installation INT
                   CONSTRAINT refs_installation REFERENCES installations (id));
                 GRANT UPDATE ON refs TO app;
                 CREATE FUNCTION guard() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN
                     IF NOT coalesce(NEW.installation IS NULL
                         OR (caller_kind() = 'bot_installation' AND NEW.installation = 1),
                         false) THEN
                         RAISE EXCEPTION 'forbidden';
                     END IF;
                     RETURN NEW;
                 END $$;
                 CREATE TRIGGER guarded BEFORE UPDATE ON refs
                   FOR EACH ROW EXECUTE FUNCTION guard();"
            )),
            expected,
            "{kind}"
        );
    }
}

#[test]
fn guard_facts_together_meet_one_branch_of_a_read_policy() {
    for (confined, expected) in [
        (
            "NEW.installation_namespace_id = 1 AND NEW.installation_id = 2",
            vec![],
        ),
        ("NEW.installation_id = 2", vec!["refs.refs_installation"]),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE FUNCTION is_admin() RETURNS BOOLEAN LANGUAGE sql STABLE
                   AS $$ SELECT current_setting('app.admin', true)::boolean $$;
                 CREATE TABLE installations (namespace_id INT, id INT,
                   PRIMARY KEY (namespace_id, id));
                 ALTER TABLE installations ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON installations TO app;
                 CREATE POLICY read_installations ON installations FOR SELECT TO app
                   USING ((namespace_id = 1 AND id = 2) OR is_admin());
                 CREATE TABLE refs (installation_namespace_id INT, installation_id INT,
                   CONSTRAINT refs_installation
                     FOREIGN KEY (installation_namespace_id, installation_id)
                     REFERENCES installations (namespace_id, id));
                 GRANT UPDATE ON refs TO app;
                 CREATE FUNCTION guard() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN
                     IF NOT coalesce(NEW.installation_id IS NULL OR ({confined}), false) THEN
                         RAISE EXCEPTION 'forbidden';
                     END IF;
                     RETURN NEW;
                 END $$;
                 CREATE TRIGGER guarded BEFORE UPDATE ON refs
                   FOR EACH ROW EXECUTE FUNCTION guard();"
            )),
            expected,
            "{confined}"
        );
    }
}

/// Objects of every finding on a key into resources each caller reads its
/// own of, where a row passes the check `check`.
fn owned_references(check: &str) -> Vec<String> {
    objects(&format!(
        "CREATE FUNCTION caller_id() RETURNS INT LANGUAGE sql STABLE
           AS $$ SELECT current_setting('app.caller', true)::int $$;
         CREATE TABLE resources (id INT PRIMARY KEY, owner_id INT NOT NULL);
         ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON resources TO app;
         CREATE POLICY read_resources ON resources FOR SELECT TO app
           USING (owner_id = current_setting('app.caller', true)::int);
         CREATE FUNCTION owned(caller INT) RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT id FROM resources WHERE owner_id = caller $$;
         CREATE FUNCTION others(caller INT) RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT id FROM resources WHERE owner_id <> caller $$;
         CREATE TABLE refs (resource_id INT CONSTRAINT refs_resource REFERENCES resources (id));
         ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
         GRANT INSERT ON refs TO app;
         CREATE POLICY insert_refs ON refs FOR INSERT TO app WITH CHECK ({check});"
    ))
}

#[test]
fn each_arm_of_a_check_calling_scalar_helpers_is_read_through_its_own_helper() {
    const READ: &str = "resource_id IN (SELECT id FROM resources)";
    const OWNED: &str = "resource_id IN (SELECT owned(caller_id()))";
    const OTHERS: &str = "resource_id IN (SELECT others(caller_id()))";
    let reported = vec!["refs.refs_resource"];
    for (check, expected) in [
        (OWNED.to_owned(), vec![]),
        (OTHERS.to_owned(), reported.clone()),
        (format!("{READ} OR {OWNED}"), vec![]),
        (format!("{OWNED} OR {READ}"), vec![]),
        (format!("{OWNED} OR {OTHERS}"), reported.clone()),
        (format!("{OTHERS} OR {OWNED}"), reported.clone()),
        (format!("{OWNED} OR {READ} OR {OTHERS}"), reported),
    ] {
        assert_eq!(owned_references(&check), expected, "{check}");
    }
}

#[test]
fn each_role_is_judged_by_the_read_policies_it_meets_together() {
    let deployment = Deployment::default()
        .with_app_role("author")
        .with_app_role("editor");
    let sql = "CREATE ROLE author; CREATE ROLE editor;
         CREATE TABLE resources (id INT PRIMARY KEY);
         ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON resources TO author, editor;
         CREATE FUNCTION shared() RETURNS TABLE (id INT) LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 1 $$;
         CREATE FUNCTION drafted() RETURNS TABLE (id INT) LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 2 $$;
         CREATE FUNCTION edited() RETURNS TABLE (id INT) LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 3 $$;
         CREATE POLICY read_shared ON resources FOR SELECT TO author, editor
           USING (id IN (SELECT shared.id FROM shared()));
         CREATE POLICY read_drafted ON resources FOR SELECT TO author
           USING (id IN (SELECT drafted.id FROM drafted()));
         CREATE POLICY read_edited ON resources FOR SELECT TO editor
           USING (id IN (SELECT edited.id FROM edited()));
         CREATE TABLE refs (resource_id INT CONSTRAINT refs_resource REFERENCES resources (id));
         ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
         GRANT INSERT ON refs TO author, editor;
         CREATE POLICY insert_refs ON refs FOR INSERT TO author, editor
           WITH CHECK (resource_id IN (SELECT shared.id FROM shared())
             OR resource_id IN (SELECT drafted.id FROM drafted()));";
    assert_eq!(objects_under(deployment, sql), ["refs.refs_resource"]);
}

#[test]
fn a_key_drawn_from_rows_only_one_role_reads_is_reported_for_the_other() {
    let owned = "owner_id = current_setting('app.caller', true)::int";
    for (author, editor, owner, expected) in [
        (owned, owned, "", vec![]),
        (owned, "false", "", vec!["'editor'"]),
        ("false", owned, "", vec!["'author'"]),
        ("false", "false", "", vec!["'author'", "'editor'"]),
        // An owner reads past the policies of its table.
        ("false", "false", "editor", vec!["'author'"]),
        ("false", "false", "author", vec!["'editor'"]),
    ] {
        let ownership = if owner.is_empty() {
            String::new()
        } else {
            format!("ALTER TABLE grants OWNER TO {owner};")
        };
        let mut constrainer: GenericConstrainer<ParserDB> =
            ForeignKeyExistenceOracle::default().into();
        constrainer.set_deployment(
            Deployment::default()
                .with_app_role("author")
                .with_app_role("editor"),
        );
        let found = findings(
            &constrainer,
            "foreign_key_existence_oracle",
            &format!(
                "CREATE ROLE author; CREATE ROLE editor;
                 CREATE TABLE resources (id INT PRIMARY KEY);
                 CREATE TABLE grants (resource_id INT NOT NULL, owner_id INT NOT NULL);
                 {ownership}
                 ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT ON resources, grants TO author, editor;
                 CREATE POLICY author_grants ON grants FOR SELECT TO author USING ({author});
                 CREATE POLICY editor_grants ON grants FOR SELECT TO editor USING ({editor});
                 CREATE POLICY read_granted ON resources FOR SELECT TO author, editor
                   USING (id IN (SELECT resource_id FROM grants));
                 CREATE FUNCTION granted() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
                   AS $$ SELECT resource_id FROM grants WHERE {owned} $$;
                 CREATE TABLE refs (
                   resource_id INT CONSTRAINT refs_resource REFERENCES resources (id));
                 ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
                 GRANT INSERT ON refs TO author, editor;
                 CREATE POLICY insert_refs ON refs FOR INSERT TO author, editor
                   WITH CHECK (resource_id IN (SELECT granted()));"
            ),
        );
        let named: Vec<&str> = ["'author'", "'editor'"]
            .into_iter()
            .filter(|role| found.iter().any(|(_, _, message)| message.contains(role)))
            .collect();
        assert_eq!(
            named, expected,
            "author {author}, editor {editor}, owner {owner}"
        );
    }
}

/// Objects of every finding on a key into documents drawn from the pages of
/// organizations whose one label the caller reads. A document reaches a step
/// whose own `previous` key holds the columns `carried`, and a step with a
/// label has the label of its organization and kind.
fn labelled_documents(carried: &str, referenced: &str) -> Vec<String> {
    objects(&format!(
        "CREATE FUNCTION readable() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 1 $$;
         CREATE TABLE labels (id INT PRIMARY KEY, organization_id INT NOT NULL UNIQUE,
           kind INT NOT NULL, UNIQUE (id, organization_id, kind));
         CREATE TABLE steps (id INT PRIMARY KEY, organization_id INT NOT NULL,
           kind INT NOT NULL, label_id INT, previous_id INT NOT NULL,
           previous_label_id INT NOT NULL,
           UNIQUE (id, organization_id, kind), UNIQUE (id, organization_id, kind, label_id),
           FOREIGN KEY (previous_id, organization_id, kind{carried})
             REFERENCES steps (id, organization_id, kind{referenced}),
           FOREIGN KEY (label_id, organization_id, kind)
             REFERENCES labels (id, organization_id, kind));
         CREATE TABLE flows (id INT PRIMARY KEY, organization_id INT NOT NULL,
           kind INT NOT NULL, step_id INT NOT NULL, UNIQUE (id, organization_id, kind),
           FOREIGN KEY (step_id, organization_id, kind)
             REFERENCES steps (id, organization_id, kind));
         CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
           kind INT NOT NULL, flow_id INT NOT NULL, UNIQUE (id, organization_id),
           FOREIGN KEY (flow_id, organization_id, kind)
             REFERENCES flows (id, organization_id, kind));
         ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON documents TO app;
         CREATE POLICY read_documents ON documents FOR SELECT TO app
           USING (kind IN (SELECT readable()));
         CREATE TABLE pages (id INT PRIMARY KEY, document_id INT NOT NULL,
           organization_id INT NOT NULL,
           FOREIGN KEY (document_id, organization_id)
             REFERENCES documents (id, organization_id));
         CREATE FUNCTION labelled() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT pages.document_id FROM pages
             JOIN labels ON labels.organization_id = pages.organization_id
             WHERE labels.kind IN (SELECT readable()) $$;
         CREATE TABLE refs (document_id INT CONSTRAINT refs_document REFERENCES documents (id));
         ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
         GRANT INSERT ON refs TO app;
         CREATE POLICY insert_refs ON refs FOR INSERT TO app
           WITH CHECK (document_id IN (SELECT labelled()));"
    ))
}

#[test]
fn a_row_reached_again_with_one_more_value_still_follows_its_keys() {
    assert_eq!(
        labelled_documents(", previous_label_id", ", label_id"),
        Vec::<String>::new()
    );
    // The previous step may have no label.
    assert_eq!(labelled_documents("", ""), ["refs.refs_document"]);
}

/// Objects of every finding on a key into templates each caller reads its
/// organizations' own of, drawn from the slots `filter` keeps. Each template
/// references eight templates of its organization.
fn slotted_templates(filter: &str) -> Vec<String> {
    let references = (0..8)
        .map(|index| {
            format!(
                ", version_{index} INT NOT NULL,
                 FOREIGN KEY (version_{index}, organization_id)
                   REFERENCES templates (id, organization_id)"
            )
        })
        .collect::<Vec<_>>()
        .concat();
    objects(&format!(
        "CREATE FUNCTION readable() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 1 $$;
         CREATE TABLE templates (id INT PRIMARY KEY, organization_id INT NOT NULL,
           UNIQUE (id, organization_id){references});
         ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON templates TO app;
         CREATE POLICY read_templates ON templates FOR SELECT TO app
           USING (organization_id IN (SELECT readable()));
         CREATE TABLE slots (id INT PRIMARY KEY, template_id INT NOT NULL,
           organization_id INT NOT NULL,
           FOREIGN KEY (template_id, organization_id)
             REFERENCES templates (id, organization_id));
         GRANT SELECT ON slots TO app;
         CREATE TABLE refs (template_id INT CONSTRAINT refs_template REFERENCES templates (id));
         ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
         GRANT INSERT ON refs TO app;
         CREATE POLICY insert_refs ON refs FOR INSERT TO app
           WITH CHECK (template_id IN (SELECT slots.template_id FROM slots {filter}));"
    ))
}

#[test]
fn a_key_into_a_table_referencing_itself_through_many_keys_is_judged() {
    assert_eq!(
        slotted_templates("WHERE slots.organization_id IN (SELECT readable())"),
        Vec::<String>::new()
    );
    assert_eq!(slotted_templates(""), ["refs.refs_template"]);
}

/// Objects of every finding on a key into templates each caller reads its
/// organizations' own of, those shared with it and those of its projects,
/// drawn from the rules `filter` keeps. A rule names its template and the
/// organization of that template, not its project.
fn ruled_templates(filter: &str) -> Vec<String> {
    objects(&format!(
        "CREATE FUNCTION readable() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 1 $$;
         CREATE FUNCTION shared() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 2 $$;
         CREATE FUNCTION joined() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 3 $$;
         CREATE TABLE templates (id INT PRIMARY KEY, organization_id INT NOT NULL,
           project_id INT NOT NULL, UNIQUE (id, organization_id));
         ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
         GRANT SELECT ON templates TO app;
         CREATE POLICY read_templates ON templates FOR SELECT TO app
           USING (organization_id IN (SELECT readable()) OR id IN (SELECT shared())
             OR project_id IN (SELECT joined()));
         CREATE TABLE rules (id INT PRIMARY KEY, template_id INT NOT NULL,
           organization_id INT NOT NULL,
           FOREIGN KEY (template_id, organization_id)
             REFERENCES templates (id, organization_id));
         GRANT SELECT ON rules TO app;
         CREATE TABLE refs (template_id INT CONSTRAINT refs_template REFERENCES templates (id));
         ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
         GRANT INSERT ON refs TO app;
         CREATE POLICY insert_refs ON refs FOR INSERT TO app
           WITH CHECK (template_id IN (SELECT rules.template_id FROM rules WHERE {filter}));"
    ))
}

#[test]
fn a_key_drawn_from_a_row_meeting_some_arms_of_a_read_policy_is_clean() {
    const READABLE: &str = "rules.organization_id IN (SELECT readable())";
    const SHARED: &str = "rules.template_id IN (SELECT shared())";
    for filter in [
        READABLE.to_owned(),
        SHARED.to_owned(),
        format!("{READABLE} OR {SHARED}"),
    ] {
        assert_eq!(ruled_templates(&filter), Vec::<String>::new(), "{filter}");
    }
    for filter in [
        "true".to_owned(),
        format!("{READABLE} OR rules.id IN (SELECT shared())"),
        format!("{READABLE} OR rules.template_id IN (SELECT joined())"),
    ] {
        assert_eq!(ruled_templates(&filter), ["refs.refs_template"], "{filter}");
    }
}

/// Objects of every finding on templates keyed into resources nobody reads,
/// inserted under `check` and `extra`, with `caller_ns()` declared a
/// principal accessor and each of `edits` replaced in the schema.
fn live_templates(check: &str, extra: &str, edits: &[(&str, &str)]) -> Vec<String> {
    let mut sql = format!(
        "CREATE ROLE app;
         CREATE FUNCTION caller_ns() RETURNS INT LANGUAGE sql STABLE AS $$ SELECT 1 $$;
         CREATE TABLE resources (ns INT, id INT, parent_id INT, PRIMARY KEY (ns, id),
           UNIQUE (ns, id, parent_id));
         ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
         CREATE POLICY resources_none ON resources FOR SELECT TO app USING (false);
         CREATE TABLE templates (ns INT, id INT, live_ns INT, live_id INT, project_id INT,
           PRIMARY KEY (ns, id),
           CONSTRAINT templates_live FOREIGN KEY (live_ns, live_id, project_id)
             REFERENCES resources (ns, id, parent_id));
         ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
         CREATE POLICY templates_insert ON templates FOR INSERT TO app WITH CHECK ({check});
         GRANT INSERT ON templates TO app;
         {extra}"
    );
    for (from, to) in edits {
        assert!(sql.contains(from), "{from}");
        sql = sql.replace(from, to);
    }
    objects_under(
        Deployment::default()
            .with_app_role("app")
            .with_principal_accessor("caller_ns()")
            .unwrap(),
        &sql,
    )
}

#[test]
fn a_key_the_check_equates_with_a_pinned_column_matches_only_the_writers_rows() {
    for check in [
        "ns = (SELECT caller_ns()) AND (live_ns, live_id) = (ns, id)",
        "ns = (SELECT caller_ns()) AND live_ns = ns AND live_id = id",
        "ns = live_ns AND ns = (SELECT caller_ns())",
        "ns = (SELECT caller_ns()) AND project_id = ns AND live_ns = project_id",
        "ns = (SELECT caller_ns()) AND ((live_ns, live_id) = (ns, id)
           OR (live_ns, live_id, project_id) IN (SELECT r.ns, r.id, r.parent_id FROM resources r))",
        "ns = (SELECT caller_ns()) AND (id > 0 OR project_id > 0)
           AND ((live_ns = ns AND live_id = id)
             OR (live_ns, live_id, project_id) IN (SELECT r.ns, r.id, r.parent_id FROM resources r))",
    ] {
        assert_eq!(
            live_templates(check, "", &[]),
            Vec::<String>::new(),
            "{check}"
        );
    }
    assert_eq!(
        live_templates(
            "(live_ns, live_id) = (ns, id)",
            "CREATE POLICY templates_pinned ON templates AS RESTRICTIVE FOR INSERT TO app
               WITH CHECK (ns = (SELECT caller_ns()));",
            &[]
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_key_no_equality_ties_to_the_pinned_column_is_reported() {
    const OWN_RESOURCES: &str = "GRANT INSERT ON resources TO app;
        CREATE POLICY resources_insert ON resources FOR INSERT TO app
          WITH CHECK (ns = (SELECT caller_ns()));";
    assert_eq!(
        live_templates(
            "ns = (SELECT caller_ns()) AND (live_ns, live_id) = (ns, id)",
            OWN_RESOURCES,
            &[]
        ),
        Vec::<String>::new()
    );
    for check in [
        "ns = (SELECT caller_ns()) AND live_id = id",
        "ns = (SELECT caller_ns()) AND (live_id, project_id) = (ns, id)",
        "ns = (SELECT caller_ns()) AND live_ns = project_id",
        "ns = (SELECT caller_ns()) AND live_ns >= ns",
        "ns > 0 AND (live_ns, live_id) = (ns, id)",
        "ns = (SELECT caller_ns()) AND ((live_ns, live_id) = (ns, id) OR live_id = id)",
        "(ns = (SELECT caller_ns()) AND live_id = id) OR (live_ns, live_id) = (ns, id)",
    ] {
        assert_eq!(
            live_templates(check, OWN_RESOURCES, &[]),
            ["templates.templates_live"],
            "{check}"
        );
    }
    // Two BIGINT values may equal one DOUBLE PRECISION value.
    assert_eq!(
        live_templates(
            "ns = (SELECT caller_ns()) AND live_ns = ns",
            OWN_RESOURCES,
            &[
                ("RETURNS INT", "RETURNS BIGINT"),
                ("resources (ns INT", "resources (ns BIGINT"),
                ("live_ns INT", "live_ns BIGINT"),
                ("templates (ns INT", "templates (ns DOUBLE PRECISION"),
            ]
        ),
        ["templates.templates_live"]
    );
}

/// Objects of every finding on reads naming a template through the rule
/// `filter` keeps, whose organization the rule's own key gives the template.
/// The writer's organizations lie within the reader's, and the templates and
/// rules the writer holds outright are declared readable.
fn rule_reads(filter: &str) -> Vec<String> {
    objects_under(
        Deployment::default()
            .with_app_role("app")
            .with_set_within("org_kinds('writer')", "org_kinds('reader')")
            .unwrap()
            .with_readable_rows(
                "public",
                "templates",
                "(ns, id) IN (SELECT * FROM residual('writer'))",
            )
            .unwrap()
            .with_readable_rows(
                "public",
                "rules",
                "(tpl_ns, tpl_id) IN (SELECT * FROM residual('writer'))",
            )
            .unwrap(),
        &format!(
            "CREATE ROLE app;
             CREATE FUNCTION org_kinds(role TEXT) RETURNS TABLE (org INT, kind TEXT)
               LANGUAGE sql STABLE AS $$ SELECT 1, 'ownable' $$;
             CREATE FUNCTION residual(role TEXT) RETURNS TABLE (ns INT, id INT)
               LANGUAGE sql STABLE AS $$ SELECT 1, 1 $$;
             CREATE TABLE templates (ns INT, id INT, org INT NOT NULL,
               PRIMARY KEY (ns, id), UNIQUE (ns, id, org));
             ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
             CREATE POLICY templates_select ON templates FOR SELECT TO app
               USING ((org, 'ownable') IN (SELECT * FROM org_kinds('reader'))
                 OR (ns, id) IN (SELECT * FROM residual('reader')));
             CREATE TABLE rules (tpl_ns INT, tpl_id INT, ns INT, id INT, org INT NOT NULL,
               PRIMARY KEY (tpl_ns, tpl_id, ns, id), UNIQUE (tpl_ns, tpl_id, ns, id, org),
               FOREIGN KEY (tpl_ns, tpl_id, org) REFERENCES templates (ns, id, org));
             ALTER TABLE rules ENABLE ROW LEVEL SECURITY;
             CREATE POLICY rules_select ON rules FOR SELECT TO app
               USING ((org, 'ownable') IN (SELECT * FROM org_kinds('reader'))
                 OR (tpl_ns, tpl_id) IN (SELECT * FROM residual('reader')));
             GRANT SELECT ON templates, rules TO app;
             CREATE TABLE reads (tpl_ns INT, tpl_id INT, ns INT, id INT, rule_ns INT,
               rule_id INT, org INT NOT NULL, PRIMARY KEY (tpl_ns, tpl_id, ns, id),
               CONSTRAINT reads_template FOREIGN KEY (tpl_ns, tpl_id, org)
                 REFERENCES templates (ns, id, org),
               CONSTRAINT reads_rule FOREIGN KEY (tpl_ns, tpl_id, rule_ns, rule_id, org)
                 REFERENCES rules (tpl_ns, tpl_id, ns, id, org));
             ALTER TABLE reads ENABLE ROW LEVEL SECURITY;
             GRANT INSERT ON reads TO app;
             CREATE POLICY reads_insert ON reads FOR INSERT TO app
               WITH CHECK ((tpl_ns, tpl_id, rule_ns, rule_id) IN (
                 SELECT rule.tpl_ns, rule.tpl_id, rule.ns, rule.id FROM rules rule
                 WHERE {filter}));"
        ),
    )
}

#[test]
fn a_key_drawn_from_a_row_meeting_a_policy_arm_or_a_declared_condition_is_clean() {
    const OWNED: &str = "(rule.org, 'ownable') IN (SELECT * FROM org_kinds('writer'))";
    const HELD: &str = "(rule.tpl_ns, rule.tpl_id) IN (SELECT * FROM residual('writer'))";
    for filter in [
        OWNED.to_owned(),
        HELD.to_owned(),
        format!("{OWNED} OR {HELD}"),
        format!("{HELD} OR {OWNED}"),
    ] {
        assert_eq!(rule_reads(&filter), Vec::<String>::new(), "{filter}");
    }
    for other in [
        "(rule.ns, rule.id) IN (SELECT * FROM residual('writer'))",
        "(rule.tpl_ns, rule.tpl_id) IN (SELECT * FROM residual('owner'))",
        "(rule.org, 'ownable') IN (SELECT * FROM org_kinds('owner'))",
    ] {
        for arm in [OWNED, HELD] {
            let filter = format!("{arm} OR {other}");
            assert_eq!(rule_reads(&filter), ["reads.reads_template"], "{filter}");
        }
    }
}

/// Objects of every finding on a key into resources readable through a
/// visible grant, drawn from the grants a definer keeps under `filter`, with
/// grants visible under `policies` and to the writer's teams as declared.
fn granted_notes(policies: &[&str], filter: &str) -> Vec<String> {
    let policies = policies
        .iter()
        .enumerate()
        .map(|(index, using)| {
            format!("CREATE POLICY grants_{index} ON grants FOR SELECT TO app USING ({using});")
        })
        .collect::<Vec<_>>()
        .concat();
    objects_under(
        Deployment::default()
            .with_app_role("app")
            .with_readable_rows("public", "grants", "team = 7")
            .unwrap(),
        &format!(
            "CREATE ROLE app;
             CREATE TABLE resources (id INT PRIMARY KEY);
             CREATE TABLE grants (resource_id INT PRIMARY KEY, owner INT NOT NULL, team INT NOT NULL);
             ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
             {policies}
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             CREATE POLICY resources_select ON resources FOR SELECT TO app
               USING (id IN (SELECT resource_id FROM grants));
             GRANT SELECT ON resources, grants TO app;
             CREATE FUNCTION granted() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp
               AS $$ SELECT g.resource_id FROM public.grants g WHERE {filter} $$;
             CREATE TABLE notes (resource_id INT CONSTRAINT notes_resource REFERENCES resources (id));
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             GRANT INSERT ON notes TO app;
             CREATE POLICY notes_insert ON notes FOR INSERT TO app
               WITH CHECK (resource_id IN (SELECT granted()));"
        ),
    )
}

#[test]
fn a_key_drawn_from_a_row_each_arm_of_a_filter_shows_differently_is_clean() {
    const OWNERS: &[&str] = &["owner = 1", "owner = 2"];
    for (policies, filter) in [
        (OWNERS, "g.owner = 1"),
        (OWNERS, "g.team = 7"),
        (OWNERS, "g.owner = 1 OR g.owner = 2"),
        (OWNERS, "g.owner = 1 OR g.team = 7"),
    ] {
        assert_eq!(
            granted_notes(policies, filter),
            Vec::<String>::new(),
            "{filter}"
        );
    }
    for (policies, filter) in [
        (OWNERS, "g.owner = 1 OR g.owner = 3"),
        (OWNERS, "g.owner = 1 OR g.team = 8"),
        (&[], "g.team = 7"),
    ] {
        assert_eq!(
            granted_notes(policies, filter),
            ["notes.notes_resource"],
            "{filter}"
        );
    }
}

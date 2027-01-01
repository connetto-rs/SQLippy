//! Unique keys that tell a client role whether a row it cannot read exists,
//! observed through the public constrainer API.

use std::fmt::Write;

use crate::common::{
    GRANTED_RESOURCES, KINDED_SOURCE, MATCHING_RESOURCE, MATERIALIZED_SOURCE, chained_items,
    edited, itemized_granted_resources, joined_resources, kinded_source_excluding,
    kinded_source_leaving_open, materialized_source_keeping, materialized_source_left_open,
    materialized_source_reading, organization_grants, organization_principal, organizations_item,
    resource_check,
};
use crate::rule_findings::findings;
use sqlippy::prelude::*;

/// Object and message of every finding on `sql`.
fn reported(sql: &str) -> Vec<(String, String)> {
    reported_under(Deployment::default(), sql)
}

/// Object and message of every finding on `sql` under `deployment`, with
/// `app` an app role.
fn reported_under(deployment: Deployment, sql: &str) -> Vec<(String, String)> {
    let mut constrainer: GenericConstrainer<ParserDB> = UniqueKeyExistenceOracle::default().into();
    constrainer.set_deployment(deployment.with_app_role("app"));
    findings(
        &constrainer,
        "unique_key_existence_oracle",
        &format!("CREATE ROLE app; {sql}"),
    )
    .into_iter()
    .map(|(_, object, message)| (object, message))
    .collect()
}

/// Objects of every finding on `sql`.
fn objects(sql: &str) -> Vec<String> {
    objects_under(Deployment::default(), sql)
}

/// Objects of every finding on `sql` under `deployment`.
fn objects_under(deployment: Deployment, sql: &str) -> Vec<String> {
    reported_under(deployment, sql)
        .into_iter()
        .map(|(object, _)| object)
        .collect()
}

const NOTES: &str = "CREATE TABLE notes (id INT CONSTRAINT notes_pkey PRIMARY KEY, body TEXT,
        slug TEXT DEFAULT 'x', CONSTRAINT notes_slug UNIQUE (slug));
    ALTER TABLE notes ENABLE ROW LEVEL SECURITY;";

#[test]
fn a_key_the_writer_inserts_over_rows_it_cannot_read_is_reported() {
    let findings = reported(&format!(
        "{NOTES} CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK (true);
         GRANT INSERT (id, body), SELECT ON notes TO app;"
    ));
    assert_eq!(findings.len(), 1, "{findings:?}");
    let (object, message) = &findings[0];
    assert_eq!(object, "notes.notes_pkey");
    assert!(message.contains("'app'"), "{message}");
    assert!(message.contains("INSERT"), "{message}");
}

#[test]
fn an_insert_only_table_hides_every_row() {
    assert_eq!(
        objects(
            "CREATE TABLE events (id INT CONSTRAINT events_pkey PRIMARY KEY);
             GRANT INSERT ON events TO app;"
        ),
        ["events.events_pkey"]
    );
    assert_eq!(
        objects(
            "CREATE TABLE events (id INT CONSTRAINT events_pkey PRIMARY KEY);
             GRANT INSERT, SELECT ON events TO app;"
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        objects(
            "CREATE TABLE events (id INT CONSTRAINT events_pkey PRIMARY KEY, body TEXT);
             GRANT INSERT, SELECT (body) ON events TO app;"
        ),
        ["events.events_pkey"]
    );
}

#[test]
fn a_key_the_writer_cannot_choose_is_clean() {
    assert_eq!(
        objects(&format!(
            "{NOTES} CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK (true);
             GRANT INSERT (body) ON notes TO app;"
        )),
        Vec::<String>::new()
    );
    assert_eq!(
        objects(&format!(
            "{NOTES} GRANT INSERT ON notes TO app;
             CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK (false);"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn updating_a_key_column_reaches_the_key() {
    assert_eq!(
        objects(&format!(
            "{NOTES} CREATE POLICY notes_update ON notes FOR UPDATE TO app USING (true);
             GRANT UPDATE (slug) ON notes TO app;"
        )),
        ["notes.notes_slug"]
    );
}

#[test]
fn a_key_confined_to_rows_the_writer_reads_is_clean() {
    for (check, expected) in [
        ("id IN (SELECT readable())", vec![]),
        ("id IN (SELECT readable()) OR id IS NULL", vec![]),
        ("id > 0", vec!["notes.notes_pkey"]),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE FUNCTION readable() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ SELECT 1 $$;
                 {NOTES}
                 CREATE POLICY notes_read ON notes FOR SELECT TO app USING (id IN (SELECT readable()));
                 CREATE POLICY notes_write ON notes FOR INSERT TO app WITH CHECK ({check});
                 GRANT INSERT (id, body), SELECT ON notes TO app;"
            )),
            expected,
            "{check}"
        );
    }
}

#[test]
fn a_key_confined_to_rows_a_read_policy_the_writer_cannot_evaluate_admits_is_reported() {
    for (granted, expected) in [
        ("GRANT SELECT ON secrets TO app;", vec![]),
        ("", vec!["notes.notes_pkey"]),
    ] {
        assert_eq!(
            objects(&format!(
                "CREATE FUNCTION readable() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ SELECT 1 $$;
                 CREATE TABLE secrets (id INT);
                 {NOTES}
                 CREATE POLICY notes_read ON notes FOR SELECT TO app USING (id IN (SELECT readable()));
                 CREATE POLICY notes_secret ON notes FOR SELECT TO app
                   USING (EXISTS (SELECT 1 FROM secrets secret WHERE secret.id = notes.id));
                 CREATE POLICY notes_write ON notes FOR INSERT TO app
                   WITH CHECK (id IN (SELECT readable()));
                 GRANT INSERT (id, body), SELECT ON notes TO app;
                 {granted}"
            )),
            expected,
            "{granted}"
        );
    }
}

#[test]
fn a_null_key_a_unique_key_compares_reaches_the_key() {
    for (nulls, expected) in [("", vec![]), ("NULLS NOT DISTINCT", vec!["tags.tags_slug"])] {
        assert_eq!(
            objects(&format!(
                "CREATE FUNCTION readable() RETURNS SETOF TEXT LANGUAGE sql STABLE AS $$ SELECT 'a' $$;
                 CREATE TABLE tags (slug TEXT, CONSTRAINT tags_slug UNIQUE {nulls} (slug));
                 ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY tags_read ON tags FOR SELECT TO app USING (slug IN (SELECT readable()));
                 CREATE POLICY tags_write ON tags FOR INSERT TO app
                   WITH CHECK (slug IN (SELECT readable()) OR slug IS NULL);
                 GRANT INSERT, SELECT ON tags TO app;"
            )),
            expected,
            "{nulls}"
        );
    }
}

/// A `grants` table whose rows `app` reads under `read` and inserts under
/// `check`, beside helpers projecting the resources a caller may share.
fn grants(read: &str, check: &str) -> String {
    format!(
        "CREATE TABLE resources (id INT PRIMARY KEY, owner_id INT NOT NULL);
         CREATE FUNCTION sharable_grants() RETURNS TABLE (resource_id INT, role TEXT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT resource.id, 'writer'::text
           FROM resources resource WHERE resource.owner_id = current_setting('app.user_id')::int $$;
         CREATE FUNCTION other_grants() RETURNS TABLE (resource_id INT, role TEXT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT resource.id, 'reader'::text
           FROM resources resource $$;
         CREATE FUNCTION sharable_resources() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT share.resource_id FROM sharable_grants() share $$;
         CREATE FUNCTION shared_by(owner INT) RETURNS SETOF INT LANGUAGE sql STABLE STRICT
           SECURITY DEFINER AS $$ SELECT share.resource_id FROM sharable_grants() share $$;
         CREATE TABLE grants (resource_id INT, grantee_id INT, role TEXT,
           PRIMARY KEY (resource_id, grantee_id));
         ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
         CREATE POLICY grants_read ON grants FOR SELECT TO app USING ({read});
         CREATE POLICY grants_write ON grants FOR INSERT TO app WITH CHECK ({check});
         GRANT SELECT, INSERT ON grants TO app;"
    )
}

const SHARED: &str = "resource_id IN (SELECT share.resource_id FROM sharable_grants() share)";
const OTHER: &str = "resource_id IN (SELECT share.resource_id FROM other_grants() share)";
const RESOURCES: &str = "resource_id IN (SELECT sharable_resources())";

#[test]
fn a_key_drawn_from_the_projected_helper_column_it_is_read_through_is_clean() {
    let pair = "(resource_id, role) IN (SELECT share.resource_id, share.role FROM sharable_grants() share)";
    for (read, check) in [
        (SHARED, SHARED),
        (RESOURCES, pair),
        (SHARED, RESOURCES),
        (RESOURCES, SHARED),
        (RESOURCES, RESOURCES),
    ] {
        assert_eq!(
            objects(&grants(read, check)),
            Vec::<String>::new(),
            "{read} / {check}"
        );
    }
}

const INVITATIONS: &str = "CREATE TABLE invitations (id INT PRIMARY KEY, email TEXT NOT NULL,
        accepted BOOLEAN NOT NULL DEFAULT false, accepted_by INT);
    CREATE TABLE memberships (user_id INT PRIMARY KEY, nickname INT,
        invitation_id INT CONSTRAINT memberships_invitation UNIQUE REFERENCES invitations (id));
    CREATE FUNCTION pending() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER AS $$
      SELECT id FROM invitations WHERE email = current_setting('app.email') AND NOT accepted
    $$;
    CREATE FUNCTION accept_invitation() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
    BEGIN
      UPDATE invitations SET accepted = true WHERE id = NEW.invitation_id;
      RETURN NULL;
    END $$;
    CREATE TRIGGER memberships_accept AFTER INSERT ON memberships
      FOR EACH ROW EXECUTE FUNCTION accept_invitation();
    ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
    CREATE POLICY memberships_read ON memberships FOR SELECT TO app
      USING (user_id = current_setting('app.user_id')::int);
    CREATE POLICY memberships_write ON memberships FOR INSERT TO app
      WITH CHECK (user_id = current_setting('app.user_id')::int AND invitation_id IN (SELECT pending()));
    GRANT SELECT, INSERT ON memberships TO app;";

/// Whether the invitation key of `INVITATIONS`, with each `(from, to)`
/// replacement applied once, is reported.
fn reports_invitation_key<To: AsRef<str>>(edits: &[(&str, To)]) -> bool {
    let mut sql = INVITATIONS.to_owned();
    for (from, to) in edits {
        assert!(sql.contains(from), "{from}");
        sql = sql.replacen(from, to.as_ref(), 1);
    }
    objects(&sql).contains(&"memberships.memberships_invitation".to_owned())
}

const RENAMING: (&str, &str) = (
    "GRANT SELECT, INSERT ON memberships TO app",
    "CREATE POLICY memberships_rename ON memberships FOR UPDATE TO app
       USING (true) WITH CHECK (invitation_id IN (SELECT pending()));
     GRANT SELECT, INSERT, UPDATE (invitation_id) ON memberships TO app",
);

const RE_CREATING: (&str, &str) = (
    "GRANT SELECT, INSERT ON memberships",
    "GRANT DELETE, INSERT ON invitations TO app; GRANT SELECT, INSERT ON memberships",
);

#[test]
fn a_key_a_trigger_takes_out_of_the_checked_set_is_clean() {
    for edits in [
        &[][..],
        &[(
            "invitation_id IN (SELECT pending())",
            "invitation_id IN (SELECT pending_id FROM pending() AS pending_id)",
        )],
        &[
            ("AND NOT accepted", "AND accepted_by IS NULL"),
            ("SET accepted = true", "SET accepted_by = NEW.user_id"),
            (
                "FOR EACH ROW EXECUTE",
                "FOR EACH ROW WHEN (NEW.invitation_id IS NOT NULL) EXECUTE",
            ),
            (
                "invitation_id IN (SELECT pending())",
                "(invitation_id IS NULL OR invitation_id = ANY (ARRAY(SELECT pending())))",
            ),
        ],
        &[
            (
                "REFERENCES invitations (id)",
                "REFERENCES invitations (id) ON DELETE RESTRICT",
            ),
            RE_CREATING,
        ],
        &[
            (
                "AFTER INSERT ON memberships",
                "AFTER INSERT OR UPDATE OF invitation_id ON memberships",
            ),
            RENAMING,
        ],
        &[(
            "WHERE id = NEW.invitation_id",
            "WHERE invitations.id = NEW.invitation_id",
        )],
        &[
            (
                "CREATE FUNCTION accept_invitation",
                "CREATE TABLE audit (id INT); CREATE FUNCTION accept_invitation",
            ),
            (
                "RETURN NULL;",
                "INSERT INTO audit VALUES (NEW.user_id); RETURN NULL;",
            ),
        ],
        &[(
            "CREATE TRIGGER memberships_accept",
            "CREATE FUNCTION stamp() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
             CREATE TRIGGER invitations_stamp BEFORE INSERT ON invitations FOR EACH ROW EXECUTE FUNCTION stamp();
             CREATE TRIGGER memberships_accept",
        )],
        &[(
            "GRANT SELECT, INSERT ON memberships",
            "GRANT INSERT ON invitations TO app; GRANT SELECT, INSERT ON memberships",
        )],
        &[(
            "RETURN NULL;",
            "UPDATE memberships SET nickname = 1 WHERE user_id = NEW.user_id; RETURN NULL;",
        )],
        &[("SET accepted = true", "SET accepted = true, email = email")],
        &[(
            "AND NOT accepted",
            "AND accepted IN (SELECT false UNION SELECT true) AND NOT accepted",
        )],
        &[(
            "BEGIN",
            "BEGIN IF NEW.user_id > 0 THEN
               UPDATE invitations SET accepted = true WHERE id = NEW.invitation_id; RETURN NULL;
             END IF;",
        )],
        &[("UPDATE invitations SET", "UPDATE ONLY invitations SET")],
    ] {
        assert!(!reports_invitation_key(edits), "{edits:?}");
    }
}

/// The trigger's `UPDATE` with `WHERE id = NEW.invitation_id` replaced by `selection`.
fn keyed(selection: &str) -> (&'static str, String) {
    ("WHERE id = NEW.invitation_id", format!("WHERE {selection}"))
}

#[test]
fn a_key_an_update_guarded_by_its_own_filter_consumes_is_clean() {
    let pending_by = ("AND NOT accepted", "AND accepted_by IS NULL".to_owned());
    let stamping = (
        "SET accepted = true",
        "SET accepted_by = NEW.user_id".to_owned(),
    );
    let update = "UPDATE invitations SET accepted = true WHERE id = NEW.invitation_id;";
    for edits in [
        vec![keyed("id = NEW.invitation_id AND NOT accepted")],
        vec![keyed("NOT accepted AND invitations.id = NEW.invitation_id")],
        vec![keyed("(id, accepted) = (NEW.invitation_id, false)")],
        vec![
            pending_by.clone(),
            stamping,
            keyed("id = NEW.invitation_id AND accepted_by IS NULL"),
        ],
        vec![(
            update,
            format!("IF NEW.invitation_id IS NOT NULL THEN {update} END IF;"),
        )],
        vec![(
            update,
            format!("IF (NEW.invitation_id IS NOT NULL) THEN {update} END IF;"),
        )],
        vec![(
            update,
            format!("IF NEW.invitation_id IS NULL THEN RETURN NULL; END IF; {update}"),
        )],
        vec![
            (
                "accepted_by INT);",
                "accepted_by INT, accepted_at TIMESTAMPTZ);".to_owned(),
            ),
            ("AND NOT accepted", "AND accepted_at IS NULL".to_owned()),
            ("SET accepted = true", "SET accepted_at = now()".to_owned()),
        ],
        vec![
            pending_by,
            (
                "SET accepted = true",
                "SET accepted_by = current_setting('app.user_id')::int".to_owned(),
            ),
        ],
    ] {
        assert!(!reports_invitation_key(&edits), "{edits:?}");
    }
}

#[test]
fn a_key_an_update_skips_while_the_check_admits_it_is_reported() {
    let update = "UPDATE invitations SET accepted = true WHERE id = NEW.invitation_id;";
    for edits in [
        vec![keyed("id = NEW.invitation_id AND email = 'x@y'")],
        vec![
            (
                "SET accepted = true",
                "SET accepted = true, accepted_by = NEW.user_id".to_owned(),
            ),
            keyed("id = NEW.invitation_id AND accepted_by = 5"),
        ],
        vec![(
            update,
            format!("IF NEW.invitation_id IS NULL THEN {update} END IF;"),
        )],
        vec![(
            update,
            format!("IF NEW.nickname IS NULL THEN RETURN NULL; END IF; {update}"),
        )],
        vec![(
            update,
            format!("IF NEW.nickname IS NOT NULL THEN {update} END IF;"),
        )],
        vec![
            ("AND NOT accepted", "AND accepted_by IS NULL".to_owned()),
            (
                "SET accepted = true",
                "SET accepted_by = NULLIF(current_setting('app.user_id')::int, NEW.user_id)"
                    .to_owned(),
            ),
        ],
    ] {
        assert!(reports_invitation_key(&edits), "{edits:?}");
    }
}

#[test]
fn a_key_drawn_from_another_set_than_the_readable_one_is_reported() {
    for (read, check) in [
        (SHARED, OTHER),
        (OTHER, RESOURCES),
        (
            "resource_id IN (SELECT share.resource_id FROM sharable_grants() share WHERE share.role = 'reader')",
            SHARED,
        ),
        ("resource_id IN (SELECT shared_by(NULL))", SHARED),
    ] {
        assert_eq!(
            objects(&grants(read, check)),
            vec!["grants.grants_pkey"],
            "{read} / {check}"
        );
    }
}

#[test]
fn a_projected_helper_column_is_declared_within_a_set_as_a_field_of_the_call() {
    let deployment = Deployment::default()
        .with_set_within("(other_grants()).resource_id", "sharable_resources()")
        .unwrap();
    assert_eq!(
        objects_under(deployment, &grants(RESOURCES, OTHER)),
        Vec::<String>::new()
    );
}

/// A `grants` table keyed by the namespace and id of a resource, whose rows
/// `app` reads under `read` and inserts under `check`, beside helpers
/// drawing the resources a caller may share from the rows of `owned()` and
/// `delegated()`.
fn namespaced_grants(read: &str, check: &str) -> String {
    format!(
        "CREATE TABLE resources (namespace_id INT, id INT, owner_id INT NOT NULL,
           delegate_id INT, PRIMARY KEY (namespace_id, id));
         CREATE FUNCTION owned() RETURNS TABLE (namespace_id INT, id INT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT resource.namespace_id, resource.id
           FROM resources resource WHERE resource.owner_id = current_setting('app.user_id')::int $$;
         CREATE FUNCTION delegated() RETURNS TABLE (namespace_id INT, id INT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT resource.namespace_id, resource.id
           FROM resources resource WHERE resource.delegate_id = current_setting('app.user_id')::int $$;
         CREATE FUNCTION sharable_grants()
           RETURNS TABLE (resource_namespace_id INT, resource_id INT, role TEXT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$
           SELECT resource.namespace_id, resource.id, allowed.role FROM owned() resource
             CROSS JOIN unnest(ARRAY['reader', 'writer']) allowed(role)
           UNION SELECT resource.namespace_id, resource.id, 'reader' FROM delegated() resource $$;
         CREATE FUNCTION sharable_resources() RETURNS TABLE (namespace_id INT, id INT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$
           SELECT resource.namespace_id, resource.id FROM owned() resource
           UNION SELECT resource.namespace_id, resource.id FROM delegated() resource $$;
         CREATE FUNCTION granted_resources() RETURNS TABLE (namespace_id INT, id INT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$
           SELECT share.resource_namespace_id, share.resource_id FROM sharable_grants() share $$;
         CREATE FUNCTION crossed_grants()
           RETURNS TABLE (resource_namespace_id INT, resource_id INT, role TEXT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$
           SELECT namespace.namespace_id, resource.id, 'reader' FROM owned() namespace
             CROSS JOIN owned() resource $$;
         CREATE FUNCTION regranted()
           RETURNS TABLE (resource_namespace_id INT, resource_id INT, role TEXT)
           LANGUAGE sql STABLE SECURITY DEFINER AS $$
           SELECT share.resource_namespace_id, resource.id, share.role FROM sharable_grants() share
             CROSS JOIN delegated() resource $$;
         CREATE TABLE grants (resource_namespace_id INT, resource_id INT, grantee_id INT,
           role TEXT, PRIMARY KEY (resource_namespace_id, resource_id, grantee_id));
         ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
         CREATE POLICY grants_read ON grants FOR SELECT TO app USING ({read});
         CREATE POLICY grants_write ON grants FOR INSERT TO app WITH CHECK ({check});
         GRANT SELECT, INSERT ON grants TO app;"
    )
}

const SHARABLE_PAIR: &str =
    "(resource_namespace_id, resource_id, role) IN (SELECT * FROM sharable_grants())";

#[test]
fn a_key_pair_drawn_from_one_row_the_read_policy_projects_is_clean() {
    for read in [
        "(resource_namespace_id, resource_id) IN (SELECT share.resource_namespace_id, share.resource_id FROM sharable_grants() share)",
        "(resource_namespace_id, resource_id) IN (SELECT * FROM sharable_resources())",
        "(resource_namespace_id, resource_id) IN (SELECT * FROM granted_resources())",
    ] {
        assert_eq!(
            objects(&namespaced_grants(read, SHARABLE_PAIR)),
            Vec::<String>::new(),
            "{read}"
        );
    }
}

#[test]
fn a_key_pair_the_read_policy_does_not_project_together_is_reported() {
    let shared = "(resource_namespace_id, resource_id) IN (SELECT * FROM sharable_resources())";
    let owned = "(resource_namespace_id, resource_id) IN (SELECT * FROM owned())";
    for (read, check) in [
        (shared, "true"),
        (
            "(resource_namespace_id, resource_id) IN (SELECT share.resource_id, share.resource_namespace_id FROM sharable_grants() share)",
            SHARABLE_PAIR,
        ),
        (owned, SHARABLE_PAIR),
        (
            owned,
            "(resource_namespace_id, resource_id, role) IN (SELECT * FROM crossed_grants())",
        ),
        (
            shared,
            "(resource_namespace_id, resource_id, role) IN (SELECT * FROM regranted())",
        ),
        (
            "(resource_namespace_id, grantee_id) IN (SELECT * FROM sharable_resources())",
            SHARABLE_PAIR,
        ),
    ] {
        assert_eq!(
            objects(&namespaced_grants(read, check)),
            vec!["grants.grants_pkey"],
            "{read} / {check}"
        );
    }
}

/// Endpoints keyed by an app, whose rows `app` reads where its organization
/// is among the rows `read` yields and inserts where it is among the rows
/// `check` yields, each a subquery over `organizations_with('admin')`.
fn app_wake_endpoints(read: &str, check: &str) -> String {
    format!(
        "CREATE TABLE organizations (namespace_id uuid NOT NULL, id uuid NOT NULL,
           PRIMARY KEY (namespace_id, id));
         CREATE TABLE memberships (organization_namespace_id uuid NOT NULL,
           organization_id uuid NOT NULL, user_id text NOT NULL, role text NOT NULL,
           PRIMARY KEY (organization_namespace_id, organization_id, user_id),
           FOREIGN KEY (organization_namespace_id, organization_id)
             REFERENCES organizations (namespace_id, id));
         CREATE FUNCTION organizations_with(wanted text) RETURNS TABLE (namespace_id uuid, id uuid)
           LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
           SELECT membership.organization_namespace_id, membership.organization_id
           FROM public.memberships membership
           WHERE membership.user_id = current_setting('app.user_id', true) AND membership.role = wanted
         $$;
         CREATE TABLE apps (namespace_id uuid NOT NULL, id uuid NOT NULL,
           organization_namespace_id uuid NOT NULL, organization_id uuid NOT NULL,
           PRIMARY KEY (namespace_id, id),
           UNIQUE (organization_namespace_id, organization_id, namespace_id, id),
           FOREIGN KEY (organization_namespace_id, organization_id)
             REFERENCES organizations (namespace_id, id));
         GRANT SELECT ON apps TO app;
         CREATE TABLE app_wake_endpoints (app_namespace_id uuid NOT NULL, app_id uuid NOT NULL,
           organization_namespace_id uuid NOT NULL, organization_id uuid NOT NULL,
           wake_url text NOT NULL, PRIMARY KEY (app_namespace_id, app_id),
           FOREIGN KEY (organization_namespace_id, organization_id, app_namespace_id, app_id)
             REFERENCES apps (organization_namespace_id, organization_id, namespace_id, id)
             ON DELETE CASCADE);
         ALTER TABLE app_wake_endpoints ENABLE ROW LEVEL SECURITY;
         GRANT SELECT, INSERT ON app_wake_endpoints TO app;
         CREATE POLICY readable ON app_wake_endpoints FOR SELECT TO app
           USING ((organization_namespace_id, organization_id) IN ({read}));
         CREATE POLICY writable ON app_wake_endpoints FOR INSERT TO app
           WITH CHECK ((organization_namespace_id, organization_id) IN ({check})
             AND (organization_namespace_id, organization_id, app_namespace_id, app_id)
               IN (SELECT organization_namespace_id, organization_id, namespace_id, id FROM apps));"
    )
}

#[test]
fn a_key_confined_by_every_helper_column_projected_by_name_is_clean() {
    let deployment = Deployment::default()
        .with_credential("current_setting('app.user_id', true)")
        .unwrap();
    for helper in [
        "SELECT * FROM organizations_with('admin')",
        "SELECT * FROM organizations_with('admin'::text)",
        "SELECT * FROM organizations_with('admin') organizations_with(namespace_id, id)",
        "SELECT namespace_id, id FROM organizations_with('admin')",
        "SELECT namespace_id, id FROM organizations_with('admin') organizations_with(namespace_id, id)",
        "SELECT organizations_with.namespace_id, organizations_with.id FROM organizations_with('admin') organizations_with(namespace_id, id)",
        "SELECT organizations_with.namespace_id, organizations_with.id FROM organizations_with('admin'::text) organizations_with(namespace_id, id)",
    ] {
        assert_eq!(
            objects_under(deployment.clone(), &app_wake_endpoints(helper, helper)),
            Vec::<String>::new(),
            "{helper}"
        );
    }
    assert_eq!(
        objects_under(
            deployment,
            &app_wake_endpoints(
                "SELECT * FROM organizations_with('admin')",
                "SELECT id, namespace_id FROM organizations_with('admin')"
            )
        ),
        ["app_wake_endpoints.app_wake_endpoints_pkey"]
    );
}

#[test]
fn a_key_drawn_from_the_seed_of_a_recursive_helper_it_is_read_through_is_clean() {
    let walked = "CREATE FUNCTION walked_resources() RETURNS SETOF INT LANGUAGE sql STABLE
        SECURITY DEFINER AS $$ WITH RECURSIVE walked (id) AS (
          SELECT share.resource_id FROM sharable_grants() share
          UNION SELECT resource.id FROM resources resource JOIN walked ON walked.id = resource.owner_id
        ) SELECT walked.id FROM walked $$;";
    let read = "resource_id IN (SELECT walked_resources())";
    for (read, check, expected) in [
        (read, SHARED, vec![]),
        (read, RESOURCES, vec![]),
        (read, OTHER, vec!["grants.grants_pkey"]),
        (
            SHARED,
            "resource_id IN (SELECT walked_resources())",
            vec!["grants.grants_pkey"],
        ),
    ] {
        let sql = grants(read, check).replacen(
            "CREATE TABLE grants",
            &format!("{walked} CREATE TABLE grants"),
            1,
        );
        assert_eq!(objects(&sql), expected, "{read} / {check}");
    }
}

#[test]
fn a_key_the_trigger_leaves_in_the_checked_set_is_reported() {
    for edits in [
        &[("SET accepted = true", "SET accepted = false")][..],
        &[("WHERE id = NEW.invitation_id", "WHERE id = NEW.user_id")],
        &[(
            "UPDATE invitations SET accepted = true WHERE id = NEW.invitation_id;",
            "IF NEW.user_id > 0 THEN UPDATE invitations SET accepted = true WHERE id = NEW.invitation_id; END IF;",
        )],
        &[(
            "RETURN NULL;",
            "UPDATE invitations SET accepted = false WHERE id = NEW.invitation_id; RETURN NULL;",
        )],
        &[(
            "FOR EACH ROW EXECUTE",
            "FOR EACH ROW WHEN (NEW.user_id > 0) EXECUTE",
        )],
        &[("AND NOT accepted", "")],
        &[
            ("AND NOT accepted", "AND accepted_by IS NULL"),
            ("SET accepted = true", "SET accepted_by = NEW.nickname"),
        ],
        &[(
            "GRANT SELECT, INSERT ON memberships",
            "GRANT UPDATE (accepted) ON invitations TO app; GRANT SELECT, INSERT ON memberships",
        )],
        &[RE_CREATING],
        &[RENAMING],
        &[(
            "ALTER TABLE memberships",
            "CREATE ROLE writer; ALTER FUNCTION accept_invitation() OWNER TO writer;
             GRANT SELECT, UPDATE (accepted) ON invitations TO writer;
             ALTER TABLE invitations ENABLE ROW LEVEL SECURITY; ALTER TABLE memberships",
        )],
        &[(
            "CREATE TRIGGER memberships_accept",
            "CREATE FUNCTION keep() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN RETURN OLD; END $$;
             CREATE TRIGGER invitations_keep BEFORE UPDATE ON invitations FOR EACH ROW EXECUTE FUNCTION keep();
             CREATE TRIGGER memberships_accept",
        )],
        &[(
            "SELECT id FROM invitations WHERE",
            "SELECT accepted_by FROM invitations WHERE",
        )],
        &[("AFTER INSERT ON memberships", "AFTER UPDATE ON memberships")],
        &[("WHERE id = NEW.invitation_id", "WHERE id = OLD.invitation_id")],
        &[
            ("nickname INT,", "nickname INT, id INT,"),
            (
                "WHERE id = NEW.invitation_id",
                "WHERE NEW.id = NEW.invitation_id",
            ),
        ],
        &[
            (
                "CREATE FUNCTION accept_invitation",
                "CREATE FUNCTION reopen(INT) RETURNS VOID LANGUAGE sql AS $$
                   UPDATE invitations SET accepted = false WHERE id = $1 $$;
                 CREATE FUNCTION accept_invitation",
            ),
            (
                "RETURN NULL;",
                "PERFORM reopen(NEW.invitation_id); RETURN NULL;",
            ),
        ],
        &[
            (
                "CREATE FUNCTION accept_invitation",
                "CREATE FUNCTION reopened(INT) RETURNS BOOLEAN LANGUAGE sql AS $$
                   UPDATE invitations SET accepted = false WHERE id = $1 RETURNING true $$;
                 CREATE FUNCTION accept_invitation",
            ),
            ("BEGIN", "DECLARE done BOOLEAN; BEGIN"),
            (
                "RETURN NULL;",
                "done := reopened(NEW.invitation_id); RETURN NULL;",
            ),
        ],
        &[(
            "RETURN NULL;",
            "EXECUTE 'UPDATE invitations SET accepted = false'; RETURN NULL;",
        )],
        &[
            ("REFERENCES invitations (id)", ""),
            (
                "GRANT SELECT, INSERT ON memberships",
                "GRANT TRUNCATE, INSERT ON invitations TO app; GRANT SELECT, INSERT ON memberships",
            ),
        ],
        &[
            ("id INT PRIMARY KEY, email", "id INT NOT NULL, email"),
            ("REFERENCES invitations (id)", ""),
            (
                "GRANT SELECT, INSERT ON memberships",
                "GRANT INSERT ON invitations TO app; GRANT SELECT, INSERT ON memberships",
            ),
        ],
    ] {
        assert!(reports_invitation_key(edits), "{edits:?}");
    }
}

#[test]
fn a_trigger_or_helper_the_rule_cannot_read_leaves_the_key_reported() {
    for edits in [
        &[(
            "CREATE TRIGGER memberships_accept AFTER INSERT ON memberships
      FOR EACH ROW EXECUTE FUNCTION accept_invitation()",
            "CREATE FUNCTION accept_native() RETURNS TRIGGER LANGUAGE c AS 'accept', 'accept';
             CREATE TRIGGER memberships_accept AFTER INSERT ON memberships
               FOR EACH ROW EXECUTE FUNCTION accept_native()",
        )][..],
        &[(
            "WHERE id = NEW.invitation_id",
            "WHERE id <> NEW.invitation_id",
        )],
        &[("SET accepted = true", "SET (accepted) = (false)")],
        &[(
            "WHERE id = NEW.invitation_id",
            "WHERE id = NEW.invitation_id + 1",
        )],
        &[("SET accepted = true", "SET accepted = (SELECT false)")],
        &[(
            "WHERE id = NEW.invitation_id",
            "WHERE invite_id = NEW.invitation_id",
        )],
        &[("SET accepted = true", "SET accepted = true, acceptd = true")],
        &[
            ("accepted_by INT);", "accepted_by INT, code INT);"),
            ("SELECT id FROM invitations", "SELECT code FROM invitations"),
            (
                "WHERE id = NEW.invitation_id",
                "WHERE code = NEW.invitation_id",
            ),
            RE_CREATING,
        ],
        &[
            (
                "LANGUAGE sql STABLE SECURITY DEFINER AS $$",
                "LANGUAGE plpgsql STABLE SECURITY DEFINER AS $$ BEGIN RETURN QUERY",
            ),
            ("AND NOT accepted", "AND NOT accepted; END"),
        ],
        &[("AND NOT accepted", "AND NOT accepted UNION SELECT 0")],
    ] {
        assert!(reports_invitation_key(edits), "{edits:?}");
    }
}

/// The trigger's `UPDATE` replaced by `PERFORM {call}` of the function
/// `{signature} ... AS $$ {body} $$`.
fn calling(signature: &str, body: &str, call: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "CREATE FUNCTION accept_invitation",
            format!(
                "CREATE FUNCTION {signature} AS $$ {body} $$; CREATE FUNCTION accept_invitation"
            ),
        ),
        (
            "UPDATE invitations SET accepted = true WHERE id = NEW.invitation_id;",
            format!("PERFORM {call};"),
        ),
    ]
}

/// The trigger's `UPDATE` replaced by `statement`, over invitations no
/// foreign key references.
fn removing(statement: &str) -> Vec<(&'static str, String)> {
    vec![
        ("REFERENCES invitations (id)", String::new()),
        (
            "UPDATE invitations SET accepted = true WHERE id = NEW.invitation_id;",
            format!("{statement};"),
        ),
    ]
}

/// The trigger made a statement trigger reading the inserted rows as
/// `new_rows`, its `UPDATE` selecting the named rows by `selection`.
fn per_statement(selection: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "FOR EACH ROW EXECUTE",
            "REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE".to_owned(),
        ),
        keyed(selection),
    ]
}

const MARK: &str = "mark_accepted(invitation INT) RETURNS VOID LANGUAGE sql SECURITY DEFINER";
const MARKING: &str = "UPDATE invitations SET accepted = true WHERE id = invitation";

#[test]
fn a_key_another_trigger_form_consumes_is_clean() {
    for edits in [
        calling(MARK, MARKING, "mark_accepted(NEW.invitation_id)"),
        calling(
            MARK,
            "UPDATE invitations SET accepted = true WHERE id = $1",
            "mark_accepted(NEW.invitation_id)",
        ),
        calling(
            MARK,
            "UPDATE invitations SET accepted = true WHERE mark_accepted.invitation = id",
            "mark_accepted(NEW.invitation_id)",
        ),
        calling(
            "mark_accepted(invitation INT) RETURNS VOID LANGUAGE sql STRICT",
            MARKING,
            "mark_accepted(NEW.invitation_id)",
        ),
        [
            vec![("AND NOT accepted", "AND accepted_by IS NULL".to_owned())],
            calling(
                "mark_accepted(invitation INT, accepter INT) RETURNS VOID LANGUAGE sql",
                "UPDATE invitations SET accepted_by = accepter WHERE id = invitation",
                "mark_accepted(NEW.invitation_id, NEW.user_id)",
            ),
        ]
        .concat(),
        removing("DELETE FROM invitations WHERE id = NEW.invitation_id"),
        removing("DELETE FROM invitations WHERE NEW.invitation_id = invitations.id"),
        per_statement("id IN (SELECT invitation_id FROM new_rows)"),
        per_statement("id IN (SELECT inserted.invitation_id FROM new_rows AS inserted)"),
        [
            removing("DELETE FROM invitations WHERE id IN (SELECT invitation_id FROM new_rows)"),
            vec![(
                "FOR EACH ROW EXECUTE",
                "REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE".to_owned(),
            )],
        ]
        .concat(),
        [
            removing("DELETE FROM invitations WHERE id = NEW.invitation_id"),
            vec![(
                "SELECT id FROM invitations WHERE email = current_setting('app.email') AND NOT accepted",
                "SELECT id FROM invitations WHERE email = current_setting('app.email') OR id IN (SELECT 1)"
                    .to_owned(),
            )],
        ]
        .concat(),
        calling(
            "mark_accepted(id INT) RETURNS VOID LANGUAGE sql SECURITY DEFINER",
            "UPDATE invitations AS mark_accepted SET accepted = true WHERE mark_accepted.id = $1",
            "mark_accepted(NEW.invitation_id)",
        ),
        calling(
            "mark_accepted(id INT) RETURNS VOID LANGUAGE sql SECURITY DEFINER",
            "UPDATE invitations SET accepted = true WHERE invitations.id = mark_accepted.id",
            "mark_accepted(NEW.invitation_id)",
        ),
        [
            vec![("REFERENCES invitations (id)", String::new())],
            calling(
                "drop_invitation(invitation INT) RETURNS VOID LANGUAGE sql",
                "DELETE FROM invitations WHERE id = invitation",
                "drop_invitation(NEW.invitation_id)",
            ),
        ]
        .concat(),
    ] {
        assert!(!reports_invitation_key(&edits), "{edits:?}");
    }
}

/// The trigger of `INVITATIONS` made to fire on no insert.
fn untriggered() -> (&'static str, String) {
    (
        "AFTER INSERT ON memberships",
        "AFTER DELETE ON memberships".to_owned(),
    )
}

/// The body of `pending()` with its filter replaced by `filter` on the
/// invitation `i` it selects.
fn pending_where(filter: &str) -> (&'static str, String) {
    (
        "SELECT id FROM invitations WHERE email = current_setting('app.email') AND NOT accepted",
        format!("SELECT i.id FROM invitations i WHERE {filter}"),
    )
}

/// The invitation key of `INVITATIONS` comparing `NULL`s, with no foreign key.
fn nulls_not_distinct() -> (&'static str, String) {
    (
        "invitation_id INT CONSTRAINT memberships_invitation UNIQUE REFERENCES invitations (id)",
        "invitation_id INT, CONSTRAINT memberships_invitation UNIQUE NULLS NOT DISTINCT (invitation_id)"
            .to_owned(),
    )
}

#[test]
fn a_key_a_helper_draws_from_values_no_row_holds_is_clean() {
    let unclaimed = "NOT EXISTS (SELECT 1 FROM memberships m WHERE m.invitation_id = i.id)";
    for edits in [
        vec![untriggered(), pending_where(unclaimed)],
        vec![
            untriggered(),
            pending_where(
                "i.email = current_setting('app.email')
                 AND NOT EXISTS (SELECT 1 FROM memberships WHERE invitation_id = i.id)",
            ),
        ],
        vec![
            untriggered(),
            pending_where(
                "i.id NOT IN (SELECT invitation_id FROM memberships WHERE invitation_id IS NOT NULL)",
            ),
        ],
        vec![
            untriggered(),
            pending_where("i.id NOT IN (SELECT m.invitation_id FROM memberships m)"),
        ],
        vec![
            untriggered(),
            pending_where(
                "i.id NOT IN (SELECT invitation_id FROM memberships GROUP BY invitation_id)",
            ),
        ],
        vec![
            untriggered(),
            nulls_not_distinct(),
            ("accepted_by INT);", "accepted_by INT, code INT);".to_owned()),
            (
                "SELECT id FROM invitations WHERE email = current_setting('app.email') AND NOT accepted",
                "SELECT i.code FROM invitations i
                 WHERE NOT EXISTS (SELECT 1 FROM memberships m WHERE m.invitation_id = i.code)"
                    .to_owned(),
            ),
        ],
        vec![(
            "AND NOT accepted",
            format!(
                "AND NOT accepted UNION SELECT i.id FROM invitations i WHERE {unclaimed}"
            ),
        )],
        vec![(
            "SELECT id FROM invitations WHERE email = current_setting('app.email') AND NOT accepted",
            "SELECT i.id FROM invitations i JOIN invitations j ON j.id = i.id
             WHERE i.email = current_setting('app.email') AND NOT i.accepted"
                .to_owned(),
        )],
        vec![(
            "SELECT id FROM invitations WHERE email = current_setting('app.email') AND NOT accepted",
            "SELECT i.id FROM invitations i INNER JOIN invitations j ON j.id = i.id AND NOT i.accepted"
                .to_owned(),
        )],
    ] {
        assert!(!reports_invitation_key(&edits), "{edits:?}");
    }
}

#[test]
fn a_key_another_trigger_form_may_leave_unconsumed_is_reported() {
    for edits in [
        calling(MARK, MARKING, "mark_accepted(NEW.user_id)"),
        calling(
            "mark_accepted(invitation INT, accepted BOOLEAN) RETURNS VOID LANGUAGE sql SECURITY DEFINER",
            "UPDATE invitations SET accepted = accepted WHERE id = invitation",
            "mark_accepted(NEW.invitation_id, true)",
        ),
        calling(
            "mark_accepted(invitation INT, note INT) RETURNS VOID LANGUAGE sql STRICT",
            MARKING,
            "mark_accepted(NEW.invitation_id, NEW.nickname)",
        ),
        calling(
            MARK,
            "UPDATE invitations SET accepted = true WHERE id = invitation;
             UPDATE invitations SET accepted = false WHERE id = invitation",
            "mark_accepted(NEW.invitation_id)",
        ),
        calling(
            "mark_accepted(invitation INT) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER",
            &format!("BEGIN {MARKING}; END"),
            "mark_accepted(NEW.invitation_id)",
        ),
        calling(
            "mark_accepted(invitation INT, flag BOOLEAN DEFAULT false) RETURNS VOID LANGUAGE sql",
            "UPDATE invitations SET accepted = flag WHERE id = invitation",
            "mark_accepted(NEW.invitation_id)",
        ),
        removing("DELETE FROM invitations WHERE id = NEW.user_id"),
        removing("DELETE FROM invitations WHERE id = NEW.invitation_id AND email = 'x@y'"),
        [
            removing("DELETE FROM invitations WHERE id = NEW.invitation_id"),
            vec![(
                "GRANT SELECT, INSERT ON memberships",
                "GRANT INSERT ON invitations TO app; GRANT SELECT, INSERT ON memberships"
                    .to_owned(),
            )],
        ]
        .concat(),
        [
            removing("DELETE FROM invitations WHERE id = NEW.invitation_id"),
            vec![(
                "CREATE TRIGGER memberships_accept",
                "CREATE FUNCTION keep() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
                 CREATE TRIGGER invitations_keep BEFORE DELETE ON invitations
                   FOR EACH ROW EXECUTE FUNCTION keep();
                 CREATE TRIGGER memberships_accept"
                    .to_owned(),
            )],
        ]
        .concat(),
        [
            calling(MARK, MARKING, "mark_accepted(NEW.invitation_id)"),
            vec![(
                "ALTER TABLE memberships",
                "CREATE ROLE writer; ALTER FUNCTION mark_accepted(INT) OWNER TO writer;
                 GRANT SELECT, UPDATE (accepted) ON invitations TO writer;
                 ALTER TABLE invitations ENABLE ROW LEVEL SECURITY; ALTER TABLE memberships"
                    .to_owned(),
            )],
        ]
        .concat(),
    ] {
        assert!(reports_invitation_key(&edits), "{edits:?}");
    }
}

#[test]
fn a_key_a_statement_trigger_may_leave_unconsumed_is_reported() {
    for edits in [
        per_statement("id IN (SELECT user_id FROM new_rows)"),
        per_statement("id IN (SELECT invitation_id FROM new_rows WHERE user_id > 5)"),
        per_statement("id NOT IN (SELECT invitation_id FROM new_rows)"),
        [
            per_statement("id IN (SELECT invitation_id FROM new_rows)"),
            vec![
                ("AND NOT accepted", "AND accepted_by IS NULL".to_owned()),
                (
                    "SET accepted = true",
                    "SET accepted_by = NEW.user_id".to_owned(),
                ),
            ],
        ]
        .concat(),
        vec![
            (
                "FOR EACH ROW EXECUTE",
                "REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT
                   WHEN (current_user <> 'app') EXECUTE"
                    .to_owned(),
            ),
            keyed("id IN (SELECT invitation_id FROM new_rows)"),
        ],
        vec![
            (
                "FOR EACH ROW EXECUTE",
                "FOR EACH STATEMENT EXECUTE".to_owned(),
            ),
            (
                "CREATE FUNCTION accept_invitation",
                "CREATE TABLE new_rows (invitation_id INT); CREATE FUNCTION accept_invitation"
                    .to_owned(),
            ),
            keyed("id IN (SELECT invitation_id FROM new_rows)"),
        ],
        per_statement(
            "id IN (SELECT new_rows.invitation_id FROM new_rows
               JOIN invitations other ON other.id = new_rows.user_id)",
        ),
        per_statement(
            "id IN (SELECT invitation_id FROM new_rows AS inserted (invitation_id, nickname, original))",
        ),
        [
            per_statement("id IN (SELECT invitation_id FROM earlier)"),
            vec![(
                "CREATE FUNCTION accept_invitation",
                "CREATE TABLE earlier (invitation_id INT); CREATE FUNCTION accept_invitation"
                    .to_owned(),
            )],
        ]
        .concat(),
        [
            per_statement("id IN (SELECT invitations.invitation_id FROM new_rows)"),
            vec![(
                "accepted_by INT);",
                "accepted_by INT, invitation_id INT);".to_owned(),
            )],
        ]
        .concat(),
    ] {
        assert!(reports_invitation_key(&edits), "{edits:?}");
    }
}

#[test]
fn a_key_a_helper_draws_from_values_a_row_may_hold_is_reported() {
    for edits in [
        vec![
            untriggered(),
            pending_where(
                "NOT EXISTS (SELECT 1 FROM memberships m WHERE m.invitation_id = i.id AND m.user_id > 5)",
            ),
        ],
        vec![
            untriggered(),
            pending_where("NOT EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = i.id)"),
        ],
        vec![
            untriggered(),
            pending_where("EXISTS (SELECT 1 FROM memberships m WHERE m.invitation_id = i.id)"),
        ],
        vec![
            untriggered(),
            pending_where(
                "NOT EXISTS (SELECT 1 FROM memberships m WHERE m.invitation_id = i.id LIMIT 0)",
            ),
        ],
        vec![
            untriggered(),
            pending_where("i.id NOT IN (SELECT invitation_id FROM memberships WHERE user_id > 5)"),
        ],
        vec![
            untriggered(),
            pending_where(
                "NOT EXISTS (SELECT 1 FROM memberships m JOIN invitations x ON x.email = 'none'
                 WHERE m.invitation_id = i.id)",
            ),
        ],
        vec![
            untriggered(),
            pending_where(
                "NOT EXISTS (SELECT 1 FROM memberships m (invitation_id, nickname, user_id)
                 WHERE m.invitation_id = i.id)",
            ),
        ],
        vec![
            untriggered(),
            pending_where(
                "NOT EXISTS (SELECT 1 FROM memberships m WHERE m.invitation_id = i.id EXCEPT SELECT 1)",
            ),
        ],
        vec![
            untriggered(),
            pending_where(
                "NOT EXISTS (SELECT 1 FROM (SELECT invitation_id FROM memberships WHERE user_id > 50) m
                 WHERE m.invitation_id = i.id)",
            ),
        ],
        vec![
            untriggered(),
            (
                "CREATE FUNCTION pending",
                "CREATE VIEW recent AS SELECT * FROM memberships WHERE user_id > 50;
                 CREATE FUNCTION pending"
                    .to_owned(),
            ),
            pending_where("NOT EXISTS (SELECT 1 FROM recent m WHERE m.invitation_id = i.id)"),
        ],
        vec![
            untriggered(),
            (
                "LANGUAGE sql STABLE SECURITY DEFINER",
                "LANGUAGE sql STABLE".to_owned(),
            ),
            pending_where("NOT EXISTS (SELECT 1 FROM memberships m WHERE m.invitation_id = i.id)"),
        ],
        vec![
            untriggered(),
            (
                "CREATE FUNCTION pending",
                "CREATE TABLE claims (invitation_id INT); CREATE FUNCTION pending".to_owned(),
            ),
            pending_where("NOT EXISTS (SELECT 1 FROM claims c WHERE c.invitation_id = i.id)"),
        ],
        vec![
            untriggered(),
            ("nickname INT,", "nickname INT, id INT,".to_owned()),
            pending_where("NOT EXISTS (SELECT 1 FROM memberships i WHERE i.invitation_id = i.id)"),
        ],
        vec![(
            "SELECT id FROM invitations WHERE email = current_setting('app.email') AND NOT accepted",
            "SELECT i.id FROM invitations i LEFT JOIN invitations j ON NOT i.accepted
             WHERE i.email = current_setting('app.email')"
                .to_owned(),
        )],
    ] {
        assert!(reports_invitation_key(&edits), "{edits:?}");
    }
}

const NAMESPACED_INVITATIONS: &str = "CREATE TABLE invitations (namespace_id INT, id INT,
        accepted_by INT, PRIMARY KEY (namespace_id, id));
    CREATE TABLE memberships (user_id INT NOT NULL, invitation_namespace_id INT, invitation_id INT,
        CHECK ((invitation_namespace_id IS NULL) = (invitation_id IS NULL)),
        CONSTRAINT memberships_invitation UNIQUE (invitation_namespace_id, invitation_id),
        FOREIGN KEY (invitation_namespace_id, invitation_id) REFERENCES invitations (namespace_id, id));
    ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
    CREATE FUNCTION pending() RETURNS TABLE (namespace_id INT, id INT) LANGUAGE sql STABLE
      SECURITY DEFINER AS $$ SELECT namespace_id, id FROM invitations WHERE accepted_by IS NULL $$;
    CREATE POLICY memberships_write ON memberships FOR INSERT TO app
      WITH CHECK ((invitation_namespace_id, invitation_id) IN (SELECT * FROM pending()));
    GRANT INSERT, SELECT ON memberships TO app;
    CREATE FUNCTION consume() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
      UPDATE invitations SET accepted_by = NEW.user_id
        WHERE namespace_id = NEW.invitation_namespace_id AND id = NEW.invitation_id;
      RETURN NULL;
    END $$;
    CREATE TRIGGER consume_invitation AFTER INSERT ON memberships
      FOR EACH ROW WHEN (NEW.invitation_id IS NOT NULL) EXECUTE FUNCTION consume();";

/// Whether the invitation key of `NAMESPACED_INVITATIONS`, with each
/// `(from, to)` replacement applied once, is reported.
fn reports_namespaced_invitation_key(edits: &[(&str, &str)]) -> bool {
    let mut sql = NAMESPACED_INVITATIONS.to_owned();
    for (from, to) in edits {
        assert!(sql.contains(from), "{from}");
        sql = sql.replacen(from, to, 1);
    }
    objects(&sql).contains(&"memberships.memberships_invitation".to_owned())
}

const PAIR_MATCH: &str = "namespace_id = NEW.invitation_namespace_id AND id = NEW.invitation_id";

const NAMESPACED_RE_CREATING: [(&str, &str); 2] = [
    (
        "REFERENCES invitations (namespace_id, id))",
        "REFERENCES invitations (namespace_id, id) ON DELETE RESTRICT)",
    ),
    (
        "GRANT INSERT, SELECT ON memberships",
        "GRANT DELETE, INSERT ON invitations TO app; GRANT INSERT, SELECT ON memberships",
    ),
];

const MOVING_NAMESPACE: (&str, &str) = (
    "GRANT INSERT, SELECT ON memberships TO app",
    "CREATE POLICY memberships_move ON memberships FOR UPDATE TO app USING (true)
       WITH CHECK ((invitation_namespace_id, invitation_id) IN (SELECT * FROM pending()));
     GRANT INSERT, SELECT, UPDATE (invitation_namespace_id) ON memberships TO app",
);

#[test]
fn a_composite_key_a_trigger_takes_out_of_the_checked_set_is_clean() {
    for edits in [
        &[][..],
        &[(
            PAIR_MATCH,
            "id = NEW.invitation_id AND NEW.invitation_namespace_id = invitations.namespace_id",
        )],
        &[(PAIR_MATCH, "id = NEW.invitation_id")],
        &[(
            "SELECT * FROM pending()",
            "SELECT p.namespace_id, p.id FROM pending() p",
        )],
        &[
            (
                "FOR EACH ROW WHEN (NEW.invitation_id IS NOT NULL) EXECUTE",
                "REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE",
            ),
            ("SET accepted_by = NEW.user_id", "SET accepted_by = 0"),
            (
                PAIR_MATCH,
                "namespace_id IN (SELECT invitation_namespace_id FROM new_rows)
                   AND id IN (SELECT invitation_id FROM new_rows)",
            ),
        ],
        &NAMESPACED_RE_CREATING,
        &[
            (
                "CHECK ((invitation_namespace_id IS NULL) = (invitation_id IS NULL)),",
                "",
            ),
            NAMESPACED_RE_CREATING[0],
            NAMESPACED_RE_CREATING[1],
        ],
        &[
            (
                "AFTER INSERT ON memberships",
                "AFTER INSERT OR UPDATE OF invitation_namespace_id, invitation_id ON memberships",
            ),
            MOVING_NAMESPACE,
        ],
    ] {
        assert!(!reports_namespaced_invitation_key(edits), "{edits:?}");
    }
}

#[test]
fn a_composite_key_the_trigger_may_leave_in_the_checked_set_is_reported() {
    for edits in [
        &[(
            PAIR_MATCH,
            "namespace_id = NEW.user_id AND id = NEW.invitation_id",
        )][..],
        &[(
            PAIR_MATCH,
            "namespace_id = NEW.invitation_id AND id = NEW.invitation_namespace_id",
        )],
        &[(
            "SELECT namespace_id, id FROM invitations WHERE accepted_by IS NULL",
            "SELECT i.namespace_id, j.id FROM invitations i, invitations j
               WHERE i.accepted_by IS NULL AND j.accepted_by IS NULL",
        )],
        &[(
            "FOR EACH ROW WHEN (NEW.invitation_id IS NOT NULL)",
            "FOR EACH ROW WHEN (NEW.user_id > 0)",
        )],
        &[
            NAMESPACED_RE_CREATING[0],
            NAMESPACED_RE_CREATING[1],
            (PAIR_MATCH, "id = NEW.invitation_id"),
        ],
        &[
            (
                "AFTER INSERT ON memberships",
                "AFTER INSERT OR UPDATE OF invitation_id ON memberships",
            ),
            MOVING_NAMESPACE,
        ],
        &[
            (
                "REFERENCES invitations (namespace_id, id))",
                "REFERENCES invitations (id, namespace_id) ON DELETE RESTRICT)",
            ),
            NAMESPACED_RE_CREATING[1],
        ],
        &[
            (
                "REFERENCES invitations (namespace_id, id))",
                "REFERENCES invitations (namespace_id, id) ON DELETE RESTRICT NOT ENFORCED)",
            ),
            NAMESPACED_RE_CREATING[1],
        ],
    ] {
        assert!(reports_namespaced_invitation_key(edits), "{edits:?}");
    }
}

const REISSUE_CHECK: &str = "EXISTS (SELECT 1 FROM memberships membership
    WHERE membership.invitation_namespace_id = NEW.namespace_id AND membership.invitation_id = NEW.id)";

const REISSUE_TRIGGER: &str =
    "CREATE TRIGGER invitations_reissue AFTER INSERT ON invitations FOR EACH ROW";

const MISSED_REFUSAL: &str = "IF NOT FOUND THEN RAISE EXCEPTION 'taken'; END IF;";

/// Whether the invitation key of `NAMESPACED_INVITATIONS` is reported when
/// `app` may delete and insert invitations no foreign key holds, the
/// consumption raises on a missed invitation, and an `AFTER INSERT` trigger
/// of invitations runs `body`, with each `(from, to)` replacement of `edits`
/// then applied once.
fn reports_reissued_invitation_key(body: &str, edits: &[(&str, &str)]) -> bool {
    let guard = format!(
        "EXECUTE FUNCTION consume();
         CREATE FUNCTION refuse_reissue() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
           AS $$ {body} $$;
         {REISSUE_TRIGGER} EXECUTE FUNCTION refuse_reissue();"
    );
    let refused = format!("id = NEW.invitation_id; {MISSED_REFUSAL}");
    let mut all = vec![
        (
            "invitation_id),
        FOREIGN KEY (invitation_namespace_id, invitation_id) REFERENCES invitations (namespace_id, id))",
            "invitation_id))",
        ),
        NAMESPACED_RE_CREATING[1],
        ("id = NEW.invitation_id;", refused.as_str()),
        ("EXECUTE FUNCTION consume();", guard.as_str()),
    ];
    all.extend_from_slice(edits);
    reports_namespaced_invitation_key(&all)
}

/// A reissue trigger body raising while a membership holds the inserted key.
fn raising_reissue() -> String {
    format!("BEGIN IF {REISSUE_CHECK} THEN RAISE EXCEPTION 'reissued'; END IF; RETURN NULL; END")
}

#[test]
fn a_key_a_trigger_refuses_to_reissue_while_referenced_is_clean() {
    let raising = raising_reissue();
    let returning = format!(
        "BEGIN IF NOT {REISSUE_CHECK} THEN RETURN NULL; END IF; RAISE EXCEPTION 'reissued'; END"
    );
    for (body, edits) in [
        (&raising, &[][..]),
        (&returning, &[]),
        (
            &raising,
            &[(
                "membership.invitation_namespace_id = NEW.namespace_id AND ",
                "",
            )],
        ),
        (
            &raising,
            &[(
                "UPDATE invitations SET accepted_by = NEW.user_id",
                "DELETE FROM invitations",
            )],
        ),
        (
            &raising,
            &[
                ("IF EXISTS (SELECT 1", "IF (EXISTS (SELECT 1"),
                ("NEW.id)", "NEW.id))"),
            ],
        ),
        (
            &returning,
            &[("IF NOT EXISTS", "IF NOT (EXISTS"), ("NEW.id)", "NEW.id))")],
        ),
        (
            &raising,
            &[
                ("SELECT 1 FROM memberships", "SELECT * FROM memberships"),
                (
                    "membership.invitation_id = NEW.id",
                    "(membership.invitation_id) = NEW.id",
                ),
            ],
        ),
        (
            &raising,
            &[(
                MISSED_REFUSAL,
                "IF NOT (FOUND) THEN RAISE EXCEPTION 'taken'; END IF;",
            )],
        ),
        (
            &raising,
            &[(
                MISSED_REFUSAL,
                "IF FOUND THEN RETURN NULL; END IF; RAISE EXCEPTION 'taken';",
            )],
        ),
    ] {
        assert!(
            !reports_reissued_invitation_key(body, edits),
            "{body} {edits:?}"
        );
    }
}

#[test]
fn a_key_a_consumption_may_leave_beside_a_reissued_row_is_reported() {
    let raising = raising_reissue();
    for edits in [
        &[(MISSED_REFUSAL, "")][..],
        &[("RAISE EXCEPTION 'taken'", "RETURN NULL")],
        &[(
            MISSED_REFUSAL,
            "PERFORM 1 FROM invitations; IF NOT FOUND THEN RAISE EXCEPTION 'taken'; END IF;",
        )],
        &[
            (
                "UPDATE invitations SET accepted_by = NEW.user_id
        WHERE namespace_id = NEW.invitation_namespace_id AND id = NEW.invitation_id;",
                "PERFORM accept(NEW.user_id, NEW.invitation_namespace_id, NEW.invitation_id);",
            ),
            (
                "CREATE FUNCTION consume()",
                "CREATE FUNCTION accept(accepter INT, namespace INT, invitation INT) RETURNS VOID
                   LANGUAGE sql AS $$ UPDATE invitations SET accepted_by = accepter
                   WHERE namespace_id = namespace AND id = invitation $$;
                 CREATE FUNCTION consume()",
            ),
        ],
        &[(
            MISSED_REFUSAL,
            "IF NEW.user_id > 0 THEN IF NOT FOUND THEN RAISE EXCEPTION 'taken'; END IF; END IF;",
        )],
        &[(
            "SECURITY DEFINER AS $$ BEGIN",
            "SECURITY DEFINER AS $$ DECLARE found BOOLEAN := true; BEGIN",
        )],
        &[(
            MISSED_REFUSAL,
            "FOR i IN 1..2 LOOP NULL; END LOOP; IF NOT FOUND THEN RAISE EXCEPTION 'taken'; END IF;",
        )],
        &[(
            "IF NOT FOUND THEN RAISE EXCEPTION 'taken'",
            "IF NEW.user_id IS NULL THEN RAISE EXCEPTION 'taken'",
        )],
    ] {
        assert!(
            reports_reissued_invitation_key(&raising, edits),
            "{edits:?}"
        );
    }
}

#[test]
fn a_key_a_reissue_trigger_may_let_back_is_reported() {
    let raising = raising_reissue();
    let constraint_trigger = |deferral: &str| {
        format!(
            "CREATE CONSTRAINT TRIGGER invitations_reissue AFTER INSERT ON invitations {deferral} FOR EACH ROW"
        )
    };
    let (deferred, immediate) = (
        constraint_trigger("DEFERRABLE INITIALLY DEFERRED"),
        constraint_trigger("DEFERRABLE INITIALLY IMMEDIATE"),
    );
    for edits in [
        &[(REISSUE_TRIGGER, deferred.as_str())][..],
        &[(REISSUE_TRIGGER, immediate.as_str())],
        &[(
            "AFTER INSERT ON invitations",
            "BEFORE INSERT ON invitations",
        )],
        &[("AFTER INSERT ON invitations", "AFTER UPDATE ON invitations")],
        &[(
            "FOR EACH ROW EXECUTE FUNCTION refuse_reissue",
            "FOR EACH ROW WHEN (NEW.id > 0) EXECUTE FUNCTION refuse_reissue",
        )],
        &[(
            "LANGUAGE plpgsql SECURITY DEFINER\n           AS",
            "LANGUAGE plpgsql\n           AS",
        )],
        &[("RAISE EXCEPTION 'reissued'", "RAISE NOTICE 'reissued'")],
        &[("RAISE EXCEPTION 'reissued'", "RETURN NULL")],
        &[("NEW.id)", "NEW.id AND membership.user_id > 0)")],
        &[(
            "membership.invitation_namespace_id = NEW.namespace_id AND membership.invitation_id = NEW.id",
            "membership.invitation_namespace_id = NEW.id AND membership.invitation_id = NEW.namespace_id",
        )],
        &[
            ("BEGIN IF EXISTS", "BEGIN BEGIN IF EXISTS"),
            (
                "END IF; RETURN NULL; END $$",
                "END IF; EXCEPTION WHEN OTHERS THEN NULL; END; RETURN NULL; END $$",
            ),
        ],
        &[(
            "END IF; RETURN NULL; END $$",
            "END IF; UPDATE invitations SET accepted_by = NULL; RETURN NULL; END $$",
        )],
        &[
            (
                REISSUE_TRIGGER,
                "CREATE FUNCTION refuse_native() RETURNS TRIGGER LANGUAGE c AS 'refuse', 'refuse';
                 CREATE TRIGGER invitations_reissue AFTER INSERT ON invitations FOR EACH ROW",
            ),
            (
                "EXECUTE FUNCTION refuse_reissue()",
                "EXECUTE FUNCTION refuse_native()",
            ),
        ],
        &[
            ("IF EXISTS (SELECT 1", "IF (SELECT count(*)"),
            ("NEW.id) THEN", "NEW.id) > 0 THEN"),
        ],
        &[(
            "memberships membership\n    WHERE",
            "memberships membership, invitations other\n    WHERE",
        )],
        &[("NEW.id) THEN", "NEW.id UNION SELECT 1) THEN")],
    ] {
        assert!(
            reports_reissued_invitation_key(&raising, edits),
            "{edits:?}"
        );
    }
}

const GRANTS: &str = "CREATE TABLE resources (organization_id INT NOT NULL, owner_id INT NOT NULL,
       id INT PRIMARY KEY, UNIQUE (organization_id, id));
     CREATE TABLE blocks (organization_id INT NOT NULL, user_id INT NOT NULL,
       PRIMARY KEY (organization_id, user_id));
     CREATE FUNCTION blocking() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER AS $$
       SELECT block.organization_id FROM blocks block
       WHERE block.user_id = current_setting('app.user_id')::int $$;
     CREATE FUNCTION resources_with(min_role TEXT) RETURNS SETOF INT
       LANGUAGE sql STABLE STRICT SECURITY DEFINER AS $$ SELECT resource.id FROM resources resource
       WHERE resource.owner_id = current_setting('app.user_id')::int AND min_role <> 'none'
         AND NOT (resource.organization_id = ANY (ARRAY(SELECT blocking()))) $$;
     CREATE FUNCTION sharable_grants() RETURNS TABLE (resource_id INT, role TEXT)
       LANGUAGE sql STABLE SECURITY DEFINER AS $$
       SELECT resource.id, allowed.role FROM resources_with('admin') resource(id)
         CROSS JOIN unnest(ARRAY['reader', 'writer']) allowed(role)
       UNION SELECT shared.id, 'reader' FROM resources shared
         WHERE shared.id IN (SELECT resources_with('writer'))
           AND NOT (shared.organization_id = ANY (ARRAY(SELECT blocking()))) $$;
     CREATE FUNCTION sharable_resources() RETURNS SETOF INT LANGUAGE sql STABLE
       SECURITY DEFINER AS $$ SELECT share.resource_id FROM sharable_grants() share $$;
     CREATE TABLE grants (resource_id INT NOT NULL, organization_id INT NOT NULL,
       grantee_id INT NOT NULL, role TEXT NOT NULL,
       CONSTRAINT grants_pkey PRIMARY KEY (resource_id, grantee_id),
       FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id));
     ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
     CREATE POLICY grants_read ON grants FOR SELECT TO app
       USING (resource_id = ANY (ARRAY(SELECT sharable_resources())));
     CREATE POLICY grants_write ON grants FOR INSERT TO app WITH CHECK (
       (resource_id, role) IN (SELECT share.resource_id, share.role FROM sharable_grants() share));
     CREATE POLICY grants_blocked ON grants AS RESTRICTIVE FOR ALL TO app
       USING (NOT (organization_id = ANY (ARRAY(SELECT blocking()))))
       WITH CHECK (NOT (organization_id = ANY (ARRAY(SELECT blocking()))));
     GRANT SELECT, INSERT ON grants TO app;";

/// Whether `grants_pkey` is reported on [`GRANTS`] after `edits`, each
/// replacing the first occurrence of its text.
fn reports_grants_key(edits: &[(&str, &str)]) -> bool {
    let mut sql = GRANTS.to_owned();
    for (from, to) in edits {
        assert!(sql.contains(from), "{from}");
        sql = sql.replacen(from, to, 1);
    }
    reports_key(&sql)
}

/// Whether `grants_pkey` is reported on `sql`.
fn reports_key(sql: &str) -> bool {
    objects(sql).contains(&"grants.grants_pkey".to_owned())
}

/// [`GRANTS`] with every exclusion testing the organization against
/// `blocking()` called in `FROM`.
fn grants_blocked_in_from() -> String {
    GRANTS.replace(
        "organization_id = ANY (ARRAY(SELECT blocking()))",
        "organization_id IN (SELECT * FROM blocking())",
    )
}

/// [`grants_blocked_in_from`] with organizations keyed by a namespace too,
/// so each exclusion tests the pair against `blocking()`.
fn grants_blocked_pair() -> String {
    grants_blocked_in_from()
        .replace(
            "(organization_id INT NOT NULL,",
            "(namespace_id INT NOT NULL, organization_id INT NOT NULL,",
        )
        .replace(
            "UNIQUE (organization_id, id)",
            "UNIQUE (namespace_id, organization_id, id)",
        )
        .replace(
            "blocking() RETURNS SETOF INT",
            "blocking() RETURNS TABLE (namespace_id INT, id INT)",
        )
        .replace(
            "SELECT block.organization_id",
            "SELECT block.namespace_id, block.organization_id",
        )
        .replace(
            "grants (resource_id INT NOT NULL,",
            "grants (resource_id INT NOT NULL, namespace_id INT NOT NULL,",
        )
        .replace(
            "(organization_id, resource_id) REFERENCES resources (organization_id, id)",
            "(namespace_id, organization_id, resource_id)
             REFERENCES resources (namespace_id, organization_id, id)",
        )
        .replace(
            "NOT (resource.organization_id",
            "NOT ((resource.namespace_id, resource.organization_id)",
        )
        .replace(
            "NOT (shared.organization_id",
            "NOT ((shared.namespace_id, shared.organization_id)",
        )
        .replace(
            "NOT (organization_id",
            "NOT ((namespace_id, organization_id)",
        )
}

#[test]
fn a_restrictive_read_a_helper_states_through_a_definer_called_in_from_is_clean() {
    for sql in [grants_blocked_in_from(), grants_blocked_pair()] {
        assert!(!reports_key(&sql), "{sql}");
        let filtered = sql.replace(
            "FROM blocking())",
            "FROM blocking() WHERE EXISTS (SELECT 1))",
        );
        assert!(!reports_key(&filtered), "{filtered}");
    }
}

#[test]
fn a_restrictive_read_a_helper_states_through_a_table_or_invoker_in_from_is_reported() {
    for sql in [grants_blocked_in_from(), grants_blocked_pair()] {
        for (from, to) in [
            (
                "STABLE SECURITY DEFINER AS $$\n       SELECT block.",
                "STABLE AS $$\n       SELECT block.",
            ),
            (
                "FROM blocking())",
                "FROM blocking() WHERE EXISTS (SELECT 1 FROM blocks))",
            ),
        ] {
            let edited = sql.replace(from, to);
            assert_ne!(edited, sql, "{from}");
            assert!(reports_key(&edited), "{edited}");
        }
    }
}

#[test]
fn a_restrictive_read_on_a_column_a_foreign_key_pins_to_the_confined_key_is_clean() {
    for edits in [
        &[][..],
        &[
            (
                "CREATE FUNCTION sharable_grants()",
                "CREATE FUNCTION roles() RETURNS SETOF TEXT LANGUAGE sql STABLE AS $$ SELECT 'reader' $$;
                 CREATE FUNCTION sharable_grants()",
            ),
            (
                "FROM resources_with('admin') resource(id)
         CROSS JOIN unnest(ARRAY['reader', 'writer']) allowed(role)",
                "FROM resources resource CROSS JOIN roles() allowed(role)
         WHERE NOT (resource.organization_id = ANY (ARRAY(SELECT blocking())))",
            ),
        ],
        &[(
            "(resource_id, role) IN (SELECT share.resource_id, share.role FROM sharable_grants() share)",
            "resource_id = ANY (ARRAY(SELECT sharable_resources()))",
        )],
    ] {
        assert!(!reports_grants_key(edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_the_referenced_row_does_not_settle_is_reported() {
    for edits in [
        &[(
            "organization_id INT NOT NULL,\n       grantee_id",
            "organization_id INT,\n       grantee_id",
        )][..],
        &[(
            "AND NOT (resource.organization_id",
            "OR NOT (resource.organization_id",
        )],
        &[(
            "id INT PRIMARY KEY,",
            "id INT, PRIMARY KEY (organization_id, id),",
        )],
        &[(
            "FROM resources resource\n",
            "FROM resources resource(id, owner_id, organization_id)\n",
        )],
        &[
            (
                "FROM resources resource\n",
                "FROM resources resource CROSS JOIN resources other\n",
            ),
            (
                "NOT (resource.organization_id = ANY",
                "NOT (other.organization_id = ANY",
            ),
        ],
        &[
            (
                "CREATE TABLE resources (organization_id INT",
                "CREATE TABLE resources (organization_id NUMERIC",
            ),
            (
                "organization_id INT NOT NULL,\n       grantee_id",
                "organization_id NUMERIC NOT NULL,\n       grantee_id",
            ),
        ],
        &[(
            "USING (NOT (organization_id = ANY",
            "USING (NOT (grantee_id = ANY",
        )],
        &[(
            "FROM resources resource\n",
            "FROM resources_with(min_role) resource(id)\n",
        )],
        &[
            (
                "(resource_id, role) IN (SELECT share.resource_id, share.role FROM sharable_grants() share)",
                "resource_id = ANY (ARRAY(SELECT sharable_resources()))",
            ),
            (
                "AND NOT (resource.organization_id",
                "OR NOT (resource.organization_id",
            ),
        ],
    ] {
        assert!(reports_grants_key(edits), "{edits:?}");
    }
}

const DEFERRED_RESOURCE: (&str, &str) = (
    "REFERENCES resources (organization_id, id));",
    "REFERENCES resources (organization_id, id) DEFERRABLE INITIALLY DEFERRED);",
);

/// The edit appending `statement` to [`GRANTS`].
fn granting(statement: &str) -> (&'static str, String) {
    (
        "GRANT SELECT, INSERT ON grants TO app;",
        format!("GRANT SELECT, INSERT ON grants TO app;\n     {statement}"),
    )
}

/// Whether `grants_pkey` is reported on [`GRANTS`] after `edits`, each
/// replacing the first occurrence of its text.
fn reports_owned_grants_key(edits: &[(&str, String)]) -> bool {
    let edits: Vec<(&str, &str)> = edits
        .iter()
        .map(|(from, to)| (*from, to.as_str()))
        .collect();
    reports_grants_key(&edits)
}

#[test]
fn a_restrictive_read_a_deferred_key_of_the_colliding_row_pins_is_clean() {
    let deferred = || (DEFERRED_RESOURCE.0, DEFERRED_RESOURCE.1.to_owned());
    let cascading = |action: &str| {
        (
            DEFERRED_RESOURCE.0,
            DEFERRED_RESOURCE
                .1
                .replace(" DEFERRABLE", &format!(" {action} DEFERRABLE")),
        )
    };
    for edits in [
        vec![deferred()],
        vec![
            deferred(),
            granting("GRANT UPDATE (owner_id) ON resources TO app;"),
        ],
        vec![
            cascading("ON UPDATE CASCADE"),
            granting("GRANT UPDATE (organization_id) ON resources TO app;"),
        ],
        vec![
            cascading("ON DELETE CASCADE"),
            granting("GRANT DELETE ON resources TO app;"),
        ],
        vec![
            (
                ",\n       FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id));",
                ");".to_owned(),
            ),
            granting(
                "ALTER TABLE grants ADD CONSTRAINT grants_resource FOREIGN KEY (organization_id, resource_id)
       REFERENCES resources (organization_id, id) DEFERRABLE INITIALLY DEFERRED;",
            ),
        ],
    ] {
        assert!(!reports_owned_grants_key(&edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_a_deferred_key_the_writer_may_break_is_reported() {
    let deferred = || (DEFERRED_RESOURCE.0, DEFERRED_RESOURCE.1.to_owned());
    for edits in [
        // An update of the referenced organization waits for the commit.
        vec![
            deferred(),
            granting("GRANT UPDATE (organization_id) ON resources TO app;"),
        ],
        // `SET DEFAULT` points the grant at the default resource, which the
        // commit checks only later.
        vec![
            (
                DEFERRED_RESOURCE.0,
                DEFERRED_RESOURCE
                    .1
                    .replace(" DEFERRABLE", " ON UPDATE SET DEFAULT DEFERRABLE"),
            ),
            granting("GRANT UPDATE (organization_id) ON resources TO app;"),
        ],
        // A deleted resource may come back with another organization.
        vec![
            deferred(),
            granting("GRANT DELETE ON resources TO app;"),
        ],
        // The writer's own update of the colliding row is not checked yet.
        vec![
            deferred(),
            granting("GRANT UPDATE (organization_id) ON grants TO app;"),
        ],
        vec![
            (
                DEFERRED_RESOURCE.0,
                DEFERRED_RESOURCE.1.replace(
                    "DEFERRED);",
                    "DEFERRED NOT ENFORCED);",
                ),
            ),
        ],
        vec![
            (
                ",\n       FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id));",
                ");".to_owned(),
            ),
            granting(
                "ALTER TABLE grants ADD CONSTRAINT grants_resource FOREIGN KEY (organization_id, resource_id)
       REFERENCES resources (organization_id, id) DEFERRABLE INITIALLY DEFERRED NOT VALID;",
            ),
        ],
        vec![
            deferred(),
            granting("CREATE TABLE archived_grants () INHERITS (grants);"),
        ],
    ] {
        assert!(reports_owned_grants_key(&edits), "{edits:?}");
    }
}

const ITEMS: &str = "CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
       parent_id INT, UNIQUE (id, organization_id), UNIQUE (id, parent_id),
       FOREIGN KEY (parent_id, organization_id) REFERENCES resources (id, organization_id));
     CREATE FUNCTION allowed() RETURNS SETOF INT LANGUAGE sql SECURITY DEFINER
       SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.resources WHERE organization_id <> 7 $$;
     CREATE TABLE items (id INT PRIMARY KEY, project_id INT NOT NULL,
       organization_id INT NOT NULL, name TEXT NOT NULL,
       CONSTRAINT items_project_name UNIQUE (project_id, name),
       FOREIGN KEY (id, project_id) REFERENCES resources (id, parent_id),
       FOREIGN KEY (id, organization_id) REFERENCES resources (id, organization_id));
     ALTER TABLE items ENABLE ROW LEVEL SECURITY;
     GRANT INSERT, SELECT, UPDATE ON items TO app;
     CREATE POLICY items_read ON items FOR SELECT TO app
       USING (id IN (SELECT allowed()) OR project_id IN (SELECT allowed()));
     CREATE POLICY items_write ON items FOR INSERT TO app
       WITH CHECK (id IN (SELECT allowed()) AND project_id IN (SELECT allowed()));
     CREATE POLICY items_update ON items FOR UPDATE TO app USING (id IN (SELECT allowed()))
       WITH CHECK (id IN (SELECT allowed()) AND project_id IN (SELECT allowed()));
     CREATE POLICY items_blocked ON items AS RESTRICTIVE FOR ALL TO app
       USING (organization_id <> 7) WITH CHECK (organization_id <> 7);";

/// Whether `items_project_name` is reported on [`ITEMS`] after `edits`,
/// each replacing the first occurrence of its text.
fn reports_items_key(edits: &[(&str, &str)]) -> bool {
    let mut sql = ITEMS.to_owned();
    for (from, to) in edits {
        assert!(sql.contains(from), "{from}");
        sql = sql.replacen(from, to, 1);
    }
    objects(&sql).contains(&"items.items_project_name".to_owned())
}

#[test]
fn a_restrictive_read_a_chain_of_foreign_keys_pins_to_the_confined_key_is_clean() {
    for edits in [
        &[][..],
        &[(
            "organization_id INT NOT NULL,\n       parent_id",
            "organization_id INT,\n       parent_id",
        )],
        // `MATCH FULL` checks the parent key once its parent column holds a
        // value.
        &[
            (
                "organization_id INT NOT NULL,\n       parent_id",
                "organization_id INT,\n       parent_id",
            ),
            (
                "REFERENCES resources (id, organization_id));\n     CREATE FUNCTION",
                "REFERENCES resources (id, organization_id) MATCH FULL);\n     CREATE FUNCTION",
            ),
        ],
        // Every resource names a child, a chain of rows that never repeats.
        &[(
            "UNIQUE (id, parent_id),",
            "UNIQUE (id, parent_id), UNIQUE (organization_id, parent_id),
       FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, parent_id),",
        )],
        &[
            (
                "parent_id INT,",
                "parent_id INT, kind TEXT NOT NULL, parent_kind TEXT,
       CHECK ((kind = 'organization') = (parent_id IS NULL)),
       CHECK ((kind = 'organization') = (parent_kind IS NULL)),
       UNIQUE (id, organization_id, kind),",
            ),
            (
                "(parent_id, organization_id) REFERENCES resources (id, organization_id)",
                "(parent_id, organization_id, parent_kind) REFERENCES resources (id, organization_id, kind)",
            ),
        ],
        // A check PostgreSQL has not validated forces nothing, alongside one
        // it has.
        &[
            (
                "parent_id INT,",
                "parent_id INT, kind TEXT NOT NULL, parent_kind TEXT,
       CHECK ((kind = 'organization') = (parent_id IS NULL)),
       CHECK ((kind = 'organization') = (parent_kind IS NULL)),
       UNIQUE (id, organization_id, kind),",
            ),
            (
                "(parent_id, organization_id) REFERENCES resources (id, organization_id)",
                "(parent_id, organization_id, parent_kind) REFERENCES resources (id, organization_id, kind)",
            ),
            (
                "\n     CREATE FUNCTION allowed()",
                "\n     ALTER TABLE resources ADD CONSTRAINT positive CHECK (id > 0) NOT VALID;
     CREATE FUNCTION allowed()",
            ),
        ],
        // The resource an item references is the one stored with it, so its
        // deferred key holds.
        &[DEFERRED_PARENT],
        &[
            DEFERRED_CASCADING_PARENT,
            (
                "REFERENCES resources (id, parent_id),",
                "REFERENCES resources (id, parent_id) ON DELETE CASCADE,",
            ),
            (
                "GRANT INSERT, SELECT, UPDATE ON items TO app;",
                "GRANT INSERT, SELECT, UPDATE ON items TO app; GRANT DELETE ON resources TO app;",
            ),
        ],
    ] {
        assert!(!reports_items_key(edits), "{edits:?}");
    }
}

const DEFERRED_PARENT: (&str, &str) = (
    "REFERENCES resources (id, organization_id));\n     CREATE FUNCTION",
    "REFERENCES resources (id, organization_id) DEFERRABLE INITIALLY DEFERRED);\n     CREATE FUNCTION",
);

const DEFERRED_CASCADING_PARENT: (&str, &str) = (
    DEFERRED_PARENT.0,
    "REFERENCES resources (id, organization_id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED);\n     CREATE FUNCTION",
);

#[test]
fn a_restrictive_read_a_broken_chain_of_foreign_keys_leaves_open_is_reported() {
    for edits in [
        &[(
            ",\n       FOREIGN KEY (parent_id, organization_id) REFERENCES resources (id, organization_id));",
            ");",
        )][..],
        &[
            (
                "parent_id INT,",
                "parent_id INT, kind TEXT NOT NULL, parent_kind TEXT,
       UNIQUE (id, organization_id, kind),",
            ),
            (
                "(parent_id, organization_id) REFERENCES resources (id, organization_id)",
                "(parent_id, organization_id, parent_kind) REFERENCES resources (id, organization_id, kind)",
            ),
        ],
        &[
            (
                "parent_id INT,",
                "parent_id INT, kind TEXT NOT NULL, parent_kind TEXT,
       CHECK ((kind = 'organization') = (parent_id IS NULL)),
       UNIQUE (id, organization_id, kind),",
            ),
            (
                "(parent_id, organization_id) REFERENCES resources (id, organization_id)",
                "(parent_id, organization_id, parent_kind) REFERENCES resources (id, organization_id, kind)",
            ),
            (
                "\n     CREATE FUNCTION allowed()",
                "\n     ALTER TABLE resources ADD CONSTRAINT parent_kind_set
       CHECK ((kind = 'organization') = (parent_kind IS NULL)) NOT VALID;
     CREATE FUNCTION allowed()",
            ),
        ],
        // Rows of a child table share no unique key with the resources.
        &[(
            "\n     CREATE FUNCTION allowed()",
            "\n     CREATE TABLE archived_resources () INHERITS (resources);
     CREATE FUNCTION allowed()",
        )],
        // A resource an item references may be deleted and inserted again
        // with another organization.
        &[
            DEFERRED_CASCADING_PARENT,
            (
                "GRANT INSERT, SELECT, UPDATE ON items TO app;",
                "GRANT INSERT, SELECT, UPDATE ON items TO app; GRANT DELETE ON resources TO app;",
            ),
        ],
        &[(
            ",\n       FOREIGN KEY (id, organization_id) REFERENCES resources (id, organization_id));\n     ALTER",
            ");\n     ALTER",
        )],
        &[(
            "id INT PRIMARY KEY, organization_id",
            "id INT NOT NULL, organization_id",
        )],
    ] {
        assert!(reports_items_key(edits), "{edits:?}");
    }
}

const ASSETS: &str = "CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
       UNIQUE (id, organization_id));
     CREATE FUNCTION allowed() RETURNS SETOF INT LANGUAGE sql SECURITY DEFINER
       SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.resources WHERE organization_id <> 7 $$;
     CREATE TABLE runs (id INT PRIMARY KEY, organization_id INT NOT NULL, status INT NOT NULL,
       UNIQUE (id, organization_id, status),
       FOREIGN KEY (id, organization_id) REFERENCES resources (id, organization_id)
         DEFERRABLE INITIALLY DEFERRED);
     CREATE TABLE assets (run_id INT NOT NULL, organization_id INT NOT NULL, status INT NOT NULL,
       name TEXT NOT NULL, CONSTRAINT assets_name UNIQUE (run_id, name),
       FOREIGN KEY (run_id, organization_id, status) REFERENCES runs (id, organization_id, status)
         DEFERRABLE INITIALLY DEFERRED);
     ALTER TABLE assets ENABLE ROW LEVEL SECURITY;
     GRANT INSERT, SELECT ON assets TO app;
     GRANT UPDATE (status) ON runs TO app;
     CREATE POLICY assets_read ON assets FOR SELECT TO app USING (run_id IN (SELECT allowed()));
     CREATE POLICY assets_write ON assets FOR INSERT TO app WITH CHECK (run_id IN (SELECT allowed()));
     CREATE POLICY assets_blocked ON assets AS RESTRICTIVE FOR ALL TO app
       USING (organization_id <> 7) WITH CHECK (organization_id <> 7);";

/// Whether `assets_name` is reported on [`ASSETS`] after `edits`, each
/// replacing the first occurrence of its text.
fn reports_assets_key(edits: &[(&str, &str)]) -> bool {
    let mut sql = ASSETS.to_owned();
    for (from, to) in edits {
        assert!(sql.contains(from), "{from}");
        sql = sql.replacen(from, to, 1);
    }
    objects(&sql).contains(&"assets.assets_name".to_owned())
}

#[test]
fn a_restrictive_read_a_deferred_key_of_the_referenced_run_pins_is_clean() {
    for edits in [
        &[][..],
        &[
            (
                "GRANT UPDATE (status) ON runs TO app;",
                "GRANT UPDATE (status), DELETE ON runs TO app;",
            ),
            (
                "REFERENCES runs (id, organization_id, status)\n         DEFERRABLE",
                "REFERENCES runs (id, organization_id, status) ON DELETE CASCADE\n         DEFERRABLE",
            ),
        ],
    ] {
        assert!(!reports_assets_key(edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_a_deferred_key_of_a_replaceable_or_moved_run_is_reported() {
    let deleting = (
        "GRANT UPDATE (status) ON runs TO app;",
        "GRANT UPDATE (status), DELETE ON runs TO app;",
    );
    for edits in [
        // A run deleted and inserted again may name another resource.
        &[deleting][..],
        &[
            deleting,
            (
                "REFERENCES runs (id, organization_id, status)\n         DEFERRABLE",
                "REFERENCES runs (id, organization_id, status) ON DELETE SET NULL\n         DEFERRABLE",
            ),
        ],
        // A run whose organization moves leaves the asset's behind.
        &[(
            "GRANT UPDATE (status) ON runs TO app;",
            "GRANT UPDATE (status, organization_id) ON runs TO app;",
        )],
        // Without the run's primary key, runs sharing the asset's run and
        // organization differ only in the status the writer may change.
        &[("runs (id INT PRIMARY KEY,", "runs (id INT NOT NULL,")],
    ] {
        assert!(reports_assets_key(edits), "{edits:?}");
    }
}

#[test]
fn an_update_moving_the_key_to_any_project_is_reported() {
    let edits = [(
        "USING (id IN (SELECT allowed()))\n       WITH CHECK (id IN (SELECT allowed()) AND project_id IN (SELECT allowed()));",
        "USING (id IN (SELECT allowed()))\n       WITH CHECK (id IN (SELECT allowed()));",
    )];
    assert!(reports_items_key(&edits));
}

const ENDPOINTS: &str = "CREATE TABLE apps (id INT PRIMARY KEY, organization_id INT NOT NULL,
       UNIQUE (organization_id, id));
     CREATE TABLE endpoints (app_id INT PRIMARY KEY, organization_id INT NOT NULL,
       FOREIGN KEY (organization_id, app_id) REFERENCES apps (organization_id, id));
     ALTER TABLE endpoints ENABLE ROW LEVEL SECURITY;
     GRANT SELECT ON apps TO app;
     GRANT SELECT, INSERT ON endpoints TO app;
     CREATE POLICY endpoints_read ON endpoints FOR SELECT TO app
       USING (organization_id = current_setting('app.organization_id')::INT);
     CREATE POLICY endpoints_write ON endpoints FOR INSERT TO app
       WITH CHECK (organization_id = current_setting('app.organization_id')::INT
         AND (organization_id, app_id) IN (SELECT organization_id, id FROM apps));";

/// Whether `endpoints_pkey` is reported on [`ENDPOINTS`] after `edits`,
/// each replacing the first occurrence of its text.
fn reports_endpoints_key(edits: &[(&str, &str)]) -> bool {
    let mut sql = ENDPOINTS.to_owned();
    for (from, to) in edits {
        assert!(sql.contains(from), "{from}");
        sql = sql.replacen(from, to, 1);
    }
    objects(&sql).contains(&"endpoints.endpoints_pkey".to_owned())
}

#[test]
fn a_key_drawn_with_the_read_column_from_one_parent_row_is_clean() {
    for edits in [
        &[][..],
        // The parent's own read policy changes nothing.
        &[(
            "GRANT SELECT ON apps TO app;",
            "ALTER TABLE apps ENABLE ROW LEVEL SECURITY;
     GRANT SELECT ON apps TO app;
     CREATE POLICY apps_read ON apps FOR SELECT TO app
       USING (organization_id = current_setting('app.organization_id')::INT);",
        )],
        &[(
            "(organization_id, app_id) IN (SELECT organization_id, id FROM apps)",
            "(app_id, organization_id) IN (SELECT app.id, app.organization_id FROM apps app)",
        )],
    ] {
        assert!(!reports_endpoints_key(edits), "{edits:?}");
    }
}

#[test]
fn a_key_whose_parent_row_does_not_fix_the_read_column_is_reported() {
    for edits in [
        &[(
            ",\n       FOREIGN KEY (organization_id, app_id) REFERENCES apps (organization_id, id));",
            ");",
        )][..],
        &[(
            "(id INT PRIMARY KEY, organization_id INT NOT NULL,\n       UNIQUE",
            "(id INT NOT NULL, organization_id INT NOT NULL,\n       UNIQUE",
        )],
        &[(
            "WITH CHECK (organization_id = current_setting('app.organization_id')::INT",
            "WITH CHECK (organization_id = current_setting('app.other_organization_id')::INT",
        )],
        &[(
            "::INT\n         AND (organization_id, app_id)",
            "::INT\n         OR (organization_id, app_id)",
        )],
        &[(
            "(organization_id, app_id) IN (SELECT organization_id, id FROM apps)",
            "app_id IN (SELECT id FROM apps)",
        )],
        &[(
            "(organization_id, app_id) IN (SELECT organization_id, id FROM apps)",
            "(organization_id, app_id) IN (SELECT id, id FROM apps)",
        )],
    ] {
        assert!(reports_endpoints_key(edits), "{edits:?}");
    }
}

/// The deployment declaring `accessor` a principal accessor.
fn principal(accessor: &str) -> Deployment {
    Deployment::default()
        .with_principal_accessor(accessor)
        .unwrap()
}

/// Object and message of every finding on organizations whose rows `app`
/// cannot read, under `deployment`, with `check` the insert check of `app`
/// and `extra` appended.
fn reported_occupancy(deployment: Deployment, check: &str, extra: &str) -> Vec<(String, String)> {
    reported_under(
        deployment,
        &format!(
            "CREATE SCHEMA authz;
             CREATE TABLE namespaces (id UUID PRIMARY KEY, user_id UUID UNIQUE NOT NULL);
             CREATE FUNCTION authz.caller_namespace() RETURNS UUID LANGUAGE sql STABLE AS $$
                 SELECT namespace.id FROM namespaces namespace
                 WHERE namespace.user_id = NULLIF(current_setting('app.user_id', true), '')::UUID
             $$;
             CREATE FUNCTION authz.namespace_of(owner UUID) RETURNS UUID LANGUAGE sql STABLE AS $$
                 SELECT owner
             $$;
             CREATE TABLE organizations (
                 namespace_id UUID NOT NULL REFERENCES namespaces (id),
                 id UUID NOT NULL,
                 owner_id UUID,
                 slug TEXT,
                 CONSTRAINT organizations_pkey PRIMARY KEY (namespace_id, id),
                 CONSTRAINT organizations_slug UNIQUE (slug)
             );
             ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
             GRANT SELECT, INSERT (namespace_id, id, owner_id) ON organizations TO app;
             CREATE POLICY organizations_select ON organizations FOR SELECT TO app USING (false);
             CREATE POLICY organizations_insert ON organizations FOR INSERT TO app
                 WITH CHECK ({check});
             {extra}"
        ),
    )
}

/// Objects of [`reported_occupancy`].
fn occupancy(deployment: Deployment, check: &str, extra: &str) -> Vec<String> {
    reported_occupancy(deployment, check, extra)
        .into_iter()
        .map(|(object, _)| object)
        .collect()
}

const CALLER: &str = "authz.caller_namespace()";
const PINNED: &str = "namespace_id = (SELECT authz.caller_namespace())";

#[test]
fn a_key_pinned_to_the_writers_principal_is_clean() {
    for check in [
        PINNED,
        "authz.caller_namespace() = organizations.namespace_id AND id IS NOT NULL",
        "(owner_id, namespace_id) = (owner_id, (SELECT authz.caller_namespace()))",
        "(authz.caller_namespace(), owner_id) = (organizations.namespace_id, owner_id)",
    ] {
        assert_eq!(
            occupancy(principal(CALLER), check, ""),
            Vec::<String>::new(),
            "{check}"
        );
        assert_eq!(
            occupancy(Deployment::default(), check, ""),
            ["organizations.organizations_pkey"],
            "{check}"
        );
    }
    assert_eq!(
        occupancy(principal("(SELECT authz.caller_namespace())"), PINNED, ""),
        Vec::<String>::new()
    );
    assert_eq!(
        occupancy(
            principal(CALLER),
            "true",
            &format!(
                "CREATE POLICY organizations_pinned ON organizations AS RESTRICTIVE FOR INSERT TO app
                     WITH CHECK ({PINNED});"
            )
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        occupancy(
            principal(CALLER),
            PINNED,
            &format!(
                "GRANT UPDATE (namespace_id, id) ON organizations TO app;
                 CREATE POLICY organizations_update ON organizations FOR UPDATE TO app
                     USING (true) WITH CHECK ({PINNED});"
            )
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_key_the_writer_may_place_outside_its_principal_is_reported() {
    for (accessor, check) in [
        (CALLER, "namespace_id IS NOT NULL"),
        (
            CALLER,
            "namespace_id = (SELECT authz.caller_namespace()) OR id IS NOT NULL",
        ),
        (
            "authz.namespace_of(owner_id)",
            "namespace_id = authz.namespace_of(owner_id)",
        ),
    ] {
        assert_eq!(
            occupancy(principal(accessor), check, ""),
            ["organizations.organizations_pkey"],
            "{check}"
        );
    }
    for extra in [
        "CREATE POLICY organizations_any ON organizations FOR INSERT TO app WITH CHECK (true);",
        "GRANT UPDATE (id) ON organizations TO app;
         CREATE POLICY organizations_update ON organizations FOR UPDATE TO app USING (true);",
    ] {
        assert_eq!(
            occupancy(principal(CALLER), PINNED, extra),
            ["organizations.organizations_pkey"],
            "{extra}"
        );
    }
    assert_eq!(
        occupancy(
            principal(CALLER),
            PINNED,
            "GRANT INSERT (slug) ON organizations TO app;"
        ),
        ["organizations.organizations_slug"]
    );
}

#[test]
fn another_client_role_writing_the_principal_column_freely_reports_the_key() {
    for writes in [
        "GRANT INSERT (namespace_id, id) ON organizations TO importer;
         CREATE POLICY organizations_import ON organizations FOR INSERT TO importer
             WITH CHECK (true);",
        "GRANT UPDATE (namespace_id) ON organizations TO importer;
         CREATE POLICY organizations_move ON organizations FOR UPDATE TO importer
             USING (true);",
    ] {
        let findings = reported_occupancy(
            principal(CALLER).with_app_role("importer"),
            PINNED,
            &format!("CREATE ROLE importer; GRANT SELECT ON organizations TO importer; {writes}"),
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        let (object, message) = &findings[0];
        assert_eq!(object, "organizations.organizations_pkey");
        assert!(message.contains("'app' through INSERT"), "{message}");
    }
}

#[test]
fn a_key_within_rows_declared_readable_is_clean() {
    let schema = "CREATE TABLE resources (namespace_id INT NOT NULL, id INT NOT NULL,
          organization_id INT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY (namespace_id, id));
        CREATE FUNCTION resources_with(min_role TEXT) RETURNS TABLE (namespace_id INT, id INT)
          LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT namespace_id, id FROM resources $$;
        CREATE FUNCTION organization_readers() RETURNS SETOF INT
          LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT organization_id FROM resources $$;
        CREATE FUNCTION residual_reads() RETURNS TABLE (namespace_id INT, id INT)
          LANGUAGE sql STABLE SECURITY DEFINER AS $$
          SELECT namespace_id, id FROM resources WHERE kind <> 'organization' $$;
        ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
        CREATE POLICY resources_select ON resources FOR SELECT TO app
          USING ((kind = 'ownable' AND organization_id IN (SELECT organization_readers()))
            OR (namespace_id, id) IN (SELECT * FROM residual_reads()));
        CREATE POLICY resources_insert ON resources FOR INSERT TO app
          WITH CHECK ((namespace_id, id) IN (SELECT * FROM resources_with('writer')));
        GRANT SELECT, INSERT ON resources TO app;";
    let deployment = |condition: Option<&str>| {
        let deployment = Deployment::default()
            .with_set_within("resources_with('writer')", "resources_with('reader')")
            .unwrap();
        match condition {
            Some(condition) => deployment
                .with_readable_rows("public", "resources", condition)
                .unwrap(),
            None => deployment,
        }
    };
    assert_eq!(
        objects_under(deployment(None), schema),
        ["resources.resources_pkey"]
    );
    assert_eq!(
        objects_under(
            deployment(Some(
                "(namespace_id, id) IN (SELECT * FROM resources_with('reader'))"
            )),
            schema
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        objects_under(deployment(Some("kind = 'ownable'")), schema),
        ["resources.resources_pkey"]
    );
}

const TAGS: &str = "CREATE SCHEMA authz;
     CREATE TABLE organizations (id UUID PRIMARY KEY);
     CREATE TABLE resources (id UUID PRIMARY KEY,
       organization_id UUID NOT NULL REFERENCES organizations, UNIQUE (id, organization_id));
     CREATE TABLE blocked (id UUID PRIMARY KEY REFERENCES organizations);
     CREATE TABLE allowed (resource_id UUID PRIMARY KEY, organization_id UUID NOT NULL,
       FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));
     CREATE TABLE tags (resource_id UUID CONSTRAINT tags_pkey PRIMARY KEY,
       organization_id UUID NOT NULL,
       FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));
     GRANT SELECT ON organizations, resources, blocked, allowed TO app;
     GRANT SELECT, INSERT ON tags TO app;
     CREATE FUNCTION authz.blocking_organizations() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.blocked $$;
     CREATE FUNCTION authz.granted_organizations() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.organizations
       WHERE id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;
     CREATE FUNCTION authz.granted_resources() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT resource_id FROM public.allowed
       WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;
     CREATE FUNCTION authz.resources_with() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.resources
       WHERE id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;
     ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
     CREATE POLICY tags_select ON tags FOR SELECT TO app
       USING (resource_id IN (SELECT * FROM authz.resources_with()));
     CREATE POLICY tags_insert ON tags FOR INSERT TO app
       WITH CHECK (resource_id IN (SELECT * FROM authz.resources_with()));
     CREATE POLICY tags_blocked ON tags AS RESTRICTIVE FOR ALL TO app
       USING (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()))
       WITH CHECK (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()));";

/// Whether `tags_pkey` is reported on [`TAGS`] after `edits`, as [`edited`]
/// applies them.
fn reports_tags_key(edits: &[(&str, &str)]) -> bool {
    reports_tags_key_on(&edited(TAGS, edits))
}

#[test]
fn a_restrictive_read_every_source_of_a_helper_excludes_is_clean() {
    for edits in [
        &[][..],
        &[(
            "\n         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;",
            " $$;",
        )],
        &[(
            "WHERE id IN (SELECT * FROM authz.granted_resources())\n         OR",
            "WHERE id = ANY (ARRAY(SELECT authz.granted_resources())) OR",
        )],
        &[
            (
                "CREATE TABLE allowed (resource_id UUID PRIMARY KEY, organization_id UUID NOT NULL,",
                "CREATE TABLE allowed (resource_id UUID PRIMARY KEY, organization_id UUID NOT NULL,
       namespace_id UUID NOT NULL,",
            ),
            (
                "SELECT resource_id FROM public.allowed",
                "SELECT resource_id FROM public.allowed JOIN public.organizations
         ON organizations.id = allowed.namespace_id",
            ),
        ],
    ] {
        assert!(!reports_tags_key(edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_a_source_of_a_helper_leaves_open_is_reported() {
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
            "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
            "WHERE organization_id NOT IN (SELECT * FROM authz.granted_organizations()) $$;",
        )],
        // The grant may name a resource of another organization.
        &[(
            "FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));\n     CREATE TABLE tags",
            "FOREIGN KEY (resource_id) REFERENCES resources (id));\n     CREATE TABLE tags",
        )],
        &[
            (
                "CREATE TABLE allowed (resource_id UUID PRIMARY KEY",
                "CREATE TABLE allowed (resource_id UUID PRIMARY KEY, other_id UUID NOT NULL",
            ),
            (
                "SELECT resource_id FROM public.allowed",
                "SELECT other_id FROM public.allowed",
            ),
        ],
    ] {
        assert!(reports_tags_key(edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_a_helper_draws_through_subqueries_excluding_it_is_clean() {
    for edits in [
        &[(
            "WHERE id IN (SELECT * FROM authz.granted_resources())",
            "WHERE id IN (SELECT * FROM authz.granted_resources()
         UNION (SELECT * FROM authz.granted_resources()))",
        )][..],
        // The literal and the blocked organization constrain nothing drawn.
        &[(
            "WHERE id IN (SELECT * FROM authz.granted_resources())",
            "WHERE (id, '00000000-0000-0000-0000-000000000000'::uuid) IN (
         SELECT granted.granted, blocking.blocking
         FROM authz.granted_resources() granted, authz.blocking_organizations() blocking)",
        )],
        &[(
            "WHERE id IN (SELECT * FROM authz.granted_resources())",
            "WHERE id IN (SELECT granted.granted FROM authz.granted_resources() granted
         WHERE granted.granted IN (SELECT * FROM authz.granted_resources()))",
        )],
    ] {
        assert!(!reports_tags_key(edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_a_helper_draws_from_rows_it_cannot_bound_is_reported() {
    for edits in [
        &[(
            "WHERE id IN (SELECT * FROM authz.granted_resources())",
            "WHERE id IN (WITH granted AS (SELECT resource_id FROM public.allowed)
         SELECT * FROM granted)",
        )][..],
        &[(
            "WHERE id IN (SELECT * FROM authz.granted_resources())",
            "WHERE id IN (SELECT * FROM authz.granted_resources()
         UNION VALUES (gen_random_uuid()))",
        )],
        &[(
            "WHERE id IN (SELECT * FROM authz.granted_resources())",
            "WHERE id = ANY (ARRAY(SELECT gen_random_uuid()))",
        )],
        &[(
            "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
            "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations())
       UNION VALUES (gen_random_uuid()) $$;",
        )],
        &[(
            "SELECT resource_id FROM public.allowed",
            "VALUES (gen_random_uuid()) UNION SELECT resource_id FROM public.allowed",
        )],
        // The pair's second column reads every resource.
        &[
            (
                "     CREATE FUNCTION authz.resources_with()",
                "     CREATE FUNCTION authz.pair() RETURNS TABLE (a UUID, b UUID) LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT granted.granted, r.id FROM authz.granted_resources() granted, public.resources r $$;
     CREATE FUNCTION authz.resources_with()",
            ),
            (
                "WHERE id IN (SELECT * FROM authz.granted_resources())",
                "WHERE id IN (SELECT p.b FROM authz.pair() p)",
            ),
        ],
        // An arm reading a table states nothing inside a definer.
        &[(
            "\n         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;",
            "\n         OR EXISTS (SELECT 1 FROM public.blocked) $$;",
        )],
        // The grant pairs any resource with any organization.
        &[(
            "SELECT id FROM public.resources\n       WHERE id IN (SELECT * FROM authz.granted_resources())",
            "SELECT resources.id FROM public.resources, public.organizations
       WHERE (resources.id, organizations.id) IN (
         SELECT allowed.resource_id, allowed.organization_id FROM public.allowed)",
        )],
        // The helper draws from itself.
        &[
            UNCHECKED_BODIES,
            (
                "\n         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;",
                "\n         OR id = ANY (ARRAY(SELECT authz.resources_with())) $$;",
            ),
        ],
    ] {
        assert!(reports_tags_key(edits), "{edits:?}");
    }
}

/// Whether `tags_pkey` is reported on [`TAGS`] with `granted_resources` also
/// meeting, joined to its own filter by `joined`, a filter drawing
/// `resource_id` from `resources_with`, which draws from it in turn.
fn reports_self_drawn_tags_key(joined: &str) -> Vec<bool> {
    [
        "resource_id IN (SELECT * FROM authz.resources_with())",
        "resource_id = ANY (ARRAY(SELECT authz.resources_with()))",
    ]
    .into_iter()
    .map(|drawn| {
        reports_tags_key(&[
            UNCHECKED_BODIES,
            (
                "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
                &format!(
                    "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations())
         {joined} {drawn} $$;"
                ),
            ),
        ])
    })
    .collect()
}

#[test]
fn a_restrictive_read_a_helper_drawing_from_itself_beside_its_exclusion_is_clean() {
    assert_eq!(reports_self_drawn_tags_key("AND"), [false, false]);
}

#[test]
fn a_restrictive_read_a_helper_drawing_from_itself_instead_of_its_exclusion_is_reported() {
    assert_eq!(reports_self_drawn_tags_key("OR"), [true, true]);
}

const WALKED_TAGS: &str = "CREATE SCHEMA authz;
     CREATE TABLE organizations (id UUID PRIMARY KEY);
     CREATE TABLE resources (id UUID PRIMARY KEY,
       organization_id UUID NOT NULL REFERENCES organizations, parent_id UUID,
       UNIQUE (id, organization_id),
       FOREIGN KEY (parent_id, organization_id) REFERENCES resources (id, organization_id));
     CREATE TABLE blocked (id UUID PRIMARY KEY REFERENCES organizations);
     CREATE TABLE allowed (resource_id UUID PRIMARY KEY, organization_id UUID NOT NULL,
       role TEXT NOT NULL,
       FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));
     CREATE TABLE tags (resource_id UUID CONSTRAINT tags_pkey PRIMARY KEY,
       organization_id UUID NOT NULL,
       FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));
     GRANT SELECT ON organizations, resources, blocked, allowed TO app;
     GRANT SELECT, INSERT ON tags TO app;
     CREATE FUNCTION authz.blocking_organizations() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.blocked $$;
     CREATE FUNCTION authz.granted_resources(min_role TEXT) RETURNS TABLE (id UUID)
       LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT resource_id FROM public.allowed
       WHERE role = min_role
         AND organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;
     CREATE FUNCTION authz.containers_with(min_role TEXT) RETURNS TABLE (id UUID)
       LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       WITH RECURSIVE reached (id) AS (
         SELECT granted.id FROM authz.granted_resources(min_role) granted
         UNION
         SELECT child.id FROM reached JOIN public.resources child
           ON child.parent_id = reached.id
       )
       SELECT reached.id FROM reached $$;
     CREATE FUNCTION authz.resources_with() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.resources
       WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;
     ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
     CREATE POLICY tags_select ON tags FOR SELECT TO app
       USING (resource_id IN (SELECT * FROM authz.resources_with()));
     CREATE POLICY tags_insert ON tags FOR INSERT TO app
       WITH CHECK (resource_id IN (SELECT * FROM authz.resources_with()));
     CREATE POLICY tags_blocked ON tags AS RESTRICTIVE FOR ALL TO app
       USING (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()))
       WITH CHECK (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()));";

/// Whether `tags_pkey` is reported on [`WALKED_TAGS`] after `edits`, as
/// [`edited`] applies them.
fn reports_walked_tags_key(edits: &[(&str, &str)]) -> bool {
    reports_tags_key_on(&edited(WALKED_TAGS, edits))
}

#[test]
fn a_restrictive_read_every_seed_of_a_walk_keeping_the_organization_excludes_is_clean() {
    for edits in [
        &[][..],
        &[(
            "WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;",
            "WHERE id = ANY (ARRAY(SELECT authz.containers_with('reader'))) $$;",
        )],
        &[(
            "ON child.parent_id = reached.id\n",
            "ON reached.id = child.parent_id\n",
        )],
    ] {
        assert!(!reports_walked_tags_key(edits), "{edits:?}");
    }
}

#[test]
fn a_restrictive_read_a_walk_may_leave_is_reported() {
    for edits in [
        // A seed keeps rows of blocked organizations.
        &[(
            "AND organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
            "$$;",
        )][..],
        // A step may reach a child of another organization.
        &[(
            "FOREIGN KEY (parent_id, organization_id) REFERENCES resources (id, organization_id));",
            "FOREIGN KEY (parent_id) REFERENCES resources (id));",
        )],
        // A step may reach any resource.
        &[(
            "ON child.parent_id = reached.id\n",
            "ON child.parent_id IS NOT NULL\n",
        )],
    ] {
        assert!(reports_walked_tags_key(edits), "{edits:?}");
    }
}

#[test]
fn a_walk_drawn_with_its_ordinality_is_clean() {
    assert!(!reports_walked_tags_key(ORDINALITY_EDITS));
}

#[test]
fn a_walk_drawn_with_its_ordinality_leaves_open_is_reported() {
    assert!(reports_walked_tags_key(
        &[
            ORDINALITY_EDITS,
            &[(
                "AND organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
                "$$;",
            )],
        ]
        .concat()
    ));
}

/// Edits drawing [`WALKED_TAGS`]'s walk with its ordinality, which a column
/// of resources holds.
const ORDINALITY_EDITS: &[(&str, &str)] = &[
    (
        "parent_id UUID,\n",
        "parent_id UUID, seq BIGINT NOT NULL,\n",
    ),
    (
        "WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;",
        "WHERE (id, seq) IN (SELECT walked.id, walked.n
         FROM authz.containers_with('reader') WITH ORDINALITY AS walked (id, n)) $$;",
    ),
];

#[test]
fn a_walk_its_step_aliases_under_more_columns_than_it_has_is_reported() {
    // PostgreSQL refuses the step only when it checks the body.
    assert!(reports_walked_tags_key(&[
        (
            "CREATE SCHEMA authz;",
            "SET check_function_bodies = false; CREATE SCHEMA authz;",
        ),
        (
            "SELECT child.id FROM reached JOIN public.resources child
           ON child.parent_id = reached.id",
            "SELECT child.id FROM reached AS r (id, extra) JOIN public.resources child
           ON child.parent_id = r.extra",
        ),
    ]));
}

/// The policies of [`TAGS`], drawing from `authz.l0a()`.
const L0A_TAGS_POLICIES: &str = "ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
     CREATE POLICY tags_select ON tags FOR SELECT TO app
       USING (resource_id IN (SELECT * FROM authz.l0a()));
     CREATE POLICY tags_insert ON tags FOR INSERT TO app
       WITH CHECK (resource_id IN (SELECT * FROM authz.l0a()));
     CREATE POLICY tags_blocked ON tags AS RESTRICTIVE FOR ALL TO app
       USING (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()))
       WITH CHECK (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()));";

/// The definition of the helper `authz.{name}()` returning what `body`
/// selects.
fn helper(name: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION authz.{name}() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ {body} $$;\n"
    )
}

/// [`TAGS`] up to `resources_with`, with its policies drawing from `depth`
/// levels of pairs of helpers over `level_table`, each drawing from either
/// helper of the next level, as an `OR` of two filters or, when `union` is
/// set, a `UNION` of two selects. The first level reads `resources`, and the
/// last level's helpers select `last`.
fn layered_tags(depth: usize, level_table: &str, union: bool, last: &str) -> String {
    let (tables, _) = TAGS
        .split_once("     CREATE FUNCTION authz.resources_with()")
        .expect("TAGS declares resources_with");
    let mut sql = format!(
        "{tables}CREATE TABLE links (id UUID PRIMARY KEY);\nGRANT SELECT ON links TO app;\n"
    );
    for name in ["a", "b"] {
        sql.push_str(&helper(&format!("l{depth}{name}"), last));
    }
    for level in (0..depth).rev() {
        let next = level + 1;
        let table = if level == 0 { "resources" } else { level_table };
        let body = if union {
            format!(
                "SELECT id FROM public.{table} WHERE id IN (SELECT * FROM authz.l{next}a())
       UNION SELECT id FROM public.{table} WHERE id IN (SELECT * FROM authz.l{next}b())"
            )
        } else {
            format!(
                "SELECT id FROM public.{table}
       WHERE id IN (SELECT * FROM authz.l{next}a()) OR id IN (SELECT * FROM authz.l{next}b())"
            )
        };
        for name in ["a", "b"] {
            sql.push_str(&helper(&format!("l{level}{name}"), &body));
        }
    }
    sql.push_str(L0A_TAGS_POLICIES);
    sql
}

/// Grants of resources outside blocked organizations.
const UNBLOCKED_GRANTS: &str = "SELECT resource_id FROM public.allowed
       WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations())";

/// Resources outside blocked organizations.
const UNBLOCKED_RESOURCES: &str = "SELECT id FROM public.resources
       WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations())";

/// Whether `tags_pkey` is reported on `sql`.
fn reports_tags_key_on(sql: &str) -> bool {
    objects(sql).contains(&"tags.tags_pkey".to_owned())
}

#[test]
fn a_restrictive_read_deeply_nested_helpers_every_source_of_which_excludes_is_clean() {
    for sql in [
        layered_tags(10, "resources", false, UNBLOCKED_GRANTS),
        layered_tags(10, "links", false, UNBLOCKED_RESOURCES),
        layered_tags(16, "links", true, GRANTED_RESOURCES),
    ] {
        assert!(!reports_tags_key_on(&sql), "{sql}");
    }
}

#[test]
fn a_restrictive_read_a_deeply_nested_helper_source_leaves_open_is_reported() {
    for sql in [
        layered_tags(
            10,
            "resources",
            false,
            "SELECT resource_id FROM public.allowed",
        ),
        layered_tags(10, "links", false, "SELECT id FROM public.resources"),
        layered_tags(16, "links", true, "SELECT id FROM public.resources"),
    ] {
        assert!(reports_tags_key_on(&sql), "{sql}");
    }
}

/// [`TAGS`] with `resources_with` also meeting `guards` disjunctions, each
/// drawing from `drawn` or holding a value in `organization_id`.
fn guarded_tags(guards: usize, drawn: &str) -> String {
    let predicate = "WHERE id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;";
    let guard = format!("(id IN ({drawn}) OR organization_id IS NOT NULL) AND ");
    let guarded = format!(
        "WHERE {}(id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations())) $$;",
        guard.repeat(guards)
    );
    let junk = helper("junk", "SELECT id FROM public.resources");
    TAGS.replacen(predicate, &guarded, 1).replacen(
        "     CREATE FUNCTION authz.resources_with()",
        &format!("{junk}     CREATE FUNCTION authz.resources_with()"),
        1,
    )
}

#[test]
fn a_restrictive_read_a_helper_excludes_behind_guards_is_clean() {
    for drawn in [
        "SELECT r.id FROM public.resources r",
        "SELECT * FROM authz.junk()",
    ] {
        assert!(!reports_tags_key_on(&guarded_tags(5, drawn)), "{drawn}");
    }
}

#[test]
fn a_restrictive_read_a_helper_leaves_open_behind_guards_is_reported() {
    for drawn in [
        "SELECT r.id FROM public.resources r",
        "SELECT * FROM authz.junk()",
    ] {
        let sql = guarded_tags(5, drawn).replacen(
            "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
            "$$;",
            1,
        );
        assert!(reports_tags_key_on(&sql), "{drawn}");
    }
}

#[test]
fn a_walk_beside_an_item_shadowing_its_edge_is_reported() {
    assert!(reports_walked_tags_key(&[
        (
            "SET search_path = pg_catalog, pg_temp AS $$
       WITH RECURSIVE reached (id) AS (",
            "SET search_path = public, pg_temp AS $$
       WITH RECURSIVE resources (id, organization_id, parent_id) AS (
         SELECT c.id, c.organization_id, p.id FROM public.resources c CROSS JOIN public.resources p
       ), reached (id) AS (",
        ),
        ("JOIN public.resources child", "JOIN resources child"),
    ]));
}

/// Edits turning [`WALKED_TAGS`]'s walk into one over the identifier and
/// the organization of each resource.
const TWO_COLUMN_WALK_EDITS: &[(&str, &str)] = &[
    (
        "containers_with(min_role TEXT) RETURNS TABLE (id UUID)",
        "containers_with(min_role TEXT) RETURNS TABLE (id UUID, organization_id UUID)",
    ),
    (
        "WITH RECURSIVE reached (id) AS (",
        "WITH RECURSIVE reached (id, organization_id) AS (",
    ),
    (
        "SELECT granted.id FROM authz.granted_resources(min_role) granted",
        "SELECT r.id, r.organization_id FROM public.resources r
         WHERE r.id IN (SELECT * FROM authz.granted_resources(min_role))",
    ),
    (
        "SELECT child.id FROM reached",
        "SELECT child.id, child.organization_id FROM reached",
    ),
    (
        "ON child.parent_id = reached.id\n",
        "ON child.parent_id = reached.id AND child.organization_id = reached.organization_id\n",
    ),
    (
        "SELECT reached.id FROM reached $$;",
        "SELECT reached.id, reached.organization_id FROM reached $$;",
    ),
];

/// Edits naming [`WALKED_TAGS`]'s walk parameter `parent_id`, which the step
/// leaves to the column of that name.
const SHADOWED_PARAMETER_EDITS: &[(&str, &str)] = &[
    (
        "containers_with(min_role TEXT)",
        "containers_with(parent_id TEXT)",
    ),
    (
        "authz.granted_resources(min_role) granted",
        "authz.granted_resources(parent_id) granted",
    ),
    (
        "ON child.parent_id = reached.id\n",
        "ON parent_id = reached.id\n",
    ),
];

/// The edit leaving PostgreSQL's checks of function bodies off.
const UNCHECKED_BODIES: (&str, &str) = (
    "CREATE SCHEMA authz;",
    "SET check_function_bodies = false; CREATE SCHEMA authz;",
);

#[test]
fn a_walk_drawn_whole_is_clean() {
    for edits in [
        [
            TWO_COLUMN_WALK_EDITS,
            &[(
                "WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;",
                "WHERE (id, organization_id) IN (SELECT * FROM authz.containers_with('reader')) $$;",
            )],
        ]
        .concat(),
        [
            TWO_COLUMN_WALK_EDITS,
            &[
                (
                    "WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;",
                    "WHERE (id, organization_id) IN (SELECT * FROM authz.containers_with('reader')) $$;",
                ),
                (
                    "ON child.parent_id = reached.id AND child.organization_id = reached.organization_id\n",
                    "ON (child.parent_id, child.organization_id) = (reached.id, reached.organization_id)\n",
                ),
            ],
        ]
        .concat(),
        vec![(
            "WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;",
            "WHERE id IN (SELECT * FROM authz.containers_with('reader'))
         OR id = ANY (ARRAY(SELECT authz.containers_with('reader'))) $$;",
        )],
        SHADOWED_PARAMETER_EDITS.to_vec(),
    ] {
        assert!(!reports_walked_tags_key(&edits), "{edits:?}");
    }
}

#[test]
fn a_walk_drawn_in_part_is_reported() {
    assert!(reports_walked_tags_key(
        &[
            TWO_COLUMN_WALK_EDITS,
            &[(
                "WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;",
                "WHERE id IN (SELECT walked.id FROM authz.containers_with('reader') walked) $$;",
            )],
        ]
        .concat()
    ));
}

#[test]
fn a_walk_leaving_the_organization_is_reported() {
    for edits in [
        // No foreign key keeps a child in its parent's organization.
        &[(
            "UNIQUE (id, organization_id),
       FOREIGN KEY (parent_id, organization_id) REFERENCES resources (id, organization_id));",
            "UNIQUE (id, organization_id));",
        )][..],
        // A tag may name a resource of another organization.
        &[(
            "FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));\n     GRANT",
            "FOREIGN KEY (resource_id) REFERENCES resources (id));\n     GRANT",
        )],
        // A tag drawn straight from the walk may name a resource of another
        // organization.
        &[
            (
                "FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));\n     GRANT",
                "FOREIGN KEY (resource_id) REFERENCES resources (id));\n     GRANT",
            ),
            (
                "USING (resource_id IN (SELECT * FROM authz.resources_with()));",
                "USING (resource_id = ANY (ARRAY(SELECT authz.containers_with('reader'))));",
            ),
            (
                "WITH CHECK (resource_id IN (SELECT * FROM authz.resources_with()));",
                "WITH CHECK (resource_id = ANY (ARRAY(SELECT authz.containers_with('reader'))));",
            ),
        ],
        // A resource drawn through its parent may lie in another organization.
        &[
            (
                "FOREIGN KEY (parent_id, organization_id) REFERENCES resources (id, organization_id));",
                "FOREIGN KEY (parent_id) REFERENCES resources (id));",
            ),
            (
                "WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;",
                "WHERE parent_id = ANY (ARRAY(SELECT authz.containers_with('reader'))) $$;",
            ),
        ],
        // A walk over grants from a seed reading every grant.
        &[
            (
                "AND organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
                "$$;",
            ),
            (
                "SELECT child.id FROM reached JOIN public.resources child
           ON child.parent_id = reached.id",
                "SELECT child.resource_id FROM reached JOIN public.allowed child
           ON child.resource_id = reached.id",
            ),
        ],
        // A seed reads every resource.
        &[(
            "SELECT granted.id FROM authz.granted_resources(min_role) granted",
            "SELECT r.id FROM public.resources r LEFT JOIN public.blocked b ON b.id = r.organization_id",
        )],
    ] {
        assert!(reports_walked_tags_key(edits), "{edits:?}");
    }
}

#[test]
fn a_walk_the_rule_cannot_read_is_reported() {
    let two_columns = |edits: &[(&'static str, &'static str)]| {
        [TWO_COLUMN_WALK_EDITS, edits, &[(
            "WHERE id IN (SELECT * FROM authz.containers_with('reader')) $$;",
            "WHERE (id, organization_id) IN (SELECT * FROM authz.containers_with('reader')) $$;",
        )]]
        .concat()
    };
    for edits in [
        vec![(
            "SET search_path = pg_catalog, pg_temp AS $$\n       WITH RECURSIVE",
            "SET search_path = pg_catalog, pg_temp SET work_mem = '64kB' AS $$\n       WITH RECURSIVE",
        )],
        vec![
            (
                "WITH RECURSIVE reached (id) AS (",
                "WITH RECURSIVE reached AS (",
            ),
            (
                "SELECT reached.id FROM reached $$;",
                "SELECT * FROM reached $$;",
            ),
        ],
        vec![
            UNCHECKED_BODIES,
            (
                "SELECT child.id FROM reached JOIN public.resources child",
                "SELECT child.* FROM reached JOIN (SELECT id, parent_id FROM public.resources) child",
            ),
        ],
        vec![
            (
                "UNION\n         SELECT child.id",
                "UNION\n         (SELECT child.id",
            ),
            (
                "ON child.parent_id = reached.id\n       )",
                "ON child.parent_id = reached.id)\n       )",
            ),
        ],
        vec![
            UNCHECKED_BODIES,
            (
                "SELECT granted.id FROM authz.granted_resources(min_role) granted",
                "SELECT granted.id, granted.id FROM authz.granted_resources(min_role) granted",
            ),
        ],
        vec![(
            "SELECT child.id FROM reached JOIN public.resources child",
            "SELECT child.id FROM reached LEFT JOIN public.resources child",
        )],
        vec![(
            "SELECT child.id FROM reached",
            "SELECT COALESCE(child.id, reached.id) FROM reached",
        )],
        vec![
            (
                "     CREATE FUNCTION authz.containers_with",
                "     CREATE FUNCTION authz.either() RETURNS SETOF UUID LANGUAGE sql STABLE
       SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT id FROM public.resources UNION SELECT id FROM public.organizations $$;
     CREATE FUNCTION authz.containers_with",
            ),
            (
                "SELECT child.id FROM reached JOIN public.resources child
           ON child.parent_id = reached.id",
                "SELECT child.child FROM reached JOIN authz.either() child
           ON child.child = reached.id",
            ),
        ],
        two_columns(&[(
            "SELECT child.id, child.organization_id FROM reached JOIN public.resources child
           ON child.parent_id = reached.id",
            "SELECT child.id, parent.organization_id FROM reached JOIN public.resources child
           ON child.parent_id = reached.id JOIN public.resources parent ON parent.id = reached.id",
        )]),
        two_columns(&[
            UNCHECKED_BODIES,
            (
                "SELECT child.id, child.organization_id FROM reached",
                "SELECT child.id FROM reached",
            ),
        ]),
    ] {
        assert!(reports_walked_tags_key(&edits), "{edits:?}");
    }
}

/// [`TAGS`] with `granted_resources` reading every grant and `resources_with`
/// also drawing from `authz.fan24()`, at the end of a chain of 24 helpers
/// each running `fan` over the one below it, named in it by `{below}`, down
/// to `authz.fan0()`, which runs `bottom`.
fn fanned_tags(fan: &str, bottom: &str) -> String {
    let mut fans = helper("fan0", bottom);
    for level in 1..=24 {
        let below = (level - 1).to_string();
        fans.push_str(&helper(
            &format!("fan{level}"),
            &fan.replace("{below}", &below),
        ));
    }
    TAGS.replacen(
        "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
        "$$;",
        1,
    )
    .replacen(
        "     CREATE FUNCTION authz.resources_with()",
        &format!("{fans}     CREATE FUNCTION authz.resources_with()"),
        1,
    )
    .replacen(
        "WHERE id IN (SELECT * FROM authz.granted_resources())",
        &format!(
            "WHERE {}id IN (SELECT * FROM authz.granted_resources())",
            "id IN (SELECT * FROM authz.fan24()) AND ".repeat(8)
        ),
        1,
    )
}

const UNION_FAN: &str =
    "SELECT f.f FROM authz.fan{below}() f UNION SELECT g.g FROM authz.fan{below}() g";
const JOIN_FAN: &str =
    "SELECT f.f FROM authz.fan{below}() f JOIN authz.fan{below}() g ON f.f = g.g";
const CROSS_FAN: &str =
    "SELECT f.f FROM authz.fan{below}() f, authz.fan{below}() g WHERE f.f = g.g";
const DRAWN_FAN: &str = "SELECT id FROM public.resources
     WHERE id IN (SELECT g.g FROM authz.fan{below}() f JOIN authz.fan{below}() g ON f.f = g.g)";

#[test]
fn a_restrictive_read_a_widely_fanned_helper_leaves_open_is_reported() {
    for fan in [UNION_FAN, JOIN_FAN, CROSS_FAN, DRAWN_FAN] {
        let sql = fanned_tags(fan, "SELECT id FROM public.resources");
        assert!(reports_tags_key_on(&sql), "{fan}");
    }
}

#[test]
fn a_restrictive_read_a_deeply_joined_helper_excludes_is_clean() {
    for fan in [JOIN_FAN, CROSS_FAN, DRAWN_FAN] {
        let sql = fanned_tags(
            fan,
            "SELECT id FROM public.resources
             WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations())",
        );
        assert!(!reports_tags_key_on(&sql), "{fan}");
    }
}

/// `guards` conjoined disjunctions on the status of a resource, each telling
/// nothing of its organization, each followed by `AND`.
fn status_guards(guards: usize) -> String {
    let mut guarded = String::new();
    for guard in 0..guards {
        write!(
            guarded,
            "(id IN (SELECT r.id FROM public.resources r WHERE r.status = 's{guard}')
               OR status = 's{guard}') AND "
        )
        .expect("writing to a String succeeds");
    }
    guarded
}

/// [`TAGS`] with suspended organizations excluded beside blocked ones, and
/// `resources_with` keeping each resource that passes `guards` disjunctions
/// telling nothing of its organization, and whose organization is
/// unblocked, or is drawn from `authz.both_excluded()`, and is unsuspended,
/// or is drawn from `authz.{suspended_or}()`.
fn paired_tags(guards: usize, suspended_or: &str) -> String {
    let guarded = status_guards(guards);
    let excluded = "organization_id NOT IN (SELECT * FROM authz.blocking_organizations())
         AND organization_id NOT IN (SELECT * FROM authz.suspended_organizations())";
    let helpers = [
        helper("suspended_organizations", "SELECT id FROM public.suspended"),
        helper(
            "both_excluded",
            &format!("SELECT resource_id FROM public.allowed WHERE {excluded}"),
        ),
        helper("every_resource", "SELECT id FROM public.resources"),
    ]
    .concat();
    edited(
        TAGS,
        &[
            (
                "REFERENCES organizations, UNIQUE",
                "REFERENCES organizations, status TEXT, UNIQUE",
            ),
            (
                "GRANT SELECT ON organizations, resources, blocked, allowed TO app;",
                "CREATE TABLE suspended (id UUID PRIMARY KEY REFERENCES organizations);
                 GRANT SELECT ON organizations, resources, blocked, allowed, suspended TO app;",
            ),
            (
                "     CREATE FUNCTION authz.resources_with()",
                &format!("{helpers}     CREATE FUNCTION authz.resources_with()"),
            ),
            (
                "WHERE id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;",
                &format!(
                    "WHERE {guarded}
                       (organization_id NOT IN (SELECT * FROM authz.blocking_organizations())
                         OR id IN (SELECT * FROM authz.both_excluded()))
                       AND (organization_id NOT IN (SELECT * FROM authz.suspended_organizations())
                         OR id IN (SELECT * FROM authz.{suspended_or}())) $$;"
                ),
            ),
            (
                "USING (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()))",
                &format!("USING ({excluded})"),
            ),
            (
                "WITH CHECK (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()));",
                &format!("WITH CHECK ({excluded});"),
            ),
        ],
    )
}

#[test]
fn a_restrictive_read_two_disjunctions_beside_many_others_settle_is_clean() {
    assert!(!reports_tags_key_on(&paired_tags(24, "both_excluded")));
}

#[test]
fn a_restrictive_read_one_of_two_disjunctions_beside_many_others_leaves_open_is_reported() {
    assert!(reports_tags_key_on(&paired_tags(24, "every_resource")));
}

/// [`TAGS`] with `resources_with` keeping each resource that passes the
/// `guarded` conjuncts and `kept`, and the restrictive policy admitting a
/// tag that meets `admitted`. Granted resources are `authz.xs()`, and shared
/// ones `authz.ys()`.
fn guarded_disjunctions_tags(guarded: &str, kept: &str, admitted: &str) -> String {
    let helpers = [
        helper("xs", "SELECT resource_id FROM public.allowed"),
        helper(
            "ys",
            "SELECT id FROM public.resources WHERE status = 'shared'",
        ),
    ]
    .concat();
    edited(
        TAGS,
        &[
            (
                "REFERENCES organizations, UNIQUE",
                "REFERENCES organizations, status TEXT, UNIQUE",
            ),
            (
                "     CREATE FUNCTION authz.resources_with()",
                &format!("{helpers}     CREATE FUNCTION authz.resources_with()"),
            ),
            (
                "WHERE id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;",
                &format!("WHERE {guarded}{kept} $$;"),
            ),
            (
                "USING (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()))",
                &format!("USING ({admitted})"),
            ),
            (
                "WITH CHECK (organization_id NOT IN (SELECT * FROM authz.blocking_organizations()));",
                &format!("WITH CHECK ({admitted});"),
            ),
        ],
    )
}

const UNBLOCKED: &str = "organization_id NOT IN (SELECT * FROM authz.blocking_organizations())";
const UNBLOCKED_OR_GRANTED: &str =
    "(organization_id NOT IN (SELECT * FROM authz.blocking_organizations())
     OR id IN (SELECT * FROM authz.xs()))";
const UNBLOCKED_OR_SHARED: &str =
    "(organization_id NOT IN (SELECT * FROM authz.blocking_organizations())
     OR id IN (SELECT * FROM authz.ys()))";
const GRANTED_AND_SHARED: &str =
    "(resource_id IN (SELECT * FROM authz.xs()) AND resource_id IN (SELECT * FROM authz.ys()))";

#[test]
fn a_restrictive_read_two_disjunctions_behind_others_settle_jointly_is_clean() {
    for guarded in [String::new(), status_guards(8)] {
        let sql = guarded_disjunctions_tags(
            &guarded,
            &format!("{UNBLOCKED_OR_GRANTED} AND {UNBLOCKED_OR_SHARED}"),
            &format!("{UNBLOCKED} OR {GRANTED_AND_SHARED}"),
        );
        assert!(!reports_tags_key_on(&sql), "{guarded}");
    }
}

#[test]
fn a_restrictive_read_two_disjunctions_behind_others_leave_open_is_reported() {
    for guarded in [String::new(), status_guards(8)] {
        let sql = guarded_disjunctions_tags(
            &guarded,
            &format!("{UNBLOCKED_OR_GRANTED} AND {UNBLOCKED_OR_GRANTED}"),
            &format!("{UNBLOCKED} OR {GRANTED_AND_SHARED}"),
        );
        assert!(reports_tags_key_on(&sql), "{guarded}");
    }
}

/// Notes keyed by the ids `readable()` draws from rows of `refs`, which the
/// client reads only when `a0 = 1 AND a1 = 1`. The helper keeps rows
/// meeting `guards` disjunctions on other columns, each of `= 1` and
/// `alternative`, a disjunction each arm of which holds `a0 = 1`, and
/// `last`.
fn refs_notes(guards: usize, alternative: &str, last: &str) -> String {
    let mut columns = String::new();
    let mut guarded = String::new();
    for guard in 2..guards + 2 {
        write!(columns, ", c{guard} INT").expect("writing to a String succeeds");
        write!(guarded, "(c{guard} = 1 OR c{guard} {alternative}) AND ")
            .expect("writing to a String succeeds");
    }
    format!(
        "CREATE FUNCTION one() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT 1 $$;
         CREATE TABLE refs (id INT PRIMARY KEY, a0 INT, c0 INT, a1 INT, c1 INT{columns});
         ALTER TABLE refs ENABLE ROW LEVEL SECURITY;
         CREATE POLICY refs_read ON refs FOR SELECT TO app USING (true);
         CREATE POLICY refs_restrict ON refs AS RESTRICTIVE FOR SELECT TO app
           USING (a0 = 1 AND a1 = 1);
         GRANT SELECT ON refs TO app;
         CREATE TABLE notes (id INT CONSTRAINT notes_pkey PRIMARY KEY);
         ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
         CREATE FUNCTION readable() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
           AS $$ SELECT id FROM refs WHERE {guarded}
             ((a0 = 1 AND c0 = 1) OR (a0 = 1 AND c0 IN (SELECT one()))) AND {last} $$;
         CREATE POLICY notes_read ON notes FOR SELECT TO app USING (id IN (SELECT r.id FROM refs r));
         CREATE POLICY notes_write ON notes FOR INSERT TO app
           WITH CHECK (id IN (SELECT readable()));
         GRANT INSERT, SELECT ON notes TO app;"
    )
}

#[test]
fn a_row_two_disjunctions_behind_others_settle_jointly_is_readable() {
    for guards in [0, 4] {
        let sql = refs_notes(
            guards,
            "IN (SELECT one())",
            "((a1 = 1 AND c1 = 1) OR (a1 = 1 AND c1 IN (SELECT one())))",
        );
        assert!(
            !objects(&sql).contains(&"notes.notes_pkey".to_owned()),
            "{guards}"
        );
    }
}

#[test]
fn a_row_two_disjunctions_behind_others_leave_unreadable_is_reported() {
    for guards in [0, 4] {
        let sql = refs_notes(
            guards,
            "IN (SELECT one())",
            "((a1 = 1 AND c1 = 1) OR c1 IN (SELECT one()))",
        );
        assert!(
            objects(&sql).contains(&"notes.notes_pkey".to_owned()),
            "{guards}"
        );
    }
}

#[test]
fn a_row_a_disjunction_over_a_joined_row_settles_behind_many_others_is_readable() {
    for guards in [0, 6] {
        assert!(
            !objects(&marked_notes(guards)).contains(&"notes.notes_pkey".to_owned()),
            "{guards}"
        );
    }
}

/// [`refs_notes`] behind `guards` disjunctions of values, the last
/// disjunction reading a joined row of `marks` in one arm.
fn marked_notes(guards: usize) -> String {
    edited(
        &refs_notes(
            guards,
            "= 2",
            "((a1 = 1 AND mark = 1) OR (a1 = 1 AND c1 IN (SELECT one())))",
        ),
        &[
            (
                "CREATE TABLE notes",
                "CREATE TABLE marks (mark INT); CREATE TABLE notes",
            ),
            (
                "SELECT id FROM refs WHERE",
                "SELECT id FROM refs, marks WHERE",
            ),
        ],
    )
}

#[test]
fn a_row_settled_only_past_the_case_limit_is_reported() {
    for (guards, reported) in [(4, false), (12, true)] {
        let sql = edited(
            &marked_notes(guards),
            &[("(a0 = 1 AND c0 IN (SELECT one()))", "(a0 = 1 AND c0 = 2)")],
        );
        assert_eq!(
            objects(&sql).contains(&"notes.notes_pkey".to_owned()),
            reported,
            "{guards}"
        );
    }
}

#[test]
fn a_row_disjunctions_behind_many_others_leave_unreadable_is_reported() {
    let sql = refs_notes(12, "= 2", "((a1 = 1 AND c1 = 1) OR c1 IN (SELECT one()))");
    assert!(objects(&sql).contains(&"notes.notes_pkey".to_owned()));
}

#[test]
fn a_restrictive_read_one_disjunction_behind_very_many_others_settles_is_clean() {
    let sql = guarded_disjunctions_tags(
        &status_guards(160),
        UNBLOCKED_OR_GRANTED,
        &format!("{UNBLOCKED} OR resource_id IN (SELECT * FROM authz.xs())"),
    );
    assert!(!reports_tags_key_on(&sql));
}

#[test]
fn a_restrictive_read_one_disjunction_behind_very_many_others_leaves_open_is_reported() {
    let sql = guarded_disjunctions_tags(
        &status_guards(160),
        UNBLOCKED_OR_SHARED,
        &format!("{UNBLOCKED} OR resource_id IN (SELECT * FROM authz.xs())"),
    );
    assert!(reports_tags_key_on(&sql));
}

/// [`TAGS`] with `resources_with` a `UNION` of `arms` selects of the
/// resources of unblocked organizations, the last of which selects every
/// resource unless `last_excludes`.
fn united_tags(arms: usize, last_excludes: bool) -> String {
    let excluding = "SELECT id FROM public.resources
         WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations())";
    let mut united = vec![excluding; arms - 1].join(" UNION ");
    united.push_str(" UNION ");
    united.push_str(if last_excludes {
        excluding
    } else {
        "SELECT id FROM public.resources"
    });
    edited(
        TAGS,
        &[(
            "SELECT id FROM public.resources
       WHERE id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;",
            &format!("{united} $$;"),
        )],
    )
}

#[test]
fn a_restrictive_read_a_helper_of_many_arms_each_excluding_is_clean() {
    assert!(!reports_tags_key_on(&united_tags(200, true)));
}

#[test]
fn a_restrictive_read_a_helper_of_many_arms_one_leaving_open_is_reported() {
    assert!(reports_tags_key_on(&united_tags(200, false)));
}

#[test]
fn a_restrictive_read_a_helper_drawing_from_one_of_many_disjunctions_is_reported() {
    let mut disjunctions = String::new();
    for index in 0..12 {
        write!(
            disjunctions,
            "(organization_id <> '00000000-0000-0000-0000-0000000000{index:02}'
               OR id <> '00000000-0000-0000-0000-0000000000{index:02}') AND "
        )
        .expect("writing to a String succeeds");
    }
    let heavy = helper(
        "heavy",
        &format!("SELECT id FROM public.resources WHERE {disjunctions}true"),
    );
    let sql = edited(
        TAGS,
        &[
            (
                "     CREATE FUNCTION authz.resources_with()",
                &format!("{heavy}     CREATE FUNCTION authz.resources_with()"),
            ),
            (
                "WHERE id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations()) $$;",
                "WHERE id IN (SELECT * FROM authz.heavy()) $$;",
            ),
        ],
    );
    assert!(reports_tags_key_on(&sql));
}

/// Whether `tags_pkey` is reported on [`WALKED_TAGS`] with its helpers on
/// the `public` search path, the seed reading `allowed` unqualified, the
/// walk's item named `allowed` too, and `edits` after.
fn reports_walk_named_allowed_key(edits: &[(&str, &str)]) -> bool {
    let renamed = edited(
        WALKED_TAGS,
        &[
            (
                "SET search_path = pg_catalog, pg_temp AS $$
       SELECT resource_id FROM public.allowed",
                "SET search_path = public, pg_temp AS $$
       SELECT resource_id FROM allowed",
            ),
            (
                "SET search_path = pg_catalog, pg_temp AS $$
       WITH RECURSIVE reached (id) AS (",
                "SET search_path = public, pg_temp AS $$
       WITH RECURSIVE allowed (id) AS (",
            ),
            (
                "SELECT child.id FROM reached JOIN public.resources child
           ON child.parent_id = reached.id",
                "SELECT child.id FROM allowed JOIN public.resources child
           ON child.parent_id = allowed.id",
            ),
            (
                "SELECT reached.id FROM reached $$;",
                "SELECT allowed.id FROM allowed $$;",
            ),
        ],
    );
    reports_tags_key_on(&edited(&renamed, edits))
}

#[test]
fn a_restrictive_read_a_walk_named_like_a_table_its_seed_reads_is_clean() {
    assert!(!reports_walk_named_allowed_key(&[]));
}

#[test]
fn a_restrictive_read_a_walk_named_like_a_table_its_seed_reads_leaves_open_is_reported() {
    assert!(reports_walk_named_allowed_key(&[(
        "AND organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
        "$$;",
    )]));
}

/// Whether `tags_pkey` is reported on [`TAGS`] with `resources_with`
/// selecting `body`, after `edits`.
fn reports_tags_key_through(body: &str, edits: &[(&str, &str)]) -> bool {
    let (from, to) = (format!("{GRANTED_RESOURCES} $$;"), format!("{body} $$;"));
    let mut all = vec![(from.as_str(), to.as_str())];
    all.extend_from_slice(edits);
    reports_tags_key(&all)
}

#[test]
fn a_restrictive_read_every_source_of_a_helper_reading_with_items_excludes_is_clean() {
    for body in itemized_granted_resources() {
        assert!(!reports_tags_key_through(&body, &[]), "{body}");
    }
}

#[test]
fn a_restrictive_read_a_source_of_a_helper_reading_with_items_leaves_open_is_reported() {
    for body in itemized_granted_resources() {
        for open in [
            (
                "WHERE organization_id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
                "$$;",
            ),
            (
                "WHERE id NOT IN (SELECT * FROM authz.blocking_organizations()) $$;",
                "$$;",
            ),
        ] {
            assert!(reports_tags_key_through(&body, &[open]), "{body} {open:?}");
        }
    }
}

#[test]
fn a_restrictive_read_a_helper_with_a_writing_or_walking_item_is_reported() {
    for body in [
        format!("WITH gone AS (DELETE FROM public.blocked RETURNING id) {GRANTED_RESOURCES}"),
        "WITH RECURSIVE granted (id) AS (
         SELECT * FROM authz.granted_resources()
         UNION
         SELECT resource.id FROM granted JOIN public.resources resource ON resource.id IS NOT NULL
       ), reached AS (SELECT id FROM granted)
       SELECT reached.id FROM reached"
            .to_owned(),
    ] {
        assert!(reports_tags_key_through(&body, &[]), "{body}");
    }
}

#[test]
fn a_restrictive_read_a_helper_selecting_a_materialized_item_excludes_is_clean() {
    assert!(!reports_tags_key_on(MATERIALIZED_SOURCE));
}

#[test]
fn a_restrictive_read_a_helper_selecting_a_materialized_item_leaves_open_is_reported() {
    assert!(reports_tags_key_on(&materialized_source_left_open()));
}

#[test]
fn a_restrictive_read_a_helper_naming_its_item_after_a_table_excludes_is_clean() {
    assert!(!reports_tags_key_on(&organizations_item(
        MATERIALIZED_SOURCE
    )));
}

#[test]
fn a_restrictive_read_a_helper_naming_its_item_after_a_table_leaves_open_is_reported() {
    assert!(reports_tags_key_on(&organizations_item(
        &materialized_source_left_open()
    )));
}

#[test]
fn a_restrictive_read_a_helper_joining_rows_that_exclude_is_clean() {
    for body in joined_resources(true) {
        assert!(
            !reports_tags_key_on(&materialized_source_reading(&body)),
            "{body}"
        );
    }
}

#[test]
fn a_restrictive_read_a_helper_joining_rows_that_leave_open_is_reported() {
    for body in joined_resources(false) {
        assert!(
            reports_tags_key_on(&materialized_source_reading(&body)),
            "{body}"
        );
    }
}

#[test]
fn a_restrictive_read_a_helper_joining_an_item_of_an_excluding_item_is_clean() {
    assert!(!reports_tags_key_on(&chained_items(true)));
}

#[test]
fn a_restrictive_read_a_helper_joining_an_item_of_an_open_item_is_reported() {
    assert!(reports_tags_key_on(&chained_items(false)));
}

#[test]
fn a_restrictive_read_a_caller_kind_wrapper_excludes_is_clean() {
    for edits in kinded_source_excluding() {
        assert!(
            !reports_tags_key_on(&edited(KINDED_SOURCE, &edits)),
            "{edits:?}"
        );
    }
}

#[test]
fn a_restrictive_read_a_caller_kind_wrapper_leaves_open_is_reported() {
    for edit in kinded_source_leaving_open() {
        assert!(
            reports_tags_key_on(&edited(KINDED_SOURCE, &[edit])),
            "{edit:?}"
        );
    }
}

#[test]
fn a_check_argument_naming_a_function_in_another_database_fails_the_lookup() {
    let mut constrainer: GenericConstrainer<ParserDB> = UniqueKeyExistenceOracle::default().into();
    constrainer.set_deployment(Deployment::default().with_app_role("app"));
    let database = ParserDB::parse(&sqlparser::dialect::PostgreSqlDialect {}, &format!(
        "CREATE ROLE app; {}",
        edited(
            KINDED_SOURCE,
            &[(
                "WITH CHECK (resource_id IN (SELECT * FROM authz.resources_with('reader')));",
                "WITH CHECK (resource_id IN (SELECT * FROM authz.resources_with(elsewhere.authz.level())));",
            )]
        )
    ))
    .expect("schema parses");
    let diagnostics = constrainer.diagnostics(&database);
    assert!(
        diagnostics.iter().any(|diagnostic| matches!(
            diagnostic,
            Error::Lookup(sql_traits::errors::LookupError::InvalidObjectName { object_name, .. })
                if object_name == "elsewhere.authz.level"
        )),
        "{diagnostics:?}"
    );
}

/// Bodies of `resources_with` whose rows `{kept}` filters, reading the
/// columns of a `WITH` item, renamed, through a `UNION`, wildcards, an alias
/// or a subquery declaring its own item, or drawing from a subquery that
/// declares a walk of its own.
const ITEM_READS: [&str; 7] = [
    "WITH granted AS MATERIALIZED (SELECT id FROM public.resources WHERE {kept})
       SELECT reached.resource FROM granted reached (resource)",
    "WITH granted AS MATERIALIZED (SELECT id FROM public.resources WHERE {kept}
         UNION SELECT id FROM public.resources WHERE {kept})
       SELECT granted.id FROM granted",
    "WITH granted AS MATERIALIZED (
         SELECT * FROM public.resources resource WHERE resource.{kept})
       SELECT granted.id FROM granted",
    "WITH granted AS MATERIALIZED (
         SELECT resource.* FROM public.resources resource WHERE resource.{kept})
       SELECT granted.id FROM granted",
    "WITH granted AS MATERIALIZED (SELECT id AS resource FROM public.resources WHERE {kept})
       SELECT granted.resource FROM granted",
    "WITH granted AS MATERIALIZED (SELECT id FROM public.resources WHERE {kept})
       SELECT id FROM public.resources
       WHERE id IN (WITH copied AS (SELECT id FROM granted) SELECT id FROM copied)",
    "SELECT id FROM public.resources WHERE {kept} AND id IN (WITH RECURSIVE reached (id) AS (
       SELECT id FROM public.resources UNION SELECT id FROM reached WHERE false)
       SELECT id FROM reached)",
];

/// Bodies of `resources_with` reading a `WITH` item through a `VALUES`
/// list, a walk, a derived table, a wildcard over an outer join or a
/// subquery declaring a walk of its own, whose rows `{kept}` filters.
const UNREAD_ITEMS: [&str; 7] = [
    "WITH granted (id) AS (VALUES ((SELECT id FROM public.resources WHERE {kept} LIMIT 1)))
       SELECT granted.id FROM granted",
    "WITH listed (id) AS (VALUES ((SELECT id FROM public.resources WHERE {kept} LIMIT 1))),
         granted AS (SELECT * FROM listed)
       SELECT granted.id FROM granted",
    "WITH granted AS (WITH RECURSIVE reached (id) AS (
           SELECT id FROM public.resources WHERE {kept} UNION SELECT id FROM reached WHERE false)
         SELECT * FROM reached)
       SELECT granted.id FROM granted",
    "WITH granted AS (SELECT * FROM (SELECT id FROM public.resources WHERE {kept}) listed)
       SELECT granted.id FROM granted",
    "WITH granted AS (SELECT * FROM public.resources resource
         LEFT JOIN public.blocked listed (blocked) ON listed.blocked = resource.organization_id
         WHERE resource.{kept})
       SELECT granted.id FROM granted",
    "WITH granted AS MATERIALIZED (SELECT id FROM public.resources WHERE {kept})
       SELECT id FROM public.resources WHERE id IN (WITH RECURSIVE reached (id) AS (
         SELECT id FROM granted UNION SELECT id FROM reached WHERE false) SELECT id FROM reached)",
    "WITH granted AS MATERIALIZED (WITH RECURSIVE reached (id) AS (
           SELECT id FROM public.resources WHERE {kept} UNION SELECT id FROM reached WHERE false)
         SELECT id FROM reached)
       SELECT resource.id FROM granted JOIN public.resources resource ON resource.id = granted.id",
];

#[test]
fn a_restrictive_read_a_helper_reading_the_columns_of_an_excluding_item_is_clean() {
    for template in ITEM_READS {
        assert!(
            !reports_tags_key_on(&materialized_source_keeping(template, true)),
            "{template}"
        );
    }
}

#[test]
fn a_restrictive_read_a_helper_reading_the_columns_of_an_open_item_is_reported() {
    for template in ITEM_READS.into_iter().chain(UNREAD_ITEMS) {
        assert!(
            reports_tags_key_on(&materialized_source_keeping(template, false)),
            "{template}"
        );
    }
}

#[test]
fn a_restrictive_read_a_policy_walking_from_an_open_helper_or_into_every_resource_is_reported() {
    for (source, walk) in [
        (
            materialized_source_left_open(),
            "SELECT id FROM reached WHERE false",
        ),
        (
            MATERIALIZED_SOURCE.to_owned(),
            "SELECT id FROM public.resources",
        ),
    ] {
        let walked = edited(
            &source,
            &[(
                "WITH CHECK (resource_id IN (SELECT authz.resources_with()));",
                &format!(
                    "WITH CHECK (resource_id IN (WITH RECURSIVE reached (id) AS (
                       SELECT * FROM authz.resources_with() UNION {walk})
                     SELECT id FROM reached));"
                ),
            )],
        );
        assert!(reports_tags_key_on(&walked), "{walk}");
    }
}

/// Grants whose rows the policies read through `authz.sharable()`, which
/// runs `body`. `authz.granted()` yields the resources of grants outside
/// blocked organizations, as `granted` filters them, and `authz.walk()`
/// those with their descendants. Foreign keys keep a grant and a child
/// resource in the organization of the resource they reference.
fn shares(granted: &str, body: &str) -> String {
    format!(
        "CREATE ROLE owner BYPASSRLS;
    CREATE SCHEMA authz;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    CREATE TABLE organizations (id UUID PRIMARY KEY);
    CREATE TABLE blocked (id UUID PRIMARY KEY REFERENCES organizations);
    CREATE TABLE resources (id UUID PRIMARY KEY, organization_id UUID NOT NULL REFERENCES organizations,
      parent_id UUID, UNIQUE (organization_id, id),
      FOREIGN KEY (organization_id, parent_id) REFERENCES resources (organization_id, id));
    CREATE TABLE grants (resource_id UUID NOT NULL, grantee UUID NOT NULL, organization_id UUID NOT NULL,
      PRIMARY KEY (resource_id, grantee),
      FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id));
    GRANT SELECT ON organizations, resources, blocked, grants TO app, owner;
    GRANT INSERT ON grants TO app;
    CREATE FUNCTION authz.blocking() RETURNS SETOF UUID LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = pg_catalog, pg_temp AS $$ SELECT id FROM public.blocked $$;
    CREATE FUNCTION authz.granted() RETURNS SETOF UUID LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = pg_catalog, pg_temp AS $$ SELECT resource_id FROM public.grants {granted} $$;
    CREATE FUNCTION authz.walk() RETURNS SETOF UUID LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = pg_catalog, pg_temp AS $$
      WITH RECURSIVE reached (id) AS (
        SELECT granted.id FROM authz.granted() granted (id)
        UNION
        SELECT child.id FROM reached JOIN public.resources child ON child.parent_id = reached.id
      ) SELECT reached.id FROM reached $$;
    CREATE FUNCTION authz.sharable() RETURNS SETOF UUID LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = pg_catalog, pg_temp AS $$ {body} $$;
    ALTER FUNCTION authz.blocking() OWNER TO owner;
    ALTER FUNCTION authz.granted() OWNER TO owner;
    ALTER FUNCTION authz.walk() OWNER TO owner;
    ALTER FUNCTION authz.sharable() OWNER TO owner;
    GRANT USAGE ON SCHEMA authz TO app;
    GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA authz TO app;
    ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
    CREATE POLICY grants_select ON grants FOR SELECT TO app
      USING (resource_id IN (SELECT authz.sharable()));
    CREATE POLICY grants_insert ON grants FOR INSERT TO app
      WITH CHECK (resource_id IN (SELECT authz.sharable()));
    CREATE POLICY grants_blocked ON grants AS RESTRICTIVE FOR ALL TO app
      USING (organization_id NOT IN (SELECT authz.blocking()))
      WITH CHECK (organization_id NOT IN (SELECT authz.blocking()));"
    )
}

/// Bodies of `authz.sharable()` joining each resource they select to a row
/// of `authz.granted()` or `authz.walk()`, by its key or by its parent.
const JOINED_SHARES: [&str; 3] = [
    "SELECT resource.id FROM authz.granted() granted (id)
       JOIN public.resources resource ON resource.id = granted.id",
    "SELECT resource.id FROM authz.walk() reached (id)
       JOIN public.resources resource ON resource.id = reached.id",
    "SELECT resource.id FROM authz.walk() reached (id)
       JOIN public.resources resource ON resource.parent_id = reached.id",
];

#[test]
fn a_restrictive_read_a_helper_joining_rows_of_unblocked_grants_is_clean() {
    let granted = "WHERE organization_id NOT IN (SELECT authz.blocking())";
    for body in JOINED_SHARES {
        assert!(
            !objects(&shares(granted, body)).contains(&"grants.grants_pkey".to_owned()),
            "{body}"
        );
    }
}

#[test]
fn a_restrictive_read_a_helper_joining_rows_of_every_grant_is_reported() {
    for body in JOINED_SHARES
        .into_iter()
        .chain(["SELECT resource.id FROM public.grants granted
       JOIN public.resources resource ON resource.id = granted.resource_id"])
    {
        assert!(
            objects(&shares("", body)).contains(&"grants.grants_pkey".to_owned()),
            "{body}"
        );
    }
}

#[test]
fn a_restrictive_read_a_helper_drawing_from_its_walk_of_every_grant_is_reported() {
    let body = "WITH RECURSIVE reached (id) AS (
        SELECT granted.id FROM authz.granted() granted (id)
        UNION
        SELECT child.id FROM reached JOIN public.resources child ON child.parent_id = reached.id
      ) SELECT id FROM public.resources WHERE id IN (SELECT id FROM reached)";
    assert!(objects(&shares("", body)).contains(&"grants.grants_pkey".to_owned()));
}

/// `slots` with the column definition `id` and the key definitions `keys`,
/// whose rows `app` reads and updates only when it owns them, granting `app`
/// `SELECT` and `update`.
fn slots(id: &str, keys: &str, update: &str) -> String {
    format!(
        "CREATE TABLE slots ({id}, owner_name TEXT NOT NULL, role_id INT NOT NULL, {keys});
         ALTER TABLE slots ENABLE ROW LEVEL SECURITY;
         CREATE POLICY slots_select ON slots FOR SELECT TO app USING (owner_name = current_user);
         CREATE POLICY slots_update ON slots FOR UPDATE TO app
             USING (owner_name = current_user) WITH CHECK (owner_name = current_user);
         GRANT SELECT, {update} ON slots TO app;"
    )
}

const SLOTS_PKEY: &str = "id INT CONSTRAINT slots_pkey PRIMARY KEY";

const SLOTS_WIDE: &str = "CONSTRAINT slots_id_role_id_key UNIQUE (id, role_id)";

#[test]
fn an_update_leaving_a_contained_primary_key_is_clean() {
    assert_eq!(
        objects(&slots(SLOTS_PKEY, SLOTS_WIDE, "UPDATE (role_id)")),
        Vec::<String>::new()
    );
}

#[test]
fn an_update_writing_the_contained_key_is_reported() {
    assert_eq!(
        objects(&slots(SLOTS_PKEY, SLOTS_WIDE, "UPDATE (id, role_id)")),
        ["slots.slots_pkey", "slots.slots_id_role_id_key"]
    );
}

#[test]
fn an_update_of_a_key_containing_no_other_key_is_reported() {
    assert_eq!(
        objects(&slots("id INT NOT NULL", SLOTS_WIDE, "UPDATE (role_id)")),
        ["slots.slots_id_role_id_key"]
    );
}

#[test]
fn a_deferrable_contained_key_does_not_excuse_the_update() {
    assert_eq!(
        objects(&slots(
            "id INT CONSTRAINT slots_pkey PRIMARY KEY DEFERRABLE",
            SLOTS_WIDE,
            "UPDATE (role_id)"
        )),
        ["slots.slots_id_role_id_key"]
    );
}

#[test]
fn only_a_contained_unique_index_without_a_predicate_excuses_the_update() {
    let indexed = |predicate: &str| {
        objects(&format!(
            "{} CREATE UNIQUE INDEX slots_id ON slots (id){predicate};",
            slots("id INT NOT NULL", SLOTS_WIDE, "UPDATE (role_id)")
        ))
    };
    assert_eq!(indexed(""), Vec::<String>::new());
    assert_eq!(
        indexed(" WHERE role_id > 0"),
        ["slots.slots_id_role_id_key"]
    );
}

#[test]
fn only_a_before_update_trigger_writing_the_contained_key_keeps_the_update_reported() {
    let triggered = |assignment: &str| {
        objects(&format!(
            "{}
             CREATE FUNCTION slots_rewrite() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN {assignment}; RETURN NEW; END $$;
             CREATE TRIGGER slots_rewrite BEFORE UPDATE ON slots
                 FOR EACH ROW EXECUTE FUNCTION slots_rewrite();",
            slots(SLOTS_PKEY, SLOTS_WIDE, "UPDATE (role_id)")
        ))
    };
    assert_eq!(
        triggered("NEW.role_id := NEW.role_id + 1"),
        Vec::<String>::new()
    );
    assert_eq!(
        triggered("NEW.id := NEW.id + 1"),
        ["slots.slots_id_role_id_key"]
    );
}

/// Objects of every finding on [`organization_grants`] keyed by
/// `(resource_id, grantee)`, with `extra` appended.
fn narrowed_grants(extra: &str) -> Vec<String> {
    objects_under(
        organization_principal(),
        &organization_grants("resource_id, grantee", extra),
    )
}

#[test]
fn a_key_whose_confined_column_a_trigger_matches_to_the_referenced_row_is_clean() {
    for check in [
        resource_check("", "INSERT", MATCHING_RESOURCE),
        resource_check("SECURITY INVOKER", "INSERT OR UPDATE", MATCHING_RESOURCE),
        resource_check(
            "",
            "INSERT",
            "SELECT FROM resources WHERE (org_id) = NEW.org_id AND NEW.resource_id = id",
        ),
        resource_check(
            "",
            "INSERT",
            "SELECT 1 FROM public.resources
             WHERE public.resources.id = NEW.resource_id AND resources.org_id = NEW.org_id",
        ),
        resource_check(
            "",
            "INSERT",
            "SELECT resource.* FROM resources AS resource
             WHERE (resource.org_id, resource.id) = (NEW.org_id, NEW.resource_id)
               AND resource.org_id IS NOT NULL",
        ),
    ] {
        assert_eq!(narrowed_grants(&check), Vec::<String>::new(), "{check}");
    }
    let updating = "GRANT UPDATE (resource_id) ON grants TO app;
        CREATE POLICY grants_update ON grants FOR UPDATE TO app
            USING (org_id = (SELECT authz.caller_org()))
            WITH CHECK (org_id = (SELECT authz.caller_org()));";
    assert_eq!(
        narrowed_grants(&format!(
            "{updating} {}",
            resource_check("", "INSERT OR UPDATE OF resource_id", MATCHING_RESOURCE)
        )),
        Vec::<String>::new()
    );
    let findings = reported_under(
        organization_principal(),
        &organization_grants(
            "resource_id, grantee",
            &format!(
                "{updating} {}",
                resource_check("", "INSERT", MATCHING_RESOURCE)
            ),
        ),
    );
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].1.contains("'app' through UPDATE") && !findings[0].1.contains("INSERT"),
        "{}",
        findings[0].1
    );
}

const DEFERRABLE_KEY: (&str, &str) = (
    "REFERENCES resources (org_id, id)",
    "REFERENCES resources (org_id, id) DEFERRABLE",
);

#[test]
fn a_key_whose_confined_column_no_trigger_matches_to_the_referenced_row_is_reported() {
    let reported = ["grants.grants_pkey"];
    assert_eq!(narrowed_grants(""), reported);
    for check in [
        // Read with every row in view, the check runs before the insert
        // policy and tells the writer which organization holds a resource.
        resource_check("SECURITY DEFINER", "INSERT", MATCHING_RESOURCE),
        resource_check("", "UPDATE", MATCHING_RESOURCE),
        resource_check(
            "",
            "INSERT",
            "SELECT 1 FROM resources resource WHERE resource.id = NEW.resource_id",
        ),
        resource_check(
            "",
            "INSERT",
            "SELECT 1 FROM resources resource WHERE resource.org_id = NEW.org_id",
        ),
        resource_check(
            "",
            "INSERT",
            "SELECT 1 FROM resources resource
             WHERE resource.id = NEW.resource_id OR resource.org_id = NEW.org_id",
        ),
        resource_check(
            "",
            "INSERT",
            "SELECT 1 FROM (VALUES (NEW.resource_id, NEW.org_id)) resource (id, org_id)
             WHERE resource.id = NEW.resource_id AND resource.org_id = NEW.org_id",
        ),
        format!(
            "CREATE FUNCTION authz.claimed_resources() RETURNS TABLE (org_id UUID, id UUID)
                 LANGUAGE sql STABLE AS $$ SELECT org_id, id FROM grants $$;
             {}",
            resource_check(
                "",
                "INSERT",
                "SELECT 1 FROM authz.claimed_resources() resource
                 WHERE resource.id = NEW.resource_id AND resource.org_id = NEW.org_id",
            )
        ),
        // An aggregate yields a row whether or not one matches.
        resource_check(
            "",
            "INSERT",
            "SELECT count(*) FROM resources resource
             WHERE resource.id = NEW.resource_id AND resource.org_id = NEW.org_id",
        ),
        resource_check(
            "",
            "INSERT",
            "SELECT 1 FROM resources resource
             WHERE resource.id = NEW.resource_id AND resource.org_id = NEW.org_id
             UNION ALL SELECT 1",
        ),
        resource_check(
            "",
            "INSERT",
            "SELECT 1 FROM resources resource, grants other
             WHERE resource.id = NEW.resource_id AND resource.org_id = NEW.org_id",
        ),
        resource_check(
            "",
            "INSERT",
            "SELECT 1 FROM grants other
             WHERE other.resource_id = NEW.resource_id AND other.org_id = NEW.org_id",
        ),
    ] {
        assert_eq!(narrowed_grants(&check), reported, "{check}");
    }
    let conditional = MATCHING_RESOURCE.replace(
        "WHERE",
        "WHERE NEW.grantee IS NOT DISTINCT FROM NEW.org_id OR",
    );
    assert_eq!(
        narrowed_grants(&resource_check("", "INSERT", &conditional)),
        reported
    );
    let schema = organization_grants(
        "resource_id, grantee",
        &resource_check("", "INSERT", MATCHING_RESOURCE),
    );
    for edits in [
        &[DEFERRABLE_KEY, (GRANT_RESOURCES, WRITE_RESOURCES)][..],
        &[(
            "FOREIGN KEY (org_id, resource_id) REFERENCES resources (org_id, id)",
            "FOREIGN KEY (resource_id) REFERENCES resources (id)",
        )],
        // A stored grant holding no organization escapes the foreign key.
        &[("org_id UUID NOT NULL,\n", "org_id UUID,\n")],
        &[(
            "FOR EACH ROW EXECUTE",
            "FOR EACH ROW WHEN (NEW.grantee <> NEW.org_id) EXECUTE",
        )],
    ] {
        assert_eq!(
            objects_under(organization_principal(), &edited(&schema, edits)),
            reported,
            "{edits:?}"
        );
    }
}

#[test]
fn a_trigger_admitting_only_matched_rows_or_none_clears_the_key() {
    for trigger in [
        "CREATE FUNCTION authz.grant_matches_resource() RETURNS TRIGGER LANGUAGE plpgsql AS $$
         BEGIN
             IF NEW.org_id IS NOT NULL AND EXISTS (SELECT 1 FROM resources resource
                 WHERE resource.id = NEW.resource_id AND resource.org_id = NEW.org_id) THEN
                 RETURN NEW;
             END IF;
             RAISE EXCEPTION 'grant organization differs from its resource';
         END
         $$;",
        "CREATE FUNCTION authz.grant_matches_resource() RETURNS TRIGGER LANGUAGE plpgsql AS $$
         BEGIN
             RETURN NULL;
         END
         $$;",
    ] {
        assert_eq!(
            narrowed_grants(&format!(
                "{trigger} CREATE TRIGGER grants_match_resource BEFORE INSERT ON grants
                     FOR EACH ROW EXECUTE FUNCTION authz.grant_matches_resource();"
            )),
            Vec::<String>::new(),
            "{trigger}"
        );
    }
    // An update leaving the foreign key's columns keeps the stored row's match.
    assert_eq!(
        narrowed_grants(&format!(
            "GRANT UPDATE (grantee) ON grants TO app;
             CREATE POLICY grants_update ON grants FOR UPDATE TO app
                 USING (org_id = (SELECT authz.caller_org()))
                 WITH CHECK (org_id = (SELECT authz.caller_org()));
             {}",
            resource_check("", "INSERT", MATCHING_RESOURCE)
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_unique_index_whose_confined_column_a_trigger_matches_is_clean() {
    let schema = |trigger: &str| {
        organization_grants(
            "resource_id, org_id, grantee",
            &format!(
                "CREATE UNIQUE INDEX grants_resource_grantee ON grants (resource_id, grantee);
                 {trigger}"
            ),
        )
    };
    assert_eq!(
        objects_under(organization_principal(), &schema("")),
        ["grants.grants_resource_grantee"]
    );
    assert_eq!(
        objects_under(
            organization_principal(),
            &schema(&resource_check("", "INSERT", MATCHING_RESOURCE))
        ),
        Vec::<String>::new()
    );
}

/// [`organization_grants`] that hold no organization where they are shared,
/// which `app` reads and never writes. Their deferrable foreign key follows
/// the resource, and a trigger matches every other grant to it.
fn shared_grants() -> String {
    edited(
        &organization_grants(
            "resource_id, grantee",
            &resource_check("", "INSERT OR UPDATE", MATCHING_RESOURCE)
                .replace("FOR EACH ROW", "FOR EACH ROW WHEN (NEW.org_id IS NOT NULL)"),
        ),
        &[
            (
                "org_id UUID NOT NULL,\n             grantee",
                "org_id UUID,
                 kind TEXT NOT NULL,
                 CONSTRAINT grants_shared CHECK ((kind = 'shared') = (org_id IS NULL)),
                 grantee",
            ),
            (
                "REFERENCES resources (org_id, id)",
                "REFERENCES resources (org_id, id)
                     ON UPDATE CASCADE ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED",
            ),
            (
                "ON grants FOR SELECT TO app\n             USING (",
                "ON grants FOR SELECT TO app
                 USING (kind = 'shared' OR ",
            ),
        ],
    )
}

fn shared_grants_findings(edits: &[(&str, &str)]) -> Vec<String> {
    objects_under(organization_principal(), &edited(&shared_grants(), edits))
}

const SHARED_CHECK: &str = "CHECK ((kind = 'shared') = (org_id IS NULL))";
const SHARED_ACTIONS: &str = "ON UPDATE CASCADE ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED";
const GRANT_INSERT: &str = "GRANT SELECT, INSERT ON grants TO app;";
const GRANT_RESOURCES: &str = "GRANT SELECT ON resources TO app;";
const SCOPES: (&str, &str) = (
    "CREATE TABLE resources (",
    "CREATE TYPE authz.list_verb AS ENUM ('read', 'insert');
     CREATE FUNCTION authz.scope_allows(verb authz.list_verb) RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
         SELECT current_setting('app.scopes') LIKE '%' || verb::TEXT || '%'
     $$;
     CREATE TABLE resources (",
);

/// Restrictive policies holding each command to a scope of the caller, whose
/// insert check also meets `inserting`.
fn scoped(inserting: &str) -> String {
    format!(
        "GRANT SELECT, INSERT ON grants TO app;
         CREATE POLICY grants_scope_read ON grants AS RESTRICTIVE FOR SELECT TO app
             USING ((SELECT authz.scope_allows('read'::authz.list_verb)));
         CREATE POLICY grants_scope_insert ON grants AS RESTRICTIVE FOR INSERT TO app
             WITH CHECK ((SELECT authz.scope_allows('insert'::authz.list_verb)) {inserting});"
    )
}

const WRITE_RESOURCES: &str = "GRANT SELECT, UPDATE (org_id), DELETE ON resources TO app;";

#[test]
fn a_key_whose_foreign_key_skips_only_readable_rows_is_clean() {
    for edits in [
        &[][..],
        &[(SHARED_ACTIONS, "")],
        &[(SHARED_ACTIONS, "DEFERRABLE")],
        &[
            (
                SHARED_ACTIONS,
                "ON UPDATE RESTRICT ON DELETE SET NULL DEFERRABLE",
            ),
            (GRANT_RESOURCES, WRITE_RESOURCES),
        ],
        &[(GRANT_RESOURCES, WRITE_RESOURCES)],
        &[(
            SHARED_CHECK,
            "CHECK (org_id IS NOT NULL OR kind = 'shared')",
        )],
        &[(
            GRANT_INSERT,
            "GRANT SELECT, INSERT ON grants TO app;
             CREATE POLICY grants_kept ON grants AS RESTRICTIVE FOR SELECT TO app
                 USING (org_id IS NULL OR org_id = (SELECT authz.caller_org()));",
        )],
        // A restrictive policy alone refuses the shared grants a permissive
        // one lets the role insert.
        &[(
            GRANT_INSERT,
            "GRANT SELECT, INSERT ON grants TO app;
             CREATE POLICY grants_share ON grants FOR INSERT TO app
                 WITH CHECK (kind = 'shared');
             CREATE POLICY grants_owned ON grants AS RESTRICTIVE FOR INSERT TO app
                 WITH CHECK (org_id IS NOT NULL);",
        )],
        &[
            (SHARED_ACTIONS, ""),
            (
                GRANT_INSERT,
                "GRANT SELECT, INSERT, UPDATE ON grants TO app;
                 CREATE POLICY grants_update ON grants FOR UPDATE TO app
                     USING (org_id = (SELECT authz.caller_org()))
                     WITH CHECK (org_id = (SELECT authz.caller_org()));",
            ),
        ],
    ] {
        assert_eq!(
            shared_grants_findings(edits),
            Vec::<String>::new(),
            "{edits:?}"
        );
    }
}

#[test]
fn a_key_whose_foreign_key_skips_rows_hidden_or_written_by_the_role_is_reported() {
    for edits in [
        // Nothing ties the missing organization to what the policy reads.
        (SHARED_CHECK, "CHECK (kind <> '')"),
        (
            SHARED_CHECK,
            "CHECK ((kind = 'shared') = (org_id IS NULL)) NOT ENFORCED",
        ),
        (SHARED_CHECK, "CHECK (kind <> 'shared' OR org_id IS NULL)"),
        ("USING (kind = 'shared' OR ", "USING ("),
        (
            GRANT_INSERT,
            "GRANT SELECT, INSERT ON grants TO app;
             CREATE POLICY grants_kept ON grants AS RESTRICTIVE FOR SELECT TO app
                 USING (org_id = (SELECT authz.caller_org()));",
        ),
        (
            GRANT_INSERT,
            "GRANT INSERT, SELECT (kind) ON grants TO app;",
        ),
        // A shared grant the role inserts meets no trigger and names the
        // resource of any organization.
        (
            GRANT_INSERT,
            "GRANT SELECT, INSERT ON grants TO app;
             CREATE POLICY grants_share ON grants FOR INSERT TO app
                 WITH CHECK (kind = 'shared');",
        ),
    ] {
        assert_eq!(
            shared_grants_findings(&[edits]),
            ["grants.grants_pkey"],
            "{edits:?}"
        );
    }
}

#[test]
fn a_key_the_policies_refuse_every_write_of_is_clean() {
    let insert = "CREATE POLICY grants_insert ON grants FOR INSERT TO app";
    // Without the check nothing settles the key, so only the refusal clears it.
    let unchecked = (SHARED_CHECK, "CHECK (kind <> '')");
    for refused in [
        (
            insert,
            "CREATE POLICY grants_insert ON grants AS RESTRICTIVE FOR INSERT TO app",
        ),
        (
            GRANT_INSERT,
            "GRANT SELECT, INSERT ON grants TO app;
             CREATE TABLE members (id UUID PRIMARY KEY);
             ALTER TABLE members ENABLE ROW LEVEL SECURITY;
             CREATE POLICY members_select ON members FOR SELECT TO app
                 USING (id IN (SELECT other.id FROM members other));
             GRANT SELECT ON members TO app;
             CREATE POLICY grants_member ON grants AS RESTRICTIVE FOR INSERT TO app
                 WITH CHECK (grantee IN (SELECT id FROM members));",
        ),
    ] {
        assert_eq!(
            shared_grants_findings(&[unchecked, refused]),
            Vec::<String>::new(),
            "{refused:?}"
        );
    }
    assert_eq!(shared_grants_findings(&[unchecked]), ["grants.grants_pkey"]);
}

#[test]
fn a_role_whose_policies_the_schema_does_not_settle_is_not_named() {
    let findings = reported_under(
        organization_principal(),
        &organization_grants(
            "resource_id, grantee",
            "GRANT SELECT, INSERT ON grants TO PUBLIC;",
        ),
    );
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].1.contains("tells 'app' through INSERT whether"),
        "{}",
        findings[0].1
    );
}

#[test]
fn a_scope_the_shared_rows_are_read_under_must_hold_for_the_write() {
    let read = "AND (SELECT authz.scope_allows('read'::authz.list_verb))";
    assert_eq!(
        shared_grants_findings(&[SCOPES, (GRANT_INSERT, &scoped(read))]),
        Vec::<String>::new()
    );
    let permissive = (
        "ON grants FOR INSERT TO app\n             WITH CHECK (",
        "ON grants FOR INSERT TO app
             WITH CHECK ((SELECT authz.scope_allows('read'::authz.list_verb)) AND ",
    );
    assert_eq!(
        shared_grants_findings(&[SCOPES, permissive, (GRANT_INSERT, &scoped(""))]),
        Vec::<String>::new()
    );
    let unscoped = format!(
        "{} CREATE POLICY grants_member ON grants FOR INSERT TO app
             WITH CHECK (org_id = (SELECT authz.caller_org()) AND grantee = org_id);",
        scoped("")
    );
    let volatile = (
        "RETURNS BOOLEAN LANGUAGE sql STABLE AS $$\n         SELECT current_setting('app.scopes')",
        "RETURNS BOOLEAN LANGUAGE sql VOLATILE AS $$\n         SELECT current_setting('app.scopes')",
    );
    for edits in [
        &[SCOPES, volatile, (GRANT_INSERT, scoped(read).as_str())][..],
        &[SCOPES, (GRANT_INSERT, scoped("").as_str())],
        &[SCOPES, permissive, (GRANT_INSERT, &unscoped)],
    ] {
        assert_eq!(
            shared_grants_findings(edits),
            ["grants.grants_pkey"],
            "{edits:?}"
        );
    }
}

#[test]
fn a_key_whose_deferrable_foreign_key_the_role_may_break_until_the_commit_is_reported() {
    for actions in [
        "DEFERRABLE",
        "ON UPDATE CASCADE DEFERRABLE",
        "ON DELETE CASCADE DEFERRABLE",
        "ON UPDATE CASCADE ON DELETE SET DEFAULT DEFERRABLE",
    ] {
        assert_eq!(
            shared_grants_findings(&[
                (SHARED_ACTIONS, actions),
                (GRANT_RESOURCES, WRITE_RESOURCES),
            ]),
            ["grants.grants_pkey"],
            "{actions}"
        );
    }
}

#[test]
fn an_update_sharing_a_grant_over_a_hidden_one_is_reported() {
    let findings = reported_under(
        organization_principal(),
        &edited(
            &shared_grants(),
            &[
                (SHARED_ACTIONS, ""),
                (
                    GRANT_INSERT,
                    "GRANT SELECT, INSERT, UPDATE ON grants TO app;
                     CREATE POLICY grants_update ON grants FOR UPDATE TO app
                         USING (org_id = (SELECT authz.caller_org()))
                         WITH CHECK (kind = 'shared' OR org_id = (SELECT authz.caller_org()));",
                ),
            ],
        ),
    );
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].1.contains("'app' through UPDATE") && !findings[0].1.contains("INSERT"),
        "{}",
        findings[0].1
    );
}

#[test]
fn keys_sharing_a_foreign_key_are_settled_each_by_its_own_columns() {
    let findings = |policies: &str| {
        objects_under(
            Deployment::default(),
            &edited(
                &organization_grants(
                    "resource_id, grantee",
                    &format!(
                        "{} {policies}",
                        resource_check("", "INSERT", MATCHING_RESOURCE)
                    ),
                ),
                &[(
                    "CONSTRAINT grants_pkey",
                    "note TEXT NOT NULL,
                     CONSTRAINT grants_noted UNIQUE (resource_id, note),
                     CONSTRAINT grants_pkey",
                )],
            ),
        )
    };
    let own = "(grantee = (SELECT current_setting('app.grantee')::uuid))";
    let read =
        format!("CREATE POLICY grants_own ON grants AS RESTRICTIVE FOR SELECT TO app USING {own};");
    let write = format!(
        "CREATE POLICY grants_give ON grants AS RESTRICTIVE FOR INSERT TO app WITH CHECK {own};"
    );
    assert_eq!(findings(""), Vec::<String>::new());
    let mut hidden = findings(&read);
    hidden.sort();
    assert_eq!(hidden, ["grants.grants_noted", "grants.grants_pkey"]);
    // Only the primary key holds the grantee the policies compare.
    assert_eq!(
        findings(&format!("{read} {write}")),
        ["grants.grants_noted"]
    );
}

#[test]
fn a_null_in_the_key_itself_matters_only_where_the_key_compares_it() {
    let findings = |nulls: &str| {
        objects_under(
            organization_principal(),
            &edited(
                &organization_grants(
                    "resource_id, org_id, grantee",
                    &resource_check("", "INSERT", MATCHING_RESOURCE),
                ),
                &[
                    (
                        "UNIQUE (org_id, id));",
                        "project_id UUID, UNIQUE (org_id, id), UNIQUE (org_id, id, project_id));",
                    ),
                    (
                        "FOREIGN KEY (org_id, resource_id) REFERENCES resources (org_id, id)",
                        &format!(
                            "project_id UUID,
                             CONSTRAINT grants_project
                                 UNIQUE {nulls} (resource_id, project_id, grantee),
                             FOREIGN KEY (org_id, resource_id, project_id)
                                 REFERENCES resources (org_id, id, project_id)"
                        ),
                    ),
                ],
            ),
        )
    };
    assert_eq!(findings("NULLS DISTINCT"), Vec::<String>::new());
    assert_eq!(findings("NULLS NOT DISTINCT"), ["grants.grants_project"]);
}

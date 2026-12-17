//! Unique constraints that ignore the subject column of a row-level-security
//! table, observed through the public constrainer API. On PostgreSQL 17.11
//! and 18.6, a tenant that saw no row of another tenant's `users` got a
//! duplicate-key error inserting that tenant's email under a global unique
//! index, and stored it under one scoped to the tenant. A role holding no
//! `INSERT` got `permission denied` before any duplicate-key check, and one
//! holding only `UPDATE` of the predicate column of a partial unique index got
//! the duplicate-key error by moving its own row under the index. On 17.11 and
//! 18.7, a role inserting every column but `handle` stored a thousand rows
//! under `UNIQUE (handle, email)` sharing the email of a hidden row while
//! `gen_random_uuid()` filled `handle`, and got the duplicate-key error once
//! it could update `email` of a visible row sharing the hidden row's `handle`.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "
    CREATE TABLE users (id INT PRIMARY KEY, email TEXT, handle TEXT, tenant_id INT NOT NULL,
      UNIQUE (handle), UNIQUE (tenant_id, handle));
    ALTER TABLE users ENABLE ROW LEVEL SECURITY;
    CREATE POLICY users_rls ON users USING (tenant_id = current_setting('app.tenant', true)::int);
    CREATE TABLE notes (id INT PRIMARY KEY, slug TEXT UNIQUE);
    CREATE TABLE plain (id INT PRIMARY KEY, code TEXT UNIQUE, tenant_id INT);
    CREATE POLICY plain_rls ON plain USING (tenant_id = current_setting('app.tenant', true)::int);";

/// Level and message of every finding of the rule.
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
            Error::Violation(violation)
                if violation.rule().name
                    == "unscoped_unique_constraint_on_row_level_security_table" =>
            {
                Some((violation.level(), violation.message().to_owned()))
            }
            Error::Violation(_) | Error::Inactive(_) => None,
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

fn deployment() -> Deployment {
    Deployment::default()
        .with_credential("current_setting('app.tenant', true)")
        .expect("credential parses")
}

#[test]
fn unique_constraints_leaving_out_the_subject_are_reported() {
    let mut constrainer: GenericConstrainer<ParserDB> =
        UnscopedUniqueConstraintOnRowLevelSecurityTable::default().into();
    constrainer.set_deployment(deployment());
    let found = findings(
        &constrainer,
        "CREATE UNIQUE INDEX users_email ON users (email);
         CREATE UNIQUE INDEX users_email_scoped ON users (tenant_id, lower(email));
         CREATE INDEX users_by_email ON users (email);",
    );
    let messages: Vec<&str> = found.iter().map(|(_, message)| message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Unique constraint 'users_handle_key' on 'users' leaves out 'tenant_id', so a duplicate-key error reveals values in rows the caller's policies hide.",
            "Unique constraint 'users_email' on 'users' leaves out 'tenant_id', so a duplicate-key error reveals values in rows the caller's policies hide.",
        ]
    );
    assert!(found.iter().all(|(level, _)| *level == Level::Warn));
}

#[test]
fn the_rule_waits_for_a_credential_and_warns_by_default() {
    let mut constrainer = DefaultConstrainer::<ParserDB>::default();
    assert!(
        constrainer
            .inactive_rules(Engine::PostgreSql)
            .iter()
            .any(|inactive| inactive.rule().name
                == "unscoped_unique_constraint_on_row_level_security_table")
    );
    constrainer.set_deployment(deployment());
    assert_eq!(findings(&constrainer, "").len(), 1);
}

/// Messages of the rule's findings with `app` declared as the app role and
/// `anon` as the anonymous role, both created and stripped of every privilege
/// on `users` before `sql` runs.
fn client_findings(sql: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> =
        UnscopedUniqueConstraintOnRowLevelSecurityTable::default().into();
    constrainer.set_deployment(
        deployment()
            .with_app_role("app")
            .with_anonymous_role("anon"),
    );
    findings(
        &constrainer,
        &format!(
            "CREATE ROLE app; CREATE ROLE anon;
             REVOKE ALL ON users FROM app; REVOKE ALL ON users FROM anon;
             CREATE UNIQUE INDEX users_email ON users (lower(email)) WHERE handle IS NOT NULL;
             {sql}"
        ),
    )
    .into_iter()
    .map(|(_, message)| message)
    .collect()
}

#[test]
fn unique_indices_no_client_role_can_write_are_not_reported() {
    assert_eq!(
        client_findings("GRANT SELECT ON users TO app, anon; GRANT UPDATE (id) ON users TO app;"),
        Vec::<String>::new()
    );
}

#[test]
fn a_client_role_inserting_or_updating_a_key_column_keeps_the_finding() {
    let email = "Unique constraint 'users_email' on 'users' leaves out 'tenant_id', so a duplicate-key error reveals values in rows the caller's policies hide.";
    let handle = "Unique constraint 'users_handle_key' on 'users' leaves out 'tenant_id', so a duplicate-key error reveals values in rows the caller's policies hide.";
    assert_eq!(
        client_findings("GRANT INSERT (id) ON users TO anon;"),
        [handle, email]
    );
    assert_eq!(
        client_findings("GRANT UPDATE (email) ON users TO app;"),
        [email]
    );
    assert_eq!(
        client_findings("GRANT UPDATE (handle) ON users TO app;"),
        [handle, email]
    );
    assert_eq!(
        client_findings("GRANT UPDATE ON users TO PUBLIC;"),
        [handle, email]
    );
}

#[test]
fn a_declared_client_role_the_schema_never_creates_keeps_the_finding() {
    let mut constrainer: GenericConstrainer<ParserDB> =
        UnscopedUniqueConstraintOnRowLevelSecurityTable::default().into();
    constrainer.set_deployment(deployment().with_app_role("app"));
    assert_eq!(
        findings(&constrainer, "REVOKE ALL ON users FROM PUBLIC;").len(),
        1
    );
}

#[test]
fn each_subject_column_is_named_once() {
    let mut constrainer: GenericConstrainer<ParserDB> =
        UnscopedUniqueConstraintOnRowLevelSecurityTable::default().into();
    constrainer.set_deployment(deployment());
    let found = findings(
        &constrainer,
        "CREATE POLICY users_read ON users FOR SELECT
           USING (tenant_id = current_setting('app.tenant', true)::int);",
    );
    assert_eq!(
        found
            .into_iter()
            .map(|(_, message)| message)
            .collect::<Vec<_>>(),
        [
            "Unique constraint 'users_handle_key' on 'users' leaves out 'tenant_id', so a duplicate-key error reveals values in rows the caller's policies hide."
        ]
    );
}

/// Messages of the rule's findings on `accounts`, whose `handle` takes
/// `default`, with `app` declared as the app role and stripped of every
/// privilege on `accounts` before `sql` runs.
fn account_findings(default: &str, sql: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> =
        UnscopedUniqueConstraintOnRowLevelSecurityTable::default().into();
    constrainer.set_deployment(deployment().with_app_role("app"));
    findings(
        &constrainer,
        &format!(
            "CREATE ROLE app;
             CREATE TABLE accounts (id INT PRIMARY KEY, email TEXT, tenant_id INT NOT NULL,
               handle UUID NOT NULL UNIQUE DEFAULT {default});
             ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
             CREATE POLICY accounts_rls ON accounts
               USING (tenant_id = current_setting('app.tenant', true)::int);
             REVOKE ALL ON accounts FROM app;
             {sql}"
        ),
    )
    .into_iter()
    .map(|(_, message)| message)
    .filter(|message| message.contains("on 'accounts'"))
    .collect()
}

const ACCOUNTS_HANDLE: &str = "Unique constraint 'accounts_handle_key' on 'accounts' leaves out 'tenant_id', so a duplicate-key error reveals values in rows the caller's policies hide.";

#[test]
fn a_key_column_clients_leave_to_a_random_default_is_not_reported() {
    for default in [
        "gen_random_uuid()",
        "(pg_catalog.gen_random_uuid())",
        "uuidv4()",
        "uuidv7()",
        "uuidv7('-1 hour'::interval)",
    ] {
        assert_eq!(
            account_findings(
                default,
                "GRANT SELECT, INSERT (id, email, tenant_id), UPDATE (email) ON accounts TO app;"
            ),
            Vec::<String>::new(),
            "{default}"
        );
    }
}

#[test]
fn a_key_column_a_client_writes_or_a_repeatable_default_fills_keeps_the_finding() {
    for (default, sql) in [
        (
            "'00000000-0000-0000-0000-000000000000'",
            "GRANT INSERT (id) ON accounts TO app;",
        ),
        (
            "md5(random()::text)::uuid",
            "GRANT INSERT (id) ON accounts TO app;",
        ),
        (
            "extensions.uuidv4()",
            "GRANT INSERT (id) ON accounts TO app;",
        ),
        (
            "uuid_in('00000000-0000-0000-0000-000000000000')",
            "GRANT INSERT (id) ON accounts TO app;",
        ),
        (
            "gen_random_uuid()",
            "GRANT INSERT (id, handle) ON accounts TO app;",
        ),
        ("gen_random_uuid()", "GRANT INSERT ON accounts TO app;"),
        (
            "gen_random_uuid()",
            "GRANT INSERT (id) ON accounts TO app; GRANT UPDATE (handle) ON accounts TO app;",
        ),
    ] {
        assert_eq!(
            account_findings(default, sql),
            [ACCOUNTS_HANDLE],
            "{default} {sql}"
        );
    }
}

#[test]
fn a_random_key_column_shields_a_wider_key_from_inserts_but_not_from_updates() {
    let index = "CREATE UNIQUE INDEX accounts_handle_email ON accounts (handle, email);";
    assert_eq!(
        account_findings(
            "gen_random_uuid()",
            &format!("{index} GRANT INSERT (id, email) ON accounts TO app;")
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        account_findings(
            "gen_random_uuid()",
            &format!("{index} GRANT INSERT (id), UPDATE (email) ON accounts TO app;")
        ),
        [
            "Unique constraint 'accounts_handle_email' on 'accounts' leaves out 'tenant_id', so a duplicate-key error reveals values in rows the caller's policies hide."
        ]
    );
}

#[test]
fn a_random_column_under_an_expression_keeps_the_finding() {
    assert_eq!(
        account_findings(
            "gen_random_uuid()",
            "CREATE UNIQUE INDEX accounts_handle_prefix ON accounts (left(handle::text, 1));
             GRANT INSERT (id) ON accounts TO app;"
        ),
        [
            "Unique constraint 'accounts_handle_prefix' on 'accounts' leaves out 'tenant_id', so a duplicate-key error reveals values in rows the caller's policies hide."
        ]
    );
}

#[test]
fn a_before_trigger_writing_a_key_column_keeps_the_finding() {
    let trigger = |event: &str, body: &str| {
        format!(
            "CREATE FUNCTION accounts_before() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN {body} RETURN NEW; END $$;
             CREATE TRIGGER accounts_before BEFORE {event} ON accounts
               FOR EACH ROW EXECUTE FUNCTION accounts_before();"
        )
    };
    let rehandle = "NEW.handle := md5(NEW.email)::uuid;";
    let lower = "NEW.email := lower(NEW.email);";
    let unread = "CREATE FUNCTION accounts_before() RETURNS trigger LANGUAGE c
                    AS 'accounts', 'accounts_before';
                  CREATE TRIGGER accounts_before BEFORE INSERT ON accounts
                    FOR EACH ROW EXECUTE FUNCTION accounts_before();";
    for (sql, expected) in [
        (trigger("INSERT", rehandle), vec![ACCOUNTS_HANDLE]),
        (trigger("INSERT OR UPDATE", lower), vec![]),
        (trigger("UPDATE", rehandle), vec![ACCOUNTS_HANDLE]),
        (unread.to_owned(), vec![ACCOUNTS_HANDLE]),
    ] {
        assert_eq!(
            account_findings(
                "gen_random_uuid()",
                &format!("{sql} GRANT INSERT (id, email), UPDATE (email) ON accounts TO app;")
            ),
            expected,
            "{sql}"
        );
    }
    assert_eq!(
        account_findings(
            "gen_random_uuid()",
            &format!(
                "{} GRANT INSERT (id, email) ON accounts TO app;",
                trigger("UPDATE", rehandle)
            )
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_credential_only_write_policies_compare_scopes_no_key() {
    let mut constrainer: GenericConstrainer<ParserDB> =
        UnscopedUniqueConstraintOnRowLevelSecurityTable::default().into();
    constrainer.set_deployment(deployment());
    let found = findings(
        &constrainer,
        "CREATE TABLE runs (id INT PRIMARY KEY, code TEXT UNIQUE, performed_by INT);
         ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
         CREATE POLICY runs_read ON runs FOR SELECT USING (true);
         CREATE POLICY runs_insert ON runs FOR INSERT
           WITH CHECK (performed_by IS NULL OR performed_by = current_setting('app.tenant', true)::int);
         CREATE POLICY runs_update ON runs FOR UPDATE
           USING (performed_by = current_setting('app.tenant', true)::int);
         CREATE POLICY runs_delete ON runs FOR DELETE
           USING (performed_by = current_setting('app.tenant', true)::int);",
    );
    assert!(
        found
            .iter()
            .all(|(_, message)| !message.contains("on 'runs'")),
        "{found:?}"
    );
}

const INVITATIONS: &str = "
    CREATE ROLE app;
    CREATE TABLE organizations (id INT PRIMARY KEY);
    CREATE TABLE admins (organization_id INT NOT NULL REFERENCES organizations (id),
      user_id INT NOT NULL, PRIMARY KEY (organization_id, user_id));
    CREATE TABLE blocks (organization_id INT NOT NULL REFERENCES organizations (id),
      user_id INT NOT NULL, PRIMARY KEY (organization_id, user_id));
    CREATE FUNCTION administered() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER AS $$
      SELECT admin.organization_id FROM admins admin
      WHERE admin.user_id = current_setting('app.tenant', true)::int $$;
    CREATE FUNCTION blocking() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER AS $$
      SELECT block.organization_id FROM blocks block
      WHERE block.user_id = current_setting('app.tenant', true)::int $$;
    CREATE TABLE invitations (id INT PRIMARY KEY,
      organization_id INT NOT NULL REFERENCES organizations (id),
      invitee_id INT NOT NULL, code TEXT NOT NULL,
      UNIQUE (organization_id, code));
    ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
    CREATE POLICY invitations_read ON invitations FOR SELECT TO app
      USING (organization_id IN (SELECT administered())
        OR invitee_id = current_setting('app.tenant', true)::int);";

/// Messages of the rule's findings on `invitations` with `app` declared as
/// the app role, after `sql` runs on [`INVITATIONS`].
fn invitation_findings(sql: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> =
        UnscopedUniqueConstraintOnRowLevelSecurityTable::default().into();
    constrainer.set_deployment(deployment().with_app_role("app"));
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!("{INVITATIONS}{sql}"))
        .expect("schema parses");
    constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) => Some(violation.message().to_owned()),
            Error::Inactive(_) => None,
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

const ORGANIZATION_CODE: &str = "Unique constraint 'invitations_organization_id_code_key' on 'invitations' leaves out 'invitee_id', so a duplicate-key error reveals values in rows the caller's policies hide.";

const BLOCKED: &str =
    "CREATE POLICY invitations_blocked ON invitations AS RESTRICTIVE FOR ALL TO app
      USING (NOT (organization_id IN (SELECT blocking())))
      WITH CHECK (NOT (organization_id IN (SELECT blocking())));";

#[test]
fn a_key_column_every_write_pins_to_a_readable_set_scopes_the_key() {
    assert_eq!(
        invitation_findings(&format!(
            "GRANT SELECT, INSERT ON invitations TO app;
             CREATE POLICY invitations_write ON invitations FOR INSERT TO app
               WITH CHECK (organization_id IN (SELECT administered()));
             {BLOCKED}"
        )),
        Vec::<String>::new()
    );
    assert_eq!(
        invitation_findings(&format!(
            "GRANT SELECT, UPDATE (code) ON invitations TO app;
             CREATE POLICY invitations_edit ON invitations FOR UPDATE TO app
               USING (true) WITH CHECK (organization_id IN (SELECT administered()));
             {BLOCKED}"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_superkey_of_the_primary_key_pinned_to_a_readable_set_is_not_reported() {
    assert_eq!(
        invitation_findings(
            "CREATE UNIQUE INDEX invitations_scoped_id ON invitations (organization_id, id);
             GRANT SELECT, INSERT ON invitations TO app;
             CREATE POLICY invitations_write ON invitations FOR INSERT TO app
               WITH CHECK (organization_id IN (SELECT administered()));"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_write_free_to_choose_the_key_keeps_the_finding() {
    assert_eq!(
        invitation_findings(&format!(
            "GRANT SELECT, INSERT ON invitations TO app;
             CREATE POLICY invitations_write ON invitations FOR INSERT TO app WITH CHECK (true);
             {BLOCKED}"
        )),
        [ORGANIZATION_CODE]
    );
    assert_eq!(
        invitation_findings(
            "GRANT SELECT, INSERT, UPDATE (code) ON invitations TO app;
             CREATE POLICY invitations_write ON invitations FOR INSERT TO app
               WITH CHECK (organization_id IN (SELECT administered()));
             CREATE POLICY invitations_edit ON invitations FOR UPDATE TO app
               USING (true) WITH CHECK (true);"
        ),
        [ORGANIZATION_CODE]
    );
}

#[test]
fn a_restrictive_read_policy_hiding_pinned_rows_keeps_the_finding() {
    assert_eq!(
        invitation_findings(
            "GRANT SELECT, INSERT ON invitations TO app;
             CREATE POLICY invitations_write ON invitations FOR INSERT TO app
               WITH CHECK (organization_id IN (SELECT administered()));
             CREATE POLICY invitations_mine ON invitations AS RESTRICTIVE FOR SELECT TO app
               USING (invitee_id = current_setting('app.tenant', true)::int);"
        ),
        [ORGANIZATION_CODE]
    );
}

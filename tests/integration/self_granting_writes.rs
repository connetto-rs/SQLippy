//! Writes to authority tables that let the writer choose the scope policies
//! grant on, observed through the public constrainer API. Every flagged and
//! passing shape below was measured on PostgreSQL 17 and 18.

use sql_traits::errors::LookupError;
use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const CREDENTIAL: &str = "current_setting('app.user_id', true)";

const SCHEMA: &str = "
    CREATE TABLE teams (id INT PRIMARY KEY, owner TEXT);
    CREATE TABLE members (team_id INT REFERENCES teams (id), member TEXT, role TEXT,
      parent INT, PRIMARY KEY (team_id, member));
    CREATE TABLE invitations (team_id INT, invitee TEXT);
    CREATE TABLE docs (id INT, team_id INT);
    ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
    ALTER TABLE members ENABLE ROW LEVEL SECURITY;
    ALTER TABLE teams ENABLE ROW LEVEL SECURITY;";

/// Level and object of every finding of the rule.
fn findings<C: Constrainer<Database = ParserDB>>(constrainer: &C, sql: &str) -> Vec<String> {
    let sql = format!("{SCHEMA}{sql}").replace("CRED", CREDENTIAL);
    let database = ParserDB::parse(&PostgreSqlDialect {}, &sql).expect("schema parses");
    constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) if violation.rule().name == "self_granting_write" => {
                Some(format!("{:?} {}", violation.level(), violation.object()))
            }
            Error::Violation(_) | Error::Inactive(_) => None,
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

fn deployment() -> Deployment {
    Deployment::default()
        .with_credential(CREDENTIAL)
        .expect("credential parses")
}

fn reported(sql: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> = SelfGrantingWrite::default().into();
    constrainer.set_deployment(deployment());
    findings(&constrainer, sql)
}

/// Docs readable through a membership in their team.
const READ_BY_SUBLINK: &str = "CREATE POLICY docs_read ON docs FOR SELECT USING (
    team_id IN (SELECT team_id FROM members WHERE member = CRED));";

#[test]
fn a_write_choosing_a_scope_freely_is_reported() {
    for write in [
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);",
        "CREATE POLICY w ON members FOR UPDATE USING (member = CRED);",
        "CREATE POLICY w ON members FOR ALL USING (member = CRED);",
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (
           member = CRED OR team_id IN (SELECT team_id FROM invitations WHERE invitee = CRED));",
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (
           team_id IN (SELECT team_id FROM invitations));",
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (
           parent IN (SELECT team_id FROM invitations WHERE invitee = CRED));",
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (
           NOT (team_id = ANY (SELECT team_id FROM invitations WHERE invitee = CRED)));",
    ] {
        assert_eq!(
            reported(&format!("{READ_BY_SUBLINK} {write}")),
            ["Warn members.w"],
            "{write}"
        );
    }
}

#[test]
fn a_scope_constrained_by_a_credential_passes() {
    for write in [
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (
           member = CRED AND team_id IN (SELECT team_id FROM invitations WHERE invitee = CRED));",
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (
           EXISTS (SELECT 1 FROM invitations i WHERE i.team_id = members.team_id AND i.invitee = CRED));",
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (
           (team_id IN (SELECT team_id FROM invitations WHERE invitee = CRED))
           OR team_id IN (SELECT id FROM teams WHERE owner = CRED));",
        "CREATE POLICY w ON members FOR UPDATE USING (member = CRED)
           WITH CHECK (team_id IN (SELECT id FROM teams WHERE owner = CRED));",
        "CREATE POLICY w ON members FOR DELETE USING (member = CRED);",
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);
         CREATE POLICY g ON members AS RESTRICTIVE FOR INSERT WITH CHECK (
           team_id IN (SELECT team_id FROM invitations WHERE invitee = CRED));",
        "CREATE POLICY t ON teams FOR INSERT WITH CHECK (owner = CRED);",
    ] {
        assert_eq!(
            reported(&format!("{READ_BY_SUBLINK} {write}")),
            Vec::<String>::new(),
            "{write}"
        );
    }
}

#[test]
fn a_restrictive_guard_for_other_roles_or_commands_does_not_close_the_gap() {
    for guard in [
        "CREATE POLICY g ON members AS RESTRICTIVE FOR INSERT TO reviewers WITH CHECK (
           team_id IN (SELECT team_id FROM invitations WHERE invitee = CRED));",
        "CREATE POLICY g ON members AS RESTRICTIVE FOR DELETE USING (
           team_id IN (SELECT team_id FROM invitations WHERE invitee = CRED));",
        "CREATE POLICY g ON members AS RESTRICTIVE FOR INSERT WITH CHECK (member = CRED);",
    ] {
        assert_eq!(
            reported(&format!(
                "CREATE ROLE reviewers; {READ_BY_SUBLINK}
                 CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED); {guard}"
            )),
            ["Warn members.w"],
            "{guard}"
        );
    }
}

#[test]
fn only_scope_columns_of_authority_tables_count() {
    for sql in [
        "CREATE POLICY docs_read ON docs FOR SELECT USING (
           team_id IN (SELECT team_id FROM members));
         CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);",
        "CREATE POLICY docs_read ON docs FOR SELECT USING (
           EXISTS (SELECT 1 FROM members m WHERE m.member = CRED AND m.role = 'admin'));
         CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);",
        "CREATE POLICY docs_read ON docs FOR SELECT USING (
           id IN (SELECT team_id FROM teams JOIN members ON members.team_id = teams.id
                  WHERE teams.owner = CRED));
         CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);",
        "CREATE POLICY docs_read ON docs FOR SELECT USING (
           EXISTS (SELECT 1 FROM members m WHERE m.member = CRED AND m.team_id = m.parent));
         CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);",
        "CREATE POLICY docs_read ON docs FOR SELECT USING (EXISTS (
           SELECT 1 FROM teams t LEFT JOIN members m ON m.member = CRED
           WHERE m.team_id = docs.team_id));
         CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);",
        "CREATE POLICY docs_read ON docs FOR SELECT USING (
           team_id IN (VALUES (1)) OR team_id = ANY (ARRAY[1, 2]) OR CRED = current_user);
         CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);",
    ] {
        assert_eq!(reported(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn scopes_found_through_correlation_joins_and_helpers_are_reported() {
    for read in [
        "CREATE POLICY docs_read ON docs FOR SELECT USING (EXISTS (
           SELECT 1 FROM members m WHERE m.team_id = docs.team_id AND m.member = CRED));",
        "CREATE POLICY docs_read ON docs FOR SELECT USING (EXISTS (
           SELECT 1 FROM teams t JOIN members m ON m.member = (SELECT CRED)
           WHERE m.team_id = docs.team_id));",
        "CREATE POLICY docs_read ON docs FOR SELECT USING (team_id IN (
           SELECT t.id FROM teams t WHERE t.id IN (
             SELECT team_id FROM members WHERE (member = CRED))));",
        "CREATE TABLE people (id TEXT PRIMARY KEY, active BOOL);
         CREATE FUNCTION in_team(t INT) RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
           SELECT EXISTS (SELECT 1 FROM members m JOIN people p ON p.id = m.member
             WHERE m.team_id = t AND m.member = current_setting('app.user_id', true) AND p.active) $$;
         CREATE POLICY docs_read ON docs FOR SELECT USING (in_team(team_id));",
        "CREATE FUNCTION my_teams() RETURNS SETOF INT LANGUAGE sql STABLE
           AS $$ (SELECT team_id FROM public.members WHERE member = (current_setting('app.user_id', true)))
                 UNION (SELECT id FROM public.teams WHERE owner = current_setting('app.user_id', true)) $$;
         CREATE FUNCTION via() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ SELECT my_teams() $$;
         CREATE POLICY docs_read ON docs FOR SELECT USING (team_id = ANY (ARRAY(SELECT via())));
         CREATE POLICY docs_other ON docs FOR SELECT USING (team_id IN (SELECT my_teams()));",
    ] {
        assert_eq!(
            reported(&format!(
                "{read} CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);"
            )),
            ["Warn members.w"],
            "{read}"
        );
    }
}

#[test]
fn a_join_partner_inside_the_read_is_not_the_outer_row() {
    for read in [
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN (
           SELECT m.team_id FROM members m JOIN people p ON p.id = m.member
           WHERE m.member = CRED AND m.role = 'admin' AND p.active));",
        "CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN (
           SELECT m.team_id FROM (members m CROSS JOIN people p)
           WHERE p.id = m.member AND m.member = CRED AND m.role = 'admin' AND p.active));",
        "CREATE FUNCTION administered() RETURNS SETOF INT LANGUAGE sql STABLE AS $$
           SELECT m.team_id FROM members m JOIN people p ON p.id = m.member
           WHERE m.member = current_setting('app.user_id', true) AND m.role = 'admin' AND p.active $$;
         CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN (SELECT administered()));",
    ] {
        assert_eq!(
            reported(&format!(
                "CREATE TABLE people (id TEXT PRIMARY KEY, active BOOL);
                 ALTER TABLE members ADD FOREIGN KEY (member) REFERENCES people (id);
                 {READ_BY_SUBLINK} {read}"
            )),
            Vec::<String>::new(),
            "{read}"
        );
    }
}

#[test]
fn a_whole_primary_key_or_a_self_reference_names_no_other_scope() {
    assert_eq!(
        reported(
            "CREATE TABLE nodes (id INT PRIMARY KEY, parent INT REFERENCES nodes (id), owner TEXT);
             ALTER TABLE nodes ENABLE ROW LEVEL SECURITY;
             CREATE POLICY docs_read ON docs FOR SELECT USING (
               team_id IN (SELECT id FROM nodes WHERE owner = CRED)
               OR id IN (SELECT parent FROM nodes WHERE owner = CRED));
             CREATE POLICY w ON nodes FOR INSERT WITH CHECK (owner = CRED);"
        ),
        Vec::<String>::new()
    );
}

/// A write scoped by a helper whose body reads `WITH` items.
fn scoped_by_helper(body: &str) -> String {
    format!(
        "{READ_BY_SUBLINK}
         CREATE FUNCTION administered() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ {body} $$;
         CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN (SELECT administered()));"
    )
}

#[test]
fn a_helper_reading_with_items_that_require_a_credential_passes() {
    for body in [
        "WITH mine AS (SELECT m.team_id FROM members m WHERE m.member = CRED AND m.role = 'admin')
         SELECT team_id FROM mine",
        "WITH mine AS (SELECT team_id FROM members WHERE member = CRED),
              chosen AS (SELECT team_id FROM mine)
         SELECT t.id FROM teams t JOIN chosen c ON c.team_id = t.id",
        "WITH mine AS (SELECT team_id FROM members WHERE member = CRED)
         SELECT t.id FROM teams t, mine WHERE mine.team_id = t.id",
        "WITH mine AS (SELECT team_id FROM members WHERE member = CRED)
         SELECT id FROM teams WHERE id IN (SELECT team_id FROM mine)",
        "WITH mine AS (SELECT team_id FROM members WHERE member = CRED)
         SELECT id FROM teams WHERE id = (SELECT team_id FROM mine LIMIT 1)",
        "WITH mine AS (SELECT team_id FROM members WHERE member = CRED)
         SELECT t.id FROM teams t RIGHT JOIN mine ON mine.team_id = t.id",
        "WITH mine AS (SELECT team_id FROM members WHERE member = CRED)
         SELECT d.id FROM (SELECT id FROM teams) d JOIN mine ON mine.team_id = d.id",
        "WITH RECURSIVE tree (id) AS (
           SELECT team_id FROM members WHERE member = CRED
           UNION SELECT m.parent FROM members m JOIN tree ON m.team_id = tree.id)
         SELECT id FROM tree",
    ] {
        assert_eq!(
            reported(&scoped_by_helper(body)),
            Vec::<String>::new(),
            "{body}"
        );
    }
}

#[test]
fn a_helper_reading_with_items_that_return_rows_without_a_credential_is_reported() {
    for body in [
        "WITH everyone AS (SELECT team_id FROM members) SELECT team_id FROM everyone",
        "WITH mine AS (SELECT team_id FROM members WHERE member = CRED)
         SELECT t.id FROM teams t LEFT JOIN mine ON mine.team_id = t.id",
        "WITH mine AS (SELECT team_id FROM members WHERE member = CRED)
         SELECT i.team_id FROM mine JOIN teams t ON mine.team_id = t.id FULL JOIN invitations i ON true",
        "WITH chosen AS (SELECT team_id FROM invitations),
              invitations AS (SELECT team_id FROM members WHERE member = CRED)
         SELECT team_id FROM chosen",
        "WITH members AS (SELECT team_id FROM public.members WHERE member = CRED)
         SELECT team_id FROM public.members",
        "WITH RECURSIVE tree (id) AS (
           SELECT team_id FROM members
           UNION SELECT m.parent FROM members m JOIN tree ON m.team_id = tree.id WHERE m.member = CRED)
         SELECT id FROM tree",
    ] {
        assert_eq!(
            reported(&scoped_by_helper(body)),
            ["Warn members.w"],
            "{body}"
        );
    }
}

/// Helpers and views returning the caller's teams, every team, and the
/// invitees' names.
const RELATIONS: &str = "
    CREATE FUNCTION my_teams() RETURNS SETOF INT LANGUAGE sql STABLE
      AS $$ SELECT team_id FROM members WHERE member = current_setting('app.user_id', true) $$;
    CREATE FUNCTION my_teams_again() RETURNS SETOF INT LANGUAGE sql STABLE
      AS $$ SELECT t FROM my_teams() t $$;
    CREATE FUNCTION all_teams() RETURNS SETOF INT LANGUAGE sql STABLE
      AS $$ SELECT team_id FROM members $$;
    CREATE VIEW my_memberships AS SELECT team_id FROM members WHERE member = CRED;
    CREATE VIEW my_team_ids AS SELECT my_teams() AS team_id;
    CREATE VIEW from_my_teams AS SELECT t AS team_id FROM my_teams() t;
    CREATE VIEW all_memberships AS SELECT team_id FROM members;
    CREATE VIEW invitee_names AS SELECT lower(invitee) AS id FROM invitations;";

/// A write scoped by the set `scope` returns.
fn scoped_by(scope: &str) -> String {
    format!(
        "{READ_BY_SUBLINK} {RELATIONS}
         CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN ({scope}));"
    )
}

#[test]
fn a_set_reading_a_relation_that_requires_a_credential_passes() {
    for scope in [
        "SELECT d.team_id FROM (SELECT team_id FROM members WHERE member = CRED) d",
        "SELECT t.id FROM teams t JOIN (SELECT team_id FROM members WHERE member = CRED) d
           ON d.team_id = t.id",
        "SELECT team_id FROM my_memberships",
        "SELECT team_id FROM my_team_ids",
        "SELECT t FROM my_teams() t",
        "SELECT t.id FROM teams t, LATERAL my_teams() m WHERE m = t.id",
        "SELECT team_id FROM from_my_teams",
        "SELECT my_teams_again()",
        "SELECT t.id FROM (teams t JOIN my_memberships m ON m.team_id = t.id)",
        "SELECT team_id FROM members WHERE member = CRED
         INTERSECT SELECT team_id FROM invitations",
        "SELECT team_id FROM invitations
         INTERSECT SELECT team_id FROM members WHERE member = CRED",
        "SELECT team_id FROM members WHERE member = CRED
         EXCEPT SELECT team_id FROM invitations",
        "SELECT i.team_id FROM invitations i JOIN (SELECT CRED AS id) me ON i.invitee = me.id",
        "WITH me AS (SELECT CRED AS id)
         SELECT i.team_id FROM invitations i, me WHERE i.invitee = me.id",
        "SELECT i.team_id FROM invitations i CROSS JOIN LATERAL (SELECT CRED AS id) me
         WHERE i.invitee = me.id",
        "SELECT i.team_id FROM invitations i JOIN (VALUES (CRED)) me (id) ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i
         JOIN (SELECT CRED AS id UNION SELECT NULL) me ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i
         JOIN (SELECT CRED AS id INTERSECT SELECT invitee FROM invitations) me
           ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i
         JOIN (SELECT CRED AS id EXCEPT SELECT 'dan') me ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i
         JOIN (SELECT invitee AS id FROM invitations INTERSECT SELECT CRED) me
           ON i.invitee = me.id",
    ] {
        assert_eq!(reported(&scoped_by(scope)), Vec::<String>::new(), "{scope}");
    }
}

#[test]
fn a_set_compared_with_any_that_requires_a_credential_passes() {
    for scope in [
        "SELECT team_id FROM members WHERE member = CRED
         UNION SELECT id FROM teams WHERE owner = CRED",
        "SELECT my_teams()",
    ] {
        assert_eq!(
            reported(&format!(
                "{READ_BY_SUBLINK} {RELATIONS}
                 CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id = ANY ({scope}));"
            )),
            Vec::<String>::new(),
            "{scope}"
        );
    }
}

#[test]
fn a_set_reading_a_relation_that_returns_rows_without_a_credential_is_reported() {
    for scope in [
        "SELECT d.team_id FROM (SELECT team_id FROM members) d",
        "SELECT t.id FROM teams t LEFT JOIN (SELECT team_id FROM members WHERE member = CRED) d
           ON d.team_id = t.id",
        "SELECT t FROM all_teams() t",
        "SELECT u FROM unnest(ARRAY[1, 2]) u",
        "SELECT t.id FROM teams t LEFT JOIN LATERAL my_teams() m ON m = t.id",
        "SELECT team_id FROM all_memberships",
        "SELECT team_id FROM invitations
         EXCEPT SELECT team_id FROM members WHERE member = CRED",
        "SELECT i.team_id FROM invitations i
         JOIN (SELECT coalesce(CRED, 'bob') AS id) me ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i
         JOIN (VALUES (CRED), ('bob')) me (id) ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i
         JOIN (SELECT CRED AS id UNION SELECT 'bob') me ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i
         JOIN (SELECT 'bob' AS id EXCEPT SELECT CRED) me ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i JOIN invitee_names me ON i.invitee = me.id",
        "SELECT i.team_id FROM invitations i
         JOIN (SELECT (SELECT min(invitee) FROM invitations) AS id) me ON i.invitee = me.id",
    ] {
        assert_eq!(reported(&scoped_by(scope)), ["Warn members.w"], "{scope}");
    }
}

fn granted(check: &str, scope: &str) -> String {
    format!(
        "{READ_BY_SUBLINK}
         CREATE TABLE grants (team_id INT, grantee TEXT, audience TEXT NOT NULL, role TEXT NOT NULL);
         CREATE VIEW admin_grants AS SELECT * FROM grants WHERE role = 'admin';
         {check}
         CREATE FUNCTION administered() RETURNS SETOF INT LANGUAGE sql STABLE AS $$
           SELECT team_id FROM grants WHERE role = 'admin' AND (grantee = CRED OR audience = 'everyone') $$;
         CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN ({scope}));"
    )
}

const ADMIN_SCOPES: [&str; 17] = [
    "SELECT administered()",
    "SELECT team_id FROM grants WHERE role = 'admin' AND (grantee = CRED OR audience = 'everyone')",
    "SELECT g.team_id FROM grants AS g
       WHERE g.role = 'admin' AND (g.grantee = (SELECT CRED) OR g.audience = 'everyone')",
    "SELECT g.team_id FROM grants g WHERE g.team_id = members.team_id
       AND g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
    "SELECT i.team_id FROM invitations i JOIN grants g ON g.team_id = i.team_id
       AND g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
    "SELECT i.team_id FROM invitations i JOIN grants g ON g.team_id = i.team_id
       WHERE g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
    "SELECT i.team_id FROM invitations i INNER JOIN grants g ON g.team_id = i.team_id
       AND g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
    "SELECT team_id FROM grants WHERE role = 'admin'
       AND (grantee IN (SELECT invitee FROM invitations WHERE invitee = CRED) OR audience = 'everyone')",
    "SELECT team_id FROM grants WHERE role = 'admin' AND grantee = CRED
     UNION SELECT team_id FROM grants WHERE role = 'admin' AND audience = 'everyone'",
    "SELECT team_id FROM invitations
     WHERE team_id IN (SELECT team_id FROM grants WHERE role = 'admin' AND grantee = CRED)
       OR team_id IN (SELECT team_id FROM grants WHERE role = 'admin' AND audience = 'everyone')",
    "SELECT team_id FROM admin_grants WHERE grantee = CRED OR audience = 'everyone'",
    "SELECT g.team_id FROM (SELECT * FROM grants WHERE role = 'admin') g
       WHERE g.grantee = CRED OR g.audience = 'everyone'",
    "WITH admin AS (SELECT team_id, grantee, audience FROM grants WHERE role = 'admin')
     SELECT team_id FROM admin WHERE grantee = CRED OR audience = 'everyone'",
    "SELECT g.team_id FROM grants g CROSS JOIN LATERAL (SELECT CRED AS id) me
       WHERE g.role = 'admin' AND (g.grantee = me.id OR g.audience = 'everyone')",
    "SELECT g.team_id FROM (SELECT CRED AS id) me
       JOIN grants g ON g.role = 'admin' AND (g.grantee = me.id OR g.audience = 'everyone')",
    "SELECT a.team_id FROM invitations i JOIN admin_grants a ON a.team_id = i.team_id
       WHERE a.grantee = CRED OR a.audience = 'everyone'",
    "SELECT g.team_id FROM generate_series(1, 1) u CROSS JOIN grants g
       WHERE g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
];

#[test]
fn a_credential_free_arm_the_checks_refuse_passes() {
    for check in [
        "audience <> 'everyone' OR role <> 'admin'",
        "NOT (audience = 'everyone' AND role = 'admin')",
        "CASE WHEN audience = 'everyone' THEN role <> 'admin' ELSE true END",
        "CASE audience WHEN 'everyone' THEN role <> 'admin' ELSE true END",
    ] {
        for scope in ADMIN_SCOPES {
            assert_eq!(
                reported(&granted(
                    &format!("ALTER TABLE grants ADD CHECK ({check});"),
                    scope
                )),
                Vec::<String>::new(),
                "{check} {scope}"
            );
        }
    }
}

#[test]
fn a_credential_free_arm_the_checks_admit_is_reported() {
    for check in [
        "",
        "ALTER TABLE grants ADD CHECK (audience <> 'everyone' OR role <> 'owner');",
        "ALTER TABLE grants ADD CONSTRAINT audience_not_admin
           CHECK (audience <> 'everyone' OR role <> 'admin') NOT VALID;",
    ] {
        for scope in ADMIN_SCOPES {
            assert_eq!(
                reported(&granted(check, scope)),
                ["Warn members.w"],
                "{check} {scope}"
            );
        }
    }
    let check = "ALTER TABLE grants ADD CHECK (audience <> 'everyone' OR role <> 'admin');
        CREATE SCHEMA private;
        CREATE TABLE private.grants (team_id INT, grantee TEXT, audience TEXT, role TEXT);
        CREATE FUNCTION private_administered() RETURNS SETOF INT LANGUAGE sql STABLE
          SET search_path = private AS $$
          SELECT team_id FROM grants WHERE role = 'admin' AND (grantee = CRED OR audience = 'everyone') $$;
        CREATE VIEW swapped (team_id, grantee, role, audience) AS
          SELECT team_id, grantee, audience, role FROM grants;";
    for scope in [
        "SELECT private_administered()",
        "WITH grants AS (SELECT team_id, invitee AS grantee, 'everyone' AS audience, 'admin' AS role
                        FROM invitations)
         SELECT team_id FROM grants WHERE role = 'admin' AND (grantee = CRED OR audience = 'everyone')",
        "SELECT i.team_id FROM invitations i LEFT JOIN grants g ON g.team_id = i.team_id
         WHERE g.grantee = CRED OR g.audience IS NULL",
        "SELECT team_id FROM grants WHERE role = 'admin'
           AND (NOT (grantee IN (SELECT invitee FROM invitations WHERE invitee = CRED))
             OR audience = 'everyone')",
        "SELECT g.team_id
         FROM (SELECT team_id, grantee, role, 'everyone' AS audience FROM grants) g
         WHERE g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
        "SELECT g.team_id
         FROM (SELECT * FROM grants UNION ALL SELECT 1, NULL, 'everyone', 'admin') g
         WHERE g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
        "SELECT g.team_id FROM grants g CROSS JOIN LATERAL (SELECT 'everyone' AS audience) me
         WHERE g.role = 'admin' AND (g.grantee = CRED OR me.audience = 'everyone')",
        "SELECT i.team_id FROM invitations i
         LEFT JOIN (SELECT * FROM grants WHERE role = 'admin') g ON g.team_id = i.team_id
         WHERE g.grantee = CRED OR g.audience IS NULL",
        "SELECT g.team_id
         FROM (SELECT team_id, role, audience FROM grants GROUP BY ROLLUP (team_id, role, audience)) g
         WHERE g.role = 'admin' AND g.audience IS NULL",
        "SELECT team_id FROM swapped
         WHERE role = 'admin' AND (grantee = CRED OR audience = 'everyone')",
        "SELECT g.team_id
         FROM (SELECT team_id, grantee, audience, role
               FROM (SELECT team_id, grantee, 'everyone' AS audience, role FROM grants) x) g
         WHERE g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
        "SELECT g.team_id
         FROM (SELECT * FROM (SELECT team_id, grantee, 'everyone' AS audience, role FROM grants) x) g
         WHERE g.role = 'admin' AND (g.grantee = CRED OR g.audience = 'everyone')",
        "SELECT g.team_id FROM (SELECT team_id, grantee, audience, members.role FROM grants) g
         WHERE g.role = 'member' AND (g.grantee = CRED OR g.audience = 'direct')",
        "SELECT g.team_id FROM generate_series(1, 1) u CROSS JOIN grants g
         WHERE g.role = 'admin' AND (g.grantee = CRED OR EXISTS (SELECT 1 WHERE u = 1))",
    ] {
        assert_eq!(
            reported(&granted(check, scope)),
            ["Warn members.w"],
            "{scope}"
        );
    }
    let shadowed = "CREATE SCHEMA private;
        CREATE TABLE private.grants (team_id INT, grantee TEXT, audience TEXT NOT NULL, role TEXT NOT NULL);
        ALTER TABLE private.grants ADD CHECK (audience <> 'everyone' OR role <> 'admin');
        SET search_path = private, public;
        CREATE FUNCTION public_administered() RETURNS SETOF INT LANGUAGE sql STABLE
          SET search_path = public AS $$
          SELECT team_id FROM grants WHERE role = 'admin' AND (grantee = CRED OR audience = 'everyone') $$;";
    assert_eq!(
        reported(&granted(shadowed, "SELECT public_administered()")),
        ["Warn members.w"]
    );
}

/// The administrators' write through the caller's name the function
/// `caller` defines, read by a definer as `administered_for`.
fn administered_through(caller: &str, administered_for: &str) -> String {
    format!(
        "{READ_BY_SUBLINK} {caller}
         CREATE FUNCTION administered_for(kind TEXT) RETURNS SETOF INT LANGUAGE sql STABLE
           SECURITY DEFINER AS $$ {administered_for} $$;
         CREATE FUNCTION administered() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER AS $$
           SELECT * FROM administered_for(current_setting('role')) $$;
         CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN (SELECT * FROM administered()));"
    )
}

/// A definer reading the caller's name as `member = (SELECT caller(kind))`.
const ADMINISTERED_FOR: &str =
    "SELECT team_id FROM members WHERE member = (SELECT caller(kind)) AND role = 'admin'";

/// [`administered_through`] a `LANGUAGE sql` caller whose body is the
/// query `caller`.
fn scoped_by_caller_in(caller: &str, administered_for: &str) -> String {
    administered_through(
        &format!(
            "CREATE FUNCTION caller(kind TEXT) RETURNS TEXT LANGUAGE sql STABLE AS $$ {caller} $$;"
        ),
        administered_for,
    )
}

fn scoped_by_caller(caller: &str) -> String {
    scoped_by_caller_in(caller, ADMINISTERED_FOR)
}

#[test]
fn a_scalar_helper_null_in_a_return_or_plpgsql_body_passes() {
    for caller in [
        "CREATE FUNCTION caller(kind TEXT) RETURNS TEXT LANGUAGE sql STABLE
           RETURN CASE WHEN kind = 'authenticated' THEN CRED END;",
        "CREATE FUNCTION caller(kind TEXT) RETURNS TEXT LANGUAGE plpgsql STABLE AS $$
         BEGIN
           IF kind = 'authenticated' THEN RETURN CRED; END IF;
           RETURN NULL;
         END $$;",
    ] {
        assert_eq!(
            reported(&administered_through(caller, ADMINISTERED_FOR)),
            Vec::<String>::new(),
            "{caller}"
        );
    }
}

#[test]
fn a_scalar_helper_with_a_value_in_a_return_or_plpgsql_body_is_reported() {
    for caller in [
        "CREATE FUNCTION caller(kind TEXT) RETURNS TEXT LANGUAGE sql STABLE
           RETURN coalesce(CRED, 'anonymous');",
        "CREATE FUNCTION caller(kind TEXT) RETURNS TEXT LANGUAGE plpgsql STABLE AS $$
         BEGIN
           IF kind = 'delegated' THEN RETURN CRED; END IF;
           RETURN kind;
         END $$;",
        "CREATE FUNCTION caller(kind TEXT) RETURNS TEXT LANGUAGE plpgsql STABLE AS $$
         BEGIN
           kind := 'anonymous';
           RETURN kind;
         END $$;",
        "CREATE FUNCTION caller(kind TEXT) RETURNS TEXT LANGUAGE plpgsql STABLE AS $$
         DECLARE
           who TEXT := CRED;
         BEGIN
           RETURN coalesce(who, 'anonymous');
         END $$;",
        "CREATE FUNCTION caller(kind TEXT, OUT who TEXT) LANGUAGE plpgsql STABLE AS $$
         BEGIN
           who := coalesce(CRED, 'anonymous');
           RETURN;
         END $$;",
    ] {
        assert_eq!(
            reported(&administered_through(caller, ADMINISTERED_FOR)),
            ["Warn members.w"],
            "{caller}"
        );
    }
}

#[test]
fn a_plpgsql_helper_returning_a_relation_in_another_database_fails_the_lookup() {
    let mut constrainer: GenericConstrainer<ParserDB> = SelfGrantingWrite::default().into();
    constrainer.set_deployment(deployment());
    let caller = "CREATE FUNCTION caller(kind TEXT) RETURNS TEXT LANGUAGE plpgsql STABLE AS $$
         BEGIN
           RETURN (SELECT member FROM elsewhere.public.members LIMIT 1);
         END $$;";
    let sql = format!("{SCHEMA}{}", administered_through(caller, ADMINISTERED_FOR))
        .replace("CRED", CREDENTIAL);
    let database = ParserDB::parse(&PostgreSqlDialect {}, &sql).expect("schema parses");
    let diagnostics = constrainer.diagnostics(&database);
    assert!(
        diagnostics.iter().any(|diagnostic| matches!(
            diagnostic,
            Error::Lookup(LookupError::InvalidObjectName { object_name, .. })
                if object_name == "elsewhere.public.members"
        )),
        "{diagnostics:?}"
    );
}

#[test]
fn a_scalar_helper_null_without_a_credential_passes() {
    for caller in [
        "SELECT CASE WHEN kind IN ('authenticated', 'delegated') THEN CRED END",
        "SELECT CRED",
        "SELECT invitee FROM invitations WHERE invitee = CRED",
        "WITH me AS (SELECT CRED AS id) SELECT id FROM me WHERE kind = 'authenticated'",
        "SELECT caller_again(kind)",
    ] {
        assert_eq!(
            reported(&format!(
                "CREATE FUNCTION caller_again(kind TEXT) RETURNS TEXT LANGUAGE sql STABLE AS $$
                   SELECT CASE WHEN kind = 'authenticated' THEN CRED END $$;
                 {}",
                scoped_by_caller(caller)
            )),
            Vec::<String>::new(),
            "{caller}"
        );
    }
}

#[test]
fn a_scalar_helper_with_a_value_without_a_credential_is_reported() {
    for caller in [
        "SELECT CASE WHEN kind = 'delegated' THEN CRED ELSE kind END",
        "SELECT coalesce(CRED, 'anonymous')",
        "SELECT count(*)::TEXT FROM invitations WHERE invitee = CRED",
        "SELECT invitee FROM invitations",
        "SELECT invitee FROM invitations WHERE invitee = CRED OR kind IS NOT NULL",
        "WITH me AS (SELECT coalesce(CRED, 'anonymous') AS id) SELECT id FROM me",
    ] {
        assert_eq!(
            reported(&scoped_by_caller(caller)),
            ["Warn members.w"],
            "{caller}"
        );
    }
}

/// A caller's name, `NULL` without a credential.
const NULL_CALLER: &str = "SELECT CASE WHEN kind = 'authenticated' THEN CRED END";

#[test]
fn a_definer_reading_a_null_caller_through_a_relation_passes() {
    for administered_for in [
        "WITH me AS (SELECT caller(kind) AS id)
         SELECT m.team_id FROM members m, me WHERE m.member = me.id AND m.role = 'admin'",
        "SELECT m.team_id FROM members m JOIN (SELECT caller(kind) AS id) me ON m.member = me.id
         WHERE m.role = 'admin'",
    ] {
        assert_eq!(
            reported(&scoped_by_caller_in(NULL_CALLER, administered_for)),
            Vec::<String>::new(),
            "{administered_for}"
        );
    }
}

#[test]
fn a_definer_reading_a_caller_with_a_value_through_a_relation_is_reported() {
    assert_eq!(
        reported(&scoped_by_caller_in(
            NULL_CALLER,
            "SELECT m.team_id FROM members m
             JOIN (SELECT coalesce(caller(kind), 'anonymous') AS id) me ON m.member = me.id
             WHERE m.role = 'admin'"
        )),
        ["Warn members.w"]
    );
}

const GRANTEE_KINDS: &str = "
    CREATE TYPE grant_role AS ENUM ('reader', 'writer', 'admin');
    CREATE TYPE grantee_kind AS ENUM ('user', 'everyone');
    CREATE TABLE grantees (id INT PRIMARY KEY, kind grantee_kind NOT NULL, member TEXT,
      UNIQUE (id, kind));
    CREATE TABLE grants (team_id INT NOT NULL, grantee_id INT NOT NULL,
      grantee_kind grantee_kind NOT NULL, role grant_role NOT NULL,
      FOREIGN KEY (grantee_id, grantee_kind) REFERENCES grantees (id, kind),
      CHECK (grantee_kind <> 'everyone' OR role <> 'admin'));
    CREATE FUNCTION caller_grantees(caller_kind TEXT) RETURNS SETOF INT LANGUAGE sql STABLE
      SECURITY DEFINER AS $$
      SELECT id FROM grantees WHERE kind = 'everyone' AND caller_kind = 'authenticated'
      UNION SELECT id FROM grantees WHERE kind = 'user' AND member = CRED $$;
    CREATE FUNCTION teams_with_for(caller_kind TEXT, min_role grant_role) RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER AS $$
      SELECT team_id FROM grants
      WHERE grantee_id IN (SELECT * FROM caller_grantees(caller_kind)) AND role >= min_role $$;
    CREATE FUNCTION teams_with(min_role grant_role) RETURNS SETOF INT LANGUAGE sql STABLE
      SECURITY DEFINER AS $$ SELECT * FROM teams_with_for(current_setting('role'), min_role) $$;
    CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN (SELECT * FROM teams_with('admin')));";

const NAMESPACED_GRANTEE_KINDS: &str = "
    CREATE TYPE grant_role AS ENUM ('reader', 'writer', 'admin');
    CREATE TYPE grantee_kind AS ENUM ('user', 'everyone');
    CREATE TABLE grantees (namespace_id INT, id INT, kind grantee_kind NOT NULL, member TEXT,
      PRIMARY KEY (namespace_id, id), UNIQUE (namespace_id, id, kind));
    CREATE TABLE grants (team_id INT NOT NULL, grantee_namespace_id INT NOT NULL,
      grantee_id INT NOT NULL, grantee_kind grantee_kind NOT NULL, role grant_role NOT NULL,
      FOREIGN KEY (grantee_namespace_id, grantee_id, grantee_kind)
        REFERENCES grantees (namespace_id, id, kind),
      CHECK (grantee_kind <> 'everyone' OR role <> 'admin'));
    CREATE FUNCTION caller_grantees(caller_kind TEXT) RETURNS TABLE (namespace_id INT, id INT)
      LANGUAGE sql STABLE SECURITY DEFINER AS $$
      SELECT grantee.namespace_id, grantee.id FROM grantees grantee
      WHERE grantee.kind = 'everyone' AND caller_kind = 'authenticated'
      UNION SELECT namespace_id, id FROM grantees WHERE kind = 'user' AND member = CRED $$;
    CREATE FUNCTION teams_with(caller_kind TEXT, min_role grant_role) RETURNS SETOF INT
      LANGUAGE sql STABLE SECURITY DEFINER AS $$
      SELECT permission.team_id FROM grants permission
      WHERE (permission.grantee_namespace_id, permission.grantee_id)
        IN (SELECT * FROM caller_grantees(caller_kind))
        AND permission.role >= min_role $$;
    CREATE POLICY w ON members FOR INSERT WITH CHECK (
      team_id IN (SELECT * FROM teams_with(current_setting('role'), 'admin')));";

/// `GRANTEE_KINDS` with each pair of `edits` replaced, the first by the
/// second.
fn grantee_kinds(edits: &[(&str, &str)]) -> String {
    let mut sql = format!("{READ_BY_SUBLINK}{GRANTEE_KINDS}");
    for (written, replacement) in edits {
        assert!(sql.contains(written), "{written}");
        sql = sql.replace(written, replacement);
    }
    sql
}

#[test]
fn a_grant_whose_kind_a_key_ties_to_an_audience_the_checks_refuse_passes() {
    for edits in [
        &[][..],
        &[("role >= min_role", "role = min_role")],
        &[("role >= min_role", "role = 'admin'")],
        &[("teams_with('admin')", "teams_with('admin'::grant_role)")],
        &[(
            "grantee_id IN (SELECT * FROM caller_grantees(caller_kind))",
            "grantee_id IN (SELECT id FROM grantees WHERE kind = 'everyone' OR member = CRED)",
        )],
        &[
            (
                "grantee_kind grantee_kind NOT NULL",
                "grantee_kind grantee_kind",
            ),
            (
                "REFERENCES grantees (id, kind)",
                "REFERENCES grantees (id, kind) MATCH FULL",
            ),
        ],
        &[("teams_with('admin')", "teams_with(('admin'))")],
        &[(
            EVERYONE_ARM,
            "(SELECT id FROM grantees WHERE kind = 'everyone' AND caller_kind = 'authenticated')",
        )],
        &[(
            EVERYONE_ARM,
            "SELECT id FROM grantees WHERE (kind = 'everyone' AND caller_kind = 'authenticated')",
        )],
        &[(
            EVERYONE_ARM,
            "SELECT id FROM grantees WHERE kind = 'everyone' AND $1 = 'authenticated'",
        )],
        &[(
            EVERYONE_ARM,
            "SELECT id FROM grantees WHERE kind = 'everyone' AND caller_kind = 'authenticated'
             UNION SELECT id FROM grantees WHERE kind = 'everyone' AND caller_kind = 'delegated'",
        )],
        &[(
            "grantee_id IN (SELECT * FROM caller_grantees(caller_kind))",
            "grantee_id IN (SELECT id FROM grantees
               WHERE kind = 'everyone' AND grants.role IS NOT NULL OR member = CRED)",
        )],
        &[(
            "SELECT team_id FROM grants",
            "SELECT team_id FROM grants AS \"Granted\"",
        )],
        &[(
            "SELECT team_id FROM grants",
            "SELECT grants.team_id FROM teams JOIN grants ON grants.team_id = teams.id",
        )],
        &[(
            "WHERE grantee_id IN (SELECT * FROM caller_grantees(caller_kind)) AND role >= min_role",
            "JOIN invitations USING (team_id)
             WHERE grantee_id IN (SELECT * FROM caller_grantees(caller_kind)) AND role >= min_role
               AND team_id IN (SELECT team_id FROM invitations)",
        )],
        &[
            (
                "REFERENCES grantees (id, kind)",
                "REFERENCES grantees (id, kind) DEFERRABLE INITIALLY DEFERRED",
            ),
            (
                "CREATE FUNCTION caller_grantees",
                "CREATE FUNCTION grant_grantee() RETURNS TRIGGER LANGUAGE plpgsql AS $t$
                 BEGIN
                   INSERT INTO grantees (id, kind) VALUES (NEW.grantee_id, NEW.grantee_kind)
                     ON CONFLICT (id, kind) DO NOTHING;
                   RETURN NULL;
                 END $t$;
                 CREATE TRIGGER grants_grantee AFTER INSERT ON grants
                   FOR EACH ROW EXECUTE FUNCTION grant_grantee();
                 CREATE FUNCTION caller_grantees",
            ),
        ],
    ] {
        assert_eq!(
            reported(&grantee_kinds(edits)),
            Vec::<String>::new(),
            "{edits:?}"
        );
    }
    assert_eq!(
        reported(&format!("{READ_BY_SUBLINK}{NAMESPACED_GRANTEE_KINDS}")),
        Vec::<String>::new()
    );
}

#[test]
fn a_grant_whose_kind_nothing_ties_to_an_audience_is_reported() {
    for edits in [
        &[(
            "REFERENCES grantees (id, kind)",
            "REFERENCES grantees (id, kind) DEFERRABLE INITIALLY DEFERRED",
        )][..],
        &[(
            "REFERENCES grantees (id, kind)",
            "REFERENCES grantees (id, kind) DEFERRABLE",
        )],
        &[(
            "grantee_kind grantee_kind NOT NULL",
            "grantee_kind grantee_kind",
        )],
        &[("id INT PRIMARY KEY", "id INT NOT NULL")],
        &[("kind = 'everyone' AND", "kind = 'user' AND")],
        &[(
            "SELECT id FROM grantees WHERE kind = 'everyone'",
            "SELECT team_id FROM invitations WHERE team_id > 0",
        )],
        &[("teams_with('admin')", "teams_with('writer')")],
        &[(
            "teams_with('admin')",
            "teams_with(current_setting('app.min_role')::grant_role)",
        )],
    ] {
        assert_eq!(
            reported(&grantee_kinds(edits)),
            ["Warn members.w"],
            "{edits:?}"
        );
    }
}

/// The arm of `caller_grantees` reaching audience grantees.
const EVERYONE_ARM: &str =
    "SELECT id FROM grantees WHERE kind = 'everyone' AND caller_kind = 'authenticated'";

/// Sets of grantees beyond `GRANTEE_KINDS`, read by the arms below.
const MORE_GRANTEES: &str = "CREATE TABLE open_grantees (id NUMERIC);
    CREATE VIEW open_view AS SELECT id FROM grantees;
    CREATE FUNCTION open_ids(caller_kind TEXT) RETURNS SETOF INT LANGUAGE plpgsql STABLE AS $f$
      BEGIN RETURN QUERY SELECT id FROM grantees; END $f$;
    CREATE FUNCTION caller_grantees";

#[test]
fn a_set_of_grantees_whose_kind_the_judge_cannot_follow_is_reported() {
    for arm in [
        "SELECT id FROM grantees WHERE kind = 'everyone' AND caller_kind = 'authenticated'
         UNION VALUES (1)",
        "SELECT g.id FROM grantees g JOIN invitations i ON i.team_id = g.id
         WHERE caller_kind = 'authenticated'",
        "SELECT id FROM (SELECT id FROM grantees) g WHERE caller_kind = 'authenticated'",
        "SELECT * FROM open_ids(caller_kind)",
        "SELECT id + 0 FROM grantees WHERE caller_kind = 'authenticated'",
        "SELECT * FROM open_grantees WHERE caller_kind = 'authenticated'",
        "SELECT o.* FROM open_grantees o WHERE caller_kind = 'authenticated'",
        "SELECT id FROM open_view WHERE caller_kind = 'authenticated'",
        "WITH everyone_ids AS (SELECT id FROM grantees)
         SELECT id FROM everyone_ids WHERE caller_kind = 'authenticated'",
        "SELECT id FROM grantees",
    ] {
        assert_eq!(
            reported(&grantee_kinds(&[
                ("CREATE FUNCTION caller_grantees", MORE_GRANTEES),
                (EVERYONE_ARM, arm)
            ])),
            ["Warn members.w"],
            "{arm}"
        );
    }
    for tested in [
        "-grantee_id IN (SELECT * FROM caller_grantees(caller_kind))",
        "grantee_id IN (SELECT -g FROM caller_grantees(caller_kind) g)",
        "grantee_id IN (SELECT grants.grantee_id FROM grantees WHERE caller_kind = 'authenticated')",
        "EXISTS (SELECT FROM invitations WHERE grants.grantee_id IN (
           SELECT id FROM grantees WHERE caller_kind = 'authenticated'))",
    ] {
        assert_eq!(
            reported(&grantee_kinds(&[(
                "grantee_id IN (SELECT * FROM caller_grantees(caller_kind))",
                tested
            )])),
            ["Warn members.w"],
            "{tested}"
        );
    }
}

const SUBTYPED_GRANTEES: &str = "
    CREATE TYPE grant_role AS ENUM ('reader', 'writer', 'admin');
    CREATE TYPE grantee_kind AS ENUM ('user', 'everyone', 'squad', 'link');
    CREATE TABLE grantees (id INT PRIMARY KEY, kind grantee_kind NOT NULL, member TEXT,
      UNIQUE (id, kind));
    CREATE TABLE squads (id INT PRIMARY KEY,
      kind grantee_kind GENERATED ALWAYS AS ('squad') STORED NOT NULL, parent INT,
      FOREIGN KEY (id, kind) REFERENCES grantees (id, kind) DEFERRABLE INITIALLY DEFERRED);
    CREATE TABLE links (id INT PRIMARY KEY,
      kind grantee_kind GENERATED ALWAYS AS ('link') STORED NOT NULL,
      FOREIGN KEY (id, kind) REFERENCES grantees (id, kind) DEFERRABLE INITIALLY DEFERRED);
    CREATE FUNCTION insert_grantee() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN
      INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind) ON CONFLICT (id, kind) DO NOTHING;
      RETURN NULL;
    END $$;
    CREATE TRIGGER squads_grantee AFTER INSERT ON squads
      FOR EACH ROW EXECUTE FUNCTION insert_grantee();
    CREATE TRIGGER links_grantee AFTER INSERT ON links
      FOR EACH ROW EXECUTE FUNCTION insert_grantee();
    CREATE TABLE grants (team_id INT NOT NULL, grantee_id INT NOT NULL,
      grantee_kind grantee_kind NOT NULL, role grant_role NOT NULL,
      FOREIGN KEY (grantee_id, grantee_kind) REFERENCES grantees (id, kind),
      CHECK (grantee_kind NOT IN ('everyone', 'link') OR role <> 'admin'));
    CREATE FUNCTION caller_grantees(caller_kind TEXT) RETURNS TABLE (id INT)
      LANGUAGE sql STABLE SECURITY DEFINER AS $$
      WITH RECURSIVE reached (id) AS (
        SELECT id FROM grantees WHERE kind = 'everyone' AND caller_kind = 'authenticated'
        UNION SELECT id FROM grantees WHERE kind = 'user' AND member = CRED
        UNION SELECT link.id FROM links link
          WHERE link.id = NULLIF(current_setting('app.link_id', true), '')::INT
        UNION SELECT squad.parent FROM squads squad JOIN reached ON squad.id = reached.id
          WHERE squad.parent IS NOT NULL
      ) SELECT reached.id FROM reached $$;
    CREATE FUNCTION teams_with(min_role grant_role) RETURNS SETOF INT LANGUAGE sql STABLE
      SECURITY DEFINER AS $$
      SELECT team_id FROM grants
      WHERE grantee_id IN (SELECT * FROM caller_grantees(current_setting('role')))
        AND role >= min_role $$;
    CREATE POLICY w ON members FOR INSERT WITH CHECK (team_id IN (SELECT * FROM teams_with('admin')));";

/// `SUBTYPED_GRANTEES` with each pair of `edits` replaced, the first by the
/// second.
fn subtyped_grantees(edits: &[(&str, &str)]) -> String {
    let mut sql = format!("{READ_BY_SUBLINK}{SUBTYPED_GRANTEES}");
    for (written, replacement) in edits {
        assert!(sql.contains(written), "{written}");
        sql = sql.replace(written, replacement);
    }
    sql
}

const RECURSIVE_ARM: &str =
    "SELECT squad.parent FROM squads squad JOIN reached ON squad.id = reached.id";

const LINKS_TRIGGER: &str = "CREATE TRIGGER links_grantee AFTER INSERT ON links
      FOR EACH ROW EXECUTE FUNCTION insert_grantee();";

/// `NAMESPACED_GRANTEE_KINDS` with squads keyed by namespace and id, whose
/// parents `caller_grantees` reaches from each squad it holds, joined on
/// `joined`.
fn namespaced_squads(joined: &str) -> String {
    let mut sql = format!("{READ_BY_SUBLINK}{NAMESPACED_GRANTEE_KINDS}");
    for (written, replacement) in [
        (
            "ENUM ('user', 'everyone');",
            "ENUM ('user', 'everyone', 'squad');",
        ),
        (
            "CREATE TABLE grants (team_id INT NOT NULL, grantee_namespace_id",
            "CREATE TABLE squads (namespace_id INT, id INT,
      kind grantee_kind GENERATED ALWAYS AS ('squad') STORED NOT NULL,
      parent_namespace_id INT, parent_id INT, PRIMARY KEY (namespace_id, id),
      FOREIGN KEY (namespace_id, id, kind) REFERENCES grantees (namespace_id, id, kind));
    CREATE TABLE grants (team_id INT NOT NULL, grantee_namespace_id",
        ),
        (
            "SELECT grantee.namespace_id, grantee.id FROM grantees grantee",
            "WITH RECURSIVE reached (namespace_id, id) AS (
      SELECT grantee.namespace_id, grantee.id FROM grantees grantee",
        ),
        (
            "kind = 'user' AND member = CRED $$;",
            &format!(
                "kind = 'user' AND member = CRED
      UNION SELECT squad.parent_namespace_id, squad.parent_id FROM squads squad
        JOIN reached ON {joined} WHERE squad.parent_id IS NOT NULL
      ) SELECT reached.namespace_id, reached.id FROM reached $$;"
            ),
        ),
    ] {
        assert_eq!(sql.matches(written).count(), 1, "{written}");
        sql = sql.replace(written, replacement);
    }
    sql
}

#[test]
fn a_grant_reached_through_a_recursive_set_walking_a_composite_key_passes() {
    for joined in [
        "squad.namespace_id = reached.namespace_id AND squad.id = reached.id",
        "squad.id = reached.id AND reached.namespace_id = squad.namespace_id",
    ] {
        assert_eq!(
            reported(&namespaced_squads(joined)),
            Vec::<String>::new(),
            "{joined}"
        );
    }
}

#[test]
fn a_recursive_arm_walking_part_of_a_composite_key_is_reported() {
    assert_eq!(
        reported(&namespaced_squads("squad.id = reached.id")),
        ["Warn members.w"]
    );
}

#[test]
fn a_grant_reached_through_a_recursive_set_of_tied_subtypes_passes() {
    for edits in [
        &[][..],
        &[(
            RECURSIVE_ARM,
            "SELECT squad.parent FROM reached JOIN squads AS squad
               ON reached.id = squad.id AND squad.parent > 0",
        )],
        &[(
            "WITH RECURSIVE reached (id) AS",
            "WITH RECURSIVE unused AS (SELECT 1), reached (id) AS",
        )],
        &[(
            "SELECT reached.id FROM reached $$",
            "SELECT * FROM reached $$",
        )],
        &[(
            "ON CONFLICT (id, kind) DO NOTHING",
            "ON CONFLICT (kind, id) DO NOTHING",
        )],
        &[("ON CONFLICT (id, kind) DO NOTHING", "")],
        &[("AFTER INSERT ON links", "AFTER INSERT OR UPDATE ON links")],
        &[(
            "SELECT reached.id FROM reached $$",
            "SELECT r.id FROM reached r $$",
        )],
        &[(
            "SELECT reached.id FROM reached $$",
            "SELECT r.x FROM reached AS r (x) $$",
        )],
        &[(
            RECURSIVE_ARM,
            "SELECT squad.parent FROM squads squad
               JOIN reached ON squad.id = reached.id AND squad.parent = reached.id",
        )],
        &[(
            "BEGIN
      INSERT",
            "BEGIN
      UPDATE grantees SET member = member WHERE false;
      INSERT",
        )],
        &[(
            LINKS_TRIGGER,
            "CREATE TRIGGER links_grantee AFTER INSERT ON links
      FOR EACH ROW EXECUTE FUNCTION insert_grantee();
    CREATE FUNCTION keep_grantee() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN
      RETURN NEW;
    END $$;
    CREATE TRIGGER grantees_kept BEFORE UPDATE ON grantees
      FOR EACH ROW EXECUTE FUNCTION keep_grantee();",
        )],
    ] {
        assert_eq!(
            reported(&subtyped_grantees(edits)),
            Vec::<String>::new(),
            "{edits:?}"
        );
    }
}

#[test]
fn a_subtype_whose_supertype_row_no_trigger_writes_at_the_insert_is_reported() {
    for edits in [
        &[(LINKS_TRIGGER, "")][..],
        &[(
            "CREATE TRIGGER squads_grantee AFTER INSERT ON squads",
            "CREATE TRIGGER squads_grantee AFTER UPDATE ON squads",
        )],
        &[(
            "ON CONFLICT (id, kind) DO NOTHING",
            "ON CONFLICT DO NOTHING",
        )],
        &[(
            "ON CONFLICT (id, kind) DO NOTHING",
            "ON CONFLICT (id) DO NOTHING",
        )],
        &[("VALUES (NEW.id, NEW.kind)", "VALUES (NEW.id, 'link')")],
        &[(
            "BEGIN
      INSERT",
            "BEGIN
      IF NEW.id > 0 THEN RETURN NULL; END IF;
      INSERT",
        )],
        &[(
            LINKS_TRIGGER,
            "CREATE TRIGGER links_grantee AFTER INSERT ON links
      FOR EACH ROW WHEN (NEW.id > 0) EXECUTE FUNCTION insert_grantee();",
        )],
        &[(
            LINKS_TRIGGER,
            "CREATE CONSTRAINT TRIGGER links_grantee AFTER INSERT ON links
      DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION insert_grantee();",
        )],
        &[(
            LINKS_TRIGGER,
            "CREATE TRIGGER links_grantee AFTER INSERT ON links
      FOR EACH ROW EXECUTE FUNCTION insert_grantee();
     ALTER TABLE links DISABLE TRIGGER links_grantee;",
        )],
        &[(
            LINKS_TRIGGER,
            "CREATE TRIGGER links_grantee AFTER INSERT ON links
      FOR EACH ROW EXECUTE FUNCTION insert_grantee();
    CREATE FUNCTION skip_links() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN
      IF NEW.kind = 'link' THEN RETURN NULL; END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER grantees_skip BEFORE INSERT ON grantees
      FOR EACH ROW EXECUTE FUNCTION skip_links();",
        )],
    ] {
        assert_eq!(
            reported(&subtyped_grantees(edits)),
            ["Warn members.w"],
            "{edits:?}"
        );
    }
}

const KEYED_INSERT: &str =
    "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind) ON CONFLICT (id, kind) DO NOTHING;";

const UNKEYED_INSERT: &str =
    "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind) ON CONFLICT DO NOTHING;";

#[test]
fn a_supertype_row_written_on_the_branch_the_trigger_timing_takes_passes() {
    for body in [
        format!("IF TG_WHEN = 'BEFORE' THEN {UNKEYED_INSERT} ELSE {KEYED_INSERT} END IF;"),
        format!("IF 'AFTER' <> tg_when THEN {UNKEYED_INSERT} ELSE {KEYED_INSERT} END IF;"),
        format!("IF TG_WHEN = 'AFTER' THEN {KEYED_INSERT} ELSE {UNKEYED_INSERT} END IF;"),
        format!(
            "IF TG_WHEN IN ('BEFORE', 'INSTEAD OF') THEN {UNKEYED_INSERT}
             ELSIF NEW.id > 0 THEN {KEYED_INSERT} ELSE {KEYED_INSERT} END IF;"
        ),
        format!(
            "IF NOT (TG_WHEN = 'AFTER' OR TG_WHEN = 'INSTEAD OF') THEN {UNKEYED_INSERT}
             ELSE {KEYED_INSERT} END IF;"
        ),
        format!(
            "IF TG_WHEN <> 'AFTER' AND TG_WHEN <> 'INSTEAD OF' THEN {UNKEYED_INSERT}
             ELSE {KEYED_INSERT} END IF;"
        ),
        format!("CASE WHEN TG_WHEN = 'BEFORE' THEN {UNKEYED_INSERT} ELSE {KEYED_INSERT} END CASE;"),
        format!("IF TG_WHEN = 'BEFORE' THEN RETURN NEW; END IF; {KEYED_INSERT}"),
        format!("IF TG_WHEN = 'BEFORE' THEN NEW.id := 0; END IF; {KEYED_INSERT}"),
        format!(
            "CASE NEW.id WHEN 0 THEN IF TG_WHEN = 'BEFORE' THEN RETURN NEW; END IF; END CASE;
             {KEYED_INSERT}"
        ),
    ] {
        assert_eq!(
            reported(&subtyped_grantees(&[(KEYED_INSERT, &body)])),
            Vec::<String>::new(),
            "{body}"
        );
    }
}

#[test]
fn a_supertype_row_the_trigger_timing_may_leave_unwritten_is_reported() {
    for body in [
        format!("IF TG_WHEN = 'AFTER' THEN {UNKEYED_INSERT} ELSE {KEYED_INSERT} END IF;"),
        format!("IF TG_WHEN = 'after' THEN {KEYED_INSERT} ELSE {UNKEYED_INSERT} END IF;"),
        format!(
            "IF TG_WHEN = 'BEFORE' OR NEW.id > 0 THEN {UNKEYED_INSERT} ELSE {KEYED_INSERT} END IF;"
        ),
        format!("CASE WHEN TG_WHEN = 'AFTER' THEN {UNKEYED_INSERT} ELSE {KEYED_INSERT} END CASE;"),
        format!(
            "DECLARE tg_when TEXT := 'BEFORE';
             BEGIN IF TG_WHEN = 'BEFORE' THEN {UNKEYED_INSERT} ELSE {KEYED_INSERT} END IF; END;"
        ),
    ] {
        assert_eq!(
            reported(&subtyped_grantees(&[(KEYED_INSERT, &body)])),
            ["Warn members.w"],
            "{body}"
        );
    }
}

#[test]
fn a_recursive_arm_adding_rows_without_a_credential_is_reported() {
    for arm in [
        "SELECT squad.id FROM squads squad JOIN reached ON squad.parent = reached.id",
        "SELECT squad.parent FROM squads squad JOIN reached ON squad.id > reached.id",
        "SELECT squad.parent FROM squads squad, reached",
        "SELECT (SELECT min(g.id) FROM grantees g WHERE g.kind = 'user')
           FROM squads squad JOIN reached ON squad.id = reached.id HAVING true",
        "SELECT squad.parent FROM reached AS w (x) JOIN squads squad ON squad.id = id",
        "SELECT squad.parent FROM squads squad JOIN reached ON squad.parent IS NOT NULL",
        "SELECT squad.id FROM squads squad JOIN reached ON squad.parent = reached.id + 0",
    ] {
        assert_eq!(
            reported(&subtyped_grantees(&[(
                "SELECT squad.parent FROM squads squad JOIN reached ON squad.id = reached.id
          WHERE squad.parent IS NOT NULL",
                arm
            )])),
            ["Warn members.w"],
            "{arm}"
        );
    }
}

#[test]
fn a_set_returning_other_values_than_its_recursive_item_holds_is_reported() {
    assert_eq!(
        reported(&subtyped_grantees(&[(
            "SELECT reached.id FROM reached $$",
            "SELECT -reached.id FROM reached $$",
        )])),
        ["Warn members.w"]
    );
}

const OWN_SQUADS: &str = "WITH RECURSIVE mine AS (
          SELECT id, parent FROM squads WHERE parent::TEXT = CRED),
        reached (id) AS (";

#[test]
fn a_recursive_arm_reading_only_squads_a_credential_selects_passes() {
    assert_eq!(
        reported(&subtyped_grantees(&[
            ("WITH RECURSIVE reached (id) AS (", OWN_SQUADS),
            (
                "SELECT squad.parent FROM squads squad JOIN reached ON squad.id = reached.id
          WHERE squad.parent IS NOT NULL",
                "SELECT mine.id FROM mine JOIN reached ON mine.parent = reached.id",
            ),
        ])),
        Vec::<String>::new()
    );
}

#[test]
fn a_with_of_a_recursive_item_hiding_an_item_is_reported() {
    let hiding_item = format!("{OWN_SQUADS} WITH mine AS (SELECT id, parent FROM squads)");
    let hiding_term = "(WITH mine AS (SELECT id, parent FROM squads)
          SELECT mine.id FROM mine JOIN reached ON mine.parent = reached.id)";
    let own_arm = "SELECT mine.id FROM mine JOIN reached ON mine.parent = reached.id";
    for (item, arm) in [(OWN_SQUADS, hiding_term), (hiding_item.as_str(), own_arm)] {
        assert_eq!(
            reported(&subtyped_grantees(&[
                ("WITH RECURSIVE reached (id) AS (", item),
                (
                    "SELECT squad.parent FROM squads squad JOIN reached ON squad.id = reached.id
          WHERE squad.parent IS NOT NULL",
                    arm,
                ),
            ])),
            ["Warn members.w"],
            "{item} {arm}"
        );
    }
}

const DIRECT_LINK: (&str, &str) = (
    "grantee_id IN (SELECT * FROM caller_grantees(current_setting('role')))",
    "(grantee_id, grantee_kind) IN (SELECT link.id, link.kind FROM links link
         WHERE link.id = NULLIF(current_setting('app.link_id', true), '')::INT)",
);

#[test]
fn a_grantee_read_from_a_table_generating_its_kind_passes() {
    assert_eq!(
        reported(&subtyped_grantees(&[DIRECT_LINK])),
        Vec::<String>::new()
    );
}

#[test]
fn a_grantee_read_from_a_table_an_inheritor_generates_another_kind_for_is_reported() {
    assert_eq!(
        reported(&subtyped_grantees(&[
            DIRECT_LINK,
            (
                LINKS_TRIGGER,
                "CREATE TRIGGER links_grantee AFTER INSERT ON links
      FOR EACH ROW EXECUTE FUNCTION insert_grantee();
    CREATE TABLE user_links (
      kind grantee_kind GENERATED ALWAYS AS ('user') STORED NOT NULL) INHERITS (links);",
            ),
        ])),
        ["Warn members.w"]
    );
}

#[test]
fn a_grantee_read_from_a_table_whose_generated_kind_reads_a_column_is_reported() {
    assert_eq!(
        reported(&subtyped_grantees(&[
            DIRECT_LINK,
            (
                "kind grantee_kind GENERATED ALWAYS AS ('link') STORED NOT NULL",
                "kind grantee_kind GENERATED ALWAYS AS (CASE WHEN id > 1000
        THEN 'user'::grantee_kind ELSE 'link'::grantee_kind END) STORED NOT NULL",
            ),
        ])),
        ["Warn members.w"]
    );
}

/// Seats scoped by squad and organization, each bound through a composite
/// key to a pass or a squad, under the given `MATCH` of the pass key.
fn keyed(pass_match: &str) -> String {
    format!(
        "CREATE TABLE orgs (id INT PRIMARY KEY);
         CREATE TABLE admins (org_id INT NOT NULL REFERENCES orgs (id), person TEXT NOT NULL,
           PRIMARY KEY (org_id, person));
         CREATE TABLE squads (id INT PRIMARY KEY, org_id INT NOT NULL REFERENCES orgs (id),
           UNIQUE (org_id, id));
         CREATE TABLE passes (id INT PRIMARY KEY, squad_id INT NOT NULL REFERENCES squads (id),
           invitee TEXT NOT NULL, UNIQUE (squad_id, id));
         CREATE TABLE seats (org_id INT NOT NULL, squad_id INT NOT NULL, person TEXT NOT NULL,
           pass_id INT, PRIMARY KEY (squad_id, person),
           FOREIGN KEY (org_id, squad_id) REFERENCES squads (org_id, id),
           FOREIGN KEY (squad_id, pass_id) REFERENCES passes (squad_id, id) {pass_match});
         ALTER TABLE seats ENABLE ROW LEVEL SECURITY;
         CREATE POLICY docs_squad ON docs FOR SELECT USING (
           team_id IN (SELECT squad_id FROM seats WHERE person = CRED));
         CREATE POLICY docs_org ON docs FOR SELECT USING (
           id IN (SELECT org_id FROM seats WHERE person = CRED));"
    )
}

/// Seats a caller may take with a pass addressed to them.
const BY_PASS: &str = "pass_id IN (SELECT id FROM passes WHERE invitee = CRED)";

/// Seats an organization admin may hand out.
const BY_ADMIN: &str = "org_id IN (SELECT org_id FROM admins WHERE person = CRED)";

/// Seats on a squad the caller holds a pass for.
const BY_SQUAD_PASS: &str = "squad_id IN (SELECT squad_id FROM passes WHERE invitee = CRED)";

#[test]
fn a_composite_key_binds_its_columns_to_a_constrained_one() {
    for check in [
        format!("person = CRED AND {BY_PASS}"),
        BY_ADMIN.to_owned(),
        format!("({BY_ADMIN}) OR ({BY_SQUAD_PASS})"),
        format!("({BY_ADMIN} AND pass_id IS NULL) OR (person = CRED AND {BY_PASS})"),
        "person = CRED AND pass_id = ANY (ARRAY(SELECT id FROM passes WHERE invitee = CRED))"
            .to_owned(),
        "(squad_id, pass_id) IN (SELECT squad_id, id FROM passes WHERE invitee = CRED)".to_owned(),
        "person = CRED AND (pass_id::text || 'x') IS NOT NULL
           AND coalesce(pass_id, 0) IN (SELECT id FROM passes WHERE invitee = CRED)"
            .to_owned(),
        "person = CRED AND NOT (pass_id = ANY (ARRAY[0]))
           AND coalesce(pass_id, 0) IN (SELECT id FROM passes WHERE invitee = CRED)"
            .to_owned(),
        "person = CRED AND abs(pass_id) IS NOT NULL
           AND coalesce(pass_id, 0) IN (SELECT id FROM passes WHERE invitee = CRED)"
            .to_owned(),
    ] {
        let sql = format!(
            "{} CREATE POLICY w ON seats FOR INSERT WITH CHECK ({check});",
            keyed("")
        );
        assert_eq!(reported(&sql), Vec::<String>::new(), "{check}");
    }
    let guarded = format!(
        "{} CREATE POLICY w ON seats FOR INSERT WITH CHECK (person = CRED);
         CREATE POLICY g ON seats AS RESTRICTIVE FOR INSERT WITH CHECK ({BY_PASS});",
        keyed("")
    );
    assert_eq!(reported(&guarded), Vec::<String>::new());
    let unenforced = format!(
        "{} CREATE POLICY w ON seats FOR INSERT WITH CHECK (person = CRED AND {BY_PASS});",
        keyed("NOT ENFORCED")
    );
    assert_eq!(reported(&unenforced), ["Warn seats.w"]);
}

#[test]
fn a_composite_key_binds_nothing_without_a_constrained_checked_column() {
    let nullable_pass =
        "person = CRED AND coalesce(pass_id, 0) IN (SELECT id FROM passes WHERE invitee = CRED)";
    for check in [
        "person = CRED".to_owned(),
        nullable_pass.to_owned(),
        format!("person = CRED OR {BY_PASS}"),
        format!("(ARRAY[0] || pass_id) IS NOT NULL AND {nullable_pass}"),
        format!("NOT (pass_id = ANY ('{{}}'::int[])) AND {nullable_pass}"),
    ] {
        let sql = format!(
            "{} CREATE POLICY w ON seats FOR INSERT WITH CHECK ({check});",
            keyed("")
        );
        assert_eq!(reported(&sql), ["Warn seats.w"], "{check}");
    }
    let full = format!(
        "{} CREATE POLICY w ON seats FOR INSERT WITH CHECK ({nullable_pass});",
        keyed("MATCH FULL")
    );
    assert_eq!(reported(&full), Vec::<String>::new());
    let filtered = format!(
        "{} CREATE POLICY w ON seats FOR UPDATE USING (person = CRED) WITH CHECK (person = CRED);
         CREATE POLICY g ON seats AS RESTRICTIVE FOR UPDATE USING ({BY_PASS})
           WITH CHECK (person = CRED);",
        keyed("")
    );
    assert_eq!(reported(&filtered), ["Warn seats.w"]);
}

/// Takes every privilege on `members` from `app` and grants back reads and
/// writes of columns other than `team_id`.
const WITHHELD: &str = "CREATE ROLE app; REVOKE ALL ON members FROM app;
    GRANT SELECT, INSERT (member, role), UPDATE (role) ON members TO app;";

#[test]
fn a_scope_the_writers_cannot_write_is_not_reported() {
    for write in [
        "CREATE POLICY w ON members FOR INSERT TO app WITH CHECK (member = CRED);",
        "CREATE POLICY w ON members FOR UPDATE TO app USING (member = CRED)
           WITH CHECK (member = CRED);",
        "CREATE POLICY w ON members FOR ALL TO app USING (member = CRED);",
    ] {
        assert_eq!(
            reported(&format!("{READ_BY_SUBLINK} {WITHHELD} {write}")),
            Vec::<String>::new(),
            "{write}"
        );
    }
}

#[test]
fn a_scope_left_writable_by_a_writer_keeps_the_finding() {
    for (write, grants) in [
        (
            "CREATE POLICY w ON members FOR UPDATE TO app USING (member = CRED);",
            "GRANT UPDATE (team_id) ON members TO app;",
        ),
        (
            "CREATE POLICY w ON members FOR ALL TO app USING (member = CRED);",
            "GRANT INSERT ON members TO app;",
        ),
        (
            "CREATE POLICY w ON members FOR UPDATE TO app, other USING (member = CRED);",
            "CREATE ROLE other; GRANT SELECT, UPDATE ON members TO other;",
        ),
        (
            "CREATE POLICY w ON members FOR UPDATE USING (member = CRED);",
            "CREATE ROLE other; GRANT SELECT, UPDATE ON members TO other;",
        ),
    ] {
        assert_eq!(
            reported(&format!("{READ_BY_SUBLINK} {WITHHELD} {grants} {write}")),
            ["Warn members.w"],
            "{write} {grants}"
        );
    }
}

#[test]
fn the_rule_waits_for_a_credential_and_warns_by_default() {
    let sql = format!(
        "{READ_BY_SUBLINK} CREATE POLICY w ON members FOR INSERT WITH CHECK (member = CRED);"
    );
    let mut constrainer = DefaultConstrainer::<ParserDB>::default();
    assert!(
        constrainer
            .inactive_rules(Engine::PostgreSql)
            .iter()
            .any(|inactive| inactive.rule().name == "self_granting_write")
    );
    constrainer.set_deployment(deployment());
    assert_eq!(findings(&constrainer, &sql), ["Warn members.w"]);
}

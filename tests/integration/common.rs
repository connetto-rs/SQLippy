//! Schema and constrainer helpers shared by the deployment-aware test suites.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

pub fn parse(sql: &str) -> ParserDB {
    ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses")
}

pub fn supabase() -> Deployment {
    Deployment::default()
        .with_anonymous_role("anon")
        .with_app_role("authenticated")
}

pub const ROLES: &str = "
    CREATE ROLE anon;
    CREATE ROLE authenticated;
    CREATE ROLE reporting;";

/// Rule name, level and object of every violation, failing on anything else.
pub fn findings(
    constrainer: impl Into<GenericConstrainer<ParserDB>>,
    deployment: Deployment,
    sql: &str,
) -> Vec<(String, Level, String)> {
    findings_in(constrainer, deployment, &parse(&format!("{ROLES}{sql}")))
}

/// As [`findings`], over a catalog already read.
pub fn findings_in<DB: DatabaseLike>(
    constrainer: impl Into<GenericConstrainer<DB>>,
    deployment: Deployment,
    database: &DB,
) -> Vec<(String, Level, String)> {
    let mut constrainer = constrainer.into();
    constrainer.set_deployment(deployment);
    identified(constrainer.diagnostics(database))
}

/// Rule name, level and object of every violation, failing on anything else.
pub fn identified<DB: DatabaseLike>(errors: Vec<Error<DB>>) -> Vec<(String, Level, String)> {
    errors
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => (
                violation.rule().name.to_owned(),
                violation.level(),
                violation.object().to_owned(),
            ),
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

pub fn finding(rule: &str, level: Level, object: &str) -> (String, Level, String) {
    (rule.to_owned(), level, object.to_owned())
}

/// Objects of every finding of `constrainer` over `sql` parsed in `dialect`,
/// sorted.
pub fn raised(
    dialect: &'static dyn ParserDialect<ParserDB>,
    constrainer: &GenericConstrainer<ParserDB>,
    sql: &str,
) -> Vec<String> {
    let database = ParserDB::parse(dialect, sql).expect("schema parses");
    let mut objects: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => violation.object().to_owned(),
            other => panic!("unexpected failure: {other}"),
        })
        .collect();
    objects.sort();
    objects
}

pub const GUARDED_SUBTYPE: &str = "
    CREATE TYPE grantee_kind AS ENUM ('user', 'team', 'everyone');
    CREATE TABLE grantees (id UUID PRIMARY KEY, kind grantee_kind NOT NULL, UNIQUE (id, kind));
    CREATE TABLE users (
      id UUID PRIMARY KEY,
      kind grantee_kind NOT NULL DEFAULT 'user' CHECK (kind = 'user'),
      FOREIGN KEY (id, kind) REFERENCES grantees (id, kind)
    );
    CREATE TABLE teams (
      id UUID PRIMARY KEY,
      kind grantee_kind NOT NULL DEFAULT 'team' CHECK (kind = 'team'),
      FOREIGN KEY (id, kind) REFERENCES grantees (id, kind)
    );
    CREATE FUNCTION insert_grantee() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
    BEGIN
      INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind) ON CONFLICT (id, kind) DO NOTHING;
      RETURN NEW;
    END $$;
    CREATE TRIGGER users_grantee BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION insert_grantee();
    CREATE FUNCTION delete_grantee() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
    BEGIN
      DELETE FROM grantees WHERE id = OLD.id;
      RETURN NULL;
    END $$;
    CREATE TRIGGER users_grantee_removed AFTER DELETE ON users
      FOR EACH ROW EXECUTE FUNCTION delete_grantee();
    CREATE TRIGGER users_grantee_rekeyed AFTER UPDATE ON users
      FOR EACH ROW WHEN (OLD.id IS DISTINCT FROM NEW.id) EXECUTE FUNCTION delete_grantee();
    CREATE FUNCTION check_grantee_subtype() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
    BEGIN
      IF EXISTS (SELECT 1 FROM grantees grantee WHERE grantee.id = NEW.id AND grantee.kind = NEW.kind)
        AND NOT (CASE NEW.kind
          WHEN 'user' THEN EXISTS (SELECT 1 FROM users principal WHERE principal.id = NEW.id)
          WHEN 'team' THEN EXISTS (SELECT 1 FROM teams team WHERE team.id = NEW.id)
        END) THEN
        RAISE EXCEPTION 'grantee % requires its % row', NEW.id, NEW.kind;
      END IF;
      RETURN NULL;
    END $$;
    CREATE CONSTRAINT TRIGGER grantees_subtype_required AFTER INSERT OR UPDATE ON grantees
      DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind IN ('user', 'team'))
      EXECUTE FUNCTION check_grantee_subtype();";

/// `schema` with each `(from, to)` replacing the one occurrence of `from`.
pub fn edited(schema: &str, edits: &[(&str, &str)]) -> String {
    edits.iter().fold(schema.to_owned(), |schema, (from, to)| {
        assert_eq!(schema.matches(from).count(), 1, "{from}");
        schema.replacen(from, to, 1)
    })
}

pub const GRANTED_RESOURCES: &str = "SELECT id FROM public.resources
       WHERE id IN (SELECT * FROM authz.granted_resources())
         OR organization_id IN (SELECT * FROM authz.granted_organizations())";

/// Bodies selecting the rows of [`GRANTED_RESOURCES`] through `WITH` items.
pub fn itemized_granted_resources() -> [String; 6] {
    [
        format!("WITH granted AS MATERIALIZED ({GRANTED_RESOURCES}) SELECT * FROM granted"),
        format!("WITH granted AS ({GRANTED_RESOURCES}) SELECT granted.id FROM granted"),
        format!(
            "WITH RECURSIVE granted AS NOT MATERIALIZED ({GRANTED_RESOURCES})
       SELECT reached.id FROM granted reached"
        ),
        "WITH granted AS MATERIALIZED (SELECT * FROM authz.granted_resources())
       SELECT id FROM public.resources
       WHERE id IN (SELECT * FROM granted)
         OR organization_id IN (SELECT * FROM authz.granted_organizations())"
            .to_owned(),
        "WITH granted AS MATERIALIZED (SELECT * FROM authz.granted_resources()),
         reached AS (SELECT resource.id FROM public.resources resource
           WHERE resource.id IN (SELECT * FROM granted)),
         reaching (id) AS (SELECT * FROM authz.granted_organizations())
       SELECT reached.id FROM reached
       UNION
       SELECT resource.id FROM public.resources resource
       WHERE resource.organization_id IN (SELECT id FROM reaching)"
            .to_owned(),
        format!(
            "WITH reached AS MATERIALIZED ({GRANTED_RESOURCES})
       SELECT reached.id FROM reached
       UNION
       SELECT other.id FROM public.resources other WHERE other.id IN (SELECT * FROM reached)"
        ),
    ]
}

pub const MATERIALIZED_SOURCE: &str = "CREATE ROLE owner BYPASSRLS;
    CREATE SCHEMA authz;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    CREATE TABLE organizations (id UUID PRIMARY KEY);
    CREATE TABLE resources (id UUID PRIMARY KEY,
      organization_id UUID NOT NULL REFERENCES organizations, UNIQUE (id, organization_id));
    CREATE TABLE blocked (id UUID PRIMARY KEY REFERENCES organizations);
    CREATE TABLE tags (resource_id UUID PRIMARY KEY, organization_id UUID NOT NULL,
      FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));
    GRANT SELECT ON organizations, resources, blocked, tags TO app, owner;
    GRANT INSERT ON resources, tags TO app;
    CREATE FUNCTION authz.blocking() RETURNS SETOF UUID LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = pg_catalog, pg_temp AS $$ SELECT id FROM public.blocked $$;
    CREATE FUNCTION authz.resources_with() RETURNS SETOF UUID LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = pg_catalog, pg_temp AS $$
      WITH granted AS MATERIALIZED (
        SELECT id FROM public.resources WHERE organization_id NOT IN (SELECT authz.blocking())
      ) SELECT * FROM granted
    $$;
    CREATE FUNCTION authz.organizations_reaching() RETURNS SETOF UUID LANGUAGE sql STABLE
      SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT organization_id FROM public.resources WHERE id IN (SELECT authz.resources_with())
    $$;
    ALTER FUNCTION authz.blocking() OWNER TO owner;
    ALTER FUNCTION authz.resources_with() OWNER TO owner;
    ALTER FUNCTION authz.organizations_reaching() OWNER TO owner;
    GRANT USAGE ON SCHEMA authz TO app;
    GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA authz TO app;
    ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
    CREATE POLICY tags_select ON tags FOR SELECT TO app
      USING (resource_id IN (SELECT authz.resources_with()));
    CREATE POLICY tags_insert ON tags FOR INSERT TO app
      WITH CHECK (resource_id IN (SELECT authz.resources_with()));
    CREATE POLICY tags_blocked ON tags AS RESTRICTIVE FOR ALL TO app
      USING (organization_id NOT IN (SELECT authz.blocking()))
      WITH CHECK (organization_id NOT IN (SELECT authz.blocking()));
    ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
    CREATE POLICY organizations_select ON organizations FOR SELECT TO app
      USING (id IN (SELECT authz.organizations_reaching()));
    CREATE POLICY organizations_blocked ON organizations AS RESTRICTIVE FOR SELECT TO app
      USING (id NOT IN (SELECT authz.blocking()));
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    CREATE POLICY resources_select ON resources FOR SELECT TO app USING (true);
    CREATE POLICY resources_insert ON resources FOR INSERT TO app
      WITH CHECK (organization_id IN (SELECT authz.organizations_reaching()));";

/// [`MATERIALIZED_SOURCE`] with the item of `resources_with` leaving
/// blocked organizations open.
pub fn materialized_source_left_open() -> String {
    edited(
        MATERIALIZED_SOURCE,
        &[(
            "SELECT id FROM public.resources WHERE organization_id NOT IN (SELECT authz.blocking())",
            "SELECT id FROM public.resources",
        )],
    )
}

/// [`MATERIALIZED_SOURCE`] with `body` as the query of `resources_with`.
pub fn materialized_source_reading(body: &str) -> String {
    edited(
        MATERIALIZED_SOURCE,
        &[(
            "WITH granted AS MATERIALIZED (
        SELECT id FROM public.resources WHERE organization_id NOT IN (SELECT authz.blocking())
      ) SELECT * FROM granted",
            body,
        )],
    )
}

/// A condition on `organization_id` that excludes blocked organizations
/// when `excluding` holds and only reads the column otherwise.
pub fn keeping(excluding: bool) -> &'static str {
    if excluding {
        "organization_id NOT IN (SELECT authz.blocking())"
    } else {
        "organization_id IS NOT NULL"
    }
}

/// [`MATERIALIZED_SOURCE`] with `template`, its `{kept}` replaced by
/// [`keeping`], as the query of `resources_with`.
pub fn materialized_source_keeping(template: &str, excluding: bool) -> String {
    materialized_source_reading(&template.replace("{kept}", keeping(excluding)))
}

/// Bodies of `resources_with` joining each resource they select by its key
/// to a row of a `WITH` item, or of a table, excluding blocked
/// organizations when `excluding` holds.
pub fn joined_resources(excluding: bool) -> [String; 2] {
    let kept = keeping(excluding);
    [
        format!(
            "WITH granted AS MATERIALIZED (SELECT id FROM public.resources WHERE {kept})
       SELECT resource.id FROM granted JOIN public.resources resource ON resource.id = granted.id"
        ),
        format!(
            "SELECT resource.id FROM public.resources granted
       JOIN public.resources resource ON resource.id = granted.id WHERE granted.{kept}"
        ),
    ]
}

/// `schema`, [`MATERIALIZED_SOURCE`] or an edit of it, with the item of
/// `resources_with` named after the table `organizations`.
pub fn organizations_item(schema: &str) -> String {
    edited(
        schema,
        &[
            ("WITH granted AS", "WITH organizations AS"),
            ("SELECT * FROM granted", "SELECT * FROM organizations"),
        ],
    )
}

/// [`MATERIALIZED_SOURCE`] with `resources_with` joining each resource to
/// a row of an item that reads, through a subquery, a second item calling
/// `authz.unblocked()`, which excludes blocked organizations when
/// `excluding` holds.
pub fn chained_items(excluding: bool) -> String {
    let kept = keeping(excluding);
    let unblocked = format!(
        "SELECT id FROM public.blocked $$;
    CREATE FUNCTION authz.unblocked() RETURNS SETOF UUID LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = pg_catalog, pg_temp AS $$ SELECT id FROM public.resources WHERE {kept} $$;
    ALTER FUNCTION authz.unblocked() OWNER TO owner;"
    );
    edited(
        MATERIALIZED_SOURCE,
        &[
            ("SELECT id FROM public.blocked $$;", &unblocked),
            (
                "WITH granted AS MATERIALIZED (
        SELECT id FROM public.resources WHERE organization_id NOT IN (SELECT authz.blocking())
      ) SELECT * FROM granted",
                "WITH unblocked AS MATERIALIZED (SELECT * FROM authz.unblocked()),
         granted AS MATERIALIZED (
           SELECT id FROM public.resources WHERE id IN (SELECT * FROM unblocked))
       SELECT resource.id FROM granted JOIN public.resources resource ON resource.id = granted.id",
            ),
        ],
    )
}

/// Tags and resources whose public definer helpers pass the caller's kind,
/// which `authz.caller_kind()` reads from `current_setting('role')`, to
/// private helpers excluding the organizations blocked for that kind.
pub const KINDED_SOURCE: &str = "CREATE ROLE owner BYPASSRLS;
    CREATE SCHEMA authz;
    CREATE SCHEMA authz_private;
    ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    CREATE TABLE organizations (id UUID PRIMARY KEY);
    CREATE TABLE resources (id UUID PRIMARY KEY, role TEXT NOT NULL,
      organization_id UUID NOT NULL REFERENCES organizations, UNIQUE (id, organization_id));
    CREATE TABLE blocked (id UUID NOT NULL REFERENCES organizations, kind TEXT NOT NULL,
      PRIMARY KEY (id, kind));
    CREATE TABLE tags (resource_id UUID PRIMARY KEY, organization_id UUID NOT NULL,
      FOREIGN KEY (resource_id, organization_id) REFERENCES resources (id, organization_id));
    GRANT SELECT ON organizations, resources, blocked, tags TO app, owner;
    GRANT INSERT ON resources, tags TO app;
    CREATE FUNCTION authz.caller_kind() RETURNS TEXT LANGUAGE sql STABLE
      SET search_path = pg_catalog, pg_temp AS $$ SELECT current_setting('role') $$;
    CREATE FUNCTION authz_private.blocking(caller_kind TEXT) RETURNS SETOF UUID LANGUAGE sql STABLE
      STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT block.id FROM public.blocked block WHERE block.kind = caller_kind $$;
    CREATE FUNCTION authz_private.resources_with(caller_kind TEXT, min_role TEXT) RETURNS SETOF UUID
      LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      WITH granted AS MATERIALIZED (
        SELECT id FROM public.resources WHERE role = min_role
          AND NOT (organization_id IN (SELECT * FROM authz_private.blocking(caller_kind)))
      ) SELECT * FROM granted
    $$;
    CREATE FUNCTION authz_private.organizations_reaching(caller_kind TEXT) RETURNS SETOF UUID
      LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT organization_id FROM public.resources
      WHERE id IN (SELECT * FROM authz_private.resources_with(caller_kind, 'reader'))
    $$;
    CREATE FUNCTION authz.blocking() RETURNS SETOF UUID LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = pg_catalog, pg_temp AS $$
      SELECT * FROM authz_private.blocking(authz.caller_kind()) $$;
    CREATE FUNCTION authz.resources_with(min_role TEXT) RETURNS SETOF UUID LANGUAGE sql STABLE
      STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT * FROM authz_private.resources_with(authz.caller_kind(), min_role) $$;
    CREATE FUNCTION authz.organizations_reaching() RETURNS SETOF UUID LANGUAGE sql STABLE
      SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      SELECT * FROM authz_private.organizations_reaching(authz.caller_kind()) $$;
    ALTER FUNCTION authz.caller_kind() OWNER TO owner;
    ALTER FUNCTION authz_private.blocking(TEXT) OWNER TO owner;
    ALTER FUNCTION authz_private.resources_with(TEXT, TEXT) OWNER TO owner;
    ALTER FUNCTION authz_private.organizations_reaching(TEXT) OWNER TO owner;
    ALTER FUNCTION authz.blocking() OWNER TO owner;
    ALTER FUNCTION authz.resources_with(TEXT) OWNER TO owner;
    ALTER FUNCTION authz.organizations_reaching() OWNER TO owner;
    GRANT USAGE ON SCHEMA authz TO app;
    GRANT EXECUTE ON FUNCTION authz.blocking(), authz.resources_with(TEXT),
      authz.organizations_reaching() TO app;
    ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
    CREATE POLICY tags_select ON tags FOR SELECT TO app
      USING (resource_id IN (SELECT * FROM authz.resources_with('reader')));
    CREATE POLICY tags_insert ON tags FOR INSERT TO app
      WITH CHECK (resource_id IN (SELECT * FROM authz.resources_with('reader')));
    CREATE POLICY tags_blocked ON tags AS RESTRICTIVE FOR ALL TO app
      USING (NOT (organization_id IN (SELECT * FROM authz.blocking())))
      WITH CHECK (NOT (organization_id IN (SELECT * FROM authz.blocking())));
    ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
    CREATE POLICY organizations_select ON organizations FOR SELECT TO app
      USING (id IN (SELECT * FROM authz.organizations_reaching()));
    CREATE POLICY organizations_blocked ON organizations AS RESTRICTIVE FOR SELECT TO app
      USING (NOT (id IN (SELECT * FROM authz.blocking())));
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    CREATE POLICY resources_select ON resources FOR SELECT TO app USING (true);
    CREATE POLICY resources_insert ON resources FOR INSERT TO app
      WITH CHECK (organization_id IN (SELECT * FROM authz.organizations_reaching()));";

/// Edits of [`KINDED_SOURCE`] after which the private helpers still exclude
/// every organization the public wrappers block for the caller's kind.
pub fn kinded_source_excluding() -> [Vec<(&'static str, &'static str)>; 4] {
    [
        Vec::new(),
        vec![(
            "AND NOT (organization_id IN (SELECT * FROM authz_private.blocking(caller_kind)))",
            "AND organization_id NOT IN (SELECT * FROM authz_private.blocking(caller_kind))",
        )],
        vec![
            (
                "AS $$ SELECT current_setting('role') $$;",
                "AS $$ SELECT authz.acting_role() $$;
    CREATE FUNCTION authz.acting_role() RETURNS TEXT LANGUAGE sql STABLE
      SET search_path = pg_catalog, pg_temp AS $$ SELECT current_setting('role') $$;",
            ),
            (
                "USING (NOT (id IN (SELECT * FROM authz.blocking())));",
                "USING (id NOT IN (SELECT authz.blocking()));",
            ),
        ],
        vec![
            (
                "authz_private.blocking(authz.caller_kind())",
                "authz_private.blocking(authz.caller_kind()::TEXT)",
            ),
            (
                "authz_private.resources_with(authz.caller_kind(), min_role)",
                "authz_private.resources_with(authz.caller_kind()::TEXT, min_role)",
            ),
            (
                "authz_private.organizations_reaching(authz.caller_kind())",
                "authz_private.organizations_reaching(authz.caller_kind()::TEXT)",
            ),
        ],
    ]
}

/// Edits of [`KINDED_SOURCE`] after which a resource the private helpers
/// yield may belong to an organization the public wrappers block for the
/// caller. Each drops the exclusion, tests the blocks of another kind, or
/// tests a kind that a volatile function or the acting role yields, which
/// may differ inside a definer, the last through a PL/pgSQL body.
pub fn kinded_source_leaving_open() -> [(&'static str, &'static str); 5] {
    [
        (
            "\n          AND NOT (organization_id IN (SELECT * FROM authz_private.blocking(caller_kind)))",
            "",
        ),
        (
            "SELECT * FROM authz_private.blocking(authz.caller_kind()) $$;",
            "SELECT * FROM authz_private.blocking('anon') $$;",
        ),
        (
            "CREATE FUNCTION authz.caller_kind() RETURNS TEXT LANGUAGE sql STABLE",
            "CREATE FUNCTION authz.caller_kind() RETURNS TEXT LANGUAGE sql VOLATILE",
        ),
        (
            "AS $$ SELECT current_setting('role') $$;",
            "AS $$ SELECT current_user::TEXT $$;",
        ),
        (
            "LANGUAGE sql STABLE
      SET search_path = pg_catalog, pg_temp AS $$ SELECT current_setting('role') $$;",
            "LANGUAGE plpgsql STABLE
      SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN current_user; END $$;",
        ),
    ]
}

/// The deployment declaring `authz.caller_org()` the principal accessor of
/// [`organization_grants`].
pub fn organization_principal() -> Deployment {
    Deployment::default()
        .with_principal_accessor("authz.caller_org()")
        .unwrap()
}

/// Grants on resources of an organization keyed by `key`, whose policies
/// let `app` read and insert only grants of its own organization while the
/// rest of the key stays free, with `extra` appended. The caller creates
/// `app`.
pub fn organization_grants(key: &str, extra: &str) -> String {
    format!(
        "CREATE SCHEMA authz;
         CREATE FUNCTION authz.caller_org() RETURNS UUID LANGUAGE sql STABLE AS $$
             SELECT current_setting('app.org')::uuid
         $$;
         CREATE TABLE resources (org_id UUID NOT NULL, id UUID PRIMARY KEY, UNIQUE (org_id, id));
         ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
         CREATE POLICY resources_select ON resources FOR SELECT TO app
             USING (org_id = (SELECT authz.caller_org()));
         GRANT SELECT ON resources TO app;
         CREATE TABLE grants (
             resource_id UUID NOT NULL,
             org_id UUID NOT NULL,
             grantee UUID NOT NULL,
             CONSTRAINT grants_pkey PRIMARY KEY ({key}),
             FOREIGN KEY (org_id, resource_id) REFERENCES resources (org_id, id)
         );
         ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
         CREATE POLICY grants_select ON grants FOR SELECT TO app
             USING (org_id = (SELECT authz.caller_org()));
         CREATE POLICY grants_insert ON grants FOR INSERT TO app
             WITH CHECK (org_id = (SELECT authz.caller_org()));
         GRANT SELECT, INSERT ON grants TO app;
         {extra}"
    )
}

/// The query of [`resource_check`] finding the resource a grant names in
/// the grant's organization.
pub const MATCHING_RESOURCE: &str = "SELECT 1 FROM public.resources resource
    WHERE resource.id = NEW.resource_id AND resource.org_id = NEW.org_id";

/// A `BEFORE` row trigger of [`organization_grants`] firing on `events`
/// that raises unless `query` yields a row, its function declared with
/// `security`.
pub fn resource_check(security: &str, events: &str, query: &str) -> String {
    format!(
        "CREATE FUNCTION authz.grant_matches_resource() RETURNS TRIGGER LANGUAGE plpgsql {security} AS $$
         BEGIN
             IF NOT EXISTS ({query}) THEN
                 RAISE EXCEPTION 'grant organization differs from its resource' USING ERRCODE = '23503';
             END IF;
             RETURN NEW;
         END
         $$;
         CREATE TRIGGER grants_match_resource BEFORE {events} ON grants
             FOR EACH ROW EXECUTE FUNCTION authz.grant_matches_resource();"
    )
}

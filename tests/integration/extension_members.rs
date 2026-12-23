//! Objects an extension creates, whose definitions its install script owns
//! and whose privileges the schema still grants.

use pg_diesel::PgDieselDatabase;
use sqlippy::prelude::*;

use super::{
    common::{ROLES, finding, findings_in, identified, supabase},
    live_catalog::with_extensions,
};

/// Findings of every rule over `database`, ordered by object.
fn every_finding(
    deployment: Deployment,
    database: &PgDieselDatabase,
) -> Vec<(String, Level, String)> {
    let mut constrainer = DefaultConstrainer::<PgDieselDatabase>::default();
    for group in [LintGroup::Restriction, LintGroup::Pedantic] {
        constrainer.set_group_level(group, Level::Warn);
    }
    constrainer.set_deployment(deployment);
    let mut errors = constrainer.diagnostics(database);
    errors.retain(|error| !matches!(error, Error::Inactive(_)));
    let mut findings = identified(errors);
    findings.sort_by(|left, right| (&left.2, &left.0).cmp(&(&right.2, &right.0)));
    findings
}

#[test]
fn postgis_is_not_reported() {
    let database = with_extensions("CREATE EXTENSION postgis VERSION '3.7.0';");
    assert!(
        database.functions().any(|function| {
            function
                .extension(&database)
                .expect("function lookup")
                .is_some_and(|extension| extension.name() == "postgis")
        }),
        "the catalog holds no PostGIS function"
    );
    assert_eq!(every_finding(Deployment::default(), &database), []);
}

const OBJECTS: &str = r#"
    CREATE EXTENSION "uuid-ossp";
    CREATE TABLE "Closed" ("Key" INT PRIMARY KEY, "Other" INT);
    ALTER TABLE "Closed" ENABLE ROW LEVEL SECURITY;
    ALTER TABLE "Closed" FORCE ROW LEVEL SECURITY;
    CREATE POLICY few ON "Closed" FOR SELECT TO reporting USING ("Key" = 1);
    CREATE TABLE "Open" ("Key" INT PRIMARY KEY, "Other" INT);
    CREATE VIEW "Seen" AS SELECT "Key" FROM "Open";
    CREATE MATERIALIZED VIEW "Stored" AS SELECT "Key" FROM "Closed";
    CREATE MATERIALIZED VIEW "Kept" AS SELECT "Key" FROM "Open";
    CREATE FUNCTION peek() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = public, pg_temp AS 'SELECT "Key" FROM "Closed"';"#;

const INSTALL: &str = r#"
    ALTER EXTENSION "uuid-ossp" ADD TABLE "Closed";
    ALTER EXTENSION "uuid-ossp" ADD TABLE "Open";
    ALTER EXTENSION "uuid-ossp" ADD VIEW "Seen";
    ALTER EXTENSION "uuid-ossp" ADD MATERIALIZED VIEW "Stored";
    ALTER EXTENSION "uuid-ossp" ADD MATERIALIZED VIEW "Kept";
    ALTER EXTENSION "uuid-ossp" ADD FUNCTION peek();"#;

#[test]
fn a_grant_is_reported_only_when_the_schema_makes_it_on_an_installed_object() {
    let grants = r#"
        GRANT SELECT ("Other") ON "Closed" TO authenticated WITH GRANT OPTION;
        GRANT REFERENCES ("Other") ON "Closed" TO authenticated;
        GRANT REFERENCES, TRUNCATE ON "Closed" TO anon;
        GRANT SELECT ON "Open", "Seen", "Stored", "Kept" TO PUBLIC;
        REVOKE EXECUTE ON FUNCTION peek() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION peek() TO authenticated WITH GRANT OPTION;"#;
    assert_eq!(
        every_finding(
            supabase(),
            &with_extensions(&format!("{ROLES}{OBJECTS}{grants}{INSTALL}"))
        ),
        []
    );
    assert_eq!(
        every_finding(
            supabase(),
            &with_extensions(&format!("{ROLES}{OBJECTS}{INSTALL}{grants}"))
        ),
        [
            finding("grant_option_to_client_role", Level::Warn, "Closed"),
            finding("references_granted_to_client_role", Level::Warn, "Closed"),
            finding("truncate_granted_to_anonymous_role", Level::Deny, "Closed"),
            finding("materialized_view_exposed", Level::Warn, "Kept"),
            finding(
                "reachable_table_without_row_level_security",
                Level::Warn,
                "Open"
            ),
            finding("owner_rights_view_exposed", Level::Warn, "Seen"),
            finding("reachable_materialized_view", Level::Warn, "Stored"),
            finding(
                "exposed_definer_over_protected_table",
                Level::Warn,
                "peek()"
            ),
            finding("grant_option_to_client_role", Level::Warn, "peek()"),
        ]
    );
}

#[test]
fn a_grant_wider_than_the_installed_one_is_reported() {
    let installed = format!(
        r#"{ROLES}{OBJECTS}
           GRANT SELECT ("Key") ON "Seen", "Stored", "Kept" TO anon;
           GRANT REFERENCES ("Key") ON "Closed" TO anon;
           GRANT SELECT ("Key") ON "Closed" TO anon;{INSTALL}"#
    );
    assert_eq!(every_finding(supabase(), &with_extensions(&installed)), []);
    assert_eq!(
        every_finding(
            supabase(),
            &with_extensions(&format!(
                r#"{installed}
                   GRANT SELECT ON "Seen" TO anon;
                   GRANT REFERENCES ("Other") ON "Closed" TO anon;
                   GRANT SELECT ("Key") ON "Closed" TO anon WITH GRANT OPTION;
                   GRANT EXECUTE ON FUNCTION peek() TO authenticated;"#
            ))
        ),
        [
            finding("grant_option_to_client_role", Level::Warn, "Closed"),
            finding("references_granted_to_client_role", Level::Warn, "Closed"),
            finding("owner_rights_view_exposed", Level::Warn, "Seen"),
            finding(
                "exposed_definer_over_protected_table",
                Level::Warn,
                "peek()"
            ),
        ]
    );
}

#[test]
fn only_grants_and_policies_are_reported_on_the_relations_an_extension_owns() {
    let schema = format!(
        r#"{ROLES}CREATE EXTENSION "uuid-ossp";
           CREATE TABLE "Parent" ("Key" INT PRIMARY KEY);
           CREATE TABLE "Child" ("Key" INT PRIMARY KEY, "Other" INT,
             CONSTRAINT "Link" FOREIGN KEY ("Other") REFERENCES "Parent" ("Key"));
           CREATE INDEX "Lookup" ON "Child" ("Other");
           CREATE MATERIALIZED VIEW "Stored" AS SELECT * FROM "Child";
           ALTER TABLE "Parent" ENABLE ROW LEVEL SECURITY;
           ALTER TABLE "Parent" FORCE ROW LEVEL SECURITY;
           CREATE POLICY everyone ON "Parent" USING (true);"#
    );
    let grant = r#"GRANT SELECT ON "Parent" TO authenticated WITH GRANT OPTION;"#;
    let owned = format!(
        r#"{schema}
           ALTER EXTENSION "uuid-ossp" ADD TABLE "Parent";
           ALTER EXTENSION "uuid-ossp" ADD TABLE "Child";
           ALTER EXTENSION "uuid-ossp" ADD MATERIALIZED VIEW "Stored";
           {grant}"#
    );
    let written = every_finding(supabase(), &with_extensions(&format!("{schema}{grant}")));
    for object in ["Parent.Key", "Child.Link", "Child.Lookup", "Stored"] {
        assert!(
            written.iter().any(|(_, _, reported)| reported == object),
            "{object} has no finding to skip: {written:?}"
        );
    }
    assert_eq!(
        every_finding(supabase(), &with_extensions(&owned)),
        [
            finding("grant_option_to_client_role", Level::Warn, "Parent"),
            finding(
                "unconditional_client_write_policy",
                Level::Warn,
                "Parent.everyone"
            ),
        ]
    );
}

#[test]
fn a_function_the_schema_writes_beside_an_extension_is_reported() {
    assert_eq!(
        findings_in(
            FunctionWithoutSafeSearchPath::default(),
            Deployment::default(),
            &with_extensions(&format!(
                r#"{ROLES}CREATE EXTENSION "uuid-ossp";
               CREATE FUNCTION mine() RETURNS UUID LANGUAGE sql AS 'SELECT uuid_generate_v4()';
               CREATE FUNCTION tied() RETURNS UUID LANGUAGE sql AS 'SELECT uuid_generate_v4()';
               ALTER FUNCTION tied() DEPENDS ON EXTENSION "uuid-ossp";"#
            ))
        ),
        [
            finding("function_without_safe_search_path", Level::Warn, "mine()"),
            finding("function_without_safe_search_path", Level::Warn, "tied()"),
        ]
    );
}

#[test]
fn a_grant_the_schema_makes_on_a_function_an_extension_creates_is_reported() {
    assert_eq!(
        findings_in(
            GrantOptionToClientRole::default(),
            supabase(),
            &with_extensions(&format!(
                r#"{ROLES}CREATE EXTENSION "uuid-ossp";
               GRANT EXECUTE ON FUNCTION uuid_generate_v4() TO authenticated WITH GRANT OPTION;"#
            ))
        ),
        [finding(
            "grant_option_to_client_role",
            Level::Warn,
            "uuid_generate_v4()"
        )]
    );
}

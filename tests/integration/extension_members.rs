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
fn postgis_is_reported_only_for_what_public_reads() {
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
    assert_eq!(
        every_finding(Deployment::default(), &database),
        [
            finding(
                "owner_rights_view_exposed",
                Level::Warn,
                "geography_columns"
            ),
            finding("owner_rights_view_exposed", Level::Warn, "geometry_columns"),
            finding(
                "reachable_table_without_row_level_security",
                Level::Warn,
                "spatial_ref_sys"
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
           CREATE POLICY everyone ON "Parent" USING (true);
           GRANT SELECT ON "Parent" TO authenticated WITH GRANT OPTION;"#
    );
    let owned = format!(
        r#"{schema}
           ALTER EXTENSION "uuid-ossp" ADD TABLE "Parent";
           ALTER EXTENSION "uuid-ossp" ADD TABLE "Child";
           ALTER EXTENSION "uuid-ossp" ADD MATERIALIZED VIEW "Stored";"#
    );
    let written = every_finding(supabase(), &with_extensions(&schema));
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

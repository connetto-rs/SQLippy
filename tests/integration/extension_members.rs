//! Functions an extension creates, whose definitions its install script owns
//! and whose privileges the schema still grants.

use pg_diesel::PgDieselDatabase;
use sqlippy::prelude::*;

use super::{
    common::{ROLES, finding, findings_in, supabase},
    live_catalog::with_extensions,
};

#[test]
fn no_rule_reports_the_definition_of_a_function_an_extension_creates() {
    let mut constrainer = DefaultConstrainer::<PgDieselDatabase>::default();
    for group in [LintGroup::Restriction, LintGroup::Pedantic] {
        constrainer.set_group_level(group, Level::Warn);
    }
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
    let violations: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation)
                if matches!(violation.location(), Location::Function(_)) =>
            {
                Some(violation.to_string())
            }
            _ => None,
        })
        .collect();
    assert_eq!(violations, Vec::<String>::new());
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

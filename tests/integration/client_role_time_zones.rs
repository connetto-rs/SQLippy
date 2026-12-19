//! Time zones set on client roles, observed through the public constrainer
//! API.

use crate::common::{finding, findings, parse, supabase};
use sqlippy::prelude::*;

#[test]
fn a_time_zone_set_on_a_client_role_is_reported() {
    for (sql, object) in [
        (
            "ALTER ROLE authenticated SET timezone = 'Europe/Rome';",
            "authenticated SET timezone",
        ),
        (
            "ALTER ROLE anon IN DATABASE app SET TimeZone TO 'UTC';",
            "anon SET timezone",
        ),
    ] {
        assert_eq!(
            findings(ClientRoleTimeZone::default(), supabase(), sql),
            [finding("client_role_time_zone", Level::Warn, object)],
            "{sql}"
        );
    }
}

#[test]
fn a_time_zone_outside_a_client_role_is_not_reported() {
    for sql in [
        "ALTER ROLE reporting SET timezone = 'Europe/Rome';",
        "ALTER ROLE ALL SET timezone = 'Europe/Rome';",
        "ALTER ROLE authenticated SET statement_timeout = '8s';",
        "ALTER ROLE authenticated SET timezone = 'Europe/Rome';
         ALTER ROLE authenticated RESET timezone;",
    ] {
        assert_eq!(
            findings(ClientRoleTimeZone::default(), supabase(), sql),
            [],
            "{sql}"
        );
    }
}

#[test]
fn a_client_role_the_schema_does_not_create_is_reported() {
    let mut constrainer: GenericConstrainer<ParserDB> = ClientRoleTimeZone::default().into();
    constrainer.set_deployment(supabase());
    let errors = constrainer.diagnostics(&parse(
        "ALTER ROLE authenticated SET timezone = 'Europe/Rome';",
    ));
    assert_eq!(errors.len(), 1, "{errors:?}");
}

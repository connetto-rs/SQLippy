//! Functions PostgreSQL creates at initdb, which no rule judges.

use pg_diesel::PgDieselDatabase;
use sqlippy::prelude::*;

/// The schema's own table and the role the container connects as stay
/// reportable.
#[test]
fn no_rule_reports_or_reads_a_function_initdb_creates() {
    let (_container, database) =
        crate::live_catalog::catalog("public", "CREATE TABLE marker (id integer);");
    let mut constrainer = DefaultConstrainer::<PgDieselDatabase>::default();
    for group in LintGroup::ALL {
        constrainer.set_group_level(group, Level::Warn);
    }
    let foreign: Vec<String> = constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation)
                if matches!(violation.object(), "marker" | "user")
                    || violation.object().starts_with("marker.") =>
            {
                None
            }
            Error::Inactive(_) => None,
            other => Some(other.to_string()),
        })
        .collect();
    assert_eq!(foreign, Vec::<String>::new());
}

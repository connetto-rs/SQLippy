//! Primary keys strictly containing another unique key, observed through the
//! public constrainer API.

use crate::common::{
    MATCHING_RESOURCE, organization_grants, organization_principal, resource_check,
};
use crate::rule_findings::findings;
use sqlippy::prelude::*;

fn reported(sql: &str) -> Vec<String> {
    located(sql)
        .into_iter()
        .map(|(_, message)| message)
        .collect()
}

/// Object and message of every finding.
fn located(sql: &str) -> Vec<(String, String)> {
    let constrainer: GenericConstrainer<ParserDB> = SuperkeyPrimaryKey::default().into();
    findings(&constrainer, "superkey_primary_key", sql)
        .into_iter()
        .map(|(_, object, message)| (object, message))
        .collect()
}

/// Object and resolution of every finding.
fn resolutions(sql: &str) -> Vec<(String, String)> {
    let constrainer: GenericConstrainer<ParserDB> = SuperkeyPrimaryKey::default().into();
    let database =
        ParserDB::parse(&sqlparser::dialect::PostgreSqlDialect {}, sql).expect("schema parses");
    constrainer
        .diagnostics(&database)
        .into_iter()
        .filter_map(|error| match error {
            Error::Violation(violation) if violation.rule().name == "superkey_primary_key" => {
                Some((
                    violation.object().to_owned(),
                    violation.resolution().to_owned(),
                ))
            }
            Error::Violation(_) | Error::Inactive(_) => None,
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

const RESOURCES: &str = "CREATE TABLE resources (
    namespace_id INTEGER NOT NULL,
    id INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    tag INTEGER,
    PRIMARY KEY (namespace_id, id),
    UNIQUE (namespace_id, id, kind),
    UNIQUE (namespace_id, id, kind, tag)
);";

/// The templates table keyed by the resource identity and its kind, with
/// `reference` spelling its foreign key into `resources`.
fn templates(reference: &str) -> String {
    format!(
        "{RESOURCES}
         CREATE TABLE templates (
             namespace_id INTEGER NOT NULL,
             id INTEGER NOT NULL,
             kind INTEGER NOT NULL,
             tag INTEGER,
             PRIMARY KEY (namespace_id, id, kind),
             {reference}
         );"
    )
}

#[test]
fn a_primary_key_column_fixed_through_a_foreign_key_is_reported() {
    for reference in [
        "FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind)",
        "FOREIGN KEY (id, kind, namespace_id) REFERENCES resources (id, kind, namespace_id)",
        // MATCH FULL checks the row although the extra column may be NULL.
        "FOREIGN KEY (namespace_id, id, kind, tag) REFERENCES resources (namespace_id, id, kind, tag) MATCH FULL",
    ] {
        let found = located(&templates(reference));
        assert_eq!(found.len(), 1, "{reference}");
        let (object, message) = &found[0];
        assert_eq!(object, "templates");
        assert!(
            message.contains("'kind' fixed by (namespace_id, id) through 'resources'")
                && !message.contains("deferrable"),
            "{message}"
        );
    }
    let resolutions = resolutions(&templates(
        "FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind)",
    ));
    assert!(
        resolutions[0]
            .1
            .starts_with("Make (namespace_id, id) the primary key of 'templates'")
            && !resolutions[0].1.contains("UNIQUE"),
        "{resolutions:?}"
    );
}

#[test]
fn a_deferrable_foreign_key_fixes_the_column_once_checked() {
    for deferral in ["DEFERRABLE", "DEFERRABLE INITIALLY DEFERRED"] {
        let sql = templates(&format!(
            "FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind) {deferral}"
        ));
        let messages = reported(&sql);
        assert_eq!(messages.len(), 1, "{deferral}");
        assert!(
            messages[0].ends_with("once the deferrable foreign key into 'resources' is checked."),
            "{}",
            messages[0]
        );
        assert!(resolutions(&sql)[0].1.contains("deferred foreign key"));
    }
}

#[test]
fn fixed_columns_are_removed_one_at_a_time() {
    let messages = located(
        "CREATE TABLE resources (id INT PRIMARY KEY, kind INT NOT NULL, organization_id INT NOT NULL,
             UNIQUE (id, kind, organization_id));
         CREATE TABLE grants (resource_id INT, kind INT, organization_id INT, user_id INT,
             PRIMARY KEY (resource_id, kind, organization_id, user_id),
             FOREIGN KEY (resource_id, kind, organization_id) REFERENCES resources (id, kind, organization_id));",
    );
    assert_eq!(messages.len(), 1);
    assert!(
        messages[0]
            .1
            .contains("'kind' fixed by (resource_id) through 'resources'")
            && messages[0]
                .1
                .contains("'organization_id' fixed by (resource_id) through 'resources'"),
        "{}",
        messages[0].1
    );
    // Columns fixing each other leave one of them behind.
    let resolutions = resolutions(
        "CREATE TABLE lefts (x INT PRIMARY KEY, y INT NOT NULL, UNIQUE (x, y));
         CREATE TABLE rights (y INT PRIMARY KEY, x INT NOT NULL, UNIQUE (y, x));
         CREATE TABLE pairs (a INT, b INT, PRIMARY KEY (a, b),
             FOREIGN KEY (a, b) REFERENCES lefts (x, y),
             FOREIGN KEY (b, a) REFERENCES rights (y, x));",
    );
    assert_eq!(resolutions.len(), 1);
    assert!(
        resolutions[0]
            .1
            .starts_with("Make (a) the primary key of 'pairs'"),
        "{}",
        resolutions[0].1
    );
}

#[test]
fn a_foreign_key_into_the_wider_primary_key_keeps_it_unique() {
    let sql = format!(
        "{} CREATE TABLE template_uses (namespace_id INT NOT NULL, id INT NOT NULL, kind INT NOT NULL,
             FOREIGN KEY (namespace_id, id, kind) REFERENCES templates (namespace_id, id, kind));
         CREATE UNIQUE INDEX templates_tag ON templates (tag);
         CREATE TABLE template_tags (tag INT REFERENCES templates (tag));",
        templates(
            "FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind)"
        )
    );
    let resolutions = resolutions(&sql);
    assert_eq!(resolutions.len(), 1);
    assert!(
        resolutions[0].1.contains(
            "keep UNIQUE (namespace_id, id, kind) for the foreign keys of 'template_uses' that"
        ),
        "{}",
        resolutions[0].1
    );
}

#[test]
fn a_foreign_key_matching_under_a_looser_collation_fixes_nothing() {
    // SQLite matches the reference under the parent's NOCASE collation, so
    // 'A' and 'a' both reference the resource the binary primary key keeps apart.
    let constrainer: GenericConstrainer<ParserDB> = SuperkeyPrimaryKey::default().into();
    let schema = |collation: &str| {
        ParserDB::parse(&sqlparser::dialect::SQLiteDialect {}, &format!(
            "CREATE TABLE resources (namespace_id INTEGER NOT NULL, id INTEGER NOT NULL,
                 kind TEXT {collation} NOT NULL, PRIMARY KEY (namespace_id, id),
                 UNIQUE (namespace_id, id, kind));
             CREATE TABLE templates (namespace_id INTEGER NOT NULL, id INTEGER NOT NULL,
                 kind TEXT NOT NULL, PRIMARY KEY (namespace_id, id, kind),
                 FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind));"
        ))
        .expect("schema parses")
    };
    assert!(
        constrainer
            .validate_schema(&schema("COLLATE NOCASE"))
            .is_ok()
    );
    assert!(constrainer.validate_schema(&schema("")).is_err());
}

#[test]
fn a_primary_key_column_no_foreign_key_fixes_passes() {
    for reference in [
        // The kind varies independently of the resource.
        "FOREIGN KEY (namespace_id, id) REFERENCES resources (namespace_id, id)",
        // MATCH SIMPLE skips a row whose extra column is NULL.
        "FOREIGN KEY (namespace_id, id, kind, tag) REFERENCES resources (namespace_id, id, kind, tag)",
        "FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind) NOT ENFORCED",
    ] {
        assert_eq!(
            reported(&templates(reference)),
            Vec::<String>::new(),
            "{reference}"
        );
    }
    for sql in [
        // Not yet validated, existing rows may break the dependency.
        format!(
            "{RESOURCES}
             CREATE TABLE templates (namespace_id INT, id INT, kind INT, PRIMARY KEY (namespace_id, id, kind));
             ALTER TABLE templates ADD CONSTRAINT to_resource FOREIGN KEY (namespace_id, id, kind)
                 REFERENCES resources (namespace_id, id, kind) NOT VALID;"
        ),
        // The referenced key needs every component.
        "CREATE TABLE resources (namespace_id INT, id INT, kind INT, PRIMARY KEY (namespace_id, id, kind));
         CREATE TABLE templates (namespace_id INT, id INT, kind INT, PRIMARY KEY (namespace_id, id, kind),
             FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind));"
            .to_owned(),
        // The fixing column lies outside the primary key.
        "CREATE TABLE resources (id INT PRIMARY KEY, kind INT NOT NULL, UNIQUE (id, kind));
         CREATE TABLE templates (id INT, kind INT, resource_id INT NOT NULL, PRIMARY KEY (id, kind),
             FOREIGN KEY (resource_id, kind) REFERENCES resources (id, kind));"
            .to_owned(),
        // A partial or expression index pins no row by the identity alone.
        "CREATE TABLE resources (namespace_id INT, id INT, kind INT, UNIQUE (namespace_id, id, kind));
         CREATE UNIQUE INDEX resources_identity ON resources (namespace_id, id) WHERE kind = 1;
         CREATE TABLE templates (namespace_id INT, id INT, kind INT, PRIMARY KEY (namespace_id, id, kind),
             FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind));"
            .to_owned(),
        "CREATE TABLE resources (namespace_id INT, id INT, kind INT, UNIQUE (namespace_id, id, kind));
         CREATE UNIQUE INDEX resources_identity ON resources (namespace_id, abs(id));
         CREATE TABLE templates (namespace_id INT, id INT, kind INT, PRIMARY KEY (namespace_id, id, kind),
             FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind));"
            .to_owned(),
        // A deferrable referenced key may hold duplicates until checked.
        "CREATE TABLE resources (namespace_id INT, id INT, kind INT, PRIMARY KEY (namespace_id, id) DEFERRABLE,
             UNIQUE (namespace_id, id, kind));
         CREATE TABLE templates (namespace_id INT, id INT, kind INT, PRIMARY KEY (namespace_id, id, kind),
             FOREIGN KEY (namespace_id, id, kind) REFERENCES resources (namespace_id, id, kind));"
            .to_owned(),
    ] {
        assert_eq!(reported(&sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn a_primary_key_holding_a_unique_key_is_reported() {
    for sql in [
        "CREATE TABLE entries (id INT UNIQUE NOT NULL, kind TEXT, PRIMARY KEY (id, kind));",
        "CREATE TABLE entries (id INT, kind TEXT, PRIMARY KEY (kind, id), UNIQUE (id));",
        "CREATE TABLE entries (id INT, kind TEXT, PRIMARY KEY (id, kind));
         CREATE UNIQUE INDEX entries_id ON entries (id);",
        "CREATE TABLE entries (a INT, b INT, c INT, PRIMARY KEY (a, b, c), UNIQUE (b, a));",
        // A nullable unique column still pins rows once the key makes it NOT NULL.
        "CREATE TABLE entries (id INT UNIQUE NULLS DISTINCT, kind TEXT, PRIMARY KEY (id, kind));",
    ] {
        assert_eq!(reported(sql).len(), 1, "{sql}");
    }
}

#[test]
fn every_contained_key_is_named_in_one_finding() {
    let messages = reported(
        "CREATE TABLE entries (a INT UNIQUE, b INT, c INT, PRIMARY KEY (a, b, c), UNIQUE (a, b));",
    );
    assert_eq!(messages.len(), 1);
    assert!(
        messages[0].contains("(a)") && messages[0].contains("(a, b)"),
        "{}",
        messages[0]
    );
}

#[test]
fn a_primary_key_with_no_narrower_unique_key_passes() {
    for sql in [
        "CREATE TABLE entries (id INT PRIMARY KEY, kind TEXT UNIQUE);",
        "CREATE TABLE entries (id INT, kind TEXT, PRIMARY KEY (id, kind));",
        "CREATE TABLE entries (a INT, b INT, PRIMARY KEY (a, b), UNIQUE (a) DEFERRABLE);",
        "CREATE TABLE entries (a INT, b INT, PRIMARY KEY (a, b), UNIQUE (a) DEFERRABLE INITIALLY DEFERRED);",
        // A unique key reaching outside the primary key is a key of its own.
        "CREATE TABLE entries (id INT, kind TEXT, tag TEXT, PRIMARY KEY (id, kind), UNIQUE (id, tag));",
        // A partial unique index pins only the rows its predicate admits.
        "CREATE TABLE entries (id INT, kind TEXT, PRIMARY KEY (id, kind));
         CREATE UNIQUE INDEX entries_id ON entries (id) WHERE kind = 'note';",
        // An expression index does not make the column itself unique.
        "CREATE TABLE entries (id INT, kind TEXT, PRIMARY KEY (id, kind));
         CREATE UNIQUE INDEX entries_kind ON entries (lower(kind));",
        "CREATE TABLE entries (id INT, kind TEXT);",
    ] {
        assert_eq!(reported(sql), Vec::<String>::new(), "{sql}");
    }
}

/// Messages of every finding on [`organization_grants`] keyed by
/// `(resource_id, org_id, grantee)` under `deployment`, with `extra`
/// appended and `app` an app role.
fn organization_findings(deployment: Deployment, extra: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> = SuperkeyPrimaryKey::default().into();
    constrainer.set_deployment(deployment.with_app_role("app"));
    findings(
        &constrainer,
        "superkey_primary_key",
        &format!(
            "CREATE ROLE app; {}",
            organization_grants("resource_id, org_id, grantee", extra)
        ),
    )
    .into_iter()
    .map(|(_, _, message)| message)
    .collect()
}

#[test]
fn a_column_whose_removal_lets_a_writer_probe_hidden_rows_stays_in_the_key() {
    assert_eq!(
        organization_findings(organization_principal(), ""),
        Vec::<String>::new()
    );
    assert_eq!(
        organization_findings(
            organization_principal(),
            &resource_check("SECURITY DEFINER", "INSERT", MATCHING_RESOURCE)
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_column_a_trigger_matches_to_the_referenced_row_is_reported() {
    for (deployment, extra) in [
        (
            organization_principal(),
            resource_check("", "INSERT", MATCHING_RESOURCE),
        ),
        // The wider key already tells the writer as much.
        (
            Deployment::default(),
            "CREATE POLICY grants_hidden ON grants AS RESTRICTIVE FOR SELECT TO app USING (false);"
                .to_owned(),
        ),
    ] {
        let messages = organization_findings(deployment, &extra);
        assert_eq!(messages.len(), 1, "{extra}");
        assert!(
            messages[0].contains("'org_id' fixed by (resource_id) through 'resources'"),
            "{}",
            messages[0]
        );
    }
}

//! Tenant-key equality on request-selected joins.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const TABLES: &str = "CREATE TABLE resources (id TEXT PRIMARY KEY, organization_id TEXT, rank INT);
CREATE TABLE caps (id TEXT PRIMARY KEY, organization_id TEXT, rank INT, resource_id TEXT REFERENCES resources(id));
CREATE TABLE members (id TEXT PRIMARY KEY, organization_id TEXT);";

/// Checks a function body through the public API.
fn reported(body: &str, arguments: &str) -> bool {
    let mut constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
    constrainer.set_deployment(Deployment::example());
    let schema = ParserDB::parse(&PostgreSqlDialect {}, &format!(
        "{TABLES} CREATE FUNCTION capped_rank({arguments}) RETURNS INT LANGUAGE sql AS $$ {body} $$;"
    )).unwrap();
    constrainer.validate_schema(&schema).is_err()
}

/// Parameter, credential and request-setting pins require matching tenant keys.
#[test]
fn cross_tenant_caps_require_tenant_equality() {
    for pin in [
        "cap_id",
        "$2",
        "current_setting('app.user_id', true)",
        "current_setting('app.installation_id', true)",
    ] {
        let body = format!(
            "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = {pin}"
        );
        assert!(reported(&body, "resource_id TEXT, cap_id TEXT"), "{pin}");
        assert!(
            !reported(
                &format!("{body} AND caps.organization_id = resources.organization_id"),
                "resource_id TEXT, cap_id TEXT"
            ),
            "{pin}"
        );
    }
}

/// Tenant keys equated with one request value are equal to each other.
#[test]
fn one_request_value_equates_tenant_keys() {
    for value in [
        "organization",
        "$2",
        "organization::TEXT",
        "current_setting('app.installation_id', true)",
    ] {
        for filter in [
            format!("caps.organization_id = {value} AND resources.organization_id = {value}"),
            format!("{value} = caps.organization_id AND ({value}) = resources.organization_id"),
            format!("(caps.organization_id, resources.organization_id) = ({value}, {value})"),
        ] {
            let body = format!(
                "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id WHERE {filter}"
            );
            assert!(!reported(&body, "cap_id TEXT, organization TEXT"), "{body}");
        }
    }
    for (cap, resource) in [
        ("organization", "other"),
        ("$2", "$3"),
        ("organization", "organization::INT::TEXT"),
    ] {
        let body = format!(
            "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id WHERE caps.organization_id = {cap} AND resources.organization_id = {resource}"
        );
        assert!(
            reported(&body, "cap_id TEXT, organization TEXT, other TEXT"),
            "{body}"
        );
    }
}

/// A cast can map the tenant keys of two tenants to one request value.
#[test]
fn a_cast_tenant_key_does_not_carry_the_request_value() {
    assert!(reported(
        "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id WHERE caps.organization_id::CHAR(1) = organization AND resources.organization_id::CHAR(1) = organization",
        "cap_id TEXT, organization TEXT"
    ));
}

/// An outer join condition binds only the rows the join matched.
#[test]
fn outer_joins_keep_rows_their_condition_does_not_bind() {
    let arguments = "cap_id TEXT, organization TEXT";
    let caps = "caps ON caps.id = cap_id AND caps.organization_id = organization";
    for join in ["JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN"] {
        let body = format!(
            "SELECT LEAST(resources.rank, caps.rank) FROM resources {join} {caps} AND resources.organization_id = organization"
        );
        assert!(!reported(&body, arguments), "{body}");
    }
    for (join, unbound) in [
        ("resources JOIN (SELECT 1) extra", false),
        ("resources LEFT JOIN (SELECT 1) extra", true),
        ("resources RIGHT JOIN (SELECT 1) extra", false),
        ("resources FULL JOIN (SELECT 1) extra", true),
        ("(SELECT 1) extra LEFT JOIN resources", false),
        ("(SELECT 1) extra RIGHT JOIN resources", true),
        ("(SELECT 1) extra FULL JOIN resources", true),
    ] {
        let body = format!(
            "SELECT LEAST(resources.rank, caps.rank) FROM {join} ON resources.organization_id = organization JOIN {caps}"
        );
        assert_eq!(reported(&body, arguments), unbound, "{body}");
    }
}

/// Tenant keys equal through a third relation are equal to each other.
#[test]
fn tenant_keys_equal_through_a_third_relation() {
    let arguments = "ours_id TEXT, theirs_id TEXT, base_id TEXT";
    let body =
        "SELECT LEAST(ours.rank, theirs.rank, base.rank) FROM caps ours, caps theirs, caps base
        WHERE ours.id = ours_id AND theirs.id = theirs_id AND base.id = base_id
          AND theirs.organization_id = ours.organization_id";
    assert!(reported(body, arguments));
    for link in ["ours", "theirs"] {
        let body = format!("{body} AND base.organization_id = {link}.organization_id");
        assert!(!reported(&body, arguments), "{body}");
    }
    for (from, filter) in [
        (
            "caps ours JOIN caps base USING (organization_id), caps theirs",
            "theirs.organization_id = base.organization_id",
        ),
        (
            "caps theirs, caps base NATURAL JOIN caps ours",
            "theirs.organization_id = base.organization_id",
        ),
        (
            "caps ours, caps theirs, members",
            "ours.organization_id = members.organization_id AND members.organization_id = theirs.organization_id",
        ),
        (
            "caps ours, caps theirs, caps base",
            "ours.organization_id = organization AND base.organization_id = organization AND theirs.organization_id = base.organization_id",
        ),
    ] {
        let body = format!(
            "SELECT LEAST(ours.rank, theirs.rank) FROM {from} WHERE ours.id = ours_id AND {filter}"
        );
        assert!(
            !reported(&body, "ours_id TEXT, organization TEXT"),
            "{body}"
        );
    }
    for filter in [
        "ours.organization_id::CHAR(1) = members.organization_id AND theirs.organization_id = members.organization_id",
        "ours.organization_id = members.organization_id AND theirs.organization_id = members.organization_id::CHAR(1)",
        "ours.organization_id = members.organization_id AND theirs.organization_id = members.id",
    ] {
        let body = format!(
            "SELECT LEAST(ours.rank, theirs.rank) FROM caps ours, caps theirs, members WHERE ours.id = ours_id AND {filter}"
        );
        assert!(reported(&body, "ours_id TEXT"), "{body}");
    }
}

/// A chain of equalities holds only through relations present in every row
/// joining the two tables.
#[test]
fn outer_joins_break_chains_through_absent_relations() {
    let both = "members.organization_id = ours.organization_id AND members.organization_id = theirs.organization_id";
    let ours = "members.organization_id = ours.organization_id";
    let theirs = "members.organization_id = theirs.organization_id";
    for (from, filter, broken) in [
        (
            format!("caps ours CROSS JOIN caps theirs JOIN members ON {both}"),
            "TRUE",
            false,
        ),
        (
            format!("caps ours CROSS JOIN caps theirs LEFT JOIN members ON {both}"),
            "TRUE",
            true,
        ),
        // The filter leaves only rows holding `members`.
        (
            format!("caps ours CROSS JOIN caps theirs LEFT JOIN members ON {both}"),
            "members.id = member",
            false,
        ),
        // A matched `theirs` shows `members` is present.
        (
            format!("caps ours LEFT JOIN members ON {ours} LEFT JOIN caps theirs ON {theirs}"),
            "TRUE",
            false,
        ),
        (
            format!("caps ours LEFT JOIN members ON {ours} FULL JOIN caps theirs ON {theirs}"),
            "TRUE",
            false,
        ),
        (
            format!(
                "caps ours LEFT JOIN members ON {ours} CROSS JOIN caps theirs LEFT JOIN (SELECT 1) extra ON {theirs}"
            ),
            "TRUE",
            true,
        ),
        // The right join keeps a row of `ours` without `members`.
        (
            format!(
                "members JOIN resources ON members.organization_id = organization RIGHT JOIN caps ours ON {ours} JOIN caps theirs ON theirs.organization_id = organization"
            ),
            "TRUE",
            true,
        ),
        (
            format!(
                "members JOIN resources ON members.organization_id = organization JOIN caps ours ON {ours} JOIN caps theirs ON theirs.organization_id = organization"
            ),
            "TRUE",
            false,
        ),
    ] {
        // Only `caps` declares a tenant key, so `ours` and `theirs` are the
        // one pair compared.
        let mut constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
        constrainer.set_deployment(Deployment::default().with_tenant_key(
            "public",
            "caps",
            ["organization_id"],
        ));
        let schema = ParserDB::parse(&PostgreSqlDialect {}, &format!(
            "{TABLES} CREATE FUNCTION capped_rank(ours_id TEXT, organization TEXT, member TEXT) RETURNS INT LANGUAGE sql AS $$
             SELECT LEAST(ours.rank, theirs.rank) FROM {from} WHERE ours.id = ours_id AND {filter} $$;"
        )).unwrap();
        assert_eq!(
            constrainer.validate_schema(&schema).is_err(),
            broken,
            "{from} WHERE {filter}"
        );
    }
}

/// A direct comparison in an outer join proves nothing about the rows the
/// join keeps unmatched.
#[test]
fn outer_joins_keep_rows_of_different_tenants() {
    for (join, unbound) in [("JOIN", false), ("LEFT JOIN", true), ("FULL JOIN", true)] {
        let body = format!(
            "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id {join} (SELECT 1) extra ON caps.organization_id = resources.organization_id"
        );
        assert_eq!(reported(&body, "cap_id TEXT"), unbound, "{body}");
    }
}

/// An ordinary foreign-key join has no request-selected row.
#[test]
fn cross_tenant_caps_ignore_unpinned_joins() {
    assert!(!reported(
        "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.resource_id = resources.id",
        ""
    ));
}

/// An alias or a cast does not conceal a request pin.
#[test]
fn cross_tenant_caps_resolve_aliases_and_casts() {
    assert!(reported(
        "SELECT LEAST(resource.rank, cap.rank) FROM resources resource JOIN caps cap ON cap.id = (cap_id::TEXT)",
        "cap_id TEXT"
    ));
    assert!(!reported(
        "SELECT LEAST(resource.rank, cap.rank) FROM resources resource JOIN caps cap ON cap.id = cap_id AND resource.organization_id = cap.organization_id",
        "cap_id TEXT"
    ));
}

/// A disjunction cannot prove tenant equality.
#[test]
fn cross_tenant_caps_require_a_conjunct() {
    assert!(reported(
        "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id WHERE caps.organization_id = resources.organization_id OR resources.rank > 1",
        "cap_id TEXT"
    ));
}

/// Pinning an ordinary attribute does not select a keyed row.
#[test]
fn cross_tenant_caps_ignore_non_key_pins() {
    assert!(!reported(
        "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.rank = cap_rank",
        "cap_rank INT"
    ));
}

/// Bound SQL and procedural selects retain their request pins.
#[test]
fn cross_tenant_caps_read_function_body_forms() {
    for definition in [
        "LANGUAGE sql RETURN (SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id)",
        "LANGUAGE plpgsql AS $$ BEGIN RETURN (SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id); END $$",
        "LANGUAGE sql BEGIN ATOMIC SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id; END",
    ] {
        let mut constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
        constrainer.set_deployment(Deployment::example());
        let schema = ParserDB::parse(
            &PostgreSqlDialect {},
            &format!("{TABLES} CREATE FUNCTION capped_rank(cap_id TEXT) RETURNS INT {definition};"),
        )
        .unwrap();
        assert!(
            constrainer.validate_schema(&schema).is_err(),
            "{definition}"
        );
    }
}

/// Outer joins still require tenant equality for caller-selected caps.
#[test]
fn cross_tenant_caps_check_outer_join_pins() {
    for join in ["LEFT JOIN", "RIGHT JOIN", "FULL JOIN"] {
        let body = format!(
            "SELECT LEAST(resources.rank, caps.rank) FROM resources {join} caps ON caps.id = cap_id"
        );
        assert!(reported(&body, "cap_id TEXT"));
        assert!(!reported(
            &format!("{body} AND caps.organization_id = resources.organization_id"),
            "cap_id TEXT"
        ));
    }
}

#[test]
fn using_and_natural_joins_equate_tenant_keys() {
    for join in ["JOIN caps USING (organization_id)", "NATURAL JOIN caps"] {
        assert!(
            !reported(
                &format!(
                    "SELECT LEAST(resources.rank, caps.rank) FROM resources {join} WHERE resources.id = resource_id AND caps.id = cap_id"
                ),
                "resource_id TEXT, cap_id TEXT"
            ),
            "{join}"
        );
    }
    assert!(reported(
        "SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps USING (rank) WHERE caps.id = cap_id",
        "cap_id TEXT"
    ));
}

#[test]
fn comma_and_cross_joins_still_require_tenant_equality() {
    for from in ["resources, caps", "resources CROSS JOIN caps"] {
        assert!(reported(
            &format!("SELECT LEAST(resources.rank, caps.rank) FROM {from} WHERE caps.id = cap_id"),
            "cap_id TEXT"
        ));
        assert!(!reported(
            &format!(
                "SELECT LEAST(resources.rank, caps.rank) FROM {from} WHERE caps.id = cap_id AND caps.organization_id = resources.organization_id"
            ),
            "cap_id TEXT"
        ));
    }
}

#[test]
fn positional_parameters_pin_only_existing_arguments() {
    assert!(reported(
        "SELECT caps.rank FROM resources JOIN caps ON caps.id = $1",
        "cap_id TEXT"
    ));
    assert!(!reported(
        "SELECT caps.rank FROM resources JOIN caps ON caps.id = $2",
        "cap_id TEXT"
    ));
}

#[test]
fn missing_tenant_declaration_explains_inactive_rule() {
    let constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
    let database = ParserDB::parse(&PostgreSqlDialect {}, TABLES).unwrap();
    let diagnostics = constrainer.diagnostics(&database);
    let [Error::Inactive(inactive)] = diagnostics.as_slice() else {
        panic!("{diagnostics:?}");
    };
    assert_eq!(inactive.rule().name, "cross_tenant_cap");
    assert_eq!(inactive.missing(), Declaration::TenantKeys);
    assert!(diagnostics[0].to_string().contains("tenant keys"));
}

#[test]
fn unstored_relations_do_not_supply_tenant_keys() {
    for from in [
        "resources JOIN missing_caps caps ON caps.id = cap_id",
        "resources JOIN external.caps caps ON caps.id = cap_id",
    ] {
        assert!(!reported(
            &format!("SELECT resources.rank FROM {from}"),
            "cap_id TEXT"
        ));
    }
}

#[test]
fn natural_join_with_absent_declared_key_does_not_prove_equality() {
    let mut constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_tenant_key("public", "resources", ["missing"])
            .with_tenant_key("public", "caps", ["organization_id"]),
    );
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!(
        "{TABLES} CREATE FUNCTION capped_rank(cap_id TEXT) RETURNS INT LANGUAGE sql AS $$ SELECT caps.rank FROM resources NATURAL JOIN caps WHERE caps.id = cap_id $$;"
    )).unwrap();
    assert_eq!(constrainer.diagnostics(&database).len(), 1);
}

#[test]
fn invalid_parameter_positions_do_not_pin_rows() {
    for placeholder in ["$0", "$184467440737095516160"] {
        assert!(!reported(
            &format!("SELECT caps.rank FROM resources JOIN caps ON caps.id = {placeholder}"),
            "cap_id TEXT"
        ));
    }
}

#[test]
fn natural_join_resolves_renamed_tenant_keys() {
    assert!(!reported(
        "SELECT cap.rank FROM resources resource(resource_id, tenant, rank) NATURAL JOIN caps cap(cap_id, tenant, rank, owner_id) WHERE cap.cap_id = wanted",
        "wanted TEXT"
    ));
    assert!(reported(
        "SELECT cap.rank FROM resources resource(resource_id, tenant, rank) NATURAL JOIN caps cap(cap_id, other_tenant, rank, owner_id) WHERE cap.cap_id = wanted",
        "wanted TEXT"
    ));
}

#[test]
fn composite_tenant_keys_require_every_column_equal() {
    let tenant = ["organization_namespace_id", "organization_id"];
    let mut constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_tenant_key("public", "resources", tenant)
            .with_tenant_key("public", "caps", tenant),
    );
    let reported = |from: &str| {
        let schema = ParserDB::parse(
            &PostgreSqlDialect {},
            &format!(
                "CREATE TABLE resources (id TEXT PRIMARY KEY, organization_namespace_id TEXT,
               organization_id TEXT, rank INT);
             CREATE TABLE caps (id TEXT PRIMARY KEY, organization_namespace_id TEXT,
               organization_id TEXT, rank INT);
             CREATE TABLE anchors (id TEXT PRIMARY KEY);
             CREATE FUNCTION capped_rank(cap_id TEXT) RETURNS INT LANGUAGE sql AS $$
               SELECT LEAST(resources.rank, caps.rank) FROM {from} $$;"
            ),
        )
        .unwrap();
        constrainer.validate_schema(&schema).is_err()
    };
    for from in [
        "resources, caps, anchors base, anchors other WHERE caps.id = cap_id
           AND caps.organization_id = base.id AND base.id = resources.organization_id
           AND caps.organization_namespace_id = other.id",
        "resources JOIN caps ON caps.id = cap_id AND caps.organization_id = resources.organization_id",
        "resources JOIN caps USING (organization_id) WHERE caps.id = cap_id",
        "resources JOIN caps ON caps.id = cap_id
           AND caps.organization_id = resources.organization_namespace_id
           AND caps.organization_namespace_id = resources.organization_id",
        // A row-value equality pins the cap and equates one tenant column.
        "resources JOIN caps ON (caps.id, caps.organization_id) = (cap_id, resources.organization_id)",
    ] {
        assert!(reported(from), "{from}");
    }
    for from in [
        "resources, caps, anchors base, anchors other WHERE caps.id = cap_id
           AND caps.organization_id = base.id AND base.id = resources.organization_id
           AND caps.organization_namespace_id = other.id
           AND other.id = resources.organization_namespace_id",
        "resources JOIN caps ON caps.id = cap_id
           AND caps.organization_id = resources.organization_id
           AND resources.organization_namespace_id = caps.organization_namespace_id",
        "resources JOIN caps USING (organization_namespace_id, organization_id) WHERE caps.id = cap_id",
        "resources JOIN caps USING (organization_id)
           WHERE caps.id = cap_id AND caps.organization_namespace_id = resources.organization_namespace_id",
        "resources NATURAL JOIN caps WHERE caps.id = cap_id",
        "resources JOIN caps ON (caps.id, caps.organization_namespace_id, caps.organization_id)
           = (cap_id, resources.organization_namespace_id, resources.organization_id)",
    ] {
        assert!(!reported(from), "{from}");
    }
}

#[test]
fn tenant_keys_of_different_lengths_are_never_equal() {
    let mut constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_tenant_key(
                "public",
                "resources",
                ["organization_namespace_id", "organization_id"],
            )
            .with_tenant_key("public", "caps", ["organization_id"]),
    );
    let schema = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE resources (id TEXT PRIMARY KEY, organization_namespace_id TEXT,
           organization_id TEXT, rank INT);
         CREATE TABLE caps (id TEXT PRIMARY KEY, organization_id TEXT, rank INT);
         CREATE FUNCTION capped_rank(cap_id TEXT) RETURNS INT LANGUAGE sql AS $$
           SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps
             ON caps.id = cap_id AND caps.organization_id = resources.organization_id $$;",
    )
    .unwrap();
    assert!(constrainer.validate_schema(&schema).is_err());
}

const ACCEPTANCES: &str = "CREATE TABLE installations (namespace_id UUID NOT NULL, id UUID NOT NULL,
    organization_namespace_id UUID NOT NULL, organization_id UUID NOT NULL,
    PRIMARY KEY (namespace_id, id),
    UNIQUE (organization_namespace_id, organization_id, namespace_id, id),
    UNIQUE (organization_id, namespace_id, id));
CREATE TABLE acceptances (installation_namespace_id UUID NOT NULL, installation_id UUID NOT NULL,
    organization_namespace_id UUID NOT NULL, organization_id UUID NOT NULL, table_name TEXT NOT NULL,
    PRIMARY KEY (installation_namespace_id, installation_id, table_name),
    FOREIGN KEY (organization_namespace_id, organization_id, installation_namespace_id, installation_id)
      REFERENCES installations (organization_namespace_id, organization_id, namespace_id, id));";

const ACCEPTANCE_JOIN: &str = "SELECT acceptance.table_name FROM acceptances acceptance
    JOIN installations installation ON installation.namespace_id = acceptance.installation_namespace_id
      AND installation.id = acceptance.installation_id
    WHERE acceptance.installation_namespace_id = target_namespace
      AND acceptance.installation_id = target_installation";

/// Checks `body` over `schema` with composite tenant keys on both tables.
fn acceptance_reported(schema: &str, body: &str) -> bool {
    let tenant = ["organization_namespace_id", "organization_id"];
    let mut constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_tenant_key("public", "installations", tenant)
            .with_tenant_key("public", "acceptances", tenant),
    );
    let schema = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!(
        "{schema} CREATE FUNCTION accepted_tables(target_namespace UUID, target_installation UUID)
           RETURNS SETOF TEXT LANGUAGE sql AS $$ {body} $$;"
    ),
    )
    .unwrap();
    constrainer.validate_schema(&schema).is_err()
}

#[test]
fn enforced_foreign_key_binds_tenant_of_joined_unique_row() {
    assert!(!acceptance_reported(ACCEPTANCES, ACCEPTANCE_JOIN));
    assert!(!acceptance_reported(
        ACCEPTANCES,
        "SELECT acceptance.table_name FROM installations installation
           JOIN acceptances acceptance ON acceptance.installation_namespace_id = installation.namespace_id
             AND acceptance.installation_id = installation.id
           WHERE installation.namespace_id = target_namespace AND installation.id = target_installation"
    ));
    let third = ACCEPTANCE_JOIN.replace("WHERE", "CROSS JOIN acceptances other WHERE");
    assert!(acceptance_reported(ACCEPTANCES, &third));
    assert!(!acceptance_reported(
        ACCEPTANCES,
        &format!(
            "{third} AND (other.organization_namespace_id, other.organization_id)
               = (installation.organization_namespace_id, installation.organization_id)"
        )
    ));
    for join in [
        "installation.id = acceptance.installation_id",
        "installation.namespace_id = acceptance.installation_id
           AND installation.id = acceptance.installation_namespace_id",
    ] {
        let body = ACCEPTANCE_JOIN.replace(
            "installation.namespace_id = acceptance.installation_namespace_id
      AND installation.id = acceptance.installation_id",
            join,
        );
        assert!(acceptance_reported(ACCEPTANCES, &body), "{join}");
    }
}

#[test]
fn tenant_foreign_key_must_check_every_joined_row() {
    let key = "FOREIGN KEY (organization_namespace_id, organization_id, installation_namespace_id, installation_id)
      REFERENCES installations (organization_namespace_id, organization_id, namespace_id, id)";
    let nullable_tenant = (
        "organization_id UUID NOT NULL, table_name",
        "organization_id UUID, table_name",
    );
    for edits in [
        vec![(key, &*format!("{key} DEFERRABLE"))],
        vec![(
            "PRIMARY KEY (namespace_id, id),",
            "PRIMARY KEY (namespace_id, id) DEFERRABLE,",
        )],
        vec![nullable_tenant],
        vec![(
            key,
            "FOREIGN KEY (installation_namespace_id, installation_id) REFERENCES installations (namespace_id, id)",
        )],
        vec![(
            "REFERENCES installations (organization_namespace_id, organization_id, namespace_id, id));",
            "REFERENCES installations (organization_namespace_id, organization_id, namespace_id, id));
             CREATE TABLE archived_installations () INHERITS (installations);",
        )],
    ] {
        let schema = edits
            .iter()
            .fold(ACCEPTANCES.to_owned(), |schema, (from, to)| schema.replace(from, to));
        assert!(acceptance_reported(&schema, ACCEPTANCE_JOIN), "{edits:?}");
    }
    let match_full = ACCEPTANCES
        .replace(nullable_tenant.0, nullable_tenant.1)
        .replace(key, &format!("{key} MATCH FULL"));
    assert!(!acceptance_reported(&match_full, ACCEPTANCE_JOIN));
}

#[test]
fn foreign_key_and_join_equalities_combine_per_tenant_column() {
    let schema = ACCEPTANCES.replace(
        "FOREIGN KEY (organization_namespace_id, organization_id, installation_namespace_id, installation_id)
      REFERENCES installations (organization_namespace_id, organization_id, namespace_id, id)",
        "FOREIGN KEY (organization_id, installation_namespace_id, installation_id)
      REFERENCES installations (organization_id, namespace_id, id)",
    );
    assert!(acceptance_reported(&schema, ACCEPTANCE_JOIN));
    assert!(!acceptance_reported(
        &schema,
        &format!(
            "{ACCEPTANCE_JOIN} AND installation.organization_namespace_id = acceptance.organization_namespace_id"
        )
    ));
}

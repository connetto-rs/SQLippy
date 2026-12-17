//! Foreign keys between tenant tables that do not pair their tenant keys,
//! observed through the public constrainer API.

use crate::rule_findings::inactive_declarations;
use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const PROJECTS: &str = "CREATE TABLE projects (id INT PRIMARY KEY, organization_id INT NOT NULL,
      UNIQUE (organization_id, id));";

fn deployment() -> Deployment {
    Deployment::default()
        .with_tenant_key("public", "organizations", ["id"])
        .with_tenant_key("public", "projects", ["organization_id"])
        .with_tenant_key("public", "documents", ["organization_id"])
        .with_tenant_key("public", "apps", ["organization_id"])
        .with_tenant_key("public", "app_installations", ["organization_id"])
        .with_tenant_key("public", "resources", ["organization_id"])
        .with_tenant_key("public", "parents", ["organization_id"])
        .with_tenant_key("public", "children", ["organization_id"])
        .with_tenant_key("billing", "Invoices", ["Org"])
}

fn constrainer() -> GenericConstrainer<ParserDB> {
    let mut constrainer: GenericConstrainer<ParserDB> = TenantLocalReference::default().into();
    constrainer.set_deployment(deployment());
    constrainer
}

/// Object and resolution of every finding of the rule on `sql`.
fn reported(constrainer: &GenericConstrainer<ParserDB>, sql: &str) -> Vec<(String, String)> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
    constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => (
                violation.object().to_owned(),
                violation.resolution().to_owned(),
            ),
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

fn objects(sql: &str) -> Vec<String> {
    reported(&constrainer(), sql)
        .into_iter()
        .map(|(object, _)| object)
        .collect()
}

#[test]
fn a_key_on_the_identifier_alone_is_reported() {
    assert_eq!(
        objects(&format!(
            "{PROJECTS} CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
               project_id INT NOT NULL REFERENCES projects (id));"
        )),
        ["documents.documents_project_id_fkey"]
    );
    assert_eq!(
        objects(&format!(
            "{PROJECTS} CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
               project_id INT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
               FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) NOT ENFORCED);"
        )),
        ["documents.documents_project_id_fkey"]
    );
}

#[test]
fn a_key_pairing_the_tenant_keys_in_any_position_is_clean() {
    for documents in [
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
           project_id INT NOT NULL,
           FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id));",
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
           project_id INT NOT NULL,
           FOREIGN KEY (project_id, organization_id) REFERENCES projects (id, organization_id));",
        // An optional reference is checked whenever it is present.
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL, project_id INT,
           FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id));",
        // A wider key pairing the tenant keys checks every row the narrower one checks.
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
           project_id INT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
           FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id));",
        // A check keeping the tenant key set whenever the narrower key is.
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT,
           project_id INT REFERENCES projects (id),
           CHECK ((organization_id IS NULL) = (project_id IS NULL)),
           FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id));",
    ] {
        assert_eq!(
            objects(&format!("{PROJECTS} {documents}")),
            Vec::<String>::new(),
            "{documents}"
        );
    }
}

#[test]
fn a_tenant_key_paired_with_another_column_is_reported() {
    for documents in [
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
           project_id INT NOT NULL,
           FOREIGN KEY (project_id, organization_id) REFERENCES projects (organization_id, id));",
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
           other_organization_id INT NOT NULL, project_id INT NOT NULL,
           FOREIGN KEY (other_organization_id, project_id) REFERENCES projects (organization_id, id));",
        // A wider key that a NULL tenant key lets a row escape does not cover the narrower one.
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT,
           project_id INT NOT NULL REFERENCES projects (id),
           FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id));",
        // A wider key PostgreSQL never checked the existing rows against covers none of them.
        "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
           project_id INT NOT NULL REFERENCES projects (id));
         ALTER TABLE documents ADD FOREIGN KEY (organization_id, project_id)
           REFERENCES projects (organization_id, id) NOT VALID;",
    ] {
        assert_eq!(
            objects(&format!("{PROJECTS} {documents}")).len(),
            1,
            "{documents}"
        );
    }
}

#[test]
fn the_resolution_names_the_composite_key_and_whether_it_exists() {
    let documents = "CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
        project_id INT NOT NULL REFERENCES projects (id));";
    let [(_, keyed)] = reported(&constrainer(), &format!("{PROJECTS} {documents}"))
        .try_into()
        .expect("one finding");
    assert!(
        keyed.starts_with(
            "Make the key reference projects (organization_id, id) from (organization_id, project_id) of 'documents'"
        ),
        "{keyed}"
    );
    for projects in [
        "CREATE TABLE projects (id INT PRIMARY KEY, organization_id INT NOT NULL);",
        "CREATE TABLE projects (id INT PRIMARY KEY, organization_id INT NOT NULL,
           UNIQUE (organization_id, id) DEFERRABLE);",
        "CREATE TABLE projects (id INT PRIMARY KEY, organization_id INT NOT NULL,
           UNIQUE (organization_id, id) DEFERRABLE INITIALLY DEFERRED);",
    ] {
        let [(_, unkeyed)] = reported(&constrainer(), &format!("{projects} {documents}"))
            .try_into()
            .expect("one finding");
        assert!(
            unkeyed.starts_with(
                "Add UNIQUE (organization_id, id) to 'projects', which a composite reference requires"
            ),
            "{unkeyed}"
        );
    }
    let [(_, swapped)] = reported(
        &constrainer(),
        &format!(
            "{PROJECTS} CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
               project_id INT NOT NULL,
               FOREIGN KEY (project_id, organization_id) REFERENCES projects (organization_id, id));"
        ),
    )
    .try_into()
    .expect("one finding");
    assert!(
        swapped.starts_with(
            "Make the key reference projects (organization_id, id) from (organization_id, project_id) of 'documents'"
        ),
        "{swapped}"
    );
}

#[test]
fn tables_without_a_declared_tenant_key_are_never_endpoints() {
    assert_eq!(
        objects(&format!(
            "{PROJECTS} CREATE TABLE users (id INT PRIMARY KEY);
             CREATE TABLE documents (id INT PRIMARY KEY, organization_id INT NOT NULL,
               author_id INT NOT NULL REFERENCES users (id));
             CREATE TABLE notes (id INT PRIMARY KEY, organization_id INT NOT NULL,
               project_id INT NOT NULL REFERENCES projects (id));"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn tenant_keys_of_any_name_are_paired_by_stored_names() {
    let sql = |key: &str| {
        format!(
            r#"{PROJECTS} CREATE SCHEMA billing;
               CREATE TABLE billing."Invoices" (id INT PRIMARY KEY, "Org" INT NOT NULL,
                 project_id INT NOT NULL, FOREIGN KEY {key});"#
        )
    };
    assert_eq!(
        objects(&sql(
            r#"("Org", project_id) REFERENCES projects (organization_id, id)"#
        )),
        Vec::<String>::new()
    );
    assert_eq!(
        objects(&sql("(project_id) REFERENCES projects (id)")),
        ["Invoices.Invoices_project_id_fkey"]
    );
}

#[test]
fn a_key_into_the_tenant_table_itself_pairs_the_tenant_with_its_identifier() {
    let sql = |column: &str| {
        format!(
            "CREATE TABLE organizations (id INT PRIMARY KEY);
             CREATE TABLE projects (id INT PRIMARY KEY, organization_id INT NOT NULL,
               publisher_id INT NOT NULL, FOREIGN KEY ({column}) REFERENCES organizations (id));"
        )
    };
    assert_eq!(objects(&sql("organization_id")), Vec::<String>::new());
    assert_eq!(objects(&sql("publisher_id")).len(), 1);
}

const RESOURCES: &str = "CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
      UNIQUE (organization_id, id));";

const PARENTS: &str = "CREATE TABLE parents (id INT PRIMARY KEY, organization_id INT NOT NULL,
      kind INT NOT NULL, UNIQUE (id, kind),
      FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id));";

#[test]
fn a_key_between_rows_pinned_to_one_row_of_a_shared_root_is_clean() {
    for children in [
        "CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id),
           organization_id INT NOT NULL,
           FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id));",
        "CREATE TABLE children (id INT PRIMARY KEY, organization_id INT NOT NULL, kind INT NOT NULL,
           FOREIGN KEY (id, kind) REFERENCES parents (id, kind),
           FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id));",
        "CREATE TABLE children (id INT PRIMARY KEY, organization_id INT NOT NULL,
           parent_id INT NOT NULL REFERENCES parents (id),
           FOREIGN KEY (organization_id, parent_id) REFERENCES resources (organization_id, id));",
        // MATCH FULL checks a row whose tenant key is NULL and whose identifier is not.
        "CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id), organization_id INT,
           FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id) MATCH FULL);",
    ] {
        assert_eq!(
            objects(&format!("{RESOURCES} {PARENTS} {children}")),
            Vec::<String>::new(),
            "{children}"
        );
    }
}

#[test]
fn a_shared_root_that_does_not_pin_both_rows_to_one_tenant_is_reported() {
    let extension = "CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id),
        organization_id INT NOT NULL,
        FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id));";
    for sql in [
        format!(
            "{RESOURCES} {PARENTS} CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id),
               organization_id INT NOT NULL);"
        ),
        format!(
            "{RESOURCES} {PARENTS} CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id),
               organization_id INT NOT NULL,
               FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id) NOT ENFORCED);"
        ),
        // Without a key on the identifier alone, one identifier names a row of each tenant.
        format!(
            "CREATE TABLE resources (id INT, organization_id INT NOT NULL,
               PRIMARY KEY (organization_id, id)); {PARENTS} {extension}"
        ),
        format!(
            "CREATE TABLE resources (id INT PRIMARY KEY DEFERRABLE, organization_id INT NOT NULL,
               UNIQUE (organization_id, id)); {PARENTS} {extension}"
        ),
        format!(
            "CREATE TABLE resources (id INT UNIQUE DEFERRABLE INITIALLY DEFERRED,
               organization_id INT NOT NULL, PRIMARY KEY (organization_id, id));
             {PARENTS} {extension}"
        ),
        // MATCH SIMPLE skips a row whose tenant key is NULL.
        format!(
            "{RESOURCES} {PARENTS} CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id),
               organization_id INT,
               FOREIGN KEY (organization_id, id) REFERENCES resources (organization_id, id));"
        ),
        // A column other than the tenant key is bound to the tenant of the root.
        format!(
            "{RESOURCES} {PARENTS} CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id),
               organization_id INT NOT NULL, owner_id INT NOT NULL,
               FOREIGN KEY (owner_id, id) REFERENCES resources (organization_id, id));"
        ),
        // A binding PostgreSQL never checked the existing rows against pins none of them.
        format!(
            "{RESOURCES} {PARENTS} CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id),
               organization_id INT NOT NULL);
             ALTER TABLE children ADD FOREIGN KEY (organization_id, id)
               REFERENCES resources (organization_id, id) NOT VALID;"
        ),
        format!(
            "{RESOURCES} CREATE TABLE parents (id INT PRIMARY KEY, organization_id INT NOT NULL);
             ALTER TABLE parents ADD FOREIGN KEY (organization_id, id)
               REFERENCES resources (organization_id, id) NOT VALID;
             {extension}"
        ),
        // Each table is pinned to a row of another root.
        format!(
            "{RESOURCES} CREATE TABLE ownables (id INT PRIMARY KEY, organization_id INT NOT NULL,
               UNIQUE (organization_id, id));
             CREATE TABLE parents (id INT PRIMARY KEY, organization_id INT NOT NULL,
               FOREIGN KEY (organization_id, id) REFERENCES ownables (organization_id, id));
             {extension}"
        ),
    ] {
        assert!(
            objects(&sql).contains(&"children.children_id_fkey".to_owned()),
            "{sql}"
        );
    }
}

#[test]
fn an_allowance_excuses_only_its_own_key() {
    let sql = "CREATE TABLE apps (id INT PRIMARY KEY, organization_id INT NOT NULL,
          UNIQUE (organization_id, id));
        CREATE TABLE app_installations (id INT PRIMARY KEY, organization_id INT NOT NULL,
          app_id INT NOT NULL REFERENCES apps (id),
          parent_id INT REFERENCES app_installations (id),
          UNIQUE (organization_id, id));
        CREATE TABLE projects (id INT PRIMARY KEY, organization_id INT NOT NULL,
          app_id INT NOT NULL REFERENCES apps (id));";
    let mut constrainer = constrainer();
    constrainer.allow_foreign_key(
        "tenant_local_reference",
        TargetName::new("app_installations", false),
        "app_installations_app_id_fkey",
    );
    let mut remaining: Vec<String> = reported(&constrainer, sql)
        .into_iter()
        .map(|(object, _)| object)
        .collect();
    remaining.sort();
    assert_eq!(
        remaining,
        [
            "app_installations.app_installations_parent_id_fkey",
            "projects.projects_app_id_fkey",
        ]
    );
}

#[test]
fn the_rule_is_inactive_without_tenant_keys() {
    let constrainer: GenericConstrainer<ParserDB> = TenantLocalReference::default().into();
    assert_eq!(
        inactive_declarations(&constrainer),
        [("tenant_local_reference", Declaration::TenantKeys)]
    );
}

const NAMESPACE: [&str; 2] = ["organization_namespace_id", "organization_id"];

/// A constrainer whose organizations are told apart by their namespace and
/// local identifier together, while `labels` keeps a single-column tenant key.
fn namespaced() -> GenericConstrainer<ParserDB> {
    let mut constrainer: GenericConstrainer<ParserDB> = TenantLocalReference::default().into();
    constrainer.set_deployment(
        Deployment::default()
            .with_tenant_key("public", "organizations", ["namespace_id", "id"])
            .with_tenant_key("public", "projects", NAMESPACE)
            .with_tenant_key("public", "documents", NAMESPACE)
            .with_tenant_key("public", "resources", NAMESPACE)
            .with_tenant_key("public", "parents", NAMESPACE)
            .with_tenant_key("public", "children", NAMESPACE)
            .with_tenant_key("public", "labels", ["organization_id"]),
    );
    constrainer
}

const NAMESPACED_PROJECTS: &str = "CREATE TABLE organizations (namespace_id INT NOT NULL,
      id INT NOT NULL, PRIMARY KEY (namespace_id, id));
    CREATE TABLE projects (id INT PRIMARY KEY, organization_namespace_id INT NOT NULL,
      organization_id INT NOT NULL, UNIQUE (organization_id, id),
      UNIQUE (organization_namespace_id, id),
      UNIQUE (organization_namespace_id, organization_id, id));";

/// A `documents` table with both tenant key columns and a `project_id`,
/// constrained by `key`.
fn namespaced_documents(key: &str) -> String {
    format!(
        "{NAMESPACED_PROJECTS} CREATE TABLE documents (id INT PRIMARY KEY,
           organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
           project_id INT NOT NULL, FOREIGN KEY {key});"
    )
}

#[test]
fn a_key_omitting_a_column_of_a_composite_tenant_key_is_reported() {
    for key in [
        "(organization_id, project_id) REFERENCES projects (organization_id, id)",
        "(organization_namespace_id, project_id) REFERENCES projects (organization_namespace_id, id)",
        "(organization_namespace_id, organization_id, project_id)
           REFERENCES projects (organization_id, organization_namespace_id, id)",
        "(organization_id, organization_namespace_id) REFERENCES organizations (namespace_id, id)",
    ] {
        assert_eq!(
            reported(&namespaced(), &namespaced_documents(key)).len(),
            1,
            "{key}"
        );
    }
    let [(_, resolution)] = reported(
        &namespaced(),
        &namespaced_documents(
            "(organization_id, project_id) REFERENCES projects (organization_id, id)",
        ),
    )
    .try_into()
    .expect("one finding");
    assert!(
        resolution.starts_with(
            "Make the key reference projects (organization_namespace_id, organization_id, id) \
             from (organization_namespace_id, organization_id, project_id) of 'documents'"
        ),
        "{resolution}"
    );
}

#[test]
fn a_key_pairing_every_column_of_a_composite_tenant_key_is_clean() {
    for key in [
        "(organization_namespace_id, organization_id, project_id)
           REFERENCES projects (organization_namespace_id, organization_id, id)",
        "(project_id, organization_id, organization_namespace_id)
           REFERENCES projects (id, organization_id, organization_namespace_id)",
        "(organization_namespace_id, organization_id) REFERENCES organizations (namespace_id, id)",
    ] {
        assert_eq!(
            reported(&namespaced(), &namespaced_documents(key)),
            Vec::<(String, String)>::new(),
            "{key}"
        );
    }
}

#[test]
fn tenant_keys_of_different_lengths_are_never_paired() {
    let [(_, resolution)] = reported(
        &namespaced(),
        &format!(
            "{NAMESPACED_PROJECTS} CREATE TABLE labels (id INT PRIMARY KEY,
               organization_id INT NOT NULL, project_id INT NOT NULL,
               FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id));"
        ),
    )
    .try_into()
    .expect("one finding");
    assert!(
        resolution.starts_with(
            "Declare the tenant keys of 'labels' and 'projects' with corresponding columns"
        ),
        "{resolution}"
    );
}

#[test]
fn a_shared_root_pins_rows_to_one_tenant_only_through_every_tenant_key_column() {
    let root = "CREATE TABLE resources (id INT PRIMARY KEY, organization_namespace_id INT NOT NULL,
          organization_id INT NOT NULL,
          UNIQUE (organization_namespace_id, organization_id, id), UNIQUE (organization_id, id));
        CREATE TABLE parents (id INT PRIMARY KEY, organization_namespace_id INT NOT NULL,
          organization_id INT NOT NULL,
          FOREIGN KEY (organization_namespace_id, organization_id, id)
            REFERENCES resources (organization_namespace_id, organization_id, id));";
    let children = |key: &str| {
        format!(
            "{root} CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id),
               organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
               FOREIGN KEY {key});"
        )
    };
    assert_eq!(
        reported(
            &namespaced(),
            &children(
                "(organization_namespace_id, organization_id, id)
                   REFERENCES resources (organization_namespace_id, organization_id, id)"
            )
        ),
        Vec::<(String, String)>::new()
    );
    let crossed = reported(
        &namespaced(),
        &children("(organization_id, id) REFERENCES resources (organization_id, id)"),
    );
    assert!(
        crossed
            .iter()
            .any(|(object, _)| object == "children.children_id_fkey"),
        "{crossed:?}"
    );
}

const NAMESPACED_RESOURCES: &str = "CREATE TABLE resources (namespace_id INT, id INT,
      organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
      PRIMARY KEY (namespace_id, id),
      UNIQUE (organization_namespace_id, organization_id, namespace_id, id),
      UNIQUE (organization_namespace_id, organization_id, id));
    CREATE TABLE parents (namespace_id INT, id INT, PRIMARY KEY (namespace_id, id),
      organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
      model_namespace_id INT NOT NULL, model_id INT NOT NULL,
      UNIQUE (namespace_id, id, model_namespace_id, model_id),
      FOREIGN KEY (organization_namespace_id, organization_id, namespace_id, id)
        REFERENCES resources (organization_namespace_id, organization_id, namespace_id, id));";

/// A `children` table pinned to `resources` by `pin` and referencing
/// `parents` by `key`.
fn namespaced_children(pin: &str, key: &str) -> String {
    format!(
        "{NAMESPACED_RESOURCES} CREATE TABLE children (namespace_id INT, id INT,
           PRIMARY KEY (namespace_id, id),
           organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
           parent_namespace_id INT NOT NULL, parent_id INT NOT NULL,
           model_namespace_id INT NOT NULL, model_id INT NOT NULL,
           FOREIGN KEY {pin}, FOREIGN KEY {key});"
    )
}

#[test]
fn a_key_between_rows_pinned_to_one_row_of_a_root_keyed_by_two_columns_is_clean() {
    let own = "(organization_namespace_id, organization_id, namespace_id, id)
        REFERENCES resources (organization_namespace_id, organization_id, namespace_id, id)";
    let parent = "(organization_namespace_id, organization_id, parent_namespace_id, parent_id)
        REFERENCES resources (organization_namespace_id, organization_id, namespace_id, id)";
    for (pin, key) in [
        (
            own,
            "(namespace_id, id) REFERENCES parents (namespace_id, id)",
        ),
        (
            own,
            "(id, namespace_id) REFERENCES parents (id, namespace_id)",
        ),
        (
            own,
            "(namespace_id, id, model_namespace_id, model_id)
               REFERENCES parents (namespace_id, id, model_namespace_id, model_id)",
        ),
        (
            parent,
            "(parent_namespace_id, parent_id) REFERENCES parents (namespace_id, id)",
        ),
    ] {
        assert_eq!(
            reported(&namespaced(), &namespaced_children(pin, key)),
            Vec::<(String, String)>::new(),
            "{pin} {key}"
        );
    }
}

#[test]
fn a_root_keyed_by_two_columns_pins_rows_to_one_tenant_only_through_its_whole_key() {
    let key = "(namespace_id, id) REFERENCES parents (namespace_id, id)";
    for pin in [
        // The identifier alone names a row of each namespace.
        "(organization_namespace_id, organization_id, id)
           REFERENCES resources (organization_namespace_id, organization_id, id)",
        // Each column of the key is bound to the other column of the root.
        "(organization_namespace_id, organization_id, id, namespace_id)
           REFERENCES resources (organization_namespace_id, organization_id, namespace_id, id)",
    ] {
        assert_eq!(
            reported(&namespaced(), &namespaced_children(pin, key))
                .into_iter()
                .map(|(object, _)| object)
                .collect::<Vec<_>>(),
            ["children.children_namespace_id_id_fkey"],
            "{pin}"
        );
    }
}

const SAME_ROW_RESOURCES: &str = "CREATE TABLE resources (namespace_id INT NOT NULL,
      id INT NOT NULL, organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
      parent_namespace_id INT, parent_id INT, code INT NOT NULL,
      PRIMARY KEY (namespace_id, id), UNIQUE (code),
      UNIQUE (organization_namespace_id, organization_id, namespace_id, id),
      UNIQUE (organization_namespace_id, organization_id, code),
      UNIQUE (organization_namespace_id, organization_id, id),
      UNIQUE (organization_id, namespace_id, id),
      UNIQUE (namespace_id, id, parent_namespace_id, parent_id),
      UNIQUE (code, parent_namespace_id, parent_id));";

const NOT_NULL: &str = "organization_id INT NOT NULL, code INT NOT NULL";

const TO_PARENT: &str = "CONSTRAINT to_parent
    FOREIGN KEY (namespace_id, id, project_namespace_id, project_id)
    REFERENCES resources (namespace_id, id, parent_namespace_id, parent_id)";

const PIN: &str = "FOREIGN KEY (organization_namespace_id, organization_id, namespace_id, id)
    REFERENCES resources (organization_namespace_id, organization_id, namespace_id, id)";

/// A `children` table keyed like `resources`, with `columns` beside the
/// columns every case shares, and constrained by `keys`.
fn same_row_children(columns: &str, keys: &str) -> String {
    format!(
        "{SAME_ROW_RESOURCES} CREATE TABLE children (namespace_id INT NOT NULL, id INT NOT NULL,
           PRIMARY KEY (namespace_id, id), organization_namespace_id INT NOT NULL,
           project_namespace_id INT NOT NULL, project_id INT NOT NULL, {columns}, {keys});"
    )
}

#[test]
fn a_key_into_the_row_another_key_pins_to_the_tenant_is_clean() {
    for (columns, keys) in [
        (NOT_NULL, format!("{TO_PARENT}, {PIN}")),
        (
            NOT_NULL,
            "CONSTRAINT to_parent FOREIGN KEY (project_id, id, namespace_id, project_namespace_id)
               REFERENCES resources (parent_id, id, namespace_id, parent_namespace_id),
             FOREIGN KEY (namespace_id, organization_id, id, organization_namespace_id)
               REFERENCES resources (namespace_id, organization_id, id, organization_namespace_id)"
                .to_owned(),
        ),
        // Any unique key that is not deferrable names one row.
        (
            NOT_NULL,
            "CONSTRAINT to_parent FOREIGN KEY (code, project_namespace_id, project_id)
               REFERENCES resources (code, parent_namespace_id, parent_id),
             FOREIGN KEY (organization_namespace_id, organization_id, code)
               REFERENCES resources (organization_namespace_id, organization_id, code)"
                .to_owned(),
        ),
        // A row with a NULL in the shared column references no row through either key.
        (
            "organization_id INT NOT NULL, code INT",
            "CONSTRAINT to_parent FOREIGN KEY (code, project_namespace_id, project_id)
               REFERENCES resources (code, parent_namespace_id, parent_id),
             FOREIGN KEY (organization_namespace_id, organization_id, code)
               REFERENCES resources (organization_namespace_id, organization_id, code)"
                .to_owned(),
        ),
        // MATCH FULL checks a row whose tenant key is NULL.
        (
            "organization_id INT, code INT NOT NULL",
            format!("{TO_PARENT}, {PIN} MATCH FULL"),
        ),
        (
            "organization_id INT CHECK (organization_id IS NOT NULL), code INT NOT NULL",
            format!("{TO_PARENT}, {PIN}"),
        ),
    ] {
        assert_eq!(
            reported(&namespaced(), &same_row_children(columns, &keys)),
            Vec::<(String, String)>::new(),
            "{columns} {keys}"
        );
    }
}

#[test]
fn a_key_into_a_row_no_other_key_pins_to_the_tenant_is_reported() {
    let pinned_by =
        |key: &str| same_row_children(NOT_NULL, &format!("{TO_PARENT}, FOREIGN KEY {key}"));
    for sql in [
        same_row_children(NOT_NULL, TO_PARENT),
        format!(
            "CREATE TABLE ownables (namespace_id INT, id INT, PRIMARY KEY (namespace_id, id),
               organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
               UNIQUE (organization_namespace_id, organization_id, namespace_id, id));
             {}",
            pinned_by(
                "(organization_namespace_id, organization_id, namespace_id, id)
                   REFERENCES ownables (organization_namespace_id, organization_id, namespace_id, id)"
            )
        ),
        // The other key pins the row of the project.
        pinned_by(
            "(organization_namespace_id, organization_id, project_namespace_id, project_id)
               REFERENCES resources (organization_namespace_id, organization_id, namespace_id, id)",
        ),
        // The identifier alone names a row of each namespace.
        pinned_by(
            "(organization_namespace_id, organization_id, id)
               REFERENCES resources (organization_namespace_id, organization_id, id)",
        ),
        pinned_by(
            "(organization_id, namespace_id, id) REFERENCES resources (organization_id, namespace_id, id)",
        ),
        pinned_by(
            "(organization_id, organization_namespace_id, namespace_id, id)
               REFERENCES resources (organization_namespace_id, organization_id, namespace_id, id)",
        ),
        // MATCH SIMPLE skips a row whose tenant key is NULL.
        same_row_children("organization_id INT, code INT NOT NULL", &format!("{TO_PARENT}, {PIN}")),
        same_row_children(NOT_NULL, &format!("{TO_PARENT}, {PIN} NOT ENFORCED")),
        format!(
            "{} ALTER TABLE children ADD {PIN} NOT VALID;",
            same_row_children(NOT_NULL, TO_PARENT)
        ),
        // A deferrable key may hold two rows with one identifier until its check runs.
        same_row_children(NOT_NULL, &format!("{TO_PARENT}, {PIN}")).replacen(
            "PRIMARY KEY (namespace_id, id),",
            "PRIMARY KEY (namespace_id, id) DEFERRABLE,",
            1,
        ),
    ] {
        let objects: Vec<String> = reported(&namespaced(), &sql)
            .into_iter()
            .map(|(object, _)| object)
            .collect();
        assert!(objects.contains(&"children.to_parent".to_owned()), "{sql}\n{objects:?}");
    }
}

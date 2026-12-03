//! Columns copied from a parent through a key wider than its primary key,
//! observed through the public constrainer API.

use crate::rule_findings::findings;
use sqlippy::prelude::*;

const ACCOUNTS: &str = "CREATE TABLE tenants (id INT PRIMARY KEY);
    CREATE TABLE accounts (id INT PRIMARY KEY, label TEXT NOT NULL CHECK (label IN ('a', 'b')),
      tenant_id INT NOT NULL REFERENCES tenants (id), email TEXT UNIQUE,
      UNIQUE (id, label), UNIQUE (id, tenant_id));";

fn reported(notes: &str) -> Vec<String> {
    let constrainer: GenericConstrainer<ParserDB> = CopiedColumnThroughSuperkey::default().into();
    findings(
        &constrainer,
        "copied_column_through_superkey",
        &format!("{ACCOUNTS} {notes}"),
    )
    .into_iter()
    .map(|(_, _, message)| message)
    .collect()
}

#[test]
fn a_cascaded_copy_the_host_keys_on_nowhere_is_reported() {
    for notes in [
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);",
        // Column order in the key does not hide the copy.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           FOREIGN KEY (label, account_id) REFERENCES accounts (label, id) ON UPDATE CASCADE);",
        // A check repeating the parent's own check on the column adds nothing.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL,
           label TEXT NOT NULL CHECK (label IN ('a', 'b')),
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);",
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL,
           label TEXT NOT NULL CHECK (label = 'a') NOT ENFORCED,
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);",
        // An index the copy does not lead serves no lookup on it.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);
         CREATE INDEX notes_account_label ON notes (account_id, label);",
        // A unique index without the copy is no key on it.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);
         CREATE UNIQUE INDEX notes_account ON notes (account_id, id);",
    ] {
        let messages = reported(notes);
        assert_eq!(messages.len(), 1, "{notes}");
        assert!(messages[0].contains("'label'"), "{}", messages[0]);
    }
}

#[test]
fn a_check_repeating_a_qualified_or_quoted_parent_check_is_reported() {
    let messages = reported(
        r#"CREATE TABLE kinds (id INT PRIMARY KEY, "Kind" TEXT NOT NULL,
             code TEXT NOT NULL CHECK (code <> ''), CHECK (kinds."Kind" IN ('a', 'b')),
             CHECK ("Kind" <> code), UNIQUE (id, "Kind"));
           CREATE TABLE notes (id INT PRIMARY KEY, kind_id INT NOT NULL,
             "Kind" TEXT NOT NULL CHECK ("Kind" IN ('a', 'b')),
             FOREIGN KEY (kind_id, "Kind") REFERENCES kinds (id, "Kind") ON UPDATE CASCADE);"#,
    );
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(messages[0].contains("'Kind'"), "{}", messages[0]);
}

#[test]
fn a_copy_the_host_also_keys_on_passes() {
    for notes in [
        // Another foreign key: the tenant-consistency shape.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL,
           tenant_id INT NOT NULL REFERENCES tenants (id),
           FOREIGN KEY (account_id, tenant_id) REFERENCES accounts (id, tenant_id) ON UPDATE CASCADE);",
        // The host's primary key.
        "CREATE TABLE notes (account_id INT NOT NULL, tenant_id INT NOT NULL, n INT,
           PRIMARY KEY (tenant_id, n),
           FOREIGN KEY (account_id, tenant_id) REFERENCES accounts (id, tenant_id) ON UPDATE CASCADE);",
        // A unique key of the host.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           UNIQUE (label, id),
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);",
        // A unique index of the host.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);
         CREATE UNIQUE INDEX notes_id_label ON notes (id, label);",
        // An index leading with the column.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);
         CREATE INDEX notes_label ON notes (label);",
        // A check stricter than the parent's limits which parents may be referenced.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL,
           label TEXT NOT NULL CHECK (label = 'a'),
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);",
        // A check relating the copy to another column of the host.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           body TEXT NOT NULL, CHECK (body <> label),
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label) ON UPDATE CASCADE);",
    ] {
        assert_eq!(reported(notes), Vec::<String>::new(), "{notes}");
    }
}

#[test]
fn a_reference_without_a_cascaded_superkey_passes() {
    for notes in [
        // Without ON UPDATE CASCADE the copy cannot follow the parent.
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL, label TEXT NOT NULL,
           FOREIGN KEY (account_id, label) REFERENCES accounts (id, label));",
        "CREATE TABLE notes (id INT PRIMARY KEY, account_id INT NOT NULL REFERENCES accounts (id) ON UPDATE CASCADE);",
        // A unique key not containing the primary key is no superkey.
        "CREATE TABLE notes (id INT PRIMARY KEY, email TEXT REFERENCES accounts (email) ON UPDATE CASCADE);",
    ] {
        assert_eq!(reported(notes), Vec::<String>::new(), "{notes}");
    }
}

const ITEMS: &str = "CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
      archived BOOLEAN NOT NULL, UNIQUE (id, organization_id, archived));
    CREATE TABLE items (id INT PRIMARY KEY, resource_id INT NOT NULL,
      organization_id INT NOT NULL, archived BOOLEAN NOT NULL,
      FOREIGN KEY (resource_id, organization_id, archived)
        REFERENCES resources (id, organization_id, archived) ON UPDATE CASCADE);";

#[test]
fn copies_read_by_a_policy_of_their_secured_host_pass() {
    for policies in [
        "ALTER TABLE items ENABLE ROW LEVEL SECURITY; ALTER TABLE items FORCE ROW LEVEL SECURITY;
         CREATE POLICY p ON items FOR SELECT USING (NOT archived AND organization_id = 7);",
        "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
         CREATE POLICY p ON items AS RESTRICTIVE FOR UPDATE
           USING (items.organization_id = 7) WITH CHECK (NOT items.archived);",
        "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
         CREATE POLICY p ON items FOR INSERT WITH CHECK (organization_id = 7 AND archived IS FALSE);",
        // Each copy may be read by a different policy.
        "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
         CREATE POLICY p ON items FOR DELETE USING (organization_id = 7);
         CREATE POLICY q ON items FOR ALL USING (true) WITH CHECK (NOT archived);",
        // A sublink correlated to the checked row, qualified or not.
        "CREATE TABLE memberships (organization_id INT NOT NULL, member TEXT NOT NULL);
         ALTER TABLE items ENABLE ROW LEVEL SECURITY;
         CREATE POLICY p ON items USING (EXISTS (SELECT 1 FROM memberships
           WHERE memberships.organization_id = items.organization_id AND NOT archived
             AND member = current_user));",
    ] {
        assert_eq!(
            reported(&format!("{ITEMS} {policies}")),
            Vec::<String>::new(),
            "{policies}"
        );
    }
}

#[test]
fn copies_no_policy_of_their_secured_host_reads_are_reported() {
    let cases: [(&str, &[&str], &[&str]); 5] = [
        (
            "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
             CREATE POLICY p ON items USING (NOT archived);",
            &["'organization_id'"],
            &["'archived'"],
        ),
        // Policies of a table without row-level security filter nothing.
        (
            "CREATE POLICY p ON items USING (NOT archived AND organization_id = 7);",
            &["'organization_id'", "'archived'"],
            &[],
        ),
        (
            "ALTER TABLE items ENABLE ROW LEVEL SECURITY;
             ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
             CREATE POLICY p ON resources USING (NOT archived AND organization_id = 7);",
            &["'organization_id'", "'archived'"],
            &[],
        ),
        // The sublink's own relation binds the unqualified names.
        (
            "CREATE TABLE archives (organization_id INT NOT NULL, archived BOOLEAN NOT NULL);
             ALTER TABLE items ENABLE ROW LEVEL SECURITY;
             CREATE POLICY p ON items USING (EXISTS (SELECT 1 FROM archives
               WHERE archived AND organization_id = 7 AND items.id > 0));",
            &["'organization_id'", "'archived'"],
            &[],
        ),
        (
            r#"ALTER TABLE items ENABLE ROW LEVEL SECURITY;
             CREATE POLICY "archived" ON items
               USING (id > 0 /* archived, organization_id */
                 AND current_setting('app.organization_id') <> 'archived');"#,
            &["'organization_id'", "'archived'"],
            &[],
        ),
    ];
    for (policies, copies, read) in cases {
        let messages = reported(&format!("{ITEMS} {policies}"));
        assert_eq!(messages.len(), 1, "{policies}: {messages:?}");
        for copy in copies {
            assert!(messages[0].contains(copy), "{policies}: {}", messages[0]);
        }
        for copy in read {
            assert!(!messages[0].contains(copy), "{policies}: {}", messages[0]);
        }
    }
}

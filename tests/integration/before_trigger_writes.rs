//! Row-level `BEFORE INSERT` triggers writing other tables.

use crate::common::{GUARDED_SUBTYPE, edited};
use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

/// Messages of every finding for a trigger on `notes` running `body`.
fn findings(timing: &str, events: &str, body: &str) -> Vec<String> {
    diagnostics(&format!(
        "CREATE TABLE notes (id INT PRIMARY KEY);
         CREATE TABLE audit (note_id INT);
         CREATE FUNCTION audit_note(note INT) RETURNS void LANGUAGE sql AS $$ INSERT INTO audit VALUES (note) $$;
         CREATE FUNCTION purge_note(note INT) RETURNS void LANGUAGE plpgsql AS $$ BEGIN DELETE FROM audit WHERE note_id = note; END $$;
         CREATE FUNCTION move_note(note INT) RETURNS void LANGUAGE plpgsql AS $$ BEGIN UPDATE audit SET note_id = note; END $$;
         CREATE FUNCTION lock_note(note INT) RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1 FROM audit WHERE note_id = note FOR UPDATE; END $$;
         CREATE FUNCTION on_note() RETURNS trigger LANGUAGE plpgsql AS $$ {body} $$;
         CREATE TRIGGER on_note {timing} {events} ON notes FOR EACH ROW EXECUTE FUNCTION on_note();"
    ))
}

/// Messages of every finding for the schema `sql`.
fn diagnostics(sql: &str) -> Vec<String> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
    let constrainer: GenericConstrainer<ParserDB> = BeforeTriggerWritesOtherTable::default().into();
    constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => {
                assert_eq!(violation.rule().group, LintGroup::Suspicious);
                violation.to_string()
            }
            other => panic!("unexpected failure {other}"),
        })
        .collect()
}

const GUARD_TRIGGER: &str =
    "CREATE CONSTRAINT TRIGGER grantees_subtype_required AFTER INSERT OR UPDATE ON grantees
      DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind IN ('user', 'team'))
      EXECUTE FUNCTION check_grantee_subtype();";

const GRANTEE_WRITE: &str =
    "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind) ON CONFLICT (id, kind) DO NOTHING;";

const HANDLE: (&str, &str) = (
    "CHECK (kind = 'user'),",
    "CHECK (kind = 'user'),\n      handle TEXT,",
);

/// Messages of every finding for [`GUARDED_SUBTYPE`] without its deferred
/// constraint trigger, edited by `edits`, with `appended` after it.
fn unguarded(edits: &[(&str, &str)], appended: &str) -> Vec<String> {
    let schema = edited(GUARDED_SUBTYPE, &[(GUARD_TRIGGER, "")]);
    diagnostics(&format!("{}\n{appended}", edited(&schema, edits)))
}

/// Messages of every finding for [`GUARDED_SUBTYPE`] edited by `edits`,
/// with `users` also keyed on a column outside its foreign key, so an
/// insert skipped on that key leaves the `grantees` row unreferenced
/// unless the deferred check refuses it.
fn skippable(edits: &[(&str, &str)]) -> Vec<String> {
    let schema = edited(
        GUARDED_SUBTYPE,
        &[(
            HANDLE.0,
            "CHECK (kind = 'user'),\n      handle TEXT UNIQUE,",
        )],
    );
    diagnostics(&edited(&schema, edits))
}

#[test]
fn writes_reaching_another_table_are_reported() {
    for write in [
        "INSERT INTO audit VALUES (NEW.id);",
        "UPDATE audit SET note_id = NEW.id;",
        "DELETE FROM audit WHERE note_id = NEW.id;",
        "PERFORM audit_note(NEW.id);",
        "PERFORM purge_note(NEW.id);",
        "PERFORM move_note(NEW.id);",
        "MERGE INTO audit USING (SELECT NEW.id AS id) AS source ON audit.note_id = source.id WHEN NOT MATCHED THEN INSERT VALUES (source.id);",
        "IF NEW.id > 0 THEN INSERT INTO audit VALUES (NEW.id); END IF;",
    ] {
        let found = findings(
            "BEFORE",
            "INSERT OR UPDATE",
            &format!("BEGIN {write} RETURN NEW; END"),
        );
        assert_eq!(found.len(), 1, "{write}: {found:?}");
        assert!(found[0].contains("ON CONFLICT DO NOTHING"), "{found:?}");
    }
}

#[test]
fn routing_the_row_elsewhere_gets_its_own_message() {
    // A `CASE` without `ELSE` ends every other path with `case_not_found`.
    for body in [
        "BEGIN INSERT INTO audit VALUES (NEW.id); RETURN NULL; END",
        "BEGIN INSERT INTO audit VALUES (NEW.id); CASE WHEN NEW.id > 0 THEN RETURN NULL; END CASE; RETURN NEW; END",
    ] {
        let found = findings("BEFORE", "INSERT", body);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("writes the row to another table and returns NULL"),
            "{body}: {found:?}"
        );
    }
}

#[test]
fn after_update_and_same_table_triggers_and_skipping_without_a_write_are_not_reported() {
    for (timing, events, body) in [
        (
            "AFTER",
            "INSERT",
            "BEGIN INSERT INTO audit VALUES (NEW.id); RETURN NEW; END",
        ),
        (
            "BEFORE",
            "UPDATE",
            "BEGIN INSERT INTO audit VALUES (NEW.id); RETURN NEW; END",
        ),
        (
            "BEFORE",
            "INSERT",
            "BEGIN NEW.id := NEW.id + 1; RETURN NEW; END",
        ),
        (
            "BEFORE",
            "INSERT",
            "BEGIN UPDATE notes SET id = id WHERE id = NEW.id; RETURN NEW; END",
        ),
        ("BEFORE", "INSERT", "BEGIN RETURN NULL; END"),
        (
            "BEFORE",
            "INSERT",
            "BEGIN PERFORM lock_note(NEW.id); RETURN NEW; END",
        ),
    ] {
        assert!(
            findings(timing, events, body).is_empty(),
            "{timing} {events} {body}"
        );
    }
}

#[test]
fn a_trigger_function_in_another_language_is_not_read() {
    let found = diagnostics(
        "CREATE TABLE notes (id INT PRIMARY KEY);
         CREATE FUNCTION on_note() RETURNS trigger LANGUAGE c AS 'library', 'on_note';
         CREATE TRIGGER on_note BEFORE INSERT ON notes FOR EACH ROW EXECUTE FUNCTION on_note();",
    );
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn a_parent_write_a_deferred_check_refuses_when_stray_is_not_reported() {
    for edits in [
        &[][..],
        &[("ON CONFLICT (id, kind) DO NOTHING", "ON CONFLICT DO NOTHING")],
        &[(" ON CONFLICT (id, kind) DO NOTHING", "")],
        &[(
            "IF EXISTS (SELECT 1 FROM grantees grantee WHERE grantee.id = NEW.id AND grantee.kind = NEW.kind)
        AND NOT (CASE NEW.kind
          WHEN 'user' THEN EXISTS (SELECT 1 FROM users principal WHERE principal.id = NEW.id)
          WHEN 'team' THEN EXISTS (SELECT 1 FROM teams team WHERE team.id = NEW.id)
        END) THEN",
            "IF NOT EXISTS (SELECT FROM users principal WHERE principal.id = NEW.id AND principal.kind = 'user') THEN",
        ),
        ("WHEN (NEW.kind IN ('user', 'team'))", "WHEN (NEW.kind = 'user')")],
        &[(
            "IF EXISTS (SELECT 1 FROM grantees grantee WHERE grantee.id = NEW.id AND grantee.kind = NEW.kind)
        AND NOT (CASE NEW.kind
          WHEN 'user' THEN EXISTS (SELECT 1 FROM users principal WHERE principal.id = NEW.id)
          WHEN 'team' THEN EXISTS (SELECT 1 FROM teams team WHERE team.id = NEW.id)
        END) THEN",
            "IF NOT EXISTS (SELECT FROM users principal WHERE principal.id = NEW.id AND principal.kind = 'user') THEN",
        ),
        (
            "WHEN (NEW.kind IN ('user', 'team'))",
            "WHEN ((NEW.kind, NEW.kind) = ('user', 'user'))",
        )],
        &[(
            "CREATE TABLE users (\n      id UUID PRIMARY KEY,",
            "CREATE TABLE users (\n      name TEXT,\n      id UUID PRIMARY KEY,",
        ),
        (
            "EXECUTE FUNCTION check_grantee_subtype();",
            "EXECUTE FUNCTION check_grantee_subtype();
             CREATE FUNCTION name_user() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN NEW.name := 'unnamed'; RETURN NEW; END $$;
             CREATE TRIGGER users_name BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION name_user();",
        )],
        &[(
            "EXECUTE FUNCTION check_grantee_subtype();",
            "EXECUTE FUNCTION check_grantee_subtype();
             ALTER TABLE grantees ENABLE ROW LEVEL SECURITY;",
        )],
        &[(
            "grantee.id = NEW.id AND grantee.kind = NEW.kind",
            "(grantee.id, grantee.kind) = (NEW.id, NEW.kind)",
        )],
        &[(
            "WHERE principal.id = NEW.id)",
            "WHERE (principal.id, principal.kind) = (NEW.id, NEW.kind))",
        )],
    ] {
        let found = skippable(edits);
        assert_eq!(found, Vec::<String>::new(), "{edits:?}");
    }
}

#[test]
fn a_parent_write_no_check_refuses_when_stray_is_reported() {
    const GUARD: &str =
        "CREATE CONSTRAINT TRIGGER grantees_subtype_required AFTER INSERT OR UPDATE ON grantees
      DEFERRABLE INITIALLY DEFERRED";
    const CHECKED: &str =
        "WHEN 'user' THEN EXISTS (SELECT 1 FROM users principal WHERE principal.id = NEW.id)";
    const RAISED: &str = "RAISE EXCEPTION 'grantee % requires its % row', NEW.id, NEW.kind;";
    const APPENDED: &str = "EXECUTE FUNCTION check_grantee_subtype();";
    let append = |sql: &'static str| [(APPENDED, sql)];
    for edits in [
        &[(GUARD_TRIGGER, "")][..],
        &[("WHEN (NEW.kind IN ('user', 'team'))", "WHEN (NEW.kind = 'everyone')")],
        &[("DEFERRABLE INITIALLY DEFERRED", "DEFERRABLE INITIALLY IMMEDIATE")],
        &[(GUARD, "CREATE TRIGGER grantees_subtype_required AFTER INSERT OR UPDATE ON grantees")],
        &[("AFTER INSERT OR UPDATE ON grantees", "AFTER UPDATE ON grantees")],
        &append(
            "EXECUTE FUNCTION check_grantee_subtype();
             ALTER TABLE grantees DISABLE TRIGGER grantees_subtype_required;",
        ),
        &[("WHEN (NEW.kind IN ('user', 'team'))", "WHEN (NEW.kind IN ('team'))")],
        &[(
            "CREATE TABLE grantees (id UUID PRIMARY KEY,",
            "CREATE TABLE grantees (id UUID PRIMARY KEY DEFERRABLE,",
        )],
        &[(CHECKED, "WHEN 'user' THEN EXISTS (SELECT 1 FROM users principal)")],
        &[(CHECKED, "WHEN 'user' THEN EXISTS (SELECT 1 FROM users principal WHERE principal.id <> NEW.id)")],
        &[(CHECKED, "WHEN 'user' THEN EXISTS (SELECT 1 FROM teams principal WHERE principal.id = NEW.id)")],
        &[(CHECKED, "WHEN 'user' THEN EXISTS (SELECT count(*) FROM users principal WHERE principal.id = NEW.id)")],
        &[(CHECKED, "WHEN 'user' THEN EXISTS (SELECT 1 FROM users principal WHERE principal.id = NEW.id LIMIT 0)")],
        &[(CHECKED, "WHEN 'user' THEN EXISTS (SELECT 1 FROM (SELECT * FROM users) principal WHERE principal.id = NEW.id)")],
        &[(CHECKED, "WHEN 'user' THEN EXISTS (SELECT 1 FROM users principal (other_id, kind) WHERE principal.other_id = NEW.id)")],
        &[(CHECKED, "WHEN 'user' THEN TRUE")],
        &[(RAISED, "BEGIN RAISE EXCEPTION 'missing'; EXCEPTION WHEN OTHERS THEN NULL; END;")],
        &[(RAISED, "RAISE NOTICE 'missing';")],
        &[("END IF;\n      RETURN NULL;", "END IF;\n      DELETE FROM users WHERE id = NEW.id;\n      RETURN NULL;")],
        &[(
            "check_grantee_subtype() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER",
            "check_grantee_subtype() RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER",
        ),
        (APPENDED, "EXECUTE FUNCTION check_grantee_subtype();
             ALTER TABLE grantees ENABLE ROW LEVEL SECURITY;")],
        &[(
            "kind grantee_kind NOT NULL DEFAULT 'user' CHECK (kind = 'user')",
            "kind grantee_kind GENERATED ALWAYS AS ('user'::grantee_kind) STORED NOT NULL",
        )],
        &[(
            "kind grantee_kind NOT NULL DEFAULT 'user' CHECK (kind = 'user')",
            "kind grantee_kind DEFAULT 'user' CHECK (kind = 'user')",
        )],
        &[("VALUES (NEW.id, NEW.kind)", "VALUES (gen_random_uuid(), NEW.kind)")],
        &[("ON CONFLICT (id, kind) DO NOTHING;", "ON CONFLICT (id, kind) DO NOTHING; INSERT INTO teams VALUES (NEW.id);")],
        &append(
            "EXECUTE FUNCTION check_grantee_subtype();
             CREATE FUNCTION skip_user() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
             CREATE TRIGGER users_skip BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION skip_user();",
        ),
        &append(
            "EXECUTE FUNCTION check_grantee_subtype();
             CREATE FUNCTION rekind_user() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN NEW.kind := 'team'; RETURN NEW; END $$;
             CREATE TRIGGER users_rekind BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION rekind_user();",
        ),
    ] {
        let found = skippable(edits);
        assert_eq!(found.len(), 1, "{edits:?}: {found:?}");
        assert!(found[0].contains("ON CONFLICT DO NOTHING"), "{edits:?}: {found:?}");
    }
}

#[test]
fn a_parent_write_a_skipped_insert_leaves_referenced_is_not_reported() {
    for (edits, appended) in [
        (&[][..], ""),
        (
            &[(
                GRANTEE_WRITE,
                "INSERT INTO grantees VALUES (NEW.id, NEW.kind) ON CONFLICT DO NOTHING;",
            )][..],
            "",
        ),
        (
            &[(
                GRANTEE_WRITE,
                "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind);",
            )],
            "",
        ),
        (
            &[(
                GRANTEE_WRITE,
                "INSERT INTO grantees (id, kind) SELECT NEW.id, NEW.kind FROM teams team WHERE team.id = NEW.id ON CONFLICT DO NOTHING;",
            )],
            "",
        ),
        (
            &[(
                GRANTEE_WRITE,
                "INSERT INTO grantees (kind, id) SELECT NEW.kind AS kind, NEW.id AS id WHERE NEW.id IS NOT NULL;",
            )],
            "",
        ),
        (
            &[(
                "FOREIGN KEY (id, kind) REFERENCES grantees (id, kind)\n    );\n    CREATE TABLE teams",
                "FOREIGN KEY (id, kind) REFERENCES grantees (id, kind) DEFERRABLE INITIALLY DEFERRED\n    );\n    CREATE TABLE teams",
            )],
            "",
        ),
        (&[HANDLE], "ALTER TABLE users ADD UNIQUE (handle, id);"),
        (
            &[HANDLE],
            "CREATE UNIQUE INDEX users_handle ON users (id, handle) WHERE handle IS NOT NULL;",
        ),
        (
            &[HANDLE],
            "CREATE UNIQUE INDEX users_handle ON users (lower(handle), id);",
        ),
        (&[HANDLE], "CREATE INDEX users_handle ON users (handle);"),
    ] {
        assert_eq!(
            unguarded(edits, appended),
            Vec::<String>::new(),
            "{edits:?} {appended}"
        );
    }
}

#[test]
fn a_parent_write_of_a_subtype_keyed_like_connetto_teams_is_not_reported() {
    let found = diagnostics(
        "CREATE TABLE namespaces (id UUID PRIMARY KEY, reserved BOOLEAN NOT NULL DEFAULT false);
         CREATE TYPE grantee_kind AS ENUM ('user', 'team');
         CREATE TABLE grantees (
           namespace_id UUID NOT NULL REFERENCES namespaces (id),
           id UUID NOT NULL,
           kind grantee_kind NOT NULL,
           PRIMARY KEY (namespace_id, id),
           UNIQUE (namespace_id, id, kind)
         );
         CREATE TABLE teams (
           namespace_id UUID NOT NULL,
           id UUID NOT NULL,
           kind grantee_kind NOT NULL DEFAULT 'team' CHECK (kind = 'team'),
           organization_namespace_id UUID NOT NULL,
           organization_id UUID NOT NULL,
           PRIMARY KEY (namespace_id, id),
           UNIQUE (organization_namespace_id, organization_id, namespace_id, id),
           FOREIGN KEY (namespace_id, id, kind) REFERENCES grantees (namespace_id, id, kind) NOT DEFERRABLE
         );
         CREATE FUNCTION insert_grantee() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
         BEGIN
           INSERT INTO public.grantees (namespace_id, id, kind)
             SELECT NEW.namespace_id, NEW.id, NEW.kind FROM public.namespaces namespace
             WHERE namespace.id = NEW.namespace_id AND NOT namespace.reserved
             ON CONFLICT DO NOTHING;
           RETURN NEW;
         END $$;
         CREATE TRIGGER teams_grantee BEFORE INSERT ON teams FOR EACH ROW EXECUTE FUNCTION insert_grantee();",
    );
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn a_parent_write_a_skip_may_leave_unreferenced_is_reported() {
    const KIND: &str = "kind grantee_kind NOT NULL DEFAULT 'user' CHECK (kind = 'user')";
    const WRITING: &str = "CREATE FUNCTION claim_team(team UUID) RETURNS boolean LANGUAGE sql AS $$
         INSERT INTO teams (id) VALUES (team) RETURNING true $$;";
    for (edits, appended) in [
        (&[HANDLE][..], "ALTER TABLE users ADD UNIQUE (handle);"),
        (&[HANDLE], "CREATE UNIQUE INDEX users_handle ON users (handle) WHERE handle IS NOT NULL;"),
        (&[HANDLE], "CREATE UNIQUE INDEX users_handle ON users (lower(handle), (id::text));"),
        (&[], "ALTER TABLE users ADD EXCLUDE (id WITH =);"),
        (&[], "CREATE TABLE admins () INHERITS (users);"),
        (&[(KIND, "kind grantee_kind DEFAULT 'user' CHECK (kind = 'user')")], ""),
        (&[(KIND, "kind grantee_kind NOT NULL DEFAULT 'user'")], ""),
        (&[(GRANTEE_WRITE, "INSERT INTO grantees (id, kind) SELECT gen_random_uuid(), NEW.kind WHERE NEW.id IS NOT NULL ON CONFLICT DO NOTHING;")], ""),
        (&[(GRANTEE_WRITE, "INSERT INTO grantees (id, kind) SELECT NEW.id, NEW.kind UNION SELECT gen_random_uuid(), NEW.kind WHERE NEW.id IS NOT NULL ON CONFLICT DO NOTHING;")], ""),
        (&[(GRANTEE_WRITE, "INSERT INTO grantees SELECT * FROM grantees WHERE id = NEW.id ON CONFLICT DO NOTHING;")], ""),
        (&[(GRANTEE_WRITE, "INSERT INTO grantees (id, kind) SELECT NEW.id, NEW.kind WHERE claim_team(NEW.id) ON CONFLICT DO NOTHING;")], WRITING),
        (&[(GRANTEE_WRITE, "INSERT INTO grantees (id, kind) VALUES (NEW.id, NEW.kind) ON CONFLICT (id, kind) DO UPDATE SET kind = EXCLUDED.kind;")], ""),
        (&[], "CREATE FUNCTION skip_user() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
             CREATE TRIGGER users_skip BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION skip_user();"),
    ] {
        let found = unguarded(edits, appended);
        assert_eq!(found.len(), 1, "{edits:?} {appended}: {found:?}");
        assert!(found[0].contains("ON CONFLICT DO NOTHING"), "{edits:?} {appended}: {found:?}");
    }
}

//! `SECURITY DEFINER` functions whose owner the schema never names, observed
//! through the public constrainer API.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const DEFINER: &str =
    "LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 42 $$";

const AUDIT: &str = "
    CREATE ROLE app NOLOGIN;
    CREATE ROLE audit_writer NOLOGIN;
    CREATE TABLE notes (id INT PRIMARY KEY, body TEXT NOT NULL);
    CREATE TABLE note_events (id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, note_id INT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now());
    ALTER TABLE note_events ENABLE ROW LEVEL SECURITY;
    ALTER TABLE note_events FORCE ROW LEVEL SECURITY;
    CREATE FUNCTION record_note_event() RETURNS TRIGGER
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
      INSERT INTO public.note_events (note_id) VALUES (NEW.id);
      RETURN NULL;
    END
    $$;
    REVOKE EXECUTE ON FUNCTION record_note_event() FROM PUBLIC;
    CREATE TRIGGER notes_event AFTER INSERT ON notes FOR EACH ROW EXECUTE FUNCTION record_note_event();
    GRANT SELECT, INSERT ON notes TO app;";

/// Violations `DefinerWithoutOwner` raises on `database`, failing on any
/// other error.
fn violations(database: &ParserDB) -> Vec<Violation<ParserDB>> {
    let constrainer: GenericConstrainer<ParserDB> = DefinerWithoutOwner::default().into();
    constrainer
        .diagnostics(database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => *violation,
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

/// Functions `DefinerWithoutOwner` reports on `sql`.
fn reported(sql: &str) -> Vec<String> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
    let mut functions: Vec<String> = violations(&database)
        .iter()
        .map(|violation| violation.object().to_owned())
        .collect();
    functions.sort();
    functions
}

#[test]
fn a_trigger_definer_without_an_owner_asks_for_one() {
    let database = ParserDB::parse(&PostgreSqlDialect {}, AUDIT).expect("schema parses");
    let [violation] = violations(&database).try_into().expect("one violation");
    assert_eq!(violation.object(), "record_note_event()");
    assert_eq!(
        violation.message(),
        "`SECURITY DEFINER` function 'record_note_event()' has no owner the schema names, so it runs with the rights of the role the schema runs as."
    );
    assert_eq!(
        violation.resolution(),
        "ALTER FUNCTION record_note_event() OWNER TO a role the schema creates and grants only what the body needs."
    );
}

#[test]
fn an_owner_handed_over_after_creation_clears_the_report() {
    assert_eq!(
        reported(&format!(
            "{AUDIT}
             ALTER FUNCTION record_note_event() OWNER TO audit_writer;
             GRANT INSERT ON note_events TO audit_writer;
             CREATE POLICY note_events_write ON note_events FOR INSERT TO audit_writer WITH CHECK (true);"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_replacement_keeps_the_owner_it_was_handed() {
    assert_eq!(
        reported(&format!(
            "CREATE ROLE answerer NOLOGIN;
             CREATE FUNCTION answer() RETURNS integer {DEFINER};
             ALTER FUNCTION answer() OWNER TO answerer;
             CREATE OR REPLACE FUNCTION answer() RETURNS integer {DEFINER};"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn a_definer_created_under_a_named_role_is_owned_by_it_until_the_role_is_reset() {
    assert_eq!(
        reported(&format!(
            "CREATE ROLE answerer NOLOGIN;
             SET ROLE answerer;
             CREATE FUNCTION under_role() RETURNS integer {DEFINER};
             RESET ROLE;
             SET SESSION AUTHORIZATION answerer;
             CREATE FUNCTION under_session() RETURNS integer {DEFINER};
             RESET SESSION AUTHORIZATION;
             CREATE FUNCTION after_reset() RETURNS integer {DEFINER};"
        )),
        ["after_reset()"]
    );
}

#[test]
fn a_schema_applied_as_a_named_role_owns_its_definers() {
    let database = ParseOptions::default()
        .with_session_role("migrator")
        .parse(
            &PostgreSqlDialect {},
            &format!("CREATE FUNCTION answer() RETURNS integer {DEFINER};"),
        )
        .expect("schema parses");
    assert!(violations(&database).is_empty());
}

#[test]
fn functions_altered_to_definer_are_reported_and_invokers_are_not() {
    assert_eq!(
        reported(
            "CREATE FUNCTION promoted() RETURNS integer LANGUAGE sql AS 'SELECT 1';
             ALTER FUNCTION promoted() SECURITY DEFINER;
             CREATE FUNCTION invoker() RETURNS integer LANGUAGE sql AS 'SELECT 1';
             CREATE FUNCTION demoted() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
             ALTER FUNCTION demoted() SECURITY INVOKER;"
        ),
        ["promoted()"]
    );
}

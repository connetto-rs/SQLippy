//! Repeated and missing documentation of schema objects.

use sqlippy::prelude::*;
use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};

use crate::common::raised;

const EVENTS: &str = "
    -- Things that happened.
    CREATE TABLE events (
        -- When it happened.
        at DATE NOT NULL,
        -- What happened.
        kind TEXT NOT NULL
    ) PARTITION BY RANGE (at);
    -- Things that happened.
    CREATE TABLE events_2026 PARTITION OF events FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');
    -- Things that happened.
    CREATE TABLE events_2027 PARTITION OF events FOR VALUES FROM ('2027-01-01') TO ('2028-01-01');";

fn findings(rule: impl Into<GenericConstrainer<ParserDB>>, sql: &str) -> Vec<String> {
    raised(&PostgreSqlDialect {}, &rule.into(), sql)
}

#[test]
fn a_column_repeating_an_earlier_columns_words_is_reported_once() {
    assert_eq!(
        findings(
            DuplicateColumnDoc::default(),
            "CREATE TABLE notes (
                 -- When the note
                 -- was written.
                 created_at DATE NOT NULL,
                 -- When the note was written.
                 updated_at DATE NOT NULL,
                 -- When the note    was written.
                 deleted_at DATE
             );"
        ),
        ["notes.deleted_at", "notes.updated_at"]
    );
}

#[test]
fn columns_differing_in_case_or_left_undocumented_are_not_reported() {
    assert_eq!(
        findings(
            DuplicateColumnDoc::default(),
            "CREATE TABLE notes (
                 -- when the note was written.
                 created_at DATE NOT NULL,
                 -- When the note was written.
                 updated_at DATE NOT NULL,
                 body TEXT,
                 title TEXT
             );"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_later_comment_on_column_replaces_the_copied_block() {
    assert_eq!(
        findings(
            DuplicateColumnDoc::default(),
            "CREATE TABLE notes (
                 -- When the note was written.
                 created_at DATE NOT NULL,
                 -- When the note was written.
                 updated_at DATE NOT NULL
             );
             COMMENT ON COLUMN notes.updated_at IS 'When the note was last edited.';"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn every_constraint_kind_repeating_another_constraints_words_is_reported() {
    assert_eq!(
        findings(
            DuplicateConstraintDoc::default(),
            "CREATE TABLE users (id INT PRIMARY KEY);
             CREATE TABLE accounts (
                 id INT PRIMARY KEY,
                 owner INT CONSTRAINT owner_ref REFERENCES users (id),
                 email TEXT NOT NULL CONSTRAINT email_key UNIQUE,
                 balance INT CONSTRAINT balance_floor CHECK (balance >= 0)
             );
             COMMENT ON CONSTRAINT balance_floor ON accounts IS 'Copied text.';
             COMMENT ON CONSTRAINT owner_ref ON accounts IS 'Copied text.';
             COMMENT ON CONSTRAINT email_key ON accounts IS 'Copied text.';
             COMMENT ON CONSTRAINT accounts_email_not_null ON accounts IS 'Copied   text.';
             COMMENT ON CONSTRAINT accounts_pkey ON accounts IS 'One row per account.';"
        ),
        ["accounts.email", "accounts.email_key", "accounts.owner_ref"]
    );
}

#[test]
fn a_table_repeating_an_earlier_tables_words_in_its_schema_is_reported() {
    assert_eq!(
        findings(
            DuplicateTableDoc::default(),
            "-- Notes users write.
             CREATE TABLE notes (id INT PRIMARY KEY);
             CREATE TABLE tags (id INT PRIMARY KEY);
             COMMENT ON TABLE tags IS 'Notes users write.';
             CREATE SCHEMA archive;
             -- Notes users write.
             CREATE TABLE archive.notes (id INT PRIMARY KEY);"
        ),
        ["tags"]
    );
}

#[test]
fn partitions_sharing_their_parents_words_are_not_reported() {
    assert_eq!(
        findings(DuplicateTableDoc::default(), EVENTS),
        Vec::<String>::new()
    );
}

#[test]
fn an_undocumented_table_is_reported_and_partitions_are_not() {
    assert_eq!(
        findings(
            MissingTableDoc::default(),
            &format!(
                "{EVENTS}
                 CREATE TABLE events_2028 PARTITION OF events FOR VALUES FROM ('2028-01-01') TO ('2029-01-01');
                 CREATE TABLE tags (id INT PRIMARY KEY);
                 CREATE TABLE notes (id INT PRIMARY KEY);
                 COMMENT ON TABLE notes IS 'Notes users write.';"
            )
        ),
        ["tags"]
    );
}

#[test]
fn an_undocumented_column_is_reported_and_partition_columns_are_not() {
    assert_eq!(
        findings(
            MissingColumnDoc::default(),
            &format!(
                "{EVENTS}
                 CREATE TABLE notes (
                     -- The note's identifier.
                     id INT PRIMARY KEY,
                     body TEXT NOT NULL,
                     title TEXT NOT NULL
                 );
                 COMMENT ON COLUMN notes.title IS 'What the note is called.';"
            )
        ),
        ["notes.body"]
    );
}

#[test]
fn sqlite_comment_blocks_document_tables_and_columns() {
    let mut constrainer: GenericConstrainer<ParserDB> = MissingTableDoc::default().into();
    constrainer.register_column_rule(Box::new(MissingColumnDoc::default()));
    assert_eq!(
        raised(
            &SQLiteDialect {},
            &constrainer,
            "-- Notes users write.
             CREATE TABLE notes (
                 -- The note's identifier.
                 id INTEGER PRIMARY KEY,
                 body TEXT NOT NULL
             );
             CREATE TABLE tags (
                 -- The tag's identifier.
                 id INTEGER PRIMARY KEY
             );"
        ),
        ["notes.body", "tags"]
    );
}

const TOUCH: &str = "
    CREATE TABLE notes (id INT PRIMARY KEY, edited_at DATE);
    CREATE TABLE tags (id INT PRIMARY KEY, edited_at DATE);
    CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';";

#[test]
fn a_trigger_repeating_an_earlier_triggers_words_on_its_table_is_reported() {
    assert_eq!(
        findings(
            DuplicateTriggerDoc::default(),
            &format!(
                "{TOUCH}
                 -- Stamps the
                 -- edit time.
                 CREATE TRIGGER notes_insert BEFORE INSERT ON notes FOR EACH ROW EXECUTE FUNCTION touch();
                 -- Stamps the edit time.
                 CREATE TRIGGER notes_update BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();
                 -- Stamps the edit time.
                 CREATE TRIGGER tags_update BEFORE UPDATE ON tags FOR EACH ROW EXECUTE FUNCTION touch();
                 CREATE TRIGGER tags_insert BEFORE INSERT ON tags FOR EACH ROW EXECUTE FUNCTION touch();"
            )
        ),
        ["notes"]
    );
}

#[test]
fn an_undocumented_trigger_is_reported_and_partition_copies_are_not() {
    assert_eq!(
        findings(
            MissingTriggerDoc::default(),
            &format!(
                "{TOUCH}
                 {EVENTS}
                 -- Stamps the edit time.
                 CREATE TRIGGER events_touch BEFORE INSERT ON events FOR EACH ROW EXECUTE FUNCTION touch();
                 -- Stamps the edit time.
                 CREATE TRIGGER notes_touch BEFORE UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();
                 CREATE TRIGGER tags_touch BEFORE UPDATE ON tags FOR EACH ROW EXECUTE FUNCTION touch();"
            )
        ),
        ["tags"]
    );
}

#[test]
fn sqlite_triggers_on_views_are_documented_by_comment_blocks() {
    let mut constrainer: GenericConstrainer<ParserDB> = MissingTriggerDoc::default().into();
    constrainer.register_schema_rule(Box::new(DuplicateTriggerDoc::default()));
    assert_eq!(
        raised(
            &SQLiteDialect {},
            &constrainer,
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
             CREATE VIEW recent AS SELECT id, body FROM notes;
             CREATE VIEW drafts AS SELECT id, body FROM notes;
             -- Writes the note through to its table.
             CREATE TRIGGER recent_insert INSTEAD OF INSERT ON recent
             BEGIN INSERT INTO notes (id, body) VALUES (NEW.id, NEW.body); END;
             -- Writes the note through to its table.
             CREATE TRIGGER recent_update INSTEAD OF UPDATE ON recent
             BEGIN UPDATE notes SET body = NEW.body WHERE id = NEW.id; END;
             CREATE TRIGGER drafts_insert INSTEAD OF INSERT ON drafts
             BEGIN INSERT INTO notes (id, body) VALUES (NEW.id, NEW.body); END;"
        ),
        ["drafts", "recent"]
    );
}

#[test]
fn an_undocumented_function_or_procedure_is_reported_by_its_signature() {
    assert_eq!(
        findings(
            MissingFunctionDoc::default(),
            "-- Doubles its argument.
             CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';
             CREATE OR REPLACE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a + a';
             CREATE FUNCTION thrice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 3';
             CREATE FUNCTION halve(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a / 2';
             COMMENT ON FUNCTION halve IS 'Halves its argument.';
             CREATE PROCEDURE tidy() LANGUAGE sql AS 'SELECT 1';
             CREATE PROCEDURE sweep() LANGUAGE sql AS 'SELECT 1';
             COMMENT ON PROCEDURE sweep IS 'Sweeps nothing.';
             CREATE FUNCTION pg_catalog.internal_twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';"
        ),
        ["internal_twice(INT)", "thrice(INT)", "tidy()"]
    );
}

#[test]
fn functions_of_one_schema_repeating_words_are_reported_and_overloads_are_not() {
    assert_eq!(
        findings(
            DuplicateFunctionDoc::default(),
            "-- Doubles its argument.
             CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';
             -- Doubles its
             -- argument.
             CREATE FUNCTION twice(a NUMERIC) RETURNS NUMERIC LANGUAGE sql AS 'SELECT a * 2';
             -- Doubles its argument.
             CREATE FUNCTION thrice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 3';
             -- Halves its argument.
             CREATE FUNCTION halve(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a / 2';
             -- Halves its argument.
             CREATE FUNCTION halve(a NUMERIC) RETURNS NUMERIC LANGUAGE sql AS 'SELECT a / 2';
             CREATE SCHEMA archive;
             -- Doubles its argument.
             CREATE FUNCTION archive.double(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';
             -- Doubles its argument.
             CREATE FUNCTION pg_catalog.internal_twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';"
        ),
        ["twice(INT)", "twice(NUMERIC)"]
    );
}

#[test]
fn undocumented_views_and_materialized_views_are_reported() {
    assert_eq!(
        findings(
            MissingViewDoc::default(),
            "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);
             -- Notes nobody has written yet.
             CREATE VIEW drafts AS SELECT id FROM notes WHERE body IS NULL;
             CREATE OR REPLACE VIEW drafts AS SELECT id, body FROM notes WHERE body IS NULL;
             CREATE VIEW written AS SELECT id FROM notes WHERE body IS NOT NULL;
             CREATE VIEW cleared AS SELECT id FROM notes;
             COMMENT ON VIEW cleared IS 'Every note.';
             COMMENT ON VIEW cleared IS '';
             CREATE MATERIALIZED VIEW counted AS SELECT count(*) AS total FROM notes;
             COMMENT ON MATERIALIZED VIEW counted IS 'How many notes there are.';
             CREATE MATERIALIZED VIEW snapshot AS SELECT id FROM notes;"
        ),
        ["cleared", "snapshot", "written"]
    );
}

#[test]
fn sqlite_comment_blocks_document_views() {
    assert_eq!(
        raised(
            &SQLiteDialect {},
            &MissingViewDoc::default().into(),
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
             -- Notes nobody has written yet.
             CREATE VIEW drafts AS SELECT id FROM notes WHERE body IS NULL;
             CREATE VIEW written AS SELECT id FROM notes WHERE body IS NOT NULL;"
        ),
        ["written"]
    );
}

#[test]
fn undocumented_types_and_domains_are_reported() {
    assert_eq!(
        findings(
            MissingTypeDoc::default(),
            "-- How a user feels when writing a note.
             CREATE TYPE mood AS ENUM ('happy', 'sad');
             ALTER TYPE mood RENAME TO feeling;
             CREATE TYPE point2 AS (x INT, y INT);
             CREATE TYPE size AS ENUM ('small', 'large');
             COMMENT ON TYPE size IS 'How big a note is.';
             CREATE DOMAIN positive AS INT CONSTRAINT positive_check CHECK (VALUE > 0);
             COMMENT ON CONSTRAINT positive_check ON DOMAIN positive IS 'Rejects zero.';
             -- A count of something that exists.
             CREATE DOMAIN amount AS INT CHECK (VALUE >= 0);
             CREATE DOMAIN cleared AS TEXT;
             COMMENT ON DOMAIN cleared IS 'Text.';
             COMMENT ON DOMAIN cleared IS NULL;"
        ),
        ["cleared", "point2", "positive"]
    );
}

#[test]
fn undocumented_sequences_are_reported_and_column_owned_ones_are_not() {
    assert_eq!(
        findings(
            MissingSequenceDoc::default(),
            "CREATE TABLE tickets (id BIGINT GENERATED ALWAYS AS IDENTITY, n SERIAL, code BIGINT);
             CREATE SEQUENCE ticket_code OWNED BY tickets.code;
             -- Numbers invoices without gaps between years.
             CREATE SEQUENCE invoice_number;
             CREATE SEQUENCE batch_number;
             CREATE SEQUENCE order_number;
             COMMENT ON SEQUENCE order_number IS 'Numbers orders.';"
        ),
        ["batch_number"]
    );
}

#[test]
fn undocumented_indexes_are_reported_and_constraint_indexes_and_partition_copies_are_not() {
    assert_eq!(
        findings(
            MissingIndexDoc::default(),
            &format!(
                "{EVENTS}
                 -- Finds the events of a kind.
                 CREATE INDEX events_kind ON events (kind);
                 CREATE TABLE notes (id INT PRIMARY KEY, author INT, slug TEXT UNIQUE);
                 CREATE INDEX notes_author ON notes (author);
                 CREATE INDEX ON notes (slug, author);
                 CREATE UNIQUE INDEX notes_lower_slug ON notes (lower(slug));
                 COMMENT ON INDEX notes_lower_slug IS 'Keeps slugs unique regardless of case.';
                 CREATE MATERIALIZED VIEW authors AS SELECT DISTINCT author FROM notes;
                 CREATE INDEX authors_author ON authors (author);
                 CREATE MATERIALIZED VIEW slugs AS SELECT slug FROM notes;
                 -- Looks a note up by its slug.
                 CREATE INDEX slugs_slug ON slugs (slug);"
            )
        ),
        [
            "authors",
            "notes.notes_author",
            "notes.notes_slug_author_idx"
        ]
    );
}

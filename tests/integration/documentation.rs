//! Repeated and missing documentation of tables and columns.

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
    raised::<PostgreSqlDialect>(&rule.into(), sql)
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
        raised::<SQLiteDialect>(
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

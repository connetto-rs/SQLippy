//! Text columns whose length checks name more than one column, or hold only
//! the rows written after them. A check bounds or keeps the empty string out
//! of only the column it reads the length of, and a comparison with another
//! column's length bounds a column only while that other column holds a
//! value, since a check whose operand is NULL passes. A check added
//! `NOT VALID` holds every row written after it, so it counts.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

use crate::common::raised;

/// Objects of every `empty_text_allowed` finding over `sql`, sorted.
fn empty_allowed(sql: &str) -> Vec<String> {
    raised(
        &PostgreSqlDialect {},
        &EmptyTextAllowed::default().into(),
        sql,
    )
}

/// Objects of every `unbounded_text_column` finding over `sql`, sorted.
fn unbounded(sql: &str) -> Vec<String> {
    raised(
        &PostgreSqlDialect {},
        &UnboundedTextColumn::default().into(),
        sql,
    )
}

#[test]
fn a_check_bounds_only_the_column_whose_length_it_reads() {
    let sql = "CREATE TABLE notes (
        title TEXT CHECK (title <> '' AND length(title) <= 80),
        body TEXT,
        CHECK (body IS NOT NULL AND length(title) <= 60)
    );";
    assert_eq!(unbounded(sql), ["notes.body"]);
}

#[test]
fn a_check_keeps_the_empty_string_out_of_only_the_column_it_reads() {
    let sql = "CREATE TABLE notes (
        title TEXT CHECK (length(title) <= 80),
        body TEXT CHECK (length(body) <= 4000),
        CHECK (body IS NOT NULL AND title <> '')
    );";
    assert_eq!(empty_allowed(sql), ["notes.body"]);
}

#[test]
fn a_length_below_a_nullable_column_is_unbounded() {
    let nullable = "CREATE TABLE labels (
        short TEXT CHECK (length(short) < 10),
        long TEXT CHECK (length(long) < length(short))
    );";
    assert_eq!(unbounded(nullable), ["labels.long"]);
    let required = "CREATE TABLE labels (
        short TEXT NOT NULL CHECK (length(short) < 10),
        long TEXT CHECK (length(long) < length(short))
    );";
    assert_eq!(unbounded(required), Vec::<String>::new());
}

#[test]
fn a_not_valid_check_holds_the_rows_written_after_it() {
    let sql = "CREATE TABLE notes (title TEXT);
        ALTER TABLE notes ADD CONSTRAINT title_length CHECK (length(title) <= 80) NOT VALID;
        ALTER TABLE notes ADD CONSTRAINT title_filled CHECK (title <> '') NOT VALID;";
    assert_eq!(unbounded(sql), Vec::<String>::new());
    assert_eq!(empty_allowed(sql), Vec::<String>::new());
    let unenforced = "CREATE TABLE notes (
        title TEXT CHECK (length(title) <= 80) NOT ENFORCED CHECK (title <> '') NOT ENFORCED
    );";
    assert_eq!(unbounded(unenforced), ["notes.title"]);
    assert_eq!(empty_allowed(unenforced), ["notes.title"]);
}

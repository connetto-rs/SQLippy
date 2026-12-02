//! Curated schemas shown as pills, each showing one family of rules, so a
//! visitor can see SQLippy's findings in one click.

use crate::analysis::{Dialect, DialectChoice};

/// Which Font Awesome glyph a pill shows. The concrete `Icon` is resolved in
/// `main.rs`, which owns the `dioxus-free-icons` dependency.
#[derive(Clone, Copy)]
pub enum ExampleIcon {
    /// Tables, columns and keys.
    Schema,
    /// Row-level security.
    Security,
    /// Application queries.
    Queries,
    /// SQLite.
    Sqlite,
}

/// A named example schema.
pub struct Example {
    /// Pill label.
    pub label: &'static str,
    /// Tooltip describing what the example shows.
    pub description: &'static str,
    /// Pill glyph.
    pub icon: ExampleIcon,
    /// The dialects the SQL is read in.
    pub dialect: DialectChoice,
    /// The SQL loaded into the editor.
    pub sql: &'static str,
}

const SCHEMA: &str = r#"-- Mixed-case names, money as a float, a zone-less timestamp,
-- a check that tests nothing and an unindexed foreign key.
CREATE TABLE "UserAccounts" (
    "ID" INT PRIMARY KEY,
    "EmailAddress" TEXT NOT NULL
);

CREATE TABLE orders (
    id INT PRIMARY KEY,
    buyer INT NOT NULL REFERENCES "UserAccounts" ("ID"),
    total_price DOUBLE PRECISION NOT NULL CHECK (1 = 1),
    placed_at TIMESTAMP NOT NULL,
    is_paid INTEGER NOT NULL
);
"#;

const SECURITY: &str = r"-- Row-level security for an API that connects as anon or authenticated
-- and names the caller with current_setting('app.user_id', true).
CREATE ROLE anon;
CREATE ROLE authenticated;

CREATE TABLE documents (
    id UUID PRIMARY KEY,
    owner_id VARCHAR(64) NOT NULL,
    body VARCHAR(10000) NOT NULL
);

-- The policy is written, but row-level security is never enabled.
CREATE POLICY documents_owner ON documents
    FOR SELECT TO authenticated
    USING (owner_id = current_setting('app.user_id', true));

CREATE TABLE notes (
    id UUID PRIMARY KEY,
    author_id VARCHAR(64) NOT NULL,
    body VARCHAR(10000) NOT NULL
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

-- Authors edit their notes, but WITH CHECK (true) lets them
-- hand a note to anyone else.
CREATE POLICY notes_update ON notes
    FOR UPDATE TO authenticated
    USING (author_id = current_setting('app.user_id', true))
    WITH CHECK (true);

GRANT SELECT, TRUNCATE ON notes TO anon;

-- A SECURITY DEFINER function without a pinned search_path.
CREATE FUNCTION wipe_note(note UUID) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    AS $$ DELETE FROM notes WHERE id = note $$;
";

const QUERIES: &str = r"-- Application statements are checked against the schema above them.
CREATE TABLE teams (
    id INT PRIMARY KEY,
    name VARCHAR(100) NOT NULL
);

CREATE TABLE members (
    id INT PRIMARY KEY,
    team_id INT REFERENCES teams (id),
    name VARCHAR(100) NOT NULL
);

CREATE INDEX members_team_id ON members (team_id);

CREATE TABLE banned_teams (
    team_id INT NOT NULL REFERENCES teams (id),
    banned_on DATE NOT NULL,
    PRIMARY KEY (team_id, banned_on)
);

-- NOT IN returns no row once the subquery yields a NULL team_id.
SELECT name FROM teams WHERE id NOT IN (SELECT team_id FROM members);

-- banned_teams has no id, so the inner id is teams.id and every team goes.
DELETE FROM teams WHERE id IN (SELECT id FROM banned_teams);
";

const SQLITE: &str = r#"-- Checked as SQLite: money as a float, unbounded text
-- and a foreign key no index serves.
CREATE TABLE "UserAccounts" (
    "ID" INTEGER PRIMARY KEY,
    "EmailAddress" TEXT NOT NULL
);

CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    buyer INTEGER NOT NULL REFERENCES "UserAccounts" ("ID"),
    total_price REAL NOT NULL,
    placed_at TEXT NOT NULL
);
"#;

/// All examples, in pill order.
pub const EXAMPLES: &[Example] = &[
    Example {
        label: "Schema",
        description: "Naming, column types, checks and keys",
        icon: ExampleIcon::Schema,
        dialect: DialectChoice::Automatic,
        sql: SCHEMA,
    },
    Example {
        label: "Row-level security",
        description: "Policies, grants and a SECURITY DEFINER function",
        icon: ExampleIcon::Security,
        dialect: DialectChoice::Automatic,
        sql: SECURITY,
    },
    Example {
        label: "Queries",
        description: "Application statements checked against the schema",
        icon: ExampleIcon::Queries,
        dialect: DialectChoice::Automatic,
        sql: QUERIES,
    },
    Example {
        label: "SQLite",
        description: "A schema checked as SQLite",
        icon: ExampleIcon::Sqlite,
        dialect: DialectChoice::Only(Dialect::Sqlite),
        sql: SQLITE,
    },
];

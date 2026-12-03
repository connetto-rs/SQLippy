//! Submodule providing the `ImmediateKeyBetweenCascades` rule.

use std::collections::HashMap;

use sql_traits::traits::{DatabaseLike, ForeignKeyLike, TableLike};
use sqlparser::ast::ReferentialAction;

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

rule_definition!(
    /// Struct defining a rule that reports a `NOT DEFERRABLE` foreign key
    /// whose check may run between two referential actions that one
    /// statement sets off on the same row of its table.
    ///
    /// PostgreSQL runs referential actions in rounds. The statement writes
    /// its table, the actions on the rows it wrote run in the next round,
    /// and the actions those set off run in the round after. A row that the
    /// transaction already wrote has every immediate key checked when an
    /// action rewrites it, and that check runs in the next round. The check
    /// sees a referenced row that its own action has not yet copied when an
    /// action rewrites the row in one round while the referenced row is
    /// rewritten or deleted in that round or the next, and the key acts on
    /// it with `CASCADE`, `SET NULL` or `SET DEFAULT`. Which runs first in a
    /// round follows the order of the rows in storage, so the transaction
    /// fails or succeeds with that order. Archive state copied through
    /// superkeys along two paths from one table is the common shape.
    ///
    /// Every table counts as the one a statement updates or deletes from.
    /// An update rewrites every column of it, and an action on update runs
    /// only on keys whose referenced columns a round rewrote. The rule
    /// follows the rounds until they end or repeat. A deferrable key, whose
    /// check a transaction may move to commit, is not reported, and neither
    /// is a key of a table whose rows the actions only ever delete, since a
    /// deleted row is never checked. The rule does not run on SQLite, which
    /// checks immediate keys once the statement and its actions have
    /// finished.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = ImmediateKeyBetweenCascades::default().into();
    /// let schema = |deferral| {
    ///     ParserDB::parse::<PostgreSqlDialect>(&format!(
    ///         "CREATE TABLE resources (id INT PRIMARY KEY, archived BOOLEAN NOT NULL, UNIQUE (id, archived));
    ///          CREATE TABLE templates (id INT PRIMARY KEY, archived BOOLEAN NOT NULL, UNIQUE (id, archived),
    ///            FOREIGN KEY (id, archived) REFERENCES resources (id, archived) ON UPDATE CASCADE);
    ///          CREATE TABLE runs (id INT PRIMARY KEY, archived BOOLEAN NOT NULL,
    ///            FOREIGN KEY (id, archived) REFERENCES resources (id, archived) ON UPDATE CASCADE,
    ///            template_id INT NOT NULL, template_archived BOOLEAN NOT NULL,
    ///            FOREIGN KEY (template_id, template_archived)
    ///              REFERENCES templates (id, archived) ON UPDATE CASCADE {deferral});"
    ///     ))
    ///     .unwrap()
    /// };
    /// assert!(constrainer.validate_schema(&schema("")).is_err());
    /// assert!(constrainer.validate_schema(&schema("DEFERRABLE INITIALLY DEFERRED")).is_ok());
    /// ```
    ImmediateKeyBetweenCascades,
    register_schema_rule,
    LintGroup::Suspicious,
    "PostgreSQL checks an immediate foreign key of a row the transaction already wrote as soon as a referential action rewrites the row, so when another path of actions from the same statement rewrites the referenced row first, the check runs before the key's own action copies the new value and fails or passes with the order the rows are stored in.",
    Some(
        "https://www.postgresql.org/docs/current/sql-createtable.html#SQL-CREATETABLE-PARMS-REFERENCES"
    ),
    RuleExample {
        bad: "CREATE TABLE resources (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, UNIQUE (id, archived));\n\
CREATE TABLE templates (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, UNIQUE (id, archived), FOREIGN KEY (id, archived) REFERENCES resources (id, archived) ON UPDATE CASCADE);\n\
CREATE TABLE runs (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, FOREIGN KEY (id, archived) REFERENCES resources (id, archived) ON UPDATE CASCADE, template_id integer NOT NULL, template_archived boolean NOT NULL DEFAULT false, FOREIGN KEY (template_id, template_archived) REFERENCES templates (id, archived) ON UPDATE CASCADE);",
        good: "CREATE TABLE resources (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, UNIQUE (id, archived));\n\
CREATE TABLE templates (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, UNIQUE (id, archived), FOREIGN KEY (id, archived) REFERENCES resources (id, archived) ON UPDATE CASCADE);\n\
CREATE TABLE runs (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, FOREIGN KEY (id, archived) REFERENCES resources (id, archived) ON UPDATE CASCADE, template_id integer NOT NULL, template_archived boolean NOT NULL DEFAULT false, FOREIGN KEY (template_id, template_archived) REFERENCES templates (id, archived) ON UPDATE CASCADE DEFERRABLE INITIALLY DEFERRED);",
    },
    Basis::Declared,
    &[Engine::PostgreSql]
);

/// An enforced foreign key as the edge its actions follow from the
/// referenced table to its host, its tables by their position in the schema
/// and its columns by their position in their tables.
struct Edge<'db, DB: DatabaseLike> {
    foreign_key: &'db DB::ForeignKey,
    host: usize,
    referenced: usize,
    host_columns: Vec<usize>,
    referenced_columns: Vec<usize>,
    on_update: ReferentialAction,
    on_delete: ReferentialAction,
}

impl<DB: DatabaseLike> Edge<'_, DB> {
    /// Whether the key acts on its rows when `writes` happen to its
    /// referenced table.
    fn acts_on(&self, writes: &Writes) -> bool {
        (writes.deleted && writes_rows(self.on_delete))
            || (writes_rows(self.on_update) && writes.updates_any(&self.referenced_columns))
    }
}

/// Whether `action` writes the referencing rows.
fn writes_rows(action: ReferentialAction) -> bool {
    matches!(
        action,
        ReferentialAction::Cascade | ReferentialAction::SetNull | ReferentialAction::SetDefault
    )
}

/// What one round does to the rows of a table.
#[derive(Clone, Default, PartialEq, Eq)]
struct Writes {
    /// Whether some row was deleted.
    deleted: bool,
    /// Positions of the columns some row had rewritten, ascending.
    updated: Vec<usize>,
}

impl Writes {
    /// Records rows rewritten in `columns`.
    fn update(&mut self, columns: &[usize]) {
        for &column in columns {
            if let Err(position) = self.updated.binary_search(&column) {
                self.updated.insert(position, column);
            }
        }
    }

    /// Whether some row had one of `columns` rewritten.
    fn updates_any(&self, columns: &[usize]) -> bool {
        columns
            .iter()
            .any(|column| self.updated.binary_search(column).is_ok())
    }
}

/// The round the actions of `keys` run after `round`, `into` listing the
/// keys referencing each table.
fn next_round<DB: DatabaseLike>(
    keys: &[Edge<'_, DB>],
    into: &[Vec<usize>],
    round: &[Writes],
) -> Vec<Writes> {
    let mut next = vec![Writes::default(); round.len()];
    for (writes, referencing) in round.iter().zip(into) {
        for key in referencing.iter().map(|&key| &keys[key]) {
            if writes.deleted {
                match key.on_delete {
                    ReferentialAction::Cascade => next[key.host].deleted = true,
                    ReferentialAction::SetNull | ReferentialAction::SetDefault => {
                        next[key.host].update(&key.host_columns);
                    }
                    ReferentialAction::NoAction | ReferentialAction::Restrict => {}
                }
            }
            if writes_rows(key.on_update) && writes.updates_any(&key.referenced_columns) {
                next[key.host].update(&key.host_columns);
            }
        }
    }
    next
}

/// The rounds starting from the statement's own `first`, up to the first
/// round that is empty or repeats an earlier one, and the round after it,
/// past which the rounds only repeat.
fn rounds<DB: DatabaseLike>(
    keys: &[Edge<'_, DB>],
    into: &[Vec<usize>],
    first: Vec<Writes>,
) -> Vec<Vec<Writes>> {
    let mut rounds = vec![first];
    loop {
        let next = next_round(keys, into, &rounds[rounds.len() - 1]);
        let last = next.iter().all(|writes| *writes == Writes::default()) || rounds.contains(&next);
        rounds.push(next);
        if last {
            let after = next_round(keys, into, &rounds[rounds.len() - 1]);
            rounds.push(after);
            return rounds;
        }
    }
}

/// Where the rounds of a statement reach a key between two actions.
struct Meeting {
    /// Whether the referenced rows are written in the round that rewrites
    /// the host rows, rather than the round after.
    same_round: bool,
    /// Whether the referenced rows are deleted rather than rewritten.
    deleted: bool,
}

/// The first round in `rounds` after the statement's own that rewrites the
/// host rows of `key` while that round or the next writes its referenced
/// rows in a way it acts on.
fn between<DB: DatabaseLike>(key: &Edge<'_, DB>, rounds: &[Vec<Writes>]) -> Option<Meeting> {
    for rewrite in 1..rounds.len() {
        if rounds[rewrite][key.host].updated.is_empty() {
            continue;
        }
        for (same_round, round) in [(true, rewrite), (false, rewrite + 1)] {
            if let Some(writes) = rounds.get(round).map(|round| &round[key.referenced])
                && key.acts_on(writes)
            {
                return Some(Meeting {
                    same_round,
                    deleted: writes.deleted && writes_rows(key.on_delete),
                });
            }
        }
    }
    None
}

impl<DB: DatabaseLike> SchemaRule for ImmediateKeyBetweenCascades<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let tables: Vec<&DB::Table> = database.tables().collect();
        let positions: HashMap<&DB::Table, usize> = tables
            .iter()
            .enumerate()
            .map(|(position, &table)| (table, position))
            .collect();
        let mut columns = Vec::with_capacity(tables.len());
        for &table in &tables {
            columns.push(table.columns(database)?.collect::<Vec<_>>());
        }
        let position = |table: usize, column| {
            columns[table]
                .iter()
                .position(|&candidate| candidate == column)
        };
        let mut keys: Vec<Edge<'_, DB>> = Vec::new();
        let mut into = vec![Vec::new(); tables.len()];
        for (host, &table) in tables.iter().enumerate() {
            for foreign_key in table.foreign_keys(database)? {
                if !foreign_key.is_enforced(database) {
                    continue;
                }
                let referenced = positions[foreign_key.referenced_table(database)?];
                into[referenced].push(keys.len());
                keys.push(Edge {
                    foreign_key,
                    host,
                    referenced,
                    host_columns: foreign_key
                        .host_columns(database)?
                        .filter_map(|column| position(host, column))
                        .collect(),
                    referenced_columns: foreign_key
                        .referenced_columns(database)?
                        .filter_map(|column| position(referenced, column))
                        .collect(),
                    on_update: foreign_key.on_update(database),
                    on_delete: foreign_key.on_delete(database),
                });
            }
        }
        let mut statements = Vec::new();
        for (root, referencing) in into.iter().enumerate() {
            if referencing.is_empty() {
                continue;
            }
            for deletes in [false, true] {
                let mut first = vec![Writes::default(); tables.len()];
                if deletes {
                    first[root].deleted = true;
                } else {
                    first[root].updated = (0..columns[root].len()).collect();
                }
                statements.push((root, deletes, rounds(&keys, &into, first)));
            }
        }
        for key in &keys {
            if key.foreign_key.deferral(database).is_deferrable() {
                continue;
            }
            let Some((root, deletes, meeting)) =
                statements.iter().find_map(|(root, deletes, rounds)| {
                    between(key, rounds).map(|meeting| (*root, *deletes, meeting))
                })
            else {
                continue;
            };
            let root = tables[root].table_name();
            let host = tables[key.host].table_name();
            let referenced = tables[key.referenced].table_name();
            let statement = if deletes {
                format!("A delete from '{root}'")
            } else {
                format!("An update of '{root}'")
            };
            let when = if meeting.same_round {
                "in the same round as"
            } else {
                "one round before"
            };
            let write = if meeting.deleted {
                "deletes"
            } else {
                "rewrites"
            };
            reporter.foreign_key(
                key.foreign_key,
                format!(
                    "{statement} rewrites rows of '{host}' through referential actions {when} it {write} the rows of '{referenced}' they reference, so on a row of '{host}' the transaction wrote before, the immediate check of this foreign key may run before its action from '{referenced}' reaches the row and raise a foreign key violation, depending on the order the rows are stored in."
                ),
                format!(
                    "Declare the foreign key DEFERRABLE INITIALLY DEFERRED, so its check runs at commit once every action has reached the rows of '{host}'."
                ),
            )?;
        }
        Ok(())
    }
}

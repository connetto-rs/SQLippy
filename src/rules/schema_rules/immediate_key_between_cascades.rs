//! Submodule providing the `ImmediateKeyBetweenCascades` rule.

use std::collections::HashMap;

use sql_traits::{
    errors::LookupError,
    traits::{ColumnLike, DatabaseLike, DialectLike, ForeignKeyLike, TableLike},
    utils::columns_in_expression,
};
use sqlparser::ast::ReferentialAction;

use crate::{
    deployment::Declaration,
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        index_support::index_target,
        policy_support::{acting, client_roles},
    },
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
    /// Without a deployment declaring client roles, every table counts as
    /// the one a statement updates or deletes from, and an update changes
    /// every column of it. Once the deployment declares a client role, the
    /// statements are the ones a declared app or anonymous role, or
    /// `PUBLIC`, may run. An update changes the columns on which the role
    /// holds `UPDATE`, granted to it or to a role it inherits, and the
    /// stored generated columns computed from them, and a delete needs
    /// `DELETE` on the table. Each role's statement is followed on its own,
    /// since one statement runs as one role. A `SECURITY DEFINER` function,
    /// a trigger or a view that writes a table on a client's behalf is not
    /// followed.
    ///
    /// An action on update runs only on keys whose referenced columns a
    /// round changed. `CASCADE` then changes the host columns paired with
    /// those, while `SET NULL` and `SET DEFAULT` change every host column of
    /// the key. The rule follows the rounds until they end or repeat. A
    /// deferrable key, whose check a transaction may move to commit, is not
    /// reported, and neither is a key of a table whose rows the actions only
    /// ever delete, since a deleted row is never checked. The rule does not
    /// run on SQLite, which checks immediate keys once the statement and its
    /// actions have finished.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = ImmediateKeyBetweenCascades::default().into();
    /// let schema = |deferral| {
    ///     ParserDB::parse(&PostgreSqlDialect {}, &format!(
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
        bad: "CREATE ROLE authenticated;\n\
CREATE TABLE resources (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, UNIQUE (id, archived));\n\
GRANT UPDATE (archived) ON resources TO authenticated;\n\
CREATE TABLE templates (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, UNIQUE (id, archived), FOREIGN KEY (id, archived) REFERENCES resources (id, archived) ON UPDATE CASCADE);\n\
CREATE TABLE runs (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, FOREIGN KEY (id, archived) REFERENCES resources (id, archived) ON UPDATE CASCADE, template_id integer NOT NULL, template_archived boolean NOT NULL DEFAULT false, FOREIGN KEY (template_id, template_archived) REFERENCES templates (id, archived) ON UPDATE CASCADE);",
        good: "CREATE ROLE authenticated;\n\
CREATE TABLE resources (id integer PRIMARY KEY, archived boolean NOT NULL DEFAULT false, UNIQUE (id, archived));\n\
GRANT UPDATE (archived) ON resources TO authenticated;\n\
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
    /// Each host column paired with the column it references.
    columns: Vec<(usize, usize)>,
    on_update: ReferentialAction,
    on_delete: ReferentialAction,
}

impl<DB: DatabaseLike> Edge<'_, DB> {
    /// Whether the key acts on its rows when `writes` happen to its
    /// referenced table.
    fn acts_on(&self, writes: &Writes) -> bool {
        (writes.deleted && writes_rows(self.on_delete)) || self.acts_on_update(writes)
    }

    /// Whether the key acts on its rows when `writes` change some of the
    /// columns it references.
    fn acts_on_update(&self, writes: &Writes) -> bool {
        writes_rows(self.on_update)
            && self
                .columns
                .iter()
                .any(|&(_, referenced)| writes.updates(referenced))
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
    /// Positions of the columns some row had changed, ascending.
    updated: Vec<usize>,
}

impl Writes {
    /// Records rows changed in `column`.
    fn update(&mut self, column: usize) {
        if let Err(position) = self.updated.binary_search(&column) {
            self.updated.insert(position, column);
        }
    }

    /// Whether some row had `column` changed.
    fn updates(&self, column: usize) -> bool {
        self.updated.binary_search(&column).is_ok()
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
                        for &(host_column, _) in &key.columns {
                            next[key.host].update(host_column);
                        }
                    }
                    ReferentialAction::NoAction | ReferentialAction::Restrict => {}
                }
            }
            if key.acts_on_update(writes) {
                for &(host_column, referenced_column) in &key.columns {
                    if key.on_update != ReferentialAction::Cascade
                        || writes.updates(referenced_column)
                    {
                        next[key.host].update(host_column);
                    }
                }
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

/// Each generated column of `table` by its position in `columns`, with the
/// positions of the columns its expression reads, from which PostgreSQL
/// recomputes it when an update changes one of them. A generation
/// expression reads no other generated column in PostgreSQL.
fn generated_inputs<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    columns: &[&DB::Column],
) -> Vec<(usize, Vec<usize>)> {
    let target = index_target::<DB>(table);
    columns
        .iter()
        .enumerate()
        .filter_map(|(position, column)| {
            let read = columns_in_expression(
                column.generation_expression()?,
                database.catalog_name(),
                &target,
                columns,
                database.identifier_case(),
                database.dialect().sqlparser_dialect(),
            )
            .unwrap_or_default();
            Some((
                position,
                read.into_iter()
                    .filter_map(|read| columns.iter().position(|&column| column == read))
                    .collect(),
            ))
        })
        .collect()
}

/// A statement whose referential actions the rule follows.
struct Statement<'roles> {
    /// Position of the table it writes.
    root: usize,
    /// Whether it deletes rows of the table rather than updating them.
    deletes: bool,
    /// The declared client roles that may run it, quoted for messages, or
    /// none when the deployment declares no client role.
    roles: Vec<&'roles str>,
    /// Its rounds, as [`rounds`] follows them.
    rounds: Vec<Vec<Writes>>,
}

impl Statement<'_> {
    /// The statement as a finding names it, on the table named `root`, by
    /// the client `roles` that may run a statement of its kind reaching the
    /// key, or by no role when the deployment declares none.
    fn described(&self, root: &str, roles: &[&str]) -> String {
        let by = if roles.is_empty() {
            String::new()
        } else {
            format!(" by {}", roles.join(" or "))
        };
        if self.deletes {
            format!("A delete from '{root}'{by}")
        } else {
            format!("An update of '{root}'{by}")
        }
    }
}

/// The declared client roles, each quoted for messages with the role it
/// names, or `None` for `PUBLIC`.
type Clients<'db, DB> = [(String, Option<&'db <DB as DatabaseLike>::Role>)];

/// The statements the rule follows on each table a key references, `into`
/// listing those keys, with the rounds of actions each sets off.
fn statements<'roles, DB: DatabaseLike>(
    database: &DB,
    tables: &[&DB::Table],
    columns: &[Vec<&DB::Column>],
    keys: &[Edge<'_, DB>],
    into: &[Vec<usize>],
    clients: Option<&'roles Clients<'roles, DB>>,
) -> Result<Vec<Statement<'roles>>, LookupError> {
    let mut statements = Vec::new();
    for (root, referencing) in into.iter().enumerate() {
        if referencing.is_empty() {
            continue;
        }
        for (writes, roles) in root_writes(database, tables[root], &columns[root], clients)? {
            let deletes = writes.deleted;
            let mut first = vec![Writes::default(); tables.len()];
            first[root] = writes;
            statements.push(Statement {
                root,
                deletes,
                roles,
                rounds: rounds(keys, into, first),
            });
        }
    }
    Ok(statements)
}

/// What each statement on `table`, whose columns are `columns`, writes there,
/// with the declared `clients` that may run it, quoted for messages. Without
/// declared clients, the statements are an update of every column and a
/// delete, naming no role.
fn root_writes<'roles, DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    columns: &[&DB::Column],
    clients: Option<&'roles Clients<'roles, DB>>,
) -> Result<Vec<(Writes, Vec<&'roles str>)>, LookupError> {
    let deleting = Writes {
        deleted: true,
        updated: Vec::new(),
    };
    let Some(clients) = clients else {
        let updating = Writes {
            deleted: false,
            updated: (0..columns.len()).collect(),
        };
        return Ok(vec![(updating, Vec::new()), (deleting, Vec::new())]);
    };
    let generated = generated_inputs(database, table, columns);
    let mut writes: Vec<(Writes, Vec<&str>)> = Vec::new();
    let mut deleters = Vec::new();
    for (name, role) in clients {
        let held = table.privileges(acting(*role), database)?;
        if held.delete {
            deleters.push(name.as_str());
        }
        let mut updating = Writes::default();
        for (position, &column) in columns.iter().enumerate() {
            if held.update.on_column(column) {
                updating.update(position);
            }
        }
        if updating.updated.is_empty() {
            continue;
        }
        for (position, inputs) in &generated {
            if inputs.iter().any(|&input| updating.updates(input)) {
                updating.update(*position);
            }
        }
        match writes.iter_mut().find(|(writes, _)| *writes == updating) {
            Some((_, roles)) => roles.push(name.as_str()),
            None => writes.push((updating, vec![name.as_str()])),
        }
    }
    if !deleters.is_empty() {
        writes.push((deleting, deleters));
    }
    Ok(writes)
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
        let deployment = reporter.deployment();
        let clients = deployment
            .declares(Declaration::ClientRoles)
            .then(|| client_roles(database, deployment));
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
                    columns: foreign_key
                        .host_columns(database)?
                        .zip(foreign_key.referenced_columns(database)?)
                        .filter_map(|(host_column, referenced_column)| {
                            Some((
                                position(host, host_column)?,
                                position(referenced, referenced_column)?,
                            ))
                        })
                        .collect(),
                    on_update: foreign_key.on_update(database),
                    on_delete: foreign_key.on_delete(database),
                });
            }
        }
        let statements = statements(
            database,
            &tables,
            &columns,
            &keys,
            &into,
            clients.as_deref(),
        )?;
        for key in &keys {
            if key.foreign_key.deferral(database).is_deferrable() {
                continue;
            }
            let Some((statement, meeting)) = statements.iter().find_map(|statement| {
                between(key, &statement.rounds).map(|meeting| (statement, meeting))
            }) else {
                continue;
            };
            let roles: Vec<&str> = statements
                .iter()
                .filter(|other| {
                    other.root == statement.root
                        && other.deletes == statement.deletes
                        && between(key, &other.rounds).is_some()
                })
                .flat_map(|other| other.roles.iter().copied())
                .collect();
            let host = tables[key.host].table_name();
            let referenced = tables[key.referenced].table_name();
            let statement = statement.described(tables[statement.root].table_name(), &roles);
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

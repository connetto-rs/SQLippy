//! The columns that foreign keys and unique keys force rows known to exist
//! to hold one value in.

use crate::rules::truth_support::Truths;
use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
    mem, ptr,
    rc::Rc,
};

use sql_traits::{
    errors::LookupError,
    structs::{Assumption, IdentifierCase, Outcomes},
    traits::{CheckConstraintLike, ColumnLike, DatabaseLike, ForeignKeyLike, TableLike},
};
use sqlparser::ast::{Expr, Ident, IsNotNullSyntax, IsNullSyntax, ReferentialAction};

use crate::{
    deployment::Deployment,
    rules::{
        closed_set_support::same_identity,
        guarded_parent_support::Parent,
        key_support::{
            Key, KeyPairs, checked_each_statement, equality_keys, key_pairs, no_inheritors,
        },
        null_support::checked_assumptions,
        policy_support::{acting, client_roles},
    },
};

/// Pairs of columns of two rows.
pub(crate) type ColumnPairs<'db, DB> = Vec<(
    &'db <DB as DatabaseLike>::Column,
    &'db <DB as DatabaseLike>::Column,
)>;

/// The answers of [`TableFacts::forces`], by the column asked about and the
/// columns given to hold a value.
type ForcingAnswers<DB> = HashMap<
    (
        *const <DB as DatabaseLike>::Column,
        Vec<*const <DB as DatabaseLike>::Column>,
    ),
    bool,
>;

/// The unique keys telling rows of each table apart, by the table.
type TableKeys<'db, DB> = HashMap<*const <DB as DatabaseLike>::Table, Rc<[Key<'db, DB>]>>;

/// The columns the enforced and validated checks of each table involve, by
/// the table.
type CheckedColumns<'db, DB> =
    HashMap<*const <DB as DatabaseLike>::Table, Rc<[&'db <DB as DatabaseLike>::Column]>>;

/// The foreign keys each table declares, by the table.
type DeclaredKeys<'db, DB> =
    HashMap<*const <DB as DatabaseLike>::Table, Rc<[DeclaredKey<'db, DB>]>>;

/// The answers of [`TableFacts::committed_pairs`], by the foreign key.
type CommittedPairs<DB> = HashMap<*const <DB as DatabaseLike>::ForeignKey, Option<Rc<[bool]>>>;

/// The answers of [`TableFacts::keeps_referenced_row`], by the foreign key.
type KeptReferences<DB> = HashMap<*const <DB as DatabaseLike>::ForeignKey, bool>;

/// The answers of [`TableFacts::written_at_insert`], by the foreign key.
type WrittenReferences<DB> = HashMap<*const <DB as DatabaseLike>::ForeignKey, bool>;

/// A foreign key a table declares, with what the catalog tells of it, each
/// answer read on first use.
struct DeclaredKey<'db, DB: DatabaseLike> {
    foreign_key: &'db DB::ForeignKey,
    each_statement: OnceCell<bool>,
    pairs: OnceCell<KeyPairs<'db, DB>>,
    identical: OnceCell<Vec<bool>>,
}

impl<'db, DB: DatabaseLike> DeclaredKey<'db, DB> {
    /// [`checked_each_statement`] of the key.
    fn checked_each_statement(&self, database: &'db DB) -> Result<bool, LookupError> {
        read_once(&self.each_statement, || {
            checked_each_statement(database, self.foreign_key)
        })
        .copied()
    }

    /// [`key_pairs`] of the key.
    fn pairs(&self, database: &'db DB) -> Result<&KeyPairs<'db, DB>, LookupError> {
        read_once(&self.pairs, || key_pairs(database, self.foreign_key))
    }

    /// Whether the columns of each of [`Self::pairs`] have
    /// [`same_identity`].
    fn identical(&self, database: &'db DB) -> Result<&[bool], LookupError> {
        read_once(&self.identical, || {
            self.pairs(database)?
                .iter()
                .map(|(host, target)| same_identity(database, *host, *target))
                .collect()
        })
        .map(Vec::as_slice)
    }
}

/// The answer in `cell`, read by `read` when it holds none.
fn read_once<T>(
    cell: &OnceCell<T>,
    read: impl FnOnce() -> Result<T, LookupError>,
) -> Result<&T, LookupError> {
    if let Some(answer) = cell.get() {
        return Ok(answer);
    }
    let answer = read()?;
    Ok(cell.get_or_init(|| answer))
}

/// What the constraints of tables tell of their rows, each answer read once
/// and shared by every [`RowEqualities`] reading it.
pub(crate) struct TableFacts<'db, DB: DatabaseLike> {
    database: &'db DB,
    truths: Truths<'db, DB>,
    /// The deployment naming the client roles whose privileges may change a
    /// row before a deferred key checks it.
    deployment: &'db Deployment,
    forcing: RefCell<ForcingAnswers<DB>>,
    keys: RefCell<TableKeys<'db, DB>>,
    checked: RefCell<CheckedColumns<'db, DB>>,
    declared: RefCell<DeclaredKeys<'db, DB>>,
    committed: RefCell<CommittedPairs<DB>>,
    kept: RefCell<KeptReferences<DB>>,
    written: RefCell<WrittenReferences<DB>>,
}

impl<'db, DB: DatabaseLike> TableFacts<'db, DB> {
    /// No answers yet over `database`, deployed as `deployment`.
    pub(crate) fn new(truths: Truths<'db, DB>, deployment: &'db Deployment) -> Self {
        let database = truths.database();
        Self {
            database,
            truths,
            deployment,
            forcing: RefCell::new(HashMap::new()),
            keys: RefCell::new(HashMap::new()),
            checked: RefCell::new(HashMap::new()),
            declared: RefCell::new(HashMap::new()),
            committed: RefCell::new(HashMap::new()),
            kept: RefCell::new(HashMap::new()),
            written: RefCell::new(HashMap::new()),
        }
    }

    /// Whether the nullable `column` holds a value in every row whose `NOT
    /// NULL` columns and the nullable columns in `given`, of the same table
    /// and in the order it declares them, hold one, as the enforced and
    /// validated checks of its table force.
    fn forces(
        &self,
        column: &'db DB::Column,
        given: &[&'db DB::Column],
    ) -> Result<bool, LookupError> {
        let checked = self.checked_columns(column.table(self.database))?;
        if !checked.iter().any(|other| ptr::eq(*other, column)) {
            return Ok(false);
        }
        let given: Vec<&'db DB::Column> = given
            .iter()
            .copied()
            .filter(|held| checked.iter().any(|other| ptr::eq(*other, *held)))
            .collect();
        let key = (
            ptr::from_ref(column),
            given.iter().map(|other| ptr::from_ref(*other)).collect(),
        );
        if let Some(forced) = self.forcing.borrow().get(&key) {
            return Ok(*forced);
        }
        let forced = self.checks_force(column, &checked, &given)?;
        self.forcing.borrow_mut().insert(key, forced);
        Ok(forced)
    }

    /// Whether the enforced and validated checks of the table of the
    /// nullable `column` force it to hold a value while its `NOT NULL`
    /// columns and the columns in `given` hold one. The checks involve the
    /// columns in `checked`, and no other column bears on them.
    fn checks_force(
        &self,
        column: &'db DB::Column,
        checked: &[&'db DB::Column],
        given: &[&'db DB::Column],
    ) -> Result<bool, LookupError> {
        let database = self.database;
        let table = column.table(database);
        let mut assumptions = checked_assumptions(database, table)?;
        let mut valued = Vec::new();
        for other in checked {
            if !other.is_nullable(database)? || given.iter().any(|held| ptr::eq(*held, *other)) {
                valued.push(Expr::IsNotNull {
                    expr: Box::new(quoted(&other.stored_column_name())),
                    syntax: IsNotNullSyntax::IsNotNull,
                });
            }
        }
        assumptions.extend(valued.iter().map(|expression| Assumption::Expression {
            expression,
            outcomes: Outcomes::TRUE,
        }));
        let null = Expr::IsNull {
            expr: Box::new(quoted(&column.stored_column_name())),
            syntax: IsNullSyntax::IsNull,
        };
        Ok(!self
            .truths
            .truth_under(table, &null, IdentifierCase::AsWritten, &assumptions)?
            .outcomes
            .truth)
    }

    /// The columns the enforced and validated checks of `table` involve.
    fn checked_columns(&self, table: &'db DB::Table) -> Result<Rc<[&'db DB::Column]>, LookupError> {
        if let Some(checked) = self.checked.borrow().get(&ptr::from_ref(table)) {
            return Ok(Rc::clone(checked));
        }
        let database = self.database;
        let mut checked: Vec<&'db DB::Column> = Vec::new();
        for check in table.check_constraints(database)? {
            if !check.is_enforced() || !check.is_validated(database)? {
                continue;
            }
            for column in check.columns(database)? {
                if !checked.iter().any(|other| ptr::eq(*other, column)) {
                    checked.push(column);
                }
            }
        }
        let checked: Rc<[&'db DB::Column]> = checked.into();
        self.checked
            .borrow_mut()
            .insert(ptr::from_ref(table), Rc::clone(&checked));
        Ok(checked)
    }

    /// The unique keys telling rows of `table` apart, none when another
    /// table inherits from it.
    fn keys(&self, table: &'db DB::Table) -> Result<Rc<[Key<'db, DB>]>, LookupError> {
        if let Some(keys) = self.keys.borrow().get(&ptr::from_ref(table)) {
            return Ok(Rc::clone(keys));
        }
        let keys: Rc<[Key<'db, DB>]> = if no_inheritors(self.database, table)? {
            equality_keys(self.truths, table)?.into()
        } else {
            Rc::from([])
        };
        self.keys
            .borrow_mut()
            .insert(ptr::from_ref(table), Rc::clone(&keys));
        Ok(keys)
    }

    /// The foreign keys `table` declares, in order.
    fn declared_keys(
        &self,
        table: &'db DB::Table,
    ) -> Result<Rc<[DeclaredKey<'db, DB>]>, LookupError> {
        if let Some(declared) = self.declared.borrow().get(&ptr::from_ref(table)) {
            return Ok(Rc::clone(declared));
        }
        let declared: Rc<[DeclaredKey<'db, DB>]> = table
            .foreign_keys(self.database)?
            .map(|foreign_key| DeclaredKey {
                foreign_key,
                each_statement: OnceCell::new(),
                pairs: OnceCell::new(),
                identical: OnceCell::new(),
            })
            .collect();
        self.declared
            .borrow_mut()
            .insert(ptr::from_ref(table), Rc::clone(&declared));
        Ok(declared)
    }

    /// Which column pairs of the deferrable `foreign_key`, in the order of
    /// [`key_pairs`], hold one value in a stored row the key checks and in
    /// the row it references, or `None` when the stored row may reference
    /// no row. The stored row met the key when its transaction committed,
    /// but the transaction reading it may have changed either row since,
    /// with the check postponed to its own commit. An update of a referenced
    /// column under `NO ACTION` loses that pair. An update of a host column,
    /// an update of a referenced column under `SET DEFAULT`, or a deletion
    /// under `NO ACTION` or `SET DEFAULT` loses every pair. Other actions run
    /// at once. Changes are those a client role holds the privilege for. The
    /// key must be enforced and validated, and nothing may inherit from its
    /// table.
    pub(crate) fn committed_pairs(
        &self,
        foreign_key: &'db DB::ForeignKey,
    ) -> Result<Option<Rc<[bool]>>, LookupError> {
        if let Some(held) = self.committed.borrow().get(&ptr::from_ref(foreign_key)) {
            return Ok(held.clone());
        }
        let held = self.read_committed_pairs(foreign_key)?;
        self.committed
            .borrow_mut()
            .insert(ptr::from_ref(foreign_key), held.clone());
        Ok(held)
    }

    /// [`Self::committed_pairs`], read from the catalog.
    fn read_committed_pairs(
        &self,
        foreign_key: &'db DB::ForeignKey,
    ) -> Result<Option<Rc<[bool]>>, LookupError> {
        let database = self.database;
        let host = foreign_key.host_table(database);
        if !foreign_key.is_enforced(database)
            || !foreign_key.is_validated(database)?
            || !no_inheritors(database, host)?
        {
            return Ok(None);
        }
        let referenced = foreign_key.referenced_table(database)?;
        let pairs = key_pairs(database, foreign_key)?;
        let on_update = foreign_key.on_update(database);
        let deferred_deletion = matches!(
            foreign_key.on_delete(database),
            ReferentialAction::NoAction | ReferentialAction::SetDefault
        );
        let mut held = vec![true; pairs.len()];
        for (_, role) in client_roles(database, self.deployment) {
            let on_host = host.privileges(acting(role), database)?;
            let on_referenced = referenced.privileges(acting(role), database)?;
            if (deferred_deletion && on_referenced.delete)
                || pairs
                    .iter()
                    .any(|(column, _)| on_host.update.on_column(column))
            {
                return Ok(None);
            }
            for ((_, target), kept) in pairs.iter().zip(&mut held) {
                if !on_referenced.update.on_column(target) {
                    continue;
                }
                match on_update {
                    ReferentialAction::NoAction => *kept = false,
                    ReferentialAction::SetDefault => return Ok(None),
                    _ => {}
                }
            }
        }
        Ok(Some(held.into()))
    }

    /// Whether the row a stored row references through `foreign_key` is the
    /// one it referenced when stored, or the writer's own update of it, and
    /// never a row the writer put in its place. No client role may delete
    /// from the referenced table, or the key's `ON DELETE` is `CASCADE` or
    /// `RESTRICT`, which take the stored row away or refuse at once. Under
    /// `NO ACTION` one statement may delete the row and insert another with
    /// the same key, and `SET NULL` and `SET DEFAULT` rewrite the stored
    /// row.
    fn keeps_referenced_row(&self, foreign_key: &'db DB::ForeignKey) -> Result<bool, LookupError> {
        if let Some(kept) = self.kept.borrow().get(&ptr::from_ref(foreign_key)) {
            return Ok(*kept);
        }
        let database = self.database;
        let mut kept = matches!(
            foreign_key.on_delete(database),
            ReferentialAction::Cascade | ReferentialAction::Restrict
        );
        if !kept {
            let referenced = foreign_key.referenced_table(database)?;
            kept = true;
            for (_, role) in client_roles(database, self.deployment) {
                if referenced.privileges(acting(role), database)?.delete {
                    kept = false;
                    break;
                }
            }
        }
        self.kept
            .borrow_mut()
            .insert(ptr::from_ref(foreign_key), kept);
        Ok(kept)
    }

    /// Whether a trigger of the table holding the deferrable `foreign_key`
    /// writes the row the key references at the end of each statement
    /// inserting a row, as [`Parent::written_after_insert`] reads it, so that
    /// a row the writer inserted met the key as a stored row did.
    fn written_at_insert(&self, foreign_key: &'db DB::ForeignKey) -> Result<bool, LookupError> {
        if let Some(written) = self.written.borrow().get(&ptr::from_ref(foreign_key)) {
            return Ok(*written);
        }
        let parent = Parent::new(
            self.truths,
            foreign_key.host_table(self.database),
            foreign_key,
        )?;
        let written = parent.written_after_insert()?;
        self.written
            .borrow_mut()
            .insert(ptr::from_ref(foreign_key), written);
        Ok(written)
    }
}

/// Rows known to exist, with the columns they hold one value in. A foreign
/// key that checks a row adds the row it references, holding the values of
/// its host columns, and two rows of one table that hold the same values in
/// a unique key are one row, holding the same value in every column.
pub(crate) struct RowEqualities<'f, 'db, DB: DatabaseLike> {
    database: &'db DB,
    facts: &'f TableFacts<'db, DB>,
    /// The rows added as known, followed by the rows foreign keys reach.
    rows: Vec<Known<'db, DB>>,
    /// The number of rows added as known.
    known: usize,
    /// The cell each cell was joined to, or the cell itself when it stands
    /// for the cells holding its value.
    joined: Vec<usize>,
    /// Whether the cells a standing cell stands for hold a value, never
    /// `NULL`.
    valued: Vec<bool>,
    /// Whether a cell a standing cell stands for is one of a known row.
    of_known: Vec<bool>,
    /// The tables of the rows so far.
    met: Vec<&'db DB::Table>,
    /// The number of foreign keys the tables met declare.
    limit: usize,
}

/// A row known to exist.
struct Known<'db, DB: DatabaseLike> {
    table: &'db DB::Table,
    /// The number of foreign keys followed to reach the row.
    depth: usize,
    /// The row a foreign key was followed from to reach this one, none for
    /// a row added as known.
    reached_from: Option<usize>,
    /// The column of each cell of the row, in the order they were made, none
    /// once the row turned out to be another.
    cells: Vec<(&'db DB::Column, usize)>,
    /// The row this one turned out to be, whose cells it shares.
    same_as: Option<usize>,
    /// The positions among the foreign keys of its table of those followed
    /// from it.
    followed: Vec<usize>,
    /// Whether the row is stored, one a unique key or foreign key of the
    /// write matches or one such a row references, whose deferrable keys
    /// [`TableFacts::committed_pairs`] reads. Another row reads them so only
    /// when [`TableFacts::written_at_insert`] holds.
    stored: bool,
}

impl<'f, 'db, DB: DatabaseLike> RowEqualities<'f, 'db, DB> {
    /// No rows, reading the constraints of tables through `facts`.
    pub(crate) fn new(facts: &'f TableFacts<'db, DB>) -> Self {
        Self {
            database: facts.database,
            facts,
            rows: Vec::new(),
            known: 0,
            joined: Vec::new(),
            valued: Vec::new(),
            of_known: Vec::new(),
            met: Vec::new(),
            limit: 0,
        }
    }

    /// Adds a row of `table` known to exist, before any is followed, and
    /// returns its index.
    pub(crate) fn add(&mut self, table: &'db DB::Table) -> usize {
        self.known += 1;
        self.push(table, 0, None)
    }

    /// Adds a stored row of `table`, before any is followed, and returns its
    /// index. Such a row committed past every deferred key it holds, or the
    /// writer's own transaction wrote it, so it also follows its deferrable
    /// keys as far as [`TableFacts::committed_pairs`] allows. A row the
    /// written row's check reads may be one the writer wrote with its
    /// deferred keys unchecked, and is added by [`Self::add`], following a
    /// deferrable key only where [`TableFacts::written_at_insert`] holds.
    pub(crate) fn add_stored(&mut self, table: &'db DB::Table) -> usize {
        let row = self.add(table);
        self.rows[row].stored = true;
        row
    }

    /// Adds a row of `table` reached through `depth` foreign keys, the last
    /// followed from `reached_from`.
    fn push(&mut self, table: &'db DB::Table, depth: usize, reached_from: Option<usize>) -> usize {
        self.rows.push(Known {
            table,
            depth,
            reached_from,
            cells: Vec::new(),
            same_as: None,
            followed: Vec::new(),
            stored: false,
        });
        self.rows.len() - 1
    }

    /// States that `column` of `row` and `other_column` of `other` hold one
    /// value, never `NULL`, each named by its stored name. A column its
    /// table lacks states nothing.
    pub(crate) fn equate(
        &mut self,
        row: usize,
        column: &str,
        other: usize,
        other_column: &str,
    ) -> Result<(), LookupError> {
        let (Some(column), Some(other_column)) =
            (self.column(row, column)?, self.column(other, other_column)?)
        else {
            return Ok(());
        };
        let left = self.cell_of(row, column)?;
        let right = self.cell_of(other, other_column)?;
        self.join(left, right);
        self.hold_value(left);
        Ok(())
    }

    /// States that `column` of `row` holds a value, never `NULL`.
    pub(crate) fn hold(&mut self, row: usize, column: &'db DB::Column) -> Result<(), LookupError> {
        let cell = self.cell_of(row, column)?;
        self.hold_value(cell);
        Ok(())
    }

    /// Follows every foreign key that checks a row and joins every two rows
    /// one unique key tells are one, until neither adds anything. A row a
    /// foreign key reached follows only a foreign key one of whose host
    /// columns holds a value of a known row, none while it
    /// [`Self::repeats_ancestor`], and lies within as many foreign keys of a
    /// known row as the tables met so far declare, which bounds a cycle of
    /// foreign keys every row holds a value in.
    pub(crate) fn close(&mut self) -> Result<(), LookupError> {
        loop {
            let mut changed = false;
            for row in 0..self.rows.len() {
                let table = self.rows[row].table;
                if !self.met.iter().any(|met| ptr::eq(*met, table)) {
                    self.met.push(table);
                    self.limit += self.facts.declared_keys(table)?.len();
                }
            }
            for row in 0..self.rows.len() {
                changed |= self.follow(row)?;
            }
            for row in 0..self.rows.len() {
                for other in row + 1..self.rows.len() {
                    changed |= self.identify(row, other)?;
                }
            }
            if !changed {
                return Ok(());
            }
        }
    }

    /// Each column of `row` paired with the first column of `other`, in the
    /// order its table declares them, holding the same value.
    pub(crate) fn shared_columns(
        &self,
        row: usize,
        other: usize,
    ) -> Result<ColumnPairs<'db, DB>, LookupError> {
        self.pairs(row, other, false)
    }

    /// [`Self::shared_columns`] holding a value, never `NULL`.
    pub(crate) fn valued_shared_columns(
        &self,
        row: usize,
        other: usize,
    ) -> Result<ColumnPairs<'db, DB>, LookupError> {
        self.pairs(row, other, true)
    }

    /// [`Self::shared_columns`], only those holding a value when `valued`.
    fn pairs(
        &self,
        row: usize,
        other: usize,
        valued: bool,
    ) -> Result<ColumnPairs<'db, DB>, LookupError> {
        let database = self.database;
        let mut shared = Vec::new();
        for column in self.rows[row].table.columns(database)? {
            let Some(cell) = self
                .find_cell(row, column)
                .filter(|cell| !valued || self.holds_value(*cell))
            else {
                continue;
            };
            for candidate in self.rows[other].table.columns(database)? {
                if self
                    .find_cell(other, candidate)
                    .is_some_and(|found| self.root(found) == self.root(cell))
                {
                    shared.push((column, candidate));
                    break;
                }
            }
        }
        Ok(shared)
    }

    /// Whether a row of `table` holds, in the first column of each of
    /// `columns`, the value `row` holds in the second, each named by its
    /// stored name. A column of `row` no equality names holds a value no
    /// other row is known to hold.
    pub(crate) fn holds_row_of(
        &self,
        table: &DB::Table,
        row: usize,
        columns: &[(&str, &str)],
    ) -> Result<bool, LookupError> {
        let mut held = Vec::with_capacity(columns.len());
        for (_, own) in columns {
            held.push(self.root_of(row, own)?);
        }
        for (candidate, known) in self.rows.iter().enumerate() {
            if !ptr::eq(known.table, table) || known.same_as.is_some() {
                continue;
            }
            let mut holds = true;
            for ((name, _), root) in columns.iter().zip(&held) {
                holds = root.is_some() && self.root_of(candidate, name)? == *root;
                if !holds {
                    break;
                }
            }
            if holds {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The root of the cell of the column of `row` stored as `name`, when an
    /// equality names it.
    fn root_of(&self, row: usize, name: &str) -> Result<Option<usize>, LookupError> {
        Ok(self
            .column(row, name)?
            .and_then(|column| self.find_cell(row, column))
            .map(|cell| self.root(cell)))
    }

    /// Follows each foreign key that checks `row` and was not followed from
    /// it, when `row` lies within as many foreign keys of a known row as the
    /// tables met declare, and returns whether one was followed. A key
    /// checks the row when every host column holds a value, as the table's
    /// checks may force a host column to given the others, or one does under
    /// `MATCH FULL`, and every host column then holds the value of the
    /// referenced column it pairs with, compared by identity. A row a
    /// foreign key reached follows a key only when one of its host columns
    /// holds a value of a known row. A stored row also follows a deferrable
    /// key, through the pairs [`TableFacts::committed_pairs`] keeps, and so
    /// does any row when [`TableFacts::written_at_insert`] holds. The row it
    /// references is stored too when the row is, the pairs kept name one row
    /// and [`TableFacts::keeps_referenced_row`] holds.
    fn follow(&mut self, row: usize) -> Result<bool, LookupError> {
        let Known {
            table,
            depth,
            same_as,
            ..
        } = self.rows[row];
        let database = self.database;
        if same_as.is_some() || depth >= self.limit || self.repeats_ancestor(row)? {
            return Ok(false);
        }
        let mut changed = false;
        for (position, declared) in self.facts.declared_keys(table)?.iter().enumerate() {
            if self.rows[row].followed.contains(&position) {
                continue;
            }
            let foreign_key = declared.foreign_key;
            let kept = if declared.checked_each_statement(database)? {
                None
            } else if (self.rows[row].stored || self.facts.written_at_insert(foreign_key)?)
                && let Some(kept) = self.facts.committed_pairs(foreign_key)?
            {
                Some(kept)
            } else {
                continue;
            };
            let pairs = declared.pairs(database)?;
            if row >= self.known
                && !pairs.iter().any(|(host, _)| {
                    self.find_cell(row, host)
                        .is_some_and(|cell| self.holds_known_value(cell))
                })
            {
                continue;
            }
            let mut hosts = Vec::with_capacity(pairs.len());
            for (host, _) in pairs {
                hosts.push(self.cell_of(row, host)?);
            }
            if !self.checks_row(row, foreign_key.match_full(database), pairs, &hosts)? {
                continue;
            }
            self.rows[row].followed.push(position);
            let referenced_table = foreign_key.referenced_table(database)?;
            let referenced = self.push(referenced_table, depth + 1, Some(row));
            self.rows[referenced].stored = self.rows[row].stored
                && self.names_one_row(referenced_table, pairs, kept.as_deref())?
                && self.facts.keeps_referenced_row(foreign_key)?;
            let identical = declared.identical(database)?;
            for (index, ((_, target), cell)) in pairs.iter().zip(hosts).enumerate() {
                self.hold_value(cell);
                if kept.as_ref().is_some_and(|kept| !kept[index]) {
                    continue;
                }
                let target_cell = self.cell_of(referenced, target)?;
                self.hold_value(target_cell);
                if identical[index] {
                    self.join(cell, target_cell);
                }
            }
            changed = true;
        }
        Ok(changed)
    }

    /// Whether a row `row` was reached through is of its table, holds the
    /// same values of known rows in the same columns, and holds a value in
    /// every column `row` does. The keys of `row` then reach rows like those
    /// the keys of that ancestor reach, so a table referencing itself through
    /// several keys that share a column would multiply them at every step.
    fn repeats_ancestor(&self, row: usize) -> Result<bool, LookupError> {
        let mut reached_from = self.rows[row].reached_from;
        while let Some(ancestor) = reached_from {
            let ancestor = self.canonical(ancestor);
            if self.repeats(row, ancestor)? {
                return Ok(true);
            }
            reached_from = self.rows[ancestor].reached_from;
        }
        Ok(false)
    }

    /// Whether `row` tells no more of known rows than `ancestor`, as
    /// [`Self::repeats_ancestor`] reads it.
    fn repeats(&self, row: usize, ancestor: usize) -> Result<bool, LookupError> {
        let (own, other) = (&self.rows[row], &self.rows[ancestor]);
        if !ptr::eq(own.table, other.table) || (own.stored && !other.stored) {
            return Ok(false);
        }
        let known_value = |row: usize, column: &DB::Column| {
            self.find_cell(row, column)
                .map(|cell| self.root(cell))
                .filter(|root| self.of_known[*root])
        };
        for (column, _) in own.cells.iter().chain(&other.cells) {
            if known_value(row, column) != known_value(ancestor, column) {
                return Ok(false);
            }
        }
        for (column, cell) in &own.cells {
            if self.holds_value(*cell)
                && column.is_nullable(self.database)?
                && !self
                    .find_cell(ancestor, column)
                    .is_some_and(|cell| self.holds_value(cell))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the referenced columns of `pairs` that `kept` marks, every
    /// one when `kept` is `None`, hold the values of one row of `table`, as
    /// those of every pair do and those covering a unique key of `table` do.
    /// A referenced column outside them may have changed since the row was
    /// stored.
    fn names_one_row(
        &self,
        table: &'db DB::Table,
        pairs: &[(&'db DB::Column, &'db DB::Column)],
        kept: Option<&[bool]>,
    ) -> Result<bool, LookupError> {
        let Some(kept) = kept.filter(|kept| kept.contains(&false)) else {
            return Ok(true);
        };
        Ok(self.facts.keys(table)?.iter().any(|key| {
            !key.is_empty()
                && key.iter().all(|column| {
                    pairs
                        .iter()
                        .zip(kept)
                        .any(|((_, target), held)| *held && ptr::eq(*target, *column))
                })
        }))
    }

    /// Whether a foreign key over `pairs`, under `MATCH FULL` when `full` is
    /// set, checks `row`, whose cell of each host column is in `hosts`, as
    /// it does when one host column holds a value under `MATCH FULL` and
    /// every one does otherwise. The table's checks are read only for host
    /// columns whose cell holds no value, while too few hold one.
    fn checks_row(
        &self,
        row: usize,
        full: bool,
        pairs: &[(&'db DB::Column, &'db DB::Column)],
        hosts: &[usize],
    ) -> Result<bool, LookupError> {
        let needed = if full { 1 } else { hosts.len() };
        let mut valued = hosts.iter().filter(|cell| self.holds_value(**cell)).count();
        for ((host, _), cell) in pairs.iter().zip(hosts) {
            if valued >= needed {
                break;
            }
            if self.holds_value(*cell) {
                continue;
            }
            if self.checks_force_value(row, host)? {
                valued += 1;
            } else if !full {
                return Ok(false);
            }
        }
        Ok(valued >= needed)
    }

    /// Whether `column` of `row` holds a value, as the enforced and
    /// validated checks of its table force while every `NOT NULL` column and
    /// every column of `row` whose cell holds a value hold one.
    fn checks_force_value(&self, row: usize, column: &'db DB::Column) -> Result<bool, LookupError> {
        let row = self.canonical(row);
        let mut given = Vec::new();
        for other in self.rows[row].table.columns(self.database)? {
            if other.is_nullable(self.database)?
                && self
                    .find_cell(row, other)
                    .is_some_and(|cell| self.holds_value(cell))
            {
                given.push(other);
            }
        }
        self.facts.forces(column, &given)
    }

    /// Joins `other` into `row` when both are rows of one table nothing
    /// inherits from, holding the same values in every column of one of its
    /// unique keys, and returns whether it did.
    fn identify(&mut self, row: usize, other: usize) -> Result<bool, LookupError> {
        let table = self.rows[row].table;
        if self.rows[row].same_as.is_some()
            || self.rows[other].same_as.is_some()
            || !ptr::eq(table, self.rows[other].table)
        {
            return Ok(false);
        }
        let agree = self
            .facts
            .keys(table)?
            .iter()
            .any(|key| !key.is_empty() && self.key_agrees(row, other, key));
        if !agree {
            return Ok(false);
        }
        self.rows[other].same_as = Some(row);
        self.rows[row].depth = self.rows[row].depth.min(self.rows[other].depth);
        self.rows[row].stored |= self.rows[other].stored;
        for (column, cell) in mem::take(&mut self.rows[other].cells) {
            let kept = self.cell_of(row, column)?;
            self.join(kept, cell);
        }
        Ok(true)
    }

    /// Whether `row` and `other` hold one value, never `NULL`, in every
    /// column of `key`.
    fn key_agrees(&self, row: usize, other: usize, key: &[&'db DB::Column]) -> bool {
        key.iter().all(|column| {
            match (self.find_cell(row, column), self.find_cell(other, column)) {
                (Some(left), Some(right)) => {
                    self.root(left) == self.root(right) && self.holds_value(left)
                }
                _ => false,
            }
        })
    }

    /// The column of the table of `row` stored as `name`.
    fn column(&self, row: usize, name: &str) -> Result<Option<&'db DB::Column>, LookupError> {
        Ok(self.rows[row]
            .table
            .columns(self.database)?
            .find(|column| column.stored_column_name() == name))
    }

    /// The row `row` turned out to be, or `row` itself.
    fn canonical(&self, mut row: usize) -> usize {
        while let Some(same) = self.rows[row].same_as {
            row = same;
        }
        row
    }

    /// The cell of `column` of `row`, or of the row it turned out to be, when
    /// one was made.
    fn find_cell(&self, row: usize, column: &DB::Column) -> Option<usize> {
        self.rows[self.canonical(row)]
            .cells
            .iter()
            .find(|(own, _)| ptr::eq(*own, column))
            .map(|(_, cell)| *cell)
    }

    /// The cell of `column` of `row`, or of the row it turned out to be, made
    /// when missing, holding a value when the column is `NOT NULL`.
    fn cell_of(&mut self, row: usize, column: &'db DB::Column) -> Result<usize, LookupError> {
        if let Some(cell) = self.find_cell(row, column) {
            return Ok(cell);
        }
        let valued = !column.is_nullable(self.database)?;
        let row = self.canonical(row);
        let cell = self.joined.len();
        self.rows[row].cells.push((column, cell));
        self.joined.push(cell);
        self.valued.push(valued);
        self.of_known.push(row < self.known);
        Ok(cell)
    }

    /// The cell standing for the cells holding the value of `cell`.
    fn root(&self, mut cell: usize) -> usize {
        while self.joined[cell] != cell {
            cell = self.joined[cell];
        }
        cell
    }

    /// Whether `cell` holds a value.
    fn holds_value(&self, cell: usize) -> bool {
        self.valued[self.root(cell)]
    }

    /// Whether `cell` holds the value of a column of a known row.
    fn holds_known_value(&self, cell: usize) -> bool {
        self.of_known[self.root(cell)]
    }

    /// States that `cell` holds a value.
    fn hold_value(&mut self, cell: usize) {
        let root = self.root(cell);
        self.valued[root] = true;
    }

    /// States that `left` and `right` hold one value.
    fn join(&mut self, left: usize, right: usize) {
        let (left, right) = (self.root(left), self.root(right));
        if left != right {
            self.joined[right] = left;
            self.valued[left] |= self.valued[right];
            self.of_known[left] |= self.of_known[right];
        }
    }
}

/// A reference to the column stored as `name`.
fn quoted(name: &str) -> Expr {
    Expr::Identifier(Ident::with_quote('"', name))
}

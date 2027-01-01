//! Whether a key a client role writes tells it if a row it cannot read
//! exists, shared by the foreign key and unique key existence oracles.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use sqlparser_expr_eval::predicate::{conjuncts, disjuncts, is_column_reference, unwrapped};
use sqlparser_expr_eval::{
    predicate::{
        Columns, Condition, Operand, clause_implies, column_of, exclusion, filters_nothing,
        is_column, membership, query_members, reads_column_or_parameter, witnessed, yields_per_row,
    },
    syntax::unnest,
};
use std::{
    borrow::Cow,
    cell::{Cell, OnceCell, RefCell},
    collections::{HashMap, HashSet},
    convert::Infallible,
    ops::ControlFlow,
    ptr,
    rc::Rc,
    slice,
};

use sql_traits::{
    errors::{LookupError, RowSecurityError},
    structs::{
        Assumption, ColumnDefinitionScope, ColumnPrivilege, ColumnScope, ExpressionScope, GateTerm,
        IdentifierCase, Outcomes, RowGate, RowSecurity, RowStatement, RowVersion, TargetName,
        WrittenCall,
    },
    traits::{
        CheckConstraintLike, ColumnLike, DatabaseLike, ForeignKeyLike, FunctionLike, TableLike,
    },
    utils::admits,
    utils::identifier_resolution::normalize_identifier,
    utils::walk::{walk, walk_expressions, walk_mut, walk_relations},
};
use sqlparser::{
    ast::{
        BinaryOperator, Cte, Distinct, Expr, Function, FunctionArguments, FunctionSecurity, Ident,
        InTarget, IsNullSyntax, JoinConstraint, JoinOperator, ObjectName, Query, Select,
        SelectItem, SelectItemQualifiedWildcardKind, SetExpr, SetOperator, TableAlias, TableFactor,
        Value, Visitor, VisitorMut, With, helpers::attached_token::AttachedToken,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::{
    deployment::Deployment,
    rules::{
        closed_set_support::{names_cast_column, names_column, same_identity, stored_name},
        consumed_key_support::{Consumption, column_named},
        cte_support::{WithScopes, modifies_data, stored_table},
        grant_support::schema_of,
        helper_set_support::{HelperSets, recursive_walk, yielding_arms},
        key_support::{equality_keys, instances, named},
        ladder_support::{called, defaulted_arguments, defaulted_relation_arguments},
        null_support::{checked_assumptions, may_hold_null, may_hold_null_where, null_test},
        policy_read_support::{reads_every_row, sublink_reads},
        policy_support::{
            acting, client_roles, equated, evaluates_every_term, is_contradiction, is_tautology,
        },
        row_equality_support::{ColumnPairs, RowEqualities, TableFacts},
        set_call_support::listing_every_column,
        volatility_support::runs_volatile_in,
        walk_support::holds_subquery,
    },
};

/// The row security `role` meets running `statement` on `table`, or `None`
/// when the schema cannot settle it for the role.
pub(crate) fn row_security<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    statement: RowStatement,
    role: Option<&'db DB::Role>,
) -> Result<Option<RowSecurity<'db, DB::Policy>>, LookupError> {
    match table.row_security(statement, acting(role), database) {
        Ok(security) => Ok(Some(security)),
        Err(RowSecurityError::Lookup(error)) => Err(error),
        Err(_) => Ok(None),
    }
}

/// Whether the `SELECT` policies of `table` in `security`, which `role`
/// meets, leave some row out. Policies the role may not evaluate leave out
/// every row.
pub(crate) fn hides_rows<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    table: &DB::Table,
    role: Option<&DB::Role>,
    security: &RowSecurity<'_, DB::Policy>,
) -> Result<bool, LookupError> {
    leaves_rows_out(truths.database(), role, security, |clause| {
        is_tautology(truths, table, clause)
    })
}

/// Whether a role writing `table` through `statement` may write a row
/// holding `NULL` in one of `columns`, or may not read some stored one, as
/// its policies and the table's enforced and validated checks tell. `read`
/// holds the `SELECT` policies the role meets, in which a condition the
/// write's check also states holds for every row when it reads no column and
/// runs no `VOLATILE` function.
pub(crate) fn opens_null_rows<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    table: &DB::Table,
    statement: RowStatement,
    written: RowVersion,
    role: Option<&DB::Role>,
    read: &RowSecurity<'_, DB::Policy>,
    columns: &[&DB::Column],
) -> Result<bool, LookupError> {
    let database = truths.database();
    let security = row_security(database, table, statement, role)?;
    let Some(gates) = security.as_ref().and_then(RowSecurity::gates) else {
        return Ok(true);
    };
    let gates: Vec<_> = gates.iter().filter(|gate| gate.row() == written).collect();
    let mut constant = Vec::new();
    for condition in gates.iter().flat_map(|gate| required(gate)) {
        if !reads_any_column(condition)
            && !runs_volatile_in(
                database,
                &ExpressionScope::Table(table),
                IdentifierCase::AsWritten,
                condition,
            )?
        {
            constant.push(condition);
        }
    }
    for column in columns {
        let mut admitted = true;
        for gate in &gates {
            admitted = admitted && admits_null(truths, gate, column)?;
        }
        if admitted {
            return Ok(true);
        }
        let null = null_test(*column, true);
        let mut assumptions = checked_assumptions(database, table)?;
        assumptions.push(Assumption::Expression {
            expression: &null,
            outcomes: Outcomes::TRUE,
        });
        if leaves_rows_out(database, role, read, |clause| {
            for condition in conjuncts(clause) {
                if constant.contains(&condition) {
                    continue;
                }
                if !holds_under(truths, table, condition, &assumptions)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether every row of `table` meeting `assumptions` meets `condition`.
fn holds_under<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    table: &DB::Table,
    condition: &Expr,
    assumptions: &[Assumption<'_, DB>],
) -> Result<bool, LookupError> {
    let outcomes = truths
        .truth_under(table, condition, IdentifierCase::AsWritten, assumptions)?
        .outcomes;
    Ok(!outcomes.falsity && !outcomes.null)
}

/// The conjuncts every row `gate` admits meets, those of its restrictive
/// clauses and those its permissive clauses share.
fn required<'t, P>(gate: &'t RowGate<'_, P>) -> Vec<&'t Expr> {
    let mut required: Vec<&Expr> = clauses(gate.restrictive())
        .into_iter()
        .flat_map(conjuncts)
        .collect();
    if let [first, rest @ ..] = clauses(gate.permissive()).as_slice() {
        required.extend(
            conjuncts(first)
                .into_iter()
                .filter(|shared| rest.iter().all(|clause| conjuncts(clause).contains(shared))),
        );
    }
    required
}

/// Whether `gate` admits a row holding `NULL` in `column` that the enforced
/// and validated checks of its table admit.
fn admits_null<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    gate: &RowGate<'_, DB::Policy>,
    column: &DB::Column,
) -> Result<bool, LookupError> {
    let mut held = clauses(gate.restrictive());
    let restricted = held.len();
    for clause in clauses(gate.permissive()) {
        held.truncate(restricted);
        held.push(clause);
        if may_hold_null_where(truths, column, &held)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the policies in `security`, which `role` meets, leave some row
/// out of those `admits_all` tells whether a clause admits every one of.
/// Policies the role may not evaluate leave out every row.
fn leaves_rows_out<DB: DatabaseLike>(
    database: &DB,
    role: Option<&DB::Role>,
    security: &RowSecurity<'_, DB::Policy>,
    admits_all: impl Fn(&Expr) -> Result<bool, LookupError>,
) -> Result<bool, LookupError> {
    let Some(gates) = security.gates() else {
        // An exempt role reads every row, and a refused read reads none.
        return Ok(security.infinite_recursion().is_some());
    };
    if !evaluates_every_term(database, role, gates)? {
        return Ok(true);
    }
    for gate in gates {
        let mut admitted = false;
        for term in gate.permissive() {
            if admits_all(term.expression().expression())? {
                admitted = true;
                break;
            }
        }
        for term in gate.restrictive() {
            if !admits_all(term.expression().expression())? {
                admitted = false;
            }
        }
        if !admitted {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What one arm of a query yields in a column of its output.
#[derive(Clone, Default)]
struct Origin {
    /// The row of the arm the value is a column of, and the stored name of
    /// that column.
    row: Option<(usize, String)>,
    /// Sets the value is one of.
    members: Vec<Expr>,
}

/// A row an arm of a query reads, with what its filters state of it.
struct Row<'db, DB: DatabaseLike> {
    table: &'db DB::Table,
    /// Conditions the row meets, over the stored names of its columns.
    facts: Vec<Expr>,
    /// Whether the row was read under the writer's own policies.
    read_by_writer: bool,
    /// Each column of the row whose value the arm keeps only when no row of
    /// the parent holds it, with the stored name of that column of the
    /// parent.
    unheld: Vec<(String, String)>,
    /// The columns the arm's filters draw from the rows of a relation, and
    /// the disjunctions holding such a filter, which
    /// [`Confinement::entails`] expands.
    stated: Vec<Open<'db, DB>>,
}

impl<DB: DatabaseLike> Row<'_, DB> {
    /// The disjunctions stated of the row that are facts of it.
    fn either_facts(&self) -> impl Iterator<Item = &Expr> {
        self.stated.iter().filter_map(|open| match open {
            Open::Either {
                fact: Some(fact), ..
            } => Some(fact.as_ref()),
            Open::Either { .. } | Open::Drawn(_) => None,
        })
    }
}

/// One arm of a query, with where each output column comes from and the
/// rows the arm reads.
struct Arm<'db, DB: DatabaseLike> {
    outputs: Vec<Origin>,
    rows: Vec<Row<'db, DB>>,
    /// For each row of a call the arm draws several outputs from, those
    /// outputs by position, each with the set the values of its column of
    /// the call lie in.
    calls: Vec<Vec<(usize, Expr)>>,
    /// The rows of calls the arm draws outputs from without reading the
    /// called body.
    drawn_calls: Vec<DrawnCall<'db, DB>>,
    /// The pairs of columns of two of `rows` an equality the arm filters on
    /// holds one value in, never `NULL`.
    equal: Vec<ColumnEquality>,
    /// Whether the arm yields a row only for rows its `FROM` and filters
    /// leave, as [`yields_per_row`] tells of each select it is read through.
    witnessed: bool,
    /// What [`Confinement::entails`] settled of the rows of every arm of the
    /// same [`ArmShape`], looked up on first use.
    proved: OnceCell<Rc<RowProofs>>,
}

/// Everything [`Confinement::entails`] reads of an arm.
#[derive(PartialEq, Eq, Hash)]
struct ArmShape {
    /// The table of each row, by address with type erased, and what the
    /// arm's filters state of the row.
    rows: Vec<(*const (), StatedShape)>,
    equal: Vec<ColumnEquality>,
}

impl ArmShape {
    fn new<DB: DatabaseLike>(arm: &Arm<'_, DB>) -> Self {
        Self {
            rows: arm
                .rows
                .iter()
                .map(|row| (erased(row.table), StatedShape::new(&row.facts, &row.stated)))
                .collect(),
            equal: arm.equal.clone(),
        }
    }
}

/// A [`Stated`] naming tables and functions by address with type erased.
#[derive(PartialEq, Eq, Hash)]
struct StatedShape {
    facts: Vec<Expr>,
    open: Vec<OpenShape>,
}

impl StatedShape {
    fn new<DB: DatabaseLike>(facts: &[Expr], open: &[Open<'_, DB>]) -> Self {
        Self {
            facts: facts.to_vec(),
            open: open.iter().map(OpenShape::new).collect(),
        }
    }
}

/// An [`Open`] naming tables and functions by address with type erased.
#[derive(PartialEq, Eq, Hash)]
enum OpenShape {
    Drawn {
        columns: Vec<DrawnColumn>,
        from: DrawnRelation,
        reader: Reader,
        within: Vec<*const ()>,
    },
    Either {
        arms: Vec<StatedShape>,
        fact: Option<Box<Expr>>,
    },
}

impl OpenShape {
    fn new<DB: DatabaseLike>(open: &Open<'_, DB>) -> Self {
        match open {
            Open::Drawn(drawn) => Self::Drawn {
                columns: drawn.columns.clone(),
                from: drawn.from.relation(),
                reader: drawn.reader,
                within: drawn.within.iter().copied().map(erased).collect(),
            },
            Open::Either { arms, fact } => Self::Either {
                arms: arms
                    .iter()
                    .map(|arm| StatedShape::new(&arm.facts, &arm.open))
                    .collect(),
                fact: fact.clone(),
            },
        }
    }
}

/// The address of `object` with its type erased.
fn erased<T>(object: &T) -> *const () {
    ptr::from_ref(object).cast()
}

/// What [`Confinement::entails`] settled during a run, by the arm.
#[derive(Default)]
pub(crate) struct ArmProofs(RefCell<HashMap<ArmShape, Rc<RowProofs>>>);

/// Whether the row of an arm at a position, meeting some facts, meets a
/// target, by the position, the facts and the target.
#[derive(Default)]
struct RowProofs(RefCell<HashMap<usize, FactProofs>>);

/// Whether a row meets a target, by the facts it meets and the target.
type FactProofs = HashMap<Vec<Expr>, HashMap<Expr, bool>>;

impl RowProofs {
    fn settled(&self, index: usize, facts: &[Expr], target: &Expr) -> Option<bool> {
        self.0
            .borrow()
            .get(&index)?
            .get(facts)?
            .get(target)
            .copied()
    }

    fn settle(&self, index: usize, facts: &[Expr], target: &Expr, met: bool) {
        self.0
            .borrow_mut()
            .entry(index)
            .or_default()
            .entry(facts.to_vec())
            .or_default()
            .insert(target.clone(), met);
    }
}

/// A column of one row and a column of another, each row by its position
/// and each column by its stored name.
type ColumnEquality = ((usize, String), (usize, String));

/// A relation the `FROM` of an arm reads.
struct Source<'db, DB: DatabaseLike> {
    /// The name the arm reads the relation under.
    name: String,
    /// The stored names of its columns, in order.
    columns: Vec<String>,
    /// Whether `columns` names every column the relation yields.
    counted: bool,
    /// The set each column's values lie in, by position, which a call
    /// yielding there what it yields to the writer names.
    sets: Vec<Expr>,
    /// The call the relation is, when it calls one function.
    call: Option<Rc<Call<'db, DB>>>,
    /// The position among the `WITH` items in scope of the plain item the
    /// relation is, with the item, when it is one.
    item: Option<(usize, Rc<Cte>)>,
    kind: SourceKind,
}

/// What an arm learns of a value it reads from a source.
enum SourceKind {
    /// A table, whose row the arm reads at this position among its rows.
    Table(usize),
    /// A helper or a plain `WITH` item whose body the arm reads as its arms.
    Helper,
    /// A relation the arm learns nothing of.
    Opaque,
}

/// A call to a set-returning function.
struct Call<'db, DB: DatabaseLike> {
    function: &'db DB::Function,
    /// The arguments the call passes, each positionally, when
    /// [`Confinement::bound_arguments`] binds every one.
    arguments: Option<Vec<Expr>>,
}

/// One row of a call an arm draws outputs from.
struct DrawnCall<'db, DB: DatabaseLike> {
    call: Rc<Call<'db, DB>>,
    /// Who runs the call.
    reader: Reader,
    /// Each output the arm draws from the row, with the position of the
    /// call's column it is.
    outputs: Vec<(usize, usize)>,
}

/// The relation a filter draws columns of a row from.
enum DrawnFrom<'db, DB: DatabaseLike> {
    /// The rows a subquery yields.
    Query(Rc<Query>),
    /// The rows a call yields.
    Call(Rc<Call<'db, DB>>),
}

impl<DB: DatabaseLike> DrawnFrom<'_, DB> {
    fn relation(&self) -> DrawnRelation {
        match self {
            Self::Query(query) => DrawnRelation::Query(Rc::clone(query)),
            Self::Call(call) => DrawnRelation::Call(
                ptr::from_ref(call.function).cast::<()>(),
                call.arguments.clone(),
            ),
        }
    }
}

impl<DB: DatabaseLike> Clone for DrawnFrom<'_, DB> {
    fn clone(&self) -> Self {
        match self {
            Self::Query(query) => Self::Query(Rc::clone(query)),
            Self::Call(call) => Self::Call(Rc::clone(call)),
        }
    }
}

/// A drawn column of a row, by stored name, with the position of the
/// relation's column holding its value.
type DrawnColumn = (String, usize);

/// Columns of a row a filter draws from one row of a relation.
struct Drawn<'db, DB: DatabaseLike> {
    /// Each drawn column of the row.
    columns: Vec<DrawnColumn>,
    from: DrawnFrom<'db, DB>,
    /// Who reads the relation.
    reader: Reader,
    /// The helpers whose bodies the filter was read within, which reading
    /// the relation does not reach again.
    within: Vec<&'db DB::Function>,
}

impl<DB: DatabaseLike> Clone for Drawn<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            columns: self.columns.clone(),
            from: self.from.clone(),
            reader: self.reader,
            within: self.within.clone(),
        }
    }
}

/// What the filters of one arm state of one row.
struct Stated<'db, DB: DatabaseLike> {
    /// Conditions over the stored names of the row's columns.
    facts: Vec<Expr>,
    open: Vec<Open<'db, DB>>,
}

impl<DB: DatabaseLike> Clone for Stated<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            facts: self.facts.clone(),
            open: self.open.clone(),
        }
    }
}

impl<DB: DatabaseLike> Default for Stated<'_, DB> {
    fn default() -> Self {
        Self {
            facts: Vec::new(),
            open: Vec::new(),
        }
    }
}

/// What a filter states of one row that expanding tells more of.
enum Open<'db, DB: DatabaseLike> {
    /// Columns of the row drawn from a relation.
    Drawn(Drawn<'db, DB>),
    /// One of several conjunctions holds, one of which draws columns.
    Either {
        arms: Vec<Stated<'db, DB>>,
        /// The disjunction itself, when it is a fact of the row, which
        /// consumptions and the first check of [`Confinement::entails`] read,
        /// and which proofs split into its arms.
        fact: Option<Box<Expr>>,
    },
}

impl<DB: DatabaseLike> Clone for Open<'_, DB> {
    fn clone(&self) -> Self {
        match self {
            Self::Drawn(drawn) => Self::Drawn(drawn.clone()),
            Self::Either { arms, fact } => Self::Either {
                arms: arms.clone(),
                fact: fact.clone(),
            },
        }
    }
}

/// A row a condition is derived from, with what is known of it.
struct Premise<'db, DB: DatabaseLike> {
    table: &'db DB::Table,
    /// Conditions the row meets, normalized, over the stored names of its
    /// columns.
    facts: Vec<Expr>,
    /// What is stated of the row and not yet expanded.
    open: Vec<Open<'db, DB>>,
    /// The helpers whose bodies the row was read from.
    within: Vec<&'db DB::Function>,
}

impl<DB: DatabaseLike> Clone for Premise<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            table: self.table,
            facts: self.facts.clone(),
            open: self.open.clone(),
            within: self.within.clone(),
        }
    }
}

/// Rows known to exist, the first the one a condition is stated of, with
/// the columns pairs of them hold one value in, never `NULL`.
struct Premises<'db, DB: DatabaseLike> {
    rows: Vec<Premise<'db, DB>>,
    equal: Vec<ColumnEquality>,
}

impl<DB: DatabaseLike> Clone for Premises<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            rows: self.rows.clone(),
            equal: self.equal.clone(),
        }
    }
}

impl<'db, DB: DatabaseLike> Premises<'db, DB> {
    /// One row of `table` meeting `facts`, normalized, with `open` stated of
    /// it.
    fn new(table: &'db DB::Table, facts: Vec<Expr>, open: Vec<Open<'db, DB>>) -> Self {
        Self {
            rows: vec![Premise {
                table,
                facts,
                open,
                within: Vec::new(),
            }],
            equal: Vec::new(),
        }
    }

    /// The rows `arm` reads, the one at `index` first meeting `facts`,
    /// normalized, and each other meeting the filters the arm reads it
    /// under, with what the arm's filters state of each and the columns its
    /// equalities pair.
    fn of_arm(arm: &Arm<'db, DB>, index: usize, facts: Vec<Expr>) -> Self {
        let first = &arm.rows[index];
        let mut premises = Self::new(first.table, facts, first.stated.clone());
        let mut positions = vec![0; arm.rows.len()];
        for (position, read) in arm.rows.iter().enumerate() {
            if position == index {
                continue;
            }
            positions[position] = premises.push_read(read, Vec::new());
        }
        premises.equal = arm
            .equal
            .iter()
            .map(|((row, column), (other, other_column))| {
                (
                    (positions[*row], column.clone()),
                    (positions[*other], other_column.clone()),
                )
            })
            .collect();
        premises
    }

    /// Adds a row of `table`, read within `within`, and returns its index.
    fn push(&mut self, table: &'db DB::Table, within: Vec<&'db DB::Function>) -> usize {
        self.rows.push(Premise {
            table,
            facts: Vec::new(),
            open: Vec::new(),
            within,
        });
        self.rows.len() - 1
    }

    /// Adds the row `read`, read within `within`, meeting the filters its arm
    /// reads it under, with what they state of it, and returns its index.
    fn push_read(&mut self, read: &Row<'db, DB>, within: Vec<&'db DB::Function>) -> usize {
        let index = self.push(read.table, within);
        let added = &mut self.rows[index];
        added.facts.extend(
            read.facts
                .iter()
                .flat_map(|fact| conjuncts(fact).into_iter().map(normalized)),
        );
        added.open.extend(read.stated.iter().cloned());
        index
    }

    /// Takes the first statement left to expand, with the row it states of.
    fn take_open(&mut self) -> Option<(usize, Open<'db, DB>)> {
        let row = self.rows.iter().position(|row| !row.open.is_empty())?;
        Some((row, self.rows[row].open.remove(0)))
    }

    /// States `stated` of the row at `row`.
    fn state(&mut self, row: usize, stated: Stated<'db, DB>) {
        let premise = &mut self.rows[row];
        premise.facts.extend(
            stated
                .facts
                .iter()
                .flat_map(|fact| conjuncts(fact).into_iter().map(normalized)),
        );
        premise.open.extend(stated.open);
    }
}

/// A walk a recursive `WITH` item of a helper runs over the rows of one
/// table, the edge, as [`Confinement::walk`] reads it.
struct WalkArms<'db, DB: DatabaseLike> {
    edge: &'db DB::Table,
    /// For each column of the walk, the column of the edge row a step yields
    /// there.
    to: Vec<String>,
    /// For each column of the walk, the column of the edge row a step joins
    /// to it, the column naming the row the step starts from.
    from: Vec<String>,
    seeds: Vec<Arm<'db, DB>>,
    /// The arm of the step, whose outputs are columns of its edge row.
    step: Arm<'db, DB>,
    /// The position of the edge row among the rows of the step.
    edge_row: usize,
}

/// A `WITH` item in scope while a query declaring it is read.
struct Item {
    /// The stored name of the item.
    name: String,
    rows: ItemRows,
}

/// The rows a `WITH` item yields.
enum ItemRows {
    /// A recursive item whose step is being read, with the stored names of
    /// its columns, whose rows the walk's induction reads instead.
    Walk(Vec<String>),
    /// An item whose rows its query yields over the items before it, as
    /// [`plain_items`] reads them.
    Query(Rc<Cte>),
}

/// For each arm of a helper, the columns of the matched row each row it
/// reads holds the values of.
type PinnedColumns<'db, DB> = Rc<[Vec<ColumnPairs<'db, DB>>]>;

/// The answers of [`Confinement::pinned_columns`], by the columns of the
/// matched row given to hold a value.
type PinnedAnswers<'db, DB> = Vec<(
    Vec<&'db <DB as DatabaseLike>::Column>,
    PinnedColumns<'db, DB>,
)>;

/// The arms of the helper a check reads the written row from, with the
/// position of each written item among the helper's outputs.
struct HelperArms<'db, DB: DatabaseLike> {
    /// For each key column, the position of the item naming it.
    positions: Vec<Option<usize>>,
    /// Each column of the written row an item names, by stored name, with
    /// the position of that item. A key column counts under casts, any other
    /// column only bare.
    drawn: Vec<(String, usize)>,
    arms: Vec<Arm<'db, DB>>,
    /// What [`Confinement::pinned_columns`] answered.
    pinned: RefCell<PinnedAnswers<'db, DB>>,
}

impl<'db, DB: DatabaseLike> HelperArms<'db, DB> {
    /// The arms of a helper whose outputs `items`, written of the written
    /// row, take by position, drawing each of `key_columns` from the item
    /// naming it. An item counts when every arm yields an output there.
    fn new(key_columns: &[Cow<'_, str>], items: &[Expr], arms: Vec<Arm<'db, DB>>) -> Self {
        let yielded = |position: usize| arms.iter().all(|arm| position < arm.outputs.len());
        let positions = key_columns
            .iter()
            .map(|column| {
                items
                    .iter()
                    .position(|item| names_cast_column(item, column))
                    .filter(|position| yielded(*position))
            })
            .collect();
        let drawn = items
            .iter()
            .enumerate()
            .filter(|(position, _)| yielded(*position))
            .filter_map(|(position, item)| {
                let name = match key_columns
                    .iter()
                    .find(|column| names_cast_column(item, column))
                {
                    Some(column) => column.to_string(),
                    None => stored_name(item)?.into_owned(),
                };
                Some((name, position))
            })
            .collect();
        Self {
            positions,
            drawn,
            arms,
            pinned: RefCell::default(),
        }
    }

    /// The origin of each key column in `arm`.
    fn origins<'s>(&self, arm: &'s Arm<'db, DB>) -> Vec<Option<&'s Origin>> {
        self.positions
            .iter()
            .map(|position| position.and_then(|position| arm.outputs.get(position)))
            .collect()
    }

    /// The origin in `arm` of each column of the written row it draws, by
    /// the column's stored name.
    fn drawn<'s>(&'s self, arm: &'s Arm<'db, DB>) -> Vec<(&'s str, &'s Origin)> {
        self.drawn
            .iter()
            .filter_map(|(column, output)| Some((column.as_str(), arm.outputs.get(*output)?)))
            .collect()
    }
}

/// A condition admitting referenced columns into the values columns of one
/// row of a table take.
struct Sublink<'db, DB: DatabaseLike> {
    /// The position in the key of each key column the condition admits, with
    /// the stored name of the column the subquery projects in its place.
    columns: Vec<(usize, String)>,
    table: &'db DB::Table,
    /// The subquery's filters, stated of the table's columns.
    filters: Vec<Expr>,
    /// Whether the subquery reads every row of the table, as a definer
    /// helper whose owner reads them all does.
    past_security: bool,
}

/// What the checks of a written table force on the nullable key columns of
/// its rows.
struct NullForcing<'a, DB: DatabaseLike> {
    written: &'a DB::Table,
    /// The enforced and validated checks of `written` that read a column of
    /// `linked`, which every written row meets, in the order `written` holds
    /// them, so that keys tied to the same checks share the reads under them.
    checks: Vec<Assumption<'a, DB>>,
    /// `IS NULL` over the nullable key columns, joined with `OR`.
    test: Expr,
    /// The stored names of the nullable key columns and of every column a
    /// check of `checks` reads, one of which a clause must read to force a
    /// key column `NULL`.
    linked: Vec<Cow<'a, str>>,
    /// The answer for each clause read so far.
    answers: RefCell<HashMap<Expr, bool>>,
}

impl<'a, DB: DatabaseLike> NullForcing<'a, DB> {
    /// The forcing on the `key_columns` of rows of `written`, `None` when
    /// every key column is `NOT NULL`.
    fn new(
        database: &'a DB,
        written: &'a DB::Table,
        key_columns: &[Cow<'a, str>],
    ) -> Result<Option<Self>, LookupError> {
        let mut linked = Vec::new();
        let mut test: Option<Expr> = None;
        for column in written.columns(database)? {
            let name = column.stored_column_name();
            if key_columns.contains(&name) && column.is_nullable(database)? {
                let null = Expr::IsNull {
                    expr: Box::new(Expr::Identifier(Ident::with_quote('"', name.as_ref()))),
                    syntax: IsNullSyntax::IsNull,
                };
                test = Some(match test {
                    Some(left) => Expr::BinaryOp {
                        left: Box::new(left),
                        op: BinaryOperator::Or,
                        right: Box::new(null),
                    },
                    None => null,
                });
                linked.push(name);
            }
        }
        let Some(test) = test else {
            return Ok(None);
        };
        let mut checks = Vec::new();
        for check in written.check_constraints(database)? {
            if check.is_enforced() && check.is_validated(database)? {
                let read: Vec<Cow<'a, str>> = check
                    .columns(database)?
                    .map(ColumnLike::stored_column_name)
                    .collect();
                checks.push((check, read, false));
            }
        }
        // A check reading a linked column ties every column it reads to it.
        while let Some((_, read, tied)) = checks
            .iter_mut()
            .find(|(_, read, tied)| !tied && read.iter().any(|column| linked.contains(column)))
        {
            *tied = true;
            for column in read {
                if !linked.contains(column) {
                    linked.push(column.clone());
                }
            }
        }
        let checks = checks
            .into_iter()
            .filter(|(_, _, tied)| *tied)
            .map(|(check, ..)| Assumption::Check(check))
            .collect();
        Ok(Some(Self {
            written,
            checks,
            test,
            linked,
            answers: RefCell::new(HashMap::new()),
        }))
    }

    /// Whether every written row meeting `clause` holds a key column `NULL`
    /// under the checks, which a clause the checks leave no row for does.
    fn forces(&self, truths: Truths<'_, DB>, clause: &Expr) -> Result<bool, LookupError> {
        let reads_linked = walk_expressions(clause, |expression| {
            if stored_name(expression).is_some_and(|name| self.linked.contains(&name)) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .is_break();
        if !reads_linked {
            return Ok(false);
        }
        if let Some(&forced) = self.answers.borrow().get(clause) {
            return Ok(forced);
        }
        let mut forced = true;
        for arm in disjuncts(clause) {
            if !self.arm_forces(truths, arm)? {
                forced = false;
                break;
            }
        }
        self.answers.borrow_mut().insert(clause.clone(), forced);
        Ok(forced)
    }

    /// [`Self::forces`] of one arm. Reading the checks beside a conjunct is
    /// slow, so a conjunct no other ties to a linked column is left out, and
    /// so is a subquery that reads no linked column itself.
    fn arm_forces(&self, truths: Truths<'_, DB>, arm: &Expr) -> Result<bool, LookupError> {
        let linked: HashSet<Expr> = self.linked.iter().map(|name| column_tie(name)).collect();
        let conjuncts = conjuncts(arm)
            .into_iter()
            .map(|conjunct| (conjunct, ties(conjunct)))
            .filter(|(conjunct, tied)| !tied.is_disjoint(&linked) || !holds_subquery(conjunct))
            .collect();
        let held =
            tied_to(linked, conjuncts)
                .into_iter()
                .map(|expression| Assumption::Expression {
                    expression,
                    outcomes: Outcomes::TRUE,
                });
        let assumptions: Vec<_> = self.checks.iter().copied().chain(held).collect();
        Ok(!truths
            .truth_under(
                self.written,
                &self.test,
                IdentifierCase::AsWritten,
                &assumptions,
            )?
            .outcomes
            .falsity)
    }
}

/// The columns and calls `expression` reads, through which it may bear on
/// another expression reading one of them.
fn ties(expression: &Expr) -> HashSet<Expr> {
    let mut ties = HashSet::new();
    let _ = walk_expressions(expression, |node| {
        if let Some(name) = stored_name(node) {
            ties.insert(column_tie(&name));
        } else if matches!(node, Expr::Function(_)) {
            ties.insert(node.clone());
        }
        ControlFlow::<Infallible>::Continue(())
    });
    ties
}

/// The tie of the column stored as `name`.
fn column_tie(name: &str) -> Expr {
    Expr::Identifier(Ident::with_quote('"', name))
}

/// The expressions of `expressions` that `tied` reaches, each passing on its
/// own ties.
fn tied_to(mut tied: HashSet<Expr>, mut expressions: Vec<(&Expr, HashSet<Expr>)>) -> Vec<&Expr> {
    let mut reached = Vec::new();
    while let Some(index) = expressions
        .iter()
        .position(|(_, ties)| !ties.is_disjoint(&tied))
    {
        let (expression, read) = expressions.remove(index);
        reached.push(expression);
        tied.extend(read);
    }
    reached
}

/// Decides whether the check on a written row confines a key to rows its
/// writer may point at. A set of key columns is a bit mask over their
/// positions in the key, which PostgreSQL caps at 32.
pub(crate) struct Confinement<'a, DB: DatabaseLike> {
    database: &'a DB,
    truths: Truths<'a, DB>,
    deployment: &'a Deployment,
    written: &'a DB::Table,
    parent: &'a DB::Table,
    key_columns: Vec<Cow<'a, str>>,
    /// The referenced column each key column maps onto, by position.
    referenced_columns: Vec<Cow<'a, str>>,
    /// The key columns mapped onto each unique key of the referenced table
    /// whose columns the key references.
    row_keys: Vec<u64>,
    /// The conditions whose rows the permissive `SELECT` policies of the
    /// referenced table are declared to admit.
    readable: Vec<&'a Expr>,
    /// Whether a `NULL` key column skips the check, as it does for a foreign
    /// key and for a unique key whose `NULL` values are distinct.
    null_skips: bool,
    /// What the written table's checks force on the nullable key columns,
    /// when `NULL` skips the check.
    null_forcing: Option<NullForcing<'a, DB>>,
    /// The key columns whose values only rows of their writer's principal
    /// hold, which a check pinning one to a principal accessor confines.
    principal_columns: u64,
    /// The key columns that are the columns they map onto, when the key
    /// references the written table itself, `None` for any other key.
    written_row: Option<u64>,
    /// The helper arms each clause reads, by the clause itself, since some
    /// clauses are dropped before the confinement is.
    helpers: RefCell<HashMap<Expr, Option<Rc<HelperArms<'a, DB>>>>>,
    /// Which sets lie within which.
    sets: HelperSets<'a, DB>,
    /// Triggers taking each held key out of the sets a check may draw it
    /// from.
    consumptions: Vec<Consumption<'a, DB>>,
    /// The helpers whose bodies are being read, outermost first, so that a
    /// helper reaching itself is read as opaque.
    reading: RefCell<Vec<&'a DB::Function>>,
    /// What the constraints of tables tell of their rows, read once.
    facts: TableFacts<'a, DB>,
    /// The walk each call runs, by the called function and the arguments
    /// the call binds.
    walks: RefCell<WalkCache<'a, DB>>,
    /// Whether each condition holds of every row of the edge a walk
    /// reaches, by the walk's call, `None` while it is being proved.
    invariants: RefCell<InvariantCache<DB>>,
    /// Whether each condition holds of every row of a table holding the
    /// values a relation yields in the columns it draws them into, `None`
    /// while it is being proved.
    drawn_invariants: RefCell<DrawnInvariantCache>,
    /// The `WITH` items in scope, outermost first, a relation name reading
    /// the last item of its name.
    items: RefCell<Vec<Rc<Item>>>,
    /// The calls whose bodies read as no arms while [`Self::capped`] is set,
    /// as one too wide to read does, so that each is read once.
    unread: RefCell<HashSet<CallKey<DB>>>,
    /// How many more cases the disjunctions of the proof under way may split
    /// it into.
    cases_left: Cell<usize>,
    /// Whether the relations being read are ones a proof draws from or
    /// walks, so that each is read as at most [`MAX_ARMS`] arms.
    capped: Cell<bool>,
    /// What [`Self::reads_matched_rows`] answered.
    matched: RefCell<HashMap<MatchedRows, Vec<MatchedRead<'a, DB>>>>,
    /// The tables the answer being read asked the role's policies of.
    consulted: RefCell<Vec<Consulted<'a, DB>>>,
}

/// The clauses of a gate, restrictive and permissive.
type GateClauses = (Vec<Expr>, Vec<Expr>);

/// What decides which rows of a table a role reads, none where the schema
/// settles neither.
#[derive(PartialEq, Eq, Hash)]
struct Read {
    /// Whether the role reads every row, no policy applying to it.
    exempt: bool,
    /// The gates each row read passes.
    gates: Option<Vec<GateClauses>>,
}

impl Read {
    fn new<P>(security: Option<&RowSecurity<'_, P>>) -> Self {
        Self {
            exempt: security.is_some_and(|security| security.exemption().is_some()),
            gates: security.and_then(RowSecurity::gates).map(gate_clauses),
        }
    }
}

/// What [`Confinement::reads_matched_rows`] is asked besides the role, which
/// may evaluate every one of the gates `read`.
#[derive(PartialEq, Eq, Hash)]
struct MatchedRows {
    read: Vec<GateClauses>,
    restrictive: Vec<Expr>,
    permissive: Vec<Expr>,
    guards: Vec<Expr>,
}

/// An answer of [`Confinement::reads_matched_rows`], which holds for every
/// role reading each of `consulted` as given.
struct MatchedRead<'a, DB: DatabaseLike> {
    passed: bool,
    consulted: Vec<Consulted<'a, DB>>,
}

/// A table whose rows a proof found a role to read, with what it reads.
type Consulted<'a, DB> = (&'a <DB as DatabaseLike>::Table, Read);

/// The called function, by address, the arguments a call binds, and who
/// runs the call.
type CallKey<DB> = (
    *const <DB as DatabaseLike>::Function,
    Option<Vec<Expr>>,
    Reader,
);

/// The walks [`Confinement::walk`] read, by their call.
type WalkCache<'a, DB> = HashMap<CallKey<DB>, Option<Rc<WalkArms<'a, DB>>>>;

/// The invariants [`Confinement::walk_keeps`] settled, by the walk's call
/// and the condition.
type InvariantCache<DB> = HashMap<(CallKey<DB>, Expr), Option<bool>>;

/// A relation columns are drawn from, as a call to a function, by its
/// address with type erased, with the arguments it binds, or a subquery.
#[derive(Clone, PartialEq, Eq, Hash)]
enum DrawnRelation {
    Call(*const (), Option<Vec<Expr>>),
    Query(Rc<Query>),
}

/// The invariants [`Confinement::relation_keeps`] settled, by the relation,
/// who reads it, the drawing table, by address with type erased, the columns
/// its values are drawn into, the anchor, and the condition.
type DrawnInvariantCache = HashMap<
    (
        DrawnRelation,
        Reader,
        *const (),
        Vec<DrawnColumn>,
        Option<(*const (), Vec<(String, String)>)>,
        Expr,
    ),
    Option<bool>,
>;

/// The table of the row a condition is stated of, with the pairs of its
/// columns and of the drawing row's holding one value, never `NULL`.
type Anchor<'a, DB> = (&'a <DB as DatabaseLike>::Table, Vec<(String, String)>);

/// The most arms a relation a proof draws from or walks is read as, beyond
/// which helpers nesting unions would take time exponential in their depth.
const MAX_ARMS: usize = 64;

/// The most cases the disjunctions of one proof, stated or facts of a row
/// it reads, split it into, beyond which proofs of conditions many
/// disjunctions are stated beside would take time exponential in their
/// number.
const MAX_CASES: usize = 256;

impl<'a, DB: DatabaseLike> Confinement<'a, DB> {
    /// A confinement of the `key_columns` of rows written to `written` onto
    /// `referenced_columns` of `parent`, by position, under a check that a
    /// `NULL` key column skips when `null_skips` is set.
    pub(crate) fn new(
        truths: Truths<'a, DB>,
        deployment: &'a Deployment,
        written: &'a DB::Table,
        key_columns: Vec<Cow<'a, str>>,
        parent: &'a DB::Table,
        referenced_columns: Vec<Cow<'a, str>>,
        null_skips: bool,
    ) -> Result<Self, LookupError> {
        let database = truths.database();
        let row_keys = equality_keys(truths, parent)?
            .into_iter()
            .filter_map(|key| {
                key.iter().try_fold(0, |mask, column| {
                    let name = column.stored_column_name();
                    let position = referenced_columns
                        .iter()
                        .position(|mapped| *mapped == name)?;
                    Some(mask | 1 << position)
                })
            })
            .collect();
        let null_forcing = if null_skips {
            NullForcing::new(database, written, &key_columns)?
        } else {
            None
        };
        let readable = deployment
            .readable_rows(
                &schema_of(database, parent.stored_table_schema()),
                &parent.stored_table_name(),
            )
            .collect();
        Ok(Self {
            database,
            truths,
            deployment,
            written,
            parent,
            key_columns,
            referenced_columns,
            row_keys,
            readable,
            null_skips,
            null_forcing,
            principal_columns: 0,
            written_row: None,
            helpers: RefCell::new(HashMap::new()),
            sets: HelperSets::new(truths),
            consumptions: Vec::new(),
            reading: RefCell::new(Vec::new()),
            facts: TableFacts::new(truths, deployment),
            walks: RefCell::new(HashMap::new()),
            invariants: RefCell::new(HashMap::new()),
            drawn_invariants: RefCell::new(HashMap::new()),
            items: RefCell::new(Vec::new()),
            unread: RefCell::new(HashSet::new()),
            cases_left: Cell::new(MAX_CASES),
            capped: Cell::new(false),
            matched: RefCell::default(),
            consulted: RefCell::default(),
        })
    }

    /// This confinement, also settling a key column a check draws from a
    /// set that `consumptions` take every held key out of.
    pub(crate) fn with_consumptions(self, consumptions: Vec<Consumption<'a, DB>>) -> Self {
        Self {
            consumptions,
            ..self
        }
    }

    /// This confinement, also settling a key whose check pins one of
    /// `columns`, by stored name, to a declared principal accessor. Only
    /// rows of the writer's principal hold its value in such a column, or in
    /// the referenced column a foreign key maps it onto, so a key meeting a
    /// row there names a row of that principal.
    pub(crate) fn with_principal_columns(
        self,
        columns: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        let principal_columns = columns.into_iter().fold(0, |mask, column| {
            self.key_columns
                .iter()
                .position(|key| *key == column.as_ref())
                .map_or(mask, |position| mask | 1 << position)
        });
        Self {
            principal_columns,
            ..self
        }
    }

    /// This confinement of a key into the written table itself, also
    /// settling a key whose check holds each key column, or those the key
    /// maps onto a unique key that is not deferrable, equal to the column it
    /// maps onto in the written row. The key then matches the written row or
    /// no row.
    pub(crate) fn matching_written_row(self) -> Self {
        let identical = self
            .key_columns
            .iter()
            .zip(&self.referenced_columns)
            .enumerate()
            .filter(|(_, (key, referenced))| key == referenced)
            .fold(0, |mask, (position, _)| mask | 1 << position);
        Self {
            written_row: Some(identical),
            ..self
        }
    }

    /// The key columns `conjunct` equates with the column they map onto in
    /// the written row, when the key references the written table.
    fn columns_held_to_written_row(&self, conjunct: &Expr) -> u64 {
        if self.written_row.is_none() {
            return 0;
        }
        let mut held = 0;
        for (left, right) in equated(conjunct) {
            for (position, (key, referenced)) in self
                .key_columns
                .iter()
                .zip(&self.referenced_columns)
                .enumerate()
            {
                if (names_column(left, key) && names_column(right, referenced))
                    || (names_column(left, referenced) && names_column(right, key))
                {
                    held |= 1 << position;
                }
            }
        }
        held
    }

    /// Whether a row meeting every one of `held` holds in a principal column
    /// of the key the value of a declared principal accessor, equated with it
    /// directly or through other columns of the row comparing alike.
    fn pins_principal_key(&self, held: &[(&DB::Policy, &Expr)]) -> Result<bool, LookupError> {
        let mut columns: Vec<&DB::Column> = Vec::new();
        for (position, name) in self.key_columns.iter().enumerate() {
            if self.principal_columns & 1 << position != 0 {
                columns.extend(column_named(self.database, self.written, name)?);
            }
        }
        let mut next = 0;
        while let Some(&column) = columns.get(next) {
            next += 1;
            let name = column.stored_column_name();
            for (_, conjunct) in held {
                if pins_to_principal(self.deployment, conjunct, &name) {
                    return Ok(true);
                }
                for (left, right) in equated(conjunct) {
                    for (tested, value) in [(left, right), (right, left)] {
                        if names_column(tested, &name)
                            && let Some(other) = stored_name(value)
                            && let Some(other) = column_named(self.database, self.written, &other)?
                            && !columns.contains(&other)
                            && same_identity(self.database, column, other)?
                        {
                            columns.push(other);
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    /// Whether `gate` pins a principal column of the key to a declared
    /// principal accessor for every row it admits.
    fn pins_principal_column(&self, gate: &RowGate<'_, DB::Policy>) -> bool {
        self.key_columns
            .iter()
            .enumerate()
            .any(|(position, column)| {
                self.principal_columns & 1 << position != 0
                    && pins_principal(self.deployment, gate, column)
            })
    }

    /// Every key column.
    fn whole_key(&self) -> u64 {
        (1 << self.key_columns.len()) - 1
    }

    /// The key columns `expression` names.
    fn key_columns_named(&self, expression: &Expr) -> u64 {
        positions(&self.key_columns, expression)
    }

    /// The position in the key of the key column `expression` names.
    fn key_position(&self, expression: &Expr) -> Option<usize> {
        self.key_columns
            .iter()
            .position(|column| names_cast_column(expression, column))
    }

    /// Whether every written row meeting `clause` holds a key column `NULL`,
    /// which a check that `NULL` skips then looks up nothing for. The clause
    /// tests the column `IS NULL` itself, or the written table's checks
    /// force it under the clause.
    fn forces_null(&self, clause: &Expr) -> Result<bool, LookupError> {
        if !self.null_skips {
            return Ok(false);
        }
        if let Expr::IsNull { expr: column, .. } = unwrapped(clause)
            && self.key_position(column).is_some()
        {
            return Ok(true);
        }
        match &self.null_forcing {
            Some(forcing) => forcing.forces(self.truths, clause),
            None => Ok(false),
        }
    }

    /// Whether `query`, a plain `SELECT`, gives every column of a unique key
    /// of the referenced table from one row it reads under the writer's
    /// policies, so the key matches that row or none. `pairs` lists each key
    /// column with the expression of the query that gives its value, and a
    /// pair counts when that expression names the column the key maps the
    /// key column onto.
    fn draws_row_key<'e>(
        &self,
        query: &'e Query,
        pairs: impl FnOnce(
            &'e Select,
            &ColumnDefinitionScope<'_, '_, '_, DB>,
        ) -> Result<Vec<(&'e Expr, &'e Expr)>, LookupError>,
    ) -> Result<bool, LookupError> {
        let SetExpr::Select(select) = query.body.as_ref() else {
            return Ok(false);
        };
        let local = ColumnScope::from_query(query, self.database, IdentifierCase::Folded)?;
        let (Some(instances), Some(scope)) = (
            instances(self.database, select).filter(|_| query.with.is_none()),
            local.scope_for_select(select),
        ) else {
            return Ok(false);
        };
        // The key columns each instance of the referenced table gives, by its name.
        let mut rows: Vec<(String, u64)> = Vec::new();
        for (key, referenced) in pairs(select, &scope)? {
            let (Some(position), Some((relation, column))) =
                (self.key_position(key), named(&scope, referenced)?)
            else {
                continue;
            };
            if column != self.referenced_columns[position]
                || !instances
                    .iter()
                    .any(|instance| instance.name == relation && instance.table == self.parent)
            {
                continue;
            }
            match rows.iter_mut().find(|(row, _)| *row == relation) {
                Some((_, mask)) => *mask |= 1 << position,
                None => rows.push((relation, 1 << position)),
            }
        }
        Ok(rows.iter().any(|(_, mask)| self.covers_row_key(*mask)))
    }

    /// Whether the key columns in `mask` include every column of a unique
    /// key of the referenced table.
    fn covers_row_key(&self, mask: u64) -> bool {
        self.row_keys.iter().any(|key| mask & key == *key)
    }

    /// Whether every row of `query` gives `items` the values of one row of
    /// the referenced table it reads under the writer's policies, over the
    /// columns of a unique key the key maps them onto. Items pair with the
    /// select list up to its first wildcard, which shifts every later column.
    fn yields_readable_row<'e>(
        &self,
        items: &'e [Expr],
        query: &'e Query,
    ) -> Result<bool, LookupError> {
        self.draws_row_key(query, |select, _| {
            Ok(items
                .iter()
                .zip(&select.projection)
                .map_while(|(item, projected)| match projected {
                    SelectItem::UnnamedExpr(value)
                    | SelectItem::ExprWithAlias { expr: value, .. } => Some((item, value)),
                    _ => None,
                })
                .collect())
        })
    }

    /// Whether an `EXISTS` over `query` equates every column of a unique key
    /// of one row of the referenced table it reads under the writer's
    /// policies with the key column the key maps onto it.
    fn matches_readable_row(&self, query: &Query) -> Result<bool, LookupError> {
        self.draws_row_key(query, |select, scope| {
            let mut pairs = Vec::new();
            for conjunct in select.selection.iter().flat_map(conjuncts) {
                for (left, right) in equated(unwrapped(conjunct)) {
                    if !is_column(left) || !is_column(right) {
                        continue;
                    }
                    for (inner, outer) in [(left, right), (right, left)] {
                        if scope.resolve_column_binding(outer)?.is_none() {
                            pairs.push((outer, inner));
                        }
                    }
                }
            }
            Ok(pairs)
        })
    }

    /// Whether the conjunct leaves the key check nothing hidden to find. It
    /// forces a key column `NULL`, alone or under the written table's
    /// checks, under a check that `NULL` skips, so PostgreSQL looks up no
    /// row, it ties the key to one row the writer reads, or it draws a key
    /// column from a set no held key is in.
    fn settles_key(&self, conjunct: &Expr) -> Result<bool, LookupError> {
        if self.excludes_held(conjunct)? || self.forces_null(conjunct)? {
            return Ok(true);
        }
        match unwrapped(conjunct) {
            equality @ Expr::BinaryOp {
                op: BinaryOperator::Eq,
                ..
            } => {
                for (left, right) in equated(equality) {
                    for (column, value) in [(left, right), (right, left)] {
                        let items = match unwrapped(column) {
                            Expr::Tuple(items) => items.as_slice(),
                            _ => slice::from_ref(column),
                        };
                        if let Expr::Subquery(query) = unwrapped(value)
                            && self.yields_readable_row(items, query)?
                        {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Expr::AnyOp {
                left,
                compare_op: BinaryOperator::Eq,
                right,
                ..
            } => match unwrapped(right) {
                Expr::Subquery(query) => self.yields_readable_row(slice::from_ref(left), query),
                Expr::Function(Function {
                    name,
                    args: FunctionArguments::Subquery(query),
                    ..
                }) if name.to_string().eq_ignore_ascii_case("array") => {
                    self.yields_readable_row(slice::from_ref(left), query)
                }
                _ => Ok(false),
            },
            Expr::In {
                expr,
                target: InTarget::Subquery(query),
                negated: false,
                ..
            } => match unwrapped(expr) {
                Expr::Tuple(items) => self.yields_readable_row(items, query),
                item => self.yields_readable_row(slice::from_ref(item), query),
            },
            Expr::Exists {
                subquery,
                negated: false,
            } => self.matches_readable_row(subquery),
            _ => Ok(false),
        }
    }

    /// Whether `conjunct` draws a key column from the rows of a
    /// set-returning helper, as `IN (SELECT helper())`, `= ANY
    /// (ARRAY(SELECT helper()))` or `IN (SELECT ... FROM helper())`, every
    /// arm of whose body yields only values no row of the parent holds, or
    /// rows a consumption leaves rejected by the arm's filters once a row
    /// holds their key.
    fn excludes_held(&self, conjunct: &Expr) -> Result<bool, LookupError> {
        let Some(helper) = self.helper_arms(conjunct)? else {
            return Ok(false);
        };
        for (position, output) in helper.positions.iter().enumerate() {
            if let Some(output) = output
                && self.arms_exclude_held(position, *output, &helper)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether every arm of `helper` gives the key column at `position` in
    /// its output at `output` from a row it keeps only when no row of the
    /// parent holds that value in the column the key maps the key column
    /// onto, or from the row a consumption writes, read under a filter the
    /// written row fails.
    fn arms_exclude_held(
        &self,
        position: usize,
        output: usize,
        helper: &HelperArms<'a, DB>,
    ) -> Result<bool, LookupError> {
        let referenced = &self.referenced_columns[position];
        for arm in &helper.arms {
            let Some(Origin {
                row: Some((index, drawn)),
                ..
            }) = arm.outputs.get(output)
            else {
                return Ok(false);
            };
            if arm.rows[*index]
                .unheld
                .iter()
                .any(|(own, held)| own == drawn && held == referenced)
            {
                continue;
            }
            if !self.consumed(helper, arm, *index)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether a consumption writes the row of `arm` at `index` whose
    /// columns `helper` draws the key columns it names from, and leaves it
    /// failing one of the row's facts.
    fn consumed(
        &self,
        helper: &HelperArms<'a, DB>,
        arm: &Arm<'a, DB>,
        index: usize,
    ) -> Result<bool, LookupError> {
        let drawn = |column: &str| {
            let position = self.key_columns.iter().position(|key| *key == column)?;
            match arm.outputs.get(helper.positions[position]?)? {
                Origin {
                    row: Some((at, drawn)),
                    ..
                } if *at == index => Some(drawn.as_str()),
                _ => None,
            }
        };
        let row = &arm.rows[index];
        for consumption in &self.consumptions {
            if !consumption.names(row.table, drawn) {
                continue;
            }
            for fact in row.facts.iter().chain(row.either_facts()) {
                if consumption.rejects(&normalized(fact))? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether `query` yields only rows of the referenced table read under
    /// the writer's policies.
    fn confining_query(&self, policy: &DB::Policy, query: &Query) -> Result<bool, LookupError> {
        let SetExpr::Select(select) = query.body.as_ref() else {
            return Ok(false);
        };
        if select.from.is_empty()
            && let [SelectItem::UnnamedExpr(value) | SelectItem::ExprWithAlias { expr: value, .. }] =
                select.projection.as_slice()
        {
            return self.confining_value(policy, value);
        }
        let (_, reads) = sublink_reads(self.database, policy, Some(query))?;
        Ok(reads.iter().any(|read| read.table == self.parent))
    }

    /// Whether `value` holds only keys of rows the writer reads.
    fn confining_value(&self, policy: &DB::Policy, value: &Expr) -> Result<bool, LookupError> {
        match unwrapped(value) {
            Expr::Subquery(query) => self.confining_query(policy, query),
            Expr::Function(function) => match &function.args {
                FunctionArguments::Subquery(query)
                    if function.name.to_string().eq_ignore_ascii_case("array") =>
                {
                    self.confining_query(policy, query)
                }
                _ => Ok(false),
            },
            _ => Ok(false),
        }
    }

    /// The key columns an `EXISTS` over `query` ties to a column of the
    /// referenced table it reads under the writer's policies.
    fn columns_matched_by_exists(
        &self,
        policy: &DB::Policy,
        query: &Query,
    ) -> Result<u64, LookupError> {
        let SetExpr::Select(select) = query.body.as_ref() else {
            return Ok(0);
        };
        let Some(selection) = &select.selection else {
            return Ok(0);
        };
        let (_, reads) = sublink_reads(self.database, policy, Some(query))?;
        if !reads.iter().any(|read| read.table == self.parent) {
            return Ok(0);
        }
        Ok(conjuncts(selection)
            .into_iter()
            .flat_map(|conjunct| equated(unwrapped(conjunct)))
            .filter(|(left, right)| is_column(left) && is_column(right))
            .map(|(left, right)| self.key_columns_named(left) | self.key_columns_named(right))
            .fold(0, |mask, matched| mask | matched))
    }

    /// The key columns the conjunct confines, every one when it settles the
    /// key.
    fn columns_confined_by_conjunct(
        &self,
        policy: &DB::Policy,
        conjunct: &Expr,
    ) -> Result<u64, LookupError> {
        if self.settles_key(conjunct)? {
            return Ok(self.whole_key());
        }
        match unwrapped(conjunct) {
            equality @ Expr::BinaryOp {
                op: BinaryOperator::Eq,
                ..
            } => {
                let mut confined = 0;
                for (left, right) in equated(equality) {
                    for (column, value) in [(left, right), (right, left)] {
                        let named = self.key_columns_named(column);
                        if named != 0 && self.confining_value(policy, value)? {
                            confined |= named;
                        }
                    }
                }
                Ok(confined)
            }
            Expr::AnyOp {
                left,
                compare_op: BinaryOperator::Eq,
                right,
                ..
            } => {
                let named = self.key_columns_named(left);
                Ok(if named != 0 && self.confining_value(policy, right)? {
                    named
                } else {
                    0
                })
            }
            Expr::In {
                expr,
                target: InTarget::Subquery(query),
                negated: false,
                ..
            } => {
                let items = match unwrapped(expr) {
                    Expr::Tuple(items) => items.as_slice(),
                    item => std::slice::from_ref(item),
                };
                if let SetExpr::Select(select) = query.body.as_ref()
                    && select.from.is_empty()
                {
                    // The query yields one row, so each item takes the value in its position.
                    let mut confined = 0;
                    for (item, projected) in items.iter().zip(&select.projection) {
                        let named = self.key_columns_named(item);
                        if named != 0
                            && let SelectItem::UnnamedExpr(value)
                            | SelectItem::ExprWithAlias { expr: value, .. } = projected
                            && self.confining_value(policy, value)?
                        {
                            confined |= named;
                        }
                    }
                    return Ok(confined);
                }
                let named = items
                    .iter()
                    .fold(0, |mask, item| mask | self.key_columns_named(item));
                Ok(if named != 0 && self.confining_query(policy, query)? {
                    named
                } else {
                    0
                })
            }
            Expr::Exists {
                subquery,
                negated: false,
            } => self.columns_matched_by_exists(policy, subquery),
            _ => Ok(0),
        }
    }

    /// The key columns the clause confines, which are those one of its
    /// conjuncts confines or every arm of a disjunction does.
    fn columns_confined_by_clause(
        &self,
        policy: &DB::Policy,
        clause: &Expr,
    ) -> Result<u64, LookupError> {
        let arms = disjuncts(clause);
        if arms.len() > 1 {
            let mut confined = self.whole_key();
            for arm in arms {
                confined &= self.columns_confined_by_clause(policy, arm)?;
            }
            return Ok(confined);
        }
        self.columns_confined_by_conjuncts(
            conjuncts(clause)
                .into_iter()
                .map(|conjunct| (policy, conjunct)),
        )
    }

    /// The key columns a row meeting every one of `held`, each with the
    /// policy stating it, holds confined, which are those one of them
    /// confines, or every one when together they hold the key to the
    /// written row's own.
    fn columns_confined_by_conjuncts<'e>(
        &self,
        held: impl IntoIterator<Item = (&'e DB::Policy, &'e Expr)>,
    ) -> Result<u64, LookupError>
    where
        DB::Policy: 'e,
    {
        let mut confined = 0;
        let mut own = self.written_row.unwrap_or_default();
        for (policy, conjunct) in held {
            own |= self.columns_held_to_written_row(conjunct);
            confined |= if disjuncts(conjunct).len() > 1 {
                self.columns_confined_by_clause(policy, conjunct)?
            } else {
                self.columns_confined_by_conjunct(policy, conjunct)?
            };
        }
        if self.written_row.is_some() && (own == self.whole_key() || self.covers_row_key(own)) {
            return Ok(self.whole_key());
        }
        Ok(confined)
    }

    /// Whether every row meeting each of `held`, each with the policy
    /// stating it, holds a key confined, a principal column of it pinned or
    /// one matching only rows `read` passes for `role`, or each arm of a
    /// disjunction among them does. Every such row meets each of `guards`.
    fn excuses_conjunction(
        &self,
        held: &[(&DB::Policy, &Expr)],
        read: Option<&RowSecurity<'_, DB::Policy>>,
        role: Option<&'a DB::Role>,
        guards: &[Expr],
    ) -> Result<bool, LookupError> {
        if self.columns_confined_by_conjuncts(held.iter().copied())? == self.whole_key()
            || self.pins_principal_key(held)?
        {
            return Ok(true);
        }
        if let Some(read) = read {
            let clauses: Vec<&Expr> = held.iter().map(|(_, conjunct)| *conjunct).collect();
            if self.reads_matched_rows(&clauses, &[], read, role, guards)? {
                return Ok(true);
            }
        }
        let Some(index) = held
            .iter()
            .position(|(_, conjunct)| disjuncts(conjunct).len() > 1)
        else {
            return Ok(false);
        };
        let (policy, disjunction) = held[index];
        for arm in disjuncts(disjunction) {
            let mut split = held.to_vec();
            split.splice(
                index..=index,
                conjuncts(arm)
                    .into_iter()
                    .map(|conjunct| (policy, conjunct)),
            );
            if !self.excuses_conjunction(&split, read, role, guards)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the gate confines every key column for every row it admits:
    /// each column confined by a restrictive term or by every permissive one.
    fn confining_gate(&self, gate: &RowGate<'_, DB::Policy>) -> Result<bool, LookupError> {
        let mut restricted = 0;
        for term in gate.restrictive() {
            restricted |=
                self.columns_confined_by_clause(term.policy(), term.expression().expression())?;
        }
        let mut permitted = self.whole_key();
        for term in gate.permissive() {
            permitted &=
                self.columns_confined_by_clause(term.policy(), term.expression().expression())?;
        }
        Ok((restricted | permitted) == self.whole_key())
    }

    /// Whether every row of the referenced table the key can match passes
    /// the `SELECT` policies `read`, for every written row meeting each of
    /// `restrictive` and `guards` and one of `permissive` when it holds any.
    /// A row meeting a condition whose rows the permissive policies are
    /// declared to admit passes them. Policies `role` may not evaluate pass
    /// no row. An answer is kept for the roles that read every table it
    /// consulted alike.
    fn reads_matched_rows(
        &self,
        restrictive: &[&Expr],
        permissive: &[&Expr],
        read: &RowSecurity<'_, DB::Policy>,
        role: Option<&'a DB::Role>,
        guards: &[Expr],
    ) -> Result<bool, LookupError> {
        let Some(gates) = read.gates() else {
            return Ok(false);
        };
        if !evaluates_every_term(self.database, role, gates)? {
            return Ok(false);
        }
        let owned = |clauses: &[&Expr]| clauses.iter().copied().cloned().collect();
        let asked = MatchedRows {
            read: gate_clauses(gates),
            restrictive: owned(restrictive),
            permissive: owned(permissive),
            guards: guards.to_vec(),
        };
        for answer in self.matched.borrow().get(&asked).into_iter().flatten() {
            if self.reads_alike(role, &answer.consulted)? {
                return Ok(answer.passed);
            }
        }
        self.consulted.borrow_mut().clear();
        let passed = self.passes_matched_rows(restrictive, permissive, gates, role, guards)?;
        self.matched
            .borrow_mut()
            .entry(asked)
            .or_default()
            .push(MatchedRead {
                passed,
                consulted: self.consulted.take(),
            });
        Ok(passed)
    }

    /// Whether `role` reads each of `consulted` as given.
    fn reads_alike(
        &self,
        role: Option<&'a DB::Role>,
        consulted: &[Consulted<'a, DB>],
    ) -> Result<bool, LookupError> {
        for (table, read) in consulted {
            let security = row_security(self.database, table, RowStatement::Select, role)?;
            if Read::new(security.as_ref()) != *read {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// [`Self::reads_matched_rows`] uncached, for `gates` the role may
    /// evaluate. Each clause and condition is read as
    /// [`listing_every_column`] writes it, and again with the scalar helpers
    /// they call unfolded.
    fn passes_matched_rows(
        &self,
        restrictive: &[&Expr],
        permissive: &[&Expr],
        gates: &[RowGate<'_, DB::Policy>],
        role: Option<&'a DB::Role>,
        guards: &[Expr],
    ) -> Result<bool, LookupError> {
        let held: Vec<&Expr> = restrictive.iter().copied().chain(guards).collect();
        let held_listings = self.listed_each(&held)?;
        let held = Self::as_listed(&held, &held_listings);
        let permissive_listings = self.listed_each(permissive)?;
        let permissive = Self::as_listed(permissive, &permissive_listings);
        let reading = Reading {
            confinement: self,
            role,
        };
        let unfolded = OnceCell::new();
        admits(
            gates,
            &reading,
            &self.readable,
            |condition| is_tautology(self.truths, self.parent, condition),
            |condition| {
                let listed = listing_every_column(self.database, condition.original)?;
                let listed_condition;
                let condition = match &listed {
                    Some(listed) => {
                        listed_condition = Condition::new(&reading, listed);
                        &listed_condition
                    }
                    None => condition,
                };
                Ok(reading.gate_implies(&held, &permissive, condition)?
                    || reading.unfolded_implies(&held, &permissive, &unfolded, condition)?)
            },
        )
        .map(|refused| refused.is_none())
    }

    /// [`listing_every_column`] of each of `clauses`.
    fn listed_each(&self, clauses: &[&Expr]) -> Result<Vec<Option<Expr>>, LookupError> {
        clauses
            .iter()
            .map(|clause| listing_every_column(self.database, clause))
            .collect()
    }

    /// Each of `clauses` as its counterpart in `listings`, which
    /// [`Self::listed_each`] read of them, writes it.
    fn as_listed<'e>(clauses: &[&'e Expr], listings: &'e [Option<Expr>]) -> Vec<&'e Expr> {
        clauses
            .iter()
            .zip(listings)
            .map(|(clause, listed)| listed.as_ref().unwrap_or(clause))
            .collect()
    }

    /// Whether `clause` draws the key from the rows of a set-returning
    /// helper every arm of whose body meets `condition`, given `context`.
    fn helper_implies(
        &self,
        clause: &Expr,
        condition: &Condition<'_, u64>,
        context: &[&Expr],
        role: Option<&'a DB::Role>,
    ) -> Result<bool, LookupError> {
        let Some(helper) = self.helper_arms(clause)? else {
            return Ok(false);
        };
        for (arm_index, arm) in helper.arms.iter().enumerate() {
            if !self.arm_implies(&helper, arm, arm_index, condition, context, role)? {
                return Ok(false);
            }
        }
        Ok(!helper.arms.is_empty())
    }

    /// Whether every row of the referenced table a key drawn from `arm`, the
    /// arm of `helper` at `arm_index`, matches meets `condition`. The key
    /// column, or each key column of the row the condition tests together,
    /// is drawn from a set within the one the condition tests, or the arm
    /// reads the matched row itself and its filters imply the condition, or
    /// foreign keys pin what the condition reads in the matched row to a row
    /// the arm reads whose filters, with what `context` states of the
    /// written columns drawn from that row, imply it, a foreign key that
    /// leaves rows holding `NULL` unchecked counting when those rows meet
    /// the condition by themselves, or the condition
    /// admits key columns from rows of a table the writer reads and the arm
    /// draws every one of them from one such row.
    fn arm_implies(
        &self,
        helper: &HelperArms<'a, DB>,
        arm: &Arm<'a, DB>,
        arm_index: usize,
        condition: &Condition<'_, u64>,
        context: &[&Expr],
        role: Option<&'a DB::Role>,
    ) -> Result<bool, LookupError> {
        let origins = helper.origins(arm);
        let drawn_columns = helper.drawn(arm);
        if let Some((operands, wider)) = &condition.membership {
            if let [Operand::Tested(mapped)] = operands.as_slice() {
                for (position, origin) in origins.iter().enumerate() {
                    if mapped & (1 << position) == 0 {
                        continue;
                    }
                    for members in origin.iter().flat_map(|origin| &origin.members) {
                        if self.is_set_within(members, wider)? {
                            return Ok(true);
                        }
                    }
                }
            } else if self.draws_row_within(helper, arm, operands, wider)? {
                return Ok(true);
            }
        }
        // The rows whose facts the condition was tested against as written.
        let mut tested = vec![false; arm.rows.len()];
        for (index, row) in arm.rows.iter().enumerate() {
            if row.table != self.parent {
                continue;
            }
            let drawn = origins
                .iter()
                .enumerate()
                .filter(|(position, origin)| {
                    origin
                        .and_then(|origin| origin.row.as_ref())
                        .is_some_and(|(drawn, column)| {
                            *drawn == index && *column == self.referenced_columns[*position]
                        })
                })
                .fold(0, |mask, (position, _)| mask | 1 << position);
            if !self.covers_row_key(drawn) {
                continue;
            }
            if row.read_by_writer
                || self.entails(
                    arm,
                    index,
                    &Self::row_facts(row, index, &drawn_columns, context),
                    condition.original,
                )?
            {
                return Ok(true);
            }
            tested[index] = true;
        }
        let pinned = self.pinned_columns(helper, &[])?;
        let pins = |pinned: &PinnedColumns<'a, DB>| {
            let pinned = &pinned[arm_index];
            self.pinned_implies(arm, pinned, &drawn_columns, &tested, condition, context)
        };
        if pins(&pinned)? {
            return Ok(true);
        }
        let valued = self.met_where_null(self.parent, condition.original)?;
        if !valued.is_empty() && pins(&self.pinned_columns(helper, &valued)?)? {
            return Ok(true);
        }
        for sublink in self.sublink_memberships(condition.original)? {
            if self.sublink_admits(arm, &origins, &drawn_columns, context, role, &sublink)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `sublink` admits the key `arm` draws, with `origins` the
    /// origin of each key column and `drawn_columns` that of each written
    /// column the arm draws, because the arm draws every column the sublink
    /// admits from one row meeting its filters, given `context`, which the
    /// sublink reads.
    fn sublink_admits(
        &self,
        arm: &Arm<'a, DB>,
        origins: &[Option<&Origin>],
        drawn_columns: &[(&str, &Origin)],
        context: &[&Expr],
        role: Option<&'a DB::Role>,
        sublink: &Sublink<'a, DB>,
    ) -> Result<bool, LookupError> {
        // Columns of two rows can combine into the key of a row neither admits.
        let mut index = None;
        for (position, column) in &sublink.columns {
            let Some(Some((drawn_from, drawn))) = origins
                .get(*position)
                .map(|origin| origin.and_then(|origin| origin.row.as_ref()))
            else {
                return Ok(false);
            };
            if drawn != column || index.is_some_and(|first| first != *drawn_from) {
                return Ok(false);
            }
            index = Some(*drawn_from);
        }
        let Some(index) = index else {
            return Ok(false);
        };
        let row = &arm.rows[index];
        if row.table != sublink.table {
            return Ok(false);
        }
        let facts = Self::row_facts(row, index, drawn_columns, context);
        for filter in &sublink.filters {
            if !self.entails(arm, index, &facts, filter)? {
                return Ok(false);
            }
        }
        Ok(sublink.past_security
            || row.read_by_writer
            || self.row_readable(arm, index, &facts, role)?)
    }

    /// Whether `arm`, an arm of `helper`, draws the key columns `operands`
    /// name, in their order, from one row of a call whose columns lie within
    /// `wider` together. Each operand names one key column.
    fn draws_row_within(
        &self,
        helper: &HelperArms<'a, DB>,
        arm: &Arm<'a, DB>,
        operands: &[Operand<'_, u64>],
        wider: &Expr,
    ) -> Result<bool, LookupError> {
        // The output of the arm giving each operand.
        let mut outputs = Vec::with_capacity(operands.len());
        for operand in operands {
            let Operand::Tested(mapped) = operand else {
                return Ok(false);
            };
            let mut given = helper
                .positions
                .iter()
                .enumerate()
                .filter(|(position, _)| mapped & 1 << position != 0)
                .map(|(_, output)| *output);
            let (Some(Some(output)), None) = (given.next(), given.next()) else {
                return Ok(false);
            };
            outputs.push(output);
        }
        for call in &arm.calls {
            let Some(fields) = outputs
                .iter()
                .map(|output| {
                    call.iter()
                        .find(|(given, _)| given == output)
                        .map(|(_, set)| set.clone())
                })
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            if self.is_set_within(&Expr::Tuple(fields), wider)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether foreign keys pin every column `condition`, or some arms of it
    /// when it is a disjunction, reads in the matched row to a column of one
    /// row `arm` reads, whose facts imply the condition so stated. `pinned`
    /// holds the columns of the matched row each row of the arm holds the
    /// values of, and `drawn_columns` the origin in the arm of each written
    /// column it draws. A row in `tested` already had its facts tested
    /// against the condition as written.
    fn pinned_implies(
        &self,
        arm: &Arm<'a, DB>,
        pinned: &[ColumnPairs<'a, DB>],
        drawn_columns: &[(&str, &Origin)],
        tested: &[bool],
        condition: &Condition<'_, u64>,
        context: &[&Expr],
    ) -> Result<bool, LookupError> {
        for (index, (row, shared)) in arm.rows.iter().zip(pinned).enumerate() {
            let Some(stated) = restated_arms(condition.original, shared) else {
                continue;
            };
            if tested[index] && stated == *condition.original {
                continue;
            }
            if self.entails(
                arm,
                index,
                &Self::row_facts(row, index, drawn_columns, context),
                &stated,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The nullable host columns of the foreign keys of `table` whose every
    /// row holding `NULL` there meets `condition`, as the table's enforced
    /// and validated checks tell. A row left to prove then holds a value in
    /// each of them.
    fn met_where_null(
        &self,
        table: &'a DB::Table,
        condition: &Expr,
    ) -> Result<Vec<&'a DB::Column>, LookupError> {
        let mut met: Vec<&'a DB::Column> = Vec::new();
        let mut asked: Vec<&'a DB::Column> = Vec::new();
        for foreign_key in table.foreign_keys(self.database)? {
            for column in foreign_key.host_columns(self.database)? {
                if asked.iter().any(|other| ptr::eq(*other, column))
                    || !column.is_nullable(self.database)?
                {
                    continue;
                }
                asked.push(column);
                let null = null_test(column, true);
                let mut assumptions = checked_assumptions(self.database, table)?;
                assumptions.push(Assumption::Expression {
                    expression: &null,
                    outcomes: Outcomes::TRUE,
                });
                if holds_under(self.truths, table, condition, &assumptions)? {
                    met.push(column);
                }
            }
        }
        Ok(met)
    }

    /// For each arm of `helper`, the columns of the matched row each row the
    /// arm reads holds the values of while the matched row holds a value in
    /// each of `valued`, read once per helper and `valued`. The matched row
    /// holds the key columns an arm draws, and [`RowEqualities`] follows the
    /// foreign keys that check it and the arm's rows, and the unique keys
    /// telling two of those rows are one, to the columns each pair of them
    /// holds one value in. The matched row is stored, since a key matches a
    /// committed row or one the writer's own transaction wrote, never the
    /// row being written.
    fn pinned_columns(
        &self,
        helper: &HelperArms<'a, DB>,
        valued: &[&'a DB::Column],
    ) -> Result<PinnedColumns<'a, DB>, LookupError> {
        if let Some((_, pinned)) = helper
            .pinned
            .borrow()
            .iter()
            .find(|(given, _)| given == valued)
        {
            return Ok(Rc::clone(pinned));
        }
        let mut pinned = Vec::with_capacity(helper.arms.len());
        for arm in &helper.arms {
            let origins = helper.origins(arm);
            let mut equalities = RowEqualities::new(&self.facts);
            let matched = equalities.add_stored(self.parent);
            for &column in valued {
                equalities.hold(matched, column)?;
            }
            let rows: Vec<usize> = arm
                .rows
                .iter()
                .map(|row| equalities.add(row.table))
                .collect();
            for ((row, column), (other, other_column)) in &arm.equal {
                equalities.equate(rows[*row], column, rows[*other], other_column)?;
            }
            let mut drawn = false;
            for (referenced, origin) in self.referenced_columns.iter().zip(&origins) {
                if let Some((index, column)) = origin.and_then(|origin| origin.row.as_ref()) {
                    equalities.equate(matched, referenced, rows[*index], column)?;
                    drawn = true;
                }
            }
            let mut shared = Vec::with_capacity(rows.len());
            if drawn {
                equalities.close()?;
                for row in rows {
                    shared.push(equalities.shared_columns(matched, row)?);
                }
            }
            pinned.push(shared);
        }
        let pinned: PinnedColumns<'a, DB> = pinned.into();
        helper
            .pinned
            .borrow_mut()
            .push((valued.to_vec(), Rc::clone(&pinned)));
        Ok(pinned)
    }

    /// What `row`, at `index` among the rows of its arm, is known to meet:
    /// the filters the arm reads it under, and the conditions of `context`
    /// on written columns the arm draws from the row, stated of its columns.
    /// `drawn_columns` holds the origin in the arm of each written column it
    /// draws, by the column's stored name.
    fn row_facts(
        row: &Row<'a, DB>,
        index: usize,
        drawn_columns: &[(&str, &Origin)],
        context: &[&Expr],
    ) -> Vec<Expr> {
        let mut facts: Vec<Expr> = row.facts.iter().map(normalized).collect();
        for condition in context {
            let Some(stated) = requalified(condition, |reference| {
                let column = stored_name(reference)?;
                let (_, origin) = drawn_columns.iter().find(|(drawn, _)| *drawn == column)?;
                let (drawn, source) = origin.row.as_ref()?;
                (*drawn == index).then(|| source.clone())
            }) else {
                continue;
            };
            facts.extend(conjuncts(&normalized(&stated)).into_iter().cloned());
        }
        facts
    }

    /// The condition admitting referenced columns into the values columns of
    /// one row of a table take, as `column = ANY (ARRAY(SELECT ...))`,
    /// `column IN (SELECT ...)` or a row value of columns `IN (SELECT ...)`
    /// pairing them by position with as many projected columns, over one
    /// table with no other clause, or one for each arm of the body of a
    /// set-returning helper the subquery selects every column of that is
    /// such a select, read as [`HelperSets::helper_body`] reads it.
    fn sublink_memberships(&self, condition: &Expr) -> Result<Vec<Sublink<'a, DB>>, LookupError> {
        let Some((tested, query)) = sublink_operands(condition) else {
            return Ok(Vec::new());
        };
        let tested = match tested {
            Expr::Tuple(items) => items.as_slice(),
            item => slice::from_ref(item),
        };
        if let Some(set) = query_members(query)
            && matches!(set.as_ref(), Expr::Function(_))
        {
            return self.helper_sublinks(tested, &set);
        }
        let Some(select) = plain_select(query) else {
            return Ok(Vec::new());
        };
        if query.limit_clause.is_some() || query.fetch.is_some() {
            return Ok(Vec::new());
        }
        Ok(self.sublink(tested, select, None)?.into_iter().collect())
    }

    /// The sublinks [`Self::sublink_memberships`] reads off the arms of the
    /// body of the helper `set` calls, each `tested` against the rows its
    /// arm yields.
    fn helper_sublinks(
        &self,
        tested: &[Expr],
        set: &Expr,
    ) -> Result<Vec<Sublink<'a, DB>>, LookupError> {
        let Some((function, body)) = self.sets.helper_body(set)? else {
            return Ok(Vec::new());
        };
        let Some(arms) = yielding_arms(&body) else {
            return Ok(Vec::new());
        };
        let definer = function.security_mode() == FunctionSecurity::Definer;
        let mut sublinks = Vec::new();
        for arm in arms {
            let SetExpr::Select(select) = arm else {
                continue;
            };
            let Some(mut sublink) = self.sublink(tested, select, Some(definer))? else {
                continue;
            };
            // A definer's owner may read fewer rows than the writer.
            if definer {
                if !reads_every_row(self.database, function, sublink.table)? {
                    continue;
                }
                sublink.past_security = true;
            }
            sublinks.push(sublink);
        }
        Ok(sublinks)
    }

    /// The sublink testing `tested` against the rows `select` yields, over
    /// one table with no other clause. In the body of a helper, whether it
    /// runs as its owner given as `definer`, every filter must yield there
    /// what it yields to the caller.
    fn sublink(
        &self,
        tested: &[Expr],
        select: &Select,
        definer: Option<bool>,
    ) -> Result<Option<Sublink<'a, DB>>, LookupError> {
        if select.having.is_some() || matches!(select.distinct, Some(Distinct::On(_))) {
            return Ok(None);
        }
        let Some(instances) = instances(self.database, select) else {
            return Ok(None);
        };
        let ([instance], [from]) = (instances.as_slice(), select.from.as_slice()) else {
            return Ok(None);
        };
        if !from.joins.is_empty() {
            return Ok(None);
        }
        let columns: Vec<String> = instance
            .table
            .columns(self.database)?
            .map(|column| column.stored_column_name().into_owned())
            .collect();
        let resolve = |expression: &Expr| -> Option<String> {
            match expression {
                Expr::Identifier(name) => Some(normalize_identifier(
                    &name.value,
                    name.quote_style.is_some(),
                )),
                Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                    [relation, name]
                        if normalize_identifier(
                            &relation.value,
                            relation.quote_style.is_some(),
                        ) == instance.name =>
                    {
                        Some(normalize_identifier(
                            &name.value,
                            name.quote_style.is_some(),
                        ))
                    }
                    _ => None,
                },
                _ => None,
            }
            .map(Cow::into_owned)
            .filter(|name| columns.contains(name))
        };
        if select.projection.len() != tested.len() {
            return Ok(None);
        }
        let mut admitted = Vec::with_capacity(tested.len());
        for (item, projected) in tested.iter().zip(&select.projection) {
            let Some(position) = self
                .referenced_columns
                .iter()
                .position(|referenced| names_cast_column(item, referenced))
            else {
                return Ok(None);
            };
            let (SelectItem::UnnamedExpr(projected)
            | SelectItem::ExprWithAlias {
                expr: projected, ..
            }) = projected
            else {
                return Ok(None);
            };
            let Some(projected) = resolve(unnest(projected)) else {
                return Ok(None);
            };
            admitted.push((position, projected));
        }
        let mut filters = Vec::new();
        for filter in select.selection.iter().flat_map(conjuncts) {
            let Some(stated) = requalified(filter, |reference| resolve(reference)) else {
                return Ok(None);
            };
            if let Some(definer) = definer
                && !self.sets.admissible(filter, definer)?
            {
                return Ok(None);
            }
            // A default bound in a helper's body may leave a filter every
            // row passes, as `NULL IS NULL OR id = NULL`.
            if is_tautology(self.truths, instance.table, &stated)? {
                continue;
            }
            filters.push(normalized(&stated));
        }
        Ok(Some(Sublink {
            columns: admitted,
            table: instance.table,
            filters,
            past_security: false,
        }))
    }

    /// Whether the row of `arm` at `index`, meeting `facts`, passes the
    /// `SELECT` policies `role` meets on its table, a row meeting a condition
    /// whose rows the permissive ones are declared to admit passing them.
    fn row_readable(
        &self,
        arm: &Arm<'a, DB>,
        index: usize,
        facts: &[Expr],
        role: Option<&'a DB::Role>,
    ) -> Result<bool, LookupError> {
        let table = arm.rows[index].table;
        let security = row_security(self.database, table, RowStatement::Select, role)?;
        if self
            .consulted
            .borrow()
            .iter()
            .all(|(consulted, _)| *consulted != table)
        {
            self.consulted
                .borrow_mut()
                .push((table, Read::new(security.as_ref())));
        }
        let Some(security) = security else {
            return Ok(false);
        };
        let Some(gates) = security.gates() else {
            return Ok(security.exemption().is_some());
        };
        let readable: Vec<&Expr> = self
            .deployment
            .readable_rows(
                &schema_of(self.database, table.stored_table_schema()),
                &table.stored_table_name(),
            )
            .collect();
        let reading = Reading {
            confinement: self,
            role,
        };
        admits(
            gates,
            &reading,
            &readable,
            |condition| is_tautology(self.truths, table, condition),
            |condition| self.entails(arm, index, facts, condition.original),
        )
        .map(|refused| refused.is_none())
    }

    /// Whether the row of `arm` at `index`, meeting every one of `facts`,
    /// stated of its columns, meets `target`. Besides `facts`, the other
    /// rows the arm reads and the rows the filters of each draw columns from
    /// tell what it meets, as [`Self::premises_hold`] reads them. Nothing of
    /// the key or the role tells it, so it is settled once for the run.
    fn entails(
        &self,
        arm: &Arm<'a, DB>,
        index: usize,
        facts: &[Expr],
        target: &Expr,
    ) -> Result<bool, LookupError> {
        let proved = arm.proved.get_or_init(|| {
            let proofs = &self.truths.kept().proofs.0;
            Rc::clone(proofs.borrow_mut().entry(ArmShape::new(arm)).or_default())
        });
        if let Some(met) = proved.settled(index, facts, target) {
            return Ok(met);
        }
        let met = self.entails_uncached(arm, index, facts, target)?;
        proved.settle(index, facts, target, met);
        Ok(met)
    }

    /// [`Self::entails`] uncached.
    fn entails_uncached(
        &self,
        arm: &Arm<'a, DB>,
        index: usize,
        facts: &[Expr],
        target: &Expr,
    ) -> Result<bool, LookupError> {
        let row = &arm.rows[index];
        let facts: Vec<Expr> = facts
            .iter()
            .flat_map(|fact| conjuncts(fact).into_iter().map(normalized))
            .collect();
        let target = normalized(target);
        // The disjunctions stated of the row are facts of it too, which the
        // facts may settle the target with before any of them is split.
        let either: Vec<Expr> = row.either_facts().map(normalized).collect();
        let with: Vec<&Expr> = facts.iter().chain(&either).collect();
        if self.entails_normalized(&with, &target, false)? {
            return Ok(true);
        }
        let joined = arm.rows.iter().enumerate().any(|(other, read)| {
            other != index && (!read.facts.is_empty() || !read.stated.is_empty())
        });
        if !joined && row.stated.is_empty() {
            return Ok(false);
        }
        self.cases_left.set(MAX_CASES);
        let premises = Premises::of_arm(arm, index, facts);
        if joined {
            self.premises_hold(premises, &target)
        } else {
            self.premises_entail(premises, &target)
        }
    }

    /// Whether the first row of `premises` meets `target`, normalized, in
    /// every case the statements left open split the premises into, taken
    /// in order until one splits them. A disjunction splits them into a case
    /// for each arm. Columns drawn from a walk leave one case, holding the
    /// row the walk reaches to what [`Self::walk_case`] proves every reached
    /// row meets. Columns drawn from another relation leave one case when
    /// [`Self::relation_keeps`] proves every row holding what the relation
    /// yields meets `target`, and none to take otherwise. An open that
    /// settles the target alone does so before the opens are expanded in
    /// turn, and the opens some case of which meets the target alone are
    /// expanded first, so that opens telling nothing of the target do not
    /// multiply the cases.
    fn premises_entail(
        &self,
        mut premises: Premises<'a, DB>,
        target: &Expr,
    ) -> Result<bool, LookupError> {
        let mut opens = Vec::new();
        while let Some(open) = premises.take_open() {
            opens.push(open);
        }
        let mut settling = vec![false; opens.len()];
        if opens.len() > 1 {
            for ((row, open), settles) in opens.iter().zip(&mut settling) {
                let Some(cases) = self.cases(&premises, *row, open.clone(), target)? else {
                    continue;
                };
                let total = cases.len();
                let held = self.holding(cases, target)?;
                if held == total {
                    return Ok(true);
                }
                *settles = held > 0;
            }
        }
        let order: Vec<usize> = (0..opens.len())
            .filter(|&index| settling[index])
            .chain((0..opens.len()).filter(|&index| !settling[index]))
            .collect();
        for (position, &index) in order.iter().enumerate() {
            let mut rest = premises.clone();
            for &later in &order[position + 1..] {
                let (row, open) = &opens[later];
                rest.rows[*row].open.push(open.clone());
            }
            let (row, open) = &opens[index];
            if let Some(cases) = self.cases(&rest, *row, open.clone(), target)? {
                return self.all_hold(cases, target);
            }
        }
        Ok(false)
    }

    /// Whether the first row of each of `cases` meets `target`.
    fn all_hold(&self, cases: Vec<Premises<'a, DB>>, target: &Expr) -> Result<bool, LookupError> {
        for case in cases {
            if !self.premises_hold(case, target)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// How many of `cases` have a first row meeting `target`.
    fn holding(&self, cases: Vec<Premises<'a, DB>>, target: &Expr) -> Result<usize, LookupError> {
        let mut held = 0;
        for case in cases {
            if self.premises_hold(case, target)? {
                held += 1;
            }
        }
        Ok(held)
    }

    /// Whether the first row of `premises` meets `target`, from what the
    /// rows meet or once [`Self::premises_entail`] expands them.
    fn premises_hold(
        &self,
        premises: Premises<'a, DB>,
        target: &Expr,
    ) -> Result<bool, LookupError> {
        Ok(self.premises_meet(&premises, target)? || self.premises_entail(premises, target)?)
    }

    /// Whether the first row of `premises` meets `target` from what it
    /// meets and what each other row meets on columns it shares with it, or
    /// does wherever it holds a value in the columns
    /// [`Self::met_where_null`] names.
    fn premises_meet(
        &self,
        premises: &Premises<'a, DB>,
        target: &Expr,
    ) -> Result<bool, LookupError> {
        if self.premises_meet_valued(premises, &[], target)? {
            return Ok(true);
        }
        if premises.rows.len() == 1 {
            return Ok(false);
        }
        let valued = self.met_where_null(premises.rows[0].table, target)?;
        Ok(!valued.is_empty() && self.premises_meet_valued(premises, &valued, target)?)
    }

    /// Whether the first row of `premises`, holding a value in each of
    /// `valued`, meets `target` from what it meets and what each other row
    /// meets on columns it shares with it.
    fn premises_meet_valued(
        &self,
        premises: &Premises<'a, DB>,
        valued: &[&'a DB::Column],
        target: &Expr,
    ) -> Result<bool, LookupError> {
        let equalities = self.equalities(premises, valued)?;
        let mut carried = Vec::new();
        for (index, row) in premises.rows.iter().enumerate().skip(1) {
            let shared = equalities.shared_columns(index, 0)?;
            if shared.is_empty() {
                continue;
            }
            carried.extend(
                row.facts
                    .iter()
                    .filter_map(|fact| restated(fact, &shared))
                    .map(|fact| normalized(&fact)),
            );
        }
        let facts: Vec<&Expr> = premises.rows[0].facts.iter().chain(&carried).collect();
        self.entails_normalized(&facts, target, true)
    }

    /// The rows of `premises` with the columns they hold one value in,
    /// following the foreign keys that check them while the first holds a
    /// value in each of `valued`.
    fn equalities(
        &self,
        premises: &Premises<'a, DB>,
        valued: &[&'a DB::Column],
    ) -> Result<RowEqualities<'_, 'a, DB>, LookupError> {
        let mut equalities = RowEqualities::new(&self.facts);
        for row in &premises.rows {
            equalities.add(row.table);
        }
        for &column in valued {
            equalities.hold(0, column)?;
        }
        for ((row, column), (other, other_column)) in &premises.equal {
            equalities.equate(*row, column, *other, other_column)?;
        }
        equalities.close()?;
        Ok(equalities)
    }

    /// The cases `open`, stated of the row of `premises` at `row`, splits
    /// the premises into, or `None` when it cannot be expanded or would split
    /// the proof into more than [`MAX_CASES`] cases. `target` is the
    /// condition the cases are to meet.
    fn cases(
        &self,
        premises: &Premises<'a, DB>,
        row: usize,
        open: Open<'a, DB>,
        target: &Expr,
    ) -> Result<Option<Vec<Premises<'a, DB>>>, LookupError> {
        let drawn = match open {
            Open::Either { arms, .. } => {
                let left = self.cases_left.get();
                if arms.len() > left {
                    return Ok(None);
                }
                self.cases_left.set(left - arms.len());
                return Ok(Some(
                    arms.into_iter()
                        .map(|conjunction| {
                            let mut case = premises.clone();
                            case.state(row, conjunction);
                            case
                        })
                        .collect(),
                ));
            }
            Open::Drawn(drawn) => drawn,
        };
        let mut within = premises.rows[row].within.clone();
        extend_once(&mut within, drawn.within.iter().copied());
        let reached = |function: &DB::Function| within.iter().any(|seen| ptr::eq(*seen, function));
        // The functions a subquery calls in its `FROM`, whose bodies the arms
        // read unless the call is left open as a drawn row.
        let mut called = Vec::new();
        match &drawn.from {
            DrawnFrom::Query(query) => {
                called = self.called_in_from(query)?;
                if called.iter().any(|function| reached(function)) {
                    return Ok(None);
                }
                extend_once(&mut within, called.iter().copied());
            }
            DrawnFrom::Call(call) => {
                if reached(call.function) {
                    return Ok(None);
                }
                within.push(call.function);
                if let Some(walk) = self.walk(call, drawn.reader)? {
                    let case = self.walk_case(
                        premises,
                        row,
                        &drawn.columns,
                        (call, drawn.reader),
                        &walk,
                        &within,
                        target,
                    )?;
                    return Ok(case.map(|case| vec![case]));
                }
            }
        }
        let equalities = self.equalities(premises, &[])?;
        let restated_target = if row == 0 {
            Some(target.clone())
        } else {
            restated(target, &equalities.shared_columns(0, row)?)
                .map(|restated| normalized(&restated))
        };
        let (anchor, invariant, onto) = if let Some(invariant) = restated_target {
            (None, invariant, row)
        } else {
            let pairs = equalities
                .valued_shared_columns(0, row)?
                .into_iter()
                .map(|(first, drawing)| {
                    (
                        first.stored_column_name().into_owned(),
                        drawing.stored_column_name().into_owned(),
                    )
                })
                .collect();
            (Some((premises.rows[0].table, pairs)), target.clone(), 0)
        };
        if !self.relation_keeps(
            (premises, row),
            (drawn.from.relation(), &drawn),
            (&within, &called),
            anchor,
            &invariant,
        )? {
            return Ok(None);
        }
        let mut case = premises.clone();
        case.rows[onto]
            .facts
            .extend(conjuncts(&invariant).into_iter().cloned());
        Ok(Some(vec![case]))
    }

    /// `premises` with the rows `arm` reads, read within the first of
    /// `within`, the columns of the row at `row` each of `columns` names
    /// holding the output at its position, and the rows of calls those
    /// outputs are drawn from left open for that row. A call to one of the
    /// second of `within` left open had its body left unread, which reading
    /// it then does not reach again.
    fn arm_case(
        premises: &Premises<'a, DB>,
        row: usize,
        columns: &[DrawnColumn],
        arm: &Arm<'a, DB>,
        (within, unread): (&[&'a DB::Function], &[&'a DB::Function]),
    ) -> Premises<'a, DB> {
        let mut case = premises.clone();
        let first = case.rows.len();
        for read in &arm.rows {
            case.push_read(read, within.to_vec());
        }
        for ((read, column), (other, other_column)) in &arm.equal {
            case.equal.push((
                (first + read, column.clone()),
                (first + other, other_column.clone()),
            ));
        }
        for (column, position) in columns {
            if let Some(Origin {
                row: Some((index, drawn)),
                ..
            }) = arm.outputs.get(*position)
            {
                case.equal
                    .push(((row, column.clone()), (first + index, drawn.clone())));
            }
        }
        for call in &arm.drawn_calls {
            let drawn: Vec<DrawnColumn> = columns
                .iter()
                .filter_map(|(column, position)| {
                    call.outputs
                        .iter()
                        .find(|(output, _)| output == position)
                        .map(|&(_, at)| (column.clone(), at))
                })
                .collect();
            if !drawn.is_empty() {
                case.rows[row].open.push(Open::Drawn(Drawn {
                    columns: drawn,
                    from: DrawnFrom::Call(Rc::clone(&call.call)),
                    reader: call.reader,
                    within: within
                        .iter()
                        .copied()
                        .filter(|function| {
                            !ptr::eq(*function, call.call.function)
                                || !unread.iter().any(|unread| ptr::eq(*unread, *function))
                        })
                        .collect(),
                }));
            }
        }
        case
    }

    /// Whether every row of the table of the row of `premises` at `row`
    /// holding in each column `drawn` draws the value its relation, written
    /// `relation`, yields at its position meets `invariant`, as each arm of
    /// the relation, read within `within` as [`Self::arm_case`] reads them,
    /// tells. With an `anchor`, `invariant` is stated of a row of the
    /// anchor's table holding the drawing row's value in each of its pairs
    /// of columns. Settled once for each relation, so that helpers drawing
    /// from helpers are read once each rather than once for each way of
    /// reaching them.
    fn relation_keeps(
        &self,
        (premises, row): (&Premises<'a, DB>, usize),
        (relation, drawn): (DrawnRelation, &Drawn<'a, DB>),
        within: (&[&'a DB::Function], &[&'a DB::Function]),
        anchor: Option<Anchor<'a, DB>>,
        invariant: &Expr,
    ) -> Result<bool, LookupError> {
        let table = premises.rows[row].table;
        let key = (
            relation,
            drawn.reader,
            ptr::from_ref(table).cast::<()>(),
            drawn.columns.clone(),
            anchor
                .as_ref()
                .map(|(first, pairs)| (ptr::from_ref(*first).cast::<()>(), pairs.clone())),
            invariant.clone(),
        );
        if let Some(known) = self.drawn_invariants.borrow().get(&key) {
            return Ok(known.unwrap_or(false));
        }
        self.drawn_invariants.borrow_mut().insert(key.clone(), None);
        let outer = self.capped.replace(true);
        let arms = match &drawn.from {
            DrawnFrom::Query(query) => {
                // The query declares every item it reads.
                let items = self.items.take();
                let arms = self.query_arms(query, drawn.reader);
                *self.items.borrow_mut() = items;
                arms
            }
            DrawnFrom::Call(call) => {
                self.helper_body_arms(call.function, drawn.reader, call.arguments.as_deref())
            }
        };
        self.capped.set(outer);
        let arms = arms?;
        let (drawing, drawn_row) = match anchor {
            None => {
                let mut drawing = Premises::new(table, Vec::new(), Vec::new());
                drawing.rows[0]
                    .within
                    .clone_from(&premises.rows[row].within);
                (drawing, 0)
            }
            Some((first, pairs)) => {
                let mut drawing = Premises::new(first, Vec::new(), Vec::new());
                drawing.rows[0].within.clone_from(&premises.rows[0].within);
                let drawn_row = drawing.push(table, premises.rows[row].within.clone());
                for (first_column, drawing_column) in pairs {
                    drawing
                        .equal
                        .push(((0, first_column), (drawn_row, drawing_column)));
                }
                (drawing, drawn_row)
            }
        };
        let outer = self.cases_left.replace(MAX_CASES);
        let mut kept = arms.is_some();
        for arm in arms.iter().flatten() {
            let case = Self::arm_case(&drawing, drawn_row, &drawn.columns, arm, within);
            if !self.premises_hold(case, invariant)? {
                kept = false;
                break;
            }
        }
        self.cases_left.set(outer);
        self.drawn_invariants.borrow_mut().insert(key, Some(kept));
        Ok(kept)
    }

    /// `premises` with a row of the edge of `walk`, which the call `called`
    /// runs, holding the columns of the row at `row` each of `columns` names
    /// in the column the walk yields at its position, when a known row of the
    /// edge holds those values and every edge row holding the values of a
    /// row the walk yields meets `target` restated of that row through the
    /// columns it shares with the first row of the premises, which it then
    /// meets.
    #[expect(
        clippy::too_many_arguments,
        reason = "the case extends the premises with one row of one walk for one target"
    )]
    fn walk_case(
        &self,
        premises: &Premises<'a, DB>,
        row: usize,
        columns: &[DrawnColumn],
        called: (&Call<'a, DB>, Reader),
        walk: &WalkArms<'a, DB>,
        within: &[&'a DB::Function],
        target: &Expr,
    ) -> Result<Option<Premises<'a, DB>>, LookupError> {
        // The ordinality column a call may add is no column of the walk.
        let drawn: Vec<(&str, &str)> = columns
            .iter()
            .filter_map(|(column, position)| {
                walk.to
                    .get(*position)
                    .map(|to| (to.as_str(), column.as_str()))
            })
            .collect();
        // Columns drawn from fewer than all the walk's columns may name an
        // edge row the walk never reached.
        if (0..walk.to.len()).any(|position| columns.iter().all(|(_, at)| *at != position)) {
            return Ok(None);
        }
        let mut case = premises.clone();
        for (_, column) in &drawn {
            case.equal
                .push(((row, (*column).to_owned()), (row, (*column).to_owned())));
        }
        // A walk row no edge row holds says nothing of the edge row the
        // invariant speaks of.
        if !self
            .equalities(&case, &[])?
            .holds_row_of(walk.edge, row, &drawn)?
        {
            return Ok(None);
        }
        let reached = case.push(walk.edge, within.to_vec());
        for (to, column) in &drawn {
            case.equal
                .push(((row, (*column).to_owned()), (reached, (*to).to_owned())));
        }
        let shared = self.equalities(&case, &[])?.shared_columns(0, reached)?;
        let Some(invariant) = restated(target, &shared) else {
            return Ok(None);
        };
        let invariant = normalized(&invariant);
        if !self.walk_keeps(called, walk, &invariant, within)? {
            return Ok(None);
        }
        case.rows[reached]
            .facts
            .extend(conjuncts(&invariant).into_iter().cloned());
        Ok(Some(case))
    }

    /// Whether every row of the edge of `walk`, which the call `called`
    /// runs, holding the values of a row the walk yields in the columns it
    /// yields them from, meets `invariant`, stated of the edge's columns.
    /// Every edge row holding the values a seed arm yields meets it, and so
    /// does every edge row holding the values a step yields once the edge
    /// row holding the values the step starts from does, when a known row
    /// holds them. By induction over the steps, every such row meets it.
    fn walk_keeps(
        &self,
        (call, reader): (&Call<'a, DB>, Reader),
        walk: &WalkArms<'a, DB>,
        invariant: &Expr,
        within: &[&'a DB::Function],
    ) -> Result<bool, LookupError> {
        let key = (
            (ptr::from_ref(call.function), call.arguments.clone(), reader),
            invariant.clone(),
        );
        if let Some(known) = self.invariants.borrow().get(&key) {
            return Ok(known.unwrap_or(false));
        }
        self.invariants.borrow_mut().insert(key.clone(), None);
        let outer = self.cases_left.replace(MAX_CASES);
        let kept = self.walk_keeps_uncached(walk, invariant, within)?;
        self.cases_left.set(outer);
        self.invariants.borrow_mut().insert(key, Some(kept));
        Ok(kept)
    }

    /// [`Self::walk_keeps`] uncached.
    fn walk_keeps_uncached(
        &self,
        walk: &WalkArms<'a, DB>,
        invariant: &Expr,
        within: &[&'a DB::Function],
    ) -> Result<bool, LookupError> {
        let yielded: Vec<DrawnColumn> = walk.to.iter().cloned().zip(0..).collect();
        let mut reached = Premises::new(walk.edge, Vec::new(), Vec::new());
        reached.rows[0].within = within.to_vec();
        for seed in &walk.seeds {
            let seeded = Self::arm_case(&reached, 0, &yielded, seed, (within, &[]));
            if !self.premises_hold(seeded, invariant)? {
                return Ok(false);
            }
        }
        let mut stepped = Self::arm_case(&reached, 0, &yielded, &walk.step, (within, &[]));
        let child = 1 + walk.edge_row;
        for from in &walk.from {
            stepped
                .equal
                .push(((child, from.clone()), (child, from.clone())));
        }
        let held: Vec<(&str, &str)> = walk
            .to
            .iter()
            .zip(&walk.from)
            .map(|(to, from)| (to.as_str(), from.as_str()))
            .collect();
        if !self
            .equalities(&stepped, &[])?
            .holds_row_of(walk.edge, child, &held)?
        {
            return Ok(false);
        }
        let parent = stepped.push(walk.edge, within.to_vec());
        stepped.rows[parent]
            .facts
            .extend(conjuncts(invariant).into_iter().cloned());
        for (to, from) in walk.to.iter().zip(&walk.from) {
            stepped
                .equal
                .push(((parent, to.clone()), (child, from.clone())));
        }
        self.premises_hold(stepped, invariant)
    }

    /// The functions the `FROM` lists of the selects of `query` call, and
    /// those of the `WITH` items those lists read, whose bodies its arms
    /// read. Calls in items only subqueries read are left to those
    /// subqueries.
    fn called_in_from(&self, query: &Query) -> Result<Vec<&'a DB::Function>, LookupError> {
        let mut called = Vec::new();
        let mut read_items: Vec<*const Cte> = Vec::new();
        // Each set to read, with the items in scope where it stands.
        let mut sets: Vec<(&SetExpr, Vec<ScopedItem<'_>>)> = vec![in_scope(query, Vec::new())];
        while let Some((body, items)) = sets.pop() {
            match body {
                SetExpr::Select(select) => {
                    for from in &select.from {
                        for factor in std::iter::once(&from.relation)
                            .chain(from.joins.iter().map(|join| &join.relation))
                        {
                            if let Some(call) = WrittenCall::relation(factor) {
                                called.extend(
                                    self.database
                                        .functions_reached_by(call, IdentifierCase::Folded)?,
                                );
                            } else if let TableFactor::Table {
                                name, args: None, ..
                            } = factor
                                && let Some(position) = read_item(name, &items)
                                && !read_items.contains(&ptr::from_ref(items[position].0))
                            {
                                let (item, visible) = items[position];
                                read_items.push(ptr::from_ref(item));
                                sets.push(in_scope(&item.query, items[..visible].to_vec()));
                            }
                        }
                    }
                }
                SetExpr::SetOperation { left, right, .. } => {
                    sets.push((left, items.clone()));
                    sets.push((right, items));
                }
                SetExpr::Query(query) => sets.push(in_scope(query, items)),
                _ => {}
            }
        }
        Ok(called)
    }

    /// [`Self::entails`] over normalized facts and target. Only the first
    /// disjunctive fact is split, since each of its arms states more than it
    /// does, so that a proof splitting another first holds under every arm.
    /// When `budgeted`, each split spends [`Confinement::cases_left`], and
    /// the target is not met once it runs out.
    fn entails_normalized(
        &self,
        facts: &[&Expr],
        target: &Expr,
        budgeted: bool,
    ) -> Result<bool, LookupError> {
        let target = unnest(target);
        if facts.iter().any(|fact| unnest(fact) == target) {
            return Ok(true);
        }
        let parts = conjuncts(target);
        if parts.len() > 1 {
            for part in parts {
                if !self.entails_normalized(facts, part, budgeted)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let arms = disjuncts(target);
        if arms.len() > 1 {
            for arm in arms {
                if self.entails_normalized(facts, arm, budgeted)? {
                    return Ok(true);
                }
            }
        }
        if let Some((items, wider)) = membership(target) {
            for fact in facts {
                if let Some((stated, members)) = membership(fact)
                    && stated == items
                    && self.is_set_within(&members, &wider)?
                {
                    return Ok(true);
                }
            }
        }
        // A row kept out of a set is kept out of every set within it.
        if let Some((items, narrower)) = exclusion(target) {
            for fact in facts {
                if let Some((stated, excluded)) = exclusion(fact)
                    && stated == items
                    && self.is_set_within(&narrower, &excluded)?
                {
                    return Ok(true);
                }
            }
        }
        let Some((index, arms)) = facts
            .iter()
            .map(|fact| disjuncts(fact))
            .enumerate()
            .find(|(_, arms)| arms.len() > 1)
        else {
            return Ok(false);
        };
        if budgeted {
            let left = self.cases_left.get();
            if arms.len() > left {
                return Ok(false);
            }
            self.cases_left.set(left - arms.len());
        }
        let mut assumed = facts.to_vec();
        assumed.remove(index);
        let others = assumed.len();
        for arm in arms {
            assumed.truncate(others);
            assumed.extend(conjuncts(arm));
            if !self.entails_normalized(&assumed, target, budgeted)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether every value the set expression `narrower` yields is one
    /// `wider` yields, as [`HelperSets::is_set_within`] reads them.
    fn is_set_within(&self, narrower: &Expr, wider: &Expr) -> Result<bool, LookupError> {
        self.sets.is_set_within(self.deployment, narrower, wider)
    }

    /// The arms of the helper `clause` reads the written key from, cached by
    /// the clause. The clause draws one column from a call to a
    /// set-returning `LANGUAGE sql` function, as `column IN (SELECT
    /// helper())` or `column = ANY (ARRAY(SELECT helper()))`, or draws
    /// `(items) IN (SELECT ... FROM relation alias)` over one such call or
    /// one table, read as the arm of an invoker helper selecting it, or
    /// finds a row of such a call as [`Self::exists_arms`] reads it.
    fn helper_arms(&self, clause: &Expr) -> Result<Option<Rc<HelperArms<'a, DB>>>, LookupError> {
        if let Some(cached) = self.helpers.borrow().get(clause) {
            return Ok(cached.clone());
        }
        let found = self.read_helper_arms(clause)?.map(Rc::new);
        self.helpers
            .borrow_mut()
            .insert(clause.clone(), found.clone());
        Ok(found)
    }

    /// [`Self::helper_arms`] uncached.
    fn read_helper_arms(&self, clause: &Expr) -> Result<Option<HelperArms<'a, DB>>, LookupError> {
        if let Expr::Exists {
            subquery,
            negated: false,
        } = unnest(clause)
        {
            return self.exists_arms(subquery);
        }
        if let Some(([item], set)) = membership(clause)
            && let Expr::Function(call) = set.as_ref()
        {
            let Some(function) =
                called(self.database, call)?.filter(|function| function.returns_set())
            else {
                return Ok(None);
            };
            let arguments = self.check_arguments(function, defaulted_arguments(call, function))?;
            return Ok(self
                .helper_body_arms(function, Reader::Writer, arguments.as_deref())?
                .filter(|arms| arms.iter().all(|arm| arm.outputs.len() == 1))
                .map(|arms| HelperArms::new(&self.key_columns, slice::from_ref(item), arms)));
        }
        let Expr::In {
            expr,
            target: InTarget::Subquery(query),
            negated: false,
            ..
        } = unnest(clause)
        else {
            return Ok(None);
        };
        let items = match unnest(expr) {
            Expr::Tuple(items) => items.as_slice(),
            item => slice::from_ref(item),
        };
        let Some(select) = plain_select(query) else {
            return Ok(None);
        };
        let [from] = select.from.as_slice() else {
            return Ok(None);
        };
        if !from.joins.is_empty()
            || !matches!(
                from.relation,
                TableFactor::Table { .. } | TableFactor::Function { .. }
            )
        {
            return Ok(None);
        }
        let Some(arms) = self.select_arms(select, Reader::Writer)? else {
            return Ok(None);
        };
        Ok(Some(HelperArms::new(&self.key_columns, items, arms)))
    }

    /// The arms of the helper an `EXISTS` over `query` calls with key
    /// columns, each drawing a key column from the column of a row it reads
    /// that its filters equate with the column's [`written_key`]. The query
    /// selects from that call alone and filters, groups and aggregates
    /// nothing, so it finds a row exactly where an arm yields one.
    fn exists_arms(&self, query: &Query) -> Result<Option<HelperArms<'a, DB>>, LookupError> {
        let Some(select) = witnessed(query).filter(|_| query.with.is_none()) else {
            return Ok(None);
        };
        let [from] = select.from.as_slice() else {
            return Ok(None);
        };
        if !from.joins.is_empty() || !filters_nothing(select) {
            return Ok(None);
        }
        let Some(call) = WrittenCall::relation(&from.relation) else {
            return Ok(None);
        };
        let Some(function) = called(self.database, call)?.filter(|function| function.returns_set())
        else {
            return Ok(None);
        };
        let Some(arguments) = self
            .check_arguments(
                function,
                defaulted_relation_arguments(&from.relation, function),
            )?
            .filter(|arguments| {
                arguments
                    .iter()
                    .any(|argument| written_key_position(argument).is_some())
            })
        else {
            return Ok(None);
        };
        let Some(arms) = self
            .helper_body_arms(function, Reader::Writer, Some(&arguments))?
            .filter(|arms| arms.iter().all(|arm| arm.witnessed))
        else {
            return Ok(None);
        };
        let items: Vec<Expr> = self
            .key_columns
            .iter()
            .map(|column| Expr::Identifier(Ident::with_quote('"', column.as_ref())))
            .collect();
        let arms = arms
            .into_iter()
            .map(|arm| Arm {
                outputs: self.key_origins(&arm),
                calls: Vec::new(),
                drawn_calls: Vec::new(),
                ..arm
            })
            .collect();
        Ok(Some(HelperArms::new(&self.key_columns, &items, arms)))
    }

    /// The origin of each key column in `arm`, an arm of a helper the check
    /// passes the [`written_key`] of key columns: the column of a row of the
    /// arm one of its facts equates with that key, as
    /// [`Self::equated_key`] reads it.
    fn key_origins(&self, arm: &Arm<'a, DB>) -> Vec<Origin> {
        (0..self.key_columns.len())
            .map(|position| {
                arm.rows
                    .iter()
                    .enumerate()
                    .find_map(|(index, row)| {
                        row.facts
                            .iter()
                            .chain(row.either_facts())
                            .find_map(|fact| self.equated_key(fact, position))
                            .map(|column| Origin {
                                row: Some((index, column)),
                                members: Vec::new(),
                            })
                    })
                    .unwrap_or_default()
            })
            .collect()
    }

    /// The stored name of the column `condition`, stated of the columns of
    /// one row, holds equal to the [`written_key`] of the key column at
    /// `position` wherever the check looks the key up: by an equality among
    /// its conjuncts, or in every arm of one but those testing that key `IS
    /// NULL` under a check that `NULL` skips.
    fn equated_key(&self, condition: &Expr, position: usize) -> Option<String> {
        conjuncts(condition).into_iter().find_map(|conjunct| {
            let arms = disjuncts(conjunct);
            if arms.len() < 2 {
                return equated(conjunct).into_iter().find_map(|(left, right)| {
                    [(left, right), (right, left)]
                        .into_iter()
                        .find(|(column, key)| {
                            is_column(column) && written_key_position(key) == Some(position)
                        })
                        .and_then(|(column, _)| stored_name(column))
                        .map(Cow::into_owned)
                });
            }
            let mut held = None;
            for arm in arms {
                if self.null_skips
                    && conjuncts(arm).into_iter().any(|conjunct| {
                        matches!(unnest(conjunct), Expr::IsNull { expr, .. }
                            if written_key_position(expr) == Some(position))
                    })
                {
                    continue;
                }
                let column = self.equated_key(arm, position)?;
                if held.as_ref().is_some_and(|held| *held != column) {
                    return None;
                }
                held = Some(column);
            }
            held
        })
    }

    /// The arms of `select`, read by `reader`, or `None` when one of its
    /// relations cannot be read.
    fn select_arms(
        &self,
        select: &Select,
        reader: Reader,
    ) -> Result<Option<Vec<Arm<'a, DB>>>, LookupError> {
        let mut rows: Vec<Row<'a, DB>> = Vec::new();
        let Some(mut sources) = self.read_sources(select, reader, &mut rows)? else {
            return Ok(None);
        };
        self.sourced_arms(select, reader, &mut sources, rows)
    }

    /// [`Self::select_arms`] over `sources`, the relations the `FROM` of
    /// `select` reads, adding `rows`, as [`Self::read_sources`] reads them.
    /// The source whose helper the arms are read through becomes
    /// [`SourceKind::Helper`].
    fn sourced_arms(
        &self,
        select: &Select,
        reader: Reader,
        sources: &mut [Source<'a, DB>],
        mut rows: Vec<Row<'a, DB>>,
    ) -> Result<Option<Vec<Arm<'a, DB>>>, LookupError> {
        let resolve = |expression: &Expr| resolve_in(sources, expression);
        // Filters on one row become its facts, and memberships of a column
        // become members of the values the arm draws from it.
        let mut members: Vec<(usize, String, Expr)> = Vec::new();
        for filter in filters(select) {
            if let Some((source, column, held)) = self.unheld(filter, sources, reader)?
                && let SourceKind::Table(index) = sources[source].kind
            {
                rows[index].unheld.push((column, held));
            }
            if let Some((items, set)) = membership(filter)
                && let [item] = items
                && let Some((source, column)) = resolve(unnest(item))
                && self.admissible(&set, reader)?
                && !self.names_item(set.as_ref())
            {
                members.push((source, column, set.into_owned()));
            }
            let mut row = None;
            let mut stated = Stated::default();
            self.state(filter, sources, reader, &mut row, &mut stated)?;
            let Some(index) = row else {
                continue;
            };
            rows[index].facts.extend(stated.facts);
            rows[index].stated.extend(stated.open);
        }
        let equal = self.joined(select, sources, reader, &mut rows);
        // The source and column of each output, when it names one.
        let Some(projected) = outputs(sources, select).map(|outputs| {
            outputs
                .into_iter()
                .map(|(_, origin)| origin)
                .collect::<Vec<_>>()
        }) else {
            return Ok(None);
        };
        let helper = self.expanded_helper(sources, !rows.is_empty(), reader)?;
        let origin = |entry: &Option<(usize, String)>, arm: Option<&Arm<'a, DB>>| {
            let Some((index, column)) = entry else {
                return Origin::default();
            };
            let source = &sources[*index];
            let position = source.columns.iter().position(|name| name == column);
            let mut origin = match (&source.kind, arm) {
                (SourceKind::Table(row), _) => Origin {
                    row: Some((*row, column.clone())),
                    members: Vec::new(),
                },
                (SourceKind::Helper, Some(arm)) => position
                    .and_then(|position| arm.outputs.get(position))
                    .cloned()
                    .unwrap_or_default(),
                _ => Origin::default(),
            };
            origin.members.extend(
                position
                    .and_then(|position| source.sets.get(position))
                    .cloned(),
            );
            origin.members.extend(
                members
                    .iter()
                    .filter(|(from, name, _)| from == index && name == column)
                    .map(|(_, _, set)| set.clone()),
            );
            origin
        };
        let drawn = drawn_positions(sources, &projected);
        let witnessed = yields_per_row(select);
        Ok(Some(match helper {
            None => vec![Arm {
                outputs: projected.iter().map(|entry| origin(entry, None)).collect(),
                calls: call_rows(sources, &drawn, None),
                drawn_calls: drawn_calls(sources, &drawn, reader, None),
                rows,
                equal,
                witnessed,
                proved: OnceCell::new(),
            }],
            Some(arms) => arms
                .into_iter()
                .map(|arm| Arm {
                    outputs: projected
                        .iter()
                        .map(|entry| origin(entry, Some(&arm)))
                        .collect(),
                    calls: call_rows(sources, &drawn, Some(&arm)),
                    drawn_calls: drawn_calls(sources, &drawn, reader, Some(&arm)),
                    rows: arm.rows,
                    equal: arm.equal,
                    witnessed: witnessed && arm.witnessed,
                    proved: OnceCell::new(),
                })
                .collect(),
        }))
    }

    /// The pairs of columns of two of `rows`, the rows of the tables among
    /// `sources`, that an equality `select` filters on holds one value in.
    /// The columns of one of `rows` equalities join to columns of one call
    /// or plain `WITH` item among `sources`, read by `reader`, are instead
    /// drawn from one row of that relation, as an open of the row.
    fn joined(
        &self,
        select: &Select,
        sources: &[Source<'a, DB>],
        reader: Reader,
        rows: &mut [Row<'a, DB>],
    ) -> Vec<ColumnEquality> {
        let mut equal = Vec::new();
        // The columns each row draws from each relation, by the row and the
        // relation's source.
        let mut joined: Vec<((usize, usize), Vec<DrawnColumn>)> = Vec::new();
        for (left, right) in filters(select).flat_map(equated) {
            let (Some(left), Some(right)) = (
                resolved_at(sources, unnest(left)),
                resolved_at(sources, unnest(right)),
            ) else {
                continue;
            };
            for ((own, position), (other, other_position)) in [(left, right), (right, left)] {
                let SourceKind::Table(row) = sources[own].kind else {
                    continue;
                };
                let column = sources[own].columns[position].clone();
                match sources[other].kind {
                    SourceKind::Table(other_row) if row < other_row => {
                        let other_column = sources[other].columns[other_position].clone();
                        equal.push(((row, column), (other_row, other_column)));
                    }
                    SourceKind::Opaque => {
                        let drawn = (column, other_position);
                        match joined.iter_mut().find(|(key, _)| *key == (row, other)) {
                            Some((_, columns)) => columns.push(drawn),
                            None => joined.push(((row, other), vec![drawn])),
                        }
                    }
                    SourceKind::Table(_) | SourceKind::Helper => {}
                }
            }
        }
        for ((row, source), columns) in joined {
            let source = &sources[source];
            let from = match (&source.call, &source.item) {
                (Some(call), _) => DrawnFrom::Call(Rc::clone(call)),
                (None, Some((index, item))) => {
                    let Some(query) = self.scoped(&item.query, *index) else {
                        continue;
                    };
                    DrawnFrom::Query(Rc::new(query))
                }
                (None, None) => continue,
            };
            rows[row].stated.push(Open::Drawn(Drawn {
                columns,
                from,
                reader,
                within: Vec::new(),
            }));
        }
        equal
    }

    /// Adds to `stated` what `condition`, read by `reader`, states of the one
    /// row of a table among `sources` it reads, recorded in `row`. That is
    /// the condition itself when it reads no other row and `reader` reads it
    /// as the writer would, the columns of the row it draws from a subquery,
    /// and, for a disjunction one of whose arms draws columns, what each arm
    /// states, in place of the disjunction. An arm stating nothing leaves the
    /// disjunction stating no more than itself.
    fn state(
        &self,
        condition: &Expr,
        sources: &[Source<'a, DB>],
        reader: Reader,
        row: &mut Option<usize>,
        stated: &mut Stated<'a, DB>,
    ) -> Result<(), LookupError> {
        let arms = disjuncts(condition);
        let mut either = None;
        if arms.len() > 1 {
            let mut conjunctions = Vec::with_capacity(arms.len());
            for arm in &arms {
                let mut conjunction = Stated::default();
                for conjunct in conjuncts(arm) {
                    self.state(conjunct, sources, reader, row, &mut conjunction)?;
                }
                if conjunction.facts.is_empty() && conjunction.open.is_empty() {
                    break;
                }
                conjunctions.push(conjunction);
            }
            if conjunctions.len() == arms.len()
                && conjunctions.iter().any(|arm| !arm.open.is_empty())
            {
                either = Some(conjunctions);
            }
        } else if let Some((columns, query)) = drawn(condition, sources, row)
            && let Some(drawn) = self.bound_drawn(columns, query, reader)?
        {
            stated.open.push(Open::Drawn(drawn));
        }
        let mut on = *row;
        let mut fact = requalified(condition, |reference| {
            let (source, column) = resolve_in(sources, reference)?;
            let SourceKind::Table(index) = sources[source].kind else {
                return None;
            };
            if on.is_some_and(|on| on != index) {
                return None;
            }
            on = Some(index);
            Some(column)
        });
        if let Some(requalified) = &fact {
            if !self.names_item(condition) && self.admissible(requalified, reader)? {
                *row = on;
            } else {
                fact = None;
            }
        }
        match either {
            // A fact of the disjunction would split every proof on it again.
            Some(arms) => stated.open.push(Open::Either {
                arms,
                fact: fact.map(Box::new),
            }),
            None => stated.facts.extend(fact),
        }
        Ok(())
    }

    /// The call to a set-returning function `query` selects alone from
    /// nothing.
    fn selected_call(&self, query: &Query) -> Result<Option<Call<'a, DB>>, LookupError> {
        let Some(Expr::Function(call)) = scalar(query).map(unnest) else {
            return Ok(None);
        };
        let Some(function) = called(self.database, call)?.filter(|function| {
            function.returns_set() && function.returned_columns(self.database).nth(1).is_none()
        }) else {
            return Ok(None);
        };
        Ok(Some(Call {
            function,
            arguments: self.bound_arguments(function, defaulted_arguments(call, function))?,
        }))
    }

    /// The source and column of the row `filter` keeps only when no row of
    /// the parent holds the column's value, with the stored name of the
    /// parent's column holding it, as `NOT EXISTS (SELECT ... FROM parent p
    /// WHERE p.held = row.column)` or `row.column NOT IN (SELECT held FROM
    /// parent)`, besides which the subquery may only test `held IS NOT
    /// NULL`. `reader` reads the subquery, and must read every row of the
    /// parent.
    fn unheld(
        &self,
        filter: &Expr,
        sources: &[Source<'a, DB>],
        reader: Reader,
    ) -> Result<Option<(usize, String, String)>, LookupError> {
        if self.names_item(filter) {
            return Ok(None);
        }
        let (outer, query) = match unnest(filter) {
            Expr::Exists {
                subquery,
                negated: true,
            } => (None, subquery.as_ref()),
            Expr::In {
                expr,
                target: InTarget::Subquery(query),
                negated: true,
                ..
            } => (Some(expr.as_ref()), query.as_ref()),
            _ => return Ok(None),
        };
        let Some((select, inner)) = self.parent_read(query, reader)? else {
            return Ok(None);
        };
        let inner_column = |expression: &Expr| {
            resolve_in(slice::from_ref(&inner), unnest(expression)).map(|(_, column)| column)
        };
        // The inner columns the subquery tests `IS NOT NULL`, and its other
        // conjuncts.
        let mut tested = Vec::new();
        let mut others = Vec::new();
        for conjunct in select.selection.iter().flat_map(conjuncts) {
            match unnest(conjunct) {
                Expr::IsNotNull { expr: column, .. } if let Some(column) = inner_column(column) => {
                    tested.push(column);
                }
                other => others.push(other),
            }
        }
        let found = if let Some(outer) = outer {
            let (
                [
                    SelectItem::UnnamedExpr(projected)
                    | SelectItem::ExprWithAlias {
                        expr: projected, ..
                    },
                ],
                [],
            ) = (select.projection.as_slice(), others.as_slice())
            else {
                return Ok(None);
            };
            inner_column(projected).zip(resolve_in(sources, unnest(outer)))
        } else {
            let [
                Expr::BinaryOp {
                    left,
                    op: BinaryOperator::Eq,
                    right,
                },
            ] = others.as_slice()
            else {
                return Ok(None);
            };
            // An outer column is qualified by a relation the subquery
            // does not read, so that it names no inner column.
            let outer_column = |expression: &Expr| match unnest(expression) {
                qualified @ Expr::CompoundIdentifier(parts)
                    if parts.len() == 2 && identifier(&parts[0]) != inner.name =>
                {
                    resolve_in(sources, qualified)
                }
                _ => None,
            };
            [(left, right), (right, left)]
                .into_iter()
                .find_map(|(held, own)| inner_column(held).zip(outer_column(own)))
        };
        let Some((held, (source, column))) = found else {
            return Ok(None);
        };
        if tested.iter().any(|tested| *tested != held) || !self.reads_every_parent_row(reader)? {
            return Ok(None);
        }
        Ok(Some((source, column, held)))
    }

    /// The select `query` runs and its source, when it reads the parent and
    /// nothing else under no limit, sample or column renaming, so that every
    /// row of the parent its reader sees reaches its filter.
    fn parent_read<'q>(
        &self,
        query: &'q Query,
        reader: Reader,
    ) -> Result<Option<(&'q Select, Source<'a, DB>)>, LookupError> {
        let Some(select) = plain_select(query) else {
            return Ok(None);
        };
        let ([from], None, None, None) = (
            select.from.as_slice(),
            &query.limit_clause,
            &query.fetch,
            &select.having,
        ) else {
            return Ok(None);
        };
        let TableFactor::Table {
            name,
            alias,
            args: None,
            sample: None,
            ..
        } = &from.relation
        else {
            return Ok(None);
        };
        if !from.joins.is_empty() {
            return Ok(None);
        }
        let renamed_columns = renamed(alias.as_ref());
        let mut read = Vec::new();
        let Some(source) =
            self.table_source(name, alias.as_ref(), &renamed_columns, reader, &mut read)?
        else {
            return Ok(None);
        };
        Ok(read
            .first()
            .is_some_and(|row| row.table == self.parent)
            .then_some((select, source)))
    }

    /// Whether `reader` reads every row of the parent, under the rights of
    /// the innermost definer it reads within, or else as the writer past no
    /// row security.
    fn reads_every_parent_row(&self, reader: Reader) -> Result<bool, LookupError> {
        let definer = match reader {
            Reader::Body { definer: true } => self
                .reading
                .borrow()
                .iter()
                .rev()
                .copied()
                .find(|function| function.security_mode() == FunctionSecurity::Definer),
            _ => None,
        };
        match definer {
            Some(function) => reads_every_row(self.database, function, self.parent),
            None => Ok(!self.parent.has_row_level_security(self.database)?),
        }
    }

    /// The relations the `FROM` of `select` reads, read by `reader`, with
    /// the rows they add to `rows`, or `None` when one joins other than by a
    /// cross join or an inner join on a condition, or cannot be followed.
    fn read_sources(
        &self,
        select: &Select,
        reader: Reader,
        rows: &mut Vec<Row<'a, DB>>,
    ) -> Result<Option<Vec<Source<'a, DB>>>, LookupError> {
        let mut sources = Vec::new();
        for from in &select.from {
            if from.joins.iter().any(|join| {
                !matches!(
                    join.join_operator,
                    JoinOperator::CrossJoin(_)
                        | JoinOperator::Join(JoinConstraint::On(_))
                        | JoinOperator::Inner(JoinConstraint::On(_))
                )
            }) {
                return Ok(None);
            }
            for factor in
                std::iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
            {
                let Some(source) = self.source(factor, reader, rows)? else {
                    return Ok(None);
                };
                sources.push(source);
            }
        }
        Ok(Some(sources))
    }

    /// The relation `factor` reads, with the rows it adds to `rows`, or
    /// `None` when it is one the arm cannot follow.
    fn source(
        &self,
        factor: &TableFactor,
        reader: Reader,
        rows: &mut Vec<Row<'a, DB>>,
    ) -> Result<Option<Source<'a, DB>>, LookupError> {
        let alias = match factor {
            TableFactor::Table { alias, .. }
            | TableFactor::Function { alias, .. }
            | TableFactor::Derived { alias, .. }
            | TableFactor::UNNEST { alias, .. } => alias.as_ref(),
            _ => return Ok(None),
        };
        let renamed_columns = renamed(alias);
        // A subquery or an array expansion yields rows the arm learns nothing
        // of.
        if let TableFactor::Derived { .. } | TableFactor::UNNEST { .. } = factor {
            let Some(alias) = alias else {
                return Ok(None);
            };
            return Ok(Some(Source {
                name: identifier(&alias.name),
                columns: renamed_columns,
                counted: false,
                sets: Vec::new(),
                call: None,
                item: None,
                kind: SourceKind::Opaque,
            }));
        }
        if let TableFactor::Table {
            name, args: None, ..
        } = factor
        {
            if let Some(source) = self.item_source(name, alias, &renamed_columns, reader)? {
                return Ok(Some(source));
            }
            return self.table_source(name, alias, &renamed_columns, reader, rows);
        }
        self.call_source(factor, alias, renamed_columns, reader)
    }

    /// The rows of the `WITH` item `name` names, read by `reader` under
    /// `alias` renaming its leading columns to `renamed_columns`, when one
    /// is in scope.
    fn item_source(
        &self,
        name: &ObjectName,
        alias: Option<&TableAlias>,
        renamed_columns: &[String],
        reader: Reader,
    ) -> Result<Option<Source<'a, DB>>, LookupError> {
        let Some(part) = single_name(name) else {
            return Ok(None);
        };
        let found = self
            .items
            .borrow()
            .iter()
            .enumerate()
            .rev()
            .find(|(_, item)| item.name == part)
            .map(|(index, item)| (index, Rc::clone(item)));
        let Some((index, item)) = found else {
            return Ok(None);
        };
        let (columns, plain) = match &item.rows {
            ItemRows::Walk(columns) => (Some(columns.clone()), None),
            ItemRows::Query(cte) => (
                self.item_columns(index, cte, reader)?,
                Some((index, Rc::clone(cte))),
            ),
        };
        let (columns, counted) = match columns {
            Some(mut columns) if renamed_columns.len() <= columns.len() => {
                for (column, renamed) in columns.iter_mut().zip(renamed_columns) {
                    column.clone_from(renamed);
                }
                (columns, true)
            }
            _ => (renamed_columns.to_vec(), false),
        };
        Ok(Some(Source {
            name: alias.map_or_else(|| item.name.clone(), |alias| identifier(&alias.name)),
            columns,
            counted,
            sets: Vec::new(),
            call: None,
            item: plain,
            kind: SourceKind::Opaque,
        }))
    }

    /// The stored names of the columns the plain `WITH` item `cte`, at
    /// `index` among the items in scope, yields to `reader`, by position, or
    /// `None` when its query does not name each.
    fn item_columns(
        &self,
        index: usize,
        cte: &Cte,
        reader: Reader,
    ) -> Result<Option<Vec<String>>, LookupError> {
        let mut body = cte.query.body.as_ref();
        while let SetExpr::SetOperation { left, .. } = body {
            body = left;
        }
        let SetExpr::Select(select) = body else {
            return Ok(None);
        };
        let sources = if select.projection.iter().any(|item| {
            matches!(
                item,
                SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..)
            )
        }) {
            let Some(own) = cte
                .query
                .with
                .as_ref()
                .map_or(Some(Vec::new()), plain_items)
            else {
                return Ok(None);
            };
            let hidden = self.items.borrow_mut().split_off(index);
            self.items.borrow_mut().extend(own);
            let sources = self.read_sources(select, reader, &mut Vec::new());
            self.items.borrow_mut().truncate(index);
            self.items.borrow_mut().extend(hidden);
            let Some(sources) = sources? else {
                return Ok(None);
            };
            sources
        } else {
            Vec::new()
        };
        let Some(outputs) = outputs(&sources, select) else {
            return Ok(None);
        };
        let mut columns: Vec<String> = outputs.into_iter().map(|(name, _)| name).collect();
        for (column, declared) in columns.iter_mut().zip(renamed(Some(&cte.alias))) {
            *column = declared;
        }
        Ok(Some(columns))
    }

    /// The call `factor` makes, read under `alias` renaming its leading
    /// columns to `renamed_columns`, or `None` when it is one the arm cannot
    /// follow.
    fn call_source(
        &self,
        factor: &TableFactor,
        alias: Option<&TableAlias>,
        renamed_columns: Vec<String>,
        reader: Reader,
    ) -> Result<Option<Source<'a, DB>>, LookupError> {
        let Some(call) = WrittenCall::relation(factor) else {
            return Ok(None);
        };
        let called: Vec<&DB::Function> = self
            .database
            .functions_reached_by(call, IdentifierCase::Folded)?
            .collect();
        let function = match called.as_slice() {
            [function] => Some(*function),
            _ => None,
        };
        let name = call.to_string();
        let exposed = alias.map(|alias| identifier(&alias.name)).or_else(|| {
            let (TableFactor::Table { name, .. } | TableFactor::Function { name, .. }) = factor
            else {
                return None;
            };
            name.0
                .last()
                .and_then(|part| part.as_ident())
                .map(identifier)
        });
        let Some(exposed) = exposed else {
            return Ok(None);
        };
        let mut columns: Vec<String> = function.map_or_else(Vec::new, |function| {
            function
                .returned_columns(self.database)
                .map(|(name, _)| {
                    normalize_identifier(name.name(), name.name_is_quoted()).into_owned()
                })
                .collect()
        });
        if columns.is_empty() && function.is_some_and(FunctionLike::returns_set) {
            columns.push(exposed.clone());
        }
        let counted =
            function.is_some() && !columns.is_empty() && renamed_columns.len() <= columns.len();
        let width = if counted {
            columns.len()
        } else {
            renamed_columns.len()
        };
        let sets = self.call_sets(&name, counted.then_some(columns.as_slice()), width, reader)?;
        for (column, renamed) in columns.iter_mut().zip(&renamed_columns) {
            column.clone_from(renamed);
        }
        if !counted {
            columns = renamed_columns;
        }
        let call = match function {
            Some(function) => Some(Rc::new(Call {
                function,
                arguments: self
                    .bound_arguments(function, defaulted_relation_arguments(factor, function))?,
            })),
            None => None,
        };
        Ok(Some(Source {
            name: exposed,
            columns,
            counted,
            sets,
            call,
            item: None,
            kind: SourceKind::Opaque,
        }))
    }

    /// The set each column of the call written `call` takes its values in,
    /// by position. The call itself is the set of its only column when
    /// `width`, the number of its columns, is one, and `(call).column` the
    /// set of each column `names` lists by stored name otherwise. None when
    /// the call reads a column or parameter, or yields to `reader` what it
    /// does not yield the writer.
    fn call_sets(
        &self,
        call: &str,
        names: Option<&[String]>,
        width: usize,
        reader: Reader,
    ) -> Result<Vec<Expr>, LookupError> {
        let Ok(call) = Parser::new(&PostgreSqlDialect {})
            .try_with_sql(call)
            .and_then(|mut parser| parser.parse_expr())
        else {
            return Ok(Vec::new());
        };
        if reads_column_or_parameter(&call)
            || self.names_item(&call)
            || !self.admissible(&call, reader)?
        {
            return Ok(Vec::new());
        }
        Ok(match names {
            _ if width == 1 => vec![call],
            Some(names) => names
                .iter()
                .map(|column| column_of(call.clone(), column))
                .collect(),
            None => Vec::new(),
        })
    }

    /// The table `name` reads under `alias`, renaming its leading columns
    /// to `renamed_columns`, with the row it adds to `rows`, or `None` when
    /// it names no table. A table read with a column renamed to another name
    /// yields rows the arm learns nothing of, since facts and origins name
    /// the stored columns.
    fn table_source(
        &self,
        name: &ObjectName,
        alias: Option<&TableAlias>,
        renamed_columns: &[String],
        reader: Reader,
        rows: &mut Vec<Row<'a, DB>>,
    ) -> Result<Option<Source<'a, DB>>, LookupError> {
        let rendered = name.to_string();
        let Some(table) = TargetName::parse(&rendered).ok().and_then(|target| {
            self.database
                .resolve_target_table(target, IdentifierCase::Folded)
                .ok()
                .flatten()
        }) else {
            return Ok(None);
        };
        let mut columns: Vec<String> = table
            .columns(self.database)?
            .map(|column| column.stored_column_name().into_owned())
            .collect();
        let renames = columns
            .iter()
            .zip(renamed_columns)
            .any(|(column, renamed)| column != renamed);
        for (column, alias) in columns.iter_mut().zip(renamed_columns) {
            alias.clone_into(column);
        }
        let exposed = alias.map_or_else(
            || {
                name.0
                    .last()
                    .and_then(|part| part.as_ident())
                    .map(identifier)
            },
            |alias| Some(identifier(&alias.name)),
        );
        let Some(exposed) = exposed else {
            return Ok(None);
        };
        let kind = if renames {
            SourceKind::Opaque
        } else {
            rows.push(Row {
                table,
                facts: Vec::new(),
                read_by_writer: reader == Reader::Writer,
                unheld: Vec::new(),
                stated: Vec::new(),
            });
            SourceKind::Table(rows.len() - 1)
        };
        Ok(Some(Source {
            name: exposed,
            columns,
            counted: true,
            sets: Vec::new(),
            call: None,
            item: None,
            kind,
        }))
    }

    /// The arms of the body of the set-returning `LANGUAGE sql` `function`,
    /// called by `reader` with `arguments` when they are known, read as its
    /// owner when it or a helper enclosing the call is a definer, or `None`
    /// when [`Self::helper_body`] reads no body, the body is not one query of
    /// plain selects over plain `WITH` items, or the call is within its own
    /// body.
    fn helper_body_arms(
        &self,
        function: &'a DB::Function,
        reader: Reader,
        arguments: Option<&[Expr]>,
    ) -> Result<Option<Vec<Arm<'a, DB>>>, LookupError> {
        if self.is_reading(function) {
            return Ok(None);
        }
        let Some(body) = self.helper_body(function, arguments)? else {
            return Ok(None);
        };
        let key = self.capped.get().then(|| {
            (
                ptr::from_ref(function),
                arguments.map(<[Expr]>::to_vec),
                reader,
            )
        });
        if key
            .as_ref()
            .is_some_and(|key| self.unread.borrow().contains(key))
        {
            return Ok(None);
        }
        // The body sees none of the caller's `WITH` items.
        let items = self.items.take();
        self.reading.borrow_mut().push(function);
        let arms = self.query_arms(&body, body_reader(function, reader));
        self.reading.borrow_mut().pop();
        *self.items.borrow_mut() = items;
        let arms = arms?;
        if let Some(key) = key
            && arms.is_none()
        {
            self.unread.borrow_mut().insert(key);
        }
        Ok(arms)
    }

    /// Whether the body of `function` is being read.
    fn is_reading(&self, function: &DB::Function) -> bool {
        self.reading
            .borrow()
            .iter()
            .any(|reading| ptr::eq(*reading, function))
    }

    /// [`HelperSets::passed_body`] of `function` for `arguments`, when they
    /// are known and it binds them, or for none.
    fn helper_body(
        &self,
        function: &DB::Function,
        arguments: Option<&[Expr]>,
    ) -> Result<Option<Rc<Query>>, LookupError> {
        if let Some(arguments) = arguments.filter(|arguments| !arguments.is_empty())
            && let Some(bound) = self.sets.passed_body(function, arguments)?
        {
            return Ok(Some(bound));
        }
        self.sets.passed_body(function, &[])
    }

    /// The walk the call `call`, run by `reader`, runs, cached by the call.
    fn walk(
        &self,
        call: &Call<'a, DB>,
        reader: Reader,
    ) -> Result<Option<Rc<WalkArms<'a, DB>>>, LookupError> {
        let key = (ptr::from_ref(call.function), call.arguments.clone(), reader);
        if let Some(cached) = self.walks.borrow().get(&key) {
            return Ok(cached.clone());
        }
        let outer = self.capped.replace(true);
        let found = self.read_walk(call, reader);
        self.capped.set(outer);
        let found = found?.map(Rc::new);
        self.walks.borrow_mut().insert(key, found.clone());
        Ok(found)
    }

    /// [`Self::walk`] uncached. The called function's body must run `WITH
    /// RECURSIVE walk (columns) AS (<seed arms> UNION <step>) SELECT ...
    /// FROM walk`, as [`recursive_walk`] reads it, with seed arms
    /// [`Self::set_arms`] reads and a step selecting one row of the edge, a
    /// table, joined to the walk by an equality to each column of the walk.
    fn read_walk(
        &self,
        call: &Call<'a, DB>,
        reader: Reader,
    ) -> Result<Option<WalkArms<'a, DB>>, LookupError> {
        let function = call.function;
        let Some(body) = self.helper_body(function, call.arguments.as_deref())? else {
            return Ok(None);
        };
        let Some(walk) = recursive_walk(&body) else {
            return Ok(None);
        };
        // Another item could shadow a table the walk's arms read.
        if body
            .with
            .as_ref()
            .is_some_and(|with| with.cte_tables.len() > 1)
        {
            return Ok(None);
        }
        let SetExpr::Select(step) = walk.step else {
            return Ok(None);
        };
        let columns = renamed(Some(walk.alias));
        if columns.is_empty() {
            return Ok(None);
        }
        let item = identifier(&walk.alias.name);
        self.reading.borrow_mut().push(function);
        self.items.borrow_mut().push(Rc::new(Item {
            name: item.clone(),
            rows: ItemRows::Walk(columns.clone()),
        }));
        let read = self.walk_arms(
            &walk.seeds,
            step,
            &item,
            columns.len(),
            body_reader(function, reader),
        );
        self.items.borrow_mut().pop();
        self.reading.borrow_mut().pop();
        read
    }

    /// The walk over `width` columns of the recursive `WITH` item `item`
    /// whose arms are `seeds` and `step`, read by `reader`.
    fn walk_arms(
        &self,
        seeds: &[&SetExpr],
        step: &Select,
        item: &str,
        width: usize,
        reader: Reader,
    ) -> Result<Option<WalkArms<'a, DB>>, LookupError> {
        let mut seed_arms = Vec::new();
        for seed in seeds {
            let Some(arms) = self.set_arms(seed, reader)? else {
                return Ok(None);
            };
            seed_arms.extend(arms);
        }
        if seed_arms.iter().any(|arm| arm.outputs.len() != width) {
            return Ok(None);
        }
        let mut rows = Vec::new();
        let Some(mut sources) = self.read_sources(step, reader, &mut rows)? else {
            return Ok(None);
        };
        let Some(mut arms) = self.sourced_arms(step, reader, &mut sources, rows)? else {
            return Ok(None);
        };
        let (Some(arm), None) = (arms.pop(), arms.pop()) else {
            return Ok(None);
        };
        let mut edge_row = None;
        let mut to = Vec::with_capacity(width);
        for output in &arm.outputs {
            let Some((index, column)) = &output.row else {
                return Ok(None);
            };
            if edge_row.is_some_and(|edge_row| edge_row != *index) {
                return Ok(None);
            }
            edge_row = Some(*index);
            to.push(column.clone());
        }
        let Some(edge_row) = edge_row.filter(|_| to.len() == width) else {
            return Ok(None);
        };
        // The names the step reads the walk under.
        let walked: Vec<String> = step
            .from
            .iter()
            .flat_map(|from| {
                std::iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
            })
            .filter_map(|factor| match factor {
                TableFactor::Table {
                    name,
                    alias,
                    args: None,
                    ..
                } if matches!(
                    name.0.as_slice(),
                    [part] if part.as_ident().is_some_and(|part| identifier(part) == item)
                ) =>
                {
                    Some(
                        alias
                            .as_ref()
                            .map_or_else(|| item.to_owned(), |alias| identifier(&alias.name)),
                    )
                }
                _ => None,
            })
            .collect();
        let Some(from) = walk_joins(step, &sources, &walked, edge_row, width) else {
            return Ok(None);
        };
        Ok(Some(WalkArms {
            edge: arm.rows[edge_row].table,
            to,
            from,
            seeds: seed_arms,
            step: arm,
            edge_row,
        }))
    }

    /// The arms of the first call or plain `WITH` item among `sources` whose
    /// body reads as arms, read by `reader`, which a select reading no
    /// table, as `reads_table` tells, yields one arm for each of. That
    /// source becomes the select's [`SourceKind::Helper`], and every other
    /// stays opaque, so only one body is read.
    fn expanded_helper(
        &self,
        sources: &mut [Source<'a, DB>],
        reads_table: bool,
        reader: Reader,
    ) -> Result<Option<Vec<Arm<'a, DB>>>, LookupError> {
        if reads_table {
            return Ok(None);
        }
        for source in sources {
            let arms = match (&source.call, &source.item) {
                (Some(call), _) => {
                    self.helper_body_arms(call.function, reader, call.arguments.as_deref())?
                }
                (None, Some((index, item))) => self.item_arms(*index, item, reader)?,
                (None, None) => continue,
            };
            if let Some(arms) = arms {
                source.kind = SourceKind::Helper;
                return Ok(Some(arms));
            }
        }
        Ok(None)
    }

    /// The arms of `query`, read by `reader` with the items its `WITH`
    /// declares in scope, or `None` when [`plain_items`] reads none.
    fn query_arms(
        &self,
        query: &Query,
        reader: Reader,
    ) -> Result<Option<Vec<Arm<'a, DB>>>, LookupError> {
        let arms = match &query.with {
            None => self.set_arms(&query.body, reader)?,
            Some(with) => {
                let Some(items) = plain_items(with) else {
                    return Ok(None);
                };
                let depth = self.items.borrow().len();
                self.items.borrow_mut().extend(items);
                let arms = self.set_arms(&query.body, reader);
                self.items.borrow_mut().truncate(depth);
                arms?
            }
        };
        // An aggregate the `ORDER BY` calls yields a row where none is read.
        let ordered = query.order_by.is_some();
        Ok(arms.map(|arms| {
            arms.into_iter()
                .map(|arm| Arm {
                    witnessed: arm.witnessed && !ordered,
                    ..arm
                })
                .collect()
        }))
    }

    /// The arms of the plain `WITH` item `item` at `index` among the items
    /// in scope, read by `reader` with the items before it in scope.
    fn item_arms(
        &self,
        index: usize,
        item: &Cte,
        reader: Reader,
    ) -> Result<Option<Vec<Arm<'a, DB>>>, LookupError> {
        let hidden = self.items.borrow_mut().split_off(index);
        let arms = self.query_arms(&item.query, reader);
        self.items.borrow_mut().extend(hidden);
        arms
    }

    /// Whether `node` reads a relation by the name of a `WITH` item in
    /// scope, which no expression read outside the query declaring it reads.
    fn names_item<V: Walk + ?Sized>(&self, node: &V) -> bool {
        let items = self.items.borrow();
        !items.is_empty() && names_relation(node, |name| items.iter().any(|item| item.name == name))
    }

    /// The row `columns` draw from `query` for `reader`, from the call the
    /// query selects alone, and reading a `WITH` item in scope as
    /// [`Self::scoped`] declares it, or `None` when it cannot.
    fn bound_drawn(
        &self,
        columns: Vec<DrawnColumn>,
        query: &Query,
        reader: Reader,
    ) -> Result<Option<Drawn<'a, DB>>, LookupError> {
        let from = if let Some(call) = self.selected_call(query)? {
            DrawnFrom::Call(Rc::new(call))
        } else if self.names_item(query) {
            let Some(scoped) = self.scoped(query, self.items.borrow().len()) else {
                return Ok(None);
            };
            DrawnFrom::Query(Rc::new(scoped))
        } else {
            DrawnFrom::Query(Rc::new(query.clone()))
        };
        Ok(Some(Drawn {
            columns,
            from,
            reader,
            within: Vec::new(),
        }))
    }

    /// `query` declaring the first `depth` of the `WITH` items in scope
    /// before its own, so that it reads the same rows wherever it is read,
    /// or `None` when one of them is a walk or `query` declares its own
    /// under `WITH RECURSIVE`.
    fn scoped(&self, query: &Query, depth: usize) -> Option<Query> {
        let mut items = Vec::new();
        for item in &self.items.borrow()[..depth] {
            match &item.rows {
                ItemRows::Query(cte) => items.push(Cte::clone(cte)),
                ItemRows::Walk(_) => return None,
            }
        }
        let mut scoped = query.clone();
        scoped.with = Some(match scoped.with.take() {
            Some(own) if own.recursive => return None,
            Some(mut own) => {
                items.append(&mut own.cte_tables);
                own.cte_tables = items;
                own
            }
            None => With {
                with_token: AttachedToken::empty(),
                recursive: false,
                cte_tables: items,
            },
        });
        Some(scoped)
    }

    /// The arms of a `UNION` of plain selects, or `None` when there are more
    /// than [`MAX_ARMS`] while [`Self::capped`] is set.
    fn set_arms(
        &self,
        body: &SetExpr,
        reader: Reader,
    ) -> Result<Option<Vec<Arm<'a, DB>>>, LookupError> {
        match body {
            SetExpr::Select(select) => self.select_arms(select, reader),
            SetExpr::Query(query) => self.query_arms(query, reader),
            SetExpr::SetOperation {
                op: SetOperator::Union,
                left,
                right,
                ..
            } => {
                let Some(mut left) = self.set_arms(left, reader)? else {
                    return Ok(None);
                };
                let Some(right) = self.set_arms(right, reader)? else {
                    return Ok(None);
                };
                if self.capped.get() && left.len() + right.len() > MAX_ARMS {
                    return Ok(None);
                }
                left.extend(right);
                Ok(Some(left))
            }
            _ => Ok(None),
        }
    }

    /// Whether `expression`, read by `reader`, yields what it yields in a
    /// policy the writer meets, as [`HelperSets::admissible`] reads a helper
    /// body.
    fn admissible(&self, expression: &Expr, reader: Reader) -> Result<bool, LookupError> {
        match reader {
            Reader::Writer => Ok(true),
            Reader::Body { definer } => self.sets.admissible(expression, definer),
        }
    }

    /// `arguments`, when there are some and each is one [`Self::binds`],
    /// which the called body may read in place of its parameter.
    fn bound_arguments(
        &self,
        function: &DB::Function,
        arguments: Option<Vec<&Expr>>,
    ) -> Result<Option<Vec<Expr>>, LookupError> {
        let Some(arguments) = arguments else {
            return Ok(None);
        };
        for argument in &arguments {
            if !self.binds(function, argument)? {
                return Ok(None);
            }
        }
        Ok(Some(arguments.into_iter().cloned().collect()))
    }

    /// [`Self::bound_arguments`] for `arguments` a check passes, each key
    /// column among them, bare or qualified, written as its
    /// [`written_key`].
    fn check_arguments(
        &self,
        function: &DB::Function,
        arguments: Option<Vec<&Expr>>,
    ) -> Result<Option<Vec<Expr>>, LookupError> {
        let Some(arguments) = arguments else {
            return Ok(None);
        };
        let mut bound = Vec::with_capacity(arguments.len());
        for argument in arguments {
            let key = stored_name(argument)
                .and_then(|name| self.key_columns.iter().position(|column| *column == name));
            bound.push(match key {
                Some(position) => written_key(position),
                None if self.binds(function, argument)? => argument.clone(),
                None => return Ok(None),
            });
        }
        Ok(Some(bound))
    }

    /// Whether the body of a helper may read `argument` in place of its
    /// parameter, as it may a [`written_key`], which stands for one value
    /// throughout the check, and an argument [`HelperSets::binds`] admits
    /// for `function`.
    fn binds(&self, function: &DB::Function, argument: &Expr) -> Result<bool, LookupError> {
        Ok(written_key_position(argument).is_some() || self.sets.binds(function, argument)?)
    }
}

/// Adds to `within` each of `functions` it does not hold yet.
fn extend_once<'f, F: ?Sized>(within: &mut Vec<&'f F>, functions: impl Iterator<Item = &'f F>) {
    for function in functions {
        if !within.iter().any(|seen| ptr::eq(*seen, function)) {
            within.push(function);
        }
    }
}

/// The column of the row at `edge_row` among `sources` that the filters of
/// `step` join each of the `width` columns of the walk, read under the
/// names `walked`, to, or `None` when one is joined to none or the walk is
/// aliased under more columns than it has.
fn walk_joins<DB: DatabaseLike>(
    step: &Select,
    sources: &[Source<'_, DB>],
    walked: &[String],
    edge_row: usize,
    width: usize,
) -> Option<Vec<String>> {
    if sources
        .iter()
        .any(|source| walked.contains(&source.name) && source.columns.len() > width)
    {
        return None;
    }
    let mut from = vec![None; width];
    for (left, right) in filters(step).flat_map(equated) {
        for (walk_side, edge_side) in [(left, right), (right, left)] {
            if let Some((source, column)) = resolve_in(sources, unnest(walk_side))
                && walked.contains(&sources[source].name)
                && let Some(position) = sources[source]
                    .columns
                    .iter()
                    .position(|name| *name == column)
                && let Some((other, edge_column)) = resolve_in(sources, unnest(edge_side))
                && matches!(sources[other].kind, SourceKind::Table(index) if index == edge_row)
            {
                from[position] = Some(edge_column);
            }
        }
    }
    // A step joining the walk on fewer than all its columns may start from an
    // edge row the walk never reached.
    from.into_iter().collect()
}

/// A confinement read for `role`, which states a condition of the referenced
/// row through the key columns the key maps onto the referenced ones, a set
/// of key columns as a mask.
struct Reading<'c, 'a, DB: DatabaseLike> {
    confinement: &'c Confinement<'a, DB>,
    /// The role the helpers a check calls run for, or `None` for no role.
    role: Option<&'a DB::Role>,
}

impl<DB: DatabaseLike> Reading<'_, '_, DB> {
    /// Whether every written row meeting each of `restrictive` and one of
    /// `permissive`, when it holds any, meets `condition`, because a
    /// restrictive clause, their conjunction where the condition holds
    /// alternatives, or every permissive one implies it, or each of its
    /// conjuncts. A clause may assume the restrictive clauses beside it.
    fn gate_implies(
        &self,
        restrictive: &[&Expr],
        permissive: &[&Expr],
        condition: &Condition<'_, u64>,
    ) -> Result<bool, LookupError> {
        let context: Vec<&Expr> = restrictive
            .iter()
            .flat_map(|clause| conjuncts(clause))
            .collect();
        for clause in restrictive {
            if clause_implies(self, clause, condition, &context)? {
                return Ok(true);
            }
        }
        if let [first, second, rest @ ..] = restrictive
            && disjuncts(condition.original).len() > 1
        {
            let conjunction = rest.iter().fold(
                conjoined((*first).clone(), (*second).clone()),
                |left, right| conjoined(left, (*right).clone()),
            );
            if clause_implies(self, &conjunction, condition, &context)? {
                return Ok(true);
            }
        }
        if !permissive.is_empty() {
            let mut every = true;
            for clause in permissive {
                if !clause_implies(self, clause, condition, &context)? {
                    every = false;
                    break;
                }
            }
            if every {
                return Ok(true);
            }
        }
        if condition.parts.is_empty() {
            return Ok(false);
        }
        for part in &condition.parts {
            if !self.gate_implies(restrictive, permissive, part)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether [`Self::gate_implies`] holds once `restrictive`, `permissive`
    /// and `condition` are written as [`HelperSets::scalars_unfolded`] writes
    /// them, when that rewrites one of them. `unfolded` holds the clauses so
    /// written, `None` where none is rewritten, read once.
    fn unfolded_implies(
        &self,
        restrictive: &[&Expr],
        permissive: &[&Expr],
        unfolded: &OnceCell<Option<(Vec<Expr>, Vec<Expr>)>>,
        condition: &Condition<'_, u64>,
    ) -> Result<bool, LookupError> {
        let sets = &self.confinement.sets;
        if unfolded.get().is_none() {
            let read = |clauses: &[&Expr]| {
                clauses
                    .iter()
                    .map(|clause| sets.scalars_unfolded(clause))
                    .collect::<Result<Vec<_>, _>>()
            };
            let (restrictive_read, permissive_read) = (read(restrictive)?, read(permissive)?);
            let written = |clauses: &[&Expr], read: Vec<Option<Rc<Expr>>>| -> Vec<Expr> {
                clauses
                    .iter()
                    .zip(read)
                    .map(|(clause, read)| {
                        read.map_or_else(|| (*clause).clone(), Rc::unwrap_or_clone)
                    })
                    .collect()
            };
            let rewritten = restrictive_read
                .iter()
                .chain(&permissive_read)
                .any(Option::is_some);
            let _ = unfolded.set(rewritten.then(|| {
                (
                    written(restrictive, restrictive_read),
                    written(permissive, permissive_read),
                )
            }));
        }
        let target = sets.scalars_unfolded(condition.original)?;
        let premises = unfolded.get().and_then(Option::as_ref);
        if target.is_none() && premises.is_none() {
            return Ok(false);
        }
        let target = target.as_deref().map(|target| Condition::new(self, target));
        let condition = target.as_ref().unwrap_or(condition);
        match premises {
            Some((restrictive, permissive)) => {
                let restrictive: Vec<&Expr> = restrictive.iter().collect();
                let permissive: Vec<&Expr> = permissive.iter().collect();
                self.gate_implies(&restrictive, &permissive, condition)
            }
            None => self.gate_implies(restrictive, permissive, condition),
        }
    }
}

/// `left AND right`.
fn conjoined(left: Expr, right: Expr) -> Expr {
    Expr::BinaryOp {
        left: Box::new(left),
        op: BinaryOperator::And,
        right: Box::new(right),
    }
}

impl<DB: DatabaseLike> Columns for Reading<'_, '_, DB> {
    type Tested = u64;
    type Error = LookupError;

    fn is_set_within(&self, narrower: &Expr, wider: &Expr) -> Result<bool, LookupError> {
        self.confinement.is_set_within(narrower, wider)
    }

    fn rename(&self, column: Cow<'_, str>) -> Option<String> {
        let confinement = self.confinement;
        confinement
            .referenced_columns
            .iter()
            .position(|referenced| *referenced == column)
            .map(|position| confinement.key_columns[position].to_string())
    }

    fn tested(&self, column: &Expr) -> Option<u64> {
        Some(positions(&self.confinement.referenced_columns, column)).filter(|mapped| *mapped != 0)
    }

    fn tests(&self, column: &Expr, tested: &u64) -> bool {
        self.confinement.key_columns_named(column) & tested != 0
    }

    /// A clause leaving a key column `NULL`, alone or under the written
    /// table's checks, skips a check that `NULL` skips.
    fn settles(&self, clause: &Expr) -> Result<bool, LookupError> {
        self.confinement.forces_null(clause)
    }

    /// A clause drawing the key from a set-returning helper whose every arm
    /// meets the condition.
    fn draws_implied(
        &self,
        clause: &Expr,
        condition: &Condition<'_, u64>,
        context: &[&Expr],
    ) -> Result<bool, LookupError> {
        self.confinement
            .helper_implies(clause, condition, context, self.role)
    }
}

/// Who reads a query, which is the writer under its own policies or the
/// body of a helper it calls.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Reader {
    Writer,
    Body {
        /// Whether the helper runs as its owner.
        definer: bool,
    },
}

/// Who reads the body of `function` when `reader` calls it, which is its
/// owner when it or a helper enclosing the call is a definer.
fn body_reader<F: FunctionLike>(function: &F, reader: Reader) -> Reader {
    Reader::Body {
        definer: function.security_mode() == FunctionSecurity::Definer
            || reader == Reader::Body { definer: true },
    }
}

/// Whether every unqualified relation and function `body` names reaches on
/// `path` what it reaches on the schema's own search path. A relation name a
/// `WITH` item binds where it stands reaches that item on every path. A
/// function name declared in more than one schema counts as reaching
/// another, since overloads resolve by argument types the paths may order
/// differently.
pub(crate) fn resolves_alike<DB: DatabaseLike, V: Walk>(
    database: &DB,
    body: &V,
    path: &[(Cow<'_, str>, bool)],
) -> Result<bool, LookupError> {
    let mut relations = StoredRelations {
        items: WithScopes::default(),
        names: Vec::new(),
    };
    let ControlFlow::Continue(()) = walk(body, &mut relations);
    let mut names = relations.names;
    let _ = walk_expressions(body, |expression| {
        if let Expr::Function(call) = expression {
            names.push(call.name.clone());
        }
        ControlFlow::<()>::Continue(())
    });
    for name in names.iter().filter(|name| name.0.len() == 1) {
        let own = stored_table(database, name, None)?;
        if own.is_some() {
            if stored_table(database, name, Some(path))? != own {
                return Ok(false);
            }
            continue;
        }
        let Some(called) = name.0[0].as_ident().map(identifier) else {
            return Ok(false);
        };
        let mut declaring = database.functions_named(&called).map(|function| {
            schema_of(database, function.target_name().schema().map(Cow::Borrowed)).into_owned()
        });
        let Some(schema) = declaring.next() else {
            continue;
        };
        if declaring.any(|other| other != schema) {
            return Ok(false);
        }
        let session = database
            .search_path()
            .any(|(listed, quoted)| normalize_identifier(listed, quoted) == schema);
        let own = path
            .iter()
            .any(|(listed, quoted)| normalize_identifier(listed, *quoted) == schema);
        // PostgreSQL searches `pg_catalog` on every path.
        if schema != "pg_catalog" && session != own {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The relation names a walk meets that no `WITH` item in scope binds.
struct StoredRelations {
    items: WithScopes,
    names: Vec<ObjectName>,
}

impl Visitor for StoredRelations {
    type Break = Infallible;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Infallible> {
        self.items.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Infallible> {
        self.items.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Infallible> {
        if self.items.binding(relation).is_none() {
            self.names.push(relation.clone());
        }
        ControlFlow::Continue(())
    }
}

/// The column `condition` admits into the values a subquery yields, as
/// `column = ANY (ARRAY(SELECT ...))` or `column IN (SELECT ...)`, with the
/// subquery.
fn sublink_operands(condition: &Expr) -> Option<(&Expr, &Query)> {
    match unwrapped(condition) {
        Expr::In {
            expr,
            target: InTarget::Subquery(query),
            negated: false,
            ..
        } => Some((expr.as_ref(), query.as_ref())),
        Expr::AnyOp {
            left,
            compare_op: BinaryOperator::Eq,
            right,
            ..
        } => match unwrapped(right) {
            Expr::Function(Function {
                name,
                args: FunctionArguments::Subquery(query),
                ..
            }) if name.to_string().eq_ignore_ascii_case("array") => {
                Some((left.as_ref(), query.as_ref()))
            }
            _ => None,
        },
        _ => None,
    }
}

/// An output of a select, by stored name, with the source and column it
/// reads when it names one.
type Output = (String, Option<(usize, String)>);

/// Each output of `select` over `sources`, or `None` when the outputs
/// cannot be counted.
fn outputs<DB: DatabaseLike>(sources: &[Source<'_, DB>], select: &Select) -> Option<Vec<Output>> {
    /// The columns of the source at `index`, as outputs, or `None` when the
    /// source does not list them all.
    fn source_columns<'s, DB: DatabaseLike>(
        (index, source): (usize, &'s Source<'_, DB>),
    ) -> Option<impl Iterator<Item = Output> + 's> {
        source.counted.then(|| {
            source
                .columns
                .iter()
                .map(move |column| (column.clone(), Some((index, column.clone()))))
        })
    }
    let mut outputs = Vec::new();
    for item in &select.projection {
        match item {
            SelectItem::Wildcard(_) => {
                for source in sources.iter().enumerate() {
                    outputs.extend(source_columns(source)?);
                }
            }
            SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::ObjectName(name), _) => {
                let name = single_name(name)?;
                let found = sources
                    .iter()
                    .enumerate()
                    .find(|(_, source)| source.name == name)?;
                outputs.extend(source_columns(found)?);
            }
            SelectItem::UnnamedExpr(value) => {
                let value = unnest(value);
                outputs.push((output_name(value), resolve_in(sources, value)));
            }
            SelectItem::ExprWithAlias { expr, alias } => {
                outputs.push((identifier(alias), resolve_in(sources, unnest(expr))));
            }
            SelectItem::ExprWithAliases { .. }
            | SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::Expr(_), _) => {
                return None;
            }
        }
    }
    Some(outputs)
}

/// The source and column `expression` names among `sources`.
fn resolve_in<DB: DatabaseLike>(
    sources: &[Source<'_, DB>],
    expression: &Expr,
) -> Option<(usize, String)> {
    resolved_at(sources, expression)
        .map(|(index, position)| (index, sources[index].columns[position].clone()))
}

/// The source `expression` names among `sources`, with the position of the
/// column among its columns.
fn resolved_at<DB: DatabaseLike>(
    sources: &[Source<'_, DB>],
    expression: &Expr,
) -> Option<(usize, usize)> {
    let position = |source: &Source<'_, DB>, column: &str| {
        source.columns.iter().position(|named| named == column)
    };
    match expression {
        Expr::Identifier(name) => {
            let column = identifier(name);
            let mut found = sources
                .iter()
                .enumerate()
                .filter_map(|(index, source)| Some((index, position(source, &column)?)));
            let first = found.next()?;
            found.next().is_none().then_some(first)
        }
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [relation, name] => {
                let relation = identifier(relation);
                let column = identifier(name);
                sources
                    .iter()
                    .enumerate()
                    .filter(|(_, source)| source.name == relation)
                    .find_map(|(index, source)| Some((index, position(source, &column)?)))
            }
            _ => None,
        },
        _ => None,
    }
}

/// For each of `sources`, the output and the position among the source's
/// columns of each column `projected` draws from it.
fn drawn_positions<DB: DatabaseLike>(
    sources: &[Source<'_, DB>],
    projected: &[Option<(usize, String)>],
) -> Vec<Vec<(usize, usize)>> {
    let mut drawn = vec![Vec::new(); sources.len()];
    for (output, entry) in projected.iter().enumerate() {
        if let Some((index, column)) = entry
            && let Some(position) = sources[*index]
                .columns
                .iter()
                .position(|name| name == column)
        {
            drawn[*index].push((output, position));
        }
    }
    drawn
}

/// The rows of calls an arm draws several outputs from, as [`Arm::calls`]
/// holds them: one row of each of `sources` whose columns lie in sets, and
/// each row of a call `arm`, the arm of the helper among `sources` the arm
/// reads, draws several of that helper's outputs from. `drawn` holds the
/// outputs [`drawn_positions`] finds for each source.
fn call_rows<DB: DatabaseLike>(
    sources: &[Source<'_, DB>],
    drawn: &[Vec<(usize, usize)>],
    arm: Option<&Arm<'_, DB>>,
) -> Vec<Vec<(usize, Expr)>> {
    let mut calls = Vec::new();
    for (source, drawn) in sources.iter().zip(drawn) {
        let own: Vec<(usize, Expr)> = drawn
            .iter()
            .filter_map(|&(output, position)| Some((output, source.sets.get(position)?.clone())))
            .collect();
        if own.len() > 1 {
            calls.push(own);
        }
        let (SourceKind::Helper, Some(arm)) = (&source.kind, arm) else {
            continue;
        };
        for inner in &arm.calls {
            let outer: Vec<(usize, Expr)> = drawn
                .iter()
                .flat_map(|&(output, position)| {
                    inner
                        .iter()
                        .filter(move |(given, _)| *given == position)
                        .map(move |(_, set)| (output, set.clone()))
                })
                .collect();
            if outer.len() > 1 {
                calls.push(outer);
            }
        }
    }
    calls
}

/// The rows of calls an arm reading `sources` by `reader` draws outputs
/// from, as [`Arm::drawn_calls`] holds them. These are the row of each of
/// `sources` that calls a function whose body the arm does not read, and
/// each such row of `arm`, the arm of the helper among `sources` the arm
/// reads, the arm draws outputs of that helper from. `drawn` holds the
/// outputs [`drawn_positions`] finds for each source.
fn drawn_calls<'db, DB: DatabaseLike>(
    sources: &[Source<'db, DB>],
    drawn: &[Vec<(usize, usize)>],
    reader: Reader,
    arm: Option<&Arm<'db, DB>>,
) -> Vec<DrawnCall<'db, DB>> {
    let mut calls = Vec::new();
    for (source, drawn) in sources.iter().zip(drawn) {
        match (&source.kind, &source.call, arm) {
            (SourceKind::Opaque, Some(call), _) if !drawn.is_empty() => calls.push(DrawnCall {
                call: Rc::clone(call),
                reader,
                outputs: drawn.clone(),
            }),
            (SourceKind::Helper, _, Some(arm)) => {
                for inner in &arm.drawn_calls {
                    let outputs: Vec<(usize, usize)> = drawn
                        .iter()
                        .flat_map(|&(output, position)| {
                            inner
                                .outputs
                                .iter()
                                .filter(move |(given, _)| *given == position)
                                .map(move |&(_, at)| (output, at))
                        })
                        .collect();
                    if !outputs.is_empty() {
                        calls.push(DrawnCall {
                            call: Rc::clone(&inner.call),
                            reader: inner.reader,
                            outputs,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    calls
}

/// The columns of the one row of a table among `sources`, recorded in `row`,
/// that `condition` draws from the rows of a subquery, as
/// `column IN (SELECT ...)`, a row value of columns `IN (SELECT ...)` or
/// `column = ANY (ARRAY(SELECT ...))`, with the subquery.
fn drawn<'c, DB: DatabaseLike>(
    condition: &'c Expr,
    sources: &[Source<'_, DB>],
    row: &mut Option<usize>,
) -> Option<(Vec<DrawnColumn>, &'c Query)> {
    let (tested, query) = sublink_operands(condition)?;
    let items = match unnest(tested) {
        Expr::Tuple(items) => items.as_slice(),
        item => slice::from_ref(item),
    };
    let mut on = *row;
    let mut columns = Vec::new();
    for (position, item) in items.iter().enumerate() {
        let Some((source, column)) = resolve_in(sources, unnest(item)) else {
            continue;
        };
        let SourceKind::Table(index) = sources[source].kind else {
            continue;
        };
        if on.is_some_and(|on| on != index) {
            return None;
        }
        on = Some(index);
        columns.push((column, position));
    }
    if columns.is_empty() {
        return None;
    }
    *row = on;
    Some((columns, query))
}

/// The stored name of an identifier.
pub(crate) fn identifier(name: &Ident) -> String {
    normalize_identifier(&name.value, name.quote_style.is_some()).into_owned()
}

/// The items `with` declares, or `None` when one modifies data or, under
/// `WITH RECURSIVE`, reads itself or an item after it, so that the rows of
/// each are those its query yields over the items before it.
fn plain_items(with: &With) -> Option<Vec<Rc<Item>>> {
    let names: Vec<String> = with
        .cte_tables
        .iter()
        .map(|item| identifier(&item.alias.name))
        .collect();
    with.cte_tables
        .iter()
        .zip(&names)
        .enumerate()
        .map(|(position, (item, name))| {
            let refused = item.from.is_some()
                || modifies_data(item)
                || (with.recursive
                    && names_relation(item.query.as_ref(), |read| {
                        names[position..].iter().any(|later| later == read)
                    }));
            (!refused).then(|| {
                Rc::new(Item {
                    name: name.clone(),
                    rows: ItemRows::Query(Rc::new(item.clone())),
                })
            })
        })
        .collect()
}

/// Whether `node` reads a relation written as one name whose stored name
/// `named` accepts.
fn names_relation<V: Walk + ?Sized>(node: &V, named: impl Fn(&str) -> bool) -> bool {
    walk_relations(node, |relation| match relation.0.as_slice() {
        [part] if part.as_ident().is_some_and(|part| named(&identifier(part))) => {
            ControlFlow::Break(())
        }
        _ => ControlFlow::Continue(()),
    })
    .is_break()
}

/// A `WITH` item with how many of the items in scope where it stands its
/// own query sees, those before it, or every item of its `WITH RECURSIVE`.
type ScopedItem<'q> = (&'q Cte, usize);

/// The body of `query` with the `WITH` items in scope there, `outer` and
/// then its own.
fn in_scope<'q>(
    query: &'q Query,
    mut outer: Vec<ScopedItem<'q>>,
) -> (&'q SetExpr, Vec<ScopedItem<'q>>) {
    if let Some(with) = &query.with {
        let start = outer.len();
        let end = start + with.cte_tables.len();
        outer.extend(with.cte_tables.iter().enumerate().map(|(position, item)| {
            (
                item,
                if with.recursive {
                    end
                } else {
                    start + position
                },
            )
        }));
    }
    (&query.body, outer)
}

/// The position among `items` of the last one `name` names.
fn read_item(name: &ObjectName, items: &[ScopedItem<'_>]) -> Option<usize> {
    let written = single_name(name)?;
    items
        .iter()
        .rposition(|(item, _)| identifier(&item.alias.name) == written)
}

/// The stored name of `name` when it is written as one identifier.
fn single_name(name: &ObjectName) -> Option<String> {
    match name.0.as_slice() {
        [part] => part.as_ident().map(identifier),
        _ => None,
    }
}

/// The stored name of the column `expression` yields unnamed when it reads
/// a column, or `?column?`, which no reference names.
fn output_name(expression: &Expr) -> String {
    let unnamed = || "?column?".to_owned();
    match expression {
        Expr::Identifier(name) => identifier(name),
        Expr::CompoundIdentifier(parts) => parts.last().map_or_else(unnamed, identifier),
        _ => unnamed(),
    }
}

/// The names `alias` gives the leading columns of the relation it names.
fn renamed(alias: Option<&TableAlias>) -> Vec<String> {
    alias.map_or_else(Vec::new, |alias| {
        alias
            .columns
            .iter()
            .map(|column| identifier(&column.name))
            .collect()
    })
}

/// The conjuncts that keep the rows `select` yields, from its `WHERE` and
/// from the condition of each inner join, which keeps rows as a filter does.
fn filters(select: &Select) -> impl Iterator<Item = &Expr> {
    let joined = select
        .from
        .iter()
        .flat_map(|from| &from.joins)
        .filter_map(|join| match &join.join_operator {
            JoinOperator::Join(JoinConstraint::On(condition))
            | JoinOperator::Inner(JoinConstraint::On(condition)) => Some(condition),
            _ => None,
        });
    select.selection.iter().chain(joined).flat_map(conjuncts)
}

/// The plain `SELECT` a query runs, when it has no `WITH`.
fn plain_select(query: &Query) -> Option<&Select> {
    match query.body.as_ref() {
        SetExpr::Select(select) if query.with.is_none() => Some(select),
        _ => None,
    }
}

/// `condition`, stated of the columns of one row, stated of another row
/// whose second column of each of `shared` holds the value the first holds,
/// or `None` when it names a column no pair holds.
fn restated<C: ColumnLike>(condition: &Expr, shared: &[(&C, &C)]) -> Option<Expr> {
    requalified(condition, |reference| {
        let name = stored_name(reference)?;
        shared
            .iter()
            .find(|(own, _)| own.stored_column_name() == name)
            .map(|(_, other)| other.stored_column_name().into_owned())
    })
}

/// The disjunction of the arms of `condition` that [`restated`] states of the
/// other row, which implies `condition` there, or `None` when it states none.
fn restated_arms<C: ColumnLike>(condition: &Expr, shared: &[(&C, &C)]) -> Option<Expr> {
    disjuncts(condition)
        .into_iter()
        .filter_map(|arm| restated(arm, shared))
        .reduce(|left, right| Expr::BinaryOp {
            left: Box::new(left),
            op: BinaryOperator::Or,
            right: Box::new(right),
        })
}

/// `expression` with every column reference outside its subqueries named by
/// `rename` of the reference, or `None` when `rename` names none for one or
/// a subquery mentions a column.
fn requalified(expression: &Expr, rename: impl FnMut(&Expr) -> Option<String>) -> Option<Expr> {
    struct Renamer<F> {
        rename: F,
        depth: usize,
    }

    impl<F: FnMut(&Expr) -> Option<String>> VisitorMut for Renamer<F> {
        type Break = ();

        fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            self.depth += 1;
            ControlFlow::Continue(())
        }

        fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            self.depth -= 1;
            ControlFlow::Continue(())
        }

        fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
            if !is_column_reference(expression) {
                return ControlFlow::Continue(());
            }
            if self.depth > 0 {
                return ControlFlow::Break(());
            }
            match (self.rename)(expression) {
                Some(name) => {
                    *expression = Expr::Identifier(Ident::new(name));
                    ControlFlow::Continue(())
                }
                None => ControlFlow::Break(()),
            }
        }
    }

    let mut renamed = expression.clone();
    walk_mut(&mut renamed, &mut Renamer { rename, depth: 0 })
        .is_continue()
        .then_some(renamed)
}

/// `expression` without parentheses, with a scalar subquery selecting one
/// expression from nothing written as that expression and a qualified
/// column reference outside subqueries written bare, so that conditions on
/// one row compare as written.
pub(crate) fn normalized(expression: &Expr) -> Expr {
    struct Normalizer {
        depth: usize,
    }

    impl VisitorMut for Normalizer {
        type Break = ();

        fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            self.depth += 1;
            ControlFlow::Continue(())
        }

        fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            self.depth -= 1;
            ControlFlow::Continue(())
        }

        fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
            let replaced = match expression {
                Expr::Nested(inner) => Some(inner.as_ref().clone()),
                Expr::Subquery(query) => scalar(query).cloned(),
                Expr::CompoundIdentifier(parts) if self.depth == 0 => {
                    parts.last().cloned().map(Expr::Identifier)
                }
                _ => None,
            };
            if let Some(replaced) = replaced {
                *expression = replaced;
            }
            ControlFlow::Continue(())
        }
    }

    let mut normalized = expression.clone();
    let _ = walk_mut(&mut normalized, &mut Normalizer { depth: 0 });
    normalized
}

/// The one expression a query selects from nothing, with no other clause.
fn scalar(query: &Query) -> Option<&Expr> {
    let select = plain_select(query)?;
    match select.projection.as_slice() {
        [SelectItem::UnnamedExpr(value) | SelectItem::ExprWithAlias { expr: value, .. }]
            if select.from.is_empty()
                && select.selection.is_none()
                && select.having.is_none()
                && query.limit_clause.is_none()
                && query.fetch.is_none() =>
        {
            Some(value)
        }
        _ => None,
    }
}

/// Whether `role` may write a key of its choosing through `statement` on
/// `child`, past its policies and unconfined by them, while `read` holds
/// the `SELECT` policies it meets on the referenced table, when it may read
/// it. Each arm of a gate, a permissive term or a disjunct among its
/// conjuncts, may be excused by a different proof. Every written row whose key
/// is checked also meets each of `guards`, and a guard settling the key as
/// a check's conjunct would confines it. A guard no row meets once the
/// scalar helpers it calls are unfolded lets no key be checked.
pub(crate) fn writes_free_key<'a, DB: DatabaseLike>(
    confinement: &Confinement<'a, DB>,
    child: &'a DB::Table,
    statement: RowStatement,
    written: RowVersion,
    role: Option<&'a DB::Role>,
    read: Option<&RowSecurity<'_, DB::Policy>>,
    guards: &[Expr],
) -> Result<bool, LookupError> {
    let Some(security) = row_security(confinement.database, child, statement, role)? else {
        return Ok(false);
    };
    for guard in guards {
        if confinement.settles_key(guard)? {
            return Ok(false);
        }
        if let Some(unfolded) = confinement.sets.scalars_unfolded(guard)?
            && is_contradiction(confinement.truths, child, &unfolded)?
        {
            return Ok(false);
        }
    }
    let reads_matched_rows = |restrictive: &[&Expr], permissive: &[&Expr]| match read {
        Some(read) => confinement.reads_matched_rows(restrictive, permissive, read, role, guards),
        None => Ok(false),
    };
    let Some(gates) = security.gates() else {
        return Ok(security.exemption().is_some() && !reads_matched_rows(&[], &[])?);
    };
    for gate in gates {
        if admits_nothing(confinement.truths, child, gate)? {
            return Ok(false);
        }
    }
    for gate in gates.iter().filter(|gate| gate.row() == written) {
        if confinement.confining_gate(gate)?
            || confinement.pins_principal_column(gate)
            || reads_matched_rows(&clauses(gate.restrictive()), &clauses(gate.permissive()))?
        {
            return Ok(false);
        }
        let mut held: Vec<(&DB::Policy, &Expr)> = gate
            .restrictive()
            .iter()
            .flat_map(|term| {
                conjuncts(term.expression().expression())
                    .into_iter()
                    .map(|conjunct| (term.policy(), conjunct))
            })
            .collect();
        let restricted = held.len();
        let mut every = true;
        for term in gate.permissive() {
            held.truncate(restricted);
            held.extend(
                conjuncts(term.expression().expression())
                    .into_iter()
                    .map(|conjunct| (term.policy(), conjunct)),
            );
            if !confinement.excuses_conjunction(&held, read, role, guards)? {
                every = false;
                break;
            }
        }
        if every {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The clauses of each of `gates`.
fn gate_clauses<P>(gates: &[RowGate<'_, P>]) -> Vec<GateClauses> {
    let owned = |terms| clauses(terms).into_iter().cloned().collect();
    gates
        .iter()
        .map(|gate| (owned(gate.restrictive()), owned(gate.permissive())))
        .collect()
}

/// The clause of each of `terms`.
fn clauses<'t, P>(terms: &'t [GateTerm<'_, P>]) -> Vec<&'t Expr> {
    terms
        .iter()
        .map(|term| term.expression().expression())
        .collect()
}

/// The stored names of `columns` of `table` that every client role writes
/// only with the value a declared principal accessor yields for it, so that
/// only rows of one principal hold each value.
pub(crate) fn principal_columns<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    deployment: &Deployment,
    table: &'db DB::Table,
    columns: &[&'db DB::Column],
) -> Result<Vec<Cow<'db, str>>, LookupError> {
    let database = truths.database();
    let mut pinned = Vec::new();
    if deployment.principal_accessors().is_empty() {
        return Ok(pinned);
    }
    let mut roles = Vec::new();
    for (_, role) in client_roles(database, deployment) {
        roles.push((role, table.privileges(acting(role), database)?));
    }
    'columns: for &column in columns {
        let name = column.stored_column_name();
        for (role, held) in &roles {
            for (privilege, statement, written) in [
                (
                    &held.insert,
                    RowStatement::Insert { returning: false },
                    RowVersion::Inserted,
                ),
                (
                    &held.update,
                    RowStatement::Update { reads: false },
                    RowVersion::Updated,
                ),
            ] {
                if privilege.on_column(column)
                    && !writes_only_pinned(
                        truths, deployment, table, statement, written, *role, &name,
                    )?
                {
                    continue 'columns;
                }
            }
        }
        pinned.push(name);
    }
    Ok(pinned)
}

/// Whether every row `role` writes through `statement` on `table` holds in
/// `column` the value a declared principal accessor yields for it, or the
/// statement writes nothing.
fn writes_only_pinned<'a, DB: DatabaseLike>(
    truths: Truths<'a, DB>,
    deployment: &Deployment,
    table: &'a DB::Table,
    statement: RowStatement,
    written: RowVersion,
    role: Option<&'a DB::Role>,
    column: &str,
) -> Result<bool, LookupError> {
    let database = truths.database();
    let Some(security) = row_security(database, table, statement, role)? else {
        return Ok(false);
    };
    let Some(gates) = security.gates() else {
        // An exempt role writes any value, and a refused write writes none.
        return Ok(security.infinite_recursion().is_some());
    };
    for gate in gates {
        if admits_nothing(truths, table, gate)? {
            return Ok(true);
        }
    }
    Ok(gates
        .iter()
        .filter(|gate| gate.row() == written)
        .all(|gate| pins_principal(deployment, gate, column)))
}

/// Whether every row `gate` admits holds in `column` the value a declared
/// principal accessor yields, through a top-level `AND` term of a
/// restrictive policy or of every permissive one.
fn pins_principal<P>(deployment: &Deployment, gate: &RowGate<'_, P>, column: &str) -> bool {
    let pinned = |term: &GateTerm<'_, P>| {
        conjuncts(term.expression().expression())
            .into_iter()
            .any(|conjunct| pins_to_principal(deployment, conjunct, column))
    };
    gate.restrictive().iter().any(pinned)
        || (!gate.permissive().is_empty() && gate.permissive().iter().all(pinned))
}

/// Whether `conjunct` equates `column` with a declared principal accessor reading no column.
fn pins_to_principal(deployment: &Deployment, conjunct: &Expr, column: &str) -> bool {
    equated(unwrapped(conjunct))
        .into_iter()
        .flat_map(|(left, right)| [(left, right), (right, left)])
        .any(|(tested, value)| {
            names_column(tested, column) && !reads_any_column(value) && {
                let value = selected(value);
                deployment
                    .principal_accessors()
                    .iter()
                    .any(|accessor| selected(accessor) == value)
            }
        })
}

/// `expression` under parentheses and scalar subqueries selecting one
/// expression from nothing.
fn selected(mut expression: &Expr) -> &Expr {
    loop {
        expression = match expression {
            Expr::Nested(inner) => inner,
            Expr::Subquery(query) => match scalar(query) {
                Some(value) => value,
                None => return expression,
            },
            _ => return expression,
        };
    }
}

/// Whether `expression` names a column anywhere, its subqueries included.
fn reads_any_column(expression: &Expr) -> bool {
    walk_expressions(expression, |inner| {
        if is_column_reference(inner) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
}

/// Whether `gate` admits no row of `table`, holding no permissive policy, a
/// restrictive one PostgreSQL proves false, or only permissive ones it
/// proves false.
fn admits_nothing<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    table: &DB::Table,
    gate: &RowGate<'_, DB::Policy>,
) -> Result<bool, LookupError> {
    for term in gate.restrictive() {
        if is_contradiction(truths, table, term.expression().expression())? {
            return Ok(true);
        }
    }
    for term in gate.permissive() {
        if !is_contradiction(truths, table, term.expression().expression())? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `privilege` lets its holder write a whole key over `columns` for
/// PostgreSQL to check. An insert must name every key column, since an
/// unnamed one takes its default. An update must set one, and every other
/// column it leaves must be one no row may hold `NULL` in when `kept` is
/// set, so that the stored value completes the key. A generated column
/// follows the others.
pub(crate) fn writes_whole_key<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    columns: impl IntoIterator<Item = &'db DB::Column>,
    privilege: &ColumnPrivilege<&'db DB::Column>,
    kept: bool,
) -> Result<bool, LookupError> {
    let database = truths.database();
    let mut sets_one = false;
    for column in columns {
        if privilege.on_column(column) {
            sets_one = true;
        } else if !column.is_generated(database) && (!kept || may_hold_null(truths, column)?) {
            return Ok(false);
        }
    }
    Ok(sets_one)
}

/// The positions among `columns` of the column `expression` names.
fn positions(columns: &[Cow<'_, str>], expression: &Expr) -> u64 {
    columns
        .iter()
        .enumerate()
        .filter(|(_, column)| names_cast_column(expression, column))
        .fold(0, |mask, (position, _)| mask | 1 << position)
}

const WRITTEN_KEY: &str = "$written key ";

/// The value a check passes a helper for the key column at `position`, a
/// placeholder no parsed statement holds, which the helper's body reads as
/// one unknown value.
fn written_key(position: usize) -> Expr {
    Expr::Value(Value::Placeholder(format!("{WRITTEN_KEY}{position}")).into())
}

/// The position of the key column `expression` is the [`written_key`] of.
fn written_key_position(expression: &Expr) -> Option<usize> {
    let Expr::Value(value) = unnest(expression) else {
        return None;
    };
    let Value::Placeholder(placeholder) = &value.value else {
        return None;
    };
    placeholder.strip_prefix(WRITTEN_KEY)?.parse().ok()
}

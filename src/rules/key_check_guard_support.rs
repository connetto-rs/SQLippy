//! The conditions a referencing table's `BEFORE` row triggers hold every row
//! to before PostgreSQL checks its foreign key.
//!
//! PostgreSQL runs the `BEFORE` row triggers of a write before the key check,
//! and checks no key holding a `NULL` nor, on `UPDATE`, a key the update
//! leaves unchanged. A trigger that raises or skips the row unless `NEW`
//! meets a condition, on every path that keeps the row, holds every checked
//! row to that condition.

use sqlparser_expr_eval::predicate::is_column_reference;
use std::{borrow::Cow, mem, ops::ControlFlow, ptr};

use sql_traits::{
    errors::LookupError,
    structs::{
        ColumnDefinition, ColumnDefinitionScope, ColumnPrivilege, ColumnScope, IdentifierCase,
    },
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, FunctionLike, TableLike, TriggerLike},
    utils::walk::walk,
};
use sqlparser::ast::{
    BinaryOperator, Expr, Function, FunctionSecurity, Query, ReferentialAction, Select,
    TriggerEvent, TriggerPeriod, UnaryOperator, Value, Visitor,
};
use sqlparser_plpgsql::embedded::{Block, Loop, LoopControl, Node, NodeKind, Target};

use crate::{
    deployment::Deployment,
    rules::{
        existence_oracle_support::resolves_alike,
        expression_site_support::is_null_literal,
        function_reach_support::keyword_arguments,
        function_rules::collision,
        key_support::key_pairs,
        plpgsql_flow_support::{FlowState, FlowVisitor, walk_block},
        policy_support::{acting, client_roles, sets_only_search_path},
        trigger_support::{
            Written, evaluated, fires_for_clients, names_record, new_field, new_field_write,
            new_fields_as_query_columns, row, row_trigger, shadows_new, stored, table_column,
            trigger_block,
        },
        walk_support::holds_subquery,
    },
};

/// The command whose rows reach a foreign key's check.
#[derive(Clone, Copy)]
pub(crate) enum KeyWrite {
    Insert,
    /// An `UPDATE` that may change the key columns whose positions are set
    /// in the mask, and keeps every other key column.
    Update(u64),
}

impl KeyWrite {
    /// The `UPDATE` of a role holding `privilege` on the table of the key
    /// columns `columns`, whose columns at `rewritten` other keys' actions
    /// may also change.
    pub(crate) fn update<C: Copy + PartialEq>(
        columns: &[C],
        privilege: &ColumnPrivilege<C>,
        rewritten: u64,
    ) -> Self {
        Self::Update(
            columns
                .iter()
                .enumerate()
                .filter(|(_, column)| privilege.on_column(**column))
                .fold(rewritten, |changing, (position, _)| {
                    changing | 1 << position
                }),
        )
    }
}

/// What reaches a foreign key's check through one command.
pub(crate) enum KeyCheck {
    /// No row the command writes reaches the check.
    Skipped,
    /// Every row reaching the check meets each condition, written over the
    /// referencing table's columns by their stored names.
    Meeting(Vec<Expr>),
}

/// What the `BEFORE` row triggers of the table holding `foreign_key` let
/// reach its check through `write`.
///
/// A trigger counts when it runs a PL/pgSQL function with its caller's rights
/// setting no parameter but its search path, fires on every write of a key
/// column the command may change, and skips by its `WHEN` only rows the
/// check skips. Every other trigger firing on the command must return `NEW`
/// or `NULL` with the key columns unwritten, since a trigger may change the
/// key after another tested it, and a key column must not be generated,
/// which `NEW` holds no value for before the row is stored. A condition
/// counts only when it reads `NEW`'s key columns and no other column or
/// variable outside its queries, and resolves its names on the function's
/// search path as on the schema's. Inside a query every other name must
/// bind a column of a relation the query reads, no relation there may
/// expose a key column under the referencing table's name, and no name may
/// reach a variable, so that the condition reads the same rows with the
/// caller's rights as a check on the table reading the key columns. An
/// `ASSERT` holds nothing, since a session may turn assertions off.
pub(crate) fn key_check<DB: DatabaseLike>(
    database: &DB,
    foreign_key: &DB::ForeignKey,
    write: KeyWrite,
) -> Result<KeyCheck, LookupError> {
    let unguarded = Ok(KeyCheck::Meeting(Vec::new()));
    let table = foreign_key.host_table(database);
    let mut keys = Vec::new();
    for column in foreign_key.host_columns(database)? {
        if column.generation_expression().is_some() {
            return unguarded;
        }
        keys.push(column.stored_column_name());
    }
    let guard = Guard {
        table: table.stored_table_name(),
        keys,
        write,
    };
    let mut readings = Vec::new();
    for trigger in table.triggers(database)? {
        if !row_trigger(trigger, TriggerPeriod::Before)
            || !guard.fires(trigger)
            || !fires_for_clients(database, trigger)?
        {
            continue;
        }
        let Some(function) = trigger.function(database) else {
            return unguarded;
        };
        let Some(block) = trigger_block(function, trigger) else {
            return unguarded;
        };
        let reading = guard.read(trigger.condition(), &block);
        if !reading.kept {
            return unguarded;
        }
        if guard.fires_on_every_checked_row(trigger)
            && function.security_mode() != FunctionSecurity::Definer
            && sets_only_search_path(function)
        {
            readings.push((function, reading.checked));
        }
    }
    let mut facts = Vec::new();
    for (function, checked) in readings {
        let Some(found) = checked else {
            return Ok(KeyCheck::Skipped);
        };
        let path = function.search_path(database)?;
        let mut colliding = None;
        for condition in found {
            let Some(fact) = guard.columns(&condition) else {
                continue;
            };
            if holds_subquery(&condition) {
                if !binds_alike(database, &condition, &guard)? {
                    continue;
                }
                let colliding = match colliding {
                    Some(colliding) => colliding,
                    None => *colliding.insert(collision(database, function)?.is_some()),
                };
                if colliding {
                    continue;
                }
            }
            if let Some(path) = &path
                && !resolves_alike(database, &fact, path)?
            {
                continue;
            }
            if !facts.contains(&fact) {
                facts.push(fact);
            }
        }
    }
    Ok(KeyCheck::Meeting(facts))
}

/// The positions of the host columns of `foreign_key` that a referential
/// action of another foreign key of its table writes a value into when a
/// client role updates or deletes the row that key references.
///
/// `ON UPDATE CASCADE` writes a column when its referenced column changes,
/// and `SET DEFAULT` writes every host column of its key. `SET NULL` leaves
/// the key holding a `NULL`, which PostgreSQL does not check, and the key's
/// own actions write a row it references.
pub(crate) fn rewritten_key_columns<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    foreign_key: &DB::ForeignKey,
) -> Result<u64, LookupError> {
    let keys: Vec<&DB::Column> = foreign_key.host_columns(database)?.collect();
    let roles = client_roles(database, deployment);
    let mut rewritten = 0;
    for other in foreign_key.host_table(database).foreign_keys(database)? {
        if ptr::eq(other, foreign_key) {
            continue;
        }
        let cascading = other.on_update(database) == ReferentialAction::Cascade;
        let defaulting = other.on_update(database) == ReferentialAction::SetDefault;
        let deleting = other.on_delete(database) == ReferentialAction::SetDefault;
        if !cascading && !defaulting && !deleting {
            continue;
        }
        let referenced = other.referenced_table(database)?;
        let pairs = key_pairs(database, other)?;
        // The positions in `foreign_key` of the host columns of `other`.
        let shared: Vec<Option<usize>> = pairs
            .iter()
            .map(|(column, _)| keys.iter().position(|key| key == column))
            .collect();
        for (_, role) in &roles {
            let held = referenced.privileges(acting(*role), database)?;
            let mut written = deleting && held.delete;
            for ((_, target), position) in pairs.iter().zip(&shared) {
                if !held.update.on_column(*target) {
                    continue;
                }
                written |= defaulting;
                if cascading && let Some(position) = position {
                    rewritten |= 1 << position;
                }
            }
            if written {
                rewritten |= shared
                    .iter()
                    .flatten()
                    .fold(0, |mask, position| mask | 1 << position);
            }
        }
    }
    Ok(rewritten)
}

/// The key columns of a foreign key and the command writing them.
struct Guard<'k> {
    /// The stored name of the referencing table.
    table: Cow<'k, str>,
    /// The stored names of the referencing columns.
    keys: Vec<Cow<'k, str>>,
    write: KeyWrite,
}

/// What one trigger function does to the rows reaching the key check.
struct Reading {
    /// Whether it returns `NEW` or `NULL` with the key columns unwritten on
    /// every path.
    kept: bool,
    /// The conditions, over `NEW` as written, every row it returns into the
    /// check meets, `None` when it returns none.
    checked: Option<Vec<Expr>>,
}

impl Guard<'_> {
    /// Whether `trigger` fires on the command at all.
    fn fires<T: TriggerLike>(&self, trigger: &T) -> bool {
        trigger.events().iter().any(|event| {
            matches!(
                (event, self.write),
                (TriggerEvent::Insert, KeyWrite::Insert)
                    | (TriggerEvent::Update(_), KeyWrite::Update(_))
            )
        })
    }

    /// Whether `trigger` fires on every row whose key the command writes and
    /// PostgreSQL checks. An `UPDATE` changes a key column only by naming it,
    /// so a column list must name every key column the command may change.
    fn fires_on_every_checked_row<T: TriggerLike>(&self, trigger: &T) -> bool {
        trigger
            .events()
            .iter()
            .any(|event| match (event, self.write) {
                (TriggerEvent::Insert, KeyWrite::Insert) => true,
                (TriggerEvent::Update(columns), KeyWrite::Update(changing)) => {
                    columns.is_empty()
                        || self
                            .keys
                            .iter()
                            .enumerate()
                            .filter(|(position, _)| changing & 1 << position != 0)
                            .all(|(_, key)| columns.iter().any(|column| stored(column) == *key))
                }
                _ => false,
            })
            && trigger
                .condition()
                .is_none_or(|condition| self.unchecked(condition, false))
    }

    /// Follows `block`, entered on rows meeting the trigger's `condition`.
    fn read(&self, condition: Option<&Expr>, block: &Block) -> Reading {
        let mut entry = Known::Facts(Vec::new());
        if let Some(condition) = condition {
            self.assume(condition, true, &mut entry);
        }
        let mut flow = Flow {
            guard: self,
            returned: None,
            kept: true,
            asserting: false,
        };
        walk_block(&mut flow, block, entry);
        Reading {
            kept: flow.kept,
            checked: match flow.returned {
                None | Some(Known::Unchecked) => None,
                Some(Known::Facts(facts)) => Some(facts),
            },
        }
    }

    /// Narrows `state` to a path on which `condition` evaluated to true when
    /// `holds` is set, and to false or `NULL` otherwise.
    fn assume(&self, condition: &Expr, holds: bool, state: &mut Known) {
        if self.unchecked(condition, holds) {
            *state = Known::Unchecked;
        } else if let Known::Facts(facts) = state {
            for fact in self.facts(condition, holds) {
                if !facts.contains(&fact) {
                    facts.push(fact);
                }
            }
        }
    }

    /// Whether every row on which `condition` evaluated to true when `holds`
    /// is set, and to false or `NULL` otherwise, skips the key check, by a
    /// `NULL` key column or, on `UPDATE`, by an unchanged key.
    fn unchecked(&self, condition: &Expr, holds: bool) -> bool {
        self.checked(condition, holds).is_empty()
    }

    /// The cases of the rows on which `condition` evaluated to true when
    /// `holds` is set, and to false or `NULL` otherwise, that may reach the
    /// key check, each as the positions of the key columns its rows keep
    /// unchanged. A case known to keep fewer columns than another stands for
    /// both.
    fn checked(&self, condition: &Expr, holds: bool) -> Vec<u64> {
        if let Some((operand, holds)) = decided(condition, holds) {
            return self.checked(operand, holds);
        }
        match (condition, holds) {
            (Expr::Nested(inner), _) => self.checked(inner, holds),
            (
                Expr::BinaryOp {
                    left,
                    op: BinaryOperator::And,
                    right,
                },
                true,
            )
            | (
                Expr::BinaryOp {
                    left,
                    op: BinaryOperator::Or,
                    right,
                },
                false,
            ) => {
                let lefts = self.checked(left, holds);
                if lefts.is_empty() {
                    return lefts;
                }
                let rights = self.checked(right, holds);
                let mut cases = Vec::new();
                for left in &lefts {
                    for right in &rights {
                        self.add_case(&mut cases, left | right);
                    }
                }
                cases
            }
            (
                Expr::BinaryOp {
                    left,
                    op: BinaryOperator::Or,
                    right,
                },
                true,
            )
            | (
                Expr::BinaryOp {
                    left,
                    op: BinaryOperator::And,
                    right,
                },
                false,
            ) => {
                let mut cases = self.checked(left, holds);
                for case in self.checked(right, holds) {
                    self.add_case(&mut cases, case);
                }
                cases
            }
            (
                Expr::UnaryOp {
                    op: UnaryOperator::Not,
                    expr,
                },
                true,
            ) => self.checked(expr, false),
            (Expr::IsNull { expr: field, .. }, true)
            | (Expr::IsNotNull { expr: field, .. }, false)
                if self.key_position(field).is_some() =>
            {
                Vec::new()
            }
            (Expr::IsNotDistinctFrom(left, right), true)
            | (Expr::IsDistinctFrom(left, right), false) => {
                let mut cases = Vec::new();
                self.add_case(&mut cases, self.unchanged(left, right));
                cases
            }
            _ => {
                let mut cases = Vec::new();
                self.add_case(&mut cases, 0);
                cases
            }
        }
    }

    /// Adds to `cases` the case of rows keeping the key columns at
    /// `unchanged`, unless an `UPDATE` then keeps the whole key or a case
    /// keeping fewer columns already stands for it.
    fn add_case(&self, cases: &mut Vec<u64>, unchanged: u64) {
        if let KeyWrite::Update(changing) = self.write
            && changing & !unchanged == 0
        {
            return;
        }
        if cases.iter().any(|case| case & !unchanged == 0) {
            return;
        }
        cases.retain(|case| unchanged & !case != 0);
        cases.push(unchanged);
    }

    /// The conditions every checked row on which `condition` evaluated to
    /// true when `holds` is set, and to false or `NULL` otherwise, meets.
    fn facts(&self, condition: &Expr, holds: bool) -> Vec<Expr> {
        if let Some((operand, holds)) = decided(condition, holds) {
            return self.facts(operand, holds);
        }
        match (condition, holds) {
            (Expr::Nested(inner), _) => self.facts(inner, holds),
            (
                Expr::BinaryOp {
                    left,
                    op: BinaryOperator::And,
                    right,
                },
                true,
            )
            | (
                Expr::BinaryOp {
                    left,
                    op: BinaryOperator::Or,
                    right,
                },
                false,
            ) => {
                let mut facts = self.facts(left, holds);
                facts.extend(self.facts(right, holds));
                facts
            }
            (
                Expr::BinaryOp {
                    left,
                    op: op @ (BinaryOperator::Or | BinaryOperator::And),
                    right,
                },
                _,
            ) => {
                if self.unchecked(left, holds) {
                    self.facts(right, holds)
                } else if self.unchecked(right, holds) {
                    self.facts(left, holds)
                } else if *op == BinaryOperator::Or {
                    vec![condition.clone()]
                } else {
                    Vec::new()
                }
            }
            (
                Expr::UnaryOp {
                    op: UnaryOperator::Not,
                    expr,
                },
                true,
            ) => {
                // A negation is true where its operand is false.
                let mut facts = self.facts(expr, false);
                facts.push(condition.clone());
                facts
            }
            (Expr::IsNotDistinctFrom(left, right), true)
            | (Expr::IsDistinctFrom(left, right), false) => self.key_equality(left, right),
            // `NOT EXISTS`, never `NULL`, is false only where its query yields a row.
            (
                Expr::Exists {
                    subquery,
                    negated: true,
                },
                false,
            ) => vec![Expr::Exists {
                subquery: subquery.clone(),
                negated: false,
            }],
            (_, true) => vec![condition.clone()],
            (_, false) => Vec::new(),
        }
    }

    /// `key = value` for `left` and `right` known not distinct, which a
    /// checked row's key column, never `NULL`, makes equal, when one names a
    /// key column of `NEW`.
    fn key_equality(&self, left: &Expr, right: &Expr) -> Vec<Expr> {
        [(left, right), (right, left)]
            .into_iter()
            .find(|(key, _)| self.key_position(key).is_some())
            .map(|(key, value)| Expr::BinaryOp {
                left: Box::new(key.clone()),
                op: BinaryOperator::Eq,
                right: Box::new(value.clone()),
            })
            .into_iter()
            .collect()
    }

    /// `condition` with `NEW`'s key columns written as the referencing
    /// table's, or `None` when it reads another column or a variable
    /// outside its queries.
    fn columns(&self, condition: &Expr) -> Option<Expr> {
        new_fields_as_query_columns(condition, |field| self.is_key(field), &self.table)
    }

    /// Whether `field` is the stored name of a key column.
    fn is_key(&self, field: &str) -> bool {
        self.keys.iter().any(|key| key == field)
    }

    /// The position of the key column `expression` names as a field of
    /// `NEW`.
    fn key_position(&self, expression: &Expr) -> Option<usize> {
        let field = new_field(expression)?;
        self.keys.iter().position(|key| *key == field)
    }

    /// The positions of the key columns that `left` and `right`, known not
    /// distinct, keep unchanged on `UPDATE` by comparing a key column of
    /// `NEW` with the same column of `OLD`, alone or as fields of row values
    /// compared field by field.
    fn unchanged(&self, left: &Expr, right: &Expr) -> u64 {
        if let KeyWrite::Insert = self.write {
            return 0;
        }
        match (left, right) {
            (Expr::Nested(left), right) | (right, Expr::Nested(left)) => {
                self.unchanged(left, right)
            }
            (Expr::Tuple(lefts), Expr::Tuple(rights)) if lefts.len() == rights.len() => lefts
                .iter()
                .zip(rights)
                .fold(0, |mask, (left, right)| mask | self.unchanged(left, right)),
            _ => [(left, right), (right, left)]
                .into_iter()
                .filter_map(|(new, old)| {
                    let position = self.key_position(new)?;
                    (old_field(old)? == self.keys[position]).then_some(1 << position)
                })
                .fold(0, |mask, position| mask | position),
        }
    }
}

/// Whether every column reference inside the queries of `condition` binds
/// the same once `guard` writes `NEW`'s key fields there as columns of the
/// referencing table. Each other reference binds a column of a relation the
/// query reads, and no relation in reach exposes such a column.
fn binds_alike<DB: DatabaseLike>(
    database: &DB,
    condition: &Expr,
    guard: &Guard<'_>,
) -> Result<bool, LookupError> {
    /// Checks each outermost query of the condition.
    struct Queries<'g, 'k, DB> {
        database: &'g DB,
        guard: &'g Guard<'k>,
        depth: usize,
    }

    impl<DB: DatabaseLike> Visitor for Queries<'_, '_, DB> {
        /// A lookup failure, or `Ok` on a reference binding otherwise.
        type Break = Result<(), LookupError>;

        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
            self.depth += 1;
            if self.depth > 1 {
                return ControlFlow::Continue(());
            }
            match ColumnScope::from_query(query, self.database, IdentifierCase::Folded) {
                Ok(local) => walk(
                    query,
                    &mut Bindings {
                        local: &local,
                        scopes: Vec::new(),
                        guard: self.guard,
                    },
                ),
                Err(error) => ControlFlow::Break(Err(error)),
            }
        }

        fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
            self.depth -= 1;
            ControlFlow::Continue(())
        }
    }

    match walk(
        condition,
        &mut Queries {
            database,
            guard,
            depth: 0,
        },
    ) {
        ControlFlow::Continue(()) => Ok(true),
        ControlFlow::Break(outcome) => outcome.map(|()| false),
    }
}

/// How the relations in reach of a column reference bind it.
enum Binding {
    /// A relation exposes it with a known definition.
    Column,
    /// A relation of unknown columns may expose it.
    Opaque,
    /// No relation exposes it.
    Unbound,
    /// The walk stands where no scope is known.
    Unscoped,
}

/// Finds a reference in one query that binds otherwise once `NEW`'s key
/// fields are written as columns of the referencing table, each resolved in
/// the `SELECT` holding it.
struct Bindings<'s, 'q, 'db, 'k, DB: DatabaseLike> {
    local: &'s ColumnScope<'q, 'db, DB>,
    /// One entry per query and per `SELECT` the walk stands in, innermost
    /// last, `None` for a query's own clauses or a `SELECT` without a scope.
    scopes: Vec<Option<ColumnDefinitionScope<'s, 'q, 'db, DB>>>,
    guard: &'s Guard<'k>,
}

impl<DB: DatabaseLike> Bindings<'_, '_, '_, '_, DB> {
    /// How the scope the walk stands in binds `reference`.
    fn binding(&self, reference: &Expr) -> Result<Binding, LookupError> {
        let definition = match self.scopes.as_slice() {
            [.., Some(select)] => select.resolve_column_definition(reference)?,
            [None] => self.local.resolve_column_definition(reference)?,
            _ => return Ok(Binding::Unscoped),
        };
        Ok(match definition {
            Some(ColumnDefinition::Opaque) => Binding::Opaque,
            Some(_) => Binding::Column,
            None => Binding::Unbound,
        })
    }

    /// Whether `reference` binds the same once `NEW`'s key fields are
    /// written as columns of the referencing table.
    fn binds_alike(&self, reference: &Expr) -> Result<bool, LookupError> {
        Ok(match (self.binding(reference)?, new_field(reference)) {
            (Binding::Column, None) => true,
            (Binding::Unbound, Some(field)) if self.guard.is_key(&field) => matches!(
                self.binding(&table_column(&self.guard.table, &field))?,
                Binding::Unbound
            ),
            _ => false,
        })
    }
}

impl<DB: DatabaseLike> Visitor for Bindings<'_, '_, '_, '_, DB> {
    /// A lookup failure, or `Ok` on a reference binding otherwise.
    type Break = Result<(), LookupError>;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.push(None);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        self.scopes.push(self.local.scope_for_select(select));
        ControlFlow::Continue(())
    }

    fn post_visit_select(&mut self, _select: &Select) -> ControlFlow<Self::Break> {
        self.scopes.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if !is_column_reference(expression) {
            return ControlFlow::Continue(());
        }
        match self.binds_alike(expression) {
            Ok(true) => ControlFlow::Continue(()),
            Ok(false) => ControlFlow::Break(Ok(())),
            Err(error) => ControlFlow::Break(Err(error)),
        }
    }
}

/// The stored name of the field of `OLD` the expression, under parentheses,
/// names.
fn old_field(expression: &Expr) -> Option<Cow<'_, str>> {
    match expression {
        Expr::Nested(inner) => old_field(inner),
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [record, field] if row(record) == Some(false) => Some(stored(field)),
            _ => None,
        },
        _ => None,
    }
}

/// The operand whose value decides `condition` evaluating to true when
/// `holds` is set, and to false or `NULL` otherwise, with what it then
/// evaluates to. `coalesce(operand, false)` is true where its operand is
/// true and false where it is false or `NULL`, and a negation of an operand
/// never `NULL` is false or `NULL` only where that operand is true.
fn decided(condition: &Expr, holds: bool) -> Option<(&Expr, bool)> {
    match condition {
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } if !holds && never_null(expr) => Some((expr, true)),
        Expr::Function(call) => false_coalesced(call).map(|operand| (operand, holds)),
        _ => None,
    }
}

/// Whether `expression` evaluates to true or false on every row, never to
/// `NULL`.
fn never_null(expression: &Expr) -> bool {
    match expression {
        Expr::Nested(inner)
        | Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr: inner,
        } => never_null(inner),
        Expr::IsNull { .. }
        | Expr::IsNotNull { .. }
        | Expr::IsDistinctFrom(..)
        | Expr::IsNotDistinctFrom(..)
        | Expr::Exists { .. } => true,
        Expr::Function(call) => false_coalesced(call).is_some(),
        _ => false,
    }
}

/// The operand of `call` when it is `coalesce(operand, false)`.
fn false_coalesced(call: &Function) -> Option<&Expr> {
    let mut arguments = keyword_arguments(call, "coalesce")?;
    match (arguments.next(), arguments.next(), arguments.next()) {
        (Some(operand), Some(Expr::Value(fallback)), None)
            if fallback.value == Value::Boolean(false) =>
        {
            Some(operand)
        }
        _ => None,
    }
}

/// What a path knows of the rows on it that reach the key check.
#[derive(Clone)]
enum Known {
    /// No row on the path reaches the check.
    Unchecked,
    /// Every row on the path reaching the check meets each condition.
    Facts(Vec<Expr>),
}

impl FlowState for Known {
    fn join(&mut self, other: Self) {
        match (&mut *self, other) {
            (_, Self::Unchecked) => {}
            (Self::Unchecked, other) => *self = other,
            (Self::Facts(facts), Self::Facts(others)) => {
                facts.retain(|fact| others.contains(fact));
            }
        }
    }
}

/// Follows a trigger function's paths to the rows it returns.
struct Flow<'g, 'k> {
    guard: &'g Guard<'k>,
    /// What every path returning `NEW` knows, `None` until one returns it.
    returned: Option<Known>,
    /// Whether every path returns `NEW` or `NULL` with the key columns
    /// unwritten.
    kept: bool,
    /// Whether the condition assumed next is an `ASSERT`'s.
    asserting: bool,
}

impl Flow<'_, '_> {
    /// Whether writing `targets` may change a key column of `NEW`.
    fn rewrites<'t>(&self, targets: impl IntoIterator<Item = &'t Target>) -> bool {
        targets.into_iter().any(|target| {
            self.guard
                .keys
                .iter()
                .any(|key| !matches!(new_field_write(target, key), Written::Elsewhere))
        })
    }
}

impl FlowVisitor for Flow<'_, '_> {
    type State = Known;

    fn enter(&mut self, block: &Block, _state: &mut Known) {
        self.kept &= !shadows_new(block);
    }

    fn repeat(&mut self, repeated: &Loop, _state: &mut Known) {
        self.kept &= match &repeated.control {
            LoopControl::Range { variable, .. } | LoopControl::Cursor { variable, .. } => {
                variable != "new"
            }
            LoopControl::Query { targets, .. }
            | LoopControl::Dynamic { targets, .. }
            | LoopControl::Array { targets, .. } => !self.rewrites(targets),
            LoopControl::Unconditional | LoopControl::While(_) => true,
        };
    }

    fn step(&mut self, node: &Node, state: &mut Known) {
        let unkept = match &node.kind {
            NodeKind::Assignment(assignment) => self.rewrites([&assignment.target]),
            NodeKind::Statement { into, .. } => into
                .as_ref()
                .is_some_and(|into| self.rewrites(&into.targets)),
            NodeKind::Dynamic { .. } => true,
            NodeKind::Fetch(fetch) => self.rewrites(&fetch.targets),
            NodeKind::Diagnostics(diagnostics) => {
                self.rewrites(diagnostics.items.iter().map(|item| &item.target))
            }
            NodeKind::Assert(_) => {
                self.asserting = true;
                false
            }
            NodeKind::Return { value } => {
                let value = value.as_deref().and_then(evaluated);
                if value.is_some_and(|value| names_record(value, "new")) {
                    // The path ends here, so its state moves into the returns.
                    let mut returned = mem::replace(state, Known::Unchecked);
                    if let Some(earlier) = self.returned.take() {
                        returned.join(earlier);
                    }
                    self.returned = Some(returned);
                    false
                } else {
                    !value.is_some_and(is_null_literal)
                }
            }
            _ => false,
        };
        self.kept &= !unkept;
    }

    fn assume(&mut self, condition: &Query, holds: bool, state: &mut Known) {
        if mem::take(&mut self.asserting) {
            return;
        }
        if let Some(condition) = evaluated(condition) {
            self.guard.assume(condition, holds, state);
        }
    }
}

//! Submodule providing the `LinearArrayMembership` rule.

use sqlparser_expr_eval::predicate::{conjuncts, disjuncts, is_column_reference};
use sqlparser_expr_eval::syntax::unnest;
use std::ops::ControlFlow;

use sql_traits::{
    errors::LookupError,
    structs::{ColumnDefinition, ColumnDefinitionScope, ColumnScope, IdentifierCase},
    traits::{
        ColumnLike, DataTypeLike, DatabaseLike, FunctionLike, PolicyLike, TableLike, ViewLike,
    },
    utils::walk::walk,
};
use sqlparser::ast::{
    BinaryOperator, CreatePolicyCommand, CreatePolicyType, Expr, FunctionArguments, JoinConstraint,
    JoinOperator, Query, Select, Statement, TableFactor, Visitor,
};

use crate::{
    engine::Engine,
    error::{Interruption, PolicyClause, PolicySite},
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        expression_site_support::body_statements,
        function_reach_support::is_builtin,
        index_support::{
            Side, comparison_sides, expression_indexed, indexed, indexed_behind, relation,
        },
        policy_support::{Command, policy_callers, reaches, reads_row, walked_clauses},
        set_call_support::{SetCall, bare_select, item_expression},
        statement_support::{OwnLevel, check_query_selects, check_scoped_selects},
    },
    traits::{
        Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule, reporter::signature,
    },
};

const SCAN: &str =
    "which no index can serve, so PostgreSQL compares each row with every element of the array";

const CHECK: &str =
    "which PostgreSQL evaluates for each new row, comparing it with every element of the array";

const REUSED_CHECK: &str = "which PostgreSQL also evaluates for each new row in the absence of a WITH CHECK clause, comparing it with every element of the array";

const HASHED: &str = "which PostgreSQL looks up in a hash table";

/// A stored column, the table declaring it, and the `FROM` item it is read
/// through, which tells two readings of one table apart.
type Stored<'r, DB> = (
    &'r <DB as DatabaseLike>::Table,
    &'r <DB as DatabaseLike>::Column,
    Option<*const TableFactor>,
);

/// The rows one filter tests: the row a policy clause checks, or those of
/// the relations one `SELECT` reads.
trait Rows<DB: DatabaseLike> {
    fn database(&self) -> &DB;

    /// The stored column `reference` names among these rows.
    fn column(&self, reference: &Expr) -> Result<Option<Stored<'_, DB>>, LookupError>;

    /// Whether `node` reads these rows, through its subqueries too.
    fn reads(&self, node: &Expr) -> Result<bool, LookupError>;
}

/// The row a policy clause checks, outside the clause's subqueries.
struct PolicyRow<'db, DB: DatabaseLike> {
    database: &'db DB,
    table: &'db DB::Table,
    scope: ColumnScope<'db, 'db, DB>,
}

impl<'db, DB: DatabaseLike> PolicyRow<'db, DB> {
    fn new(database: &'db DB, table: &'db DB::Table) -> Self {
        Self {
            database,
            table,
            scope: ColumnScope::for_table(table, database, IdentifierCase::Folded),
        }
    }
}

impl<DB: DatabaseLike> Rows<DB> for PolicyRow<'_, DB> {
    fn database(&self) -> &DB {
        self.database
    }

    fn column(&self, reference: &Expr) -> Result<Option<Stored<'_, DB>>, LookupError> {
        Ok(match self.scope.resolve_column_definition(reference)? {
            Some(ColumnDefinition::Base { column, .. }) => Some((self.table, column, None)),
            _ => None,
        })
    }

    fn reads(&self, node: &Expr) -> Result<bool, LookupError> {
        reads_row(self.database, self.table, None, node)
    }
}

/// The rows of the relations one `SELECT` reads, resolved in a scope that
/// knows nothing outside the query holding the `SELECT`.
struct SelectRows<'s, 'q, 'db, DB: DatabaseLike> {
    database: &'db DB,
    scope: ColumnDefinitionScope<'s, 'q, 'db, DB>,
}

impl<DB: DatabaseLike> Rows<DB> for SelectRows<'_, '_, '_, DB> {
    fn database(&self) -> &DB {
        self.database
    }

    fn column(&self, reference: &Expr) -> Result<Option<Stored<'_, DB>>, LookupError> {
        Ok(match self.scope.resolve_column_binding(reference)? {
            Some((ColumnDefinition::Base { table, column, .. }, binding)) => {
                Some((table, column, relation(&binding)))
            }
            _ => None,
        })
    }

    fn reads(&self, node: &Expr) -> Result<bool, LookupError> {
        let mut reads = Reads {
            rows: self,
            depth: 0,
        };
        Ok(walk(node, &mut reads).break_value().transpose()?.is_some())
    }
}

/// Stops at the first column of a `SELECT`'s relations a node reads.
struct Reads<'r, 's, 'q, 'db, DB: DatabaseLike> {
    rows: &'r SelectRows<'s, 'q, 'db, DB>,
    depth: usize,
}

impl<DB: DatabaseLike> Visitor for Reads<'_, '_, '_, '_, DB> {
    type Break = Result<(), LookupError>;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.depth += 1;
        if self.depth > 1 {
            return ControlFlow::Continue(());
        }
        match reads_into(self.rows.database, &self.rows.scope, query) {
            Ok(false) => ControlFlow::Continue(()),
            Ok(true) => ControlFlow::Break(Ok(())),
            Err(error) => ControlFlow::Break(Err(error)),
        }
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.depth > 0 || !is_column_reference(expression) {
            return ControlFlow::Continue(());
        }
        match self.rows.scope.resolve_column_definition(expression) {
            Ok(None) => ControlFlow::Continue(()),
            Ok(Some(_)) => ControlFlow::Break(Ok(())),
            Err(error) => ControlFlow::Break(Err(error)),
        }
    }
}

/// Calls `found` with each column reference in `subquery` that no relation
/// of the subquery resolves.
fn outer_references<DB: DatabaseLike>(
    database: &DB,
    subquery: &Query,
    mut found: impl FnMut(&Expr) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    check_query_selects(database, subquery, |_, inner, _, select| {
        OwnLevel::new(|expression: &Expr| {
            if is_column_reference(expression)
                && inner.resolve_column_definition(expression)?.is_none()
            {
                found(expression)?;
            }
            Ok(())
        })
        .over_select(select)
    })
}

/// Whether `subquery` reads a column of the relations `outer` resolves.
fn reads_into<DB: DatabaseLike>(
    database: &DB,
    outer: &ColumnDefinitionScope<'_, '_, '_, DB>,
    subquery: &Query,
) -> Result<bool, LookupError> {
    let mut reads = false;
    outer_references(database, subquery, |reference| {
        reads |= outer.resolve_column_definition(reference)?.is_some();
        Ok(())
    })?;
    Ok(reads)
}

/// Whether every column `subquery` reads belongs to its own relations, so
/// PostgreSQL runs it once per statement as an initPlan. A name the
/// subquery does not resolve counts as a reference outside it.
fn self_contained<DB: DatabaseLike>(database: &DB, subquery: &Query) -> Result<bool, LookupError> {
    let mut contained = true;
    outer_references(database, subquery, |_| {
        contained = false;
        Ok(())
    })?;
    Ok(contained)
}

/// Whether an index without a predicate, a unique constraint or the primary
/// key serves `side` among the conditions of `chain`. It serves a column of
/// `rows` it lists first or right after columns of the same row that `chain`
/// tests as [`index_sides`] reads them, and an expression over the columns of
/// one table of `rows` an expression index leads with.
fn indexed_side<DB: DatabaseLike>(
    rows: &dyn Rows<DB>,
    side: &Expr,
    chain: &[&Expr],
) -> Result<bool, LookupError> {
    let side = unnest(side);
    if is_column_reference(side) {
        let Some((table, column, read)) = rows.column(side)? else {
            return Ok(false);
        };
        let database = rows.database();
        if indexed(database, table, column)? {
            return Ok(true);
        }
        let mut pinned = Vec::new();
        for condition in chain {
            index_sides(rows, condition, |tested| {
                let tested = unnest(tested);
                if is_column_reference(tested)
                    && let Some((other, pinned_column, other_read)) = rows.column(tested)?
                    && std::ptr::eq(other, table)
                    && other_read == read
                {
                    pinned.push(pinned_column);
                }
                Ok(())
            })?;
        }
        return Ok(!pinned.is_empty() && indexed_behind(database, table, column, &pinned)?);
    }
    let mut table: Option<&DB::Table> = None;
    let mut single = true;
    OwnLevel::new(|expression: &Expr| {
        if is_column_reference(expression) {
            match rows.column(expression)? {
                Some((found, ..)) if table.is_none_or(|table| std::ptr::eq(table, found)) => {
                    table = Some(found);
                }
                _ => single = false,
            }
        }
        Ok(())
    })
    .over(side)?;
    match table {
        Some(table) if single => expression_indexed(rows.database(), table, side),
        _ => Ok(false),
    }
}

/// Calls `visit` with each side `condition` compares with a value that reads
/// none of `rows`, bounds by a `BETWEEN` of such values, or tests by `IS
/// NULL` or `IS NOT NULL`, the tests an index serves for the side it holds. A
/// subquery tested with `IN` is no such comparison, being a subplan.
fn index_sides<DB: DatabaseLike>(
    rows: &dyn Rows<DB>,
    condition: &Expr,
    mut visit: impl FnMut(&Expr) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    match unnest(condition) {
        Expr::IsNull { expr: side, .. } | Expr::IsNotNull { expr: side, .. } => visit(side),
        Expr::Between {
            expr,
            negated: false,
            low,
            high,
        } => {
            if !rows.reads(low)? && !rows.reads(high)? {
                visit(expr)?;
            }
            Ok(())
        }
        comparison => comparison_sides(comparison, |side, other| {
            let value = match other {
                Side::Expr(other) => !rows.reads(other)?,
                Side::List(list) => {
                    let mut values = true;
                    for item in list {
                        values &= !rows.reads(item)?;
                    }
                    values
                }
                Side::Query(_) => false,
            };
            if value {
                visit(side)?;
            }
            Ok(())
        }),
    }
}

/// Whether an index can serve all of `condition` over `rows` among the
/// conditions of `chain`, as a side [`index_sides`] reads that
/// [`indexed_side`] finds served, or as an `AND` or `OR` of such conditions,
/// each `AND` chain adding its own conditions to `chain`. A `BitmapOr` leaves
/// the whole `OR` in the scan filter when an arm holds any other condition.
fn servable<DB: DatabaseLike>(
    rows: &dyn Rows<DB>,
    condition: &Expr,
    chain: &[&Expr],
) -> Result<bool, LookupError> {
    let condition = unnest(condition);
    if let Expr::BinaryOp {
        op: BinaryOperator::And | BinaryOperator::Or,
        ..
    } = condition
    {
        for arm in disjuncts(condition) {
            let conditions = conjuncts(arm);
            let chain: Vec<&Expr> = chain.iter().chain(&conditions).copied().collect();
            for condition in &conditions {
                if !servable(rows, condition, &chain)? {
                    return Ok(false);
                }
            }
        }
        return Ok(true);
    }
    let mut served = false;
    index_sides(rows, condition, |side| {
        served = served || indexed_side(rows, side, chain)?;
        Ok(())
    })?;
    Ok(served)
}

/// One array test and the `IN` form that tests the same rows.
struct Finding {
    test: String,
    rewrite: String,
}

/// One array test, with whether an index serves it.
struct Tested {
    finding: Finding,
    /// The address of the test's node, which tells the tests of one filter
    /// apart when PostgreSQL plans the filter in several disjunctions.
    site: usize,
    served: bool,
}

/// The `IN` form of the test of `member` against `ARRAY(subquery)`, the
/// subquery written as `SELECT * FROM call` when it only lists a
/// set-returning call.
fn rewrite<DB: DatabaseLike>(
    database: &DB,
    member: &Expr,
    subquery: &Query,
) -> Result<String, LookupError> {
    if let Some(select) = bare_select(subquery)
        && select.from.is_empty()
        && select.selection.is_none()
        && let [item] = select.projection.as_slice()
        && let Some(Expr::Function(call)) = item_expression(item).map(unnest)
        && let Some(call) = SetCall::of_value(database, call)?
        && call.width() == 1
    {
        return Ok(call.standard(&member.to_string(), false));
    }
    Ok(format!("{member} IN ({subquery})"))
}

/// The array tests of one operand of a filter's `AND` and `OR` structure,
/// outside the subqueries it holds.
struct Tests<'r, DB: DatabaseLike> {
    rows: &'r dyn Rows<DB>,
    /// The operand, which an index serves as a whole when it is the test.
    operand: &'r Expr,
    /// Whether the operand stands where an index condition can.
    indexable: bool,
    /// The conditions of the `AND` chains holding the operand.
    chain: &'r [&'r Expr],
    depth: usize,
    /// Each test, with whether an index serves it.
    found: Vec<Tested>,
}

impl<DB: DatabaseLike> Tests<'_, DB> {
    /// The finding `expression` makes when it is a test of a value read from
    /// the rows against an `ARRAY` of a subquery PostgreSQL runs once, of a
    /// type PostgreSQL hashes.
    fn test(&self, expression: &Expr) -> Result<Option<Tested>, LookupError> {
        let Expr::AnyOp {
            left: member,
            compare_op: BinaryOperator::Eq,
            right,
            ..
        } = expression
        else {
            return Ok(None);
        };
        let Expr::Function(array) = unnest(right) else {
            return Ok(None);
        };
        let FunctionArguments::Subquery(subquery) = &array.args else {
            return Ok(None);
        };
        let database = self.rows.database();
        if !array.name.to_string().eq_ignore_ascii_case("array")
            || !self.rows.reads(member)?
            || !self_contained(database, subquery)?
            || self.unhashable(member)?
        {
            return Ok(None);
        }
        let served = self.indexable
            && std::ptr::eq(expression, self.operand)
            && indexed_side(self.rows, member, self.chain)?;
        Ok(Some(Tested {
            finding: Finding {
                test: expression.to_string(),
                rewrite: rewrite(database, member, subquery)?,
            },
            site: std::ptr::from_ref(expression).addr(),
            served,
        }))
    }

    /// Whether `member` is a column of a type whose equality PostgreSQL
    /// cannot hash.
    fn unhashable(&self, member: &Expr) -> Result<bool, LookupError> {
        let database = self.rows.database();
        Ok(self
            .rows
            .column(unnest(member))?
            .is_some_and(|(_, column, _)| {
                column.data_type(database).hashes_equality(database) == Some(false)
            }))
    }
}

impl<DB: DatabaseLike> Visitor for Tests<'_, DB> {
    type Break = LookupError;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        if self.depth > 0 {
            return ControlFlow::Continue(());
        }
        match self.test(expression) {
            Ok(test) => {
                self.found.extend(test);
                ControlFlow::Continue(())
            }
            Err(error) => ControlFlow::Break(error),
        }
    }
}

/// Each array test of `filter` outside its subqueries, with whether an index
/// serves it. A test is served when `indexable` says the filter stands where
/// an index condition can, an index serves the tested value among the
/// conditions of `chain`, which holds the conditions of the `AND` chains
/// holding `filter`, and the test is reached through `AND` operands and
/// through `OR` arms as [`disjunction_tests`] reads them.
fn tests<DB: DatabaseLike>(
    rows: &dyn Rows<DB>,
    filter: &Expr,
    indexable: bool,
    chain: &[&Expr],
    found: &mut Vec<Tested>,
) -> Result<(), LookupError> {
    match unnest(filter) {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            tests(rows, left, indexable, chain, found)?;
            tests(rows, right, indexable, chain, found)
        }
        disjunction @ Expr::BinaryOp {
            op: BinaryOperator::Or,
            ..
        } => {
            let arms: Vec<Arm<'_>> = disjuncts(disjunction)
                .into_iter()
                .map(|arm| Arm::new(arm, true))
                .collect();
            disjunction_tests(rows, &arms, indexable, chain, found)
        }
        operand => {
            let mut visitor = Tests {
                rows,
                operand,
                indexable,
                chain,
                depth: 0,
                found: Vec::new(),
            };
            walk(operand, &mut visitor)
                .break_value()
                .map_or(Ok(()), Err)?;
            found.append(&mut visitor.found);
            Ok(())
        }
    }
}

/// Whether two conditions are the same expression, parentheses aside.
fn same(left: &Expr, right: &Expr) -> bool {
    unnest(left) == unnest(right)
}

/// One operand of an `OR`, split into its `AND` chain.
struct Arm<'e> {
    conditions: Vec<&'e Expr>,
    /// Whether the array tests of this arm are wanted.
    own: bool,
}

impl<'e> Arm<'e> {
    fn new(arm: &'e Expr, own: bool) -> Self {
        Self {
            conditions: conjuncts(arm),
            own,
        }
    }
}

/// The array tests of the `own` arms of one `OR`. PostgreSQL first moves a
/// condition every arm holds out of the `OR` into the enclosing `AND` chain,
/// and drops the `OR` when an arm holds nothing else, as
/// `process_duplicate_ors` in `prepqual.c` does. A `BitmapOr` serves what
/// remains only when an index serves every condition of every arm, and
/// otherwise leaves the whole `OR` in the scan filter. `arms` open with one
/// of the filter's own, whose copy of each common condition is judged.
///
/// Each arm is judged among the conditions of `chain`, those of the `AND`
/// chains enclosing the `OR`, and its own, as `build_paths_for_OR` in
/// `indxpath.c` adds the enclosing conditions to the index conditions of an
/// index an arm matches. The common conditions join `chain`.
fn disjunction_tests<DB: DatabaseLike>(
    rows: &dyn Rows<DB>,
    arms: &[Arm<'_>],
    indexable: bool,
    chain: &[&Expr],
    found: &mut Vec<Tested>,
) -> Result<(), LookupError> {
    let common = |condition: &Expr| {
        arms.iter()
            .all(|arm| arm.conditions.iter().any(|other| same(other, condition)))
    };
    let shared: Vec<&Expr> = arms
        .iter()
        .take(1)
        .flat_map(|arm| arm.conditions.iter().copied())
        .filter(|condition| common(condition))
        .collect();
    if !shared.is_empty() {
        let enclosing: Vec<&Expr> = chain.iter().chain(&shared).copied().collect();
        for condition in &shared {
            tests(rows, condition, indexable, &enclosing, found)?;
        }
    }
    let remaining: Vec<Vec<&Expr>> = arms
        .iter()
        .map(|arm| {
            let conditions = arm.conditions.iter().copied();
            conditions.filter(|condition| !common(condition)).collect()
        })
        .collect();
    if remaining.iter().any(Vec::is_empty) {
        return Ok(());
    }
    let chains: Vec<Vec<&Expr>> = arms
        .iter()
        .map(|arm| chain.iter().chain(&arm.conditions).copied().collect())
        .collect();
    let mut served = indexable;
    for (conditions, chain) in remaining.iter().zip(&chains) {
        for condition in conditions {
            served = served && servable(rows, condition, chain)?;
        }
    }
    for ((arm, conditions), chain) in arms.iter().zip(&remaining).zip(&chains) {
        if arm.own {
            for condition in conditions {
                tests(rows, condition, served, chain, found)?;
            }
        }
    }
    Ok(())
}

/// The array tests no index serves in the `WHERE` of `select` and in the
/// `ON` conditions of its inner joins, which filter the same rows.
fn select_findings<DB: DatabaseLike>(
    database: &DB,
    query: &Query,
    select: &Select,
    found: &mut Vec<Finding>,
) -> Result<(), LookupError> {
    let own = ColumnScope::from_query(query, database, IdentifierCase::Folded)?;
    own.scope_for_select(select).map_or(Ok(()), |scope| {
        let rows = SelectRows { database, scope };
        let joins = select.from.iter().flat_map(|from| &from.joins);
        let conditions = joins.filter_map(|join| match &join.join_operator {
            JoinOperator::Join(JoinConstraint::On(condition))
            | JoinOperator::Inner(JoinConstraint::On(condition)) => Some(condition),
            _ => None,
        });
        let filters: Vec<&Expr> = select.selection.iter().chain(conditions).collect();
        let chain: Vec<&Expr> = filters
            .iter()
            .flat_map(|filter| conjuncts(filter))
            .collect();
        let mut tested = Vec::new();
        for filter in filters {
            tests(&rows, filter, true, &chain, &mut tested)?;
        }
        found.extend(
            tested
                .into_iter()
                .filter_map(|tested| (!tested.served).then_some(tested.finding)),
        );
        Ok(())
    })
}

/// The array tests no index serves in the `SELECT`s of `query`.
fn query_findings<DB: DatabaseLike>(
    database: &DB,
    query: &Query,
) -> Result<Vec<Finding>, LookupError> {
    let mut found = Vec::new();
    check_query_selects(database, query, |_, _, query, select| {
        select_findings(database, query, select, &mut found)
    })?;
    Ok(found)
}

/// The array tests no index serves in the `SELECT`s of `statement`.
fn statement_findings<DB: DatabaseLike>(
    database: &DB,
    statement: &Statement,
) -> Result<Vec<Finding>, LookupError> {
    let mut found = Vec::new();
    check_scoped_selects(database, statement, |_, _, query, select| {
        select_findings(database, query, select, &mut found)
    })?;
    Ok(found)
}

/// The array tests no index serves in the subqueries an expression holds.
struct Sublinks<'db, DB: DatabaseLike> {
    database: &'db DB,
    depth: usize,
    found: Vec<Finding>,
}

impl<DB: DatabaseLike> Visitor for Sublinks<'_, DB> {
    type Break = LookupError;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<LookupError> {
        self.depth += 1;
        if self.depth > 1 {
            return ControlFlow::Continue(());
        }
        match query_findings(self.database, query) {
            Ok(found) => {
                self.found.extend(found);
                ControlFlow::Continue(())
            }
            Err(error) => ControlFlow::Break(error),
        }
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }
}

/// The array tests no index serves in the subqueries `expression` holds.
fn sublink_findings<DB: DatabaseLike>(
    database: &DB,
    expression: &Expr,
) -> Result<Vec<Finding>, LookupError> {
    let mut sublinks = Sublinks {
        database,
        depth: 0,
        found: Vec::new(),
    };
    walk(expression, &mut sublinks)
        .break_value()
        .map_or(Ok(()), Err)?;
    Ok(sublinks.found)
}

/// Why a policy test is reported.
enum PolicyCost {
    /// No index serves it where it filters rows.
    Scan,
    /// It checks each new row, in a `WITH CHECK` clause.
    Check,
    /// It checks each new row, in a `USING` clause standing in for a missing
    /// `WITH CHECK`, while an index serves it where it filters rows.
    ReusedCheck,
}

/// The other permissive policies PostgreSQL combines with `policy` by `OR`,
/// one list for each command `policy` filters rows for and each caller it
/// reaches, without repeats. A restrictive policy is combined by `AND`.
fn disjunctions<'p, DB: DatabaseLike>(
    database: &DB,
    policies: &[&'p DB::Policy],
    policy: &DB::Policy,
    callers: &[Option<String>],
) -> Vec<Vec<&'p DB::Policy>> {
    let mut combined: Vec<Vec<&DB::Policy>> = Vec::new();
    if policy.policy_type() == CreatePolicyType::Permissive {
        for command in [Command::Select, Command::Update, Command::Delete] {
            if !command.covered_by(policy.command()) {
                continue;
            }
            for caller in callers {
                if !reaches(database, policy, caller.as_deref()) {
                    continue;
                }
                let others: Vec<&DB::Policy> = policies
                    .iter()
                    .copied()
                    .filter(|other| {
                        !std::ptr::eq(*other, policy)
                            && other.policy_type() == CreatePolicyType::Permissive
                            && command.covered_by(other.command())
                            && reaches(database, *other, caller.as_deref())
                    })
                    .collect();
                let repeat = combined.iter().any(|seen| {
                    seen.len() == others.len()
                        && seen.iter().zip(&others).all(|(a, b)| std::ptr::eq(*a, *b))
                });
                if !repeat {
                    combined.push(others);
                }
            }
        }
    }
    if combined.is_empty() {
        combined.push(Vec::new());
    }
    combined
}

/// Each array test of a policy clause outside its subqueries the rule
/// reports, with why. A `USING` test is served when an index serves it in
/// every `OR` PostgreSQL forms with the `USING` clauses of the permissive
/// policies it combines `policy` with.
fn policy_findings<DB: DatabaseLike>(
    row: &PolicyRow<'_, DB>,
    policies: &[&DB::Policy],
    policy: &DB::Policy,
    clause: PolicyClause,
    expression: &Expr,
    callers: &[Option<String>],
) -> Result<Vec<(Finding, PolicyCost)>, LookupError> {
    let database = row.database;
    let mut tested = Vec::new();
    if !matches!(clause, PolicyClause::Using) {
        tests(row, expression, false, &[], &mut tested)?;
        return Ok(tested
            .into_iter()
            .map(|tested| (tested.finding, PolicyCost::Check))
            .collect());
    }
    for others in disjunctions(database, policies, policy, callers) {
        let mut clauses = Vec::new();
        for other in others {
            clauses.extend(other.using_clause(database)?);
        }
        let own = disjuncts(expression)
            .into_iter()
            .map(|arm| Arm::new(arm, true));
        let combined = clauses
            .iter()
            .flat_map(|clause| disjuncts(clause.expression()))
            .map(|arm| Arm::new(arm, false));
        let arms: Vec<Arm<'_>> = own.chain(combined).collect();
        disjunction_tests(row, &arms, true, &[], &mut tested)?;
    }
    let mut merged: Vec<Tested> = Vec::new();
    for test in tested {
        match merged.iter_mut().find(|seen| seen.site == test.site) {
            Some(seen) => seen.served &= test.served,
            None => merged.push(test),
        }
    }
    let reused = policy.check_clause(database)?.is_none()
        && matches!(
            policy.command(),
            CreatePolicyCommand::All | CreatePolicyCommand::Update
        );
    Ok(merged
        .into_iter()
        .filter_map(|tested| {
            if tested.served {
                reused.then_some((tested.finding, PolicyCost::ReusedCheck))
            } else {
                Some((tested.finding, PolicyCost::Scan))
            }
        })
        .collect())
}

/// Struct defining a rule that reports a test of a value against an
/// `ARRAY(SELECT ...)` sublink where no index can serve it, which PostgreSQL
/// answers by comparing the value with every element of the array.
///
/// The array of an uncorrelated subquery is a parameter PostgreSQL computes
/// once, and PostgreSQL hashes the elements of `= ANY` only for a constant
/// array, so each row costs time proportional to the size of the set. The
/// same test written as `x IN (SELECT * FROM f())` is a hashed subplan, one
/// lookup per row, and keeps the rows the array test keeps, `NULL` elements
/// and the empty set included. Measured on PostgreSQL 17.11 and 18.7 over
/// 100,000 rows and a set of 1,000 ids, the array test took 290 to 311 ms and
/// the `IN` test 13 to 15 ms.
///
/// Where an index serves the test, the array form is the faster one, so a
/// test is left alone when PostgreSQL can make it an index condition: the
/// tested value is a column, or an expression an expression index leads
/// with, that an index without a predicate, a unique constraint or the
/// primary key leads with, and the test stands in the top-level `AND` chain
/// of a filter or in an `OR` there whose arms an index serves whole, every
/// condition of every arm. A column also counts when the index lists it
/// right after columns of the same row that the `AND` chain holding the
/// test, or one enclosing it, tests the way an index serves, as PostgreSQL
/// then makes both tests index conditions. A condition every arm of an `OR`
/// holds counts as one of the enclosing `AND` chain, since PostgreSQL
/// factors it out before planning. The permissive policies PostgreSQL
/// combines by `OR` for one command and one calling role count as such arms.
/// A `WITH CHECK` clause tests each new row as an expression and is never
/// served, and neither is a `USING` clause PostgreSQL reuses as the check of
/// new rows for want of a `WITH CHECK`, which a `WITH CHECK` in the `IN`
/// form fixes while the filter keeps its index.
///
/// The rule reads policies, the `WHERE` of views, materialized views, SQL
/// and PL/pgSQL function bodies, of the subqueries they hold, and, as a
/// query rule, of statements, together with the `ON` conditions of inner
/// joins. It leaves out tests of a type whose equality PostgreSQL cannot
/// hash and tests whose subquery reads a column from outside it, and does not
/// run on SQLite, which has no arrays.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = LinearArrayMembership::default().into();
/// let schema = "CREATE TABLE t (id INT PRIMARY KEY, tag TEXT);
///     CREATE FUNCTION tags() RETURNS SETOF TEXT LANGUAGE sql STABLE AS $$ SELECT 'a' $$;";
/// let array = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "{schema} CREATE VIEW v AS SELECT id FROM t WHERE tag = ANY (ARRAY(SELECT tags()));"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&array).is_err());
/// let hashed = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "{schema} CREATE VIEW v AS SELECT id FROM t WHERE tag IN (SELECT * FROM tags());"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&hashed).is_ok());
/// ```
pub struct LinearArrayMembership<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for LinearArrayMembership<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<LinearArrayMembership<DB>> for GenericConstrainer<DB> {
    fn from(rule: LinearArrayMembership<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(LinearArrayMembership::default()));
        constrainer
    }
}

impl<DB> Rule for LinearArrayMembership<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(LinearArrayMembership),
            group: LintGroup::Perf,
            rationale: "PostgreSQL compares each row with every element of an ARRAY(SELECT ...) that no index serves, while it looks the row up in a hash table for the same test written as IN (SELECT ...).",
            source: Some(
                "https://github.com/postgres/postgres/blob/REL_18_STABLE/src/backend/optimizer/util/clauses.c",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE t (id INT PRIMARY KEY, tag TEXT);\n\
CREATE FUNCTION tags() RETURNS SETOF TEXT LANGUAGE sql STABLE AS $$ SELECT 'a' $$;\n\
CREATE VIEW v AS SELECT id FROM t WHERE tag = ANY (ARRAY(SELECT tags()));",
                good: "CREATE TABLE t (id INT PRIMARY KEY, tag TEXT);\n\
CREATE FUNCTION tags() RETURNS SETOF TEXT LANGUAGE sql STABLE AS $$ SELECT 'a' $$;\n\
CREATE VIEW v AS SELECT id FROM t WHERE tag IN (SELECT * FROM tags());",
            },
        };
        &METADATA
    }
}

/// The resolution for a test reported where it scans.
fn rewritten(finding: &Finding) -> String {
    format!("Write the test as `{}`, {HASHED}.", finding.rewrite)
}

impl<DB: DatabaseLike> SchemaRule for LinearArrayMembership<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for table in database.tables() {
            let policies: Vec<&DB::Policy> = table.policies(database)?.collect();
            let callers = policy_callers(database, policies.iter().copied());
            let row = PolicyRow::new(database, table);
            for policy in &policies {
                for (clause, expression) in walked_clauses(database, policy)? {
                    let Some(expression) = expression else {
                        continue;
                    };
                    let top =
                        policy_findings(&row, &policies, policy, clause, expression, &callers)?;
                    let nested = sublink_findings(database, expression)?
                        .into_iter()
                        .map(|finding| (finding, PolicyCost::Scan));
                    for (finding, cost) in top.into_iter().chain(nested) {
                        let (why, resolution) = match cost {
                            PolicyCost::Scan => (SCAN, rewritten(&finding)),
                            PolicyCost::Check => (CHECK, rewritten(&finding)),
                            PolicyCost::ReusedCheck => (
                                REUSED_CHECK,
                                format!(
                                    "Add a WITH CHECK clause that repeats USING with the test written as `{}`, {HASHED}, and keep the array test in USING, where an index serves it.",
                                    finding.rewrite
                                ),
                            ),
                        };
                        let message = format!(
                            "Policy '{}' on '{}' tests `{}` in its {clause} clause, {why}.",
                            policy.name(),
                            table.table_name(),
                            finding.test
                        );
                        reporter.policies(
                            vec![PolicySite {
                                table: Box::new(table.clone()),
                                policy: Box::new((*policy).clone()),
                                clause,
                                expression: finding.test,
                            }],
                            message,
                            resolution,
                        )?;
                    }
                }
            }
        }
        for view in database.views() {
            for finding in query_findings(database, view.definition())? {
                reporter.view(
                    view,
                    format!(
                        "View '{}' tests `{}`, {SCAN}.",
                        view.view_name(),
                        finding.test
                    ),
                    rewritten(&finding),
                )?;
            }
        }
        for view in database.materialized_views() {
            for finding in query_findings(database, view.definition())? {
                reporter.materialized_view(
                    view,
                    format!(
                        "Materialized view '{}' tests `{}`, {SCAN}.",
                        view.view_name(),
                        finding.test
                    ),
                    rewritten(&finding),
                )?;
            }
        }
        let functions = database
            .functions()
            .filter(|function| !is_builtin(database, function));
        for function in functions {
            let mut found = Vec::new();
            for statement in body_statements(function) {
                found.extend(statement_findings(database, &statement)?);
            }
            if let Ok(Some(body)) = function.body_expression(database) {
                found.extend(sublink_findings(database, body.as_ref())?);
            }
            for finding in found {
                reporter.function(
                    function,
                    format!(
                        "Function '{}' tests `{}`, {SCAN}.",
                        signature(function, database),
                        finding.test
                    ),
                    rewritten(&finding),
                )?;
            }
        }
        Ok(())
    }
}

impl<DB: DatabaseLike> QueryRule for LinearArrayMembership<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for finding in statement_findings(database, statement)? {
            let message = format!("The statement tests `{}`, {SCAN}.", finding.test);
            let resolution = rewritten(&finding);
            reporter.statement(statement, finding.test, message, resolution)?;
        }
        Ok(())
    }
}

//! Facts about triggers and the functions they run, shared by the trigger
//! rules.

use sqlparser_expr_eval::predicate::is_column_reference;
use std::{borrow::Cow, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    structs::TriggerEnablement,
    traits::{DatabaseLike, FunctionLike, TableLike, TriggerLike, ViewLike},
    utils::identifier_resolution::normalize_identifier,
    utils::walk::walk_mut,
};
use sqlparser::{
    ast::{
        BinaryOperator, Delete, Expr, FromTable, Ident, InTarget, Insert, Merge, ObjectName,
        ObjectNamePart, Query, SelectItem, Statement, TableFactor, TableObject, TableWithJoins,
        TriggerEvent, TriggerObject, TriggerObjectKind, TriggerPeriod, UnaryOperator, Update,
        VisitorMut,
    },
    keywords::Keyword,
    tokenizer::Token,
};
use sqlparser_plpgsql::embedded::{
    AliasTarget, Block, Branch, DeclarationKind, Loop, LoopControl, Node, NodeKind, Target,
};

use crate::rules::{
    cte_support::stored_table,
    function_reach_support::Sought,
    literal_support::text_literal,
    plpgsql_flow_support::{FlowVisitor, Untracked, plpgsql_block, walk_block},
};
use crate::{error::Interruption, traits::Reporter};

/// A table or view with the triggers on it.
pub(crate) struct TriggeredRelation<'db, DB: DatabaseLike> {
    host: Host<'db, DB>,
    pub(crate) name: &'db str,
    pub(crate) triggers: Vec<&'db DB::Trigger>,
}

/// The kind of relation PostgreSQL and SQLite let a trigger fire on.
enum Host<'db, DB: DatabaseLike> {
    Table(&'db DB::Table),
    View(&'db DB::View),
}

impl<DB: DatabaseLike> TriggeredRelation<'_, DB> {
    /// Reports a violation on the table or view the triggers are on.
    pub(crate) fn report(
        &self,
        reporter: &mut Reporter<'_, DB>,
        message: String,
        resolution: String,
    ) -> Result<(), Interruption> {
        match self.host {
            Host::Table(table) => reporter.table(table, message, resolution),
            Host::View(view) => reporter.view(view, message, resolution),
        }
    }
}

/// Every table and view of `database`, with the triggers on it.
pub(crate) fn triggered_relations<DB: DatabaseLike>(
    database: &DB,
) -> Result<Vec<TriggeredRelation<'_, DB>>, LookupError> {
    let mut relations = Vec::new();
    for table in database.tables() {
        relations.push(TriggeredRelation {
            host: Host::Table(table),
            name: table.table_name(),
            triggers: table.triggers(database)?.collect(),
        });
    }
    for view in database.views() {
        relations.push(TriggeredRelation {
            host: Host::View(view),
            name: view.view_name(),
            triggers: view.triggers(database).collect(),
        });
    }
    Ok(relations)
}

/// The name PostgreSQL stores for `ident`.
pub(crate) fn stored(ident: &Ident) -> Cow<'_, str> {
    normalize_identifier(&ident.value, ident.quote_style.is_some())
}

/// The stored name of each part of `name`, which the PL/pgSQL parser builds
/// from identifiers alone.
pub(crate) fn stored_parts(name: &ObjectName) -> Vec<Cow<'_, str>> {
    name.0
        .iter()
        .filter_map(ObjectNamePart::as_ident)
        .map(stored)
        .collect()
}

/// The stored name of the last part of `name`.
pub(crate) fn last_name(name: &ObjectName) -> Option<String> {
    name.0
        .last()
        .and_then(ObjectNamePart::as_ident)
        .map(|ident| stored(ident).into_owned())
}

/// Whether the expression, under parentheses, names `record` alone.
pub(crate) fn names_record(expression: &Expr, record: &str) -> bool {
    match expression {
        Expr::Nested(inner) => names_record(inner, record),
        Expr::Identifier(ident) => stored(ident) == record,
        _ => false,
    }
}

/// The stored name of the field of `NEW` the expression, under parentheses,
/// names.
pub(crate) fn new_field(expression: &Expr) -> Option<Cow<'_, str>> {
    record_field(expression, "new")
}

/// The stored name of the field of the trigger row `record`, `new` or `old`,
/// the expression, under parentheses, names.
pub(crate) fn record_field<'e>(expression: &'e Expr, record: &str) -> Option<Cow<'e, str>> {
    match expression {
        Expr::Nested(inner) => record_field(inner, record),
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [named, field] if stored(named) == record => Some(stored(field)),
            _ => None,
        },
        _ => None,
    }
}

/// Whether `expression`, under parentheses, is `NEW.column`.
pub(crate) fn names_new_field(expression: &Expr, column: &str) -> bool {
    new_field(expression).is_some_and(|field| field == column)
}

/// `value` with each field of `NEW` that `admits` accepts written as the
/// column of its stored name, or `None` when it reads another column or
/// field, a variable or a query.
pub(crate) fn new_fields_as_columns(value: &Expr, admits: impl Fn(&str) -> bool) -> Option<Expr> {
    rewritten_new_fields(value, admits, None)
}

/// `value` with each field of `NEW` that `admits` accepts written as the
/// column of its stored name, qualified inside a query by `table`, the
/// stored name of the trigger's table, or `None` when it reads another
/// column or field or a variable outside its queries. Every other reference
/// inside a query stays as written, for the caller to bind.
pub(crate) fn new_fields_as_query_columns(
    value: &Expr,
    admits: impl Fn(&str) -> bool,
    table: &str,
) -> Option<Expr> {
    rewritten_new_fields(value, admits, Some(table))
}

/// The column of the stored name `field` of the table whose stored name is
/// `table`, as a reference inside a query of a check on that table.
pub(crate) fn table_column(table: &str, field: &str) -> Expr {
    Expr::CompoundIdentifier(vec![Ident::with_quote('"', table), Ident::new(field)])
}

/// `value` with `NEW`'s fields that `admits` accepts written bare, inside
/// queries qualified by `table`, or `None` when it reads another reference
/// outside queries or a query without `table`.
fn rewritten_new_fields(
    value: &Expr,
    admits: impl Fn(&str) -> bool,
    table: Option<&str>,
) -> Option<Expr> {
    /// Rewrites `NEW`'s admitted fields, breaking on any other reference
    /// outside queries or on a query it may not enter.
    struct Fields<'t, F> {
        admits: F,
        table: Option<&'t str>,
        depth: usize,
    }

    impl<F: Fn(&str) -> bool> VisitorMut for Fields<'_, F> {
        type Break = ();

        fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            if self.table.is_none() {
                return ControlFlow::Break(());
            }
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
            match (
                new_field(expression).filter(|field| (self.admits)(field)),
                self.table,
            ) {
                (Some(field), Some(table)) if self.depth > 0 => {
                    *expression = table_column(table, &field);
                }
                (Some(field), _) => *expression = Expr::Identifier(Ident::new(field)),
                (None, _) if self.depth == 0 => return ControlFlow::Break(()),
                (None, _) => {}
            }
            ControlFlow::Continue(())
        }
    }

    let mut rewritten = value.clone();
    walk_mut(
        &mut rewritten,
        &mut Fields {
            admits,
            table,
            depth: 0,
        },
    )
    .is_continue()
    .then_some(rewritten)
}

/// What a write to a PL/pgSQL target does to `NEW.column`.
pub(crate) enum Written {
    /// It leaves the column alone.
    Elsewhere,
    /// It assigns the column itself.
    Column,
    /// It writes the column in a way the analysis does not follow.
    Unfollowed,
}

/// What writing `target` does to `NEW.column`.
pub(crate) fn new_field_write(target: &Target, column: &str) -> Written {
    let parts = stored_parts(&target.name);
    match parts.as_slice() {
        [record, named] if record == "new" && named == column => {
            if target.indirection.is_empty() {
                Written::Column
            } else {
                Written::Unfollowed
            }
        }
        [record] if record == "new" => Written::Unfollowed,
        [record, named, ..] if record == "new" && named == column => Written::Unfollowed,
        parts if parts.iter().skip(1).any(|part| part == "new") => Written::Unfollowed,
        _ => Written::Elsewhere,
    }
}

/// Whether `block` declares a variable or an alias that hides the trigger's
/// `NEW` row.
pub(crate) fn shadows_new(block: &Block) -> bool {
    shadows_record(block, "new")
}

/// Whether `block` declares a variable or an alias that hides the trigger
/// variable `variable`, such as `new`, `old` or `tg_when`.
pub(crate) fn shadows_record(block: &Block, variable: &str) -> bool {
    block.declarations.iter().any(|declaration| {
        declaration.name == variable
            || matches!(&declaration.kind, DeclarationKind::Alias(AliasTarget::Name(name))
                if stored_parts(name).iter().any(|part| part == variable))
    })
}

/// Whether a loop assigns the trigger variable `variable`, or a part of it,
/// on each iteration.
pub(crate) fn loop_writes(repeated: &Loop, variable: &str) -> bool {
    match &repeated.control {
        LoopControl::Range {
            variable: named, ..
        }
        | LoopControl::Cursor {
            variable: named, ..
        } => named == variable,
        LoopControl::Query { targets, .. }
        | LoopControl::Dynamic { targets, .. }
        | LoopControl::Array { targets, .. } => {
            targets.iter().any(|target| names_row(target, variable))
        }
        LoopControl::Unconditional | LoopControl::While(_) => false,
    }
}

/// Whether a part of `target`'s name is the trigger variable `variable`.
pub(crate) fn names_row(target: &Target, variable: &str) -> bool {
    stored_parts(&target.name)
        .iter()
        .any(|part| part == variable)
}

/// The targets a step assigns.
pub(crate) fn written_targets(node: &Node) -> Vec<&Target> {
    match &node.kind {
        NodeKind::Assignment(assignment) => vec![&assignment.target],
        NodeKind::Statement {
            into: Some(into), ..
        }
        | NodeKind::Dynamic {
            into: Some(into), ..
        } => into.targets.iter().collect(),
        NodeKind::Fetch(fetch) => fetch.targets.iter().collect(),
        NodeKind::Diagnostics(diagnostics) => {
            diagnostics.items.iter().map(|item| &item.target).collect()
        }
        _ => Vec::new(),
    }
}

/// The PL/pgSQL body of `function` as `trigger` runs it, without the `IF`
/// and searched `CASE` branches the trigger's timing rules out and those
/// after a branch it makes hold. A condition is decided only when it
/// compares `TG_WHEN` alone with text literals, under `NOT`, `AND` and `OR`,
/// and the body never declares or assigns `TG_WHEN`.
pub(crate) fn trigger_block<F: FunctionLike, T: TriggerLike>(
    function: &F,
    trigger: &T,
) -> Option<Block> {
    let mut block = plpgsql_block(function)?;
    if let Some(timing) = trigger.timing()
        && !rebinds(&block, "tg_when")
    {
        let timing = timing.to_string();
        let decides = |condition: &Query| {
            evaluated(condition).and_then(|condition| timing_decides(condition, &timing))
        };
        prune(&mut block.statements, &decides);
        for handler in &mut block.handlers {
            prune(&mut handler.statements, &decides);
        }
    }
    Some(block)
}

/// Whether `block` declares the trigger variable `variable` or assigns it.
fn rebinds(block: &Block, variable: &str) -> bool {
    let mut rebinds = Rebinds {
        variable,
        found: false,
    };
    walk_block(&mut rebinds, block, Untracked);
    rebinds.found
}

/// Finds a declaration or an assignment of the trigger variable `variable`.
struct Rebinds<'v> {
    variable: &'v str,
    found: bool,
}

impl FlowVisitor for Rebinds<'_> {
    type State = Untracked;

    fn enter(&mut self, block: &Block, _state: &mut Untracked) {
        self.found |= shadows_record(block, self.variable);
    }

    fn repeat(&mut self, repeated: &Loop, _state: &mut Untracked) {
        self.found |= loop_writes(repeated, self.variable);
    }

    fn step(&mut self, node: &Node, _state: &mut Untracked) {
        self.found |= written_targets(node)
            .iter()
            .any(|target| names_row(target, self.variable));
    }
}

/// Whether `condition` holds while `TG_WHEN` is `timing`, `None` unless it
/// compares `TG_WHEN` alone with text literals, under parentheses, `NOT`,
/// `AND` and `OR`.
fn timing_decides(condition: &Expr, timing: &str) -> Option<bool> {
    match condition {
        Expr::Nested(inner) => timing_decides(inner, timing),
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => timing_decides(expr, timing).map(|holds| !holds),
        Expr::BinaryOp {
            left,
            op: op @ (BinaryOperator::And | BinaryOperator::Or),
            right,
        } => {
            let (left, right) = (
                timing_decides(left, timing)?,
                timing_decides(right, timing)?,
            );
            Some(if *op == BinaryOperator::And {
                left && right
            } else {
                left || right
            })
        }
        Expr::BinaryOp {
            left,
            op: op @ (BinaryOperator::Eq | BinaryOperator::NotEq),
            right,
        } => {
            let text = if names_record(left, "tg_when") {
                text_literal(right)
            } else if names_record(right, "tg_when") {
                text_literal(left)
            } else {
                None
            }?;
            Some((text == timing) == (*op == BinaryOperator::Eq))
        }
        Expr::In {
            expr,
            target: InTarget::List(list),
            negated,
            ..
        } if names_record(expr, "tg_when") => {
            let mut listed = false;
            for item in list {
                listed |= text_literal(item)? == timing;
            }
            Some(listed != *negated)
        }
        _ => None,
    }
}

/// Removes from `nodes`, at every depth, the `IF` and searched `CASE`
/// branches `decides` rules out and those after a branch it makes hold,
/// putting in place of an `IF` or a `CASE` left without a branch the
/// statements it then runs.
fn prune(nodes: &mut Vec<Node>, decides: &impl Fn(&Query) -> Option<bool>) {
    for mut node in std::mem::take(nodes) {
        match &mut node.kind {
            NodeKind::Block(block) => {
                prune(&mut block.statements, decides);
                for handler in &mut block.handlers {
                    prune(&mut handler.statements, decides);
                }
            }
            NodeKind::Loop(repeated) => prune(&mut repeated.statements, decides),
            NodeKind::If(conditional) => {
                if let Some(taken) = prune_branches(&mut conditional.branches, decides) {
                    conditional.otherwise = taken;
                } else {
                    prune(&mut conditional.otherwise, decides);
                }
                if conditional.branches.is_empty() {
                    nodes.append(&mut conditional.otherwise);
                    continue;
                }
            }
            NodeKind::Case(case) if case.subject.is_none() => {
                if let Some(taken) = prune_branches(&mut case.branches, decides) {
                    case.otherwise = Some(taken);
                } else if let Some(otherwise) = &mut case.otherwise {
                    prune(otherwise, decides);
                }
                if case.branches.is_empty()
                    && let Some(mut otherwise) = case.otherwise.take()
                {
                    nodes.append(&mut otherwise);
                    continue;
                }
            }
            NodeKind::Case(case) => {
                for branch in &mut case.branches {
                    prune(&mut branch.statements, decides);
                }
                if let Some(otherwise) = &mut case.otherwise {
                    prune(otherwise, decides);
                }
            }
            _ => {}
        }
        nodes.push(node);
    }
}

/// Drops from `branches` those `decides` rules out and those after one it
/// makes hold, answering the statements of that one.
fn prune_branches(
    branches: &mut Vec<Branch>,
    decides: &impl Fn(&Query) -> Option<bool>,
) -> Option<Vec<Node>> {
    for mut branch in std::mem::take(branches) {
        match decides(&branch.condition) {
            Some(false) => {}
            Some(true) => {
                prune(&mut branch.statements, decides);
                return Some(branch.statements);
            }
            None => {
                prune(&mut branch.statements, decides);
                branches.push(branch);
            }
        }
    }
    None
}

/// The trigger row an identifier names, `Some(true)` for `NEW` and
/// `Some(false)` for `OLD`, a quoted name matching only in lower case.
pub(crate) fn row(ident: &Ident) -> Option<bool> {
    let names = |row: &str| {
        if ident.quote_style.is_some() {
            ident.value == row
        } else {
            ident.value.eq_ignore_ascii_case(row)
        }
    };
    if names("new") {
        Some(true)
    } else if names("old") {
        Some(false)
    } else {
        None
    }
}

/// Whether `trigger` fires on `UPDATE`.
pub(crate) fn fires_on_update<T: TriggerLike>(trigger: &T) -> bool {
    trigger
        .events()
        .iter()
        .any(|event| matches!(event, TriggerEvent::Update(_)))
}

/// Whether `trigger` fires once per row at `timing`.
pub(crate) fn row_trigger<T: TriggerLike>(trigger: &T, timing: TriggerPeriod) -> bool {
    trigger.timing() == Some(timing)
        && matches!(
            trigger.orientation(),
            Some(
                TriggerObjectKind::ForEach(TriggerObject::Row)
                    | TriggerObjectKind::For(TriggerObject::Row)
            )
        )
}

/// Whether `trigger` fires on `INSERT`.
pub(crate) fn fires_on_insert<T: TriggerLike>(trigger: &T) -> bool {
    trigger
        .events()
        .iter()
        .any(|event| matches!(event, TriggerEvent::Insert))
}

/// The expression a PL/pgSQL expression evaluates, read as the `SELECT` of
/// one expression PostgreSQL runs it as.
pub(crate) fn evaluated(query: &Query) -> Option<&Expr> {
    let select = query.body.as_select()?;
    match select.projection.as_slice() {
        [SelectItem::UnnamedExpr(expression)] if select.from.is_empty() => Some(expression),
        _ => None,
    }
}

/// Every trigger, with the function it runs.
pub(crate) fn triggers_with_functions<DB: DatabaseLike>(
    database: &DB,
) -> impl Iterator<Item = (&DB::Function, &DB::Trigger)> {
    database.functions().flat_map(move |function| {
        function
            .triggers(database)
            .map(move |trigger| (function, trigger))
    })
}

/// Whether `trigger` fires in the sessions client roles write in.
pub(crate) fn fires_for_clients<DB: DatabaseLike>(
    database: &DB,
    trigger: &DB::Trigger,
) -> Result<bool, LookupError> {
    Ok(matches!(
        trigger.enablement(database)?,
        TriggerEnablement::Origin | TriggerEnablement::Always
    ))
}

/// Whether a table that a statement's `INSERT`, `UPDATE`, `DELETE` or
/// `MERGE` names passes `test`.
fn writes_table_where(statement: &Statement, mut test: impl FnMut(&ObjectName) -> bool) -> bool {
    match statement {
        Statement::Insert(Insert {
            table: TableObject::TableName(name),
            ..
        })
        | Statement::Update(Update {
            table:
                TableWithJoins {
                    relation: TableFactor::Table { name, .. },
                    ..
                },
            ..
        })
        | Statement::Merge(Merge {
            table: TableFactor::Table { name, .. },
            ..
        }) => test(name),
        Statement::Delete(Delete {
            from: FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables),
            ..
        }) => tables
            .iter()
            .any(|table| matches!(&table.relation, TableFactor::Table { name, .. } if test(name))),
        _ => false,
    }
}

/// Whether the body tokens starting at `at` write a table, holding `INSERT
/// INTO`, `DELETE FROM`, `MERGE INTO` or an `UPDATE` that is no row lock or
/// conflict action.
fn writes_at(tokens: &[&Token], at: usize) -> Option<bool> {
    let Some(Token::Word(word)) = tokens.get(at) else {
        return None;
    };
    let next = |keyword: Keyword| matches!(tokens.get(at + 1), Some(Token::Word(next)) if next.keyword == keyword);
    let writes = match word.keyword {
        Keyword::INSERT | Keyword::MERGE => next(Keyword::INTO),
        Keyword::DELETE => next(Keyword::FROM),
        Keyword::UPDATE => !matches!(
            at.checked_sub(1).map(|before| tokens[before]),
            Some(Token::Word(before)) if matches!(
                before.keyword,
                Keyword::FOR | Keyword::DO | Keyword::KEY | Keyword::ON
                    | Keyword::OR | Keyword::BEFORE | Keyword::AFTER
            )
        ),
        _ => false,
    };
    writes.then_some(true)
}

/// Writes to any table but one, directly or through the functions a body
/// calls.
pub(crate) struct WritesElsewhere<'db, DB: DatabaseLike> {
    database: &'db DB,
    table: &'db DB::Table,
}

impl<'db, DB: DatabaseLike> WritesElsewhere<'db, DB> {
    /// Looks for writes to tables other than `table`.
    pub(crate) const fn new(database: &'db DB, table: &'db DB::Table) -> Self {
        Self { database, table }
    }
}

impl<DB: DatabaseLike> Sought for WritesElsewhere<'_, DB> {
    type Found = ();

    fn expression(&self, _expression: &Expr) -> Option<()> {
        None
    }

    /// A statement writes the table its `INSERT`, `UPDATE`, `DELETE` or
    /// `MERGE` names.
    fn statement(&self, statement: &Statement) -> Option<()> {
        writes_table_where(statement, |name| {
            !matches!(
                stored_table(self.database, name, None),
                Ok(Some(table)) if table == self.table
            )
        })
        .then_some(())
    }

    /// A called body writes when it holds `INSERT INTO`, `DELETE FROM`,
    /// `MERGE INTO` or an `UPDATE` that is no row lock or conflict action.
    fn tokens(&self, tokens: &[&Token], at: usize) -> Option<bool> {
        writes_at(tokens, at)
    }

    fn call(&self) {}
}

/// Writes that may reach one table, directly or through the functions a body
/// calls. A called body is taken to write it whenever it writes any table.
pub(crate) struct WritesTable<'db, DB: DatabaseLike> {
    database: &'db DB,
    table: &'db DB::Table,
}

impl<'db, DB: DatabaseLike> WritesTable<'db, DB> {
    /// Looks for writes that may reach `table`.
    pub(crate) const fn new(database: &'db DB, table: &'db DB::Table) -> Self {
        Self { database, table }
    }
}

impl<DB: DatabaseLike> Sought for WritesTable<'_, DB> {
    type Found = ();

    fn expression(&self, _expression: &Expr) -> Option<()> {
        None
    }

    /// A statement writes the table when its `INSERT`, `UPDATE`, `DELETE` or
    /// `MERGE` names it or a name that does not resolve.
    fn statement(&self, statement: &Statement) -> Option<()> {
        writes_table_where(statement, |name| {
            !matches!(
                stored_table(self.database, name, None),
                Ok(Some(table)) if table != self.table
            )
        })
        .then_some(())
    }

    fn tokens(&self, tokens: &[&Token], at: usize) -> Option<bool> {
        writes_at(tokens, at)
    }

    fn call(&self) {}
}

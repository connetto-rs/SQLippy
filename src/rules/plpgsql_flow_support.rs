//! Walks a PL/pgSQL body in the order it can run, carrying what a rule tracks
//! along every path through branches, loops, exits and handlers.

use sql_traits::utils::walk::WalkMut;
use std::{borrow::Cow, convert::Infallible, iter, ops::ControlFlow};

use sql_traits::{
    traits::FunctionLike, utils::identifier_resolution::normalize_identifier,
    utils::walk::walk_expressions_mut,
};
use sqlparser::{
    ast::{
        Expr, Ident, Query, SelectItem, SetExpr, SetOperator, SetQuantifier, Statement, TableAlias,
        TableFactor, TableWithJoins, UnaryOperator,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use sqlparser_plpgsql::{
    embedded::{
        Assignment, Block, BoundCursor, Branch, Case, DeclarationKind, Diagnostics,
        DiagnosticsItem, DiagnosticsKind, Dynamic, Exit, ExitKind, Fetch, If, Indirection,
        IntoTargets, Loop, LoopControl, Node, NodeKind, Open, Raise, RaiseLevel, ReturnQuery,
        Target, Variable,
    },
    embedded_sql,
};

use sqlparser_expr_eval::predicate::parameter;

use crate::rules::inline_support::selected_expression;

/// The body of a PL/pgSQL function, `None` for another language or a body
/// that does not parse.
pub(crate) fn plpgsql_block<F: FunctionLike>(function: &F) -> Option<Block> {
    if function.stored_language().as_deref() != Some("plpgsql") {
        return None;
    }
    embedded_sql(function.body()?).ok()
}

/// The statements a PL/pgSQL body runs in order, each a query whose rows it
/// returns, a `DELETE`, an `UPDATE` or an `INSERT`, and the conditions of the
/// guards it passes first.
pub(crate) struct Ran {
    /// The statements the body runs, in order.
    pub(crate) statements: Vec<Statement>,
    /// The condition of each guard, under which the body raises an exception
    /// or returns before the statements run.
    pub(crate) guards: Vec<Expr>,
    /// Each argument and `USING` option value of the exceptions the guards
    /// of the block raise, among them those after its statements.
    pub(crate) raised: Vec<Expr>,
}

/// What `block` runs when it does nothing else. Its statements are guards
/// `IF condition THEN RAISE EXCEPTION ...; END IF;` or `IF condition THEN
/// RETURN; END IF;` and assignments `variable := value;` of variables
/// declared without a default, then the statements [`ran_by`] reads, the
/// function taking `inputs` input parameters. Every
/// variable but one is declared with a default or assigned once among the
/// guards and, as no later statement assigns it, reads as that value.
pub(crate) fn ran_statements(block: Block, inputs: usize) -> Option<Ran> {
    let Block {
        declarations,
        statements,
        handlers,
        ..
    } = block;
    if !handlers.is_empty() {
        return None;
    }
    let mut defaults: Vec<(String, Expr)> = Vec::new();
    let mut unset = Vec::new();
    for declaration in declarations {
        let DeclarationKind::Variable(Variable { default, .. }) = declaration.kind else {
            return None;
        };
        match default {
            Some(default) => {
                let mut value = selected_expression(&default)?.clone();
                substitute(&mut value, &defaults);
                defaults.push((declaration.name, value));
            }
            None => unset.push(declaration.name),
        }
    }
    let mut statements = statements.into_iter().peekable();
    let mut guards = Vec::new();
    let mut raised = Vec::new();
    while let Some(node) = statements.peek() {
        if let Some((mut condition, mut values)) = guard(node) {
            for expression in iter::once(&mut condition).chain(&mut values) {
                substitute(expression, &defaults);
            }
            guards.push(condition);
            raised.extend(values);
        } else if let NodeKind::Assignment(Assignment { target, value }) = &node.kind
            && let Some(position) = unset.iter().position(|name| assigns(target, name))
        {
            let mut value = selected_expression(value)?.clone();
            substitute(&mut value, &defaults);
            defaults.push((unset.remove(position), value));
        } else {
            break;
        }
        statements.next();
    }
    let target = match unset.as_slice() {
        [] => None,
        [target] => Some(target.as_str()),
        _ => return None,
    };
    let mut later = Vec::new();
    let mut statements = ran_by(statements, target, inputs, &mut later)?;
    for statement in &mut statements {
        substitute(statement, &defaults);
    }
    for expression in &mut later {
        substitute(expression, &defaults);
    }
    raised.extend(later);
    Some(Ran {
        statements,
        guards,
        raised,
    })
}

/// The statements `nodes` run in order. Each node is a `DELETE`, `UPDATE` or
/// `INSERT`, bare or as a `RETURN QUERY`, a `PERFORM` of a query, read as
/// that query, or a `SELECT ... INTO`, each maybe followed by a guard `IF
/// NOT FOUND THEN ...`, which raises or returns where a caller running the
/// same statement would too, the values its exception carries pushed onto
/// `raised`. A node may also be a `RETURN QUERY` of a query, or a `FOR`
/// loop over a query whose one statement is a `RETURN NEXT`, as
/// [`next_rows`] reads it, consecutive ones read as the `UNION ALL`
/// of them. A `FOR` loop over a query whose statements are writes runs the
/// query and then those writes, as [`row_writes`] reads them past the
/// function's `inputs`. One `SELECT ... INTO`, write
/// `RETURNING ... INTO`, or `GET DIAGNOSTICS ... = ROW_COUNT` after a write
/// and its guard assigns `target`, which the last node returns, since a
/// caller running the same write changes as many rows. A last bare `RETURN`
/// ends them, and a `RETURN` of one scalar subquery may stand alone.
fn ran_by(
    nodes: impl Iterator<Item = Node>,
    target: Option<&str>,
    inputs: usize,
    raised: &mut Vec<Expr>,
) -> Option<Vec<Statement>> {
    let mut ran: Vec<Statement> = Vec::new();
    let mut returning = None;
    let mut assigned = false;
    let mut wrote = false;
    let mut nodes = nodes.peekable();
    while let Some(node) = nodes.next() {
        let last = nodes.peek().is_none();
        if !returns_rows(&node.kind)
            && let Some(query) = returning.take()
        {
            ran.push(Statement::Query(query));
        }
        let (written, found) = match node.kind {
            NodeKind::Statement { statement, into } => {
                let written = writes(&statement);
                match into {
                    None if written => {}
                    Some(into)
                        if !assigned
                            && (written || matches!(*statement, Statement::Query(_)))
                            && names_target(&into, target) =>
                    {
                        assigned = true;
                    }
                    _ => return None,
                }
                ran.push(*statement);
                (written, true)
            }
            NodeKind::Perform { query } if matches!(*query, Statement::Query(_)) => {
                ran.push(*query);
                (false, true)
            }
            NodeKind::ReturnQuery(ReturnQuery::Query(statement)) => {
                let written = writes(&statement);
                match *statement {
                    Statement::Query(query) => returned(&mut returning, query),
                    statement => ran.push(statement),
                }
                (written, written)
            }
            NodeKind::Loop(looped) => {
                ran_loop(looped, target?, inputs, &mut ran, &mut returning, raised)?;
                (false, false)
            }
            NodeKind::Diagnostics(Diagnostics {
                stacked: false,
                items,
            }) if wrote
                && !assigned
                && matches!(items.as_slice(), [DiagnosticsItem {
                    target: counted,
                    kind: DiagnosticsKind::RowCount,
                }] if target.is_some_and(|target| assigns(counted, target))) =>
            {
                assigned = true;
                (false, false)
            }
            NodeKind::Return { value: None } if last => (false, false),
            NodeKind::Return { value: Some(value) } if last => {
                match selected_expression(&value)? {
                    Expr::Identifier(name)
                        if assigned
                            && target
                                == Some(&normalize_identifier(
                                    &name.value,
                                    name.quote_style.is_some(),
                                )) => {}
                    Expr::Subquery(query) if ran.is_empty() => {
                        ran.push(Statement::Query(query.clone()));
                    }
                    _ => return None,
                }
                (false, false)
            }
            _ => return None,
        };
        wrote = written;
        if found
            && let Some((condition, values)) = nodes.peek().and_then(guard)
            && not_found(&condition)
        {
            raised.extend(values);
            nodes.next();
        }
    }
    if let Some(query) = returning {
        ran.push(Statement::Query(query));
    }
    (!ran.is_empty()).then_some(ran)
}

/// Whether `kind` returns the rows of a query, as a `RETURN QUERY` of one or
/// a `FOR` loop of one `RETURN NEXT` does, joining those returned before.
fn returns_rows(kind: &NodeKind) -> bool {
    match kind {
        NodeKind::ReturnQuery(ReturnQuery::Query(statement)) => {
            matches!(statement.as_ref(), Statement::Query(_))
        }
        NodeKind::Loop(Loop { statements, .. }) => matches!(
            statements.as_slice(),
            [Node {
                kind: NodeKind::ReturnNext { .. },
                ..
            }]
        ),
        _ => false,
    }
}

/// Whether `statement` is a `DELETE`, an `UPDATE` or an `INSERT`.
fn writes(statement: &Statement) -> bool {
    matches!(
        statement,
        Statement::Delete(_) | Statement::Update(_) | Statement::Insert(_)
    )
}

/// Appends the rows of `query`, which a `RETURN QUERY` or a `RETURN NEXT`
/// loop returns, to those `returning` holds, as their `UNION ALL`.
fn returned(returning: &mut Option<Box<Query>>, query: Box<Query>) {
    *returning = Some(match returning.take() {
        Some(previous) => union_all(previous, query),
        None => query,
    });
}

/// Reads `looped`, a `FOR` loop over a query into the variable named
/// `record`. A loop of one `RETURN NEXT` adds the query [`next_rows`] gives
/// to the rows `returning` holds, and a loop of writes pushes onto `ran` its
/// query and then the writes [`row_writes`] reads, the function taking
/// `inputs` inputs and the values their guards raise pushed onto `raised`.
/// `None` for another loop.
fn ran_loop(
    looped: Loop,
    record: &str,
    inputs: usize,
    ran: &mut Vec<Statement>,
    returning: &mut Option<Box<Query>>,
    raised: &mut Vec<Expr>,
) -> Option<()> {
    let Loop {
        control: LoopControl::Query { targets, query },
        statements,
        ..
    } = looped
    else {
        return None;
    };
    let ([variable], Statement::Query(rows)) = (targets.as_slice(), *query) else {
        return None;
    };
    if !assigns(variable, record) {
        return None;
    }
    if let [
        Node {
            kind: NodeKind::ReturnNext { value: Some(value) },
            ..
        },
    ] = statements.as_slice()
    {
        returned(returning, next_rows(rows, variable, record, value)?);
        return Some(());
    }
    ran.push(Statement::Query(rows));
    ran.extend(row_writes(statements, record, inputs, raised)?);
    Some(())
}

/// The query whose rows a `FOR record IN rows LOOP RETURN NEXT value; END
/// LOOP` over `variable`, the variable named `record`, returns, as `SELECT
/// value FROM (rows) AS record`, or `rows` itself when `value` is the record.
fn next_rows(
    rows: Box<Query>,
    variable: &Target,
    record: &str,
    value: &Query,
) -> Option<Box<Query>> {
    let value = selected_expression(value)?;
    if let Expr::Identifier(name) = value
        && normalize_identifier(&name.value, name.quote_style.is_some()) == record
    {
        return Some(rows);
    }
    let query = rows_query(
        vec![SelectItem::UnnamedExpr(value.clone())],
        vec![TableWithJoins {
            relation: TableFactor::Derived {
                lateral: false,
                subquery: rows,
                alias: Some(TableAlias {
                    name: variable.name.0.first()?.as_ident()?.clone(),
                    columns: Vec::new(),
                    explicit: true,
                    at: None,
                }),
                sample: None,
            },
            joins: Vec::new(),
        }],
        None,
    );
    Some(Box::new(query))
}

/// `SELECT projection FROM from WHERE selection`, projecting `NULL` when
/// `projection` is empty.
pub(crate) fn rows_query(
    projection: Vec<SelectItem>,
    from: Vec<TableWithJoins>,
    selection: Option<Expr>,
) -> Query {
    let mut select = Parser::new(&PostgreSqlDialect {})
        .try_with_sql("SELECT NULL")
        .and_then(|mut parser| parser.parse_select())
        .expect("SELECT NULL parses");
    if !projection.is_empty() {
        select.projection = projection;
    }
    select.from = from;
    select.selection = selection;
    Query {
        with: None,
        body: Box::new(SetExpr::Select(Box::new(select))),
        order_by: None,
        limit_clause: None,
        fetch: None,
        locks: Vec::new(),
        for_clause: None,
        settings: None,
        format_clause: None,
        pipe_operators: Vec::new(),
    }
}

/// The writes `nodes`, the statements of a `FOR` loop over the variable
/// named `record`, run for each row, when each is a `DELETE`, `UPDATE` or
/// `INSERT` maybe followed by a guard `IF NOT FOUND THEN ...`, the values
/// its exception carries pushed onto `raised`. Each field of the record they
/// name reads as an input numbered past the function's `inputs`, the same
/// field as the same input, so a write held alike for every value of it is
/// held alike for each row the loop reaches. `None` for another statement
/// or one naming the record whole.
fn row_writes(
    nodes: Vec<Node>,
    record: &str,
    inputs: usize,
    raised: &mut Vec<Expr>,
) -> Option<Vec<Statement>> {
    let mut fields = Vec::new();
    let mut written = Vec::new();
    let mut nodes = nodes.into_iter().peekable();
    while let Some(node) = nodes.next() {
        let NodeKind::Statement {
            statement,
            into: None,
        } = node.kind
        else {
            return None;
        };
        let mut statement = *statement;
        if !writes(&statement) {
            return None;
        }
        record_fields(&mut statement, record, inputs, &mut fields)?;
        written.push(statement);
        if let Some((condition, mut values)) = nodes.peek().and_then(guard)
            && not_found(&condition)
        {
            record_fields(&mut values, record, inputs, &mut fields)?;
            raised.extend(values);
            nodes.next();
        }
    }
    (!written.is_empty()).then_some(written)
}

/// `node` with each field of the variable named `record` replaced by the
/// input numbered past `inputs` by the field's place in `fields`, which
/// gains each field not yet in it. `None` when `node` names the record whole
/// or a field of a field.
fn record_fields<N: WalkMut>(
    node: &mut N,
    record: &str,
    inputs: usize,
    fields: &mut Vec<String>,
) -> Option<()> {
    /// `name` folded as PostgreSQL folds an identifier.
    fn named(name: &Ident) -> Cow<'_, str> {
        normalize_identifier(&name.value, name.quote_style.is_some())
    }
    let flow = walk_expressions_mut(node, |expression| {
        match expression {
            Expr::Identifier(name) if named(name) == record => return ControlFlow::Break(()),
            Expr::CompoundIdentifier(parts)
                if parts.first().is_some_and(|first| named(first) == record) =>
            {
                let [_, field] = parts.as_slice() else {
                    return ControlFlow::Break(());
                };
                let field = named(field).into_owned();
                let place = fields
                    .iter()
                    .position(|known| *known == field)
                    .unwrap_or_else(|| {
                        fields.push(field);
                        fields.len() - 1
                    });
                *expression = parameter(inputs + place);
            }
            _ => {}
        }
        ControlFlow::Continue(())
    });
    flow.is_continue().then_some(())
}

/// Whether `into` assigns only the variable `target`, as a whole.
fn names_target(into: &IntoTargets, target: Option<&str>) -> bool {
    matches!(into.targets.as_slice(), [assigned]
        if target.is_some_and(|target| assigns(assigned, target)))
}

/// Whether `assigned` names the variable `variable`, as a whole.
fn assigns(assigned: &Target, variable: &str) -> bool {
    let Target { name, indirection } = assigned;
    let [part] = name.0.as_slice() else {
        return false;
    };
    indirection.is_empty()
        && part.as_ident().is_some_and(|name| {
            normalize_identifier(&name.value, name.quote_style.is_some()) == variable
        })
}

/// Whether `condition` is `NOT FOUND`.
fn not_found(condition: &Expr) -> bool {
    let Expr::UnaryOp {
        op: UnaryOperator::Not,
        expr,
    } = condition
    else {
        return false;
    };
    matches!(expr.as_ref(), Expr::Identifier(name)
        if normalize_identifier(&name.value, name.quote_style.is_some()) == "found")
}

/// The condition of `node`, when it is an `IF` whose one branch raises an
/// exception or returns, without `ELSE`, with each argument and `USING`
/// option value the exception carries.
fn guard(node: &Node) -> Option<(Expr, Vec<Expr>)> {
    let NodeKind::If(If {
        branches,
        otherwise,
    }) = &node.kind
    else {
        return None;
    };
    let [
        Branch {
            condition,
            statements,
        },
    ] = branches.as_slice()
    else {
        return None;
    };
    if !otherwise.is_empty() {
        return None;
    }
    let raised = match statements.as_slice() {
        [
            Node {
                kind: NodeKind::Return { value: None },
                ..
            },
        ] => Vec::new(),
        [
            Node {
                kind:
                    NodeKind::Raise(Raise {
                        level: RaiseLevel::Exception,
                        arguments,
                        options,
                        ..
                    }),
                ..
            },
        ] => arguments
            .iter()
            .chain(options.iter().map(|option| &option.value))
            .map(|value| selected_expression(value).cloned())
            .collect::<Option<_>>()?,
        _ => return None,
    };
    Some((selected_expression(condition)?.clone(), raised))
}

/// The query returning the rows of `left` and then those of `right`.
fn union_all(left: Box<Query>, right: Box<Query>) -> Box<Query> {
    Box::new(Query {
        with: None,
        body: Box::new(SetExpr::SetOperation {
            op: SetOperator::Union,
            set_quantifier: SetQuantifier::All,
            left: Box::new(SetExpr::Query(left)),
            right: Box::new(SetExpr::Query(right)),
        }),
        order_by: None,
        limit_clause: None,
        fetch: None,
        locks: Vec::new(),
        for_clause: None,
        settings: None,
        format_clause: None,
        pipe_operators: Vec::new(),
    })
}

/// `node` with every name of a variable in `defaults` replaced by that
/// variable's default.
fn substitute<N: WalkMut>(node: &mut N, defaults: &[(String, Expr)]) {
    let ControlFlow::Continue(()) = walk_expressions_mut(node, |expression| {
        if let Expr::Identifier(name) = expression
            && let Some((_, default)) = defaults.iter().find(|(variable, _)| {
                *variable == normalize_identifier(&name.value, name.quote_style.is_some())
            })
        {
            *expression = Expr::Nested(Box::new(default.clone()));
        }
        ControlFlow::<Infallible>::Continue(())
    });
}

/// What a rule knows at one point of a body, merged where paths meet.
pub(crate) trait FlowState: Clone {
    /// Merges what another path reaching the same point knows.
    fn join(&mut self, other: Self);
}

/// A path state carrying nothing.
#[derive(Clone)]
pub(crate) struct Untracked;

impl FlowState for Untracked {
    fn join(&mut self, _other: Self) {}
}

/// The steps a rule reads, each seen with the state of a path reaching it.
pub(crate) trait FlowVisitor {
    /// What the rule carries along each path.
    type State: FlowState;

    /// Reads a block as a path enters it, before its declarations.
    fn enter(&mut self, _block: &Block, _state: &mut Self::State) {}

    /// Reads a loop as a path reaches it, before the SQL its control runs
    /// and the targets each iteration assigns.
    fn repeat(&mut self, _repeated: &Loop, _state: &mut Self::State) {}

    /// Reads a query the body evaluates, such as a condition, a loop bound,
    /// a declaration default or an assigned value.
    fn query(&mut self, _query: &Query, _state: &mut Self::State) {}

    /// Reads an SQL statement the body runs, the query of a `PERFORM`, an
    /// `OPEN`, a `RETURN QUERY` or a `FOR` loop and the query a cursor is
    /// bound to included.
    fn statement(&mut self, _statement: &Statement, _state: &mut Self::State) {}

    /// Reads a step that holds no other step, after the SQL it evaluates
    /// and runs.
    fn step(&mut self, _node: &Node, _state: &mut Self::State) {}

    /// Narrows a path that goes on only when `condition` evaluated to
    /// `holds`, as a branch taken or passed over, a loop entered or left
    /// and a passing `ASSERT` do.
    fn assume(&mut self, _condition: &Query, _holds: bool, _state: &mut Self::State) {}
}

/// Walks `block` from `state`, answering the state of the paths that run off
/// its end, `None` when every path leaves through a `RETURN` or an error.
///
/// A loop body is walked twice, so a step sees what an earlier iteration
/// left behind.
pub(crate) fn walk_block<V: FlowVisitor>(
    visitor: &mut V,
    block: &Block,
    state: V::State,
) -> Option<V::State> {
    Walker {
        visitor,
        frames: Vec::new(),
    }
    .block(block, state)
}

/// A block or loop enclosing the step being walked, and the paths an `EXIT`
/// or a `CONTINUE` hands it.
struct Frame<'b, S> {
    /// The `<<label>>` an `EXIT` or a `CONTINUE` names it by.
    label: Option<&'b str>,
    /// Whether it is a loop, which an `EXIT` without a label reaches.
    repeats: bool,
    /// The state of every path an `EXIT` takes past its end.
    exits: Option<S>,
    /// The state of every path a `CONTINUE` takes to the next iteration.
    continues: Option<S>,
}

impl<'b, S> Frame<'b, S> {
    const fn new(label: Option<&'b str>, repeats: bool) -> Self {
        Self {
            label,
            repeats,
            exits: None,
            continues: None,
        }
    }
}

struct Walker<'v, 'b, V: FlowVisitor> {
    visitor: &'v mut V,
    frames: Vec<Frame<'b, V::State>>,
}

/// Merges two optional path states, `None` standing for no path.
fn joined<S: FlowState>(left: Option<S>, right: Option<S>) -> Option<S> {
    match (left, right) {
        (Some(mut left), Some(right)) => {
            left.join(right);
            Some(left)
        }
        (left, right) => left.or(right),
    }
}

impl<'b, V: FlowVisitor> Walker<'_, 'b, V> {
    fn block(&mut self, block: &'b Block, mut state: V::State) -> Option<V::State> {
        self.frames.push(Frame::new(block.label.as_deref(), false));
        self.visitor.enter(block, &mut state);
        for declaration in &block.declarations {
            if let DeclarationKind::Variable(variable) = &declaration.kind
                && let Some(default) = &variable.default
            {
                self.visitor.query(default, &mut state);
            }
        }
        let entry = state.clone();
        let mut out = self.nodes(&block.statements, Some(state));
        // A handler starts once the block's own changes are rolled back.
        for handler in &block.handlers {
            out = joined(out, self.nodes(&handler.statements, Some(entry.clone())));
        }
        let frame = self.frames.pop().expect("pushed above");
        joined(out, frame.exits)
    }

    fn nodes(&mut self, nodes: &'b [Node], mut state: Option<V::State>) -> Option<V::State> {
        for node in nodes {
            state = self.node(node, state?);
        }
        state
    }

    fn node(&mut self, node: &'b Node, mut state: V::State) -> Option<V::State> {
        match &node.kind {
            NodeKind::Block(block) => return self.block(block, state),
            NodeKind::If(conditional) => return self.conditional(conditional, state),
            NodeKind::Case(case) => return self.case(case, state),
            NodeKind::Loop(repeated) => return self.repeated(repeated, state),
            NodeKind::Exit(exit) => return self.exit(exit, state),
            NodeKind::Return { value: Some(value) }
            | NodeKind::ReturnNext { value: Some(value) } => {
                self.visitor.query(value, &mut state);
            }
            NodeKind::Raise(raise) => {
                let options = raise.options.iter().map(|option| &option.value);
                for query in raise.arguments.iter().chain(options) {
                    self.visitor.query(query, &mut state);
                }
            }
            NodeKind::Assert(assert) => self.visitor.query(&assert.condition, &mut state),
            NodeKind::Assignment(assignment) => {
                for indirection in &assignment.target.indirection {
                    match indirection {
                        Indirection::Field(_) => {}
                        Indirection::Index(index) => self.visitor.query(index, &mut state),
                        Indirection::Slice { lower, upper } => {
                            for bound in [lower, upper].into_iter().flatten() {
                                self.visitor.query(bound, &mut state);
                            }
                        }
                    }
                }
                self.visitor.query(&assignment.value, &mut state);
            }
            NodeKind::Dynamic { dynamic, .. }
            | NodeKind::Open(Open::Dynamic { dynamic, .. })
            | NodeKind::ReturnQuery(ReturnQuery::Dynamic(dynamic)) => {
                self.dynamic(dynamic, &mut state);
            }
            NodeKind::Open(Open::Bound(cursor)) => self.cursor(cursor, &mut state),
            NodeKind::Statement { statement, .. }
            | NodeKind::Perform { query: statement }
            | NodeKind::Open(Open::Query {
                query: statement, ..
            })
            | NodeKind::ReturnQuery(ReturnQuery::Query(statement)) => {
                self.visitor.statement(statement, &mut state);
            }
            NodeKind::Fetch(Fetch { direction, .. }) | NodeKind::Move { direction, .. } => {
                if let Some(count) = direction.expression() {
                    self.visitor.query(count, &mut state);
                }
            }
            NodeKind::Return { value: None }
            | NodeKind::ReturnNext { value: None }
            | NodeKind::Close { .. }
            | NodeKind::Commit { .. }
            | NodeKind::Rollback { .. }
            | NodeKind::Diagnostics(_) => {}
        }
        self.visitor.step(node, &mut state);
        match &node.kind {
            NodeKind::Return { .. } => None,
            NodeKind::Raise(raise) if raise.level == RaiseLevel::Exception => None,
            NodeKind::Assert(assert) => {
                self.visitor.assume(&assert.condition, true, &mut state);
                Some(state)
            }
            _ => Some(state),
        }
    }

    /// Walks each branch an `IF` can take, a later branch on the paths every
    /// earlier condition failed.
    fn conditional(&mut self, conditional: &'b If, mut state: V::State) -> Option<V::State> {
        let mut out = None;
        for branch in &conditional.branches {
            self.visitor.query(&branch.condition, &mut state);
            let mut taken = state.clone();
            self.visitor.assume(&branch.condition, true, &mut taken);
            out = joined(out, self.nodes(&branch.statements, Some(taken)));
            self.visitor.assume(&branch.condition, false, &mut state);
        }
        joined(out, self.nodes(&conditional.otherwise, Some(state)))
    }

    /// Walks each branch a `CASE` can take, narrowing only a searched
    /// `CASE`, which tests each condition as a boolean. Without an `ELSE`, a
    /// value no branch matches raises `case_not_found`.
    fn case(&mut self, case: &'b Case, mut state: V::State) -> Option<V::State> {
        if let Some(subject) = &case.subject {
            self.visitor.query(subject, &mut state);
        }
        let mut out = None;
        for branch in &case.branches {
            self.visitor.query(&branch.condition, &mut state);
            let mut taken = state.clone();
            if case.subject.is_none() {
                self.visitor.assume(&branch.condition, true, &mut taken);
                self.visitor.assume(&branch.condition, false, &mut state);
            }
            out = joined(out, self.nodes(&branch.statements, Some(taken)));
        }
        let Some(otherwise) = &case.otherwise else {
            return out;
        };
        joined(out, self.nodes(otherwise, Some(state)))
    }

    /// Walks a loop body twice, so the second pass sees what the first
    /// carried around the loop.
    fn repeated(&mut self, repeated: &'b Loop, mut head: V::State) -> Option<V::State> {
        self.visitor.repeat(repeated, &mut head);
        self.control(&repeated.control, &mut head);
        let condition = match &repeated.control {
            LoopControl::While(condition) => Some(condition.as_ref()),
            _ => None,
        };
        let mut exits = None;
        for _ in 0..2 {
            let mut entry = head.clone();
            if let Some(condition) = condition {
                self.visitor.query(condition, &mut entry);
                self.visitor.assume(condition, true, &mut entry);
            }
            self.frames
                .push(Frame::new(repeated.label.as_deref(), true));
            let body = self.nodes(&repeated.statements, Some(entry));
            let frame = self.frames.pop().expect("pushed above");
            exits = joined(exits, frame.exits);
            if let Some(again) = joined(body, frame.continues) {
                head.join(again);
            }
        }
        let ended = match &repeated.control {
            LoopControl::Unconditional => None,
            LoopControl::While(condition) => {
                self.visitor.query(condition, &mut head);
                self.visitor.assume(condition, false, &mut head);
                Some(head)
            }
            _ => Some(head),
        };
        joined(ended, exits)
    }

    /// Hands the path to the block or loop the `EXIT` or `CONTINUE` reaches,
    /// answering the path that goes on past it.
    fn exit(&mut self, exit: &Exit, mut state: V::State) -> Option<V::State> {
        let (leaving, staying) = if let Some(condition) = &exit.condition {
            self.visitor.query(condition, &mut state);
            let mut leaving = state.clone();
            self.visitor.assume(condition, true, &mut leaving);
            self.visitor.assume(condition, false, &mut state);
            (leaving, Some(state))
        } else {
            (state, None)
        };
        let reached = match &exit.label {
            None => self.frames.iter().rposition(|frame| frame.repeats),
            Some(label) => self
                .frames
                .iter()
                .rposition(|frame| frame.label == Some(label.as_str())),
        };
        // A label no enclosing block or loop carries is the function's name,
        // which labels the level holding the whole body. An `EXIT` without a
        // label outside every loop, which PostgreSQL refuses, reaches it too.
        let frame = &mut self.frames[reached.unwrap_or(0)];
        let paths = match exit.kind {
            ExitKind::Exit => &mut frame.exits,
            ExitKind::Continue => &mut frame.continues,
        };
        *paths = joined(paths.take(), Some(leaving));
        staying
    }

    /// Reads the SQL a loop runs once, before its first iteration.
    fn control(&mut self, control: &LoopControl, state: &mut V::State) {
        match control {
            LoopControl::Unconditional | LoopControl::While(_) => {}
            LoopControl::Query { query, .. } => self.visitor.statement(query, state),
            LoopControl::Array { array, .. } => self.visitor.query(array, state),
            LoopControl::Range {
                lower, upper, step, ..
            } => {
                for bound in [Some(lower), Some(upper), step.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    self.visitor.query(bound, state);
                }
            }
            LoopControl::Cursor { cursor, .. } => self.cursor(cursor, state),
            LoopControl::Dynamic { dynamic, .. } => self.dynamic(dynamic, state),
        }
    }

    /// Reads the arguments a bound cursor opens with and the query it runs.
    fn cursor(&mut self, cursor: &BoundCursor, state: &mut V::State) {
        for argument in &cursor.arguments {
            self.visitor.query(argument, state);
        }
        self.visitor.statement(&cursor.query, state);
    }

    /// Reads the command text and the `USING` arguments of a dynamic command.
    fn dynamic(&mut self, dynamic: &Dynamic, state: &mut V::State) {
        self.visitor.query(&dynamic.command, state);
        for argument in &dynamic.arguments {
            self.visitor.query(argument, state);
        }
    }
}

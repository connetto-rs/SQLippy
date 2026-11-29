//! Submodule providing the `MixedIntervalUnitComparison` rule.

use std::{fmt::Display, iter::successors, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    structs::{
        ArraySource, CommonTypeResolution, ExpressionContext, ExpressionScope, IdentifierCase,
        Operand,
    },
    traits::DatabaseLike,
};
use sqlparser::ast::{
    BinaryOperator, Distinct, DuplicateTreatment, Expr, FunctionArg, FunctionArgExpr,
    FunctionArgumentClause, FunctionArguments, GroupByExpr, Ident, InTarget, NamedWindowDefinition,
    NamedWindowExpr, OrderByExpr, OrderByKind, Query, Select, SelectItem, SetExpr, Statement,
    TableFactor, TableWithJoins, Visit, Visitor, WindowFrameBound, WindowFrameUnits, WindowSpec,
    WindowType,
};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        clause_support::{compares_rows, flow, modified_from, ordinal, projected},
        cte_support::same_name,
        function_reach_support::calls_catalog,
        interval_class_support::{ClassReader, Classes, called},
        typed_site_support::{Findings, Located, TypedFinder, TypedFinding, check_typed_sites},
        walk_support::walk,
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports an interval comparison whose operands
/// mix months, days and clock time.
///
/// PostgreSQL stores an interval as months, days and microseconds, and
/// applies them to a date as calendar months, calendar days and elapsed
/// time. Comparing intervals counts a month as 30 days and a day as 24
/// hours instead, so `INTERVAL '1 month' = INTERVAL '30 days'` holds while
/// the two move `2026-02-01` to different days, and `INTERVAL '1 day' =
/// INTERVAL '24 hours'` holds while the two move a `timestamptz` to
/// different instants across a daylight saving change.
///
/// A comparison is reported when the classes its operands may hold
/// together are more than one. This covers `=`, `<>`, `<`, `<=`, `>`, `>=`,
/// `BETWEEN`, `IN`, `ANY` and `ALL`, a simple `CASE`, `NULLIF`, `IS [NOT]
/// DISTINCT FROM`, row comparisons and row `IN` lists, `GREATEST` and
/// `LEAST`, the array operators `@>`, `<@` and `&&` and the array functions
/// `array_position`, `array_positions`, `array_remove` and `array_replace`,
/// a `RANGE` window frame's offsets against its key, the columns a `USING`
/// or `NATURAL` join merges in a query, an `UPDATE`, a `DELETE` or a
/// `MERGE`, and the columns of `UNION`, `INTERSECT` and `EXCEPT` without
/// `UNION ALL`. Values of one expression meet each other in `GROUP BY`, its
/// `ROLLUP`, `CUBE` and `GROUPING SETS` included, `DISTINCT`, `DISTINCT
/// ON`, `ORDER BY`, `PARTITION BY`, `min`, `max` and an aggregate's
/// `DISTINCT`, so an expression there is reported when it alone spans more
/// than one class. Keys are left to `KeyWithoutExactEquality`. An interval
/// literal holds the fields PostgreSQL stores for it, a fraction such as
/// `'1.5 months'` spilling into lower fields. A column or domain holds the
/// classes its qualifier and checks leave, as `UnrestrictedIntervalUnits`
/// reads them, and arithmetic holds the classes of its operands, a product
/// or quotient spilling fractions into lower fields unless it multiplies by
/// an integer. An operand whose classes are not known, as an unrestricted
/// column or a call, is not judged, nor is a comparison with a zero or
/// infinite interval. The rule reads views, materialized views, policies,
/// table check constraints, SQL and PL/pgSQL function bodies and, as a
/// query rule, statements.
///
/// The rule does not run on SQLite, which has no interval type.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = MixedIntervalUnitComparison::default().into();
/// let mixed = ParserDB::parse::<PostgreSqlDialect>(
///     "CREATE TABLE plans (id INT, period INTERVAL YEAR TO MONTH);
///      CREATE VIEW monthly AS SELECT id FROM plans WHERE period = INTERVAL '30 days';",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&mixed).is_err());
/// let months = ParserDB::parse::<PostgreSqlDialect>(
///     "CREATE TABLE plans (id INT, period INTERVAL YEAR TO MONTH);
///      CREATE VIEW monthly AS SELECT id FROM plans WHERE period = INTERVAL '1 month';",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&months).is_ok());
/// ```
pub struct MixedIntervalUnitComparison<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for MixedIntervalUnitComparison<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<MixedIntervalUnitComparison<DB>> for GenericConstrainer<DB> {
    fn from(rule: MixedIntervalUnitComparison<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(MixedIntervalUnitComparison::default()));
        constrainer
    }
}

impl<DB> Rule for MixedIntervalUnitComparison<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(MixedIntervalUnitComparison),
            group: LintGroup::Suspicious,
            rationale: "PostgreSQL compares intervals by counting a month as 30 days and a day as 24 hours, so values that move a date to different days or instants compare equal, and grouping, deduplication and set operations merge them.",
            source: Some(
                "https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-MATH",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL YEAR TO MONTH NOT NULL);\n\
SELECT id FROM plans WHERE period = INTERVAL '30 days';",
                good: "CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL YEAR TO MONTH NOT NULL);\n\
SELECT id FROM plans WHERE period = INTERVAL '1 month';",
            },
        };
        &METADATA
    }
}

const PROBLEM: &str = "which a calendar does not";

const COMPARED: &str = "Compare intervals of one class, such as months with months, or compare the points in time both reach from a stated origin, as `start + a < start + b`.";

const MET: &str = "Group, sort or deduplicate on intervals of one class, or on the point in time the interval reaches from a stated origin, as `start + span`.";

/// The operators comparing their operands, element by element for arrays.
const COMPARISONS: [&str; 9] = ["=", "<>", "<", "<=", ">", ">=", "@>", "<@", "&&"];

/// The array functions comparing the elements of their first argument with
/// their second.
const ELEMENT_SEARCHES: [&str; 4] = [
    "array_position",
    "array_positions",
    "array_remove",
    "array_replace",
];

/// The classes two operands hold together when they mix, `None` when one is
/// unknown, zero or infinite, or both hold one class.
fn mixed(left: Option<Classes>, right: Option<Classes>) -> Option<Classes> {
    let (left, right) = (left?, right?);
    if left.is_empty() || right.is_empty() {
        return None;
    }
    Some(left.union(right)).filter(|classes| classes.mixes())
}

/// The single ordering key of a window, whose `RANGE` frame offsets
/// PostgreSQL compares with it.
#[derive(Clone)]
struct FrameKey {
    /// The key as written.
    written: String,
    /// The classes the key may hold, `None` when they are not known.
    classes: Option<Classes>,
}

/// The frame key a named window gives the windows built on it.
struct NamedKey {
    name: Ident,
    key: FrameKey,
}

/// Collects the mixed interval comparisons of one context.
struct Mixes<'c, 'q, 'db, DB: DatabaseLike, L> {
    reader: ClassReader<'c, 'q, 'db, DB>,
    found: Findings<L>,
    /// The frame keys of the named windows each `SELECT` and each query
    /// the walk is inside sees, innermost last. A query's `ORDER BY` sees
    /// the windows of the `SELECT` its body is.
    windows: Vec<Vec<NamedKey>>,
}

impl<DB: DatabaseLike, L> Mixes<'_, '_, '_, DB, L> {
    /// Records `found`, a site whose values hold `classes`, at `location`.
    fn record(&mut self, location: &dyn Display, found: &str, classes: Classes, resolution: &str) {
        self.found.record(
            location,
            TypedFinding {
                found: format!(
                    "{found}, so PostgreSQL decides it by counting {}",
                    classes.assumption()
                ),
                resolution: resolution.to_owned(),
            },
        );
    }

    /// Records the comparison `expression`, whose operands hold `classes`.
    fn compared(&mut self, expression: &Expr, classes: Classes) {
        self.record(
            expression,
            &format!("`{expression}`, which compares {}", classes.compared()),
            classes,
            COMPARED,
        );
    }

    /// Records `expression` when its values, meeting each other in
    /// `clause`, span more than one class.
    fn met(&mut self, expression: &Expr, clause: &str) -> Result<(), LookupError> {
        if !self.reader.is_interval(expression)? {
            return Ok(());
        }
        if let Some(classes) = self
            .reader
            .classes(expression)?
            .filter(|classes| classes.mixes())
        {
            self.record(
                expression,
                &format!(
                    "`{expression}` in `{clause}`, whose values mix {}",
                    classes.listed()
                ),
                classes,
                MET,
            );
        }
        Ok(())
    }

    /// The classes `left` and `right` hold together when they mix, both
    /// compared as intervals.
    fn pair(&self, left: &Expr, right: &Expr) -> Result<Option<Classes>, LookupError> {
        if !self.reader.is_interval(left)? && !self.reader.is_interval(right)? {
            return Ok(None);
        }
        Ok(mixed(
            self.reader.classes(left)?,
            self.reader.classes(right)?,
        ))
    }

    /// The classes the fields of the rows `left` and `right` hold together
    /// when they mix, `None` unless both are rows of one width.
    fn rows(&self, left: &Expr, right: &Expr) -> Result<Option<Classes>, LookupError> {
        let (Expr::Tuple(lefts), Expr::Tuple(rights)) = (left, right) else {
            return Ok(None);
        };
        if lefts.len() != rights.len() {
            return Ok(None);
        }
        let mut found: Option<Classes> = None;
        for (left, right) in lefts.iter().zip(rights) {
            if let Some(classes) = self.pair(left, right)? {
                found = Some(found.map_or(classes, |known| known.union(classes)));
            }
        }
        Ok(found)
    }

    /// The classes the comparisons `expression` applies itself mix.
    fn comparisons(&self, expression: &Expr) -> Result<Option<Classes>, LookupError> {
        let mut found: Option<Classes> = None;
        let mut add = |classes: Option<Classes>| {
            if let Some(classes) = classes {
                found = Some(found.map_or(classes, |known| known.union(classes)));
            }
        };
        for application in self
            .reader
            .context
            .operators(expression)?
            .unwrap_or_default()
        {
            if !COMPARISONS.contains(&application.name().name()) {
                continue;
            }
            let Some(left) = application.left() else {
                continue;
            };
            match application.right() {
                Operand::Node(right)
                | Operand::Any(ArraySource::Node(right))
                | Operand::All(ArraySource::Node(right)) => add(self.pair(left, right)?),
                Operand::Any(ArraySource::Built(elements))
                | Operand::All(ArraySource::Built(elements)) => {
                    for element in elements {
                        add(self.pair(left, element)?);
                    }
                }
                Operand::Output { query, column } => add(self.subquery(left, query, *column)?),
                Operand::Call(_) => {}
            }
        }
        match expression {
            Expr::BinaryOp { left, op, right } if is_comparison(op) => {
                add(self.rows(left, right)?);
            }
            Expr::IsDistinctFrom(left, right) | Expr::IsNotDistinctFrom(left, right) => {
                add(self.rows(left, right)?);
            }
            Expr::In { expr, target, .. } => match target {
                InTarget::List(list) => {
                    for item in list {
                        add(self.rows(expr, item)?);
                    }
                }
                InTarget::Subquery(query) => {
                    if let Expr::Tuple(fields) = expr.as_ref() {
                        for (column, field) in fields.iter().enumerate() {
                            add(self.subquery(field, query, column)?);
                        }
                    }
                }
                _ => {}
            },
            _ => {
                if let Some(arguments) = ["greatest", "least"]
                    .into_iter()
                    .find_map(|name| called(expression, name))
                {
                    for (index, left) in arguments.iter().enumerate() {
                        for right in &arguments[index + 1..] {
                            add(self.pair(left, right)?);
                        }
                    }
                }
                if let Some([array, element, ..]) = ELEMENT_SEARCHES
                    .into_iter()
                    .find_map(|name| called(expression, name))
                    .as_deref()
                {
                    add(self.pair(array, element)?);
                }
            }
        }
        Ok(found)
    }

    /// The classes `left` and output `column`, from 0, of `subquery` mix.
    fn subquery(
        &self,
        left: &Expr,
        subquery: &Query,
        column: usize,
    ) -> Result<Option<Classes>, LookupError> {
        if !self.reader.is_interval(left)? {
            return Ok(None);
        }
        Ok(mixed(
            self.reader.classes(left)?,
            self.output(&subquery.body, column)?,
        ))
    }

    /// The classes the output column at `position`, from 0, of `body` may
    /// hold.
    fn output(&self, body: &SetExpr, position: usize) -> Result<Option<Classes>, LookupError> {
        match body {
            SetExpr::Select(_) => match projected(body, position) {
                Some(expression) => self.reader.classes(expression),
                None => Ok(None),
            },
            SetExpr::Query(query) => self.output(&query.body, position),
            SetExpr::SetOperation { left, right, .. } => {
                let (Some(left), Some(right)) =
                    (self.output(left, position)?, self.output(right, position)?)
                else {
                    return Ok(None);
                };
                Ok(Some(left.union(right)))
            }
            _ => Ok(None),
        }
    }

    /// Records the expressions of `call` whose values meet each other, the
    /// argument of `min` and `max`, plain or windowed, and the arguments of
    /// an aggregate's `DISTINCT`, its ordering and its window.
    fn call(&mut self, call: &sqlparser::ast::Function) -> Result<(), LookupError> {
        if let FunctionArguments::List(list) = &call.args {
            let arguments = list.args.iter().filter_map(|argument| match argument {
                FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) => Some(argument),
                _ => None,
            });
            if matches!(list.duplicate_treatment, Some(DuplicateTreatment::Distinct)) {
                for argument in arguments {
                    self.met(argument, "DISTINCT")?;
                }
            } else if let Some(aggregate) = ["min", "max"]
                .into_iter()
                .find(|aggregate| calls_catalog(call, aggregate))
            {
                for argument in arguments {
                    self.met(argument, aggregate)?;
                }
            }
            for clause in &list.clauses {
                if let FunctionArgumentClause::OrderBy(ordering) = clause {
                    self.ordered(ordering)?;
                }
            }
        }
        self.ordered(&call.within_group)?;
        if let Some(WindowType::WindowSpec(window)) = &call.over {
            self.window(window)?;
        }
        Ok(())
    }

    /// Records the expressions `ordering` sorts by.
    fn ordered(&mut self, ordering: &[OrderByExpr]) -> Result<(), LookupError> {
        for item in ordering {
            self.met(&item.expr, "ORDER BY")?;
        }
        Ok(())
    }

    /// The frame key `key` makes, `None` when it takes no interval.
    fn frame_key(&self, key: &Expr) -> Result<Option<FrameKey>, LookupError> {
        if !self.reader.is_interval(key)? {
            return Ok(None);
        }
        Ok(Some(FrameKey {
            written: key.to_string(),
            classes: self.reader.classes(key)?,
        }))
    }

    /// The frame keys of the named windows of `select`, each through the
    /// windows it builds on.
    fn named_keys(&self, select: &Select) -> Result<Vec<NamedKey>, LookupError> {
        let mut keys = Vec::new();
        for definition in &select.named_window {
            if let NamedWindowExpr::WindowSpec(window) = &definition.1
                && let [key] = ordering(window, &select.named_window)
                && let Some(key) = self.frame_key(&key.expr)?
            {
                keys.push(NamedKey {
                    name: definition.0.clone(),
                    key,
                });
            }
        }
        Ok(keys)
    }

    /// Records the expressions `window` partitions and sorts by, and the
    /// offsets of a `RANGE` frame, which PostgreSQL compares with its key.
    /// A window writing no `ORDER BY` takes the key of the named window it
    /// builds on.
    fn window(&mut self, window: &WindowSpec) -> Result<(), LookupError> {
        for partition in &window.partition_by {
            self.met(partition, "PARTITION BY")?;
        }
        self.ordered(&window.order_by)?;
        let Some(frame) = window
            .window_frame
            .as_ref()
            .filter(|frame| matches!(frame.units, WindowFrameUnits::Range))
        else {
            return Ok(());
        };
        let key = match (window.order_by.as_slice(), &window.window_name) {
            ([key], _) => self.frame_key(&key.expr)?,
            ([], Some(name)) => self.windows.last().and_then(|keys| {
                keys.iter()
                    .find(|named| same_name(&named.name, name))
                    .map(|named| named.key.clone())
            }),
            _ => None,
        };
        let Some(key) = key else {
            return Ok(());
        };
        for bound in std::iter::once(&frame.start_bound).chain(&frame.end_bound) {
            if let WindowFrameBound::Preceding(Some(offset))
            | WindowFrameBound::Following(Some(offset)) = bound
                && let Some(classes) = mixed(key.classes, self.reader.classes(offset)?)
            {
                self.record(
                    offset.as_ref(),
                    &format!(
                        "`{offset}`, which frames rows by `{}` and compares {}",
                        key.written,
                        classes.compared()
                    ),
                    classes,
                    COMPARED,
                );
            }
        }
        Ok(())
    }

    /// Records the expressions of `expression`.
    fn inspect(&mut self, expression: &Expr) -> Result<(), LookupError> {
        if matches!(expression, Expr::Nested(_)) {
            return Ok(());
        }
        if let Some(classes) = self.comparisons(expression)? {
            self.compared(expression, classes);
        }
        if let Expr::Function(call) = expression {
            self.call(call)?;
        }
        Ok(())
    }

    /// Records the set operations of `body` that compare their rows, and the
    /// ordering of `query`.
    fn query(&mut self, query: &Query) -> Result<(), LookupError> {
        self.set_operations(&query.body)?;
        if let Some(order_by) = &query.order_by
            && let OrderByKind::Expressions(ordering) = &order_by.kind
        {
            for item in ordering {
                let expression = match query.body.as_ref() {
                    SetExpr::Select(select) => output_named(select, &item.expr),
                    _ => None,
                };
                self.met(expression.unwrap_or(&item.expr), "ORDER BY")?;
            }
        }
        Ok(())
    }

    /// Records the set operations of `body` that compare rows of columns
    /// mixing classes.
    fn set_operations(&mut self, body: &SetExpr) -> Result<(), LookupError> {
        let SetExpr::SetOperation {
            set_quantifier,
            left,
            right,
            op,
            ..
        } = body
        else {
            return Ok(());
        };
        if compares_rows(*op, *set_quantifier)
            && let Some(columns) = self.reader.context.set_operation_common_types(body)?
        {
            for (position, column) in columns.iter().enumerate() {
                let CommonTypeResolution::Selected { common, .. } = column.resolution() else {
                    continue;
                };
                if self.reader.type_named(common, None).is_none() {
                    continue;
                }
                let (Some(left_classes), Some(right_classes)) =
                    (self.output(left, position)?, self.output(right, position)?)
                else {
                    continue;
                };
                let classes = left_classes.union(right_classes);
                if classes.mixes() {
                    self.record(
                        body,
                        &format!(
                            "`{body}`, whose output column {} compares {}",
                            position + 1,
                            classes.compared()
                        ),
                        classes,
                        COMPARED,
                    );
                }
            }
        }
        self.set_operations(left)?;
        self.set_operations(right)
    }

    /// Records the grouping, deduplication and windows of `select`.
    fn select(&mut self, select: &Select) -> Result<(), LookupError> {
        match &select.distinct {
            Some(Distinct::Distinct) => {
                for item in &select.projection {
                    if let SelectItem::UnnamedExpr(expression)
                    | SelectItem::ExprWithAlias {
                        expr: expression, ..
                    } = item
                    {
                        self.met(expression, "DISTINCT")?;
                    }
                }
            }
            Some(Distinct::On(expressions)) => {
                for expression in expressions {
                    self.met(expression, "DISTINCT ON")?;
                }
            }
            _ => {}
        }
        if let GroupByExpr::Expressions(grouped, _) = &select.group_by {
            for expression in grouped {
                let sets = match expression {
                    Expr::Rollup(sets) | Expr::Cube(sets) | Expr::GroupingSets(sets) => {
                        sets.as_slice()
                    }
                    _ => &[],
                };
                let items = sets
                    .iter()
                    .flatten()
                    .chain(sets.is_empty().then_some(expression));
                for item in items {
                    self.met(ordinal(select, item).unwrap_or(item), "GROUP BY")?;
                }
            }
        }
        for definition in &select.named_window {
            if let NamedWindowExpr::WindowSpec(window) = &definition.1 {
                self.window(window)?;
            }
        }
        for table in &select.from {
            self.joined(table)?;
        }
        Ok(())
    }

    /// Records the `USING` and `NATURAL` joins of `table` whose merged
    /// columns mix classes. A parenthesized join is recorded where the walk
    /// visits it.
    fn joined(&mut self, table: &TableWithJoins) -> Result<(), LookupError> {
        for join in &table.joins {
            let Some(comparisons) = self.reader.context.join_comparisons(join)? else {
                continue;
            };
            for comparison in comparisons {
                let classes = mixed(
                    self.reader
                        .column(&comparison.left().definition(), comparison.left_type())?,
                    self.reader
                        .column(&comparison.right().definition(), comparison.right_type())?,
                );
                if let Some(classes) = classes {
                    self.record(
                        join,
                        &format!(
                            "`{join}`, which compares {} in `{}`",
                            classes.compared(),
                            comparison.name().0
                        ),
                        classes,
                        COMPARED,
                    );
                }
            }
        }
        Ok(())
    }
}

/// Whether `operator` compares its operands.
const fn is_comparison(operator: &BinaryOperator) -> bool {
    matches!(
        operator,
        BinaryOperator::Eq
            | BinaryOperator::NotEq
            | BinaryOperator::Lt
            | BinaryOperator::LtEq
            | BinaryOperator::Gt
            | BinaryOperator::GtEq
    )
}

/// The projection item an `ORDER BY` item names by its output position or
/// by its alias.
fn output_named<'s>(select: &'s Select, expression: &Expr) -> Option<&'s Expr> {
    if let Some(projected) = ordinal(select, expression) {
        return Some(projected);
    }
    let Expr::Identifier(name) = expression else {
        return None;
    };
    select.projection.iter().find_map(|item| match item {
        SelectItem::ExprWithAlias { expr, alias } if alias.value == name.value => Some(expr),
        _ => None,
    })
}

/// The `SELECT` a query body is, through parentheses, whose named windows
/// the query's `ORDER BY` sees. `None` for a set operation or `VALUES`.
fn windowed(body: &SetExpr) -> Option<&Select> {
    match body {
        SetExpr::Select(select) => Some(select),
        SetExpr::Query(query) => windowed(&query.body),
        _ => None,
    }
}

/// The `ORDER BY` of `window`, taken from the window of `named` it builds
/// on when it writes none, as `OVER (w RANGE ...)` takes the ordering of
/// `WINDOW w AS (ORDER BY ...)`.
fn ordering<'w>(window: &'w WindowSpec, named: &'w [NamedWindowDefinition]) -> &'w [OrderByExpr] {
    successors(Some(window), |window| {
        let name = window
            .window_name
            .as_ref()
            .filter(|_| window.order_by.is_empty())?;
        named.iter().find_map(|definition| match definition {
            NamedWindowDefinition(defined, NamedWindowExpr::WindowSpec(base))
                if same_name(defined, name) =>
            {
                Some(base)
            }
            _ => None,
        })
    })
    .take(named.len() + 1)
    .last()
    .map_or(&[], |window| window.order_by.as_slice())
}

impl<DB: DatabaseLike, L> Visitor for Mixes<'_, '_, '_, DB, L> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        flow(self.inspect(expression))
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<LookupError> {
        let keys = match windowed(&query.body) {
            Some(select) => self.named_keys(select),
            None => Ok(Vec::new()),
        };
        match keys {
            Ok(keys) => self.windows.push(keys),
            Err(error) => return ControlFlow::Break(error),
        }
        flow(self.query(query))
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.windows.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<LookupError> {
        match self.named_keys(select) {
            Ok(keys) => self.windows.push(keys),
            Err(error) => return ControlFlow::Break(error),
        }
        flow(self.select(select))
    }

    fn post_visit_select(&mut self, _select: &Select) -> ControlFlow<LookupError> {
        self.windows.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<LookupError> {
        flow(
            modified_from(statement)
                .into_iter()
                .flat_map(|(_, tables)| tables)
                .try_for_each(|table| self.joined(table)),
        )
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<LookupError> {
        match factor {
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => flow(self.joined(table_with_joins)),
            _ => ControlFlow::Continue(()),
        }
    }
}

/// The mixed interval comparisons of `node`, whose expressions `context`
/// binds and types, each located by `locate`.
fn mixes<DB: DatabaseLike, V: Visit + ?Sized, L>(
    database: &DB,
    context: &ExpressionContext<'_, '_, DB>,
    node: &V,
    locate: fn(&dyn Display) -> L,
) -> Result<Vec<Located<L>>, LookupError> {
    let mut mixes = Mixes {
        reader: ClassReader { database, context },
        found: Findings::new(locate),
        windows: Vec::new(),
    };
    if let ControlFlow::Break(error) = walk(node, &mut mixes) {
        return Err(error);
    }
    Ok(mixes.found.into_found())
}

/// Finds and explains mixed interval comparisons.
struct Finder;

impl TypedFinder for Finder {
    fn reads_checks(&self) -> bool {
        true
    }

    fn find<DB: DatabaseLike, V: Visit + ?Sized>(
        &self,
        database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        node: &V,
        _clause: bool,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        Ok(mixes(database, context, node, |_| ())?
            .into_iter()
            .map(|mix| mix.finding)
            .collect())
    }

    fn problem(&self) -> &'static str {
        PROBLEM
    }
}

impl<DB: DatabaseLike> SchemaRule for MixedIntervalUnitComparison<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&Finder, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for MixedIntervalUnitComparison<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let context = ExpressionContext::for_statement(
            statement,
            &ExpressionScope::Empty,
            database,
            IdentifierCase::Folded,
        )?;
        for Located { location, finding } in
            mixes(database, &context, statement, |node| node.to_string())?
        {
            reporter.statement(
                statement,
                location,
                format!("The statement uses {}, {PROBLEM}.", finding.found),
                finding.resolution,
            )?;
        }
        Ok(())
    }
}

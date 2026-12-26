//! The walk shared by the rules judging how date and time values meet, and
//! the equalities and the day-valued operands they read.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use std::{fmt::Display, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    structs::{
        ColumnDefinition, ExpressionContext, ExpressionScope, IdentifierCase, JoinComparison,
        OperandType, OperatorResolution,
    },
    traits::{ColumnLike, DatabaseLike},
    utils::walk::walk,
};
use sql_values::postgres::{InputContext, PgTime, PgTimestamp};
use sqlparser::ast::{
    DataType, Expr, FromTable, Join, JoinConstraint, Query, Select, SetExpr, Statement,
    TableFactor, TableWithJoins, UpdateTableFromKind, Visitor,
};
use sqlparser::dialect::SQLiteDialect;
use sqlparser_expr_eval::{
    ClockReading as Reading, ContextFreeDialect, DateTimeText as SqliteText,
    clock::is_coarse_unit as is_coarse, syntax::argument_expression,
};

use crate::{
    engine::Engine,
    error::Interruption,
    rules::{
        clause_support::{compares_rows, flow, projected},
        clock_support::reading,
        cte_support::join_constraint,
        function_reach_support::{calls_builtin, calls_catalog},
        ladder_support::listed_arguments,
        literal_support::text_literal,
        operand_support::right_values,
        typed_site_support::{LazyContext, TypedFinder, TypedFinding},
    },
    traits::Reporter,
};

/// The findings of one walk, each with the node it is located at.
#[derive(Default)]
pub(crate) struct Findings {
    found: Vec<(String, TypedFinding)>,
    /// The locations a judge found nothing to report at, whatever it meets
    /// there later in the walk.
    silenced: Vec<String>,
}

impl Findings {
    /// Records `finding` at `location`, unless the location is silenced or
    /// the location or an equal finding is known.
    pub(crate) fn record(&mut self, location: &dyn Display, finding: TypedFinding) {
        let location = location.to_string();
        if !self.silenced.contains(&location)
            && !self.found.iter().any(|(known_location, known)| {
                *known_location == location || known.found == finding.found
            })
        {
            self.found.push((location, finding));
        }
    }

    /// Records nothing at `location` from now on.
    pub(crate) fn silence(&mut self, location: &dyn Display) {
        self.silenced.push(location.to_string());
    }
}

/// What one rule judges at each node of a walk over a statement or a stored
/// expression.
pub(crate) trait Judge {
    /// Whether the rule reads table check constraints.
    fn reads_checks(&self) -> bool;

    /// Why a finding is a problem, continuing its sentence.
    fn problem(&self) -> &'static str;

    /// Records the findings of what `expression` evaluates itself.
    ///
    /// # Errors
    ///
    /// Returns the lookup error typing or binding an operand raised.
    fn expression<DB: DatabaseLike>(
        &self,
        database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        expression: &Expr,
        findings: &mut Findings,
    ) -> Result<(), LookupError>;

    /// Records the findings of the set operations and `VALUES` lists the
    /// body of `query` is made of.
    ///
    /// # Errors
    ///
    /// Returns the lookup error typing or binding an operand raised.
    fn query<DB: DatabaseLike>(
        &self,
        database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        query: &Query,
        findings: &mut Findings,
    ) -> Result<(), LookupError>;

    /// Records the findings of the values `statement` stores.
    ///
    /// # Errors
    ///
    /// Returns the lookup error typing a stored value raised.
    fn statement<DB: DatabaseLike>(
        &self,
        _database: &DB,
        _context: &ExpressionContext<'_, '_, DB>,
        _statement: &Statement,
        _findings: &mut Findings,
    ) -> Result<(), LookupError> {
        Ok(())
    }

    /// Records at `join` the findings of the columns the `USING` or
    /// `NATURAL` join compares, as `comparisons` answers them.
    ///
    /// # Errors
    ///
    /// Returns the lookup error reading a compared column raised.
    fn join<DB: DatabaseLike>(
        &self,
        _database: &DB,
        _join: &Join,
        _comparisons: &[JoinComparison<'_, '_, '_, DB>],
        _findings: &mut Findings,
    ) -> Result<(), LookupError> {
        Ok(())
    }
}

/// Hands each node of a walk to a judge.
struct Walker<'j, 'c, 'q, 'db, J, DB: DatabaseLike> {
    judge: &'j J,
    database: &'db DB,
    context: &'c ExpressionContext<'q, 'db, DB>,
    findings: Findings,
}

impl<J: Judge, DB: DatabaseLike> Walker<'_, '_, '_, '_, J, DB> {
    /// Hands the judge the columns each `USING` or `NATURAL` join of the
    /// join trees `trees` compares.
    fn joins<'t>(
        &mut self,
        trees: impl IntoIterator<Item = &'t TableWithJoins>,
    ) -> ControlFlow<LookupError> {
        for join in trees.into_iter().flat_map(|tree| &tree.joins) {
            if !matches!(
                join_constraint(&join.join_operator),
                Some(
                    JoinConstraint::Using(_)
                        | JoinConstraint::UsingAlias(..)
                        | JoinConstraint::Natural
                )
            ) {
                continue;
            }
            flow(self.context.join_comparisons(join).and_then(|comparisons| {
                self.judge.join(
                    self.database,
                    join,
                    &comparisons.unwrap_or_default(),
                    &mut self.findings,
                )
            }))?;
        }
        ControlFlow::Continue(())
    }
}

impl<J: Judge, DB: DatabaseLike> Visitor for Walker<'_, '_, '_, '_, J, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        if matches!(expression, Expr::Nested(_)) {
            return ControlFlow::Continue(());
        }
        flow(
            self.judge
                .expression(self.database, self.context, expression, &mut self.findings),
        )
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<LookupError> {
        flow(
            self.judge
                .query(self.database, self.context, query, &mut self.findings),
        )
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<LookupError> {
        self.joins(&select.from)
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<LookupError> {
        match factor {
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => self.joins([table_with_joins.as_ref()]),
            _ => ControlFlow::Continue(()),
        }
    }

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<LookupError> {
        match statement {
            Statement::Update(update) => {
                let from = match &update.from {
                    Some(
                        UpdateTableFromKind::BeforeSet(from) | UpdateTableFromKind::AfterSet(from),
                    ) => from.as_slice(),
                    None => &[],
                };
                self.joins(std::iter::once(&update.table).chain(from))?;
            }
            Statement::Delete(delete) => {
                let (FromTable::WithFromKeyword(from) | FromTable::WithoutKeyword(from)) =
                    &delete.from;
                self.joins(from.iter().chain(delete.using.iter().flatten()))?;
            }
            _ => {}
        }
        flow(
            self.judge
                .statement(self.database, self.context, statement, &mut self.findings),
        )
    }
}

/// The findings `judge` records walking `node`, whose expressions `context`
/// binds and types, each with the node it is located at.
fn located<J: Judge, DB: DatabaseLike, V: Walk + ?Sized>(
    judge: &J,
    database: &DB,
    context: &ExpressionContext<'_, '_, DB>,
    node: &V,
) -> Result<Vec<(String, TypedFinding)>, LookupError> {
    let mut walker = Walker {
        judge,
        database,
        context,
        findings: Findings::default(),
    };
    walk(node, &mut walker)
        .break_value()
        .map_or(Ok(walker.findings.found), Err)
}

/// Runs a judge over the stored expressions [`TypedFinder`] reaches.
pub(crate) struct Finder<J>(pub(crate) J);

impl<J: Judge> TypedFinder for Finder<J> {
    fn reads_checks(&self) -> bool {
        self.0.reads_checks()
    }

    fn find<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        context: &LazyContext<'_, '_, '_, DB>,
        node: &V,
        _clause: bool,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        let database = truths.database();
        let context = context.get()?;
        Ok(located(&self.0, database, context, node)?
            .into_iter()
            .map(|(_, finding)| finding)
            .collect())
    }

    fn problem(&self) -> &'static str {
        self.0.problem()
    }
}

/// Reports the findings `judge` records in `statement`, an application
/// sends.
pub(crate) fn check_statement<J: Judge, DB: DatabaseLike>(
    judge: &J,
    database: &DB,
    statement: &Statement,
    reporter: &mut Reporter<'_, DB>,
) -> Result<(), Interruption> {
    let context = ExpressionContext::for_statement(
        statement,
        &ExpressionScope::Empty,
        database,
        IdentifierCase::Folded,
    )?;
    let problem = judge.problem();
    for (location, finding) in located(judge, database, &context, statement)? {
        reporter.statement(
            statement,
            location,
            format!("The statement uses {}, {problem}.", finding.found),
            finding.resolution,
        )?;
    }
    Ok(())
}

/// The family of a date and time type, as far as the rules tell them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Temporal {
    Date,
    Timestamp,
    TimestampTz,
    Time,
    Other,
}

impl Temporal {
    /// The family of the PostgreSQL type named `name`, an array type as its
    /// element.
    pub(crate) fn named(name: &str) -> Self {
        match name.strip_prefix('_').unwrap_or(name) {
            "date" => Self::Date,
            "timestamp" => Self::Timestamp,
            "timestamptz" => Self::TimestampTz,
            "time" | "timetz" => Self::Time,
            _ => Self::Other,
        }
    }

    /// The family of `operand_type`.
    pub(crate) fn of(operand_type: &OperandType<'_>) -> Self {
        match operand_type {
            OperandType::Known { type_name, .. } => Self::named(type_name.name()),
            _ => Self::Other,
        }
    }

    /// The family as PostgreSQL's documentation names it.
    pub(crate) const fn shown(self) -> &'static str {
        match self {
            Self::Date => "date",
            Self::Timestamp => "timestamp without time zone",
            Self::TimestampTz => "timestamp with time zone",
            Self::Time => "time",
            Self::Other => "value",
        }
    }
}

/// Two operands an equality compares.
pub(crate) struct Equality<'n> {
    /// The left operand.
    pub(crate) left: &'n Expr,
    /// The right operand, one element of an `IN` list or an `ARRAY[...]`.
    pub(crate) right: &'n Expr,
    /// The families of the types the operator PostgreSQL selects takes the
    /// operands as, the element type for an array, when it selects one.
    pub(crate) types: Option<(Temporal, Temporal)>,
}

/// The equalities `expression` applies itself, as `=`, `<>`, SQLite's `IS`
/// and `IS NOT`, and the `=` of `IN`, `ANY`, a simple `CASE`, `NULLIF` and
/// `IS [NOT] DISTINCT FROM`, each element of a list and each value a
/// subquery's output column is made of apart.
pub(crate) fn equalities<'n, DB: DatabaseLike>(
    database: &DB,
    context: &ExpressionContext<'_, '_, DB>,
    expression: &'n Expr,
) -> Result<Vec<Equality<'n>>, LookupError> {
    let mut found = Vec::new();
    if Engine::of(database) == Engine::Sqlite
        && let Expr::Function(call) = expression
        && calls_builtin(call, "nullif", Engine::Sqlite)
        && let [left, right] = listed_arguments(call).unwrap_or_default().as_slice()
    {
        found.push(Equality {
            left,
            right,
            types: None,
        });
    }
    for application in context.operators(expression)?.unwrap_or_default() {
        let Some(left) = application.left().filter(|_| {
            matches!(
                application.name().name(),
                "=" | "<>" | "!=" | "IS" | "IS NOT"
            )
        }) else {
            continue;
        };
        let types = match application.resolution() {
            OperatorResolution::Selected(selected) => selected.left().map(|left| {
                (
                    Temporal::named(left.target().name()),
                    Temporal::named(selected.right().target().name()),
                )
            }),
            _ => None,
        };
        let rights = right_values(application.right(), |query, column| {
            operand_values(&query.body, column)
        });
        found.extend(
            rights
                .into_iter()
                .map(|right| Equality { left, right, types }),
        );
    }
    Ok(found)
}

/// The set operations `body` is made of, each with whether it compares
/// rows, as every one but `UNION ALL` does.
pub(crate) fn set_operations(body: &SetExpr) -> Vec<(&SetExpr, bool)> {
    let mut found = Vec::new();
    let mut pending = vec![body];
    while let Some(body) = pending.pop() {
        if let SetExpr::SetOperation {
            op,
            set_quantifier,
            left,
            right,
        } = body
        {
            let compares = compares_rows(*op, *set_quantifier);
            found.push((body, compares));
            pending.push(left);
            pending.push(right);
        }
    }
    found
}

/// The values the operand `body` of a set operation brings to the output
/// column at `position`, one for each `SELECT` and each `VALUES` row it is
/// made of, at any depth.
fn operand_values(body: &SetExpr, position: usize) -> Vec<&Expr> {
    match body {
        SetExpr::SetOperation { left, right, .. } => {
            let mut values = operand_values(left, position);
            values.extend(operand_values(right, position));
            values
        }
        SetExpr::Query(query) => operand_values(&query.body, position),
        SetExpr::Values(values) => values
            .rows
            .iter()
            .filter_map(|row| row.get(position))
            .collect(),
        _ => projected(body, position).into_iter().collect(),
    }
}

/// The pairs of values the set operations `body` is made of compare, for
/// the operations that compare rows, each with its operation. A value of
/// the left operand meets every value of the right one in the same output
/// column.
pub(crate) fn compared_columns(body: &SetExpr) -> Vec<(&SetExpr, &Expr, &Expr)> {
    let mut found = Vec::new();
    for (operation, compares) in set_operations(body) {
        let (SetExpr::SetOperation { left, right, .. }, true) = (operation, compares) else {
            continue;
        };
        for position in 0.. {
            let (lefts, rights) = (
                operand_values(left, position),
                operand_values(right, position),
            );
            if lefts.is_empty() && rights.is_empty() {
                break;
            }
            for first in &lefts {
                found.extend(rights.iter().map(|second| (operation, *first, *second)));
            }
        }
    }
    found
}

/// Whether `text` has SQLite's date-only shape.
fn is_sqlite_date_text(text: &str) -> bool {
    let text = text.trim();
    text.len() == 10
        && text
            .bytes()
            .enumerate()
            .all(|(position, byte)| match position {
                4 | 7 => byte == b'-',
                _ => byte.is_ascii_digit(),
            })
}

/// Whether PostgreSQL reads `text` as a finite timestamp at midnight.
fn is_midnight_literal(text: &str) -> bool {
    PgTimestamp::parse(text, InputContext::new())
        .is_ok_and(|timestamp| timestamp.time() == Some(PgTime::MIDNIGHT))
}

/// Whether `expression` stands for the start of a day or a coarser period.
pub(crate) fn is_midnight<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    expression: &Expr,
) -> Result<bool, LookupError> {
    if Temporal::of(&context.type_of(expression)?) == Temporal::Date {
        return Ok(true);
    }
    Ok(match expression {
        Expr::Nested(inner) => is_midnight(context, inner)?,
        Expr::Cast {
            expr,
            data_type: DataType::Timestamp(..) | DataType::Date,
            ..
        } => is_midnight(context, expr)?,
        Expr::Value(_) | Expr::TypedString(_) => {
            text_literal(expression).is_some_and(is_midnight_literal)
        }
        Expr::Function(call)
            if calls_catalog(call, "date_trunc")
                && listed_arguments(call)
                    .unwrap_or_default()
                    .first()
                    .is_some_and(|unit| is_coarse(unit)) =>
        {
            true
        }
        Expr::BinaryOp { .. } => false,
        _ => reading(expression, Engine::PostgreSql) == Reading::Day,
    })
}

/// The text the SQLite value `expression` holds, when it is a date, as a call
/// building one, a date-only literal, or a column [`sqlite_column`] reads as
/// one.
pub(crate) fn sqlite_date<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    expression: &Expr,
) -> Result<Option<SqliteText>, LookupError> {
    Ok(match expression {
        Expr::Nested(inner) => sqlite_date(context, inner)?,
        Expr::Function(call) => match (
            SQLiteDialect {}.datetime_text(call),
            SQLiteDialect {}.datetime_arguments(call).split_first(),
        ) {
            (Some(SqliteText::DateTime), Some((value, modifiers)))
                if SQLiteDialect {}.keeps_midnight(modifiers)
                    && let Some(value) = argument_expression(value)
                    && sqlite_date(context, value)? == Some(SqliteText::Date) =>
            {
                Some(SqliteText::StartOfPeriod)
            }
            (text, _) => text,
        },
        Expr::Value(_) => text_literal(expression)
            .is_some_and(is_sqlite_date_text)
            .then_some(SqliteText::Date),
        Expr::Identifier(_) | Expr::CompoundIdentifier(_) => match context.reference(expression)? {
            Some((definition, _)) => sqlite_column(&definition)?,
            None => None,
        },
        _ => None,
    })
}

/// The text the SQLite column `definition` holds, when it is a date, as a
/// column declared `DATE`, `DATETIME` or `TIMESTAMP` or filled by default
/// with a call building one. A column a join merged holds the text of its
/// left side, the one SQLite reads it from.
pub(crate) fn sqlite_column<DB: DatabaseLike>(
    definition: &ColumnDefinition<'_, '_, '_, DB>,
) -> Result<Option<SqliteText>, LookupError> {
    Ok(match definition {
        ColumnDefinition::Base {
            column, database, ..
        } => {
            let declared = column.declared_type_text(database)?.unwrap_or_default();
            if declared.eq_ignore_ascii_case("date") {
                Some(SqliteText::Date)
            } else if declared.eq_ignore_ascii_case("datetime")
                || declared.eq_ignore_ascii_case("timestamp")
            {
                Some(SqliteText::DateTime)
            } else {
                match column.default_expression() {
                    Some(Expr::Function(call)) => SQLiteDialect {}.datetime_text(call),
                    Some(Expr::Nested(inner)) => match inner.as_ref() {
                        Expr::Function(call) => SQLiteDialect {}.datetime_text(call),
                        _ => None,
                    },
                    _ => None,
                }
            }
        }
        ColumnDefinition::Merged { left, .. } => sqlite_column(&left.definition())?,
        _ => None,
    })
}

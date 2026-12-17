//! Submodule providing the `TimeDependentCheck` rule.

use std::ops::ControlFlow;

use sql_traits::{
    errors::LookupError,
    structs::{ExpressionContext, ExpressionScope, IdentifierCase},
    traits::{CheckConstraintLike, DatabaseLike, FunctionLike, TableLike},
    utils::walk::walk,
};
use sqlparser::ast::{Expr, FunctionArguments, FunctionBehavior, Visitor};
use sqlparser_expr_eval::Volatility;

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        clause_support::flow,
        clock_support::{bound_clock, is_clock, upper_bound},
    },
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

/// Whether an expression directly under the walked node may change between
/// evaluations with equal inputs.
struct ChangingChild<'c, 'q, 'db, DB: DatabaseLike> {
    context: &'c ExpressionContext<'q, 'db, DB>,
    depth: usize,
    changing: bool,
}

impl<DB: DatabaseLike> ChangingChild<'_, '_, '_, DB> {
    /// Records whether `expression`, when directly under the walked node, may
    /// change between evaluations with equal inputs.
    fn enter(&mut self, expression: &Expr) -> Result<(), LookupError> {
        if self.depth == 1 {
            self.changing |= self.context.function_volatility(expression)? != Volatility::Immutable;
        }
        self.depth += 1;
        Ok(())
    }
}

impl<DB: DatabaseLike> Visitor for ChangingChild<'_, '_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        flow(self.enter(expression))
    }

    fn post_visit_expr(&mut self, _expression: &Expr) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }
}

/// Finds the calls, operators and conversions of a check whose result can
/// change over time, apart from clocks bounding a value from above.
struct Changing<'a, 'c, 'q, 'db, DB: DatabaseLike> {
    database: &'db DB,
    check: &'a DB::CheckConstraint,
    context: &'c ExpressionContext<'q, 'db, DB>,
    exempt: Vec<*const Expr>,
    found: Vec<String>,
}

impl<DB: DatabaseLike> Changing<'_, '_, '_, '_, DB> {
    /// Whether a call can return another result later for the same
    /// arguments, or an operator or conversion that no expression under it
    /// makes changing can.
    fn changes(&self, expression: &Expr) -> Result<bool, LookupError> {
        let Expr::Function(call) = expression else {
            if self.context.function_volatility(expression)? == Volatility::Immutable {
                return Ok(false);
            }
            let mut child = ChangingChild {
                context: self.context,
                depth: 0,
                changing: false,
            };
            walk(expression, &mut child)
                .break_value()
                .map_or(Ok(()), Err)?;
            return Ok(!child.changing);
        };
        if is_clock(expression, Engine::of(self.database)) {
            return Ok(true);
        }
        if matches!(call.args, FunctionArguments::None) {
            return Ok(false);
        }
        Ok(self
            .check
            .functions_reached_by(call, self.database)?
            .any(|function| function.volatility() != FunctionBehavior::Immutable))
    }
}

impl<DB: DatabaseLike> Visitor for Changing<'_, '_, '_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        if let Some((_, upper)) = upper_bound(expression) {
            self.exempt
                .extend(bound_clock(upper, Engine::of(self.database)).map(std::ptr::from_ref));
        }
        if self.exempt.contains(&std::ptr::from_ref(expression)) {
            return ControlFlow::Continue(());
        }
        self.changes(expression)
            .map_or_else(ControlFlow::Break, |changes| {
                if changes {
                    self.found.push(expression.to_string());
                }
                ControlFlow::Continue(())
            })
    }
}

/// Struct defining a rule that reports a `CHECK` whose result can turn from
/// true to false as time passes.
///
/// The rule reports a call to a function reading the current time, to a
/// `VOLATILE` built-in such as `random()`, or to a user function that is not
/// `IMMUTABLE`, and an operator or conversion running such a function over
/// operands that do not change. A clock bounding a value from above, optionally with a
/// constant tolerance, is exempt: once such a check holds it holds forever.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = TimeDependentCheck::default().into();
/// let future = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (expires TIMESTAMPTZ CHECK (expires > now()));",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&future).is_err());
/// let past = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (created TIMESTAMPTZ CHECK (created <= now() + interval '5 minutes'));",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&past).is_ok());
/// ```
pub struct TimeDependentCheck<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for TimeDependentCheck<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<TimeDependentCheck<DB>> for GenericConstrainer<DB> {
    fn from(rule: TimeDependentCheck<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_table_rule(Box::new(rule));
        constrainer
    }
}

impl<DB> Rule for TimeDependentCheck<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(TimeDependentCheck),
            group: LintGroup::Suspicious,
            rationale: "A CHECK is tested only when a row is written, so a check that turns false as time passes leaves stored rows that fail it, and a dump of them fails to restore.",
            source: Some("https://www.postgresql.org/docs/current/ddl-constraints.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE events (id INT PRIMARY KEY, recorded TIMESTAMPTZ CHECK (recorded > now()));",
                good: "CREATE TABLE events (id INT PRIMARY KEY, recorded TIMESTAMPTZ CHECK (recorded <= now()));",
            },
        };
        &METADATA
    }
}

impl<DB: DatabaseLike> TableRule for TimeDependentCheck<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for check in table.check_constraints(database)? {
            let expression = check.expression(database);
            let context = ExpressionContext::for_expression(
                expression,
                &ExpressionScope::Table(table),
                database,
                IdentifierCase::Folded,
            )?;
            let mut changing = Changing {
                database,
                check,
                context: &context,
                exempt: Vec::new(),
                found: Vec::new(),
            };
            walk(expression, &mut changing)
                .break_value()
                .map_or(Ok(()), Err)?;
            if changing.found.is_empty() {
                continue;
            }
            reporter.table(
                table,
                format!(
                    "A check on '{}' calls {}, so a row it accepts can fail it later.",
                    table.table_name(),
                    changing.found.join(", ")
                ),
                "Keep the check to immutable expressions, bounding values by the current time only from above, and enforce the rest in a trigger or in the writes.".to_owned(),
            )?;
        }
        Ok(())
    }
}

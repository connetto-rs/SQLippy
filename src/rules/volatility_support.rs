//! Finds how far the functions evaluating a node let its value change between
//! evaluations with equal inputs.

use std::ops::ControlFlow;

use sql_traits::{
    errors::LookupError,
    structs::{ExpressionContext, ExpressionScope, IdentifierCase},
    traits::DatabaseLike,
    utils::walk::{Walk, walk},
};
use sqlparser::ast::{Expr, Visitor};
use sqlparser_expr_eval::Volatility;

/// Reads the expressions of a node that no other of its expressions holds.
struct Outermost<'c, 'q, 'db, DB: DatabaseLike> {
    context: &'c ExpressionContext<'q, 'db, DB>,
    depth: usize,
    volatility: Volatility,
}

impl<DB: DatabaseLike> Visitor for Outermost<'_, '_, '_, DB> {
    type Break = Option<LookupError>;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.depth == 0 {
            match self.context.function_volatility(expression) {
                Ok(Volatility::Volatile) => {
                    self.volatility = Volatility::Volatile;
                    return ControlFlow::Break(None);
                }
                Ok(volatility) => self.volatility = self.volatility.max(volatility),
                Err(error) => return ControlFlow::Break(Some(error)),
            }
        }
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, _expression: &Expr) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }
}

/// The volatility of the most volatile function evaluating `node`, a node of
/// `context`'s root, directly or through an operator, a written cast or a
/// conversion the catalog inserts. A call or operator the schema does not
/// declare reads as `VOLATILE`.
///
/// # Errors
///
/// Returns the lookup errors reading an expression of `node`.
pub(crate) fn volatility<DB: DatabaseLike, V: Walk + ?Sized>(
    context: &ExpressionContext<'_, '_, DB>,
    node: &V,
) -> Result<Volatility, LookupError> {
    let mut outermost = Outermost {
        context,
        depth: 0,
        volatility: Volatility::Immutable,
    };
    match walk(node, &mut outermost) {
        ControlFlow::Continue(()) | ControlFlow::Break(None) => Ok(outermost.volatility),
        ControlFlow::Break(Some(error)) => Err(error),
    }
}

/// [`volatility`] for `expression` written under `scope`, its names compared
/// under `case`.
///
/// # Errors
///
/// Returns the lookup errors binding or reading `expression`.
pub(crate) fn volatility_in<DB: DatabaseLike>(
    database: &DB,
    scope: &ExpressionScope<'_, '_, DB>,
    case: IdentifierCase,
    expression: &Expr,
) -> Result<Volatility, LookupError> {
    let context = ExpressionContext::for_expression(expression, scope, database, case)?;
    volatility(&context, expression)
}

/// Whether evaluating `node`, a node of `context`'s root, may run a
/// `VOLATILE` function, as [`volatility`] reads it.
///
/// # Errors
///
/// Returns the lookup errors reading an expression of `node`.
pub(crate) fn runs_volatile<DB: DatabaseLike, V: Walk + ?Sized>(
    context: &ExpressionContext<'_, '_, DB>,
    node: &V,
) -> Result<bool, LookupError> {
    Ok(volatility(context, node)? == Volatility::Volatile)
}

/// [`runs_volatile`] for `expression` written under `scope`, its names
/// compared under `case`.
///
/// # Errors
///
/// Returns the lookup errors binding or reading `expression`.
pub(crate) fn runs_volatile_in<DB: DatabaseLike>(
    database: &DB,
    scope: &ExpressionScope<'_, '_, DB>,
    case: IdentifierCase,
    expression: &Expr,
) -> Result<bool, LookupError> {
    Ok(volatility_in(database, scope, case, expression)? == Volatility::Volatile)
}

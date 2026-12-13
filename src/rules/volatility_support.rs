//! Finds whether evaluating a node may run a function PostgreSQL may evaluate
//! to another value on each call.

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
}

impl<DB: DatabaseLike> Visitor for Outermost<'_, '_, '_, DB> {
    type Break = Option<LookupError>;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.depth == 0 {
            match self.context.function_volatility(expression) {
                Ok(Volatility::Volatile) => return ControlFlow::Break(None),
                Ok(_) => {}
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

/// Whether evaluating `node`, a node of `context`'s root, may run a
/// `VOLATILE` function, directly or through an operator, a written cast or a
/// conversion the catalog inserts, a call or operator the schema does not
/// declare included.
///
/// # Errors
///
/// Returns the lookup errors reading an expression of `node`.
pub(crate) fn runs_volatile<DB: DatabaseLike, V: Walk + ?Sized>(
    context: &ExpressionContext<'_, '_, DB>,
    node: &V,
) -> Result<bool, LookupError> {
    match walk(node, &mut Outermost { context, depth: 0 }) {
        ControlFlow::Continue(()) => Ok(false),
        ControlFlow::Break(None) => Ok(true),
        ControlFlow::Break(Some(error)) => Err(error),
    }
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
    let context = ExpressionContext::for_expression(expression, scope, database, case)?;
    runs_volatile(&context, expression)
}

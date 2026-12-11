//! Helpers for walks of the syntax tree.

use sqlparser_expr_eval::syntax::unnest;
use std::{convert::Infallible, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    utils::walk::{walk, walk_expressions_mut},
};
use sqlparser::ast::{Expr, Query, Visitor};

use crate::rules::trigger_support::stored;

/// Whether an expression holds a sublink.
pub(crate) fn holds_subquery(expression: &Expr) -> bool {
    struct Sublink;
    impl Visitor for Sublink {
        type Break = ();
        fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
            ControlFlow::Break(())
        }
    }
    walk(expression, &mut Sublink).is_break()
}

/// `expression` with every identifier spelled as the quoted name it stores
/// and without enclosing parentheses, so two spellings of one value compare
/// equal.
pub(crate) fn canonical(expression: &Expr) -> String {
    let mut expression = unnest(expression).clone();
    let ControlFlow::Continue(()) = walk_expressions_mut(&mut expression, |node| {
        let idents = match node {
            Expr::Identifier(ident) => std::slice::from_mut(ident),
            Expr::CompoundIdentifier(parts) => parts.as_mut_slice(),
            _ => return ControlFlow::<Infallible>::Continue(()),
        };
        for ident in idents {
            ident.value = stored(ident).into_owned();
            ident.quote_style = Some('"');
        }
        ControlFlow::Continue(())
    });
    expression.to_string()
}

/// Continues on `Ok(false)` and stops on `Ok(true)` or on an error, which it
/// carries.
pub(crate) fn stop_on(result: Result<bool, LookupError>) -> ControlFlow<Option<LookupError>> {
    result.map_or_else(
        |error| ControlFlow::Break(Some(error)),
        |stop| {
            if stop {
                ControlFlow::Break(None)
            } else {
                ControlFlow::Continue(())
            }
        },
    )
}

/// Whether a walk `stop_on` drove stopped on `Ok(true)`.
pub(crate) fn stopped(flow: ControlFlow<Option<LookupError>>) -> Result<bool, LookupError> {
    flow.break_value()
        .map_or(Ok(false), |error| error.map_or(Ok(true), Err))
}

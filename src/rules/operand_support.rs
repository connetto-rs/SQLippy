//! The values the right operand of an operator application brings.

use sql_traits::{
    structs::{ArraySource, Operand},
    traits::DatabaseLike,
};
use sqlparser::ast::{Expr, Query};

/// The values the right operand `right` of an operator brings, an array
/// constructor and a built array element by element and a subquery's output
/// column as `output` reads it, or `None` for a call PostgreSQL's grammar
/// inserts.
pub(crate) fn right_values<'n, DB: DatabaseLike>(
    right: &Operand<'n, '_, DB>,
    output: impl FnOnce(&'n Query, usize) -> Vec<&'n Expr>,
) -> Option<Vec<&'n Expr>> {
    Some(match right {
        Operand::Node(Expr::Array(array))
        | Operand::Any(ArraySource::Node(Expr::Array(array)))
        | Operand::All(ArraySource::Node(Expr::Array(array))) => array.elem.iter().collect(),
        Operand::Node(node)
        | Operand::Any(ArraySource::Node(node))
        | Operand::All(ArraySource::Node(node)) => vec![*node],
        Operand::Any(ArraySource::Built(elements)) | Operand::All(ArraySource::Built(elements)) => {
            elements.clone()
        }
        Operand::Output { query, column } => output(query, *column),
        Operand::Call(_) => return None,
    })
}

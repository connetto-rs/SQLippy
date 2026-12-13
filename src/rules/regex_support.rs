//! Checks that hold a text column through a PostgreSQL regular expression,
//! read from the matches the pattern admits: whether one may be empty, and
//! how many characters one holds at most when every match spans the whole
//! string.

use sqlparser::ast::{BinaryOperator, Expr, FunctionArg, FunctionArgExpr, UnaryOperator};
use sqlparser_expr_eval::{regex_longest_match, regex_matches_empty};

use crate::rules::{
    closed_set_support::names_cast_column,
    function_reach_support::{call_arguments, calls},
    literal_support::text_literal,
};

/// The literal pattern `expression` tests the column whose stored name is
/// `column` against, and whether the test is a non-match. It reads `~` and
/// `~*` as matches, `!~` and `!~*` as non-matches, a call
/// `function(column, pattern)` to the declared SQLite `function` standing
/// for `~` as a match, and `NOT` over any of these as the opposite test.
fn pattern_test<'e>(
    expression: &'e Expr,
    column: &str,
    function: Option<&str>,
) -> Option<(&'e str, bool)> {
    match expression {
        Expr::Nested(inner) => pattern_test(inner, column, function),
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => pattern_test(expr, column, function).map(|(pattern, negated)| (pattern, !negated)),
        Expr::BinaryOp { left, op, right } if names_cast_column(left, column) => {
            let negated = match op {
                BinaryOperator::PGRegexMatch | BinaryOperator::PGRegexIMatch => false,
                BinaryOperator::PGRegexNotMatch | BinaryOperator::PGRegexNotIMatch => true,
                _ => return None,
            };
            Some((text_literal(right)?, negated))
        }
        Expr::Function(call) if function.is_some_and(|function| calls(call, function)) => {
            match call_arguments(call) {
                [
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(text)),
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(pattern)),
                ] if names_cast_column(text, column) => Some((text_literal(pattern)?, false)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether `expression` holds every value of the column whose stored name is
/// `column` to NULL or to a [`pattern_test`] `passes` accepts, given its
/// literal pattern and whether it is a non-match. It holds for `column IS
/// NULL`, for such a test, for an `AND` with one operand where it holds, and
/// for an `OR` whose operands all hold.
fn restricts(
    expression: &Expr,
    column: &str,
    function: Option<&str>,
    passes: &impl Fn(&str, bool) -> bool,
) -> bool {
    match expression {
        Expr::Nested(inner) => restricts(inner, column, function, passes),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            restricts(left, column, function, passes) || restricts(right, column, function, passes)
        }
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } => {
            restricts(left, column, function, passes) && restricts(right, column, function, passes)
        }
        Expr::IsNull { expr, .. } => names_cast_column(expr, column),
        _ => pattern_test(expression, column, function)
            .is_some_and(|(pattern, negated)| passes(pattern, negated)),
    }
}

/// Whether `expression` is false when the column whose stored name is
/// `column` holds the empty string. It holds for a match against a literal
/// pattern the empty string fails and a non-match against one it matches,
/// read through `IS NULL`, `AND` and `OR` as [`restricts`] reads them, with
/// `function` the declared SQLite function standing for `~`.
pub(crate) fn pattern_rejects_empty(
    expression: &Expr,
    column: &str,
    function: Option<&str>,
) -> bool {
    restricts(expression, column, function, &|pattern, negated| {
        regex_matches_empty(pattern) == Some(negated)
    })
}

/// Whether `expression` bounds the length of the column whose stored name is
/// `column`. It holds for a match against a literal pattern whose every
/// match spans the whole string and holds a limited number of characters,
/// read through `IS NULL`, `AND` and `OR` as [`restricts`] reads them, with
/// `function` the declared SQLite function standing for `~`.
pub(crate) fn pattern_bounds_length(
    expression: &Expr,
    column: &str,
    function: Option<&str>,
) -> bool {
    restricts(expression, column, function, &|pattern, negated| {
        !negated && regex_longest_match(pattern).is_some()
    })
}

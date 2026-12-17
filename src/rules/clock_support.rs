//! Clock-based lint bounds.

use crate::engine::Engine;
use sqlparser::{
    ast::{BinaryOperator, Expr},
    dialect::{PostgreSqlDialect, SQLiteDialect},
};
use sqlparser_expr_eval::{ClockReading, ContextFreeDialect};

/// Whether an expression directly calls the engine's clock.
pub(crate) fn is_clock(expression: &Expr, engine: Engine) -> bool {
    match engine {
        Engine::PostgreSql => PostgreSqlDialect {}.is_clock(expression),
        Engine::Sqlite => SQLiteDialect {}.is_clock(expression),
    }
}

/// Finds a clock beneath a bound's casts and constant tolerance.
pub(crate) fn bound_clock(expression: &Expr, engine: Engine) -> Option<&Expr> {
    match engine {
        Engine::PostgreSql => PostgreSqlDialect {}.bound_clock(expression),
        Engine::Sqlite => SQLiteDialect {}.bound_clock(expression),
    }
}

/// Reads the precision of the current time in an expression.
pub(crate) fn reading(expression: &Expr, engine: Engine) -> ClockReading {
    match engine {
        Engine::PostgreSql => PostgreSqlDialect {}.clock_reading(expression),
        Engine::Sqlite => SQLiteDialect {}.clock_reading(expression),
    }
}

/// The value and upper bound in an ordered comparison.
pub(crate) fn upper_bound(expression: &Expr) -> Option<(&Expr, &Expr)> {
    let Expr::BinaryOp { left, op, right } = expression else {
        return None;
    };
    match op {
        BinaryOperator::Lt | BinaryOperator::LtEq => Some((left, right)),
        BinaryOperator::Gt | BinaryOperator::GtEq => Some((right, left)),
        _ => None,
    }
}

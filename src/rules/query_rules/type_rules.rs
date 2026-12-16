//! Submodule providing the query rules that read the types of the values a
//! statement compares and computes.

use sqlparser_expr_eval::syntax::unnest;
use std::ops::ControlFlow;

use sql_traits::{
    errors::LookupError,
    structs::{ExpressionContext, ExpressionScope, IdentifierCase, OperandType},
    traits::DatabaseLike,
    utils::walk::walk,
};
use sqlparser::ast::{BinaryOperator, Expr, Statement, Visitor};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        clause_support::flow,
        datetime_support::Temporal,
        statement_support::{Finding, report},
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter},
};

/// Whether `expression` takes one of the types named `names`.
fn typed_as<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    expression: &Expr,
    names: &[&str],
) -> Result<bool, LookupError> {
    Ok(matches!(
        context.type_of(expression)?,
        OperandType::Known { type_name, .. } if names.contains(&type_name.name())
    ))
}

query_rule!(
    /// Struct defining a rule that reports `BETWEEN` or `NOT BETWEEN` on a
    /// `timestamp`, `timestamptz` or `time` value.
    ///
    /// `BETWEEN` includes both ends. Measured on PostgreSQL 17.11 and 18.6
    /// with events at Jan 1 10:00, Jan 1 23:59:59.5, Jan 2 00:00 and Jan 2
    /// 12:00, two adjacent day ranges counted 3 and 2 events for 4, and an
    /// upper bound of `23:59:59` missed the event at 23:59:59.5. `BETWEEN`
    /// on dates and integers is exact and not reported.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = TimestampBetween::default().into();
    /// let database =
    ///     ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE t (at TIMESTAMPTZ, day DATE);").unwrap();
    /// let check = |sql: &str| {
    ///     let statement = &Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap()[0];
    ///     constrainer.validate_statement(&database, statement)
    /// };
    /// assert!(check("SELECT 1 FROM t WHERE at BETWEEN $1 AND $2").is_err());
    /// assert!(check("SELECT 1 FROM t WHERE day BETWEEN $1 AND $2").is_ok());
    /// ```
    TimestampBetween,
    LintGroup::Suspicious,
    "BETWEEN includes both ends, so on continuous time values adjacent ranges overlap at their boundary and a closing time such as 23:59:59 misses fractional seconds.",
    Some("https://wiki.postgresql.org/wiki/Don%27t_Do_This"),
    RuleExample {
        bad: "CREATE TABLE events (occurred_at TIMESTAMPTZ);\n\
SELECT occurred_at FROM events WHERE occurred_at BETWEEN '2026-01-01 00:00+00' AND '2026-01-02 00:00+00';",
        good: "CREATE TABLE events (occurred_at TIMESTAMPTZ);\n\
SELECT occurred_at FROM events WHERE occurred_at >= '2026-01-01 00:00+00' AND occurred_at < '2026-01-02 00:00+00';",
    }
);

/// Collects the `BETWEEN` tests on time values a walk meets.
struct TimeBetween<'c, 'q, 'db, DB: DatabaseLike> {
    context: &'c ExpressionContext<'q, 'db, DB>,
    found: &'c mut Vec<Finding>,
}

impl<DB: DatabaseLike> TimeBetween<'_, '_, '_, DB> {
    /// Records `expression` when it tests a time value with `BETWEEN`.
    fn between(&mut self, expression: &Expr) -> Result<(), LookupError> {
        let Expr::Between { expr, .. } = expression else {
            return Ok(());
        };
        let family = Temporal::of(&self.context.type_of(expr)?);
        if matches!(
            family,
            Temporal::Timestamp | Temporal::TimestampTz | Temporal::Time
        ) {
            self.found.push(Finding {
                object: expression.to_string(),
                message: format!(
                    "`{expression}` uses BETWEEN on a {} value, which includes both ends.",
                    family.shown()
                ),
                resolution: "Write a half-open range, value >= start AND value < next_start."
                    .to_owned(),
            });
        }
        Ok(())
    }
}

impl<DB: DatabaseLike> Visitor for TimeBetween<'_, '_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        flow(self.between(expression))
    }
}

impl<DB: DatabaseLike> QueryRule for TimestampBetween<DB> {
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
        report(statement, reporter, |found| {
            let mut between = TimeBetween {
                context: &context,
                found,
            };
            walk(statement, &mut between)
                .break_value()
                .map_or(Ok(()), Err)
        })
    }
}

query_rule!(
    /// Struct defining a rule that reports integer division scaled
    /// afterwards, such as `score / total * 100`, or compared with a
    /// fractional value, such as `score / total > 0.4`.
    ///
    /// Integer division truncates toward zero before the multiplication or
    /// the comparison. Measured on PostgreSQL 17.11 and 18.6,
    /// `score / total * 100` gave only 0 and 100 where `score * 100 / total`
    /// gave 0, 50 and 100, and on PostgreSQL 18 `1 / 2 > 0.4` is false.
    /// Bare integer division such as `id / 1000` is not reported.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = TruncatingIntegerDivision::default().into();
    /// let database =
    ///     ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE t (score INT, total INT);").unwrap();
    /// let check = |sql: &str| {
    ///     let statement = &Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap()[0];
    ///     constrainer.validate_statement(&database, statement)
    /// };
    /// assert!(check("SELECT score / total * 100 FROM t").is_err());
    /// assert!(check("SELECT 1 FROM t WHERE score / total > 0.4").is_err());
    /// assert!(check("SELECT score * 100 / total FROM t").is_ok());
    /// ```
    TruncatingIntegerDivision,
    LintGroup::Suspicious,
    "Integer division truncates toward zero, so scaling the quotient afterwards keeps only whole multiples and comparing it with a fraction compares the truncated value.",
    Some("https://www.postgresql.org/docs/current/functions-math.html"),
    RuleExample {
        bad: "CREATE TABLE results (score INT, total INT);\n\
SELECT score / total * 100 FROM results;",
        good: "CREATE TABLE results (score INT, total INT);\n\
SELECT score * 100 / total FROM results;",
    }
);

/// Collects the integer quotients a walk meets scaled or compared with a
/// fractional value.
struct TruncatedQuotients<'c, 'q, 'db, DB: DatabaseLike> {
    context: &'c ExpressionContext<'q, 'db, DB>,
    found: &'c mut Vec<Finding>,
}

impl<DB: DatabaseLike> TruncatedQuotients<'_, '_, '_, DB> {
    /// Whether `operand`, through parentheses, divides into an integer.
    fn integer_quotient(&self, operand: &Expr) -> Result<bool, LookupError> {
        let quotient = unnest(operand);
        Ok(matches!(
            quotient,
            Expr::BinaryOp {
                op: BinaryOperator::Divide,
                ..
            }
        ) && typed_as(self.context, quotient, &["int2", "int4", "int8"])?)
    }

    /// Whether one of `left` and `right` is an integer quotient and the
    /// other a fractional value.
    fn compares_fraction(&self, left: &Expr, right: &Expr) -> Result<bool, LookupError> {
        const FRACTIONAL: [&str; 3] = ["numeric", "float4", "float8"];
        Ok(
            (self.integer_quotient(left)? && typed_as(self.context, right, &FRACTIONAL)?)
                || (self.integer_quotient(right)? && typed_as(self.context, left, &FRACTIONAL)?),
        )
    }

    /// Records `expression` when it scales an integer quotient or compares
    /// one with a fractional value.
    fn truncated(&mut self, expression: &Expr) -> Result<(), LookupError> {
        let Expr::BinaryOp { left, op, right } = expression else {
            return Ok(());
        };
        let effect = match op {
            BinaryOperator::Multiply
                if self.integer_quotient(left)? || self.integer_quotient(right)? =>
            {
                "divides integers before scaling"
            }
            BinaryOperator::Eq
            | BinaryOperator::NotEq
            | BinaryOperator::Lt
            | BinaryOperator::LtEq
            | BinaryOperator::Gt
            | BinaryOperator::GtEq
                if self.compares_fraction(left, right)? =>
            {
                "compares an integer quotient with a fractional value"
            }
            _ => return Ok(()),
        };
        self.found.push(Finding {
            object: expression.to_string(),
            message: format!("`{expression}` {effect}, so the quotient is truncated first."),
            resolution: "Multiply before dividing, or cast one operand to numeric.".to_owned(),
        });
        Ok(())
    }
}

impl<DB: DatabaseLike> Visitor for TruncatedQuotients<'_, '_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        flow(self.truncated(expression))
    }
}

impl<DB: DatabaseLike> QueryRule for TruncatingIntegerDivision<DB> {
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
        report(statement, reporter, |found| {
            let mut quotients = TruncatedQuotients {
                context: &context,
                found,
            };
            walk(statement, &mut quotients)
                .break_value()
                .map_or(Ok(()), Err)
        })
    }
}

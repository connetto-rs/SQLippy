//! Submodule providing the query rules that read the types of the values a
//! statement compares and computes.

use sqlparser_expr_eval::syntax::unnest;
use std::ops::ControlFlow;

use sql_traits::{
    errors::LookupError,
    structs::{
        ColumnDefinition, ColumnDefinitionScope, ExpressionContext, ExpressionScope, IdentifierCase,
    },
    traits::{ColumnLike, DataTypeLike, DatabaseLike},
    utils::walk::walk,
};
use sqlparser::ast::{BinaryOperator, DataType, Expr, Statement, Value, ValueWithSpan, Visitor};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        clause_support::flow,
        datetime_support::Temporal,
        statement_support::{Finding, check_select_expressions, report},
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter},
};

/// Whether the type named `name` the way PostgreSQL normalizes it is an
/// integer type.
fn names_integer(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "int" | "integer" | "int4" | "smallint" | "int2" | "bigint" | "int8"
    )
}

/// Whether `expression`, resolved in `scope`, is an integer.
fn is_integer<DB: DatabaseLike>(
    database: &DB,
    scope: &ColumnDefinitionScope<'_, '_, '_, DB>,
    expression: &Expr,
) -> Result<bool, LookupError> {
    // Expression evaluator: the type comes from columns, derived-table
    // outputs, casts and integer literals. The evaluator types every
    // expression, such as `a + b`, and the literals Q11 and Q13 compare with.
    Ok(match expression {
        Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
            match scope.resolve_column_definition(expression)? {
                Some(ColumnDefinition::Base { column, .. }) => {
                    names_integer(&column.data_type(database).normalized_name(database))
                }
                Some(ColumnDefinition::Expression {
                    expression,
                    scope: defining,
                }) => is_integer(database, &defining, expression)?,
                _ => false,
            }
        }
        Expr::Nested(inner) => is_integer(database, scope, inner)?,
        Expr::Cast { data_type, .. } => matches!(
            data_type,
            DataType::Int(_)
                | DataType::Integer(_)
                | DataType::SmallInt(_)
                | DataType::BigInt(_)
                | DataType::Int2(_)
                | DataType::Int4(_)
                | DataType::Int8(_)
        ),
        Expr::Value(ValueWithSpan {
            value: Value::Number(number, _),
            ..
        }) => !number.contains(['.', 'e', 'E']),
        _ => false,
    })
}

/// Reports every finding `find` returns for the expressions of `statement`.
fn report_findings<DB: DatabaseLike>(
    database: &DB,
    statement: &Statement,
    reporter: &mut Reporter<'_, DB>,
    resolution: &str,
    mut find: impl FnMut(
        &ColumnDefinitionScope<'_, '_, '_, DB>,
        &Expr,
    ) -> Result<Option<String>, LookupError>,
) -> Result<(), Interruption> {
    report(statement, reporter, |found| {
        check_select_expressions(database, statement, |scope, expression| {
            found.extend(find(scope, expression)?.map(|message| Finding {
                object: expression.to_string(),
                message,
                resolution: resolution.to_owned(),
            }));
            Ok(())
        })
    })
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
    /// afterwards, such as `score / total * 100`.
    ///
    /// Integer division truncates toward zero before the multiplication.
    /// Measured on PostgreSQL 17.11 and 18.6, `score / total * 100` gave only
    /// 0 and 100 where `score * 100 / total` gave 0, 50 and 100. Bare integer
    /// division such as `id / 1000` is not reported.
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
    /// assert!(check("SELECT score * 100 / total FROM t").is_ok());
    /// ```
    TruncatingIntegerDivision,
    LintGroup::Suspicious,
    "Integer division truncates toward zero, so scaling the quotient afterwards keeps only whole multiples.",
    Some("https://www.postgresql.org/docs/current/functions-math.html"),
    RuleExample {
        bad: "CREATE TABLE results (score INT, total INT);\n\
SELECT score / total * 100 FROM results;",
        good: "CREATE TABLE results (score INT, total INT);\n\
SELECT score * 100 / total FROM results;",
    }
);

impl<DB: DatabaseLike> QueryRule for TruncatingIntegerDivision<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        report_findings(
            database,
            statement,
            reporter,
            "Multiply before dividing, or cast one operand to numeric.",
            |scope, expression| {
                // Expression evaluator: an integer quotient compared with a
                // fractional value, such as `score / total > 0.4`, waits on
                // the evaluator, which types the compared value.
                let Expr::BinaryOp {
                    left,
                    op: BinaryOperator::Multiply,
                    ..
                } = expression
                else {
                    return Ok(None);
                };
                let Expr::BinaryOp {
                    left: dividend,
                    op: BinaryOperator::Divide,
                    right: divisor,
                } = unnest(left)
                else {
                    return Ok(None);
                };
                Ok((is_integer(database, scope, dividend)?
                    && is_integer(database, scope, divisor)?)
                    .then(|| {
                        format!("`{expression}` divides integers before scaling, so the quotient is truncated first.")
                    }))
            },
        )
    }
}

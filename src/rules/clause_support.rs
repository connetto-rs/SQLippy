//! The `WHERE`, `ON` and select-list expressions of the queries and
//! statements within a node.

use sql_traits::utils::walk::Walk;
use std::ops::ControlFlow;

use sql_traits::{errors::LookupError, utils::walk::walk};
use sqlparser::ast::{
    Expr, FromTable, JoinConstraint, Select, SelectItem, SetExpr, SetOperator, SetQuantifier,
    Statement, TableFactor, TableWithJoins, UnaryOperator, UpdateTableFromKind, Value, Visitor,
};

use crate::{engine::Engine, rules::cte_support::join_constraint};

/// Where a query or statement reads an expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Clause {
    /// The `WHERE` of a `SELECT`, an `UPDATE` or a `DELETE`.
    Where,
    /// The `ON` of a join.
    On,
    /// An expression of a select list.
    Selected,
}

/// Calls `visit` with every `WHERE`, `ON` and select-list expression of the
/// queries and statements within `node`, subqueries included, each `SELECT`
/// in the order `WHERE`, `ON`, select list.
///
/// # Errors
///
/// Returns the first error `visit` returns.
pub(crate) fn visit_clauses<N: Walk + ?Sized>(
    node: &N,
    visit: impl FnMut(Clause, &Expr) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    match walk(node, &mut Clauses { visit }) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(error) => Err(error),
    }
}

/// Calls `visit` with the clauses it walks.
struct Clauses<F> {
    visit: F,
}

impl<F: FnMut(Clause, &Expr) -> Result<(), LookupError>> Clauses<F> {
    /// Visits `selection` as a `WHERE` and the `ON` clauses of `from`.
    fn filtered<'f>(
        &mut self,
        selection: Option<&Expr>,
        from: impl IntoIterator<Item = &'f TableWithJoins>,
    ) -> Result<(), LookupError> {
        if let Some(selection) = selection {
            (self.visit)(Clause::Where, selection)?;
        }
        for join in from.into_iter().flat_map(|item| &item.joins) {
            if let Some(JoinConstraint::On(condition)) = join_constraint(&join.join_operator) {
                (self.visit)(Clause::On, condition)?;
            }
        }
        Ok(())
    }
}

/// Continues a walk on `Ok`, and breaks it with the error otherwise.
pub(crate) fn flow(result: Result<(), LookupError>) -> ControlFlow<LookupError> {
    match result {
        Ok(()) => ControlFlow::Continue(()),
        Err(error) => ControlFlow::Break(error),
    }
}

impl<F: FnMut(Clause, &Expr) -> Result<(), LookupError>> Visitor for Clauses<F> {
    type Break = LookupError;

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        flow(
            self.filtered(select.selection.as_ref(), &select.from)
                .and_then(|()| {
                    select.projection.iter().try_for_each(|item| match item {
                        SelectItem::UnnamedExpr(expression)
                        | SelectItem::ExprWithAlias {
                            expr: expression, ..
                        } => (self.visit)(Clause::Selected, expression),
                        _ => Ok(()),
                    })
                }),
        )
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        match factor {
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => flow(self.filtered(None, [table_with_joins.as_ref()])),
            _ => ControlFlow::Continue(()),
        }
    }

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<Self::Break> {
        match modified_from(statement) {
            Some((selection, from)) => flow(self.filtered(selection, from)),
            None => ControlFlow::Continue(()),
        }
    }
}

/// The `WHERE` of an `UPDATE` or `DELETE` and the tables it reads, its
/// target and its `FROM` or `USING` items, or `None` for another
/// statement.
pub(crate) fn modified_from(
    statement: &Statement,
) -> Option<(Option<&Expr>, impl Iterator<Item = &TableWithJoins>)> {
    let (selection, target, from, using): (_, _, &[TableWithJoins], &[TableWithJoins]) =
        match statement {
            Statement::Update(update) => (
                update.selection.as_ref(),
                Some(&update.table),
                match &update.from {
                    Some(
                        UpdateTableFromKind::BeforeSet(from) | UpdateTableFromKind::AfterSet(from),
                    ) => from,
                    None => &[],
                },
                &[],
            ),
            Statement::Delete(delete) => {
                let (FromTable::WithFromKeyword(from) | FromTable::WithoutKeyword(from)) =
                    &delete.from;
                (
                    delete.selection.as_ref(),
                    None,
                    from,
                    delete.using.as_deref().unwrap_or_default(),
                )
            }
            _ => return None,
        };
    Some((selection, target.into_iter().chain(from).chain(using)))
}

/// The projection item a plain `SELECT` writes for its output column at
/// `position`, from 0, unless a wildcard comes first.
pub(crate) fn projected(body: &SetExpr, position: usize) -> Option<&Expr> {
    let SetExpr::Select(select) = body else {
        return None;
    };
    selected(select, position)
}

/// The projection item `select` writes for its output column at
/// `position`, from 0, unless a wildcard comes first.
pub(crate) fn selected(select: &Select, position: usize) -> Option<&Expr> {
    select
        .projection
        .get(..=position)?
        .iter()
        .try_fold(None, |_, item| match item {
            SelectItem::UnnamedExpr(expression)
            | SelectItem::ExprWithAlias {
                expr: expression, ..
            } => Some(Some(expression)),
            _ => None,
        })?
}

/// The projection item of `select` an output ordinal such as the `1` of
/// `GROUP BY 1` or `ORDER BY (1)` names on `engine`. Minus signs fold into
/// the number on both engines, so `GROUP BY -(-1)` names column 1. A cast
/// makes the item a constant, as in `GROUP BY 1::INT`, and so does a plus
/// sign on PostgreSQL, as in `GROUP BY +1`, which SQLite reads as column 1.
/// SQLite also reads through collations around the whole item, as in
/// `GROUP BY 1 COLLATE NOCASE`.
pub(crate) fn ordinal<'s>(select: &'s Select, mut item: &Expr, engine: Engine) -> Option<&'s Expr> {
    if engine == Engine::Sqlite {
        while let Expr::Nested(inner) | Expr::Collate { expr: inner, .. } = item {
            item = inner;
        }
    }
    let mut negative = false;
    loop {
        match item {
            Expr::Nested(inner) => item = inner,
            Expr::UnaryOp {
                op: UnaryOperator::Minus,
                expr,
            } => {
                negative = !negative;
                item = expr;
            }
            Expr::UnaryOp {
                op: UnaryOperator::Plus,
                expr,
            } if engine == Engine::Sqlite => item = expr,
            _ => break,
        }
    }
    let (false, Expr::Value(literal)) = (negative, item) else {
        return None;
    };
    let Value::Number(digits, _) = &literal.value else {
        return None;
    };
    selected(select, integer(digits)?.checked_sub(1)?)
}

/// The value of the integer literal `digits`, decimal or with a `0x`, `0o`
/// or `0b` prefix in either case, with underscores between digits.
fn integer(digits: &str) -> Option<usize> {
    let (radix, digits) = match digits.get(..2) {
        Some("0x" | "0X") => (16, &digits[2..]),
        Some("0o" | "0O") => (8, &digits[2..]),
        Some("0b" | "0B") => (2, &digits[2..]),
        _ => (10, digits),
    };
    digits
        .chars()
        .filter(|&digit| digit != '_')
        .try_fold(0_usize, |value, digit| {
            let digit = usize::try_from(digit.to_digit(radix)?).ok()?;
            value
                .checked_mul(usize::try_from(radix).ok()?)?
                .checked_add(digit)
        })
}

/// Whether the set operation `op` with `quantifier` compares rows for
/// equality, as every one but `UNION ALL` does.
pub(crate) const fn compares_rows(op: SetOperator, quantifier: SetQuantifier) -> bool {
    !matches!(
        (op, quantifier),
        (
            SetOperator::Union,
            SetQuantifier::All | SetQuantifier::AllByName
        )
    )
}

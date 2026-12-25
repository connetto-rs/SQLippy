//! Submodule providing the `SetCallSpelling` rule.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use sqlparser_expr_eval::syntax::unnest;
use std::ops::ControlFlow;

use sql_traits::{errors::LookupError, traits::DatabaseLike, utils::walk::walk};
use sqlparser::ast::{Expr, InTarget, Query, Statement, Visitor};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        expression_site_support::{ExpressionFinder, check_statement, check_text_bodies},
        set_call_support::{SetCall, bare_select, item_expression},
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports a membership test in the rows of a
/// set-returning call spelled other than `row IN (SELECT * FROM call)`.
///
/// `x IN (SELECT f())` puts the call in the select list, and `(a, b) IN
/// (SELECT s.a, s.b FROM f() AS s)` lists the columns the call returns,
/// where `IN (SELECT * FROM f())` tests the same rows whatever the call
/// returns. The rule reports a select list naming every returned column in
/// order, one naming them out of order with the tested row reordered to
/// match, and one naming only some of them with the columns it leaves
/// untested. A list computing a value from a column is not reported. The
/// rule reads SQL and PL/pgSQL function bodies written as text and, as a
/// query rule, statements. Views, policies, checks and the bodies
/// PostgreSQL binds at creation reach a catalog as the server prints them,
/// so their spelling is not the author's and is not read. The rule does not
/// run on SQLite, which has no set-returning functions of its own.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = SetCallSpelling::default().into();
/// let schema = "CREATE TABLE t (id INT);
///     CREATE FUNCTION ids() RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;";
/// let selected = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "{schema} CREATE FUNCTION f() RETURNS SETOF INT LANGUAGE sql
///         AS $$ SELECT id FROM t WHERE id IN (SELECT ids()) $$;"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&selected).is_err());
/// let standard = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "{schema} CREATE FUNCTION f() RETURNS SETOF INT LANGUAGE sql
///         AS $$ SELECT id FROM t WHERE id IN (SELECT * FROM ids()) $$;"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&standard).is_ok());
/// ```
pub struct SetCallSpelling<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for SetCallSpelling<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<SetCallSpelling<DB>> for GenericConstrainer<DB> {
    fn from(rule: SetCallSpelling<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(SetCallSpelling::default()));
        constrainer
    }
}

impl<DB> Rule for SetCallSpelling<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(SetCallSpelling),
            group: LintGroup::Style,
            rationale: "Written as row IN (SELECT * FROM the call), a membership test in the rows of a set-returning call reads the same wherever it appears and tests every column the call returns.",
            source: Some("https://www.postgresql.org/docs/current/functions-subquery.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE t (id INT);\n\
CREATE FUNCTION ids() RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;\n\
SELECT id FROM t WHERE id IN (SELECT ids());",
                good: "CREATE TABLE t (id INT);\n\
CREATE FUNCTION ids() RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;\n\
SELECT id FROM t WHERE id IN (SELECT * FROM ids());",
            },
        };
        &METADATA
    }
}

/// Collects the membership tests spelled other than the standard form.
struct Spellings<'db, DB: DatabaseLike> {
    database: &'db DB,
    found: Vec<(String, String)>,
}

impl<DB: DatabaseLike> Spellings<'_, DB> {
    /// The description of the membership test `expression` of `row` in
    /// `subquery`, when it is spelled other than the standard form.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving the call raised.
    fn spelling(
        &self,
        expression: &Expr,
        row: &Expr,
        subquery: &Query,
        negated: bool,
    ) -> Result<Option<String>, LookupError> {
        let Some(select) = bare_select(subquery).filter(|select| select.selection.is_none()) else {
            return Ok(None);
        };
        let row_items = match unnest(row) {
            Expr::Tuple(items) => items.iter().collect(),
            _ => vec![row],
        };
        let projected: Option<Vec<&Expr>> = select.projection.iter().map(item_expression).collect();
        let Some(projected) = projected else {
            return Ok(None);
        };
        if projected.len() != row_items.len() {
            return Ok(None);
        }
        let in_place = |call: &SetCall<'_>, standard_row: &str| {
            format!(
                "`{expression}` in place of `{}`",
                call.standard(standard_row, negated)
            )
        };
        match (select.from.as_slice(), projected.as_slice()) {
            ([], [Expr::Function(called)]) => Ok(SetCall::of_value(self.database, called)?
                .filter(|call| call.width() == 1)
                .map(|call| in_place(&call, &row.to_string()))),
            ([from], _) if from.joins.is_empty() => {
                let Some(call) = SetCall::of_factor(self.database, &from.relation)? else {
                    return Ok(None);
                };
                let positions: Option<Vec<usize>> =
                    projected.iter().map(|column| call.column(column)).collect();
                let Some(positions) = positions else {
                    return Ok(None);
                };
                if positions
                    .iter()
                    .enumerate()
                    .any(|(index, position)| positions[..index].contains(position))
                {
                    return Ok(None);
                }
                if positions.len() < call.width() {
                    return Ok(Some(format!(
                        "`{expression}`, which leaves {} untested",
                        call.untested(&positions)
                    )));
                }
                if positions
                    .iter()
                    .enumerate()
                    .all(|(index, position)| index == *position)
                {
                    return Ok(Some(in_place(&call, &row.to_string())));
                }
                let mut reordered = vec![String::new(); positions.len()];
                for (item, position) in row_items.iter().zip(&positions) {
                    reordered[*position] = item.to_string();
                }
                Ok(Some(in_place(
                    &call,
                    &format!("({})", reordered.join(", ")),
                )))
            }
            _ => Ok(None),
        }
    }
}

impl<DB: DatabaseLike> Visitor for Spellings<'_, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        let Expr::In {
            expr: row,
            target: InTarget::Subquery(subquery),
            negated,
            global: false,
        } = expression
        else {
            return ControlFlow::Continue(());
        };
        match self.spelling(expression, row, subquery, *negated) {
            Ok(Some(found)) => self.found.push((found, expression.to_string())),
            Ok(None) => {}
            Err(error) => return ControlFlow::Break(error),
        }
        ControlFlow::Continue(())
    }
}

/// Finds and explains membership tests spelled other than the standard form.
struct Finder;

impl ExpressionFinder for Finder {
    fn find<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        node: &V,
    ) -> Result<Vec<(String, String)>, LookupError> {
        let database = truths.database();
        let mut spellings = Spellings {
            database,
            found: Vec::new(),
        };
        walk(node, &mut spellings)
            .break_value()
            .map_or(Ok(()), Err)?;
        Ok(spellings.found)
    }

    fn problem(&self) -> &'static str {
        "a membership test in the rows of a set-returning call spelled other than as IN (SELECT * FROM the call)"
    }

    fn resolution(&self) -> &'static str {
        "Write the test as row IN (SELECT * FROM the call), the row giving a value for every column the call returns, in the order it returns them."
    }
}

impl<DB: DatabaseLike> SchemaRule for SetCallSpelling<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_text_bodies(&Finder, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for SetCallSpelling<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        _database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(&Finder, statement, reporter)
    }
}

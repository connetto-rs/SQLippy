//! Submodule providing the `SetCallAsExists` rule.

use std::{collections::HashSet, ops::ControlFlow, ptr};

use sql_traits::{errors::LookupError, traits::DatabaseLike};
use sqlparser::ast::{
    BinaryOperator, Expr, Query, SelectItem, Statement, UnaryOperator, Visit, Visitor,
};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        expression_site_support::{ExpressionFinder, check_schema, check_statement},
        policy_support::conjuncts,
        set_call_support::{SetCall, bare_select, item_expression, unnested},
        walk_support::walk,
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports an `EXISTS` check over the rows of a
/// set-returning call whose only conditions equate the call's columns with
/// values from outside it.
///
/// `EXISTS (SELECT 1 FROM f() AS s WHERE s.a = t.a AND s.b = 'viewer')`
/// asks whether the row `(t.a, 'viewer')` is among the rows `f()` returns,
/// which `(t.a, 'viewer') IN (SELECT * FROM f() AS s)` states directly. The
/// rule reports a check whose `WHERE` is a conjunction of equalities, each
/// between a column the call returns and a column of an enclosing query or a
/// constant, and names the returned columns a check leaves unmatched. A
/// check with any other condition, a join, a second `FROM` item or a
/// `LIMIT`, and one over a stored table, is not reported, nor is `NOT
/// EXISTS`, whose `NOT IN` rewrite returns no row once the call yields a
/// `NULL`. The rule reads views, materialized views, policies, SQL and
/// PL/pgSQL function bodies and, as a query rule, statements, and does not
/// run on SQLite, which has no set-returning functions of its own.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = SetCallAsExists::default().into();
/// let schema = "CREATE TABLE t (id INT);
///     CREATE FUNCTION ids() RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;";
/// let exists = ParserDB::parse::<PostgreSqlDialect>(&format!(
///     "{schema} CREATE VIEW v AS SELECT id FROM t WHERE EXISTS (SELECT 1 FROM ids() AS i WHERE i = t.id);"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&exists).is_err());
/// let member = ParserDB::parse::<PostgreSqlDialect>(&format!(
///     "{schema} CREATE VIEW v AS SELECT id FROM t WHERE id IN (SELECT * FROM ids());"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&member).is_ok());
/// ```
pub struct SetCallAsExists<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for SetCallAsExists<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<SetCallAsExists<DB>> for GenericConstrainer<DB> {
    fn from(rule: SetCallAsExists<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(SetCallAsExists::default()));
        constrainer
    }
}

impl<DB> Rule for SetCallAsExists<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(SetCallAsExists),
            group: LintGroup::Complexity,
            rationale: "An EXISTS check whose only conditions equate the columns of a set-returning call with outside values asks whether a row is among the call's rows, which row IN (SELECT * FROM the call) states directly.",
            source: Some("https://www.postgresql.org/docs/current/functions-subquery.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE t (id INT);\n\
CREATE FUNCTION ids() RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;\n\
SELECT id FROM t WHERE EXISTS (SELECT 1 FROM ids() AS i WHERE i = t.id);",
                good: "CREATE TABLE t (id INT);\n\
CREATE FUNCTION ids() RETURNS SETOF INT LANGUAGE sql AS $$ SELECT 1 $$;\n\
SELECT id FROM t WHERE id IN (SELECT * FROM ids());",
            },
        };
        &METADATA
    }
}

/// Collects the `EXISTS` checks over the rows of a set-returning call.
struct Checks<'db, DB: DatabaseLike> {
    database: &'db DB,
    /// The `EXISTS` checks a `NOT` negates, by address.
    negated: HashSet<*const Expr>,
    found: Vec<(String, String)>,
}

impl<DB: DatabaseLike> Checks<'_, DB> {
    /// The description of the `EXISTS` check `expression` over `subquery`,
    /// when it tests membership in the rows of a set-returning call.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving the call raised.
    fn check(&self, expression: &Expr, subquery: &Query) -> Result<Option<String>, LookupError> {
        let Some(select) = bare_select(subquery) else {
            return Ok(None);
        };
        let (Some(condition), [from]) = (&select.selection, select.from.as_slice()) else {
            return Ok(None);
        };
        if !from.joins.is_empty() || !select.projection.iter().all(projects_nothing_aggregated) {
            return Ok(None);
        }
        let Some(call) = SetCall::of_factor(self.database, &from.relation)? else {
            return Ok(None);
        };
        let mut matched: Vec<Option<&Expr>> = vec![None; call.width()];
        for conjunct in conjuncts(condition) {
            let Expr::BinaryOp {
                left,
                op: BinaryOperator::Eq,
                right,
            } = conjunct
            else {
                return Ok(None);
            };
            let (position, value) = match (call.column(left), call.column(right)) {
                (Some(position), None) => (position, right.as_ref()),
                (None, Some(position)) => (position, left.as_ref()),
                _ => return Ok(None),
            };
            if !call.reads_outside(value) || matched[position].replace(value).is_some() {
                return Ok(None);
            }
        }
        let tested: Vec<usize> = (0..matched.len())
            .filter(|position| matched[*position].is_some())
            .collect();
        if tested.len() < call.width() {
            return Ok(Some(format!(
                "`{expression}`, which leaves {} unmatched",
                call.untested(&tested)
            )));
        }
        let values = matched
            .iter()
            .flatten()
            .map(|value| unnested(value).to_string());
        let row = if call.width() == 1 {
            values.collect::<String>()
        } else {
            format!("({})", values.collect::<Vec<_>>().join(", "))
        };
        Ok(Some(format!(
            "`{expression}` in place of `{}`",
            call.standard(&row, false)
        )))
    }
}

/// Whether the select-list item `item` leaves the rows `EXISTS` counts as
/// the `FROM` item gives them, a wildcard, a column or a literal.
fn projects_nothing_aggregated(item: &SelectItem) -> bool {
    match item {
        SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..) => true,
        _ => item_expression(item).is_some_and(|expression| {
            matches!(
                unnested(expression),
                Expr::Value(_) | Expr::Identifier(_) | Expr::CompoundIdentifier(_)
            )
        }),
    }
}

impl<DB: DatabaseLike> Visitor for Checks<'_, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        match expression {
            Expr::UnaryOp {
                op: UnaryOperator::Not,
                expr,
            } => {
                self.negated.insert(ptr::from_ref(unnested(expr)));
            }
            Expr::Exists {
                subquery,
                negated: false,
            } if !self.negated.contains(&ptr::from_ref(expression)) => {
                match self.check(expression, subquery) {
                    Ok(Some(found)) => self.found.push((found, expression.to_string())),
                    Ok(None) => {}
                    Err(error) => return ControlFlow::Break(error),
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

/// Finds and explains `EXISTS` checks over the rows of a set-returning call.
struct Finder;

impl ExpressionFinder for Finder {
    fn find<DB: DatabaseLike, V: Visit + ?Sized>(
        &self,
        database: &DB,
        node: &V,
    ) -> Result<Vec<(String, String)>, LookupError> {
        let mut checks = Checks {
            database,
            negated: HashSet::new(),
            found: Vec::new(),
        };
        walk(node, &mut checks).break_value().map_or(Ok(()), Err)?;
        Ok(checks.found)
    }

    fn problem(&self) -> &'static str {
        "an existence check spelling membership in the rows of a set-returning call"
    }

    fn resolution(&self) -> &'static str {
        "Test the row of matched values as row IN (SELECT * FROM the call), giving a value for every column the call returns, in the order it returns them."
    }
}

impl<DB: DatabaseLike> SchemaRule for SetCallAsExists<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_schema(&Finder, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for SetCallAsExists<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(&Finder, database, statement, reporter)
    }
}

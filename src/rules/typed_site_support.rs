//! Views, materialized views, policies, table check constraints and SQL and
//! PL/pgSQL function bodies, each walked with the bindings and types
//! PostgreSQL gives its expressions, and reported by the rules that judge an
//! expression by what its operands are.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use std::{cell::OnceCell, fmt::Display};

use sql_traits::{
    errors::LookupError,
    structs::{EmbeddedSql, ExpressionContext, ExpressionScope, IdentifierCase},
    traits::{CheckConstraintLike, DatabaseLike, FunctionLike, PolicyLike, TableLike, ViewLike},
};
use sqlparser::ast::Statement;

use crate::{
    error::{Interruption, PolicySite},
    rules::{
        expression_site_support::body_statements, function_reach_support::is_builtin,
        plpgsql_site_support::plpgsql_sites, policy_support::walked_clauses,
    },
    traits::{Reporter, reporter::signature},
};

/// One finding of a [`TypedFinder`].
pub(crate) struct TypedFinding {
    /// What the site uses, continuing a sentence after "uses".
    pub(crate) found: String,
    /// The corrected shape.
    pub(crate) resolution: String,
}

/// A [`TypedFinding`] located as `L`.
pub(crate) struct Located<L> {
    /// Where the finding sits.
    pub(crate) location: L,
    pub(crate) finding: TypedFinding,
}

/// `located` without its locations.
pub(crate) fn bare<L>(located: Vec<Located<L>>) -> Vec<TypedFinding> {
    located.into_iter().map(|found| found.finding).collect()
}

/// The findings of one walk, each located by `locate`, an equal finding
/// kept once.
pub(crate) struct Findings<L> {
    locate: fn(&dyn Display) -> L,
    found: Vec<Located<L>>,
}

impl<L> Findings<L> {
    /// No findings yet, each to be located by `locate`.
    pub(crate) const fn new(locate: fn(&dyn Display) -> L) -> Self {
        Self {
            locate,
            found: Vec::new(),
        }
    }

    /// Records `finding` at `location`, unless an equal finding is known.
    pub(crate) fn record(&mut self, location: &dyn Display, finding: TypedFinding) {
        if !self
            .found
            .iter()
            .any(|known| known.finding.found == finding.found)
        {
            self.found.push(Located {
                location: (self.locate)(location),
                finding,
            });
        }
    }

    /// The findings recorded, in order.
    pub(crate) fn into_found(self) -> Vec<Located<L>> {
        self.found
    }
}

/// The context typing a node, built when a rule first reads it, so that a
/// rule with nothing to type in the node resolves none of its names.
pub(crate) struct LazyContext<'b, 'n, 'db, DB: DatabaseLike> {
    build: &'b dyn Fn() -> Result<ExpressionContext<'n, 'db, DB>, LookupError>,
    built: OnceCell<ExpressionContext<'n, 'db, DB>>,
}

impl<'b, 'n, 'db, DB: DatabaseLike> LazyContext<'b, 'n, 'db, DB> {
    /// The context `build` makes.
    pub(crate) const fn new(
        build: &'b dyn Fn() -> Result<ExpressionContext<'n, 'db, DB>, LookupError>,
    ) -> Self {
        Self {
            build,
            built: OnceCell::new(),
        }
    }

    /// The context, built on the first call.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving the relations of the node.
    pub(crate) fn get(&self) -> Result<&ExpressionContext<'n, 'db, DB>, LookupError> {
        if let Some(context) = self.built.get() {
            return Ok(context);
        }
        let context = (self.build)()?;
        Ok(self.built.get_or_init(|| context))
    }
}

/// What one rule finds in expressions whose operands it reads through their
/// bindings and types.
pub(crate) trait TypedFinder {
    /// Whether the rule reads table check constraints.
    fn reads_checks(&self) -> bool;

    /// The findings of `node`, whose expressions `context` binds and types.
    /// `clause` holds when `node` is a policy clause, whose top-level
    /// conjuncts filter rows.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving a name of `node` raised.
    fn find<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        context: &LazyContext<'_, '_, '_, DB>,
        node: &V,
        clause: bool,
    ) -> Result<Vec<TypedFinding>, LookupError>;

    /// The findings of `node` in the body of `function`, for a finder whose
    /// answer depends on the settings the function runs under.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving a name of `node` raised.
    fn find_in_body<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        _function: &DB::Function,
        context: &LazyContext<'_, '_, '_, DB>,
        node: &V,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        self.find(truths, context, node, false)
    }

    /// Why a finding is a problem, continuing its sentence.
    fn problem(&self) -> &'static str;
}

/// Reports the findings of views, materialized views, policies, table check
/// constraints when the finder reads them, and SQL and PL/pgSQL function
/// bodies.
pub(crate) fn check_typed_sites<DB: DatabaseLike>(
    finder: &impl TypedFinder,
    database: &DB,
    reporter: &mut Reporter<'_, DB>,
) -> Result<(), Interruption> {
    let truths = reporter.truths();
    let problem = finder.problem();
    for view in database.views() {
        let build = || ExpressionContext::new(view.definition(), database, IdentifierCase::Folded);
        let context = LazyContext::new(&build);
        for finding in finder.find(truths, &context, view.definition(), false)? {
            reporter.view(
                view,
                format!(
                    "View '{}' uses {}, {problem}.",
                    view.view_name(),
                    finding.found
                ),
                finding.resolution,
            )?;
        }
    }
    for view in database.materialized_views() {
        let build = || ExpressionContext::new(view.definition(), database, IdentifierCase::Folded);
        let context = LazyContext::new(&build);
        for finding in finder.find(truths, &context, view.definition(), false)? {
            reporter.materialized_view(
                view,
                format!(
                    "Materialized view '{}' uses {}, {problem}.",
                    view.view_name(),
                    finding.found
                ),
                finding.resolution,
            )?;
        }
    }
    for table in database.tables() {
        let scope = ExpressionScope::Table(table);
        for policy in table.policies(database)? {
            for (clause, expression) in walked_clauses(database, policy)? {
                let Some(expression) = expression else {
                    continue;
                };
                let build = || {
                    ExpressionContext::for_expression(
                        expression,
                        &scope,
                        database,
                        IdentifierCase::Folded,
                    )
                };
                let context = LazyContext::new(&build);
                for finding in finder.find(truths, &context, expression, true)? {
                    let message = format!(
                        "Policy '{}' on '{}' uses {} in its {clause} clause, {problem}.",
                        policy.name(),
                        table.table_name(),
                        finding.found
                    );
                    reporter.policies(
                        vec![PolicySite {
                            table: Box::new(table.clone()),
                            policy: Box::new(policy.clone()),
                            clause,
                            expression: finding.found,
                        }],
                        message,
                        finding.resolution,
                    )?;
                }
            }
        }
        if !finder.reads_checks() {
            continue;
        }
        for check in table.check_constraints(database)? {
            let expression = check.expression(database);
            let build = || {
                ExpressionContext::for_expression(
                    expression,
                    &scope,
                    database,
                    IdentifierCase::Folded,
                )
            };
            let context = LazyContext::new(&build);
            for finding in finder.find(truths, &context, expression, false)? {
                reporter.table(
                    table,
                    format!(
                        "Check `{expression}` on '{}' uses {}, {problem}.",
                        table.table_name(),
                        finding.found
                    ),
                    finding.resolution,
                )?;
            }
        }
    }
    check_function_bodies(finder, database, reporter)
}

/// Reports what `find` answers for `statement` with the context typing it,
/// each finding located by the text it was written as.
///
/// # Errors
///
/// Returns the errors `find` returns.
pub(crate) fn report_statement<DB: DatabaseLike>(
    finder: &impl TypedFinder,
    database: &DB,
    statement: &Statement,
    reporter: &mut Reporter<'_, DB>,
    find: impl FnOnce(
        Truths<'_, DB>,
        &LazyContext<'_, '_, '_, DB>,
    ) -> Result<Vec<Located<String>>, LookupError>,
) -> Result<(), Interruption> {
    let build = || {
        ExpressionContext::for_statement(
            statement,
            &ExpressionScope::Empty,
            database,
            IdentifierCase::Folded,
        )
    };
    let found = find(reporter.truths(), &LazyContext::new(&build))?;
    let problem = finder.problem();
    for Located { location, finding } in found {
        reporter.statement(
            statement,
            location,
            format!("The statement uses {}, {problem}.", finding.found),
            finding.resolution,
        )?;
    }
    Ok(())
}

/// Reports the findings of SQL and PL/pgSQL function bodies.
fn check_function_bodies<DB: DatabaseLike>(
    finder: &impl TypedFinder,
    database: &DB,
    reporter: &mut Reporter<'_, DB>,
) -> Result<(), Interruption> {
    let truths = reporter.truths();
    let problem = finder.problem();
    let functions = database
        .functions()
        .filter(|function| !is_builtin(database, function));
    for function in functions {
        let scope = ExpressionScope::FunctionBody(function);
        let mut findings = Vec::new();
        let mut text = Vec::new();
        if function.stored_language().as_deref() == Some("plpgsql") {
            plpgsql_sites(database, function, |site| {
                let build = || site.context(IdentifierCase::Folded);
                let context = LazyContext::new(&build);
                findings.extend(match site.sql() {
                    EmbeddedSql::Statement(statement) => {
                        finder.find_in_body(truths, function, &context, statement)?
                    }
                    EmbeddedSql::Expression(query) => {
                        finder.find_in_body(truths, function, &context, query)?
                    }
                });
                Ok(())
            })?;
        } else {
            text = body_statements(function);
        }
        let atomic = function.atomic_statements(database)?;
        for statement in text
            .iter()
            .chain(atomic.iter().flat_map(|body| body.iter()))
        {
            let build = || {
                ExpressionContext::for_statement(
                    statement,
                    &scope,
                    database,
                    IdentifierCase::Folded,
                )
            };
            let context = LazyContext::new(&build);
            findings.extend(finder.find_in_body(truths, function, &context, statement)?);
        }
        if let Some(body) = function.body_expression(database)? {
            let build = || {
                ExpressionContext::for_expression(&body, &scope, database, IdentifierCase::Folded)
            };
            let context = LazyContext::new(&build);
            findings.extend(finder.find_in_body(truths, function, &context, body.as_ref())?);
        }
        for finding in findings {
            reporter.function(
                function,
                format!(
                    "Function '{}' uses {}, {problem}.",
                    signature(function, database),
                    finding.found
                ),
                finding.resolution,
            )?;
        }
    }
    Ok(())
}

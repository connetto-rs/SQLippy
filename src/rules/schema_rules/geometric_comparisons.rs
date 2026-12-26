//! Submodule providing the rules that report comparisons of PostgreSQL
//! geometric values.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use std::ops::ControlFlow;

use sql_traits::{
    errors::LookupError,
    structs::{ExpressionContext, ExpressionScope, IdentifierCase, OperatorResolution},
    traits::{DatabaseLike, FunctionLike, OperatorLike},
    utils::walk::walk,
};
use sqlparser::ast::{Expr, Statement, Visitor};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::typed_site_support::{LazyContext, TypedFinder, TypedFinding, check_typed_sites},
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports a comparison of PostgreSQL geometric
/// values that compares one measure of each shape.
///
/// The operators reported are `=`, `<`, `<=`, `>` and `>=` on `box`, `circle`
/// and `path`, `<>` on `circle`, and `<`, `<=`, `>` and `>=` on `lseg`, which
/// compare areas, point counts and lengths, so `box '(2,2),(0,0)' = box
/// '(4,1),(0,0)'` holds on PostgreSQL. Every construct
/// PostgreSQL resolves to one of them is reported, `IN`, `IS DISTINCT FROM`,
/// `= ANY`, `BETWEEN`, a simple `CASE` and `NULLIF` included. The rule reads
/// views, materialized views, policies, table check constraints, SQL and
/// PL/pgSQL function bodies and, as a query rule, statements.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = GeometricMeasureComparison::default().into();
/// let by_area = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (b BOX); CREATE VIEW v AS SELECT b FROM t WHERE b = box '(1,1),(0,0)';",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&by_area).is_err());
/// let explicit = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (b BOX); CREATE VIEW v AS SELECT b FROM t WHERE area(b) = 1;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&explicit).is_ok());
/// ```
pub struct GeometricMeasureComparison<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for GeometricMeasureComparison<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<GeometricMeasureComparison<DB>> for GenericConstrainer<DB> {
    fn from(rule: GeometricMeasureComparison<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(GeometricMeasureComparison::default()));
        constrainer
    }
}

impl<DB> Rule for GeometricMeasureComparison<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(GeometricMeasureComparison),
            group: LintGroup::Suspicious,
            rationale: "PostgreSQL compares boxes and circles by area, paths by point count and line segments by length, so two different shapes of the same size compare equal.",
            source: Some("https://www.postgresql.org/docs/current/functions-geometry.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE zones (id INT PRIMARY KEY, bounds BOX);\n\
SELECT id FROM zones WHERE bounds = box '(1,1),(0,0)';",
                good: "CREATE TABLE zones (id INT PRIMARY KEY, bounds BOX);\n\
SELECT id FROM zones WHERE bounds ~= box '(1,1),(0,0)';",
            },
        };
        &METADATA
    }
}

/// Struct defining a rule that reports an equality of PostgreSQL geometric
/// values that uses PostgreSQL's fixed tolerance.
///
/// The operators reported are `~=` on `point`, `box`, `polygon` and
/// `circle`, `=` on `lseg` and `line`, and `<>` on `point` and `lseg`. They
/// count values within 1e-6 of each other as equal, whatever the scale of
/// the coordinates, so `point(0,0) ~= point(0.0000007,0)` and
/// `point(0.0000007,0) ~= point(0.0000014,0)` hold while `point(0,0) ~=
/// point(0.0000014,0)` does not. Every construct PostgreSQL resolves to one
/// of them is reported, `IN`, `IS DISTINCT FROM`, `= ANY`, a simple `CASE`
/// and `NULLIF` included. The rule reads views, materialized views,
/// policies, table check constraints, SQL and PL/pgSQL function bodies and,
/// as a query rule, statements.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = FuzzyGeometricEquality::default().into();
/// let fuzzy = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (pt POINT); CREATE VIEW v AS SELECT pt FROM t WHERE pt ~= point '(0,0)';",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&fuzzy).is_err());
/// let distance = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (pt POINT); CREATE VIEW v AS SELECT pt FROM t WHERE pt <-> point '(0,0)' < 0.001;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&distance).is_ok());
/// ```
pub struct FuzzyGeometricEquality<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for FuzzyGeometricEquality<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<FuzzyGeometricEquality<DB>> for GenericConstrainer<DB> {
    fn from(rule: FuzzyGeometricEquality<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(FuzzyGeometricEquality::default()));
        constrainer
    }
}

impl<DB> Rule for FuzzyGeometricEquality<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(FuzzyGeometricEquality),
            group: LintGroup::Pedantic,
            rationale: "PostgreSQL's geometric equality counts values within an absolute 1e-6 of each other as equal, a tolerance that ignores the scale of the coordinates and makes equality not transitive.",
            source: Some(
                "https://github.com/postgres/postgres/blob/master/src/include/utils/geo_decls.h",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE stops (id INT PRIMARY KEY, location POINT);\n\
SELECT id FROM stops WHERE location ~= point '(0,0)';",
                good: "CREATE TABLE stops (id INT PRIMARY KEY, location POINT);\n\
SELECT id FROM stops WHERE location <-> point '(0,0)' < 0.001;",
            },
        };
        &METADATA
    }
}

/// What a built-in geometric comparison compares.
#[derive(Clone, Copy)]
enum Compared {
    /// One measure of each shape, described as `compares areas`.
    Measure(&'static str),
    /// The values within PostgreSQL's fixed tolerance.
    Tolerance,
}

/// The type a `pg_catalog` function implementing a geometric operator
/// compares and what it compares, or `None` for any other function.
fn compared(function: &str) -> Option<(&'static str, Compared)> {
    let areas = Compared::Measure("compares areas");
    Some(match function {
        "box_eq" | "box_lt" | "box_le" | "box_gt" | "box_ge" => ("box", areas),
        "circle_eq" | "circle_ne" | "circle_lt" | "circle_le" | "circle_gt" | "circle_ge" => {
            ("circle", areas)
        }
        "path_n_eq" | "path_n_lt" | "path_n_le" | "path_n_gt" | "path_n_ge" => {
            ("path", Compared::Measure("compares point counts"))
        }
        "lseg_lt" | "lseg_le" | "lseg_gt" | "lseg_ge" => {
            ("lseg", Compared::Measure("compares lengths"))
        }
        "point_eq" | "point_ne" => ("point", Compared::Tolerance),
        "box_same" => ("box", Compared::Tolerance),
        "circle_same" => ("circle", Compared::Tolerance),
        "poly_same" => ("polygon", Compared::Tolerance),
        "lseg_eq" | "lseg_ne" => ("lseg", Compared::Tolerance),
        "line_eq" => ("line", Compared::Tolerance),
        _ => return None,
    })
}

/// The rule a finder serves.
#[derive(Clone, Copy)]
enum Judged {
    /// [`GeometricMeasureComparison`].
    Measures,
    /// [`FuzzyGeometricEquality`].
    Tolerances,
}

impl Judged {
    /// How a finding of this rule describes what `compared` compares, or
    /// `None` when the rule does not report it.
    fn describe(self, compared: Compared) -> Option<&'static str> {
        match (self, compared) {
            (Self::Measures, Compared::Measure(description)) => Some(description),
            (Self::Tolerances, Compared::Tolerance) => {
                Some("compares within a fixed tolerance of 1e-6")
            }
            _ => None,
        }
    }
}

/// Collects the geometric comparisons one rule reports.
struct Comparisons<'c, 'q, 'db, DB: DatabaseLike> {
    database: &'db DB,
    context: &'c ExpressionContext<'q, 'db, DB>,
    judged: Judged,
    found: Vec<(String, TypedFinding)>,
}

impl<DB: DatabaseLike> Comparisons<'_, '_, '_, DB> {
    /// The finding of the first reported comparison `expression` applies
    /// itself.
    fn inspect(&self, expression: &Expr) -> Result<Option<TypedFinding>, LookupError> {
        if matches!(expression, Expr::Nested(_)) {
            return Ok(None);
        }
        for application in self.context.operators(expression)?.unwrap_or_default() {
            let OperatorResolution::Selected(selected) = application.resolution() else {
                continue;
            };
            let operator = selected.operator();
            let Some(function) = operator
                .implementation(self.database)
                .map(FunctionLike::target_name)
                .filter(|name| name.schema() == Some("pg_catalog"))
            else {
                continue;
            };
            let Some((compared_type, description)) =
                compared(function.name()).and_then(|(compared_type, compared)| {
                    Some((compared_type, self.judged.describe(compared)?))
                })
            else {
                continue;
            };
            let symbol = operator.target_name();
            return Ok(Some(TypedFinding {
                found: format!(
                    "`{expression}`, whose `{compared_type} {} {compared_type}` {description}",
                    symbol.name()
                ),
                resolution: self.resolution(function.name()).to_owned(),
            }));
        }
        Ok(None)
    }

    /// The corrected shape of a comparison implemented by `function`.
    fn resolution(&self, function: &str) -> &'static str {
        match self.judged {
            Judged::Tolerances => {
                "Compare the distance with a tolerance chosen for the data, such as `a <-> b < tolerance`."
            }
            Judged::Measures => match function {
                "box_eq" => {
                    "Write `~=` to test for the same box, or compare `area(a)` with `area(b)` when size is meant."
                }
                "circle_eq" | "circle_ne" => {
                    "Write `~=` to test for the same circle, or compare `area(a)` with `area(b)` when size is meant."
                }
                "path_n_eq" | "path_n_lt" | "path_n_le" | "path_n_gt" | "path_n_ge" => {
                    "Compare `npoints(a)` with `npoints(b)` when the point count is meant, since PostgreSQL has no operator testing two paths for the same points."
                }
                "lseg_lt" | "lseg_le" | "lseg_gt" | "lseg_ge" => {
                    "Compare `length(a)` with `length(b)`."
                }
                _ => "Compare `area(a)` with `area(b)`.",
            },
        }
    }
}

impl<DB: DatabaseLike> Visitor for Comparisons<'_, '_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        match self.inspect(expression) {
            Ok(Some(finding)) => {
                self.found.push((expression.to_string(), finding));
                ControlFlow::Continue(())
            }
            Ok(None) => ControlFlow::Continue(()),
            Err(error) => ControlFlow::Break(error),
        }
    }
}

/// The expressions of `node` the rule `judged` reports, each with its
/// finding.
fn comparisons<DB: DatabaseLike, V: Walk + ?Sized>(
    database: &DB,
    context: &ExpressionContext<'_, '_, DB>,
    node: &V,
    judged: Judged,
) -> Result<Vec<(String, TypedFinding)>, LookupError> {
    let mut comparisons = Comparisons {
        database,
        context,
        judged,
        found: Vec::new(),
    };
    if let ControlFlow::Break(error) = walk(node, &mut comparisons) {
        return Err(error);
    }
    Ok(comparisons.found)
}

impl TypedFinder for Judged {
    fn reads_checks(&self) -> bool {
        true
    }

    fn find<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        context: &LazyContext<'_, '_, '_, DB>,
        node: &V,
        _clause: bool,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        let database = truths.database();
        let context = context.get()?;
        Ok(comparisons(database, context, node, *self)?
            .into_iter()
            .map(|(_, finding)| finding)
            .collect())
    }

    fn problem(&self) -> &'static str {
        match self {
            Self::Measures => {
                "so two different shapes of the same size compare equal and ordering ranks shapes by size"
            }
            Self::Tolerances => {
                "so the tolerance ignores the scale of the values and equality is not transitive"
            }
        }
    }
}

/// Reports the comparisons of `statement` the rule `judged` reports.
fn check_statement<DB: DatabaseLike>(
    judged: Judged,
    database: &DB,
    statement: &Statement,
    reporter: &mut Reporter<'_, DB>,
) -> Result<(), Interruption> {
    let context = ExpressionContext::for_statement(
        statement,
        &ExpressionScope::Empty,
        database,
        IdentifierCase::Folded,
    )?;
    let problem = judged.problem();
    for (expression, finding) in comparisons(database, &context, statement, judged)? {
        reporter.statement(
            statement,
            expression,
            format!("The statement uses {}, {problem}.", finding.found),
            finding.resolution,
        )?;
    }
    Ok(())
}

impl<DB: DatabaseLike> SchemaRule for GeometricMeasureComparison<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&Judged::Measures, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for GeometricMeasureComparison<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(Judged::Measures, database, statement, reporter)
    }
}

impl<DB: DatabaseLike> SchemaRule for FuzzyGeometricEquality<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&Judged::Tolerances, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for FuzzyGeometricEquality<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_statement(Judged::Tolerances, database, statement, reporter)
    }
}

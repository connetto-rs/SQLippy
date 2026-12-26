//! Submodule providing the `DuplicatingRecursiveCte` rule.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use std::borrow::Cow;

use sql_traits::{
    errors::LookupError,
    structs::{ExpressionContext, ExpressionScope, IdentifierCase, TargetName},
    traits::{DatabaseLike, FunctionLike, TableLike},
};
use sqlparser::ast::{
    Ident, ObjectNamePart, SelectItem, SelectItemQualifiedWildcardKind, Statement,
};

use crate::{
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        cte_support::{RecursiveItem, same_name, scoped_recursive_items},
        typed_site_support::{
            LazyContext, Located, TypedFinder, TypedFinding, bare, check_typed_sites,
            report_statement,
        },
        walked_relation_support::{Place, Reader, Rows, written_name},
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Finds the `UNION ALL` walks that yield a row once per path reaching it.
struct DuplicatingItems;

/// What the recursive term of a walk projects of the walked relation.
struct Projection<'q, DB: DatabaseLike> {
    /// The walked relation's output each output holds, `None` for an output
    /// reading none.
    held: Vec<Option<usize>>,
    /// Whether `held` lines up with the item's columns by position, which a
    /// wildcard of unknown width breaks.
    aligned: bool,
    /// The projected stored columns as written.
    written: Vec<String>,
    /// The stored tables holding the projected stored columns, each once.
    tables: Vec<&'q DB::Table>,
}

/// What the recursive term of `recursive` projects of `rows`, the relation
/// it reads by `exposed`.
fn projection<'q, DB: DatabaseLike>(
    rows: &Rows<'q, DB>,
    recursive: &RecursiveItem<'_>,
    exposed: &Ident,
) -> Projection<'q, DB> {
    let mut projection = Projection {
        held: Vec::new(),
        aligned: true,
        written: Vec::new(),
        tables: Vec::new(),
    };
    let hold = |projection: &mut Projection<'q, DB>, position: usize, written: String| {
        if let Some((table, _)) = rows.outputs[position].stored {
            projection.written.push(written);
            if !projection.tables.contains(&table) {
                projection.tables.push(table);
            }
        }
        projection.held.push(Some(position));
    };
    for output in &recursive.term.projection {
        match output {
            SelectItem::UnnamedExpr(expression)
            | SelectItem::ExprWithAlias {
                expr: expression, ..
            } => match recursive
                .walked_column(exposed, expression)
                .and_then(|column| rows.position(column))
            {
                Some(position) => hold(&mut projection, position, format!("`{expression}`")),
                None => projection.held.push(None),
            },
            SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::ObjectName(name), _)
                if matches!(name.0.as_slice(), [ObjectNamePart::Identifier(written)] if same_name(written, exposed)) =>
            {
                for (position, output) in rows.outputs.iter().enumerate() {
                    let written = output.name.map_or_else(String::new, |(name, quoted)| {
                        format!("`{exposed}.{}`", TargetName::new(name, quoted))
                    });
                    hold(&mut projection, position, written);
                }
            }
            _ => projection.aligned = false,
        }
    }
    projection
}

/// The duplicating walks of `node`, resolving walked relations on `path`, or
/// on the database's search path when `None`.
fn duplicating<DB: DatabaseLike, V: Walk + ?Sized>(
    truths: Truths<'_, DB>,
    context: &LazyContext<'_, '_, '_, DB>,
    node: &V,
    path: Option<&[(Cow<'_, str>, bool)]>,
) -> Result<Vec<Located<String>>, LookupError> {
    let mut found = Vec::new();
    scoped_recursive_items(node, |item, recursive, items, root| {
        if !recursive.keeps_duplicates {
            return Ok(());
        }
        let Some((factor, exposed, _)) = recursive.walked() else {
            return Ok(());
        };
        let Some(rows) =
            Reader::new(truths, root, context).factor(factor, Place::new(items, path, root))?
        else {
            return Ok(());
        };
        let mut equated = Vec::new();
        let mut joined_positions = Vec::new();
        for (column, working) in recursive.joins(exposed) {
            equated.extend(rows.position(column));
            joined_positions.extend(
                recursive
                    .working_column(working)
                    .and_then(|column| recursive.position(column)),
            );
        }
        if rows
            .keys
            .iter()
            .any(|key| key.iter().all(|position| equated.contains(position)))
        {
            return Ok(());
        }
        let projection = projection(&rows, recursive, exposed);
        let single_key = projection
            .held
            .iter()
            .flatten()
            .any(|position| rows.keys.iter().any(|key| key.as_slice() == [*position]));
        let joined_key = projection.aligned
            && rows.keys.iter().any(|key| {
                key.iter().all(|position| {
                    projection.held.iter().enumerate().any(|(output, held)| {
                        *held == Some(*position) && joined_positions.contains(&output)
                    })
                })
            });
        if !single_key && !joined_key && !projection.written.is_empty() {
            let relation = match rows.table {
                Some(table) => format!("'{}'", table.table_name()),
                None => format!(
                    "'{}', which reads {}",
                    written_name(factor, exposed),
                    quoted_names(&projection.tables)
                ),
            };
            let walk = format!(
                "the recursive `WITH` item '{}' combined with `UNION ALL` and projecting {} of {relation}, which no key of it keeps apart along the walk",
                item.alias.name,
                projection.written.join(", "),
            );
            found.push(Located {
                location: item.to_string(),
                finding: TypedFinding {
                    found: walk,
                    resolution: RESOLUTION.to_owned(),
                },
            });
        }
        Ok(())
    })?;
    Ok(found)
}

/// The names of `tables`, each quoted, separated by commas.
fn quoted_names<T: TableLike>(tables: &[&T]) -> String {
    tables
        .iter()
        .map(|table| format!("'{}'", table.table_name()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The corrected shape.
const RESOLUTION: &str = "Combine the terms with `UNION` and project only the walked key columns, so each reached row is produced once.";

impl TypedFinder for DuplicatingItems {
    fn reads_checks(&self) -> bool {
        false
    }

    fn find<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        context: &LazyContext<'_, '_, '_, DB>,
        node: &V,
        _clause: bool,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        Ok(bare(duplicating(truths, context, node, None)?))
    }

    fn find_in_body<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        function: &DB::Function,
        context: &LazyContext<'_, '_, '_, DB>,
        node: &V,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        let path = function.search_path(truths.database())?;
        Ok(bare(duplicating(truths, context, node, path.as_deref())?))
    }

    fn problem(&self) -> &'static str {
        "so a row reachable by several paths is produced once per path, and the walk grows with the number of paths instead of the number of rows"
    }
}

/// Struct defining a rule that reports a `WITH RECURSIVE` item whose
/// `UNION ALL` walk produces a row once for every path reaching it.
///
/// Under `UNION ALL` each step joins every row the last step produced, so a
/// row of the walked relation reachable along two paths comes out twice, and
/// its descendants twice each. A walk projecting a column some single-column
/// key of the walked relation makes unique, such as a child's primary key in
/// a tree where every row has one parent, reaches each row once. So does a
/// walk projecting every column of a composite key into working-table
/// columns that the next step equates with walked columns, and a walk that
/// equates every column of a key with the working table, field by field or
/// as one row-value equality, which matches at most one row of the walked
/// relation per working row. A walk over an edge table where a child has
/// several parents does not, even projecting its whole `(child, parent)`
/// key, and a layered graph of 20 levels with two parents per node yields
/// 2,097,151 rows for 41 nodes.
/// The rule reads views, materialized views, policies, SQL and PL/pgSQL
/// function bodies, judging a body under the function's own `search_path`,
/// and, as a query rule, statements.
/// The walked relation can be a table, a `WITH` item, a derived table or a
/// view, read down to the stored columns it projects. Its rows keep the keys
/// of the one relation a body reads without a join or a set-returning call,
/// and gain one from `DISTINCT`, `DISTINCT ON`, a plain `GROUP BY` or a set
/// operation without `ALL`. A join, a set-returning call, `UNION ALL` or
/// grouping sets can yield a row more than once, so they leave no key.
/// Findings require a projected bare column of a stored table, including
/// columns expanded from a qualified wildcard. Constant-only projections are
/// outside this scope.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = DuplicatingRecursiveCte::default().into();
/// let edges = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE edges (child INT, parent INT, PRIMARY KEY (child, parent));
///      CREATE VIEW below AS WITH RECURSIVE r(id) AS (SELECT 0
///        UNION ALL SELECT e.child FROM edges AS e JOIN r ON e.parent = r.id) SELECT id FROM r;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&edges).is_err());
/// let tree = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT);
///      CREATE VIEW below AS WITH RECURSIVE r(id) AS (SELECT 1
///        UNION ALL SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&tree).is_ok());
/// ```
pub struct DuplicatingRecursiveCte<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for DuplicatingRecursiveCte<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<DuplicatingRecursiveCte<DB>> for GenericConstrainer<DB> {
    fn from(rule: DuplicatingRecursiveCte<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(DuplicatingRecursiveCte::default()));
        constrainer
    }
}

impl<DB> Rule for DuplicatingRecursiveCte<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(DuplicatingRecursiveCte),
            group: LintGroup::Perf,
            rationale: "A UNION ALL walk keeps every row each step produces, so a row reachable along several paths, and every row below it, comes out once per path, and over a graph where children have several parents the rows grow with the number of paths rather than the number of rows.",
            source: Some(
                "https://www.postgresql.org/docs/18/queries-with.html#QUERIES-WITH-RECURSIVE",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE dag_edges (child INT, parent INT, PRIMARY KEY (child, parent));\n\
CREATE INDEX dag_edges_parent ON dag_edges (parent);\n\
CREATE VIEW below_root AS WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM dag_edges AS e JOIN r ON e.parent = r.id) SELECT id FROM r;",
                good: "CREATE TABLE dag_edges (child INT, parent INT, PRIMARY KEY (child, parent));\n\
CREATE INDEX dag_edges_parent ON dag_edges (parent);\n\
CREATE VIEW below_root AS WITH RECURSIVE r(id) AS (SELECT 0 UNION SELECT e.child FROM dag_edges AS e JOIN r ON e.parent = r.id) SELECT id FROM r;",
            },
        };
        &METADATA
    }
}

impl<DB: DatabaseLike> SchemaRule for DuplicatingRecursiveCte<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&DuplicatingItems, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for DuplicatingRecursiveCte<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let build = || {
            ExpressionContext::for_statement(
                statement,
                &ExpressionScope::Empty,
                database,
                IdentifierCase::Folded,
            )
        };
        let context = LazyContext::new(&build);
        let found = duplicating(reporter.truths(), &context, statement, None)?;
        report_statement(&DuplicatingItems, statement, found, reporter)
    }
}

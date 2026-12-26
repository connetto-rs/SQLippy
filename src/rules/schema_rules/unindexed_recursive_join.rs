//! Submodule providing the `UnindexedRecursiveJoin` rule.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use std::borrow::Cow;

use sql_traits::{
    errors::LookupError,
    structs::{ExpressionContext, ExpressionScope, IdentifierCase},
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, FunctionLike, TableLike, ViewLike},
};
use sqlparser::ast::Statement;

use crate::{
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        cte_support::scoped_recursive_items,
        index_support::{indexed, snapshot_indexed},
        typed_site_support::{
            LazyContext, Located, TypedFinder, TypedFinding, bare, check_typed_sites,
            report_statement,
        },
        walked_relation_support::{Fence, Leaf, Place, Reader, written_name},
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Finds the recursive walks that join the walked table on no index.
struct UnindexedJoins;

/// What a step joining on one column of the walked relation is left with
/// when no index serves it.
enum Verdict<'q, DB: DatabaseLike> {
    /// PostgreSQL evaluates the relation whole for this reason.
    Fenced(Fence),
    /// The lookup reaches this stored column, which no index leads with.
    Unindexed(Leaf<'q, DB>),
    /// Every stored column the lookup reaches without an index hosts a
    /// single-column foreign key, which `unindexed_foreign_key` reports.
    HandedOff,
}

/// Whether `column` of `table` hosts a single-column foreign key.
fn hosts_foreign_key<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    column: &DB::Column,
) -> Result<bool, LookupError> {
    for foreign_key in table.foreign_keys(database)? {
        if foreign_key.host_column(database)? == Some(column) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What a step joining on `leaves`, the stored columns one join column
/// reaches, is left with, `None` when an index serves every one of them.
fn judge_leaves<'q, DB: DatabaseLike>(
    database: &DB,
    leaves: &[Leaf<'q, DB>],
) -> Result<Option<Verdict<'q, DB>>, LookupError> {
    let mut handed_off = false;
    for leaf in leaves {
        match leaf {
            Leaf::Column(table, column) => {
                if indexed(database, table, column)? {
                    continue;
                }
                if !hosts_foreign_key(database, table, column)? {
                    return Ok(Some(Verdict::Unindexed(leaf.clone())));
                }
                handed_off = true;
            }
            Leaf::Snapshot(view, name, quoted) => {
                if !snapshot_indexed(database, view, name, *quoted)? {
                    return Ok(Some(Verdict::Unindexed(leaf.clone())));
                }
            }
        }
    }
    Ok(handed_off.then_some(Verdict::HandedOff))
}

/// The unindexed recursive joins of `node`, resolving walked relations on
/// `path`, or on the database's search path when `None`.
fn unindexed<DB: DatabaseLike, V: Walk + ?Sized>(
    truths: Truths<'_, DB>,
    context: &LazyContext<'_, '_, '_, DB>,
    node: &V,
    path: Option<&[(Cow<'_, str>, bool)]>,
) -> Result<Vec<Located<String>>, LookupError> {
    let database = truths.database();
    let mut found = Vec::new();
    scoped_recursive_items(node, |item, recursive, items, root| {
        let Some((factor, exposed, _)) = recursive.walked() else {
            return Ok(());
        };
        let rows =
            Reader::new(truths, root, context).factor(factor, Place::new(items, path, root))?;
        let Some(rows) = rows else {
            return Ok(());
        };
        let mut verdict = None;
        for (column, _) in recursive.joins(exposed) {
            let Some(output) = rows
                .position(column)
                .map(|position| &rows.outputs[position])
            else {
                continue;
            };
            if output.leaves.is_empty() {
                continue;
            }
            let judged = match rows.fence.or(output.fence) {
                Some(fence) => Verdict::Fenced(fence),
                None => match judge_leaves(database, &output.leaves)? {
                    Some(judged) => judged,
                    None => return Ok(()),
                },
            };
            verdict.get_or_insert(judged);
        }
        let relation = written_name(factor, exposed);
        let joined = match verdict {
            Some(Verdict::Fenced(fence)) => format!(
                "to '{relation}', which PostgreSQL evaluates whole on every step because {fence}"
            ),
            Some(Verdict::Unindexed(leaf)) => {
                let (holder, column) = match leaf {
                    Leaf::Column(table, column) => (table.table_name(), column.column_name()),
                    Leaf::Snapshot(view, name, _) => (view.view_name(), name),
                };
                if rows.table.is_some() || rows.snapshot.is_some() {
                    format!("to '{holder}' on '{column}', which no index of '{holder}' leads with")
                } else {
                    format!(
                        "to '{relation}', which reads '{holder}', on '{column}', which no index of '{holder}' leads with"
                    )
                }
            }
            Some(Verdict::HandedOff) | None => return Ok(()),
        };
        found.push(Located {
            location: item.to_string(),
            finding: TypedFinding {
                found: format!(
                    "the recursive `WITH` item '{}' joining its working table {joined}",
                    item.alias.name
                ),
                resolution: RESOLUTION.to_owned(),
            },
        });
        Ok(())
    })?;
    Ok(found)
}

/// The corrected shape.
const RESOLUTION: &str = "Create an index on the walked table leading with the column the recursive term joins on, and keep a view, derived table or `WITH` item in between simple enough for PostgreSQL to pull up into the recursive term.";

impl TypedFinder for UnindexedJoins {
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
        Ok(bare(unindexed(truths, context, node, None)?))
    }

    fn find_in_body<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        function: &DB::Function,
        context: &LazyContext<'_, '_, '_, DB>,
        node: &V,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        let path = function.search_path(truths.database())?;
        Ok(bare(unindexed(truths, context, node, path.as_deref())?))
    }

    fn problem(&self) -> &'static str {
        "so every step of the walk scans the whole table"
    }
}

/// Struct defining a rule that reports a `WITH RECURSIVE` item whose
/// recursive term joins the walked relation on a column no index serves.
///
/// Each step of a recursive walk joins the rows the last step produced to
/// the walked relation, so without an index leading with the join column every
/// step scans the table. Walking a 111-row subtree of 200,000 groups took
/// 26.8 ms with a hash join scanning the table on each of three steps, and
/// 0.120 ms with an index on the parent column. A view, derived table or
/// `WITH` item between the walk and the table reaches the table's indexes
/// only when PostgreSQL pulls it up into the recursive term. One it
/// evaluates whole, such as a `DISTINCT` view or a `MATERIALIZED` item, is
/// scanned on every step whatever indexes exist, and is reported for that.
/// A materialized view is judged on its own indexes. A join column that is
/// a single-column foreign key is left to `unindexed_foreign_key`, so it is
/// reported once, and a join column the relation computes is out of reach.
/// The rule reads views, materialized views, policies, SQL and PL/pgSQL
/// function bodies, judging a body under the function's own `search_path`,
/// and, as a query rule, statements.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
/// let walk = "CREATE VIEW below AS WITH RECURSIVE r(id) AS (SELECT 1
///     UNION SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;";
/// let scanned = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT); {walk}"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&scanned).is_err());
/// let indexed = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT);
///      CREATE INDEX groups_parent ON groups (parent_id); {walk}"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&indexed).is_ok());
/// ```
pub struct UnindexedRecursiveJoin<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for UnindexedRecursiveJoin<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<UnindexedRecursiveJoin<DB>> for GenericConstrainer<DB> {
    fn from(rule: UnindexedRecursiveJoin<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(UnindexedRecursiveJoin::default()));
        constrainer
    }
}

impl<DB> Rule for UnindexedRecursiveJoin<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(UnindexedRecursiveJoin),
            group: LintGroup::Perf,
            rationale: "Each step of a recursive walk joins the rows found so far to the walked table, so without an index leading with the join column every step scans the table, and a 111-row subtree of 200,000 groups took 26.8 ms instead of 0.120 ms.",
            source: Some(
                "https://www.postgresql.org/docs/18/queries-with.html#QUERIES-WITH-RECURSIVE",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT);\n\
CREATE VIEW below_one AS WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;",
                good: "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT);\n\
CREATE INDEX groups_parent ON groups (parent_id);\n\
CREATE VIEW below_one AS WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;",
            },
        };
        &METADATA
    }
}

impl<DB: DatabaseLike> SchemaRule for UnindexedRecursiveJoin<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&UnindexedJoins, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for UnindexedRecursiveJoin<DB> {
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
        let found = unindexed(reporter.truths(), &context, statement, None)?;
        report_statement(&UnindexedJoins, statement, found, reporter)
    }
}

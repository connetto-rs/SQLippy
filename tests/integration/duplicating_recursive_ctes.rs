//! `UNION ALL` walks that produce a row once per path reaching it, observed
//! through the public constrainer API. The behaviour each rule cites was
//! measured on PostgreSQL 18, and the reads through `WITH` items, derived
//! tables and views also on PostgreSQL 17.

use crate::rule_findings::{findings, statement, statement_findings};
use sql_traits::errors::LookupError;
use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT);
    CREATE TABLE dag_edges (child INT, parent INT, PRIMARY KEY (child, parent));
    CREATE TABLE links (child INT NOT NULL, parent INT);
    CREATE UNIQUE INDEX links_child ON links (child);
    CREATE TABLE deferred_groups (id INT, parent_id INT, PRIMARY KEY (id) DEFERRABLE);
    CREATE TABLE deferred_links (child INT NOT NULL UNIQUE DEFERRABLE, parent INT);
    CREATE TABLE procedures (namespace_id INT, id INT, parent_namespace_id INT, parent_id INT,
        PRIMARY KEY (namespace_id, id),
        FOREIGN KEY (parent_namespace_id, parent_id) REFERENCES procedures (namespace_id, id));
    CREATE VIEW edge_view AS SELECT child, parent FROM dag_edges;
    CREATE VIEW renamed_edges (below, above) AS SELECT child, parent FROM dag_edges;
    CREATE MATERIALIZED VIEW edge_snapshot AS SELECT child, parent FROM dag_edges;";

fn duplicating(sql: &str) -> Vec<String> {
    let constrainer: GenericConstrainer<ParserDB> = DuplicatingRecursiveCte::default().into();
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA).expect("schema parses");
    statement_findings(&constrainer, &database, sql)
        .into_iter()
        .map(|(rule, level, object)| {
            assert_eq!((rule, level), ("duplicating_recursive_cte", Level::Warn));
            object
        })
        .collect()
}

#[test]
fn a_union_all_walk_over_a_non_unique_column_is_reported() {
    for sql in [
        // 2,097,151 rows over a 20-layer graph of two parents per node, 41 under UNION.
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM dag_edges AS e JOIN r ON e.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT child FROM dag_edges JOIN r ON parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id, depth) AS (SELECT 0, 0 UNION ALL SELECT e.child, r.depth + 1 FROM dag_edges AS e JOIN r ON e.parent = r.id WHERE r.depth < 20) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM public.dag_edges AS e, r WHERE e.parent = r.id) SELECT id FROM r",
        // Upward over a graph, the joined child column is no key on its own.
        "WITH RECURSIVE r(id) AS (SELECT 40 UNION ALL SELECT e.parent FROM dag_edges AS e JOIN r ON e.child = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 6 UNION ALL SELECT g.parent_id FROM deferred_groups AS g JOIN r ON g.id = r.id WHERE g.parent_id IS NOT NULL) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 6 UNION ALL SELECT l.parent FROM deferred_links AS l JOIN r ON l.child = r.id WHERE l.parent IS NOT NULL) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION ALL SELECT g.id FROM deferred_groups AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT l.child FROM deferred_links AS l JOIN r ON l.parent = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql).len(), 1, "{sql}");
    }
}

#[test]
fn a_walk_that_reaches_each_row_once_passes() {
    for sql in [
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION ALL SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT l.child FROM links AS l JOIN r ON l.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION SELECT e.child FROM dag_edges AS e JOIN r ON e.parent = r.id) SELECT id FROM r",
        // The walked name reads the sibling item, not the table.
        "WITH RECURSIVE dag_edges(child, parent) AS (SELECT 1, 0), r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM dag_edges AS e JOIN r ON e.parent = r.id) SELECT id FROM r",
        // Two walked relations are out of the rule's reach.
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM dag_edges AS e JOIN r ON e.parent = r.id JOIN groups AS g ON g.id = e.child) SELECT id FROM r",
        // 3 rows, each step joins one row by the primary key.
        "WITH RECURSIVE r(id) AS (SELECT 6 UNION ALL SELECT g.parent_id FROM groups AS g JOIN r ON g.id = r.id WHERE g.parent_id IS NOT NULL) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 6 UNION ALL SELECT g.parent_id FROM groups AS g, r WHERE r.id = g.id) SELECT id FROM r",
        // 2 rows, the walked name reads the item body's own WITH.
        "WITH RECURSIVE r(id) AS (WITH dag_edges(child, parent) AS (VALUES (1, 0)) SELECT 0 UNION ALL SELECT e.child FROM dag_edges AS e JOIN r ON e.parent = r.id) SELECT id FROM r",
        // 6 rows for 6 groups, the walked name reads the recursive term's own WITH over the keyed tree.
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL (WITH dag_edges(child, parent) AS (SELECT id, parent_id FROM groups) SELECT e.child FROM dag_edges AS e JOIN r ON e.parent = r.id)) SELECT id FROM r",
        // PostgreSQL refuses a name of four parts, so no table is walked.
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM postgres.public.dag_edges.extra e JOIN r ON e.parent = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn resolved_aliases_wildcards_and_catalog_names_report_walked_columns() {
    for sql in [
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM postgres.public.dag_edges e JOIN r ON e.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id, parent) AS (SELECT 0, 0 UNION ALL SELECT e.* FROM dag_edges e JOIN r ON e.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.renamed AS next_id FROM dag_edges e(renamed, parent) JOIN r ON e.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id, parent) AS (SELECT 0, 0 UNION ALL SELECT e.* FROM dag_edges e(renamed) JOIN r ON e.parent = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql).len(), 1, "{sql}");
    }
}

#[test]
fn aliases_and_wildcards_preserve_single_column_keys() {
    for sql in [
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION ALL SELECT g.renamed FROM groups g(renamed) JOIN r ON g.parent_id = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id, parent) AS (SELECT 1, 0 UNION ALL SELECT g.* FROM groups g JOIN r ON g.parent_id = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 6 UNION ALL SELECT g.parent_id FROM groups g(renamed) JOIN r ON g.renamed = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn a_walk_keeping_a_composite_key_apart_passes() {
    for sql in [
        // Upward, each step joins at most one row through the whole key.
        "WITH RECURSIVE line(namespace_id, id, parent_namespace_id, parent_id) AS (SELECT 1, 6, 1, 3 UNION ALL SELECT run.namespace_id, run.id, run.parent_namespace_id, run.parent_id FROM procedures run JOIN line ON (run.namespace_id, run.id) = (line.parent_namespace_id, line.parent_id)) SELECT id FROM line",
        "WITH RECURSIVE line(namespace_id, id, parent_namespace_id, parent_id) AS (SELECT 1, 6, 1, 3 UNION ALL SELECT run.namespace_id, run.id, run.parent_namespace_id, run.parent_id FROM procedures run JOIN line ON run.namespace_id = line.parent_namespace_id AND run.id = line.parent_id) SELECT id FROM line",
        "WITH RECURSIVE line(namespace_id, id, parent_namespace_id, parent_id) AS (SELECT 1, 6, 1, 3 UNION ALL SELECT run.* FROM procedures run, line WHERE (line.parent_namespace_id, line.parent_id) = (run.namespace_id, run.id)) SELECT id FROM line",
        // Downward, the next step joins on the working columns holding the whole key.
        "WITH RECURSIVE below(namespace_id, id) AS (SELECT 1, 1 UNION ALL SELECT run.namespace_id, run.id FROM procedures run JOIN below ON (run.parent_namespace_id, run.parent_id) = (below.namespace_id, below.id)) SELECT id FROM below",
        "WITH RECURSIVE below(depth, namespace_id, id) AS (SELECT 0, 1, 1 UNION ALL SELECT below.depth + 1, run.namespace_id, run.id FROM procedures run JOIN below ON run.parent_namespace_id = below.namespace_id AND run.parent_id = below.id WHERE below.depth < 20) SELECT id FROM below",
    ] {
        assert_eq!(duplicating(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn a_walk_holding_part_of_a_composite_key_is_reported() {
    for sql in [
        // Upward, `id` alone matches one row in each namespace.
        "WITH RECURSIVE line(namespace_id, id, parent_namespace_id, parent_id) AS (SELECT 1, 6, 1, 3 UNION ALL SELECT run.* FROM procedures run JOIN line ON run.id = line.parent_id) SELECT id FROM line",
        // Downward, the step joins on the working `id` only.
        "WITH RECURSIVE below(namespace_id, id) AS (SELECT 1, 1 UNION ALL SELECT run.namespace_id, run.id FROM procedures run JOIN below ON run.parent_id = below.id) SELECT id FROM below",
        // Downward, the working columns the step joins on hold the parent pair, no key.
        "WITH RECURSIVE below(namespace_id, id, parent_namespace_id, parent_id) AS (SELECT 1, 1, 1, 0 UNION ALL SELECT run.* FROM procedures run JOIN below ON (run.parent_namespace_id, run.parent_id) = (below.parent_namespace_id, below.parent_id)) SELECT id FROM below",
        // Over a graph the whole edge key is projected, yet the step joins on `child` alone.
        "WITH RECURSIVE r(id, parent) AS (SELECT 0, 0 UNION ALL SELECT e.child, e.parent FROM dag_edges e JOIN r ON e.parent = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql).len(), 1, "{sql}");
    }
}

#[test]
fn a_keyed_tree_behind_a_derived_table_or_view_is_not_reported() {
    let constrainer: GenericConstrainer<ParserDB> = DuplicatingRecursiveCte::default().into();
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!("{SCHEMA} CREATE VIEW group_view AS SELECT id, parent_id FROM groups;"),
    )
    .expect("schema parses");
    for sql in [
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION ALL SELECT g.id FROM (SELECT id, parent_id FROM groups) g JOIN r ON g.parent_id = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION ALL SELECT g.id FROM group_view g JOIN r ON g.parent_id = r.id) SELECT id FROM r",
    ] {
        assert_eq!(
            statement_findings(&constrainer, &database, sql),
            [],
            "{sql}"
        );
    }
}

#[test]
fn a_projection_without_walked_columns_is_outside_the_rule_scope() {
    for sql in [
        "WITH RECURSIVE r(id, depth) AS (SELECT 0, 0 UNION ALL SELECT 1, r.depth + 1 FROM dag_edges e JOIN r ON e.parent = r.id WHERE r.depth < 20) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT r.* FROM dag_edges e JOIN r ON e.parent = r.id WHERE r.id < 0) SELECT id FROM r",
        // A system column is no stored column of the table.
        "WITH RECURSIVE r(id) AS (SELECT 0::oid UNION ALL SELECT e.tableoid FROM dag_edges e JOIN r ON e.parent::oid = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn the_first_schema_on_the_search_path_decides_the_walked_keys() {
    let constrainer: GenericConstrainer<ParserDB> = DuplicatingRecursiveCte::default().into();
    let found = findings(
        &constrainer,
        "duplicating_recursive_cte",
        "CREATE SCHEMA tree;
         CREATE SCHEMA graph;
         CREATE TABLE tree.edges (child INT PRIMARY KEY, parent INT);
         CREATE TABLE graph.edges (child INT, parent INT, PRIMARY KEY (child, parent));
         CREATE FUNCTION tree_first() RETURNS SETOF INT LANGUAGE sql SET search_path = tree, graph AS $$
           WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM edges e JOIN r ON e.parent = r.id) SELECT id FROM r $$;
         CREATE FUNCTION graph_first() RETURNS SETOF INT LANGUAGE sql SET search_path = graph, tree AS $$
           WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT e.child FROM edges e JOIN r ON e.parent = r.id) SELECT id FROM r $$;",
    );
    assert_eq!(
        found
            .iter()
            .map(|(level, object, _)| (*level, object.as_str()))
            .collect::<Vec<_>>(),
        [(Level::Warn, "graph_first()")]
    );
}

#[test]
fn a_function_body_resolves_the_walked_table_on_its_own_search_path() {
    let constrainer: GenericConstrainer<ParserDB> = DuplicatingRecursiveCte::default().into();
    let found = findings(
        &constrainer,
        "duplicating_recursive_cte",
        &format!(
            "{SCHEMA}
             CREATE SCHEMA aps;
             CREATE TABLE aps.dag_edges (child INT PRIMARY KEY, parent INT);
             CREATE FUNCTION public_below(root INT) RETURNS SETOF INT LANGUAGE sql STABLE AS $$
               WITH RECURSIVE r(id) AS (SELECT root UNION ALL SELECT e.child FROM dag_edges e JOIN r ON e.parent = r.id) SELECT id FROM r $$;
             CREATE FUNCTION aps_below(root INT) RETURNS SETOF INT LANGUAGE sql STABLE SET search_path = aps AS $$
               WITH RECURSIVE r(id) AS (SELECT root UNION ALL SELECT e.child FROM dag_edges e JOIN r ON e.parent = r.id) SELECT id FROM r $$;
             CREATE FUNCTION plpgsql_below(root INT) RETURNS SETOF INT LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
             BEGIN
               RETURN QUERY WITH RECURSIVE r(id) AS (SELECT root UNION ALL SELECT e.child FROM public.dag_edges e JOIN r ON e.parent = r.id) SELECT id FROM r;
             END $$;"
        ),
    );
    let mut objects: Vec<&str> = found
        .iter()
        .map(|(level, object, message)| {
            assert_eq!(*level, Level::Warn);
            assert!(message.contains("`e.child` of 'dag_edges'"), "{message}");
            object.as_str()
        })
        .collect();
    objects.sort_unstable();
    assert_eq!(objects, ["plpgsql_below(INT)", "public_below(INT)"]);
}

#[test]
fn a_walk_over_a_relation_reading_a_non_unique_column_is_reported() {
    for sql in [
        // 7 rows for 5 ids each, the relation yields the rows of dag_edges.
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL (WITH groups AS (SELECT child AS id, parent AS parent_id FROM dag_edges) SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id)) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (WITH ups AS (SELECT child, parent FROM dag_edges) SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT child, parent FROM dag_edges), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH ups AS (SELECT child, parent FROM dag_edges) SELECT id FROM (WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r) AS walk",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM (SELECT child, parent FROM dag_edges) AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM edge_view AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups(below, above) AS (SELECT child, parent FROM dag_edges), r(id) AS (SELECT 0 UNION ALL SELECT u.below FROM ups AS u JOIN r ON u.above = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT child, parent FROM dag_edges), r(id) AS (SELECT 0 UNION ALL SELECT u.below FROM ups AS u(below, above) JOIN r ON u.above = r.id) SELECT id FROM r",
        "WITH RECURSIVE a AS (SELECT child, parent FROM dag_edges), b AS (SELECT child, parent FROM a WHERE child > 0), r(id) AS (SELECT 0 UNION ALL SELECT b.child FROM b JOIN r ON b.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT * FROM dag_edges ORDER BY child LIMIT 100), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT DISTINCT child, parent FROM dag_edges), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM edge_snapshot AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT u.below FROM renamed_edges AS u JOIN r ON u.above = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (WITH inner_edges AS (SELECT child, parent FROM dag_edges) SELECT child, parent FROM inner_edges), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT e.* FROM dag_edges AS e), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL ((WITH g AS (SELECT child, parent FROM dag_edges) SELECT g.child FROM g JOIN r ON g.parent = r.id))) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT public.dag_edges.child, dag_edges.parent FROM public.dag_edges), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql).len(), 1, "{sql}");
    }
}

#[test]
fn a_walk_over_a_body_yielding_a_row_more_than_once_is_reported() {
    for sql in [
        // 7 rows for 5 ids, a join keeps no key of either side.
        "WITH RECURSIVE ups AS (SELECT e.child, e.parent FROM dag_edges AS e JOIN groups AS g ON g.id = e.child), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 17 rows for 6 ids, UNION ALL yields every row of groups twice.
        "WITH RECURSIVE ups AS (SELECT id AS child, parent_id AS parent FROM groups UNION ALL SELECT id, parent_id FROM groups), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 17 rows for 6 ids, the set-returning call yields each row of groups twice.
        "WITH RECURSIVE ups AS (SELECT id AS child, generate_series(1, 2) AS n, parent_id AS parent FROM groups), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 7 rows for 5 ids, ROLLUP yields each child once per grouping.
        "WITH RECURSIVE ups AS (SELECT child, parent FROM dag_edges GROUP BY ROLLUP (child, parent)), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 7 rows for 5 ids, a second relation in FROM leaves no key.
        "WITH RECURSIVE ups AS (SELECT e.child, e.parent FROM dag_edges AS e, unnest(ARRAY[1]) AS n), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql).len(), 1, "{sql}");
    }
}

#[test]
fn a_walk_reading_a_duplicating_sibling_walk_is_reported_with_it() {
    // 15 rows for 5 ids, r reads s once per path s yields.
    let sql = "WITH RECURSIVE s(child, parent) AS (SELECT child, parent FROM dag_edges UNION ALL SELECT d.child, s.parent FROM dag_edges AS d JOIN s ON d.parent = s.child), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM s AS u JOIN r ON u.parent = r.id) SELECT id FROM r";
    assert_eq!(duplicating(sql).len(), 2, "{sql}");
}

#[test]
fn a_walk_over_a_relation_whose_rows_keep_a_key_passes() {
    for sql in [
        // 6 rows for 6 ids, the id key of groups keeps each row apart.
        "WITH RECURSIVE r(id) AS (WITH ups AS (SELECT id AS child, parent_id AS parent FROM groups) SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT id AS child, parent_id AS parent FROM groups), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH ups AS (SELECT id AS child, parent_id AS parent FROM groups) SELECT id FROM (WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r) AS walk",
        "WITH RECURSIVE ups AS MATERIALIZED (SELECT id AS child, parent_id AS parent FROM groups), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT id AS child, parent_id AS parent, row_number() OVER () AS n FROM groups), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 6 rows for 6 ids, a set-returning call inside a scalar subquery yields one value per row.
        "WITH RECURSIVE ups AS (SELECT id AS child, (SELECT generate_series(1, 2) LIMIT 1) AS n, parent_id AS parent FROM groups), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 6 rows for 6 ids, UNION and INTERSECT ALL keep the rows apart.
        "WITH RECURSIVE ups(child) AS (SELECT id FROM groups UNION SELECT id FROM groups), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.child = r.id + 1) SELECT id FROM r",
        "WITH RECURSIVE ups AS ((SELECT id AS child, parent_id AS parent FROM groups) INTERSECT ALL (SELECT id, parent_id FROM groups)), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 5 rows for 5 ids, EXCEPT ALL keeps rows of groups.
        "WITH RECURSIVE ups AS (SELECT id AS child, parent_id AS parent FROM groups EXCEPT ALL SELECT id, parent_id FROM groups WHERE id = 5), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 1 row, a data-modifying item is out of the rule's reach.
        "WITH RECURSIVE ups AS (DELETE FROM dag_edges WHERE false RETURNING child, parent), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // PostgreSQL refuses a relation the schema does not hold, so nothing is walked.
        "WITH RECURSIVE ups AS (SELECT * FROM missing_edges), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 7 rows for 7 ids, a call to a builtin keeps the key of groups.
        "WITH RECURSIVE ups AS (SELECT id AS child, abs(parent_id) AS parent FROM groups), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        // 5 rows for 5 ids, the body keeps one row per child.
        "WITH RECURSIVE ups AS (SELECT DISTINCT ON (child) child, parent FROM dag_edges ORDER BY child, parent), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT child, min(parent) AS parent FROM dag_edges GROUP BY child), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT child, min(parent) AS parent FROM dag_edges GROUP BY 1), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        "WITH RECURSIVE ups AS (SELECT DISTINCT ON (e.child) child, parent FROM dag_edges AS e ORDER BY e.child, parent), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
    ] {
        assert_eq!(duplicating(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn a_call_postgresql_cannot_resolve_in_a_walked_body_fails_the_lookup() {
    let constrainer: GenericConstrainer<ParserDB> = DuplicatingRecursiveCte::default().into();
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA).expect("schema parses");
    // PostgreSQL refuses it as a cross-database reference.
    let diagnostics = constrainer.statement_diagnostics(
        &database,
        &statement(
            "WITH RECURSIVE ups AS (SELECT child, elsewhere.public.f(parent) AS parent FROM dag_edges), r(id) AS (SELECT 0 UNION ALL SELECT u.child FROM ups AS u JOIN r ON u.parent = r.id) SELECT id FROM r",
        ),
    );
    assert!(
        matches!(
            diagnostics.as_slice(),
            [Error::Lookup(LookupError::InvalidObjectName { .. })]
        ),
        "{diagnostics:?}"
    );
}

#[test]
fn a_finding_names_the_relation_and_the_table_it_reads() {
    let constrainer: GenericConstrainer<ParserDB> = DuplicatingRecursiveCte::default().into();
    let found = findings(
        &constrainer,
        "duplicating_recursive_cte",
        &format!(
            "{SCHEMA}
             CREATE VIEW below AS WITH RECURSIVE r(id) AS (SELECT 0 UNION ALL (WITH groups AS (SELECT child AS id, parent AS parent_id FROM dag_edges) SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id)) SELECT id FROM r;"
        ),
    );
    let [(Level::Warn, object, message)] = found.as_slice() else {
        panic!("{found:?}");
    };
    assert_eq!(object, "below");
    assert!(
        message.contains("`g.id` of 'groups', which reads 'dag_edges',"),
        "{message}"
    );
}

#[test]
fn an_item_body_resolves_its_tables_on_the_function_search_path() {
    let constrainer: GenericConstrainer<ParserDB> = DuplicatingRecursiveCte::default().into();
    let found = findings(
        &constrainer,
        "duplicating_recursive_cte",
        &format!(
            "{SCHEMA}
             CREATE SCHEMA aps;
             CREATE TABLE aps.dag_edges (child INT PRIMARY KEY, parent INT);
             CREATE FUNCTION public_below(root INT) RETURNS SETOF INT LANGUAGE sql STABLE AS $$
               WITH RECURSIVE ups AS (SELECT child, parent FROM dag_edges), r(id) AS (SELECT root UNION ALL SELECT u.child FROM ups u JOIN r ON u.parent = r.id) SELECT id FROM r $$;
             CREATE FUNCTION aps_below(root INT) RETURNS SETOF INT LANGUAGE sql STABLE SET search_path = aps AS $$
               WITH RECURSIVE ups AS (SELECT child, parent FROM dag_edges), r(id) AS (SELECT root UNION ALL SELECT u.child FROM ups u JOIN r ON u.parent = r.id) SELECT id FROM r $$;"
        ),
    );
    assert_eq!(
        found
            .iter()
            .map(|(level, object, _)| (*level, object.as_str()))
            .collect::<Vec<_>>(),
        [(Level::Warn, "public_below(INT)")]
    );
}

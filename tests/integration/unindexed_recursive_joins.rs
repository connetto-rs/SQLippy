//! Recursive walks joining the walked table on no index, observed through
//! the public constrainer API. The behaviour each rule cites was measured on
//! PostgreSQL 18.6.

use crate::rule_findings::{findings, statement_findings};
use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT);
    CREATE TABLE teams (id INT PRIMARY KEY, parent_id INT);
    CREATE INDEX teams_parent ON teams (parent_id);
    CREATE TABLE units (id INT PRIMARY KEY, parent_id INT, active BOOLEAN);
    CREATE INDEX units_active_parent ON units (parent_id) WHERE active;
    CREATE INDEX units_parent_plus ON units ((parent_id + 0));
    CREATE TABLE folders (namespace_id INT, id INT, parent_namespace_id INT, parent_id INT,
        PRIMARY KEY (namespace_id, id));
    CREATE TABLE tags (id INT PRIMARY KEY, label TEXT);
    CREATE TABLE more_teams (id INT PRIMARY KEY, parent_id INT);
    CREATE INDEX more_teams_parent ON more_teams (parent_id);
    CREATE TABLE weighted_teams (id INT PRIMARY KEY, parent_id INT, weight BIGINT);
    CREATE INDEX weighted_teams_parent ON weighted_teams (parent_id);
    CREATE TABLE tagged_groups (id INT PRIMARY KEY, parent_id INT, tag_id INT REFERENCES tags (id));
    CREATE VIEW tagged_group_view AS SELECT id, parent_id FROM tagged_groups;
    CREATE MATERIALIZED VIEW misindexed_snapshot AS SELECT id, parent_id FROM groups;
    CREATE INDEX misindexed_snapshot_id ON misindexed_snapshot (id);
    CREATE INDEX misindexed_snapshot_partial ON misindexed_snapshot (parent_id) WHERE id > 0;
    CREATE INDEX misindexed_snapshot_plus ON misindexed_snapshot ((parent_id + 0));
    CREATE VIEW three_teams AS SELECT id, parent_id FROM teams UNION ALL SELECT id, parent_id FROM more_teams UNION ALL SELECT id, parent_id FROM weighted_teams;
    CREATE VIEW group_view AS SELECT id, parent_id FROM groups;
    CREATE VIEW renamed_groups (below, above) AS SELECT id, parent_id FROM groups;
    CREATE VIEW half_indexed AS SELECT id, parent_id FROM teams UNION ALL SELECT id, parent_id FROM groups;
    CREATE MATERIALIZED VIEW group_snapshot AS SELECT id, parent_id FROM groups;
    CREATE VIEW team_view AS SELECT id, parent_id FROM teams;
    CREATE VIEW renamed_teams (below, above) AS SELECT id, parent_id FROM teams;
    CREATE VIEW active_teams AS SELECT id, parent_id FROM teams WHERE id > 0;
    CREATE VIEW tagged_teams AS SELECT t.id, t.parent_id, l.label FROM teams AS t JOIN tags AS l ON l.id = t.id;
    CREATE VIEW sampled_teams AS SELECT id, parent_id FROM teams WHERE random() < 2;
    CREATE VIEW all_teams AS SELECT id, parent_id FROM teams UNION ALL SELECT id, parent_id FROM more_teams;
    CREATE VIEW labelled_teams AS SELECT id, parent_id, 'a' AS kind FROM teams UNION ALL SELECT id, parent_id, 'b' FROM more_teams;
    CREATE MATERIALIZED VIEW indexed_snapshot AS SELECT id, parent_id FROM groups;
    CREATE INDEX indexed_snapshot_parent ON indexed_snapshot (parent_id);
    CREATE VIEW computed_groups AS SELECT id, parent_id + 0 AS parent_id FROM groups;
    CREATE VIEW top_team AS SELECT max(id) AS id, max(parent_id) AS parent_id FROM teams;
    CREATE VIEW distinct_teams AS SELECT DISTINCT id, parent_id FROM teams;
    CREATE VIEW grouped_teams AS SELECT id, parent_id FROM teams GROUP BY id HAVING count(*) > 0;
    CREATE VIEW ordered_teams AS SELECT id, parent_id FROM teams ORDER BY id;
    CREATE VIEW limited_teams AS SELECT id, parent_id FROM teams LIMIT 1000000;
    CREATE VIEW numbered_teams AS SELECT id, parent_id, row_number() OVER () AS n FROM teams;
    CREATE VIEW expanded_teams AS SELECT id, parent_id, generate_series(1, 1) AS n FROM teams;
    CREATE VIEW locked_teams AS SELECT id, parent_id FROM teams FOR UPDATE;
    CREATE VIEW wrapped_teams AS WITH x AS (SELECT id, parent_id FROM teams) SELECT id, parent_id FROM x;
    CREATE VIEW barrier_teams WITH (security_barrier) AS SELECT id, parent_id FROM teams;
    CREATE VIEW random_teams AS SELECT id, parent_id, random() AS x FROM teams;
    CREATE VIEW mixed_teams AS SELECT id, parent_id, 1 AS weight FROM teams UNION ALL SELECT id, parent_id, weight FROM weighted_teams;
    CREATE VIEW deduplicated_teams AS SELECT id, parent_id FROM teams UNION SELECT id, parent_id FROM more_teams;
    CREATE VIEW split_teams AS SELECT id, parent_id FROM teams WHERE id % 2 = 0 UNION ALL SELECT DISTINCT id, parent_id FROM teams WHERE id % 2 = 1;";

fn unindexed(sql: &str) -> Vec<String> {
    let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA).expect("schema parses");
    statement_findings(&constrainer, &database, sql)
        .into_iter()
        .map(|(rule, level, object)| {
            assert_eq!((rule, level), ("unindexed_recursive_join", Level::Warn));
            object
        })
        .collect()
}

#[test]
fn a_join_on_a_column_no_index_leads_with_is_reported() {
    for sql in [
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT g.id FROM groups AS g JOIN r ON r.id = g.parent_id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT g.id FROM groups AS g, r WHERE g.parent_id = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT groups.id FROM groups JOIN r ON parent_id = r.id) SELECT id FROM r",
        // A partial index and an expression index serve neither join.
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT u.id FROM units AS u JOIN r ON u.parent_id = r.id) SELECT id FROM r",
        // A column alias list renames the stored columns by position.
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT g.gid FROM groups AS g(gid, up) JOIN r ON g.up = r.id) SELECT id FROM r",
        // A row-value equality joins field by field.
        "WITH RECURSIVE r(namespace_id, id) AS (SELECT 1, 1 UNION SELECT f.namespace_id, f.id FROM folders AS f JOIN r ON (f.parent_namespace_id, f.parent_id) = (r.namespace_id, r.id)) SELECT id FROM r",
    ] {
        assert_eq!(unindexed(sql).len(), 1, "{sql}");
    }
}

#[test]
fn a_join_an_index_serves_passes() {
    for sql in [
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT t.id FROM teams AS t JOIN r ON t.parent_id = r.id) SELECT id FROM r",
        "WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT t.tid FROM teams AS t(tid, up) JOIN r ON t.up = r.id) SELECT id FROM r",
        // Walking up joins on the primary key.
        "WITH RECURSIVE r(id, parent_id) AS (SELECT id, parent_id FROM groups WHERE id = 3 UNION SELECT g.id, g.parent_id FROM groups AS g JOIN r ON g.id = r.parent_id) SELECT id FROM r",
        "WITH RECURSIVE r(namespace_id, id, parent_namespace_id, parent_id) AS (SELECT 1, 6, 1, 3 UNION SELECT f.* FROM folders AS f JOIN r ON (f.namespace_id, f.id) = (r.parent_namespace_id, r.parent_id)) SELECT id FROM r",
        // Without RECURSIVE nothing is walked.
        "WITH r(id) AS (SELECT g.id FROM groups AS g JOIN teams AS t ON g.parent_id = t.id) SELECT id FROM r",
    ] {
        assert_eq!(unindexed(sql), Vec::<String>::new(), "{sql}");
    }
}

/// A walk from 1000 over 200,000 rows whose `parent_id` is `id / 2`, 8 steps
/// yielding 255 rows, `walked` reading the relation as `g` and joining it on
/// `g.{joined}`.
fn walk(walked: &str, joined: &str) -> String {
    format!(
        "WITH RECURSIVE r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM {walked} JOIN r ON g.{joined} = r.id) SELECT id FROM r"
    )
}

#[test]
fn a_walk_through_a_relation_reading_an_unindexed_column_is_reported() {
    // Measured on PostgreSQL 17 and 18 without an index on groups.parent_id,
    // every step scans all of groups, 164 to 178 ms.
    for sql in [
        walk("group_view AS g", "parent_id"),
        walk("renamed_groups AS g", "above"),
        walk("(SELECT id, parent_id FROM groups) AS g", "parent_id"),
        "WITH RECURSIVE e AS (SELECT id, parent_id FROM groups), r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r".to_owned(),
        "WITH RECURSIVE r(id) AS (SELECT 1000 UNION ALL (WITH e AS (SELECT id, parent_id FROM groups) SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id)) SELECT id FROM r".to_owned(),
        // 247 and 242 ms, both arms scanned on every step.
        walk("half_indexed AS g", "parent_id"),
        // 99 and 158 ms, the materialized view's own rows scanned on every step.
        walk("group_snapshot AS g", "parent_id"),
        // 94 and 140 ms, an index on another column, a partial index and an
        // expression index on the materialized view serve no step.
        walk("misindexed_snapshot AS g", "parent_id"),
        // 98 and 167 ms, a foreign key on another column hands nothing over
        // to `unindexed_foreign_key`.
        walk("tagged_group_view AS g", "parent_id"),
    ] {
        assert_eq!(unindexed(&sql).len(), 1, "{sql}");
    }
}

#[test]
fn a_walk_through_a_relation_postgresql_evaluates_whole_is_reported_whatever_the_index() {
    // Measured on PostgreSQL 17 and 18 with an index on the parent column,
    // every step evaluates the relation whole, 99 to 867 ms against 0.3 to
    // 1.2 ms for a relation pulled up onto the index.
    for sql in [
        walk("distinct_teams AS g", "parent_id"),
        walk("grouped_teams AS g", "parent_id"),
        walk("ordered_teams AS g", "parent_id"),
        walk("limited_teams AS g", "parent_id"),
        walk("numbered_teams AS g", "parent_id"),
        walk("expanded_teams AS g", "parent_id"),
        walk("locked_teams AS g", "parent_id"),
        walk("wrapped_teams AS g", "parent_id"),
        walk("barrier_teams AS g", "parent_id"),
        walk("random_teams AS g", "parent_id"),
        walk("mixed_teams AS g", "parent_id"),
        walk("deduplicated_teams AS g", "parent_id"),
        walk("split_teams AS g", "parent_id"),
        walk("(SELECT id, parent_id FROM teams OFFSET 0) AS g", "parent_id"),
        "WITH RECURSIVE e AS MATERIALIZED (SELECT id, parent_id FROM teams), r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r".to_owned(),
        "WITH RECURSIVE e AS (SELECT id, parent_id FROM teams), r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT r.id FROM r, e WHERE e.id = r.id".to_owned(),
        "WITH RECURSIVE e AS (SELECT id, parent_id FROM teams WHERE random() < 2), r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r".to_owned(),
        "WITH RECURSIVE e(id, parent_id) AS (SELECT id, parent_id FROM teams UNION ALL SELECT t.id, t.parent_id FROM teams AS t JOIN e ON false), r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r".to_owned(),
    ] {
        assert_eq!(unindexed(&sql).len(), 1, "{sql}");
    }
}

#[test]
fn a_walk_through_a_relation_postgresql_pulls_up_onto_an_index_passes() {
    // Measured on PostgreSQL 17 and 18, an Index Scan on every step, 0.3 to
    // 1.2 ms.
    for sql in [
        walk("team_view AS g", "parent_id"),
        walk("renamed_teams AS g", "above"),
        walk("active_teams AS g", "parent_id"),
        walk("tagged_teams AS g", "parent_id"),
        walk("sampled_teams AS g", "parent_id"),
        walk("all_teams AS g", "parent_id"),
        walk("labelled_teams AS g", "parent_id"),
        // An Index Scan on each of three arms on every step.
        walk("three_teams AS g", "parent_id"),
        walk("indexed_snapshot AS g", "parent_id"),
        walk("(SELECT id, parent_id FROM teams) AS g", "parent_id"),
        // A `LATERAL` derived table correlated inside its body joins on no
        // column of the recursive term's condition.
        "WITH RECURSIVE r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM r JOIN LATERAL (SELECT id, parent_id FROM teams WHERE parent_id = r.id) AS g ON true) SELECT id FROM r".to_owned(),
        "WITH RECURSIVE e AS (SELECT id, parent_id FROM teams), r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r".to_owned(),
        "WITH RECURSIVE e AS NOT MATERIALIZED (SELECT id, parent_id FROM teams), r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT r.id FROM r, e WHERE e.id = r.id".to_owned(),
        "WITH RECURSIVE r(id) AS (SELECT 1000 UNION ALL (WITH e AS (SELECT id, parent_id FROM teams) SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id)) SELECT id FROM r".to_owned(),
        // A computed join column is out of the rule's reach.
        walk("computed_groups AS g", "parent_id"),
        walk("top_team AS g", "parent_id"),
        // A data-modifying item is out of the rule's reach.
        "WITH RECURSIVE e AS (UPDATE groups SET parent_id = parent_id WHERE id < 0 RETURNING id, parent_id), r(id) AS (SELECT 1000 UNION ALL SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r".to_owned(),
    ] {
        assert_eq!(unindexed(&sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn a_finding_through_a_relation_names_it_and_what_keeps_each_step_from_an_index() {
    let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
    let found = findings(
        &constrainer,
        "unindexed_recursive_join",
        &format!(
            "{SCHEMA}
             CREATE VIEW below_view AS WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT g.id FROM group_view AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;
             CREATE VIEW below_distinct AS WITH RECURSIVE r(id) AS (SELECT 1 UNION SELECT g.id FROM distinct_teams AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;
             CREATE VIEW below_item AS WITH RECURSIVE e AS MATERIALIZED (SELECT id, parent_id FROM teams), r(id) AS (SELECT 1 UNION SELECT g.id FROM e AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;"
        ),
    );
    let mut messages: Vec<&str> = found
        .iter()
        .map(|(_, _, message)| message.as_str())
        .collect();
    messages.sort_unstable();
    assert_eq!(
        messages,
        [
            "View 'below_distinct' uses the recursive `WITH` item 'r' joining its working table to 'distinct_teams', which PostgreSQL evaluates whole on every step because it is `DISTINCT`, so every step of the walk scans the whole table.",
            "View 'below_item' uses the recursive `WITH` item 'r' joining its working table to 'e', which PostgreSQL evaluates whole on every step because it is `MATERIALIZED`, so every step of the walk scans the whole table.",
            "View 'below_view' uses the recursive `WITH` item 'r' joining its working table to 'group_view', which reads 'groups', on 'parent_id', which no index of 'groups' leads with, so every step of the walk scans the whole table.",
        ]
    );
}

#[test]
fn an_unindexed_foreign_key_read_through_a_view_is_reported_once_by_its_own_rule() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT REFERENCES groups (id));
         CREATE VIEW group_view AS SELECT id, parent_id FROM groups;
         CREATE VIEW below_one AS WITH RECURSIVE r(id) AS (SELECT 1
           UNION SELECT g.id FROM group_view AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;",
    )
    .expect("schema parses");
    let rules: Vec<&str> = DefaultConstrainer::<ParserDB>::default()
        .diagnostics(&database)
        .iter()
        .filter_map(|error| match error {
            Error::Violation(violation) if violation.rule().name.starts_with("unindexed_") => {
                Some(violation.rule().name)
            }
            _ => None,
        })
        .collect();
    assert_eq!(rules, ["unindexed_foreign_key"]);
}

#[test]
fn a_function_body_resolves_a_walked_view_on_its_own_search_path() {
    let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
    let found = findings(
        &constrainer,
        "unindexed_recursive_join",
        &format!(
            "{SCHEMA}
             CREATE SCHEMA authz;
             CREATE TABLE authz.groups (id INT PRIMARY KEY, parent_id INT);
             CREATE INDEX authz_groups_parent ON authz.groups (parent_id);
             CREATE VIEW authz.group_view AS SELECT id, parent_id FROM authz.groups;
             CREATE FUNCTION public_below(root INT) RETURNS SETOF INT LANGUAGE sql STABLE AS $$
               WITH RECURSIVE r(id) AS (SELECT root UNION SELECT g.id FROM group_view g JOIN r ON g.parent_id = r.id) SELECT id FROM r $$;
             CREATE FUNCTION authz_below(root INT) RETURNS SETOF INT LANGUAGE sql STABLE SET search_path = authz AS $$
               WITH RECURSIVE r(id) AS (SELECT root UNION SELECT g.id FROM group_view g JOIN r ON g.parent_id = r.id) SELECT id FROM r $$;"
        ),
    );
    let objects: Vec<&str> = found.iter().map(|(_, object, _)| object.as_str()).collect();
    assert_eq!(objects, ["public_below(INT)"]);
}

#[test]
fn an_unindexed_foreign_key_is_reported_once_by_its_own_rule() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT REFERENCES groups (id));
         CREATE VIEW below_one AS WITH RECURSIVE r(id) AS (SELECT 1
           UNION SELECT g.id FROM groups AS g JOIN r ON g.parent_id = r.id) SELECT id FROM r;",
    )
    .expect("schema parses");
    let mut rules: Vec<&str> = DefaultConstrainer::<ParserDB>::default()
        .diagnostics(&database)
        .iter()
        .filter_map(|error| match error {
            Error::Violation(violation) if violation.rule().name.starts_with("unindexed_") => {
                Some(violation.rule().name)
            }
            _ => None,
        })
        .collect();
    rules.sort_unstable();
    assert_eq!(rules, ["unindexed_foreign_key"]);
}

#[test]
fn a_function_body_resolves_the_walked_table_on_its_own_search_path() {
    let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
    let found = findings(
        &constrainer,
        "unindexed_recursive_join",
        &format!(
            "{SCHEMA}
             CREATE SCHEMA authz;
             CREATE TABLE authz.groups (id INT PRIMARY KEY, parent_id INT);
             CREATE INDEX authz_groups_parent ON authz.groups (parent_id);
             CREATE FUNCTION public_below(root INT) RETURNS SETOF INT LANGUAGE sql STABLE AS $$
               WITH RECURSIVE r(id) AS (SELECT root UNION SELECT g.id FROM groups g JOIN r ON g.parent_id = r.id) SELECT id FROM r $$;
             CREATE FUNCTION authz_below(root INT) RETURNS SETOF INT LANGUAGE sql STABLE SET search_path = authz AS $$
               WITH RECURSIVE r(id) AS (SELECT root UNION SELECT g.id FROM groups g JOIN r ON g.parent_id = r.id) SELECT id FROM r $$;
             CREATE FUNCTION plpgsql_below(root INT) RETURNS SETOF INT LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
             BEGIN
               RETURN QUERY WITH RECURSIVE r(id) AS (SELECT root UNION SELECT g.id FROM public.groups g JOIN r ON g.parent_id = r.id) SELECT id FROM r;
             END $$;"
        ),
    );
    let mut objects: Vec<&str> = found
        .iter()
        .map(|(level, object, message)| {
            assert_eq!(*level, Level::Warn);
            assert!(message.contains("on 'parent_id'"), "{message}");
            object.as_str()
        })
        .collect();
    objects.sort_unstable();
    assert_eq!(objects, ["plpgsql_below(INT)", "public_below(INT)"]);
}

/// The `owners` and `nodes` tables, each keyed by its namespace and id.
const HOLDER_TABLES: &str =
    "CREATE TABLE owners (namespace_id UUID, id UUID, PRIMARY KEY (namespace_id, id));
    CREATE TABLE nodes (namespace_id UUID, id UUID, owner_namespace_id UUID, owner_id UUID,
        holder_namespace_id UUID, holder_id UUID, PRIMARY KEY (namespace_id, id));";

/// Whether a walk from holder to holder finds a cycle among the nodes
/// `condition` keeps, read twice through an item folded into each reader.
fn holder_cycle(condition: &str) -> String {
    format!(
        "WITH RECURSIVE holders AS NOT MATERIALIZED (
             SELECT node.namespace_id, node.id, node.holder_namespace_id, node.holder_id
             FROM nodes node
             JOIN owners owner ON (owner.namespace_id, owner.id) = (node.owner_namespace_id, node.owner_id)
             WHERE {condition} AND node.holder_id IS NOT NULL
         ),
         chains AS (
             SELECT namespace_id, id, holder_namespace_id, holder_id FROM holders
             UNION
             SELECT chain.namespace_id, chain.id, holder.holder_namespace_id, holder.holder_id
             FROM chains chain
             JOIN holders holder
               ON (holder.namespace_id, holder.id) = (chain.holder_namespace_id, chain.holder_id)
         )
         SELECT 1 FROM chains WHERE (namespace_id, id) = (holder_namespace_id, holder_id)"
    )
}

#[test]
fn an_item_comparing_with_a_typed_name_of_its_function_is_folded() {
    let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
    let by_argument = holder_cycle(
        "(node.owner_namespace_id, node.owner_id) = (selected_namespace, selected_owner)",
    );
    let by_position = holder_cycle("(node.owner_namespace_id, node.owner_id) = ($1, $2)");
    let by_variable = holder_cycle("node.owner_id = wanted");
    let by_new = holder_cycle("node.owner_id = NEW.owner_id");
    for function in [
        format!(
            "CREATE FUNCTION f(selected_namespace UUID, selected_owner UUID) RETURNS VOID LANGUAGE plpgsql AS $$
             BEGIN IF EXISTS ({by_argument}) THEN RAISE EXCEPTION 'holder cycle'; END IF; END $$;"
        ),
        format!(
            "CREATE FUNCTION f(UUID, UUID) RETURNS SETOF INT LANGUAGE plpgsql AS $$
             BEGIN RETURN QUERY {by_position}; END $$;"
        ),
        format!(
            "CREATE FUNCTION f() RETURNS SETOF INT LANGUAGE plpgsql AS $$
             DECLARE wanted UUID; BEGIN RETURN QUERY {by_variable}; END $$;"
        ),
        format!(
            "CREATE FUNCTION f() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN IF EXISTS ({by_new}) THEN RAISE EXCEPTION 'holder cycle'; END IF; RETURN NEW; END $$;
             CREATE TRIGGER t AFTER INSERT ON nodes FOR EACH ROW EXECUTE FUNCTION f();"
        ),
        format!(
            "CREATE FUNCTION f(selected_namespace UUID, selected_owner UUID) RETURNS SETOF INT LANGUAGE sql AS $$ {by_argument} $$;"
        ),
        format!(
            "CREATE FUNCTION f(UUID, UUID) RETURNS SETOF INT LANGUAGE sql AS $$ {by_position} $$;"
        ),
        format!(
            "CREATE FUNCTION f(selected_namespace UUID, selected_owner UUID) RETURNS BOOLEAN LANGUAGE sql RETURN EXISTS ({by_argument});"
        ),
        format!(
            "CREATE FUNCTION f(selected_namespace UUID, selected_owner UUID) RETURNS SETOF INT LANGUAGE sql BEGIN ATOMIC {by_argument}; END;"
        ),
    ] {
        let found = findings(
            &constrainer,
            "unindexed_recursive_join",
            &format!("{HOLDER_TABLES} {function}"),
        );
        assert!(found.is_empty(), "{function}\n{found:?}");
    }
}

#[test]
fn an_item_of_a_policy_comparing_with_a_column_of_its_table_is_folded() {
    let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
    let below = holder_cycle("node.owner_id = documents.author_id");
    let found = findings(
        &constrainer,
        "unindexed_recursive_join",
        &format!(
            "{HOLDER_TABLES}
             CREATE TABLE documents (id UUID PRIMARY KEY, author_id UUID);
             CREATE POLICY p ON documents USING (NOT EXISTS ({below}));"
        ),
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_walk_in_an_atomic_body_is_judged() {
    let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
    let found = findings(
        &constrainer,
        "unindexed_recursive_join",
        "CREATE TABLE groups (id INT PRIMARY KEY, parent_id INT);
         CREATE FUNCTION below(root INT) RETURNS SETOF INT LANGUAGE sql BEGIN ATOMIC
           WITH RECURSIVE r(id) AS (SELECT root UNION SELECT g.id FROM groups g JOIN r ON g.parent_id = r.id) SELECT id FROM r;
         END;",
    );
    let objects: Vec<&str> = found.iter().map(|(_, object, _)| object.as_str()).collect();
    assert_eq!(objects, ["below(INT)"]);
}

#[test]
fn an_item_of_a_function_calling_a_volatile_function_is_evaluated_whole() {
    let constrainer: GenericConstrainer<ParserDB> = UnindexedRecursiveJoin::default().into();
    let sampled = holder_cycle("node.owner_id = wanted AND random() < 0.5");
    for function in [
        format!(
            "CREATE FUNCTION f(wanted UUID) RETURNS SETOF INT LANGUAGE plpgsql AS $$ BEGIN RETURN QUERY {sampled}; END $$;"
        ),
        format!(
            "CREATE FUNCTION f(wanted UUID) RETURNS SETOF INT LANGUAGE sql AS $$ {sampled} $$;"
        ),
    ] {
        let found = findings(
            &constrainer,
            "unindexed_recursive_join",
            &format!("{HOLDER_TABLES} {function}"),
        );
        let [(_, _, message)] = found.as_slice() else {
            panic!("{function}\n{found:?}");
        };
        assert!(
            message.contains("because it calls a volatile function"),
            "{message}"
        );
    }
}

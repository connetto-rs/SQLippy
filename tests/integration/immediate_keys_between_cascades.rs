//! Immediate foreign keys whose check may run between two referential
//! actions that rewrite the same row, which PostgreSQL then refuses or
//! accepts depending on the order the rows are stored in.

use diesel::{PgConnection, connection::SimpleConnection};
use sqlippy::prelude::*;

use crate::rule_findings::findings;

/// The objects of every finding on `sql`.
fn reported(sql: &str) -> Vec<String> {
    let constrainer: GenericConstrainer<ParserDB> = ImmediateKeyBetweenCascades::default().into();
    findings(&constrainer, "immediate_key_between_cascades", sql)
        .into_iter()
        .map(|(_, object, _)| object)
        .collect()
}

/// `roots`, then `hops` tables each copying `archived` from the one before
/// through `ON UPDATE CASCADE`, the last named `templates`, and `runs`
/// copying `archived` from `roots` directly and from `templates` through
/// `run_template`, declared with `key`.
fn chain(hops: usize, key: &str) -> String {
    let names: Vec<String> = (1..hops)
        .map(|hop| format!("hop_{hop}"))
        .chain([String::from("templates")])
        .collect();
    let copies: Vec<String> = names
        .iter()
        .zip(["roots"].into_iter().chain(names.iter().map(String::as_str)))
        .map(|(name, previous)| {
            format!(
                "CREATE TABLE {name} (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived),
                   CONSTRAINT {name}_copy FOREIGN KEY (id, archived) REFERENCES {previous} (id, archived) ON UPDATE CASCADE);"
            )
        })
        .collect();
    let copies = copies.join("\n");
    format!(
        "CREATE TABLE roots (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived));
         {copies}
         CREATE TABLE runs (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false,
           CONSTRAINT run_root FOREIGN KEY (id, archived) REFERENCES roots (id, archived) ON UPDATE CASCADE,
           template_id INT NOT NULL, template_archived BOOLEAN NOT NULL DEFAULT false,
           CONSTRAINT run_template FOREIGN KEY (template_id, template_archived)
             REFERENCES templates (id, archived) ON UPDATE CASCADE {key});"
    )
}

/// The rows of [`chain`], storing the root of the run as `first` or after
/// the root of the template.
fn chain_rows(hops: usize, first: bool) -> String {
    let roots = if first { "(10), (1)" } else { "(1), (10)" };
    let hops: Vec<String> = (1..hops)
        .map(|hop| format!("INSERT INTO hop_{hop} (id) VALUES (1);"))
        .collect();
    let hops = hops.join(" ");
    format!(
        "INSERT INTO roots (id) VALUES {roots}; {hops}
         INSERT INTO templates (id) VALUES (1); INSERT INTO runs (id, template_id) VALUES (10, 1);"
    )
}

/// `targets` deleted with their root, and `holders` referencing a root
/// through a key acting with `action` on delete and a target through
/// `holder_target`, which deletes the holder with its target.
fn deleting(action: &str) -> String {
    format!(
        "CREATE TABLE roots (id INT PRIMARY KEY);
         CREATE TABLE targets (id INT PRIMARY KEY, root_id INT NOT NULL REFERENCES roots (id) ON DELETE CASCADE);
         CREATE TABLE holders (id INT PRIMARY KEY, root_id INT REFERENCES roots (id) ON DELETE {action},
           target_id INT NOT NULL,
           CONSTRAINT holder_target FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE);"
    )
}

/// The rows of [`deleting`], storing the root of the holder as `first` or
/// after the root of the target.
fn deleting_rows(first: bool) -> String {
    let roots = if first { "(2), (1)" } else { "(1), (2)" };
    format!(
        "INSERT INTO roots (id) VALUES {roots}; INSERT INTO targets VALUES (7, 1); INSERT INTO holders VALUES (5, 2, 7);"
    )
}

const NODES: &str = "CREATE TABLE roots (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived));
    CREATE TABLE nodes (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived),
      FOREIGN KEY (id, archived) REFERENCES roots (id, archived) ON UPDATE CASCADE,
      parent_id INT, parent_archived BOOLEAN,
      CONSTRAINT node_parent FOREIGN KEY (parent_id, parent_archived)
        REFERENCES nodes (id, archived) ON UPDATE CASCADE);";

const SHIFTS: &str = "CREATE TABLE roots (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived));
    CREATE TABLE plans (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived),
      FOREIGN KEY (id, archived) REFERENCES roots (id, archived) ON UPDATE CASCADE);
    CREATE TABLE crews (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived),
      FOREIGN KEY (id, archived) REFERENCES roots (id, archived) ON UPDATE CASCADE);
    CREATE TABLE shifts (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false,
      plan_id INT NOT NULL, crew_id INT NOT NULL,
      CONSTRAINT shift_plan FOREIGN KEY (plan_id, archived) REFERENCES plans (id, archived) ON UPDATE CASCADE,
      CONSTRAINT shift_crew FOREIGN KEY (crew_id, archived) REFERENCES crews (id, archived) ON UPDATE CASCADE);";

/// `runs` copying `plans` through a key acting with `action` on update, and
/// `steps` copying `roots` and the label of `runs`.
fn steps(action: &str) -> String {
    format!(
        "CREATE TABLE roots (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived));
         CREATE TABLE plans (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, label TEXT NOT NULL DEFAULT 'a',
           UNIQUE (id, archived, label), FOREIGN KEY (id, archived) REFERENCES roots (id, archived) ON UPDATE CASCADE);
         CREATE TABLE runs (id INT PRIMARY KEY, plan_id INT, plan_archived BOOLEAN DEFAULT false,
           plan_label TEXT DEFAULT 'a', UNIQUE (id, plan_label),
           FOREIGN KEY (plan_id, plan_archived, plan_label) REFERENCES plans (id, archived, label) ON UPDATE {action});
         CREATE TABLE steps (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false,
           FOREIGN KEY (id, archived) REFERENCES roots (id, archived) ON UPDATE CASCADE,
           run_id INT NOT NULL, run_label TEXT DEFAULT 'a',
           CONSTRAINT step_run FOREIGN KEY (run_id, run_label) REFERENCES runs (id, plan_label) ON UPDATE CASCADE);"
    )
}

#[test]
fn a_key_rewritten_in_the_round_of_another_path_or_the_one_after_is_reported() {
    assert_eq!(reported(&chain(1, "")), ["runs.run_template"]);
    assert_eq!(reported(&chain(2, "")), ["runs.run_template"]);
    assert_eq!(reported(&deleting("SET NULL")), ["holders.holder_target"]);
    assert_eq!(reported(NODES), ["nodes.node_parent"]);
    // Setting a key to null changes every column of it, the label included.
    assert_eq!(reported(&steps("SET NULL")), ["steps.step_run"]);
    assert_eq!(reported(&steps("SET DEFAULT")), ["steps.step_run"]);
}

#[test]
fn keys_no_check_can_reach_between_two_actions_are_not_reported() {
    for sql in [
        chain(1, "DEFERRABLE INITIALLY DEFERRED"),
        chain(1, "DEFERRABLE INITIALLY IMMEDIATE"),
        chain(1, "NOT ENFORCED"),
        // The template is rewritten after the check of the run has run.
        chain(3, ""),
        chain(4, ""),
        // A single path of cascades.
        String::from(
            "CREATE TABLE roots (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived));
             CREATE TABLE templates (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived),
               FOREIGN KEY (id, archived) REFERENCES roots (id, archived) ON UPDATE CASCADE);",
        ),
        // The two cascading keys of runs reach no table in common.
        String::from(
            "CREATE TABLE projects (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived));
             CREATE TABLE catalogues (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived));
             CREATE TABLE templates (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false, UNIQUE (id, archived),
               FOREIGN KEY (id, archived) REFERENCES catalogues (id, archived) ON UPDATE CASCADE);
             CREATE TABLE runs (id INT PRIMARY KEY, archived BOOLEAN NOT NULL DEFAULT false,
               FOREIGN KEY (id, archived) REFERENCES projects (id, archived) ON UPDATE CASCADE,
               template_id INT NOT NULL, template_archived BOOLEAN NOT NULL DEFAULT false,
               FOREIGN KEY (template_id, template_archived) REFERENCES templates (id, archived) ON UPDATE CASCADE);",
        ),
        // The cascade into templates leaves the columns runs references alone.
        String::from(
            "CREATE TABLE roots (id INT PRIMARY KEY);
             CREATE TABLE templates (id INT PRIMARY KEY, root_id INT NOT NULL REFERENCES roots (id) ON UPDATE CASCADE);
             CREATE TABLE runs (id INT PRIMARY KEY, root_id INT NOT NULL REFERENCES roots (id) ON UPDATE CASCADE,
               template_id INT NOT NULL REFERENCES templates (id) ON UPDATE CASCADE);",
        ),
        // Every delete path removes the holder, whose check then never runs.
        deleting("CASCADE"),
        // Both paths rewrite the shared copy in one round, after both referenced tables.
        String::from(SHIFTS),
        // The cascade into runs changes only the copies of the columns roots changes in plans.
        steps("CASCADE"),
        // A key that does not act refuses the write whatever the order.
        String::from(
            "CREATE TABLE roots (id INT PRIMARY KEY);
             CREATE TABLE targets (id INT PRIMARY KEY, root_id INT NOT NULL REFERENCES roots (id) ON DELETE CASCADE);
             CREATE TABLE holders (id INT PRIMARY KEY, root_id INT REFERENCES roots (id) ON DELETE SET NULL,
               target_id INT NOT NULL REFERENCES targets (id));",
        ),
    ] {
        assert!(reported(&sql).is_empty(), "{sql}");
    }
}

#[test]
fn the_finding_names_the_root_the_rounds_and_the_earlier_write() {
    let database = ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(&chain(1, ""))
        .expect("schema parses");
    let constrainer: GenericConstrainer<ParserDB> = ImmediateKeyBetweenCascades::default().into();
    let [Error::Violation(violation)] = &constrainer.diagnostics(&database)[..] else {
        panic!("one violation expected");
    };
    assert_eq!(violation.rule().group, LintGroup::Suspicious);
    assert_eq!(
        violation.message(),
        "An update of 'roots' rewrites rows of 'runs' through referential actions in the same round as it rewrites the rows of 'templates' they reference, so on a row of 'runs' the transaction wrote before, the immediate check of this foreign key may run before its action from 'templates' reaches the row and raise a foreign key violation, depending on the order the rows are stored in."
    );
    let database = ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(&chain(2, ""))
        .expect("schema parses");
    let [Error::Violation(violation)] = &constrainer.diagnostics(&database)[..] else {
        panic!("one violation expected");
    };
    assert!(
        violation
            .message()
            .starts_with("An update of 'roots' rewrites rows of 'runs' through referential actions one round before it rewrites the rows of 'templates' they reference,"),
        "{}",
        violation.message()
    );
    let database = ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(&deleting("SET NULL"))
        .expect("schema parses");
    let [Error::Violation(violation)] = &constrainer.diagnostics(&database)[..] else {
        panic!("one violation expected");
    };
    assert!(
        violation
            .message()
            .starts_with("A delete from 'roots' rewrites rows of 'holders' through referential actions in the same round as it deletes the rows of 'targets' they reference,"),
        "{}",
        violation.message()
    );
}

/// The constraint `firing` violates on a fresh schema holding `fixture`, or
/// `None` when it succeeds.
fn violated(connection: &mut PgConnection, fixture: &str, firing: &str) -> Option<String> {
    connection
        .batch_execute("DROP SCHEMA IF EXISTS case_under_test CASCADE; CREATE SCHEMA case_under_test; SET search_path = case_under_test;")
        .expect("schema resets");
    connection.batch_execute(fixture).expect("fixture applies");
    let error = connection.batch_execute(firing).err()?.to_string();
    let constraint = error
        .split("violates foreign key constraint \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("unexpected error {error}"));
    Some(constraint.to_owned())
}

#[test]
fn postgresql_refuses_in_some_row_order_exactly_the_reported_keys() {
    let (_container, mut connection) = crate::live_catalog::postgres();
    let mut cases = Vec::new();
    for (hops, key) in [
        (1, ""),
        (2, ""),
        (3, ""),
        (4, ""),
        (1, "DEFERRABLE INITIALLY DEFERRED"),
    ] {
        cases.push((
            chain(hops, key),
            [chain_rows(hops, true), chain_rows(hops, false)],
            "UPDATE runs SET id = id; UPDATE roots SET archived = true;",
        ));
    }
    for action in ["SET NULL", "CASCADE"] {
        cases.push((
            deleting(action),
            [deleting_rows(true), deleting_rows(false)],
            "UPDATE holders SET id = id; DELETE FROM roots;",
        ));
    }
    cases.push((
        String::from(NODES),
        [
            String::from("INSERT INTO roots (id) VALUES (2), (1); INSERT INTO nodes VALUES (1, false, NULL, NULL), (2, false, 1, false);"),
            String::from("INSERT INTO roots (id) VALUES (1), (2); INSERT INTO nodes VALUES (1, false, NULL, NULL), (2, false, 1, false);"),
        ],
        "UPDATE nodes SET id = id; UPDATE roots SET archived = true;",
    ));
    cases.push((
        String::from(SHIFTS),
        [
            String::from("INSERT INTO roots (id) VALUES (1), (2); INSERT INTO plans (id) VALUES (1); INSERT INTO crews (id) VALUES (2); INSERT INTO shifts (id, plan_id, crew_id) VALUES (5, 1, 2);"),
            String::from("INSERT INTO roots (id) VALUES (2), (1); INSERT INTO plans (id) VALUES (1); INSERT INTO crews (id) VALUES (2); INSERT INTO shifts (id, plan_id, crew_id) VALUES (5, 1, 2);"),
        ],
        "UPDATE shifts SET id = id; UPDATE roots SET archived = true;",
    ));
    for action in ["CASCADE", "SET NULL"] {
        cases.push((
            steps(action),
            [
                String::from("INSERT INTO roots (id) VALUES (1), (2); INSERT INTO plans (id) VALUES (1); INSERT INTO runs (id, plan_id) VALUES (7, 1); INSERT INTO steps (id, run_id) VALUES (2, 7);"),
                String::from("INSERT INTO roots (id) VALUES (2), (1); INSERT INTO plans (id) VALUES (1); INSERT INTO runs (id, plan_id) VALUES (7, 1); INSERT INTO steps (id, run_id) VALUES (2, 7);"),
            ],
            "UPDATE steps SET id = id; UPDATE runs SET id = id; UPDATE roots SET archived = true;",
        ));
    }
    for (schema, orders, firing) in cases {
        let mut refused: Vec<String> = orders
            .iter()
            .filter_map(|rows| violated(&mut connection, &format!("{schema}{rows}"), firing))
            .collect();
        refused.dedup();
        let reported: Vec<String> = reported(&schema)
            .into_iter()
            .map(|object| object.rsplit('.').next().expect("named key").to_owned())
            .collect();
        assert_eq!(refused, reported, "{schema}");
        assert!(
            orders.iter().any(
                |rows| violated(&mut connection, &format!("{schema}{rows}"), firing).is_none()
            ),
            "some order succeeds: {schema}"
        );
    }
}

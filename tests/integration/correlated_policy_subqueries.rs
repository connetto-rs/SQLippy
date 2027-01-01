//! Policy subqueries correlated to the checked row, observed through the public
//! constrainer API.

use sqlippy::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const TABLES: &str = "
    CREATE TABLE test_table (id INT, team_id INT);
    CREATE TABLE team_user (team_id INT, user_id TEXT);
    ALTER TABLE test_table ENABLE ROW LEVEL SECURITY;";

/// Level, clause and subquery of every violation.
fn correlated(policy: &str) -> Vec<(Level, PolicyClause, String)> {
    let constrainer: GenericConstrainer<ParserDB> = CorrelatedPolicySubquery::default().into();
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!("{TABLES}{policy}"))
        .expect("schema parses");
    constrainer
        .diagnostics(&database)
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => {
                let Location::Policies(sites) = violation.location() else {
                    panic!("a policy finding is located on policies");
                };
                let [site] = sites.as_slice() else {
                    panic!("one site per correlated subquery");
                };
                (
                    violation.level(),
                    site.clause(),
                    site.expression().to_owned(),
                )
            }
            other => panic!("unexpected failure: {other}"),
        })
        .collect()
}

#[test]
fn a_subquery_joined_to_the_checked_row_is_reported() {
    assert_eq!(
        correlated(
            "CREATE POLICY rls_test_select ON test_table USING (
               current_user IN (SELECT user_id FROM team_user WHERE team_user.team_id = test_table.team_id));"
        ),
        [(
            Level::Warn,
            PolicyClause::Using,
            "SELECT user_id FROM team_user WHERE team_user.team_id = test_table.team_id".to_owned()
        )]
    );
}

#[test]
fn a_subquery_reading_only_the_caller_is_not_reported() {
    assert_eq!(
        correlated(
            "CREATE POLICY rls_test_select ON test_table USING (
               team_id IN (SELECT team_id FROM team_user WHERE user_id = current_user));"
        ),
        []
    );
}

#[test]
fn a_subquery_reading_the_policy_table_itself_is_not_correlated() {
    for policy in [
        "CREATE POLICY own ON test_table USING (EXISTS (SELECT 1 FROM test_table WHERE id = test_table.id));",
        "CREATE POLICY own ON test_table USING (EXISTS (SELECT 1 FROM team_user AS test_table WHERE test_table.team_id > 0));",
    ] {
        assert_eq!(correlated(policy), [], "{policy}");
    }
}

#[test]
fn a_subquery_whose_with_item_reads_the_checked_row_is_reported() {
    assert_eq!(
        correlated(
            "CREATE POLICY p ON test_table USING (EXISTS (
               WITH m AS (SELECT 1 FROM team_user WHERE team_user.team_id = test_table.team_id AND user_id = current_user)
               SELECT 1 FROM m));"
        ),
        [(
            Level::Warn,
            PolicyClause::Using,
            "WITH m AS (SELECT 1 FROM team_user WHERE team_user.team_id = test_table.team_id AND user_id = current_user) SELECT 1 FROM m".to_owned()
        )]
    );
}

#[test]
fn a_subquery_nesting_a_sublink_that_reads_the_checked_row_is_reported() {
    assert_eq!(
        correlated(
            "CREATE POLICY p ON test_table USING (EXISTS (
               SELECT 1 FROM team_user u WHERE u.user_id = current_user
                 AND EXISTS (SELECT 1 FROM team_user v WHERE v.team_id = test_table.team_id)));"
        )
        .len(),
        1
    );
}

#[test]
fn a_with_item_reading_only_the_caller_and_its_own_relations_is_not_correlated() {
    for policy in [
        "CREATE POLICY p ON test_table USING (team_id IN (
           WITH m AS (SELECT team_user.team_id FROM team_user WHERE team_user.user_id = current_user)
           SELECT m.team_id FROM m));",
        "CREATE POLICY p ON test_table USING (team_id IN (
           WITH m AS (SELECT team_id FROM team_user WHERE user_id = current_user),
                n AS (SELECT m.team_id FROM m WHERE m.team_id > 0)
           SELECT team_id FROM n));",
    ] {
        assert_eq!(correlated(policy), [], "{policy}");
    }
}

#[test]
fn ordering_local_with_outputs_does_not_correlate_a_policy() {
    for policy in [
        "CREATE POLICY p ON test_table USING (team_id IN (
           WITH members AS (SELECT team_id FROM team_user WHERE user_id = current_user)
           SELECT team_id FROM members ORDER BY team_id));",
        "CREATE POLICY p ON test_table USING (team_id IN (
           WITH members AS (SELECT team_id FROM team_user WHERE user_id = current_user ORDER BY team_id)
           SELECT team_id FROM members));",
    ] {
        assert_eq!(correlated(policy), [], "{policy}");
    }
}

#[test]
fn every_correlated_subquery_of_every_clause_is_reported() {
    let found = correlated(
        "CREATE POLICY team_rows ON test_table FOR ALL
           USING (EXISTS (SELECT 1 FROM team_user u WHERE u.team_id < test_table.team_id AND u.user_id = current_user)
                  OR EXISTS (SELECT 1 FROM team_user v WHERE v.team_id < team_id AND v.user_id = 'admin'))
           WITH CHECK (EXISTS (SELECT 1 FROM team_user w WHERE w.team_id < test_table.team_id));",
    );
    let clauses: Vec<PolicyClause> = found.iter().map(|(_, clause, _)| *clause).collect();
    assert_eq!(clauses, [PolicyClause::Using, PolicyClause::WithCheck]);
}

#[test]
fn the_default_constrainer_warns_about_correlated_policy_subqueries() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!(
            "{TABLES} CREATE POLICY p ON test_table USING (
           EXISTS (SELECT 1 FROM team_user u WHERE u.team_id < test_table.team_id));"
        ),
    )
    .expect("schema parses");
    assert!(
        DefaultConstrainer::<ParserDB>::default()
            .diagnostics(&database)
            .iter()
            .any(|error| {
                matches!(
                    error,
                    Error::Violation(violation)
                        if violation.rule().name == "correlated_policy_subquery"
                            && violation.rule().group == LintGroup::Perf
                            && violation.level() == Level::Warn
                )
            })
    );
}

/// Tables holding columns of types PostgreSQL hashes and of types it does not.
const TYPED_TABLES: &str = "
    CREATE TABLE notes (id INT, team_id INT, big BIGINT, flag BOOLEAN, bits BIT(3), price MONEY, prices MONEY[]);
    CREATE TABLE held (team_id INT, user_id INT, flag BOOLEAN, bits BIT(3), price MONEY, prices MONEY[]);
    ALTER TABLE notes ENABLE ROW LEVEL SECURITY;";

/// How many subqueries of the policy of `notes` with this `USING` are reported.
fn reported_on_notes(using: &str) -> usize {
    let constrainer: GenericConstrainer<ParserDB> = CorrelatedPolicySubquery::default().into();
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!("{TYPED_TABLES} CREATE POLICY p ON notes USING ({using});"),
    )
    .expect("schema parses");
    constrainer.diagnostics(&database).len()
}

/// `EXPLAIN` on PostgreSQL 18 shows a hashed subplan for each policy.
#[test]
fn an_exists_postgresql_hashes_is_not_reported() {
    for using in [
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id)",
        "id = 0 OR EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id)",
        "NOT EXISTS (SELECT 1 FROM held WHERE notes.team_id = held.team_id AND held.user_id = 7)",
        "EXISTS (SELECT 1 FROM held WHERE (held.team_id = notes.team_id AND (held.user_id = notes.id)))",
        "EXISTS (SELECT 1 FROM held WHERE (held.team_id, held.user_id) = (notes.team_id, notes.id))",
        "EXISTS (SELECT 1 FROM held WHERE (held.team_id, held.user_id) = (notes.team_id, 1))",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id + 1)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.big)",
        "EXISTS (SELECT 1 FROM held WHERE held.flag = notes.flag)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id AND held.flag = true)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id AND notes.id = 7)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id LIMIT 1)",
        "EXISTS (SELECT notes.id FROM held WHERE held.team_id = notes.team_id ORDER BY notes.id)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id GROUP BY held.user_id)",
        "EXISTS (WITH m AS (SELECT team_id FROM held) SELECT 1 FROM m WHERE m.team_id = notes.team_id)",
        "EXISTS (SELECT 1 FROM held JOIN held v ON v.team_id = held.team_id WHERE held.team_id = notes.team_id)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id AND held.user_id IN (SELECT user_id FROM held))",
        "EXISTS (SELECT 1 FROM held WHERE (SELECT held.team_id) = notes.team_id)",
    ] {
        assert_eq!(reported_on_notes(using), 0, "{using}");
    }
}

/// PostgreSQL drops the select list, which alone reads the row, and runs the
/// subquery once.
#[test]
fn an_exists_reading_the_row_only_in_its_select_list_is_not_reported() {
    assert_eq!(reported_on_notes("EXISTS (SELECT notes.id FROM held)"), 0);
}

/// `EXPLAIN` on PostgreSQL 18 shows a subplan run per row for each policy.
#[test]
fn an_exists_postgresql_cannot_hash_is_reported() {
    for using in [
        "EXISTS (SELECT 1 FROM held WHERE held.team_id < notes.team_id)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id AND held.user_id < notes.id)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id OR held.user_id = 3)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id IS NOT DISTINCT FROM notes.team_id)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id + notes.id = notes.team_id)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id + notes.id = 7)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = (SELECT notes.team_id))",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id AND notes.flag)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id AND notes.flag = true)",
        "EXISTS (SELECT 1 FROM held WHERE held.bits = notes.bits)",
        "EXISTS (SELECT 1 FROM held WHERE held.price = notes.price)",
        "EXISTS (SELECT 1 FROM held WHERE held.prices = notes.prices)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id AND random() < 0.5)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id LIMIT 0)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id OFFSET 0)",
        "EXISTS (SELECT count(*) FROM held WHERE held.team_id = notes.team_id)",
        "EXISTS (SELECT row_number() OVER () FROM held WHERE held.team_id = notes.team_id)",
        "EXISTS (SELECT generate_series(1, 2) FROM held WHERE held.team_id = notes.team_id)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id GROUP BY held.user_id HAVING true)",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id GROUP BY ROLLUP (held.user_id))",
        "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id UNION SELECT 1)",
        "EXISTS (SELECT 1 FROM held JOIN held v ON v.team_id = notes.team_id WHERE held.team_id = notes.team_id)",
        "EXISTS (SELECT 1 FROM held, LATERAL (SELECT notes.id) z WHERE held.team_id = notes.team_id)",
        "7 = (SELECT held.user_id FROM held WHERE held.team_id = notes.team_id)",
    ] {
        assert_eq!(reported_on_notes(using), 1, "{using}");
    }
}

#[test]
fn an_exists_locking_its_rows_is_reported() {
    assert_eq!(
        reported_on_notes(
            "EXISTS (SELECT 1 FROM held WHERE held.team_id = notes.team_id FOR SHARE)"
        ),
        1
    );
}

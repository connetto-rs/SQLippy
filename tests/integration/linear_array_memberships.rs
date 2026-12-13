//! Membership tests in an `ARRAY(SELECT ...)` sublink that no index serves.
//! Measured on PostgreSQL 17.11 and 18.7 over 100,000 rows and a set of
//! 1,000 ids, `id = ANY (ARRAY(SELECT shared_items()))` in an `OR` beside an
//! `IN` subquery took 290 to 311 ms where `id IN (SELECT * FROM
//! shared_items())` took 13 to 15 ms, and a `WITH CHECK` comparing 100,000
//! inserted rows with a set of 1,000 owners took 837 to 882 ms against 513 to
//! 556 ms. Beside an `OR` arm an index serves, the array form ran as a
//! `BitmapOr` in 1.7 to 3.6 ms where `IN` read the whole table in 9.8 to
//! 11.7 ms.

use crate::{common::parse, rule_findings::statement};
use sqlippy::prelude::*;

const SCHEMA: &str = "
    CREATE ROLE reader;
    CREATE ROLE writer;
    CREATE TABLE items (id UUID PRIMARY KEY, owner_id UUID NOT NULL, note TEXT, flags BIT(8));
    CREATE INDEX ON items (owner_id);
    CREATE TABLE grants (item_id UUID NOT NULL, grantee UUID NOT NULL, team UUID);
    CREATE INDEX ON grants (team);
    CREATE FUNCTION shared_items() RETURNS SETOF UUID LANGUAGE sql STABLE AS $$ SELECT NULL::uuid $$;
    CREATE FUNCTION teammates() RETURNS SETOF UUID LANGUAGE sql STABLE AS $$ SELECT NULL::uuid $$;
    CREATE FUNCTION shared_notes() RETURNS SETOF TEXT LANGUAGE sql STABLE AS $$ SELECT NULL::text $$;
    ALTER TABLE items ENABLE ROW LEVEL SECURITY;";

const SCAN: &str =
    "which no index can serve, so PostgreSQL compares each row with every element of the array";

const HASHED: &str = "which PostgreSQL looks up in a hash table";

fn constrainer() -> GenericConstrainer<ParserDB> {
    LinearArrayMembership::default().into()
}

/// Messages and resolutions of the findings in the schema `sql` declares
/// after `SCHEMA`, sorted.
fn schema_findings(sql: &str) -> Vec<(String, String)> {
    findings(constrainer().diagnostics(&parse(&format!("{SCHEMA} {sql}"))))
}

/// Messages and resolutions of the findings in the statement `sql`.
fn statement_findings(sql: &str) -> Vec<(String, String)> {
    findings(constrainer().statement_diagnostics(&parse(SCHEMA), &statement(sql)))
}

fn findings(diagnostics: Vec<Error<ParserDB>>) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = diagnostics
        .into_iter()
        .map(|error| match error {
            Error::Violation(violation) => (
                violation.message().to_owned(),
                violation.resolution().to_owned(),
            ),
            other => panic!("unexpected failure {other}"),
        })
        .collect();
    found.sort();
    found
}

/// The finding of a policy test reported on its filter or `WITH CHECK` side.
fn policy_finding(policy: &str, test: &str, clause: &str, rewrite: &str) -> (String, String) {
    let why = if clause == "WITH CHECK" {
        "which PostgreSQL evaluates for each new row, comparing it with every element of the array"
    } else {
        SCAN
    };
    (
        format!("Policy '{policy}' on 'items' tests `{test}` in its {clause} clause, {why}."),
        format!("Write the test as `{rewrite}`, {HASHED}."),
    )
}

#[test]
fn array_tests_no_index_serves_are_reported_with_the_in_form() {
    assert_eq!(
        schema_findings(
            "CREATE POLICY items_select ON items FOR SELECT TO reader
               USING (owner_id IN (SELECT * FROM teammates()) OR id = ANY (ARRAY(SELECT shared_items())));
             CREATE POLICY items_insert ON items FOR INSERT TO reader
               WITH CHECK (owner_id = ANY (ARRAY(SELECT shared_items())));"
        ),
        [
            policy_finding(
                "items_insert",
                "owner_id = ANY(ARRAY(SELECT shared_items()))",
                "WITH CHECK",
                "owner_id IN (SELECT * FROM shared_items())",
            ),
            policy_finding(
                "items_select",
                "id = ANY(ARRAY(SELECT shared_items()))",
                "USING",
                "id IN (SELECT * FROM shared_items())",
            ),
        ],
    );
}

#[test]
fn the_in_form_and_tests_an_index_serves_are_not_reported() {
    for policies in [
        "CREATE POLICY items_select ON items FOR SELECT TO reader
           USING (owner_id IN (SELECT * FROM teammates()) OR id IN (SELECT * FROM shared_items()));
         CREATE POLICY items_insert ON items FOR INSERT TO reader
           WITH CHECK (owner_id IN (SELECT * FROM shared_items()));",
        "CREATE POLICY items_select ON items FOR SELECT TO reader
           USING (owner_id = (SELECT current_setting('app.user_id')::uuid) OR id = ANY (ARRAY(SELECT shared_items())));
         CREATE POLICY items_update ON items FOR UPDATE TO reader
           USING (id = ANY (ARRAY(SELECT shared_items())))
           WITH CHECK (id IN (SELECT * FROM shared_items()));",
        "CREATE POLICY nested ON items FOR SELECT
           USING ((owner_id IS NULL OR owner_id = ANY (ARRAY(SELECT teammates()))) AND id = ANY (ARRAY(SELECT shared_items())));",
        "CREATE POLICY bounded ON items FOR SELECT
           USING (owner_id IS NULL OR owner_id BETWEEN '00000000-0000-0000-0000-000000000001' AND '00000000-0000-0000-0000-000000000002'
             OR id = ANY (ARRAY(SELECT shared_items())));",
    ] {
        assert_eq!(schema_findings(policies), [], "{policies}");
    }
}

#[test]
fn an_or_arm_no_index_serves_exposes_the_test() {
    assert_eq!(
        schema_findings(
            "CREATE POLICY p ON items FOR SELECT
               USING (note = 'x' OR id = ANY (ARRAY(SELECT shared_items())));"
        ),
        [policy_finding(
            "p",
            "id = ANY(ARRAY(SELECT shared_items()))",
            "USING",
            "id IN (SELECT * FROM shared_items())",
        )],
    );
    assert_eq!(
        schema_findings(
            "CREATE POLICY arms ON items FOR SELECT
               USING (owner_id = '00000000-0000-0000-0000-000000000001'
                 OR (note = 'x' AND id = ANY (ARRAY(SELECT shared_items()))));"
        ),
        [policy_finding(
            "arms",
            "id = ANY(ARRAY(SELECT shared_items()))",
            "USING",
            "id IN (SELECT * FROM shared_items())",
        )],
    );
    assert_eq!(
        schema_findings(
            "CREATE POLICY q ON items FOR SELECT
               USING ((owner_id = ANY (ARRAY(SELECT teammates())) AND note = 'x') OR id = ANY (ARRAY(SELECT shared_items())));"
        ),
        [
            policy_finding(
                "q",
                "id = ANY(ARRAY(SELECT shared_items()))",
                "USING",
                "id IN (SELECT * FROM shared_items())",
            ),
            policy_finding(
                "q",
                "owner_id = ANY(ARRAY(SELECT teammates()))",
                "USING",
                "owner_id IN (SELECT * FROM teammates())",
            ),
        ],
    );
}

#[test]
fn an_unindexed_column_a_cast_or_a_partial_index_is_reported() {
    assert_eq!(
        schema_findings(
            "CREATE INDEX ON items (note) WHERE note IS NOT NULL;
             CREATE POLICY p ON items FOR SELECT USING (note = ANY (ARRAY(SELECT shared_notes())));
             CREATE POLICY q ON items FOR SELECT USING (id::text = ANY (ARRAY(SELECT shared_notes())));"
        ),
        [
            policy_finding(
                "p",
                "note = ANY(ARRAY(SELECT shared_notes()))",
                "USING",
                "note IN (SELECT * FROM shared_notes())",
            ),
            policy_finding(
                "q",
                "id::TEXT = ANY(ARRAY(SELECT shared_notes()))",
                "USING",
                "id::TEXT IN (SELECT * FROM shared_notes())",
            ),
        ],
    );
    assert_eq!(
        schema_findings(
            "CREATE INDEX ON items ((id::text));
             CREATE POLICY q ON items FOR SELECT USING (id::text = ANY (ARRAY(SELECT shared_notes())));"
        ),
        [],
    );
}

#[test]
fn permissive_policies_combine_only_for_the_roles_and_commands_they_share() {
    let exposed = |unservable: &str| {
        schema_findings(&format!(
            "CREATE POLICY p ON items FOR SELECT TO reader USING (id = ANY (ARRAY(SELECT shared_items())));
             {unservable}"
        ))
    };
    let reported = [policy_finding(
        "p",
        "id = ANY(ARRAY(SELECT shared_items()))",
        "USING",
        "id IN (SELECT * FROM shared_items())",
    )];
    for unservable in [
        "CREATE POLICY q ON items FOR SELECT USING (note = 'x');",
        "CREATE POLICY q ON items FOR ALL TO reader USING (note = 'x');",
        "CREATE ROLE editor IN ROLE reader;
         CREATE POLICY q ON items FOR SELECT TO editor USING (note = 'x');",
    ] {
        assert_eq!(exposed(unservable), reported, "{unservable}");
    }
    for unservable in [
        "CREATE POLICY q ON items FOR SELECT TO writer USING (note = 'x');",
        "CREATE POLICY q ON items FOR DELETE TO reader USING (note = 'x');",
        "CREATE POLICY q ON items AS RESTRICTIVE FOR SELECT TO reader USING (note = 'x');",
        "CREATE POLICY q ON items FOR SELECT TO reader USING (owner_id = '00000000-0000-0000-0000-000000000001');",
    ] {
        assert_eq!(exposed(unservable), [], "{unservable}");
    }
    assert_eq!(
        schema_findings(
            "CREATE POLICY p ON items AS RESTRICTIVE FOR SELECT USING (id = ANY (ARRAY(SELECT shared_items())));
             CREATE POLICY q ON items FOR SELECT USING (note = 'x');"
        ),
        [],
    );
}

#[test]
fn a_condition_every_arm_holds_is_judged_outside_the_or() {
    for policies in [
        "CREATE POLICY p ON items FOR SELECT
           USING ((id = ANY (ARRAY(SELECT shared_items())) AND note = 'x')
             OR (note = 'y' AND (id = ANY (ARRAY(SELECT shared_items())))));",
        "CREATE POLICY p ON items FOR SELECT TO reader
           USING (id = ANY (ARRAY(SELECT shared_items())) AND note = 'x');
         CREATE POLICY q ON items FOR SELECT TO reader
           USING (id = ANY (ARRAY(SELECT shared_items())) AND note = 'y');",
    ] {
        assert_eq!(schema_findings(policies), [], "{policies}");
    }
    assert_eq!(
        schema_findings(
            "CREATE POLICY p ON items FOR SELECT
               USING ((note = ANY (ARRAY(SELECT shared_notes())) AND id = ANY (ARRAY(SELECT shared_items())))
                 OR (note = ANY (ARRAY(SELECT shared_notes())) AND owner_id IS NULL));"
        ),
        [policy_finding(
            "p",
            "note = ANY(ARRAY(SELECT shared_notes()))",
            "USING",
            "note IN (SELECT * FROM shared_notes())",
        )],
    );
}

#[test]
fn an_own_condition_no_index_serves_exposes_the_test_beside_a_served_policy() {
    assert_eq!(
        schema_findings(
            "CREATE POLICY p ON items FOR SELECT TO reader
               USING (note = 'x' AND id = ANY (ARRAY(SELECT shared_items())));
             CREATE POLICY q ON items FOR SELECT TO reader
               USING (owner_id = (SELECT current_setting('app.owner')::uuid));"
        ),
        [policy_finding(
            "p",
            "id = ANY(ARRAY(SELECT shared_items()))",
            "USING",
            "id IN (SELECT * FROM shared_items())",
        )],
    );
}

#[test]
fn a_using_clause_reused_as_the_new_row_check_is_reported() {
    let reused = |policy: &str| {
        (
            format!(
                "Policy '{policy}' on 'items' tests `id = ANY(ARRAY(SELECT shared_items()))` in its USING clause, which PostgreSQL also evaluates for each new row in the absence of a WITH CHECK clause, comparing it with every element of the array."
            ),
            format!(
                "Add a WITH CHECK clause that repeats USING with the test written as `id IN (SELECT * FROM shared_items())`, {HASHED}, and keep the array test in USING, where an index serves it."
            ),
        )
    };
    assert_eq!(
        schema_findings(
            "CREATE POLICY items_update ON items FOR UPDATE USING (id = ANY (ARRAY(SELECT shared_items())));
             CREATE POLICY items_all ON items FOR ALL USING (id = ANY (ARRAY(SELECT shared_items())));
             CREATE POLICY items_delete ON items FOR DELETE USING (id = ANY (ARRAY(SELECT shared_items())));"
        ),
        [reused("items_all"), reused("items_update")],
    );
    assert_eq!(
        schema_findings(
            "CREATE POLICY items_update ON items FOR UPDATE USING (note = 'x' OR id = ANY (ARRAY(SELECT shared_items())));"
        ),
        [policy_finding(
            "items_update",
            "id = ANY(ARRAY(SELECT shared_items()))",
            "USING",
            "id IN (SELECT * FROM shared_items())",
        )],
    );
}

#[test]
fn correlated_row_free_and_unhashable_tests_are_not_reported() {
    for policies in [
        "CREATE POLICY p ON items FOR SELECT
           USING (note = ANY (ARRAY(SELECT g.grantee::text FROM grants g WHERE g.item_id = items.id)));",
        "CREATE POLICY p ON items FOR SELECT
           USING ((SELECT current_setting('app.user_id')::uuid) = ANY (ARRAY(SELECT teammates())));",
        "CREATE POLICY p ON items FOR SELECT
           USING (flags = ANY (ARRAY(SELECT i.flags FROM items i)));",
        "CREATE POLICY p ON items FOR SELECT
           USING (note <> ALL (ARRAY(SELECT shared_notes())));",
    ] {
        assert_eq!(schema_findings(policies), [], "{policies}");
    }
    assert_eq!(
        schema_findings(
            "CREATE POLICY p ON items FOR SELECT
               USING (note = ANY (ARRAY(SELECT i.note FROM items i)));"
        ),
        [policy_finding(
            "p",
            "note = ANY(ARRAY(SELECT i.note FROM items i))",
            "USING",
            "note IN (SELECT i.note FROM items i)",
        )],
    );
}

/// A column whose equality PostgreSQL cannot hash, through a domain or a
/// composite too, keeps its array test, which `IN` would scan as well.
#[test]
fn tests_of_unhashable_column_types_are_not_reported() {
    const LEDGER: &str = "
        CREATE DOMAIN cash AS MONEY;
        CREATE DOMAIN quantity AS INT;
        CREATE TYPE priced AS (amount MONEY);
        CREATE TABLE ledger (
            id INT, marks BIT VARYING(4), balance cash, price priced, counted quantity
        );
        ALTER TABLE ledger ENABLE ROW LEVEL SECURITY;";
    for column in ["marks", "balance", "price"] {
        let policy = format!(
            "CREATE POLICY p ON ledger FOR SELECT
               USING ({column} = ANY (ARRAY(SELECT l.{column} FROM ledger l)));"
        );
        assert_eq!(
            schema_findings(&format!("{LEDGER} {policy}")),
            [],
            "{column}"
        );
    }
    assert_eq!(
        schema_findings(&format!(
            "{LEDGER} CREATE POLICY p ON ledger FOR SELECT
               USING (counted = ANY (ARRAY(SELECT l.counted FROM ledger l)));"
        )),
        [(
            format!(
                "Policy 'p' on 'ledger' tests `counted = ANY(ARRAY(SELECT l.counted FROM ledger l))` in its USING clause, {SCAN}."
            ),
            format!("Write the test as `counted IN (SELECT l.counted FROM ledger l)`, {HASHED}."),
        )],
    );
}

#[test]
fn a_subquery_with_no_set_call_keeps_its_own_spelling() {
    assert_eq!(
        schema_findings(
            "CREATE POLICY p ON items FOR SELECT
               USING (note = ANY (ARRAY(SELECT g.grantee::text FROM grants g WHERE g.team IS NULL)));"
        ),
        [policy_finding(
            "p",
            "note = ANY(ARRAY(SELECT g.grantee::TEXT FROM grants g WHERE g.team IS NULL))",
            "USING",
            "note IN (SELECT g.grantee::TEXT FROM grants g WHERE g.team IS NULL)",
        )],
    );
}

#[test]
fn a_policy_subquery_is_judged_by_the_indexes_of_its_own_tables() {
    let policy = |clause: &str, column: &str| {
        schema_findings(&format!(
            "CREATE POLICY p ON items FOR ALL USING (true) {clause} (EXISTS (
               SELECT 1 FROM grants g WHERE g.item_id = items.id AND g.{column} = ANY (ARRAY(SELECT teammates()))));"
        ))
    };
    let subquery = |clause: &str| {
        (
            format!(
                "Policy 'p' on 'items' tests `g.grantee = ANY(ARRAY(SELECT teammates()))` in its {clause} clause, {SCAN}."
            ),
            format!("Write the test as `g.grantee IN (SELECT * FROM teammates())`, {HASHED}."),
        )
    };
    assert_eq!(policy("WITH CHECK", "grantee"), [subquery("WITH CHECK")]);
    assert_eq!(policy("WITH CHECK", "team"), []);
    assert_eq!(
        schema_findings(
            "CREATE POLICY p ON items FOR SELECT USING (EXISTS (
               SELECT 1 FROM grants g WHERE g.item_id = items.id AND g.grantee = ANY (ARRAY(SELECT teammates()))));"
        ),
        [subquery("USING")],
    );
}

#[test]
fn views_function_bodies_and_statements_are_judged_by_their_where() {
    let scan = |subject: &str, test: &str, rewrite: &str| {
        (
            format!("{subject} tests `{test}`, {SCAN}."),
            format!("Write the test as `{rewrite}`, {HASHED}."),
        )
    };
    let note = "note = ANY(ARRAY(SELECT shared_notes()))";
    let note_in = "note IN (SELECT * FROM shared_notes())";
    let mut expected = vec![
        scan("Function 'f()'", note, note_in),
        scan("Function 'g()'", note, note_in),
        scan("Materialized view 'm'", note, note_in),
        scan("View 'v'", note, note_in),
        scan(
            "View 'joined'",
            "g.grantee = ANY(ARRAY(SELECT teammates()))",
            "g.grantee IN (SELECT * FROM teammates())",
        ),
    ];
    expected.sort();
    assert_eq!(
        schema_findings(
            "CREATE VIEW v AS SELECT id FROM items WHERE note = ANY (ARRAY(SELECT shared_notes()));
             CREATE VIEW kept AS SELECT id FROM items WHERE id = ANY (ARRAY(SELECT shared_items()));
             CREATE MATERIALIZED VIEW m AS SELECT id FROM items WHERE note = ANY (ARRAY(SELECT shared_notes()));
             CREATE VIEW joined AS SELECT i.id FROM items i JOIN grants g
               ON g.item_id = i.id AND g.grantee = ANY (ARRAY(SELECT teammates()));
             CREATE VIEW indexed_join AS SELECT i.id FROM items i JOIN grants g
               ON g.item_id = i.id AND g.team = ANY (ARRAY(SELECT teammates()));
             CREATE VIEW outer_join AS SELECT i.id FROM items i LEFT JOIN grants g
               ON g.item_id = i.id AND g.grantee = ANY (ARRAY(SELECT teammates()));
             CREATE FUNCTION f() RETURNS SETOF UUID LANGUAGE sql STABLE
               AS $$ SELECT id FROM items WHERE note = ANY (ARRAY(SELECT shared_notes())) $$;
             CREATE FUNCTION g() RETURNS SETOF UUID LANGUAGE plpgsql STABLE
               AS $$ BEGIN RETURN QUERY SELECT id FROM items WHERE note = ANY (ARRAY(SELECT shared_notes())); END $$;"
        ),
        expected,
    );
    for sql in [
        "SELECT id FROM items WHERE note = ANY (ARRAY(SELECT shared_notes()))",
        "UPDATE items SET owner_id = id WHERE note = ANY (ARRAY(SELECT shared_notes()))",
        "SELECT id FROM items WHERE EXISTS (SELECT 1 FROM grants g WHERE g.item_id = items.id)
           AND note = ANY (ARRAY(SELECT shared_notes()))",
    ] {
        assert_eq!(
            statement_findings(sql),
            [scan("The statement", note, note_in)],
            "{sql}"
        );
    }
    for sql in [
        "SELECT id FROM items WHERE id = ANY (ARRAY(SELECT shared_items()))",
        "SELECT id FROM items WHERE note IN (SELECT * FROM shared_notes())",
        "SELECT id FROM items WHERE id = ANY ($1)",
    ] {
        assert_eq!(statement_findings(sql), [], "{sql}");
    }
}

#[test]
fn a_statement_test_is_judged_by_what_its_own_select_resolves() {
    let scan = |test: &str, rewrite: &str| {
        (
            format!("The statement tests `{test}`, {SCAN}."),
            format!("Write the test as `{rewrite}`, {HASHED}."),
        )
    };
    let shared = "id = ANY(ARRAY(SELECT shared_items()))";
    for sql in [
        "SELECT id FROM items WHERE id = ANY (ARRAY(SELECT shared_items()))
           OR owner_id = (SELECT max(grantee) FROM grants WHERE team IN (SELECT owner_id FROM items))
           OR owner_id IN ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000002')
           OR ((owner_id = '00000000-0000-0000-0000-000000000003' OR owner_id IS NULL) AND id IS NOT NULL)",
        "SELECT id FROM items WHERE note = ANY (string_to_array('a,b', ','))",
        "SELECT s.id FROM (SELECT id FROM items) s WHERE s.id = ANY (ARRAY(SELECT shared_items()))",
    ] {
        assert_eq!(statement_findings(sql), [], "{sql}");
    }
    assert_eq!(
        statement_findings(
            "SELECT id FROM items WHERE id = ANY (ARRAY(SELECT shared_items()))
               OR owner_id = (SELECT g.grantee FROM grants g WHERE g.item_id = items.id LIMIT 1)"
        ),
        [scan(shared, "id IN (SELECT * FROM shared_items())")],
    );
    assert_eq!(
        statement_findings(
            "SELECT s.k FROM (SELECT id::text AS k FROM items) s WHERE s.k = ANY (ARRAY(SELECT shared_notes()))"
        ),
        [scan(
            "s.k = ANY(ARRAY(SELECT shared_notes()))",
            "s.k IN (SELECT * FROM shared_notes())",
        )],
    );
    assert_eq!(
        statement_findings(
            "SELECT i.id FROM items i JOIN grants g ON g.item_id = i.id
               WHERE (i.note || g.grantee::text) = ANY (ARRAY(SELECT shared_notes()))"
        ),
        [scan(
            "(i.note || g.grantee::TEXT) = ANY(ARRAY(SELECT shared_notes()))",
            "(i.note || g.grantee::TEXT) IN (SELECT * FROM shared_notes())",
        )],
    );
    assert_eq!(
        schema_findings(
            "CREATE FUNCTION h(who UUID) RETURNS SETOF UUID LANGUAGE sql STABLE
               AS $$ SELECT id FROM items WHERE id = ANY (ARRAY(SELECT shared_items())) OR owner_id = who $$;"
        ),
        [],
    );
}

const RESOURCES: &str = "
    CREATE TABLE resources (namespace_id UUID, id UUID, organization_namespace_id UUID NOT NULL,
        organization_id UUID NOT NULL, PRIMARY KEY (namespace_id, id));
    CREATE INDEX ON resources (organization_namespace_id, organization_id);
    CREATE FUNCTION organization_keys() RETURNS TABLE (namespace_id UUID, id UUID) LANGUAGE sql STABLE AS $$ SELECT NULL::uuid, NULL::uuid $$;
    CREATE FUNCTION residual_keys() RETURNS TABLE (namespace_id UUID, id UUID) LANGUAGE sql STABLE AS $$ SELECT NULL::uuid, NULL::uuid $$;";

#[test]
fn a_column_behind_a_leading_column_its_conjunction_tests_is_served() {
    for view in [
        "CREATE VIEW reached AS SELECT namespace_id, id FROM resources
         WHERE (organization_namespace_id = ANY (ARRAY(SELECT organization.namespace_id FROM organization_keys() organization))
               AND organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization)))
            OR (namespace_id = ANY (ARRAY(SELECT residual.namespace_id FROM residual_keys() residual))
               AND id = ANY (ARRAY(SELECT residual.id FROM residual_keys() residual)));",
        "CREATE VIEW reached AS SELECT id FROM resources
         WHERE organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization))
           AND organization_namespace_id IS NOT NULL;",
        "CREATE VIEW reached AS SELECT r.id FROM resources r JOIN resources s
           ON s.organization_namespace_id = r.namespace_id
           AND s.organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization))
         WHERE s.organization_namespace_id = '00000000-0000-0000-0000-000000000001';",
        "CREATE VIEW reached AS SELECT id FROM resources
         WHERE organization_namespace_id = '00000000-0000-0000-0000-000000000001'
           AND (organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization))
             OR id = ANY (ARRAY(SELECT residual.id FROM residual_keys() residual)) AND namespace_id IS NULL);",
    ] {
        assert_eq!(schema_findings(&format!("{RESOURCES} {view}")), [], "{view}");
    }
}

#[test]
fn a_column_behind_a_leading_column_its_conjunction_does_not_test_is_reported() {
    let organization = (
        format!(
            "View 'reached' tests `s.organization_id = ANY(ARRAY(SELECT organization.id FROM organization_keys() organization))`, {SCAN}."
        ),
        format!(
            "Write the test as `s.organization_id IN (SELECT organization.id FROM organization_keys() organization)`, {HASHED}."
        ),
    );
    for view in [
        "CREATE VIEW reached AS SELECT s.id FROM resources s
         WHERE s.organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization));",
        "CREATE VIEW reached AS SELECT s.id FROM resources r JOIN resources s ON s.id = r.id
         WHERE r.organization_namespace_id = '00000000-0000-0000-0000-000000000001'
           AND s.organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization));",
        "CREATE VIEW reached AS SELECT s.id FROM resources s
         WHERE s.organization_namespace_id = s.namespace_id
           AND s.organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization));",
        "CREATE VIEW reached AS SELECT s.id FROM resources s
         WHERE (s.organization_namespace_id IS NULL OR s.namespace_id IS NULL)
           AND s.organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization));",
        "CREATE VIEW reached AS SELECT s.id FROM resources s
         WHERE s.organization_namespace_id BETWEEN s.namespace_id AND s.id
           AND s.organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization));",
        "CREATE VIEW reached AS SELECT s.id FROM resources s
         WHERE (s.organization_namespace_id IS NULL
             AND (s.organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization))
               OR s.id = s.namespace_id))
           OR s.namespace_id IS NULL;",
    ] {
        assert_eq!(
            schema_findings(&format!("{RESOURCES} {view}")),
            std::slice::from_ref(&organization),
            "{view}"
        );
    }
    assert_eq!(
        schema_findings(&format!(
            "{RESOURCES} CREATE VIEW reached AS SELECT s.id FROM resources s
             WHERE (s.organization_namespace_id = '00000000-0000-0000-0000-000000000001'
                 AND s.namespace_id IS NULL)
               OR s.organization_id = ANY (ARRAY(SELECT organization.id FROM organization_keys() organization));"
        )),
        [organization],
    );
}

#[test]
fn an_ambiguous_column_is_a_lookup_error() {
    for sql in [
        "SELECT 1 FROM items, items AS other WHERE owner_id = ANY (ARRAY(SELECT teammates()))",
        "SELECT 1 FROM items, items AS other WHERE items.id = ANY (ARRAY(SELECT shared_items()))
           OR items.owner_id = (SELECT g.grantee FROM grants g WHERE g.item_id = id LIMIT 1)",
    ] {
        let diagnostics = constrainer().statement_diagnostics(&parse(SCHEMA), &statement(sql));
        assert!(
            matches!(diagnostics.as_slice(), [Error::Lookup(_)]),
            "{sql}: {diagnostics:?}"
        );
    }
    let diagnostics = constrainer().diagnostics(&parse(&format!(
        "{SCHEMA} CREATE POLICY p ON items FOR SELECT USING (EXISTS (
           SELECT 1 FROM grants, grants AS other WHERE grantee = ANY (ARRAY(SELECT teammates()))));"
    )));
    assert!(
        matches!(diagnostics.as_slice(), [Error::Lookup(_)]),
        "{diagnostics:?}"
    );
}

//! Nullable columns that checks keep `NULL` together, observed through the
//! public constrainer API.

use crate::rule_findings::findings;
use sqlippy::prelude::*;

fn reported_under(deployment: Deployment, sql: &str) -> Vec<String> {
    let mut constrainer: GenericConstrainer<ParserDB> = NullableAttributeGroup::default().into();
    constrainer.set_deployment(deployment);
    findings(&constrainer, "nullable_attribute_group", sql)
        .into_iter()
        .map(|(_, _, message)| message)
        .collect()
}

fn reported(sql: &str) -> Vec<String> {
    reported_under(Deployment::default(), sql)
}

fn submissions(checks: &str) -> String {
    format!(
        "CREATE TABLE submissions (id UUID PRIMARY KEY, state INTEGER NOT NULL,
            decision_code INTEGER, decision_weight INTEGER, {checks});"
    )
}

#[test]
fn every_way_of_tying_the_columns_to_the_state_is_reported_with_the_state() {
    for checks in [
        "CHECK ((state = 0) = (decision_code IS NULL)),
         CHECK ((decision_code IS NULL) = (decision_weight IS NULL))",
        "CHECK ((state = 0) = (decision_code IS NULL)),
         CHECK ((state = 0) = (decision_weight IS NULL))",
        "CHECK ((state = 0 AND decision_code IS NULL AND decision_weight IS NULL)
            OR (state <> 0 AND decision_code IS NOT NULL AND decision_weight IS NOT NULL))",
        "CHECK ((state = 0 AND num_nonnulls(decision_code, decision_weight) = 0)
            OR (state <> 0 AND num_nonnulls(decision_code, decision_weight) = 2))",
    ] {
        assert_eq!(
            reported(&submissions(checks)),
            [
                "The columns (decision_code, decision_weight) of 'submissions' are NULL exactly when state = 0, so they store an optional fact in nullable columns of its rows."
            ],
            "{checks}"
        );
    }
}

#[test]
fn a_chain_through_a_third_column_reports_one_maximal_group() {
    let messages = reported(
        "CREATE TABLE submissions (id UUID PRIMARY KEY, state TEXT NOT NULL,
            decided_at TIMESTAMPTZ, decision_code INTEGER, decision_weight INTEGER,
            CHECK ((state = 'open') = (decided_at IS NULL)),
            CHECK ((decided_at IS NULL) = (decision_code IS NULL)),
            CHECK ((decision_code IS NULL) = (decision_weight IS NULL)));",
    );
    assert_eq!(
        messages,
        [
            "The columns (decided_at, decision_code, decision_weight) of 'submissions' are NULL exactly when state = 'open', so they store an optional fact in nullable columns of its rows."
        ]
    );
}

#[test]
fn columns_set_exactly_in_one_state_name_that_state() {
    let messages = reported(&submissions(
        "CHECK ((state = 1) = (decision_code IS NOT NULL)),
         CHECK ((decision_code IS NULL) = (decision_weight IS NULL))",
    ));
    assert_eq!(
        messages,
        [
            "The columns (decision_code, decision_weight) of 'submissions' hold values exactly when state = 1, so they store an optional fact in nullable columns of its rows."
        ]
    );
}

#[test]
fn columns_kept_together_without_a_state_are_reported_as_together() {
    let messages = reported(
        "CREATE TABLE shipments (id UUID PRIMARY KEY, delivered_at TIMESTAMPTZ, signed_by TEXT,
            CHECK ((delivered_at IS NULL) = (signed_by IS NULL)));",
    );
    assert_eq!(
        messages,
        [
            "The columns (delivered_at, signed_by) of 'shipments' are NULL together, so they store an optional fact in nullable columns of its rows."
        ]
    );
}

#[test]
fn a_state_the_checks_do_not_tie_the_columns_to_is_not_named() {
    let messages = reported(&submissions(
        "CHECK (state = 0 OR state = 1),
         CHECK ((decision_code IS NULL) = (decision_weight IS NULL))",
    ));
    assert_eq!(
        messages,
        [
            "The columns (decision_code, decision_weight) of 'submissions' are NULL together, so they store an optional fact in nullable columns of its rows."
        ]
    );
}

#[test]
fn interleaved_groups_one_check_links_are_reported_apart() {
    let messages = reported(
        "CREATE TABLE shipments (id UUID PRIMARY KEY, delivered_at TIMESTAMPTZ,
            refunded_at TIMESTAMPTZ, signed_by TEXT, refund_reason TEXT,
            CHECK ((delivered_at IS NULL) = (signed_by IS NULL)),
            CHECK ((refunded_at IS NULL) = (refund_reason IS NULL)),
            CHECK (refunded_at IS NULL OR delivered_at IS NOT NULL));",
    );
    assert_eq!(
        messages,
        [
            "The columns (delivered_at, signed_by) of 'shipments' are NULL together, so they store an optional fact in nullable columns of its rows.",
            "The columns (refunded_at, refund_reason) of 'shipments' are NULL together, so they store an optional fact in nullable columns of its rows.",
        ]
    );
}

#[test]
fn columns_the_checks_do_not_prove_together_are_left_alone() {
    for checks in [
        // A NULL state satisfies both checks whatever the columns hold.
        "CHECK ((nullable_state = 0) = (decision_code IS NULL)),
         CHECK ((nullable_state = 0) = (decision_weight IS NULL))",
        // A count of one is an exclusive arc.
        "CHECK ((state = 0 AND num_nonnulls(decision_code, decision_weight) = 0)
            OR (state <> 0 AND num_nonnulls(decision_code, decision_weight) = 1))",
        // Required in one state, either may be set in the other.
        "CHECK (state = 0 OR (decision_code IS NOT NULL AND decision_weight IS NOT NULL))",
        // Never set together.
        "CHECK (decision_code IS NULL AND decision_weight IS NULL)",
        // Never absent.
        "CHECK (decision_code IS NOT NULL AND decision_weight IS NOT NULL)",
    ] {
        let sql = format!(
            "CREATE TABLE submissions (id UUID PRIMARY KEY, state INTEGER NOT NULL,
                nullable_state INTEGER, decision_code INTEGER, decision_weight INTEGER, {checks});"
        );
        assert_eq!(reported(&sql), Vec::<String>::new(), "{checks}");
    }
}

#[test]
fn an_unvalidated_check_keeps_nothing_together() {
    let sql = format!(
        "{} ALTER TABLE submissions ADD CONSTRAINT together
            CHECK ((decision_code IS NULL) = (decision_weight IS NULL)) NOT VALID;",
        submissions("CHECK (state >= 0)")
    );
    assert_eq!(reported(&sql), Vec::<String>::new());
}

const PROPOSALS: &str =
    "CREATE TABLE proposals (namespace_id UUID, id UUID, PRIMARY KEY (namespace_id, id));";

#[test]
fn an_optional_reference_alone_is_left_alone() {
    let sql = format!(
        "{PROPOSALS} CREATE TABLE submissions (id UUID PRIMARY KEY, state TEXT NOT NULL,
            proposal_namespace_id UUID, proposal_id UUID,
            FOREIGN KEY (proposal_namespace_id, proposal_id) REFERENCES proposals (namespace_id, id),
            CHECK ((state = 'open') = (proposal_id IS NULL)),
            CHECK ((proposal_namespace_id IS NULL) = (proposal_id IS NULL)));"
    );
    assert_eq!(reported(&sql), Vec::<String>::new());
}

#[test]
fn a_declared_external_foreign_key_makes_an_optional_reference() {
    let sql = format!(
        "{PROPOSALS} CREATE TABLE submissions (id UUID PRIMARY KEY,
            picked_namespace_id UUID, picked_proposal_id UUID,
            CHECK ((picked_namespace_id IS NULL) = (picked_proposal_id IS NULL)));"
    );
    assert_eq!(reported(&sql).len(), 1);
    let deployment = Deployment::default().with_external_foreign_key(
        "public",
        "submissions",
        ["picked_namespace_id", "picked_proposal_id"],
        "public",
        "proposals",
        ["namespace_id", "id"],
    );
    assert_eq!(reported_under(deployment, &sql), Vec::<String>::new());
}

#[test]
fn foreign_keys_sharing_columns_of_the_group_make_one_optional_reference() {
    let sql = "CREATE TABLE models (id UUID PRIMARY KEY);
        CREATE TABLE slots (id UUID, model_id UUID REFERENCES models (id), PRIMARY KEY (id),
            UNIQUE (id, model_id));
        CREATE TABLE templates (id UUID PRIMARY KEY, slot_id UUID, model_id UUID,
            FOREIGN KEY (model_id) REFERENCES models (id),
            FOREIGN KEY (slot_id, model_id) REFERENCES slots (id, model_id),
            CHECK ((slot_id IS NULL) = (model_id IS NULL)));";
    assert_eq!(reported(sql), Vec::<String>::new());
}

#[test]
fn an_attribute_beside_an_optional_reference_keeps_the_group_reported() {
    let sql = format!(
        "{PROPOSALS} CREATE TABLE users (id UUID PRIMARY KEY);
         CREATE TABLE installations (id UUID PRIMARY KEY);
         CREATE TABLE submissions (id UUID PRIMARY KEY,
            state TEXT NOT NULL CHECK (state IN ('open', 'accepted', 'dismissed')),
            decided_by_id UUID REFERENCES users (id),
            decided_by_installation_id UUID REFERENCES installations (id),
            decided_at TIMESTAMPTZ, decided_proposal_namespace_id UUID, decided_proposal_id UUID,
            FOREIGN KEY (decided_proposal_namespace_id, decided_proposal_id)
                REFERENCES proposals (namespace_id, id),
            CHECK ((decided_proposal_namespace_id IS NULL) = (decided_proposal_id IS NULL)),
            CHECK ((state = 'open') = (decided_at IS NULL)),
            CHECK ((state = 'open' AND decided_by_id IS NULL AND decided_by_installation_id IS NULL
                    AND decided_proposal_id IS NULL)
                OR (state <> 'open' AND num_nonnulls(decided_by_id, decided_by_installation_id) = 1
                    AND decided_proposal_id IS NOT NULL)));"
    );
    assert_eq!(
        reported(&sql),
        [
            "The columns (decided_at, decided_proposal_namespace_id, decided_proposal_id) of 'submissions' are NULL exactly when state = 'open', so they store an optional fact in nullable columns of its rows."
        ]
    );
}

#[test]
fn two_unrelated_optional_references_sharing_their_presence_are_reported() {
    let sql = "CREATE TABLE users (id UUID PRIMARY KEY);
        CREATE TABLE proposals (id UUID PRIMARY KEY);
        CREATE TABLE submissions (id UUID PRIMARY KEY,
            decided_by_id UUID REFERENCES users (id), proposal_id UUID REFERENCES proposals (id),
            CHECK ((decided_by_id IS NULL) = (proposal_id IS NULL)));";
    assert_eq!(reported(sql).len(), 1);
}

const NAMESPACED: &str =
    "CREATE TABLE installations (namespace_id UUID, id UUID, PRIMARY KEY (namespace_id, id));";

#[test]
fn an_identifier_naming_a_key_without_a_foreign_key_is_left_alone() {
    for (table, prefix) in [
        ("account_events", "app_"),
        ("account_events", "installation_"),
        ("account_events", "subject_"),
        ("audit_events", "installation_"),
        ("platform_audit_events", "installation_"),
        ("memberships", "invitation_"),
        ("resources", "created_by_installation_"),
        ("procedure_assets", "parent_template_"),
    ] {
        let sql = format!(
            "{NAMESPACED} CREATE TABLE {table} (id UUID PRIMARY KEY,
                {prefix}namespace_id UUID, {prefix}id UUID,
                CHECK (({prefix}namespace_id IS NULL) = ({prefix}id IS NULL)));"
        );
        assert_eq!(reported(&sql), Vec::<String>::new(), "{table} {prefix}");
    }
}

#[test]
fn an_identifier_naming_a_unique_key_is_left_alone() {
    let sql = "CREATE TABLE apps (namespace_id UUID NOT NULL, id UUID NOT NULL,
            UNIQUE (namespace_id, id));
        CREATE TABLE events (id UUID PRIMARY KEY, app_namespace_id UUID, app_id UUID,
            CHECK ((app_namespace_id IS NULL) = (app_id IS NULL)));";
    assert_eq!(reported(sql), Vec::<String>::new());
}

#[test]
fn columns_naming_no_key_of_a_compatible_type_are_reported() {
    for columns in [
        "decided_by_id UUID, decided_at TIMESTAMPTZ,
         CHECK ((decided_by_id IS NULL) = (decided_at IS NULL))",
        "installation_namespace_id TEXT, installation_id TEXT,
         CHECK ((installation_namespace_id IS NULL) = (installation_id IS NULL))",
        "installation_namespace_id UUID, installation_id UUID, installed_at TIMESTAMPTZ,
         CHECK ((installation_namespace_id IS NULL) = (installation_id IS NULL)),
         CHECK ((installation_id IS NULL) = (installed_at IS NULL))",
    ] {
        let sql = format!("{NAMESPACED} CREATE TABLE events (id UUID PRIMARY KEY, {columns});");
        assert_eq!(reported(&sql).len(), 1, "{columns}");
    }
}

#[test]
fn one_arm_of_an_exclusive_choice_is_left_alone() {
    let sql = "CREATE TABLE variables (id UUID PRIMARY KEY,
        parameter_namespace_id UUID, parameter_id UUID, reading_column_name TEXT,
        source_slot_namespace_id UUID, source_slot_id UUID, asset_column_name TEXT,
        CHECK ((parameter_namespace_id IS NULL) = (parameter_id IS NULL)),
        CHECK ((source_slot_namespace_id IS NULL) = (source_slot_id IS NULL)),
        CHECK ((source_slot_id IS NULL) = (asset_column_name IS NULL)),
        CHECK ((parameter_id IS NOT NULL AND reading_column_name IS NULL AND asset_column_name IS NULL)
            OR (parameter_id IS NULL AND reading_column_name IS NOT NULL AND asset_column_name IS NULL)
            OR (parameter_id IS NULL AND reading_column_name IS NULL AND asset_column_name IS NOT NULL)));";
    assert_eq!(reported(sql), Vec::<String>::new());
}

//! Submodule providing rules that span several schema objects.

/// Defines a schema rule's struct, constructor, registration and metadata.
macro_rules! schema_rule {
    (
        $(#[$doc:meta])*
        $name:ident, $group:expr, $rationale:literal, $source:expr, $example:expr
    ) => {
        rule_definition!(
            $(#[$doc])* $name, register_schema_rule, $group, $rationale, $source, $example
        );
    };
}

mod policy_read_cycle;
pub use policy_read_cycle::{FunctionMediatedPolicyCycle, LatentPolicyReadCycle, PolicyReadCycle};
mod reachable_materialized_view;
pub use reachable_materialized_view::ReachableMaterializedView;
mod reachable_foreign_table;
pub use reachable_foreign_table::ReachableForeignTable;
mod catalogue_rules;
mod exposure_rules;
mod extension_without_version;
pub use extension_without_version::ExtensionWithoutVersion;
mod computed_float_equality;
mod float_equality;
mod geometric_comparisons;
pub use geometric_comparisons::{FuzzyGeometricEquality, GeometricMeasureComparison};
mod implicit_conversion;
mod implicit_precedence;
mod inner_join_nullable_foreign_key;
mod linear_array_membership;
mod mixed_interval_unit_comparison;
mod nil_uuid_sentinel;
mod not_in_null_list;
mod not_in_nullable_subquery;
mod not_in_subquery;
mod null_comparison;
mod nullable_concatenation;
mod set_call_as_exists;
mod set_call_spelling;
mod unrestricted_interval_units;
pub use nullable_concatenation::NullableConcatenation;
mod nullable_unique;
mod owner_rights_view;
pub use exposure_rules::{
    DefinerSchemaWithoutDefaultRevoke, ExtensionInExposedSchema, MaterializedViewExposed,
    OwnerRightsViewExposed, PublicDefaultPrivilege, ReachableSequence,
    SecurityBarrierMissingOnFilteringView, SecurityDefinerFunctionExposed,
};
pub use nullable_unique::NullableUniqueColumn;
mod table_hygiene_rules;
pub use catalogue_rules::{
    PublicSchemaCreate, QueryRewriteRule, ReservedKeywordIdentifier, TableInheritance,
    TruncatedIdentifier, UnloggedTable, UnvalidatedConstraint, WildcardView,
};
pub use computed_float_equality::ComputedFloatEquality;
pub use float_equality::FloatEquality;
pub use implicit_conversion::ImplicitConversion;
pub use implicit_precedence::ImplicitPrecedence;
pub use inner_join_nullable_foreign_key::InnerJoinNullableForeignKey;
pub use linear_array_membership::LinearArrayMembership;
pub use mixed_interval_unit_comparison::MixedIntervalUnitComparison;
pub use nil_uuid_sentinel::NilUuidSentinel;
pub use not_in_null_list::NotInNullList;
pub use not_in_nullable_subquery::NotInNullableSubquery;
pub use not_in_subquery::NotInSubquery;
pub use null_comparison::NullComparison;
pub use set_call_as_exists::SetCallAsExists;
pub use set_call_spelling::SetCallSpelling;
pub use table_hygiene_rules::{
    AutovacuumDisabledTable, MultiplePermissivePolicies, RegColumnType,
    RowLevelSecurityWithoutPolicies,
};
pub use unrestricted_interval_units::UnrestrictedIntervalUnits;
mod type_rules;
pub use owner_rights_view::OwnerRightsView;
pub use type_rules::{
    BlankPaddedCharacter, ClientWrittenScaledNumeric, JsonType, MoneyType, ScaledNumeric,
    TimeWithTimeZone, TimestampWithoutTimeZone, ZeroPrecisionTimestamp,
};
mod self_asserted_claim_policy;
pub use self_asserted_claim_policy::SelfAssertedClaimPolicy;
mod self_granting_write;
pub use self_granting_write::SelfGrantingWrite;
mod subject_settable_attribute;
pub use subject_settable_attribute::SubjectSettableAttribute;
mod authority_attribute_writable_below_threshold;
pub use authority_attribute_writable_below_threshold::AuthorityAttributeWritableBelowThreshold;
mod unaudited_authority_table;
pub use unaudited_authority_table::UnauditedAuthorityTable;
mod monotonic_flag_reset;
pub use monotonic_flag_reset::MonotonicFlagReset;
mod repeated_setting_read;
pub use repeated_setting_read::RepeatedSettingRead;
mod setting_cast_through_modifier;
pub use setting_cast_through_modifier::SettingCastThroughModifier;
mod role_defined_in_schema;
pub use role_defined_in_schema::RoleDefinedInSchema;
mod definer_takes_acting_user;
mod unscoped_unique_constraint;
pub use definer_takes_acting_user::DefinerTakesActingUser;
pub use unscoped_unique_constraint::UnscopedUniqueConstraintOnRowLevelSecurityTable;
mod client_role_bypass;
pub use client_role_bypass::{
    ClientRoleBypassesRowLevelSecurity, SettableMembershipInBypassingRole,
};
mod client_role_time_zone;
pub use client_role_time_zone::ClientRoleTimeZone;
mod unused_cte;
pub use unused_cte::UnusedCte;
mod cte_shadows_relation;
pub use cte_shadows_relation::CteShadowsRelation;
mod nonterminating_recursive_cte;
pub use nonterminating_recursive_cte::NonterminatingRecursiveCte;
mod duplicating_recursive_cte;
pub use duplicating_recursive_cte::DuplicatingRecursiveCte;
mod unindexed_recursive_join;
pub use unindexed_recursive_join::UnindexedRecursiveJoin;
mod join_on_non_key_columns;
pub use join_on_non_key_columns::JoinOnNonKeyColumns;
mod parallel_tables;
pub use parallel_tables::ParallelTables;
mod foreign_key_cycle;
pub use foreign_key_cycle::ForeignKeyCycle;
mod recursive_step_over_union;
pub use recursive_step_over_union::RecursiveStepOverUnion;
mod unseeded_policy_set;
pub use unseeded_policy_set::UnseededPolicySet;
mod cross_tenant_cap;
pub use cross_tenant_cap::CrossTenantCap;
mod definer_maintained_column_client_writable;
pub use definer_maintained_column_client_writable::DefinerMaintainedColumnClientWritable;
mod catalog_name_as_text;
pub use catalog_name_as_text::CatalogNameAsText;
mod case_sensitive_email;
pub use case_sensitive_email::CaseSensitiveEmail;
mod repeated_recursion_bound;
pub use repeated_recursion_bound::RepeatedRecursionBound;
mod ordered_set_as_disjunction;
pub use ordered_set_as_disjunction::OrderedSetAsDisjunction;
mod type_name_case_collision;
pub use type_name_case_collision::TypeNameCaseCollision;
mod before_trigger_writes_other_table;
pub use before_trigger_writes_other_table::BeforeTriggerWritesOtherTable;
mod unfiltered_change_trigger;
pub use unfiltered_change_trigger::UnfilteredChangeTrigger;
mod authorization_in_trigger;
pub use authorization_in_trigger::AuthorizationInTrigger;
mod trigger_filter_in_body;
pub use trigger_filter_in_body::TriggerFilterInBody;
mod deferred_check_deleted_row;
pub use deferred_check_deleted_row::DeferredCheckDeletedRow;
mod immediate_key_between_cascades;
pub use immediate_key_between_cascades::ImmediateKeyBetweenCascades;
mod timestamp_date_equality;
pub use timestamp_date_equality::TimestampDateEquality;
mod current_time_equality;
pub use current_time_equality::CurrentTimeEquality;
mod session_time_zone_dependence;
pub use session_time_zone_dependence::SessionTimeZoneDependence;
mod duplicate_table_doc;
pub use duplicate_table_doc::DuplicateTableDoc;
mod duplicate_trigger_doc;
pub use duplicate_trigger_doc::DuplicateTriggerDoc;
mod missing_trigger_doc;
pub use missing_trigger_doc::MissingTriggerDoc;
mod duplicate_function_doc;
pub use duplicate_function_doc::DuplicateFunctionDoc;
mod missing_view_doc;
pub use missing_view_doc::MissingViewDoc;
mod missing_type_doc;
pub use missing_type_doc::MissingTypeDoc;
mod missing_sequence_doc;
pub use missing_sequence_doc::MissingSequenceDoc;
mod missing_index_doc;
pub use missing_index_doc::MissingIndexDoc;

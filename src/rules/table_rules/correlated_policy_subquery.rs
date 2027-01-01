//! Submodule providing the `CorrelatedPolicySubquery` rule.

use sql_traits::traits::{DatabaseLike, PolicyLike, TableLike};

use crate::{
    engine::Engine,
    error::{Interruption, PolicySite},
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::policy_support::{per_row_subqueries, walked_clauses},
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

/// Struct defining a rule that reports a policy subquery joined to the row
/// being checked that PostgreSQL runs again for each row.
///
/// PostgreSQL evaluates a policy expression for each candidate row. A
/// subquery referencing the row runs again for each of them, while a subquery
/// that only selects the caller's keys is computed once and compared.
///
/// An `EXISTS` joined to the row only by equalities its `WHERE` combines with
/// `AND`, over types PostgreSQL hashes, is not reported. PostgreSQL either
/// runs it once and hashes the keys it finds, or probes it for each row when
/// it expects few rows.
///
/// The rule does not run on SQLite, which has no row-level security policies.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = CorrelatedPolicySubquery::default().into();
/// let schema = "CREATE TABLE docs (team_id INT); CREATE TABLE team_user (team_id INT, user_id TEXT);";
///
/// let joined = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "{schema} CREATE POLICY p ON docs USING (
///        current_user IN (SELECT user_id FROM team_user WHERE team_user.team_id = docs.team_id));"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&joined).is_err());
///
/// let set = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "{schema} CREATE POLICY p ON docs USING (
///        team_id IN (SELECT team_id FROM team_user WHERE user_id = current_user));"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&set).is_ok());
///
/// let hashed = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///     "{schema} CREATE POLICY p ON docs USING (EXISTS (
///        SELECT 1 FROM team_user
///        WHERE team_user.team_id = docs.team_id AND user_id = current_user));"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&hashed).is_ok());
/// ```
pub struct CorrelatedPolicySubquery<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for CorrelatedPolicySubquery<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<CorrelatedPolicySubquery<DB>> for GenericConstrainer<DB> {
    fn from(rule: CorrelatedPolicySubquery<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_table_rule(Box::new(rule));
        constrainer
    }
}

impl<DB> Rule for CorrelatedPolicySubquery<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(CorrelatedPolicySubquery),
            group: LintGroup::Perf,
            rationale: "PostgreSQL evaluates a policy against each candidate row, so a subquery joined to the row runs once per row. A set of the caller's keys is computed once, and PostgreSQL can hash an `EXISTS` joined to the row only by equalities instead of running it per row.",
            source: Some(
                "https://supabase.com/docs/guides/database/postgres/row-level-security-performance",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE docs (team_id INT);\n\
CREATE TABLE team_user (team_id INT, user_id TEXT);\n\
CREATE POLICY p ON docs USING (current_setting('app.user_id', true) IN (SELECT user_id FROM team_user WHERE team_user.team_id = docs.team_id));",
                good: "CREATE TABLE docs (team_id INT);\n\
CREATE TABLE team_user (team_id INT, user_id TEXT);\n\
CREATE POLICY p ON docs USING (team_id IN (SELECT team_id FROM team_user WHERE user_id = current_setting('app.user_id', true)));",
            },
        };
        &METADATA
    }

    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }
}

impl<DB: DatabaseLike> TableRule for CorrelatedPolicySubquery<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for policy in table.policies(database)? {
            let clauses = walked_clauses(database, policy)?;
            for (clause, expression) in clauses {
                let Some(expression) = expression else {
                    continue;
                };
                let mut subqueries = Vec::new();
                per_row_subqueries(database, table, expression, |query| {
                    subqueries.push(query.to_string());
                    Ok(())
                })?;
                for subquery in subqueries {
                    let (name, table_name) = (policy.name(), table.table_name());
                    reporter.policies(
                        vec![PolicySite {
                            table: Box::new(table.clone()),
                            policy: Box::new(policy.clone()),
                            clause,
                            expression: subquery,
                        }],
                        format!(
                            "Policy '{name}' on '{table_name}' runs a subquery joined to the checked row in its {clause} clause."
                        ),
                        "Select the caller's keys without referencing the row and compare the row to them, for example `team_id IN (SELECT team_id FROM team_user WHERE user_id = (SELECT auth.uid()))`, or join an `EXISTS` to the row by equalities alone, which PostgreSQL can hash.".to_owned(),
                    )?;
                }
            }
        }
        Ok(())
    }
}

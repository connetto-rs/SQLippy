//! Submodule providing the `ClientRoleTimeZone` rule.

use sql_traits::traits::DatabaseLike;

use crate::{
    deployment::Declaration,
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

/// Struct defining a rule that reports a `TimeZone` set with `ALTER ROLE`,
/// in one database or in every one, on a declared anonymous or app role.
///
/// A client role serves callers in every zone, so the zone belongs to the
/// request, which sets it with `SET LOCAL timezone`. A login role standing
/// for one population in one place is not a client role and stays
/// unreported. The rule does not run on SQLite, which has no roles, and is
/// inactive until the deployment declares an anonymous or app role.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let mut constrainer: GenericConstrainer<ParserDB> = ClientRoleTimeZone::default().into();
/// constrainer.set_deployment(Deployment::default().with_app_role("app_user"));
///
/// let zoned = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE ROLE app_user; ALTER ROLE app_user SET timezone = 'Europe/Rome';",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&zoned).is_err());
/// ```
pub struct ClientRoleTimeZone<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for ClientRoleTimeZone<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<ClientRoleTimeZone<DB>> for GenericConstrainer<DB> {
    fn from(rule: ClientRoleTimeZone<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer
    }
}

impl<DB> Rule for ClientRoleTimeZone<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(ClientRoleTimeZone),
            group: LintGroup::Suspicious,
            rationale: "A client role serves callers in every time zone, so a zone set on the role is wrong for most of them and belongs to the request.",
            source: Some("https://www.postgresql.org/docs/current/sql-alterrole.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE ROLE authenticated NOLOGIN;\n\
ALTER ROLE authenticated SET timezone = 'Europe/Rome';",
                good: "CREATE ROLE authenticated NOLOGIN;\n\
-- each request runs SET LOCAL timezone = 'Europe/Rome'\n\
CREATE ROLE rome_kiosk LOGIN;\n\
ALTER ROLE rome_kiosk SET timezone = 'Europe/Rome';",
            },
        };
        &METADATA
    }

    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn requires(&self) -> &'static [Declaration] {
        &[Declaration::ClientRoles]
    }
}

impl<DB: DatabaseLike> SchemaRule for ClientRoleTimeZone<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let deployment = reporter.deployment();
        for setting in database.role_settings() {
            let Some(role) = setting.role().filter(|role| {
                setting.is_named("timezone")
                    && deployment
                        .anonymous_roles()
                        .chain(deployment.app_roles())
                        .any(|client| client == *role)
            }) else {
                continue;
            };
            let (in_database, clause) = match setting.database() {
                Some(name) => (
                    format!(" in database '{name}'"),
                    format!(" IN DATABASE {name}"),
                ),
                None => (String::new(), String::new()),
            };
            reporter.role_setting(
                setting,
                format!("Client role '{role}' has its time zone set{in_database}, so every caller acting as it gets that zone wherever they are."),
                format!("Run ALTER ROLE {role}{clause} RESET timezone and set each caller's zone per request with SET LOCAL timezone."),
            )?;
        }
        Ok(())
    }
}

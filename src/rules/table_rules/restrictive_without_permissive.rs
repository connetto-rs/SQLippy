//! Submodule providing the `RestrictiveWithoutPermissive` rule.

use std::collections::BTreeSet;

use sql_traits::{
    structs::{ActingRole, TablePrivileges},
    traits::{DatabaseLike, PolicyLike, TableLike},
};
use sqlparser::ast::CreatePolicyType;

use crate::{
    engine::Engine,
    error::{Interruption, PolicyClause, PolicySite},
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::policy_support::{Command, held_roles, policy_roles},
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

/// Struct defining a rule that reports a restrictive policy no permissive
/// policy lets take effect.
///
/// PostgreSQL grants a row only through a permissive policy and then narrows
/// it with every restrictive policy, so a restrictive policy matters only for
/// a caller and command some permissive policy also covers. A restrictive
/// policy is reported when no caller is reached both by it and by a
/// permissive policy for one of its commands, and some caller it reaches may
/// hold the table privilege for one of them. The callers considered are
/// every declared role with the roles it inherits through memberships
/// granted with `INHERIT`, as PostgreSQL follows them, every role a policy
/// names without declaring it, and a caller holding only `PUBLIC`. The
/// reported policy's roles then cannot run those commands at all, and its
/// condition never decides anything. A restrictive policy over every command
/// beside a permissive policy for one of them is the usual floor of a
/// read-only table and is not reported.
///
/// A caller the database proves lacks the privilege for a command is refused
/// by the privilege system before any policy runs. A parsed schema proves it
/// through a `REVOKE` naming the caller's role, and a live catalog through
/// the missing grant. A restrictive policy over only such callers and
/// commands is a cap installed ahead of the grant, which takes effect once a
/// grant and a permissive policy arrive beneath it, and is not reported.
///
/// The rule does not run on SQLite, which has no row-level security policies.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> =
///     RestrictiveWithoutPermissive::default().into();
///
/// let alone = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE docs (is_public BOOL);
///      CREATE POLICY pub ON docs AS RESTRICTIVE FOR SELECT USING (is_public);",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&alone).is_err());
///
/// let narrowed = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE docs (is_public BOOL);
///      CREATE POLICY pub ON docs AS RESTRICTIVE FOR SELECT USING (is_public);
///      CREATE POLICY everyone ON docs FOR SELECT USING (true);",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&narrowed).is_ok());
///
/// let ahead_of_grants = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE ROLE bot;
///      CREATE TABLE docs (is_public BOOL);
///      REVOKE ALL ON docs FROM bot;
///      CREATE POLICY cap ON docs AS RESTRICTIVE FOR UPDATE TO bot USING (is_public);",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&ahead_of_grants).is_ok());
/// ```
pub struct RestrictiveWithoutPermissive<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for RestrictiveWithoutPermissive<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<RestrictiveWithoutPermissive<DB>> for GenericConstrainer<DB> {
    fn from(rule: RestrictiveWithoutPermissive<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_table_rule(Box::new(rule));
        constrainer
    }
}

impl<DB> Rule for RestrictiveWithoutPermissive<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(RestrictiveWithoutPermissive),
            group: LintGroup::Suspicious,
            rationale: "A restrictive policy only narrows what a permissive policy grants, so without a permissive policy for its commands and roles it never takes effect and those roles are denied outright.",
            source: Some("https://www.postgresql.org/docs/current/ddl-rowsecurity.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE docs (id INT PRIMARY KEY, is_public BOOL);\n\
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\n\
CREATE POLICY pub ON docs AS RESTRICTIVE FOR SELECT USING (is_public);",
                good: "CREATE TABLE docs (id INT PRIMARY KEY, is_public BOOL);\n\
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\n\
CREATE POLICY pub ON docs AS RESTRICTIVE FOR SELECT USING (is_public);\n\
CREATE POLICY everyone ON docs FOR SELECT USING (true);",
            },
        };
        &METADATA
    }

    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }
}

/// Whether a policy for `roles`, `None` standing for `PUBLIC`, applies to a
/// caller holding `held`.
fn applies(roles: Option<&[String]>, held: &BTreeSet<String>) -> bool {
    roles.is_none_or(|roles| roles.iter().any(|role| held.contains(role)))
}

/// One caller a policy may reach.
struct Caller<C> {
    /// The roles the caller holds.
    held: BTreeSet<String>,
    /// The privileges the caller may hold on the table, `None` for a role no
    /// statement declares, which may hold any.
    possible: Option<TablePrivileges<C>>,
}

impl<C: PartialEq> Caller<C> {
    /// Whether the caller may hold the table privilege `command` needs.
    fn may_run(&self, command: Command) -> bool {
        self.possible.as_ref().is_none_or(|possible| match command {
            Command::Select => possible.select.on_any_column(),
            Command::Insert => possible.insert.on_any_column(),
            Command::Update => possible.update.on_any_column(),
            Command::Delete => possible.delete,
        })
    }
}

impl<DB: DatabaseLike> TableRule for RestrictiveWithoutPermissive<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let policies: Vec<_> = table.policies(database)?.collect();
        if policies
            .iter()
            .all(|policy| policy.policy_type() != CreatePolicyType::Restrictive)
        {
            return Ok(());
        }
        let mut callers = Vec::new();
        for role in database.roles() {
            callers.push(Caller {
                held: held_roles(database, role),
                possible: Some(table.possible_privileges(role, database)?),
            });
        }
        for policy in &policies {
            for role in policy_roles(database, policy).unwrap_or_default() {
                if database.role(&role).is_none() {
                    callers.push(Caller {
                        held: BTreeSet::from([role]),
                        possible: None,
                    });
                }
            }
        }
        callers.push(Caller {
            held: BTreeSet::new(),
            possible: Some(table.possible_privileges(ActingRole::Public, database)?),
        });
        let permissive: Vec<_> = policies
            .iter()
            .filter(|policy| policy.policy_type() != CreatePolicyType::Restrictive)
            .map(|policy| (policy.command(), policy_roles(database, policy)))
            .collect();
        for policy in &policies {
            if policy.policy_type() != CreatePolicyType::Restrictive {
                continue;
            }
            let roles = policy_roles(database, policy);
            let mut effective = false;
            let mut denied = false;
            for caller in callers
                .iter()
                .filter(|caller| applies(roles.as_deref(), &caller.held))
            {
                for command in Command::ALL
                    .into_iter()
                    .filter(|command| command.covered_by(policy.command()))
                {
                    let permitted = permissive.iter().any(|(granted, granted_roles)| {
                        command.covered_by(*granted)
                            && applies(granted_roles.as_deref(), &caller.held)
                    });
                    effective |= permitted;
                    denied |= !permitted && caller.may_run(command);
                }
            }
            if effective || !denied {
                continue;
            }
            let mut sites: Vec<PolicySite<DB>> = Vec::new();
            for (clause, expression) in [
                (PolicyClause::Using, policy.using_expression(database)?),
                (PolicyClause::WithCheck, policy.check_expression(database)?),
            ] {
                if let Some(expression) = expression {
                    sites.push(PolicySite {
                        table: Box::new(table.clone()),
                        policy: Box::new((*policy).clone()),
                        clause,
                        expression: expression.to_string(),
                    });
                }
            }
            let name = policy.name();
            reporter.policies(
                sites,
                format!(
                    "Restrictive policy '{name}' on '{}' narrows commands no permissive policy grants to its roles, so it never takes effect and those roles cannot run them at all.",
                    table.table_name()
                ),
                format!(
                    "Add the permissive policy that grants what '{name}' narrows, revoke those commands from its roles if '{name}' is a cap installed ahead of their grants, or drop '{name}' if those roles are meant to be denied."
                ),
            )?;
        }
        Ok(())
    }
}

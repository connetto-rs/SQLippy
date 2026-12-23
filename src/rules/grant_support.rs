//! Facts about grants to the client roles a deployment declares, shared by the
//! grant rules.

use std::{borrow::Cow, cell::LazyCell, collections::BTreeSet, mem};

use sql_traits::{
    errors::LookupError,
    structs::{ExtensionGrant, PrivilegeHolder},
    traits::{
        ColumnGrantLike, ColumnLike, DatabaseLike, FunctionLike, GrantLike, Relation, RoleLike,
        TableLike,
    },
    utils::identifier_resolution::normalize_identifier,
};
use sqlparser::ast::{Action, Grantee, GranteeName, Ident};

use crate::{
    deployment::Deployment,
    engine::Engine,
    rules::policy_support::{Command, held_by_name, held_roles, policy_roles},
};

/// The privileges the install script of an extension left on an object the
/// extension owns, none for an object no extension owns.
#[derive(Default)]
pub(crate) struct InstalledGrants<'a>(Vec<ExtensionGrant<'a>>);

impl<'a> InstalledGrants<'a> {
    /// Reads what `extension_privileges` answers for one object.
    pub(crate) fn new(grants: impl Iterator<Item = ExtensionGrant<'a>>) -> Self {
        Self(grants.collect())
    }

    /// Whether the install script granted each privilege of the relation
    /// grant `grant`.
    pub(crate) fn hold<DB: DatabaseLike>(&self, database: &DB, grant: &DB::TableGrant) -> bool {
        self.hold_on(database, grant, &[None], ExtensionGrant::privileges)
    }

    /// Whether the install script granted each privilege of the column grant
    /// `grant` on each of its columns.
    pub(crate) fn hold_columns<DB: DatabaseLike>(
        &self,
        database: &DB,
        grant: &DB::ColumnGrant,
    ) -> bool {
        self.hold_on(
            database,
            grant,
            &column_names(grant),
            ExtensionGrant::privileges,
        )
    }

    /// As [`hold`](Self::hold), for privileges granted `WITH GRANT OPTION`.
    pub(crate) fn hold_grantable<DB: DatabaseLike>(
        &self,
        database: &DB,
        grant: &DB::TableGrant,
    ) -> bool {
        self.hold_on(database, grant, &[None], ExtensionGrant::grantable)
    }

    /// As [`hold_columns`](Self::hold_columns), for privileges granted `WITH
    /// GRANT OPTION`.
    pub(crate) fn hold_columns_grantable<DB: DatabaseLike>(
        &self,
        database: &DB,
        grant: &DB::ColumnGrant,
    ) -> bool {
        self.hold_on(
            database,
            grant,
            &column_names(grant),
            ExtensionGrant::grantable,
        )
    }

    /// Whether `installed` lists each privilege of `grant`, on each of
    /// `columns` or on the relation for `None`, for each of its grantees.
    fn hold_on<DB: DatabaseLike>(
        &self,
        database: &DB,
        grant: &impl GrantLike<DB = DB>,
        columns: &[Option<Cow<'_, str>>],
        installed: impl for<'g> Fn(&'g ExtensionGrant<'a>) -> &'g [Action],
    ) -> bool {
        if self.0.is_empty() || grant.is_all_privileges() {
            return false;
        }
        grant.grantees(database).all(|grantee| {
            let role = grantee_role(grantee);
            let held: Vec<&Action> = self
                .0
                .iter()
                .filter(|entry| match (entry.holder(), &role) {
                    (PrivilegeHolder::Public, None) => true,
                    (PrivilegeHolder::Role(name), Some(role)) => name == role,
                    _ => false,
                })
                .flat_map(&installed)
                .collect();
            grant.privileges(database).all(|action| {
                columns.iter().all(|column| {
                    held.iter()
                        .any(|held| covers(held, action, column.as_deref()))
                })
            })
        })
    }

    /// Whether the install script left `EXECUTE` to `holder`.
    fn hold_execute(&self, holder: &PrivilegeHolder<'_>) -> bool {
        self.0.iter().any(|entry| entry.holder() == holder)
    }

    /// Whether the install script left one of `roles` the right to grant the
    /// function's `EXECUTE`.
    pub(crate) fn hold_grantable_execute(&self, roles: &BTreeSet<String>) -> bool {
        self.0.iter().any(|entry| {
            !entry.grantable().is_empty()
                && matches!(entry.holder(), PrivilegeHolder::Role(name) if roles.contains(name.as_ref()))
        })
    }
}

/// The columns a column grant names, as PostgreSQL stores them.
fn column_names(grant: &impl ColumnGrantLike) -> Vec<Option<Cow<'_, str>>> {
    grant
        .column_names()
        .map(|(name, quoted)| Some(normalize_identifier(name, quoted)))
        .collect()
}

/// Whether the installed privilege `held` is the one `action` names, on
/// `column` or on the relation for `None`.
fn covers(held: &Action, action: &Action, column: Option<&str>) -> bool {
    mem::discriminant(held) == mem::discriminant(action)
        && match (action_columns(held), column) {
            (None, None) => true,
            (Some(columns), Some(column)) => columns.iter().any(|held| held.value == column),
            _ => false,
        }
}

/// The columns a privilege is limited to, or `None` for one on the relation.
fn action_columns(action: &Action) -> Option<&[Ident]> {
    match action {
        Action::Select { columns }
        | Action::Insert { columns }
        | Action::Update { columns }
        | Action::References { columns } => columns.as_deref(),
        _ => None,
    }
}

/// Whether the schema proves that every role writing through `policy` lacks
/// `command`'s privilege on `attribute` of `table`, for an `INSERT` or an
/// `UPDATE`.
///
/// The writers are the policy's roles, or the declared client roles for a
/// policy applying to `PUBLIC`. A writer the schema never creates may hold
/// the privilege from outside it.
pub(crate) fn withheld<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
    policy: &DB::Policy,
    command: Command,
    attribute: &DB::Column,
) -> Result<bool, LookupError> {
    let writers = policy_roles(database, policy).unwrap_or_else(|| {
        deployment
            .app_roles()
            .chain(deployment.anonymous_roles())
            .map(str::to_owned)
            .collect()
    });
    if writers.is_empty() {
        return Ok(false);
    }
    for writer in writers {
        let Some(role) = database.role(&writer) else {
            return Ok(false);
        };
        let possible = table.possible_privileges(role, database)?;
        let privilege = if command == Command::Insert {
            &possible.insert
        } else {
            &possible.update
        };
        if privilege.on_column(attribute) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `PUBLIC` holds `EXECUTE` on `function` other than from the install
/// script of the extension owning it.
pub(crate) fn opened_to_public<DB: DatabaseLike>(
    database: &DB,
    function: &DB::Function,
) -> Result<bool, LookupError> {
    Ok(function.is_executable_by_public(database)?
        && !InstalledGrants::new(function.extension_privileges(database)?)
            .hold_execute(&PrivilegeHolder::Public))
}

/// The callers that may execute `function`, quoted for messages. They are
/// `PUBLIC` alone while it is [opened to it](opened_to_public), else the
/// [granted callers](granted_callers).
pub(crate) fn function_callers<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    function: &DB::Function,
) -> Result<Vec<String>, LookupError> {
    if opened_to_public(database, function)? {
        return Ok(vec!["PUBLIC".to_owned()]);
    }
    Ok(granted_callers(database, deployment, function)?
        .into_iter()
        .map(|role| format!("'{}'", role.name()))
        .collect())
}

/// Each declared anonymous and app role the schema creates that holds
/// `EXECUTE` on `function`, by a grant to the role or a role it inherits, or
/// by default privileges. On a function an extension owns, what its install
/// script left does not count.
pub(crate) fn granted_callers<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
    function: &DB::Function,
) -> Result<Vec<&'db DB::Role>, LookupError> {
    let installed = InstalledGrants::new(function.extension_privileges(database)?);
    let mut callers = Vec::new();
    for role in deployment
        .anonymous_roles()
        .chain(deployment.app_roles())
        .filter_map(|name| database.role(name))
    {
        if !function.can_execute(role, database)? {
            continue;
        }
        if !installed.0.is_empty() {
            let held = held_roles(database, role);
            let granted = function.execute_holders(database)?.any(|holder| {
                matches!(&holder, PrivilegeHolder::Role(name) if held.contains(name.as_ref()))
                    && !installed.hold_execute(&holder)
            });
            if !granted {
                continue;
            }
        }
        callers.push(role);
    }
    Ok(callers)
}

/// Roles whose privileges the declared client roles hold, by kind.
pub(crate) struct ClientRoles {
    anonymous: BTreeSet<String>,
    app: BTreeSet<String>,
}

impl ClientRoles {
    pub(crate) fn new<DB: DatabaseLike>(database: &DB, deployment: &Deployment) -> Self {
        Self {
            anonymous: held_by_any(database, deployment.anonymous_roles()),
            app: held_by_any(database, deployment.app_roles()),
        }
    }

    /// Whether the grant reaches `PUBLIC` or a declared anonymous role.
    pub(crate) fn reach_anonymous<DB: DatabaseLike>(
        &self,
        database: &DB,
        grant: &impl GrantLike<DB = DB>,
    ) -> bool {
        reaches_any(database, grant, &self.anonymous)
    }

    /// Whether the grant reaches a declared app role.
    pub(crate) fn reach_app<DB: DatabaseLike>(
        &self,
        database: &DB,
        grant: &impl GrantLike<DB = DB>,
    ) -> bool {
        names_any(database, grant, &self.app)
    }

    /// Whether the grant reaches any client role, `PUBLIC` included.
    pub(crate) fn reach_client<DB: DatabaseLike>(
        &self,
        database: &DB,
        grant: &impl GrantLike<DB = DB>,
    ) -> bool {
        self.reach_anonymous(database, grant) || self.reach_app(database, grant)
    }
}

/// Roles whose privileges any of `roles` holds.
fn held_by_any<'a, DB: DatabaseLike>(
    database: &DB,
    roles: impl Iterator<Item = &'a str>,
) -> BTreeSet<String> {
    roles
        .flat_map(|role| held_by_name(database, role))
        .collect()
}

/// Whether the grant names one of `roles`.
fn names_any<DB: DatabaseLike>(
    database: &DB,
    grant: &impl GrantLike<DB = DB>,
    roles: &BTreeSet<String>,
) -> bool {
    grant
        .grantees(database)
        .any(|grantee| grantee_names(grantee, roles))
}

/// The role a grantee names, folded as PostgreSQL stores it, or `None` for
/// `PUBLIC` and a MySQL user and host.
pub(crate) fn grantee_role(grantee: &Grantee) -> Option<Cow<'_, str>> {
    match &grantee.name {
        Some(GranteeName::ObjectName(name)) => name
            .0
            .last()
            .and_then(|part| part.as_ident())
            .map(|ident| normalize_identifier(&ident.value, ident.quote_style.is_some())),
        Some(GranteeName::UserHost { .. }) | None => None,
    }
}

/// Whether the grantee names one of `roles`.
pub(crate) fn grantee_names(grantee: &Grantee, roles: &BTreeSet<String>) -> bool {
    grantee_role(grantee).is_some_and(|role| roles.contains(role.as_ref()))
}

/// Whether the grant reaches `PUBLIC` or names one of `roles`.
pub(crate) fn reaches_any<DB: DatabaseLike>(
    database: &DB,
    grant: &impl GrantLike<DB = DB>,
    roles: &BTreeSet<String>,
) -> bool {
    grant.applies_to_public() || names_any(database, grant, roles)
}

/// The schema a relation sits in: its own, or the one an unqualified creation
/// puts it in, which is `main` under SQLite and the first schema on the search
/// path under PostgreSQL.
pub(crate) fn schema_of<'a, DB: DatabaseLike>(
    database: &'a DB,
    schema: Option<Cow<'a, str>>,
) -> Cow<'a, str> {
    schema.unwrap_or_else(|| match Engine::of(database) {
        Engine::Sqlite => Cow::Borrowed("main"),
        Engine::PostgreSql => database
            .search_path()
            .next()
            .map_or_else(Cow::default, |(name, quoted)| {
                normalize_identifier(name, quoted)
            }),
    })
}

/// Whether the deployment declares `table` client-written.
pub(crate) fn is_client_written<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
) -> bool {
    deployment.is_client_written(
        &schema_of(database, table.stored_table_schema()),
        &table.stored_table_name(),
    )
}

/// Whether the deployment declares `table` subscribed.
pub(crate) fn is_subscribed<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
) -> bool {
    deployment.is_subscribed(
        &schema_of(database, table.stored_table_schema()),
        &table.stored_table_name(),
    )
}

/// The columns of `table` the deployment declares as its tenant key, in the
/// declared order, or `None` when the table has no declared tenant key or
/// lacks one of its columns.
pub(crate) fn tenant_columns<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
    table: &'db DB::Table,
) -> Result<Option<Vec<&'db DB::Column>>, LookupError> {
    let schema = schema_of(database, table.stored_table_schema());
    let Some(key) = deployment.tenant_key(&schema, &table.stored_table_name()) else {
        return Ok(None);
    };
    let mut columns = Vec::with_capacity(key.len());
    for name in key {
        let Some(column) = table
            .columns(database)?
            .find(|column| column.stored_column_name() == name.as_str())
        else {
            return Ok(None);
        };
        columns.push(column);
    }
    Ok(Some(columns))
}

/// Whether the deployment selects `table` for binary replication, by its own
/// name or through a partitioned table above it, which a publication naming it
/// publishes along with every partition below.
pub(crate) fn is_binary_replicated<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
) -> Result<bool, LookupError> {
    let mut current = Some(table);
    while let Some(candidate) = current {
        if deployment.is_binary_replicated(
            &schema_of(database, candidate.stored_table_schema()),
            &candidate.stored_table_name(),
        ) {
            return Ok(true);
        }
        current = candidate.partition_root(database)?;
    }
    Ok(false)
}

/// Grantees of a grant as written, for messages.
pub(crate) fn grantee_list<DB: DatabaseLike>(
    database: &DB,
    grant: &impl GrantLike<DB = DB>,
) -> String {
    if grant.applies_to_public() {
        return "PUBLIC".to_owned();
    }
    grant
        .grantees(database)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether the grant carries a privilege matching `wanted`, `ALL` included.
pub(crate) fn grants_privilege<DB: DatabaseLike>(
    database: &DB,
    grant: &impl GrantLike<DB = DB>,
    wanted: impl Fn(&Action) -> bool,
) -> bool {
    grant.is_all_privileges() || grant.privileges(database).any(wanted)
}

/// Column grants covering `table`, foreign or not.
pub(crate) fn column_grants_on<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
) -> impl Iterator<Item = &'db DB::ColumnGrant> {
    database.column_grants().filter(move |grant| {
        matches!(
            grant.relation(database),
            Some(Relation::Table(granted) | Relation::ForeignTable(granted)) if granted == table
        )
    })
}

/// How a client role reaches `table`: an exposed schema, or a table or column
/// grant reaching a client role that no extension installed, phrased for
/// messages.
pub(crate) fn client_reach<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
) -> Result<BTreeSet<String>, LookupError> {
    let mut reasons = BTreeSet::new();
    let schema = schema_of(database, table.stored_table_schema());
    if deployment.exposes_schema(&schema) {
        reasons.insert(format!("sits in the exposed schema '{schema}'"));
    }
    let roles = LazyCell::new(|| ClientRoles::new(database, deployment));
    let installed = InstalledGrants::new(table.extension_privileges(database)?);
    for grant in table.grants(database)? {
        if roles.reach_client(database, grant) && !installed.hold(database, grant) {
            reasons.insert(format!("is granted to {}", grantee_list(database, grant)));
        }
    }
    for grant in column_grants_on(database, table) {
        if roles.reach_client(database, grant) && !installed.hold_columns(database, grant) {
            reasons.insert(format!("is granted to {}", grantee_list(database, grant)));
        }
    }
    Ok(reasons)
}

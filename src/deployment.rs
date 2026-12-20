//! Declarations describing how a deployment connects to its database, which
//! the row-level security rules read and never guess.

use std::{
    borrow::Cow,
    fmt::{self, Display},
    mem::discriminant,
    ops::ControlFlow,
    ptr,
    time::Duration,
};

use sql_traits::{prelude::ParserDB, traits::DatabaseLike, utils::walk::walk_expressions_mut};
use sqlparser::{
    ast::Expr,
    dialect::PostgreSqlDialect,
    parser::{Parser, ParserError},
};
use sqlparser_expr_eval::predicate::through_kept_casts;

use crate::vocabulary::Vocabulary;

mod cluster;
pub(crate) use cluster::{ClusterBootstrap, Membership, RoleAttributes};

/// Roles and schemas of the deployment a schema serves.
///
/// Role and schema names are compared with the names PostgreSQL stores, so an
/// unquoted name is written in lowercase. `PUBLIC` is always an anonymous role
/// and needs no declaration.
///
/// A list-valued fact, such as the app roles, is undeclared until one of its
/// entries is declared or its `without_` method declares it has none, and a
/// rule reading an undeclared fact does not run.
///
/// # Example
///
/// ```
/// use sqlippy::prelude::*;
///
/// let supabase = Deployment::default()
///     .with_anonymous_role("anon")
///     .with_app_role("authenticated")
///     .with_exposed_schema("public");
/// assert!(supabase.declares(Declaration::AppRoles));
/// assert!(!Deployment::default().declares(Declaration::AppRoles));
/// assert!(Deployment::default().without_app_roles().declares(Declaration::AppRoles));
/// ```
#[derive(Debug, Clone, Default)]
pub struct Deployment {
    anonymous_roles: Fact<String>,
    app_roles: Fact<String>,
    exposed_schemas: Vec<String>,
    credentials: Fact<Expr>,
    request_settings: Vec<Expr>,
    principal_accessors: Vec<Expr>,
    sets_within: Vec<(Expr, Expr)>,
    readable_rows: Vec<ReadableRows>,
    client_written_tables: Vec<(String, String)>,
    subscribed_tables: Vec<(String, String)>,
    binary_replication_tables: Fact<(String, String)>,
    binary_replication_all_tables: bool,
    self_asserted_claims: Fact<Expr>,
    self_asserted_columns: Fact<StoredColumn>,
    tenant_keys: Fact<TenantKey>,
    irreversible_columns: Fact<StoredColumn>,
    audit_functions: Fact<AuditFunction>,
    audit_trails: Vec<(String, String)>,
    pooled: Option<bool>,
    clock_tolerance: Option<Duration>,
    regex_function: Option<String>,
    vocabularies: Vec<Vocabulary>,
    cluster_bootstrap: Option<ClusterBootstrap>,
    external_foreign_keys: Vec<ExternalForeignKey>,
    requests: Option<sql_traits::structs::Deployment>,
}

/// A foreign key another party checks, such as the server a client replica
/// syncs with, by the stored names of its tables and columns. No rule takes
/// it for a key the database enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalForeignKey {
    schema: String,
    table: String,
    columns: Vec<String>,
    referenced_schema: String,
    referenced_table: String,
    referenced_columns: Vec<String>,
}

impl ExternalForeignKey {
    /// Returns the stored schema and table names of the referencing table.
    #[must_use]
    pub fn host(&self) -> (&str, &str) {
        (&self.schema, &self.table)
    }

    /// Returns the stored names of the referencing columns.
    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    /// Returns the stored schema and table names of the referenced table.
    #[must_use]
    pub fn referenced(&self) -> (&str, &str) {
        (&self.referenced_schema, &self.referenced_table)
    }

    /// Returns the stored names of the referenced columns.
    #[must_use]
    pub fn referenced_columns(&self) -> &[String] {
        &self.referenced_columns
    }
}

impl Display for ExternalForeignKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}.{} ({}) REFERENCES {}.{} ({})",
            self.schema,
            self.table,
            self.columns.join(", "),
            self.referenced_schema,
            self.referenced_table,
            self.referenced_columns.join(", ")
        )
    }
}

/// The entries of a list-valued fact, undeclared until an entry or the
/// absence of any is declared.
#[derive(Debug, Clone)]
struct Fact<T>(Option<Vec<T>>);

impl<T> Default for Fact<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> Fact<T> {
    fn push(&mut self, entry: T) {
        self.0.get_or_insert_default().push(entry);
    }

    /// Declares that the fact has no entry, dropping any declared before.
    fn declare_none(&mut self) {
        self.0 = Some(Vec::new());
    }

    fn is_declared(&self) -> bool {
        self.0.is_some()
    }

    fn entries(&self) -> &[T] {
        self.0.as_deref().unwrap_or_default()
    }
}

/// A column, by the stored names of its schema, table and column.
#[derive(Debug, Clone)]
struct StoredColumn {
    schema: String,
    table: String,
    column: String,
}

impl StoredColumn {
    fn new(schema: impl Into<String>, table: impl Into<String>, column: impl Into<String>) -> Self {
        Self {
            schema: schema.into(),
            table: table.into(),
            column: column.into(),
        }
    }

    fn names(&self) -> (&str, &str, &str) {
        (&self.schema, &self.table, &self.column)
    }
}

/// A table's tenant key, by the stored names of its schema, table and
/// columns in their declared order.
#[derive(Debug, Clone)]
struct TenantKey {
    schema: String,
    table: String,
    columns: Vec<String>,
}

/// A trigger function that records the writes to the tables it is attached
/// to, by stored names.
#[derive(Debug, Clone)]
struct AuditFunction {
    schema: String,
    function: String,
    events: Vec<WriteEvent>,
}

/// A condition whose rows a table's permissive `SELECT` policies admit, the
/// table by the stored names of its schema and table.
#[derive(Debug, Clone)]
struct ReadableRows {
    schema: String,
    table: String,
    condition: Expr,
}

/// A command that writes rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WriteEvent {
    /// `INSERT`.
    Insert,
    /// `UPDATE`.
    Update,
    /// `DELETE`.
    Delete,
}

/// Parses one PostgreSQL expression.
fn parse_expression(expression: &str) -> Result<Expr, ParserError> {
    Parser::new(&PostgreSqlDialect {})
        .try_with_sql(expression)?
        .parse_expr()
}

/// `expression` with every parenthesis and every cast that keeps its
/// operand's constant value removed, at any depth.
fn without_kept_casts(mut expression: Expr) -> Expr {
    let _ = walk_expressions_mut(&mut expression, |node| {
        let kept = through_kept_casts(node);
        if !ptr::eq(kept, node) {
            *node = kept.clone();
        }
        ControlFlow::<()>::Continue(())
    });
    expression
}

/// Whether two expressions are the same call, the same operation or else
/// the same kind of expression, so that only those are compared in full.
fn same_head(left: &Expr, right: &Expr) -> bool {
    match (left, right) {
        (Expr::Function(left), Expr::Function(right)) => left.name == right.name,
        (Expr::BinaryOp { op: left, .. }, Expr::BinaryOp { op: right, .. }) => left == right,
        _ => discriminant(left) == discriminant(right),
    }
}

/// `set` unfolded by `unfolded` until it gives no other spelling or one it
/// gave before, as a helper calling itself does.
pub(crate) fn fully_unfolded<'e, E>(
    set: &'e Expr,
    unfolded: &mut impl FnMut(&Expr) -> Result<Option<Expr>, E>,
) -> Result<Cow<'e, Expr>, E> {
    let mut spellings: Vec<Expr> = Vec::new();
    while let Some(next) = unfolded(spellings.last().unwrap_or(set))? {
        if next == *set || spellings.contains(&next) {
            break;
        }
        spellings.push(next);
    }
    Ok(spellings.pop().map_or(Cow::Borrowed(set), Cow::Owned))
}

impl Deployment {
    /// The deployment every [`RuleExample`](crate::lint::RuleExample) is
    /// written for, a pooled API serving the `public` schema to the
    /// anonymous role `anon` and the app role `authenticated`, which a
    /// cluster bootstrap creates with `NOLOGIN`, naming the caller with
    /// `current_setting('app.user_id', true)`, selecting the acting
    /// installation with `current_setting('app.installation_id', true)`,
    /// trusting no `current_setting('app.user_metadata', true)` claim, and
    /// taking the rows of `public.drafts` from clients that author them
    /// offline, and streaming `public.events` over binary logical
    /// replication. Its tenants are keyed by `organization_id` in
    /// `public.resources` and `public.caps`, a token's `public.tokens.revoked_at`
    /// is never cleared, and `public.record_authority` audits every write.
    ///
    /// # Panics
    ///
    /// Never panics, since the declared expressions and the bootstrap are
    /// fixed PostgreSQL.
    ///
    /// # Example
    ///
    /// ```
    /// use sqlippy::prelude::*;
    ///
    /// let deployment = Deployment::example();
    /// assert!(deployment.is_pooled());
    /// assert!(deployment.is_client_written("public", "drafts"));
    /// assert!(deployment.is_binary_replicated("public", "events"));
    /// assert_eq!(deployment.tenant_key("public", "caps"), Some(&["organization_id".to_owned()][..]));
    /// ```
    #[must_use]
    pub fn example() -> Self {
        Self::default()
            .with_anonymous_role("anon")
            .with_app_role("authenticated")
            .with_exposed_schema("public")
            .with_pooled(true)
            .with_client_written_table("public", "drafts")
            .with_binary_replication_table("public", "events")
            .with_tenant_key("public", "resources", ["organization_id"])
            .with_tenant_key("public", "caps", ["organization_id"])
            .with_irreversible_column("public", "tokens", "revoked_at")
            .with_audit_function(
                "public",
                "record_authority",
                [WriteEvent::Insert, WriteEvent::Update, WriteEvent::Delete],
            )
            .with_credential("current_setting('app.user_id', true)")
            .and_then(|deployment| {
                deployment.with_request_setting("current_setting('app.installation_id', true)")
            })
            .and_then(|deployment| {
                deployment.with_self_asserted_claim("current_setting('app.user_metadata', true)")
            })
            .expect("the example's expressions are PostgreSQL")
            .with_cluster_bootstrap(
                &ParserDB::parse(
                    &PostgreSqlDialect {},
                    "CREATE ROLE anon NOLOGIN; CREATE ROLE authenticated NOLOGIN;",
                )
                .expect("the example's bootstrap is PostgreSQL"),
            )
    }

    /// Declares a role that callers holding no credential act as.
    #[must_use]
    pub fn with_anonymous_role(mut self, role: impl Into<String>) -> Self {
        self.anonymous_roles.push(role.into());
        self
    }

    /// Declares that no role besides `PUBLIC` serves callers holding no
    /// credential, dropping any anonymous role declared before.
    #[must_use]
    pub fn without_anonymous_roles(mut self) -> Self {
        self.anonymous_roles.declare_none();
        self
    }

    /// Declares a role the application connects as or switches to for its
    /// callers.
    #[must_use]
    pub fn with_app_role(mut self, role: impl Into<String>) -> Self {
        self.app_roles.push(role.into());
        self
    }

    /// Declares that the application has no role of its own, dropping any app
    /// role declared before.
    #[must_use]
    pub fn without_app_roles(mut self) -> Self {
        self.app_roles.declare_none();
        self
    }

    /// Declares a schema a client API serves directly.
    #[must_use]
    pub fn with_exposed_schema(mut self, schema: impl Into<String>) -> Self {
        self.exposed_schemas.push(schema.into());
        self
    }

    /// Declares whether every caller shares one database role, so the role
    /// does not identify the caller.
    #[must_use]
    pub fn with_pooled(mut self, pooled: bool) -> Self {
        self.pooled = Some(pooled);
        self
    }

    /// Returns whether the deployment is declared pooled.
    #[must_use]
    pub fn is_pooled(&self) -> bool {
        self.pooled == Some(true)
    }

    /// Declares how far ahead of the database's clock the clocks stamping
    /// rows may run, such as the devices of a client that authors rows
    /// offline.
    #[must_use]
    pub fn with_clock_tolerance(mut self, tolerance: Duration) -> Self {
        self.clock_tolerance = Some(tolerance);
        self
    }

    /// Returns the declared clock tolerance.
    #[must_use]
    pub fn clock_tolerance(&self) -> Option<Duration> {
        self.clock_tolerance
    }

    /// Declares `function` the SQLite function a replica registers to stand
    /// for PostgreSQL's `~`, called as `function(text, pattern)`, replacing
    /// any function declared before. The rules reading regular expressions
    /// read a check calling it as the match it stands for, and `NOT` over the
    /// call as `!~`. A SQLite function name matches whatever its case.
    ///
    /// # Example
    ///
    /// ```
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::SQLiteDialect;
    ///
    /// let mut constrainer: GenericConstrainer<ParserDB> = EmptyTextAllowed::default().into();
    /// let replica = ParserDB::parse(
    ///     &SQLiteDialect {},
    ///     "CREATE TABLE tables (name TEXT CHECK (pg_regex_match(name, '^[a-z_][a-z0-9_]*$')));",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&replica).is_err());
    ///
    /// constrainer.set_deployment(Deployment::default().with_regex_function("pg_regex_match"));
    /// assert!(constrainer.validate_schema(&replica).is_ok());
    /// ```
    #[must_use]
    pub fn with_regex_function(mut self, function: impl Into<String>) -> Self {
        self.regex_function = Some(function.into());
        self
    }

    /// Returns the declared SQLite function standing for `~`.
    pub(crate) fn regex_function(&self) -> Option<&str> {
        self.regex_function.as_deref()
    }

    /// Declares the cluster bootstrap, the script provisioning the roles
    /// every database of the cluster shares, from a database built from
    /// that script alone. The roles it creates with their attributes, the
    /// memberships it grants and the role settings it makes are the
    /// cluster's, replacing any bootstrap declared before.
    ///
    /// A schema checked under this declaration is the bootstrap followed by
    /// the database-local schema, so the rules resolving roles see the
    /// cluster's roles. On a live server `cluster` is a catalog read after
    /// the bootstrap and before the migrations, on the server the schema is
    /// then read from, since roles belong to the whole server and a read
    /// after the migrations already holds the roles they create.
    ///
    /// # Example
    ///
    /// ```
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let bootstrap = "CREATE ROLE app NOLOGIN;";
    /// let cluster = ParserDB::parse(&PostgreSqlDialect {}, bootstrap).unwrap();
    /// let deployment = Deployment::default().with_cluster_bootstrap(&cluster);
    /// assert!(deployment.declares(Declaration::ClusterBootstrap));
    /// ```
    #[must_use]
    pub fn with_cluster_bootstrap<DB: DatabaseLike>(mut self, cluster: &DB) -> Self {
        self.cluster_bootstrap = Some(ClusterBootstrap::of(cluster));
        self
    }

    /// Returns what the declared cluster bootstrap provisions, nothing when
    /// none is declared.
    pub(crate) fn cluster_bootstrap(&self) -> &ClusterBootstrap {
        static UNDECLARED: ClusterBootstrap = ClusterBootstrap::EMPTY;
        self.cluster_bootstrap.as_ref().unwrap_or(&UNDECLARED)
    }

    /// Selects a vocabulary the rules reading column names match against,
    /// beside any selected before. English applies only while none is
    /// selected.
    #[must_use]
    pub fn with_vocabulary(mut self, vocabulary: Vocabulary) -> Self {
        self.vocabularies.push(vocabulary);
        self
    }

    /// Returns the selected vocabularies, or English when none is selected.
    #[must_use]
    pub fn vocabularies(&self) -> &[Vocabulary] {
        if self.vocabularies.is_empty() {
            std::slice::from_ref(Vocabulary::english_default())
        } else {
            &self.vocabularies
        }
    }

    /// Returns the declared anonymous roles, `PUBLIC` excluded.
    pub fn anonymous_roles(&self) -> impl Iterator<Item = &str> {
        self.anonymous_roles.entries().iter().map(String::as_str)
    }

    /// Returns the declared app roles.
    pub fn app_roles(&self) -> impl Iterator<Item = &str> {
        self.app_roles.entries().iter().map(String::as_str)
    }

    /// Returns whether a client API serves the schema directly.
    #[must_use]
    pub fn exposes_schema(&self, schema: &str) -> bool {
        self.exposed_schemas.iter().any(|exposed| exposed == schema)
    }

    /// Declares a table whose rows clients author in a local replica and
    /// push later, by the stored names of its schema and table. A SQLite table
    /// created without a database name sits in `main`.
    #[must_use]
    pub fn with_client_written_table(
        mut self,
        schema: impl Into<String>,
        table: impl Into<String>,
    ) -> Self {
        self.client_written_tables
            .push((schema.into(), table.into()));
        self
    }

    /// Returns whether clients author the rows of the table with these
    /// stored schema and table names.
    #[must_use]
    pub fn is_client_written(&self, schema: &str, table: &str) -> bool {
        self.client_written_tables
            .iter()
            .any(|(written_schema, written_table)| {
                written_schema == schema && written_table == table
            })
    }

    /// Declares a table whose rows a change feed applies, such as a logical
    /// replication subscription or the changesets of SQLite's session
    /// extension, by the stored names of its schema and table. Its columns
    /// take the shape of the publisher's, which a feed refuses to apply over
    /// a column set of its own. A SQLite table created without a database
    /// name sits in `main`.
    #[must_use]
    pub fn with_subscribed_table(
        mut self,
        schema: impl Into<String>,
        table: impl Into<String>,
    ) -> Self {
        self.subscribed_tables.push((schema.into(), table.into()));
        self
    }

    /// Returns whether a change feed applies the rows of the table with these
    /// stored schema and table names.
    #[must_use]
    pub fn is_subscribed(&self, schema: &str, table: &str) -> bool {
        self.subscribed_tables
            .iter()
            .any(|(subscribed_schema, subscribed_table)| {
                subscribed_schema == schema && subscribed_table == table
            })
    }

    /// Selects a binary-replicated table by its stored schema and table names.
    ///
    /// A partitioned table selects every partition below it, as a publication
    /// naming it publishes them.
    #[must_use]
    pub fn with_binary_replication_table(
        mut self,
        schema: impl Into<String>,
        table: impl Into<String>,
    ) -> Self {
        self.binary_replication_tables
            .push((schema.into(), table.into()));
        self
    }

    /// Selects every table for binary replication checks.
    #[must_use]
    pub fn with_binary_replication_all_tables(mut self) -> Self {
        self.binary_replication_all_tables = true;
        self
    }

    /// Declares that no table is binary-replicated, dropping any selection
    /// made before.
    #[must_use]
    pub fn without_binary_replication_tables(mut self) -> Self {
        self.binary_replication_tables.declare_none();
        self.binary_replication_all_tables = false;
        self
    }

    /// Returns whether the stored schema and table names select a binary-replicated table.
    #[must_use]
    pub fn is_binary_replicated(&self, schema: &str, table: &str) -> bool {
        self.binary_replication_all_tables
            || self.binary_replication_tables.entries().iter().any(
                |(selected_schema, selected_table)| {
                    selected_schema == schema && selected_table == table
                },
            )
    }

    /// Declares an expression that identifies the caller, such as
    /// `current_setting('app.user_id', true)` or `auth.uid()`, which reads
    /// `NULL` for a caller holding no credential.
    ///
    /// The expression is matched as written up to parentheses and the casts
    /// that keep a constant's value, such as the `'app.user_id'::TEXT`
    /// PostgreSQL stores, so a policy must otherwise spell it the same way,
    /// and a deployment whose credential can read `''` declares it wrapped in
    /// `NULLIF(..., '')`.
    ///
    /// # Errors
    ///
    /// Returns the parser error when `expression` is not one PostgreSQL SQL
    /// expression.
    pub fn with_credential(mut self, expression: &str) -> Result<Self, ParserError> {
        self.credentials
            .push(without_kept_casts(parse_expression(expression)?));
        Ok(self)
    }

    /// Declares that nothing identifies the caller, dropping any credential
    /// declared before.
    #[must_use]
    pub fn without_credentials(mut self) -> Self {
        self.credentials.declare_none();
        self
    }

    /// Declares an expression reading a claim the caller can set, such as
    /// `auth.jwt() -> 'user_metadata'` where end users edit their own
    /// metadata.
    ///
    /// The expression is matched as written, also inside a longer path such
    /// as `auth.jwt() -> 'user_metadata' ->> 'role'`, so each spelling a
    /// policy may use is declared.
    ///
    /// # Errors
    ///
    /// Returns the parser error when `expression` is not one PostgreSQL SQL
    /// expression.
    pub fn with_self_asserted_claim(mut self, expression: &str) -> Result<Self, ParserError> {
        self.self_asserted_claims
            .push(parse_expression(expression)?);
        Ok(self)
    }

    /// Declares that the caller sets no claim or column a policy may read,
    /// dropping any self-asserted claim or column declared before.
    #[must_use]
    pub fn without_self_asserted_sources(mut self) -> Self {
        self.self_asserted_claims.declare_none();
        self.self_asserted_columns.declare_none();
        self
    }

    /// Returns whether `expression` is a declared self-asserted claim, as
    /// written.
    #[must_use]
    pub fn is_self_asserted_claim(&self, expression: &Expr) -> bool {
        self.self_asserted_claims.entries().contains(expression)
    }

    /// Declares a column whose value the subject of its row sets, by the
    /// stored names of its schema, table and column, such as `auth`, `users`
    /// and `raw_user_meta_data`.
    ///
    /// The table must be part of the schema the rules read, since a column of
    /// an unknown table cannot be told apart from another.
    #[must_use]
    pub fn with_self_asserted_column(
        mut self,
        schema: impl Into<String>,
        table: impl Into<String>,
        column: impl Into<String>,
    ) -> Self {
        self.self_asserted_columns
            .push(StoredColumn::new(schema, table, column));
        self
    }

    /// Returns the declared self-asserted columns as stored schema, table and
    /// column names.
    pub fn self_asserted_columns(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.self_asserted_columns
            .entries()
            .iter()
            .map(StoredColumn::names)
    }

    /// Declares an expression reading a setting that selects what a request
    /// acts on without identifying the caller, such as
    /// `current_setting('app.installation_id', true)` naming the acting
    /// installation.
    ///
    /// The expression is matched as written, like a credential, and the
    /// rules reading credentials do not take it for one.
    ///
    /// # Errors
    ///
    /// Returns the parser error when `expression` is not one PostgreSQL SQL
    /// expression.
    pub fn with_request_setting(mut self, expression: &str) -> Result<Self, ParserError> {
        self.request_settings.push(parse_expression(expression)?);
        Ok(self)
    }

    /// Returns whether `expression` is a declared request setting, as
    /// written.
    #[must_use]
    pub fn is_request_setting(&self, expression: &Expr) -> bool {
        self.request_settings.contains(expression)
    }

    /// Declares the roles the deployment's requests run as and the typed
    /// session settings they set, as `sql-traits` models them, replacing any
    /// declared before. A rule proving a policy condition from others reads
    /// each declared setting as any request leaves it, so a cast of it to
    /// its declared type never raises.
    ///
    /// # Example
    ///
    /// ```
    /// use sql_traits::structs::{Deployment as Requests, SessionSetting, SettingValue};
    /// use sqlippy::prelude::*;
    /// use sqlparser::ast::DataType;
    ///
    /// let installation =
    ///     SessionSetting::value("app.installation_id", SettingValue::Scalar(DataType::Uuid))
    ///         .unwrap()
    ///         .may_be_unset();
    /// let requests = Requests::new("app", ["app"], [installation]).unwrap();
    /// let deployment = Deployment::default().with_requests(requests);
    /// assert!(deployment.requests().is_some());
    /// ```
    #[must_use]
    pub fn with_requests(mut self, requests: sql_traits::structs::Deployment) -> Self {
        self.requests = Some(requests);
        self
    }

    /// Returns the declared requests.
    #[must_use]
    pub fn requests(&self) -> Option<&sql_traits::structs::Deployment> {
        self.requests.as_ref()
    }

    /// Declares an expression yielding, for each caller, `NULL` or a value
    /// that identifies the principal the request acts for and never another,
    /// such as a namespace the server assigns to one user and never
    /// reassigns.
    ///
    /// The expression is matched as written, like a credential, also as the
    /// one expression a scalar subquery selects, and one reading a column is
    /// never matched. The declaration states that the server, as a definer
    /// function or a trigger, writes a principal's value only into rows of
    /// that principal, since the rules do not follow such writes.
    /// [`UniqueKeyExistenceOracle`](crate::prelude::UniqueKeyExistenceOracle)
    /// and
    /// [`ForeignKeyExistenceOracle`](crate::prelude::ForeignKeyExistenceOracle)
    /// read it.
    ///
    /// # Errors
    ///
    /// Returns the parser error when `expression` is not one PostgreSQL SQL
    /// expression.
    pub fn with_principal_accessor(mut self, expression: &str) -> Result<Self, ParserError> {
        self.principal_accessors.push(parse_expression(expression)?);
        Ok(self)
    }

    /// Returns the declared principal accessors.
    pub(crate) fn principal_accessors(&self) -> &[Expr] {
        &self.principal_accessors
    }

    /// Declares the columns holding the tenant a table's rows belong to, by
    /// the stored names of its schema, table and columns, such as
    /// `organization_namespace_id` and `organization_id` where only both tell
    /// one organization apart. Rows of two tables belong to the same tenant
    /// when their tenant keys are equal column by column, in the declared
    /// order.
    ///
    /// # Panics
    ///
    /// Panics when `columns` is empty, since a tenant key without a column
    /// would put every row in one tenant.
    ///
    /// # Example
    ///
    /// ```
    /// use sqlippy::prelude::*;
    ///
    /// let deployment = Deployment::default().with_tenant_key(
    ///     "public",
    ///     "projects",
    ///     ["organization_namespace_id", "organization_id"],
    /// );
    /// assert_eq!(
    ///     deployment.tenant_key("public", "projects"),
    ///     Some(&["organization_namespace_id".to_owned(), "organization_id".to_owned()][..])
    /// );
    /// ```
    #[must_use]
    pub fn with_tenant_key(
        mut self,
        schema: impl Into<String>,
        table: impl Into<String>,
        columns: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let columns: Vec<String> = columns.into_iter().map(Into::into).collect();
        assert!(!columns.is_empty(), "a tenant key has at least one column");
        self.tenant_keys.push(TenantKey {
            schema: schema.into(),
            table: table.into(),
            columns,
        });
        self
    }

    /// Declares that no table belongs to a tenant, dropping any tenant key
    /// declared before.
    #[must_use]
    pub fn without_tenant_keys(mut self) -> Self {
        self.tenant_keys.declare_none();
        self
    }

    /// Returns the stored names of the columns of the declared tenant key of
    /// the table with these stored schema and table names, in their declared
    /// order.
    #[must_use]
    pub fn tenant_key(&self, schema: &str, table: &str) -> Option<&[String]> {
        self.tenant_keys
            .entries()
            .iter()
            .find(|key| key.schema == schema && key.table == table)
            .map(|key| key.columns.as_slice())
    }

    /// Declares a foreign key another party checks, by the stored names of
    /// the referencing schema, table and columns and of the referenced
    /// schema, table and columns, such as a key a client replica's schema
    /// omits because the server it syncs with checks it. A SQLite table
    /// created without a database name sits in `main`.
    ///
    /// The key gives its columns their meaning as a reference, and never
    /// counts as enforced, so rules reading the rows a local key keeps
    /// consistent do not see it. Every table and column it names must be in
    /// the schema the rules read.
    ///
    /// # Example
    ///
    /// ```
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::SQLiteDialect;
    ///
    /// let replica = ParserDB::parse(
    ///     &SQLiteDialect {},
    ///     "CREATE TABLE invitations (id BLOB NOT NULL PRIMARY KEY);
    ///      CREATE TABLE members (id BLOB NOT NULL PRIMARY KEY, invitation_id BLOB UNIQUE);",
    /// )
    /// .unwrap();
    /// let mut constrainer: GenericConstrainer<ParserDB> = NullableUniqueColumn::default().into();
    /// assert!(constrainer.validate_schema(&replica).is_err());
    /// constrainer.set_deployment(Deployment::default().with_external_foreign_key(
    ///     "main",
    ///     "members",
    ///     ["invitation_id"],
    ///     "main",
    ///     "invitations",
    ///     ["id"],
    /// ));
    /// assert!(constrainer.validate_schema(&replica).is_ok());
    /// ```
    #[must_use]
    pub fn with_external_foreign_key(
        mut self,
        schema: impl Into<String>,
        table: impl Into<String>,
        columns: impl IntoIterator<Item = impl Into<String>>,
        referenced_schema: impl Into<String>,
        referenced_table: impl Into<String>,
        referenced_columns: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.external_foreign_keys.push(ExternalForeignKey {
            schema: schema.into(),
            table: table.into(),
            columns: columns.into_iter().map(Into::into).collect(),
            referenced_schema: referenced_schema.into(),
            referenced_table: referenced_table.into(),
            referenced_columns: referenced_columns.into_iter().map(Into::into).collect(),
        });
        self
    }

    /// Returns the declared external foreign keys.
    pub fn external_foreign_keys(&self) -> impl Iterator<Item = &ExternalForeignKey> {
        self.external_foreign_keys.iter()
    }

    /// Declares a column whose value, once set, is never cleared back to
    /// `NULL`, such as the `revoked_at` of a revocation that is permanent, by
    /// the stored names of its schema, table and column.
    #[must_use]
    pub fn with_irreversible_column(
        mut self,
        schema: impl Into<String>,
        table: impl Into<String>,
        column: impl Into<String>,
    ) -> Self {
        self.irreversible_columns
            .push(StoredColumn::new(schema, table, column));
        self
    }

    /// Declares that every column may be cleared back to `NULL`, dropping any
    /// irreversible column declared before.
    #[must_use]
    pub fn without_irreversible_columns(mut self) -> Self {
        self.irreversible_columns.declare_none();
        self
    }

    /// Returns the declared irreversible columns as stored schema, table and
    /// column names.
    pub fn irreversible_columns(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.irreversible_columns
            .entries()
            .iter()
            .map(StoredColumn::names)
    }

    /// Declares a trigger function that records the `events` written to the
    /// tables carrying it, by the stored names of its schema and function.
    #[must_use]
    pub fn with_audit_function(
        mut self,
        schema: impl Into<String>,
        function: impl Into<String>,
        events: impl IntoIterator<Item = WriteEvent>,
    ) -> Self {
        self.audit_functions.push(AuditFunction {
            schema: schema.into(),
            function: function.into(),
            events: events.into_iter().collect(),
        });
        self
    }

    /// Declares that no trigger function records writes, dropping any audit
    /// function declared before.
    #[must_use]
    pub fn without_audit_functions(mut self) -> Self {
        self.audit_functions.declare_none();
        self
    }

    /// Returns the declared audit functions as stored schema and function
    /// names with the events each records.
    pub fn audit_functions(&self) -> impl Iterator<Item = (&str, &str, &[WriteEvent])> {
        self.audit_functions.entries().iter().map(|audit| {
            (
                audit.schema.as_str(),
                audit.function.as_str(),
                audit.events.as_slice(),
            )
        })
    }

    /// Declares a table that holds an audit trail, such as the security
    /// events a user reads back about their own account, by the stored names
    /// of its schema and table.
    ///
    /// [`UnauditedAuthorityTable`](crate::prelude::UnauditedAuthorityTable)
    /// asks a declared trail it reads as an authority table for no audit
    /// trigger of its own, and reports instead what could rewrite its rows, a
    /// role other than its owner that may update, delete or truncate it, or a
    /// referential action of one of its foreign keys.
    ///
    /// # Example
    ///
    /// ```
    /// use sqlippy::prelude::*;
    ///
    /// let deployment = Deployment::default().with_audit_trail("public", "account_events");
    /// assert!(deployment.is_audit_trail("public", "account_events"));
    /// assert!(!deployment.is_audit_trail("public", "accounts"));
    /// ```
    #[must_use]
    pub fn with_audit_trail(mut self, schema: impl Into<String>, table: impl Into<String>) -> Self {
        self.audit_trails.push((schema.into(), table.into()));
        self
    }

    /// Returns whether the table with these stored schema and table names is
    /// a declared audit trail.
    #[must_use]
    pub fn is_audit_trail(&self, schema: &str, table: &str) -> bool {
        self.audit_trails
            .iter()
            .any(|(trail_schema, trail_table)| trail_schema == schema && trail_table == table)
    }

    /// Declares that every value the expression `narrower` yields is also one
    /// `wider` yields, such as `authz.resources_with('writer')` within
    /// `authz.resources_with('reader')` where every writer of a resource may
    /// read it. The declarations compose, and identical expressions need
    /// none.
    ///
    /// The expressions are matched as written, as the operand of `=` or the
    /// projection of the subquery a policy compares a column with through
    /// `IN` or `= ANY (ARRAY(...))`. A subquery selecting `*` from one call,
    /// such as `(id, kind) IN (SELECT * FROM authz.capped_kinds('reader'))`,
    /// yields the set of that call written as an expression. A subquery
    /// selecting one column of one call through its alias, such as
    /// `id IN (SELECT share.resource_id FROM authz.grants() share)`, yields
    /// `(authz.grants()).resource_id`. The existence oracles and
    /// `exposed_definer_over_protected_table` read a call taking no argument
    /// to a set-returning `LANGUAGE sql` helper as the set its body selects,
    /// so a declaration on either spelling serves both. They read every set
    /// an arm of such a helper's body selects as within a call to it, an arm
    /// the body joins by `UNION` or one seeding the `WITH RECURSIVE` walk the
    /// body returns, with the argument the call passes for each parameter,
    /// or the default of each parameter it leaves out, when each yields one
    /// value wherever the call reads it and is `NULL` only for a helper not
    /// declared `STRICT`.
    ///
    /// # Errors
    ///
    /// Returns the parser error when either expression is not one PostgreSQL
    /// SQL expression.
    pub fn with_set_within(mut self, narrower: &str, wider: &str) -> Result<Self, ParserError> {
        self.sets_within
            .push((parse_expression(narrower)?, parse_expression(wider)?));
        Ok(self)
    }

    /// Returns whether every value `narrower` yields is one `wider` yields,
    /// where `unfolded` gives another spelling of the set an expression
    /// yields, such as the set a helper's body selects for a call to it, or
    /// `None`, and `inferred` tells whether one set lies within another as
    /// the rule reads the schema. Expressions and declarations compare once
    /// fully unfolded.
    pub(crate) fn is_set_within<E>(
        &self,
        narrower: &Expr,
        wider: &Expr,
        mut unfolded: impl FnMut(&Expr) -> Result<Option<Expr>, E>,
        mut inferred: impl FnMut(&Expr, &Expr) -> Result<bool, E>,
    ) -> Result<bool, E> {
        let wider = fully_unfolded(wider, &mut unfolded)?;
        let mut declared = Vec::with_capacity(self.sets_within.len());
        for (inner, outer) in &self.sets_within {
            declared.push((
                fully_unfolded(inner, &mut unfolded)?,
                fully_unfolded(outer, &mut unfolded)?,
            ));
        }
        let narrower = fully_unfolded(narrower, &mut unfolded)?;
        let mut reached: Vec<&Expr> = vec![&narrower];
        let mut next = 0;
        while let Some(&set) = reached.get(next) {
            if *set == *wider || inferred(set, &wider)? {
                return Ok(true);
            }
            for (inner, outer) in &declared {
                if (**inner == *set || inferred(set, inner)?) && !reached.contains(&&**outer) {
                    reached.push(outer);
                }
            }
            next += 1;
        }
        Ok(false)
    }

    /// Declares that the permissive `SELECT` policies of the table with these
    /// stored schema and table names admit every row meeting `condition`, a
    /// PostgreSQL expression over the table's columns as a policy's `USING`
    /// writes one, such as `(namespace_id, id) IN (SELECT * FROM
    /// authz.resources_with('reader'))` where the policy's arms admit each
    /// row a reader holds through one authority or another and no arm admits
    /// them all.
    ///
    /// The declaration holds for every role meeting a permissive `SELECT`
    /// policy of the table, and its restrictive policies still apply.
    /// [`UniqueKeyExistenceOracle`](crate::prelude::UniqueKeyExistenceOracle)
    /// and
    /// [`ForeignKeyExistenceOracle`](crate::prelude::ForeignKeyExistenceOracle)
    /// read the condition as they read a permissive policy, so a check
    /// confining the key within the set it tests, directly or through
    /// [`Self::with_set_within`], makes every row the key can match readable.
    /// [`ExposedDefinerOverProtectedTable`](crate::prelude::ExposedDefinerOverProtectedTable)
    /// reads it the same way for a definer's `SELECT`, so a read confined
    /// within the set it tests reads only rows every caller reads.
    ///
    /// # Errors
    ///
    /// Returns the parser error when `condition` is not one PostgreSQL SQL
    /// expression.
    pub fn with_readable_rows(
        mut self,
        schema: impl Into<String>,
        table: impl Into<String>,
        condition: &str,
    ) -> Result<Self, ParserError> {
        self.readable_rows.push(ReadableRows {
            schema: schema.into(),
            table: table.into(),
            condition: parse_expression(condition)?,
        });
        Ok(self)
    }

    /// Returns the conditions whose rows the permissive `SELECT` policies of
    /// the table with these stored schema and table names are declared to
    /// admit.
    pub(crate) fn readable_rows(&self, schema: &str, table: &str) -> impl Iterator<Item = &Expr> {
        self.readable_rows
            .iter()
            .filter(move |readable| readable.schema == schema && readable.table == table)
            .map(|readable| &readable.condition)
    }

    /// Returns whether `expression` is a declared credential, as written up
    /// to parentheses and the casts that keep a constant's value.
    #[must_use]
    pub fn is_credential(&self, expression: &Expr) -> bool {
        let credentials = self.credentials.entries();
        let head = through_kept_casts(expression);
        credentials
            .iter()
            .any(|credential| same_head(credential, head))
            && credentials.contains(&without_kept_casts(head.clone()))
    }

    /// Returns the declared credential expressions.
    pub(crate) fn credentials(&self) -> &[Expr] {
        self.credentials.entries()
    }

    /// Returns whether the deployment makes the given declaration.
    #[must_use]
    pub fn declares(&self, declaration: Declaration) -> bool {
        match declaration {
            Declaration::AppRoles => self.app_roles.is_declared(),
            Declaration::ClientRoles => {
                self.anonymous_roles.is_declared() || self.app_roles.is_declared()
            }
            Declaration::Credentials => self.credentials.is_declared(),
            Declaration::SelfAssertedSources => {
                self.self_asserted_claims.is_declared() || self.self_asserted_columns.is_declared()
            }
            Declaration::TenantKeys => self.tenant_keys.is_declared(),
            Declaration::IrreversibleColumns => self.irreversible_columns.is_declared(),
            Declaration::AuditFunctions => self.audit_functions.is_declared(),
            Declaration::Pooled => self.pooled.is_some(),
            Declaration::BinaryReplicationTables => {
                self.binary_replication_all_tables || self.binary_replication_tables.is_declared()
            }
            Declaration::ClusterBootstrap => self.cluster_bootstrap.is_some(),
        }
    }
}

/// A part of a [`Deployment`] a rule cannot run without.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Declaration {
    /// The app roles, which may be none.
    AppRoles,
    /// The anonymous roles besides `PUBLIC` or the app roles, which may be
    /// none.
    ClientRoles,
    /// The credential expressions, which may be none.
    Credentials,
    /// The self-asserted claims or columns, which may be none.
    SelfAssertedSources,
    /// The tenant keys, which may be none.
    TenantKeys,
    /// The irreversible columns, which may be none.
    IrreversibleColumns,
    /// The audit functions, which may be none.
    AuditFunctions,
    /// Whether the deployment is pooled.
    Pooled,
    /// The binary-replicated tables, which may be none.
    BinaryReplicationTables,
    /// The cluster bootstrap provisioning the roles databases share.
    ClusterBootstrap,
}

impl Display for Declaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AppRoles => "app roles",
            Self::ClientRoles => "anonymous or app roles",
            Self::Credentials => "credential expressions",
            Self::SelfAssertedSources => "self-asserted claims or columns",
            Self::TenantKeys => "tenant keys",
            Self::IrreversibleColumns => "irreversible columns",
            Self::AuditFunctions => "audit functions",
            Self::Pooled => "whether it is pooled",
            Self::BinaryReplicationTables => "binary-replicated tables",
            Self::ClusterBootstrap => "its cluster bootstrap",
        })
    }
}

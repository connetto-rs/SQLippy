//! Submodule providing the `CrossTenantCap` rule.

use crate::rules::truth_support::Truths;
use sqlparser_expr_eval::{
    predicate::{conjuncts, unwrapped},
    syntax::unnest,
};
use std::{borrow::Cow, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, FunctionLike, TableLike},
};
use sqlparser::ast::{
    Expr, Ident, JoinConstraint, JoinOperator, Query, Select, TableAlias, TableFactor,
    TableWithJoins, Visitor,
};

use crate::{
    deployment::{Declaration, Deployment},
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        authority_support::is_credential_value,
        cte_support::{WithScopes, join_constraint, same_name, stored_column, stored_table},
        function_body_support::{function_body, parameter},
        function_reach_support::is_builtin,
        grant_support::schema_of,
        key_support::{
            checked_each_statement, checked_whenever_set, equality_keys, key_pairs, no_inheritors,
        },
        policy_support::equated,
    },
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule, reporter::signature},
};

/// A tenant-keyed relation instance in one select.
struct TenantRelation<'query, 'database, DB: DatabaseLike> {
    table: &'database DB::Table,
    alias: Option<&'query TableAlias>,
    name: &'query sqlparser::ast::ObjectName,
    tenant: &'database [String],
    from: &'query TableWithJoins,
    position: usize,
}

/// Two operands a select equates, and the join whose condition does so.
struct Equality<'query> {
    left: &'query Expr,
    right: &'query Expr,
    /// The `FROM` item of the join and the position of the relation it adds,
    /// absent for the select's filter.
    join: Option<(&'query TableWithJoins, usize)>,
}

impl Equality<'_> {
    /// The operands in both orders.
    fn sides(&self) -> [(&Expr, &Expr); 2] {
        [(self.left, self.right), (self.right, self.left)]
    }

    /// Whether the equality holds on every joined row in which `first` and
    /// `second` are both present. An outer join keeps rows its condition
    /// does not match, without the relations of the other side.
    fn binds<DB: DatabaseLike>(
        &self,
        first: &TenantRelation<'_, '_, DB>,
        second: &TenantRelation<'_, '_, DB>,
    ) -> bool {
        let Some((from, added)) = self.join else {
            return true;
        };
        let right = || {
            [first, second]
                .iter()
                .any(|relation| std::ptr::eq(relation.from, from) && relation.position == added)
        };
        let left = || {
            [first, second]
                .iter()
                .any(|relation| std::ptr::eq(relation.from, from) && relation.position < added)
        };
        match &from.joins[added - 1].join_operator {
            JoinOperator::Left(_) | JoinOperator::LeftOuter(_) => right(),
            JoinOperator::Right(_) | JoinOperator::RightOuter(_) => left(),
            JoinOperator::FullOuter(_) => left() && right(),
            _ => true,
        }
    }
}

/// Whether two operands of one select are written as the same value, casts
/// included.
fn same_value(left: &Expr, right: &Expr) -> bool {
    match (unnest(left), unnest(right)) {
        (Expr::Identifier(left), Expr::Identifier(right)) => same_name(left, right),
        (left, right) => left == right,
    }
}

/// Pairs of a column of one relation and the column of another it equals.
type EqualColumns<'database, DB> = Vec<(
    &'database <DB as DatabaseLike>::Column,
    &'database <DB as DatabaseLike>::Column,
)>;

/// Resolves a column against one relation instance.
fn column<'database, DB: DatabaseLike>(
    database: &'database DB,
    relation: &TenantRelation<'_, 'database, DB>,
    expression: &Expr,
) -> Result<Option<&'database DB::Column>, LookupError> {
    let name = match unwrapped(expression) {
        Expr::Identifier(name) => name,
        Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
            let exposed = relation
                .alias
                .map(|alias| &alias.name)
                .or_else(|| relation.name.0.last().and_then(|part| part.as_ident()));
            if exposed.is_none_or(|name| !same_name(&parts[parts.len() - 2], name)) {
                return Ok(None);
            }
            &parts[parts.len() - 1]
        }
        _ => return Ok(None),
    };
    stored_column(database, relation.table, relation.alias, name)
}

/// Searches function selects for missing tenant-key equality.
struct TenantJoins<'database, 'parameter, DB: DatabaseLike> {
    database: &'database DB,
    truths: Truths<'database, DB>,
    deployment: &'database Deployment,
    function: &'database DB::Function,
    path: Option<&'parameter [(Cow<'database, str>, bool)]>,
    scopes: WithScopes,
    found: Option<[&'database DB::Table; 2]>,
}

impl<'database, DB: DatabaseLike> TenantJoins<'database, '_, DB> {
    /// Whether a value is selected by the request or function caller.
    fn request_value(&self, expression: &Expr) -> bool {
        let expression = unwrapped(expression);
        is_credential_value(self.deployment, expression)
            || self.deployment.is_request_setting(expression)
            || parameter(self.database, self.function, expression).is_some()
    }

    /// Checks pairs of tenant-keyed relations in one select.
    fn select(&self, select: &Select) -> Result<Option<[&'database DB::Table; 2]>, LookupError> {
        let mut relations = Vec::new();
        let mut filters: Vec<_> = select
            .selection
            .iter()
            .flat_map(conjuncts)
            .map(|filter| (filter, None))
            .collect();
        for from in &select.from {
            for (position, factor) in std::iter::once(&from.relation)
                .chain(from.joins.iter().map(|join| &join.relation))
                .enumerate()
            {
                let TableFactor::Table {
                    name,
                    alias,
                    args: None,
                    ..
                } = factor
                else {
                    continue;
                };
                if self.scopes.binding(name).is_some() {
                    continue;
                }
                let Some(table) = stored_table(self.database, name, self.path)? else {
                    continue;
                };
                let schema = schema_of(self.database, table.stored_table_schema());
                let Some(tenant) = self
                    .deployment
                    .tenant_key(&schema, &table.stored_table_name())
                else {
                    continue;
                };
                relations.push(TenantRelation {
                    table,
                    alias: alias.as_ref(),
                    name,
                    tenant,
                    from,
                    position,
                });
            }
            for (position, join) in from.joins.iter().enumerate() {
                if let Some(JoinConstraint::On(condition)) = join_constraint(&join.join_operator) {
                    filters.extend(
                        conjuncts(condition)
                            .into_iter()
                            .map(|filter| (filter, Some((from, position + 1)))),
                    );
                }
            }
        }
        let pairs: Vec<_> = filters
            .iter()
            .flat_map(|&(filter, join)| {
                equated(unwrapped(filter))
                    .into_iter()
                    .map(move |(left, right)| Equality { left, right, join })
            })
            .collect();
        for (position, relation) in relations.iter().enumerate() {
            let mut pinned = false;
            for equality in &pairs {
                for (reference, value) in equality.sides() {
                    if self.request_value(value)
                        && let Some(column) = column(self.database, relation, reference)?
                        && column.is_primary_key(self.database)?
                    {
                        pinned = true;
                    }
                }
            }
            if !pinned {
                continue;
            }
            for (other_position, other) in relations.iter().enumerate() {
                if position != other_position && !self.tenants_equal(&pairs, relation, other)? {
                    return Ok(Some([relation.table, other.table]));
                }
            }
        }
        Ok(None)
    }

    /// Whether the select equates every column of the tenant key of `first`
    /// with the column in the same position of the tenant key of `second`,
    /// directly or through a foreign key between their tables.
    fn tenants_equal(
        &self,
        pairs: &[Equality<'_>],
        first: &TenantRelation<'_, 'database, DB>,
        second: &TenantRelation<'_, 'database, DB>,
    ) -> Result<bool, LookupError> {
        if first.tenant.len() != second.tenant.len() {
            return Ok(false);
        }
        let mut bound = None;
        for (first_key, second_key) in first.tenant.iter().zip(second.tenant) {
            if self.columns_equal(pairs, (first, first_key), (second, second_key))? {
                continue;
            }
            if bound.is_none() {
                bound = Some(self.bound_by_reference(pairs, first, second)?);
            }
            if !bound.iter().flatten().any(|(first_column, second_column)| {
                first_column.stored_column_name() == first_key.as_str()
                    && second_column.stored_column_name() == second_key.as_str()
            }) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The `(first column, second column)` pairs of every foreign key between
    /// the tables of `first` and `second` that makes each joined row of the
    /// referenced table the row the other one references. Such a key is
    /// checked at the end of every statement and checks every row whose
    /// joined columns hold values, and the select equates its pairs over a
    /// unique key of a referenced table no table inherits from.
    fn bound_by_reference(
        &self,
        pairs: &[Equality<'_>],
        first: &TenantRelation<'_, 'database, DB>,
        second: &TenantRelation<'_, 'database, DB>,
    ) -> Result<EqualColumns<'database, DB>, LookupError> {
        let mut bound = Vec::new();
        for (host, referenced, host_first) in [(first, second, true), (second, first, false)] {
            if !no_inheritors(self.database, referenced.table)? {
                continue;
            }
            for foreign_key in host.table.foreign_keys(self.database)? {
                if foreign_key.referenced_table(self.database)? != referenced.table
                    || !checked_each_statement(self.database, foreign_key)?
                {
                    continue;
                }
                let key_pairs = key_pairs(self.database, foreign_key)?;
                let mut joined = Vec::new();
                for &(host_column, referenced_column) in &key_pairs {
                    if self.columns_equal(
                        pairs,
                        (host, &host_column.stored_column_name()),
                        (referenced, &referenced_column.stored_column_name()),
                    )? {
                        joined.push((host_column, referenced_column));
                    }
                }
                if joined.is_empty()
                    || !equality_keys(self.truths, referenced.table)?
                        .iter()
                        .any(|key| {
                            key.iter().all(|column| {
                                joined
                                    .iter()
                                    .any(|(_, referenced_column)| referenced_column == column)
                            })
                        })
                {
                    continue;
                }
                let hosts: Vec<&DB::Column> = joined.iter().map(|&(host, _)| host).collect();
                if checked_whenever_set(self.truths, foreign_key, &hosts)? {
                    bound.extend(
                        key_pairs
                            .into_iter()
                            .map(|(host_column, referenced_column)| {
                                if host_first {
                                    (host_column, referenced_column)
                                } else {
                                    (referenced_column, host_column)
                                }
                            }),
                    );
                }
            }
        }
        Ok(bound)
    }

    /// Whether the select equates column `first_key` of `first` with column
    /// `second_key` of `second`, through a `USING` or `NATURAL` join, one of
    /// the equality `pairs`, or a request value both equal.
    fn columns_equal(
        &self,
        pairs: &[Equality<'_>],
        first: (&TenantRelation<'_, '_, DB>, &str),
        second: (&TenantRelation<'_, '_, DB>, &str),
    ) -> Result<bool, LookupError> {
        Ok(self.implicit_equality(first, second)?
            || self.explicit_equality(pairs, first, second)?
            || self.shared_value(pairs, first, second)?)
    }

    /// Whether the equality `pairs` equate column `first_key` of the first
    /// relation and column `second_key` of the second with one request value
    /// on every row joining the two.
    fn shared_value(
        &self,
        pairs: &[Equality<'_>],
        (first, first_key): (&TenantRelation<'_, '_, DB>, &str),
        (second, second_key): (&TenantRelation<'_, '_, DB>, &str),
    ) -> Result<bool, LookupError> {
        let mut first_values = Vec::new();
        let mut second_values = Vec::new();
        for equality in pairs
            .iter()
            .filter(|equality| equality.binds(first, second))
        {
            for (reference, value) in equality.sides() {
                // A cast can map two tenants to one value.
                if matches!(unnest(reference), Expr::Cast { .. }) || !self.request_value(value) {
                    continue;
                }
                for (relation, key, values) in [
                    (first, first_key, &mut first_values),
                    (second, second_key, &mut second_values),
                ] {
                    if column(self.database, relation, reference)?
                        .is_some_and(|column| column.stored_column_name() == key)
                    {
                        values.push(value);
                    }
                }
            }
        }
        Ok(first_values
            .iter()
            .any(|first| second_values.iter().any(|second| same_value(first, second))))
    }

    /// Whether one of the equality `pairs` equates column `first_key` of the
    /// first relation with column `second_key` of the second.
    fn explicit_equality(
        &self,
        pairs: &[Equality<'_>],
        (first, first_key): (&TenantRelation<'_, '_, DB>, &str),
        (second, second_key): (&TenantRelation<'_, '_, DB>, &str),
    ) -> Result<bool, LookupError> {
        for equality in pairs {
            for (first_side, second_side) in equality.sides() {
                if column(self.database, first, first_side)?
                    .is_some_and(|column| column.stored_column_name() == first_key)
                    && column(self.database, second, second_side)?
                        .is_some_and(|column| column.stored_column_name() == second_key)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether a `USING` or `NATURAL` join equates column `first_key` of the
    /// first relation with column `second_key` of the second.
    fn implicit_equality(
        &self,
        first: (&TenantRelation<'_, '_, DB>, &str),
        second: (&TenantRelation<'_, '_, DB>, &str),
    ) -> Result<bool, LookupError> {
        if !std::ptr::eq(first.0.from, second.0.from) {
            return Ok(false);
        }
        let ((left, left_key), (right, right_key)) = if first.0.position < second.0.position {
            (first, second)
        } else {
            (second, first)
        };
        let join = &right.from.joins[right.position - 1];
        let tenant_matches = |name: &Ident| -> Result<bool, LookupError> {
            Ok(stored_column(self.database, left.table, left.alias, name)?
                .is_some_and(|column| column.stored_column_name() == left_key)
                && stored_column(self.database, right.table, right.alias, name)?
                    .is_some_and(|column| column.stored_column_name() == right_key))
        };
        match join_constraint(&join.join_operator) {
            Some(JoinConstraint::Using(names)) => {
                for name in names {
                    if let Some(name) = name.0.last().and_then(|part| part.as_ident())
                        && tenant_matches(name)?
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Some(JoinConstraint::Natural) => {
                for (position, column) in left.table.columns(self.database)?.enumerate() {
                    if column.stored_column_name() == left_key {
                        let stored = Ident::with_quote('"', left_key);
                        let name = left
                            .alias
                            .and_then(|alias| alias.columns.get(position))
                            .map_or(&stored, |alias| &alias.name);
                        return tenant_matches(name);
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }
}

impl<DB: DatabaseLike> Visitor for TenantJoins<'_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        match self.select(select) {
            Ok(found) => {
                self.found = self.found.or(found);
                ControlFlow::Continue(())
            }
            Err(error) => ControlFlow::Break(error),
        }
    }
}

/// Reports request-selected tenant rows joined without matching tenant keys, allowing another tenant's cap to change authorization.
///
/// A tenant column also matches when an enforced, not deferrable foreign key
/// between the two tables pairs it and the join equates key columns covering
/// a unique key of the referenced table, since the joined row is then the
/// referenced row and carries the referencing row's tenant. Two tenant
/// columns equated with the same parameter, credential or request setting
/// match as well.
///
/// The rule does not run on SQLite, which has no stored functions.
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
/// let mut constrainer: GenericConstrainer<ParserDB> = CrossTenantCap::default().into();
/// constrainer.set_deployment(Deployment::example());
/// let schema = "CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT, rank INT);
/// CREATE TABLE caps (id INT PRIMARY KEY, organization_id INT, rank INT);
/// CREATE FUNCTION capped_rank(cap_id INT) RETURNS INT LANGUAGE sql AS $$
/// SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id $$;";
/// let bad = ParserDB::parse(&PostgreSqlDialect {}, schema).unwrap();
/// let good = ParserDB::parse(&PostgreSqlDialect {}, &schema.replace("caps.id = cap_id", "caps.id = cap_id AND caps.organization_id = resources.organization_id")).unwrap();
/// assert!(constrainer.validate_schema(&bad).is_err());
/// assert!(constrainer.validate_schema(&good).is_ok());
/// ```
pub struct CrossTenantCap<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for CrossTenantCap<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<CrossTenantCap<DB>> for GenericConstrainer<DB> {
    fn from(rule: CrossTenantCap<DB>) -> Self {
        let mut constrainer = Self::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer
    }
}

impl<DB> Rule for CrossTenantCap<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(CrossTenantCap),
            group: LintGroup::Suspicious,
            rationale: "A caller-selected cap from another tenant can change the authorization result when tenant keys are not compared. Missing caps must fail closed.",
            source: Some("https://www.postgresql.org/docs/17/ddl-rowsecurity.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE resources (id TEXT PRIMARY KEY, organization_id TEXT, rank INT); CREATE TABLE caps (id TEXT PRIMARY KEY, organization_id TEXT, rank INT); CREATE FUNCTION capped_rank(resource_id TEXT, cap_id TEXT) RETURNS INT LANGUAGE sql AS $$ SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id WHERE resources.id = resource_id $$;",
                good: "CREATE TABLE resources (id TEXT PRIMARY KEY, organization_id TEXT, rank INT); CREATE TABLE caps (id TEXT PRIMARY KEY, organization_id TEXT, rank INT); CREATE FUNCTION capped_rank(resource_id TEXT, cap_id TEXT) RETURNS INT LANGUAGE sql AS $$ SELECT LEAST(resources.rank, caps.rank) FROM resources JOIN caps ON caps.id = cap_id AND caps.organization_id = resources.organization_id WHERE resources.id = resource_id $$;",
            },
        };
        &METADATA
    }

    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }

    fn requires(&self) -> &'static [Declaration] {
        &[Declaration::TenantKeys]
    }
}

impl<DB: DatabaseLike> SchemaRule for CrossTenantCap<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &DB,
        reporter: &mut Reporter<'_, DB>,
    ) -> Result<(), Interruption> {
        let truths = reporter.truths();
        for function in database
            .functions()
            .filter(|function| !is_builtin(database, function))
        {
            let path = function.search_path(database)?;
            let mut visitor = TenantJoins {
                database,
                truths,
                deployment: reporter.deployment(),
                function,
                path: path.as_deref(),
                scopes: WithScopes::default(),
                found: None,
            };
            function_body(database, function, |node| {
                node.walk(&mut visitor).break_value().map_or(Ok(()), Err)
            })?;
            if let Some([first, second]) = visitor.found {
                reporter.function(function, format!("Function '{}' joins request-selected table '{}' with table '{}' without matching their declared tenant keys.", signature(function, database), first.table_name(), second.table_name()), "Equate both declared tenant keys in a conjunct of the join or filter, equate each with the same request value, or join on a unique key through a foreign key that pairs them.".to_owned())?;
            }
        }
        Ok(())
    }
}

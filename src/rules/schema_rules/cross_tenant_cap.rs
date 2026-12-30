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
    Expr, Ident, JoinConstraint, JoinOperator, ObjectName, Query, Select, TableAlias, TableFactor,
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
        not_in_support::extends_left,
        policy_support::equated,
    },
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule, reporter::signature},
};

/// An instance of a stored table in one select.
struct Relation<'query, 'database, DB: DatabaseLike> {
    table: &'database DB::Table,
    alias: Option<&'query TableAlias>,
    name: &'query ObjectName,
    /// The columns of the declared tenant key, absent for a table without
    /// one.
    tenant: Option<&'database [String]>,
    from: &'query TableWithJoins,
    position: usize,
}

/// A value whose equality to a tenant column can be followed.
enum Operand<'query, 'database, DB: DatabaseLike> {
    /// A column of the relation at this index of the select's relations.
    Column(usize, &'database DB::Column),
    /// A value the request or the function caller selects.
    Request(&'query Expr),
}

impl<DB: DatabaseLike> Operand<'_, '_, DB> {
    /// Whether two operands of one select are the same column or are written
    /// as the same request value, casts included.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Column(relation, column), Self::Column(other_relation, other_column)) => {
                relation == other_relation && column == other_column
            }
            (Self::Request(value), Self::Request(other_value)) => {
                match (unnest(value), unnest(other_value)) {
                    (Expr::Identifier(value), Expr::Identifier(other_value)) => {
                        same_name(value, other_value)
                    }
                    (value, other_value) => value == other_value,
                }
            }
            _ => false,
        }
    }
}

/// One side of an equality.
struct Side<'query, 'database, DB: DatabaseLike> {
    /// The columns the side can name, several for a column a `USING` or
    /// `NATURAL` join merges, or the request value it is.
    operands: Vec<Operand<'query, 'database, DB>>,
    /// Whether the relation of the column is present in every row the
    /// equality holds on, which a merged column does not show.
    present: bool,
}

/// Two sides a select equates, and the join whose condition does so.
struct Equality<'query, 'database, DB: DatabaseLike> {
    sides: [Side<'query, 'database, DB>; 2],
    /// Whether a side casts its column. A cast can map two tenants to one
    /// value.
    cast: bool,
    /// The `FROM` item of the join and the position of the relation it adds,
    /// absent for the select's filter and for a foreign key.
    join: Option<(&'query TableWithJoins, usize)>,
}

impl<'query, 'database, DB: DatabaseLike> Equality<'query, 'database, DB> {
    /// The operands of the two sides in both orders.
    fn orders(&self) -> [[&[Operand<'query, 'database, DB>]; 2]; 2] {
        let [left, right] = &self.sides;
        [
            [&left.operands, &right.operands],
            [&right.operands, &left.operands],
        ]
    }

    /// Whether the equality holds on every joined row in which the relations
    /// `present` are. An outer join keeps rows its condition does not match,
    /// without the relations of the other side.
    fn holds(&self, relations: &[Relation<'_, '_, DB>], present: &[usize]) -> bool {
        let Some((from, added)) = self.join else {
            return true;
        };
        let any = |matches: fn(usize, usize) -> bool| {
            present.iter().any(|&index| {
                let relation = &relations[index];
                std::ptr::eq(relation.from, from) && matches(relation.position, added)
            })
        };
        let left = || any(|position, added| position < added);
        let right = || any(|position, added| position == added);
        match &from.joins[added - 1].join_operator {
            JoinOperator::Left(_) | JoinOperator::LeftOuter(_) => right(),
            JoinOperator::Right(_) | JoinOperator::RightOuter(_) => left(),
            JoinOperator::FullOuter(_) => left() && right(),
            _ => {
                left()
                    || right()
                    || !from.joins[added..]
                        .iter()
                        .any(|later| extends_left(&later.join_operator))
            }
        }
    }
}

/// The `equalities` that hold on every joined row in which the relations of
/// `pair` are present, and the relations present in all those rows. An
/// equality that holds shows the relations it compares are present, which can
/// make the condition of another outer join hold.
fn holding<'select, 'query, 'database, DB: DatabaseLike>(
    relations: &[Relation<'query, 'database, DB>],
    equalities: &'select [Equality<'query, 'database, DB>],
    pair: [usize; 2],
) -> (Vec<&'select Equality<'query, 'database, DB>>, Vec<usize>) {
    let mut present = pair.to_vec();
    let mut held = Vec::new();
    let mut pending: Vec<_> = equalities.iter().collect();
    loop {
        let before = held.len();
        pending.retain(|equality| {
            if !equality.holds(relations, &present) {
                return true;
            }
            held.push(*equality);
            for side in equality.sides.iter().filter(|side| side.present) {
                for operand in &side.operands {
                    if let Operand::Column(relation, _) = operand
                        && !present.contains(relation)
                    {
                        present.push(*relation);
                    }
                }
            }
            false
        });
        if held.len() == before {
            return (held, present);
        }
    }
}

/// Whether the equalities `held` equate columns `first` and `second`,
/// directly or through other columns and request values. Only a direct
/// equality may cast its columns.
fn equal<DB: DatabaseLike>(
    held: &[&Equality<'_, '_, DB>],
    first: &Operand<'_, '_, DB>,
    second: &Operand<'_, '_, DB>,
) -> bool {
    let among = |operands: &[Operand<'_, '_, DB>], wanted: &Operand<'_, '_, DB>| {
        operands.iter().any(|operand| operand.same(wanted))
    };
    if held.iter().any(|equality| {
        equality
            .orders()
            .iter()
            .any(|[left, right]| among(left, first) && among(right, second))
    }) {
        return true;
    }
    let mut reached = vec![first];
    let mut position = 0;
    while let Some(&current) = reached.get(position) {
        if current.same(second) {
            return true;
        }
        for equality in held.iter().filter(|equality| !equality.cast) {
            for [left, right] in equality.orders() {
                if among(left, current) {
                    for operand in right {
                        if !reached.iter().any(|known| known.same(operand)) {
                            reached.push(operand);
                        }
                    }
                }
            }
        }
        position += 1;
    }
    false
}

/// Resolves a column against one relation instance.
fn column<'database, DB: DatabaseLike>(
    database: &'database DB,
    relation: &Relation<'_, 'database, DB>,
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

    /// The stored tables the `FROM` items of `select` read.
    fn relations<'query>(
        &self,
        select: &'query Select,
    ) -> Result<Vec<Relation<'query, 'database, DB>>, LookupError> {
        let mut relations = Vec::new();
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
                relations.push(Relation {
                    table,
                    alias: alias.as_ref(),
                    name,
                    tenant: self
                        .deployment
                        .tenant_key(&schema, &table.stored_table_name()),
                    from,
                    position,
                });
            }
        }
        Ok(relations)
    }

    /// The side `expression` writes.
    fn side<'query>(
        &self,
        relations: &[Relation<'query, 'database, DB>],
        expression: &'query Expr,
    ) -> Result<Side<'query, 'database, DB>, LookupError> {
        let mut operands = Vec::new();
        for (index, relation) in relations.iter().enumerate() {
            if let Some(column) = column(self.database, relation, expression)? {
                operands.push(Operand::Column(index, column));
            }
        }
        if operands.is_empty() && self.request_value(expression) {
            operands.push(Operand::Request(expression));
        }
        Ok(Side {
            operands,
            present: matches!(unwrapped(expression), Expr::CompoundIdentifier(_)),
        })
    }

    /// Checks pairs of tenant-keyed relations in one select.
    fn select(&self, select: &Select) -> Result<Option<[&'database DB::Table; 2]>, LookupError> {
        let relations = self.relations(select)?;
        if relations
            .iter()
            .filter(|relation| relation.tenant.is_some())
            .count()
            < 2
        {
            return Ok(None);
        }
        let mut filters: Vec<_> = select
            .selection
            .iter()
            .flat_map(conjuncts)
            .map(|filter| (filter, None))
            .collect();
        for from in &select.from {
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
        let mut pinned = vec![false; relations.len()];
        let mut equalities = self.merged_columns(&relations)?;
        for (filter, join) in filters {
            for (left, right) in equated(unwrapped(filter)) {
                let sides = [self.side(&relations, left)?, self.side(&relations, right)?];
                let mut cast = false;
                for (side, reference, value) in [(&sides[0], left, right), (&sides[1], right, left)]
                {
                    let selected = self.request_value(value);
                    for operand in &side.operands {
                        if let Operand::Column(relation, column) = operand {
                            cast |= matches!(unnest(reference), Expr::Cast { .. });
                            pinned[*relation] |=
                                selected && column.is_primary_key(self.database)?;
                        }
                    }
                }
                equalities.push(Equality { sides, cast, join });
            }
        }
        for (first, relation) in relations.iter().enumerate() {
            let (true, Some(tenant)) = (pinned[first], relation.tenant) else {
                continue;
            };
            for (second, other) in relations.iter().enumerate() {
                if let Some(other_tenant) = other.tenant
                    && first != second
                    && !self.tenants_equal(
                        &relations,
                        &equalities,
                        (first, tenant),
                        (second, other_tenant),
                    )?
                {
                    return Ok(Some([relation.table, other.table]));
                }
            }
        }
        Ok(None)
    }

    /// The equalities of the `USING` and `NATURAL` joins between `relations`.
    fn merged_columns<'query>(
        &self,
        relations: &[Relation<'query, 'database, DB>],
    ) -> Result<Vec<Equality<'query, 'database, DB>>, LookupError> {
        let mut equalities = Vec::new();
        for (index, relation) in relations.iter().enumerate() {
            let Some(join) = relation
                .position
                .checked_sub(1)
                .map(|position| &relation.from.joins[position])
            else {
                continue;
            };
            let names: Vec<Cow<'_, Ident>> = match join_constraint(&join.join_operator) {
                Some(JoinConstraint::Using(names)) => names
                    .iter()
                    .filter_map(|name| name.0.last()?.as_ident())
                    .map(Cow::Borrowed)
                    .collect(),
                Some(JoinConstraint::Natural) => {
                    let aliases = relation.alias.map_or(&[][..], |alias| &alias.columns);
                    relation
                        .table
                        .columns(self.database)?
                        .enumerate()
                        .map(|(position, column)| {
                            aliases.get(position).map_or_else(
                                || Cow::Owned(Ident::with_quote('"', column.stored_column_name())),
                                |alias| Cow::Borrowed(&alias.name),
                            )
                        })
                        .collect()
                }
                _ => continue,
            };
            for name in names {
                let Some(column) =
                    stored_column(self.database, relation.table, relation.alias, &name)?
                else {
                    continue;
                };
                let mut earlier = Vec::new();
                for (earlier_index, left) in relations[..index].iter().enumerate() {
                    if std::ptr::eq(left.from, relation.from)
                        && let Some(column) =
                            stored_column(self.database, left.table, left.alias, &name)?
                    {
                        earlier.push(Operand::Column(earlier_index, column));
                    }
                }
                equalities.push(Equality {
                    sides: [
                        Side {
                            operands: earlier,
                            present: false,
                        },
                        Side {
                            operands: vec![Operand::Column(index, column)],
                            present: true,
                        },
                    ],
                    cast: false,
                    join: Some((relation.from, relation.position)),
                });
            }
        }
        Ok(equalities)
    }

    /// Whether every joined row holding both relations has every column of
    /// the tenant key of the first equal to the column in the same position
    /// of the tenant key of the second, through the `equalities` of the
    /// select and the foreign keys between its relations.
    fn tenants_equal(
        &self,
        relations: &[Relation<'_, 'database, DB>],
        equalities: &[Equality<'_, 'database, DB>],
        (first, first_tenant): (usize, &[String]),
        (second, second_tenant): (usize, &[String]),
    ) -> Result<bool, LookupError> {
        if first_tenant.len() != second_tenant.len() {
            return Ok(false);
        }
        let key = |relation: usize, name: &String| -> Result<_, LookupError> {
            Ok(relations[relation]
                .table
                .columns(self.database)?
                .find(|column| column.stored_column_name() == name.as_str())
                .map(|column| Operand::Column(relation, column)))
        };
        let mut keys = Vec::new();
        for (first_name, second_name) in first_tenant.iter().zip(second_tenant) {
            let (Some(first_key), Some(second_key)) =
                (key(first, first_name)?, key(second, second_name)?)
            else {
                return Ok(false);
            };
            keys.push((first_key, second_key));
        }
        let (mut held, present) = holding(relations, equalities, [first, second]);
        keys.retain(|(first_key, second_key)| !equal(&held, first_key, second_key));
        if keys.is_empty() {
            return Ok(true);
        }
        let references = self.references(relations, &held, &present)?;
        held.extend(&references);
        Ok(keys
            .iter()
            .all(|(first_key, second_key)| equal(&held, first_key, second_key)))
    }

    /// The equalities of the column pairs of every foreign key between two
    /// relations `present` that makes each joined row of the referenced table
    /// the row the other one references. Such a key is checked at the end of
    /// every statement and checks every row whose joined columns hold values,
    /// and the equalities `held` equate its pairs over a unique key of a
    /// referenced table no table inherits from.
    fn references<'query>(
        &self,
        relations: &[Relation<'query, 'database, DB>],
        held: &[&Equality<'query, 'database, DB>],
        present: &[usize],
    ) -> Result<Vec<Equality<'query, 'database, DB>>, LookupError> {
        let mut references = Vec::new();
        for &referenced in present {
            let referenced_table = relations[referenced].table;
            if !no_inheritors(self.database, referenced_table)? {
                continue;
            }
            for &host in present.iter().filter(|&&host| host != referenced) {
                for foreign_key in relations[host].table.foreign_keys(self.database)? {
                    if foreign_key.referenced_table(self.database)? != referenced_table
                        || !checked_each_statement(self.database, foreign_key)?
                    {
                        continue;
                    }
                    let key_pairs = key_pairs(self.database, foreign_key)?;
                    let joined: Vec<_> = key_pairs
                        .iter()
                        .copied()
                        .filter(|&(host_column, referenced_column)| {
                            equal(
                                held,
                                &Operand::Column(host, host_column),
                                &Operand::Column(referenced, referenced_column),
                            )
                        })
                        .collect();
                    if joined.is_empty()
                        || !equality_keys(self.truths, referenced_table)?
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
                        references.extend(key_pairs.into_iter().map(
                            |(host_column, referenced_column)| Equality {
                                sides: [(host, host_column), (referenced, referenced_column)].map(
                                    |(relation, column)| Side {
                                        operands: vec![Operand::Column(relation, column)],
                                        present: true,
                                    },
                                ),
                                cast: false,
                                join: None,
                            },
                        ));
                    }
                }
            }
        }
        Ok(references)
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
/// match as well, and so do two tenant columns equal through the columns of
/// other relations.
///
/// The condition of an outer join counts only where it holds on every row
/// joining the two tables. A chain of equalities stops at a column under a
/// cast, which can map two tenants to one value.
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
                reporter.function(function, format!("Function '{}' joins request-selected table '{}' with table '{}' without matching their declared tenant keys.", signature(function, database), first.table_name(), second.table_name()), "Equate both declared tenant keys in a conjunct of the join or filter, equate each with the same request value or the same column of another relation, or join on a unique key through a foreign key that pairs them.".to_owned())?;
            }
        }
        Ok(())
    }
}

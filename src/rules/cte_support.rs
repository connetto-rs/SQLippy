//! The `WITH` items a walk over a query can see, the item a relation name
//! reads, and the terms of a recursive item, shared by the rules on common
//! table expressions.

use sql_traits::utils::walk::Walk;
use sqlparser_expr_eval::predicate::conjuncts;
use sqlparser_expr_eval::syntax::unnest;
use std::{borrow::Cow, collections::HashMap, convert::Infallible, iter, ops::ControlFlow, ptr};

use sql_traits::{
    errors::LookupError,
    structs::{ColumnScope, IdentifierCase, QueryOutput, TargetName},
    traits::{ColumnLike, DatabaseLike, Relation, TableLike, ViewLike},
    utils::identifier_resolution::{identifiers_match, normalize_identifier},
    utils::walk::walk,
};
use sqlparser::ast::{
    BinaryOperator, Cte, Expr, GroupByExpr, Ident, InTarget, JoinConstraint, JoinOperator,
    ObjectName, ObjectNamePart, Query, Select, SelectItem, SetExpr, SetOperator, SetQuantifier,
    TableAlias, TableFactor, TableWithJoins, Visitor, With,
};

use crate::rules::{plpgsql_flow_support::rows_query, policy_support::equated};

/// The `WITH` items visible where a walk over a query stands, scoped as
/// PostgreSQL scopes them.
///
/// An item's body sees the items before it, or every item under `WITH
/// RECURSIVE`, and the rest of the query sees them all, so a body naming its
/// own item reads the stored relation unless the `WITH` is recursive. The
/// walk calls [`enter`](Self::enter) before visiting each query and
/// [`leave`](Self::leave) after it.
#[derive(Default)]
pub(crate) struct WithScopes {
    frames: Vec<WithFrame>,
}

/// The items one `WITH` clause binds, identified by address since the walk
/// borrows each query only for the length of one visit.
struct WithFrame {
    owner: *const Query,
    bodies: Vec<*const Query>,
    names: Vec<Ident>,
    recursive: bool,
    /// How many items, from the first, the walk currently sees.
    visible: usize,
    /// The item whose body the walk stands in.
    current: Option<usize>,
}

/// The `WITH` item a relation name reads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ItemBinding {
    /// The address of the query whose `WITH` clause holds the item.
    pub(crate) owner: *const Query,
    /// The item's position in that clause.
    pub(crate) item: usize,
    /// Whether the name stands inside the item's own body.
    pub(crate) in_own_body: bool,
}

impl WithScopes {
    pub(crate) fn enter(&mut self, query: &Query) {
        if let Some(frame) = self.frames.last_mut()
            && let Some(position) = frame.bodies.iter().position(|body| ptr::eq(*body, query))
        {
            frame.visible = if frame.recursive {
                frame.names.len()
            } else {
                position
            };
            frame.current = Some(position);
        }
        if let Some(with) = &query.with {
            self.frames.push(WithFrame {
                owner: query,
                bodies: with
                    .cte_tables
                    .iter()
                    .map(|item| &raw const *item.query)
                    .collect(),
                names: with
                    .cte_tables
                    .iter()
                    .map(|item| item.alias.name.clone())
                    .collect(),
                recursive: with.recursive,
                visible: 0,
                current: None,
            });
        }
    }

    pub(crate) fn leave(&mut self, query: &Query) {
        if self
            .frames
            .last()
            .is_some_and(|frame| ptr::eq(frame.owner, query))
        {
            self.frames.pop();
        }
        if let Some(frame) = self.frames.last_mut()
            && let Some(position) = frame.bodies.iter().position(|body| ptr::eq(*body, query))
        {
            frame.current = None;
            if !frame.recursive {
                frame.visible = position + 1;
            }
        }
    }

    /// The visible `WITH` item `name` reads, or `None` for a stored relation.
    /// A schema-qualified name never reads an item.
    pub(crate) fn binding(&self, name: &ObjectName) -> Option<ItemBinding> {
        let [ObjectNamePart::Identifier(written)] = name.0.as_slice() else {
            return None;
        };
        self.unqualified_binding(written)
    }

    /// The visible `WITH` item the unqualified name `written` reads, or
    /// `None` for a stored relation.
    pub(crate) fn unqualified_binding(&self, written: &Ident) -> Option<ItemBinding> {
        self.frames.iter().rev().find_map(|frame| {
            frame.names[..frame.visible]
                .iter()
                .position(|item| same_name(item, written))
                .map(|item| ItemBinding {
                    owner: frame.owner,
                    item,
                    in_own_body: frame.current == Some(item),
                })
        })
    }

    /// The body of the item `binding` names.
    fn body_of(&self, binding: ItemBinding) -> Option<*const Query> {
        self.frames
            .iter()
            .rfind(|frame| ptr::eq(frame.owner, binding.owner))
            .map(|frame| frame.bodies[binding.item])
    }
}

/// The `WITH` item each relation name of `query` reads, by the address of
/// the name, each resolved where it stands.
pub(crate) fn item_reads(query: &Query) -> HashMap<*const ObjectName, ItemBinding> {
    /// The visitor behind [`item_reads`].
    struct ItemReads {
        items: WithScopes,
        found: HashMap<*const ObjectName, ItemBinding>,
    }

    impl Visitor for ItemReads {
        type Break = Infallible;

        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Infallible> {
            self.items.enter(query);
            ControlFlow::Continue(())
        }

        fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Infallible> {
            self.items.leave(query);
            ControlFlow::Continue(())
        }

        fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Infallible> {
            if let TableFactor::Table {
                name, args: None, ..
            } = factor
                && let Some(binding) = self.items.binding(name)
            {
                self.found.insert(ptr::from_ref(name), binding);
            }
            ControlFlow::Continue(())
        }
    }

    let mut reads = ItemReads {
        items: WithScopes::default(),
        found: HashMap::new(),
    };
    let ControlFlow::Continue(()) = walk(query, &mut reads);
    reads.found
}

/// How a query reads one of its `WITH` items.
#[derive(Clone, Copy, Default)]
pub(crate) struct ItemUse {
    /// How many relation names outside the item's own body read it.
    pub(crate) reads: usize,
    /// Whether the item's own body reads it.
    pub(crate) recursive: bool,
}

/// How `query` reads each of its `WITH` items, by the address of the item's
/// body, each name resolved where it stands.
pub(crate) fn item_uses(query: &Query) -> HashMap<*const Query, ItemUse> {
    /// The visitor behind [`item_uses`].
    struct ItemUses {
        items: WithScopes,
        found: HashMap<*const Query, ItemUse>,
    }

    impl Visitor for ItemUses {
        type Break = Infallible;

        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Infallible> {
            self.items.enter(query);
            ControlFlow::Continue(())
        }

        fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Infallible> {
            self.items.leave(query);
            ControlFlow::Continue(())
        }

        fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Infallible> {
            if let TableFactor::Table {
                name, args: None, ..
            } = factor
                && let Some(binding) = self.items.binding(name)
                && let Some(body) = self.items.body_of(binding)
            {
                let used = self.found.entry(body).or_default();
                if binding.in_own_body {
                    used.recursive = true;
                } else {
                    used.reads += 1;
                }
            }
            ControlFlow::Continue(())
        }
    }

    let mut uses = ItemUses {
        items: WithScopes::default(),
        found: HashMap::new(),
    };
    let ControlFlow::Continue(()) = walk(query, &mut uses);
    uses.found
}

/// Whether two written identifiers name the same object.
pub(crate) fn same_name(left: &Ident, right: &Ident) -> bool {
    identifiers_match(
        &left.value,
        left.quote_style.is_some(),
        &right.value,
        right.quote_style.is_some(),
    )
}

/// Whether a `WITH` item's body is an `INSERT`, `UPDATE`, `DELETE` or
/// `MERGE`, which PostgreSQL runs whether or not anything reads the item.
pub(crate) fn modifies_data(item: &Cte) -> bool {
    matches!(
        item.query.body.as_ref(),
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_)
    )
}

/// Calls `read` with each unqualified name the `TABLE` commands of a set
/// expression read, leaving nested queries to their own visit.
pub(crate) fn table_commands(body: &SetExpr, read: &mut dyn FnMut(&Ident)) {
    match body {
        SetExpr::Table(table) if table.schema_name.is_none() => {
            if let Some(name) = &table.table_name {
                read(name);
            }
        }
        SetExpr::SetOperation { left, right, .. } => {
            table_commands(left, read);
            table_commands(right, read);
        }
        _ => {}
    }
}

/// A `WITH RECURSIVE` item split into the terms PostgreSQL iterates.
pub(crate) struct RecursiveItem<'q> {
    /// Whether `UNION ALL` combines the terms, so no repeated row is dropped.
    pub(crate) keeps_duplicates: bool,
    /// The non-recursive term.
    pub(crate) seed: &'q SetExpr,
    /// The recursive term.
    pub(crate) term: &'q Select,
    /// The recursive term as written, [`Self::term`] maybe within
    /// parenthesized queries.
    pub(crate) written: &'q SetExpr,
    /// The name the recursive term reads the working table by.
    pub(crate) working: &'q Ident,
    /// The item's output column names by position, `None` where the
    /// non-recursive term leaves one unnamed.
    pub(crate) columns: Vec<Option<&'q Ident>>,
}

impl<'q> RecursiveItem<'q> {
    /// The terms of `item` from a `WITH RECURSIVE` clause, or `None` when its
    /// body is not a `UNION` whose right term reads the item.
    pub(crate) fn split(item: &'q Cte) -> Option<Self> {
        let SetExpr::SetOperation {
            op: SetOperator::Union,
            set_quantifier,
            left,
            right,
        } = item.query.body.as_ref()
        else {
            return None;
        };
        let keeps_duplicates = match set_quantifier {
            SetQuantifier::All => true,
            SetQuantifier::None | SetQuantifier::Distinct => false,
            _ => return None,
        };
        let term = single_select(right)?;
        let working = term
            .from
            .iter()
            .flat_map(|from| {
                iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
            })
            .find_map(|factor| match factor {
                TableFactor::Table { name, alias, .. } => match name.0.as_slice() {
                    [ObjectNamePart::Identifier(written)]
                        if same_name(written, &item.alias.name) =>
                    {
                        Some(alias.as_ref().map_or(written, |alias| &alias.name))
                    }
                    _ => None,
                },
                _ => None,
            })?;
        Some(Self {
            keeps_duplicates,
            seed: left,
            term,
            written: right,
            working,
            columns: item_columns(item),
        })
    }

    /// A query returning a row whenever the recursive term returns one while
    /// the item holds the rows of its non-recursive term alone, so that
    /// PostgreSQL stops after that term when it returns none. The query reads
    /// the term's other relations under `with`, the clause holding `item`
    /// with `item` reduced to its non-recursive term, and keeps the term's
    /// conditions. The equalities of a working table column with an
    /// expression over the other relations become one membership test of
    /// their expressions in the item's columns when they equate each column
    /// once, and one test per equality otherwise. `None` unless neither the
    /// item nor the term writes a `WITH` of its own, and the term is a
    /// `SELECT` with no `GROUP BY` and no `HAVING`, joins its relations by
    /// inner joins with `ON`, reads the working table under no column
    /// aliases, and reads it in one such equality at least and in no other
    /// condition.
    pub(crate) fn first_round(&self, item: &Cte, with: &With) -> Option<Query> {
        let [from] = self.term.from.as_slice() else {
            return None;
        };
        let (working, others): (Vec<&TableFactor>, Vec<&TableFactor>) = iter::once(&from.relation)
            .chain(from.joins.iter().map(|join| &join.relation))
            .partition(|factor| {
                matches!(factor, TableFactor::Table { name, .. } if matches!(
                    name.0.as_slice(),
                    [ObjectNamePart::Identifier(written)]
                        if same_name(written, &item.alias.name)
                ))
            });
        if item.query.with.is_some()
            || writes_with(self.written)
            || self.term.having.is_some()
            || !matches!(
                &self.term.group_by,
                GroupByExpr::Expressions(grouped, modifiers)
                    if grouped.is_empty() && modifiers.is_empty()
            )
            || !matches!(
                working.as_slice(),
                [TableFactor::Table { alias, .. }]
                    if alias.as_ref().is_none_or(|alias| alias.columns.is_empty())
            )
            || !from.joins.iter().all(|join| {
                matches!(
                    join.join_operator,
                    JoinOperator::Join(JoinConstraint::On(_))
                        | JoinOperator::Inner(JoinConstraint::On(_))
                )
            })
        {
            return None;
        }
        let others: Vec<TableWithJoins> = others
            .into_iter()
            .map(|factor| TableWithJoins {
                relation: factor.clone(),
                joins: Vec::new(),
            })
            .collect();
        let mut kept = Vec::new();
        let mut equalities = Vec::new();
        for condition in self.conditions() {
            if !self.reads_working(condition) {
                kept.push(condition.clone());
                continue;
            }
            let pairs = equated(condition);
            if pairs.is_empty() {
                return None;
            }
            for (left, right) in pairs {
                equalities.push([(left, right), (right, left)].into_iter().find_map(
                    |(working, other)| {
                        let column = self.working_column(working)?;
                        let position = self.position(column)?;
                        (!self.reads_working(other)).then_some((position, column, other))
                    },
                )?);
            }
        }
        if equalities.is_empty() {
            return None;
        }
        equalities.sort_by_key(|(position, ..)| *position);
        let groups = if equalities
            .iter()
            .map(|(position, ..)| *position)
            .eq(0..self.columns.len())
        {
            vec![equalities]
        } else {
            equalities
                .into_iter()
                .map(|equality| vec![equality])
                .collect()
        };
        kept.extend(
            groups
                .into_iter()
                .map(|group| membership_test(group, working[0])),
        );
        let selection = kept.into_iter().reduce(|left, right| Expr::BinaryOp {
            left: Box::new(left),
            op: BinaryOperator::And,
            right: Box::new(right),
        })?;
        let mut query = rows_query(Vec::new(), others, Some(selection));
        query.with = Some(self.seed_only(item, with));
        Some(query)
    }

    /// The clause `with` with `item` reduced to its non-recursive term.
    fn seed_only(&self, item: &Cte, with: &With) -> With {
        With {
            with_token: with.with_token.clone(),
            recursive: with.recursive,
            cte_tables: with
                .cte_tables
                .iter()
                .map(|other| {
                    if !ptr::eq(other, item) {
                        return other.clone();
                    }
                    Cte {
                        alias: other.alias.clone(),
                        query: Box::new(Query {
                            with: None,
                            body: Box::new(self.seed.clone()),
                            order_by: None,
                            limit_clause: None,
                            fetch: None,
                            locks: Vec::new(),
                            for_clause: None,
                            settings: None,
                            format_clause: None,
                            pipe_operators: Vec::new(),
                        }),
                        from: other.from.clone(),
                        materialized: other.materialized,
                        closing_paren_token: other.closing_paren_token.clone(),
                    }
                })
                .collect(),
        }
    }

    /// The working table column `expression` reads as it stands.
    pub(crate) fn working_column<'e>(&self, expression: &'e Expr) -> Option<&'e Ident> {
        match unnest(expression) {
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [table, column] if same_name(table, self.working) => Some(column),
                _ => None,
            },
            Expr::Identifier(column) if self.position(column).is_some() => Some(column),
            _ => None,
        }
    }

    /// Whether `expression` reads a column of the working table outside any
    /// subquery, whose own names may hide the working table's.
    pub(crate) fn reads_working(&self, expression: &Expr) -> bool {
        self.reads_working_where(expression, |_| true)
    }

    /// Whether `expression` reads, outside any subquery, a working table
    /// column that `accept` holds for.
    pub(crate) fn reads_working_where(
        &self,
        expression: &Expr,
        accept: impl Fn(&Ident) -> bool,
    ) -> bool {
        walk(
            expression,
            &mut WorkingReads {
                item: self,
                accept: &accept,
                depth: 0,
            },
        )
        .is_break()
    }

    /// The conjuncts every row the recursive term yields satisfies, from its
    /// `WHERE` and from the `ON` of its inner joins.
    pub(crate) fn conditions(&self) -> Vec<&'q Expr> {
        let joined = self
            .term
            .from
            .iter()
            .flat_map(|from| &from.joins)
            .filter_map(|join| match &join.join_operator {
                JoinOperator::Join(JoinConstraint::On(condition))
                | JoinOperator::Inner(JoinConstraint::On(condition)) => Some(condition),
                _ => None,
            });
        self.term
            .selection
            .iter()
            .chain(joined)
            .flat_map(conjuncts)
            .collect()
    }

    /// The output position of the item column `column` names.
    pub(crate) fn position(&self, column: &Ident) -> Option<usize> {
        self.columns
            .iter()
            .position(|name| name.is_some_and(|name| same_name(name, column)))
    }

    /// The recursive term's output expressions by position, or `None` when a
    /// wildcard or a multi-name alias hides how they line up with the item's
    /// columns.
    pub(crate) fn outputs(&self) -> Option<Vec<&'q Expr>> {
        self.term.projection.iter().map(output_expression).collect()
    }

    /// The one plain relation or aliased derived table besides the working
    /// table, its exposed name, and its optional column aliases.
    pub(crate) fn walked(&self) -> Option<(&'q TableFactor, &'q Ident, Option<&'q TableAlias>)> {
        let mut others = self
            .term
            .from
            .iter()
            .flat_map(|from| {
                iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
            })
            .filter_map(|factor| match factor {
                TableFactor::Table {
                    name,
                    alias,
                    args: None,
                    ..
                } => {
                    let exposed = match alias {
                        Some(alias) => &alias.name,
                        None => name.0.last()?.as_ident()?,
                    };
                    (!same_name(exposed, self.working)).then_some(Some((
                        factor,
                        exposed,
                        alias.as_ref(),
                    )))
                }
                TableFactor::Derived {
                    alias: Some(alias), ..
                } => Some(Some((factor, &alias.name, Some(alias)))),
                _ => Some(None),
            });
        let walked = others.next()??;
        others.next().is_none().then_some(walked)
    }

    /// The column of the walked relation, read by `exposed`, that
    /// `expression` names as it stands.
    pub(crate) fn walked_column<'e>(
        &self,
        exposed: &Ident,
        expression: &'e Expr,
    ) -> Option<&'e Ident> {
        match unnest(expression) {
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [table, column] if same_name(table, exposed) => Some(column),
                _ => None,
            },
            Expr::Identifier(column) if self.position(column).is_none() => Some(column),
            _ => None,
        }
    }

    /// The columns of the walked relation, read by `exposed`, that a
    /// condition of the recursive term equates with an expression over the
    /// working table, each with that expression, reading a row-value
    /// equality field by field.
    pub(crate) fn joins(&self, exposed: &Ident) -> Vec<(&'q Ident, &'q Expr)> {
        self.conditions()
            .into_iter()
            .flat_map(equated)
            .filter_map(|(left, right)| {
                [(left, right), (right, left)]
                    .into_iter()
                    .find_map(|(walked, working)| {
                        self.walked_column(exposed, walked)
                            .filter(|_| self.reads_working(working))
                            .map(|column| (column, working))
                    })
            })
            .collect()
    }
}

/// The output column names of `item` by position, `None` where its query
/// leaves one unnamed.
pub(crate) fn item_columns(item: &Cte) -> Vec<Option<&Ident>> {
    if item.alias.columns.is_empty() {
        leftmost_select(&item.query.body)
            .and_then(|anchor| {
                anchor
                    .projection
                    .iter()
                    .map(|output| output_expression(output).map(|_| output_name(output)))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        item.alias
            .columns
            .iter()
            .map(|column| Some(&column.name))
            .collect()
    }
}

/// The predicate of an inner or outer join.
pub(crate) fn join_constraint(operator: &JoinOperator) -> Option<&JoinConstraint> {
    match operator {
        JoinOperator::Join(constraint)
        | JoinOperator::Inner(constraint)
        | JoinOperator::Left(constraint)
        | JoinOperator::LeftOuter(constraint)
        | JoinOperator::Right(constraint)
        | JoinOperator::RightOuter(constraint)
        | JoinOperator::FullOuter(constraint) => Some(constraint),
        _ => None,
    }
}

/// The relation `name` reads on `path`, treating a catalog qualifier as the
/// current database, as required for a valid PostgreSQL relation reference.
pub(crate) fn stored_relation<'db, DB: DatabaseLike>(
    database: &'db DB,
    name: &ObjectName,
    path: Option<&[(Cow<'_, str>, bool)]>,
) -> Result<Option<Relation<'db, DB>>, LookupError> {
    let (schema, relation) = match name.0.as_slice() {
        [ObjectNamePart::Identifier(relation)] => (None, relation),
        [
            ObjectNamePart::Identifier(schema),
            ObjectNamePart::Identifier(relation),
        ]
        | [
            ObjectNamePart::Identifier(_),
            ObjectNamePart::Identifier(schema),
            ObjectNamePart::Identifier(relation),
        ] => (Some(schema), relation),
        _ => return Ok(None),
    };
    let mut target = TargetName::new(&relation.value, relation.quote_style.is_some());
    if let Some(schema) = schema {
        target = target.with_schema(&schema.value, schema.quote_style.is_some());
    }
    match path {
        Some(path) => {
            database.resolve_target_relation_on_path(target, path, IdentifierCase::AsWritten)
        }
        None => database.resolve_target_relation(target, IdentifierCase::AsWritten),
    }
}

/// The table `name` reads on `path`, as [`stored_relation`] resolves it.
pub(crate) fn stored_table<'db, DB: DatabaseLike>(
    database: &'db DB,
    name: &ObjectName,
    path: Option<&[(Cow<'_, str>, bool)]>,
) -> Result<Option<&'db DB::Table>, LookupError> {
    Ok(match stored_relation(database, name, path)? {
        Some(Relation::Table(table)) => Some(table),
        _ => None,
    })
}

/// The stored name of each output column of `view`, in order, its column
/// list over the names PostgreSQL gives those of its query, or `None` when
/// one is not known.
///
/// # Errors
///
/// Returns an error when the relations or columns its query names cannot be
/// resolved.
pub(crate) fn view_column_names<DB: DatabaseLike>(
    database: &DB,
    view: &DB::View,
) -> Result<Option<Vec<String>>, LookupError> {
    let query = view.definition();
    let scope = ColumnScope::from_query(query, database, IdentifierCase::Folded)?;
    let scope = scope
        .scope_for_query(query)
        .expect("the root query is recorded");
    let declared = view.declared_column_names();
    Ok(scope
        .outputs()
        .enumerate()
        .map(|(position, output)| {
            let QueryOutput::Column { name, .. } = output else {
                return None;
            };
            let (name, quoted) = declared
                .get(position)
                .map(|(name, quoted)| (name.as_str(), *quoted))
                .or(name)?;
            Some(normalize_identifier(name, quoted).into_owned())
        })
        .collect())
}

/// The stored column of `table` that `column` names through the walked
/// relation's `alias`, whose column list renames the stored columns by
/// position.
///
/// # Errors
///
/// Returns an error when the table's columns cannot be read.
pub(crate) fn stored_column<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    alias: Option<&TableAlias>,
    column: &Ident,
) -> Result<Option<&'db DB::Column>, LookupError> {
    let aliases = alias.map_or(&[][..], |alias| alias.columns.as_slice());
    let mut columns = table.columns(database)?;
    if let Some(position) = aliases
        .iter()
        .position(|alias| same_name(&alias.name, column))
    {
        return Ok(columns.nth(position));
    }
    let rendered = column.to_string();
    Ok(columns.skip(aliases.len()).find(|stored| {
        IdentifierCase::AsWritten.names_stored(
            stored.column_name(),
            stored.column_name_is_quoted(),
            &rendered,
        )
    }))
}

/// The `WITH` items a query can read, innermost clause first.
pub(crate) struct Items<'s, 'q> {
    /// The clause holding the items.
    pub(crate) clause: &'q With,
    /// How many items, from the first, the query sees.
    pub(crate) visible: usize,
    /// The items of the clauses around this one.
    pub(crate) outer: Option<&'s Items<'s, 'q>>,
}

impl<'s, 'q> Items<'s, 'q> {
    /// Every item of `clause`, as the query owning it sees them, before
    /// `outer`.
    pub(crate) fn all(clause: &'q With, outer: Option<&'s Self>) -> Self {
        Self {
            clause,
            visible: clause.cte_tables.len(),
            outer,
        }
    }

    /// The item `name` reads and the scope of its body, which sees the items
    /// before it, or every item under `WITH RECURSIVE`, as PostgreSQL scopes
    /// them. A schema-qualified name never reads an item.
    pub(crate) fn read_by(&self, name: &ObjectName) -> Option<(&'q Cte, Items<'s, 'q>)> {
        let [ObjectNamePart::Identifier(written)] = name.0.as_slice() else {
            return None;
        };
        let mut frame = Some(self);
        while let Some(items) = frame {
            if let Some(position) = items.clause.cte_tables[..items.visible]
                .iter()
                .position(|item| same_name(&item.alias.name, written))
            {
                let body = Items {
                    clause: items.clause,
                    visible: if items.clause.recursive {
                        items.clause.cte_tables.len()
                    } else {
                        position
                    },
                    outer: items.outer,
                };
                return Some((&items.clause.cte_tables[position], body));
            }
            frame = items.outer;
        }
        None
    }
}

/// Visits recursive items without restricting their joined relations.
pub(crate) fn recursive_items<V, E, F>(node: &V, mut judge: F) -> Result<(), E>
where
    V: Walk + ?Sized,
    F: FnMut(&Cte, &RecursiveItem<'_>) -> Result<(), E>,
{
    scoped_recursive_items(node, |item, recursive, _, _| judge(item, recursive))
}

/// Calls `judge` with every item of a `WITH RECURSIVE` clause in `node` that
/// [`RecursiveItem::split`] splits, with the `WITH` items its recursive term
/// sees, those written around the term and in the item body, then the clause
/// holding the item and the clauses around it, and with the outermost query
/// of `node` holding the item.
///
/// # Errors
///
/// Returns the first error `judge` returns.
pub(crate) fn scoped_recursive_items<V, E, F>(node: &V, mut judge: F) -> Result<(), E>
where
    V: Walk + ?Sized,
    F: FnMut(&Cte, &RecursiveItem<'_>, Option<&Items<'_, '_>>, &Query) -> Result<(), E>,
{
    below(node, None, None, None, &mut judge)
}

/// The judge [`scoped_recursive_items`] calls.
type ItemJudge<'j, E> =
    dyn FnMut(&Cte, &RecursiveItem<'_>, Option<&Items<'_, '_>>, &Query) -> Result<(), E> + 'j;

/// Calls [`scoped_query`] with `scope` on every query of `node` that no
/// other query of `node` holds, other than `owner` and the bodies of its
/// `WITH` items, each under `root`, or as its own root when `None`.
fn below<V: Walk + ?Sized, E>(
    node: &V,
    owner: Option<&Query>,
    scope: Option<&Items<'_, '_>>,
    root: Option<&Query>,
    judge: &mut ItemJudge<'_, E>,
) -> Result<(), E> {
    let mut outermost = Outermost {
        owner,
        root,
        depth: 0,
        scope,
        judge,
    };
    match walk(node, &mut outermost) {
        ControlFlow::Break(error) => Err(error),
        ControlFlow::Continue(()) => Ok(()),
    }
}

/// Judges the recursive items of `query` and of every query below it, with
/// `outer` the items in reach around `query` and `root` the outermost query
/// holding it.
fn scoped_query<E>(
    query: &Query,
    outer: Option<&Items<'_, '_>>,
    root: &Query,
    judge: &mut ItemJudge<'_, E>,
) -> Result<(), E> {
    let Some(clause) = &query.with else {
        return below(query, Some(query), outer, Some(root), judge);
    };
    let body = |position| Items {
        clause,
        visible: if clause.recursive {
            clause.cte_tables.len()
        } else {
            position
        },
        outer,
    };
    if clause.recursive {
        for (position, item) in clause.cte_tables.iter().enumerate() {
            let Some(recursive) = RecursiveItem::split(item) else {
                continue;
            };
            let body = body(position);
            let inner = item
                .query
                .with
                .as_ref()
                .map(|inner| Items::all(inner, Some(&body)));
            term_scope(
                recursive.written,
                Some(inner.as_ref().unwrap_or(&body)),
                &mut |scope| judge(item, &recursive, scope, root),
            )?;
        }
    }
    for (position, item) in clause.cte_tables.iter().enumerate() {
        scoped_query(&item.query, Some(&body(position)), root, judge)?;
    }
    below(
        query,
        Some(query),
        Some(&Items::all(clause, outer)),
        Some(root),
        judge,
    )
}

/// Calls `judge` with `scope` under the `WITH` clauses written around the
/// recursive term in `written`, innermost first.
fn term_scope<R>(
    written: &SetExpr,
    scope: Option<&Items<'_, '_>>,
    judge: &mut dyn FnMut(Option<&Items<'_, '_>>) -> R,
) -> R {
    match written {
        SetExpr::Query(query) => match &query.with {
            Some(clause) => term_scope(&query.body, Some(&Items::all(clause, scope)), judge),
            None => term_scope(&query.body, scope, judge),
        },
        _ => judge(scope),
    }
}

/// The visitor behind [`below`].
struct Outermost<'o, 's, 'q, 'j, E> {
    owner: Option<&'o Query>,
    /// The outermost query holding `owner`, `None` when `owner` is.
    root: Option<&'o Query>,
    /// How many queries other than `owner` hold the visited node.
    depth: usize,
    scope: Option<&'s Items<'s, 'q>>,
    judge: &'o mut ItemJudge<'j, E>,
}

impl<E> Visitor for Outermost<'_, '_, '_, '_, E> {
    type Break = E;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<E> {
        let Some(owner) = self.owner else {
            return self.enter(query, false);
        };
        if ptr::eq(owner, query) {
            return ControlFlow::Continue(());
        }
        let item_body = owner.with.as_ref().is_some_and(|clause| {
            clause
                .cte_tables
                .iter()
                .any(|item| ptr::eq(item.query.as_ref(), query))
        });
        self.enter(query, item_body)
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<E> {
        if !self.owner.is_some_and(|owner| ptr::eq(owner, query)) {
            self.depth -= 1;
        }
        ControlFlow::Continue(())
    }
}

impl<E> Outermost<'_, '_, '_, '_, E> {
    /// Judges `query` when no other query holds it, unless it is the body of
    /// an item of `owner`, which [`scoped_query`] judges under its own scope.
    fn enter(&mut self, query: &Query, item_body: bool) -> ControlFlow<E> {
        if self.depth == 0
            && !item_body
            && let Err(error) =
                scoped_query(query, self.scope, self.root.unwrap_or(query), self.judge)
        {
            return ControlFlow::Break(error);
        }
        self.depth += 1;
        ControlFlow::Continue(())
    }
}

/// Stops at the first working table column read outside a subquery that
/// `accept` holds for.
struct WorkingReads<'r, 'q> {
    item: &'r RecursiveItem<'q>,
    accept: &'r dyn Fn(&Ident) -> bool,
    depth: usize,
}

impl Visitor for WorkingReads<'_, '_> {
    type Break = ();

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        if self.depth == 0
            && self
                .item
                .working_column(expression)
                .is_some_and(self.accept)
        {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

/// The `SELECT` a set expression is, through parentheses.
fn single_select(body: &SetExpr) -> Option<&Select> {
    match body {
        SetExpr::Select(select) => Some(select),
        SetExpr::Query(query) => single_select(&query.body),
        _ => None,
    }
}

/// The test that the expressions of `group`, each paired with a column of
/// the item `working` reads, match those columns of one row of the item.
fn membership_test(group: Vec<(usize, &Ident, &Expr)>, working: &TableFactor) -> Expr {
    let (columns, mut tested): (Vec<SelectItem>, Vec<Expr>) = group
        .into_iter()
        .map(|(_, column, other)| {
            (
                SelectItem::UnnamedExpr(Expr::Identifier(column.clone())),
                other.clone(),
            )
        })
        .unzip();
    let tested = if tested.len() == 1 {
        tested.remove(0)
    } else {
        Expr::Tuple(tested)
    };
    let read = rows_query(
        columns,
        vec![TableWithJoins {
            relation: working.clone(),
            joins: Vec::new(),
        }],
        None,
    );
    Expr::In {
        expr: Box::new(tested),
        target: InTarget::Subquery(Box::new(read)),
        negated: false,
        global: false,
    }
}

/// Whether `body` is a parenthesized query writing its own `WITH`, around
/// a `SELECT` or another such query.
fn writes_with(body: &SetExpr) -> bool {
    matches!(body, SetExpr::Query(query) if query.with.is_some() || writes_with(&query.body))
}

/// The `SELECT` that names the columns of a set expression.
fn leftmost_select(body: &SetExpr) -> Option<&Select> {
    match body {
        SetExpr::Select(select) => Some(select),
        SetExpr::Query(query) => leftmost_select(&query.body),
        SetExpr::SetOperation { left, .. } => leftmost_select(left),
        _ => None,
    }
}

/// The expression a `SELECT` output computes, or `None` for a wildcard or a
/// multi-name alias, whose width the query alone does not tell.
pub(crate) fn output_expression(output: &SelectItem) -> Option<&Expr> {
    match output {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias {
            expr: expression, ..
        } => Some(expression),
        SelectItem::ExprWithAliases { .. }
        | SelectItem::QualifiedWildcard(..)
        | SelectItem::Wildcard(_) => None,
    }
}

/// The name PostgreSQL gives a `SELECT` output, or `None` for one it leaves
/// unnamed.
pub(crate) fn output_name(output: &SelectItem) -> Option<&Ident> {
    match output {
        SelectItem::ExprWithAlias { alias, .. } => Some(alias),
        SelectItem::UnnamedExpr(Expr::Identifier(name)) => Some(name),
        SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => parts.last(),
        _ => None,
    }
}

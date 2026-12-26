//! The rows a relation of a `FROM` list yields, read through `WITH` items,
//! derived tables and views down to the stored tables they read, with the
//! keys that keep those rows apart and the stored columns an index lookup on
//! each output reaches when PostgreSQL pulls the relation up into the query
//! reading it.

use crate::rules::truth_support::Truths;
use sqlparser_expr_eval::syntax::unnest;
use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{HashMap, hash_map::Entry},
    fmt::{self, Display, Formatter},
    iter,
    ops::ControlFlow,
    ptr,
};

use sql_traits::{
    errors::LookupError,
    structs::{ExpressionContext, IdentifierCase, OperandType},
    traits::{ColumnLike, DatabaseLike, FunctionLike, Relation, TableLike, ViewLike},
    utils::{identifier_resolution::identifiers_match, walk::walk},
};
use sqlparser::ast::{
    Cte, CteAsMaterialized, Distinct, Expr, GroupByExpr, Ident, Query, Select, SelectItem,
    SelectItemQualifiedWildcardKind, SetExpr, SetOperator, SetQuantifier, TableAliasColumnDef,
    TableFactor, Value, ValueWithSpan, Visitor,
};

use crate::rules::{
    cte_support::{
        ItemUse, Items, item_uses, output_expression, output_name, same_name, stored_relation,
    },
    key_support::equality_keys,
    typed_site_support::LazyContext,
    volatility_support::runs_volatile,
};

/// A stored column an index lookup on an output reaches.
pub(crate) enum Leaf<'q, DB: DatabaseLike> {
    /// A column of a stored table.
    Column(&'q DB::Table, &'q DB::Column),
    /// An output column of a materialized view, by its name and whether the
    /// name is quoted.
    Snapshot(&'q DB::MaterializedView, &'q str, bool),
}

impl<DB: DatabaseLike> Clone for Leaf<'_, DB> {
    fn clone(&self) -> Self {
        match self {
            Self::Column(table, column) => Self::Column(*table, *column),
            Self::Snapshot(view, name, quoted) => Self::Snapshot(*view, name, *quoted),
        }
    }
}

/// Why PostgreSQL evaluates a relation whole in the query reading it instead
/// of pulling it up, after `is_simple_subquery` and `is_simple_union_all` in
/// `prepjointree.c` and the `WITH` inlining of `subselect.c`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Fence {
    /// A `WITH` item written `MATERIALIZED`.
    Materialized,
    /// A `WITH` item without either option that the statement reads more
    /// than once.
    ReadAgain,
    /// A `WITH` item whose body reads it.
    Recursive,
    /// A `WITH` item calling a volatile function, or a select list calling
    /// one.
    Volatile,
    /// `DISTINCT` or `DISTINCT ON`.
    Distinct,
    /// `GROUP BY` or `HAVING`.
    Grouped,
    /// A window call.
    Windowed,
    /// A set-returning call in the select list.
    SetReturning,
    /// `ORDER BY`.
    Ordered,
    /// `LIMIT`, `OFFSET` or `FETCH`.
    Limited,
    /// A locking clause such as `FOR UPDATE`.
    Locked,
    /// A `WITH` of the relation's own.
    OwnWith,
    /// A `security_barrier` view.
    SecurityBarrier,
    /// A set operation other than `UNION ALL`, by its keyword.
    Combined(&'static str),
    /// `UNION ALL` arms whose outputs at one position differ in type.
    ArmTypes,
}

impl Display for Fence {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Materialized => formatter.write_str("it is `MATERIALIZED`"),
            Self::ReadAgain => formatter.write_str("the statement reads it more than once"),
            Self::Recursive => formatter.write_str("it is recursive"),
            Self::Volatile => formatter.write_str("it calls a volatile function"),
            Self::Distinct => formatter.write_str("it is `DISTINCT`"),
            Self::Grouped => formatter.write_str("it groups its rows"),
            Self::Windowed => formatter.write_str("it calls a window function"),
            Self::SetReturning => {
                formatter.write_str("it calls a set-returning function in its select list")
            }
            Self::Ordered => formatter.write_str("it has `ORDER BY`"),
            Self::Limited => formatter.write_str("it has `LIMIT`, `OFFSET` or `FETCH`"),
            Self::Locked => formatter.write_str("it locks its rows"),
            Self::OwnWith => formatter.write_str("it has a `WITH` of its own"),
            Self::SecurityBarrier => formatter.write_str("it is a `security_barrier` view"),
            Self::Combined(keyword) => write!(formatter, "it combines its arms with `{keyword}`"),
            Self::ArmTypes => formatter.write_str("its `UNION ALL` arms differ in column type"),
        }
    }
}

/// One output column of a relation.
pub(crate) struct Output<'q, DB: DatabaseLike> {
    /// The output's name and whether it is quoted, `None` for an output a
    /// query leaves unnamed.
    pub(crate) name: Option<(&'q str, bool)>,
    /// The stored table and column the output holds as a bare column.
    pub(crate) stored: Option<(&'q DB::Table, &'q DB::Column)>,
    /// The stored columns an index lookup on the output reaches, one per
    /// `UNION ALL` arm, none for an output some arm computes.
    pub(crate) leaves: Vec<Leaf<'q, DB>>,
    /// Why PostgreSQL evaluates whole a relation between the output and its
    /// leaves, `None` when it pulls each of them up.
    pub(crate) fence: Option<Fence>,
}

impl<DB: DatabaseLike> Clone for Output<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            name: self.name,
            stored: self.stored,
            leaves: self.leaves.clone(),
            fence: self.fence,
        }
    }
}

impl<DB: DatabaseLike> Output<'_, DB> {
    /// The output as a relation that `fence` keeps whole hands it on.
    fn behind(&self, fence: Option<Fence>) -> Self {
        Self {
            fence: fence.or(self.fence),
            ..self.clone()
        }
    }
}

/// The rows a relation yields.
pub(crate) struct Rows<'q, DB: DatabaseLike> {
    /// The output columns by position.
    pub(crate) outputs: Vec<Output<'q, DB>>,
    /// The sets of output positions that no two rows share values on, none
    /// of them empty.
    pub(crate) keys: Vec<Vec<usize>>,
    /// The stored table the relation names directly, `None` for a relation
    /// computing its rows.
    pub(crate) table: Option<&'q DB::Table>,
    /// The materialized view the relation names directly.
    pub(crate) snapshot: Option<&'q DB::MaterializedView>,
    /// Why PostgreSQL evaluates the relation whole in the query reading it,
    /// `None` when it pulls the relation up.
    pub(crate) fence: Option<Fence>,
}

impl<'q, DB: DatabaseLike> Rows<'q, DB> {
    /// The position of the output `column` names.
    pub(crate) fn position(&self, column: &Ident) -> Option<usize> {
        self.outputs.iter().position(|output| {
            output.name.is_some_and(|(name, quoted)| {
                identifiers_match(name, quoted, &column.value, column.quote_style.is_some())
            })
        })
    }

    /// The rows with their leading outputs renamed by `columns`.
    fn renamed(mut self, columns: &'q [TableAliasColumnDef]) -> Self {
        for (output, column) in self.outputs.iter_mut().zip(columns) {
            output.name = Some((&column.name.value, column.name.quote_style.is_some()));
        }
        self
    }

    /// The rows of the materialized view `view`, which stores them, so that
    /// an index lookup on an output reaches the view's own column.
    fn stored_in(mut self, view: &'q DB::MaterializedView) -> Self {
        for output in &mut self.outputs {
            output.leaves = output
                .name
                .map(|(name, quoted)| Leaf::Snapshot(view, name, quoted))
                .into_iter()
                .collect();
            output.fence = None;
        }
        self.snapshot = Some(view);
        self.fence = None;
        self
    }
}

/// A body whose reading is under way, so that reading it again inside
/// itself stops.
struct UnderWay<'u> {
    body: *const Query,
    outer: Option<&'u UnderWay<'u>>,
}

/// Where a relation is read.
#[derive(Clone, Copy)]
pub(crate) struct Place<'p, 'q> {
    /// The `WITH` items in reach.
    items: Option<&'p Items<'p, 'q>>,
    /// The search path resolving stored relations, `None` for the
    /// database's.
    path: Option<&'q [(Cow<'q, str>, bool)]>,
    /// The outermost query holding the relation, which counts the reads of
    /// its `WITH` items and types its expressions.
    root: &'q Query,
    under_way: Option<&'p UnderWay<'p>>,
}

impl<'p, 'q> Place<'p, 'q> {
    /// Where a query of `root` seeing `items` and resolving stored
    /// relations on `path` reads.
    pub(crate) fn new(
        items: Option<&'p Items<'p, 'q>>,
        path: Option<&'q [(Cow<'q, str>, bool)]>,
        root: &'q Query,
    ) -> Self {
        Self {
            items,
            path,
            root,
            under_way: None,
        }
    }
}

/// Reads the rows relations yield against a database.
pub(crate) struct Reader<'q, 'b, 'n, 'db, DB: DatabaseLike> {
    database: &'q DB,
    truths: Truths<'q, DB>,
    /// The outermost query the relations are read in, with the context of
    /// the node holding it.
    written: (&'q Query, &'q LazyContext<'b, 'n, 'db, DB>),
    /// How each outermost query read so far reads its `WITH` items, by the
    /// query's address.
    uses: RefCell<HashMap<*const Query, HashMap<*const Query, ItemUse>>>,
    /// The context reading the definition of each view read so far, by the
    /// definition's address.
    contexts: RefCell<HashMap<*const Query, ExpressionContext<'q, 'q, DB>>>,
}

/// A relation of a `FROM` list: the name a query reads it by, `None` for an
/// unaliased derived table or a call, and its rows, `None` when they cannot
/// be read.
type Source<'q, DB> = (Option<&'q Ident>, Option<Rows<'q, DB>>);

impl<'q, 'b, 'n, 'db, DB: DatabaseLike> Reader<'q, 'b, 'n, 'db, DB> {
    /// Reads the relations of `root`, an outermost query of the node
    /// `context` types, so that a name reaching outside `root`, such as a
    /// parameter of the function running it, has its type.
    pub(crate) fn new(
        truths: Truths<'q, DB>,
        root: &'q Query,
        context: &'q LazyContext<'b, 'n, 'db, DB>,
    ) -> Self {
        let database = truths.database();
        Self {
            database,
            truths,
            written: (root, context),
            uses: RefCell::new(HashMap::new()),
            contexts: RefCell::new(HashMap::new()),
        }
    }

    /// The rows `factor` yields read at `place`, or `None` when they cannot
    /// be read: a function, an unknown relation, a data-modifying item, or a
    /// body read again inside its own reading.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot resolve a relation, its
    /// columns, keys or a called function.
    pub(crate) fn factor(
        &self,
        factor: &'q TableFactor,
        place: Place<'_, 'q>,
    ) -> Result<Option<Rows<'q, DB>>, LookupError> {
        let (rows, alias) = match factor {
            TableFactor::Table {
                name,
                alias,
                args: None,
                ..
            } => {
                let rows = match place.items.and_then(|items| items.read_by(name)) {
                    Some((item, body)) => {
                        let read = Place {
                            items: Some(&body),
                            ..place
                        };
                        let rows = self.query(&item.query, read)?;
                        let fence = self.item_fence(item, place.root)?;
                        rows.map(|rows| Rows {
                            fence: fence.or(rows.fence),
                            ..rows.renamed(&item.alias.columns)
                        })
                    }
                    None => match stored_relation(self.database, name, place.path)? {
                        Some(Relation::Table(table)) => Some(self.table(table)?),
                        Some(Relation::View(view)) => self.view(view, place)?,
                        Some(Relation::MaterializedView(view)) => {
                            self.view(view, place)?.map(|rows| rows.stored_in(view))
                        }
                        _ => None,
                    },
                };
                (rows, alias.as_ref())
            }
            TableFactor::Derived {
                subquery, alias, ..
            } => (self.query(subquery, place)?, alias.as_ref()),
            _ => (None, None),
        };
        Ok(rows.map(|rows| match alias {
            Some(alias) => rows.renamed(&alias.columns),
            None => rows,
        }))
    }

    /// The rows of the stored `table`, keyed by its equality keys.
    fn table(&self, table: &'q DB::Table) -> Result<Rows<'q, DB>, LookupError> {
        let columns: Vec<&DB::Column> = table.columns(self.database)?.collect();
        let keys = equality_keys(self.truths, table)?
            .into_iter()
            .filter_map(|key| {
                key.iter()
                    .map(|column| columns.iter().position(|stored| *stored == *column))
                    .collect::<Option<Vec<_>>>()
            })
            .collect();
        Ok(Rows {
            outputs: columns
                .into_iter()
                .map(|column| Output {
                    name: Some((column.column_name(), column.column_name_is_quoted())),
                    stored: Some((table, column)),
                    leaves: vec![Leaf::Column(table, column)],
                    fence: None,
                })
                .collect(),
            keys,
            table: Some(table),
            snapshot: None,
            fence: None,
        })
    }

    /// The rows of `view`'s body, resolved on the database's search path
    /// with no `WITH` item in reach, named by its column list.
    fn view<V: ViewLike<DB = DB>>(
        &self,
        view: &'q V,
        place: Place<'_, 'q>,
    ) -> Result<Option<Rows<'q, DB>>, LookupError> {
        let read = Place {
            items: None,
            path: None,
            root: view.definition(),
            ..place
        };
        let rows = self.query(view.definition(), read)?;
        Ok(rows.map(|mut rows| {
            for (output, (name, quoted)) in
                rows.outputs.iter_mut().zip(view.declared_column_names())
            {
                output.name = Some((name, *quoted));
            }
            if view.is_security_barrier() {
                rows.fence = Some(Fence::SecurityBarrier);
            }
            rows
        }))
    }

    /// Why PostgreSQL does not fold `item`, a `WITH` item of `root`, into
    /// the query reading it, which it does for a non-recursive item without
    /// a volatile call written `NOT MATERIALIZED` or read once.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors reading an expression of `item`.
    fn item_fence(&self, item: &Cte, root: &'q Query) -> Result<Option<Fence>, LookupError> {
        let used = self
            .uses
            .borrow_mut()
            .entry(ptr::from_ref(root))
            .or_insert_with(|| item_uses(root))
            .get(&ptr::from_ref(item.query.as_ref()))
            .copied()
            .unwrap_or_default();
        Ok(if used.recursive {
            Some(Fence::Recursive)
        } else if item.materialized == Some(CteAsMaterialized::Materialized) {
            Some(Fence::Materialized)
        } else if item.materialized.is_none() && used.reads > 1 {
            Some(Fence::ReadAgain)
        } else {
            self.with_context(root, |context| runs_volatile(context, item.query.as_ref()))?
                .then_some(Fence::Volatile)
        })
    }

    /// What `read` answers with the context reading `root`, the outermost
    /// query the reader was made for or the definition of a view, whose
    /// context is made once.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving the relations of `root`, and those
    /// `read` returns.
    fn with_context<T>(
        &self,
        root: &'q Query,
        read: impl FnOnce(&ExpressionContext<'_, '_, DB>) -> Result<T, LookupError>,
    ) -> Result<T, LookupError> {
        let (written, context) = self.written;
        if ptr::eq(root, written) {
            return read(context.get()?);
        }
        let mut contexts = self.contexts.borrow_mut();
        let context = match contexts.entry(ptr::from_ref(root)) {
            Entry::Occupied(cached) => cached.into_mut(),
            Entry::Vacant(missing) => missing.insert(ExpressionContext::new(
                root,
                self.database,
                IdentifierCase::Folded,
            )?),
        };
        read(context)
    }

    /// The rows `query` yields read at `place`. Its `ORDER BY`, `LIMIT`,
    /// `OFFSET` and `FETCH` only drop rows, which keeps every key, and with
    /// a locking clause or a `WITH` of its own they keep PostgreSQL from
    /// pulling it up.
    fn query(
        &self,
        query: &'q Query,
        place: Place<'_, 'q>,
    ) -> Result<Option<Rows<'q, DB>>, LookupError> {
        if iter::successors(place.under_way, |body| body.outer)
            .any(|body| ptr::eq(body.body, query))
        {
            return Ok(None);
        }
        let under_way = UnderWay {
            body: query,
            outer: place.under_way,
        };
        let items = query
            .with
            .as_ref()
            .map(|clause| Items::all(clause, place.items));
        let rows = self.body(
            &query.body,
            Place {
                items: items.as_ref().or(place.items),
                under_way: Some(&under_way),
                ..place
            },
        )?;
        let fence = if query.with.is_some() {
            Some(Fence::OwnWith)
        } else if query.order_by.is_some() {
            Some(Fence::Ordered)
        } else if query.limit_clause.is_some() || query.fetch.is_some() {
            Some(Fence::Limited)
        } else if query.locks.is_empty() {
            None
        } else {
            Some(Fence::Locked)
        };
        Ok(rows.map(|rows| Rows {
            fence: fence.or(rows.fence),
            ..rows
        }))
    }

    /// The rows a set expression yields, `None` for a data-modifying one. A
    /// set operation names its outputs after its left input. Without `ALL`
    /// it eliminates duplicate rows, `EXCEPT ALL` keeps rows of its left
    /// input and `INTERSECT ALL` rows of both, and `UNION ALL` keeps every
    /// row of each input.
    fn body(
        &self,
        body: &'q SetExpr,
        place: Place<'_, 'q>,
    ) -> Result<Option<Rows<'q, DB>>, LookupError> {
        Ok(match body {
            SetExpr::Select(select) => self.select(select, place)?,
            SetExpr::Query(query) => self.query(query, place)?,
            SetExpr::SetOperation {
                op,
                set_quantifier,
                left,
                right,
            } => {
                let fence = match (op, set_quantifier) {
                    (SetOperator::Union, SetQuantifier::All) => self
                        .arms_differ(left, right, place.root)?
                        .then_some(Fence::ArmTypes),
                    (SetOperator::Union, _) => Some(Fence::Combined("UNION")),
                    (SetOperator::Intersect, _) => Some(Fence::Combined("INTERSECT")),
                    (SetOperator::Except | SetOperator::Minus, _) => {
                        Some(Fence::Combined("EXCEPT"))
                    }
                };
                let right = self.body(right, place)?;
                self.body(left, place)?.map(|left| {
                    let outputs = left
                        .outputs
                        .iter()
                        .enumerate()
                        .map(|(position, output)| {
                            let arm = right.as_ref().and_then(|right| right.outputs.get(position));
                            Output {
                                leaves: match arm {
                                    Some(arm)
                                        if !output.leaves.is_empty() && !arm.leaves.is_empty() =>
                                    {
                                        output.leaves.iter().chain(&arm.leaves).cloned().collect()
                                    }
                                    _ => Vec::new(),
                                },
                                fence: output.fence.or(arm.and_then(|arm| arm.fence)),
                                ..output.clone()
                            }
                        })
                        .collect();
                    let fence = fence
                        .or(left.fence)
                        .or(right.as_ref().and_then(|right| right.fence));
                    let keys = match (op, set_quantifier) {
                        (_, SetQuantifier::None | SetQuantifier::Distinct) => {
                            vec![(0..left.outputs.len()).collect()]
                        }
                        (SetOperator::Except, SetQuantifier::All) => left.keys,
                        (SetOperator::Intersect, SetQuantifier::All) => left
                            .keys
                            .into_iter()
                            .chain(right.into_iter().flat_map(|right| right.keys))
                            .collect(),
                        _ => Vec::new(),
                    };
                    Rows {
                        outputs,
                        keys,
                        table: None,
                        snapshot: None,
                        fence,
                    }
                })
            }
            SetExpr::Values(values) => {
                let width = values.rows.first().map_or(0, |row| row.content.len());
                Some(Rows {
                    outputs: iter::repeat_n(
                        Output {
                            name: None,
                            stored: None,
                            leaves: Vec::new(),
                            fence: None,
                        },
                        width,
                    )
                    .collect(),
                    keys: Vec::new(),
                    table: None,
                    snapshot: None,
                    fence: None,
                })
            }
            _ => None,
        })
    }

    /// Whether the `UNION ALL` arms of `left` and `right` written without a
    /// wildcard give one output two different types sql-traits knows, which
    /// keeps PostgreSQL from pulling the union up. An untyped literal takes
    /// the type of the other arms, and an output of unknown type matches any.
    fn arms_differ(
        &self,
        left: &'q SetExpr,
        right: &'q SetExpr,
        root: &'q Query,
    ) -> Result<bool, LookupError> {
        let mut arms = Vec::new();
        union_all_arms(left, &mut arms);
        union_all_arms(right, &mut arms);
        self.with_context(root, |context| {
            let width = arms.iter().map(Vec::len).max().unwrap_or_default();
            Ok((0..width).any(|column| {
                let mut known =
                    arms.iter()
                        .filter_map(|arm| match context.type_of(arm.get(column)?).ok()? {
                            OperandType::Known { type_name, .. } => Some(type_name),
                            _ => None,
                        });
                known
                    .next()
                    .is_some_and(|first| known.any(|other| other != first))
            }))
        })
    }

    /// The rows `select` yields, `None` when a wildcard spans a relation
    /// whose rows cannot be read. A `SELECT` over one relation keeps that
    /// relation's keys it projects as bare columns, unless a set-returning
    /// call in its select list or grouping sets repeat its rows. Several
    /// relations combine rows, so they leave no key. `DISTINCT`, `DISTINCT
    /// ON` and a plain `GROUP BY` key the outputs they make unique.
    fn select(
        &self,
        select: &'q Select,
        place: Place<'_, 'q>,
    ) -> Result<Option<Rows<'q, DB>>, LookupError> {
        let mut sources: Vec<Source<'q, DB>> = Vec::new();
        for from in &select.from {
            for factor in
                iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
            {
                sources.push((exposed(factor), self.factor(factor, place)?));
            }
        }
        let mut outputs = Vec::new();
        let mut held = Vec::new();
        for item in &select.projection {
            let spread: Vec<(usize, Option<&Rows<'q, DB>>)> = match item {
                SelectItem::UnnamedExpr(expression)
                | SelectItem::ExprWithAlias {
                    expr: expression, ..
                } => {
                    let bare = bare_column(&sources, expression);
                    let name = output_name(item)
                        .map(|name| (name.value.as_str(), name.quote_style.is_some()));
                    let source = bare.and_then(|(source, position)| {
                        let rows = sources[source].1.as_ref()?;
                        Some(rows.outputs[position].behind(rows.fence))
                    });
                    outputs.push(source.map_or_else(
                        || Output {
                            name,
                            stored: None,
                            leaves: Vec::new(),
                            fence: None,
                        },
                        |source| Output { name, ..source },
                    ));
                    held.push(bare);
                    continue;
                }
                SelectItem::Wildcard(_) => sources
                    .iter()
                    .enumerate()
                    .map(|(source, (_, rows))| (source, rows.as_ref()))
                    .collect(),
                SelectItem::QualifiedWildcard(
                    SelectItemQualifiedWildcardKind::ObjectName(name),
                    _,
                ) => {
                    let qualifier = name.0.last().and_then(|part| part.as_ident());
                    sources
                        .iter()
                        .enumerate()
                        .filter(|(_, (exposed, _))| {
                            exposed
                                .zip(qualifier)
                                .is_some_and(|(exposed, qualifier)| same_name(exposed, qualifier))
                        })
                        .map(|(source, (_, rows))| (source, rows.as_ref()))
                        .collect()
                }
                _ => vec![(0, None)],
            };
            for (source, rows) in spread {
                let Some(rows) = rows else {
                    return Ok(None);
                };
                outputs.extend(rows.outputs.iter().map(|output| output.behind(rows.fence)));
                held.extend((0..rows.outputs.len()).map(|position| Some((source, position))));
            }
        }
        let grouping_sets = !matches!(
            &select.group_by,
            GroupByExpr::Expressions(grouped, modifiers) if modifiers.is_empty() && !grouped.iter().any(|expression| matches!(expression, Expr::Rollup(_) | Expr::Cube(_) | Expr::GroupingSets(_)))
        );
        let calls = self.calls(&select.projection)?;
        let mut keys = Vec::new();
        if let [(_, Some(source))] = sources.as_slice()
            && !grouping_sets
            && !calls.set_returning
        {
            keys.extend(source.keys.iter().filter_map(|key| {
                key.iter()
                    .map(|position| held.iter().position(|bare| *bare == Some((0, *position))))
                    .collect::<Option<Vec<_>>>()
            }));
        }
        if let GroupByExpr::Expressions(grouped, _) = &select.group_by
            && !grouping_sets
        {
            keys.extend(unique_on(&sources, &held, grouped));
        }
        match &select.distinct {
            Some(Distinct::Distinct) => keys.push((0..outputs.len()).collect()),
            Some(Distinct::On(distinct)) => keys.extend(unique_on(&sources, &held, distinct)),
            Some(Distinct::All) | None => {}
        }
        let fence = self.select_fence(select, &calls, place.root)?;
        Ok(Some(Rows {
            outputs,
            keys,
            table: None,
            snapshot: None,
            fence,
        }))
    }

    /// Why PostgreSQL evaluates `select`, a query of `root` whose select list
    /// makes `calls`, whole instead of pulling it up. A volatile call outside
    /// its select list does not keep it from being pulled up.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors reading a select-list value.
    fn select_fence(
        &self,
        select: &Select,
        calls: &Calls,
        root: &'q Query,
    ) -> Result<Option<Fence>, LookupError> {
        let grouped = !matches!(
            &select.group_by,
            GroupByExpr::Expressions(grouped, modifiers) if grouped.is_empty() && modifiers.is_empty()
        );
        Ok(
            if matches!(select.distinct, Some(Distinct::Distinct | Distinct::On(_))) {
                Some(Fence::Distinct)
            } else if grouped || select.having.is_some() {
                Some(Fence::Grouped)
            } else if calls.window {
                Some(Fence::Windowed)
            } else if calls.set_returning {
                Some(Fence::SetReturning)
            } else if self.with_context(root, |context| {
                for item in &select.projection {
                    if runs_volatile(context, item)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            })? {
                Some(Fence::Volatile)
            } else {
                None
            },
        )
    }

    /// The kinds of the calls in `projection`, outside any subquery. A call
    /// is set-returning when every overload it reaches yields each row once
    /// per element of its result, and a window call when it has `OVER`.
    fn calls(&self, projection: &[SelectItem]) -> Result<Calls, LookupError> {
        /// The visitor behind [`Reader::calls`].
        struct CallKinds<'r, DB: DatabaseLike> {
            database: &'r DB,
            depth: usize,
            found: Calls,
        }

        impl<DB: DatabaseLike> Visitor for CallKinds<'_, DB> {
            type Break = LookupError;

            fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
                self.depth += 1;
                ControlFlow::Continue(())
            }

            fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
                self.depth -= 1;
                ControlFlow::Continue(())
            }

            fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
                let Expr::Function(call) = expression else {
                    return ControlFlow::Continue(());
                };
                if self.depth > 0 {
                    return ControlFlow::Continue(());
                }
                if call.over.is_some() {
                    self.found.window = true;
                    return ControlFlow::Continue(());
                }
                let mut reached = match self
                    .database
                    .functions_reached_by(call, IdentifierCase::Folded)
                {
                    Ok(reached) => reached,
                    Err(error) => return ControlFlow::Break(error),
                };
                if reached.next().is_some_and(|first| {
                    first.returns_set() && reached.all(FunctionLike::returns_set)
                }) {
                    self.found.set_returning = true;
                }
                ControlFlow::Continue(())
            }
        }

        let mut calls = CallKinds {
            database: self.database,
            depth: 0,
            found: Calls::default(),
        };
        for item in projection {
            if let ControlFlow::Break(error) = walk(item, &mut calls) {
                return Err(error);
            }
        }
        Ok(calls.found)
    }
}

/// The kinds of the calls a select list makes.
#[derive(Default)]
struct Calls {
    set_returning: bool,
    window: bool,
}

/// The outputs of each `UNION ALL` arm of `body` written without a
/// wildcard, by position.
fn union_all_arms<'q>(body: &'q SetExpr, arms: &mut Vec<Vec<&'q Expr>>) {
    match body {
        SetExpr::Select(select) => arms.extend(
            select
                .projection
                .iter()
                .map(output_expression)
                .collect::<Option<Vec<_>>>(),
        ),
        SetExpr::Query(query) => union_all_arms(&query.body, arms),
        SetExpr::SetOperation {
            op: SetOperator::Union,
            set_quantifier: SetQuantifier::All,
            left,
            right,
        } => {
            union_all_arms(left, arms);
            union_all_arms(right, arms);
        }
        _ => {}
    }
}

/// The name a query reads `factor` by, `None` for an unaliased derived
/// table or a call.
fn exposed(factor: &TableFactor) -> Option<&Ident> {
    match factor {
        TableFactor::Table {
            alias: Some(alias), ..
        }
        | TableFactor::Derived {
            alias: Some(alias), ..
        } => Some(&alias.name),
        TableFactor::Table { name, .. } => name.0.last()?.as_ident(),
        _ => None,
    }
}

/// The name a finding gives `factor`, read by `exposed`: the relation's name
/// as written, or the alias of a derived table.
pub(crate) fn written_name(factor: &TableFactor, exposed: &Ident) -> String {
    match factor {
        TableFactor::Table { name, .. } => name.to_string(),
        _ => exposed.to_string(),
    }
}

/// The relation and output position of the column `expression` reads as it
/// stands, `None` for any other expression or a column no readable
/// relation holds. PostgreSQL refuses an unqualified column two relations
/// hold, so the first readable relation holding it is the one.
fn bare_column<DB: DatabaseLike>(
    sources: &[Source<'_, DB>],
    expression: &Expr,
) -> Option<(usize, usize)> {
    let (qualifier, column) = match unnest(expression) {
        Expr::CompoundIdentifier(parts) => {
            let (column, qualifiers) = parts.split_last()?;
            (Some(qualifiers.last()?), column)
        }
        Expr::Identifier(column) => (None, column),
        _ => return None,
    };
    sources
        .iter()
        .enumerate()
        .filter(|(_, (exposed, _))| {
            qualifier.is_none_or(|qualifier| {
                exposed.is_some_and(|exposed| same_name(exposed, qualifier))
            })
        })
        .find_map(|(source, (_, rows))| Some((source, rows.as_ref()?.position(column)?)))
}

/// The output positions holding each of `expressions`, a set of rows no two
/// of which agree on all of them, when every one is an output: the same
/// column of the same relation, or its ordinal.
fn unique_on(
    sources: &[Source<'_, impl DatabaseLike>],
    held: &[Option<(usize, usize)>],
    expressions: &[Expr],
) -> Option<Vec<usize>> {
    if expressions.is_empty() {
        return None;
    }
    expressions
        .iter()
        .map(|expression| {
            if let Expr::Value(ValueWithSpan {
                value: Value::Number(ordinal, _),
                ..
            }) = expression
            {
                ordinal
                    .parse::<usize>()
                    .ok()
                    .and_then(|ordinal| ordinal.checked_sub(1))
                    .filter(|position| *position < held.len())
            } else {
                let bare = bare_column(sources, expression)?;
                held.iter().position(|holding| *holding == Some(bare))
            }
        })
        .collect()
}

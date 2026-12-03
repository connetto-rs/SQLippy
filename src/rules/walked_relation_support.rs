//! The rows a relation of a `FROM` list yields, read through `WITH` items,
//! derived tables and views down to the stored tables they read, with the
//! keys that keep those rows apart.

use std::{borrow::Cow, iter, ops::ControlFlow, ptr};

use sql_traits::{
    errors::LookupError,
    structs::IdentifierCase,
    traits::{ColumnLike, DatabaseLike, FunctionLike, Relation, TableLike, ViewLike},
    utils::{identifier_resolution::identifiers_match, walk::walk},
};
use sqlparser::ast::{
    Distinct, Expr, GroupByExpr, Ident, Query, Select, SelectItem, SelectItemQualifiedWildcardKind,
    SetExpr, SetOperator, SetQuantifier, TableAliasColumnDef, TableFactor, Value, ValueWithSpan,
    Visitor,
};

use crate::rules::{
    cte_support::{Items, output_name, same_name, stored_relation},
    key_support::equality_keys,
    policy_support::unnested,
};

/// One output column of a relation.
pub(crate) struct Output<'q, DB: DatabaseLike> {
    /// The output's name and whether it is quoted, `None` for an output a
    /// query leaves unnamed.
    pub(crate) name: Option<(&'q str, bool)>,
    /// The stored table and column the output holds as a bare column.
    pub(crate) stored: Option<(&'q DB::Table, &'q DB::Column)>,
}

impl<DB: DatabaseLike> Clone for Output<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            name: self.name,
            stored: self.stored,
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
    under_way: Option<&'p UnderWay<'p>>,
}

impl<'p, 'q> Place<'p, 'q> {
    /// Where a query seeing `items` and resolving stored relations on
    /// `path` reads.
    pub(crate) fn new(
        items: Option<&'p Items<'p, 'q>>,
        path: Option<&'q [(Cow<'q, str>, bool)]>,
    ) -> Self {
        Self {
            items,
            path,
            under_way: None,
        }
    }
}

/// Reads the rows relations yield against a database.
pub(crate) struct Reader<'q, DB: DatabaseLike> {
    database: &'q DB,
}

/// A relation of a `FROM` list: the name a query reads it by, `None` for an
/// unaliased derived table or a call, and its rows, `None` when they cannot
/// be read.
type Source<'q, DB> = (Option<&'q Ident>, Option<Rows<'q, DB>>);

impl<'q, DB: DatabaseLike> Reader<'q, DB> {
    pub(crate) fn new(database: &'q DB) -> Self {
        Self { database }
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
                        rows.map(|rows| rows.renamed(&item.alias.columns))
                    }
                    None => match stored_relation(self.database, name, place.path)? {
                        Some(Relation::Table(table)) => Some(self.table(table)?),
                        Some(Relation::View(view)) => self.view(view, place)?,
                        Some(Relation::MaterializedView(view)) => self.view(view, place)?,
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
        let keys = equality_keys(self.database, table)?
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
                })
                .collect(),
            keys,
            table: Some(table),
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
            ..place
        };
        let rows = self.query(view.definition(), read)?;
        Ok(rows.map(|mut rows| {
            for (output, (name, quoted)) in
                rows.outputs.iter_mut().zip(view.declared_column_names())
            {
                output.name = Some((name, *quoted));
            }
            rows
        }))
    }

    /// The rows `query` yields read at `place`. Its `ORDER BY`, `LIMIT`,
    /// `OFFSET` and `FETCH` only drop rows, which keeps every key.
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
        self.body(
            &query.body,
            Place {
                items: items.as_ref().or(place.items),
                path: place.path,
                under_way: Some(&under_way),
            },
        )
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
                let right = self.body(right, place)?;
                self.body(left, place)?.map(|left| {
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
                        outputs: left.outputs,
                        keys,
                        table: None,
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
                        },
                        width,
                    )
                    .collect(),
                    keys: Vec::new(),
                    table: None,
                })
            }
            _ => None,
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
                    outputs.push(Output {
                        name: output_name(item)
                            .map(|name| (name.value.as_str(), name.quote_style.is_some())),
                        stored: bare.and_then(|(source, position)| {
                            sources[source].1.as_ref()?.outputs[position].stored
                        }),
                    });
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
                outputs.extend(rows.outputs.iter().cloned());
                held.extend((0..rows.outputs.len()).map(|position| Some((source, position))));
            }
        }
        let grouping_sets = !matches!(
            &select.group_by,
            GroupByExpr::Expressions(grouped, modifiers) if modifiers.is_empty() && !grouped.iter().any(|expression| matches!(expression, Expr::Rollup(_) | Expr::Cube(_) | Expr::GroupingSets(_)))
        );
        let mut keys = Vec::new();
        if let [(_, Some(source))] = sources.as_slice()
            && !grouping_sets
            && !self.calls_set_function(&select.projection)?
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
        Ok(Some(Rows {
            outputs,
            keys,
            table: None,
        }))
    }

    /// Whether a call in `projection`, outside any subquery, reaches only
    /// set-returning functions, every overload yielding each row once per
    /// element of its result.
    fn calls_set_function(&self, projection: &[SelectItem]) -> Result<bool, LookupError> {
        /// The visitor behind [`Reader::calls_set_function`].
        struct SetCalls<'r, DB: DatabaseLike> {
            database: &'r DB,
            depth: usize,
        }

        impl<DB: DatabaseLike> Visitor for SetCalls<'_, DB> {
            type Break = Result<(), LookupError>;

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
                let mut reached = match self
                    .database
                    .functions_reached_by(call, IdentifierCase::Folded)
                {
                    Ok(reached) => reached,
                    Err(error) => return ControlFlow::Break(Err(error)),
                };
                if reached.next().is_some_and(|first| {
                    first.returns_set() && reached.all(FunctionLike::returns_set)
                }) {
                    ControlFlow::Break(Ok(()))
                } else {
                    ControlFlow::Continue(())
                }
            }
        }

        let mut calls = SetCalls {
            database: self.database,
            depth: 0,
        };
        for item in projection {
            if let ControlFlow::Break(found) = walk(item, &mut calls) {
                return found.map(|()| true);
            }
        }
        Ok(false)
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

/// The relation and output position of the column `expression` reads as it
/// stands, `None` for any other expression or a column no readable
/// relation holds. PostgreSQL refuses an unqualified column two relations
/// hold, so the first readable relation holding it is the one.
fn bare_column<DB: DatabaseLike>(
    sources: &[Source<'_, DB>],
    expression: &Expr,
) -> Option<(usize, usize)> {
    let (qualifier, column) = match unnested(expression) {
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

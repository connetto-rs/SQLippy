//! Membership tests in the rows of a set-returning call, written as `IN`
//! subqueries and `EXISTS` checks, and the standard form
//! `row IN (SELECT * FROM call)` they read as.

use sqlparser_expr_eval::syntax::unnest;
use std::{borrow::Cow, convert::Infallible, ops::ControlFlow, sync::LazyLock};

use sql_traits::{
    errors::LookupError,
    structs::{ColumnScope, IdentifierCase, QueryOutput, WrittenCall},
    traits::{DatabaseLike, FunctionLike},
    utils::walk::{walk, walk_mut},
};
use sqlparser::{
    ast::{
        Expr, Function, FunctionArgumentList, FunctionArguments, GroupByExpr, Ident,
        ObjectNamePart, Query, Select, SelectItem, SetExpr, Statement, TableFactor, Value, Visitor,
        VisitorMut, WildcardAdditionalOptions,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::{rules::ladder_support::called, traits::reporter::english_list};

static LISTING: LazyLock<Query> = LazyLock::new(|| {
    let statement = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT * FROM listed()")
        .ok()
        .and_then(|mut statements| statements.pop());
    let Some(Statement::Query(query)) = statement else {
        unreachable!("the listing parses as one query")
    };
    *query
});

/// A set-returning call read as the only `FROM` item of a subquery, with the
/// columns it returns.
pub(crate) struct SetCall<'query> {
    /// The item, written as the standard form writes it.
    factor: Cow<'query, TableFactor>,
    /// The name of each returned column and whether it is quoted, in the
    /// order the call returns them.
    columns: Vec<(String, bool)>,
}

impl<'query> SetCall<'query> {
    /// The set-returning call `factor` as a `FROM` item, or `None` for
    /// another item, a call `WITH ORDINALITY`, or a call that reaches no
    /// single set-returning function whose columns are known.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving the call raised.
    pub(crate) fn of_factor<DB: DatabaseLike>(
        database: &DB,
        factor: &'query TableFactor,
    ) -> Result<Option<Self>, LookupError> {
        Self::resolved(database, Cow::Borrowed(factor))
    }

    /// The set-returning call `call` as a select-list value, read as the
    /// `FROM` item the standard form writes, or `None` for a call that
    /// writes more than its name and arguments or that reaches no single
    /// set-returning function whose columns are known.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving the call raised.
    pub(crate) fn of_value<DB: DatabaseLike>(
        database: &DB,
        call: &Function,
    ) -> Result<Option<Self>, LookupError> {
        let FunctionArguments::List(FunctionArgumentList {
            duplicate_treatment: None,
            args,
            clauses,
        }) = &call.args
        else {
            return Ok(None);
        };
        if !clauses.is_empty()
            || call.over.is_some()
            || call.filter.is_some()
            || call.null_treatment.is_some()
            || !call.within_group.is_empty()
            || !matches!(call.parameters, FunctionArguments::None)
        {
            return Ok(None);
        }
        Self::resolved(
            database,
            Cow::Owned(TableFactor::Function {
                lateral: false,
                name: call.name.clone(),
                args: args.clone(),
                with_ordinality: false,
                alias: None,
            }),
        )
    }

    /// The call `factor` with the columns `SELECT * FROM factor` lists.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving the call or its columns raised.
    fn resolved<DB: DatabaseLike>(
        database: &DB,
        factor: Cow<'query, TableFactor>,
    ) -> Result<Option<Self>, LookupError> {
        if matches!(
            factor.as_ref(),
            TableFactor::Table {
                with_ordinality: true,
                ..
            } | TableFactor::Function {
                with_ordinality: true,
                ..
            }
        ) {
            return Ok(None);
        }
        let Some(call) = WrittenCall::relation(&factor) else {
            return Ok(None);
        };
        if !called(database, call)?.is_some_and(FunctionLike::returns_set) {
            return Ok(None);
        }
        let mut listing = LISTING.clone();
        if let SetExpr::Select(select) = listing.body.as_mut()
            && let Some(from) = select.from.first_mut()
        {
            from.relation = factor.as_ref().clone();
        }
        let scope = ColumnScope::from_query(&listing, database, IdentifierCase::Folded)?;
        let columns = scope.scope_for_query(&listing).and_then(|root| {
            root.outputs()
                .map(|output| match output {
                    QueryOutput::Column {
                        name: Some((name, quoted)),
                        ..
                    } => Some((name.to_owned(), quoted)),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
        });
        Ok(columns.map(|columns| Self { factor, columns }))
    }

    /// The number of columns the call returns.
    pub(crate) fn width(&self) -> usize {
        self.columns.len()
    }

    /// The name a reference qualifies the call's columns by.
    fn exposed(&self) -> Option<&Ident> {
        match self.factor.as_ref() {
            TableFactor::Table {
                alias: Some(alias), ..
            }
            | TableFactor::Function {
                alias: Some(alias), ..
            } => Some(&alias.name),
            TableFactor::Table { name, .. } | TableFactor::Function { name, .. } => {
                name.0.last().and_then(ObjectNamePart::as_ident)
            }
            _ => None,
        }
    }

    /// Whether `ident` names the call's row.
    fn is_exposed(&self, ident: &Ident) -> bool {
        self.exposed()
            .is_some_and(|exposed| same(ident, &exposed.value, exposed.quote_style.is_some()))
    }

    /// The position among the returned columns of the column `expression`
    /// references, read inside the subquery.
    pub(crate) fn column(&self, expression: &Expr) -> Option<usize> {
        let name = match unnest(expression) {
            Expr::Identifier(name) => name,
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [qualifier, name] if self.is_exposed(qualifier) => name,
                _ => return None,
            },
            _ => return None,
        };
        self.columns
            .iter()
            .position(|(column, quoted)| same(name, column, *quoted))
    }

    /// Whether `expression` is a value the subquery reads from outside the
    /// call, a reference to a column of an enclosing query or a non-`NULL`
    /// literal, under casts and parentheses.
    pub(crate) fn reads_outside(&self, expression: &Expr) -> bool {
        match unnest(expression) {
            Expr::Cast { expr, .. } => self.reads_outside(expr),
            Expr::Value(literal) => !matches!(literal.value, Value::Null),
            Expr::Identifier(name) => self.column(expression).is_none() && !self.is_exposed(name),
            Expr::CompoundIdentifier(parts) => !parts
                .first()
                .is_some_and(|qualifier| self.is_exposed(qualifier)),
            _ => false,
        }
    }

    /// The standard form testing the row `row` against the call.
    pub(crate) fn standard(&self, row: &str, negated: bool) -> String {
        let not = if negated { "NOT " } else { "" };
        format!("{row} {not}IN (SELECT * FROM {})", self.factor)
    }

    /// The returned columns at no position of `tested`, each in backticks,
    /// joined as an English list, then the call they belong to.
    pub(crate) fn untested(&self, tested: &[usize]) -> String {
        let names: Vec<String> = self
            .columns
            .iter()
            .enumerate()
            .filter(|(position, _)| !tested.contains(position))
            .map(|(_, (name, _))| format!("`{name}`"))
            .collect();
        format!(
            "{} of the columns of `{}`",
            english_list(&names),
            self.factor
        )
    }
}

/// `expression` with each subquery whose select reads one set-returning call
/// alone and lists every column the call returns once and in order, as
/// [`lists_every_column`] reads it, selecting `*` in place of the list, or
/// `None` when it holds no such subquery. The subquery yields the same rows
/// and columns either way, and PostgreSQL stores `SELECT *` of a call as
/// such a list.
///
/// # Errors
///
/// Returns the lookup error resolving a call or its columns raised.
pub(crate) fn listing_every_column<DB: DatabaseLike>(
    database: &DB,
    expression: &Expr,
) -> Result<Option<Expr>, LookupError> {
    /// The positions, in walk order, of the queries listing every column.
    struct Listings<'d, DB> {
        database: &'d DB,
        visited: usize,
        listing: Vec<usize>,
    }

    impl<DB: DatabaseLike> Visitor for Listings<'_, DB> {
        type Break = LookupError;

        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<LookupError> {
            if let SetExpr::Select(select) = query.body.as_ref() {
                match lists_every_column(self.database, select) {
                    Ok(true) => self.listing.push(self.visited),
                    Ok(false) => {}
                    Err(error) => return ControlFlow::Break(error),
                }
            }
            self.visited += 1;
            ControlFlow::Continue(())
        }
    }

    /// Selects `*` in the queries at the positions in walk order `listing`
    /// holds.
    struct Starred<'l> {
        visited: usize,
        listing: &'l [usize],
    }

    impl VisitorMut for Starred<'_> {
        type Break = Infallible;

        fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Infallible> {
            if self.listing.contains(&self.visited)
                && let SetExpr::Select(select) = query.body.as_mut()
            {
                select.projection =
                    vec![SelectItem::Wildcard(WildcardAdditionalOptions::default())];
            }
            self.visited += 1;
            ControlFlow::Continue(())
        }
    }

    let mut listings = Listings {
        database,
        visited: 0,
        listing: Vec::new(),
    };
    if let ControlFlow::Break(error) = walk(expression, &mut listings) {
        return Err(error);
    }
    if listings.listing.is_empty() {
        return Ok(None);
    }
    let mut starred = expression.clone();
    let ControlFlow::Continue(()) = walk_mut(
        &mut starred,
        &mut Starred {
            visited: 0,
            listing: &listings.listing,
        },
    );
    Ok(Some(starred))
}

/// Whether `select` reads one set-returning call alone and lists each column
/// the call returns once and in order, without an alias, through a reference
/// [`SetCall::column`] reads, so its rows and the names and order of its
/// columns are those of `SELECT *` from the call.
///
/// # Errors
///
/// Returns the lookup error resolving the call or its columns raised.
fn lists_every_column<DB: DatabaseLike>(
    database: &DB,
    select: &Select,
) -> Result<bool, LookupError> {
    let [from] = select.from.as_slice() else {
        return Ok(false);
    };
    if !from.joins.is_empty()
        || !select.projection.iter().all(|item| {
            matches!(
                item,
                SelectItem::UnnamedExpr(Expr::Identifier(_) | Expr::CompoundIdentifier(_))
            )
        })
    {
        return Ok(false);
    }
    let Some(call) = SetCall::of_factor(database, &from.relation)? else {
        return Ok(false);
    };
    Ok(select.projection.len() == call.width()
        && select
            .projection
            .iter()
            .enumerate()
            .all(|(position, item)| {
                item_expression(item).and_then(|expression| call.column(expression))
                    == Some(position)
            }))
}

/// The select of `query` when it writes nothing beyond a select list, a
/// `FROM` list and a `WHERE` condition.
pub(crate) fn bare_select(query: &Query) -> Option<&Select> {
    let SetExpr::Select(select) = query.body.as_ref() else {
        return None;
    };
    (query.with.is_none()
        && query.order_by.is_none()
        && query.limit_clause.is_none()
        && query.fetch.is_none()
        && query.locks.is_empty()
        && select.distinct.is_none()
        && select.top.is_none()
        && select.into.is_none()
        && select.having.is_none()
        && select.named_window.is_empty()
        && select.qualify.is_none()
        && matches!(&select.group_by, GroupByExpr::Expressions(keys, modifiers) if keys.is_empty() && modifiers.is_empty()))
    .then_some(select.as_ref())
}

/// The expression of a select-list item that writes one, under its alias.
pub(crate) fn item_expression(item: &SelectItem) -> Option<&Expr> {
    match item {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias {
            expr: expression, ..
        } => Some(expression),
        _ => None,
    }
}

/// Whether `ident` is the name `value`, quoted as `quoted` says.
fn same(ident: &Ident, value: &str, quoted: bool) -> bool {
    IdentifierCase::Folded.identifiers_match(
        &ident.value,
        ident.quote_style.is_some(),
        value,
        quoted,
    )
}

#[cfg(test)]
mod tests {
    use sql_traits::{errors::LookupError, prelude::*};
    use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};

    use super::listing_every_column;

    /// `condition` as [`listing_every_column`] writes it over a schema
    /// declaring `pairs()`, printed.
    fn listed(condition: &str) -> Result<Option<String>, LookupError> {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE FUNCTION pairs() RETURNS TABLE (a INT, b INT) LANGUAGE sql STABLE
               AS $$ SELECT 1, 2 $$;",
        )
        .expect("the schema parses");
        let expression = Parser::new(&PostgreSqlDialect {})
            .try_with_sql(condition)
            .and_then(|mut parser| parser.parse_expr())
            .expect("the condition parses");
        Ok(listing_every_column(&database, &expression)?.map(|listed| listed.to_string()))
    }

    #[test]
    fn a_subquery_listing_every_column_of_a_call_in_order_selects_every_column() {
        for (condition, expected) in [
            (
                "(x, y) IN (SELECT a, b FROM pairs())",
                Some("(x, y) IN (SELECT * FROM pairs())"),
            ),
            (
                "(x, y) IN (SELECT p.c, p.d FROM pairs() p(c, d) WHERE p.c > 0)",
                Some("(x, y) IN (SELECT * FROM pairs() p (c, d) WHERE p.c > 0)"),
            ),
            ("(x, y) IN (SELECT b, a FROM pairs())", None),
            ("x IN (SELECT a FROM pairs())", None),
            ("(x, y) IN (SELECT a AS a, b FROM pairs())", None),
            ("(x, y) IN (SELECT * FROM pairs())", None),
        ] {
            assert_eq!(
                listed(condition).expect("the call resolves").as_deref(),
                expected,
                "{condition}"
            );
        }
    }

    #[test]
    fn a_call_naming_an_unresolvable_function_fails_the_lookup() {
        assert!(matches!(
            listed("(x, y) IN (SELECT a, b FROM elsewhere.public.pairs())"),
            Err(LookupError::InvalidObjectName { .. })
        ));
    }
}

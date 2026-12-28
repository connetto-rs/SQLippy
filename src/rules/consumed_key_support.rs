//! Keys an `AFTER` row trigger takes out of the set a check admits them from.

use crate::rules::truth_support::Truths;
use sqlparser_expr_eval::predicate::{conjuncts, is_column_reference, unwrapped};
use std::{borrow::Cow, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    structs::{ConstraintDeferral, IdentifierCase, TriggerRow},
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, FunctionLike, TableLike, TriggerLike},
    utils::walk::walk_mut,
};
use sqlparser::ast::{
    Assignment, AssignmentTarget, BinaryOperator, Delete, Expr, FromTable, FunctionArg,
    FunctionArgExpr, FunctionArguments, FunctionCalledOnNull, FunctionSecurity, Ident, InTarget,
    ObjectName, Query, ReferentialAction, SelectItem, SetExpr, Statement, TableAlias, TableFactor,
    TableWithJoins, TriggerEvent, TriggerPeriod, UnaryOperator, Update, VisitorMut,
};
use sqlparser_plpgsql::embedded::{Block, Loop, Node, NodeKind};

use crate::{
    deployment::Deployment,
    rules::{
        closed_set_support::stored_name,
        cte_support::stored_table,
        expression_site_support::parsed_body_statements,
        function_body_support::parameter,
        function_reach_support::Reach,
        guarded_parent_support::{always_runs_unless, lone_select, qualified},
        key_support::{checked_whenever_set, equality_keys, key_pairs},
        plpgsql_flow_support::{FlowState, FlowVisitor, Untracked, walk_block},
        policy_read_support::reads_every_row,
        policy_support::{
            acting, client_roles, equated, is_contradiction, only_equalities, sets_only_search_path,
        },
        trigger_support::{
            WritesTable, evaluated, fires_for_clients, fires_on_insert, names_new_field, new_field,
            new_fields_as_columns, row, row_trigger, stored, stored_parts, trigger_block,
        },
    },
};

/// A row trigger of the written table that writes the row of another table
/// each stored key names, for every row a client stores.
pub(crate) struct Consumption<'db, DB: DatabaseLike> {
    truths: Truths<'db, DB>,
    /// The written table.
    written: &'db DB::Table,
    /// The table whose row the key names.
    table: &'db DB::Table,
    /// The stored name of each column of the written table holding the key,
    /// with the stored name of the column of `table` it names the row by.
    keys: Vec<(String, String)>,
    effect: Effect,
}

/// What a trigger does to the row each stored key names.
enum Effect {
    /// Sets each column to its value, `NEW`'s fields written as columns of
    /// the written table, when the row meets each guard, a further
    /// condition of the trigger's `WHERE` on columns it sets.
    Update {
        assignments: Vec<(String, Expr)>,
        guards: Vec<Expr>,
    },
    /// Deletes the row.
    Delete,
}

impl<DB: DatabaseLike> Consumption<'_, DB> {
    /// Whether the trigger writes the row of `table` holding the key, where
    /// `drawn` gives, for the stored name of each key column, the stored name
    /// of the column of `table` it takes its value from.
    pub(crate) fn names<'a>(
        &self,
        table: &DB::Table,
        drawn: impl Fn(&str) -> Option<&'a str>,
    ) -> bool {
        self.table == table
            && self
                .keys
                .iter()
                .all(|(column, referenced)| drawn(column) == Some(referenced.as_str()))
    }

    /// Whether no row the trigger has written meets `fact`, a condition on
    /// the columns of the named row, and every row meeting it is one the
    /// trigger writes.
    pub(crate) fn rejects(&self, fact: &Expr) -> Result<bool, LookupError> {
        let Effect::Update {
            assignments,
            guards,
        } = &self.effect
        else {
            return Ok(true);
        };
        let Some(substituted) = substituted(fact, assignments) else {
            return Ok(false);
        };
        if !is_contradiction(self.truths, self.written, &substituted)? {
            return Ok(false);
        }
        for guard in guards {
            let skipped = Expr::BinaryOp {
                left: Box::new(Expr::Nested(Box::new(fact.clone()))),
                op: BinaryOperator::And,
                right: Box::new(Expr::IsNotTrue(Box::new(Expr::Nested(Box::new(
                    guard.clone(),
                ))))),
            };
            if !is_contradiction(self.truths, self.table, &skipped)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The stored names of the named row's columns the trigger sets.
    fn assigned(&self) -> impl Iterator<Item = &str> {
        let assignments = match &self.effect {
            Effect::Update { assignments, .. } => assignments.as_slice(),
            Effect::Delete => &[],
        };
        assignments.iter().map(|(name, _)| name.as_str())
    }
}

/// The consumptions of `table`'s triggers whose written rows no client role
/// can bring back.
pub(crate) fn consumptions<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    deployment: &Deployment,
    table: &'db DB::Table,
) -> Result<Vec<Consumption<'db, DB>>, LookupError> {
    let database = truths.database();
    let mut found = Vec::new();
    for trigger in table.triggers(database)? {
        if trigger.timing() != Some(TriggerPeriod::After)
            || !fires_on_insert(trigger)
            || !fires_for_clients(database, trigger)?
        {
            continue;
        }
        // A statement trigger reads the stored rows from its new transition
        // table, by its stored name.
        let new_rows = if row_trigger(trigger, TriggerPeriod::After) {
            None
        } else {
            let Some(new_rows) = trigger
                .transition_tables()
                .find(|transition| transition.rows() == TriggerRow::New)
            else {
                continue;
            };
            Some(new_rows.stored_name())
        };
        let Some((function, block)) = trigger
            .function(database)
            .and_then(|function| Some((function, trigger_block(function, trigger)?)))
        else {
            continue;
        };
        let mut body = Body::default();
        walk_block(&mut body, &block, Untracked);
        if body.dynamic {
            continue;
        }
        let mut candidates = body.statements.iter().filter_map(|statement| {
            consumption_of(truths, table, function, statement, new_rows.as_deref())
                .map(|(found, runner)| (statement, found, runner))
        });
        let (Some((statement, consumption, runner)), None) = (candidates.next(), candidates.next())
        else {
            continue;
        };
        let mut reach = Reach::new(database, WritesTable::new(database, consumption.table));
        let writes_elsewhere = body
            .statements
            .iter()
            .filter(|other| *other != statement)
            .any(|other| !reach.occurrences(other).is_empty())
            || body
                .queries
                .iter()
                .any(|query| !reach.occurrences(query).is_empty());
        // `NEW` is `NULL` in a statement trigger, so only a row trigger may
        // skip the consumption over a `NULL` key.
        let skips_null_key = |condition: &Expr, holds: bool| {
            new_rows.is_none() && leaves_key_null(condition, holds, &consumption.keys)
        };
        if writes_elsewhere
            || !trigger
                .condition()
                .is_none_or(|condition| skips_null_key(condition, false))
            || !always_runs_unless(&block, "new", |run| run == statement, skips_null_key)
            || !reads_every_row(database, runner, consumption.table)?
            || !stays_written(truths, deployment, trigger, &consumption, || {
                !body.asserts && new_rows.is_none() && raises_unless_found(&block, statement)
            })?
        {
            continue;
        }
        found.push(consumption);
    }
    Ok(found)
}

/// Whether a path on which `condition` evaluated to `holds` carries a `NULL`
/// in a key column of `keys`, which no unique key compares.
fn leaves_key_null(condition: &Expr, holds: bool, keys: &[(String, String)]) -> bool {
    let names_key = |field| {
        keys.iter()
            .any(|(column, _)| names_new_field(field, column))
    };
    match unwrapped(condition) {
        Expr::IsNotNull { expr: field, .. } => !holds && names_key(field),
        Expr::IsNull { expr: field, .. } => holds && names_key(field),
        _ => false,
    }
}

/// The consumption `statement` of the trigger function `function` runs,
/// with the function whose rights it runs under. A row trigger may run it
/// through a `PERFORM` of a `LANGUAGE sql` function whose body is one
/// consuming statement, and a statement trigger names the rows by the
/// stored keys its new transition table `new_rows` holds.
fn consumption_of<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    table: &'db DB::Table,
    function: &'db DB::Function,
    statement: &Statement,
    new_rows: Option<&str>,
) -> Option<(Consumption<'db, DB>, &'db DB::Function)> {
    let database = truths.database();
    if let Some(found) = consuming_statement(truths, table, statement, None, new_rows) {
        return Some((found, function));
    }
    if new_rows.is_some() {
        return None;
    }
    let (called, arguments) = performed_call(database, statement)?;
    let [body]: [Statement; 1] = parsed_body_statements(called)?.try_into().ok()?;
    let path = called.search_path(database).ok()?;
    let rewritten = with_arguments(database, called, body, &arguments, path.as_deref())?;
    let found = consuming_statement(truths, table, &rewritten, path.as_deref(), None)?;
    // A strict function skips its body when an argument is `NULL`, which
    // only a `NULL` key may do.
    if called.null_input_behavior() != FunctionCalledOnNull::CalledOnNullInput
        && !arguments.iter().all(|argument| {
            new_field(argument)
                .is_some_and(|field| found.keys.iter().any(|(column, _)| field == *column))
        })
    {
        return None;
    }
    let runner = if called.security_mode() == FunctionSecurity::Definer {
        called
    } else {
        function
    };
    Some((found, runner))
}

/// The `LANGUAGE sql` function `statement`, as `PERFORM function(arguments)`,
/// calls with a positional argument for each of its parameters, when it sets
/// no parameter but the search path, with those arguments.
fn performed_call<'db, 's, DB: DatabaseLike>(
    database: &'db DB,
    statement: &'s Statement,
) -> Option<(&'db DB::Function, Vec<&'s Expr>)> {
    let Statement::Query(query) = statement else {
        return None;
    };
    let SetExpr::Select(select) = query.body.as_ref() else {
        return None;
    };
    let ([SelectItem::UnnamedExpr(Expr::Function(call))], [], None, None, None, None) = (
        select.projection.as_slice(),
        select.from.as_slice(),
        &select.selection,
        &query.with,
        &query.limit_clause,
        &query.order_by,
    ) else {
        return None;
    };
    let FunctionArguments::List(list) = &call.args else {
        return None;
    };
    let arguments = list
        .args
        .iter()
        .map(|argument| match argument {
            FunctionArg::Unnamed(FunctionArgExpr::Expr(value)) => Some(value),
            _ => None,
        })
        .collect::<Option<Vec<&Expr>>>()?;
    let mut reached = database
        .functions_reached_by(call, IdentifierCase::Folded)
        .ok()?;
    let (Some(called), None) = (reached.next(), reached.next()) else {
        return None;
    };
    (called.stored_language().as_deref() == Some("sql")
        && sets_only_search_path(called)
        && called.argument_names(database).count() == arguments.len())
    .then_some((called, arguments))
}

/// `statement`, the body of `called`, with each parameter it reads replaced
/// by its argument among `arguments`. A name of a column of the table it
/// writes is that column, as PostgreSQL resolves it, and the table is
/// resolved on `path`.
fn with_arguments<DB: DatabaseLike>(
    database: &DB,
    called: &DB::Function,
    mut statement: Statement,
    arguments: &[&Expr],
    path: Option<&[(Cow<'_, str>, bool)]>,
) -> Option<Statement> {
    /// Replaces parameters, breaking on a query, whose own columns may
    /// shadow them where the statement's shape does not show.
    struct Parameters<'a, DB: DatabaseLike> {
        database: &'a DB,
        called: &'a DB::Function,
        arguments: &'a [&'a Expr],
        /// The name the statement reads the written table under.
        exposed: String,
        columns: Vec<String>,
    }

    impl<DB: DatabaseLike> VisitorMut for Parameters<'_, DB> {
        type Break = ();

        fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            ControlFlow::Break(())
        }

        fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
            let column = match &*expression {
                Expr::Identifier(name) => Some(name),
                Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                    [qualifier, name] if stored(qualifier) == self.exposed.as_str() => Some(name),
                    _ => None,
                },
                Expr::Value(_) => None,
                _ => return ControlFlow::Continue(()),
            };
            if column.is_some_and(|name| self.columns.contains(&stored(name).into_owned())) {
                return ControlFlow::Continue(());
            }
            if let Some(position) = parameter(self.database, self.called, expression) {
                *expression = Expr::Nested(Box::new(self.arguments[position].clone()));
            }
            ControlFlow::Continue(())
        }
    }

    let (name, alias) = match &statement {
        Statement::Update(update) => match &update.table.relation {
            TableFactor::Table { name, alias, .. } => (name, alias),
            _ => return None,
        },
        Statement::Delete(delete) => deleted_table(delete)?.0,
        _ => return None,
    };
    let exposed = match alias {
        Some(alias) => stored(&alias.name).into_owned(),
        None => stored(name.0.last()?.as_ident()?).into_owned(),
    };
    let columns = stored_table(database, name, path)
        .ok()??
        .columns(database)
        .ok()?
        .map(|column| column.stored_column_name().into_owned())
        .collect();
    let mut visitor = Parameters {
        database,
        called,
        arguments,
        exposed,
        columns,
    };
    walk_mut(&mut statement, &mut visitor)
        .is_continue()
        .then_some(statement)
}

/// The consumption `statement` is, over one table other than `table`
/// resolved on `path`. It is `UPDATE other SET ... WHERE column = NEW.key`,
/// with such a conjunct for each key column, setting each column to a value
/// built from literals and `NEW`'s fields, whose further `AND` conjuncts may
/// read only the columns it sets, or `DELETE FROM other WHERE column =
/// NEW.key` with only such conjuncts. In a statement trigger whose new
/// transition table is `new_rows`, each key condition is `column IN (SELECT
/// key FROM new_rows)` and the values are built from literals.
fn consuming_statement<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    table: &'db DB::Table,
    statement: &Statement,
    path: Option<&[(Cow<'_, str>, bool)]>,
    new_rows: Option<&str>,
) -> Option<Consumption<'db, DB>> {
    let database = truths.database();
    let (name, selection, assignments) = match statement {
        Statement::Update(Update {
            table:
                TableWithJoins {
                    relation:
                        TableFactor::Table {
                            name, args: None, ..
                        },
                    ..
                },
            assignments,
            from: None,
            selection: Some(selection),
            returning: None,
            ..
        }) => (name, selection, Some(assignments)),
        Statement::Delete(delete) => {
            let ((name, _), selection) = deleted_table(delete)?;
            (name, selection, None)
        }
        _ => return None,
    };
    let named = stored_table(database, name, path).ok()??;
    if named == table {
        return None;
    }
    let mut keys = Vec::new();
    let mut guards = Vec::new();
    let mut fields = Vec::new();
    for part in conjuncts(selection) {
        match key_equalities(part, new_rows) {
            Some((equalities, others)) => {
                keys.extend(
                    equalities
                        .into_iter()
                        .map(|(referenced, column)| (column.into_owned(), referenced)),
                );
                fields.extend(others.into_iter().map(|(left, right)| Expr::BinaryOp {
                    left: Box::new(left.clone()),
                    op: BinaryOperator::Eq,
                    right: Box::new(right.clone()),
                }));
            }
            None => guards.push(part),
        }
    }
    if keys.is_empty() {
        return None;
    }
    guards.extend(&fields);
    let effect = match assignments {
        Some(assignments) => updated(assignments, &guards, new_rows.is_none())?,
        None if guards.is_empty() => Effect::Delete,
        None => return None,
    };
    Some(Consumption {
        truths,
        written: table,
        table: named,
        keys,
        effect,
    })
}

/// The table `delete` removes rows of, with its alias, and the condition
/// choosing them, when it reads no other relation and returns nothing.
fn deleted_table(delete: &Delete) -> Option<((&ObjectName, &Option<TableAlias>), &Expr)> {
    let Delete {
        from: FromTable::WithFromKeyword(from),
        using: None,
        selection: Some(selection),
        returning: None,
        ..
    } = delete
    else {
        return None;
    };
    let [
        TableWithJoins {
            relation:
                TableFactor::Table {
                    name,
                    alias,
                    args: None,
                    ..
                },
            ..
        },
    ] = from.as_slice()
    else {
        return None;
    };
    Some(((name, alias), selection))
}

/// The effect of an `UPDATE` setting `assignments` on the rows its `WHERE`
/// conjuncts beside the key conditions, `guards`, keep, whose values may
/// read `NEW` when `reads_new` is set.
fn updated(assignments: &[Assignment], guards: &[&Expr], reads_new: bool) -> Option<Effect> {
    let guards = guards
        .iter()
        .map(|guard| updated_condition(guard))
        .collect::<Option<Vec<Expr>>>()?;
    let mut set = Vec::new();
    for assignment in assignments {
        let AssignmentTarget::ColumnName(target) = &assignment.target else {
            return None;
        };
        let assigned = stored_parts(target).pop()?.into_owned();
        if let Some(value) = new_fields_as_columns(&assignment.value, |_| reads_new) {
            set.push((assigned, value));
        }
    }
    if guards
        .iter()
        .any(|guard| substituted(guard, &set).is_none())
    {
        return None;
    }
    Some(Effect::Update {
        assignments: set,
        guards,
    })
}

/// The key equalities of one conjunct, each a column of the updated table
/// with the field of the stored row it is held equal to, and the other
/// field pairs of a row-value equality holding one.
type KeyEqualities<'e> = (Vec<(String, Cow<'e, str>)>, Vec<(&'e Expr, &'e Expr)>);

/// The key equalities `conjunct` states, as `column = NEW.key`, alone or as
/// fields of a row value, in a row trigger or `column IN (SELECT key FROM
/// new_rows)` in a statement trigger whose new transition table is
/// `new_rows`, or `None` when it states none.
fn key_equalities<'e>(conjunct: &'e Expr, new_rows: Option<&str>) -> Option<KeyEqualities<'e>> {
    if let Some(new_rows) = new_rows {
        let Expr::In {
            expr,
            target: InTarget::Subquery(query),
            negated: false,
            ..
        } = unwrapped(conjunct)
        else {
            return None;
        };
        return Some((
            vec![(
                updated_column(expr)?,
                Cow::Owned(stored_field(query, new_rows)?),
            )],
            Vec::new(),
        ));
    }
    let mut keys = Vec::new();
    let mut others = Vec::new();
    for (left, right) in equated(unwrapped(conjunct)) {
        match [(left, right), (right, left)]
            .into_iter()
            .find_map(|(referenced, key)| Some((updated_column(referenced)?, new_field(key)?)))
        {
            Some(key) => keys.push(key),
            None => others.push((left, right)),
        }
    }
    (!keys.is_empty()).then_some((keys, others))
}

/// The stored name of the column `query`, as `SELECT key FROM new_rows`,
/// projects from every row of the transition table `new_rows`.
fn stored_field(query: &Query, new_rows: &str) -> Option<String> {
    let SetExpr::Select(select) = query.body.as_ref() else {
        return None;
    };
    let (
        [
            SelectItem::UnnamedExpr(projected)
            | SelectItem::ExprWithAlias {
                expr: projected, ..
            },
        ],
        [
            TableWithJoins {
                relation:
                    TableFactor::Table {
                        name,
                        alias,
                        args: None,
                        ..
                    },
                joins,
            },
        ],
        None,
        None,
        None,
        None,
        None,
    ) = (
        select.projection.as_slice(),
        select.from.as_slice(),
        &select.selection,
        &select.having,
        &query.with,
        &query.limit_clause,
        &query.fetch,
    )
    else {
        return None;
    };
    let [part] = name.0.as_slice() else {
        return None;
    };
    if !joins.is_empty()
        || stored(part.as_ident()?) != new_rows
        || alias
            .as_ref()
            .is_some_and(|alias| !alias.columns.is_empty())
    {
        return None;
    }
    let exposed = alias
        .as_ref()
        .map_or(Cow::Borrowed(new_rows), |alias| stored(&alias.name));
    let field = match unwrapped(projected) {
        Expr::Identifier(field) => field,
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [qualifier, field] if stored(qualifier) == exposed => field,
            _ => return None,
        },
        _ => return None,
    };
    Some(stored(field).into_owned())
}

/// `condition` with each column of the updated table written bare by its
/// stored name, or `None` when it reads a trigger row or a query.
fn updated_condition(condition: &Expr) -> Option<Expr> {
    /// Rewrites the updated table's columns, breaking on any other column or
    /// a query.
    struct Columns;

    impl VisitorMut for Columns {
        type Break = ();

        fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            ControlFlow::Break(())
        }

        fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
            if !is_column_reference(expression) {
                return ControlFlow::Continue(());
            }
            let Some(column) = updated_column(expression) else {
                return ControlFlow::Break(());
            };
            *expression = Expr::Identifier(Ident::new(column));
            ControlFlow::Continue(())
        }
    }

    let mut rewritten = condition.clone();
    walk_mut(&mut rewritten, &mut Columns)
        .is_continue()
        .then_some(rewritten)
}

/// The stored name of the column of the updated table `expression`, under
/// parentheses and casts, names bare or qualified by anything but a trigger
/// row.
fn updated_column(expression: &Expr) -> Option<String> {
    let name = match unwrapped(expression) {
        Expr::Identifier(name) => name,
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [qualifier, name] if row(qualifier).is_none() => name,
            _ => return None,
        },
        _ => return None,
    };
    Some(stored(name).into_owned())
}

/// `fact` with each column in `assignments` replaced by its value, or `None`
/// when it reads another column or a query.
fn substituted(fact: &Expr, assignments: &[(String, Expr)]) -> Option<Expr> {
    /// Replaces assigned columns, breaking on any other column or a query.
    struct Substitution<'a> {
        assignments: &'a [(String, Expr)],
    }

    impl VisitorMut for Substitution<'_> {
        type Break = ();

        fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
            ControlFlow::Break(())
        }

        fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
            if !is_column_reference(expression) {
                return ControlFlow::Continue(());
            }
            let column = stored_name(expression);
            let Some((_, value)) = self
                .assignments
                .iter()
                .find(|(assigned, _)| column.as_deref() == Some(assigned.as_str()))
            else {
                return ControlFlow::Break(());
            };
            *expression = Expr::Nested(Box::new(value.clone()));
            ControlFlow::Continue(())
        }
    }

    let mut replaced = fact.clone();
    walk_mut(&mut replaced, &mut Substitution { assignments })
        .is_continue()
        .then_some(replaced)
}

/// Whether no client role can bring a row `consumption` writes back or store
/// a key that bypasses `trigger`, `refuses_missed` telling whether the
/// trigger raises when its consuming statement changes no row. A function a
/// client calls that writes the named table is not followed.
fn stays_written<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    deployment: &Deployment,
    trigger: &DB::Trigger,
    consumption: &Consumption<'_, DB>,
    refuses_missed: impl FnOnce() -> bool,
) -> Result<bool, LookupError> {
    let database = truths.database();
    let named = consumption.table;
    let deletes = matches!(consumption.effect, Effect::Delete);
    for other in named.triggers(database)? {
        if row_trigger(other, TriggerPeriod::Before)
            && other.events().iter().any(|event| {
                if deletes {
                    matches!(event, TriggerEvent::Delete)
                } else {
                    matches!(event, TriggerEvent::Update(_))
                }
            })
            && fires_for_clients(database, other)?
        {
            return Ok(false);
        }
    }
    let mut keys = Vec::new();
    for (column, referenced) in &consumption.keys {
        let (Some(key), Some(referenced)) = (
            column_named(database, consumption.written, column)?,
            column_named(database, named, referenced)?,
        ) else {
            return Ok(false);
        };
        keys.push((key, referenced));
    }
    let mut assigned = Vec::new();
    for name in consumption.assigned() {
        let Some(column) = column_named(database, named, name)? else {
            return Ok(false);
        };
        assigned.push(column);
    }
    // An update of a key column moves the stored key, which the trigger
    // consumes again only when it fires on the update of every key column.
    let follows_updates = trigger.events().iter().any(|event| match event {
        TriggerEvent::Update(columns) => {
            columns.is_empty()
                || consumption
                    .keys
                    .iter()
                    .all(|(key, _)| columns.iter().any(|column| stored(column) == *key))
        }
        _ => false,
    });
    let (mut inserts, mut removes) = (false, false);
    for (_, role) in client_roles(database, deployment) {
        let on_named = named.privileges(acting(role), database)?;
        if keys
            .iter()
            .any(|(_, referenced)| on_named.update.on_column(referenced))
            || assigned
                .iter()
                .any(|column| on_named.update.on_column(column))
        {
            return Ok(false);
        }
        if !follows_updates {
            let on_written = consumption.written.privileges(acting(role), database)?;
            if keys.iter().any(|(key, _)| on_written.update.on_column(key)) {
                return Ok(false);
            }
        }
        inserts |= on_named.insert.on_any_column();
        removes |= on_named.delete || on_named.truncate;
    }
    if !inserts {
        return Ok(true);
    }
    // A second row naming the key would stay unconsumed beside the first.
    let unique = equality_keys(truths, named)?.iter().any(|columns| {
        columns
            .iter()
            .all(|column| keys.iter().any(|(_, referenced)| referenced == column))
    });
    if !unique {
        return Ok(false);
    }
    if !deletes && (!removes || held_while_referenced(truths, consumption.written, named, &keys)?) {
        return Ok(true);
    }
    // A consumption skipping a row deleted under it stores the key beside its reissued row.
    Ok(refuses_missed() && reissue_refused(database, consumption.written, named, &keys)?)
}

/// Whether an immediate `AFTER INSERT` row trigger of `named` raises
/// whenever a row of `written` holds the inserted row's values of `keys`.
fn reissue_refused<DB: DatabaseLike>(
    database: &DB,
    written: &DB::Table,
    named: &DB::Table,
    keys: &[(&DB::Column, &DB::Column)],
) -> Result<bool, LookupError> {
    for trigger in named.triggers(database)? {
        // A deferred check lets the inserting transaction reach the key first.
        if !row_trigger(trigger, TriggerPeriod::After)
            || !fires_on_insert(trigger)
            || trigger.condition().is_some()
            || trigger
                .deferral()
                .is_some_and(|deferral| deferral != ConstraintDeferral::NotDeferrable)
            || !fires_for_clients(database, trigger)?
        {
            continue;
        }
        let Some((function, block)) = trigger
            .function(database)
            .and_then(|function| Some((function, trigger_block(function, trigger)?)))
        else {
            continue;
        };
        let mut body = Body::default();
        walk_block(&mut body, &block, Untracked);
        let writes_either = [written, named].into_iter().any(|table| {
            let mut reach = Reach::new(database, WritesTable::new(database, table));
            body.statements
                .iter()
                .any(|statement| !reach.occurrences(statement).is_empty())
                || body
                    .queries
                    .iter()
                    .any(|query| !reach.occurrences(query).is_empty())
        });
        if !body.dynamic
            && !body.asserts
            && !writes_either
            && reads_every_row(database, function, written)?
            && always_runs_unless(
                &block,
                "new",
                |_| false,
                |condition, holds| refutes_holder(database, written, keys, condition, holds),
            )
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `condition` evaluated to `holds` shows that no row of `written`
/// holds the inserted row's values of `keys`.
fn refutes_holder<DB: DatabaseLike>(
    database: &DB,
    written: &DB::Table,
    keys: &[(&DB::Column, &DB::Column)],
    condition: &Expr,
    holds: bool,
) -> bool {
    match condition {
        Expr::Nested(inner) => refutes_holder(database, written, keys, inner, holds),
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => refutes_holder(database, written, keys, expr, !holds),
        Expr::Exists { subquery, negated } => {
            *negated == holds && finds_holder(database, written, keys, subquery)
        }
        _ => false,
    }
}

/// Whether `query` finds every row of `written` holding the inserted row's
/// values of `keys`, each conjunct of its filter equating a key column with
/// `NEW`'s field it names.
fn finds_holder<DB: DatabaseLike>(
    database: &DB,
    written: &DB::Table,
    keys: &[(&DB::Column, &DB::Column)],
    query: &Query,
) -> bool {
    let Some((select, name)) = lone_select(database, query, written) else {
        return false;
    };
    select
        .selection
        .as_ref()
        .map_or(Some(Vec::new()), only_equalities)
        .is_some_and(|pairs| {
            pairs.into_iter().all(|(left, right)| {
                [(left, right), (right, left)]
                    .into_iter()
                    .any(|(column, value)| {
                        qualified(database, column, &name, written)
                            .zip(new_field(value))
                            .is_some_and(|(column, field)| {
                                keys.iter().any(|&(key, referenced)| {
                                    key == column && field == referenced.stored_column_name()
                                })
                            })
                    })
            })
        })
}

/// Whether every path past `statement`, a consuming `UPDATE` or `DELETE`,
/// raises unless `FOUND` shows it changed a row, before running another.
fn raises_unless_found(block: &Block, statement: &Statement) -> bool {
    if !matches!(statement, Statement::Update(_) | Statement::Delete(_)) {
        return false;
    }
    let mut refusal = Refusal {
        consuming: statement,
        unchecked: false,
    };
    walk_block(&mut refusal, block, Unconfirmed(false));
    !refusal.unchecked
}

/// Whether `condition` evaluated to `holds` shows `FOUND` true.
fn shows_found(condition: &Expr, holds: bool) -> bool {
    match condition {
        Expr::Nested(inner) => shows_found(inner, holds),
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => shows_found(expr, !holds),
        Expr::Identifier(name) => holds && stored(name) == "found",
        _ => false,
    }
}

/// Whether a foreign key of `written` onto `named` over every pair of
/// `keys` keeps each row of `named` a stored row references from being
/// removed while that row stays stored.
fn held_while_referenced<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    written: &DB::Table,
    named: &DB::Table,
    keys: &[(&DB::Column, &DB::Column)],
) -> Result<bool, LookupError> {
    let database = truths.database();
    let hosts: Vec<&DB::Column> = keys.iter().map(|&(host, _)| host).collect();
    for foreign_key in written.foreign_keys(database)? {
        if foreign_key.referenced_table(database)? != named
            || !matches!(
                foreign_key.on_delete(database),
                ReferentialAction::Restrict
                    | ReferentialAction::Cascade
                    | ReferentialAction::SetNull
            )
        {
            continue;
        }
        let pairs = key_pairs(database, foreign_key)?;
        if keys.iter().all(|pair| pairs.contains(pair))
            && checked_whenever_set(truths, foreign_key, &hosts)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The column of `table` whose stored name is `name`.
pub(crate) fn column_named<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    name: &str,
) -> Result<Option<&'db DB::Column>, LookupError> {
    Ok(table
        .columns(database)?
        .find(|column| column.stored_column_name() == Cow::Borrowed(name)))
}

/// Whether a path has run the consuming statement without passing a
/// condition showing `FOUND` true since.
#[derive(Clone, Copy)]
struct Unconfirmed(bool);

impl FlowState for Unconfirmed {
    fn join(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// Follows a consumption trigger's function to whether a path leaves the
/// consuming statement's `FOUND` unchecked.
struct Refusal<'s> {
    consuming: &'s Statement,
    unchecked: bool,
}

impl FlowVisitor for Refusal<'_> {
    type State = Unconfirmed;

    fn enter(&mut self, block: &Block, _state: &mut Unconfirmed) {
        self.unchecked |= block
            .declarations
            .iter()
            .any(|declaration| declaration.name == "found");
    }

    fn repeat(&mut self, _repeated: &Loop, state: &mut Unconfirmed) {
        self.unchecked |= state.0;
    }

    fn statement(&mut self, statement: &Statement, state: &mut Unconfirmed) {
        self.unchecked |= state.0;
        state.0 = statement == self.consuming;
    }

    fn step(&mut self, node: &Node, state: &mut Unconfirmed) {
        if matches!(
            node.kind,
            NodeKind::Return { .. } | NodeKind::Fetch(_) | NodeKind::Move { .. }
        ) {
            self.unchecked |= state.0;
        }
    }

    fn assume(&mut self, condition: &Query, holds: bool, state: &mut Unconfirmed) {
        state.0 &= !evaluated(condition).is_some_and(|condition| shows_found(condition, holds));
    }
}

/// The statements and queries a trigger function's body runs.
#[derive(Default)]
struct Body {
    statements: Vec<Statement>,
    queries: Vec<Query>,
    /// Whether the body runs dynamic SQL, which may write any table.
    dynamic: bool,
    /// Whether the body asserts, which a session skips by turning
    /// `plpgsql.check_asserts` off.
    asserts: bool,
}

impl FlowVisitor for Body {
    type State = Untracked;

    fn query(&mut self, query: &Query, _state: &mut Untracked) {
        if !self.queries.contains(query) {
            self.queries.push(query.clone());
        }
    }

    fn statement(&mut self, statement: &Statement, _state: &mut Untracked) {
        if !self.statements.contains(statement) {
            self.statements.push(statement.clone());
        }
    }

    fn step(&mut self, node: &Node, _state: &mut Untracked) {
        self.dynamic |= matches!(node.kind, NodeKind::Dynamic { .. });
        self.asserts |= matches!(node.kind, NodeKind::Assert(_));
    }
}

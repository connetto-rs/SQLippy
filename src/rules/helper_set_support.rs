//! Whether every value one set expression yields is one another yields, read
//! from the declarations, the ladders of the schema and the bodies of the
//! set-returning `LANGUAGE sql` helpers the sets call, and expressions with
//! each scalar `LANGUAGE sql` helper they call written as its value.

use sqlparser_expr_eval::predicate::{
    aliased_columns, column_of, filters_nothing, limits_nothing, parameter_ordinal, projected_row,
    reads_column_or_parameter, select_members,
};
use std::{borrow::Cow, cell::RefCell, collections::HashMap, ops::ControlFlow, ptr, rc::Rc};

use sql_traits::{
    errors::LookupError,
    structs::{ColumnDefinition, ExpressionContext, ExpressionScope, IdentifierCase, WrittenCall},
    traits::{DatabaseLike, FunctionLike},
    utils::walk::{walk, walk_expressions, walk_expressions_mut, walk_mut},
    utils::{identifier_resolution::normalize_identifier, scalar_family::scalar_family},
};
use sqlparser::ast::{
    AccessExpr, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, FunctionBehavior,
    FunctionCalledOnNull, FunctionSecurity, Ident, ObjectName, Query, Select, SelectItem, SetExpr,
    SetOperator, SetQuantifier, Statement, TableAlias, TableFactor, TableFunctionArgs, Value,
    Visitor, VisitorMut, WildcardAdditionalOptions,
};

use crate::{
    deployment::{Deployment, fully_unfolded},
    rules::{
        existence_oracle_support::{identifier, normalized, resolves_alike},
        function_reach_support::{is_builtin, is_keyword_function},
        inline_support::{returns_type_of, selected_expression},
        ladder_support::{Ladders, called, defaulted_arguments, listed_arguments},
        literal_support::literal,
        policy_support::{sets_only_search_path, sql_query_body, sql_set_body},
        truth_support::Truths,
        volatility_support::runs_volatile_in,
        walk_support::{holds_subquery, stop_on, stopped},
    },
};

/// A helper a call reaches, with the query its body runs for the call.
pub(crate) type HelperBody<'db, DB> = (&'db <DB as DatabaseLike>::Function, Rc<Query>);

/// The query each helper runs for the arguments a call passes, by the
/// function's address and the arguments, as [`HelperSets::passed_body`] reads
/// it.
#[derive(Default)]
pub(crate) struct HelperBodies(RefCell<HashMap<*const (), PassedBodies>>);

/// The query one helper runs, by the arguments passed.
type PassedBodies = HashMap<Vec<Expr>, Option<Rc<Query>>>;

/// Reads which sets lie within which, caching what each helper body tells.
pub(crate) struct HelperSets<'a, DB: DatabaseLike> {
    database: &'a DB,
    bodies: &'a HelperBodies,
    ladders: Ladders<'a, DB>,
    /// The spelling each set unfolds to, by the set.
    unfoldings: RefCell<HashMap<Expr, Option<Expr>>>,
    /// The sets each set yields every value of, by the set.
    parts: RefCell<HashMap<Expr, Rc<[Expr]>>>,
    /// What [`Self::is_role_independent`] told of each invoker, by address.
    role_independent: RefCell<HashMap<*const DB::Function, bool>>,
    /// What [`Self::scalars_unfolded`] wrote of each expression.
    scalars: RefCell<HashMap<Expr, Option<Rc<Expr>>>>,
    /// The scalar helpers whose values are being unfolded, which a call
    /// reaching one again leaves as written.
    unfolding: RefCell<Vec<*const DB::Function>>,
}

impl<'a, DB: DatabaseLike> HelperSets<'a, DB> {
    pub(crate) fn new(truths: Truths<'a, DB>) -> Self {
        let database = truths.database();
        Self {
            database,
            bodies: &truths.kept().bodies,
            ladders: Ladders::new(database),
            unfoldings: RefCell::default(),
            parts: RefCell::default(),
            role_independent: RefCell::default(),
            scalars: RefCell::default(),
            unfolding: RefCell::default(),
        }
    }

    /// Whether every value the set expression `narrower` yields is one
    /// `wider` yields, through the sets `deployment` declares within others
    /// once each set is spelled as the helpers it calls unfold it.
    ///
    /// # Errors
    ///
    /// Returns the lookup error reading a set, a helper or its body raised.
    pub(crate) fn is_set_within(
        &self,
        deployment: &Deployment,
        narrower: &Expr,
        wider: &Expr,
    ) -> Result<bool, LookupError> {
        deployment.is_set_within(
            narrower,
            wider,
            |set| self.unfolded(set),
            |narrower, wider| self.within(narrower, wider),
        )
    }

    /// Whether every value the fully unfolded set `narrower` yields is one
    /// `wider` yields as the schema reads them, off a ladder, or as a set
    /// the body of the helper `wider` calls yields every value of, or the
    /// body of a helper such a set calls.
    fn within(&self, narrower: &Expr, wider: &Expr) -> Result<bool, LookupError> {
        if self.ladders.within(narrower, wider)? {
            return Ok(true);
        }
        let parts = self.parts_of(wider)?;
        if parts.is_empty() {
            return Ok(false);
        }
        // `parts_of` hands out one handle per set, so a body met again, as
        // a helper seeding itself is, is skipped by its handle.
        let mut bodies: Vec<Rc<[Expr]>> = vec![parts];
        let mut next = 0;
        while let Some(parts) = bodies.get(next).map(Rc::clone) {
            for part in parts.iter() {
                if part == narrower || self.ladders.within(narrower, part)? {
                    return Ok(true);
                }
                let further = self.parts_of(part)?;
                if !further.is_empty() && !bodies.iter().any(|body| Rc::ptr_eq(body, &further)) {
                    bodies.push(further);
                }
            }
            next += 1;
        }
        Ok(false)
    }

    /// Another spelling of the set `set` yields, read from the helper it
    /// calls, cached by the set.
    fn unfolded(&self, set: &Expr) -> Result<Option<Expr>, LookupError> {
        if let Some(cached) = self.unfoldings.borrow().get(set) {
            return Ok(cached.clone());
        }
        let found = self.read_unfolded(set)?;
        self.unfoldings
            .borrow_mut()
            .insert(set.clone(), found.clone());
        Ok(found)
    }

    /// [`Self::unfolded`] uncached. The one column of a call, written
    /// `(call).column`, is the call, and so is the row `((call).column, ...)`
    /// of every column of a call in order. A call passing no argument to a
    /// helper [`Self::helper_body`] reads is the set its body selects, when
    /// the body selects one set expression that yields there what it yields
    /// to the caller. A call passing arguments keeps its spelling, so that a
    /// ladder still compares it with another call of its helper.
    fn read_unfolded(&self, set: &Expr) -> Result<Option<Expr>, LookupError> {
        let fields = match set {
            Expr::Tuple(fields) => fields.as_slice(),
            field => std::slice::from_ref(field),
        };
        if let Some((call, _)) = fields.first().and_then(call_field)
            && let Expr::Function(function_call) = call
        {
            let mut columns = Vec::with_capacity(fields.len());
            for field in fields {
                match call_field(field) {
                    Some((root, column)) if root == call => columns.push(identifier(column)),
                    _ => return Ok(None),
                }
            }
            let Some(function) = called(self.database, function_call)? else {
                return Ok(None);
            };
            let returned = function.returned_columns(self.database).map(|(name, _)| {
                normalize_identifier(name.name(), name.name_is_quoted()).into_owned()
            });
            return Ok(returned.eq(columns).then(|| call.clone()));
        }
        if !matches!(set, Expr::Function(call) if listed_arguments(call).is_some_and(|arguments| arguments.is_empty()))
        {
            return Ok(None);
        }
        let Some((function, body)) = self.helper_body(set)? else {
            return Ok(None);
        };
        let Some(members) = self.body_members(&body)? else {
            return Ok(None);
        };
        Ok(self
            .admissible(
                &members,
                function.security_mode() == FunctionSecurity::Definer,
            )?
            .then(|| members.into_owned()))
    }

    /// The sets each of whose values the set `set` yields, fully unfolded,
    /// cached by the set.
    fn parts_of(&self, set: &Expr) -> Result<Rc<[Expr]>, LookupError> {
        if let Some(cached) = self.parts.borrow().get(set) {
            return Ok(Rc::clone(cached));
        }
        let found: Rc<[Expr]> = self.read_parts(set)?.into();
        self.parts
            .borrow_mut()
            .insert(set.clone(), Rc::clone(&found));
        Ok(found)
    }

    /// [`Self::parts_of`] uncached, read from a helper [`Self::helper_body`]
    /// reads, from each arm [`yielding_arms`] finds in its body that selects
    /// one set expression yielding there what it yields to the caller.
    fn read_parts(&self, set: &Expr) -> Result<Vec<Expr>, LookupError> {
        let Some((function, body)) = self.helper_body(set)? else {
            return Ok(Vec::new());
        };
        let Some(arms) = yielding_arms(&body) else {
            return Ok(Vec::new());
        };
        let definer = function.security_mode() == FunctionSecurity::Definer;
        let mut parts = Vec::with_capacity(arms.len());
        for arm in arms {
            if let Some(members) = self.arm_members(arm)?
                && self.admissible(&members, definer)?
            {
                parts.push(fully_unfolded(&members, &mut |set| self.unfolded(set))?.into_owned());
            }
        }
        Ok(parts)
    }

    /// The helper the call `set` reaches, with the query its body runs for
    /// the call, when it is a set-returning `LANGUAGE sql` function that sets
    /// no parameter besides the search path, whose body names reach on that
    /// path what they reach on the schema's own, and the call passes an
    /// argument [`Self::binds`] admits for each input parameter, or leaves
    /// it to a default [`Self::binds`] admits, which
    /// the query reads in place of every reference to the parameter.
    pub(crate) fn helper_body(
        &self,
        set: &Expr,
    ) -> Result<Option<HelperBody<'a, DB>>, LookupError> {
        let Expr::Function(call) = set else {
            return Ok(None);
        };
        let Some(function) = called(self.database, call)? else {
            return Ok(None);
        };
        let Some(arguments) = defaulted_arguments(call, function) else {
            return Ok(None);
        };
        for argument in &arguments {
            if !self.binds(function, argument)? {
                return Ok(None);
            }
        }
        let arguments: Vec<Expr> = arguments.into_iter().cloned().collect();
        Ok(self
            .passed_body(function, &arguments)?
            .map(|body| (function, body)))
    }

    /// The query the set-returning `LANGUAGE sql` `function` runs, reading
    /// each of `arguments`, when there are any, in place of every reference
    /// to the parameter it is passed for, cached for the run, or `None` when
    /// it sets a parameter other than the search path, which may change what
    /// its expressions yield, a name in its body reaches another object on
    /// the search path it sets than on the schema's own, or [`bound_body`]
    /// binds no arguments.
    pub(crate) fn passed_body(
        &self,
        function: &DB::Function,
        arguments: &[Expr],
    ) -> Result<Option<Rc<Query>>, LookupError> {
        let address = ptr::from_ref(function).cast::<()>();
        if let Some(cached) = self
            .bodies
            .0
            .borrow()
            .get(&address)
            .and_then(|passed| passed.get(arguments))
        {
            return Ok(cached.clone());
        }
        let found = if arguments.is_empty() {
            self.read_body(function)?.map(Rc::new)
        } else {
            self.passed_body(function, &[])?.and_then(|body| {
                let arguments: Vec<&Expr> = arguments.iter().collect();
                bound_body(self.database, function, Query::clone(&body), &arguments).map(Rc::new)
            })
        };
        self.bodies
            .0
            .borrow_mut()
            .entry(address)
            .or_default()
            .insert(arguments.to_vec(), found.clone());
        Ok(found)
    }

    /// [`Self::passed_body`] uncached, for no arguments.
    fn read_body(&self, function: &DB::Function) -> Result<Option<Query>, LookupError> {
        if !sets_only_search_path(function) {
            return Ok(None);
        }
        let Some(body) = sql_set_body(self.database, function)? else {
            return Ok(None);
        };
        if let Some(path) = function.search_path(self.database)?
            && !resolves_alike(self.database, body.as_ref(), &path)?
        {
            return Ok(None);
        }
        Ok(Some(body.into_owned()))
    }

    /// `expression` with each call [`Self::scalar_value`] reads written as
    /// that value, itself unfolded in turn, or `None` when it makes no such
    /// call.
    ///
    /// # Errors
    ///
    /// Returns the lookup error reading a called helper raised.
    pub(crate) fn scalars_unfolded(
        &self,
        expression: &Expr,
    ) -> Result<Option<Rc<Expr>>, LookupError> {
        struct Unfolder<'s, 'a, DB: DatabaseLike> {
            sets: &'s HelperSets<'a, DB>,
            changed: bool,
        }

        impl<DB: DatabaseLike> VisitorMut for Unfolder<'_, '_, DB> {
            type Break = LookupError;

            fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<LookupError> {
                if let Expr::Function(call) = expression
                    && let Some(value) = self
                        .sets
                        .scalar_value(call)
                        .map_or_else(ControlFlow::Break, ControlFlow::Continue)?
                {
                    *expression = value;
                    self.changed = true;
                }
                ControlFlow::Continue(())
            }
        }

        if let Some(cached) = self.scalars.borrow().get(expression) {
            return Ok(cached.clone());
        }
        let mut unfolded = expression.clone();
        let mut visitor = Unfolder {
            sets: self,
            changed: false,
        };
        walk_mut(&mut unfolded, &mut visitor)
            .break_value()
            .map_or(Ok(()), Err)?;
        let found = visitor.changed.then(|| Rc::new(unfolded));
        self.scalars
            .borrow_mut()
            .insert(expression.clone(), found.clone());
        Ok(found)
    }

    /// The value `call` returns, as the one expression its helper's body
    /// selects with each argument [`Self::binds`] admits in place of its
    /// parameter, in parentheses. The helper is a `LANGUAGE sql` function
    /// returning no set, not `VOLATILE`, setting no parameter besides the
    /// search path, on which its body's names reach what they reach on the
    /// schema's own. The expression reads no subquery, takes the type the
    /// call returns and yields to the caller what it yields in the body, as
    /// [`Self::admissible`] reads it.
    fn scalar_value(&self, call: &Function) -> Result<Option<Expr>, LookupError> {
        let Some(function) = called(self.database, call)? else {
            return Ok(None);
        };
        let address = ptr::from_ref(function);
        if function.returns_set()
            || function.volatility() == FunctionBehavior::Volatile
            || !sets_only_search_path(function)
            || self.unfolding.borrow().contains(&address)
        {
            return Ok(None);
        }
        let Some(arguments) = defaulted_arguments(call, function) else {
            return Ok(None);
        };
        for argument in &arguments {
            if !self.binds(function, argument)? {
                return Ok(None);
            }
        }
        let Some(body) = sql_query_body(self.database, function)? else {
            return Ok(None);
        };
        if let Some(path) = function.search_path(self.database)?
            && !resolves_alike(self.database, body.as_ref(), &path)?
        {
            return Ok(None);
        }
        let body = if arguments.is_empty() {
            body
        } else {
            match bound_body(self.database, function, body.into_owned(), &arguments) {
                Some(bound) => Cow::Owned(bound),
                None => return Ok(None),
            }
        };
        let Some(value) = selected_expression(&body).map(normalized) else {
            return Ok(None);
        };
        if holds_subquery(&value)
            || !returns_type_of(
                self.database,
                &value,
                &ExpressionScope::FunctionBody(function),
                &Expr::Function(call.clone()),
                &ExpressionScope::Empty,
            )
            || !self.admissible(
                &value,
                function.security_mode() == FunctionSecurity::Definer,
            )?
        {
            return Ok(None);
        }
        self.unfolding.borrow_mut().push(address);
        let unfolded = self.scalars_unfolded(&value);
        self.unfolding.borrow_mut().pop();
        let value = match unfolded? {
            Some(unfolded) => unfolded.as_ref().clone(),
            None => value,
        };
        Ok(Some(Expr::Nested(Box::new(value))))
    }

    /// The expression yielding the rows of `query`, when it declares no
    /// `WITH`, limits nothing and runs one arm [`Self::arm_members`] reads.
    fn body_members<'q>(&self, query: &'q Query) -> Result<Option<Cow<'q, Expr>>, LookupError> {
        if query.with.is_some() || !limits_nothing(query) {
            return Ok(None);
        }
        self.arm_members(&query.body)
    }

    /// The expression yielding the rows of the arm `arm`, as
    /// [`Self::renamed_columns`] reads a select projecting the columns of a
    /// call under an alias listing column names, and [`select_members`] or
    /// [`projected_row`] reads any other select.
    fn arm_members<'q>(&self, arm: &'q SetExpr) -> Result<Option<Cow<'q, Expr>>, LookupError> {
        match arm {
            SetExpr::Select(select) => {
                if let Some(aliased) = aliased_columns(select)
                    && !aliased.1.columns.is_empty()
                {
                    return Ok(self.renamed_columns(select, aliased)?.map(Cow::Owned));
                }
                if let Some(members) = select_members(select) {
                    return Ok(Some(members));
                }
                Ok(projected_row(select).map(Cow::Owned))
            }
            SetExpr::Query(query) => self.body_members(query),
            _ => Ok(None),
        }
    }

    /// The expression yielding the rows of `select`, which reads `call` alone
    /// under `alias` and projects the columns `projected` through it, when the
    /// call returns a set, `alias` renames its leading columns and `select`
    /// filters nothing.
    /// Each projected name stands for the column the call declares at the
    /// position the alias exposes that name, so one projected column reads
    /// as `(call).column` and several as the row [`projected_row`] writes.
    /// A call returning a set of a built-in scalar yields its own rows when
    /// the alias names its one column and `select` projects it.
    fn renamed_columns(
        &self,
        select: &Select,
        (call, alias, projected): (Function, &TableAlias, Vec<String>),
    ) -> Result<Option<Expr>, LookupError> {
        if !filters_nothing(select) {
            return Ok(None);
        }
        let Some(function) =
            called(self.database, &call)?.filter(|function| function.returns_set())
        else {
            return Ok(None);
        };
        let declared: Vec<String> = function
            .returned_columns(self.database)
            .map(|(name, _)| normalize_identifier(name.name(), name.name_is_quoted()).into_owned())
            .collect();
        let renamed = alias.columns.iter().map(|column| {
            normalize_identifier(&column.name.value, column.name.quote_style.is_some())
        });
        if declared.is_empty() {
            let scalar = function
                .return_type_name(self.database)
                .as_deref()
                .and_then(|name| name.strip_prefix("SETOF "))
                .is_some_and(|element| scalar_family(element).is_some());
            return Ok((scalar && renamed.eq(projected.iter().map(String::as_str)))
                .then_some(Expr::Function(call)));
        }
        let Some(kept) = declared.get(alias.columns.len()..) else {
            return Ok(None);
        };
        let exposed: Vec<Cow<'_, str>> = renamed
            .chain(kept.iter().map(|name| Cow::Borrowed(name.as_str())))
            .collect();
        let call = Expr::Function(call);
        let mut columns = Vec::with_capacity(projected.len());
        for name in &projected {
            let mut positions = exposed
                .iter()
                .enumerate()
                .filter(|(_, exposed)| exposed.as_ref() == name.as_str());
            let (Some((position, _)), None) = (positions.next(), positions.next()) else {
                return Ok(None);
            };
            columns.push(column_of(call.clone(), &declared[position]));
        }
        Ok(Some(match <[Expr; 1]>::try_from(columns) {
            Ok([column]) => column,
            Err(columns) => Expr::Tuple(columns),
        }))
    }

    /// Whether `expression`, read in the body of a helper, yields there
    /// what it yields to the caller of the helper. A body that runs as its
    /// owner, as `definer` tells, reads no table in it and calls only
    /// definers, invokers [`Self::is_role_independent`] admits and built-ins
    /// that read neither the role nor its privileges, in an expression or as
    /// a `FROM` item.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving a call raised.
    pub(crate) fn admissible(&self, expression: &Expr, definer: bool) -> Result<bool, LookupError> {
        Ok(!stopped(walk(
            expression,
            &mut Inadmissible {
                sets: self,
                definer,
                call_name: None,
            },
        ))?)
    }

    /// Whether the body of `function` may read `argument` in place of its
    /// parameter, as [`Self::is_invariant`] admits, or as `NULL` when the
    /// argument is `NULL` and `function` is called on `NULL` input.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving a call raised.
    pub(crate) fn binds(
        &self,
        function: &DB::Function,
        argument: &Expr,
    ) -> Result<bool, LookupError> {
        if matches!(literal(argument), Some(Value::Null)) {
            return Ok(function.null_input_behavior() == FunctionCalledOnNull::CalledOnNullInput);
        }
        self.is_invariant(argument)
    }

    /// Whether the argument `argument` yields one value wherever the
    /// statement passing it reads it, so that the body of a helper may read
    /// it in place of its parameter. It is a literal other than `NULL`, or
    /// reads no column, parameter or subquery, runs no volatile function
    /// and is [`Self::admissible`] in a definer.
    ///
    /// # Errors
    ///
    /// Returns the lookup error resolving a call raised.
    pub(crate) fn is_invariant(&self, argument: &Expr) -> Result<bool, LookupError> {
        if let Some(value) = literal(argument) {
            return Ok(!matches!(value, Value::Null | Value::Placeholder(_)));
        }
        if reads_column_or_parameter(argument) || holds_subquery(argument) {
            return Ok(false);
        }
        Ok(!runs_volatile_in(
            self.database,
            &ExpressionScope::Empty,
            IdentifierCase::Folded,
            argument,
        )? && self.admissible(argument, true)?)
    }

    /// Whether `call`, passing `arguments`, reaches only functions a body
    /// running as its owner, as `definer` tells, may call for
    /// [`Self::admissible`].
    fn admits_call<'c>(
        &self,
        call: impl Into<WrittenCall<'c>>,
        arguments: Option<&[FunctionArg]>,
        definer: bool,
    ) -> Result<bool, LookupError> {
        let called: Vec<&'a DB::Function> = self
            .database
            .functions_reached_by(call, IdentifierCase::Folded)?
            .collect();
        if called.is_empty() {
            return Ok(false);
        }
        for function in called {
            let admitted = if is_builtin(self.database, function) {
                !(definer && reads_role(&function.stored_name(), arguments))
            } else {
                !definer
                    || function.security_mode() == FunctionSecurity::Definer
                    || self.is_role_independent(function)?
            };
            if !admitted {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the invoker `function` yields inside a definer what it yields
    /// to the definer's caller, cached by the function. Its `LANGUAGE sql`
    /// body is one query [`Self::admissible`] in a definer, it sets no
    /// parameter besides the search path, and names in its body reach on
    /// that path what they reach on the schema's own.
    fn is_role_independent(&self, function: &'a DB::Function) -> Result<bool, LookupError> {
        let address = ptr::from_ref(function);
        if let Some(known) = self.role_independent.borrow().get(&address) {
            return Ok(*known);
        }
        // A body reaching the function again is refused while it is read.
        self.role_independent.borrow_mut().insert(address, false);
        let independent = sets_only_search_path(function)
            && match sql_query_body(self.database, function)? {
                Some(body) => {
                    function
                        .search_path(self.database)?
                        .map_or(Ok(true), |path| {
                            resolves_alike(self.database, body.as_ref(), &path)
                        })?
                        && !stopped(walk(
                            body.as_ref(),
                            &mut Inadmissible {
                                sets: self,
                                definer: true,
                                call_name: None,
                            },
                        ))?
                }
                None => false,
            };
        self.role_independent
            .borrow_mut()
            .insert(address, independent);
        Ok(independent)
    }
}

/// Stops at the first table or call [`HelperSets::admissible`] refuses.
struct Inadmissible<'s, 'a, DB: DatabaseLike> {
    sets: &'s HelperSets<'a, DB>,
    definer: bool,
    /// The name of the `FROM` item last met as a call, which the walk visits
    /// as a relation next.
    call_name: Option<*const ObjectName>,
}

impl<DB: DatabaseLike> Visitor for Inadmissible<'_, '_, DB> {
    type Break = Option<LookupError>;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        let Expr::Function(function) = expression else {
            return ControlFlow::Continue(());
        };
        if is_keyword_function(function) {
            return ControlFlow::Continue(());
        }
        let arguments = match &function.args {
            FunctionArguments::List(list) => Some(list.args.as_slice()),
            // `ARRAY(SELECT ...)` constructs an array, calling nothing beyond
            // the calls its subquery holds, which the walk visits.
            FunctionArguments::Subquery(_)
                if function.name.to_string().eq_ignore_ascii_case("array") =>
            {
                return ControlFlow::Continue(());
            }
            _ => None,
        };
        stop_on(
            self.sets
                .admits_call(function, arguments, self.definer)
                .map(|admitted| !admitted),
        )
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        let (TableFactor::Table {
            name,
            args: Some(TableFunctionArgs {
                args: arguments, ..
            }),
            ..
        }
        | TableFactor::Function {
            name,
            args: arguments,
            ..
        }) = factor
        else {
            return ControlFlow::Continue(());
        };
        let Some(call) = WrittenCall::relation(factor) else {
            return ControlFlow::Continue(());
        };
        self.call_name = Some(ptr::from_ref(name));
        stop_on(
            self.sets
                .admits_call(call, Some(arguments.as_slice()), self.definer)
                .map(|admitted| !admitted),
        )
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        if self.definer && self.call_name != Some(ptr::from_ref(relation)) {
            ControlFlow::Break(None)
        } else {
            ControlFlow::Continue(())
        }
    }
}

/// The call and the column `field` names, written `(call).column`.
fn call_field(field: &Expr) -> Option<(&Expr, &Ident)> {
    if let Expr::CompoundFieldAccess { root, access_chain } = field
        && let (Expr::Nested(call), [AccessExpr::Dot(Expr::Identifier(column))]) =
            (root.as_ref(), access_chain.as_slice())
    {
        Some((call, column))
    } else {
        None
    }
}

/// `body`, the query `function` runs, with every reference to an input
/// parameter, by name or as `$n`, replaced by the argument `arguments` holds
/// for it, or `None` when the schema cannot resolve the body's relations,
/// settle whether a name references a parameter or a column, or a
/// placeholder names no parameter.
pub(crate) fn bound_body<DB: DatabaseLike>(
    database: &DB,
    function: &DB::Function,
    body: Query,
    arguments: &[&Expr],
) -> Option<Query> {
    let mut statement = Statement::Query(Box::new(body));
    // The argument standing for each name or placeholder that references a
    // parameter, in the order the walks below meet them, since both meet
    // these leaves in the same order.
    let mut references: Vec<Option<&Expr>> = Vec::new();
    let settled = ExpressionContext::for_statement(
        &statement,
        &ExpressionScope::FunctionBody(function),
        database,
        IdentifierCase::AsWritten,
    )
    .is_ok_and(|context| {
        walk_expressions(&statement, |expression| {
            let ordinal = match expression {
                Expr::Value(_) => parameter_ordinal(expression),
                Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                    match context.reference(expression) {
                        Ok(Some((ColumnDefinition::Parameter { ordinal, .. }, _))) => Some(ordinal),
                        Ok(_) => None,
                        Err(_) => return ControlFlow::Break(()),
                    }
                }
                _ => return ControlFlow::Continue(()),
            };
            match ordinal.map(|ordinal| arguments.get(ordinal)) {
                Some(None) => return ControlFlow::Break(()),
                Some(Some(argument)) => references.push(Some(*argument)),
                None => references.push(None),
            }
            ControlFlow::Continue(())
        })
        .is_continue()
    });
    if settled {
        let mut met = references.into_iter();
        let _ = walk_expressions_mut(&mut statement, |expression| {
            if matches!(
                expression,
                Expr::Value(_) | Expr::Identifier(_) | Expr::CompoundIdentifier(_)
            ) && let Some(argument) = met.next().flatten()
            {
                *expression = argument.clone();
            }
            ControlFlow::<()>::Continue(())
        });
    }
    match statement {
        Statement::Query(body) if settled => Some(*body),
        _ => None,
    }
}

/// The arms whose every row the query `query` returns: the arms seeding the
/// walk [`recursive_walk`] reads, or the arms the body of a query declaring
/// no `WITH` and limiting nothing joins by `UNION`, or that body alone.
pub(crate) fn yielding_arms(query: &Query) -> Option<Vec<&SetExpr>> {
    if let Some(walk) = recursive_walk(query) {
        return Some(walk.seeds);
    }
    let mut arms = Vec::new();
    (query.with.is_none() && limits_nothing(query) && union_arms(&query.body, &mut arms))
        .then_some(arms)
}

/// A walk a recursive `WITH` item runs, with the arms seeding it and the arm
/// stepping from its rows.
pub(crate) struct RecursiveWalk<'q> {
    /// The name of the item and the columns it declares.
    pub(crate) alias: &'q TableAlias,
    /// The arms left of the last top-level `UNION` of the item.
    pub(crate) seeds: Vec<&'q SetExpr>,
    /// The arm right of it.
    pub(crate) step: &'q SetExpr,
}

/// The walk `query` runs, when it is `WITH RECURSIVE walk AS (<seed arms>
/// UNION <step>)` reselecting every column of the walk in order, without
/// filtering or limiting it. PostgreSQL returns every row of the seed arms,
/// and the step only adds rows.
pub(crate) fn recursive_walk(query: &Query) -> Option<RecursiveWalk<'_>> {
    let with = query.with.as_ref().filter(|with| with.recursive)?;
    let SetExpr::Select(outer) = query.body.as_ref() else {
        return None;
    };
    let walk = with
        .cte_tables
        .iter()
        .find(|walk| reselects(outer, &walk.alias))?;
    if !limits_nothing(query)
        || !filters_nothing(outer)
        || walk.from.is_some()
        || walk.query.with.is_some()
        || !limits_nothing(&walk.query)
    {
        return None;
    }
    let SetExpr::SetOperation {
        op: SetOperator::Union,
        set_quantifier,
        left,
        right,
    } = walk.query.body.as_ref()
    else {
        return None;
    };
    let mut seeds = Vec::new();
    (positional(*set_quantifier) && union_arms(left, &mut seeds)).then_some(RecursiveWalk {
        alias: &walk.alias,
        seeds,
        step: right,
    })
}

/// Collects into `arms` the arms of `body` that `UNION` joins, or returns
/// false when one joins them by name.
fn union_arms<'q>(body: &'q SetExpr, arms: &mut Vec<&'q SetExpr>) -> bool {
    match body {
        SetExpr::SetOperation {
            op: SetOperator::Union,
            set_quantifier,
            left,
            right,
        } => positional(*set_quantifier) && union_arms(left, arms) && union_arms(right, arms),
        arm => {
            arms.push(arm);
            true
        }
    }
}

/// Whether a set operation under `quantifier` pairs columns by position.
fn positional(quantifier: SetQuantifier) -> bool {
    matches!(
        quantifier,
        SetQuantifier::None | SetQuantifier::All | SetQuantifier::Distinct
    )
}

/// Whether `select` reads the walk `walk` names alone and projects each of
/// its columns once, in order, as `*` or by the names `walk` lists or the
/// alias it reads the walk under renames them to.
fn reselects(select: &Select, walk: &TableAlias) -> bool {
    let [from] = select.from.as_slice() else {
        return false;
    };
    let TableFactor::Table {
        name,
        alias,
        args: None,
        version: None,
        with_ordinality: false,
        sample: None,
        ..
    } = &from.relation
    else {
        return false;
    };
    let walked = identifier(&walk.name);
    let renamed = alias
        .as_ref()
        .map_or(&[][..], |alias| alias.columns.as_slice());
    if !from.joins.is_empty()
        || !matches!(name.0.as_slice(), [part] if part.as_ident().map(identifier).as_ref() == Some(&walked))
        || renamed.len() > walk.columns.len()
    {
        return false;
    }
    let exposed = alias.as_ref().map(|alias| identifier(&alias.name));
    let exposed = exposed.as_ref().unwrap_or(&walked);
    match select.projection.as_slice() {
        [SelectItem::Wildcard(options)] => *options == WildcardAdditionalOptions::default(),
        items => {
            let columns = renamed.iter().chain(&walk.columns[renamed.len()..]);
            !walk.columns.is_empty()
                && items.len() == walk.columns.len()
                && items.iter().zip(columns).all(|(item, column)| {
                    let named = match item {
                        SelectItem::UnnamedExpr(Expr::Identifier(named))
                        | SelectItem::ExprWithAlias {
                            expr: Expr::Identifier(named),
                            ..
                        } => Some(named),
                        SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts))
                        | SelectItem::ExprWithAlias {
                            expr: Expr::CompoundIdentifier(parts),
                            ..
                        } => parts
                            .split_last()
                            .filter(|(_, qualifier)| {
                                matches!(qualifier, [relation] if identifier(relation) == *exposed)
                            })
                            .map(|(named, _)| named),
                        _ => None,
                    };
                    named.is_some_and(|named| identifier(named) == identifier(&column.name))
                })
        }
    }
}

/// Whether the built-in `name`, called passing `arguments`, reads the acting
/// role, its privileges or the search path, which differ inside a definer
/// that sets it.
fn reads_role(name: &str, arguments: Option<&[FunctionArg]>) -> bool {
    name.starts_with("has_")
        || matches!(
            name,
            "pg_has_role"
                | "row_security_active"
                | "current_user"
                | "current_role"
                | "user"
                | "session_user"
                | "current_schema"
                | "current_schemas"
        )
        || (name == "current_setting"
            && !matches!(
                arguments.and_then(<[FunctionArg]>::first),
                Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(value))))
                    if matches!(&value.value, Value::SingleQuotedString(setting) if !setting.eq_ignore_ascii_case("search_path"))
            ))
}

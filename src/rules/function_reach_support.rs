//! Whether a statement or an expression reaches something a rule looks for,
//! directly or through the SQL and PL/pgSQL bodies of the functions it calls.

use sql_traits::utils::walk::Walk;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    ops::ControlFlow,
};

use sql_traits::{
    errors::LookupError,
    structs::FunctionBody,
    traits::{CatalogOrigin, DatabaseLike, FunctionLike, PolicyLike, TableLike},
    utils::identifier_resolution::normalize_identifier,
    utils::walk::walk,
};
use sqlparser::{
    ast::{
        Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, ObjectName,
        ObjectNamePart, Statement, Value, ValueWithSpan, Visitor,
    },
    dialect::PostgreSqlDialect,
    tokenizer::{Token, Tokenizer},
};

use crate::{engine::Engine, rules::grant_support::schema_of, traits::reporter::signature};

/// Whether the database's own catalog supplies `function`.
pub(crate) fn is_builtin<DB: DatabaseLike>(database: &DB, function: &DB::Function) -> bool {
    function.origin(database) == CatalogOrigin::Builtin
}

/// Whether a bound root reaches `target` through its callees.
pub(crate) fn reaches_function<DB: DatabaseLike>(
    database: &DB,
    root: &DB::Function,
    target: &DB::Function,
) -> Result<bool, LookupError> {
    visit_reachable(database, vec![root], |function| function == target)
}

/// Every function `root` reaches through its callees, itself included, in
/// first-reached order.
pub(crate) fn reachable_functions<'db, DB: DatabaseLike>(
    database: &'db DB,
    root: &'db DB::Function,
) -> Result<Vec<&'db DB::Function>, LookupError> {
    let mut functions = Vec::new();
    visit_reachable(database, vec![root], |function| {
        functions.push(function);
        false
    })?;
    Ok(functions)
}

/// Visits each reachable function once, stopping when the visitor returns `true`.
fn visit_reachable<'database, DB: DatabaseLike>(
    database: &'database DB,
    mut pending: Vec<&'database DB::Function>,
    mut visit: impl FnMut(&'database DB::Function) -> bool,
) -> Result<bool, LookupError> {
    let mut visited = HashSet::new();
    while let Some(function) = pending.pop() {
        if !visited.insert(function) {
            continue;
        }
        if visit(function) {
            return Ok(true);
        }
        if is_builtin(database, function) {
            continue;
        }
        match function.referenced_functions(database) {
            Ok(called) => pending.extend(called),
            Err(error) if super::function_rules::unreadable_body(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// The user functions reachable from the schema's policies.
pub(crate) fn policy_functions<DB: DatabaseLike>(
    database: &DB,
) -> Result<Vec<&DB::Function>, LookupError> {
    let mut pending = Vec::new();
    for table in database.tables() {
        for policy in table.policies(database)? {
            let mut calls = PolicyCalls {
                database,
                policy,
                pending: &mut pending,
            };
            for (_, expression) in super::policy_support::walked_clauses(database, policy)? {
                if let Some(expression) = expression {
                    walk(expression, &mut calls)
                        .break_value()
                        .map_or(Ok(()), Err)?;
                }
            }
        }
    }
    let mut functions = Vec::new();
    visit_reachable(database, pending, |function| {
        if !is_builtin(database, function) {
            functions.push(function);
        }
        false
    })?;
    Ok(functions)
}

/// Collects the functions directly called by a policy.
struct PolicyCalls<'database, 'pending, DB: DatabaseLike> {
    database: &'database DB,
    policy: &'database DB::Policy,
    pending: &'pending mut Vec<&'database DB::Function>,
}

impl<DB: DatabaseLike> Visitor for PolicyCalls<'_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(call) = expression {
            match self.policy.functions_reached_by(call, self.database) {
                Ok(functions) => self.pending.extend(functions),
                Err(error) => return ControlFlow::Break(error),
            }
        }
        ControlFlow::Continue(())
    }
}

/// Whether `function` calls the catalog function `known`, unqualified, in
/// `pg_catalog` or in `pg_catalog` of a named database.
pub(crate) fn calls_catalog(function: &Function, known: &str) -> bool {
    names_catalog(&function.name, known)
}

/// The PostgreSQL functions its grammar spells as keywords, which no
/// qualification or quoting reaches because `pg_proc` holds none of them.
const POSTGRESQL_KEYWORD_FUNCTIONS: [&str; 9] = [
    "coalesce",
    "current_date",
    "current_time",
    "current_timestamp",
    "greatest",
    "least",
    "localtime",
    "localtimestamp",
    "nullif",
];

/// Whether `function` is one of the expressions PostgreSQL's grammar spells
/// as a keyword call, such as `NULLIF`, which reaches no function and runs
/// nothing besides its arguments.
pub(crate) fn is_keyword_function(function: &Function) -> bool {
    POSTGRESQL_KEYWORD_FUNCTIONS
        .iter()
        .any(|known| calls_builtin(function, known, Engine::PostgreSql))
}

/// Whether `function` calls the built-in function `known` of `engine`. On
/// PostgreSQL that is a catalog function, or a keyword function such as
/// `NULLIF` written unqualified and unquoted. On SQLite it is an
/// unqualified name in any case and quoting.
pub(crate) fn calls_builtin(function: &Function, known: &str, engine: Engine) -> bool {
    let unqualified = match function.name.0.as_slice() {
        [ObjectNamePart::Identifier(named)] => Some(named),
        _ => None,
    };
    match engine {
        Engine::PostgreSql if POSTGRESQL_KEYWORD_FUNCTIONS.contains(&known) => unqualified
            .is_some_and(|named| {
                named.quote_style.is_none() && named.value.eq_ignore_ascii_case(known)
            }),
        Engine::PostgreSql => calls_catalog(function, known),
        Engine::Sqlite => unqualified.is_some_and(|named| named.value.eq_ignore_ascii_case(known)),
    }
}

/// The arguments of `call` when PostgreSQL's grammar reads it as the
/// expression `keyword`, which it does for a bare unquoted name such as
/// `coalesce` or `nullif`, rather than as a call to a function. `None` when
/// an argument is no plain expression, as a whole row `t.*` is.
pub(crate) fn keyword_arguments<'c>(
    call: &'c Function,
    keyword: &str,
) -> Option<impl Iterator<Item = &'c Expr>> {
    let FunctionArguments::List(list) = &call.args else {
        return None;
    };
    let readable = |argument: &'c FunctionArg| match argument {
        FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) => Some(argument),
        _ => None,
    };
    (calls_builtin(call, keyword, Engine::PostgreSql)
        && list
            .args
            .iter()
            .all(|argument| readable(argument).is_some()))
    .then(|| list.args.iter().filter_map(readable))
}

/// Whether `name` names the catalog object `known`, unqualified, in
/// `pg_catalog` or in `pg_catalog` of a named database.
pub(crate) fn names_catalog(name: &ObjectName, known: &str) -> bool {
    let named = match name.0.as_slice() {
        [ObjectNamePart::Identifier(named)] => named,
        [
            ObjectNamePart::Identifier(schema),
            ObjectNamePart::Identifier(named),
        ]
        | [
            ObjectNamePart::Identifier(_),
            ObjectNamePart::Identifier(schema),
            ObjectNamePart::Identifier(named),
        ] if spelled(&schema.value, schema.quote_style.is_some(), "pg_catalog") => named,
        _ => return false,
    };
    spelled(&named.value, named.quote_style.is_some(), known)
}

/// Whether the body tokens ending at `at` name the catalog function
/// `known`, as `known`, `pg_catalog.known` or `database.pg_catalog.known`.
pub(crate) fn tokens_name_catalog(tokens: &[&Token], at: usize, known: &str) -> bool {
    let Some(Token::Word(named)) = tokens.get(at) else {
        return false;
    };
    let qualifier = |end: usize| match end.checked_sub(2) {
        Some(start) => match (tokens[start], tokens[start + 1]) {
            (Token::Word(word), Token::Period) => Some(word),
            _ => None,
        },
        None => None,
    };
    spelled(&named.value, named.quote_style.is_some(), known)
        && qualifier(at).is_none_or(|schema| {
            spelled(&schema.value, schema.quote_style.is_some(), "pg_catalog")
                && qualifier(at - 2).is_none_or(|_| qualifier(at - 4).is_none())
        })
}

/// Whether the identifier `value`, `quoted` or not, names the lowercase
/// catalog name `known`.
fn spelled(value: &str, quoted: bool, known: &str) -> bool {
    if quoted {
        value == known
    } else {
        value.eq_ignore_ascii_case(known)
    }
}

/// The last part of a name and the schema before it, if any.
pub(crate) fn split(name: &ObjectName) -> Option<(Option<&str>, &str)> {
    let mut parts = name.0.iter().rev();
    let last = parts.next()?.as_ident()?;
    let schema = parts
        .next()
        .and_then(|part| part.as_ident())
        .map(|ident| ident.value.as_str());
    Some((schema, last.value.as_str()))
}

/// The arguments `function` passes, none for a call written without
/// parentheses such as `CURRENT_USER`.
pub(crate) fn call_arguments(function: &Function) -> &[FunctionArg] {
    match &function.args {
        FunctionArguments::List(list) => &list.args,
        _ => &[],
    }
}

/// The string literal a call passes as its first argument.
pub(crate) fn literal_key(function: &Function) -> Option<&str> {
    if let FunctionArguments::List(list) = &function.args
        && let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(ValueWithSpan {
            value: Value::SingleQuotedString(key),
            ..
        })))) = list.args.first()
    {
        return Some(key);
    }
    None
}

/// Whether `function` calls the function named `name`, in any schema.
pub(crate) fn calls(function: &Function, name: &str) -> bool {
    split(&function.name).is_some_and(|(_, called)| called.eq_ignore_ascii_case(name))
}

/// The number of arguments of the call whose opening parenthesis starts
/// `tokens`.
pub(crate) fn token_arguments(tokens: &[&Token]) -> usize {
    let mut depth = 0_usize;
    let mut arguments = 0;
    for token in tokens {
        match token {
            Token::LParen => {
                arguments = arguments.max(usize::from(depth == 1));
                depth += 1;
            }
            Token::RParen if depth == 1 => break,
            Token::RParen => depth -= 1,
            Token::Comma if depth == 1 => arguments += 1,
            _ => arguments = arguments.max(usize::from(depth == 1)),
        }
    }
    arguments
}

/// What a rule looks for, beyond calls to the functions that reach it.
pub(crate) trait Sought {
    /// What one occurrence is.
    type Found;

    /// The occurrence a parsed expression is itself, if any. A call that is
    /// not one is followed into the function it reaches.
    fn expression(&self, expression: &Expr) -> Option<Self::Found>;

    /// The occurrence a parsed statement is itself, if any.
    fn statement(&self, statement: &Statement) -> Option<Self::Found>;

    /// Whether the body tokens starting at `at` hold an occurrence, or
    /// `None` when they hold nothing the rule looks for, so a call there is
    /// followed into the function it reaches.
    fn tokens(&self, tokens: &[&Token], at: usize) -> Option<bool>;

    /// The occurrence a call to a function that reaches one stands for.
    fn call(&self) -> Self::Found;
}

/// Follows calls into the bodies of the functions they reach, remembering
/// each function's answer by its identity.
pub(crate) struct Reach<'db, DB: DatabaseLike, S> {
    database: &'db DB,
    sought: S,
    reached: HashMap<String, bool>,
}

impl<'db, DB: DatabaseLike, S: Sought> Reach<'db, DB, S> {
    pub(crate) fn new(database: &'db DB, sought: S) -> Self {
        Self {
            database,
            sought,
            reached: HashMap::new(),
        }
    }

    /// The occurrences in `node`, rendered, with what each one is: those it
    /// holds and the calls to functions that reach one.
    pub(crate) fn occurrences<V: Walk + ?Sized>(&mut self, node: &V) -> Vec<(String, S::Found)> {
        let mut occurrences = Occurrences {
            reach: self,
            found: Vec::new(),
        };
        let _ = walk(node, &mut occurrences);
        occurrences.found
    }

    /// Whether the function a call to `name` with `arguments` arguments
    /// reaches holds an occurrence. A call without a schema reaches the first
    /// schema on the search path that holds a function of that name
    /// accepting that many arguments.
    fn calls_reaching(&mut self, schema: Option<&str>, name: &str, arguments: usize) -> bool {
        let database = self.database;
        let declared_in = |function: &DB::Function, schema: &str| {
            schema_of(database, function.target_name().schema().map(Cow::Borrowed))
                .eq_ignore_ascii_case(schema)
        };
        let named: Vec<&DB::Function> = database
            .functions()
            .filter(|function| {
                function.name().eq_ignore_ascii_case(name)
                    && function.accepts_argument_count(arguments)
            })
            .collect();
        let schema = schema.map(Cow::Borrowed).or_else(|| {
            database
                .search_path()
                .map(|(path, quoted)| normalize_identifier(path, quoted))
                .find(|path| named.iter().any(|function| declared_in(function, path)))
        });
        named
            .into_iter()
            .filter(|function| {
                schema
                    .as_deref()
                    .is_some_and(|schema| declared_in(function, schema))
            })
            .any(|function| self.reaches(function))
    }

    /// Whether a function's body holds an occurrence, directly or through
    /// the functions it calls.
    fn reaches(&mut self, function: &DB::Function) -> bool {
        let identity = format!(
            "{}.{}",
            schema_of(
                self.database,
                function.target_name().schema().map(Cow::Borrowed)
            ),
            signature(function, self.database)
        );
        if let Some(reaches) = self.reached.get(&identity) {
            return *reaches;
        }
        self.reached.insert(identity.clone(), false);
        let reaches = match function.written_body() {
            Some(FunctionBody::Text(body)) => self.body_reaches(body),
            Some(FunctionBody::Statements(statements)) => statements
                .iter()
                .any(|statement| self.node_reaches(statement)),
            Some(FunctionBody::Expression(expression)) => self.node_reaches(expression),
            Some(FunctionBody::Select(select)) => self.node_reaches(select),
            Some(
                FunctionBody::Return(_)
                | FunctionBody::Atomic(_)
                | FunctionBody::BoundDefinition(_),
            )
            | None => {
                function
                    .body_expression(self.database)
                    .ok()
                    .flatten()
                    .is_some_and(|body| self.node_reaches(body.as_ref()))
                    || function
                        .atomic_statements(self.database)
                        .ok()
                        .flatten()
                        .is_some_and(|statements| {
                            statements
                                .iter()
                                .any(|statement| self.node_reaches(statement))
                        })
            }
        };
        self.reached.insert(identity, reaches);
        reaches
    }

    /// Whether a parsed body holds an occurrence.
    fn node_reaches<V: Walk + ?Sized>(&mut self, node: &V) -> bool {
        !self.occurrences(node).is_empty()
    }

    /// Whether a function body, in SQL or PL/pgSQL, holds an occurrence,
    /// read as tokens so either language is covered.
    fn body_reaches(&mut self, body: &str) -> bool {
        let tokens = Tokenizer::new(&PostgreSqlDialect {}, body)
            .tokenize()
            .unwrap_or_default();
        let tokens: Vec<&Token> = tokens
            .iter()
            .filter(|token| !matches!(token, Token::Whitespace(_)))
            .collect();
        (0..tokens.len()).any(|at| self.reaches_at(&tokens, at))
    }

    /// Whether the body tokens starting at `at` hold an occurrence or call a
    /// function that reaches one.
    fn reaches_at(&mut self, tokens: &[&Token], at: usize) -> bool {
        if let Some(found) = self.sought.tokens(tokens, at) {
            return found;
        }
        let Some(Token::Word(word)) = tokens.get(at) else {
            return false;
        };
        let rest = &tokens[at + 1..];
        if !matches!(rest.first(), Some(Token::LParen)) {
            return false;
        }
        let schema = match at
            .checked_sub(2)
            .map(|before| (tokens[before], tokens[at - 1]))
        {
            Some((Token::Word(schema), Token::Period)) => Some(schema.value.as_str()),
            _ => None,
        };
        self.calls_reaching(schema, &word.value, token_arguments(rest))
    }
}

/// Collects the occurrences of a statement or expression.
struct Occurrences<'r, 'db, DB: DatabaseLike, S: Sought> {
    reach: &'r mut Reach<'db, DB, S>,
    found: Vec<(String, S::Found)>,
}

impl<DB: DatabaseLike, S: Sought> Visitor for Occurrences<'_, '_, DB, S> {
    type Break = ();

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<()> {
        if let Some(found) = self.reach.sought.statement(statement) {
            self.found.push((statement.to_string(), found));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        let found = self.reach.sought.expression(expression).or_else(|| {
            let Expr::Function(function) = expression else {
                return None;
            };
            let (schema, name) = split(&function.name)?;
            let arguments = call_arguments(function).len();
            self.reach
                .calls_reaching(schema, name, arguments)
                .then(|| self.reach.sought.call())
        });
        if let Some(found) = found {
            self.found.push((expression.to_string(), found));
        }
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::{ast::Expr, dialect::PostgreSqlDialect, parser::Parser};

    use super::calls_catalog;

    /// The expression the SQL `sql` writes.
    fn expression(sql: &str) -> Expr {
        Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .and_then(|mut parser| parser.parse_expr())
            .expect("the expression parses")
    }

    #[test]
    fn a_catalog_call_is_matched_as_postgresql_folds_its_name() {
        for (sql, calls) in [
            ("strpos(a, b)", true),
            ("STRPOS(a, b)", true),
            ("pg_catalog.strpos(a, b)", true),
            ("PG_CATALOG.strpos(a, b)", true),
            ("\"pg_catalog\".\"strpos\"(a, b)", true),
            ("\"STRPOS\"(a, b)", false),
            ("\"PG_CATALOG\".strpos(a, b)", false),
            ("public.strpos(a, b)", false),
            ("postgres.pg_catalog.strpos(a, b)", true),
            ("postgres.public.strpos(a, b)", false),
            ("postgres.\"PG_CATALOG\".strpos(a, b)", false),
            ("cluster.postgres.pg_catalog.strpos(a, b)", false),
            ("position(a, b)", false),
        ] {
            assert!(
                matches!(
                    expression(sql),
                    Expr::Function(function) if calls_catalog(&function, "strpos") == calls
                ),
                "{sql}"
            );
        }
    }
}

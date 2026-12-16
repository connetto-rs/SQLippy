//! Submodule providing the `SchemaChangeInFunction` rule.

use std::{collections::HashMap, rc::Rc};

use sql_traits::traits::{DatabaseLike, FunctionLike};
use sqlparser::{
    ast::Statement,
    dialect::PostgreSqlDialect,
    tokenizer::{Token, Tokenizer, Word},
};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        command_text_support::{CommandText, command_text},
        expression_site_support::parsed_body_statements,
        function_rules::unreadable_body,
    },
    traits::{
        Constrainer, FunctionRule, GenericConstrainer, Reporter,
        reporter::{english_list, signature},
    },
};

const CHANGES: [&str; 9] = [
    "CREATE", "ALTER", "DROP", "GRANT", "REVOKE", "COMMENT", "SECURITY", "IMPORT", "REASSIGN",
];

const RELATIONS: [&str; 4] = ["TABLE", "VIEW", "SEQUENCE", "INDEX"];

/// Stands in the read text for a part the body does not spell out, and
/// never names an object of its own.
const UNREAD: &str = "sqlippy_unread_text";

/// The most texts read for one command, so a command choosing among many
/// pieces at many places is read in bounded time.
const ALTERNATIVES: usize = 64;

rule_definition!(
    /// Struct defining a rule that reports a SQL or PL/pgSQL function whose
    /// body changes the schema when it runs, through a `CREATE`, `ALTER`,
    /// `DROP`, `GRANT`, `REVOKE`, `COMMENT`, `SECURITY LABEL`, `IMPORT
    /// FOREIGN SCHEMA` or `REASSIGN OWNED` it writes or SQL text it executes
    /// may hold.
    ///
    /// The SQL text of a dynamic execution is read as
    /// `dynamic_sql_injection` reads it, through `||`, `format`, `concat`,
    /// `concat_ws`, the values a `CASE` or `COALESCE` may return and the
    /// values reaching its variables through branches and loops. Every
    /// statement of the text is judged by its leading words, comments
    /// aside. A value the body does not spell out stands for unknown text,
    /// so a command it opens, such as `EXECUTE command`, is not reported,
    /// and nor is a query or data change such as `RETURN QUERY EXECUTE
    /// format('SELECT * FROM %I', name)`.
    ///
    /// Temporary objects last only for the session, so a `CREATE TEMPORARY`
    /// statement, a creation in `pg_temp`, and a `DROP`, `ALTER` or
    /// `CREATE INDEX` of relations the body creates as temporary or names in
    /// `pg_temp` are not reported.
    ///
    /// The rule does not run on SQLite, which has no stored functions.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = SchemaChangeInFunction::default().into();
    /// let schema = "CREATE TABLE documents (id BIGINT PRIMARY KEY);";
    /// let installing = ParserDB::parse::<PostgreSqlDialect>(&format!(
    ///     "{schema} CREATE FUNCTION install() RETURNS void LANGUAGE plpgsql AS $$
    ///        BEGIN
    ///            EXECUTE format('CREATE POLICY %I ON documents USING (true)', 'documents_read');
    ///        END $$;"
    /// ))
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&installing).is_err());
    /// let counting = ParserDB::parse::<PostgreSqlDialect>(&format!(
    ///     "{schema} CREATE FUNCTION counted(relation TEXT) RETURNS BIGINT LANGUAGE plpgsql AS $$
    ///        DECLARE r BIGINT;
    ///        BEGIN
    ///            EXECUTE format('SELECT count(*) FROM %I', relation) INTO r;
    ///            RETURN r;
    ///        END $$;"
    /// ))
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&counting).is_ok());
    /// ```
    SchemaChangeInFunction,
    register_function_rule,
    LintGroup::Restriction,
    "A function that changes the schema when it runs installs objects its migration's SQL does not show, so reviews, linters and schema diffs read a schema the database does not have.",
    Some(
        "https://www.postgresql.org/docs/current/plpgsql-statements.html#PLPGSQL-STATEMENTS-EXECUTING-DYN"
    ),
    RuleExample {
        bad: "CREATE TABLE public.documents (id BIGINT PRIMARY KEY);\n\
CREATE FUNCTION public.install_policy() RETURNS void LANGUAGE plpgsql\n\
SET search_path = pg_catalog, pg_temp AS $$\n\
BEGIN EXECUTE format('CREATE POLICY %I ON public.documents USING (true)', 'documents_read'); END $$;",
        good: "CREATE TABLE public.documents (id BIGINT PRIMARY KEY);\n\
CREATE POLICY documents_read ON public.documents USING (true);",
    },
    Basis::Declared,
    &[Engine::PostgreSql]
);

/// The texts `text` may evaluate to, at most [`ALTERNATIVES`] of them, with
/// [`UNREAD`] for each part the body does not spell out. `read` holds the
/// texts of the shared definitions already read.
fn alternatives(
    text: &CommandText,
    read: &mut HashMap<*const CommandText, Vec<String>>,
) -> Vec<String> {
    match text {
        CommandText::Constant(constant) => vec![constant.clone()],
        CommandText::Spliced(_) | CommandText::Unread(_) => vec![UNREAD.to_owned()],
        CommandText::Concatenation(parts) => {
            parts.iter().fold(vec![String::new()], |heads, part| {
                let tails = alternatives(part, read);
                heads
                    .iter()
                    .flat_map(|head| tails.iter().map(move |tail| format!("{head}{tail}")))
                    .take(ALTERNATIVES)
                    .collect()
            })
        }
        CommandText::Choice(parts) => {
            let mut texts = Vec::new();
            for part in parts {
                for text in alternatives(part, read) {
                    if texts.len() == ALTERNATIVES {
                        return texts;
                    }
                    if !texts.contains(&text) {
                        texts.push(text);
                    }
                }
            }
            texts
        }
        CommandText::Definition(shared) => {
            let key = Rc::as_ptr(shared);
            if let Some(texts) = read.get(&key) {
                return texts.clone();
            }
            let texts = alternatives(shared, read);
            read.insert(key, texts.clone());
            texts
        }
    }
}

/// The statements of the SQL `text`, each as its tokens without whitespace
/// and comments, none when `text` does not tokenize.
fn statements(text: &str) -> Vec<Vec<Token>> {
    let Ok(tokens) = Tokenizer::new(&PostgreSqlDialect {}, text).tokenize() else {
        return Vec::new();
    };
    let mut statements = Vec::new();
    let mut statement = Vec::new();
    for token in tokens {
        match token {
            Token::Whitespace(_) => {}
            Token::SemiColon => {
                if !statement.is_empty() {
                    statements.push(std::mem::take(&mut statement));
                }
            }
            token => statement.push(token),
        }
    }
    if !statement.is_empty() {
        statements.push(statement);
    }
    statements
}

/// Whether `word` is the unquoted keyword `keyword`.
fn is_keyword(word: &Word, keyword: &str) -> bool {
    word.quote_style.is_none() && word.value.eq_ignore_ascii_case(keyword)
}

/// A name a statement writes, folded as PostgreSQL folds it.
struct Name {
    schema: Option<String>,
    name: String,
}

impl Name {
    /// Whether the name is a temporary object, in `pg_temp` or created as
    /// one of `temporary`.
    fn temporary(&self, temporary: &[&str]) -> bool {
        match &self.schema {
            Some(schema) => schema == "pg_temp",
            None => temporary.contains(&self.name.as_str()),
        }
    }
}

/// The tokens of one statement, read in order.
struct Words<'t> {
    tokens: &'t [Token],
}

impl<'t> Words<'t> {
    /// The word the next token is, if it is one.
    fn peek(&self) -> Option<&'t Word> {
        match self.tokens.first() {
            Some(Token::Word(word)) => Some(word),
            _ => None,
        }
    }

    /// Takes the next token when it is the unquoted keyword `keyword`.
    fn take(&mut self, keyword: &str) -> bool {
        let taken = self.peek().is_some_and(|word| is_keyword(word, keyword));
        if taken {
            self.tokens = &self.tokens[1..];
        }
        taken
    }

    /// Takes the next token when it is one of the unquoted `keywords`, and
    /// returns which.
    fn take_any(&mut self, keywords: &[&'static str]) -> Option<&'static str> {
        keywords.iter().copied().find(|keyword| self.take(keyword))
    }

    /// Takes the words of a possibly qualified name, `None` when the next
    /// token is no word or a part is text the body does not spell out.
    fn name(&mut self) -> Option<Name> {
        let mut parts = Vec::new();
        loop {
            let word = self.peek()?;
            self.tokens = &self.tokens[1..];
            if word.value.contains(UNREAD) {
                return None;
            }
            parts.push(if word.quote_style.is_some() {
                word.value.clone()
            } else {
                word.value.to_lowercase()
            });
            match self.tokens.first() {
                Some(Token::Period) => self.tokens = &self.tokens[1..],
                _ => break,
            }
        }
        let name = parts.pop()?;
        Some(Name {
            schema: parts.pop(),
            name,
        })
    }

    /// Takes a comma-separated list of names, `None` when one does not read.
    fn names(&mut self) -> Option<Vec<Name>> {
        let mut names = vec![self.name()?];
        while let Some(Token::Comma) = self.tokens.first() {
            self.tokens = &self.tokens[1..];
            names.push(self.name()?);
        }
        Some(names)
    }
}

/// What one statement does to the schema.
enum Command {
    /// Creates a temporary object, named unless the body does not spell
    /// the name out.
    Temporary(Option<String>),
    /// Changes the schema with the leading keyword, and is only scratch work
    /// when every relation of `relations` is temporary.
    Change {
        keyword: &'static str,
        relations: Option<Vec<Name>>,
    },
}

/// What the statement written as `tokens` does to the schema, `None` for a
/// statement that leaves it alone or one whose leading words the body does
/// not spell out.
fn command(tokens: &[Token]) -> Option<Command> {
    let mut words = Words { tokens };
    let keyword = words.take_any(&CHANGES)?;
    let relations = match keyword {
        "CREATE" => {
            words.take("OR");
            words.take("REPLACE");
            words.take_any(&["GLOBAL", "LOCAL"]);
            let temporary = words.take_any(&["TEMP", "TEMPORARY"]).is_some();
            words.take_any(&["UNLOGGED", "UNIQUE", "RECURSIVE"]);
            let kind = words.take_any(&RELATIONS);
            if kind == Some("INDEX") {
                words.take("CONCURRENTLY");
                if words.take("IF") {
                    words.take("NOT");
                    words.take("EXISTS");
                }
                if !words.take("ON") {
                    words.name();
                    words.take("ON");
                }
                words.take("ONLY");
                words.name().map(|relation| vec![relation])
            } else if kind.is_some() {
                if words.take("IF") {
                    words.take("NOT");
                    words.take("EXISTS");
                }
                let name = words.name();
                if temporary || name.as_ref().is_some_and(|name| name.temporary(&[])) {
                    return Some(Command::Temporary(name.map(|name| name.name)));
                }
                None
            } else if temporary {
                return Some(Command::Temporary(None));
            } else {
                None
            }
        }
        "DROP" => words.take_any(&RELATIONS).and_then(|_| {
            words.take("CONCURRENTLY");
            if words.take("IF") {
                words.take("EXISTS");
            }
            words.names()
        }),
        "ALTER" => words.take_any(&RELATIONS).and_then(|_| {
            if words.take("IF") {
                words.take("EXISTS");
            }
            words.take("ONLY");
            words.name().map(|relation| vec![relation])
        }),
        _ => None,
    };
    Some(Command::Change { keyword, relations })
}

impl<DB: DatabaseLike> SchemaChangeInFunction<DB> {
    /// The SQL texts the body of `function` runs, the statements it writes
    /// besides queries and each text its dynamic executions may run.
    fn texts(database: &DB, function: &DB::Function) -> Result<Vec<String>, Interruption> {
        let mut texts: Vec<String> = parsed_body_statements(function)
            .unwrap_or_default()
            .iter()
            .filter(|statement| !matches!(statement, Statement::Query(_)))
            .map(ToString::to_string)
            .collect();
        let body = match function.dynamic_execution_sites(database) {
            Ok(body) => body,
            Err(error) if unreadable_body(&error) => return Ok(texts),
            Err(error) => return Err(error.into()),
        };
        let sites = match body.sites() {
            Ok(sites) => sites,
            Err(error) if unreadable_body(&error) => return Ok(texts),
            Err(error) => return Err(error.into()),
        };
        let mut read = HashMap::new();
        for site in &sites {
            texts.extend(alternatives(&command_text(database, site)?, &mut read));
        }
        Ok(texts)
    }
}

impl<DB: DatabaseLike> FunctionRule for SchemaChangeInFunction<DB> {
    type Database = DB;

    fn check_function(
        &self,
        database: &Self::Database,
        function: &<Self::Database as DatabaseLike>::Function,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        if function.target_name().schema() == Some("pg_catalog") {
            return Ok(());
        }
        let statements: Vec<Vec<Token>> = Self::texts(database, function)?
            .iter()
            .flat_map(|text| statements(text))
            .collect();
        let commands: Vec<Command> = statements
            .iter()
            .filter_map(|tokens| command(tokens))
            .collect();
        let temporary: Vec<&str> = commands
            .iter()
            .filter_map(|command| match command {
                Command::Temporary(name) => name.as_deref(),
                Command::Change { .. } => None,
            })
            .collect();
        let mut keywords: Vec<String> = Vec::new();
        for command in &commands {
            let Command::Change { keyword, relations } = command else {
                continue;
            };
            let scratch = relations.as_ref().is_some_and(|relations| {
                relations
                    .iter()
                    .all(|relation| relation.temporary(&temporary))
            });
            if !scratch && !keywords.iter().any(|written| written == keyword) {
                keywords.push((*keyword).to_owned());
            }
        }
        if keywords.is_empty() {
            return Ok(());
        }
        reporter.function(
            function,
            format!(
                "Function '{}' runs {} statements that change the schema, so the schema it leaves behind differs from the SQL that declares it.",
                signature(function, database),
                english_list(&keywords)
            ),
            "Generate the statements before the migration, commit them as static SQL files and check those files in continuous integration.".to_owned(),
        )
    }
}

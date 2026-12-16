//! Submodule providing the `DynamicSqlInjection` rule.

use std::rc::Rc;

use sql_traits::traits::{DatabaseLike, FunctionLike};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        command_text_support::{CommandText, command_text},
        function_rules::unreadable_body,
    },
    traits::{Constrainer, FunctionRule, GenericConstrainer, Reporter, reporter::signature},
};

/// Struct defining a rule that reports a PL/pgSQL `EXECUTE`, `RETURN QUERY
/// EXECUTE`, `OPEN ... FOR EXECUTE` or `FOR ... IN EXECUTE`, or a call of
/// `pg_catalog`'s `query_to_xml`, `query_to_xmlschema`,
/// `query_to_xml_and_xmlschema`, `ts_stat` or `ts_rewrite` in a SQL or
/// PL/pgSQL body, whose SQL text splices in a string value without quoting
/// it.
///
/// A value spliced with `||`, `concat`, `concat_ws` or a `format` `%s`
/// placeholder becomes SQL text, so a caller choosing the value can close
/// the literal or identifier it was meant to fill and run their own SQL.
/// Values passed with `USING`, wrapped in `pg_catalog`'s `quote_ident`,
/// `quote_literal` or `quote_nullable`, or filled into a `format` `%I` or
/// `%L` placeholder are escaped. A `CASE`, `COALESCE`, `GREATEST`, `LEAST`
/// or `NULLIF` splices in only the values it may return, so a choice between
/// quoted and constant text is not reported. Values of a non-string type, or
/// cast to one, cannot carry a quote and are not reported, and nor are values
/// whose type is unknown. A field of `NEW` or `OLD` in a trigger function is
/// a string when any table whose trigger runs the function gives that column
/// a string type.
///
/// A string variable of a PL/pgSQL body stands for every value that may
/// reach the site through branches and loops, so `s := 'SELECT ' || p;
/// EXECUTE s` is reported, and a variable only ever assigned constant or
/// quoted text is not. A variable an argument, a query or a command fills
/// is reported as the value it splices in.
///
/// The rule does not run on SQLite, which has no stored functions.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = DynamicSqlInjection::default().into();
/// let schema = "CREATE TABLE items (name TEXT);";
/// let spliced = ParserDB::parse::<PostgreSqlDialect>(&format!(
///     "{schema} CREATE FUNCTION named(p TEXT) RETURNS BIGINT LANGUAGE plpgsql AS $$
///        DECLARE r BIGINT;
///        BEGIN
///            EXECUTE 'SELECT count(*) FROM items WHERE name = ''' || p || '''' INTO r;
///            RETURN r;
///        END $$;"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&spliced).is_err());
/// let bound = ParserDB::parse::<PostgreSqlDialect>(&format!(
///     "{schema} CREATE FUNCTION named(p TEXT) RETURNS BIGINT LANGUAGE plpgsql AS $$
///        DECLARE r BIGINT;
///        BEGIN
///            EXECUTE 'SELECT count(*) FROM items WHERE name = $1' INTO r USING p;
///            RETURN r;
///        END $$;"
/// ))
/// .unwrap();
/// assert!(constrainer.validate_schema(&bound).is_ok());
/// ```
pub struct DynamicSqlInjection<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for DynamicSqlInjection<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<DynamicSqlInjection<DB>> for GenericConstrainer<DB> {
    fn from(rule: DynamicSqlInjection<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_function_rule(Box::new(rule));
        constrainer
    }
}

impl<DB> Rule for DynamicSqlInjection<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(DynamicSqlInjection),
            group: LintGroup::Correctness,
            rationale: "A string value spliced into the SQL text a PL/pgSQL EXECUTE or a catalog function such as query_to_xml runs becomes SQL, so a caller choosing the value can end the literal or identifier it fills and run SQL of their own.",
            source: Some(
                "https://www.postgresql.org/docs/current/plpgsql-statements.html#PLPGSQL-QUOTE-LITERAL-EXAMPLE",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE items (name TEXT);\n\
CREATE FUNCTION named(p TEXT) RETURNS BIGINT LANGUAGE plpgsql AS $$ DECLARE r BIGINT; BEGIN EXECUTE 'SELECT count(*) FROM items WHERE name = ''' || p || '''' INTO r; RETURN r; END $$;",
                good: "CREATE TABLE items (name TEXT);\n\
CREATE FUNCTION named(p TEXT) RETURNS BIGINT LANGUAGE plpgsql AS $$ DECLARE r BIGINT; BEGIN EXECUTE 'SELECT count(*) FROM items WHERE name = $1' INTO r USING p; RETURN r; END $$;",
            },
        };
        &METADATA
    }

    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }
}

/// Appends to `found`, once each and in reading order, the string values
/// `text` splices in without quoting, reading each shared definition once.
fn spliced<'t>(
    text: &'t CommandText,
    read: &mut Vec<*const CommandText>,
    found: &mut Vec<&'t str>,
) {
    match text {
        CommandText::Constant(_) => {}
        CommandText::Spliced(operand) => {
            if !found.contains(&operand.as_str()) {
                found.push(operand);
            }
        }
        CommandText::Unread(parts)
        | CommandText::Concatenation(parts)
        | CommandText::Choice(parts) => {
            for part in parts {
                spliced(part, read, found);
            }
        }
        CommandText::Definition(shared) => {
            let pointer = Rc::as_ptr(shared);
            if !read.contains(&pointer) {
                read.push(pointer);
                spliced(shared, read, found);
            }
        }
    }
}

impl<DB: DatabaseLike> FunctionRule for DynamicSqlInjection<DB> {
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
        let body = match function.dynamic_execution_sites(database) {
            Ok(body) => body,
            Err(error) if unreadable_body(&error) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let sites = match body.sites() {
            Ok(sites) => sites,
            Err(error) if unreadable_body(&error) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for site in &sites {
            let text = command_text(database, site)?;
            let mut found = Vec::new();
            spliced(&text, &mut Vec::new(), &mut found);
            if found.is_empty() {
                continue;
            }
            let signature = signature(function, database);
            let operands = found
                .iter()
                .map(|operand| format!("'{operand}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let resolution = match site.function() {
                None => {
                    "Pass the values with USING, or quote them with format's %L or %I placeholders, quote_literal or quote_ident."
                }
                Some(_) => {
                    "Quote the values with format's %L or %I placeholders, quote_literal or quote_ident."
                }
            };
            reporter.function(
                function,
                format!(
                    "Function '{signature}' builds the SQL it executes from {operands} without quoting, so a caller choosing that text can run SQL of their own."
                ),
                resolution.to_owned(),
            )?;
        }
        Ok(())
    }
}

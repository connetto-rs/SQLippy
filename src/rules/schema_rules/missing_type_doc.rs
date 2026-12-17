//! Submodule providing the `MissingTypeDoc` rule.

use sql_traits::traits::{DatabaseLike, DomainLike, UserDefinedTypeLike};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

rule_definition!(
    /// Struct defining a rule that reports a user-defined type or a domain
    /// without documentation. PostgreSQL's own types in `pg_catalog` are not
    /// reported.
    ///
    /// The rule does not run on SQLite, which has no user-defined types.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MissingTypeDoc::default().into();
    ///
    /// let undocumented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TYPE mood AS ENUM ('happy', 'sad');",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&undocumented).is_err());
    ///
    /// let documented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- How a user feels when writing a note.
    ///      CREATE TYPE mood AS ENUM ('happy', 'sad');",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&documented).is_ok());
    /// ```
    MissingTypeDoc,
    register_schema_rule,
    LintGroup::Restriction,
    "A type or domain without documentation leaves what its values stand for, and why the domain restricts them, to be guessed from its name.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TYPE mood AS ENUM ('happy', 'sad');",
        good: "-- How a user feels when writing a note.\nCREATE TYPE mood AS ENUM ('happy', 'sad');",
    },
    Basis::Declared,
    &[Engine::PostgreSql]
);

impl<DB: DatabaseLike> SchemaRule for MissingTypeDoc<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for user_defined_type in database.user_defined_types() {
            if user_defined_type.schema() == Some("pg_catalog")
                || user_defined_type.type_doc(database)?.is_some()
            {
                continue;
            }
            let type_name = user_defined_type.name();
            reporter.user_defined_type(
                user_defined_type,
                format!("Type '{type_name}' has no documentation."),
                format!(
                    "Document type '{type_name}' with a comment block above its CREATE TYPE or with COMMENT ON TYPE."
                ),
            )?;
        }
        for domain in database.domains() {
            if domain.schema() == Some("pg_catalog") || domain.domain_doc(database)?.is_some() {
                continue;
            }
            let domain_name = domain.name();
            reporter.domain(
                domain,
                format!("Domain '{domain_name}' has no documentation."),
                format!(
                    "Document domain '{domain_name}' with a comment block above its CREATE DOMAIN or with COMMENT ON DOMAIN."
                ),
            )?;
        }
        Ok(())
    }
}

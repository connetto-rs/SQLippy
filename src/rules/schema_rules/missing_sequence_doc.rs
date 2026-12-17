//! Submodule providing the `MissingSequenceDoc` rule.

use sql_traits::traits::{DatabaseLike, SequenceLike};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule},
};

rule_definition!(
    /// Struct defining a rule that reports a sequence without documentation,
    /// except one owned by a column, such as the sequence behind a `serial`
    /// or identity column, which the column's documentation covers.
    ///
    /// The rule does not run on SQLite, which has no sequences.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = MissingSequenceDoc::default().into();
    ///
    /// let undocumented =
    ///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE SEQUENCE invoice_number;").unwrap();
    /// assert!(constrainer.validate_schema(&undocumented).is_err());
    ///
    /// let documented = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- Numbers invoices without gaps between years.
    ///      CREATE SEQUENCE invoice_number;",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&documented).is_ok());
    /// ```
    MissingSequenceDoc,
    register_schema_rule,
    LintGroup::Restriction,
    "A sequence no column owns is shared by whatever draws from it, so without documentation what its numbers count is left to be guessed from its name.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE SEQUENCE invoice_number;",
        good: "-- Numbers invoices without gaps between years.\nCREATE SEQUENCE invoice_number;",
    },
    Basis::Declared,
    &[Engine::PostgreSql]
);

impl<DB: DatabaseLike> SchemaRule for MissingSequenceDoc<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for sequence in database.sequences() {
            if sequence.sequence_doc(database)?.is_some() || sequence.owner(database)?.is_some() {
                continue;
            }
            let sequence_name = sequence.sequence_name();
            reporter.sequence(
                sequence,
                format!("Sequence '{sequence_name}' has no documentation."),
                format!(
                    "Document sequence '{sequence_name}' with a comment block above its CREATE SEQUENCE or with COMMENT ON SEQUENCE."
                ),
            )?;
        }
        Ok(())
    }
}

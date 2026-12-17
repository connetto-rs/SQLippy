//! Submodule providing the `SurrogatePrimaryKeyInExtension` constraint,
//! which enforces that primary-key columns in extension tables are not
//! surrogate keys.

use sql_traits::traits::{ColumnLike, DatabaseLike, TableLike};

use crate::{
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{ColumnRule, Constrainer, GenericConstrainer, Reporter},
};

/// Struct defining a constraint that enforces that if a table is not a root
/// table (i.e. it extends another table), then any primary-key column in that
/// table must not be surrogate.
///
/// This rule treats columns the database generates (`SERIAL`, identity
/// columns, `AUTOINCREMENT`) and columns with `DEFAULT` values as
/// surrogate-like primary keys for extension tables.
///
/// # Example
///
/// Here follows an example of validating schemas with the
/// `surrogate_primary_key_in_extension` constraint.
///
/// ```rust
/// use sqlippy::prelude::*;
///
/// let constrainer: GenericConstrainer<ParserDB> =
///     SurrogatePrimaryKeyInExtension::default().into();
///
/// let invalid_schema = ParserDB::parse(
///     &GenericDialect {},
///     "
/// CREATE TABLE root_entities (id INT PRIMARY KEY);
/// CREATE TABLE child_entities (
///     id SERIAL PRIMARY KEY REFERENCES root_entities(id)
/// );
/// ",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&invalid_schema).is_err());
///
/// let invalid_default_schema = ParserDB::parse(
///     &GenericDialect {},
///     "
/// CREATE TABLE root_entities (id INT PRIMARY KEY);
/// CREATE TABLE child_entities (
///     id INT PRIMARY KEY DEFAULT 42 REFERENCES root_entities(id)
/// );
/// ",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&invalid_default_schema).is_err());
///
/// let valid_schema = ParserDB::parse(
///     &GenericDialect {},
///     "
/// CREATE TABLE root_entities (id SERIAL PRIMARY KEY);
/// CREATE TABLE child_entities (
///     id INT PRIMARY KEY REFERENCES root_entities(id)
/// );
/// ",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&valid_schema).is_ok());
/// ```
pub struct SurrogatePrimaryKeyInExtension<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for SurrogatePrimaryKeyInExtension<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<SurrogatePrimaryKeyInExtension<DB>>
    for GenericConstrainer<DB>
{
    fn from(constraint: SurrogatePrimaryKeyInExtension<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_column_rule(Box::new(constraint));
        constrainer
    }
}

impl<DB> Rule for SurrogatePrimaryKeyInExtension<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(SurrogatePrimaryKeyInExtension),
            group: LintGroup::Correctness,
            rationale: "An extension row shares its parent's primary key, so a generated or defaulted key cannot hold the parent's value.",
            source: None,
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE roots (id INT PRIMARY KEY);\n\
                      CREATE TABLE children (id INT PRIMARY KEY DEFAULT 42 REFERENCES roots(id));",
                good: "CREATE TABLE roots (id INT PRIMARY KEY);\n\
                       CREATE TABLE children (id INT PRIMARY KEY REFERENCES roots(id));",
            },
        };
        &METADATA
    }
}

impl<DB: DatabaseLike> ColumnRule for SurrogatePrimaryKeyInExtension<DB> {
    type Database = DB;

    fn check_column(
        &self,
        database: &Self::Database,
        column: &<Self::Database as DatabaseLike>::Column,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        if !column.is_primary_key(database)? {
            return Ok(());
        }

        let table = column.table(database);
        if !table.is_extension(database)? {
            return Ok(());
        }

        let table_name = table.table_name();
        let column_name = column.column_name();
        let surrogate_reason = match (column.is_generated(database), column.has_default()) {
            (true, true) => "is generated and defines a DEFAULT value",
            (true, false) => "is generated (serial, identity or AUTOINCREMENT)",
            (false, true) => "defines a DEFAULT value",
            (false, false) => return Ok(()),
        };
        reporter.column(
            column,
            format!(
                "Primary-key column '{table_name}.{column_name}' belongs to an extension table and {surrogate_reason}."
            ),
            format!(
                "Use a non-surrogate primary key for '{table_name}.{column_name}' by removing SERIAL, the identity, AUTOINCREMENT or the DEFAULT and reusing the inherited key value."
            ),
        )?;
        Ok(())
    }
}

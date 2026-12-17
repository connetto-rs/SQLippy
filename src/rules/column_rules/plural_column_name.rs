//! Submodule providing the `PluralColumnName` constraint, which enforces
//! that the last segment of column names is singular.

use inflection_rs::inflection::singularize;

use crate::{
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{ColumnRule, Constrainer, GenericConstrainer, Reporter},
};
use sql_traits::{
    traits::{ColumnLike, DataTypeLike, DatabaseLike, TableLike},
    utils::scalar_family::ScalarFamily,
};

/// Struct defining a constraint that enforces that the last segment of a
/// column name is singular.
///
/// For column names with underscores (e.g., `user_account`), only the last
/// segment after the final underscore is checked for singularity. A last
/// segment of one or two letters, such as the unit in `duration_s` or
/// `latency_ms`, is an abbreviation and is never reported. A boolean
/// column, also through a domain, holds one truth value and is named as a
/// predicate, so `produces` and `allows_guests` are never reported.
///
/// # Example
///
/// Here follows an example of validating an invalid SQL statement with the
/// `plural_column_name` constraint.
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::{GenericDialect, PostgreSqlDialect};
///
/// let constrainer: GenericConstrainer<ParserDB> = PluralColumnName::default().into();
///
/// let invalid_schema = ParserDB::parse(&GenericDialect {}, "CREATE TABLE mytable (users INT);").unwrap();
/// assert!(constrainer.validate_schema(&invalid_schema).is_err());
///
/// let valid_schema = ParserDB::parse(&GenericDialect {}, "CREATE TABLE mytable (user INT);").unwrap();
/// assert!(constrainer.validate_schema(&valid_schema).is_ok());
///
/// let invalid_segment = ParserDB::parse(&GenericDialect {}, "CREATE TABLE mytable (user_accounts INT);").unwrap();
/// assert!(constrainer.validate_schema(&invalid_segment).is_err());
///
/// let valid_segment = ParserDB::parse(&GenericDialect {}, "CREATE TABLE mytable (user_account INT);").unwrap();
/// assert!(constrainer.validate_schema(&valid_segment).is_ok());
///
/// // Latin singulars and plurals
/// for (name, singular) in [
///     ("spectrum", true),
///     ("spectra", false),
///     ("matrix", true),
///     ("matrices", false),
///     ("taxon", true),
///     ("taxa", false),
/// ] {
///     let schema = ParserDB::parse(&GenericDialect {}, &format!("CREATE TABLE mytable ({name} INT);")).unwrap();
///     assert_eq!(constrainer.validate_schema(&schema).is_ok(), singular, "{name}");
/// }
///
/// // Unit suffixes and other abbreviations of one or two letters
/// for (name, singular) in [
///     ("duration_s", true),
///     ("duration_ms", true),
///     ("latency_us", true),
///     ("created_ts", true),
///     ("s", true),
///     ("user_ids", false),
/// ] {
///     let schema = ParserDB::parse(&GenericDialect {}, &format!("CREATE TABLE mytable ({name} INT);")).unwrap();
///     assert_eq!(constrainer.validate_schema(&schema).is_ok(), singular, "{name}");
/// }
///
/// // Boolean predicates, while an array of booleans still holds many values
/// for (definition, singular) in [
///     ("produces BOOLEAN", true),
///     ("allows_guests BOOLEAN", true),
///     ("consumes flag_t", true),
///     ("produces BOOLEAN[]", false),
///     ("tags TEXT[]", false),
/// ] {
///     let schema = ParserDB::parse(&PostgreSqlDialect {}, &format!(
///         "CREATE DOMAIN flag_t AS BOOLEAN; CREATE TABLE mytable ({definition});"
///     ))
///     .unwrap();
///     assert_eq!(constrainer.validate_schema(&schema).is_ok(), singular, "{definition}");
/// }
/// ```
pub struct PluralColumnName<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for PluralColumnName<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<PluralColumnName<DB>> for GenericConstrainer<DB> {
    fn from(constraint: PluralColumnName<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_column_rule(Box::new(constraint));
        constrainer
    }
}

impl<DB> Rule for PluralColumnName<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(PluralColumnName),
            group: LintGroup::Style,
            rationale: "One naming convention keeps queries predictable, and this crate names a column after the single value it holds.",
            source: None,
            basis: Basis::Names,
            example: RuleExample {
                bad: "CREATE TABLE t (user_accounts INT);",
                good: "CREATE TABLE t (user_account INT);",
            },
        };
        &METADATA
    }
}

impl<DB: DatabaseLike> ColumnRule for PluralColumnName<DB> {
    type Database = DB;

    fn check_column(
        &self,
        database: &Self::Database,
        column: &<Self::Database as DatabaseLike>::Column,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let column_name = column.column_name();
        let last_segment = column_name.split('_').next_back().unwrap_or(column_name);
        if last_segment.chars().count() <= 2 {
            return Ok(());
        }

        let mut data_type = column.data_type(database);
        while let Some(base) = data_type.base_type(database) {
            data_type = base;
        }
        if data_type.scalar_family(database) == Some(ScalarFamily::Bool) {
            return Ok(());
        }

        let singularized = singularize(last_segment);
        if singularized == last_segment {
            return Ok(());
        }

        let table_name = column.table(database).table_name();
        let expected_name: std::borrow::Cow<'_, str> = if column_name.contains('_') {
            let prefix = &column_name[..column_name.rfind('_').unwrap()];
            std::borrow::Cow::Owned(format!("{prefix}_{singularized}"))
        } else {
            std::borrow::Cow::Borrowed(&singularized)
        };
        reporter.column(
            column,
            format!("Column '{column_name}' in table '{table_name}' has plural last segment '{last_segment}'."),
            format!(
                "Rename '{column_name}' to '{expected_name}' in table '{table_name}', singularizing the last segment '{last_segment}' to '{singularized}'."
            ),
        )?;
        Ok(())
    }
}

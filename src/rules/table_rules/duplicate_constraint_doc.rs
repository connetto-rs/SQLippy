//! Submodule providing the `DuplicateConstraintDoc` rule.

use std::borrow::Cow;

use sql_traits::{
    errors::LookupError,
    traits::{CheckConstraintLike, ColumnLike, DatabaseLike, ForeignKeyLike, IndexLike, TableLike},
};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::documentation_support::repeated_documentation,
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

rule_definition!(
    /// Struct defining a rule that reports a constraint documented with the
    /// same words as another constraint of its table.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = DuplicateConstraintDoc::default().into();
    ///
    /// let copied = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE accounts (
    ///          balance INT CONSTRAINT balance_floor CHECK (balance >= 0),
    ///          credit INT CONSTRAINT credit_floor CHECK (credit >= 0)
    ///      );
    ///      COMMENT ON CONSTRAINT balance_floor ON accounts IS 'Balances never go negative.';
    ///      COMMENT ON CONSTRAINT credit_floor ON accounts IS 'Balances never go negative.';",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&copied).is_err());
    ///
    /// let distinct = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE accounts (
    ///          balance INT CONSTRAINT balance_floor CHECK (balance >= 0),
    ///          credit INT CONSTRAINT credit_floor CHECK (credit >= 0)
    ///      );
    ///      COMMENT ON CONSTRAINT balance_floor ON accounts IS 'Balances never go negative.';
    ///      COMMENT ON CONSTRAINT credit_floor ON accounts IS 'Credit never goes negative.';",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&distinct).is_ok());
    /// ```
    DuplicateConstraintDoc,
    register_table_rule,
    LintGroup::Suspicious,
    "Two constraints of one table documented with the same words usually means a comment was copied and not rewritten for the second constraint.",
    Some("https://www.postgresql.org/docs/current/sql-comment.html"),
    RuleExample {
        bad: "CREATE TABLE accounts (\n\
    id INT PRIMARY KEY,\n\
    balance INT CONSTRAINT balance_floor CHECK (balance >= 0),\n\
    credit INT CONSTRAINT credit_floor CHECK (credit >= 0)\n\
);\n\
COMMENT ON CONSTRAINT balance_floor ON accounts IS 'Balances never go negative.';\n\
COMMENT ON CONSTRAINT credit_floor ON accounts IS 'Balances never go negative.';",
        good: "CREATE TABLE accounts (\n\
    id INT PRIMARY KEY,\n\
    balance INT CONSTRAINT balance_floor CHECK (balance >= 0),\n\
    credit INT CONSTRAINT credit_floor CHECK (credit >= 0)\n\
);\n\
COMMENT ON CONSTRAINT balance_floor ON accounts IS 'Balances never go negative.';\n\
COMMENT ON CONSTRAINT credit_floor ON accounts IS 'Credit never goes negative.';",
    }
);

/// A constraint of a table that `COMMENT ON CONSTRAINT` can document.
enum Constraint<'db, DB: DatabaseLike> {
    Check(&'db DB::CheckConstraint),
    ForeignKey(&'db DB::ForeignKey),
    Unique(&'db DB::UniqueIndex),
    NotNull(&'db DB::Column),
}

impl<'db, DB: DatabaseLike> Constraint<'db, DB> {
    /// The constraint's name and documentation, when it has both.
    fn documented(
        &self,
        database: &'db DB,
    ) -> Result<Option<(Cow<'db, str>, &'db str)>, LookupError> {
        let (name, documentation) = match *self {
            Self::Check(check) => (
                check.constraint_name(database)?,
                check.constraint_doc(database)?,
            ),
            Self::ForeignKey(key) => (
                key.constraint_name(database)?,
                key.constraint_doc(database)?,
            ),
            Self::Unique(index) => (
                index.constraint_name(database)?,
                index.constraint_doc(database)?,
            ),
            Self::NotNull(column) => (
                column.not_null_constraint_name(database)?,
                column.not_null_constraint_doc(database)?,
            ),
        };
        Ok(name.zip(documentation))
    }
}

impl<DB: DatabaseLike> TableRule for DuplicateConstraintDoc<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let constraints = table
            .check_constraints(database)?
            .map(Constraint::Check)
            .chain(table.foreign_keys(database)?.map(Constraint::ForeignKey))
            .chain(table.unique_indices(database)?.map(Constraint::Unique))
            .chain(table.columns(database)?.map(Constraint::NotNull));
        let mut named = Vec::new();
        let mut documented = Vec::new();
        for constraint in constraints {
            if let Some((name, documentation)) = constraint.documented(database)? {
                documented.push((named.len(), documentation));
                named.push((constraint, name));
            }
        }
        let table_name = table.table_name();
        for (later, earlier) in repeated_documentation(documented) {
            let (constraint, later_name) = &named[later];
            let earlier_name = &named[earlier].1;
            let message = format!(
                "Constraint '{later_name}' of table '{table_name}' has the same documentation as constraint '{earlier_name}'."
            );
            let resolution = format!(
                "Rewrite the documentation of constraint '{later_name}' to describe that constraint."
            );
            match *constraint {
                Constraint::Check(_) => reporter.table(table, message, resolution)?,
                Constraint::ForeignKey(key) => reporter.foreign_key(key, message, resolution)?,
                Constraint::Unique(index) => reporter.unique_index(index, message, resolution)?,
                Constraint::NotNull(column) => reporter.column(column, message, resolution)?,
            }
        }
        Ok(())
    }
}

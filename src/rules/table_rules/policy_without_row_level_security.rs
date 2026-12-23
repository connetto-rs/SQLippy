//! Submodule providing the `PolicyWithoutRowLevelSecurity` constraint.

use sql_traits::traits::{DatabaseLike, TableLike};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

/// Struct defining a constraint that enforces that if a table has policies, it must have RLS enabled.
///
/// The rule does not run on SQLite, which has no row-level security policies.
///
/// # Example
///
/// Here follows an example of validating an invalid SQL statement with the
/// `policy_without_row_level_security` constraint.
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::GenericDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = PolicyWithoutRowLevelSecurity::default().into();
///
/// // Invalid: Has policy but RLS not enabled
/// let invalid_schema = ParserDB::parse(&GenericDialect {}, "
///     CREATE TABLE my_table (id INT);
///     CREATE POLICY p ON my_table USING (true);
/// ").unwrap();
/// assert!(constrainer.validate_schema(&invalid_schema).is_err());
///
/// // Valid: Has policy and RLS enabled
/// let valid_schema = ParserDB::parse(&GenericDialect {}, "
///     CREATE TABLE my_table (id INT);
///     ALTER TABLE my_table ENABLE ROW LEVEL SECURITY;
///     CREATE POLICY p ON my_table USING (true);
/// ").unwrap();
/// assert!(constrainer.validate_schema(&valid_schema).is_ok());
/// ```
pub struct PolicyWithoutRowLevelSecurity<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for PolicyWithoutRowLevelSecurity<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<PolicyWithoutRowLevelSecurity<DB>>
    for GenericConstrainer<DB>
{
    fn from(constraint: PolicyWithoutRowLevelSecurity<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_table_rule(Box::new(constraint));
        constrainer
    }
}

impl<DB> Rule for PolicyWithoutRowLevelSecurity<DB> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(PolicyWithoutRowLevelSecurity),
            group: LintGroup::Correctness,
            rationale: "PostgreSQL applies no policy until row-level security is enabled on the table, so the policies restrict nothing.",
            source: Some("https://www.postgresql.org/docs/current/sql-createpolicy.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE notes (id INT PRIMARY KEY);\n\
CREATE POLICY readable ON notes USING (true);",
                good: "CREATE TABLE notes (id INT PRIMARY KEY);\n\
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n\
CREATE POLICY readable ON notes USING (true);",
            },
        };
        &METADATA
    }

    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql]
    }
}

impl<DB: DatabaseLike> TableRule for PolicyWithoutRowLevelSecurity<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        if table.policies(database)?.next().is_some() && !table.has_row_level_security(database)? {
            let table_name = table.table_name();
            reporter.table_privilege(
                table,
                format!("Table '{table_name}' has policies but row-level security is not enabled."),
                format!("ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;"),
            )?;
        }
        Ok(())
    }
}

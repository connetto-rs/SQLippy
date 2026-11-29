//! Submodule providing the `ExtensionForeignKeyOnDeleteCascade` constraint,
//! which enforces that extension foreign keys must have `ON DELETE CASCADE`
//! specified.

use std::borrow::Cow;

use sql_traits::{
    errors::LookupError,
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, FunctionLike, TableLike, TriggerLike},
};
use sqlparser::ast::{
    BinaryOperator, Expr, FromTable, ReferentialAction, Statement, TableFactor, TableWithJoins,
    TriggerEvent, TriggerPeriod,
};
use sqlparser_plpgsql::embedded::NodeKind;

use crate::{
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        cte_support::stored_table,
        key_support::{identifying_keys, key_pairs},
        plpgsql_flow_support::plpgsql_block,
        policy_support::{conjuncts, unnested},
        trigger_support::{fires_for_clients, record_field, row_trigger, shadows_record, stored},
    },
    traits::{Constrainer, ForeignKeyRule, GenericConstrainer, Reporter},
};

/// Struct defining a constraint that enforces that extension foreign keys
/// must have `ON DELETE CASCADE` specified.
///
/// An extension foreign key is a foreign key where:
/// - The host columns are the primary key of the host table
/// - The referenced columns are the primary key of the referenced table
/// - The foreign key is not self-referential
///
/// A key is not reported when the host table deletes the referenced row
/// itself, through a row-level `AFTER DELETE` trigger without a `WHEN`
/// condition that fires in ordinary sessions. The outer block of its PL/pgSQL
/// function has no exception handler and runs, after nothing but SQL
/// statements, `PERFORM` and assignments, a `DELETE` of the referenced table
/// whose condition equates referenced columns with the fields of `OLD` the
/// key pairs them with, covering a unique key of the referenced table.
/// Deletion then starts at the extension, so `NO ACTION` never refuses it
/// and a cascade never fires.
///
/// # Example
///
/// Here follows an example of validating an invalid SQL statement with the
/// `extension_foreign_key_on_delete_cascade` constraint.
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::GenericDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> =
///     ExtensionForeignKeyOnDeleteCascade::default().into();
///
/// // Extension FK without ON DELETE CASCADE - should fail
/// let invalid_schema = ParserDB::parse::<GenericDialect>(
///     "
/// CREATE TABLE parent_table (id INT PRIMARY KEY);
/// CREATE TABLE extension_table (
///     id INT PRIMARY KEY,
///     FOREIGN KEY (id) REFERENCES parent_table(id)
/// );
/// ",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&invalid_schema).is_err());
///
/// // A named extension FK is reported by its name and keeps it in the fix
/// let invalid_named = ParserDB::parse::<GenericDialect>(
///     "
/// CREATE TABLE parent_table (id INT PRIMARY KEY);
/// CREATE TABLE extension_table (
///     id INT PRIMARY KEY,
///     CONSTRAINT extension_parent FOREIGN KEY (id) REFERENCES parent_table(id)
/// );
/// ",
/// )
/// .unwrap();
/// let Err(Error::Violation(violation)) = constrainer.validate_schema(&invalid_named) else {
///     panic!("the named extension foreign key must be reported");
/// };
/// assert_eq!(violation.object(), "extension_table.extension_parent");
/// assert!(violation.resolution().contains("CONSTRAINT extension_parent FOREIGN KEY (id)"));
///
/// // Extension FK with ON DELETE CASCADE - should pass
/// let valid_schema = ParserDB::parse::<GenericDialect>(
///     "
/// CREATE TABLE parent_table (id INT PRIMARY KEY);
/// CREATE TABLE extension_table (
///     id INT PRIMARY KEY,
///     FOREIGN KEY (id) REFERENCES parent_table(id) ON DELETE CASCADE
/// );
/// ",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&valid_schema).is_ok());
///
/// // Non-extension FK without ON DELETE CASCADE - should pass (not an extension FK)
/// let valid_schema2 = ParserDB::parse::<GenericDialect>(
///     "
/// CREATE TABLE parent_table (id INT PRIMARY KEY);
/// CREATE TABLE reference_table (
///     id INT PRIMARY KEY,
///     parent_id INT,
///     FOREIGN KEY (parent_id) REFERENCES parent_table(id)
/// );
/// ",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&valid_schema2).is_ok());
/// ```
pub struct ExtensionForeignKeyOnDeleteCascade<C>(std::marker::PhantomData<C>);

impl<C> Default for ExtensionForeignKeyOnDeleteCascade<C> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<ExtensionForeignKeyOnDeleteCascade<DB>>
    for GenericConstrainer<DB>
{
    fn from(constraint: ExtensionForeignKeyOnDeleteCascade<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_foreign_key_rule(Box::new(constraint));
        constrainer
    }
}

impl<C> Rule for ExtensionForeignKeyOnDeleteCascade<C> {
    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(ExtensionForeignKeyOnDeleteCascade),
            group: LintGroup::Suspicious,
            rationale: "The default `NO ACTION` refuses to delete a parent row while extension rows reference it, so extension rows have to follow their parent with `ON DELETE CASCADE`.",
            source: Some(
                "https://www.postgresql.org/docs/current/ddl-constraints.html#DDL-CONSTRAINTS-FK",
            ),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE parents (id INT PRIMARY KEY);\n\
CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id));",
                good: "CREATE TABLE parents (id INT PRIMARY KEY);\n\
CREATE TABLE children (id INT PRIMARY KEY REFERENCES parents (id) ON DELETE CASCADE);",
            },
        };
        &METADATA
    }
}

impl<DB: DatabaseLike> ForeignKeyRule for ExtensionForeignKeyOnDeleteCascade<DB> {
    type Database = DB;

    fn check_foreign_key(
        &self,
        database: &Self::Database,
        foreign_key: &<Self::Database as DatabaseLike>::ForeignKey,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        // Only check extension foreign keys
        if foreign_key.is_extension_foreign_key(database)?
            && foreign_key.on_delete(database) != ReferentialAction::Cascade
            && !deletes_parent_after_delete(database, foreign_key)?
        {
            let host = foreign_key.host_table(database).table_name();
            let referenced = foreign_key.referenced_table(database)?.table_name();
            let host_columns = foreign_key
                .host_columns(database)?
                .map(ColumnLike::column_name)
                .collect::<Vec<_>>()
                .join(", ");
            let referenced_columns = foreign_key
                .referenced_columns(database)?
                .map(ColumnLike::column_name)
                .collect::<Vec<_>>()
                .join(", ");
            let constraint = foreign_key
                .foreign_key_name()
                .map_or_else(String::new, |name| format!("CONSTRAINT {name} "));
            reporter.foreign_key(
                foreign_key,
                format!(
                    "Extension foreign key from {host} ({host_columns}) to {referenced} ({referenced_columns}) has no ON DELETE CASCADE."
                ),
                format!(
                    "Declare it as `{constraint}FOREIGN KEY ({host_columns}) REFERENCES {referenced} ({referenced_columns}) ON DELETE CASCADE`."
                ),
            )?;
        }
        Ok(())
    }
}

/// Whether a trigger on the host table of `foreign_key` deletes the row it
/// references after each row deleted, as the rule's documentation describes.
fn deletes_parent_after_delete<DB: DatabaseLike>(
    database: &DB,
    foreign_key: &DB::ForeignKey,
) -> Result<bool, LookupError> {
    for trigger in foreign_key.host_table(database).triggers(database)? {
        if !row_trigger(trigger, TriggerPeriod::After)
            || !trigger
                .events()
                .iter()
                .any(|event| matches!(event, TriggerEvent::Delete))
            || trigger.condition().is_some()
            || !fires_for_clients(database, trigger)?
        {
            continue;
        }
        let Some((function, block)) = trigger
            .function(database)
            .and_then(|function| Some((function, plpgsql_block(function)?)))
        else {
            continue;
        };
        if shadows_record(&block, "old") || !block.handlers.is_empty() {
            continue;
        }
        let path = function.search_path(database)?;
        for node in &block.statements {
            match &node.kind {
                NodeKind::Statement { statement, .. } => {
                    if deletes_parent(database, foreign_key, statement, path.as_deref())? {
                        return Ok(true);
                    }
                }
                NodeKind::Perform { .. } | NodeKind::Assignment(_) => {}
                _ => break,
            }
        }
    }
    Ok(false)
}

/// Whether `statement`, run with the trigger's `OLD` row, deletes the row of
/// the referenced table `foreign_key` holds, its condition equating only
/// referenced columns with the `OLD` fields the key pairs them with and
/// covering a unique key of the referenced table.
fn deletes_parent<DB: DatabaseLike>(
    database: &DB,
    foreign_key: &DB::ForeignKey,
    statement: &Statement,
    path: Option<&[(Cow<'_, str>, bool)]>,
) -> Result<bool, LookupError> {
    let Statement::Delete(delete) = statement else {
        return Ok(false);
    };
    let (FromTable::WithFromKeyword(items) | FromTable::WithoutKeyword(items)) = &delete.from;
    let (
        [
            TableWithJoins {
                relation: TableFactor::Table { name, alias, .. },
                joins,
            },
        ],
        None,
        Some(selection),
    ) = (items.as_slice(), &delete.using, &delete.selection)
    else {
        return Ok(false);
    };
    let parent = foreign_key.referenced_table(database)?;
    if !joins.is_empty() || stored_table(database, name, path)? != Some(parent) {
        return Ok(false);
    }
    let qualifier = alias
        .as_ref()
        .map(|alias| &alias.name)
        .or_else(|| name.0.last().and_then(|part| part.as_ident()))
        .map(stored);
    let pairs = key_pairs(database, foreign_key)?;
    let paired = |column: &Expr, value: &Expr| {
        let field = record_field(value, "old")?;
        let written = match unnested(column) {
            Expr::Identifier(written) => written,
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [table, written] if Some(stored(table)) == qualifier => written,
                _ => return None,
            },
            _ => return None,
        };
        pairs
            .iter()
            .find(|(host, referenced)| {
                host.stored_column_name() == field
                    && referenced.stored_column_name() == stored(written)
            })
            .map(|&(_, referenced)| referenced)
    };
    let mut pinned = Vec::new();
    for conjunct in conjuncts(selection) {
        let Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } = conjunct
        else {
            return Ok(false);
        };
        let sides: Vec<(&Expr, &Expr)> = match (unnested(left), unnested(right)) {
            (Expr::Tuple(left), Expr::Tuple(right)) if left.len() == right.len() => {
                left.iter().zip(right).collect()
            }
            (left, right) => vec![(left, right)],
        };
        for (left, right) in sides {
            let Some(referenced) = paired(left, right).or_else(|| paired(right, left)) else {
                return Ok(false);
            };
            pinned.push(referenced);
        }
    }
    let mut keys = identifying_keys(database, parent)?;
    keys.push(foreign_key.referenced_columns(database)?.collect());
    Ok(keys
        .iter()
        .any(|key| key.iter().all(|column| pinned.contains(column))))
}

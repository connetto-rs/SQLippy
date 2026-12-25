//! Submodule providing the `SuperkeyPrimaryKey` rule.

use crate::rules::truth_support::Truths;
use sql_traits::{
    errors::LookupError,
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, TableLike},
};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        closed_set_support::same_identity,
        key_support::{Key, KeyPairs, checked_whenever_set, equality_keys, key_pairs},
    },
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

use super::unique_key_existence_oracle::{Probe, kept_keys, probes};

rule_definition!(
    /// Struct defining a rule that reports a primary key strictly containing
    /// another unique key of the same table, or holding a column the other
    /// primary key columns fix through a foreign key.
    ///
    /// The contained key already tells the rows apart, and its columns are
    /// non-`NULL` because the primary key holds them, so the wider primary key
    /// adds no identity and invites wider references. A unique key with a
    /// predicate or over expressions is not compared.
    ///
    /// A column is fixed through a foreign key when the key maps it outside a
    /// unique key of the referenced table and maps other primary key columns
    /// onto every column of that unique key. The foreign key must be enforced
    /// and validated, and must check every row, under `MATCH FULL` or with no
    /// other column of it nullable. Each pair it uses must compare only
    /// identical values as equal. A deferrable foreign key fixes the column
    /// once it is checked, which the finding states. Several fixed columns
    /// are removed one at a time, each fixed by the columns still left.
    ///
    /// The foreign key fixes the column of a row being written only once it
    /// is checked, after PostgreSQL checks unique keys. A column stays in the
    /// key when the narrowed key would let a client role learn whether a row
    /// it cannot read holds it, through a role and command the primary key
    /// does not, as
    /// [`UniqueKeyExistenceOracle`](crate::prelude::UniqueKeyExistenceOracle)
    /// decides, which a `BEFORE` row trigger matching the column to the
    /// referenced row averts.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = SuperkeyPrimaryKey::default().into();
    /// let superkey = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE entries (id INT UNIQUE, kind TEXT, PRIMARY KEY (id, kind));",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&superkey).is_err());
    /// let key = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE entries (id INT PRIMARY KEY, kind TEXT NOT NULL);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&key).is_ok());
    /// ```
    SuperkeyPrimaryKey,
    register_table_rule,
    LintGroup::Pedantic,
    "A primary key containing another unique key of its table, or a column its other columns fix through a foreign key, adds no row identity, and every reference to it must carry the extra columns.",
    Some(
        "https://www.postgresql.org/docs/current/ddl-constraints.html#DDL-CONSTRAINTS-PRIMARY-KEYS"
    ),
    RuleExample {
        bad: "CREATE TABLE entries (id integer UNIQUE NOT NULL, kind text NOT NULL, PRIMARY KEY (id, kind));",
        good: "CREATE TABLE entries (id integer PRIMARY KEY, kind text NOT NULL);",
    }
);

/// A foreign key checking every row of its table, with its column pairs that
/// compare only identical values as equal and the unique keys of the table
/// it references.
struct CheckedReference<'db, DB: DatabaseLike> {
    /// The foreign key.
    foreign_key: &'db DB::ForeignKey,
    /// Its `(host column, referenced column)` pairs with identical equality.
    pairs: KeyPairs<'db, DB>,
    /// The unique keys of the referenced table an equality pins one row by.
    keys: Vec<Key<'db, DB>>,
}

/// The foreign keys of `table` that check each of its rows, whose
/// `primary_key` columns always hold values. Each is enforced and validated,
/// and `MATCH FULL` or no `NULL` in its other columns keeps `MATCH SIMPLE`
/// from skipping a row. A deferrable key counts, checked by the end of its
/// transaction.
fn checked_references<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    table: &'db DB::Table,
    primary_key: &[&'db DB::Column],
) -> Result<Vec<CheckedReference<'db, DB>>, LookupError> {
    let database = truths.database();
    let mut found = Vec::new();
    for foreign_key in table.foreign_keys(database)? {
        if !foreign_key.is_validated(database)?
            || !checked_whenever_set(truths, foreign_key, primary_key)?
        {
            continue;
        }
        let mut pairs = Vec::new();
        for (host, referenced) in key_pairs(database, foreign_key)? {
            if same_identity(database, host, referenced)? {
                pairs.push((host, referenced));
            }
        }
        found.push(CheckedReference {
            foreign_key,
            pairs,
            keys: equality_keys(truths, foreign_key.referenced_table(database)?)?,
        });
    }
    Ok(found)
}

/// A column of a key that other columns of the key fix through a foreign key.
struct Determined<'db, DB: DatabaseLike> {
    /// The fixed column.
    column: &'db DB::Column,
    /// The key columns fixing it, in key order.
    determinant: Vec<&'db DB::Column>,
    /// The foreign key carrying the dependency.
    foreign_key: &'db DB::ForeignKey,
}

/// The first column of `key` that the rest of `key` fixes through one of
/// `references`, whose pair maps the column outside a unique key of the
/// referenced table while pairs from the rest of `key` reach every column of
/// that unique key, and whose removal `admits` accepts for the narrowed key.
fn determined<'db, DB: DatabaseLike>(
    references: &[CheckedReference<'db, DB>],
    key: &[&'db DB::Column],
    mut admits: impl FnMut(&[&'db DB::Column]) -> Result<bool, LookupError>,
) -> Result<Option<Determined<'db, DB>>, LookupError> {
    for reference in references {
        for &(column, target) in &reference.pairs {
            if !key.contains(&column) {
                continue;
            }
            for unique in &reference.keys {
                if unique.contains(&target) {
                    continue;
                }
                let determinant: Vec<&DB::Column> =
                    key.iter()
                        .copied()
                        .filter(|&host| {
                            host != column
                                && reference.pairs.iter().any(|&(paired, parent)| {
                                    paired == host && unique.contains(&parent)
                                })
                        })
                        .collect();
                let covered = unique.iter().all(|referenced| {
                    reference
                        .pairs
                        .iter()
                        .any(|&(host, parent)| parent == *referenced && determinant.contains(&host))
                });
                if !covered {
                    continue;
                }
                let narrowed: Vec<&DB::Column> =
                    key.iter().copied().filter(|&kept| kept != column).collect();
                if admits(&narrowed)? {
                    return Ok(Some(Determined {
                        column,
                        determinant,
                        foreign_key: reference.foreign_key,
                    }));
                }
            }
        }
    }
    Ok(None)
}

/// Whether `narrowed` probes no hidden row through a role and command that
/// `wide` does not already.
fn opens_nothing(narrowed: &[Probe], wide: &[Probe]) -> bool {
    narrowed.iter().all(|probe| {
        wide.iter().any(|known| {
            known.role == probe.role
                && probe
                    .commands
                    .iter()
                    .all(|command| known.commands.contains(command))
        })
    })
}

/// The columns of `columns`, comma separated.
fn list<DB: DatabaseLike>(columns: &[&DB::Column]) -> String {
    columns
        .iter()
        .copied()
        .map(ColumnLike::column_name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The names of the tables with a foreign key referencing exactly the
/// `primary_key` columns of `table`.
fn referencing_tables<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    primary_key: &[&'db DB::Column],
) -> Result<Vec<&'db str>, LookupError> {
    let mut found = Vec::new();
    for child in database.tables() {
        for foreign_key in child.foreign_keys(database)? {
            if foreign_key.referenced_table(database)? != table {
                continue;
            }
            let referenced: Vec<&DB::Column> = foreign_key.referenced_columns(database)?.collect();
            if referenced.len() == primary_key.len()
                && referenced.iter().all(|column| primary_key.contains(column))
                && !found.contains(&child.table_name())
            {
                found.push(child.table_name());
            }
        }
    }
    Ok(found)
}

impl<DB: DatabaseLike> SuperkeyPrimaryKey<DB> {
    /// Reports the columns of `primary_key` that the other columns fix
    /// through foreign keys of `table`, each removed before the next is
    /// sought.
    fn report_determined(
        truths: Truths<'_, DB>,
        table: &DB::Table,
        primary_key: &[&DB::Column],
        reporter: &mut Reporter<'_, DB>,
    ) -> Result<(), Interruption> {
        let database = truths.database();
        let references = checked_references(truths, table, primary_key)?;
        let deployment = reporter.deployment();
        let mut probed = None;
        let mut key = primary_key.to_vec();
        let mut removed = Vec::new();
        while let Some(found) = determined(&references, &key, |narrowed| {
            let (kept, wide) = if let Some(probed) = &probed {
                probed
            } else {
                let kept = kept_keys(database, table)?;
                let wide = probes(truths, deployment, table, primary_key, true, &kept)?;
                probed.insert((kept, wide))
            };
            Ok(opens_nothing(
                &probes(truths, deployment, table, narrowed, true, kept)?,
                wide,
            ))
        })? {
            key.retain(|&column| column != found.column);
            removed.push(found);
        }
        if removed.is_empty() {
            return Ok(());
        }
        let mut fixed = Vec::with_capacity(removed.len());
        let mut deferrable = Vec::new();
        for found in &removed {
            let parent = found.foreign_key.referenced_table(database)?.table_name();
            fixed.push(format!(
                "'{}' fixed by ({}) through '{parent}'",
                found.column.column_name(),
                list::<DB>(&found.determinant)
            ));
            if found.foreign_key.deferral(database).is_deferrable() && !deferrable.contains(&parent)
            {
                deferrable.push(parent);
            }
        }
        let name = table.table_name();
        let columns = removed
            .iter()
            .map(|found| format!("'{}'", found.column.column_name()))
            .collect::<Vec<_>>()
            .join(", ");
        let (identity, kept) = if removed.len() == 1 {
            ("it adds", "its")
        } else {
            ("these columns add", "their")
        };
        let checked = if deferrable.is_empty() {
            String::new()
        } else {
            format!(
                " once the deferrable foreign key into '{}' is checked",
                deferrable.join("', '")
            )
        };
        let referencing = referencing_tables(database, table, primary_key)?;
        let unique = if referencing.is_empty() {
            String::new()
        } else {
            format!(
                ", and keep UNIQUE ({}) for the foreign keys of '{}' that reference it",
                list::<DB>(primary_key),
                referencing.join("', '")
            )
        };
        let deferral = if deferrable.is_empty() {
            ""
        } else {
            ", and every transaction relying on the deferral, since the narrower key is checked before the deferred foreign key"
        };
        reporter.table(
            table,
            format!(
                "Primary key ({}) of '{name}' holds {}, so {identity} no row identity{checked}.",
                list::<DB>(primary_key),
                fixed.join(", ")
            ),
            format!(
                "Make ({}) the primary key of '{name}', keeping {columns} with {kept} NOT NULL, foreign key and checks{unique}. Review incoming references, replica identity and unique violation errors before migrating{deferral}.",
                list::<DB>(&key)
            ),
        )?;
        Ok(())
    }
}

impl<DB: DatabaseLike> TableRule for SuperkeyPrimaryKey<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let truths = reporter.truths();
        let primary_key: Vec<&DB::Column> = table.primary_key_columns(database)?.collect();
        if primary_key.len() < 2 {
            return Ok(());
        }
        let mut contained: Vec<Vec<&DB::Column>> = Vec::new();
        for key in equality_keys(truths, table)? {
            if key.len() < primary_key.len()
                && key.iter().all(|column| primary_key.contains(column))
                && !contained.iter().any(|found| {
                    found.len() == key.len() && key.iter().all(|column| found.contains(column))
                })
            {
                contained.push(key);
            }
        }
        if contained.is_empty() {
            return Self::report_determined(truths, table, &primary_key, reporter);
        }
        let keys = contained
            .iter()
            .map(|key| format!("({})", list::<DB>(key)))
            .collect::<Vec<_>>()
            .join(" and ");
        let name = table.table_name();
        reporter.table(
            table,
            format!(
                "Primary key ({}) of '{name}' contains the unique key {keys}, so its other columns add no row identity.",
                list::<DB>(&primary_key)
            ),
            format!(
                "Make {} the primary key of '{name}', after moving any foreign key that references the wider key.",
                contained
                    .iter()
                    .min_by_key(|key| key.len())
                    .map_or_else(String::new, |key| format!("({})", list::<DB>(key)))
            ),
        )?;
        Ok(())
    }
}

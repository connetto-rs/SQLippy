//! Submodule providing the `HomogeneousColumn` rule.

use crate::rules::truth_support::Truths;
use sqlparser_expr_eval::predicate::conjuncts;
use std::ops::ControlFlow;

use sql_traits::{
    errors::LookupError,
    traits::{
        CheckConstraintLike, ColumnLike, DatabaseLike, ForeignKeyLike, TableIndexLike, TableLike,
    },
    utils::walk::walk,
};
use sqlparser::ast::{Expr, Value, Visitor};

use crate::{
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        closed_set_support::{names_cast_column, names_column},
        grant_support::is_subscribed,
        key_support::checked_whenever_set,
        literal_support::literal,
        null_support::may_hold_null,
        policy_support::equated,
    },
    traits::{ColumnRule, Constrainer, GenericConstrainer, Reporter},
};
use sql_traits::structs::CheckedRows;

rule_definition!(
    /// Struct defining a rule that reports a homogeneous column, one holding
    /// the same value on every row of its table, or that value and `NULL`.
    ///
    /// A column is homogeneous in three spellings.
    ///
    /// - Its default is a literal other than `NULL` and a top-level conjunct
    ///   `column = literal` of a validated check of its table, or a field of a
    ///   row-value equality there, holds it there, in either operand order,
    ///   compared through parentheses and casts. A check added `NOT VALID`
    ///   fixes nothing, since rows stored before it may hold any value.
    /// - It is generated, stored or virtual, as a literal other than `NULL`
    ///   under parentheses, casts and a sign.
    /// - An enforced and validated foreign key pairs it with a homogeneous
    ///   column, transitively through chains of keys. The key must check
    ///   every row where the column holds a value, so it is `MATCH FULL` or
    ///   none of its other referencing columns may hold `NULL` while the
    ///   column holds a value, being `NOT NULL` or kept set by a check such
    ///   as `CHECK ((namespace_id IS NULL) = (user_id IS NULL))`, since
    ///   `MATCH SIMPLE` checks nothing on a row with a `NULL` in the key.
    ///
    /// A column that may hold `NULL` is reported as holding the value or
    /// `NULL`, a nullness its other columns state already.
    ///
    /// # The discriminator copy
    ///
    /// One homogeneous column is left silent, the copy `d` of a varying
    /// column `t` through which a table `S` keys itself to the rows of `T`
    /// whose `t` holds the value of `d`, as in
    /// `FOREIGN KEY (id, kind) REFERENCES grantees (id, kind)` with `kind`
    /// generated as `'user'`, or a slot reference
    /// `FOREIGN KEY (slot_id, template_id, slot_role_id) REFERENCES slots (id, template_id, role_id)`
    /// with `slot_role_id` generated as `'input'`. The key may carry any
    /// other columns. It is skipped only when all of these hold.
    ///
    /// - `d` cannot hold `NULL`, and exactly one foreign key of `S` holds it,
    ///   enforced, validated and not self-referential. The key is
    ///   `MATCH FULL` or none of its other referencing columns may hold
    ///   `NULL`, so it checks every row.
    /// - `t` is not homogeneous in `T`.
    /// - `d` is in no key, index or index predicate of `S`, and every
    ///   conjunct of a check of `S` that names it fixes it to its value.
    ///
    /// A table may hold several copies, one per key. Every other homogeneous
    /// column of `S` is still reported, one inside its primary key included.
    ///
    /// The copy exists because PostgreSQL offers no declarative way to say
    /// that a row references a row of one kind. A foreign key compares
    /// stored columns only, so it cannot hold a literal, and its
    /// referenced columns must be a non-deferrable unique or primary key
    /// constraint or a non-partial unique index, so it cannot target
    /// `UNIQUE (id) WHERE kind = 'user'`. PostgreSQL 18 refuses virtual
    /// generated columns in foreign keys and unique constraints, so the copy
    /// takes storage. The skip goes once PostgreSQL accepts one of these.
    ///
    /// - A foreign key over a virtual generated column, proposed in
    ///   [foreign key on virtual generated column](https://commitfest.postgresql.org/patch/5782/)
    ///   and withdrawn from the PostgreSQL 19 final commitfest on 2026-03-13.
    /// - `CREATE ASSERTION` from SQL-92, which states disjointness without
    ///   the copy. Its
    ///   [PostgreSQL implementation](https://commitfest.postgresql.org/patch/1604/)
    ///   was returned with feedback in 2019, and Oracle Database 26
    ///   implements assertions.
    ///
    /// The alternatives today are a constraint trigger, which no reader of
    /// declarations can follow, or one relationship table per subtype, which
    /// [`ParallelTables`](crate::prelude::ParallelTables) reports.
    ///
    /// Nor is a column of a table the deployment declares subscribed with
    /// [`Deployment::with_subscribed_table`](crate::deployment::Deployment::with_subscribed_table)
    /// reported, since it takes the shape of the publisher's, where the
    /// finding belongs.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = HomogeneousColumn::default().into();
    /// let generated = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE entries (id INT PRIMARY KEY, kind TEXT GENERATED ALWAYS AS ('entry') STORED NOT NULL);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&generated).is_err());
    /// let subtype = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE grantees (id INT PRIMARY KEY, kind TEXT NOT NULL, UNIQUE (id, kind));
    ///      CREATE TABLE users (
    ///          id INT PRIMARY KEY,
    ///          kind TEXT GENERATED ALWAYS AS ('user') STORED NOT NULL,
    ///          FOREIGN KEY (id, kind) REFERENCES grantees (id, kind)
    ///      );",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&subtype).is_ok());
    /// ```
    HomogeneousColumn,
    register_column_rule,
    LintGroup::Pedantic,
    "A column holding one value on every row carries no information, so every row stores, and every key and index repeats, a value the schema already states.",
    Some("https://www.postgresql.org/docs/current/sql-createtable.html"),
    RuleExample {
        bad: "CREATE TABLE entries (id INT PRIMARY KEY, kind TEXT GENERATED ALWAYS AS ('entry') STORED NOT NULL);",
        good: "CREATE TABLE entries (id INT PRIMARY KEY);",
    },
    Basis::Declared
);

/// How a column comes to hold one value on every row.
enum Evidence<'db, C> {
    /// A literal default a validated check holds the column to.
    Fixed,
    /// A generation expression that is a literal.
    Generated,
    /// A foreign key pairing the column with this homogeneous column.
    Referenced(&'db C),
}

/// A column holding one value on every row it does not leave `NULL`.
struct Homogeneous<'db, C> {
    evidence: Evidence<'db, C>,
    /// The literal every row holds, written where the chain of keys starts.
    value: &'db Expr,
    /// Whether a row may hold `NULL` instead.
    nullable: bool,
}

/// Whether `conjunct` equates `column` with `fixed` in either operand order,
/// alone or as a field of a row value, the literal compared through
/// parentheses and casts.
fn fixes(conjunct: &Expr, column: &str, fixed: &Value) -> bool {
    equated(conjunct).into_iter().any(|(left, right)| {
        (names_cast_column(left, column) && literal(right) == Some(fixed))
            || (names_cast_column(right, column) && literal(left) == Some(fixed))
    })
}

/// Whether a validated check of the table of `column` holds it to `fixed`.
fn held<DB: DatabaseLike>(
    database: &DB,
    column: &DB::Column,
    fixed: &Value,
) -> Result<bool, LookupError> {
    let stored = column.stored_column_name();
    for check in column.check_constraints(database)? {
        if CheckedRows::Stored.checked_by(check, database)?
            && conjuncts(check.expression(database))
                .into_iter()
                .any(|conjunct| fixes(conjunct, &stored, fixed))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `expression` names the column whose stored name is `column`
/// anywhere inside it.
fn mentions(expression: &Expr, column: &str) -> bool {
    struct Mention<'c>(&'c str);
    impl Visitor for Mention<'_> {
        type Break = ();
        fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
            if names_column(expression, self.0) {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }
    }
    walk(expression, &mut Mention(column)).is_break()
}

/// How `column` holds one value on every row, or `None` when nothing
/// declared fixes it. `visiting` holds the columns whose foreign keys the
/// walk is already following, so a cycle of keys ends.
fn homogeneous<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    column: &'db DB::Column,
    visiting: &mut Vec<&'db DB::Column>,
) -> Result<Option<Homogeneous<'db, DB::Column>>, LookupError> {
    let database = truths.database();
    if let Some(value) = column.generated_constant() {
        return Ok(Some(Homogeneous {
            evidence: Evidence::Generated,
            value,
            nullable: false,
        }));
    }
    let nullable = may_hold_null(truths, column)?;
    if let Some(default) = column.default_expression()
        && let Some(fixed) = literal(default).filter(|value| !matches!(value, Value::Null))
        && held(database, column, fixed)?
    {
        return Ok(Some(Homogeneous {
            evidence: Evidence::Fixed,
            value: default,
            nullable,
        }));
    }
    visiting.push(column);
    let found = referenced(truths, column, nullable, visiting);
    visiting.pop();
    found
}

/// Whether `foreign_key` is validated and checks every row where `column`
/// holds a value, as [`checked_whenever_set`] reads the key.
fn checks_every_row<DB: DatabaseLike>(
    truths: Truths<'_, DB>,
    foreign_key: &DB::ForeignKey,
    column: &DB::Column,
) -> Result<bool, LookupError> {
    let database = truths.database();
    Ok(
        foreign_key.is_validated(database)?
            && checked_whenever_set(truths, foreign_key, &[column])?,
    )
}

/// How `column` holds one value through an enforced and validated foreign
/// key checking every row where it holds a value, pairing it with a
/// homogeneous column.
fn referenced<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    column: &'db DB::Column,
    nullable: bool,
    visiting: &mut Vec<&'db DB::Column>,
) -> Result<Option<Homogeneous<'db, DB::Column>>, LookupError> {
    let database = truths.database();
    for foreign_key in column.foreign_keys(database)? {
        if !checks_every_row(truths, foreign_key, column)? {
            continue;
        }
        for (host, target) in foreign_key
            .host_columns(database)?
            .zip(foreign_key.referenced_columns(database)?)
        {
            if host != column || visiting.contains(&target) {
                continue;
            }
            if let Some(found) = homogeneous(truths, target, visiting)? {
                return Ok(Some(Homogeneous {
                    evidence: Evidence::Referenced(target),
                    value: found.value,
                    nullable,
                }));
            }
        }
    }
    Ok(None)
}

/// Whether `index` keys on `column`, whose stored name is `stored`, in its
/// columns, its `INCLUDE` list or its predicate.
fn indexes<DB: DatabaseLike, I: TableIndexLike<DB = DB>>(
    database: &DB,
    index: &I,
    column: &DB::Column,
    stored: &str,
) -> Result<bool, LookupError> {
    Ok(index.columns(database)?.any(|key| key == column)
        || index.include_columns(database)?.any(|key| key == column)
        || index
            .predicate()
            .is_some_and(|predicate| mentions(predicate, stored)))
}

/// Whether `column`, holding `value` on every row and never `NULL`, is a
/// discriminator copy its table keys a reference through, as
/// [`HomogeneousColumn`] lays the pattern out.
fn discriminator_copy<'db, DB: DatabaseLike>(
    truths: Truths<'db, DB>,
    column: &'db DB::Column,
    value: &Expr,
) -> Result<bool, LookupError> {
    let database = truths.database();
    let table = column.table(database);
    if table
        .primary_key_columns(database)?
        .any(|key| key == column)
    {
        return Ok(false);
    }
    let mut pairings = Vec::new();
    for foreign_key in table.foreign_keys(database)? {
        for (host, target) in foreign_key
            .host_columns(database)?
            .zip(foreign_key.referenced_columns(database)?)
        {
            if host == column {
                pairings.push((foreign_key, target));
            }
        }
    }
    let &[(foreign_key, discriminator)] = pairings.as_slice() else {
        return Ok(false);
    };
    if !checks_every_row(truths, foreign_key, column)?
        || foreign_key.is_self_referential(database)?
        || homogeneous(truths, discriminator, &mut Vec::new())?.is_some()
    {
        return Ok(false);
    }
    let stored = column.stored_column_name();
    let fixed = literal(value);
    for check in table.check_constraints(database)? {
        for conjunct in conjuncts(check.expression(database)) {
            if mentions(conjunct, &stored)
                && !fixed.is_some_and(|fixed| fixes(conjunct, &stored, fixed))
            {
                return Ok(false);
            }
        }
    }
    for index in table.unique_indices(database)? {
        if indexes(database, index, column, &stored)? {
            return Ok(false);
        }
    }
    for index in table.indices(database)? {
        if indexes(database, index, column, &stored)? {
            return Ok(false);
        }
    }
    for index in table.exclusion_indices(database)? {
        if indexes(database, index, column, &stored)? {
            return Ok(false);
        }
    }
    Ok(true)
}

impl<DB: DatabaseLike> ColumnRule for HomogeneousColumn<DB> {
    type Database = DB;

    fn check_column(
        &self,
        database: &Self::Database,
        column: &<Self::Database as DatabaseLike>::Column,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let truths = reporter.truths();
        let table = column.table(database);
        if is_subscribed(database, reporter.deployment(), table) {
            return Ok(());
        }
        let Some(found) = homogeneous(truths, column, &mut Vec::new())? else {
            return Ok(());
        };
        if !found.nullable && discriminator_copy(truths, column, found.value)? {
            return Ok(());
        }
        let name = format!("{}.{}", table.table_name(), column.column_name());
        let value = found.value;
        let held = if found.nullable {
            "every row holds that value or NULL"
        } else {
            "every row holds that same value"
        };
        let (message, resolution) = match found.evidence {
            Evidence::Fixed => (
                format!("Column '{name}' defaults to {value} and a check holds it there, so {held}."),
                "Drop the column with its default and its check, and key any reference that carries it by the columns that vary.".to_owned(),
            ),
            Evidence::Generated => (
                format!("Column '{name}' is generated as {value}, so {held}."),
                "Drop the column, and key any reference that carries it by the columns that vary.".to_owned(),
            ),
            Evidence::Referenced(target) => {
                let target = format!(
                    "{}.{}",
                    target.table(database).table_name(),
                    target.column_name()
                );
                (
                    format!(
                        "Column '{name}' references '{target}', which holds {value} on every row, so {held}."
                    ),
                    format!(
                        "Drop '{target}' or take it out of the key this column references, then drop the column from its foreign key and its table."
                    ),
                )
            }
        };
        reporter.column(column, message, resolution)?;
        Ok(())
    }
}

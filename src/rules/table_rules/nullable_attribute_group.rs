//! Submodule providing the `NullableAttributeGroup` rule.

use std::{convert::Infallible, iter, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    structs::{Assumption, IdentifierCase, Outcomes, TruthMemo},
    traits::{CheckConstraintLike, ColumnLike, DatabaseLike, IndexLike, TableIndexLike, TableLike},
    utils::walk::walk_expressions,
};
use sqlparser::ast::{BinaryOperator, Expr, Ident};

use crate::{
    error::Interruption,
    lint::{LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        authority_support::is_literal,
        closed_set_support::stored_name,
        external_key_support::table_references,
        key_support::Reference,
        null_support::{checked_assumptions, null_test},
    },
    traits::{Constrainer, GenericConstrainer, Reporter, TableRule},
};

rule_definition!(
    /// Struct defining a rule that reports two or more nullable columns of a
    /// table that its checks keep `NULL` together, so each row holds all of
    /// them or none, as the attributes of an optional fact such as the
    /// decision on a submission do.
    ///
    /// Elmasri and Navathe, *Fundamentals of Database Systems*, 7th edition,
    /// advise against attributes that are `NULL` in many rows in guideline 3
    /// of chapter 14, and step 3 of the mapping of chapter 9 keeps an
    /// optional relationship in a table of its own. Such a table holds the
    /// fact in `NOT NULL` columns, its primary key references the row the
    /// fact is about, and the presence of its row records that the fact
    /// exists. The suggestion concerns design, and the checks keeping the
    /// columns together lose no integrity.
    ///
    /// A group holds the columns the table's enforced and validated checks
    /// keep `NULL` together, through a chain of checks as well, and each group
    /// is reported once when a row may hold all of its columns and a row may
    /// hold none. Generated columns belong to no group. When the checks make
    /// the group `NULL` exactly when a column no row holds `NULL` in equals a
    /// literal, or exactly when it does not, as `(state = 0) = (decision_code
    /// IS NULL)` does, the finding names that comparison. A comparison over a
    /// nullable column constrains nothing on a row holding `NULL` in it, and
    /// a check requiring the columns in one state while allowing any of them
    /// in another keeps them apart.
    ///
    /// Three kinds of group are left alone.
    ///
    /// - An optional reference, every column of the group belonging to a
    ///   foreign key whose columns in the group join those of the others, as
    ///   a reference to a slot and a reference to the slot's model share the
    ///   model. A foreign key the deployment declares with
    ///   [`Deployment::with_external_foreign_key`](crate::deployment::Deployment::with_external_foreign_key)
    ///   counts as well. A column no foreign key holds, such as the time of a
    ///   decision beside the proposal it selected, keeps the group reported.
    /// - An identifier without a foreign key, the names of the group's
    ///   columns, once one prefix they share is stripped, being those of the
    ///   primary key or a unique key of a table of the schema, with
    ///   compatible types, as `(installation_namespace_id, installation_id)`
    ///   of an audit log names `(namespace_id, id)` of an installation.
    /// - One arm of an exclusive choice, where every row holding the group
    ///   holds `NULL` in some other nullable columns and every row without it
    ///   holds one of them, as a variable read from exactly one of a
    ///   parameter, a reading and an asset does.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = NullableAttributeGroup::default().into();
    /// let inline = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE submissions (id INT PRIMARY KEY, state INT NOT NULL,
    ///        decision_code INT, decision_weight INT,
    ///        CHECK ((state = 0) = (decision_code IS NULL)),
    ///        CHECK ((decision_code IS NULL) = (decision_weight IS NULL)));",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&inline).is_err());
    /// let split = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE submissions (id INT PRIMARY KEY);
    ///      CREATE TABLE submission_decisions (
    ///        submission_id INT PRIMARY KEY REFERENCES submissions (id),
    ///        decision_code INT NOT NULL, decision_weight INT NOT NULL);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&split).is_ok());
    /// ```
    NullableAttributeGroup,
    register_table_rule,
    LintGroup::Pedantic,
    "Nullable columns that a row holds all or none of store an optional fact in its parent's row, so each row without the fact carries their NULLs and only checks tie them together, where a table keyed by the parent holds the fact in NOT NULL columns and records it by the presence of a row.",
    Some("https://search.worldcat.org/isbn/9780133970777"),
    RuleExample {
        bad: "CREATE TABLE submissions (id bigint PRIMARY KEY, state integer NOT NULL, decision_code integer, decision_weight integer, CHECK ((state = 0) = (decision_code IS NULL)), CHECK ((decision_code IS NULL) = (decision_weight IS NULL)));",
        good: "CREATE TABLE submissions (id bigint PRIMARY KEY);\n\
CREATE TABLE submission_decisions (submission_id bigint PRIMARY KEY REFERENCES submissions (id), decision_code integer NOT NULL, decision_weight integer NOT NULL);",
    }
);

/// The rows of one table its enforced and validated checks admit, read
/// through one memo so the guarantees the checks seed are computed once.
struct Rows<'a, DB: DatabaseLike> {
    database: &'a DB,
    table: &'a DB::Table,
    checks: Vec<Assumption<'a, DB>>,
    memo: TruthMemo<'a>,
}

impl<DB: DatabaseLike> Rows<'_, DB> {
    /// The outcomes `expression` may take on a row that also takes the
    /// outcomes `assumed` gives each expression, none when no row does.
    fn outcomes(
        &self,
        expression: &Expr,
        assumed: &[(&Expr, Outcomes)],
    ) -> Result<Outcomes, LookupError> {
        let mut assumptions = self.checks.clone();
        assumptions.extend(
            assumed
                .iter()
                .map(|&(expression, outcomes)| Assumption::Expression {
                    expression,
                    outcomes,
                }),
        );
        Ok(self
            .table
            .truth_under_memoized(
                self.database,
                expression,
                IdentifierCase::AsWritten,
                &assumptions,
                &self.memo,
            )?
            .outcomes)
    }
}

/// For each of `columns`, one index shared by every column `checks` read
/// together with it, directly or through other columns, or `None` when no
/// check reads it beside another column. Checks reading apart constrain
/// apart, so only columns sharing an index may be kept `NULL` together.
fn linked<DB: DatabaseLike>(
    database: &DB,
    checks: &[Assumption<'_, DB>],
    columns: &[&DB::Column],
) -> Result<Vec<Option<usize>>, LookupError> {
    fn root(parent: &mut [usize], mut node: usize) -> usize {
        while parent[node] != node {
            parent[node] = parent[parent[node]];
            node = parent[node];
        }
        node
    }
    let mut parent: Vec<usize> = (0..columns.len()).collect();
    let mut beside = vec![false; columns.len()];
    for assumption in checks {
        let Assumption::Check(check) = assumption else {
            continue;
        };
        let read: Vec<usize> = check
            .columns(database)?
            .filter_map(|read| columns.iter().position(|column| *column == read))
            .collect();
        if let [first, rest @ ..] = read.as_slice()
            && !rest.is_empty()
        {
            beside[*first] = true;
            for &other in rest {
                beside[other] = true;
                let (left, right) = (root(&mut parent, *first), root(&mut parent, other));
                parent[right] = left;
            }
        }
    }
    Ok((0..columns.len())
        .map(|position| beside[position].then(|| root(&mut parent, position)))
        .collect())
}

/// A column of the table that a row may hold `NULL` in and may hold a value
/// in.
struct Optional<'a, C> {
    column: &'a C,
    /// The index [`linked`] gives the column.
    linked: usize,
    /// `column IS NULL`.
    absent: Expr,
    /// `column IS NOT NULL`.
    present: Expr,
}

/// The groups of two or more `optional` columns `rows` hold `NULL` together,
/// each in table order. A group gathers the columns its first column keeps
/// `NULL` with, among those sharing its [`linked`] index.
fn groups<'o, 'a, DB: DatabaseLike>(
    rows: &Rows<'_, DB>,
    optional: &'o [Optional<'a, DB::Column>],
) -> Result<Vec<Vec<&'o Optional<'a, DB::Column>>>, LookupError> {
    let mut grouped = vec![false; optional.len()];
    let mut groups = Vec::new();
    for (position, first) in optional.iter().enumerate() {
        if grouped[position] {
            continue;
        }
        let mut group = vec![first];
        for (other_position, other) in optional.iter().enumerate().skip(position + 1) {
            if grouped[other_position] || other.linked != first.linked {
                continue;
            }
            if !rows
                .outcomes(&other.absent, &[(&first.absent, Outcomes::TRUE)])?
                .falsity
                && !rows
                    .outcomes(&other.absent, &[(&first.present, Outcomes::TRUE)])?
                    .truth
            {
                grouped[other_position] = true;
                group.push(other);
            }
        }
        if group.len() > 1 {
            groups.push(group);
        }
    }
    Ok(groups)
}

/// Whether every column of `group` belongs to one of `references`, and the
/// references holding them join through the columns of `group` they share,
/// so the group is one optional reference and the columns it is checked
/// with.
fn is_reference<DB: DatabaseLike>(references: &[Reference<'_, DB>], group: &[&DB::Column]) -> bool {
    let mut held: Vec<Vec<&DB::Column>> = references
        .iter()
        .map(|reference| {
            reference
                .host_columns()
                .filter(|column| group.contains(column))
                .collect::<Vec<_>>()
        })
        .filter(|held| !held.is_empty())
        .collect();
    let Some(mut reached) = held.pop() else {
        return false;
    };
    while let Some(index) = held
        .iter()
        .position(|columns| columns.iter().any(|column| reached.contains(column)))
    {
        reached.extend(held.swap_remove(index));
    }
    group.iter().all(|column| reached.contains(column))
}

/// Whether the stored names of `group`, once one prefix they all share is
/// stripped, are those of the primary key or a unique key of a table of the
/// schema, each column compatible with the key column it names, so the
/// group is one identifier of a row that no foreign key checks.
fn is_identifier<DB: DatabaseLike>(
    database: &DB,
    group: &[&DB::Column],
) -> Result<bool, LookupError> {
    let names: Vec<_> = group
        .iter()
        .map(|column| column.stored_column_name())
        .collect();
    let first = &names[0];
    let prefixes = iter::once(0).chain(
        first
            .match_indices('_')
            .map(|(position, _)| position + 1)
            .filter(|&end| end < first.len()),
    );
    let mut stripped: Vec<Vec<&str>> = Vec::new();
    for end in prefixes {
        let prefix = &first[..end];
        if let Some(rest) = names
            .iter()
            .map(|name| name.strip_prefix(prefix).filter(|rest| !rest.is_empty()))
            .collect::<Option<Vec<&str>>>()
        {
            stripped.push(rest);
        }
    }
    let matches_key = |key: &[&DB::Column]| {
        key.len() == group.len()
            && stripped.iter().any(|rest| {
                group.iter().zip(rest).all(|(column, name)| {
                    key.iter().any(|key_column| {
                        key_column.stored_column_name() == *name
                            && ColumnLike::is_compatible_with(*column, database, *key_column)
                    })
                })
            })
    };
    for table in database.tables() {
        if matches_key(&table.primary_key_columns(database)?.collect::<Vec<_>>()) {
            return Ok(true);
        }
        for index in table.unique_indices(database)? {
            if index.predicate().is_none()
                && matches_key(&index.columns(database)?.collect::<Vec<_>>())
            {
                return Ok(true);
            }
        }
        for index in table.indices(database)?.filter(|index| index.is_unique()) {
            if index.predicate().is_none()
                && matches_key(&index.columns(database)?.collect::<Vec<_>>())
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether the group led by `first` is one arm of an exclusive choice, some
/// `others` being `NULL` on every row holding the group and no row without it
/// holding `NULL` in all of them.
fn is_arm<DB: DatabaseLike>(
    rows: &Rows<'_, DB>,
    first: &Optional<'_, DB::Column>,
    others: &[&Optional<'_, DB::Column>],
) -> Result<bool, LookupError> {
    let mut none = vec![(&first.absent, Outcomes::TRUE)];
    for other in others {
        if !rows
            .outcomes(&other.absent, &[(&first.present, Outcomes::TRUE)])?
            .falsity
        {
            none.push((&other.absent, Outcomes::TRUE));
        }
    }
    Ok(none.len() > 1 && rows.outcomes(&first.absent, &none)? == Outcomes::NONE)
}

/// A comparison of a column no row holds `NULL` in with a literal, which
/// the checks may tie the presence of a group to.
struct Comparison {
    /// The comparison with `=`, naming the column by its stored name.
    expression: Expr,
    /// The comparison as the finding writes it.
    rendered: String,
}

/// The comparisons of a column no row holds `NULL` in with a literal that
/// the checks of `rows` write, with `=` or `<>`, each once.
fn comparisons<DB: DatabaseLike>(rows: &Rows<'_, DB>) -> Result<Vec<Comparison>, LookupError> {
    let mut written: Vec<(String, Expr)> = Vec::new();
    for assumption in &rows.checks {
        let Assumption::Check(check) = assumption else {
            continue;
        };
        let ControlFlow::Continue(()) =
            walk_expressions(check.expression(rows.database), |expression| {
                if let Expr::BinaryOp {
                    left,
                    op: BinaryOperator::Eq | BinaryOperator::NotEq,
                    right,
                } = expression
                {
                    for (column, value) in [(left, right), (right, left)] {
                        if is_literal(value)
                            && let Some(name) = stored_name(column)
                        {
                            written.push((name.into_owned(), (**value).clone()));
                        }
                    }
                }
                ControlFlow::<Infallible>::Continue(())
            });
    }
    let mut comparisons: Vec<Comparison> = Vec::new();
    for (name, value) in written {
        let Some(column) = rows
            .table
            .columns(rows.database)?
            .find(|column| column.stored_column_name() == name)
        else {
            continue;
        };
        let rendered = format!("{} = {value}", column.column_name());
        if comparisons
            .iter()
            .any(|comparison| comparison.rendered == rendered)
            || rows.outcomes(&null_test(column, true), &[])?.truth
        {
            continue;
        }
        comparisons.push(Comparison {
            expression: Expr::BinaryOp {
                left: Box::new(Expr::Identifier(Ident::with_quote('"', name))),
                op: BinaryOperator::Eq,
                right: Box::new(value),
            },
            rendered,
        });
    }
    Ok(comparisons)
}

/// The first of `comparisons` the presence of the group `absent` tests is
/// tied to, with whether the group is `NULL` exactly when the comparison
/// holds rather than exactly when it fails.
fn tied<'c, DB: DatabaseLike>(
    rows: &Rows<'_, DB>,
    absent: &Expr,
    comparisons: &'c [Comparison],
) -> Result<Option<(&'c Comparison, bool)>, LookupError> {
    for comparison in comparisons {
        let when_true = rows.outcomes(absent, &[(&comparison.expression, Outcomes::TRUE)])?;
        let when_false = rows.outcomes(absent, &[(&comparison.expression, Outcomes::FALSE)])?;
        if when_true == Outcomes::TRUE && when_false == Outcomes::FALSE {
            return Ok(Some((comparison, true)));
        }
        if when_true == Outcomes::FALSE && when_false == Outcomes::TRUE {
            return Ok(Some((comparison, false)));
        }
    }
    Ok(None)
}

impl<DB: DatabaseLike> TableRule for NullableAttributeGroup<DB> {
    type Database = DB;

    fn check_table(
        &self,
        database: &Self::Database,
        table: &<Self::Database as DatabaseLike>::Table,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let checks = checked_assumptions(database, table)?;
        if checks.is_empty() {
            return Ok(());
        }
        let columns: Vec<&DB::Column> = table.columns(database)?.collect();
        let linked = linked(database, &checks, &columns)?;
        let rows = Rows {
            database,
            table,
            checks,
            memo: TruthMemo::new(),
        };
        let mut optional = Vec::new();
        for (&column, linked) in columns.iter().zip(linked) {
            let Some(linked) = linked else {
                continue;
            };
            if column.generation_expression().is_some() || !column.is_nullable(database)? {
                continue;
            }
            let absent = null_test(column, true);
            let possible = rows.outcomes(&absent, &[])?;
            if possible.truth && possible.falsity {
                optional.push(Optional {
                    column,
                    linked,
                    absent,
                    present: null_test(column, false),
                });
            }
        }
        let groups = groups(&rows, &optional)?;
        if groups.is_empty() {
            return Ok(());
        }
        let references = table_references(database, reporter.deployment(), table)?;
        let comparisons = comparisons(&rows)?;
        let name = table.table_name();
        for group in groups {
            let first = group[0];
            let members: Vec<&DB::Column> = group.iter().map(|member| member.column).collect();
            let others: Vec<&Optional<'_, DB::Column>> = optional
                .iter()
                .filter(|other| other.linked == first.linked && !members.contains(&other.column))
                .collect();
            if is_reference(&references, &members)
                || is_identifier(database, &members)?
                || is_arm(&rows, first, &others)?
            {
                continue;
            }
            let columns = format!(
                "({})",
                members
                    .iter()
                    .map(ColumnLike::column_name)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let (message, resolution) = match tied(&rows, &first.absent, &comparisons)? {
                Some((comparison, true)) => (
                    format!(
                        "The columns {columns} of '{name}' are NULL exactly when {}, so they store an optional fact in nullable columns of its rows.",
                        comparison.rendered
                    ),
                    format!(
                        "Move {columns} into a table whose primary key references '{name}', declare them NOT NULL there, and let its row exist exactly where {} fails, keeping on it any outcome the other values of the compared column record.",
                        comparison.rendered
                    ),
                ),
                Some((comparison, false)) => (
                    format!(
                        "The columns {columns} of '{name}' hold values exactly when {}, so they store an optional fact in nullable columns of its rows.",
                        comparison.rendered
                    ),
                    format!(
                        "Move {columns} into a table whose primary key references '{name}', declare them NOT NULL there, and let its row exist exactly where {} holds.",
                        comparison.rendered
                    ),
                ),
                None => (
                    format!(
                        "The columns {columns} of '{name}' are NULL together, so they store an optional fact in nullable columns of its rows."
                    ),
                    format!(
                        "Move {columns} into a table whose primary key references '{name}', declare them NOT NULL there, and let the presence of its row record the fact."
                    ),
                ),
            };
            reporter.table(table, message, resolution)?;
        }
        Ok(())
    }
}

//! Submodule providing the `UnrestrictedIntervalUnits` rule.

use sql_traits::traits::{
    ColumnLike, DataTypeLike, DatabaseLike, DomainLike, FunctionLike, TableLike,
};
use sqlparser::ast::ArgMode;

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        function_reach_support::is_builtin,
        interval_class_support::{Classes, column_classes, domain_classes, type_classes},
    },
    traits::{Constrainer, GenericConstrainer, Reporter, SchemaRule, reporter::signature},
};

rule_definition!(
    /// Struct defining a rule that reports an `interval` column, domain,
    /// function parameter or function result open to more than one of
    /// months, days and clock time.
    ///
    /// PostgreSQL stores an interval as months, days and microseconds, and
    /// compares intervals by counting a month as 30 days and a day as 24
    /// hours, so such a column holds `'1 month'` and `'30 days'` as one
    /// value while they move a date to different days.
    ///
    /// An interval keeps months alone under the qualifiers `YEAR`, `MONTH`
    /// and `YEAR TO MONTH`, and drops clock time under `DAY`. `DAY TO HOUR`,
    /// `HOUR TO SECOND` and the other qualifiers keep all three. A check of
    /// the column, of its table or of the domain restricts it when the
    /// `AND` of its conjuncts holds the other fields at zero.
    /// `date_trunc('day', v) = v` zeroes the clock time and
    /// `date_trunc('month', v) = INTERVAL '0'` the months, and
    /// `extract(f FROM v) = 0` or `date_part('f', v) = 0` zero the months
    /// when both `year` and `month` are pinned, the days when `day` is, and
    /// the clock time when `hour`, `minute` and `second` are. Interval `=`
    /// compares `months * 30 + days` days plus the time, so
    /// `date_trunc('month', v) = v` admits `'1 day -24 hours'` and zeroes
    /// the days only once the clock time is zeroed, and
    /// `date_trunc('day', v) = INTERVAL '0'` admits `'1 mon -30 days'` and
    /// zeroes the days only once the months are zeroed. An array of
    /// intervals is judged by its element type. A column or a signature of
    /// a domain type is left to the domain, and PostgreSQL discards the
    /// qualifier of a function's argument and result types, so only a domain
    /// restricts them.
    ///
    /// The rule does not run on SQLite, which has no interval type.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sqlippy::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let constrainer: GenericConstrainer<ParserDB> = UnrestrictedIntervalUnits::default().into();
    /// let open = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL NOT NULL);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&open).is_err());
    /// let months = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL YEAR TO MONTH NOT NULL);",
    /// )
    /// .unwrap();
    /// assert!(constrainer.validate_schema(&months).is_ok());
    /// ```
    UnrestrictedIntervalUnits,
    register_schema_rule,
    LintGroup::Suspicious,
    "PostgreSQL compares intervals by counting a month as 30 days and a day as 24 hours, so an interval open to months, days and clock time holds values that move a date to different days or instants as equal.",
    Some("https://www.postgresql.org/docs/current/datatype-datetime.html#DATATYPE-INTERVAL-INPUT"),
    RuleExample {
        bad: "CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL NOT NULL);",
        good: "CREATE TABLE plans (id INT PRIMARY KEY, period INTERVAL YEAR TO MONTH NOT NULL);",
    },
    Basis::Declared,
    &[Engine::PostgreSql]
);

/// How to keep one class, the checks written over `subject`, or through
/// the element type for an array.
fn resolution<DB: DatabaseLike>(database: &DB, data_type: &DB::DataType, subject: &str) -> String {
    if data_type.array_element(database).is_some() {
        return ARRAY_RESOLUTION.to_owned();
    }
    format!(
        "Keep one class by declaring `INTERVAL YEAR TO MONTH` for months, or add a check holding the other fields at zero, as `date_trunc('day', {subject}) = {subject} AND date_trunc('month', {subject}) = INTERVAL '0'` for days or `date_trunc('month', {subject}) = INTERVAL '0' AND date_trunc('day', {subject}) = INTERVAL '0'` for clock time."
    )
}

const ARRAY_RESOLUTION: &str = "Keep one class by declaring `INTERVAL YEAR TO MONTH[]` for months, or an array of a domain restricted to one class, such as `CREATE DOMAIN days_span AS INTERVAL CHECK (date_trunc('day', VALUE) = VALUE AND date_trunc('month', VALUE) = INTERVAL '0')`, since `date_trunc` takes no array.";

const SIGNATURE_RESOLUTION: &str = "Declare it with a domain restricted to one class, such as `CREATE DOMAIN months_span AS INTERVAL YEAR TO MONTH`, since PostgreSQL discards a qualifier on a function's argument and result types.";

/// What `data_type`, an interval or an array of them, declares, as a
/// sentence names it.
fn declared_as<DB: DatabaseLike>(database: &DB, data_type: &DB::DataType) -> &'static str {
    if data_type.array_element(database).is_some() {
        "an interval array"
    } else {
        "an interval"
    }
}

/// Whether `data_type` is an interval or an array of them declared without
/// a domain, so the declaration itself carries the classes it admits.
fn plain_interval<DB: DatabaseLike>(database: &DB, data_type: &DB::DataType) -> bool {
    let element = data_type.array_element(database).unwrap_or(data_type);
    element.domain(database).is_none() && type_classes(database, element).is_some()
}

/// What values admitting `classes` lead PostgreSQL to, completing a
/// sentence.
fn consequence(classes: Classes) -> String {
    format!(
        "admitting {} together, which PostgreSQL compares by counting {}",
        classes.listed(),
        classes.assumption()
    )
}

impl<DB: DatabaseLike> SchemaRule for UnrestrictedIntervalUnits<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        for table in database.tables() {
            for column in table.columns(database)? {
                let data_type = column.data_type(database);
                if !plain_interval(database, data_type) {
                    continue;
                }
                let Some(classes) =
                    column_classes(database, column)?.filter(|classes| classes.mixes())
                else {
                    continue;
                };
                reporter.column(
                    column,
                    format!(
                        "Column '{}.{}' is {} {}.",
                        table.table_name(),
                        column.column_name(),
                        declared_as(database, data_type),
                        consequence(classes)
                    ),
                    resolution(database, data_type, column.column_name()),
                )?;
            }
        }
        for domain in database.domains() {
            let data_type = domain.data_type(database);
            if !plain_interval(database, data_type) {
                continue;
            }
            let Some(classes) = domain_classes(database, domain).filter(|classes| classes.mixes())
            else {
                continue;
            };
            reporter.domain(
                domain,
                format!(
                    "Domain '{}' is {} {}.",
                    domain.name(),
                    declared_as(database, data_type),
                    consequence(classes)
                ),
                resolution(database, data_type, "VALUE"),
            )?;
        }
        for function in database.functions() {
            if is_builtin(database, function) {
                continue;
            }
            let mut sites = Vec::new();
            let arguments = function
                .argument_names(database)
                .zip(function.argument_modes())
                .zip(function.argument_types(database));
            for (position, ((name, mode), declared)) in arguments.enumerate() {
                let mode = match mode {
                    ArgMode::In => "",
                    ArgMode::Out => "OUT ",
                    ArgMode::InOut => "INOUT ",
                    ArgMode::Variadic => "VARIADIC ",
                };
                let site = match name {
                    Some(name) => format!("{mode}parameter `{}`", name.name()),
                    None => format!("{mode}parameter {}", position + 1),
                };
                sites.push((site, declared));
            }
            if let Some(declared) = function.return_type(database) {
                sites.push(("its return type".to_owned(), declared));
            }
            for (name, declared) in function.returned_columns(database) {
                sites.push((format!("returned column `{}`", name.name()), declared));
            }
            let signature = signature(function, database);
            for (site, declared) in sites {
                if !plain_interval(database, declared) {
                    continue;
                }
                reporter.function(
                    function,
                    format!(
                        "Function '{signature}' declares {site} as {}, {}.",
                        declared_as(database, declared),
                        consequence(Classes::ALL)
                    ),
                    SIGNATURE_RESOLUTION.to_owned(),
                )?;
            }
        }
        Ok(())
    }
}

//! Runs SQLippy over the text in the editor and flattens what it reports into
//! plain data the page renders.

use std::fmt;

use sqlippy::prelude::*;
use sqlparser::{
    ast::Statement,
    dialect::{Dialect as Grammar, GenericDialect, PostgreSqlDialect, SQLiteDialect},
    parser::{Parser, ParserError},
};

/// An SQL dialect the editor's text can be read in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// PostgreSQL.
    PostgreSql,
    /// SQLite.
    Sqlite,
    /// The dialect-neutral grammar of `sqlparser`, checked as PostgreSQL.
    Generic,
}

impl Dialect {
    /// Every dialect, in the order [`DialectChoice::Automatic`] tries them.
    pub const ALL: [Self; 3] = [Self::PostgreSql, Self::Sqlite, Self::Generic];

    /// The name the picker shows.
    pub const fn name(self) -> &'static str {
        match self {
            Self::PostgreSql => "PostgreSQL",
            Self::Sqlite => "SQLite",
            Self::Generic => "Generic",
        }
    }

    /// Parses `sql` as this dialect into its statements and the schema they build.
    fn read(self, sql: &str) -> Result<(Vec<Statement>, ParserDB), AnalysisError> {
        match self {
            Self::PostgreSql => self.read_as::<PostgreSqlDialect>(sql),
            Self::Sqlite => self.read_as::<SQLiteDialect>(sql),
            Self::Generic => self.read_as::<GenericDialect>(sql),
        }
    }

    fn read_as<G: Grammar + Default>(
        self,
        sql: &str,
    ) -> Result<(Vec<Statement>, ParserDB), AnalysisError> {
        let database = ParserDB::parse::<G>(sql).map_err(|source| match source {
            sql_traits::errors::Error::SqlParserError { error, .. } => AnalysisError::Parse {
                dialect: self,
                source: error,
            },
            source => AnalysisError::Schema {
                dialect: self,
                source,
            },
        })?;
        let script =
            Parser::parse_sql(&G::default(), sql).map_err(|source| AnalysisError::Parse {
                dialect: self,
                source,
            })?;
        Ok((script, database))
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Which dialects the editor's text is read in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DialectChoice {
    /// The first of [`Dialect::ALL`] the SQL reads in.
    #[default]
    Automatic,
    /// This dialect alone.
    Only(Dialect),
}

impl DialectChoice {
    /// Every choice, in the order the picker lists them.
    pub const ALL: [Self; 4] = [
        Self::Automatic,
        Self::Only(Dialect::PostgreSql),
        Self::Only(Dialect::Sqlite),
        Self::Only(Dialect::Generic),
    ];

    /// The name the picker shows.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Automatic => "Automatic",
            Self::Only(dialect) => dialect.name(),
        }
    }

    /// Reads `sql` in the chosen dialects into its statements, the schema
    /// they build and the dialect that read it.
    ///
    /// When no dialect reads it, the error is the first dialect's whose
    /// grammar accepted the syntax, else the first dialect's.
    fn read(self, sql: &str) -> Result<(Vec<Statement>, ParserDB, Dialect), AnalysisError> {
        let (first, rest) = match self {
            Self::Automatic => (Dialect::ALL[0], &Dialect::ALL[1..]),
            Self::Only(dialect) => (dialect, &[][..]),
        };
        let mut refusal = match first.read(sql) {
            Ok((script, database)) => return Ok((script, database, first)),
            Err(refusal) => refusal,
        };
        for &dialect in rest {
            match dialect.read(sql) {
                Ok((script, database)) => return Ok((script, database, dialect)),
                Err(failure) if refusal.is_syntax() && !failure.is_syntax() => refusal = failure,
                Err(_) => {}
            }
        }
        Err(refusal)
    }
}

/// One rule violation, detached from the parsed database it was raised on.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    /// Level the violation was raised at.
    pub level: Level,
    /// The rule's name, its configuration key.
    pub rule: &'static str,
    /// The rule's group.
    pub group: LintGroup,
    /// Why the flagged shape is bad.
    pub rationale: &'static str,
    /// URL of a source documenting the problem.
    pub source: Option<&'static str>,
    /// Whether the rule decides from declared structure or guesses from names.
    pub basis: Basis,
    /// Name of the offending schema object.
    pub object: String,
    /// What is wrong with the object.
    pub message: String,
    /// The corrected shape.
    pub resolution: String,
    /// Policy clauses or the application statement the finding points into.
    pub sites: Vec<String>,
}

/// Everything SQLippy reported about one input.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// The dialect the input was read in.
    pub dialect: Dialect,
    /// Violations, `deny` before `warn`, each level in rule order.
    pub findings: Vec<Finding>,
    /// Schema objects a rule needed and could not resolve.
    pub lookups: Vec<String>,
    /// Number of application statements checked with the query rules.
    pub statements: usize,
}

/// Why the input could not be checked.
#[derive(Debug, thiserror::Error)]
pub enum AnalysisError {
    /// The text does not parse in `dialect`.
    #[error("the SQL does not parse as {dialect}: {source}")]
    Parse {
        /// The dialect that refused the text.
        dialect: Dialect,
        /// The parser's complaint.
        source: ParserError,
    },
    /// The statements parse in `dialect` but do not describe a consistent schema.
    #[error("the {dialect} schema is not consistent: {source}")]
    Schema {
        /// The dialect the statements parse in.
        dialect: Dialect,
        /// What makes the schema inconsistent.
        source: sql_traits::errors::Error,
    },
}

impl AnalysisError {
    /// Whether the dialect's grammar refused the text.
    fn is_syntax(&self) -> bool {
        matches!(self, Self::Parse { .. })
    }
}

/// Whether a statement is one an application sends rather than schema DDL.
fn is_application_statement(statement: &Statement) -> bool {
    matches!(
        statement,
        Statement::Query(_)
            | Statement::Insert(_)
            | Statement::Update(_)
            | Statement::Delete(_)
            | Statement::Merge(_)
    )
}

/// Moves one diagnostic into `report`.
fn record(report: &mut Report, error: Error<ParserDB>) {
    match error {
        Error::Violation(violation) => {
            let sites = match violation.location() {
                Location::Policies(sites) => sites.iter().map(ToString::to_string).collect(),
                Location::Statement(site) => {
                    vec![format!("{} in {}", site.expression(), site.statement())]
                }
                _ => Vec::new(),
            };
            let metadata = violation.rule();
            report.findings.push(Finding {
                level: violation.level(),
                rule: metadata.name,
                group: metadata.group,
                rationale: metadata.rationale,
                source: metadata.source,
                basis: metadata.basis,
                object: violation.object().to_owned(),
                message: violation.message().to_owned(),
                resolution: violation.resolution().to_owned(),
                sites,
            });
        }
        Error::Lookup(error) => report.lookups.push(error.to_string()),
        // The page registers no allowances and declares no external foreign
        // key, and a rule a deployment fact keeps from running has nothing to
        // report on the page.
        Error::UnusedAllowance(_) | Error::Inactive(_) | Error::UnresolvedForeignKey(_) => {}
    }
}

/// Checks the schema DDL and the application statements in `sql`, read in
/// the dialects `choice` names, with `constrainer`.
///
/// Schema statements build the database the rules read. The script rules read
/// every statement in order. `SELECT`, `INSERT`, `UPDATE`, `DELETE` and
/// `MERGE` statements are checked against the schema with the query rules.
///
/// # Errors
///
/// Returns [`AnalysisError::Parse`] when no chosen dialect parses `sql`, and
/// [`AnalysisError::Schema`] when its DDL does not build a schema.
pub fn analyze(
    sql: &str,
    choice: DialectChoice,
    constrainer: &DefaultConstrainer<ParserDB>,
) -> Result<Report, AnalysisError> {
    let (script, database, dialect) = choice.read(sql)?;
    let statements: Vec<&Statement> = script
        .iter()
        .filter(|statement| is_application_statement(statement))
        .collect();
    let mut report = Report {
        dialect,
        findings: Vec::new(),
        lookups: Vec::new(),
        statements: statements.len(),
    };
    for error in constrainer.diagnostics(&database) {
        record(&mut report, error);
    }
    for error in constrainer.script_diagnostics(&database, &script) {
        record(&mut report, error);
    }
    for statement in statements {
        for error in constrainer.statement_diagnostics(&database, statement) {
            record(&mut report, error);
        }
    }
    report
        .findings
        .sort_by_key(|finding| std::cmp::Reverse(finding.level));
    Ok(report)
}

impl Report {
    /// The report as pretty-printed JSON.
    pub fn to_json(&self) -> String {
        let findings: Vec<serde_json::Value> = self
            .findings
            .iter()
            .map(|finding| {
                serde_json::json!({
                    "rule": finding.rule,
                    "level": finding.level.to_string(),
                    "group": finding.group.to_string(),
                    "heuristic": finding.basis == Basis::Names,
                    "object": finding.object,
                    "message": finding.message,
                    "resolution": finding.resolution,
                    "sites": finding.sites,
                    "rationale": finding.rationale,
                    "source": finding.source,
                })
            })
            .collect();
        let report = serde_json::json!({
            "dialect": self.dialect.name(),
            "statements": self.statements,
            "findings": findings,
            "lookups": self.lookups,
        });
        serde_json::to_string_pretty(&report).expect("a JSON value always serializes")
    }
}

#[cfg(test)]
mod tests {
    use super::{AnalysisError, Dialect, DialectChoice, analyze};
    use crate::{examples::EXAMPLES, settings};

    fn read_as(sql: &str, choice: DialectChoice) -> Result<Dialect, AnalysisError> {
        let constrainer = settings::playground(false).expect("the playground deployment parses");
        analyze(sql, choice, &constrainer).map(|report| report.dialect)
    }

    #[test]
    fn every_example_parses_in_its_dialect_and_reports_findings() {
        let constrainer = settings::playground(false).expect("the playground deployment parses");
        for example in EXAMPLES {
            let report = analyze(example.sql, example.dialect, &constrainer)
                .unwrap_or_else(|failure| panic!("{}: {failure}", example.label));
            assert!(
                !report.findings.is_empty(),
                "{} reports nothing",
                example.label
            );
        }
    }

    #[test]
    fn automatic_reads_postgresql_first() {
        let read = read_as(
            "CREATE TABLE t (id INT PRIMARY KEY);",
            DialectChoice::Automatic,
        );
        assert_eq!(read.unwrap(), Dialect::PostgreSql);
    }

    #[test]
    fn automatic_falls_back_to_sqlite_then_generic() {
        let sqlite = "CREATE TABLE `t` (id INTEGER PRIMARY KEY);";
        assert_eq!(
            read_as(sqlite, DialectChoice::Automatic).unwrap(),
            Dialect::Sqlite
        );
        let generic = "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY);";
        assert_eq!(
            read_as(generic, DialectChoice::Automatic).unwrap(),
            Dialect::Generic
        );
    }

    #[test]
    fn a_chosen_dialect_does_not_fall_back() {
        let sqlite = "CREATE TABLE `t` (id INTEGER PRIMARY KEY);";
        let refusal = read_as(sqlite, DialectChoice::Only(Dialect::PostgreSql)).unwrap_err();
        assert!(matches!(
            refusal,
            AnalysisError::Parse {
                dialect: Dialect::PostgreSql,
                ..
            }
        ));
    }

    #[test]
    fn unreadable_sql_reports_the_first_dialect() {
        let refusal = read_as("CREATE TABLE (", DialectChoice::Automatic).unwrap_err();
        assert!(matches!(
            refusal,
            AnalysisError::Parse {
                dialect: Dialect::PostgreSql,
                ..
            }
        ));
    }
}

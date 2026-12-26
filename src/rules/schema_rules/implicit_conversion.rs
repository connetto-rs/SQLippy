//! Submodule providing the `ImplicitConversion` rule.

use crate::rules::truth_support::Truths;
use sql_traits::utils::walk::Walk;
use std::{
    fmt::{self, Display},
    ops::ControlFlow,
};

use sql_traits::{
    errors::LookupError,
    structs::{
        Affinity, ArraySource, AssignedValue, AssignmentResolution, CallResolution, CastHandle,
        CatalogType, CommonTypeApplication, CommonTypeInput, CommonTypeResolution,
        ExpressionContext, ExpressionScope, IdentifierCase, Operand, OperandEvidence, OperandType,
        OperatorResolution, SqliteConversion, StorageClasses, TargetName,
    },
    traits::DatabaseLike,
    utils::walk::walk,
};
use sqlparser::ast::{self, Expr, Query, SetExpr, Statement, UnaryOperator, Visitor};
use sqlparser_expr_eval::{CoercionStep, Type};

use crate::{
    engine::Engine,
    error::Interruption,
    lint::{Basis, LintGroup, Rule, RuleExample, RuleMetadata},
    rules::{
        clause_support::{flow, projected},
        typed_site_support::{
            Findings, LazyContext, Located, TypedFinder, TypedFinding, check_typed_sites,
        },
    },
    traits::{Constrainer, GenericConstrainer, QueryRule, Reporter, SchemaRule},
};

/// Struct defining a rule that reports a value whose type the engine
/// converts implicitly, and a comparison or computation over two types of
/// one family.
///
/// Types are judged as Rust judges them. Both operands of an operator, every
/// argument of a call, every value stored in a column and every value
/// meeting others at one type, as the results of a `CASE`, the arguments of
/// `COALESCE`, `GREATEST` and `LEAST`, the elements of an `ARRAY[...]`, the
/// cells of a `VALUES` column and the columns of a `UNION`, `INTERSECT` or
/// `EXCEPT` do, must already have the type taken, so `id + ratio` over
/// `int4` and `float8`, `round(id, 2)`, `label || id` and `UPDATE t SET id =
/// big` are reported, and so are `id = big` over `int4` and `int8` and `day <
/// at` over `date` and `timestamp`, which PostgreSQL
/// compares across types without a conversion. An integer literal takes any
/// integer type and a decimal literal any of `numeric`, `real` and `double
/// precision`, so `big > 5` and `ratio * 2.5` pass while `amount * 2` over a
/// `numeric` is reported. An operator meeting a decimal literal with a
/// `real` computes in `double precision`, so `fraction * 2.5` over a `real`
/// is reported while `UPDATE t SET fraction = 2.5` passes. A quoted string
/// stands for text alone, so `atz > '2026-01-01'` and `ident = '…'` are
/// reported and a typed literal such as `TIMESTAMPTZ '2026-01-01'` passes.
/// `NULL` takes any type, and an `ARRAY[...]` of literals takes what each of
/// its elements takes, so `big = ANY(ARRAY[1, 2])` passes while `id IN (1,
/// 2::INT8)` is reported. A domain reads as its base type, while a value
/// passed or stored where a domain is taken, a literal included, needs a
/// cast. `varchar` and `text` count as one type, and a type modifier is no
/// type difference. On SQLite an operand, an argument or a stored value the
/// engine converts to another storage class is reported, an integer literal
/// read as `REAL` excepted. A value whose type is unknown is not judged. The
/// rule reads views, materialized views, policies, table check constraints,
/// SQL and PL/pgSQL function bodies and, as a query rule, statements.
///
/// # Example
///
/// ```rust
/// use sqlippy::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let constrainer: GenericConstrainer<ParserDB> = ImplicitConversion::default().into();
/// let mixed = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (id INT4, big INT8); CREATE VIEW v AS SELECT id FROM t WHERE id = big;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&mixed).is_err());
/// let cast = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (id INT4, big INT8); CREATE VIEW v AS SELECT id FROM t WHERE id::INT8 = big;",
/// )
/// .unwrap();
/// assert!(constrainer.validate_schema(&cast).is_ok());
/// ```
pub struct ImplicitConversion<DB>(std::marker::PhantomData<DB>);

impl<DB> Default for ImplicitConversion<DB> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<DB: DatabaseLike + 'static> From<ImplicitConversion<DB>> for GenericConstrainer<DB> {
    fn from(rule: ImplicitConversion<DB>) -> Self {
        let mut constrainer = GenericConstrainer::default();
        constrainer.register_schema_rule(Box::new(rule));
        constrainer.register_query_rule(Box::new(ImplicitConversion::default()));
        constrainer
    }
}

impl<DB> Rule for ImplicitConversion<DB> {
    fn engines(&self) -> &'static [Engine] {
        &[Engine::PostgreSql, Engine::Sqlite]
    }

    fn metadata(&self) -> &'static RuleMetadata {
        static METADATA: RuleMetadata = RuleMetadata {
            name: rule_name!(ImplicitConversion),
            group: LintGroup::Suspicious,
            rationale: "An implicit conversion decides what an operation means without the SQL saying so, and the engines convert by different rules, so the same expression can compare or compute differently.",
            source: Some("https://www.postgresql.org/docs/current/typeconv.html"),
            basis: Basis::Declared,
            example: RuleExample {
                bad: "CREATE TABLE t (id INT4, big INT8);\n\
SELECT id FROM t WHERE id = big;",
                good: "CREATE TABLE t (id INT4, big INT8);\n\
SELECT id FROM t WHERE id::INT8 = big;",
            },
        };
        &METADATA
    }
}

const PROBLEM: &str = "so its meaning rests on an implicit conversion the SQL does not show";

/// The types of one family PostgreSQL compares or combines across without a
/// conversion, as `int4 = int8` and `date < timestamp` do.
const FAMILIES: [&[&str]; 5] = [
    &["int2", "int4", "int8"],
    &["float4", "float8"],
    &["date", "timestamp", "timestamptz"],
    &["time", "timetz"],
    &["text", "bpchar", "name"],
];

/// The literal a node writes, through parentheses and a sign.
enum Literal {
    /// An integer, such as `5` or `-5`.
    Integer,
    /// A number with a fraction or an exponent, such as `2.5`.
    Decimal,
    /// A quoted string.
    String,
    /// `NULL`.
    Null,
}

impl Literal {
    /// The literal `expression` writes, or `None` for any other node.
    fn of(mut expression: &Expr) -> Option<Self> {
        loop {
            match expression {
                Expr::Nested(inner)
                | Expr::UnaryOp {
                    op: UnaryOperator::Minus | UnaryOperator::Plus,
                    expr: inner,
                } => expression = inner,
                Expr::Value(value) => {
                    return match &value.value {
                        ast::Value::Number(text, _) if text.contains(['.', 'e', 'E']) => {
                            Some(Self::Decimal)
                        }
                        ast::Value::Number(..) => Some(Self::Integer),
                        ast::Value::SingleQuotedString(_)
                        | ast::Value::DollarQuotedString(_)
                        | ast::Value::EscapedStringLiteral(_)
                        | ast::Value::UnicodeStringLiteral(_) => Some(Self::String),
                        ast::Value::Null => Some(Self::Null),
                        _ => None,
                    };
                }
                _ => return None,
            }
        }
    }

    /// Whether the literal stands for a value of the type named `target`
    /// without a conversion a reader would need to see.
    fn adapts_to(&self, target: &str) -> bool {
        match self {
            Self::Integer => matches!(target, "int2" | "int4" | "int8"),
            Self::Decimal => matches!(target, "numeric" | "float4" | "float8"),
            Self::String => is_textual(target),
            Self::Null => true,
        }
    }
}

/// Whether `expression` is a parameter such as `$1`, through parentheses.
/// PostgreSQL types a parameter no statement declares by its use, so the
/// use converts nothing.
fn is_parameter(mut expression: &Expr) -> bool {
    while let Expr::Nested(inner) = expression {
        expression = inner;
    }
    matches!(
        expression,
        Expr::Value(value) if matches!(value.value, ast::Value::Placeholder(_))
    )
}

/// Whether the type named `name` holds text, `varchar` and `text` alike.
fn is_textual(name: &str) -> bool {
    matches!(name, "text" | "varchar" | "bpchar" | "name")
}

/// The name a type is compared by, `varchar` read as `text` and an array
/// as its element.
fn identity(name: &str) -> &str {
    match name.strip_prefix('_').unwrap_or(name) {
        "varchar" => "text",
        other => other,
    }
}

/// The family of the type named `name`, if it belongs to one.
fn family(name: &str) -> Option<usize> {
    let name = identity(name);
    FAMILIES.iter().position(|members| members.contains(&name))
}

/// The name of a known type, or of the one storage class a SQLite value
/// takes.
fn known_name<'t>(operand_type: &'t OperandType<'_>) -> Option<&'t str> {
    match operand_type {
        OperandType::Known { type_name, .. } => Some(type_name.name()),
        OperandType::Sqlite { storage, .. } => storage_name(*storage),
        OperandType::UntypedLiteral | OperandType::Unknown => None,
    }
}

/// A value a finding names, an expression or an output column of a query.
#[derive(Clone, Copy)]
enum Value<'n> {
    /// An expression.
    Node(&'n Expr),
    /// The output column at `position`, from 0, of the query or the set
    /// operation operand `query`, of the type `value_type`.
    Output {
        query: &'n dyn Display,
        position: usize,
        value_type: &'n OperandType<'n>,
    },
}

/// The type of an output column nothing types.
static UNTYPED: OperandType<'static> = OperandType::Unknown;

impl<'n> Value<'n> {
    /// The literal the value writes, with its node.
    fn literal(self) -> Option<(Literal, &'n Expr)> {
        match self {
            Self::Node(node) => Literal::of(node).map(|literal| (literal, node)),
            Self::Output { .. } => None,
        }
    }

    /// The node or the query a finding of the value is located at.
    fn location(&self) -> &dyn Display {
        match self {
            Self::Node(node) => *node,
            Self::Output { query, .. } => *query,
        }
    }

    /// How to convert the value to the type named `target`, a cast written
    /// as `engine` spells it.
    fn cast(self, target: &str, engine: Engine) -> String {
        match (self, engine) {
            (Self::Node(node), Engine::PostgreSql) => {
                format!("Convert `{node}` explicitly, as `({node})::{target}`")
            }
            (Self::Node(node), Engine::Sqlite) => {
                format!("Convert `{node}` explicitly, as `CAST({node} AS {target})`")
            }
            (Self::Output { position, .. }, _) => format!(
                "Convert output {} of the query explicitly to `{target}`",
                position + 1
            ),
        }
    }
}

impl Display for Value<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Node(node) => write!(formatter, "`{node}`"),
            Self::Output {
                query, position, ..
            } => {
                write!(formatter, "output {} of `{query}`", position + 1)
            }
        }
    }
}

/// Where a judged value is used.
#[derive(Clone, Copy)]
enum Site<'n> {
    /// In the expression or the `VALUES` list shown, as an operand, an
    /// argument or a value meeting others at one type.
    Within(&'n dyn Display),
    /// Stored in the column named.
    Stored(&'n str),
}

/// Collects the implicit conversions of the expressions of one context.
struct Conversions<'c, 'q, 'db, DB: DatabaseLike, L> {
    database: &'c DB,
    context: &'c ExpressionContext<'q, 'db, DB>,
    /// The conversions found, each located at the node it sits at.
    found: Findings<L>,
}

impl<'db, DB: DatabaseLike, L> Conversions<'_, '_, 'db, DB, L> {
    /// Records the findings of the operators, the call and the values
    /// meeting at one type that `expression` evaluates itself.
    fn inspect(&mut self, expression: &Expr) -> Result<(), LookupError> {
        if matches!(expression, Expr::Nested(_)) {
            return Ok(());
        }
        let mut findings = self.operators(expression)?;
        self.arguments(expression, &mut findings)?;
        for finding in findings {
            self.found.record(expression, finding);
        }
        if let Some(application) = self.context.common_type(expression)? {
            self.met(expression, std::slice::from_ref(&application))?;
        }
        Ok(())
    }

    /// The finding of two operands an operator takes as the types named
    /// `left_type` and `right_type`, of one family, without converting
    /// either, unless one side is made of literals of the other's type the
    /// operator takes unconverted. `right` holds the values of the right
    /// operand, the elements of an array an `IN` list builds or the right
    /// operand itself.
    fn mixed_family(
        &self,
        expression: &Expr,
        left: &Expr,
        left_type: &str,
        right: &[&Expr],
        right_type: &str,
    ) -> Result<Option<TypedFinding>, LookupError> {
        if identity(left_type) == identity(right_type)
            || family(left_type).is_none()
            || family(left_type) != family(right_type)
            || self.unconverted_literals(std::iter::once(left), left_type, right_type)?
            || self.unconverted_literals(right.iter().copied(), right_type, left_type)?
        {
            return Ok(None);
        }
        let (left_type, right_type) = (shown(left_type), shown(right_type));
        Ok(Some(TypedFinding {
            found: format!("`{expression}`, whose operands are `{left_type}` and `{right_type}`"),
            resolution: format!(
                "Cast one side so both have the same type, as `({left})::{right_type}`."
            ),
        }))
    }

    /// Whether every value of `values` is a literal standing for a value of
    /// the type named `other` that the operator takes unconverted as the
    /// type named `taken`, or as its element type inside an `ARRAY[...]`.
    fn unconverted_literals<'e>(
        &self,
        values: impl Iterator<Item = &'e Expr>,
        taken: &str,
        other: &str,
    ) -> Result<bool, LookupError> {
        let taken = element_name(taken);
        literals(values, &|value, literal| {
            Ok(literal.adapts_to(other)
                && {
                    let operand = self.context.type_of(value)?;
                    matches!(operand, OperandType::UntypedLiteral)
                        || matches!(operand, OperandType::Known { type_name, .. } if type_name.name() == taken)
                })
        })
    }

    /// The findings of the operators `expression` applies itself.
    fn operators(&self, expression: &Expr) -> Result<Vec<TypedFinding>, LookupError> {
        let site = Site::Within(expression);
        let mut findings = Vec::new();
        for application in self.context.operators(expression)?.unwrap_or_default() {
            let selected = match application.resolution() {
                OperatorResolution::Selected(selected) => selected,
                OperatorResolution::Sqlite(sqlite) => {
                    if let (Some(left), Some(conversion)) = (application.left(), sqlite.left()) {
                        findings.extend(self.sqlite(site, Value::Node(left), conversion)?);
                    }
                    if let (Operand::Node(right), Some(conversion)) =
                        (application.right(), sqlite.right())
                    {
                        findings.extend(self.sqlite(site, Value::Node(right), conversion)?);
                    }
                    continue;
                }
                _ => continue,
            };
            let right = selected.right();
            let left = application.left().zip(selected.left());
            match application.right() {
                Operand::Node(node)
                | Operand::Any(ArraySource::Node(node))
                | Operand::All(ArraySource::Node(node)) => {
                    if let Some((left, left_evidence)) = left
                        && let Some(finding) = self.mixed_family(
                            expression,
                            left,
                            left_evidence.target().name(),
                            &[node],
                            right.target().name(),
                        )?
                    {
                        findings.push(finding);
                        continue;
                    }
                    let concatenation = application.name().name() == "||";
                    if let Some((left, left_evidence)) = left {
                        findings.extend(self.operand(
                            expression,
                            left,
                            left_evidence,
                            concatenation.then(|| right.target().name()),
                        )?);
                    }
                    findings.extend(
                        self.operand(
                            expression,
                            node,
                            right,
                            concatenation
                                .then(|| left.map(|(_, evidence)| evidence.target().name()))
                                .flatten(),
                        )?,
                    );
                }
                Operand::Any(ArraySource::Built(elements))
                | Operand::All(ArraySource::Built(elements)) => {
                    let element = element_name(right.target().name());
                    if let Some((left, left_evidence)) = left {
                        if let Some(finding) = self.mixed_family(
                            expression,
                            left,
                            left_evidence.target().name(),
                            elements,
                            element,
                        )? {
                            findings.push(finding);
                            continue;
                        }
                        findings.extend(self.operand(expression, left, left_evidence, None)?);
                    }
                    for node in elements {
                        findings.extend(self.judge(site, Value::Node(node), element, &[])?);
                    }
                }
                Operand::Call(_) | Operand::Output { .. } => {
                    if let Some((left, left_evidence)) = left {
                        findings.extend(self.operand(expression, left, left_evidence, None)?);
                    }
                }
            }
        }
        Ok(findings)
    }

    /// Adds to `findings` those of the arguments of the call `expression`
    /// makes.
    fn arguments(
        &self,
        expression: &Expr,
        findings: &mut Vec<TypedFinding>,
    ) -> Result<(), LookupError> {
        let site = Site::Within(expression);
        if let Some(call) = self.context.call(expression)? {
            match call.resolution() {
                CallResolution::Selected(selected) => {
                    for (argument, evidence) in call.arguments().iter().zip(selected.arguments()) {
                        let evidence = evidence.evidence();
                        findings.extend(self.judge(
                            site,
                            Value::Node(argument),
                            evidence.target().name(),
                            evidence.conversion(),
                        )?);
                    }
                }
                CallResolution::Sqlite(sqlite) => {
                    for (argument, conversion) in call.arguments().iter().zip(sqlite.arguments()) {
                        if let Some(conversion) = conversion {
                            findings.extend(self.sqlite(
                                site,
                                Value::Node(argument),
                                *conversion,
                            )?);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Records the findings of the cells of the `VALUES` lists and of the
    /// columns of the set operations `body` is made of, each column's values
    /// meeting at one type.
    fn combined(&mut self, body: &SetExpr) -> Result<(), LookupError> {
        match body {
            SetExpr::Values(values) => {
                let Some(columns) = self.context.values_common_types(values)? else {
                    return Ok(());
                };
                self.met(values, &columns)
            }
            SetExpr::SetOperation { left, right, .. } => {
                if let Some(columns) = self.context.set_operation_common_types(body)? {
                    self.met(body, &columns)?;
                }
                self.combined(left)?;
                self.combined(right)
            }
            _ => Ok(()),
        }
    }

    /// Records the findings of the values of `columns`, each column's values
    /// meeting at one type in `site`.
    fn met(
        &mut self,
        site: &dyn Display,
        columns: &[CommonTypeApplication<'_, 'db, DB>],
    ) -> Result<(), LookupError> {
        for column in columns {
            let CommonTypeResolution::Selected { inputs, .. } = column.resolution() else {
                continue;
            };
            for (input, evidence) in column.inputs().iter().zip(inputs) {
                let value = match *input {
                    CommonTypeInput::Expression(cell) => Value::Node(cell),
                    CommonTypeInput::SetOperand { operand, column } => projected(operand, column)
                        .map_or(
                            Value::Output {
                                query: operand,
                                position: column,
                                value_type: &UNTYPED,
                            },
                            Value::Node,
                        ),
                    CommonTypeInput::ImplicitElse => continue,
                };
                if let Some(finding) = self.judge(
                    Site::Within(site),
                    value,
                    evidence.target().name(),
                    evidence.conversion(),
                )? {
                    self.found.record(site, finding);
                }
            }
        }
        Ok(())
    }

    /// Records the findings of the values `statement` stores in columns.
    fn stored(&mut self, statement: &Statement) -> Result<(), LookupError> {
        if !matches!(
            statement,
            Statement::Insert(_) | Statement::Update(_) | Statement::Merge(_)
        ) {
            return Ok(());
        }
        let Some(assignments) = self.context.assignments(statement)? else {
            return Ok(());
        };
        for assignment in &assignments {
            let value = match assignment.value() {
                AssignedValue::Expression(node) => Value::Node(node),
                AssignedValue::Output { query, position } => projected(&query.body, position)
                    .map_or(
                        Value::Output {
                            query,
                            position,
                            value_type: assignment.value_type(),
                        },
                        Value::Node,
                    ),
            };
            let site = Site::Stored(assignment.column().0);
            let finding = match assignment.resolution() {
                AssignmentResolution::Converted(evidence) => {
                    self.judge(site, value, evidence.target().name(), evidence.conversion())?
                }
                AssignmentResolution::Sqlite(Some(conversion)) => {
                    self.sqlite(site, value, *conversion)?
                }
                AssignmentResolution::Sqlite(None)
                | AssignmentResolution::Refused
                | AssignmentResolution::Undetermined => None,
            };
            if let Some(finding) = finding {
                self.found.record(value.location(), finding);
            }
        }
        Ok(())
    }

    /// The finding of the operand `node` of an operator, which `evidence`
    /// says what PostgreSQL makes of. For `||`, `other` names the type the
    /// other operand takes, and a value of another type that a polymorphic
    /// parameter takes beside text is reported as read as text.
    fn operand(
        &self,
        expression: &Expr,
        node: &Expr,
        evidence: &OperandEvidence<'db, DB>,
        other: Option<&str>,
    ) -> Result<Option<TypedFinding>, LookupError> {
        let target = evidence.target().name();
        let site = Site::Within(expression);
        if evidence.is_polymorphic_binding()
            && !target.starts_with('_')
            && !is_textual(target)
            && other.is_some_and(is_textual)
        {
            let source = self.context.type_of(node)?;
            return Ok(Some(converted(
                site,
                Value::Node(node),
                known_name(&source),
                "text",
                Engine::PostgreSql,
            )));
        }
        self.judge(site, Value::Node(node), target, evidence.conversion())
    }

    /// The finding of `value`, used at `site`, which PostgreSQL carries to
    /// the type named `target` by `steps`, unless strict typing accepts
    /// every step.
    fn judge(
        &self,
        site: Site<'_>,
        value: Value<'_>,
        target: &str,
        steps: &[CoercionStep<CastHandle<'db, DB>, CatalogType>],
    ) -> Result<Option<TypedFinding>, LookupError> {
        if let Value::Node(node) = value
            && is_parameter(node)
            && matches!(self.context.type_of(node)?, OperandType::UntypedLiteral)
        {
            return Ok(None);
        }
        let literal = value.literal();
        if let Some((literal, operand)) = &literal {
            if let Literal::String = literal {
                let input = literal_input(self.database, steps);
                let read_as = if steps
                    .iter()
                    .any(|step| matches!(step, CoercionStep::DomainCheck { .. }))
                {
                    target
                } else if let Some(input) = &input {
                    input.name()
                } else if matches!(target, "unknown" | "any") {
                    return Ok(None);
                } else {
                    target
                };
                if literal.adapts_to(read_as) {
                    return Ok(None);
                }
                return Ok(Some(read_string(site, operand, read_as)));
            }
            let unconverted = steps
                .iter()
                .all(|step| matches!(step, CoercionStep::LengthCoercion { .. }));
            if unconverted || literal.adapts_to(element_name(target)) {
                return Ok(None);
            }
        }
        if let Value::Node(Expr::Array(array)) = value
            && literals(array.elem.iter(), &|_, literal| {
                Ok(literal.adapts_to(element_name(target)))
            })?
        {
            return Ok(None);
        }
        self.with_type(value, |value_type| {
            // An untyped parameter takes its type from where it is read, so
            // nothing converts it.
            if literal.is_none() && matches!(value_type, OperandType::UntypedLiteral) {
                return None;
            }
            let source = known_name(value_type);
            if literal.is_none() && accepted(self.database, source, steps, target) {
                return None;
            }
            Some(converted(site, value, source, target, Engine::PostgreSql))
        })
    }

    /// What `judge` makes of the type of `value`.
    fn with_type<T>(
        &self,
        value: Value<'_>,
        judge: impl FnOnce(&OperandType<'_>) -> T,
    ) -> Result<T, LookupError> {
        Ok(match value {
            Value::Node(node) => judge(&self.context.type_of(node)?),
            Value::Output { value_type, .. } => judge(value_type),
        })
    }

    /// The finding of `value`, used at `site`, which SQLite converts by
    /// `conversion`, unless it is an integer literal read as a `REAL`.
    fn sqlite(
        &self,
        site: Site<'_>,
        value: Value<'_>,
        conversion: SqliteConversion,
    ) -> Result<Option<TypedFinding>, LookupError> {
        let target = match conversion {
            SqliteConversion::Affinity(Affinity::Numeric) | SqliteConversion::Numeric => "NUMERIC",
            SqliteConversion::Affinity(Affinity::Integer) | SqliteConversion::Integer => "INTEGER",
            SqliteConversion::Affinity(Affinity::Real) | SqliteConversion::Real => "REAL",
            SqliteConversion::Affinity(Affinity::Text) | SqliteConversion::Text => "TEXT",
            SqliteConversion::Affinity(Affinity::Blob) | SqliteConversion::Blob => "BLOB",
        };
        if target == "REAL" && matches!(value.literal(), Some((Literal::Integer, _))) {
            return Ok(None);
        }
        self.with_type(value, |value_type| {
            Some(converted(
                site,
                value,
                known_name(value_type),
                target,
                Engine::Sqlite,
            ))
        })
    }
}

/// The name of the one storage class `storage` holds, if it holds one.
fn storage_name(storage: StorageClasses) -> Option<&'static str> {
    [
        (StorageClasses::INTEGER, "INTEGER"),
        (StorageClasses::REAL, "REAL"),
        (StorageClasses::TEXT, "TEXT"),
        (StorageClasses::BLOB, "BLOB"),
    ]
    .into_iter()
    .find_map(|(class, name)| (class == storage).then_some(name))
}

/// The finding of `value`, used at `site` and of the type named `source`
/// when known, converted to the type named `target`, a cast written as
/// `engine` spells it.
fn converted(
    site: Site<'_>,
    value: Value<'_>,
    source: Option<&str>,
    target: &str,
    engine: Engine,
) -> TypedFinding {
    let target = shown(target);
    let from = source.map_or_else(String::new, |source| format!(" from `{}`", shown(source)));
    let cast = value.cast(&target, engine);
    match site {
        Site::Within(expression) => TypedFinding {
            found: format!("`{expression}`, which converts {value}{from} to `{target}`"),
            resolution: format!("{cast}, or declare both sides with the same type."),
        },
        Site::Stored(column) => TypedFinding {
            found: format!(
                "{value} stored in column `{column}`, which converts it{from} to `{target}`"
            ),
            resolution: format!("{cast}."),
        },
    }
}

/// The finding of the string literal `operand`, used at `site` and read as
/// the type named `read_as`.
fn read_string(site: Site<'_>, operand: &Expr, read_as: &str) -> TypedFinding {
    let read_as = shown(read_as);
    TypedFinding {
        found: match site {
            Site::Within(expression) => {
                format!("`{expression}`, which reads the string `{operand}` as `{read_as}`")
            }
            Site::Stored(column) => format!(
                "the string `{operand}` stored in column `{column}`, which reads it as `{read_as}`"
            ),
        },
        resolution: format!("Write a typed literal, as `{operand}::{read_as}`."),
    }
}

/// Whether every value of `values` is a literal `fits` accepts, an
/// `ARRAY[...]` through its elements.
fn literals<'e>(
    values: impl Iterator<Item = &'e Expr>,
    fits: &impl Fn(&'e Expr, &Literal) -> Result<bool, LookupError>,
) -> Result<bool, LookupError> {
    for value in values {
        let fitting = match value {
            Expr::Array(array) => literals(array.elem.iter(), fits)?,
            _ => match Literal::of(value) {
                Some(literal) => fits(value, &literal)?,
                None => false,
            },
        };
        if !fitting {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The element type of the array type named `name`, or `name` itself.
fn element_name(name: &str) -> &str {
    name.strip_prefix('_').unwrap_or(name)
}

/// The type named `name` as SQL writes it, an array type as its element
/// followed by `[]`.
fn shown(name: &str) -> String {
    match name.strip_prefix('_') {
        Some(element) => format!("{element}[]"),
        None => name.to_owned(),
    }
}

/// The type whose input function reads an untyped literal in `steps`, if
/// one does.
fn literal_input<'db, DB: DatabaseLike, Cast>(
    database: &'db DB,
    steps: &[CoercionStep<Cast, CatalogType>],
) -> Option<TargetName<'db>> {
    steps.iter().find_map(|step| match step {
        CoercionStep::LiteralInput { type_name } => coercion_type_name(database, type_name),
        _ => None,
    })
}

/// Returns the catalog spelling of a coercion's type.
fn coercion_type_name<'db, DB: DatabaseLike>(
    database: &'db DB,
    identity: &Type<CatalogType>,
) -> Option<TargetName<'db>> {
    match identity {
        Type::Builtin(builtin) => Some(TargetName::new(builtin.catalog_name(), false)),
        Type::Catalog(catalog) => catalog.type_name(database),
    }
}

/// Whether strict typing accepts `steps`, which carry a value of the type
/// named `source`, when known, to the type named `target`. A domain read as
/// its base, a modifier applied, a row read under another of its names and
/// a relabelling between `varchar` and `text` are accepted, and so is an
/// array whose elements take only such steps.
fn accepted<DB: DatabaseLike, Cast>(
    database: &DB,
    source: Option<&str>,
    steps: &[CoercionStep<Cast, CatalogType>],
    target: &str,
) -> bool {
    let mut current = source.map(|name| TargetName::new(name, false));
    for step in steps {
        match step {
            CoercionStep::DomainToBase { base } => current = coercion_type_name(database, base),
            CoercionStep::LengthCoercion { .. }
            | CoercionStep::RecordToComposite
            | CoercionStep::CompositeToRecord
            | CoercionStep::Inherited => {}
            CoercionStep::Relabel(_) => {
                if current
                    .as_ref()
                    .is_none_or(|current| identity(current.name()) != identity(target))
                {
                    return false;
                }
            }
            CoercionStep::Array { element } => {
                if !accepted(
                    database,
                    current.as_ref().map(|current| element_name(current.name())),
                    &element.steps,
                    element_name(target),
                ) {
                    return false;
                }
            }
            CoercionStep::LiteralInput { .. }
            | CoercionStep::Function(_)
            | CoercionStep::InOut(_)
            | CoercionStep::AutomaticInOut { .. }
            | CoercionStep::DomainCheck { .. } => return false,
        }
    }
    true
}

impl<DB: DatabaseLike, L> Visitor for Conversions<'_, '_, '_, DB, L> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        flow(self.inspect(expression))
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<LookupError> {
        flow(self.combined(&query.body))
    }

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<LookupError> {
        flow(self.stored(statement))
    }
}

/// The implicit conversions of `node`, whose expressions `context` binds
/// and types, each located by `locate`.
fn conversions<DB: DatabaseLike, V: Walk + ?Sized, L>(
    database: &DB,
    context: &ExpressionContext<'_, '_, DB>,
    node: &V,
    locate: fn(&dyn Display) -> L,
) -> Result<Vec<Located<L>>, LookupError> {
    let mut conversions = Conversions {
        database,
        context,
        found: Findings::new(locate),
    };
    if let ControlFlow::Break(error) = walk(node, &mut conversions) {
        return Err(error);
    }
    Ok(conversions.found.into_found())
}

/// Finds and explains implicit conversions.
struct Finder;

impl TypedFinder for Finder {
    fn reads_checks(&self) -> bool {
        true
    }

    fn find<DB: DatabaseLike, V: Walk + ?Sized>(
        &self,
        truths: Truths<'_, DB>,
        context: &LazyContext<'_, '_, '_, DB>,
        node: &V,
        _clause: bool,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        let database = truths.database();
        let context = context.get()?;
        Ok(conversions(database, context, node, |_| ())?
            .into_iter()
            .map(|conversion| conversion.finding)
            .collect())
    }

    fn problem(&self) -> &'static str {
        PROBLEM
    }
}

impl<DB: DatabaseLike> SchemaRule for ImplicitConversion<DB> {
    type Database = DB;

    fn check_schema(
        &self,
        database: &Self::Database,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        check_typed_sites(&Finder, database, reporter)
    }
}

impl<DB: DatabaseLike> QueryRule for ImplicitConversion<DB> {
    type Database = DB;

    fn check_statement(
        &self,
        database: &Self::Database,
        statement: &Statement,
        reporter: &mut Reporter<'_, Self::Database>,
    ) -> Result<(), Interruption> {
        let context = ExpressionContext::for_statement(
            statement,
            &ExpressionScope::Empty,
            database,
            IdentifierCase::Folded,
        )?;
        for Located { location, finding } in
            conversions(database, &context, statement, |node| node.to_string())?
        {
            reporter.statement(
                statement,
                location,
                format!("The statement uses {}, {PROBLEM}.", finding.found),
                finding.resolution,
            )?;
        }
        Ok(())
    }
}

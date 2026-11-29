//! Exact equality on floating-point values, shared by the
//! `ComputedFloatEquality` and `FloatEquality` rules, which split it by
//! whether a compared value is computed.

use std::{fmt::Display, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    structs::{
        ArraySource, ColumnDefinition, ExpressionContext, ExpressionScope, IdentifierCase, Operand,
        OperandType, OperatorApplication, OperatorResolution, QueryOutput, StorageClasses,
    },
    traits::DatabaseLike,
};
use sqlparser::ast::{
    Distinct, DuplicateTreatment, Expr, Function, FunctionArg, FunctionArgExpr,
    FunctionArgumentList, FunctionArguments, GroupByExpr, Join, NamedWindowExpr, ObjectName,
    OrderByExpr, Query, Select, SelectItem, SetExpr, SetOperator, SetQuantifier, Statement,
    TableFactor, TableWithJoins, UnaryOperator, Value, Visit, Visitor, WindowSpec, WindowType,
};

use crate::{
    error::Interruption,
    rules::{
        clause_support::projected,
        literal_support::{number_literal, text_literal},
        trigger_support::last_name,
        typed_site_support::{TypedFinder, TypedFinding, check_typed_sites},
        walk_support::walk,
    },
    traits::Reporter,
};

/// Which compared values an exact floating-point equality holds, and so
/// which of the two rules reports it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Operands {
    /// Stored columns, parameters and literals alone.
    Stored,
    /// At least one value computed by arithmetic, a call or a cast.
    Computed,
}

/// What an output of a `SELECT` holds and the text a finding names it by,
/// or `None` for one that is no floating-point value or is a literal.
type Output = Option<(Operands, String)>;

impl Operands {
    /// Why the equality is a problem, continuing its sentence.
    const fn problem(self) -> &'static str {
        match self {
            Self::Computed => {
                "so values equal in exact arithmetic can compare unequal once rounding has run"
            }
            Self::Stored => "so it holds only for values that match to the last bit",
        }
    }

    /// How the operand `value` reads in a finding.
    fn value(self, value: &dyn Display) -> String {
        match self {
            Self::Computed => format!("the computed floating-point value `{value}`"),
            Self::Stored => format!("the floating-point value `{value}`"),
        }
    }
}

/// Where values meet by exact equality.
enum Site<'n> {
    /// An equality operator `expression` applies, as `=`, `<>`, `IN`,
    /// `NULLIF`, `IS DISTINCT FROM` and a simple `CASE` do.
    Comparison(&'n Expr),
    /// An item of `GROUP BY`.
    Grouping(&'n Expr),
    /// An output of `SELECT DISTINCT`, as written or as a wildcard expanded.
    Distinct(&'n dyn Display),
    /// An item of `DISTINCT ON`.
    DistinctOn(&'n Expr),
    /// An argument of an aggregate called with `DISTINCT`.
    DistinctArgument(&'n Function),
    /// An item of a window's `PARTITION BY`.
    Partition(&'n Expr),
    /// An ordering item of the window a ranking call ranks over.
    Ties(&'n dyn Display),
    /// The output column at `position`, from 0, of a set operation that
    /// removes or matches duplicate rows.
    SetColumn {
        operation: &'n SetExpr,
        position: usize,
    },
    /// A column the `USING` or `NATURAL` join `join` merges, comparing its
    /// two sides with `=`.
    Merge(&'n Join),
}

impl Site<'_> {
    /// The finding of `value`, holding `operands`, met at the site.
    fn finding(&self, operands: Operands, value: &dyn Display) -> TypedFinding {
        let value = operands.value(value);
        let found = match self {
            Self::Comparison(expression) => {
                format!("`{expression}`, which compares {value} by exact equality")
            }
            Self::Grouping(item) => {
                format!("`GROUP BY {item}`, which groups rows by exact equality of {value}")
            }
            Self::Distinct(item) => format!(
                "`DISTINCT` over `{item}`, which removes duplicate rows by exact equality of {value}"
            ),
            Self::DistinctOn(item) => format!(
                "`DISTINCT ON ({item})`, which removes duplicate rows by exact equality of {value}"
            ),
            Self::DistinctArgument(call) => {
                format!("`{call}`, which removes duplicate arguments by exact equality of {value}")
            }
            Self::Partition(item) => {
                format!("`PARTITION BY {item}`, which partitions rows by exact equality of {value}")
            }
            Self::Ties(call) => {
                format!("`{call}`, which ranks rows as tied by exact equality of {value}")
            }
            Self::SetColumn {
                operation,
                position,
            } => format!(
                "output {} of `{operation}`, which matches rows by exact equality of {value}",
                position + 1
            ),
            Self::Merge(join) => {
                format!("`{join}`, which joins rows by exact equality of {value}")
            }
        };
        let resolution = match self {
            Self::Comparison(_) => {
                "Compare within a tolerance chosen for the data, as `abs(a - b) < tolerance`, or keep exact values in an exact type such as PostgreSQL's `numeric` or a scaled integer."
            }
            Self::Merge(_) => {
                "Join `ON` a comparison within a tolerance chosen for the data, as `abs(a.x - b.x) < tolerance`, or keep exact values in an exact type such as PostgreSQL's `numeric` or a scaled integer."
            }
            _ => {
                "Round to the precision the data carries before rows are matched, or keep exact values in an exact type such as PostgreSQL's `numeric` or a scaled integer."
            }
        };
        TypedFinding {
            found,
            resolution: resolution.to_owned(),
        }
    }

    /// The node a finding at the site is located at.
    fn location(&self) -> &dyn Display {
        match self {
            Self::Comparison(node)
            | Self::Grouping(node)
            | Self::DistinctOn(node)
            | Self::Partition(node) => *node,
            Self::Distinct(output) => *output,
            Self::DistinctArgument(call) => *call,
            Self::Ties(call) => *call,
            Self::SetColumn { operation, .. } => *operation,
            Self::Merge(join) => *join,
        }
    }
}

/// One exact floating-point equality, located as `L`.
struct Equality<L> {
    location: L,
    operands: Operands,
    finding: TypedFinding,
}

/// Whether `operand_type` is `real` or `double precision`, or on SQLite a
/// value held in the `REAL` storage class alone.
fn is_float_type(operand_type: &OperandType<'_>) -> bool {
    match operand_type {
        OperandType::Known { type_name, .. } => is_float_name(type_name.name()),
        OperandType::Sqlite { storage, .. } => *storage == StorageClasses::REAL,
        OperandType::UntypedLiteral | OperandType::Unknown => false,
    }
}

/// Whether the PostgreSQL type named `name` is `real` or `double precision`.
fn is_float_name(name: &str) -> bool {
    matches!(name, "float4" | "float8")
}

/// Whether `expression` is a literal, under parentheses, signs and casts.
fn is_literal(mut expression: &Expr) -> bool {
    loop {
        match expression {
            Expr::Nested(inner)
            | Expr::Cast { expr: inner, .. }
            | Expr::UnaryOp {
                op: UnaryOperator::Minus | UnaryOperator::Plus,
                expr: inner,
            } => expression = inner,
            Expr::Value(_) | Expr::TypedString(_) => {
                return !matches!(
                    expression,
                    Expr::Value(value) if matches!(value.value, Value::Placeholder(_))
                );
            }
            _ => return false,
        }
    }
}

/// Whether `expression` is a literal standing for a value that equality
/// meets exactly whatever rounding ran, NaN or an infinity.
fn is_non_finite_literal(expression: &Expr) -> bool {
    text_literal(expression).is_some_and(|text| {
        matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "nan" | "infinity" | "+infinity" | "-infinity" | "inf" | "+inf" | "-inf"
        )
    })
}

/// Whether `expression` is a numeric literal of value zero.
fn is_zero_literal(expression: &Expr) -> bool {
    number_literal(expression)
        .and_then(|digits| digits.parse::<f64>().ok())
        .is_some_and(|number| number == 0.0)
}

/// Whether the function named `name` returns one of its arguments
/// unchanged rather than computing a value.
fn selects_argument(name: &str) -> bool {
    matches!(
        name,
        "coalesce"
            | "ifnull"
            | "nullif"
            | "greatest"
            | "least"
            | "min"
            | "max"
            | "abs"
            | "first_value"
            | "last_value"
            | "nth_value"
            | "lag"
            | "lead"
    )
}

/// Whether the window function named `name` ranks rows tied by the
/// ordering of its window.
fn ranks_ties(name: &str) -> bool {
    matches!(name, "rank" | "dense_rank" | "percent_rank" | "cume_dist")
}

/// The plain expressions the argument list `list` passes, wildcards aside.
fn plain_arguments(list: &FunctionArgumentList) -> Vec<&Expr> {
    list.args
        .iter()
        .filter_map(|argument| match argument {
            FunctionArg::Unnamed(FunctionArgExpr::Expr(expression))
            | FunctionArg::Named {
                arg: FunctionArgExpr::Expr(expression),
                ..
            }
            | FunctionArg::ExprNamed {
                arg: FunctionArgExpr::Expr(expression),
                ..
            } => Some(expression),
            _ => None,
        })
        .collect()
}

/// The `SELECT`s whose rows the set operation `body` combines, through
/// nested set operations and parenthesized queries.
fn combined_selects<'b>(body: &'b SetExpr, selects: &mut Vec<&'b Select>) {
    match body {
        SetExpr::Select(select) => selects.push(select),
        SetExpr::Query(query) => combined_selects(&query.body, selects),
        SetExpr::SetOperation { left, right, .. } => {
            combined_selects(left, selects);
            combined_selects(right, selects);
        }
        _ => {}
    }
}

/// The projection item of `select` a `GROUP BY` ordinal such as `1`
/// selects, or `item` itself.
fn grouped<'s>(select: &'s Select, item: &'s Expr) -> &'s Expr {
    if let Some(digits) = number_literal(item)
        && let Ok(position) = digits.parse::<usize>()
        && let Some(
            SelectItem::UnnamedExpr(output) | SelectItem::ExprWithAlias { expr: output, .. },
        ) = position
            .checked_sub(1)
            .and_then(|index| select.projection.get(index))
    {
        return output;
    }
    item
}

/// The ordering of the window `select` names `name`, read through the
/// windows it copies, which PostgreSQL lets a definition such as
/// `b AS (a)` take from an earlier one.
fn window_ordering<'s>(select: &'s Select, name: &str) -> &'s [OrderByExpr] {
    let mut name = name;
    for _ in &select.named_window {
        let Some(definition) = select
            .named_window
            .iter()
            .find(|definition| definition.0.value == name)
        else {
            break;
        };
        let base = match &definition.1 {
            NamedWindowExpr::WindowSpec(window) if !window.order_by.is_empty() => {
                return &window.order_by;
            }
            NamedWindowExpr::WindowSpec(window) => window.window_name.as_ref(),
            NamedWindowExpr::NamedWindow(base) => Some(base),
        };
        let Some(base) = base else {
            break;
        };
        name = &base.value;
    }
    &[]
}

/// Whether the set operation `op` with `quantifier` compares rows for
/// equality, as every one but `UNION ALL` does.
pub(crate) fn compares_rows(op: SetOperator, quantifier: SetQuantifier) -> bool {
    !matches!(
        (op, quantifier),
        (
            SetOperator::Union,
            SetQuantifier::All | SetQuantifier::AllByName
        )
    )
}

/// Collects the exact floating-point equalities of the expressions of one
/// context.
struct Equalities<'c, 'q, 'db, DB: DatabaseLike, L> {
    context: &'c ExpressionContext<'q, 'db, DB>,
    /// Locates the node an equality sits at.
    locate: fn(&dyn Display) -> L,
    /// Each ranking call over a window the innermost `SELECT` names, with
    /// that name.
    rankings: Vec<(String, String)>,
    /// The rankings of the `SELECT`s enclosing the innermost one.
    enclosing_rankings: Vec<Vec<(String, String)>>,
    found: Vec<Equality<L>>,
}

impl<DB: DatabaseLike, L> Equalities<'_, '_, '_, DB, L> {
    /// Records the equality of `value`, holding `operands`, at `site`,
    /// unless an equal finding is known.
    fn record(&mut self, site: &Site<'_>, operands: Operands, value: &dyn Display) {
        let finding = site.finding(operands, value);
        if !self
            .found
            .iter()
            .any(|known| known.finding.found == finding.found)
        {
            self.found.push(Equality {
                location: (self.locate)(site.location()),
                operands,
                finding,
            });
        }
    }

    /// The type of `expression`, or `None` for a node outside the context,
    /// such as the expression defining a view column the query reads.
    fn type_in_context(&self, expression: &Expr) -> Result<Option<OperandType<'_>>, LookupError> {
        match self.context.type_of(expression) {
            Err(LookupError::ExpressionNotInQuery { .. }) => Ok(None),
            result => result.map(Some),
        }
    }

    /// Whether `expression` holds a floating-point value.
    fn is_float(&self, expression: &Expr) -> Result<bool, LookupError> {
        Ok(self
            .type_in_context(expression)?
            .is_some_and(|operand_type| is_float_type(&operand_type)))
    }

    /// Whether the floating-point value `expression` is computed rather than
    /// read from a column, a parameter or a literal. Signs, parentheses and
    /// functions returning one of their arguments pass their operand's
    /// answer through, and a column of a subquery or a CTE answers for the
    /// expression defining it.
    fn computes(&self, expression: &Expr) -> Result<bool, LookupError> {
        match expression {
            Expr::Nested(inner)
            | Expr::Collate { expr: inner, .. }
            | Expr::UnaryOp {
                op: UnaryOperator::Minus | UnaryOperator::Plus,
                expr: inner,
            } => self.computes(inner),
            Expr::Value(_) | Expr::TypedString(_) => Ok(false),
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                match self.context.reference(expression) {
                    Ok(Some((definition, _))) => {
                        Ok(self.defined(&definition)? == Some(Operands::Computed))
                    }
                    Err(LookupError::ExpressionNotInQuery { .. }) => Ok(false),
                    result => result.map(|_| false),
                }
            }
            Expr::Cast { expr: inner, .. } => self.casts(expression, inner),
            Expr::Function(function) => match &function.args {
                FunctionArguments::List(list)
                    if last_name(&function.name).is_some_and(|name| selects_argument(&name)) =>
                {
                    for argument in plain_arguments(list) {
                        if self.computes(argument)? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                _ => Ok(true),
            },
            Expr::Case {
                conditions,
                else_result,
                ..
            } => {
                for result in conditions
                    .iter()
                    .map(|condition| &condition.result)
                    .chain(else_result.as_deref())
                {
                    if self.computes(result)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Expr::Subquery(query) => match projected(&query.body, 0) {
                Some(output) => self.computes(output),
                None => Ok(false),
            },
            _ => Ok(true),
        }
    }

    /// Whether the cast `cast` of `inner` computes a value. A literal cast
    /// stays a literal, a cast from another type or narrowing `double
    /// precision` to `real` rounds, and a cast between values of one width,
    /// or widening `real`, passes its operand's answer through. A cast in a
    /// stored query the context does not type, such as the one defining a
    /// view column, counts as a conversion.
    fn casts(&self, cast: &Expr, inner: &Expr) -> Result<bool, LookupError> {
        if is_literal(inner) {
            return Ok(false);
        }
        let (Some(source), Some(target)) =
            (self.type_in_context(inner)?, self.type_in_context(cast)?)
        else {
            return Ok(true);
        };
        if !is_float_type(&source) {
            return Ok(true);
        }
        let narrows = matches!(
            (&source, &target),
            (
                OperandType::Known { type_name: from, .. },
                OperandType::Known { type_name: to, .. },
            ) if from.name() == "float8" && to.name() == "float4"
        );
        if narrows {
            return Ok(true);
        }
        self.computes(inner)
    }

    /// What the values `left` and `right`, compared by exact equality, hold,
    /// with the value a finding names, or `None` for a comparison exact
    /// whatever rounding ran. A finding on stored values names the
    /// floating-point one that is no literal.
    fn pair<'e>(
        &self,
        left: &'e Expr,
        right: &'e Expr,
    ) -> Result<Option<(Operands, &'e Expr)>, LookupError> {
        if is_non_finite_literal(left) || is_non_finite_literal(right) {
            return Ok(None);
        }
        let left_float = self.is_float(left)?;
        let left_computed = left_float && self.computes(left)?;
        let right_computed = self.computed_float(right)?;
        if is_zero_literal(left) {
            return Ok(right_computed.then_some((Operands::Computed, right)));
        }
        if is_zero_literal(right) {
            return Ok(left_computed.then_some((Operands::Computed, left)));
        }
        Ok(Some(if left_computed {
            (Operands::Computed, left)
        } else if right_computed {
            (Operands::Computed, right)
        } else if left_float && !is_literal(left) || is_literal(right) {
            (Operands::Stored, left)
        } else {
            (Operands::Stored, right)
        }))
    }

    /// Whether `expression` is a computed floating-point value.
    fn computed_float(&self, expression: &Expr) -> Result<bool, LookupError> {
        Ok(self.is_float(expression)? && self.computes(expression)?)
    }

    /// Whether `application`, comparing `left` with each of `rights`,
    /// compares floating-point values.
    fn compares_floats(
        &self,
        application: &OperatorApplication<'_, '_, DB>,
        left: &Expr,
        rights: &[&Expr],
    ) -> Result<bool, LookupError> {
        if let OperatorResolution::Selected(selected) = application.resolution() {
            return Ok(selected
                .left()
                .is_some_and(|evidence| is_float_name(evidence.target().name()))
                || is_float_name(selected.right().target().name()));
        }
        if self.is_float(left)? {
            return Ok(true);
        }
        for right in rights {
            if self.is_float(right)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Records the equality the equality operators `expression` applies
    /// make, the value most computed among their operands named.
    fn comparison(&mut self, expression: &Expr) -> Result<(), LookupError> {
        if matches!(expression, Expr::Nested(_)) {
            return Ok(());
        }
        let Some(applications) = self.context.operators(expression)? else {
            return Ok(());
        };
        let mut strongest: Option<(Operands, &Expr)> = None;
        for application in &applications {
            let Some(left) = application
                .left()
                .filter(|_| matches!(application.name().name(), "=" | "<>" | "==" | "!="))
            else {
                continue;
            };
            let elements: Vec<&Expr>;
            let rights: &[&Expr] = match application.right() {
                Operand::Node(node)
                | Operand::Any(ArraySource::Node(node))
                | Operand::All(ArraySource::Node(node)) => match node {
                    Expr::Array(array) => {
                        elements = array.elem.iter().collect();
                        &elements
                    }
                    _ => std::slice::from_ref(node),
                },
                Operand::Any(ArraySource::Built(built))
                | Operand::All(ArraySource::Built(built)) => built,
                Operand::Output { query, column } => {
                    // An output no plain item writes, as a set operation's, answers through the left value.
                    elements = vec![projected(&query.body, *column).unwrap_or(left)];
                    &elements
                }
                Operand::Call(_) => continue,
            };
            if !self.compares_floats(application, left, rights)? {
                continue;
            }
            for &right in rights {
                if let Some(found) = self.pair(left, right)?
                    && strongest.is_none_or(|(operands, _)| found.0 > operands)
                {
                    strongest = Some(found);
                }
            }
        }
        if let Some((operands, value)) = strongest {
            self.record(&Site::Comparison(expression), operands, value);
        }
        Ok(())
    }

    /// Records the equality of the value `value` meets at `site`, unless it
    /// is no floating-point value or a literal.
    fn single(&mut self, site: &Site<'_>, value: &Expr) -> Result<(), LookupError> {
        if is_literal(value) || !self.is_float(value)? {
            return Ok(());
        }
        let operands = self.operands_of(value)?;
        self.record(site, operands, value);
        Ok(())
    }

    /// What the floating-point value `value` holds.
    fn operands_of(&self, value: &Expr) -> Result<Operands, LookupError> {
        Ok(if self.computes(value)? {
            Operands::Computed
        } else {
            Operands::Stored
        })
    }

    /// What the column `definition` defines holds, or `None` for a literal.
    /// A column a join merged holds what the more computed of its two sides
    /// holds.
    fn defined(
        &self,
        definition: &ColumnDefinition<'_, '_, '_, DB>,
    ) -> Result<Option<Operands>, LookupError> {
        match definition {
            ColumnDefinition::Expression { expression, .. } if is_literal(expression) => Ok(None),
            ColumnDefinition::Expression { expression, .. } => {
                self.operands_of(expression).map(Some)
            }
            ColumnDefinition::Merged { left, right, .. } => Ok(self
                .defined(&left.definition())?
                .max(self.defined(&right.definition())?)),
            _ => Ok(Some(Operands::Stored)),
        }
    }

    /// Records the equalities of the `USING` and `NATURAL` joins of `table`,
    /// those of parenthesized joins included.
    fn joins(&mut self, table: &TableWithJoins) -> Result<(), LookupError> {
        self.nested_joins(&table.relation)?;
        for join in &table.joins {
            self.nested_joins(&join.relation)?;
            self.merge(join)?;
        }
        Ok(())
    }

    /// Records the equalities of the joins `factor` parenthesizes.
    fn nested_joins(&mut self, factor: &TableFactor) -> Result<(), LookupError> {
        match factor {
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => self.joins(table_with_joins),
            _ => Ok(()),
        }
    }

    /// Records the equality of each floating-point column `join` merges,
    /// weighed as [`Self::pair`] weighs a comparison written out: computed
    /// when a floating-point side computes it, exact when a side is NaN or
    /// an infinity, and exact when a side is zero unless the other computes.
    fn merge(&mut self, join: &Join) -> Result<(), LookupError> {
        let Some(comparisons) = self.context.join_comparisons(join)? else {
            return Ok(());
        };
        'columns: for comparison in &comparisons {
            let floats = match comparison.operator() {
                OperatorResolution::Selected(selected) => {
                    selected
                        .left()
                        .is_some_and(|evidence| is_float_name(evidence.target().name()))
                        || is_float_name(selected.right().target().name())
                }
                _ => {
                    is_float_type(comparison.left_type()) || is_float_type(comparison.right_type())
                }
            };
            if !floats {
                continue;
            }
            let (mut computed, mut zero) = (false, false);
            for (side, side_type) in [
                (comparison.left(), comparison.left_type()),
                (comparison.right(), comparison.right_type()),
            ] {
                let definition = side.definition();
                match &definition {
                    ColumnDefinition::Expression { expression, .. }
                        if is_non_finite_literal(expression) =>
                    {
                        continue 'columns;
                    }
                    ColumnDefinition::Expression { expression, .. }
                        if is_zero_literal(expression) =>
                    {
                        zero = true;
                    }
                    _ => {
                        computed |= is_float_type(side_type)
                            && self.defined(&definition)? == Some(Operands::Computed);
                    }
                }
            }
            let operands = match (computed, zero) {
                (true, _) => Operands::Computed,
                (false, false) => Operands::Stored,
                (false, true) => continue,
            };
            self.record(&Site::Merge(join), operands, &comparison.name().0);
        }
        Ok(())
    }

    /// Each output of `select` in order, wildcards expanded, and how many
    /// leading outputs sit at known positions, the ones before a wildcard
    /// whose columns are not enumerated.
    fn outputs(&self, select: &Select) -> Result<(Vec<Output>, usize), LookupError> {
        let mut outputs = Vec::new();
        let mut known = None;
        for (output, data_type) in self
            .context
            .select_output_types(select)?
            .unwrap_or_default()
        {
            let QueryOutput::Column {
                name,
                definition,
                item,
                wildcard,
            } = output
            else {
                known.get_or_insert(outputs.len());
                outputs.push(None);
                continue;
            };
            if !is_float_type(&data_type) {
                outputs.push(None);
                continue;
            }
            let written = match select.projection.get(item) {
                Some(
                    SelectItem::UnnamedExpr(written)
                    | SelectItem::ExprWithAlias { expr: written, .. },
                ) if wildcard.is_none() => Some(written),
                _ => None,
            };
            outputs.push(match written {
                Some(written) if is_literal(written) => None,
                Some(written) => Some((self.operands_of(written)?, written.to_string())),
                None => self.defined(&definition)?.map(|operands| {
                    (
                        operands,
                        name.map_or("?column?", |(name, _)| name).to_owned(),
                    )
                }),
            });
        }
        let known = known.unwrap_or(outputs.len());
        Ok((outputs, known))
    }

    /// Records the equality of the fields of the row `qualifier.*` that
    /// `call` removes duplicates of, the field most computed named.
    fn whole_row(&mut self, call: &Function, qualifier: &ObjectName) -> Result<(), LookupError> {
        let mut strongest: Option<(Operands, &str)> = None;
        let fields = self
            .context
            .whole_row_field_types(qualifier)?
            .unwrap_or_default();
        for (definition, binding, data_type) in &fields {
            if !is_float_type(data_type) {
                continue;
            }
            if let (Some(operands), Some((name, _))) =
                (self.defined(definition)?, binding.exposed())
                && strongest.is_none_or(|(known, _)| operands > known)
            {
                strongest = Some((operands, name));
            }
        }
        if let Some((operands, name)) = strongest {
            self.record(&Site::DistinctArgument(call), operands, &name);
        }
        Ok(())
    }
    /// Records the equalities of the window `window` that `call` is made
    /// over, its partitions and, for a ranking call, its ties.
    fn window(&mut self, call: &Function, window: &WindowSpec) -> Result<(), LookupError> {
        for item in &window.partition_by {
            self.single(&Site::Partition(item), item)?;
        }
        if !last_name(&call.name).is_some_and(|name| ranks_ties(&name)) {
            return Ok(());
        }
        for item in &window.order_by {
            self.single(&Site::Ties(call), &item.expr)?;
        }
        if window.order_by.is_empty()
            && let Some(name) = &window.window_name
        {
            self.named_ranking(call, &name.value);
        }
        Ok(())
    }

    /// Notes that `call` ranks over the window named `name` of the
    /// innermost `SELECT`, whose ordering is read once the `SELECT` ends.
    fn named_ranking(&mut self, call: &Function, name: &str) {
        self.rankings.push((call.to_string(), name.to_owned()));
    }

    /// Records the equalities of the call `expression` makes, an aggregate
    /// removing duplicate arguments and a window function's window.
    fn call(&mut self, expression: &Expr) -> Result<(), LookupError> {
        let Expr::Function(function) = expression else {
            return Ok(());
        };
        if let FunctionArguments::List(list) = &function.args
            && list.duplicate_treatment == Some(DuplicateTreatment::Distinct)
        {
            for argument in plain_arguments(list) {
                self.single(&Site::DistinctArgument(function), argument)?;
            }
            for argument in &list.args {
                if let FunctionArg::Unnamed(FunctionArgExpr::QualifiedWildcard(qualifier)) =
                    argument
                {
                    self.whole_row(function, qualifier)?;
                }
            }
        }
        match &function.over {
            Some(WindowType::WindowSpec(window)) => self.window(function, window)?,
            Some(WindowType::NamedWindow(name))
                if last_name(&function.name).is_some_and(|name| ranks_ties(&name)) =>
            {
                self.named_ranking(function, &name.value);
            }
            Some(WindowType::NamedWindow(_)) | None => {}
        }
        Ok(())
    }

    /// Records the equalities of the `GROUP BY` items `items` of `select`,
    /// through grouping sets, `ROLLUP` and `CUBE`.
    fn groupings(&mut self, select: &Select, items: &[Expr]) -> Result<(), LookupError> {
        for item in items {
            match item {
                Expr::GroupingSets(sets) | Expr::Cube(sets) | Expr::Rollup(sets) => {
                    for set in sets {
                        self.groupings(select, set)?;
                    }
                }
                _ => {
                    let output = grouped(select, item);
                    self.single(&Site::Grouping(item), output)?;
                }
            }
        }
        Ok(())
    }

    /// Records the equalities of the clauses of `select`: the `USING` and
    /// `NATURAL` joins of `FROM`, `GROUP BY`, `DISTINCT`, `DISTINCT ON` and
    /// the partitions of its named windows.
    fn select(&mut self, select: &Select) -> Result<(), LookupError> {
        for table in &select.from {
            self.joins(table)?;
        }
        if let GroupByExpr::Expressions(items, _) = &select.group_by {
            self.groupings(select, items)?;
        }
        match &select.distinct {
            Some(Distinct::Distinct) => {
                for (operands, value) in self.outputs(select)?.0.into_iter().flatten() {
                    self.record(&Site::Distinct(&value), operands, &value);
                }
            }
            Some(Distinct::On(items)) => {
                for item in items {
                    self.single(&Site::DistinctOn(item), item)?;
                }
            }
            Some(Distinct::All) | None => {}
        }
        for definition in &select.named_window {
            if let NamedWindowExpr::WindowSpec(window) = &definition.1 {
                for item in &window.partition_by {
                    self.single(&Site::Partition(item), item)?;
                }
            }
        }
        Ok(())
    }

    /// Records the ties of the ranking calls `select` makes over the windows
    /// it names.
    fn named_ties(
        &mut self,
        select: &Select,
        rankings: Vec<(String, String)>,
    ) -> Result<(), LookupError> {
        for (call, name) in rankings {
            for item in window_ordering(select, &name) {
                self.single(&Site::Ties(&call), &item.expr)?;
            }
        }
        Ok(())
    }

    /// Records the equalities of the set operations `body` is made of. The
    /// outermost operation comparing rows judges the outputs of every
    /// `SELECT` beneath it, so an operation nested in it reports nothing of
    /// its own.
    fn set_operations(&mut self, body: &SetExpr, judged: bool) -> Result<(), LookupError> {
        let SetExpr::SetOperation {
            op,
            set_quantifier,
            left,
            right,
        } = body
        else {
            return Ok(());
        };
        let compares = compares_rows(*op, *set_quantifier);
        if compares && !judged {
            let mut selects = Vec::new();
            combined_selects(body, &mut selects);
            let outputs = selects
                .iter()
                .map(|select| self.outputs(select))
                .collect::<Result<Vec<_>, _>>()?;
            let width = outputs.first().map_or(0, |(_, known)| *known);
            for position in 0..width {
                let site = Site::SetColumn {
                    operation: body,
                    position,
                };
                let mut strongest: Option<&(Operands, String)> = None;
                for output in outputs
                    .iter()
                    .filter_map(|(outputs, known)| outputs[..*known].get(position)?.as_ref())
                {
                    if strongest.is_none_or(|(known, _)| output.0 > *known) {
                        strongest = Some(output);
                    }
                }
                if let Some((operands, value)) = strongest {
                    self.record(&site, *operands, value);
                }
            }
        }
        let judged = judged || compares;
        self.set_operations(left, judged)?;
        self.set_operations(right, judged)
    }
}

/// Continues on `Ok` and breaks with the error otherwise.
fn flow(result: Result<(), LookupError>) -> ControlFlow<LookupError> {
    match result {
        Ok(()) => ControlFlow::Continue(()),
        Err(error) => ControlFlow::Break(error),
    }
}

impl<DB: DatabaseLike, L> Visitor for Equalities<'_, '_, '_, DB, L> {
    type Break = LookupError;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        flow(
            self.comparison(expression)
                .and_then(|()| self.call(expression)),
        )
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<LookupError> {
        flow(self.set_operations(&query.body, false))
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<LookupError> {
        let enclosing = std::mem::take(&mut self.rankings);
        self.enclosing_rankings.push(enclosing);
        flow(self.select(select))
    }

    fn post_visit_select(&mut self, select: &Select) -> ControlFlow<LookupError> {
        let enclosing = self.enclosing_rankings.pop().unwrap_or_default();
        let rankings = std::mem::replace(&mut self.rankings, enclosing);
        flow(self.named_ties(select, rankings))
    }
}

/// The exact floating-point equalities of `node`, whose expressions
/// `context` binds and types, each located by `locate`.
fn equalities<DB: DatabaseLike, V: Visit + ?Sized, L>(
    context: &ExpressionContext<'_, '_, DB>,
    node: &V,
    locate: fn(&dyn Display) -> L,
) -> Result<Vec<Equality<L>>, LookupError> {
    let mut equalities = Equalities {
        context,
        locate,
        rankings: Vec::new(),
        enclosing_rankings: Vec::new(),
        found: Vec::new(),
    };
    if let ControlFlow::Break(error) = walk(node, &mut equalities) {
        return Err(error);
    }
    Ok(equalities.found)
}

impl TypedFinder for Operands {
    fn reads_checks(&self) -> bool {
        true
    }

    fn find<DB: DatabaseLike, V: Visit + ?Sized>(
        &self,
        _database: &DB,
        context: &ExpressionContext<'_, '_, DB>,
        node: &V,
        _clause: bool,
    ) -> Result<Vec<TypedFinding>, LookupError> {
        Ok(equalities(context, node, |_| ())?
            .into_iter()
            .filter(|equality| equality.operands == *self)
            .map(|equality| equality.finding)
            .collect())
    }

    fn problem(&self) -> &'static str {
        Operands::problem(*self)
    }
}

/// Reports the equalities holding `operands` in views, materialized views,
/// policies, table check constraints and SQL and PL/pgSQL function bodies.
pub(crate) fn check_schema<DB: DatabaseLike>(
    operands: Operands,
    database: &DB,
    reporter: &mut Reporter<'_, DB>,
) -> Result<(), Interruption> {
    check_typed_sites(&operands, database, reporter)
}

/// Reports the equalities holding `operands` in `statement`.
pub(crate) fn check_statement<DB: DatabaseLike>(
    operands: Operands,
    database: &DB,
    statement: &Statement,
    reporter: &mut Reporter<'_, DB>,
) -> Result<(), Interruption> {
    let context = ExpressionContext::for_statement(
        statement,
        &ExpressionScope::Empty,
        database,
        IdentifierCase::Folded,
    )?;
    for equality in equalities(&context, statement, |node| node.to_string())? {
        if equality.operands == operands {
            reporter.statement(
                statement,
                equality.location,
                format!(
                    "The statement uses {}, {}.",
                    equality.finding.found,
                    operands.problem()
                ),
                equality.finding.resolution,
            )?;
        }
    }
    Ok(())
}

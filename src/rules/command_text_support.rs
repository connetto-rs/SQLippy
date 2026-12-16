//! The SQL text a dynamic-execution site may run, read from the expression
//! building it and from the values the PL/pgSQL variables it reads may hold.

use std::rc::Rc;

use sql_traits::{
    errors::LookupError,
    structs::{
        CallResolution, ColumnDefinition, Definition, DefinitionId, DefinitionSource,
        DynamicExecution, ExpressionContext, ExpressionScope, IdentifierCase, OperandType,
        Reaching, TypeCategory, VariableKind, VariableRead,
    },
    traits::{DatabaseLike, FunctionLike},
};
use sqlparser::ast::{BinaryOperator, Expr, Value};
use sqlparser_expr_eval::syntax::unnest;

use crate::rules::{
    function_reach_support::keyword_arguments,
    function_rules::{readable, unreadable_body},
    literal_support::string_value,
};

const QUOTING: [&str; 3] = ["quote_ident", "quote_literal", "quote_nullable"];

/// The text a command expression may evaluate to.
#[derive(Debug, Clone)]
pub(crate) enum CommandText {
    /// Text the body spells out.
    Constant(String),
    /// A string value spliced in without quoting, as the body writes it.
    Spliced(String),
    /// Text the body does not spell out, built from the parts it holds. A
    /// quoted value, a value of a type that cannot carry a quote and a
    /// variable read again while its own value is read hold no part, and a
    /// `format` call whose pattern is not a constant holds its pattern and
    /// values.
    Unread(Vec<CommandText>),
    /// Parts joined in order.
    Concatenation(Vec<CommandText>),
    /// Texts of which the expression evaluates to one.
    Choice(Vec<CommandText>),
    /// The text a definition of a PL/pgSQL variable assigns, shared by every
    /// read it reaches.
    Definition(Rc<CommandText>),
}

/// The text one dynamic-execution site may run.
pub(crate) struct SiteText<'db, DB: DatabaseLike> {
    /// The text the site's command may evaluate to.
    pub(crate) text: CommandText,
    /// The `pg_catalog` function a call site runs the text with, `None` for
    /// an `EXECUTE`.
    pub(crate) function: Option<&'db DB::Function>,
}

/// The text each dynamic-execution site of `function` may run, and no site
/// for a body sql-traits does not read.
///
/// # Errors
///
/// Returns the lookup errors reading the sites, typing their commands and
/// the values reaching their variables runs into.
pub(crate) fn site_texts<'db, DB: DatabaseLike>(
    database: &'db DB,
    function: &'db DB::Function,
) -> Result<Vec<SiteText<'db, DB>>, LookupError> {
    let body = match function.dynamic_execution_sites(database) {
        Err(error) if unreadable_body(&error) => return Ok(Vec::new()),
        body => body?,
    };
    readable(body.sites())?
        .iter()
        .map(|site| {
            Ok(SiteText {
                text: command_text(database, site)?,
                function: site.function(),
            })
        })
        .collect()
}

/// The text the command of `site` may evaluate to.
fn command_text<'db, DB: DatabaseLike>(
    database: &'db DB,
    site: &DynamicExecution<'_, 'db, DB>,
) -> Result<CommandText, LookupError> {
    let context = site.context(IdentifierCase::Folded)?;
    let reads = site.reads(IdentifierCase::Folded)?;
    TextReader {
        database,
        definitions: Vec::new(),
    }
    .read(
        site.command(),
        &Frame {
            context: &context,
            reads: &reads,
        },
    )
}

/// The text of the string constant `expression` writes.
fn string_constant(expression: &Expr) -> Option<&str> {
    let Expr::Value(value) = unnest(expression) else {
        return None;
    };
    string_value(&value.value)
}

/// The text a literal contributes to a command, empty for `NULL`.
fn literal_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        value => string_value(value).map_or_else(|| value.to_string(), str::to_owned),
    }
}

/// A piece of a `format` pattern.
#[derive(Debug, PartialEq, Eq)]
enum FormatPiece<'p> {
    /// Text the pattern writes, `%%` read as `%`.
    Text(&'p str),
    /// The zero-based value argument a placeholder fills, and its type
    /// letter.
    Placeholder(usize, char),
}

/// The digits at the head of `pattern`, and the rest.
fn digits(pattern: &str) -> (&str, &str) {
    let end = pattern
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(pattern.len());
    pattern.split_at(end)
}

/// The pieces of a `format` pattern, following PostgreSQL's
/// `%[position][flags][width]type` grammar.
fn format_pieces(mut pattern: &str) -> Vec<FormatPiece<'_>> {
    let mut pieces = Vec::new();
    let mut next = 0;
    while let Some(start) = pattern.find('%') {
        if start > 0 {
            pieces.push(FormatPiece::Text(&pattern[..start]));
        }
        pattern = &pattern[start + 1..];
        if let Some(rest) = pattern.strip_prefix('%') {
            pieces.push(FormatPiece::Text("%"));
            pattern = rest;
            continue;
        }
        let (number, rest) = digits(pattern);
        let mut position = None;
        if let (false, Some(rest)) = (number.is_empty(), rest.strip_prefix('$')) {
            position = number.parse::<usize>().ok();
            pattern = rest;
        }
        pattern = pattern.trim_start_matches('-');
        if let Some(rest) = pattern.strip_prefix('*') {
            let (number, after) = digits(rest);
            match after.strip_prefix('$') {
                Some(after) if !number.is_empty() => {
                    next = number.parse::<usize>().unwrap_or(next);
                    pattern = after;
                }
                _ => {
                    next += 1;
                    pattern = rest;
                }
            }
        } else {
            pattern = digits(pattern).1;
        }
        let mut characters = pattern.chars();
        let Some(kind) = characters.next() else {
            return pieces;
        };
        pattern = characters.as_str();
        let index = match position {
            Some(position) => position.checked_sub(1),
            None => Some(next),
        };
        if let Some(index) = index {
            next = index + 1;
            pieces.push(FormatPiece::Placeholder(index, kind));
        }
    }
    if !pattern.is_empty() {
        pieces.push(FormatPiece::Text(pattern));
    }
    pieces
}

/// The SQL a [`TextReader`] reads in: the command of a site, or the value a
/// definition reaching one of its variables assigns.
struct Frame<'f, 'scope, 'r, 'db, DB: DatabaseLike> {
    /// The context typing the SQL.
    context: &'f ExpressionContext<'scope, 'db, DB>,
    /// The variables the SQL reads, with the definitions reaching it.
    reads: &'f [VariableRead<'r, 'db, DB>],
}

/// Reads the text a command expression evaluates to.
struct TextReader<'db, DB: DatabaseLike> {
    database: &'db DB,
    /// The text of each definition already read, `None` while it is being
    /// read, so a variable a loop builds from itself is read once.
    definitions: Vec<(DefinitionId, Option<Rc<CommandText>>)>,
}

impl<'db, DB: DatabaseLike> TextReader<'db, DB> {
    /// Whether a value of type `operand` can carry a quote into SQL text.
    fn string(&self, operand: &OperandType<'_>) -> bool {
        let OperandType::Known { type_name, .. } = operand else {
            return false;
        };
        self.database
            .type_facts(type_name.clone())
            .is_some_and(|facts| facts.category() == TypeCategory::STRING)
    }

    /// The texts of `expressions`, each read in `frame`.
    fn read_all<'e>(
        &mut self,
        expressions: impl IntoIterator<Item = &'e Expr>,
        frame: &Frame<'_, '_, '_, 'db, DB>,
    ) -> Result<Vec<CommandText>, LookupError> {
        expressions
            .into_iter()
            .map(|expression| self.read(expression, frame))
            .collect()
    }

    /// The text `expression` contributes to the command.
    fn read(
        &mut self,
        expression: &Expr,
        frame: &Frame<'_, '_, '_, 'db, DB>,
    ) -> Result<CommandText, LookupError> {
        let expression = unnest(expression);
        match expression {
            Expr::BinaryOp {
                left,
                op: BinaryOperator::StringConcat,
                right,
            } => {
                return Ok(CommandText::Concatenation(
                    self.read_all([&**left, &**right], frame)?,
                ));
            }
            Expr::Value(value) if !matches!(value.value, Value::Placeholder(_)) => {
                return Ok(CommandText::Constant(literal_text(&value.value)));
            }
            Expr::TypedString(typed) => {
                return Ok(CommandText::Constant(literal_text(&typed.value.value)));
            }
            Expr::Cast { expr, .. } => {
                let target = frame.context.type_of(expression)?;
                return if self.string(&target) {
                    self.read(expr, frame)
                } else {
                    Ok(CommandText::Unread(Vec::new()))
                };
            }
            Expr::Case {
                conditions,
                else_result,
                ..
            } => {
                let results = conditions
                    .iter()
                    .map(|condition| &condition.result)
                    .chain(else_result.as_deref());
                return Ok(CommandText::Choice(self.read_all(results, frame)?));
            }
            Expr::Function(call) => {
                if let Some(arguments) = ["coalesce", "greatest", "least"]
                    .into_iter()
                    .find_map(|keyword| keyword_arguments(call, keyword))
                {
                    return Ok(CommandText::Choice(self.read_all(arguments, frame)?));
                }
                if let Some(first) =
                    keyword_arguments(call, "nullif").and_then(|mut arguments| arguments.next())
                {
                    return self.read(first, frame);
                }
            }
            _ => {}
        }
        if let Some(call) = frame.context.call(expression)?
            && let CallResolution::Selected(selected) = call.resolution()
            && selected.function().target_name().schema() == Some("pg_catalog")
        {
            let arguments = call.arguments();
            match selected.function().name() {
                name if QUOTING.contains(&name) => return Ok(CommandText::Unread(Vec::new())),
                "format" => return self.formatted(arguments, frame),
                "concat" => {
                    return Ok(CommandText::Concatenation(
                        self.read_all(arguments.iter().copied(), frame)?,
                    ));
                }
                "concat_ws" => return self.separated(arguments, frame),
                _ => {}
            }
        }
        let operand = frame.context.type_of(expression)?;
        let string = if operand == OperandType::Unknown {
            // A trigger row field the trigger tables type differently.
            frame
                .context
                .row_field_types(expression)?
                .iter()
                .any(|(_, field)| self.string(field))
        } else {
            self.string(&operand)
        };
        if !string {
            return Ok(CommandText::Unread(Vec::new()));
        }
        match read(expression, frame)?.map(VariableRead::reaching) {
            Some(Reaching::Unreachable) => Ok(CommandText::Choice(Vec::new())),
            Some(Reaching::Definitions(definitions)) => {
                let texts: Result<_, _> = definitions
                    .iter()
                    .map(|definition| self.follow(definition, expression))
                    .collect();
                Ok(CommandText::Choice(texts?))
            }
            None => Ok(CommandText::Spliced(expression.to_string())),
        }
    }

    /// The text `definition` assigns to the variable `operand` reads whole,
    /// spliced as `operand` when the definition leaves a value the body does
    /// not spell out, such as an argument or a query's output.
    fn follow(
        &mut self,
        definition: &Definition<'_, 'db, DB>,
        operand: &Expr,
    ) -> Result<CommandText, LookupError> {
        if let Some((_, text)) = self
            .definitions
            .iter()
            .find(|(id, _)| *id == definition.id())
        {
            return Ok(text
                .as_ref()
                .map_or(CommandText::Unread(Vec::new()), |text| {
                    CommandText::Definition(Rc::clone(text))
                }));
        }
        let slot = self.definitions.len();
        self.definitions.push((definition.id(), None));
        let text = match definition.source() {
            DefinitionSource::Null => CommandText::Constant(String::new()),
            DefinitionSource::Value(value)
                if definition.part().is_empty()
                    && let Some(scope) = definition.scope() =>
            {
                let scope = ExpressionScope::PlPgSql(&scope);
                let context = ExpressionContext::for_expression(
                    value,
                    &scope,
                    self.database,
                    IdentifierCase::Folded,
                )?;
                let reads = definition.reads(IdentifierCase::Folded)?;
                self.read(
                    value,
                    &Frame {
                        context: &context,
                        reads: &reads,
                    },
                )?
            }
            _ => CommandText::Spliced(operand.to_string()),
        };
        let text = Rc::new(text);
        self.definitions[slot].1 = Some(Rc::clone(&text));
        Ok(CommandText::Definition(text))
    }

    /// The text a `format` call builds, from the pattern and the values its
    /// `%s` placeholders fill when the pattern is a constant, and from the
    /// pattern and every value otherwise.
    fn formatted(
        &mut self,
        arguments: &[&Expr],
        frame: &Frame<'_, '_, '_, 'db, DB>,
    ) -> Result<CommandText, LookupError> {
        let (pattern, values) = arguments.split_at(arguments.len().min(1));
        let Some(text) = pattern.first().and_then(|pattern| string_constant(pattern)) else {
            let parts = self.read_all(arguments.iter().copied(), frame)?;
            return Ok(CommandText::Unread(parts));
        };
        let mut parts = Vec::new();
        for piece in format_pieces(text) {
            match piece {
                FormatPiece::Text(text) => parts.push(CommandText::Constant(text.to_owned())),
                FormatPiece::Placeholder(index, 's') => {
                    let value = values.get(index).map(|value| self.read(value, frame));
                    parts.extend(value.transpose()?);
                }
                FormatPiece::Placeholder(..) => parts.push(CommandText::Unread(Vec::new())),
            }
        }
        Ok(CommandText::Concatenation(parts))
    }

    /// The text a `concat_ws` call builds, its values joined by its first
    /// argument.
    fn separated(
        &mut self,
        arguments: &[&Expr],
        frame: &Frame<'_, '_, '_, 'db, DB>,
    ) -> Result<CommandText, LookupError> {
        let (separator, values) = arguments.split_at(arguments.len().min(1));
        let separator = self.read_all(separator.iter().copied(), frame)?;
        let mut parts = Vec::with_capacity(values.len() * 2);
        for value in values {
            if !parts.is_empty() {
                parts.extend(separator.iter().cloned());
            }
            parts.push(self.read(value, frame)?);
        }
        Ok(CommandText::Concatenation(parts))
    }
}

/// The read of the PL/pgSQL variable `expression` names whole, by name or
/// as `$n`, among the reads of `frame`.
fn read<'f, 'r, 'db, DB: DatabaseLike>(
    expression: &Expr,
    frame: &Frame<'f, '_, 'r, 'db, DB>,
) -> Result<Option<&'f VariableRead<'r, 'db, DB>>, LookupError> {
    if let Expr::Value(value) = expression
        && let Value::Placeholder(placeholder) = &value.value
    {
        let position = placeholder
            .strip_prefix('$')
            .and_then(|digits| digits.parse::<usize>().ok());
        return Ok(frame.reads.iter().find(|read| {
            matches!(read.variable().kind(), VariableKind::Parameter { position: parameter, .. } if Some(*parameter) == position)
        }));
    }
    let Some((ColumnDefinition::Variable(variable), _)) = frame.context.reference(expression)?
    else {
        return Ok(None);
    };
    Ok(frame
        .reads
        .iter()
        .find(|read| read.variable().id() == variable.id()))
}

#[cfg(test)]
mod tests {
    use super::{FormatPiece, format_pieces};

    #[test]
    fn format_pieces_follow_positions_flags_and_widths() {
        use FormatPiece::{Placeholder, Text};
        assert_eq!(
            format_pieces("GRANT %s ON %I TO %%%L;"),
            [
                Text("GRANT "),
                Placeholder(0, 's'),
                Text(" ON "),
                Placeholder(1, 'I'),
                Text(" TO "),
                Text("%"),
                Placeholder(2, 'L'),
                Text(";"),
            ]
        );
        // `*` takes the next value as the width, and `*n$` the n-th.
        assert_eq!(
            format_pieces("%-*s|%*2$s|%2$-10s"),
            [
                Placeholder(1, 's'),
                Text("|"),
                Placeholder(2, 's'),
                Text("|"),
                Placeholder(1, 's'),
            ]
        );
        // Position zero fills nothing, and a pattern ending inside a
        // placeholder ends the pieces.
        assert_eq!(format_pieces("%0$s %"), [Text(" ")]);
    }
}

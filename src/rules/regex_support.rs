//! Checks that hold a text column through a PostgreSQL regular expression,
//! read from the matches the pattern admits: whether one may be empty, and
//! how many characters one holds at most when every match spans the whole
//! string.

use sqlparser::ast::{
    BinaryOperator, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, UnaryOperator,
};

use crate::rules::{
    closed_set_support::names_cast_column, function_reach_support::calls,
    literal_support::text_literal,
};

/// Whether a regular expression matches the empty string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Emptiness {
    /// The pattern matches the empty string.
    Matches,
    /// Every match of the pattern holds at least one character.
    Fails,
    /// The reading decides neither.
    Undecided,
}

impl Emptiness {
    /// The emptiness of `self` followed by `next`.
    fn then(self, next: Self) -> Self {
        match (self, next) {
            (Self::Fails, _) | (_, Self::Fails) => Self::Fails,
            (Self::Matches, Self::Matches) => Self::Matches,
            _ => Self::Undecided,
        }
    }

    /// The emptiness of `self` or `other`.
    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Matches, _) | (_, Self::Matches) => Self::Matches,
            (Self::Fails, Self::Fails) => Self::Fails,
            _ => Self::Undecided,
        }
    }

    /// The emptiness of a negative lookaround over `self`.
    fn negated(self) -> Self {
        match self {
            Self::Matches => Self::Fails,
            Self::Fails => Self::Matches,
            Self::Undecided => Self::Undecided,
        }
    }
}

/// The matches of a pattern, or of a part of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shape {
    /// Whether a match may be empty.
    emptiness: Emptiness,
    /// The most characters a match holds, `None` when the reading finds no
    /// limit.
    longest: Option<usize>,
    /// Whether every match begins at the start of the string.
    starts_anchored: bool,
    /// Whether every match ends at the end of the string.
    ends_anchored: bool,
}

impl Shape {
    const EMPTY: Self = Self::constraint(Emptiness::Matches);
    const CHARACTER: Self = Self {
        longest: Some(1),
        ..Self::constraint(Emptiness::Fails)
    };
    const START: Self = Self {
        starts_anchored: true,
        ..Self::EMPTY
    };
    const END: Self = Self {
        ends_anchored: true,
        ..Self::EMPTY
    };
    const BACK_REFERENCE: Self = Self {
        longest: None,
        ..Self::constraint(Emptiness::Undecided)
    };

    /// A constraint, which matches without consuming a character.
    const fn constraint(emptiness: Emptiness) -> Self {
        Self {
            emptiness,
            longest: Some(0),
            starts_anchored: false,
            ends_anchored: false,
        }
    }

    /// The shape of `self` followed by `next`. A part held to the start of
    /// the string leaves every part before it empty, so the sequence starts
    /// there too, and likewise at the end.
    fn then(self, next: Self) -> Self {
        Self {
            emptiness: self.emptiness.then(next.emptiness),
            longest: self
                .longest
                .zip(next.longest)
                .and_then(|(first, second)| first.checked_add(second)),
            starts_anchored: self.starts_anchored || next.starts_anchored,
            ends_anchored: self.ends_anchored || next.ends_anchored,
        }
    }

    /// The shape of `self` or `other`.
    fn or(self, other: Self) -> Self {
        Self {
            emptiness: self.emptiness.or(other.emptiness),
            longest: self
                .longest
                .zip(other.longest)
                .map(|(first, second)| first.max(second)),
            starts_anchored: self.starts_anchored && other.starts_anchored,
            ends_anchored: self.ends_anchored && other.ends_anchored,
        }
    }

    /// The shape of `self` repeated at most `most` times, unlimited when
    /// `None`, and possibly zero times when `optional`.
    fn repeated(self, optional: bool, most: Option<usize>) -> Self {
        Self {
            emptiness: if optional {
                Emptiness::Matches
            } else {
                self.emptiness
            },
            longest: match (self.longest, most) {
                (Some(0), _) => Some(0),
                (Some(longest), Some(most)) => longest.checked_mul(most),
                _ => None,
            },
            starts_anchored: !optional && self.starts_anchored,
            ends_anchored: !optional && self.ends_anchored,
        }
    }
}

/// How often a quantifier lets its atom repeat.
enum Repetition {
    /// No quantifier follows the atom.
    Once,
    /// A quantifier follows the atom.
    Quantified {
        /// Whether the quantifier admits zero repetitions.
        optional: bool,
        /// The most repetitions it admits, `None` when unlimited.
        most: Option<usize>,
    },
}

const DUPMAX: usize = 255;

/// A recursive-descent reading of a PostgreSQL advanced regular expression
/// into the [`Shape`] of its matches. Each reading method answers `None` on
/// syntax it does not follow, which leaves the whole pattern unread.
struct Reader<'a> {
    rest: &'a str,
}

impl Reader<'_> {
    /// Consumes `prefix` when the pattern continues with it.
    fn eat(&mut self, prefix: &str) -> bool {
        match self.rest.strip_prefix(prefix) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    /// Consumes the next character.
    fn next(&mut self) -> Option<char> {
        let mut characters = self.rest.chars();
        let character = characters.next()?;
        self.rest = characters.as_str();
        Some(character)
    }

    /// Consumes the longest run of characters satisfying `accept` and
    /// answers its length in bytes.
    fn eat_while(&mut self, accept: impl Fn(char) -> bool) -> usize {
        let length = self
            .rest
            .find(|character| !accept(character))
            .unwrap_or(self.rest.len());
        self.rest = &self.rest[length..];
        length
    }

    /// Branches separated by `|`, up to a `)` or the end.
    fn alternation(&mut self) -> Option<Shape> {
        let mut shape = self.branch()?;
        while self.eat("|") {
            shape = shape.or(self.branch()?);
        }
        Some(shape)
    }

    /// Pieces in sequence, up to a `|`, a `)` or the end.
    fn branch(&mut self) -> Option<Shape> {
        let mut shape = Shape::EMPTY;
        while !self.rest.is_empty() && !self.rest.starts_with(['|', ')']) {
            shape = shape.then(self.piece()?);
        }
        Some(shape)
    }

    /// An atom and the quantifier after it. PostgreSQL refuses a quantified
    /// constraint, so one reads as unknown syntax.
    fn piece(&mut self) -> Option<Shape> {
        let (shape, constraint) = self.atom()?;
        match self.repetition()? {
            Repetition::Once => Some(shape),
            Repetition::Quantified { .. } if constraint => None,
            Repetition::Quantified { optional, most } => Some(shape.repeated(optional, most)),
        }
    }

    /// The quantifier after an atom, with its optional non-greedy `?`. A
    /// second quantifier straight after it is a syntax error.
    fn repetition(&mut self) -> Option<Repetition> {
        let repetition = if self.eat("*") {
            Repetition::Quantified {
                optional: true,
                most: None,
            }
        } else if self.eat("?") {
            Repetition::Quantified {
                optional: true,
                most: Some(1),
            }
        } else if self.eat("+") {
            Repetition::Quantified {
                optional: false,
                most: None,
            }
        } else if self.rest.starts_with('{') && self.rest[1..].starts_with(is_digit) {
            self.bound()?
        } else {
            return Some(Repetition::Once);
        };
        self.eat("?");
        if self.rest.starts_with(['*', '+', '?', '{']) {
            return None;
        }
        Some(repetition)
    }

    /// A `{m}`, `{m,}` or `{m,n}` bound, its `{` still unread. PostgreSQL
    /// refuses an `n` below `m`.
    fn bound(&mut self) -> Option<Repetition> {
        self.eat("{");
        let least = self.count()?;
        let most = if !self.eat(",") {
            Some(least)
        } else if self.rest.starts_with(is_digit) {
            Some(self.count()?)
        } else {
            None
        };
        if most.is_some_and(|most| most < least) || !self.eat("}") {
            return None;
        }
        Some(Repetition::Quantified {
            optional: least == 0,
            most,
        })
    }

    /// The repetition count the pattern continues with, which PostgreSQL
    /// refuses above its `DUPMAX`.
    fn count(&mut self) -> Option<usize> {
        let start = self.rest;
        let digits = self.eat_while(is_digit);
        start[..digits]
            .parse()
            .ok()
            .filter(|count| *count <= DUPMAX)
    }

    /// The next atom, with whether it is a constraint, which matches without
    /// consuming a character.
    fn atom(&mut self) -> Option<(Shape, bool)> {
        match self.next()? {
            '^' => Some((Shape::START, true)),
            '$' => Some((Shape::END, true)),
            '[' => {
                self.bracket()?;
                Some((Shape::CHARACTER, false))
            }
            '(' => self.group(),
            '\\' => self.escape(),
            '*' | '+' | '?' => None,
            _ => Some((Shape::CHARACTER, false)),
        }
    }

    /// The rest of a group after its `(`. A lookaround is a constraint that
    /// holds at position zero exactly when its body matches the empty
    /// string. Embedded options read as unknown syntax.
    fn group(&mut self) -> Option<(Shape, bool)> {
        let (constraint, negative) = if self.eat("?:") {
            (false, false)
        } else if self.eat("?=") || self.eat("?<=") {
            (true, false)
        } else if self.eat("?!") || self.eat("?<!") {
            (true, true)
        } else if self.rest.starts_with('?') {
            return None;
        } else {
            (false, false)
        };
        let body = self.alternation()?;
        self.eat(")").then_some(if constraint {
            let emptiness = if negative {
                body.emptiness.negated()
            } else {
                body.emptiness
            };
            (Shape::constraint(emptiness), true)
        } else {
            (body, false)
        })
    }

    /// The rest of an escape after its `\`. Back references read as
    /// undecided, and `\B`, a backslash in PostgreSQL but a constraint in
    /// other engines spelling the match `~`, as unknown syntax.
    fn escape(&mut self) -> Option<(Shape, bool)> {
        let hexadecimal = |character: char| character.is_ascii_hexdigit();
        match self.next()? {
            'A' => Some((Shape::START, true)),
            'Z' => Some((Shape::END, true)),
            'Y' => Some((Shape::EMPTY, true)),
            'm' | 'M' | 'y' => Some((Shape::constraint(Emptiness::Fails), true)),
            '1'..='9' => Some((Shape::BACK_REFERENCE, false)),
            'a' | 'b' | 'd' | 'D' | 'e' | 'f' | 'n' | 'r' | 's' | 'S' | 't' | 'v' | 'w' | 'W' => {
                Some((Shape::CHARACTER, false))
            }
            'c' => self.next().map(|_| (Shape::CHARACTER, false)),
            'x' => (self.eat_while(hexadecimal) > 0).then_some((Shape::CHARACTER, false)),
            'u' => (self.eat_while(hexadecimal) == 4).then_some((Shape::CHARACTER, false)),
            'U' => (self.eat_while(hexadecimal) == 8).then_some((Shape::CHARACTER, false)),
            character if !character.is_alphanumeric() => Some((Shape::CHARACTER, false)),
            _ => None,
        }
    }

    /// The rest of a bracket expression after its `[`, which matches one
    /// character. A `]` first is a member, and a `\` escapes the character
    /// after it.
    fn bracket(&mut self) -> Option<()> {
        self.eat("^");
        self.eat("]");
        loop {
            match self.next()? {
                ']' => return Some(()),
                '\\' => {
                    self.next()?;
                }
                '[' => {
                    for (open, close) in [(":", ":]"), (".", ".]"), ("=", "=]")] {
                        if self.eat(open) {
                            let end = self.rest.find(close)?;
                            self.rest = &self.rest[end + close.len()..];
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Whether `character` is an ASCII digit.
fn is_digit(character: char) -> bool {
    character.is_ascii_digit()
}

/// The shape of the matches of the PostgreSQL advanced regular expression
/// `pattern`, read through a leading `***:` or `***=` director, or `None`
/// on syntax the reading does not follow.
fn shape(pattern: &str) -> Option<Shape> {
    if let Some(literal) = pattern.strip_prefix("***=") {
        return Some(
            literal
                .chars()
                .fold(Shape::EMPTY, |shape, _| shape.then(Shape::CHARACTER)),
        );
    }
    let mut reader = Reader {
        rest: pattern.strip_prefix("***:").unwrap_or(pattern),
    };
    let shape = reader.alternation()?;
    reader.rest.is_empty().then_some(shape)
}

/// Whether the PostgreSQL advanced regular expression `pattern` matches the
/// empty string.
fn emptiness(pattern: &str) -> Emptiness {
    shape(pattern).map_or(Emptiness::Undecided, |shape| shape.emptiness)
}

/// The most characters a string the PostgreSQL advanced regular expression
/// `pattern` matches holds, when every match spans the whole string and the
/// reading finds a limit.
fn longest_match(pattern: &str) -> Option<usize> {
    shape(pattern)
        .filter(|shape| shape.starts_anchored && shape.ends_anchored)?
        .longest
}

/// The literal pattern `expression` tests the column whose stored name is
/// `column` against, and whether the test is a non-match. It reads `~` and
/// `~*` as matches, `!~` and `!~*` as non-matches, a call
/// `function(column, pattern)` to the declared SQLite `function` standing
/// for `~` as a match, and `NOT` over any of these as the opposite test.
fn pattern_test<'e>(
    expression: &'e Expr,
    column: &str,
    function: Option<&str>,
) -> Option<(&'e str, bool)> {
    match expression {
        Expr::Nested(inner) => pattern_test(inner, column, function),
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => pattern_test(expr, column, function).map(|(pattern, negated)| (pattern, !negated)),
        Expr::BinaryOp { left, op, right } if names_cast_column(left, column) => {
            let negated = match op {
                BinaryOperator::PGRegexMatch | BinaryOperator::PGRegexIMatch => false,
                BinaryOperator::PGRegexNotMatch | BinaryOperator::PGRegexNotIMatch => true,
                _ => return None,
            };
            Some((text_literal(right)?, negated))
        }
        Expr::Function(call) if function.is_some_and(|function| calls(call, function)) => {
            let FunctionArguments::List(list) = &call.args else {
                return None;
            };
            match list.args.as_slice() {
                [
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(text)),
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(pattern)),
                ] if names_cast_column(text, column) => Some((text_literal(pattern)?, false)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether `expression` holds every value of the column whose stored name is
/// `column` to NULL or to a [`pattern_test`] `passes` accepts, given its
/// literal pattern and whether it is a non-match. It holds for `column IS
/// NULL`, for such a test, for an `AND` with one operand where it holds, and
/// for an `OR` whose operands all hold.
fn restricts(
    expression: &Expr,
    column: &str,
    function: Option<&str>,
    passes: &impl Fn(&str, bool) -> bool,
) -> bool {
    match expression {
        Expr::Nested(inner) => restricts(inner, column, function, passes),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            restricts(left, column, function, passes) || restricts(right, column, function, passes)
        }
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } => {
            restricts(left, column, function, passes) && restricts(right, column, function, passes)
        }
        Expr::IsNull { expr, .. } => names_cast_column(expr, column),
        _ => pattern_test(expression, column, function)
            .is_some_and(|(pattern, negated)| passes(pattern, negated)),
    }
}

/// Whether `expression` is false when the column whose stored name is
/// `column` holds the empty string. It holds for a match against a literal
/// pattern the empty string fails and a non-match against one it matches,
/// read through `IS NULL`, `AND` and `OR` as [`restricts`] reads them, with
/// `function` the declared SQLite function standing for `~`.
pub(crate) fn pattern_rejects_empty(
    expression: &Expr,
    column: &str,
    function: Option<&str>,
) -> bool {
    restricts(expression, column, function, &|pattern, negated| {
        let rejecting = if negated {
            Emptiness::Matches
        } else {
            Emptiness::Fails
        };
        emptiness(pattern) == rejecting
    })
}

/// Whether `expression` bounds the length of the column whose stored name is
/// `column`. It holds for a match against a literal pattern whose every
/// match spans the whole string and holds a limited number of characters,
/// read through `IS NULL`, `AND` and `OR` as [`restricts`] reads them, with
/// `function` the declared SQLite function standing for `~`.
pub(crate) fn pattern_bounds_length(
    expression: &Expr,
    column: &str,
    function: Option<&str>,
) -> bool {
    restricts(expression, column, function, &|pattern, negated| {
        !negated && longest_match(pattern).is_some()
    })
}

#[cfg(test)]
mod tests {
    use super::{Emptiness, emptiness, longest_match};

    #[test]
    fn emptiness_agrees_with_postgresql_18_or_stays_undecided() {
        for (pattern, expected) in [
            (r"^[a-z_][a-z0-9_]*$", Emptiness::Fails),
            (r"^https://[^[:space:]/?#]+", Emptiness::Fails),
            (r"[]a]", Emptiness::Fails),
            (r"[\]]", Emptiness::Fails),
            (r"[[.a.]]", Emptiness::Fails),
            (r"[[=a=]]", Emptiness::Fails),
            (r"a{,2}", Emptiness::Fails),
            (r"{a", Emptiness::Fails),
            (r"a+?", Emptiness::Fails),
            (r"\m", Emptiness::Fails),
            (r"\y", Emptiness::Fails),
            (r"\b", Emptiness::Fails),
            (r"\0", Emptiness::Undecided),
            (r"***=a", Emptiness::Fails),
            (r"^\s*$", Emptiness::Matches),
            (r"^\Y$", Emptiness::Matches),
            (r"\A\Z", Emptiness::Matches),
            (r"$^", Emptiness::Matches),
            (r"a|", Emptiness::Matches),
            (r"()", Emptiness::Matches),
            (r"a{0}", Emptiness::Matches),
            (r"\x41*", Emptiness::Matches),
            (r"\u0041?", Emptiness::Matches),
            (r"\b*", Emptiness::Matches),
            (r"(?=)", Emptiness::Matches),
            (r"(?<!a)", Emptiness::Matches),
            (r"^(?!a)", Emptiness::Matches),
            (r"***=", Emptiness::Matches),
            (r"***:^$", Emptiness::Matches),
            (r"(a*)\1", Emptiness::Undecided),
            (r"(?i)a", Emptiness::Undecided),
            (r"\B", Emptiness::Undecided),
            (r"^*", Emptiness::Undecided),
            (r"a**", Emptiness::Undecided),
            (r"a{2}{3}", Emptiness::Undecided),
            (r"a{1", Emptiness::Undecided),
            (r"(a", Emptiness::Undecided),
            (r")", Emptiness::Undecided),
            (r"[^]", Emptiness::Undecided),
            ("\\", Emptiness::Undecided),
            (r"\cA", Emptiness::Fails),
            (r"\cA?", Emptiness::Matches),
            (r"\U00000041+", Emptiness::Fails),
            (r"(?!)", Emptiness::Fails),
            (r"(a*)\1|b", Emptiness::Undecided),
            (r"(a*)(?!\1)", Emptiness::Undecided),
            (r"*a", Emptiness::Undecided),
            (r"a{0,256}", Emptiness::Undecided),
            (r"a{3,2}", Emptiness::Undecided),
        ] {
            assert_eq!(emptiness(pattern), expected, "{pattern}");
        }
    }

    #[test]
    fn longest_match_agrees_with_postgresql_18_or_stays_unread() {
        for (pattern, expected) in [
            (r"^[a-z][a-z0-9_]{0,62}$", Some(63)),
            (r"^(ab|c){1,4}$", Some(8)),
            (r"\A[[:alpha:]]{2}\Z", Some(2)),
            (r"^(?:a|bc)?$", Some(2)),
            (r"***:^\d{3}$", Some(3)),
            (r"^a$|^bc$", Some(2)),
            (r"(^ab$)|(^c$)", Some(2)),
            (r"^a(?=b)b$", Some(2)),
            (r"^(?:)*$", Some(0)),
            (r"^\x41{255}$", Some(255)),
            (r"^a{2,}$", None),
            (r"^a+$", None),
            (r"^[a-z]{1,8}", None),
            (r"[a-z]{1,8}$", None),
            (r"^(a$|ab)", None),
            (r"(?:^a)?b$", None),
            (r"***=^a$", None),
            (r"(?n)^a$", None),
            (r"^([a-z])\1$", None),
            (r"^a?$|b", None),
            (r"^a{0,256}$", None),
        ] {
            assert_eq!(longest_match(pattern), expected, "{pattern}");
        }
    }
}

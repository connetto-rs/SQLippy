//! Checks that keep the empty string out of a text column through a
//! PostgreSQL regular expression, read by deciding whether the pattern
//! matches the empty string.

use sqlparser::ast::{BinaryOperator, Expr};

use crate::rules::{closed_set_support::names_cast_column, literal_support::text_literal};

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

/// How often a quantifier lets its atom repeat.
enum Repetition {
    /// No quantifier follows the atom.
    Once,
    /// The quantifier admits zero repetitions.
    Optional,
    /// The quantifier needs at least one repetition.
    Required,
}

/// A recursive-descent reading of a PostgreSQL advanced regular expression
/// over the empty string, where only position zero exists. Each reading
/// method answers `None` on syntax it does not follow, which leaves the whole
/// pattern undecided.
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
    fn alternation(&mut self) -> Option<Emptiness> {
        let mut emptiness = self.branch()?;
        while self.eat("|") {
            emptiness = emptiness.or(self.branch()?);
        }
        Some(emptiness)
    }

    /// Pieces in sequence, up to a `|`, a `)` or the end.
    fn branch(&mut self) -> Option<Emptiness> {
        let mut emptiness = Emptiness::Matches;
        while !self.rest.is_empty() && !self.rest.starts_with(['|', ')']) {
            emptiness = emptiness.then(self.piece()?);
        }
        Some(emptiness)
    }

    /// An atom and the quantifier after it. PostgreSQL refuses a quantified
    /// constraint, so one reads as unknown syntax.
    fn piece(&mut self) -> Option<Emptiness> {
        let (emptiness, constraint) = self.atom()?;
        match self.repetition()? {
            Repetition::Once => Some(emptiness),
            _ if constraint => None,
            Repetition::Optional => Some(Emptiness::Matches),
            Repetition::Required => Some(emptiness),
        }
    }

    /// The quantifier after an atom, with its optional non-greedy `?`. A
    /// second quantifier straight after it is a syntax error.
    fn repetition(&mut self) -> Option<Repetition> {
        let repetition = if self.eat("*") || self.eat("?") {
            Repetition::Optional
        } else if self.eat("+") {
            Repetition::Required
        } else if self.rest.starts_with('{')
            && self.rest[1..].starts_with(|character: char| character.is_ascii_digit())
        {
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

    /// A `{m}`, `{m,}` or `{m,n}` bound, its `{` still unread.
    fn bound(&mut self) -> Option<Repetition> {
        self.eat("{");
        let start = self.rest;
        let digits = self.eat_while(|character| character.is_ascii_digit());
        let optional = start[..digits].bytes().all(|digit| digit == b'0');
        if self.eat(",") {
            self.eat_while(|character| character.is_ascii_digit());
        }
        self.eat("}").then_some(if optional {
            Repetition::Optional
        } else {
            Repetition::Required
        })
    }

    /// The next atom, with whether it is a constraint, which matches without
    /// consuming a character.
    fn atom(&mut self) -> Option<(Emptiness, bool)> {
        match self.next()? {
            '^' | '$' => Some((Emptiness::Matches, true)),
            '[' => {
                self.bracket()?;
                Some((Emptiness::Fails, false))
            }
            '(' => self.group(),
            '\\' => self.escape(),
            '*' | '+' | '?' => None,
            _ => Some((Emptiness::Fails, false)),
        }
    }

    /// The rest of a group after its `(`. A lookaround is a constraint that
    /// holds at position zero exactly when its body matches the empty
    /// string. Embedded options read as unknown syntax.
    fn group(&mut self) -> Option<(Emptiness, bool)> {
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
        self.eat(")")
            .then_some((if negative { body.negated() } else { body }, constraint))
    }

    /// The rest of an escape after its `\`. Back references read as
    /// undecided, and `\B`, a backslash in PostgreSQL but a constraint in
    /// other engines spelling the match `~`, as unknown syntax.
    fn escape(&mut self) -> Option<(Emptiness, bool)> {
        let hexadecimal = |character: char| character.is_ascii_hexdigit();
        match self.next()? {
            'A' | 'Z' | 'Y' => Some((Emptiness::Matches, true)),
            'm' | 'M' | 'y' => Some((Emptiness::Fails, true)),
            '1'..='9' => Some((Emptiness::Undecided, false)),
            'a' | 'b' | 'd' | 'D' | 'e' | 'f' | 'n' | 'r' | 's' | 'S' | 't' | 'v' | 'w' | 'W' => {
                Some((Emptiness::Fails, false))
            }
            'c' => self.next().map(|_| (Emptiness::Fails, false)),
            'x' => (self.eat_while(hexadecimal) > 0).then_some((Emptiness::Fails, false)),
            'u' => (self.eat_while(hexadecimal) == 4).then_some((Emptiness::Fails, false)),
            'U' => (self.eat_while(hexadecimal) == 8).then_some((Emptiness::Fails, false)),
            character if !character.is_alphanumeric() => Some((Emptiness::Fails, false)),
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

/// Whether the PostgreSQL advanced regular expression `pattern` matches the
/// empty string, read through a leading `***:` or `***=` director.
fn emptiness(pattern: &str) -> Emptiness {
    if let Some(literal) = pattern.strip_prefix("***=") {
        return if literal.is_empty() {
            Emptiness::Matches
        } else {
            Emptiness::Fails
        };
    }
    let mut reader = Reader {
        rest: pattern.strip_prefix("***:").unwrap_or(pattern),
    };
    match reader.alternation() {
        Some(emptiness) if reader.rest.is_empty() => emptiness,
        _ => Emptiness::Undecided,
    }
}

/// Whether `expression` is false when the column whose stored name is
/// `column` holds the empty string. It holds for a `~` or `~*` match against
/// a literal pattern the empty string fails and a `!~` or `!~*` non-match
/// against one it matches, for `column IS NULL`, for an `AND` with one
/// operand where it holds, and for an `OR` whose operands all hold.
pub(crate) fn pattern_rejects_empty(expression: &Expr, column: &str) -> bool {
    match expression {
        Expr::Nested(inner) => pattern_rejects_empty(inner, column),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => pattern_rejects_empty(left, column) || pattern_rejects_empty(right, column),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } => pattern_rejects_empty(left, column) && pattern_rejects_empty(right, column),
        Expr::IsNull { expr, .. } => names_cast_column(expr, column),
        Expr::BinaryOp { left, op, right } if names_cast_column(left, column) => {
            let rejecting = match op {
                BinaryOperator::PGRegexMatch | BinaryOperator::PGRegexIMatch => Emptiness::Fails,
                BinaryOperator::PGRegexNotMatch | BinaryOperator::PGRegexNotIMatch => {
                    Emptiness::Matches
                }
                _ => return false,
            };
            text_literal(right).is_some_and(|pattern| emptiness(pattern) == rejecting)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Emptiness, emptiness};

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
        ] {
            assert_eq!(emptiness(pattern), expected, "{pattern}");
        }
    }
}

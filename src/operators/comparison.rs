//! Comparison operators (@contains, @eq, @gt, etc.).
//!
//! The string comparisons are over bytes. Their argument can come from the
//! request through a macro (`@streq %{request_headers.host}`), so it is taken
//! as bytes too.

use super::traits::{Operator, OperatorResult};

/// Contains operator (@contains).
pub struct ContainsOperator {
    needle: Vec<u8>,
    /// A searcher linear in the value, built in time linear in the needle:
    /// the needle can be request data (`@contains %{request_headers.x}`), built
    /// on every evaluation, and the value a whole body.
    finder: memchr::memmem::Finder<'static>,
}

impl ContainsOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(needle: impl AsRef<[u8]>) -> Self {
        let needle = needle.as_ref().to_vec();
        let finder = memchr::memmem::Finder::new(&needle).into_owned();
        Self { needle, finder }
    }
}

impl Operator for ContainsOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        if self.needle.is_empty() || self.finder.find(value).is_some() {
            OperatorResult::matched(self.needle.clone())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "contains"
    }

    fn need(&self) -> Option<crate::prefilter::Need> {
        crate::prefilter::Need::of_literal(&self.needle, false)
    }
}

/// ContainsWord operator (@containsWord): the argument where no ASCII letter
/// adjoins it, compared case-sensitively, as ModSecurity v3 finds a word
/// (`operators/contains_word.cc:26-74`, `acceptableChar`).
pub struct ContainsWordOperator {
    word: Vec<u8>,
    /// As for [`ContainsOperator`]: the word can come from the request.
    finder: memchr::memmem::Finder<'static>,
}

impl ContainsWordOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(word: impl AsRef<[u8]>) -> Self {
        let word = word.as_ref().to_vec();
        let finder = memchr::memmem::Finder::new(&word).into_owned();
        Self { word, finder }
    }
}

impl Operator for ContainsWordOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        if self.word.is_empty() {
            return OperatorResult::matched(Vec::new());
        }
        // v3 tests the neighbouring bytes only for an ASCII letter: any other
        // byte, a digit, `_` or one of a multi-byte character, is a boundary.
        // After a rejected occurrence it searches on from the next byte
        // (`str.find(paramTarget, pos + 1)`), so an overlapping one counts.
        let is_letter = |i: usize| value.get(i).is_some_and(u8::is_ascii_alphabetic);
        let mut start = 0;
        while let Some(offset) = value.get(start..).and_then(|rest| self.finder.find(rest)) {
            let pos = start + offset;
            if (pos == 0 || !is_letter(pos - 1)) && !is_letter(pos + self.word.len()) {
                return OperatorResult::matched(self.word.clone());
            }
            start = pos + 1;
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "containsWord"
    }

    fn need(&self) -> Option<crate::prefilter::Need> {
        // The word itself is in every value it matches.
        crate::prefilter::Need::of_literal(&self.word, false)
    }
}

/// Begins with operator (@beginsWith).
pub struct BeginsWithOperator {
    prefix: Vec<u8>,
}

impl BeginsWithOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(prefix: impl AsRef<[u8]>) -> Self {
        Self {
            prefix: prefix.as_ref().to_vec(),
        }
    }
}

impl Operator for BeginsWithOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        if value.starts_with(&self.prefix) {
            OperatorResult::matched(self.prefix.clone())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "beginsWith"
    }

    fn need(&self) -> Option<crate::prefilter::Need> {
        crate::prefilter::Need::of_literal(&self.prefix, false)
    }
}

/// Ends with operator (@endsWith).
pub struct EndsWithOperator {
    suffix: Vec<u8>,
}

impl EndsWithOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(suffix: impl AsRef<[u8]>) -> Self {
        Self {
            suffix: suffix.as_ref().to_vec(),
        }
    }
}

impl Operator for EndsWithOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        if value.ends_with(&self.suffix) {
            OperatorResult::matched(self.suffix.clone())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "endsWith"
    }

    fn need(&self) -> Option<crate::prefilter::Need> {
        crate::prefilter::Need::of_literal(&self.suffix, false)
    }
}

/// String equality operator (@streq).
pub struct StreqOperator {
    expected: Vec<u8>,
}

impl StreqOperator {
    /// Create the operator from its SecLang argument.
    pub fn new(expected: impl AsRef<[u8]>) -> Self {
        Self {
            expected: expected.as_ref().to_vec(),
        }
    }
}

impl Operator for StreqOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        if value == self.expected.as_slice() {
            OperatorResult::matched(value)
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "streq"
    }

    fn need(&self) -> Option<crate::prefilter::Need> {
        crate::prefilter::Need::of_literal(&self.expected, false)
    }
}

/// A value read as a decimal integer, or `None` when it is not one.
pub(crate) fn integer(value: &[u8]) -> Option<i64> {
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// The integer a numeric operator reads from an operand.
///
/// libmodsecurity converts both the input and the operator argument with
/// `atoll` (`operators/gt.cc`, `lt.cc`, `ge.cc`, `le.cc`) or with `stoi`,
/// taking 0 if it throws (`operators/eq.cc`): leading whitespace is skipped,
/// a sign belongs to the number, and conversion stops at the first byte that
/// is not a digit. So an empty or non-numeric operand is 0 and `7abc` is 7,
/// and the comparison always takes place.
///
/// A value outside the 64-bit range saturates, as glibc's `atoll` does. (For
/// `@eq` this is wider than `stoi`, which is 32-bit and gives 0 beyond that.)
pub(crate) fn leading_integer(operand: &[u8]) -> i64 {
    // C's `isspace`: space, and `\t` `\n` `\v` `\f` `\r`.
    let mut rest = &operand[operand
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t'..=b'\r'))
        .count()..];
    let negative = rest.first() == Some(&b'-');
    if negative || rest.first() == Some(&b'+') {
        rest = &rest[1..];
    }
    // Accumulated on the negative side, which holds one more value.
    let mut value: i64 = 0;
    for digit in rest.iter().take_while(|b| b.is_ascii_digit()) {
        value = value
            .saturating_mul(10)
            .saturating_sub(i64::from(digit - b'0'));
    }
    if negative {
        value
    } else {
        value.checked_neg().unwrap_or(i64::MAX)
    }
}

/// A numeric comparison: `@eq`, `@gt`, `@lt`, `@ge`, `@le`, of the value and
/// the argument as [`leading_integer`] reads them. An argument with a macro is
/// expanded by the transaction, which builds the operator from the result.
macro_rules! numeric_operator {
    ($(#[$doc:meta])* $name:ident, $label:literal, $cmp:expr) => {
        $(#[$doc])*
        pub struct $name {
            target: i64,
        }

        impl $name {
            /// Create the operator from its SecLang argument.
            pub fn new(value: impl AsRef<[u8]>) -> Self {
                Self {
                    target: leading_integer(value.as_ref()),
                }
            }
        }

        impl Operator for $name {
            fn execute(&self, value: &[u8]) -> OperatorResult {
                let compare: fn(i64, i64) -> bool = $cmp;
                if compare(leading_integer(value), self.target) {
                    OperatorResult::matched(value)
                } else {
                    OperatorResult::no_match()
                }
            }

            fn name(&self) -> &'static str {
                $label
            }
        }
    };
}

numeric_operator!(
    /// Numeric equality operator (@eq).
    EqOperator,
    "eq",
    |n, t| n == t
);
numeric_operator!(
    /// Greater than operator (@gt).
    GtOperator,
    "gt",
    |n, t| n > t
);
numeric_operator!(
    /// Less than operator (@lt).
    LtOperator,
    "lt",
    |n, t| n < t
);
numeric_operator!(
    /// Greater than or equal operator (@ge).
    GeOperator,
    "ge",
    |n, t| n >= t
);
numeric_operator!(
    /// Less than or equal operator (@le).
    LeOperator,
    "le",
    |n, t| n <= t
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_contains() {
        let op = ContainsOperator::new("admin");
        assert!(op.execute(b"/admin/users").matched);
        assert!(!op.execute(b"/users").matched);
        assert!(
            ContainsOperator::new(b"\xac\xed")
                .execute(b"x\xac\xed\x00")
                .matched
        );
    }

    #[test]
    fn test_begins_with() {
        let op = BeginsWithOperator::new("/admin");
        assert!(op.execute(b"/admin/users").matched);
        assert!(!op.execute(b"/users/admin").matched);
    }

    #[test]
    fn test_ends_with() {
        let op = EndsWithOperator::new(".php");
        assert!(op.execute(b"index.php").matched);
        assert!(!op.execute(b"index.html").matched);
    }

    #[test]
    fn test_streq() {
        let op = StreqOperator::new("admin");
        assert!(op.execute(b"admin").matched);
        assert!(!op.execute(b"Admin").matched);
    }

    #[test]
    fn test_numeric_operators() {
        let eq = EqOperator::new("10");
        assert!(eq.execute(b"10").matched);
        assert!(!eq.execute(b"11").matched);

        let gt = GtOperator::new("10");
        assert!(gt.execute(b"11").matched);
        assert!(!gt.execute(b"10").matched);

        let lt = LtOperator::new("10");
        assert!(lt.execute(b"9").matched);
        assert!(!lt.execute(b"10").matched);

        // Bytes that are not UTF-8 are read as they are: a non-digit ends the
        // number, as `atoll` reads it.
        assert!(EqOperator::new("0").execute(b"\xff").matched);
        assert!(EqOperator::new("7").execute(b"7\xff").matched);
    }
}

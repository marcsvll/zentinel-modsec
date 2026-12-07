//! `%{...}` macros in operator arguments and `setvar` operands.
//!
//! What a macro may name is decided here and nowhere else: the transaction
//! expands with [`OperandMacro::parse`], and the ruleset asks [`unresolvable`]
//! at load time which macros that expansion will leave empty.

use once_cell::sync::Lazy;
use regex::Regex;

/// `%{...}`, the text inside the braces captured.
pub(super) static PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"%\{([^}]+)\}").expect("static macro regex is valid"));

/// A macro the engine can resolve against a transaction.
pub(super) enum OperandMacro<'a> {
    /// `%{MATCHED_VAR}`.
    MatchedVar,
    /// `%{MATCHED_VAR_NAME}`.
    MatchedVarName,
    /// `%{REMOTE_ADDR}`.
    RemoteAddr,
    /// `%{tx.<name>}`, or a bare `%{<name>}`, the `capture` slots `tx.0`..`tx.9`
    /// included.
    Tx(&'a str),
    /// `%{request_headers.<name>}` (CRS 943110: `!@endsWith
    /// %{request_headers.host}`).
    RequestHeader(&'a str),
    /// `%{args.<name>}`.
    Arg(&'a str),
}

impl<'a> OperandMacro<'a> {
    /// Classify the text between `%{` and `}`, or `None` if it names a
    /// collection the engine does not resolve. The collection and the name are
    /// separated by `.` or `:`.
    pub(super) fn parse(inner: &'a str) -> Option<Self> {
        if inner.eq_ignore_ascii_case("MATCHED_VAR") {
            return Some(Self::MatchedVar);
        }
        if inner.eq_ignore_ascii_case("MATCHED_VAR_NAME") {
            return Some(Self::MatchedVarName);
        }
        if inner.eq_ignore_ascii_case("REMOTE_ADDR") {
            return Some(Self::RemoteAddr);
        }
        let Some((collection, name)) = inner.split_once(['.', ':']) else {
            return Some(Self::Tx(inner));
        };
        if collection.eq_ignore_ascii_case("tx") {
            Some(Self::Tx(name))
        } else if collection.eq_ignore_ascii_case("request_headers") {
            Some(Self::RequestHeader(name))
        } else if collection.eq_ignore_ascii_case("args") {
            Some(Self::Arg(name))
        } else {
            None
        }
    }
}

/// The macros in `arg` that expansion replaces with an empty string whatever
/// the transaction holds, as written (`%{env.MAX_LEN}`).
pub(super) fn unresolvable(arg: &str) -> impl Iterator<Item = &str> {
    PATTERN.captures_iter(arg).filter_map(|caps| {
        let (written, [inner]) = caps.extract();
        OperandMacro::parse(inner).is_none().then_some(written)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_collections_expansion_resolves_are_resolvable() {
        let arg = "%{tx.a}%{TX:b}%{c}%{MATCHED_VAR}%{matched_var_name}%{REMOTE_ADDR}\
                   %{request_headers.host}%{ARGS:q}";
        assert_eq!(unresolvable(arg).count(), 0);
    }

    #[test]
    fn other_collections_are_not() {
        let arg = "%{env.MAX_LEN} %{tx.n} %{GEO:country_code} %{env.MAX_LEN}";
        assert_eq!(
            unresolvable(arg).collect::<Vec<_>>(),
            ["%{env.MAX_LEN}", "%{GEO:country_code}", "%{env.MAX_LEN}"]
        );
    }
}

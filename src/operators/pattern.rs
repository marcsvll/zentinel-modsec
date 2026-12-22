//! Pattern matching operators (@rx, @pm).
//!
//! Optimized with lazy regex compilation for fast rule parsing.

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use crate::line_regex::LineAnchors;
use crate::prefilter::Need;
use aho_corasick::AhoCorasick;
use once_cell::sync::OnceCell;

/// How a pattern is compiled.
///
/// ModSecurity hands patterns to PCRE without its UTF mode and with DOTALL: the
/// subject is a sequence of bytes, `\xHH` and `\x{HH}` are bytes, `.` and a
/// negated class take one byte, a line feed included, and `\w`, `\s`, `\b`
/// and `(?i)` are ASCII. The CRS is
/// written for that (942430 spells U+2019 as `\x{e2}\x80\x99`), so that is how
/// a pattern is read here. A pattern that only makes sense with Unicode
/// (`\p{L}`, a non-ASCII character in a class, an escape above `\x{FF}`) does
/// not parse that way and is compiled over characters instead.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Bytes,
    Characters,
}

/// Both modes run over bytes; in [`Mode::Characters`] the pattern's classes
/// and `.` are Unicode-aware and match UTF-8 sequences (bytes that are not
/// UTF-8 match no character).
type Compiled = regex::bytes::Regex;

/// The pattern as the `regex` crate needs it to mean bytes. With Unicode off,
/// `\xHH` is a byte there, but `\x{HH}` stays a code point (`\x{e2}` would
/// match the two bytes of U+00E2), while PCRE without UTF reads both as the
/// byte. Braced escapes up to `FF` are rewritten to the two-digit form; a
/// larger one is left alone and sends the pattern to [`Mode::Characters`].
fn as_bytes_pattern(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let escape = &rest[at..];
        let braced = escape.strip_prefix("\\x{").and_then(|tail| {
            let end = tail.find('}')?;
            let byte = u8::from_str_radix(&tail[..end], 16).ok()?;
            Some((byte, 4 + end))
        });
        match braced {
            Some((byte, len)) => {
                out.push_str(&format!("\\x{byte:02x}"));
                rest = &escape[len..];
            }
            None => {
                // Any other escape, its character included, so that the `x`
                // of `\\x{41}` (a literal backslash) is not read as one.
                let len = 1 + escape[1..].chars().next().map_or(0, char::len_utf8);
                out.push_str(&escape[..len]);
                rest = &escape[len..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `pattern` parsed as it is compiled: in `mode`, with DOTALL, and with
/// multi-line anchors when `lines` (a positive `@rx`), so that what the
/// prefilter and [`LineAnchors`] read from the parse holds for the programs.
fn parse(
    mode: Mode,
    lines: bool,
    pattern: &str,
) -> std::result::Result<regex_syntax::hir::Hir, String> {
    let mut parser = regex_syntax::ParserBuilder::new();
    parser.dot_matches_new_line(true).multi_line(lines);
    if mode == Mode::Bytes {
        parser.unicode(false).utf8(false);
    }
    parser.build().parse(pattern).map_err(|e| e.to_string())
}

/// Regex operator (@rx) with lazy compilation.
///
/// A positive `@rx` ([`RxOperator::new`]) has line anchors, as ModSecurity v3
/// compiles it (PCRE's MULTILINE): `^` and `$` also match at a line feed, but
/// `^` not after one that ends the value, as in PCRE; `\A` and `\z` anchor
/// the whole value. A negated one ([`RxOperator::whole_value`]) anchors to the
/// whole value, as in v2 and Coraza, so an allow-list never accepts a value
/// because one of its lines matches (ADR-0045 in neblina). A positive pattern
/// with a line anchor has a second program, built at the first value that
/// holds a line feed; a value without one matches the same with either. On a
/// value with a line feed the multi-line program says whether the pattern
/// matches, and the match and its groups are the whole-value program's when
/// it has one: a chain that reads a capture (CRS 920440's `\.([^.]+)$` feeds
/// `TX:1` to `@within`) sees the same group as on a value without line
/// anchors.
///
/// The pattern's *syntax* is validated when the rule is loaded, but the
/// automaton is only built on first use — CRS defines hundreds of regex rules
/// and most requests exercise few of them.
///
/// The distinction matters: an invalid pattern must be a load error. If it
/// were discovered at match time there would be nothing useful to do about it,
/// and the rule would silently never match — a dead rule that looks alive.
pub struct RxOperator {
    pattern_str: String,
    mode: Mode,
    /// What a value must hold for the pattern to match it (byte mode only).
    need: Option<Need>,
    /// Literals of which a matching value contains one (byte mode only).
    literals: Option<Vec<Vec<u8>>>,
    /// `None` once compilation has been attempted and failed, so a pattern
    /// that passes syntax validation but cannot be built (an oversized
    /// program, say) is reported once rather than retried per request.
    compiled: OnceCell<Option<Compiled>>,
    /// The pattern's line anchors, read from its parse; `None` for a pattern
    /// with none. A negated pattern has one only where its author wrote
    /// `(?m)`; PCRE's rule for a final line feed applies there too.
    anchors: Option<LineAnchors>,
    /// Whether a value with a line feed runs the multi-line program: a
    /// positive pattern with a line anchor.
    multi_line: bool,
    /// The multi-line program, as `compiled`.
    compiled_lines: OnceCell<Option<Compiled>>,
}

impl RxOperator {
    /// Create a new regex operator, validating the pattern's syntax.
    ///
    /// Parsing with `regex-syntax` catches every syntax error the full
    /// compiler would, without building the automaton, so loading stays fast
    /// while a malformed pattern fails loudly at load instead of turning into
    /// a rule that can never match.
    ///
    /// For a positive `@rx`: `^` and `$` also anchor at a line feed.
    #[inline]
    pub fn new(pattern: &str) -> Result<Self> {
        Self::with_lines(pattern, true)
    }

    /// A regex operator whose `^` and `$` anchor to the whole value, for a
    /// negated `@rx`.
    #[inline]
    pub fn whole_value(pattern: &str) -> Result<Self> {
        Self::with_lines(pattern, false)
    }

    fn with_lines(pattern: &str, lines: bool) -> Result<Self> {
        if pattern.is_empty() {
            return Err(Error::RegexCompile {
                pattern: pattern.to_string(),
                source: regex::Error::Syntax("empty pattern".to_string()),
            });
        }

        let as_bytes = as_bytes_pattern(pattern);
        let (mode, pattern, need, literals, hir) = match parse(Mode::Bytes, lines, &as_bytes) {
            Ok(hir) => (
                Mode::Bytes,
                as_bytes.as_str(),
                Need::of_regex(&hir),
                crate::prefilter::regex_literals(&hir),
                hir,
            ),
            Err(_) => match parse(Mode::Characters, lines, pattern) {
                Ok(hir) => (Mode::Characters, pattern, None, None, hir),
                Err(error) => {
                    return Err(Error::RegexCompile {
                        pattern: pattern.to_string(),
                        source: regex::Error::Syntax(error),
                    })
                }
            },
        };

        let anchors = Some(LineAnchors::of(&hir)).filter(|a| a.anchors_lines);
        Ok(Self {
            pattern_str: pattern.to_string(),
            mode,
            need,
            literals,
            compiled: OnceCell::new(),
            multi_line: lines && anchors.is_some(),
            anchors,
            compiled_lines: OnceCell::new(),
        })
    }

    /// Get or compile the regex pattern.
    ///
    /// Returns `None` if compilation failed. Syntax was already validated in
    /// [`RxOperator::new`], so reaching this is rare — a program too large to
    /// build, for instance. It is reported once, because a rule that cannot
    /// match must not do so silently.
    #[inline]
    fn get_regex(&self, multi_line: bool) -> Option<&Compiled> {
        let cell = if multi_line {
            &self.compiled_lines
        } else {
            &self.compiled
        };
        cell.get_or_init(|| {
            let compiled = regex::bytes::RegexBuilder::new(&self.pattern_str)
                .unicode(self.mode == Mode::Characters)
                .dot_matches_new_line(true)
                .multi_line(multi_line)
                .build();
            match compiled {
                Ok(regex) => Some(regex),
                Err(e) if multi_line => {
                    tracing::error!(
                        pattern = %self.pattern_str,
                        error = %e,
                        "multi-line program could not be compiled; values with a line feed use the whole-value program"
                    );
                    None
                }
                Err(e) => {
                    tracing::error!(
                        pattern = %self.pattern_str,
                        error = %e,
                        "regex could not be compiled at first use; this rule can never match"
                    );
                    None
                }
            }
        })
        .as_ref()
    }
}

impl Operator for RxOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        let Some(whole) = self.get_regex(false) else {
            return OperatorResult::no_match();
        };
        // PCRE's final line feed matters only for a pattern with a line
        // anchor, on a value with a line feed
        let anchors = self
            .anchors
            .filter(|_| memchr::memchr(b'\n', value).is_some());

        // Nearly every value matches nothing. Asking for the groups reserves
        // room for all of them before searching -- several hundred bytes for
        // the larger CRS patterns, on every value of every rule -- so ask
        // first whether there is a match at all, which reserves nothing.
        let captures = match anchors {
            None => {
                if !whole.is_match(value) {
                    return OperatorResult::no_match();
                }
                whole.captures(value)
            }
            Some(anchors) => {
                // A multi-line program that cannot be built falls back to the
                // whole-value one, which matches a subset
                let lines = if self.multi_line {
                    self.get_regex(true).unwrap_or(whole)
                } else {
                    whole
                };
                if !lines.is_match(value) {
                    return OperatorResult::no_match();
                }
                // The whole-value match when there is one, then the
                // multi-line one; either unless it is the empty match after a
                // final line feed that PCRE's `^` does not give (then that
                // program has no other)
                let pcre = |regex: &Compiled| {
                    regex
                        .captures(value)
                        .filter(|c| c.get(0).is_some_and(|m| anchors.is_pcre(value, m.start())))
                };
                pcre(whole).or_else(|| pcre(lines))
            }
        };
        let Some(captures) = captures else {
            return OperatorResult::no_match();
        };
        OperatorResult {
            matched: true,
            matched_value: captures.get(0).map(|m| m.as_bytes().to_vec()),
            // A group that did not take part keeps its slot, empty, so TX:2 is
            // always the second group.
            captures: captures
                .iter()
                .skip(1)
                .map(|c| c.map(|m| m.as_bytes().to_vec()).unwrap_or_default())
                .collect(),
        }
    }

    fn name(&self) -> &'static str {
        "rx"
    }

    fn need(&self) -> Option<Need> {
        self.need
    }

    fn literals(&self) -> Option<Vec<Vec<u8>>> {
        self.literals.clone()
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

/// Phrase match operator (@pm).
pub struct PmOperator {
    automaton: AhoCorasick,
    patterns: Vec<String>,
}

impl PmOperator {
    /// Create a new phrase match operator from space-separated patterns.
    pub fn new(patterns_str: &str) -> Result<Self> {
        let patterns: Vec<String> = patterns_str
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();

        if patterns.is_empty() {
            return Err(Error::PatternSet {
                message: "empty pattern list".to_string(),
            });
        }

        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .map_err(|e| Error::PatternSet {
                message: e.to_string(),
            })?;

        Ok(Self {
            automaton,
            patterns,
        })
    }

    /// Create a phrase match operator from a file.
    pub fn from_file(path: &str) -> Result<Self> {
        // Try the path as-is first, then common CRS locations
        let possible_paths = [
            path.to_string(),
            format!("test-rules/crs/rules/{}", path),
            format!("rules/{}", path),
        ];

        let mut content = None;
        let mut last_error = None;

        for p in &possible_paths {
            match std::fs::read_to_string(p) {
                Ok(c) => {
                    content = Some(c);
                    break;
                }
                Err(e) => {
                    last_error = Some(e);
                }
            }
        }

        let content = content.ok_or_else(|| Error::RuleFileLoad {
            path: path.into(),
            source: last_error.unwrap(),
        })?;

        let patterns: Vec<String> = content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|s| s.to_string())
            .collect();

        if patterns.is_empty() {
            return Err(Error::PatternSet {
                message: "empty pattern file".to_string(),
            });
        }

        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .map_err(|e| Error::PatternSet {
                message: e.to_string(),
            })?;

        Ok(Self {
            automaton,
            patterns,
        })
    }
}

impl Operator for PmOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        if let Some(mat) = self.automaton.find(value) {
            let matched = &self.patterns[mat.pattern().as_usize()];
            OperatorResult::matched(matched.as_bytes())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "pm"
    }

    fn need(&self) -> Option<Need> {
        Need::of_any_literal(self.patterns.iter().map(String::as_bytes), true)
    }

    /// The phrases themselves: a value matches exactly when it contains one.
    fn literals(&self) -> Option<Vec<Vec<u8>>> {
        Some(
            self.patterns
                .iter()
                .map(|p| p.as_bytes().to_ascii_lowercase())
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rx_simple() {
        let op = RxOperator::new("^admin").unwrap();
        assert!(op.execute(b"admin").matched);
        assert!(!op.execute(b"user").matched);
    }

    #[test]
    fn test_rx_captures() {
        let op = RxOperator::new(r"user=(\w+)").unwrap();
        let result = op.execute(b"user=john");
        assert!(result.matched);
        assert_eq!(result.captures, vec![b"john".to_vec()]);
    }

    #[test]
    fn test_pm_simple() {
        let op = PmOperator::new("admin root user").unwrap();
        assert!(op.execute(b"the admin user").matched);
        assert!(!op.execute(b"guest").matched);
    }

    #[test]
    fn test_pm_case_insensitive() {
        let op = PmOperator::new("ADMIN").unwrap();
        assert!(op.execute(b"admin").matched);
        assert!(op.execute(b"Admin").matched);
    }
}

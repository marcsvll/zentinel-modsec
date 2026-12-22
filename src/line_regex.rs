//! Line anchors as ModSecurity v3's PCRE reads them, for a positive `@rx`.
//!
//! v3 compiles `@rx` with `PCRE2_MULTILINE` (`src/operators/rx.cc`,
//! `src/utils/regex.cc`): `^` and `$` also match at a line feed. neblina keeps
//! that for a positive `@rx` only; a negated one and a key regex anchor to the
//! whole value, as v2 and Coraza do (ADR-0045 in neblina). The `regex` crate's
//! multi-line `^` differs from PCRE's in one place, read here from the
//! pattern's parse.
//!
//! Ported from zentinel-modsec upstream (`src/line_regex.rs`, 6943677 and
//! 22ae617, Philipp Hossner and Raffael Schneider, Apache-2.0); the second
//! program is built at the first value with a line feed instead of at load.

use regex_syntax::hir::{Hir, HirKind, Look};

/// What a pattern's line anchors need, read from its parse in multi-line
/// mode.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LineAnchors {
    /// Whether the pattern has a `^` or `$` that multi-line mode made a line
    /// anchor. Without one, the pattern matches the same in either mode.
    pub(crate) anchors_lines: bool,
    final_caret: FinalCaret,
}

/// Whether a match can end at a `^`, which PCRE and the `regex` crate place
/// differently at the end of a haystack.
///
/// PCRE's multi-line `^` matches after a newline, except a newline that ends
/// the subject (pcre2test: `/^$/m` finds no match in `a\n`); the `regex`
/// crate's matches there too. A match can only use a `^` at the end of the
/// haystack if nothing after the `^` has to consume a byte.
#[derive(Clone, Copy, Debug)]
enum FinalCaret {
    /// Every `^` is followed by something that consumes: no match differs.
    Never,
    /// A `^` can end a match. An empty match at the end of a haystack ending
    /// in a line feed is PCRE's only when `matches_empty`: when the pattern
    /// matches empty there with `^` failing.
    Possible { matches_empty: bool },
}

impl LineAnchors {
    /// The line anchors of `hir`, parsed with `multi_line(true)`.
    pub(crate) fn of(hir: &Hir) -> Self {
        Self {
            anchors_lines: hir.properties().look_set().contains_anchor_line(),
            final_caret: if caret_can_end_a_match(hir, true) {
                FinalCaret::Possible {
                    matches_empty: matches_empty_after_final_newline(hir),
                }
            } else {
                FinalCaret::Never
            },
        }
    }

    /// Whether a match the multi-line program finds starting at `start` in
    /// `haystack` is PCRE's.
    ///
    /// They differ only on a match through a `^` at the end of a haystack
    /// ending in a line feed. Where every such `^` comes first in the pattern
    /// (`^...$`, `(?:^|;)\s*$`), that match is empty and starts at the end: no
    /// match starts earlier, even with that `^`, so PCRE's is the empty one
    /// there, if the pattern matches empty there without `^`, or none. Any
    /// other match uses no such `^` and is PCRE's too, with the same groups. A
    /// pattern where that `^` follows a consumed byte (`\n^`, `.*^$`) can still
    /// match where PCRE does not.
    #[inline]
    pub(crate) fn is_pcre(self, haystack: &[u8], start: usize) -> bool {
        !(matches!(
            self.final_caret,
            FinalCaret::Possible {
                matches_empty: false
            }
        ) && start == haystack.len()
            && haystack.last() == Some(&b'\n'))
    }
}

/// Whether `hir` has a `^` after which the rest of the pattern can match
/// empty, `rest_can_be_empty` saying whether what follows `hir` can. It errs
/// towards `true`: then a match is only checked that needs no check.
fn caret_can_end_a_match(hir: &Hir, rest_can_be_empty: bool) -> bool {
    match hir.kind() {
        HirKind::Look(Look::StartLF) => rest_can_be_empty,
        HirKind::Repetition(repetition) => {
            caret_can_end_a_match(&repetition.sub, rest_can_be_empty)
        }
        HirKind::Capture(capture) => caret_can_end_a_match(&capture.sub, rest_can_be_empty),
        HirKind::Alternation(alternatives) => alternatives
            .iter()
            .any(|alternative| caret_can_end_a_match(alternative, rest_can_be_empty)),
        HirKind::Concat(parts) => parts.iter().enumerate().any(|(i, part)| {
            caret_can_end_a_match(
                part,
                rest_can_be_empty
                    && parts
                        .iter()
                        .skip(i)
                        .skip(1)
                        .all(|rest| rest.properties().minimum_len() == Some(0)),
            )
        }),
        _ => false,
    }
}

/// Whether `hir` matches empty at the end of a haystack that ends in a line
/// feed, as PCRE matches there: the previous byte is a newline, none follows,
/// and `^` fails.
fn matches_empty_after_final_newline(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Empty => true,
        HirKind::Literal(_) | HirKind::Class(_) => false,
        HirKind::Look(look) => match look {
            // `$`, `\z`, and a word boundary's half that only needs a
            // non-word byte (the newline before, or nothing after)
            Look::End
            | Look::EndLF
            | Look::EndCRLF
            | Look::WordAsciiNegate
            | Look::WordUnicodeNegate
            | Look::WordStartHalfAscii
            | Look::WordEndHalfAscii
            | Look::WordStartHalfUnicode
            | Look::WordEndHalfUnicode => true,
            // `\A` past the start, `^` after the final newline, and a word
            // boundary between two non-word positions
            Look::Start
            | Look::StartLF
            | Look::StartCRLF
            | Look::WordAscii
            | Look::WordUnicode
            | Look::WordStartAscii
            | Look::WordEndAscii
            | Look::WordStartUnicode
            | Look::WordEndUnicode => false,
        },
        HirKind::Repetition(repetition) => {
            repetition.min == 0 || matches_empty_after_final_newline(&repetition.sub)
        }
        HirKind::Capture(capture) => matches_empty_after_final_newline(&capture.sub),
        HirKind::Concat(parts) => parts.iter().all(matches_empty_after_final_newline),
        HirKind::Alternation(alternatives) => {
            alternatives.iter().any(matches_empty_after_final_newline)
        }
    }
}

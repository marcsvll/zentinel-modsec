//! `@containsWord` finds its argument only where no ASCII letter adjoins it,
//! as ModSecurity v3 does (operators/contains_word.cc). The fork compiled it as
//! `@contains`, so `report` was found in `reports`.
//!
//! The cases are upstream's (zentinel-modsec e99810e), on bytes, with a byte
//! that is not UTF-8 added; the expanded word comes from `%{args.word}`, a
//! collection the fork's macro expansion resolves.

use zentinel_modsec::operators::{ContainsWordOperator, Operator};
use zentinel_modsec::ModSecurity;

#[test]
fn a_word_matches_only_without_adjacent_ascii_letters() {
    for (word, input, matches) in [
        ("", "".as_bytes(), true),
        ("", b"report", true),
        ("report", b"", false),
        ("report", b"report", true),
        ("report", b"reports", false),
        ("report", b"xreport", false),
        ("report", b"xreporty", false),
        ("report", b"reports/report", true),
        ("report", b"Report", false),
        ("report", b"2report_3", true),
        ("report", b"(report)", true),
        ("report", b"\0report\x01", true),
        ("report", "\u{e9}report\u{e9}".as_bytes(), true),
        ("report", b"\xffreport\xff", true),
        ("--", b"x---", true), // A later, overlapping occurrence is eligible.
    ] {
        let result = ContainsWordOperator::new(word).execute(input);
        assert_eq!(result.matched, matches, "{word:?} in {input:?}");
        assert_eq!(
            result.matched_value.as_deref(),
            matches.then_some(word.as_bytes()),
            "{word:?} in {input:?}"
        );
    }
}

fn matched_rules(rules: &str, uri: &str) -> Vec<String> {
    let engine = ModSecurity::from_string(rules).unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn rules_with_literal_negated_and_expanded_words() {
    let rules = r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.word=%{args.word}"
SecRule ARGS_GET:q "@containsWord label" "id:2,phase:2,pass"
SecRule ARGS_GET:q "!@containsWord label" "id:3,phase:2,pass"
SecRule ARGS_GET:q "@containsWord %{tx.word}" "id:4,phase:2,pass""#;
    assert_eq!(matched_rules(rules, "/?q=label_2&word=lab"), ["1", "2"]);
    assert_eq!(matched_rules(rules, "/?q=relabeled&word=lab"), ["1", "3"]);
    assert_eq!(matched_rules(rules, "/?q=lab.el&word=lab"), ["1", "3", "4"]);
}

/// The prefilter skips a value without the word; one with it still needs the
/// boundary check.
#[test]
fn the_prefilter_keeps_the_boundary_check() {
    let rules = r#"SecRule ARGS "@containsWord label" "id:1,phase:2,pass""#;
    assert_eq!(matched_rules(rules, "/?a=x&b=labels"), [] as [&str; 0]);
    assert_eq!(matched_rules(rules, "/?a=x&b=a+label"), ["1"]);
}

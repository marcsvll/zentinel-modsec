//! `^` and `$` in a positive `@rx` also match at a line feed, as ModSecurity
//! v3 compiles it (PCRE's MULTILINE); in a negated `@rx` and in a key regex
//! they anchor to the whole value, as v2 and Coraza do (ADR-0045 in neblina).
//! Without the first, CRS 931100 let a remote file inclusion URL through on
//! the second line of a value; with multi-line anchors everywhere, as v3 has
//! them, an allow-list accepts a value one of whose lines matches, and an
//! exclusion by key regex takes `x%0Asafe_a` for `safe_a`.

use zentinel_modsec::operators::{Operator, RxOperator};
use zentinel_modsec::ModSecurity;

fn positive(pattern: &str, value: &[u8]) -> bool {
    RxOperator::new(pattern)
        .expect("the pattern compiles")
        .execute(value)
        .matched
}

fn whole(pattern: &str, value: &[u8]) -> bool {
    RxOperator::whole_value(pattern)
        .expect("the pattern compiles")
        .execute(value)
        .matched
}

#[test]
fn a_positive_rx_anchors_at_each_line() {
    assert!(positive("^foo$", b"foo"));
    assert!(positive("^foo$", b"bar\nfoo\nbaz"));
    assert!(!positive("^foo$", b"barfoo"));
    // A carriage return ends no line, as in PCRE's default build
    assert!(!positive("^foo$", b"bar\rfoo"));
    // `\A` and `\z` still anchor the whole value
    assert!(!positive(r"\Afoo\z", b"bar\nfoo"));
    // `(?-m)` turns the line anchors off
    assert!(!positive("(?-m)^foo$", b"bar\nfoo"));
    // Over characters too (`\p{L}` sends the pattern there)
    assert!(positive(r"^\p{L}+$", "x\nüber".as_bytes()));
}

#[test]
fn the_rfi_url_of_931100_is_found_on_a_later_line() {
    // CRS 4.30's 931100, as it is written
    let rule = r"^(?i:file|ftps?|https?)://(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})";
    assert!(positive(rule, b"http://1.2.3.4/x"));
    assert!(positive(rule, b"x\nhttp://1.2.3.4/x"));
    assert!(!positive(rule, b"x http://1.2.3.4/x"));
}

/// Each case checked with pcre2test 10.49, `/.../ms` (zentinel-modsec
/// upstream, src/line_regex.rs).
#[test]
fn a_caret_does_not_match_after_a_final_newline() {
    for (pattern, value, pcre) in [
        ("^[a-z0-9]*$", &b"1 or 1=1\n"[..], false),
        ("^[a-z0-9]*$", b"abc\n", true),
        ("^$", b"a\n", false),
        ("^$", b"a\n\nb", true),
        ("^$", b"\n", true),
        (r"(?:^|;)\s*$", b"a\n", false),
        (r"(?:^|;)\s*$", b"a;\n", true),
        ("(x|^)$", b"ab\n", false),
        ("(\n|^)$", b"ab\n", true),
        (r"^$|\z", b"ab\n", true),
        ("(^)|($)", b"ab\n", true),
        (r"^\b|^\B", b"ab\n", true),
    ] {
        assert_eq!(positive(pattern, value), pcre, "/{pattern}/ on {value:?}");
    }
}

#[test]
fn a_negated_rx_anchors_to_the_whole_value() {
    assert!(whole(r"^\d+$", b"123"));
    assert!(!whole(r"^\d+$", b"1\n<script>"));
    // `$` only at the very end, as PCRE's DOLLAR_ENDONLY
    assert!(!whole(r"^\d+$", b"1\n"));
    // DOTALL all the same
    assert!(whole("^a.b$", b"a\nb"));
}

/// Whether a request with this form body is denied.
fn denied(rules: &str, uri: &str, body: &[u8]) -> bool {
    let m = ModSecurity::from_string(&format!("SecRuleEngine On\n{rules}")).expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri(uri, "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

#[test]
fn a_negated_rule_does_not_accept_a_value_one_of_whose_lines_matches() {
    let rule = r#"SecRule ARGS:n "!@rx ^\d+$" "id:1,phase:2,deny,t:none""#;
    assert!(!denied(rule, "/", b"n=12"));
    assert!(denied(rule, "/", b"n=1%0A%3Cscript%3E"));
    assert!(denied(rule, "/", b"n=x%0A1"));
}

#[test]
fn a_key_regex_anchors_to_the_whole_key() {
    let rules = r#"SecRule ARGS|!ARGS:/^safe_/ "@rx evil" "id:1,phase:2,deny,t:none"
SecRule ARGS_NAMES|!ARGS_NAMES:/^safe_/ "@rx evil" "id:2,phase:2,deny,t:none""#;
    assert!(!denied(rules, "/", b"safe_a=evil"));
    assert!(denied(rules, "/", b"other=evil"));
    // The keys are `x\nsafe_a` and `evil\nsafe_a` once decoded
    assert!(denied(rules, "/", b"x%0Asafe_a=evil"));
    assert!(denied(rules, "/", b"evil%0Asafe_a=1"));
}

#[test]
fn a_path_scope_written_with_whole_value_anchors_does_not_grow() {
    // How neblina's policy compiler scopes an exclusion to a path
    let rules = r#"SecRule REQUEST_FILENAME "@rx (?-m)^/api/v1(?:/|$)" "id:10,phase:1,nolog,pass,ctl:ruleRemoveById=20"
SecRule ARGS "@rx evil" "id:20,phase:2,deny,t:none""#;
    assert!(!denied(rules, "/api/v1/x", b"q=evil"));
    assert!(denied(rules, "/admin", b"q=evil"));
    assert!(denied(rules, "/admin%0A/api/v1", b"q=evil"));
}

#[test]
fn a_negated_rx_whose_author_wrote_line_anchors_keeps_pcre_final_line_feed() {
    // `(?m)` is the author's: the empty last line PCRE does not give is not a match
    assert!(!whole(r"(?m)^\d*$", b"<x>\n"));
    assert!(whole(r"(?m)^\d*$", b"<x>\n1"));
}

/// The groups of a match.
fn groups(pattern: &str, value: &[u8]) -> Vec<Vec<u8>> {
    RxOperator::new(pattern)
        .expect("the pattern compiles")
        .execute(value)
        .captures
}

#[test]
fn a_capture_is_the_whole_value_match_when_there_is_one() {
    // CRS 920440's pattern: the extension is the end of the whole value, so a
    // line feed does not hand the chain another one
    let ext = r"\.([^.]+)$";
    assert_eq!(groups(ext, b"x.php\n.bak"), [b"bak".to_vec()]);
    assert_eq!(groups(ext, b"x.bak\n.php"), [b"php".to_vec()]);
    // Where only a line matches, the multi-line match and its groups
    assert_eq!(groups(r"^(foo)$", b"x\nfoo\ny"), [b"foo".to_vec()]);
}

#[test]
fn a_chain_reads_the_capture_of_the_whole_value() {
    // 920440's shape: the extension a rule captures, checked by its chain
    let rules = r#"SecRule ARGS:f "@rx \.([^.]+)$" "id:1,phase:2,deny,capture,t:none,chain"
    SecRule TX:1 "@streq bak" "t:none""#;
    assert!(denied(rules, "/", b"f=x.bak"));
    assert!(denied(rules, "/", b"f=x.php%0A.bak"));
    assert!(!denied(rules, "/", b"f=x.bak%0A.php"));
}

//! `.` takes a line feed: ModSecurity compiles `@rx` and a key regex
//! (`ARGS:/.../`, `!ARGS:/.../`) with PCRE's DOTALL, v2 and v3 alike. Without
//! it a line feed inside a value hid it from every `.` of a pattern: CRS
//! 933170 let through a PHP object whose serialized string held one.

use zentinel_modsec::operators::{Operator, RxOperator};
use zentinel_modsec::ModSecurity;

fn rx(pattern: &str, value: &[u8]) -> bool {
    RxOperator::new(pattern)
        .expect("the pattern compiles")
        .execute(value)
        .matched
}

#[test]
fn a_dot_matches_a_line_feed() {
    assert!(rx("a.b", b"a\nb"));
    assert!(rx("^a.*b$", b"a\n\nb"));
    // Over characters too (`\p{L}` sends the pattern there)
    assert!(rx(r"\p{L}.\p{L}", "é\nü".as_bytes()));
    // A negated class already took one
    assert!(rx("a[^x]b", b"a\nb"));
}

#[test]
fn the_php_object_of_933170_is_found_with_a_line_feed_in_a_string() {
    // CRS 4.30's 933170, as it is written
    let rule = r#"[oOcC]:\d+:".+?":\d+:\{.*}"#;
    assert!(rx(rule, br#"O:8:"stdClass":1:{s:1:"a";s:1:"b";}"#));
    assert!(rx(rule, b"O:8:\"stdClass\":1:{s:1:\"a\";s:1:\"\n\";}"));
}

/// Whether a rule on `target` fires for a form body holding `body`.
fn fires(target: &str, body: &[u8]) -> bool {
    let rules =
        format!("SecRuleEngine On\nSecRule {target} \"@rx x\" \"id:1,phase:2,deny,t:none\"");
    let m = ModSecurity::from_string(&rules).expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri("/post", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

#[test]
fn a_key_regex_takes_a_line_feed_in_its_dots() {
    // The key is `a\nb` once the body is decoded
    assert!(fires("ARGS:/^a.b$/", b"a%0Ab=x"));
    assert!(!fires("ARGS|!ARGS:/^a.b$/", b"a%0Ab=x"));
    assert!(fires("ARGS|!ARGS:/^a.b$/", b"a%0Ac=x"));
}

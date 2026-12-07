//! Loading either keeps every directive or fails: nothing in the text can make
//! the parser drop the rest of a file while the rules load. Found by the
//! security review of 0.18.0 after the lexer stopped dropping directives at a
//! Unicode line terminator (6390400).

mod log_capture;

use zentinel_modsec::ModSecurity;

fn loaded_ids(rules: &str) -> Vec<String> {
    let msc = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = msc.new_transaction();
    tx.process_uri("/?q=attack", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

/// A directive whose argument is the rest of its line ends at a Unicode line
/// terminator too, as every other directive does.
#[test]
fn a_one_argument_directive_ends_at_a_unicode_line_terminator() {
    for directive in ["SecRuleRemoveByTag foo", "SecRuleRemoveByMsg foo"] {
        for terminator in ['\u{85}', '\u{2028}', '\u{2029}'] {
            let rules = format!(
                "{directive}{terminator}SecRule ARGS \"@contains attack\" \"id:1,phase:2,pass\""
            );
            let (ids, _) = log_capture::capture_log(|| loaded_ids(&rules));
            assert_eq!(
                ids,
                ["1"],
                "{directive} then U+{:04X}",
                u32::from(terminator)
            );
        }
    }
}

/// A quote that is never closed would make the rest of the file one argument.
/// ModSecurity v3 refuses the file; so does loading here, whatever directive
/// opened the quote, including those skipped with a warning.
#[test]
fn a_quote_never_closed_is_a_load_error() {
    let rule = "SecRule ARGS \"@contains attack\" \"id:1,phase:2,deny\"";
    for opening in [
        "SecRuleUpdateActionById 1 \"",
        "SecRuleUpdateTargetByTag foo \"!ARGS:b",
        "SecRuleUpdateTargetByMsg foo '!ARGS:b",
        "SecNoSuchDirective \"x",
    ] {
        let rules = format!("{opening}\n{rule}");
        let error = ModSecurity::from_string(&rules).err();
        assert!(
            error.is_some_and(|e| e.to_string().contains("never closed")),
            "{opening}"
        );
    }
    // A rule's own action list fails sooner, on the next line read as actions.
    let rules = format!("SecRule ARGS \"@contains a\" \"id:2,phase:2,pass\n{rule}");
    assert!(ModSecurity::from_string(&rules).is_err());
}

#[test]
fn a_closed_quote_still_loads() {
    let rules = "SecRuleUpdateActionById 1 \"pass\"\n\
                 SecRule ARGS \"@contains attack\" \"id:1,phase:2,deny\"";
    assert_eq!(loaded_ids(rules), ["1"]);
}

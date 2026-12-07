//! `ctl:ruleRemoveByTag=TAG` skips, for the rest of the transaction, every rule
//! carrying the tag, as ModSecurity v3 does (`RuleWithActions::containsTag`,
//! an exact comparison). The CRS uses it in 901450 (sampling mode) and
//! 905100/905110; the fork reported it as not implemented and ran every rule.
//!
//! The cases are upstream's (zentinel-modsec 7b3a99c, `tests/ctl_by_tag.rs`),
//! with a tagged SecAction and the load warning added.

mod log_capture;

use zentinel_modsec::ModSecurity;

fn engine(rules: &str) -> ModSecurity {
    ModSecurity::from_string(rules).expect("rules should load")
}

/// Which rule IDs matched for one GET request.
fn matched_rules(rules: &str, uri: &str) -> Vec<String> {
    let msc = engine(rules);
    let mut tx = msc.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

fn blocked(rules: &str, uri: &str) -> bool {
    let msc = engine(rules);
    let mut tx = msc.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

#[test]
fn remove_by_tag_skips_every_rule_carrying_the_tag() {
    // The shape of CRS 901450 / 905100: one tag disables the whole CRS.
    let rules = r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=OWASP_CRS"
SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,tag:'application-multi',tag:'OWASP_CRS'"
SecRule REQUEST_URI "@contains /" "id:3,phase:2,deny,tag:'OWASP_CRS'"
SecRule REQUEST_URI "@contains /" "id:4,phase:1,pass,tag:'local'"
"#;
    let matched = matched_rules(rules, "/");
    assert!(!matched.contains(&"2".to_string()), "{matched:?}");
    assert!(!matched.contains(&"3".to_string()), "{matched:?}");
    assert!(
        matched.contains(&"4".to_string()),
        "untagged rule must still run: {matched:?}"
    );
    assert!(!blocked(rules, "/"));
}

#[test]
fn remove_by_tag_is_exact_and_case_sensitive() {
    let rules = r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=OWASP_CRS"
SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,tag:'OWASP_CRS/attack-xss'"
SecRule REQUEST_URI "@contains /" "id:3,phase:1,pass,tag:'owasp_crs'"
"#;
    let matched = matched_rules(rules, "/");
    assert!(matched.contains(&"2".to_string()), "{matched:?}");
    assert!(matched.contains(&"3".to_string()), "{matched:?}");
}

#[test]
fn remove_by_tag_only_affects_rules_evaluated_after_it() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,tag:'OWASP_CRS'"
SecAction "id:2,phase:1,pass,nolog,ctl:ruleRemoveByTag=OWASP_CRS"
SecRule REQUEST_URI "@contains /" "id:3,phase:1,pass,tag:'OWASP_CRS'"
"#;
    let matched = matched_rules(rules, "/");
    assert!(matched.contains(&"1".to_string()), "{matched:?}");
    assert!(!matched.contains(&"3".to_string()), "{matched:?}");
}

#[test]
fn remove_by_tag_skips_a_whole_chain() {
    let rules = r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=OWASP_CRS"
SecRule REQUEST_URI "@contains /" "id:2,phase:1,deny,chain,tag:'OWASP_CRS'"
    SecRule REQUEST_METHOD "@streq GET" ""
"#;
    assert!(!blocked(rules, "/"));
}

/// A chain is removed by its starter's tags. Its link, which inherits the
/// tags of phase 2's SecDefaultAction when the starter is in phase 1, is not
/// removed alone: that ended the chain at the starter and made the next rule
/// its last link (security review of 0.18.0).
#[test]
fn remove_by_tag_does_not_remove_a_link_alone() {
    let rules = r#"
SecRuleEngine On
SecDefaultAction "phase:2,log,pass,tag:'phase2'"
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=phase2"
SecRule ARGS:a "@streq x" "id:10,phase:1,deny,chain"
    SecRule ARGS:b "@streq y" ""
SecRule ARGS:c "@streq z" "id:11,phase:1,pass,nolog"
"#;
    assert!(blocked(rules, "/?a=x&b=y"), "the chain still fires");
    assert!(!blocked(rules, "/?a=x&c=z"), "rule 11 is not its last link");
}

/// A SecAction carries its tags too: v3 compares them as a rule's.
#[test]
fn remove_by_tag_skips_a_tagged_secaction() {
    let rules = r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=OWASP_CRS"
SecAction "id:2,phase:1,deny,tag:'OWASP_CRS'"
"#;
    assert!(!blocked(rules, "/"));
    assert!(!matched_rules(rules, "/").contains(&"2".to_string()));
}

#[test]
fn remove_by_tag_is_per_transaction() {
    // The removal must not leak into the next transaction on the same engine.
    let msc = engine(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains skip" "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=OWASP_CRS"
SecRule REQUEST_URI "@contains /" "id:2,phase:1,deny,tag:'OWASP_CRS'"
"#,
    );
    let run = |uri: &str| {
        let mut tx = msc.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.has_intervention()
    };
    assert!(!run("/skip"));
    assert!(run("/other"));
}

/// The directive used to be reported, when the rules loaded, as a `ctl:` this
/// engine does not implement; an empty tag still is.
#[test]
fn loading_no_longer_reports_it_unimplemented() {
    let (loaded, log) = log_capture::capture_log(|| {
        ModSecurity::from_string(
            "SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=OWASP_CRS\"",
        )
    });
    loaded.unwrap();
    assert!(!log.contains("ruleRemoveByTag"), "{log}");

    let (loaded, log) = log_capture::capture_log(|| {
        ModSecurity::from_string("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=\"")
    });
    loaded.unwrap();
    assert!(log.contains("ruleRemoveByTag"), "{log}");
}

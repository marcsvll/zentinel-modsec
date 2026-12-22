//! A `@validateByteRange` entry is read as ModSecurity v3 reads it
//! (`ValidateByteRange::getRange`, src/operators/validate_byte_range.cc). An
//! entry v3 rejects is reported when the rules load and skipped, so a
//! configuration that loaded before still loads; it used to be skipped
//! without a word, so the rule checked other bytes than its author wrote.
//! Cases from zentinel-modsec upstream (c480fe6).

mod log_capture;

use zentinel_modsec::operators::{Operator, ValidateByteRangeOperator};
use zentinel_modsec::ModSecurity;

fn load_log(rules: &str) -> (ModSecurity, String) {
    let (loaded, log) = log_capture::capture_log(|| ModSecurity::from_string(rules));
    (
        loaded.expect("rules with a malformed entry still load"),
        log,
    )
}

/// The IDs of the rules that matched a GET of `uri`.
fn matched(modsec: &ModSecurity, uri: &str) -> Vec<String> {
    let mut tx = modsec.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn each_malformed_entry_is_reported_with_the_rule_id_and_skipped() {
    let (modsec, log) = load_log(
        "SecRuleEngine DetectionOnly\n\
         SecRule ARGS \"@validateByteRange 97-122,256,1-,x,5-2,,-3\" \"id:7,phase:2,pass,t:none\"\n",
    );
    for (entry, reason) in [
        ("256", "Invalid byte value: 256"),
        ("1-", "Not able to convert '' into a number"),
        ("x", "Not able to convert 'x' into a number"),
        ("5-2", "Invalid range: 5-2"),
    ] {
        assert!(
            log.lines().any(|line| line.contains("rule_id=7")
                && line.contains(&format!("entry={entry} "))
                && line.contains(reason)),
            "{entry}: {log}"
        );
    }
    assert_eq!(log.matches("@validateByteRange entry").count(), 6, "{log}");
    // The rule checks the entries that are valid, as before
    assert!(matched(&modsec, "/?a=abc").is_empty());
    assert_eq!(matched(&modsec, "/?a=a%02c"), ["7"]);
}

#[test]
fn a_well_formed_argument_loads_and_checks_its_bytes() {
    let (modsec, log) = load_log(
        "SecRuleEngine DetectionOnly\n\
         SecRule ARGS \"@validateByteRange 9,10,13,32-126\" \"id:8,phase:2,pass,t:none\"\n",
    );
    assert!(!log.contains("@validateByteRange"), "{log}");
    assert!(matched(&modsec, "/?a=abc").is_empty());
    assert_eq!(matched(&modsec, "/?a=a%02c"), ["8"]);
}

#[test]
fn an_entry_v3_reads_with_trailing_text_is_honoured() {
    // std::stoi skips leading white space and stops at the first character
    // that is no digit, so v3 reads `48-57abc` as 48-57 and ` 65 - 90` as
    // 65-90.
    let (modsec, log) = load_log(
        "SecRuleEngine DetectionOnly\n\
         SecRule ARGS \"@validateByteRange 97-122,48-57abc, 65 - 90\" \"id:9,phase:2,pass,t:none\"\n",
    );
    assert!(!log.contains("@validateByteRange"), "{log}");
    assert!(matched(&modsec, "/?a=aZ1").is_empty());
    assert_eq!(matched(&modsec, "/?a=a.1"), ["9"]);
}

#[test]
fn entries_are_accepted_and_rejected_as_v3_reads_them() {
    // (argument, the bytes it allows)
    for (argument, allowed) in [
        ("65", "A"),
        ("+65", "A"),
        ("\t65", "A"),
        ("65x", "A"),
        ("65-67", "ABC"),
        (" 65 - 67 ", "ABC"),
        ("65-66-90", "AB"),
        ("+65-+66", "AB"),
    ] {
        let operator = ValidateByteRangeOperator::try_new(argument)
            .unwrap_or_else(|e| panic!("{argument:?}: {e}"));
        for byte in b'A'..=b'z' {
            assert_eq!(
                operator.execute(&[byte]).matched,
                !allowed.as_bytes().contains(&byte),
                "{argument:?} on {:?}",
                byte as char
            );
        }
    }
    for argument in [
        "",
        "x",
        " ",
        "256",
        "-1",
        "1-",
        "-1-2",
        "1--2",
        "1-256",
        "300-301",
        "5-2",
        "65,",
        ",65",
        "65,,66",
        "99999999999",
        "1-99999999999",
    ] {
        let error = ValidateByteRangeOperator::try_new(argument)
            .err()
            .unwrap_or_else(|| panic!("{argument:?} is rejected"));
        assert!(error.to_string().contains("@validateByteRange"), "{error}");
    }
}

#[test]
fn a_macro_in_the_range_is_refused_at_load() {
    // ModSecurity v3 refuses it at load too. Read from request data, a range
    // could fail at every evaluation and end the phase there (upstream's
    // `an_expanded_argument_with_a_malformed_entry_matches_in_neither_form`
    // leaves such a rule unmatched instead).
    let error = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecAction \"id:1,phase:1,pass,nolog,setvar:'tx.range=%{ARGS.r}'\"\n\
         SecRule ARGS:a \"@validateByteRange %{tx.range}\" \"id:2,phase:2,deny,t:none\"\n",
    )
    .err()
    .unwrap_or_else(|| panic!("a macro in the range is refused"))
    .to_string();
    assert!(
        error.contains("macro") && error.contains("rule 2"),
        "{error}"
    );
}

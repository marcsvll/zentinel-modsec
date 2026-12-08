//! The SecLang parser and rule compiler: any text either loads or returns an error.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zentinel_modsec::ModSecurity;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Rule files are bounded in practice; a fuzzer-grown input past this size only slows
    // the run without reaching new code.
    if text.len() > 64 * 1024 {
        return;
    }
    // `Include` and the operators that read a file (`@pmFromFile`, `@ipMatchFromFile` and
    // their aliases `@pmf`, `@ipMatchF`) read files: the parser is the subject here, not
    // the filesystem of the machine running the fuzzer.
    let lower = text.to_ascii_lowercase();
    if ["include", "fromfile", "@pmf", "@ipmatchf"]
        .iter()
        .any(|word| lower.contains(word))
    {
        return;
    }
    let loaded = ModSecurity::from_string(text);
    // A Unicode line terminator anywhere is refused: an editor and ModSecurity v3 would
    // read the text differently.
    if text.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        assert!(loaded.is_err(), "a Unicode line terminator loaded");
    }
});

//! The SecLang parser across an `Include`: the input is two texts separated by a NUL byte,
//! a file written to a fixed temporary directory and the configuration that includes it
//! (the include line goes where a second NUL is, or at the end). Any input loads or returns
//! an error, and every `SecRuleUpdateActionById` the ruleset reports is located where it
//! was written: in the included file or in the including text, on a line of it as the
//! lexer counts lines (a text with a Unicode line terminator does not load), with the
//! comment above it starting with `#`. A `\x01` in the included file includes that file
//! itself: the cycle is a load error.
#![no_main]
use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use zentinel_modsec::ModSecurity;

fn included_path() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("zm-fuzz-include-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temporary directory");
        dir.join("included.conf")
    })
}

/// Lines as the lexer ends them in a text that loads, which holds no Unicode line
/// terminator.
fn line_count(text: &str) -> usize {
    text.split('\n').count()
}

/// The text with every line continuation taken out as the lexer takes it (the
/// backslash, the line break, the indentation after it): a word a file-reading
/// directive or operator is filtered on can be split by one inside quotes.
fn joined(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut ahead = chars.clone();
            if ahead.peek() == Some(&'\r') {
                ahead.next();
            }
            if ahead.peek() == Some(&'\n') {
                ahead.next();
                while matches!(ahead.peek(), Some(' ' | '\t')) {
                    ahead.next();
                }
                chars = ahead;
                continue;
            }
        }
        out.push(c);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if text.len() > 64 * 1024 {
        return;
    }
    // Only the one file this target writes may be read.
    let lower = joined(text).to_ascii_lowercase();
    if [
        "include",
        "fromfile",
        "@pmf",
        "@ipmatchf",
        "secunicodemapfile",
    ]
    .iter()
    .any(|word| lower.contains(word))
    {
        return;
    }
    let Some((included, includer)) = text.split_once('\0') else {
        return;
    };
    // A `\x01` in the included file is an Include of that file itself: the cycle is
    // refused, never recursed into.
    let path = included_path();
    let included = included.replace('\u{1}', &format!("\nInclude \"{}\"\n", path.display()));
    let included = included.as_str();
    let (before, after) = includer.split_once('\0').unwrap_or((includer, ""));
    if std::fs::write(path, included).is_err() {
        return;
    }
    let config = format!("{before}\nInclude \"{}\"\n{after}", path.display());
    let Ok(msc) = ModSecurity::from_string(&config) else {
        return;
    };
    // No text loads with a Unicode line terminator in it (the included file may not have
    // been read: the `Include` line can be inside a quoted argument).
    assert!(!config.contains(['\u{85}', '\u{2028}', '\u{2029}']));
    for disarmed in msc.ruleset().disarmed_by_updates() {
        for directive in &disarmed.directives {
            let location = &directive.location;
            let lines = match &location.file {
                Some(file) => {
                    assert_eq!(file, path, "a directive located in another file");
                    line_count(included)
                }
                None => line_count(&config),
            };
            assert!(
                (1..=lines).contains(&location.line),
                "line {} of {lines}",
                location.line
            );
            if let Some(comment) = &directive.comment_above {
                assert!(comment.starts_with('#'), "{comment:?}");
            }
        }
    }
});

//! The two detectors side by side: the engine's `@detectSQLi` and `@detectXSS`
//! (the `libinjectionrs` port) and the C libinjection the port follows, 4.0.3.
//! Development only; see `README.md`.

use std::ffi::{c_char, c_int};

use zentinel_modsec::operators::{DetectSqliOperator, DetectXssOperator, Operator};

extern "C" {
    fn libinjection_sqli(s: *const c_char, slen: usize, fingerprint: *mut c_char) -> c_int;
    fn libinjection_xss(s: *const c_char, slen: usize) -> c_int;
}

/// What a detector says about one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The fingerprint when the value is SQL injection.
    pub sqli: Option<String>,
    /// Whether the value is XSS.
    pub xss: bool,
}

/// Zero bytes kept after the value handed to the C library. Before 4.0.0 its XSS
/// check compared an attribute name with each event-handler name over the length
/// of the handler name and read a short attribute at the end of the input past
/// its end (`is_black_attr`, found by the fuzz target here under
/// AddressSanitizer); 4.0.3 compares over the shorter length. The padding stays,
/// so that a read past the end would land on zeros, the same every time.
const PADDING: usize = 64;

/// The C library's verdict on a value's bytes.
pub fn c(value: impl AsRef<[u8]>) -> Verdict {
    let value = value.as_ref();
    let mut input = Vec::with_capacity(value.len() + PADDING);
    input.extend_from_slice(value);
    input.resize(value.len() + PADDING, 0);
    // libinjection writes at most 8 bytes, NUL included; the buffer is larger
    // and zeroed.
    let mut fingerprint = [0 as c_char; 16];
    // SAFETY: the pointer and length describe the start of `input`, which
    // outlives the call and is only read, and which holds PADDING readable
    // bytes past the length; `fingerprint` is writable and larger than the
    // library ever writes.
    let is_sqli = verdict(unsafe {
        libinjection_sqli(input.as_ptr().cast(), value.len(), fingerprint.as_mut_ptr())
    });
    // SAFETY: as above; the call only reads `input`.
    let xss = verdict(unsafe { libinjection_xss(input.as_ptr().cast(), value.len()) });
    let sqli = is_sqli.then(|| {
        fingerprint
            .iter()
            .take_while(|b| **b != 0)
            .map(|b| *b as u8 as char)
            .collect()
    });
    Verdict { sqli, xss }
}

/// `injection_result_t`: 1 is an injection, 0 is not; -1, an error, needs a null
/// input or state, which these calls never pass.
fn verdict(result: c_int) -> bool {
    match result {
        1 => true,
        0 => false,
        other => panic!("libinjection returned {other}"),
    }
}

/// The engine's verdict on a value's bytes, through the operators the rules call.
pub fn engine(value: impl AsRef<[u8]>) -> Verdict {
    let value = value.as_ref();
    let sqli = DetectSqliOperator.execute(value);
    Verdict {
        sqli: sqli
            .matched
            .then(|| String::from_utf8_lossy(&sqli.matched_value.unwrap_or_default()).into_owned()),
        xss: DetectXssOperator.execute(value).matched,
    }
}

/// A disagreement that is understood: the name of its cause in `README.md`,
/// when the value has what triggers it. A disagreement with no cause is a
/// finding.
pub fn known_cause(
    value: impl AsRef<[u8]>,
    ours: &Verdict,
    theirs: &Verdict,
) -> Option<&'static str> {
    let value = value.as_ref();
    // The engine reports SQL injection where C does not, or with another
    // fingerprint (C, not finding sp_password, goes on to the next quote
    // context), and the value spells sp_password in another case than C's
    // lower one.
    if ours.sqli.is_some() && ours.sqli != theirs.sqli {
        let sp_password_not_lower = value
            .windows(b"sp_password".len())
            .any(|w| w.eq_ignore_ascii_case(b"sp_password") && w != b"sp_password");
        if sp_password_not_lower {
            return Some("sp_password compared without its case");
        }
    }
    // A NUL inside the value: understood only when the two agree on the value
    // without its NULs, which is what reaches the operators after the CRS's
    // t:removeNulls.
    if value.contains(&0) {
        let without: Vec<u8> = value.iter().copied().filter(|b| *b != 0).collect();
        if engine(&without) == c(&without) {
            return Some("a NUL inside the value");
        }
    }
    None
}

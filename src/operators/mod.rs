//! Operator implementations for ModSecurity.

mod comparison;
mod detection;
mod network;
mod pattern;
mod traits;
mod validation;

pub use comparison::{
    BeginsWithOperator, ContainsOperator, ContainsWordOperator, EndsWithOperator, StreqOperator,
};
pub use comparison::{EqOperator, GeOperator, GtOperator, LeOperator, LtOperator};
pub use detection::{DetectSqliOperator, DetectXssOperator};
pub use network::IpMatchOperator;
pub use pattern::{PmOperator, RxOperator};
pub use traits::{Operator, OperatorResult};
pub use validation::{ValidateUrlEncodingOperator, ValidateUtf8EncodingOperator};

use crate::error::Result;
use crate::parser::{OperatorName, OperatorSpec};
use std::sync::Arc;

/// Type alias for a compiled operator.
pub type CompiledOperator = dyn Operator;

/// Create an operator from a name and argument string.
/// This is a convenience function for testing and benchmarking.
pub fn create_operator(name: OperatorName, argument: &str) -> Result<Arc<dyn Operator>> {
    let spec = OperatorSpec {
        negated: false,
        name,
        argument: argument.to_string(),
    };
    compile_operator(&spec)
}

/// Create a compiled operator from a specification.
pub fn compile_operator(spec: &OperatorSpec) -> Result<Arc<dyn Operator>> {
    let name = &spec.name;
    let argument = &spec.argument;
    match name {
        // A negated `@rx` anchors to the whole value (RxOperator)
        OperatorName::Rx if spec.negated => Ok(Arc::new(RxOperator::whole_value(argument)?)),
        OperatorName::Rx => Ok(Arc::new(RxOperator::new(argument)?)),
        OperatorName::Pm => Ok(Arc::new(PmOperator::new(argument)?)),
        OperatorName::PmFromFile | OperatorName::Pmf => {
            Ok(Arc::new(PmOperator::from_file(argument)?))
        }
        OperatorName::Contains => Ok(Arc::new(ContainsOperator::new(argument))),
        OperatorName::BeginsWith => Ok(Arc::new(BeginsWithOperator::new(argument))),
        OperatorName::EndsWith => Ok(Arc::new(EndsWithOperator::new(argument))),
        OperatorName::StreQ => Ok(Arc::new(StreqOperator::new(argument))),
        OperatorName::Eq => Ok(Arc::new(EqOperator::new(argument))),
        OperatorName::Gt => Ok(Arc::new(GtOperator::new(argument))),
        OperatorName::Lt => Ok(Arc::new(LtOperator::new(argument))),
        OperatorName::Ge => Ok(Arc::new(GeOperator::new(argument))),
        OperatorName::Le => Ok(Arc::new(LeOperator::new(argument))),
        OperatorName::DetectSqli => Ok(Arc::new(DetectSqliOperator)),
        OperatorName::DetectXss => Ok(Arc::new(DetectXssOperator)),
        OperatorName::ValidateUrlEncoding => Ok(Arc::new(ValidateUrlEncodingOperator)),
        OperatorName::ValidateUtf8Encoding => Ok(Arc::new(ValidateUtf8EncodingOperator)),
        OperatorName::IpMatch => Ok(Arc::new(IpMatchOperator::new(argument)?)),
        OperatorName::IpMatchFromFile | OperatorName::IpMatchF => {
            Ok(Arc::new(IpMatchOperator::from_file(argument)?))
        }
        OperatorName::NoMatch => Ok(Arc::new(NoMatchOperator)),
        OperatorName::UnconditionalMatch => Ok(Arc::new(UnconditionalMatchOperator)),
        // An entry ModSecurity v3 rejects fails the operator; loading rules
        // warns about it and skips it instead (compile_operator_reporting)
        OperatorName::ValidateByteRange => {
            Ok(Arc::new(ValidateByteRangeOperator::try_new(argument)?))
        }
        // Placeholder operators - acknowledge but don't match
        OperatorName::VerifyCc | OperatorName::VerifySsn | OperatorName::VerifyCpf => {
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::ValidateHash | OperatorName::ValidateDtd | OperatorName::ValidateSchema => {
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::Rbl | OperatorName::GeoLookup | OperatorName::GsbLookup => {
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::InspectFile | OperatorName::FuzzyHash | OperatorName::Rsub => {
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::ContainsWord => Ok(Arc::new(ContainsWordOperator::new(argument))),
        OperatorName::Within => Ok(Arc::new(WithinOperator::new(argument))),
        OperatorName::StrMatch => Ok(Arc::new(ContainsOperator::new(argument))),
        OperatorName::Ne => Ok(Arc::new(NeOperator::new(argument))),
    }
}

/// Compile an operator whose argument was built at run time: a macro in it
/// (`@streq %{request_headers.host}`, `@ge %{tx.threshold}`) was expanded
/// against the transaction, so the argument is request data, as bytes. Only
/// comparisons take a macro (loading refuses one elsewhere); any other
/// operator gets the argument as text.
pub fn compile_operator_with_bytes(
    name: OperatorName,
    argument: &[u8],
) -> Result<Arc<dyn Operator>> {
    Ok(match name {
        OperatorName::Contains | OperatorName::StrMatch => {
            Arc::new(ContainsOperator::new(argument))
        }
        OperatorName::ContainsWord => Arc::new(ContainsWordOperator::new(argument)),
        OperatorName::BeginsWith => Arc::new(BeginsWithOperator::new(argument)),
        OperatorName::EndsWith => Arc::new(EndsWithOperator::new(argument)),
        OperatorName::StreQ => Arc::new(StreqOperator::new(argument)),
        OperatorName::Eq => Arc::new(EqOperator::new(argument)),
        OperatorName::Gt => Arc::new(GtOperator::new(argument)),
        OperatorName::Lt => Arc::new(LtOperator::new(argument)),
        OperatorName::Ge => Arc::new(GeOperator::new(argument)),
        OperatorName::Le => Arc::new(LeOperator::new(argument)),
        OperatorName::Within => Arc::new(WithinOperator::new(argument)),
        OperatorName::Ne => Arc::new(NeOperator::new(argument)),
        other => {
            return compile_operator(&OperatorSpec {
                negated: false,
                name: other,
                argument: String::from_utf8_lossy(argument).into_owned(),
            })
        }
    })
}

/// Operator that never matches.
pub struct NoMatchOperator;

impl Operator for NoMatchOperator {
    fn execute(&self, _value: &[u8]) -> OperatorResult {
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "noMatch"
    }
}

/// Operator that always matches.
pub struct UnconditionalMatchOperator;

impl Operator for UnconditionalMatchOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        OperatorResult::matched(value)
    }

    fn name(&self) -> &'static str {
        "unconditionalMatch"
    }
}

/// Validates that all bytes are within specified ranges.
pub struct ValidateByteRangeOperator {
    ranges: Vec<(u8, u8)>,
}

impl ValidateByteRangeOperator {
    /// Create a byte range validator, skipping every entry ModSecurity v3
    /// rejects.
    pub fn new(spec: &str) -> Self {
        Self::parse(spec).0
    }

    /// Create a byte range validator, or fail at the first entry ModSecurity
    /// v3 rejects, as v3 fails the rule (`ValidateByteRange::init`). An entry
    /// that is no byte or byte range (`256`, `1-`, `x`, `5-2`) used to be
    /// skipped without a word, so the rule checked other bytes than its
    /// author wrote.
    pub fn try_new(spec: &str) -> Result<Self> {
        match Self::parse(spec) {
            (operator, invalid) if invalid.is_empty() => Ok(operator),
            (_, invalid) => {
                let (entry, reason) = invalid.first().cloned().unwrap_or_default();
                Err(crate::error::Error::Config {
                    message: format!("invalid @validateByteRange entry '{entry}': {reason}"),
                })
            }
        }
    }

    /// Read a comma-separated list such as `9,10,13,32-126` as ModSecurity
    /// v3 reads it (`ValidateByteRange::getRange` and `init`,
    /// src/operators/validate_byte_range.cc): an entry is a byte or two
    /// joined by the first `-`, each read with `std::stoi`. The validator
    /// checks the entries v3 accepts; the others are returned with v3's
    /// reason. Ported from zentinel-modsec upstream (c480fe6, Philipp
    /// Hossner, Apache-2.0).
    pub(crate) fn parse(spec: &str) -> (Self, Vec<(String, String)>) {
        let mut ranges = Vec::new();
        let mut invalid = Vec::new();
        for entry in spec.split(',') {
            match byte_range(entry) {
                Ok(range) => ranges.push(range),
                Err(reason) => invalid.push((entry.to_string(), reason)),
            }
        }
        (Self { ranges }, invalid)
    }
}

/// One entry of a `@validateByteRange` list, or v3's reason for rejecting it.
fn byte_range(entry: &str) -> std::result::Result<(u8, u8), String> {
    let number = |text: &str| {
        stoi(text).ok_or_else(|| format!("Not able to convert '{text}' into a number"))
    };
    let Some((start, end)) = entry.split_once('-') else {
        let byte = number(entry)?;
        let byte = u8::try_from(byte).map_err(|_| format!("Invalid byte value: {byte}"))?;
        return Ok((byte, byte));
    };
    let (start, end) = (number(start)?, number(end)?);
    let start = u8::try_from(start).map_err(|_| format!("Invalid range start value: {start}"))?;
    let end = u8::try_from(end).map_err(|_| format!("Invalid range end value: {end}"))?;
    if start > end {
        return Err(format!("Invalid range: {start}-{end}"));
    }
    Ok((start, end))
}

/// The number `std::stoi` reads: after leading white space, an optional sign
/// and at least one decimal digit; whatever follows the digits is ignored.
/// `None` where `stoi` throws, for no digit or a value outside `int`.
fn stoi(text: &str) -> Option<i32> {
    let text = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let sign = usize::from(text.starts_with(['+', '-']));
    let digits = text
        .bytes()
        .skip(sign)
        .take_while(u8::is_ascii_digit)
        .count();
    if digits == 0 {
        return None;
    }
    text.get(..sign + digits)?.parse().ok()
}

impl Operator for ValidateByteRangeOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        // Check if all bytes are within the allowed ranges
        for &byte in value {
            let valid = self
                .ranges
                .iter()
                .any(|(start, end)| byte >= *start && byte <= *end);
            if !valid {
                // Invalid byte found - this is a match (rule should trigger)
                return OperatorResult::matched(format!("invalid byte: {byte}"));
            }
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "validateByteRange"
    }

    /// A match is a byte outside the ranges: the value must hold one. With no
    /// range at all every byte is one, and nothing is claimed.
    fn need(&self) -> Option<crate::prefilter::Need> {
        if self.ranges.is_empty() {
            return None;
        }
        let allowed = |b: u8| {
            self.ranges
                .iter()
                .any(|(start, end)| b >= *start && b <= *end)
        };
        crate::prefilter::Need::of_any_byte((0..=255u8).filter(|b| !allowed(*b)))
    }
}

/// Within operator - checks if value is within a list of values.
pub struct WithinOperator {
    values: Vec<Vec<u8>>,
}

impl WithinOperator {
    /// Create a new within operator.
    pub fn new(values: impl AsRef<[u8]>) -> Self {
        Self {
            values: values
                .as_ref()
                .split(|b| b.is_ascii_whitespace())
                .filter(|v| !v.is_empty())
                .map(<[u8]>::to_vec)
                .collect(),
        }
    }
}

impl Operator for WithinOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        if self.values.iter().any(|v| v.as_slice() == value) {
            OperatorResult::matched(value)
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "within"
    }
}

/// Not equal operator.
pub struct NeOperator {
    expected: Vec<u8>,
}

impl NeOperator {
    /// Create a new not-equal operator.
    pub fn new(expected: impl AsRef<[u8]>) -> Self {
        Self {
            expected: expected.as_ref().to_vec(),
        }
    }
}

impl Operator for NeOperator {
    fn execute(&self, value: &[u8]) -> OperatorResult {
        // Try numeric comparison first
        if let (Some(a), Some(b)) = (
            comparison::integer(value),
            comparison::integer(&self.expected),
        ) {
            if a != b {
                return OperatorResult::matched(value);
            }
        } else if value != self.expected.as_slice() {
            // String comparison
            return OperatorResult::matched(value);
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "ne"
    }
}

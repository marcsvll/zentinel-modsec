//! Transaction processing for ModSecurity.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;

use super::chain::ChainState;
use super::control::{CtlDirective, TransactionControls};
use super::intervention::Intervention;
use super::operand_macro::{self, OperandMacro};
use super::phase::Phase;
use super::phase_cache::{PhaseCache, Resolved, ValueAt};
use super::profile::{nanos, Profile, RuleProfile};
use super::ruleset::{CompiledRule, CompiledRuleset, RuleEngineMode};
use super::scoring::{score, ANOMALY_SCORE};
use crate::actions::{
    execute_actions, ActionResult, DisruptiveOutcome, FlowOutcome, SetVarOp, SetVarOperation,
};
use crate::error::Result;
use crate::operators::{compile_operator_with_bytes, Operator};
use crate::variables::{
    is_excluded, Collection, MutableCollection, RequestData, ResponseData, TxCollection,
    VariableResolver,
};

/// Whether a lowercased Content-Type denotes a JSON body.
///
/// Covers the `+json` structured suffix (RFC 6839) as well as `application/json`,
/// so `application/vnd.api+json`, `application/problem+json` and friends are
/// inspected rather than silently falling through to the urlencoded parser.
fn is_json_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/json" || media_type == "text/json" || media_type.ends_with("+json")
}

/// Whether a lowercased Content-Type denotes an XML body.
///
/// Covers the `+xml` structured suffix (RFC 6839), so SOAP
/// (`application/soap+xml`), Atom and friends are inspected rather than
/// falling through to a parser that finds nothing in them.
fn is_xml_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/xml" || media_type == "text/xml" || media_type.ends_with("+xml")
}

/// A ModSecurity transaction for processing a single request.
pub struct Transaction {
    /// Compiled ruleset reference.
    ruleset: Arc<CompiledRuleset>,
    /// Request data.
    request: RequestData,
    /// Response data.
    response: ResponseData,
    /// TX collection (mutable variables).
    tx: TxCollection,
    /// Current phase.
    phase: Phase,
    /// Intervention (if any).
    intervention: Option<Intervention>,
    /// Default block status.
    default_status: u16,
    /// Matched rules.
    matched_rules: Vec<String>,
    /// Allow flag (skip further processing).
    allowed: bool,
    /// Matched variables for current rule evaluation.
    matched_vars: Vec<(Vec<u8>, Vec<u8>)>,
    /// Regex captures from last match.
    captures: Vec<Vec<u8>>,
    /// Per-transaction `ctl:` overrides.
    controls: TransactionControls,
    /// Every variable that caused a rule to match, in order.
    ///
    /// Separate from `matched_vars`, which ModSecurity scopes to the current
    /// rule so that `MATCHED_VARS` reads correctly. This accumulates for the
    /// whole transaction, because audit logging wants to answer "what did
    /// rule 942100 actually see" after the fact.
    matched_data: Vec<MatchedData>,
    /// Where the time went, when the caller asked (`enable_profile`).
    profile: Option<Box<Profile>>,
    /// Whether values that cannot match a rule skip its operator.
    prefilter: bool,
}

/// The variable a rule matched on.
#[derive(Debug, Clone)]
struct MatchedVariable {
    name: Vec<u8>,
    value: Vec<u8>,
    portion: Option<Vec<u8>>,
}

/// A variable's name, its value and, for a value shared by the phase, where
/// it is kept.
type NamedValue<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>, Option<ValueAt>);

/// Result of evaluating one rule.
struct RuleOutcome {
    matched: bool,
    /// The last match's captures (what a following chain link sees as TX:0..9).
    captures: Vec<Vec<u8>>,
    /// Every variable the operator matched, with that match's captures, in
    /// order. ModSecurity runs a rule's `capture` and `setvar` once per matched
    /// variable (CRS 920450 collects one `tx.header_name_920450_<name>` per
    /// request header; 922150 counts content types), so the transaction replays
    /// the non-disruptive actions over this list.
    matches: Vec<(MatchedVariable, Vec<Vec<u8>>)>,
}

impl RuleOutcome {
    fn no_match() -> Self {
        Self {
            matched: false,
            captures: Vec::new(),
            matches: Vec::new(),
        }
    }
}

/// How many matches of one evaluation of a rule are kept in
/// [`Transaction::matched_data`]: the first ones and, in the last place, the
/// latest. `MATCHED_VARS` and the rule's `setvar`s still see every match.
pub const MATCHED_DATA_PER_RULE: usize = 16;

/// How many bytes of a matched value, and of the portion the operator hit, are
/// kept in [`Transaction::matched_data`]. `MATCHED_VAR` holds the whole value.
pub const MATCHED_DATA_VALUE_BYTES: usize = 2048;

/// A value as the record of a match keeps it: whole when short, otherwise its
/// first [`MATCHED_DATA_VALUE_BYTES`] bytes.
fn kept_for_the_record(value: &[u8]) -> Vec<u8> {
    value[..value.len().min(MATCHED_DATA_VALUE_BYTES)].to_vec()
}

/// What a rule matched on.
///
/// `matched_rules()` gives rule IDs, which says a rule fired but not why.
/// Without the variable and value there is no way to tell a true positive
/// from a false one, or to write a useful audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedData {
    /// ID of the rule that matched, if it has one. A rule chained after
    /// another has no id of its own: its matches carry the id of the chain,
    /// which is the first rule's.
    pub rule_id: Option<String>,
    /// Where in a chain the rule that matched is: 0 for a rule on its own or
    /// the first rule of a chain, `n` for the `n`th rule chained after it.
    ///
    /// ModSecurity expands a chain's `msg` and `logdata` when its last rule has
    /// matched, so `MATCHED_VAR` there is the latest match of the last link,
    /// not the first rule's.
    pub link: usize,
    /// The rule has `capture`, so this match set `TX:0`..`TX:9`.
    pub captured: bool,
    /// Name of the variable that matched, e.g. `ARGS:json.q`. Bytes, as the
    /// request sent the name: an argument name need not be UTF-8.
    pub variable: Vec<u8>,
    /// The variable's value, after transformations were applied.
    ///
    /// This is what `MATCHED_VAR` resolves to -- the whole value, not the
    /// portion the operator hit -- up to [`MATCHED_DATA_VALUE_BYTES`].
    pub value: Vec<u8>,
    /// The portion of the value the operator matched, when it reports one.
    ///
    /// `@contains evil` against `something-evil-here` gives `evil` here and
    /// the full string in `value`. Operators that match the whole value, or
    /// do not report a portion, leave this `None`.
    pub matched_portion: Option<Vec<u8>>,
}

impl Transaction {
    /// Create a new transaction.
    pub fn new(ruleset: Arc<CompiledRuleset>, default_status: u16) -> Self {
        Self {
            ruleset,
            request: RequestData::new(),
            response: ResponseData::new(),
            tx: TxCollection::new(),
            phase: Phase::RequestHeaders,
            intervention: None,
            default_status,
            matched_rules: Vec::new(),
            allowed: false,
            matched_vars: Vec::new(),
            captures: Vec::new(),
            controls: TransactionControls::default(),
            matched_data: Vec::new(),
            profile: None,
            prefilter: true,
        }
    }

    /// See [`ModSecurity::set_prefilter`](crate::ModSecurity::set_prefilter).
    pub fn set_prefilter(&mut self, on: bool) {
        self.prefilter = on;
    }

    /// Whether phase 2 reads the request body, as `ctl:requestBodyAccess` sets it
    /// from a rule: off, [`Transaction::process_request_body`] runs the phase-2
    /// rules without parsing a body (no `ARGS_POST`, `FILES` or `REQUEST_BODY`,
    /// and no `REQBODY_ERROR`). For a host that keeps none of a body it lets
    /// through unread: a `multipart/form-data` request with no body would
    /// otherwise report a missing final boundary.
    pub fn set_request_body_access(&mut self, on: bool) {
        self.controls.apply(CtlDirective::RequestBodyAccess(on));
    }

    /// Record, from here on, where this transaction spends its time: per phase
    /// and per rule (see [`Profile`]). Off by default; a transaction that is
    /// not profiled pays one branch per rule. The clock reads add their own
    /// cost, so a profile ranks rules and stages against each other; it is not
    /// a benchmark.
    pub fn enable_profile(&mut self) {
        self.profile = Some(Box::default());
    }

    /// What was recorded since `enable_profile`.
    pub fn profile(&self) -> Option<&Profile> {
        self.profile.as_deref()
    }

    /// Set the client address, backing `REMOTE_ADDR` and `REMOTE_PORT`.
    ///
    /// Without this there is no way for a caller to populate them, so every
    /// IP-based rule -- `@ipMatch`, CRS IP reputation, allow and deny lists --
    /// evaluated against an empty string and never matched.
    pub fn set_client_addr(&mut self, ip: &str, port: u16) {
        self.request.client_ip = ip.to_string();
        self.request.client_port = port;
    }

    /// Set the local address, backing `SERVER_ADDR` and `SERVER_PORT`.
    pub fn set_server_addr(&mut self, ip: &str, port: u16) {
        self.request.server_addr = ip.to_string();
        self.request.server_port = port;
    }

    /// Set the server name, backing `SERVER_NAME`.
    pub fn set_server_name(&mut self, name: &str) {
        self.request.server_name = name.to_string();
    }

    /// Every variable that caused a rule to match, in order.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules): that says which
    /// rules fired, this says what they saw.
    pub fn matched_data(&self) -> &[MatchedData] {
        &self.matched_data
    }

    /// Process the request URI. The URI is bytes, as it arrived.
    pub fn process_uri(
        &mut self,
        uri: impl AsRef<[u8]>,
        method: &str,
        protocol: &str,
    ) -> Result<()> {
        self.request.set_uri(uri.as_ref());
        self.request.set_method(method);
        self.request.set_protocol(protocol);
        Ok(())
    }

    /// Add a request header. Name and value are bytes, as they arrived.
    pub fn add_request_header(
        &mut self,
        name: impl AsRef<[u8]>,
        value: impl AsRef<[u8]>,
    ) -> Result<()> {
        self.request.add_header(name.as_ref(), value.as_ref());
        Ok(())
    }

    /// Process request headers (Phase 1).
    pub fn process_request_headers(&mut self) -> Result<()> {
        self.phase = Phase::RequestHeaders;
        // ModSecurity picks the body processor from Content-Type when the
        // headers are in, so REQBODY_PROCESSOR already reads MULTIPART in phase
        // 1: CRS 920400 chains it with Content-Length to refuse an upload that
        // is too large before the body arrives. The body parser sets it again
        // (a ctl:requestBodyProcessor may change it).
        let content_type: Option<String> = self.request.headers.get("content-type").and_then(|v| {
            v.first()
                .map(|s| String::from_utf8_lossy(s).to_ascii_lowercase())
        });
        if let Some(ct_lower) = content_type {
            let processor = if ct_lower.starts_with("multipart/form-data") {
                "MULTIPART"
            } else if is_xml_content_type(&ct_lower) {
                "XML"
            } else if is_json_content_type(&ct_lower) {
                "JSON"
            } else if ct_lower.starts_with("application/x-www-form-urlencoded") {
                "URLENCODED"
            } else {
                ""
            };
            self.request.body_processor = processor.to_string();
        }
        self.run_phase(Phase::RequestHeaders)?;
        Ok(())
    }

    /// Append data to request body.
    pub fn append_request_body(&mut self, data: &[u8]) -> Result<()> {
        self.request.append_body(data);
        Ok(())
    }

    /// Process request body (Phase 2).
    pub fn process_request_body(&mut self) -> Result<()> {
        self.phase = Phase::RequestBody;

        let content_type = self
            .request
            .headers
            .get("content-type")
            .and_then(|v| v.first().map(|s| s.to_vec()));
        // The media type is ASCII; the boundary is taken from the bytes as they
        // are, since the body it is looked for in is bytes too.
        let ct_lower = content_type
            .as_deref()
            .map(|ct| {
                String::from_utf8_lossy(ct)
                    .trim_start()
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();

        // ctl:requestBodyAccess=Off, typically set in phase 1, suppresses body
        // parsing entirely. Phase 2 rules still run; they just find no ARGS_POST
        // or FILES, which is what disabling body access means.
        if !self.controls.request_body_access() {
            self.run_phase(Phase::RequestBody)?;
            return Ok(());
        }

        // ctl:requestBodyProcessor overrides Content-Type sniffing. CRS relies
        // on this to force a processor when the header is absent or lying.
        if let Some(forced) = self.controls.request_body_processor() {
            match forced {
                "MULTIPART" => {
                    if !self
                        .request
                        .parse_multipart_body(content_type.as_deref().unwrap_or_default())
                    {
                        tracing::warn!(
                            "ctl:requestBodyProcessor=MULTIPART, but the body has no parseable \
                             boundary; body arguments were not extracted"
                        );
                    }
                }
                "URLENCODED" => {
                    self.request.parse_form_body();
                    self.request.body_processor = "URLENCODED".to_string();
                }
                "JSON" => self.process_json_body(),
                "XML" => self.process_xml_body(),
                // CtlDirective::parse admits no other value.
                other => debug_assert!(false, "unsupported forced body processor: {other}"),
            }
            self.run_phase(Phase::RequestBody)?;
            return Ok(());
        }

        if ct_lower.starts_with("multipart/form-data") {
            // Multipart body processor: populates ARGS_POST, FILES and
            // MULTIPART_PART_HEADERS. Never fall back to the urlencoded
            // parser for multipart payloads — that would produce bogus ARGS.
            if !self
                .request
                .parse_multipart_body(content_type.as_deref().unwrap_or_default())
            {
                tracing::warn!(
                    "multipart/form-data request without a parseable boundary; \
                     body arguments were not extracted"
                );
            }
        } else if is_xml_content_type(&ct_lower) {
            self.process_xml_body();
        } else if is_json_content_type(&ct_lower) {
            // JSON bodies previously fell through to the urlencoded parser,
            // which extracts nothing usable from them -- so ARGS was empty and
            // rules like CRS 942100 (`SecRule ARGS "@detectSQLi"`) had nothing
            // to inspect. An injection payload was blocked in a form body and
            // passed unexamined in a JSON body.
            self.process_json_body();
        } else {
            self.request.parse_form_body();
            if ct_lower.starts_with("application/x-www-form-urlencoded") {
                self.request.body_processor = "URLENCODED".to_string();
            }
        }

        self.run_phase(Phase::RequestBody)?;
        Ok(())
    }

    /// Run the XML body processor, recording any failure.
    ///
    /// As with JSON, a failure is not fatal: phase 2 still runs so a rule
    /// testing `REQBODY_ERROR` can act on it.
    fn process_xml_body(&mut self) {
        if let Err(e) = self.request.parse_xml_body() {
            tracing::debug!(
                error = %e,
                "request body could not be processed as XML; REQBODY_ERROR is set"
            );
        }
    }

    /// Run the JSON body processor, recording any failure.
    ///
    /// A failure is deliberately not fatal: the request still goes through
    /// phase 2 so that rules testing `REQBODY_ERROR` can act on it, which is
    /// how CRS rule 200002 blocks bodies it could not parse. Dropping the
    /// request here instead would take that decision away from the ruleset.
    fn process_json_body(&mut self) {
        if let Err(e) = self.request.parse_json_body() {
            tracing::debug!(
                error = %e,
                "request body could not be processed as JSON; REQBODY_ERROR is set"
            );
        }
    }

    /// Add a response header. Name and value are bytes, as they arrived.
    pub fn add_response_header(
        &mut self,
        name: impl AsRef<[u8]>,
        value: impl AsRef<[u8]>,
    ) -> Result<()> {
        self.response.add_header(name.as_ref(), value.as_ref());
        Ok(())
    }

    /// Set the response status code (`RESPONSE_STATUS`). Call it before
    /// [`process_response_headers`](Self::process_response_headers): CRS 950100
    /// and the 95x response rules read it in phase 3 and 4.
    pub fn set_response_status(&mut self, status: u16) {
        self.response.set_status(status);
    }

    /// Process response headers (Phase 3).
    pub fn process_response_headers(&mut self) -> Result<()> {
        self.phase = Phase::ResponseHeaders;
        self.run_phase(Phase::ResponseHeaders)?;
        Ok(())
    }

    /// Append data to response body. Dropped when the response's
    /// `Content-Type` is not one `SecResponseBodyMimeType` lists.
    pub fn append_response_body(&mut self, data: &[u8]) -> Result<()> {
        if self.inspects_response_body() {
            self.response.append_body(data);
        }
        Ok(())
    }

    /// Process response body (Phase 4). As in libmodsecurity v3, the phase does
    /// not run at all when the response's `Content-Type` is not one
    /// `SecResponseBodyMimeType` lists, its rules that do not read the body
    /// included.
    pub fn process_response_body(&mut self) -> Result<()> {
        self.phase = Phase::ResponseBody;
        if !self.inspects_response_body() {
            return Ok(());
        }
        self.run_phase(Phase::ResponseBody)?;
        Ok(())
    }

    /// Whether this response's body is inspected
    /// ([`CompiledRuleset::inspects_response_body`]), from the `Content-Type`
    /// added with [`add_response_header`](Self::add_response_header).
    pub fn inspects_response_body(&self) -> bool {
        let ct = &self.response.content_type;
        self.ruleset
            .inspects_response_body((!ct.is_empty()).then_some(ct.as_slice()))
    }

    /// Process logging phase (Phase 5).
    pub fn process_logging(&mut self) -> Result<()> {
        self.phase = Phase::Logging;
        self.run_phase(Phase::Logging)?;
        Ok(())
    }

    /// Get current intervention (if any).
    pub fn intervention(&self) -> Option<&Intervention> {
        self.intervention.as_ref()
    }

    /// Check if there's an intervention.
    pub fn has_intervention(&self) -> bool {
        self.intervention.is_some()
    }

    /// Get matched rule IDs.
    pub fn matched_rules(&self) -> &[String] {
        &self.matched_rules
    }

    /// Get the anomaly score: the value of `TX:anomaly_score`, or 0 when no
    /// rule has set it.
    pub fn anomaly_score(&self) -> i32 {
        score(self.tx.get(ANOMALY_SCORE))
    }

    /// Get the TX collection.
    pub fn tx(&self) -> &TxCollection {
        &self.tx
    }

    /// Get mutable TX collection.
    pub fn tx_mut(&mut self) -> &mut TxCollection {
        &mut self.tx
    }

    /// The engine mode in force for this transaction.
    ///
    /// `ctl:ruleEngine` overrides the ruleset's configured mode for the
    /// remainder of the transaction; with no override this is the ruleset's
    /// own mode.
    fn engine_mode(&self) -> RuleEngineMode {
        self.controls.engine_mode(self.ruleset.engine_mode())
    }

    /// Run rules for a specific phase.
    fn run_phase(&mut self, phase: Phase) -> Result<()> {
        if self.allowed || self.intervention.is_some() {
            return Ok(());
        }

        // ctl:ruleEngine overrides the ruleset's mode for this transaction, so
        // the effective mode has to be re-read rather than captured once: a
        // rule in an earlier phase may have switched it off.
        if self.engine_mode() == RuleEngineMode::Off {
            return Ok(());
        }

        let phase_start = self.profile.is_some().then(Instant::now);
        // The rules are borrowed from the ruleset, which is shared and never
        // changes; holding it through its own handle leaves `self` free to be
        // borrowed mutably. Copying the phase's rules here instead cost more
        // than evaluating them on a request with nothing in it.
        let ruleset = Arc::clone(&self.ruleset);
        let rules = ruleset.rules_for_phase(phase);
        if rules.is_empty() {
            return Ok(());
        }
        if let (Some(profile), Some(start)) = (self.profile.as_mut(), phase_start) {
            profile.begin_phase(phase, rules, start.elapsed());
        }
        let result = self.run_phase_rules(phase, rules);
        if let (Some(profile), Some(start)) = (self.profile.as_mut(), phase_start) {
            profile.end_phase(phase, start.elapsed());
        }
        result
    }

    fn run_phase_rules(&mut self, phase: Phase, rules: &[CompiledRule]) -> Result<()> {
        let mut chain_state = ChainState::new();
        // What the rules of this phase resolve from the request is resolved
        // once and shared between them.
        let mut cache = PhaseCache::default();
        cache.transformed.shortcuts = self.prefilter;
        // A chain is one logical rule: the starter's actions fire only when
        // every link matches, so they are held here until the chain completes.
        let mut pending_chain_actions: Option<ActionResult> = None;
        let mut chain_counted = false;
        let mut skip_count: u32 = 0;
        let mut skip_after: Option<String> = None;

        let mut idx = 0;
        while idx < rules.len() {
            // Handle skip
            if skip_count > 0 {
                skip_count -= 1;
                idx += 1;
                continue;
            }

            // Handle skipAfter
            if let Some(ref marker) = skip_after {
                if let Some(marker_idx) = self.ruleset.marker(marker, phase) {
                    // `idx` is already the rule after the one that asked to
                    // skip, and a marker's position is the first rule after
                    // it. Equal means the marker comes right after the rule in
                    // this phase: there is nothing to skip, and evaluation
                    // goes on from here. Treating that as "behind" skipped the
                    // rest of the phase -- which is what the CRS's last
                    // paranoia gate of each file does at paranoia 3 (9xx017,
                    // then the marker), so at that level nothing after the
                    // first gate ran.
                    if marker_idx >= idx {
                        idx = marker_idx;
                        skip_after = None;
                        continue;
                    }
                }
                // The marker is unknown, or sits before the rule that named
                // it: ModSecurity does not jump backwards, so the rest of the
                // phase is skipped.
                idx += 1;
                continue;
            }

            // A ctl:ruleEngine=Off from an earlier rule stops this phase where
            // it stands, rather than only taking effect from the next phase.
            if self.engine_mode() == RuleEngineMode::Off {
                return Ok(());
            }

            let rule = &rules[idx];

            // ctl:ruleRemoveById or ctl:ruleRemoveByTag excluded this rule for
            // this transaction. Skip it as though it were not in the ruleset --
            // including its chain links, which cannot fire without their
            // starter. A link is not asked: in ModSecurity a chain is removed
            // by its starter's id and tags, and a link's tags (inherited from
            // SecDefaultAction) removing it alone would end the chain early and
            // make the next rule its last link.
            if !chain_state.in_chain
                && self
                    .controls
                    .is_rule_removed(rule.id.as_deref(), &rule.tags)
            {
                if rule.is_chain {
                    chain_state.reset();
                    pending_chain_actions = None;
                    idx += 1;
                    while idx < rules.len() && rules[idx - 1].is_chain {
                        idx += 1;
                    }
                    continue;
                }
                idx += 1;
                continue;
            }

            // Handle chain continuation
            if chain_state.in_chain && !rule.is_chain && rule.chain_next.is_none() {
                // End of chain, check if previous rules in chain matched
                if !chain_state.chain_matched {
                    chain_state.reset();
                    idx += 1;
                    continue;
                }
            }

            // Count mode (ctl:ruleCountById, a neblina extension): the rule is
            // evaluated and its matches reported, but no action of it runs. A
            // chain is counted as a whole when its starter is.
            let counted = if chain_state.in_chain {
                chain_counted
            } else {
                self.controls
                    .is_rule_counted(rule.id.as_deref(), &rule.tags)
            };
            if rule.is_chain && !chain_state.in_chain {
                chain_counted = counted;
            }

            // Evaluate rule
            let outcome = if self.profile.is_some() {
                let mut timing = RuleProfile::default();
                let start = Instant::now();
                let outcome = self.evaluate_rule(rule, &mut cache, Some(&mut timing));
                timing.total_ns = nanos(start.elapsed());
                timing.evaluations = 1;
                if let Some(profile) = self.profile.as_mut() {
                    profile.add_rule(phase, idx, &timing);
                }
                outcome?
            } else {
                self.evaluate_rule(rule, &mut cache, None)?
            };
            let matched = outcome.matched;
            let captures = outcome.captures;

            if matched {
                // Execute actions
                let mut action_result = execute_actions(&rule.actions, None, &captures);
                if counted {
                    // Report the match, run nothing else.
                    action_result.setvar_ops.clear();
                    action_result.control_ops.clear();
                    action_result.disruptive = None;
                    action_result.flow = FlowOutcome::Continue;
                }
                // The rule's `capture` and `setvar`s run once per matched
                // variable, in order, with TX:0..9 and MATCHED_VAR set to that
                // match: `setvar:tx.h_%{tx.0}=1` makes one variable per match.
                // MATCHED_VARS is scoped to the current rule in ModSecurity, so
                // it is replaced, not appended to, and ends up holding every
                // variable this rule matched; MATCHED_VAR is the last one.
                let setvar_ops = std::mem::take(&mut action_result.setvar_ops);
                self.matched_vars.clear();
                if outcome.matches.is_empty() {
                    // A SecAction: no variable, the setvars run once.
                    for op in &setvar_ops {
                        self.apply_setvar(op);
                    }
                }
                let recorded_before = self.matched_data.len();
                // A link's matches are recorded under the id of its chain.
                let (record_id, link) = match chain_state.chain_start {
                    Some(start) if chain_state.in_chain => (&rules[start].id, idx - start),
                    _ => (&rule.id, 0),
                };
                let captured = rule.capture;
                for (var, caps) in &outcome.matches {
                    if captured {
                        self.store_captures(var.portion.clone(), caps);
                    }
                    self.matched_vars
                        .push((var.name.clone(), var.value.clone()));
                    let record = MatchedData {
                        rule_id: record_id.clone(),
                        link,
                        captured,
                        variable: var.name.clone(),
                        value: kept_for_the_record(&var.value),
                        matched_portion: var.portion.as_deref().map(kept_for_the_record),
                    };
                    // What is kept to explain a match is bounded: a rule that
                    // matches every value of a large body would otherwise
                    // leave a copy of the body behind, and the next rule
                    // another. The first matches and the latest are kept.
                    if self.matched_data.len() - recorded_before < MATCHED_DATA_PER_RULE {
                        self.matched_data.push(record);
                    } else if let Some(latest) = self.matched_data.last_mut() {
                        *latest = record;
                    }
                    for op in &setvar_ops {
                        self.apply_setvar(op);
                    }
                }

                // Track matched rule. A chain is one logical rule identified
                // by its starter: it is reported only once every link has
                // matched (below), not when the starter alone does.
                if !rule.is_chain && !chain_state.in_chain {
                    if let Some(ref id) = rule.id {
                        self.matched_rules.push(id.clone());
                    }
                }

                if rule.is_chain {
                    // A link that expects more links after it. Its `setvar`s
                    // took effect above, as in ModSecurity: CRS writes a value
                    // in the starter and reads it in the next link. Disruptive,
                    // flow and metadata actions wait until the whole chain has
                    // matched, so they are held with the starter's result.
                    if !chain_state.in_chain {
                        chain_state.start_chain(idx);
                        pending_chain_actions = Some(action_result);
                    }
                    chain_state.continue_chain(true, &captures);
                    idx += 1;
                    continue;
                }

                // Either a standalone rule, or the final link of a chain that
                // has now matched in full. A completed chain executes the
                // starter's actions, not the last link's.
                let fired_id = if chain_state.in_chain {
                    chain_state.chain_start.and_then(|i| rules[i].id.clone())
                } else {
                    rule.id.clone()
                };
                // A `SecRuleUpdateActionById`'s `setvar`s run once the rule,
                // with its whole chain, has matched
                // (`executeActionsAfterFullMatch`, `src/rule_with_actions.cc`).
                if !counted {
                    let acting = match chain_state.chain_start {
                        Some(start) if chain_state.in_chain => &rules[start],
                        _ => rule,
                    };
                    for op in &acting.full_match_setvars {
                        self.apply_setvar(op);
                    }
                }
                let action_result = if chain_state.in_chain {
                    if let Some(ref id) = fired_id {
                        self.matched_rules.push(id.clone());
                    }
                    // The last link's own `setvar`s (CRS puts the anomaly score
                    // increments there) ran above; the starter's held actions
                    // take over for the disruptive and flow part.
                    let mut last = action_result;
                    // Its `ctl` overrides run now: in ModSecurity a link's
                    // non-disruptive actions run when the link matches, and
                    // exclusion rules (the CRS plugins, generated overlays)
                    // put `ctl:ruleRemoveById` on the last link, after the
                    // path and method conditions.
                    for ctl in &std::mem::take(&mut last.control_ops) {
                        self.controls.apply(CtlDirective::parse(ctl));
                    }
                    chain_state.reset();
                    pending_chain_actions.take().unwrap_or(last)
                } else {
                    action_result
                };

                // Apply ctl: overrides before the disruptive action below, so
                // that ctl:ruleEngine=DetectionOnly on the same rule governs
                // whether that rule blocks.
                for ctl in &action_result.control_ops {
                    self.controls.apply(CtlDirective::parse(ctl));
                }

                // Handle flow control
                match action_result.flow {
                    FlowOutcome::Chain => {
                        if !chain_state.in_chain {
                            chain_state.start_chain(idx);
                        }
                        chain_state.continue_chain(true, &captures);
                    }
                    FlowOutcome::Skip(n) => {
                        skip_count = n;
                    }
                    FlowOutcome::SkipAfter(marker) => {
                        skip_after = Some(marker);
                    }
                    FlowOutcome::Continue => {}
                }

                // Handle disruptive action
                if let Some(outcome) = action_result.disruptive {
                    // Only apply if not in detection-only mode
                    let should_block = self.engine_mode() == RuleEngineMode::On;

                    match outcome {
                        DisruptiveOutcome::Deny(status) => {
                            if should_block {
                                let mut intervention =
                                    Intervention::deny(status, phase, fired_id.clone());
                                intervention.add_metadata(action_result.metadata);
                                self.intervention = Some(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Block => {
                            if should_block {
                                let mut intervention = Intervention::deny(
                                    self.default_status,
                                    phase,
                                    fired_id.clone(),
                                );
                                intervention.add_metadata(action_result.metadata);
                                self.intervention = Some(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Allow => {
                            self.allowed = true;
                            return Ok(());
                        }
                        DisruptiveOutcome::Redirect(url) => {
                            if should_block {
                                let mut intervention =
                                    Intervention::redirect(url, phase, fired_id.clone());
                                intervention.add_metadata(action_result.metadata);
                                self.intervention = Some(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Drop => {
                            if should_block {
                                let mut intervention = Intervention::drop(phase, fired_id.clone());
                                intervention.add_metadata(action_result.metadata);
                                self.intervention = Some(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Pass => {
                            // Continue processing
                        }
                    }
                }
            } else {
                // Rule didn't match. If it belongs to a chain, the chain as a
                // whole cannot match: drop the starter's held actions and skip
                // past the remaining links so they are never evaluated on
                // their own.
                if chain_state.in_chain || rule.is_chain {
                    chain_state.reset();
                    pending_chain_actions = None;
                    while idx < rules.len() && rules[idx].is_chain {
                        idx += 1;
                    }
                    idx += 1;
                    continue;
                }
            }

            // End chain if this is the last rule in chain
            if chain_state.in_chain && !rule.is_chain {
                chain_state.end_chain();
            }

            idx += 1;
        }

        Ok(())
    }

    /// Evaluate a single rule.
    fn evaluate_rule(
        &self,
        rule: &CompiledRule,
        cache: &mut PhaseCache,
        mut timing: Option<&mut RuleProfile>,
    ) -> Result<RuleOutcome> {
        let resolve_start = timing.is_some().then(Instant::now);
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            // MATCHED_VAR is the value the previous rule matched on. This was
            // a literal `None`, so a rule reading MATCHED_VAR could never
            // fire, however many rules had matched before it.
            self.matched_vars.last().map(|(_, value)| value.as_slice()),
            &self.matched_vars,
            &self.captures,
        );

        // Resolve variables from all specs.
        //
        // A spec in count mode (`&VAR`) contributes the *number* of matching
        // values as a single value — 0 when the variable is absent — rather than
        // the values themselves. This matches ModSecurity's `&VARIABLE` semantics
        // and is what CRS's `SecRule &TX:x "@eq 0"` initialization relies on.
        // Emitting a value even for an absent count also keeps the spec out of
        // the "resolved to nothing" early-return below, so `&x "@eq 0"` matches.
        // ctl:ruleRemoveTargetById drops individual targets from this rule for
        // this transaction. The check is hoisted so rules with no exclusion --
        // effectively all of them -- pay one comparison rather than a scan per
        // variable.
        let filter_targets =
            self.controls
                .has_target_removals(rule.id.as_deref(), &rule.tags, rule.tag_bloom);

        // The request does not change during a phase, so what a spec selects
        // from it is resolved once per phase and borrowed here (see
        // `PhaseCache`); TX and the matched variables are resolved every time.
        for (i, spec) in rule.variables.iter().enumerate() {
            cache
                .resolved
                .prepare(&resolver, spec, rule.variable_keys.get(i).copied());
        }
        let PhaseCache {
            resolved,
            transformed,
        } = cache;
        let resolved_values: &Resolved = resolved;

        // What the operator requires of a value, when that is known: the
        // classes of bytes it must hold, and its place in the phase's index of
        // literals (see `crate::prefilter`).
        let need = rule.need;
        let literal = rule
            .literal
            .and_then(|l| Some((l, self.ruleset.literals(rule.phase)?)));

        // Name, value and, for a value shared by the phase, where it is kept.
        let mut all_values: Vec<NamedValue<'_>> = Vec::new();
        let mut any_excluded = false;
        for (i, spec) in rule.variables.iter().enumerate() {
            let slot = resolved_values.slot(spec, rule.variable_keys.get(i).copied());
            let resolved: Cow<'_, [(Vec<u8>, Vec<u8>)]> = match slot {
                Some(slot) => Cow::Borrowed(resolved_values.values(slot)),
                None => Cow::Owned(resolver.resolve_unfiltered(spec)),
            };
            let mut count = 0usize;
            let mut keep = |name: &[u8]| {
                if !spec.exclusions.is_empty() && is_excluded(spec, name) {
                    return false;
                }
                if filter_targets
                    && self.controls.is_target_removed(
                        rule.id.as_deref(),
                        &rule.tags,
                        rule.tag_bloom,
                        spec,
                        name,
                    )
                {
                    any_excluded = true;
                    return false;
                }
                count += 1;
                // In count mode only the number is used.
                !spec.count_mode
            };
            match resolved {
                Cow::Borrowed(values) => {
                    // A value that cannot match this rule's operator is left
                    // out here, before anything else is done with it. Only a
                    // rule whose operator runs on the values themselves has a
                    // `need` (no count, no negation), so nothing else of the
                    // rule depends on the values left out.
                    let candidates = match slot {
                        Some(slot) if self.prefilter && (need.is_some() || literal.is_some()) => {
                            Some(transformed.candidates(
                                slot,
                                &rule.transformations,
                                rule.multi_match,
                                values,
                                need.is_some(),
                                literal.map(|(_, index)| index),
                            ))
                        }
                        _ => None,
                    };
                    let mut consider = |item: usize| {
                        let (name, value) = &values[item];
                        if let Some(candidates) = &candidates {
                            if let (Some(need), Some(classes)) = (need, candidates.classes) {
                                if !need.allows(classes[item]) {
                                    return;
                                }
                            }
                            if let (Some((rule, _)), Some(hits)) = (literal, &candidates.hits) {
                                if !hits.allows(item, rule) {
                                    return;
                                }
                            }
                        }
                        if keep(name) {
                            all_values.push((
                                Cow::Borrowed(name.as_slice()),
                                Cow::Borrowed(value.as_slice()),
                                slot.map(|slot| (slot, item)),
                            ));
                        }
                    };
                    // A rule with literals looks only at the values that hold
                    // a literal of some rule, usually a few; in order, as all
                    // of them would be.
                    match candidates.as_ref().and_then(|c| c.hits.as_ref()) {
                        Some(hits) if literal.is_some() => hits
                            .with_a_literal()
                            .iter()
                            .for_each(|&i| consider(i as usize)),
                        _ => (0..values.len()).for_each(&mut consider),
                    }
                }
                Cow::Owned(values) => {
                    for (name, value) in values {
                        if keep(&name) {
                            all_values.push((Cow::Owned(name), Cow::Owned(value), None));
                        }
                    }
                }
            }
            if spec.count_mode {
                // An exclusion reduces the count, which is what a rule like
                // `SecRule &ARGS:x "@eq 0"` is asking about.
                all_values.push((
                    Cow::Owned(format!("&{:?}", spec.name).into_bytes()),
                    Cow::Owned(count.to_string().into_bytes()),
                    None,
                ));
            }
        }

        // Exclusions removed everything this rule had to test. Return before
        // the branch below: a rule stripped down to nothing is not the same as
        // a SecAction with no targets, and running the operator unconditionally
        // could match.
        if any_excluded && all_values.is_empty() {
            return Ok(RuleOutcome::no_match());
        }
        if let (Some(t), Some(start)) = (timing.as_deref_mut(), resolve_start) {
            t.resolve_ns = nanos(start.elapsed());
            t.values = all_values.len() as u64;
        }

        if all_values.is_empty() {
            // A rule with no variable specs at all (i.e. SecAction) runs its
            // operator unconditionally — this is how CRS sets up TX thresholds.
            if rule.variables.is_empty() {
                let result = rule.operator.execute(b"");
                let matched = if rule.operator_negated {
                    !result.matched
                } else {
                    result.matched
                };
                // A SecAction has no variable, so there is nothing to report
                // as the match target.
                return Ok(RuleOutcome {
                    matched,
                    captures: result.captures,
                    matches: Vec::new(),
                });
            }
            // Variables were specified but resolved to nothing (e.g. absent
            // header). ModSecurity does not run the operator when there is no
            // value to run it against, so the rule does not match -- including
            // when the operator is negated. Reporting a negated operator as a
            // match here inverts "this variable is absent" into "every request
            // matches", which is how an unimplemented variable turned CRS
            // 920100 (`REQUEST_LINE "!@rx ..."`) into a rule that denied all
            // traffic. Absence is tested with `&VAR "@eq 0"`, which resolves to
            // a count and so never reaches this branch.
            return Ok(RuleOutcome::no_match());
        }

        // If the operator argument references runtime macros (e.g.
        // `@ge %{tx.inbound_anomaly_score_threshold}`), expand them against the
        // current TX state and recompile the operator so the comparison runs
        // against the resolved value. Otherwise use the precompiled operator.
        let compile_start = timing.is_some().then(Instant::now);
        let dynamic_operator;
        let operator: &dyn Operator =
            if !rule.operand_unresolvable && rule.operator_spec.argument.contains("%{") {
                let expanded = self.expand_operator_macros(&rule.operator_spec.argument);
                dynamic_operator = compile_operator_with_bytes(rule.operator_spec.name, &expanded)?;
                dynamic_operator.as_ref()
            } else {
                rule.operator.as_ref()
            };

        // Apply transformations and match. With `multiMatch` the operator runs
        // against the value before any transformation and after each one that
        // changed it, as ModSecurity does: CRS 942500 (`t:none,t:urlDecodeUni,
        // multiMatch`) catches `/*+optimizer hint */` on the raw value, which
        // urlDecodeUni would turn into `/* optimizer hint */` and lose.
        // Every variable is tested: ModSecurity does not stop at the first
        // match, since the rule's `capture` and `setvar` run once per matched
        // variable (see `RuleOutcome::matches`).
        if let (Some(t), Some(start)) = (timing.as_deref_mut(), compile_start) {
            t.operator_compile_ns = nanos(start.elapsed());
        }
        let multi_match = rule.multi_match;
        let mut matches: Vec<(MatchedVariable, Vec<Vec<u8>>)> = Vec::new();
        for (name, value, at) in all_values {
            let transform_start = timing.is_some().then(Instant::now);
            // What the operator runs against: every step with `multiMatch`,
            // otherwise the value through the whole chain. A value the phase
            // shares is transformed once per distinct chain, not once per rule.
            let steps: Vec<Cow<'_, [u8]>>;
            let whole: [Cow<'_, [u8]>; 1];
            // A value the chain does not touch is its only step: the value.
            let untouched = multi_match
                && match (at, &value) {
                    (Some(at), Cow::Borrowed(shared)) => {
                        transformed.untouched(at, &rule.transformations, shared)
                    }
                    _ => false,
                };
            let candidates: &[Cow<'_, [u8]>] = if untouched {
                whole = [Cow::Borrowed(value.as_ref())];
                &whole
            } else if multi_match {
                steps = rule
                    .transformations
                    .apply_steps(&value)
                    .into_iter()
                    .map(Cow::Owned)
                    .collect();
                &steps
            } else {
                whole = [match (at, &value) {
                    (Some(at), Cow::Borrowed(shared)) => {
                        transformed.apply(at, &rule.transformations, shared)
                    }
                    _ => rule.transformations.apply(&value),
                }];
                &whole
            };
            if let (Some(t), Some(start)) = (timing.as_deref_mut(), transform_start) {
                t.transform_ns += nanos(start.elapsed());
            }
            for candidate in candidates {
                let operator_start = timing.is_some().then(Instant::now);
                let result = operator.execute(candidate);
                if let (Some(t), Some(start)) = (timing.as_deref_mut(), operator_start) {
                    t.operator_ns += nanos(start.elapsed());
                }

                let final_match = if rule.operator_negated {
                    !result.matched
                } else {
                    result.matched
                };

                if final_match {
                    let matched = MatchedVariable {
                        name: name.to_vec(),
                        // ModSecurity's MATCHED_VAR is the *variable's* value,
                        // not the portion the operator hit. The portion is
                        // reported separately, since an audit log wants both:
                        // the value to judge the match, the portion to see what
                        // triggered it.
                        value: candidate.to_vec(),
                        portion: result.matched_value,
                    };
                    matches.push((matched, result.captures));
                    break;
                }
            }
        }

        match matches.last() {
            None => Ok(RuleOutcome::no_match()),
            Some((_, captures)) => Ok(RuleOutcome {
                matched: true,
                captures: captures.clone(),
                matches,
            }),
        }
    }

    /// Publish a `capture` result as `TX:0` (the whole match) and `TX:1..TX:9`
    /// (the groups), replacing the previous rule's captures.
    fn store_captures(&mut self, full: Option<Vec<u8>>, groups: &[Vec<u8>]) {
        for i in 0..10usize {
            let key = i.to_string();
            let value = if i == 0 {
                full.clone()
            } else {
                groups.get(i - 1).cloned()
            };
            match value {
                Some(v) => self.tx.set(key, v),
                None => self.tx.delete(&key),
            }
        }
        self.captures = groups.to_vec();
    }

    /// Expand `%{...}` macros in an operator argument or a `setvar` against
    /// the transaction: `tx.*` (with the `capture` slots `tx.0`..`tx.9`),
    /// `MATCHED_VAR`, `MATCHED_VAR_NAME`, `REMOTE_ADDR`, `request_headers.<name>`
    /// and `args.<name>`. An unresolved macro expands to the empty string,
    /// matching ModSecurity behaviour.
    fn expand_operator_macros(&self, arg: &str) -> Vec<u8> {
        // What a macro expands to is request data, so bytes; the text around
        // it is the rule's.
        let mut out = Vec::with_capacity(arg.len());
        let mut last = 0;
        for caps in operand_macro::PATTERN.captures_iter(arg) {
            let whole = caps.get(0).expect("group 0 always participates");
            out.extend_from_slice(&arg.as_bytes()[last..whole.start()]);
            last = whole.end();
            let value: Vec<u8> = match OperandMacro::parse(&caps[1]) {
                Some(OperandMacro::MatchedVar) => self
                    .matched_vars
                    .last()
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default(),
                Some(OperandMacro::MatchedVarName) => self
                    .matched_vars
                    .last()
                    .map(|(n, _)| n.clone())
                    .unwrap_or_default(),
                Some(OperandMacro::RemoteAddr) => self.request.client_ip.clone().into_bytes(),
                Some(OperandMacro::Tx(name)) => first_value(self.tx.get(name)),
                Some(OperandMacro::RequestHeader(name)) => {
                    first_value(self.request.headers.get(name.to_ascii_lowercase()))
                }
                Some(OperandMacro::Arg(name)) => first_value(
                    self.request
                        .args_get
                        .get(name)
                        .or_else(|| self.request.args_post.get(name)),
                ),
                None => Vec::new(),
            };
            out.extend_from_slice(&value);
        }
        out.extend_from_slice(&arg.as_bytes()[last..]);
        out
    }

    /// Apply a setvar operation. Macros are expanded in the value
    /// (`+%{tx.critical_anomaly_score}`) and in the name
    /// (`tx.header_name_%{tx.0}`), here, where TX state is available.
    fn apply_setvar(&mut self, op: &SetVarOp) {
        let name = if op.name.contains("%{") {
            self.expand_operator_macros(&op.name)
        } else {
            op.name.clone().into_bytes()
        };
        match &op.operation {
            SetVarOperation::Macro(raw) => {
                // The operation is the rule's (`=`, `=+`, `=-`); only the
                // operand is expanded, so a request cannot choose it.
                if let Some(operand) = raw.strip_prefix('+') {
                    let delta = leading_int(&self.expand_operator_macros(operand));
                    self.tx.increment(&name, delta);
                } else if let Some(operand) = raw.strip_prefix('-') {
                    let delta = leading_int(&self.expand_operator_macros(operand));
                    self.tx.decrement(&name, delta);
                } else {
                    let value = self.expand_operator_macros(raw);
                    self.tx.set(name.clone(), value);
                }
            }
            SetVarOperation::Set(value) => self.tx.set(name.clone(), value.clone()),
            SetVarOperation::Increment(delta) => self.tx.increment(&name, *delta),
            SetVarOperation::Decrement(delta) => self.tx.decrement(&name, *delta),
            SetVarOperation::Delete => self.tx.delete(&name),
        }
    }
}

/// First value of a collection lookup, or nothing.
fn first_value(values: Option<Vec<&[u8]>>) -> Vec<u8> {
    values
        .and_then(|v| v.first().map(|s| s.to_vec()))
        .unwrap_or_default()
}

/// A `setvar` operand as libmodsecurity reads it (`stoi`, or 0 when that
/// fails): leading whitespace, an optional sign, then digits up to the first
/// character that is not one.
fn leading_int(operand: &[u8]) -> i64 {
    let s = operand.trim_ascii_start();
    let digits = s
        .strip_prefix(b"+")
        .or_else(|| s.strip_prefix(b"-"))
        .unwrap_or(s);
    let end = s.len() - digits.len()
        + digits
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(digits.len());
    std::str::from_utf8(&s[..end])
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("phase", &self.phase)
            .field("has_intervention", &self.intervention.is_some())
            .field("anomaly_score", &self.anomaly_score())
            .field("matched_rules", &self.matched_rules)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::variables::Collection;

    fn make_ruleset(rules: &str) -> Arc<CompiledRuleset> {
        Arc::new(CompiledRuleset::from_string(rules).unwrap())
    }

    #[test]
    fn test_basic_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(tx.has_intervention());
        let intervention = tx.intervention().unwrap();
        assert_eq!(intervention.status, 403);
    }

    #[test]
    fn test_no_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/public/index.html", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
    }

    #[test]
    fn test_setvar() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /test" "id:1,phase:1,pass,setvar:TX.score=5"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/test/page", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
        let score = tx
            .tx()
            .get("score")
            .and_then(|v| v.first().map(|s| String::from_utf8_lossy(s).into_owned()));
        assert_eq!(score, Some("5".to_string()));
    }

    #[test]
    fn test_operator_arg_macro_ge_threshold() {
        // @ge with a %{tx.*} argument must compare against the resolved value.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.has_intervention(),
            "score 10 >= threshold 5 should block"
        );
    }

    #[test]
    fn test_operator_arg_macro_ge_below_threshold() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=3"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            !tx.has_intervention(),
            "score 3 < threshold 5 should not block"
        );
    }

    #[test]
    fn test_negated_within_macro_does_not_block_allowed() {
        // Regression for the 911100 case: a negated @within whose argument is a
        // resolvable macro must not block when the value IS in the list.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(!tx.has_intervention(), "GET is allowed, must not block");
    }

    #[test]
    fn test_negated_within_macro_blocks_disallowed() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "POST is not allowed, must block");
    }

    #[test]
    fn test_secaction_sets_tx_and_macro_resolves() {
        // CRS-style: SecAction (no variables) seeds a TX threshold that a later
        // rule's operator macro resolves against.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let threshold = tx
            .tx()
            .get("threshold")
            .and_then(|v| v.first().map(|s| String::from_utf8_lossy(s).into_owned()));
        assert_eq!(
            threshold,
            Some("5".to_string()),
            "SecAction setvar must apply"
        );
        assert!(tx.has_intervention(), "10 >= 5 should block");
    }

    #[test]
    fn test_request_header_named_selector_matches() {
        // REQUEST_HEADERS:User-Agent must match regardless of header-name case.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("User-Agent", "sqlmap/1.0").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "User-Agent selector should match");
    }

    #[test]
    fn test_setvar_value_macro_accumulates() {
        // CRS-style score accumulation: setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'
        // must add the resolved delta (5), and twice must yield 10.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.critical_anomaly_score=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
            SecRule REQUEST_URI "@contains /" "id:3,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| String::from_utf8_lossy(s).into_owned()));
        assert_eq!(
            score,
            Some("10".to_string()),
            "two +5 macro increments should total 10"
        );
    }

    #[test]
    fn test_setvar_value_macro_unresolved_is_noop() {
        // An unresolved macro delta must not silently increment by 1.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.missing}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| String::from_utf8_lossy(s).into_owned()));
        assert_eq!(
            score,
            Some("0".to_string()),
            "unresolved macro increment should be a no-op"
        );
    }

    #[test]
    fn test_detection_only_mode() {
        let _ruleset = make_ruleset(
            r#"
            SecRuleEngine DetectionOnly
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(
            Arc::new(
                CompiledRuleset::from_string(
                    r#"
                SecRuleEngine DetectionOnly
                SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
            "#,
                )
                .unwrap(),
            ),
            403,
        );
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        // Should match but not block
        assert!(!tx.has_intervention());
        assert!(tx.matched_rules().contains(&"1".to_string()));
    }

    #[test]
    fn chain_starter_is_not_reported_when_a_later_link_fails() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:100,phase:1,deny,chain"
                SecRule REQUEST_HEADERS:User-Agent "@contains evil" "t:none"
            SecRule REQUEST_URI "@contains /admin" "id:200,phase:1,pass"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/admin", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("User-Agent", "friendly").unwrap();
        tx.process_request_headers().unwrap();
        assert!(!tx.has_intervention());
        assert_eq!(tx.matched_rules(), &["200".to_string()]);
    }

    #[test]
    fn completed_chain_is_reported_and_blocks_under_the_starter_id() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:100,phase:1,deny,chain"
                SecRule REQUEST_HEADERS:User-Agent "@contains evil" "t:none"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/admin", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("User-Agent", "evil bot").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), &["100".to_string()]);
        let intervention = tx.intervention().expect("chain blocks");
        assert_eq!(intervention.rule_ids, vec!["100".to_string()]);
    }

    fn tx_var(tx: &Transaction, key: &str) -> Option<String> {
        tx.tx()
            .get(key)
            .and_then(|v| v.first().map(|s| String::from_utf8_lossy(s).into_owned()))
    }

    #[test]
    fn capture_publishes_the_match_and_groups_as_tx_0_to_9() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@rx ^/(\w+)/(\w+)" "id:1,phase:1,pass,capture,setvar:tx.first=%{tx.1}"
            SecRule REQUEST_URI "@rx ^/(\w+)" "id:3,phase:1,pass"
            SecRule TX:2 "@rx ^second$" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/first/second", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx_var(&tx, "0"), Some("/first/second".to_string()));
        assert_eq!(tx_var(&tx, "1"), Some("first".to_string()));
        assert_eq!(tx_var(&tx, "first"), Some("first".to_string()));
        assert!(
            tx.has_intervention(),
            "TX:2 holds the second group; rule 3 has no capture"
        );
    }

    #[test]
    fn chain_links_apply_setvar_as_they_match_and_the_last_link_scores() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_HEADERS:Content-Type "@rx ^[^;\s]+" "id:1,phase:1,pass,capture,setvar:'tx.ct=|%{tx.0}|',chain"
                SecRule TX:ct "!@within |text/plain|" "setvar:tx.score=+5"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "my/type; charset=utf-8")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(tx.matched_rules(), &["1".to_string()]);
        assert_eq!(tx_var(&tx, "ct"), Some("|my/type|".to_string()));
        assert_eq!(tx_var(&tx, "score"), Some("5".to_string()));
    }

    #[test]
    fn the_last_chain_link_applies_its_ctl_when_the_chain_matches() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_FILENAME "@streq /api/inventory" "id:10,phase:1,pass,nolog,chain"
                SecRule REQUEST_METHOD "@pm GET" "t:none,ctl:ruleRemoveById=20"
            SecRule ARGS "@contains evil" "id:20,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset.clone(), 403);
        tx.process_uri("/api/inventory?q=evil", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            !tx.has_intervention(),
            "the chain matched: rule 20 is removed"
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/api/inventory?q=evil", "POST", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.has_intervention(),
            "the method link failed: rule 20 still runs"
        );
    }

    #[test]
    fn macros_resolve_matched_var_request_headers_and_setvar_names() {
        let ruleset = make_ruleset(
            r#"
            SecRule ARGS:q "@contains evil" "id:1,phase:2,pass,setvar:'tx.seen_%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
            SecRule TX:/^seen_/ "!@endsWith %{request_headers.host}" "id:2,phase:2,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/?q=evil-payload", "GET", "HTTP/1.1")
            .unwrap();
        tx.add_request_header("Host", "example.com").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx_var(&tx, "seen_args:q"), Some("evil-payload".to_string()));
        assert!(
            tx.has_intervention(),
            "evil-payload does not end with example.com"
        );
    }

    #[test]
    fn tx_regex_selection_is_case_insensitive_like_tx_keys() {
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,setvar:tx.multipart_headers_content_types_0=text/plain"
            SecRule TX:/MULTIPART_HEADERS_CONTENT_TYPES_*/ "@contains text/plain" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention());
    }

    #[test]
    fn response_status_is_visible_to_response_phase_rules() {
        let ruleset = make_ruleset(
            r#"
            SecRule RESPONSE_STATUS "@rx ^5\d{2}$" "id:950100,phase:3,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.set_response_status(500);
        tx.add_response_header("Content-Type", "text/html").unwrap();
        tx.process_response_headers().unwrap();
        assert!(
            tx.has_intervention(),
            "RESPONSE_STATUS 500 matches ^5\\d{{2}}$"
        );
        assert_eq!(tx.matched_rules(), &["950100".to_string()]);
    }

    /// A response through phases 3 and 4 with this `Content-Type` (none: no header).
    fn respond(
        ruleset: Arc<CompiledRuleset>,
        content_type: Option<&str>,
        body: &str,
    ) -> Transaction {
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.set_response_status(200);
        if let Some(ct) = content_type {
            tx.add_response_header("Content-Type", ct).unwrap();
        }
        tx.process_response_headers().unwrap();
        tx.append_response_body(body.as_bytes()).unwrap();
        tx.process_response_body().unwrap();
        tx
    }

    #[test]
    fn response_bodies_of_the_listed_media_types_only_are_inspected() {
        let ruleset = make_ruleset(
            r#"
            SecResponseBodyMimeType text/plain text/html
            SecResponseBodyMimeType "text/xml"
            SecRule RESPONSE_BODY "@contains secret" "id:951100,phase:4,deny"
        "#,
        );
        for ct in [
            "text/html",
            "TEXT/HTML; charset=UTF-8",
            "text/plain ;x=y",
            "text/xml",
            "application/json, text/html",
        ] {
            let tx = respond(Arc::clone(&ruleset), Some(ct), "the secret");
            assert!(tx.has_intervention(), "{ct} is listed");
        }
        for ct in [Some("application/json"), Some("text/htmlx"), Some(""), None] {
            let tx = respond(Arc::clone(&ruleset), ct, "the secret");
            assert!(!tx.has_intervention(), "{ct:?} is not listed");
            assert!(!tx.inspects_response_body());
            assert!(tx.response.body.is_empty(), "{ct:?}: the body is not kept");
        }
    }

    #[test]
    fn without_the_directive_every_response_body_is_inspected() {
        let ruleset =
            make_ruleset(r#"SecRule RESPONSE_BODY "@contains secret" "id:951100,phase:4,deny""#);
        assert!(ruleset.response_body_mime_types().is_none());
        for ct in [Some("application/json"), Some("image/png"), None] {
            assert!(
                respond(Arc::clone(&ruleset), ct, "the secret").has_intervention(),
                "{ct:?}"
            );
        }
    }

    #[test]
    fn an_unlisted_response_skips_the_whole_of_phase_4() {
        // libmodsecurity v3 returns before evaluating the phase: a phase 4 rule
        // that does not read the body does not run either.
        let ruleset = make_ruleset(
            r#"
            SecResponseBodyMimeType text/html
            SecRule RESPONSE_STATUS "@eq 200" "id:959100,phase:4,deny"
        "#,
        );
        assert!(respond(Arc::clone(&ruleset), Some("text/html"), "").has_intervention());
        assert!(!respond(ruleset, Some("application/json"), "").has_intervention());
    }

    #[test]
    fn clear_empties_the_list_and_later_directives_add_to_it() {
        let only_json = make_ruleset(
            r#"
            SecResponseBodyMimeType text/html
            SecResponseBodyMimeTypesClear
            SecResponseBodyMimeType application/json
        "#,
        );
        assert!(only_json.inspects_response_body(Some(b"application/json")));
        assert!(!only_json.inspects_response_body(Some(b"text/html")));
        let none =
            make_ruleset("SecResponseBodyMimeType text/html\nSecResponseBodyMimeTypesClear\n");
        assert_eq!(none.response_body_mime_types().map(|t| t.len()), Some(0));
        assert!(!none.inspects_response_body(Some(b"text/html")));
    }
}

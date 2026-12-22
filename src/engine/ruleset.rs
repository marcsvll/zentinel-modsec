//! Compiled ruleset for efficient rule matching.

use crate::actions::{execute_actions, SetVarOp};
use crate::error::{Result, SourceLocation};
use crate::operators::{compile_operator, NoMatchOperator, Operator};
use crate::parser::{
    Action, DataAction, Directive, DisruptiveAction, FlowAction, MetadataAction, OperatorName,
    OperatorSpec, Parser, RuleEngineMode as ParserRuleEngineMode, RuleIdSelector, Selection,
    UpdateTargetById, UpdateTargetByMetadata, VariableName, VariableSpec, XmlTarget,
};
use crate::prefilter::Need;
use crate::transformations::{TransformationPipeline, UnicodeMap};

use super::operand_macro;
use super::phase::Phase;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// A parsed SecRule ready for execution.
#[derive(Clone)]
pub struct CompiledRule {
    /// Rule ID.
    pub id: Option<String>,
    /// Rule phase.
    pub phase: Phase,
    /// Variable specifications.
    pub variables: Vec<VariableSpec>,
    /// Compiled operator.
    pub operator: Arc<dyn Operator>,
    /// Original operator specification (retained for runtime macro expansion).
    pub operator_spec: OperatorSpec,
    /// Whether operator is negated.
    pub operator_negated: bool,
    /// Whether a numeric operator's argument holds a macro the engine cannot
    /// resolve. `operator` then never matches and the argument is not
    /// expanded. Decided at load time, so evaluation only tests this flag.
    pub operand_unresolvable: bool,
    /// Transformation pipeline.
    pub transformations: TransformationPipeline,
    /// Actions to execute on match.
    pub actions: Vec<Action>,
    /// The rule's `tag:` values, for `ctl:ruleRemoveTargetByTag`.
    pub tags: Vec<String>,
    /// Whether this rule is part of a chain.
    pub is_chain: bool,
    /// Index of next rule in chain (if any).
    pub chain_next: Option<usize>,
    /// What a value must hold for the operator to match it, when the rule can
    /// be prefiltered (see [`crate::prefilter`]): a plain operator, not
    /// negated, without a macro or a count.
    pub need: Option<Need>,
    /// The rule's place in its phase's [`LiteralIndex`], when its operator
    /// says which literals a matching value contains.
    pub literal: Option<u16>,
    /// The rule carries `multiMatch`. Worked out once from `actions`, which
    /// do not change after compilation: `evaluate_rule` asks for every rule.
    pub multi_match: bool,
    /// The rule carries `capture`, likewise.
    pub capture: bool,
    /// The `setvar` actions a `SecRuleUpdateActionById` adds. ModSecurity v3
    /// runs them once the rule, with its whole chain, has matched, rather than
    /// for each value the rule matched as it does the rule's own.
    pub full_match_setvars: Vec<SetVarOp>,
    /// [`super::control::tag_bloom`] of `tags`.
    pub tag_bloom: u64,
    /// One key per entry of `variables`: the same key for the same variable
    /// and selection across the ruleset, so that the phase's cache of
    /// resolved values finds a spec by index rather than by comparing it with
    /// every spec resolved so far. Empty until compilation ends.
    pub variable_keys: Vec<u32>,
}

/// The literals of every rule of a phase that has some, in one automaton: one
/// pass over a value says which of those rules it can match.
pub struct LiteralIndex {
    automaton: aho_corasick::AhoCorasick,
    /// For each pattern of the automaton, the rule ([`CompiledRule::literal`])
    /// it belongs to.
    owner: Vec<u16>,
    rules: usize,
}

impl LiteralIndex {
    /// How many 64-bit words a set of this index's rules takes.
    pub fn words(&self) -> usize {
        self.rules.div_ceil(64)
    }

    /// Set, in `set` (of [`words`](Self::words) words), the rules one of whose
    /// literals `value` contains, compared without regard to ASCII case.
    pub fn scan(&self, value: &[u8], set: &mut [u64]) {
        for found in self.automaton.find_overlapping_iter(value) {
            let rule = usize::from(self.owner[found.pattern().as_usize()]);
            set[rule / 64] |= 1 << (rule % 64);
        }
    }
}

/// Give every rule that can be prefiltered its [`Need`] and its place in the
/// phase's [`LiteralIndex`] (see [`crate::prefilter`]). A negated operator
/// matches what the pattern does not; a macro makes the operand per request; a
/// count is not a value of the request: such rules get neither and run on
/// every value. Done last, once the targets are final.
/// Gives every distinct (variable, selection) of the ruleset a key, after
/// `SecRuleUpdateTargetById` has made the variables final.
fn key_variables(ruleset: &mut CompiledRuleset) {
    let mut keys: HashMap<(VariableName, Option<Selection>), u32> = HashMap::new();
    for rules in ruleset.rules.by_phase.values_mut() {
        for rule in rules.iter_mut() {
            rule.variable_keys = rule
                .variables
                .iter()
                .map(|v| {
                    let next = u32::try_from(keys.len()).unwrap_or(u32::MAX);
                    *keys.entry((v.name, v.selection.clone())).or_insert(next)
                })
                .collect();
        }
    }
}

fn index_prefilter(ruleset: &mut CompiledRuleset) {
    for (phase, rules) in ruleset.rules.by_phase.iter_mut() {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut owner: Vec<u16> = Vec::new();
        let mut indexed = 0u16;
        for rule in rules.iter_mut() {
            let prefilterable = !rule.operator_negated
                && !rule.operator_spec.argument.contains("%{")
                && !rule.variables.is_empty()
                && !rule.variables.iter().any(|v| v.count_mode);
            if !prefilterable {
                continue;
            }
            rule.need = rule.operator.need();
            let Some(literals) = rule.operator.literals() else {
                continue;
            };
            // An empty literal is in every value: nothing to look for.
            if literals.is_empty() || literals.iter().any(Vec::is_empty) || indexed == u16::MAX {
                continue;
            }
            rule.literal = Some(indexed);
            owner.extend(std::iter::repeat_n(indexed, literals.len()));
            patterns.extend(literals);
            indexed += 1;
        }
        if patterns.is_empty() {
            continue;
        }
        match aho_corasick::AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&patterns)
        {
            Ok(automaton) => {
                ruleset.rules.literals.insert(
                    *phase,
                    LiteralIndex {
                        automaton,
                        owner,
                        rules: usize::from(indexed),
                    },
                );
            }
            // Without the automaton the rules run on every value, as before.
            Err(_) => rules.iter_mut().for_each(|rule| rule.literal = None),
        }
    }
}

impl std::fmt::Debug for CompiledRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRule")
            .field("id", &self.id)
            .field("phase", &self.phase)
            .field("variables", &self.variables)
            .field("operator_negated", &self.operator_negated)
            .field("is_chain", &self.is_chain)
            .finish()
    }
}

/// Rules grouped by phase for efficient processing.
pub struct Rules {
    /// Rules organized by phase.
    by_phase: HashMap<Phase, Vec<CompiledRule>>,
    /// Markers for skipAfter, as the index the marker occupies in *each*
    /// phase's rule list. A marker separates rules in every phase, not only in
    /// the phase of the rules written around it, so a phase-2 `skipAfter` must
    /// be able to resume at the phase-2 position of the same marker.
    markers: HashMap<String, HashMap<Phase, usize>>,
    /// Per phase, the literals of its rules (see [`LiteralIndex`]).
    literals: HashMap<Phase, LiteralIndex>,
}

impl Rules {
    /// Create empty rules.
    pub fn new() -> Self {
        Self {
            by_phase: HashMap::new(),
            literals: HashMap::new(),
            markers: HashMap::new(),
        }
    }

    /// Add a rule to a specific phase.
    pub fn add(&mut self, phase: Phase, rule: CompiledRule) {
        self.by_phase.entry(phase).or_default().push(rule);
    }

    /// Record a marker at the current end of every phase's rule list.
    pub fn add_marker(&mut self, name: String) {
        let positions = Phase::ALL
            .iter()
            .map(|&phase| (phase, self.by_phase.get(&phase).map_or(0, |v| v.len())))
            .collect();
        self.markers.insert(name, positions);
    }

    /// Get rules for a phase.
    pub fn for_phase(&self, phase: Phase) -> &[CompiledRule] {
        self.by_phase
            .get(&phase)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Get a marker's position within one phase.
    pub fn marker(&self, name: &str, phase: Phase) -> Option<usize> {
        self.markers.get(name).and_then(|p| p.get(&phase)).copied()
    }

    /// Get total rule count.
    pub fn count(&self) -> usize {
        self.by_phase.values().map(|v| v.len()).sum()
    }
}

impl Default for Rules {
    fn default() -> Self {
        Self::new()
    }
}

/// A fully compiled ruleset ready for transaction processing.
pub struct CompiledRuleset {
    /// Compiled rules.
    rules: Rules,
    /// Rule engine mode.
    engine_mode: RuleEngineMode,
    /// The media types whose response body is inspected
    /// (`SecResponseBodyMimeType`); `None` when no directive set them, and then
    /// every response body is.
    response_body_mime_types: Option<BTreeSet<String>>,
    /// The rules a `SecRuleUpdateActionById` left without their blocking
    /// action.
    disarmed: Vec<DisarmedRule>,
}

/// A rule a `SecRuleUpdateActionById` left without its blocking action, as
/// ModSecurity v3 runs the update (`SecRuleUpdateActionById 949110 "nolog"`
/// stops the CRS's blocking rule from blocking). Loading warns; an embedding
/// may refuse it.
#[derive(Debug, Clone)]
pub struct DisarmedRule {
    /// The rule.
    pub rule_id: u64,
    /// The SecLang name of the rule's disruptive action before the update
    /// (`deny`, `drop`, `redirect`, `block`; `pass` or `none` for a rule an
    /// `allow` was given).
    pub action: &'static str,
    /// How, as a clause after "SecRuleUpdateActionById": the update has no
    /// disruptive action, or the one that runs (its last, `block` resolved
    /// through `SecDefaultAction`) does not block or is an `allow`.
    pub reason: String,
    /// The directives taking part: those with an action other than a
    /// transformation.
    pub directives: Vec<UpdateDirective>,
}

/// A `SecRuleUpdateActionById` taking part in an update.
#[derive(Debug, Clone)]
pub struct UpdateDirective {
    /// Where it was written.
    pub location: SourceLocation,
    /// The comment on the line right above it, `#` included, as the parser
    /// counts lines, if that line is one.
    pub comment_above: Option<String>,
}

/// Rule engine operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleEngineMode {
    /// Rules are enabled and will block.
    #[default]
    On,
    /// Rules are enabled but will only detect.
    DetectionOnly,
    /// Rules are disabled.
    Off,
}

impl CompiledRuleset {
    /// Create an empty ruleset.
    pub fn new() -> Self {
        Self {
            rules: Rules::new(),
            engine_mode: RuleEngineMode::default(),
            response_body_mime_types: None,
            disarmed: Vec::new(),
        }
    }

    /// Load and compile rules from a file.
    pub fn from_file(path: &str) -> Result<Self> {
        let mut parser = Parser::new();
        parser.parse_file(std::path::Path::new(path))?;
        Self::compile(parser.into_directives())
    }

    /// Load and compile rules from a string.
    pub fn from_string(rules: &str) -> Result<Self> {
        let mut parser = Parser::new();
        parser.parse(rules)?;
        Self::compile(parser.into_directives())
    }

    /// Compile parsed directives into a ruleset.
    pub fn compile(directives: Vec<Directive>) -> Result<Self> {
        let mut ruleset = Self::new();
        let mut pending_chain: Option<(Phase, usize)> = None;

        // Report ctl: directives this engine cannot honour, once, at load time.
        //
        // This is a warning rather than an error on purpose: CRS ships
        // ctl:requestBodyProcessor=JSON and ctl:auditLogParts, so rejecting
        // them would make CRS unloadable. But an operator has to be told at
        // startup, because the alternative -- finding out from a rule that
        // never fired -- is the failure this reporting exists to prevent.
        report_unsupported_controls(&directives);

        // Static removals and target updates are applied against the
        // whole ruleset, wherever they are declared (like ModSecurity, which
        // consults them when a rule is evaluated). Removals are resolved up
        // front so removed rules are never compiled; target updates are
        // applied after the compile loop.
        let excluded = excluded_rules(&directives);
        // SecUnicodeMapFile configures t:urlDecodeUni for every rule, wherever
        // the directive stands; the last one wins. A file that cannot be read,
        // or that lacks the code page, is a load error: the rules would
        // otherwise decode differently from what the configuration says.
        let mut unicode_map: Option<Arc<UnicodeMap>> = None;
        for directive in &directives {
            if let Directive::SecUnicodeMapFile { path, code_page } = directive {
                let bytes = std::fs::read(path).map_err(|e| crate::error::Error::Config {
                    message: format!("SecUnicodeMapFile {}: {e}", path.display()),
                })?;
                let map = UnicodeMap::parse(&String::from_utf8_lossy(&bytes), *code_page)
                    .ok_or_else(|| crate::error::Error::Config {
                        message: format!(
                            "SecUnicodeMapFile {}: no mapping for code page {code_page}",
                            path.display()
                        ),
                    })?;
                unicode_map = Some(Arc::new(map));
            }
        }
        let mut target_updates: Vec<TargetUpdate> = Vec::new();
        let mut unresolvable_operands: BTreeMap<String, usize> = BTreeMap::new();
        // `SecRuleUpdateActionById` is applied once every rule is compiled,
        // as it may name a rule written after it. It needs the defaults each
        // rule inherited, so they are followed while compiling.
        let action_updates = collect_action_updates(&directives);
        let mut defaults: HashMap<Phase, Vec<Action>> = HashMap::new();
        let mut updated_rules: Vec<UpdatedRule> = Vec::new();

        for (directive, excluded) in directives.into_iter().zip(excluded) {
            if excluded {
                continue;
            }
            match directive {
                Directive::SecRuleEngine(mode) => {
                    ruleset.engine_mode = match mode {
                        ParserRuleEngineMode::On => RuleEngineMode::On,
                        ParserRuleEngineMode::Off => RuleEngineMode::Off,
                        ParserRuleEngineMode::DetectionOnly => RuleEngineMode::DetectionOnly,
                    };
                }
                Directive::SecRule(rule) => {
                    // A chained rule inherits the phase of its chain starter.
                    // ModSecurity does not allow a `phase` action on
                    // continuation rules, so deriving it from the rule's own
                    // actions would drop every continuation into the default
                    // phase and split the chain across two phases.
                    let phase = match pending_chain {
                        Some((chain_phase, _)) => chain_phase,
                        None => extract_phase(&rule.actions),
                    };
                    let id = extract_id(&rule.actions);
                    let is_chain = has_chain(&rule.actions);

                    let transformations =
                        extract_transformations(&rule.actions, unicode_map.as_ref())?;

                    report_unimplemented_variables(&rule.variables, &id);

                    reject_macro_in_compiled_operand(&rule.operator, &id)?;
                    let operator_spec = rule.operator.clone();
                    let operand_unresolvable =
                        note_unresolvable_operand(&rule.operator, &mut unresolvable_operands);
                    let (operator, operator_negated) = if operand_unresolvable {
                        // Negation is kept: before numeric operators read an
                        // empty argument as 0 this operand was never compared,
                        // so `!@gt %{env.x}` matched, and it still does.
                        let never: Arc<dyn Operator> = Arc::new(NoMatchOperator);
                        (never, rule.operator.negated)
                    } else {
                        compile_operator_reporting(&rule.operator, &id)?
                    };

                    let tags = own_tags(&rule.actions);
                    let compiled = CompiledRule {
                        id,
                        phase,
                        need: None,
                        literal: None,
                        variables: rule.variables,
                        operator,
                        operator_negated,
                        operand_unresolvable,
                        operator_spec,
                        transformations,
                        multi_match: has_action(&rule.actions, |a| {
                            matches!(a, Action::Flow(FlowAction::MultiMatch))
                        }),
                        capture: has_action(&rule.actions, |a| {
                            matches!(a, Action::Data(DataAction::Capture))
                        }),
                        full_match_setvars: Vec::new(),
                        actions: rule.actions,
                        tag_bloom: super::control::tag_bloom(tags.iter().map(String::as_str)),
                        variable_keys: Vec::new(),
                        tags,
                        is_chain,
                        chain_next: None,
                    };

                    let rules_for_phase = ruleset.rules.by_phase.entry(phase).or_default();
                    let idx = rules_for_phase.len();
                    note_updated_rule(
                        &compiled,
                        idx,
                        &action_updates,
                        &defaults,
                        true,
                        &mut updated_rules,
                    );
                    rules_for_phase.push(compiled);

                    // Handle chaining
                    if let Some((chain_phase, chain_idx)) = pending_chain.take() {
                        if chain_phase == phase {
                            if let Some(prev_rule) = ruleset
                                .rules
                                .by_phase
                                .get_mut(&chain_phase)
                                .and_then(|r| r.get_mut(chain_idx))
                            {
                                prev_rule.chain_next = Some(idx);
                            }
                        }
                    }

                    if is_chain {
                        pending_chain = Some((phase, idx));
                    }
                }
                Directive::SecAction(sec_action) => {
                    // SecAction is like a rule that always matches
                    let phase = extract_phase(&sec_action.actions);
                    let id = extract_id(&sec_action.actions);
                    let transformations =
                        extract_transformations(&sec_action.actions, unicode_map.as_ref())?;

                    // Create a rule with unconditional match operator
                    let operator_spec = OperatorSpec {
                        negated: false,
                        name: OperatorName::UnconditionalMatch,
                        argument: String::new(),
                    };
                    let operator = compile_operator(&operator_spec)?;
                    // `ctl:ruleRemoveByTag` and `ctl:ruleCountByTag` name a
                    // SecAction by its tags too.
                    let tags = own_tags(&sec_action.actions);

                    let compiled = CompiledRule {
                        id,
                        phase,
                        variables: vec![],
                        operator,
                        operator_negated: false,
                        operand_unresolvable: false,
                        operator_spec,
                        transformations,
                        multi_match: has_action(&sec_action.actions, |a| {
                            matches!(a, Action::Flow(FlowAction::MultiMatch))
                        }),
                        capture: has_action(&sec_action.actions, |a| {
                            matches!(a, Action::Data(DataAction::Capture))
                        }),
                        full_match_setvars: Vec::new(),
                        actions: sec_action.actions,
                        tag_bloom: super::control::tag_bloom(tags.iter().map(String::as_str)),
                        tags,
                        variable_keys: Vec::new(),
                        is_chain: false,
                        chain_next: None,
                        need: None,
                        literal: None,
                    };

                    note_updated_rule(
                        &compiled,
                        ruleset.rules.for_phase(phase).len(),
                        &action_updates,
                        &defaults,
                        false,
                        &mut updated_rules,
                    );
                    ruleset.rules.add(phase, compiled);
                }
                Directive::SecRuleUpdateTargetById(update) => {
                    // Applied after every rule is compiled: the directive may
                    // appear before or after the rule it targets, and CRS
                    // exclusion files are conventionally included last.
                    target_updates.push(TargetUpdate::Id(update));
                }
                Directive::SecRuleUpdateTargetByTag(update) => {
                    // Kept in one list with the updates by ID, in the order
                    // they were written.
                    target_updates.push(TargetUpdate::Tag(update));
                }
                Directive::SecRuleUpdateTargetByMsg(update) => {
                    target_updates.push(TargetUpdate::Msg(update));
                }
                Directive::SecDefaultAction(actions) if !action_updates.is_empty() => {
                    defaults.insert(extract_phase(&actions), actions);
                }
                Directive::SecMarker(marker) => {
                    ruleset.rules.add_marker(marker.name);
                }
                // In order, wherever they stand: each one adds, a Clear empties.
                // An empty list that was set inspects no response body.
                Directive::SecResponseBodyMimeType(types) => {
                    ruleset
                        .response_body_mime_types
                        .get_or_insert_with(BTreeSet::new)
                        .extend(types);
                }
                Directive::SecResponseBodyMimeTypesClear => {
                    ruleset.response_body_mime_types = Some(BTreeSet::new());
                }
                _ => {
                    // Other directives (SecDefaultAction, etc.) handled elsewhere
                }
            }
        }

        apply_target_updates(&mut ruleset, &target_updates);
        report_unmatched_action_updates(&action_updates, &updated_rules);
        // After the target updates: v3 selects a rule by its own tags and
        // message only (`containsTag`, `containsMsg`), not by an update's.
        // Before the prefilter: an update's transformations change what a
        // rule's operator sees.
        apply_action_updates(&mut ruleset, updated_rules, unicode_map.as_ref());
        report_unresolvable_operands(&unresolvable_operands);
        key_variables(&mut ruleset);
        index_prefilter(&mut ruleset);

        Ok(ruleset)
    }

    /// Get rules for a phase.
    pub fn rules_for_phase(&self, phase: Phase) -> &[CompiledRule] {
        self.rules.for_phase(phase)
    }

    /// The literal index of a phase, if any of its rules has literals.
    pub fn literals(&self, phase: Phase) -> Option<&LiteralIndex> {
        self.rules.literals.get(&phase)
    }

    /// Get total rule count.
    pub fn rule_count(&self) -> usize {
        self.rules.count()
    }

    /// Get engine mode.
    pub fn engine_mode(&self) -> RuleEngineMode {
        self.engine_mode
    }

    /// Whether a response with this `Content-Type` has its body inspected, as
    /// libmodsecurity v3 decides it: every body when no `SecResponseBodyMimeType`
    /// was given; otherwise only the media types listed, compared without the
    /// parameters (`; charset=...`) and case. A response without the header is
    /// not inspected once a list is set. A value that holds several types
    /// separated by commas (two `Content-Type` headers folded into one by a
    /// proxy) is inspected when any of them is listed: the side of inspecting.
    /// An embedding that knows the answer at the response headers can skip
    /// buffering the body.
    pub fn inspects_response_body(&self, content_type: Option<&[u8]>) -> bool {
        let Some(types) = &self.response_body_mime_types else {
            return true;
        };
        content_type
            .unwrap_or_default()
            .split(|&b| b == b',')
            .any(|one| {
                let media = one.split(|&b| b == b';').next().unwrap_or_default();
                types.contains(&String::from_utf8_lossy(media.trim_ascii()).to_ascii_lowercase())
            })
    }

    /// The rules a `SecRuleUpdateActionById` left without their blocking
    /// action, in the order the rules were compiled.
    pub fn disarmed_by_updates(&self) -> &[DisarmedRule] {
        &self.disarmed
    }

    /// The media types `SecResponseBodyMimeType` set, `None` when none did.
    pub fn response_body_mime_types(&self) -> Option<&BTreeSet<String>> {
        self.response_body_mime_types.as_ref()
    }

    /// Get a marker's position within one phase.
    pub fn marker(&self, name: &str, phase: Phase) -> Option<usize> {
        self.rules.marker(name, phase)
    }
}

impl Default for CompiledRuleset {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract phase from actions, defaulting to Phase 2.
fn extract_phase(actions: &[Action]) -> Phase {
    for action in actions {
        if let Action::Metadata(MetadataAction::Phase(p)) = action {
            return Phase::from_number(*p).unwrap_or(Phase::RequestBody);
        }
    }
    Phase::RequestBody // ModSecurity default
}

/// Mark the rules removed by `SecRuleRemoveById`, `SecRuleRemoveByTag` and
/// `SecRuleRemoveByMsg`, indexed like `directives`.
///
/// Like ModSecurity v3, which consults its exclusions whenever a rule is
/// evaluated, a removal applies to the whole ruleset wherever it is declared.
/// The selector is matched against the chain starter, and the continuation
/// rules are removed with it.
fn excluded_rules(directives: &[Directive]) -> Vec<bool> {
    let mut ids: Vec<&RuleIdSelector> = Vec::new();
    let mut tags = Vec::new();
    let mut msgs = Vec::new();
    for directive in directives {
        match directive {
            Directive::SecRuleRemoveById(selectors) => ids.extend(selectors),
            Directive::SecRuleRemoveByTag(tag) => tags.push(tag),
            Directive::SecRuleRemoveByMsg(msg) => msgs.push(msg),
            _ => {}
        }
    }

    let mut excluded = vec![false; directives.len()];
    if ids.is_empty() && tags.is_empty() && msgs.is_empty() {
        return excluded;
    }
    let mut child = false;
    let mut remove = false;
    for (directive, excluded) in directives.iter().zip(&mut excluded) {
        let actions = match directive {
            Directive::SecRule(rule) => &rule.actions,
            Directive::SecAction(action) => &action.actions,
            _ => continue,
        };
        if !child {
            remove = extract_id(actions)
                .and_then(|id| id.parse::<u64>().ok())
                .is_some_and(|id| ids.iter().any(|selector| selector.matches(id)))
                || actions.iter().any(
                    |a| matches!(a, Action::Metadata(MetadataAction::Tag(t)) if tags.contains(&t)),
                )
                || actions
                    .iter()
                    .rev()
                    .find_map(|a| match a {
                        Action::Metadata(MetadataAction::Msg(m)) => Some(m),
                        _ => None,
                    })
                    .is_some_and(|m| msgs.contains(&m));
        }
        *excluded = remove;
        child = has_chain(actions);
    }
    excluded
}

/// Apply `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag` and
/// `SecRuleUpdateTargetByMsg` directives to the compiled rules.
///
/// ModSecurity semantics, as CRS exclusion files rely on them:
///
/// - `SecRuleUpdateTargetById 942100 "!ARGS:password"` adds a target exclusion,
///   so the rule stops inspecting that target. The exclusion is pushed onto
///   every variable of the rule, because the resolver applies exclusions
///   per-variable when expanding collections.
/// - `SecRuleUpdateTargetById 942100 "ARGS:foo"` appends a target.
/// - `SecRuleUpdateTargetById 942100 "ARGS:foo" "ARGS:bar"` replaces the
///   `ARGS:bar` target with `ARGS:foo`.
///
/// The update applies to the rule carrying the ID, the tag or the message. For a chained
/// rule that is the chain starter, matching ModSecurity, which identifies a
/// chain by the starter's ID.
fn apply_target_updates(ruleset: &mut CompiledRuleset, updates: &[TargetUpdate]) {
    if updates.is_empty() {
        return;
    }
    for rules in ruleset.rules.by_phase.values_mut() {
        for rule in rules.iter_mut() {
            for update in updates {
                if !update.selects(rule) {
                    continue;
                }
                if let TargetUpdate::Id(UpdateTargetById {
                    replaced: Some(replaced),
                    ..
                }) = update
                {
                    rule.variables
                        .retain(|var| !variable_matches_target(var, replaced));
                }
                for exclusion in update.exclusions() {
                    for var in rule.variables.iter_mut() {
                        if !var.exclusions.iter().any(|e| e == exclusion) {
                            var.exclusions.push(exclusion.clone());
                        }
                    }
                }
                rule.variables.extend(update.additions().iter().cloned());
            }
        }
    }
}

/// The actions of the `SecRuleUpdateActionById` directives, by rule ID, in
/// the order they were written.
///
/// ModSecurity v3 drops the actions that configure a rule (`id`, `phase`,
/// `chain`, `rev`, `ver`, `maturity`, `accuracy`) from an update with a
/// message (`RulesExceptions::loadUpdateActionById`,
/// `src/rules_exceptions.cc:34-56`). They are dropped here too, with a
/// warning.
fn collect_action_updates(directives: &[Directive]) -> HashMap<u64, ActionUpdate> {
    let mut updates: HashMap<u64, ActionUpdate> = HashMap::new();
    let mut ignored: BTreeMap<&'static str, usize> = BTreeMap::new();
    for directive in directives {
        let Directive::SecRuleUpdateActionById {
            id,
            actions,
            location,
            comment_above,
        } = directive
        else {
            continue;
        };
        let update = updates.entry(*id).or_default();
        let mut takes_part = false;
        for action in actions {
            match configuration_action(action) {
                Some(name) => *ignored.entry(name).or_default() += 1,
                None => {
                    takes_part |= !matches!(action, Action::Transformation(_));
                    update.actions.push(action.clone());
                }
            }
        }
        if takes_part {
            update.directives.push(UpdateDirective {
                location: location.clone(),
                comment_above: comment_above.clone(),
            });
        }
    }
    for (action, count) in ignored {
        tracing::warn!(
            action,
            occurrences = count,
            "SecRuleUpdateActionById cannot change the `{action}` of a rule; \
             the action was ignored, as ModSecurity v3 does"
        );
    }
    updates
}

/// The name of an action ModSecurity v3 applies when the rule is loaded
/// (`Action::Kind::ConfigurationKind`), or `None` for one it runs with the
/// rule.
fn configuration_action(action: &Action) -> Option<&'static str> {
    Some(match action {
        Action::Metadata(MetadataAction::Id(_)) => "id",
        Action::Metadata(MetadataAction::Phase(_)) => "phase",
        Action::Metadata(MetadataAction::Rev(_)) => "rev",
        Action::Metadata(MetadataAction::Ver(_)) => "ver",
        Action::Metadata(MetadataAction::Maturity(_)) => "maturity",
        Action::Metadata(MetadataAction::Accuracy(_)) => "accuracy",
        Action::Flow(FlowAction::Chain) => "chain",
        _ => return None,
    })
}

/// The `SecRuleUpdateActionById` directives naming one rule.
#[derive(Default)]
struct ActionUpdate {
    /// Their actions, in the order written.
    actions: Vec<Action>,
    /// Those with an action other than a transformation.
    directives: Vec<UpdateDirective>,
}

/// A compiled rule a `SecRuleUpdateActionById` names.
struct UpdatedRule {
    id: u64,
    phase: Phase,
    index: usize,
    update: Vec<Action>,
    directives: Vec<UpdateDirective>,
    /// The `SecDefaultAction` of the rule's phase when it was declared.
    defaults: Vec<Action>,
    /// Whether the parser merged `defaults` into the rule's actions, as it
    /// does for `SecRule` but not for `SecAction`.
    inherits_defaults: bool,
}

/// Remember `rule`, about to be stored at `index` of its phase, if an update
/// names it.
fn note_updated_rule(
    rule: &CompiledRule,
    index: usize,
    updates: &HashMap<u64, ActionUpdate>,
    defaults: &HashMap<Phase, Vec<Action>>,
    inherits_defaults: bool,
    updated: &mut Vec<UpdatedRule>,
) {
    let Some((id, update)) = rule
        .id
        .as_ref()
        .and_then(|id| id.parse::<u64>().ok())
        .and_then(|id| updates.get(&id).map(|update| (id, update)))
    else {
        return;
    };
    updated.push(UpdatedRule {
        id,
        phase: rule.phase,
        index,
        update: update.actions.clone(),
        directives: update.directives.clone(),
        defaults: defaults.get(&rule.phase).cloned().unwrap_or_default(),
        inherits_defaults,
    });
}

/// Warn about each `SecRuleUpdateActionById` that names no rule.
///
/// ModSecurity v3 says nothing here, as it looks the update up by the ID of
/// each rule it evaluates (`executeActionsAfterFullMatch`,
/// `src/rule_with_actions.cc`). Now that the update takes effect, a
/// mistyped ID is worth reporting.
fn report_unmatched_action_updates(updates: &HashMap<u64, ActionUpdate>, updated: &[UpdatedRule]) {
    let matched: HashSet<u64> = updated.iter().map(|rule| rule.id).collect();
    let unmatched: BTreeSet<u64> = updates
        .keys()
        .filter(|id| !matched.contains(id))
        .copied()
        .collect();
    for rule_id in unmatched {
        tracing::warn!(
            rule_id,
            "SecRuleUpdateActionById names rule {rule_id}, but no rule has that \
             id or the rule was removed; the update does nothing"
        );
    }
}

/// Apply `SecRuleUpdateActionById` to the rules it names.
///
/// ModSecurity v3 keeps an update apart from the rule and runs it with the
/// rule (`src/rule_with_actions.cc`), wherever the directive is written:
///
/// - transformations run after the rule's own; a `t:none` in the update
///   drops only the update's transformations before it
///   (`executeTransformations`, 403-427);
/// - any other action marks the rule's disruptive action, `block` included,
///   as already run (`executeActionsAfterFullMatch`, 265-295), so the rule
///   takes the update's disruptive action, or none;
/// - the other actions run after the defaults' and before the rule's own
///   (250-291), so the rule's own `msg`, `severity`, `logdata`, `status`,
///   `log` or `nolog` wins over the update's, which wins over a
///   `SecDefaultAction`'s;
/// - tags are reported after the rule's own, but do not select the rule
///   (`containsTag` reads the rule's own): they join `actions`, not `tags`;
/// - `setvar` runs once the rule, with its whole chain, has matched;
/// - `capture` and `multiMatch` do nothing, as v3 reads them from the rule's
///   own actions only (`RuleWithActions::RuleWithActions`, 96-102).
///
/// The update is merged into `actions`, which a match runs and which the
/// embedding reads a rule's log metadata from.
fn apply_action_updates(
    ruleset: &mut CompiledRuleset,
    updated: Vec<UpdatedRule>,
    unicode_map: Option<&Arc<UnicodeMap>>,
) {
    for updated in updated {
        let Some(rule) = ruleset
            .rules
            .by_phase
            .get_mut(&updated.phase)
            .and_then(|rules| rules.get_mut(updated.index))
        else {
            continue;
        };
        match apply_action_update(rule, &updated, unicode_map) {
            Ok(Some(disarmed)) => ruleset.disarmed.push(disarmed),
            Ok(None) => {}
            Err(error) => tracing::warn!(
                rule_id = rule.id.as_deref().unwrap_or_default(),
                %error,
                "SecRuleUpdateActionById was skipped"
            ),
        }
    }
}

fn apply_action_update(
    rule: &mut CompiledRule,
    updated: &UpdatedRule,
    unicode_map: Option<&Arc<UnicodeMap>>,
) -> Result<Option<DisarmedRule>> {
    let defaults = &updated.defaults;
    let mut actions = rule.actions.clone();
    let mut own_actions = Vec::new();
    let mut disruptive = Vec::new();
    let mut transformations = Vec::new();
    let mut setvars = Vec::new();
    let mut tags = Vec::new();
    for action in &updated.update {
        match action {
            Action::Transformation(name) if name.eq_ignore_ascii_case("none") => {
                transformations.clear()
            }
            Action::Transformation(_) => transformations.push(action.clone()),
            // `Block::evaluate` (`src/actions/block.cc`) runs the disruptive
            // action of the phase's `SecDefaultAction`, resolved here as the
            // parser resolves a rule's own `block`.
            Action::Disruptive(DisruptiveAction::Block) => disruptive.push(
                defaults
                    .iter()
                    .find(|a| {
                        matches!(a, Action::Disruptive(d) if !matches!(d, DisruptiveAction::Block))
                    })
                    .unwrap_or(action)
                    .clone(),
            ),
            Action::Disruptive(_) => disruptive.push(action.clone()),
            Action::Data(DataAction::SetVar(_)) => setvars.push(action.clone()),
            Action::Metadata(MetadataAction::Tag(_)) => tags.push(action.clone()),
            Action::Data(DataAction::Capture) | Action::Flow(FlowAction::MultiMatch) => {}
            _ => own_actions.push(action.clone()),
        }
    }

    let mut disarmed = None;
    if updated
        .update
        .iter()
        .any(|action| !matches!(action, Action::Transformation(_)))
    {
        let id = updated.id;
        // The disruptive action that ran before the update, and the one that
        // runs after it: the last, as each one replaces the one before.
        let last = |list: &[Action]| {
            list.iter().rev().find_map(|action| match action {
                Action::Disruptive(d) => Some(d.clone()),
                _ => None,
            })
        };
        let before = last(&rule.actions);
        let after = last(&disruptive);
        let written = last(&updated.update);
        if let Some(reason) = disarming(id, before.as_ref(), after.as_ref(), written.as_ref()) {
            tracing::warn!(
                rule_id = id,
                "SecRuleUpdateActionById {reason}, as ModSecurity v3 runs the update"
            );
            disarmed = Some(DisarmedRule {
                rule_id: id,
                action: before.as_ref().map_or("none", disruptive_name),
                reason,
                directives: updated.directives.clone(),
            });
        }
        actions.retain(|action| !matches!(action, Action::Disruptive(_)));
    }

    // Where the rule's own actions start, after those it inherited. The
    // parser puts the defaults the rule does not override first, in their
    // order, so they are the longest run of `defaults`, in order, at the
    // start of the list. A rule's own action equal to a default it overrides,
    // written before the first that is not a default (usually `id`), is
    // taken for inherited.
    let own_start = if updated.inherits_defaults {
        let mut remaining = defaults.iter();
        actions
            .iter()
            .take_while(|action| remaining.any(|default| default == *action))
            .count()
    } else {
        0
    };
    actions.splice(own_start..own_start, own_actions);
    actions.extend(disruptive);
    actions.extend(transformations);
    actions.extend(tags);

    rule.transformations = extract_transformations(&actions, unicode_map)?;
    rule.full_match_setvars = execute_actions(&setvars, None, &[]).setvar_ops;
    rule.actions = actions;
    Ok(disarmed)
}

/// Whether an update disarms rule `id`, and how, as a clause after
/// "SecRuleUpdateActionById". `before` is the rule's disruptive action,
/// `after` the update's that runs, `written` that one as the update wrote it
/// (`block` before it is resolved).
///
/// ModSecurity v3 runs the update so (`rule_with_actions.cc`); a tuning line
/// such as `SecRuleUpdateActionById 949110 "nolog"` did nothing while the
/// directive was ignored, and an update that ends with `pass` or `allow`, or
/// with a `block` the CRS's anomaly scoring mode resolves to `pass`, is as
/// easy to write without seeing that the rule stops blocking.
fn disarming(
    id: u64,
    before: Option<&DisruptiveAction>,
    after: Option<&DisruptiveAction>,
    written: Option<&DisruptiveAction>,
) -> Option<String> {
    if let Some(
        allow @ (DisruptiveAction::Allow
        | DisruptiveAction::AllowPhase
        | DisruptiveAction::AllowRequest),
    ) = after
    {
        return Some(format!(
            "ends with `{}`, which lets the request through",
            disruptive_name(allow)
        ));
    }
    let lost = before.filter(|d| is_blocking(d))?;
    let lost = disruptive_name(lost);
    match (after, written) {
        (None, _) => Some(format!(
            "has no disruptive action, so rule {id} loses its `{lost}` and no longer blocks"
        )),
        (Some(after), Some(DisruptiveAction::Block)) if !is_blocking(after) => Some(format!(
            "ends with `block`, which resolves to `{}` through SecDefaultAction, so rule \
             {id} loses its `{lost}` and no longer blocks",
            disruptive_name(after)
        )),
        (Some(after), _) if !is_blocking(after) => Some(format!(
            "ends with `{}`, so rule {id} loses its `{lost}` and no longer blocks",
            disruptive_name(after)
        )),
        _ => None,
    }
}

/// Whether `action` interrupts the transaction. An unresolved `block` counts,
/// as the rule's own `block` is reported with the action it names.
fn is_blocking(action: &DisruptiveAction) -> bool {
    matches!(
        action,
        DisruptiveAction::Deny
            | DisruptiveAction::Drop
            | DisruptiveAction::Redirect(_)
            | DisruptiveAction::Block
    )
}

/// The SecLang name of `action`.
fn disruptive_name(action: &DisruptiveAction) -> &'static str {
    match action {
        DisruptiveAction::Deny => "deny",
        DisruptiveAction::Block => "block",
        DisruptiveAction::Pass => "pass",
        DisruptiveAction::Allow => "allow",
        DisruptiveAction::AllowPhase => "allow:phase",
        DisruptiveAction::AllowRequest => "allow:request",
        DisruptiveAction::Redirect(_) => "redirect",
        DisruptiveAction::Drop => "drop",
    }
}

/// A `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag` or
/// `SecRuleUpdateTargetByMsg` directive.
enum TargetUpdate {
    Id(UpdateTargetById),
    Tag(UpdateTargetByMetadata),
    Msg(UpdateTargetByMetadata),
}

impl TargetUpdate {
    fn additions(&self) -> &[VariableSpec] {
        match self {
            Self::Id(update) => &update.additions,
            Self::Tag(update) | Self::Msg(update) => &update.additions,
        }
    }

    fn exclusions(&self) -> &[String] {
        match self {
            Self::Id(update) => &update.exclusions,
            Self::Tag(update) | Self::Msg(update) => &update.exclusions,
        }
    }

    /// Whether the directive names `rule`: by its ID, by one of its tags or by
    /// its message, compared exactly as `RuleWithActions::containsTag` and
    /// `containsMsg` compare them (`src/rule_with_actions.cc`).
    fn selects(&self, rule: &CompiledRule) -> bool {
        match self {
            Self::Id(update) => rule
                .id
                .as_ref()
                .and_then(|id| id.parse::<u64>().ok())
                .is_some_and(|id| update.ids.iter().any(|selector| selector.matches(id))),
            Self::Tag(update) => rule.tags.contains(&update.value),
            Self::Msg(update) => rule
                .actions
                .iter()
                .rev()
                .find_map(|a| match a {
                    Action::Metadata(MetadataAction::Msg(m)) => Some(m),
                    _ => None,
                })
                .is_some_and(|m| *m == update.value),
        }
    }
}

/// Whether a rule variable refers to the target named by a directive argument
/// such as `ARGS:bar` or `REQUEST_HEADERS`.
fn variable_matches_target(var: &VariableSpec, target: &str) -> bool {
    // Parse the directive's target with the same parser used for rule
    // variables, so collection names round-trip correctly. Comparing the
    // enum's Debug output instead would work only for single-word names:
    // SecLang writes REQUEST_HEADERS where the variant renders as
    // "RequestHeaders".
    let Ok(parsed) = crate::parser::parse_single_variable(target) else {
        return false;
    };
    if var.name != parsed.name {
        return false;
    }
    match (&var.selection, &parsed.selection) {
        (None, None) => true,
        (Some(Selection::Key(existing)), Some(Selection::Key(wanted))) => {
            existing.eq_ignore_ascii_case(wanted.as_str())
        }
        _ => false,
    }
}

/// Compile a rule's operator, reporting an unusable `@rx` pattern rather than
/// failing the whole load.
///
/// An invalid regex used to be discovered lazily at match time and swallowed
/// into a no-match, so the rule was dead and nothing said so. Rejecting the
/// pattern outright would fix the silence but introduce a worse failure: a
/// single pattern this engine cannot parse — a PCRE construct the `regex`
/// crate does not implement, say — would stop the entire ruleset from
/// loading, and with it the WAF.
///
/// So the rule is kept and can never match, exactly as before, but the
/// operator is told at load time which rule is dead and why. Every other
/// operator keeps failing the load, as it did before: those arguments come
/// from the same config the operator is editing, not from a third-party
/// ruleset.
/// Warn about rule targets this engine parses but cannot resolve.
///
/// Such a variable always resolves to nothing, so the rule is dead. Under a
/// negated operator it used to be worse than dead: an empty result was reported
/// as a match, so `SecRule REQUEST_LINE "!@rx ..."` -- CRS 920100 -- denied
/// every request. The evaluator no longer inverts absence into a match, but a
/// rule that can never fire is still worth saying out loud at load time rather
/// than leaving it to be inferred from traffic that was never inspected.
///
/// Only rules whose targets are *all* unresolvable are reported. CRS routinely
/// writes `ARGS|ARGS_NAMES|XML:/*`, where the unsupported target costs nothing
/// because the rule still inspects the others.
fn report_unimplemented_variables(variables: &[VariableSpec], rule_id: &Option<String>) {
    report_unsupported_xml_selectors(variables, rule_id);

    if variables.is_empty() || variables.iter().any(|v| v.name.is_implemented()) {
        return;
    }
    let targets: Vec<String> = variables.iter().map(|v| format!("{:?}", v.name)).collect();
    tracing::warn!(
        rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
        targets = %targets.join("|"),
        "rule targets only variables this engine does not implement and can \
         never match; the rest of the ruleset was loaded"
    );
}

/// Warn about `XML:` targets that name an XPath expression this engine cannot
/// express.
///
/// `XML:/*` and `XML://@*` are answered from the flattened body and cover every
/// `XML:` target in the stock OWASP CRS. Anything richer needs a real XPath
/// evaluator, and a rule asking for one inspects nothing through that target --
/// worth saying at load time rather than leaving to be inferred from traffic.
fn report_unsupported_xml_selectors(variables: &[VariableSpec], rule_id: &Option<String>) {
    for var in variables {
        if var.name != VariableName::Xml {
            continue;
        }
        if XmlTarget::from_selection(var.selection.as_ref()).is_some() {
            continue;
        }
        let selector = match &var.selection {
            Some(Selection::Key(k)) => k.clone(),
            Some(Selection::Regex(r)) => format!("/{r}/"),
            None => String::new(),
        };
        tracing::warn!(
            rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
            selector = %selector,
            "rule selects XML with an XPath expression this engine cannot \
             evaluate; only XML:/* and XML://@* are supported, and this target \
             will match nothing"
        );
    }
}

/// Refuse a rule whose operator would be compiled from text that is only
/// known per request.
///
/// A macro in an operand is expanded on every evaluation, and the operator
/// built again from the result. For a comparison that is a string or a number
/// to compare with (`@ge %{tx.threshold}`, `@within %{tx.allowed_methods}`),
/// which is how the CRS uses it. For `@rx`, `@pm` and `@ipMatch` it would be a
/// pattern, a phrase list or a network list compiled from data the request
/// can reach, on every value; for the `FromFile` operators, a path. None of
/// that is something to find out in production: the rule is an error when the
/// rules load.
fn reject_macro_in_compiled_operand(spec: &OperatorSpec, rule_id: &Option<String>) -> Result<()> {
    let compiled_from_operand = matches!(
        spec.name,
        OperatorName::Rx
            | OperatorName::Pm
            | OperatorName::Pmf
            | OperatorName::PmFromFile
            | OperatorName::IpMatch
            | OperatorName::IpMatchF
            | OperatorName::IpMatchFromFile
            // A range read from request data could fail at every evaluation;
            // ModSecurity v3 refuses the macro at load too
            | OperatorName::ValidateByteRange
    );
    if compiled_from_operand && spec.argument.contains("%{") {
        return Err(crate::error::Error::Config {
            message: format!(
                "rule {}: a macro in the operand of @{:?} is not supported \
                 (the operator would be compiled from request data on every \
                 evaluation): {}",
                rule_id.as_deref().unwrap_or("(no id)"),
                spec.name,
                spec.argument
            ),
        });
    }
    Ok(())
}

/// Whether a numeric operator's argument holds a macro on a collection the
/// engine cannot resolve, counting each such macro in `seen`.
///
/// libmodsecurity would resolve the macro. Here it expands to an empty string,
/// which a numeric operator reads as 0: `@gt %{env.MAX_LEN}` would compare
/// against a limit of 0 and match every non-empty value. The rule is left
/// unable to match instead, and [`report_unresolvable_operands`] says so.
///
/// A macro that can be resolved but has no value (`%{tx.unset}`) is not this
/// case: it is 0 in libmodsecurity too.
fn note_unresolvable_operand(spec: &OperatorSpec, seen: &mut BTreeMap<String, usize>) -> bool {
    if !spec.name.reads_argument_as_integer() {
        return false;
    }
    // A set, so a rule naming one macro twice is counted once.
    let macros: BTreeSet<&str> = operand_macro::unresolvable(&spec.argument).collect();
    for written in &macros {
        *seen.entry(written.to_string()).or_default() += 1;
    }
    !macros.is_empty()
}

/// Warn once per distinct macro that left a numeric operator unable to match.
///
/// Deduplicated by the macro as written, with the number of rules using it,
/// like [`report_unsupported_controls`]: a ruleset that reads one limit from
/// `%{env.MAX_LEN}` in many rules has one thing to fix.
fn report_unresolvable_operands(seen: &BTreeMap<String, usize>) {
    for (operand, count) in seen {
        tracing::warn!(
            macro = %operand,
            rules_affected = count,
            "numeric operator argument uses a macro on a collection this \
             engine cannot resolve; the operator will never match"
        );
    }
}

fn compile_operator_reporting(
    spec: &OperatorSpec,
    rule_id: &Option<String>,
) -> Result<(Arc<dyn Operator>, bool)> {
    if spec.name == OperatorName::ValidateByteRange {
        let (operator, invalid) =
            crate::operators::ValidateByteRangeOperator::parse(&spec.argument);
        for (entry, reason) in invalid {
            // ModSecurity v3 rejects the rule (`ValidateByteRange::init`,
            // src/operators/validate_byte_range.cc). The entry is skipped
            // instead, as before, so a configuration that loaded still loads
            // (zentinel-modsec upstream c480fe6 does the same).
            tracing::warn!(
                rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
                entry = %entry,
                reason = %reason,
                "@validateByteRange entry is no byte or byte range, so it is \
                 skipped; ModSecurity v3 rejects the rule"
            );
        }
        return Ok((Arc::new(operator), spec.negated));
    }
    match compile_operator(spec) {
        Ok(operator) => Ok((operator, spec.negated)),
        Err(e) if spec.name == OperatorName::Rx => {
            tracing::error!(
                rule_id = %rule_id.as_deref().unwrap_or("(no id)"),
                pattern = %spec.argument,
                error = %e,
                "rule has an invalid @rx pattern and can never match; \
                 the rest of the ruleset was loaded"
            );
            let never = compile_operator(&OperatorSpec {
                negated: false,
                name: OperatorName::NoMatch,
                argument: String::new(),
            })?;
            // Negation is dropped deliberately. `!@rx <invalid>` with the
            // negation preserved would invert "never matches" into "matches
            // every request", turning a dead rule into one that blocks all
            // traffic -- far worse than the silence being fixed here.
            Ok((never, false))
        }
        Err(e) => Err(e),
    }
}

/// Warn once per distinct unsupported `ctl:` directive found in a ruleset.
///
/// Deduplicated by `directive=value`: CRS applies the same `ctl:` to hundreds
/// of rules, and one line per rule would bury the message it is trying to
/// deliver.
fn report_unsupported_controls(directives: &[Directive]) {
    let mut seen: std::collections::BTreeMap<String, (&'static str, usize)> =
        std::collections::BTreeMap::new();

    for directive in directives {
        let actions = match directive {
            Directive::SecRule(rule) => &rule.actions,
            Directive::SecAction(action) => &action.actions,
            Directive::SecRuleUpdateActionById { actions, .. } => actions,
            _ => continue,
        };
        for (name, value, reason) in super::control::unsupported_controls(actions) {
            let key = if value.is_empty() {
                name
            } else {
                format!("{name}={value}")
            };
            let entry = seen.entry(key).or_insert((reason, 0));
            entry.1 += 1;
        }
    }

    for (spec, (reason, count)) in seen {
        tracing::warn!(
            directive = %spec,
            rules_affected = count,
            reason = %reason,
            "ctl: directive is not implemented and will have no effect"
        );
    }
}

fn extract_id(actions: &[Action]) -> Option<String> {
    for action in actions {
        if let Action::Metadata(MetadataAction::Id(id)) = action {
            return Some(id.to_string());
        }
    }
    None
}

/// The `tag:` values of a rule's actions, in order.
fn own_tags(actions: &[Action]) -> Vec<String> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Metadata(MetadataAction::Tag(t)) => Some(t.clone()),
            _ => None,
        })
        .collect()
}

fn has_action(actions: &[Action], is: impl Fn(&Action) -> bool) -> bool {
    actions.iter().any(is)
}

/// Check if chain action is present.
fn has_chain(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Flow(FlowAction::Chain)))
}

/// Extract and compile transformation pipeline.
fn extract_transformations(
    actions: &[Action],
    unicode_map: Option<&Arc<UnicodeMap>>,
) -> Result<TransformationPipeline> {
    let mut names = Vec::new();
    for action in actions {
        if let Action::Transformation(t) = action {
            names.push(t.clone());
        }
    }
    if names.is_empty() {
        Ok(TransformationPipeline::new())
    } else {
        TransformationPipeline::from_names_with(&names, unicode_map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_have_one_key_per_selection_across_the_ruleset() {
        let rules = r#"
            SecRule ARGS:a|ARGS:b "@contains x" "id:1,phase:2,pass"
            SecRule ARGS:a|REQUEST_HEADERS "@contains y" "id:2,phase:2,pass"
            SecRule ARGS:/^a$/ "@contains z" "id:3,phase:1,pass"
            SecRule ARGS:b "@contains w" "id:4,phase:1,pass"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        let phase2 = ruleset.rules_for_phase(Phase::RequestBody);
        let phase1 = ruleset.rules_for_phase(Phase::RequestHeaders);
        let (a, b) = (phase2[0].variable_keys[0], phase2[0].variable_keys[1]);
        assert_ne!(a, b);
        assert_eq!(phase2[1].variable_keys[0], a, "ARGS:a again");
        assert_ne!(phase2[1].variable_keys[1], a);
        assert_ne!(
            phase1[0].variable_keys[0], a,
            "a regex selection is not the key a"
        );
        assert_eq!(
            phase1[1].variable_keys[0], b,
            "keys are shared across phases"
        );
        for rule in phase1.iter().chain(phase2) {
            assert_eq!(rule.variable_keys.len(), rule.variables.len());
        }
    }

    #[test]
    fn test_compile_simple_rule() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.rule_count(), 1);

        let phase1_rules = ruleset.rules_for_phase(Phase::RequestHeaders);
        assert_eq!(phase1_rules.len(), 1);
        assert_eq!(phase1_rules[0].id, Some("1".to_string()));
    }

    #[test]
    fn test_compile_multiple_phases() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
            SecRule REQUEST_BODY "@rx attack" "id:2,phase:2,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.rule_count(), 2);

        assert_eq!(ruleset.rules_for_phase(Phase::RequestHeaders).len(), 1);
        assert_eq!(ruleset.rules_for_phase(Phase::RequestBody).len(), 1);
    }

    #[test]
    fn test_engine_mode() {
        let rules = r#"
            SecRuleEngine DetectionOnly
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let ruleset = CompiledRuleset::from_string(rules).unwrap();
        assert_eq!(ruleset.engine_mode(), RuleEngineMode::DetectionOnly);
    }
}

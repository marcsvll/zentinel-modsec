//! SecRule parser module.
//!
//! This module handles parsing of ModSecurity configuration directives including:
//! - SecRule: The main rule directive
//! - SecAction: Actions without matching
//! - SecMarker: Named markers for skipAfter
//! - SecRuleEngine: Enable/disable rule processing
//! - Include: File inclusion
//!
//! ## SecRule Syntax
//!
//! ```text
//! SecRule VARIABLES "OPERATOR" "ACTIONS"
//! ```
//!
//! Where:
//! - VARIABLES: Comma-separated list of variables to inspect
//! - OPERATOR: Pattern to match (e.g., @rx, @contains)
//! - ACTIONS: Comma-separated list of actions (e.g., id:1,deny,log)

mod action;
mod directive;
mod lexer;
mod operator;
mod variable;

pub use action::{
    parse_actions, Action, ControlAction, DataAction, DisruptiveAction, FlowAction, LoggingAction,
    MetadataAction, SetVarSpec, SetVarValue,
};
pub use directive::{
    Directive, RuleEngineMode, RuleIdSelector, SecAction, SecMarker, SecRule, UpdateTargetById,
    UpdateTargetByMetadata,
};
pub use lexer::{Lexer, Token, TokenKind};
pub use operator::{OperatorName, OperatorSpec};
pub(crate) use variable::parse_single_variable;
pub use variable::{Selection, VariableName, VariableSpec, XmlTarget};

use crate::error::{Error, Result, SourceLocation};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Parser for ModSecurity configuration files.
pub struct Parser {
    /// Parsed directives.
    directives: Vec<Directive>,
    /// Current source location for error reporting.
    location: SourceLocation,
    /// Default actions to apply to rules, keyed by the phase they configure.
    ///
    /// `SecDefaultAction` is per-phase in ModSecurity -- CRS issues one for
    /// each of the five phases -- so a single flat list would let the last
    /// directive parsed govern every phase.
    default_actions: HashMap<u8, Vec<Action>>,
    /// The comment on the line right above the directive being parsed, as
    /// the lexer counts lines, if that line is one.
    comment_above: Option<String>,
    /// The files being read, outermost first: a file already here is an
    /// `Include` cycle, and the stack is at most [`MAX_INCLUDE_DEPTH`] deep.
    include_stack: Vec<PathBuf>,
    /// `Include` reads the files it names; off, it only records them.
    follow_includes: bool,
    /// Files and bytes `Include` has read in this parse, against
    /// [`MAX_INCLUDED_FILES`] and [`MAX_INCLUDED_BYTES`].
    included: (usize, u64),
}

/// How deep `Include` may nest. ModSecurity v3 has no limit (a cycle reads
/// until it runs out of file descriptors); configurations nest two or three
/// levels.
pub const MAX_INCLUDE_DEPTH: usize = 32;

/// How many files one parse may read through `Include`, the same file
/// counted each time: the depth bounds recursion, not a tree that includes
/// a file twice at each level (2^31 reads at depth 32).
pub const MAX_INCLUDED_FILES: usize = 4096;

/// How many bytes one parse may read through `Include` (the CRS is about
/// 1 MiB).
pub const MAX_INCLUDED_BYTES: u64 = 256 * 1024 * 1024;

impl Parser {
    /// Create a new parser.
    pub fn new() -> Self {
        Self {
            directives: Vec::new(),
            location: SourceLocation::default(),
            default_actions: HashMap::new(),
            comment_above: None,
            include_stack: Vec::new(),
            follow_includes: true,
            included: (0, 0),
        }
    }

    /// Whether `Include` reads the files it names (the default). Off, an
    /// `Include` is only returned as a directive, its path resolved and not
    /// read: a tool that lists a configuration's files (`neblina migrate`), or
    /// one that refuses them, reads nothing it was not given. Resolving a path
    /// still looks it up (`exists`); operators that load files
    /// (`@pmFromFile`, `@ipMatchFromFile`) and `SecUnicodeMapFile` read them
    /// when the rules are compiled, not here.
    #[must_use]
    pub fn follow_includes(mut self, follow: bool) -> Self {
        self.follow_includes = follow;
        self
    }

    /// Parse a configuration string.
    pub fn parse(&mut self, input: &str) -> Result<()> {
        self.parse_with_location(input, None)
    }

    /// Parse a configuration string with file location.
    ///
    /// The location of the text that included this one (`Include`) is restored
    /// on return: the directives after the include are its, and their
    /// locations name its file, not the included one.
    pub fn parse_with_location(&mut self, input: &str, file: Option<&Path>) -> Result<()> {
        let outer = std::mem::replace(
            &mut self.location,
            SourceLocation {
                file: file.map(|p| p.to_path_buf()),
                line: 1,
                column: 1,
            },
        );
        let parsed = self.parse_input(input);
        self.location = outer;
        parsed
    }

    fn parse_input(&mut self, input: &str) -> Result<()> {
        self.refuse_unicode_line_terminators(input)?;
        let mut lexer = Lexer::new(input);
        // The last comment and the line it is on.
        let mut last_comment: Option<(usize, String)> = None;

        while let Some(token) = lexer.next_token() {
            self.location.line = token.line;
            self.location.column = token.column;
            self.refuse_split_word(&lexer)?;

            match token.kind {
                TokenKind::Directive(name) => {
                    self.comment_above = last_comment
                        .take()
                        .filter(|(line, _)| line.checked_add(1) == Some(token.line))
                        .map(|(_, text)| text);
                    let directive = self.parse_directive(&name, &mut lexer)?;
                    self.directives.push(directive);
                }
                TokenKind::Comment => {
                    last_comment = Some((token.line, lexer.take_comment()));
                }
                TokenKind::Newline => {
                    // Skip blank lines
                }
                _ => {
                    return Err(Error::parse(
                        format!("unexpected token: {:?}", token.kind),
                        self.location.to_string(),
                    ));
                }
            }
        }

        // The last directive's words were read after the last check.
        self.refuse_split_word(&lexer)?;

        // ModSecurity v3 refuses the file with a syntax error. Read to the end
        // of the input, the quoted argument would hide every directive after it
        // while the rules loaded: some directives (unknown ones, an invalid
        // SecRuleUpdateActionById) are skipped with a warning.
        if let Some((line, column)) = lexer.unterminated_quote() {
            self.location.line = line;
            self.location.column = column;
            return Err(Error::parse(
                "a quote opened here is never closed".to_string(),
                self.location.to_string(),
            ));
        }

        Ok(())
    }

    /// Refuses a line continuation the lexer found inside a word (`Inc\<LF>lude`):
    /// ModSecurity v3 ends a word at a continuation and reads two words there.
    fn refuse_split_word(&mut self, lexer: &Lexer<'_>) -> Result<()> {
        let Some((line, column)) = lexer.split_word() else {
            return Ok(());
        };
        self.location.line = line;
        self.location.column = column;
        Err(Error::parse(
            "a line continuation inside a word: ModSecurity v3 reads two words there; put \
             the continuation between words"
                .to_string(),
            self.location.to_string(),
        ))
    }

    /// Refuses U+0085, U+2028 and U+2029 anywhere in the text. A text editor
    /// shows each as a line break; ModSecurity v3 reads it as an ordinary
    /// character. Either reading hides something from a review: after
    /// `# note<U+2028>`, a directive v3 takes as part of the comment would run
    /// here, and one an editor shows on its own line would not run in v3.
    fn refuse_unicode_line_terminators(&mut self, input: &str) -> Result<()> {
        let Some((at, c)) = input
            .char_indices()
            .find(|&(_, c)| matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}'))
        else {
            return Ok(());
        };
        let before = &input[..at];
        self.location.line = before.matches('\n').count() + 1;
        self.location.column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
        Err(Error::parse(
            format!(
                "U+{:04X} is a line break in an editor and not in ModSecurity v3; \
                 end the line with a newline, or write it as an escape (\\x{{{:04x}}}) \
                 in a pattern",
                u32::from(c),
                u32::from(c)
            ),
            self.location.to_string(),
        ))
    }

    /// Parse a configuration file.
    ///
    /// A file that is already being read (an `Include` cycle) or one more than
    /// [`MAX_INCLUDE_DEPTH`] files deep is refused: the parser reads an
    /// included file by recursion, and either would exhaust the stack.
    pub fn parse_file(&mut self, path: &Path) -> Result<()> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Some(first) = self.include_stack.iter().position(|p| *p == canonical) {
            let cycle: Vec<String> = self
                .include_stack
                .get(first..)
                .unwrap_or_default()
                .iter()
                .chain(std::iter::once(&canonical))
                .map(|p| p.display().to_string())
                .collect();
            return Err(Error::parse(
                format!("Include cycle: {}", cycle.join(" includes ")),
                self.location.to_string(),
            ));
        }
        if self.include_stack.len() >= MAX_INCLUDE_DEPTH {
            return Err(Error::parse(
                format!("Include nested more than {MAX_INCLUDE_DEPTH} files deep"),
                self.location.to_string(),
            ));
        }
        let size = std::fs::metadata(path).map_or(0, |m| m.len());
        let (files, bytes) = self.included;
        if files >= MAX_INCLUDED_FILES || bytes.saturating_add(size) > MAX_INCLUDED_BYTES {
            return Err(Error::parse(
                format!(
                    "Include read more than {MAX_INCLUDED_FILES} files or {} MiB",
                    MAX_INCLUDED_BYTES / (1024 * 1024)
                ),
                self.location.to_string(),
            ));
        }
        let content = std::fs::read_to_string(path).map_err(|e| Error::RuleFileLoad {
            path: path.to_path_buf(),
            source: e,
        })?;
        self.included = (
            files.saturating_add(1),
            bytes.saturating_add(content.len() as u64),
        );
        self.include_stack.push(canonical);
        let parsed = self.parse_with_location(&content, Some(path));
        self.include_stack.pop();
        parsed
    }

    /// Parse files matching a glob pattern.
    ///
    /// `**` is refused: `glob` would walk every directory below the pattern's root
    /// (`Include /**/x.conf` scans the whole filesystem, which took minutes under
    /// fuzzing), and ModSecurity's `Include` has no recursive match either (apr_fnmatch
    /// treats `**` as `*`).
    pub fn parse_glob(&mut self, pattern: &str) -> Result<()> {
        if pattern.contains("**") {
            return Err(Error::parse(
                "recursive glob (**) is not supported by Include".to_string(),
                pattern,
            ));
        }
        let paths = glob::glob(pattern)
            .map_err(|e| Error::parse(format!("invalid glob pattern: {}", e), pattern))?;

        let mut read = 0usize;
        for entry in paths {
            match entry {
                Ok(path) => {
                    if path.is_file() {
                        self.parse_file(&path)?;
                        read = read.saturating_add(1);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "error reading glob entry");
                }
            }
        }
        // As in ModSecurity v3, which refuses an Include that opens no file: a
        // mistyped path would otherwise load none of its rules, silently.
        if read == 0 {
            return Err(Error::parse(
                format!("Include {pattern}: no file matches"),
                self.location.to_string(),
            ));
        }

        Ok(())
    }

    /// Get the parsed directives.
    pub fn into_directives(self) -> Vec<Directive> {
        self.directives
    }

    /// Get a reference to the parsed directives.
    pub fn directives(&self) -> &[Directive] {
        &self.directives
    }

    /// Parse a directive starting from the directive name.
    fn parse_directive(&mut self, name: &str, lexer: &mut Lexer) -> Result<Directive> {
        match name.to_lowercase().as_str() {
            "secrule" => self.parse_secrule(lexer),
            "secaction" => self.parse_secaction(lexer),
            "secmarker" => self.parse_secmarker(lexer),
            "secruleengine" => self.parse_secruleengine(lexer),
            "secdefaultaction" => self.parse_secdefaultaction(lexer),
            "secruleremovebyid" => self.parse_secruleremovebyid(lexer),
            "secruleremovebytag" | "secruleremovebymsg" => {
                let value = lexer.remaining_argument();
                if value.is_empty() {
                    return Err(Error::parse(
                        format!("{name} requires a value"),
                        self.location.to_string(),
                    ));
                }
                Ok(if name.eq_ignore_ascii_case("SecRuleRemoveByTag") {
                    Directive::SecRuleRemoveByTag(value)
                } else {
                    Directive::SecRuleRemoveByMsg(value)
                })
            }
            "secruleupdatetargetbyid" => self.parse_secruleupdatetargetbyid(lexer),
            "secruleupdatetargetbytag" => Ok(self
                .parse_update_target_by_metadata(lexer, "SecRuleUpdateTargetByTag")?
                .map_or_else(
                    || Directive::Unknown(name.to_string()),
                    Directive::SecRuleUpdateTargetByTag,
                )),
            "secruleupdatetargetbymsg" => Ok(self
                .parse_update_target_by_metadata(lexer, "SecRuleUpdateTargetByMsg")?
                .map_or_else(
                    || Directive::Unknown(name.to_string()),
                    Directive::SecRuleUpdateTargetByMsg,
                )),
            "secruleupdateactionbyid" => Ok(self
                .parse_update_action_by_id(lexer)
                .unwrap_or_else(|| Directive::Unknown(name.to_string()))),
            "secrequestbodyaccess" => self.parse_boolean_directive(lexer, "SecRequestBodyAccess"),
            "secresponsebodyaccess" => self.parse_boolean_directive(lexer, "SecResponseBodyAccess"),
            "secresponsebodymimetype" => self.parse_secresponsebodymimetype(lexer),
            "secresponsebodymimetypesclear" => {
                self.skip_to_end_of_line(lexer);
                Ok(Directive::SecResponseBodyMimeTypesClear)
            }
            "include" => self.parse_include(lexer),
            "secunicodemapfile" => self.parse_secunicodemapfile(lexer),
            // Recognized engine-config/metadata directives that have no effect on
            // rule evaluation — skip quietly rather than warning.
            "seccomponentsignature" | "seccollectiontimeout" => {
                self.skip_to_end_of_line(lexer);
                Ok(Directive::Unknown(name.to_string()))
            }
            _ => {
                // Skip unknown directives with a warning
                tracing::warn!(
                    directive = name,
                    location = %self.location,
                    "unknown directive, skipping"
                );
                self.skip_to_end_of_line(lexer);
                Ok(Directive::Unknown(name.to_string()))
            }
        }
    }

    /// Parse a SecRule directive.
    fn parse_secrule(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        // Parse variables
        let variables_str = self.expect_argument(lexer, "SecRule variables")?;
        let variables = variable::parse_variables(&variables_str)?;

        // Parse operator
        let operator_str = self.expect_quoted_argument(lexer, "SecRule operator")?;
        let mut operator = operator::parse_operator(&operator_str)?;
        self.resolve_operator_file_path(&mut operator);

        // Parse actions (optional)
        let actions = if self.peek_quoted(lexer) {
            let actions_str = self.expect_quoted_argument(lexer, "SecRule actions")?;
            let mut actions = action::parse_actions(&actions_str)?;
            // Apply default actions
            actions = self.merge_default_actions(actions);
            actions
        } else {
            // No actions of its own: it still inherits the defaults for the
            // phase it lands in, which with no `phase` action is phase 2.
            self.defaults_for_phase(DEFAULT_PHASE).to_vec()
        };

        Ok(Directive::SecRule(SecRule {
            variables,
            operator,
            actions,
            location: self.location.clone(),
        }))
    }

    /// Resolve a relative data-file argument (`@pmFromFile`/`@ipMatchFromFile`)
    /// against the directory of the file currently being parsed, matching how
    /// ModSecurity/CRS reference their `.data` files.
    fn resolve_operator_file_path(&self, operator: &mut OperatorSpec) {
        if !matches!(
            operator.name,
            OperatorName::PmFromFile
                | OperatorName::Pmf
                | OperatorName::IpMatchFromFile
                | OperatorName::IpMatchF
        ) {
            return;
        }
        if std::path::Path::new(&operator.argument).is_absolute() {
            return;
        }
        if let Some(parent) = self.location.file.as_ref().and_then(|f| f.parent()) {
            let joined = parent.join(&operator.argument);
            if joined.exists() {
                operator.argument = joined.to_string_lossy().into_owned();
            }
        }
    }

    /// Parse a SecAction directive.
    fn parse_secaction(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let actions_str = self.expect_quoted_argument(lexer, "SecAction")?;
        let actions = action::parse_actions(&actions_str)?;

        Ok(Directive::SecAction(SecAction {
            actions,
            location: self.location.clone(),
        }))
    }

    /// Parse a SecMarker directive.
    fn parse_secmarker(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let name = self.expect_argument(lexer, "SecMarker name")?;
        Ok(Directive::SecMarker(SecMarker { name }))
    }

    /// Parse a SecRuleEngine directive.
    fn parse_secruleengine(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let mode_str = self.expect_argument(lexer, "SecRuleEngine mode")?;
        let mode = match mode_str.to_lowercase().as_str() {
            "on" => RuleEngineMode::On,
            "off" => RuleEngineMode::Off,
            "detectiononly" => RuleEngineMode::DetectionOnly,
            _ => {
                return Err(Error::parse(
                    format!("invalid SecRuleEngine mode: {}", mode_str),
                    self.location.to_string(),
                ));
            }
        };
        Ok(Directive::SecRuleEngine(mode))
    }

    /// Parse a SecDefaultAction directive.
    fn parse_secdefaultaction(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let actions_str = self.expect_quoted_argument(lexer, "SecDefaultAction")?;
        let actions = action::parse_actions(&actions_str)?;
        self.default_actions
            .insert(phase_of(&actions).unwrap_or(DEFAULT_PHASE), actions.clone());
        Ok(Directive::SecDefaultAction(actions))
    }

    /// Parse a SecRuleRemoveById directive.
    ///
    /// ModSecurity allows multiple IDs and ID ranges in a single directive,
    /// e.g. `SecRuleRemoveById 1 2 "9000-9010"`. IDs may appear as several
    /// arguments and/or space-separated inside one (quoted) argument.
    fn parse_secruleremovebyid(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let mut ids = Vec::new();
        loop {
            let arg = self.expect_argument(lexer, "SecRuleRemoveById")?;
            ids.extend(self.parse_id_selectors(&arg, "SecRuleRemoveById")?);
            if !self.peek_more_arguments(lexer) {
                break;
            }
        }
        Ok(Directive::SecRuleRemoveById(ids))
    }

    /// Parse a SecRuleUpdateTargetById directive.
    ///
    /// Syntax: `SecRuleUpdateTargetById ID TARGET1[|TARGET2|...] [REPLACED_TARGET]`
    /// where ID is a rule ID or ID range (space-separated lists accepted when
    /// quoted), targets may be `!`-prefixed exclusions, and the optional third
    /// argument names an existing target to replace.
    fn parse_secruleupdatetargetbyid(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let ids_str = self.expect_argument(lexer, "SecRuleUpdateTargetById id")?;
        let ids = self.parse_id_selectors(&ids_str, "SecRuleUpdateTargetById")?;

        let (additions, exclusions) = self.parse_target_list(lexer, "SecRuleUpdateTargetById")?;

        let replaced = if self.peek_more_arguments(lexer) {
            Some(self.expect_argument(lexer, "SecRuleUpdateTargetById replaced target")?)
        } else {
            None
        };

        Ok(Directive::SecRuleUpdateTargetById(UpdateTargetById {
            ids,
            additions,
            exclusions,
            replaced,
            location: self.location.clone(),
        }))
    }

    /// Parse a SecRuleUpdateActionById directive: `SecRuleUpdateActionById ID
    /// ACTIONS`.
    ///
    /// ModSecurity v3 reads the ID with `std::stod`
    /// (`seclang-parser.yy:1541-1566`), which stops at the first character
    /// that cannot continue the number, so `100-200` and `100:1` both name
    /// rule 100 only. The same is done here, with a warning. What v3 rejects
    /// (no number, no actions, an action it does not know) is skipped with a
    /// warning, returning `None`: configurations that loaded while the
    /// directive was ignored still load.
    fn parse_update_action_by_id(&mut self, lexer: &mut Lexer) -> Option<Directive> {
        const DIRECTIVE: &str = "SecRuleUpdateActionById";
        let selector = self
            .peek_more_arguments(lexer)
            .then(|| {
                self.expect_argument(lexer, "SecRuleUpdateActionById id")
                    .ok()
            })
            .flatten()
            .unwrap_or_default();
        let actions = self
            .peek_more_arguments(lexer)
            .then(|| {
                self.expect_argument(lexer, "SecRuleUpdateActionById actions")
                    .ok()
            })
            .flatten();
        self.skip_to_end_of_line(lexer);

        let digits = selector.trim_start();
        let digits = &digits[..digits
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(digits.len())];
        let Ok(id) = digits.parse::<u64>() else {
            tracing::warn!(
                directive = DIRECTIVE,
                id = %selector,
                location = %self.location,
                "not a rule id; the directive was skipped"
            );
            return None;
        };
        if digits.len() != selector.trim().len() {
            tracing::warn!(
                directive = DIRECTIVE,
                id = %selector,
                location = %self.location,
                "ModSecurity v3 takes a single rule id here and reads `{selector}` \
                 as rule {id}; the update applies to rule {id} only"
            );
        }
        let actions = match actions.as_deref().map(action::parse_actions) {
            Some(Ok(actions)) if !actions.is_empty() => actions,
            Some(Err(error)) => {
                tracing::warn!(
                    directive = DIRECTIVE,
                    id,
                    location = %self.location,
                    %error,
                    "invalid action list; the directive was skipped"
                );
                return None;
            }
            _ => {
                tracing::warn!(
                    directive = DIRECTIVE,
                    id,
                    location = %self.location,
                    "no actions given; the directive was skipped"
                );
                return None;
            }
        };
        Some(Directive::SecRuleUpdateActionById {
            id,
            actions,
            location: self.location.clone(),
            comment_above: self.comment_above.clone(),
        })
    }

    /// Parse a SecRuleUpdateTargetByTag or SecRuleUpdateTargetByMsg directive.
    ///
    /// Syntax: `SecRuleUpdateTargetByTag TAG TARGET1[|TARGET2|...]` or
    /// `SecRuleUpdateTargetByMsg MSG TARGET1[|TARGET2|...]`, with the
    /// targets of `SecRuleUpdateTargetById`. ModSecurity v3 has no replaced
    /// target here (`seclang-parser.yy`), so a directive naming one is
    /// reported and skipped (`None`) rather than half applied.
    fn parse_update_target_by_metadata(
        &mut self,
        lexer: &mut Lexer,
        directive: &str,
    ) -> Result<Option<UpdateTargetByMetadata>> {
        let value = self.expect_argument(lexer, &format!("{directive} selector"))?;
        if value.is_empty() {
            return Err(Error::parse(
                format!("{directive} requires a value"),
                self.location.to_string(),
            ));
        }
        let (additions, exclusions) = self.parse_target_list(lexer, directive)?;
        if self.peek_more_arguments(lexer) {
            let replaced = self.expect_argument(lexer, &format!("{directive} argument"))?;
            tracing::warn!(
                directive,
                selector = %value,
                replaced = %replaced,
                location = %self.location,
                "ModSecurity v3 takes one list of targets here and no target to \
                 replace; the directive was skipped"
            );
            self.skip_to_end_of_line(lexer);
            return Ok(None);
        }
        Ok(Some(UpdateTargetByMetadata {
            value,
            additions,
            exclusions,
            location: self.location.clone(),
        }))
    }

    /// Parse the target list of a target update directive: additions, and
    /// exclusions written with `!`. At least one target is required.
    fn parse_target_list(
        &mut self,
        lexer: &mut Lexer,
        directive: &str,
    ) -> Result<(Vec<VariableSpec>, Vec<String>)> {
        let targets_str = self.expect_argument(lexer, &format!("{directive} targets"))?;
        let (additions, exclusions) = variable::parse_update_targets(&targets_str)?;
        if additions.is_empty() && exclusions.is_empty() {
            return Err(Error::parse(
                format!("{directive} requires at least one target"),
                self.location.to_string(),
            ));
        }
        Ok((additions, exclusions))
    }

    /// Parse a whitespace-separated list of rule IDs and inclusive ID ranges
    /// (`942100` or `942100-942199`).
    fn parse_id_selectors(&self, input: &str, context: &str) -> Result<Vec<RuleIdSelector>> {
        let mut selectors = Vec::new();
        for token in input.split_whitespace() {
            let selector = if let Some((start, end)) = token.split_once('-') {
                let start: u64 = start.trim().parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id range '{token}'"),
                        self.location.to_string(),
                    )
                })?;
                let end: u64 = end.trim().parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id range '{token}'"),
                        self.location.to_string(),
                    )
                })?;
                if start > end {
                    return Err(Error::parse(
                        format!("{context}: invalid rule id range '{token}' (start > end)"),
                        self.location.to_string(),
                    ));
                }
                RuleIdSelector::Range(start, end)
            } else {
                RuleIdSelector::Single(token.parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id '{token}'"),
                        self.location.to_string(),
                    )
                })?)
            };
            selectors.push(selector);
        }
        if selectors.is_empty() {
            return Err(Error::parse(
                format!("{context}: expected at least one rule id"),
                self.location.to_string(),
            ));
        }
        Ok(selectors)
    }

    /// Check whether more arguments follow on the current logical line.
    fn peek_more_arguments(&self, lexer: &mut Lexer) -> bool {
        lexer.skip_whitespace();
        lexer
            .peek()
            .is_some_and(|c| c != '\r' && c != '#' && !lexer::is_line_terminator(c))
    }

    /// Parse a boolean directive (On/Off).
    fn parse_boolean_directive(&mut self, lexer: &mut Lexer, name: &str) -> Result<Directive> {
        let value_str = self.expect_argument(lexer, name)?;
        let value = match value_str.to_lowercase().as_str() {
            "on" => true,
            "off" => false,
            _ => {
                return Err(Error::parse(
                    format!("invalid {} value: {} (expected On/Off)", name, value_str),
                    self.location.to_string(),
                ));
            }
        };

        match name {
            "SecRequestBodyAccess" => Ok(Directive::SecRequestBodyAccess(value)),
            "SecResponseBodyAccess" => Ok(Directive::SecResponseBodyAccess(value)),
            _ => Ok(Directive::Unknown(name.to_string())),
        }
    }

    /// Parse an Include directive.
    fn parse_include(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let path = self.expect_argument(lexer, "Include path")?;
        // A path split by a continuation (`Include rules/a\<LF>b.conf`) is refused
        // before anything is read.
        self.refuse_split_word(lexer)?;

        // Resolve relative paths (including globs) against the including file's
        // directory. A glob pattern never `exists()` as a literal path, so it is
        // detected explicitly rather than falling back to a CWD-relative path.
        let resolved_path =
            if let Some(parent) = self.location.file.as_ref().and_then(|f| f.parent()) {
                let candidate = parent.join(&path);
                let is_glob = path.contains(['*', '?', '[']);
                if candidate.exists() || is_glob {
                    candidate.to_string_lossy().to_string()
                } else {
                    path
                }
            } else {
                path
            };

        // Parse the included file(s)
        if self.follow_includes {
            self.parse_glob(&resolved_path)?;
        }

        Ok(Directive::Include(resolved_path.into()))
    }

    /// Parse a SecResponseBodyMimeType directive: one or more media types,
    /// separated by whitespace (also inside one quoted argument, as ModSecurity
    /// splits its argument on spaces).
    fn parse_secresponsebodymimetype(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let mut types = Vec::new();
        loop {
            let arg = self.expect_argument(lexer, "SecResponseBodyMimeType")?;
            types.extend(arg.split_ascii_whitespace().map(str::to_ascii_lowercase));
            if !self.peek_more_arguments(lexer) {
                break;
            }
        }
        if types.is_empty() {
            return Err(Error::parse(
                "SecResponseBodyMimeType: expected at least one media type",
                self.location.to_string(),
            ));
        }
        Ok(Directive::SecResponseBodyMimeType(types))
    }

    /// Parse a SecUnicodeMapFile directive: a file and a code page.
    fn parse_secunicodemapfile(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let path = self.expect_argument(lexer, "SecUnicodeMapFile path")?;
        let code_page = self.expect_argument(lexer, "SecUnicodeMapFile code page")?;
        let code_page = code_page.parse().map_err(|_| {
            Error::parse(
                format!("invalid SecUnicodeMapFile code page: {code_page}"),
                self.location.to_string(),
            )
        })?;
        // Relative to the file that names it, as Include is.
        let path = match self.location.file.as_ref().and_then(|f| f.parent()) {
            Some(parent) if parent.join(&path).exists() => parent.join(&path),
            _ => path.into(),
        };
        Ok(Directive::SecUnicodeMapFile { path, code_page })
    }

    /// Expect an unquoted argument.
    fn expect_argument(&mut self, lexer: &mut Lexer, context: &str) -> Result<String> {
        lexer.skip_whitespace();

        match lexer.next_token() {
            Some(token) => match token.kind {
                TokenKind::Word(s) | TokenKind::QuotedString(s) => Ok(s),
                _ => Err(Error::parse(
                    format!("expected {} but got {:?}", context, token.kind),
                    self.location.to_string(),
                )),
            },
            None => Err(Error::parse(
                format!("expected {} but got end of input", context),
                self.location.to_string(),
            )),
        }
    }

    /// Expect a quoted argument.
    fn expect_quoted_argument(&mut self, lexer: &mut Lexer, context: &str) -> Result<String> {
        lexer.skip_whitespace();

        match lexer.next_token() {
            Some(token) => match token.kind {
                TokenKind::QuotedString(s) => Ok(s),
                _ => Err(Error::parse(
                    format!("expected quoted {} but got {:?}", context, token.kind),
                    self.location.to_string(),
                )),
            },
            None => Err(Error::parse(
                format!("expected quoted {} but got end of input", context),
                self.location.to_string(),
            )),
        }
    }

    /// Check if next token is a quoted string.
    fn peek_quoted(&self, lexer: &mut Lexer) -> bool {
        lexer.skip_whitespace();
        lexer.peek().map(|c| c == '"' || c == '\'').unwrap_or(false)
    }

    /// Skip to end of current line.
    fn skip_to_end_of_line(&self, lexer: &mut Lexer) {
        // A comment token takes its line end with it: the line ends there too (waiting
        // for the next line end dropped the whole next line, a rule included).
        while let Some(token) = lexer.next_token() {
            if matches!(token.kind, TokenKind::Newline | TokenKind::Comment) {
                break;
            }
        }
    }

    /// Merge default actions with rule-specific actions.
    fn merge_default_actions(&self, rule_actions: Vec<Action>) -> Vec<Action> {
        let phase = phase_of(&rule_actions).unwrap_or(DEFAULT_PHASE);
        let defaults = self.defaults_for_phase(phase);

        // `block` means "whatever disruptive action the defaults name", so the
        // default's disruptive action has to be captured before the merge below
        // discards it in favour of the rule's own.
        let inherited_disruptive = defaults
            .iter()
            .find(|a| matches!(a, Action::Disruptive(_)))
            .cloned();

        // A rule's actions replace the defaults they supersede (a `nolog`
        // displaces the default `log`), but must not displace each other:
        // `t:a,t:b`, `setvar:x,setvar:y`, `tag:a,tag:b` and `ctl:a,ctl:b` are
        // all meant to apply, in order. Only a single-valued action given
        // twice in one rule (two `msg:`, say) keeps just the last.
        let mut result = defaults.to_vec();
        let mut own: Vec<Action> = Vec::with_capacity(rule_actions.len());
        for action in rule_actions {
            result.retain(|a| !action_supersedes(&action, a));
            own.retain(|a| !action_supersedes(&action, a));
            own.push(action);
        }
        result.extend(own);

        // Resolve `block` against the inherited disruptive action. CRS sets
        // `SecDefaultAction "phase:N,log,auditlog,pass"` and then tags nearly
        // every rule `block`, meaning "score me, and let 949110 decide" -- so
        // treating `block` as a deny of its own turns the anomaly-scoring model
        // into block-on-first-match.
        if let Some(pos) = result
            .iter()
            .position(|a| matches!(a, Action::Disruptive(DisruptiveAction::Block)))
        {
            match inherited_disruptive {
                // A default that is itself `block` says nothing; leave it be.
                Some(Action::Disruptive(DisruptiveAction::Block)) | None => {}
                Some(inherited) => result[pos] = inherited,
            }
        }

        result
    }

    /// Defaults configured for a phase, or none if that phase has no
    /// `SecDefaultAction`.
    fn defaults_for_phase(&self, phase: u8) -> &[Action] {
        self.default_actions
            .get(&phase)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }
}

/// The phase ModSecurity assigns when a rule does not name one.
const DEFAULT_PHASE: u8 = 2;

/// Phase named by a `phase:` action, if any.
fn phase_of(actions: &[Action]) -> Option<u8> {
    actions.iter().find_map(|a| match a {
        Action::Metadata(MetadataAction::Phase(p)) => Some(*p),
        _ => None,
    })
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether `new` supersedes `old`, so that `old` must be dropped when both are
/// present.
///
/// Actions that may legitimately repeat (transformations, `setvar`, `tag`,
/// `ctl`, `initcol`, ...) never supersede anything. Single-valued actions
/// supersede an earlier action of the same kind; `log`/`nolog` and
/// `auditlog`/`noauditlog` are opposites of one switch and supersede each other.
fn action_supersedes(new: &Action, old: &Action) -> bool {
    match (new, old) {
        (Action::Disruptive(_), Action::Disruptive(_)) => true,
        (Action::Flow(a), Action::Flow(b)) => {
            std::mem::discriminant(a) == std::mem::discriminant(b)
        }
        (Action::Metadata(a), Action::Metadata(b)) => {
            // `tag` accumulates; the rest are single-valued.
            !matches!(a, MetadataAction::Tag(_))
                && std::mem::discriminant(a) == std::mem::discriminant(b)
        }
        (Action::Logging(a), Action::Logging(b)) => {
            let group = |l: &LoggingAction| match l {
                LoggingAction::Log | LoggingAction::NoLog => Some(0),
                LoggingAction::AuditLog | LoggingAction::NoAuditLog => Some(1),
                LoggingAction::SanitiseMatched | LoggingAction::SanitizeMatched => Some(2),
                _ => None,
            };
            matches!((group(a), group(b)), (Some(x), Some(y)) if x == y)
        }
        (Action::Data(DataAction::Capture), Action::Data(DataAction::Capture)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_rule() {
        let mut parser = Parser::new();
        parser
            .parse(r#"SecRule REQUEST_URI "@contains /admin" "id:1,deny,status:403""#)
            .unwrap();

        assert_eq!(parser.directives.len(), 1);
        match &parser.directives[0] {
            Directive::SecRule(rule) => {
                assert_eq!(rule.variables.len(), 1);
                assert_eq!(rule.variables[0].name, VariableName::RequestUri);
            }
            _ => panic!("expected SecRule"),
        }
    }

    #[test]
    fn test_parse_secruleengine() {
        let mut parser = Parser::new();
        parser.parse("SecRuleEngine On").unwrap();

        assert_eq!(parser.directives.len(), 1);
        match &parser.directives[0] {
            Directive::SecRuleEngine(mode) => {
                assert_eq!(*mode, RuleEngineMode::On);
            }
            _ => panic!("expected SecRuleEngine"),
        }
    }

    #[test]
    fn test_relative_include_glob_resolves() {
        // `Include rules/*.conf` must resolve relative to the including file,
        // not the process CWD.
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("rules");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(
            sub.join("a.conf"),
            r#"SecRule REQUEST_URI "@contains /a" "id:101,phase:1,deny""#,
        )
        .unwrap();
        std::fs::write(
            sub.join("b.conf"),
            r#"SecRule REQUEST_URI "@contains /b" "id:102,phase:1,deny""#,
        )
        .unwrap();
        let entry = dir.path().join("entry.conf");
        std::fs::write(&entry, "Include rules/*.conf\n").unwrap();

        let mut parser = Parser::new();
        parser.parse_file(&entry).unwrap();
        let secrules = parser
            .directives
            .iter()
            .filter(|d| matches!(d, Directive::SecRule(_)))
            .count();
        assert_eq!(secrules, 2, "both included rule files should be parsed");
    }

    #[test]
    fn test_pmfromfile_relative_path_resolves() {
        // `@pmFromFile patterns.data` must resolve next to the rule file.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("patterns.data"), "evilword\n").unwrap();
        let conf = dir.path().join("rules.conf");
        std::fs::write(
            &conf,
            r#"SecRule ARGS "@pmFromFile patterns.data" "id:201,phase:1,deny""#,
        )
        .unwrap();

        let mut parser = Parser::new();
        parser.parse_file(&conf).unwrap();
        match &parser.directives[0] {
            Directive::SecRule(rule) => {
                let arg = &rule.operator.argument;
                let p = std::path::Path::new(arg);
                assert!(
                    p.is_absolute(),
                    "data path should be resolved to absolute: {arg}"
                );
                assert!(p.exists(), "resolved data path should exist: {arg}");
            }
            _ => panic!("expected SecRule"),
        }
    }

    #[test]
    fn test_normalise_path_transformation_alias() {
        // CRS uses the British spelling t:normalisePath; it must compile.
        let rs = crate::engine::CompiledRuleset::from_string(
            r#"SecRule REQUEST_URI "@contains /etc" "id:301,phase:1,t:normalisePath,deny""#,
        );
        assert!(
            rs.is_ok(),
            "normalisePath must be recognized: {:?}",
            rs.err()
        );
    }
    #[test]
    fn response_body_mime_types_are_parsed_lowercased_one_per_word() {
        let mut parser = Parser::new();
        parser
            .parse(
                "SecResponseBodyMimeType Text/Plain text/html\n\
                 SecResponseBodyMimeType \"text/xml  application/JSON\"\n\
                 SecResponseBodyMimeTypesClear\n",
            )
            .unwrap();
        let d = parser.directives();
        assert!(
            matches!(&d[0], Directive::SecResponseBodyMimeType(t) if t == &["text/plain", "text/html"])
        );
        assert!(
            matches!(&d[1], Directive::SecResponseBodyMimeType(t) if t == &["text/xml", "application/json"])
        );
        assert!(matches!(d[2], Directive::SecResponseBodyMimeTypesClear));
        assert!(Parser::new().parse("SecResponseBodyMimeType\n").is_err());
        assert!(Parser::new()
            .parse("SecResponseBodyMimeType \"  \"\n")
            .is_err());
    }
    #[test]
    fn an_include_cycle_is_a_load_error() {
        // It recursed until the stack overflowed and the process aborted.
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.conf");
        let b = dir.path().join("b.conf");
        std::fs::write(&a, "SecRuleEngine On\nInclude b.conf\n").unwrap();
        std::fs::write(&b, "Include a.conf\n").unwrap();
        let err = Parser::new().parse_file(&a).unwrap_err().to_string();
        assert!(
            err.contains("Include cycle") && err.contains("b.conf:1:1"),
            "{err}"
        );
        std::fs::write(&a, "Include *.conf\n").unwrap();
        let err = Parser::new().parse_file(&a).unwrap_err().to_string();
        assert!(err.contains("Include cycle"), "{err}");
        // The same file twice, one after the other, is no cycle.
        std::fs::write(&a, "Include b.conf\nInclude b.conf\n").unwrap();
        std::fs::write(&b, "SecRuleEngine On\n").unwrap();
        let mut parser = Parser::new();
        parser.parse_file(&a).unwrap();
        assert_eq!(
            parser.directives.len(),
            4,
            "two includes, each with its file's directive"
        );
    }

    #[test]
    fn include_nests_at_most_max_include_depth() {
        let dir = tempfile::tempdir().unwrap();
        let write_chain = |n: usize| {
            for i in 0..n {
                let next = if i + 1 < n {
                    format!("Include f{}.conf\n", i + 1)
                } else {
                    String::new()
                };
                std::fs::write(dir.path().join(format!("f{i}.conf")), next).unwrap();
            }
        };
        write_chain(MAX_INCLUDE_DEPTH);
        Parser::new()
            .parse_file(&dir.path().join("f0.conf"))
            .unwrap();
        write_chain(MAX_INCLUDE_DEPTH + 1);
        let err = Parser::new()
            .parse_file(&dir.path().join("f0.conf"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("more than 32"), "{err}");
    }

    #[test]
    fn an_include_that_opens_no_file_is_a_load_error() {
        // As in ModSecurity v3: a mistyped path loaded none of its rules, silently.
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path().join("entry.conf");
        for include in ["Include missing.conf\n", "Include rules/*.conf\n"] {
            std::fs::write(&entry, include).unwrap();
            let err = Parser::new().parse_file(&entry).unwrap_err().to_string();
            assert!(
                err.contains("no file matches") && err.contains("entry.conf:1:1"),
                "{err}"
            );
        }
    }

    #[test]
    fn includes_can_be_listed_without_being_read() {
        let mut parser = Parser::new().follow_includes(false);
        parser
            .parse("Include /nowhere/*.conf\nSecRuleEngine On\n")
            .unwrap();
        assert!(
            matches!(&parser.directives[0], Directive::Include(p) if p == Path::new("/nowhere/*.conf"))
        );
        assert_eq!(parser.directives.len(), 2);
    }

    #[test]
    fn a_line_continuation_inside_a_word_is_a_load_error() {
        // `Inc\<LF>lude` read as `Include` here and as two words in v3.
        for (text, at) in [
            ("Inc\\\nlude /etc/x.conf\n", "1:4"),
            ("SecRuleEngine On\nSec\\\r\nRuleEngine Off\n", "2:4"),
            ("SecRule ARGS:a\\\nb \"@rx x\" \"id:1,deny\"\n", "1:15"),
        ] {
            let err = Parser::new().parse(text).unwrap_err().to_string();
            assert!(
                err.contains("continuation inside a word") && err.contains(at),
                "{text:?}: {err}"
            );
        }
        Parser::new()
            .parse("SecRule ARGS \\\n  \"@rx x\" \\\n \"id:1,\\\n phase:1,deny\"\n")
            .unwrap();
    }

    #[test]
    fn a_comment_ending_a_skipped_directive_keeps_the_next_line() {
        // Found by neblina's security review of 0.20.0: the comment took its line end,
        // and the skip went on to the end of the next line, which never ran.
        for first in [
            "SecComponentSignature x #c",
            "SecCollectionTimeout 600 # seconds",
            "SecResponseBodyMimeTypesClear #c",
            "SecStatusEngine On #c",
            "SecRuleUpdateActionById 1 \"pass\" #c",
        ] {
            let mut parser = Parser::new();
            parser
                .parse(&format!(
                    "{first}\nSecRule ARGS \"@contains a\" \"id:2,phase:1,deny\"\n"
                ))
                .unwrap();
            let rules = parser
                .directives
                .iter()
                .filter(|d| matches!(d, Directive::SecRule(_)))
                .count();
            assert_eq!(rules, 1, "{first:?}");
        }
    }

    #[test]
    fn a_split_word_is_refused_at_the_end_of_the_text_and_before_an_include_reads() {
        // Found by review: the check ran only when another token followed.
        for (text, at) in [
            ("SecRuleRemoveById 9421\\\n00", "1:23"),
            ("SecRule ARGS:a\\\nb \"@rx x\" \"id:1,deny\"", "1:15"),
            ("SecRuleRemoveByTag attack-\\\nsqli\n", "1:27"),
            ("SecRuleRemoveByMsg SQL\\\nInjection", "1:23"),
        ] {
            let err = Parser::new().parse(text).unwrap_err().to_string();
            assert!(
                err.contains("continuation inside a word") && err.contains(at),
                "{text:?}: {err}"
            );
        }
        Parser::new()
            .parse("SecRuleRemoveByMsg SQL \\\n Injection")
            .unwrap();
        // The split path is refused before the file it names is read.
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path().join("entry.conf");
        std::fs::write(dir.path().join("ab.conf"), "Include entry.conf\n").unwrap();
        std::fs::write(&entry, "Include a\\\nb.conf\n").unwrap();
        let err = Parser::new().parse_file(&entry).unwrap_err().to_string();
        assert!(
            err.contains("continuation inside a word") && !err.contains("cycle"),
            "{err}"
        );
    }

    #[test]
    fn include_reads_at_most_max_included_files() {
        // Each file includes the next twice: depth 13, 8191 reads.
        let dir = tempfile::tempdir().unwrap();
        for i in 0..13 {
            let text = if i < 12 {
                format!("Include f{n}.conf\nInclude f{n}.conf\n", n = i + 1)
            } else {
                String::new()
            };
            std::fs::write(dir.path().join(format!("f{i}.conf")), text).unwrap();
        }
        let start = std::time::Instant::now();
        let err = Parser::new()
            .parse_file(&dir.path().join("f0.conf"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("more than 4096 files"), "{err}");
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn stray_backslashes_and_the_deepest_include_fit_a_small_stack() {
        // 1 MiB of stray backslashes recursed once per backslash; and 32 levels of
        // Include on the stack a wasm module has.
        let dir = tempfile::tempdir().unwrap();
        for i in 0..MAX_INCLUDE_DEPTH {
            let next = if i + 1 < MAX_INCLUDE_DEPTH {
                format!("Include f{}.conf\n", i + 1)
            } else {
                "SecRuleEngine On\n".into()
            };
            std::fs::write(dir.path().join(format!("f{i}.conf")), next).unwrap();
        }
        let first = dir.path().join("f0.conf");
        std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(move || {
                let text = format!("{} SecRuleEngine On\n", "\\".repeat(1 << 20));
                let _ = Parser::new().parse(&text);
                Parser::new().parse_file(&first).unwrap();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn include_refuses_recursive_globs() {
        // Found by fuzzing: `Include //////**///x` walked the whole filesystem.
        let start = std::time::Instant::now();
        let err = Parser::new()
            .parse("Include \"/**/nothing-here.conf\"\n")
            .unwrap_err();
        assert!(err.to_string().contains("recursive glob"), "{err}");
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }
}

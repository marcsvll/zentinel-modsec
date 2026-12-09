//! Lexer for ModSecurity configuration syntax.

use std::iter::Peekable;
use std::str::Chars;

/// Token produced by the lexer.
#[derive(Debug, Clone)]
pub struct Token {
    /// The type of token.
    pub kind: TokenKind,
    /// Line number (1-indexed).
    pub line: usize,
    /// Column number (1-indexed).
    pub column: usize,
}

/// Types of tokens.
#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    /// A directive name (e.g., SecRule, SecAction).
    Directive(String),
    /// An unquoted word.
    Word(String),
    /// A quoted string (single or double quotes).
    QuotedString(String),
    /// A comment (starting with #).
    Comment,
    /// A newline.
    Newline,
    /// End of input.
    Eof,
}

/// Whether `c` ends a line. Besides `\n` these are the Unicode line
/// terminators, which a text editor shows as a line break. The parser refuses
/// a text with one before lexing it (`Parser::refuse_unicode_line_terminators`).
pub(super) fn is_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Whether ModSecurity v3 accepts `c` between tokens or as part of a line
/// end. Its scanner knows space and tab as whitespace and `\n` or `\r\n` as a
/// line end, nothing else.
fn is_modsecurity_separator(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Lexer for ModSecurity configuration.
pub struct Lexer<'a> {
    input: Peekable<Chars<'a>>,
    line: usize,
    column: usize,
    at_line_start: bool,
    /// Separators ModSecurity v3 rejects that have been warned about, so
    /// that each one is reported once per input.
    reported_separators: Vec<char>,
    /// Where a quote the input never closes opened (line, column): everything
    /// after it was read as one argument, which the parser refuses.
    unterminated_quote: Option<(usize, usize)>,
    /// The text of the last comment read, `#` included.
    comment: String,
    /// Where a line continuation first split a word (the backslash's line and
    /// column): `Inc\<LF>lude`. ModSecurity v3 ends a word at a continuation, so it
    /// reads two words there; joining them would read another directive than v3
    /// does, so the parser refuses it.
    split_word: Option<(usize, usize)>,
}

impl<'a> Lexer<'a> {
    /// Create a new lexer for the given input.
    pub fn new(input: &'a str) -> Self {
        Self {
            input: input.chars().peekable(),
            line: 1,
            column: 1,
            at_line_start: true,
            reported_separators: Vec::new(),
            unterminated_quote: None,
            comment: String::new(),
            split_word: None,
        }
    }

    /// Where a line continuation first split a word, if one did.
    pub(super) fn split_word(&self) -> Option<(usize, usize)> {
        self.split_word
    }

    /// The text of the comment the last [`TokenKind::Comment`] was, `#`
    /// included, up to the line terminator that ended it.
    pub(super) fn take_comment(&mut self) -> String {
        std::mem::take(&mut self.comment)
    }

    /// Where the first quote the input opened and never closed is.
    pub(super) fn unterminated_quote(&self) -> Option<(usize, usize)> {
        self.unterminated_quote
    }

    /// Read a directive whose full argument is one literal, including unquoted spaces.
    pub(super) fn remaining_argument(&mut self) -> String {
        let mut text = String::new();
        let mut continued = false;
        // Where the last continuation's backslash was, and whether a word ended
        // right before it.
        let mut joint: Option<(usize, usize, bool)> = None;
        loop {
            let (start_line, start_column) = (self.line, self.column);
            let mut raw = String::new();
            while self.peek().is_some_and(|ch| !is_line_terminator(ch)) {
                raw.push(self.advance().unwrap());
            }
            // A word on both sides of the continuation: v3 reads two words.
            if let Some((line, column, word_before)) = joint.take() {
                let goes_on = raw
                    .chars()
                    .next()
                    .is_some_and(|c| !c.is_whitespace() && c != '#');
                if word_before && goes_on {
                    self.split_word.get_or_insert((line, column));
                }
            }
            let line = raw.trim();
            if let Some(prefix) = line.strip_suffix('\\') {
                let column = start_column + raw.trim_end().chars().count() - 1;
                let word_before = prefix.chars().last().is_some_and(|c| !c.is_whitespace());
                joint = Some((start_line, column, word_before));
            }
            if continued && line.is_empty() {
                // Nothing was continued: the directive ends at the blank line.
                break;
            }
            if !continued || !line.starts_with('#') {
                if let Some(prefix) = line.strip_suffix('\\') {
                    text.push_str(prefix);
                    continued = true;
                } else {
                    text.push_str(line);
                    break;
                }
            }
            if self.advance().is_none() {
                break;
            }
        }
        let text = text.trim();
        ['"', '\'']
            .into_iter()
            .find_map(|quote| text.strip_prefix(quote)?.strip_suffix(quote))
            .unwrap_or(text)
            .to_owned()
    }

    /// Peek at the next character without consuming it.
    pub fn peek(&mut self) -> Option<char> {
        self.input.peek().copied()
    }

    /// Consume the next character.
    fn advance(&mut self) -> Option<char> {
        let c = self.input.next();
        if let Some(ch) = c {
            if is_line_terminator(ch) {
                self.line += 1;
                self.column = 1;
                self.at_line_start = true;
            } else {
                self.column += 1;
                if !ch.is_whitespace() {
                    self.at_line_start = false;
                }
            }
        }
        c
    }

    /// Consume a character that separates tokens or ends a line. One that
    /// ModSecurity v3 does not accept there is reported, at its first
    /// occurrence, so that a configuration which only loads here does not
    /// pass silently.
    fn advance_separator(&mut self) {
        let (line, column) = (self.line, self.column);
        if let Some(c) = self.advance() {
            if !is_modsecurity_separator(c) && !self.reported_separators.contains(&c) {
                self.reported_separators.push(c);
                tracing::warn!(
                    line,
                    column,
                    character = %format_args!("U+{:04X}", u32::from(c)),
                    "ModSecurity v3 does not accept this character as whitespace or a line end; \
                     further occurrences are not reported"
                );
            }
        }
    }

    /// Skip whitespace (but not newlines), including backslash-newline continuations.
    pub fn skip_whitespace(&mut self) {
        loop {
            match self.input.peek() {
                // Every whitespace character read_word stops at, '\r' and
                // form feed included, has to be consumed here: otherwise the
                // token stream ends at it and silently drops every directive
                // after it. Line terminators are left for next_token.
                Some(&c) if c.is_whitespace() && !is_line_terminator(c) => {
                    self.advance_separator();
                }
                Some(&'\\') => {
                    // Check for line continuation
                    let mut chars = self.input.clone();
                    chars.next(); // consume the backslash
                    if chars.peek() == Some(&'\n') {
                        self.advance(); // consume backslash
                        self.advance(); // consume newline
                                        // Continue skipping whitespace on next line
                    } else if chars.peek() == Some(&'\r') {
                        chars.next();
                        if chars.peek() == Some(&'\n') {
                            self.advance(); // consume backslash
                            self.advance(); // consume \r
                            self.advance(); // consume \n
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    /// Skip whitespace including newlines.
    ///
    /// Part of the tokenizer's API; no directive parser needs it yet.
    #[allow(dead_code)]
    fn skip_all_whitespace(&mut self) {
        while let Some(&c) = self.input.peek() {
            if c.is_whitespace() {
                self.advance();
            } else {
                break;
            }
        }
    }

    /// Get the next token.
    pub fn next_token(&mut self) -> Option<Token> {
        self.skip_whitespace();
        // skip_whitespace has consumed every line continuation, so backslashes
        // here that lead into no word are stray. They have always been ignored.
        // A run of them is looked at once (a call, or a look ahead, per backslash
        // made a text of backslashes deep or quadratic); its last one continues
        // the line when a line break follows.
        while self.peek() == Some('\\') {
            let mut ahead = self.input.clone();
            let mut run = 0usize;
            while ahead.peek() == Some(&'\\') {
                ahead.next();
                run += 1;
            }
            let next = ahead.peek().copied();
            if next.is_some_and(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '#')) {
                break; // a word with leading backslashes (`\\server\share`)
            }
            let continues = match next {
                Some('\n') => true,
                Some('\r') => {
                    ahead.next();
                    ahead.peek() == Some(&'\n')
                }
                _ => false,
            };
            let stray = if continues { run - 1 } else { run };
            if stray == 0 {
                // The lone backslash continues the line: skip_whitespace takes it.
                let at = (self.line, self.column);
                self.skip_whitespace();
                if (self.line, self.column) == at {
                    break;
                }
                continue;
            }
            tracing::warn!(
                line = self.line,
                column = self.column,
                count = stray,
                "ignoring stray backslashes"
            );
            for _ in 0..stray {
                self.advance();
            }
            self.skip_whitespace();
        }

        let line = self.line;
        let column = self.column;

        match self.peek()? {
            c if is_line_terminator(c) => {
                self.advance_separator();
                Some(Token {
                    kind: TokenKind::Newline,
                    line,
                    column,
                })
            }
            '#' => {
                // Comment - to the end of the line, kept for the parser
                // (`Parser::comment_above`).
                let mut text = String::new();
                while let Some(c) = self.peek() {
                    if is_line_terminator(c) {
                        self.advance_separator();
                        break;
                    }
                    text.extend(self.advance());
                }
                self.comment = text;
                Some(Token {
                    kind: TokenKind::Comment,
                    line,
                    column,
                })
            }
            '"' | '\'' => {
                let quote = self.advance().unwrap();
                let (s, closed) = self.read_quoted_string(quote);
                if !closed {
                    self.unterminated_quote.get_or_insert((line, column));
                }
                Some(Token {
                    kind: TokenKind::QuotedString(s),
                    line,
                    column,
                })
            }
            _ => {
                // Capture at_line_start BEFORE reading the word (since advance() will set it to false)
                let was_at_line_start = self.at_line_start;
                let word = self.read_word();
                if word.is_empty() {
                    return None;
                }

                // Check if this is a directive (at start of line, starts with Sec or Include)
                let kind = if was_at_line_start
                    && (word.to_lowercase().starts_with("sec") || word.to_lowercase() == "include")
                {
                    TokenKind::Directive(word)
                } else {
                    TokenKind::Word(word)
                };

                Some(Token { kind, line, column })
            }
        }
    }

    /// Consume a `\r` that directly precedes `\n`, so a CRLF line ending is
    /// treated like LF wherever a line continuation is recognised.
    fn skip_cr_before_lf(&mut self) {
        if self.input.peek() == Some(&'\r') {
            let mut ahead = self.input.clone();
            ahead.next();
            if ahead.peek() == Some(&'\n') {
                self.advance();
            }
        }
    }

    /// Read a quoted string, handling line continuation.
    /// The string up to the closing `quote`, and whether the quote was closed
    /// (the input may end first).
    fn read_quoted_string(&mut self, quote: char) -> (String, bool) {
        let mut s = String::new();
        let mut escaped = false;
        let mut closed = false;

        while let Some(c) = self.advance() {
            if escaped {
                match c {
                    '\n' => {
                        // Line continuation inside quoted string - skip newline and leading whitespace
                        while self.peek().map(|c| c == ' ' || c == '\t').unwrap_or(false) {
                            self.advance();
                        }
                    }
                    '\r' => {
                        // Handle Windows line endings
                        if self.peek() == Some('\n') {
                            self.advance();
                        }
                        // Skip leading whitespace
                        while self.peek().map(|c| c == ' ' || c == '\t').unwrap_or(false) {
                            self.advance();
                        }
                    }
                    'n' => s.push('\n'),
                    't' => s.push('\t'),
                    'r' => s.push('\r'),
                    '\\' => s.push('\\'),
                    '"' => s.push('"'),
                    '\'' => s.push('\''),
                    _ => {
                        s.push('\\');
                        s.push(c);
                    }
                }
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == quote {
                closed = true;
                break;
            } else {
                s.push(c);
            }
        }

        (s, closed)
    }

    /// Read an unquoted word, handling backslash-newline continuation.
    fn read_word(&mut self) -> String {
        let mut s = String::new();

        while let Some(&c) = self.input.peek() {
            if c == '\\' {
                // Check for line continuation
                let at = (self.line, self.column);
                self.advance();
                self.skip_cr_before_lf();
                if self.peek() == Some('\n') {
                    self.advance();
                    // A word goes on after the continuation: v3 reads two words.
                    let goes_on = self
                        .input
                        .peek()
                        .is_some_and(|&n| !n.is_whitespace() && !matches!(n, '"' | '\'' | '#'));
                    if !s.is_empty() && goes_on {
                        self.split_word.get_or_insert(at);
                    }
                    continue;
                } else {
                    // Not a line continuation, include the backslash
                    s.push('\\');
                    continue;
                }
            }
            if c.is_whitespace() || c == '"' || c == '\'' || c == '#' {
                break;
            }
            s.push(c);
            self.advance();
        }

        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lex_directive() {
        let mut lexer = Lexer::new("SecRule");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));
    }

    #[test]
    fn test_lex_quoted_string() {
        let mut lexer = Lexer::new(r#""hello world""#);
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::QuotedString(s) if s == "hello world"));
    }

    #[test]
    fn test_lex_escaped_quote() {
        let mut lexer = Lexer::new(r#""hello \"world\"""#);
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::QuotedString(s) if s == r#"hello "world""#));
    }

    #[test]
    fn test_lex_comment() {
        let mut lexer = Lexer::new("# this is a comment\nSecRule");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Comment));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));
    }

    #[test]
    fn test_lex_line_continuation_inside_a_word_is_reported() {
        // ModSecurity v3 ends a word at a continuation; the parser refuses one
        // that splits a word.
        for (input, at) in [
            ("Sec\\\nRule", Some((1, 4))),
            ("SecRule ARGS:a\\\r\nb", Some((1, 15))),
            ("SecRule ARGS \\\n  REQUEST_URI", None),
            ("SecRule ARGS\\\n \"@rx a\"", None),
            ("SecRule ARGS\\\n\"@rx a\"", None),
        ] {
            let mut lexer = Lexer::new(input);
            while lexer.next_token().is_some() {}
            assert_eq!(lexer.split_word(), at, "{input:?}");
        }
    }

    #[test]
    fn test_lex_line_continuation_between_tokens() {
        // Line continuation between tokens
        let mut lexer = Lexer::new("SecRule \\\n  REQUEST_URI");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Word(s) if s == "REQUEST_URI"));
    }

    #[test]
    fn test_lex_full_rule() {
        let mut lexer = Lexer::new(r#"SecRule REQUEST_URI "@contains /admin" "id:1,deny""#);

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Word(s) if s == "REQUEST_URI"));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::QuotedString(s) if s == "@contains /admin"));

        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::QuotedString(s) if s == "id:1,deny"));
    }

    #[test]
    fn test_crlf_line_endings_do_not_end_the_token_stream() {
        let mut lexer =
            Lexer::new("SecRuleEngine On\r\nSecRule REQUEST_URI \"@contains a\" \"id:1,deny\"\r\n");
        let mut directives = 0;
        while let Some(t) = lexer.next_token() {
            if matches!(t.kind, TokenKind::Directive(_)) {
                directives += 1;
            }
        }
        assert_eq!(directives, 2, "both directives must be seen");
    }

    #[test]
    fn test_whitespace_other_than_space_and_tab_does_not_end_the_token_stream() {
        for separator in ["\x0c", "\x0b", "\u{a0}", "\u{2003}"] {
            let input = format!("SecRuleEngine On\n{separator}\nSecRuleEngine Off");
            let mut lexer = Lexer::new(&input);
            let mut directives = 0;
            while let Some(t) = lexer.next_token() {
                if matches!(t.kind, TokenKind::Directive(_)) {
                    directives += 1;
                }
            }
            assert_eq!(directives, 2, "{separator:?}");
        }
    }

    fn kinds(input: &str) -> Vec<TokenKind> {
        let mut lexer = Lexer::new(input);
        std::iter::from_fn(|| lexer.next_token())
            .map(|token| token.kind)
            .collect()
    }

    #[test]
    fn test_unicode_line_terminators_start_a_new_line() {
        for terminator in ["\u{85}", "\u{2028}", "\u{2029}"] {
            assert_eq!(
                kinds(&format!("SecRuleEngine On{terminator}SecRuleEngine Off")),
                kinds("SecRuleEngine On\nSecRuleEngine Off"),
                "{terminator:?}"
            );
        }
    }

    #[test]
    fn test_stray_backslash_is_ignored() {
        for (with_backslash, without) in [
            ("SecRuleEngine On \\", "SecRuleEngine On "),
            (
                "SecRuleEngine On \\ \nSecRuleEngine Off",
                "SecRuleEngine On  \nSecRuleEngine Off",
            ),
            (
                "SecRuleEngine On\n\\ \nSecRuleEngine Off",
                "SecRuleEngine On\n \nSecRuleEngine Off",
            ),
            ("SecRuleEngine On \\\rOff", "SecRuleEngine On \rOff"),
            ("SecRuleEngine \\\"On\"", "SecRuleEngine \"On\""),
            ("SecRuleEngine On \\# note", "SecRuleEngine On # note"),
            // The first backslash is stray, the second continues the line.
            (
                "SecRuleEngine On \\\\\nSecRuleEngine Off",
                "SecRuleEngine On \\\nSecRuleEngine Off",
            ),
        ] {
            assert_eq!(kinds(with_backslash), kinds(without), "{with_backslash:?}");
        }
    }

    #[test]
    fn test_word_keeps_its_leading_backslashes() {
        let mut lexer = Lexer::new(r"Include \\server\share\rules.conf");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "Include"));
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Word(s) if s == r"\\server\share\rules.conf"));
    }

    #[test]
    fn test_crlf_line_continuation() {
        let mut lexer = Lexer::new("SecRule \\\r\n  REQUEST_URI");
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Directive(s) if s == "SecRule"));
        let token = lexer.next_token().unwrap();
        assert!(matches!(token.kind, TokenKind::Word(s) if s == "REQUEST_URI"));
    }
}

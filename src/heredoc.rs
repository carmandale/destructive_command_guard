//! Two-tier heredoc and inline script detection.
//!
//! This module implements a tiered detection architecture for heredoc and inline
//! script analysis, balancing performance with detection accuracy.
//!
//! # Architecture
//!
//! ```text
//! Command Input
//!      │
//!      ▼
//! ┌─────────────────┐
//! │ Tier 1: Trigger │ ─── No match ──► ALLOW (fast path)
//! │   (<100μs)      │
//! └────────┬────────┘
//!          │ Match
//!          ▼
//! ┌─────────────────┐
//! │ Tier 2: Extract │ ─── Error/Timeout ──► ALLOW + warn
//! │   (<1ms)        │
//! └────────┬────────┘
//!          │ Success
//!          ▼
//! ┌─────────────────┐
//! │ Tier 3: AST     │ ─── No match ──► ALLOW
//! │   (<5ms)        │ ─── Match ──► BLOCK
//! └─────────────────┘
//! ```
//!
//! # Tier 1: Trigger Detection
//!
//! Ultra-fast detection using [`RegexSet`] for parallel matching.
//! Zero allocations on non-match path. MUST have zero false negatives.
//!
//! # Tier 2: Content Extraction
//!
//! Extracts heredoc/inline script content with bounded memory and time.
//! Graceful degradation on malformed input.
//!
//! # Tier 3: AST Pattern Matching (future)
//!
//! Uses ast-grep-core for structural pattern matching.
//! Language-specific patterns for destructive operations.

use crate::normalize;
use memchr::memchr;
use regex::RegexSet;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tracing::{debug, instrument, trace, warn};

/// Tier 1 trigger patterns for heredoc and inline script detection.
///
/// These patterns are designed for maximum recall (zero false negatives).
/// False positives are acceptable - they just trigger Tier 2 analysis.
///
/// # Performance
///
/// Uses [`RegexSet`] for parallel matching in a single pass over the input.
/// Target latency: <10μs for non-matching, <100μs for matching.
///
/// Note: heredoc operators (e.g. `<<EOF`, `<<< "..."`) are detected via a small,
/// quote-aware scanner so we can suppress obvious false positives inside quoted
/// literals (commit messages, search patterns, etc.) without introducing false
/// negatives for real shell syntax (including `$()`/backtick substitutions).
const HEREDOC_TRIGGER_PATTERNS: [&str; 13] = [
    // Inline interpreter execution. These patterns intentionally allow:
    // - interleaved flags (python -I -c, bash --norc -c)
    // - combined short-flag clusters (bash -lc, node -pe, perl -pi -e)
    // - Windows .exe extensions (python.exe, python3.11.exe, etc.)
    // - Attached quotes (python -c"...", bash -c'...')
    //
    // Tier 1 MUST have zero false negatives for Tier 2 extraction.
    //
    // Here-string operator (<<<).
    // Tier 2 extracts here-strings via context-free regex, so Tier 1 must
    // trigger on any occurrence of <<< (even inside quotes) to maintain the
    // superset invariant.  False positives are acceptable for Tier 1.
    r"<<<",
    // Python inline execution (matches python, python3, python3.11, python.exe, python3.11.exe, etc.)
    r#"\bpython[0-9.]*(?:\.exe)?\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+-[A-Za-z]*[ce][A-Za-z]*(?:\s|['"]|$)"#,
    // Ruby inline execution (matches ruby, ruby3, ruby3.0, ruby.exe, etc.)
    r#"\bruby[0-9.]*(?:\.exe)?\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+-[A-Za-z]*e[A-Za-z]*(?:\s|['"]|$)"#,
    r#"\birb[0-9.]*(?:\.exe)?\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+-[A-Za-z]*e[A-Za-z]*(?:\s|['"]|$)"#,
    // Perl inline execution (matches perl, perl5, perl5.36, perl.exe, etc.)
    r#"\bperl[0-9.]*(?:\.exe)?\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+-[A-Za-z]*[eE][A-Za-z]*(?:\s|['"]|$)"#,
    // Node.js inline execution (matches node, node18, nodejs, node.exe, etc.)
    r#"\bnode(?:js)?[0-9.]*(?:\.exe)?\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+-[A-Za-z]*[ep][A-Za-z]*(?:\s|['"]|$)"#,
    // PHP inline execution
    r#"\bphp[0-9.]*(?:\.exe)?\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+-[A-Za-z]*r[A-Za-z]*(?:\s|['"]|$)"#,
    // Lua inline execution
    r#"\blua[0-9.]*(?:\.exe)?\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+-[A-Za-z]*e[A-Za-z]*(?:\s|['"]|$)"#,
    // Shell inline execution (sh -c, bash -c, zsh -c, fish -c, bash -lc, etc.)
    r#"\b(?:sh|bash|zsh|fish)(?:\.exe)?\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+-[A-Za-z]*c[A-Za-z]*(?:\s|['"]|$)"#,
    // Piped execution to interpreters (versioned, with optional .exe)
    r"\|\s*(?:python[0-9.]*|ruby[0-9.]*|perl[0-9.]*|node(?:js)?[0-9.]*|php[0-9.]*|lua[0-9.]*|sh|bash)(?:\.exe)?\b",
    // Piped to xargs (can execute arbitrary commands)
    r"\|\s*xargs\s",
    // exec/eval in various contexts
    r#"\beval\s+['"]"#,
    r#"\bexec\s+['"]"#,
];

const MANUAL_HEREDOC_TRIGGER_INDEX: usize = HEREDOC_TRIGGER_PATTERNS.len();

static HEREDOC_TRIGGERS: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(HEREDOC_TRIGGER_PATTERNS).expect("heredoc trigger patterns should compile")
});

#[inline]
#[must_use]
fn contains_active_heredoc_operator(command: &str) -> bool {
    if memchr(b'<', command.as_bytes()).is_none() {
        return false;
    }
    contains_active_heredoc_operator_recursive(command, 0, 0)
}

#[must_use]
fn contains_active_heredoc_operator_recursive(
    command: &str,
    start: usize,
    recursion_depth: usize,
) -> bool {
    // Prevent stack overflow on pathological input.
    //
    // Tier 1 must have zero false negatives; on recursion exhaustion we conservatively
    // trigger (false positives are acceptable here).
    if recursion_depth > 500 {
        return true;
    }

    let bytes = command.as_bytes();
    let len = bytes.len();
    let mut i = start.min(len);

    while i < len {
        match bytes[i] {
            b'<' if i + 1 < len && bytes[i + 1] == b'<' => {
                // Active shell heredoc/here-string operator.
                return true;
            }
            b'\\' => {
                // Handle CRLF escape (consumes 3 bytes: \, \r, \n)
                if i + 2 < len && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                    i += 3;
                } else {
                    // Skip escaped byte. Conservative for UTF-8 (see context.rs notes).
                    i = (i + 2).min(len);
                }
            }
            b'\'' => {
                // Single-quoted segment (no escapes, no substitutions).
                i += 1;
                while i < len && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            }
            b'"' => {
                // Double-quoted segment: ignore literal `<<` inside, but scan nested `$()`/backticks.
                let (found, next) = scan_double_quotes_for_heredoc(command, i + 1, recursion_depth);
                if found {
                    return true;
                }
                i = next;
            }
            b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                let (found, next) =
                    scan_dollar_paren_for_heredoc_recursive(command, i, recursion_depth + 1);
                if found {
                    return true;
                }
                i = next;
            }
            b'`' => {
                let (found, next) =
                    scan_backticks_for_heredoc_recursive(command, i, recursion_depth + 1);
                if found {
                    return true;
                }
                i = next;
            }
            _ => {
                i += 1;
            }
        }
    }

    false
}

#[must_use]
fn scan_double_quotes_for_heredoc(
    command: &str,
    start: usize,
    recursion_depth: usize,
) -> (bool, usize) {
    if recursion_depth > 500 {
        return (true, command.len());
    }

    let bytes = command.as_bytes();
    let len = bytes.len();
    let mut i = start.min(len);

    while i < len {
        match bytes[i] {
            b'"' => return (false, i + 1),
            b'\\' => {
                i = (i + 2).min(len);
            }
            b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                let (found, next) =
                    scan_dollar_paren_for_heredoc_recursive(command, i, recursion_depth + 1);
                if found {
                    return (true, next);
                }
                i = next;
            }
            b'`' => {
                let (found, next) =
                    scan_backticks_for_heredoc_recursive(command, i, recursion_depth + 1);
                if found {
                    return (true, next);
                }
                i = next;
            }
            _ => {
                i += 1;
            }
        }
    }

    (false, len)
}

#[must_use]
fn scan_dollar_paren_for_heredoc_recursive(
    command: &str,
    start: usize,
    recursion_depth: usize,
) -> (bool, usize) {
    // Prevent stack overflow on pathological input.
    if recursion_depth > 500 {
        return (true, command.len());
    }

    let bytes = command.as_bytes();
    let len = bytes.len();

    debug_assert_eq!(bytes.get(start), Some(&b'$'));
    debug_assert_eq!(bytes.get(start + 1), Some(&b'('));

    let mut i = start + 2;
    let mut depth: u32 = 1;

    while i < len {
        match bytes[i] {
            b'<' if i + 1 < len && bytes[i + 1] == b'<' => {
                return (true, i + 2);
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                if depth == 1 {
                    // End of command substitution.
                    return (false, i + 1);
                }
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'\\' => {
                i = (i + 2).min(len);
            }
            b'\'' => {
                // Single quotes inside: consume until closing.
                i += 1;
                while i < len && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            }
            b'"' => {
                let (found, next) = scan_double_quotes_for_heredoc(command, i + 1, recursion_depth);
                if found {
                    return (true, next);
                }
                i = next;
            }
            b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                let (found, next) =
                    scan_dollar_paren_for_heredoc_recursive(command, i, recursion_depth + 1);
                if found {
                    return (true, next);
                }
                i = next;
            }
            b'`' => {
                let (found, next) =
                    scan_backticks_for_heredoc_recursive(command, i, recursion_depth + 1);
                if found {
                    return (true, next);
                }
                i = next;
            }
            _ => {
                i += 1;
            }
        }
    }

    (false, len)
}

#[must_use]
fn scan_backticks_for_heredoc_recursive(
    command: &str,
    start: usize,
    recursion_depth: usize,
) -> (bool, usize) {
    if recursion_depth > 500 {
        return (true, command.len());
    }

    let bytes = command.as_bytes();
    let len = bytes.len();

    debug_assert_eq!(bytes.get(start), Some(&b'`'));

    let mut i = start + 1;
    while i < len {
        match bytes[i] {
            b'<' if i + 1 < len && bytes[i + 1] == b'<' => {
                return (true, i + 2);
            }
            b'\\' => {
                i = (i + 2).min(len);
            }
            b'\'' => {
                i += 1;
                while i < len && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            }
            b'"' => {
                let (found, next) = scan_double_quotes_for_heredoc(command, i + 1, recursion_depth);
                if found {
                    return (true, next);
                }
                i = next;
            }
            b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                let (found, next) =
                    scan_dollar_paren_for_heredoc_recursive(command, i, recursion_depth + 1);
                if found {
                    return (true, next);
                }
                i = next;
            }
            b'`' => {
                return (false, i + 1);
            }
            _ => {
                i += 1;
            }
        }
    }

    (false, len)
}

/// Result of Tier 1 trigger detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerResult {
    /// No heredoc/inline script indicators found - fast path to ALLOW.
    NoTrigger,
    /// Trigger detected - proceed to Tier 2 extraction.
    Triggered,
}

/// Check if a command contains heredoc or inline script indicators.
///
/// This is Tier 1 of the detection pipeline - ultra-fast screening.
///
/// # Guarantees
///
/// - Zero false negatives: if Tier 2 would find a heredoc, this MUST trigger
/// - Zero allocations on non-match path
/// - Target latency: <10μs for non-matching commands
///
/// # Examples
///
/// ```ignore
/// use destructive_command_guard::heredoc::{check_triggers, TriggerResult};
///
/// // No trigger - fast path
/// assert_eq!(check_triggers("git status"), TriggerResult::NoTrigger);
///
/// // Heredoc trigger
/// assert_eq!(check_triggers("cat << EOF"), TriggerResult::Triggered);
///
/// // Python inline execution
/// assert_eq!(check_triggers("python -c 'import os'"), TriggerResult::Triggered);
/// ```
#[inline]
#[must_use]
#[instrument(skip(command), fields(cmd_len = command.len()))]
pub fn check_triggers(command: &str) -> TriggerResult {
    if contains_active_heredoc_operator(command) || HEREDOC_TRIGGERS.is_match(command) {
        debug!("tier1_trigger: heredoc/inline script indicator detected");
        TriggerResult::Triggered
    } else {
        trace!("tier1_no_trigger: fast path allow");
        TriggerResult::NoTrigger
    }
}

/// Returns the list of trigger pattern indices that matched.
///
/// Useful for debugging and logging which patterns triggered.
#[must_use]
pub fn matched_triggers(command: &str) -> Vec<usize> {
    let mut matches: Vec<usize> = HEREDOC_TRIGGERS.matches(command).into_iter().collect();
    if contains_active_heredoc_operator(command) {
        matches.push(MANUAL_HEREDOC_TRIGGER_INDEX);
    }
    matches
}

// ============================================================================
// Tier 2: Content Extraction
// ============================================================================

use regex::Regex;

/// Limits for content extraction to prevent resource exhaustion.
#[derive(Debug, Clone, Copy)]
pub struct ExtractionLimits {
    /// Maximum bytes to extract from heredoc body (default: 1MB)
    pub max_body_bytes: usize,
    /// Maximum lines to extract from heredoc body (default: 10,000)
    pub max_body_lines: usize,
    /// Maximum number of heredocs to process per command (default: 10)
    pub max_heredocs: usize,
    /// Timeout for extraction in milliseconds (default: 50ms)
    pub timeout_ms: u64,
}

impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 1024 * 1024, // 1MB
            max_body_lines: 10_000,
            max_heredocs: 10,
            timeout_ms: 50,
        }
    }
}

/// Detected language for embedded script content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptLanguage {
    Bash,
    Go,
    Php,
    Python,
    Ruby,
    Perl,
    JavaScript,
    TypeScript,
    Unknown,
}

impl ScriptLanguage {
    /// Infer language from a command prefix (e.g., "python", "python3", "python3.11").
    ///
    /// Matches exact command names or names with version suffixes (e.g., "python3.11").
    /// Also handles Windows .exe extensions (e.g., "python.exe", "python3.11.exe").
    /// Does NOT match arbitrary words that start with a command name (e.g., "shebang" ≠ "sh").
    #[must_use]
    pub fn from_command(cmd: &str) -> Self {
        let cmd_lower = cmd.to_lowercase();
        // Strip Windows .exe extension if present
        let cmd_base = cmd_lower.strip_suffix(".exe").unwrap_or(&cmd_lower);

        // Helper: check if cmd matches base name, optionally followed by version digits/dots
        // e.g., "python" matches "python", "python3", "python3.11"
        // but "python" does NOT match "pythonic" or "python_helper"
        let matches_interpreter = |base: &str| -> bool {
            if cmd_base == base {
                return true;
            }
            // Allow version suffixes: digits and dots (e.g., "3", "3.11", "3.11.4")
            cmd_base.strip_prefix(base).is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix.chars().all(|c| c.is_ascii_digit() || c == '.')
                    && suffix.chars().next().is_some_and(|c| c.is_ascii_digit())
            })
        };

        if matches_interpreter("python") {
            Self::Python
        } else if matches_interpreter("ruby") || matches_interpreter("irb") {
            Self::Ruby
        } else if matches_interpreter("perl") {
            Self::Perl
        } else if matches_interpreter("node") || matches_interpreter("nodejs") {
            Self::JavaScript
        } else if matches_interpreter("deno") || matches_interpreter("bun") {
            Self::TypeScript
        } else if matches_interpreter("php") {
            Self::Php
        } else if matches_interpreter("go") {
            // Note: Go doesn't typically use version suffixes in command names
            Self::Go
        } else if matches_interpreter("sh")
            || matches_interpreter("bash")
            || matches_interpreter("zsh")
            || matches_interpreter("fish")
        {
            Self::Bash
        } else {
            Self::Unknown
        }
    }

    /// Infer language from a shebang line (e.g., `#!/usr/bin/env python3`).
    ///
    /// Parses both direct interpreter paths (`#!/bin/bash`) and env-based shebangs
    /// (`#!/usr/bin/env python3`).
    ///
    /// Returns `None` if no valid shebang is found.
    #[must_use]
    pub fn from_shebang(content: &str) -> Option<Self> {
        let first_line = content.lines().next()?;

        // Shebang must start with #!
        let shebang = first_line.strip_prefix("#!")?;
        let shebang = shebang.trim();

        if shebang.is_empty() {
            return None;
        }

        // Extract interpreter: handle both direct paths and env-style shebangs
        // Examples:
        //   #!/bin/bash              -> bash
        //   #!/bin/bash -e           -> bash (ignores flags)
        //   #!/usr/bin/env python3   -> python3
        //   #!/usr/bin/env python3 -u -> python3 (ignores flags)
        //   #!/usr/bin/env -S python3 -u -> python3 (skips env flags)
        //   #!/usr/bin/python        -> python
        let mut parts = shebang.split_whitespace();
        let first = parts.next()?;
        let basename = first.rsplit('/').next().unwrap_or(first);

        // If it's "env", skip any flags (starting with -) to find the interpreter
        let interpreter = if basename == "env" {
            // Skip env flags like -S, -i, -u, etc.
            loop {
                let next = parts.next()?;
                if !next.starts_with('-') {
                    break next.rsplit('/').next().unwrap_or(next);
                }
            }
        } else {
            basename
        };

        // Use existing from_command logic to map interpreter to language
        let lang = Self::from_command(interpreter);
        if lang == Self::Unknown {
            None
        } else {
            Some(lang)
        }
    }

    /// Infer language from content heuristics (fallback detection).
    ///
    /// Examines the first few lines for language-specific patterns like
    /// import statements, requires, or function definitions.
    ///
    /// This is a low-confidence detection method used only when command
    /// prefix and shebang detection fail.
    ///
    /// Returns `None` if no recognizable patterns are found.
    #[must_use]
    pub fn from_content(content: &str) -> Option<Self> {
        // Only examine first 20 lines to bound heuristic cost
        let lines: Vec<&str> = content.lines().take(20).collect();

        // Python indicators (high confidence)
        let has_python_import = lines.iter().any(|l| {
            let trimmed = l.trim();
            trimmed.starts_with("import ") || trimmed.starts_with("from ")
        });
        if has_python_import {
            return Some(Self::Python);
        }

        // TypeScript indicators (check BEFORE JavaScript since TS is a superset)
        // TypeScript-specific patterns that distinguish it from plain JS
        let has_typescript_patterns = lines.iter().any(|l| {
            let trimmed = l.trim();
            trimmed.contains(": string")
                || trimmed.contains(": number")
                || trimmed.contains(": boolean")
                || trimmed.contains("interface ")
                || trimmed.starts_with("type ")
        });
        if has_typescript_patterns {
            return Some(Self::TypeScript);
        }

        // JavaScript/Node indicators
        let has_js_patterns = lines.iter().any(|l| {
            let trimmed = l.trim();
            trimmed.contains("require(")
                || trimmed.starts_with("const ")
                || trimmed.starts_with("let ")
                || trimmed.starts_with("var ")
                || trimmed.contains("module.exports")
        });
        if has_js_patterns {
            return Some(Self::JavaScript);
        }

        // Ruby indicators
        let has_ruby_patterns = lines.iter().any(|l| {
            let trimmed = l.trim();
            trimmed.starts_with("def ")
                || trimmed.starts_with("class ")
                || trimmed.starts_with("require ")
                || trimmed.starts_with("require_relative ")
                || trimmed.contains(".each do")
                || trimmed.contains(" do |")
        });
        // Ruby also needs "end" somewhere to reduce false positives
        let has_end = content.contains("\nend") || content.ends_with("end");
        if has_ruby_patterns && has_end {
            return Some(Self::Ruby);
        }

        // Go indicators (high confidence)
        // Go has distinctive patterns: package declaration, func, :=, import with quotes
        let has_go_patterns = lines.iter().any(|l| {
            let trimmed = l.trim();
            trimmed.starts_with("package ")
                || trimmed.starts_with("func ")
                || trimmed.contains(":=")
                || (trimmed.starts_with("import ") && trimmed.contains('"'))
                || trimmed == "import ("
        });
        if has_go_patterns {
            return Some(Self::Go);
        }

        // Perl indicators
        let has_perl_patterns = lines.iter().any(|l| {
            let trimmed = l.trim();
            trimmed.starts_with("use strict")
                || trimmed.starts_with("use warnings")
                || trimmed.starts_with("my $")
                || trimmed.starts_with("my @")
                || trimmed.starts_with("my %")
                || trimmed.contains("=~ /")
                || trimmed.contains("=~ s/")
        });
        if has_perl_patterns {
            return Some(Self::Perl);
        }

        // Bash indicators (low priority - many scripts look like bash)
        let has_bash_patterns = lines.iter().any(|l| {
            let trimmed = l.trim();
            trimmed.starts_with("if [")
                || trimmed.starts_with("for ")
                || trimmed.starts_with("while ")
                || trimmed.starts_with("case ")
                || trimmed.contains("$((")
                || trimmed.contains("${")
                || trimmed.starts_with("function ")
                || (trimmed.contains("()") && trimmed.contains('{'))
        });
        if has_bash_patterns {
            return Some(Self::Bash);
        }

        None
    }

    /// Detect language using all available signals with priority order.
    ///
    /// Priority:
    /// 1. Command prefix (highest confidence - e.g., `python -c`)
    /// 2. Shebang line (high confidence - e.g., `#!/usr/bin/env python3`)
    /// 3. Content heuristics (lower confidence - imports, patterns)
    /// 4. Unknown (fallback)
    ///
    /// Returns a tuple of (language, confidence) for explainability.
    #[must_use]
    pub fn detect(cmd: &str, content: &str) -> (Self, DetectionConfidence) {
        // Priority 1: Extract interpreter from command prefix
        if let Some(interpreter) = Self::extract_head_interpreter(cmd) {
            let lang = Self::from_command(&interpreter);
            if lang != Self::Unknown {
                return (lang, DetectionConfidence::CommandPrefix);
            }
        }

        // Priority 1b: Check pipe destinations (e.g. "cat <<EOF | python")
        // This handles cases where the heredoc consumer is later in the pipeline
        if let Some(lang) = Self::from_pipe_destinations(cmd) {
            return (lang, DetectionConfidence::CommandPrefix);
        }

        // Priority 2: Shebang detection
        if let Some(lang) = Self::from_shebang(content) {
            return (lang, DetectionConfidence::Shebang);
        }

        // Priority 3: Content heuristics
        if let Some(lang) = Self::from_content(content) {
            return (lang, DetectionConfidence::ContentHeuristics);
        }

        // Priority 4: Unknown
        (Self::Unknown, DetectionConfidence::Unknown)
    }

    /// The first `|`-separated segment of `cmd` whose head names an interpreter.
    fn from_pipe_destinations(cmd: &str) -> Option<Self> {
        if !cmd.contains('|') {
            return None;
        }
        cmd.split('|')
            .map(str::trim)
            .filter(|segment| !segment.is_empty())
            .filter_map(Self::extract_head_interpreter)
            .map(|interpreter| Self::from_command(&interpreter))
            .find(|lang| *lang != Self::Unknown)
    }

    /// Extract the interpreter name from the head of a command string.
    ///
    /// Handles various formats:
    /// - `python3 -c "code"` → "python3"
    /// - `/usr/bin/python -c "code"` → "python"
    /// - `env python3 -c "code"` → "python3"
    /// - `env -S python3 -c "code"` → "python3" (skips env flags)
    /// - `env VAR=val python3 -c "code"` → "python3" (skips env vars)
    /// - `bash -c "code"` → "bash"
    fn extract_head_interpreter(cmd: &str) -> Option<String> {
        // Use robust wrapper stripping to handle env flags (e.g. -u, -C) correctly.
        let normalized = crate::normalize::strip_wrapper_prefixes(cmd);
        let cmd_to_check = normalized.normalized;

        let mut parts = cmd_to_check.split_whitespace();
        let first = parts.next()?;

        // Get basename (strip path)
        let basename = first.rsplit('/').next().unwrap_or(first);
        Some(basename.to_string())
    }
}

/// Confidence level of language detection.
///
/// Used by `dcg explain` to show why a particular language was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectionConfidence {
    /// Detected from command prefix (e.g., `python -c`).
    /// Highest confidence - the command explicitly names the interpreter.
    CommandPrefix,

    /// Detected from shebang line (e.g., `#!/usr/bin/env python3`).
    /// High confidence - explicit interpreter declaration in the script.
    Shebang,

    /// Detected from content patterns (imports, syntax patterns).
    /// Lower confidence - heuristic-based detection.
    ContentHeuristics,

    /// Could not determine language.
    /// Lowest "confidence" - effectively no detection.
    Unknown,
}

impl DetectionConfidence {
    /// Human-readable label for this confidence level.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::CommandPrefix => "command-prefix",
            Self::Shebang => "shebang",
            Self::ContentHeuristics => "content-heuristics",
            Self::Unknown => "unknown",
        }
    }

    /// Descriptive reason for this confidence level.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::CommandPrefix => "detected from command interpreter (highest confidence)",
            Self::Shebang => "detected from shebang line (high confidence)",
            Self::ContentHeuristics => "inferred from content patterns (lower confidence)",
            Self::Unknown => "could not determine language",
        }
    }
}

/// Type of heredoc extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeredocType {
    /// Standard heredoc (<<)
    Standard,
    /// Tab-stripping heredoc (<<-)
    TabStripped,
    /// Here-string (<<<)
    HereString,
    /// Indentation-stripping heredoc (<<~, Ruby-style)
    IndentStripped,
}

/// Extracted content from a heredoc or inline script.
#[derive(Debug, Clone)]
pub struct ExtractedContent {
    /// The script content (body of heredoc or inline argument).
    pub content: String,
    /// Detected or inferred language.
    pub language: ScriptLanguage,
    /// Heredoc delimiter (e.g., "EOF"), if applicable.
    pub delimiter: Option<String>,
    /// Byte range in the original command.
    pub byte_range: std::ops::Range<usize>,
    /// Byte range of the extracted content inside the original command, if known.
    ///
    /// For inline scripts and here-strings this is the exact content span.
    /// For heredoc bodies, this represents the raw body range (may not map
    /// cleanly if indentation or CRLF normalization occurred).
    pub content_range: Option<std::ops::Range<usize>>,
    /// Whether the delimiter was quoted (suppresses expansion).
    pub quoted: bool,
    /// Type of heredoc (if applicable).
    pub heredoc_type: Option<HeredocType>,
    /// The command that receives this heredoc (e.g., "cat", "bash").
    /// Used to determine if content should be evaluated as executable.
    pub target_command: Option<String>,
}

/// Reason why extraction was skipped (for observability/logging).
#[derive(Debug, Clone, PartialEq)]
pub enum SkipReason {
    /// Input exceeded maximum size limit.
    ExceededSizeLimit { actual: usize, limit: usize },
    /// Input exceeded maximum line count.
    ExceededLineLimit { actual: usize, limit: usize },
    /// Maximum heredoc count reached.
    ExceededHeredocLimit { limit: usize },
    /// Binary-like content detected (contains null bytes or high non-printable ratio).
    BinaryContent {
        null_bytes: usize,
        non_printable_ratio: f32,
    },
    /// Tier 2 extraction exceeded the time budget (fail-open).
    Timeout { elapsed_ms: u64, budget_ms: u64 },
    /// Heredoc delimiter not found (unterminated).
    UnterminatedHeredoc { delimiter: String },
    /// Malformed input that couldn't be parsed.
    MalformedInput { reason: String },
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExceededSizeLimit { actual, limit } => {
                write!(f, "exceeded size limit: {actual} bytes > {limit} bytes")
            }
            Self::ExceededLineLimit { actual, limit } => {
                write!(f, "exceeded line limit: {actual} lines > {limit} lines")
            }
            Self::ExceededHeredocLimit { limit } => {
                write!(f, "exceeded heredoc limit: max {limit} heredocs")
            }
            Self::BinaryContent {
                null_bytes,
                non_printable_ratio,
            } => {
                write!(
                    f,
                    "binary content detected: {null_bytes} null bytes, {:.1}% non-printable",
                    non_printable_ratio * 100.0
                )
            }
            Self::Timeout {
                elapsed_ms,
                budget_ms,
            } => write!(
                f,
                "extraction timeout: {elapsed_ms}ms > {budget_ms}ms budget"
            ),
            Self::UnterminatedHeredoc { delimiter } => {
                write!(f, "unterminated heredoc: delimiter '{delimiter}' not found")
            }
            Self::MalformedInput { reason } => {
                write!(f, "malformed input: {reason}")
            }
        }
    }
}

/// Result of Tier 2 content extraction.
#[derive(Debug)]
pub enum ExtractionResult {
    /// No extractable content found after trigger.
    NoContent,
    /// Successfully extracted content.
    Extracted(Vec<ExtractedContent>),
    /// Extraction was skipped (fail-open with reason for observability).
    Skipped(Vec<SkipReason>),
    Partial {
        extracted: Vec<ExtractedContent>,
        skipped: Vec<SkipReason>,
        /// The byte ranges of `command` that went UNREAD, when they can be
        /// accounted for -- `None` when they cannot.
        ///
        /// The rudimentary fallback sweep in the evaluator exists for text no
        /// reader read. It used to read the whole raw command, so a `git reset
        /// --hard` sitting in the OUTER command -- which the pack scan judges
        /// under `[policy.rules]` -- was hard-denied as "unjudged", past the
        /// policy that warned on it (`.agent-config-8xx4u`). The extractor is
        /// the only thing that knows what it did not read, so it says so here.
        ///
        /// `None` means "cannot account for it": the sweep then reads
        /// everything, which is the fail-closed side of the uncertainty and is
        /// what every caller did before this field existed.
        unread: Option<Vec<std::ops::Range<usize>>>,
    },
    /// Extraction failed (timeout, malformed, etc.) - fail open with warning.
    Failed(String),
}

/// Regex patterns for heredoc extraction (compiled once).
static HEREDOC_EXTRACTOR: LazyLock<Regex> = LazyLock::new(|| {
    // Matches: <<[-~]? followed by:
    // 1. Single-quoted delimiter: 'delim' (Group 2)
    // 2. Double-quoted delimiter: "delim" (Group 3)
    // 3. Unquoted delimiter: delim (Group 4)
    // Group 1 is the operator variant (-/~/empty).
    // Note: * instead of + allows empty delimiters (valid in bash).
    Regex::new(r#"<<([-~])?\s*(?:'([^']*)'|"([^"]*)"|([\w.-]+))"#).expect("heredoc regex compiles")
});

// A here-string or `-c` operand is one shell WORD, and bash builds a word from
// adjacent segments with no space between them, removing each segment's
// quoting: `'a'\''b'` -- the standard way to put a `'` inside single quotes --
// is the word `a'b`, and so is `'a'"'"'b'`.
//
// One regex per quoting style captured ONE segment, so the operand ended at its
// first closing quote: the matcher read a fragment, the pipeline reader started
// inside the real operand, and an escaped unquoted operand kept the backslashes
// bash removes. `python3 <<< 'import shutil; p='\''/srv/data'\''; ...'` allowed
// while its heredoc twin denied (`.agent-config-bjjic`).
//
// These are the segment kinds. The word patterns repeat them to find where the
// word ends, and `read_shell_word` walks the same kinds to dequote it, so the
// bound and the reading are one grammar.

/// `'...'`: literal, no escapes of any kind.
const SEGMENT_SINGLE: &str = r"'[^']*'";
/// `"..."`, or `$"..."` (bash's locale-translated form, which drops the `$`): a
/// backslash and the character after it are one unit, so only an UNESCAPED
/// quote closes (`.agent-config-gt800`). The two branches share no first
/// character, so there is nothing to backtrack.
const SEGMENT_DOUBLE: &str = r#"\$?"(?:[^"\\]|\\[\s\S])*""#;
/// `$'...'`: ANSI-C quoting, where `\'` does not close (`.agent-config-fmeow`).
const SEGMENT_ANSI_C: &str = r"\$'(?:[^'\\]|\\[\s\S])*'";
/// An unquoted backslash, which quotes the character after it.
const SEGMENT_ESCAPE: &str = r"\\[\s\S]";
/// A run of unquoted characters, up to a blank or a `|&;<>()` that ends the
/// word, or a backtick: in `` `python3 -c '..'` `` it closes the enclosing
/// substitution, and a substitution's output cannot be read here anyway. The
/// blanks are bash's three -- space, tab, newline -- not `\s`, which also takes
/// a carriage return, form feed or no-break space that bash keeps INSIDE the
/// word. `$` is left out of the run and matched alone, after `SEGMENT_ANSI_C`
/// and `SEGMENT_DOUBLE` have had their chance, so `abc$'x'` is `abc` and an
/// ANSI-C segment rather than `abc$` and a single-quoted one.
///
/// Known short: bash carries a word on through an unquoted `$(..)` or backtick
/// substitution, which needs balanced parentheses a regex does not have; the
/// word ends there instead (`.agent-config-dcg-word-through-unquoted-substitution-o62gy`).
const SEGMENT_BARE: &str = r#"[^ \t\n'"\\|&;<>()$`]+|\$"#;

/// Regex for here-string extraction (<<<).
static HERESTRING: LazyLock<Regex> = LazyLock::new(|| {
    // Matches: <<< WORD, in any quoting. Group 1: the word, raw.
    Regex::new(&format!(
        r"<<<\s*((?:{SEGMENT_SINGLE}|{SEGMENT_DOUBLE}|{SEGMENT_ANSI_C}|{SEGMENT_ESCAPE}|{SEGMENT_BARE})+)"
    ))
    .expect("herestring regex compiles")
});

/// Regex for inline script flag extraction.
static INLINE_SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    // Matches: command -c/-e/-p/-E/-r followed by a word that STARTS quoted --
    // an unquoted operand was never extracted, and still is not -- and runs to
    // the end of the shell word like a here-string's.
    // Groups: (1) interpreter, (2) optional "js" suffix for node, (3) flag, (4) the word, raw
    // Supports versioned interpreters: python3.11, ruby3.0, perl5.36, node18, nodejs20, etc.
    // Supports Windows .exe extensions: python.exe, python3.11.exe, etc.
    Regex::new(&format!(
        r"\b(python[0-9.]*(?:\.exe)?|ruby[0-9.]*(?:\.exe)?|irb[0-9.]*(?:\.exe)?|perl[0-9.]*(?:\.exe)?|node(js)?[0-9.]*(?:\.exe)?|php[0-9.]*(?:\.exe)?|lua[0-9.]*(?:\.exe)?|sh(?:\.exe)?|bash(?:\.exe)?|zsh(?:\.exe)?|fish(?:\.exe)?)\b(?:\s+(?:--\S+|-[A-Za-z]+))*\s+(-[A-Za-z]*[ceEpr][A-Za-z]*)\s*((?:{SEGMENT_SINGLE}|{SEGMENT_DOUBLE}|{SEGMENT_ANSI_C})(?:{SEGMENT_SINGLE}|{SEGMENT_DOUBLE}|{SEGMENT_ANSI_C}|{SEGMENT_ESCAPE}|{SEGMENT_BARE})*)"
    ))
    .expect("inline script regex compiles")
});

/// The segment kinds, one capture group each, in the order the word patterns
/// try them: (1) single, (2) double, (3) ANSI-C, (4) escape, (5) bare.
static SHELL_WORD_SEGMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        "({SEGMENT_SINGLE})|({SEGMENT_DOUBLE})|({SEGMENT_ANSI_C})|({SEGMENT_ESCAPE})|({SEGMENT_BARE})"
    ))
    .expect("shell word segment regex compiles")
});

/// Undo bash's double-quote escapes, so the matcher reads what the interpreter
/// will run.
///
/// Inside double quotes bash keeps a backslash special before exactly four
/// characters -- `$`, `` ` ``, `"`, `\` -- and before a newline, where the pair
/// is a line continuation and disappears. Every other backslash is a literal
/// backslash that reaches the interpreter unchanged.
///
/// That distinction is the whole point. `python3 -c "shutil.rmtree(\"/srv\")"`
/// runs `shutil.rmtree("/srv")`, and a matcher handed the backslashes sees a
/// string that is not python. But `python3 -c "re.compile(\d)"` really does
/// pass `\d` through, so unescaping it would be inventing a different program.
/// Applied ONLY to double-quoted segments (`read_shell_word`): single-quoted
/// segments have no escapes at all, and an unquoted backslash is its own kind.
fn unescape_double_quoted(content: &str) -> String {
    if !content.contains('\\') {
        return content.to_string();
    }
    let mut out = String::with_capacity(content.len());
    let mut chars = content.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            // The four characters a backslash escapes inside double quotes.
            Some(next @ ('$' | '`' | '"' | '\\')) => out.push(next),
            // A line continuation: both characters are removed.
            Some('\n') => {}
            // Everything else: the backslash is a literal, and so is what
            // follows it.
            Some(next) => {
                out.push('\\');
                out.push(next);
            }
            // A trailing backslash is a literal backslash.
            None => out.push('\\'),
        }
    }
    out
}

/// A shell word as bash hands it to the command.
struct ShellWord {
    /// Each segment with its quoting removed, joined.
    text: String,
    /// From the first segment's content to the last segment's, in the command.
    /// For a one-segment quoted word that is the inside of its quotes -- what
    /// the one-segment patterns reported -- so the caret under a match
    /// (`map_heredoc_span`) still lands on every word it landed on before.
    range: std::ops::Range<usize>,
    /// Whether any segment was quoted.
    quoted: bool,
    /// Whether a double-quoted segment holds a command substitution (`$(` or a
    /// backtick), which bash RUNS before the receiver reads anything. Such a
    /// word is not inert data whatever receives it; see `extract_herestrings`.
    substitutes: bool,
}

/// Dequote a word that `HERESTRING` or `INLINE_SCRIPT` matched, segment by
/// segment, the way bash's quote removal does.
fn read_shell_word(word: regex::Match<'_>) -> ShellWord {
    let mut text = String::with_capacity(word.len());
    let mut quoted = false;
    let mut substitutes = false;
    let mut bounds: Option<std::ops::Range<usize>> = None;
    for segment in SHELL_WORD_SEGMENT.captures_iter(word.as_str()) {
        let Some(whole) = segment.get(0) else {
            continue;
        };
        let raw = whole.as_str();
        let kind = (1..=5).find(|&kind| segment.get(kind).is_some());
        quoted |= matches!(kind, Some(1..=3));
        let inner = match kind {
            Some(1) => {
                text.push_str(&raw[1..raw.len() - 1]);
                whole.start() + 1..whole.end() - 1
            }
            Some(2) => {
                // An escaped `\$(` counts too: it only makes the word read as
                // code where it was data, never the reverse.
                substitutes |= raw.contains("$(") || raw.contains('`');
                let open = if raw.starts_with('$') { 2 } else { 1 };
                text.push_str(&unescape_double_quoted(&raw[open..raw.len() - 1]));
                whole.start() + open..whole.end() - 1
            }
            Some(3) => {
                text.push_str(&decode_ansi_c(&raw[2..raw.len() - 1]));
                whole.start() + 2..whole.end() - 1
            }
            Some(4) => {
                // A backslash-newline is a line continuation: both go.
                if &raw[1..] != "\n" {
                    text.push_str(&raw[1..]);
                }
                whole.range()
            }
            _ => {
                text.push_str(raw);
                whole.range()
            }
        };
        bounds = Some(bounds.map_or_else(|| inner.clone(), |b| b.start..inner.end));
    }
    // Bash hands the command a C string: a NUL -- only `$'\0'` can make one --
    // ends the word there.
    if let Some(nul) = text.find('\0') {
        text.truncate(nul);
    }
    let bounds = bounds.unwrap_or(0..word.len());
    ShellWord {
        text,
        range: word.start() + bounds.start..word.start() + bounds.end,
        quoted,
        substitutes,
    }
}

/// Every match of `pattern` in `haystack`, including one that starts INSIDE an
/// earlier match.
///
/// `captures_iter` resumes after a whole match, and a match now runs to the end
/// of the operand WORD -- so the `python3 -c '..'` inside `perl -e "system(q(
/// python3 -c '..'))"`, or glued on as `"$(python3 -c '..')"`, was consumed by
/// the outer match and never read. While each quoting style had its own pattern
/// the other pattern found it (`.agent-config-bjjic` cold review, B1). Resuming
/// one character past each match's start finds it again, and cannot find the
/// same construct twice: every pattern starts at `<<<` or at a word boundary
/// before an interpreter name.
fn overlapping_captures<'h>(
    pattern: &Regex,
    haystack: &'h str,
) -> impl Iterator<Item = regex::Captures<'h>> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let cap = pattern.captures_at(haystack, at)?;
        let start = cap.get(0)?.start();
        at = start + haystack[start..].chars().next().map_or(1, char::len_utf8);
        Some(cap)
    })
}

/// Decode the body of a `$'...'` segment as bash does.
///
/// Bash's documented escapes: `\a \b \e \E \f \n \r \t \v`, `\\ \' \" \?`, one
/// to three octal digits, `\x` with one or two hex digits, `\u` and `\U` with up
/// to four and eight, and `\cX` for a control character. Any other backslash is
/// kept with the character after it, as bash keeps it. Built as bytes, because
/// `\xHH` can produce any byte, then read as UTF-8 like every other operand.
fn decode_ansi_c(body: &str) -> String {
    /// Up to `max` more digits in `radix`, folded into `value`.
    fn digits(
        chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
        radix: u32,
        max: usize,
        mut value: Option<u32>,
    ) -> Option<u32> {
        for _ in 0..max {
            let Some(digit) = chars.peek().and_then(|c| c.to_digit(radix)) else {
                break;
            };
            chars.next();
            value = Some(value.unwrap_or(0) * radix + digit);
        }
        value
    }
    fn push(out: &mut Vec<u8>, c: char) {
        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
    }

    let mut out = Vec::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            push(&mut out, c);
            continue;
        }
        let Some(escape) = chars.next() else {
            out.push(b'\\');
            break;
        };
        match escape {
            'a' => out.push(0x07),
            'b' => out.push(0x08),
            'e' | 'E' => out.push(0x1b),
            'f' => out.push(0x0c),
            'n' => out.push(b'\n'),
            'r' => out.push(b'\r'),
            't' => out.push(b'\t'),
            'v' => out.push(0x0b),
            '\\' | '\'' | '"' | '?' => push(&mut out, escape),
            '0'..='7' => {
                let value = digits(&mut chars, 8, 2, escape.to_digit(8)).unwrap_or(0);
                // An eight-bit character: bash keeps the low byte of `\777`.
                out.push(value.to_le_bytes()[0]);
            }
            'x' => match digits(&mut chars, 16, 2, None) {
                Some(value) => out.push(value.to_le_bytes()[0]),
                None => out.extend_from_slice(b"\\x"),
            },
            'u' | 'U' => {
                let max = if escape == 'u' { 4 } else { 8 };
                let mut hex = String::new();
                while hex.len() < max {
                    let Some(digit) = chars.next_if(char::is_ascii_hexdigit) else {
                        break;
                    };
                    hex.push(digit);
                }
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(decoded) => push(&mut out, decoded),
                    // Not a character (a surrogate, or no digits): bash keeps
                    // the escape as written.
                    None => {
                        out.push(b'\\');
                        push(&mut out, escape);
                        out.extend_from_slice(hex.as_bytes());
                    }
                }
            }
            'c' => match chars.next().and_then(|ctl| u8::try_from(ctl).ok()) {
                Some(ctl) => out.push(ctl & 0x1f),
                None => out.extend_from_slice(b"\\c"),
            },
            other => {
                out.push(b'\\');
                push(&mut out, other);
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Compile every extraction pattern, so no caller pays for it later.
///
/// Every pattern static is a [`LazyLock`], so whichever command arrives
/// first in a process compiles them. That compilation is one-time process
/// startup, not work the command asked for — and [`extract_content`] used to
/// run it *inside* its own time budget, charging the first command for it.
/// Measured in a debug build, that made the first call 1679us against a 50ms
/// budget while every later call took 2-4us: a 420x tax, paid once, by
/// whoever was unlucky enough to go first.
///
/// That is why `.agent-config-uq1ui` reproduced only under nextest, which
/// gives each test its own process so every test is "first", and never under
/// `cargo test`, which shares one process across a binary's tests so only one
/// pays. On a loaded CI runner the same 1679us became 278ms and the budget
/// tripped. A timeout is fail-open (see the pipeline diagram at the top of
/// this file), so in production that same first command would have had its
/// heredoc silently left unread.
///
/// Callers who want the cost paid at a predictable moment can call this at
/// startup. [`extract_content`] calls it before starting its clock, so the
/// budget only ever measures work done for the command in hand.
pub fn warm_extraction_patterns() {
    LazyLock::force(&HEREDOC_TRIGGERS);
    LazyLock::force(&HEREDOC_EXTRACTOR);
    LazyLock::force(&HERESTRING);
    LazyLock::force(&INLINE_SCRIPT);
    LazyLock::force(&SHELL_WORD_SEGMENT);
}

// ============================================================================
// Robustness: Binary Content Detection
// ============================================================================

/// Threshold for non-printable character ratio to consider content binary.
const BINARY_THRESHOLD: f32 = 0.30; // 30% non-printable characters

/// Check if content appears to be binary (contains null bytes or high non-printable ratio).
///
/// # Returns
///
/// `Some(SkipReason::BinaryContent)` if the content appears binary, `None` otherwise.
#[must_use]
#[allow(clippy::cast_precision_loss)] // Precision loss acceptable
#[allow(clippy::naive_bytecount)] // Acceptable for bounded content
pub fn check_binary_content(content: &str) -> Option<SkipReason> {
    let bytes = content.as_bytes();
    if bytes.is_empty() {
        return None;
    }

    // Count null bytes (definite binary indicator)
    let null_bytes = bytes.iter().filter(|&&b| b == 0).count();
    if null_bytes > 0 {
        return Some(SkipReason::BinaryContent {
            null_bytes,
            non_printable_ratio: null_bytes as f32 / bytes.len() as f32,
        });
    }

    // A valid UTF-8 string shouldn't be considered binary just because it has non-ASCII.
    // We count actual control characters (excluding whitespace) and U+FFFD (replacement chars).
    let mut suspect_chars = 0;
    let mut total_chars = 0;

    for c in content.chars() {
        total_chars += 1;
        if (c.is_control() && c != '\n' && c != '\r' && c != '\t')
            || c == std::char::REPLACEMENT_CHARACTER
        {
            suspect_chars += 1;
        }
    }

    let ratio = suspect_chars as f32 / total_chars.max(1) as f32;
    if ratio > BINARY_THRESHOLD {
        return Some(SkipReason::BinaryContent {
            null_bytes: 0,
            non_printable_ratio: ratio,
        });
    }

    None
}

#[inline]
fn record_timeout_if_needed(
    start_time: Instant,
    timeout: Duration,
    budget_ms: u64,
    skip_reasons: &mut Vec<SkipReason>,
) -> bool {
    let elapsed = start_time.elapsed();
    if elapsed < timeout {
        return false;
    }

    if !skip_reasons
        .iter()
        .any(|r| matches!(r, SkipReason::Timeout { .. }))
    {
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        skip_reasons.push(SkipReason::Timeout {
            elapsed_ms,
            budget_ms,
        });
    }

    true
}

/// Extract heredoc and inline script content from a command.
///
/// This is Tier 2 of the detection pipeline - content extraction with safety bounds.
///
/// # Guarantees
///
/// - Bounded memory usage (never allocate >`max_body_bytes` per heredoc)
/// - Graceful degradation on malformed input (fail-open with warning)
///
/// # Examples
///
/// ```ignore
/// use destructive_command_guard::heredoc::{extract_content, ExtractionLimits, ExtractionResult};
///
/// let result = extract_content(
///     "python3 -c 'import os; os.system(\"rm -rf /\")'",
///     &ExtractionLimits::default()
/// );
///
/// if let ExtractionResult::Extracted(contents) = result {
///     assert_eq!(contents.len(), 1);
///     assert!(contents[0].content.contains("os.system"));
/// }
/// ```
#[must_use]
#[instrument(skip(command, limits), fields(cmd_len = command.len(), timeout_ms = limits.timeout_ms))]
pub fn extract_content(command: &str, limits: &ExtractionLimits) -> ExtractionResult {
    // Pay one-time pattern compilation BEFORE the clock starts. It is process
    // startup, not this command's work, and charging it here is what made the
    // first call in a process 420x more expensive than the rest
    // (`.agent-config-uq1ui`).
    warm_extraction_patterns();

    let start_time = Instant::now();
    let timeout = Duration::from_millis(limits.timeout_ms);
    let mut skip_reasons: Vec<SkipReason> = Vec::new();

    // Enforce input size limit
    if command.len() > limits.max_body_bytes {
        warn!(
            actual = command.len(),
            limit = limits.max_body_bytes,
            "tier2_skip: input exceeds size limit"
        );
        skip_reasons.push(SkipReason::ExceededSizeLimit {
            actual: command.len(),
            limit: limits.max_body_bytes,
        });
        return ExtractionResult::Skipped(skip_reasons);
    }

    // Check for binary content (null bytes or high non-printable ratio)
    if let Some(reason) = check_binary_content(command) {
        warn!(?reason, "tier2_skip: binary content detected");
        skip_reasons.push(reason);
        return ExtractionResult::Skipped(skip_reasons);
    }

    let mut extracted: Vec<ExtractedContent> = Vec::new();

    // No time-budget check here. Between `start_time` and this line the only
    // work done is a length compare and `check_binary_content`, so a check
    // here cannot be reporting that *this command* is expensive — it can only
    // fire when the thread was descheduled, and a fail-open timeout turns that
    // scheduler noise into an unread heredoc. The budget is checked below,
    // after each stage that actually does extraction work.

    // Extract inline scripts (-c/-e flags)
    extract_inline_scripts(
        command,
        limits,
        start_time,
        timeout,
        &mut extracted,
        &mut skip_reasons,
    );
    if record_timeout_if_needed(start_time, timeout, limits.timeout_ms, &mut skip_reasons) {
        return if extracted.is_empty() {
            ExtractionResult::Skipped(skip_reasons)
        } else {
            // Content was extracted AND content went unread. Reporting only the
            // extracted half tells the evaluator the command was fully judged,
            // which is how unread content reaches a shell unjudged
            // (`.agent-config-1227x`).
            ExtractionResult::Partial {
                unread: unread_extents(command, &extracted, &skip_reasons),
                extracted,
                skipped: skip_reasons,
            }
        };
    }

    // Extract here-strings (<<<)
    extract_herestrings(
        command,
        limits,
        start_time,
        timeout,
        &mut extracted,
        &mut skip_reasons,
    );
    if record_timeout_if_needed(start_time, timeout, limits.timeout_ms, &mut skip_reasons) {
        return if extracted.is_empty() {
            ExtractionResult::Skipped(skip_reasons)
        } else {
            // Content was extracted AND content went unread. Reporting only the
            // extracted half tells the evaluator the command was fully judged,
            // which is how unread content reaches a shell unjudged
            // (`.agent-config-1227x`).
            ExtractionResult::Partial {
                unread: unread_extents(command, &extracted, &skip_reasons),
                extracted,
                skipped: skip_reasons,
            }
        };
    }

    // Extract heredocs (<<, <<-, <<~)
    extract_heredocs(
        command,
        limits,
        start_time,
        timeout,
        &mut extracted,
        &mut skip_reasons,
    );

    // Return based on what we found
    let elapsed_us = start_time.elapsed().as_micros();
    match (extracted.is_empty(), skip_reasons.is_empty()) {
        (true, true) => {
            trace!(elapsed_us, "tier2_complete: no content found");
            ExtractionResult::NoContent
        }
        (true, false) => {
            warn!(
                elapsed_us,
                skip_count = skip_reasons.len(),
                "tier2_complete: skipped"
            );
            ExtractionResult::Skipped(skip_reasons)
        }
        (false, true) => {
            debug!(
                elapsed_us,
                count = extracted.len(),
                "tier2_complete: content extracted"
            );
            ExtractionResult::Extracted(extracted)
        }
        (false, false) => {
            // Some content was extracted and some was NOT. `Extracted` claims the
            // whole command was judged, so every skip reason -- a count limit, a
            // size limit, a timeout -- was silently discarded here and the unread
            // content reached the shell with no check at all. Ten
            // `python3 -c 'print(1)';` calls ahead of a `shutil.rmtree` heredoc
            // were ALLOWED by exactly this line (`.agent-config-1227x`).
            warn!(
                elapsed_us,
                count = extracted.len(),
                skip_count = skip_reasons.len(),
                "tier2_complete: partial extraction with skips"
            );
            ExtractionResult::Partial {
                unread: unread_extents(command, &extracted, &skip_reasons),
                extracted,
                skipped: skip_reasons,
            }
        }
    }
}

/// Record that the extraction cap stopped us, at most once.
///
/// Every extractor bails the moment `extracted` is full, and two of the three
/// used to bail SILENTLY -- `// Already hit limit, don't add another skip
/// reason` -- on the reasoning that whoever filled the cap had already recorded
/// it. Nobody necessarily had. A pass only records the cap when it is the one
/// that runs INTO it; a pass that fills the last slot exactly ends its loop
/// normally and records nothing. Ten `python3 -c` scripts do exactly that, so
/// the heredoc behind them was dropped with no reason attached, extraction
/// reported a clean `Extracted`, and a `shutil.rmtree` reached the shell
/// unjudged (`.agent-config-1227x`).
///
/// The cap is one fact about one extraction, so callers record it freely and
/// the de-duplication lives here rather than in six call sites.
fn record_heredoc_limit(limits: &ExtractionLimits, skip_reasons: &mut Vec<SkipReason>) {
    if skip_reasons
        .iter()
        .any(|r| matches!(r, SkipReason::ExceededHeredocLimit { .. }))
    {
        return;
    }
    skip_reasons.push(SkipReason::ExceededHeredocLimit {
        limit: limits.max_heredocs,
    });
}

/// How many constructs `extracted` holds -- what `max_heredocs` caps.
///
/// A here-string to an interpreter yields TWO entries for ONE construct: its
/// bash reading and its receiver's (`herestring_receiver_language`). Counting
/// entries let five harmless `python3 <<< 'print(1)'` fill a cap of ten, so a
/// sixth construct, `bash <<< '<git clean -fdx>'`, went unread where the
/// single-reading extractor had read it (`.agent-config-7vu4q` cold review).
/// The receiver reading is exactly the here-string entry not labelled `Bash`:
/// the bash reading always is, and the receiver reading never is.
fn admitted_constructs(extracted: &[ExtractedContent]) -> usize {
    extracted
        .iter()
        .filter(|c| {
            c.heredoc_type != Some(HeredocType::HereString) || c.language == ScriptLanguage::Bash
        })
        .count()
}

/// The byte ranges of `command` that no extractor read, when they can be
/// accounted for.
///
/// The evaluator's rudimentary fallback sweep is the reader of last resort for
/// text nobody read. It used to read the whole raw command, so OUTER command
/// text -- which the pack scan judges under `[policy.rules]` a few steps later
/// -- was hard-denied as "unjudged", past the policy that warned on it
/// (`.agent-config-8xx4u`). Only the extractor knows what it did not read.
///
/// Returns `None` when that cannot be said, and the sweep then reads
/// everything, exactly as it did before this existed: the fail-closed side of
/// the uncertainty.
fn unread_extents(
    command: &str,
    extracted: &[ExtractedContent],
    skipped: &[SkipReason],
) -> Option<Vec<std::ops::Range<usize>>> {
    // Two skip kinds leave content the locators can still point at: the count
    // cap (the constructs past it were never touched, and are still there to
    // find) and an unterminated delimiter (its operator is right there). Every
    // other kind -- a timeout, a size or line limit hit mid-body, binary
    // content, a malformed parse -- stops mid-stream at a position nothing
    // records, so what went unread cannot be named and this does not pretend
    // to name it.
    if !skipped.iter().all(|r| {
        matches!(
            r,
            SkipReason::ExceededHeredocLimit { .. } | SkipReason::UnterminatedHeredoc { .. }
        )
    }) {
        return None;
    }

    // A construct the extractors already took, or one spelled INSIDE content
    // they took, is not unread. The second half is what makes a phantom
    // harmless: `1 << 20` inside a judged python script is a shift operator the
    // context-free locator reads as a heredoc opener, and the text after it is
    // the outer command, not a body (`.agent-config-8xx4u`).
    let judged = |start: usize| {
        extracted.iter().any(|c| {
            (c.byte_range.start <= start && start < c.byte_range.end)
                || c.content_range
                    .as_ref()
                    .is_some_and(|r| r.start <= start && start < r.end)
        })
    };

    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();

    for pattern in [&*INLINE_SCRIPT, &*HERESTRING] {
        for m in pattern.find_iter(command) {
            if !judged(m.start()) {
                spans.push(m.start()..m.end());
            }
        }
    }

    for cap in HEREDOC_EXTRACTOR.captures_iter(command) {
        let Some(full) = cap.get(0) else { continue };
        // `<<<` CONTAINS `<<`, so this regex matches at offset 1 of every
        // here-string. The same guard `extract_heredocs` uses, for the same
        // reason: that content was located above, as a here-string.
        if full.start() > 0 && command.as_bytes()[full.start() - 1] == b'<' {
            continue;
        }
        if judged(full.start()) {
            continue;
        }

        let delimiter = cap
            .get(2)
            .or_else(|| cap.get(3))
            .or_else(|| cap.get(4))
            .map_or("", |m| m.as_str());
        let heredoc_type = match cap.get(1).map(|m| m.as_str()) {
            Some("-") => HeredocType::TabStripped,
            Some("~") => HeredocType::IndentStripped,
            _ => HeredocType::Standard,
        };

        // The body starts on the next line, as in `extract_heredocs`. An
        // unterminated body runs to the end of the command, which is the
        // fail-closed answer for a delimiter that never arrives.
        let body_start = command[full.end()..]
            .find('\n')
            .map_or(command.len(), |rel| full.end().saturating_add(rel));
        let end = find_heredoc_terminator(command, body_start, delimiter, heredoc_type)
            .unwrap_or(command.len());

        // From the START of the receiving command, not from the operator: the
        // readers inside the sweep look backwards from `<<` for the command
        // that receives the body, and a blanked receiver reads as an inert one.
        let receiver_start = command[..full.start()]
            .rfind(['\n', ';', '&', '|'])
            .map_or(0, |i| i + 1);
        spans.push(receiver_start..end.max(full.end()));
    }

    Some(spans)
}

/// Extract inline scripts from -c/-e flags.
fn extract_inline_scripts(
    command: &str,
    limits: &ExtractionLimits,
    start_time: Instant,
    timeout: Duration,
    extracted: &mut Vec<ExtractedContent>,
    skip_reasons: &mut Vec<SkipReason>,
) {
    if record_timeout_if_needed(start_time, timeout, limits.timeout_ms, skip_reasons) {
        return;
    }
    if admitted_constructs(extracted) >= limits.max_heredocs {
        record_heredoc_limit(limits, skip_reasons);
        return;
    }

    // Helper to extract from a given regex pattern
    let mut hit_limit = false;
    let mut extract_from_pattern = |pattern: &Regex| {
        for cap in overlapping_captures(pattern, command) {
            if record_timeout_if_needed(start_time, timeout, limits.timeout_ms, skip_reasons) {
                return;
            }
            if admitted_constructs(extracted) >= limits.max_heredocs {
                hit_limit = true;
                break;
            }

            let cmd_name = cap.get(1).map_or("", |m| m.as_str());
            let flag = cap.get(3).map_or("", |m| m.as_str());
            // The word is in group 4: (1) interpreter, (2) optional "js", (3) flag, (4) word
            let Some(word) = cap.get(4) else {
                continue;
            };

            // The regex covers multiple interpreters; validate that the matched flag actually
            // implies inline code for this interpreter (e.g. bash needs -c, perl needs -e/-E).
            let is_inline_flag = if cmd_name.starts_with("python") {
                flag.contains('c') || flag.contains('e')
            } else if cmd_name.starts_with("ruby") || cmd_name.starts_with("irb") {
                flag.contains('e')
            } else if cmd_name.starts_with("perl") {
                flag.contains('e') || flag.contains('E')
            } else if cmd_name.starts_with("node") {
                flag.contains('e') || flag.contains('p')
            } else if cmd_name.starts_with("php") {
                flag.contains('r')
            } else if cmd_name.starts_with("lua") {
                flag.contains('e')
            } else {
                // sh/bash/zsh/fish
                flag.contains('c')
            };

            if !is_inline_flag {
                continue;
            }

            // Enforce content size limit
            if word.len() > limits.max_body_bytes {
                // Skip but don't add to skip_reasons (would be too noisy)
                continue;
            }

            let full_match = cap.get(0).unwrap();
            let word = read_shell_word(word);

            extracted.push(ExtractedContent {
                content: word.text,
                language: ScriptLanguage::from_command(cmd_name),
                delimiter: None,
                byte_range: full_match.start()..full_match.end(),
                content_range: Some(word.range),
                quoted: true, // the -c/-e word always starts quoted
                heredoc_type: None,
                target_command: Some(cmd_name.to_string()), // -c/-e content is executed by the interpreter
            });
        }
    };

    extract_from_pattern(&INLINE_SCRIPT);

    if hit_limit {
        record_heredoc_limit(limits, skip_reasons);
    }
}

/// Extract here-strings (<<<).
fn extract_herestrings(
    command: &str,
    limits: &ExtractionLimits,
    start_time: Instant,
    timeout: Duration,
    extracted: &mut Vec<ExtractedContent>,
    skip_reasons: &mut Vec<SkipReason>,
) {
    if record_timeout_if_needed(start_time, timeout, limits.timeout_ms, skip_reasons) {
        return;
    }
    if admitted_constructs(extracted) >= limits.max_heredocs {
        record_heredoc_limit(limits, skip_reasons);
        return;
    }

    let mut hit_limit = false;

    // Helper to extract from a given pattern (the word is in group 1)
    let mut extract_quoted = |pattern: &Regex| {
        for cap in overlapping_captures(pattern, command) {
            if record_timeout_if_needed(start_time, timeout, limits.timeout_ms, skip_reasons) {
                return;
            }
            if admitted_constructs(extracted) >= limits.max_heredocs {
                hit_limit = true;
                break;
            }

            let Some(word) = cap.get(1) else {
                continue;
            };

            if word.len() > limits.max_body_bytes {
                continue;
            }

            let full_match = cap.get(0).unwrap();

            // Extract the command that receives the here-string
            let target_cmd = extract_heredoc_target_command(command, full_match.start());

            // Dequoted before either reading or the language reader sees it:
            // both readings and the content heuristics `heredoc_language` falls
            // back to read what bash hands the receiver.
            let word = read_shell_word(word);
            let receiver_language = herestring_receiver_language(
                command,
                full_match.range(),
                target_cmd.as_deref(),
                &word.text,
            );

            // The receiver reading rides on the construct the cap already
            // admitted (`admitted_constructs`), so the cap admits exactly what
            // it did when a here-string had one reading. Reserving a slot for
            // each reading instead dropped BOTH when one was left, and a
            // stdin-to-shell `git clean -fdx` the bash reading had denied went
            // to the fallback sweep, which has no pattern for it.
            //
            // No span for a word holding a command substitution: a span is
            // also what marks an inert receiver's body as data, and everything
            // spelled inside it is skipped as prose. `cat <<< 'x'"$(python3 -c
            // '..')"` RUNS that python before `cat` reads a byte; with the span
            // over the whole word, the inner `-c` was skipped and allowed
            // (`.agent-config-bjjic` cold review, B2).
            let bash_reading = ExtractedContent {
                content: word.text,
                language: ScriptLanguage::Bash,
                delimiter: None,
                byte_range: full_match.start()..full_match.end(),
                content_range: (!word.substitutes).then_some(word.range),
                quoted: word.quoted,
                heredoc_type: Some(HeredocType::HereString),
                target_command: target_cmd,
            };
            // No `content_range` of its own, for two reasons, each pinned by a
            // hook row:
            // - A judged entry's range is masked from the fallback sweep, and
            //   this one shares its bytes with the bash reading. With
            //   `[heredoc] languages = ["python"]` the bash reading is dropped
            //   unread; when the extraction is also Partial with no locatable
            //   unread extents, the judged python reading's range hid a
            //   stdin-to-shell `rm -rf` the sweep had denied (cold review 2,
            //   B4). Now only the bash reading can mask, as when it was the
            //   only reading.
            // - A match with a span is confidence-scored, and a span inside
            //   the operand's quotes scores as quoted data: under `[confidence]
            //   protect_critical = false` the python deny became a WARN while
            //   the heredoc twin denied (cold review 3, B3). No span, no score.
            // The cost: the deny keeps its text preview but loses the caret
            // under the match (`map_heredoc_span` needs the range).
            let receiver_reading = receiver_language.map(|language| ExtractedContent {
                language,
                content_range: None,
                ..bash_reading.clone()
            });
            extracted.push(bash_reading);
            extracted.extend(receiver_reading);
        }
    };

    extract_quoted(&HERESTRING);

    if hit_limit {
        record_heredoc_limit(limits, skip_reasons);
    }
}

/// The second language a here-string's content is read in: that of the
/// interpreter that RECEIVES it, when that is not a shell.
///
/// `<<<` is a bash operator, but the bytes it carries are read by the command
/// on its left. Labelling every here-string `Bash` only ("Here-strings are
/// bash-specific", since Tier 2 landed) handed `python3 <<< "import shutil;
/// shutil.rmtree(..)"` to the bash readers, no python rule ran, and it was
/// allowed while the same body as a heredoc or `-c` denied
/// (`.agent-config-7vu4q`).
///
/// An ADDED reading, never a replacement. Measured on 76d93747: relabelling
/// the here-string python instead of bash turned `python3 -c 'import os,sys;
/// os.system(sys.stdin.read())' <<< '<rm -rf>'` from deny to allow, and the
/// perl `system(<STDIN>)` spelling with it -- the bash reading is what catches
/// a program that hands its stdin to a shell. The double-quoted `"$(...)"`
/// expansion the bead worried about is not what needs it: that denies from
/// the ordinary pack evaluation, which reads the unmasked command text.
///
/// The language comes from `heredoc_language`, the reader heredoc bodies use:
/// the receiver word, then the pipeline from the first `|` after the operand
/// (`cat <<< .. | python3`), then `ScriptLanguage::detect` from the start of
/// the operator's line. One reader, so its residuals are this path's too:
/// `sudo -u node python3` resolves to sudo's user (`.agent-config-a09gf`), a
/// pipeline past `;` or `&&` can name the language (`.agent-config-y2d40`), so
/// can the program consuming the receiver's OUTPUT (`.agent-config-y031o`),
/// any text `detect` reads from the start of the operator's line on
/// (`.agent-config-vp3z1`), and a wrapper the head reader does not strip
/// (`.agent-config-dze56`).
///
/// `None` when that names no language, or names bash: the bash reading is
/// already there, so a second one would add nothing.
fn herestring_receiver_language(
    command: &str,
    herestring: std::ops::Range<usize>,
    receiver: Option<&str>,
    content: &str,
) -> Option<ScriptLanguage> {
    // The pipeline stage is read from the first `|` after the operand to the
    // end of the line the operand ends on. Not from inside the operand -- the
    // here-string regex bounds it at the end of the shell word (short of an
    // unquoted substitution, `SEGMENT_BARE`), so a `|` quoted in a later
    // segment is not a pipe (`.agent-config-bjjic`) -- and not from the
    // arguments before that `|`: in `python3 - <<< '..' node | cat`, `node` is
    // an argument, yet as the head of the span's first segment it named the
    // language. A heredoc's first segment is its operator, which names nothing,
    // so this is the span its twin effectively reads.
    let line_end = command[herestring.end..]
        .find(['\n', '\r'])
        .map_or(command.len(), |i| herestring.end + i);
    let pipe = command[herestring.end..line_end]
        .find('|')
        .map_or(line_end, |i| herestring.end + i);
    match heredoc_language(command, herestring.start, pipe..line_end, receiver, content) {
        ScriptLanguage::Unknown | ScriptLanguage::Bash => None,
        language => Some(language),
    }
}

/// Extract heredocs (<<, <<-, <<~).
fn extract_heredocs(
    command: &str,
    limits: &ExtractionLimits,
    start_time: Instant,
    timeout: Duration,
    extracted: &mut Vec<ExtractedContent>,
    skip_reasons: &mut Vec<SkipReason>,
) {
    if record_timeout_if_needed(start_time, timeout, limits.timeout_ms, skip_reasons) {
        return;
    }
    if admitted_constructs(extracted) >= limits.max_heredocs {
        record_heredoc_limit(limits, skip_reasons);
        return;
    }

    let mut hit_limit = false;
    for cap in HEREDOC_EXTRACTOR.captures_iter(command) {
        if record_timeout_if_needed(start_time, timeout, limits.timeout_ms, skip_reasons) {
            return;
        }
        if admitted_constructs(extracted) >= limits.max_heredocs {
            hit_limit = true;
            break;
        }

        // `<<<` CONTAINS `<<`, so this regex matches at offset 1 of every
        // here-string and invents a heredoc whose delimiter is the here-string's
        // payload -- which then goes unterminated, because a here-string has no
        // terminator line. `extract_herestrings` already extracted and judged
        // that content, so the phantom is not unread content; it is the same
        // content, mis-seen.
        //
        // Harmless while skip reasons were being discarded. Once they are
        // reported, a phantom `UnterminatedHeredoc` makes a fully judged command
        // look partially read, and the golden false-positive row
        // `cat <<<"<a recursive delete of a home path>"` -- DATA, quoted into a
        // here-string -- denies (`.agent-config-1227x`).
        let match_start = cap.get(0).map_or(0, |m| m.start());
        if match_start > 0 && command.as_bytes()[match_start - 1] == b'<' {
            continue;
        }

        let operator_variant = cap.get(1).map(|m| m.as_str());

        let (delimiter, quoted) = if let Some(m) = cap.get(2) {
            (m.as_str(), true)
        } else if let Some(m) = cap.get(3) {
            (m.as_str(), true)
        } else if let Some(m) = cap.get(4) {
            (m.as_str(), false)
        } else {
            // Should be unreachable if regex matched
            continue;
        };

        // Determine heredoc type
        let heredoc_type = match operator_variant {
            Some("-") => HeredocType::TabStripped,
            Some("~") => HeredocType::IndentStripped,
            _ => HeredocType::Standard,
        };

        let full_match = cap.get(0).unwrap();
        let mut start_pos = full_match.end();

        // Heredoc bodies start on the next line. If there are trailing tokens after the delimiter
        // on the same line (pipelines, redirects, etc.), skip them so we don't corrupt the
        // extracted body (which can otherwise cause AST parse failures and false negatives).
        start_pos = command[start_pos..]
            .find('\n')
            .map_or(command.len(), |rel| start_pos.saturating_add(rel));

        // Find the terminating delimiter
        match extract_heredoc_body(
            command,
            start_pos,
            delimiter,
            heredoc_type,
            limits,
            start_time,
            timeout,
        ) {
            Ok((content, end_pos, body_start_abs, body_end_abs)) => {
                // Extract the command that receives the heredoc
                let target_cmd = extract_heredoc_target_command(command, full_match.start());
                let language = heredoc_language(
                    command,
                    full_match.start(),
                    full_match.start()..start_pos,
                    target_cmd.as_deref(),
                    &content,
                );
                extracted.push(ExtractedContent {
                    content,
                    language,
                    delimiter: Some(delimiter.to_string()),
                    byte_range: full_match.start()..end_pos.min(command.len()),
                    content_range: Some(body_start_abs..body_end_abs),
                    quoted,
                    heredoc_type: Some(heredoc_type),
                    target_command: target_cmd,
                });
            }
            Err(reason) => {
                skip_reasons.push(reason);
                if matches!(skip_reasons.last(), Some(SkipReason::Timeout { .. })) {
                    return;
                }
            }
        }
    }

    if hit_limit {
        record_heredoc_limit(limits, skip_reasons);
    }
}

/// The language a heredoc body is read as: that of the command that RECEIVES
/// it, not of whatever command happens to start the line or the input.
///
/// `ScriptLanguage::detect(command, ..)` takes Priority 1 from the command's
/// first word, and it used to be handed the WHOLE command. So every heredoc took
/// the language of the input's first interpreter: in `node -e '1'; python3
/// <<'PY' ... PY` the python body was read as javascript, met no python rule,
/// and was allowed -- while `echo hi; python3 <<'PY'` denied, because `echo`
/// names no language and content heuristics found the `import`
/// (`.agent-config-w7xjw`). A newline did not help: `node -e '1'` on the line
/// before gave the same allow.
///
/// So the receiver decides first, then the first pipeline stage on the
/// operator's own line that names an interpreter (`cat <<'EOF' | python3`).
/// Only when neither names one does the old chain run, and then from the
/// operator's line on rather than from the start of the input -- no earlier
/// line can hold this heredoc's receiver. That fallback is kept on
/// purpose rather than dropped for content heuristics: a receiver the reader
/// cannot resolve at all still has to come from somewhere, and the head reader
/// is wrapper-aware.
///
/// `sudo -u root python3 <<'PY'` is NO LONGER such a case -- the receiver
/// reader delegates a wrapper's options to `normalize::strip_wrapper_prefixes`
/// and resolves it to `python3` (`.agent-config-a09gf`). Do not restore that
/// example: it now resolves before this fallback is reached, and a second
/// sudo-aware skip would be a fourth copy of the option grammar.
///
/// The residual is stated, not hidden. Three shapes still resolve the receiver
/// to a flag's argument, each measured rather than reasoned about:
///
///   * an option `normalize` declines to parse -- `sudo -R dir` with a
///     slash-free directory (`.agent-config-nehrz`);
///   * an unambiguous long ABBREVIATION, which getopt_long accepts and the
///     exact-match tables do not (`sudo --us root`);
///   * an UNQUOTED expansion as the argument -- `sudo -u $DEPLOY_USER python3`
///     (`.agent-config-kr9in`). `tokenize_backwards` stops at `$`, so the
///     wrapper never reaches the token list and the delegation below never
///     runs. Quoting it (`-u "$DEPLOY_USER"`), or a `$(...)`/backtick
///     substitution, all resolve correctly.
///
/// In each case, with a different interpreter earlier on the same line, the
/// fallback then reads the earlier one.
///
/// `pipeline` is the span the pipeline stage is read from. For a heredoc that
/// is its operator to the end of the operator's line; the body is on later
/// lines and never in it. A here-string's operand IS on that line, so it
/// passes the span from the first `|` after the operand: in the pipeline
/// stage, a `|` inside quoted code (`os.system("ls | node x.js")`) no longer
/// picks the language (`.agent-config-7vu4q`). The last step still can: its
/// `detect` reads from the line start to the end of the input -- operand,
/// heredoc body and later lines included -- when the line's head names no
/// interpreter (`cd /srv && sudo -u root python3 ...`); that residual is
/// shared by both forms (`.agent-config-vp3z1`).
fn heredoc_language(
    command: &str,
    heredoc_start: usize,
    pipeline: std::ops::Range<usize>,
    receiver: Option<&str>,
    content: &str,
) -> ScriptLanguage {
    receiver
        .map(ScriptLanguage::from_command)
        .filter(|lang| *lang != ScriptLanguage::Unknown)
        .or_else(|| {
            // The pipeline step assumes the stage after the operator RECEIVES
            // the body. That holds only while the receiver passes its stdin
            // THROUGH -- `cat <<'EOF' | python3` writes the body to python's
            // stdin. A receiver that EXECUTES the body has already consumed
            // stdin, so the stage after it reads that program's OUTPUT, and
            // naming the body from it is how `python3 <<'PY' | sh` -- python
            // emitting shell, an ordinary idiom -- came to be matched as bash
            // and skipped every `heredoc.python` rule (`.agent-config-y031o`).
            //
            // `is_some_and`, not `is_none_or`: a receiver this reader could not
            // resolve at all comes back as None, and None is UNKNOWN, not
            // "nothing consumes the body". `python3.11 <<'PY' | node fmt.js`
            // is exactly that case. Asking the allowlist this repository
            // already keeps for masking avoids a second list of interpreters,
            // which is the list that cannot be kept complete.
            //
            // Nothing is lost when this declines: the fallback below runs
            // `detect`, whose Priority 1 is the wrapper-aware head reader (it
            // resolves both `python3.11` and `sudo -u root python3`) and whose
            // Priority 1b still consults pipe destinations, so a heredoc with
            // no receiver at all (`<<'EOF' | python3`) keeps its language.
            if !receiver.is_some_and(is_non_executing_heredoc_command) {
                return None;
            }
            command
                .get(pipeline)
                .and_then(ScriptLanguage::from_pipe_destinations)
        })
        .unwrap_or_else(|| {
            let line_start = operator_line_start(command, heredoc_start);
            ScriptLanguage::detect(&command[line_start..], content).0
        })
}

/// Start of the physical line holding the heredoc operator at `heredoc_start`.
fn operator_line_start(command: &str, heredoc_start: usize) -> usize {
    command[..heredoc_start]
        .rfind(['\n', '\r'])
        .map_or(0, |i| i + 1)
}

/// The git subcommands that take a MESSAGE, and can take it on stdin.
///
/// Deliberately three. `git` as a word is not a data sink -- the question is
/// always which spelling -- and these are the ones this fleet writes: `commit`,
/// `tag -a`, and `notes add`.
const GIT_MESSAGE_SUBCOMMANDS: &[&str] = &["commit", "tag", "notes"];

/// Does the receiver read this body as a MESSAGE rather than as code?
///
/// `git commit -F -` hands stdin to git's message path: the body is stored in
/// the object database and never executed. `is_non_executing_heredoc_command`
/// cannot answer that, because the receiver WORD is `git`, and putting `git`
/// in the data-sink list would claim every subcommand at once. Only the stdin
/// message spellings are a sink, so only they are asked for here
/// (`.agent-config-dcg-git-commit-f-stdin-heredoc-fp-2kp4c`: an agent's own
/// commit message was denied by `core.filesystem:rm-rf-general` for describing
/// a recursive delete).
///
/// This is the receiver clause of the veto set, not a fifth veto: a body that
/// reaches an executor some other way (`git commit -F - <<'EOF' ... | bash`)
/// is still judged, because the four vetoes below it still run.
///
/// Asks `resolve_receiver` -- the same line bound, tokenizer and wrapper
/// grammar `extract_heredoc_target_command` uses -- which word IS the command,
/// and reads only that command's own arguments, so there is no second reading
/// of the receiver's words. Until `.agent-config-qcwcw` there was one: this
/// took the first word ANYWHERE on the line whose basename is `git`, so
/// `bash -s git commit -F - <<'EOF'` and `python3 - git commit -F - <<'PY'`
/// read as commit messages, and bodies that bash and python execute were
/// masked (`.agent-config-cxdc9`; dcg audit finding A2). What this inherits
/// is `resolve_receiver`'s own residual: a command word it skips as an
/// argument (`./deploy`, `python3.11`) hands the receiver to a later word, for
/// every sink and not only this one (`.agent-config-1phqc`).
fn receiver_reads_stdin_as_a_message(command: &str, heredoc_start: usize) -> bool {
    let line_start = operator_line_start(command, heredoc_start);
    let Some(before) = command.get(line_start..heredoc_start) else {
        return false;
    };
    let tokens = tokenize_backwards(before.trim_end());
    let ordered: Vec<String> = tokens.iter().rev().cloned().collect();

    // The program that reads the body must be git. `git` among another
    // program's ARGUMENTS is data to that program, which may execute its stdin.
    // `/usr/bin/git`, `sudo git` and `git -C dir` resolve to `git` here.
    let Some((receiver, rest)) = resolve_receiver(&ordered, 0) else {
        return false;
    };
    if receiver != "git" {
        return false;
    }

    // The SUBCOMMAND is the first word that is not a global option, and
    // `-C <dir>`, `-c k=v` and friends take a value that is not one either.
    // `crate::context::git_global_option_takes_value` is where this repository
    // already knows which ones do (`.agent-config-5cw2y`); asking it here is
    // what keeps the two readers of git's grammar from drifting apart.
    let mut expect_value = false;
    let subcommand = rest.iter().find(|t| {
        if expect_value {
            expect_value = false;
            return false;
        }
        if t.starts_with('-') {
            expect_value = crate::context::git_global_option_takes_value(t);
            return false;
        }
        true
    });
    if !subcommand.is_some_and(|s| GIT_MESSAGE_SUBCOMMANDS.contains(&s.trim_matches(['\'', '"']))) {
        return false;
    }

    // `-F -`, `--file -`, `--file=-`, `-F-`: every spelling git's parse-options
    // accepts for "the message is on stdin".
    rest.windows(2)
        .any(|w| matches!(w[0].as_str(), "-F" | "--file") && w[1] == "-")
        || rest
            .iter()
            .any(|t| matches!(t.as_str(), "--file=-" | "-F-"))
}

/// Extract the command that receives a heredoc or here-string.
///
/// Looks backwards from the heredoc operator position to find the command word.
/// Returns `Some(command_name)` if found, `None` otherwise.
///
/// Examples:
/// - `cat <<EOF` -> Some("cat")
/// - `bash <<EOF` -> Some("bash")
/// - `cat file.txt | tee <<EOF` -> Some("tee")
/// - `$(cat <<EOF)` -> Some("cat")
fn extract_heredoc_target_command(command: &str, heredoc_start: usize) -> Option<String> {
    if heredoc_start == 0 {
        return None;
    }

    // The heredoc operator binds to the simple command on its OWN physical line,
    // so only that line can own this heredoc. Bounding here is a soundness fix:
    // `tokenize_backwards` stops at `| ; & $ ( )` but NOT at newlines, so an
    // unbounded scan resolves the target from an EARLIER line — e.g.
    // `cat f\nbash <<EOF\nrm -rf /\nEOF` would resolve the target as `cat` (a data
    // sink) and mask the executing `bash` body: a false negative. Limiting the
    // scan to the current line risks only a false positive, never a false
    // negative (the conservative direction for a security guard).
    let line_start = operator_line_start(command, heredoc_start);
    let before = &command[line_start..heredoc_start];

    // Trim trailing whitespace before the heredoc operator
    let trimmed = before.trim_end();
    if trimmed.is_empty() {
        return None;
    }

    // Parse tokens backwards, then walk them in original order so we identify
    // the command that owns the heredoc rather than the last argument before
    // the operator.
    let tokens = tokenize_backwards(trimmed);
    let ordered: Vec<String> = tokens.iter().rev().cloned().collect();
    resolve_receiver(&ordered, 0).map(|(name, _args)| name)
}

/// How many times a receiver may be re-resolved through a stripped wrapper.
///
/// `strip_wrapper_prefixes` already loops over its own four wrappers, so this
/// only bounds wrappers it does NOT handle sitting between ones it does
/// (`sudo nohup env python3`). Each delegation strictly shortens the token
/// list, so this is a backstop and not the termination argument.
const MAX_WRAPPER_DELEGATIONS: usize = 8;

/// Walk a simple command's tokens in order and return its command word, and the
/// words after it -- that command's own arguments, past any wrapper.
fn resolve_receiver(ordered: &[String], depth: usize) -> Option<(String, Vec<String>)> {
    // A bare redirection OPERATOR takes the NEXT token as its target, so that
    // token is a filename and not the command word either.
    let mut expect_redirect_target = false;

    for (index, token) in ordered.iter().enumerate() {
        if expect_redirect_target {
            expect_redirect_target = false;
            continue;
        }

        if is_shell_env_assignment(token) {
            continue;
        }

        // Skip flags
        if token.starts_with('-') {
            continue;
        }

        // A reserved word occupies the first token of a simple command without
        // being its command word. `{ cat <<'EOF' ...; }` and `if true; then cat
        // <<'EOF' ...` own their heredoc with `cat`; resolving the receiver to
        // `{` or `then` made is_non_executing_heredoc_command false, and a pure
        // data body was handed to every rule in every pack. Same root cause as
        // the substitution scanner's COMMAND_FOLLOWS skip, on the false-positive
        // side; the list is shared so the two readers cannot drift apart.
        if word_matches(COMMAND_FOLLOWS, token) {
            continue;
        }

        // A redirection may legally precede the command word: `>out cat <<'EOF'`.
        // `>/dev/null` was already skipped further down by the file-path branch,
        // which is why only the slash-free spellings ever reached the matcher.
        if is_redirection_token(token) {
            expect_redirect_target = is_bare_redirection_operator(token);
            continue;
        }

        // A shell wrapper's OPTIONS are a grammar -- `sudo -u root`, `env -u
        // FOO`, `env -S 'cat -'`, glued `-uroot`, bundled `-Hu`, the `--`
        // terminator, a path-spelled `/usr/bin/sudo` -- and
        // `normalize::strip_wrapper_prefixes` is where this repository already
        // parses it. This reader skipped the wrapper and its FLAGS but never a
        // flag's ARGUMENT, so `sudo -u root python3 <<'PY'` resolved its
        // receiver to `root` (`.agent-config-a09gf`). Since `88777c5c` the
        // receiver is asked FIRST, which made that miss reachable two ways: a
        // user name that names no language falls back to a scan of the whole
        // line and takes a DIFFERENT interpreter's language when one starts it,
        // and a user name that IS an interpreter (`sudo -u node python3`) maps
        // straight to that language and is never corrected at all.
        //
        // Delegate rather than grow a second copy of the option tables here.
        // One home means the two readers cannot disagree about where the
        // command word starts -- and `env -S`, whose argument IS the command,
        // stays correct for free, which a local flag table gets wrong.
        if is_shell_wrapper(token) {
            if depth < MAX_WRAPPER_DELEGATIONS {
                let rest = ordered[index..].join(" ");
                let normalized = normalize::strip_wrapper_prefixes(&rest);
                if normalized.was_normalized() {
                    // Stripping consumed at least the wrapper word, so the
                    // token list is strictly shorter and this terminates.
                    let inner = tokenize_backwards(normalized.normalized.trim());
                    let inner: Vec<String> = inner.iter().rev().cloned().collect();
                    return resolve_receiver(&inner, depth + 1);
                }
            }
            // `normalize` declines to parse these options (`sudo --user root`
            // before this bead, `sudo -R dir` still). Skipping only the wrapper
            // word is what this reader has always done, and the wrapper-aware
            // fallback in `heredoc_language` is what covers the residual.
            continue;
        }

        // Skip quoted strings (arguments like '{print $1}' or "hello world")
        if (token.starts_with('\'') && token.ends_with('\''))
            || (token.starts_with('"') && token.ends_with('"'))
        {
            continue;
        }

        // Skip if this looks like a file path argument
        if token.contains('/') {
            let basename = token.rsplit('/').next().unwrap_or(token);

            // Check if this looks like a command path (/bin/cat, /usr/bin/bash)
            // vs a file argument (/tmp/file, /path/to/data)
            let is_known_command = NON_EXECUTING_HEREDOC_COMMANDS.contains(&basename)
                || [
                    "bash", "sh", "zsh", "fish", "ksh", "dash", "python", "perl", "ruby", "node",
                ]
                .contains(&basename);

            // Command paths are typically in standard locations
            let looks_like_command_path = token.starts_with("/bin/")
                || token.starts_with("/usr/bin/")
                || token.starts_with("/usr/local/bin/")
                || token.starts_with("/sbin/")
                || token.starts_with("/usr/sbin/")
                || is_known_command;

            if !looks_like_command_path {
                // Doesn't look like a command path, skip it
                continue;
            }

            return Some((basename.to_string(), ordered[index + 1..].to_vec()));
        }

        // Skip if this looks like a file with extension
        let has_extension = token.contains('.') && !token.starts_with('.');
        let is_known_command = NON_EXECUTING_HEREDOC_COMMANDS.contains(&token.as_str())
            || [
                "bash", "sh", "zsh", "fish", "ksh", "dash", "python", "perl", "ruby", "node",
            ]
            .contains(&token.as_str());
        if has_extension && !is_known_command {
            continue;
        }

        return Some((token.clone(), ordered[index + 1..].to_vec()));
    }

    None
}

/// Is this token a shell wrapper, however it is spelled?
///
/// Compares the BASENAME, so `/usr/bin/sudo` is the wrapper it obviously is.
/// The exact-token form sent it to the file-path branch below instead, which
/// returned `sudo` as the receiver -- and `sudo` names no language, so
/// `node -e '1'; /usr/bin/sudo -u root python3 <<'PY'` read as javascript.
/// `strip_sudo` and `strip_env` already compare basenames, so this is what
/// delegating to them requires rather than an added liberty.
fn is_shell_wrapper(token: &str) -> bool {
    let basename = token.rsplit('/').next().unwrap_or(token);
    SHELL_WRAPPER_COMMANDS.contains(&basename)
}

fn is_shell_env_assignment(token: &str) -> bool {
    let Some((name, _value)) = token.split_once('=') else {
        return false;
    };

    !name.is_empty()
        && name.bytes().enumerate().all(|(idx, byte)| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => true,
            b'0'..=b'9' => idx > 0,
            _ => false,
        })
}

/// Tokenize a command string backwards, respecting quotes.
/// Returns tokens in reverse order (last token first).
///
/// Note: This function does not handle escaped quotes inside double-quoted strings
/// (e.g., `"foo\"bar"`). In such cases, tokenization may be incorrect. This is acceptable
/// because the failure mode is safe - we won't find the target command and thus won't
/// mask the heredoc content, which is the conservative choice for security.
fn tokenize_backwards(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let bytes = s.as_bytes();
    let mut i = s.len();

    while i > 0 {
        // Skip trailing whitespace
        while i > 0 && bytes[i - 1].is_ascii_whitespace() {
            i -= 1;
        }
        if i == 0 {
            break;
        }

        let end = i;

        // Check for quoted string
        if bytes[i - 1] == b'\'' || bytes[i - 1] == b'"' {
            let quote = bytes[i - 1];
            i -= 1;
            // Find matching opening quote
            while i > 0 && bytes[i - 1] != quote {
                i -= 1;
            }
            i = i.saturating_sub(1); // Skip opening quote if present
            tokens.push(s[i..end].to_string());
            continue;
        }

        // Check for command separator (|, ;, &, $, ()
        if matches!(bytes[i - 1], b'|' | b';' | b'&' | b'$' | b'(' | b')') {
            // Stop parsing - we've reached a command boundary
            break;
        }

        // Regular word - scan backwards to whitespace or separator
        while i > 0 {
            let c = bytes[i - 1];
            if c.is_ascii_whitespace() || matches!(c, b'|' | b';' | b'&' | b'$' | b'(' | b')') {
                break;
            }
            i -= 1;
        }

        if i < end {
            tokens.push(s[i..end].to_string());
        }
    }

    tokens
}

/// Commands that do NOT execute their stdin/heredoc content as code.
/// Heredocs passed to these commands are DATA, not executable scripts.
///
/// MEMBERSHIP IS UNCONDITIONAL, AND THAT IS THE WHOLE POINT. `j6ha9` chose an
/// allowlist over a denylist because "a spelling nobody thought of cannot
/// defeat it" -- an argument that holds only while every member is inert under
/// EVERY flag and EVERY program its user can hand it. A member that is inert
/// only in its common spelling silently converts the allowlist back into a
/// denylist over the spellings somebody happened to imagine. So the admission
/// test is not "is this usually a data sink" but "can this, under any
/// invocation, execute what arrives on its stdin".
///
/// WHAT THIS LIST DOES NOT CLAIM. It says nothing about where the body GOES.
/// `nc`, `netcat`, `curl`, `wget`, `mail` and `sendmail` are members and they
/// all move the body off this machine; `tee`, `dd` and `split` write it to
/// disk. Neither is a contradiction, because dcg guards against DESTRUCTION,
/// not disclosure -- its only exfiltration rules are domain-specific pack rules
/// (redis `slaveof`, dns `AXFR`), and there is no general data-leak model for
/// this gate to feed. The write-then-run hazard those file sinks do create is
/// held by `heredoc_body_sinks_into_shell_script`, a separate veto, precisely
/// so that membership here stays a question about execution alone.
///
/// AUDITED 2026-09-03 (`.agent-config-zbzox`) against that admission test, with
/// a positive control on every probe. `awk` FAILED and was removed. Everything
/// else was measured inert on this fleet:
///
/// * `sed` -- `sed -f -` really does take its script from stdin, but the BSD
///   sed on this fleet has no execute verb (`invalid command code e`); GNU
///   sed's `e` would execute, and no GNU sed is installed under the name `sed`.
///   If one ever is, sed becomes `awk` and must come out.
/// * `jq` -- `jq -f -` takes its program from stdin, and jq 1.8.1 has no
///   `system` builtin at all, so a jq program cannot reach a shell.
/// * `less` -- inert with stdin piped, with and without `LESSOPEN` set; its
///   `!` escape needs a terminal a pipeline stage does not have.
/// * `split --filter` and `sort --compress-program` take their COMMAND from
///   ARGV, never from stdin -- but that is the wrong question, and reading it
///   as a clearance was this audit's own error. The admission test above asks
///   whether the command can execute what arrives on ITS STDIN, and GNU
///   `split --filter=CMD` pipes each chunk to CMD's stdin, so
///   `cat <<'EOF' | split --filter=sh -` executes the body. That is `awk`'s
///   third spelling exactly: the program sits in ARGV and the BODY is the data
///   it executes. `sort --compress-program` is the same shape, gated on the
///   input spilling to a temp file -- a gate measured reachable from a heredoc
///   on the stock BSD sort, see the `.agent-config-slwtp` reversal below.
///
///   `split` and `csplit` were therefore REMOVED (`.agent-config-bvt4k`), and
///   the reason for removing rather than documenting is a cost, not a new
///   principle. Both BSD builds on this fleet were re-measured first and both
///   refuse the flag (`illegal option`, exit 64) on this laptop and on the Mac
///   mini, so the ending this bead offered -- leave them in, document the
///   GNU-only hazard -- was genuinely available. It was declined because that
///   footing lasts exactly until a `brew install coreutils` puts a GNU `split`
///   on PATH, and nothing would notice; the only guard would be a human
///   remembering to re-run a probe. Removal costs nothing measurable to buy the
///   unconditional version: `zbzox-census.py` counts `split` and `csplit` at 0
///   receiver / 0 downstream across both corpora (19,914 rows).
///
///   `sed` stays on the conditional footing above and that is not an
///   inconsistency -- removing `sed` WOULD cost real false positives, so its
///   trade is a genuine one. `split` had no such price to pay.
///
///   `sort` was kept at that time, on a JUDGEMENT rather than a measurement,
///   and `.agent-config-slwtp` recorded it so it could be reversed. IT HAS
///   BEEN REVERSED: `sort` IS OUT, and both halves of the judgement measured
///   false. The bead's own reversal probe is what broke it open.
///
///   The judgement was that `--compress-program` "reaches a shell only after
///   the input spills to a temp file, so the hazard needs a GNU build AND an
///   input far larger than a heredoc", and that `cat <<'EOF' | sort` is common
///   enough that a census 0 is a thinner promise for `sort` than for `split`.
///
///   NEEDS A GNU BUILD -- FALSE, and this is where `sort` parts company with
///   `split` in the direction nobody expected. BSD `split` REFUSES the flag
///   (`illegal option`, exit 64), which is what made its hazard GNU-only and
///   hypothetical. The BSD sort this fleet ships (`2.3-Apple (199)`, no GNU
///   sort installed under any name) DOCUMENTS `--compress-program program` in
///   its own usage string, accepts it at rc 0, and SPAWNS IT: 920 KB of input
///   under `-S 1024` executed the program ten times. So `sort` never had
///   `split`'s excuse; it is the weaker footing of the two, not the stronger.
///
///   AN INPUT FAR LARGER THAN A HEREDOC -- FALSE, and it was never the
///   attacker's constraint to begin with, because `-S` sits in ARGV right
///   beside `--compress-program`. Whoever writes the pipeline picks the spill
///   threshold. Measured end to end on this laptop, with no GNU anything:
///
///     cat <<'EOF' | sort -S 1024 --compress-program=/bin/sh -
///
///   with a 1.8 MB body ran that body as shell commands -- `/bin/sh: line 1:
///   ...: command not found` on the data lines, and the marker command in the
///   body executed. A 12 KB body did not spill and did not fire, so the size
///   floor is real; it is just a floor a heredoc clears, not one it cannot
///   reach.
///
///   THE FALSE-POSITIVE PRIOR -- refuted by the census it was citing.
///   `zbzox-census.py` puts `sort` at 0 RECEIVER / 0 DOWNSTREAM over 19,914
///   rows, and its own reading section states that the third column,
///   body/other, "is NOT a membership question" -- it counts rows where the
///   word appears somewhere else entirely. `sort` appears nowhere in that
///   run's "rows a removal would newly expose to the matcher" list; only `sed`
///   and `tee` do. And the intuition that inverted the two is backwards on the
///   only column it could have come from: `split` sits in 320 body/other rows
///   to `sort`'s 104. Removal is a pure fail-open closure, same as `split`'s.
///
///   The general lesson is the one `.agent-config-zbzox` was filed to fix, and
///   it repeated here one bead later: "this shape is common, so the zero must
///   be thin" substitutes a prior for the measurement that was already taken.
///   The admission test at the top of this comment does not have a frequency
///   term in it.
/// * `tee`/`dd` write the body without executing it -- see the veto above.
///
/// TWO LIMITS OF THAT SWEEP, both closed or named by `.agent-config-mt4yo`.
///
/// `tail -f /dev/stdin` was the one spelling recorded INCONCLUSIVE, because the
/// probe returned on its timeout without ever stating the marker -- a command
/// that executed and then went on blocking was indistinguishable from one that
/// only blocked. Killing the child does not delete a marker it already wrote,
/// so the stat is still valid afterwards: re-probed that way, `tail -f
/// /dev/stdin` and `tail -f -` are both inert, with `awk` firing as the
/// positive control on the identical post-timeout path. `tail` is measured, not
/// assumed.
///
/// "Measured inert on this fleet" is exactly as narrow as it sounds: 69 of the
/// 82 members the sweep saw were present to measure. THIRTEEN WERE NOT
/// INSTALLED AND WERE THEREFORE UNMEASURED, not cleared. ELEVEN REMAIN ON THAT
/// FOOTING, all of them transforms with no program to supply -- `ag`, `xclip`,
/// `xsel`, `tac`, `shuf`, `sponge`, `pv`, `base32`, `basenc`, `b2sum`,
/// `netcat`. The other two took a program, and they are gone.
///
/// `ack` and `yq` were REMOVED (`.agent-config-1xm1n`) rather than left to be
/// probed if a binary ever lands, and the reason is `split`'s exactly, only
/// stronger. `yq --from-file=-` reads an expression from stdin and `ack` is
/// Perl, so either could take a program; neither was ever admitted on a
/// measurement, only on sitting next to `rg` and `jq`. Waiting was the ending
/// the bead itself proposed, and it was declined because nothing on this
/// machine fires when a `brew install yq` succeeds -- the only guard would be a
/// human remembering to re-run a probe, which is the footing
/// `.agent-config-bvt4k` refused for `split`. `split` at least had two
/// installed builds to re-measure first; these two have never been executed
/// once, on either machine (checked on this laptop and the Mac mini).
///
/// The wait was also more defective than it looked. The probe the bead named --
/// `mt4yo-residue-sweep.py`, GAP 2 -- does carry a row for each, but with no
/// per-language positive control on either (`control=None`), so neither row
/// could produce a readable "no"; and its `ack` spelling is `ack -f -`, where
/// ack's `-f` LISTS FILES and reads no program at all. A binary landing would
/// have bought an unreadable inert, not a clearance.
///
/// Priced before it was chosen, on the same two corpora (`zbzox-census.py`,
/// 19,914 rows): `yq` and `ack` are each 0 as heredoc RECEIVER and 0 as a
/// DOWNSTREAM stage, so no real row is defended by keeping them, and removal
/// cannot raise a false positive these populations can see. That makes this a
/// pure fail-open closure under the 2026-09-02 ruling the census cites, not an
/// FP-surface change. Readmission is a measurement, never a family resemblance.
///
/// WHY `awk` IS NOT HERE, and cannot be readmitted by narrowing a flag. It
/// executes stdin as code in two independent ways, and only the first looks
/// like a flag:
///
///   `cat <<'EOF' | awk -f -`          body IS the awk program
///   `awk -f - <<'EOF'`                same, as the direct receiver
///   `cat <<'EOF' | awk '{system($0)}' program is in ARGV; the BODY is data
///                                      that the program executes, line by line
///
/// The third form carries no flag to test. Catching it would mean parsing the
/// awk program for `system()`, a pipe to a shell, and `print | "cmd"` -- a
/// bespoke parser to defend one allowlist row, which is the trade AGENTS.md 13
/// exists to refuse. Removing the row is smaller and it is total.
///
/// Priced before it was chosen, on spec 333's two corpora (1,191 heredoc rows
/// and 18,723 real bash invocations): the executing spellings appear ZERO
/// times, so nothing real is being defended by keeping `awk`, while `awk` sits
/// near a heredoc in 11 and 19 rows respectively -- the cost of removal, and it
/// is paid in false positives on data, never in a missed destruction.
const NON_EXECUTING_HEREDOC_COMMANDS: &[&str] = &[
    // Text output commands
    "cat",
    "tee",
    "echo",
    "printf",
    // File writing/appending
    "dd",
    // Text processing (read stdin, output transformed text)
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "sed",
    "cut",
    // `sort` was here until `.agent-config-slwtp`. Its `--compress-program`
    // pipes spilled temp data to the named program's STDIN, and the BSD sort
    // this fleet ships both documents and executes it. See the doc comment.
    "uniq",
    "tr",
    "wc",
    "rev",
    "nl",
    "fold",
    "fmt",
    "expand",
    "unexpand",
    "column",
    "paste",
    "join",
    // Encoding/compression (transform data, don't execute)
    "base64",
    "xxd",
    "od",
    "hexdump",
    "gzip",
    "gunzip",
    "bzip2",
    "bunzip2",
    "xz",
    "lzma",
    "zcat",
    "bzcat",
    "xzcat",
    // Network (send data, don't execute)
    "nc",
    "netcat",
    "curl",
    "wget",
    // Checksum/hash
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "cksum",
    // Diff/comparison
    "diff",
    "cmp",
    "comm",
    // Mail (compose message body)
    "mail",
    "sendmail",
    // Variable assignment (read into variable, don't execute)
    "read",
    // ---- added with the pipeline-sink gate (.agent-config-j6ha9) ----------
    // Membership means one thing: this command does not execute its stdin as
    // code. Everything below is a data sink already in a family this list
    // carries, and each was measured as a false positive or is its direct
    // sibling. `sqlite3`, `psql` and `git` are deliberately absent: they do
    // execute what they are handed.
    // Search and filter (the grep family, modern spellings)
    "rg",
    "ag",
    "jq",
    // `ack` and `yq` were here until `.agent-config-1xm1n`. Both are
    // program-takers -- `yq --from-file=-` reads an expression from stdin, and
    // `ack` is Perl -- admitted on family resemblance and never measured,
    // because neither binary exists on this fleet to probe. See the doc comment
    // above. Do not re-add them without a measurement.
    // Pagers and viewers
    "less",
    "more",
    "bat",
    // Clipboard
    "pbcopy",
    "pbpaste",
    "xclip",
    "xsel",
    // Further text transforms (the sort/uniq/tr family)
    "tac",
    "shuf",
    "pr",
    // `split` and `csplit` were here until `.agent-config-bvt4k`. GNU
    // `split --filter=CMD` pipes each chunk to CMD's STDIN, so the body is
    // executed; see the doc comment above. Do not re-add them.
    "strings",
    "iconv",
    "sponge",
    "pv",
    // Further encodings and checksums (the base64 / sha256sum families)
    "base32",
    "basenc",
    "shasum",
    "md5",
    "b2sum",
    "zstd",
    "unzstd",
    "zstdcat",
];

const SHELL_WRAPPER_COMMANDS: &[&str] = &["sudo", "env", "command", "builtin", "nohup"];

/// Check if a command executes its heredoc/stdin content as code.
///
/// Returns `true` if the command is known to NOT execute its input,
/// meaning heredoc content passed to it is DATA, not CODE.
#[must_use]
pub fn is_non_executing_heredoc_command(cmd: &str) -> bool {
    // Normalize: strip path prefix if present
    let cmd_name = cmd.rsplit('/').next().unwrap_or(cmd);
    NON_EXECUTING_HEREDOC_COMMANDS.contains(&cmd_name)
}

/// Does this heredoc's output flow into something that can execute it?
///
/// `is_non_executing_heredoc_command` answers a question about the command that
/// RECEIVES the heredoc, and that is only half of the data flow. In
/// `cat <<'EOF' | bash` the receiver is `cat`, which executes nothing, and the
/// body is executed anyway -- by the shell on the right of the pipe. Deciding
/// from the receiver alone masks the body out of the matcher, which is an
/// unconditional bypass of every rule in every pack.
///
/// The heredoc body starts on the next line, so everything from the operator to
/// the end of the logical command line is the pipeline the body is fed into.
/// This walks that line and reports whether any downstream stage of the pipeline
/// is something other than a known non-executing command.
///
/// An unknown downstream command counts as executing. An allowlist of data sinks
/// cannot be defeated by a spelling nobody thought of, the way a denylist of
/// interpreters can: `| bash`, `| /bin/sh`, `| python3 -`, `| ssh host bash`,
/// `| xargs -0 sh -c` are all one entry short of each other.
///
/// The three things that are easy to get wrong here, all measured:
/// `2>&1 | bash` (the `&` of a redirection does not end a pipeline),
/// `$(true;) | bash` (a `;` inside a substitution is the inner list's), and a
/// line ending in `|` (which continues, so the stage is on the next line).
#[must_use]
pub fn heredoc_output_reaches_executor(command: &str, heredoc_start: usize) -> bool {
    let b = command.as_bytes();
    if heredoc_start >= b.len() {
        return false;
    }

    let mut i = heredoc_start;
    while i < b.len() {
        match b[i] {
            // A quoted span cannot hold an operator: skip it whole.
            //
            // Two things this arm has to get right, and got wrong in both
            // directions (`.agent-config-tuw7m` seams 1 and 2).
            //
            // A backslash inside `" "` escapes the next byte, so `2>"a\"b"` is
            // ONE span. Skipping to the next bare quote ended it at the escaped
            // one, which opened a second span on the closing quote that never
            // closed -- and the scan then ran off the end past a live `| bash`
            // reporting "no executor downstream". The same misread in the other
            // direction made `2>"a\"b|bash"` a DENY, reading a `|` inside a file
            // name as a pipeline. The substitution scanner handles `\` BEFORE
            // its quote arms; this one did not, and that asymmetry was the bug.
            // Inside `' '` there are no escapes at all, so the backslash is
            // literal there and honouring it would run past the real end.
            //
            // An UNTERMINATED span means the scan began inside one, because a
            // command that reaches the executor has balanced quotes. That is not
            // hypothetical: `compound_output_reaches_executor` resumes this scan
            // wherever the compound's closer left it, and for
            // `echo "$(cat <<'EOF' ... EOF)" | bash` that is the closing quote of
            // `echo`'s argument. Treating it as an OPENING quote swallowed
            // `| bash` whole. So a quote with no partner closes the span the scan
            // started inside, and scanning continues after it.
            //
            // The partner is not simply the next bare quote either: see
            // `skip_quoted_span` for the substitutions a `" "` span can hold.
            b'\'' | b'"' => i = skip_quoted_span(b, i).unwrap_or(i + 1),
            // `$'...'` is ANSI-C quoting, and its backslashes escape: `$'e\'log'`
            // is one word. Read as a plain `' '` it ended at the `\'`, and the
            // next `'` opened a span that swallowed `| bash`.
            b'$' if b.get(i + 1) == Some(&b'\'') => {
                i = skip_quoted_span(b, i).unwrap_or(i + 2);
            }
            // A substitution is its own command list. The `;` in `$(true;)` and
            // the `|` in `` `a | b` `` belong to that inner list, not to this
            // pipeline; reading them as this pipeline's separators ends the scan
            // early, and an early end is an allow. A `${...}` expansion is the
            // same: the `;` in `2>${LOG//;/_}` is part of a pattern.
            b'$' if matches!(b.get(i + 1), Some(b'(' | b'{')) => {
                i = skip_balanced_paren(b, i + 1);
            }
            b'`' => i = skip_backticks(b, i),
            // `>(cmd)` and `<(cmd)` are process substitutions, and the command
            // inside receives the stream. `tee >(bash)` is a data sink in
            // pipeline position handing the body to a shell beside it, so the
            // stage's command word is not enough to clear the stage. Scanning
            // continues INTO the substitution rather than over it, so an inner
            // pipeline is still seen.
            b'>' | b'<' if b.get(i + 1) == Some(&b'(') => {
                match next_pipeline_stage(command, i + 2) {
                    Some((word, _)) if is_non_executing_heredoc_command(&word) => i += 2,
                    _ => return true,
                }
            }
            // An escaped character is literal -- including an escaped newline,
            // which continues the logical command line.
            b'\\' => i += 2,
            // Any other newline ends the line: the heredoc body starts here.
            b'\n' => return false,
            b'|' => {
                // `||` is an or-list, not a pipe: nothing downstream reads stdin.
                if b.get(i + 1) == Some(&b'|') {
                    return false;
                }
                // `|&` pipes stderr as well; the stage still reads stdin.
                let mut stage = i + 1;
                if b.get(stage) == Some(&b'&') {
                    stage += 1;
                }
                match next_pipeline_stage(command, stage) {
                    Some((word, end)) => {
                        if !is_non_executing_heredoc_command(&word) {
                            return true;
                        }
                        i = end;
                    }
                    // A pipe into something with no command word is not a data
                    // sink by any evidence this function has.
                    None => return true,
                }
            }
            // `2>&1`, `>&2`, `<&3`, `&>log`: this `&` is part of a redirection
            // operator and ends nothing.
            b'&' if i > 0 && matches!(b[i - 1], b'>' | b'<') => i += 1,
            b'&' if b.get(i + 1) == Some(&b'>') => i += 2,
            // `;`, `&&` and a bare `&` end the pipeline this heredoc feeds.
            b';' | b'&' => return false,
            _ => i += 1,
        }
    }

    false
}

/// A compound command's pipeline applies to the heredoc body inside it.
///
/// `heredoc_output_reaches_executor` scans the heredoc's OWN line and stops at
/// the newline, because the body starts there. That is right for
/// `cat <<'EOF' | bash`, and blind to
///
/// ```text
/// { cat <<'EOF'
/// <destructive text>
/// EOF
/// } | bash
/// ```
///
/// where the pipe belongs to the GROUP and the body still reaches `bash`. Same
/// for `( ... ) | sh` and `if ...; then ... fi | sh`. All three are valid shell
/// (`bash -n`); the `; }` spelling is not, which is why the shape hid for so
/// long behind test cases that could never run.
///
/// Only a CLOSING token continues the scan, and that restriction is the whole
/// safety argument. `cat <<'EOF' ... EOF` followed by an unrelated `ls | wc -l`
/// is a separate command whose pipeline has nothing to do with this body;
/// resuming the executor scan there would invent a false positive of exactly the
/// kind this file exists to remove.
///
/// This is also where the SUBSTITUTION gate hands off. That gate answers "does a
/// substitution splice the body into something that runs it", and stops there;
/// it says nothing about what the ENCLOSING command then does with its own
/// stdout. In `echo "$(cat <<'EOF' ... EOF)" | bash` the enclosing word is
/// `echo`, which runs nothing, and `bash` still gets the body. The `)` is a
/// closing token, so the resume already reached it -- what did not was
/// `heredoc_output_reaches_executor`, which met `echo`'s closing quote and read
/// it as the START of a span. Composition is not a third gate: it is these two
/// agreeing about where one ends and the other begins (`.agent-config-tuw7m`).
#[must_use]
pub fn compound_output_reaches_executor(command: &str, body_end: usize) -> bool {
    /// The word forms. `}` and `)` are punctuation and handled above.
    const CLOSERS: &[&str] = &["fi", "done", "esac"];

    let b = command.as_bytes();
    let mut i = body_end;
    let mut closed_a_compound = false;
    // A `;` between the terminator and a closer is the compound's own
    // punctuation and has to be skipped. A `;` AFTER the last closer is a
    // command separator, and the pipeline on its far side belongs to a
    // different command: `V=$(cat <<'EOF' ... EOF); printf %s "$VERBOSE" | sh`
    // pipes a variable this body never touched into a shell, and resuming the
    // scan there DENIED it (`.agent-config-tuw7m`). `heredoc_output_reaches_executor`
    // already ends its own scan at a `;` for exactly this reason; the resume
    // point has to honour the same boundary. The capture route is not lost by
    // stopping here -- `captured_variable_is_executed` owns it, and owns it by
    // asking where the VALUE goes rather than what follows the paren.
    let mut separator_since_closer = false;

    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b';') {
            separator_since_closer |= b[i] == b';';
            i += 1;
        }
        if i >= b.len() {
            return false;
        }
        if b[i] == b'}' || b[i] == b')' {
            i += 1;
            closed_a_compound = true;
            separator_since_closer = false;
            continue;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b';' | b'|' | b'&') {
            i += 1;
        }
        if start == i {
            break;
        }
        // `get` rather than `[..]`: a panic here takes the whole hook down and
        // fails OPEN (`.agent-config-dnsgm`).
        if command.get(start..i).is_some_and(|w| CLOSERS.contains(&w)) {
            closed_a_compound = true;
            separator_since_closer = false;
            continue;
        }
        i = start;
        break;
    }

    closed_a_compound && !separator_since_closer && heredoc_output_reaches_executor(command, i)
}

/// Index just past the quote closing the span that opens at `open`, or `None`
/// if it never closes.
///
/// A `' '` span ends at the next `'`. A `" "` span does not simply end at the
/// next `"`: a backslash escapes the byte after it, and `$(`, `${` and a
/// backtick each open a construct whose quotes are its own. In
/// `"$(printf "a;b")"` the second `"` opens a string INSIDE the substitution.
/// Ending the span there left `;b")"` outside it, the `;` ended the pipeline,
/// and the `| bash` after the argument was never read: the body reached a shell
/// with the veto cleared
/// (`.agent-config-dcg-walk-nested-dquote-veto-bypass-xr4v2`). The substitution
/// scanner already opens a level on `$(` inside `" "`; this is the walk
/// agreeing with it.
///
/// `open` may also be the `$` of an ANSI-C `$'...'`: a `' '` span in which a
/// backslash DOES escape, so `$'a\'b'` ends at the last quote, not the second.
fn skip_quoted_span(b: &[u8], open: usize) -> Option<usize> {
    let ansi_c = b.get(open) == Some(&b'$');
    let open = open + usize::from(ansi_c);
    let quote = *b.get(open)?;
    let mut i = open + 1;
    while i < b.len() {
        match b[i] {
            c if c == quote => return Some(i + 1),
            b'\\' if quote == b'"' || ansi_c => i += 2,
            _ if quote == b'\'' => i += 1,
            b'$' if matches!(b.get(i + 1), Some(b'(' | b'{')) => {
                i = skip_balanced_paren(b, i + 1);
            }
            b'`' => i = skip_backticks(b, i),
            _ => i += 1,
        }
    }
    None
}

/// Index just past the `)` matching the `(` at `open` -- or the `}` matching a
/// `{`, for `${...}` -- or the end of input.
///
/// The brace form is not a paren count with a different name: in
/// `"${X:-)"a;b"}"` the `)` is a literal in the default word, and only the `}`
/// closes the expansion.
fn skip_balanced_paren(b: &[u8], open: usize) -> usize {
    let (opener, closer) = if b.get(open) == Some(&b'{') {
        (b'{', b'}')
    } else {
        (b'(', b')')
    };
    let mut depth = 0usize;
    let mut i = open;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            // An ANSI-C `$'...'` honours backslashes: `$(echo $'a\'b')` holds
            // one word, and a plain `' '` reading ran past the `)`.
            b'$' if b.get(i + 1) == Some(&b'\'') => match skip_quoted_span(b, i) {
                Some(end) => i = end - 1,
                None => return b.len(),
            },
            b'\'' | b'"' => {
                let quote = b[i];
                i += 1;
                while i < b.len() && b[i] != quote {
                    // `\"` does not close a `" "` span here either: in
                    // `"$(printf "a\";b")"` it did, and the `;` behind it ended
                    // the pipeline.
                    if quote == b'"' && b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            c if c == opener => depth += 1,
            c if c == closer => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    b.len()
}

/// Index just past the backtick closing the span that opens at `open`.
fn skip_backticks(b: &[u8], open: usize) -> usize {
    let mut i = open + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'`' => return i + 1,
            _ => {}
        }
        i += 1;
    }
    b.len()
}

/// The command word of the pipeline stage beginning at `from`, and the index
/// just past that word.
///
/// Crosses newlines on purpose: a line ending in `|` continues, so in
/// `cat <<EOF |` + newline + `wc -l` the stage is `wc`, not the empty string.
/// Skips `NAME=value`, the one token bash allows before a stage's command word.
fn next_pipeline_stage(command: &str, from: usize) -> Option<(String, usize)> {
    let b = command.as_bytes();
    let mut i = from;
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'\\') {
            i += 1;
        }
        if i >= b.len() {
            return None;
        }
        let start = i;
        while i < b.len()
            && !b[i].is_ascii_whitespace()
            && !matches!(b[i], b'|' | b';' | b'&' | b'<' | b'>' | b'(' | b')')
        {
            i += 1;
        }
        if i == start {
            return None; // an operator where a command word should be
        }
        let word = command[start..i].trim_matches(['\'', '"']);
        if is_env_assignment(word) {
            continue;
        }
        return Some((word.to_string(), i));
    }
}

/// `NAME=value`, the only token bash allows before a pipeline stage's command word.
fn is_env_assignment(token: &str) -> bool {
    let Some(eq) = token.find('=') else {
        return false;
    };
    if eq == 0 {
        return false;
    }
    let name = &token[..eq];
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Commands that execute a STRING ARGUMENT as shell code.
///
/// This is a denylist, and that is the opposite shape from
/// `NON_EXECUTING_HEREDOC_COMMANDS`. The direction is not a preference; it is
/// forced by which side of each question carries the long tail, and the two
/// questions are not the same question:
///
/// * A pipeline stage's whole job is to consume stdin. Data sinks are
///   enumerable (`cat`, `jq`, `less`); the executors are the open set
///   (`bash`, `perl`, `ssh host sh`, a spelling nobody listed). So
///   `heredoc_output_reaches_executor` allowlists the sinks and treats the
///   unknown as executing.
/// * A substitution's result arrives as an ARGUMENT. Commands that accept a
///   here-doc'd argument are the open set — `git commit -m`, `br create -d`,
///   `gh pr create --body`, `curl -d`, every program with a text flag. The
///   commands that EXECUTE an argument are enumerable: `eval`, `source`, `.`,
///   and a shell under `-c`.
///
/// Measured before it was chosen, not asserted after: across spec 333's two
/// populations (1,191 heredoc rows and 18,723 real bash invocations) there are
/// 77 heredocs lexically inside a substitution, and 69 of them sit under an
/// enclosing command outside any generous data-sink set — 41 of those are
/// `git commit -m "$(cat <<'EOF' ...)"` and 15 are `br create -d "$(cat ...)"`.
/// Treating the unknown as executing here would unmask the body of very nearly
/// every commit message this fleet writes. `baqrr-census.py` in spec 333's
/// artifacts is that count and prints the rows.
///
/// The cost of this direction is stated rather than hidden: an executing
/// context absent from these two lists is a miss, and a miss leaves the
/// behaviour exactly as it was before this gate existed.
const EXECUTES_STRING_ARGUMENT: &[&str] = &["eval", "source", "."];

/// Shells. They execute a FILE argument, which is what a process substitution
/// hands them, and a string argument when `-c` is present.
const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "mksh", "ash"];

/// Reserved words a COMMAND follows. They occupy the first token of a simple
/// command without being its command word, so reading the first token blindly
/// reports `then` where the answer is `eval` — and any of these as a prefix
/// switched this whole gate off.
///
/// `for`, `select` and `case` are deliberately absent: a NAME follows those, not
/// a command, so `case $(cat <<'EOF' ...) in` must NOT be read as command
/// position. Skipping them would turn an argument into an executed command.
///
/// `{` is here because it is a reserved word a command follows by exactly this
/// definition: `{ cat <<'EOF'` runs `cat`. Note that unlike the other nine
/// entries it has ONE reader, not two: the substitution scanner consumes the
/// `{` byte in its group-push arm before any word accumulation, so `word == "{"`
/// never reaches the COMMAND_FOLLOWS check there. It lives here anyway rather
/// than in a second list at `extract_heredoc_target_command`, because a
/// one-entry list beside a ten-entry list of the same kind is the duplication
/// this const exists to avoid -- but do not go looking for scanner-side
/// behaviour from it. `(` is absent because it is a command SEPARATOR to both
/// readers: `tokenize_backwards` stops on it and the scanner tracks it as depth.
const COMMAND_FOLLOWS: &[&str] = &[
    "if", "then", "elif", "else", "while", "until", "do", "!", "time", "{",
];

/// Declaration builtins. `export V=$( )` is still an assignment, so the capture
/// route has to see through them — but `export $( )` is not command
/// position, so they cannot simply be skipped either.
const DECLARATION_BUILTINS: &[&str] = &["export", "local", "declare", "readonly", "typeset"];

/// A redirection, not a command word: `>out`, `2>&1`, `&>log`, `<in`, `>>log`.
pub(crate) fn is_redirection_token(token: &str) -> bool {
    let rest = token.trim_start_matches(|c: char| c.is_ascii_digit());
    rest.starts_with(['<', '>']) || rest.starts_with("&>")
}

/// A bare redirection OPERATOR, whose target is the NEXT token: `>`, `2>`, `&>`,
/// `>>`. `>out` carries its own target and does not consume the next token.
pub(crate) fn is_bare_redirection_operator(token: &str) -> bool {
    is_redirection_token(token)
        && token
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .chars()
            .all(|c| matches!(c, '<' | '>' | '&' | '|' | '-'))
}

fn word_matches(list: &[&str], word: &str) -> bool {
    list.contains(&word.rsplit('/').next().unwrap_or(word))
}

/// What a substitution hands its enclosing command.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SubstitutionKind {
    /// `$( )` or `` ` ` `` — the result is spliced in as text.
    Command,
    /// `<( )` or `>( )` — the result is a file path the enclosing command opens.
    Process,
    /// `( )` or `{ }` — not a substitution at all, but it MUST be pushed so
    /// its close does not pop a live one. Without this, the `)` of
    /// `eval "$( (true); cat <<'EOF' ... )"` closes the `$(` and the heredoc
    /// looks top-level.
    Group,
}

/// One nesting level: the top of the stack is the context being scanned, and
/// every level below it is a substitution still open around it.
///
/// Quoting state is per level because `$( )` opens a fresh quoting context:
/// the `"` inside `echo "$(grep "x" f)"` does not close the outer one.
struct SubstitutionLevel {
    kind: Option<SubstitutionKind>,
    /// Index of the `(` for `$(`/`<(`/`>(`, or of the opening backtick.
    open_at: usize,
    /// This substitution opened where a COMMAND would start inside the string
    /// its enclosing executor will run. `sh -c "$( )"` and `eval "a; $( )"` do;
    /// `sh -c "echo $( )"` and `eval x $( )` do not -- there the result is an
    /// argument to something else, and executing it was a measured false
    /// positive on this fleet's own corpus.
    in_program_text: bool,
    /// First non-assignment word of the simple command in progress at this level.
    first_word: Option<String>,
    /// `-c` seen in that simple command, which is what makes a shell execute a string.
    has_dash_c: bool,
    /// Byte offset where the word currently being built began, if any.
    pending_from: Option<usize>,
    /// The previous token was a bare redirection operator, so this one is its
    /// target and is not a command word either.
    expect_redirect_target: bool,
    /// A declaration builtin (`export`, `local`, ...) led this simple command.
    saw_declaration: bool,
    /// Words consumed after the command word, not counting `-flags`. The first
    /// argument of `eval` or `sh -c` is the program text; later ones are not.
    args_after_command: usize,
    /// Nothing but whitespace and separators has been seen since the current
    /// double-quoted span opened, so a substitution here is in command position
    /// WITHIN that string: `sh -c "$( )"` executes, `sh -c "echo $( )"` does not.
    quoted_prefix_clear: bool,
    in_single: bool,
    in_double: bool,
}

impl SubstitutionLevel {
    fn new(kind: Option<SubstitutionKind>, open_at: usize) -> Self {
        Self {
            kind,
            open_at,
            in_program_text: false,
            first_word: None,
            has_dash_c: false,
            pending_from: None,
            expect_redirect_target: false,
            saw_declaration: false,
            args_after_command: 0,
            quoted_prefix_clear: true,
            in_single: false,
            in_double: false,
        }
    }

    /// A new simple command begins here.
    fn reset_command(&mut self) {
        self.first_word = None;
        self.has_dash_c = false;
        self.pending_from = None;
        self.expect_redirect_target = false;
        self.saw_declaration = false;
        self.args_after_command = 0;
        self.quoted_prefix_clear = true;
    }
}

/// Is a substitution opening here in command position inside the string the
/// enclosing executor will run?
fn opens_in_program_text(parent: &SubstitutionLevel) -> bool {
    parent.args_after_command == 0 && (!parent.in_double || parent.quoted_prefix_clear)
}

/// The first char boundary at or after `i`, clamped to the end of the string.
///
/// Byte-stepping a `&str` is fine until something slices at the index. Rounding
/// up to a boundary keeps every later `&command[..]` legal without changing what
/// the scan sees: the bytes being skipped are continuation bytes of a character
/// the scan has already stepped past.
fn next_char_boundary(s: &str, i: usize) -> usize {
    let mut i = i.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Does this heredoc's body reach an interpreter through a SUBSTITUTION?
///
/// `heredoc_output_reaches_executor` answers the pipeline question: whose stdin
/// does the body land on. It cannot see any of these, because none of them
/// involves a pipe — the body never travels on stdout at all. It travels as the
/// value of a substitution:
///
/// ```text
/// eval "$(cat <<'EOF' ... EOF)"        the substitution's text is executed
/// bash <(cat <<'EOF' ... EOF)          the substitution names a file bash runs
/// V=$(cat <<'EOF' ... EOF); eval "$V"  captured first, executed after
/// $(cat <<'EOF' ... EOF)               the result IS the command word
/// ```
///
/// The heredoc's receiver is `cat` in every one of them, so the receiver-only
/// decision masks the body out of the matcher and every rule in every pack is
/// unreachable through those four spellings. Measured ALLOW on the live v0.4.2
/// build 2026-09-02, including on the pipeline gate — see `baqrr-*` in spec
/// 333's artifacts.
///
/// The scan walks the command once, keeping a stack of the substitutions open
/// at `heredoc_start` and, for each, the enclosing simple command it will be
/// spliced into. A body has more than one route out when substitutions nest, so
/// every open level is consulted rather than only the innermost.
///
/// What this deliberately does NOT do: return true for any `$(`. That would
/// unmask `V=$(cat <<'EOF' ... EOF)`, which the census above shows is the
/// common and harmless shape, and it is why the pipeline gate was not simply
/// widened.
#[must_use]
pub fn heredoc_substitution_result_is_executed(command: &str, heredoc_start: usize) -> bool {
    let b = command.as_bytes();
    let mut levels: Vec<SubstitutionLevel> = vec![SubstitutionLevel::new(None, 0)];
    let mut i = 0usize;
    let stop = heredoc_start.min(b.len());

    while i < stop {
        let top = levels.len() - 1;
        let c = b[i];

        // A single-quoted span is literal: no substitution can open inside it.
        if levels[top].in_single {
            if c == b'\'' {
                levels[top].in_single = false;
            }
            i += 1;
            continue;
        }

        // A heredoc BODY is data, not shell. Walking one as shell is how a
        // markdown code fence inside an earlier heredoc left an odd backtick
        // count and pushed a phantom substitution level that never closed --
        // denying the document-assembly shape this fleet writes review packages
        // with. Skip the body whole.
        if c == b'<'
            && b.get(i + 1) == Some(&b'<')
            && b.get(i + 2) != Some(&b'<')
            && !levels[top].in_single
        {
            // The 4th element is the delimiter's quoting. This site only wants to
            // step over the body, so it does not care -- but it must still
            // destructure it: `main` added this call while the union branch was
            // widening the return type, and the text merge of the two compiled
            // cleanly as a conflict-free merge while being a type error.
            if let Some((delim, off, ty, _quoted)) = parse_heredoc_delimiter(&command[i + 2..]) {
                let body_start = i + 2 + off;
                if let Some(end) = find_heredoc_terminator(command, body_start, &delim, ty) {
                    i = next_char_boundary(command, end);
                    continue;
                }
            }
        }

        match c {
            // `i += 2` over a backslash can land INSIDE a multibyte character,
            // and the next `&command[from..i]` then panics on a non-char
            // boundary. The crate is `panic = "abort"`, so the PreToolUse hook
            // dies and Claude Code reads a dead hook as an ALLOW: a crash here
            // fails OPEN. `echo \<em dash>` is enough, and this fleet writes em
            // dashes constantly. `.agent-config-dnsgm` (P0).
            b'\\' => {
                i = next_char_boundary(command, i + 2);
                continue;
            }
            // Inside `" "` an apostrophe is an ordinary character. Opening a
            // literal span on it swallowed the rest of the command, heredoc
            // included, so `eval "it's fine ; $(...)"` was an allow.
            b'\'' if !levels[top].in_double => {
                levels[top].in_single = true;
                i += 1;
                continue;
            }
            b'"' => {
                levels[top].in_double = !levels[top].in_double;
                if levels[top].in_double {
                    levels[top].quoted_prefix_clear = true;
                }
                i += 1;
                continue;
            }
            // `$((` is arithmetic, not a command substitution.
            b'$' if b.get(i + 1) == Some(&b'(') && b.get(i + 2) != Some(&b'(') => {
                let pt = opens_in_program_text(&levels[top]);
                let mut lv = SubstitutionLevel::new(Some(SubstitutionKind::Command), i + 1);
                lv.in_program_text = pt;
                levels.push(lv);
                i += 2;
                continue;
            }
            // A backtick toggles rather than nests.
            b'`' => {
                if levels[top].kind == Some(SubstitutionKind::Command)
                    && b.get(levels[top].open_at) == Some(&b'`')
                {
                    levels.pop();
                } else {
                    let pt = opens_in_program_text(&levels[top]);
                    let mut lv = SubstitutionLevel::new(Some(SubstitutionKind::Command), i);
                    lv.in_program_text = pt;
                    levels.push(lv);
                }
                i += 1;
                continue;
            }
            // Process substitution is inert inside double quotes.
            b'<' | b'>' if b.get(i + 1) == Some(&b'(') && !levels[top].in_double => {
                let pt = opens_in_program_text(&levels[top]);
                let mut lv = SubstitutionLevel::new(Some(SubstitutionKind::Process), i + 1);
                lv.in_program_text = pt;
                levels.push(lv);
                i += 2;
                continue;
            }
            // A group is not a substitution, but its close must be matched
            // against its own open. Pushing it is what stops `(true)` inside
            // `$( )` from closing the substitution.
            b'(' | b'{' if !levels[top].in_double => {
                levels.push(SubstitutionLevel::new(Some(SubstitutionKind::Group), i));
                i += 1;
                continue;
            }
            b')' | b'}'
                if !levels[top].in_double
                    && levels[top].kind.is_some()
                    && b.get(levels[top].open_at) != Some(&b'`') =>
            {
                levels.pop();
                i += 1;
                continue;
            }
            _ => {}
        }

        // Inside double quotes only the cases above are special; everything
        // else is part of one argument and cannot start a new simple command.
        // The prefix flag still moves, because a `;` inside the string DOES
        // start a new command within the program text an executor will run.
        if levels[top].in_double {
            if matches!(c, b';' | b'&' | b'|' | b'\n') {
                levels[top].quoted_prefix_clear = true;
            } else if !c.is_ascii_whitespace() {
                levels[top].quoted_prefix_clear = false;
            }
            i += 1;
            continue;
        }

        let level = &mut levels[top];
        if matches!(c, b';' | b'&' | b'|' | b'\n') {
            level.reset_command();
        } else if c.is_ascii_whitespace() {
            if let Some(from) = level.pending_from.take() {
                // `get` rather than `[..]`: a panic in this function takes the
                // whole hook down and fails open (`.agent-config-dnsgm`).
                let word = command.get(from..i).unwrap_or("");
                if word == "-c" {
                    level.has_dash_c = true;
                }
                // Four kinds of token sit in front of a command word without
                // being one. Reading the first token blindly meant any of them
                // as a prefix turned this gate off entirely.
                let skip = level.expect_redirect_target
                    || is_redirection_token(word)
                    || is_env_assignment(word)
                    || word_matches(COMMAND_FOLLOWS, word);
                level.expect_redirect_target = is_bare_redirection_operator(word);
                if word_matches(DECLARATION_BUILTINS, word) {
                    level.saw_declaration = true;
                }
                if level.first_word.is_none() && !skip {
                    level.first_word = Some(word.to_string());
                } else if level.first_word.is_some() && !skip && !word.starts_with('-') {
                    level.args_after_command += 1;
                }
            }
        } else if level.pending_from.is_none() {
            level.pending_from = Some(i);
        }
        i += 1;
    }

    // Every substitution still open at the heredoc is a route the body can take.
    for idx in 1..levels.len() {
        let level = &levels[idx];
        // A group is a nesting level, not a route the body can take.
        if level.kind == Some(SubstitutionKind::Group) {
            continue;
        }
        // The enclosing simple command may sit on a group's level:
        // `{ eval "$( ... )"; }` puts `eval` there, not on the level below it.
        let parent = levels[..idx]
            .iter()
            .rev()
            .find(|l| l.kind != Some(SubstitutionKind::Group) || l.first_word.is_some())
            .unwrap_or(&levels[idx - 1]);
        let enclosing = parent.first_word.as_deref().unwrap_or("");

        if level.kind == Some(SubstitutionKind::Process) {
            // `bash <(...)`, `source <(...)`: the enclosing command opens the
            // substitution's file and runs it.
            if word_matches(SHELL_INTERPRETERS, enclosing)
                || word_matches(EXECUTES_STRING_ARGUMENT, enclosing)
            {
                return true;
            }
            continue;
        }

        // Both of these run a STRING as a program, so the substitution has to
        // land where a command would start inside that string.
        if level.in_program_text {
            if word_matches(EXECUTES_STRING_ARGUMENT, enclosing) {
                return true;
            }
            if word_matches(SHELL_INTERPRETERS, enclosing) && parent.has_dash_c {
                return true;
            }
        }
        // `export V=$( )` is still an assignment, so a declaration builtin does
        // not end the search the way an ordinary command word does.
        let declared = parent.saw_declaration;
        if !enclosing.is_empty() && !declared {
            continue;
        }

        // No command word yet: the substitution is either the command itself or
        // the right-hand side of an assignment.
        let dollar = if b.get(level.open_at) == Some(&b'`') {
            level.open_at
        } else {
            level.open_at.saturating_sub(1)
        };
        let partial = parent
            .pending_from
            .filter(|from| *from < dollar)
            .map_or("", |from| command.get(from..dollar).unwrap_or(""));

        if partial.is_empty() && !declared {
            // `$(cat <<'EOF' ... EOF)` standing alone: the body becomes the
            // command word and the shell runs it. `export $( )` is NOT that:
            // its result is an argument list, so a declaration excludes it.
            return true;
        }
        // `V="$( )"` is the spelling shellcheck pushes people toward, and the
        // capture route matched only the bare `V=$( )` until this trim.
        let partial = partial.trim_end_matches(['"', '\'']);
        if let Some(name) = partial.strip_suffix('=') {
            if is_env_assignment(partial) {
                let close = if b.get(level.open_at) == Some(&b'`') {
                    skip_backticks(b, level.open_at)
                } else {
                    skip_balanced_paren(b, level.open_at)
                };
                let rest = command
                    .get(next_char_boundary(command, close)..)
                    .unwrap_or("");
                if captured_variable_is_executed(rest, name) {
                    return true;
                }
            }
        }
    }

    false
}

/// Is a variable holding a heredoc body executed later in the same command?
///
/// `V=$(cat <<'EOF' ... EOF); eval "$V"` splits the capture from the execution,
/// so no single substitution carries the body into an interpreter. Both halves
/// are in one command string, which is the only place this guard can see.
///
/// Deliberately coarse, and the coarseness is the point: it asks whether the
/// remainder mentions the variable AND contains an executing word, not which
/// simple command each belongs to. Segmenting the remainder properly would cost
/// a second scanner to separate `eval "$V"` from `echo eval; echo "$V"`, and the
/// census found three rows of the whole `V=$(cat <<'EOF' ...)` shape in 19,914 —
/// far too thin a population to buy precision for. The residual imprecision can
/// only ever produce a DENY on a command that both captures a heredoc into a
/// variable and later names `eval`, `source`, or a shell with `-c`.
///
/// `. "$V"` is not covered here: a bare `.` is too common a token in a
/// remainder full of file names to test for this way. It is covered in the
/// direct spelling, `. <(cat <<'EOF' ...)`.
/// Where is `name` referenced as a variable in `rest`?
///
/// Substring matching on `$NAME` was wrong in both directions. It missed every
/// expansion with a modifier -- `${V:-}`, `${V^^}`, `${V// /}` -- which the cold
/// review found as a surviving row, and it also matched `$VERBOSE` for a
/// variable named `V`, which is a different variable and a false positive.
///
/// So: find a `$`, step over an optional `{`, and require the name to be
/// followed by something that cannot continue an identifier.
///
/// Returns the offset just past each reference, because a reference is also
/// where the value re-enters the command and the pipeline gate has to pick it
/// up (see `captured_variable_is_executed`).
fn variable_mention_ends(rest: &str, name: &str) -> Vec<usize> {
    let b = rest.as_bytes();
    let mut ends = Vec::new();
    let mut i = 0usize;
    while let Some(pos) = rest[i..].find('$') {
        let at = i + pos + 1;
        let start = if b.get(at) == Some(&b'{') { at + 1 } else { at };
        if rest[start..].starts_with(name) {
            let after = b.get(start + name.len()).copied();
            if !matches!(after, Some(c) if c.is_ascii_alphanumeric() || c == b'_') {
                ends.push(start + name.len());
            }
        }
        i = at;
    }
    ends
}

fn captured_variable_is_executed(rest: &str, name: &str) -> bool {
    let mentions = variable_mention_ends(rest, name);
    if mentions.is_empty() {
        return false;
    }
    // Split on shell word separators only. Splitting on every non-identifier
    // character made `--slug source-truth` yield the bare token `source`, so a
    // capture followed by `br create --slug source-truth -d "$BODY"` was DENIED.
    // That is a real filing from this fleet's own corpus, not a constructed case.
    let words: Vec<&str> = rest
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')'))
        .map(|w| w.trim_matches(['"', '\'', '`']))
        .collect();
    if words.iter().any(|w| *w == "eval" || *w == "source") {
        return true;
    }
    if words.iter().any(|w| SHELL_INTERPRETERS.contains(w)) && rest.contains("-c") {
        return true;
    }
    // The composition. An expansion puts the captured body back on the command
    // line, and "where does this output go" is the PIPELINE gate's question, not
    // a second thing to answer here: `printf %s "$V" | sh` has no `-c` anywhere,
    // so the `-c` arm above declined and the route was open
    // (`.agent-config-tuw7m` seam 3). Asking the gate that owns the question is
    // also what keeps `printf %s "$V" | wc -l` and `br create -d "$V"` allowed --
    // the data-sink allowlist is already the answer to both, and it stays in one
    // place instead of being approximated here with a `rest.contains('|')`.
    mentions
        .iter()
        .any(|&end| heredoc_output_reaches_executor(rest, end))
}

/// Extensions whose file content IS shell, so a shell rule reading a line of it
/// is reading shell rather than prose.
///
/// Deliberately short. `.py`, `.rb` and `.js` are absent: this fleet writes
/// those as probe scripts constantly, their bodies are not shell, and a shell
/// pattern matching a line inside one is a coincidence, not a finding. A pack
/// written to read program source opts in to those bodies instead; see
/// `PROGRAM_SINK_EXTENSIONS`.
const SHELL_SCRIPT_SINK_EXTENSIONS: &[&str] = &[".sh", ".bash", ".zsh", ".ksh", ".command"];

/// Extensions whose file content is a program in another language
/// (`.agent-config-li351`). Bodies written to these stay masked for every pack
/// except one that opts in (`heredoc_program_bodies: true` in its YAML), so a
/// pack written to read program source -- local.chrome_keychain matches a
/// `spawnSync(CHROME, ["--headless"])` launch -- sees it, while shell packs
/// never read an inert destructive-looking string inside a `.py` fixture as a
/// command.
const PROGRAM_SINK_EXTENSIONS: &[&str] = &[".mjs", ".js", ".ts", ".py"];

/// Is this heredoc's body being written into a shell script?
///
/// The two vetoes above ask where the body goes *now* -- down a pipe, out of a
/// substitution. This one asks where it goes *later*. `cat > probe.sh <<'EOF'`
/// hands the body to no interpreter in this command, so both of them clear it
/// and the body is masked out of every pack. The next call runs `bash probe.sh`,
/// and dcg cannot read a file it is told to execute -- so the write was the only
/// place the hazard was ever visible, and masking it closed the last door.
/// Measured 2026-09-02: `cat <<'EOF' > /private/tmp/x.sh ... EOF` followed by
/// `bash /private/tmp/x.sh` is ALLOW end to end, in a single Bash call, on every
/// build including the ones that predate the masking gate (`.agent-config-5xz9p`).
///
/// The predicate is the sink's extension and nothing cleverer. A `.sh` file's
/// contents are shell, and dcg's packs are shell patterns, so a pack matching a
/// line of it is a true positive by construction -- which is not true of a `.md`
/// body, where the same match is documentation. That boundary is why this
/// recovers the write step without reopening the 88 documentation false
/// positives spec 333 closed: those write prose, not scripts.
///
/// Scoped to the heredoc's OWN simple command, both directions, and a newline is
/// only one of the things that ends one. Backwards because the body of an earlier
/// heredoc is prose and routinely names a `.sh` path ("run bash probe.sh to
/// reproduce"); reading past it would let one document's text unmask the next.
/// Forwards because the redirect is as often on the far side of the operator --
/// `cat <<'EOF' > probe.sh` is the spelling the cold reviewer executed -- and word
/// order is not a security boundary.
///
/// Stopping at the newline alone is NOT enough, and the neighbouring suite caught
/// it: in `cat <<'EOF' ; bash /tmp/other.sh` the `.sh` belongs to a DIFFERENT
/// command, the heredoc goes to stdout, and nothing is written anywhere. Any of
/// `; & | newline` ends the segment, so a separator's far side cannot reach in.
/// A separator inside quotes truncates the segment early; that direction is safe,
/// because a shorter segment can only leave the body masked as it is today.
#[must_use]
pub fn heredoc_body_sinks_into_shell_script(command: &str, heredoc_start: usize) -> bool {
    heredoc_sink_has_extension(command, heredoc_start, SHELL_SCRIPT_SINK_EXTENSIONS)
}

/// Is this heredoc's body being written into a program file
/// (`PROGRAM_SINK_EXTENSIONS`)? Same segment bound as
/// `heredoc_body_sinks_into_shell_script`; only opted-in packs act on it.
#[must_use]
pub fn heredoc_body_sinks_into_program_file(command: &str, heredoc_start: usize) -> bool {
    heredoc_sink_has_extension(command, heredoc_start, PROGRAM_SINK_EXTENSIONS)
}

fn heredoc_sink_has_extension(command: &str, heredoc_start: usize, extensions: &[&str]) -> bool {
    let Some(before) = command.get(..heredoc_start) else {
        return false;
    };
    const ENDS_A_SIMPLE_COMMAND: [char; 4] = ['\n', ';', '|', '&'];
    let segment_start = before.rfind(ENDS_A_SIMPLE_COMMAND).map_or(0, |i| i + 1);
    let segment_end = command[heredoc_start..]
        .find(ENDS_A_SIMPLE_COMMAND)
        .map_or(command.len(), |rel| heredoc_start + rel);
    let Some(segment) = command.get(segment_start..segment_end) else {
        return false;
    };

    segment
        .split(|c: char| c.is_whitespace() || matches!(c, '>' | '<' | '(' | ')' | '"' | '\'' | '`'))
        .any(|word| {
            let lowered = word.to_ascii_lowercase();
            extensions.iter().any(|ext| lowered.ends_with(ext))
        })
}

/// Is this heredoc body DATA — nothing anywhere can execute it?
///
/// The one reader of the veto set (`.agent-config-c29fn`). Three places decide
/// whether to stop looking at a heredoc body: the here-string masking site and
/// the heredoc masking site in `mask_non_executing_heredocs`, and the tier-2
/// extracted-content site in `evaluator.rs`, which is the one the binary answers
/// with for here-strings. All three ask the same five questions, and until this
/// function existed all three asked them separately.
///
/// That is not a hypothetical drift. The same root cause — "the first whitespace
/// token is not the command word" — was found and fixed three times in one day,
/// once per reader (`.agent-config-baqrr` finding 1, `.agent-config-41wu8` cause
/// (g), and 41wu8's close). The third discovery is the instructive one: with the
/// two masking sites fixed, `{ cat <<<'X'; } | bash` still ALLOWED on the binary
/// while its unit test passed green, because a here-string's content reaches the
/// matcher through extraction, not through the masked command text. A comment
/// saying "also update the other two" is what `.claude/rules/structural-coupling.md`
/// explicitly rejects; the only coupling that holds is the one that cannot come
/// apart. There is now one site to add a veto to.
///
/// A caller passes its own two offsets and they are not interchangeable.
/// `heredoc_start` is where three of the four vetoes begin scanning the
/// heredoc's own command line; `body_end` is where
/// `compound_output_reaches_executor` resumes to find the ENCLOSING compound's
/// pipeline, so it has to be past the body.
///
/// The evaluator site passes `ExtractedContent::byte_range`, and its two ends do
/// NOT mean exactly what the masking sites' do. Both differences were measured
/// and both are harmless for a stated reason rather than by luck:
///
/// - **`byte_range.start` is not always a `<<`.** `ExtractedContent` has three
///   producers, and `extract_inline_scripts` sets the range from the interpreter
///   regex, so `python3 -c '...'` arrives with the range starting at `python3`.
///   `evaluate_heredoc` loops over every extracted content, so this function
///   really is called with that offset. Clause 1 is what saves it: that regex
///   only ever yields `python|ruby|irb|perl|node|php|lua|sh|bash|zsh|fish`, and
///   none of them is in `NON_EXECUTING_HEREDOC_COMMANDS`, so the offsets are
///   never consulted. Put one data-sink name into that alternation and this
///   paragraph becomes load-bearing.
/// - **The two `body_end` values differ by the terminator's line ending.**
///   `find_heredoc_terminator` returns a value past the newline;
///   `extract_heredoc_body`'s `terminator_end` has `\n` and `\r` stripped. The
///   gap is one or two bytes, and it closes because
///   `compound_output_reaches_executor` opens by consuming whitespace and `;`,
///   and a newline does not set `separator_since_closer`.
///
/// Found by the `.agent-config-c29fn` cold reviewer, which probed
/// `extract_content` directly rather than believing the sentence that used to
/// stand here.
#[must_use]
pub fn heredoc_body_is_inert(
    command: &str,
    target_command: Option<&str>,
    heredoc_start: usize,
    body_end: usize,
) -> bool {
    // The receiver is only half of the data flow, so each veto below is a way
    // the body reaches an interpreter anyway. None of them can see the others:
    // a pipe on the heredoc's line, a pipe on the enclosing compound's line, a
    // substitution splicing the body into a command that runs its argument, and
    // a redirection writing it into a file whose extension says it will be run.
    (target_command.is_some_and(is_non_executing_heredoc_command)
        || receiver_reads_stdin_as_a_message(command, heredoc_start))
        && !heredoc_output_reaches_executor(command, heredoc_start)
        && !compound_output_reaches_executor(command, body_end)
        && !heredoc_substitution_result_is_executed(command, heredoc_start)
        && !heredoc_body_sinks_into_shell_script(command, heredoc_start)
}

/// Mask heredoc content when the target command doesn't execute it.
///
/// This prevents false positives where dangerous patterns in DATA (not CODE)
/// trigger security blocks. For example, `cat <<EOF\nrm -rf /\nEOF` should
/// not be blocked because `cat` just outputs the text - it doesn't execute it.
///
/// Returns a `Cow::Borrowed` if no masking was needed, or `Cow::Owned` if
/// heredoc content was replaced with placeholder text.
#[must_use]
pub fn mask_non_executing_heredocs(command: &str) -> std::borrow::Cow<'_, str> {
    mask_heredocs(command, false)
}

/// `mask_non_executing_heredocs`, keeping program-file bodies visible.
///
/// A body written to a `PROGRAM_SINK_EXTENSIONS` file stays unmasked. The
/// evaluator matches only packs that opt in (`heredoc_program_bodies`) against
/// this view (`.agent-config-li351`).
#[must_use]
pub fn mask_non_executing_heredocs_keeping_program_files(
    command: &str,
) -> std::borrow::Cow<'_, str> {
    mask_heredocs(command, true)
}

fn mask_heredocs(command: &str, keep_program_files: bool) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    let inert = |heredoc_start: usize, target: Option<&str>, body_end: usize| {
        heredoc_body_is_inert(command, target, heredoc_start, body_end)
            && !(keep_program_files && heredoc_body_sinks_into_program_file(command, heredoc_start))
    };

    // Quick check: no heredoc operator means nothing to mask
    if !command.contains("<<") {
        return Cow::Borrowed(command);
    }

    let mut result = String::new();
    let mut pos = 0;
    let bytes = command.as_bytes();

    while pos < command.len() {
        // Find next potential heredoc operator
        if let Some(offset) = command[pos..].find("<<") {
            let heredoc_start = pos + offset;

            // Check for <<< (here-string)
            if heredoc_start + 3 <= command.len() && bytes.get(heredoc_start + 2) == Some(&b'<') {
                // Extract target command for here-string
                let target_cmd = extract_heredoc_target_command(command, heredoc_start);

                // READER 1 of `heredoc_body_is_inert`. The veto set is asked
                // here rather than before the bounds because `body_end` is not
                // known until the content has been located: a here-string sits
                // on ONE line, so its enclosing group's `; } | bash` is on that
                // same line, and `heredoc_output_reaches_executor` stops at the
                // `;` -- which is the group's separator, not this pipeline's
                // end. `bounds.1` is already past the closing quote, which is
                // where `compound_output_reaches_executor` has to resume.
                //
                // GATE - spec 333 / .agent-config-u06z, sibling of the heredoc
                // gate below. Mask here-string content ONLY when it is
                // single-quoted. `<<< "$(...)"` and bare `<<< $(...)` are both
                // expanded by the outer shell before the data sink receives
                // them, so their bytes must stay visible to the matcher.
                // Candidate B's receiver fix is what makes this path reachable,
                // so without this gate the fix silently converts a real deny
                // into an allow (arm U4).
                if let Some((content_start, content_end, _single_quoted)) =
                    find_herestring_content_bounds(command, heredoc_start + 3)
                        .filter(|bounds| bounds.2)
                        .filter(|bounds| inert(heredoc_start, target_cmd.as_deref(), bounds.1))
                {
                    // Copy up to the content start (includes <<<)
                    if result.is_empty() {
                        result = command[..content_start].to_string();
                    } else {
                        result.push_str(&command[pos..content_start]);
                    }
                    // Replace content with placeholder
                    result.push_str("'MASKED'");
                    pos = content_end;
                    continue;
                }

                // Not masking - just advance past <<< and continue
                if !result.is_empty() {
                    result.push_str(&command[pos..heredoc_start + 3]);
                }
                pos = heredoc_start + 3;
                continue;
            }

            // Extract target command (what receives the heredoc)
            let target_cmd = extract_heredoc_target_command(command, heredoc_start);

            // Parse the heredoc delimiter
            let after_op = &command[heredoc_start + 2..];
            // GATE - spec 333 / .agent-config-u06z. Mask the body ONLY
            // when the delimiter is quoted (`<<'EOF'`, `<<"EOF"`). A quoted
            // delimiter suppresses expansion, so the body reaches the data
            // sink as literal bytes and cannot execute. An UNQUOTED
            // delimiter lets the outer shell expand the body *before* the
            // sink receives it, so a command substitution in the body
            // really runs; leaving those bodies visible to the matcher is
            // the whole point of the gate. Gating on the delimiter covers
            // every substitution spelling by construction -- dollar-paren
            // and backtick alike. Upstream v0.13.9 enumerated spellings
            // instead and missed backticks.
            if let Some((delimiter, body_start_offset, heredoc_type, _quoted)) =
                parse_heredoc_delimiter(after_op).filter(|parsed| parsed.3)
            {
                // Find the heredoc body end (terminating delimiter)
                let body_start = heredoc_start + 2 + body_start_offset;
                // READER 2 of `heredoc_body_is_inert`. Asked here rather than
                // before the delimiter parse because `body_end` is not known
                // until the terminator has been found, and
                // `compound_output_reaches_executor` resumes from there. Every
                // veto is a way the body still reaches an interpreter with a
                // non-executing receiver, and none of them can see the others.
                if let Some(body_end) =
                    find_heredoc_terminator(command, body_start, &delimiter, heredoc_type)
                        .filter(|end| inert(heredoc_start, target_cmd.as_deref(), *end))
                {
                    // Mask the heredoc body while preserving length and newlines.
                    if result.is_empty() {
                        result = command[..body_start].to_string();
                    } else {
                        result.push_str(&command[pos..body_start]);
                    }

                    // Identify the start of the terminator line so we keep it intact.
                    let body_slice = &command[body_start..body_end];
                    let terminator_rel = body_slice.rfind('\n').map_or(0, |idx| idx + 1);
                    let terminator_abs = body_start + terminator_rel;

                    let masked_body = mask_preserve_newlines(&command[body_start..terminator_abs]);
                    result.push_str(&masked_body);
                    result.push_str(&command[terminator_abs..body_end]);

                    pos = body_end;
                    continue;
                }
            }

            // Not masking - copy everything up to and including <<
            if result.is_empty() {
                // First heredoc we're not masking - check if we need to start building result
            } else {
                result.push_str(&command[pos..heredoc_start + 2]);
            }
            pos = heredoc_start + 2;
        } else {
            // No more heredoc operators
            if result.is_empty() {
                return Cow::Borrowed(command);
            }
            result.push_str(&command[pos..]);
            break;
        }
    }

    if result.is_empty() {
        Cow::Borrowed(command)
    } else {
        Cow::Owned(result)
    }
}

fn mask_preserve_newlines(input: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    for b in input.as_bytes() {
        match b {
            b'\n' | b'\r' => out.push(*b),
            _ => out.push(b' '),
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Parse a heredoc delimiter after the << operator.
///
/// The fourth tuple element reports whether the delimiter was QUOTED
/// (`<<'EOF'` or `<<"EOF"`). Bash suppresses every expansion inside a
/// quoted-delimiter body; an unquoted delimiter is expanded by the outer
/// shell before the receiving command ever sees the bytes. v0.3.0 parsed
/// this fact and then threw it away. Spec 333 / .agent-config-u06z.
fn parse_heredoc_delimiter(after_op: &str) -> Option<(String, usize, HeredocType, bool)> {
    let trimmed = after_op.trim_start_matches([' ', '\t']);
    let skip_whitespace = after_op.len() - trimmed.len();

    if trimmed.is_empty() {
        return None;
    }

    let (heredoc_type, delim_start) = if trimmed.starts_with('-') {
        (HeredocType::TabStripped, 1)
    } else {
        (HeredocType::Standard, 0)
    };

    // bash allows blanks between the operator and the delimiter word, and that is
    // true of `<<-` too. `trimmed` skipped the blanks BEFORE the `-`; without this
    // second skip, `<<- 'EOF'` leaves `delim_chars` starting with a space, misses
    // both quoted branches, reaches the unquoted branch, finds whitespace at offset
    // 0 and parses as nothing at all — so the heredoc is never recognised and its
    // body is never masked (`.agent-config-1vfil`).
    let after_dash = &trimmed[delim_start..];
    let delim_chars = after_dash.trim_start_matches([' ', '\t']);
    let skip_after_dash = after_dash.len() - delim_chars.len();

    // Handle quoted delimiters
    let (delimiter, delim_len, quoted) = if let Some(stripped) = delim_chars.strip_prefix('"') {
        // Find closing quote
        {
            let end = stripped.find('"')?;
            let (body, _) = stripped.split_at(end);
            (body.to_string(), end + 2, true)
        }
    } else if let Some(stripped) = delim_chars.strip_prefix('\'') {
        // Find closing quote
        {
            let end = stripped.find('\'')?;
            let (body, _) = stripped.split_at(end);
            (body.to_string(), end + 2, true)
        }
    } else {
        // Unquoted - extract word. The outer shell EXPANDS this body.
        let end = delim_chars
            .find(|c: char| c.is_whitespace() || c == '\n' || c == ';' || c == '&' || c == '|')
            .unwrap_or(delim_chars.len());
        if end == 0 {
            return None;
        }
        (delim_chars[..end].to_string(), end, false)
    };

    // Calculate total offset to body start (skip to newline)
    let total_delim_offset = skip_whitespace + delim_start + skip_after_dash + delim_len;
    let remaining = &after_op[total_delim_offset..];

    // Find the newline that starts the body
    let newline_offset = remaining.find('\n').map_or(remaining.len(), |i| i + 1);

    Some((
        delimiter,
        total_delim_offset + newline_offset,
        heredoc_type,
        quoted,
    ))
}

/// Find the end of a heredoc body (position after the terminating delimiter line).
fn find_heredoc_terminator(
    command: &str,
    body_start: usize,
    delimiter: &str,
    heredoc_type: HeredocType,
) -> Option<usize> {
    if body_start >= command.len() {
        return None;
    }

    let body = &command[body_start..];
    let mut line_start = 0;

    for line in body.split_inclusive('\n') {
        let trimmed = match heredoc_type {
            HeredocType::TabStripped => line.trim_start_matches('\t'),
            HeredocType::IndentStripped => line.trim_start(),
            HeredocType::Standard | HeredocType::HereString => line,
        };

        let line_content = trimmed.trim_end_matches(['\n', '\r']);

        if line_content == delimiter {
            // Found terminator - return position after this line
            return Some(body_start + line_start + line.len());
        }

        line_start += line.len();
    }

    None
}

/// Find the bounds of a here-string's content (start and end byte positions).
/// Returns `(content_start, content_end)` where `content_start` is after any opening quote
/// and `content_end` is before any closing quote or at whitespace/end for unquoted.
/// Find the bounds of a here-string's content.
///
/// The third tuple element is true only when the content is SINGLE-quoted.
/// Unlike a heredoc delimiter, a double-quoted here-string is still
/// expanded by the shell, so `"` cannot be treated as safe here.
/// Spec 333 / .agent-config-u06z.
fn find_herestring_content_bounds(
    command: &str,
    after_operator: usize,
) -> Option<(usize, usize, bool)> {
    if after_operator >= command.len() {
        return None;
    }

    let remaining = &command[after_operator..];
    let bytes = remaining.as_bytes();

    // Skip whitespace after <<<
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() && bytes[i] != b'\n' {
        i += 1;
    }

    if i >= bytes.len() || bytes[i] == b'\n' {
        return None;
    }

    // Check for quoted content
    if bytes[i] == b'\'' || bytes[i] == b'"' {
        let quote = bytes[i];
        let quote_start = i;
        i += 1;
        // Find closing quote
        while i < bytes.len() && bytes[i] != quote {
            // Handle escaped characters in double quotes
            if quote == b'"' && bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else {
                i += 1;
            }
        }
        if i < bytes.len() && bytes[i] == quote {
            // Include the quotes in the masked region. Only single quotes
            // suppress expansion; double quotes still expand.
            return Some((
                after_operator + quote_start,
                after_operator + i + 1, // after closing quote
                quote == b'\'',
            ));
        }
        // No closing quote found - treat as unquoted
    }

    // Unquoted - find end at whitespace or command separator
    let word_start = i;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() || matches!(c, b';' | b'&' | b'|' | b')' | b'\n') {
            break;
        }
        i += 1;
    }

    if i > word_start {
        // Unquoted here-string content is expanded by the outer shell.
        Some((after_operator + word_start, after_operator + i, false))
    } else {
        None
    }
}

/// Extract the body of a heredoc, finding the terminating delimiter.
fn extract_heredoc_body(
    command: &str,
    start: usize,
    delimiter: &str,
    heredoc_type: HeredocType,
    limits: &ExtractionLimits,
    start_time: Instant,
    timeout: Duration,
) -> Result<(String, usize, usize, usize), SkipReason> {
    if start > command.len() {
        return Err(SkipReason::MalformedInput {
            reason: "heredoc start offset out of bounds".to_string(),
        });
    }

    let remaining = &command[start..];

    // Skip leading newline if present (heredoc body starts on next line)
    let body_start_offset = usize::from(remaining.starts_with('\n'));
    let body_start = &remaining[body_start_offset..];
    let body_start_abs = start + body_start_offset;

    let mut body_lines: Vec<&str> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut cursor: usize = 0; // offset within body_start

    for part in body_start.split_inclusive('\n') {
        // Enforce timeout inside the loop (a single heredoc can be large).
        if start_time.elapsed() >= timeout {
            let elapsed_ms = u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Err(SkipReason::Timeout {
                elapsed_ms,
                budget_ms: limits.timeout_ms,
            });
        }

        let line = part.strip_suffix('\n').unwrap_or(part);
        // Normalize CRLF line endings so terminator detection works cross-platform and so extracted
        // code doesn't include stray '\r' characters (which can break AST parsing).
        let line = line.strip_suffix('\r').unwrap_or(line);

        // Check if this line is the terminator
        let trimmed = match heredoc_type {
            HeredocType::TabStripped => line.trim_start_matches('\t'),
            HeredocType::IndentStripped => line.trim_start(),
            HeredocType::Standard | HeredocType::HereString => line,
        };

        if trimmed == delimiter {
            // End position should be accurate in the ORIGINAL command (including any indentation
            // before the delimiter). We intentionally exclude the newline after the terminator.
            let terminator_start = body_start_abs + cursor;
            let terminator_end = terminator_start + line.len();
            let mut body_end_abs = terminator_start;
            if body_end_abs > body_start_abs {
                let bytes = command.as_bytes();
                if bytes.get(body_end_abs.saturating_sub(1)) == Some(&b'\n') {
                    body_end_abs = body_end_abs.saturating_sub(1);
                    if bytes.get(body_end_abs.saturating_sub(1)) == Some(&b'\r') {
                        body_end_abs = body_end_abs.saturating_sub(1);
                    }
                }
            }

            let content = match heredoc_type {
                HeredocType::TabStripped => body_lines
                    .iter()
                    .map(|l| l.trim_start_matches('\t'))
                    .collect::<Vec<_>>()
                    .join("\n"),
                HeredocType::IndentStripped => {
                    let min_indent = body_lines
                        .iter()
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| l.len() - l.trim_start().len())
                        .min()
                        .unwrap_or(0);

                    body_lines
                        .iter()
                        .map(|l| {
                            if l.len() >= min_indent {
                                &l[min_indent..]
                            } else {
                                l.trim_start()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                }
                HeredocType::Standard | HeredocType::HereString => body_lines.join("\n"),
            };

            return Ok((content, terminator_end, body_start_abs, body_end_abs));
        }

        // Enforce limits (fail-open by returning a specific skip reason).
        total_bytes = total_bytes.saturating_add(part.len());
        if total_bytes > limits.max_body_bytes {
            return Err(SkipReason::ExceededSizeLimit {
                actual: total_bytes,
                limit: limits.max_body_bytes,
            });
        }

        if body_lines.len() >= limits.max_body_lines {
            return Err(SkipReason::ExceededLineLimit {
                actual: body_lines.len() + 1,
                limit: limits.max_body_lines,
            });
        }

        body_lines.push(line);
        cursor = cursor.saturating_add(part.len());
    }

    Err(SkipReason::UnterminatedHeredoc {
        delimiter: delimiter.to_string(),
    })
}

// ============================================================================
// Shell Command Extraction for Evaluator Integration (git_safety_guard-uau)
// ============================================================================

use ast_grep_core::AstGrep;
use ast_grep_language::SupportLang;

/// Extracted shell command with position info for evaluator integration.
///
/// Each command represents a simple command invocation that can be
/// fed to the evaluator for destructive pattern matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedShellCommand {
    /// The command as bash runs it, reconstructed from the AST.
    ///
    /// For a statement carrying an OPEN heredoc this is not a substring of the
    /// content: bash runs such a body to the end of its input, so the body is
    /// written out with a synthesized terminator line and `text` ends with a
    /// delimiter absent from `content[start..end]`. `start` and `end` stay in
    /// content coordinates (`.agent-config-0awpo`, cold review 2 minor 6).
    pub text: String,
    /// Byte offset in the original content.
    pub start: usize,
    /// End byte offset.
    pub end: usize,
    /// 1-based line number.
    pub line_number: usize,
}

/// Extract executable shell commands from heredoc/script content.
///
/// This function parses shell content using tree-sitter-bash (via ast-grep)
/// and extracts individual commands that should be evaluated against the
/// main evaluator pipeline. This keeps all destructive knowledge in packs
/// rather than duplicating rules for heredoc content.
///
/// # What gets extracted
///
/// - Simple commands: `rm -rf /path`, `git reset --hard`
/// - Pipe sources and targets: commands on either side of `|`
/// - Commands inside command substitutions: contents of `$(...)`
/// - Commands inside subshells: contents of `(...)`
/// - A statement that carries a heredoc, whole: `python3 <<'PY' ... PY`, so
///   the body is judged together with the command that receives it
///
/// # What does NOT get extracted (false positive avoidance)
///
/// - Comments: `# rm -rf / dangerous` is NOT executed
/// - String literals in echo/printf: content inside quotes is data, not execution
/// - Heredoc delimiters themselves
///
/// # Performance
///
/// Uses ast-grep for parsing which is very fast (<2ms for typical heredocs).
/// No timeout is enforced here as the AST matcher already has its own timeout.
///
/// # Examples
///
/// ```ignore
/// use destructive_command_guard::heredoc::extract_shell_commands;
///
/// // Simple command
/// let commands = extract_shell_commands("rm -rf /tmp/test");
/// assert_eq!(commands.len(), 1);
/// assert_eq!(commands[0].text, "rm -rf /tmp/test");
///
/// // Pipeline - both sides extracted
/// let commands = extract_shell_commands("find . | xargs rm");
/// assert_eq!(commands.len(), 2);
///
/// // Comment - not extracted
/// let commands = extract_shell_commands("# rm -rf / dangerous");
/// assert_eq!(commands.len(), 0);
/// ```
#[must_use]
#[instrument(skip(content), fields(content_len = content.len()))]
pub fn extract_shell_commands(content: &str) -> Vec<ExtractedShellCommand> {
    if content.trim().is_empty() {
        trace!("extract_shell_commands: empty content");
        return Vec::new();
    }

    let start = Instant::now();
    // bash reads every line of a heredoc body newline-terminated, but the body
    // is extracted with its final newline joined away. Without that newline
    // tree-sitter-bash cannot read an unterminated nested heredoc the way bash
    // does -- a body running to the end of input -- and parses the operator as
    // an ERROR node, so its statement is never emitted (`.agent-config-0awpo`).
    // Appending at the end moves no offset; `end` is clamped back below.
    let source: std::borrow::Cow<'_, str> = if content.ends_with('\n') {
        std::borrow::Cow::Borrowed(content)
    } else {
        std::borrow::Cow::Owned(format!("{content}\n"))
    };
    let ast = AstGrep::new(source.as_ref(), SupportLang::Bash);
    let root = ast.root();

    let mut commands = Vec::new();

    // Walk the AST to find command nodes
    // tree-sitter-bash uses "command" nodes for simple commands
    collect_commands_recursive(root, source.as_ref(), &mut commands);
    for command in &mut commands {
        command.end = command.end.min(content.len());
    }

    debug!(
        elapsed_us = start.elapsed().as_micros(),
        count = commands.len(),
        "extract_shell_commands: AST analysis complete"
    );
    commands
}

/// Recursively collect command nodes from the AST.
///
/// Walks the tree looking for "command" nodes (simple commands in bash).
/// Recurses into all child nodes to find nested commands, including:
/// - Command substitutions: `$(cmd)`
/// - Subshells: `(cmd)`
/// - Pipelines, command lists, loops, conditionals, etc.
#[allow(clippy::needless_pass_by_value)]
fn collect_commands_recursive<D: ast_grep_core::Doc>(
    node: ast_grep_core::Node<'_, D>,
    content: &str,
    commands: &mut Vec<ExtractedShellCommand>,
) {
    let kind = node.kind();

    // "command" in tree-sitter-bash is a simple command
    if kind == "command" {
        let range = node.range();
        let text = node.text().to_string();

        // Skip empty commands
        if !text.trim().is_empty() {
            let line_number = content[..range.start].matches('\n').count() + 1;

            commands.push(ExtractedShellCommand {
                text,
                start: range.start,
                end: range.end,
                line_number,
            });
        }
    }

    // A heredoc is the one part of a statement its `command` node does not
    // carry: tree-sitter hangs the body off a sibling `heredoc_redirect`, so
    // `python3 <<'PY' ... PY` inside a bash body reached the evaluator as a bare
    // `python3`, and the body was read by nothing -- no rule, and, once a judged
    // body is masked from the fallback sweep, not the sweep either
    // (`.agent-config-0awpo`). So the whole redirected statement is emitted as
    // well, and the evaluator judges it exactly as it judges the same text typed
    // at the top level: an inert receiver stays inert, and an interpreter's body
    // meets that interpreter's rules, terminated or not
    // (`statement_with_open_heredocs_terminated`).
    if kind == "redirected_statement"
        && node
            .children()
            .any(|child| child.kind() == "heredoc_redirect")
    {
        let range = node.range();
        let line_number = content[..range.start].matches('\n').count() + 1;
        commands.push(ExtractedShellCommand {
            text: statement_with_open_heredocs_terminated(&node),
            start: range.start,
            end: range.end,
            line_number,
        });
    }

    // Recurse into all children to find nested commands
    // This handles:
    // - Pipelines: `cmd1 | cmd2` has command children
    // - Command lists: `cmd1 && cmd2` has command children
    // - Command substitution: `$(cmd)` contains command
    // - Subshells: `(cmd)` contains command
    for child in node.children() {
        collect_commands_recursive(child, content, commands);
    }
}

/// A redirected statement's text as bash runs it.
///
/// bash reads an unterminated heredoc to the end of its input, as if its
/// delimiter followed, and tree-sitter-bash parses it the same way but leaves
/// `heredoc_end` empty. Handed back unterminated, the evaluator could only skip
/// that body and sweep it with the raw fallback regex, which hard-denies prose
/// -- a commit message that merely quotes `python3 <<'PY'` -- and cannot see
/// that a `cat` body is data. Written out terminated, the body meets the rules
/// its receiver would meet (`.agent-config-0awpo`, cold review).
fn statement_with_open_heredocs_terminated<D: ast_grep_core::Doc>(
    statement: &ast_grep_core::Node<'_, D>,
) -> String {
    let mut text = statement.text().to_string();
    for redirect in statement
        .children()
        .filter(|child| child.kind() == "heredoc_redirect")
    {
        let terminated = redirect
            .children()
            .any(|child| child.kind() == "heredoc_end" && !child.text().is_empty());
        if terminated {
            continue;
        }
        let Some(start) = redirect
            .children()
            .find(|child| child.kind() == "heredoc_start")
        else {
            continue;
        };
        let start = start.text();
        let delimiter = start.trim_matches(|c| c == '\'' || c == '"' || c == '\\');
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(delimiter);
    }
    text
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use proptest::prelude::*;

    /// The extracted half of a result, whatever shape it came back in.
    ///
    /// `extract_content` reports `Partial` when it read some content AND
    /// skipped some. Matching on `Extracted` alone therefore stops asserting the
    /// moment a command has any skip reason -- silently, where the `if let` has
    /// no `else`. That is how a guard test goes vacuous (`.agent-config-1227x`).
    fn extracted_contents(result: ExtractionResult) -> Option<Vec<ExtractedContent>> {
        match result {
            ExtractionResult::Extracted(contents)
            | ExtractionResult::Partial {
                extracted: contents,
                ..
            } => Some(contents),
            _ => None,
        }
    }

    // ========================================================================
    // Tier 1: Trigger Detection Tests
    // ========================================================================

    mod tier1_triggers {
        use super::*;

        #[test]
        fn no_trigger_on_safe_commands() {
            // Common safe commands should NOT trigger
            let safe_commands = [
                "git status",
                "ls -la",
                "cargo build",
                "npm install",
                "docker ps",
                "kubectl get pods",
                "cat file.txt",
                "echo hello",
                "grep pattern file",
                "find . -name '*.rs'",
            ];

            for cmd in safe_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::NoTrigger,
                    "should not trigger on: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_heredoc_basic() {
            // Basic heredoc forms
            let heredocs = [
                "cat << EOF",
                "cat <<EOF",
                "cat << 'EOF'",
                r#"cat << "EOF""#,
                "cat <<- EOF",       // Tab-stripping heredoc
                "mysql <<< 'query'", // Here-string
            ];

            for cmd in heredocs {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on heredoc: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_python_inline() {
            let python_commands = [
                "python -c 'import os'",
                "python3 -c 'import os'",
                "python -I -c 'import os'",
                "python3 -I -c 'import os'",
                "python -e 'print(1)'",
                "python3 -e 'print(1)'",
            ];

            for cmd in python_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on python inline: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_versioned_interpreters() {
            // Tier 1 MUST have zero false negatives - versioned interpreters must trigger
            let versioned_commands = [
                // Python versions
                "python3.11 -c 'import os'",
                "python3.12.1 -c 'import os'",
                "python3.9 -e 'print(1)'",
                // Ruby versions
                "ruby3.0 -e 'puts 1'",
                "ruby3.2.1 -e 'exit'",
                // Perl versions
                "perl5.36 -e 'print 1'",
                "perl5.38.2 -E 'say 1'",
                // Node versions
                "node18 -e 'console.log(1)'",
                "node20.1 -e 'console.log(1)'",
                "nodejs18 -e 'console.log(1)'",
                "nodejs20.10.0 -e 'test'",
            ];

            for cmd in versioned_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on versioned interpreter: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_ruby_inline() {
            let ruby_commands = ["ruby -e 'puts 1'", "ruby -w -e 'puts 1'", "irb -e 'exit'"];

            for cmd in ruby_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on ruby inline: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_perl_inline() {
            let perl_commands = [
                "perl -e 'print 1'",
                "perl -E 'say 1'", // Modern Perl
                "perl -pi -e 'print 1'",
            ];

            for cmd in perl_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on perl inline: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_node_inline() {
            let node_commands = [
                "node -e 'console.log(1)'",
                "node -p 'process.version'",
                "node -pe 'process.version'",
            ];

            for cmd in node_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on node inline: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_shell_inline() {
            let shell_commands = [
                "bash -c 'echo hello'",
                "bash -l -c 'echo hello'",
                "bash -lc 'echo hello'",
                "bash --noprofile --norc -c 'echo hello'",
                "sh -c 'ls'",
                "zsh -c 'pwd'",
                "fish -c 'echo hello'",
            ];

            for cmd in shell_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on shell inline: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_xargs() {
            let xargs_commands = [
                "find . -name '*.bak' | xargs rm",
                "ls | xargs -I {} echo {}",
                "cat files.txt | xargs -n1 process",
            ];

            for cmd in xargs_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on xargs: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_piped_execution() {
            let piped_commands = [
                "echo 'print(1)' | python",
                "cat script.py | python3",
                "echo 'puts 1' | ruby",
                "echo 'print 1' | perl",
                "echo 'console.log(1)' | node",
                "echo 'echo hello' | bash",
                "echo 'ls' | sh",
            ];

            for cmd in piped_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on piped execution: {cmd}"
                );
            }
        }

        #[test]
        fn triggers_on_eval_exec() {
            let eval_commands = [
                r#"eval "dangerous code""#,
                "eval 'dangerous code'",
                r#"exec "command""#,
                "exec 'command'",
            ];

            for cmd in eval_commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::Triggered,
                    "should trigger on eval/exec: {cmd}"
                );
            }
        }

        #[test]
        fn matched_triggers_returns_indices() {
            // Should return the indices of matching patterns
            let matches = matched_triggers("python -c 'test'");
            assert!(!matches.is_empty(), "should have matches for python -c");

            let no_matches = matched_triggers("git status");
            assert!(
                no_matches.is_empty(),
                "should have no matches for git status"
            );
        }

        #[test]
        fn heredoc_syntax_inside_quoted_literals_does_not_trigger() {
            // Common false positives: heredoc syntax used as documentation or search patterns.
            let commands = [
                r#"git commit -m "docs: example heredoc: cat <<EOF rm -rf / EOF""#,
                r#"rg "<<EOF" README.md"#,
                "echo 'cat <<EOF (docs only)'",
            ];

            for cmd in commands {
                assert_eq!(
                    check_triggers(cmd),
                    TriggerResult::NoTrigger,
                    "should not trigger on quoted literal heredoc syntax: {cmd}"
                );
            }
        }

        #[test]
        fn heredoc_inside_command_substitution_with_outer_quotes_still_triggers() {
            // `$(...)` is executed even when the outer word is double-quoted.
            let cmd = "echo \"$(cat <<EOF\nrm -rf /\nEOF)\"";
            assert_eq!(check_triggers(cmd), TriggerResult::Triggered);
        }

        // Property: Zero false negatives - if content extraction would find
        // something, trigger detection MUST fire. This is tested via the
        // comprehensive test cases above and will be verified with property
        // tests once Tier 2 is implemented.
    }

    // ========================================================================
    // Tier 2: Content Extraction Tests
    // ========================================================================

    mod tier2_extraction {
        use super::*;

        /// Control for `.agent-config-uq1ui`: hoisting pattern compilation out of
        /// the timed region and dropping the pre-work deadline check must not
        /// disable the deadline. An input that genuinely costs more than the
        /// budget still has to trip it.
        ///
        /// 40k unterminated `<<~` operators measured 284_888us of real
        /// extraction work against the default 50ms budget — a 5.7x margin, so
        /// this asserts the guard fires, not that the machine is slow.
        #[test]
        fn deadline_still_trips_on_genuinely_expensive_input() {
            let pathological = format!("{}\n", "cat <<~EOF ".repeat(40_000));

            let result = extract_content(&pathological, &ExtractionLimits::default());

            let reasons = match &result {
                ExtractionResult::Skipped(r) => r.clone(),
                ExtractionResult::Partial { skipped, .. } => skipped.clone(),
                other => panic!("expected the budget to stop this input, got {other:?}"),
            };
            assert!(
                reasons
                    .iter()
                    .any(|r| matches!(r, SkipReason::Timeout { .. })),
                "extraction that costs ~285ms must still report a Timeout against a \
                 50ms budget; the deadline was disabled, not just de-noised: {reasons:?}"
            );
        }

        #[test]
        fn extraction_limits_default() {
            let limits = ExtractionLimits::default();
            assert_eq!(limits.max_body_bytes, 1024 * 1024);
            assert_eq!(limits.max_body_lines, 10_000);
            assert_eq!(limits.max_heredocs, 10);
            assert_eq!(limits.timeout_ms, 50);
        }

        #[test]
        fn extracts_inline_script_single_quotes() {
            let result = extract_content("python -c 'import os'", &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "import os");
                assert_eq!(contents[0].language, ScriptLanguage::Python);
                assert!(contents[0].quoted);
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_inline_script_double_quotes() {
            let result = extract_content(r#"bash -c "echo hello""#, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "echo hello");
                assert_eq!(contents[0].language, ScriptLanguage::Bash);
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_inline_script_with_intervening_flags() {
            let result = extract_content("python -I -c 'import os'", &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "import os");
                assert_eq!(contents[0].language, ScriptLanguage::Python);
                assert!(contents[0].quoted);
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_inline_script_with_combined_shell_flags() {
            let result = extract_content("bash -lc 'echo hello'", &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "echo hello");
                assert_eq!(contents[0].language, ScriptLanguage::Bash);
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_inline_script_with_combined_node_flags() {
            let result =
                extract_content("node -pe 'process.version'", &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "process.version");
                assert_eq!(contents[0].language, ScriptLanguage::JavaScript);
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_inline_script_with_interleaved_perl_flags() {
            let result = extract_content("perl -pi -e 'print 1'", &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "print 1");
                assert_eq!(contents[0].language, ScriptLanguage::Perl);
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_here_string() {
            let result = extract_content("cat <<< 'hello world'", &ExtractionLimits::default());
            let contents = extracted_contents(result).expect("expected extracted content");
            assert_eq!(contents.len(), 1);
            assert_eq!(contents[0].content, "hello world");
            assert_eq!(contents[0].heredoc_type, Some(HeredocType::HereString));
        }

        #[test]
        fn extracts_heredoc_basic() {
            let cmd = "cat << EOF\nline1\nline2\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "line1\nline2");
                assert_eq!(contents[0].delimiter, Some("EOF".to_string()));
                assert_eq!(contents[0].heredoc_type, Some(HeredocType::Standard));
            } else {
                panic!("Expected Extracted result, got {result:?}");
            }
        }

        #[test]
        fn extracts_heredoc_ignores_trailing_tokens_on_delimiter_line() {
            let cmd = "python3 <<EOF | cat\nimport shutil\nshutil.rmtree('/tmp/test')\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].language, ScriptLanguage::Python);
                assert_eq!(
                    contents[0].content,
                    "import shutil\nshutil.rmtree('/tmp/test')"
                );
            } else {
                panic!("Expected Extracted result, got {result:?}");
            }
        }

        #[test]
        fn extracts_heredoc_with_crlf_line_endings() {
            let cmd = "cat <<EOF\r\nline1\r\nEOF\r\n";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "line1");
                assert_eq!(contents[0].delimiter.as_deref(), Some("EOF"));
            } else {
                panic!("Expected Extracted result, got {result:?}");
            }
        }

        #[test]
        fn extracts_heredoc_tab_stripped() {
            let cmd = "cat <<- EOF\n\tline1\n\tline2\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                // Tab-stripping removes leading tabs
                assert_eq!(contents[0].content, "line1\nline2");
                assert_eq!(contents[0].heredoc_type, Some(HeredocType::TabStripped));
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_heredoc_indent_stripped() {
            // Indentation-stripping heredoc (<<~) should:
            // - accept an indented terminator
            // - strip the minimum common indentation from non-empty lines
            let cmd = "cat <<~ EOF\n    line1\n    line2\n    EOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "line1\nline2");
                assert_eq!(contents[0].heredoc_type, Some(HeredocType::IndentStripped));
            } else {
                panic!("Expected Extracted result, got {result:?}");
            }
        }

        #[test]
        fn extracts_heredoc_quoted_delimiter_sets_quoted_flag() {
            // Quoted delimiter suppresses expansion in real shells; we track this for context.
            let cmd = "cat << 'EOF'\nline1\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "line1");
                assert_eq!(contents[0].delimiter.as_deref(), Some("EOF"));
                assert!(contents[0].quoted, "quoted delimiter must set quoted=true");
            } else {
                panic!("Expected Extracted result, got {result:?}");
            }

            let cmd = "cat << EOF\nline1\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert!(
                    !contents[0].quoted,
                    "unquoted delimiter must set quoted=false"
                );
            } else {
                panic!("Expected Extracted result, got {result:?}");
            }
        }

        #[test]
        fn heredoc_language_detects_interpreter_prefixes() {
            // Regression test: heredoc bodies must not default to Bash when the interpreter is explicit.
            let cases = [
                ("python3 <<EOF\nprint('hello')\nEOF", ScriptLanguage::Python),
                (
                    "node <<EOF\nconsole.log('hello');\nEOF",
                    ScriptLanguage::JavaScript,
                ),
                ("ruby <<EOF\nputs 'hello'\nEOF", ScriptLanguage::Ruby),
                ("perl <<EOF\nprint \"hello\";\nEOF", ScriptLanguage::Perl),
                ("bash <<EOF\necho hello\nEOF", ScriptLanguage::Bash),
            ];

            for (cmd, expected) in cases {
                let result = extract_content(cmd, &ExtractionLimits::default());
                if let ExtractionResult::Extracted(contents) = result {
                    assert_eq!(
                        contents.len(),
                        1,
                        "expected one heredoc extraction for: {cmd}"
                    );
                    assert_eq!(
                        contents[0].language, expected,
                        "expected language {expected:?} for heredoc: {cmd}"
                    );
                } else {
                    panic!("Expected Extracted result for heredoc: {cmd}, got {result:?}");
                }
            }
        }

        #[test]
        fn heredoc_language_detects_shebang_when_command_unknown() {
            let cmd = "cat <<EOF\n#!/usr/bin/env python3\nimport os\nprint('hi')\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].language, ScriptLanguage::Python);
            } else {
                panic!("Expected Extracted result, got {result:?}");
            }
        }

        #[test]
        fn extracts_empty_heredoc() {
            // Empty heredoc is valid - body is empty but terminator is found
            let cmd = "cat << EOF\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].content, "");
                assert_eq!(contents[0].delimiter, Some("EOF".to_string()));
            } else {
                panic!("Expected Extracted result for empty heredoc, got {result:?}");
            }
        }

        #[test]
        fn heredoc_byte_range_is_correct() {
            // Test non-empty heredoc byte_range
            let cmd = "python << END\nprint(1)\nEND";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                assert_eq!(contents[0].language, ScriptLanguage::Python);
                let range = &contents[0].byte_range;
                // byte_range should cover from "<< END" to the final "END"
                let extracted_span = &cmd[range.clone()];
                assert_eq!(extracted_span, "<< END\nprint(1)\nEND");
            } else {
                panic!("Expected Extracted result");
            }

            // Test empty heredoc byte_range
            let cmd = "cat << EOF\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                let range = &contents[0].byte_range;
                let extracted_span = &cmd[range.clone()];
                assert_eq!(extracted_span, "<< EOF\nEOF");
            } else {
                panic!("Expected Extracted result");
            }

            // Test multi-line heredoc byte_range
            let cmd = "cat << EOF\nline1\nline2\nEOF";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 1);
                let range = &contents[0].byte_range;
                let extracted_span = &cmd[range.clone()];
                assert_eq!(extracted_span, "<< EOF\nline1\nline2\nEOF");
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_here_string_with_nested_quotes() {
            // Here-string with double quotes inside single quotes
            let result = extract_content(
                r#"cat <<< 'hello "world" test'"#,
                &ExtractionLimits::default(),
            );
            let contents = extracted_contents(result).expect("expected extracted content");
            assert_eq!(contents.len(), 1);
            assert_eq!(contents[0].content, r#"hello "world" test"#);
            assert!(contents[0].quoted);

            // Here-string with single quotes inside double quotes
            let result = extract_content(
                r#"cat <<< "hello 'world' test""#,
                &ExtractionLimits::default(),
            );
            let contents = extracted_contents(result).expect("expected extracted content");
            assert_eq!(contents.len(), 1);
            assert_eq!(contents[0].content, "hello 'world' test");
            assert!(contents[0].quoted);
        }

        #[test]
        fn from_command_does_not_false_positive() {
            // These should NOT be detected as interpreters
            assert_eq!(
                ScriptLanguage::from_command("shebang"),
                ScriptLanguage::Unknown
            );
            assert_eq!(
                ScriptLanguage::from_command("shell"),
                ScriptLanguage::Unknown
            );
            assert_eq!(
                ScriptLanguage::from_command("pythonic"),
                ScriptLanguage::Unknown
            );
            assert_eq!(
                ScriptLanguage::from_command("nodemon"),
                ScriptLanguage::Unknown
            );
            assert_eq!(
                ScriptLanguage::from_command("perldoc"),
                ScriptLanguage::Unknown
            );
            assert_eq!(
                ScriptLanguage::from_command("bashful"),
                ScriptLanguage::Unknown
            );
        }

        #[test]
        fn from_command_matches_versioned_interpreters() {
            // These SHOULD be detected with version suffixes
            assert_eq!(
                ScriptLanguage::from_command("python3"),
                ScriptLanguage::Python
            );
            assert_eq!(
                ScriptLanguage::from_command("python3.11"),
                ScriptLanguage::Python
            );
            assert_eq!(
                ScriptLanguage::from_command("python3.11.4"),
                ScriptLanguage::Python
            );
            assert_eq!(
                ScriptLanguage::from_command("node18"),
                ScriptLanguage::JavaScript
            );
            assert_eq!(ScriptLanguage::from_command("perl5"), ScriptLanguage::Perl);
        }

        #[test]
        fn no_content_on_safe_command() {
            let result = extract_content("git status", &ExtractionLimits::default());
            assert!(matches!(result, ExtractionResult::NoContent));
        }

        #[test]
        fn script_language_from_command() {
            assert_eq!(
                ScriptLanguage::from_command("python3"),
                ScriptLanguage::Python
            );
            assert_eq!(ScriptLanguage::from_command("ruby"), ScriptLanguage::Ruby);
            assert_eq!(ScriptLanguage::from_command("perl"), ScriptLanguage::Perl);
            assert_eq!(
                ScriptLanguage::from_command("node"),
                ScriptLanguage::JavaScript
            );
            assert_eq!(ScriptLanguage::from_command("bash"), ScriptLanguage::Bash);
            assert_eq!(
                ScriptLanguage::from_command("unknown"),
                ScriptLanguage::Unknown
            );
        }

        // =========================================================================
        // Language detection tests (git_safety_guard-du4)
        // =========================================================================

        #[test]
        fn from_shebang_detects_direct_path() {
            assert_eq!(
                ScriptLanguage::from_shebang("#!/bin/bash\necho hello"),
                Some(ScriptLanguage::Bash)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/python\nimport os"),
                Some(ScriptLanguage::Python)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/ruby\nputs 'hi'"),
                Some(ScriptLanguage::Ruby)
            );
        }

        #[test]
        fn from_shebang_detects_env_path() {
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env python3\nimport sys"),
                Some(ScriptLanguage::Python)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env node\nconsole.log('hi')"),
                Some(ScriptLanguage::JavaScript)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env perl\nprint 'hello'"),
                Some(ScriptLanguage::Perl)
            );
        }

        #[test]
        fn from_shebang_returns_none_for_invalid() {
            // No shebang
            assert_eq!(ScriptLanguage::from_shebang("import os"), None);
            // Empty shebang
            assert_eq!(ScriptLanguage::from_shebang("#!\ncode"), None);
            // Unknown interpreter
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/unknown\ncode"),
                None
            );
        }

        #[test]
        fn from_shebang_ignores_interpreter_flags() {
            // Direct path with flags
            assert_eq!(
                ScriptLanguage::from_shebang("#!/bin/bash -e\nset -x"),
                Some(ScriptLanguage::Bash)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/bin/bash -ex\necho hello"),
                Some(ScriptLanguage::Bash)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/python3 -u\nimport sys"),
                Some(ScriptLanguage::Python)
            );

            // Env-style with flags
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env python3 -u\nimport sys"),
                Some(ScriptLanguage::Python)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env bash -e\necho hi"),
                Some(ScriptLanguage::Bash)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env ruby -w\nputs 'hi'"),
                Some(ScriptLanguage::Ruby)
            );
        }

        #[test]
        fn from_shebang_handles_env_flags() {
            // env -S splits remaining arguments (GNU coreutils 8.30+)
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env -S python3 -u\nimport sys"),
                Some(ScriptLanguage::Python)
            );
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env -S bash -e\necho hi"),
                Some(ScriptLanguage::Bash)
            );

            // env -i ignores environment
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env -i python3\nimport os"),
                Some(ScriptLanguage::Python)
            );

            // Multiple env flags
            assert_eq!(
                ScriptLanguage::from_shebang("#!/usr/bin/env -i -S perl -w\nuse strict;"),
                Some(ScriptLanguage::Perl)
            );
        }

        #[test]
        fn from_content_detects_python() {
            assert_eq!(
                ScriptLanguage::from_content("import os\nos.remove('file')"),
                Some(ScriptLanguage::Python)
            );
            assert_eq!(
                ScriptLanguage::from_content("from pathlib import Path\nPath('x').unlink()"),
                Some(ScriptLanguage::Python)
            );
        }

        #[test]
        fn from_content_detects_javascript() {
            assert_eq!(
                ScriptLanguage::from_content("const fs = require('fs');\nfs.rm('x');"),
                Some(ScriptLanguage::JavaScript)
            );
            assert_eq!(
                ScriptLanguage::from_content("let x = 5;\nconsole.log(x);"),
                Some(ScriptLanguage::JavaScript)
            );
        }

        #[test]
        fn from_content_detects_typescript() {
            assert_eq!(
                ScriptLanguage::from_content("const x: string = 'hello';"),
                Some(ScriptLanguage::TypeScript)
            );
            assert_eq!(
                ScriptLanguage::from_content("interface User { name: string }"),
                Some(ScriptLanguage::TypeScript)
            );
        }

        #[test]
        fn from_content_detects_ruby() {
            // Ruby needs 'end' to reduce false positives
            assert_eq!(
                ScriptLanguage::from_content("def hello\n  puts 'hi'\nend"),
                Some(ScriptLanguage::Ruby)
            );
            assert_eq!(
                ScriptLanguage::from_content("require 'fileutils'\nFileUtils.rm_rf('x')\nend"),
                Some(ScriptLanguage::Ruby)
            );
        }

        #[test]
        fn from_content_detects_perl() {
            assert_eq!(
                ScriptLanguage::from_content("use strict;\nmy $x = 5;"),
                Some(ScriptLanguage::Perl)
            );
            assert_eq!(
                ScriptLanguage::from_content("my @arr = (1,2,3);"),
                Some(ScriptLanguage::Perl)
            );
        }

        #[test]
        fn from_content_detects_bash() {
            assert_eq!(
                ScriptLanguage::from_content("if [ -f file ]; then\n  echo 'exists'\nfi"),
                Some(ScriptLanguage::Bash)
            );
            assert_eq!(
                ScriptLanguage::from_content("x=$((1+2))\necho ${x}"),
                Some(ScriptLanguage::Bash)
            );
        }

        #[test]
        fn from_content_returns_none_for_unknown() {
            assert_eq!(ScriptLanguage::from_content("hello world"), None);
            assert_eq!(ScriptLanguage::from_content(""), None);
        }

        #[test]
        fn detect_uses_command_prefix_first() {
            // Even with Python shebang, command should take precedence
            let (lang, confidence) =
                ScriptLanguage::detect("ruby -e 'code'", "#!/usr/bin/python\nimport os");
            assert_eq!(lang, ScriptLanguage::Ruby);
            assert_eq!(confidence, DetectionConfidence::CommandPrefix);
        }

        #[test]
        fn detect_uses_shebang_second() {
            // No command interpreter, but has shebang
            let (lang, confidence) =
                ScriptLanguage::detect("cat script.sh", "#!/bin/bash\necho hello");
            assert_eq!(lang, ScriptLanguage::Bash);
            assert_eq!(confidence, DetectionConfidence::Shebang);
        }

        #[test]
        fn detect_uses_content_heuristics_third() {
            // No command interpreter, no shebang, but has Python imports
            let (lang, confidence) =
                ScriptLanguage::detect("cat script", "import os\nos.remove('x')");
            assert_eq!(lang, ScriptLanguage::Python);
            assert_eq!(confidence, DetectionConfidence::ContentHeuristics);
        }

        #[test]
        fn detect_returns_unknown_for_unrecognized() {
            let (lang, confidence) = ScriptLanguage::detect("cat file.txt", "hello world");
            assert_eq!(lang, ScriptLanguage::Unknown);
            assert_eq!(confidence, DetectionConfidence::Unknown);
        }

        #[test]
        fn detect_handles_env_prefix() {
            let (lang, confidence) = ScriptLanguage::detect("env python3 -c 'code'", "");
            assert_eq!(lang, ScriptLanguage::Python);
            assert_eq!(confidence, DetectionConfidence::CommandPrefix);
        }

        #[test]
        fn detect_handles_absolute_path() {
            let (lang, confidence) = ScriptLanguage::detect("/usr/bin/python3 -c 'code'", "");
            assert_eq!(lang, ScriptLanguage::Python);
            assert_eq!(confidence, DetectionConfidence::CommandPrefix);
        }

        #[test]
        fn detection_confidence_labels() {
            assert_eq!(DetectionConfidence::CommandPrefix.label(), "command-prefix");
            assert_eq!(DetectionConfidence::Shebang.label(), "shebang");
            assert_eq!(
                DetectionConfidence::ContentHeuristics.label(),
                "content-heuristics"
            );
            assert_eq!(DetectionConfidence::Unknown.label(), "unknown");
        }

        #[test]
        fn detection_confidence_reasons() {
            assert!(
                DetectionConfidence::CommandPrefix
                    .reason()
                    .contains("highest")
            );
            assert!(DetectionConfidence::Shebang.reason().contains("high"));
            assert!(
                DetectionConfidence::ContentHeuristics
                    .reason()
                    .contains("lower")
            );
            assert!(DetectionConfidence::Unknown.reason().contains("could not"));
        }

        #[test]
        fn enforces_max_body_bytes() {
            let large_content = "x".repeat(2_000_000); // 2MB
            let cmd = format!("python -c '{large_content}'");
            let limits = ExtractionLimits {
                max_body_bytes: 1_000_000, // 1MB limit
                ..Default::default()
            };
            let result = extract_content(&cmd, &limits);
            // Should return Skipped with size limit reason
            match result {
                ExtractionResult::Skipped(reasons) => {
                    assert!(
                        reasons
                            .iter()
                            .any(|r| matches!(r, SkipReason::ExceededSizeLimit { .. }))
                    );
                }
                ExtractionResult::NoContent
                | ExtractionResult::Failed(_)
                | ExtractionResult::Partial { .. } => {}
                ExtractionResult::Extracted(contents) => {
                    // If extracted, content should be within limits
                    for c in contents {
                        assert!(c.content.len() <= limits.max_body_bytes);
                    }
                }
            }
        }

        #[test]
        fn extracts_multiple_inline_scripts() {
            let cmd = "python -c 'code1' && ruby -e 'code2'";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 2);
                assert_eq!(contents[0].content, "code1");
                assert_eq!(contents[1].content, "code2");
            } else {
                panic!("Expected Extracted result");
            }
        }

        #[test]
        fn extracts_versioned_interpreter_scripts() {
            // Tier 2 must extract content from versioned interpreters
            let cmd = "python3.11 -c 'import os' && nodejs18 -e 'console.log(1)'";
            let result = extract_content(cmd, &ExtractionLimits::default());
            if let ExtractionResult::Extracted(contents) = result {
                assert_eq!(contents.len(), 2, "should extract both scripts");
                assert_eq!(contents[0].content, "import os");
                assert_eq!(contents[0].language, ScriptLanguage::Python);
                assert_eq!(contents[1].content, "console.log(1)");
                assert_eq!(contents[1].language, ScriptLanguage::JavaScript);
            } else {
                panic!("Expected Extracted result for versioned interpreters, got {result:?}");
            }
        }

        // ====================================================================
        // Robustness Tests (git_safety_guard-rbst)
        // ====================================================================

        #[test]
        fn skips_binary_content_with_null_bytes() {
            // Content with null bytes should be detected as binary
            let cmd = "python -c '\x00binary\x00content'";
            if let Some(reason) = check_binary_content(cmd) {
                assert!(
                    matches!(reason, SkipReason::BinaryContent { null_bytes, .. } if null_bytes > 0)
                );
            } else {
                panic!("Expected binary content detection");
            }
        }

        #[test]
        fn skips_binary_content_high_non_printable() {
            // Content with high ratio of non-printable bytes
            let binary_bytes: Vec<u8> = (0u8..50).chain(200u8..255).collect();
            let binary_str = String::from_utf8_lossy(&binary_bytes);
            if let Some(reason) = check_binary_content(&binary_str) {
                assert!(matches!(reason, SkipReason::BinaryContent { .. }));
            } else {
                panic!("Expected binary content detection for high non-printable ratio");
            }
        }

        #[test]
        fn allows_normal_text_content() {
            let normal_content = "import os\nprint('hello world')\nfor i in range(10): pass";
            assert!(check_binary_content(normal_content).is_none());
        }

        #[test]
        fn tracks_unterminated_heredoc() {
            let cmd = "cat << EOF\nunterminated content without closing delimiter";
            let result = extract_content(cmd, &ExtractionLimits::default());
            match result {
                ExtractionResult::Skipped(reasons) => {
                    assert!(
                        reasons
                            .iter()
                            .any(|r| matches!(r, SkipReason::UnterminatedHeredoc { .. })),
                        "should report UnterminatedHeredoc, not ExceededSizeLimit"
                    );
                }
                _ => panic!("Expected Skipped result for unterminated heredoc"),
            }
        }

        #[test]
        fn heredoc_body_line_limit_reports_exceeded_line_limit() {
            let cmd = "cat << EOF\nline1\nline2\nline3\nEOF";
            let limits = ExtractionLimits {
                max_body_lines: 2,
                ..Default::default()
            };

            let result = extract_content(cmd, &limits);
            match result {
                ExtractionResult::Skipped(reasons) => {
                    assert!(
                        reasons
                            .iter()
                            .any(|r| matches!(r, SkipReason::ExceededLineLimit { .. })),
                        "should report ExceededLineLimit, not UnterminatedHeredoc"
                    );
                }
                _ => panic!("Expected Skipped result for line-limited heredoc, got {result:?}"),
            }
        }

        #[test]
        fn extraction_timeout_is_enforced() {
            let cmd = "cat << EOF\nline1\nEOF";
            let limits = ExtractionLimits {
                timeout_ms: 0,
                ..Default::default()
            };

            let result = extract_content(cmd, &limits);
            match result {
                ExtractionResult::Skipped(reasons) => {
                    assert!(
                        reasons
                            .iter()
                            .any(|r| matches!(r, SkipReason::Timeout { .. })),
                        "should include a Timeout skip reason"
                    );
                }
                _ => panic!("Expected Skipped(timeout) result, got {result:?}"),
            }
        }

        #[test]
        fn enforces_heredoc_limit() {
            // Three heredocs, each terminated on its OWN line.
            //
            // The previous fixture chained them with `&&` on the terminator
            // lines, which yields one extraction plus two UnterminatedHeredoc
            // reasons -- it never reached a cap of 2, so this test had never
            // exercised the limit it is named for (`.agent-config-1227x`).
            let cmd = "cat << A\na\nA\ncat << B\nb\nB\ncat << C\nc\nC";
            let limits = ExtractionLimits {
                max_heredocs: 2, // Only allow 2
                ..Default::default()
            };
            let result = extract_content(cmd, &limits);
            // Was `if let ... { }` with no else and "skip result is also
            // acceptable", which asserted nothing the moment the shape changed.
            let ExtractionResult::Partial {
                extracted, skipped, ..
            } = result
            else {
                panic!("three heredocs against a cap of two must report Partial: {result:?}");
            };
            assert!(extracted.len() <= limits.max_heredocs);
            assert!(
                skipped
                    .iter()
                    .any(|r| matches!(r, SkipReason::ExceededHeredocLimit { .. })),
                "the cap is what stopped it, so it must be named: {skipped:?}"
            );
        }

        #[test]
        fn skip_reason_display() {
            // Test Display implementations
            let reasons = vec![
                SkipReason::ExceededSizeLimit {
                    actual: 2000,
                    limit: 1000,
                },
                SkipReason::ExceededLineLimit {
                    actual: 200,
                    limit: 100,
                },
                SkipReason::ExceededHeredocLimit { limit: 10 },
                SkipReason::BinaryContent {
                    null_bytes: 5,
                    non_printable_ratio: 0.5,
                },
                SkipReason::Timeout {
                    elapsed_ms: 60,
                    budget_ms: 50,
                },
                SkipReason::UnterminatedHeredoc {
                    delimiter: "EOF".to_string(),
                },
                SkipReason::MalformedInput {
                    reason: "test".to_string(),
                },
            ];

            for reason in reasons {
                let display = format!("{reason}");
                assert!(!display.is_empty(), "Display should produce output");
            }
        }

        #[test]
        fn empty_command_returns_no_content() {
            let result = extract_content("", &ExtractionLimits::default());
            assert!(matches!(result, ExtractionResult::NoContent));
        }

        #[test]
        fn whitespace_only_returns_no_content() {
            let result = extract_content("   \t\n  ", &ExtractionLimits::default());
            assert!(matches!(result, ExtractionResult::NoContent));
        }
    }

    // ========================================================================
    // Shell Command Extraction Tests (git_safety_guard-uau)
    // ========================================================================

    mod shell_extraction {
        use super::*;

        // ====================================================================
        // Positive fixtures: commands that MUST be extracted
        // ====================================================================

        #[test]
        fn extracts_simple_command() {
            let commands = extract_shell_commands("ls -la");
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].text, "ls -la");
            assert_eq!(commands[0].line_number, 1);
        }

        #[test]
        fn extracts_rm_rf() {
            // Catastrophic command - must be extracted for evaluator
            let commands = extract_shell_commands("rm -rf /tmp/test");
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].text, "rm -rf /tmp/test");
        }

        #[test]
        fn extracts_git_reset_hard() {
            let commands = extract_shell_commands("git reset --hard");
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].text, "git reset --hard");
        }

        #[test]
        fn extracts_git_clean_fd() {
            let commands = extract_shell_commands("git clean -fd");
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].text, "git clean -fd");
        }

        #[test]
        fn extracts_pipeline_both_sides() {
            // Both sides of a pipe are executed
            let commands = extract_shell_commands("find . -name '*.bak' | xargs rm");
            assert_eq!(commands.len(), 2, "pipeline should extract both commands");
            assert!(commands[0].text.starts_with("find"));
            assert!(commands[1].text.contains("xargs"));
        }

        #[test]
        fn extracts_command_list() {
            // Commands separated by && or ;
            let commands = extract_shell_commands("cd /tmp && rm -rf test");
            assert_eq!(commands.len(), 2, "command list should extract both");
        }

        #[test]
        fn extracts_command_substitution() {
            // Commands inside $(...) are executed
            let commands = extract_shell_commands("echo $(rm -rf /tmp/test)");
            assert!(
                commands.len() >= 2,
                "should extract command inside substitution"
            );
            // Should find the rm command inside the substitution
            assert!(
                commands.iter().any(|c| c.text.contains("rm")),
                "should extract rm from command substitution"
            );
        }

        #[test]
        fn extracts_subshell_commands() {
            // Commands inside (...) subshells are executed
            let commands = extract_shell_commands("(cd /tmp && rm -rf test)");
            assert!(commands.len() >= 2, "should extract commands from subshell");
        }

        #[test]
        fn extracts_multiline_script() {
            let script = r#"#!/bin/bash
set -e
cd /tmp
rm -rf test
echo "done""#;
            let commands = extract_shell_commands(script);
            assert!(
                commands.len() >= 4,
                "should extract all commands from multiline script"
            );
            // Should have rm command
            assert!(
                commands.iter().any(|c| c.text.contains("rm")),
                "should extract rm"
            );
        }

        #[test]
        fn extracts_docker_system_prune() {
            // Docker destructive commands (if pack enabled)
            let commands = extract_shell_commands("docker system prune -af");
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].text, "docker system prune -af");
        }

        #[test]
        fn line_numbers_are_correct() {
            let script = "echo first\nrm -rf /tmp\necho last";
            let commands = extract_shell_commands(script);
            assert!(commands.len() >= 3);

            let rm_cmd = commands.iter().find(|c| c.text.contains("rm")).unwrap();
            assert_eq!(rm_cmd.line_number, 2, "rm should be on line 2");
        }

        // ====================================================================
        // Negative fixtures: content that must NOT be extracted as commands
        // ====================================================================

        #[test]
        fn skips_comments() {
            // Comments mentioning dangerous commands should NOT be extracted
            // tree-sitter-bash parses "# ..." as a comment node, not a command node
            let commands = extract_shell_commands("# rm -rf / would be bad");
            assert!(
                commands.is_empty(),
                "comment-only content should produce zero commands, got: {commands:?}"
            );
        }

        #[test]
        fn echo_string_is_data_not_execution() {
            // The string inside echo is data, not a command
            let commands = extract_shell_commands("echo 'rm -rf /'");
            // Should extract echo, but not the rm inside the string
            assert!(
                commands.len() == 1,
                "should only extract echo, not the string content"
            );
            // The command should be the echo, not rm
            assert!(
                commands[0].text.starts_with("echo"),
                "extracted command should be echo"
            );
        }

        #[test]
        fn printf_string_is_data_not_execution() {
            let commands = extract_shell_commands(r#"printf "rm -rf %s" /tmp"#);
            assert!(
                commands.len() == 1,
                "should only extract printf, not the format string content"
            );
            assert!(commands[0].text.starts_with("printf"));
        }

        #[test]
        fn empty_content_returns_no_commands() {
            let commands = extract_shell_commands("");
            assert!(commands.is_empty());
        }

        #[test]
        fn whitespace_only_returns_no_commands() {
            let commands = extract_shell_commands("   \n\t  ");
            assert!(commands.is_empty());
        }

        #[test]
        fn comment_only_returns_no_commands() {
            // tree-sitter-bash parses "# ..." as a comment node, not a command node
            let commands = extract_shell_commands("# This is just a comment");
            assert!(
                commands.is_empty(),
                "comment-only content should produce zero commands, got: {commands:?}"
            );
        }

        #[test]
        fn heredoc_delimiter_is_not_command() {
            // The EOF itself is not a command, and heredoc body content is DATA not commands
            let script = r"cat << EOF
some content
rm -rf / mentioned in text
EOF";
            let commands = extract_shell_commands(script);

            // Should extract cat command
            assert!(
                commands.iter().any(|c| c.text.starts_with("cat")),
                "should extract cat command"
            );

            // CRITICAL: heredoc body content must NOT be extracted as commands
            // The "rm -rf /" text inside the heredoc is DATA, not an executable command
            let rm_commands: Vec<_> = commands
                .iter()
                .filter(|c| c.text.contains("rm") && !c.text.contains("cat"))
                .collect();
            assert!(
                rm_commands.is_empty(),
                "heredoc body content must NOT be extracted as commands, but found: {rm_commands:?}"
            );
        }

        #[test]
        fn safe_tmp_cleanup_is_extracted() {
            // Policy says /tmp cleanup might be allowed - but we still extract it
            // for the evaluator to decide based on pack rules/allowlists
            let commands = extract_shell_commands("rm -rf /tmp/build_cache");
            assert_eq!(commands.len(), 1);
            // Extraction happens - policy decision is for evaluator
        }

        // ====================================================================
        // Edge cases and robustness
        // ====================================================================

        #[test]
        fn handles_complex_pipeline() {
            let commands = extract_shell_commands("cat file | grep pattern | wc -l");
            assert_eq!(commands.len(), 3, "should extract all pipeline stages");
        }

        #[test]
        fn handles_background_command() {
            let commands = extract_shell_commands("long_process &");
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].text, "long_process");
        }

        #[test]
        fn handles_redirections() {
            let commands = extract_shell_commands("rm -rf /tmp/test > /dev/null 2>&1");
            assert_eq!(commands.len(), 1);
            // The command text includes redirections
            assert!(commands[0].text.contains("rm"));
        }

        #[test]
        fn handles_variable_expansion_in_command() {
            // Commands with variables should still be extracted
            let commands = extract_shell_commands("rm -rf $DIR");
            assert_eq!(commands.len(), 1);
            assert!(commands[0].text.contains("rm"));
        }

        #[test]
        fn handles_if_then_else() {
            let script = r#"if [ -f /tmp/test ]; then
    rm -rf /tmp/test
else
    echo "not found"
fi"#;
            let commands = extract_shell_commands(script);
            // Should extract the commands inside the if/else
            assert!(
                commands.iter().any(|c| c.text.contains("rm")),
                "should extract rm from if body"
            );
            assert!(
                commands.iter().any(|c| c.text.contains("echo")),
                "should extract echo from else body"
            );
        }

        #[test]
        fn handles_for_loop() {
            let script = "for f in *.txt; do rm -f \"$f\"; done";
            let commands = extract_shell_commands(script);
            assert!(
                commands.iter().any(|c| c.text.contains("rm")),
                "should extract rm from for loop body"
            );
        }

        #[test]
        fn byte_ranges_are_correct() {
            let script = "echo hello";
            let commands = extract_shell_commands(script);
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].start, 0);
            assert_eq!(commands[0].end, script.len());

            // Extract the text using the range
            let extracted = &script[commands[0].start..commands[0].end];
            assert_eq!(extracted, "echo hello");
        }
    }

    proptest! {
        /// Tier 1 trigger detection must be a superset of Tier 2 extraction.
        /// If Tier 2 extracts any content, Tier 1 must have triggered.
        #[test]
        fn tier1_is_superset_of_tier2_extraction(cmd in prop_oneof![
            // Random UTF-8
            "\\PC{0,2000}",
            // Heredoc-ish inputs (multi-line)
            "\\PC{0,400}".prop_map(|body| format!("cat <<EOF\n{body}\nEOF")),
            "\\PC{0,400}".prop_map(|body| format!("cat <<'EOF'\n{body}\nEOF")),
            // Inline interpreters
            "\\PC{0,400}".prop_map(|body| format!("python -c \"{}\"", body.replace('\"', ""))),
            "\\PC{0,400}".prop_map(|body| format!("bash -c \"{}\"", body.replace('\"', ""))),
            "\\PC{0,400}".prop_map(|body| format!("node -e \"{}\"", body.replace('\"', ""))),
        ]) {
            let limits = ExtractionLimits {
                max_body_bytes: 10_000,
                max_body_lines: 1_000,
                max_heredocs: 5,
                timeout_ms: 50,
            };

            let extracted = extract_content(&cmd, &limits);
            // Partial counts too: content that WAS extracted is content tier 1
            // must have triggered on, whatever else got skipped alongside it.
            if let Some(contents) = extracted_contents(extracted) {
                if !contents.is_empty() {
                    prop_assert_eq!(
                        check_triggers(&cmd),
                        TriggerResult::Triggered,
                        "Tier 2 extracted but Tier 1 did not trigger for: {:?}",
                        cmd
                    );
                }
            }
        }
    }

    #[test]
    fn detects_language_in_pipeline() {
        // Regression test: now detects python in pipeline via pipe scanning
        let cmd = "cat <<EOF | python";
        let content = "print('hello')"; // ambiguous content
        let (lang, _) = ScriptLanguage::detect(cmd, content);
        assert_eq!(lang, ScriptLanguage::Python);
    }

    #[test]
    fn extract_heredoc_target_command_prefers_command_over_arguments() {
        let cat_cmd = "cat bash <<EOF\nrm -rf /\nEOF";
        let cat_start = cat_cmd.find("<<").expect("cat heredoc");
        assert_eq!(
            extract_heredoc_target_command(cat_cmd, cat_start).as_deref(),
            Some("cat")
        );

        let grep_cmd = "grep pattern . <<EOF\nrm -rf /\nEOF";
        let grep_start = grep_cmd.find("<<").expect("grep heredoc");
        assert_eq!(
            extract_heredoc_target_command(grep_cmd, grep_start).as_deref(),
            Some("grep")
        );
    }

    #[test]
    fn extract_heredoc_target_command_skips_assignments_and_wrappers() {
        let env_cmd = "FOO=1 env -i /bin/cat <<EOF\npayload\nEOF";
        let env_start = env_cmd.find("<<").expect("env heredoc");
        assert_eq!(
            extract_heredoc_target_command(env_cmd, env_start).as_deref(),
            Some("cat")
        );

        let sudo_cmd = "sudo bash <<EOF\necho hi\nEOF";
        let sudo_start = sudo_cmd.find("<<").expect("sudo heredoc");
        assert_eq!(
            extract_heredoc_target_command(sudo_cmd, sudo_start).as_deref(),
            Some("bash")
        );
    }

    /// #136 data-sink half, AS SHIPPED — and the deliberate act the previous
    /// version of this test asked for. Upstream `76b2a57` masks the body of
    /// `git commit -F -` / `--file=-` / `git hash-object --stdin`, on the
    /// grounds that git reads stdin as a commit message or object content and
    /// never executes it. Spec 333's `u06z-build-recipe.md` rejected both
    /// `|| is_git_stdin_data_sink(…)` call sites, and said why: hand-porting
    /// hunks that would not cherry-pick "would be writing new code", and the
    /// omitted feature "**widens** allow, so excluding it makes B strictly
    /// narrower than v0.5.7". That was a scoping decision for a measurement
    /// candidate, not a verdict that the shape is code.
    ///
    /// The spec then met the shape itself. Its own receipt calls
    /// `git commit -F - <<'MSG'` with `rm -rf` in the message "the purest
    /// specimen of the whole spec: it blocked this receipt's own commit", and
    /// names `is_git_stdin_data_sink` as what upstream wrote to fix it. Two
    /// beads filed it again from real use
    /// (`.agent-config-dcg-git-commit-f-stdin-heredoc-fp-2kp4c`,
    /// `.agent-config-dcg-captured-commit-message-fp-8dczm`).
    ///
    /// So the MESSAGE sinks now mask, and this test pins the new contract from
    /// both sides. It stays narrower than upstream: `receiver_reads_stdin_as_a_message`
    /// asks for a message subcommand AND a stdin spelling, so
    /// `git hash-object --stdin` and a bare `git commit` are still unknown
    /// receivers whose bodies the matcher reads.
    /// Formerly `mask_git_stdin_data_sink_136`, then
    /// `git_stdin_data_sink_136_is_deliberately_not_masked`.
    #[test]
    fn git_stdin_message_sinks_mask_and_the_rest_of_git_does_not() {
        let reset_hard = format!("{}{}", "reset --", "hard");

        // Every delimiter here is QUOTED on purpose. With `<<EOF` the spec 333 /
        // `.agent-config-u06z` gate declines to mask for the delimiter's sake,
        // and each row below would hold without saying anything about `git`.
        //
        // A message read on stdin is stored, never run, so it masks.
        for (cmd, shape) in [
            (
                format!("git commit -F - <<'EOF'\ndocs: {reset_hard} notes\nEOF"),
                "-F - (message from stdin)",
            ),
            (
                format!("git commit --file=- <<'EOF'\ndocs: {reset_hard} notes\nEOF"),
                "--file=- (glued form)",
            ),
        ] {
            let m = mask_non_executing_heredocs(&cmd);
            assert!(
                !m.contains(&reset_hard),
                "a git message read on stdin is data, so the body must be masked \
                 [{shape}]: {m:?}"
            );
        }

        // The rest of `git` is still an unknown receiver. These two are what
        // keeps this build narrower than upstream's `is_git_stdin_data_sink`,
        // which masks object content too.
        for (cmd, shape) in [
            (
                format!("git hash-object --stdin <<'EOF'\ngit {reset_hard} .\nEOF"),
                "--stdin (object content, not a message)",
            ),
            (
                format!("git commit <<'EOF'\n{reset_hard}\nEOF"),
                "bare git commit, no stdin sentinel",
            ),
        ] {
            let m = mask_non_executing_heredocs(&cmd);
            assert!(
                m.contains(&reset_hard),
                "only the message spellings are a sink, so this body must stay \
                 visible to the matcher [{shape}]: {m:?}"
            );
        }

        // The control that makes "visible" mean something. Without it every row
        // above would pass if masking were broken outright, which is exactly the
        // failure that hid behind this test for eight commits.
        let sink = format!("cat <<'EOF'\n{reset_hard}\nEOF");
        let ms = mask_non_executing_heredocs(&sink);
        assert!(
            !ms.contains(&reset_hard),
            "a real data sink must still mask, or the git rows above prove nothing: {ms:?}"
        );

        // Soundness: a destructive command AFTER the terminator stays scannable.
        // On a receiver that actually masks — on `git` this row would be true by
        // accident.
        let rmrf = format!("{}{}{}", "rm", " -", "rf");
        let after = format!("cat <<'EOF'\nmsg\nEOF\n{rmrf} /etc");
        let ma = mask_non_executing_heredocs(&after);
        assert!(
            ma.contains(&rmrf),
            "command after the heredoc terminator must remain scannable: {ma:?}"
        );

        // The data-sink line itself is preserved, never masked away.
        assert!(
            ma.contains("cat <<'EOF'"),
            "the receiver's own line must be preserved: {ma:?}"
        );
    }

    /// Program-file sinks (`.agent-config-li351`): masked for every pack by
    /// default, visible only in the view opted-in packs read. A `.sh` sink is
    /// visible in both; a prose sink in neither.
    #[test]
    fn program_file_sink_bodies_are_visible_only_to_the_opt_in_view() {
        let launch = format!("{}{}", "Google Chrome --", "headless");
        let write = |sink: &str| format!("cat > {sink} <<'EOF'\nspawnSync(\"{launch}\")\nEOF");
        for sink in [
            "/tmp/probe.mjs",
            "/tmp/probe.js",
            "/tmp/probe.ts",
            "/tmp/probe.py",
        ] {
            let cmd = write(sink);
            assert!(
                !mask_non_executing_heredocs(&cmd).contains(&launch),
                "a {sink} body is masked for packs that did not opt in"
            );
            assert!(
                mask_non_executing_heredocs_keeping_program_files(&cmd).contains(&launch),
                "a {sink} body is visible to packs that opted in"
            );
        }
        let script = write("/tmp/probe.sh");
        assert!(mask_non_executing_heredocs(&script).contains(&launch));
        assert!(mask_non_executing_heredocs_keeping_program_files(&script).contains(&launch));
        let doc = write("/tmp/notes.md");
        assert!(!mask_non_executing_heredocs(&doc).contains(&launch));
        assert!(!mask_non_executing_heredocs_keeping_program_files(&doc).contains(&launch));
    }

    /// Cross-line soundness for the existing #109 data-sink path: a `cat`/`tee`
    /// data sink on a PRIOR line must not mask a later executing `bash` heredoc
    /// body. Heredoc target resolution is bounded to the heredoc's own physical
    /// line, so the target here is `bash` (executing), not `cat` (data sink).
    ///
    /// The first two delimiters are QUOTED so masking is genuinely on the table
    /// and the only thing deciding it is target resolution. Unquoted, the spec
    /// 333 / `.agent-config-u06z` gate declines to mask either way: the
    /// cross-line assertion would then hold even with target resolution broken,
    /// and the control was simply false — which is how this test failed on main
    /// (`.agent-config-3kpp5`). The last two rows pin the unquoted half of that
    /// gate on this same path, so flipping a delimiter back cannot look harmless.
    #[test]
    fn data_sink_mask_does_not_leak_across_lines() {
        let rmrf = format!("{}{}{}", "rm", " -", "rf");

        let c = format!("cat notes.txt\nbash <<'EOF'\n{rmrf} /important\nEOF");
        let m = mask_non_executing_heredocs(&c);
        assert!(
            m.contains(&rmrf),
            "cat on a prior line must NOT mask a later bash heredoc body: {m:?}"
        );

        // Control: cat with its OWN heredoc on the same line is still masked.
        let c2 = format!("cat <<'EOF'\n{rmrf} /important\nEOF");
        let m2 = mask_non_executing_heredocs(&c2);
        assert!(
            !m2.contains(&rmrf),
            "cat's own same-line heredoc body should still be masked: {m2:?}"
        );

        // Same shape, here-string form on the later interpreter: still no leak.
        let c3 = format!("cat notes.txt\nbash <<<'{rmrf} /important'");
        let m3 = mask_non_executing_heredocs(&c3);
        assert!(
            m3.contains(&rmrf),
            "cat on a prior line must NOT mask a later bash here-string: {m3:?}"
        );

        // The u06z half on this same path: with an UNQUOTED delimiter the data
        // sink's own body is expanded by the outer shell before cat ever reads
        // it, so the gate leaves it visible on purpose. Without this row,
        // flipping c2's delimiter back to `<<EOF` would look like a harmless
        // edit. If you are changing this, change u06z-replay-summary.md and
        // re-measure the safe-class corpus first.
        let c4 = format!("cat <<EOF\n{rmrf} /important\nEOF");
        let m4 = mask_non_executing_heredocs(&c4);
        assert!(
            m4.contains(&rmrf),
            "an unquoted delimiter expands before cat reads it, so the body stays \
             visible on purpose: {m4:?}"
        );
    }

    /// `.agent-config-zbzox` — the arm for removing `awk` from
    /// `NON_EXECUTING_HEREDOC_COMMANDS`. All three spellings below were VERIFIED
    /// to really execute on macOS awk 20200816 with a positive control, not
    /// asserted: each created its marker file. While `awk` was a member, all
    /// three masked their body out of every pack in every layer.
    ///
    /// The third case is the one that decides the SHAPE of the fix. Its awk
    /// program sits in ARGV, so no flag test can separate it from the benign
    /// `awk '{print $1}'` — which is why `awk` had to be removed outright rather
    /// than narrowed. If someone later "restores" `awk` behind a `-f -` check,
    /// that case goes red and says why.
    #[test]
    fn awk_executes_its_stdin_so_its_heredoc_body_is_not_masked_zbzox() {
        let rmrf = format!("{}{}{}", "rm", " -", "rf");

        // 1. Direct receiver: the body IS the awk program.
        let c1 = format!("awk -f - <<'EOF'\nBEGIN{{system(\"{rmrf} /important\")}}\nEOF");
        let m1 = mask_non_executing_heredocs(&c1);
        assert!(
            m1.contains(&rmrf),
            "`awk -f -` executes its stdin; body must stay visible: {m1:?}"
        );

        // 2. Downstream stage: cat is the receiver, awk executes what it is piped.
        let c2 = format!("cat <<'EOF' | awk -f -\nBEGIN{{system(\"{rmrf} /important\")}}\nEOF");
        let m2 = mask_non_executing_heredocs(&c2);
        assert!(
            m2.contains(&rmrf),
            "`| awk -f -` executes the piped body; it must stay visible: {m2:?}"
        );

        // 3. Program in ARGV, body is DATA the program executes line by line.
        //    No flag distinguishes this from a benign one-liner.
        let c3 = format!("cat <<'EOF' | awk '{{system($0)}}'\n{rmrf} /important\nEOF");
        let m3 = mask_non_executing_heredocs(&c3);
        assert!(
            m3.contains(&rmrf),
            "`awk '{{system($0)}}'` executes each body line; it must stay visible: {m3:?}"
        );

        // Control — the instrument can still mask. Without this, the three
        // assertions above would also pass if masking were broken entirely.
        let ctrl = format!("cat <<'EOF'\n{rmrf} /important\nEOF");
        let mc = mask_non_executing_heredocs(&ctrl);
        assert!(
            !mc.contains(&rmrf),
            "control: a plain cat heredoc body must still be masked: {mc:?}"
        );
    }

    /// `.agent-config-bvt4k` — the arm for removing `split` and `csplit`.
    ///
    /// The `zbzox` audit cleared them with "they take their COMMAND from ARGV,
    /// never from stdin", which is not the admission test the list states. GNU
    /// `split --filter=CMD` pipes each output chunk to CMD's STDIN, so the body
    /// is executed — `awk`'s third spelling exactly, with the program in ARGV
    /// and the BODY as the data it executes.
    ///
    /// No GNU `split` is installed on this fleet (BSD answers `illegal option`,
    /// exit 64, on both this laptop and the Mac mini), so unlike the `awk` arm
    /// these spellings were NOT verified executing against a real binary here.
    /// What is verified is the property that matters to dcg and is measurable
    /// without one: while `split` was a member, both spellings masked their
    /// body out of every pack in every layer. That is the hole; this closes it.
    #[test]
    fn split_filter_executes_its_stdin_so_its_heredoc_body_is_not_masked_bvt4k() {
        let rmrf = format!("{}{}{}", "rm", " -", "rf");

        // 1. Downstream stage: cat is the receiver, split hands each chunk to sh.
        let c1 = format!("cat <<'EOF' | split --filter=sh -\n{rmrf} /important\nEOF");
        let m1 = mask_non_executing_heredocs(&c1);
        assert!(
            m1.contains(&rmrf),
            "`| split --filter=sh` executes the piped body; it must stay \
             visible: {m1:?}"
        );

        // 2. Direct receiver: split reads the heredoc itself.
        let c2 = format!("split --filter=sh - <<'EOF'\n{rmrf} /important\nEOF");
        let m2 = mask_non_executing_heredocs(&c2);
        assert!(
            m2.contains(&rmrf),
            "`split --filter=sh` as the receiver executes its stdin; body must \
             stay visible: {m2:?}"
        );

        // 3. `csplit` came out with it — same family, same flag, and it was
        //    admitted on family resemblance in the first place.
        let c3 = format!("cat <<'EOF' | csplit --filter=sh - 1\n{rmrf} /important\nEOF");
        let m3 = mask_non_executing_heredocs(&c3);
        assert!(
            m3.contains(&rmrf),
            "`csplit` is out of the list too; body must stay visible: {m3:?}"
        );

        // Control — the instrument can still mask, so a green above is not
        // green-over-nothing. This was `sort` until `.agent-config-slwtp`,
        // chosen precisely so that removing `sort` without updating this arm
        // would say so. It did. `tr` replaces it: a pure transform with no
        // program to hand it, so it is a member on the admission test itself
        // rather than on a judgement that a later measurement can reverse.
        let ctrl = format!("cat <<'EOF' | tr a-z A-Z\n{rmrf} /important\nEOF");
        let mc = mask_non_executing_heredocs(&ctrl);
        assert!(
            !mc.contains(&rmrf),
            "control: `| tr` is still a data sink, so its body must still be \
             masked: {mc:?}"
        );
    }

    /// `.agent-config-slwtp` — the arm for removing `sort`.
    ///
    /// `.agent-config-bvt4k` kept `sort` on a judgement with two halves: that
    /// `--compress-program` needed a GNU build AND an input far larger than a
    /// heredoc, and that `cat <<'EOF' | sort` is common enough that the census
    /// 0 was a thinner promise for it than for `split`. Both halves measured
    /// false; the doc comment on `NON_EXECUTING_HEREDOC_COMMANDS` carries the
    /// numbers.
    ///
    /// Unlike the `split` and `ack`/`yq` arms, this one IS verified executing
    /// against a real binary on this fleet, and that is the reversal's core:
    /// BSD `split` refuses its flag, but the stock BSD sort (`2.3-Apple
    /// (199)`) documents `--compress-program`, accepts it, and spawns it — ten
    /// times on 920 KB under `-S 1024`. End to end,
    /// `cat <<'EOF' | sort -S 1024 --compress-program=/bin/sh -` executed a
    /// 1.8 MB heredoc body as shell commands. A 12 KB body did not spill, so
    /// the size floor is real but clearable. Probe and output:
    /// `specs/333-dcg-heredoc-body-false-positives/probes/` in agent-config.
    #[test]
    fn sort_compress_program_executes_its_stdin_so_its_heredoc_body_is_not_masked_slwtp() {
        let rmrf = format!("{}{}{}", "rm", " -", "rf");

        // 1. Downstream stage: cat is the receiver, sort hands spilled temp
        //    data to sh's stdin. This is `awk`'s third spelling — program in
        //    ARGV, body as the data it executes.
        let c1 = format!("cat <<'EOF' | sort --compress-program=sh -\n{rmrf} /important\nEOF");
        let m1 = mask_non_executing_heredocs(&c1);
        assert!(
            m1.contains(&rmrf),
            "`| sort --compress-program=sh` executes the piped body; it must \
             stay visible: {m1:?}"
        );

        // 2. The measured spelling, with the buffer size that makes the spill
        //    reachable. `-S` is in ARGV too, so the threshold is the writer's
        //    to choose — that is why "needs a huge input" was never a barrier.
        let c2 = format!(
            "cat <<'EOF' | sort -S 1024 --compress-program=/bin/sh -\n{rmrf} /important\nEOF"
        );
        let m2 = mask_non_executing_heredocs(&c2);
        assert!(
            m2.contains(&rmrf),
            "the measured spelling must stay visible: {m2:?}"
        );

        // 3. Direct receiver: sort reads the heredoc itself.
        let c3 = format!("sort --compress-program=sh <<'EOF'\n{rmrf} /important\nEOF");
        let m3 = mask_non_executing_heredocs(&c3);
        assert!(
            m3.contains(&rmrf),
            "`sort --compress-program` as the receiver executes its stdin; \
             body must stay visible: {m3:?}"
        );

        // 4. THE PRICE, asserted rather than left to be discovered. Removal is
        //    unconditional, so a plain `| sort` no longer masks either. The
        //    census puts that at 0 rows across 19,914 (0 receiver, 0
        //    downstream), which is why this was an agent's call and not Dale's
        //    — but if that ever starts costing real false positives, this line
        //    is where the cost is written down.
        let c4 = format!("cat <<'EOF' | sort\n{rmrf} /important\nEOF");
        let m4 = mask_non_executing_heredocs(&c4);
        assert!(
            m4.contains(&rmrf),
            "`sort` is out of the list unconditionally, so even a plain \
             `| sort` body stays visible: {m4:?}"
        );

        // Control — the instrument can still mask, so the greens above are not
        // green-over-nothing.
        let ctrl = format!("cat <<'EOF' | cut -c1-5\n{rmrf} /important\nEOF");
        let mc = mask_non_executing_heredocs(&ctrl);
        assert!(
            !mc.contains(&rmrf),
            "control: `| cut` is still a data sink, so its body must still be \
             masked: {mc:?}"
        );
    }

    /// `.agent-config-1xm1n` — the arm for removing `ack` and `yq`.
    ///
    /// Both were program-takers admitted on family resemblance and never
    /// measured, because neither binary is installed on either machine dcg
    /// guards, so there was nothing to probe. Unlike the `awk` arm, then, these
    /// spellings are NOT verified executing against a real binary here, and
    /// unlike even the `split` arm there was no installed build to re-measure.
    /// What is verified is the property that matters to dcg and needs no
    /// binary: while they were members, both spellings masked their body out of
    /// every pack in every layer. That is the hole; this closes it.
    ///
    /// Priced first, and the price is why this is an agent's call rather than
    /// Dale's: `zbzox-census.py` counts each at 0 receiver / 0 downstream over
    /// 19,914 rows, so the removal is a pure fail-open closure.
    #[test]
    fn ack_and_yq_are_unmeasured_program_takers_so_their_bodies_are_not_masked_1xm1n() {
        let rmrf = format!("{}{}{}", "rm", " -", "rf");

        // 1. `yq` downstream: it reads an expression from stdin with
        //    `--from-file=-`, so the body is a candidate program.
        let c1 = format!("cat <<'EOF' | yq --from-file=-\n{rmrf} /important\nEOF");
        let m1 = mask_non_executing_heredocs(&c1);
        assert!(
            m1.contains(&rmrf),
            "`| yq --from-file=-` takes a program on stdin and was never \
             measured; body must stay visible: {m1:?}"
        );

        // 2. `yq` as the direct receiver — the same route, no pipe.
        let c2 = format!("yq --from-file=- <<'EOF'\n{rmrf} /important\nEOF");
        let m2 = mask_non_executing_heredocs(&c2);
        assert!(
            m2.contains(&rmrf),
            "`yq --from-file=-` as the receiver reads its stdin as an \
             expression; body must stay visible: {m2:?}"
        );

        // 3. `ack` came out with it — Perl, admitted on family resemblance,
        //    and never executed once on this fleet.
        let c3 = format!("cat <<'EOF' | ack --match .\n{rmrf} /important\nEOF");
        let m3 = mask_non_executing_heredocs(&c3);
        assert!(
            m3.contains(&rmrf),
            "`ack` is out of the list too; body must stay visible: {m3:?}"
        );

        // Control — the instrument can still mask, so a green above is not
        // green-over-nothing. `jq` is the sharpest control available: it is the
        // ADJACENT program-taker that stayed, and it stayed because it was
        // measured (1.8.1 has no `system` builtin at all). If someone removes
        // it without updating this arm, this line says so.
        let ctrl = format!("cat <<'EOF' | jq -f -\n{rmrf} /important\nEOF");
        let mc = mask_non_executing_heredocs(&ctrl);
        assert!(
            !mc.contains(&rmrf),
            "control: `| jq -f -` was measured inert and is still a member, so \
             its body must still be masked: {mc:?}"
        );
    }
}

//! Shared command evaluator for hook mode and CLI.
//!
//! This module provides a unified evaluation entry point that can be used by both
//! the hook mode (stdin JSON) and CLI (`dcg test`) to ensure consistent behavior.
//!
//! # Architecture
//!
//! The evaluator performs the following steps in order:
//!
//! 1. **Config allow overrides** - Check if command matches an explicit allow pattern
//! 2. **Config block overrides** - Check if command matches an explicit block pattern
//! 3. **Heredoc/inline scripts** - Extract + AST-scan embedded code (fail-open)
//! 4. **Quick rejection** - Skip pack evaluation if no relevant keywords present
//! 5. **Context sanitization** - Mask known-safe string arguments (reduce false positives)
//! 6. **Command normalization** - Strip absolute paths from git/rm binaries
//! 7. **Pack registry** - Check enabled packs (safe patterns first, then destructive)
//!
//! # Example
//!
//! ```ignore
//! use destructive_command_guard::config::Config;
//! use destructive_command_guard::evaluator::{evaluate_command, EvaluationDecision};
//!
//! let config = Config::load();
//! let compiled_overrides = config.overrides.compile();
//! let enabled_keywords = vec!["git", "rm", "docker"];
//! let allowlists = destructive_command_guard::load_default_allowlists();
//! let result = evaluate_command(
//!     "git reset --hard",
//!     &config,
//!     &enabled_keywords,
//!     &compiled_overrides,
//!     &allowlists,
//! );
//!
//! match result.decision {
//!     EvaluationDecision::Allow => println!("Command allowed"),
//!     EvaluationDecision::Deny => {
//!         if let Some(info) = &result.pattern_info {
//!             println!("Blocked by {}: {}", info.pack_id.as_deref().unwrap_or("legacy"), info.reason);
//!         }
//!     }
//! }
//! ```

use crate::allowlist::{AllowlistLayer, LayeredAllowlist};
use crate::ast_matcher::DEFAULT_MATCHER;
use crate::config::{Config, PolicyConfig};
use crate::context::{nested_execution_starts, sanitize_for_pattern_matching};
use crate::heredoc::{
    ExtractionResult, SkipReason, TriggerResult, check_triggers, extract_content,
};
use crate::normalize::{PATH_NORMALIZER, QUOTED_PATH_NORMALIZER, strip_wrapper_prefixes};
use crate::packs::{
    PatternSuggestion, REGISTRY, pack_aware_quick_reject, pack_aware_quick_reject_with_normalized,
};
use crate::pending_exceptions::AllowOnceStore;
use crate::perf::Deadline;
use chrono::Utc;
use regex::RegexSet;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Convert `ast_matcher::Severity` to `packs::Severity`.
///
/// Both enums have identical variants; this bridges the two type systems.
const fn ast_severity_to_pack_severity(s: crate::ast_matcher::Severity) -> crate::packs::Severity {
    match s {
        crate::ast_matcher::Severity::Critical => crate::packs::Severity::Critical,
        crate::ast_matcher::Severity::High => crate::packs::Severity::High,
        crate::ast_matcher::Severity::Medium => crate::packs::Severity::Medium,
        crate::ast_matcher::Severity::Low => crate::packs::Severity::Low,
    }
}

/// Maximum length for match text preview (in characters, not bytes).
const MAX_PREVIEW_CHARS: usize = 80;

/// Extract a UTF-8 safe preview of the matched text from a command.
///
/// The preview is truncated to `MAX_PREVIEW_CHARS` characters if too long,
/// with "..." appended to indicate truncation.
///
/// If the byte offsets fall in the middle of a multi-byte UTF-8 character,
/// we snap to the nearest valid character boundary to avoid panics.
fn extract_match_preview(command: &str, span: &MatchSpan) -> String {
    // Ensure byte offsets are within bounds
    let start = span.start.min(command.len());
    let end = span.end.min(command.len());

    if start >= end {
        return String::new();
    }

    // Snap to valid UTF-8 character boundaries to avoid panics.
    // If start is not at a boundary, move forward to the next boundary.
    // If end is not at a boundary, move backward to the previous boundary.
    let safe_start = if command.is_char_boundary(start) {
        start
    } else {
        // Find the next character boundary
        (start + 1..=command.len())
            .find(|&i| command.is_char_boundary(i))
            .unwrap_or(command.len())
    };

    let safe_end = if command.is_char_boundary(end) {
        end
    } else {
        // Find the previous character boundary
        (0..end)
            .rfind(|&i| command.is_char_boundary(i))
            .unwrap_or(0)
    };

    if safe_start >= safe_end {
        return String::new();
    }

    // Now safe to slice (boundaries are guaranteed valid)
    let matched = &command[safe_start..safe_end];

    // Truncate to MAX_PREVIEW_CHARS characters (UTF-8 safe)
    truncate_preview(matched, MAX_PREVIEW_CHARS)
}

/// Truncate a string to at most `max_chars` characters, UTF-8 safe.
///
/// If truncation occurs, appends "..." to indicate more content exists.
fn truncate_preview(text: &str, max_chars: usize) -> String {
    let char_count = text.chars().count();
    if char_count <= max_chars {
        text.to_string()
    } else {
        // Leave room for "..."
        let truncate_at = max_chars.saturating_sub(3);
        let truncated: String = text.chars().take(truncate_at).collect();
        format!("{truncated}...")
    }
}

// ============================================================================
// UTF-8 Safe Windowing for Long Commands
// ============================================================================

/// Default maximum width for command display (characters, not bytes).
pub const DEFAULT_WINDOW_WIDTH: usize = 120;

/// Result of windowing a command for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowedCommand {
    /// The windowed command string (with "..." if truncated).
    pub display: String,
    /// The span adjusted for the windowed string (for caret alignment).
    /// None if the original span couldn't be mapped to the window.
    pub adjusted_span: Option<WindowedSpan>,
}

/// Span within the windowed command for caret alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowedSpan {
    /// Start character offset in the windowed display string.
    pub start: usize,
    /// End character offset in the windowed display string.
    pub end: usize,
}

/// Snap a byte offset to the nearest valid UTF-8 character boundary.
///
/// If `prefer_forward` is true, snaps forward; otherwise snaps backward.
fn snap_to_char_boundary(s: &str, offset: usize, prefer_forward: bool) -> usize {
    if offset >= s.len() {
        return s.len();
    }
    if s.is_char_boundary(offset) {
        return offset;
    }
    if prefer_forward {
        (offset + 1..=s.len())
            .find(|&i| s.is_char_boundary(i))
            .unwrap_or(s.len())
    } else {
        (0..offset).rfind(|&i| s.is_char_boundary(i)).unwrap_or(0)
    }
}

/// Create a windowed view of a command centered around a match span.
///
/// This function:
/// - Returns the full command if it fits within `max_width` characters
/// - Otherwise, centers the window around the match span
/// - Adds "..." prefix when left-truncating
/// - Adds "..." suffix when right-truncating
/// - Ensures all slicing respects UTF-8 character boundaries
///
/// # Arguments
///
/// * `command` - The full command string
/// * `span` - The match span (byte offsets) to center around
/// * `max_width` - Maximum display width in characters (not bytes)
///
/// # Returns
///
/// A `WindowedCommand` with the display string and adjusted span for caret alignment.
///
/// # Example
///
/// ```
/// use destructive_command_guard::evaluator::{window_command, MatchSpan};
///
/// let cmd = "very long prefix ... git reset --hard ... more suffix text";
/// let span = MatchSpan { start: 24, end: 40 }; // "git reset --hard"
/// let result = window_command(cmd, &span, 40);
///
/// // Result shows match in context with ellipsis
/// assert!(result.display.contains("git reset --hard"));
/// assert!(result.adjusted_span.is_some());
/// ```
#[must_use]
pub fn window_command(command: &str, span: &MatchSpan, max_width: usize) -> WindowedCommand {
    let char_count = command.chars().count();

    // If command fits, return as-is with byte-to-char span conversion
    if char_count <= max_width {
        let adjusted_span = byte_span_to_char_span(command, span);
        return WindowedCommand {
            display: command.to_string(),
            adjusted_span,
        };
    }

    // Snap span to character boundaries
    let safe_start = snap_to_char_boundary(command, span.start, true);
    let safe_end = snap_to_char_boundary(command, span.end, false);

    if safe_start >= safe_end || safe_start >= command.len() {
        // Invalid span - return truncated command without span
        let truncated: String = command.chars().take(max_width.saturating_sub(3)).collect();
        return WindowedCommand {
            display: format!("{truncated}..."),
            adjusted_span: None,
        };
    }

    // Convert byte offsets to character positions for windowing logic
    let match_char_start = command[..safe_start].chars().count();
    let match_char_end = command[..safe_end].chars().count();
    let match_char_len = match_char_end.saturating_sub(match_char_start);

    // Calculate window bounds in character positions
    // Reserve space for "..." on each side (3 chars each)
    let ellipsis_len = 3;
    let available_width = max_width.saturating_sub(ellipsis_len * 2);

    // If match itself is larger than window, show what we can
    if match_char_len >= available_width {
        let visible_match: String = command[safe_start..safe_end]
            .chars()
            .take(available_width)
            .collect();
        return WindowedCommand {
            display: format!("...{visible_match}..."),
            adjusted_span: Some(WindowedSpan {
                start: ellipsis_len,
                end: ellipsis_len + visible_match.chars().count(),
            }),
        };
    }

    // Calculate context to show around the match
    let context_budget = available_width.saturating_sub(match_char_len);
    let left_context = context_budget / 2;
    let right_context = context_budget - left_context;

    // Determine window start/end in character positions
    let window_char_start = match_char_start.saturating_sub(left_context);
    let window_char_end = (match_char_end + right_context).min(char_count);

    // Check if we need ellipsis on each side
    let needs_left_ellipsis = window_char_start > 0;
    let needs_right_ellipsis = window_char_end < char_count;

    // Build the windowed string
    let mut result = String::new();
    let adjusted_start = if needs_left_ellipsis {
        result.push_str("...");
        ellipsis_len
    } else {
        0
    };

    // Extract the windowed portion
    let windowed: String = command
        .chars()
        .skip(window_char_start)
        .take(window_char_end - window_char_start)
        .collect();

    // Calculate adjusted span within the windowed result
    let span_start_in_window = match_char_start - window_char_start + adjusted_start;
    let span_end_in_window = span_start_in_window + match_char_len;

    result.push_str(&windowed);

    if needs_right_ellipsis {
        result.push_str("...");
    }

    WindowedCommand {
        display: result,
        adjusted_span: Some(WindowedSpan {
            start: span_start_in_window,
            end: span_end_in_window,
        }),
    }
}

/// Convert a byte span to a character span for caret alignment.
fn byte_span_to_char_span(command: &str, span: &MatchSpan) -> Option<WindowedSpan> {
    let safe_start = snap_to_char_boundary(command, span.start, true);
    let safe_end = snap_to_char_boundary(command, span.end, false);

    if safe_start >= safe_end || safe_start >= command.len() {
        return None;
    }

    let char_start = command[..safe_start].chars().count();
    let char_end = command[..safe_end].chars().count();

    Some(WindowedSpan {
        start: char_start,
        end: char_end,
    })
}

fn compute_normalized_offset(command_for_match: &str, normalized: &str) -> Option<usize> {
    if normalized == command_for_match {
        return Some(0);
    }

    if let Some(pos) = command_for_match.find(normalized) {
        return Some(pos);
    }

    let stripped = strip_wrapper_prefixes(command_for_match);
    let stripped_cmd = stripped.normalized.as_ref();
    let base_offset = command_for_match.find(stripped_cmd)?;

    if stripped_cmd == normalized {
        return Some(base_offset);
    }

    if let Some(pos) = stripped_cmd.find(normalized) {
        return Some(base_offset + pos);
    }

    if let Ok(Some(caps)) = QUOTED_PATH_NORMALIZER.captures(stripped_cmd) {
        if let Some(m) = caps.get(1) {
            return Some(base_offset + m.start());
        }
    }

    if let Ok(Some(caps)) = PATH_NORMALIZER.captures(stripped_cmd) {
        if let Some(m) = caps.get(1) {
            return Some(base_offset + m.start());
        }
    }

    None
}

/// Stop each safe span at the first nested executed region that opens inside it.
///
/// A safe pattern exempts the command it covers. A command substitution is part
/// of that command's *text* but is a different command, so the exemption must
/// not reach it: `gh api /a $(gh repo delete o/r) -X GET` is a safe GET that
/// runs a repo deletion, and the safe span ran from `api` to the trailing `GET`
/// (`.agent-config-bn3e1`).
///
/// Clipping only ever moves a span's end DOWN and never moves its start, so it
/// can add denials and cannot remove one. That matters here: an edit that
/// relocates which match a pattern reports first can LOSE a denial
/// (`.agent-config-kf3dq` look 3, 63 of them). Shortening cannot.
///
/// An opener exactly at the span start is left alone: the safe pattern matched
/// inside the substitution, so that span is the nested command's own exemption.
fn clip_safe_spans_at_nested(safe_spans: &mut [(usize, usize)], nested_starts: &[usize]) {
    if nested_starts.is_empty() {
        return;
    }
    for (start, end) in safe_spans.iter_mut() {
        if let Some(&opener) = nested_starts
            .iter()
            .find(|&&opener| opener > *start && opener < *end)
        {
            *end = opener;
        }
    }
}

#[cfg(test)]
mod bn3e1_nested_exemption_tests {
    use super::clip_safe_spans_at_nested;

    #[test]
    fn clip_stops_a_span_at_the_opener_inside_it() {
        // `gh api /a $(gh repo delete o/r) -X GET` -- opener at 10.
        let mut spans = vec![(0, 38)];
        clip_safe_spans_at_nested(&mut spans, &[10]);
        assert_eq!(spans, vec![(0, 10)]);
    }

    #[test]
    fn clip_leaves_an_opener_at_the_span_start_alone() {
        // The safe pattern matched INSIDE the substitution; that is its own
        // exemption and must survive.
        let mut spans = vec![(10, 30)];
        clip_safe_spans_at_nested(&mut spans, &[10]);
        assert_eq!(spans, vec![(10, 30)]);
    }

    #[test]
    fn clip_ignores_an_opener_outside_the_span() {
        let mut spans = vec![(20, 40)];
        clip_safe_spans_at_nested(&mut spans, &[5, 45]);
        assert_eq!(spans, vec![(20, 40)]);
    }

    #[test]
    fn clip_is_a_noop_without_openers() {
        let mut spans = vec![(0, 38), (40, 50)];
        clip_safe_spans_at_nested(&mut spans, &[]);
        assert_eq!(spans, vec![(0, 38), (40, 50)]);
    }
}

fn map_span_with_offset(
    span: MatchSpan,
    offset: Option<usize>,
    original_len: usize,
) -> Option<MatchSpan> {
    let offset = offset?;
    let start = span.start.saturating_add(offset);
    let end = span.end.saturating_add(offset);
    if start <= end && end <= original_len {
        Some(MatchSpan { start, end })
    } else {
        None
    }
}

/// The decision made by the evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvaluationDecision {
    /// Command is allowed to execute.
    Allow,
    /// Command is blocked from executing.
    Deny,
}

/// Reason given when a destructive pattern's regex search gave up instead of
/// answering (fancy_regex's backtrack limit). The command is blocked, but
/// nothing was shown to match, so the rule's own reason would mislead.
const SEARCH_GAVE_UP_REASON: &str = "dcg could not finish checking this command against \
     this rule: the regex search hit its backtrack limit, so the command is blocked \
     rather than allowed. Splitting a long command or script into smaller ones usually \
     lets the check finish.";

/// Explanation paired with [`SEARCH_GAVE_UP_REASON`]. Without one the hook
/// falls back to "Matched destructive pattern", which is the claim this denial
/// must not make.
const SEARCH_GAVE_UP_EXPLANATION: &str = "The regex search for this rule stopped at the \
     engine's backtrack limit before it could answer, so no part of the command was shown \
     to match it. Long scripts that repeat the same command many times are the usual cause.";

/// The denial for a destructive pattern whose search gave up: its reason and
/// explanation say so, and it carries none of the rule's suggestions, which
/// are advice about a match nobody saw.
/// The answer when the clock runs out part-way through pack evaluation.
///
/// A blocking rule whose search already gave up is a rule this command was
/// never proven safe against, and it names itself; `core.limits:evaluation-timeout`
/// does not. Returning the bare budget answer here would discard it, which is
/// the same fail-open shape `.agent-config-ryyfo` closed for the non-timeout
/// path -- and it is reachable now that the deadline actually reaches this
/// function (.agent-config-q7zym). The end of the pack loop resolves a pending
/// `gave_up` the same way.
fn budget_answer(
    gave_up: Option<(&str, &crate::packs::DestructivePattern, bool)>,
) -> EvaluationResult {
    match gave_up {
        Some((pack_id, pattern, _)) => denied_because_search_gave_up(pack_id, pattern),
        None => EvaluationResult::allowed_due_to_budget(),
    }
}

fn denied_because_search_gave_up(
    pack_id: &str,
    pattern: &crate::packs::DestructivePattern,
) -> EvaluationResult {
    match pattern.name {
        Some(pattern_name) => EvaluationResult::denied_by_pack_pattern(
            pack_id,
            pattern_name,
            SEARCH_GAVE_UP_REASON,
            Some(SEARCH_GAVE_UP_EXPLANATION),
            pattern.severity,
            &[],
        ),
        None => EvaluationResult::denied_by_pack(
            pack_id,
            SEARCH_GAVE_UP_REASON,
            Some(SEARCH_GAVE_UP_EXPLANATION),
        ),
    }
}

/// Keep the first held denial whose rule the POLICY denies: one it would only
/// warn on must not decide for one it blocks that was found later.
fn hold_first_blocking(
    slot: &mut Option<(EvaluationResult, bool)>,
    decision: EvaluationResult,
    denies: bool,
) {
    if slot
        .as_ref()
        .is_none_or(|(_, held_denies)| denies && !held_denies)
    {
        *slot = Some((decision, denies));
    }
}

/// Whether the policy denies the rule this denial names, asked with the same
/// three fields the hook resolves the mode from ([`resolve_decision_mode`],
/// which calls `resolve_mode`).
///
/// It answers the policy's question only: `apply_confidence_scoring` runs after
/// `resolve_mode` in [`resolve_decision_mode`] and can still downgrade that Deny
/// to Warn, which this cannot see. Confidence scoring is off by default.
///
/// Severity alone is not that answer: `[policy.rules]` can set a High rule to
/// warn, and the live config does for `core.git:reset-hard`. Deciding "blocks"
/// by severity, the evaluator returned that rule at once, the hook warned, and
/// `git reset --hard && git stash clear` ran (.agent-config-5nyrn).
fn policy_denies(policy: &PolicyConfig, decision: &EvaluationResult) -> bool {
    decision.pattern_info.as_ref().is_none_or(|info| {
        policy.resolve_mode(
            info.pack_id.as_deref(),
            info.pattern_name.as_deref(),
            info.severity,
        ) == crate::packs::DecisionMode::Deny
    })
}

/// Whether a denial survives confidence scoring, asked exactly as the hook asks it.
///
/// `[confidence]` is a SECOND downgrade channel, applied after `resolve_mode`, and
/// [`policy_denies`] cannot see it. So this resolves the command text and its
/// sanitized twin the one way and hands them to [`apply_confidence_scoring`], the
/// same function main.rs calls, rather than predicting its answer a second time.
#[must_use]
pub fn confidence_result_for(
    command: &str,
    decision: &EvaluationResult,
    mode: crate::packs::DecisionMode,
    confidence: &crate::config::ConfidenceConfig,
) -> ConfidenceResult {
    let sanitized = sanitize_for_pattern_matching(command);
    let normalized_command = crate::normalize::normalize_command(command);
    let normalized_sanitized = crate::normalize::normalize_command(sanitized.as_ref());

    let mut confidence_command = command;
    let mut confidence_sanitized: Option<&str> = None;

    if normalized_command.len() == normalized_sanitized.len() {
        confidence_command = normalized_command.as_ref();
        if sanitized.as_ref() != command {
            confidence_sanitized = Some(normalized_sanitized.as_ref());
        }
    }

    apply_confidence_scoring(
        confidence_command,
        confidence_sanitized,
        decision,
        mode,
        confidence,
    )
}

/// Whether this match actually stops the command, asked with BOTH questions the
/// hook asks of it: the policy's ([`policy_denies`]) and confidence scoring's.
///
/// The policy's answer alone decided which match returns at once and which is
/// held, and it is only half the hook's answer: main.rs runs
/// `apply_confidence_scoring` after `resolve_mode` and can still downgrade that
/// Deny to Warn. So a match the policy denies and confidence downgrades ended the
/// scan, hid every rule after it, and was THEN downgraded -- including over a
/// Critical rule that `protect_critical` would have refused to downgrade. With
/// `[confidence] enabled`, a downgradable High rule in front of a Critical one
/// warned and the command ran, where that Critical rule on its own was denied
/// (.agent-config-dcg-confidence-downgrades-early-return-tk1gu). A downgradable
/// deny is a non-blocking match, so it is held like one and the scan carries on.
fn decision_blocks(
    policy: &PolicyConfig,
    confidence: &crate::config::ConfidenceConfig,
    command: &str,
    decision: &EvaluationResult,
) -> bool {
    if !policy_denies(policy, decision) {
        return false;
    }
    if !confidence.enabled {
        return true;
    }
    !confidence_result_for(
        command,
        decision,
        crate::packs::DecisionMode::Deny,
        confidence,
    )
    .downgraded
}

/// [`policy_denies`] for a rule before its match is judged, asked through the
/// gave-up denial, which names the rule with the same fields a match denial does.
fn policy_denies_rule(
    policy: &PolicyConfig,
    pack_id: &str,
    pattern: &crate::packs::DestructivePattern,
) -> bool {
    policy_denies(policy, &denied_because_search_gave_up(pack_id, pattern))
}

/// [`policy_denies`] for an AST match on the heredoc / inline-script path,
/// asked with the same three fields that match's denial carries into
/// `pattern_info`, so the hook resolves the identical mode.
fn policy_denies_ast_match(
    policy: &PolicyConfig,
    pack_id: &str,
    pattern_name: &str,
    severity: crate::ast_matcher::Severity,
) -> bool {
    policy.resolve_mode(
        Some(pack_id),
        Some(pattern_name),
        Some(ast_severity_to_pack_severity(severity)),
    ) == crate::packs::DecisionMode::Deny
}

/// Byte span of a match within the evaluated command string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchSpan {
    /// Start byte offset (inclusive).
    pub start: usize,
    /// End byte offset (exclusive).
    pub end: usize,
}

/// Information about the pattern that matched (for denials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternMatch {
    /// The pack that blocked the command (None for legacy patterns or config overrides).
    pub pack_id: Option<String>,
    /// The name of the pattern that matched (if available).
    pub pattern_name: Option<String>,
    /// Severity level of the matched pattern.
    pub severity: Option<crate::packs::Severity>,
    /// Human-readable reason for blocking.
    pub reason: String,
    /// Source of the match (for debugging/explain mode).
    pub source: MatchSource,
    /// Byte span of the first match within the command (for explain highlighting).
    pub matched_span: Option<MatchSpan>,
    /// Preview of the matched text (UTF-8 safe, truncated if too long).
    pub matched_text_preview: Option<String>,
    /// Detailed explanation of why this pattern is dangerous.
    /// More verbose than `reason`, intended for explain/verbose output modes.
    /// Falls back to `reason` when not provided.
    pub explanation: Option<String>,
    /// Safer alternative commands suggested for this pattern.
    pub suggestions: &'static [PatternSuggestion],
}

/// Information about an allowlist override (DENY -> ALLOW).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistOverride {
    /// Which allowlist layer matched (project/user/system).
    pub layer: AllowlistLayer,
    /// The allowlist entry reason (why this override exists).
    pub reason: String,
    /// The match that would have denied the command.
    pub matched: PatternMatch,
}

/// Source of a pattern match (for debugging and explain mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchSource {
    /// Matched a config override (allow or block).
    ConfigOverride,
    /// Matched a legacy pattern in main.rs.
    LegacyPattern,
    /// Matched a pattern from a pack.
    Pack,
    /// Matched an AST/heuristic pattern in an embedded script (heredoc / inline code).
    HeredocAst,
}

/// Git branch context for the evaluation.
///
/// Present when git branch awareness is enabled and we're in a git repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchContext {
    /// The current branch name (None if detached HEAD or not in git repo).
    pub branch_name: Option<String>,
    /// Whether this is a protected branch.
    pub is_protected: bool,
    /// Whether this is a relaxed branch.
    pub is_relaxed: bool,
    /// The effective strictness level for this branch.
    pub strictness: crate::config::StrictnessLevel,
    /// Whether the decision was affected by branch awareness.
    /// True if the command would have been blocked but was allowed due to
    /// relaxed strictness on a non-protected branch.
    pub affected_decision: bool,
}

/// Result of evaluating a command.
#[derive(Debug, Clone)]
pub struct EvaluationResult {
    /// The decision (Allow or Deny).
    pub decision: EvaluationDecision,
    /// Pattern match information (present when decision is Deny or Warn).
    pub pattern_info: Option<PatternMatch>,
    /// Allowlist override information (present when decision is Allow due to allowlist).
    pub allowlist_override: Option<AllowlistOverride>,
    /// A mode the evaluator stamps without consulting `[policy]` or confidence:
    /// the rule's severity default for most pack matches, Deny for explicit
    /// blocks, heredoc matches, allowlist results and several other shapes.
    /// Present when a pattern matched. None means the command is clean (no pattern matched).
    ///
    /// This is NOT the mode the hook applies. Every verdict comes from [`resolve_decision_mode`]; surfaces
    /// that read this field reported warn/deny the hook does not apply
    /// (.agent-config-dcg-mcp-ignores-policy-b1loi, .agent-config-a56do).
    pub effective_mode: Option<crate::packs::DecisionMode>,
    /// Whether evaluation skipped deeper analysis due to a deadline overrun.
    pub skipped_due_to_budget: bool,
    /// Git branch context (present when branch awareness is enabled).
    pub branch_context: Option<BranchContext>,
}

impl EvaluationResult {
    /// Create an "allowed" result.
    #[inline]
    #[must_use]
    pub const fn allowed() -> Self {
        Self {
            decision: EvaluationDecision::Allow,
            pattern_info: None,
            allowlist_override: None,
            effective_mode: None,
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Create an "allowed" result due to budget exhaustion (fail-open).
    #[inline]
    #[must_use]
    pub const fn allowed_due_to_budget() -> Self {
        Self {
            decision: EvaluationDecision::Allow,
            pattern_info: None,
            allowlist_override: None,
            effective_mode: None,
            skipped_due_to_budget: true,
            branch_context: None,
        }
    }

    /// Create a "denied" result from config override.
    #[inline]
    #[must_use]
    pub const fn denied_by_config(reason: String) -> Self {
        Self {
            decision: EvaluationDecision::Deny,
            pattern_info: Some(PatternMatch {
                pack_id: None,
                pattern_name: None,
                severity: None,
                reason,
                source: MatchSource::ConfigOverride,
                matched_span: None,
                matched_text_preview: None,
                explanation: None,
                suggestions: &[],
            }),
            allowlist_override: None,
            effective_mode: Some(crate::packs::DecisionMode::Deny),
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Create a "denied" result from legacy pattern.
    #[inline]
    #[must_use]
    pub fn denied_by_legacy(reason: &str) -> Self {
        Self {
            decision: EvaluationDecision::Deny,
            pattern_info: Some(PatternMatch {
                pack_id: None,
                pattern_name: None,
                severity: None,
                reason: reason.to_string(),
                source: MatchSource::LegacyPattern,
                matched_span: None,
                matched_text_preview: None,
                explanation: None,
                suggestions: &[],
            }),
            allowlist_override: None,
            effective_mode: Some(crate::packs::DecisionMode::Deny),
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Create a "denied" result from legacy pattern with match span.
    #[inline]
    #[must_use]
    pub fn denied_by_legacy_with_span(reason: &str, command: &str, span: MatchSpan) -> Self {
        let preview = extract_match_preview(command, &span);
        Self {
            decision: EvaluationDecision::Deny,
            pattern_info: Some(PatternMatch {
                pack_id: None,
                pattern_name: None,
                severity: None,
                reason: reason.to_string(),
                source: MatchSource::LegacyPattern,
                matched_span: Some(span),
                matched_text_preview: Some(preview),
                explanation: None,
                suggestions: &[],
            }),
            allowlist_override: None,
            effective_mode: Some(crate::packs::DecisionMode::Deny),
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Create a "denied" result from a pack.
    #[inline]
    #[must_use]
    pub fn denied_by_pack(pack_id: &str, reason: &str, explanation: Option<&str>) -> Self {
        Self {
            decision: EvaluationDecision::Deny,
            pattern_info: Some(PatternMatch {
                pack_id: Some(pack_id.to_string()),
                pattern_name: None,
                severity: None,
                reason: reason.to_string(),
                source: MatchSource::Pack,
                matched_span: None,
                matched_text_preview: None,
                explanation: explanation.map(str::to_string),
                suggestions: &[],
            }),
            allowlist_override: None,
            effective_mode: Some(crate::packs::DecisionMode::Deny),
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Create a "denied" result from a pack with match span info.
    #[inline]
    #[must_use]
    pub fn denied_by_pack_with_span(
        pack_id: &str,
        reason: &str,
        explanation: Option<&str>,
        command: &str,
        span: MatchSpan,
    ) -> Self {
        let preview = extract_match_preview(command, &span);
        Self {
            decision: EvaluationDecision::Deny,
            pattern_info: Some(PatternMatch {
                pack_id: Some(pack_id.to_string()),
                pattern_name: None,
                severity: None,
                reason: reason.to_string(),
                source: MatchSource::Pack,
                matched_span: Some(span),
                matched_text_preview: Some(preview),
                explanation: explanation.map(str::to_string),
                suggestions: &[],
            }),
            allowlist_override: None,
            effective_mode: Some(crate::packs::DecisionMode::Deny),
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Create a "denied" result from a pack with pattern name.
    #[inline]
    #[must_use]
    pub fn denied_by_pack_pattern(
        pack_id: &str,
        pattern_name: &str,
        reason: &str,
        explanation: Option<&str>,
        severity: crate::packs::Severity,
        suggestions: &'static [PatternSuggestion],
    ) -> Self {
        Self {
            decision: EvaluationDecision::Deny,
            pattern_info: Some(PatternMatch {
                pack_id: Some(pack_id.to_string()),
                pattern_name: Some(pattern_name.to_string()),
                severity: Some(severity),
                reason: reason.to_string(),
                source: MatchSource::Pack,
                matched_span: None,
                matched_text_preview: None,
                explanation: explanation.map(str::to_string),
                suggestions,
            }),
            allowlist_override: None,
            effective_mode: Some(severity.default_mode()),
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Create a "denied" result from a pack with pattern name and match span.
    #[inline]
    #[must_use]
    pub fn denied_by_pack_pattern_with_span(
        pack_id: &str,
        pattern_name: &str,
        reason: &str,
        explanation: Option<&str>,
        severity: crate::packs::Severity,
        suggestions: &'static [PatternSuggestion],
        command: &str,
        span: MatchSpan,
    ) -> Self {
        let preview = extract_match_preview(command, &span);
        Self {
            decision: EvaluationDecision::Deny,
            pattern_info: Some(PatternMatch {
                pack_id: Some(pack_id.to_string()),
                pattern_name: Some(pattern_name.to_string()),
                severity: Some(severity),
                reason: reason.to_string(),
                source: MatchSource::Pack,
                matched_span: Some(span),
                matched_text_preview: Some(preview),
                explanation: explanation.map(str::to_string),
                suggestions,
            }),
            allowlist_override: None,
            effective_mode: Some(severity.default_mode()),
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Create an "allowed" result due to allowlist override.
    #[must_use]
    pub const fn allowed_by_allowlist(
        matched: PatternMatch,
        layer: AllowlistLayer,
        reason: String,
    ) -> Self {
        Self {
            decision: EvaluationDecision::Allow,
            pattern_info: None,
            allowlist_override: Some(AllowlistOverride {
                layer,
                reason,
                matched,
            }),
            // Allowlist overrides apply to a matched rule (typically deny-by-default).
            effective_mode: Some(crate::packs::DecisionMode::Deny),
            skipped_due_to_budget: false,
            branch_context: None,
        }
    }

    /// Check if the command was allowed.
    #[inline]
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.decision == EvaluationDecision::Allow
    }

    /// Check if the command was denied.
    #[inline]
    #[must_use]
    pub fn is_denied(&self) -> bool {
        self.decision == EvaluationDecision::Deny
    }

    /// Get the reason for denial (if denied).
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.pattern_info.as_ref().map(|p| p.reason.as_str())
    }

    /// Get the pack ID that blocked (if denied by a pack).
    #[must_use]
    pub fn pack_id(&self) -> Option<&str> {
        self.pattern_info
            .as_ref()
            .and_then(|p| p.pack_id.as_deref())
    }
}

// =============================================================================
// Detailed Evaluation Result (E1-T3: Expose detailed evaluation in evaluator)
// =============================================================================

/// Detailed evaluation result with timing and diagnostic information.
///
/// This struct wraps [`EvaluationResult`] with additional metadata useful for
/// verbose output, debugging, and the `dcg test` command. It captures timing
/// information and which keywords were checked during evaluation.
///
/// # Example
///
/// ```ignore
/// use destructive_command_guard::evaluator::{evaluate_detailed, DetailedEvaluationResult};
/// use destructive_command_guard::config::Config;
///
/// let config = Config::load();
/// let result = evaluate_detailed("git reset --hard", &config);
///
/// println!("Decision: {:?}", result.result.decision);
/// println!("Evaluation time: {}μs", result.evaluation_time_us);
/// println!("Keywords checked: {:?}", result.keywords_checked);
/// ```
#[derive(Debug, Clone)]
pub struct DetailedEvaluationResult {
    /// The core evaluation result.
    pub result: EvaluationResult,
    /// Keywords that were checked during evaluation (from enabled packs).
    /// Useful for verbose mode to show what the quick-reject filter considered.
    pub keywords_checked: Vec<String>,
    /// Evaluation duration in microseconds.
    pub evaluation_time_us: u64,
    /// Confidence scoring result (if confidence scoring was applied).
    pub confidence: Option<ConfidenceResult>,
    /// The normalized form of the command (after path stripping).
    /// Useful for debugging to see what the pattern matcher actually evaluated.
    pub normalized_command: Option<String>,
    /// Whether quick-reject filtered out this command before pattern matching.
    pub quick_rejected: bool,
}

impl DetailedEvaluationResult {
    /// Check if the command was allowed.
    #[inline]
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.result.is_allowed()
    }

    /// Check if the command was denied.
    #[inline]
    #[must_use]
    pub fn is_denied(&self) -> bool {
        self.result.is_denied()
    }

    /// Get the core evaluation result.
    #[inline]
    #[must_use]
    pub fn into_result(self) -> EvaluationResult {
        self.result
    }

    /// Get a reference to the core evaluation result.
    #[inline]
    #[must_use]
    pub const fn result(&self) -> &EvaluationResult {
        &self.result
    }
}

/// Evaluate a command with detailed timing and diagnostic information.
///
/// This function wraps [`evaluate_command`] and captures additional metadata
/// useful for verbose output, debugging, and the `dcg test` command.
///
/// # Arguments
///
/// * `command` - The raw command string to evaluate
/// * `config` - Loaded configuration with pack settings
///
/// # Returns
///
/// A [`DetailedEvaluationResult`] containing the evaluation result along with
/// timing information, keywords checked, and other diagnostic data.
///
/// # Performance
///
/// This function has slightly more overhead than [`evaluate_command`] due to
/// timing capture and metadata collection. For high-throughput hook mode,
/// prefer [`evaluate_command`] or [`evaluate_command_with_pack_order`].
///
/// # Example
///
/// ```ignore
/// use destructive_command_guard::evaluator::evaluate_detailed;
/// use destructive_command_guard::config::Config;
///
/// let config = Config::load();
/// let result = evaluate_detailed("git reset --hard", &config);
///
/// if result.is_denied() {
///     println!("Command blocked in {}μs", result.evaluation_time_us);
///     if let Some(info) = &result.result.pattern_info {
///         println!("Blocked by: {:?}", info.pack_id);
///     }
/// }
/// ```
///
/// `[packs] custom_paths` packs are not evaluated; see [`evaluate_command`].
#[must_use]
pub fn evaluate_detailed(command: &str, config: &Config) -> DetailedEvaluationResult {
    let allowlists = LayeredAllowlist::default();
    evaluate_detailed_with_allowlists(command, config, &allowlists)
}

/// Evaluate a command with detailed timing and diagnostic information, using custom allowlists.
///
/// This is the extended version of [`evaluate_detailed`] that accepts custom allowlists.
///
/// # Arguments
///
/// * `command` - The raw command string to evaluate
/// * `config` - Loaded configuration with pack settings
/// * `allowlists` - Layered allowlists (project/user/system)
///
/// # Returns
///
/// A [`DetailedEvaluationResult`] containing the evaluation result along with
/// timing information, keywords checked, and other diagnostic data.
#[must_use]
pub fn evaluate_detailed_with_allowlists(
    command: &str,
    config: &Config,
    allowlists: &LayeredAllowlist,
) -> DetailedEvaluationResult {
    use std::time::Instant;

    let start = Instant::now();

    // Built-in packs only. This is a library call with no production caller,
    // and custom_paths packs live in a process-global store the first load
    // decides, so loading them here would pin every later call to this
    // config's packs (.agent-config-zpo5q).
    let enabled_packs = config.enabled_pack_ids();
    let enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY.build_enabled_keyword_index(&ordered_packs);
    let heredoc_settings = config.heredoc_settings();
    let compiled_overrides = config.overrides.compile();

    // Track quick-reject status
    let quick_rejected = pack_aware_quick_reject(command, &enabled_keywords);

    // Get normalized command for diagnostics
    let stripped = strip_wrapper_prefixes(command);
    let normalized = crate::normalize::normalize_command(stripped.normalized.as_ref());
    let normalized_command = if normalized.as_ref() != command {
        Some(normalized.into_owned())
    } else {
        None
    };

    // Perform evaluation
    let result = evaluate_command_with_pack_order(
        command,
        &enabled_keywords,
        &ordered_packs,
        keyword_index.as_ref(),
        &compiled_overrides,
        allowlists,
        &heredoc_settings,
        config.policy(),
        &config.confidence,
    );

    let evaluation_time_us = start.elapsed().as_micros() as u64;

    // The hook's own answer, not `effective_mode` (severity alone)
    // (.agent-config-a56do).
    let confidence = result
        .pattern_info
        .as_ref()
        .filter(|_| result.is_denied())
        .map(|info| resolved_confidence(config, command, &result, info));

    DetailedEvaluationResult {
        result,
        keywords_checked: enabled_keywords.iter().map(|s| (*s).to_string()).collect(),
        evaluation_time_us,
        confidence,
        normalized_command,
        quick_rejected,
    }
}

/// Evaluate a command against all patterns and packs using precompiled overrides.
///
/// This is the main entry point for command evaluation. It performs all checks
/// in the correct order and returns a structured result.
///
/// # Arguments
///
/// * `command` - The raw command string to evaluate
/// * `config` - Loaded configuration with pack settings
/// * `enabled_keywords` - Keywords from enabled packs for quick rejection
/// * `compiled_overrides` - Precompiled config overrides (avoids per-command regex compilation)
///
/// # Returns
///
/// An `EvaluationResult` indicating whether the command is allowed or denied,
/// with detailed pattern match information for denials.
///
/// # Determinism
///
/// The verdict is a function of the arguments alone. This function reads no
/// files and no environment. In particular it does NOT consult the ambient
/// allow-once store, which is shared mutable state on disk that any process on
/// the machine can write; [`evaluate_command_consulting_allow_once`] is the
/// spelling that opts into it (`.agent-config-pwv0p`).
///
/// # Performance
///
/// This function is optimized for the common case (allow):
/// - Quick rejection skips regex for 99%+ of commands
/// - Config overrides use precompiled regexes (no per-command compilation)
/// - Short-circuits on first match
///
/// `[packs] custom_paths` packs are not evaluated. To evaluate them, build the
/// pack set with [`crate::packs::EnabledPacks::load`] and call
/// [`evaluate_command_with_pack_order`].
#[must_use]
pub fn evaluate_command(
    command: &str,
    config: &Config,
    enabled_keywords: &[&str],
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
) -> EvaluationResult {
    evaluate_command_with_deadline(
        command,
        config,
        enabled_keywords,
        compiled_overrides,
        allowlists,
        None,
    )
}

#[inline]
fn deadline_exceeded(deadline: Option<&Deadline>) -> bool {
    deadline.is_some_and(|d| d.max_duration().is_zero() || d.is_exceeded())
}

#[inline]
fn remaining_below(deadline: Option<&Deadline>, budget: &crate::perf::Budget) -> bool {
    deadline.is_some_and(|d| !d.has_budget_for(budget))
}

/// The budget for a heredoc step that keeps its own clock: what is left of the
/// evaluation deadline, or no limit when there is no deadline.
///
/// Extraction (`[heredoc] timeout_ms`, 50ms) and the AST matcher (20ms) each
/// kept a private, shorter clock, and the default `fallback_on_timeout = true`
/// read a timeout on either as "no match". So a python heredoc ending in a
/// destructive call was ALLOWED once it was long enough, or the machine busy
/// enough, to cross that clock. Measured at 19,664 bytes with a 5000ms hook
/// budget nowhere near spent (`.agent-config-6cwlr`). Bounded by the deadline,
/// a timeout means the deadline itself has passed, and the hook denies what
/// it could not finish judging (`deny_unevaluated`).
#[inline]
fn sub_step_budget(deadline: Option<&Deadline>) -> std::time::Duration {
    deadline.map_or(std::time::Duration::MAX, |d| {
        d.remaining().unwrap_or(std::time::Duration::ZERO)
    })
}

fn resolve_project_path(
    heredoc_settings: &crate::config::HeredocSettings,
    project_path: Option<&Path>,
) -> Option<PathBuf> {
    if heredoc_settings
        .content_allowlist
        .as_ref()
        .is_none_or(|a| a.projects.is_empty())
    {
        return None;
    }

    if let Some(path) = project_path {
        return Some(path.to_path_buf());
    }

    std::env::current_dir().ok()
}

/// Whether an evaluation is allowed to consult the ambient on-disk allow-once store.
///
/// The store is real state on disk, resolved from the environment and the process
/// CWD (`AllowOnceStore::default_path`), and a matching entry turns a Critical deny
/// into an allow. That is the interactive escape hatch `dcg allow-once` exists to
/// open, and it belongs to the hook and the CLI.
///
/// It does NOT belong to `evaluate_command`, which reads as a pure classifier over
/// the command and the configuration handed to it. Every caller of that function —
/// embedders, and every in-process test in `tests/` — was silently sharing one
/// mutable file with every other process on the machine. Measured under
/// `.agent-config-pwv0p`: an entry whose `command_raw` equals the command and whose
/// scope is `Project` at `/` matches from any directory, so a writer needs to know
/// nothing about the reader.
///
/// Naming the source at the call site is the point. There is no default.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AllowOnceSource {
    /// Consult the ambient store. Hook and CLI behaviour.
    Ambient,
    /// Consult nothing. The verdict is a function of the arguments alone.
    Disabled,
}

fn allow_once_match(
    command: &str,
    allow_once_audit: Option<&crate::pending_exceptions::AllowOnceAuditConfig<'_>>,
) -> Option<crate::pending_exceptions::AllowOnceEntry> {
    let cwd = std::env::current_dir().ok()?;
    let store = AllowOnceStore::new(AllowOnceStore::default_path(Some(&cwd)));
    match store.match_command(command, &cwd, Utc::now(), allow_once_audit) {
        Ok(Some(entry)) => Some(entry),
        _ => None,
    }
}

#[allow(dead_code)]
fn allow_once_match_force_config(
    command: &str,
    allow_once_audit: Option<&crate::pending_exceptions::AllowOnceAuditConfig<'_>>,
) -> Option<crate::pending_exceptions::AllowOnceEntry> {
    let cwd = std::env::current_dir().ok()?;
    let store = AllowOnceStore::new(AllowOnceStore::default_path(Some(&cwd)));
    match store.match_command_force_config(command, &cwd, Utc::now(), allow_once_audit) {
        Ok(Some(entry)) => Some(entry),
        _ => None,
    }
}

/// Evaluate a command against all patterns and packs using a deadline.
///
/// When `deadline` is provided and exceeded, evaluation fails open and returns
/// `skipped_due_to_budget=true` so hook mode can allow the command safely.
///
/// Does NOT consult the ambient allow-once store — see [`AllowOnceSource`]. Use
/// [`evaluate_command_consulting_allow_once`] for the interactive escape hatch.
#[must_use]
pub fn evaluate_command_with_deadline(
    command: &str,
    config: &Config,
    enabled_keywords: &[&str],
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    deadline: Option<&Deadline>,
) -> EvaluationResult {
    evaluate_config_with_source(
        AllowOnceSource::Disabled,
        command,
        config,
        enabled_keywords,
        compiled_overrides,
        allowlists,
        deadline,
    )
}

/// [`evaluate_command`], but the ambient allow-once store IS consulted.
///
/// A user who ran `dcg allow-once` expects the next matching command to pass.
/// Named separately so that reaching disk is something a call site asks for
/// rather than something it inherits. Its pack set is `enabled_pack_ids()`
/// alone, without `custom_paths` packs, which is why the MCP server calls
/// [`evaluate_command_with_pack_order_deadline_at_path`] instead
/// (.agent-config-1j0l5, .agent-config-zpo5q).
#[must_use]
pub fn evaluate_command_consulting_allow_once(
    command: &str,
    config: &Config,
    enabled_keywords: &[&str],
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
) -> EvaluationResult {
    evaluate_config_with_source(
        AllowOnceSource::Ambient,
        command,
        config,
        enabled_keywords,
        compiled_overrides,
        allowlists,
        None,
    )
}

fn evaluate_config_with_source(
    allow_once_source: AllowOnceSource,
    command: &str,
    config: &Config,
    enabled_keywords: &[&str],
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    deadline: Option<&Deadline>,
) -> EvaluationResult {
    // Built-in packs only: the caller supplies the quick-reject keywords, so
    // custom_paths packs loaded here would be reached only when a command also
    // carried one of the caller's keywords, which is a guard that fires by
    // accident. No production surface calls this family; surfaces that answer
    // for the user's config build `EnabledPacks::load` and call a pack-order
    // entry (.agent-config-zpo5q).
    let enabled_packs: HashSet<String> = config.enabled_pack_ids();
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY.build_enabled_keyword_index(&ordered_packs);
    let heredoc_settings = config.heredoc_settings();
    evaluate_at_path_impl(
        allow_once_source,
        command,
        enabled_keywords,
        &ordered_packs,
        keyword_index.as_ref(),
        compiled_overrides,
        allowlists,
        &heredoc_settings,
        config.policy(),
        &config.confidence,
        None,
        None,
        deadline,
        None,
    )
}

/// Evaluate a command using a precomputed pack order.
///
/// This is the hot-path optimized variant for hook mode: callers can compute the
/// enabled pack set and expanded ordered pack list once at startup and reuse it
/// for every command invocation.
///
/// # Arguments
///
/// * `command` - The raw command string to evaluate
/// * `enabled_keywords` - Keywords from enabled packs for quick rejection
/// * `ordered_packs` - Expanded pack IDs in deterministic evaluation order
/// * `compiled_overrides` - Precompiled config overrides
/// * `allowlists` - Layered allowlists (project/user/system)
/// * `policy` - The config's `[policy]`, which decides which matched rule blocks
#[must_use]
pub fn evaluate_command_with_pack_order(
    command: &str,
    enabled_keywords: &[&str],
    ordered_packs: &[String],
    keyword_index: Option<&crate::packs::EnabledKeywordIndex>,
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    heredoc_settings: &crate::config::HeredocSettings,
    policy: &PolicyConfig,
    confidence: &crate::config::ConfidenceConfig,
) -> EvaluationResult {
    evaluate_command_with_pack_order_at_path(
        command,
        enabled_keywords,
        ordered_packs,
        keyword_index,
        compiled_overrides,
        allowlists,
        heredoc_settings,
        policy,
        confidence,
        None,
    )
}

/// Evaluate a command using a precomputed pack order and an optional project path.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_command_with_pack_order_at_path(
    command: &str,
    enabled_keywords: &[&str],
    ordered_packs: &[String],
    keyword_index: Option<&crate::packs::EnabledKeywordIndex>,
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    heredoc_settings: &crate::config::HeredocSettings,
    policy: &PolicyConfig,
    confidence: &crate::config::ConfidenceConfig,
    project_path: Option<&Path>,
) -> EvaluationResult {
    evaluate_command_with_pack_order_deadline_at_path(
        command,
        enabled_keywords,
        ordered_packs,
        keyword_index,
        compiled_overrides,
        allowlists,
        heredoc_settings,
        policy,
        confidence,
        None,
        project_path,
        None,
    )
}

/// Evaluate a command with deadline support for fail-open behavior.
///
/// This is the hook-mode entry point that supports budget enforcement.
/// If the deadline is exceeded at check points, returns `allowed_due_to_budget()`.
///
/// # Arguments
///
/// * `command` - The raw command string to evaluate
/// * `enabled_keywords` - Keywords from enabled packs for quick rejection
/// * `ordered_packs` - Ordered list of enabled pack IDs
/// * `compiled_overrides` - Precompiled config overrides
/// * `allowlists` - Layered allowlist for overrides
/// * `heredoc_settings` - Settings for heredoc analysis
/// * `policy` - The config's `[policy]`, which decides which matched rule blocks
/// * `deadline` - Optional deadline for fail-open behavior
///
/// # Returns
///
/// An `EvaluationResult` with `skipped_due_to_budget: true` if deadline exceeded.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_command_with_pack_order_deadline(
    command: &str,
    enabled_keywords: &[&str],
    ordered_packs: &[String],
    keyword_index: Option<&crate::packs::EnabledKeywordIndex>,
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    heredoc_settings: &crate::config::HeredocSettings,
    policy: &PolicyConfig,
    confidence: &crate::config::ConfidenceConfig,
    allow_once_audit: Option<&crate::pending_exceptions::AllowOnceAuditConfig<'_>>,
    deadline: Option<&Deadline>,
) -> EvaluationResult {
    evaluate_command_with_pack_order_deadline_at_path(
        command,
        enabled_keywords,
        ordered_packs,
        keyword_index,
        compiled_overrides,
        allowlists,
        heredoc_settings,
        policy,
        confidence,
        allow_once_audit,
        None,
        deadline,
    )
}

/// Evaluate a command with deadline support and an optional project path.
///
/// This is the hook, CLI, and MCP entry point, so it consults the ambient allow-once
/// store. Callers that want the verdict to be a function of their arguments alone
/// want [`evaluate_command`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_command_with_pack_order_deadline_at_path(
    command: &str,
    enabled_keywords: &[&str],
    ordered_packs: &[String],
    keyword_index: Option<&crate::packs::EnabledKeywordIndex>,
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    heredoc_settings: &crate::config::HeredocSettings,
    policy: &PolicyConfig,
    confidence: &crate::config::ConfidenceConfig,
    allow_once_audit: Option<&crate::pending_exceptions::AllowOnceAuditConfig<'_>>,
    project_path: Option<&Path>,
    deadline: Option<&Deadline>,
) -> EvaluationResult {
    evaluate_at_path_impl(
        AllowOnceSource::Ambient,
        command,
        enabled_keywords,
        ordered_packs,
        keyword_index,
        compiled_overrides,
        allowlists,
        heredoc_settings,
        policy,
        confidence,
        allow_once_audit,
        project_path,
        deadline,
        None,
    )
}

/// The body shared by every entry point, with the allow-once source named.
///
/// `held_pack_rules`, when given, receives the `(pack_id, pattern_name)` of
/// every pack match the pack scan held because it does not block -- not just
/// the one that comes back. Tier 2.5 asks for it; the entry points do not.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn evaluate_at_path_impl(
    allow_once_source: AllowOnceSource,
    command: &str,
    enabled_keywords: &[&str],
    ordered_packs: &[String],
    keyword_index: Option<&crate::packs::EnabledKeywordIndex>,
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    heredoc_settings: &crate::config::HeredocSettings,
    policy: &PolicyConfig,
    confidence: &crate::config::ConfidenceConfig,
    allow_once_audit: Option<&crate::pending_exceptions::AllowOnceAuditConfig<'_>>,
    project_path: Option<&Path>,
    deadline: Option<&Deadline>,
    held_pack_rules: Option<&mut Vec<(String, String)>>,
) -> EvaluationResult {
    let consult_allow_once = allow_once_source == AllowOnceSource::Ambient;

    // Check deadline at entry - if already exceeded, fail-open immediately.
    if deadline_exceeded(deadline) {
        return EvaluationResult::allowed_due_to_budget();
    }

    // Empty commands are allowed (no-op)
    if command.is_empty() {
        return EvaluationResult::allowed();
    }

    // Step 1: Check precompiled allow overrides first
    if compiled_overrides.check_allow(command) {
        return EvaluationResult::allowed();
    }

    // Step 1.5: Check precompiled block overrides (allow-once may optionally override).
    if let Some(reason) = compiled_overrides.check_block(command) {
        if consult_allow_once && allow_once_match_force_config(command, allow_once_audit).is_some()
        {
            return EvaluationResult::allowed();
        }
        return EvaluationResult::denied_by_config(reason.to_string());
    }

    // Step 1.6: Check allow-once overrides.
    if consult_allow_once && allow_once_match(command, allow_once_audit).is_some() {
        return EvaluationResult::allowed();
    }

    if deadline_exceeded(deadline) {
        return EvaluationResult::allowed_due_to_budget();
    }

    // Step 3: Heredoc / inline-script detection (Tier 1/2/3, fail-open).
    let mut precomputed_sanitized = None;
    let mut heredoc_allowlist_hit: Option<(PatternMatch, AllowlistLayer, String)> = None;
    // A heredoc match the policy does not deny, held so the outer command is
    // still scanned (.agent-config-dcg-heredoc-policy-warn-hides-outer-fxck7).
    // Every allow exit below returns it, as the early return it replaced did;
    // only a denial the policy denies may take its place.
    let mut heredoc_pending: Option<EvaluationResult> = None;

    let project_path = resolve_project_path(heredoc_settings, project_path);
    let project_path = project_path.as_deref();

    if heredoc_settings.enabled {
        if remaining_below(deadline, &crate::perf::HEREDOC_TRIGGER) {
            return EvaluationResult::allowed_due_to_budget();
        }

        if check_triggers(command) == TriggerResult::Triggered {
            let sanitized = sanitize_for_pattern_matching(command);
            let sanitized_str = sanitized.as_ref();
            let should_scan = if matches!(sanitized, std::borrow::Cow::Owned(_)) {
                check_triggers(sanitized_str) == TriggerResult::Triggered
            } else {
                true
            };
            precomputed_sanitized = Some(sanitized);

            if should_scan {
                let context = HeredocEvaluationContext {
                    allowlists,
                    heredoc_settings,
                    project_path,
                    deadline,
                    enabled_keywords,
                    ordered_packs,
                    keyword_index,
                    compiled_overrides,
                    policy,
                    confidence,
                    allow_once_audit,
                };
                if let Some(blocked) = evaluate_heredoc(
                    command,
                    context,
                    &mut heredoc_allowlist_hit,
                    &mut heredoc_pending,
                ) {
                    return blocked;
                }
            }
        }
    }

    if deadline_exceeded(deadline) {
        return EvaluationResult::allowed_due_to_budget();
    }

    // Step 4: Quick rejection - if no relevant keywords, allow immediately
    if pack_aware_quick_reject(command, enabled_keywords) {
        if let Some(pending) = heredoc_pending {
            return pending;
        }
        if let Some((matched, layer, reason)) = heredoc_allowlist_hit {
            return EvaluationResult::allowed_by_allowlist(matched, layer, reason);
        }
        return EvaluationResult::allowed();
    }

    if deadline_exceeded(deadline) {
        return EvaluationResult::allowed_due_to_budget();
    }

    // Step 5: False-positive immunity - strip known-safe string arguments (commit messages, search
    // patterns, issue descriptions, etc.) so dangerous substrings inside data do not trigger
    // blocking.
    //
    // Also normalize the command here (Step 6) and reuse for pack evaluation.
    // pack_aware_quick_reject_with_normalized returns both the quick-reject decision
    // and the normalized command, avoiding duplicate normalization.
    let sanitized = precomputed_sanitized.unwrap_or_else(|| sanitize_for_pattern_matching(command));
    let command_for_match = sanitized.as_ref();

    // Use the optimized version that returns both decision and normalized form.
    let (quick_reject, normalized) =
        pack_aware_quick_reject_with_normalized(command_for_match, enabled_keywords);
    if matches!(sanitized, std::borrow::Cow::Owned(_)) && quick_reject {
        if let Some(pending) = heredoc_pending {
            return pending;
        }
        if let Some((matched, layer, reason)) = heredoc_allowlist_hit {
            return EvaluationResult::allowed_by_allowlist(matched, layer, reason);
        }
        return EvaluationResult::allowed();
    }

    if deadline_exceeded(deadline) {
        return EvaluationResult::allowed_due_to_budget();
    }

    // Check exact command and prefix allowlists (reusing normalized from quick-reject)
    // Use path-aware matching for context-aware allowlisting (Epic 5)
    if allowlists
        .match_exact_command_at_path(&normalized, project_path)
        .is_some()
        || allowlists
            .match_command_prefix_at_path(&normalized, project_path)
            .is_some()
    {
        // A command allowlist never reached a heredoc match before: the match
        // returned ahead of this check, and still does when the policy denies it.
        if let Some(pending) = heredoc_pending {
            return pending;
        }
        return EvaluationResult::allowed();
    }

    // Step 7: Mask heredoc content for non-executing targets (cat, tee, etc.)
    // This prevents false positives where documentation text containing dangerous
    // patterns like "rm -rf /" in heredocs to cat/tee triggers blocking.
    let masked = crate::heredoc::mask_non_executing_heredocs(&normalized);
    let command_for_packs = masked.as_ref();

    let mut held_pack_rules = held_pack_rules;
    let mut result = evaluate_packs_with_allowlists(
        command_for_packs,
        &normalized,
        command_for_match,
        command,
        ordered_packs,
        allowlists,
        keyword_index,
        policy,
        confidence,
        // The clock, not `None`. Every budget check inside pack evaluation --
        // the per-pack one, the per-pattern one, and the resume loop's -- reads
        // this argument, and this call site passed `None`, so on the path the
        // hook actually takes all of them were dead code. Measured here: a line
        // of 12,000 exempted `git clean -n` in front of a real `git clean -fd`
        // took 10.18 s to answer against a 50 ms deadline, because nothing
        // between this call and the end of the pack loop looked at a clock; with
        // the clock passed it answers in 55 ms (.agent-config-q7zym). The stage
        // checks around this call did see the overrun afterwards, which is why
        // it denied rather than allowed -- but only after running 203x past the
        // budget the hook promised its caller, which is long enough for the
        // harness to abandon the hook and run the command unjudged.
        //
        // `evaluate_command_with_legacy` still passes `None` below: it has no
        // deadline to pass, and its callers are not the hook.
        deadline,
        project_path,
        held_pack_rules.as_deref_mut(),
    );

    // Step 7b (`.agent-config-li351`): packs that opt in (`heredoc_program_bodies`)
    // also read the bodies of heredocs written to program files, which stay
    // masked for every other pack -- a shell pack must not read an inert string
    // in a `.py` fixture as a command. The second view is searched unless the
    // first answer already blocks: a Deny the policy or confidence holds as a
    // warning (a Medium rule on the visible `cat > probe.mjs` header) must not
    // hide a blocking rule in the body. Its denial replaces the first answer
    // when it blocks, or when the first answer was no denial at all.
    let first_blocks = result.decision == EvaluationDecision::Deny
        && decision_blocks(policy, confidence, command, &result);
    if !first_blocks && !result.skipped_due_to_budget {
        let program_view =
            crate::heredoc::mask_non_executing_heredocs_keeping_program_files(&normalized);
        if program_view.as_ref() != command_for_packs {
            let opted_in: Vec<String> = crate::packs::get_external_packs()
                .map(|store| {
                    ordered_packs
                        .iter()
                        .filter(|id| store.reads_program_heredoc_bodies(id))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if !opted_in.is_empty() {
                let program_result = evaluate_packs_with_allowlists(
                    program_view.as_ref(),
                    &normalized,
                    command_for_match,
                    command,
                    &opted_in,
                    allowlists,
                    // The keyword index is positional over `ordered_packs`; the
                    // per-pack keyword scan stands in for this short list.
                    None,
                    policy,
                    confidence,
                    deadline,
                    project_path,
                    held_pack_rules,
                );
                if program_result.decision == EvaluationDecision::Deny
                    && (result.decision != EvaluationDecision::Deny
                        || decision_blocks(policy, confidence, command, &program_result))
                {
                    result = program_result;
                }
            }
        }
    }

    answer_after_pack_scan(
        result,
        heredoc_pending,
        heredoc_allowlist_hit,
        policy,
        confidence,
        command,
    )
}

/// The answer once the pack scan has run: its result, combined with what the
/// heredoc stage left behind. Both callers of the pack scan end here, so the
/// combination is written, and tested, once.
///
/// The held heredoc match stands unless the pack scan produced a denial
/// the POLICY denies -- that rule decides, which is the whole point of not
/// returning the warned heredoc match up front. A budget skip is left
/// alone: the hook turns it into a denial, stricter than this warn.
///
/// A heredoc allowlist hit explains why an otherwise-clean command is allowed. It must
/// never convert a pack result that does not allow into an allow: the pack blocked a
/// DIFFERENT rule, which the user never allowlisted, so one allowlisted heredoc rule
/// would let every destructive command sharing the line through (.agent-config-4lazh).
/// `skipped_due_to_budget` is excluded for the same reason: the hook turns a budget
/// skip into a denial, and relabelling it as an allowlist allow would discard that.
fn answer_after_pack_scan(
    result: EvaluationResult,
    heredoc_pending: Option<EvaluationResult>,
    heredoc_allowlist_hit: Option<(PatternMatch, AllowlistLayer, String)>,
    policy: &PolicyConfig,
    confidence: &crate::config::ConfidenceConfig,
    command: &str,
) -> EvaluationResult {
    if let Some(pending) = heredoc_pending {
        let pack_decides = result.skipped_due_to_budget
            || (result.decision == EvaluationDecision::Deny
                && decision_blocks(policy, confidence, command, &result));
        if !pack_decides {
            return pending;
        }
    }

    if result.allowlist_override.is_none()
        && result.decision == EvaluationDecision::Allow
        && !result.skipped_due_to_budget
    {
        if let Some((matched, layer, reason)) = heredoc_allowlist_hit {
            return EvaluationResult::allowed_by_allowlist(matched, layer, reason);
        }
    }

    result
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn evaluate_packs_with_allowlists(
    command_for_packs: &str,
    normalized: &str,
    command_for_match: &str,
    original_command: &str,
    ordered_packs: &[String],
    allowlists: &LayeredAllowlist,
    keyword_index: Option<&crate::packs::EnabledKeywordIndex>,
    policy: &PolicyConfig,
    confidence: &crate::config::ConfidenceConfig,
    deadline: Option<&Deadline>,
    project_path: Option<&Path>,
    mut held_pack_rules: Option<&mut Vec<(String, String)>>,
) -> EvaluationResult {
    if deadline_exceeded(deadline) || remaining_below(deadline, &crate::perf::PATTERN_MATCH) {
        return EvaluationResult::allowed_due_to_budget();
    }

    // Pre-compute which packs might match.
    //
    // When a keyword index is available, use a single global substring scan to
    // conservatively select candidate packs (superset of legacy PackEntry::might_match).
    // Otherwise, fall back to the per-pack metadata scan.
    //
    // External packs from custom_paths are also checked alongside built-in packs.
    let external_store = crate::packs::get_external_packs();
    let candidate_packs: Vec<(&String, &crate::packs::Pack)> = keyword_index.map_or_else(
        || {
            ordered_packs
                .iter()
                .filter_map(|pack_id| {
                    // Try built-in registry first
                    if let Some(entry) = REGISTRY.get_entry(pack_id) {
                        if !entry.might_match(command_for_packs) {
                            return None;
                        }
                        return Some((pack_id, entry.get_pack()));
                    }
                    // Fallback to external packs
                    if let Some(store) = external_store {
                        if let Some(pack) = store.get(pack_id) {
                            if !pack.might_match(command_for_packs) {
                                return None;
                            }
                            return Some((pack_id, pack));
                        }
                    }
                    None
                })
                .collect()
        },
        |index| {
            let mask = index.candidate_pack_mask(command_for_packs);
            ordered_packs
                .iter()
                .enumerate()
                .filter_map(|(i, pack_id)| {
                    if (mask >> i) & 1 == 0 {
                        return None;
                    }
                    // Try built-in registry first
                    if let Some(entry) = REGISTRY.get_entry(pack_id) {
                        return Some((pack_id, entry.get_pack()));
                    }
                    // Fallback to external packs
                    if let Some(store) = external_store {
                        if let Some(pack) = store.get(pack_id) {
                            return Some((pack_id, pack));
                        }
                    }
                    None
                })
                .collect()
        },
    );

    let has_filesystem_pack = candidate_packs
        .iter()
        .any(|(pack_id, _)| pack_id.as_str() == "core.filesystem");
    let rm_parse = has_filesystem_pack
        .then(|| crate::packs::core::filesystem::parse_rm_command(command_for_packs));

    let normalized_offset = compute_normalized_offset(command_for_match, normalized);
    let original_len = original_command.len();

    // Single-pass per-pack evaluation: safe patterns only protect their own pack's
    // destructive patterns, not other packs. This prevents compound command bypass
    // where e.g., "git checkout -b foo" safe pattern would whitelist "rm -rf / ; git checkout -b foo".
    //
    // For each pack:
    // 1. Check safe patterns - if match, skip this pack's destructive patterns (continue)
    // 2. Check destructive patterns - if match, block (unless allowlisted)
    //
    // The rm_parse optimization for core.filesystem is handled inline.
    let mut first_allowlist_hit: Option<(PatternMatch, AllowlistLayer, String)> = None;
    // A search that gave up, with whether the policy denies its rule.
    let mut gave_up: Option<(&str, &crate::packs::DestructivePattern, bool)> = None;
    // A real match on a rule that only warns or logs is held, not returned: the
    // first destructive match used to decide the whole command, so putting a
    // Medium rule in front of a Critical one downgraded it -- `git stash drop &&
    // git stash clear` warned and ran, while `git stash clear` alone was denied
    // (.agent-config-3ktl8). Scanning continues so a rule that blocks can still
    // be found; this is returned only when none was. "Only warns" is the
    // policy's answer (`policy_denies`), not the severity's.
    let mut pending_non_blocking: Option<EvaluationResult> = None;
    // A match found by searching on past a safe exemption (.agent-config-35ysf),
    // with whether the policy denies its rule. The search that reached it never used to run, so
    // it waits until every rule the first search reached has had its say:
    // returned at once, a rule found this way that the policy only warns on
    // (live config: `core.git:clean-force`, High) pre-empted the rule after it
    // that blocks, and `git checkout -b f && git clean -fd && rsync -a --delete
    // /s/ /d/` warned where it used to be denied.
    let mut found_past_exemption: Option<(EvaluationResult, bool)> = None;
    // Offsets where a command substitution or backtick opens, computed at most
    // once and only when some pack actually produced a safe span
    // (.agent-config-bn3e1). None means "not asked yet", not "none present".
    let mut nested_starts: Option<Vec<usize>> = None;

    for &(pack_id, pack) in &candidate_packs {
        if deadline_exceeded(deadline) || remaining_below(deadline, &crate::perf::PATTERN_MATCH) {
            return budget_answer(gave_up);
        }

        // Spans of this pack's safe patterns. Empty means "nothing safe here",
        // which is also the state when a pack is skipped wholesale below.
        let mut safe_spans: Vec<(usize, usize)> = Vec::new();

        // Check safe patterns for this pack first.
        // If a safe pattern matches, skip this pack's destructive patterns only.
        // This prevents compound command bypass where one pack's safe pattern
        // would whitelist destructive commands from other packs.
        if pack_id == "core.filesystem" {
            // core.filesystem uses rm_parse for more accurate safe pattern detection
            match rm_parse.as_ref() {
                Some(crate::packs::core::filesystem::RmParseDecision::Allow) => {
                    continue; // Safe pattern match - skip this pack
                }
                Some(crate::packs::core::filesystem::RmParseDecision::NoMatch) | None => {
                    // rm_parse didn't find rm command or wasn't computed, check safe patterns as fallback
                    if pack.matches_safe(command_for_packs) {
                        continue;
                    }
                    safe_spans =
                        crate::packs::core::filesystem::safe_rm_trap_spans(command_for_packs);
                }
                Some(crate::packs::core::filesystem::RmParseDecision::Deny(hit)) => {
                    if let Some(allow_hit) =
                        allowlists.match_rule_at_path(pack_id, hit.pattern_name, project_path)
                    {
                        if first_allowlist_hit.is_none() {
                            let span = hit.span.as_ref().map(|span| MatchSpan {
                                start: span.start,
                                end: span.end,
                            });
                            let mapped_span = span.and_then(|span| {
                                map_span_with_offset(span, normalized_offset, original_len)
                            });
                            let preview = mapped_span
                                .as_ref()
                                .map(|span| extract_match_preview(original_command, span))
                                .or_else(|| {
                                    span.as_ref()
                                        .map(|span| extract_match_preview(command_for_packs, span))
                                });
                            first_allowlist_hit = Some((
                                PatternMatch {
                                    pack_id: Some(pack_id.clone()),
                                    pattern_name: Some(hit.pattern_name.to_string()),
                                    severity: Some(hit.severity),
                                    reason: hit.reason.to_string(),
                                    source: MatchSource::Pack,
                                    matched_span: mapped_span,
                                    matched_text_preview: preview,
                                    explanation: None,
                                    suggestions: &[],
                                },
                                allow_hit.layer,
                                allow_hit.entry.reason.clone(),
                            ));
                        }
                        continue;
                    }

                    let mapped_span = hit
                        .span
                        .as_ref()
                        .map(|span| MatchSpan {
                            start: span.start,
                            end: span.end,
                        })
                        .and_then(|span| {
                            map_span_with_offset(span, normalized_offset, original_len)
                        });
                    let decision = if let Some(mapped_span) = mapped_span {
                        EvaluationResult::denied_by_pack_pattern_with_span(
                            pack_id,
                            hit.pattern_name,
                            hit.reason,
                            None,
                            hit.severity,
                            &[], // fast_match path doesn't have suggestions
                            original_command,
                            mapped_span,
                        )
                    } else {
                        EvaluationResult::denied_by_pack_pattern(
                            pack_id,
                            hit.pattern_name,
                            hit.reason,
                            None,
                            hit.severity,
                            &[], // fast_match path doesn't have suggestions
                        )
                    };

                    if decision_blocks(policy, confidence, original_command, &decision) {
                        return decision;
                    }
                    if let Some(held) = held_pack_rules.as_deref_mut() {
                        held.push((pack_id.clone(), hit.pattern_name.to_string()));
                    }
                    if pending_non_blocking.is_none() {
                        pending_non_blocking = Some(decision);
                    }
                    continue;
                }
            }
        } else if pack.matches_safe(command_for_packs) {
            // Non-core.filesystem packs: a safe pattern exempts the command it
            // covers, NOT the whole compound command. `matches_safe` asks only
            // whether a safe pattern appears somewhere in the line, so a
            // harmless `rsync --dry-run` after `&&` used to whitelist the real
            // `rsync --delete` in front of it (.agent-config-it2wk).
            safe_spans = pack.safe_spans(command_for_packs);
            if safe_spans.is_empty() && !pack.any_safe_pattern_matches_line(command_for_packs) {
                // The RegexSet fast path said a safe pattern matched but no
                // individual pattern yielded a span. Keep the old wholesale
                // skip rather than turning an unexplained disagreement into a
                // denial.
                //
                // Empty spans alone are no longer that disagreement. Safe
                // patterns are matched one command at a time, so empty also
                // means "a safe pattern matched only by reading across two
                // commands, and speaks for neither" — a real answer, and the
                // pack still has to run. Skipping the pack there turned it off
                // wholesale: `docker system prune -af && cat --dry-run` matches
                // `docker\s+.*--dry-run` as a line and no command
                // (`.agent-config-qte7t`).
                continue;
            }
            clip_safe_spans_at_nested(
                &mut safe_spans,
                nested_starts.get_or_insert_with(|| nested_execution_starts(command_for_packs)),
            );
        }

        'patterns: for pattern in &pack.destructive_patterns {
            if deadline_exceeded(deadline) || remaining_below(deadline, &crate::perf::PATTERN_MATCH)
            {
                return budget_answer(gave_up);
            }

            // All severity levels are evaluated. Whether a match denies, warns
            // or logs is the policy's answer, asked here (`policy_denies`) with
            // the same fields main.rs resolves the returned rule's mode from --
            // everywhere but the unnamed-pattern return below, which no pack
            // reaches today (every built-in and external pattern is named).

            // An exempted match does not end the search for this rule. Stopping
            // there let `rsync --dry-run --delete a b && rsync -a --delete /s/ /d/`
            // through: the dry run's match was exempt, and the real delete after
            // it was never looked at (.agent-config-35ysf).
            let mut from = 0;
            let (span, past_exemption) = loop {
                match pattern
                    .regex
                    .find_command_word_from(command_for_packs, from)
                {
                    Ok(Some((start, end))) => {
                        // One span list, read the same way on every pass. It used
                        // to be two: each pattern's FIRST match until a match had
                        // been exempted, then every match for the rest of the line,
                        // because the second of two dry runs needs a span of its own
                        // (`.agent-config-35ysf`). That split made the verdict depend
                        // on the order of unrelated commands — a pattern that matched
                        // an earlier harmless command left the command being judged
                        // with no span at all, and `from == 0` is exactly when a
                        // destructive match in a LATER command is judged
                        // (`.agent-config-nlid7`).
                        //
                        // 35ysf kept first-match-only because every span from the
                        // start let a wide safe pattern's later match
                        // (`docker\s+(?:inspect|logs)\s+.*\btraefik\b` reaching past
                        // `; docker kill traefik`) exempt a command the first match
                        // left denied. A span can no longer reach past the command it
                        // starts in (`.agent-config-qte7t`), so a later match exempts
                        // only its own command and those lines stay denied.
                        //
                        // A match found past an exemption is still held until the
                        // first search is done (`found_past_exemption`), so it cannot
                        // pre-empt a rule after it.
                        let spans = safe_spans.as_slice();
                        // A safe pattern covers this match only if the match
                        // STARTS inside it. Containment of the whole span is too
                        // strict: in `rsync --dry-run -a --delete src dst` the safe
                        // match ends at `--dry-run` while the destructive one runs
                        // on to `--delete`, and that command is genuinely safe. The
                        // start is the command word, so this asks "is the command
                        // this safe pattern matched the same command that is about
                        // to be blocked".
                        // A match that reaches from outside a command
                        // substitution into one is not the command this safe
                        // pattern spoke for (.agent-config-bn3e1).
                        let exemption = spans.iter().find(|&&(safe_start, safe_end)| {
                            start >= safe_start && start < safe_end
                        });
                        let Some(&(_, safe_end)) = exemption else {
                            break (MatchSpan { start, end }, from > 0);
                        };
                        // Resume where the safe span ends, not where the destructive
                        // match ends: a destructive regex that runs across `&&`
                        // (core.git's `git\s+(?:\S+\s+)*`) ends past the real
                        // command after it. Any match starting inside the span is
                        // exempt by the same test. `safe_end > start >= from`, so
                        // every pass moves forward and `from` is never 0 again.
                        from = safe_end;
                        // Every resume restarts a full command-word scan over
                        // what is left of the line, so a line with N exempted
                        // matches costs O(N x len) INSIDE this one pattern.
                        // Nothing between the top of `'patterns` and the next
                        // pattern reads the clock, so without this check a long
                        // safe prefix runs arbitrarily far past the hook budget:
                        // 2.43 s measured against a 50 ms deadline with the
                        // clock reaching this function but this check deleted,
                        // and 2,816 ms against the 200 ms built-in budget on the
                        // release binary when the reviewer first found it, 18.5x
                        // the same bytes in the other order (.agent-config-q7zym,
                        // .agent-config-uyc9l cold review MAJOR 2). The deadline
                        // is the hook's
                        // whole answer time, and main.rs turns a budget skip
                        // into a deny (.agent-config-9ky33), so stopping here is
                        // fail-closed -- what is NOT fail-closed is blowing past
                        // the timeout and letting the harness abandon the hook.
                        if deadline_exceeded(deadline)
                            || remaining_below(deadline, &crate::perf::PATTERN_MATCH)
                        {
                            return budget_answer(gave_up);
                        }
                    }
                    Ok(None) => continue 'patterns,
                    // The engine gave up before answering (fancy_regex's backtrack
                    // limit). For a pattern that blocks, unknown has to deny: read
                    // as "no match", a command crafted to exhaust the limit got
                    // through (.agent-config-ryyfo). The denial waits until every
                    // other pattern has run, so a real match elsewhere in the
                    // command is the rule that gets named. There is no match
                    // location, so no safe span can be shown to cover it.
                    Err(_) => {
                        let allowlisted = pattern.name.is_some_and(|name| {
                            allowlists
                                .match_rule_at_path(pack_id, name, project_path)
                                .is_some()
                        });
                        // Keep the first one the policy denies: a rule it only
                        // warns on that gave up first must not decide for one it
                        // denies that gave up later.
                        let denies = policy_denies_rule(policy, pack_id, pattern);
                        let outranks =
                            gave_up.is_none_or(|(_, _, held_denies)| denies && !held_denies);
                        if !allowlisted && outranks {
                            gave_up = Some((pack_id, pattern, denies));
                        }
                        continue 'patterns;
                    }
                }
            };

            // A real match that would only warn or log must not stand in for a
            // search that gave up on a rule that blocks: the hook would allow a
            // command the unknown rule might have stopped (.agent-config-ryyfo).
            // A match found past an exemption decides nothing here; it is held.
            if let Some((held_pack, held, held_denies)) = gave_up.filter(|_| !past_exemption) {
                if held_denies && !policy_denies_rule(policy, pack_id, pattern) {
                    return denied_because_search_gave_up(held_pack, held);
                }
            }

            let reason = pattern.reason;
            let mapped_span = map_span_with_offset(span, normalized_offset, original_len);
            let preview = mapped_span
                .as_ref()
                .map(|span| extract_match_preview(original_command, span))
                .or_else(|| Some(extract_match_preview(command_for_packs, &span)));

            // Allowlist check: only applies when we have a stable match identity (named pattern).
            if let Some(pattern_name) = pattern.name {
                if let Some(hit) =
                    allowlists.match_rule_at_path(pack_id, pattern_name, project_path)
                {
                    if first_allowlist_hit.is_none() {
                        first_allowlist_hit = Some((
                            PatternMatch {
                                pack_id: Some(pack_id.clone()),
                                pattern_name: Some(pattern_name.to_string()),
                                severity: Some(pattern.severity),
                                reason: reason.to_string(),
                                source: MatchSource::Pack,
                                matched_span: mapped_span,
                                matched_text_preview: preview,
                                explanation: pattern.explanation.map(str::to_string),
                                suggestions: pattern.suggestions,
                            },
                            hit.layer,
                            hit.entry.reason.clone(),
                        ));
                    }

                    // Bypass only this rule and keep evaluating other rules/packs.
                    continue;
                }

                let decision = if let Some(mapped_span) = mapped_span {
                    EvaluationResult::denied_by_pack_pattern_with_span(
                        pack_id,
                        pattern_name,
                        reason,
                        pattern.explanation,
                        pattern.severity,
                        pattern.suggestions,
                        original_command,
                        mapped_span,
                    )
                } else {
                    EvaluationResult::denied_by_pack_pattern(
                        pack_id,
                        pattern_name,
                        reason,
                        pattern.explanation,
                        pattern.severity,
                        pattern.suggestions,
                    )
                };

                let denies = decision_blocks(policy, confidence, original_command, &decision);
                // Only the first match held comes back, so a caller that must
                // know them all is told each one here: Tier 2.5's twin check
                // on `git reset --hard origin/main $(rm -rf ./build)` got back
                // rm-rf-general alone, never the warned reset-hard, and
                // `heredoc.bash.git_reset_hard` denied the node
                // (.agent-config-dcg-tier25-single-inner-verdict-jxl8n).
                if !denies {
                    if let Some(held) = held_pack_rules.as_deref_mut() {
                        held.push((pack_id.clone(), pattern_name.to_string()));
                    }
                }
                if past_exemption {
                    hold_first_blocking(&mut found_past_exemption, decision, denies);
                    continue;
                }

                if denies {
                    return decision;
                }

                // Keep the first warn/log match to report if nothing blocks, and
                // carry on looking for a rule that does.
                if pending_non_blocking.is_none() {
                    pending_non_blocking = Some(decision);
                }
                continue;
            }

            let decision = if let Some(mapped_span) = mapped_span {
                EvaluationResult::denied_by_pack_with_span(
                    pack_id,
                    reason,
                    pattern.explanation,
                    original_command,
                    mapped_span,
                )
            } else {
                EvaluationResult::denied_by_pack(pack_id, reason, pattern.explanation)
            };

            if past_exemption {
                let denies = decision_blocks(policy, confidence, original_command, &decision);
                hold_first_blocking(&mut found_past_exemption, decision, denies);
                continue;
            }

            // An unnamed pattern has no rule id, so `[policy.rules]` cannot
            // name it and only a pack or global override could downgrade it.
            // No pack reaches this: `destructive_pattern!`'s two-argument form
            // is unused, and external packs always carry a name.
            return decision;
        }
    }

    // A match found past an exemption outranks what the first search held only
    // when the policy denies its rule and not theirs; otherwise the first
    // search's answer stands, as it did before searching on existed.
    if found_past_exemption
        .as_ref()
        .is_some_and(|(_, denies)| *denies)
        && gave_up.is_none_or(|(_, _, held_denies)| !held_denies)
    {
        if let Some((decision, _)) = found_past_exemption {
            return decision;
        }
    }

    // A search gave up and no other pattern matched: still a denial, told
    // as what it is rather than as the rule's finding (.agent-config-ryyfo).
    if let Some((pack_id, pattern, _)) = gave_up {
        return denied_because_search_gave_up(pack_id, pattern);
    }

    // Nothing blocked, so the warn/log match held above is the answer after all.
    if let Some(decision) = pending_non_blocking {
        return decision;
    }

    // Only a warn/log match past an exemption was found.
    if let Some((decision, _)) = found_past_exemption {
        return decision;
    }

    if let Some((matched, layer, reason)) = first_allowlist_hit {
        return EvaluationResult::allowed_by_allowlist(matched, layer, reason);
    }

    EvaluationResult::allowed()
}

/// Evaluate a command with legacy pattern support using precompiled overrides.
///
/// This version includes legacy `SAFE_PATTERNS` and `DESTRUCTIVE_PATTERNS` checking.
/// It's intended to be used by the main hook entrypoint until the legacy patterns
/// are migrated to the pack system (git_safety_guard-99e.3.4).
///
/// # Arguments
///
/// * `command` - The raw command string to evaluate
/// * `config` - Loaded configuration with pack settings
/// * `enabled_keywords` - Keywords from enabled packs for quick rejection
/// * `compiled_overrides` - Precompiled config overrides (avoids per-command regex compilation)
/// * `safe_patterns` - Legacy safe patterns (whitelist)
/// * `destructive_patterns` - Legacy destructive patterns (blacklist)
///
/// # Type Parameters
///
/// This function accepts any types that implement pattern matching:
/// * `S` - Safe pattern type with `is_match` method returning `bool`
/// * `D` - Destructive pattern type with `is_match` method returning `bool` and `reason` method
///
/// `[packs] custom_paths` packs are not evaluated; see [`evaluate_command`].
#[allow(clippy::too_many_lines)]
pub fn evaluate_command_with_legacy<S, D>(
    command: &str,
    config: &Config,
    enabled_keywords: &[&str],
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    safe_patterns: &[S],
    destructive_patterns: &[D],
) -> EvaluationResult
where
    S: LegacySafePattern,
    D: LegacyDestructivePattern,
{
    // Empty commands are allowed (no-op)
    if command.is_empty() {
        return EvaluationResult::allowed();
    }

    // Step 1: Check precompiled allow overrides first
    if compiled_overrides.check_allow(command) {
        return EvaluationResult::allowed();
    }

    // Step 1.5: Check allow-once overrides (may be superseded by config blocklist).
    let allow_once = allow_once_match(command, None);

    // Step 2: Check precompiled block overrides
    if let Some(reason) = compiled_overrides.check_block(command) {
        if allow_once
            .as_ref()
            .is_some_and(|entry| entry.force_allow_config)
        {
            return EvaluationResult::allowed();
        }
        return EvaluationResult::denied_by_config(reason.to_string());
    }

    if allow_once.is_some() {
        return EvaluationResult::allowed();
    }

    // Step 2.5: Pre-calculate ordered packs for heredoc recursion (and later use)
    // Built-in packs only, like `evaluate_command`: with caller-supplied
    // quick-reject keywords, custom packs would fire only by accident
    // (.agent-config-zpo5q).
    let enabled_packs: HashSet<String> = config.enabled_pack_ids();
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY.build_enabled_keyword_index(&ordered_packs);

    // Step 3: Heredoc / inline-script detection (Tier 1/2/3, fail-open).
    // See `evaluate_command` for detailed rationale.
    let heredoc_settings = config.heredoc_settings();
    let mut precomputed_sanitized = None;
    let mut heredoc_allowlist_hit: Option<(PatternMatch, AllowlistLayer, String)> = None;
    // A heredoc match the policy does not deny, held so the outer command is
    // still scanned (.agent-config-dcg-heredoc-policy-warn-hides-outer-fxck7).
    let mut heredoc_pending: Option<EvaluationResult> = None;
    let project_path = resolve_project_path(&heredoc_settings, None);
    let project_path = project_path.as_deref();
    if heredoc_settings.enabled && check_triggers(command) == TriggerResult::Triggered {
        let sanitized = sanitize_for_pattern_matching(command);
        let sanitized_str = sanitized.as_ref();
        let should_scan = if matches!(sanitized, std::borrow::Cow::Owned(_)) {
            check_triggers(sanitized_str) == TriggerResult::Triggered
        } else {
            true
        };
        precomputed_sanitized = Some(sanitized);

        if should_scan {
            let context = HeredocEvaluationContext {
                allowlists,
                heredoc_settings: &heredoc_settings,
                project_path,
                deadline: None,
                enabled_keywords,
                ordered_packs: &ordered_packs,
                keyword_index: keyword_index.as_ref(),
                compiled_overrides,
                policy: config.policy(),
                confidence: &config.confidence,
                allow_once_audit: None,
            };
            if let Some(blocked) = evaluate_heredoc(
                command,
                context,
                &mut heredoc_allowlist_hit,
                &mut heredoc_pending,
            ) {
                return blocked;
            }
        }
    }

    // Step 4: Quick rejection - if no relevant keywords, allow immediately
    if pack_aware_quick_reject(command, enabled_keywords) {
        if let Some(pending) = heredoc_pending {
            return pending;
        }
        if let Some((matched, layer, reason)) = heredoc_allowlist_hit {
            return EvaluationResult::allowed_by_allowlist(matched, layer, reason);
        }
        return EvaluationResult::allowed();
    }

    // Step 5: False-positive immunity - strip known-safe string arguments (commit messages, search
    // patterns, issue descriptions, etc.) so dangerous substrings inside data do not trigger
    // blocking.
    //
    // Also normalize the command here (Step 6) and reuse for pattern matching.
    // pack_aware_quick_reject_with_normalized returns both the quick-reject decision
    // and the normalized command, avoiding duplicate normalization.
    let sanitized = precomputed_sanitized.unwrap_or_else(|| sanitize_for_pattern_matching(command));
    let command_for_match = sanitized.as_ref();

    // Use the optimized version that returns both decision and normalized form.
    let (quick_reject, normalized) =
        pack_aware_quick_reject_with_normalized(command_for_match, enabled_keywords);
    if matches!(sanitized, std::borrow::Cow::Owned(_)) && quick_reject {
        if let Some(pending) = heredoc_pending {
            return pending;
        }
        if let Some((matched, layer, reason)) = heredoc_allowlist_hit {
            return EvaluationResult::allowed_by_allowlist(matched, layer, reason);
        }
        return EvaluationResult::allowed();
    }

    // Step 7: Check legacy safe patterns (whitelist, reusing normalized from quick-reject)
    for pattern in safe_patterns {
        if pattern.is_match(&normalized) {
            // As at the command allowlist in `evaluate_at_path_impl`: this
            // check never reached a heredoc match before, so it does not now.
            if let Some(pending) = heredoc_pending {
                return pending;
            }
            return EvaluationResult::allowed();
        }
    }

    let normalized_offset = compute_normalized_offset(command_for_match, &normalized);
    let original_len = command.len();

    // Step 8: Check legacy destructive patterns (blacklist)
    for pattern in destructive_patterns {
        if let Some(span) = pattern.find_span(&normalized) {
            if let Some(mapped_span) = map_span_with_offset(span, normalized_offset, original_len) {
                return EvaluationResult::denied_by_legacy_with_span(
                    pattern.reason(),
                    command,
                    mapped_span,
                );
            }
            return EvaluationResult::denied_by_legacy(pattern.reason());
        }
        // No span is not the same as no match: an implementor may not report
        // spans, and a search that gave up has none (.agent-config-ryyfo).
        if pattern.is_match(&normalized) {
            return EvaluationResult::denied_by_legacy(pattern.reason());
        }
    }

    // Step 9: Check enabled packs with allowlist override semantics.
    // Note: Legacy function doesn't receive project_path - path-aware allowlisting not available here
    let result = evaluate_packs_with_allowlists(
        &normalized,
        &normalized,
        command_for_match,
        command,
        &ordered_packs,
        allowlists,
        keyword_index.as_ref(),
        config.policy(),
        &config.confidence,
        None,
        None, // project_path: legacy function, path-aware allowlisting unavailable
        None,
    );
    answer_after_pack_scan(
        result,
        heredoc_pending,
        heredoc_allowlist_hit,
        config.policy(),
        &config.confidence,
        command,
    )
}
/// Context for heredoc evaluation to avoid too many arguments.
#[derive(Clone, Copy)]
struct HeredocEvaluationContext<'a> {
    allowlists: &'a LayeredAllowlist,
    heredoc_settings: &'a crate::config::HeredocSettings,
    project_path: Option<&'a Path>,
    deadline: Option<&'a Deadline>,
    enabled_keywords: &'a [&'a str],
    ordered_packs: &'a [String],
    keyword_index: Option<&'a crate::packs::EnabledKeywordIndex>,
    compiled_overrides: &'a crate::config::CompiledOverrides,
    policy: &'a PolicyConfig,
    confidence: &'a crate::config::ConfidenceConfig,
    allow_once_audit: Option<&'a crate::pending_exceptions::AllowOnceAuditConfig<'a>>,
}

#[allow(clippy::too_many_lines)]
fn evaluate_heredoc(
    command: &str,
    context: HeredocEvaluationContext<'_>,
    first_allowlist_hit: &mut Option<(PatternMatch, AllowlistLayer, String)>,
    held_non_denying: &mut Option<EvaluationResult>,
) -> Option<EvaluationResult> {
    if deadline_exceeded(context.deadline)
        || remaining_below(context.deadline, &crate::perf::FULL_HEREDOC_PIPELINE)
    {
        return Some(EvaluationResult::allowed_due_to_budget());
    }

    // Check command-level allowlist before any extraction.
    // This allows users to whitelist entire commands (e.g., "./scripts/approved.sh").
    if let Some(ref content_allowlist) = context.heredoc_settings.content_allowlist {
        if let Some(matched_cmd) = content_allowlist.is_command_allowlisted(command) {
            tracing::debug!(matched_command = matched_cmd, "heredoc command allowlisted");
            // Command is allowlisted - skip all heredoc analysis
            return None;
        }
    }

    // Extraction's clock is the evaluation deadline, not `[heredoc] timeout_ms`
    // (see `sub_step_budget`). Rounded up to whole milliseconds, so a timeout
    // still means the deadline has passed.
    let deadline_bounded_extraction_limits = crate::heredoc::ExtractionLimits {
        timeout_ms: u64::try_from(
            sub_step_budget(context.deadline)
                .as_nanos()
                .div_ceil(1_000_000),
        )
        .unwrap_or(u64::MAX),
        ..context.heredoc_settings.limits
    };
    let (contents, fallback_needed, unread, over_cap) =
        match extract_content(command, &deadline_bounded_extraction_limits) {
            ExtractionResult::Extracted(contents) => (contents, false, None, false),
            ExtractionResult::NoContent => return None,
            ExtractionResult::Skipped(reasons) => {
                let is_timeout = reasons
                    .iter()
                    .any(|r| matches!(r, SkipReason::Timeout { .. }));

                let strict_timeout = is_timeout && !context.heredoc_settings.fallback_on_timeout;
                let strict_other = !is_timeout && !context.heredoc_settings.fallback_on_parse_error;
                if strict_timeout || strict_other {
                    let summary = reasons
                        .iter()
                        .map(std::string::ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ");
                    let reason = if strict_timeout {
                        format!(
                            "Embedded code blocked: extraction exceeded timeout and \
                         fallback_on_timeout=false ({summary})"
                        )
                    } else {
                        format!(
                            "Embedded code blocked: extraction skipped and \
                         fallback_on_parse_error=false ({summary})"
                        )
                    };
                    return Some(EvaluationResult::denied_by_legacy(&reason));
                }

                // Fallback check: content went unread, so run the rudimentary
                // substring check for critical patterns over the raw command.
                //
                // Keyed on "anything was skipped", never on a list of reasons.
                // This previously named only `ExceededSizeLimit`, so a count
                // limit, a line limit or binary content skipped the check that
                // exists for precisely this case, and a new `SkipReason` variant
                // would have been missed the same way (`.agent-config-1227x`).
                if !reasons.is_empty() {
                    if let Some(blocked) = check_fallback_patterns(command) {
                        return Some(blocked);
                    }
                }

                return None;
            }
            ExtractionResult::Partial {
                extracted,
                skipped,
                unread,
            } => {
                // Check strict mode settings for skipped items
                let is_timeout = skipped
                    .iter()
                    .any(|r| matches!(r, SkipReason::Timeout { .. }));

                let strict_timeout = is_timeout && !context.heredoc_settings.fallback_on_timeout;
                let strict_other = !is_timeout && !context.heredoc_settings.fallback_on_parse_error;
                if strict_timeout || strict_other {
                    let summary = skipped
                        .iter()
                        .map(std::string::ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ");
                    let reason = if strict_timeout {
                        format!(
                            "Embedded code blocked: extraction exceeded timeout (partial) and \
                         fallback_on_timeout=false ({summary})"
                        )
                    } else {
                        format!(
                            "Embedded code blocked: extraction partial and \
                         fallback_on_parse_error=false ({summary})"
                        )
                    };
                    return Some(EvaluationResult::denied_by_legacy(&reason));
                }

                // We have partial content. Analyze what we extracted first (high
                // fidelity). Then, because the rest went UNREAD, run the fallback
                // check over the whole raw command -- whatever the reason was.
                let fallback_needed = !skipped.is_empty();
                let over_cap = skipped
                    .iter()
                    .any(|r| matches!(r, SkipReason::ExceededHeredocLimit { .. }));

                (extracted, fallback_needed, unread, over_cap)
            }
            ExtractionResult::Failed(err) => {
                if !context.heredoc_settings.fallback_on_parse_error {
                    let reason = format!(
                        "Embedded code blocked: extraction failed and \
                     fallback_on_parse_error=false ({err})"
                    );
                    return Some(EvaluationResult::denied_by_legacy(&reason));
                }

                return None;
            }
        };

    // A here-string or heredoc operator spelled INSIDE a body that is already
    // inert is prose, not a command. `extract_herestrings` and
    // `extract_heredocs` both scan the raw command with `captures_iter`, so a
    // commit message, a spec or a test fixture that merely QUOTES a here-string
    // pipeline yields a second ExtractedContent whose "receiver" is whatever
    // English word happens to precede the operator. That entry then fails the
    // veto set on its own terms and denies a command whose real receiver is
    // `cat` -- the exact documentation-text false positive spec 333 exists to
    // prevent (`.agent-config-v5f37`, measured 2026-09-05 on two real commits).
    //
    // Scoped by INERTNESS, not by nesting alone: when the enclosing body really
    // does reach an interpreter, the text inside it really is code and the
    // nested entry must still be judged. That is the `| bash` control in
    // tests/repro_heredoc_nested_operator_in_prose.rs.
    //
    // Keyed on where the nested operator STARTS, not on containing it whole.
    // A quoted here-string stays inside the body it is written in, which is why
    // whole-range containment held for `.agent-config-v5f37`. A quoted HEREDOC
    // does not: `find_heredoc_terminator` gives its body the first line equal to
    // its delimiter, and prose quoting `<<'EOF'` inside a body that ITSELF ends
    // at `EOF` gets the enclosing terminator. Measured on the real commit
    // message of dcg 71b04bbd: the nested entry is 245..1092 while the body that
    // encloses its operator is 18..1088, so `end <= span.end` was false by four
    // bytes and a commit message denied by `core.filesystem:rm-rf-general`
    // (`.agent-config-dcg-captured-commit-message-fp-8dczm`). An operator spelled
    // inside data is prose wherever dcg then thinks its body ends.
    //
    // Nothing real is lost by the wider key: text after the enclosing
    // terminator is a live command line that the pack scan reads on its own,
    // and the fallback sweep still reads whatever this skip left unjudged.
    //
    // Reuses `heredoc_body_is_inert` rather than asking a new question, so the
    // veto set keeps the single reader `.agent-config-c29fn` gave it.
    // The `max_heredocs` cap bounds the per-language AST pass. It used to end
    // the READING as well: a construct past it met only the fallback sweep, a
    // short fixed list with no `git clean` in it, so ten harmless
    // here-strings in front of `bash <<< 'git clean -fdx'` allowed what the
    // payload alone denies by core.git:clean-force
    // (`.agent-config-dcg-cap-overflow-fallback-lacks-packs-nvs11`). So the
    // constructs past the cap are located again, and the loop below gives each
    // everything but the AST pass: the inert and nested-in-inert skips, and
    // for shell content the Tier 2.5 pack reading. They join no judged span,
    // so the sweep still reads their text exactly as it did.
    let (contents, overflow_from) = if over_cap {
        with_constructs_past_the_cap(
            command,
            context.deadline,
            deadline_bounded_extraction_limits,
            contents,
        )
    } else {
        let capped = contents.len();
        (contents, capped)
    };

    let inert_body_spans: Vec<(usize, std::ops::Range<usize>)> = contents
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            crate::heredoc::heredoc_body_is_inert(
                command,
                c.target_command.as_deref(),
                c.byte_range.start,
                c.byte_range.end,
            )
        })
        .filter_map(|(i, c)| c.content_range.clone().map(|range| (i, range)))
        .collect();

    // The byte ranges of content that actually REACHED the matchers, in the raw
    // command's coordinates. The fallback sweep at the bottom of this function
    // exists for text nobody read, so it must not read these.
    //
    // Collected here, inside the loop, and not from `contents`: extraction and
    // judgement are different events. Six `continue`s below drop an extracted
    // entry before any matcher sees it (a disabled language, a content
    // allowlist hit, an inert receiver, a nested-in-inert span, a budget stop,
    // an AST match error). Masking one of those would be a fail-open -- the
    // sweep would stop reading a body that nothing else read either
    // (`.agent-config-dcg-fallback-scans-judged-content-zc6tb`).
    let mut judged_spans: Vec<std::ops::Range<usize>> = Vec::new();

    'contents: for (index, content) in contents.iter().enumerate() {
        if inert_body_spans.iter().any(|(owner, span)| {
            *owner != index
                && span.start <= content.byte_range.start
                && content.byte_range.start < span.end
        }) {
            tracing::trace!(
                target_command = ?content.target_command,
                byte_range = ?content.byte_range,
                "Skipping content spelled inside an inert heredoc body"
            );
            continue;
        }

        if deadline_exceeded(context.deadline)
            || remaining_below(context.deadline, &crate::perf::FULL_HEREDOC_PIPELINE)
        {
            // Past the cap, running out is not an allow: nothing here was read
            // before this reader existed, and the sweep below still reads it.
            // Returning the budget allow would let padding buy one.
            if index >= overflow_from {
                break;
            }
            return Some(EvaluationResult::allowed_due_to_budget());
        }

        if let Some(allowed) = &context.heredoc_settings.allowed_languages {
            if !allowed.contains(&content.language) {
                continue;
            }
        }

        // Check content-level allowlist before AST matching.
        // This allows users to whitelist specific patterns or content hashes.
        if let Some(ref content_allowlist) = context.heredoc_settings.content_allowlist {
            if let Some(hit) = content_allowlist.is_content_allowlisted(
                &content.content,
                content.language,
                context.project_path,
            ) {
                tracing::debug!(
                    hit_kind = hit.kind.label(),
                    matched = hit.matched,
                    reason = hit.reason,
                    "heredoc content allowlisted"
                );
                // Content is allowlisted - skip AST matching for this heredoc
                continue;
            }
        }

        // Skip ALL heredoc content analysis if the target command is non-executing.
        // Commands like `cat`, `tee`, `grep`, etc. just output the heredoc content
        // as data - they don't execute it as code. This prevents false positives
        // where documentation text containing dangerous command examples is blocked.
        // READER 3 of `heredoc_body_is_inert`, and the one the binary actually
        // answers with for here-strings. `mask_non_executing_heredocs` is not
        // the oracle here: a here-string's content reaches the matcher through
        // extraction, not through the masked command text, so a fix applied
        // only at the two masking sites left `{ cat <<<'...'; } | bash`
        // ALLOWing while its unit test passed green (`.agent-config-41wu8`).
        // That is why the veto set is one function and not three copies
        // (`.agent-config-c29fn`).
        if crate::heredoc::heredoc_body_is_inert(
            command,
            content.target_command.as_deref(),
            content.byte_range.start,
            content.byte_range.end,
        ) {
            tracing::trace!(
                target_command = ?content.target_command,
                "Skipping heredoc content analysis for non-executing target"
            );
            continue; // Skip to next extracted content - this heredoc is just data
        }

        // Tier 2.5: Recursive Shell Analysis
        // If content is Bash, extract inner commands and feed them back to the full evaluator.
        // This ensures that `kubectl`, `docker`, etc. inside heredocs are checked against their packs.
        // Each held inner denial: the start of its command node in the content,
        // the rule its evaluation returned, and every pack match its pack scan
        // held (.agent-config-dcg-tier25-single-inner-verdict-jxl8n). The AST
        // pass below leaves alone a bash match on that node that RESTATES one
        // of them (`bash_rule_restates`):
        // `heredoc.bash.git_reset_hard` would otherwise deny, under a rule the
        // policy never named, the `git reset --hard` it chose to warn on. The
        // twin is left alone even when the policy does name it: a deny on the
        // bash rule beside a warn on its pack rule contradicts itself. Any
        // other match decides, on the same node or not: in
        // `rm -r /srv/data $(git stash drop)` the held rule is stash-drop, and
        // `heredoc.bash.rm_r` still denies.
        let mut held_inner_rules: Vec<(usize, String, String)> = Vec::new();
        if content.language == crate::heredoc::ScriptLanguage::Bash {
            let inner_commands = crate::heredoc::extract_shell_commands(&content.content);
            for inner in inner_commands {
                if deadline_exceeded(context.deadline) {
                    if index >= overflow_from {
                        break 'contents;
                    }
                    return Some(EvaluationResult::allowed_due_to_budget());
                }

                let mut held_pack_rules: Vec<(String, String)> = Vec::new();
                let result = evaluate_at_path_impl(
                    AllowOnceSource::Ambient,
                    &inner.text,
                    context.enabled_keywords,
                    context.ordered_packs,
                    context.keyword_index,
                    context.compiled_overrides,
                    context.allowlists,
                    context.heredoc_settings,
                    context.policy,
                    context.confidence,
                    context.allow_once_audit,
                    context.project_path,
                    context.deadline,
                    Some(&mut held_pack_rules),
                );

                if result.is_denied() {
                    // The rules behind the inner denial, read before the
                    // relabel: the one it returned, which a held nested
                    // heredoc match can stand in for, and every pack match the
                    // node's scan held.
                    let held_rules: Vec<(usize, String, String)> = result
                        .pattern_info
                        .as_ref()
                        .and_then(|info| Some((info.pack_id.clone()?, info.pattern_name.clone()?)))
                        .into_iter()
                        .chain(held_pack_rules)
                        .map(|(pack_id, pattern_name)| (inner.start, pack_id, pattern_name))
                        .collect();
                    // Propagate denial, wrapping the reason context
                    let found = if let Some(mut info) = result.pattern_info {
                        info.reason = format!(
                            "Embedded shell command blocked: {} (line {} of heredoc)",
                            info.reason, inner.line_number
                        );
                        // Mark as heredoc source — but never for an explicit
                        // block. A ConfigOverride or LegacyPattern denial
                        // carries no pack_id, pattern_name or severity, so
                        // relabelling it HeredocAst sends main.rs into
                        // `resolve_mode(None, None, None)`, which returns
                        // `[policy] default_mode`. Under `default_mode =
                        // "warn"` that turned `bash -c 'terraform destroy'`
                        // into a warning while the unwrapped command denied
                        // (.agent-config-dcg-tier25-relabels-config-denials-4mnqi).
                        if !matches!(
                            info.source,
                            MatchSource::ConfigOverride | MatchSource::LegacyPattern
                        ) {
                            info.source = MatchSource::HeredocAst;
                        }
                        if let Some(span) = info.matched_span {
                            if let Some(mapped_inner) =
                                map_heredoc_span(command, content, inner.start, inner.end)
                            {
                                let mapped = MatchSpan {
                                    start: mapped_inner.start.saturating_add(span.start),
                                    end: mapped_inner.start.saturating_add(span.end),
                                };
                                if mapped.end <= command.len() {
                                    info.matched_span = Some(mapped);
                                    info.matched_text_preview =
                                        Some(extract_match_preview(command, &mapped));
                                } else {
                                    info.matched_span = None;
                                }
                            } else {
                                info.matched_span = None;
                            }
                        }

                        EvaluationResult {
                            decision: EvaluationDecision::Deny,
                            pattern_info: Some(info),
                            allowlist_override: None,
                            effective_mode: Some(crate::packs::DecisionMode::Deny),
                            skipped_due_to_budget: false,
                            branch_context: None,
                        }
                    } else {
                        result
                    };

                    // As for the AST matches below: returning a denial the
                    // policy only warns on ended the evaluation, so
                    // `bash -c 'git reset --hard && git stash clear'` warned
                    // and ran the stash clear
                    // (.agent-config-dcg-heredoc-policy-warn-hides-outer-fxck7).
                    if heredoc_denial_blocks(&context, command, &found) {
                        return Some(found);
                    }
                    held_inner_rules.extend(held_rules);
                    if held_non_denying.is_none() {
                        *held_non_denying = Some(found);
                    }
                }
            }
        }

        // Past the cap: no AST pass -- the one cost the cap exists to bound --
        // and no judged span, so the sweep below still reads this text.
        if index >= overflow_from {
            continue;
        }

        let matches = match DEFAULT_MATCHER.find_matches_within(
            &content.content,
            content.language,
            sub_step_budget(context.deadline),
        ) {
            Ok(matches) => matches,
            Err(err) => {
                let is_timeout = matches!(err, crate::ast_matcher::MatchError::Timeout { .. });
                let strict_timeout = is_timeout && !context.heredoc_settings.fallback_on_timeout;
                let strict_other = !is_timeout && !context.heredoc_settings.fallback_on_parse_error;
                if strict_timeout || strict_other {
                    let reason = format!(
                        "Embedded code blocked: AST matching error with strict fallback \
                         configuration ({err})"
                    );
                    return Some(EvaluationResult::denied_by_legacy(&reason));
                }

                // A timeout means the deadline is spent, and the next deadline
                // check (loop top, or after `evaluate_heredoc`) denies it.
                continue;
            }
        };

        // No budget check here: the matches are already found, and judging
        // them costs nothing. Dropping a found rule for a budget denial told
        // the agent "could not finish evaluating — use allow-once" about a
        // command dcg had just matched.
        for m in matches {
            let (pack_id, pattern_name) = split_ast_rule_id(&m.rule_id);
            if held_inner_rules
                .iter()
                .any(|(node_start, held_pack, held_pattern)| {
                    *node_start == m.start
                        && bash_rule_restates(&pack_id, &pattern_name, held_pack, held_pattern)
                })
            {
                continue;
            }

            let denies =
                policy_denies_ast_match(context.policy, &pack_id, &pattern_name, m.severity);

            // The old skip, narrowed by asking the policy first. Dropping a
            // match on severity alone meant a `[policy.rules]` deny on a
            // Medium heredoc rule could never block anything: the match was
            // gone before the mode was ever resolved
            // (.agent-config-dcg-heredoc-policy-warn-hides-outer-fxck7).
            if !denies && !m.severity.blocks_by_default() {
                continue;
            }

            if let Some(hit) = context.allowlists.match_rule(&pack_id, &pattern_name) {
                if first_allowlist_hit.is_none() {
                    let reason = format_heredoc_denial_reason(content, &m, &pack_id, &pattern_name);
                    let mapped_span = map_heredoc_span(command, content, m.start, m.end);
                    *first_allowlist_hit = Some((
                        PatternMatch {
                            pack_id: Some(pack_id),
                            pattern_name: Some(pattern_name),
                            severity: Some(ast_severity_to_pack_severity(m.severity)),
                            reason,
                            source: MatchSource::HeredocAst,
                            matched_span: mapped_span,
                            matched_text_preview: Some(m.matched_text_preview),
                            explanation: None,
                            suggestions: &[],
                        },
                        hit.layer,
                        hit.entry.reason.clone(),
                    ));
                }
                continue;
            }

            let reason = format_heredoc_denial_reason(content, &m, &pack_id, &pattern_name);
            let mapped_span = map_heredoc_span(command, content, m.start, m.end);
            let found = EvaluationResult {
                decision: EvaluationDecision::Deny,
                pattern_info: Some(PatternMatch {
                    pack_id: Some(pack_id),
                    pattern_name: Some(pattern_name),
                    severity: Some(ast_severity_to_pack_severity(m.severity)),
                    reason,
                    source: MatchSource::HeredocAst,
                    matched_span: mapped_span,
                    matched_text_preview: Some(m.matched_text_preview),
                    explanation: None,
                    suggestions: &[],
                }),
                allowlist_override: None,
                effective_mode: Some(crate::packs::DecisionMode::Deny),
                skipped_due_to_budget: false,
                branch_context: None,
            };

            // The hook denies this rule: it decides, and the search ends here
            // as it always has.
            if heredoc_denial_blocks(&context, command, &found) {
                return Some(found);
            }

            // The policy only warns it. Returning it here ended the whole
            // evaluation before the OUTER command was ever scanned, so
            // `python3 -c "shutil.rmtree(...)" && git stash clear` warned
            // about the rmtree and ran the stash clear. Hold it, exactly as
            // the pack loop holds `pending_non_blocking`, and let a rule the
            // policy denies decide (.agent-config-dcg-heredoc-policy-warn-hides-outer-fxck7).
            // The fallback below does not re-read it as "unjudged": this
            // content's range joins `judged_spans` once its matches are judged.
            if held_non_denying.is_none() {
                *held_non_denying = Some(found);
            }
        }

        // Every match for this content has been judged and none of them ended
        // the evaluation, so the sweep has nothing left to add about it. A
        // `content_range` of None means the body could not be located in the
        // raw command; then nothing is masked and the sweep still reads it,
        // which is the fail-closed side of the uncertainty.
        if let Some(range) = content.content_range.clone() {
            judged_spans.push(range);
        }
    }

    if fallback_needed {
        // The sweep is the reader of last resort for text nobody read. OUTER
        // command text is not that text: the pack scan judges it under
        // `[policy.rules]` a few steps from here, so denying it here as
        // "Unjudged command content" -- a `denied_by_legacy` carrying no
        // ruleId, which `main.rs` applies PAST the policy -- is both a false
        // claim and an over-block. A policy-WARNED `git reset --hard` was hard-denied
        // whenever anything else in the same command made extraction Partial,
        // down to a `1 << 20` (`.agent-config-8xx4u`).
        //
        // So when the extractor can account for what it left unread, the sweep
        // reads that and nothing else: everything outside those extents is
        // masked alongside the judged spans. When it cannot say (`None`),
        // nothing extra is masked and the sweep reads the whole command, as it
        // always did.
        let mut masked = judged_spans.clone();
        if let Some(unread) = unread.as_ref() {
            masked.extend(complement_spans(command.len(), unread));
        }
        let unjudged = mask_judged_spans(command, &masked);
        if let Some(blocked) = check_fallback_patterns(unjudged.as_ref()) {
            return Some(blocked);
        }
    }

    None
}

/// How many constructs the second pass may read, as a multiple of
/// `max_heredocs`: the cap again, and no more.
///
/// A bound in TIME alone is not a bound. Reading every construct cost ×8 on a
/// benign 2000-construct command (2.3s -> 19s measured under load) and, at the
/// shipped 200ms hook budget, spent the budget the capped constructs needed --
/// the padded command came back `core.limits:evaluation-timeout` instead of the
/// rule the capped pass had already matched (cold review of
/// `.agent-config-dcg-cap-overflow-fallback-lacks-packs-nvs11`, B1). Past
/// `max_heredocs * PAST_CAP_MULTIPLE` the fallback sweep is the reader again,
/// exactly as it was for everything past the cap before.
const PAST_CAP_MULTIPLE: usize = 2;

/// `capped` followed by the constructs the `max_heredocs` cap left unread, and
/// the index where those start.
///
/// A second extraction whose count cap is `PAST_CAP_MULTIPLE` times the first's,
/// with half the time left: bounded in both, so it cannot spend what the capped
/// constructs -- which the AST still reads -- need. When it does not reproduce
/// `capped` as its prefix (it timed out first, say), `capped` comes back alone:
/// a partial re-read never replaces what the capped pass found.
fn with_constructs_past_the_cap(
    command: &str,
    deadline: Option<&Deadline>,
    limits: crate::heredoc::ExtractionLimits,
    capped: Vec<crate::heredoc::ExtractedContent>,
) -> (Vec<crate::heredoc::ExtractedContent>, usize) {
    let capped_len = capped.len();
    let uncapped = crate::heredoc::ExtractionLimits {
        max_heredocs: limits.max_heredocs.saturating_mul(PAST_CAP_MULTIPLE),
        timeout_ms: u64::try_from((sub_step_budget(deadline) / 2).as_millis()).unwrap_or(u64::MAX),
        ..limits
    };
    let all = match extract_content(command, &uncapped) {
        ExtractionResult::Extracted(all) | ExtractionResult::Partial { extracted: all, .. } => all,
        ExtractionResult::NoContent
        | ExtractionResult::Skipped(_)
        | ExtractionResult::Failed(_) => {
            return (capped, capped_len);
        }
    };
    let reproduces = all.len() > capped_len
        && all
            .iter()
            .zip(&capped)
            .all(|(a, c)| a.byte_range == c.byte_range && a.language == c.language);
    if reproduces {
        (all, capped_len)
    } else {
        (capped, capped_len)
    }
}

/// The ranges of `0..len` that `spans` does not cover.
///
/// Masking the complement is how the fallback sweep is restricted to the
/// extents the extractor says went unread: everything else is blanked by the
/// same length-preserving masker, so one reader and one set of coordinates
/// serve both halves.
fn complement_spans(len: usize, spans: &[std::ops::Range<usize>]) -> Vec<std::ops::Range<usize>> {
    let mut sorted: Vec<std::ops::Range<usize>> =
        spans.iter().filter(|s| s.start < s.end).cloned().collect();
    sorted.sort_by_key(|s| s.start);

    let mut out = Vec::new();
    let mut cursor = 0usize;
    for span in sorted {
        if span.start > cursor {
            out.push(cursor..span.start);
        }
        cursor = cursor.max(span.end);
    }
    if cursor < len {
        out.push(cursor..len);
    }
    out
}

/// Blank out `spans` in `command`, byte for byte.
///
/// Length-preserving on purpose, twice over: later spans stay valid in the same
/// coordinates, and the readers inside [`check_fallback_patterns`] still see the
/// shell structure around each body (`cat >> f <<'EOF'` keeps its receiver and
/// its operator, so `mask_non_executing_heredocs` can still recognise it).
///
/// Spaces, not deletion: removing a judged span could butt `rm -r` up against a
/// stray `f` and MANUFACTURE a match. A space cannot, because every fallback
/// pattern's flag run is `[a-zA-Z]*`.
fn mask_judged_spans<'a>(
    command: &'a str,
    spans: &[std::ops::Range<usize>],
) -> std::borrow::Cow<'a, str> {
    if spans.is_empty() {
        return std::borrow::Cow::Borrowed(command);
    }

    let mut masked = command.to_string();
    for span in spans {
        let start = span.start.min(command.len());
        let end = span.end.min(command.len());
        // Offsets are the raw command's. A span that is empty, inverted or not
        // on a char boundary is a mapping we do not trust, so it masks nothing
        // and the sweep keeps reading there.
        if start >= end || !command.is_char_boundary(start) || !command.is_char_boundary(end) {
            continue;
        }
        masked.replace_range(start..end, &" ".repeat(end - start));
    }

    std::borrow::Cow::Owned(masked)
}

/// Whether the hook will deny this heredoc denial, asked as
/// [`resolve_decision_mode`] asks it: an explicit block always, a rule match
/// when the policy denies it and confidence scoring does not downgrade it
/// ([`decision_blocks`], the pack loop's question). Asked of the relabelled,
/// command-mapped denial, which is what the hook scores.
fn heredoc_denial_blocks(
    context: &HeredocEvaluationContext<'_>,
    command: &str,
    denial: &EvaluationResult,
) -> bool {
    let explicit_block = denial.pattern_info.as_ref().is_some_and(|info| {
        matches!(
            info.source,
            MatchSource::ConfigOverride | MatchSource::LegacyPattern
        )
    });
    explicit_block || decision_blocks(context.policy, context.confidence, command, denial)
}

/// Whether bash AST rule `ast_pack:ast_pattern` restates pack rule
/// `pack_id:pattern` -- the same command, judged by the pack that owns it. The
/// bash AST rules are `rm -rf $$$`, `rm -r $$$`, `git reset --hard` and
/// `git clean -fd` (ast_matcher.rs); every core.filesystem denial is an `rm-*`
/// rule. Pinned by the hook tests that wrap each warned twin in `bash -c`.
fn bash_rule_restates(ast_pack: &str, ast_pattern: &str, pack_id: &str, pattern: &str) -> bool {
    if ast_pack != "heredoc.bash" {
        return false;
    }
    match (ast_pattern, pack_id) {
        ("git_reset_hard", "core.git") => pattern == "reset-hard",
        ("git_clean_fd", "core.git") => pattern == "clean-force",
        ("rm_rf" | "rm_r", "core.filesystem") => pattern.starts_with("rm-"),
        _ => false,
    }
}

#[allow(dead_code)]
fn check_fallback_patterns(command: &str) -> Option<EvaluationResult> {
    // List of critical destructive patterns to check when AST analysis is skipped (e.g. oversized input).
    // These patterns must be robust to whitespace variations where applicable.
    static FALLBACK_PATTERNS: LazyLock<RegexSet> = LazyLock::new(|| {
        RegexSet::new([
            r"shutil\.rmtree",
            r"os\.remove",
            r"os\.rmdir",
            r"os\.unlink",
            r"fs\.rmSync",
            r"fs\.rmdirSync",
            r"child_process\.execSync",
            r"child_process\.spawnSync",
            r"os\.RemoveAll",
            // The same call on whatever the body bound the module to
            // (`.agent-config-artmu`). This sweep reads text nothing else
            // could read, so there is no AST and no import to resolve an
            // alias against -- only the call shape is left. Additive, not a
            // replacement: the receiver spellings above still stand on their
            // own, including where they appear without a paren.
            //
            // Only names distinctive enough to BE the module's call go here.
            // `remove(`, `rmdir(` and `unlink(` are common method names on
            // ordinary objects and stay receiver-bound above; an unterminated
            // `import os as o; o.remove(..)` is therefore still unread, and
            // this comment is the record of that, not a claim to cover it.
            //
            // This does widen what the sweep denies -- an unread
            // `spawnSync("ls")` now denies where it did not. That is the
            // verdict `child_process.spawnSync("ls")` has always drawn here:
            // the sweep has no payload gate for ANY of these, so the widening
            // gives the other spellings of a call the same answer, it does not
            // invent a new one.
            r"\brmtree\s*\(",
            r"\brmSync\s*\(",
            r"\brmdirSync\s*\(",
            r"\bexecSync\s*\(",
            r"\bspawnSync\s*\(",
            r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\b", // rm -rf, rm -fr, rm -r -f
            r"\bgit\s+reset\s+--hard\b",
        ])
        .expect("fallback patterns must compile")
    });

    // Mask INERT heredoc bodies first. This check reads the raw command, so
    // without it a `cat >> notes.md <<'EOF'` body that merely MENTIONS a
    // destructive command matches and denies -- documentation text judged as
    // code, the exact false positive spec 333 exists to prevent. Measured
    // 2026-09-15: widening this check's trigger without masking moved two real
    // `expected_verdict: allow` rows of `heredoc-blocks.jsonl` to DENY
    // (6282e467884ba582, 11ddfc7847fefd14), both prose in a `cat` body.
    //
    // Scoped by INERTNESS, like every other reader in this pipeline: a
    // `python3 <<'PY'` body really does reach an interpreter, stays visible
    // here, and still denies (`.agent-config-1227x`).
    let masked = crate::heredoc::mask_non_executing_heredocs(command);
    // Then sanitize to mask comments and safe arguments (e.g. commit messages).
    let sanitized = sanitize_for_pattern_matching(masked.as_ref());
    let check_target = sanitized.as_ref();

    if FALLBACK_PATTERNS.is_match(check_target) {
        return Some(EvaluationResult::denied_by_legacy(
            "Unjudged command content contains destructive pattern (fallback check)",
        ));
    }

    None
}

fn split_ast_rule_id(rule_id: &str) -> (String, String) {
    // Expected format: heredoc.<language>.<pattern>[.<suffix>...]
    if let Some(rest) = rule_id.strip_prefix("heredoc.") {
        if let Some((lang, tail)) = rest.split_once('.') {
            let pack_id = format!("heredoc.{lang}");
            return (pack_id, tail.to_string());
        }
        return ("heredoc".to_string(), rule_id.to_string());
    }

    // Fallback: best-effort split on last dot.
    if let Some((pack_id, pattern_name)) = rule_id.rsplit_once('.') {
        return (pack_id.to_string(), pattern_name.to_string());
    }

    ("unknown".to_string(), rule_id.to_string())
}

fn format_heredoc_denial_reason(
    extracted: &crate::heredoc::ExtractedContent,
    m: &crate::ast_matcher::PatternMatch,
    pack_id: &str,
    pattern_name: &str,
) -> String {
    let lang = match extracted.language {
        crate::heredoc::ScriptLanguage::Bash => "bash",
        crate::heredoc::ScriptLanguage::Go => "go",
        crate::heredoc::ScriptLanguage::Python => "python",
        crate::heredoc::ScriptLanguage::Ruby => "ruby",
        crate::heredoc::ScriptLanguage::Perl => "perl",
        crate::heredoc::ScriptLanguage::JavaScript => "javascript",
        crate::heredoc::ScriptLanguage::TypeScript => "typescript",
        crate::heredoc::ScriptLanguage::Php => "php",
        crate::heredoc::ScriptLanguage::Unknown => "unknown",
    };

    format!(
        "Embedded {lang} code blocked: {} (rule {pack_id}:{pattern_name}, line {}, matched: {})",
        m.reason, m.line_number, m.matched_text_preview
    )
}

fn map_heredoc_span(
    command: &str,
    content: &crate::heredoc::ExtractedContent,
    start: usize,
    end: usize,
) -> Option<MatchSpan> {
    let range = content.content_range.as_ref()?;
    let raw = command.get(range.clone())?;
    if raw.len() != content.content.len() {
        return None;
    }
    if raw != content.content {
        return None;
    }

    let mapped_start = range.start.saturating_add(start);
    let mapped_end = range.start.saturating_add(end);
    if mapped_start <= mapped_end && mapped_end <= command.len() {
        Some(MatchSpan {
            start: mapped_start,
            end: mapped_end,
        })
    } else {
        None
    }
}

/// Trait for legacy safe patterns.
pub trait LegacySafePattern {
    /// Check if the pattern matches the command.
    fn is_match(&self, cmd: &str) -> bool;
}

/// Trait for legacy destructive patterns.
pub trait LegacyDestructivePattern {
    /// Check if the pattern matches the command.
    fn is_match(&self, cmd: &str) -> bool;
    /// Find the first match span, if available.
    fn find_span(&self, cmd: &str) -> Option<MatchSpan> {
        let _ = cmd;
        None
    }
    /// Get the reason for blocking.
    fn reason(&self) -> &str;
}

impl LegacySafePattern for crate::packs::SafePattern {
    fn is_match(&self, cmd: &str) -> bool {
        self.regex.is_match(cmd)
    }
}

impl LegacyDestructivePattern for crate::packs::DestructivePattern {
    fn is_match(&self, cmd: &str) -> bool {
        // A search the engine gave up on counts as a match (.agent-config-ryyfo).
        self.regex.try_is_match(cmd).unwrap_or(true)
    }

    fn find_span(&self, cmd: &str) -> Option<MatchSpan> {
        self.regex
            .find(cmd)
            .map(|(start, end)| MatchSpan { start, end })
    }

    fn reason(&self) -> &str {
        self.reason
    }
}

// =============================================================================
// Confidence Scoring Integration (git_safety_guard-t8x.5)
// =============================================================================

/// Result of applying confidence scoring to a decision.
#[derive(Debug, Clone)]
pub struct ConfidenceResult {
    /// The (potentially adjusted) decision mode.
    pub mode: crate::packs::DecisionMode,
    /// The confidence score (if computed).
    pub score: Option<crate::confidence::ConfidenceScore>,
    /// Whether the mode was downgraded due to low confidence.
    pub downgraded: bool,
}

/// Apply confidence scoring to potentially downgrade a Deny to Warn.
///
/// This function computes a confidence score for the pattern match and
/// optionally downgrades the decision mode if confidence is low.
///
/// # Arguments
///
/// * `command` - The original command being evaluated
/// * `sanitized_command` - The sanitized version (with safe data masked), if available
/// * `result` - The evaluation result (must have `pattern_info` for confidence to apply)
/// * `current_mode` - The decision mode from policy resolution
/// * `config` - Confidence scoring configuration
///
/// # Returns
///
/// A `ConfidenceResult` with the (potentially adjusted) mode and confidence details.
#[must_use]
pub fn apply_confidence_scoring(
    command: &str,
    sanitized_command: Option<&str>,
    result: &EvaluationResult,
    current_mode: crate::packs::DecisionMode,
    config: &crate::config::ConfidenceConfig,
) -> ConfidenceResult {
    // If confidence scoring is disabled, return unchanged mode
    if !config.enabled {
        return ConfidenceResult {
            mode: current_mode,
            score: None,
            downgraded: false,
        };
    }

    // Only apply confidence scoring to Deny decisions that might be downgraded
    if current_mode != crate::packs::DecisionMode::Deny {
        return ConfidenceResult {
            mode: current_mode,
            score: None,
            downgraded: false,
        };
    }

    // Need pattern info to compute confidence
    let Some(info) = &result.pattern_info else {
        return ConfidenceResult {
            mode: current_mode,
            score: None,
            downgraded: false,
        };
    };

    // Protect Critical severity from downgrading (if configured)
    if config.protect_critical
        && info
            .severity
            .is_some_and(|s| s == crate::packs::Severity::Critical)
    {
        return ConfidenceResult {
            mode: current_mode,
            score: None,
            downgraded: false,
        };
    }

    // Get match span for confidence computation
    let Some(span) = &info.matched_span else {
        // No span = can't compute confidence = conservative (keep Deny)
        return ConfidenceResult {
            mode: current_mode,
            score: None,
            downgraded: false,
        };
    };

    // Compute confidence
    let ctx = crate::confidence::ConfidenceContext {
        command,
        sanitized_command,
        match_start: span.start,
        match_end: span.end,
    };
    let score = crate::confidence::compute_match_confidence(&ctx);

    // Check if we should downgrade
    let should_downgrade = score.is_low(config.warn_threshold);
    let new_mode = if should_downgrade {
        crate::packs::DecisionMode::Warn
    } else {
        current_mode
    };

    ConfidenceResult {
        mode: new_mode,
        score: Some(score),
        downgraded: should_downgrade,
    }
}

/// The mode the hook applies to a matched rule: `[policy]` first, then confidence.
///
/// This is the one place that answer is computed. The hook (main.rs), `dcg test`
/// (pretty, JSON and TOON output and its exit code), `dcg hook --batch`,
/// `dcg simulate`, `dcg scan` and the MCP `check_command` tool all call it, so
/// none of them can report a mode the others would not apply. `EvaluationResult::effective_mode` is NOT
/// this answer: the evaluator stamps it from severity alone and never consults
/// `[policy.rules]`, `[policy.packs]` or `default_mode`, so a surface that read
/// it answered "allowed" for a Medium rule the policy denies
/// (.agent-config-dcg-mcp-ignores-policy-b1loi).
///
/// Returns `None` when the result carries no `pattern_info` -- there is no rule
/// to resolve. The hook and MCP ask only for a `Deny` decision; `dcg test` asks
/// for any, which is the same answer because no `Allow` carries `pattern_info`.
#[must_use]
pub fn resolve_decision_mode(
    config: &Config,
    command: &str,
    result: &EvaluationResult,
) -> Option<crate::packs::DecisionMode> {
    let info = result.pattern_info.as_ref()?;
    Some(resolved_confidence(config, command, result, info).mode)
}

/// [`resolve_decision_mode`]'s answer with its confidence details: `[policy]`
/// first, then confidence. `evaluate_detailed` reports exactly this, so it
/// cannot show a mode the hook would not apply.
fn resolved_confidence(
    config: &Config,
    command: &str,
    result: &EvaluationResult,
    info: &PatternMatch,
) -> ConfidenceResult {
    let explicit_block = matches!(
        info.source,
        MatchSource::ConfigOverride | MatchSource::LegacyPattern
    );
    let mode = if explicit_block {
        crate::packs::DecisionMode::Deny
    } else {
        config.policy().resolve_mode(
            info.pack_id.as_deref(),
            info.pattern_name.as_deref(),
            info.severity,
        )
    };

    // Confidence scoring (if enabled) may downgrade Deny to Warn, and never an
    // explicit block. Asked through [`confidence_result_for`], the helper the
    // evaluator's early-return question uses, so the two are one computation
    // (.agent-config-dcg-confidence-downgrades-early-return-tk1gu). Skipped
    // outright when disabled -- the answer is then the policy's mode, and the
    // command need not be sanitized and normalized to learn that.
    if explicit_block || !config.confidence.enabled {
        return ConfidenceResult {
            mode,
            score: None,
            downgraded: false,
        };
    }
    confidence_result_for(command, result, mode, &config.confidence)
}

/// Apply git branch-aware strictness to an evaluation result.
///
/// This function modifies the evaluation result based on the current git branch:
/// - On protected branches (e.g., main, master), stricter settings are applied
/// - On relaxed branches (e.g., feature/*), more permissive settings are applied
/// - The branch_context field is populated with branch information
///
/// # Arguments
/// * `result` - The original evaluation result
/// * `config` - Configuration containing git_awareness settings
/// * `project_path` - Optional path to the project directory (for branch detection)
///
/// # Returns
/// A modified evaluation result with branch context applied.
#[must_use]
pub fn apply_branch_strictness(
    mut result: EvaluationResult,
    config: &Config,
    project_path: Option<&Path>,
) -> EvaluationResult {
    // Early return if git awareness is disabled
    let git_awareness = &config.git_awareness;
    if !git_awareness.enabled {
        return result;
    }

    // Get branch info
    let branch_info = match project_path {
        Some(path) => crate::git::get_branch_info_at_path(path),
        None => crate::git::get_branch_info(),
    };

    // Extract branch name if available
    let branch_name = match &branch_info {
        crate::git::BranchInfo::Branch(name) => Some(name.clone()),
        crate::git::BranchInfo::DetachedHead(_) => None,
        crate::git::BranchInfo::NotGitRepo => {
            // Not in a git repo - graceful degradation with default strictness
            tracing::debug!(
                "Not in git repository, using default strictness (git_awareness enabled but no repo detected)"
            );
            // Optionally warn if configured
            if config.git_awareness.warn_if_not_git {
                tracing::warn!(
                    "dcg git_awareness is enabled but not in a git repository - using default strictness"
                );
            }
            return result;
        }
    };

    // Determine branch characteristics
    let is_protected = branch_name
        .as_ref()
        .is_some_and(|name| git_awareness.is_protected_branch(Some(name.as_str())));
    let is_relaxed = branch_name
        .as_ref()
        .is_some_and(|name| git_awareness.is_relaxed_branch(Some(name.as_str())));
    let strictness = git_awareness.strictness_for_branch(branch_name.as_deref());

    // Determine if the decision should be affected
    let mut affected_decision = false;

    // If the result is Deny and we have severity info, check strictness
    if result.decision == EvaluationDecision::Deny {
        if let Some(ref pattern_info) = result.pattern_info {
            if let Some(severity) = pattern_info.severity {
                // Check if this severity should be blocked at the current strictness
                if !strictness.should_block(severity) {
                    // Convert Deny to Allow because strictness permits it
                    result.decision = EvaluationDecision::Allow;
                    affected_decision = true;
                }
            }
        }
    }

    // Populate branch context
    result.branch_context = Some(BranchContext {
        branch_name,
        is_protected,
        is_relaxed,
        strictness,
        affected_decision,
    });

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allowlist::{
        AllowEntry, AllowSelector, AllowlistFile, LoadedAllowlistLayer, RuleId,
    };
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// The legacy evaluator denies when a destructive pattern's search gives up.
    ///
    /// It decides with `find_span` first, which has no span to offer for a
    /// search that gave up, so the proof has to go through the function itself
    /// rather than the trait method (.agent-config-ryyfo).
    #[test]
    fn legacy_evaluation_denies_when_a_destructive_search_gives_up() {
        let destructive = [crate::packs::DestructivePattern {
            regex: crate::packs::regex_engine::LazyCompiledRegex::new(
                r"deploy\s(?=(a|a)*\1--prod)",
            ),
            reason: "prod deploy",
            name: Some("prod-deploy"),
            severity: crate::packs::Severity::Critical,
            explanation: None,
            suggestions: &[],
        }];
        let safe: [crate::packs::SafePattern; 0] = [];
        let evaluate = |command: &str| {
            evaluate_command_with_legacy(
                command,
                &default_config(),
                &["deploy"],
                &default_compiled_overrides(),
                &default_allowlists(),
                &safe,
                &destructive,
            )
        };

        let crafted = format!("deploy {}", "a".repeat(40));
        assert!(evaluate(&crafted).is_denied());

        // Control: a search that finishes still answers both ways.
        assert!(evaluate("deploy aa--prod").is_denied());
        assert!(!evaluate("deploy --staging").is_denied());
    }

    fn default_config() -> Config {
        Config::default()
    }

    fn default_compiled_overrides() -> crate::config::CompiledOverrides {
        crate::config::CompiledOverrides::default()
    }

    fn default_allowlists() -> LayeredAllowlist {
        LayeredAllowlist::default()
    }

    fn project_allowlists_for_rule(rule: &str, reason: &str) -> LayeredAllowlist {
        let rule = RuleId::parse(rule).expect("rule id must parse");
        project_allowlists_for(AllowSelector::Rule(rule), reason)
    }

    fn project_allowlists_for(selector: AllowSelector, reason: &str) -> LayeredAllowlist {
        LayeredAllowlist {
            layers: vec![LoadedAllowlistLayer {
                layer: AllowlistLayer::Project,
                path: PathBuf::from("project-allowlist.toml"),
                file: AllowlistFile {
                    entries: vec![AllowEntry {
                        selector,
                        reason: reason.to_string(),
                        added_by: None,
                        added_at: None,
                        expires_at: None,
                        ttl: None,
                        session: None,
                        session_id: None,
                        context: None,
                        conditions: HashMap::new(),
                        environments: Vec::new(),
                        paths: None,
                        risk_acknowledged: false,
                    }],
                    errors: Vec::new(),
                },
            }],
        }
    }

    #[allow(dead_code)]
    fn project_allowlists_for_pack_wildcard(pack_id: &str, reason: &str) -> LayeredAllowlist {
        LayeredAllowlist {
            layers: vec![LoadedAllowlistLayer {
                layer: AllowlistLayer::Project,
                path: PathBuf::from("project-allowlist.toml"),
                file: AllowlistFile {
                    entries: vec![AllowEntry {
                        selector: AllowSelector::Rule(RuleId {
                            pack_id: pack_id.to_string(),
                            pattern_name: "*".to_string(),
                        }),
                        reason: reason.to_string(),
                        added_by: None,
                        added_at: None,
                        expires_at: None,
                        ttl: None,
                        session: None,
                        session_id: None,
                        context: None,
                        conditions: HashMap::new(),
                        environments: Vec::new(),
                        paths: None,
                        risk_acknowledged: false,
                    }],
                    errors: Vec::new(),
                },
            }],
        }
    }

    #[test]
    fn test_empty_command_allowed() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();
        let result = evaluate_command("", &config, &[], &compiled, &allowlists);
        assert!(result.is_allowed());
        assert!(result.pattern_info.is_none());
    }

    #[test]
    fn test_safe_command_allowed() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();
        let result = evaluate_command("ls -la", &config, &["git", "rm"], &compiled, &allowlists);
        assert!(result.is_allowed());
    }

    #[test]
    fn test_result_helper_methods() {
        let allowed = EvaluationResult::allowed();
        assert!(allowed.is_allowed());
        assert!(!allowed.is_denied());
        assert!(allowed.reason().is_none());
        assert!(allowed.pack_id().is_none());

        let denied = EvaluationResult::denied_by_pack("test.pack", "test reason", None);
        assert!(!denied.is_allowed());
        assert!(denied.is_denied());
        assert_eq!(denied.reason(), Some("test reason"));
        assert_eq!(denied.pack_id(), Some("test.pack"));
    }

    #[test]
    fn test_denied_by_config() {
        let denied = EvaluationResult::denied_by_config("config block".to_string());
        assert!(denied.is_denied());
        assert_eq!(denied.reason(), Some("config block"));
        assert!(denied.pack_id().is_none());
        assert_eq!(
            denied.pattern_info.as_ref().unwrap().source,
            MatchSource::ConfigOverride
        );
    }

    #[test]
    fn test_denied_by_legacy() {
        let denied = EvaluationResult::denied_by_legacy("legacy reason");
        assert!(denied.is_denied());
        assert_eq!(denied.reason(), Some("legacy reason"));
        assert!(denied.pack_id().is_none());
        assert_eq!(
            denied.pattern_info.as_ref().unwrap().source,
            MatchSource::LegacyPattern
        );
    }

    #[test]
    fn test_denied_by_pack_pattern() {
        let denied = EvaluationResult::denied_by_pack_pattern(
            "core.git",
            "reset-hard",
            "test",
            None,
            crate::packs::Severity::Critical,
            &[],
        );
        assert!(denied.is_denied());
        assert_eq!(denied.pack_id(), Some("core.git"));
        assert_eq!(
            denied.pattern_info.as_ref().unwrap().pattern_name,
            Some("reset-hard".to_string())
        );
    }

    #[test]
    fn test_quick_reject_skips_patterns() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();
        let result = evaluate_command(
            "cargo build --release",
            &config,
            &["git", "rm"],
            &compiled,
            &allowlists,
        );
        assert!(result.is_allowed());

        // Even with more keywords
        let result = evaluate_command(
            "npm install",
            &config,
            &["git", "rm", "docker", "kubectl"],
            &compiled,
            &allowlists,
        );
        assert!(result.is_allowed());
    }

    // =========================================================================
    // Heredoc / Inline Script Integration Tests (git_safety_guard-e7m)
    // =========================================================================

    #[test]
    fn heredoc_scan_runs_before_keyword_quick_reject() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        // This command would be ALLOWED by keyword quick-reject if we only looked for
        // unrelated pack keywords. The embedded JavaScript is still destructive and must
        // be analyzed and denied.
        let cmd = r#"node -e "require('child_process').execSync('rm -rf /')"""#;
        let result = evaluate_command(cmd, &config, &["kubectl"], &compiled, &allowlists);
        assert!(result.is_denied());

        let info = result.pattern_info.expect("deny must include pattern info");
        assert_eq!(info.source, MatchSource::HeredocAst);
        assert!(
            info.pack_id
                .as_deref()
                .is_some_and(|p| p.starts_with("heredoc."))
        );
    }

    #[test]
    fn heredoc_triggers_inside_safe_string_arguments_do_not_scan_or_block() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        // The commit message contains heredoc/inline-script trigger strings and a destructive
        // payload, but it's data-only (safe-string context). We must not treat it as executed.
        let cmd =
            r#"git commit -m "example: node -e \"require('child_process').execSync('rm -rf /')\"""#;
        let result = evaluate_command(cmd, &config, &["git"], &compiled, &allowlists);
        assert!(result.is_allowed());
    }

    #[test]
    fn bd_notes_with_dangerous_text_is_allowed() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        // Notes are documentation; dangerous text should not trigger blocking.
        let cmd = "bd create --notes This mentions rm -rf / but is just docs";
        let result = evaluate_command(cmd, &config, &["rm"], &compiled, &allowlists);
        assert!(result.is_allowed());
    }

    fn gh_packs_config() -> Config {
        let mut config = Config::default();
        config.packs.enabled = vec!["core".to_string(), "platform.github".to_string()];
        config
    }

    /// A destructive `gh` inside `$( )`, backticks or a quoted value is judged on
    /// its own -- the enclosing command's safe match must not exempt it
    /// (`.agent-config-bn3e1`).
    #[test]
    fn bn3e1_destructive_gh_inside_a_substitution_is_denied() {
        let config = gh_packs_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();
        for cmd in [
            "gh api /a $(gh repo delete o/r)",
            "gh api /a $(gh repo delete o/r) -X GET",
            "gh api /a `gh repo delete o/r` -X GET",
            "gh api /a -X GET $(gh repo delete o/r)",
            r#"gh -f "$(gh repo delete o/r)" status"#,
            r#"gh -f "`gh repo delete o/r`" status"#,
        ] {
            let result = evaluate_command(cmd, &config, &["gh"], &compiled, &allowlists);
            assert!(
                result.is_denied(),
                "a repo deletion inside a substitution was allowed: {cmd:?}"
            );
        }
    }

    /// The other side of the same edit: the enclosing safe commands stay exempt.
    /// Without these rows the rule above is satisfied by denying everything.
    #[test]
    fn bn3e1_enclosing_safe_gh_commands_stay_exempt() {
        let config = gh_packs_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();
        for cmd in [
            "gh api /repos/o/r/issues -X GET",
            r#"gh api "/repos/o/r/issues?state=open&per_page=100" --method GET"#,
            "gh api /repos/o/$(basename $PWD)/issues -X GET",
            "gh status",
            r#"gh -f "some value" status"#,
            "gh pr list --json number",
        ] {
            let result = evaluate_command(cmd, &config, &["gh"], &compiled, &allowlists);
            assert!(result.is_allowed(), "a safe gh command was denied: {cmd:?}");
        }
    }

    #[test]
    fn bd_description_inline_code_is_blocked() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        // Inline code in a data flag must still be evaluated and blocked.
        let cmd = r#"bd create --description "$(rm -rf /)""#;
        let result = evaluate_command(cmd, &config, &["rm"], &compiled, &allowlists);
        assert!(result.is_denied());
    }

    #[test]
    fn echo_with_dangerous_text_is_allowed() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        // echo arguments are data; should not be blocked by keyword matching.
        let cmd = r#"echo "rm -rf /""#;
        let result = evaluate_command(cmd, &config, &["rm"], &compiled, &allowlists);
        assert!(result.is_allowed());
    }

    #[test]
    fn heredoc_commands_are_evaluated_and_block_when_severity_blocks_by_default() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        // This command would be ALLOWED by keyword quick-reject if we only looked for unrelated
        // pack keywords. The embedded JavaScript still must be analyzed and denied.
        let cmd =
            "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
        let result = evaluate_command(cmd, &config, &["kubectl"], &compiled, &allowlists);
        assert!(result.is_denied());

        let info = result.pattern_info.expect("deny must include pattern info");
        assert_eq!(info.source, MatchSource::HeredocAst);
        assert_eq!(info.pack_id.as_deref(), Some("heredoc.javascript"));
        assert!(
            info.pattern_name
                .as_deref()
                .is_some_and(|p| p.starts_with("fs_rmsync")),
            "expected a fs_rmsync* heredoc rule, got {:?}",
            info.pattern_name
        );
    }

    #[test]
    fn heredoc_commands_with_non_blocking_matches_are_allowed() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        // Non-catastrophic recursive deletes are currently warn-only; evaluator should not block.
        let cmd =
            "node <<EOF\nconst fs = require('fs');\nfs.rmSync('./dist', { recursive: true });\nEOF";
        let result = evaluate_command(cmd, &config, &["kubectl"], &compiled, &allowlists);
        assert!(result.is_allowed());
        assert!(result.pattern_info.is_none());
    }

    #[test]
    fn heredoc_scanning_can_be_disabled_via_config() {
        let mut config = default_config();
        config.heredoc.enabled = Some(false);
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        let cmd =
            "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
        let result = evaluate_command(cmd, &config, &["kubectl"], &compiled, &allowlists);
        assert!(result.is_allowed());
        assert!(result.pattern_info.is_none());
    }

    #[test]
    fn heredoc_language_filter_can_skip_unwanted_languages() {
        let mut config = default_config();
        config.heredoc.languages = Some(vec!["python".to_string()]);
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        let cmd =
            "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
        let result = evaluate_command(cmd, &config, &["kubectl"], &compiled, &allowlists);
        assert!(result.is_allowed());
        assert!(result.pattern_info.is_none());
    }

    #[test]
    fn heredoc_allowlist_can_override_ast_denial() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists =
            project_allowlists_for_rule("heredoc.javascript:fs_rmsync.catastrophic", "local dev");

        let cmd =
            "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
        let result = evaluate_command(cmd, &config, &["kubectl"], &compiled, &allowlists);
        assert!(result.is_allowed());

        let override_info = result
            .allowlist_override
            .as_ref()
            .expect("allowlist override metadata must be present");
        assert_eq!(override_info.layer, AllowlistLayer::Project);
        assert_eq!(override_info.reason, "local dev");
        assert_eq!(
            override_info.matched.pack_id.as_deref(),
            Some("heredoc.javascript")
        );
        assert_eq!(
            override_info.matched.pattern_name.as_deref(),
            Some("fs_rmsync.catastrophic")
        );
        assert_eq!(override_info.matched.source, MatchSource::HeredocAst);
    }

    /// A heredoc allowlist entry covers the rule it names, not the whole command
    /// line. One allowlisted AST rule used to turn every pack denial sharing the
    /// command into an allow, so `... && git reset --hard` ran unblocked
    /// (.agent-config-4lazh).
    ///
    /// Both evaluate paths carried the defect and are pinned here:
    /// `evaluate_command` (the hook, scan, explain and MCP body) and
    /// `evaluate_command_with_legacy`.
    #[test]
    fn heredoc_allowlist_does_not_override_a_pack_denial_in_the_same_command() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = project_allowlists_for_rule("heredoc.python:shutil_rmtree", "local dev");

        let allowlisted = "python3 -c \"import shutil; shutil.rmtree('/tmp/dcg-probe-x')\"";
        let with_reset = format!("{allowlisted} && git reset --hard");

        let safe: [crate::packs::SafePattern; 0] = [];
        let destructive: [crate::packs::DestructivePattern; 0] = [];

        let via_current =
            |cmd: &str| evaluate_command(cmd, &config, &["git"], &compiled, &allowlists);
        let via_legacy = |cmd: &str| {
            evaluate_command_with_legacy(
                cmd,
                &config,
                &["git"],
                &compiled,
                &allowlists,
                &safe,
                &destructive,
            )
        };
        // A `type` alias, not an `#[allow]`: the pair is exactly what the
        // loop below ranges over, so naming it satisfies clippy's
        // `type_complexity` instead of silencing it (`.agent-config-4z76d`).
        type NamedEvaluator<'a> = (&'a str, &'a dyn Fn(&str) -> EvaluationResult);

        let paths: [NamedEvaluator<'_>; 2] = [
            ("evaluate_command", &via_current),
            ("evaluate_command_with_legacy", &via_legacy),
        ];

        for (path, evaluate) in paths {
            let denied = evaluate(&with_reset);
            assert!(
                denied.is_denied(),
                "{path}: an allowlisted heredoc rule must not allow `git reset --hard`"
            );
            let matched = denied
                .pattern_info
                .as_ref()
                .unwrap_or_else(|| panic!("{path}: a denial names the rule it matched"));
            assert_eq!(matched.pack_id.as_deref(), Some("core.git"), "{path}");
            assert_eq!(
                matched.pattern_name.as_deref(),
                Some("reset-hard"),
                "{path}"
            );
            assert!(
                denied.allowlist_override.is_none(),
                "{path}: the denied rule was never allowlisted"
            );

            // Control: the allowlist still does its own job when nothing else matches,
            // so the guard above cannot be passing by refusing every allowlist hit.
            let allowed = evaluate(allowlisted);
            assert!(
                allowed.is_allowed(),
                "{path}: the allowlisted heredoc rule stays allowed on its own"
            );
            let override_info = allowed
                .allowlist_override
                .as_ref()
                .unwrap_or_else(|| panic!("{path}: that allow is an allowlist allow"));
            assert_eq!(
                override_info.matched.source,
                MatchSource::HeredocAst,
                "{path}"
            );
        }
    }

    /// `evaluate_heredoc` asked the SEVERITY whether a match blocks and
    /// returned the first one it kept, before the outer command was scanned.
    /// The hook asks the POLICY, so a heredoc rule the policy only warns on
    /// warned, and `... && git stash clear` ran; and a Medium heredoc rule the
    /// policy denies was dropped before its mode was ever resolved
    /// (.agent-config-dcg-heredoc-policy-warn-hides-outer-fxck7).
    ///
    /// Both evaluate paths carry the hold and are pinned here.
    #[test]
    fn heredoc_match_the_policy_warns_does_not_hide_the_outer_command() {
        let mut config = default_config();
        config.policy.rules.insert(
            "heredoc.python:shutil_rmtree".to_string(),
            crate::config::PolicyMode::Warn,
        );
        config.policy.rules.insert(
            "heredoc.python:os_system".to_string(),
            crate::config::PolicyMode::Deny,
        );
        // Log, so that holding the LATER match would silence the warning.
        config.policy.rules.insert(
            "core.git:stash-drop".to_string(),
            crate::config::PolicyMode::Log,
        );
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        let warned = "python3 -c \"import shutil; shutil.rmtree('/tmp/dcg-probe-x')\"";
        let with_stash_clear = format!("{warned} && git stash clear");
        let medium_denied = "python3 -c \"import os; os.system('ls')\"";

        let safe: [crate::packs::SafePattern; 0] = [];
        let destructive: [crate::packs::DestructivePattern; 0] = [];

        let via_current =
            |cmd: &str| evaluate_command(cmd, &config, &["git"], &compiled, &allowlists);
        let via_legacy = |cmd: &str| {
            evaluate_command_with_legacy(
                cmd,
                &config,
                &["git"],
                &compiled,
                &allowlists,
                &safe,
                &destructive,
            )
        };
        type NamedEvaluator<'a> = (&'a str, &'a dyn Fn(&str) -> EvaluationResult);

        let paths: [NamedEvaluator<'_>; 2] = [
            ("evaluate_command", &via_current),
            ("evaluate_command_with_legacy", &via_legacy),
        ];
        let rule_of = |result: &EvaluationResult| {
            result.pattern_info.as_ref().map(|matched| {
                format!(
                    "{}:{}",
                    matched.pack_id.as_deref().unwrap_or("-"),
                    matched.pattern_name.as_deref().unwrap_or("-")
                )
            })
        };

        for (path, evaluate) in paths {
            let denied = evaluate(&with_stash_clear);
            assert!(
                denied.is_denied(),
                "{path}: `git stash clear` must be denied"
            );
            assert_eq!(
                rule_of(&denied).as_deref(),
                Some("core.git:stash-clear"),
                "{path}: the rule the policy denies decides, not the warned heredoc match"
            );

            // Control: on its own the warned match still comes back, so the
            // hook still warns on it -- the hold did not lose it.
            assert_eq!(
                rule_of(&evaluate(warned)).as_deref(),
                Some("heredoc.python:shutil_rmtree"),
                "{path}"
            );

            let denied = evaluate(medium_denied);
            assert!(
                denied.is_denied(),
                "{path}: a Medium heredoc rule the policy denies must be denied"
            );
            assert_eq!(
                rule_of(&denied).as_deref(),
                Some("heredoc.python:os_system"),
                "{path}"
            );

            // The held match comes back after a pack scan that allows the
            // rest of the line or denies only what the policy logs, and at
            // the quick-reject taken once sanitizing strips the only keyword
            // (`git` is echo's data).
            // The first match held is the one kept: a later denial the policy
            // only logs, here from inside `bash -c`, must not replace it.
            for line in [
                format!("{warned} && git status"),
                format!("{warned} && git stash drop"),
                format!("{warned} && echo git"),
                format!("{warned}; bash -c \"git stash drop\""),
            ] {
                assert_eq!(
                    rule_of(&evaluate(&line)).as_deref(),
                    Some("heredoc.python:shutil_rmtree"),
                    "{path}: the held match was dropped for `{line}`"
                );
            }

            // The mirror: the denial held first is the logged one from inside
            // `bash -c`, and the warned AST match after it must not replace it.
            let line = format!("bash -c \"git stash drop\"; {warned}");
            assert_eq!(
                rule_of(&evaluate(&line)).as_deref(),
                Some("core.git:stash-drop"),
                "{path}: the first held match was replaced for `{line}`"
            );

            // Only the first warned match is held, so a match the policy
            // denies must decide at once. The matcher yields matches in rule
            // declaration order, shutil_rmtree before os_system, so this is
            // the warned-then-denied order whatever order the script uses.
            let script = "import shutil, os; shutil.rmtree('/tmp/dcg-probe-x'); os.system('ls')";
            assert_eq!(
                rule_of(&evaluate(&format!("python3 -c \"{script}\""))).as_deref(),
                Some("heredoc.python:os_system"),
                "{path}: the rule the policy denies decides for `{script}`"
            );
        }

        // A command allowlist (and, on the legacy path, a safe pattern) never
        // reached a heredoc match: the match returned ahead of that check.
        // Holding it must not hand it to them. `git status` keeps the line
        // past quick-reject, so the allow exit is the one actually taken.
        let line = format!("{warned} && git status");
        let exact = project_allowlists_for(AllowSelector::ExactCommand(line.clone()), "local dev");
        assert_eq!(
            rule_of(&evaluate_command(
                &line,
                &config,
                &["git"],
                &compiled,
                &exact
            ))
            .as_deref(),
            Some("heredoc.python:shutil_rmtree"),
            "evaluate_command: a command allowlist must not swallow the held heredoc match"
        );
        let safe_python = [crate::safe_pattern!("python", r"^python3 ")];
        assert_eq!(
            rule_of(&evaluate_command_with_legacy(
                &line,
                &config,
                &["git"],
                &compiled,
                &allowlists,
                &safe_python,
                &destructive,
            ))
            .as_deref(),
            Some("heredoc.python:shutil_rmtree"),
            "evaluate_command_with_legacy: a safe pattern must not swallow the held heredoc match"
        );
    }

    #[test]
    fn heredoc_content_allowlist_project_scope_skips_ast_scan() {
        let mut config = default_config();
        let cwd = std::env::current_dir().expect("current_dir must be available");
        let cwd_str = cwd.to_string_lossy().into_owned();

        config.heredoc.allowlist = Some(crate::config::HeredocAllowlistConfig {
            projects: vec![crate::config::ProjectHeredocAllowlist {
                path: cwd_str,
                patterns: vec![crate::config::AllowedHeredocPattern {
                    language: Some("javascript".to_string()),
                    pattern: "fs.rmSync('/etc'".to_string(),
                    reason: "project allowlist".to_string(),
                }],
                content_hashes: vec![],
            }],
            ..Default::default()
        });

        let compiled = config.overrides.compile();
        let allowlists = default_allowlists();

        // This would normally be denied by heredoc AST rules (catastrophic path).
        let cmd =
            "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
        let result = evaluate_command(cmd, &config, &["kubectl"], &compiled, &allowlists);
        assert!(
            result.is_allowed(),
            "project-scoped heredoc content allowlist should skip AST denial"
        );
    }

    #[test]
    fn heredoc_content_allowlist_project_scope_does_not_match_other_projects() {
        let mut config = default_config();

        config.heredoc.allowlist = Some(crate::config::HeredocAllowlistConfig {
            projects: vec![crate::config::ProjectHeredocAllowlist {
                path: "/definitely-not-a-prefix".to_string(),
                patterns: vec![crate::config::AllowedHeredocPattern {
                    language: Some("javascript".to_string()),
                    pattern: "fs.rmSync('/etc'".to_string(),
                    reason: "wrong project".to_string(),
                }],
                content_hashes: vec![],
            }],
            ..Default::default()
        });

        let compiled = config.overrides.compile();
        let allowlists = default_allowlists();

        let cmd =
            "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
        let result = evaluate_command(cmd, &config, &["kubectl"], &compiled, &allowlists);
        assert!(
            result.is_denied(),
            "content allowlist should not apply when cwd is outside configured project scope"
        );
    }

    #[test]
    fn heredoc_trigger_strings_inside_safe_string_arguments_do_not_scan_or_block() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();

        // Commit messages can contain heredoc syntax as documentation; these are data-only.
        let cmd = r#"git commit -m "docs: example heredoc: cat <<EOF rm -rf / EOF""#;
        let result = evaluate_command(cmd, &config, &["git"], &compiled, &allowlists);
        assert!(result.is_allowed());
    }

    #[test]
    fn test_evaluation_decision_equality() {
        assert_eq!(EvaluationDecision::Allow, EvaluationDecision::Allow);
        assert_eq!(EvaluationDecision::Deny, EvaluationDecision::Deny);
        assert_ne!(EvaluationDecision::Allow, EvaluationDecision::Deny);
    }

    #[test]
    fn test_match_source_equality() {
        assert_eq!(MatchSource::ConfigOverride, MatchSource::ConfigOverride);
        assert_eq!(MatchSource::LegacyPattern, MatchSource::LegacyPattern);
        assert_eq!(MatchSource::Pack, MatchSource::Pack);
        assert_eq!(MatchSource::HeredocAst, MatchSource::HeredocAst);
        assert_ne!(MatchSource::ConfigOverride, MatchSource::Pack);
    }

    // =========================================================================
    // Allowlist Override Tests (git_safety_guard-1gt.2.2)
    // =========================================================================

    #[test]
    fn allowlist_hit_overrides_deny() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = project_allowlists_for_rule("core.git:reset-hard", "local dev flow");

        let result = evaluate_command(
            "git reset --hard",
            &config,
            &["git"],
            &compiled,
            &allowlists,
        );
        assert!(result.is_allowed());
        assert!(result.allowlist_override.is_some());
    }

    #[test]
    fn allowlist_miss_does_not_change_decision() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = project_allowlists_for_rule("core.git:reset-merge", "not this one");

        let result = evaluate_command(
            "git reset --hard",
            &config,
            &["git"],
            &compiled,
            &allowlists,
        );
        assert!(result.is_denied());
        assert!(result.allowlist_override.is_none());
        assert_eq!(result.pack_id(), Some("core.git"));
    }

    #[test]
    fn wildcard_allowlist_matches_only_within_pack() {
        let mut config = default_config();
        config.packs.enabled.push("strict_git".to_string());

        let compiled = config.overrides.compile();
        let allowlists = project_allowlists_for_pack_wildcard("core.git", "allow all core.git");

        // Matches core.git, should allow.
        let git_result = evaluate_command(
            "git reset --hard",
            &config,
            &["git", "rm"],
            &compiled,
            &allowlists,
        );
        assert!(git_result.is_allowed());
        assert!(git_result.allowlist_override.is_some());

        // Matches core.filesystem, should still deny (wildcard is pack-scoped).
        let rm_result = evaluate_command(
            "rm -rf /etc",
            &config,
            &["git", "rm"],
            &compiled,
            &allowlists,
        );
        assert!(rm_result.is_denied());
        assert_eq!(rm_result.pack_id(), Some("core.filesystem"));
    }

    #[test]
    fn allowlisting_one_rule_does_not_disable_other_packs() {
        let mut config = default_config();
        config.packs.enabled.push("strict_git".to_string());

        let compiled = config.overrides.compile();
        let allowlists =
            project_allowlists_for_rule("core.git:push-force-long", "allow core force");

        // This command matches BOTH core.git and strict_git.
        // We allowlisted core.git:push-force-long.
        // So core.git should ALLOW it.
        // But strict_git should still DENY it (as it checks later and isn't allowlisted).
        let result = evaluate_command(
            "git push origin main --force",
            &config,
            &["git"],
            &compiled,
            &allowlists,
        );

        assert!(result.is_denied());
        // strict_git checks AFTER core.git.
        // core.git allows it (due to override).
        // strict_git blocks it.
        // So we expect strict_git.
        assert_eq!(result.pack_id(), Some("strict_git"));
        assert_eq!(
            result
                .pattern_info
                .as_ref()
                .unwrap()
                .pattern_name
                .as_deref(),
            Some("push-force-any") // strict_git rule name
        );
    }

    // =========================================================================
    // Evaluator Behavior Tests (git_safety_guard-99e.3.5, git_safety_guard-1g6)
    // =========================================================================
    //
    // These tests verify evaluator behavior using real pack patterns.
    // Mock types removed per git_safety_guard-1g6.

    /// Table-driven test: commands that should be ALLOWED.
    #[test]
    fn evaluator_allows_safe_commands() {
        let config = default_config();
        let compiled = default_compiled_overrides();
        let allowlists = default_allowlists();
        let keywords = &["git", "rm", "docker", "kubectl"];

        let test_cases = [
            // Non-relevant commands (quick-rejected)
            "ls -la",
            "cargo build --release",
            "npm install",
            "echo hello",
            "cat /etc/passwd",
            // Empty command
            "",
        ];

        for cmd in test_cases {
            let result = evaluate_command(cmd, &config, keywords, &compiled, &allowlists);
            assert!(
                result.is_allowed(),
                "Expected ALLOWED for {cmd:?}, got DENIED"
            );
        }
    }

    /// Test: config allow overrides work correctly.
    #[test]
    fn evaluator_respects_config_allow_override() {
        let config = default_config();
        let compiled = default_compiled_overrides();

        let tmp = std::env::temp_dir();
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = tmp.join(format!(
            "dcg_allowlist_test_{}_{}.toml",
            std::process::id(),
            unique
        ));

        let toml = r#"
            [[allow]]
            rule = "core.git:reset-hard"
            reason = "integration test"
        "#;
        std::fs::write(&path, toml).expect("write allowlist file");

        let allowlists = LayeredAllowlist::load_from_paths(Some(path), None, None);

        let result = evaluate_command(
            "git reset --hard",
            &config,
            &["git"],
            &compiled,
            &allowlists,
        );
        assert!(result.is_allowed());
        assert!(result.allowlist_override.is_some());
    }

    // =========================================================================
    // Match Span Tests (git_safety_guard-99e.2.4)
    // =========================================================================

    #[test]
    fn truncate_preview_handles_utf8_safely() {
        // ASCII string
        let short = "hello";
        assert_eq!(super::truncate_preview(short, 10), "hello");

        // Exactly at limit
        let exact = "hello";
        assert_eq!(super::truncate_preview(exact, 5), "hello");

        // Over limit, needs truncation
        let long = "hello world";
        assert_eq!(super::truncate_preview(long, 8), "hello...");

        // UTF-8 multibyte characters (should not break in middle of char)
        let japanese = "こんにちは世界"; // 7 chars, 21 bytes
        let truncated = super::truncate_preview(japanese, 5);
        assert!(truncated.ends_with("..."));
        // Should have 2 chars + "..."
        assert_eq!(truncated, "こん...");

        // Emoji
        let emoji = "🔥🔥🔥🔥🔥"; // 5 emoji, 20 bytes
        let truncated_emoji = super::truncate_preview(emoji, 3);
        assert_eq!(truncated_emoji, "..."); // 0 chars + "..." since 3-3=0
    }

    #[test]
    fn extract_match_preview_bounds_check() {
        let cmd = "rm -rf /important";

        // Normal span
        let span = super::MatchSpan { start: 0, end: 2 };
        assert_eq!(super::extract_match_preview(cmd, &span), "rm");

        // Span at end
        let span_end = super::MatchSpan { start: 7, end: 17 };
        assert_eq!(super::extract_match_preview(cmd, &span_end), "/important");

        // Span beyond bounds (should clamp)
        let span_overflow = super::MatchSpan {
            start: 0,
            end: 1000,
        };
        assert_eq!(
            super::extract_match_preview(cmd, &span_overflow),
            "rm -rf /important"
        );

        // Start beyond end (should return empty)
        let span_invalid = super::MatchSpan {
            start: 100,
            end: 50,
        };
        assert_eq!(super::extract_match_preview(cmd, &span_invalid), "");
    }

    #[test]
    fn extract_match_preview_handles_invalid_utf8_boundaries() {
        // Multi-byte UTF-8: "日本" is 6 bytes (3 bytes per character)
        let cmd = "日本語"; // 9 bytes, 3 characters

        // Valid boundaries (0, 3, 6, 9 are all valid)
        let valid_span = super::MatchSpan { start: 0, end: 3 };
        assert_eq!(super::extract_match_preview(cmd, &valid_span), "日");

        // Invalid start boundary (byte 1 is middle of first char)
        // Should snap forward to byte 3 (start of second char)
        let invalid_start = super::MatchSpan { start: 1, end: 6 };
        assert_eq!(super::extract_match_preview(cmd, &invalid_start), "本");

        // Invalid end boundary (byte 4 is middle of second char)
        // Should snap backward to byte 3 (end of first char)
        let invalid_end = super::MatchSpan { start: 0, end: 4 };
        assert_eq!(super::extract_match_preview(cmd, &invalid_end), "日");

        // Both boundaries invalid - should still not panic
        let both_invalid = super::MatchSpan { start: 1, end: 4 };
        // start snaps to 3, end snaps to 3, so start >= end -> empty
        assert_eq!(super::extract_match_preview(cmd, &both_invalid), "");

        // Span entirely within a character (start=1, end=2)
        // Both snap to boundaries, resulting in empty
        let within_char = super::MatchSpan { start: 1, end: 2 };
        assert_eq!(super::extract_match_preview(cmd, &within_char), "");
    }

    #[test]
    fn heredoc_matches_include_span_info() {
        let mut config = default_config();
        config.packs.enabled.push("system.core".to_string());
        let compiled = config.overrides.compile();
        let allowlists = default_allowlists();
        let enabled_packs = config.enabled_pack_ids();
        let keywords_vec = crate::packs::REGISTRY.collect_enabled_keywords(&enabled_packs);
        let keywords: Vec<&str> = keywords_vec.clone();

        // Heredoc containing dangerous command
        let cmd = "cat <<'EOF'\nrm -rf /\nEOF";

        let result = evaluate_command(cmd, &config, &keywords, &compiled, &allowlists);

        if result.is_denied() {
            if let Some(ref pattern_info) = result.pattern_info {
                // If there's a span, verify it's valid
                if let Some(span) = pattern_info.matched_span {
                    assert!(span.start <= span.end, "Span start should not exceed end");
                    assert!(
                        span.end <= cmd.len(),
                        "Span end should not exceed command length"
                    );
                    let matched = cmd.get(span.start..span.end).unwrap_or("");
                    assert!(
                        matched.contains("rm -rf /"),
                        "Matched span should point into heredoc content"
                    );
                }
            }
        }
    }

    #[test]
    fn match_span_maps_to_original_with_wrappers() {
        let mut config = default_config();
        config.packs.enabled.push("core.git".to_string());
        let compiled = config.overrides.compile();
        let allowlists = default_allowlists();
        let enabled_packs = config.enabled_pack_ids();
        let keywords_vec = crate::packs::REGISTRY.collect_enabled_keywords(&enabled_packs);
        let keywords: Vec<&str> = keywords_vec.clone();

        let cmd = "sudo git reset --hard";
        let result = evaluate_command(cmd, &config, &keywords, &compiled, &allowlists);

        assert!(result.is_denied(), "Command should be denied");
        let pattern_info = result.pattern_info.expect("Expected pattern info");
        let span = pattern_info.matched_span.expect("Expected matched span");
        let matched = cmd.get(span.start..span.end).unwrap_or("");
        assert_eq!(matched, "git reset --hard");
    }

    #[test]
    fn match_span_determinism() {
        let mut config = default_config();
        config.packs.enabled.push("system.core".to_string());
        let compiled = config.overrides.compile();
        let allowlists = default_allowlists();
        let enabled_packs = config.enabled_pack_ids();
        let keywords_vec = crate::packs::REGISTRY.collect_enabled_keywords(&enabled_packs);
        let keywords: Vec<&str> = keywords_vec.clone();

        let cmd = "rm -rf /";

        // Run multiple times and verify same result
        let result1 = evaluate_command(cmd, &config, &keywords, &compiled, &allowlists);
        let result2 = evaluate_command(cmd, &config, &keywords, &compiled, &allowlists);

        assert_eq!(result1.decision, result2.decision);
        assert_eq!(
            result1.pattern_info.as_ref().map(|p| p.matched_span),
            result2.pattern_info.as_ref().map(|p| p.matched_span),
            "Match span should be deterministic"
        );
        assert_eq!(
            result1
                .pattern_info
                .as_ref()
                .map(|p| p.matched_text_preview.as_ref()),
            result2
                .pattern_info
                .as_ref()
                .map(|p| p.matched_text_preview.as_ref()),
            "Match text preview should be deterministic"
        );
    }

    // =========================================================================
    // Deadline / Fail-Open Tests (git_safety_guard-99e.14)
    // =========================================================================

    mod deadline_tests {
        use super::*;
        use crate::perf::Deadline;
        use std::time::Duration;

        fn test_heredoc_settings() -> crate::config::HeredocSettings {
            crate::config::Config::default().heredoc_settings()
        }

        /// When deadline is already exceeded (zero duration), evaluation should fail-open immediately.
        #[test]
        fn exceeded_deadline_fails_open() {
            let compiled_overrides = default_compiled_overrides();
            let allowlists = default_allowlists();
            let heredoc_settings = test_heredoc_settings();
            let enabled_keywords: Vec<&str> = vec!["git", "rm"];
            let ordered_packs: Vec<String> = vec!["core.git".to_string()];
            let keyword_index = crate::packs::REGISTRY.build_enabled_keyword_index(&ordered_packs);

            // Create a deadline with zero duration - should be immediately exceeded
            let deadline = Deadline::new(Duration::ZERO);

            let result = evaluate_command_with_pack_order_deadline(
                "git reset --hard",
                &enabled_keywords,
                &ordered_packs,
                keyword_index.as_ref(),
                &compiled_overrides,
                &allowlists,
                &heredoc_settings,
                &PolicyConfig::default(),
                &crate::config::ConfidenceConfig::default(),
                None,
                Some(&deadline),
            );

            // Should allow due to budget exhaustion, not deny
            assert!(
                result.is_allowed(),
                "Zero-duration deadline should fail open and allow command"
            );
            assert!(
                result.skipped_due_to_budget,
                "Result should indicate it was skipped due to budget"
            );
        }

        /// Normal deadline should allow evaluation to proceed.
        #[test]
        fn normal_deadline_allows_evaluation() {
            let compiled_overrides = default_compiled_overrides();
            let allowlists = default_allowlists();
            let heredoc_settings = test_heredoc_settings();
            let enabled_keywords: Vec<&str> = vec!["git", "rm"];
            let ordered_packs: Vec<String> = vec!["core.git".to_string()];
            let keyword_index = crate::packs::REGISTRY.build_enabled_keyword_index(&ordered_packs);

            // Create a generous deadline
            let deadline = Deadline::new(Duration::from_secs(10));

            let result = evaluate_command_with_pack_order_deadline(
                "git reset --hard",
                &enabled_keywords,
                &ordered_packs,
                keyword_index.as_ref(),
                &compiled_overrides,
                &allowlists,
                &heredoc_settings,
                &PolicyConfig::default(),
                &crate::config::ConfidenceConfig::default(),
                None,
                Some(&deadline),
            );

            // Should deny the destructive command normally
            assert!(
                result.is_denied(),
                "Normal deadline should allow evaluation to proceed and deny destructive command"
            );
            assert!(
                !result.skipped_due_to_budget,
                "Result should not indicate budget skip"
            );
        }

        /// No deadline (None) should allow evaluation to proceed.
        #[test]
        fn no_deadline_allows_evaluation() {
            let compiled_overrides = default_compiled_overrides();
            let allowlists = default_allowlists();
            let heredoc_settings = test_heredoc_settings();
            let enabled_keywords: Vec<&str> = vec!["git", "rm"];
            let ordered_packs: Vec<String> = vec!["core.git".to_string()];
            let keyword_index = crate::packs::REGISTRY.build_enabled_keyword_index(&ordered_packs);

            let result = evaluate_command_with_pack_order_deadline(
                "git reset --hard",
                &enabled_keywords,
                &ordered_packs,
                keyword_index.as_ref(),
                &compiled_overrides,
                &allowlists,
                &heredoc_settings,
                &PolicyConfig::default(),
                &crate::config::ConfidenceConfig::default(),
                None,
                None, // No deadline
            );

            // Should deny the destructive command normally
            assert!(
                result.is_denied(),
                "No deadline should allow evaluation to proceed and deny destructive command"
            );
            assert!(
                !result.skipped_due_to_budget,
                "Result should not indicate budget skip"
            );
        }

        /// Safe commands should be allowed even with tight deadline.
        #[test]
        fn safe_command_with_deadline() {
            let compiled_overrides = default_compiled_overrides();
            let allowlists = default_allowlists();
            let heredoc_settings = test_heredoc_settings();
            let enabled_keywords: Vec<&str> = vec!["git", "rm"];
            let ordered_packs: Vec<String> = vec!["core.git".to_string()];
            let keyword_index = crate::packs::REGISTRY.build_enabled_keyword_index(&ordered_packs);

            // Generous deadline for safe command
            let deadline = Deadline::new(Duration::from_secs(10));

            let result = evaluate_command_with_pack_order_deadline(
                "git status",
                &enabled_keywords,
                &ordered_packs,
                keyword_index.as_ref(),
                &compiled_overrides,
                &allowlists,
                &heredoc_settings,
                &PolicyConfig::default(),
                &crate::config::ConfidenceConfig::default(),
                None,
                Some(&deadline),
            );

            // Should allow safe command
            assert!(result.is_allowed(), "Safe command should be allowed");
            assert!(
                !result.skipped_due_to_budget,
                "Safe command should not trigger budget skip"
            );
        }

        /// Test the `allowed_due_to_budget()` result structure.
        #[test]
        fn allowed_due_to_budget_structure() {
            let result = EvaluationResult::allowed_due_to_budget();

            assert!(result.is_allowed());
            assert!(!result.is_denied());
            assert!(result.skipped_due_to_budget);
            assert!(result.pattern_info.is_none());
            assert!(result.allowlist_override.is_none());
            assert!(result.effective_mode.is_none());
        }

        // The pack scan running out of budget AFTER the heredoc stage finished is reachable only
        // by timing: the heredoc stage refuses to start with less than 20ms left, the pack scan
        // gives up with less than 1ms. So these ask `answer_after_pack_scan` directly, with
        // `allowed_due_to_budget()` -- the value every budget exit of the pack scan returns --
        // standing where a real mid-pack budget skip would
        // (.agent-config-dcg-postpack-budget-branch-unpinned-77ih2).

        fn heredoc_rule_denial() -> EvaluationResult {
            EvaluationResult::denied_by_pack_pattern(
                "heredoc.python",
                "shutil_rmtree",
                "shutil.rmtree() recursively deletes directories",
                None,
                crate::packs::Severity::Critical,
                &[],
            )
        }

        fn answer_with(
            result: EvaluationResult,
            heredoc_pending: Option<EvaluationResult>,
            heredoc_allowlist_hit: Option<(PatternMatch, AllowlistLayer, String)>,
        ) -> EvaluationResult {
            answer_after_pack_scan(
                result,
                heredoc_pending,
                heredoc_allowlist_hit,
                &PolicyConfig::default(),
                &crate::config::ConfidenceConfig::default(),
                "python3 -c \"import shutil; shutil.rmtree('/p')\" && git stash clear",
            )
        }

        /// A budget skip outranks a heredoc match the policy only warns: the hook denies a
        /// budget skip, and returning the held warning instead would let the command run.
        #[test]
        fn a_pack_budget_skip_is_not_replaced_by_a_held_heredoc_warning() {
            // Control: a clean pack scan returns the held match, so it is live input.
            let clean = answer_with(
                EvaluationResult::allowed(),
                Some(heredoc_rule_denial()),
                None,
            );
            assert!(
                clean.is_denied() && clean.pattern_info.is_some(),
                "control: a clean pack scan must return the held heredoc match"
            );

            let result = answer_with(
                EvaluationResult::allowed_due_to_budget(),
                Some(heredoc_rule_denial()),
                None,
            );
            assert!(
                result.skipped_due_to_budget,
                "a pack-scan budget skip must survive a held heredoc warning"
            );
            assert!(
                result.pattern_info.is_none(),
                "a budget skip must not be replaced by the held heredoc match"
            );
        }

        /// A budget skip is not relabelled as an allow by a heredoc allowlist hit: the hook
        /// denies a budget skip, and an allowlist explanation would turn it into an allow.
        #[test]
        fn a_pack_budget_skip_is_not_relabelled_by_a_heredoc_allowlist_hit() {
            let hit = || {
                Some((
                    heredoc_rule_denial()
                        .pattern_info
                        .expect("a pack-pattern denial carries its match"),
                    AllowlistLayer::Project,
                    "allowlisted in this project".to_string(),
                ))
            };

            // Control: the same hit does explain a clean pack scan, so it is live input.
            let clean = answer_with(EvaluationResult::allowed(), None, hit());
            assert!(
                clean.allowlist_override.is_some(),
                "control: a clean pack scan must be explained by the heredoc allowlist hit"
            );

            let result = answer_with(EvaluationResult::allowed_due_to_budget(), None, hit());
            assert!(
                result.skipped_due_to_budget,
                "a pack-scan budget skip must survive a heredoc allowlist hit"
            );
            assert!(
                result.allowlist_override.is_none(),
                "a budget skip must not carry an allowlist explanation"
            );
        }
    }

    #[test]
    fn integration_allowlist_file_overrides_deny() {
        let config = default_config();
        let compiled = default_compiled_overrides();

        let tmp = std::env::temp_dir();
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = tmp.join(format!(
            "dcg_allowlist_test_{}_{}.toml",
            std::process::id(),
            unique
        ));

        let toml = r#"
            [[allow]]
            rule = "core.git:reset-hard"
            reason = "integration test"
        "#;
        std::fs::write(&path, toml).expect("write allowlist file");

        let allowlists = LayeredAllowlist::load_from_paths(Some(path), None, None);

        let result = evaluate_command(
            "git reset --hard",
            &config,
            &["git"],
            &compiled,
            &allowlists,
        );
        assert!(result.is_allowed());
        assert!(result.allowlist_override.is_some());
    }

    // =========================================================================
    // Confidence Tiering Tests (git_safety_guard-oien.2.2)
    // =========================================================================
    //
    // These tests verify that Medium/Low severity patterns are evaluated (not skipped)
    // and the evaluator returns Deny results that the policy layer can convert to Warn/Log.

    #[test]
    fn medium_severity_patterns_are_evaluated() {
        // Test that Medium severity patterns are matched and return Deny results.
        // The policy layer in main.rs will convert these to Warn mode.
        let mut config = default_config();
        config.packs.enabled.push("containers.docker".to_string());
        let compiled = config.overrides.compile();
        let allowlists = default_allowlists();

        // docker image prune is a Medium severity pattern
        let result = evaluate_command(
            "docker image prune",
            &config,
            &["docker"],
            &compiled,
            &allowlists,
        );

        // Evaluator should return Deny (policy layer converts to Warn)
        assert!(
            result.is_denied(),
            "Medium severity pattern should be evaluated and return Deny"
        );

        // Verify severity is Medium
        let info = result
            .pattern_info
            .as_ref()
            .expect("should have pattern info");
        assert_eq!(
            info.severity,
            Some(crate::packs::Severity::Medium),
            "Pattern should have Medium severity"
        );
        assert_eq!(info.pack_id.as_deref(), Some("containers.docker"));
        assert_eq!(info.pattern_name.as_deref(), Some("image-prune"));
    }

    #[test]
    fn medium_severity_git_patterns_are_evaluated() {
        // Test git branch -D and stash drop (both Medium severity)
        let config = default_config();
        let compiled = config.overrides.compile();
        let allowlists = default_allowlists();

        // git branch -D is Medium severity
        let branch_result = evaluate_command(
            "git branch -D feature-branch",
            &config,
            &["git"],
            &compiled,
            &allowlists,
        );
        assert!(
            branch_result.is_denied(),
            "git branch -D should be evaluated"
        );
        let branch_info = branch_result.pattern_info.as_ref().unwrap();
        assert_eq!(branch_info.severity, Some(crate::packs::Severity::Medium));
        assert_eq!(
            branch_info.pattern_name.as_deref(),
            Some("branch-force-delete")
        );

        // git stash drop is Medium severity
        let stash_result = evaluate_command(
            "git stash drop stash@{0}",
            &config,
            &["git"],
            &compiled,
            &allowlists,
        );
        assert!(
            stash_result.is_denied(),
            "git stash drop should be evaluated"
        );
        let stash_info = stash_result.pattern_info.as_ref().unwrap();
        assert_eq!(stash_info.severity, Some(crate::packs::Severity::Medium));
        assert_eq!(stash_info.pattern_name.as_deref(), Some("stash-drop"));
    }

    #[test]
    fn critical_patterns_still_return_critical_severity() {
        // Ensure Critical patterns are unchanged
        let config = default_config();
        let compiled = config.overrides.compile();
        let allowlists = default_allowlists();

        // git reset --hard is Critical
        let result = evaluate_command(
            "git reset --hard",
            &config,
            &["git"],
            &compiled,
            &allowlists,
        );
        assert!(result.is_denied());
        let info = result.pattern_info.as_ref().unwrap();
        assert_eq!(
            info.severity,
            Some(crate::packs::Severity::Critical),
            "git reset --hard should remain Critical severity"
        );

        // git stash clear is Critical (vs stash drop which is Medium)
        let clear_result =
            evaluate_command("git stash clear", &config, &["git"], &compiled, &allowlists);
        assert!(clear_result.is_denied());
        let clear_info = clear_result.pattern_info.as_ref().unwrap();
        assert_eq!(
            clear_info.severity,
            Some(crate::packs::Severity::Critical),
            "git stash clear should remain Critical severity"
        );
    }

    #[test]
    fn policy_converts_medium_to_warn_mode() {
        // Test the policy layer correctly converts Medium severity to Warn mode.
        // This simulates what main.rs does after receiving the evaluation result.
        let policy = crate::config::PolicyConfig::default();

        // Medium severity should resolve to Warn mode
        let mode = policy.resolve_mode(
            Some("containers.docker"),
            Some("image-prune"),
            Some(crate::packs::Severity::Medium),
        );
        assert_eq!(
            mode,
            crate::packs::DecisionMode::Warn,
            "Medium severity should default to Warn mode"
        );

        // Critical severity should resolve to Deny mode
        let critical_mode = policy.resolve_mode(
            Some("core.git"),
            Some("reset-hard"),
            Some(crate::packs::Severity::Critical),
        );
        assert_eq!(
            critical_mode,
            crate::packs::DecisionMode::Deny,
            "Critical severity should always be Deny mode"
        );
    }

    // =========================================================================
    // UTF-8 Safe Windowing Tests (git_safety_guard-jpfm.2)
    // =========================================================================

    #[test]
    fn window_command_short_command_unchanged() {
        let cmd = "git reset --hard";
        let span = MatchSpan { start: 0, end: 16 };
        let result = window_command(cmd, &span, 80);

        assert_eq!(result.display, cmd);
        assert!(result.adjusted_span.is_some());
        let adj = result.adjusted_span.unwrap();
        assert_eq!(adj.start, 0);
        assert_eq!(adj.end, 16);
    }

    #[test]
    fn window_command_long_command_with_ellipsis() {
        // Create a long command with match in the middle
        let prefix = "a".repeat(50);
        let suffix = "b".repeat(50);
        let match_text = "git reset --hard";
        let cmd = format!("{prefix}{match_text}{suffix}");
        let span = MatchSpan {
            start: 50,
            end: 50 + 16,
        };

        let result = window_command(&cmd, &span, 40);

        // Should have ellipsis on both sides
        assert!(result.display.starts_with("..."));
        assert!(result.display.ends_with("..."));
        assert!(result.display.contains("git reset --hard"));

        // Adjusted span should point to the match within the windowed string
        let adj = result.adjusted_span.expect("Should have adjusted span");
        let windowed_match: String = result
            .display
            .chars()
            .skip(adj.start)
            .take(adj.end - adj.start)
            .collect();
        assert_eq!(windowed_match, "git reset --hard");
    }

    #[test]
    fn window_command_match_at_start() {
        let match_text = "rm -rf /";
        let suffix = "x".repeat(100);
        let cmd = format!("{match_text}{suffix}");
        let span = MatchSpan { start: 0, end: 8 };

        let result = window_command(&cmd, &span, 40);

        // Should NOT have left ellipsis, but should have right
        assert!(!result.display.starts_with("..."));
        assert!(result.display.ends_with("..."));
        assert!(result.display.contains("rm -rf /"));

        let adj = result.adjusted_span.expect("Should have adjusted span");
        assert_eq!(adj.start, 0);
    }

    #[test]
    fn window_command_match_at_end() {
        let prefix = "y".repeat(100);
        let match_text = "rm -rf /";
        let cmd = format!("{prefix}{match_text}");
        let span = MatchSpan {
            start: 100,
            end: 108,
        };

        let result = window_command(&cmd, &span, 40);

        // Should have left ellipsis, but NOT right
        assert!(result.display.starts_with("..."));
        assert!(!result.display.ends_with("..."));
        assert!(result.display.contains("rm -rf /"));
    }

    #[test]
    fn window_command_utf8_multibyte_chars() {
        // Test with UTF-8 multibyte characters (emoji)
        let cmd = "echo 🎉🎊🎈 && rm -rf / && echo done";
        // "rm -rf /" starts at byte position after "echo 🎉🎊🎈 && "
        // Each emoji is 4 bytes, so: "echo " (5) + 3*4 (12) + " && " (4) = 21 bytes
        let span = MatchSpan { start: 21, end: 29 }; // "rm -rf /"

        let result = window_command(cmd, &span, 50);

        assert!(result.display.contains("rm -rf /"));
        assert!(result.adjusted_span.is_some());
    }

    #[test]
    fn window_command_invalid_span_handles_gracefully() {
        let cmd = "short";
        let span = MatchSpan {
            start: 100,
            end: 200,
        }; // Way past end

        let result = window_command(cmd, &span, 80);

        // Should return full command but no span
        assert_eq!(result.display, "short");
        assert!(result.adjusted_span.is_none());
    }

    // =============================================================================
    // Git branch-aware strictness tests
    // =============================================================================

    mod branch_strictness_tests {
        use super::*;
        use crate::config::{GitAwarenessConfig, StrictnessLevel};
        use crate::packs::Severity;
        use std::path::Path;
        use std::process::Command;

        fn config_with_git_awareness(enabled: bool) -> Config {
            let mut config = Config::default();
            config.git_awareness.enabled = enabled;
            config
        }

        fn create_deny_result_with_severity(severity: Severity) -> EvaluationResult {
            EvaluationResult {
                decision: EvaluationDecision::Deny,
                pattern_info: Some(PatternMatch {
                    pack_id: Some("test.pack".to_string()),
                    pattern_name: Some("test_pattern".to_string()),
                    severity: Some(severity),
                    reason: "Test reason".to_string(),
                    source: MatchSource::Pack,
                    matched_span: None,
                    matched_text_preview: None,
                    explanation: None,
                    suggestions: &[],
                }),
                allowlist_override: None,
                effective_mode: Some(crate::packs::DecisionMode::Deny),
                skipped_due_to_budget: false,
                branch_context: None,
            }
        }

        fn run_git(repo_path: &Path, args: &[&str]) {
            let output = Command::new("git")
                .current_dir(repo_path)
                .args(args)
                .output()
                .expect("failed to run git command");
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fn init_git_repo(repo_path: &Path, branch: &str) {
            run_git(repo_path, &["init"]);
            run_git(
                repo_path,
                &["config", "user.email", "dcg-tests@example.com"],
            );
            run_git(repo_path, &["config", "user.name", "DCG Tests"]);
            run_git(repo_path, &["checkout", "-b", branch]);
        }

        #[test]
        fn disabled_git_awareness_returns_unchanged_result() {
            let config = config_with_git_awareness(false);
            let result = create_deny_result_with_severity(Severity::High);

            let modified = apply_branch_strictness(result, &config, None);

            // Decision should remain Deny
            assert_eq!(modified.decision, EvaluationDecision::Deny);
            // No branch context should be set
            assert!(modified.branch_context.is_none());
        }

        #[test]
        fn strictness_level_should_block_checks_critical() {
            assert!(StrictnessLevel::Critical.should_block(Severity::Critical));
            assert!(!StrictnessLevel::Critical.should_block(Severity::High));
            assert!(!StrictnessLevel::Critical.should_block(Severity::Medium));
            assert!(!StrictnessLevel::Critical.should_block(Severity::Low));
        }

        #[test]
        fn strictness_level_should_block_checks_high() {
            assert!(StrictnessLevel::High.should_block(Severity::Critical));
            assert!(StrictnessLevel::High.should_block(Severity::High));
            assert!(!StrictnessLevel::High.should_block(Severity::Medium));
            assert!(!StrictnessLevel::High.should_block(Severity::Low));
        }

        #[test]
        fn strictness_level_should_block_checks_medium() {
            assert!(StrictnessLevel::Medium.should_block(Severity::Critical));
            assert!(StrictnessLevel::Medium.should_block(Severity::High));
            assert!(StrictnessLevel::Medium.should_block(Severity::Medium));
            assert!(!StrictnessLevel::Medium.should_block(Severity::Low));
        }

        #[test]
        fn strictness_level_should_block_checks_all() {
            assert!(StrictnessLevel::All.should_block(Severity::Critical));
            assert!(StrictnessLevel::All.should_block(Severity::High));
            assert!(StrictnessLevel::All.should_block(Severity::Medium));
            assert!(StrictnessLevel::All.should_block(Severity::Low));
        }

        #[test]
        fn git_awareness_config_is_protected_branch() {
            let config = GitAwarenessConfig {
                enabled: true,
                protected_branches: vec!["main".to_string(), "master".to_string()],
                protected_strictness: StrictnessLevel::All,
                relaxed_branches: vec![],
                relaxed_strictness: StrictnessLevel::Critical,
                default_strictness: StrictnessLevel::High,
                relaxed_disabled_packs: vec![],
                show_branch_in_output: true,
                warn_if_not_git: false,
            };

            assert!(config.is_protected_branch(Some("main")));
            assert!(config.is_protected_branch(Some("master")));
            assert!(!config.is_protected_branch(Some("feature/test")));
            assert!(!config.is_protected_branch(None));
        }

        #[test]
        fn git_awareness_config_is_relaxed_branch_with_glob() {
            let config = GitAwarenessConfig {
                enabled: true,
                protected_branches: vec![],
                protected_strictness: StrictnessLevel::All,
                relaxed_branches: vec!["feature/*".to_string(), "experiment/*".to_string()],
                relaxed_strictness: StrictnessLevel::Critical,
                default_strictness: StrictnessLevel::High,
                relaxed_disabled_packs: vec![],
                show_branch_in_output: true,
                warn_if_not_git: false,
            };

            assert!(config.is_relaxed_branch(Some("feature/my-feature")));
            assert!(config.is_relaxed_branch(Some("experiment/test")));
            assert!(!config.is_relaxed_branch(Some("main")));
            assert!(!config.is_relaxed_branch(None));
        }

        #[test]
        fn git_awareness_config_strictness_for_branch() {
            let config = GitAwarenessConfig {
                enabled: true,
                protected_branches: vec!["main".to_string()],
                protected_strictness: StrictnessLevel::All,
                relaxed_branches: vec!["feature/*".to_string()],
                relaxed_strictness: StrictnessLevel::Critical,
                default_strictness: StrictnessLevel::High,
                relaxed_disabled_packs: vec![],
                show_branch_in_output: true,
                warn_if_not_git: false,
            };

            // Protected branch gets protected strictness
            assert_eq!(
                config.strictness_for_branch(Some("main")),
                StrictnessLevel::All
            );
            // Relaxed branch gets relaxed strictness
            assert_eq!(
                config.strictness_for_branch(Some("feature/test")),
                StrictnessLevel::Critical
            );
            // Other branch gets default strictness
            assert_eq!(
                config.strictness_for_branch(Some("develop")),
                StrictnessLevel::High
            );
            // No branch gets default strictness
            assert_eq!(config.strictness_for_branch(None), StrictnessLevel::High);
        }

        #[test]
        fn git_awareness_not_in_repo_uses_default_strictness() {
            // When not in a git repo, evaluation should use default strictness
            // and not panic or error. This tests graceful degradation.
            let mut config = Config::default();
            config.git_awareness.enabled = true;
            config.git_awareness.warn_if_not_git = false; // Don't emit warning in tests

            // Create a result that would normally be blocked
            let result = EvaluationResult {
                decision: EvaluationDecision::Deny,
                pattern_info: Some(PatternMatch {
                    reason: "test reason".to_string(),
                    pattern_name: Some("test-pattern".to_string()),
                    pack_id: Some("test.pack".to_string()),
                    severity: Some(crate::packs::Severity::High),
                    source: MatchSource::Pack,
                    matched_span: None,
                    matched_text_preview: None,
                    explanation: None,
                    suggestions: &[],
                }),
                allowlist_override: None,
                branch_context: None,
                effective_mode: None,
                skipped_due_to_budget: false,
            };

            // Applying branch strictness at a non-git path should return unchanged result
            let temp_dir = std::env::temp_dir();
            // Create a unique subdir that is definitely not a git repo
            let unique_dir = temp_dir.join(format!("dcg_test_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&unique_dir);

            // Apply branch strictness at the temp path (not a git repo)
            let modified_result =
                apply_branch_strictness(result.clone(), &config, Some(unique_dir.as_path()));

            // Result should be unchanged when not in a git repo (graceful degradation)
            assert_eq!(modified_result.decision, result.decision);
            assert!(
                modified_result.branch_context.is_none(),
                "Branch context should be None when not in a git repo"
            );

            // Clean up
            let _ = std::fs::remove_dir(&unique_dir);
        }

        #[test]
        fn git_awareness_warn_if_not_git_config() {
            // Test that the warn_if_not_git config option exists and can be set
            let mut config = Config::default();

            // Default should be false
            assert!(
                !config.git_awareness.warn_if_not_git,
                "warn_if_not_git should default to false"
            );

            // Should be settable
            config.git_awareness.warn_if_not_git = true;
            assert!(config.git_awareness.warn_if_not_git);
        }

        #[test]
        fn relaxed_branch_can_downgrade_deny_to_allow() {
            let temp = tempfile::tempdir().expect("tempdir");
            init_git_repo(temp.path(), "feature/relaxed");

            let mut config = Config::default();
            config.git_awareness.enabled = true;
            config.git_awareness.protected_branches = vec!["main".to_string()];
            config.git_awareness.protected_strictness = StrictnessLevel::All;
            config.git_awareness.relaxed_branches = vec!["feature/*".to_string()];
            config.git_awareness.relaxed_strictness = StrictnessLevel::Critical;
            config.git_awareness.default_strictness = StrictnessLevel::High;
            config.git_awareness.warn_if_not_git = false;

            let result = create_deny_result_with_severity(Severity::Low);
            let modified = apply_branch_strictness(result, &config, Some(temp.path()));

            assert_eq!(modified.decision, EvaluationDecision::Allow);

            let branch_context = modified
                .branch_context
                .expect("branch context should be populated");
            assert_eq!(
                branch_context.branch_name.as_deref(),
                Some("feature/relaxed")
            );
            assert!(!branch_context.is_protected);
            assert!(branch_context.is_relaxed);
            assert_eq!(branch_context.strictness, StrictnessLevel::Critical);
            assert!(branch_context.affected_decision);
        }

        #[test]
        fn protected_branch_keeps_deny_for_blocked_severity() {
            let temp = tempfile::tempdir().expect("tempdir");
            init_git_repo(temp.path(), "main");

            let mut config = Config::default();
            config.git_awareness.enabled = true;
            config.git_awareness.protected_branches = vec!["main".to_string()];
            config.git_awareness.protected_strictness = StrictnessLevel::All;
            config.git_awareness.relaxed_branches = vec!["feature/*".to_string()];
            config.git_awareness.relaxed_strictness = StrictnessLevel::Critical;
            config.git_awareness.default_strictness = StrictnessLevel::High;
            config.git_awareness.warn_if_not_git = false;

            let result = create_deny_result_with_severity(Severity::High);
            let modified = apply_branch_strictness(result, &config, Some(temp.path()));

            assert_eq!(modified.decision, EvaluationDecision::Deny);

            let branch_context = modified
                .branch_context
                .expect("branch context should be populated");
            assert_eq!(branch_context.branch_name.as_deref(), Some("main"));
            assert!(branch_context.is_protected);
            assert!(!branch_context.is_relaxed);
            assert_eq!(branch_context.strictness, StrictnessLevel::All);
            assert!(!branch_context.affected_decision);
        }
    }
}

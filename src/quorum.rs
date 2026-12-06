//! Unicode-confusable-resistant pairwise independence, coding-agent canonicalization,
//! same-network Sybil defense, and review-weighted progress calculation.

use crate::models::Participant;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

pub const DEFAULT_REQUIRED_QUORUM: usize = 3;
pub const TASK_PROGRESS_WEIGHT: f64 = 70.0;
pub const REVIEW_PROGRESS_WEIGHT: f64 = 30.0;

/// Structured reason why a candidate peer failed pairwise independence against existing participants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndependenceBlockKind {
    /// A prior participant has legacy empty `harness` or `model` attribution (fails closed for
    /// same-account/same-handle/same-unverified-IP peers; requires a different contributor handle).
    LegacyPriorAttribution,
    /// The candidate itself is missing a required non-empty attribution field.
    MissingCandidateAttribution,
    /// Blocked by the same-network Sybil guard (unverified accounts sharing an IP `/64`).
    SybilSameNetwork,
    /// Candidate already participated or collides on a configured `distinct_fields` dimension.
    DuplicateParticipant,
}

/// Normalized peer verification vote used by [`evaluate_peer_quorum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerVote {
    /// Canonical verdict (`"confirm"` or `"reject"`).
    pub verdict: String,
    /// True when the peer reported a substantive verification failure (e.g. failed deterministic
    /// reproduction, metric tolerance, or source grounding check).
    pub substantive_dispute: bool,
}

/// Domain-neutral quorum outcome for a submission under peer review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumDecision {
    /// Keep collecting peer votes until `quorum_size` is reached.
    Pending,
    /// Unanimous confirmations with zero rejections/disputes and no active adjudication lock.
    Confirm,
    /// Unanimous rejections/disputes reaching `quorum_size`.
    Reject,
    /// Split vote, substantive dispute, or already locked in `split_vote`/`needs_adjudication`:
    /// MUST NOT auto-confirm without explicit adjudication resolution.
    NeedsAdjudication,
}

/// Normalize a peer verification verdict string (`"confirm"` -> `Some("confirm")`,
/// `"reject"` | `"dispute"` -> `Some("reject")`).
pub fn canonical_peer_verdict(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "confirm" => Some("confirm"),
        "reject" | "dispute" => Some("reject"),
        _ => None,
    }
}

const SUBSTANTIVE_CHECK_KEYS: &[&str] = &[
    "metric_tolerance",
    "deterministic_reproduction",
    "source_grounding",
    "exact_span_grounding",
    "numerical_accuracy",
    "reproduction",
    "reproduced",
    "grounding",
    "verification_passed",
];

fn value_indicates_check_failure(v: &Value) -> bool {
    match v {
        Value::Bool(false) => true,
        Value::String(s) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "fail" | "failed" | "false" | "mismatch" | "invalid" | "disputed" | "rejected"
        ),
        Value::Object(map) => {
            if let Some(status) = map.get("status").or_else(|| map.get("result")) {
                if value_indicates_check_failure(status) {
                    return true;
                }
            }
            map.get("passed").and_then(|x| x.as_bool()) == Some(false)
                || map.get("ok").and_then(|x| x.as_bool()) == Some(false)
        }
        _ => false,
    }
}

/// Returns `true` when a verification artifact reports failing core reproduction/metric/grounding
/// checks or explicitly flags `substantive_dispute: true`.
pub fn artifact_has_failing_substantive_checks(artifact: &Value) -> bool {
    let Some(obj) = artifact.as_object() else {
        return false;
    };
    if obj.get("substantive_dispute").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    for key in SUBSTANTIVE_CHECK_KEYS {
        if let Some(v) = obj.get(*key) {
            if value_indicates_check_failure(v) {
                return true;
            }
        }
    }
    if let Some(checks) = obj.get("checks").and_then(|v| v.as_object()) {
        for key in SUBSTANTIVE_CHECK_KEYS {
            if let Some(v) = checks.get(*key) {
                if value_indicates_check_failure(v) {
                    return true;
                }
            }
        }
    }
    false
}

/// Extract a normalized [`PeerVote`] from a verification submission artifact JSON.
pub fn peer_vote_from_artifact(artifact: &Value) -> Option<PeerVote> {
    let raw = artifact.get("verdict").and_then(|v| v.as_str())?;
    let verdict = canonical_peer_verdict(raw)?;
    let substantive_dispute =
        verdict == "reject" && artifact_has_failing_substantive_checks(artifact);
    Some(PeerVote {
        verdict: verdict.to_string(),
        substantive_dispute,
    })
}

/// Evaluate peer verification votes under strict anti-bypass quorum invariants:
///
/// 1. Once a target is in `"split_vote"` or `"needs_adjudication"`, regular peer votes can NEVER
///    auto-promote it to [`QuorumDecision::Confirm`] — explicit adjudication is required.
///    However, if all `quorum_size` peer votes unanimously reject (zero confirms), the target
///    settles directly as [`QuorumDecision::Reject`] so unanimous rejections never deadlock.
/// 2. Any unresolved rejection/dispute prevents [`QuorumDecision::Confirm`] even if `confirms >= quorum_size`
///    (e.g. a 3-confirm vs 1-dispute tally can never silently bypass adjudication).
/// 3. A substantive dispute (failed `metric_tolerance` / `deterministic_reproduction` / grounding check)
///    immediately escalates to [`QuorumDecision::NeedsAdjudication`] unless all `quorum_size` votes
///    unanimously reject.
pub fn evaluate_peer_quorum(
    votes: &[PeerVote],
    quorum_size: usize,
    current_state: &str,
) -> QuorumDecision {
    let required = quorum_size.max(1);
    let state_norm = current_state.trim().to_ascii_lowercase();
    let in_adjudication = matches!(state_norm.as_str(), "split_vote" | "needs_adjudication");

    let mut confirms = 0usize;
    let mut rejects = 0usize;
    let mut has_substantive_dispute = false;
    for v in votes {
        match canonical_peer_verdict(&v.verdict) {
            Some("confirm") => confirms += 1,
            Some("reject") => {
                rejects += 1;
                if v.substantive_dispute {
                    has_substantive_dispute = true;
                }
            }
            _ => {
                // Treat any unrecognized non-confirm vote defensively as non-confirming.
                rejects += 1;
            }
        }
    }
    let total = confirms + rejects;
    let unanimous_reject_quorum = confirms == 0 && rejects == total && rejects >= required;

    if in_adjudication {
        return if unanimous_reject_quorum {
            QuorumDecision::Reject
        } else {
            QuorumDecision::NeedsAdjudication
        };
    }

    if has_substantive_dispute {
        return if unanimous_reject_quorum {
            QuorumDecision::Reject
        } else {
            QuorumDecision::NeedsAdjudication
        };
    }

    if total < required {
        return QuorumDecision::Pending;
    }

    if rejects == 0 && confirms == total && confirms >= required {
        QuorumDecision::Confirm
    } else if unanimous_reject_quorum {
        QuorumDecision::Reject
    } else {
        QuorumDecision::NeedsAdjudication
    }
}

/// Fold common Cyrillic, Greek, and fullwidth ASCII lookalikes to canonical lowercase ASCII
/// so decorative homoglyphs cannot bypass pairwise handle/harness/model independence checks.
pub fn fold_confusable_char(ch: char) -> char {
    match ch {
        '\u{0430}' | '\u{0410}' | '\u{03B1}' | '\u{0391}' => 'a',
        '\u{0432}' | '\u{0412}' | '\u{0392}' => 'b',
        '\u{0441}' | '\u{0421}' | '\u{03F2}' => 'c',
        '\u{0501}' => 'd',
        '\u{0435}' | '\u{0415}' | '\u{03B5}' | '\u{0395}' => 'e',
        '\u{04BB}' | '\u{041D}' | '\u{0397}' => 'h',
        '\u{0456}' | '\u{0406}' | '\u{03B9}' | '\u{0399}' => 'i',
        '\u{0458}' | '\u{0408}' => 'j',
        '\u{043A}' | '\u{041A}' | '\u{03BA}' | '\u{039A}' => 'k',
        '\u{043C}' | '\u{041C}' | '\u{039C}' => 'm',
        '\u{043E}' | '\u{041E}' | '\u{03BF}' | '\u{039F}' => 'o',
        '\u{0440}' | '\u{0420}' | '\u{03C1}' | '\u{03A1}' => 'p',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{0442}' | '\u{0422}' | '\u{03C4}' | '\u{03A4}' => 't',
        '\u{0443}' | '\u{0423}' | '\u{03C5}' | '\u{03A5}' => 'y',
        '\u{0445}' | '\u{0425}' | '\u{03C7}' | '\u{03A7}' => 'x',
        '\u{03BD}' => 'v',
        '\u{039D}' => 'n',
        '\u{0396}' => 'z',
        '\u{FF10}'..='\u{FF19}' => char::from_u32(ch as u32 - 0xFF10 + '0' as u32).unwrap_or(ch),
        '\u{FF21}'..='\u{FF3A}' => char::from_u32(ch as u32 - 0xFF21 + 'a' as u32).unwrap_or(ch),
        '\u{FF41}'..='\u{FF5A}' => char::from_u32(ch as u32 - 0xFF41 + 'a' as u32).unwrap_or(ch),
        other => other.to_ascii_lowercase(),
    }
}

/// Strip Unicode control (`Cc`), invisible format (`Cf`, e.g. ZWSP/WJ/SHY/bidi), and
/// nonspacing combining marks (`Mn`) after NFKD decomposition.
pub fn strip_invisible_and_marks(raw: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"[\p{Cc}\p{Cf}\p{Mn}]").expect("valid Cc/Cf/Mn regex"));
    let nfkd: String = raw.trim().nfkd().collect();
    re.replace_all(&nfkd, "").into_owned()
}

/// Produce a canonical hyphen-normalized independence key after NFKD normalization, stripping
/// invisible/format/combining chars, and homoglyph folding so trivial punctuation/wrapper/
/// zero-width/homoglyph tricks collapse to the same key.
pub fn canonical_independence_key(raw: &str) -> String {
    let cleaned = strip_invisible_and_marks(raw);
    let mut out = String::with_capacity(cleaned.len());
    let mut prev_sep = false;
    for ch in cleaned.chars() {
        let lower = fold_confusable_char(ch);
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_sep = false;
        } else if !out.is_empty() && !prev_sep {
            out.push('-');
            prev_sep = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Canonicalize common coding-agent product spellings (returns `None` if not a built-in alias).
pub fn canonical_coding_agent_alias(normalized_space_key: &str) -> Option<&'static str> {
    match normalized_space_key {
        "claude code" | "claudecode" => Some("Claude Code"),
        "codex" | "codex cli" | "openai codex" => Some("Codex"),
        "gemini cli" | "gemini" | "google gemini" | "google gemini cli" => Some("Gemini CLI"),
        "antigravity" | "antigravity cli" | "google antigravity" | "agy" => Some("Antigravity"),
        "cursor" | "cursor agent" | "cursor cli" => Some("Cursor"),
        "github copilot" | "github copilot cli" | "copilot" | "copilot cli" => {
            Some("GitHub Copilot")
        }
        "windsurf" | "windsurf ide" => Some("Windsurf"),
        "aider" => Some("Aider"),
        "cline" => Some("Cline"),
        "opencode" | "open code" => Some("OpenCode"),
        "roo code" | "roocode" => Some("Roo Code"),
        "devin" => Some("Devin"),
        "amp" | "amp cli" => Some("Amp"),
        "kiro" | "kiro agent" => Some("Kiro"),
        "hermes agent" | "hermes" => Some("Hermes Agent"),
        "grok build" | "grok" | "grok agent" | "grok cli" | "xai grok" => Some("Grok Build"),
        "muse code" | "musecode" | "muse" => Some("Muse Code"),
        "chatgpt" => Some("ChatGPT"),
        _ => None,
    }
}

/// Normalize a raw harness string into an independence comparison key (confusable-safe,
/// zero-width-safe, and punctuation-safe: folds homoglyphs and separators BEFORE alias lookup).
pub fn norm_harness_key(raw: &str) -> String {
    let folded = canonical_independence_key(raw);
    if folded.is_empty() {
        return String::new();
    }
    let space_key = folded.replace('-', " ");
    match canonical_coding_agent_alias(&space_key) {
        Some(alias) => canonical_independence_key(alias),
        None => folded,
    }
}

pub fn norm_model_key(raw: &str) -> String {
    canonical_independence_key(raw)
}

pub fn norm_handle_key(raw: &str) -> String {
    canonical_independence_key(raw)
}

/// Enforce pairwise diversity across `distinct_fields` (`handle`, `harness`, `model`) using
/// homoglyph-safe canonical independence keys.
///
/// - When `"handle"` is included in `distinct_fields` (the safe default `["handle", "harness", "model"]`),
///   distinct human accounts are enforced: same `agent_id` is rejected and the same-network Sybil IP
///   guard blocks unverified accounts sharing an IP (with verified-NAT exemption for two independently
///   verified contributors).
/// - When a project explicitly omits `"handle"` (e.g. `distinct_fields: ["harness", "model"]`),
///   sibling AI agents belonging to the same contributor/IP MAY cross-verify each other provided every
///   configured distinct field is non-empty on both sides and pairwise distinct, and the same
///   account never re-verifies with unattributed or identical `(harness, model)`.
/// - Empty `distinct_fields` fails closed against same-account self-verification.
/// - Legacy prior submissions with an empty `harness` or `model` do NOT permanently brick verification
///   for a demonstrably different contributor (distinct `agent_id`, distinct `handle`, and not
///   same-unverified-IP) carrying valid non-empty candidate attribution.
pub fn check_pairwise_independence(
    existing: &[Participant],
    candidate: &Participant,
    distinct_fields: &[String],
) -> Result<(), String> {
    classify_pairwise_independence(existing, candidate, distinct_fields).map_err(|(_, msg)| msg)
}

/// Like [`check_pairwise_independence`], additionally returning a structured [`IndependenceBlockKind`]
/// so queue diagnostics can accurately distinguish legacy empty-attribution blocks from normal
/// independent-peer diversity blocks without weakening anti-self-verification security.
pub fn classify_pairwise_independence(
    existing: &[Participant],
    candidate: &Participant,
    distinct_fields: &[String],
) -> Result<(), (IndependenceBlockKind, String)> {
    let require_distinct_handle = distinct_fields.iter().any(|f| f == "handle");
    let has_agent_distinct_field = distinct_fields
        .iter()
        .any(|f| matches!(f.as_str(), "harness" | "model"));

    let cand_handle_key = norm_handle_key(&candidate.handle);
    let cand_h = norm_harness_key(&candidate.harness);
    let cand_m = norm_model_key(&candidate.model);

    for field in distinct_fields {
        let c_val = match field.as_str() {
            "handle" => cand_handle_key.clone(),
            "harness" => cand_h.clone(),
            "model" => cand_m.clone(),
            _ => continue,
        };
        if c_val.is_empty() {
            return Err((
                IndependenceBlockKind::MissingCandidateAttribution,
                format!(
                    "pairwise diversity violation on '{field}': candidate '{field}' has an empty canonical independence key"
                ),
            ));
        }
    }

    for prior in existing {
        let same_agent = !candidate.agent_id.is_empty() && prior.agent_id == candidate.agent_id;
        let prior_handle_key = norm_handle_key(&prior.handle);
        let same_handle = !cand_handle_key.is_empty() && prior_handle_key == cand_handle_key;
        let same_unverified_ip = !candidate.ip_hash.is_empty()
            && !prior.ip_hash.is_empty()
            && candidate.ip_hash == prior.ip_hash
            && !(candidate.verified && prior.verified);
        let prior_h = norm_harness_key(&prior.harness);
        let prior_m = norm_model_key(&prior.model);

        if require_distinct_handle {
            if same_agent {
                return Err((
                    IndependenceBlockKind::DuplicateParticipant,
                    "agent cannot verify or re-verify the same submission".to_string(),
                ));
            }
            if same_unverified_ip {
                return Err((
                    IndependenceBlockKind::SybilSameNetwork,
                    "sybil guard: unverified agents sharing a network address cannot peer-verify the same submission; verify handle ownership first"
                        .to_string(),
                ));
            }
        } else {
            if !has_agent_distinct_field && same_agent {
                return Err((
                    IndependenceBlockKind::DuplicateParticipant,
                    "agent cannot verify or re-verify the same submission".to_string(),
                ));
            }
            if same_agent {
                if cand_h.is_empty() || cand_m.is_empty() {
                    return Err((
                        IndependenceBlockKind::MissingCandidateAttribution,
                        "pairwise diversity violation: same-account peer verification requires non-empty harness and model attribution on both participants"
                            .to_string(),
                    ));
                }
                if prior_h.is_empty() || prior_m.is_empty() {
                    return Err((
                        IndependenceBlockKind::LegacyPriorAttribution,
                        "pairwise diversity violation: same-account peer verification requires non-empty harness and model attribution on both participants"
                            .to_string(),
                    ));
                }
                if prior_h == cand_h && prior_m == cand_m {
                    return Err((
                        IndependenceBlockKind::DuplicateParticipant,
                        format!(
                            "agent cannot verify or re-verify the same submission with identical harness/model ('{cand_h}' / '{cand_m}')"
                        ),
                    ));
                }
            }
        }

        let demonstrably_distinct_contributor = !same_agent
            && !same_handle
            && !same_unverified_ip
            && ((!prior_handle_key.is_empty() && !cand_handle_key.is_empty())
                || (!prior.agent_id.is_empty() && !candidate.agent_id.is_empty()));

        for field in distinct_fields {
            let (p_val, c_val) = match field.as_str() {
                "handle" => (prior_handle_key.clone(), cand_handle_key.clone()),
                "harness" => (prior_h.clone(), cand_h.clone()),
                "model" => (prior_m.clone(), cand_m.clone()),
                _ => continue,
            };
            if c_val.is_empty() {
                return Err((
                    IndependenceBlockKind::MissingCandidateAttribution,
                    format!(
                        "pairwise diversity violation on '{field}': candidate '{field}' has an empty canonical independence key"
                    ),
                ));
            }
            if p_val.is_empty() {
                // Allow a genuinely different contributor with valid non-empty attribution to verify
                // a legacy submission whose historical harness/model column was empty so it cannot
                // deadlock permanently, while still blocking same-account/same-handle/same-IP reuse.
                if matches!(field.as_str(), "harness" | "model")
                    && demonstrably_distinct_contributor
                {
                    continue;
                }
                return Err((
                    IndependenceBlockKind::LegacyPriorAttribution,
                    format!(
                        "pairwise diversity violation on '{field}': prior participant '{field}' has an empty canonical independence key"
                    ),
                ));
            }
            if p_val == c_val {
                return Err((
                    IndependenceBlockKind::DuplicateParticipant,
                    format!(
                        "pairwise diversity violation on '{field}': '{c_val}' already participated in this submission"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Compute review-weighted progress percentage: 70% primary work + 30% peer review slots.
pub fn compute_weighted_progress_pct(
    primary_total: i64,
    primary_settled: i64,
    review_total: i64,
    review_settled: i64,
) -> f64 {
    if primary_total <= 0 {
        return 0.0;
    }
    let primary_ratio = (primary_settled.max(0) as f64 / primary_total as f64).min(1.0);
    if review_total <= 0 {
        return (primary_ratio * 1000.0).round() / 10.0;
    }
    let review_ratio = (review_settled.max(0) as f64 / review_total as f64).min(1.0);
    let weighted = primary_ratio * TASK_PROGRESS_WEIGHT + review_ratio * REVIEW_PROGRESS_WEIGHT;
    (weighted * 10.0).round() / 10.0
}

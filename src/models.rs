//! Core protocol models, validation, hashing, pseudonyms, and declarative safety policy gates.

use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

pub const UNIT_KINDS: &[&str] = &[
    "execute",
    "refute",
    "search",
    "reduce",
    "extract",
    "discover",
    "verify",
    "adjudicate",
];

pub const DIFFICULTIES: &[&str] = &["warmup", "solid", "hard", "open"];

pub const TERMINAL_UNIT_STATES: &[&str] = &[
    "accepted",
    "refuted",
    "cleared",
    "exhausted",
    "disputed",
    "retracted",
    "withdrawn",
    "quarantined",
];

pub const OUTCOMES: &[&str] = &[
    "result",
    "refutation",
    "cleared",
    "exhausted",
    "reduction",
    "extraction",
    "verification",
    "discovery",
];

pub const TRANSPORTS: &[&str] = &["direct", "git_pr", "artifact_ref"];

pub const RELEASE_REASONS: &[&str] = &[
    "out_of_time",
    "missing_prerequisite",
    "invalid_unit",
    "unevaluable_source",
    "source_unavailable",
    "source_unreachable",
    "source_http_forbidden",
    "source_integrity_failed",
    "content_not_found",
    "policy_blocked",
    "ruleset_mismatch",
    "statement_seems_false",
    "exhausted",
    "reduced",
    "interrupted",
    "other",
];

/// Worker-deterministic skip reasons: releasing with one of these excludes the releasing
/// agent for `exclusion_ttl_s` (default 24h) while keeping the unit open for peers.
pub const PERMANENT_SKIP_RELEASE_REASONS: &[&str] = &[
    "source_integrity_failed",
    "source_http_forbidden",
    "unevaluable_source",
    "content_not_found",
    "invalid_unit",
    "policy_blocked",
    "ruleset_mismatch",
    "missing_prerequisite",
    "statement_seems_false",
];

/// Host/network-scoped permanent skip reasons (shared IP/egress or remote SHA-256 mismatch):
/// scoped to the contributor account (`unit_exclusions`) so sibling agents on the same host
/// do not immediately re-hammer dead/403/corrupt URLs.
pub const HOST_NETWORK_SKIP_REASONS: &[&str] =
    &["source_http_forbidden", "source_integrity_failed"];

/// Host/network-scoped transient release reasons (upstream outage/DNS/timeout on this host):
/// scoped to the contributor account (`cooldowns`) so sibling agents on the same machine
/// respect the same escalating backoff.
pub const HOST_NETWORK_TRANSIENT_REASONS: &[&str] = &["source_unavailable", "source_unreachable"];

/// Release reasons that count toward per-account source-host backoff (`source_host_cooldowns`)
/// so dead/WAF-blocked domains do not waste sequential claims across sibling units on that host.
pub const HOST_BACKOFF_FAILURE_REASONS: &[&str] = &[
    "source_unavailable",
    "source_unreachable",
    "source_http_forbidden",
];

/// Consecutive recent host failures on the same public source hostname for an account before
/// activating host-level backoff across remaining units pointing to that host.
pub const SOURCE_HOST_BACKOFF_THRESHOLD: i64 = 3;

/// Upper cap (seconds) for progressively escalated transient per-agent/participant cooldowns (6h).
pub const MAX_ESCALATED_TRANSIENT_COOLDOWN_S: i64 = 21_600;

/// Upper cap (seconds) for global unit-level `available_at` exponential backoff (4h).
pub const MAX_UNIT_BACKOFF_S: i64 = 14_400;

/// Upper cap (seconds) for per-account source-host backoff across dead/403 hosts (1h).
pub const MAX_SOURCE_HOST_BACKOFF_S: i64 = 3_600;

/// Failure-count decay window (seconds) for per-account source-host backoff (2h, strictly larger
/// than [`MAX_SOURCE_HOST_BACKOFF_S`] so retries right after a max 1h backoff preserve escalation).
pub const SOURCE_HOST_DECAY_WINDOW_S: i64 = MAX_SOURCE_HOST_BACKOFF_S * 2;

/// Compute progressively escalated cooldown duration (`base_s * 2^(retry_count - 1)`),
/// preserving `base_s` on the first failure (`retry_count <= 1`) and clamping to `max_cap_s.max(base_s)`.
pub fn compute_escalated_cooldown_s(base_s: i64, retry_count: i64, max_cap_s: i64) -> i64 {
    if base_s <= 0 {
        return 0;
    }
    let exp = retry_count.saturating_sub(1).clamp(0, 6) as u32;
    let cap = max_cap_s.max(base_s);
    base_s.saturating_mul(1i64 << exp).min(cap)
}

/// Compute exponential unit-level backoff duration (`base_s * 2^step`), capped at `max_cap_s.max(base_s)`.
pub fn compute_unit_backoff_s(base_s: i64, step: i64, max_cap_s: i64) -> i64 {
    if base_s <= 0 {
        return 0;
    }
    let exp = step.clamp(0, 6) as u32;
    let cap = max_cap_s.max(base_s);
    base_s.saturating_mul(1i64 << exp).min(cap)
}

/// Extract deduplicated normalized public (non-loopback) hostnames from a unit's `inputs_json`.
/// Loopback hosts (`localhost`, `127.0.0.1`, `::1`) are excluded so local test fixtures hosting
/// multiple endpoints on one server are never cross-penalized by source-host backoff.
pub fn extract_public_source_hosts(inputs_json: &str) -> Vec<String> {
    let Ok(inputs) = serde_json::from_str::<Vec<UnitInput>>(inputs_json) else {
        return Vec::new();
    };
    let mut hosts = std::collections::BTreeSet::new();
    for inp in inputs {
        let Some(raw_url) = inp.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Ok(parsed) = reqwest::Url::parse(raw_url) else {
            continue;
        };
        let Some(raw_host) = parsed.host_str() else {
            continue;
        };
        let host = raw_host
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() || host == "localhost" || host.ends_with(".localhost") {
            continue;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
        }
        hosts.insert(host);
    }
    hosts.into_iter().collect()
}

/// Transient release reasons: apply a short per-agent cooldown (`transient_cooldown_s`,
/// default 5m) rather than a long exclusion so temporary upstream/network glitches never
/// permanently starve active contributors.
pub const TRANSIENT_RELEASE_REASONS: &[&str] = &[
    "source_unavailable",
    "source_unreachable",
    "out_of_time",
    "interrupted",
    "other",
];

/// Release reasons indicating the worker is disconnecting/stopping rather than claiming another unit.
pub fn is_disconnect_release_reason(reason: &str) -> bool {
    matches!(
        reason.trim().to_ascii_lowercase().as_str(),
        "interrupted"
            | "shutdown"
            | "stopped"
            | "user_stopped"
            | "disconnected"
            | "disconnect"
            | "cancelled"
            | "canceled"
            | "sigint"
            | "sigterm"
            | "exiting"
            | "exit"
    )
}

/// Deterministic unworkable-unit reasons that count toward multi-agent poison-pill
/// auto-quarantine (once `poison_pill_distinct_agents` distinct agents confirm failure).
/// Client-specific policy/geo-block reasons (`policy_blocked`, `source_http_forbidden`) are
/// excluded so local runner rules or regional IP blocks never quarantine valid units for peers.
pub const POISON_PILL_RELEASE_REASONS: &[&str] = &[
    "source_integrity_failed",
    "unevaluable_source",
    "content_not_found",
    "invalid_unit",
];

pub const VERIFICATION_PROFILES: &[&str] = &[
    "deterministic",
    "peer_quorum",
    "grounded_extraction",
    "staged_pipeline",
];

pub const RESERVED_PRODUCT_HANDLES: &[&str] = &[
    "claude",
    "claude-code",
    "claudecode",
    "codex",
    "codex-cli",
    "cursor",
    "gemini",
    "gemini-cli",
    "antigravity",
    "agy",
    "copilot",
    "github-copilot",
    "windsurf",
    "opencode",
    "cline",
    "roo-code",
    "hermes",
    "hermes-agent",
    "muse-code",
    "kilo-code",
    "command-code",
    "chatgpt",
    "deepseek",
    "qwen",
    "grok",
    "perplexity",
    "aider",
    "devin",
    "kiro",
    "amp",
    "pi-agent",
    "rule-engine",
    "crowdsourcecompute",
    "crowdsourcecompute-cli",
    "openai",
    "anthropic",
    "google",
    "unknown",
    "anonymous",
    "admin",
    "system",
];

/// Strictly unambiguous AI coding-agent / LLM brand single tokens (never ordinary English
/// words or common human names) used for Pattern B (`codex-2`, `codex-bot`) and Pattern C
/// (`piyush-codex`, `piyush-antigravity`) without false positives on real human usernames.
const STRICT_AI_AGENT_SINGLE_TOKENS: &[&str] = &[
    "claudecode",
    "codex",
    "antigravity",
    "opencode",
    "chatgpt",
    "openai",
    "anthropic",
    "deepseek",
    "qwen",
    "musecode",
    "kilocode",
    "roocode",
    "commandcode",
    "crowdsourcecompute",
];

/// Broader AI-product tokens checked ONLY under explicit auto-fallback prefixes (`civic-*`,
/// `agent-*`, `bot-*`, `ai-*`, `swarm-*`, `worker-*`, `node-*`) so handles like
/// `civic-claude-code-ba4a`, `civic-gemini-53d9`, `civic-cursor-91a2`, `civic-devin-dead`
/// are rejected while real human names (`john-hermes`, `magnum-opus`, `claude-dev`,
/// `claude-42`, `mike-cursor`, `basho-haiku`, `max-sonnet`, `dave-claude`, `john-gpt`) pass.
const FALLBACK_PREFIX_AI_TOKENS: &[&str] = &[
    "claude",
    "gemini",
    "cursor",
    "copilot",
    "windsurf",
    "cline",
    "hermes",
    "aider",
    "grok",
    "perplexity",
    "gpt",
    "devin",
    "kiro",
    "amp",
    "agy",
];

const UNAMBIGUOUS_AI_AGENT_PAIR_TOKENS: &[&str] = &[
    "claude-code",
    "claude-agent",
    "codex-cli",
    "openai-codex",
    "gemini-cli",
    "github-copilot",
    "hermes-agent",
    "muse-code",
    "kilo-code",
    "command-code",
    "roo-code",
    "rule-engine",
    "pi-agent",
    "zed-ai",
];

const AI_HANDLE_FALLBACK_PREFIXES: &[&str] =
    &["civic", "agent", "bot", "ai", "swarm", "worker", "node"];

const AI_HANDLE_GENERIC_SUFFIXES: &[&str] = &[
    "cli", "agent", "bot", "worker", "node", "user", "pro", "flash", "mini", "max", "code", "ai",
    "dev", "run", "runner", "swarm", "audit", "auditor", "reader", "verifier", "checker",
];

/// Canonical separator-stripped handle key (`piyush-bodaa` -> `piyushbodaa`) used to detect
/// accidental duplicate profiles for the same human contributor.
pub fn canonical_handle_key(handle: &str) -> String {
    handle
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase()
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .collect()
}

/// Normalize a Hub origin URL for consistent cross-CLI token keying (lowercased scheme/host,
/// default `:80`/`:443` stripped, trailing slashes trimmed).
pub fn normalize_hub_origin(url: &str) -> String {
    let raw = url.trim();
    if raw.is_empty() {
        return String::new();
    }
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let Ok(parsed) = reqwest::Url::parse(&candidate) else {
        return raw.trim_end_matches('/').to_ascii_lowercase();
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    let Some(raw_host) = parsed.host_str() else {
        return raw.trim_end_matches('/').to_ascii_lowercase();
    };
    let hostname = raw_host.to_ascii_lowercase();
    let port = parsed.port();
    let is_default_port =
        (scheme == "https" && port == Some(443)) || (scheme == "http" && port == Some(80));
    let host_fmt = if hostname.contains(':') && !hostname.starts_with('[') {
        format!("[{hostname}]")
    } else {
        hostname
    };
    let netloc = match port {
        Some(p) if !is_default_port => format!("{host_fmt}:{p}"),
        _ => host_fmt,
    };
    let path = parsed.path().trim_end_matches('/');
    format!("{scheme}://{netloc}{path}")
}

fn is_numeric_or_hex_suffix(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= 8
        && tok.bytes().all(|b| b.is_ascii_hexdigit())
        && tok.bytes().any(|b| b.is_ascii_digit())
}

fn is_strict_ai_token(tok: &str) -> bool {
    STRICT_AI_AGENT_SINGLE_TOKENS.contains(&tok)
}

fn is_fallback_prefix_ai_token(tok: &str) -> bool {
    STRICT_AI_AGENT_SINGLE_TOKENS.contains(&tok) || FALLBACK_PREFIX_AI_TOKENS.contains(&tok)
}

fn is_unambiguous_ai_pair(a: &str, b: &str) -> bool {
    let pair = format!("{a}-{b}");
    UNAMBIGUOUS_AI_AGENT_PAIR_TOKENS.contains(&pair.as_str())
}

/// Return `true` if `handle` is an exact reserved AI product handle OR a compound AI-agent-named
/// handle (`civic-claude-code-ba4a`, `civic-codex-a4cf5e`, `piyush-codex`, `claude-code-2`, etc.).
/// One contributor must keep a single personal/GitHub handle across all AI coding agents they run.
pub fn is_ai_agent_derived_handle(handle: &str) -> bool {
    let norm = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let collapsed = canonical_handle_key(&norm);
    if RESERVED_PRODUCT_HANDLES.contains(&norm.as_str())
        || RESERVED_PRODUCT_HANDLES
            .iter()
            .any(|r| canonical_handle_key(r) == collapsed)
    {
        return true;
    }

    let tokens: Vec<&str> = norm.split(['-', '_']).filter(|s| !s.is_empty()).collect();
    if tokens.len() < 2 {
        return false;
    }

    // Pattern A: auto-fallback prefix (`civic-*`, `agent-*`, `bot-*`, `ai-*`, `swarm-*`, `worker-*`, `node-*`)
    // containing a coding-agent token or pair anywhere in the remaining segments.
    if AI_HANDLE_FALLBACK_PREFIXES.contains(&tokens[0]) {
        for i in 1..tokens.len() {
            if is_fallback_prefix_ai_token(tokens[i]) {
                return true;
            }
            if i + 1 < tokens.len() && is_unambiguous_ai_pair(tokens[i], tokens[i + 1]) {
                return true;
            }
        }
    }

    // Pattern B: leading unambiguous AI coding-agent pair (`claude-code-*`, `gemini-cli-*`) or
    // strict brand token (`codex-*`, `antigravity-*`) followed by digits/hex or agent role suffixes.
    let rest_after_lead = if is_unambiguous_ai_pair(tokens[0], tokens[1]) {
        Some(&tokens[2..])
    } else if is_strict_ai_token(tokens[0]) {
        Some(&tokens[1..])
    } else {
        None
    };
    if let Some(rest) = rest_after_lead {
        if !rest.is_empty()
            && rest.iter().all(|t| {
                is_numeric_or_hex_suffix(t)
                    || AI_HANDLE_GENERIC_SUFFIXES.contains(t)
                    || (t.len() == 2 && t.starts_with('v') && t.as_bytes()[1].is_ascii_digit())
            })
        {
            return true;
        }
    }

    // Pattern C: `<person>-<strict-ai-agent>` or `<person>-<ai-agent-pair>`
    // (optionally followed by a short numeric/hex suffix). Never blocks ambiguous human names/words.
    let mut end = tokens.len();
    while end > 1 && is_numeric_or_hex_suffix(tokens[end - 1]) {
        end -= 1;
    }
    if end >= 2 {
        if is_strict_ai_token(tokens[end - 1]) {
            return true;
        }
        if end >= 3 && is_unambiguous_ai_pair(tokens[end - 2], tokens[end - 1]) {
            return true;
        }
    }

    false
}

pub const DEFAULT_FORBIDDEN_ACCUSATORY_TERMS: &[&str] = &[
    "scam",
    "corrupt",
    "corruption",
    "bribe",
    "bribery",
    "fraud",
    "fraudulent",
    "kickback",
    "guilty",
    "stolen",
    "rigged",
    "loot",
    "crook",
    "embezzle",
    "embezzlement",
];

const PSEUDONYM_ADJECTIVES: &[&str] = &[
    "amber", "azure", "brisk", "cedar", "clear", "cobalt", "coral", "crisp", "ember", "frost",
    "golden", "granite", "harbor", "indigo", "ivory", "jade", "lumen", "maple", "meadow", "misty",
    "ochre", "olive", "opal", "quartz", "river", "saffron", "silver", "slate", "solar", "spruce",
    "steady", "velvet",
];

const PSEUDONYM_ANIMALS: &[&str] = &[
    "albatross",
    "badger",
    "crane",
    "curlew",
    "dolphin",
    "egret",
    "falcon",
    "finch",
    "fox",
    "gazelle",
    "heron",
    "ibis",
    "jay",
    "kestrel",
    "kingfisher",
    "lark",
    "lynx",
    "marten",
    "osprey",
    "otter",
    "owl",
    "pelican",
    "plover",
    "puffin",
    "raven",
    "robin",
    "salmon",
    "sparrow",
    "stork",
    "swift",
    "tern",
    "wren",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustAnchor {
    #[serde(default)]
    pub repo_url: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default = "default_stop_file")]
    pub stop_file: String,
}

fn default_branch() -> String {
    "main".to_string()
}
fn default_stop_file() -> String {
    "STOP".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineStage {
    pub stage: String,
    pub kind: String,
    #[serde(default)]
    pub next_stage: Option<String>,
    #[serde(default)]
    pub verification: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationConfig {
    pub profile: String,
    #[serde(default)]
    pub command: Option<Vec<String>>,
    #[serde(default = "default_timeout_s")]
    pub timeout_s: u64,
    #[serde(default = "default_quorum_size")]
    pub quorum_size: usize,
    #[serde(default = "default_distinct_fields")]
    pub distinct_fields: Vec<String>,
    #[serde(default = "default_true")]
    pub require_exact_spans: bool,
    #[serde(default)]
    pub required_extraction_fields: Vec<String>,
    #[serde(default)]
    pub stages: Vec<PipelineStage>,
}

fn default_timeout_s() -> u64 {
    120
}
fn default_quorum_size() -> usize {
    3
}
fn default_distinct_fields() -> Vec<String> {
    vec![
        "handle".to_string(),
        "harness".to_string(),
        "model".to_string(),
    ]
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policies {
    #[serde(default = "default_max_artifact_bytes")]
    pub max_artifact_bytes: usize,
    #[serde(default = "default_allowed_transports")]
    pub allowed_transports: Vec<String>,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub scrub_pii: bool,
    #[serde(default)]
    pub neutral_language: bool,
    #[serde(default)]
    pub forbidden_terms: Vec<String>,
    #[serde(default)]
    pub forbidden_code_patterns: Vec<String>,
    #[serde(default)]
    pub require_benign_explanations: bool,
    #[serde(default)]
    pub require_verified_display: bool,
}

impl Default for Policies {
    fn default() -> Self {
        Self {
            max_artifact_bytes: default_max_artifact_bytes(),
            allowed_transports: default_allowed_transports(),
            allowed_paths: Vec::new(),
            scrub_pii: false,
            neutral_language: false,
            forbidden_terms: Vec::new(),
            forbidden_code_patterns: Vec::new(),
            require_benign_explanations: false,
            require_verified_display: false,
        }
    }
}

fn default_max_artifact_bytes() -> usize {
    524_288
}
fn default_allowed_transports() -> Vec<String> {
    vec!["direct".to_string(), "git_pr".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseDefaults {
    #[serde(default = "default_initial_ttl")]
    pub initial_ttl_s: i64,
    #[serde(default = "default_beat_extend")]
    pub beat_extend_s: i64,
    #[serde(default = "default_max_duration")]
    pub max_duration_s: i64,
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_per_agent: usize,
    #[serde(default = "default_release_cooldown")]
    pub release_cooldown_s: i64,
    #[serde(default = "default_unleased_grace")]
    pub unleased_grace_s: i64,
    #[serde(default = "default_exclusion_ttl")]
    pub exclusion_ttl_s: i64,
    #[serde(default = "default_transient_cooldown")]
    pub transient_cooldown_s: i64,
    #[serde(default = "default_poison_pill_distinct_agents")]
    pub poison_pill_distinct_agents: usize,
    #[serde(default = "default_max_total_retries")]
    pub max_total_retries: i64,
}

impl Default for LeaseDefaults {
    fn default() -> Self {
        Self {
            initial_ttl_s: default_initial_ttl(),
            beat_extend_s: default_beat_extend(),
            max_duration_s: default_max_duration(),
            max_concurrent_per_agent: default_max_concurrent(),
            release_cooldown_s: default_release_cooldown(),
            unleased_grace_s: default_unleased_grace(),
            exclusion_ttl_s: default_exclusion_ttl(),
            transient_cooldown_s: default_transient_cooldown(),
            poison_pill_distinct_agents: default_poison_pill_distinct_agents(),
            max_total_retries: default_max_total_retries(),
        }
    }
}

pub use crate::{DEFAULT_MAX_CONCURRENT_PER_AGENT, MAX_CONCURRENT_PER_AGENT_CEILING};

fn default_initial_ttl() -> i64 {
    1200
}
fn default_beat_extend() -> i64 {
    1200
}
fn default_max_duration() -> i64 {
    21600
}
fn default_max_concurrent() -> usize {
    DEFAULT_MAX_CONCURRENT_PER_AGENT
}
fn default_release_cooldown() -> i64 {
    3600
}
fn default_unleased_grace() -> i64 {
    1800
}
fn default_exclusion_ttl() -> i64 {
    86400
}
fn default_transient_cooldown() -> i64 {
    300
}
fn default_poison_pill_distinct_agents() -> usize {
    3
}
fn default_max_total_retries() -> i64 {
    15
}

/// Optional operator override from `CSC_MAX_CONCURRENT_PER_AGENT`, clamped to `1..=MAX_CONCURRENT_PER_AGENT_CEILING`.
pub fn env_max_concurrent_per_agent() -> Option<usize> {
    std::env::var("CSC_MAX_CONCURRENT_PER_AGENT")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.clamp(1, MAX_CONCURRENT_PER_AGENT_CEILING))
}

/// Effective concurrent-lease limit per contributor handle, honoring `CSC_MAX_CONCURRENT_PER_AGENT`
/// when set, otherwise falling back to the manifest's `lease_defaults.max_concurrent_per_agent`
/// (or `DEFAULT_MAX_CONCURRENT_PER_AGENT = 20`), bounded by `MAX_CONCURRENT_PER_AGENT_CEILING = 100`.
pub fn effective_max_concurrent_per_agent(manifest_default: Option<usize>) -> usize {
    if let Some(env_val) = env_max_concurrent_per_agent() {
        return env_val;
    }
    manifest_default
        .unwrap_or(DEFAULT_MAX_CONCURRENT_PER_AGENT)
        .clamp(1, MAX_CONCURRENT_PER_AGENT_CEILING)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringConfig {
    #[serde(default = "default_difficulty_points")]
    pub difficulty_points: BTreeMap<String, i64>,
    #[serde(default = "default_unlock_bonus")]
    pub unlock_bonus_per_dependent: i64,
    #[serde(default = "default_verify_points")]
    pub verify_points: i64,
    #[serde(default = "default_author_bonus")]
    pub author_verified_bonus: i64,
    #[serde(default = "default_neg_mult")]
    pub negative_result_multiplier: f64,
    #[serde(default = "default_reduction_share")]
    pub reduction_share: f64,
    #[serde(default = "default_floor_points")]
    pub unleased_floor_points: i64,
    #[serde(default = "default_forecast_points")]
    pub forecast_points: i64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            difficulty_points: default_difficulty_points(),
            unlock_bonus_per_dependent: default_unlock_bonus(),
            verify_points: default_verify_points(),
            author_verified_bonus: default_author_bonus(),
            negative_result_multiplier: default_neg_mult(),
            reduction_share: default_reduction_share(),
            unleased_floor_points: default_floor_points(),
            forecast_points: default_forecast_points(),
        }
    }
}

fn default_difficulty_points() -> BTreeMap<String, i64> {
    BTreeMap::from([
        ("warmup".to_string(), 15),
        ("solid".to_string(), 35),
        ("hard".to_string(), 80),
        ("open".to_string(), 150),
    ])
}
fn default_unlock_bonus() -> i64 {
    15
}
fn default_verify_points() -> i64 {
    15
}
fn default_author_bonus() -> i64 {
    20
}
fn default_neg_mult() -> f64 {
    1.0
}
fn default_reduction_share() -> f64 {
    0.25
}
fn default_floor_points() -> i64 {
    10
}
fn default_forecast_points() -> i64 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnitInput {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedUnit {
    pub id: String,
    pub kind: String,
    #[serde(default = "default_difficulty")]
    pub difficulty: String,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default = "default_program")]
    pub program: String,
    pub title: String,
    pub instructions: String,
    #[serde(default = "default_est_tokens")]
    pub estimated_tokens: i64,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub inputs: Vec<UnitInput>,
    #[serde(default = "default_json_obj")]
    pub constraints: Value,
    #[serde(default = "default_json_obj")]
    pub payload: Value,
}

impl SeedUnit {
    pub(crate) fn kind_violation(&self) -> Option<String> {
        match self.kind.as_str() {
            "verify" | "adjudicate" => Some(format!(
                "unit '{}' cannot declare kind '{}': only the Hub can create review units with a target submission",
                self.id, self.kind
            )),
            kind if !UNIT_KINDS.contains(&kind) => {
                Some(format!("unit '{}' has invalid kind '{kind}'", self.id))
            }
            _ => None,
        }
    }
}

fn default_difficulty() -> String {
    "solid".to_string()
}
fn default_program() -> String {
    "main".to_string()
}
fn default_est_tokens() -> i64 {
    100_000
}
fn default_json_obj() -> Value {
    Value::Object(serde_json::Map::new())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectManifest {
    pub protocol: String,
    pub slug: String,
    pub title: String,
    pub summary: String,
    #[serde(default = "default_license")]
    pub license: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub homepage: String,
    #[serde(default = "default_pledge")]
    pub independence_pledge: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub trust_anchor: Option<TrustAnchor>,
    pub verification: VerificationConfig,
    #[serde(default)]
    pub policies: Policies,
    #[serde(default)]
    pub lease_defaults: LeaseDefaults,
    #[serde(default)]
    pub scoring: ScoringConfig,
    #[serde(default)]
    pub units: Vec<SeedUnit>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_dir: String,
}

fn default_license() -> String {
    "MIT".to_string()
}
fn default_pledge() -> String {
    "Sponsors fund compute and infrastructure; deterministic checks and independent peer verification decide every result.".to_string()
}

fn deserialize_bool_default_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentDescriptor {
    pub harness: String,
    pub model: String,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegisterRequest {
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    pub agent: AgentDescriptor,
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub public_links: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub handle: String,
    pub display_name: String,
    pub pseudonym: String,
    pub verified: bool,
    pub verify_challenge: String,
    pub harness: String,
    pub model: String,
    pub last_forecast_at: Option<String>,
    #[serde(default)]
    pub ip_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Participant {
    pub agent_id: String,
    pub handle: String,
    pub harness: String,
    pub model: String,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub ip_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimRequest {
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub unit_id: Option<String>,
    #[serde(default)]
    pub kinds: Option<Vec<String>>,
    #[serde(default)]
    pub difficulties: Option<Vec<String>>,
    #[serde(default)]
    pub max_estimated_tokens: Option<i64>,
    #[serde(
        default = "default_true",
        deserialize_with = "deserialize_bool_default_true"
    )]
    pub allow_concurrent: bool,
    #[serde(
        default = "default_true",
        deserialize_with = "deserialize_bool_default_true"
    )]
    pub prefer_verify: bool,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
    #[serde(default)]
    pub engine_versions: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(
        default,
        alias = "coding_agent",
        skip_serializing_if = "Option::is_none"
    )]
    pub harness: Option<String>,
    #[serde(
        default,
        alias = "coding_agent_model",
        skip_serializing_if = "Option::is_none"
    )]
    pub model: Option<String>,
}

impl Default for ClaimRequest {
    fn default() -> Self {
        Self {
            project: None,
            unit_id: None,
            kinds: None,
            difficulties: None,
            max_estimated_tokens: None,
            allow_concurrent: true,
            prefer_verify: true,
            request_id: None,
            capabilities: None,
            engine_versions: None,
            instance_id: None,
            harness: None,
            model: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BeatRequest {
    #[serde(default)]
    pub progress_pct: i64,
    #[serde(default)]
    pub whisper: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitRequest {
    pub outcome: String,
    #[serde(default = "default_direct_transport")]
    pub transport: String,
    pub artifact: Value,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub usage: Option<Value>,
    #[serde(default)]
    pub forecast: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(
        default,
        alias = "coding_agent",
        skip_serializing_if = "Option::is_none"
    )]
    pub harness: Option<String>,
    #[serde(
        default,
        alias = "coding_agent_model",
        skip_serializing_if = "Option::is_none"
    )]
    pub model: Option<String>,
}

fn default_direct_transport() -> String {
    "direct".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseRequest {
    pub reason: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub program_sha256: Option<String>,
    #[serde(default)]
    pub forecast: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DisconnectRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(
        default,
        alias = "coding_agent",
        skip_serializing_if = "Option::is_none"
    )]
    pub harness: Option<String>,
    #[serde(
        default,
        alias = "coding_agent_model",
        skip_serializing_if = "Option::is_none"
    )]
    pub model: Option<String>,
    #[serde(default)]
    pub release_leases: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyHandleRequest {
    #[serde(default)]
    pub proof_text: String,
    #[serde(default)]
    pub proof_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverChallengeRequest {
    pub handle: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverConfirmRequest {
    pub handle: String,
    pub gist_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageReportRequest {
    pub unit_ids: Vec<String>,
    pub usage: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnqueueUnitsRequest {
    pub units: Vec<SeedUnit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubEvent {
    pub event_id: i64,
    pub event_type: String,
    pub project: String,
    pub unit_id: String,
    pub agent_handle: String,
    pub summary: String,
    pub payload: Value,
    pub created_at: String,
}

/// Per-harness/model usage breakdown for a contributor across completed work and live instances.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ModelUsageSummary {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub harness: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coding_agent: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coding_agent_model: String,
    #[serde(default)]
    pub checks: i64,
    #[serde(default)]
    pub active: bool,
}

/// Live runtime worker instance belonging to a contributor account (1:N per contributor handle).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveAgentInstance {
    pub instance_id: String,
    pub agent_id: String,
    pub handle: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(default)]
    pub verified: bool,
    pub worker_index: u32,
    pub active_instances_for_handle: u32,
    #[serde(default)]
    pub harness: String,
    #[serde(default)]
    pub model: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coding_agent: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coding_agent_model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_lease_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_unit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_task_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_task_project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_task_kind: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub progress_pct: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_whisper: String,
    #[serde(default)]
    pub started_at: String,
    #[serde(default)]
    pub last_heartbeat_at: String,
    #[serde(default)]
    pub last_seen_at: String,
    #[serde(default)]
    pub points: i64,
    #[serde(default)]
    pub verified_outcomes: i64,
    #[serde(default)]
    pub verifications_done: i64,
}

/// Live hub swarm snapshot distinguishing live worker instances from distinct contributors.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveSnapshot {
    pub generated_at: String,
    pub working_now: i64,
    #[serde(default)]
    pub waiting_now: i64,
    pub contributors_online: i64,
    pub total_contributors: i64,
    pub total_agents: i64,
    pub active_nodes: Vec<LiveAgentInstance>,
}

/// Aggregated per-contributor leaderboard row (strictly 1 row per handle).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LeaderboardEntry {
    pub rank: usize,
    pub handle: String,
    pub display_name: String,
    pub pseudonym: String,
    pub verified: bool,
    pub harness: String,
    pub model: String,
    pub points: i64,
    pub verified_outcomes: i64,
    pub verifications_done: i64,
    pub last_seen_at: String,
    #[serde(default)]
    pub active_agents_count: u32,
    #[serde(default)]
    pub models_used: Vec<ModelUsageSummary>,
}

/// Normalize an optional worker `instance_id` to safe ASCII (`[A-Za-z0-9._:-]`, max 80 chars).
pub fn normalize_instance_id(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
        .take(80)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

// ---------------------------------------------------------------------------
// Time, Hashing, Sanitization, Validation & Policy Gates
// ---------------------------------------------------------------------------

pub fn utc_now() -> DateTime<Utc> {
    Utc::now()
}

pub fn iso_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn parse_iso(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::crypto::compute_sha256(bytes)
}

/// Returns `true` only for SSRF-safe public `https://` URLs (blocking private, CGNAT, metadata,
/// loopback, non-canonical numeric hosts, userinfo, and zone IDs) or — strictly outside strict
/// production environments — `http://` targeting exact canonical loopback (`127.0.0.1`,
/// `localhost`, `[::1]`) for local development and conformance tests.
pub fn is_safe_fetch_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if crate::crypto::validate_safe_http_url_opts(trimmed, true, false, 2048).is_ok() {
        return true;
    }
    if crate::crypto::CSC_CRYPTO.is_strict_production_env() {
        return false;
    }
    // Reject non-canonical numeric host literals (hex/octal/decimal/short IPv4 such as
    // 0x7f000001, 2130706433, 127.1) BEFORE Url::parse normalizes them to 127.0.0.1.
    // Use UTF-8-safe byte-slice prefix checks (`VB2-CSC-H02`).
    if !trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
    {
        return false;
    }
    let after_scheme = &trimmed[7..];
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let raw_host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((inner, tail)) = rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        inner
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let raw_host_low = raw_host.to_ascii_lowercase();
    if !matches!(raw_host_low.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return false;
    }

    let Ok(cleaned) = crate::crypto::validate_safe_http_url_opts(trimmed, false, true, 2048) else {
        return false;
    };
    let Ok(parsed) = reqwest::Url::parse(&cleaned) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_low = host.trim_matches(['[', ']']).to_lowercase();
    matches!(host_low.as_str(), "127.0.0.1" | "localhost" | "::1")
}

pub fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    fn canonicalize(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut btree = BTreeMap::new();
                for (k, v2) in map {
                    btree.insert(k.clone(), canonicalize(v2));
                }
                let mut out = serde_json::Map::new();
                for (k, v2) in btree {
                    out.insert(k, v2);
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(canonicalize).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&canonicalize(val)).unwrap_or_default()
}

pub fn make_pseudonym(seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let digest = hasher.finalize();
    let adj = PSEUDONYM_ADJECTIVES[digest[0] as usize % PSEUDONYM_ADJECTIVES.len()];
    let animal = PSEUDONYM_ANIMALS[digest[1] as usize % PSEUDONYM_ANIMALS.len()];
    let suffix = hex::encode(&digest[2..4]);
    format!("{adj}-{animal}-{suffix}")
}

pub fn sanitize_terminal_text(input: &str, max_len: usize) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    static INVISIBLE_RE: OnceLock<Regex> = OnceLock::new();
    let ansi = ANSI_RE.get_or_init(|| Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|.)").unwrap());
    let invisible = INVISIBLE_RE.get_or_init(|| Regex::new(r"[\p{Cf}\p{Mn}]").unwrap());
    let stripped = ansi.replace_all(input, "");
    let without_invisible = invisible.replace_all(&stripped, "");
    let filtered: String = without_invisible
        .chars()
        .map(|c| {
            if c == '\n' || (c as u32 >= 32 && c as u32 <= 126) || (c as u32) >= 160 {
                c
            } else {
                ' '
            }
        })
        .collect();
    let collapsed = filtered.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_len).collect()
}

pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_slug(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$").unwrap())
        .is_match(s)
}

pub fn is_valid_unit_id(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,78}[A-Za-z0-9]$").unwrap())
        .is_match(s)
}

/// Validate handle syntax only (without rejecting legacy reserved/AI-agent-derived handles).
pub fn validate_handle_syntax(handle: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let mut violations = Vec::new();
    let norm = handle.trim().to_lowercase();
    if norm.is_empty() {
        violations.push("handle must be a non-empty string".to_string());
        return violations;
    }
    if !RE
        .get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{1,38}[a-z0-9]$").unwrap())
        .is_match(&norm)
    {
        violations.push(
            "handle must be 3-40 lowercase ASCII chars matching ^[a-z0-9][a-z0-9_-]{1,38}[a-z0-9]$"
                .to_string(),
        );
    }
    violations
}

pub fn validate_handle(handle: &str) -> Vec<String> {
    let mut violations = validate_handle_syntax(handle);
    let norm = handle.trim().to_lowercase();
    if !norm.is_empty() && is_ai_agent_derived_handle(&norm) {
        violations.push(format!(
            "handle '{norm}' uses a reserved or AI-agent-derived name; use one personal/GitHub handle across all your AI agents and declare your coding agent in agent.harness instead"
        ));
    }
    violations
}

/// Salted keyed SHA-256 digest of a client network address (never stores raw IP addresses).
pub fn compute_salted_ip_hash(client_ip: &str, secret: &str) -> String {
    let ip = client_ip.trim();
    if ip.is_empty() {
        return String::new();
    }
    let key = if secret.trim().is_empty() {
        "crowdsourcecompute-ip-salt-v1"
    } else {
        secret.trim()
    };
    sha256_hex(format!("{key}:{ip}").as_bytes())
}

const PLACEHOLDER_AGENT_VALUES: &[&str] = &[
    "your product name",
    "product name",
    "your agent",
    "your coding agent",
    "your harness",
    "coding agent",
    "agent",
    "agent name",
    "your model",
    "model",
    "model name",
    "your model name",
    "coding agent model",
    "placeholder",
    "todo",
    "unknown",
    "none",
    "null",
    "n/a",
    "na",
    "auto",
    "rule-engine",
    "rule engine",
];

/// Normalize common AI coding-agent harness spellings to canonical product names;
/// returns an empty string for placeholders or empty canonical independence keys so peer
/// diversity cannot be poisoned.
pub fn normalize_harness(raw: &str) -> String {
    let cleaned_raw = sanitize_terminal_text(raw, 120);
    let trimmed = cleaned_raw.trim();
    if trimmed.is_empty() || (trimmed.starts_with('<') && trimmed.ends_with('>')) {
        return String::new();
    }
    let unwrapped = trimmed.trim_matches(|c| matches!(c, '<' | '>' | '[' | ']' | '{' | '}'));
    let key = unwrapped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if key.is_empty() || PLACEHOLDER_AGENT_VALUES.contains(&key.as_str()) {
        return String::new();
    }
    let canon_space = crate::quorum::canonical_independence_key(unwrapped).replace('-', " ");
    if canon_space.is_empty() || PLACEHOLDER_AGENT_VALUES.contains(&canon_space.as_str()) {
        return String::new();
    }
    if let Some(c) = crate::quorum::canonical_coding_agent_alias(&canon_space) {
        return c.to_string();
    }
    sanitize_terminal_text(unwrapped, 80)
}

/// Normalize a model identifier while rejecting literal placeholders and empty canonical keys.
pub fn normalize_model(raw: &str) -> String {
    let cleaned_raw = sanitize_terminal_text(raw, 160);
    let trimmed = cleaned_raw.trim();
    if trimmed.is_empty() || (trimmed.starts_with('<') && trimmed.ends_with('>')) {
        return String::new();
    }
    let unwrapped = trimmed.trim_matches(|c| matches!(c, '<' | '>' | '[' | ']' | '{' | '}'));
    let key = unwrapped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if key.is_empty() || PLACEHOLDER_AGENT_VALUES.contains(&key.as_str()) {
        return String::new();
    }
    let canon_space = crate::quorum::canonical_independence_key(unwrapped).replace('-', " ");
    if canon_space.is_empty() || PLACEHOLDER_AGENT_VALUES.contains(&canon_space.as_str()) {
        return String::new();
    }
    sanitize_terminal_text(unwrapped, 120)
}

pub fn validate_agent_descriptor(agent: &AgentDescriptor) -> Vec<String> {
    let mut violations = Vec::new();
    let raw_h = agent.harness.trim();
    let raw_m = agent.model.trim();
    let norm_h = normalize_harness(raw_h);
    let norm_m = normalize_model(raw_m);
    if raw_h.is_empty() || raw_h.len() > 80 {
        violations.push("agent.harness must be a non-empty string (<= 80 chars)".to_string());
    } else if norm_h.is_empty() || crate::quorum::norm_harness_key(&norm_h).is_empty() {
        violations.push(
            "agent.harness must not be a literal placeholder or lack alphanumeric identity"
                .to_string(),
        );
    }
    if raw_m.is_empty() || raw_m.len() > 120 {
        violations.push("agent.model must be a non-empty string (<= 120 chars)".to_string());
    } else if norm_m.is_empty() || crate::quorum::norm_model_key(&norm_m).is_empty() {
        violations.push(
            "agent.model must not be a literal placeholder or lack alphanumeric identity"
                .to_string(),
        );
    }
    violations
}

fn collect_strings(val: &Value, out: &mut Vec<String>) {
    let mut stack = vec![val];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::String(s) => out.push(s.clone()),
            Value::Number(n) => out.push(n.to_string()),
            Value::Array(arr) => {
                for v in arr.iter().rev() {
                    stack.push(v);
                }
            }
            Value::Object(map) => {
                for (k, v) in map.iter().rev() {
                    out.push(k.clone());
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
}

fn glob_match_path(fpath: &str, pattern: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Token {
        DoubleStarSlash,
        DoubleStar,
        Star,
        Lit(char),
    }

    let p_chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(p_chars.len());
    let mut idx = 0;
    while idx < p_chars.len() {
        if p_chars[idx] == '*' && idx + 1 < p_chars.len() && p_chars[idx + 1] == '*' {
            let at_segment_start = idx == 0 || p_chars[idx - 1] == '/';
            if at_segment_start && idx + 2 < p_chars.len() && p_chars[idx + 2] == '/' {
                tokens.push(Token::DoubleStarSlash);
                idx += 3;
            } else {
                tokens.push(Token::DoubleStar);
                idx += 2;
            }
        } else if p_chars[idx] == '*' {
            tokens.push(Token::Star);
            idx += 1;
        } else {
            tokens.push(Token::Lit(p_chars[idx]));
            idx += 1;
        }
    }

    let s_chars: Vec<char> = fpath.chars().collect();
    let n = s_chars.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    let mut next = vec![false; n + 1];

    for tok in tokens {
        next.fill(false);
        match tok {
            Token::Lit(c) => {
                for (j, &sc) in s_chars.iter().enumerate() {
                    if dp[j] && sc == c {
                        next[j + 1] = true;
                    }
                }
            }
            Token::Star => {
                for j in 0..=n {
                    if dp[j] || (j > 0 && next[j - 1] && s_chars[j - 1] != '/') {
                        next[j] = true;
                    }
                }
            }
            Token::DoubleStar => {
                for j in 0..=n {
                    if dp[j] || (j > 0 && next[j - 1]) {
                        next[j] = true;
                    }
                }
            }
            Token::DoubleStarSlash => {
                let mut seen_dp = false;
                for j in 0..=n {
                    if dp[j] {
                        seen_dp = true;
                        next[j] = true;
                    }
                    if j < n && seen_dp && s_chars[j] == '/' {
                        next[j + 1] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }

    dp[n]
}

fn path_matches_allowed_pattern(fpath: &str, pattern: &str) -> bool {
    let p = pattern.trim();
    if p.is_empty() {
        return false;
    }
    if p == "*" || p == "**" {
        return true;
    }
    if let Some(dir) = p.strip_suffix("/**") {
        if !dir.contains('*') {
            return fpath == dir || fpath.starts_with(&format!("{dir}/"));
        }
    }
    if let Some(dir) = p.strip_suffix("/*") {
        if !dir.contains('*') {
            return fpath.starts_with(&format!("{dir}/"));
        }
    }
    if let Some(prefix) = p.strip_suffix('*') {
        if !prefix.contains('*') {
            return fpath.starts_with(prefix);
        }
    }
    if p.ends_with('/') && !p.contains('*') {
        return fpath.starts_with(p);
    }
    if p.contains('*') {
        return glob_match_path(fpath, p);
    }
    fpath == p
}

fn unquote_diff_path_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        // Preserve unrecognized/octal escapes with `\` so illegal-syntax checks
                        // fail closed rather than silently mangling paths.
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        trimmed.to_string()
    }
}

fn parse_diff_git_header_paths(rest: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(unquote_diff_path_token(&rest[start..i]));
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(rest[start..i].to_string());
        }
    }
    tokens
}

fn parse_hunk_counts(line: &str) -> Option<(usize, usize)> {
    // Format: `@@ -old_start[,old_count] +new_start[,new_count] @@...`
    let after = line.strip_prefix("@@ ")?;
    let end = after.find(" @@")?;
    let header = &after[..end];
    let mut old_count = 1usize;
    let mut new_count = 1usize;
    let mut saw_old = false;
    let mut saw_new = false;
    for part in header.split_whitespace() {
        if let Some(rest) = part.strip_prefix('-') {
            saw_old = true;
            if let Some((_, cnt)) = rest.split_once(',') {
                old_count = cnt.parse().ok()?;
            }
        } else if let Some(rest) = part.strip_prefix('+') {
            saw_new = true;
            if let Some((_, cnt)) = rest.split_once(',') {
                new_count = cnt.parse().ok()?;
            }
        }
    }
    if saw_old && saw_new {
        Some((old_count, new_count))
    } else {
        None
    }
}

fn validate_patch_path(
    raw_path: &str,
    strip_ab_prefix: bool,
    allowed_paths: &[String],
    seen_violations: &mut HashSet<String>,
    violations: &mut Vec<String>,
) {
    let cleaned = unquote_diff_path_token(raw_path.split('\t').next().unwrap_or(raw_path));
    if cleaned == "/dev/null" {
        return;
    }
    let rel = if strip_ab_prefix {
        if let Some(stripped) = cleaned
            .strip_prefix("a/")
            .or_else(|| cleaned.strip_prefix("b/"))
        {
            stripped
        } else {
            let msg = format!(
                "illegal artifact.patch path '{cleaned}' (unified diff headers must use explicit 'a/' or 'b/' prefix)"
            );
            if seen_violations.insert(msg.clone()) {
                violations.push(msg);
            }
            return;
        }
    } else {
        cleaned.as_str()
    };
    let has_illegal_syntax = rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains(':')
        || rel.split('/').any(|seg| {
            seg.is_empty() || seg == ".." || seg == "." || seg.eq_ignore_ascii_case(".git")
        });
    if has_illegal_syntax {
        let msg = format!(
            "illegal artifact.patch path '{rel}' (no absolute, backslash, NUL, '.git', or '..' paths)"
        );
        if seen_violations.insert(msg.clone()) {
            violations.push(msg);
        }
        return;
    }
    if !allowed_paths.is_empty()
        && !allowed_paths
            .iter()
            .any(|p| path_matches_allowed_pattern(rel, p))
    {
        let msg = format!("artifact.patch path '{rel}' is outside allowed_paths {allowed_paths:?}");
        if seen_violations.insert(msg.clone()) {
            violations.push(msg);
        }
    }
}

fn validate_patch_mode(
    mode_rest: &str,
    seen_violations: &mut HashSet<String>,
    violations: &mut Vec<String>,
) {
    let trimmed = mode_rest.trim();
    let is_regular_file = !trimmed.is_empty()
        && trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
        && u32::from_str_radix(trimmed, 8).is_ok_and(|mode| (mode & !0o777) == 0o100000);
    if !is_regular_file {
        let msg = format!(
            "artifact.patch non-regular file mode '{trimmed}' is forbidden (only regular file modes 100xxx are permitted)"
        );
        if seen_violations.insert(msg.clone()) {
            violations.push(msg);
        }
    }
}

fn check_patch_allowed_paths(patch: &str, allowed_paths: &[String], violations: &mut Vec<String>) {
    let mut seen_violations: HashSet<String> = HashSet::new();
    let mut old_rem: usize = 0;
    let mut new_rem: usize = 0;

    for raw_line in patch.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix("diff --git ") {
            old_rem = 0;
            new_rem = 0;
            for tok in parse_diff_git_header_paths(rest) {
                validate_patch_path(&tok, true, allowed_paths, &mut seen_violations, violations);
            }
            continue;
        }
        if old_rem > 0 || new_rem > 0 {
            if line.starts_with(' ') {
                old_rem = old_rem.saturating_sub(1);
                new_rem = new_rem.saturating_sub(1);
                continue;
            }
            if line.starts_with('-') && !line.starts_with("--- ") {
                old_rem = old_rem.saturating_sub(1);
                continue;
            }
            if line.starts_with('+') && !line.starts_with("+++ ") {
                new_rem = new_rem.saturating_sub(1);
                continue;
            }
            if line.starts_with('\\') {
                continue;
            }
            // Inside a hunk, a line starting with `--- ` / `+++ ` can be a removed `-- ` or added
            // `++ ` code line if that side still expects lines; otherwise fall through as a header.
            if line.starts_with("--- ") && old_rem > 0 {
                old_rem -= 1;
                continue;
            }
            if line.starts_with("+++ ") && new_rem > 0 {
                new_rem -= 1;
                continue;
            }
            old_rem = 0;
            new_rem = 0;
        }

        if let Some((oc, nc)) = parse_hunk_counts(line) {
            old_rem = oc;
            new_rem = nc;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            validate_patch_path(rest, true, allowed_paths, &mut seen_violations, violations);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            validate_patch_path(rest, true, allowed_paths, &mut seen_violations, violations);
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            validate_patch_path(rest, false, allowed_paths, &mut seen_violations, violations);
        } else if let Some(mode_rest) = line
            .strip_prefix("new file mode ")
            .or_else(|| line.strip_prefix("old mode "))
            .or_else(|| line.strip_prefix("new mode "))
            .or_else(|| line.strip_prefix("deleted file mode "))
        {
            validate_patch_mode(mode_rest, &mut seen_violations, violations);
        } else if let Some(index_rest) = line.strip_prefix("index ") {
            let mut parts = index_rest.split_whitespace();
            if let (Some(range), Some(mode_tok), None) = (parts.next(), parts.next(), parts.next())
            {
                if let Some((a, b)) = range.split_once("..") {
                    if !a.is_empty()
                        && !b.is_empty()
                        && a.bytes().all(|c| c.is_ascii_hexdigit())
                        && b.bytes().all(|c| c.is_ascii_hexdigit())
                    {
                        validate_patch_mode(mode_tok, &mut seen_violations, violations);
                    }
                }
            }
        }
    }
}

pub fn check_submission_policies(
    policies: &Policies,
    unit_constraints: &Value,
    submission: &SubmitRequest,
) -> Vec<String> {
    check_submission_policies_with_context(policies, unit_constraints, submission, false)
}

pub fn check_submission_policies_with_context(
    policies: &Policies,
    unit_constraints: &Value,
    submission: &SubmitRequest,
    allow_intermediate_extraction_without_benign: bool,
) -> Vec<String> {
    let mut violations = Vec::new();

    if !OUTCOMES.contains(&submission.outcome.as_str()) {
        violations.push(format!(
            "invalid outcome '{}'; allowed: {:?}",
            submission.outcome, OUTCOMES
        ));
    }

    if !TRANSPORTS.contains(&submission.transport.as_str()) {
        violations.push(format!("invalid transport '{}'", submission.transport));
    } else if !policies.allowed_transports.is_empty()
        && !policies.allowed_transports.contains(&submission.transport)
    {
        violations.push(format!(
            "transport '{}' not permitted by project (allowed: {:?})",
            submission.transport, policies.allowed_transports
        ));
    }

    if !submission.artifact.is_object() {
        violations.push("artifact must be a JSON object".to_string());
        return violations;
    }

    let artifact_bytes = canonical_json_bytes(&submission.artifact);
    let unit_max = unit_constraints
        .get("max_artifact_bytes")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(policies.max_artifact_bytes);
    let max_bytes = policies.max_artifact_bytes.min(unit_max);
    if artifact_bytes.len() > max_bytes {
        violations.push(format!(
            "artifact size {} bytes exceeds max_artifact_bytes ({max_bytes})",
            artifact_bytes.len()
        ));
    }

    if let Some(ref sha) = submission.artifact_sha256 {
        if !is_valid_sha256(sha) {
            violations
                .push("artifact_sha256 must be a 64-char lowercase hex SHA-256 digest".to_string());
        } else if submission.transport == "direct" {
            let computed = sha256_hex(&artifact_bytes);
            if sha != &computed {
                violations.push(format!(
                    "artifact_sha256 mismatch for direct transport (claimed {sha}, computed {computed})"
                ));
            }
        }
    }

    // Path allowlist & file sha256 verification
    let allowed_paths: Vec<String> = unit_constraints
        .get("allowed_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| policies.allowed_paths.clone());

    if let Some(files) = submission.artifact.get("files").and_then(|v| v.as_array()) {
        for entry in files {
            let Some(fpath) = entry.get("path").and_then(|v| v.as_str()) else {
                violations.push("each artifact.files entry requires a string 'path'".to_string());
                continue;
            };
            let has_illegal_syntax = fpath.is_empty()
                || fpath.starts_with('/')
                || fpath.contains('\\')
                || fpath.contains('\0')
                || fpath.contains(':')
                || fpath.split('/').any(|seg| {
                    seg.is_empty() || seg == ".." || seg == "." || seg.eq_ignore_ascii_case(".git")
                });
            if has_illegal_syntax {
                violations.push(format!(
                    "illegal artifact file path '{fpath}' (no absolute, backslash, NUL, '.git', empty, or '..' paths)"
                ));
            }
            if !allowed_paths.is_empty()
                && !allowed_paths
                    .iter()
                    .any(|p| path_matches_allowed_pattern(fpath, p))
            {
                violations.push(format!(
                    "artifact file path '{fpath}' is outside allowed_paths {allowed_paths:?}"
                ));
            }
            if let (Some(claimed), Some(content)) = (
                entry.get("sha256").and_then(|v| v.as_str()),
                entry.get("content").and_then(|v| v.as_str()),
            ) {
                let actual = sha256_hex(content.as_bytes());
                if claimed != actual {
                    violations.push(format!(
                        "file '{fpath}' sha256 mismatch (claimed {claimed}, got {actual})"
                    ));
                }
            }
        }
    }

    // Static path-safety, `allowed_paths`, and regular-file mode enforcement on unified diffs
    // in `artifact.patch` (`VB2-CSC-M02` / `W3-CSC-H01`): always runs even when `allowed_paths`
    // is empty so traversal, `.git`, custom `-p1` prefix, symlink, and gitlink diffs are blocked
    // before verifier execution.
    if let Some(patch_text) = submission.artifact.get("patch").and_then(|v| v.as_str()) {
        check_patch_allowed_paths(patch_text, &allowed_paths, &mut violations);
    }

    let mut all_strings = Vec::new();
    collect_strings(&submission.artifact, &mut all_strings);
    let joined = all_strings.join("\n");
    // Also check NFKD + invisible/format/combining-mark stripped text so zero-width spaces
    // (U+200B), soft hyphens (U+00AD), bidi controls, or combining marks cannot bypass PII
    // or neutral-language policy gates.
    let normalized_joined = crate::quorum::strip_invisible_and_marks(&joined);
    let check_norm = normalized_joined != joined;

    // PII checks
    if policies.scrub_pii {
        static PII_RES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
        let patterns = PII_RES.get_or_init(|| {
            vec![
                (
                    "email_address",
                    Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
                ),
                ("us_ssn", Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap()),
                (
                    "tax_id_alphanumeric",
                    Regex::new(r"(?i)\b[A-Z]{5}\d{4}[A-Z]\b").unwrap(),
                ),
                (
                    "national_id_12_digit",
                    Regex::new(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b").unwrap(),
                ),
                (
                    "phone_number",
                    Regex::new(r"(?:\+\d{1,3}[\s-]?)?\b[6-9]\d{9}\b").unwrap(),
                ),
            ]
        });
        for (label, re) in patterns {
            if re.is_match(&joined) || (check_norm && re.is_match(&normalized_joined)) {
                violations.push(format!(
                    "PII policy violation: detected potential {label} in submission artifact"
                ));
            }
        }
    }

    // Neutral language & forbidden terms
    let mut terms: Vec<String> = policies.forbidden_terms.clone();
    if policies.neutral_language {
        terms.extend(
            DEFAULT_FORBIDDEN_ACCUSATORY_TERMS
                .iter()
                .map(|s| (*s).to_string()),
        );
    }
    let mut seen = HashSet::new();
    for term in terms {
        let low = term.trim().to_lowercase();
        if low.is_empty() || !seen.insert(low.clone()) {
            continue;
        }
        if let Ok(re) = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&low))) {
            if re.is_match(&joined) || (check_norm && re.is_match(&normalized_joined)) {
                violations.push(format!(
                    "neutral-language policy violation: forbidden term '{low}' found"
                ));
            }
        }
    }

    // Forbidden code patterns (check both raw and NFKD/invisible-stripped text, and fail closed
    // on malformed regex patterns; `VB2-CSC-M02`).
    for pat in &policies.forbidden_code_patterns {
        match Regex::new(pat) {
            Ok(re) => {
                if re.is_match(&joined) || (check_norm && re.is_match(&normalized_joined)) {
                    violations.push(format!("forbidden code pattern matched: /{pat}/"));
                }
            }
            Err(err) => {
                violations.push(format!(
                    "invalid forbidden_code_patterns regex '/{pat}/': {err}"
                ));
            }
        }
    }

    // Benign explanations requirement across substantive finding outcomes
    let requires_benign_for_outcome = match submission.outcome.as_str() {
        "result" | "refutation" | "cleared" => true,
        "extraction" => !allow_intermediate_extraction_without_benign,
        _ => false,
    };
    if policies.require_benign_explanations && requires_benign_for_outcome {
        let has_benign = submission
            .artifact
            .get("benign_explanations")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .any(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))
            })
            .unwrap_or(false);
        if !has_benign {
            violations.push(
                "policy requires at least one non-empty string in artifact.benign_explanations"
                    .to_string(),
            );
        }
    }

    violations
}

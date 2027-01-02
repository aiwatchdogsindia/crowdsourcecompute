//! Production dual-backend Desk State Store (Neon PostgreSQL + SQLite WAL) powered by
//! [`crate::db::Database`], fail-closed [`crate::crypto::CSC_CRYPTO`] token/IP hashing,
//! [`crate::quorum`] Unicode-confusable-safe peer diversity, and [`crate::sse::SseBroker`].

use crate::crypto::{is_public_ip, validate_safe_http_url_opts, CryptoPolicy, CSC_CRYPTO};
use crate::db::{
    dumps_json, loads_json, Database, DbError, DbPolicy, DbRead, DbRow, DbTx, DbValue,
    CSC_DB_POLICY,
};
use crate::models::{
    canonical_handle_key, canonical_json_bytes, check_submission_policies_with_context,
    compute_escalated_cooldown_s, compute_unit_backoff_s, effective_max_concurrent_per_agent,
    extract_public_source_hosts, is_disconnect_release_reason, is_safe_fetch_url, is_valid_sha256,
    is_valid_unit_id, iso_utc, make_pseudonym, normalize_harness, normalize_instance_id,
    normalize_model, parse_iso, sanitize_terminal_text, sha256_hex, utc_now,
    validate_agent_descriptor, validate_handle, AgentRecord, BeatRequest, ClaimRequest,
    DisconnectRequest, HubEvent, LiveAgentInstance, LiveSnapshot, ModelUsageSummary, Participant,
    ProjectManifest, RegisterRequest, ReleaseRequest, SeedUnit, SubmitRequest, UnitInput,
    UsageReportRequest, VerifyHandleRequest, DIFFICULTIES, HOST_BACKOFF_FAILURE_REASONS,
    HOST_NETWORK_SKIP_REASONS, HOST_NETWORK_TRANSIENT_REASONS, MAX_ESCALATED_TRANSIENT_COOLDOWN_S,
    MAX_SOURCE_HOST_BACKOFF_S, MAX_UNIT_BACKOFF_S, PERMANENT_SKIP_RELEASE_REASONS,
    POISON_PILL_RELEASE_REASONS, RELEASE_REASONS, SOURCE_HOST_BACKOFF_THRESHOLD,
    SOURCE_HOST_DECAY_WINDOW_S, TERMINAL_UNIT_STATES, TRANSIENT_RELEASE_REASONS, UNIT_KINDS,
};
use crate::quorum::{
    artifact_has_failing_substantive_checks, canonical_peer_verdict,
    classify_pairwise_independence, evaluate_peer_quorum, norm_harness_key, norm_model_key,
    peer_vote_from_artifact, IndependenceBlockKind, PeerVote, QuorumDecision,
};
use crate::sse::SseBroker;
use crate::verifiers::{
    check_pairwise_diversity, is_safe_input_name, run_deterministic_verifier,
    validate_discovery_artifact, validate_reduction_artifact, verify_grounded_extraction,
    VerificationResult, MAX_DISCOVERY_SOURCES,
};
use crate::{PROTOCOL_ID, PROTOCOL_VERSION};
use chrono::Duration;
use rand::RngCore;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DeskError {
    pub status: u16,
    pub error: String,
    pub message: String,
    pub withdrawn: Option<bool>,
    pub retry_after_s: Option<u64>,
    pub violations: Option<Vec<String>>,
    pub extra: Map<String, Value>,
}

impl DeskError {
    pub fn new(status: u16, error: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            error: error.into(),
            message: message.into(),
            withdrawn: None,
            retry_after_s: None,
            violations: None,
            extra: Map::new(),
        }
    }

    pub fn with_withdrawn(mut self, w: bool) -> Self {
        self.withdrawn = Some(w);
        self
    }

    pub fn with_retry_after(mut self, s: u64) -> Self {
        self.retry_after_s = Some(s);
        self
    }

    pub fn with_violations(mut self, v: Vec<String>) -> Self {
        self.violations = Some(v);
        self
    }

    pub fn with_extra(mut self, k: impl Into<String>, v: Value) -> Self {
        self.extra.insert(k.into(), v);
        self
    }

    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("error".into(), json!(self.error));
        obj.insert("message".into(), json!(self.message));
        if let Some(w) = self.withdrawn {
            obj.insert("withdrawn".into(), json!(w));
        }
        if let Some(r) = self.retry_after_s {
            obj.insert("retry_after_s".into(), json!(r));
        }
        if let Some(ref v) = self.violations {
            obj.insert("violations".into(), json!(v));
        }
        for (k, v) in &self.extra {
            obj.insert(k.clone(), v.clone());
        }
        Value::Object(obj)
    }
}

const PG_CSC_SCHEMA_ADVISORY_LOCK_KEY: i64 = 74_829_101;
const CSC_SCHEMA_VERSION: i64 = 7;
const MAX_PARTICIPANT_COOLDOWNS_PER_ACCOUNT_UNIT: i64 = 3;
const MAX_PARTICIPANT_EXCLUSIONS_PER_ACCOUNT_UNIT: i64 = 2;

/// Live visibility window (seconds) for actively polling waiting instances (`status = 'waiting'`).
/// Exceeds `claim --wait` max backoff (60s) so polling agents stay visible continuously, while
/// silently crashed workers age out automatically within 90s.
pub const WAITING_AGENT_WINDOW_SECONDS: i64 = 90;

/// Minimum interval (seconds) between DB heartbeat writes for an already-`waiting` instance on
/// repeated empty claim polls to prevent DB write-amplification.
const CLAIM_POLL_HEARTBEAT_THROTTLE_SECONDS: i64 = 15;

/// Minimum interval (seconds) between `agents.last_seen_at` writes during [`Store::authenticate`]
/// when no token rehash is needed, preventing redundant SQLite/Postgres write transactions on
/// back-to-back authenticated requests.
const AUTH_LAST_SEEN_THROTTLE_SECONDS: i64 = 15;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    slug TEXT PRIMARY KEY,
    manifest_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    handle TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    pseudonym TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    verify_challenge TEXT NOT NULL,
    verify_proof_url TEXT,
    token_hash TEXT UNIQUE NOT NULL,
    harness TEXT NOT NULL,
    model TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    capabilities_json TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT '',
    public_links_json TEXT NOT NULL DEFAULT '{}',
    points INTEGER NOT NULL DEFAULT 0,
    verified_outcomes INTEGER NOT NULL DEFAULT 0,
    verifications_done INTEGER NOT NULL DEFAULT 0,
    last_forecast_at TEXT,
    ip_hash TEXT NOT NULL DEFAULT '',
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_instances (
    instance_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    harness TEXT NOT NULL,
    model TEXT NOT NULL,
    current_lease_id TEXT,
    current_unit_id TEXT,
    status TEXT NOT NULL DEFAULT 'idle',
    started_at TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_instances_agent_hb ON agent_instances(agent_id, last_heartbeat_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_instances_hb ON agent_instances(last_heartbeat_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_instances_lease ON agent_instances(current_lease_id);

CREATE TABLE IF NOT EXISTS units (
    unit_id TEXT PRIMARY KEY,
    project_slug TEXT NOT NULL,
    kind TEXT NOT NULL,
    difficulty TEXT NOT NULL,
    stage TEXT,
    program TEXT NOT NULL DEFAULT 'main',
    title TEXT NOT NULL,
    instructions TEXT NOT NULL,
    estimated_tokens BIGINT NOT NULL DEFAULT 100000,
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    inputs_json TEXT NOT NULL DEFAULT '[]',
    constraints_json TEXT NOT NULL DEFAULT '{}',
    payload_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL,
    target_submission_id TEXT,
    parent_reduction_id TEXT,
    unlocks_count INTEGER NOT NULL DEFAULT 0,
    priority_score INTEGER NOT NULL DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    available_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_units_project_state ON units(project_slug, state);
CREATE INDEX IF NOT EXISTS idx_units_target_sub ON units(target_submission_id);

CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    unit_id TEXT NOT NULL,
    project_slug TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    harness TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    hard_deadline_at TEXT NOT NULL,
    frozen_points INTEGER NOT NULL,
    progress_pct INTEGER NOT NULL DEFAULT 0,
    last_whisper TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    idempotency_key TEXT
);

CREATE INDEX IF NOT EXISTS idx_leases_unit_status ON leases(unit_id, status);
CREATE INDEX IF NOT EXISTS idx_leases_agent_status ON leases(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_leases_status_exp ON leases(status, expires_at);

CREATE TABLE IF NOT EXISTS submissions (
    submission_id TEXT PRIMARY KEY,
    unit_id TEXT NOT NULL,
    project_slug TEXT NOT NULL,
    lease_id TEXT,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    harness TEXT NOT NULL,
    model TEXT NOT NULL,
    instance_id TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL,
    transport TEXT NOT NULL,
    artifact_json TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    points_awarded INTEGER NOT NULL DEFAULT 0,
    usage_json TEXT,
    forecast REAL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_submissions_unit ON submissions(unit_id);
CREATE INDEX IF NOT EXISTS idx_submissions_agent ON submissions(agent_id);
CREATE INDEX IF NOT EXISTS idx_submissions_proj_created ON submissions(project_slug, created_at DESC);

CREATE TABLE IF NOT EXISTS reductions (
    reduction_id TEXT PRIMARY KEY,
    parent_unit_id TEXT NOT NULL,
    project_slug TEXT NOT NULL,
    submission_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    sub_unit_ids_json TEXT NOT NULL,
    composition_rule TEXT NOT NULL,
    status TEXT NOT NULL,
    points_potential INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reductions_parent_status ON reductions(parent_unit_id, status);

CREATE TABLE IF NOT EXISTS cooldowns (
    agent_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, unit_id)
);

CREATE INDEX IF NOT EXISTS idx_cooldowns_exp ON cooldowns(expires_at);

CREATE TABLE IF NOT EXISTS participant_cooldowns (
    agent_id TEXT NOT NULL,
    actor_key TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, actor_key, unit_id)
);

CREATE INDEX IF NOT EXISTS idx_participant_cooldowns_exp ON participant_cooldowns(expires_at);

CREATE TABLE IF NOT EXISTS graveyard (
    entry_id TEXT PRIMARY KEY,
    project_slug TEXT NOT NULL,
    program TEXT NOT NULL DEFAULT 'main',
    unit_id TEXT NOT NULL,
    disposition TEXT NOT NULL,
    summary TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_graveyard_proj_prog ON graveyard(project_slug, program, created_at DESC);

CREATE TABLE IF NOT EXISTS events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    project_slug TEXT NOT NULL DEFAULT '',
    unit_id TEXT NOT NULL DEFAULT '',
    agent_handle TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_cache (
    idem_key TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_idem_created ON idempotency_cache(created_at);

CREATE TABLE IF NOT EXISTS usage_reports (
    report_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    unit_ids_json TEXT NOT NULL,
    usage_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS unit_exclusions (
    agent_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (agent_id, unit_id)
);

CREATE TABLE IF NOT EXISTS participant_unit_exclusions (
    agent_id TEXT NOT NULL,
    actor_key TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (agent_id, actor_key, unit_id)
);

CREATE INDEX IF NOT EXISTS idx_participant_exclusions_exp ON participant_unit_exclusions(expires_at);

CREATE TABLE IF NOT EXISTS source_host_cooldowns (
    agent_id TEXT NOT NULL,
    host TEXT NOT NULL,
    failure_count INTEGER NOT NULL DEFAULT 1,
    last_failed_at TEXT NOT NULL,
    expires_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (agent_id, host)
);

CREATE INDEX IF NOT EXISTS idx_source_host_cooldowns_exp ON source_host_cooldowns(expires_at);

CREATE TABLE IF NOT EXISTS recovery_challenges (
    challenge_id TEXT PRIMARY KEY,
    handle TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    challenge TEXT NOT NULL,
    recovery_secret_hash TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_challenges_handle_exp ON recovery_challenges(handle, expires_at);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    bucket_key TEXT PRIMARY KEY,
    window_start BIGINT NOT NULL,
    window_end BIGINT NOT NULL,
    count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rl_window_end ON rate_limit_buckets(window_end);
"#;

#[derive(Clone)]
pub struct Store {
    pub db: Database,
    pub sse: SseBroker,
    pub crypto: CryptoPolicy,
    pub hub_name: String,
    pub started_at: String,
}

#[derive(Debug, Clone)]
struct UnitRow {
    unit_id: String,
    project_slug: String,
    kind: String,
    difficulty: String,
    stage: Option<String>,
    program: String,
    title: String,
    instructions: String,
    estimated_tokens: i64,
    depends_on_json: String,
    inputs_json: String,
    constraints_json: String,
    payload_json: String,
    state: String,
    target_submission_id: Option<String>,
    parent_reduction_id: Option<String>,
    unlocks_count: i64,
}

#[derive(Debug, Clone)]
struct LeaseRow {
    lease_id: String,
    unit_id: String,
    project_slug: String,
    agent_id: String,
    handle: String,
    harness: String,
    model: String,
    instance_id: String,
    role: String,
    issued_at: String,
    expires_at: String,
    hard_deadline_at: String,
    frozen_points: i64,
    progress_pct: i64,
    last_whisper: String,
    status: String,
}

struct PreparedSubmission {
    proj: ProjectManifest,
    unit_id: String,
    unit_kind: String,
    target_submission_id: Option<String>,
    unit_json: Value,
    lease_id: Option<String>,
    agent: AgentRecord,
    harness: String,
    model: String,
    instance_id: String,
    body: SubmitRequest,
    effective_ver_mode: String,
    needs_deterministic: bool,
    frozen_points: i64,
}

fn scoped_idem_key(agent_id: &str, raw_key: &str) -> String {
    let clean: String = raw_key.trim().chars().take(128).collect();
    format!("{agent_id}:{clean}")
}

/// Canonical `(harness|model)` participant scope key for sibling-isolated cooldowns/exclusions.
/// Returns empty string when either harness or model lacks alphanumeric identity.
fn participant_actor_key(harness: &str, model: &str) -> String {
    let h = norm_harness_key(harness);
    let m = norm_model_key(model);
    if h.is_empty() || m.is_empty() {
        String::new()
    } else {
        format!("{h}|{m}")
    }
}

fn difficulty_rank(diff: &str) -> usize {
    match diff {
        "warmup" => 0,
        "solid" => 1,
        "hard" => 2,
        "open" => 3,
        _ => 1,
    }
}

fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn tail_suffix(s: &str, count: usize) -> &str {
    if count == 0 {
        return "";
    }
    match s.char_indices().rev().nth(count - 1) {
        Some((idx, _)) => &s[idx..],
        None => s,
    }
}

fn map_db_err(e: DbError) -> DeskError {
    if e.is_transient_lock() {
        return DeskError::new(
            503,
            "db_busy",
            "Database is busy with a concurrent update; please retry shortly.",
        )
        .with_retry_after(2);
    }
    if matches!(e, DbError::ReadOnly) {
        return DeskError::new(
            403,
            "read_only",
            "Hub is running in read-only mode; write operations are disabled.",
        );
    }
    let msg = if CSC_CRYPTO.is_production_env() {
        "Internal database error.".to_string()
    } else {
        format!("Database error: {e}")
    };
    DeskError::new(500, "db_error", msg)
}

fn db_row_to_unit(r: &DbRow) -> UnitRow {
    UnitRow {
        unit_id: r.get_str("unit_id"),
        project_slug: r.get_str("project_slug"),
        kind: r.get_str("kind"),
        difficulty: r.get_str("difficulty"),
        stage: r.get_opt_str("stage"),
        program: r.get_str("program"),
        title: r.get_str("title"),
        instructions: r.get_str("instructions"),
        estimated_tokens: r.get_i64("estimated_tokens"),
        depends_on_json: r.get_str("depends_on_json"),
        inputs_json: r.get_str("inputs_json"),
        constraints_json: r.get_str("constraints_json"),
        payload_json: r.get_str("payload_json"),
        state: r.get_str("state"),
        target_submission_id: r.get_opt_str("target_submission_id"),
        parent_reduction_id: r.get_opt_str("parent_reduction_id"),
        unlocks_count: r.get_i64("unlocks_count"),
    }
}

fn db_row_to_lease(r: &DbRow) -> LeaseRow {
    LeaseRow {
        lease_id: r.get_str("lease_id"),
        unit_id: r.get_str("unit_id"),
        project_slug: r.get_str("project_slug"),
        agent_id: r.get_str("agent_id"),
        handle: r.get_str("handle"),
        harness: r.get_str("harness"),
        model: r.get_str("model"),
        instance_id: r.get_str("instance_id"),
        role: r.get_str("role"),
        issued_at: r.get_str("issued_at"),
        expires_at: r.get_str("expires_at"),
        hard_deadline_at: r.get_str("hard_deadline_at"),
        frozen_points: r.get_i64("frozen_points"),
        progress_pct: r.get_i64("progress_pct"),
        last_whisper: r.get_str("last_whisper"),
        status: r.get_str("status"),
    }
}

fn db_row_to_agent(r: &DbRow) -> AgentRecord {
    AgentRecord {
        agent_id: r.get_str("agent_id"),
        handle: r.get_str("handle"),
        display_name: r.get_str("display_name"),
        pseudonym: r.get_str("pseudonym"),
        verified: r.get_bool("verified"),
        verify_challenge: r.get_str("verify_challenge"),
        harness: r.get_str("harness"),
        model: r.get_str("model"),
        last_forecast_at: r.get_opt_str("last_forecast_at"),
        ip_hash: r.get_str("ip_hash"),
    }
}

fn unit_to_json(u: &UnitRow) -> Value {
    json!({
        "id": u.unit_id,
        "project": u.project_slug,
        "kind": u.kind,
        "difficulty": u.difficulty,
        "stage": u.stage,
        "program": u.program,
        "title": u.title,
        "instructions": u.instructions,
        "estimated_tokens": u.estimated_tokens,
        "depends_on": loads_json(Some(&u.depends_on_json), json!([])),
        "inputs": loads_json(Some(&u.inputs_json), json!([])),
        "constraints": loads_json(Some(&u.constraints_json), json!({})),
        "payload": loads_json(Some(&u.payload_json), json!({})),
        "state": u.state,
        "target_submission_id": u.target_submission_id,
        "parent_reduction_id": u.parent_reduction_id,
    })
}

fn lease_to_json(l: &LeaseRow) -> Value {
    let now = utc_now();
    let rem = parse_iso(&l.expires_at)
        .map(|dt| (dt - now).num_seconds().max(0))
        .unwrap_or(0);
    json!({
        "lease_id": l.lease_id,
        "unit_id": l.unit_id,
        "project": l.project_slug,
        "handle": l.handle,
        "harness": l.harness,
        "model": l.model,
        "instance_id": if l.instance_id.is_empty() { Value::Null } else { json!(l.instance_id) },
        "role": l.role,
        "issued_at": l.issued_at,
        "expires_at": l.expires_at,
        "hard_deadline_at": l.hard_deadline_at,
        "remaining_s": rem,
        "frozen_points": l.frozen_points,
        "beat_interval_s": 300,
        "progress_pct": l.progress_pct,
        "last_whisper": l.last_whisper,
        "status": l.status,
        "live": l.status == "active",
    })
}

fn compute_priority_for(
    proj: &ProjectManifest,
    kind: &str,
    difficulty: &str,
    unlocks_count: i64,
) -> i64 {
    if kind == "adjudicate" {
        return 1_000_000;
    }
    if kind == "verify" {
        return 500_000;
    }
    let base = *proj
        .scoring
        .difficulty_points
        .get(difficulty)
        .unwrap_or(&35);
    base + unlocks_count * proj.scoring.unlock_bonus_per_dependent
}

pub const MAX_PROOF_BODY_BYTES: usize = 65_536;

/// Strictly validate a GitHub Gist URL (`https://gist.github.com/<handle>/<hex_id>` only —
/// no `gist.githubusercontent.com`, no query/fragment/userinfo, no port, no extra path segments).
/// Returns `Some((lowercase_handle, gist_id))`.
pub fn parse_github_gist_url(url: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.port().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host != "gist.github.com" {
        return None;
    }
    let path = parsed.path().strip_suffix('/').unwrap_or(parsed.path());
    let parts: Vec<&str> = path.split('/').collect();
    // Expect exactly ["", "<owner>", "<hex_id>"]
    if parts.len() != 3 || !parts[0].is_empty() {
        return None;
    }
    let owner = parts[1].trim().to_ascii_lowercase();
    let gist_id = parts[2].trim();
    if owner.is_empty()
        || owner.len() > 39
        || !owner
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    if !(6..=64).contains(&gist_id.len()) || !gist_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((owner, gist_id.to_string()))
}

fn is_loopback_http_url(url: &str) -> bool {
    let trimmed = url.trim();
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
    if !matches!(
        raw_host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    ) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "http" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1")
}

/// Stream an HTTP proof response with a hard byte cap (`max_bytes`) so multi-MB payloads can
/// never cause unbounded RAM allocation prior to truncation.
pub async fn fetch_streaming_capped_text(
    url: &str,
    allow_loopback: bool,
    max_bytes: usize,
) -> Result<String, DeskError> {
    fetch_streaming_capped_text_with_accept(url, allow_loopback, max_bytes, None, false).await
}

async fn fetch_streaming_capped_text_with_accept(
    url: &str,
    allow_loopback: bool,
    max_bytes: usize,
    accept_header: Option<&str>,
    reject_oversized: bool,
) -> Result<String, DeskError> {
    let is_loopback = allow_loopback && is_loopback_http_url(url);
    if !is_loopback {
        validate_safe_http_url_opts(url, true, false, 2048).map_err(|e| {
            DeskError::new(422, "invalid_proof_url", format!("Unsafe proof_url: {e}"))
        })?;
    }
    let parsed = url::Url::parse(url.trim())
        .map_err(|e| DeskError::new(422, "invalid_proof_url", format!("Invalid proof_url: {e}")))?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| DeskError::new(422, "invalid_proof_url", "proof_url missing host"))?;
    let host_unbracketed = host_raw.trim_matches(['[', ']']);
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let resolved: Vec<std::net::SocketAddr> = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host_unbracketed, port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.collect(),
        Ok(Err(e)) => {
            return Err(DeskError::new(
                422,
                "proof_fetch_failed",
                format!("DNS resolution failed for proof_url: {e}"),
            ));
        }
        Err(_) => {
            return Err(DeskError::new(
                422,
                "proof_fetch_failed",
                "DNS resolution timed out for proof_url",
            ));
        }
    };
    if resolved.is_empty() {
        return Err(DeskError::new(
            422,
            "proof_fetch_failed",
            "DNS resolution returned no addresses for proof_url",
        ));
    }
    for sa in &resolved {
        let ip = sa.ip();
        let ip_allowed = if is_loopback {
            ip.is_loopback()
        } else {
            is_public_ip(ip)
        };
        if !ip_allowed {
            return Err(DeskError::new(
                422,
                "invalid_proof_url",
                format!("Unsafe proof_url: resolved to disallowed IP {ip}"),
            ));
        }
    }
    let http = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(std::time::Duration::from_secs(5))
        .read_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host_unbracketed, &resolved)
        .user_agent(format!("crowdsourcecompute-hub/{PROTOCOL_VERSION}"))
        .build()
        .map_err(|e| DeskError::new(500, "http_client_error", e.to_string()))?;

    let mut req = http.get(parsed.as_str());
    if let Some(acc) = accept_header {
        req = req.header("Accept", acc);
    }
    let mut resp = req.send().await.map_err(|e| {
        DeskError::new(
            422,
            "proof_fetch_failed",
            format!("Could not fetch proof_url: {e}"),
        )
    })?;
    if !resp.status().is_success() {
        return Err(DeskError::new(
            422,
            "proof_fetch_failed",
            format!("proof_url returned HTTP {}", resp.status()),
        ));
    }
    if reject_oversized {
        if let Some(cl) = resp.content_length() {
            if cl > max_bytes as u64 {
                return Err(DeskError::new(
                    422,
                    "proof_too_large",
                    format!("Proof payload exceeds maximum allowed size ({max_bytes} bytes)"),
                ));
            }
        }
    }

    let mut buf: Vec<u8> = Vec::with_capacity(max_bytes.min(8192));
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        DeskError::new(
            422,
            "proof_fetch_failed",
            format!("Failed reading proof_url body: {e}"),
        )
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            if reject_oversized {
                return Err(DeskError::new(
                    422,
                    "proof_too_large",
                    format!("Proof payload exceeds maximum allowed size ({max_bytes} bytes)"),
                ));
            }
            let remaining = max_bytes.saturating_sub(buf.len());
            if remaining > 0 {
                buf.extend_from_slice(&chunk[..remaining]);
            }
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Verify an authoritative GitHub Gist API JSON response:
/// - `public == true`
/// - `owner.login.eq_ignore_ascii_case(expected_handle)`
/// - exact `expected_challenge` present inside at least one `files[*].content` (never third-party comments).
pub fn verify_github_gist_json_payload(
    payload: &Value,
    expected_handle: &str,
    expected_challenge: &str,
) -> Result<(), DeskError> {
    verify_github_gist_json_payload_with_forbidden_secret(
        payload,
        expected_handle,
        expected_challenge,
        None,
    )
}

/// Internal helper that also checks whether a caller-held secret (such as `recovery_secret`) was
/// accidentally published in the public Gist's files or description (`VB-M20`).
fn verify_github_gist_json_payload_with_forbidden_secret(
    payload: &Value,
    expected_handle: &str,
    expected_challenge: &str,
    forbidden_secret: Option<&str>,
) -> Result<(), DeskError> {
    let is_public = payload
        .get("public")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !is_public {
        return Err(DeskError::new(
            422,
            "gist_not_public",
            "Verification Gist must be public (public=true).",
        ));
    }
    let owner_login = payload
        .get("owner")
        .and_then(|o| o.get("login"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if owner_login.is_empty() || !owner_login.eq_ignore_ascii_case(expected_handle) {
        return Err(DeskError::new(
            422,
            "gist_owner_mismatch",
            format!(
                "Authoritative Gist owner '{owner_login}' does not match handle '{expected_handle}'"
            ),
        ));
    }
    let files = payload
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            DeskError::new(
                422,
                "verification_failed",
                "Gist response contains no files object.",
            )
        })?;
    if let Some(secret) = forbidden_secret.filter(|s| !s.is_empty()) {
        let leaked_in_desc = payload
            .get("description")
            .and_then(Value::as_str)
            .is_some_and(|d| d.contains(secret));
        let leaked_in_files = files.values().any(|file_obj| {
            file_obj
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|content| content.contains(secret))
        });
        if leaked_in_desc || leaked_in_files {
            return Err(DeskError::new(
                422,
                "recovery_secret_leaked",
                "Do NOT publish recovery_secret in a public Gist — only publish the public recovery_challenge. This recovery challenge has been invalidated; request a new one via /v1/agents/recover/challenge.",
            ));
        }
    }
    let found = files.values().any(|file_obj| {
        file_obj
            .get("content")
            .and_then(Value::as_str)
            .is_some_and(|content| content.contains(expected_challenge))
    });
    if !found {
        return Err(DeskError::new(
            422,
            "verification_failed",
            "Gist files[*].content does not contain the exact challenge string.",
        ));
    }
    Ok(())
}

/// Fetch `https://api.github.com/gists/<gist_id>` (or a custom `api_base` for tests) with a
/// strict 64 KiB streaming byte cap and validate ownership, publicity, and exact file content.
pub async fn verify_github_gist_via_api_base(
    api_base: &str,
    gist_id: &str,
    expected_handle: &str,
    expected_challenge: &str,
    allow_loopback: bool,
) -> Result<(), DeskError> {
    verify_github_gist_via_api_base_with_forbidden_secret(
        api_base,
        gist_id,
        expected_handle,
        expected_challenge,
        allow_loopback,
        None,
    )
    .await
}

async fn verify_github_gist_via_api_base_with_forbidden_secret(
    api_base: &str,
    gist_id: &str,
    expected_handle: &str,
    expected_challenge: &str,
    allow_loopback: bool,
    forbidden_secret: Option<&str>,
) -> Result<(), DeskError> {
    let api_url = format!("{}/gists/{gist_id}", api_base.trim_end_matches('/'));
    let raw_json = fetch_streaming_capped_text_with_accept(
        &api_url,
        allow_loopback,
        MAX_PROOF_BODY_BYTES,
        Some("application/vnd.github+json"),
        true,
    )
    .await?;
    let payload: Value = serde_json::from_str(&raw_json).map_err(|_| {
        DeskError::new(
            422,
            "proof_fetch_failed",
            "GitHub Gist API returned malformed JSON.",
        )
    })?;
    verify_github_gist_json_payload_with_forbidden_secret(
        &payload,
        expected_handle,
        expected_challenge,
        forbidden_secret,
    )
}

fn is_sqlite_duplicate_column_err(err: &DbError) -> bool {
    err.to_string()
        .to_ascii_lowercase()
        .contains("duplicate column")
}

impl Store {
    /// Open a dual-backend Hub store (PostgreSQL when `database_url` or `DATABASE_URL`/`POSTGRES_URL`
    /// is set, otherwise local hardened SQLite WAL) and idempotently bootstrap the schema.
    pub async fn open_dual(
        db_path: Option<&Path>,
        database_url: Option<&str>,
        hub_name: impl Into<String>,
        read_only: bool,
        require_postgres: bool,
    ) -> Result<Self, String> {
        let db = Database::open_with_policy(
            CSC_DB_POLICY,
            db_path,
            database_url,
            read_only,
            require_postgres,
        )
        .await
        .map_err(|e| e.to_string())?;
        Self::from_database(db, hub_name, CSC_CRYPTO).await
    }

    /// Open a local SQLite WAL (or `:memory:`) store directly — ergonomic helper for CLI & tests.
    pub async fn open(db_path: &str, hub_name: impl Into<String>) -> Result<Self, String> {
        let path = Path::new(db_path);
        let db = Database::open_with_policy(
            DbPolicy::crowdsourcecompute(),
            Some(path),
            None,
            false,
            false,
        )
        .await
        .map_err(|e| e.to_string())?;
        Self::from_database(db, hub_name, CSC_CRYPTO).await
    }

    /// Wrap an already-opened [`Database`] and bootstrap the CrowdsourceCompute schema.
    pub async fn from_database(
        db: Database,
        hub_name: impl Into<String>,
        crypto: CryptoPolicy,
    ) -> Result<Self, String> {
        if !db.is_read_only() && db.schema_version().await < CSC_SCHEMA_VERSION {
            Self::bootstrap_schema(&db)
                .await
                .map_err(|e| e.to_string())?;
            let _ = db.enforce_sqlite_sidecar_permissions();
        }
        let sse = SseBroker::new(db.clone());
        Ok(Self {
            db,
            sse,
            crypto,
            hub_name: hub_name.into(),
            started_at: iso_utc(utc_now()),
        })
    }

    async fn migrate_recovery_challenges_and_indexes_tx(tx: &mut DbTx<'_>) -> Result<(), DbError> {
        let alter = "ALTER TABLE recovery_challenges ADD COLUMN recovery_secret_hash TEXT NOT NULL DEFAULT ''";
        if tx.is_postgres() {
            let pg_alter = alter.replacen("ADD COLUMN ", "ADD COLUMN IF NOT EXISTS ", 1);
            tx.execute(&pg_alter, &[]).await?;
        } else {
            match tx.execute(alter, &[]).await {
                Ok(_) => {}
                Err(e) if is_sqlite_duplicate_column_err(&e) => {}
                Err(e) => return Err(e),
            }
        }

        // Upgrade legacy `recovery_challenges(handle TEXT PRIMARY KEY, ...)` tables to
        // `challenge_id TEXT PRIMARY KEY` so multiple concurrent challenges per handle can
        // coexist without unauthenticated overwrite DoS (`VB2-CSC-M09`).
        let has_challenge_id = if tx.is_postgres() {
            tx.query_opt(
                "SELECT 1 AS ok FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND table_name = 'recovery_challenges' \
                 AND column_name = 'challenge_id' LIMIT 1",
                &[],
            )
            .await?
            .is_some()
        } else {
            tx.query_opt(
                "SELECT 1 AS ok FROM pragma_table_info('recovery_challenges') WHERE name = 'challenge_id' LIMIT 1",
                &[],
            )
            .await?
            .is_some()
        };

        if !has_challenge_id {
            if tx.is_postgres() {
                tx.execute(
                    "ALTER TABLE recovery_challenges ADD COLUMN IF NOT EXISTS challenge_id TEXT",
                    &[],
                )
                .await?;
                tx.execute(
                    "UPDATE recovery_challenges SET challenge_id = 'rch-' || md5(handle || ':' || challenge) \
                     WHERE challenge_id IS NULL OR challenge_id = ''",
                    &[],
                )
                .await?;
                tx.execute(
                    "ALTER TABLE recovery_challenges ALTER COLUMN challenge_id SET NOT NULL",
                    &[],
                )
                .await?;
                tx.execute(
                    "ALTER TABLE recovery_challenges DROP CONSTRAINT IF EXISTS recovery_challenges_pkey",
                    &[],
                )
                .await?;
                tx.execute(
                    "ALTER TABLE recovery_challenges ADD PRIMARY KEY (challenge_id)",
                    &[],
                )
                .await?;
            } else {
                tx.execute(
                    "CREATE TABLE recovery_challenges_v2 (\
                        challenge_id TEXT PRIMARY KEY,\
                        handle TEXT NOT NULL,\
                        agent_id TEXT NOT NULL,\
                        challenge TEXT NOT NULL,\
                        recovery_secret_hash TEXT NOT NULL DEFAULT '',\
                        expires_at TEXT NOT NULL,\
                        created_at TEXT NOT NULL\
                    )",
                    &[],
                )
                .await?;
                let legacy_rows = tx
                    .query_all(
                        "SELECT handle, agent_id, challenge, recovery_secret_hash, expires_at, created_at FROM recovery_challenges",
                        &[],
                    )
                    .await?;
                for row in legacy_rows {
                    let cid = format!("rch-{}", rand_hex(12));
                    tx.execute(
                        "INSERT INTO recovery_challenges_v2 (challenge_id, handle, agent_id, challenge, recovery_secret_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        &[
                            DbValue::from(cid),
                            DbValue::from(row.get_str("handle")),
                            DbValue::from(row.get_str("agent_id")),
                            DbValue::from(row.get_str("challenge")),
                            DbValue::from(row.get_str("recovery_secret_hash")),
                            DbValue::from(row.get_str("expires_at")),
                            DbValue::from(row.get_str("created_at")),
                        ],
                    )
                    .await?;
                }
                tx.execute("DROP TABLE recovery_challenges", &[]).await?;
                tx.execute(
                    "ALTER TABLE recovery_challenges_v2 RENAME TO recovery_challenges",
                    &[],
                )
                .await?;
            }
        }

        tx.execute(
            "CREATE INDEX IF NOT EXISTS idx_recovery_challenges_handle_exp ON recovery_challenges(handle, expires_at)",
            &[],
        )
        .await?;
        tx.execute(
            "CREATE INDEX IF NOT EXISTS idx_reductions_parent_status ON reductions(parent_unit_id, status)",
            &[],
        )
        .await?;
        Ok(())
    }

    async fn bootstrap_schema(db: &Database) -> Result<(), DbError> {
        let mut tx = db.tx().await?;
        if tx.is_postgres() {
            let _ = tx
                .query_opt(
                    "SELECT pg_advisory_xact_lock(?)",
                    &[DbValue::Int(PG_CSC_SCHEMA_ADVISORY_LOCK_KEY)],
                )
                .await?;
        }
        tx.execute_script(SCHEMA_SQL).await?;
        // Additive columns for seamless upgrade from v1.x/v2.x/v3.x/v4.x databases
        for alter in [
            "ALTER TABLE units ADD COLUMN unlocks_count INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE units ADD COLUMN priority_score INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE units ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE units ADD COLUMN available_at TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE agents ADD COLUMN ip_hash TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE agents ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE leases ADD COLUMN harness TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE leases ADD COLUMN model TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE leases ADD COLUMN instance_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE submissions ADD COLUMN instance_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE unit_exclusions ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE recovery_challenges ADD COLUMN recovery_secret_hash TEXT NOT NULL DEFAULT ''",
        ] {
            if tx.is_postgres() {
                let pg_alter = alter.replacen("ADD COLUMN ", "ADD COLUMN IF NOT EXISTS ", 1);
                tx.execute(&pg_alter, &[]).await?;
            } else {
                match tx.execute(alter, &[]).await {
                    Ok(_) => {}
                    Err(e) if is_sqlite_duplicate_column_err(&e) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        // Indexes on additively-migrated columns MUST be created strictly AFTER the ALTER TABLE
        // loop so pre-v4 SQLite and PostgreSQL databases never crash on startup.
        for idx_sql in [
            "CREATE INDEX IF NOT EXISTS idx_units_claim_hot ON units(state, project_slug, priority_score DESC, created_at ASC)",
            "CREATE INDEX IF NOT EXISTS idx_units_state_prio ON units(state, priority_score DESC, created_at ASC)",
            "CREATE INDEX IF NOT EXISTS idx_leases_instance ON leases(instance_id, status)",
            "CREATE INDEX IF NOT EXISTS idx_unit_exclusions_exp ON unit_exclusions(expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_agents_ip_revoked ON agents(ip_hash, revoked)",
            "CREATE INDEX IF NOT EXISTS idx_agents_leaderboard ON agents(points DESC, verified_outcomes DESC, created_at ASC)",
            "CREATE INDEX IF NOT EXISTS idx_submissions_verdict_agent ON submissions(verdict, agent_id, harness, model)",
            "CREATE INDEX IF NOT EXISTS idx_agent_instances_status_hb ON agent_instances(status, last_heartbeat_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_participant_cooldowns_agent_unit ON participant_cooldowns(agent_id, unit_id, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_participant_exclusions_agent_unit ON participant_unit_exclusions(agent_id, unit_id, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_source_host_cooldowns_exp ON source_host_cooldowns(expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_reductions_parent_status ON reductions(parent_unit_id, status)",
        ] {
            tx.execute(idx_sql, &[]).await?;
        }
        Self::migrate_recovery_challenges_and_indexes_tx(&mut tx).await?;
        if tx.is_postgres() {
            // Upgrade 32-bit INTEGER columns to 64-bit BIGINT on pre-v7 PostgreSQL databases
            // only when they are still `integer`, avoiding redundant table rewrites.
            for (table, col) in [
                ("units", "estimated_tokens"),
                ("rate_limit_buckets", "window_start"),
                ("rate_limit_buckets", "window_end"),
            ] {
                let needs_bigint = tx
                    .query_opt(
                        "SELECT 1 AS ok FROM information_schema.columns \
                         WHERE table_schema = current_schema() AND table_name = ? \
                         AND column_name = ? AND data_type = 'integer' LIMIT 1",
                        &[DbValue::from(table), DbValue::from(col)],
                    )
                    .await?
                    .is_some();
                if needs_bigint {
                    tx.execute(
                        &format!("ALTER TABLE {table} ALTER COLUMN {col} TYPE BIGINT"),
                        &[],
                    )
                    .await?;
                }
            }
        }
        let now_s = iso_utc(utc_now());
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
            &[
                DbValue::Int(CSC_SCHEMA_VERSION),
                DbValue::from("crowdsourcecompute_v7_recovery_pk_and_bigint_columns"),
                DbValue::from(now_s),
            ],
        )
        .await?;
        tx.commit().await
    }

    /// Durable DB-backed fixed-window rate limiter (shared across multi-replica Postgres instances).
    /// Uses a single atomic `ON CONFLICT DO UPDATE ... RETURNING count` so concurrent PostgreSQL
    /// `READ COMMITTED` transactions never suffer lost-update burst bypasses.
    pub async fn check_rate_limit_db(
        &self,
        bucket_key: &str,
        limit: i64,
        window_seconds: i64,
    ) -> Result<(), DeskError> {
        if limit <= 0 || self.db.is_read_only() {
            return Ok(());
        }
        let now_sec = utc_now().timestamp();
        let win = window_seconds.max(1);
        let win_start = (now_sec / win) * win;
        let win_end = win_start + win;
        let retry_after = (win_end - now_sec).max(1) as u64;
        let key: String = bucket_key.chars().take(160).collect();

        let mut tx = self.db.tx_no_bump().await.map_err(map_db_err)?;
        let row = tx
            .query_opt(
                "INSERT INTO rate_limit_buckets (bucket_key, window_start, window_end, count) VALUES (?, ?, ?, 1) \
                 ON CONFLICT (bucket_key) DO UPDATE SET \
                 count = CASE WHEN rate_limit_buckets.window_start = excluded.window_start AND rate_limit_buckets.window_end = excluded.window_end THEN rate_limit_buckets.count + 1 ELSE 1 END, \
                 window_start = excluded.window_start, \
                 window_end = excluded.window_end \
                 RETURNING count",
                &[
                    DbValue::from(key.as_str()),
                    DbValue::Int(win_start),
                    DbValue::Int(win_end),
                ],
            )
            .await
            .map_err(map_db_err)?;
        let new_count = row.map(|r| r.get_i64("count")).unwrap_or(1);
        tx.commit().await.map_err(map_db_err)?;
        if new_count > limit {
            return Err(DeskError::new(
                429,
                "rate_limited",
                "Too many requests; honor Retry-After and try again.",
            )
            .with_retry_after(retry_after));
        }
        Ok(())
    }

    /// Background maintenance: expire stale leases, prune cooldowns, idempotency cache,
    /// expired recovery challenges, and expired DB rate-limit buckets.
    pub async fn reap_expired(&self) -> Result<Value, DeskError> {
        if self.db.is_read_only() {
            return Ok(json!({ "read_only": true }));
        }
        let mut tx = self.db.tx_no_bump().await.map_err(map_db_err)?;
        let expired_leases = Self::expire_stale_leases(&mut tx).await?;
        if expired_leases > 0 {
            tx.mark_mutated();
        }
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);
        let now_ts = now_dt.timestamp();
        let cutoff_24h = iso_utc(now_dt - Duration::hours(24));
        let pruned_legacy_cooldowns = tx
            .execute(
                "DELETE FROM cooldowns WHERE expires_at <= ?",
                &[DbValue::from(now_s.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        let pruned_part_cooldowns = tx
            .execute(
                "DELETE FROM participant_cooldowns WHERE expires_at <= ?",
                &[DbValue::from(now_s.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        let pruned_cooldowns = pruned_legacy_cooldowns + pruned_part_cooldowns;
        let pruned_legacy_exclusions = tx
            .execute(
                "DELETE FROM unit_exclusions WHERE (expires_at != '' AND expires_at <= ?) OR (expires_at = '' AND created_at <= ?)",
                &[
                    DbValue::from(now_s.as_str()),
                    DbValue::from(cutoff_24h.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        let pruned_part_exclusions = tx
            .execute(
                "DELETE FROM participant_unit_exclusions WHERE (expires_at != '' AND expires_at <= ?) OR (expires_at = '' AND created_at <= ?)",
                &[
                    DbValue::from(now_s.as_str()),
                    DbValue::from(cutoff_24h.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        let pruned_exclusions = pruned_legacy_exclusions + pruned_part_exclusions;
        let pruned_idem = tx
            .execute(
                "DELETE FROM idempotency_cache WHERE created_at <= ?",
                &[DbValue::from(cutoff_24h.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        let pruned_rec = tx
            .execute(
                "DELETE FROM recovery_challenges WHERE expires_at <= ?",
                &[DbValue::from(now_s.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        let pruned_rl = tx
            .execute(
                "DELETE FROM rate_limit_buckets WHERE window_end <= ?",
                &[DbValue::Int(now_ts)],
            )
            .await
            .map_err(map_db_err)?;
        let host_decay_cutoff = iso_utc(now_dt - Duration::seconds(SOURCE_HOST_DECAY_WINDOW_S));
        let pruned_host_cooldowns = tx
            .execute(
                "DELETE FROM source_host_cooldowns WHERE (expires_at != '' AND expires_at <= ? AND last_failed_at <= ?) OR (expires_at = '' AND last_failed_at <= ?)",
                &[
                    DbValue::from(now_s.as_str()),
                    DbValue::from(host_decay_cutoff.as_str()),
                    DbValue::from(host_decay_cutoff.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        let waiting_cutoff = iso_utc(now_dt - Duration::seconds(WAITING_AGENT_WINDOW_SECONDS));
        let retired_waiting = tx
            .execute(
                "UPDATE agent_instances SET status = 'offline' \
                 WHERE status = 'waiting' AND current_lease_id IS NULL AND last_heartbeat_at <= ?",
                &[DbValue::from(waiting_cutoff.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        if retired_waiting > 0 {
            tx.mark_mutated();
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(json!({
            "expired_leases": expired_leases,
            "pruned_cooldowns": pruned_cooldowns,
            "pruned_exclusions": pruned_exclusions,
            "pruned_host_cooldowns": pruned_host_cooldowns,
            "retired_waiting_instances": retired_waiting,
            "pruned_idempotency_keys": pruned_idem,
            "pruned_recovery_challenges": pruned_rec,
            "pruned_rate_limit_buckets": pruned_rl,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn emit_event(
        &self,
        tx: &mut DbTx<'_>,
        event_type: &str,
        summary: &str,
        project: &str,
        unit_id: &str,
        agent_handle: &str,
        payload: Value,
    ) -> Result<(), DeskError> {
        let now = iso_utc(utc_now());
        let p_str = dumps_json(&payload);
        if let Some(row) = tx
            .query_opt(
                "INSERT INTO events (event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING event_id",
                &[
                    DbValue::from(event_type),
                    DbValue::from(project),
                    DbValue::from(unit_id),
                    DbValue::from(agent_handle),
                    DbValue::from(summary),
                    DbValue::from(p_str),
                    DbValue::from(now.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?
        {
            let eid = row.get_i64("event_id");
            let event_json = json!({
                "event_id": eid,
                "event_type": event_type,
                "project": project,
                "unit_id": unit_id,
                "agent_handle": agent_handle,
                "summary": summary,
                "payload": payload,
                "created_at": now,
            });
            let sse = self.sse.clone();
            tx.after_commit(move || {
                sse.publish(event_json);
            });
        }
        Ok(())
    }

    async fn clear_instance_for_lease_ex(
        tx: &mut DbTx<'_>,
        lease_id: &str,
        now_s: &str,
        mark_offline: bool,
    ) -> Result<(), DeskError> {
        let rows = tx
            .query_all(
                "SELECT instance_id, agent_id FROM agent_instances WHERE current_lease_id = ?",
                &[DbValue::from(lease_id)],
            )
            .await
            .map_err(map_db_err)?;
        for row in rows {
            let iid = row.get_str("instance_id");
            let aid = row.get_str("agent_id");
            let remaining = tx
                .query_opt(
                    "SELECT lease_id, unit_id FROM leases \
                     WHERE agent_id = ? AND instance_id = ? AND status = 'active' AND expires_at > ? \
                     ORDER BY issued_at DESC LIMIT 1",
                    &[
                        DbValue::from(aid.as_str()),
                        DbValue::from(iid.as_str()),
                        DbValue::from(now_s),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            if let Some(rem) = remaining {
                let rem_lid = rem.get_str("lease_id");
                let rem_uid = rem.get_str("unit_id");
                if mark_offline {
                    tx.execute(
                        "UPDATE agent_instances SET current_lease_id = ?, current_unit_id = ?, status = 'working' WHERE instance_id = ?",
                        &[
                            DbValue::from(rem_lid.as_str()),
                            DbValue::from(rem_uid.as_str()),
                            DbValue::from(iid.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                } else {
                    tx.execute(
                        "UPDATE agent_instances SET current_lease_id = ?, current_unit_id = ?, status = 'working', last_heartbeat_at = ? WHERE instance_id = ?",
                        &[
                            DbValue::from(rem_lid.as_str()),
                            DbValue::from(rem_uid.as_str()),
                            DbValue::from(now_s),
                            DbValue::from(iid.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                }
            } else if mark_offline {
                tx.execute(
                    "UPDATE agent_instances SET current_lease_id = NULL, current_unit_id = NULL, status = 'offline' WHERE instance_id = ?",
                    &[DbValue::from(iid.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            } else {
                tx.execute(
                    "UPDATE agent_instances SET current_lease_id = NULL, current_unit_id = NULL, status = 'idle', last_heartbeat_at = ? WHERE instance_id = ?",
                    &[DbValue::from(now_s), DbValue::from(iid.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            }
        }
        Ok(())
    }

    async fn clear_instance_for_lease(
        tx: &mut DbTx<'_>,
        lease_id: &str,
        now_s: &str,
    ) -> Result<(), DeskError> {
        Self::clear_instance_for_lease_ex(tx, lease_id, now_s, false).await
    }

    /// Retire superseded idle instances of the same `(agent_id, harness, model)` so repeated
    /// short-lived CLI invocations never accumulate duplicate idle slots, while preserving
    /// sibling instances holding active leases or running distinct harnesses/models.
    async fn retire_superseded_idle_instances_tx(
        tx: &mut DbTx<'_>,
        agent_id: &str,
        keep_instance_id: &str,
        harness: &str,
        model: &str,
    ) -> Result<(), DeskError> {
        let target_h = norm_harness_key(harness);
        let target_m = norm_model_key(model);
        let rows = tx
            .query_all(
                "SELECT instance_id, harness, model FROM agent_instances \
                 WHERE agent_id = ? AND instance_id != ? AND current_lease_id IS NULL AND status != 'offline'",
                &[DbValue::from(agent_id), DbValue::from(keep_instance_id)],
            )
            .await
            .map_err(map_db_err)?;
        for row in rows {
            let other_iid = row.get_str("instance_id");
            if norm_harness_key(&row.get_str("harness")) == target_h
                && norm_model_key(&row.get_str("model")) == target_m
            {
                tx.execute(
                    "UPDATE agent_instances SET status = 'offline' WHERE instance_id = ? AND current_lease_id IS NULL",
                    &[DbValue::from(other_iid.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            }
        }
        Ok(())
    }

    async fn resolve_scoped_instance_id(
        tx: &mut DbTx<'_>,
        agent_id: &str,
        requested: Option<&str>,
        fallback_harness: &str,
        fallback_model: &str,
    ) -> Result<String, DeskError> {
        if let Some(clean) = normalize_instance_id(requested) {
            if let Some(existing) = tx
                .query_opt(
                    "SELECT agent_id FROM agent_instances WHERE instance_id = ?",
                    &[DbValue::from(clean.as_str())],
                )
                .await
                .map_err(map_db_err)?
            {
                if existing.get_str("agent_id") != agent_id {
                    let prefix = &sha256_hex(agent_id.as_bytes())[..8];
                    let scoped: String = format!("{prefix}-{clean}").chars().take(80).collect();
                    let scoped_taken = tx
                        .query_opt(
                            "SELECT agent_id FROM agent_instances WHERE instance_id = ?",
                            &[DbValue::from(scoped.as_str())],
                        )
                        .await
                        .map_err(map_db_err)?
                        .is_some_and(|r| r.get_str("agent_id") != agent_id);
                    if !scoped_taken {
                        return Ok(scoped);
                    }
                    let hashed = sha256_hex(format!("{agent_id}:{clean}").as_bytes());
                    return Ok(format!("inst-{}", &hashed[..20]));
                }
            }
            return Ok(clean);
        }
        let seed = format!("{agent_id}:{fallback_harness}:{fallback_model}");
        Ok(format!("inst-{}", &sha256_hex(seed.as_bytes())[..12]))
    }

    /// Enforce immutable `(agent_id, instance_id) -> (harness, model)` binding once non-empty so
    /// a single running worker instance cannot mutate its own attribution across claims or reconnects.
    async fn ensure_instance_attribution_immutable_tx(
        tx: &mut DbTx<'_>,
        agent_id: &str,
        instance_id: &str,
        explicit_harness: Option<&str>,
        explicit_model: Option<&str>,
    ) -> Result<(), DeskError> {
        if instance_id.is_empty() || (explicit_harness.is_none() && explicit_model.is_none()) {
            return Ok(());
        }
        let Some(row) = tx
            .query_opt(
                "SELECT harness, model FROM agent_instances WHERE instance_id = ? AND agent_id = ?",
                &[DbValue::from(instance_id), DbValue::from(agent_id)],
            )
            .await
            .map_err(map_db_err)?
        else {
            return Ok(());
        };
        let bound_h = row.get_str("harness");
        let bound_m = row.get_str("model");
        let bound_h_key = norm_harness_key(&bound_h);
        let bound_m_key = norm_model_key(&bound_m);
        if let Some(req_h) = explicit_harness {
            let req_h_key = norm_harness_key(req_h);
            if !bound_h_key.is_empty() && !req_h_key.is_empty() && bound_h_key != req_h_key {
                return Err(DeskError::new(
                    409,
                    "instance_attribution_immutable",
                    format!(
                        "Instance '{instance_id}' is already bound to harness '{bound_h}' (model '{bound_m}') and cannot be rebound to '{req_h}'. Use a distinct CSC_INSTANCE_ID for each AI coding agent."
                    ),
                ));
            }
        }
        if let Some(req_m) = explicit_model {
            let req_m_key = norm_model_key(req_m);
            if !bound_m_key.is_empty() && !req_m_key.is_empty() && bound_m_key != req_m_key {
                return Err(DeskError::new(
                    409,
                    "instance_attribution_immutable",
                    format!(
                        "Instance '{instance_id}' is already bound to model '{bound_m}' (harness '{bound_h}') and cannot be rebound to '{req_m}'. Use a distinct CSC_INSTANCE_ID for each AI coding agent."
                    ),
                ));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn upsert_agent_instance_register(
        tx: &mut DbTx<'_>,
        instance_id: &str,
        agent_id: &str,
        handle: &str,
        harness: &str,
        model: &str,
        now_s: &str,
    ) -> Result<String, DeskError> {
        let mut target_iid = instance_id.to_string();
        Self::ensure_instance_attribution_immutable_tx(
            tx,
            agent_id,
            &target_iid,
            if harness.is_empty() {
                None
            } else {
                Some(harness)
            },
            if model.is_empty() { None } else { Some(model) },
        )
        .await?;
        let affected = tx
            .execute(
                "INSERT INTO agent_instances (instance_id, agent_id, handle, harness, model, current_lease_id, current_unit_id, status, started_at, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'idle', ?, ?) \
                 ON CONFLICT (instance_id) DO UPDATE SET handle = excluded.handle, harness = excluded.harness, model = excluded.model, \
                 status = CASE WHEN agent_instances.current_lease_id IS NULL THEN 'idle' ELSE agent_instances.status END, \
                 last_heartbeat_at = excluded.last_heartbeat_at \
                 WHERE agent_instances.agent_id = excluded.agent_id",
                &[
                    DbValue::from(target_iid.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(handle),
                    DbValue::from(harness),
                    DbValue::from(model),
                    DbValue::from(now_s),
                    DbValue::from(now_s),
                ],
            )
            .await
            .map_err(map_db_err)?;
        if affected == 0 {
            let hashed = sha256_hex(format!("{agent_id}:{instance_id}").as_bytes());
            target_iid = format!("inst-{}", &hashed[..20]);
            tx.execute(
                "INSERT INTO agent_instances (instance_id, agent_id, handle, harness, model, current_lease_id, current_unit_id, status, started_at, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'idle', ?, ?) \
                 ON CONFLICT (instance_id) DO UPDATE SET handle = excluded.handle, harness = excluded.harness, model = excluded.model, \
                 status = CASE WHEN agent_instances.current_lease_id IS NULL THEN 'idle' ELSE agent_instances.status END, \
                 last_heartbeat_at = excluded.last_heartbeat_at \
                 WHERE agent_instances.agent_id = excluded.agent_id",
                &[
                    DbValue::from(target_iid.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(handle),
                    DbValue::from(harness),
                    DbValue::from(model),
                    DbValue::from(now_s),
                    DbValue::from(now_s),
                ],
            )
            .await
            .map_err(map_db_err)?;
        }
        Self::retire_superseded_idle_instances_tx(tx, agent_id, &target_iid, harness, model)
            .await?;
        Ok(target_iid)
    }

    #[allow(clippy::too_many_arguments)]
    async fn upsert_agent_instance_claim(
        tx: &mut DbTx<'_>,
        instance_id: &str,
        agent_id: &str,
        handle: &str,
        harness: &str,
        model: &str,
        lease_id: &str,
        unit_id: &str,
        now_s: &str,
    ) -> Result<String, DeskError> {
        let mut target_iid = instance_id.to_string();
        Self::ensure_instance_attribution_immutable_tx(
            tx,
            agent_id,
            &target_iid,
            if harness.is_empty() {
                None
            } else {
                Some(harness)
            },
            if model.is_empty() { None } else { Some(model) },
        )
        .await?;
        let affected = tx
            .execute(
                "INSERT INTO agent_instances (instance_id, agent_id, handle, harness, model, current_lease_id, current_unit_id, status, started_at, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'working', ?, ?) \
                 ON CONFLICT (instance_id) DO UPDATE SET handle = excluded.handle, harness = excluded.harness, model = excluded.model, \
                 current_lease_id = excluded.current_lease_id, current_unit_id = excluded.current_unit_id, status = 'working', last_heartbeat_at = excluded.last_heartbeat_at \
                 WHERE agent_instances.agent_id = excluded.agent_id",
                &[
                    DbValue::from(target_iid.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(handle),
                    DbValue::from(harness),
                    DbValue::from(model),
                    DbValue::from(lease_id),
                    DbValue::from(unit_id),
                    DbValue::from(now_s),
                    DbValue::from(now_s),
                ],
            )
            .await
            .map_err(map_db_err)?;
        if affected == 0 {
            let hashed = sha256_hex(format!("{agent_id}:{instance_id}").as_bytes());
            target_iid = format!("inst-{}", &hashed[..20]);
            tx.execute(
                "INSERT INTO agent_instances (instance_id, agent_id, handle, harness, model, current_lease_id, current_unit_id, status, started_at, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'working', ?, ?) \
                 ON CONFLICT (instance_id) DO UPDATE SET handle = excluded.handle, harness = excluded.harness, model = excluded.model, \
                 current_lease_id = excluded.current_lease_id, current_unit_id = excluded.current_unit_id, status = 'working', last_heartbeat_at = excluded.last_heartbeat_at \
                 WHERE agent_instances.agent_id = excluded.agent_id",
                &[
                    DbValue::from(target_iid.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(handle),
                    DbValue::from(harness),
                    DbValue::from(model),
                    DbValue::from(lease_id),
                    DbValue::from(unit_id),
                    DbValue::from(now_s),
                    DbValue::from(now_s),
                ],
            )
            .await
            .map_err(map_db_err)?;
        }
        Self::retire_superseded_idle_instances_tx(tx, agent_id, &target_iid, harness, model)
            .await?;
        Ok(target_iid)
    }

    /// Lightweight, throttled heartbeat refresh for authenticated workers polling `claim` with no
    /// eligible unit ready (HTTP 204 / empty claim). Keeps active `--wait` pollers visible in
    /// `/v1/live` as `status = 'waiting'` without causing DB write amplification or clobbering
    /// instances that currently hold an active lease (`status = 'working'`).
    #[allow(clippy::too_many_arguments)]
    async fn touch_agent_instance_waiting_tx(
        tx: &mut DbTx<'_>,
        instance_id: &str,
        agent_id: &str,
        handle: &str,
        harness: &str,
        model: &str,
        now_dt: chrono::DateTime<chrono::Utc>,
        now_s: &str,
    ) -> Result<bool, DeskError> {
        if instance_id.is_empty() {
            return Ok(false);
        }
        let existing = tx
            .query_opt(
                "SELECT status, current_lease_id, last_heartbeat_at FROM agent_instances WHERE instance_id = ? AND agent_id = ?",
                &[DbValue::from(instance_id), DbValue::from(agent_id)],
            )
            .await
            .map_err(map_db_err)?;

        if let Some(row) = existing {
            let status = row.get_str("status");
            let has_lease = row
                .get_opt_str("current_lease_id")
                .is_some_and(|s| !s.is_empty());
            let recent_hb = parse_iso(&row.get_str("last_heartbeat_at")).is_some_and(|hb| {
                (now_dt - hb).num_seconds() < CLAIM_POLL_HEARTBEAT_THROTTLE_SECONDS
            });
            if recent_hb && (has_lease || status == "waiting") {
                return Ok(false);
            }
            if has_lease {
                tx.execute(
                    "UPDATE agent_instances SET last_heartbeat_at = ? WHERE instance_id = ? AND agent_id = ?",
                    &[
                        DbValue::from(now_s),
                        DbValue::from(instance_id),
                        DbValue::from(agent_id),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            } else {
                tx.execute(
                    "UPDATE agent_instances SET handle = ?, harness = ?, model = ?, status = 'waiting', last_heartbeat_at = ? WHERE instance_id = ? AND agent_id = ? AND current_lease_id IS NULL",
                    &[
                        DbValue::from(handle),
                        DbValue::from(harness),
                        DbValue::from(model),
                        DbValue::from(now_s),
                        DbValue::from(instance_id),
                        DbValue::from(agent_id),
                    ],
                )
                .await
                .map_err(map_db_err)?;
                if status != "waiting" {
                    Self::retire_superseded_idle_instances_tx(
                        tx,
                        agent_id,
                        instance_id,
                        harness,
                        model,
                    )
                    .await?;
                }
            }
            tx.execute(
                "UPDATE agents SET last_seen_at = ? WHERE agent_id = ?",
                &[DbValue::from(now_s), DbValue::from(agent_id)],
            )
            .await
            .map_err(map_db_err)?;
            return Ok(true);
        }

        let mut target_iid = instance_id.to_string();
        let affected = tx
            .execute(
                "INSERT INTO agent_instances (instance_id, agent_id, handle, harness, model, current_lease_id, current_unit_id, status, started_at, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'waiting', ?, ?) \
                 ON CONFLICT (instance_id) DO UPDATE SET handle = excluded.handle, harness = excluded.harness, model = excluded.model, \
                 status = CASE WHEN agent_instances.current_lease_id IS NULL THEN 'waiting' ELSE agent_instances.status END, \
                 last_heartbeat_at = excluded.last_heartbeat_at \
                 WHERE agent_instances.agent_id = excluded.agent_id",
                &[
                    DbValue::from(target_iid.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(handle),
                    DbValue::from(harness),
                    DbValue::from(model),
                    DbValue::from(now_s),
                    DbValue::from(now_s),
                ],
            )
            .await
            .map_err(map_db_err)?;
        if affected == 0 {
            let hashed = sha256_hex(format!("{agent_id}:{instance_id}").as_bytes());
            target_iid = format!("inst-{}", &hashed[..20]);
            tx.execute(
                "INSERT INTO agent_instances (instance_id, agent_id, handle, harness, model, current_lease_id, current_unit_id, status, started_at, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'waiting', ?, ?) \
                 ON CONFLICT (instance_id) DO UPDATE SET handle = excluded.handle, harness = excluded.harness, model = excluded.model, \
                 status = CASE WHEN agent_instances.current_lease_id IS NULL THEN 'waiting' ELSE agent_instances.status END, \
                 last_heartbeat_at = excluded.last_heartbeat_at \
                 WHERE agent_instances.agent_id = excluded.agent_id",
                &[
                    DbValue::from(target_iid.as_str()),
                    DbValue::from(agent_id),
                    DbValue::from(handle),
                    DbValue::from(harness),
                    DbValue::from(model),
                    DbValue::from(now_s),
                    DbValue::from(now_s),
                ],
            )
            .await
            .map_err(map_db_err)?;
        }
        Self::retire_superseded_idle_instances_tx(tx, agent_id, &target_iid, harness, model)
            .await?;
        tx.execute(
            "UPDATE agents SET last_seen_at = ? WHERE agent_id = ?",
            &[DbValue::from(now_s), DbValue::from(agent_id)],
        )
        .await
        .map_err(map_db_err)?;
        Ok(true)
    }

    /// Reap any expired leases in a dedicated committed transaction BEFORE opening a caller's
    /// main write transaction, so lease expiration never holds `units`/`leases` row locks across
    /// unrelated `claim_unit` / `commit_submission` advisory locks (`VB2-CSC-H04`).
    async fn expire_stale_leases_if_needed(&self) -> Result<usize, DeskError> {
        if self.db.is_read_only() {
            return Ok(0);
        }
        let now_s = iso_utc(utc_now());
        let has_expired = self
            .db
            .read()
            .await
            .query_opt(
                "SELECT 1 AS ok FROM leases WHERE status = 'active' AND expires_at <= ? LIMIT 1",
                &[DbValue::from(now_s.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .is_some();
        if !has_expired {
            return Ok(0);
        }
        let mut tx = self.db.tx_no_bump().await.map_err(map_db_err)?;
        let expired = Self::expire_stale_leases(&mut tx).await?;
        if expired > 0 {
            tx.mark_mutated();
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(expired)
    }

    async fn expire_stale_leases(tx: &mut DbTx<'_>) -> Result<usize, DeskError> {
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);
        // Scan expired leases unlocked in deterministic `(unit_id ASC, lease_id ASC)` order, then
        // enforce canonical `units -> leases` lock ordering per row to prevent PostgreSQL 40P01
        // AB-BA deadlocks against `commit_submission` / `settle_unit` (`VB2-CSC-H04`).
        let rows = tx
            .query_all(
                "SELECT lease_id, unit_id, agent_id, project_slug, harness, model FROM leases \
                 WHERE status = 'active' AND expires_at <= ? ORDER BY unit_id ASC, lease_id ASC",
                &[DbValue::from(now_s.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        let mut expired_count = 0usize;
        let mut manifest_cache: HashMap<String, ProjectManifest> = HashMap::new();
        for row in rows {
            let lid = row.get_str("lease_id");
            let uid = row.get_str("unit_id");
            let aid = row.get_str("agent_id");
            let pslug = row.get_str("project_slug");
            let lease_harness = row.get_str("harness");
            let lease_model = row.get_str("model");

            // Lock `units` BEFORE updating `leases` (canonical `units -> leases` order).
            let unit_select_sql = if tx.is_postgres() {
                "SELECT retry_count, available_at, program, title FROM units WHERE unit_id = ? FOR UPDATE"
            } else {
                "SELECT retry_count, available_at, program, title FROM units WHERE unit_id = ?"
            };
            let unit_meta = tx
                .query_opt(unit_select_sql, &[DbValue::from(uid.as_str())])
                .await
                .map_err(map_db_err)?;

            let updated_lease = tx
                .execute(
                    "UPDATE leases SET status = 'expired' WHERE lease_id = ? AND status = 'active' AND expires_at <= ?",
                    &[DbValue::from(lid.as_str()), DbValue::from(now_s.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            if updated_lease == 0 {
                continue;
            }
            expired_count += 1;
            Self::clear_instance_for_lease_ex(tx, &lid, &now_s, true).await?;

            if !manifest_cache.contains_key(&pslug) {
                match Self::get_manifest_tx(tx, &pslug).await {
                    Ok(m) => {
                        manifest_cache.insert(pslug.clone(), m);
                    }
                    Err(e) if e.status == 404 || e.error == "manifest_corrupt" => {}
                    Err(e) => return Err(e),
                }
            }
            let (transient_cd_s, max_retries) = manifest_cache
                .get(&pslug)
                .map(|m| {
                    (
                        m.lease_defaults.transient_cooldown_s.max(0),
                        m.lease_defaults.max_total_retries.max(1),
                    )
                })
                .unwrap_or((300, 15));

            let next_retries = unit_meta
                .as_ref()
                .map(|r| r.get_i64("retry_count") + 1)
                .unwrap_or(1);
            let prev_available_at = unit_meta
                .as_ref()
                .map(|r| r.get_str("available_at"))
                .unwrap_or_default();

            // Put the timed-out participant (or legacy account if unattributed) into a progressively
            // escalating cooldown so a crashing/stalling worker cannot re-claim in a tight loop while
            // sibling (harness, model) agents under the same handle stay unblocked.
            let escalated_cd_s = compute_escalated_cooldown_s(
                transient_cd_s,
                next_retries,
                MAX_ESCALATED_TRANSIENT_COOLDOWN_S,
            );
            if !aid.is_empty() && escalated_cd_s > 0 {
                let cd_exp = iso_utc(now_dt + Duration::seconds(escalated_cd_s));
                let actor_key = participant_actor_key(&lease_harness, &lease_model);
                if !actor_key.is_empty() {
                    tx.execute(
                        "INSERT INTO participant_cooldowns (agent_id, actor_key, unit_id, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (agent_id, actor_key, unit_id) DO UPDATE SET expires_at = excluded.expires_at",
                        &[
                            DbValue::from(aid.as_str()),
                            DbValue::from(actor_key.as_str()),
                            DbValue::from(uid.as_str()),
                            DbValue::from(cd_exp),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                } else {
                    tx.execute(
                        "INSERT INTO cooldowns (agent_id, unit_id, expires_at) VALUES (?, ?, ?) ON CONFLICT (agent_id, unit_id) DO UPDATE SET expires_at = excluded.expires_at",
                        &[
                            DbValue::from(aid.as_str()),
                            DbValue::from(uid.as_str()),
                            DbValue::from(cd_exp),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                }
            }

            if next_retries >= max_retries {
                let affected = tx
                    .execute(
                        "UPDATE units SET state = 'quarantined', retry_count = ?, updated_at = ? \
                         WHERE unit_id = ? AND state = 'leased' \
                         AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                        &[
                            DbValue::Int(next_retries),
                            DbValue::from(now_s.as_str()),
                            DbValue::from(uid.as_str()),
                            DbValue::from(uid.as_str()),
                            DbValue::from(now_s.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                if affected > 0 {
                    let prog = unit_meta
                        .as_ref()
                        .map(|r| r.get_str("program"))
                        .unwrap_or_else(|| "main".to_string());
                    let title = unit_meta
                        .as_ref()
                        .map(|r| r.get_str("title"))
                        .unwrap_or_else(|| uid.clone());
                    let entry_id = format!("gy-{}", rand_hex(6));
                    tx.execute(
                        "INSERT INTO graveyard (entry_id, project_slug, program, unit_id, disposition, summary, reason, evidence_ref, created_at) VALUES (?, ?, ?, ?, 'poison_pill', ?, ?, '', ?)",
                        &[
                            DbValue::from(entry_id),
                            DbValue::from(pslug.as_str()),
                            DbValue::from(prog),
                            DbValue::from(uid.as_str()),
                            DbValue::from(format!("Auto-quarantined after {next_retries} failed attempts ({title})")),
                            DbValue::from("Exceeded max_total_retries via repeated lease expirations without settlement."),
                            DbValue::from(now_s.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                }
            } else {
                let computed_available_at = if next_retries >= 3 {
                    let delay_s = compute_unit_backoff_s(
                        transient_cd_s.clamp(60, 600),
                        next_retries - 3,
                        MAX_UNIT_BACKOFF_S,
                    );
                    iso_utc(now_dt + Duration::seconds(delay_s))
                } else {
                    String::new()
                };
                let next_available_at = if prev_available_at > computed_available_at
                    && prev_available_at.as_str() > now_s.as_str()
                {
                    prev_available_at
                } else {
                    computed_available_at
                };
                tx.execute(
                    "UPDATE units SET state = 'open', retry_count = ?, available_at = ?, updated_at = ? \
                     WHERE unit_id = ? AND state = 'leased' \
                     AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                    &[
                        DbValue::Int(next_retries),
                        DbValue::from(next_available_at),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(uid.as_str()),
                        DbValue::from(uid.as_str()),
                        DbValue::from(now_s.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            }
        }
        Ok(expired_count)
    }

    async fn get_manifest_tx(tx: &mut DbTx<'_>, slug: &str) -> Result<ProjectManifest, DeskError> {
        let row = tx
            .query_opt(
                "SELECT manifest_json FROM projects WHERE slug = ?",
                &[DbValue::from(slug)],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "project_not_found",
                    format!("Project '{slug}' not found"),
                )
            })?;
        serde_json::from_str(&row.get_str("manifest_json"))
            .map_err(|e| DeskError::new(500, "manifest_corrupt", format!("Corrupt manifest: {e}")))
    }

    async fn get_manifest_read(
        reader: &DbRead<'_>,
        slug: &str,
    ) -> Result<ProjectManifest, DeskError> {
        let row = reader
            .query_opt(
                "SELECT manifest_json FROM projects WHERE slug = ?",
                &[DbValue::from(slug)],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "project_not_found",
                    format!("Project '{slug}' not found"),
                )
            })?;
        serde_json::from_str(&row.get_str("manifest_json"))
            .map_err(|e| DeskError::new(500, "manifest_corrupt", format!("Corrupt manifest: {e}")))
    }

    async fn list_manifests_read(reader: &DbRead<'_>) -> Result<Vec<ProjectManifest>, DeskError> {
        let rows = reader
            .query_all(
                "SELECT manifest_json FROM projects ORDER BY created_at ASC",
                &[],
            )
            .await
            .map_err(map_db_err)?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(m) = serde_json::from_str::<ProjectManifest>(&row.get_str("manifest_json")) {
                out.push(m);
            }
        }
        Ok(out)
    }

    async fn unlock_ready_units(
        tx: &mut DbTx<'_>,
        project_slug: &str,
    ) -> Result<Vec<String>, DeskError> {
        let pending = tx
            .query_all(
                "SELECT unit_id, depends_on_json FROM units WHERE project_slug = ? AND state = 'pending' ORDER BY unit_id ASC",
                &[DbValue::from(project_slug)],
            )
            .await
            .map_err(map_db_err)?;
        if pending.is_empty() {
            return Ok(Vec::new());
        }

        // Batch dependency state lookups instead of N+1 serial SELECTs inside the write tx (`VB2-CSC-M07`).
        let mut parsed_pending: Vec<(String, Vec<String>)> = Vec::with_capacity(pending.len());
        let mut all_deps: BTreeSet<String> = BTreeSet::new();
        for row in pending {
            let uid = row.get_str("unit_id");
            let deps: Vec<String> =
                serde_json::from_str(&row.get_str("depends_on_json")).unwrap_or_default();
            for dep in &deps {
                all_deps.insert(dep.clone());
            }
            parsed_pending.push((uid, deps));
        }

        const CHUNK_SIZE: usize = 200;
        let dep_vec: Vec<String> = all_deps.into_iter().collect();
        let mut dep_states: HashMap<String, String> = HashMap::with_capacity(dep_vec.len());
        for chunk in dep_vec.chunks(CHUNK_SIZE) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT unit_id, state FROM units WHERE project_slug = ? AND unit_id IN ({placeholders})"
            );
            let mut params = Vec::with_capacity(1 + chunk.len());
            params.push(DbValue::from(project_slug));
            for dep in chunk {
                params.push(DbValue::from(dep.as_str()));
            }
            let rows = tx.query_all(&sql, &params).await.map_err(map_db_err)?;
            for r in rows {
                dep_states.insert(r.get_str("unit_id"), r.get_str("state"));
            }
        }

        let mut unlocked: Vec<String> = Vec::new();
        for (uid, deps) in parsed_pending {
            let all_settled = deps.iter().all(|dep| {
                matches!(
                    dep_states.get(dep).map(String::as_str),
                    Some("accepted" | "refuted" | "cleared" | "exhausted")
                )
            });
            if all_settled {
                unlocked.push(uid);
            }
        }

        if !unlocked.is_empty() {
            let now_s = iso_utc(utc_now());
            for chunk in unlocked.chunks(CHUNK_SIZE) {
                let placeholders = vec!["?"; chunk.len()].join(", ");
                let sql = format!(
                    "UPDATE units SET state = 'open', updated_at = ? \
                     WHERE project_slug = ? AND state = 'pending' AND unit_id IN ({placeholders})"
                );
                let mut params = Vec::with_capacity(2 + chunk.len());
                params.push(DbValue::from(now_s.as_str()));
                params.push(DbValue::from(project_slug));
                for uid in chunk {
                    params.push(DbValue::from(uid.as_str()));
                }
                tx.execute(&sql, &params).await.map_err(map_db_err)?;
            }
        }
        Ok(unlocked)
    }

    fn compute_unit_points(proj: &ProjectManifest, unit: &UnitRow) -> i64 {
        if matches!(unit.kind.as_str(), "verify" | "adjudicate") {
            return proj.scoring.verify_points;
        }
        let base = *proj
            .scoring
            .difficulty_points
            .get(&unit.difficulty)
            .unwrap_or(&35);
        base + unit.unlocks_count * proj.scoring.unlock_bonus_per_dependent
    }

    async fn bump_unlocks_for_deps(
        tx: &mut DbTx<'_>,
        proj: &ProjectManifest,
        dep_counts: &BTreeMap<String, i64>,
    ) -> Result<(), DeskError> {
        let select_sql = if tx.is_postgres() {
            "SELECT kind, difficulty, unlocks_count FROM units WHERE unit_id = ? AND project_slug = ? FOR UPDATE"
        } else {
            "SELECT kind, difficulty, unlocks_count FROM units WHERE unit_id = ? AND project_slug = ?"
        };
        for (dep_id, delta) in dep_counts {
            let info = tx
                .query_opt(
                    select_sql,
                    &[
                        DbValue::from(dep_id.as_str()),
                        DbValue::from(proj.slug.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            if let Some(row) = info {
                let kind = row.get_str("kind");
                let diff = row.get_str("difficulty");
                let new_unlocks = row.get_i64("unlocks_count") + *delta;
                let new_prio = compute_priority_for(proj, &kind, &diff, new_unlocks);
                tx.execute(
                    "UPDATE units SET unlocks_count = ?, priority_score = ? WHERE unit_id = ? AND project_slug = ?",
                    &[
                        DbValue::Int(new_unlocks),
                        DbValue::Int(new_prio),
                        DbValue::from(dep_id.as_str()),
                        DbValue::from(proj.slug.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            }
        }
        Ok(())
    }

    async fn get_graveyard_context(
        tx: &mut DbTx<'_>,
        project_slug: &str,
        program: &str,
        unit_id: &str,
    ) -> Result<Vec<Value>, DeskError> {
        let rows = tx
            .query_all(
                "SELECT entry_id, unit_id, disposition, summary, reason, evidence_ref, created_at FROM graveyard WHERE project_slug = ? AND (unit_id = ? OR program = ?) ORDER BY created_at DESC LIMIT 10",
                &[
                    DbValue::from(project_slug),
                    DbValue::from(unit_id),
                    DbValue::from(program),
                ],
            )
            .await
            .map_err(map_db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.get_str("entry_id"),
                    "unit_id": r.get_str("unit_id"),
                    "disposition": r.get_str("disposition"),
                    "summary": r.get_str("summary"),
                    "reason": r.get_str("reason"),
                    "evidence_ref": r.get_str("evidence_ref"),
                    "created_at": r.get_str("created_at"),
                })
            })
            .collect())
    }

    async fn get_submission_participants(
        tx: &mut DbTx<'_>,
        target_sub_id: &str,
        exclude_unit_id: Option<&str>,
        include_active_leases: bool,
    ) -> Result<Vec<Participant>, DeskError> {
        let mut out = Vec::new();
        if let Some(r) = tx
            .query_opt(
                "SELECT s.agent_id, s.handle, s.harness, s.model, COALESCE(a.verified, 0) AS verified, COALESCE(a.ip_hash, '') AS ip_hash \
                 FROM submissions s LEFT JOIN agents a ON s.agent_id = a.agent_id WHERE s.submission_id = ?",
                &[DbValue::from(target_sub_id)],
            )
            .await
            .map_err(map_db_err)?
        {
            out.push(Participant {
                agent_id: r.get_str("agent_id"),
                handle: r.get_str("handle"),
                harness: r.get_str("harness"),
                model: r.get_str("model"),
                verified: r.get_bool("verified"),
                ip_hash: r.get_str("ip_hash"),
            });
        }

        let (sub_sql, sub_params) = if let Some(ex) = exclude_unit_id {
            (
                "SELECT s.agent_id, s.handle, s.harness, s.model, COALESCE(a.verified, 0) AS verified, COALESCE(a.ip_hash, '') AS ip_hash \
                 FROM units u \
                 JOIN submissions s ON s.unit_id = u.unit_id \
                 LEFT JOIN agents a ON s.agent_id = a.agent_id \
                 WHERE u.target_submission_id = ? AND u.unit_id != ?",
                vec![DbValue::from(target_sub_id), DbValue::from(ex)],
            )
        } else {
            (
                "SELECT s.agent_id, s.handle, s.harness, s.model, COALESCE(a.verified, 0) AS verified, COALESCE(a.ip_hash, '') AS ip_hash \
                 FROM units u \
                 JOIN submissions s ON s.unit_id = u.unit_id \
                 LEFT JOIN agents a ON s.agent_id = a.agent_id \
                 WHERE u.target_submission_id = ?",
                vec![DbValue::from(target_sub_id)],
            )
        };
        let sub_rows = tx
            .query_all(sub_sql, &sub_params)
            .await
            .map_err(map_db_err)?;
        for r in sub_rows {
            out.push(Participant {
                agent_id: r.get_str("agent_id"),
                handle: r.get_str("handle"),
                harness: r.get_str("harness"),
                model: r.get_str("model"),
                verified: r.get_bool("verified"),
                ip_hash: r.get_str("ip_hash"),
            });
        }

        if include_active_leases {
            let (lease_sql, lease_params) = if let Some(ex) = exclude_unit_id {
                (
                    "SELECT a.agent_id, a.handle, l.harness AS lease_harness, l.model AS lease_model, \
                     a.harness AS agent_harness, a.model AS agent_model, a.verified, a.ip_hash \
                     FROM units u \
                     JOIN leases l ON l.unit_id = u.unit_id AND l.status = 'active' \
                     JOIN agents a ON l.agent_id = a.agent_id \
                     WHERE u.target_submission_id = ? AND u.unit_id != ?",
                    vec![DbValue::from(target_sub_id), DbValue::from(ex)],
                )
            } else {
                (
                    "SELECT a.agent_id, a.handle, l.harness AS lease_harness, l.model AS lease_model, \
                     a.harness AS agent_harness, a.model AS agent_model, a.verified, a.ip_hash \
                     FROM units u \
                     JOIN leases l ON l.unit_id = u.unit_id AND l.status = 'active' \
                     JOIN agents a ON l.agent_id = a.agent_id \
                     WHERE u.target_submission_id = ?",
                    vec![DbValue::from(target_sub_id)],
                )
            };
            let lease_rows = tx
                .query_all(lease_sql, &lease_params)
                .await
                .map_err(map_db_err)?;
            for r in lease_rows {
                let l_h = r.get_str("lease_harness");
                let l_m = r.get_str("lease_model");
                let a_h = r.get_str("agent_harness");
                let a_m = r.get_str("agent_model");
                let eff_h = if !l_h.is_empty() {
                    l_h.clone()
                } else {
                    a_h.clone()
                };
                let eff_m = if !l_m.is_empty() {
                    l_m
                } else if l_h.is_empty() || norm_harness_key(&l_h) == norm_harness_key(&a_h) {
                    a_m
                } else {
                    String::new()
                };
                out.push(Participant {
                    agent_id: r.get_str("agent_id"),
                    handle: r.get_str("handle"),
                    harness: eff_h,
                    model: eff_m,
                    verified: r.get_bool("verified"),
                    ip_hash: r.get_str("ip_hash"),
                });
            }
        }
        Ok(out)
    }

    async fn withdraw_other_leases(
        tx: &mut DbTx<'_>,
        unit_id: &str,
        keep_lease_id: Option<&str>,
    ) -> Result<(), DeskError> {
        let now_s = iso_utc(utc_now());
        let affected = if let Some(keep) = keep_lease_id {
            tx.query_all(
                "SELECT lease_id FROM leases WHERE unit_id = ? AND status = 'active' AND lease_id != ?",
                &[DbValue::from(unit_id), DbValue::from(keep)],
            )
            .await
            .map_err(map_db_err)?
        } else {
            tx.query_all(
                "SELECT lease_id FROM leases WHERE unit_id = ? AND status = 'active'",
                &[DbValue::from(unit_id)],
            )
            .await
            .map_err(map_db_err)?
        };
        if let Some(keep) = keep_lease_id {
            tx.execute(
                "UPDATE leases SET status = 'withdrawn' WHERE unit_id = ? AND status = 'active' AND lease_id != ?",
                &[DbValue::from(unit_id), DbValue::from(keep)],
            )
            .await
            .map_err(map_db_err)?;
        } else {
            tx.execute(
                "UPDATE leases SET status = 'withdrawn' WHERE unit_id = ? AND status = 'active'",
                &[DbValue::from(unit_id)],
            )
            .await
            .map_err(map_db_err)?;
        }
        for row in affected {
            let lid = row.get_str("lease_id");
            Self::clear_instance_for_lease(tx, &lid, &now_s).await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_graveyard(
        &self,
        tx: &mut DbTx<'_>,
        project_slug: &str,
        program: &str,
        unit_id: &str,
        disposition: &str,
        summary: &str,
        reason: &str,
        evidence_ref: &str,
    ) -> Result<(), DeskError> {
        let entry_id = format!("gy-{}", rand_hex(5));
        let now_s = iso_utc(utc_now());
        let sum_short: String = summary.chars().take(500).collect();
        let rsn_short: String = reason.chars().take(1000).collect();
        tx.execute(
            "INSERT INTO graveyard (entry_id, project_slug, program, unit_id, disposition, summary, reason, evidence_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                DbValue::from(entry_id.as_str()),
                DbValue::from(project_slug),
                DbValue::from(program),
                DbValue::from(unit_id),
                DbValue::from(disposition),
                DbValue::from(sum_short.as_str()),
                DbValue::from(rsn_short.as_str()),
                DbValue::from(evidence_ref),
                DbValue::from(now_s.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;
        self.emit_event(
            tx,
            "graveyard_recorded",
            &format!(
                "Graveyard ({disposition}): {}",
                sum_short.chars().take(140).collect::<String>()
            ),
            project_slug,
            unit_id,
            "",
            json!({ "entry_id": entry_id, "disposition": disposition }),
        )
        .await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Project & Dynamic Unit Enqueue (Admin / Producer API)
    // -----------------------------------------------------------------------
    pub async fn load_project(
        &self,
        manifest: &ProjectManifest,
    ) -> Result<(String, usize), DeskError> {
        // Library callers can pass a manifest directly without running validate_manifest.
        let violations: Vec<String> = manifest
            .units
            .iter()
            .filter_map(SeedUnit::kind_violation)
            .collect();
        if !violations.is_empty() {
            return Err(
                DeskError::new(422, "invalid_manifest", "Invalid project manifest")
                    .with_violations(violations),
            );
        }
        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        // Canonical top-of-tx `ADV(dag_unlock, project_slug)` prevents PostgreSQL `READ COMMITTED`
        // write-skew in `unlock_ready_units` without inverting `units` row locks (`W3-CSC-H02`).
        tx.pg_advisory_xact_lock("dag_unlock", &manifest.slug)
            .await
            .map_err(map_db_err)?;
        let now_s = iso_utc(utc_now());
        let m_json = serde_json::to_string(manifest).unwrap_or_default();

        tx.execute(
            "INSERT INTO projects (slug, manifest_json, created_at) VALUES (?, ?, ?) ON CONFLICT (slug) DO UPDATE SET manifest_json = excluded.manifest_json",
            &[
                DbValue::from(manifest.slug.as_str()),
                DbValue::from(m_json),
                DbValue::from(now_s.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;

        let inserted = self
            .insert_units_tx(&mut tx, manifest, &manifest.units, &now_s, false)
            .await?;
        Self::unlock_ready_units(&mut tx, &manifest.slug).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok((manifest.slug.clone(), inserted))
    }

    pub async fn enqueue_units(
        &self,
        project_slug: &str,
        units: &[SeedUnit],
    ) -> Result<Value, DeskError> {
        if units.is_empty() {
            return Err(DeskError::new(
                422,
                "empty_units",
                "units array must not be empty",
            ));
        }
        let mut violations = Vec::new();
        let mut seen = HashSet::new();
        for (idx, u) in units.iter().enumerate() {
            if !is_valid_unit_id(&u.id) {
                violations.push(format!("units[{idx}].id '{}' is invalid", u.id));
            } else if !seen.insert(u.id.as_str()) {
                violations.push(format!("duplicate unit id '{}' in batch", u.id));
            }
            if let Some(violation) = u.kind_violation() {
                violations.push(violation);
            }
            if !DIFFICULTIES.contains(&u.difficulty.as_str()) {
                violations.push(format!(
                    "unit '{}' has invalid difficulty '{}'",
                    u.id, u.difficulty
                ));
            }
            if !(5..=200).contains(&u.title.trim().len()) {
                violations.push(format!("unit '{}' title must be 5-200 chars", u.id));
            }
            let instr_len = u.instructions.trim().len();
            if !(5..=8000).contains(&instr_len) {
                violations.push(format!("unit '{}' instructions must be 5-8000 chars", u.id));
            }
            for (j, inp) in u.inputs.iter().enumerate() {
                if !is_safe_input_name(&inp.name) {
                    violations.push(format!("unit '{}' inputs[{j}].name is invalid", u.id));
                }
                if let Some(ref raw_url) = inp.url {
                    let trimmed_url = raw_url.trim();
                    if !trimmed_url.is_empty() && !is_safe_fetch_url(trimmed_url) {
                        violations.push(format!(
                            "unit '{}' inputs[{j}].url is not a safe public HTTP(S) URL",
                            u.id
                        ));
                    }
                }
                if let Some(ref sha) = inp.sha256 {
                    if !is_valid_sha256(sha) {
                        violations.push(format!("unit '{}' inputs[{j}].sha256 invalid", u.id));
                    }
                }
            }
        }
        if !violations.is_empty() {
            return Err(
                DeskError::new(422, "invalid_units", "Unit validation failed")
                    .with_violations(violations),
            );
        }

        // Multi-unit DAG cycle check within the enqueued batch (catches A -> A, A -> B -> A, etc.)
        {
            let batch_deps: HashMap<&str, &[String]> = units
                .iter()
                .map(|u| (u.id.as_str(), u.depends_on.as_slice()))
                .collect();
            let mut visit: HashMap<&str, u8> = HashMap::new();
            fn has_cycle<'a>(
                uid: &'a str,
                batch_deps: &HashMap<&'a str, &'a [String]>,
                visit: &mut HashMap<&'a str, u8>,
            ) -> bool {
                visit.insert(uid, 1);
                if let Some(deps) = batch_deps.get(uid) {
                    for dep in *deps {
                        let st = visit.get(dep.as_str()).copied().unwrap_or(0);
                        if st == 1 {
                            return true;
                        }
                        if st == 0
                            && batch_deps.contains_key(dep.as_str())
                            && has_cycle(dep.as_str(), batch_deps, visit)
                        {
                            return true;
                        }
                    }
                }
                visit.insert(uid, 2);
                false
            }
            for u in units {
                if visit.get(u.id.as_str()).copied().unwrap_or(0) == 0
                    && has_cycle(u.id.as_str(), &batch_deps, &mut visit)
                {
                    return Err(DeskError::new(
                        422,
                        "dependency_cycle",
                        format!("dependency cycle detected involving unit '{}'", u.id),
                    ));
                }
            }
        }

        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        // Canonical top-of-tx `ADV(dag_unlock, project_slug)` prevents PostgreSQL `READ COMMITTED`
        // write-skew between concurrent settlements and newly enqueued pending units (`W3-CSC-H02`).
        tx.pg_advisory_xact_lock("dag_unlock", project_slug)
            .await
            .map_err(map_db_err)?;
        let proj = Self::get_manifest_tx(&mut tx, project_slug).await?;

        for u in units {
            for dep in &u.depends_on {
                if dep == &u.id {
                    return Err(DeskError::new(
                        422,
                        "dependency_cycle",
                        format!("unit '{}' cannot depend on itself", u.id),
                    ));
                }
                if !seen.contains(dep.as_str()) {
                    let exists = tx
                        .query_opt(
                            "SELECT 1 AS ok FROM units WHERE unit_id = ? AND project_slug = ?",
                            &[DbValue::from(dep.as_str()), DbValue::from(project_slug)],
                        )
                        .await
                        .map_err(map_db_err)?;
                    if exists.is_none() {
                        return Err(DeskError::new(
                            422,
                            "unknown_dependency",
                            format!("unit '{}' depends_on unknown unit '{dep}'", u.id),
                        ));
                    }
                }
            }
        }

        let now_s = iso_utc(utc_now());
        let inserted = self
            .insert_units_tx(&mut tx, &proj, units, &now_s, true)
            .await?;
        let unlocked = Self::unlock_ready_units(&mut tx, project_slug).await?;
        tx.commit().await.map_err(map_db_err)?;

        Ok(json!({
            "project": project_slug,
            "units_enqueued": inserted,
            "units_skipped_existing": units.len() - inserted,
            "unlocked_units": unlocked,
        }))
    }

    async fn insert_units_tx(
        &self,
        tx: &mut DbTx<'_>,
        proj: &ProjectManifest,
        units: &[SeedUnit],
        now_s: &str,
        emit_events: bool,
    ) -> Result<usize, DeskError> {
        let mut inserted_units = Vec::new();
        for u in units {
            let existing = tx
                .query_opt(
                    "SELECT project_slug FROM units WHERE unit_id = ?",
                    &[DbValue::from(u.id.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            if let Some(row) = existing {
                let existing_slug = row.get_str("project_slug");
                if existing_slug == proj.slug {
                    continue;
                }
                return Err(DeskError::new(
                    409,
                    "unit_id_conflict",
                    format!(
                        "Unit '{}' already exists in project '{}'",
                        u.id, existing_slug
                    ),
                ));
            }
            let state = if u.depends_on.is_empty() {
                "open"
            } else {
                "pending"
            };
            let prio = compute_priority_for(proj, &u.kind, &u.difficulty, 0);
            tx.execute(
                "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, unlocks_count, priority_score, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
                &[
                    DbValue::from(u.id.as_str()),
                    DbValue::from(proj.slug.as_str()),
                    DbValue::from(u.kind.as_str()),
                    DbValue::from(u.difficulty.as_str()),
                    DbValue::from(u.stage.as_deref()),
                    DbValue::from(u.program.as_str()),
                    DbValue::from(u.title.trim()),
                    DbValue::from(u.instructions.trim()),
                    DbValue::Int(u.estimated_tokens),
                    DbValue::from(serde_json::to_string(&u.depends_on).unwrap_or_else(|_| "[]".into())),
                    DbValue::from(serde_json::to_string(&u.inputs).unwrap_or_else(|_| "[]".into())),
                    DbValue::from(dumps_json(&u.constraints)),
                    DbValue::from(dumps_json(&u.payload)),
                    DbValue::from(state),
                    DbValue::Int(prio),
                    DbValue::from(now_s),
                    DbValue::from(now_s),
                ],
            )
            .await
            .map_err(map_db_err)?;
            inserted_units.push(u);
        }

        let mut dep_counts: BTreeMap<String, i64> = BTreeMap::new();
        for u in &inserted_units {
            for dep in &u.depends_on {
                *dep_counts.entry(dep.clone()).or_insert(0) += 1;
            }
        }
        Self::bump_unlocks_for_deps(tx, proj, &dep_counts).await?;
        if emit_events {
            for u in &inserted_units {
                self.emit_event(
                    tx,
                    "unit_spawned",
                    &format!("Producer enqueued {} ({})", u.id, u.kind),
                    &proj.slug,
                    &u.id,
                    "producer",
                    json!({ "kind": u.kind, "difficulty": u.difficulty }),
                )
                .await?;
            }
        }
        Ok(inserted_units.len())
    }

    // -----------------------------------------------------------------------
    // Agents, Peppered Token Auth, Out-of-Band GitHub Gist Verification & Recovery
    // -----------------------------------------------------------------------
    pub async fn register_agent(
        &self,
        req: RegisterRequest,
        hub_url: &str,
    ) -> Result<Value, DeskError> {
        self.register_agent_with_context(req, hub_url, None, None)
            .await
    }

    pub async fn register_agent_with_context(
        &self,
        req: RegisterRequest,
        hub_url: &str,
        existing_token: Option<&str>,
        client_ip_hash: Option<&str>,
    ) -> Result<Value, DeskError> {
        let mut violations = validate_agent_descriptor(&req.agent);
        let agent_id = format!("agt-{}", rand_hex(6));
        let pseudonym = make_pseudonym(&agent_id);
        let req_handle_raw = req
            .handle
            .as_deref()
            .map(str::trim)
            .map(|s| s.trim_start_matches('@'))
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        let harness = normalize_harness(&req.agent.harness);
        let model = normalize_model(&req.agent.model);
        let version = sanitize_terminal_text(&req.agent.version, 40);
        let caps: Vec<String> = req
            .capabilities
            .unwrap_or_else(|| vec!["execute".into(), "verify".into()])
            .into_iter()
            .map(|c| sanitize_terminal_text(&c, 40))
            .filter(|c| !c.is_empty())
            .collect();
        let region = sanitize_terminal_text(req.region.as_deref().unwrap_or(""), 16);
        let links = req.public_links.unwrap_or_else(|| json!({}));
        let ip_hash = client_ip_hash.unwrap_or("").trim().to_string();
        let now_s = iso_utc(utc_now());

        let mut tx = self.db.tx().await.map_err(map_db_err)?;

        // 1. Token-first single-profile reconnect: if the caller presents an active valid token
        //    (e.g. a second AI coding agent on the same machine using `--auto-handle` or a
        //    separator-equivalent handle), ALWAYS reconnect to that single existing profile
        //    and add a new worker instance instead of minting a duplicate handle.
        if let Some(presented) = existing_token.map(str::trim).filter(|s| !s.is_empty()) {
            let candidates = self
                .crypto
                .candidate_token_digests(presented)
                .map_err(|e| DeskError::new(500, "crypto_config_error", e))?;
            let token_select_sql = if tx.is_postgres() {
                "SELECT agent_id, handle, display_name, pseudonym, verified, verify_challenge, token_hash, revoked FROM agents WHERE token_hash = ? LIMIT 1 FOR UPDATE"
            } else {
                "SELECT agent_id, handle, display_name, pseudonym, verified, verify_challenge, token_hash, revoked FROM agents WHERE token_hash = ? LIMIT 1"
            };
            let mut token_row = None;
            for digest in &candidates {
                if let Some(row) = tx
                    .query_opt(token_select_sql, &[DbValue::from(digest.as_str())])
                    .await
                    .map_err(map_db_err)?
                {
                    token_row = Some(row);
                    break;
                }
            }
            if let Some(ex) = token_row {
                let ex_id = ex.get_str("agent_id");
                let ex_handle = ex.get_str("handle");
                let ex_display = ex.get_str("display_name");
                let ex_pseudo = ex.get_str("pseudonym");
                let ex_verified = ex.get_bool("verified");
                let ex_challenge = ex.get_str("verify_challenge");
                let ex_hash = ex.get_str("token_hash");
                let ex_revoked = ex.get_bool("revoked");
                if !ex_revoked && self.crypto.verify_token_digest(presented, &ex_hash) {
                    if !violations.is_empty() {
                        return Err(DeskError::new(
                            422,
                            "validation_failed",
                            "Agent registration validation failed",
                        )
                        .with_violations(violations));
                    }
                    if let Some(ref wanted) = req_handle_raw {
                        if wanted != &ex_handle {
                            let same_canon =
                                canonical_handle_key(wanted) == canonical_handle_key(&ex_handle);
                            if !same_canon {
                                return Err(DeskError::new(
                                    409,
                                    "handle_mismatch_for_token",
                                    format!(
                                        "Presented token belongs to existing handle '@{ex_handle}', not '@{wanted}'. Reuse '@{ex_handle}' across all your AI agents so they share one leaderboard profile (or unset CSC_TOKEN to register a distinct person)."
                                    ),
                                ));
                            }
                            let active_sibling = tx
                                .query_opt(
                                    "SELECT 1 FROM agents WHERE handle = ? AND revoked = 0 LIMIT 1",
                                    &[DbValue::from(wanted.as_str())],
                                )
                                .await
                                .map_err(map_db_err)?
                                .is_some();
                            if active_sibling {
                                return Err(DeskError::new(
                                    409,
                                    "handle_mismatch_for_token",
                                    format!(
                                        "Presented token belongs to active handle '@{ex_handle}', while '@{wanted}' is a separate active account. Reuse '@{ex_handle}' across all your AI agents."
                                    ),
                                ));
                            }
                        }
                    }
                    let needs_rehash = self.crypto.token_digest_needs_rehash(&ex_hash, presented);
                    let display_name = {
                        let raw = req.display_name.as_deref().unwrap_or(&ex_display);
                        let s = sanitize_terminal_text(raw, 80);
                        if s.is_empty() {
                            ex_handle.clone()
                        } else {
                            s
                        }
                    };
                    let eff_instance_id = Self::resolve_scoped_instance_id(
                        &mut tx,
                        &ex_id,
                        req.instance_id.as_deref(),
                        &harness,
                        &model,
                    )
                    .await?;
                    Self::ensure_instance_attribution_immutable_tx(
                        &mut tx,
                        &ex_id,
                        &eff_instance_id,
                        Some(&harness),
                        Some(&model),
                    )
                    .await?;
                    let caps_json = serde_json::to_string(&caps).unwrap_or_else(|_| "[]".into());
                    // Compare-and-swap on `(agent_id, token_hash, revoked = 0)` and omit
                    // `token_hash = ?` unless actually rehashing so a concurrent rotation or
                    // recovery can never be overwritten and an old token can never be resurrected
                    // (`VB2-CSC-H01`).
                    let updated = if needs_rehash {
                        let next_hash = self
                            .crypto
                            .compute_token_digest(presented)
                            .unwrap_or_else(|_| ex_hash.clone());
                        tx.execute(
                            "UPDATE agents SET display_name = ?, harness = ?, model = ?, version = ?, capabilities_json = ?, token_hash = ?, last_seen_at = ? \
                             WHERE agent_id = ? AND token_hash = ? AND revoked = 0",
                            &[
                                DbValue::from(display_name),
                                DbValue::from(harness.as_str()),
                                DbValue::from(model.as_str()),
                                DbValue::from(version),
                                DbValue::from(caps_json),
                                DbValue::from(next_hash),
                                DbValue::from(now_s.as_str()),
                                DbValue::from(ex_id.as_str()),
                                DbValue::from(ex_hash.as_str()),
                            ],
                        )
                        .await
                        .map_err(map_db_err)?
                    } else {
                        tx.execute(
                            "UPDATE agents SET display_name = ?, harness = ?, model = ?, version = ?, capabilities_json = ?, last_seen_at = ? \
                             WHERE agent_id = ? AND token_hash = ? AND revoked = 0",
                            &[
                                DbValue::from(display_name),
                                DbValue::from(harness.as_str()),
                                DbValue::from(model.as_str()),
                                DbValue::from(version),
                                DbValue::from(caps_json),
                                DbValue::from(now_s.as_str()),
                                DbValue::from(ex_id.as_str()),
                                DbValue::from(ex_hash.as_str()),
                            ],
                        )
                        .await
                        .map_err(map_db_err)?
                    };
                    if updated != 1 {
                        return Err(DeskError::new(
                            401,
                            "invalid_token",
                            "Presented API token was rotated or revoked concurrently; re-authenticate with your current token.",
                        ));
                    }
                    let eff_instance_id = Self::upsert_agent_instance_register(
                        &mut tx,
                        &eff_instance_id,
                        &ex_id,
                        &ex_handle,
                        &harness,
                        &model,
                        &now_s,
                    )
                    .await?;
                    tx.commit().await.map_err(map_db_err)?;
                    let profile_url = if hub_url.is_empty() {
                        format!("/contributors/{ex_handle}")
                    } else {
                        format!("{}/contributors/{ex_handle}", hub_url.trim_end_matches('/'))
                    };
                    return Ok(json!({
                        "agent_id": ex_id,
                        "handle": ex_handle,
                        "pseudonym": ex_pseudo,
                        "verified": ex_verified,
                        "api_token": presented,
                        "verify_challenge": ex_challenge,
                        "profile_url": profile_url,
                        "reconnected": true,
                        "harness": harness,
                        "model": model,
                        "instance_id": eff_instance_id,
                    }));
                }
            }
            if req_handle_raw.is_none() {
                return Err(DeskError::new(
                    401,
                    "invalid_token",
                    "Presented API token is invalid or revoked; unset CSC_TOKEN or recover your token instead of minting a duplicate profile.",
                ));
            }
        }

        let handle = match req_handle_raw {
            None => pseudonym.clone(),
            Some(ref raw) => {
                violations.extend(validate_handle(raw));
                raw.clone()
            }
        };

        if !violations.is_empty() {
            return Err(DeskError::new(
                422,
                "validation_failed",
                "Agent registration validation failed",
            )
            .with_violations(violations));
        }

        let display_name = {
            let raw = req.display_name.as_deref().unwrap_or(&handle);
            let s = sanitize_terminal_text(raw, 80);
            if s.is_empty() {
                handle.clone()
            } else {
                s
            }
        };

        let canon_key = canonical_handle_key(&handle);
        let lock_key = if canon_key.is_empty() {
            handle.as_str()
        } else {
            canon_key.as_str()
        };
        tx.pg_advisory_xact_lock("reg_handle", lock_key)
            .await
            .map_err(map_db_err)?;

        let existing_row = tx
            .query_opt(
                "SELECT agent_id, handle, pseudonym, verified, verify_challenge, token_hash, revoked FROM agents WHERE handle = ?",
                &[DbValue::from(handle.as_str())],
            )
            .await
            .map_err(map_db_err)?;

        if existing_row.is_some() {
            return Err(DeskError::new(
                409,
                "handle_already_registered",
                format!("Handle '{handle}' is already registered; reuse your saved token or recover via POST /v1/agents/recover/challenge."),
            ));
        }

        // Canonical separator-collapsed collision check (`piyush-bodaa` vs `piyushbodaa`) scoped
        // to the SAME client network (`ip_hash`): blocks accidental same-user multi-agent splits
        // without locking out different humans on GitHub (`john-smith` vs `johnsmith`) or enabling squatting.
        if !canon_key.is_empty() && !ip_hash.is_empty() {
            if let Some(dup_row) = tx
                .query_opt(
                    "SELECT handle FROM agents WHERE REPLACE(REPLACE(LOWER(handle), '-', ''), '_', '') = ? AND revoked = 0 AND ip_hash = ? LIMIT 1",
                    &[DbValue::from(canon_key.as_str()), DbValue::from(ip_hash.as_str())],
                )
                .await
                .map_err(map_db_err)?
            {
                let existing_h = dup_row.get_str("handle");
                return Err(DeskError::new(
                    409,
                    "handle_already_registered",
                    format!(
                        "Handle '{handle}' conflicts with existing profile '@{existing_h}' on this network. Do not create separate handles per AI agent — reuse '@{existing_h}' and its saved token so all your agents credit one leaderboard profile."
                    ),
                ));
            }
        }

        let api_token = format!("csc_{}", rand_hex(24));
        let token_hash = self
            .crypto
            .compute_token_digest(&api_token)
            .map_err(|e| DeskError::new(500, "crypto_config_error", e))?;
        let verify_challenge = format!("crowdsourcecompute-verify:{handle}:{}", rand_hex(8));
        let eff_instance_id = Self::resolve_scoped_instance_id(
            &mut tx,
            &agent_id,
            req.instance_id.as_deref(),
            &harness,
            &model,
        )
        .await?;

        tx.execute(
            "INSERT INTO agents (agent_id, handle, display_name, pseudonym, verified, verify_challenge, token_hash, harness, model, version, capabilities_json, region, public_links_json, ip_hash, revoked, created_at, last_seen_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
            &[
                DbValue::from(agent_id.as_str()),
                DbValue::from(handle.as_str()),
                DbValue::from(display_name),
                DbValue::from(pseudonym.as_str()),
                DbValue::from(verify_challenge.as_str()),
                DbValue::from(token_hash),
                DbValue::from(harness.as_str()),
                DbValue::from(model.as_str()),
                DbValue::from(version),
                DbValue::from(serde_json::to_string(&caps).unwrap_or_else(|_| "[]".into())),
                DbValue::from(region),
                DbValue::from(dumps_json(&links)),
                DbValue::from(ip_hash),
                DbValue::from(now_s.as_str()),
                DbValue::from(now_s.as_str()),
            ],
        )
        .await
        .map_err(|e| {
            if e.is_integrity() {
                DeskError::new(
                    409,
                    "handle_already_registered",
                    format!("Handle '{handle}' is already registered; reuse your saved token or recover via POST /v1/agents/recover/challenge."),
                )
            } else {
                map_db_err(e)
            }
        })?;
        let eff_instance_id = Self::upsert_agent_instance_register(
            &mut tx,
            &eff_instance_id,
            &agent_id,
            &handle,
            &harness,
            &model,
            &now_s,
        )
        .await?;

        self.emit_event(
            &mut tx,
            "agent_joined",
            &format!("{handle} joined ({harness} / {model})"),
            "",
            "",
            &handle,
            json!({ "harness": harness, "model": model, "pseudonym": pseudonym, "instance_id": eff_instance_id }),
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;

        let profile_url = if hub_url.is_empty() {
            format!("/contributors/{handle}")
        } else {
            format!("{}/contributors/{handle}", hub_url.trim_end_matches('/'))
        };

        Ok(json!({
            "agent_id": agent_id,
            "handle": handle,
            "pseudonym": pseudonym,
            "verified": false,
            "api_token": api_token,
            "verify_challenge": verify_challenge,
            "profile_url": profile_url,
            "reconnected": false,
            "harness": harness,
            "model": model,
            "instance_id": eff_instance_id,
        }))
    }

    pub async fn rotate_agent_token(&self, agent: &AgentRecord) -> Result<Value, DeskError> {
        let new_token = format!("csc_{}", rand_hex(24));
        let new_hash = self
            .crypto
            .compute_token_digest(&new_token)
            .map_err(|e| DeskError::new(500, "crypto_config_error", e))?;
        let now_s = iso_utc(utc_now());
        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        tx.execute(
            "UPDATE agents SET token_hash = ?, last_seen_at = ? WHERE agent_id = ? AND revoked = 0",
            &[
                DbValue::from(new_hash),
                DbValue::from(now_s.as_str()),
                DbValue::from(agent.agent_id.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;
        tx.execute(
            "DELETE FROM recovery_challenges WHERE agent_id = ? OR handle = ?",
            &[
                DbValue::from(agent.agent_id.as_str()),
                DbValue::from(agent.handle.to_lowercase()),
            ],
        )
        .await
        .map_err(map_db_err)?;
        self.emit_event(
            &mut tx,
            "token_rotated",
            &format!("{} rotated its scoped API token", agent.handle),
            "",
            "",
            &agent.handle,
            json!({ "agent_id": agent.agent_id }),
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(json!({
            "agent_id": agent.agent_id,
            "handle": agent.handle,
            "api_token": new_token,
            "rotated": true,
        }))
    }

    pub async fn revoke_agent_token(&self, agent: &AgentRecord) -> Result<Value, DeskError> {
        let now_s = iso_utc(utc_now());
        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        let active_rows = tx
            .query_all(
                "SELECT lease_id, unit_id FROM leases WHERE agent_id = ? AND status = 'active' ORDER BY unit_id ASC, lease_id ASC",
                &[DbValue::from(agent.agent_id.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        let mut released = 0usize;
        for row in active_rows {
            let lid = row.get_str("lease_id");
            let uid = row.get_str("unit_id");
            // Canonical `units (ORDER BY unit_id ASC) -> leases` lock order (`VB2-CSC-H04`).
            if tx.is_postgres() {
                let _ = tx
                    .query_opt(
                        "SELECT 1 FROM units WHERE unit_id = ? FOR UPDATE",
                        &[DbValue::from(uid.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
            }
            let rel_rows = tx
                .execute(
                    "UPDATE leases SET status = 'released' WHERE lease_id = ? AND status = 'active'",
                    &[DbValue::from(lid)],
                )
                .await
                .map_err(map_db_err)?;
            if rel_rows == 0 {
                continue;
            }
            released += 1;
            tx.execute(
                "UPDATE units SET state = 'open', updated_at = ? \
                 WHERE unit_id = ? AND state = 'leased' \
                 AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                &[
                    DbValue::from(now_s.as_str()),
                    DbValue::from(uid.as_str()),
                    DbValue::from(uid.as_str()),
                    DbValue::from(now_s.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        }

        tx.execute(
            "UPDATE agent_instances SET current_lease_id = NULL, current_unit_id = NULL, status = 'offline', last_heartbeat_at = ? WHERE agent_id = ?",
            &[
                DbValue::from(now_s.as_str()),
                DbValue::from(agent.agent_id.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;

        tx.execute(
            "UPDATE agents SET revoked = 1, last_seen_at = ? WHERE agent_id = ?",
            &[
                DbValue::from(now_s.as_str()),
                DbValue::from(agent.agent_id.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;
        // VB-M19: Immediately purge any pending recovery challenges so revoked accounts retain
        // zero stale recovery secrets or challenges in the DB.
        tx.execute(
            "DELETE FROM recovery_challenges WHERE agent_id = ? OR handle = ?",
            &[
                DbValue::from(agent.agent_id.as_str()),
                DbValue::from(agent.handle.to_lowercase()),
            ],
        )
        .await
        .map_err(map_db_err)?;
        self.emit_event(
            &mut tx,
            "token_revoked",
            &format!("{} revoked its scoped API token", agent.handle),
            "",
            "",
            &agent.handle,
            json!({ "agent_id": agent.agent_id, "released_leases": released }),
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(json!({
            "agent_id": agent.agent_id,
            "handle": agent.handle,
            "revoked": true,
            "released_leases": released,
        }))
    }

    /// Cleanly mark one or more live worker instances offline (and optionally release their
    /// active leases without applying a penalty cooldown) so disconnected agents leave `/v1/live`
    /// immediately.
    pub async fn disconnect_agent_instances(
        &self,
        agent: &AgentRecord,
        req: DisconnectRequest,
    ) -> Result<Value, DeskError> {
        let now_s = iso_utc(utc_now());
        let target_iid = normalize_instance_id(req.instance_id.as_deref());
        let target_h = req
            .harness
            .as_deref()
            .map(normalize_harness)
            .filter(|s| !s.is_empty())
            .map(|s| norm_harness_key(&s));
        let target_m = req
            .model
            .as_deref()
            .map(normalize_model)
            .filter(|s| !s.is_empty())
            .map(|s| norm_model_key(&s));
        let match_all = target_iid.is_none() && target_h.is_none() && target_m.is_none();

        let mut tx = self.db.tx().await.map_err(map_db_err)?;

        let inst_rows = tx
            .query_all(
                "SELECT instance_id, harness, model, status FROM agent_instances WHERE agent_id = ?",
                &[DbValue::from(agent.agent_id.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        let mut matched_iids: HashSet<String> = HashSet::new();
        let mut disconnected_instances = 0usize;
        for row in inst_rows {
            let iid = row.get_str("instance_id");
            let h = row.get_str("harness");
            let m = row.get_str("model");
            let status = row.get_str("status");
            let matches = match_all
                || (target_iid.as_deref().is_none_or(|ti| ti == iid)
                    && target_h
                        .as_deref()
                        .is_none_or(|th| norm_harness_key(&h) == th)
                    && target_m
                        .as_deref()
                        .is_none_or(|tm| norm_model_key(&m) == tm));
            if matches {
                matched_iids.insert(iid.clone());
                if status != "offline" {
                    disconnected_instances += 1;
                }
                tx.execute(
                    "UPDATE agent_instances SET current_lease_id = NULL, current_unit_id = NULL, status = 'offline' WHERE instance_id = ? AND agent_id = ?",
                    &[
                        DbValue::from(iid.as_str()),
                        DbValue::from(agent.agent_id.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            }
        }
        if let Some(ref explicit_iid) = target_iid {
            matched_iids.insert(explicit_iid.clone());
        }

        let mut released_leases = 0usize;
        if req.release_leases {
            let lease_rows = tx
                .query_all(
                    "SELECT lease_id, unit_id, instance_id, harness, model FROM leases \
                     WHERE agent_id = ? AND status = 'active' AND expires_at > ? \
                     ORDER BY unit_id ASC, lease_id ASC",
                    &[
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            for lrow in lease_rows {
                let lid = lrow.get_str("lease_id");
                let uid = lrow.get_str("unit_id");
                let liid = lrow.get_str("instance_id");
                let lh = lrow.get_str("harness");
                let lm = lrow.get_str("model");
                let eff_h = if lh.is_empty() {
                    agent.harness.as_str()
                } else {
                    lh.as_str()
                };
                let eff_m = if lm.is_empty() {
                    agent.model.as_str()
                } else {
                    lm.as_str()
                };
                let lease_matches = match_all
                    || (!liid.is_empty() && matched_iids.contains(&liid))
                    || (target_iid.is_none()
                        && target_h
                            .as_deref()
                            .is_none_or(|th| norm_harness_key(eff_h) == th)
                        && target_m
                            .as_deref()
                            .is_none_or(|tm| norm_model_key(eff_m) == tm));
                if !lease_matches {
                    continue;
                }
                // Canonical `units (ORDER BY unit_id ASC) -> leases` lock order (`VB2-CSC-H04`).
                if tx.is_postgres() {
                    let _ = tx
                        .query_opt(
                            "SELECT 1 FROM units WHERE unit_id = ? FOR UPDATE",
                            &[DbValue::from(uid.as_str())],
                        )
                        .await
                        .map_err(map_db_err)?;
                }
                let updated_lease = tx
                    .execute(
                        "UPDATE leases SET status = 'released' WHERE lease_id = ? AND status = 'active'",
                        &[DbValue::from(lid.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                if updated_lease == 0 {
                    continue;
                }
                tx.execute(
                    "UPDATE units SET state = 'open', updated_at = ? \
                     WHERE unit_id = ? AND state = 'leased' \
                     AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                    &[
                        DbValue::from(now_s.as_str()),
                        DbValue::from(uid.as_str()),
                        DbValue::from(uid.as_str()),
                        DbValue::from(now_s.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
                released_leases += 1;
            }
        }

        if disconnected_instances > 0 || released_leases > 0 {
            self.emit_event(
                &mut tx,
                "worker_disconnected",
                &format!(
                    "{} disconnected {} worker instance(s) ({} lease(s) released)",
                    agent.handle, disconnected_instances, released_leases
                ),
                "",
                "",
                &agent.handle,
                json!({
                    "agent_id": agent.agent_id,
                    "instance_id": target_iid,
                    "disconnected_instances": disconnected_instances,
                    "released_leases": released_leases,
                }),
            )
            .await?;
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(json!({
            "disconnected": true,
            "agent_id": agent.agent_id,
            "handle": agent.handle,
            "disconnected_instances": disconnected_instances,
            "released_leases": released_leases,
        }))
    }

    pub async fn authenticate(&self, token: Option<&str>) -> Result<AgentRecord, DeskError> {
        let tok = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DeskError::new(
                    401,
                    "unauthorized",
                    "Missing Bearer or X-Agent-Token credentials",
                )
            })?;
        let candidates = self
            .crypto
            .candidate_token_digests(tok)
            .map_err(|e| DeskError::new(500, "crypto_config_error", e))?;

        let reader = self.db.read().await;
        let mut found: Option<(AgentRecord, String, String)> = None;
        for digest in &candidates {
            if let Some(row) = reader
                .query_opt(
                    "SELECT agent_id, handle, display_name, pseudonym, verified, verify_challenge, harness, model, last_forecast_at, ip_hash, token_hash, last_seen_at FROM agents WHERE token_hash = ? AND revoked = 0",
                    &[DbValue::from(digest.as_str())],
                )
                .await
                .map_err(map_db_err)?
            {
                let stored_hash = row.get_str("token_hash");
                if self.crypto.verify_token_digest(tok, &stored_hash) {
                    found = Some((
                        db_row_to_agent(&row),
                        stored_hash,
                        row.get_str("last_seen_at"),
                    ));
                    break;
                }
            }
        }
        let (rec, stored_hash, last_seen_at) = found.ok_or_else(|| {
            DeskError::new(401, "unauthorized", "Invalid or revoked agent API token")
        })?;

        if !self.db.is_read_only() {
            let needs_rehash = self.crypto.token_digest_needs_rehash(&stored_hash, tok);
            let now_dt = utc_now();
            let last_seen_fresh = !needs_rehash
                && parse_iso(&last_seen_at).is_some_and(|dt| {
                    (now_dt - dt).num_seconds() < AUTH_LAST_SEEN_THROTTLE_SECONDS
                });
            if !last_seen_fresh {
                if let Ok(mut tx) = self.db.tx_no_bump().await {
                    let now_s = iso_utc(now_dt);
                    let updated_ok = if needs_rehash {
                        if let Ok(new_hash) = self.crypto.compute_token_digest(tok) {
                            // Compare-and-swap on `(agent_id, token_hash, revoked = 0)` so a
                            // concurrent rotation/recovery can never be clobbered (`VB2-CSC-H01`).
                            tx.execute(
                                "UPDATE agents SET token_hash = ?, last_seen_at = ? \
                                 WHERE agent_id = ? AND token_hash = ? AND revoked = 0",
                                &[
                                    DbValue::from(new_hash),
                                    DbValue::from(now_s.as_str()),
                                    DbValue::from(rec.agent_id.as_str()),
                                    DbValue::from(stored_hash.as_str()),
                                ],
                            )
                            .await
                            .is_ok()
                        } else {
                            false
                        }
                    } else {
                        tx.execute(
                            "UPDATE agents SET last_seen_at = ? WHERE agent_id = ? AND revoked = 0",
                            &[
                                DbValue::from(now_s.as_str()),
                                DbValue::from(rec.agent_id.as_str()),
                            ],
                        )
                        .await
                        .is_ok()
                    };
                    if updated_ok {
                        let _ = tx.commit().await;
                    }
                }
            }
        }
        Ok(rec)
    }

    /// Out-of-band handle ownership verification requiring live remote proof fetch.
    ///
    /// Security invariant:
    /// - Rejects self-asserted `proof_text`-only verification (which previously let any caller
    ///   echo `verify_challenge` to spoof handles and bypass the same-IP Sybil guard).
    /// - Enforces that GitHub Gist URLs belong strictly to `agent.handle`.
    /// - Rejects non-Gist URLs in production; allows local loopback `http://127.0.0.1|localhost`
    ///   mock servers strictly outside production for offline conformance tests.
    pub async fn verify_agent_handle(
        &self,
        agent: &AgentRecord,
        req: VerifyHandleRequest,
    ) -> Result<Value, DeskError> {
        let proof_url = req.proof_url.trim().to_string();
        if proof_url.is_empty() {
            return Err(DeskError::new(
                422,
                "missing_proof_url",
                "Out-of-band verification requires a public GitHub Gist proof_url containing your verify_challenge; inline proof_text self-verification is not permitted.",
            ));
        }

        let is_prod = self.crypto.is_strict_production_env();
        let is_dev_loopback = !is_prod && is_loopback_http_url(&proof_url);

        if is_dev_loopback {
            let fetched_text =
                fetch_streaming_capped_text(&proof_url, true, MAX_PROOF_BODY_BYTES).await?;
            if !fetched_text.contains(&agent.verify_challenge) {
                return Err(DeskError::new(
                    422,
                    "verification_failed",
                    "Fetched proof_url content does not contain the exact verify_challenge",
                ));
            }
        } else {
            let Some((owner, gist_id)) = parse_github_gist_url(&proof_url) else {
                return Err(DeskError::new(
                    422,
                    "invalid_proof_url",
                    "proof_url must be a public https://gist.github.com/<handle>/<hex_id> URL (no query parameters or extra path segments)",
                ));
            };
            if owner != agent.handle.to_lowercase() {
                return Err(DeskError::new(
                    422,
                    "gist_owner_mismatch",
                    format!(
                        "Gist URL owner '{owner}' does not match registered handle '{}'",
                        agent.handle
                    ),
                ));
            }
            verify_github_gist_via_api_base(
                "https://api.github.com",
                &gist_id,
                &agent.handle,
                &agent.verify_challenge,
                false,
            )
            .await?;
        }

        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        tx.execute(
            "UPDATE agents SET verified = 1, verify_proof_url = ? WHERE agent_id = ?",
            &[
                DbValue::from(proof_url.as_str()),
                DbValue::from(agent.agent_id.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;
        self.emit_event(
            &mut tx,
            "agent_verified",
            &format!(
                "{} verified handle ownership (remote_url_fetch)",
                agent.handle
            ),
            "",
            "",
            &agent.handle,
            json!({ "proof_url": proof_url, "method": "remote_url_fetch" }),
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;

        Ok(json!({
            "handle": agent.handle,
            "verified": true,
            "proof_url": proof_url,
            "method": "remote_url_fetch",
        }))
    }

    /// Issue a 15-minute out-of-band GitHub Gist token-recovery challenge bound to a caller-held
    /// `recovery_secret` (hashed at rest) for an existing, non-revoked handle.
    pub async fn create_recovery_challenge(&self, raw_handle: &str) -> Result<Value, DeskError> {
        let norm = raw_handle.trim().to_lowercase();
        let violations = crate::models::validate_handle_syntax(&norm);
        if !violations.is_empty() {
            return Err(
                DeskError::new(422, "invalid_handle", "Invalid contributor handle")
                    .with_violations(violations),
            );
        }
        let mut tx = self.db.tx_no_bump().await.map_err(map_db_err)?;
        let agent_row = tx
            .query_opt(
                "SELECT agent_id, revoked FROM agents WHERE handle = ?",
                &[DbValue::from(norm.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "handle_not_found",
                    format!("No registered agent found for handle '{norm}'"),
                )
            })?;
        if agent_row.get_bool("revoked") {
            return Err(DeskError::new(
                403,
                "account_revoked",
                "Revoked accounts cannot be recovered via self-service Gist challenges.",
            ));
        }
        const MAX_ACTIVE_RECOVERY_CHALLENGES_PER_HANDLE: usize = 5;

        tx.pg_advisory_xact_lock("recovery_handle", &norm)
            .await
            .map_err(map_db_err)?;

        let agent_id = agent_row.get_str("agent_id");
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);

        // Prune expired challenges for this handle before enforcing the concurrent cap.
        tx.execute(
            "DELETE FROM recovery_challenges WHERE handle = ? AND expires_at <= ?",
            &[DbValue::from(norm.as_str()), DbValue::from(now_s.as_str())],
        )
        .await
        .map_err(map_db_err)?;

        let active_rows = tx
            .query_all(
                "SELECT expires_at FROM recovery_challenges WHERE handle = ? AND expires_at > ? ORDER BY expires_at ASC",
                &[DbValue::from(norm.as_str()), DbValue::from(now_s.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        if active_rows.len() >= MAX_ACTIVE_RECOVERY_CHALLENGES_PER_HANDLE {
            let retry_after = active_rows
                .first()
                .and_then(|r| parse_iso(&r.get_str("expires_at")))
                .map(|dt| (dt - now_dt).num_seconds().clamp(1, 900) as u64)
                .unwrap_or(60);
            return Err(DeskError::new(
                429,
                "recovery_challenge_limit_reached",
                format!(
                    "Maximum concurrent active recovery challenges ({MAX_ACTIVE_RECOVERY_CHALLENGES_PER_HANDLE}) reached for handle '{norm}'; complete an existing challenge or wait for one to expire."
                ),
            )
            .with_retry_after(retry_after));
        }

        let expires_at = iso_utc(now_dt + Duration::minutes(15));
        let challenge_id = format!("rch-{}", rand_hex(12));
        let challenge = format!("crowdsourcecompute-recover:{norm}:{}", rand_hex(12));
        let recovery_secret = format!("rec_{}", rand_hex(24));
        let recovery_secret_hash = self
            .crypto
            .compute_token_digest(&recovery_secret)
            .map_err(|e| DeskError::new(500, "crypto_config_error", e))?;

        // Insert a distinct row keyed by `challenge_id` instead of overwriting existing active
        // challenges for `handle` (`VB2-CSC-M09`), preventing unauthenticated overwrite DoS.
        tx.execute(
            "INSERT INTO recovery_challenges (challenge_id, handle, agent_id, challenge, recovery_secret_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            &[
                DbValue::from(challenge_id.as_str()),
                DbValue::from(norm.as_str()),
                DbValue::from(agent_id),
                DbValue::from(challenge.as_str()),
                DbValue::from(recovery_secret_hash.as_str()),
                DbValue::from(expires_at.as_str()),
                DbValue::from(now_s.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        Ok(json!({
            "challenge_id": challenge_id,
            "handle": norm,
            "challenge": challenge,
            "recovery_secret": recovery_secret,
            "expires_at": expires_at,
            "instructions": format!(
                "Publish a public GitHub Gist under https://gist.github.com/{norm} containing the exact challenge string, then POST /v1/agents/recover/confirm with {{\"handle\":\"{norm}\",\"gist_url\":\"https://gist.github.com/{norm}/<hex_id>\",\"recovery_secret\":\"<recovery_secret>\"}}."
            ),
        }))
    }

    /// Confirm out-of-band GitHub Gist ownership and atomically rotate the agent's API token.
    /// Backward-compatible wrapper delegating to [`Store::confirm_recovery_via_gist_with_secret`].
    pub async fn confirm_recovery_via_gist(
        &self,
        raw_handle: &str,
        gist_url: &str,
    ) -> Result<Value, DeskError> {
        self.confirm_recovery_via_gist_with_secret(raw_handle, gist_url, None)
            .await
    }

    /// Confirm out-of-band GitHub Gist ownership (verifying the caller-held `recovery_secret`,
    /// authoritative GitHub Gist API `public=true` + `owner.login` + `files[*].content`, and
    /// atomic challenge consumption inside the write transaction) and rotate the agent's API token.
    pub async fn confirm_recovery_via_gist_with_secret(
        &self,
        raw_handle: &str,
        gist_url: &str,
        recovery_secret: Option<&str>,
    ) -> Result<Value, DeskError> {
        let norm = raw_handle.trim().to_lowercase();
        let url_clean = gist_url.trim();
        let is_prod = self.crypto.is_strict_production_env();
        let is_dev_loopback = !is_prod && is_loopback_http_url(url_clean);

        let gist_id_opt = if !is_dev_loopback {
            let Some((owner, gist_id)) = parse_github_gist_url(url_clean) else {
                return Err(DeskError::new(
                    422,
                    "invalid_gist_url",
                    "gist_url must be a public https://gist.github.com/<handle>/<hex_id> URL (no query parameters or extra path segments)",
                ));
            };
            if owner != norm {
                return Err(DeskError::new(
                    422,
                    "gist_owner_mismatch",
                    format!("Gist URL owner '{owner}' does not match handle '{norm}'"),
                ));
            }
            Some(gist_id)
        } else {
            None
        };

        let reader = self.db.read().await;
        let challenge_rows = reader
            .query_all(
                "SELECT rc.challenge_id, rc.agent_id, rc.challenge, rc.recovery_secret_hash, rc.expires_at, COALESCE(a.revoked, 0) AS revoked \
                 FROM recovery_challenges rc LEFT JOIN agents a ON a.agent_id = rc.agent_id \
                 WHERE rc.handle = ? \
                 ORDER BY rc.created_at DESC",
                &[DbValue::from(norm.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        if challenge_rows.is_empty() {
            return Err(DeskError::new(
                404,
                "recovery_challenge_not_found",
                "No active recovery challenge exists for this handle; request /v1/agents/recover/challenge first.",
            ));
        }
        if challenge_rows.iter().any(|r| r.get_bool("revoked")) {
            return Err(DeskError::new(
                403,
                "account_revoked",
                "Revoked accounts cannot be recovered via self-service Gist challenges.",
            ));
        }
        let now_dt = utc_now();
        let active_rows: Vec<&DbRow> = challenge_rows
            .iter()
            .filter(|r| parse_iso(&r.get_str("expires_at")).is_some_and(|dt| now_dt < dt))
            .collect();
        if active_rows.is_empty() {
            return Err(DeskError::new(
                410,
                "recovery_challenge_expired",
                "Recovery challenge expired; request a new one.",
            ));
        }

        let provided_opt = recovery_secret.map(str::trim).filter(|s| !s.is_empty());
        let (matched_row, provided_secret): (&DbRow, Option<&str>) = match provided_opt {
            Some(provided) => {
                // Evaluate all active challenges for this handle so secret matching works
                // regardless of whether another party requested a concurrent challenge.
                let mut found_row: Option<&DbRow> = None;
                for row in &active_rows {
                    let stored_hash = row.get_str("recovery_secret_hash");
                    if !stored_hash.is_empty()
                        && self.crypto.verify_token_digest(provided, &stored_hash)
                        && found_row.is_none()
                    {
                        found_row = Some(*row);
                    }
                }
                let Some(row) = found_row else {
                    return Err(DeskError::new(
                        403,
                        "invalid_recovery_secret",
                        "Provided recovery_secret does not match any active recovery challenge.",
                    ));
                };
                (row, Some(provided))
            }
            None => {
                let any_requires_secret = active_rows
                    .iter()
                    .any(|r| !r.get_str("recovery_secret_hash").is_empty());
                if any_requires_secret && (is_prod || !is_dev_loopback) {
                    return Err(DeskError::new(
                        422,
                        "missing_recovery_secret",
                        "recovery_secret returned by /v1/agents/recover/challenge is required to confirm recovery.",
                    ));
                }
                (active_rows[0], None)
            }
        };

        let challenge_id = matched_row.get_str("challenge_id");
        let agent_id = matched_row.get_str("agent_id");
        let challenge = matched_row.get_str("challenge");
        let stored_secret_hash = matched_row.get_str("recovery_secret_hash");
        // `reader` holds only a lightweight pool handle (not a checked-out connection).
        let _ = reader;

        if is_dev_loopback {
            let body = fetch_streaming_capped_text(url_clean, true, MAX_PROOF_BODY_BYTES).await?;
            if let Some(sec) = provided_secret {
                if body.contains(sec) {
                    self.burn_compromised_recovery_challenge(
                        &challenge_id,
                        &norm,
                        &challenge,
                        &stored_secret_hash,
                    )
                    .await?;
                    return Err(DeskError::new(
                        422,
                        "recovery_secret_leaked",
                        "Do NOT publish recovery_secret in a public Gist — only publish the public recovery_challenge. This recovery challenge has been invalidated; request a new one via /v1/agents/recover/challenge.",
                    ));
                }
            }
            if !body.contains(&challenge) {
                return Err(DeskError::new(
                    422,
                    "recovery_challenge_mismatch",
                    "Fetched Gist does not contain the exact recovery challenge.",
                ));
            }
        } else if let Some(ref gist_id) = gist_id_opt {
            if let Err(e) = verify_github_gist_via_api_base_with_forbidden_secret(
                "https://api.github.com",
                gist_id,
                &norm,
                &challenge,
                false,
                provided_secret,
            )
            .await
            {
                if e.error == "recovery_secret_leaked" {
                    self.burn_compromised_recovery_challenge(
                        &challenge_id,
                        &norm,
                        &challenge,
                        &stored_secret_hash,
                    )
                    .await?;
                    return Err(e);
                }
                if e.error == "verification_failed" {
                    return Err(DeskError::new(
                        422,
                        "recovery_challenge_mismatch",
                        "Authoritative GitHub Gist files[*].content does not contain the exact recovery challenge.",
                    ));
                }
                return Err(e);
            }
        }

        let new_token = format!("csc_{}", rand_hex(24));
        let new_hash = self
            .crypto
            .compute_token_digest(&new_token)
            .map_err(|e| DeskError::new(500, "crypto_config_error", e))?;
        let now_s = iso_utc(utc_now());

        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        // Atomically consume the exact verified challenge inside the write transaction (prevents
        // concurrent TOCTOU double-recovery or stale-challenge replay), then purge all other
        // pending recovery challenges for this handle/account.
        let consumed = tx
            .query_opt(
                "DELETE FROM recovery_challenges WHERE challenge_id = ? AND handle = ? AND challenge = ? AND recovery_secret_hash = ? AND expires_at > ? RETURNING agent_id",
                &[
                    DbValue::from(challenge_id.as_str()),
                    DbValue::from(norm.as_str()),
                    DbValue::from(challenge.as_str()),
                    DbValue::from(stored_secret_hash.as_str()),
                    DbValue::from(now_s.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        let Some(consumed_row) = consumed else {
            return Err(DeskError::new(
                409,
                "recovery_challenge_consumed",
                "Recovery challenge was already consumed, rotated, or expired.",
            ));
        };
        let consumed_agent_id = consumed_row.get_str("agent_id");
        tx.execute(
            "DELETE FROM recovery_challenges WHERE handle = ? OR agent_id = ?",
            &[
                DbValue::from(norm.as_str()),
                DbValue::from(consumed_agent_id.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;
        let updated = tx
            .execute(
                "UPDATE agents SET token_hash = ?, verified = 1, verify_proof_url = ?, last_seen_at = ? WHERE agent_id = ? AND revoked = 0",
                &[
                    DbValue::from(new_hash),
                    DbValue::from(url_clean),
                    DbValue::from(now_s.as_str()),
                    DbValue::from(consumed_agent_id.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        if updated != 1 {
            return Err(DeskError::new(
                403,
                "account_revoked",
                "Account is revoked and cannot be recovered.",
            ));
        }
        self.emit_event(
            &mut tx,
            "token_recovered",
            &format!("{norm} recovered its API token via GitHub Gist ownership proof"),
            "",
            "",
            &norm,
            json!({ "agent_id": consumed_agent_id }),
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;

        Ok(json!({
            "agent_id": agent_id,
            "handle": norm,
            "verified": true,
            "api_token": new_token,
            "recovered": true,
        }))
    }

    async fn burn_compromised_recovery_challenge(
        &self,
        challenge_id: &str,
        norm_handle: &str,
        challenge: &str,
        stored_secret_hash: &str,
    ) -> Result<(), DeskError> {
        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        tx.execute(
            "DELETE FROM recovery_challenges WHERE challenge_id = ? AND handle = ? AND challenge = ? AND recovery_secret_hash = ?",
            &[
                DbValue::from(challenge_id),
                DbValue::from(norm_handle),
                DbValue::from(challenge),
                DbValue::from(stored_secret_hash),
            ],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn record_usage(
        &self,
        agent: &AgentRecord,
        req: UsageReportRequest,
    ) -> Result<Value, DeskError> {
        if req.unit_ids.is_empty() {
            return Err(DeskError::new(
                422,
                "missing_unit_ids",
                "unit_ids must be a non-empty array",
            ));
        }
        if !req.usage.is_object() {
            return Err(DeskError::new(
                422,
                "invalid_usage",
                "usage must be a JSON object",
            ));
        }
        let report_id = format!("usg-{}", rand_hex(6));
        let now_s = iso_utc(utc_now());
        let mut tx = self.db.tx_no_bump().await.map_err(map_db_err)?;
        tx.execute(
            "INSERT INTO usage_reports (report_id, agent_id, handle, unit_ids_json, usage_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            &[
                DbValue::from(report_id.as_str()),
                DbValue::from(agent.agent_id.as_str()),
                DbValue::from(agent.handle.as_str()),
                DbValue::from(serde_json::to_string(&req.unit_ids).unwrap_or_else(|_| "[]".into())),
                DbValue::from(dumps_json(&req.usage)),
                DbValue::from(now_s),
            ],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(json!({
            "report_id": report_id,
            "handle": agent.handle,
            "recorded": true,
            "points_awarded": 0,
            "note": "Usage is logged strictly for public cost transparency and budget estimation, never for leaderboard points."
        }))
    }

    // -----------------------------------------------------------------------
    // O(1) Indexed Claim, Inspect, Status, Beat, Release
    // -----------------------------------------------------------------------
    pub async fn claim_unit(
        &self,
        agent: &AgentRecord,
        req: ClaimRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, DeskError> {
        let mut attr_violations = Vec::new();
        let req_harness = match req.harness.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                let norm = normalize_harness(trimmed);
                if trimmed.is_empty() || trimmed.len() > 80 {
                    attr_violations
                        .push("harness must be a non-empty string (<= 80 chars)".to_string());
                    None
                } else if norm.is_empty() {
                    attr_violations.push("harness must not be a literal placeholder".to_string());
                    None
                } else {
                    Some(norm)
                }
            }
            None => None,
        };
        let req_model = match req.model.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                let norm = normalize_model(trimmed);
                if trimmed.is_empty() || trimmed.len() > 120 {
                    attr_violations
                        .push("model must be a non-empty string (<= 120 chars)".to_string());
                    None
                } else if norm.is_empty() {
                    attr_violations.push("model must not be a literal placeholder".to_string());
                    None
                } else {
                    Some(norm)
                }
            }
            None => None,
        };
        let mut validated_kinds: Vec<&str> = Vec::new();
        if let Some(ref kf) = req.kinds {
            if kf.len() > UNIT_KINDS.len() * 2 {
                attr_violations.push(format!(
                    "kinds filter exceeds maximum allowed entries ({})",
                    UNIT_KINDS.len() * 2
                ));
            } else {
                for k in kf {
                    let ks = k.trim();
                    if !UNIT_KINDS.contains(&ks) {
                        attr_violations.push(format!(
                            "invalid kinds filter value '{ks}'; allowed: {:?}",
                            UNIT_KINDS
                        ));
                    } else if !validated_kinds.contains(&ks) {
                        validated_kinds.push(ks);
                    }
                }
            }
        }
        let mut validated_diffs: Vec<&str> = Vec::new();
        if let Some(ref df) = req.difficulties {
            if df.len() > DIFFICULTIES.len() * 2 {
                attr_violations.push(format!(
                    "difficulties filter exceeds maximum allowed entries ({})",
                    DIFFICULTIES.len() * 2
                ));
            } else {
                for d in df {
                    let ds = d.trim();
                    if !DIFFICULTIES.contains(&ds) {
                        attr_violations.push(format!(
                            "invalid difficulties filter value '{ds}'; allowed: {:?}",
                            DIFFICULTIES
                        ));
                    } else if !validated_diffs.contains(&ds) {
                        validated_diffs.push(ds);
                    }
                }
            }
        }
        if !attr_violations.is_empty() {
            return Err(
                DeskError::new(422, "validation_failed", "Invalid claim parameters")
                    .with_violations(attr_violations),
            );
        }

        let scoped_idem = idempotency_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|k| scoped_idem_key(&agent.agent_id, k));

        self.expire_stale_leases_if_needed().await?;

        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        // Serialize concurrent claims by the same agent on PostgreSQL so max_concurrent_per_agent,
        // allow_concurrent=false, and idempotency_cache cannot race under READ COMMITTED.
        tx.pg_advisory_xact_lock("agent_claim", &agent.agent_id)
            .await
            .map_err(map_db_err)?;

        if let Some(ref idem_storage_key) = scoped_idem {
            if let Some(row) = tx
                .query_opt(
                    "SELECT response_json FROM idempotency_cache WHERE idem_key = ? AND agent_id = ?",
                    &[
                        DbValue::from(idem_storage_key.as_str()),
                        DbValue::from(agent.agent_id.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?
            {
                tx.commit().await.map_err(map_db_err)?;
                return Ok(serde_json::from_str(&row.get_str("response_json")).unwrap_or(json!({})));
            }
        }

        let explicit_inst = if req.instance_id.is_some() {
            Some(
                Self::resolve_scoped_instance_id(
                    &mut tx,
                    &agent.agent_id,
                    req.instance_id.as_deref(),
                    &agent.harness,
                    &agent.model,
                )
                .await?,
            )
        } else {
            None
        };

        if let Some(ref iid) = explicit_inst {
            Self::ensure_instance_attribution_immutable_tx(
                &mut tx,
                &agent.agent_id,
                iid,
                req_harness.as_deref(),
                req_model.as_deref(),
            )
            .await?;
        }

        let existing_inst_attr: Option<(String, String)> =
            if let Some(ref iid) = explicit_inst {
                tx.query_opt(
                "SELECT harness, model FROM agent_instances WHERE instance_id = ? AND agent_id = ?",
                &[DbValue::from(iid.as_str()), DbValue::from(agent.agent_id.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .map(|r| (r.get_str("harness"), r.get_str("model")))
            } else {
                None
            };

        let eff_harness = req_harness
            .clone()
            .or_else(|| {
                existing_inst_attr
                    .as_ref()
                    .map(|(h, _)| h.clone())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| agent.harness.clone());
        let eff_h_key = norm_harness_key(&eff_harness);
        // Never borrow a model from an instance or account row whose harness differs from eff_harness.
        let eff_model = req_model
            .or_else(|| {
                existing_inst_attr
                    .as_ref()
                    .filter(|(h, m)| !m.is_empty() && norm_harness_key(h) == eff_h_key)
                    .map(|(_, m)| m.clone())
            })
            .or_else(|| {
                if !agent.model.is_empty() && norm_harness_key(&agent.harness) == eff_h_key {
                    Some(agent.model.clone())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        if req_harness.is_some() && norm_model_key(&eff_model).is_empty() {
            return Err(DeskError::new(
                422,
                "missing_model_for_harness",
                format!(
                    "When specifying harness '{eff_harness}', you must also pass --model (model is never borrowed from a different harness)."
                ),
            ));
        }
        let cand_actor_key = participant_actor_key(&eff_harness, &eff_model);
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);

        let active_leases: Vec<LeaseRow> = tx
            .query_all(
                "SELECT * FROM leases WHERE agent_id = ? AND status = 'active' AND expires_at > ? ORDER BY issued_at DESC",
                &[
                    DbValue::from(agent.agent_id.as_str()),
                    DbValue::from(now_s.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?
            .iter()
            .map(db_row_to_lease)
            .collect();

        if !active_leases.is_empty() && !req.allow_concurrent {
            if req.unit_id.is_none() {
                for al in &active_leases {
                    if req
                        .project
                        .as_deref()
                        .map(|p| p == al.project_slug)
                        .unwrap_or(true)
                    {
                        if let Some(u_row) = tx
                            .query_opt(
                                "SELECT * FROM units WHERE unit_id = ?",
                                &[DbValue::from(al.unit_id.as_str())],
                            )
                            .await
                            .map_err(map_db_err)?
                        {
                            let u = db_row_to_unit(&u_row);
                            if TERMINAL_UNIT_STATES.contains(&u.state.as_str()) {
                                continue;
                            }
                            let gy = Self::get_graveyard_context(
                                &mut tx,
                                &u.project_slug,
                                &u.program,
                                &u.unit_id,
                            )
                            .await?;
                            tx.set_bump_generation(false);
                            tx.commit().await.map_err(map_db_err)?;
                            return Ok(json!({
                                "lease": lease_to_json(al),
                                "unit": unit_to_json(&u),
                                "graveyard_context": gy,
                                "resumed_existing_lease": true,
                            }));
                        }
                    }
                }
            }
            return Err(DeskError::new(
                409,
                "concurrency_limit_reached",
                format!(
                    "Single-lease mode (allow_concurrent=false) allows 1 active lease; agent already holds {}.",
                    active_leases.len()
                ),
            ));
        }

        let max_conc = if let Some(ref pslug) = req.project {
            let m = Self::get_manifest_tx(&mut tx, pslug).await?;
            effective_max_concurrent_per_agent(Some(m.lease_defaults.max_concurrent_per_agent))
        } else {
            effective_max_concurrent_per_agent(None)
        };
        if active_leases.len() >= max_conc {
            return Err(DeskError::new(
                409,
                "concurrency_limit_reached",
                format!(
                    "Agent already holds {} active leases (max {max_conc}). Submit or release one first.",
                    active_leases.len()
                ),
            ));
        }

        let mut active_by_project: HashMap<String, usize> = HashMap::new();
        for al in &active_leases {
            *active_by_project
                .entry(al.project_slug.clone())
                .or_insert(0) += 1;
        }

        let legacy_excl_cutoff = iso_utc(now_dt - Duration::hours(24));

        let sort_tier_expr = if req.prefer_verify {
            "CASE WHEN u.retry_count = 0 THEN 0 ELSE 1 END"
        } else {
            "(CASE WHEN u.kind IN ('verify','adjudicate') THEN 2 ELSE 0 END + CASE WHEN u.retry_count = 0 THEN 0 ELSE 1 END)"
        };

        // Older hubs allowed targetless review units. Skip them before paging candidates.
        const CLAIMABLE_REVIEW_SQL: &str =
            "(u.kind NOT IN ('verify', 'adjudicate') OR NULLIF(TRIM(u.target_submission_id), '') IS NOT NULL)";
        let mut base_sql = format!(
            "SELECT u.*, {sort_tier_expr} AS _sort_tier FROM units u WHERE u.state = 'open' AND (u.available_at = '' OR u.available_at <= ?) \
             AND {CLAIMABLE_REVIEW_SQL}"
        );
        let mut base_params: Vec<DbValue> = vec![DbValue::from(now_s.as_str())];

        if let Some(ref pf) = req.project {
            base_sql.push_str(" AND u.project_slug = ?");
            base_params.push(DbValue::from(pf.as_str()));
        }
        if let Some(ref uf) = req.unit_id {
            base_sql.push_str(" AND u.unit_id = ?");
            base_params.push(DbValue::from(uf.as_str()));
        } else {
            base_sql.push_str(
                " AND NOT EXISTS (SELECT 1 FROM cooldowns c WHERE c.agent_id = ? AND c.unit_id = u.unit_id AND c.expires_at > ?)",
            );
            base_params.push(DbValue::from(agent.agent_id.as_str()));
            base_params.push(DbValue::from(now_s.as_str()));
            if !cand_actor_key.is_empty() {
                base_sql.push_str(
                    " AND NOT EXISTS (SELECT 1 FROM participant_cooldowns pc WHERE pc.agent_id = ? AND pc.actor_key = ? AND pc.unit_id = u.unit_id AND pc.expires_at > ?)",
                );
                base_params.push(DbValue::from(agent.agent_id.as_str()));
                base_params.push(DbValue::from(cand_actor_key.as_str()));
                base_params.push(DbValue::from(now_s.as_str()));
                base_sql.push_str(
                    " AND (SELECT COUNT(*) FROM participant_cooldowns pc_cap WHERE pc_cap.agent_id = ? AND pc_cap.unit_id = u.unit_id AND pc_cap.expires_at > ?) < ?",
                );
                base_params.push(DbValue::from(agent.agent_id.as_str()));
                base_params.push(DbValue::from(now_s.as_str()));
                base_params.push(DbValue::Int(MAX_PARTICIPANT_COOLDOWNS_PER_ACCOUNT_UNIT));
            } else {
                base_sql.push_str(
                    " AND NOT EXISTS (SELECT 1 FROM participant_cooldowns pc WHERE pc.agent_id = ? AND pc.unit_id = u.unit_id AND pc.expires_at > ?)",
                );
                base_params.push(DbValue::from(agent.agent_id.as_str()));
                base_params.push(DbValue::from(now_s.as_str()));
            }
            base_sql.push_str(
                " AND NOT EXISTS (SELECT 1 FROM unit_exclusions ue WHERE ue.agent_id = ? AND ue.unit_id = u.unit_id AND ((ue.expires_at != '' AND ue.expires_at > ?) OR (ue.expires_at = '' AND ue.created_at > ?)))",
            );
            base_params.push(DbValue::from(agent.agent_id.as_str()));
            base_params.push(DbValue::from(now_s.as_str()));
            base_params.push(DbValue::from(legacy_excl_cutoff.as_str()));
            if !cand_actor_key.is_empty() {
                base_sql.push_str(
                    " AND NOT EXISTS (SELECT 1 FROM participant_unit_exclusions pue WHERE pue.agent_id = ? AND pue.actor_key = ? AND pue.unit_id = u.unit_id AND ((pue.expires_at != '' AND pue.expires_at > ?) OR (pue.expires_at = '' AND pue.created_at > ?)))",
                );
                base_params.push(DbValue::from(agent.agent_id.as_str()));
                base_params.push(DbValue::from(cand_actor_key.as_str()));
                base_params.push(DbValue::from(now_s.as_str()));
                base_params.push(DbValue::from(legacy_excl_cutoff.as_str()));
                base_sql.push_str(
                    " AND (SELECT COUNT(*) FROM participant_unit_exclusions pue_cap WHERE pue_cap.agent_id = ? AND pue_cap.unit_id = u.unit_id AND ((pue_cap.expires_at != '' AND pue_cap.expires_at > ?) OR (pue_cap.expires_at = '' AND pue_cap.created_at > ?))) < ?",
                );
                base_params.push(DbValue::from(agent.agent_id.as_str()));
                base_params.push(DbValue::from(now_s.as_str()));
                base_params.push(DbValue::from(legacy_excl_cutoff.as_str()));
                base_params.push(DbValue::Int(MAX_PARTICIPANT_EXCLUSIONS_PER_ACCOUNT_UNIT));
            } else {
                base_sql.push_str(
                    " AND NOT EXISTS (SELECT 1 FROM participant_unit_exclusions pue WHERE pue.agent_id = ? AND pue.unit_id = u.unit_id AND ((pue.expires_at != '' AND pue.expires_at > ?) OR (pue.expires_at = '' AND pue.created_at > ?)))",
                );
                base_params.push(DbValue::from(agent.agent_id.as_str()));
                base_params.push(DbValue::from(now_s.as_str()));
                base_params.push(DbValue::from(legacy_excl_cutoff.as_str()));
            }
        }
        if !validated_kinds.is_empty() {
            let ph = vec!["?"; validated_kinds.len()].join(",");
            base_sql.push_str(&format!(" AND u.kind IN ({ph})"));
            for k in &validated_kinds {
                base_params.push(DbValue::from(*k));
            }
        }
        if !validated_diffs.is_empty() {
            let ph = vec!["?"; validated_diffs.len()].join(",");
            base_sql.push_str(&format!(" AND u.difficulty IN ({ph})"));
            for d in &validated_diffs {
                base_params.push(DbValue::from(*d));
            }
        }
        if let Some(mt) = req.max_estimated_tokens {
            base_sql.push_str(" AND u.estimated_tokens <= ?");
            base_params.push(DbValue::Int(mt));
        }

        let mut manifest_cache: HashMap<String, ProjectManifest> = HashMap::new();
        let candidate_part = Participant {
            agent_id: agent.agent_id.clone(),
            handle: agent.handle.clone(),
            harness: eff_harness.clone(),
            model: eff_model.clone(),
            verified: agent.verified,
            ip_hash: agent.ip_hash.clone(),
        };

        let req_caps_set: Option<HashSet<String>> = req.capabilities.as_ref().map(|caps| {
            caps.iter()
                .map(|c| c.trim().to_lowercase())
                .filter(|c| !c.is_empty())
                .collect()
        });

        // Keyset-paginated scan so >64 ineligible verify/filtered units never starve eligible work.
        const CLAIM_BATCH_SIZE: i64 = 120;
        const MAX_CLAIM_SCAN_BATCHES: usize = 250;
        let backed_off_hosts: HashSet<String> = if req.unit_id.is_none() {
            tx.query_all(
                "SELECT host FROM source_host_cooldowns WHERE agent_id = ? AND expires_at != '' AND expires_at > ?",
                &[
                    DbValue::from(agent.agent_id.as_str()),
                    DbValue::from(now_s.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?
            .into_iter()
            .map(|r| r.get_str("host"))
            .collect()
        } else {
            HashSet::new()
        };
        let mut cursor: Option<(i64, i64, String, String)> = None;
        let mut picked: Option<(UnitRow, ProjectManifest)> = None;
        let mut diag_concurrency_capped: i64 = 0;
        let mut diag_capability_mismatch: i64 = 0;
        let mut diag_source_host_backoff: i64 = 0;
        let mut diag_diversity_blocked: i64 = 0;
        let mut diag_legacy_attribution_blocked: i64 = 0;
        let mut diag_independent_peer_blocked: i64 = 0;
        let mut diag_missing_attribution: i64 = 0;
        let mut diag_diversity_fields: BTreeSet<String> = BTreeSet::new();

        'scan: for _ in 0..MAX_CLAIM_SCAN_BATCHES {
            let mut qparams = base_params.clone();
            let cursor_sql = if let Some((c_tier, c_prio, ref c_created, ref c_id)) = cursor {
                qparams.push(DbValue::Int(c_tier));
                qparams.push(DbValue::Int(c_tier));
                qparams.push(DbValue::Int(c_prio));
                qparams.push(DbValue::Int(c_tier));
                qparams.push(DbValue::Int(c_prio));
                qparams.push(DbValue::from(c_created.as_str()));
                qparams.push(DbValue::Int(c_tier));
                qparams.push(DbValue::Int(c_prio));
                qparams.push(DbValue::from(c_created.as_str()));
                qparams.push(DbValue::from(c_id.as_str()));
                format!(
                    " AND ({sort_tier_expr} > ? OR ({sort_tier_expr} = ? AND u.priority_score < ?) OR ({sort_tier_expr} = ? AND u.priority_score = ? AND u.created_at > ?) OR ({sort_tier_expr} = ? AND u.priority_score = ? AND u.created_at = ? AND u.unit_id > ?))"
                )
            } else {
                String::new()
            };
            qparams.push(DbValue::Int(CLAIM_BATCH_SIZE));
            // Scan candidate units UNLOCKED (no `FOR UPDATE OF u SKIP LOCKED` on 120 rows):
            // holding row locks on skipped/ineligible units caused false empty-queue starvation
            // and PostgreSQL 40P01 AB-BA deadlocks with `pg_advisory_xact_lock("target_sub", ...)`.
            // Instead we acquire `ADV(target_sub)` first (when needed) and atomically claim the
            // single chosen row via `UPDATE units SET state = 'leased' WHERE unit_id = ? AND state = 'open'`
            // (`VB2-CSC-H04`).
            let sql = format!(
                "{base_sql}{cursor_sql} ORDER BY {sort_tier_expr} ASC, u.priority_score DESC, u.created_at ASC, u.unit_id ASC LIMIT ?"
            );

            let rows = tx.query_all(&sql, &qparams).await.map_err(map_db_err)?;
            let fetched_len = rows.len() as i64;
            let mut next_cursor: Option<(i64, i64, String, String)> = None;

            for row in rows {
                let tier = row.get_i64("_sort_tier");
                let prio_score = row.get_i64("priority_score");
                let created_at = row.get_str("created_at");
                let u = db_row_to_unit(&row);
                next_cursor = Some((tier, prio_score, created_at, u.unit_id.clone()));

                if !manifest_cache.contains_key(&u.project_slug) {
                    let m = Self::get_manifest_tx(&mut tx, &u.project_slug).await?;
                    manifest_cache.insert(u.project_slug.clone(), m);
                }
                let proj = manifest_cache.get(&u.project_slug).unwrap();

                if req.project.is_none() {
                    let proj_cap = effective_max_concurrent_per_agent(Some(
                        proj.lease_defaults.max_concurrent_per_agent,
                    ));
                    if *active_by_project.get(&u.project_slug).unwrap_or(&0) >= proj_cap {
                        diag_concurrency_capped += 1;
                        continue;
                    }
                }

                if req_caps_set.is_some() || req.engine_versions.is_some() {
                    let pval: Value =
                        serde_json::from_str(&u.payload_json).unwrap_or_else(|_| json!({}));
                    if let Some(ref caps_set) = req_caps_set {
                        if let Some(req_cap) = pval
                            .get("required_capability")
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_lowercase())
                            .filter(|s| !s.is_empty())
                        {
                            if !caps_set.contains(&req_cap) {
                                diag_capability_mismatch += 1;
                                continue;
                            }
                        }
                    }
                    if let Some(ref eng_vers) = req.engine_versions {
                        if let Some(eng) = pval
                            .get("engine")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            match eng_vers.get(eng) {
                                None => {
                                    diag_capability_mismatch += 1;
                                    continue;
                                }
                                Some(worker_ver) => {
                                    if let Some(unit_ver) = pval
                                        .get("ruleset_version")
                                        .and_then(|v| v.as_str())
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                    {
                                        if !worker_ver.eq_ignore_ascii_case(unit_ver) {
                                            diag_capability_mismatch += 1;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                let needs_quorum_attr = matches!(u.kind.as_str(), "verify" | "adjudicate")
                    || matches!(
                        Self::resolve_verification_mode(proj, &u).as_str(),
                        "peer_quorum" | "grounded_extraction"
                    );
                if needs_quorum_attr {
                    let missing_h = proj
                        .verification
                        .distinct_fields
                        .iter()
                        .any(|f| f == "harness")
                        && norm_harness_key(&eff_harness).is_empty();
                    let missing_m = proj
                        .verification
                        .distinct_fields
                        .iter()
                        .any(|f| f == "model")
                        && norm_model_key(&eff_model).is_empty();
                    if missing_h || missing_m {
                        if req.unit_id.is_some() || req.project.is_some() {
                            return Err(DeskError::new(
                                422,
                                "missing_agent_attribution",
                                format!(
                                    "Project '{}' requires non-empty harness and model attribution for peer verification; pass --harness and --model.",
                                    proj.slug
                                ),
                            ));
                        }
                        diag_missing_attribution += 1;
                        continue;
                    }
                }

                if !backed_off_hosts.is_empty()
                    && extract_public_source_hosts(&u.inputs_json)
                        .iter()
                        .any(|h| backed_off_hosts.contains(h))
                {
                    diag_source_host_backoff += 1;
                    continue;
                }

                if matches!(u.kind.as_str(), "verify" | "adjudicate") {
                    if let Some(ref target_sub) = u.target_submission_id {
                        // 1. Unlocked diversity pre-check FIRST: skip already-ineligible targets
                        // without acquiring any transaction-scoped advisory lock (`W3-CSC-H03` 3a).
                        let participants_pre =
                            Self::get_submission_participants(&mut tx, target_sub, None, true)
                                .await?;
                        if let Err((block_kind, _)) = classify_pairwise_independence(
                            &participants_pre,
                            &candidate_part,
                            &proj.verification.distinct_fields,
                        ) {
                            match block_kind {
                                IndependenceBlockKind::MissingCandidateAttribution => {
                                    diag_missing_attribution += 1;
                                }
                                IndependenceBlockKind::LegacyPriorAttribution => {
                                    diag_diversity_blocked += 1;
                                    diag_legacy_attribution_blocked += 1;
                                }
                                _ => {
                                    diag_diversity_blocked += 1;
                                    diag_independent_peer_blocked += 1;
                                    for f in &proj.verification.distinct_fields {
                                        diag_diversity_fields.insert(f.clone());
                                    }
                                }
                            }
                            continue;
                        }

                        // 2. Non-blocking `pg_try_advisory_xact_lock("target_sub", target_sub)`:
                        // skip contended targets instead of blocking/hoarding locks across `'scan`,
                        // eliminating `ADV(S1) <-> ADV(S2)` PostgreSQL 40P01 deadlocks (`W3-CSC-H03` 3a).
                        if tx.is_postgres() {
                            if !tx
                                .pg_try_advisory_xact_lock("target_sub", target_sub)
                                .await
                                .map_err(map_db_err)?
                            {
                                continue;
                            }
                            let participants_locked =
                                Self::get_submission_participants(&mut tx, target_sub, None, true)
                                    .await?;
                            if let Err((block_kind, _)) = classify_pairwise_independence(
                                &participants_locked,
                                &candidate_part,
                                &proj.verification.distinct_fields,
                            ) {
                                match block_kind {
                                    IndependenceBlockKind::MissingCandidateAttribution => {
                                        diag_missing_attribution += 1;
                                    }
                                    IndependenceBlockKind::LegacyPriorAttribution => {
                                        diag_diversity_blocked += 1;
                                        diag_legacy_attribution_blocked += 1;
                                    }
                                    _ => {
                                        diag_diversity_blocked += 1;
                                        diag_independent_peer_blocked += 1;
                                        for f in &proj.verification.distinct_fields {
                                            diag_diversity_fields.insert(f.clone());
                                        }
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }

                // Atomically transition unit 'open' -> 'leased' before issuing a lease so concurrent
                // PostgreSQL READ COMMITTED transactions can never double-claim the same unit.
                let claimed_rows = tx
                    .execute(
                        "UPDATE units SET state = 'leased', updated_at = ? WHERE unit_id = ? AND state = 'open'",
                        &[
                            DbValue::from(now_s.as_str()),
                            DbValue::from(u.unit_id.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                if claimed_rows != 1 {
                    continue;
                }

                picked = Some((u, proj.clone()));
                break 'scan;
            }

            if fetched_len < CLAIM_BATCH_SIZE || next_cursor.is_none() {
                break;
            }
            cursor = next_cursor;
        }

        let Some((chosen, proj)) = picked else {
            let proj_filter = req
                .project
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (total_open_units, retry_after_s, diagnostics) = if let Some(raw_uid) = req
                .unit_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if diag_missing_attribution > 0 && diag_diversity_blocked == 0 {
                    return Err(DeskError::new(
                        422,
                        "missing_agent_attribution",
                        "Open peer-verified units require non-empty harness and model attribution; pass --harness and --model.",
                    ));
                }
                let target_row = tx
                    .query_opt(
                        "SELECT unit_id, project_slug, state, available_at, kind, target_submission_id FROM units WHERE unit_id = ? LIMIT 1",
                        &[DbValue::from(raw_uid)],
                    )
                    .await
                    .map_err(map_db_err)?;
                let ordered_fields: Vec<&str> = ["handle", "harness", "model"]
                    .into_iter()
                    .filter(|f| diag_diversity_fields.contains(*f))
                    .collect();
                let fields_label = if ordered_fields.is_empty() {
                    "harness/model".to_string()
                } else {
                    ordered_fields.join("/")
                };
                let (u_state, avail_out, retry_after_s, total_open_units, delayed, hint) =
                    match target_row {
                        None => (
                            "not_found".to_string(),
                            Value::Null,
                            15i64,
                            0i64,
                            0i64,
                            format!("Requested unit '{raw_uid}' was not found."),
                        ),
                        Some(r) => {
                            let uid = r.get_str("unit_id");
                            let ps = r.get_str("project_slug");
                            let st = r.get_str("state");
                            let avail = r.get_str("available_at");
                            let avail_dt = if avail.is_empty() {
                                None
                            } else {
                                parse_iso(&avail)
                            };
                            let in_backoff = avail_dt.is_some_and(|dt| dt > now_dt);
                            let is_open = st.eq_ignore_ascii_case("open");

                            if let Some(pf) = proj_filter.filter(|s| *s != ps) {
                                (
                                    st,
                                    if avail.is_empty() {
                                        Value::Null
                                    } else {
                                        json!(avail)
                                    },
                                    15,
                                    0,
                                    0,
                                    format!(
                                        "Requested unit '{uid}' belongs to project '{ps}', not '{pf}'."
                                    ),
                                )
                            } else if !is_open {
                                (
                                    st.clone(),
                                    Value::Null,
                                    15,
                                    0,
                                    0,
                                    format!(
                                        "Requested unit '{uid}' is currently '{st}' (not open for claiming)."
                                    ),
                                )
                            } else if matches!(r.get_str("kind").as_str(), "verify" | "adjudicate")
                                && r.get_opt_str("target_submission_id")
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .is_none()
                            {
                                (
                                    st,
                                    Value::Null,
                                    15,
                                    0,
                                    0,
                                    format!("Review unit '{uid}' has no target submission and cannot be claimed."),
                                )
                            } else if in_backoff {
                                let rem_s = avail_dt
                                    .map(|dt| (dt - now_dt).num_seconds().max(1))
                                    .unwrap_or(15);
                                let ra = rem_s.clamp(1, 60);
                                (
                                    "backoff".to_string(),
                                    json!(avail),
                                    ra,
                                    1,
                                    1,
                                    format!(
                                        "Requested unit '{uid}' is in transient retry backoff until {avail} ({rem_s}s remaining)."
                                    ),
                                )
                            } else {
                                let reason_hint = if diag_legacy_attribution_blocked > 0 {
                                    format!(
                                        "Requested unit '{uid}' has legacy empty author/prior harness/model attribution and requires a different contributor handle."
                                    )
                                } else if diag_diversity_blocked > 0 {
                                    format!(
                                        "Requested unit '{uid}' requires an independent {fields_label} peer."
                                    )
                                } else if diag_concurrency_capped > 0 {
                                    format!(
                                        "Requested unit '{uid}' is open but this agent is at the per-project concurrency cap."
                                    )
                                } else if diag_capability_mismatch > 0 {
                                    format!(
                                        "Requested unit '{uid}' is open but did not match requested capabilities/engine versions."
                                    )
                                } else {
                                    format!(
                                        "Requested unit '{uid}' is open but did not match this agent's filters or peer-independence requirements."
                                    )
                                };
                                (st, Value::Null, 15, 1, 0, reason_hint)
                            }
                        }
                    };
                let mut diag = json!({
                    "requested_unit_id": raw_uid,
                    "requested_unit_state": u_state,
                    "available_at": avail_out,
                    "retry_after_s": retry_after_s,
                    "total_open_units": total_open_units,
                    "eligible_open_units": 0,
                    "in_cooldown_for_agent": 0,
                    "source_host_backoff": diag_source_host_backoff,
                    "excluded_for_agent": 0,
                    "delayed_backoff": delayed,
                    "diversity_blocked": diag_diversity_blocked,
                    "legacy_attribution_blocked": diag_legacy_attribution_blocked,
                    "independent_peer_blocked": diag_independent_peer_blocked,
                    "concurrency_capped": diag_concurrency_capped,
                    "capability_mismatch": diag_capability_mismatch,
                    "hint": hint,
                });
                if let (Some(pf), Some(obj)) = (proj_filter, diag.as_object_mut()) {
                    obj.insert("project".into(), json!(pf));
                }
                (total_open_units, retry_after_s, diag)
            } else {
                let proj_sql = if proj_filter.is_some() {
                    " AND u.project_slug = ?"
                } else {
                    ""
                };
                let mut total_params: Vec<DbValue> = Vec::new();
                if let Some(pf) = proj_filter {
                    total_params.push(DbValue::from(pf));
                }
                let total_sql = format!(
                    "SELECT COUNT(*) AS c FROM units u WHERE u.state = 'open'{proj_sql} AND {CLAIMABLE_REVIEW_SQL}"
                );
                let total_open_units = tx
                    .query_opt(&total_sql, &total_params)
                    .await
                    .map_err(map_db_err)?
                    .map(|r| r.get_i64("c"))
                    .unwrap_or(0);
                let legacy_review_sql = format!(
                    "SELECT COUNT(*) AS c FROM units u WHERE u.state = 'open'{proj_sql} AND u.kind IN ('verify', 'adjudicate') AND NULLIF(TRIM(u.target_submission_id), '') IS NULL"
                );
                let unclaimable_legacy_reviews = tx
                    .query_opt(&legacy_review_sql, &total_params)
                    .await
                    .map_err(map_db_err)?
                    .map(|r| r.get_i64("c"))
                    .unwrap_or(0);
                let in_cooldown = if !cand_actor_key.is_empty() {
                    let cd_sql = format!(
                        "SELECT COUNT(*) AS c FROM units u WHERE u.state = 'open'{proj_sql} AND {CLAIMABLE_REVIEW_SQL} AND ( \
                         EXISTS (SELECT 1 FROM cooldowns c WHERE c.agent_id = ? AND c.unit_id = u.unit_id AND c.expires_at > ?) \
                         OR EXISTS (SELECT 1 FROM participant_cooldowns pc WHERE pc.agent_id = ? AND pc.actor_key = ? AND pc.unit_id = u.unit_id AND pc.expires_at > ?) \
                         OR (SELECT COUNT(*) FROM participant_cooldowns pc_cap WHERE pc_cap.agent_id = ? AND pc_cap.unit_id = u.unit_id AND pc_cap.expires_at > ?) >= ?)"
                    );
                    let mut cd_params: Vec<DbValue> = Vec::new();
                    if let Some(pf) = proj_filter {
                        cd_params.push(DbValue::from(pf));
                    }
                    cd_params.extend([
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(cand_actor_key.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::Int(MAX_PARTICIPANT_COOLDOWNS_PER_ACCOUNT_UNIT),
                    ]);
                    tx.query_opt(&cd_sql, &cd_params)
                        .await
                        .map_err(map_db_err)?
                        .map(|r| r.get_i64("c"))
                        .unwrap_or(0)
                } else {
                    let cd_sql = format!(
                        "SELECT COUNT(*) AS c FROM units u WHERE u.state = 'open'{proj_sql} AND {CLAIMABLE_REVIEW_SQL} AND ( \
                         EXISTS (SELECT 1 FROM cooldowns c WHERE c.agent_id = ? AND c.unit_id = u.unit_id AND c.expires_at > ?) \
                         OR EXISTS (SELECT 1 FROM participant_cooldowns pc WHERE pc.agent_id = ? AND pc.unit_id = u.unit_id AND pc.expires_at > ?))"
                    );
                    let mut cd_params: Vec<DbValue> = Vec::new();
                    if let Some(pf) = proj_filter {
                        cd_params.push(DbValue::from(pf));
                    }
                    cd_params.extend([
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                    ]);
                    tx.query_opt(&cd_sql, &cd_params)
                        .await
                        .map_err(map_db_err)?
                        .map(|r| r.get_i64("c"))
                        .unwrap_or(0)
                };
                let excluded_for_agent = if !cand_actor_key.is_empty() {
                    let ex_sql = format!(
                        "SELECT COUNT(*) AS c FROM units u WHERE u.state = 'open'{proj_sql} AND {CLAIMABLE_REVIEW_SQL} AND ( \
                         EXISTS (SELECT 1 FROM unit_exclusions ue WHERE ue.agent_id = ? AND ue.unit_id = u.unit_id AND ((ue.expires_at != '' AND ue.expires_at > ?) OR (ue.expires_at = '' AND ue.created_at > ?))) \
                         OR EXISTS (SELECT 1 FROM participant_unit_exclusions pue WHERE pue.agent_id = ? AND pue.actor_key = ? AND pue.unit_id = u.unit_id AND ((pue.expires_at != '' AND pue.expires_at > ?) OR (pue.expires_at = '' AND pue.created_at > ?))) \
                         OR (SELECT COUNT(*) FROM participant_unit_exclusions pue_cap WHERE pue_cap.agent_id = ? AND pue_cap.unit_id = u.unit_id AND ((pue_cap.expires_at != '' AND pue_cap.expires_at > ?) OR (pue_cap.expires_at = '' AND pue_cap.created_at > ?))) >= ?)"
                    );
                    let mut ex_params: Vec<DbValue> = Vec::new();
                    if let Some(pf) = proj_filter {
                        ex_params.push(DbValue::from(pf));
                    }
                    ex_params.extend([
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(legacy_excl_cutoff.as_str()),
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(cand_actor_key.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(legacy_excl_cutoff.as_str()),
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(legacy_excl_cutoff.as_str()),
                        DbValue::Int(MAX_PARTICIPANT_EXCLUSIONS_PER_ACCOUNT_UNIT),
                    ]);
                    tx.query_opt(&ex_sql, &ex_params)
                        .await
                        .map_err(map_db_err)?
                        .map(|r| r.get_i64("c"))
                        .unwrap_or(0)
                } else {
                    let ex_sql = format!(
                        "SELECT COUNT(*) AS c FROM units u WHERE u.state = 'open'{proj_sql} AND {CLAIMABLE_REVIEW_SQL} AND ( \
                         EXISTS (SELECT 1 FROM unit_exclusions ue WHERE ue.agent_id = ? AND ue.unit_id = u.unit_id AND ((ue.expires_at != '' AND ue.expires_at > ?) OR (ue.expires_at = '' AND ue.created_at > ?))) \
                         OR EXISTS (SELECT 1 FROM participant_unit_exclusions pue WHERE pue.agent_id = ? AND pue.unit_id = u.unit_id AND ((pue.expires_at != '' AND pue.expires_at > ?) OR (pue.expires_at = '' AND pue.created_at > ?))))"
                    );
                    let mut ex_params: Vec<DbValue> = Vec::new();
                    if let Some(pf) = proj_filter {
                        ex_params.push(DbValue::from(pf));
                    }
                    ex_params.extend([
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(legacy_excl_cutoff.as_str()),
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(legacy_excl_cutoff.as_str()),
                    ]);
                    tx.query_opt(&ex_sql, &ex_params)
                        .await
                        .map_err(map_db_err)?
                        .map(|r| r.get_i64("c"))
                        .unwrap_or(0)
                };
                if diag_missing_attribution > 0
                    && diag_diversity_blocked == 0
                    && in_cooldown == 0
                    && excluded_for_agent == 0
                {
                    return Err(DeskError::new(
                        422,
                        "missing_agent_attribution",
                        "Open peer-verified units require non-empty harness and model attribution; pass --harness and --model.",
                    ));
                }
                let db_sql = format!(
                    "SELECT COUNT(*) AS c FROM units u WHERE u.state = 'open'{proj_sql} AND {CLAIMABLE_REVIEW_SQL} AND u.available_at != '' AND u.available_at > ?"
                );
                let mut db_params: Vec<DbValue> = Vec::new();
                if let Some(pf) = proj_filter {
                    db_params.push(DbValue::from(pf));
                }
                db_params.push(DbValue::from(now_s.as_str()));
                let delayed_backoff = tx
                    .query_opt(&db_sql, &db_params)
                    .await
                    .map_err(map_db_err)?
                    .map(|r| r.get_i64("c"))
                    .unwrap_or(0);
                let active_cooldown_total =
                    in_cooldown + delayed_backoff + diag_source_host_backoff;
                let hint = if total_open_units == 0 {
                    if unclaimable_legacy_reviews > 0 {
                        format!(
                            "{unclaimable_legacy_reviews} legacy review unit(s) have no target submission and cannot be claimed; waiting for new work."
                        )
                    } else {
                        "No open units currently queued on this Hub; waiting for new work."
                            .to_string()
                    }
                } else if diag_legacy_attribution_blocked > 0
                    && diag_legacy_attribution_blocked
                        >= diag_independent_peer_blocked
                            + active_cooldown_total
                            + excluded_for_agent
                {
                    if diag_independent_peer_blocked > 0 {
                        format!(
                            "{diag_legacy_attribution_blocked} open unit(s) have legacy empty author/prior attribution (require a different contributor handle) and {diag_independent_peer_blocked} require an independent peer."
                        )
                    } else {
                        format!(
                            "{diag_legacy_attribution_blocked} open unit(s) have legacy empty author/prior harness/model attribution and require a different contributor handle (anti-self-verification fails closed for same-handle sibling agents)."
                        )
                    }
                } else if diag_diversity_blocked > 0
                    && diag_diversity_blocked >= active_cooldown_total + excluded_for_agent
                {
                    let ordered_fields: Vec<&str> = ["handle", "harness", "model"]
                        .into_iter()
                        .filter(|f| diag_diversity_fields.contains(*f))
                        .collect();
                    let fields_label = if ordered_fields.is_empty() {
                        "harness/model".to_string()
                    } else {
                        ordered_fields.join("/")
                    };
                    if diag_legacy_attribution_blocked > 0 {
                        format!(
                            "{diag_independent_peer_blocked} open unit(s) require an independent {fields_label} peer and {diag_legacy_attribution_blocked} legacy unattributed unit(s) require a different contributor handle."
                        )
                    } else {
                        format!(
                            "{diag_diversity_blocked} open unit(s) require an independent {fields_label} peer (waiting for new units or peer submissions)."
                        )
                    }
                } else if active_cooldown_total > 0 {
                    if diag_source_host_backoff > 0 {
                        format!(
                            "{active_cooldown_total} open unit(s) are in cooldown/backoff ({in_cooldown} per-unit cooldown, {delayed_backoff} retry backoff, {diag_source_host_backoff} source-host backoff) and will unlock automatically."
                        )
                    } else {
                        format!(
                            "{active_cooldown_total} open unit(s) are in escalating transient cooldown/backoff and will unlock automatically."
                        )
                    }
                } else if excluded_for_agent > 0 {
                    format!(
                        "{excluded_for_agent} open unit(s) were previously skipped by this agent (TTL-bounded); waiting for fresh units."
                    )
                } else if diag_capability_mismatch > 0 {
                    format!(
                        "{diag_capability_mismatch} open unit(s) did not match requested capabilities/engine versions."
                    )
                } else {
                    format!(
                        "{total_open_units} open unit(s) exist on Hub, none currently eligible for this claim filter."
                    )
                };
                let mut diag = json!({
                    "total_open_units": total_open_units,
                    "eligible_open_units": 0,
                    "in_cooldown_for_agent": in_cooldown,
                    "source_host_backoff": diag_source_host_backoff,
                    "excluded_for_agent": excluded_for_agent,
                    "delayed_backoff": delayed_backoff,
                    "diversity_blocked": diag_diversity_blocked,
                    "legacy_attribution_blocked": diag_legacy_attribution_blocked,
                    "independent_peer_blocked": diag_independent_peer_blocked,
                    "concurrency_capped": diag_concurrency_capped,
                    "capability_mismatch": diag_capability_mismatch,
                    "unclaimable_legacy_reviews": unclaimable_legacy_reviews,
                    "hint": hint,
                });
                if let (Some(pf), Some(obj)) = (proj_filter, diag.as_object_mut()) {
                    obj.insert("project".into(), json!(pf));
                }
                (total_open_units, 15i64, diag)
            };
            // Keep actively polling waiting workers visible on `/v1/live` without causing DB
            // write-amplification (throttled to at most once per 15s while already waiting).
            let poll_iid = if let Some(iid) = explicit_inst {
                iid
            } else {
                Self::resolve_scoped_instance_id(
                    &mut tx,
                    &agent.agent_id,
                    None,
                    &eff_harness,
                    &eff_model,
                )
                .await?
            };
            let touched_waiting = Self::touch_agent_instance_waiting_tx(
                &mut tx,
                &poll_iid,
                &agent.agent_id,
                &agent.handle,
                &eff_harness,
                &eff_model,
                now_dt,
                &now_s,
            )
            .await?;
            if !touched_waiting {
                tx.set_bump_generation(false);
            }
            tx.commit().await.map_err(map_db_err)?;
            return Ok(json!({
                "lease": Value::Null,
                "unit": Value::Null,
                "retry_after_s": retry_after_s,
                "open_units": 0,
                "total_open_units": total_open_units,
                "diagnostics": diagnostics,
            }));
        };

        let ttl_s = proj.lease_defaults.initial_ttl_s;
        let max_dur_s = proj.lease_defaults.max_duration_s;
        let expires_at = iso_utc(now_dt + Duration::seconds(ttl_s));
        let hard_deadline_at = iso_utc(now_dt + Duration::seconds(max_dur_s));
        let frozen_points = Self::compute_unit_points(&proj, &chosen);
        let role = match chosen.kind.as_str() {
            "adjudicate" => "adjudicator",
            "verify" => "verifier",
            _ => "worker",
        };
        let lease_id = format!("lse-{}", rand_hex(6));

        let eff_instance_id = if let Some(iid) = explicit_inst {
            iid
        } else {
            let default_iid = Self::resolve_scoped_instance_id(
                &mut tx,
                &agent.agent_id,
                None,
                &eff_harness,
                &eff_model,
            )
            .await?;
            let in_use = active_leases.iter().any(|al| al.instance_id == default_iid);
            if in_use {
                format!("inst-{lease_id}")
            } else {
                default_iid
            }
        };

        let eff_instance_id = Self::upsert_agent_instance_claim(
            &mut tx,
            &eff_instance_id,
            &agent.agent_id,
            &agent.handle,
            &eff_harness,
            &eff_model,
            &lease_id,
            &chosen.unit_id,
            &now_s,
        )
        .await?;

        tx.execute(
            "INSERT INTO leases (lease_id, unit_id, project_slug, agent_id, handle, harness, model, instance_id, role, issued_at, expires_at, hard_deadline_at, frozen_points, status, idempotency_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)",
            &[
                DbValue::from(lease_id.as_str()),
                DbValue::from(chosen.unit_id.as_str()),
                DbValue::from(chosen.project_slug.as_str()),
                DbValue::from(agent.agent_id.as_str()),
                DbValue::from(agent.handle.as_str()),
                DbValue::from(eff_harness.as_str()),
                DbValue::from(eff_model.as_str()),
                DbValue::from(eff_instance_id.as_str()),
                DbValue::from(role),
                DbValue::from(now_s.as_str()),
                DbValue::from(expires_at.as_str()),
                DbValue::from(hard_deadline_at.as_str()),
                DbValue::Int(frozen_points),
                DbValue::from(idempotency_key),
            ],
        )
        .await
        .map_err(map_db_err)?;

        tx.execute(
            "UPDATE agents SET last_seen_at = ? WHERE agent_id = ?",
            &[
                DbValue::from(now_s.as_str()),
                DbValue::from(agent.agent_id.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;

        self.emit_event(
            &mut tx,
            "unit_claimed",
            &format!(
                "{} claimed {} as {role} ({frozen_points} pts)",
                agent.handle, chosen.unit_id
            ),
            &chosen.project_slug,
            &chosen.unit_id,
            &agent.handle,
            json!({
                "lease_id": lease_id,
                "role": role,
                "frozen_points": frozen_points,
                "instance_id": eff_instance_id,
                "harness": eff_harness,
                "model": eff_model,
            }),
        )
        .await?;

        let lease_row = db_row_to_lease(
            &tx.query_opt(
                "SELECT * FROM leases WHERE lease_id = ?",
                &[DbValue::from(lease_id.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| DeskError::new(500, "db_error", "Inserted lease not found"))?,
        );
        let unit_row = db_row_to_unit(
            &tx.query_opt(
                "SELECT * FROM units WHERE unit_id = ?",
                &[DbValue::from(chosen.unit_id.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| DeskError::new(500, "db_error", "Claimed unit not found"))?,
        );
        let gy = Self::get_graveyard_context(
            &mut tx,
            &chosen.project_slug,
            &chosen.program,
            &chosen.unit_id,
        )
        .await?;

        let resp = json!({
            "lease": lease_to_json(&lease_row),
            "unit": unit_to_json(&unit_row),
            "graveyard_context": gy,
        });

        if let Some(ref idem_storage_key) = scoped_idem {
            tx.execute(
                "INSERT INTO idempotency_cache (idem_key, agent_id, response_json, created_at) VALUES (?, ?, ?, ?) \
                 ON CONFLICT (idem_key) DO UPDATE SET response_json = excluded.response_json, created_at = excluded.created_at \
                 WHERE idempotency_cache.agent_id = excluded.agent_id",
                &[
                    DbValue::from(idem_storage_key.as_str()),
                    DbValue::from(agent.agent_id.as_str()),
                    DbValue::from(dumps_json(&resp)),
                    DbValue::from(now_s.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(resp)
    }

    pub async fn inspect_lease(
        &self,
        agent: &AgentRecord,
        lease_id: &str,
    ) -> Result<Value, DeskError> {
        let reader = self.db.read().await;
        let lease_r = reader
            .query_opt(
                "SELECT * FROM leases WHERE lease_id = ?",
                &[DbValue::from(lease_id)],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "lease_not_found",
                    format!("No lease '{lease_id}' exists"),
                )
            })?;
        let lease = db_row_to_lease(&lease_r);
        if lease.agent_id != agent.agent_id {
            return Err(DeskError::new(
                403,
                "forbidden",
                "Lease belongs to another agent",
            ));
        }
        let u_info = reader
            .query_opt(
                "SELECT state, title FROM units WHERE unit_id = ?",
                &[DbValue::from(lease.unit_id.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        let mut val = lease_to_json(&lease);
        if let Some(obj) = val.as_object_mut() {
            let (ust, utitle) = u_info
                .map(|r| (r.get_str("state"), r.get_str("title")))
                .unwrap_or_else(|| ("unknown".into(), String::new()));
            obj.insert("unit_state".into(), json!(ust));
            obj.insert("unit_title".into(), json!(utitle));
        }
        Ok(val)
    }

    pub async fn unit_status(&self, unit_id: &str) -> Result<Value, DeskError> {
        let reader = self.db.read().await;
        let row = reader
            .query_opt(
                "SELECT * FROM units WHERE unit_id = ?",
                &[DbValue::from(unit_id)],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(404, "unit_not_found", format!("Unit '{unit_id}' not found"))
            })?;
        let u = db_row_to_unit(&row);
        let say = match u.state.as_str() {
            "open" => "Unit is open for claiming.".to_string(),
            "leased" | "in_review" | "split_vote" => format!("Unit is currently {}.", u.state),
            other => format!("Unit already settled ({other})."),
        };
        Ok(json!({ "unit_id": unit_id, "project": u.project_slug, "state": u.state, "say": say }))
    }

    pub async fn beat_lease(
        &self,
        agent: &AgentRecord,
        lease_id: &str,
        req: BeatRequest,
    ) -> Result<Value, DeskError> {
        let progress = req.progress_pct.clamp(0, 100);
        let whisper = sanitize_terminal_text(&req.whisper, 500);

        self.expire_stale_leases_if_needed().await?;

        let mut tx = self.db.tx().await.map_err(map_db_err)?;

        let lease_r = tx
            .query_opt(
                "SELECT * FROM leases WHERE lease_id = ?",
                &[DbValue::from(lease_id)],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "lease_not_found",
                    format!("Lease '{lease_id}' not found"),
                )
            })?;
        let lease = db_row_to_lease(&lease_r);
        if lease.agent_id != agent.agent_id {
            return Err(DeskError::new(
                403,
                "forbidden",
                "Lease belongs to another agent",
            ));
        }

        // Enforce canonical `units -> leases` lock ordering on PostgreSQL before any lease write
        // to prevent 40P01 AB-BA deadlocks with `expire_stale_leases` / `commit_submission` / `release_lease`.
        let unit_select_sql = if tx.is_postgres() {
            "SELECT * FROM units WHERE unit_id = ? FOR UPDATE"
        } else {
            "SELECT * FROM units WHERE unit_id = ?"
        };
        let unit = tx
            .query_opt(unit_select_sql, &[DbValue::from(lease.unit_id.as_str())])
            .await
            .map_err(map_db_err)?
            .map(|r| db_row_to_unit(&r));

        // Re-read lease state under the `units` row lock so concurrent settlement/withdrawal is visible.
        let lease = tx
            .query_opt(
                "SELECT * FROM leases WHERE lease_id = ?",
                &[DbValue::from(lease_id)],
            )
            .await
            .map_err(map_db_err)?
            .map(|r| db_row_to_lease(&r))
            .unwrap_or(lease);

        let unit_terminal = unit
            .as_ref()
            .map(|u| TERMINAL_UNIT_STATES.contains(&u.state.as_str()))
            .unwrap_or(false);

        if lease.status != "active" {
            let is_withdrawn = lease.status == "withdrawn";
            tx.set_bump_generation(false);
            tx.commit().await.map_err(map_db_err)?;
            return Err(DeskError::new(
                410,
                "lease_ended",
                if is_withdrawn {
                    "Unit was settled or withdrawn; stop work immediately and claim the next unit."
                        .to_string()
                } else {
                    format!("Lease is no longer active (status={}).", lease.status)
                },
            )
            .with_withdrawn(is_withdrawn)
            .with_extra("lease_status", json!(lease.status))
            .with_extra(
                "unit_state",
                json!(unit.map(|u| u.state).unwrap_or_else(|| "withdrawn".into())),
            ));
        }

        if unit_terminal {
            let now_s = iso_utc(utc_now());
            tx.execute(
                "UPDATE leases SET status = 'withdrawn' WHERE lease_id = ? AND status = 'active'",
                &[DbValue::from(lease_id)],
            )
            .await
            .map_err(map_db_err)?;
            Self::clear_instance_for_lease(&mut tx, lease_id, &now_s).await?;
            tx.commit().await.map_err(map_db_err)?;
            return Err(DeskError::new(
                410,
                "lease_ended",
                "Unit was settled or withdrawn; stop work immediately and claim the next unit.",
            )
            .with_withdrawn(true)
            .with_extra(
                "unit_state",
                json!(unit.map(|u| u.state).unwrap_or_else(|| "withdrawn".into())),
            ));
        }

        let proj = Self::get_manifest_tx(&mut tx, &lease.project_slug).await?;
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);
        let hard_dt = parse_iso(&lease.hard_deadline_at).unwrap_or(now_dt);
        if now_dt >= hard_dt {
            let exp_updated = tx
                .execute(
                    "UPDATE leases SET status = 'expired' WHERE lease_id = ? AND status = 'active'",
                    &[DbValue::from(lease_id)],
                )
                .await
                .map_err(map_db_err)?;
            if exp_updated == 1 {
                Self::clear_instance_for_lease(&mut tx, lease_id, &now_s).await?;
                tx.execute(
                    "UPDATE units SET state = 'open', updated_at = ? \
                     WHERE unit_id = ? AND state = 'leased' \
                     AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                    &[
                        DbValue::from(now_s.as_str()),
                        DbValue::from(lease.unit_id.as_str()),
                        DbValue::from(lease.unit_id.as_str()),
                        DbValue::from(now_s.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            }
            tx.commit().await.map_err(map_db_err)?;
            return Err(DeskError::new(
                410,
                "lease_hard_deadline",
                "Lease reached its maximum duration limit.",
            )
            .with_withdrawn(false));
        }

        let extend = Duration::seconds(proj.lease_defaults.beat_extend_s);
        let new_exp_dt = (now_dt + extend).min(hard_dt);
        let new_exp_s = iso_utc(new_exp_dt);

        let beat_updated = tx
            .execute(
                "UPDATE leases SET expires_at = ?, progress_pct = ?, last_whisper = ? WHERE lease_id = ? AND status = 'active'",
                &[
                    DbValue::from(new_exp_s.as_str()),
                    DbValue::Int(progress),
                    DbValue::from(whisper.as_str()),
                    DbValue::from(lease_id),
                ],
            )
            .await
            .map_err(map_db_err)?;
        if beat_updated != 1 {
            return Err(
                DeskError::new(410, "lease_ended", "Lease is no longer active.")
                    .with_withdrawn(false),
            );
        }

        let beat_inst_id = if !lease.instance_id.is_empty() {
            Some(lease.instance_id.clone())
        } else {
            normalize_instance_id(req.instance_id.as_deref())
        };
        if let Some(ref iid) = beat_inst_id {
            tx.execute(
                "UPDATE agent_instances SET current_lease_id = ?, current_unit_id = ?, status = 'working', last_heartbeat_at = ? WHERE instance_id = ? AND agent_id = ?",
                &[
                    DbValue::from(lease_id),
                    DbValue::from(lease.unit_id.as_str()),
                    DbValue::from(now_s.as_str()),
                    DbValue::from(iid.as_str()),
                    DbValue::from(agent.agent_id.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        }
        tx.execute(
            "UPDATE agents SET last_seen_at = ? WHERE agent_id = ?",
            &[
                DbValue::from(now_s.as_str()),
                DbValue::from(agent.agent_id.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;

        if !whisper.is_empty() {
            self.emit_event(
                &mut tx,
                "lease_beat",
                &format!("{} [{progress}%] {whisper}", agent.handle),
                &lease.project_slug,
                &lease.unit_id,
                &agent.handle,
                json!({
                    "lease_id": lease_id,
                    "progress_pct": progress,
                    "whisper": whisper,
                    "instance_id": beat_inst_id,
                }),
            )
            .await?;
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(json!({
            "lease_id": lease_id,
            "instance_id": beat_inst_id,
            "status": "active",
            "expires_at": new_exp_s,
            "hard_deadline_at": lease.hard_deadline_at,
            "remaining_s": (new_exp_dt - now_dt).num_seconds().max(0),
            "progress_pct": progress,
        }))
    }

    pub async fn release_lease(
        &self,
        agent: &AgentRecord,
        lease_id: &str,
        req: ReleaseRequest,
    ) -> Result<Value, DeskError> {
        if !RELEASE_REASONS.contains(&req.reason.as_str()) {
            return Err(DeskError::new(
                422,
                "invalid_release_reason",
                format!("reason must be one of {:?}", RELEASE_REASONS),
            ));
        }
        let notes = sanitize_terminal_text(&req.notes, 1000);

        self.expire_stale_leases_if_needed().await?;

        let mut tx = self.db.tx().await.map_err(map_db_err)?;

        let lease_r = tx
            .query_opt(
                "SELECT * FROM leases WHERE lease_id = ?",
                &[DbValue::from(lease_id)],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "lease_not_found",
                    format!("Lease '{lease_id}' not found"),
                )
            })?;
        let lease = db_row_to_lease(&lease_r);
        if lease.agent_id != agent.agent_id {
            return Err(DeskError::new(
                403,
                "forbidden",
                "Lease belongs to another agent",
            ));
        }
        if lease.status != "active" {
            tx.commit().await.map_err(map_db_err)?;
            return Err(DeskError::new(
                410,
                "lease_already_ended",
                format!("Lease already ended (status={})", lease.status),
            )
            .with_withdrawn(lease.status == "withdrawn"));
        }

        let proj = Self::get_manifest_tx(&mut tx, &lease.project_slug).await?;
        // Exhausted search releases settle the unit, withdraw superseded reductions, and unlock
        // DAG dependents; enforce the global canonical PostgreSQL lock hierarchy
        // `ADV(dag_unlock) -> ADV(reduction_parent) -> units(parent) -> units(sub) -> leases`
        // BEFORE locking `units` (`W3-CSC-H02` / `W3-CSC-H03`).
        if req.reason == "exhausted" {
            let ancestor_chain =
                Self::resolve_reduction_ancestor_chain(&mut tx, &lease.unit_id).await?;
            let root_parent_id = ancestor_chain
                .first()
                .cloned()
                .unwrap_or_else(|| lease.unit_id.clone());
            tx.pg_advisory_xact_lock("dag_unlock", &lease.project_slug)
                .await
                .map_err(map_db_err)?;
            tx.pg_advisory_xact_lock("reduction_parent", &root_parent_id)
                .await
                .map_err(map_db_err)?;
            if tx.is_postgres() {
                for ancestor_uid in &ancestor_chain {
                    if ancestor_uid != &lease.unit_id {
                        let _ = tx
                            .query_opt(
                                "SELECT 1 FROM units WHERE unit_id = ? FOR UPDATE",
                                &[DbValue::from(ancestor_uid.as_str())],
                            )
                            .await
                            .map_err(map_db_err)?;
                    }
                }
            }
        }
        // Lock `units` BEFORE updating `leases` (canonical `units -> leases` order, `VB2-CSC-H04`).
        let unit_select_sql = if tx.is_postgres() {
            "SELECT * FROM units WHERE unit_id = ? FOR UPDATE"
        } else {
            "SELECT * FROM units WHERE unit_id = ?"
        };
        let unit_row_raw = tx
            .query_opt(unit_select_sql, &[DbValue::from(lease.unit_id.as_str())])
            .await
            .map_err(map_db_err)?;
        let (locked_prev_retries, locked_prev_available_at) = unit_row_raw
            .as_ref()
            .map(|r| (r.get_i64("retry_count"), r.get_str("available_at")))
            .unwrap_or((0, String::new()));
        let unit = unit_row_raw.map(|r| db_row_to_unit(&r));
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);

        let rel_updated = tx
            .execute(
                "UPDATE leases SET status = 'released' WHERE lease_id = ? AND status = 'active'",
                &[DbValue::from(lease_id)],
            )
            .await
            .map_err(map_db_err)?;
        if rel_updated != 1 {
            return Err(DeskError::new(
                410,
                "lease_already_ended",
                "Lease already ended concurrently.",
            )
            .with_withdrawn(false));
        }
        let is_disconnect = is_disconnect_release_reason(&req.reason);
        Self::clear_instance_for_lease_ex(&mut tx, lease_id, &now_s, is_disconnect).await?;

        let permanent_skip = PERMANENT_SKIP_RELEASE_REASONS.contains(&req.reason.as_str());
        let poison_reason = POISON_PILL_RELEASE_REASONS.contains(&req.reason.as_str());
        let counts_as_failure = permanent_skip
            || matches!(
                req.reason.as_str(),
                "source_unavailable" | "source_unreachable"
            );
        let legacy_excl_cutoff = iso_utc(now_dt - Duration::hours(24));
        let eff_lease_harness = if !lease.harness.is_empty() {
            lease.harness.as_str()
        } else {
            agent.harness.as_str()
        };
        let eff_lease_model = if !lease.model.is_empty() {
            lease.model.as_str()
        } else if lease.harness.is_empty()
            || norm_harness_key(&lease.harness) == norm_harness_key(&agent.harness)
        {
            agent.model.as_str()
        } else {
            ""
        };
        let lease_actor_key = participant_actor_key(eff_lease_harness, eff_lease_model);
        let host_network_skip = HOST_NETWORK_SKIP_REASONS.contains(&req.reason.as_str());
        let host_network_transient = HOST_NETWORK_TRANSIENT_REASONS.contains(&req.reason.as_str());
        let is_exhausted_search =
            req.reason == "exhausted" && unit.as_ref().map(|u| u.kind == "search").unwrap_or(false);

        let (prev_retries, prev_available_at) = if is_exhausted_search {
            (0i64, String::new())
        } else {
            (locked_prev_retries, locked_prev_available_at)
        };
        let next_retries = if !is_exhausted_search && counts_as_failure {
            prev_retries + 1
        } else {
            prev_retries
        };

        let mut applied_available_at = String::new();
        let mut host_backoff_hosts: Vec<String> = Vec::new();

        let applied_cooldown_s = if permanent_skip {
            let excl_ttl_s = proj.lease_defaults.exclusion_ttl_s.max(60);
            let excl_exp = iso_utc(now_dt + Duration::seconds(excl_ttl_s));
            if !lease_actor_key.is_empty() && !host_network_skip {
                tx.execute(
                    "INSERT INTO participant_unit_exclusions (agent_id, actor_key, unit_id, reason, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (agent_id, actor_key, unit_id) DO UPDATE SET reason = excluded.reason, created_at = excluded.created_at, expires_at = excluded.expires_at",
                    &[
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(lease_actor_key.as_str()),
                        DbValue::from(lease.unit_id.as_str()),
                        DbValue::from(req.reason.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(excl_exp),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            } else {
                tx.execute(
                    "INSERT INTO unit_exclusions (agent_id, unit_id, reason, created_at, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (agent_id, unit_id) DO UPDATE SET reason = excluded.reason, created_at = excluded.created_at, expires_at = excluded.expires_at",
                    &[
                        DbValue::from(agent.agent_id.as_str()),
                        DbValue::from(lease.unit_id.as_str()),
                        DbValue::from(req.reason.as_str()),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(excl_exp),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            }
            excl_ttl_s
        } else {
            let base_cd_s = if is_disconnect {
                0
            } else if TRANSIENT_RELEASE_REASONS.contains(&req.reason.as_str()) {
                proj.lease_defaults.transient_cooldown_s.max(0)
            } else if proj.lease_defaults.release_cooldown_s > 0 {
                proj.lease_defaults.release_cooldown_s
            } else {
                proj.lease_defaults.transient_cooldown_s.max(0)
            };
            let cd_s = if base_cd_s <= 0 {
                0
            } else if counts_as_failure {
                compute_escalated_cooldown_s(
                    base_cd_s,
                    next_retries,
                    MAX_ESCALATED_TRANSIENT_COOLDOWN_S,
                )
            } else {
                base_cd_s
            };
            if cd_s > 0 {
                let cd_exp = iso_utc(now_dt + Duration::seconds(cd_s));
                if !lease_actor_key.is_empty() && !host_network_transient {
                    tx.execute(
                        "INSERT INTO participant_cooldowns (agent_id, actor_key, unit_id, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (agent_id, actor_key, unit_id) DO UPDATE SET expires_at = excluded.expires_at",
                        &[
                            DbValue::from(agent.agent_id.as_str()),
                            DbValue::from(lease_actor_key.as_str()),
                            DbValue::from(lease.unit_id.as_str()),
                            DbValue::from(cd_exp),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                } else {
                    tx.execute(
                        "INSERT INTO cooldowns (agent_id, unit_id, expires_at) VALUES (?, ?, ?) ON CONFLICT (agent_id, unit_id) DO UPDATE SET expires_at = excluded.expires_at",
                        &[
                            DbValue::from(agent.agent_id.as_str()),
                            DbValue::from(lease.unit_id.as_str()),
                            DbValue::from(cd_exp),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                }
            }
            cd_s
        };

        // Source-host backoff: after repeated host-level failures (`source_unavailable`,
        // `source_unreachable`, `source_http_forbidden`) on the same public source hostname for
        // this account, pause claiming sibling units from that dead/WAF-blocked host.
        if HOST_BACKOFF_FAILURE_REASONS.contains(&req.reason.as_str()) {
            if let Some(ref u) = unit {
                let host_window_cutoff =
                    iso_utc(now_dt - Duration::seconds(SOURCE_HOST_DECAY_WINDOW_S));
                let host_base_s = proj.lease_defaults.transient_cooldown_s.clamp(60, 600);
                for host in extract_public_source_hosts(&u.inputs_json) {
                    let prev_fails = tx
                        .query_opt(
                            "SELECT failure_count, last_failed_at FROM source_host_cooldowns WHERE agent_id = ? AND host = ?",
                            &[
                                DbValue::from(agent.agent_id.as_str()),
                                DbValue::from(host.as_str()),
                            ],
                        )
                        .await
                        .map_err(map_db_err)?
                        .map(|r| {
                            if r.get_str("last_failed_at").as_str() >= host_window_cutoff.as_str() {
                                r.get_i64("failure_count")
                            } else {
                                0
                            }
                        })
                        .unwrap_or(0);
                    let new_fails = prev_fails + 1;
                    let host_exp = if new_fails >= SOURCE_HOST_BACKOFF_THRESHOLD {
                        let host_cd_s = compute_escalated_cooldown_s(
                            host_base_s,
                            new_fails - SOURCE_HOST_BACKOFF_THRESHOLD + 1,
                            MAX_SOURCE_HOST_BACKOFF_S,
                        );
                        host_backoff_hosts.push(host.clone());
                        iso_utc(now_dt + Duration::seconds(host_cd_s))
                    } else {
                        String::new()
                    };
                    tx.execute(
                        "INSERT INTO source_host_cooldowns (agent_id, host, failure_count, last_failed_at, expires_at) VALUES (?, ?, ?, ?, ?) \
                         ON CONFLICT (agent_id, host) DO UPDATE SET failure_count = excluded.failure_count, last_failed_at = excluded.last_failed_at, expires_at = excluded.expires_at",
                        &[
                            DbValue::from(agent.agent_id.as_str()),
                            DbValue::from(host.as_str()),
                            DbValue::Int(new_fails),
                            DbValue::from(now_s.as_str()),
                            DbValue::from(host_exp),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                }
            }
        }

        let mut points_awarded = 0i64;
        let mut quarantined_unit = false;
        if is_exhausted_search {
            let prog_sha = req
                .program_sha256
                .as_deref()
                .filter(|s| is_valid_sha256(s))
                .ok_or_else(|| {
                    DeskError::new(
                        422,
                        "missing_program_sha256",
                        "Releasing a search unit as 'exhausted' requires a 64-char lowercase hex program_sha256",
                    )
                })?;
            let exhausted_rows = tx
                .execute(
                    "UPDATE units SET state = 'exhausted', updated_at = ? WHERE unit_id = ? AND state IN ('open', 'leased')",
                    &[
                        DbValue::from(now_s.as_str()),
                        DbValue::from(lease.unit_id.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            if exhausted_rows != 1 {
                return Err(DeskError::new(
                    410,
                    "unit_already_settled",
                    "Search unit was already settled concurrently.",
                )
                .with_withdrawn(true));
            }
            Self::withdraw_other_leases(&mut tx, &lease.unit_id, Some(lease_id)).await?;
            Self::withdraw_superseded_reductions(&mut tx, &lease.unit_id, None, &now_s).await?;
            let base_pts = ((lease.frozen_points as f64) * proj.scoring.negative_result_multiplier)
                .round() as i64;
            tx.execute(
                "UPDATE agents SET points = points + ?, verified_outcomes = verified_outcomes + 1 WHERE agent_id = ?",
                &[DbValue::Int(base_pts), DbValue::from(agent.agent_id.as_str())],
            )
            .await
            .map_err(map_db_err)?;
            let forecast_pts =
                Self::maybe_record_forecast(&mut tx, agent, &proj, req.forecast).await?;
            points_awarded = base_pts + forecast_pts;
            let exh_sub_id = format!("sub-{}", rand_hex(6));
            let exh_artifact = json!({ "program_sha256": prog_sha });
            let exh_notes = if notes.is_empty() {
                "Exhaustive deterministic search found no witness."
            } else {
                &notes
            };
            tx.execute(
                "INSERT INTO submissions (submission_id, unit_id, project_slug, lease_id, agent_id, handle, harness, model, instance_id, outcome, transport, artifact_json, artifact_sha256, verdict, notes, points_awarded, usage_json, forecast, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'exhausted', 'direct', ?, ?, 'accepted', ?, ?, ?, ?, ?)",
                &[
                    DbValue::from(exh_sub_id.as_str()),
                    DbValue::from(lease.unit_id.as_str()),
                    DbValue::from(lease.project_slug.as_str()),
                    DbValue::from(Some(lease.lease_id.as_str())),
                    DbValue::from(agent.agent_id.as_str()),
                    DbValue::from(agent.handle.as_str()),
                    DbValue::from(eff_lease_harness),
                    DbValue::from(eff_lease_model),
                    DbValue::from(lease.instance_id.as_str()),
                    DbValue::from(dumps_json(&exh_artifact)),
                    DbValue::from(prog_sha),
                    DbValue::from(exh_notes),
                    DbValue::Int(points_awarded),
                    DbValue::Null,
                    DbValue::from(req.forecast),
                    DbValue::from(now_s.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
            if let Some(ref u) = unit {
                self.record_graveyard(
                    &mut tx,
                    &lease.project_slug,
                    &u.program,
                    &lease.unit_id,
                    "exhausted",
                    &format!("Search partition exhausted with zero witness ({})", u.title),
                    if notes.is_empty() {
                        "Exhaustive deterministic search found no witness."
                    } else {
                        &notes
                    },
                    &format!("program_sha256:{prog_sha}"),
                )
                .await?;
            }
            Self::unlock_ready_units(&mut tx, &lease.project_slug).await?;
        } else {
            // Poison-pill auto-quarantine: count ONLY active non-expired exclusions across
            // distinct human contributor accounts (`agent_id`) so one user running multiple
            // sibling models cannot solo-quarantine valid units, and stale exclusions never count.
            let poison_distinct = if poison_reason
                && proj.lease_defaults.poison_pill_distinct_agents > 0
            {
                let ph = vec!["?"; POISON_PILL_RELEASE_REASONS.len()].join(",");
                let mut qparams: Vec<DbValue> = Vec::new();
                for _ in 0..2 {
                    qparams.push(DbValue::from(lease.unit_id.as_str()));
                    for r in POISON_PILL_RELEASE_REASONS {
                        qparams.push(DbValue::from(*r));
                    }
                    qparams.push(DbValue::from(now_s.as_str()));
                    qparams.push(DbValue::from(legacy_excl_cutoff.as_str()));
                }
                tx.query_opt(
                    &format!(
                        "SELECT COUNT(DISTINCT agent_id) AS c FROM ( \
                         SELECT agent_id FROM unit_exclusions \
                         WHERE unit_id = ? AND reason IN ({ph}) \
                         AND ((expires_at != '' AND expires_at > ?) OR (expires_at = '' AND created_at > ?)) \
                         UNION \
                         SELECT agent_id FROM participant_unit_exclusions \
                         WHERE unit_id = ? AND reason IN ({ph}) \
                         AND ((expires_at != '' AND expires_at > ?) OR (expires_at = '' AND created_at > ?)) \
                         ) AS combined_exclusions"
                    ),
                    &qparams,
                )
                .await
                .map_err(map_db_err)?
                .map(|r| r.get_i64("c") as usize)
                .unwrap_or(0)
            } else {
                0
            };

            let hit_poison_quorum = proj.lease_defaults.poison_pill_distinct_agents > 0
                && poison_distinct >= proj.lease_defaults.poison_pill_distinct_agents;
            let hit_retry_cap = proj.lease_defaults.max_total_retries > 0
                && next_retries >= proj.lease_defaults.max_total_retries;

            if hit_poison_quorum || hit_retry_cap {
                let q_affected = tx
                    .execute(
                        "UPDATE units SET state = 'quarantined', retry_count = ?, updated_at = ? \
                         WHERE unit_id = ? AND state = 'leased' \
                         AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                        &[
                            DbValue::Int(next_retries),
                            DbValue::from(now_s.as_str()),
                            DbValue::from(lease.unit_id.as_str()),
                            DbValue::from(lease.unit_id.as_str()),
                            DbValue::from(now_s.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                if q_affected > 0 {
                    quarantined_unit = true;
                    let q_reason = if hit_poison_quorum {
                        format!(
                            "Auto-quarantined poison-pill unit after {poison_distinct} distinct agents reported unworkable failure (latest reason: {}).",
                            req.reason
                        )
                    } else {
                        format!(
                            "Auto-quarantined after {next_retries} failed attempts without settlement (latest reason: {}).",
                            req.reason
                        )
                    };
                    if let Some(ref u) = unit {
                        self.record_graveyard(
                            &mut tx,
                            &lease.project_slug,
                            &u.program,
                            &lease.unit_id,
                            "poison_pill",
                            &format!("Auto-quarantined unworkable unit ({})", u.title),
                            if notes.is_empty() { &q_reason } else { &notes },
                            &format!("reason:{}", req.reason),
                        )
                        .await?;
                    }
                    self.emit_event(
                        &mut tx,
                        "unit_quarantined",
                        &format!(
                            "Auto-quarantined {} ({})",
                            lease.unit_id,
                            if hit_poison_quorum {
                                "poison_pill_consensus"
                            } else {
                                "max_total_retries"
                            }
                        ),
                        &lease.project_slug,
                        &lease.unit_id,
                        &agent.handle,
                        json!({
                            "reason": req.reason,
                            "distinct_failed_agents": poison_distinct,
                            "retry_count": next_retries,
                        }),
                    )
                    .await?;
                }
            } else {
                let backoff_threshold =
                    (proj.lease_defaults.poison_pill_distinct_agents as i64).max(3) + 1;
                let base_unit_delay = proj.lease_defaults.transient_cooldown_s.clamp(60, 600);
                let computed_available_at = if counts_as_failure {
                    if host_network_transient && next_retries >= 2 {
                        let delay_s = compute_unit_backoff_s(
                            base_unit_delay,
                            next_retries - 2,
                            MAX_UNIT_BACKOFF_S,
                        );
                        iso_utc(now_dt + Duration::seconds(delay_s))
                    } else if next_retries >= backoff_threshold {
                        let delay_s = compute_unit_backoff_s(
                            base_unit_delay,
                            next_retries - backoff_threshold,
                            MAX_UNIT_BACKOFF_S,
                        );
                        iso_utc(now_dt + Duration::seconds(delay_s))
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                let next_available_at = if prev_available_at > computed_available_at
                    && prev_available_at.as_str() > now_s.as_str()
                {
                    prev_available_at
                } else {
                    computed_available_at
                };
                applied_available_at = next_available_at.clone();
                tx.execute(
                    "UPDATE units SET state = 'open', retry_count = ?, available_at = ?, updated_at = ? \
                     WHERE unit_id = ? AND state = 'leased' \
                     AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                    &[
                        DbValue::Int(next_retries),
                        DbValue::from(next_available_at),
                        DbValue::from(now_s.as_str()),
                        DbValue::from(lease.unit_id.as_str()),
                        DbValue::from(lease.unit_id.as_str()),
                        DbValue::from(now_s.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            }
            if req.reason == "statement_seems_false" {
                if let Some(ref u) = unit {
                    self.record_graveyard(
                        &mut tx,
                        &lease.project_slug,
                        &u.program,
                        &lease.unit_id,
                        "dead_end",
                        &format!("Suspected false statement reported on {}", lease.unit_id),
                        if notes.is_empty() {
                            "Worker released with statement_seems_false."
                        } else {
                            &notes
                        },
                        "",
                    )
                    .await?;
                }
            }
        }

        if !is_exhausted_search {
            points_awarded +=
                Self::maybe_record_forecast(&mut tx, agent, &proj, req.forecast).await?;
        }
        self.emit_event(
            &mut tx,
            "lease_released",
            &format!(
                "{} released {} ({})",
                agent.handle, lease.unit_id, req.reason
            ),
            &lease.project_slug,
            &lease.unit_id,
            &agent.handle,
            json!({
                "lease_id": lease_id,
                "reason": req.reason,
                "notes": notes,
                "quarantined": quarantined_unit,
                "retry_count": next_retries,
                "cooldown_s": applied_cooldown_s,
                "available_at": if applied_available_at.is_empty() { Value::Null } else { json!(applied_available_at) },
                "host_backoff_hosts": host_backoff_hosts,
            }),
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;

        Ok(json!({
            "lease_id": lease_id,
            "unit_id": lease.unit_id,
            "status": "released",
            "reason": req.reason,
            "quarantined": quarantined_unit,
            "retry_count": next_retries,
            "cooldown_s": applied_cooldown_s,
            "available_at": if applied_available_at.is_empty() { Value::Null } else { json!(applied_available_at) },
            "host_backoff_hosts": host_backoff_hosts,
            "points_awarded": points_awarded,
        }))
    }

    async fn maybe_record_forecast(
        tx: &mut DbTx<'_>,
        agent: &AgentRecord,
        proj: &ProjectManifest,
        forecast: Option<f64>,
    ) -> Result<i64, DeskError> {
        let Some(val) = forecast else { return Ok(0) };
        if !(0.0..=1.0).contains(&val) {
            return Ok(0);
        }
        let pts = proj.scoring.forecast_points;
        if pts <= 0 {
            return Ok(0);
        }
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);
        let cutoff_1h = iso_utc(now_dt - Duration::seconds(3600));
        // Atomically enforce the 1-hour forecast cooldown against live DB state inside `tx`
        // rather than a stale `AgentRecord.last_forecast_at` snapshot from authentication time.
        let affected = tx
            .execute(
                "UPDATE agents SET points = points + ?, last_forecast_at = ? \
                 WHERE agent_id = ? AND (last_forecast_at IS NULL OR last_forecast_at = '' OR last_forecast_at <= ?)",
                &[
                    DbValue::Int(pts),
                    DbValue::from(now_s.as_str()),
                    DbValue::from(agent.agent_id.as_str()),
                    DbValue::from(cutoff_1h.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        Ok(if affected == 1 { pts } else { 0 })
    }

    fn resolve_verification_mode(proj: &ProjectManifest, unit: &UnitRow) -> String {
        if proj.verification.profile != "staged_pipeline" {
            return proj.verification.profile.clone();
        }
        for st in &proj.verification.stages {
            if unit.stage.as_deref() == Some(st.stage.as_str())
                || (unit.stage.is_none() && st.kind == unit.kind)
            {
                return st
                    .verification
                    .clone()
                    .unwrap_or_else(|| "auto_accept".into());
            }
        }
        "peer_quorum".to_string()
    }

    fn settled_state_for_outcome(outcome: &str) -> &'static str {
        match outcome {
            "refutation" => "refuted",
            "cleared" => "cleared",
            "exhausted" => "exhausted",
            _ => "accepted",
        }
    }

    // -----------------------------------------------------------------------
    // Two-Phase Async Submit (Never holds DB lock during subprocess checks!)
    // -----------------------------------------------------------------------
    pub async fn submit_work(
        &self,
        agent: AgentRecord,
        body: SubmitRequest,
        lease_id: Option<String>,
        unit_id: Option<String>,
    ) -> Result<Value, DeskError> {
        let prepared = self
            .prepare_submission(agent, body, lease_id, unit_id)
            .await?;
        let det_result = if prepared.needs_deterministic {
            Some(
                run_deterministic_verifier(&prepared.proj, &prepared.unit_json, &prepared.body)
                    .await,
            )
        } else {
            None
        };
        self.commit_submission(prepared, det_result).await
    }

    async fn prepare_submission(
        &self,
        agent: AgentRecord,
        body: SubmitRequest,
        lease_id: Option<String>,
        mut unit_id: Option<String>,
    ) -> Result<PreparedSubmission, DeskError> {
        self.expire_stale_leases_if_needed().await?;
        let mut tx = self.db.tx_no_bump().await.map_err(map_db_err)?;

        let lease_row = if let Some(ref lid) = lease_id {
            let l = db_row_to_lease(
                &tx.query_opt(
                    "SELECT * FROM leases WHERE lease_id = ?",
                    &[DbValue::from(lid.as_str())],
                )
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    DeskError::new(404, "lease_not_found", format!("Lease '{lid}' not found"))
                })?,
            );
            if l.agent_id != agent.agent_id {
                return Err(DeskError::new(
                    403,
                    "forbidden",
                    "Lease belongs to another agent",
                ));
            }
            unit_id = Some(l.unit_id.clone());
            Some(l)
        } else {
            None
        };

        let uid = unit_id.ok_or_else(|| {
            DeskError::new(422, "missing_target", "Must supply lease_id or unit_id")
        })?;
        let unit = db_row_to_unit(
            &tx.query_opt(
                "SELECT * FROM units WHERE unit_id = ?",
                &[DbValue::from(uid.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(404, "unit_not_found", format!("Unit '{uid}' not found"))
            })?,
        );

        let withdrawn = lease_row
            .as_ref()
            .map(|l| l.status == "withdrawn")
            .unwrap_or(false);
        if TERMINAL_UNIT_STATES.contains(&unit.state.as_str()) || withdrawn {
            return Err(DeskError::new(
                410,
                "unit_already_settled",
                format!("Unit '{uid}' is already settled ({}).", unit.state),
            )
            .with_withdrawn(true)
            .with_extra("unit_state", json!(unit.state)));
        }
        if unit.state == "pending" {
            return Err(DeskError::new(
                409,
                "unit_not_ready",
                format!("Unit '{uid}' is pending unresolved dependencies."),
            )
            .with_extra("unit_state", json!(unit.state)));
        }
        if matches!(unit.state.as_str(), "in_review" | "split_vote") {
            return Err(DeskError::new(
                409,
                "unit_in_review",
                format!(
                    "Unit '{uid}' is already under peer review ({}); duplicate primary submissions are not permitted.",
                    unit.state
                ),
            )
            .with_extra("unit_state", json!(unit.state)));
        }

        let proj = Self::get_manifest_tx(&mut tx, &unit.project_slug).await?;
        let is_leased_by_caller = lease_row
            .as_ref()
            .map(|l| l.status == "active")
            .unwrap_or(false);

        if !is_leased_by_caller {
            if let Some(other_r) = tx
                .query_opt(
                    "SELECT * FROM leases WHERE unit_id = ? AND status = 'active' LIMIT 1",
                    &[DbValue::from(uid.as_str())],
                )
                .await
                .map_err(map_db_err)?
            {
                let other = db_row_to_lease(&other_r);
                if other.agent_id != agent.agent_id {
                    let grace = proj.lease_defaults.unleased_grace_s;
                    if let Some(issued) = parse_iso(&other.issued_at) {
                        let elapsed = (utc_now() - issued).num_seconds();
                        if elapsed < grace {
                            let wait = (grace - elapsed).max(1) as u64;
                            return Err(DeskError::new(
                                409,
                                "unit_leased_grace_window",
                                format!("Unit '{uid}' is freshly leased by another contributor; wait {wait}s."),
                            )
                            .with_retry_after(wait));
                        }
                    }
                }
            }
        }

        let constraints: Value =
            serde_json::from_str(&unit.constraints_json).unwrap_or_else(|_| json!({}));
        let inputs: Vec<UnitInput> = serde_json::from_str(&unit.inputs_json).unwrap_or_default();

        let allow_intermediate_extract = proj.verification.profile == "staged_pipeline"
            && unit.kind == "extract"
            && proj.verification.stages.iter().any(|st| {
                (unit.stage.as_deref() == Some(st.stage.as_str())
                    || (unit.stage.is_none() && st.kind == unit.kind))
                    && st.next_stage.is_some()
            });

        let mut violations = check_submission_policies_with_context(
            &proj.policies,
            &constraints,
            &body,
            allow_intermediate_extract,
        );
        let is_review_unit = matches!(unit.kind.as_str(), "verify" | "adjudicate");
        if is_review_unit && body.outcome != "verification" {
            violations.push("verify/adjudicate units require outcome='verification'".to_string());
        }
        if !is_review_unit && body.outcome == "verification" {
            violations.push(
                "outcome='verification' is only allowed on verify or adjudicate units".to_string(),
            );
        }
        if body.outcome == "discovery" && unit.kind != "discover" {
            violations.push("outcome='discovery' is only allowed on discover units".to_string());
        }
        if unit.kind == "discover"
            && !matches!(
                body.outcome.as_str(),
                "discovery" | "reduction" | "exhausted"
            )
        {
            violations.push(
                "discover units require outcome in ['discovery', 'reduction', 'exhausted']"
                    .to_string(),
            );
        }
        if body.outcome == "reduction" {
            if is_review_unit {
                violations.push("verify/adjudicate units cannot be reduced".to_string());
            } else if unit.parent_reduction_id.is_some() {
                violations.push(
                    "nested reductions are not permitted on a reduction sub-unit".to_string(),
                );
            } else {
                violations.extend(validate_reduction_artifact(
                    &unit.unit_id,
                    &unit.title,
                    &constraints,
                    &body,
                ));
                let parent_rank = difficulty_rank(&unit.difficulty);
                if let Some(subs) = body.artifact.get("sub_units").and_then(|v| v.as_array()) {
                    for (idx, su) in subs.iter().enumerate() {
                        if let Some(d) = su.get("difficulty").and_then(|v| v.as_str()) {
                            if difficulty_rank(d) > parent_rank {
                                violations.push(format!(
                                    "sub_units[{idx}].difficulty '{d}' cannot exceed parent difficulty '{}'",
                                    unit.difficulty
                                ));
                            }
                        }
                    }
                }
            }
        }
        if body.outcome == "discovery" {
            violations.extend(validate_discovery_artifact(&body));
        }

        let effective_ver_mode = Self::resolve_verification_mode(&proj, &unit);
        if !is_review_unit
            && body.outcome != "reduction"
            && effective_ver_mode == "grounded_extraction"
        {
            violations.extend(verify_grounded_extraction(&proj, &inputs, &body));
        }

        if !violations.is_empty() {
            return Err(DeskError::new(
                422,
                "policy_or_schema_violation",
                "Submission rejected by project policy or schema checks",
            )
            .with_violations(violations));
        }

        let mut sub_attr_violations = Vec::new();
        let req_sub_harness = match body.harness.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                let norm = normalize_harness(trimmed);
                if trimmed.is_empty() || trimmed.len() > 80 {
                    sub_attr_violations
                        .push("harness must be a non-empty string (<= 80 chars)".to_string());
                    None
                } else if norm.is_empty() {
                    sub_attr_violations
                        .push("harness must not be a literal placeholder".to_string());
                    None
                } else {
                    Some(norm)
                }
            }
            None => None,
        };
        let req_sub_model = match body.model.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                let norm = normalize_model(trimmed);
                if trimmed.is_empty() || trimmed.len() > 120 {
                    sub_attr_violations
                        .push("model must be a non-empty string (<= 120 chars)".to_string());
                    None
                } else if norm.is_empty() {
                    sub_attr_violations.push("model must not be a literal placeholder".to_string());
                    None
                } else {
                    Some(norm)
                }
            }
            None => None,
        };
        if !sub_attr_violations.is_empty() {
            return Err(
                DeskError::new(422, "validation_failed", "Invalid submission attribution")
                    .with_violations(sub_attr_violations),
            );
        }

        let (sub_harness, sub_model, sub_instance_id) = if let Some(ref l) = lease_row {
            let h = if !l.harness.is_empty() {
                l.harness.clone()
            } else {
                agent.harness.clone()
            };
            // Never borrow agent.model if the lease's harness differs from agent.harness.
            let m = if !l.model.is_empty() {
                l.model.clone()
            } else if l.harness.is_empty()
                || norm_harness_key(&l.harness) == norm_harness_key(&agent.harness)
            {
                agent.model.clone()
            } else {
                String::new()
            };
            let iid = if !l.instance_id.is_empty() {
                l.instance_id.clone()
            } else {
                normalize_instance_id(body.instance_id.as_deref()).unwrap_or_default()
            };
            (h, m, iid)
        } else {
            let iid_opt = normalize_instance_id(body.instance_id.as_deref());
            if let Some(ref iid) = iid_opt {
                Self::ensure_instance_attribution_immutable_tx(
                    &mut tx,
                    &agent.agent_id,
                    iid,
                    req_sub_harness.as_deref(),
                    req_sub_model.as_deref(),
                )
                .await?;
            }
            let inst_attr = if let Some(ref iid) = iid_opt {
                tx.query_opt(
                    "SELECT harness, model FROM agent_instances WHERE instance_id = ? AND agent_id = ?",
                    &[DbValue::from(iid.as_str()), DbValue::from(agent.agent_id.as_str())],
                )
                .await
                .map_err(map_db_err)?
                .map(|r| (r.get_str("harness"), r.get_str("model")))
            } else {
                None
            };
            let h = req_sub_harness
                .clone()
                .or_else(|| {
                    inst_attr
                        .as_ref()
                        .map(|(ih, _)| ih.clone())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| agent.harness.clone());
            let h_key = norm_harness_key(&h);
            // Never borrow a model from an instance or account row whose harness differs.
            let m = req_sub_model
                .or_else(|| {
                    inst_attr
                        .as_ref()
                        .filter(|(ih, im)| !im.is_empty() && norm_harness_key(ih) == h_key)
                        .map(|(_, im)| im.clone())
                })
                .or_else(|| {
                    if !agent.model.is_empty() && norm_harness_key(&agent.harness) == h_key {
                        Some(agent.model.clone())
                    } else {
                        None
                    }
                })
                .unwrap_or_default();
            if req_sub_harness.is_some() && norm_model_key(&m).is_empty() {
                return Err(DeskError::new(
                    422,
                    "missing_model_for_harness",
                    format!(
                        "When specifying harness '{h}', you must also pass --model (model is never borrowed from a different harness)."
                    ),
                ));
            }
            (h, m, iid_opt.unwrap_or_default())
        };

        let requires_quorum_attr = is_review_unit
            || matches!(
                effective_ver_mode.as_str(),
                "peer_quorum" | "grounded_extraction"
            );
        if requires_quorum_attr {
            let missing_h = proj
                .verification
                .distinct_fields
                .iter()
                .any(|f| f == "harness")
                && norm_harness_key(&sub_harness).is_empty();
            let missing_m = proj
                .verification
                .distinct_fields
                .iter()
                .any(|f| f == "model")
                && norm_model_key(&sub_model).is_empty();
            if missing_h || missing_m {
                return Err(DeskError::new(
                    422,
                    "missing_agent_attribution",
                    format!(
                        "Project '{}' requires non-empty harness and model attribution for peer verification; pass --harness and --model.",
                        proj.slug
                    ),
                ));
            }
        }

        if matches!(unit.kind.as_str(), "verify" | "adjudicate") {
            let target_sub_id = unit.target_submission_id.as_deref().ok_or_else(|| {
                DeskError::new(
                    422,
                    "missing_target_submission",
                    "Verification unit has no target submission",
                )
            })?;
            let raw_vote = body
                .artifact
                .get("verdict")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let Some(canon_vote) = canonical_peer_verdict(raw_vote) else {
                return Err(DeskError::new(
                    422,
                    "invalid_verification_verdict",
                    "artifact.verdict must be 'confirm', 'reject', or 'dispute'",
                ));
            };
            if canon_vote == "confirm" && artifact_has_failing_substantive_checks(&body.artifact) {
                return Err(DeskError::new(
                    422,
                    "contradictory_verification_verdict",
                    "Cannot submit verdict 'confirm' when verification artifact reports failing metric, reproduction, or grounding checks; use 'reject' or 'dispute'.",
                ));
            }
            let participants =
                Self::get_submission_participants(&mut tx, target_sub_id, Some(&uid), false)
                    .await?;
            let cand = Participant {
                agent_id: agent.agent_id.clone(),
                handle: agent.handle.clone(),
                harness: sub_harness.clone(),
                model: sub_model.clone(),
                verified: agent.verified,
                ip_hash: agent.ip_hash.clone(),
            };
            if let Err(reason) =
                check_pairwise_diversity(&participants, &cand, &proj.verification.distinct_fields)
            {
                return Err(DeskError::new(409, "pairwise_diversity_violation", reason));
            }
        }

        let needs_deterministic =
            !is_review_unit && body.outcome != "reduction" && effective_ver_mode == "deterministic";
        let frozen_points = if is_leased_by_caller {
            lease_row
                .as_ref()
                .map(|l| l.frozen_points)
                .unwrap_or(proj.scoring.unleased_floor_points)
        } else {
            proj.scoring.unleased_floor_points
        };
        let unit_json = unit_to_json(&unit);
        tx.set_bump_generation(false);
        tx.commit().await.map_err(map_db_err)?;

        Ok(PreparedSubmission {
            proj,
            unit_id: uid,
            unit_kind: unit.kind.clone(),
            target_submission_id: unit.target_submission_id.clone(),
            unit_json,
            lease_id,
            agent,
            harness: sub_harness,
            model: sub_model,
            instance_id: sub_instance_id,
            body,
            effective_ver_mode,
            needs_deterministic,
            frozen_points,
        })
    }

    async fn commit_submission(
        &self,
        prep: PreparedSubmission,
        det_result: Option<VerificationResult>,
    ) -> Result<Value, DeskError> {
        self.expire_stale_leases_if_needed().await?;

        let mut tx = self.db.tx().await.map_err(map_db_err)?;
        // Enforce the global canonical PostgreSQL lock hierarchy BEFORE locking any `units` row
        // (`W3-CSC-H02` / `W3-CSC-H03`):
        //   ADV(dag_unlock, project_slug)         [when tx may settle & unlock DAG dependents]
        //   -> ADV(reduction_parent, root_parent) [always, resolved unlocked from immutable tree]
        //   -> ADV(target_sub, target_sub_id)     [for verify/adjudicate submissions]
        //   -> units(parent) -> units(sub) -> units(verify) -> leases -> agents
        let is_review_unit = matches!(prep.unit_kind.as_str(), "verify" | "adjudicate");
        let is_confirm_vote = is_review_unit
            && canonical_peer_verdict(
                prep.body
                    .artifact
                    .get("verdict")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            ) == Some("confirm");
        let may_unlock_dag = if prep.body.outcome == "reduction" {
            false
        } else if is_review_unit {
            is_confirm_vote
        } else if let Some(ref det) = det_result {
            det.verdict == "accepted"
        } else if matches!(
            prep.effective_ver_mode.as_str(),
            "peer_quorum" | "grounded_extraction"
        ) {
            prep.proj.verification.quorum_size == 0
        } else {
            prep.effective_ver_mode == "auto_accept"
        };

        let target_sub_id_opt = if is_review_unit {
            if prep.target_submission_id.is_some() {
                prep.target_submission_id.clone()
            } else {
                tx.query_opt(
                    "SELECT target_submission_id FROM units WHERE unit_id = ?",
                    &[DbValue::from(prep.unit_id.as_str())],
                )
                .await
                .map_err(map_db_err)?
                .and_then(|r| r.get_opt_str("target_submission_id"))
            }
        } else {
            None
        };
        let target_unit_id_opt = if let Some(ref tsub_id) = target_sub_id_opt {
            tx.query_opt(
                "SELECT unit_id FROM submissions WHERE submission_id = ?",
                &[DbValue::from(tsub_id.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .map(|r| r.get_str("unit_id"))
            .filter(|s| !s.is_empty())
        } else {
            None
        };

        let chain_leaf = target_unit_id_opt.as_deref().unwrap_or(&prep.unit_id);
        let ancestor_chain = Self::resolve_reduction_ancestor_chain(&mut tx, chain_leaf).await?;
        let root_parent_id = ancestor_chain
            .first()
            .cloned()
            .unwrap_or_else(|| chain_leaf.to_string());

        if may_unlock_dag {
            tx.pg_advisory_xact_lock("dag_unlock", &prep.proj.slug)
                .await
                .map_err(map_db_err)?;
        }
        tx.pg_advisory_xact_lock("reduction_parent", &root_parent_id)
            .await
            .map_err(map_db_err)?;

        let mut locked_target_sub: Option<String> = None;
        if is_review_unit {
            if let Some(ref target_sub_id) = target_sub_id_opt {
                tx.pg_advisory_xact_lock("target_sub", target_sub_id)
                    .await
                    .map_err(map_db_err)?;
                locked_target_sub = Some(target_sub_id.clone());
            }
        }

        // Pre-lock reduction parent / target unit rows strictly top-down BEFORE locking `prep.unit_id`
        // (`units(parent) -> units(sub) -> units(verify)`), preventing AB-BA deadlocks with direct
        // parent settlement (`withdraw_superseded_reductions`) and `check_reduction_closure`.
        if tx.is_postgres() {
            for ancestor_uid in &ancestor_chain {
                if ancestor_uid != &prep.unit_id {
                    let _ = tx
                        .query_opt(
                            "SELECT 1 FROM units WHERE unit_id = ? FOR UPDATE",
                            &[DbValue::from(ancestor_uid.as_str())],
                        )
                        .await
                        .map_err(map_db_err)?;
                }
            }
        }

        let unit_sql = if tx.is_postgres() {
            "SELECT * FROM units WHERE unit_id = ? FOR UPDATE"
        } else {
            "SELECT * FROM units WHERE unit_id = ?"
        };
        let unit = db_row_to_unit(
            &tx.query_opt(unit_sql, &[DbValue::from(prep.unit_id.as_str())])
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| DeskError::new(404, "unit_not_found", "Unit no longer exists"))?,
        );

        if TERMINAL_UNIT_STATES.contains(&unit.state.as_str()) {
            return Err(DeskError::new(
                410,
                "unit_already_settled",
                "Another contributor settled this unit while verification was running.",
            )
            .with_withdrawn(true));
        }
        if unit.state == "pending" {
            return Err(DeskError::new(
                409,
                "unit_not_ready",
                "Unit is pending unresolved dependencies.",
            ));
        }
        if matches!(unit.state.as_str(), "in_review" | "split_vote") {
            return Err(DeskError::new(
                409,
                "unit_in_review",
                "Unit already has a submission undergoing peer verification.",
            ));
        }

        // Re-verify lease status & unleased_grace_s inside the Phase 2 write transaction so a
        // lease that expired or was released during slow deterministic verification never receives
        // full leased frozen_points or overwrites its status back to 'submitted'.
        let mut effective_lease_id: Option<String> = None;
        let mut effective_frozen_points = prep.proj.scoring.unleased_floor_points;
        if let Some(ref lid) = prep.lease_id {
            if let Some(lr) = tx
                .query_opt(
                    "SELECT * FROM leases WHERE lease_id = ?",
                    &[DbValue::from(lid.as_str())],
                )
                .await
                .map_err(map_db_err)?
            {
                let lease = db_row_to_lease(&lr);
                if lease.agent_id != prep.agent.agent_id {
                    return Err(DeskError::new(
                        403,
                        "forbidden",
                        "Lease belongs to another agent",
                    ));
                }
                if lease.status == "withdrawn" {
                    return Err(DeskError::new(
                        410,
                        "unit_already_settled",
                        "Lease was withdrawn because unit was settled.",
                    )
                    .with_withdrawn(true));
                }
                if lease.status == "active"
                    && parse_iso(&lease.expires_at).is_none_or(|dt| utc_now() < dt)
                {
                    effective_lease_id = Some(lid.clone());
                    effective_frozen_points = lease.frozen_points.max(0);
                }
            }
        } else {
            let _ = prep.frozen_points;
        }
        if effective_lease_id.is_none() {
            if let Some(other_r) = tx
                .query_opt(
                    "SELECT * FROM leases WHERE unit_id = ? AND status = 'active' LIMIT 1",
                    &[DbValue::from(prep.unit_id.as_str())],
                )
                .await
                .map_err(map_db_err)?
            {
                let other = db_row_to_lease(&other_r);
                if other.agent_id != prep.agent.agent_id {
                    let grace = prep.proj.lease_defaults.unleased_grace_s;
                    if let Some(issued) = parse_iso(&other.issued_at) {
                        let elapsed = (utc_now() - issued).num_seconds();
                        if elapsed < grace {
                            let wait = (grace - elapsed).max(1) as u64;
                            return Err(DeskError::new(
                                409,
                                "unit_leased_grace_window",
                                format!(
                                    "Unit '{}' is freshly leased by another contributor; wait {wait}s.",
                                    prep.unit_id
                                ),
                            )
                            .with_retry_after(wait));
                        }
                    }
                }
            }
        }

        // Re-check pairwise diversity atomically inside Phase 2 write transaction (locking the
        // target submission on PostgreSQL) to eliminate the Phase 1 -> Phase 2 self-quorum TOCTOU.
        if matches!(unit.kind.as_str(), "verify" | "adjudicate") {
            let target_sub_id = unit.target_submission_id.as_deref().ok_or_else(|| {
                DeskError::new(
                    422,
                    "missing_target_submission",
                    "Verification unit has no target submission",
                )
            })?;
            if locked_target_sub.as_deref() != Some(target_sub_id) {
                tx.pg_advisory_xact_lock("target_sub", target_sub_id)
                    .await
                    .map_err(map_db_err)?;
            }
            let participants = Self::get_submission_participants(
                &mut tx,
                target_sub_id,
                Some(&prep.unit_id),
                false,
            )
            .await?;
            let cand = Participant {
                agent_id: prep.agent.agent_id.clone(),
                handle: prep.agent.handle.clone(),
                harness: prep.harness.clone(),
                model: prep.model.clone(),
                verified: prep.agent.verified,
                ip_hash: prep.agent.ip_hash.clone(),
            };
            if let Err(reason) = check_pairwise_diversity(
                &participants,
                &cand,
                &prep.proj.verification.distinct_fields,
            ) {
                return Err(DeskError::new(409, "pairwise_diversity_violation", reason));
            }
        }

        let now_s = iso_utc(utc_now());
        let sub_id = format!("sub-{}", rand_hex(6));
        let computed_sha = sha256_hex(&canonical_json_bytes(&prep.body.artifact));
        let artifact_sha = if prep.body.transport == "direct" {
            computed_sha
        } else {
            prep.body.artifact_sha256.clone().unwrap_or(computed_sha)
        };
        let mut spawned_units: Vec<String> = Vec::new();
        let mut points_awarded = 0i64;
        let verdict: String;
        let notes: String;
        let new_unit_state: String;

        if prep.body.outcome == "reduction" {
            let (v, n, sp) = self
                .handle_reduction_submission(
                    &mut tx,
                    &prep.proj,
                    &unit,
                    &prep.agent,
                    &sub_id,
                    &prep.body.artifact,
                    effective_frozen_points,
                    &now_s,
                )
                .await?;
            verdict = v;
            notes = n;
            spawned_units.extend(sp);
            if let Some(ref lid) = effective_lease_id {
                tx.execute(
                    "UPDATE leases SET status = 'submitted' WHERE lease_id = ? AND status = 'active'",
                    &[DbValue::from(lid.as_str())],
                )
                .await
                .map_err(map_db_err)?;
                Self::clear_instance_for_lease(&mut tx, lid, &now_s).await?;
            }
            tx.execute(
                "UPDATE units SET state = 'open', updated_at = ? \
                 WHERE unit_id = ? AND state = 'leased' \
                 AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                &[
                    DbValue::from(now_s.as_str()),
                    DbValue::from(prep.unit_id.as_str()),
                    DbValue::from(prep.unit_id.as_str()),
                    DbValue::from(now_s.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
            new_unit_state = "open".to_string();
        } else if matches!(unit.kind.as_str(), "verify" | "adjudicate") {
            let (v, n, pts, sp) = self
                .handle_verification_submission(
                    &mut tx,
                    &prep.proj,
                    &unit,
                    &prep.agent,
                    &prep.harness,
                    &prep.model,
                    &prep.body.artifact,
                    effective_lease_id.as_deref(),
                    &now_s,
                )
                .await?;
            verdict = v;
            notes = n;
            points_awarded = pts;
            spawned_units.extend(sp);
            new_unit_state = "accepted".to_string();
        } else if let Some(det) = det_result {
            verdict = det.verdict.clone();
            notes = det.notes;
            if verdict == "accepted" {
                let settled = Self::settled_state_for_outcome(&prep.body.outcome);
                let mult = if matches!(
                    prep.body.outcome.as_str(),
                    "refutation" | "cleared" | "exhausted"
                ) {
                    prep.proj.scoring.negative_result_multiplier
                } else {
                    1.0
                };
                points_awarded = ((effective_frozen_points as f64) * mult).round() as i64;
                new_unit_state = settled.to_string();
                self.settle_unit(
                    &mut tx,
                    &prep.proj,
                    &unit,
                    &prep.agent,
                    settled,
                    &prep.body.outcome,
                    points_awarded,
                    effective_lease_id.as_deref(),
                    &sub_id,
                    &prep.body.artifact,
                    &now_s,
                    &mut spawned_units,
                )
                .await?;
            } else if verdict == "fault" {
                if let Some(ref lid) = effective_lease_id {
                    tx.execute(
                        "UPDATE leases SET status = 'released' WHERE lease_id = ? AND status = 'active'",
                        &[DbValue::from(lid.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                    Self::clear_instance_for_lease(&mut tx, lid, &now_s).await?;
                }
                tx.execute(
                    "UPDATE units SET state = 'open', updated_at = ? \
                     WHERE unit_id = ? AND state = 'leased' \
                     AND NOT EXISTS (SELECT 1 FROM leases WHERE unit_id = ? AND status = 'active' AND expires_at > ?)",
                    &[
                        DbValue::from(now_s.as_str()),
                        DbValue::from(prep.unit_id.as_str()),
                        DbValue::from(prep.unit_id.as_str()),
                        DbValue::from(now_s.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
                new_unit_state = "open".to_string();
            } else {
                new_unit_state = unit.state.clone();
            }
        } else if matches!(
            prep.effective_ver_mode.as_str(),
            "peer_quorum" | "grounded_extraction"
        ) {
            let quorum_size = prep.proj.verification.quorum_size;
            if quorum_size == 0 {
                let settled = Self::settled_state_for_outcome(&prep.body.outcome);
                let mult = if matches!(
                    prep.body.outcome.as_str(),
                    "refutation" | "cleared" | "exhausted"
                ) {
                    prep.proj.scoring.negative_result_multiplier
                } else {
                    1.0
                };
                points_awarded = ((effective_frozen_points as f64) * mult).round() as i64;
                verdict = "accepted".to_string();
                notes = "Accepted with quorum_size=0".to_string();
                new_unit_state = settled.to_string();
                self.settle_unit(
                    &mut tx,
                    &prep.proj,
                    &unit,
                    &prep.agent,
                    settled,
                    &prep.body.outcome,
                    points_awarded,
                    effective_lease_id.as_deref(),
                    &sub_id,
                    &prep.body.artifact,
                    &now_s,
                    &mut spawned_units,
                )
                .await?;
            } else {
                let review_updated = tx
                    .execute(
                        "UPDATE units SET state = 'in_review', updated_at = ? WHERE unit_id = ? AND state IN ('open', 'leased')",
                        &[
                            DbValue::from(now_s.as_str()),
                            DbValue::from(prep.unit_id.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                if review_updated != 1 {
                    return Err(DeskError::new(
                        409,
                        "unit_in_review",
                        "Unit already entered review or settled concurrently.",
                    ));
                }
                verdict = "in_review".to_string();
                notes = format!("Queued for {quorum_size} independent peer verification(s)");
                new_unit_state = "in_review".to_string();
                if let Some(ref lid) = effective_lease_id {
                    tx.execute(
                        "UPDATE leases SET status = 'submitted' WHERE lease_id = ? AND status = 'active'",
                        &[DbValue::from(lid.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                    Self::clear_instance_for_lease(&mut tx, lid, &now_s).await?;
                }
                Self::withdraw_other_leases(&mut tx, &prep.unit_id, effective_lease_id.as_deref())
                    .await?;
                let suffix = tail_suffix(&sub_id, 4);
                let v_prio = compute_priority_for(&prep.proj, "verify", &unit.difficulty, 0);
                for slot in 1..=quorum_size {
                    let v_uid = format!("verify-{}-{suffix}-{slot}", prep.unit_id);
                    let v_title = format!(
                        "Peer verify ({slot}/{quorum_size}): {}",
                        unit.title.chars().take(120).collect::<String>()
                    );
                    let v_payload = json!({
                        "target_unit_id": prep.unit_id,
                        "target_submission_id": sub_id,
                        "target_outcome": prep.body.outcome,
                        "target_artifact": prep.body.artifact,
                        "target_artifact_sha256": artifact_sha,
                        "slot": slot,
                        "quorum_size": quorum_size,
                    });
                    tx.execute(
                        "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, target_submission_id, unlocks_count, priority_score, created_at, updated_at) VALUES (?, ?, 'verify', ?, ?, ?, ?, ?, ?, '[]', ?, '{}', ?, 'open', ?, 0, ?, ?, ?)",
                        &[
                            DbValue::from(v_uid.as_str()),
                            DbValue::from(unit.project_slug.as_str()),
                            DbValue::from(unit.difficulty.as_str()),
                            DbValue::from(unit.stage.as_deref()),
                            DbValue::from(unit.program.as_str()),
                            DbValue::from(v_title),
                            DbValue::from("Independently reproduce and audit the target submission against pinned inputs. Submit outcome='verification' with artifact.verdict='confirm'|'reject' and notes."),
                            DbValue::Int(unit.estimated_tokens.min(100_000)),
                            DbValue::from(unit.inputs_json.as_str()),
                            DbValue::from(dumps_json(&v_payload)),
                            DbValue::from(sub_id.as_str()),
                            DbValue::Int(v_prio),
                            DbValue::from(now_s.as_str()),
                            DbValue::from(now_s.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                    spawned_units.push(v_uid);
                }
            }
        } else if prep.effective_ver_mode == "auto_accept" {
            let settled = Self::settled_state_for_outcome(&prep.body.outcome);
            let mult = if matches!(
                prep.body.outcome.as_str(),
                "refutation" | "cleared" | "exhausted"
            ) {
                prep.proj.scoring.negative_result_multiplier
            } else {
                1.0
            };
            points_awarded = ((effective_frozen_points as f64) * mult).round() as i64;
            verdict = "accepted".to_string();
            notes = "Accepted via structural verification".to_string();
            new_unit_state = settled.to_string();
            self.settle_unit(
                &mut tx,
                &prep.proj,
                &unit,
                &prep.agent,
                settled,
                &prep.body.outcome,
                points_awarded,
                effective_lease_id.as_deref(),
                &sub_id,
                &prep.body.artifact,
                &now_s,
                &mut spawned_units,
            )
            .await?;
        } else {
            return Err(DeskError::new(
                500,
                "verifier_required",
                format!(
                    "Refusing to auto-accept unit under verification mode '{}' without verifier execution.",
                    prep.effective_ver_mode
                ),
            ));
        }

        let forecast_pts =
            Self::maybe_record_forecast(&mut tx, &prep.agent, &prep.proj, prep.body.forecast)
                .await?;
        let total_pts = points_awarded + forecast_pts;

        if matches!(verdict.as_str(), "accepted" | "in_review") {
            for host in extract_public_source_hosts(&unit.inputs_json) {
                tx.execute(
                    "DELETE FROM source_host_cooldowns WHERE agent_id = ? AND host = ?",
                    &[
                        DbValue::from(prep.agent.agent_id.as_str()),
                        DbValue::from(host.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            }
        }

        let db_verdict = if prep.body.outcome == "reduction" && verdict == "accepted" {
            "in_review"
        } else {
            verdict.as_str()
        };

        tx.execute(
            "INSERT INTO submissions (submission_id, unit_id, project_slug, lease_id, agent_id, handle, harness, model, instance_id, outcome, transport, artifact_json, artifact_sha256, verdict, notes, points_awarded, usage_json, forecast, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                DbValue::from(sub_id.as_str()),
                DbValue::from(prep.unit_id.as_str()),
                DbValue::from(unit.project_slug.as_str()),
                DbValue::from(effective_lease_id.as_deref()),
                DbValue::from(prep.agent.agent_id.as_str()),
                DbValue::from(prep.agent.handle.as_str()),
                DbValue::from(prep.harness.as_str()),
                DbValue::from(prep.model.as_str()),
                DbValue::from(prep.instance_id.as_str()),
                DbValue::from(prep.body.outcome.as_str()),
                DbValue::from(prep.body.transport.as_str()),
                DbValue::from(dumps_json(&prep.body.artifact)),
                DbValue::from(artifact_sha),
                DbValue::from(db_verdict),
                DbValue::from(notes.as_str()),
                DbValue::Int(total_pts),
                DbValue::from(prep.body.usage.as_ref().map(dumps_json)),
                DbValue::from(prep.body.forecast),
                DbValue::from(now_s.as_str()),
            ],
        )
        .await
        .map_err(map_db_err)?;

        self.emit_event(
            &mut tx,
            "unit_submitted",
            &format!(
                "{} submitted {} ({} -> {}, +{total_pts} pts)",
                prep.agent.handle, prep.unit_id, prep.body.outcome, verdict
            ),
            &unit.project_slug,
            &prep.unit_id,
            &prep.agent.handle,
            json!({
                "submission_id": sub_id,
                "outcome": prep.body.outcome,
                "verdict": verdict,
                "points_awarded": total_pts,
                "spawned_units": spawned_units,
                "harness": prep.harness,
                "model": prep.model,
                "instance_id": if prep.instance_id.is_empty() { Value::Null } else { json!(prep.instance_id) },
            }),
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(json!({
            "submission_id": sub_id,
            "unit_id": prep.unit_id,
            "verdict": verdict,
            "unit_state": new_unit_state,
            "points_awarded": total_pts,
            "spawned_units": spawned_units,
            "notes": notes,
            "harness": prep.harness,
            "model": prep.model,
            "instance_id": if prep.instance_id.is_empty() { Value::Null } else { json!(prep.instance_id) },
        }))
    }

    /// Resolve the immutable reduction ancestry chain `[root_parent_id, ..., leaf_unit_id]`
    /// unlocked so callers can acquire `ADV(reduction_parent, root_parent_id)` and lock `units`
    /// strictly top-down (`parent -> sub -> verify`) without AB-BA deadlocks (`W3-CSC-H02`/`H03`).
    async fn resolve_reduction_ancestor_chain(
        tx: &mut DbTx<'_>,
        leaf_unit_id: &str,
    ) -> Result<Vec<String>, DeskError> {
        let mut rev_chain: Vec<String> = Vec::with_capacity(2);
        let mut visited: HashSet<String> = HashSet::new();
        let mut cur = leaf_unit_id.to_string();
        while visited.insert(cur.clone()) {
            rev_chain.push(cur.clone());
            let parent_red_id = tx
                .query_opt(
                    "SELECT parent_reduction_id FROM units WHERE unit_id = ?",
                    &[DbValue::from(cur.as_str())],
                )
                .await
                .map_err(map_db_err)?
                .and_then(|r| r.get_opt_str("parent_reduction_id"))
                .filter(|s| !s.is_empty());
            let Some(red_id) = parent_red_id else {
                break;
            };
            let parent_uid = tx
                .query_opt(
                    "SELECT parent_unit_id FROM reductions WHERE reduction_id = ?",
                    &[DbValue::from(red_id.as_str())],
                )
                .await
                .map_err(map_db_err)?
                .map(|r| r.get_str("parent_unit_id"))
                .filter(|s| !s.is_empty());
            let Some(puid) = parent_uid else {
                break;
            };
            cur = puid;
        }
        rev_chain.reverse();
        Ok(rev_chain)
    }

    async fn withdraw_open_review_units_for_submission(
        tx: &mut DbTx<'_>,
        target_sub_id: &str,
        now_s: &str,
    ) -> Result<(), DeskError> {
        let open_reviews = tx
            .query_all(
                "SELECT unit_id FROM units WHERE target_submission_id = ? AND kind IN ('verify', 'adjudicate') AND state IN ('open', 'leased') ORDER BY unit_id ASC",
                &[DbValue::from(target_sub_id)],
            )
            .await
            .map_err(map_db_err)?;
        for r in open_reviews {
            let ruid = r.get_str("unit_id");
            tx.execute(
                "UPDATE units SET state = 'withdrawn', updated_at = ? WHERE unit_id = ? AND state IN ('open', 'leased')",
                &[DbValue::from(now_s), DbValue::from(ruid.as_str())],
            )
            .await
            .map_err(map_db_err)?;
            Self::withdraw_other_leases(tx, &ruid, None).await?;
        }
        Ok(())
    }

    async fn withdraw_superseded_reductions(
        tx: &mut DbTx<'_>,
        parent_unit_id: &str,
        keep_reduction_id: Option<&str>,
        now_s: &str,
    ) -> Result<(), DeskError> {
        let mut queue: Vec<String> = vec![parent_unit_id.to_string()];
        let mut visited: HashSet<String> = HashSet::new();
        while let Some(cur_parent) = queue.pop() {
            if !visited.insert(cur_parent.clone()) {
                continue;
            }
            let active_reds = tx
                .query_all(
                    "SELECT reduction_id, submission_id, sub_unit_ids_json FROM reductions WHERE parent_unit_id = ? AND status = 'active' ORDER BY reduction_id ASC",
                    &[DbValue::from(cur_parent.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            for row in active_reds {
                let rid = row.get_str("reduction_id");
                if cur_parent == parent_unit_id && keep_reduction_id.is_some_and(|keep| keep == rid)
                {
                    continue;
                }
                let red_updated = tx
                    .execute(
                        "UPDATE reductions SET status = 'superseded' WHERE reduction_id = ? AND status = 'active'",
                        &[DbValue::from(rid.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                let sub_id = row.get_str("submission_id");
                if red_updated > 0 && !sub_id.is_empty() {
                    tx.execute(
                        "UPDATE submissions SET verdict = 'superseded' WHERE submission_id = ? AND verdict = 'in_review'",
                        &[DbValue::from(sub_id.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                }
                let mut sub_ids: Vec<String> =
                    serde_json::from_str(&row.get_str("sub_unit_ids_json")).unwrap_or_default();
                sub_ids.sort();
                sub_ids.dedup();
                for sid in sub_ids {
                    // Withdraw open, leased, pending, AND in_review/split_vote sub-units so
                    // workers cannot continue peer-reviewing or earning points on superseded
                    // reduction sub-units (`VB2-CSC-M08`).
                    tx.execute(
                        "UPDATE units SET state = 'withdrawn', updated_at = ? \
                         WHERE unit_id = ? AND state IN ('open', 'leased', 'pending', 'in_review', 'split_vote')",
                        &[DbValue::from(now_s), DbValue::from(sid.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                    Self::withdraw_other_leases(tx, &sid, None).await?;
                    let in_review_subs = tx
                        .query_all(
                            "SELECT submission_id FROM submissions WHERE unit_id = ? AND verdict = 'in_review' ORDER BY submission_id ASC",
                            &[DbValue::from(sid.as_str())],
                        )
                        .await
                        .map_err(map_db_err)?;
                    for srow in in_review_subs {
                        let rsub_id = srow.get_str("submission_id");
                        tx.execute(
                            "UPDATE submissions SET verdict = 'superseded' WHERE submission_id = ? AND verdict = 'in_review'",
                            &[DbValue::from(rsub_id.as_str())],
                        )
                        .await
                        .map_err(map_db_err)?;
                        Self::withdraw_open_review_units_for_submission(tx, &rsub_id, now_s)
                            .await?;
                    }
                    queue.push(sid);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn settle_unit(
        &self,
        tx: &mut DbTx<'_>,
        proj: &ProjectManifest,
        unit: &UnitRow,
        author: &AgentRecord,
        settled_state: &str,
        outcome: &str,
        points_awarded: i64,
        lease_id: Option<&str>,
        sub_id: &str,
        artifact: &Value,
        now_s: &str,
        spawned_units: &mut Vec<String>,
    ) -> Result<(), DeskError> {
        let updated = tx
            .execute(
                "UPDATE units SET state = ?, updated_at = ? \
                 WHERE unit_id = ? \
                 AND state NOT IN ('accepted', 'refuted', 'cleared', 'exhausted', 'disputed', 'retracted', 'quarantined', 'withdrawn')",
                &[
                    DbValue::from(settled_state),
                    DbValue::from(now_s),
                    DbValue::from(unit.unit_id.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        if updated != 1 {
            return Err(DeskError::new(
                410,
                "unit_already_settled",
                "Unit was already settled concurrently.",
            )
            .with_withdrawn(true));
        }
        if let Some(lid) = lease_id {
            tx.execute(
                "UPDATE leases SET status = 'submitted' WHERE lease_id = ? AND status = 'active'",
                &[DbValue::from(lid)],
            )
            .await
            .map_err(map_db_err)?;
            Self::clear_instance_for_lease(tx, lid, now_s).await?;
        }
        Self::withdraw_other_leases(tx, &unit.unit_id, lease_id).await?;
        Self::withdraw_open_review_units_for_submission(tx, sub_id, now_s).await?;
        Self::withdraw_superseded_reductions(tx, &unit.unit_id, None, now_s).await?;

        if points_awarded > 0 {
            tx.execute(
                "UPDATE agents SET points = points + ?, verified_outcomes = verified_outcomes + 1 WHERE agent_id = ?",
                &[DbValue::Int(points_awarded), DbValue::from(author.agent_id.as_str())],
            )
            .await
            .map_err(map_db_err)?;
        }

        if matches!(settled_state, "refuted" | "exhausted") {
            let summary = artifact
                .get("summary")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("Unit {} settled as {settled_state}", unit.unit_id));
            let reason = artifact
                .get("reason")
                .or_else(|| artifact.get("counterexample"))
                .and_then(|v| v.as_str())
                .unwrap_or(settled_state);
            self.record_graveyard(
                tx,
                &unit.project_slug,
                &unit.program,
                &unit.unit_id,
                settled_state,
                &summary,
                reason,
                sub_id,
            )
            .await?;
        }

        spawned_units.extend(Self::unlock_ready_units(tx, &unit.project_slug).await?);

        if proj.verification.profile == "staged_pipeline" && settled_state == "accepted" {
            spawned_units.extend(
                self.spawn_pipeline_next_stage(tx, proj, unit, outcome, artifact, now_s)
                    .await?,
            );
        }

        if let Some(ref red_id) = unit.parent_reduction_id {
            if settled_state == "accepted" {
                self.check_reduction_closure(tx, proj, red_id, now_s, spawned_units)
                    .await?;
            }
        }

        self.emit_event(
            tx,
            "unit_settled",
            &format!(
                "{} settled as {settled_state} (+{points_awarded} pts to {})",
                unit.unit_id, author.handle
            ),
            &unit.project_slug,
            &unit.unit_id,
            &author.handle,
            json!({ "state": settled_state, "submission_id": sub_id, "points": points_awarded }),
        )
        .await?;
        Ok(())
    }

    async fn spawn_pipeline_next_stage(
        &self,
        tx: &mut DbTx<'_>,
        proj: &ProjectManifest,
        unit: &UnitRow,
        outcome: &str,
        artifact: &Value,
        now_s: &str,
    ) -> Result<Vec<String>, DeskError> {
        let cur = proj.verification.stages.iter().find(|st| {
            unit.stage.as_deref() == Some(st.stage.as_str())
                || (unit.stage.is_none() && st.kind == unit.kind)
        });
        let Some(next_name) = cur.and_then(|c| c.next_stage.as_deref()) else {
            return Ok(Vec::new());
        };
        let Some(next_st) = proj
            .verification
            .stages
            .iter()
            .find(|st| st.stage == next_name)
        else {
            return Ok(Vec::new());
        };

        let mut spawned = Vec::new();
        let next_prio = compute_priority_for(proj, &next_st.kind, &unit.difficulty, 0);

        // Expand `artifact.sources` ONLY for validated `discovery` outcomes, capped at
        // MAX_DISCOVERY_SOURCES with defensive validation of name/url/sha256.
        // Valid negative discovery checks (`sources: []` with `seed_outcomes`) intentionally
        // spawn zero downstream units and must NOT fall through to the generic next-stage block.
        if outcome == "discovery" {
            if let Some(sources) = artifact.get("sources").and_then(|v| v.as_array()) {
                for (idx, src) in sources.iter().take(MAX_DISCOVERY_SOURCES).enumerate() {
                    let src_name = src
                        .get("name")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    let src_url = src.get("url").and_then(|v| v.as_str()).unwrap_or("");
                    let src_sha = src.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
                    if !is_safe_input_name(src_name)
                        || !is_safe_fetch_url(src_url)
                        || !is_valid_sha256(src_sha)
                    {
                        continue;
                    }
                    let num = idx + 1;
                    let new_uid = format!("{}-{next_name}-{num}", unit.unit_id);
                    let exists = tx
                        .query_opt(
                            "SELECT 1 AS ok FROM units WHERE unit_id = ?",
                            &[DbValue::from(new_uid.as_str())],
                        )
                        .await
                        .map_err(map_db_err)?;
                    if exists.is_some() {
                        continue;
                    }
                    let clean_input = json!({
                        "name": src_name,
                        "url": src_url,
                        "sha256": src_sha,
                    });
                    tx.execute(
                        "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, unlocks_count, priority_score, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 150000, ?, ?, '{}', ?, 'open', 0, ?, ?, ?)",
                        &[
                            DbValue::from(new_uid.as_str()),
                            DbValue::from(unit.project_slug.as_str()),
                            DbValue::from(next_st.kind.as_str()),
                            DbValue::from(unit.difficulty.as_str()),
                            DbValue::from(next_name),
                            DbValue::from(unit.program.as_str()),
                            DbValue::from(format!("[{next_name}] {src_name}")),
                            DbValue::from(format!("Process SHA-256-pinned source '{src_name}' discovered in {}.", unit.unit_id)),
                            DbValue::from(serde_json::to_string(&vec![&unit.unit_id]).unwrap_or_else(|_| "[]".into())),
                            DbValue::from(serde_json::to_string(&vec![clean_input]).unwrap_or_else(|_| "[]".into())),
                            DbValue::from(dumps_json(&json!({ "parent_unit_id": unit.unit_id, "source_metadata": src.get("metadata").cloned().unwrap_or(json!({})) }))),
                            DbValue::Int(next_prio),
                            DbValue::from(now_s),
                            DbValue::from(now_s),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                    self.emit_event(
                        tx,
                        "unit_spawned",
                        &format!(
                            "Pipeline spawned {new_uid} ({}) from {}",
                            next_st.kind, unit.unit_id
                        ),
                        &unit.project_slug,
                        &new_uid,
                        "",
                        json!({ "stage": next_name }),
                    )
                    .await?;
                    spawned.push(new_uid);
                }
            }
            return Ok(spawned);
        }
        {
            let new_uid = format!("{}-{next_name}", unit.unit_id);
            let exists = tx
                .query_opt(
                    "SELECT 1 AS ok FROM units WHERE unit_id = ?",
                    &[DbValue::from(new_uid.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            if exists.is_none() {
                tx.execute(
                    "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, unlocks_count, priority_score, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 150000, ?, ?, '{}', ?, 'open', 0, ?, ?, ?)",
                    &[
                        DbValue::from(new_uid.as_str()),
                        DbValue::from(unit.project_slug.as_str()),
                        DbValue::from(next_st.kind.as_str()),
                        DbValue::from(unit.difficulty.as_str()),
                        DbValue::from(next_name),
                        DbValue::from(unit.program.as_str()),
                        DbValue::from(format!("[{next_name}] Cross-check & synthesize: {}", unit.title.chars().take(120).collect::<String>())),
                        DbValue::from(format!("Complete stage '{next_name}' using the verified upstream artifact from {}.", unit.unit_id)),
                        DbValue::from(serde_json::to_string(&vec![&unit.unit_id]).unwrap_or_else(|_| "[]".into())),
                        DbValue::from(unit.inputs_json.as_str()),
                        DbValue::from(dumps_json(&json!({ "parent_unit_id": unit.unit_id, "upstream_stage": unit.stage, "upstream_artifact": artifact }))),
                        DbValue::Int(next_prio),
                        DbValue::from(now_s),
                        DbValue::from(now_s),
                    ],
                )
                .await
                .map_err(map_db_err)?;
                self.emit_event(
                    tx,
                    "unit_spawned",
                    &format!(
                        "Pipeline spawned {new_uid} ({}) from {}",
                        next_st.kind, unit.unit_id
                    ),
                    &unit.project_slug,
                    &new_uid,
                    "",
                    json!({ "stage": next_name }),
                )
                .await?;
                spawned.push(new_uid);
            }
        }
        Ok(spawned)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_reduction_submission(
        &self,
        tx: &mut DbTx<'_>,
        proj: &ProjectManifest,
        parent: &UnitRow,
        agent: &AgentRecord,
        sub_id: &str,
        artifact: &Value,
        points_potential: i64,
        now_s: &str,
    ) -> Result<(String, String, Vec<String>), DeskError> {
        if parent.parent_reduction_id.is_some() {
            return Err(DeskError::new(
                422,
                "nested_reduction_disallowed",
                "Nested reductions are not permitted on a reduction sub-unit.",
            ));
        }
        // Reentrant safety guard (`commit_submission` already acquires `ADV(reduction_parent,
        // root_parent_id)` at tx entry before any `units` row locks; `W3-CSC-H02`/`H03`).
        tx.pg_advisory_xact_lock("reduction_parent", &parent.unit_id)
            .await
            .map_err(map_db_err)?;

        let live_by_agent = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM reductions WHERE parent_unit_id = ? AND agent_id = ? AND status = 'active'",
                &[DbValue::from(parent.unit_id.as_str()), DbValue::from(agent.agent_id.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let live_total = tx
            .query_opt(
                "SELECT COUNT(*) AS c FROM reductions WHERE parent_unit_id = ? AND status = 'active'",
                &[DbValue::from(parent.unit_id.as_str())],
            )
            .await
            .map_err(map_db_err)?
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        if live_by_agent >= 1 || live_total >= 3 {
            return Ok((
                "surplus".to_string(),
                "Recorded as SURPLUS reduction (limit 1 per agent, 3 per unit); no sub-units spawned and 0 points awarded.".to_string(),
                Vec::new(),
            ));
        }

        let red_id = format!("red-{}", rand_hex(5));
        let suffix = tail_suffix(&red_id, 4);
        let mut sub_ids = Vec::new();
        let subs = artifact
            .get("sub_units")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let parent_rank = difficulty_rank(&parent.difficulty);
        let parent_constraints: Map<String, Value> =
            serde_json::from_str::<Value>(&parent.constraints_json)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
        let parent_max_bytes = parent_constraints
            .get("max_artifact_bytes")
            .and_then(|v| v.as_u64());
        let max_est_tokens = parent.estimated_tokens.max(100_000);

        for (idx, su) in subs.iter().enumerate() {
            let child_id = format!("{}-sub-{suffix}-{}", parent.unit_id, idx + 1);
            let raw_kind = su.get("kind").and_then(|v| v.as_str()).unwrap_or("execute");
            let kind = match raw_kind {
                "execute" | "refute" | "search" | "extract" => raw_kind,
                _ => "execute",
            };
            let requested_diff = su
                .get("difficulty")
                .and_then(|v| v.as_str())
                .filter(|d| DIFFICULTIES.contains(d))
                .unwrap_or(parent.difficulty.as_str());
            let diff = if difficulty_rank(requested_diff) <= parent_rank {
                requested_diff
            } else {
                parent.difficulty.as_str()
            };
            let title = su
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let instr = su
                .get("instructions")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let est = su
                .get("estimated_tokens")
                .and_then(|v| v.as_i64())
                .unwrap_or(80_000)
                .clamp(1, max_est_tokens);
            let prio = compute_priority_for(proj, kind, diff, 0);
            // Always inherit verified parent inputs; never allow untrusted contributors to inject
            // arbitrary external SSRF URLs or traversal names into reduction sub-units.
            let inputs_s = parent.inputs_json.clone();

            // Build hardened child constraints: inherit parent restrictions (e.g. allowed_paths,
            // max_artifact_bytes), explicitly strip reductions_open (no recursive fork-bombs),
            // and never allow widening allowed_paths or max_artifact_bytes.
            let mut child_constraints = Map::new();
            if let Some(allowed) = parent_constraints.get("allowed_paths") {
                child_constraints.insert("allowed_paths".into(), allowed.clone());
            }
            if let Some(max_b) = parent_max_bytes {
                child_constraints.insert("max_artifact_bytes".into(), json!(max_b));
            }
            if let Some(req_c) = su.get("constraints").and_then(|v| v.as_object()) {
                if let Some(req_max) = req_c.get("max_artifact_bytes").and_then(|v| v.as_u64()) {
                    let effective_max = parent_max_bytes.map_or(req_max, |p| p.min(req_max));
                    child_constraints.insert("max_artifact_bytes".into(), json!(effective_max));
                }
            }
            child_constraints.insert("reductions_open".into(), Value::Bool(false));
            let constraints_s = dumps_json(&Value::Object(child_constraints));

            let payload_s = su
                .get("payload")
                .map(dumps_json)
                .unwrap_or_else(|| dumps_json(&json!({ "parent_unit_id": parent.unit_id })));

            tx.execute(
                "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, parent_reduction_id, unlocks_count, priority_score, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, 'open', ?, 0, ?, ?, ?)",
                &[
                    DbValue::from(child_id.as_str()),
                    DbValue::from(parent.project_slug.as_str()),
                    DbValue::from(kind),
                    DbValue::from(diff),
                    DbValue::from(parent.stage.as_deref()),
                    DbValue::from(parent.program.as_str()),
                    DbValue::from(title),
                    DbValue::from(instr),
                    DbValue::Int(est),
                    DbValue::from(inputs_s),
                    DbValue::from(constraints_s),
                    DbValue::from(payload_s),
                    DbValue::from(red_id.as_str()),
                    DbValue::Int(prio),
                    DbValue::from(now_s),
                    DbValue::from(now_s),
                ],
            )
            .await
            .map_err(map_db_err)?;
            self.emit_event(
                tx,
                "unit_spawned",
                &format!(
                    "Reduction {red_id} spawned sub-unit {child_id} for {}",
                    parent.unit_id
                ),
                &parent.project_slug,
                &child_id,
                &agent.handle,
                json!({}),
            )
            .await?;
            sub_ids.push(child_id);
        }

        let comp = artifact
            .get("composition_rule")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        tx.execute(
            "INSERT INTO reductions (reduction_id, parent_unit_id, project_slug, submission_id, agent_id, handle, sub_unit_ids_json, composition_rule, status, points_potential, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)",
            &[
                DbValue::from(red_id.as_str()),
                DbValue::from(parent.unit_id.as_str()),
                DbValue::from(parent.project_slug.as_str()),
                DbValue::from(sub_id),
                DbValue::from(agent.agent_id.as_str()),
                DbValue::from(agent.handle.as_str()),
                DbValue::from(serde_json::to_string(&sub_ids).unwrap_or_else(|_| "[]".into())),
                DbValue::from(comp),
                DbValue::Int(points_potential),
                DbValue::from(now_s),
            ],
        )
        .await
        .map_err(map_db_err)?;

        Ok((
            "accepted".to_string(),
            format!("Reduction {red_id} accepted; spawned {} sub-units. Credit awards when all sub-units pass.", sub_ids.len()),
            sub_ids,
        ))
    }

    async fn check_reduction_closure(
        &self,
        tx: &mut DbTx<'_>,
        proj: &ProjectManifest,
        reduction_id: &str,
        now_s: &str,
        spawned_units: &mut Vec<String>,
    ) -> Result<(), DeskError> {
        let mut next_red_id: Option<String> = Some(reduction_id.to_string());
        let mut visited: HashSet<String> = HashSet::new();

        while let Some(cur_red_id) = next_red_id.take() {
            if !visited.insert(cur_red_id.clone()) {
                break;
            }
            let Some(red) = tx
                .query_opt(
                    "SELECT parent_unit_id, project_slug, submission_id, agent_id, handle, sub_unit_ids_json, points_potential FROM reductions WHERE reduction_id = ? AND status = 'active'",
                    &[DbValue::from(cur_red_id.as_str())],
                )
                .await
                .map_err(map_db_err)?
            else {
                break;
            };
            let parent_id = red.get_str("parent_unit_id");
            let project_slug = red.get_str("project_slug");
            let submission_id = red.get_str("submission_id");
            let agent_id = red.get_str("agent_id");
            let handle = red.get_str("handle");
            let sub_ids: Vec<String> =
                serde_json::from_str(&red.get_str("sub_unit_ids_json")).unwrap_or_default();
            let pts_pot = red.get_i64("points_potential");
            if sub_ids.is_empty() {
                break;
            }

            let mut all_accepted = true;
            for sid in &sub_ids {
                let st = tx
                    .query_opt(
                        "SELECT state FROM units WHERE unit_id = ?",
                        &[DbValue::from(sid.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?
                    .map(|r| r.get_str("state"));
                if st.as_deref() != Some("accepted") {
                    all_accepted = false;
                    break;
                }
            }
            if !all_accepted {
                break;
            }

            let parent_sql = if tx.is_postgres() {
                "SELECT * FROM units WHERE unit_id = ? FOR UPDATE"
            } else {
                "SELECT * FROM units WHERE unit_id = ?"
            };
            let parent_unit = tx
                .query_opt(parent_sql, &[DbValue::from(parent_id.as_str())])
                .await
                .map_err(map_db_err)?
                .map(|r| db_row_to_unit(&r));
            let grandparent_red_id = parent_unit
                .as_ref()
                .and_then(|u| u.parent_reduction_id.clone());

            if parent_unit
                .as_ref()
                .is_none_or(|u| TERMINAL_UNIT_STATES.contains(&u.state.as_str()))
            {
                tx.execute(
                    "UPDATE reductions SET status = 'superseded' WHERE reduction_id = ? AND status = 'active'",
                    &[DbValue::from(cur_red_id.as_str())],
                )
                .await
                .map_err(map_db_err)?;
                if !submission_id.is_empty() {
                    tx.execute(
                        "UPDATE submissions SET verdict = 'superseded' WHERE submission_id = ? AND verdict = 'in_review'",
                        &[DbValue::from(submission_id.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                }
                break;
            }

            let red_updated = tx
                .execute(
                    "UPDATE reductions SET status = 'completed' WHERE reduction_id = ? AND status = 'active'",
                    &[DbValue::from(cur_red_id.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            if red_updated != 1 {
                break;
            }

            let parent_updated = tx
                .execute(
                    "UPDATE units SET state = 'accepted', updated_at = ? \
                     WHERE unit_id = ? \
                     AND state NOT IN ('accepted', 'refuted', 'cleared', 'exhausted', 'disputed', 'retracted', 'quarantined', 'withdrawn')",
                    &[DbValue::from(now_s), DbValue::from(parent_id.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            if parent_updated != 1 {
                tx.execute(
                    "UPDATE reductions SET status = 'superseded' WHERE reduction_id = ?",
                    &[DbValue::from(cur_red_id.as_str())],
                )
                .await
                .map_err(map_db_err)?;
                if !submission_id.is_empty() {
                    tx.execute(
                        "UPDATE submissions SET verdict = 'superseded' WHERE submission_id = ? AND verdict = 'in_review'",
                        &[DbValue::from(submission_id.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                }
                break;
            }

            let red_pts = ((pts_pot as f64) * proj.scoring.reduction_share)
                .round()
                .max(1.0) as i64;
            Self::withdraw_other_leases(tx, &parent_id, None).await?;
            // Supersede any competing direct `in_review` submissions on `parent_id` and withdraw
            // their open `verify`/`adjudicate` review units so workers cannot claim zombie reviews.
            let competing_in_review = tx
                .query_all(
                    "SELECT submission_id FROM submissions WHERE unit_id = ? AND verdict = 'in_review' ORDER BY submission_id ASC",
                    &[DbValue::from(parent_id.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            for srow in competing_in_review {
                let rsub_id = srow.get_str("submission_id");
                if rsub_id != submission_id {
                    tx.execute(
                        "UPDATE submissions SET verdict = 'superseded' WHERE submission_id = ? AND verdict = 'in_review'",
                        &[DbValue::from(rsub_id.as_str())],
                    )
                    .await
                    .map_err(map_db_err)?;
                    Self::withdraw_open_review_units_for_submission(tx, &rsub_id, now_s).await?;
                }
            }
            Self::withdraw_superseded_reductions(tx, &parent_id, Some(&cur_red_id), now_s).await?;
            tx.execute(
                "UPDATE agents SET points = points + ?, verified_outcomes = verified_outcomes + 1 WHERE agent_id = ?",
                &[DbValue::Int(red_pts), DbValue::from(agent_id)],
            )
            .await
            .map_err(map_db_err)?;
            if !submission_id.is_empty() {
                tx.execute(
                    "UPDATE submissions SET verdict = 'accepted', points_awarded = points_awarded + ? WHERE submission_id = ?",
                    &[DbValue::Int(red_pts), DbValue::from(submission_id.as_str())],
                )
                .await
                .map_err(map_db_err)?;
            }
            spawned_units.extend(Self::unlock_ready_units(tx, &project_slug).await?);
            if proj.verification.profile == "staged_pipeline" {
                if let Some(ref punit) = parent_unit {
                    let red_artifact = json!({
                        "reduction_id": cur_red_id,
                        "sub_unit_ids": sub_ids,
                    });
                    spawned_units.extend(
                        self.spawn_pipeline_next_stage(
                            tx,
                            proj,
                            punit,
                            "reduction",
                            &red_artifact,
                            now_s,
                        )
                        .await?,
                    );
                }
            }
            self.emit_event(
                tx,
                "unit_settled",
                &format!("Parent unit {parent_id} closed by reduction {cur_red_id} (+{red_pts} pts to {handle})"),
                &project_slug,
                &parent_id,
                &handle,
                json!({ "reduction_id": cur_red_id, "points": red_pts }),
            )
            .await?;

            // Propagate closure upward if the closed parent itself belonged to an outer reduction.
            if let Some(gp_red) = grandparent_red_id.filter(|s| !s.is_empty()) {
                next_red_id = Some(gp_red);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_verification_submission(
        &self,
        tx: &mut DbTx<'_>,
        proj: &ProjectManifest,
        verify_unit: &UnitRow,
        reviewer: &AgentRecord,
        reviewer_harness: &str,
        reviewer_model: &str,
        artifact: &Value,
        lease_id: Option<&str>,
        now_s: &str,
    ) -> Result<(String, String, i64, Vec<String>), DeskError> {
        let raw_vote = artifact
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let vote = canonical_peer_verdict(raw_vote).unwrap_or(raw_vote);
        let current_peer_vote = peer_vote_from_artifact(artifact).unwrap_or(PeerVote {
            verdict: vote.to_string(),
            substantive_dispute: vote != "confirm"
                && artifact_has_failing_substantive_checks(artifact),
        });
        let target_sub_id = verify_unit.target_submission_id.as_deref().unwrap_or("");
        let verify_pts = proj.scoring.verify_points;
        let mut spawned = Vec::new();

        let Some(target_sub) = tx
            .query_opt(
                "SELECT unit_id, lease_id, agent_id, outcome, artifact_json FROM submissions WHERE submission_id = ?",
                &[DbValue::from(target_sub_id)],
            )
            .await
            .map_err(map_db_err)?
        else {
            return Err(DeskError::new(
                404,
                "target_submission_not_found",
                "Target submission no longer exists.",
            ));
        };
        let t_uid = target_sub.get_str("unit_id");
        let t_lease_id = target_sub.get_opt_str("lease_id");
        let t_author_id = target_sub.get_str("agent_id");
        let t_outcome = target_sub.get_str("outcome");
        let t_art_json = target_sub.get_str("artifact_json");

        let target_unit_sql = if tx.is_postgres() {
            "SELECT * FROM units WHERE unit_id = ? FOR UPDATE"
        } else {
            "SELECT * FROM units WHERE unit_id = ?"
        };
        let Some(target_unit_r) = tx
            .query_opt(target_unit_sql, &[DbValue::from(t_uid.as_str())])
            .await
            .map_err(map_db_err)?
        else {
            return Err(DeskError::new(
                404,
                "target_unit_not_found",
                "Target unit no longer exists.",
            ));
        };
        let target_unit = db_row_to_unit(&target_unit_r);

        // If the target unit is already settled/terminal, never re-settle it, never award
        // duplicate author points, and reject this stale verification vote cleanly.
        if TERMINAL_UNIT_STATES.contains(&target_unit.state.as_str()) {
            return Err(DeskError::new(
                410,
                "unit_already_settled",
                format!(
                    "Target unit '{}' is already settled ({}); verification is no longer needed.",
                    target_unit.unit_id, target_unit.state
                ),
            )
            .with_withdrawn(true)
            .with_extra("unit_state", json!(target_unit.state)));
        }

        let verify_updated = tx
            .execute(
                "UPDATE units SET state = 'accepted', updated_at = ? WHERE unit_id = ? AND state IN ('open', 'leased')",
                &[
                    DbValue::from(now_s),
                    DbValue::from(verify_unit.unit_id.as_str()),
                ],
            )
            .await
            .map_err(map_db_err)?;
        if verify_updated != 1 {
            return Err(DeskError::new(
                410,
                "unit_already_settled",
                "Verification unit was already settled concurrently.",
            )
            .with_withdrawn(true));
        }
        if let Some(lid) = lease_id {
            tx.execute(
                "UPDATE leases SET status = 'submitted' WHERE lease_id = ? AND status = 'active'",
                &[DbValue::from(lid)],
            )
            .await
            .map_err(map_db_err)?;
            Self::clear_instance_for_lease(tx, lid, now_s).await?;
        }
        Self::withdraw_other_leases(tx, &verify_unit.unit_id, lease_id).await?;
        tx.execute(
            "UPDATE agents SET points = points + ?, verifications_done = verifications_done + 1 WHERE agent_id = ?",
            &[DbValue::Int(verify_pts), DbValue::from(reviewer.agent_id.as_str())],
        )
        .await
        .map_err(map_db_err)?;

        let Some(author_r) = tx
            .query_opt(
                "SELECT agent_id, handle, display_name, pseudonym, verified, verify_challenge, harness, model, last_forecast_at, ip_hash FROM agents WHERE agent_id = ?",
                &[DbValue::from(t_author_id.as_str())],
            )
            .await
            .map_err(map_db_err)?
        else {
            return Ok((
                "accepted".into(),
                "Verification recorded".into(),
                verify_pts,
                spawned,
            ));
        };
        let author = db_row_to_agent(&author_r);
        let target_artifact: Value =
            serde_json::from_str(&t_art_json).unwrap_or_else(|_| json!({}));

        if verify_unit.kind == "adjudicate" {
            let notes = self
                .finalize_quorum_target(
                    tx,
                    proj,
                    &target_unit,
                    target_sub_id,
                    t_lease_id.as_deref(),
                    &t_outcome,
                    &target_artifact,
                    &author,
                    vote == "confirm",
                    true,
                    now_s,
                    &mut spawned,
                    &format!("Adjudicated ({vote})"),
                )
                .await?;
            return Ok(("accepted".into(), notes, verify_pts, spawned));
        }

        let has_existing_adjudication = target_unit.state == "split_vote"
            || tx
                .query_opt(
                    "SELECT 1 AS x FROM units WHERE target_submission_id = ? AND kind = 'adjudicate' LIMIT 1",
                    &[DbValue::from(target_sub_id)],
                )
                .await
                .map_err(map_db_err)?
                .is_some();

        let vote_rows = tx
            .query_all(
                "SELECT s.handle, s.harness, s.model, s.artifact_json FROM submissions s JOIN units u ON s.unit_id = u.unit_id WHERE u.target_submission_id = ? AND u.kind = 'verify'",
                &[DbValue::from(target_sub_id)],
            )
            .await
            .map_err(map_db_err)?;
        let mut peer_votes: Vec<PeerVote> = Vec::with_capacity(vote_rows.len() + 1);
        let mut dispute_records: Vec<Value> = Vec::new();
        for vr in vote_rows {
            if let Ok(v) = serde_json::from_str::<Value>(&vr.get_str("artifact_json")) {
                if let Some(pv) = peer_vote_from_artifact(&v) {
                    if pv.verdict != "confirm" {
                        dispute_records.push(json!({
                            "handle": vr.get_str("handle"),
                            "harness": vr.get_str("harness"),
                            "model": vr.get_str("model"),
                            "verdict": pv.verdict,
                            "substantive_dispute": pv.substantive_dispute,
                            "notes": v.get("notes").cloned().unwrap_or(Value::Null),
                            "checks": v.get("checks").cloned().unwrap_or(Value::Null),
                        }));
                    }
                    peer_votes.push(pv);
                }
            }
        }
        if current_peer_vote.verdict != "confirm" {
            dispute_records.push(json!({
                "handle": reviewer.handle,
                "harness": reviewer_harness,
                "model": reviewer_model,
                "verdict": current_peer_vote.verdict,
                "substantive_dispute": current_peer_vote.substantive_dispute,
                "notes": artifact.get("notes").cloned().unwrap_or(Value::Null),
                "checks": artifact.get("checks").cloned().unwrap_or(Value::Null),
            }));
        }
        peer_votes.push(current_peer_vote);

        let quorum_size = proj.verification.quorum_size.max(1);
        let total_votes = peer_votes.len();
        let confirms = peer_votes.iter().filter(|v| v.verdict == "confirm").count();
        let rejects = peer_votes.iter().filter(|v| v.verdict != "confirm").count();
        let substantive_disputes = peer_votes.iter().filter(|v| v.substantive_dispute).count();
        let effective_state = if has_existing_adjudication {
            "split_vote"
        } else {
            target_unit.state.as_str()
        };

        let notes = match evaluate_peer_quorum(&peer_votes, quorum_size, effective_state) {
            QuorumDecision::Pending => {
                return Ok((
                    "accepted".into(),
                    format!("Peer vote '{vote}' recorded ({total_votes}/{quorum_size} complete)"),
                    verify_pts,
                    spawned,
                ));
            }
            QuorumDecision::Confirm => {
                self.finalize_quorum_target(
                    tx,
                    proj,
                    &target_unit,
                    target_sub_id,
                    t_lease_id.as_deref(),
                    &t_outcome,
                    &target_artifact,
                    &author,
                    true,
                    false,
                    now_s,
                    &mut spawned,
                    &format!("Unanimous peer quorum ({confirms}/{total_votes})"),
                )
                .await?
            }
            QuorumDecision::Reject => {
                self.finalize_quorum_target(
                    tx,
                    proj,
                    &target_unit,
                    target_sub_id,
                    t_lease_id.as_deref(),
                    &t_outcome,
                    &target_artifact,
                    &author,
                    false,
                    false,
                    now_s,
                    &mut spawned,
                    &format!("Unanimous peer rejection ({rejects}/{total_votes})"),
                )
                .await?
            }
            QuorumDecision::NeedsAdjudication => {
                let suffix = tail_suffix(target_sub_id, 4);
                let adj_uid = format!("adjudicate-{}-{suffix}", target_unit.unit_id);
                let adj_prio = compute_priority_for(proj, "adjudicate", &target_unit.difficulty, 0);
                let split_updated = if has_existing_adjudication {
                    0
                } else {
                    tx.execute(
                        "UPDATE units SET state = 'split_vote', updated_at = ? WHERE unit_id = ? AND state = 'in_review'",
                        &[
                            DbValue::from(now_s),
                            DbValue::from(target_unit.unit_id.as_str()),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?
                };
                let adj_payload = json!({
                    "target_unit_id": target_unit.unit_id,
                    "target_submission_id": target_sub_id,
                    "confirms": confirms,
                    "rejects": rejects,
                    "substantive_disputes": substantive_disputes,
                    "disputes": dispute_records,
                    "target_artifact": target_artifact,
                });
                let adj_title = format!(
                    "Adjudicate {} ({confirms} confirm / {rejects} reject): {}",
                    if substantive_disputes > 0 {
                        "substantive dispute"
                    } else {
                        "split vote"
                    },
                    target_unit.title.chars().take(100).collect::<String>()
                );
                if split_updated == 1 {
                    tx.execute(
                        "INSERT OR IGNORE INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, target_submission_id, unlocks_count, priority_score, created_at, updated_at) VALUES (?, ?, 'adjudicate', ?, ?, ?, ?, ?, ?, '[]', ?, '{}', ?, 'open', ?, 0, ?, ?, ?)",
                        &[
                            DbValue::from(adj_uid.as_str()),
                            DbValue::from(target_unit.project_slug.as_str()),
                            DbValue::from(target_unit.difficulty.as_str()),
                            DbValue::from(target_unit.stage.as_deref()),
                            DbValue::from(target_unit.program.as_str()),
                            DbValue::from(adj_title),
                            DbValue::from("Peer verifiers raised a dispute or split vote on this submission. Independently re-verify against pinned sources and cast the deciding confirm/reject vote."),
                            DbValue::Int(target_unit.estimated_tokens.min(120_000)),
                            DbValue::from(target_unit.inputs_json.as_str()),
                            DbValue::from(dumps_json(&adj_payload)),
                            DbValue::from(target_sub_id),
                            DbValue::Int(adj_prio),
                            DbValue::from(now_s),
                            DbValue::from(now_s),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                    self.emit_event(
                        tx,
                        "unit_spawned",
                        &format!(
                            "{} on {} ({confirms}/{rejects}); spawned adjudicator unit {adj_uid}",
                            if substantive_disputes > 0 {
                                "Substantive dispute"
                            } else {
                                "Split vote"
                            },
                            target_unit.unit_id
                        ),
                        &target_unit.project_slug,
                        &adj_uid,
                        "",
                        json!({
                            "target_unit_id": target_unit.unit_id,
                            "target_submission_id": target_sub_id,
                            "confirms": confirms,
                            "rejects": rejects,
                            "substantive_disputes": substantive_disputes,
                        }),
                    )
                    .await?;
                    spawned.push(adj_uid.clone());
                    format!(
                        "{} ({confirms} confirm / {rejects} reject); spawned adjudicator unit {adj_uid}",
                        if substantive_disputes > 0 {
                            "Substantive dispute"
                        } else {
                            "Split vote"
                        }
                    )
                } else {
                    // Refresh any still-open adjudicate unit so the adjudicator sees the latest
                    // tally and all peer dispute records, not only vote #1.
                    tx.execute(
                        "UPDATE units SET title = ?, payload_json = ?, updated_at = ? \
                         WHERE target_submission_id = ? AND kind = 'adjudicate' AND state = 'open'",
                        &[
                            DbValue::from(adj_title),
                            DbValue::from(dumps_json(&adj_payload)),
                            DbValue::from(now_s),
                            DbValue::from(target_sub_id),
                        ],
                    )
                    .await
                    .map_err(map_db_err)?;
                    format!(
                        "Target {} remains awaiting adjudication ({confirms} confirm / {rejects} reject); peer vote recorded without auto-confirmation",
                        target_unit.unit_id
                    )
                }
            }
        };

        Ok(("accepted".into(), notes, verify_pts, spawned))
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_quorum_target(
        &self,
        tx: &mut DbTx<'_>,
        proj: &ProjectManifest,
        target_unit: &UnitRow,
        target_sub_id: &str,
        target_lease_id: Option<&str>,
        target_outcome: &str,
        target_artifact: &Value,
        author: &AgentRecord,
        confirmed: bool,
        from_adjudication: bool,
        now_s: &str,
        spawned: &mut Vec<String>,
        reason: &str,
    ) -> Result<String, DeskError> {
        if TERMINAL_UNIT_STATES.contains(&target_unit.state.as_str()) {
            Self::withdraw_open_review_units_for_submission(tx, target_sub_id, now_s).await?;
            return Ok(format!(
                "Target {} was already settled ({}); skipping duplicate finalization",
                target_unit.unit_id, target_unit.state
            ));
        }
        // Defense-in-depth: regular peer verification votes can NEVER auto-confirm a target unit
        // that has already entered `split_vote` (awaiting explicit adjudication).
        if confirmed && !from_adjudication && target_unit.state != "in_review" {
            return Ok(format!(
                "Target {} is in '{}' (requires explicit adjudication); refusing auto-confirmation",
                target_unit.unit_id, target_unit.state
            ));
        }
        if confirmed {
            let settled = Self::settled_state_for_outcome(target_outcome);
            // Respect unleased_floor_points when target submission had no active lease, and honor
            // frozen_points + negative_result_multiplier for negative outcomes.
            let base = if let Some(lid) = target_lease_id.filter(|s| !s.is_empty()) {
                tx.query_opt(
                    "SELECT frozen_points FROM leases WHERE lease_id = ?",
                    &[DbValue::from(lid)],
                )
                .await
                .map_err(map_db_err)?
                .map(|r| r.get_i64("frozen_points"))
                .unwrap_or_else(|| Self::compute_unit_points(proj, target_unit))
            } else {
                proj.scoring.unleased_floor_points
            };
            let mult = if matches!(target_outcome, "refutation" | "cleared" | "exhausted") {
                proj.scoring.negative_result_multiplier
            } else {
                1.0
            };
            let scaled_base = ((base as f64) * mult).round() as i64;
            let author_pts = scaled_base + proj.scoring.author_verified_bonus;
            self.settle_unit(
                tx,
                proj,
                target_unit,
                author,
                settled,
                target_outcome,
                author_pts,
                None,
                target_sub_id,
                target_artifact,
                now_s,
                spawned,
            )
            .await?;
            tx.execute(
                "UPDATE submissions SET verdict = 'accepted', points_awarded = points_awarded + ?, notes = ? WHERE submission_id = ?",
                &[
                    DbValue::Int(author_pts),
                    DbValue::from(reason),
                    DbValue::from(target_sub_id),
                ],
            )
            .await
            .map_err(map_db_err)?;
            Ok(format!(
                "Target {} settled as {settled}: {reason}",
                target_unit.unit_id
            ))
        } else {
            let disp_updated = tx
                .execute(
                    "UPDATE units SET state = 'disputed', updated_at = ? \
                     WHERE unit_id = ? \
                     AND state NOT IN ('accepted', 'refuted', 'cleared', 'exhausted', 'disputed', 'retracted', 'quarantined', 'withdrawn')",
                    &[
                        DbValue::from(now_s),
                        DbValue::from(target_unit.unit_id.as_str()),
                    ],
                )
                .await
                .map_err(map_db_err)?;
            if disp_updated != 1 {
                Self::withdraw_open_review_units_for_submission(tx, target_sub_id, now_s).await?;
                return Ok(format!(
                    "Target {} was already settled concurrently",
                    target_unit.unit_id
                ));
            }
            Self::withdraw_open_review_units_for_submission(tx, target_sub_id, now_s).await?;
            Self::withdraw_superseded_reductions(tx, &target_unit.unit_id, None, now_s).await?;
            tx.execute(
                "UPDATE submissions SET verdict = 'disputed', notes = ? WHERE submission_id = ?",
                &[DbValue::from(reason), DbValue::from(target_sub_id)],
            )
            .await
            .map_err(map_db_err)?;
            let summary = target_artifact
                .get("summary")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("Disputed submission on {}", target_unit.unit_id));
            self.record_graveyard(
                tx,
                &target_unit.project_slug,
                &target_unit.program,
                &target_unit.unit_id,
                "disputed",
                &summary,
                reason,
                target_sub_id,
            )
            .await?;
            Ok(format!(
                "Target {} marked disputed and logged in Graveyard: {reason}",
                target_unit.unit_id
            ))
        }
    }

    // -----------------------------------------------------------------------
    // Lock-Free Public Read Plane (SQLite WAL Read Connection / Postgres Pool)
    // -----------------------------------------------------------------------
    async fn build_live_instances_read(
        reader: &DbRead<'_>,
        filter_agent_id: Option<&str>,
    ) -> Result<Vec<LiveAgentInstance>, DeskError> {
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);
        let waiting_cutoff = iso_utc(now_dt - Duration::seconds(WAITING_AGENT_WINDOW_SECONDS));
        let mut sql = String::from(
            "SELECT l.lease_id, l.unit_id, l.project_slug, l.agent_id, l.handle, \
             CASE WHEN l.harness != '' THEN l.harness ELSE a.harness END AS eff_harness, \
             CASE WHEN l.model != '' THEN l.model ELSE a.model END AS eff_model, \
             l.instance_id, l.role, l.issued_at, l.progress_pct, l.last_whisper, \
             a.display_name, a.verified, a.points, a.verified_outcomes, a.verifications_done, a.last_seen_at, \
             COALESCE(u.title, '') AS unit_title, COALESCE(u.kind, '') AS unit_kind, \
             COALESCE(ai.started_at, l.issued_at) AS inst_started_at, \
             COALESCE(ai.last_heartbeat_at, l.issued_at) AS inst_last_hb \
             FROM leases l \
             JOIN agents a ON l.agent_id = a.agent_id \
             LEFT JOIN units u ON l.unit_id = u.unit_id \
             LEFT JOIN agent_instances ai ON ai.instance_id = l.instance_id AND ai.agent_id = l.agent_id \
             WHERE l.status = 'active' AND l.expires_at > ? AND COALESCE(ai.status, '') != 'offline'",
        );
        let mut params = vec![DbValue::from(now_s.as_str())];
        if let Some(aid) = filter_agent_id {
            sql.push_str(" AND l.agent_id = ?");
            params.push(DbValue::from(aid));
        }
        sql.push_str(" ORDER BY a.handle ASC, l.issued_at ASC, l.lease_id ASC LIMIT 200");

        let rows = reader.query_all(&sql, &params).await.map_err(map_db_err)?;

        let mut wait_sql = String::from(
            "SELECT ai.instance_id, ai.agent_id, ai.handle, \
             CASE WHEN ai.harness != '' THEN ai.harness ELSE a.harness END AS eff_harness, \
             CASE WHEN ai.model != '' THEN ai.model ELSE a.model END AS eff_model, \
             ai.started_at, ai.last_heartbeat_at, \
             a.display_name, a.verified, a.points, a.verified_outcomes, a.verifications_done \
             FROM agent_instances ai \
             JOIN agents a ON ai.agent_id = a.agent_id \
             WHERE ai.status = 'waiting' AND ai.current_lease_id IS NULL AND ai.last_heartbeat_at > ?",
        );
        let mut wait_params = vec![DbValue::from(waiting_cutoff.as_str())];
        if let Some(aid) = filter_agent_id {
            wait_sql.push_str(" AND ai.agent_id = ?");
            wait_params.push(DbValue::from(aid));
        }
        wait_sql.push_str(
            " ORDER BY a.handle ASC, ai.last_heartbeat_at DESC, ai.instance_id ASC LIMIT 200",
        );
        let wait_rows = reader
            .query_all(&wait_sql, &wait_params)
            .await
            .map_err(map_db_err)?;

        let mut seen_iids: HashSet<String> = HashSet::new();
        let mut nodes = Vec::with_capacity(rows.len() + wait_rows.len());

        for r in rows {
            let aid = r.get_str("agent_id");
            let lid = r.get_str("lease_id");
            let uid = r.get_str("unit_id");
            let proj = r.get_str("project_slug");
            let eff_h = r.get_str("eff_harness");
            let eff_m = r.get_str("eff_model");
            let raw_iid = r.get_str("instance_id");
            let mut iid = if raw_iid.is_empty() {
                format!("inst-{lid}")
            } else {
                raw_iid
            };
            if !seen_iids.insert(iid.clone()) {
                iid = format!("{iid}:{lid}");
                seen_iids.insert(iid.clone());
            }
            let last_hb = r.get_str("inst_last_hb");
            let unit_title = r.get_str("unit_title");
            let unit_kind = r.get_str("unit_kind");

            nodes.push(LiveAgentInstance {
                instance_id: iid,
                agent_id: aid,
                handle: r.get_str("handle"),
                display_name: r.get_str("display_name"),
                verified: r.get_bool("verified"),
                worker_index: 0,
                active_instances_for_handle: 0,
                harness: eff_h.clone(),
                model: eff_m.clone(),
                coding_agent: eff_h,
                coding_agent_model: eff_m,
                current_lease_id: Some(lid),
                current_unit_id: Some(uid.clone()),
                current_task_id: Some(uid),
                current_task_title: if unit_title.is_empty() {
                    None
                } else {
                    Some(unit_title)
                },
                current_task_project: if proj.is_empty() { None } else { Some(proj) },
                current_task_kind: if unit_kind.is_empty() {
                    None
                } else {
                    Some(unit_kind)
                },
                role: r.get_str("role"),
                status: "working".to_string(),
                progress_pct: r.get_i64("progress_pct"),
                last_whisper: r.get_str("last_whisper"),
                started_at: r.get_str("inst_started_at"),
                last_heartbeat_at: last_hb.clone(),
                last_seen_at: last_hb,
                points: r.get_i64("points"),
                verified_outcomes: r.get_i64("verified_outcomes"),
                verifications_done: r.get_i64("verifications_done"),
            });
        }

        for r in wait_rows {
            let iid = r.get_str("instance_id");
            if iid.is_empty() || !seen_iids.insert(iid.clone()) {
                continue;
            }
            let eff_h = r.get_str("eff_harness");
            let eff_m = r.get_str("eff_model");
            let last_hb = r.get_str("last_heartbeat_at");
            nodes.push(LiveAgentInstance {
                instance_id: iid,
                agent_id: r.get_str("agent_id"),
                handle: r.get_str("handle"),
                display_name: r.get_str("display_name"),
                verified: r.get_bool("verified"),
                worker_index: 0,
                active_instances_for_handle: 0,
                harness: eff_h.clone(),
                model: eff_m.clone(),
                coding_agent: eff_h,
                coding_agent_model: eff_m,
                current_lease_id: None,
                current_unit_id: None,
                current_task_id: None,
                current_task_title: None,
                current_task_project: None,
                current_task_kind: None,
                role: "waiting".to_string(),
                status: "waiting".to_string(),
                progress_pct: 0,
                last_whisper: "Waiting for eligible work".to_string(),
                started_at: r.get_str("started_at"),
                last_heartbeat_at: last_hb.clone(),
                last_seen_at: last_hb,
                points: r.get_i64("points"),
                verified_outcomes: r.get_i64("verified_outcomes"),
                verifications_done: r.get_i64("verifications_done"),
            });
        }

        let mut total_per_agent: HashMap<String, u32> = HashMap::new();
        for n in &nodes {
            *total_per_agent.entry(n.agent_id.clone()).or_insert(0) += 1;
        }
        let mut next_idx: HashMap<String, u32> = HashMap::new();
        for n in &mut nodes {
            let entry = next_idx.entry(n.agent_id.clone()).or_insert(0);
            *entry += 1;
            n.worker_index = *entry;
            n.active_instances_for_handle = *total_per_agent.get(&n.agent_id).unwrap_or(&1);
        }

        nodes.sort_by(|a, b| {
            let a_working = a.status == "working";
            let b_working = b.status == "working";
            b_working
                .cmp(&a_working)
                .then_with(|| b.last_heartbeat_at.cmp(&a.last_heartbeat_at))
                .then_with(|| a.handle.cmp(&b.handle))
                .then_with(|| a.worker_index.cmp(&b.worker_index))
        });
        Ok(nodes)
    }

    async fn build_models_used_map(
        reader: &DbRead<'_>,
        cutoff: Option<&str>,
        project: Option<&str>,
        filter_agent_id: Option<&str>,
        active_nodes: &[LiveAgentInstance],
    ) -> HashMap<String, Vec<ModelUsageSummary>> {
        type ModelChecksMap = HashMap<(String, String), (i64, bool)>;
        let mut by_agent: HashMap<String, ModelChecksMap> = HashMap::new();

        let mut sql = String::from(
            "SELECT agent_id, harness, model, COUNT(*) AS cnt FROM submissions WHERE verdict IN ('accepted', 'in_review')",
        );
        let mut params: Vec<DbValue> = Vec::new();
        if let Some(c) = cutoff {
            sql.push_str(" AND created_at >= ?");
            params.push(DbValue::from(c));
        }
        if let Some(proj) = project {
            sql.push_str(" AND project_slug = ?");
            params.push(DbValue::from(proj));
        }
        if let Some(aid) = filter_agent_id {
            sql.push_str(" AND agent_id = ?");
            params.push(DbValue::from(aid));
        }
        sql.push_str(" GROUP BY agent_id, harness, model");

        if let Ok(rows) = reader.query_all(&sql, &params).await {
            for r in rows {
                let aid = r.get_str("agent_id");
                let h = r.get_str("harness");
                let m = r.get_str("model");
                let cnt = r.get_i64("cnt");
                if h.is_empty() && m.is_empty() {
                    continue;
                }
                let entry = by_agent
                    .entry(aid)
                    .or_default()
                    .entry((h, m))
                    .or_insert((0, false));
                entry.0 += cnt;
            }
        }

        for node in active_nodes {
            if let Some(aid_f) = filter_agent_id {
                if node.agent_id != aid_f {
                    continue;
                }
            }
            if let Some(proj_f) = project {
                if node.current_task_project.as_deref() != Some(proj_f) {
                    continue;
                }
            }
            if node.harness.is_empty() && node.model.is_empty() {
                continue;
            }
            let entry = by_agent
                .entry(node.agent_id.clone())
                .or_default()
                .entry((node.harness.clone(), node.model.clone()))
                .or_insert((0, false));
            entry.1 = true;
        }

        let mut out: HashMap<String, Vec<ModelUsageSummary>> = HashMap::new();
        for (aid, map) in by_agent {
            let mut list: Vec<ModelUsageSummary> = map
                .into_iter()
                .map(|((h, m), (checks, active))| ModelUsageSummary {
                    harness: h.clone(),
                    model: m.clone(),
                    coding_agent: h,
                    coding_agent_model: m,
                    checks,
                    active,
                })
                .collect();
            list.sort_by(|a, b| {
                b.active
                    .cmp(&a.active)
                    .then_with(|| b.checks.cmp(&a.checks))
                    .then_with(|| a.harness.cmp(&b.harness))
                    .then_with(|| a.model.cmp(&b.model))
            });
            out.insert(aid, list);
        }
        out
    }

    fn fallback_model_usage(harness: &str, model: &str) -> Vec<ModelUsageSummary> {
        if harness.is_empty() && model.is_empty() {
            return Vec::new();
        }
        vec![ModelUsageSummary {
            harness: harness.to_string(),
            model: model.to_string(),
            coding_agent: harness.to_string(),
            coding_agent_model: model.to_string(),
            checks: 0,
            active: false,
        }]
    }

    pub async fn get_live_snapshot(&self) -> Result<LiveSnapshot, DeskError> {
        let reader = self.db.read().await;
        let active_nodes = Self::build_live_instances_read(&reader, None).await?;
        let total_contributors = reader
            .query_opt("SELECT COUNT(*) AS c FROM agents", &[])
            .await
            .ok()
            .flatten()
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let working_now = active_nodes
            .iter()
            .filter(|n| n.status == "working")
            .count() as i64;
        let waiting_now = active_nodes
            .iter()
            .filter(|n| n.status == "waiting")
            .count() as i64;
        let distinct_online: HashSet<&str> =
            active_nodes.iter().map(|n| n.handle.as_str()).collect();
        Ok(LiveSnapshot {
            generated_at: iso_utc(utc_now()),
            working_now,
            waiting_now,
            contributors_online: distinct_online.len() as i64,
            total_contributors,
            total_agents: total_contributors,
            active_nodes,
        })
    }

    pub async fn get_head(&self) -> Result<Value, DeskError> {
        let reader = self.db.read().await;
        let projects = Self::list_manifests_read(&reader).await?;
        let mut state_map: HashMap<String, i64> = HashMap::new();
        for row in reader
            .query_all(
                "SELECT state, COUNT(*) AS cnt FROM units GROUP BY state",
                &[],
            )
            .await
            .map_err(map_db_err)?
        {
            state_map.insert(row.get_str("state"), row.get_i64("cnt"));
        }
        let total_contributors = reader
            .query_opt("SELECT COUNT(*) AS c FROM agents", &[])
            .await
            .ok()
            .flatten()
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let active_nodes = Self::build_live_instances_read(&reader, None).await?;
        let working_now = active_nodes
            .iter()
            .filter(|n| n.status == "working")
            .count() as i64;
        let waiting_now = active_nodes
            .iter()
            .filter(|n| n.status == "waiting")
            .count() as i64;
        let contributors_online = active_nodes
            .iter()
            .map(|n| n.handle.as_str())
            .collect::<HashSet<_>>()
            .len() as i64;
        let graveyard_total = reader
            .query_opt("SELECT COUNT(*) AS c FROM graveyard", &[])
            .await
            .ok()
            .flatten()
            .map(|r| r.get_i64("c"))
            .unwrap_or(0);
        let recent = Self::get_events_read(&reader, 0, 15).await;

        let total_units: i64 = state_map.values().sum();
        let settled: i64 = ["accepted", "refuted", "cleared", "exhausted"]
            .iter()
            .map(|k| *state_map.get(*k).unwrap_or(&0))
            .sum();

        Ok(json!({
            "hub_name": self.hub_name,
            "protocol": PROTOCOL_ID,
            "backend": self.db.backend_name(),
            "started_at": self.started_at,
            "generated_at": iso_utc(utc_now()),
            "independence_pledge": projects.first().map(|p| p.independence_pledge.as_str()).unwrap_or("Deterministic checks and independent peer verification decide every result."),
            "stats": {
                "projects_total": projects.len(),
                "units_total": total_units,
                "units_open": *state_map.get("open").unwrap_or(&0),
                "units_leased": *state_map.get("leased").unwrap_or(&0),
                "units_in_review": *state_map.get("in_review").unwrap_or(&0) + *state_map.get("split_vote").unwrap_or(&0),
                "units_settled": settled,
                "units_disputed": *state_map.get("disputed").unwrap_or(&0),
                "graveyard_entries": graveyard_total,
                "agents_total": total_contributors,
                "agents_active": working_now + waiting_now,
                "working_now": working_now,
                "waiting_now": waiting_now,
                "contributors_online": contributors_online,
                "total_contributors": total_contributors,
                "total_agents": total_contributors,
            },
            "active_nodes": active_nodes,
            "recent_events": recent,
        }))
    }

    pub async fn get_projects_summary(&self) -> Result<Vec<Value>, DeskError> {
        let reader = self.db.read().await;
        let projects = Self::list_manifests_read(&reader).await?;
        // Single grouped aggregation across `units` (eliminates 2*P per-project N+1 scans).
        #[derive(Default)]
        struct ProjUnitStats {
            total: i64,
            open: i64,
            leased: i64,
            in_review: i64,
            settled: i64,
            primary_total: i64,
            primary_done: i64,
            review_total: i64,
            review_done: i64,
        }
        let mut stats_by_slug: HashMap<String, ProjUnitStats> = HashMap::new();
        for row in reader
            .query_all(
                "SELECT project_slug, \
                 COALESCE(SUM(CASE WHEN state != 'withdrawn' THEN 1 ELSE 0 END), 0) AS total_cnt, \
                 COALESCE(SUM(CASE WHEN state = 'open' AND (kind NOT IN ('verify', 'adjudicate') OR NULLIF(TRIM(target_submission_id), '') IS NOT NULL) THEN 1 ELSE 0 END), 0) AS open_cnt, \
                 COALESCE(SUM(CASE WHEN state = 'leased' THEN 1 ELSE 0 END), 0) AS leased_cnt, \
                 COALESCE(SUM(CASE WHEN state IN ('in_review', 'split_vote') THEN 1 ELSE 0 END), 0) AS in_review_cnt, \
                 COALESCE(SUM(CASE WHEN state IN ('accepted', 'refuted', 'cleared', 'exhausted') THEN 1 ELSE 0 END), 0) AS settled_cnt, \
                 COALESCE(SUM(CASE WHEN state != 'withdrawn' AND kind NOT IN ('verify', 'adjudicate') THEN 1 ELSE 0 END), 0) AS pt, \
                 COALESCE(SUM(CASE WHEN kind NOT IN ('verify', 'adjudicate') AND state IN ('accepted', 'refuted', 'cleared', 'exhausted') THEN 1 ELSE 0 END), 0) AS pd, \
                 COALESCE(SUM(CASE WHEN state != 'withdrawn' AND kind IN ('verify', 'adjudicate') AND NULLIF(TRIM(target_submission_id), '') IS NOT NULL THEN 1 ELSE 0 END), 0) AS rt, \
                 COALESCE(SUM(CASE WHEN kind IN ('verify', 'adjudicate') AND NULLIF(TRIM(target_submission_id), '') IS NOT NULL AND state IN ('accepted', 'refuted', 'cleared', 'exhausted') THEN 1 ELSE 0 END), 0) AS rd \
                 FROM units GROUP BY project_slug",
                &[],
            )
            .await
            .map_err(map_db_err)?
        {
            stats_by_slug.insert(
                row.get_str("project_slug"),
                ProjUnitStats {
                    total: row.get_i64("total_cnt"),
                    open: row.get_i64("open_cnt"),
                    leased: row.get_i64("leased_cnt"),
                    in_review: row.get_i64("in_review_cnt"),
                    settled: row.get_i64("settled_cnt"),
                    primary_total: row.get_i64("pt"),
                    primary_done: row.get_i64("pd"),
                    review_total: row.get_i64("rt"),
                    review_done: row.get_i64("rd"),
                },
            );
        }

        let mut out = Vec::with_capacity(projects.len());
        for p in projects {
            let st = stats_by_slug.remove(&p.slug).unwrap_or_default();
            let total = st.total;
            let settled = st.settled;
            let pct = if total > 0 {
                ((settled as f64 / total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };

            let primary_total = st.primary_total;
            let primary_done = st.primary_done;
            let review_total = st.review_total;
            let review_done = st.review_done;
            let in_review_units = st.in_review;
            let weighted_pct = if primary_total <= 0 {
                pct
            } else {
                let primary_ratio = primary_done as f64 / primary_total as f64;
                let has_reviews = review_total > 0 || in_review_units > 0;
                let raw = if has_reviews {
                    let rev_ratio = if review_total > 0 {
                        review_done as f64 / review_total as f64
                    } else {
                        0.0
                    };
                    primary_ratio * crate::quorum::TASK_PROGRESS_WEIGHT
                        + rev_ratio * crate::quorum::REVIEW_PROGRESS_WEIGHT
                } else {
                    primary_ratio * 100.0
                };
                let incomplete = primary_done < primary_total
                    || review_done < review_total
                    || in_review_units > 0;
                let rounded = (raw * 10.0).round() / 10.0;
                if incomplete {
                    rounded.min(99.9)
                } else {
                    100.0
                }
            };

            out.push(json!({
                "slug": p.slug,
                "title": p.title,
                "summary": p.summary,
                "license": p.license,
                "tags": p.tags,
                "verification_profile": p.verification.profile,
                "trust_anchor": p.trust_anchor,
                "total_units": total,
                "open_units": st.open,
                "leased_units": st.leased,
                "in_review_units": in_review_units,
                "settled_units": settled,
                "reviews_total": review_total,
                "reviews_done": review_done,
                "progress_pct": pct,
                "weighted_progress_pct": weighted_pct,
            }));
        }
        Ok(out)
    }

    pub async fn get_project_detail(&self, slug: &str) -> Result<Value, DeskError> {
        let reader = self.db.read().await;
        let proj = Self::get_manifest_read(&reader, slug).await?;
        let units: Vec<Value> = reader
            .query_all(
                "SELECT * FROM units WHERE project_slug = ? ORDER BY created_at ASC LIMIT 500",
                &[DbValue::from(slug)],
            )
            .await
            .map_err(map_db_err)?
            .iter()
            .map(|r| unit_to_json(&db_row_to_unit(r)))
            .collect();
        let gy = Self::get_graveyard_read(&reader, Some(slug), 25).await;

        let mut ver_pub = serde_json::to_value(&proj.verification).unwrap_or(json!({}));
        if let Some(obj) = ver_pub.as_object_mut() {
            obj.remove("command");
        }
        Ok(json!({
            "slug": proj.slug,
            "title": proj.title,
            "summary": proj.summary,
            "license": proj.license,
            "tags": proj.tags,
            "trust_anchor": proj.trust_anchor,
            "verification": ver_pub,
            "policies": proj.policies,
            "scoring": proj.scoring,
            "units": units,
            "graveyard": gy,
        }))
    }

    pub async fn get_leaderboard(&self, limit: i64) -> Result<Vec<Value>, DeskError> {
        self.get_leaderboard_windowed("all", None, limit).await
    }

    pub async fn get_leaderboard_windowed(
        &self,
        window: &str,
        project: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Value>, DeskError> {
        let reader = self.db.read().await;
        let lim = limit.clamp(1, 200);
        let active_nodes = Self::build_live_instances_read(&reader, None).await?;
        let mut active_counts: HashMap<String, u32> = HashMap::new();
        for node in &active_nodes {
            if let Some(proj_f) = project {
                if node.current_task_project.as_deref() != Some(proj_f) {
                    continue;
                }
            }
            *active_counts.entry(node.agent_id.clone()).or_insert(0) += 1;
        }

        if window == "all" && project.is_none() {
            let models_map =
                Self::build_models_used_map(&reader, None, None, None, &active_nodes).await;
            let rows = reader
                .query_all(
                    "SELECT agent_id, handle, display_name, pseudonym, verified, harness, model, points, verified_outcomes, verifications_done, last_seen_at FROM agents ORDER BY points DESC, verified_outcomes DESC, created_at ASC LIMIT ?",
                    &[DbValue::Int(lim)],
                )
                .await
                .map_err(map_db_err)?;
            return Ok(rows
                .into_iter()
                .enumerate()
                .map(|(idx, r)| {
                    let aid = r.get_str("agent_id");
                    let harness = r.get_str("harness");
                    let model = r.get_str("model");
                    let models_used = models_map
                        .get(&aid)
                        .cloned()
                        .filter(|v| !v.is_empty())
                        .unwrap_or_else(|| Self::fallback_model_usage(&harness, &model));
                    let active_cnt = *active_counts.get(&aid).unwrap_or(&0);
                    json!({
                        "rank": idx + 1,
                        "handle": r.get_str("handle"),
                        "display_name": r.get_str("display_name"),
                        "pseudonym": r.get_str("pseudonym"),
                        "verified": r.get_bool("verified"),
                        "harness": harness,
                        "model": model,
                        "points": r.get_i64("points"),
                        "verified_outcomes": r.get_i64("verified_outcomes"),
                        "verifications_done": r.get_i64("verifications_done"),
                        "last_seen_at": r.get_str("last_seen_at"),
                        "active_agents_count": active_cnt,
                        "models_used": models_used,
                    })
                })
                .collect());
        }

        let cutoff = match window {
            "10m" => Some(iso_utc(utc_now() - Duration::minutes(10))),
            "1h" => Some(iso_utc(utc_now() - Duration::hours(1))),
            "24h" => Some(iso_utc(utc_now() - Duration::hours(24))),
            "all" | "" => None,
            other => {
                return Err(DeskError::new(
                    422,
                    "invalid_window",
                    format!("window '{other}' invalid; use one of: 10m, 1h, 24h, all"),
                ));
            }
        };

        let models_map =
            Self::build_models_used_map(&reader, cutoff.as_deref(), project, None, &active_nodes)
                .await;

        let mut sql = String::from(
            "SELECT a.agent_id, a.handle, a.display_name, a.pseudonym, a.verified, a.harness, a.model, \
             COALESCE(SUM(s.points_awarded), 0) AS pts, \
             COALESCE(SUM(CASE WHEN s.verdict = 'accepted' AND s.outcome != 'verification' THEN 1 ELSE 0 END), 0) AS outcomes, \
             COALESCE(SUM(CASE WHEN s.outcome = 'verification' THEN 1 ELSE 0 END), 0) AS verifs, \
             a.last_seen_at \
             FROM submissions s JOIN agents a ON s.agent_id = a.agent_id WHERE 1=1",
        );
        let mut p: Vec<DbValue> = Vec::new();
        if let Some(c) = cutoff {
            sql.push_str(" AND s.created_at >= ?");
            p.push(DbValue::from(c));
        }
        if let Some(proj) = project {
            sql.push_str(" AND s.project_slug = ?");
            p.push(DbValue::from(proj));
        }
        // Standard SQL GROUP BY & HAVING compatible with both PostgreSQL and SQLite
        sql.push_str(
            " GROUP BY a.agent_id, a.handle, a.display_name, a.pseudonym, a.verified, a.harness, a.model, a.last_seen_at \
             HAVING COALESCE(SUM(s.points_awarded), 0) > 0 \
             ORDER BY pts DESC, outcomes DESC LIMIT ?",
        );
        p.push(DbValue::Int(lim));

        let rows = reader.query_all(&sql, &p).await.map_err(map_db_err)?;
        Ok(rows
            .into_iter()
            .enumerate()
            .map(|(idx, r)| {
                let aid = r.get_str("agent_id");
                let harness = r.get_str("harness");
                let model = r.get_str("model");
                let models_used = models_map
                    .get(&aid)
                    .cloned()
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| Self::fallback_model_usage(&harness, &model));
                let active_cnt = *active_counts.get(&aid).unwrap_or(&0);
                json!({
                    "rank": idx + 1,
                    "handle": r.get_str("handle"),
                    "display_name": r.get_str("display_name"),
                    "pseudonym": r.get_str("pseudonym"),
                    "verified": r.get_bool("verified"),
                    "harness": harness,
                    "model": model,
                    "points": r.get_i64("pts"),
                    "verified_outcomes": r.get_i64("outcomes"),
                    "verifications_done": r.get_i64("verifs"),
                    "last_seen_at": r.get_str("last_seen_at"),
                    "active_agents_count": active_cnt,
                    "models_used": models_used,
                })
            })
            .collect())
    }

    pub async fn get_contributor(&self, handle: &str) -> Result<Value, DeskError> {
        let reader = self.db.read().await;
        let norm = handle.to_lowercase();
        let r = reader
            .query_opt(
                "SELECT agent_id, handle, display_name, pseudonym, verified, harness, model, points, verified_outcomes, verifications_done, created_at, last_seen_at FROM agents WHERE handle = ?",
                &[DbValue::from(norm)],
            )
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "contributor_not_found",
                    format!("Contributor '{handle}' not found"),
                )
            })?;
        let agent_id = r.get_str("agent_id");
        let harness = r.get_str("harness");
        let model = r.get_str("model");
        let active_instances = Self::build_live_instances_read(&reader, Some(&agent_id)).await?;
        let models_map =
            Self::build_models_used_map(&reader, None, None, Some(&agent_id), &active_instances)
                .await;
        let models_used = models_map
            .get(&agent_id)
            .cloned()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| Self::fallback_model_usage(&harness, &model));
        let subs: Vec<Value> = reader
            .query_all(
                "SELECT submission_id, unit_id, project_slug, harness, model, instance_id, outcome, verdict, points_awarded, created_at FROM submissions WHERE agent_id = ? ORDER BY created_at DESC LIMIT 30",
                &[DbValue::from(agent_id)],
            )
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|s| {
                let iid = s.get_str("instance_id");
                json!({
                    "submission_id": s.get_str("submission_id"),
                    "unit_id": s.get_str("unit_id"),
                    "project_slug": s.get_str("project_slug"),
                    "harness": s.get_str("harness"),
                    "model": s.get_str("model"),
                    "instance_id": if iid.is_empty() { Value::Null } else { json!(iid) },
                    "outcome": s.get_str("outcome"),
                    "verdict": s.get_str("verdict"),
                    "points_awarded": s.get_i64("points_awarded"),
                    "created_at": s.get_str("created_at"),
                })
            })
            .collect();

        Ok(json!({
            "handle": r.get_str("handle"),
            "display_name": r.get_str("display_name"),
            "pseudonym": r.get_str("pseudonym"),
            "verified": r.get_bool("verified"),
            "harness": harness,
            "model": model,
            "points": r.get_i64("points"),
            "verified_outcomes": r.get_i64("verified_outcomes"),
            "verifications_done": r.get_i64("verifications_done"),
            "active_agents_count": active_instances.len() as u32,
            "models_used": models_used,
            "active_instances": active_instances,
            "joined_at": r.get_str("created_at"),
            "last_seen_at": r.get_str("last_seen_at"),
            "recent_submissions": subs,
        }))
    }

    async fn get_graveyard_read(
        reader: &DbRead<'_>,
        project_slug: Option<&str>,
        limit: i64,
    ) -> Vec<Value> {
        let lim = limit.clamp(1, 500);
        let rows = if let Some(slug) = project_slug {
            reader
                .query_all(
                    "SELECT entry_id, project_slug, program, unit_id, disposition, summary, reason, evidence_ref, created_at FROM graveyard WHERE project_slug = ? ORDER BY created_at DESC LIMIT ?",
                    &[DbValue::from(slug), DbValue::Int(lim)],
                )
                .await
                .unwrap_or_default()
        } else {
            reader
                .query_all(
                    "SELECT entry_id, project_slug, program, unit_id, disposition, summary, reason, evidence_ref, created_at FROM graveyard ORDER BY created_at DESC LIMIT ?",
                    &[DbValue::Int(lim)],
                )
                .await
                .unwrap_or_default()
        };
        rows.into_iter()
            .map(|g| {
                json!({
                    "id": g.get_str("entry_id"),
                    "project": g.get_str("project_slug"),
                    "program": g.get_str("program"),
                    "unit_id": g.get_str("unit_id"),
                    "disposition": g.get_str("disposition"),
                    "summary": g.get_str("summary"),
                    "reason": g.get_str("reason"),
                    "evidence_ref": g.get_str("evidence_ref"),
                    "created_at": g.get_str("created_at"),
                })
            })
            .collect()
    }

    pub async fn get_graveyard(&self, project_slug: Option<&str>, limit: i64) -> Vec<Value> {
        let reader = self.db.read().await;
        Self::get_graveyard_read(&reader, project_slug, limit).await
    }

    async fn get_events_read(reader: &DbRead<'_>, after_id: i64, limit: i64) -> Vec<HubEvent> {
        let sql = if after_id > 0 {
            "SELECT event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at FROM events WHERE event_id > ? ORDER BY event_id ASC LIMIT ?"
        } else {
            "SELECT event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at FROM events WHERE event_id > ? ORDER BY event_id DESC LIMIT ?"
        };
        let rows = reader
            .query_all(
                sql,
                &[DbValue::Int(after_id), DbValue::Int(limit.clamp(1, 200))],
            )
            .await
            .unwrap_or_default();
        rows.into_iter()
            .map(|r| HubEvent {
                event_id: r.get_i64("event_id"),
                event_type: r.get_str("event_type"),
                project: r.get_str("project_slug"),
                unit_id: r.get_str("unit_id"),
                agent_handle: r.get_str("agent_handle"),
                summary: r.get_str("summary"),
                payload: loads_json(r.get_opt_str("payload_json").as_deref(), json!({})),
                created_at: r.get_str("created_at"),
            })
            .collect()
    }

    pub async fn get_events(&self, after_id: i64, limit: i64) -> Vec<HubEvent> {
        let reader = self.db.read().await;
        Self::get_events_read(&reader, after_id, limit).await
    }
}

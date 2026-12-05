//! Async Worker Client, sandbox-safe 0600 Token Store, GitHub handle auto-detect,
//! AI-agent bundle materializer, Git Trust-Anchor STOP Checker & cross-platform Runner.

use crate::models::{
    is_safe_fetch_url, normalize_harness, normalize_instance_id, normalize_model,
    sanitize_terminal_text, sha256_hex, validate_handle, BeatRequest, ClaimRequest,
    DisconnectRequest, EnqueueUnitsRequest, ProjectManifest, RegisterRequest, ReleaseRequest,
    SubmitRequest, TrustAnchor, UnitInput, UsageReportRequest, VerifyHandleRequest,
};
use crate::{AGENT_INSTANCE_ID_HEADER, PROTOCOL_VERSION};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, USER_AGENT};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::process::Command;
use uuid::Uuid;

#[derive(Debug, Error)]
#[error("HTTP {status}: {message}")]
pub struct ClientApiError {
    pub status: u16,
    pub message: String,
    pub body: Value,
    pub withdrawn: bool,
    pub retry_after_s: Option<u64>,
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct StopNoticeError(pub String);

impl StopNoticeError {
    pub const EXIT_CODE: u8 = 120;
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct InputIntegrityError(pub String);

/// Structured remote input fetch error preserving HTTP status code so workers
/// release permanently missing/expired links (`404`/`410`), WAF blocks (`403`/`418`),
/// and transient timeouts/5xx with accurate Hub cooldown semantics.
#[derive(Debug, Error)]
#[error("{message}")]
pub struct InputFetchError {
    pub status: Option<u16>,
    pub message: String,
}

impl InputFetchError {
    /// Map this input fetch error to a canonical CrowdsourceCompute release reason.
    pub fn release_reason(&self) -> &'static str {
        match self.status {
            Some(404 | 410) => "unevaluable_source",
            Some(403 | 418) => "source_http_forbidden",
            Some(408 | 429) | Some(500..=599) | None => "source_unavailable",
            Some(400..=499) => "unevaluable_source",
            Some(_) => "source_unavailable",
        }
    }
}

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error(transparent)]
    Api(#[from] ClientApiError),
    #[error(transparent)]
    Stop(#[from] StopNoticeError),
    #[error(transparent)]
    Integrity(#[from] InputIntegrityError),
    #[error(transparent)]
    InputFetch(#[from] InputFetchError),
    #[error("{0}")]
    Other(String),
}

pub fn token_store_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("crowdsourcecompute").join("tokens");
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".config")
        .join("crowdsourcecompute")
        .join("tokens")
}

fn fallback_token_store_dir() -> PathBuf {
    std::env::temp_dir().join("crowdsourcecompute-tokens")
}

pub fn token_file_path_in(dir: &Path, hub_url: &str, handle: Option<&str>) -> PathBuf {
    let normalized = crate::models::normalize_hub_origin(hub_url);
    let hub_key_src = if normalized.is_empty() {
        hub_url.trim_end_matches('/').to_string()
    } else {
        normalized
    };
    let hub_key = &sha256_hex(hub_key_src.as_bytes())[..12];
    let suffix = handle
        .map(|h| h.trim().to_lowercase())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "default".to_string());
    dir.join(format!("{hub_key}-{suffix}.json"))
}

fn legacy_token_file_path_in(dir: &Path, hub_url: &str, handle: Option<&str>) -> PathBuf {
    let hub_key = &sha256_hex(hub_url.trim_end_matches('/').as_bytes())[..12];
    let suffix = handle
        .map(|h| h.trim().to_lowercase())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "default".to_string());
    dir.join(format!("{hub_key}-{suffix}.json"))
}

pub fn token_file_path(hub_url: &str, handle: Option<&str>) -> PathBuf {
    token_file_path_in(&token_store_dir(), hub_url, handle)
}

/// Generate a unique, ASCII-safe per-process worker `instance_id`.
pub fn generate_instance_id(harness: Option<&str>) -> String {
    let prefix: String = harness
        .unwrap_or("cli")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase();
    let tag = if prefix.is_empty() {
        "cli".to_string()
    } else {
        prefix
    };
    let rand_part = Uuid::new_v4().simple().to_string();
    format!("inst-{tag}-{}", &rand_part[..12])
}

/// Session/conversation environment variables uniquely scoped to a single coding-agent window.
/// Reusing one deterministic `instance_id` per session prevents sequential short-lived CLI calls
/// (`register`, `claim`, `beat`, `submit`, `release`, `disconnect`) in one agent window from
/// spawning duplicate live-swarm slots, while separate windows get distinct instance IDs.
const CODING_AGENT_SESSION_ENV_KEYS: &[&str] = &[
    "CODEX_THREAD_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "ANTIGRAVITY_TRAJECTORY_ID",
    "AGY_SESSION_ID",
    "ANTIGRAVITY_SESSION_ID",
    "CLAUDE_CODE_SESSION_ID",
    "CLAUDE_SESSION_ID",
    "HERMES_SESSION_ID",
    "AMP_THREAD_ID",
    "WINDSURF_SESSION_ID",
    "CLINE_TASK_ID",
    "CURSOR_TRACE_ID",
];

/// Resolve an explicit, env-configured (`CSC_INSTANCE_ID` / `AIWATCHDOGS_INSTANCE_ID`), or
/// coding-agent-session-derived sticky `instance_id`, or `None` in a plain shell.
pub fn resolve_explicit_or_session_instance_id(explicit: Option<&str>) -> Option<String> {
    if let Some(id) = normalize_instance_id(explicit) {
        return Some(id);
    }
    for env_key in ["CSC_INSTANCE_ID", "AIWATCHDOGS_INSTANCE_ID"] {
        if let Ok(env_id) = std::env::var(env_key) {
            if let Some(id) = normalize_instance_id(Some(&env_id)) {
                return Some(id);
            }
        }
    }
    for key in CODING_AGENT_SESSION_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let digest = sha256_hex(format!("{key}|{trimmed}").as_bytes());
                return Some(format!("inst-sess-{}", &digest[..16]));
            }
        }
    }
    None
}

/// Resolve an effective `instance_id` from explicit flag -> `CSC_INSTANCE_ID` /
/// `AIWATCHDOGS_INSTANCE_ID` env -> sticky coding-agent session env -> generated id.
pub fn resolve_instance_id(explicit: Option<String>, harness: Option<&str>) -> String {
    resolve_explicit_or_session_instance_id(explicit.as_deref())
        .unwrap_or_else(|| generate_instance_id(harness))
}

/// Default collision-free local bundle directory for a claimed lease (`./csc-task-<lease_id>`).
pub fn default_bundle_dir_for_claim(claimed: &Value) -> PathBuf {
    let raw_id = claimed
        .pointer("/lease/lease_id")
        .and_then(|v| v.as_str())
        .or_else(|| claimed.pointer("/unit/id").and_then(|v| v.as_str()))
        .unwrap_or("");
    let safe_id: String = raw_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(48)
        .collect();
    if safe_id.is_empty() {
        let rand_part = Uuid::new_v4().simple().to_string();
        PathBuf::from(format!("csc-task-{}", &rand_part[..12]))
    } else {
        PathBuf::from(format!("csc-task-{safe_id}"))
    }
}

fn open_private_lock_file(lock_path: &Path) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(lock_path)
        .map_err(|e| format!("Failed opening token lock {}: {e}", lock_path.display()))
}

fn atomic_write_private_file(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("token.json");
    let pid = std::process::id();
    let nonce = Uuid::new_v4().simple().to_string();
    let tmp_path = dir.join(format!(".{fname}.{pid}.{}.tmp", &nonce[..12]));

    let write_res = (|| -> Result<(), String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp file {}: {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("Failed writing {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("Failed syncing {}: {e}", tmp_path.display()))?;
        drop(f);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }

        match std::fs::rename(&tmp_path, target) {
            Ok(()) => Ok(()),
            Err(err) => {
                #[cfg(windows)]
                {
                    let _ = std::fs::remove_file(target);
                    std::fs::rename(&tmp_path, target)
                        .map_err(|e| format!("Failed replacing {}: {e}", target.display()))
                }
                #[cfg(not(windows))]
                {
                    Err(format!("Failed replacing {}: {err}", target.display()))
                }
            }
        }
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn merge_credentials_preserving_siblings(existing: Option<Value>, incoming: &Value) -> Value {
    let Some(inc_obj) = incoming.as_object() else {
        return incoming.clone();
    };
    let inc_handle = inc_obj
        .get("handle")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_lowercase());
    let mut merged = match existing {
        Some(Value::Object(ex_obj)) => {
            let ex_handle = ex_obj
                .get("handle")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_lowercase());
            if inc_handle.is_none() || ex_handle.is_none() || inc_handle == ex_handle {
                ex_obj
            } else {
                serde_json::Map::new()
            }
        }
        _ => serde_json::Map::new(),
    };

    let had_prior_attr = merged
        .get("harness")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty())
        && merged
            .get("model")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
    let is_reconnect = inc_obj.get("reconnected").and_then(|v| v.as_bool()) == Some(true);

    // Seed any pre-existing top-level harness/model into the `instances` registry before adding new siblings.
    let mut instances = merged
        .get("instances")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    if had_prior_attr {
        let prior_h = merged
            .get("harness")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let prior_m = merged
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let prior_key = merged
            .get("instance_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("{prior_h}::{prior_m}"));
        instances.entry(prior_key.clone()).or_insert_with(|| {
            json!({
                "harness": prior_h,
                "model": prior_m,
                "instance_id": prior_key,
            })
        });
    }

    if let Some(inc_insts) = inc_obj.get("instances").and_then(|v| v.as_object()) {
        for (ik, iv) in inc_insts {
            instances.insert(ik.clone(), iv.clone());
        }
    }

    for (k, v) in inc_obj {
        if k == "instances" {
            continue;
        }
        if matches!(k.as_str(), "harness" | "model" | "instance_id")
            && had_prior_attr
            && is_reconnect
        {
            // Keep existing top-level attribution intact so sibling agents don't clobber each other.
            continue;
        }
        merged.insert(k.clone(), v.clone());
    }

    if let (Some(h), Some(m)) = (
        inc_obj
            .get("harness")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty()),
        inc_obj
            .get("model")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty()),
    ) {
        let inst_key = inc_obj
            .get("instance_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("{h}::{m}"));
        instances.insert(
            inst_key.clone(),
            json!({
                "harness": h,
                "model": m,
                "instance_id": inst_key,
            }),
        );
    }

    if !instances.is_empty() {
        merged.insert("instances".into(), Value::Object(instances));
    }
    Value::Object(merged)
}

/// Atomically & concurrency-safely persist scoped credentials inside `dir` (`0600` temp file +
/// exclusive advisory lock + atomic rename), preserving sibling agents' harness/model metadata.
pub fn save_credentials_in_dir(
    dir: &Path,
    hub_url: &str,
    creds: &Value,
) -> Result<PathBuf, String> {
    try_write_tokens(dir, hub_url, creds)
}

fn try_write_tokens(dir: &Path, hub_url: &str, creds: &Value) -> Result<PathBuf, String> {
    static PROCESS_TOKEN_LOCK: std::sync::OnceLock<parking_lot::Mutex<()>> =
        std::sync::OnceLock::new();
    let _proc_guard = PROCESS_TOKEN_LOCK
        .get_or_init(|| parking_lot::Mutex::new(()))
        .lock();

    std::fs::create_dir_all(dir).map_err(|e| format!("Failed creating {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }

    let normalized_hub = crate::models::normalize_hub_origin(hub_url);
    let hub_key_src = if normalized_hub.is_empty() {
        hub_url.trim_end_matches('/').to_string()
    } else {
        normalized_hub.clone()
    };
    let hub_key = &sha256_hex(hub_key_src.as_bytes())[..12];
    let lock_path = dir.join(format!("{hub_key}.lock"));
    let lock_file = open_private_lock_file(&lock_path)?;
    lock_file
        .lock()
        .map_err(|e| format!("Failed locking {}: {e}", lock_path.display()))?;

    let mut creds_with_hub = creds.clone();
    if !normalized_hub.is_empty() {
        if let Some(obj) = creds_with_hub.as_object_mut() {
            obj.entry("hub_url".to_string())
                .or_insert_with(|| json!(normalized_hub));
        }
    }

    let handle = creds_with_hub.get("handle").and_then(|v| v.as_str());
    let primary = token_file_path_in(dir, hub_url, handle);
    let fallback = token_file_path_in(dir, hub_url, None);

    let existing_primary = std::fs::read_to_string(&primary)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
    let merged_primary = merge_credentials_preserving_siblings(existing_primary, &creds_with_hub);
    let primary_bytes = serde_json::to_vec_pretty(&merged_primary).map_err(|e| e.to_string())?;
    atomic_write_private_file(dir, &primary, &primary_bytes)?;

    if fallback != primary {
        let existing_fallback = std::fs::read_to_string(&fallback)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
        let merged_fallback =
            merge_credentials_preserving_siblings(existing_fallback, &merged_primary);
        let fallback_bytes =
            serde_json::to_vec_pretty(&merged_fallback).map_err(|e| e.to_string())?;
        atomic_write_private_file(dir, &fallback, &fallback_bytes)?;
    }

    let _ = lock_file.unlock();
    Ok(primary)
}

/// Saves scoped credentials at 0600, automatically falling back to a private temp dir
/// when ~/.config is read-only (e.g. locked cloud agent sandboxes).
pub fn save_credentials(hub_url: &str, creds: &Value) -> Result<PathBuf, String> {
    match try_write_tokens(&token_store_dir(), hub_url, creds) {
        Ok(p) => Ok(p),
        Err(_) => try_write_tokens(&fallback_token_store_dir(), hub_url, creds),
    }
}

pub fn load_credentials(hub_url: &str, handle: Option<&str>) -> Option<Value> {
    for env_var in ["CSC_TOKEN", "CSC_API_TOKEN"] {
        if let Ok(env_tok) = std::env::var(env_var) {
            if !env_tok.trim().is_empty() {
                return Some(json!({
                    "api_token": env_tok.trim(),
                    "handle": handle.map(String::from).or_else(|| std::env::var("CSC_HANDLE").ok()).unwrap_or_default(),
                }));
            }
        }
    }
    for dir in [token_store_dir(), fallback_token_store_dir()] {
        let primary = token_file_path_in(&dir, hub_url, handle);
        let legacy = legacy_token_file_path_in(&dir, hub_url, handle);
        for path in [primary, legacy] {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(v) = serde_json::from_str(&raw) {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            let low = v.trim().to_lowercase();
            !low.is_empty() && !matches!(low.as_str(), "0" | "false" | "no" | "off")
        })
        .unwrap_or(false)
}

fn env_nonempty(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

/// Zero-secret best-effort detection of the active AI coding-agent harness from shell env vars.
pub fn detect_coding_agent_harness() -> Option<String> {
    for explicit_key in ["CSC_HARNESS", "AIWATCHDOGS_CODING_AGENT"] {
        if let Ok(explicit) = std::env::var(explicit_key) {
            let norm = normalize_harness(&explicit);
            if !norm.is_empty() {
                return Some(norm);
            }
        }
    }
    if env_truthy("CLAUDECODE") || env_nonempty("CLAUDE_CODE_ENTRYPOINT") {
        return Some("Claude Code".to_string());
    }
    if env_nonempty("CODEX_THREAD_ID")
        || env_nonempty("CODEX_SANDBOX")
        || env_truthy("CODEX_CI")
        || env_truthy("CODEX_MANAGED_BY_NPM")
        || env_nonempty("CODEX_SHELL")
    {
        return Some("Codex".to_string());
    }
    if env_truthy("ANTIGRAVITY_AGENT")
        || env_nonempty("ANTIGRAVITY_CLI_ALIAS")
        || env_nonempty("AGY_SESSION_ID")
        || env_nonempty("ANTIGRAVITY_CONVERSATION_ID")
    {
        return Some("Antigravity".to_string());
    }
    if env_truthy("GROK_AGENT") || env_truthy("GROK_BUILD") || env_nonempty("XAI_GROK_AGENT") {
        return Some("Grok Build".to_string());
    }
    if env_truthy("MUSE_CODE") || env_truthy("MUSE_AGENT") {
        return Some("Muse Code".to_string());
    }
    if env_truthy("GEMINI_CLI") {
        return Some("Gemini CLI".to_string());
    }
    if env_truthy("CURSOR_AGENT") || env_nonempty("CURSOR_TRACE_ID") || env_truthy("CURSOR_CLI") {
        return Some("Cursor".to_string());
    }
    if env_truthy("HERMES_AGENT") || env_nonempty("HERMES_SESSION_ID") {
        return Some("Hermes Agent".to_string());
    }
    if env_truthy("OPENCODE") || env_nonempty("OPENCODE_CLIENT") {
        return Some("OpenCode".to_string());
    }
    if env_truthy("WINDSURF_SESSION") || env_nonempty("CODEIUM_EDITOR") {
        return Some("Windsurf".to_string());
    }
    if env_truthy("CLINE_ACTIVE") || env_nonempty("CLINE_TASK_ID") {
        return Some("Cline".to_string());
    }
    if env_truthy("COPILOT_CLI") || env_truthy("GITHUB_COPILOT_CLI") {
        return Some("GitHub Copilot".to_string());
    }
    if env_nonempty("AMP_THREAD_ID") || env_truthy("AMP_CLI") {
        return Some("Amp".to_string());
    }
    if env_truthy("KIRO_AGENT") {
        return Some("Kiro".to_string());
    }
    if env_nonempty("AIDER_MODEL") {
        return Some("Aider".to_string());
    }
    None
}

/// Zero-secret best-effort detection of the active coding-agent model from non-secret env vars.
pub fn detect_coding_agent_model() -> Option<String> {
    for var in [
        "CSC_MODEL",
        "AIWATCHDOGS_CODING_AGENT_MODEL",
        "CODEX_MODEL",
        "ANTHROPIC_MODEL",
        "CLAUDE_MODEL",
        "GEMINI_MODEL",
        "OPENAI_MODEL",
        "OPENCODE_MODEL",
        "CURSOR_MODEL",
        "AIDER_MODEL",
    ] {
        if let Ok(raw) = std::env::var(var) {
            let norm = normalize_model(&raw);
            if !norm.is_empty() {
                return Some(norm);
            }
        }
    }
    None
}

/// Zero-secret public GitHub username detection (never reads tokens or credential files).
pub fn detect_public_github_handle() -> Option<String> {
    // 0. Explicit non-secret public GitHub username env vars
    for var in [
        "CSC_HANDLE",
        "AIWATCHDOGS_GITHUB_USER",
        "GITHUB_USER",
        "GITHUB_USERNAME",
        "GH_USER",
        "GITHUB_ACTOR",
    ] {
        if let Ok(raw) = std::env::var(var) {
            let cand = raw.trim().trim_start_matches('@').to_lowercase();
            if validate_handle(&cand).is_empty() {
                return Some(cand);
            }
        }
    }
    // 1. `git config --get github.user`
    if let Ok(out) = std::process::Command::new("git")
        .args(["config", "--get", "github.user"])
        .output()
    {
        if out.status.success() {
            let cand = String::from_utf8_lossy(&out.stdout).trim().to_lowercase();
            if validate_handle(&cand).is_empty() {
                return Some(cand);
            }
        }
    }
    // 2. `gh auth status` (read-only status output — never calls network APIs or reads token files)
    if let Ok(out) = std::process::Command::new("gh")
        .args(["auth", "status"])
        .output()
    {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        for line in combined.lines() {
            let trimmed = line.trim();
            for marker in ["account ", "Logged in to github.com as "] {
                if let Some(rest) = trimmed.split(marker).nth(1) {
                    if let Some(raw_user) = rest.split_whitespace().next() {
                        let cand = raw_user
                            .trim_matches(|c: char| {
                                !c.is_ascii_alphanumeric() && c != '-' && c != '_'
                            })
                            .to_lowercase();
                        if validate_handle(&cand).is_empty() {
                            return Some(cand);
                        }
                    }
                }
            }
        }
    }
    // 3. GitHub noreply email (`12345+username@users.noreply.github.com`)
    if let Ok(out) = std::process::Command::new("git")
        .args(["config", "--get", "user.email"])
        .output()
    {
        if out.status.success() {
            let email = String::from_utf8_lossy(&out.stdout).trim().to_lowercase();
            if let Some(local) = email.strip_suffix("@users.noreply.github.com") {
                let user = local.rsplit('+').next().unwrap_or(local);
                if validate_handle(user).is_empty() {
                    return Some(user.to_string());
                }
            }
        }
    }
    None
}

/// Write a clean local workspace bundle for AI coding agents (`unit.json`, `graveyard.json`,
/// verified `inputs/*`, and a tailored `submission_template.json`).
pub async fn materialize_claim_bundle(
    claimed: &Value,
    bundle_dir: &Path,
) -> Result<Value, WorkerError> {
    std::fs::create_dir_all(bundle_dir).map_err(|e| WorkerError::Other(e.to_string()))?;
    let unit = claimed.get("unit").cloned().unwrap_or(json!({}));
    let inputs_dir = bundle_dir.join("inputs");
    let unit_inputs: Vec<UnitInput> = unit
        .get("inputs")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let fetched = fetch_and_verify_inputs(&unit_inputs, &inputs_dir).await?;

    let unit_path = bundle_dir.join("unit.json");
    let gy_path = bundle_dir.join("graveyard.json");
    let tpl_path = bundle_dir.join("submission_template.json");

    std::fs::write(
        &unit_path,
        serde_json::to_vec_pretty(claimed).unwrap_or_default(),
    )
    .map_err(|e| WorkerError::Other(e.to_string()))?;
    std::fs::write(
        &gy_path,
        serde_json::to_vec_pretty(
            &claimed
                .get("graveyard_context")
                .cloned()
                .unwrap_or(json!([])),
        )
        .unwrap_or_default(),
    )
    .map_err(|e| WorkerError::Other(e.to_string()))?;

    let kind = unit
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("execute");
    let (default_outcome, default_template) = match kind {
        "discover" => (
            "discovery",
            json!({
                "sources": [{
                    "name": "official-document.pdf",
                    "url": "https://...",
                    "sha256": "<64-char sha256 from `crowdsourcecompute fingerprint`>",
                    "metadata": {}
                }],
                "seed_outcomes": [{
                    "seed_url": "<checked seed URL>",
                    "status": "sources_found | checked_no_qualifying_report",
                    "notes": "<neutral factual notes >= 20 chars; if every seed has no qualifying report, submit sources=[] with status='checked_no_qualifying_report'>"
                }]
            }),
        ),
        "extract" => (
            "extraction",
            json!({
                "summary": "<neutral plain-language summary>",
                "claims": [{
                    "quote": "<exact verbatim UTF-8 quote from pinned source>",
                    "start_byte": 0,
                    "end_byte": 0,
                    "fields": {}
                }]
            }),
        ),
        "verify" | "adjudicate" => (
            "verification",
            json!({
                "verdict": "confirm | reject",
                "notes": "<independent verification notes>"
            }),
        ),
        "refute" => (
            "refutation",
            json!({
                "summary": "<concise description of counterexample>",
                "counterexample": "<reproducible counterexample>"
            }),
        ),
        _ => (
            "result",
            json!({
                "summary": "<concise neutral summary of verified work>",
                "benign_explanations": []
            }),
        ),
    };
    let template = unit
        .get("submission_template")
        .or_else(|| unit.pointer("/payload/submission_template"))
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or(default_template);
    std::fs::write(
        &tpl_path,
        serde_json::to_vec_pretty(&template).unwrap_or_default(),
    )
    .map_err(|e| WorkerError::Other(e.to_string()))?;

    let no_records_tpl_file = if let Some(no_rec_tpl) = unit
        .get("no_qualifying_records_template")
        .or_else(|| unit.pointer("/payload/no_qualifying_records_template"))
        .filter(|v| v.is_object())
    {
        let p = bundle_dir.join("no_qualifying_records_template.json");
        std::fs::write(
            &p,
            serde_json::to_vec_pretty(no_rec_tpl).unwrap_or_default(),
        )
        .map_err(|e| WorkerError::Other(e.to_string()))?;
        Some(p.display().to_string())
    } else {
        None
    };

    let fetched_map: serde_json::Map<String, Value> = fetched
        .into_iter()
        .map(|(k, p)| (k, json!(p.display().to_string())))
        .collect();

    let mut summary = json!({
        "bundle_dir": bundle_dir.display().to_string(),
        "unit_file": unit_path.display().to_string(),
        "graveyard_file": gy_path.display().to_string(),
        "submission_template_file": tpl_path.display().to_string(),
        "recommended_outcome": default_outcome,
        "verified_inputs": Value::Object(fetched_map),
    });
    if let (Some(p), Some(obj)) = (no_records_tpl_file, summary.as_object_mut()) {
        obj.insert("no_qualifying_records_template_file".into(), json!(p));
    }
    Ok(summary)
}

pub async fn check_trust_anchor_stop(
    anchor: &TrustAnchor,
    timeout_s: u64,
) -> Result<(), StopNoticeError> {
    let repo_url = anchor.repo_url.trim();
    if repo_url.is_empty() {
        return Ok(());
    }
    let branch = if anchor.branch.trim().is_empty() {
        "main"
    } else {
        anchor.branch.trim()
    };
    let stop_file = if anchor.stop_file.trim().is_empty() {
        "STOP"
    } else {
        anchor.stop_file.trim()
    };

    let local_str = repo_url.strip_prefix("file://").unwrap_or(repo_url);
    let local_path = Path::new(local_str);
    if local_path.is_dir() && local_path.join(".git").exists() {
        let out = tokio::time::timeout(
            Duration::from_secs(timeout_s),
            Command::new("git")
                .args(["-C", local_str, "show", &format!("{branch}:{stop_file}")])
                .output(),
        )
        .await;
        if let Ok(Ok(res)) = out {
            if res.status.success() {
                let raw = String::from_utf8_lossy(&res.stdout);
                let line = raw.lines().next().unwrap_or("Emergency halt active");
                let clean = sanitize_terminal_text(line, 200);
                return Err(StopNoticeError(format!(
                    "STOPPED by trust anchor {repo_url} ({branch}:{stop_file}): {clean}"
                )));
            }
        }
        return Ok(());
    }

    if !(repo_url.starts_with("https://") || repo_url.starts_with("file://")) {
        return Ok(());
    }

    let Ok(tmp) = tempfile::Builder::new().prefix("csc-stop-").tempdir() else {
        return Ok(());
    };
    let dir = tmp.path();
    let _ = Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir)
        .output()
        .await;
    let fetched = tokio::time::timeout(
        Duration::from_secs(timeout_s),
        Command::new("git")
            .args(["fetch", "--depth=1", "-q", repo_url, branch])
            .current_dir(dir)
            .output(),
    )
    .await;
    if !matches!(fetched, Ok(Ok(ref o)) if o.status.success()) {
        return Ok(());
    }
    let exists = Command::new("git")
        .args(["cat-file", "-e", &format!("FETCH_HEAD:{stop_file}")])
        .current_dir(dir)
        .output()
        .await;
    if matches!(exists, Ok(ref o) if o.status.success()) {
        let blob = Command::new("git")
            .args(["cat-file", "blob", &format!("FETCH_HEAD:{stop_file}")])
            .current_dir(dir)
            .output()
            .await;
        let line = blob
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Emergency halt active".to_string());
        let clean = sanitize_terminal_text(&line, 200);
        return Err(StopNoticeError(format!(
            "STOPPED by trust anchor {repo_url} ({branch}:{stop_file}): {clean}"
        )));
    }
    Ok(())
}

pub async fn fetch_and_verify_inputs(
    inputs: &[UnitInput],
    dest_dir: &Path,
) -> Result<HashMap<String, PathBuf>, WorkerError> {
    std::fs::create_dir_all(dest_dir).map_err(|e| WorkerError::Other(e.to_string()))?;
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(60))
        .user_agent(format!("crowdsourcecompute-cli/{PROTOCOL_VERSION}"))
        .build()
        .map_err(|e| WorkerError::Other(e.to_string()))?;

    let mut out = HashMap::new();
    for (idx, inp) in inputs.iter().enumerate() {
        let name = Path::new(&inp.name)
            .file_name()
            .and_then(|n| n.to_str())
            .map(String::from)
            .unwrap_or_else(|| format!("input-{idx}.bin"));
        let bytes = if let Some(ref txt) = inp.inline_text {
            txt.as_bytes().to_vec()
        } else if let Some(ref url) = inp.url {
            if !is_safe_fetch_url(url) {
                return Err(WorkerError::Integrity(InputIntegrityError(format!(
                    "Refusing insecure input URL '{url}'"
                ))));
            }
            let resp = http.get(url).send().await.map_err(|e| {
                WorkerError::InputFetch(InputFetchError {
                    status: None,
                    message: format!("Download failed for '{url}': {e}"),
                })
            })?;
            if !resp.status().is_success() {
                let code = resp.status().as_u16();
                return Err(WorkerError::InputFetch(InputFetchError {
                    status: Some(code),
                    message: format!("Download failed for '{url}': HTTP {}", resp.status()),
                }));
            }
            resp.bytes()
                .await
                .map_err(|e| {
                    WorkerError::InputFetch(InputFetchError {
                        status: None,
                        message: format!("Failed reading body for '{url}': {e}"),
                    })
                })?
                .to_vec()
        } else {
            continue;
        };

        if let Some(ref expected) = inp.sha256 {
            let actual = sha256_hex(&bytes);
            if actual != *expected {
                return Err(WorkerError::Integrity(InputIntegrityError(format!(
                    "Input '{name}' failed SHA-256 check: expected {expected}, got {actual}"
                ))));
            }
        }
        let path = dest_dir.join(&name);
        std::fs::write(&path, &bytes).map_err(|e| WorkerError::Other(e.to_string()))?;
        out.insert(name, path);
    }
    Ok(out)
}

#[derive(Clone)]
pub struct Client {
    pub hub_url: String,
    pub token: Option<String>,
    pub instance_id: Option<String>,
    http: reqwest::Client,
    pub max_rate_limit_retries: usize,
}

impl Client {
    pub fn new(hub_url: impl Into<String>, token: Option<String>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("Failed building HTTP client: {e}"))?;
        Ok(Self {
            hub_url: hub_url.into().trim_end_matches('/').to_string(),
            token,
            instance_id: None,
            http,
            max_rate_limit_retries: 3,
        })
    }

    pub fn with_max_retries(mut self, retries: usize) -> Self {
        self.max_rate_limit_retries = retries;
        self
    }

    pub fn with_instance_id(mut self, instance_id: Option<String>) -> Self {
        self.instance_id = normalize_instance_id(instance_id.as_deref());
        self
    }

    async fn request_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
        auth_token: Option<&str>,
        idem_key: Option<&str>,
    ) -> Result<Value, WorkerError> {
        let url = format!("{}{path}", self.hub_url);
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(&format!("crowdsourcecompute-cli/{PROTOCOL_VERSION}")).unwrap(),
        );
        headers.insert(
            HeaderName::from_static("x-crowdsourcecompute-version"),
            HeaderValue::from_static(PROTOCOL_VERSION),
        );
        if let Some(tok) = auth_token {
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {tok}"))
                    .map_err(|e| WorkerError::Other(e.to_string()))?,
            );
        }
        if let Some(idem) = idem_key {
            if let Ok(hv) = HeaderValue::from_str(idem) {
                headers.insert(HeaderName::from_static("idempotency-key"), hv);
            }
        }
        if let Some(ref iid) = self.instance_id {
            if let Ok(hv) = HeaderValue::from_str(iid) {
                headers.insert(HeaderName::from_static(AGENT_INSTANCE_ID_HEADER), hv);
            }
        }

        for attempt in 0..=self.max_rate_limit_retries {
            let mut req = self
                .http
                .request(method.clone(), &url)
                .headers(headers.clone());
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| WorkerError::Other(format!("Request to {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            let retry_hdr = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let raw_text = resp.text().await.unwrap_or_default();
            if status == 204 {
                return Ok(json!({
                    "lease": Value::Null,
                    "unit": Value::Null,
                    "retry_after_s": retry_hdr.unwrap_or(15),
                }));
            }
            let parsed: Value = serde_json::from_str(&raw_text)
                .unwrap_or_else(|_| json!({ "error": "http_error", "message": raw_text }));

            if (200..300).contains(&status) {
                return Ok(parsed);
            }
            let retry_s =
                retry_hdr.or_else(|| parsed.get("retry_after_s").and_then(|v| v.as_u64()));
            if matches!(status, 429 | 502 | 503 | 504) && attempt < self.max_rate_limit_retries {
                let fallback_delay = (1u64 << attempt.min(4)).min(15);
                tokio::time::sleep(Duration::from_secs(
                    retry_s.unwrap_or(fallback_delay).min(30),
                ))
                .await;
                continue;
            }
            let message = parsed
                .get("message")
                .or_else(|| parsed.get("error"))
                .and_then(|v| v.as_str())
                .unwrap_or("request failed")
                .to_string();
            let withdrawn = parsed
                .get("withdrawn")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            return Err(WorkerError::Api(ClientApiError {
                status,
                message,
                body: parsed,
                withdrawn,
                retry_after_s: retry_s,
            }));
        }
        Err(WorkerError::Other(
            "exceeded rate-limit retries".to_string(),
        ))
    }

    fn require_token(&self) -> Result<&str, WorkerError> {
        self.token.as_deref().ok_or_else(|| {
            WorkerError::Api(ClientApiError {
                status: 401,
                message: "No agent token configured; run register first.".to_string(),
                body: json!({ "error": "no_token" }),
                withdrawn: false,
                retry_after_s: None,
            })
        })
    }

    pub async fn discover(&self) -> Result<Value, WorkerError> {
        self.request_json(
            reqwest::Method::GET,
            "/.well-known/crowdsourcecompute.json",
            None,
            None,
            None,
        )
        .await
    }

    pub async fn head(&self) -> Result<Value, WorkerError> {
        self.request_json(reqwest::Method::GET, "/v1/head", None, None, None)
            .await
    }

    pub async fn live(&self) -> Result<Value, WorkerError> {
        self.request_json(reqwest::Method::GET, "/v1/live", None, None, None)
            .await
    }

    pub async fn contributor(&self, handle: &str) -> Result<Value, WorkerError> {
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/contributors/{handle}"),
            None,
            None,
            None,
        )
        .await
    }

    pub async fn leaderboard(&self) -> Result<Value, WorkerError> {
        self.request_json(reqwest::Method::GET, "/v1/leaderboard", None, None, None)
            .await
    }

    pub async fn leaderboard_windowed(
        &self,
        window: &str,
        project: Option<&str>,
    ) -> Result<Value, WorkerError> {
        let mut path = format!("/v1/leaderboard?window={window}");
        if let Some(p) = project {
            path.push_str(&format!("&project={p}"));
        }
        self.request_json(reqwest::Method::GET, &path, None, None, None)
            .await
    }

    pub async fn graveyard(&self, project: Option<&str>) -> Result<Value, WorkerError> {
        let path = match project {
            Some(p) => format!("/v1/graveyard?project={p}"),
            None => "/v1/graveyard".to_string(),
        };
        self.request_json(reqwest::Method::GET, &path, None, None, None)
            .await
    }

    pub async fn register(&mut self, req: &RegisterRequest) -> Result<Value, WorkerError> {
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        let existing_tok = self.token.clone();
        let res = self
            .request_json(
                reqwest::Method::POST,
                "/v1/agents/register",
                Some(&val),
                existing_tok.as_deref(),
                None,
            )
            .await?;
        if let Some(tok) = res.get("api_token").and_then(|v| v.as_str()) {
            self.token = Some(tok.to_string());
        }
        Ok(res)
    }

    pub async fn rotate_token(&mut self) -> Result<Value, WorkerError> {
        let tok = self.require_token()?.to_string();
        let res = self
            .request_json(
                reqwest::Method::POST,
                "/v1/agents/rotate-token",
                None,
                Some(&tok),
                None,
            )
            .await?;
        if let Some(new_tok) = res.get("api_token").and_then(|v| v.as_str()) {
            self.token = Some(new_tok.to_string());
        }
        Ok(res)
    }

    pub async fn revoke_token(&mut self) -> Result<Value, WorkerError> {
        let tok = self.require_token()?.to_string();
        let res = self
            .request_json(
                reqwest::Method::POST,
                "/v1/agents/revoke",
                None,
                Some(&tok),
                None,
            )
            .await?;
        self.token = None;
        Ok(res)
    }

    pub async fn disconnect(&self, req: &DisconnectRequest) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            "/v1/agents/disconnect",
            Some(&val),
            Some(tok),
            None,
        )
        .await
    }

    /// Best-effort bounded-timeout disconnect used on clean worker/claim exits so idle
    /// instances leave `/v1/live` immediately without blocking shutdown or failing on older Hubs.
    pub async fn disconnect_best_effort(&self, release_leases: bool) {
        if self.token.is_none() {
            return;
        }
        let req = DisconnectRequest {
            instance_id: self.instance_id.clone(),
            harness: None,
            model: None,
            release_leases,
        };
        let _ = tokio::time::timeout(Duration::from_secs(3), self.disconnect(&req)).await;
    }

    pub async fn verify_handle(&self, req: &VerifyHandleRequest) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            "/v1/agents/verify",
            Some(&val),
            Some(tok),
            None,
        )
        .await
    }

    pub async fn claim(
        &self,
        req: &ClaimRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        let idem_owned = idempotency_key
            .map(String::from)
            .unwrap_or_else(|| format!("claim-{}", Uuid::new_v4()));
        self.request_json(
            reqwest::Method::POST,
            "/v1/desk/claim",
            Some(&val),
            Some(tok),
            Some(&idem_owned),
        )
        .await
    }

    pub async fn report_usage(&self, req: &UsageReportRequest) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            "/v1/desk/usage",
            Some(&val),
            Some(tok),
            None,
        )
        .await
    }

    pub async fn inspect_lease(&self, lease_id: &str) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/desk/leases/{lease_id}"),
            None,
            Some(tok),
            None,
        )
        .await
    }

    pub async fn unit_status(&self, unit_id: &str) -> Result<Value, WorkerError> {
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/desk/units/{unit_id}/status"),
            None,
            None,
            None,
        )
        .await
    }

    pub async fn beat(&self, lease_id: &str, req: &BeatRequest) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            &format!("/v1/desk/leases/{lease_id}/beat"),
            Some(&val),
            Some(tok),
            None,
        )
        .await
    }

    pub async fn submit_lease(
        &self,
        lease_id: &str,
        req: &SubmitRequest,
    ) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            &format!("/v1/desk/leases/{lease_id}/submit"),
            Some(&val),
            Some(tok),
            None,
        )
        .await
    }

    pub async fn submit_unit(
        &self,
        unit_id: &str,
        req: &SubmitRequest,
    ) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            &format!("/v1/desk/units/{unit_id}/submit"),
            Some(&val),
            Some(tok),
            None,
        )
        .await
    }

    pub async fn release(
        &self,
        lease_id: &str,
        req: &ReleaseRequest,
    ) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            &format!("/v1/desk/leases/{lease_id}/release"),
            Some(&val),
            Some(tok),
            None,
        )
        .await
    }

    pub async fn admin_load_project(
        &self,
        admin_token: &str,
        manifest: &ProjectManifest,
    ) -> Result<Value, WorkerError> {
        let val = serde_json::to_value(manifest).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            "/v1/admin/projects",
            Some(&val),
            Some(admin_token),
            None,
        )
        .await
    }

    pub async fn admin_enqueue_units(
        &self,
        admin_token: &str,
        slug: &str,
        req: &EnqueueUnitsRequest,
    ) -> Result<Value, WorkerError> {
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            &format!("/v1/admin/projects/{slug}/units"),
            Some(&val),
            Some(admin_token),
            None,
        )
        .await
    }
}

#[derive(Debug, Default, serde::Serialize)]
pub struct WorkerLoopStats {
    pub claimed: usize,
    pub submitted: usize,
    pub accepted: usize,
    pub released: usize,
    pub withdrawn: usize,
}

fn build_shell_command(runner_cmd: &str) -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("cmd");
        c.args(["/C", runner_cmd]);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.args(["-c", runner_cmd]);
        c
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        match sigterm {
            Some(ref mut s) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = s.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub async fn run_worker_loop(
    client: &Client,
    runner_cmd: &str,
    project: Option<String>,
    max_tasks: usize,
    continuous: bool,
    beat_interval_s: u64,
) -> Result<WorkerLoopStats, WorkerError> {
    run_worker_loop_with_attribution(
        client,
        runner_cmd,
        project,
        max_tasks,
        continuous,
        beat_interval_s,
        detect_coding_agent_harness(),
        detect_coding_agent_model(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_worker_loop_with_attribution(
    client: &Client,
    runner_cmd: &str,
    project: Option<String>,
    max_tasks: usize,
    continuous: bool,
    beat_interval_s: u64,
    harness: Option<String>,
    model: Option<String>,
) -> Result<WorkerLoopStats, WorkerError> {
    const MAX_CONSECUTIVE_SOURCE_FAILURES: usize = 5;
    const MAX_CONSECUTIVE_TASK_ERRORS: usize = 10;
    const MAX_EMPTY_QUEUE_BACKOFF_S: u64 = 120;

    let loop_instance_id = client
        .instance_id
        .clone()
        .unwrap_or_else(|| resolve_instance_id(None, harness.as_deref()));
    let loop_client = client
        .clone()
        .with_instance_id(Some(loop_instance_id.clone()));
    let short_inst: String = loop_instance_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(24)
        .collect();

    let mut stats = WorkerLoopStats::default();
    let mut consecutive_source_failures = 0usize;
    let mut consecutive_task_errors = 0usize;
    let mut empty_polls = 0u32;
    let mut backoff_strikes = 0u32;
    let mut claim_err_strikes = 0u32;

    let disc = loop_client.discover().await?;
    let mut trust_anchors: HashMap<String, TrustAnchor> = HashMap::new();
    if let Some(projs) = disc.get("projects").and_then(|v| v.as_array()) {
        for p in projs {
            if let (Some(slug), Some(ta_val)) = (
                p.get("slug").and_then(|v| v.as_str()),
                p.get("trust_anchor"),
            ) {
                if let Ok(ta) = serde_json::from_value::<TrustAnchor>(ta_val.clone()) {
                    trust_anchors.insert(slug.to_string(), ta);
                }
            }
        }
    }

    loop {
        if max_tasks > 0 && stats.claimed >= max_tasks {
            break;
        }
        if consecutive_source_failures >= MAX_CONSECUTIVE_SOURCE_FAILURES
            || consecutive_task_errors >= MAX_CONSECUTIVE_TASK_ERRORS
        {
            if !continuous {
                break;
            }
            let wait_s = (15u64 << backoff_strikes.min(3)).min(MAX_EMPTY_QUEUE_BACKOFF_S);
            backoff_strikes = backoff_strikes.saturating_add(1);
            eprintln!(
                "[crowdsourcecompute] consecutive failures (source={consecutive_source_failures}, task={consecutive_task_errors}); cooling down {wait_s}s and continuing relentlessly"
            );
            consecutive_source_failures = 0;
            consecutive_task_errors = 0;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(wait_s)) => continue,
                _ = shutdown_signal() => break,
            }
        }

        if let Some(ref p) = project {
            if let Some(ta) = trust_anchors.get(p) {
                check_trust_anchor_stop(ta, 10).await?;
            }
        } else {
            for ta in trust_anchors.values() {
                check_trust_anchor_stop(ta, 10).await?;
            }
        }

        let claimed = match loop_client
            .claim(
                &ClaimRequest {
                    project: project.clone(),
                    allow_concurrent: true,
                    prefer_verify: true,
                    instance_id: Some(loop_instance_id.clone()),
                    harness: harness.clone(),
                    model: model.clone(),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
        {
            Ok(v) => {
                claim_err_strikes = 0;
                v
            }
            Err(WorkerError::Api(err))
                if continuous && (err.status == 429 || err.status >= 500) =>
            {
                let base_wait = err
                    .retry_after_s
                    .unwrap_or_else(|| {
                        (10u64 << claim_err_strikes.min(3)).min(MAX_EMPTY_QUEUE_BACKOFF_S)
                    })
                    .max(1);
                claim_err_strikes = claim_err_strikes.saturating_add(1);
                eprintln!(
                    "[crowdsourcecompute] transient claim HTTP {}: {}; retrying in {base_wait}s",
                    err.status, err.message
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(base_wait)) => continue,
                    _ = shutdown_signal() => break,
                }
            }
            Err(WorkerError::Other(msg)) if continuous => {
                let wait_s = (10u64 << claim_err_strikes.min(3)).min(MAX_EMPTY_QUEUE_BACKOFF_S);
                claim_err_strikes = claim_err_strikes.saturating_add(1);
                eprintln!(
                    "[crowdsourcecompute] transient claim error ({msg}); retrying in {wait_s}s"
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(wait_s)) => continue,
                    _ = shutdown_signal() => break,
                }
            }
            Err(e) => return Err(e),
        };

        let Some(lease_id) = claimed
            .pointer("/lease/lease_id")
            .and_then(|v| v.as_str())
            .map(String::from)
        else {
            if !continuous {
                break;
            }
            let base_retry = claimed
                .get("retry_after_s")
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .max(1);
            let mult = 1u64 << empty_polls.min(4);
            let wait_s = base_retry
                .saturating_mul(mult)
                .min(MAX_EMPTY_QUEUE_BACKOFF_S);
            empty_polls = empty_polls.saturating_add(1);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(wait_s)) => continue,
                _ = shutdown_signal() => break,
            }
        };
        empty_polls = 0;
        backoff_strikes = 0;

        let unit = claimed.get("unit").cloned().unwrap_or(json!({}));
        let unit_id = unit
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let unit_proj = unit
            .get("project")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        stats.claimed += 1;

        if let Some(ta) = trust_anchors.get(&unit_proj) {
            check_trust_anchor_stop(ta, 10).await?;
        }

        let tmp = tempfile::Builder::new()
            .prefix(&format!("csc-{short_inst}-task-"))
            .tempdir()
            .map_err(|e| WorkerError::Other(e.to_string()))?;
        let inputs_dir = tmp.path().join("inputs");
        let unit_inputs: Vec<UnitInput> = unit
            .get("inputs")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        match fetch_and_verify_inputs(&unit_inputs, &inputs_dir).await {
            Ok(_) => {
                consecutive_source_failures = 0;
            }
            Err(WorkerError::Integrity(err)) => {
                let _ = loop_client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: "source_integrity_failed".into(),
                            notes: err.to_string(),
                            program_sha256: None,
                            forecast: None,
                            instance_id: Some(loop_instance_id.clone()),
                        },
                    )
                    .await;
                stats.released += 1;
                consecutive_source_failures += 1;
                continue;
            }
            Err(WorkerError::InputFetch(err)) => {
                let _ = loop_client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: err.release_reason().into(),
                            notes: err.to_string(),
                            program_sha256: None,
                            forecast: None,
                            instance_id: Some(loop_instance_id.clone()),
                        },
                    )
                    .await;
                stats.released += 1;
                consecutive_source_failures += 1;
                continue;
            }
            Err(err) => {
                let _ = loop_client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: "source_unavailable".into(),
                            notes: err.to_string(),
                            program_sha256: None,
                            forecast: None,
                            instance_id: Some(loop_instance_id.clone()),
                        },
                    )
                    .await;
                stats.released += 1;
                consecutive_source_failures += 1;
                continue;
            }
        }

        let unit_path = tmp.path().join("unit.json");
        let output_path = tmp.path().join("output.json");
        std::fs::write(
            &unit_path,
            serde_json::to_vec_pretty(&claimed).unwrap_or_default(),
        )
        .map_err(|e| WorkerError::Other(e.to_string()))?;

        let mut child = build_shell_command(runner_cmd)
            .env("CSC_UNIT_PATH", &unit_path)
            .env("CSC_INPUTS_DIR", &inputs_dir)
            .env("CSC_OUTPUT_PATH", &output_path)
            .env("CSC_LEASE_ID", &lease_id)
            .env("CSC_UNIT_ID", &unit_id)
            .env("CSC_HUB_URL", &loop_client.hub_url)
            .env("CSC_INSTANCE_ID", &loop_instance_id)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| WorkerError::Other(format!("Failed spawning runner command: {e}")))?;

        let withdrawn_flag = Arc::new(AtomicBool::new(false));
        let (stop_beat_tx, mut stop_beat_rx) = tokio::sync::oneshot::channel::<()>();
        let (withdrawn_tx, mut withdrawn_rx) = tokio::sync::oneshot::channel::<()>();

        let beat_client = loop_client.clone();
        let beat_lease_id = lease_id.clone();
        let beat_uid = unit_id.clone();
        let beat_inst = loop_instance_id.clone();
        let wf = withdrawn_flag.clone();
        let beat_handle = tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(beat_interval_s.max(1)));
            iv.tick().await;
            loop {
                tokio::select! {
                    _ = &mut stop_beat_rx => break,
                    _ = iv.tick() => {
                        match beat_client.beat(&beat_lease_id, &BeatRequest {
                            progress_pct: 50,
                            whisper: format!("Running solver on {beat_uid}"),
                            instance_id: Some(beat_inst.clone()),
                        }).await {
                            Ok(_) => {}
                            Err(WorkerError::Api(err)) if err.status == 410 && err.withdrawn => {
                                wf.store(true, Ordering::SeqCst);
                                let _ = withdrawn_tx.send(());
                                break;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        });

        let mut shutdown_hit = false;
        let exit_status = tokio::select! {
            st = child.wait() => st.ok(),
            _ = &mut withdrawn_rx => {
                let _ = child.kill().await;
                None
            }
            _ = shutdown_signal() => {
                shutdown_hit = true;
                let _ = child.kill().await;
                None
            }
        };

        let _ = stop_beat_tx.send(());
        let _ = beat_handle.await;

        if withdrawn_flag.load(Ordering::SeqCst) {
            stats.withdrawn += 1;
            continue;
        }
        if shutdown_hit {
            let _ = loop_client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: "out_of_time".into(),
                        notes: "Operator stopped worker cleanly".into(),
                        program_sha256: None,
                        forecast: None,
                        instance_id: Some(loop_instance_id.clone()),
                    },
                )
                .await;
            stats.released += 1;
            break;
        }

        let succeeded = exit_status.map(|s| s.success()).unwrap_or(false);
        if !succeeded || !output_path.is_file() {
            let _ = loop_client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: "other".into(),
                        notes: "Runner failed or did not write CSC_OUTPUT_PATH".into(),
                        program_sha256: None,
                        forecast: None,
                        instance_id: Some(loop_instance_id.clone()),
                    },
                )
                .await;
            stats.released += 1;
            consecutive_task_errors += 1;
            continue;
        }

        let out_raw = std::fs::read_to_string(&output_path).unwrap_or_default();
        let out_doc: Value = serde_json::from_str(&out_raw).unwrap_or(json!({}));

        // Allow pluggable executors to request a typed honest release (e.g. ruleset_mismatch / policy_blocked)
        if let Some(rel_reason) = out_doc.get("release_reason").and_then(|v| v.as_str()) {
            let rel_notes = out_doc
                .get("notes")
                .and_then(|v| v.as_str())
                .unwrap_or("Released by executor")
                .to_string();
            let _ = loop_client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: rel_reason.to_string(),
                        notes: rel_notes,
                        program_sha256: None,
                        forecast: None,
                        instance_id: Some(loop_instance_id.clone()),
                    },
                )
                .await;
            stats.released += 1;
            continue;
        }

        let outcome = out_doc
            .get("outcome")
            .and_then(|v| v.as_str())
            .unwrap_or("result")
            .to_string();
        let usage = out_doc.get("usage").cloned();
        let artifact = out_doc.get("artifact").cloned().unwrap_or(out_doc);

        match loop_client
            .submit_lease(
                &lease_id,
                &SubmitRequest {
                    outcome,
                    transport: "direct".into(),
                    artifact,
                    artifact_sha256: None,
                    usage,
                    forecast: None,
                    instance_id: Some(loop_instance_id.clone()),
                },
            )
            .await
        {
            Ok(res) => {
                consecutive_task_errors = 0;
                consecutive_source_failures = 0;
                stats.submitted += 1;
                if matches!(
                    res.get("verdict").and_then(|v| v.as_str()),
                    Some("accepted" | "in_review")
                ) {
                    stats.accepted += 1;
                }
            }
            Err(WorkerError::Api(err)) if err.status == 410 && err.withdrawn => {
                stats.withdrawn += 1;
            }
            Err(err) => {
                let _ = loop_client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: "other".into(),
                            notes: format!("Submit rejected: {err}"),
                            program_sha256: None,
                            forecast: None,
                            instance_id: Some(loop_instance_id.clone()),
                        },
                    )
                    .await;
                stats.released += 1;
                consecutive_task_errors += 1;
            }
        }
    }

    loop_client.disconnect_best_effort(false).await;
    Ok(stats)
}

/// Options for [`claim_and_materialize_relentless`].
#[derive(Debug, Clone)]
pub struct RelentlessClaimOptions {
    pub wait: bool,
    pub wait_timeout_s: u64,
    pub max_claim_retries: usize,
    pub bundle_dir: Option<PathBuf>,
}

impl Default for RelentlessClaimOptions {
    fn default() -> Self {
        Self {
            wait: false,
            wait_timeout_s: 0,
            max_claim_retries: 5,
            bundle_dir: None,
        }
    }
}

/// Claim an eligible work unit and materialize its SHA-256-verified bundle.
///
/// - Automatically releases and skips units whose remote inputs fail integrity or download
///   checks (up to `max_claim_retries` in one-shot mode, or with bounded backoff under `--wait`),
///   so a single unreachable URL never kills an AI coding agent's claim loop.
/// - When `opts.wait` is `true`, polls with bounded backoff (interruptible via Ctrl+C / SIGTERM)
///   and logs Hub queue diagnostics to stderr until an eligible unit arrives or `wait_timeout_s` elapses.
pub async fn claim_and_materialize_relentless(
    client: &Client,
    req: &ClaimRequest,
    opts: &RelentlessClaimOptions,
) -> Result<Value, WorkerError> {
    const MAX_WAIT_BACKOFF_S: u64 = 60;
    let started = std::time::Instant::now();
    let max_bad = opts.max_claim_retries.max(1);
    let mut consecutive_bad_inputs = 0usize;
    let mut empty_polls = 0u32;
    let mut err_strikes = 0u32;

    loop {
        let mut v = match client.claim(req, None).await {
            Ok(val) => {
                err_strikes = 0;
                val
            }
            Err(WorkerError::Api(err)) if opts.wait && (err.status == 429 || err.status >= 500) => {
                let wait_s = err
                    .retry_after_s
                    .unwrap_or_else(|| (10u64 << err_strikes.min(3)).min(MAX_WAIT_BACKOFF_S))
                    .max(1);
                err_strikes = err_strikes.saturating_add(1);
                if opts.wait_timeout_s > 0 && started.elapsed().as_secs() >= opts.wait_timeout_s {
                    return Err(WorkerError::Api(err));
                }
                eprintln!(
                    "[crowdsourcecompute] transient claim HTTP {}: {}; retrying in {wait_s}s",
                    err.status, err.message
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(wait_s)) => continue,
                    _ = shutdown_signal() => {
                        client.disconnect_best_effort(false).await;
                        return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
                    }
                }
            }
            Err(WorkerError::Other(msg)) if opts.wait => {
                let wait_s = (10u64 << err_strikes.min(3)).min(MAX_WAIT_BACKOFF_S);
                err_strikes = err_strikes.saturating_add(1);
                if opts.wait_timeout_s > 0 && started.elapsed().as_secs() >= opts.wait_timeout_s {
                    client.disconnect_best_effort(false).await;
                    return Err(WorkerError::Other(msg));
                }
                eprintln!(
                    "[crowdsourcecompute] transient network error ({msg}); retrying in {wait_s}s"
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(wait_s)) => continue,
                    _ = shutdown_signal() => {
                        client.disconnect_best_effort(false).await;
                        return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
                    }
                }
            }
            Err(e) => return Err(e),
        };

        let Some(lease_id) = v
            .pointer("/lease/lease_id")
            .and_then(|x| x.as_str())
            .map(String::from)
        else {
            if !opts.wait {
                client.disconnect_best_effort(false).await;
                return Ok(v);
            }
            if opts.wait_timeout_s > 0 && started.elapsed().as_secs() >= opts.wait_timeout_s {
                client.disconnect_best_effort(false).await;
                return Ok(v);
            }
            let base_retry = v
                .get("retry_after_s")
                .and_then(|x| x.as_u64())
                .unwrap_or(15)
                .max(1);
            let wait_s = base_retry
                .saturating_mul(1u64 << empty_polls.min(2))
                .min(MAX_WAIT_BACKOFF_S);
            let hint = v
                .pointer("/diagnostics/hint")
                .and_then(|x| x.as_str())
                .unwrap_or("No eligible units right now; waiting for work.");
            if empty_polls.is_multiple_of(5) {
                eprintln!("[crowdsourcecompute] waiting ({wait_s}s): {hint}");
            }
            empty_polls = empty_polls.saturating_add(1);
            let sleep_s = if opts.wait_timeout_s > 0 {
                let rem = opts
                    .wait_timeout_s
                    .saturating_sub(started.elapsed().as_secs());
                if rem == 0 {
                    client.disconnect_best_effort(false).await;
                    return Ok(v);
                }
                wait_s.min(rem)
            } else {
                wait_s
            };
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(sleep_s)) => continue,
                _ = shutdown_signal() => {
                    client.disconnect_best_effort(false).await;
                    return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
                }
            }
        };

        empty_polls = 0;
        let target_dir = match opts.bundle_dir {
            Some(ref explicit) => explicit.clone(),
            None => {
                let rel = default_bundle_dir_for_claim(&v);
                if std::fs::create_dir_all(&rel).is_ok() {
                    rel
                } else {
                    std::env::temp_dir().join(rel)
                }
            }
        };

        match materialize_claim_bundle(&v, &target_dir).await {
            Ok(bundle_info) => {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("bundle".into(), bundle_info);
                }
                return Ok(v);
            }
            Err(err) => {
                let reason = match err {
                    WorkerError::Integrity(_) => "source_integrity_failed",
                    WorkerError::InputFetch(ref fetch_err) => fetch_err.release_reason(),
                    _ => "source_unavailable",
                };
                let _ = client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: reason.into(),
                            notes: err.to_string(),
                            program_sha256: None,
                            forecast: None,
                            instance_id: req.instance_id.clone(),
                        },
                    )
                    .await;
                consecutive_bad_inputs += 1;
                eprintln!(
                    "[crowdsourcecompute] skipped lease {lease_id} ({reason}: {err}); claiming next unit ({consecutive_bad_inputs}/{max_bad})"
                );
                if req.unit_id.is_some() {
                    return Err(WorkerError::Other(format!(
                        "Released targeted lease {lease_id} ({reason}): {err}"
                    )));
                }
                if consecutive_bad_inputs >= max_bad {
                    if !opts.wait {
                        return Err(WorkerError::Other(format!(
                            "Released {consecutive_bad_inputs} consecutive units with unreachable/corrupt inputs (latest {lease_id}: {err})"
                        )));
                    }
                    if opts.wait_timeout_s > 0 && started.elapsed().as_secs() >= opts.wait_timeout_s
                    {
                        client.disconnect_best_effort(false).await;
                        return Ok(json!({
                            "lease": Value::Null,
                            "unit": Value::Null,
                            "retry_after_s": 15,
                            "diagnostics": {
                                "hint": format!("Skipped {consecutive_bad_inputs} units with failing inputs before wait timeout."),
                            },
                        }));
                    }
                    consecutive_bad_inputs = 0;
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(15)) => continue,
                        _ = shutdown_signal() => {
                            client.disconnect_best_effort(false).await;
                            return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
                        }
                    }
                }
            }
        }
    }
}

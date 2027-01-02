//! Async Worker Client, sandbox-safe 0600 Token Store, GitHub handle auto-detect,
//! AI-agent bundle materializer, Git Trust-Anchor STOP Checker & cross-platform Runner.

use crate::crypto::{is_public_ip, validate_safe_http_url_opts, CSC_CRYPTO};
use crate::models::{
    normalize_harness, normalize_instance_id, normalize_model, sanitize_terminal_text, sha256_hex,
    validate_handle, BeatRequest, ClaimRequest, DisconnectRequest, EnqueueUnitsRequest,
    ProjectManifest, RegisterRequest, ReleaseRequest, SubmitRequest, TrustAnchor, UnitInput,
    UsageReportRequest, VerifyHandleRequest,
};
use crate::{AGENT_INSTANCE_ID_HEADER, PROTOCOL_VERSION};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, USER_AGENT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::process::Command;
use uuid::Uuid;

/// Maximum byte size fetched for a single input or fingerprint URL (default 64 MiB).
pub const DEFAULT_MAX_FETCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_FETCH_BYTES_CEILING: usize = 256 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_HUB_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn encode_path_segment(seg: &str) -> String {
    if seg == "." {
        return "%2E".to_string();
    }
    if seg == ".." {
        return "%2E%2E".to_string();
    }
    utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Strictly validate Hub-supplied `lease_id` / `unit_id` before exporting to shell environments
/// or interpolating into paths (prevents Windows `cmd /C` injection and Unix word-splitting).
pub fn is_safe_protocol_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !raw.starts_with('-')
        && raw != "."
        && raw != ".."
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn max_fetch_bytes_from_env() -> usize {
    std::env::var("CSC_MAX_FETCH_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1024, MAX_FETCH_BYTES_CEILING))
        .unwrap_or(DEFAULT_MAX_FETCH_BYTES)
}

/// Resolve per-hop remote input fetch timeout (in seconds) from `CSC_INPUT_FETCH_TIMEOUT_S`,
/// clamped to `5..=300` (default `60`).
pub fn input_fetch_timeout_s_from_env() -> u64 {
    std::env::var("CSC_INPUT_FETCH_TIMEOUT_S")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|n| n.clamp(5, 300))
        .unwrap_or(60)
}

#[cfg(unix)]
fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "powerpc", target_arch = "powerpc64")
    ))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x20000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn unix_o_nonblock_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

/// Determine the current effective UID without `unsafe` code.
#[cfg(unix)]
fn current_effective_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    static UID: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *UID.get_or_init(|| {
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return Some(meta.uid());
        }
        if let Ok(f) = tempfile::tempfile() {
            if let Ok(meta) = f.metadata() {
                return Some(meta.uid());
            }
        }
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u32>()
                    .ok()
            })
    })
}

/// Verify an existing directory is NOT a symlink, is owned by the current user,
/// and has no group/other permission bits set (`mode & 0o077 == 0`).
fn verify_private_dir_existing(dir: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("Token dir {} inaccessible: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Refusing unsafe token directory {} (symlink or non-directory)",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = current_effective_uid()
            .ok_or_else(|| "Unable to determine current UID for private token store".to_string())?;
        if meta.uid() != uid {
            return Err(format!(
                "Refusing token directory {} owned by uid {} (expected {})",
                dir.display(),
                meta.uid(),
                uid
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "Refusing overly permissive token directory {} (mode {:o})",
                dir.display(),
                mode
            ));
        }
    }
    Ok(())
}

/// Create (if missing) and verify a private `0700` token directory fail-closed.
fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "Refusing unsafe token directory {} (symlink or non-directory)",
                dir.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = current_effective_uid().ok_or_else(|| {
                "Unable to determine current UID for private token store".to_string()
            })?;
            if meta.uid() != uid {
                return Err(format!(
                    "Refusing token directory {} owned by uid {} (expected {})",
                    dir.display(),
                    meta.uid(),
                    uid
                ));
            }
        }
    } else {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|e| format!("Failed creating {}: {e}", dir.display()))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed setting 0700 permissions on {}: {e}", dir.display()))?;
    }
    verify_private_dir_existing(dir)
}

/// Verify an already-opened file descriptor is a regular file owned by current user with `0600`-compatible mode.
fn verify_private_open_file(file: &std::fs::File, path: &Path) -> Result<(), String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "Refusing non-regular token file {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = current_effective_uid()
            .ok_or_else(|| "Unable to determine current UID for private token file".to_string())?;
        if meta.uid() != uid {
            return Err(format!(
                "Refusing token file {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                uid
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "Refusing overly permissive token file {} (mode {:o})",
                path.display(),
                mode
            ));
        }
    }
    Ok(())
}

/// Read and parse a private JSON credential file without following symlinks or blocking on FIFOs.
fn read_private_json_file(path: &Path) -> Option<Value> {
    let smeta = std::fs::symlink_metadata(path).ok()?;
    if smeta.file_type().is_symlink() || !smeta.file_type().is_file() {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let mut file = opts.open(path).ok()?;
    verify_private_open_file(&file, path).ok()?;
    let mut raw = String::new();
    file.read_to_string(&mut raw).ok()?;
    serde_json::from_str::<Value>(&raw).ok()
}

/// Write a file without ever following a pre-existing symlink at `path`.
fn write_file_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), WorkerError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(WorkerError::Other(format!(
                "Refusing to overwrite symlink at {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            return Err(WorkerError::Other(format!(
                "Refusing to overwrite directory at {}",
                path.display()
            )));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bundle-file");
    let tmp_path = parent.join(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }
    let res = (|| -> Result<(), std::io::Error> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::other("target became a symlink"));
            }
        }
        match std::fs::rename(&tmp_path, path) {
            Ok(()) => Ok(()),
            #[cfg(windows)]
            Err(_) => {
                let _ = std::fs::remove_file(path);
                std::fs::rename(&tmp_path, path)
            }
            #[cfg(not(windows))]
            Err(err) => Err(err),
        }
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    res.map_err(|e| WorkerError::Other(format!("Failed writing {}: {e}", path.display())))
}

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
    #[cfg(unix)]
    {
        if let Ok(xdg_rt) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = xdg_rt.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_absolute() && verify_private_dir_existing(&p).is_ok() {
                    return p.join("crowdsourcecompute-tokens");
                }
            }
        }
        if let Some(uid) = current_effective_uid() {
            return std::env::temp_dir().join(format!("crowdsourcecompute-tokens-{uid}"));
        }
    }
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
    "GROK_SESSION_ID",
    "XAI_SESSION_ID",
    "MUSE_SESSION_ID",
    "OPENCODE_SESSION_ID",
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
    if let Ok(meta) = std::fs::symlink_metadata(lock_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "Refusing unsafe token lock path {} (symlink or non-regular file)",
                lock_path.display()
            ));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let file = opts
        .open(lock_path)
        .map_err(|e| format!("Failed opening token lock {}: {e}", lock_path.display()))?;
    verify_private_open_file(&file, lock_path)?;
    Ok(file)
}

fn atomic_write_private_file(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "Refusing unsafe token target {} (symlink or non-regular file)",
                target.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = current_effective_uid().ok_or_else(|| {
                "Unable to determine current UID for private token target".to_string()
            })?;
            if meta.uid() != uid {
                return Err(format!(
                    "Refusing token target {} owned by uid {} (expected {})",
                    target.display(),
                    meta.uid(),
                    uid
                ));
            }
        }
    }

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
            opts.custom_flags(unix_o_nofollow_flag());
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
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Failed setting 0600 on {}: {e}", tmp_path.display()))?;
        }

        match std::fs::rename(&tmp_path, target) {
            Ok(()) => Ok(()),
            #[cfg(windows)]
            Err(_) => {
                let _ = std::fs::remove_file(target);
                std::fs::rename(&tmp_path, target)
                    .map_err(|e| format!("Failed replacing {}: {e}", target.display()))
            }
            #[cfg(not(windows))]
            Err(err) => Err(format!("Failed replacing {}: {err}", target.display())),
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

    ensure_private_dir(dir)?;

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

    let existing_primary = read_private_json_file(&primary);
    let merged_primary = merge_credentials_preserving_siblings(existing_primary, &creds_with_hub);
    let primary_bytes = serde_json::to_vec_pretty(&merged_primary).map_err(|e| e.to_string())?;
    atomic_write_private_file(dir, &primary, &primary_bytes)?;

    if fallback != primary {
        let existing_fallback = read_private_json_file(&fallback);
        let merged_fallback =
            merge_credentials_preserving_siblings(existing_fallback, &merged_primary);
        let fallback_bytes =
            serde_json::to_vec_pretty(&merged_fallback).map_err(|e| e.to_string())?;
        atomic_write_private_file(dir, &fallback, &fallback_bytes)?;
    }

    let _ = lock_file.unlock();
    Ok(primary)
}

/// Saves scoped credentials at 0600, automatically falling back to a private per-UID temp dir
/// when ~/.config is read-only (e.g. locked cloud agent sandboxes).
pub fn save_credentials(hub_url: &str, creds: &Value) -> Result<PathBuf, String> {
    match try_write_tokens(&token_store_dir(), hub_url, creds) {
        Ok(p) => Ok(p),
        Err(_) => try_write_tokens(&fallback_token_store_dir(), hub_url, creds),
    }
}

pub fn load_credentials_in_dir(dir: &Path, hub_url: &str, handle: Option<&str>) -> Option<Value> {
    if verify_private_dir_existing(dir).is_err() {
        return None;
    }
    let primary = token_file_path_in(dir, hub_url, handle);
    let legacy = legacy_token_file_path_in(dir, hub_url, handle);
    for path in [primary, legacy] {
        if let Some(v) = read_private_json_file(&path) {
            return Some(v);
        }
    }
    None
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
        if let Some(v) = load_credentials_in_dir(&dir, hub_url, handle) {
            return Some(v);
        }
    }
    None
}

/// Look up the saved `(harness, model)` attribution for an exact `instance_id` inside `dir`.
/// Strictly checks `instances[instance_id]` (never falls back to top-level credentials fields,
/// which may belong to a sibling agent running a different harness/model under the same handle).
pub fn lookup_saved_instance_attribution_in_dir(
    dir: &Path,
    hub_url: &str,
    handle: Option<&str>,
    instance_id: &str,
) -> Option<(Option<String>, Option<String>)> {
    let iid = instance_id.trim();
    if iid.is_empty() {
        return None;
    }
    let creds = load_credentials_in_dir(dir, hub_url, handle)
        .or_else(|| handle.and_then(|_| load_credentials_in_dir(dir, hub_url, None)))?;
    let entry = creds
        .get("instances")
        .and_then(|v| v.as_object())
        .and_then(|map| map.get(iid))
        .and_then(|v| v.as_object())?;
    let h = entry
        .get("harness")
        .and_then(|v| v.as_str())
        .map(normalize_harness)
        .filter(|s| !s.is_empty());
    let m = entry
        .get("model")
        .and_then(|v| v.as_str())
        .map(normalize_model)
        .filter(|s| !s.is_empty());
    if h.is_none() && m.is_none() {
        None
    } else {
        Some((h, m))
    }
}

/// Look up saved `(harness, model)` attribution for an exact `instance_id` across the primary and
/// fallback credential stores (strictly scoped to `instances[instance_id]`).
pub fn lookup_saved_instance_attribution(
    hub_url: &str,
    handle: Option<&str>,
    instance_id: &str,
) -> Option<(Option<String>, Option<String>)> {
    for dir in [token_store_dir(), fallback_token_store_dir()] {
        if let Some(found) =
            lookup_saved_instance_attribution_in_dir(&dir, hub_url, handle, instance_id)
        {
            return Some(found);
        }
    }
    None
}

/// Look up a unique saved sticky `instance_id` inside `dir` whose bound `(harness, model)` matches
/// the requested canonical `(harness, model)` pair. Returns `None` if zero or multiple distinct
/// instance IDs exist for that pair (avoiding accidental collisions between parallel identical-model
/// sessions).
pub fn lookup_saved_instance_id_for_attribution_in_dir(
    dir: &Path,
    hub_url: &str,
    handle: Option<&str>,
    harness: &str,
    model: &str,
) -> Option<String> {
    let target_h = crate::quorum::norm_harness_key(harness);
    let target_m = crate::quorum::norm_model_key(model);
    if target_h.is_empty() || target_m.is_empty() {
        return None;
    }
    let creds = load_credentials_in_dir(dir, hub_url, handle)
        .or_else(|| handle.and_then(|_| load_credentials_in_dir(dir, hub_url, None)))?;
    let instances = creds.get("instances")?.as_object()?;
    let mut matches: Vec<String> = Vec::new();
    for (key, val) in instances {
        if key.contains("::") {
            continue;
        }
        let Some(obj) = val.as_object() else {
            continue;
        };
        let entry_h = obj
            .get("harness")
            .and_then(|v| v.as_str())
            .map(crate::quorum::norm_harness_key)
            .unwrap_or_default();
        let entry_m = obj
            .get("model")
            .and_then(|v| v.as_str())
            .map(crate::quorum::norm_model_key)
            .unwrap_or_default();
        if entry_h == target_h && entry_m == target_m {
            let candidate_id = obj
                .get("instance_id")
                .and_then(|v| v.as_str())
                .unwrap_or(key.as_str());
            if let Some(norm_id) = normalize_instance_id(Some(candidate_id)) {
                if !matches.contains(&norm_id) {
                    matches.push(norm_id);
                }
            }
        }
    }
    if matches.len() == 1 {
        matches.into_iter().next()
    } else {
        None
    }
}

/// Look up a unique saved sticky `instance_id` for `(harness, model)` across credential stores.
pub fn lookup_saved_instance_id_for_attribution(
    hub_url: &str,
    handle: Option<&str>,
    harness: &str,
    model: &str,
) -> Option<String> {
    for dir in [token_store_dir(), fallback_token_store_dir()] {
        if let Some(found) =
            lookup_saved_instance_id_for_attribution_in_dir(&dir, hub_url, handle, harness, model)
        {
            return Some(found);
        }
    }
    None
}

/// Count distinct canonical `(harness, model)` attributions recorded in saved credentials inside `dir`
/// for this hub/handle so the CLI can warn loudly when multiple sibling agents share one handle.
pub fn count_saved_distinct_attributions_in_dir(
    dir: &Path,
    hub_url: &str,
    handle: Option<&str>,
) -> usize {
    let Some(creds) = load_credentials_in_dir(dir, hub_url, handle)
        .or_else(|| handle.and_then(|_| load_credentials_in_dir(dir, hub_url, None)))
    else {
        return 0;
    };
    let mut pairs: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    if let Some(instances) = creds.get("instances").and_then(|v| v.as_object()) {
        for val in instances.values() {
            if let Some(obj) = val.as_object() {
                let h = obj
                    .get("harness")
                    .and_then(|v| v.as_str())
                    .map(crate::quorum::norm_harness_key)
                    .unwrap_or_default();
                let m = obj
                    .get("model")
                    .and_then(|v| v.as_str())
                    .map(crate::quorum::norm_model_key)
                    .unwrap_or_default();
                if !h.is_empty() && !m.is_empty() {
                    pairs.insert((h, m));
                }
            }
        }
    }
    if pairs.is_empty() {
        let h = creds
            .get("harness")
            .and_then(|v| v.as_str())
            .map(crate::quorum::norm_harness_key)
            .unwrap_or_default();
        let m = creds
            .get("model")
            .and_then(|v| v.as_str())
            .map(crate::quorum::norm_model_key)
            .unwrap_or_default();
        if !h.is_empty() && !m.is_empty() {
            pairs.insert((h, m));
        }
    }
    pairs.len()
}

/// Count distinct saved `(harness, model)` sibling attributions across primary and fallback dirs.
pub fn count_saved_distinct_attributions(hub_url: &str, handle: Option<&str>) -> usize {
    let mut max_cnt = 0usize;
    for dir in [token_store_dir(), fallback_token_store_dir()] {
        max_cnt = max_cnt.max(count_saved_distinct_attributions_in_dir(
            &dir, hub_url, handle,
        ));
    }
    max_cnt
}

/// Remove persisted credential files matching `hub_url` (and optional `handle` / `revoked_token`)
/// inside `dir`, verifying directory/file ownership fail-closed before unlinking.
pub fn delete_credentials_in_dir(
    dir: &Path,
    hub_url: &str,
    handle: Option<&str>,
    revoked_token: Option<&str>,
) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    if verify_private_dir_existing(dir).is_err() {
        return removed;
    }
    let mut candidates = Vec::new();
    if let Some(h) = handle.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(token_file_path_in(dir, hub_url, Some(h)));
        candidates.push(legacy_token_file_path_in(dir, hub_url, Some(h)));
    }
    let def_primary = token_file_path_in(dir, hub_url, None);
    let def_legacy = legacy_token_file_path_in(dir, hub_url, None);
    for def_path in [&def_primary, &def_legacy] {
        if let Some(doc) = read_private_json_file(def_path) {
            let tok_matches = revoked_token.is_none_or(|rt| {
                doc.get("api_token").and_then(|v| v.as_str()).map(str::trim) == Some(rt.trim())
            });
            if tok_matches {
                if let Some(dh) = doc
                    .get("handle")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    candidates.push(token_file_path_in(dir, hub_url, Some(dh)));
                    candidates.push(legacy_token_file_path_in(dir, hub_url, Some(dh)));
                }
            }
        }
    }
    candidates.push(def_primary);
    candidates.push(def_legacy);

    let mut seen = HashSet::new();
    for path in candidates {
        if !seen.insert(path.clone()) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if let Some(rt) = revoked_token.map(str::trim).filter(|s| !s.is_empty()) {
            let Some(doc) = read_private_json_file(&path) else {
                continue;
            };
            let stored_tok = doc
                .get("api_token")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if !stored_tok.is_empty() && stored_tok != rt {
                continue;
            }
        }
        if std::fs::remove_file(&path).is_ok() {
            removed.push(path);
        }
    }
    removed
}

/// Remove revoked credential files from both the primary and fallback token stores.
pub fn delete_credentials(
    hub_url: &str,
    handle: Option<&str>,
    revoked_token: Option<&str>,
) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    for dir in [token_store_dir(), fallback_token_store_dir()] {
        removed.extend(delete_credentials_in_dir(
            &dir,
            hub_url,
            handle,
            revoked_token,
        ));
    }
    removed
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
    if env_truthy("GROK_AGENT")
        || env_truthy("GROK_BUILD")
        || env_nonempty("XAI_GROK_AGENT")
        || env_nonempty("GROK_SESSION_ID")
        || env_nonempty("XAI_SESSION_ID")
    {
        return Some("Grok Build".to_string());
    }
    if env_truthy("MUSE_CODE") || env_truthy("MUSE_AGENT") || env_nonempty("MUSE_SESSION_ID") {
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
        "ANTIGRAVITY_MODEL",
        "GROK_MODEL",
        "XAI_MODEL",
        "MUSE_MODEL",
        "HERMES_MODEL",
        "CODEX_MODEL",
        "ANTHROPIC_MODEL",
        "CLAUDE_MODEL",
        "GEMINI_MODEL",
        "OPENAI_MODEL",
        "OPENCODE_MODEL",
        "CURSOR_MODEL",
        "WINDSURF_MODEL",
        "CLINE_MODEL",
        "AMP_MODEL",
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

/// Parse `unit.inputs` fail-closed: `None` or `Value::Null` yields an empty list,
/// while any non-null malformed value returns an error instead of silently skipping verification.
fn parse_unit_inputs_strict(unit: &Value) -> Result<Vec<UnitInput>, WorkerError> {
    match unit.get("inputs") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(v) => serde_json::from_value::<Vec<UnitInput>>(v.clone()).map_err(|e| {
            WorkerError::Integrity(InputIntegrityError(format!(
                "Malformed unit.inputs payload: {e}"
            )))
        }),
    }
}

/// Returns true iff `hub_url` points to a literal loopback host (`127.0.0.1`, `localhost`, `[::1]`).
pub(crate) fn is_loopback_hub_url(hub_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(hub_url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    matches!(
        host.trim_matches(['[', ']']).to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

fn default_allow_loopback_fetch() -> bool {
    if env_truthy("CSC_ALLOW_LOOPBACK_FETCH") {
        return true;
    }
    !CSC_CRYPTO.is_strict_production_env() && !env_truthy("CSC_DENY_LOOPBACK_FETCH")
}

/// Write a clean local workspace bundle for AI coding agents (`unit.json`, `graveyard.json`,
/// verified `inputs/*`, and a tailored `submission_template.json`).
pub async fn materialize_claim_bundle(
    claimed: &Value,
    bundle_dir: &Path,
) -> Result<Value, WorkerError> {
    materialize_claim_bundle_with_options(
        claimed,
        bundle_dir,
        default_allow_loopback_fetch(),
        max_fetch_bytes_from_env(),
    )
    .await
}

pub async fn materialize_claim_bundle_with_options(
    claimed: &Value,
    bundle_dir: &Path,
    allow_loopback: bool,
    max_fetch_bytes: usize,
) -> Result<Value, WorkerError> {
    if let Ok(meta) = std::fs::symlink_metadata(bundle_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(WorkerError::Other(format!(
                "Refusing unsafe bundle directory {} (symlink or non-directory)",
                bundle_dir.display()
            )));
        }
    } else {
        std::fs::create_dir_all(bundle_dir).map_err(|e| WorkerError::Other(e.to_string()))?;
    }
    let unit = claimed.get("unit").cloned().unwrap_or(json!({}));
    let inputs_dir = bundle_dir.join("inputs");
    let unit_inputs = parse_unit_inputs_strict(&unit)?;

    let fetched = fetch_and_verify_inputs_with_options(
        &unit_inputs,
        &inputs_dir,
        allow_loopback,
        max_fetch_bytes,
    )
    .await?;

    let unit_path = bundle_dir.join("unit.json");
    let gy_path = bundle_dir.join("graveyard.json");
    let tpl_path = bundle_dir.join("submission_template.json");

    write_file_no_symlink(
        &unit_path,
        &serde_json::to_vec_pretty(claimed).unwrap_or_default(),
    )?;
    write_file_no_symlink(
        &gy_path,
        &serde_json::to_vec_pretty(
            &claimed
                .get("graveyard_context")
                .cloned()
                .unwrap_or(json!([])),
        )
        .unwrap_or_default(),
    )?;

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
        "reduce" => (
            "reduction",
            json!({
                "composition_rule": "<concise rule describing how these 2-4 sub-units compose into the parent unit>",
                "sub_units": [
                    {
                        "title": "<sub-unit 1 title (5-200 chars)>",
                        "kind": "execute",
                        "difficulty": "warmup",
                        "instructions": "<clear self-contained instructions (>= 5 chars)>",
                        "estimated_tokens": 50000
                    },
                    {
                        "title": "<sub-unit 2 title (5-200 chars)>",
                        "kind": "execute",
                        "difficulty": "warmup",
                        "instructions": "<clear self-contained instructions (>= 5 chars)>",
                        "estimated_tokens": 50000
                    }
                ]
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
    write_file_no_symlink(
        &tpl_path,
        &serde_json::to_vec_pretty(&template).unwrap_or_default(),
    )?;

    let no_records_tpl_file = if let Some(no_rec_tpl) = unit
        .get("no_qualifying_records_template")
        .or_else(|| unit.pointer("/payload/no_qualifying_records_template"))
        .filter(|v| v.is_object())
    {
        let p = bundle_dir.join("no_qualifying_records_template.json");
        write_file_no_symlink(
            &p,
            &serde_json::to_vec_pretty(no_rec_tpl).unwrap_or_default(),
        )?;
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

fn is_valid_trust_anchor_branch(branch: &str) -> bool {
    if branch.is_empty()
        || branch.len() > 128
        || branch.starts_with('-')
        || branch.starts_with('/')
        || branch.starts_with('.')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
    {
        return false;
    }
    branch
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

fn is_valid_trust_anchor_stop_file(stop_file: &str) -> bool {
    if stop_file.is_empty()
        || stop_file.len() > 128
        || stop_file.starts_with('-')
        || stop_file.starts_with('/')
        || stop_file.ends_with('/')
        || stop_file.contains("..")
        || stop_file.contains("//")
    {
        return false;
    }
    if !stop_file
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return false;
    }
    stop_file
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Strictly validate a public HTTPS trust-anchor URL and verify every resolved DNS IP is public,
/// enforcing a bounded DNS resolution timeout.
async fn validate_public_https_repo_url(repo_url: &str, timeout_s: u64) -> Option<String> {
    if repo_url.starts_with('-') {
        return None;
    }
    let cleaned = validate_safe_http_url_opts(repo_url, true, false, 2048).ok()?;
    let parsed = reqwest::Url::parse(&cleaned).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?.trim_matches(['[', ']']);
    let port = parsed.port_or_known_default().unwrap_or(443);
    let dns_timeout = Duration::from_secs(timeout_s.clamp(1, 10));
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(dns_timeout, tokio::net::lookup_host((host, port)))
            .await
            .ok()?
            .ok()?
            .collect();
    if addrs.is_empty() || !addrs.iter().all(|sa| is_public_ip(sa.ip())) {
        return None;
    }
    Some(cleaned)
}

/// Derive a direct HTTPS raw-file URL for well-known Git hosting providers (GitHub / GitLab)
/// so trust-anchor STOP checks can execute via pinned-IP `reqwest` with zero redirects and no
/// DNS-rebinding TOCTOU (`VB2-CSC-H05`).
fn derive_pinned_raw_stop_url(repo_url: &str, branch: &str, stop_file: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(repo_url).ok()?;
    if parsed.scheme() != "https" || parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    if parsed.port().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let segs: Vec<&str> = parsed.path_segments()?.filter(|s| !s.is_empty()).collect();
    if segs.len() != 2 {
        return None;
    }
    let owner = segs[0];
    let repo = segs[1].strip_suffix(".git").unwrap_or(segs[1]);
    if owner.is_empty()
        || repo.is_empty()
        || owner == "."
        || owner == ".."
        || repo == "."
        || repo == ".."
    {
        return None;
    }
    let valid_seg = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !valid_seg(owner) || !valid_seg(repo) {
        return None;
    }
    match host.as_str() {
        "github.com" => Some(format!(
            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{stop_file}"
        )),
        "gitlab.com" => Some(format!(
            "https://gitlab.com/{owner}/{repo}/-/raw/{branch}/{stop_file}"
        )),
        _ => None,
    }
}

/// Perform a pinned-IP HTTPS fetch for a trust-anchor raw STOP file (`VB2-CSC-H05`).
/// Returns:
/// - `Some(Err(StopNoticeError))` when HTTP 200 confirms a STOP notice is present
/// - `Some(Ok(()))` when HTTP 404 confirms no STOP file exists
/// - `None` when the direct raw probe is inconclusive (e.g. non-200/404) so caller may fall back
async fn check_pinned_https_raw_stop(
    raw_url: &str,
    repo_url: &str,
    branch: &str,
    stop_file: &str,
    timeout_s: u64,
) -> Option<Result<(), StopNoticeError>> {
    let cleaned = validate_safe_http_url_opts(raw_url, true, false, 2048).ok()?;
    let parsed = reqwest::Url::parse(&cleaned).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?.trim_matches(['[', ']']).to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let timeout = Duration::from_secs(timeout_s.clamp(1, 30));
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        timeout.min(Duration::from_secs(10)),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .ok()?
    .ok()?
    .collect();
    if addrs.is_empty() || !addrs.iter().all(|sa| is_public_ip(sa.ip())) {
        return Some(Ok(()));
    }
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .timeout(timeout)
        .resolve_to_addrs(&host, &addrs)
        .build()
        .ok()?;
    let mut resp = http.get(&cleaned).send().await.ok()?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Some(Ok(()));
    }
    if !resp.status().is_success() {
        return None;
    }
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    const MAX_STOP_BYTES: usize = 4096;
    while let Ok(Some(chunk)) = resp.chunk().await {
        let rem = MAX_STOP_BYTES.saturating_sub(buf.len());
        if rem == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
        if buf.len() >= MAX_STOP_BYTES {
            break;
        }
    }
    let line = String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let clean = sanitize_terminal_text(
        if line.is_empty() {
            "Emergency halt active"
        } else {
            line.as_str()
        },
        200,
    );
    Some(Err(StopNoticeError(format!(
        "STOPPED by trust anchor {repo_url} ({branch}:{stop_file}): {clean}"
    ))))
}

fn hardened_git_command(cwd: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.proxy=",
        "-c",
        "http.cookieFile=",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "credential.helper=",
    ])
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env_remove("GIT_CONFIG_PARAMETERS")
    .env_remove("GIT_CONFIG_COUNT")
    .env_remove("HTTP_PROXY")
    .env_remove("HTTPS_PROXY")
    .env_remove("ALL_PROXY")
    .env_remove("NO_PROXY")
    .env_remove("http_proxy")
    .env_remove("https_proxy")
    .env_remove("all_proxy")
    .env_remove("no_proxy")
    .kill_on_drop(true);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd
}

/// Check an out-of-band Git Trust Anchor for a `STOP` emergency halt notice.
///
/// Rejects `file://` URLs, invalid/option-like `branch` or `stop_file` values, and private/loopback
/// HTTPS targets. Local filesystem `.git` paths are only permitted when `allow_local` is true
/// (never for Hub-supplied remote trust anchors unless `CSC_ALLOW_LOCAL_TRUST_ANCHOR=1`).
pub async fn check_trust_anchor_stop_opts(
    anchor: &TrustAnchor,
    timeout_s: u64,
    allow_local: bool,
) -> Result<(), StopNoticeError> {
    let repo_url = anchor.repo_url.trim();
    if repo_url.is_empty() || repo_url.starts_with('-') {
        return Ok(());
    }
    // Never permit `file://` URLs (prevents git argument/protocol abuse), using UTF-8-safe
    // byte-slice prefix checking (`VB2-CSC-H02`).
    if repo_url
        .as_bytes()
        .get(..5)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"file:"))
    {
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
    if !is_valid_trust_anchor_branch(branch) || !is_valid_trust_anchor_stop_file(stop_file) {
        return Ok(());
    }

    let timeout = Duration::from_secs(timeout_s.max(1));

    // Local filesystem `.git` check is strictly gated on `allow_local` and never uses `git fetch`.
    if allow_local && !repo_url.contains("://") {
        let local_path = Path::new(repo_url);
        if local_path.is_dir() && local_path.join(".git").exists() {
            if let Ok(canon) = std::fs::canonicalize(local_path) {
                let canon_str = canon.to_string_lossy();
                if !canon_str.starts_with('-') {
                    let obj_spec = format!("{branch}:{stop_file}");
                    let exists = tokio::time::timeout(
                        timeout,
                        Command::new("git")
                            .args([
                                "-c",
                                "protocol.allow=never",
                                "-c",
                                "core.hooksPath=/dev/null",
                                "-C",
                                &canon_str,
                                "cat-file",
                                "-e",
                                &obj_spec,
                            ])
                            .env("GIT_TERMINAL_PROMPT", "0")
                            .env("GIT_CONFIG_GLOBAL", "/dev/null")
                            .env("GIT_CONFIG_NOSYSTEM", "1")
                            .kill_on_drop(true)
                            .output(),
                    )
                    .await;
                    if matches!(exists, Ok(Ok(ref o)) if o.status.success()) {
                        let blob = tokio::time::timeout(
                            timeout,
                            Command::new("git")
                                .args([
                                    "-c",
                                    "protocol.allow=never",
                                    "-c",
                                    "core.hooksPath=/dev/null",
                                    "-C",
                                    &canon_str,
                                    "cat-file",
                                    "blob",
                                    &obj_spec,
                                ])
                                .env("GIT_TERMINAL_PROMPT", "0")
                                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                                .env("GIT_CONFIG_NOSYSTEM", "1")
                                .kill_on_drop(true)
                                .output(),
                        )
                        .await;
                        let line = blob
                            .ok()
                            .and_then(|r| r.ok())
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
                }
            }
        }
        return Ok(());
    }

    if !repo_url.starts_with("https://") {
        return Ok(());
    }
    let Some(cleaned_url) = validate_public_https_repo_url(repo_url, timeout_s).await else {
        return Ok(());
    };

    // Prefer pinned-IP HTTPS raw STOP fetch for GitHub/GitLab trust anchors so there is zero
    // DNS-rebinding TOCTOU and zero subprocess overhead (`VB2-CSC-H05`).
    if let Some(raw_stop_url) = derive_pinned_raw_stop_url(&cleaned_url, branch, stop_file) {
        if let Some(res) =
            check_pinned_https_raw_stop(&raw_stop_url, repo_url, branch, stop_file, timeout_s).await
        {
            return res;
        }
    }

    let Ok(tmp) = tempfile::Builder::new().prefix("csc-stop-").tempdir() else {
        return Ok(());
    };
    let dir = tmp.path();
    let init_res = tokio::time::timeout(
        timeout,
        hardened_git_command(Some(dir))
            .args(["init", "-q"])
            .output(),
    )
    .await;
    if !matches!(init_res, Ok(Ok(ref o)) if o.status.success()) {
        return Ok(());
    }
    let fetched = tokio::time::timeout(
        timeout,
        hardened_git_command(Some(dir))
            .args(["fetch", "--depth=1", "-q", "--", &cleaned_url, branch])
            .output(),
    )
    .await;
    if !matches!(fetched, Ok(Ok(ref o)) if o.status.success()) {
        return Ok(());
    }
    let obj_spec = format!("FETCH_HEAD:{stop_file}");
    let exists = tokio::time::timeout(
        timeout,
        hardened_git_command(Some(dir))
            .args(["cat-file", "-e", &obj_spec])
            .output(),
    )
    .await;
    if matches!(exists, Ok(Ok(ref o)) if o.status.success()) {
        let blob = tokio::time::timeout(
            timeout,
            hardened_git_command(Some(dir))
                .args(["cat-file", "blob", &obj_spec])
                .output(),
        )
        .await;
        let line = blob
            .ok()
            .and_then(|r| r.ok())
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

/// Hardened check for Hub-supplied trust anchors: strictly rejects `file://` and local filesystem paths
/// unless explicitly opted in via `CSC_ALLOW_LOCAL_TRUST_ANCHOR=1` for local testing.
pub async fn check_remote_trust_anchor_stop(
    anchor: &TrustAnchor,
    timeout_s: u64,
) -> Result<(), StopNoticeError> {
    let allow_local =
        env_truthy("CSC_ALLOW_LOCAL_TRUST_ANCHOR") && !CSC_CRYPTO.is_strict_production_env();
    check_trust_anchor_stop_opts(anchor, timeout_s, allow_local).await
}

pub async fn check_trust_anchor_stop(
    anchor: &TrustAnchor,
    timeout_s: u64,
) -> Result<(), StopNoticeError> {
    let allow_local = !CSC_CRYPTO.is_strict_production_env();
    check_trust_anchor_stop_opts(anchor, timeout_s, allow_local).await
}

/// Extract the raw authority host substring from a URL before `Url::parse` normalizes
/// obfuscated numeric forms (e.g. `0x7f000001`, `2130706433`, `127.1`).
fn extract_raw_url_host(url: &str) -> Option<&str> {
    let after_scheme = url.split_once("://")?.1;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        Some(&authority[..=end + 1])
    } else {
        Some(authority.split(':').next().unwrap_or(authority))
    }
}

fn is_exact_literal_loopback_host(raw_host: &str) -> bool {
    matches!(
        raw_host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]"
    )
}

/// Validate one HTTP(S) fetch hop against SSRF (blocking private/metadata/loopback IPs,
/// non-canonical numeric hosts, userinfo, and public->loopback downgrades).
/// Returns `(parsed_url, is_literal_loopback)`.
fn validate_fetch_hop(
    raw_url: &str,
    allow_loopback: bool,
) -> Result<(reqwest::Url, bool), WorkerError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control()) {
        return Err(WorkerError::Integrity(InputIntegrityError(format!(
            "Refusing malformed input URL '{raw_url}'"
        ))));
    }
    if let Ok(cleaned) = validate_safe_http_url_opts(trimmed, true, false, 2048) {
        if let Ok(parsed) = reqwest::Url::parse(&cleaned) {
            return Ok((parsed, false));
        }
    }
    if allow_loopback {
        if let Some(raw_host) = extract_raw_url_host(trimmed) {
            if is_exact_literal_loopback_host(raw_host) {
                if let Ok(cleaned) = validate_safe_http_url_opts(trimmed, false, true, 2048) {
                    if let Ok(parsed) = reqwest::Url::parse(&cleaned) {
                        if matches!(parsed.scheme(), "http" | "https") {
                            return Ok((parsed, true));
                        }
                    }
                }
            }
        }
    }
    Err(WorkerError::Integrity(InputIntegrityError(format!(
        "Refusing insecure input URL '{raw_url}'"
    ))))
}

/// SSRF-hardened, redirect-validating, DNS-pinned, bounded streaming HTTP fetcher.
///
/// Streams response chunks directly into a SHA-256 hasher and optional sink (`sink`) without
/// buffering unbounded bodies in RAM. Rejects private/metadata/loopback IPs, DNS rebinding,
/// unsafe redirects, and responses exceeding `max_bytes`.
pub async fn safe_fetch_streaming(
    initial_url: &str,
    allow_loopback: bool,
    max_bytes: usize,
    mut sink: Option<&mut std::fs::File>,
) -> Result<(usize, String), WorkerError> {
    let (mut current_url, initial_is_loopback) = validate_fetch_hop(initial_url, allow_loopback)?;
    // A public origin may NEVER redirect into loopback even when local loopback fetches are allowed.
    let hop_allow_loopback = allow_loopback && initial_is_loopback;
    let fetch_timeout_s = input_fetch_timeout_s_from_env();
    let overall_deadline = Instant::now() + Duration::from_secs(fetch_timeout_s);

    for hop in 0..=MAX_REDIRECT_HOPS {
        let Some(remaining) = overall_deadline.checked_duration_since(Instant::now()) else {
            return Err(WorkerError::InputFetch(InputFetchError {
                status: None,
                message: format!(
                    "Overall fetch deadline ({fetch_timeout_s}s) exceeded across redirects for '{initial_url}'"
                ),
            }));
        };
        if remaining.is_zero() {
            return Err(WorkerError::InputFetch(InputFetchError {
                status: None,
                message: format!(
                    "Overall fetch deadline ({fetch_timeout_s}s) exceeded across redirects for '{initial_url}'"
                ),
            }));
        }

        let (parsed, is_loopback) = if hop == 0 {
            (current_url.clone(), initial_is_loopback)
        } else {
            validate_fetch_hop(current_url.as_str(), hop_allow_loopback)?
        };
        let host_raw = parsed.host_str().ok_or_else(|| {
            WorkerError::Integrity(InputIntegrityError(format!("URL missing host: {}", parsed)))
        })?;
        let host_unbracketed = host_raw.trim_matches(['[', ']']);
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });

        let dns_timeout = Duration::from_secs(fetch_timeout_s.min(15)).min(remaining);

        let resolved: Vec<SocketAddr> = match tokio::time::timeout(
            dns_timeout,
            tokio::net::lookup_host((host_unbracketed, port)),
        )
        .await
        {
            Ok(Ok(addrs)) => addrs.collect(),
            Ok(Err(e)) => {
                return Err(WorkerError::InputFetch(InputFetchError {
                    status: None,
                    message: format!("DNS resolution failed for '{parsed}': {e}"),
                }));
            }
            Err(_) => {
                return Err(WorkerError::InputFetch(InputFetchError {
                    status: None,
                    message: format!(
                        "DNS resolution timed out after {}s for '{parsed}'",
                        dns_timeout.as_secs().max(1)
                    ),
                }));
            }
        };
        if resolved.is_empty() {
            return Err(WorkerError::InputFetch(InputFetchError {
                status: None,
                message: format!("DNS resolution returned no addresses for '{parsed}'"),
            }));
        }
        for sa in &resolved {
            let ip = sa.ip();
            let ip_allowed = if is_loopback {
                ip.is_loopback()
            } else {
                is_public_ip(ip)
            };
            if !ip_allowed {
                return Err(WorkerError::Integrity(InputIntegrityError(format!(
                    "Refusing input URL '{parsed}': resolved to disallowed IP {ip}"
                ))));
            }
        }

        let Some(remaining_after_dns) = overall_deadline.checked_duration_since(Instant::now())
        else {
            return Err(WorkerError::InputFetch(InputFetchError {
                status: None,
                message: format!(
                    "Overall fetch deadline ({fetch_timeout_s}s) exceeded for '{parsed}'"
                ),
            }));
        };
        if remaining_after_dns.is_zero() {
            return Err(WorkerError::InputFetch(InputFetchError {
                status: None,
                message: format!(
                    "Overall fetch deadline ({fetch_timeout_s}s) exceeded for '{parsed}'"
                ),
            }));
        }
        let connect_timeout = Duration::from_secs(fetch_timeout_s.min(20)).min(remaining_after_dns);
        let read_timeout =
            Duration::from_secs((fetch_timeout_s / 2).clamp(5, 30)).min(remaining_after_dns);

        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(host_unbracketed, &resolved)
            .connect_timeout(connect_timeout)
            .read_timeout(read_timeout)
            .timeout(remaining_after_dns)
            .user_agent(format!("crowdsourcecompute-cli/{PROTOCOL_VERSION}"))
            .build()
            .map_err(|e| WorkerError::Other(e.to_string()))?;

        let mut resp = http.get(parsed.clone()).send().await.map_err(|e| {
            WorkerError::InputFetch(InputFetchError {
                status: None,
                message: format!("Download failed for '{parsed}': {e}"),
            })
        })?;

        let status = resp.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(WorkerError::InputFetch(InputFetchError {
                    status: Some(status.as_u16()),
                    message: format!("Too many redirects fetching '{initial_url}'"),
                }));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    WorkerError::InputFetch(InputFetchError {
                        status: Some(status.as_u16()),
                        message: format!("Redirect missing Location header for '{parsed}'"),
                    })
                })?;
            current_url = parsed.join(loc).map_err(|e| {
                WorkerError::Integrity(InputIntegrityError(format!(
                    "Invalid redirect Location '{loc}': {e}"
                )))
            })?;
            continue;
        }

        if !status.is_success() {
            return Err(WorkerError::InputFetch(InputFetchError {
                status: Some(status.as_u16()),
                message: format!("Download failed for '{parsed}': HTTP {status}"),
            }));
        }

        if let Some(cl) = resp.content_length() {
            if cl > max_bytes as u64 {
                return Err(WorkerError::Integrity(InputIntegrityError(format!(
                    "Remote payload '{parsed}' exceeds max allowed size ({cl} > {max_bytes} bytes)"
                ))));
            }
        }

        let mut hasher = Sha256::new();
        let mut total_bytes = 0usize;
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            WorkerError::InputFetch(InputFetchError {
                status: None,
                message: format!("Failed reading body for '{parsed}': {e}"),
            })
        })? {
            total_bytes = total_bytes.checked_add(chunk.len()).ok_or_else(|| {
                WorkerError::Integrity(InputIntegrityError(format!(
                    "Remote payload '{parsed}' size overflow"
                )))
            })?;
            if total_bytes > max_bytes {
                return Err(WorkerError::Integrity(InputIntegrityError(format!(
                    "Remote payload '{parsed}' exceeded max allowed size ({max_bytes} bytes)"
                ))));
            }
            hasher.update(&chunk);
            if let Some(ref mut f) = sink {
                f.write_all(&chunk).map_err(|e| {
                    WorkerError::Other(format!("Failed writing fetched input: {e}"))
                })?;
            }
        }
        if let Some(ref mut f) = sink {
            f.sync_all()
                .map_err(|e| WorkerError::Other(format!("Failed syncing fetched input: {e}")))?;
        }
        return Ok((total_bytes, hex::encode(hasher.finalize())));
    }

    Err(WorkerError::InputFetch(InputFetchError {
        status: None,
        message: format!("Redirect limit exceeded for '{initial_url}'"),
    }))
}

pub async fn fetch_and_verify_inputs(
    inputs: &[UnitInput],
    dest_dir: &Path,
) -> Result<HashMap<String, PathBuf>, WorkerError> {
    fetch_and_verify_inputs_with_options(
        inputs,
        dest_dir,
        default_allow_loopback_fetch(),
        max_fetch_bytes_from_env(),
    )
    .await
}

pub async fn fetch_and_verify_inputs_with_options(
    inputs: &[UnitInput],
    dest_dir: &Path,
    allow_loopback: bool,
    max_fetch_bytes: usize,
) -> Result<HashMap<String, PathBuf>, WorkerError> {
    if let Ok(meta) = std::fs::symlink_metadata(dest_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(WorkerError::Other(format!(
                "Refusing unsafe inputs directory {} (symlink or non-directory)",
                dest_dir.display()
            )));
        }
    } else {
        std::fs::create_dir_all(dest_dir).map_err(|e| WorkerError::Other(e.to_string()))?;
    }

    let mut out = HashMap::new();
    let mut used_names: HashSet<String> = HashSet::new();
    for (idx, inp) in inputs.iter().enumerate() {
        let base_name = Path::new(&inp.name)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .map(String::from)
            .unwrap_or_else(|| format!("input-{idx}.bin"));
        // Deduplicate colliding basenames (e.g. `a/report.pdf` + `b/report.pdf`) so a second
        // input can never silently overwrite a previously verified file.
        let mut name = base_name.clone();
        if used_names.contains(&name) {
            let mut candidate = format!("{idx}-{base_name}");
            let mut counter = 1usize;
            while used_names.contains(&candidate) {
                candidate = format!("{idx}-{counter}-{base_name}");
                counter += 1;
            }
            name = candidate;
        }
        let target_path = dest_dir.join(&name);
        if let Ok(meta) = std::fs::symlink_metadata(&target_path) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(WorkerError::Other(format!(
                    "Refusing to overwrite symlink/directory at {}",
                    target_path.display()
                )));
            }
        }

        if let Some(ref txt) = inp.inline_text {
            let bytes = txt.as_bytes();
            if bytes.len() > max_fetch_bytes {
                return Err(WorkerError::Integrity(InputIntegrityError(format!(
                    "Inline input '{name}' exceeds max allowed size ({max_fetch_bytes} bytes)"
                ))));
            }
            if let Some(ref expected) = inp.sha256 {
                let actual = sha256_hex(bytes);
                if actual != *expected {
                    return Err(WorkerError::Integrity(InputIntegrityError(format!(
                        "Input '{name}' failed SHA-256 check: expected {expected}, got {actual}"
                    ))));
                }
            }
            write_file_no_symlink(&target_path, bytes)?;
            used_names.insert(name.clone());
            out.insert(name, target_path);
        } else if let Some(url) = inp.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            struct TempFileGuard {
                path: Option<PathBuf>,
            }
            impl TempFileGuard {
                fn disarm(&mut self) {
                    self.path = None;
                }
            }
            impl Drop for TempFileGuard {
                fn drop(&mut self) {
                    if let Some(p) = self.path.take() {
                        let _ = std::fs::remove_file(p);
                    }
                }
            }

            let tmp_path = dest_dir.join(format!(
                ".{name}.{}.{}.tmp",
                std::process::id(),
                &Uuid::new_v4().simple().to_string()[..12]
            ));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(unix_o_nofollow_flag());
            }
            // Declare the cleanup guard BEFORE `tmp_file` so on cancellation/error Rust drops
            // `tmp_file` first (closing the handle on Windows) before unlinking `tmp_path`.
            let mut tmp_guard = TempFileGuard { path: None };
            let mut tmp_file = opts.open(&tmp_path).map_err(|e| {
                WorkerError::Other(format!(
                    "Failed creating temp input {}: {e}",
                    tmp_path.display()
                ))
            })?;
            tmp_guard.path = Some(tmp_path.clone());
            let host_disp = reqwest::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "remote".into());
            eprintln!(
                "[crowdsourcecompute] fetching input '{}' from {}...",
                sanitize_terminal_text(&name, 80),
                sanitize_terminal_text(&host_disp, 80)
            );
            let fetch_res =
                safe_fetch_streaming(url, allow_loopback, max_fetch_bytes, Some(&mut tmp_file))
                    .await;
            drop(tmp_file);

            let (_nbytes, actual_sha) = fetch_res?;

            if let Some(ref expected) = inp.sha256 {
                if actual_sha != *expected {
                    return Err(WorkerError::Integrity(InputIntegrityError(format!(
                        "Input '{name}' failed SHA-256 check: expected {expected}, got {actual_sha}"
                    ))));
                }
            }
            if let Ok(meta) = std::fs::symlink_metadata(&target_path) {
                if meta.file_type().is_symlink() || meta.is_dir() {
                    return Err(WorkerError::Other(format!(
                        "Refusing to overwrite symlink/directory at {}",
                        target_path.display()
                    )));
                }
            }
            let rename_res = match std::fs::rename(&tmp_path, &target_path) {
                Ok(()) => Ok(()),
                #[cfg(windows)]
                Err(_) => {
                    let _ = std::fs::remove_file(&target_path);
                    std::fs::rename(&tmp_path, &target_path)
                }
                #[cfg(not(windows))]
                Err(err) => Err(err),
            };
            if let Err(e) = rename_res {
                return Err(WorkerError::Other(format!(
                    "Failed installing fetched input {}: {e}",
                    target_path.display()
                )));
            }
            tmp_guard.disarm();
            used_names.insert(name.clone());
            out.insert(name, target_path);
        } else {
            continue;
        }
    }
    Ok(out)
}

/// Resolve HTTP timeout (in seconds) for `/submit` requests (which may synchronously execute
/// deterministic verifiers up to `verification.timeout_s`) from `CSC_SUBMIT_TIMEOUT_S`,
/// clamped to `30..=3660` (default `330`, matching Caddy's 315s read timeout + overhead).
pub fn submit_timeout_s_from_env() -> u64 {
    std::env::var("CSC_SUBMIT_TIMEOUT_S")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|n| n.clamp(30, 3660))
        .unwrap_or(330)
}

#[derive(Clone)]
pub struct Client {
    pub hub_url: String,
    pub token: Option<String>,
    pub instance_id: Option<String>,
    http: reqwest::Client,
    pub max_rate_limit_retries: usize,
    pub submit_timeout_s: u64,
}

impl Client {
    pub fn new(hub_url: impl Into<String>, token: Option<String>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("Failed building HTTP client: {e}"))?;
        Ok(Self {
            hub_url: hub_url.into().trim_end_matches('/').to_string(),
            token,
            instance_id: None,
            http,
            max_rate_limit_retries: 3,
            submit_timeout_s: submit_timeout_s_from_env(),
        })
    }

    pub fn with_max_retries(mut self, retries: usize) -> Self {
        self.max_rate_limit_retries = retries;
        self
    }

    pub fn with_submit_timeout(mut self, timeout_s: u64) -> Self {
        self.submit_timeout_s = timeout_s.clamp(1, 3660);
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
        query: Option<&[(&str, &str)]>,
        body: Option<&Value>,
        auth_token: Option<&str>,
        idem_key: Option<&str>,
    ) -> Result<Value, WorkerError> {
        self.request_json_with_timeout(method, path, query, body, auth_token, idem_key, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn request_json_with_timeout(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        body: Option<&Value>,
        auth_token: Option<&str>,
        idem_key: Option<&str>,
        timeout_override: Option<Duration>,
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
            if let Some(t) = timeout_override {
                req = req.timeout(t);
            }
            if let Some(q) = query {
                req = req.query(q);
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            let mut resp = req
                .send()
                .await
                .map_err(|e| WorkerError::Other(format!("Request to {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            let retry_hdr = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            if let Some(cl) = resp.content_length() {
                if cl > MAX_HUB_JSON_RESPONSE_BYTES as u64 {
                    return Err(WorkerError::Other(format!(
                        "Hub response from {url} exceeds maximum allowed size ({cl} > {MAX_HUB_JSON_RESPONSE_BYTES} bytes)"
                    )));
                }
            }
            let mut body_bytes = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                WorkerError::Other(format!("Failed reading response body from {url}: {e}"))
            })? {
                if body_bytes.len().saturating_add(chunk.len()) > MAX_HUB_JSON_RESPONSE_BYTES {
                    return Err(WorkerError::Other(format!(
                        "Hub response from {url} exceeded maximum allowed size ({MAX_HUB_JSON_RESPONSE_BYTES} bytes)"
                    )));
                }
                body_bytes.extend_from_slice(&chunk);
            }
            let raw_text = String::from_utf8_lossy(&body_bytes).into_owned();
            if status == 204 {
                return Ok(json!({
                    "lease": Value::Null,
                    "unit": Value::Null,
                    "retry_after_s": retry_hdr.unwrap_or(15),
                }));
            }

            if (200..300).contains(&status) {
                return serde_json::from_str::<Value>(&raw_text).map_err(|e| {
                    let preview = sanitize_terminal_text(&raw_text, 160);
                    WorkerError::Other(format!(
                        "Hub returned HTTP {status} with non-JSON body from {url}: {e} (preview: {preview})"
                    ))
                });
            }

            let parsed: Value = serde_json::from_str(&raw_text)
                .unwrap_or_else(|_| json!({ "error": "http_error", "message": raw_text }));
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
            None,
        )
        .await
    }

    pub async fn head(&self) -> Result<Value, WorkerError> {
        self.request_json(reqwest::Method::GET, "/v1/head", None, None, None, None)
            .await
    }

    pub async fn live(&self) -> Result<Value, WorkerError> {
        self.request_json(reqwest::Method::GET, "/v1/live", None, None, None, None)
            .await
    }

    pub async fn contributor(&self, handle: &str) -> Result<Value, WorkerError> {
        let enc_handle = encode_path_segment(handle);
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/contributors/{enc_handle}"),
            None,
            None,
            None,
            None,
        )
        .await
    }

    pub async fn leaderboard(&self) -> Result<Value, WorkerError> {
        self.request_json(
            reqwest::Method::GET,
            "/v1/leaderboard",
            None,
            None,
            None,
            None,
        )
        .await
    }

    pub async fn leaderboard_windowed(
        &self,
        window: &str,
        project: Option<&str>,
    ) -> Result<Value, WorkerError> {
        let mut params: Vec<(&str, &str)> = vec![("window", window)];
        if let Some(p) = project {
            params.push(("project", p));
        }
        self.request_json(
            reqwest::Method::GET,
            "/v1/leaderboard",
            Some(&params),
            None,
            None,
            None,
        )
        .await
    }

    pub async fn graveyard(&self, project: Option<&str>) -> Result<Value, WorkerError> {
        let params: Vec<(&str, &str)> = project.into_iter().map(|p| ("project", p)).collect();
        let query = if params.is_empty() {
            None
        } else {
            Some(params.as_slice())
        };
        self.request_json(
            reqwest::Method::GET,
            "/v1/graveyard",
            query,
            None,
            None,
            None,
        )
        .await
    }

    pub async fn register(&mut self, req: &RegisterRequest) -> Result<Value, WorkerError> {
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        let existing_tok = self.token.clone();
        let res = self
            .request_json(
                reqwest::Method::POST,
                "/v1/agents/register",
                None,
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
            None,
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
            None,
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
            None,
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
            None,
            Some(&val),
            Some(tok),
            None,
        )
        .await
    }

    pub async fn inspect_lease(&self, lease_id: &str) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let enc_lid = encode_path_segment(lease_id);
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/desk/leases/{enc_lid}"),
            None,
            None,
            Some(tok),
            None,
        )
        .await
    }

    pub async fn unit_status(&self, unit_id: &str) -> Result<Value, WorkerError> {
        let enc_uid = encode_path_segment(unit_id);
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/desk/units/{enc_uid}/status"),
            None,
            None,
            None,
            None,
        )
        .await
    }

    pub async fn beat(&self, lease_id: &str, req: &BeatRequest) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let enc_lid = encode_path_segment(lease_id);
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            &format!("/v1/desk/leases/{enc_lid}/beat"),
            None,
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
        let enc_lid = encode_path_segment(lease_id);
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json_with_timeout(
            reqwest::Method::POST,
            &format!("/v1/desk/leases/{enc_lid}/submit"),
            None,
            Some(&val),
            Some(tok),
            None,
            Some(Duration::from_secs(self.submit_timeout_s.max(1))),
        )
        .await
    }

    pub async fn submit_unit(
        &self,
        unit_id: &str,
        req: &SubmitRequest,
    ) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let enc_uid = encode_path_segment(unit_id);
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json_with_timeout(
            reqwest::Method::POST,
            &format!("/v1/desk/units/{enc_uid}/submit"),
            None,
            Some(&val),
            Some(tok),
            None,
            Some(Duration::from_secs(self.submit_timeout_s.max(1))),
        )
        .await
    }

    pub async fn release(
        &self,
        lease_id: &str,
        req: &ReleaseRequest,
    ) -> Result<Value, WorkerError> {
        let tok = self.require_token()?;
        let enc_lid = encode_path_segment(lease_id);
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            &format!("/v1/desk/leases/{enc_lid}/release"),
            None,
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
            None,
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
        let enc_slug = encode_path_segment(slug);
        let val = serde_json::to_value(req).map_err(|e| WorkerError::Other(e.to_string()))?;
        self.request_json(
            reqwest::Method::POST,
            &format!("/v1/admin/projects/{enc_slug}/units"),
            None,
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
        #[cfg(unix)]
        {
            // Isolate shell wrapper + descendants in a dedicated process group so
            // withdrawal or shutdown kills every descendant cleanly without orphans.
            c.process_group(0);
        }
        c
    }
}

async fn kill_child_process_group(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        #[cfg(unix)]
        {
            let pgid_arg = format!("-{pid}");
            let _ = Command::new("kill")
                .args(["-TERM", "--", &pgid_arg])
                .kill_on_drop(true)
                .output()
                .await;
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = Command::new("kill")
                .args(["-KILL", "--", &pgid_arg])
                .kill_on_drop(true)
                .output()
                .await;
        }
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .kill_on_drop(true)
                .output()
                .await;
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Persistent single-registration `SIGINT`/`SIGTERM` watcher so signals arriving between
/// `tokio::select!` blocks (e.g. during HTTP requests or input downloads) are never lost.
struct ShutdownWatcher {
    rx: tokio::sync::watch::Receiver<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ShutdownWatcher {
    fn from_receiver(rx: tokio::sync::watch::Receiver<bool>) -> Self {
        Self { rx, task: None }
    }

    fn spawn() -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut sigint = signal(SignalKind::interrupt()).ok();
                let mut sigterm = signal(SignalKind::terminate()).ok();
                match (sigint.as_mut(), sigterm.as_mut()) {
                    (Some(si), Some(st)) => {
                        tokio::select! {
                            _ = si.recv() => {}
                            _ = st.recv() => {}
                        }
                    }
                    (Some(si), None) => {
                        let _ = si.recv().await;
                    }
                    (None, Some(st)) => {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = st.recv() => {}
                        }
                    }
                    (None, None) => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            let _ = tx.send(true);
        });
        Self {
            rx,
            task: Some(task),
        }
    }

    fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }

    async fn wait(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        let _ = self.rx.wait_for(|v| *v).await;
    }
}

impl Drop for ShutdownWatcher {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Extract project `trust_anchor` maps from a Hub discovery payload.
pub fn parse_trust_anchors_from_discovery(disc: &Value) -> HashMap<String, TrustAnchor> {
    let mut trust_anchors = HashMap::new();
    if let Some(projs) = disc.get("projects").and_then(|v| v.as_array()) {
        for p in projs {
            if let (Some(slug), Some(ta_val)) = (
                p.get("slug").and_then(|v| v.as_str()),
                p.get("trust_anchor"),
            ) {
                if let Ok(ta) = serde_json::from_value::<TrustAnchor>(ta_val.clone()) {
                    if !ta.repo_url.trim().is_empty() {
                        trust_anchors.insert(slug.to_string(), ta);
                    }
                }
            }
        }
    }
    trust_anchors
}

/// Check discovered Hub trust anchors for a specific project (or all projects when `project` is `None`).
pub async fn check_hub_trust_anchors_stop(
    client: &Client,
    project: Option<&str>,
    timeout_s: u64,
) -> Result<(), StopNoticeError> {
    let Ok(disc) = client.discover().await else {
        return Ok(());
    };
    let anchors = parse_trust_anchors_from_discovery(&disc);
    check_anchors_map_stop(&anchors, project, timeout_s).await
}

/// Deduplicate trust anchors sharing the exact same `(repo_url, branch, stop_file)` tuple
/// so multi-project hubs hosted in a single git repository do not trigger N identical
/// `git fetch` calls per worker poll cycle.
pub fn deduplicate_trust_anchors(anchors: &HashMap<String, TrustAnchor>) -> Vec<&TrustAnchor> {
    let mut seen: HashSet<(&str, &str, &str)> = HashSet::new();
    let mut slugs: Vec<&String> = anchors.keys().collect();
    slugs.sort();
    let mut unique = Vec::new();
    for slug in slugs {
        if let Some(ta) = anchors.get(slug) {
            let key = (ta.repo_url.trim(), ta.branch.trim(), ta.stop_file.trim());
            if seen.insert(key) {
                unique.push(ta);
            }
        }
    }
    unique
}

async fn check_anchors_map_stop(
    anchors: &HashMap<String, TrustAnchor>,
    project: Option<&str>,
    timeout_s: u64,
) -> Result<(), StopNoticeError> {
    if let Some(slug) = project {
        if let Some(ta) = anchors.get(slug) {
            check_remote_trust_anchor_stop(ta, timeout_s).await?;
        }
    } else {
        for ta in deduplicate_trust_anchors(anchors) {
            check_remote_trust_anchor_stop(ta, timeout_s).await?;
        }
    }
    Ok(())
}

pub async fn run_worker_loop(
    client: &Client,
    runner_cmd: &str,
    project: Option<String>,
    max_tasks: usize,
    continuous: bool,
    beat_interval_s: u64,
) -> Result<WorkerLoopStats, WorkerError> {
    // Let the Hub resolve attribution from the client's already-registered instance/account
    // rather than overriding a bound instance_id with ambient IDE shell environment variables.
    run_worker_loop_with_attribution(
        client,
        runner_cmd,
        project,
        max_tasks,
        continuous,
        beat_interval_s,
        None,
        None,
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
    const MAX_EMPTY_QUEUE_BACKOFF_S: u64 = 60;
    const ANCHOR_REFRESH_INTERVAL: Duration = Duration::from_secs(300);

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
    let allow_loopback =
        is_loopback_hub_url(&loop_client.hub_url) && default_allow_loopback_fetch();
    let max_fetch_bytes = max_fetch_bytes_from_env();

    let mut shutdown = ShutdownWatcher::spawn();
    let mut stats = WorkerLoopStats::default();
    let mut consecutive_source_failures = 0usize;
    let mut consecutive_task_errors = 0usize;
    let mut empty_polls = 0u32;
    let mut backoff_strikes = 0u32;
    let mut claim_err_strikes = 0u32;

    let disc = match loop_client.discover().await {
        Ok(d) => d,
        Err(e) => {
            loop_client.disconnect_best_effort(false).await;
            return Err(e);
        }
    };
    let mut trust_anchors = parse_trust_anchors_from_discovery(&disc);
    let mut last_anchor_refresh = Instant::now();

    let release_and_disconnect =
        |c: Client, lid: String, iid: String, reason: String, notes: String| async move {
            let _ = c
                .release(
                    &lid,
                    &ReleaseRequest {
                        reason,
                        notes,
                        program_sha256: None,
                        forecast: None,
                        instance_id: Some(iid),
                    },
                )
                .await;
            c.disconnect_best_effort(false).await;
        };

    loop {
        if shutdown.is_triggered() {
            break;
        }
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
                _ = shutdown.wait() => break,
            }
        }

        // Periodically refresh discovery trust anchors in continuous mode to catch newly added projects.
        if continuous && last_anchor_refresh.elapsed() >= ANCHOR_REFRESH_INTERVAL {
            if let Ok(fresh_disc) = loop_client.discover().await {
                trust_anchors = parse_trust_anchors_from_discovery(&fresh_disc);
            }
            last_anchor_refresh = Instant::now();
        }

        if let Err(stop_err) = check_anchors_map_stop(&trust_anchors, project.as_deref(), 10).await
        {
            loop_client.disconnect_best_effort(false).await;
            return Err(WorkerError::Stop(stop_err));
        }
        if shutdown.is_triggered() {
            break;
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
                    _ = shutdown.wait() => break,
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
                    _ = shutdown.wait() => break,
                }
            }
            Err(e) => {
                loop_client.disconnect_best_effort(false).await;
                return Err(e);
            }
        };

        let Some(lease_id) = claimed
            .pointer("/lease/lease_id")
            .and_then(|v| v.as_str())
            .map(String::from)
        else {
            if !continuous || shutdown.is_triggered() {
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
                _ = shutdown.wait() => break,
            }
        };
        empty_polls = 0;
        backoff_strikes = 0;

        if !is_safe_protocol_id(&lease_id) {
            loop_client.disconnect_best_effort(false).await;
            return Err(WorkerError::Other(format!(
                "Refusing unsafe Hub-supplied lease_id '{}'",
                sanitize_terminal_text(&lease_id, 80)
            )));
        }

        let unit = claimed.get("unit").cloned().unwrap_or(json!({}));
        let unit_id = unit
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !is_safe_protocol_id(&unit_id) {
            release_and_disconnect(
                loop_client.clone(),
                lease_id,
                loop_instance_id.clone(),
                "invalid_unit".into(),
                "Refusing unsafe Hub-supplied unit_id".into(),
            )
            .await;
            return Err(WorkerError::Other(format!(
                "Refusing unsafe Hub-supplied unit_id '{}'",
                sanitize_terminal_text(&unit_id, 80)
            )));
        }

        let unit_proj = unit
            .get("project")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        stats.claimed += 1;

        if shutdown.is_triggered() {
            let _ = loop_client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: "interrupted".into(),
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

        if !unit_proj.is_empty() && !trust_anchors.contains_key(&unit_proj) {
            if let Ok(fresh_disc) = loop_client.discover().await {
                trust_anchors = parse_trust_anchors_from_discovery(&fresh_disc);
                last_anchor_refresh = Instant::now();
            }
        }
        if let Some(ta) = trust_anchors.get(&unit_proj) {
            if let Err(stop_err) = check_remote_trust_anchor_stop(ta, 10).await {
                release_and_disconnect(
                    loop_client.clone(),
                    lease_id,
                    loop_instance_id.clone(),
                    "interrupted".into(),
                    "Trust-anchor STOP notice active".into(),
                )
                .await;
                return Err(WorkerError::Stop(stop_err));
            }
        }

        let tmp = match tempfile::Builder::new()
            .prefix(&format!("csc-{short_inst}-task-"))
            .tempdir()
        {
            Ok(t) => t,
            Err(e) => {
                release_and_disconnect(
                    loop_client.clone(),
                    lease_id,
                    loop_instance_id.clone(),
                    "other".into(),
                    format!("Failed creating task tempdir: {e}"),
                )
                .await;
                return Err(WorkerError::Other(e.to_string()));
            }
        };
        let inputs_dir = tmp.path().join("inputs");
        let unit_inputs = match parse_unit_inputs_strict(&unit) {
            Ok(v) => v,
            Err(err) => {
                let _ = loop_client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: "invalid_unit".into(),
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
        };

        match fetch_and_verify_inputs_with_options(
            &unit_inputs,
            &inputs_dir,
            allow_loopback,
            max_fetch_bytes,
        )
        .await
        {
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

        if shutdown.is_triggered() {
            let _ = loop_client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: "interrupted".into(),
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

        let unit_path = tmp.path().join("unit.json");
        let output_path = tmp.path().join("output.json");
        if let Err(e) = write_file_no_symlink(
            &unit_path,
            &serde_json::to_vec_pretty(&claimed).unwrap_or_default(),
        ) {
            release_and_disconnect(
                loop_client.clone(),
                lease_id,
                loop_instance_id.clone(),
                "other".into(),
                format!("Failed writing unit.json: {e}"),
            )
            .await;
            return Err(e);
        }

        let mut child = match build_shell_command(runner_cmd)
            .env("CSC_UNIT_PATH", &unit_path)
            .env("CSC_INPUTS_DIR", &inputs_dir)
            .env("CSC_OUTPUT_PATH", &output_path)
            .env("CSC_LEASE_ID", &lease_id)
            .env("CSC_UNIT_ID", &unit_id)
            .env("CSC_HUB_URL", &loop_client.hub_url)
            .env("CSC_INSTANCE_ID", &loop_instance_id)
            .kill_on_drop(true)
            .spawn()
        {
            Ok(ch) => ch,
            Err(e) => {
                release_and_disconnect(
                    loop_client.clone(),
                    lease_id,
                    loop_instance_id.clone(),
                    "other".into(),
                    format!("Failed spawning runner command: {e}"),
                )
                .await;
                return Err(WorkerError::Other(format!(
                    "Failed spawning runner command: {e}"
                )));
            }
        };

        let withdrawn_flag = Arc::new(AtomicBool::new(false));
        let lease_lost_status = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let (stop_beat_tx, mut stop_beat_rx) = tokio::sync::oneshot::channel::<()>();
        let (abort_runner_tx, mut abort_runner_rx) = tokio::sync::oneshot::channel::<()>();

        let beat_client = loop_client.clone();
        let beat_lease_id = lease_id.clone();
        let beat_uid = unit_id.clone();
        let beat_inst = loop_instance_id.clone();
        let wf = withdrawn_flag.clone();
        let lls = lease_lost_status.clone();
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
                                let _ = abort_runner_tx.send(());
                                break;
                            }
                            Err(WorkerError::Api(err)) if matches!(err.status, 401 | 404 | 410) => {
                                lls.store(err.status, Ordering::SeqCst);
                                let _ = abort_runner_tx.send(());
                                break;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        });

        let local_hard_deadline: Option<tokio::time::Instant> = claimed
            .get("lease")
            .and_then(|l| {
                l.get("hard_deadline_at")
                    .or_else(|| l.get("expires_at"))
                    .and_then(|v| v.as_str())
            })
            .and_then(|iso| chrono::DateTime::parse_from_rfc3339(iso).ok())
            .map(|dt| {
                let rem = (dt.with_timezone(&chrono::Utc) - chrono::Utc::now())
                    .to_std()
                    .unwrap_or(Duration::ZERO)
                    .min(Duration::from_secs(24 * 3600));
                tokio::time::Instant::now() + rem
            });

        let mut shutdown_hit = false;
        let mut deadline_hit = false;
        let deadline_sleep = async {
            match local_hard_deadline {
                Some(inst) => tokio::time::sleep_until(inst).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(deadline_sleep);
        let exit_status = tokio::select! {
            st = child.wait() => st.ok(),
            _ = &mut abort_runner_rx => {
                kill_child_process_group(&mut child).await;
                None
            }
            _ = &mut deadline_sleep => {
                deadline_hit = true;
                kill_child_process_group(&mut child).await;
                None
            }
            _ = shutdown.wait() => {
                shutdown_hit = true;
                kill_child_process_group(&mut child).await;
                None
            }
        };

        let _ = stop_beat_tx.send(());
        let _ = beat_handle.await;

        if withdrawn_flag.load(Ordering::SeqCst) {
            stats.withdrawn += 1;
            continue;
        }
        let lost_code = lease_lost_status.load(Ordering::SeqCst);
        if lost_code != 0 {
            if lost_code == 401 {
                loop_client.disconnect_best_effort(false).await;
                return Err(WorkerError::Api(ClientApiError {
                    status: 401,
                    message: "Heartbeat rejected with HTTP 401 (agent token invalid or revoked)"
                        .into(),
                    body: json!({ "error": "unauthorized" }),
                    withdrawn: false,
                    retry_after_s: None,
                }));
            }
            stats.released += 1;
            consecutive_task_errors += 1;
            continue;
        }
        if deadline_hit {
            let _ = loop_client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: "out_of_time".into(),
                        notes: "Runner exceeded lease hard_deadline_at locally and was terminated"
                            .into(),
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
        if shutdown_hit || shutdown.is_triggered() {
            let _ = loop_client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: "interrupted".into(),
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

        let out_raw = match std::fs::read_to_string(&output_path) {
            Ok(s) if !s.trim().is_empty() => s,
            _ => {
                let _ = loop_client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: "other".into(),
                            notes: "Runner wrote empty or unreadable CSC_OUTPUT_PATH".into(),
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
        };
        let out_doc: Value = match serde_json::from_str::<Value>(&out_raw) {
            Ok(v) if v.is_object() => v,
            _ => {
                let _ = loop_client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: "other".into(),
                            notes: "Runner wrote malformed non-object JSON to CSC_OUTPUT_PATH"
                                .into(),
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
        };

        // Allow pluggable executors to request a typed honest release (e.g. exhausted / ruleset_mismatch / policy_blocked)
        if let Some(rel_reason) = out_doc.get("release_reason").and_then(|v| v.as_str()) {
            let rel_notes = out_doc
                .get("notes")
                .and_then(|v| v.as_str())
                .unwrap_or("Released by executor")
                .to_string();
            let rel_program_sha256 = out_doc
                .get("program_sha256")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let rel_forecast = out_doc.get("forecast").and_then(|v| v.as_f64());
            match loop_client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: rel_reason.to_string(),
                        notes: rel_notes,
                        program_sha256: rel_program_sha256,
                        forecast: rel_forecast,
                        instance_id: Some(loop_instance_id.clone()),
                    },
                )
                .await
            {
                Ok(_) => {
                    stats.released += 1;
                    if rel_reason == "exhausted" {
                        consecutive_task_errors = 0;
                        consecutive_source_failures = 0;
                    }
                }
                Err(err) => {
                    eprintln!(
                        "[crowdsourcecompute] release ({rel_reason}) rejected for lease {lease_id}: {err}"
                    );
                    if rel_reason != "other" {
                        let _ = loop_client
                            .release(
                                &lease_id,
                                &ReleaseRequest {
                                    reason: "other".into(),
                                    notes: format!(
                                        "Executor release '{rel_reason}' rejected: {err}"
                                    ),
                                    program_sha256: None,
                                    forecast: None,
                                    instance_id: Some(loop_instance_id.clone()),
                                },
                            )
                            .await;
                    }
                    stats.released += 1;
                    consecutive_task_errors += 1;
                }
            }
            continue;
        }

        let outcome = out_doc
            .get("outcome")
            .and_then(|v| v.as_str())
            .unwrap_or("result")
            .to_string();
        let transport = out_doc
            .get("transport")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("direct")
            .to_string();
        let artifact_sha256 = out_doc
            .get("artifact_sha256")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let forecast = out_doc.get("forecast").and_then(|v| v.as_f64());
        let usage = out_doc.get("usage").cloned();
        let artifact = out_doc.get("artifact").cloned().unwrap_or(out_doc);

        match loop_client
            .submit_lease(
                &lease_id,
                &SubmitRequest {
                    outcome,
                    transport,
                    artifact,
                    artifact_sha256,
                    usage,
                    forecast,
                    instance_id: Some(loop_instance_id.clone()),
                    harness: harness.clone(),
                    model: model.clone(),
                },
            )
            .await
        {
            Ok(res) => {
                let verdict = res.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
                stats.submitted += 1;
                if verdict == "rejected" {
                    // Deterministic rejection keeps the lease active on the Hub for interactive
                    // retries; automated worker loops must explicitly release it to avoid leaking
                    // active leases up to `max_concurrent_per_agent` (`VB2-CSC-M04`).
                    let rej_notes = res
                        .get("notes")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Deterministic verifier rejected submission");
                    let _ = loop_client
                        .release(
                            &lease_id,
                            &ReleaseRequest {
                                reason: "other".into(),
                                notes: format!("Submission rejected: {rej_notes}"),
                                program_sha256: None,
                                forecast: None,
                                instance_id: Some(loop_instance_id.clone()),
                            },
                        )
                        .await;
                    stats.released += 1;
                    consecutive_task_errors += 1;
                } else if verdict == "fault" {
                    // Hub already releases the lease and immediately reopens the unit on verifier
                    // fault; count this as a task error so broken/timing-out verifiers cannot
                    // trigger an unbounded zero-delay re-claim spin loop.
                    let fault_notes = res
                        .get("notes")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Deterministic verifier faulted");
                    eprintln!(
                        "[crowdsourcecompute] verifier fault on lease {lease_id}: {fault_notes}"
                    );
                    consecutive_task_errors += 1;
                } else {
                    consecutive_task_errors = 0;
                    consecutive_source_failures = 0;
                    if matches!(verdict, "accepted" | "in_review") {
                        stats.accepted += 1;
                    }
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
/// - Checks out-of-band Git Trust Anchors for `STOP` kill switches before claiming and before returning.
/// - Automatically releases and skips units whose remote inputs fail integrity or download
///   checks (up to `max_claim_retries` in one-shot mode, or with bounded backoff under `--wait`),
///   so a single unreachable URL never kills an AI coding agent's claim loop.
/// - When `opts.wait` is `true`, polls with bounded backoff (interruptible via persistent
///   Ctrl+C / SIGTERM watcher) and strictly honors `wait_timeout_s`.
pub async fn claim_and_materialize_relentless(
    client: &Client,
    req: &ClaimRequest,
    opts: &RelentlessClaimOptions,
) -> Result<Value, WorkerError> {
    claim_and_materialize_relentless_inner(client, req, opts, ShutdownWatcher::spawn()).await
}

/// Same as [`claim_and_materialize_relentless`] with an explicit cancellation channel instead of
/// OS signal registration (useful for embedded callers and deterministic interrupt tests).
pub async fn claim_and_materialize_relentless_with_cancel(
    client: &Client,
    req: &ClaimRequest,
    opts: &RelentlessClaimOptions,
    cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<Value, WorkerError> {
    claim_and_materialize_relentless_inner(
        client,
        req,
        opts,
        ShutdownWatcher::from_receiver(cancel_rx),
    )
    .await
}

async fn claim_and_materialize_relentless_inner(
    client: &Client,
    req: &ClaimRequest,
    opts: &RelentlessClaimOptions,
    mut shutdown: ShutdownWatcher,
) -> Result<Value, WorkerError> {
    const MAX_WAIT_BACKOFF_S: u64 = 60;
    let started = Instant::now();
    let max_bad = opts.max_claim_retries.max(1);
    let mut consecutive_bad_inputs = 0usize;
    let mut empty_polls = 0u32;
    let mut err_strikes = 0u32;

    let allow_loopback = is_loopback_hub_url(&client.hub_url) && default_allow_loopback_fetch();
    let max_fetch_bytes = max_fetch_bytes_from_env();

    let mut trust_anchors = match client.discover().await {
        Ok(disc) => parse_trust_anchors_from_discovery(&disc),
        Err(_) => HashMap::new(),
    };

    let cap_sleep = |want_s: u64| -> Option<u64> {
        if opts.wait_timeout_s == 0 {
            return Some(want_s.max(1));
        }
        let rem = opts
            .wait_timeout_s
            .saturating_sub(started.elapsed().as_secs());
        if rem == 0 {
            None
        } else {
            Some(want_s.max(1).min(rem))
        }
    };

    loop {
        if shutdown.is_triggered() {
            client.disconnect_best_effort(false).await;
            return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
        }

        if let Err(stop_err) =
            check_anchors_map_stop(&trust_anchors, req.project.as_deref(), 10).await
        {
            client.disconnect_best_effort(false).await;
            return Err(WorkerError::Stop(stop_err));
        }
        if shutdown.is_triggered() {
            client.disconnect_best_effort(false).await;
            return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
        }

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
                let Some(sleep_s) = cap_sleep(wait_s) else {
                    client.disconnect_best_effort(false).await;
                    return Err(WorkerError::Api(err));
                };
                eprintln!(
                    "[crowdsourcecompute] transient claim HTTP {}: {}; retrying in {sleep_s}s",
                    err.status, err.message
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(sleep_s)) => continue,
                    _ = shutdown.wait() => {
                        client.disconnect_best_effort(false).await;
                        return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
                    }
                }
            }
            Err(WorkerError::Other(msg)) if opts.wait => {
                let wait_s = (10u64 << err_strikes.min(3)).min(MAX_WAIT_BACKOFF_S);
                err_strikes = err_strikes.saturating_add(1);
                let Some(sleep_s) = cap_sleep(wait_s) else {
                    client.disconnect_best_effort(false).await;
                    return Err(WorkerError::Other(msg));
                };
                eprintln!(
                    "[crowdsourcecompute] transient network error ({msg}); retrying in {sleep_s}s"
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(sleep_s)) => continue,
                    _ = shutdown.wait() => {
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
            let base_retry = v
                .get("retry_after_s")
                .and_then(|x| x.as_u64())
                .unwrap_or(15)
                .max(1);
            let wait_s = base_retry
                .saturating_mul(1u64 << empty_polls.min(2))
                .min(MAX_WAIT_BACKOFF_S);
            let Some(sleep_s) = cap_sleep(wait_s) else {
                // Clean `--wait-timeout` exit: do NOT call POST /v1/agents/disconnect so
                // looping coding agents remain live inside Hub's idle window across turns.
                return Ok(v);
            };
            let hint = v
                .pointer("/diagnostics/hint")
                .and_then(|x| x.as_str())
                .unwrap_or("No eligible units right now; waiting for work.");
            if empty_polls.is_multiple_of(5) {
                eprintln!("[crowdsourcecompute] waiting ({sleep_s}s): {hint}");
            }
            empty_polls = empty_polls.saturating_add(1);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(sleep_s)) => continue,
                _ = shutdown.wait() => {
                    client.disconnect_best_effort(false).await;
                    return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
                }
            }
        };

        if !is_safe_protocol_id(&lease_id) {
            client.disconnect_best_effort(false).await;
            return Err(WorkerError::Other(format!(
                "Refusing unsafe Hub-supplied lease_id '{}'",
                sanitize_terminal_text(&lease_id, 80)
            )));
        }

        let unit_id = v.pointer("/unit/id").and_then(|x| x.as_str()).unwrap_or("");
        if !is_safe_protocol_id(unit_id) {
            let _ = client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: "invalid_unit".into(),
                        notes: "Refusing unsafe Hub-supplied unit_id".into(),
                        program_sha256: None,
                        forecast: None,
                        instance_id: req.instance_id.clone(),
                    },
                )
                .await;
            client.disconnect_best_effort(false).await;
            return Err(WorkerError::Other(format!(
                "Refusing unsafe Hub-supplied unit_id '{}'",
                sanitize_terminal_text(unit_id, 80)
            )));
        }

        let unit_proj = v
            .pointer("/unit/project")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        if !unit_proj.is_empty() && !trust_anchors.contains_key(unit_proj) {
            if let Ok(fresh_disc) = client.discover().await {
                trust_anchors = parse_trust_anchors_from_discovery(&fresh_disc);
            }
        }
        if let Some(ta) = trust_anchors.get(unit_proj) {
            if let Err(stop_err) = check_remote_trust_anchor_stop(ta, 10).await {
                let _ = client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: "interrupted".into(),
                            notes: "Trust-anchor STOP notice active".into(),
                            program_sha256: None,
                            forecast: None,
                            instance_id: req.instance_id.clone(),
                        },
                    )
                    .await;
                client.disconnect_best_effort(false).await;
                return Err(WorkerError::Stop(stop_err));
            }
        }

        if shutdown.is_triggered() {
            let _ = client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason: "interrupted".into(),
                        notes: "Operator stopped claim cleanly".into(),
                        program_sha256: None,
                        forecast: None,
                        instance_id: req.instance_id.clone(),
                    },
                )
                .await;
            client.disconnect_best_effort(false).await;
            return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
        }

        empty_polls = 0;
        let (target_dir, created_bundle_dir) = match opts.bundle_dir {
            Some(ref explicit) => (explicit.clone(), false),
            None => {
                let rel = default_bundle_dir_for_claim(&v);
                let existed = std::fs::symlink_metadata(&rel).is_ok();
                if std::fs::create_dir_all(&rel).is_ok() {
                    (rel, !existed)
                } else {
                    // Use an unpredictable private 0700 tempdir fallback instead of a predictable
                    // `/tmp/csc-task-<lease_id>` path vulnerable to multi-user pre-creation.
                    let prefix = format!(
                        "{}-",
                        rel.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("csc-task")
                    );
                    match tempfile::Builder::new().prefix(&prefix).tempdir() {
                        Ok(td) => (td.keep(), true),
                        Err(e) => {
                            let _ = client
                                .release(
                                    &lease_id,
                                    &ReleaseRequest {
                                        reason: "other".into(),
                                        notes: format!("Failed creating private bundle dir: {e}"),
                                        program_sha256: None,
                                        forecast: None,
                                        instance_id: req.instance_id.clone(),
                                    },
                                )
                                .await;
                            client.disconnect_best_effort(false).await;
                            return Err(WorkerError::Other(format!(
                                "Failed creating private fallback bundle directory: {e}"
                            )));
                        }
                    }
                }
            }
        };

        let input_count = v
            .pointer("/unit/inputs")
            .and_then(|x| x.as_array())
            .map_or(0, |a| a.len());
        if input_count > 0 {
            eprintln!(
                "[crowdsourcecompute] claimed {lease_id} ({unit_id}); fetching {input_count} input(s)..."
            );
        }

        let mat_res = tokio::select! {
            _ = shutdown.wait() => {
                if created_bundle_dir {
                    let _ = std::fs::remove_dir_all(&target_dir);
                }
                let _ = client
                    .release(
                        &lease_id,
                        &ReleaseRequest {
                            reason: "interrupted".into(),
                            notes: "Operator stopped claim cleanly while fetching inputs".into(),
                            program_sha256: None,
                            forecast: None,
                            instance_id: req.instance_id.clone(),
                        },
                    )
                    .await;
                client.disconnect_best_effort(false).await;
                return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
            }
            res = materialize_claim_bundle_with_options(
                &v,
                &target_dir,
                allow_loopback,
                max_fetch_bytes,
            ) => res,
        };

        match mat_res {
            Ok(bundle_info) => {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("bundle".into(), bundle_info);
                }
                return Ok(v);
            }
            Err(err) => {
                if created_bundle_dir {
                    let _ = std::fs::remove_dir_all(&target_dir);
                }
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
                    client.disconnect_best_effort(false).await;
                    return Err(WorkerError::Other(format!(
                        "Released targeted lease {lease_id} ({reason}): {err}"
                    )));
                }
                if consecutive_bad_inputs >= max_bad {
                    if !opts.wait {
                        client.disconnect_best_effort(false).await;
                        return Err(WorkerError::Other(format!(
                            "Released {consecutive_bad_inputs} consecutive units with unreachable/corrupt inputs (latest {lease_id}: {err})"
                        )));
                    }
                    let Some(sleep_s) = cap_sleep(15) else {
                        // Clean `--wait-timeout` exit: keep looping worker live across turns.
                        return Ok(json!({
                            "lease": Value::Null,
                            "unit": Value::Null,
                            "retry_after_s": 15,
                            "diagnostics": {
                                "hint": format!("Skipped {consecutive_bad_inputs} units with failing inputs before wait timeout."),
                            },
                        }));
                    };
                    consecutive_bad_inputs = 0;
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(sleep_s)) => continue,
                        _ = shutdown.wait() => {
                            client.disconnect_best_effort(false).await;
                            return Ok(json!({ "lease": Value::Null, "unit": Value::Null, "interrupted": true }));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vb2_csc_h05_hardened_git_command_and_pinned_raw_stop_url() {
        let cmd = hardened_git_command(None);
        let std_cmd = cmd.as_std();
        let args: Vec<String> = std_cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(args.contains(&"http.followRedirects=false".to_string()));
        assert!(args.contains(&"http.proxy=".to_string()));
        assert!(args.contains(&"http.cookieFile=".to_string()));
        assert!(args.contains(&"protocol.allow=never".to_string()));
        assert!(args.contains(&"protocol.https.allow=always".to_string()));
        assert!(args.contains(&"core.hooksPath=/dev/null".to_string()));
        assert!(args.contains(&"credential.helper=".to_string()));

        let envs: Vec<(String, Option<String>)> = std_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().to_string(),
                    v.map(|val| val.to_string_lossy().to_string()),
                )
            })
            .collect();
        assert!(envs.contains(&("GIT_CONFIG_GLOBAL".into(), Some("/dev/null".into()))));
        assert!(envs.contains(&("GIT_CONFIG_NOSYSTEM".into(), Some("1".into()))));
        assert!(envs.contains(&("GIT_TERMINAL_PROMPT".into(), Some("0".into()))));
        for stripped in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            assert!(
                envs.contains(&(stripped.into(), None)),
                "hardened_git_command must strip {stripped}"
            );
        }

        // Pinned-IP raw URL derivation for GitHub / GitLab trust anchors
        assert_eq!(
            derive_pinned_raw_stop_url(
                "https://github.com/example-org/example-repo.git",
                "main",
                "STOP"
            )
            .as_deref(),
            Some("https://raw.githubusercontent.com/example-org/example-repo/main/STOP")
        );
        assert_eq!(
            derive_pinned_raw_stop_url("https://gitlab.com/org/repo.git", "release", "HALT")
                .as_deref(),
            Some("https://gitlab.com/org/repo/-/raw/release/HALT")
        );
        assert!(
            derive_pinned_raw_stop_url("https://evil.example/org/repo.git", "main", "STOP")
                .is_none()
        );
        assert!(
            derive_pinned_raw_stop_url("https://github.com/org/../secret", "main", "STOP")
                .is_none()
        );
    }
}

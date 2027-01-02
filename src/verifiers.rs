//! Pluggable Verification Engines ("The Judge Layer") for CrowdsourceCompute v1.0.

use crate::models::{
    canonical_json_bytes, is_valid_sha256, sha256_hex, Participant, ProjectManifest, SubmitRequest,
    UnitInput, DIFFICULTIES,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

pub const MAX_VERIFIER_OUTPUT_BYTES: usize = 65_536;
pub const MAX_DISCOVERY_SOURCES: usize = 64;
const ALLOWED_REDUCTION_SUB_KINDS: &[&str] = &["execute", "refute", "search", "extract"];

const SAFE_VERIFIER_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "CSC_TEST_CMD",
    "CSC_REPO_DIR",
    "CSC_SANDBOX_IMAGE",
    "CSC_ALLOW_UNSANDBOXED_TEST_CMD",
    "CSC_ALLOWED_PATHS",
];

#[cfg(windows)]
const SAFE_WINDOWS_VERIFIER_ENV_VARS: &[&str] =
    &["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE"];

fn apply_safe_verifier_env<F>(command: &mut Command, get_var: F)
where
    F: Fn(&str) -> Option<String>,
{
    // Strip Hub secrets (DATABASE_URL, CSC_ADMIN_TOKEN, CSC_TOKEN_PEPPER, CSC_IP_HASH_SECRET, etc.)
    // before executing a deterministic verifier subprocess.
    command.env_clear();
    for safe_var in SAFE_VERIFIER_ENV_VARS {
        if let Some(val) = get_var(safe_var) {
            command.env(safe_var, val);
        }
    }
    #[cfg(windows)]
    for safe_var in SAFE_WINDOWS_VERIFIER_ENV_VARS {
        if let Some(val) = get_var(safe_var) {
            command.env(safe_var, val);
        }
    }
}

struct ProcessGroupGuard {
    pgid: Option<u32>,
}

impl ProcessGroupGuard {
    fn new(pgid: Option<u32>) -> Self {
        Self { pgid }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }

    fn kill_group(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            // Send SIGKILL to the entire process group (-pgid) without using unsafe code.
            let target = format!("-{pgid}");
            let _ = std::process::Command::new("kill")
                .args(["-KILL", "--", &target])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(unix))]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_group();
    }
}

async fn read_bounded_output<R: AsyncRead + Unpin>(
    reader_opt: Option<R>,
    cap: usize,
) -> (Vec<u8>, Vec<u8>, bool) {
    let Some(mut reader) = reader_opt else {
        return (Vec::new(), Vec::new(), false);
    };
    let mut head = Vec::new();
    let mut tail = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 4096];
    const TAIL_CAP: usize = 4096;

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let slice = &chunk[..n];
                if head.len() < cap {
                    let take = (cap - head.len()).min(n);
                    head.extend_from_slice(&slice[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
                // Always maintain the rolling tail so a verdict line straddling `cap`
                // is never split across `head` and `tail`.
                if slice.len() >= TAIL_CAP {
                    tail.clear();
                    tail.extend_from_slice(&slice[slice.len() - TAIL_CAP..]);
                } else {
                    let excess = (tail.len() + slice.len()).saturating_sub(TAIL_CAP);
                    if excess > 0 {
                        tail.drain(0..excess);
                    }
                    tail.extend_from_slice(slice);
                }
            }
            Err(_) => break,
        }
    }
    (head, tail, truncated)
}

#[derive(Debug, Clone)]
pub struct VerificationResult {
    pub verdict: String, // "accepted" | "rejected" | "fault"
    pub notes: String,
}

pub async fn run_deterministic_verifier(
    project: &ProjectManifest,
    unit_json: &Value,
    submission: &SubmitRequest,
) -> VerificationResult {
    let Some(cmd) = project
        .verification
        .command
        .as_ref()
        .filter(|c| !c.is_empty())
    else {
        return VerificationResult {
            verdict: "fault".to_string(),
            notes: "deterministic verifier command not configured".to_string(),
        };
    };

    let Ok(tmp) = tempfile::Builder::new().prefix("csc-verify-").tempdir() else {
        return VerificationResult {
            verdict: "fault".to_string(),
            notes: "failed to create isolated temp directory".to_string(),
        };
    };

    let artifact_path = tmp.path().join("artifact.json");
    let unit_path = tmp.path().join("unit.json");
    let sub_path = tmp.path().join("submission.json");

    if tokio::fs::write(&artifact_path, canonical_json_bytes(&submission.artifact))
        .await
        .is_err()
        || tokio::fs::write(&unit_path, canonical_json_bytes(unit_json))
            .await
            .is_err()
        || tokio::fs::write(
            &sub_path,
            serde_json::to_vec(submission).unwrap_or_default(),
        )
        .await
        .is_err()
    {
        return VerificationResult {
            verdict: "fault".to_string(),
            notes: "failed writing verifier input files".to_string(),
        };
    }

    let cwd = if !project.base_dir.is_empty() && Path::new(&project.base_dir).is_dir() {
        Path::new(&project.base_dir).to_path_buf()
    } else {
        tmp.path().to_path_buf()
    };

    let mut command = Command::new(&cmd[0]);
    if cmd.len() > 1 {
        command.args(&cmd[1..]);
    }
    apply_safe_verifier_env(&mut command, |name| std::env::var(name).ok());
    command
        .current_dir(&cwd)
        .env("CSC_ARTIFACT_PATH", &artifact_path)
        .env("CSC_UNIT_PATH", &unit_path)
        .env("CSC_SUBMISSION_PATH", &sub_path)
        .env("CSC_OUTCOME", &submission.outcome)
        .env("CSC_PROJECT_SLUG", &project.slug)
        .env("CSC_BASE_DIR", &cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(err) => {
            return VerificationResult {
                verdict: "fault".to_string(),
                notes: format!("verifier execution error: {err}"),
            };
        }
    };
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let timeout_s = project.verification.timeout_s.max(1);
    let wait_and_read = async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_bounded_output(stdout_pipe, MAX_VERIFIER_OUTPUT_BYTES),
            read_bounded_output(stderr_pipe, MAX_VERIFIER_OUTPUT_BYTES),
            child.wait(),
        );
        (out_res, err_res, status_res)
    };

    let ((stdout_bytes, stdout_tail, stdout_trunc), (stderr_bytes, _, _), status) =
        match tokio::time::timeout(Duration::from_secs(timeout_s), wait_and_read).await {
            Ok((out_res, err_res, Ok(status))) => {
                pg_guard.disarm();
                (out_res, err_res, status)
            }
            Ok((_, _, Err(err))) => {
                pg_guard.kill_group();
                let _ = child.start_kill();
                let _ = child.wait().await;
                return VerificationResult {
                    verdict: "fault".to_string(),
                    notes: format!("verifier execution error: {err}"),
                };
            }
            Err(_) => {
                pg_guard.kill_group();
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                return VerificationResult {
                    verdict: "fault".to_string(),
                    notes: format!(
                        "verifier exceeded timeout_s ({timeout_s}s); classified as FAULT"
                    ),
                };
            }
        };

    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    let stdout_tail_str = String::from_utf8_lossy(&stdout_tail).trim().to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();

    // Parse full stdout or last line as JSON verdict if present (never accepting on non-zero exit!)
    let last_line = if stdout_trunc && !stdout_tail_str.is_empty() {
        stdout_tail_str.lines().last().unwrap_or("")
    } else {
        stdout.lines().last().unwrap_or("")
    };
    let candidates = [stdout.as_str(), last_line];
    for cand in candidates {
        if cand.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(cand) {
            if let Some(raw_v) = parsed.get("verdict").and_then(|v| v.as_str()) {
                let lower = raw_v.to_lowercase();
                let mut contradiction_note: Option<String> = None;
                let verdict = match lower.as_str() {
                    "accepted" => {
                        if status.success() {
                            "accepted".to_string()
                        } else {
                            contradiction_note = Some(format!(
                                "verifier exited {status} despite accepted JSON verdict"
                            ));
                            "rejected".to_string()
                        }
                    }
                    "rejected" | "fault" => lower,
                    _ => {
                        if status.success() {
                            "accepted".to_string()
                        } else {
                            "rejected".to_string()
                        }
                    }
                };
                let base_notes = parsed
                    .get("notes")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| {
                        if !stderr.is_empty() {
                            stderr.clone()
                        } else {
                            stdout.clone()
                        }
                    });
                let notes = match contradiction_note {
                    Some(prefix) if !base_notes.is_empty() => format!("{prefix}: {base_notes}"),
                    Some(prefix) => prefix,
                    None => base_notes,
                };
                return VerificationResult {
                    verdict,
                    notes: notes.chars().take(1000).collect(),
                };
            }
        }
    }

    if status.success() {
        VerificationResult {
            verdict: "accepted".to_string(),
            notes: if stdout.is_empty() {
                "deterministic verifier exited 0".to_string()
            } else {
                stdout.chars().take(1000).collect()
            },
        }
    } else {
        let msg = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("deterministic verifier exited {status}")
        };
        VerificationResult {
            verdict: "rejected".to_string(),
            notes: msg.chars().take(1000).collect(),
        }
    }
}

pub fn verify_grounded_extraction(
    project: &ProjectManifest,
    inputs: &[UnitInput],
    submission: &SubmitRequest,
) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(claims) = submission.artifact.get("claims").and_then(|v| v.as_array()) else {
        return vec!["grounded_extraction requires artifact.claims to be an array".to_string()];
    };

    let mut sources: HashMap<String, Vec<u8>> = HashMap::new();
    let mut default_source: Option<String> = None;
    for inp in inputs {
        if let Some(ref txt) = inp.inline_text {
            let bytes = txt.as_bytes().to_vec();
            if let Some(ref expected) = inp.sha256 {
                if sha256_hex(&bytes) != *expected {
                    violations.push(format!(
                        "pinned input '{}' failed internal sha256 check",
                        inp.name
                    ));
                }
            }
            if default_source.is_none() {
                default_source = Some(inp.name.clone());
            }
            sources.insert(inp.name.clone(), bytes);
        }
    }

    let require_spans = project.verification.require_exact_spans;
    let required_fields = &project.verification.required_extraction_fields;

    for (idx, claim) in claims.iter().enumerate() {
        if !claim.is_object() {
            violations.push(format!("claims[{idx}] must be a JSON object"));
            continue;
        }

        if !required_fields.is_empty() {
            let fields = claim.get("fields").and_then(|v| v.as_object());
            match fields {
                None => violations.push(format!(
                    "claims[{idx}].fields must be an object containing {:?}",
                    required_fields
                )),
                Some(fmap) => {
                    for rf in required_fields {
                        let ok = fmap
                            .get(rf)
                            .map(|v| match v {
                                Value::Null => false,
                                Value::String(s) => !s.trim().is_empty(),
                                _ => true,
                            })
                            .unwrap_or(false);
                        if !ok {
                            violations.push(format!(
                                "claims[{idx}].fields missing required field '{rf}'"
                            ));
                        }
                    }
                }
            }
        }

        if require_spans {
            let quote = claim.get("quote").and_then(|v| v.as_str()).unwrap_or("");
            let start = claim.get("start_byte").and_then(|v| v.as_u64());
            let end = claim.get("end_byte").and_then(|v| v.as_u64());
            let src_name = claim
                .get("source")
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| default_source.clone());

            if quote.is_empty() {
                violations.push(format!(
                    "claims[{idx}].quote must be a non-empty verbatim string"
                ));
                continue;
            }
            let (Some(start_u), Some(end_u)) = (start, end) else {
                violations.push(format!(
                    "claims[{idx}] requires non-negative integer start_byte and end_byte"
                ));
                continue;
            };
            let (Ok(start_i), Ok(end_i)) = (usize::try_from(start_u), usize::try_from(end_u))
            else {
                violations.push(format!(
                    "claims[{idx}] span [{start_u}:{end_u}] exceeds addressable byte range"
                ));
                continue;
            };
            if end_i <= start_i {
                violations.push(format!("claims[{idx}] requires start_byte < end_byte"));
                continue;
            }
            let Some(ref sname) = src_name else {
                violations.push(format!("claims[{idx}] has no inline source available"));
                continue;
            };
            let Some(raw) = sources.get(sname) else {
                violations.push(format!(
                    "claims[{idx}] references unknown inline source '{sname}'"
                ));
                continue;
            };
            if end_i > raw.len() {
                violations.push(format!(
                    "claims[{idx}] span [{start_i}:{end_i}] exceeds source '{sname}' length ({} bytes)",
                    raw.len()
                ));
                continue;
            }
            match std::str::from_utf8(&raw[start_i..end_i]) {
                Err(_) => violations.push(format!(
                    "claims[{idx}] span [{start_i}:{end_i}] does not align to UTF-8 codepoint boundaries"
                )),
                Ok(actual) if actual != quote => violations.push(format!(
                    "claims[{idx}] quote mismatch at [{start_i}:{end_i}]: expected {actual:?}, got {quote:?}"
                )),
                Ok(_) => {}
            }
        }
    }

    violations
}

pub fn check_pairwise_diversity(
    existing: &[Participant],
    candidate: &Participant,
    distinct_fields: &[String],
) -> Result<(), String> {
    crate::quorum::check_pairwise_independence(existing, candidate, distinct_fields)
}

pub fn validate_reduction_artifact(
    unit_id: &str,
    unit_title: &str,
    constraints: &Value,
    submission: &SubmitRequest,
) -> Vec<String> {
    let mut violations = Vec::new();
    let open = constraints
        .get("reductions_open")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !open {
        violations.push(format!(
            "unit '{unit_id}' is not open for reductions (constraints.reductions_open is false)"
        ));
        return violations;
    }

    let Some(subs) = submission
        .artifact
        .get("sub_units")
        .and_then(|v| v.as_array())
    else {
        violations
            .push("reduction artifact.sub_units must be an array of 2-4 sub-units".to_string());
        return violations;
    };
    if !(2..=4).contains(&subs.len()) {
        violations.push(
            "reduction artifact.sub_units must contain between 2 and 4 sub-units".to_string(),
        );
        return violations;
    }

    let comp = submission
        .artifact
        .get("composition_rule")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if comp.len() < 5 {
        violations.push(
            "reduction artifact.composition_rule must describe how sub-units compose into the parent"
                .to_string(),
        );
    }

    let parent_low = unit_title.trim().to_lowercase();
    let mut seen_titles = HashSet::new();
    for (idx, su) in subs.iter().enumerate() {
        if !su.is_object() {
            violations.push(format!("sub_units[{idx}] must be a JSON object"));
            continue;
        }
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
        if !(5..=200).contains(&title.len()) {
            violations.push(format!("sub_units[{idx}].title must be 5-200 chars"));
        }
        let t_low = title.to_lowercase();
        if t_low == parent_low {
            violations.push(format!(
                "sub_units[{idx}] must be strictly smaller than parent unit, not identical"
            ));
        }
        if !seen_titles.insert(t_low) {
            violations.push(format!(
                "sub_units[{idx}] duplicates another sub-unit title"
            ));
        }
        if instr.len() < 5 {
            violations.push(format!(
                "sub_units[{idx}].instructions must be at least 5 chars"
            ));
        }
        if let Some(kind_val) = su.get("kind") {
            let valid = kind_val
                .as_str()
                .is_some_and(|k| ALLOWED_REDUCTION_SUB_KINDS.contains(&k));
            if !valid {
                violations.push(format!(
                    "sub_units[{idx}].kind must be one of {:?}",
                    ALLOWED_REDUCTION_SUB_KINDS
                ));
            }
        }
        if let Some(diff_val) = su.get("difficulty") {
            let valid = diff_val.as_str().is_some_and(|d| DIFFICULTIES.contains(&d));
            if !valid {
                violations.push(format!(
                    "sub_units[{idx}].difficulty must be one of {:?}",
                    DIFFICULTIES
                ));
            }
        }
        if let Some(tok_val) = su.get("estimated_tokens") {
            let valid = tok_val
                .as_i64()
                .is_some_and(|t| (1..=5_000_000).contains(&t));
            if !valid {
                violations.push(format!(
                    "sub_units[{idx}].estimated_tokens must be an integer between 1 and 5000000"
                ));
            }
        }
        if let Some(c_val) = su.get("constraints") {
            match c_val.as_object() {
                None => violations.push(format!("sub_units[{idx}].constraints must be an object")),
                Some(cmap) => {
                    if cmap
                        .get("reductions_open")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        violations.push(format!(
                            "sub_units[{idx}].constraints may not enable reductions_open"
                        ));
                    }
                    if cmap.contains_key("allowed_paths") {
                        violations.push(format!(
                            "sub_units[{idx}].constraints may not override allowed_paths"
                        ));
                    }
                }
            }
        }
        if let Some(inp_val) = su.get("inputs") {
            let empty_arr = inp_val.as_array().is_some_and(|a| a.is_empty());
            if !empty_arr {
                violations.push(format!(
                    "sub_units[{idx}].inputs cannot inject new external inputs; reduction sub-units inherit parent inputs"
                ));
            }
        }
    }

    violations
}

pub fn is_safe_input_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return false;
    }
    if trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains(':')
        || trimmed.chars().any(|c| c.is_control())
    {
        return false;
    }
    !trimmed
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

pub fn validate_discovery_artifact(submission: &SubmitRequest) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(sources) = submission
        .artifact
        .get("sources")
        .and_then(|v| v.as_array())
    else {
        return vec!["discovery outcome requires artifact.sources array".to_string()];
    };
    if sources.is_empty() {
        let Some(seed_outcomes) = submission
            .artifact
            .get("seed_outcomes")
            .and_then(|v| v.as_array())
            .filter(|arr| !arr.is_empty())
        else {
            return vec![
                "discovery outcome requires non-empty artifact.sources array (or non-empty artifact.seed_outcomes with status='checked_no_qualifying_report')"
                    .to_string(),
            ];
        };
        if seed_outcomes.len() > MAX_DISCOVERY_SOURCES {
            return vec![format!(
                "discovery artifact.seed_outcomes exceeds maximum allowed length of {MAX_DISCOVERY_SOURCES} (got {})",
                seed_outcomes.len()
            )];
        }
        for (idx, item) in seed_outcomes.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                violations.push(format!("seed_outcomes[{idx}] must be a JSON object"));
                continue;
            };
            let status = obj
                .get("status")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if status != "checked_no_qualifying_report" {
                violations.push(format!(
                    "seed_outcomes[{idx}].status must be 'checked_no_qualifying_report' when artifact.sources is empty"
                ));
            }
            let seed_url = obj
                .get("seed_url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if seed_url.is_empty()
                || seed_url.len() > 2048
                || seed_url.chars().any(|c| c.is_control())
            {
                violations.push(format!(
                    "seed_outcomes[{idx}].seed_url must be a non-empty URL string"
                ));
            }
            let notes = obj
                .get("notes")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if notes.chars().count() < 20 {
                violations.push(format!(
                    "seed_outcomes[{idx}].notes must be at least 20 characters"
                ));
            }
        }
        return violations;
    }
    if sources.len() > MAX_DISCOVERY_SOURCES {
        return vec![format!(
            "discovery artifact.sources exceeds maximum allowed length of {MAX_DISCOVERY_SOURCES} (got {})",
            sources.len()
        )];
    }

    for (idx, src) in sources.iter().enumerate() {
        if !src.is_object() {
            violations.push(format!("sources[{idx}] must be a JSON object"));
            continue;
        }
        let name = src
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if !is_safe_input_name(name) {
            violations.push(format!(
                "sources[{idx}].name must be a safe relative filename without path traversal"
            ));
        }
        let url = src.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if !crate::models::is_safe_fetch_url(url) {
            violations.push(format!(
                "sources[{idx}].url must be a safe public https:// URL"
            ));
        }
        let sha = src.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
        if !is_valid_sha256(sha) {
            violations.push(format!(
                "sources[{idx}].sha256 must be a 64-char lowercase hex SHA-256 digest"
            ));
        }
    }

    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::scaffold_manifest;
    use crate::models::UnitInput;
    use serde_json::json;
    use std::ffi::OsStr;

    fn sample_submission(artifact: Value) -> SubmitRequest {
        SubmitRequest {
            outcome: "result".to_string(),
            transport: "direct".to_string(),
            artifact,
            artifact_sha256: None,
            usage: None,
            forecast: None,
            instance_id: None,
            harness: None,
            model: None,
        }
    }

    #[test]
    fn deterministic_verifier_safe_env_forwards_sandbox_and_strips_secrets() {
        let mut cmd = Command::new("true");
        let mock_env: HashMap<&str, &str> = HashMap::from([
            ("PATH", "/usr/bin:/bin"),
            ("CSC_TEST_CMD", "cargo test"),
            ("CSC_REPO_DIR", "/tmp/repo"),
            ("CSC_SANDBOX_IMAGE", "alpine:3.20"),
            ("CSC_ALLOW_UNSANDBOXED_TEST_CMD", "1"),
            ("CSC_ALLOWED_PATHS", "src/,tests/,Cargo.toml"),
            ("DATABASE_URL", "postgres://secret"),
            ("CSC_ADMIN_TOKEN", "super-secret-admin"),
            ("CSC_TOKEN_PEPPER", "pepper"),
            ("CSC_IP_HASH_SECRET", "ip-secret"),
        ]);

        apply_safe_verifier_env(&mut cmd, |k| mock_env.get(k).map(|v| (*v).to_string()));

        let envs: HashMap<String, Option<String>> = cmd
            .as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();

        assert_eq!(
            envs.get("CSC_SANDBOX_IMAGE"),
            Some(&Some("alpine:3.20".to_string()))
        );
        assert_eq!(
            envs.get("CSC_ALLOW_UNSANDBOXED_TEST_CMD"),
            Some(&Some("1".to_string()))
        );
        assert_eq!(
            envs.get("CSC_ALLOWED_PATHS"),
            Some(&Some("src/,tests/,Cargo.toml".to_string()))
        );
        assert_eq!(
            envs.get("CSC_TEST_CMD"),
            Some(&Some("cargo test".to_string()))
        );
        assert_eq!(
            envs.get("CSC_REPO_DIR"),
            Some(&Some("/tmp/repo".to_string()))
        );
        assert!(!envs.contains_key("DATABASE_URL"));
        assert!(!envs.contains_key("CSC_ADMIN_TOKEN"));
        assert!(!envs.contains_key("CSC_TOKEN_PEPPER"));
        assert!(!envs.contains_key("CSC_IP_HASH_SECRET"));
        assert!(cmd
            .as_std()
            .get_envs()
            .all(|(k, _)| k != OsStr::new("DATABASE_URL")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deterministic_verifier_writes_temp_inputs_async() {
        let mut proj = scaffold_manifest(
            "oss-code",
            "verifiers-async-io",
            "Verifier Async IO",
            "Tests async temp input file creation.",
            "",
        )
        .unwrap();
        proj.verification.command = Some(vec![
            "sh".into(),
            "-c".into(),
            "test -s \"$CSC_ARTIFACT_PATH\" && test -s \"$CSC_UNIT_PATH\" && test -s \"$CSC_SUBMISSION_PATH\" && printf '{\"verdict\":\"accepted\",\"notes\":\"inputs present\"}\\n'".into(),
        ]);

        let res = run_deterministic_verifier(
            &proj,
            &json!({ "unit_id": "u-1" }),
            &sample_submission(json!({ "patch": "diff", "tests_passed": true })),
        )
        .await;

        assert_eq!(res.verdict, "accepted");
        assert_eq!(res.notes, "inputs present");
    }

    #[test]
    fn grounded_extraction_handles_valid_and_overflow_spans() {
        let mut proj = scaffold_manifest(
            "lit-extract",
            "extract-bounds",
            "Extract Bounds",
            "Tests span boundary checks.",
            "",
        )
        .unwrap();
        proj.verification.require_exact_spans = true;
        proj.verification.required_extraction_fields = vec![];

        let doc = "alpha beta gamma";
        let inputs = vec![UnitInput {
            name: "doc.txt".to_string(),
            url: None,
            sha256: Some(sha256_hex(doc.as_bytes())),
            inline_text: Some(doc.to_string()),
        }];

        let valid = sample_submission(json!({
            "claims": [{
                "source": "doc.txt",
                "quote": "beta",
                "start_byte": 6,
                "end_byte": 10
            }]
        }));
        assert!(verify_grounded_extraction(&proj, &inputs, &valid).is_empty());

        let huge_span = sample_submission(json!({
            "claims": [{
                "source": "doc.txt",
                "quote": "beta",
                "start_byte": 0,
                "end_byte": u64::MAX
            }]
        }));
        let violations = verify_grounded_extraction(&proj, &inputs, &huge_span);
        assert_eq!(violations.len(), 1);
    }
}

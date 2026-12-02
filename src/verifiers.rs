//! Pluggable Verification Engines ("The Judge Layer") for CrowdsourceCompute v1.0.

use crate::models::{
    canonical_json_bytes, is_valid_sha256, sha256_hex, Participant, ProjectManifest, SubmitRequest,
    UnitInput,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;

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

    if std::fs::write(&artifact_path, canonical_json_bytes(&submission.artifact)).is_err()
        || std::fs::write(&unit_path, canonical_json_bytes(unit_json)).is_err()
        || std::fs::write(
            &sub_path,
            serde_json::to_vec(submission).unwrap_or_default(),
        )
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
    command
        .current_dir(&cwd)
        .env("CSC_ARTIFACT_PATH", &artifact_path)
        .env("CSC_UNIT_PATH", &unit_path)
        .env("CSC_SUBMISSION_PATH", &sub_path)
        .env("CSC_OUTCOME", &submission.outcome)
        .env("CSC_PROJECT_SLUG", &project.slug)
        .env("CSC_BASE_DIR", &cwd)
        .kill_on_drop(true);

    let timeout_s = project.verification.timeout_s.max(1);
    let output = match tokio::time::timeout(Duration::from_secs(timeout_s), command.output()).await
    {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            return VerificationResult {
                verdict: "fault".to_string(),
                notes: format!("verifier execution error: {err}"),
            };
        }
        Err(_) => {
            return VerificationResult {
                verdict: "fault".to_string(),
                notes: format!("verifier exceeded timeout_s ({timeout_s}s); classified as FAULT"),
            };
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    // Parse full stdout or last line as JSON verdict if present
    let candidates = [stdout.as_str(), stdout.lines().last().unwrap_or("")];
    for cand in candidates {
        if let Ok(parsed) = serde_json::from_str::<Value>(cand) {
            if let Some(raw_v) = parsed.get("verdict").and_then(|v| v.as_str()) {
                let lower = raw_v.to_lowercase();
                let verdict = match lower.as_str() {
                    "accepted" | "rejected" | "fault" => lower,
                    _ => {
                        if output.status.success() {
                            "accepted".to_string()
                        } else {
                            "rejected".to_string()
                        }
                    }
                };
                let notes = parsed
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
                return VerificationResult {
                    verdict,
                    notes: notes.chars().take(1000).collect(),
                };
            }
        }
    }

    if output.status.success() {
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
            format!("deterministic verifier exited {}", output.status)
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
            let (start_i, end_i) = (start_u as usize, end_u as usize);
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
    for prior in existing {
        if !candidate.agent_id.is_empty() && prior.agent_id == candidate.agent_id {
            return Err("agent cannot verify or re-verify the same submission".to_string());
        }
        // Same-network Sybil guard: two unverified agents sharing a salted registration IP hash
        // cannot peer-verify each other; two distinct verified contributors behind a shared NAT can.
        if !candidate.ip_hash.is_empty()
            && !prior.ip_hash.is_empty()
            && candidate.ip_hash == prior.ip_hash
            && !(candidate.verified && prior.verified)
        {
            return Err(
                "sybil guard: unverified agents sharing a network address cannot peer-verify the same submission; verify handle ownership first"
                    .to_string(),
            );
        }
        for field in distinct_fields {
            let (p_val, c_val) = match field.as_str() {
                "handle" => (
                    prior.handle.trim().to_lowercase(),
                    candidate.handle.trim().to_lowercase(),
                ),
                "harness" => (
                    prior.harness.trim().to_lowercase(),
                    candidate.harness.trim().to_lowercase(),
                ),
                "model" => (
                    prior.model.trim().to_lowercase(),
                    candidate.model.trim().to_lowercase(),
                ),
                _ => continue,
            };
            if !p_val.is_empty() && !c_val.is_empty() && p_val == c_val {
                return Err(format!(
                    "pairwise diversity violation on '{field}': '{c_val}' already participated in this submission"
                ));
            }
        }
    }
    Ok(())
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
    }

    violations
}

pub fn validate_discovery_artifact(submission: &SubmitRequest) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(sources) = submission
        .artifact
        .get("sources")
        .and_then(|v| v.as_array())
    else {
        return vec!["discovery outcome requires non-empty artifact.sources array".to_string()];
    };
    if sources.is_empty() {
        return vec!["discovery outcome requires non-empty artifact.sources array".to_string()];
    }

    for (idx, src) in sources.iter().enumerate() {
        let name = src
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if name.is_empty() {
            violations.push(format!("sources[{idx}].name is required"));
        }
        let url = src.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if !(url.starts_with("https://") || url.starts_with("http://127.0.0.1")) {
            violations.push(format!("sources[{idx}].url must be an https:// URL"));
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

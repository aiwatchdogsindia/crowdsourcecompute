//! Project manifest (`crowdsourcecompute.json`) loading, validation, DAG cycle checks & scaffolding.

use crate::models::{
    is_safe_fetch_url, is_valid_sha256, is_valid_slug, is_valid_unit_id, LeaseDefaults, Policies,
    ProjectManifest, ScoringConfig, SeedUnit, TrustAnchor, UnitInput, VerificationConfig,
    DIFFICULTIES, TRANSPORTS, UNIT_KINDS, VERIFICATION_PROFILES,
};
use crate::PROTOCOL_ID;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
#[error("Invalid crowdsourcecompute.json manifest: {}", .violations.join("; "))]
pub struct ManifestError {
    pub violations: Vec<String>,
}

fn check_dag_cycles(units: &[SeedUnit]) -> Vec<String> {
    let by_id: HashMap<&str, &SeedUnit> = units.iter().map(|u| (u.id.as_str(), u)).collect();
    let mut violations = Vec::new();

    for u in units {
        for dep in &u.depends_on {
            if !by_id.contains_key(dep.as_str()) {
                violations.push(format!("unit '{}' depends_on unknown unit '{}'", u.id, dep));
            }
        }
    }
    if !violations.is_empty() {
        return violations;
    }

    let mut state: HashMap<&str, u8> = HashMap::new(); // 0=unvisited, 1=visiting, 2=done

    fn dfs<'a>(
        uid: &'a str,
        by_id: &HashMap<&'a str, &'a SeedUnit>,
        state: &mut HashMap<&'a str, u8>,
    ) -> bool {
        state.insert(uid, 1);
        if let Some(u) = by_id.get(uid) {
            for dep in &u.depends_on {
                let st = *state.get(dep.as_str()).unwrap_or(&0);
                if st == 1 || (st == 0 && dfs(dep.as_str(), by_id, state)) {
                    return true;
                }
            }
        }
        state.insert(uid, 2);
        false
    }

    for uid in by_id.keys() {
        if *state.get(*uid).unwrap_or(&0) == 0 && dfs(uid, &by_id, &mut state) {
            violations.push(format!("dependency cycle detected involving unit '{uid}'"));
            break;
        }
    }
    violations
}

pub fn validate_manifest(
    mut manifest: ProjectManifest,
    base_dir: Option<&Path>,
) -> Result<ProjectManifest, ManifestError> {
    let mut violations = Vec::new();

    if manifest.protocol != PROTOCOL_ID {
        violations.push(format!("protocol must be '{PROTOCOL_ID}'"));
    }
    if !is_valid_slug(&manifest.slug) {
        violations.push("slug must match ^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$".to_string());
    }
    let title_len = manifest.title.trim().len();
    if !(5..=140).contains(&title_len) {
        violations.push("title must be 5-140 chars".to_string());
    }
    let sum_len = manifest.summary.trim().len();
    if !(10..=800).contains(&sum_len) {
        violations.push("summary must be 10-800 chars".to_string());
    }
    if manifest.tags.len() > 12 {
        violations.push("tags must contain at most 12 items".to_string());
    }
    for (idx, tag) in manifest.tags.iter().enumerate() {
        if tag.trim().len() > 40 {
            violations.push(format!("tags[{idx}] must be at most 40 chars"));
        }
    }

    // Verification config
    if !(1..=3600).contains(&manifest.verification.timeout_s) {
        violations.push("verification.timeout_s must be between 1 and 3600".to_string());
    }
    let prof = manifest.verification.profile.as_str();
    if !VERIFICATION_PROFILES.contains(&prof) {
        violations.push(format!(
            "verification.profile must be one of {:?}",
            VERIFICATION_PROFILES
        ));
    }
    if prof == "deterministic" {
        let valid_cmd = manifest
            .verification
            .command
            .as_ref()
            .map(|c| !c.is_empty() && c.iter().all(|s| !s.is_empty()))
            .unwrap_or(false);
        if !valid_cmd {
            violations.push(
                "deterministic profile requires non-empty string array verification.command"
                    .to_string(),
            );
        }
    }
    if matches!(prof, "peer_quorum" | "grounded_extraction") {
        if !(1..=9).contains(&manifest.verification.quorum_size) {
            violations.push("verification.quorum_size must be between 1 and 9".to_string());
        }
        for f in &manifest.verification.distinct_fields {
            if !matches!(f.as_str(), "handle" | "harness" | "model") {
                violations.push(format!(
                    "invalid verification.distinct_fields item '{f}' (allowed: handle, harness, model)"
                ));
            }
        }
    }
    let mut defined_stages: HashSet<String> = HashSet::new();
    if prof == "staged_pipeline" {
        if manifest.verification.stages.is_empty() {
            violations
                .push("staged_pipeline profile requires non-empty verification.stages".to_string());
        } else {
            let mut stage_names: HashSet<&str> = HashSet::new();
            let mut next_map: HashMap<&str, &str> = HashMap::new();
            let mut needs_quorum = false;
            let mut needs_deterministic = false;

            for (idx, st) in manifest.verification.stages.iter().enumerate() {
                let sname = st.stage.trim();
                if sname.is_empty() || sname.len() > 64 {
                    violations.push(format!(
                        "verification.stages[{idx}].stage must be 1-64 chars"
                    ));
                } else if !stage_names.insert(sname) {
                    violations.push(format!(
                        "duplicate verification.stages stage name '{sname}'"
                    ));
                } else {
                    defined_stages.insert(sname.to_string());
                }
                if !UNIT_KINDS.contains(&st.kind.as_str())
                    || matches!(st.kind.as_str(), "verify" | "adjudicate")
                {
                    violations.push(format!(
                        "verification.stages[{idx}] ('{sname}') has invalid primary kind '{}'",
                        st.kind
                    ));
                }
                let mode = st.verification.as_deref().unwrap_or("auto_accept");
                match mode {
                    "auto_accept" => {}
                    "deterministic" => needs_deterministic = true,
                    "peer_quorum" | "grounded_extraction" => needs_quorum = true,
                    other => violations.push(format!(
                        "verification.stages[{idx}] ('{sname}') has invalid verification mode '{other}' (allowed: auto_accept, deterministic, peer_quorum, grounded_extraction)"
                    )),
                }
            }

            for (idx, st) in manifest.verification.stages.iter().enumerate() {
                let sname = st.stage.trim();
                if let Some(ref nxt_raw) = st.next_stage {
                    let nxt = nxt_raw.trim();
                    if nxt.is_empty() || !stage_names.contains(nxt) {
                        violations.push(format!(
                            "verification.stages[{idx}] ('{sname}') next_stage '{nxt}' does not reference a defined stage"
                        ));
                    } else if !sname.is_empty() {
                        next_map.insert(sname, nxt);
                    }
                }
            }

            // Detect cycles in the staged_pipeline `next_stage` graph (e.g. A -> A or A -> B -> A)
            let mut visit_state: HashMap<&str, u8> = HashMap::new();
            for &start in &stage_names {
                if visit_state.get(start).copied().unwrap_or(0) != 0 {
                    continue;
                }
                let mut cur = start;
                let mut path = Vec::new();
                loop {
                    let st = visit_state.get(cur).copied().unwrap_or(0);
                    if st == 1 {
                        violations.push(format!(
                            "staged_pipeline next_stage cycle detected involving stage '{cur}'"
                        ));
                        break;
                    }
                    if st == 2 {
                        break;
                    }
                    visit_state.insert(cur, 1);
                    path.push(cur);
                    match next_map.get(cur) {
                        Some(&nxt) => cur = nxt,
                        None => break,
                    }
                }
                for node in path {
                    visit_state.insert(node, 2);
                }
            }

            if needs_deterministic {
                let valid_cmd = manifest
                    .verification
                    .command
                    .as_ref()
                    .map(|c| !c.is_empty() && c.iter().all(|s| !s.is_empty()))
                    .unwrap_or(false);
                if !valid_cmd {
                    violations.push(
                        "staged_pipeline with a deterministic stage requires non-empty string array verification.command"
                            .to_string(),
                    );
                }
            }
            if needs_quorum {
                if !(1..=9).contains(&manifest.verification.quorum_size) {
                    violations.push(
                        "verification.quorum_size must be between 1 and 9 for quorum stages"
                            .to_string(),
                    );
                }
                for f in &manifest.verification.distinct_fields {
                    if !matches!(f.as_str(), "handle" | "harness" | "model") {
                        violations.push(format!(
                            "invalid verification.distinct_fields item '{f}' (allowed: handle, harness, model)"
                        ));
                    }
                }
            }
        }
    }

    if manifest.policies.max_artifact_bytes == 0 {
        violations.push("policies.max_artifact_bytes must be greater than 0".to_string());
    }
    if manifest.policies.allowed_transports.is_empty() {
        violations
            .push("policies.allowed_transports must contain at least one transport".to_string());
    }
    for t in &manifest.policies.allowed_transports {
        if !TRANSPORTS.contains(&t.as_str()) {
            violations.push(format!("invalid policies.allowed_transports entry '{t}'"));
        }
    }
    for (idx, pat) in manifest.policies.forbidden_code_patterns.iter().enumerate() {
        if let Err(err) = regex::Regex::new(pat) {
            violations.push(format!(
                "invalid policies.forbidden_code_patterns[{idx}] regex '{pat}': {err}"
            ));
        }
    }
    if manifest.lease_defaults.initial_ttl_s <= 0 {
        violations.push("lease_defaults.initial_ttl_s must be greater than 0".to_string());
    }
    if manifest.lease_defaults.beat_extend_s <= 0 {
        violations.push("lease_defaults.beat_extend_s must be greater than 0".to_string());
    }
    if manifest.lease_defaults.max_duration_s <= 0 {
        violations.push("lease_defaults.max_duration_s must be greater than 0".to_string());
    }

    let mut seen_ids = HashSet::new();
    for (idx, u) in manifest.units.iter().enumerate() {
        if !is_valid_unit_id(&u.id) {
            violations.push(format!("units[{idx}].id '{}' is invalid", u.id));
        } else if !seen_ids.insert(u.id.clone()) {
            violations.push(format!("duplicate unit id '{}'", u.id));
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
        if u.estimated_tokens < 0 {
            violations.push(format!("unit '{}' estimated_tokens must be >= 0", u.id));
        }
        if prof == "staged_pipeline" && !defined_stages.is_empty() {
            if let Some(ref raw_stage) = u.stage {
                let st = raw_stage.trim();
                if st.is_empty() || !defined_stages.contains(st) {
                    violations.push(format!(
                        "unit '{}' stage '{}' does not reference a defined verification.stages entry",
                        u.id, st
                    ));
                }
            }
        }
        let ulen = u.title.trim().len();
        if !(5..=200).contains(&ulen) {
            violations.push(format!("unit '{}' title must be 5-200 chars", u.id));
        }
        let instr_len = u.instructions.trim().len();
        if !(5..=8000).contains(&instr_len) {
            violations.push(format!("unit '{}' instructions must be 5-8000 chars", u.id));
        }
        for (j, inp) in u.inputs.iter().enumerate() {
            if !crate::verifiers::is_safe_input_name(&inp.name) {
                violations.push(format!(
                    "unit '{}' inputs[{j}].name must be a safe relative filename without path traversal",
                    u.id
                ));
            }
            if let Some(ref raw_url) = inp.url {
                let trimmed_url = raw_url.trim();
                if trimmed_url.is_empty() {
                    violations.push(format!(
                        "unit '{}' inputs[{j}].url must not be empty when specified",
                        u.id
                    ));
                } else if !is_safe_fetch_url(trimmed_url) {
                    violations.push(format!(
                        "unit '{}' inputs[{j}].url is not a safe public HTTP(S) URL",
                        u.id
                    ));
                }
            }
            if let Some(ref sha) = inp.sha256 {
                if !is_valid_sha256(sha) {
                    violations.push(format!(
                        "unit '{}' inputs[{j}].sha256 must be 64 lowercase hex chars",
                        u.id
                    ));
                }
            }
        }
    }

    if violations.is_empty() {
        violations.extend(check_dag_cycles(&manifest.units));
    }

    if !violations.is_empty() {
        return Err(ManifestError { violations });
    }

    if let Some(dir) = base_dir {
        let effective_dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        manifest.base_dir = effective_dir
            .canonicalize()
            .unwrap_or_else(|_| effective_dir.to_path_buf())
            .to_string_lossy()
            .to_string();
    } else {
        manifest.base_dir.clear();
    }

    Ok(manifest)
}

pub fn load_manifest_file(path: &Path) -> Result<ProjectManifest, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let parsed: ProjectManifest = serde_json::from_str(&text)
        .map_err(|e| format!("Malformed JSON in {}: {e}", path.display()))?;
    validate_manifest(parsed, path.parent()).map_err(|e| e.to_string())
}

pub fn scaffold_manifest(
    template: &str,
    slug: &str,
    title: &str,
    summary: &str,
    repo_url: &str,
) -> Result<ProjectManifest, String> {
    let trust_anchor = if repo_url.trim().is_empty() {
        None
    } else {
        Some(TrustAnchor {
            repo_url: repo_url.trim().to_string(),
            branch: "main".to_string(),
            stop_file: "STOP".to_string(),
        })
    };

    let manifest = match template {
        "oss-code" => ProjectManifest {
            protocol: PROTOCOL_ID.to_string(),
            slug: slug.to_string(),
            title: title.to_string(),
            summary: summary.to_string(),
            license: "MIT".to_string(),
            homepage: String::new(),
            independence_pledge: "Sponsors fund compute and infrastructure; deterministic checks and independent peer verification decide every result.".to_string(),
            tags: vec!["open-source".into(), "software".into(), "testing".into()],
            trust_anchor,
            verification: VerificationConfig {
                profile: "deterministic".to_string(),
                command: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "if command -v python3 >/dev/null 2>&1; then python3 -c 'import json,sys; d=json.load(open(sys.argv[1],encoding=\"utf-8\")); sys.exit(0 if isinstance(d,dict) and d.get(\"tests_passed\") is True else 1)' \"$CSC_ARTIFACT_PATH\"; elif command -v jq >/dev/null 2>&1; then jq -e 'type == \"object\" and .tests_passed == true' \"$CSC_ARTIFACT_PATH\" >/dev/null 2>&1; else printf '{\"verdict\":\"fault\",\"notes\":\"python3 or jq required for structured JSON verification\"}\\n'; exit 1; fi && printf '{\"verdict\":\"accepted\",\"notes\":\"Verified patch\"}\\n' || { printf '{\"verdict\":\"rejected\",\"notes\":\"tests_passed must be boolean true\"}\\n'; exit 1; }".into(),
                ]),
                timeout_s: 120,
                quorum_size: 3,
                distinct_fields: vec!["handle".into(), "harness".into(), "model".into()],
                require_exact_spans: true,
                required_extraction_fields: vec![],
                stages: vec![],
            },
            policies: Policies {
                forbidden_code_patterns: vec!["TODO_REMOVE_ME".into()],
                ..Policies::default()
            },
            lease_defaults: LeaseDefaults::default(),
            scoring: ScoringConfig::default(),
            units: vec![SeedUnit {
                id: format!("{slug}-unit-01"),
                kind: "execute".into(),
                difficulty: "solid".into(),
                stage: None,
                program: "bug-sweep".into(),
                title: "Fix deterministic regression unit 01 with unit tests".into(),
                instructions: "Reproduce the bug described in payload, submit a minimal patch in artifact.patch with tests_passed=true.".into(),
                estimated_tokens: 120_000,
                depends_on: vec![],
                inputs: vec![],
                constraints: json!({ "reductions_open": true }),
                payload: json!({ "issue_ref": "#1", "target_module": "src/core.rs" }),
            }],
            base_dir: String::new(),
        },
        "formal-proof" => ProjectManifest {
            protocol: PROTOCOL_ID.to_string(),
            slug: slug.to_string(),
            title: title.to_string(),
            summary: summary.to_string(),
            license: "Apache-2.0".to_string(),
            homepage: String::new(),
            independence_pledge: "Sponsors fund compute and infrastructure; formal kernel verification decides every proof.".to_string(),
            tags: vec!["formal-verification".into(), "math".into(), "proofs".into()],
            trust_anchor,
            verification: VerificationConfig {
                profile: "deterministic".to_string(),
                command: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "if command -v python3 >/dev/null 2>&1; then python3 -c 'import json,re,sys; d=json.load(open(sys.argv[1],encoding=\"utf-8\")); p=d.get(\"proof\") if isinstance(d,dict) else None; sys.exit(0 if isinstance(p,str) and p.strip() and not re.search(r\"\\b(?:sorry|axiom|admit)\\b\", p) else 1)' \"$CSC_ARTIFACT_PATH\"; elif command -v jq >/dev/null 2>&1; then jq -e 'type == \"object\" and (.proof | type == \"string\") and ((.proof | gsub(\"^\\\\s+|\\\\s+$\"; \"\")) | length > 0) and ((.proof | test(\"\\\\b(sorry|axiom|admit)\\\\b\")) | not)' \"$CSC_ARTIFACT_PATH\" >/dev/null 2>&1; else printf '{\"verdict\":\"fault\",\"notes\":\"python3 or jq required for structured JSON verification\"}\\n'; exit 1; fi && printf '{\"verdict\":\"accepted\",\"notes\":\"Kernel check passed\"}\\n' || { printf '{\"verdict\":\"rejected\",\"notes\":\"Empty proof or contains sorry/axiom/admit\"}\\n'; exit 1; }".into(),
                ]),
                timeout_s: 300,
                quorum_size: 3,
                distinct_fields: vec!["handle".into(), "harness".into(), "model".into()],
                require_exact_spans: true,
                required_extraction_fields: vec![],
                stages: vec![],
            },
            policies: Policies {
                forbidden_code_patterns: vec![r"\bsorry\b".into(), r"\bnative_decide\b".into(), "#eval".into()],
                ..Policies::default()
            },
            lease_defaults: LeaseDefaults::default(),
            scoring: ScoringConfig::default(),
            units: vec![SeedUnit {
                id: format!("{slug}-lemma-01"),
                kind: "execute".into(),
                difficulty: "hard".into(),
                stage: None,
                program: "front-a".into(),
                title: "Prove helper lemma L-01 without sorry or extra axioms".into(),
                instructions: "Prove payload.statement in artifact.proof, or submit outcome='reduction' splitting into 2-4 sub-lemmas.".into(),
                estimated_tokens: 250_000,
                depends_on: vec![],
                inputs: vec![],
                constraints: json!({ "reductions_open": true }),
                payload: json!({ "statement": "theorem helper_01 (n : Nat) : n + 0 = n" }),
            }],
            base_dir: String::new(),
        },
        "peer-audit" => ProjectManifest {
            protocol: PROTOCOL_ID.to_string(),
            slug: slug.to_string(),
            title: title.to_string(),
            summary: summary.to_string(),
            license: "MIT".to_string(),
            homepage: String::new(),
            independence_pledge: "Sponsors fund infrastructure; 3-of-3 pairwise-distinct peer verification decides every finding.".to_string(),
            tags: vec!["audit".into(), "public-records".into(), "peer-quorum".into()],
            trust_anchor,
            verification: VerificationConfig {
                profile: "peer_quorum".to_string(),
                command: None,
                timeout_s: 120,
                quorum_size: 3,
                distinct_fields: vec!["handle".into(), "harness".into(), "model".into()],
                require_exact_spans: false,
                required_extraction_fields: vec![],
                stages: vec![],
            },
            policies: Policies {
                allowed_transports: vec!["direct".into()],
                scrub_pii: true,
                neutral_language: true,
                require_benign_explanations: true,
                ..Policies::default()
            },
            lease_defaults: LeaseDefaults::default(),
            scoring: ScoringConfig::default(),
            units: vec![SeedUnit {
                id: format!("{slug}-audit-01"),
                kind: "execute".into(),
                difficulty: "solid".into(),
                stage: None,
                program: "fiscal-fy26".into(),
                title: "Audit published expenditure table against sanctioned allocation".into(),
                instructions: "Compute variance deterministically, use neutral factual wording, and include >=1 benign explanation.".into(),
                estimated_tokens: 150_000,
                depends_on: vec![],
                inputs: vec![],
                constraints: json!({}),
                payload: json!({ "check_rule": "variance_threshold_pct > 25" }),
            }],
            base_dir: String::new(),
        },
        "lit-extract" => ProjectManifest {
            protocol: PROTOCOL_ID.to_string(),
            slug: slug.to_string(),
            title: title.to_string(),
            summary: summary.to_string(),
            license: "CC-BY-4.0".to_string(),
            homepage: String::new(),
            independence_pledge: "Every extracted claim is byte-span grounded against pinned open-access passages and peer-confirmed.".to_string(),
            tags: vec!["science".into(), "literature".into(), "grounded-extraction".into()],
            trust_anchor,
            verification: VerificationConfig {
                profile: "grounded_extraction".to_string(),
                command: None,
                timeout_s: 120,
                quorum_size: 2,
                distinct_fields: vec!["handle".into(), "model".into()],
                require_exact_spans: true,
                required_extraction_fields: vec!["subject".into(), "relation".into(), "object".into()],
                stages: vec![],
            },
            policies: Policies {
                max_artifact_bytes: 262_144,
                allowed_transports: vec!["direct".into()],
                scrub_pii: true,
                ..Policies::default()
            },
            lease_defaults: LeaseDefaults::default(),
            scoring: ScoringConfig::default(),
            units: vec![SeedUnit {
                id: format!("{slug}-passage-01"),
                kind: "extract".into(),
                difficulty: "warmup".into(),
                stage: None,
                program: "corpus-v1".into(),
                title: "Extract drug-target-disease claims with exact UTF-8 byte spans".into(),
                instructions: "Read inputs[0].inline_text and submit artifact.claims with exact quote, start_byte, end_byte, and fields {subject, relation, object}.".into(),
                estimated_tokens: 40_000,
                depends_on: vec![],
                inputs: vec![UnitInput {
                    name: "passage.txt".into(),
                    url: None,
                    sha256: None,
                    inline_text: Some(
                        "In our cohort of 42 patients with rare Niemann-Pick type C disease, miglustat inhibited glucosylceramide synthase and stabilized neurological progression.".into(),
                    ),
                }],
                constraints: json!({}),
                payload: json!({ "allowed_relations": ["inhibits", "stabilizes", "treats"] }),
            }],
            base_dir: String::new(),
        },
        other => {
            return Err(format!(
                "Unknown template '{other}'. Choose one of: oss-code, formal-proof, peer-audit, lit-extract"
            ))
        }
    };

    validate_manifest(manifest, None).map_err(|e| e.to_string())
}

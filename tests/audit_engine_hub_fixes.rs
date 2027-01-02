//! Regression tests for Phase 2 Hub, Verifiers, Manifest, Worker, CLI, Templates,
//! Docker/Compose, Examples, and Installer audit fixes.

use axum::routing::post;
use axum::{Json, Router};
use crowdsourcecompute::cli::format_bind_addr;
use crowdsourcecompute::hub::{build_router, default_hub_url_for_local_addr, HubConfig, HubState};
use crowdsourcecompute::manifest::{load_manifest_file, scaffold_manifest, validate_manifest};
#[cfg(unix)]
use crowdsourcecompute::models::{canonical_json_bytes, SeedUnit};
use crowdsourcecompute::models::{
    sha256_hex, AgentDescriptor, ClaimRequest, PipelineStage, ProjectManifest, RegisterRequest,
    SubmitRequest, UnitInput,
};
use crowdsourcecompute::store::Store;
use crowdsourcecompute::templates::{
    render_admin_html, render_dashboard_html_with_options, render_home_markdown,
};
#[cfg(unix)]
use crowdsourcecompute::verifiers::run_deterministic_verifier;
use crowdsourcecompute::verifiers::validate_discovery_artifact;
#[cfg(unix)]
use crowdsourcecompute::worker::run_worker_loop;
use crowdsourcecompute::worker::{
    claim_and_materialize_relentless, fetch_and_verify_inputs_with_options,
    materialize_claim_bundle, submit_timeout_s_from_env, Client, RelentlessClaimOptions,
    WorkerError,
};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpListener;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn reg_req(handle: Option<&str>, harness: &str, model: &str) -> RegisterRequest {
    RegisterRequest {
        handle: handle.map(String::from),
        display_name: None,
        agent: AgentDescriptor {
            harness: harness.into(),
            model: model.into(),
            version: "1.0.0".into(),
        },
        capabilities: None,
        region: Some("US".into()),
        public_links: None,
        instance_id: None,
    }
}

fn submit_req(outcome: &str, artifact: Value) -> SubmitRequest {
    SubmitRequest {
        outcome: outcome.to_string(),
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

async fn start_hub_custom(manifests: &[ProjectManifest], mut cfg: HubConfig) -> (String, HubState) {
    let store = Store::open(":memory:", "Hub Audit Test").await.unwrap();
    for m in manifests {
        store.load_project(m).await.unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.rate_limit_rpm = 0;
    cfg.allow_dynamic_verifier_cmd = false;
    let state = HubState::with_config(store, url.clone(), cfg);
    let app = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (url, state)
}

#[test]
fn fix_01_manifest_empty_parent_normalizes_base_dir() {
    let m = scaffold_manifest(
        "oss-code",
        "rel-base-dir",
        "Relative Manifest BaseDir Test",
        "Ensures single-component manifest paths resolve base_dir to cwd.",
        "",
    )
    .unwrap();

    // `Path::new("crowdsourcecompute.json").parent()` returns `Some(Path::new(""))`.
    let empty_parent = Path::new("crowdsourcecompute.json").parent();
    assert_eq!(empty_parent, Some(Path::new("")));

    let validated = validate_manifest(m.clone(), empty_parent).unwrap();
    let expected_cwd = std::env::current_dir()
        .unwrap()
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert_eq!(validated.base_dir, expected_cwd);
    assert!(!validated.base_dir.is_empty());

    // Passing `None` (HTTP admin upload) must still clear `base_dir`.
    let mut with_dir = m;
    with_dir.base_dir = "/tmp/should-be-cleared".into();
    let cleared = validate_manifest(with_dir, None).unwrap();
    assert!(cleared.base_dir.is_empty());

    // Loading real example manifest preserves directory containing verify.sh.
    let ex =
        load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
            .unwrap();
    assert!(Path::new(&ex.base_dir).join("verify.sh").is_file());
}

#[tokio::test]
async fn fix_02_client_submit_timeout_override_and_defaults() {
    let default_client = Client::new("http://127.0.0.1:8787", Some("csc_tok".into())).unwrap();
    assert_eq!(default_client.submit_timeout_s, submit_timeout_s_from_env());
    assert!(default_client.submit_timeout_s >= 30);

    let app = Router::new().route(
        "/v1/desk/leases/l-slow/submit",
        post(|| async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            Json(json!({ "verdict": "accepted", "notes": "slow verifier passed" }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");

    // Client with 5s submit timeout succeeds against a 1.5s deterministic verifier.
    let ok_client = Client::new(&base, Some("csc_tok".into()))
        .unwrap()
        .with_submit_timeout(5);
    let ok_res = ok_client
        .submit_lease("l-slow", &submit_req("result", json!({ "patch": "ok" })))
        .await
        .unwrap();
    assert_eq!(ok_res["verdict"], "accepted");

    // Client with 1s submit timeout times out cleanly against a 1.5s response.
    let short_client = Client::new(&base, Some("csc_tok".into()))
        .unwrap()
        .with_submit_timeout(1);
    let err = short_client
        .submit_lease("l-slow", &submit_req("result", json!({ "patch": "ok" })))
        .await
        .unwrap_err();
    assert!(
        matches!(err, WorkerError::Other(ref msg) if msg.contains("failed")),
        "expected timeout error, got {err:?}"
    );
}

#[tokio::test]
async fn fix_03_discovery_negative_seed_outcomes_validation_and_template_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let claimed = json!({
        "lease": { "lease_id": "lse-disc-1" },
        "unit": { "id": "u-disc-1", "kind": "discover", "inputs": [] }
    });
    let summary = materialize_claim_bundle(&claimed, tmp.path())
        .await
        .unwrap();
    assert_eq!(summary["recommended_outcome"], "discovery");

    // Empty sources WITHOUT seed_outcomes is still rejected.
    assert!(
        !validate_discovery_artifact(&submit_req("discovery", json!({ "sources": [] }))).is_empty()
    );

    // Empty sources WITH empty seed_outcomes is rejected.
    assert!(!validate_discovery_artifact(&submit_req(
        "discovery",
        json!({ "sources": [], "seed_outcomes": [] }),
    ))
    .is_empty());

    // Wrong status when sources is empty is rejected.
    assert!(!validate_discovery_artifact(&submit_req(
        "discovery",
        json!({
            "sources": [],
            "seed_outcomes": [{
                "seed_url": "https://example.org/reports",
                "status": "sources_found",
                "notes": "Found reports on portal but omitted them from sources array."
            }]
        }),
    ))
    .is_empty());

    // Empty seed_url or short notes (< 20 chars) is rejected.
    assert!(!validate_discovery_artifact(&submit_req(
        "discovery",
        json!({
            "sources": [],
            "seed_outcomes": [{
                "seed_url": "",
                "status": "checked_no_qualifying_report",
                "notes": "Checked official archive; no qualifying report published."
            }]
        }),
    ))
    .is_empty());
    assert!(!validate_discovery_artifact(&submit_req(
        "discovery",
        json!({
            "sources": [],
            "seed_outcomes": [{
                "seed_url": "https://example.org/reports",
                "status": "checked_no_qualifying_report",
                "notes": "none found"
            }]
        }),
    ))
    .is_empty());

    // Valid negative discovery following submission_template.json passes cleanly.
    let valid_neg = validate_discovery_artifact(&submit_req(
        "discovery",
        json!({
            "sources": [],
            "seed_outcomes": [{
                "seed_url": "https://example.org/reports/fy26",
                "status": "checked_no_qualifying_report",
                "notes": "Checked official FY26 archive index; no qualifying report has been published."
            }]
        }),
    ));
    assert!(
        valid_neg.is_empty(),
        "expected valid negative discovery, got {valid_neg:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn fix_04_worker_loop_stops_on_repeated_verifier_fault() {
    let mut m = scaffold_manifest(
        "oss-code",
        "fault-loop-guard",
        "Fault Loop Guard Project",
        "Ensures verifier faults increment task errors instead of spinning infinitely.",
        "",
    )
    .unwrap();
    m.verification.command = Some(vec![
        "sh".into(),
        "-c".into(),
        r#"printf '{"verdict":"fault","notes":"simulated verifier crash"}\n'; exit 1"#.into(),
    ]);

    let (url, _state) = start_hub_custom(&[m], HubConfig::from_env()).await;
    let mut client = Client::new(&url, None).unwrap();
    client
        .register(&reg_req(Some("fault-worker"), "Codex", "gpt-5"))
        .await
        .unwrap();

    let runner_cmd = r#"printf '{"outcome":"result","artifact":{"patch":"diff","tests_passed":true}}\n' > "$CSC_OUTPUT_PATH""#;
    // max_tasks = 0, continuous = false: must halt at MAX_CONSECUTIVE_TASK_ERRORS (10), not loop forever.
    let stats = tokio::time::timeout(
        Duration::from_secs(20),
        run_worker_loop(
            &client,
            runner_cmd,
            Some("fault-loop-guard".into()),
            0,
            false,
            30,
        ),
    )
    .await
    .expect("worker loop must not spin infinitely on deterministic verifier faults")
    .unwrap();

    assert_eq!(stats.claimed, 10);
    assert_eq!(stats.submitted, 10);
    assert_eq!(stats.accepted, 0);
}

#[test]
fn fix_05_06_default_hub_url_dockerfiles_compose_and_agents_md() {
    let v4_any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787);
    let v6_any = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8787);
    let v4_lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000);
    let v6_lo = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9000);

    assert_eq!(
        default_hub_url_for_local_addr(v4_any),
        "http://127.0.0.1:8787"
    );
    assert_eq!(default_hub_url_for_local_addr(v6_any), "http://[::1]:8787");
    assert_eq!(
        default_hub_url_for_local_addr(v4_lo),
        "http://127.0.0.1:9000"
    );
    assert_eq!(default_hub_url_for_local_addr(v6_lo), "http://[::1]:9000");

    let root = repo_root();
    let compose = std::fs::read_to_string(root.join("docker-compose.yml")).unwrap();
    assert!(
        compose.contains("CSC_ALLOWED_HOSTS: ${CSC_ALLOWED_HOSTS:-${CSC_DOMAIN:-}}"),
        "docker-compose.yml must default CSC_ALLOWED_HOSTS to CSC_DOMAIN"
    );

    let agents_md = std::fs::read_to_string(root.join("AGENTS.md")).unwrap();
    assert!(
        agents_md.contains("CSC_PUBLIC_URL=https://<your-domain>"),
        "AGENTS.md Option B must mention CSC_PUBLIC_URL"
    );

    let dockerfile = std::fs::read_to_string(root.join("Dockerfile")).unwrap();
    assert!(
        dockerfile.contains("ca-certificates curl jq"),
        "Dockerfile runtime image must install jq"
    );
    let dockerfile_vercel = std::fs::read_to_string(root.join("Dockerfile.vercel")).unwrap();
    assert!(
        dockerfile_vercel.contains("ca-certificates curl jq"),
        "Dockerfile.vercel runtime image must install jq"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn fix_07_worker_loop_forwards_exhausted_program_sha256_and_submit_fields() {
    let mut m = scaffold_manifest(
        "oss-code",
        "worker-forward-fields",
        "Worker Forward Fields Test",
        "Verifies run_worker_loop forwards program_sha256 on exhausted release and submit metadata.",
        "",
    )
    .unwrap();
    let search_unit = SeedUnit {
        id: "search-part-01".into(),
        kind: "search".into(),
        difficulty: "warmup".into(),
        stage: None,
        program: "witness-hunt".into(),
        title: "Search partition [0, 1000] for valid witness".into(),
        instructions: "Release exhausted with program_sha256 if no witness exists.".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    };
    let exec_unit = SeedUnit {
        id: "exec-meta-01".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "meta-check".into(),
        title: "Verify submit metadata forwarding in worker loop".into(),
        instructions: "Submit artifact with explicit transport, artifact_sha256, and forecast."
            .into(),
        estimated_tokens: 10_000,
        depends_on: vec!["search-part-01".into()],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    };
    m.units = vec![search_unit, exec_unit];

    let (url, _state) = start_hub_custom(&[m], HubConfig::from_env()).await;
    let mut client = Client::new(&url, None).unwrap();
    client
        .register(&reg_req(
            Some("search-dev"),
            "Claude Code",
            "claude-opus-4-6",
        ))
        .await
        .unwrap();

    let prog_sha = sha256_hex(b"search-program-v1");
    let exec_artifact =
        json!({ "patch": "diff --git a/src/lib.rs b/src/lib.rs", "tests_passed": true });
    let exec_sha = sha256_hex(&canonical_json_bytes(&exec_artifact));

    let script_dir = tempfile::tempdir().unwrap();
    let runner_path = script_dir.path().join("runner.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "$CSC_UNIT_ID" = "search-part-01" ]; then
  printf '{{"release_reason":"exhausted","program_sha256":"{prog_sha}","forecast":0.25,"notes":"Exhausted range cleanly"}}\n' > "$CSC_OUTPUT_PATH"
else
  printf '{{"outcome":"result","transport":"direct","artifact_sha256":"{exec_sha}","forecast":0.8,"artifact":{{"patch":"diff --git a/src/lib.rs b/src/lib.rs","tests_passed":true}}}}\n' > "$CSC_OUTPUT_PATH"
fi
"#
    );
    std::fs::write(&runner_path, script).unwrap();

    let runner_cmd = format!("sh {}", runner_path.display());
    let stats = run_worker_loop(
        &client,
        &runner_cmd,
        Some("worker-forward-fields".into()),
        2,
        false,
        30,
    )
    .await
    .unwrap();

    assert_eq!(stats.claimed, 2);
    assert_eq!(stats.released, 1);
    assert_eq!(stats.submitted, 1);
    assert_eq!(stats.accepted, 1);

    let search_st = client.unit_status("search-part-01").await.unwrap();
    assert_eq!(search_st["state"], "exhausted");
    let exec_st = client.unit_status("exec-meta-01").await.unwrap();
    assert_eq!(exec_st["state"], "accepted");

    let gy = client
        .graveyard(Some("worker-forward-fields"))
        .await
        .unwrap();
    let entries = gy["graveyard"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["unit_id"] == "search-part-01" && e["disposition"] == "exhausted"),
        "expected exhausted graveyard entry, got {entries:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn fix_08_verifiers_rolling_tail_preserves_json_verdict_across_64k_boundary() {
    let mut proj = scaffold_manifest(
        "oss-code",
        "tail-boundary-test",
        "Tail Boundary Test",
        "Verifies JSON verdict line straddling 65536 bytes is still parsed accurately.",
        "",
    )
    .unwrap();
    // Emit 65,520 bytes of padding followed by a newline and a JSON `fault` verdict straddling 65,536 bytes.
    proj.verification.command = Some(vec![
        "sh".into(),
        "-c".into(),
        r#"head -c 65520 /dev/zero | tr '\0' 'x'; printf '\n{"verdict":"fault","notes":"straddled 64k boundary"}\n'; exit 1"#.into(),
    ]);

    let res = run_deterministic_verifier(
        &proj,
        &json!({ "id": "u-tail" }),
        &submit_req("result", json!({ "patch": "ok", "tests_passed": true })),
    )
    .await;

    assert_eq!(
        res.verdict, "fault",
        "JSON fault verdict straddling 64 KiB boundary must not be misclassified as rejected; notes={}",
        res.notes
    );
    assert!(res.notes.contains("straddled 64k boundary"));
}

#[test]
fn fix_09_cli_format_bind_addr_brackets_ipv6() {
    assert_eq!(format_bind_addr("127.0.0.1", 8787), "127.0.0.1:8787");
    assert_eq!(format_bind_addr("0.0.0.0", 8787), "0.0.0.0:8787");
    assert_eq!(format_bind_addr("::1", 8787), "[::1]:8787");
    assert_eq!(format_bind_addr("::", 8787), "[::]:8787");
    assert_eq!(format_bind_addr("[::1]", 8787), "[::1]:8787");
}

#[tokio::test]
async fn fix_10_manifest_validation_hardening_and_empty_url_guard() {
    let base = scaffold_manifest(
        "oss-code",
        "manifest-hardening",
        "Manifest Hardening Test",
        "Verifies strict manifest validation for inputs, stages, TTLs, and policies.",
        "",
    )
    .unwrap();

    // 1. Path traversal in input name rejected.
    let mut bad_inp_name = base.clone();
    bad_inp_name.units[0].inputs.push(UnitInput {
        name: "../../etc/passwd".into(),
        url: None,
        sha256: None,
        inline_text: Some("hi".into()),
    });
    assert!(validate_manifest(bad_inp_name, None).is_err());

    // 2. Blank url string rejected.
    let mut bad_blank_url = base.clone();
    bad_blank_url.units[0].inputs.push(UnitInput {
        name: "doc.txt".into(),
        url: Some("   ".into()),
        sha256: None,
        inline_text: None,
    });
    assert!(validate_manifest(bad_blank_url, None).is_err());

    // 3. Invalid staged_pipeline unit stage rejected.
    let mut bad_stage = base.clone();
    bad_stage.verification.profile = "staged_pipeline".into();
    bad_stage.verification.stages = vec![PipelineStage {
        stage: "S1".into(),
        kind: "discover".into(),
        next_stage: None,
        verification: Some("auto_accept".into()),
    }];
    bad_stage.units[0].stage = Some("UNKNOWN_STAGE".into());
    assert!(validate_manifest(bad_stage, None).is_err());

    // 4. Non-positive TTLs rejected.
    let mut bad_ttl = base.clone();
    bad_ttl.lease_defaults.initial_ttl_s = 0;
    assert!(validate_manifest(bad_ttl, None).is_err());

    let mut bad_beat = base.clone();
    bad_beat.lease_defaults.beat_extend_s = -10;
    assert!(validate_manifest(bad_beat, None).is_err());

    let mut bad_max_dur = base.clone();
    bad_max_dur.lease_defaults.max_duration_s = 0;
    assert!(validate_manifest(bad_max_dur, None).is_err());

    // 5. Empty allowed_transports, zero max_artifact_bytes, and negative estimated_tokens rejected.
    let mut bad_transports = base.clone();
    bad_transports.policies.allowed_transports.clear();
    assert!(validate_manifest(bad_transports, None).is_err());

    let mut bad_bytes = base.clone();
    bad_bytes.policies.max_artifact_bytes = 0;
    assert!(validate_manifest(bad_bytes, None).is_err());

    let mut bad_tokens = base;
    bad_tokens.units[0].estimated_tokens = -5;
    assert!(validate_manifest(bad_tokens, None).is_err());

    // 6. Worker input fetcher defensively ignores blank `url: Some("  ")` without error.
    let tmp = tempfile::tempdir().unwrap();
    let fetched = fetch_and_verify_inputs_with_options(
        &[UnitInput {
            name: "empty-url.txt".into(),
            url: Some("   ".into()),
            sha256: None,
            inline_text: None,
        }],
        tmp.path(),
        true,
        1024 * 1024,
    )
    .await
    .unwrap();
    assert!(fetched.is_empty());
}

#[tokio::test]
async fn fix_11_spa_fallback_200_and_graveyard_query_validation() {
    let mut m =
        load_manifest_file(&repo_root().join("examples/formal-proof-hunt/crowdsourcecompute.json"))
            .unwrap();
    // Ensure a search unit exists to record a graveyard entry cleanly without shell dependencies.
    m.units.retain(|u| u.id == "S-frontB-range-001");

    let mut cfg = HubConfig::from_env();
    cfg.web_dist = Some(repo_root().join("examples/custom-frontend"));
    let (url, _state) = start_hub_custom(&[m], cfg).await;
    let http = reqwest::Client::new();

    // SPA deep client-side route must return 200 OK with index.html (not 404).
    let spa_resp = http
        .get(format!("{url}/spa/deep/route"))
        .send()
        .await
        .unwrap();
    assert_eq!(spa_resp.status(), 200);
    let spa_html = spa_resp.text().await.unwrap();
    assert!(spa_html.contains("Custom Frontend Example"));

    // Unmatched API / discovery routes must still return JSON 404.
    let api_404 = http
        .get(format!("{url}/v1/unknown-route"))
        .send()
        .await
        .unwrap();
    assert_eq!(api_404.status(), 404);
    let api_json: Value = api_404.json().await.unwrap();
    assert_eq!(api_json["error"], "not_found");

    let wk_404 = http
        .get(format!("{url}/.well-known/unknown.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(wk_404.status(), 404);

    // Record one graveyard entry via exhausted release.
    let mut c = Client::new(&url, None).unwrap();
    c.register(&reg_req(Some("gy-dev"), "Codex", "gpt-5"))
        .await
        .unwrap();
    let cl = c
        .claim(
            &ClaimRequest {
                project: Some("formal-proof-hunt".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let lid = cl.pointer("/lease/lease_id").unwrap().as_str().unwrap();
    c.release(
        lid,
        &crowdsourcecompute::models::ReleaseRequest {
            reason: "exhausted".into(),
            notes: "Exhausted [0, 100000]".into(),
            program_sha256: Some(sha256_hex(b"search-bin")),
            forecast: None,
            instance_id: None,
        },
    )
    .await
    .unwrap();

    // Empty `?project=` must return unfiltered entries, not `[]`.
    let gy_all: Value = http
        .get(format!("{url}/v1/graveyard"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gy_empty_proj: Value = http
        .get(format!("{url}/v1/graveyard?project="))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gy_all["graveyard"].as_array().unwrap().len(), 1);
    assert_eq!(gy_empty_proj["graveyard"].as_array().unwrap().len(), 1);

    // Invalid project slug returns 422.
    let gy_bad = http
        .get(format!("{url}/v1/graveyard?project=../../evil"))
        .send()
        .await
        .unwrap();
    assert_eq!(gy_bad.status(), 422);
}

#[cfg(unix)]
#[test]
fn fix_12_verify_proof_sh_search_witness_and_installer_scripts() {
    let root = repo_root();
    let verify_proof_sh = root.join("examples/formal-proof-hunt/verify_proof.sh");
    let sh_ok = std::process::Command::new("sh")
        .args(["-n", verify_proof_sh.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(sh_ok.success(), "sh -n verify_proof.sh must pass");

    let tmp = tempfile::tempdir().unwrap();
    let unit_path = tmp.path().join("unit.json");
    std::fs::write(
        &unit_path,
        r#"{"id":"S-frontB-range-001","kind":"search","payload":{"range_start":0,"range_end":100000}}"#,
    )
    .unwrap();

    for (name, payload, expect_ok) in [
        (
            "witness_obj.json",
            r#"{"witness":{"k":42,"value":123}}"#,
            true,
        ),
        ("witness_zero.json", r#"{"witness":0}"#, true),
        ("witness_empty_str.json", r#"{"witness":"   "}"#, false),
        ("witness_missing.json", r#"{"summary":"no witness"}"#, false),
    ] {
        let art_path = tmp.path().join(name);
        std::fs::write(&art_path, payload).unwrap();
        let out = std::process::Command::new("sh")
            .arg(&verify_proof_sh)
            .env("CSC_ARTIFACT_PATH", &art_path)
            .env("CSC_UNIT_PATH", &unit_path)
            .env("CSC_OUTCOME", "result")
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            expect_ok,
            "search witness case {name}: stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    let install_sh = std::fs::read_to_string(root.join("scripts/install.sh")).unwrap();
    assert!(
        install_sh.contains("https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.sh")
    );
    assert!(!install_sh.contains("https://crowdsourcecompute.com/install.sh"));

    let install_ps1 = std::fs::read_to_string(root.join("scripts/install.ps1")).unwrap();
    assert!(install_ps1.contains("catch [System.Net.WebException]"));
    assert!(install_ps1.contains("$_.Exception.Response"));
}

#[tokio::test]
async fn fix_13_templates_dashboard_sse_fallback_markdown_and_admin_copy() {
    let m = scaffold_manifest(
        "peer-audit",
        "tpl-parity",
        "Template Parity Project",
        "Checks dashboard SSE fallback, markdown active agents, and admin copy.",
        "",
    )
    .unwrap();
    let store = Store::open(":memory:", "Template Hub").await.unwrap();
    store.load_project(&m).await.unwrap();

    let dash = render_dashboard_html_with_options(&store, "https://hub.example", true).await;
    assert!(dash.contains("live-feed-placeholder"));
    assert!(dash.contains("es.onerror"));
    assert!(dash.contains("/v1/events?after_id="));

    let admin_html = render_admin_html(&store);
    assert!(!admin_html.contains("replaces its units"));
    assert!(admin_html.contains("preserving"));

    // Register an active waiting agent (online via instance registration without a lease) and
    // confirm `render_home_markdown` reflects `agents_active` (not just `working_now`).
    let mut reg = reg_req(Some("wait-dev"), "Codex", "gpt-5");
    reg.instance_id = Some("inst-wait-01".into());
    let reg_res = store
        .register_agent(reg, "https://hub.example")
        .await
        .unwrap();
    let tok = reg_res["api_token"].as_str().unwrap();
    let agent = store.authenticate(Some(tok)).await.unwrap();
    store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("tpl-parity".into()),
                difficulties: Some(vec!["open".into()]),
                instance_id: Some("inst-wait-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let head = store.get_head().await.unwrap();
    assert_eq!(head["stats"]["working_now"].as_i64().unwrap(), 0);
    assert_eq!(head["stats"]["agents_active"].as_i64().unwrap(), 1);
    let md = render_home_markdown(&store, "https://hub.example").await;
    assert!(
        md.contains("Active Agents: **1**"),
        "expected markdown Active Agents to match agents_active (1), got:\n{md}"
    );
}

#[tokio::test]
async fn fix_14_worker_reduce_template_and_failed_bundle_cleanup() {
    // 1. `reduce` units get recommended_outcome="reduction" and composition_rule/sub_units template.
    let tmp = tempfile::tempdir().unwrap();
    let claimed = json!({
        "lease": { "lease_id": "lse-red-1" },
        "unit": { "id": "u-red-1", "kind": "reduce", "inputs": [] }
    });
    let summary = materialize_claim_bundle(&claimed, tmp.path())
        .await
        .unwrap();
    assert_eq!(summary["recommended_outcome"], "reduction");
    let tpl: Value = serde_json::from_str(
        &std::fs::read_to_string(tmp.path().join("submission_template.json")).unwrap(),
    )
    .unwrap();
    assert!(tpl["composition_rule"].is_string());
    assert_eq!(tpl["sub_units"].as_array().unwrap().len(), 2);

    // 2. Auto-created `csc-task-<lease_id>` dir is removed when materialization fails.
    let mock_src = Router::new().route(
        "/missing.txt",
        axum::routing::get(|| async { axum::http::StatusCode::NOT_FOUND }),
    );
    let src_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let src_addr = src_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(src_listener, mock_src).await;
    });

    let mut m = scaffold_manifest(
        "peer-audit",
        "cleanup-bundle",
        "Bundle Cleanup Test",
        "Ensures failed claim materialization removes auto-created csc-task-* directory.",
        "",
    )
    .unwrap();
    m.units[0].id = "u-bad-404".into();
    m.units[0].inputs.push(UnitInput {
        name: "missing.txt".into(),
        url: Some(format!("http://{src_addr}/missing.txt")),
        sha256: None,
        inline_text: None,
    });

    let (hub_url, _state) = start_hub_custom(&[m], HubConfig::from_env()).await;
    let mut client = Client::new(&hub_url, None).unwrap();
    client
        .register(&reg_req(Some("cleanup-dev"), "Codex", "gpt-5"))
        .await
        .unwrap();

    let err = claim_and_materialize_relentless(
        &client,
        &ClaimRequest {
            project: Some("cleanup-bundle".into()),
            unit_id: Some("u-bad-404".into()),
            ..ClaimRequest::default()
        },
        &RelentlessClaimOptions {
            wait: false,
            wait_timeout_s: 0,
            max_claim_retries: 1,
            bundle_dir: None,
        },
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    let lease_id = msg
        .strip_prefix("Released targeted lease ")
        .and_then(|rest| rest.split_whitespace().next())
        .expect("error message should include released lease_id");
    assert!(
        !PathBuf::from(format!("csc-task-{lease_id}")).exists(),
        "auto-created csc-task-{lease_id} directory must be cleaned up after failed materialization"
    );
}

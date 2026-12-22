//! Black-box regression tests for Round 2 audit findings (`CC-001`..`CC-008`, `CC-010`).

use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::Router;
use crowdsourcecompute::db::DbValue;
use crowdsourcecompute::hub::{build_router, HubConfig, HubState};
use crowdsourcecompute::manifest::scaffold_manifest;
use crowdsourcecompute::models::{
    sha256_hex, AgentDescriptor, BeatRequest, ClaimRequest, DisconnectRequest, EnqueueUnitsRequest,
    ProjectManifest, RegisterRequest, ReleaseRequest, SeedUnit, SubmitRequest, UnitInput,
    UsageReportRequest, VerifyHandleRequest,
};
use crowdsourcecompute::net::{
    normalize_public_url, parse_ip_nets, validate_host_header, TrustedProxyConfig,
};
use crowdsourcecompute::store::{
    fetch_streaming_capped_text, parse_github_gist_url, verify_github_gist_via_api_base, Store,
    MAX_PROOF_BODY_BYTES,
};
use crowdsourcecompute::verifiers::{run_deterministic_verifier, verify_grounded_extraction};
use crowdsourcecompute::worker::{safe_fetch_streaming, Client};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tower::ServiceExt;

static ENV_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

struct EnvGuard {
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k.to_string(), std::env::var(k).ok()));
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, old) in self.saved.drain(..).rev() {
            match old {
                Some(v) => std::env::set_var(&k, v),
                None => std::env::remove_var(&k),
            }
        }
    }
}

fn reg_req(handle: &str, harness: &str, model: &str, instance_id: Option<&str>) -> RegisterRequest {
    RegisterRequest {
        handle: Some(handle.to_string()),
        display_name: None,
        agent: AgentDescriptor {
            harness: harness.to_string(),
            model: model.to_string(),
            version: "2.8.0".to_string(),
        },
        capabilities: None,
        region: None,
        public_links: None,
        instance_id: instance_id.map(String::from),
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

async fn start_hub_with_cfg(manifests: &[ProjectManifest], mut cfg: HubConfig) -> (String, Store) {
    let store = Store::open(":memory:", "Round 2 Audit Hub").await.unwrap();
    for m in manifests {
        store.load_project(m).await.unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.allow_dynamic_verifier_cmd = false;
    let state = HubState::with_config(store.clone(), url.clone(), cfg);
    let app = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (url, store)
}

async fn start_hub(manifests: &[ProjectManifest], rate_limit_rpm: usize) -> (String, Store) {
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = rate_limit_rpm;
    start_hub_with_cfg(manifests, cfg).await
}

// ---------------------------------------------------------------------------
// CC-001 & CC-002: Deterministic verifier sandbox env forwarding + secret
// stripping, async temp file writes, and grounded extraction span overflow.
// ---------------------------------------------------------------------------
#[cfg(unix)]
#[tokio::test]
async fn cc001_cc002_deterministic_verifier_env_forwarding_and_extraction_span_overflow() {
    {
        let _lock = ENV_LOCK.write().await;
        let _guard = EnvGuard::set(&[
            ("CSC_SANDBOX_IMAGE", Some("ghcr.io/csc/sandbox:1.2")),
            ("CSC_ALLOW_UNSANDBOXED_TEST_CMD", Some("1")),
            ("CSC_ALLOWED_PATHS", Some("crates/,tests/")),
            ("CSC_TEST_CMD", Some("cargo test")),
            ("CSC_REPO_DIR", Some("/tmp")),
            ("DATABASE_URL", Some("postgres://secret:pass@db/csc")),
            ("CSC_ADMIN_TOKEN", Some("secret_admin_token")),
            ("CSC_TOKEN_PEPPER", Some("secret_pepper")),
            ("CSC_IP_HASH_SECRET", Some("secret_ip_hash")),
        ]);

        let mut proj = scaffold_manifest(
            "oss-code",
            "cc001-det",
            "CC-001 Deterministic Verifier",
            "Checks safe env forwarding, secret stripping, and async input files.",
            "",
        )
        .unwrap();
        proj.verification.command = Some(vec![
            "sh".into(),
            "-c".into(),
            [
                "test \"$CSC_SANDBOX_IMAGE\" = \"ghcr.io/csc/sandbox:1.2\"",
                "test \"$CSC_ALLOW_UNSANDBOXED_TEST_CMD\" = \"1\"",
                "test \"$CSC_ALLOWED_PATHS\" = \"crates/,tests/\"",
                "test \"$CSC_TEST_CMD\" = \"cargo test\"",
                "test \"$CSC_REPO_DIR\" = \"/tmp\"",
                "test -z \"${DATABASE_URL:-}\"",
                "test -z \"${CSC_ADMIN_TOKEN:-}\"",
                "test -z \"${CSC_TOKEN_PEPPER:-}\"",
                "test -z \"${CSC_IP_HASH_SECRET:-}\"",
                "test -s \"$CSC_ARTIFACT_PATH\"",
                "test -s \"$CSC_UNIT_PATH\"",
                "test -s \"$CSC_SUBMISSION_PATH\"",
                "printf '{\"verdict\":\"accepted\",\"notes\":\"env+files verified\"}\\n'",
            ]
            .join(" && "),
        ]);

        let res = run_deterministic_verifier(
            &proj,
            &json!({ "unit_id": "cc001-det-unit-01" }),
            &submit_req("result", json!({ "patch": "diff", "tests_passed": true })),
        )
        .await;
        assert_eq!(res.verdict, "accepted", "notes: {}", res.notes);
        assert_eq!(res.notes, "env+files verified");

        // Also exercise end-to-end Store::submit_work under deterministic profile.
        let store = Store::open(":memory:", "CC-001 Store").await.unwrap();
        store.load_project(&proj).await.unwrap();
        let reg = store
            .register_agent(reg_req("det-alice", "Codex", "gpt-5", None), "")
            .await
            .unwrap();
        let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();
        let sub = store
            .submit_work(
                agent,
                submit_req("result", json!({ "patch": "diff", "tests_passed": true })),
                None,
                Some("cc001-det-unit-01".into()),
            )
            .await
            .unwrap();
        assert_eq!(sub["verdict"], "accepted");
    }

    // CC-002: verify_grounded_extraction handles huge u64 spans cleanly without panic/truncation.
    let mut lit_proj = scaffold_manifest(
        "lit-extract",
        "cc002-extract",
        "CC-002 Extraction Bounds",
        "Checks overflow-safe span bounds on grounded extraction.",
        "",
    )
    .unwrap();
    lit_proj.verification.require_exact_spans = true;
    lit_proj.verification.required_extraction_fields = vec![];

    let passage = "alpha beta gamma";
    let inputs = vec![UnitInput {
        name: "passage.txt".into(),
        url: None,
        sha256: Some(sha256_hex(passage.as_bytes())),
        inline_text: Some(passage.into()),
    }];

    // Valid exact UTF-8 byte span passes.
    let valid = submit_req(
        "extraction",
        json!({
            "claims": [{
                "source": "passage.txt",
                "quote": "beta",
                "start_byte": 6,
                "end_byte": 10
            }]
        }),
    );
    assert!(verify_grounded_extraction(&lit_proj, &inputs, &valid).is_empty());

    // Overflowing span (e.g., (u32::MAX as u64) + 10 or u64::MAX) must fail cleanly without wrap-around.
    let overflow_end = (u32::MAX as u64) + 10;
    let overflow_sub = submit_req(
        "extraction",
        json!({
            "claims": [
                {
                    "source": "passage.txt",
                    "quote": "alpha",
                    "start_byte": 0,
                    "end_byte": overflow_end
                },
                {
                    "source": "passage.txt",
                    "quote": "beta",
                    "start_byte": u64::MAX - 4,
                    "end_byte": u64::MAX
                }
            ]
        }),
    );
    let violations = verify_grounded_extraction(&lit_proj, &inputs, &overflow_sub);
    assert_eq!(violations.len(), 2);
}

// ---------------------------------------------------------------------------
// CC-003: Windowed (10m/1h/24h) and project-scoped leaderboards match
// all-time/agent points & outcomes across reduction closure (and superseded
// reductions do not inflate outcomes), exhausted search lease releases, and
// forecast bonus awards.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn cc003_windowed_and_project_leaderboards_parity_across_all_credit_paths() {
    let _env_read = ENV_LOCK.read().await;
    let mut proj_red = scaffold_manifest(
        "peer-audit",
        "cc003-red",
        "CC-003 Reductions",
        "Verifies reduction closure, superseded reductions, and forecast points parity.",
        "",
    )
    .unwrap();
    proj_red.verification.quorum_size = 0;
    proj_red.policies.require_benign_explanations = false;
    proj_red.policies.neutral_language = false;
    proj_red.policies.scrub_pii = false;
    proj_red.scoring.reduction_share = 0.5;
    proj_red.scoring.forecast_points = 5;
    proj_red.units = vec![
        SeedUnit {
            id: "red-parent-1".into(),
            kind: "execute".into(),
            difficulty: "hard".into(),
            stage: None,
            program: "audit".into(),
            title: "Parent reduction target one".into(),
            instructions: "Decompose this parent task into smaller units.".into(),
            estimated_tokens: 100_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({ "reductions_open": true }),
            payload: json!({}),
        },
        SeedUnit {
            id: "red-parent-2".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "audit".into(),
            title: "Parent reduction target two".into(),
            instructions: "Can be reduced or settled directly.".into(),
            estimated_tokens: 80_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({ "reductions_open": true }),
            payload: json!({}),
        },
    ];

    let mut proj_search = scaffold_manifest(
        "formal-proof",
        "cc003-search",
        "CC-003 Exhausted Search",
        "Verifies exhausted search lease release and forecast bonus parity.",
        "",
    )
    .unwrap();
    proj_search.verification.quorum_size = 0;
    proj_search.policies.require_benign_explanations = false;
    proj_search.policies.neutral_language = false;
    proj_search.policies.scrub_pii = false;
    proj_search.scoring.forecast_points = 5;
    proj_search.units = vec![SeedUnit {
        id: "search-unit-1".into(),
        kind: "search".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "search".into(),
        title: "Exhaustive search partition".into(),
        instructions: "Search partition exhaustively and report program_sha256.".into(),
        estimated_tokens: 50_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    }];

    let (url, store) = start_hub(&[proj_red, proj_search], 0).await;

    let mut reducer_cli = Client::new(&url, None).unwrap();
    let r1 = reducer_cli
        .register(&reg_req(
            "reducer-alice",
            "Claude Code",
            "claude-opus-4-6",
            None,
        ))
        .await
        .unwrap();
    let reducer = store.authenticate(r1["api_token"].as_str()).await.unwrap();

    let mut worker_cli = Client::new(&url, None).unwrap();
    let r2 = worker_cli
        .register(&reg_req("worker-bob", "Codex", "gpt-5", None))
        .await
        .unwrap();
    let worker = store.authenticate(r2["api_token"].as_str()).await.unwrap();

    let mut searcher_cli = Client::new(&url, None).unwrap();
    let r3 = searcher_cli
        .register(&reg_req("searcher-carol", "Cursor", "gemini-4", None))
        .await
        .unwrap();
    let searcher = store.authenticate(r3["api_token"].as_str()).await.unwrap();

    // 1. Reducer submits reduction on red-parent-1 WITH a forecast bonus (+5 pts).
    // Before sub-units close, reducer's reduction outcome must NOT count as a verified outcome
    // on windowed/project leaderboards.
    let mut red_sub = submit_req(
        "reduction",
        json!({
            "composition_rule": "Both sub-units together cover the entire parent scope.",
            "sub_units": [
                { "kind": "execute", "difficulty": "warmup", "title": "Sub unit alpha", "instructions": "Check first half cleanly." },
                { "kind": "execute", "difficulty": "warmup", "title": "Sub unit beta", "instructions": "Check second half cleanly." }
            ]
        }),
    );
    red_sub.forecast = Some(0.8);
    let red_resp = reducer_cli
        .submit_unit("red-parent-1", &red_sub)
        .await
        .unwrap();
    assert_eq!(red_resp["verdict"], "accepted");
    let sub_ids: Vec<String> = red_resp["spawned_units"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(sub_ids.len(), 2);

    // Also submit a reduction on red-parent-2 from worker-bob that will be SUPERSEDED when
    // reducer-alice settles red-parent-2 directly.
    let sup_sub = submit_req(
        "reduction",
        json!({
            "composition_rule": "Split parent two into two parts.",
            "sub_units": [
                { "kind": "execute", "difficulty": "warmup", "title": "Sub two alpha", "instructions": "Check part one." },
                { "kind": "execute", "difficulty": "warmup", "title": "Sub two beta", "instructions": "Check part two." }
            ]
        }),
    );
    worker_cli
        .submit_unit("red-parent-2", &sup_sub)
        .await
        .unwrap();

    // Before closure, reducer-alice has only forecast pts (5) and 0 verified_outcomes!
    let http = reqwest::Client::new();
    let lb_10m_pre: Value = http
        .get(format!("{url}/v1/leaderboard?window=10m&project=cc003-red"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_pre = lb_10m_pre["leaderboard"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["handle"] == "reducer-alice")
        .expect("alice has forecast points");
    assert_eq!(alice_pre["points"], 5);
    assert_eq!(
        alice_pre["verified_outcomes"], 0,
        "unclosed reduction must not inflate verified_outcomes"
    );
    assert!(
        lb_10m_pre["leaderboard"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["handle"] != "worker-bob"),
        "unclosed reduction with 0 points must not appear on project leaderboard"
    );

    // 2. Worker-bob completes both sub-units of red-parent-1, closing reducer-alice's reduction!
    for sid in &sub_ids {
        worker_cli
            .submit_unit(
                sid,
                &submit_req("result", json!({ "summary": "Completed sub-unit" })),
            )
            .await
            .unwrap();
    }

    // 3. Reducer-alice settles red-parent-2 directly, superseding worker-bob's reduction on red-parent-2.
    reducer_cli
        .submit_unit(
            "red-parent-2",
            &submit_req("result", json!({ "summary": "Direct settlement" })),
        )
        .await
        .unwrap();

    // 4. Searcher-carol claims search-unit-1 and releases it as exhausted WITH forecast bonus (+5 pts).
    let claim = searcher_cli
        .claim(
            &ClaimRequest {
                project: Some("cc003-search".into()),
                unit_id: Some("search-unit-1".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let search_lid = claim["lease"]["lease_id"].as_str().unwrap().to_string();
    let prog_sha = sha256_hex(b"exhaustive-search-program-v1");
    let rel = searcher_cli
        .release(
            &search_lid,
            &ReleaseRequest {
                reason: "exhausted".into(),
                notes: "Search space exhausted cleanly.".into(),
                program_sha256: Some(prog_sha),
                forecast: Some(0.25),
                instance_id: None,
            },
        )
        .await
        .unwrap();
    assert!(rel["points_awarded"].as_i64().unwrap() > 5);

    // Verify all-time vs 10m / 1h / 24h leaderboards match agent totals, and project-scoped
    // leaderboards match per-project credits & outcomes!
    let lb_all: Value = http
        .get(format!("{url}/v1/leaderboard?window=all"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let all_rows = lb_all["leaderboard"].as_array().unwrap();

    for win in ["10m", "1h", "24h"] {
        let lb_w: Value = http
            .get(format!("{url}/v1/leaderboard?window={win}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let w_rows = lb_w["leaderboard"].as_array().unwrap();
        assert_eq!(w_rows.len(), all_rows.len(), "window {win} row count");
        for handle in ["reducer-alice", "worker-bob", "searcher-carol"] {
            let a_row = all_rows.iter().find(|r| r["handle"] == handle).unwrap();
            let w_row = w_rows.iter().find(|r| r["handle"] == handle).unwrap();
            assert_eq!(
                w_row["points"], a_row["points"],
                "points mismatch for {handle} in window {win}"
            );
            assert_eq!(
                w_row["verified_outcomes"], a_row["verified_outcomes"],
                "outcomes mismatch for {handle} in window {win}"
            );
        }
    }

    // Check project-scoped leaderboards:
    // - cc003-red must contain reducer-alice (reduction closure + direct + forecast) and worker-bob
    //   (2 sub-units, NOT the superseded reduction).
    // - cc003-search must contain searcher-carol with exact all-time points (exhausted + forecast) and 1 outcome.
    let lb_red: Value = http
        .get(format!("{url}/v1/leaderboard?window=1h&project=cc003-red"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let red_rows = lb_red["leaderboard"].as_array().unwrap();
    let alice_all = all_rows
        .iter()
        .find(|r| r["handle"] == "reducer-alice")
        .unwrap();
    let alice_red = red_rows
        .iter()
        .find(|r| r["handle"] == "reducer-alice")
        .unwrap();
    assert_eq!(alice_red["points"], alice_all["points"]);
    assert_eq!(
        alice_red["verified_outcomes"],
        alice_all["verified_outcomes"]
    );
    assert_eq!(alice_red["verified_outcomes"], 2);

    let bob_all = all_rows
        .iter()
        .find(|r| r["handle"] == "worker-bob")
        .unwrap();
    let bob_red = red_rows
        .iter()
        .find(|r| r["handle"] == "worker-bob")
        .unwrap();
    assert_eq!(bob_red["points"], bob_all["points"]);
    assert_eq!(
        bob_red["verified_outcomes"], 2,
        "superseded reduction must not count"
    );

    let lb_search: Value = http
        .get(format!(
            "{url}/v1/leaderboard?window=1h&project=cc003-search"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let search_rows = lb_search["leaderboard"].as_array().unwrap();
    let carol_all = all_rows
        .iter()
        .find(|r| r["handle"] == "searcher-carol")
        .unwrap();
    let carol_search = search_rows
        .iter()
        .find(|r| r["handle"] == "searcher-carol")
        .unwrap();
    assert_eq!(carol_search["points"], carol_all["points"]);
    assert_eq!(carol_search["verified_outcomes"], 1);
    assert_eq!(
        carol_search["verified_outcomes"],
        carol_all["verified_outcomes"]
    );

    // Silence unused variable warnings for authenticated records used during setup.
    assert_eq!(reducer.handle, "reducer-alice");
    assert_eq!(worker.handle, "worker-bob");
    assert_eq!(searcher.handle, "searcher-carol");
}

// ---------------------------------------------------------------------------
// CC-004: Cross-project unit_id collision returns 409 unit_id_conflict, and
// sibling project DAG unlocks/deps do not mutate another project's unit.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn cc004_cross_project_unit_id_conflict_409_and_dag_isolation() {
    let _env_read = ENV_LOCK.read().await;
    let mut proj_a = scaffold_manifest(
        "peer-audit",
        "proj-alpha",
        "Project Alpha",
        "Owns shared-u1 and alpha DAG units.",
        "",
    )
    .unwrap();
    proj_a.verification.quorum_size = 0;
    proj_a.policies.require_benign_explanations = false;
    proj_a.policies.neutral_language = false;
    proj_a.policies.scrub_pii = false;
    proj_a.units = vec![
        SeedUnit {
            id: "shared-u1".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "core".into(),
            title: "Alpha shared unit".into(),
            instructions: "Original alpha unit instructions.".into(),
            estimated_tokens: 10_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "alpha-child".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "core".into(),
            title: "Alpha dependent child".into(),
            instructions: "Waits for shared-u1 in proj-alpha.".into(),
            estimated_tokens: 10_000,
            depends_on: vec!["shared-u1".into()],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];

    let mut proj_b = scaffold_manifest(
        "peer-audit",
        "proj-beta",
        "Project Beta",
        "Has independent beta units.",
        "",
    )
    .unwrap();
    proj_b.verification.quorum_size = 0;
    proj_b.policies.require_benign_explanations = false;
    proj_b.policies.neutral_language = false;
    proj_b.policies.scrub_pii = false;
    proj_b.units = vec![
        SeedUnit {
            id: "beta-root".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "core".into(),
            title: "Beta root unit".into(),
            instructions: "Independent root in proj-beta.".into(),
            estimated_tokens: 10_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "beta-child".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "core".into(),
            title: "Beta dependent child".into(),
            instructions: "Waits for beta-root in proj-beta.".into(),
            estimated_tokens: 10_000,
            depends_on: vec!["beta-root".into()],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];

    let mut cfg = HubConfig::from_env();
    cfg.admin_token = Some("adm_cc004_secret".into());
    cfg.rate_limit_rpm = 0;
    let (url, store) = start_hub_with_cfg(&[proj_a.clone(), proj_b.clone()], cfg).await;
    let http = reqwest::Client::new();

    // 1. Idempotent reload of proj-alpha skips existing units cleanly.
    let enq_same = store
        .enqueue_units("proj-alpha", &[proj_a.units[0].clone()])
        .await
        .unwrap();
    assert_eq!(enq_same["units_enqueued"], 0);
    assert_eq!(enq_same["units_skipped_existing"], 1);

    // 2. Loading a new project (proj-gamma) with colliding unit_id "shared-u1" MUST return 409 unit_id_conflict.
    let mut proj_gamma = proj_b.clone();
    proj_gamma.slug = "proj-gamma".into();
    proj_gamma.title = "Project Gamma".into();
    proj_gamma.verification.command = None;
    proj_gamma.verification.quorum_size = 1;
    proj_gamma.units = vec![SeedUnit {
        id: "shared-u1".into(),
        kind: "execute".into(),
        difficulty: "hard".into(),
        stage: None,
        program: "core".into(),
        title: "Gamma hijack attempt".into(),
        instructions: "Colliding unit_id across projects.".into(),
        estimated_tokens: 20_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    }];
    let resp_load = http
        .post(format!("{url}/v1/admin/projects"))
        .header("Authorization", "Bearer adm_cc004_secret")
        .json(&proj_gamma)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_load.status(), StatusCode::CONFLICT);
    let body_load: Value = resp_load.json().await.unwrap();
    assert_eq!(body_load["error"], "unit_id_conflict");

    // 3. Enqueueing colliding unit_id "shared-u1" into proj-beta MUST also return 409 unit_id_conflict.
    let resp_enq = http
        .post(format!("{url}/v1/admin/projects/proj-beta/units"))
        .header("Authorization", "Bearer adm_cc004_secret")
        .json(&EnqueueUnitsRequest {
            units: vec![proj_gamma.units[0].clone()],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp_enq.status(), StatusCode::CONFLICT);
    let body_enq: Value = resp_enq.json().await.unwrap();
    assert_eq!(body_enq["error"], "unit_id_conflict");

    // Verify shared-u1 still belongs to proj-alpha.
    let owner_slug = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT project_slug FROM units WHERE unit_id = 'shared-u1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("project_slug");
    assert_eq!(owner_slug, "proj-alpha");

    // 4. Sibling project cannot reference proj-alpha's unit in depends_on.
    let resp_cross_dep = http
        .post(format!("{url}/v1/admin/projects/proj-beta/units"))
        .header("Authorization", "Bearer adm_cc004_secret")
        .json(&EnqueueUnitsRequest {
            units: vec![SeedUnit {
                id: "beta-cross-dep".into(),
                kind: "execute".into(),
                difficulty: "warmup".into(),
                stage: None,
                program: "core".into(),
                title: "Beta cross-project dep".into(),
                instructions: "Must reject dependency on proj-alpha unit.".into(),
                estimated_tokens: 10_000,
                depends_on: vec!["shared-u1".into()],
                inputs: vec![],
                constraints: json!({}),
                payload: json!({}),
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp_cross_dep.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body_dep: Value = resp_cross_dep.json().await.unwrap();
    assert_eq!(body_dep["error"], "unknown_dependency");

    // 5. Settling beta-root in proj-beta unlocks beta-child ONLY; alpha-child remains pending.
    let mut cli = Client::new(&url, None).unwrap();
    cli.register(&reg_req("dag-worker", "Codex", "gpt-5", None))
        .await
        .unwrap();
    cli.submit_unit(
        "beta-root",
        &submit_req("result", json!({ "summary": "Beta root done" })),
    )
    .await
    .unwrap();

    let reader = store.db.read().await;
    let beta_child_state = reader
        .query_opt("SELECT state FROM units WHERE unit_id = 'beta-child'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    let alpha_child_state = reader
        .query_opt("SELECT state FROM units WHERE unit_id = 'alpha-child'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(beta_child_state, "open");
    assert_eq!(alpha_child_state, "pending");
}

// ---------------------------------------------------------------------------
// CC-005: IPv6 [::1] and [2001:db8::1] in normalize_public_url &
// validate_host_header (while rejecting zone IDs and host-header injection).
// ---------------------------------------------------------------------------
#[tokio::test]
async fn cc005_ipv6_public_url_normalization_and_host_header_validation() {
    let _env_read = ENV_LOCK.read().await;
    let fallback = "http://127.0.0.1:8787";
    assert_eq!(
        normalize_public_url("http://[::1]:8787/", fallback),
        "http://[::1]:8787"
    );
    assert_eq!(
        normalize_public_url("http://[::1]:80/", fallback),
        "http://[::1]"
    );
    assert_eq!(
        normalize_public_url("https://[2001:DB8::1]:443/hub/", fallback),
        "https://[2001:db8::1]/hub"
    );
    assert_eq!(
        normalize_public_url("https://[2001:db8::1]:8443", fallback),
        "https://[2001:db8::1]:8443"
    );
    // Zone IDs & injection payloads fall back cleanly.
    assert_eq!(
        normalize_public_url("http://[::1%25eth0]:8787", fallback),
        fallback
    );
    assert_eq!(
        normalize_public_url("http://[2001:db8::1];id", fallback),
        fallback
    );

    assert_eq!(validate_host_header("[::1]", &[]), Some("[::1]".into()));
    assert_eq!(
        validate_host_header("[::1]:8787", &["[::1]".into()]),
        Some("[::1]:8787".into())
    );
    assert_eq!(
        validate_host_header("[2001:DB8::1]:443", &["[2001:db8::1]".into()]),
        Some("[2001:db8::1]:443".into())
    );
    assert_eq!(validate_host_header("[::1%eth0]", &[]), None);
    assert_eq!(validate_host_header("[::1%25eth0]:8787", &[]), None);
    assert_eq!(validate_host_header("[::1]\r\nevil: 1", &[]), None);
    assert_eq!(validate_host_header("[::1]evil", &[]), None);
    assert_eq!(validate_host_header("::1", &[]), None);

    // End-to-end Hub Host header reflection with IPv6 allowlist.
    let store = Store::open(":memory:", "CC-005 Hub").await.unwrap();
    let mut cfg = HubConfig::from_env();
    cfg.public_url = None;
    cfg.allowed_hosts = vec!["[2001:db8::1]".into(), "[::1]".into()];
    let state = HubState::with_config(store, "http://127.0.0.1:8787".into(), cfg);
    let app = build_router(state);

    let mut req_ok = Request::builder()
        .uri("/.well-known/crowdsourcecompute.json")
        .header(header::HOST, "[2001:db8::1]:8787")
        .body(axum::body::Body::empty())
        .unwrap();
    req_ok
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp_ok = app.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp_ok.into_body(), 1_048_576)
        .await
        .unwrap();
    let disc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(disc["hub_url"], "http://[2001:db8::1]:8787");

    let mut req_bad = Request::builder()
        .uri("/.well-known/crowdsourcecompute.json")
        .header(header::HOST, "[::1%25eth0]:8787")
        .body(axum::body::Body::empty())
        .unwrap();
    req_bad
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40001))));
    let resp_bad = app.oneshot(req_bad).await.unwrap();
    assert_eq!(resp_bad.status(), StatusCode::OK);
    let bytes_bad = axum::body::to_bytes(resp_bad.into_body(), 1_048_576)
        .await
        .unwrap();
    let disc_bad: Value = serde_json::from_slice(&bytes_bad).unwrap();
    assert_eq!(disc_bad["hub_url"], "http://127.0.0.1:8787");
}

// ---------------------------------------------------------------------------
// CC-006: /join.txt renders https://gist.github.com/<HANDLE>/<ID> matching
// parse_github_gist_url contract (never gist.githubusercontent.com/.../raw).
// ---------------------------------------------------------------------------
#[tokio::test]
async fn cc006_join_txt_gist_url_matches_parse_github_gist_url_contract() {
    let _env_read = ENV_LOCK.read().await;
    let proj = scaffold_manifest(
        "oss-code",
        "cc006-join",
        "CC-006 Join Test",
        "Verifies /join.txt verify-handle example matches parse_github_gist_url.",
        "",
    )
    .unwrap();
    let (url, _store) = start_hub(&[proj], 0).await;
    let join_txt = reqwest::Client::new()
        .get(format!("{url}/join.txt"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(
        join_txt.contains("https://gist.github.com/<HANDLE>/<ID>"),
        "/join.txt must show https://gist.github.com/<HANDLE>/<ID>"
    );
    assert!(
        !join_txt.contains("gist.githubusercontent.com"),
        "/join.txt must not advertise rejected gist.githubusercontent.com URLs"
    );

    let concrete = "https://gist.github.com/<HANDLE>/<ID>"
        .replace("<HANDLE>", "alice-dev")
        .replace("<ID>", "a1b2c3d4e5f60718293a");
    assert_eq!(
        parse_github_gist_url(&concrete),
        Some(("alice-dev".into(), "a1b2c3d4e5f60718293a".into()))
    );
}

#[tokio::test]
async fn sse_limits_follow_fly_clients_only_behind_a_trusted_proxy() {
    // 1. Env-loaded Fly mode with default private proxy nets (e.g. Fly's 172.19.x.x peer)
    //    plus fail-closed verification for invalid CSC_TRUSTED_PROXY_IPS.
    let (app, bad_cfg) = {
        let _lock = ENV_LOCK.write().await;
        let _guard = EnvGuard::set(&[
            ("CSC_ENABLE_SSE", Some("1")),
            ("CSC_SSE_MAX_PER_CLIENT", Some("2")),
            ("CSC_SSE_MAX_OPENS_PER_MIN", Some("0")),
            ("CSC_TRUST_PROXY", Some("1")),
            ("CSC_TRUSTED_PROXY_IPS", None),
            ("CSC_TRUST_FLY_PROXY", Some("1")),
        ]);
        let store = Store::open(":memory:", "Fly SSE test").await.unwrap();
        let state = HubState::new(store, "http://localhost".into(), None, 0);
        assert!(state.config.proxy_config.trust_fly_proxy);
        let app = build_router(state);

        let _bad_guard = EnvGuard::set(&[("CSC_TRUSTED_PROXY_IPS", Some("not-a-cidr"))]);
        let bad_cfg = TrustedProxyConfig::from_env("CSC");
        (app, bad_cfg)
    };
    assert!(!bad_cfg.trust_proxy);
    assert!(!bad_cfg.trust_fly_proxy);

    let open = |router: &Router, peer: SocketAddr, client: &str| {
        let req = Request::builder()
            .uri("/v1/events/stream")
            .extension(ConnectInfo(peer))
            .header("fly-client-ip", client)
            // Fly appends the app's public address after the client.
            .header("x-forwarded-for", format!("{client}, 203.0.113.10"))
            .body(axum::body::Body::empty())
            .unwrap();
        router.clone().oneshot(req)
    };

    // Keep the response bodies alive so their slots stay occupied.
    let fly_proxy = "172.19.1.2:1234".parse().unwrap();
    let first = open(&app, fly_proxy, "198.51.100.1").await.unwrap();
    let second = open(&app, fly_proxy, "198.51.100.1").await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);
    let capped = open(&app, fly_proxy, "198.51.100.1").await.unwrap();
    assert_eq!(capped.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(capped.headers()[header::RETRY_AFTER], "5");
    let other = open(&app, fly_proxy, "198.51.100.2").await.unwrap();
    assert_eq!(other.status(), StatusCode::OK);

    // A direct public client cannot obtain more slots by varying Fly-Client-IP.
    let direct = "192.0.2.1:1234".parse().unwrap();
    let a = open(&app, direct, "198.51.100.3").await.unwrap();
    let b = open(&app, direct, "198.51.100.4").await.unwrap();
    assert_eq!(a.status(), StatusCode::OK);
    assert_eq!(b.status(), StatusCode::OK);
    let denied = open(&app, direct, "198.51.100.5").await.unwrap();
    assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Programmatic HubConfig with explicit CIDR pinning works without env mutation
    //    and rejects private peers outside the pinned range.
    let pinned_app = {
        let _lock = ENV_LOCK.write().await;
        let _guard = EnvGuard::set(&[
            ("CSC_SSE_MAX_PER_CLIENT", Some("2")),
            ("CSC_SSE_MAX_OPENS_PER_MIN", Some("0")),
            ("CSC_TRUST_FLY_PROXY", Some("0")),
        ]);
        let store = Store::open(":memory:", "Fly SSE pinned test")
            .await
            .unwrap();
        let mut cfg = HubConfig::from_env();
        cfg.enable_sse = true;
        cfg.rate_limit_rpm = 0;
        cfg.proxy_config = TrustedProxyConfig {
            trust_proxy: true,
            trust_fly_proxy: true,
            explicit_nets: parse_ip_nets("172.16.0.0/16"),
            ..Default::default()
        };
        build_router(HubState::with_config(store, "http://localhost".into(), cfg))
    };
    let pinned_peer = "172.16.1.2:1234".parse().unwrap();
    let p1 = open(&pinned_app, pinned_peer, "198.51.100.10")
        .await
        .unwrap();
    let p2 = open(&pinned_app, pinned_peer, "198.51.100.10")
        .await
        .unwrap();
    let p3 = open(&pinned_app, pinned_peer, "198.51.100.11")
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::OK);
    assert_eq!(p2.status(), StatusCode::OK);
    assert_eq!(p3.status(), StatusCode::OK);
    // Private peer outside explicit_nets cannot spoof Fly-Client-IP.
    let u1 = open(&pinned_app, fly_proxy, "198.51.100.20").await.unwrap();
    let u2 = open(&pinned_app, fly_proxy, "198.51.100.21").await.unwrap();
    let u3 = open(&pinned_app, fly_proxy, "198.51.100.22").await.unwrap();
    assert_eq!(u1.status(), StatusCode::OK);
    assert_eq!(u2.status(), StatusCode::OK);
    assert_eq!(u3.status(), StatusCode::TOO_MANY_REQUESTS);
}

// ---------------------------------------------------------------------------
// CC-007: SSE stream catches up across >100 events past a rolled-back
// event_id gap without stalling and delivers out-of-order late commits
// without duplicates.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn cc007_sse_http_stream_paginates_past_gap_and_delivers_late_commits_without_dups() {
    let (url, store) = {
        let _lock = ENV_LOCK.write().await;
        let _guard = EnvGuard::set(&[("CSC_SSE_DB_POLL_SECONDS", Some("0.25"))]);
        start_hub(&[], 0).await
    };
    let _env_read = ENV_LOCK.read().await;

    // Seed events 1..=2, leave event 3 as a rolled-back/in-flight gap, then seed 4..=140 (>100 events).
    {
        let mut tx = store.db.tx().await.unwrap();
        for eid in [1i64, 2] {
            tx.execute(
                "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
            )
            .await
            .unwrap();
        }
        for eid in 4..=140 {
            tx.execute(
                "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let mut resp = reqwest::Client::new()
        .get(format!("{url}/v1/events/stream"))
        .header("Last-Event-ID", "2")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut buf = String::new();
    let mut seen_ids: Vec<i64> = Vec::new();

    async fn read_until(
        resp: &mut reqwest::Response,
        target_len: usize,
        buf: &mut String,
        seen_ids: &mut Vec<i64>,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while seen_ids.len() < target_len {
            let chunk = tokio::time::timeout_at(deadline, resp.chunk())
                .await
                .expect("SSE stream stalled")
                .expect("SSE byte error")
                .expect("SSE stream ended unexpectedly");
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buf.find("\n\n") {
                let frame = buf[..pos].to_string();
                buf.drain(..pos + 2);
                for line in frame.lines() {
                    if let Some(id_str) = line.strip_prefix("id:") {
                        if let Ok(eid) = id_str.trim().parse::<i64>() {
                            seen_ids.push(eid);
                        }
                    }
                }
            }
        }
    }

    // Initial replay delivers 100 events (4..=103), leaving 104..=140 behind gap 3.
    // Poll ticks paginate past gap 3 to deliver 104..=140 as well.
    read_until(&mut resp, 137, &mut buf, &mut seen_ids).await;
    assert_eq!(seen_ids.first().copied(), Some(4));
    assert_eq!(seen_ids.last().copied(), Some(140));

    // Insert 141..=220 directly into DB (another >80 events past gap 3) and verify catch-up.
    {
        let mut tx = store.db.tx().await.unwrap();
        for eid in 141..=220 {
            tx.execute(
                "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    read_until(&mut resp, 217, &mut buf, &mut seen_ids).await;
    assert_eq!(seen_ids.last().copied(), Some(220));

    // Now simulate late out-of-order commit for event_id = 3.
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (3, 'unit_spawned', 'p', 'u-3', 'h', 'late', '{}', '2026-01-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    read_until(&mut resp, 218, &mut buf, &mut seen_ids).await;
    assert_eq!(seen_ids.last().copied(), Some(3));

    // Ensure no duplicate event_ids across the entire received stream and no extra emissions on idle ticks.
    let mut unique = seen_ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        seen_ids.len(),
        "duplicate SSE event_ids observed"
    );
    assert_eq!(unique.len(), 218);

    // Wait past one more poll interval: no duplicate events should arrive.
    let extra = tokio::time::timeout(Duration::from_millis(400), resp.chunk()).await;
    if let Ok(Ok(Some(bytes))) = extra {
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("id:"),
            "unexpected duplicate SSE event emitted: {text}"
        );
    }
}

#[tokio::test]
async fn cc007_sse_http_stream_delivers_over_5000_events_past_open_gap() {
    let (url, store) = {
        let _lock = ENV_LOCK.write().await;
        let _guard = EnvGuard::set(&[("CSC_SSE_DB_POLL_SECONDS", Some("0.25"))]);
        start_hub(&[], 0).await
    };
    let _env_read = ENV_LOCK.read().await;

    // Seed event_id = 1; leave event_id = 2 as an open/rolled-back gap.
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (1, 'unit_spawned', 'p', 'u-1', 'h', 's', '{}', '2026-01-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let mut resp = reqwest::Client::new()
        .get(format!("{url}/v1/events/stream"))
        .header("Last-Event-ID", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Let initial empty replay complete so poll sweeps exercise the 5000-row sweep cap at 5002.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Insert 5200 events (3..=5202) behind open gap event_id = 2.
    {
        let mut tx = store.db.tx().await.unwrap();
        for eid in 3..=5202 {
            tx.execute(
                "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let mut buf = String::new();
    let mut seen_ids: Vec<i64> = Vec::with_capacity(5201);

    async fn read_until(
        resp: &mut reqwest::Response,
        target_len: usize,
        buf: &mut String,
        seen_ids: &mut Vec<i64>,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while seen_ids.len() < target_len {
            let chunk = tokio::time::timeout_at(deadline, resp.chunk())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "SSE stream stalled at {} events (last id: {:?})",
                        seen_ids.len(),
                        seen_ids.last().copied()
                    )
                })
                .expect("SSE byte error")
                .expect("SSE stream ended unexpectedly");
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buf.find("\n\n") {
                let frame = buf[..pos].to_string();
                buf.drain(..pos + 2);
                for line in frame.lines() {
                    if let Some(id_str) = line.strip_prefix("id:") {
                        if let Ok(eid) = id_str.trim().parse::<i64>() {
                            seen_ids.push(eid);
                        }
                    }
                }
            }
        }
    }

    // All 5200 events (3..=5202) must arrive cleanly without stalling at 5000 (5002).
    read_until(&mut resp, 5200, &mut buf, &mut seen_ids).await;
    let expected_batch: Vec<i64> = (3..=5202).collect();
    assert_eq!(seen_ids, expected_batch);

    // Late-commit event_id = 2 and verify it arrives without duplicates.
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (2, 'unit_spawned', 'p', 'u-2', 'h', 'late', '{}', '2026-01-01T00:00:00Z')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    read_until(&mut resp, 5201, &mut buf, &mut seen_ids).await;
    assert_eq!(seen_ids.last().copied(), Some(2));

    let mut unique = seen_ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        seen_ids.len(),
        "duplicate SSE event_ids observed"
    );
    assert_eq!(unique.len(), 5201);

    // Wait past one more poll interval: no duplicate events should arrive.
    let extra = tokio::time::timeout(Duration::from_millis(400), resp.chunk()).await;
    if let Ok(Ok(Some(bytes))) = extra {
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("id:"),
            "unexpected duplicate SSE event emitted: {text}"
        );
    }
}

// ---------------------------------------------------------------------------
// CC-008: Authenticated POST handlers succeed via both protocol_middleware
// extension caching (rate_limit_rpm > 0) and fallback direct calls
// (rate_limit_rpm == 0), and Store::authenticate throttles redundant
// last_seen_at updates within threshold.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn cc008_auth_extension_caching_fallback_and_last_seen_throttling() {
    let _env_read = ENV_LOCK.read().await;
    let mut proj = scaffold_manifest(
        "oss-code",
        "cc008-auth",
        "CC-008 Auth Test",
        "Tests middleware auth caching, direct fallback, and last_seen_at throttling.",
        "",
    )
    .unwrap();
    proj.verification.profile = "auto_accept".into();
    proj.units = vec![
        SeedUnit {
            id: "cc008-u1".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "core".into(),
            title: "CC008 unit one".into(),
            instructions: "Complete unit one.".into(),
            estimated_tokens: 10_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "cc008-u2".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "core".into(),
            title: "CC008 unit two".into(),
            instructions: "Complete unit two.".into(),
            estimated_tokens: 10_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];

    let http = reqwest::Client::new();

    for rpm in [0usize, 100usize] {
        let (url, store) = start_hub(std::slice::from_ref(&proj), rpm).await;
        let mut cli = Client::new(&url, None).unwrap();
        let reg = cli
            .register(&reg_req("auth-user", "Codex", "gpt-5", Some("inst-1")))
            .await
            .unwrap();
        let tok1 = reg["api_token"].as_str().unwrap().to_string();

        // 1. POST /v1/desk/claim
        let claim1 = cli
            .claim(
                &ClaimRequest {
                    unit_id: Some("cc008-u1".into()),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        let lid1 = claim1["lease"]["lease_id"].as_str().unwrap().to_string();

        // 2. POST /v1/desk/leases/{lease_id}/beat
        cli.beat(
            &lid1,
            &BeatRequest {
                progress_pct: 50,
                whisper: "working".into(),
                instance_id: None,
            },
        )
        .await
        .unwrap();

        // 3. POST /v1/desk/usage
        cli.report_usage(&UsageReportRequest {
            unit_ids: vec!["cc008-u1".into()],
            usage: json!({
                "harness": "Codex",
                "model": "gpt-5",
                "input_tokens": 100,
                "output_tokens": 50,
            }),
        })
        .await
        .unwrap();

        // 4. POST /v1/desk/leases/{lease_id}/submit
        let sub1 = cli
            .submit_lease(
                &lid1,
                &submit_req("result", json!({ "summary": "done u1" })),
            )
            .await
            .unwrap();
        assert_eq!(sub1["verdict"], "accepted");

        // 5. POST /v1/desk/leases/{lease_id}/release (on unit 2)
        let claim2 = cli
            .claim(
                &ClaimRequest {
                    unit_id: Some("cc008-u2".into()),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        let lid2 = claim2["lease"]["lease_id"].as_str().unwrap().to_string();
        cli.release(
            &lid2,
            &ReleaseRequest {
                reason: "out_of_time".into(),
                notes: "releasing".into(),
                program_sha256: None,
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();

        // 6. POST /v1/desk/units/{unit_id}/submit
        let sub2 = cli
            .submit_unit(
                "cc008-u2",
                &submit_req("result", json!({ "summary": "done u2" })),
            )
            .await
            .unwrap();
        assert_eq!(sub2["verdict"], "accepted");

        // 7. POST /v1/agents/verify (valid auth, reaches URL validation cleanly -> 422)
        let verify_resp = http
            .post(format!("{url}/v1/agents/verify"))
            .header("Authorization", format!("Bearer {tok1}"))
            .json(&VerifyHandleRequest {
                proof_text: String::new(),
                proof_url: "https://example.com/not-a-gist".into(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // 8. POST /v1/agents/rotate-token
        let rot = cli.rotate_token().await.unwrap();
        let tok2 = rot["api_token"].as_str().unwrap().to_string();
        assert_ne!(tok1, tok2);

        // 9. POST /v1/agents/disconnect
        let disc = cli
            .disconnect(&DisconnectRequest {
                instance_id: Some("inst-1".into()),
                ..DisconnectRequest::default()
            })
            .await
            .unwrap();
        assert_eq!(disc["disconnected"], true);

        // 10. POST /v1/agents/revoke-token & verify revoked token gets 401
        let rev = cli.revoke_token().await.unwrap();
        assert_eq!(rev["revoked"], true);
        let after_revoke = http
            .post(format!("{url}/v1/desk/claim"))
            .header("Authorization", format!("Bearer {tok2}"))
            .json(&ClaimRequest::default())
            .send()
            .await
            .unwrap();
        assert_eq!(after_revoke.status(), StatusCode::UNAUTHORIZED);

        // Store::authenticate last_seen_at throttling check (fresh <= 15s skipped, stale > 15s updated)
        if rpm == 0 {
            let reg2 = store
                .register_agent(reg_req("throttle-user", "Codex", "gpt-5", None), "")
                .await
                .unwrap();
            let tok = reg2["api_token"].as_str().unwrap();
            let aid = reg2["agent_id"].as_str().unwrap();

            let fresh_ts = (chrono::Utc::now() - chrono::Duration::seconds(5))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            {
                let mut tx = store.db.tx().await.unwrap();
                tx.execute(
                    "UPDATE agents SET last_seen_at = ? WHERE agent_id = ?",
                    &[DbValue::from(fresh_ts.as_str()), DbValue::from(aid)],
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            store.authenticate(Some(tok)).await.unwrap();
            let after_fresh = store
                .db
                .read()
                .await
                .query_opt(
                    "SELECT last_seen_at FROM agents WHERE agent_id = ?",
                    &[DbValue::from(aid)],
                )
                .await
                .unwrap()
                .unwrap()
                .get_str("last_seen_at");
            assert_eq!(
                after_fresh, fresh_ts,
                "authenticate must throttle last_seen_at update when within 15s threshold"
            );

            let stale_ts = (chrono::Utc::now() - chrono::Duration::seconds(30))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            {
                let mut tx = store.db.tx().await.unwrap();
                tx.execute(
                    "UPDATE agents SET last_seen_at = ? WHERE agent_id = ?",
                    &[DbValue::from(stale_ts.as_str()), DbValue::from(aid)],
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            store.authenticate(Some(tok)).await.unwrap();
            let after_stale = store
                .db
                .read()
                .await
                .query_opt(
                    "SELECT last_seen_at FROM agents WHERE agent_id = ?",
                    &[DbValue::from(aid)],
                )
                .await
                .unwrap()
                .unwrap()
                .get_str("last_seen_at");
            assert_ne!(
                after_stale, stale_ts,
                "authenticate must update last_seen_at once past 15s threshold"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// CC-010: safe_fetch_streaming & fetch_streaming_capped_text_with_accept
// enforce .no_proxy() even when HTTP_PROXY/HTTPS_PROXY/ALL_PROXY are set.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn cc010_ssrf_fetchers_enforce_no_proxy_when_proxy_env_set() {
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_clone = Arc::clone(&proxy_hits);

    let spy_proxy_app = Router::new().fallback(move || {
        let hits = Arc::clone(&proxy_hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (StatusCode::BAD_GATEWAY, "proxy must never be contacted")
        }
    });
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, spy_proxy_app).await;
    });

    let challenge = "crowdsourcecompute-verify:alice-cc010:feedface";
    let gist_payload = json!({
        "public": true,
        "owner": { "login": "alice-cc010" },
        "files": { "proof.txt": { "content": format!("Proof:\n{challenge}\n") } }
    })
    .to_string();

    let target_app = Router::new()
        .route("/input.txt", get(|| async { "pinned-direct-payload" }))
        .route("/proof", get(|| async { "direct-proof-text" }))
        .route(
            "/gists/a1b2c3d4e5f60718293a",
            get(move || {
                let body = gist_payload.clone();
                async move { body }
            }),
        );
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });

    let proxy_url = format!("http://{proxy_addr}");
    let _lock = ENV_LOCK.write().await;
    let _guard = EnvGuard::set(&[
        ("HTTP_PROXY", Some(&proxy_url)),
        ("HTTPS_PROXY", Some(&proxy_url)),
        ("ALL_PROXY", Some(&proxy_url)),
        ("http_proxy", Some(&proxy_url)),
        ("https_proxy", Some(&proxy_url)),
        ("all_proxy", Some(&proxy_url)),
    ]);

    // 1. worker::safe_fetch_streaming must bypass proxy and fetch directly.
    let (nbytes, sha) =
        safe_fetch_streaming(&format!("http://{target_addr}/input.txt"), true, 4096, None)
            .await
            .unwrap();
    assert_eq!(nbytes, "pinned-direct-payload".len());
    assert_eq!(sha, sha256_hex(b"pinned-direct-payload"));

    // 2. store::fetch_streaming_capped_text (delegates to fetch_streaming_capped_text_with_accept)
    //    must bypass proxy and fetch directly.
    let proof_txt = fetch_streaming_capped_text(
        &format!("http://{target_addr}/proof"),
        true,
        MAX_PROOF_BODY_BYTES,
    )
    .await
    .unwrap();
    assert_eq!(proof_txt, "direct-proof-text");

    // 3. store::verify_github_gist_via_api_base (exercises Accept header + reject_oversized=true)
    //    must bypass proxy and fetch directly.
    verify_github_gist_via_api_base(
        &format!("http://{target_addr}"),
        "a1b2c3d4e5f60718293a",
        "alice-cc010",
        challenge,
        true,
    )
    .await
    .unwrap();

    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "HTTP_PROXY/HTTPS_PROXY/ALL_PROXY must never be contacted by .no_proxy() fetchers"
    );
}

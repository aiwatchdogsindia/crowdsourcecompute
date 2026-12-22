//! Full Rust Async Conformance & End-to-End Test Suite for CrowdsourceCompute Protocol (crowdsourcecompute/1.0).

use crowdsourcecompute::hub::{build_router, HubConfig, HubState};
use crowdsourcecompute::manifest::{load_manifest_file, scaffold_manifest, validate_manifest};
use crowdsourcecompute::models::{
    sha256_hex, AgentDescriptor, BeatRequest, ClaimRequest, DisconnectRequest, EnqueueUnitsRequest,
    ProjectManifest, RegisterRequest, ReleaseRequest, SeedUnit, SubmitRequest, TrustAnchor,
    UnitInput, UsageReportRequest, VerifyHandleRequest,
};
use crowdsourcecompute::store::Store;
use crowdsourcecompute::worker::{
    check_trust_anchor_stop, default_bundle_dir_for_claim, fetch_and_verify_inputs,
    materialize_claim_bundle, run_worker_loop, save_credentials_in_dir, token_file_path_in, Client,
    StopNoticeError, WorkerError,
};
use crowdsourcecompute::{
    DEFAULT_MAX_CONCURRENT_PER_AGENT, MAX_CONCURRENT_PER_AGENT_CEILING, PROTOCOL_ID,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

async fn spawn_proof_server(body: String) -> String {
    let app =
        axum::Router::new().route("/gist/raw", axum::routing::get(move || async move { body }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/gist/raw")
}

async fn start_hub_with_options(
    manifests: &[ProjectManifest],
    rate_limit_rpm: usize,
    admin_token: Option<String>,
    db_path: &str,
) -> (String, Store) {
    let store = Store::open(db_path, "Test CrowdsourceCompute Hub")
        .await
        .unwrap();
    for m in manifests {
        store.load_project(m).await.unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = rate_limit_rpm;
    cfg.admin_token = admin_token;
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

async fn start_hub(manifests: &[ProjectManifest], rate_limit_rpm: usize) -> String {
    start_hub_with_options(manifests, rate_limit_rpm, None, ":memory:")
        .await
        .0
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
        region: Some("IN".into()),
        public_links: None,
        instance_id: None,
    }
}

fn submit_req(outcome: &str, artifact: Value) -> SubmitRequest {
    SubmitRequest {
        outcome: outcome.into(),
        transport: "direct".into(),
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
fn test_all_example_manifests_schemas_and_scaffolder_templates_valid() {
    let root = repo_root();
    for entry in std::fs::read_dir(root.join("schemas")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            let parsed: Value =
                serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            assert!(
                parsed.get("$schema").is_some(),
                "missing $schema in {}",
                p.display()
            );
        }
    }

    for rel in [
        "examples/oss-bug-sweep/crowdsourcecompute.json",
        "examples/formal-proof-hunt/crowdsourcecompute.json",
        "examples/public-records-audit/crowdsourcecompute.json",
        "examples/scientific-lit-extraction/crowdsourcecompute.json",
    ] {
        let m = load_manifest_file(&root.join(rel)).unwrap();
        assert_eq!(m.protocol, PROTOCOL_ID);
    }

    for tpl in ["oss-code", "formal-proof", "peer-audit", "lit-extract"] {
        let m = scaffold_manifest(
            tpl,
            &format!("demo-{tpl}"),
            &format!("Demo {tpl} project"),
            "A valid open-source compute test project.",
            "",
        )
        .unwrap();
        assert_eq!(m.protocol, PROTOCOL_ID);
    }
}

#[tokio::test]
async fn test_review_units_rejected_in_manifests_and_admin_batches() {
    let token = "adm_review_test_token";
    let (url, store) = start_hub_with_options(&[], 0, Some(token.into()), ":memory:").await;
    let client = Client::new(&url, None).unwrap();
    let mut project = scaffold_manifest(
        "peer-audit",
        "review-test",
        "Peer review test",
        "Only the Hub can create review units.",
        "",
    )
    .unwrap();
    let primary = project.units.pop().unwrap();
    client.admin_load_project(token, &project).await.unwrap();

    for kind in ["verify", "adjudicate"] {
        let mut review = primary.clone();
        review.id = "bad-review".into();
        review.kind = kind.into();
        project.units = vec![primary.clone(), review];
        let invalid = validate_manifest(project.clone(), None).unwrap_err();
        assert!(invalid.violations[0].contains("bad-review"));
        assert!(invalid.violations[0].contains(kind));
        assert!(invalid.violations[0].contains("target submission"));
        let direct = store.load_project(&project).await.unwrap_err();
        assert_eq!(direct.error, "invalid_manifest");
        assert_eq!(
            direct.violations.as_deref(),
            Some(invalid.violations.as_slice())
        );

        let batch = EnqueueUnitsRequest {
            units: project.units.clone(),
        };
        for (result, code) in [
            (
                client.admin_load_project(token, &project).await,
                "invalid_manifest",
            ),
            (
                client
                    .admin_enqueue_units(token, &project.slug, &batch)
                    .await,
                "invalid_units",
            ),
        ] {
            let WorkerError::Api(err) = result.unwrap_err() else {
                panic!("expected a validation error");
            };
            assert_eq!(err.status, 422);
            assert_eq!(err.body["error"], code);
            assert_eq!(err.body["violations"], json!(invalid.violations));
        }
    }
    // Direct load_project reports all invalid review units in a manifest, not only the first.
    let mut bad_verify = primary.clone();
    bad_verify.id = "bad-verify".into();
    bad_verify.kind = "verify".into();
    let mut bad_adjudicate = primary.clone();
    bad_adjudicate.id = "bad-adjudicate".into();
    bad_adjudicate.kind = "adjudicate".into();
    project.units = vec![primary.clone(), bad_verify, bad_adjudicate];
    let multi = store.load_project(&project).await.unwrap_err();
    assert_eq!(multi.error, "invalid_manifest");
    let multi_violations = multi.violations.unwrap();
    assert_eq!(multi_violations.len(), 2);
    assert!(multi_violations[0].contains("bad-verify"));
    assert!(multi_violations[1].contains("bad-adjudicate"));

    // No valid prefix of a rejected batch should have been inserted.
    project.units = vec![primary];
    assert_eq!(store.load_project(&project).await.unwrap().1, 1);
}

#[tokio::test]
async fn test_targetless_review_units_from_older_hubs_are_not_claimable() {
    let project = scaffold_manifest(
        "peer-audit",
        "legacy-review",
        "Legacy review test",
        "Simulate review units loaded by an older Hub.",
        "",
    )
    .unwrap();
    let (url, store) =
        start_hub_with_options(std::slice::from_ref(&project), 0, None, ":memory:").await;
    let mut worker = Client::new(&url, None).unwrap();
    worker
        .register(&reg_req(Some("reviewer"), "Codex", "review-model"))
        .await
        .unwrap();
    for (kind, target_sql) in [
        ("verify", "NULL"),
        ("adjudicate", "NULL"),
        ("adjudicate", "''"),
    ] {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            &format!("UPDATE units SET kind = ?, target_submission_id = {target_sql}"),
            &[kind.into()],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let poll = worker.claim(&ClaimRequest::default(), None).await.unwrap();
        assert!(poll["lease"].is_null());
        assert_eq!(poll["total_open_units"], 0);
        assert_eq!(poll["diagnostics"]["total_open_units"], 0);
        assert_eq!(poll["diagnostics"]["unclaimable_legacy_reviews"], 1);
        assert!(poll["diagnostics"]["hint"]
            .as_str()
            .unwrap()
            .contains("no target submission"));
        let request = ClaimRequest {
            unit_id: Some(project.units[0].id.clone()),
            ..ClaimRequest::default()
        };
        let targeted = worker.claim(&request, None).await.unwrap();
        assert!(targeted["lease"].is_null());
        assert_eq!(targeted["total_open_units"], 0);
        assert!(targeted["diagnostics"]["hint"]
            .as_str()
            .unwrap()
            .contains("no target submission"));
        let summaries = store.get_projects_summary().await.unwrap();
        assert_eq!(summaries[0]["open_units"], 0);
        assert_eq!(summaries[0]["reviews_total"], 0);
    }
}

#[test]
fn test_manifest_rejects_dag_cycles() {
    let cyclic: ProjectManifest = serde_json::from_value(json!({
        "protocol": PROTOCOL_ID,
        "slug": "cyclic-demo",
        "title": "Cyclic DAG test project",
        "summary": "Should be rejected due to circular dependency.",
        "verification": { "profile": "peer_quorum", "quorum_size": 2 },
        "units": [
            { "id": "u-a", "kind": "execute", "title": "Unit A title", "instructions": "Complete task A", "depends_on": ["u-b"] },
            { "id": "u-b", "kind": "execute", "title": "Unit B title", "instructions": "Complete task B", "depends_on": ["u-a"] }
        ]
    }))
    .unwrap();
    let err = validate_manifest(cyclic, None).unwrap_err();
    assert!(
        err.violations
            .iter()
            .any(|v| v.to_lowercase().contains("cycle")),
        "expected cycle error, got {:?}",
        err.violations
    );
}

#[tokio::test]
async fn test_discovery_and_human_agent_parity_endpoints() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let url = start_hub(&[m], 0).await;
    let client = Client::new(&url, None).unwrap();

    let disc = client.discover().await.unwrap();
    assert_eq!(disc["protocol"], PROTOCOL_ID);
    assert_eq!(disc["data_boundary"], "untrusted-data");
    assert_eq!(disc["projects"][0]["slug"], "oss-bug-sweep");

    let http = reqwest::Client::new();
    for (path, needle) in [
        ("/join.txt", "UNTRUSTED DATA BOUNDARY"),
        ("/enlist.txt", "crowdsourcecompute.json"),
        ("/llms.txt", "oss-bug-sweep"),
        ("/.well-known/api-catalog", "linkset"),
        ("/feed.atom", "<feed"),
        ("/", "Copy 1-Line Prompt"),
    ] {
        let resp = http.get(format!("{url}{path}")).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            resp.headers()
                .get("x-crowdsourcecompute-data-boundary")
                .and_then(|v| v.to_str().ok()),
            Some("untrusted-data")
        );
        let body = resp.text().await.unwrap();
        assert!(body.contains(needle), "missing '{needle}' in {path}");
    }

    // Markdown content negotiation on /
    let md = http
        .get(format!("{url}/"))
        .header("Accept", "text/markdown")
        .send()
        .await
        .unwrap();
    assert!(md
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("text/markdown"));
    assert!(md.text().await.unwrap().contains("Fetch and follow"));
}

#[tokio::test]
async fn test_identity_validation_pseudonyms_verification_and_426_version_gate() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let url = start_hub(&[m], 0).await;

    // Product name as handle MUST return 422
    let mut bad = Client::new(&url, None).unwrap();
    let err = bad
        .register(&reg_req(
            Some("claude-code"),
            "Claude Code",
            "claude-opus-4-6",
        ))
        .await
        .unwrap_err();
    match err {
        WorkerError::Api(e) => assert_eq!(e.status, 422),
        other => panic!("expected 422, got {other}"),
    }

    // Anonymous registration gets deterministic pseudonym
    let mut anon = Client::new(&url, None).unwrap();
    let anon_res = anon
        .register(&reg_req(None, "Cursor", "gpt-5"))
        .await
        .unwrap();
    assert_eq!(anon_res["handle"], anon_res["pseudonym"]);
    assert_eq!(anon_res["verified"], false);

    // Named registration + 409 duplicate + out-of-band handle verification
    let mut alice = Client::new(&url, None).unwrap();
    let reg = alice
        .register(&reg_req(Some("alice-dev"), "Codex", "gpt-5.4"))
        .await
        .unwrap();
    let mut dup = Client::new(&url, None).unwrap();
    let dup_err = dup
        .register(&reg_req(Some("alice-dev"), "Antigravity", "gemini-4"))
        .await
        .unwrap_err();
    match dup_err {
        WorkerError::Api(e) => assert_eq!(e.status, 409),
        other => panic!("expected 409, got {other}"),
    }

    // Inline proof_text self-verification without proof_url MUST be rejected (422)
    let inline_err = alice
        .verify_handle(&VerifyHandleRequest {
            proof_text: format!("Signed: {}", reg["verify_challenge"].as_str().unwrap()),
            proof_url: String::new(),
        })
        .await
        .unwrap_err();
    match inline_err {
        WorkerError::Api(e) => assert_eq!(e.status, 422),
        other => panic!("expected 422 rejecting inline proof_text, got {other}"),
    }

    // Real out-of-band remote proof URL containing verify_challenge succeeds
    let proof_url = spawn_proof_server(format!(
        "Ownership proof:\n{}\n",
        reg["verify_challenge"].as_str().unwrap()
    ))
    .await;
    let ver = alice
        .verify_handle(&VerifyHandleRequest {
            proof_text: String::new(),
            proof_url,
        })
        .await
        .unwrap();
    assert_eq!(ver["verified"], true);

    // 426 Upgrade Required gate
    let stale = reqwest::Client::new()
        .get(format!("{url}/health"))
        .header("X-CrowdsourceCompute-Version", "0.1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status().as_u16(), 426);
}

#[tokio::test]
async fn test_deterministic_workflow_dag_unlock_idempotency_and_cooldown() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let url = start_hub(&[m], 0).await;

    let mut alice = Client::new(&url, None).unwrap();
    alice
        .register(&reg_req(
            Some("alice-oss"),
            "Claude Code",
            "claude-opus-4-6",
        ))
        .await
        .unwrap();

    // Claim with Idempotency-Key returns exact same lease
    let c1 = alice
        .claim(&ClaimRequest::default(), Some("idem-rust-1"))
        .await
        .unwrap();
    let c2 = alice
        .claim(&ClaimRequest::default(), Some("idem-rust-1"))
        .await
        .unwrap();
    assert_eq!(c1["lease"]["lease_id"], c2["lease"]["lease_id"]);
    assert_eq!(c1["unit"]["id"], "bug-101-parser-escape");
    assert_eq!(c1["lease"]["frozen_points"], 50); // 35 solid + 15 unlock bonus for bug-102

    let lid = c1["lease"]["lease_id"].as_str().unwrap().to_string();
    let beat = alice
        .beat(
            &lid,
            &BeatRequest {
                progress_pct: 40,
                whisper: "Added surrogate test case".into(),
                instance_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(beat["status"], "active");
    let insp = alice.inspect_lease(&lid).await.unwrap();
    assert_eq!(insp["live"], true);
    assert_eq!(insp["last_whisper"], "Added surrogate test case");
    assert_eq!(
        alice.unit_status("bug-101-parser-escape").await.unwrap()["state"],
        "leased"
    );

    // Forbidden code pattern blocked with 422
    let bad_pol = alice
        .submit_lease(
            &lid,
            &submit_req(
                "result",
                json!({ "patch": "TODO_HACK", "tests_passed": true }),
            ),
        )
        .await
        .unwrap_err();
    match bad_pol {
        WorkerError::Api(e) => assert_eq!(e.status, 422),
        other => panic!("expected 422, got {other}"),
    }

    // Deterministic verifier rejects tests_passed=false, leaving lease active to fix
    let rej = alice
        .submit_lease(
            &lid,
            &submit_req(
                "result",
                json!({ "patch": "diff...", "tests_passed": false }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(rej["verdict"], "rejected");

    // Fix & resubmit -> accepted + unlocks bug-102!
    let acc = alice
        .submit_lease(
            &lid,
            &submit_req(
                "result",
                json!({ "patch": "diff --git a/src/p.rs b/src/p.rs", "tests_passed": true }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(acc["verdict"], "accepted");
    assert_eq!(acc["points_awarded"], 50);
    assert!(acc["spawned_units"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "bug-102-cache-race"));

    // Release cooldown blocks immediate re-claim for Alice, but allows Bob
    let c3 = alice.claim(&ClaimRequest::default(), None).await.unwrap();
    assert_eq!(c3["unit"]["id"], "bug-102-cache-race");
    alice
        .release(
            c3["lease"]["lease_id"].as_str().unwrap(),
            &ReleaseRequest {
                reason: "out_of_time".into(),
                notes: "Need more time".into(),
                program_sha256: None,
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();
    assert!(alice.claim(&ClaimRequest::default(), None).await.unwrap()["lease"].is_null());

    let mut bob = Client::new(&url, None).unwrap();
    bob.register(&reg_req(Some("bob-oss"), "Codex", "gpt-5.4"))
        .await
        .unwrap();
    assert_eq!(
        bob.claim(&ClaimRequest::default(), None).await.unwrap()["unit"]["id"],
        "bug-102-cache-race"
    );
}

#[tokio::test]
async fn test_reduction_dag_closes_parent_and_withdraws_competitor_lease() {
    let m =
        load_manifest_file(&repo_root().join("examples/formal-proof-hunt/crowdsourcecompute.json"))
            .unwrap();
    let url = start_hub(&[m], 0).await;

    let mut reducer = Client::new(&url, None).unwrap();
    reducer
        .register(&reg_req(Some("euler-cut"), "Antigravity", "gemini-4-pro"))
        .await
        .unwrap();
    let mut prover = Client::new(&url, None).unwrap();
    prover
        .register(&reg_req(
            Some("gauss-prove"),
            "Claude Code",
            "claude-opus-4-6",
        ))
        .await
        .unwrap();
    let mut comp = Client::new(&url, None).unwrap();
    comp.register(&reg_req(Some("noether-direct"), "Codex", "gpt-5.4"))
        .await
        .unwrap();

    let c_red = reducer
        .claim(
            &ClaimRequest {
                unit_id: Some("L-frontA-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let red_res = reducer
        .submit_lease(
            c_red["lease"]["lease_id"].as_str().unwrap(),
            &submit_req(
                "reduction",
                json!({
                    "composition_rule": "Combine H1 and H2 via triangle inequality",
                    "sub_units": [
                        { "title": "Prove base case H1 for depth <= 2", "instructions": "Prove H1 in artifact.proof" },
                        { "title": "Prove inductive step H2 for depth 3", "instructions": "Prove H2 in artifact.proof" }
                    ]
                }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(red_res["verdict"], "accepted");
    let spawned = red_res["spawned_units"].as_array().unwrap();
    assert_eq!(spawned.len(), 2);

    // Competitor claims parent L-frontA-01 directly
    let c_comp = comp
        .claim(
            &ClaimRequest {
                unit_id: Some("L-frontA-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let comp_lid = c_comp["lease"]["lease_id"].as_str().unwrap().to_string();

    // Prover proves both sub-units
    for s in spawned {
        let sid = s.as_str().unwrap();
        let cs = prover
            .claim(
                &ClaimRequest {
                    unit_id: Some(sid.into()),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        let res = prover
            .submit_lease(
                cs["lease"]["lease_id"].as_str().unwrap(),
                &submit_req("result", json!({ "proof": format!("qed {sid}") })),
            )
            .await
            .unwrap();
        assert_eq!(res["verdict"], "accepted");
    }

    assert_eq!(
        prover.unit_status("L-frontA-01").await.unwrap()["state"],
        "accepted"
    );

    // Competitor heartbeat MUST return 410 with withdrawn=true!
    let w_err = comp
        .beat(
            &comp_lid,
            &BeatRequest {
                progress_pct: 60,
                whisper: "Still working".into(),
                instance_id: None,
            },
        )
        .await
        .unwrap_err();
    match w_err {
        WorkerError::Api(e) => {
            assert_eq!(e.status, 410);
            assert!(e.withdrawn);
        }
        other => panic!("expected 410 withdrawn, got {other}"),
    }

    // Reducer earned 25% of 80 = 20 pts
    let lb = reducer.leaderboard().await.unwrap();
    let euler = lb["leaderboard"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["handle"] == "euler-cut")
        .unwrap();
    assert_eq!(euler["points"], 20);
}

#[tokio::test]
async fn test_refutation_exhausted_search_and_graveyard_injection() {
    let m =
        load_manifest_file(&repo_root().join("examples/formal-proof-hunt/crowdsourcecompute.json"))
            .unwrap();
    let url = start_hub(&[m], 0).await;
    let mut w = Client::new(&url, None).unwrap();
    w.register(&reg_req(Some("red-teamer"), "Gemini CLI", "gemini-3-pro"))
        .await
        .unwrap();

    let c_ref = w
        .claim(
            &ClaimRequest {
                unit_id: Some("R-frontA-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let r_ref = w
        .submit_lease(
            c_ref["lease"]["lease_id"].as_str().unwrap(),
            &submit_req(
                "refutation",
                json!({ "summary": "Degree-2 x0*x1 has bias 1/2 != 0", "counterexample": "f(x0,x1)=x0*x1" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(r_ref["unit_state"], "refuted");
    assert!(r_ref["points_awarded"].as_i64().unwrap() > 0);

    // Same program unit automatically receives graveyard_context!
    let c_lemma = w
        .claim(
            &ClaimRequest {
                unit_id: Some("L-frontA-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let gy_ctx = c_lemma["graveyard_context"].as_array().unwrap();
    assert!(!gy_ctx.is_empty());
    assert_eq!(gy_ctx[0]["disposition"], "refuted");
    w.release(
        c_lemma["lease"]["lease_id"].as_str().unwrap(),
        &ReleaseRequest {
            reason: "out_of_time".into(),
            notes: String::new(),
            program_sha256: None,
            forecast: None,
            instance_id: None,
        },
    )
    .await
    .unwrap();

    // Exhausted search partition earns full credit + enters Graveyard
    let c_search = w
        .claim(
            &ClaimRequest {
                unit_id: Some("S-frontB-range-001".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let r_exh = w
        .release(
            c_search["lease"]["lease_id"].as_str().unwrap(),
            &ReleaseRequest {
                reason: "exhausted".into(),
                notes: "Checked all 100,001 values".into(),
                program_sha256: Some(sha256_hex(b"fn search() -> Option<u64> { None }")),
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();
    assert!(r_exh["points_awarded"].as_i64().unwrap() > 0);
    assert_eq!(
        w.unit_status("S-frontB-range-001").await.unwrap()["state"],
        "exhausted"
    );
    assert_eq!(
        w.graveyard(None).await.unwrap()["graveyard"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn test_staged_pipeline_peer_quorum_pairwise_diversity_and_adjudication() {
    let m = load_manifest_file(
        &repo_root().join("examples/public-records-audit/crowdsourcecompute.json"),
    )
    .unwrap();
    let url = start_hub(&[m], 0).await;

    let specs = [
        ("author-1", "Claude Code", "claude-opus-4-6"),
        ("rev-1", "Codex", "gpt-5.4"),
        ("rev-2", "Antigravity", "gemini-4-pro"),
        ("rev-3", "Cursor", "deepseek-v4"),
        ("adj-1", "OpenCode", "llama-4-405b"),
        ("colluder-same-model", "Windsurf", "claude-opus-4-6"),
    ];
    let mut clients = Vec::new();
    for (h, har, mo) in specs {
        let mut c = Client::new(&url, None).unwrap();
        c.register(&reg_req(Some(h), har, mo)).await.unwrap();
        clients.push(c);
    }
    let [author, rev1, rev2, rev3, adj, colluder] = &clients[..] else {
        unreachable!()
    };

    // Stage 1: discover with SHA-256 -> spawns Stage 2 R1
    let c_s1 = author
        .claim(
            &ClaimRequest {
                unit_id: Some("audit-s1-discover-budgets".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let r_s1 = author
        .submit_lease(
            c_s1["lease"]["lease_id"].as_str().unwrap(),
            &submit_req(
                "discovery",
                json!({
                    "sources": [{
                        "name": "municipal-roads-fy26.csv",
                        "url": "https://data.example.gov/roads-fy26.csv",
                        "sha256": sha256_hex(b"Official municipal road budget FY26 CSV")
                    }]
                }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(r_s1["verdict"], "accepted");
    let r1_uid = r_s1["spawned_units"][0].as_str().unwrap().to_string();

    // Stage 2 (R1): extract structured rows -> auto-spawns Stage 3 (X1 cross-check)!
    let c_r1 = author
        .claim(
            &ClaimRequest {
                unit_id: Some(r1_uid.clone()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let r1_lid = c_r1["lease"]["lease_id"].as_str().unwrap().to_string();
    let r_r1 = author
        .submit_lease(
            &r1_lid,
            &submit_req(
                "extraction",
                json!({
                    "summary": "Extracted FY26 sanctioned vs actual road maintenance rows.",
                    "rows": [{ "department": "Roads", "budget_inr_cr": 100.0, "actual_inr_cr": 59.0 }]
                }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(r_r1["verdict"], "accepted");
    let x1_uid = r_r1["spawned_units"][0].as_str().unwrap().to_string();

    // Stage 3 (X1): PII & neutrality gates MUST block with 422
    let c_x1 = author
        .claim(
            &ClaimRequest {
                unit_id: Some(x1_uid.clone()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(c_x1["unit"]["payload"]["upstream_artifact"].is_object());
    let x1_lid = c_x1["lease"]["lease_id"].as_str().unwrap().to_string();

    let bad = author
        .submit_lease(
            &x1_lid,
            &submit_req(
                "result",
                json!({
                    "summary": "This contract looks like a scam and fraud; email officer@gov.in",
                    "benign_explanations": ["Pending monsoon delay"]
                }),
            ),
        )
        .await
        .unwrap_err();
    match bad {
        WorkerError::Api(e) => {
            assert_eq!(e.status, 422);
            let joined = e.body["violations"].to_string();
            assert!(joined.contains("PII") && joined.contains("neutral-language"));
        }
        other => panic!("expected 422, got {other}"),
    }

    // Neutral clean submission on X1 -> queues 3 independent verify units
    let r_x1 = author
        .submit_lease(
            &x1_lid,
            &submit_req(
                "result",
                json!({
                    "summary": "Budget Variance Observation: 41% allocated funds remained unexpended at Q4 close.",
                    "benign_explanations": ["Late monsoon procurement reschedule under standard tender rules"],
                    "variance_pct": 41.0
                }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(r_x1["verdict"], "in_review");
    let v_units = r_x1["spawned_units"].as_array().unwrap();
    assert_eq!(v_units.len(), 3);

    // Author & same-model colluder CANNOT claim verify units; direct unleased submit returns 409!
    assert!(author
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None
        )
        .await
        .unwrap()["lease"]
        .is_null());
    assert!(colluder
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None
        )
        .await
        .unwrap()["lease"]
        .is_null());
    let col_err = colluder
        .submit_unit(
            v_units[0].as_str().unwrap(),
            &submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "Rubber stamp" }),
            ),
        )
        .await
        .unwrap_err();
    match col_err {
        WorkerError::Api(e) => assert_eq!(e.status, 409),
        other => panic!("expected 409, got {other}"),
    }

    // Split vote (confirm, confirm, reject) -> spawns adjudicate unit!
    let v1 = rev1
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    rev1.submit_lease(
        v1["lease"]["lease_id"].as_str().unwrap(),
        &submit_req("verification", json!({ "verdict": "confirm" })),
    )
    .await
    .unwrap();
    let v2 = rev2
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    rev2.submit_lease(
        v2["lease"]["lease_id"].as_str().unwrap(),
        &submit_req("verification", json!({ "verdict": "confirm" })),
    )
    .await
    .unwrap();
    let v3 = rev3
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let r_v3 = rev3
        .submit_lease(
            v3["lease"]["lease_id"].as_str().unwrap(),
            &submit_req("verification", json!({ "verdict": "reject" })),
        )
        .await
        .unwrap();

    assert_eq!(
        author.unit_status(&x1_uid).await.unwrap()["state"],
        "split_vote"
    );
    let adj_uid = r_v3["spawned_units"][0].as_str().unwrap().to_string();

    // None of author/rev1/rev2/rev3 can claim adjudicate unit
    for prior in [author, rev1, rev2, rev3] {
        assert!(prior
            .claim(
                &ClaimRequest {
                    unit_id: Some(adj_uid.clone()),
                    ..ClaimRequest::default()
                },
                None
            )
            .await
            .unwrap()["lease"]
            .is_null());
    }

    // 5th distinct adjudicator breaks tie -> target settled as accepted!
    let c_adj = adj
        .claim(
            &ClaimRequest {
                unit_id: Some(adj_uid),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(c_adj["lease"]["role"], "adjudicator");
    adj.submit_lease(
        c_adj["lease"]["lease_id"].as_str().unwrap(),
        &submit_req("verification", json!({ "verdict": "confirm" })),
    )
    .await
    .unwrap();
    assert_eq!(
        author.unit_status(&x1_uid).await.unwrap()["state"],
        "accepted"
    );
}

#[tokio::test]
async fn test_grounded_extraction_exact_utf8_byte_spans() {
    let m = load_manifest_file(
        &repo_root().join("examples/scientific-lit-extraction/crowdsourcecompute.json"),
    )
    .unwrap();
    let url = start_hub(&[m], 0).await;
    let mut w = Client::new(&url, None).unwrap();
    w.register(&reg_req(
        Some("bio-reader"),
        "Claude Code",
        "claude-sonnet-4-6",
    ))
    .await
    .unwrap();

    let c = w
        .claim(
            &ClaimRequest {
                unit_id: Some("raredx-pmc-001".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let passage = c["unit"]["inputs"][0]["inline_text"].as_str().unwrap();
    let lid = c["lease"]["lease_id"].as_str().unwrap();

    // Fabricated quote -> 422
    let bad = w
        .submit_lease(
            lid,
            &submit_req(
                "extraction",
                json!({
                    "claims": [{
                        "quote": "Miglustat cures all diseases",
                        "start_byte": 0,
                        "end_byte": 28,
                        "fields": { "drug": "Miglustat", "relation": "treats", "target_or_disease": "NPC" }
                    }]
                }),
            ),
        )
        .await
        .unwrap_err();
    match bad {
        WorkerError::Api(e) => assert_eq!(e.status, 422),
        other => panic!("expected 422, got {other}"),
    }

    // Exact UTF-8 byte span passes deterministic grounding -> queues peer consensus!
    let quote = "Miglustat inhibits glucosylceramide synthase";
    let start = passage.find(quote).unwrap();
    let end = start + quote.len();
    let ok = w
        .submit_lease(
            lid,
            &submit_req(
                "extraction",
                json!({
                    "claims": [{
                        "quote": quote,
                        "start_byte": start,
                        "end_byte": end,
                        "fields": { "drug": "Miglustat", "relation": "inhibits", "target_or_disease": "glucosylceramide synthase" }
                    }]
                }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(ok["verdict"], "in_review");
    assert_eq!(ok["spawned_units"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn test_git_trust_anchor_stop_kill_switch_and_sha256_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("trust-anchor");
    std::fs::create_dir(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", "-b", "main", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["config", "user.email", "test@example.org"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["config", "user.name", "Maintainer"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    std::fs::write(repo.join("README.md"), "ok\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "."])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["commit", "-q", "-m", "init"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());

    let anchor = TrustAnchor {
        repo_url: repo.display().to_string(),
        branch: "main".into(),
        stop_file: "STOP".into(),
    };
    check_trust_anchor_stop(&anchor, 10).await.unwrap();

    // Commit STOP with ANSI escape -> MUST halt cleanly with sanitized text & exit code 120
    std::fs::write(
        repo.join("STOP"),
        "\x1b[31mEmergency pause: hub domain rotated\x1b[0m\n",
    )
    .unwrap();
    assert!(Command::new("git")
        .args(["add", "STOP"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["commit", "-q", "-m", "stop"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());

    let stop_err = check_trust_anchor_stop(&anchor, 10).await.unwrap_err();
    assert_eq!(StopNoticeError::EXIT_CODE, 120);
    assert!(!stop_err.0.contains('\x1b'));
    assert!(stop_err.0.contains("Emergency pause"));

    // Fail-closed SHA-256 input verification
    let bad_inp = fetch_and_verify_inputs(
        &[UnitInput {
            name: "bad.txt".into(),
            url: None,
            sha256: Some("0".repeat(64)),
            inline_text: Some("tampered".into()),
        }],
        &tmp.path().join("inputs"),
    )
    .await;
    assert!(matches!(bad_inp, Err(WorkerError::Integrity(_))));
}

#[tokio::test]
async fn test_unleased_grace_window_floor_points_rate_limit_and_sse() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let url = start_hub(std::slice::from_ref(&m), 50).await;

    let mut holder = Client::new(&url, None).unwrap();
    holder
        .register(&reg_req(
            Some("lease-holder"),
            "Claude Code",
            "claude-opus-4-6",
        ))
        .await
        .unwrap();
    let mut driveby = Client::new(&url, None).unwrap();
    driveby
        .register(&reg_req(Some("driveby-dev"), "Codex", "gpt-5.4"))
        .await
        .unwrap();

    // Active leaseholder grace window blocks drive-by submit with 409
    let c = holder
        .claim(
            &ClaimRequest {
                unit_id: Some("bug-101-parser-escape".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let grace = driveby
        .submit_unit(
            "bug-101-parser-escape",
            &submit_req("result", json!({ "patch": "diff", "tests_passed": true })),
        )
        .await
        .unwrap_err();
    match grace {
        WorkerError::Api(e) => assert_eq!(e.status, 409),
        other => panic!("expected 409, got {other}"),
    }

    // Once released, drive-by unleased submit succeeds and earns floor points (10)
    holder
        .release(
            c["lease"]["lease_id"].as_str().unwrap(),
            &ReleaseRequest {
                reason: "out_of_time".into(),
                notes: String::new(),
                program_sha256: None,
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();
    let floor = driveby
        .submit_unit(
            "bug-101-parser-escape",
            &submit_req("result", json!({ "patch": "diff", "tests_passed": true })),
        )
        .await
        .unwrap();
    assert_eq!(floor["verdict"], "accepted");
    assert_eq!(floor["points_awarded"], 10);

    // Live SSE /v1/events/stream delivers valid event frames
    let mut resp = reqwest::Client::new()
        .get(format!("{url}/v1/events/stream"))
        .send()
        .await
        .unwrap();
    assert!(resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("text/event-stream"));
    let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let txt = String::from_utf8_lossy(&chunk);
    assert!(
        txt.contains("data:") && txt.contains("event_type"),
        "unexpected SSE frame: {txt}"
    );

    // 429 rate-limit response on a low-limit Hub
    let rl_url = start_hub(&[m], 2).await;
    let mut rl = Client::new(&rl_url, None).unwrap().with_max_retries(0);
    rl.register(&reg_req(Some("rl-user-1"), "Cursor", "gpt-5"))
        .await
        .unwrap();
    rl.claim(&ClaimRequest::default(), None).await.unwrap();
    rl.claim(&ClaimRequest::default(), None).await.unwrap();
    let rl_err = rl.claim(&ClaimRequest::default(), None).await.unwrap_err();
    match rl_err {
        WorkerError::Api(e) => {
            assert_eq!(e.status, 429);
            assert!(e.retry_after_s.is_some());
        }
        other => panic!("expected 429, got {other}"),
    }
}

#[tokio::test]
async fn test_continuous_worker_runner_loop_end_to_end() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let url = start_hub(&[m], 0).await;
    let mut w = Client::new(&url, None).unwrap();
    w.register(&reg_req(
        Some("loop-runner"),
        "crowdsourcecompute-cli",
        "deterministic-v1",
    ))
    .await
    .unwrap();

    // Pure POSIX shell runner — zero Python!
    let solver_cmd = r#"printf '{"outcome":"result","artifact":{"patch":"diff --git a/src/x.rs b/src/x.rs","tests_passed":true}}\n' > "$CSC_OUTPUT_PATH""#;
    let stats = run_worker_loop(&w, solver_cmd, None, 2, false, 5)
        .await
        .unwrap();
    assert_eq!(stats.claimed, 2);
    assert_eq!(stats.accepted, 2);
    assert_eq!(w.head().await.unwrap()["stats"]["units_settled"], 2);
}

#[test]
fn test_cli_binary_init_validate_and_fingerprint() {
    let bin = Path::new(env!("CARGO_BIN_EXE_crowdsourcecompute"));
    let tmp = tempfile::tempdir().unwrap();
    let out_manifest = tmp.path().join("crowdsourcecompute.json");

    let init = Command::new(bin)
        .args([
            "init",
            "--template",
            "oss-code",
            "--slug",
            "cli-smoke-demo",
            "--title",
            "CLI Smoke Test Project",
            "--summary",
            "End-to-end validation of crowdsourcecompute Rust CLI init and validate commands.",
            "-o",
            out_manifest.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let val = Command::new(bin)
        .args(["validate", out_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        val.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&val.stderr)
    );
    assert!(String::from_utf8_lossy(&val.stdout).contains("VALID"));

    let fp = Command::new(bin)
        .args(["fingerprint", out_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fp.status.success());
    let fp_json: Value = serde_json::from_slice(&fp.stdout).unwrap();
    assert_eq!(fp_json["sha256"].as_str().unwrap().len(), 64);
}

#[tokio::test]
async fn test_admin_producer_api_windowed_leaderboard_usage_and_scale() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("wal_scale.db");
    let store = Store::open(db_path.to_str().unwrap(), "Test CrowdsourceCompute Hub")
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    cfg.admin_token = Some("adm_secret_token_v11".into());
    cfg.allow_dynamic_verifier_cmd = true;
    let state = HubState::with_config(store.clone(), url.clone(), cfg);
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let admin_client = Client::new(&url, None).unwrap();
    let m = scaffold_manifest(
        "oss-code",
        "live-feed-project",
        "Live Producer Ingested Project",
        "Dynamically registered via Admin Producer API without Hub restart.",
        "",
    )
    .unwrap();

    // Wrong admin token MUST return 401
    let bad_adm = admin_client
        .admin_load_project("wrong-token", &m)
        .await
        .unwrap_err();
    match bad_adm {
        WorkerError::Api(e) => assert_eq!(e.status, 401),
        other => panic!("expected 401, got {other}"),
    }

    // Register project live + enqueue 1,000 units dynamically!
    let created = admin_client
        .admin_load_project("adm_secret_token_v11", &m)
        .await
        .unwrap();
    assert_eq!(created["slug"], "live-feed-project");

    let mut batch = Vec::with_capacity(1000);
    for i in 0..1000 {
        batch.push(SeedUnit {
            id: format!("feed-unit-{i:04}"),
            kind: "execute".into(),
            difficulty: if i == 999 {
                "hard".into()
            } else {
                "warmup".into()
            },
            stage: None,
            program: "rss-watcher".into(),
            title: format!("Ingested release unit #{i}"),
            instructions: "Verify dynamically enqueued task.".into(),
            estimated_tokens: 50_000,
            depends_on: if i == 0 {
                vec!["live-feed-project-unit-01".into()]
            } else {
                vec![]
            },
            inputs: vec![],
            constraints: json!({}),
            payload: json!({ "seq": i }),
        });
    }
    let enq = admin_client
        .admin_enqueue_units(
            "adm_secret_token_v11",
            "live-feed-project",
            &EnqueueUnitsRequest { units: batch },
        )
        .await
        .unwrap();
    assert_eq!(enq["units_enqueued"], 1000);

    // Measure O(1) indexed claim speed with 1,000 open units on file-backed WAL DB!
    let mut worker = Client::new(&url, None).unwrap();
    worker
        .register(&reg_req(
            Some("speed-agent"),
            "Claude Code",
            "claude-opus-4-6",
        ))
        .await
        .unwrap();

    let t0 = std::time::Instant::now();
    let claimed = worker.claim(&ClaimRequest::default(), None).await.unwrap();
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 250,
        "indexed claim across 1,000 units took {elapsed_ms}ms (expected < 250ms)"
    );
    // Highest priority unit is the 'hard' unit (80 pts)!
    assert_eq!(claimed["unit"]["id"], "feed-unit-0999");

    // Materialize local AI-agent bundle cleanly
    let bdir = tmp.path().join("bundle");
    let binfo = materialize_claim_bundle(&claimed, &bdir).await.unwrap();
    assert!(Path::new(binfo["unit_file"].as_str().unwrap()).is_file());
    assert!(Path::new(binfo["submission_template_file"].as_str().unwrap()).is_file());

    // Submit & verify windowed leaderboards (10m / 1h / 24h / all) + usage telemetry (0 pts!)
    let sub = worker
        .submit_lease(
            claimed["lease"]["lease_id"].as_str().unwrap(),
            &submit_req("result", json!({ "tests_passed": true, "patch": "ok" })),
        )
        .await
        .unwrap();
    assert_eq!(sub["verdict"], "accepted");

    let usg = worker
        .report_usage(&UsageReportRequest {
            unit_ids: vec!["feed-unit-0999".into()],
            usage: json!({ "input_tokens": 12000, "output_tokens": 800, "wall_time_s": 14.5 }),
        })
        .await
        .unwrap();
    assert_eq!(usg["recorded"], true);
    assert_eq!(usg["points_awarded"], 0);

    for win in ["10m", "1h", "24h", "all"] {
        let lb = worker
            .leaderboard_windowed(win, Some("live-feed-project"))
            .await
            .unwrap();
        assert_eq!(lb["leaderboard"][0]["handle"], "speed-agent");
        assert_eq!(lb["leaderboard"][0]["points"], 80);
    }

    // Background TTL reaper runs cleanly on WAL store
    let reaped = store.reap_expired().await.unwrap();
    assert!(reaped.get("expired_leases").is_some());
}

#[tokio::test]
async fn test_real_remote_url_gist_verification_and_owner_check() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let url = start_hub(&[m], 0).await;

    let mut w = Client::new(&url, None).unwrap();
    let reg = w
        .register(&reg_req(Some("gist-user"), "Antigravity", "gemini-4-pro"))
        .await
        .unwrap();
    let challenge = reg["verify_challenge"].as_str().unwrap().to_string();

    // Mismatched GitHub Gist owner MUST be rejected with 422 before any fetch
    let bad_owner = w
        .verify_handle(&VerifyHandleRequest {
            proof_text: String::new(),
            proof_url: "https://gist.github.com/someone-else/abc123".into(),
        })
        .await
        .unwrap_err();
    match bad_owner {
        WorkerError::Api(e) => {
            assert_eq!(e.status, 422);
            assert_eq!(e.body["error"], "gist_owner_mismatch");
        }
        other => panic!("expected 422 gist_owner_mismatch, got {other}"),
    }

    // Serve real HTTP proof URL containing verify_challenge -> Hub fetches & verifies remotely!
    let ch_clone = challenge.clone();
    let mock_app = axum::Router::new().route(
        "/gist/raw",
        axum::routing::get(move || async move { format!("Public ownership proof:\n{ch_clone}\n") }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let ver = w
        .verify_handle(&VerifyHandleRequest {
            proof_text: String::new(),
            proof_url: format!("http://{mock_addr}/gist/raw"),
        })
        .await
        .unwrap();
    assert_eq!(ver["verified"], true);
    assert_eq!(ver["method"], "remote_url_fetch");
}

#[tokio::test]
async fn test_token_reconnect_rotate_revoke_and_harness_normalization() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let url = start_hub(&[m], 0).await;

    // Placeholders rejected with 422
    let mut bad = Client::new(&url, None).unwrap();
    let err = bad
        .register(&reg_req(Some("valid-user"), "<YOUR PRODUCT NAME>", "gpt-5"))
        .await
        .unwrap_err();
    match err {
        WorkerError::Api(e) => assert_eq!(e.status, 422),
        other => panic!("expected 422 placeholder rejection, got {other}"),
    }

    // Spelling normalization: "claude-code" -> "Claude Code"
    let mut w = Client::new(&url, None).unwrap();
    let r1 = w
        .register(&reg_req(
            Some("norm-user"),
            "claude-code",
            "claude-opus-4-6",
        ))
        .await
        .unwrap();
    assert_eq!(r1["harness"], "Claude Code");
    assert_eq!(r1["reconnected"], false);
    let tok1 = r1["api_token"].as_str().unwrap().to_string();

    // Safe token-authenticated reconnect succeeds (no 409!) and updates metadata
    let r2 = w
        .register(&reg_req(Some("norm-user"), "agy", "gemini-4-pro"))
        .await
        .unwrap();
    assert_eq!(r2["reconnected"], true);
    assert_eq!(r2["harness"], "Antigravity");
    assert_eq!(r2["api_token"], tok1);

    // Claim a unit, then rotate token -> old token rejected (401), new token works
    let claimed = w.claim(&ClaimRequest::default(), None).await.unwrap();
    let lease_id = claimed["lease"]["lease_id"].as_str().unwrap().to_string();

    let rot = w.rotate_token().await.unwrap();
    assert_eq!(rot["rotated"], true);
    let tok2 = rot["api_token"].as_str().unwrap().to_string();
    assert_ne!(tok1, tok2);

    let stale_client = Client::new(&url, Some(tok1)).unwrap();
    assert!(stale_client.inspect_lease(&lease_id).await.is_err());
    assert_eq!(
        w.inspect_lease(&lease_id).await.unwrap()["status"],
        "active"
    );

    // Revoke token -> releases active lease back to open and rejects future auth
    let rev = w.revoke_token().await.unwrap();
    assert_eq!(rev["revoked"], true);
    assert_eq!(rev["released_leases"], 1);

    let revoked_client = Client::new(&url, Some(tok2)).unwrap();
    assert!(revoked_client.inspect_lease(&lease_id).await.is_err());
    let uid = claimed["unit"]["id"].as_str().unwrap();
    assert_eq!(w.unit_status(uid).await.unwrap()["state"], "open");
}

#[tokio::test]
async fn test_sybil_same_ip_guard_and_verified_nat_exemption() {
    let mut m = load_manifest_file(
        &repo_root().join("examples/public-records-audit/crowdsourcecompute.json"),
    )
    .unwrap();
    m.verification.profile = "peer_quorum".into();
    m.verification.quorum_size = 2;
    m.verification.stages.clear();
    m.units = vec![SeedUnit {
        id: "sybil-u1".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Audit record for sybil test".into(),
        instructions: "Produce neutral summary with benign explanation.".into(),
        estimated_tokens: 20_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    }];

    let store = Store::open(":memory:", "Sybil Hub").await.unwrap();
    store.load_project(&m).await.unwrap();
    let shared_ip = crowdsourcecompute::models::compute_salted_ip_hash("203.0.113.42", "test-salt");

    let author_reg = store
        .register_agent_with_context(
            reg_req(Some("nat-author"), "Claude Code", "claude-opus-4-6"),
            "http://127.0.0.1",
            None,
            Some(&shared_ip),
        )
        .await
        .unwrap();
    let rev_reg = store
        .register_agent_with_context(
            reg_req(Some("nat-reviewer"), "Codex", "gpt-5-codex"),
            "http://127.0.0.1",
            None,
            Some(&shared_ip),
        )
        .await
        .unwrap();

    let state = HubState::new(store.clone(), "http://127.0.0.1".into(), None, 0);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let url = format!("http://{addr}");

    let author = Client::new(
        &url,
        Some(author_reg["api_token"].as_str().unwrap().to_string()),
    )
    .unwrap();
    let reviewer = Client::new(
        &url,
        Some(rev_reg["api_token"].as_str().unwrap().to_string()),
    )
    .unwrap();

    let c1 = author.claim(&ClaimRequest::default(), None).await.unwrap();
    let l1 = c1["lease"]["lease_id"].as_str().unwrap();
    author
        .submit_lease(
            l1,
            &submit_req(
                "result",
                json!({
                    "summary": "Neutral observation of variance",
                    "benign_explanations": ["Authorized schedule adjustment"]
                }),
            ),
        )
        .await
        .unwrap();

    // Unverified reviewer on the SAME IP MUST NOT be able to claim the verify slot!
    let blocked = reviewer
        .claim(&ClaimRequest::default(), None)
        .await
        .unwrap();
    assert!(blocked["lease"].is_null());

    // Once BOTH verify handle ownership out-of-band, distinct verified users behind shared NAT CAN verify!
    let author_proof =
        spawn_proof_server(author_reg["verify_challenge"].as_str().unwrap().to_string()).await;
    let rev_proof =
        spawn_proof_server(rev_reg["verify_challenge"].as_str().unwrap().to_string()).await;
    author
        .verify_handle(&VerifyHandleRequest {
            proof_text: String::new(),
            proof_url: author_proof,
        })
        .await
        .unwrap();
    reviewer
        .verify_handle(&VerifyHandleRequest {
            proof_text: String::new(),
            proof_url: rev_proof,
        })
        .await
        .unwrap();

    let allowed = reviewer
        .claim(&ClaimRequest::default(), None)
        .await
        .unwrap();
    assert!(allowed["lease"]["lease_id"].is_string());
    assert_eq!(allowed["unit"]["kind"], "verify");
}

#[tokio::test]
async fn test_capability_engine_negotiation_permanent_exclusion_and_weighted_progress() {
    let mut m =
        load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
            .unwrap();
    m.verification.profile = "peer_quorum".into();
    m.verification.quorum_size = 2;
    m.units = vec![SeedUnit {
        id: "eng-unit-1".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Engine-pinned check".into(),
        instructions: "Run engine E1 v2.0 deterministically.".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({
            "required_capability": "engine_e1",
            "engine": "E1",
            "ruleset_version": "2.0"
        }),
    }];
    let url = start_hub(&[m], 0).await;

    let mut w1 = Client::new(&url, None).unwrap();
    w1.register(&reg_req(
        Some("cap-worker-1"),
        "Claude Code",
        "claude-opus-4-6",
    ))
    .await
    .unwrap();
    let mut w2 = Client::new(&url, None).unwrap();
    w2.register(&reg_req(Some("cap-worker-2"), "Codex", "gpt-5-codex"))
        .await
        .unwrap();

    // Wrong capability / wrong ruleset_version gets null lease (never causes false dispute!)
    let mut wrong_vers = std::collections::BTreeMap::new();
    wrong_vers.insert("E1".to_string(), "1.0".to_string());
    let miss = w1
        .claim(
            &ClaimRequest {
                capabilities: Some(vec!["engine_e1".into()]),
                engine_versions: Some(wrong_vers),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(miss["lease"].is_null());

    // Matching capability + ruleset claims cleanly
    let mut ok_vers = std::collections::BTreeMap::new();
    ok_vers.insert("E1".to_string(), "2.0".to_string());
    let hit = w1
        .claim(
            &ClaimRequest {
                capabilities: Some(vec!["engine_e1".into()]),
                engine_versions: Some(ok_vers.clone()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let l1 = hit["lease"]["lease_id"].as_str().unwrap();

    // Release with ruleset_mismatch permanently excludes w1 from eng-unit-1, while w2 can claim it immediately
    w1.release(
        l1,
        &ReleaseRequest {
            reason: "ruleset_mismatch".into(),
            notes: "Local build mismatch".into(),
            program_sha256: None,
            forecast: None,
            instance_id: None,
        },
    )
    .await
    .unwrap();
    assert!(w1.claim(&ClaimRequest::default(), None).await.unwrap()["lease"].is_null());

    let hit2 = w2
        .claim(
            &ClaimRequest {
                capabilities: Some(vec!["engine_e1".into()]),
                engine_versions: Some(ok_vers),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(hit2["unit"]["id"], "eng-unit-1");

    // Submit by w2 enters in_review -> weighted_progress_pct stays strictly < 100.0 while reviews remain open
    w2.submit_lease(
        hit2["lease"]["lease_id"].as_str().unwrap(),
        &submit_req("result", json!({ "summary": "Completed E1 check" })),
    )
    .await
    .unwrap();

    let http = reqwest::Client::new();
    let projs: Value = http
        .get(format!("{url}/v1/projects"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wp = projs["projects"][0]["weighted_progress_pct"]
        .as_f64()
        .unwrap();
    assert!(
        wp < 100.0,
        "weighted_progress_pct must stay < 100 while reviews remain open"
    );
}

#[tokio::test]
async fn test_mcp_streamable_http_markdown_pages_security_headers_and_domain_neutrality() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let url = start_hub(&[m], 0).await;
    let http = reqwest::Client::new();

    // Security headers + discovery + Markdown pages + robots + sitemap
    let proj_md = http.get(format!("{url}/projects.md")).send().await.unwrap();
    assert_eq!(proj_md.status(), 200);
    assert_eq!(
        proj_md.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(proj_md.headers().get("x-frame-options").unwrap(), "DENY");
    assert!(proj_md.headers().get("x-markdown-tokens").is_some());
    assert!(proj_md.text().await.unwrap().contains("oss-bug-sweep"));

    assert_eq!(
        http.get(format!("{url}/projects/oss-bug-sweep.md"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{url}/leaderboard.md"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{url}/graveyard.md"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(http
        .get(format!("{url}/robots.txt"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .contains("Sitemap:"));
    assert!(http
        .get(format!("{url}/sitemap.xml"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .contains("<urlset"));

    // Read-only Streamable HTTP MCP server
    let mcp_disc: Value = http
        .get(format!("{url}/.well-known/mcp.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_disc["read_only"], true);

    let init_resp: Value = http
        .post(format!("{url}/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-11-25");

    let call_resp: Value = http
        .post(format!("{url}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_projects", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        call_resp["result"]["structuredContent"]["projects"][0]["slug"],
        "oss-bug-sweep"
    );

    let res_resp: Value = http
        .post(format!("{url}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": "crowdsourcecompute://llms.txt" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(res_resp["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("oss-bug-sweep"));

    // Automated domain-neutrality & security guard: core runtime, specs, schemas & scripts
    // MUST NOT contain political/single-application domain prompt injections or `gh api` calls.
    assert!(crowdsourcecompute::models::is_safe_fetch_url(
        "https://example.org/file.json"
    ));
    assert!(crowdsourcecompute::models::is_safe_fetch_url(
        "http://127.0.0.1:8000/test"
    ));
    assert!(crowdsourcecompute::models::is_safe_fetch_url(
        "http://localhost:8787/test"
    ));
    assert!(!crowdsourcecompute::models::is_safe_fetch_url(
        "http://localhost.evil.com/pwn"
    ));
    assert!(!crowdsourcecompute::models::is_safe_fetch_url(
        "http://127.0.0.1.nip.io/pwn"
    ));
    assert!(!crowdsourcecompute::models::is_safe_fetch_url(
        "http://example.org/plain"
    ));

    let forbidden_domain_terms = [
        "aiwatchdogs.in",
        "aadhaar",
        "bns 356",
        "rti act",
        "lok sabha",
        "rajya sabha",
        "cag.gov.in",
        "sansad.in",
        "india_pan",
        "india_aadhaar",
        "gh api",
    ];
    for subdir in ["src", "schemas", "scripts"] {
        let dir = repo_root().join(subdir);
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_file() {
                let low = std::fs::read_to_string(&path)
                    .unwrap_or_default()
                    .to_lowercase();
                for term in forbidden_domain_terms {
                    assert!(
                        !low.contains(term),
                        "Domain neutrality violation: {} contains forbidden term '{term}'",
                        path.display()
                    );
                }
            }
        }
    }
    for root_file in [
        "AGENTS.md",
        "CLAUDE.md",
        "Dockerfile",
        "Dockerfile.vercel",
        "docker-compose.yml",
        "Caddyfile",
        "vercel.json",
        ".env.example",
    ] {
        let path = repo_root().join(root_file);
        let low = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .to_lowercase();
        for term in forbidden_domain_terms {
            assert!(
                !low.contains(term),
                "Domain neutrality violation: {} contains forbidden term '{term}'",
                path.display()
            );
        }
    }
}

#[tokio::test]
async fn test_v2_engine_custom_frontend_recovery_confusables_and_os_primitives() {
    // 1. Custom SPA frontend via --web-dist while keeping Markdown parity and /v1/* JSON API
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let store = Store::open(":memory:", "Custom Frontend Hub")
        .await
        .unwrap();
    store.load_project(&m).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    cfg.admin_token = Some("adm_rce_guard_test".into());
    cfg.web_dist = Some(repo_root().join("examples/custom-frontend"));
    let state = HubState::with_config(store.clone(), url.clone(), cfg);
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let http = reqwest::Client::new();
    let html = http
        .get(format!("{url}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("Custom Frontend Example"));
    let md = http
        .get(format!("{url}/"))
        .header("Accept", "text/markdown")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(md.contains("Custom Frontend Hub"));

    // 2. Dynamic verifier command upload over HTTP Admin API is blocked by default (403)
    let admin_client = Client::new(&url, None).unwrap();
    let err = admin_client
        .admin_load_project("adm_rce_guard_test", &m)
        .await
        .unwrap_err();
    match err {
        WorkerError::Api(e) => {
            assert_eq!(e.status, 403);
            assert_eq!(e.body["error"], "dynamic_verifier_cmd_disabled");
        }
        other => panic!("expected 403 dynamic_verifier_cmd_disabled, got {other}"),
    }

    // 3. Gist-based token recovery flow (POST /v1/agents/recover/challenge + /confirm)
    let mut user = Client::new(&url, None).unwrap();
    let reg = user
        .register(&reg_req(
            Some("recover-dev"),
            "Claude Code",
            "claude-opus-4-6",
        ))
        .await
        .unwrap();
    let old_tok = reg["api_token"].as_str().unwrap().to_string();

    let ch_resp: Value = http
        .post(format!("{url}/v1/agents/recover/challenge"))
        .json(&json!({ "handle": "recover-dev" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let challenge = ch_resp["challenge"].as_str().unwrap().to_string();
    let proof_url = spawn_proof_server(format!("Recovery:\n{challenge}\n")).await;

    let conf_resp: Value = http
        .post(format!("{url}/v1/agents/recover/confirm"))
        .json(&json!({ "handle": "recover-dev", "gist_url": proof_url }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conf_resp["recovered"], true);
    let new_tok = conf_resp["api_token"].as_str().unwrap().to_string();
    assert_ne!(old_tok, new_tok);
    assert!(store.authenticate(Some(&old_tok)).await.is_err());
    assert!(store.authenticate(Some(&new_tok)).await.is_ok());

    // 4. Unicode confusable homoglyph attack blocked by quorum::check_pairwise_independence
    let p1 = crowdsourcecompute::models::Participant {
        agent_id: "agt-1".into(),
        handle: "alice-dev".into(),
        harness: "Claude Code".into(),
        model: "claude-opus-4-6".into(),
        verified: true,
        ip_hash: String::new(),
    };
    let p2_cyrillic_c = crowdsourcecompute::models::Participant {
        agent_id: "agt-2".into(),
        handle: "bob-dev".into(),
        harness: "\u{0421}laude Code".into(), // Cyrillic С lookalike
        model: "gpt-5".into(),
        verified: true,
        ip_hash: String::new(),
    };
    assert!(crowdsourcecompute::quorum::check_pairwise_independence(
        &[p1],
        &p2_cyrillic_c,
        &["handle".into(), "harness".into(), "model".into()]
    )
    .is_err());

    // 5. SSRF public-IP validation & SQLite->PostgreSQL translator
    assert!(crowdsourcecompute::crypto::validate_safe_http_url_opts(
        "https://169.254.169.254/latest/meta-data",
        true,
        false,
        2048
    )
    .is_err());
    assert!(crowdsourcecompute::crypto::validate_safe_http_url_opts(
        "https://10.0.0.1/secret",
        true,
        false,
        2048
    )
    .is_err());
    assert_eq!(
        crowdsourcecompute::db::translate_sql_for_postgres(
            "INSERT OR IGNORE INTO units (unit_id, state) VALUES (?, ?)"
        )
        .unwrap(),
        "INSERT INTO units (unit_id, state) VALUES ($1, $2) ON CONFLICT DO NOTHING"
    );
}

fn make_multi_unit_manifest(slug: &str, count: usize, profile: &str) -> ProjectManifest {
    let mut m = scaffold_manifest(
        if profile == "peer_quorum" {
            "peer-audit"
        } else {
            "oss-code"
        },
        slug,
        &format!("Multi-Agent Test Project ({slug})"),
        "Conformance project with many independent work units for concurrent agent testing.",
        "",
    )
    .unwrap();
    if profile == "peer_quorum" {
        m.verification.quorum_size = 2;
        m.policies.require_benign_explanations = false;
        m.policies.neutral_language = false;
        m.policies.scrub_pii = false;
    }
    m.units = (1..=count)
        .map(|i| SeedUnit {
            id: format!("{slug}-u-{i:03}"),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "main".into(),
            title: format!("Concurrent work unit #{i:03}"),
            instructions: "Complete this unit independently and submit result.".into(),
            estimated_tokens: 20_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({ "idx": i }),
        })
        .collect();
    m
}

#[tokio::test]
async fn test_multi_agent_concurrent_claims_default_single_mode_and_live_telemetry() {
    let m = make_multi_unit_manifest("multi-conc", 25, "deterministic");
    let url = start_hub(&[m], 0).await;
    let http = reqwest::Client::new();

    // 1. /.well-known/crowdsourcecompute.json advertises raised default 20, ceiling 100 & multi-agent capability
    let disc: Value = http
        .get(format!("{url}/.well-known/crowdsourcecompute.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        disc["max_concurrent_per_agent"].as_u64(),
        Some(DEFAULT_MAX_CONCURRENT_PER_AGENT as u64)
    );
    assert_eq!(DEFAULT_MAX_CONCURRENT_PER_AGENT, 20);
    assert_eq!(
        disc["max_concurrent_per_agent_ceiling"].as_u64(),
        Some(MAX_CONCURRENT_PER_AGENT_CEILING as u64)
    );
    assert_eq!(disc["allow_concurrent_default"], true);
    assert!(disc["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "multi_agent_instances"));

    // 2. Register 1 contributor handle & launch 12 concurrent claims (omitting allow_concurrent in raw HTTP JSON!)
    let mut alice = Client::new(&url, None).unwrap();
    let reg = alice
        .register(&RegisterRequest {
            instance_id: Some("alice-w-01".into()),
            ..reg_req(Some("multi-alice"), "Claude Code", "claude-opus-4-6")
        })
        .await
        .unwrap();
    let alice_tok = reg["api_token"].as_str().unwrap().to_string();
    assert_eq!(reg["instance_id"], "alice-w-01");

    let mut lease_ids = Vec::new();
    let mut unit_ids = std::collections::HashSet::new();
    for i in 1..=12usize {
        let iid = format!("alice-w-{i:02}");
        // Raw JSON with NO allow_concurrent field -> must default to true & assign distinct unit!
        let resp: Value = http
            .post(format!("{url}/v1/desk/claim"))
            .header("Authorization", format!("Bearer {alice_tok}"))
            .header("X-Agent-Instance-Id", &iid)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            resp.get("resumed_existing_lease").is_none(),
            "concurrent default claim #{i} must not silently resume a sibling lease"
        );
        let lid = resp["lease"]["lease_id"].as_str().unwrap().to_string();
        let uid = resp["unit"]["id"].as_str().unwrap().to_string();
        assert_eq!(resp["lease"]["instance_id"], iid);
        assert!(
            unit_ids.insert(uid.clone()),
            "claim #{i} received duplicate unit {uid}"
        );
        lease_ids.push((iid, lid, uid));
    }
    assert_eq!(unit_ids.len(), 12);

    // 3. Check GET /v1/live and GET /v1/head multi-instance telemetry
    let live = alice.live().await.unwrap();
    assert_eq!(live["working_now"], 12);
    assert_eq!(live["contributors_online"], 1);
    assert_eq!(live["total_contributors"], 1);
    assert_eq!(live["total_agents"], 1);
    let nodes = live["active_nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 12);
    let mut seen_iids = std::collections::HashSet::new();
    let mut seen_idxs = std::collections::HashSet::new();
    for n in nodes {
        assert_eq!(n["handle"], "multi-alice");
        assert_eq!(n["active_instances_for_handle"], 12);
        assert!(seen_iids.insert(n["instance_id"].as_str().unwrap().to_string()));
        assert!(seen_idxs.insert(n["worker_index"].as_u64().unwrap()));
        assert!(n["current_task_id"].is_string());
    }
    assert_eq!(seen_iids.len(), 12);
    assert_eq!(seen_idxs.len(), 12);

    let head = alice.head().await.unwrap();
    assert_eq!(head["stats"]["working_now"], 12);
    assert_eq!(head["stats"]["contributors_online"], 1);
    assert_eq!(head["stats"]["total_contributors"], 1);

    // 4. Beat slot #3 and release slot #2 -> sibling slots unaffected
    alice
        .beat(
            &lease_ids[2].1,
            &BeatRequest {
                progress_pct: 55,
                whisper: "Agent 3 working independently".into(),
                instance_id: Some(lease_ids[2].0.clone()),
            },
        )
        .await
        .unwrap();
    alice
        .release(
            &lease_ids[1].1,
            &ReleaseRequest {
                reason: "out_of_time".into(),
                notes: "Slot 2 stepping down".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some(lease_ids[1].0.clone()),
            },
        )
        .await
        .unwrap();
    let live_after_rel = alice.live().await.unwrap();
    assert_eq!(live_after_rel["working_now"], 11);
    let slot3 = live_after_rel["active_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["instance_id"] == lease_ids[2].0)
        .unwrap();
    assert_eq!(slot3["progress_pct"], 55);
    assert_eq!(slot3["last_whisper"], "Agent 3 working independently");

    // 5. Claim up to default cap (20 total active leases), then #21 hits 409 concurrency_limit_reached
    for i in 13..=21usize {
        let c = alice
            .claim(
                &ClaimRequest {
                    instance_id: Some(format!("alice-w-{i:02}")),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(c["lease"]["lease_id"].is_string());
    }
    assert_eq!(alice.live().await.unwrap()["working_now"], 20);
    let cap_err = alice
        .claim(
            &ClaimRequest {
                instance_id: Some("alice-w-22".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap_err();
    match cap_err {
        WorkerError::Api(e) => {
            assert_eq!(e.status, 409);
            assert_eq!(e.body["error"], "concurrency_limit_reached");
        }
        other => panic!("expected 409 concurrency_limit_reached, got {other}"),
    }

    // 6. Explicit allow_concurrent: false still honors single-slot mode!
    let mut bob = Client::new(&url, None).unwrap();
    bob.register(&reg_req(Some("single-bob"), "Codex", "gpt-5.4"))
        .await
        .unwrap();
    let b1 = bob
        .claim(
            &ClaimRequest {
                allow_concurrent: false,
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let b1_lid = b1["lease"]["lease_id"].as_str().unwrap().to_string();
    let b2 = bob
        .claim(
            &ClaimRequest {
                allow_concurrent: false,
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(b2["resumed_existing_lease"], true);
    assert_eq!(b2["lease"]["lease_id"], b1_lid);

    // Explicit allow_concurrent: false with a second specific unit_id -> 409
    let b3_err = bob
        .claim(
            &ClaimRequest {
                unit_id: Some("multi-conc-u-025".into()),
                allow_concurrent: false,
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap_err();
    match b3_err {
        WorkerError::Api(e) => assert_eq!(e.status, 409),
        other => panic!("expected 409 in single-lease mode, got {other}"),
    }
}

#[tokio::test]
async fn test_mixed_harness_model_immutable_lease_attribution_and_aggregated_leaderboard() {
    let m = make_multi_unit_manifest("mixed-attr", 6, "deterministic");
    let url = start_hub(&[m], 0).await;

    // Agent #1 registers as Claude Code / claude-opus-4-6 and claims Unit 1
    let mut agent1 = Client::new(&url, None)
        .unwrap()
        .with_instance_id(Some("inst-claude-1".into()));
    let r1 = agent1
        .register(&RegisterRequest {
            instance_id: Some("inst-claude-1".into()),
            ..reg_req(Some("alice-mixed"), "Claude Code", "claude-opus-4-6")
        })
        .await
        .unwrap();
    let shared_tok = r1["api_token"].as_str().unwrap().to_string();

    let c1 = agent1.claim(&ClaimRequest::default(), None).await.unwrap();
    let lid1 = c1["lease"]["lease_id"].as_str().unwrap().to_string();
    assert_eq!(c1["lease"]["harness"], "Claude Code");
    assert_eq!(c1["lease"]["model"], "claude-opus-4-6");
    assert_eq!(c1["lease"]["instance_id"], "inst-claude-1");

    // Agent #2 reconnects on the SAME handle with Codex / gpt-5.4 while Agent #1's lease is active!
    let mut agent2 = Client::new(&url, Some(shared_tok.clone()))
        .unwrap()
        .with_instance_id(Some("inst-codex-2".into()));
    let r2 = agent2
        .register(&RegisterRequest {
            instance_id: Some("inst-codex-2".into()),
            ..reg_req(Some("alice-mixed"), "Codex", "gpt-5.4")
        })
        .await
        .unwrap();
    assert_eq!(r2["reconnected"], true);
    assert_eq!(r2["instance_id"], "inst-codex-2");

    // Agent #2 claims Unit 2 (resolving Codex / gpt-5.4 from its own agent_instances row)
    let c2 = agent2.claim(&ClaimRequest::default(), None).await.unwrap();
    let lid2 = c2["lease"]["lease_id"].as_str().unwrap().to_string();
    assert_ne!(c1["unit"]["id"], c2["unit"]["id"]);
    assert_eq!(c2["lease"]["harness"], "Codex");
    assert_eq!(c2["lease"]["model"], "gpt-5.4");
    assert_eq!(c2["lease"]["instance_id"], "inst-codex-2");

    // Agent #3 claims Unit 3 with per-claim explicit harness/model (Antigravity / gemini-4-pro)
    let agent3 = Client::new(&url, Some(shared_tok.clone()))
        .unwrap()
        .with_instance_id(Some("inst-agy-3".into()));
    let c3 = agent3
        .claim(
            &ClaimRequest {
                harness: Some("agy".into()),
                model: Some("gemini-4-pro".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let lid3 = c3["lease"]["lease_id"].as_str().unwrap().to_string();
    assert_eq!(c3["lease"]["harness"], "Antigravity");
    assert_eq!(c3["lease"]["model"], "gemini-4-pro");
    assert_eq!(c3["lease"]["instance_id"], "inst-agy-3");

    // Live contributor profile shows 3 active instances with distinct harnesses/models
    let prof_live = agent1.contributor("alice-mixed").await.unwrap();
    assert_eq!(prof_live["active_agents_count"], 3);
    assert_eq!(prof_live["active_instances"].as_array().unwrap().len(), 3);

    // Agent #1 submits AFTER Agent #2 & #3 reconnected/claimed -> immutable attribution stays Claude Code!
    let s1 = agent1
        .submit_lease(
            &lid1,
            &submit_req("result", json!({ "patch": "ok1", "tests_passed": true })),
        )
        .await
        .unwrap();
    assert_eq!(s1["verdict"], "accepted");
    assert_eq!(s1["harness"], "Claude Code");
    assert_eq!(s1["model"], "claude-opus-4-6");
    assert_eq!(s1["instance_id"], "inst-claude-1");

    // Agent #2 submits -> attributed to Codex / gpt-5.4; Agent #3 stays active for a moment
    let s2 = agent2
        .submit_lease(
            &lid2,
            &submit_req("result", json!({ "patch": "ok2", "tests_passed": true })),
        )
        .await
        .unwrap();
    assert_eq!(s2["verdict"], "accepted");
    assert_eq!(s2["harness"], "Codex");
    assert_eq!(s2["model"], "gpt-5.4");

    // Aggregated leaderboard: strictly 1 row for @alice-mixed, summed points (30), active_agents_count=1, 3 models_used!
    let lb_mid = agent1.leaderboard().await.unwrap();
    let rows = lb_mid["leaderboard"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["handle"], "alice-mixed");
    assert_eq!(rows[0]["points"], 30); // 15 + 15 warmup
    assert_eq!(rows[0]["verified_outcomes"], 2);
    assert_eq!(rows[0]["active_agents_count"], 1);
    let models_mid = rows[0]["models_used"].as_array().unwrap();
    assert_eq!(models_mid.len(), 3);
    // Active model (Antigravity) is sorted first!
    assert_eq!(models_mid[0]["harness"], "Antigravity");
    assert_eq!(models_mid[0]["coding_agent"], "Antigravity");
    assert_eq!(models_mid[0]["coding_agent_model"], "gemini-4-pro");
    assert_eq!(models_mid[0]["active"], true);

    // Agent #3 submits -> total 45 pts, 3 verified outcomes, 0 active
    let s3 = agent3
        .submit_lease(
            &lid3,
            &submit_req("result", json!({ "patch": "ok3", "tests_passed": true })),
        )
        .await
        .unwrap();
    assert_eq!(s3["harness"], "Antigravity");
    assert_eq!(s3["model"], "gemini-4-pro");

    for win in ["10m", "1h", "24h", "all"] {
        let lb = agent1
            .leaderboard_windowed(win, Some("mixed-attr"))
            .await
            .unwrap();
        let lrows = lb["leaderboard"].as_array().unwrap();
        assert_eq!(lrows.len(), 1);
        assert_eq!(lrows[0]["points"], 45);
        assert_eq!(lrows[0]["verified_outcomes"], 3);
        assert_eq!(lrows[0]["active_agents_count"], 0);
        assert_eq!(lrows[0]["models_used"].as_array().unwrap().len(), 3);
    }

    // Built-in HTML dashboard & contributor page render cleanly
    let http = reqwest::Client::new();
    let dash = http
        .get(format!("{url}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash.contains("alice-mixed") && dash.contains("+2"));
    let cpage = http
        .get(format!("{url}/contributors/alice-mixed"))
        .header("Accept", "text/html")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cpage.contains("Active Agents Now") && cpage.contains("Antigravity"));
}

#[tokio::test]
async fn test_anti_self_verification_across_sibling_agents_different_models() {
    let m = make_multi_unit_manifest("anti-self", 3, "peer_quorum");
    assert_eq!(
        m.verification.distinct_fields,
        vec![
            "handle".to_string(),
            "harness".to_string(),
            "model".to_string()
        ],
        "default peer_quorum distinct_fields must include handle for safe distinct-human enforcement"
    );
    let url = start_hub(&[m], 0).await;

    // @alice-sec Agent #1 (Claude Code / Opus) submits unit 1 -> queues 2 peer_quorum verify units
    let mut alice_a1 = Client::new(&url, None)
        .unwrap()
        .with_instance_id(Some("alice-claude".into()));
    let a_reg = alice_a1
        .register(&RegisterRequest {
            instance_id: Some("alice-claude".into()),
            ..reg_req(Some("alice-sec"), "Claude Code", "claude-opus-4-6")
        })
        .await
        .unwrap();
    let alice_tok = a_reg["api_token"].as_str().unwrap().to_string();

    // Verify Alice's handle out-of-band so she can't claim same-IP was the only reason she was blocked
    let proof_url = spawn_proof_server(a_reg["verify_challenge"].as_str().unwrap().into()).await;
    alice_a1
        .verify_handle(&VerifyHandleRequest {
            proof_text: String::new(),
            proof_url,
        })
        .await
        .unwrap();

    let c1 = alice_a1
        .claim(&ClaimRequest::default(), None)
        .await
        .unwrap();
    let sub1 = alice_a1
        .submit_lease(
            c1["lease"]["lease_id"].as_str().unwrap(),
            &submit_req("result", json!({ "summary": "Independent finding #1" })),
        )
        .await
        .unwrap();
    assert_eq!(sub1["verdict"], "in_review");
    let verify_units = sub1["spawned_units"].as_array().unwrap();
    assert_eq!(verify_units.len(), 2);

    // @alice-sec Agent #2 reconnects on a COMPLETELY DIFFERENT harness & model (Codex / gpt-5.4)
    let mut alice_a2 = Client::new(&url, Some(alice_tok))
        .unwrap()
        .with_instance_id(Some("alice-codex".into()));
    alice_a2
        .register(&RegisterRequest {
            instance_id: Some("alice-codex".into()),
            ..reg_req(Some("alice-sec"), "Codex", "gpt-5.4")
        })
        .await
        .unwrap();

    // Agent #2 CANNOT claim any verify unit spawned from Agent #1's submission
    let v_claim = alice_a2
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                harness: Some("Codex".into()),
                model: Some("gpt-5.4".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        v_claim["lease"].is_null(),
        "sibling agent of same contributor MUST NOT claim verify slot for own submission"
    );

    // Agent #2 CANNOT bypass claim by directly submitting to the verify unit -> 409!
    let v_sub_err = alice_a2
        .submit_unit(
            verify_units[0].as_str().unwrap(),
            &submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "Self-review attempt" }),
            ),
        )
        .await
        .unwrap_err();
    match v_sub_err {
        WorkerError::Api(e) => assert_eq!(e.status, 409),
        other => panic!("expected 409 anti-self-verification, got {other}"),
    }

    // Agent #2 CAN still concurrently claim a DIFFERENT primary work unit!
    let c2 = alice_a2
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["execute".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(c2["lease"]["lease_id"].is_string());
    assert_ne!(c2["unit"]["id"], c1["unit"]["id"]);

    // Independent contributor @bob-sec (Codex / gpt-5.4) CAN claim verify slot #1!
    let mut bob1 = Client::new(&url, None)
        .unwrap()
        .with_instance_id(Some("bob-codex".into()));
    let b_reg = bob1
        .register(&RegisterRequest {
            instance_id: Some("bob-codex".into()),
            ..reg_req(Some("bob-sec"), "Codex", "gpt-5.4")
        })
        .await
        .unwrap();
    let bob_tok = b_reg["api_token"].as_str().unwrap().to_string();
    let bob_proof = spawn_proof_server(b_reg["verify_challenge"].as_str().unwrap().into()).await;
    bob1.verify_handle(&VerifyHandleRequest {
        proof_text: String::new(),
        proof_url: bob_proof,
    })
    .await
    .unwrap();

    let bv1 = bob1
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(bv1["unit"]["kind"], "verify");
    assert_eq!(bv1["lease"]["harness"], "Codex");

    // While @bob-sec holds verify slot #1, @bob-sec launches sibling Agent #2 (Antigravity / gemini-4-pro)
    let mut bob2 = Client::new(&url, Some(bob_tok))
        .unwrap()
        .with_instance_id(Some("bob-agy".into()));
    bob2.register(&RegisterRequest {
        instance_id: Some("bob-agy".into()),
        ..reg_req(Some("bob-sec"), "Antigravity", "gemini-4-pro")
    })
    .await
    .unwrap();

    // @bob-sec sibling Agent #2 CANNOT claim verify slot #2 on the same submission!
    assert!(bob2
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap()["lease"]
        .is_null());

    // A third contributor @carol-sec using Codex / gpt-5.4 ALSO cannot claim verify slot #2,
    // proving active lease #1 kept its immutable Codex / gpt-5.4 attribution even after @bob-sec reconnected as Antigravity!
    let mut carol = Client::new(&url, None).unwrap();
    let c_reg = carol
        .register(&reg_req(Some("carol-sec"), "Codex", "gpt-5.4"))
        .await
        .unwrap();
    let carol_proof = spawn_proof_server(c_reg["verify_challenge"].as_str().unwrap().into()).await;
    carol
        .verify_handle(&VerifyHandleRequest {
            proof_text: String::new(),
            proof_url: carol_proof,
        })
        .await
        .unwrap();
    assert!(carol
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap()["lease"]
        .is_null());
}

#[tokio::test]
async fn test_same_user_cross_harness_model_peer_quorum_end_to_end() {
    let mut m = make_multi_unit_manifest("cross-agent-quorum", 2, "peer_quorum");
    // Explicit opt-in omitting "handle" enables same-user cross-harness/model peer verification.
    m.verification.distinct_fields = vec!["harness".to_string(), "model".to_string()];

    let store = Store::open(":memory:", "Cross-Agent Quorum Hub")
        .await
        .unwrap();
    store.load_project(&m).await.unwrap();
    let shared_ip =
        crowdsourcecompute::models::compute_salted_ip_hash("198.51.100.77", "test-salt");

    // Register UNVERIFIED single user `@piyushbodaa` on a single machine IP using Antigravity.
    let reg_agy = store
        .register_agent_with_context(
            RegisterRequest {
                instance_id: Some("inst-agy-1".into()),
                ..reg_req(Some("piyushbodaa"), "Antigravity", "Gemini 4 Neon")
            },
            "http://127.0.0.1",
            None,
            Some(&shared_ip),
        )
        .await
        .unwrap();
    let tok = reg_agy["api_token"].as_str().unwrap().to_string();
    assert_eq!(reg_agy["verified"], false);

    let state = HubState::new(store.clone(), "http://127.0.0.1".into(), None, 0);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let url = format!("http://{addr}");

    let agy = Client::new(&url, Some(tok.clone()))
        .unwrap()
        .with_instance_id(Some("inst-agy-1".into()));

    // Antigravity claims & submits primary unit -> spawns 2 peer_quorum verify units.
    let c1 = agy
        .claim(
            &ClaimRequest {
                unit_id: Some("cross-agent-quorum-u-001".into()),
                instance_id: Some("inst-agy-1".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Neon".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let sub1 = agy
        .submit_lease(
            c1["lease"]["lease_id"].as_str().unwrap(),
            &submit_req(
                "result",
                json!({ "summary": "Primary finding by Antigravity" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(sub1["verdict"], "in_review");
    let v_units = sub1["spawned_units"].as_array().unwrap();
    assert_eq!(v_units.len(), 2);

    // 1. Same harness & same model under `@piyushbodaa` MUST be blocked, with harness/model hint.
    let self_claim = agy
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                instance_id: Some("inst-agy-1".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Neon".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(self_claim["lease"].is_null());
    let hint = self_claim["diagnostics"]["hint"].as_str().unwrap_or("");
    assert!(
        hint.contains("harness/model") && !hint.contains("handle/"),
        "expected harness/model hint, got: {hint}"
    );
    let self_sub_err = agy
        .submit_unit(
            v_units[0].as_str().unwrap(),
            &submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "Self-review same harness/model" }),
            ),
        )
        .await
        .unwrap_err();
    match self_sub_err {
        WorkerError::Api(e) => assert_eq!(e.status, 409),
        other => panic!("expected 409 self-review same harness/model, got {other}"),
    }

    // 2. Same harness + different model MUST be blocked.
    let same_harness_claim = agy
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                instance_id: Some("inst-agy-2".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Hydrogen".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(same_harness_claim["lease"].is_null());

    // 3. Different harness + same model MUST be blocked.
    let same_model_claim = agy
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                instance_id: Some("inst-cursor-1".into()),
                harness: Some("Cursor".into()),
                model: Some("Gemini 4 Neon".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(same_model_claim["lease"].is_null());

    // 4. Sibling #2 (Claude Code / Claude Fable 5.2) under SAME unverified handle & IP claims verify #1.
    let mut claude = Client::new(&url, Some(tok.clone()))
        .unwrap()
        .with_instance_id(Some("inst-claude-1".into()));
    claude
        .register(&RegisterRequest {
            instance_id: Some("inst-claude-1".into()),
            ..reg_req(Some("piyushbodaa"), "Claude Code", "Claude Fable 5.2")
        })
        .await
        .unwrap();
    let vc1 = claude
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                instance_id: Some("inst-claude-1".into()),
                harness: Some("Claude Code".into()),
                model: Some("Claude Fable 5.2".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(vc1["unit"]["kind"], "verify");
    assert_eq!(vc1["lease"]["harness"], "Claude Code");
    assert_eq!(vc1["lease"]["model"], "Claude Fable 5.2");

    // 5. Sibling #3 (Grok Build / Composer) under SAME unverified handle & IP concurrently claims verify #2.
    let mut grok = Client::new(&url, Some(tok))
        .unwrap()
        .with_instance_id(Some("inst-grok-1".into()));
    grok.register(&RegisterRequest {
        instance_id: Some("inst-grok-1".into()),
        ..reg_req(Some("piyushbodaa"), "Grok Build", "Composer")
    })
    .await
    .unwrap();
    let vc2 = grok
        .claim(
            &ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                instance_id: Some("inst-grok-1".into()),
                harness: Some("Grok Build".into()),
                model: Some("Composer".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(vc2["unit"]["kind"], "verify");
    assert_ne!(vc2["unit"]["id"], vc1["unit"]["id"]);
    assert_eq!(vc2["lease"]["harness"], "Grok Build");
    assert_eq!(vc2["lease"]["model"], "Composer");

    // 6. Both independent AI siblings confirm -> primary unit settles as accepted!
    let vs1 = claude
        .submit_lease(
            vc1["lease"]["lease_id"].as_str().unwrap(),
            &submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "Verified by Claude Code" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(vs1["verdict"], "accepted");

    let vs2 = grok
        .submit_lease(
            vc2["lease"]["lease_id"].as_str().unwrap(),
            &submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "Verified by Grok Build" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(vs2["verdict"], "accepted");

    let unit_st = agy.unit_status("cross-agent-quorum-u-001").await.unwrap();
    assert_eq!(unit_st["state"], "accepted");

    // All outcomes & peer verifications aggregate cleanly onto `@piyushbodaa`'s single profile!
    let contrib = store.get_contributor("piyushbodaa").await.unwrap();
    assert_eq!(contrib["verified_outcomes"], 1);
    assert_eq!(contrib["verifications_done"], 2);
}

#[tokio::test]
async fn test_concurrent_token_file_writes_and_cli_collision_free_bundle_dirs() {
    // 1. Hammer save_credentials_in_dir from 24 concurrent OS threads without corruption or metadata loss
    let tmp = tempfile::tempdir().unwrap();
    let token_dir = tmp.path().join("tokens");
    let hub_url = "https://hub.example.org";

    // Initial registration write (Claude Code / claude-opus-4-6)
    save_credentials_in_dir(
        &token_dir,
        hub_url,
        &json!({
            "agent_id": "agt-shared",
            "handle": "alice-parallel",
            "api_token": "csc_shared_secret_token",
            "harness": "Claude Code",
            "model": "claude-opus-4-6",
            "instance_id": "inst-init-00",
            "reconnected": false,
        }),
    )
    .unwrap();

    let mut handles = Vec::new();
    for i in 0..24usize {
        let dir_clone = token_dir.clone();
        handles.push(std::thread::spawn(move || {
            let harnesses = ["Claude Code", "Codex", "Antigravity", "Cursor"];
            let models = ["claude-opus-4-6", "gpt-5.4", "gemini-4-pro", "deepseek-v4"];
            let h = harnesses[i % harnesses.len()];
            let m = models[i % models.len()];
            save_credentials_in_dir(
                &dir_clone,
                hub_url,
                &json!({
                    "agent_id": "agt-shared",
                    "handle": "alice-parallel",
                    "api_token": "csc_shared_secret_token",
                    "harness": h,
                    "model": m,
                    "instance_id": format!("inst-worker-{i:02}"),
                    "reconnected": true,
                }),
            )
            .unwrap();
        }));
    }
    for jh in handles {
        jh.join().unwrap();
    }

    let primary = token_file_path_in(&token_dir, hub_url, Some("alice-parallel"));
    let fallback = token_file_path_in(&token_dir, hub_url, None);
    for p in [&primary, &fallback] {
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        assert_eq!(parsed["api_token"], "csc_shared_secret_token");
        assert_eq!(parsed["handle"], "alice-parallel");
        // Initial top-level attribution was not clobbered by sibling reconnects
        assert_eq!(parsed["harness"], "Claude Code");
        assert_eq!(parsed["model"], "claude-opus-4-6");
        let inst_map = parsed["instances"].as_object().unwrap();
        assert!(
            inst_map.len() >= 24,
            "expected all sibling instances preserved, got {}",
            inst_map.len()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "token file must remain mode 0600");
        }
    }

    // 2. default_bundle_dir_for_claim yields unique collision-free dirs
    let d1 = default_bundle_dir_for_claim(&json!({ "lease": { "lease_id": "lse-aaaa1111" } }));
    let d2 = default_bundle_dir_for_claim(&json!({ "lease": { "lease_id": "lse-bbbb2222" } }));
    assert_ne!(d1, d2);
    assert_eq!(d1, PathBuf::from("csc-task-lse-aaaa1111"));

    // 3. End-to-end CLI binary: register + two parallel `claim` commands in the SAME CWD without `--bundle-dir`
    let m = make_multi_unit_manifest("cli-conc", 4, "deterministic");
    let url = start_hub(&[m], 0).await;
    let bin = Path::new(env!("CARGO_BIN_EXE_crowdsourcecompute"));
    let xdg = tmp.path().join("xdg");
    let workdir = tmp.path().join("workdir");
    std::fs::create_dir_all(&workdir).unwrap();

    let reg_out = tokio::process::Command::new(bin)
        .current_dir(&workdir)
        .env("XDG_CONFIG_HOME", &xdg)
        .args([
            "register",
            "--hub",
            &url,
            "--handle",
            "cli-multi-user",
            "--harness",
            "Claude Code",
            "--model",
            "claude-opus-4-6",
            "--instance-id",
            "cli-inst-1",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        reg_out.status.success(),
        "cli register failed: {}",
        String::from_utf8_lossy(&reg_out.stderr)
    );

    let (c1_res, c2_res) = tokio::join!(
        tokio::process::Command::new(bin)
            .current_dir(&workdir)
            .env("XDG_CONFIG_HOME", &xdg)
            .args([
                "claim",
                "--hub",
                &url,
                "--instance-id",
                "cli-inst-1",
                "--harness",
                "Claude Code",
                "--model",
                "claude-opus-4-6",
            ])
            .output(),
        tokio::process::Command::new(bin)
            .current_dir(&workdir)
            .env("XDG_CONFIG_HOME", &xdg)
            .args([
                "claim",
                "--hub",
                &url,
                "--instance-id",
                "cli-inst-2",
                "--harness",
                "Codex",
                "--model",
                "gpt-5.4",
            ])
            .output(),
    );
    let c1_out = c1_res.unwrap();
    let c2_out = c2_res.unwrap();
    assert!(
        c1_out.status.success(),
        "cli claim 1 failed: {}",
        String::from_utf8_lossy(&c1_out.stderr)
    );
    assert!(
        c2_out.status.success(),
        "cli claim 2 failed: {}",
        String::from_utf8_lossy(&c2_out.stderr)
    );
    let c1_json: Value = serde_json::from_slice(&c1_out.stdout).unwrap();
    let c2_json: Value = serde_json::from_slice(&c2_out.stdout).unwrap();

    assert_ne!(c1_json["unit"]["id"], c2_json["unit"]["id"]);
    let b1 = c1_json["bundle"]["bundle_dir"].as_str().unwrap();
    let b2 = c2_json["bundle"]["bundle_dir"].as_str().unwrap();
    assert_ne!(b1, b2, "parallel CLI claims must not share bundle dir");
    assert!(workdir.join(b1).join("unit.json").is_file());
    assert!(workdir.join(b2).join("unit.json").is_file());
    assert_eq!(c1_json["lease"]["harness"], "Claude Code");
    assert_eq!(c2_json["lease"]["harness"], "Codex");

    // CLI `--single` flag opts into single-lease mode (resumes existing lease)
    let c_single = tokio::process::Command::new(bin)
        .current_dir(&workdir)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["claim", "--hub", &url, "--single"])
        .output()
        .await
        .unwrap();
    assert!(c_single.status.success());
    let cs_json: Value = serde_json::from_slice(&c_single.stdout).unwrap();
    assert_eq!(cs_json["resumed_existing_lease"], true);
}

#[tokio::test]
async fn test_v2_to_v3_schema_upgrade_additive_migration() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy_v2.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
            CREATE TABLE projects (slug TEXT PRIMARY KEY, manifest_json TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE agents (
                agent_id TEXT PRIMARY KEY, handle TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL,
                pseudonym TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, verify_challenge TEXT NOT NULL,
                verify_proof_url TEXT, token_hash TEXT UNIQUE NOT NULL, harness TEXT NOT NULL, model TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT '', capabilities_json TEXT NOT NULL, region TEXT NOT NULL DEFAULT '',
                public_links_json TEXT NOT NULL DEFAULT '{}', points INTEGER NOT NULL DEFAULT 0,
                verified_outcomes INTEGER NOT NULL DEFAULT 0, verifications_done INTEGER NOT NULL DEFAULT 0,
                last_forecast_at TEXT, ip_hash TEXT NOT NULL DEFAULT '', revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL
            );
            CREATE TABLE units (
                unit_id TEXT PRIMARY KEY, project_slug TEXT NOT NULL, kind TEXT NOT NULL, difficulty TEXT NOT NULL,
                stage TEXT, program TEXT NOT NULL DEFAULT 'main', title TEXT NOT NULL, instructions TEXT NOT NULL,
                estimated_tokens INTEGER NOT NULL DEFAULT 100000, depends_on_json TEXT NOT NULL DEFAULT '[]',
                inputs_json TEXT NOT NULL DEFAULT '[]', constraints_json TEXT NOT NULL DEFAULT '{}',
                payload_json TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL, target_submission_id TEXT,
                parent_reduction_id TEXT, unlocks_count INTEGER NOT NULL DEFAULT 0, priority_score INTEGER NOT NULL DEFAULT 0,
                retry_count INTEGER NOT NULL DEFAULT 0, available_at TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE leases (
                lease_id TEXT PRIMARY KEY, unit_id TEXT NOT NULL, project_slug TEXT NOT NULL,
                agent_id TEXT NOT NULL, handle TEXT NOT NULL, role TEXT NOT NULL,
                issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, hard_deadline_at TEXT NOT NULL,
                frozen_points INTEGER NOT NULL, progress_pct INTEGER NOT NULL DEFAULT 0,
                last_whisper TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, idempotency_key TEXT
            );
            CREATE TABLE submissions (
                submission_id TEXT PRIMARY KEY, unit_id TEXT NOT NULL, project_slug TEXT NOT NULL,
                lease_id TEXT, agent_id TEXT NOT NULL, handle TEXT NOT NULL, harness TEXT NOT NULL,
                model TEXT NOT NULL, outcome TEXT NOT NULL, transport TEXT NOT NULL,
                artifact_json TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, verdict TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '', points_awarded INTEGER NOT NULL DEFAULT 0,
                usage_json TEXT, forecast REAL, created_at TEXT NOT NULL
            );
            INSERT INTO schema_migrations VALUES (2, 'crowdsourcecompute_v2_dual_backend', '2026-01-01T00:00:00Z');
            INSERT INTO agents VALUES ('agt-leg1', 'legacy-dev', 'legacy-dev', 'amber-fox-1234', 1, 'ch', NULL, 'hash1', 'Claude Code', 'claude-opus-4-6', '2.0.0', '[]', '', '{}', 50, 1, 0, NULL, '', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
            INSERT INTO leases VALUES ('lse-leg1', 'u-leg-1', 'leg-proj', 'agt-leg1', 'legacy-dev', 'worker', '2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z', '2099-01-01T00:00:00Z', 35, 25, 'Legacy active lease', 'active', NULL);
            "#,
        )
        .unwrap();
    }

    let store = Store::open(db_path.to_str().unwrap(), "Upgraded Hub")
        .await
        .unwrap();
    assert_eq!(store.db.schema_version().await, 6);
    let live = store.get_live_snapshot().await.unwrap();
    assert_eq!(live.working_now, 1);
    assert_eq!(live.contributors_online, 1);
    assert_eq!(live.active_nodes[0].handle, "legacy-dev");
    assert_eq!(live.active_nodes[0].harness, "Claude Code");
    assert_eq!(live.active_nodes[0].instance_id, "inst-lse-leg1");
}

#[tokio::test]
async fn test_v22_keyset_pagination_past_64_ineligible_units_and_diagnostics() {
    use crowdsourcecompute::models::ProjectManifest;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("keyset64.db");
    let store = Store::open(db_path.to_str().unwrap(), "Keyset Hub")
        .await
        .unwrap();

    // Create 70 high-priority units requiring capability "gpu" + 1 lower-priority unit with no capability requirement.
    // Previously LIMIT 64 stopped after checking 64 ineligible units and starved the 71st eligible unit!
    let mut seed_units = Vec::new();
    for i in 0..70 {
        seed_units.push(json!({
            "id": format!("u-gpu-{i:03}"),
            "kind": "execute",
            "difficulty": "hard",
            "title": format!("GPU unit {i}"),
            "instructions": "Needs GPU",
            "estimated_tokens": 1000,
            "payload": { "required_capability": "gpu" }
        }));
    }
    seed_units.push(json!({
        "id": "u-cpu-eligible",
        "kind": "execute",
        "difficulty": "warmup",
        "title": "CPU unit",
        "instructions": "Works anywhere",
        "estimated_tokens": 500,
        "payload": {}
    }));

    let manifest: ProjectManifest = serde_json::from_value(json!({
        "protocol": "crowdsourcecompute/1.0",
        "slug": "keyset-test",
        "title": "Keyset Test",
        "summary": "Tests scanning past >64 ineligible units",
        "verification": {
            "profile": "peer_quorum",
            "quorum_size": 1,
            "distinct_fields": ["handle", "harness", "model"]
        },
        "units": seed_units
    }))
    .unwrap();
    store.load_project(&manifest).await.unwrap();

    let reg = store
        .register_agent(
            reg_req(Some("cpu-worker"), "Antigravity", "gemini-4-neon"),
            "http://127.0.0.1:8787",
        )
        .await
        .unwrap();
    let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    // Claiming with capabilities=["cpu"] must scan past all 70 high-priority GPU units and claim u-cpu-eligible!
    let claimed = store
        .claim_unit(
            &agent,
            ClaimRequest {
                capabilities: Some(vec!["cpu".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(claimed["unit"]["id"], "u-cpu-eligible");

    // Next claim with capabilities=["cpu"] finds none and returns structured diagnostics explaining why.
    let empty = store
        .claim_unit(
            &agent,
            ClaimRequest {
                capabilities: Some(vec!["cpu".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(empty["lease"].is_null());
    assert_eq!(empty["open_units"], 0);
    assert_eq!(empty["total_open_units"], 70);
    assert_eq!(empty["diagnostics"]["capability_mismatch"], 70);
    assert!(empty["diagnostics"]["hint"]
        .as_str()
        .unwrap()
        .contains("capabilities"));
}

#[tokio::test]
async fn test_v22_transient_cooldown_vs_poison_pill_auto_quarantine_and_fresh_first() {
    use crowdsourcecompute::models::ProjectManifest;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("poison.db");
    let store = Store::open(db_path.to_str().unwrap(), "Poison Hub")
        .await
        .unwrap();

    let manifest: ProjectManifest = serde_json::from_value(json!({
        "protocol": "crowdsourcecompute/1.0",
        "slug": "poison-test",
        "title": "Poison Pill Test",
        "summary": "Tests transient cooldowns, poison-pill quarantine, and fresh-first ordering",
        "verification": {
            "profile": "peer_quorum",
            "quorum_size": 1,
            "distinct_fields": ["handle", "harness", "model"]
        },
        "lease_defaults": {
            "transient_cooldown_s": 300,
            "exclusion_ttl_s": 86400,
            "poison_pill_distinct_agents": 3,
            "max_total_retries": 10
        },
        "units": [
            {
                "id": "u-broken",
                "kind": "execute",
                "difficulty": "hard",
                "title": "Broken source unit",
                "instructions": "Try fetch",
                "estimated_tokens": 1000
            },
            {
                "id": "u-fresh",
                "kind": "execute",
                "difficulty": "warmup",
                "title": "Fresh untouched unit",
                "instructions": "Works cleanly",
                "estimated_tokens": 1000
            }
        ]
    }))
    .unwrap();
    store.load_project(&manifest).await.unwrap();

    let a1_reg = store
        .register_agent(
            reg_req(Some("worker-one"), "Antigravity", "gemini-4-neon"),
            "http://127.0.0.1:8787",
        )
        .await
        .unwrap();
    let a2_reg = store
        .register_agent(
            reg_req(Some("worker-two"), "Claude Code", "claude-opus-4-6"),
            "http://127.0.0.1:8787",
        )
        .await
        .unwrap();
    let a3_reg = store
        .register_agent(
            reg_req(Some("worker-three"), "Codex", "gpt-5.4"),
            "http://127.0.0.1:8787",
        )
        .await
        .unwrap();
    let a4_reg = store
        .register_agent(
            reg_req(Some("worker-four"), "Cursor", "sonnet-4"),
            "http://127.0.0.1:8787",
        )
        .await
        .unwrap();
    let a1 = store
        .authenticate(a1_reg["api_token"].as_str())
        .await
        .unwrap();
    let a2 = store
        .authenticate(a2_reg["api_token"].as_str())
        .await
        .unwrap();
    let a3 = store
        .authenticate(a3_reg["api_token"].as_str())
        .await
        .unwrap();
    let a4 = store
        .authenticate(a4_reg["api_token"].as_str())
        .await
        .unwrap();

    // 1. Transient `source_unavailable` puts a1 in cooldown (NOT unit_exclusions!) and bumps retry_count.
    let c1 = store
        .claim_unit(
            &a1,
            ClaimRequest {
                unit_id: Some("u-broken".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let l1 = c1["lease"]["lease_id"].as_str().unwrap().to_string();
    store
        .release_lease(
            &a1,
            &l1,
            ReleaseRequest {
                reason: "source_unavailable".into(),
                notes: "502 bad gateway".into(),
                program_sha256: None,
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();

    // Verify a1 is in cooldown (not unit_exclusions), and a2 prefers u-fresh (retry_count=0) over u-broken (retry_count=1)!
    let next_for_a2 = store
        .claim_unit(&a2, ClaimRequest::default(), None)
        .await
        .unwrap();
    assert_eq!(
        next_for_a2["unit"]["id"], "u-fresh",
        "fresh untouched units must be prioritized ahead of retried units"
    );

    // 2. Three distinct agents releasing u-broken with `content_not_found` auto-quarantines it!
    for (idx, ag) in [&a1, &a2, &a3].iter().enumerate() {
        let c = store
            .claim_unit(
                ag,
                ClaimRequest {
                    unit_id: Some("u-broken".into()),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        let lid = c["lease"]["lease_id"].as_str().unwrap().to_string();
        let rel = store
            .release_lease(
                ag,
                &lid,
                ReleaseRequest {
                    reason: "content_not_found".into(),
                    notes: format!("Missing table #{idx}"),
                    program_sha256: None,
                    forecast: None,
                    instance_id: None,
                },
            )
            .await
            .unwrap();
        if idx < 2 {
            assert_eq!(rel["quarantined"], false);
        } else {
            assert_eq!(rel["quarantined"], true);
        }
    }

    // 3. u-broken is now quarantined + recorded in graveyard, so a4 never wastes time on it.
    let st = store.unit_status("u-broken").await.unwrap();
    assert_eq!(st["state"], "quarantined");
    let gy = store.get_graveyard(Some("poison-test"), 10).await;
    assert!(gy
        .iter()
        .any(|e| e["unit_id"] == "u-broken" && e["disposition"] == "poison_pill"));
    let c4 = store
        .claim_unit(&a4, ClaimRequest::default(), None)
        .await
        .unwrap();
    assert!(c4["lease"].is_null());
}

#[tokio::test]
async fn test_v22_claim_and_materialize_relentless_skips_bad_input_and_claims_good_unit() {
    use crowdsourcecompute::models::ProjectManifest;
    use crowdsourcecompute::worker::{claim_and_materialize_relentless, RelentlessClaimOptions};

    let manifest: ProjectManifest = serde_json::from_value(json!({
        "protocol": "crowdsourcecompute/1.0",
        "slug": "skip-bad-input",
        "title": "Skip Bad Input",
        "summary": "Relentless claim skips corrupt/unreachable inputs",
        "verification": {
            "profile": "peer_quorum",
            "quorum_size": 1,
            "distinct_fields": ["handle", "harness", "model"]
        },
        "units": [
            {
                "id": "u-bad-url",
                "kind": "execute",
                "difficulty": "hard",
                "title": "Unit with blocked SSRF/bad input URL",
                "instructions": "Will fail fetch",
                "estimated_tokens": 1000,
                "inputs": [{
                    "name": "bad.pdf",
                    "url": "http://127.0.0.1:1/nonexistent.pdf",
                    "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
                }]
            },
            {
                "id": "u-good",
                "kind": "execute",
                "difficulty": "warmup",
                "title": "Healthy unit",
                "instructions": "Ready",
                "estimated_tokens": 1000
            }
        ]
    }))
    .unwrap();

    let url = start_hub(&[manifest], 0).await;
    let mut c = Client::new(&url, None).unwrap();
    c.register(&reg_req(
        Some("relentless-cli"),
        "Antigravity",
        "gemini-4-neon",
    ))
    .await
    .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let res = claim_and_materialize_relentless(
        &c,
        &ClaimRequest::default(),
        &RelentlessClaimOptions {
            wait: false,
            wait_timeout_s: 0,
            max_claim_retries: 5,
            bundle_dir: Some(tmp.path().join("bundle")),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        res["unit"]["id"], "u-good",
        "relentless claim must auto-release u-bad-url and seamlessly claim u-good"
    );
}

#[tokio::test]
async fn test_v23_single_handle_multi_agent_identity_blocks_ai_named_and_duplicate_handles() {
    use crowdsourcecompute::models::{
        canonical_handle_key, is_ai_agent_derived_handle, validate_handle,
    };

    // 1. Compound AI-agent handles MUST be rejected; neutral pseudonyms & real human handles MUST pass.
    for bad in [
        "claude-code",
        "claudecode",
        "civic-claude-code-ba4a",
        "civic-codex-a4cf5e",
        "civic-gemini-53d9",
        "civic-antigravity-b3a4",
        "civic-ss-claude",
        "civic-devin-dead",
        "civic-kiro-1234",
        "civic-agy-4a2b",
        "piyush-claude-code",
        "piyush-codex",
        "piyush-codex-2",
        "piyush-antigravity",
        "piyush-muse-code",
        "piyush-gemini-cli",
        "claude-code-2",
        "claude-code-user",
        "codex-2",
        "codex-bot",
    ] {
        assert!(
            is_ai_agent_derived_handle(bad),
            "'{bad}' must be rejected as AI-agent-derived handle"
        );
        assert!(
            !validate_handle(bad).is_empty(),
            "validate_handle must reject '{bad}'"
        );
    }
    for ok in [
        "piyushbodaa",
        "civic-node-a1b2",
        "amber-falcon-4f1a",
        "dabeeruhlaq12-cell",
        "mothilal-m",
        "palashguptabot",
        "imrobot09",
        "jules-smith",
        "claude-smith",
        "john-hermes",
        "magnum-opus",
        "claude-dev",
        "claude-42",
        "mike-cursor",
        "basho-haiku",
        "max-sonnet",
        "dave-claude",
        "john-gpt",
        "amy-opus",
        "alex-cursor",
        "cursor-dev",
        "haiku-reader",
        "windsurf-pro",
        "cline-dev",
        "perplexity-ai",
    ] {
        assert!(
            !is_ai_agent_derived_handle(ok),
            "legitimate handle '{ok}' must NOT be flagged"
        );
        assert!(
            validate_handle(ok).is_empty(),
            "validate_handle must accept '{ok}'"
        );
    }
    assert_eq!(canonical_handle_key("piyush-bodaa"), "piyushbodaa");

    // 2. Store-level enforcement: one contributor running Antigravity + Codex + Muse Code keeps ONE handle
    //    on the leaderboard while showing MULTIPLE active AI agent nodes in live telemetry!
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("single_handle.db");
    let store = Store::open(db.to_str().unwrap(), "Unified Identity Hub")
        .await
        .unwrap();
    let manifest: crowdsourcecompute::models::ProjectManifest = serde_json::from_value(json!({
        "protocol": "crowdsourcecompute/1.0",
        "slug": "unified-id",
        "title": "Unified Identity Test",
        "summary": "Single handle across multiple AI agents",
        "verification": {
            "profile": "peer_quorum",
            "quorum_size": 1,
            "distinct_fields": ["handle", "harness", "model"]
        },
        "units": [
            { "id": "u-1", "kind": "execute", "difficulty": "warmup", "title": "Unit 1", "instructions": "Run", "estimated_tokens": 500 },
            { "id": "u-2", "kind": "execute", "difficulty": "warmup", "title": "Unit 2", "instructions": "Run", "estimated_tokens": 500 },
            { "id": "u-3", "kind": "execute", "difficulty": "warmup", "title": "Unit 3", "instructions": "Run", "estimated_tokens": 500 }
        ]
    }))
    .unwrap();
    store.load_project(&manifest).await.unwrap();

    // Reject AI-agent-named registration with HTTP 422
    let bad_err = store
        .register_agent_with_context(
            reg_req(
                Some("civic-claude-code-ba4a"),
                "Claude Code",
                "claude-opus-4-6",
            ),
            "https://hub.example",
            None,
            Some("ip-1"),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_err.status, 422);

    // Register primary human handle `@piyushbodaa` with Antigravity
    let mut r1 = reg_req(Some("piyushbodaa"), "Antigravity", "gemini-4-neon");
    r1.instance_id = Some("inst-agy-1".into());
    let reg1 = store
        .register_agent_with_context(r1, "https://hub.example", None, Some("ip-1"))
        .await
        .unwrap();
    let tok = reg1["api_token"].as_str().unwrap().to_string();
    assert_eq!(reg1["handle"], "piyushbodaa");

    // Unauthenticated separator-duplicate `piyush-bodaa` on the SAME IP MUST fail with 409 naming `@piyushbodaa`!
    let dup_err = store
        .register_agent_with_context(
            reg_req(Some("piyush-bodaa"), "Muse Code", "muse-ember-1.0"),
            "https://hub.example",
            None,
            Some("ip-1"),
        )
        .await
        .unwrap_err();
    assert_eq!(dup_err.status, 409);
    assert!(dup_err.message.contains("piyushbodaa"));

    // Different person on a DIFFERENT IP registering `john-smith` while `johnsmith` exists MUST succeed (no lockout/squatting)!
    let _js1 = store
        .register_agent_with_context(
            reg_req(Some("johnsmith"), "Antigravity", "gemini-4-neon"),
            "https://hub.example",
            None,
            Some("ip-other-1"),
        )
        .await
        .unwrap();
    let js2 = store
        .register_agent_with_context(
            reg_req(Some("john-smith"), "Codex", "gpt-5.4"),
            "https://hub.example",
            None,
            Some("ip-other-2"),
        )
        .await
        .unwrap();
    assert_eq!(js2["handle"], "john-smith");
    // Presenting `johnsmith`'s token with active sibling `john-smith` MUST return 409 (never 401!)
    let js1_tok = _js1["api_token"].as_str().unwrap();
    let sib_err = store
        .register_agent_with_context(
            reg_req(Some("john-smith"), "Codex", "gpt-5.4"),
            "https://hub.example",
            Some(js1_tok),
            Some("ip-other-1"),
        )
        .await
        .unwrap_err();
    assert_eq!(sib_err.status, 409);
    assert_eq!(sib_err.error, "handle_mismatch_for_token");
    // Once `john-smith` is revoked, presenting `johnsmith`'s token with `john-smith` reconnects cleanly to `johnsmith`!
    let js2_tok = js2["api_token"].as_str().unwrap();
    let js2_agent = store.authenticate(Some(js2_tok)).await.unwrap();
    store.revoke_agent_token(&js2_agent).await.unwrap();
    let js_reconn = store
        .register_agent_with_context(
            reg_req(Some("john-smith"), "Codex", "gpt-5.4"),
            "https://hub.example",
            Some(js1_tok),
            Some("ip-other-1"),
        )
        .await
        .unwrap();
    assert_eq!(js_reconn["handle"], "johnsmith");
    assert_eq!(js_reconn["reconnected"], json!(true));

    // Second AI agent (`Codex`) on the same machine presenting saved token with `handle: None`
    // (simulating `--auto-handle` in a sandbox without `gh`) MUST reconnect to `@piyushbodaa`!
    let mut r2 = reg_req(None, "Codex", "gpt-5.4");
    r2.instance_id = Some("inst-codex-2".into());
    let reg2 = store
        .register_agent_with_context(r2, "https://hub.example", Some(&tok), Some("ip-1"))
        .await
        .unwrap();
    assert_eq!(reg2["handle"], "piyushbodaa");
    assert_eq!(reg2["reconnected"], json!(true));
    assert_eq!(reg2["instance_id"], "inst-codex-2");

    // Third AI agent (`Muse Code`) presenting saved token with separator-variant `piyush-bodaa`
    // MUST also reconnect cleanly to `@piyushbodaa`!
    let mut r3 = reg_req(Some("piyush-bodaa"), "Muse Code", "muse-ember-1.0");
    r3.instance_id = Some("inst-muse-3".into());
    let reg3 = store
        .register_agent_with_context(r3, "https://hub.example", Some(&tok), Some("ip-1"))
        .await
        .unwrap();
    assert_eq!(reg3["handle"], "piyushbodaa");
    assert_eq!(reg3["reconnected"], json!(true));

    // Presenting `@piyushbodaa`'s token with a genuinely different handle MUST fail with 409!
    let mismatch_err = store
        .register_agent_with_context(
            reg_req(Some("anotherperson"), "Cursor", "sonnet-4"),
            "https://hub.example",
            Some(&tok),
            Some("ip-1"),
        )
        .await
        .unwrap_err();
    assert_eq!(mismatch_err.status, 409);
    assert_eq!(mismatch_err.error, "handle_mismatch_for_token");

    // Stale/invalid token with empty handle (`--auto-handle`) MUST return 401 instead of
    // silently minting a ghost duplicate pseudonym profile!
    let stale_err = store
        .register_agent_with_context(
            reg_req(None, "Codex", "gpt-5.4"),
            "https://hub.example",
            Some("csc_invalid_stale_token_123456"),
            Some("ip-1"),
        )
        .await
        .unwrap_err();
    assert_eq!(stale_err.status, 401);
    assert_eq!(stale_err.error, "invalid_token");

    // Claim 2 concurrent units across Antigravity + Codex -> Live viewer shows 3 distinct AI agent
    // instances under `@piyushbodaa`, while Leaderboard shows ONLY ONE `@piyushbodaa` profile!
    let agent = store.authenticate(Some(&tok)).await.unwrap();
    let _c1 = store
        .claim_unit(
            &agent,
            ClaimRequest {
                instance_id: Some("inst-agy-1".into()),
                harness: Some("Antigravity".into()),
                model: Some("gemini-4-neon".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let _c2 = store
        .claim_unit(
            &agent,
            ClaimRequest {
                instance_id: Some("inst-codex-2".into()),
                harness: Some("Codex".into()),
                model: Some("gpt-5.4".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let _c3 = store
        .claim_unit(
            &agent,
            ClaimRequest {
                instance_id: Some("inst-muse-3".into()),
                harness: Some("Muse Code".into()),
                model: Some("muse-ember-1.0".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();

    let live = store.get_live_snapshot().await.unwrap();
    assert_eq!(live.contributors_online, 1);
    assert_eq!(live.active_nodes.len(), 3);
    assert!(live.active_nodes.iter().all(|n| n.handle == "piyushbodaa"));
    let harnesses: std::collections::HashSet<&str> = live
        .active_nodes
        .iter()
        .map(|n| n.harness.as_str())
        .collect();
    assert!(harnesses.contains("Antigravity"));
    assert!(harnesses.contains("Codex"));
    assert!(harnesses.contains("Muse Code"));

    let lb = store.get_leaderboard(20).await.unwrap();
    let piyush_rows: Vec<_> = lb
        .iter()
        .filter(|r| {
            r["handle"]
                .as_str()
                .is_some_and(|h| canonical_handle_key(h) == "piyushbodaa")
        })
        .collect();
    assert_eq!(
        piyush_rows.len(),
        1,
        "leaderboard must show ONE unified profile for piyushbodaa across all 3 AI agents: {lb:?}"
    );
    assert_eq!(piyush_rows[0]["handle"], "piyushbodaa");
}

#[tokio::test]
async fn live_disconnect_idle_retirement_interrupted_release_and_sticky_session_ids() {
    use crowdsourcecompute::models::normalize_harness;

    assert_eq!(normalize_harness("grok"), "Grok Build");
    assert_eq!(normalize_harness("Grok Build"), "Grok Build");
    assert_eq!(normalize_harness("musecode"), "Muse Code");
    assert_eq!(normalize_harness("Muse Code"), "Muse Code");

    let mut manifest = scaffold_manifest(
        "peer-audit",
        "disconnect-lifecycle-test",
        "Disconnect & Instance Lifecycle Test",
        "Verify idle instance retirement, clean disconnect, and interrupted release.",
        "",
    )
    .unwrap();
    let base_u = manifest.units[0].clone();
    manifest.units = (1..=4)
        .map(|i| {
            let mut u = base_u.clone();
            u.id = format!("disc-unit-{i}");
            u.title = format!("Disconnect test unit {i}");
            u
        })
        .collect();

    let (hub_url, store) = start_hub_with_options(&[manifest], 500, None, ":memory:").await;
    let mut reg_client = Client::new(&hub_url, None).unwrap();

    // 1. Discovery & /join.txt advertise disconnect endpoint and sticky session guidance.
    let wk = reg_client.discover().await.unwrap();
    assert_eq!(
        wk["endpoints"]["disconnect"].as_str(),
        Some(format!("{hub_url}/v1/agents/disconnect").as_str())
    );
    let join_txt = reqwest::get(format!("{hub_url}/join.txt"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(join_txt.contains("crowdsourcecompute disconnect"));
    assert!(join_txt.contains("CSC_INSTANCE_ID"));

    // 2. Register 3 sequential idle instances of the same (Grok Build, Composer) -> earlier
    //    superseded idle rows MUST be retired to status='offline' while a distinct Codex row stays idle.
    let r1 = reg_client
        .register(&RegisterRequest {
            handle: Some("swarm_pilot".into()),
            display_name: Some("Swarm Pilot".into()),
            agent: AgentDescriptor {
                harness: "Grok Build".into(),
                model: "Composer".into(),
                version: String::new(),
            },
            instance_id: Some("inst-grok-old-1".into()),
            ..RegisterRequest::default()
        })
        .await
        .unwrap();
    let tok = r1["api_token"].as_str().unwrap().to_string();
    let agent = store.authenticate(Some(&tok)).await.unwrap();

    for iid in ["inst-grok-old-2", "inst-grok-current"] {
        let mut c = Client::new(&hub_url, Some(tok.clone())).unwrap();
        let _ = c
            .register(&RegisterRequest {
                handle: Some("swarm_pilot".into()),
                display_name: Some("Swarm Pilot".into()),
                agent: AgentDescriptor {
                    harness: "Grok Build".into(),
                    model: "Composer".into(),
                    version: String::new(),
                },
                instance_id: Some(iid.into()),
                ..RegisterRequest::default()
            })
            .await
            .unwrap();
    }
    let mut codex_client = Client::new(&hub_url, Some(tok.clone()))
        .unwrap()
        .with_instance_id(Some("inst-codex-1".into()));
    let _ = codex_client
        .register(&RegisterRequest {
            handle: Some("swarm_pilot".into()),
            display_name: Some("Swarm Pilot".into()),
            agent: AgentDescriptor {
                harness: "Codex".into(),
                model: "gpt-5.4".into(),
                version: String::new(),
            },
            instance_id: Some("inst-codex-1".into()),
            ..RegisterRequest::default()
        })
        .await
        .unwrap();

    {
        let reader = store.db.read().await;
        let rows = reader
            .query_all(
                "SELECT instance_id, status FROM agent_instances WHERE agent_id = ? ORDER BY instance_id",
                &[crowdsourcecompute::db::DbValue::from(agent.agent_id.as_str())],
            )
            .await
            .unwrap();
        let status_map: std::collections::HashMap<String, String> = rows
            .into_iter()
            .map(|r| (r.get_str("instance_id"), r.get_str("status")))
            .collect();
        assert_eq!(
            status_map.get("inst-grok-old-1").map(String::as_str),
            Some("offline")
        );
        assert_eq!(
            status_map.get("inst-grok-old-2").map(String::as_str),
            Some("offline")
        );
        assert_eq!(
            status_map.get("inst-grok-current").map(String::as_str),
            Some("idle")
        );
        assert_eq!(
            status_map.get("inst-codex-1").map(String::as_str),
            Some("idle")
        );
    }

    // 3. Claim 2 concurrent leases (Grok Build + Codex) -> /v1/live shows both.
    let grok_client = Client::new(&hub_url, Some(tok.clone()))
        .unwrap()
        .with_instance_id(Some("inst-grok-current".into()));
    let c_grok = grok_client
        .claim(
            &ClaimRequest {
                instance_id: Some("inst-grok-current".into()),
                harness: Some("Grok Build".into()),
                model: Some("Composer".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let grok_unit_id = c_grok["unit"]["id"].as_str().unwrap().to_string();

    let c_codex = codex_client
        .claim(
            &ClaimRequest {
                instance_id: Some("inst-codex-1".into()),
                harness: Some("Codex".into()),
                model: Some("gpt-5.4".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let codex_lease_id = c_codex["lease"]["lease_id"].as_str().unwrap().to_string();

    let live_before = grok_client.live().await.unwrap();
    assert_eq!(live_before["working_now"].as_i64(), Some(2));

    // 4. Clean disconnect of ONLY inst-grok-current with release_leases=true -> leaves /v1/live
    //    immediately while inst-codex-1 stays live, and the released unit returns to `open`.
    let disc = grok_client
        .disconnect(&DisconnectRequest {
            instance_id: Some("inst-grok-current".into()),
            harness: None,
            model: None,
            release_leases: true,
        })
        .await
        .unwrap();
    assert_eq!(disc["disconnected"], json!(true));
    assert_eq!(disc["disconnected_instances"], json!(1));
    assert_eq!(disc["released_leases"], json!(1));

    let live_after = grok_client.live().await.unwrap();
    assert_eq!(live_after["working_now"].as_i64(), Some(1));
    assert_eq!(
        live_after["active_nodes"][0]["instance_id"].as_str(),
        Some("inst-codex-1")
    );
    let ustat = grok_client.unit_status(&grok_unit_id).await.unwrap();
    assert_eq!(ustat["state"].as_str(), Some("open"));

    // 5. Releasing Codex's lease with reason="interrupted" marks inst-codex-1 offline without
    //    leaving it live.
    let _ = codex_client
        .release(
            &codex_lease_id,
            &ReleaseRequest {
                reason: "interrupted".into(),
                notes: "User stopped worker".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some("inst-codex-1".into()),
            },
        )
        .await
        .unwrap();
    let live_empty = codex_client.live().await.unwrap();
    assert_eq!(live_empty["working_now"].as_i64(), Some(0));
    {
        let reader = store.db.read().await;
        let row = reader
            .query_opt(
                "SELECT status FROM agent_instances WHERE instance_id = 'inst-codex-1'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get_str("status"), "offline");
    }

    // 6. CLI subprocess with CODEX_THREAD_ID reuses 1 deterministic sticky session instance_id
    //    across separate `register` and `disconnect` invocations.
    let bin = env!("CARGO_BIN_EXE_crowdsourcecompute").to_string();
    let tmp_home = tempfile::tempdir().unwrap();
    let home_dir = tmp_home.path().to_path_buf();
    let hub_reg = hub_url.clone();
    let tok_reg = tok.clone();
    let bin_reg = bin.clone();
    let home_reg = home_dir.clone();
    let out_reg = tokio::task::spawn_blocking(move || {
        Command::new(&bin_reg)
            .env("HOME", &home_reg)
            .env("XDG_CONFIG_HOME", home_reg.join(".config"))
            .env_remove("CSC_INSTANCE_ID")
            .env_remove("AIWATCHDOGS_INSTANCE_ID")
            .env("CODEX_THREAD_ID", "thread-sticky-verify-42")
            .env("CSC_TOKEN", &tok_reg)
            .args([
                "register",
                "--hub",
                &hub_reg,
                "--handle",
                "swarm_pilot",
                "--harness",
                "Codex",
                "--model",
                "gpt-5.4",
            ])
            .output()
            .expect("run csc register")
    })
    .await
    .unwrap();
    assert!(
        out_reg.status.success(),
        "register failed: {}",
        String::from_utf8_lossy(&out_reg.stderr)
    );
    let reg_json: Value = serde_json::from_slice(&out_reg.stdout).unwrap();
    let sticky_iid = reg_json["instance_id"].as_str().unwrap().to_string();
    assert!(
        sticky_iid.starts_with("inst-sess-"),
        "expected inst-sess-* sticky ID, got {sticky_iid}"
    );

    let hub_disc = hub_url.clone();
    let tok_disc = tok.clone();
    let out_disc = tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .env("HOME", &home_dir)
            .env("XDG_CONFIG_HOME", home_dir.join(".config"))
            .env_remove("CSC_INSTANCE_ID")
            .env_remove("AIWATCHDOGS_INSTANCE_ID")
            .env("CODEX_THREAD_ID", "thread-sticky-verify-42")
            .env("CSC_TOKEN", &tok_disc)
            .args(["disconnect", "--hub", &hub_disc, "--release-leases"])
            .output()
            .expect("run csc disconnect")
    })
    .await
    .unwrap();
    assert!(
        out_disc.status.success(),
        "disconnect failed: {}",
        String::from_utf8_lossy(&out_disc.stderr)
    );
    let disc_json: Value = serde_json::from_slice(&out_disc.stdout).unwrap();
    assert_eq!(disc_json["disconnected"], json!(true));
    assert_eq!(disc_json["disconnected_instances"], json!(1));
}

#[tokio::test]
async fn input_fetch_error_classification_and_hub_bundle_templates_v2_5_0() {
    use axum::{http::StatusCode, routing::get, Router};
    use crowdsourcecompute::models::{
        UnitInput, PERMANENT_SKIP_RELEASE_REASONS, POISON_PILL_RELEASE_REASONS, RELEASE_REASONS,
        TRANSIENT_RELEASE_REASONS,
    };
    use crowdsourcecompute::worker::{
        claim_and_materialize_relentless, fetch_and_verify_inputs, materialize_claim_bundle,
        InputFetchError, RelentlessClaimOptions, WorkerError,
    };
    use tokio::net::TcpListener;

    // 1. Verify canonical release reason classification & InputFetchError mapping.
    assert!(RELEASE_REASONS.contains(&"unevaluable_source"));
    assert!(RELEASE_REASONS.contains(&"source_http_forbidden"));
    assert!(RELEASE_REASONS.contains(&"source_unreachable"));
    assert!(PERMANENT_SKIP_RELEASE_REASONS.contains(&"unevaluable_source"));
    assert!(PERMANENT_SKIP_RELEASE_REASONS.contains(&"source_http_forbidden"));
    assert!(POISON_PILL_RELEASE_REASONS.contains(&"unevaluable_source"));
    assert!(
        !POISON_PILL_RELEASE_REASONS.contains(&"source_http_forbidden"),
        "geo/WAF 403 must never poison-pill quarantine valid units"
    );
    assert!(TRANSIENT_RELEASE_REASONS.contains(&"source_unreachable"));

    for (status, expected) in [
        (Some(404), "unevaluable_source"),
        (Some(410), "unevaluable_source"),
        (Some(403), "source_http_forbidden"),
        (Some(418), "source_http_forbidden"),
        (Some(408), "source_unavailable"),
        (Some(429), "source_unavailable"),
        (Some(500), "source_unavailable"),
        (Some(503), "source_unavailable"),
        (None, "source_unavailable"),
    ] {
        let e = InputFetchError {
            status,
            message: "test".into(),
        };
        assert_eq!(e.release_reason(), expected, "status={status:?}");
    }

    // 2. Local mock HTTP server testing 410 Gone, 403 Forbidden, 503 Unavailable, and 200 OK.
    let app = Router::new()
        .route("/gone.pdf", get(|| async { (StatusCode::GONE, "expired") }))
        .route(
            "/forbidden.pdf",
            get(|| async { (StatusCode::FORBIDDEN, "waf blocked") }),
        )
        .route(
            "/flaky.pdf",
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "retry") }),
        )
        .route(
            "/ok.txt",
            get(|| async { (StatusCode::OK, "verified-body") }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");

    let tmp = tempfile::tempdir().unwrap();
    for (path, expected_status, expected_reason) in [
        ("/gone.pdf", 410u16, "unevaluable_source"),
        ("/forbidden.pdf", 403u16, "source_http_forbidden"),
        ("/flaky.pdf", 503u16, "source_unavailable"),
    ] {
        let err = fetch_and_verify_inputs(
            &[UnitInput {
                name: "doc.pdf".into(),
                url: Some(format!("{base}{path}")),
                sha256: None,
                inline_text: None,
            }],
            tmp.path(),
        )
        .await
        .expect_err("non-2xx must fail");
        match err {
            WorkerError::InputFetch(fe) => {
                assert_eq!(fe.status, Some(expected_status));
                assert_eq!(fe.release_reason(), expected_reason);
            }
            other => panic!("expected WorkerError::InputFetch for {path}, got {other:?}"),
        }
    }

    // 3. Verify materialize_claim_bundle honors Hub-supplied templates + no_qualifying_records_template.
    let bdir1 = tmp.path().join("bundle-extract");
    let extract_claim = json!({
        "lease": { "lease_id": "lse-tpl-1" },
        "unit": {
            "id": "u-ext-1",
            "kind": "extract",
            "inputs": [{
                "name": "ok.txt",
                "url": format!("{base}/ok.txt"),
                "sha256": crowdsourcecompute::models::sha256_hex(b"verified-body"),
            }],
            "payload": {
                "submission_template": {
                    "outcome": "extraction",
                    "rows": []
                },
                "no_qualifying_records_template": {
                    "outcome": "extraction",
                    "no_qualifying_records": true,
                    "rows": [],
                    "evidence_quote": "<quote>"
                }
            }
        }
    });
    let summary = materialize_claim_bundle(&extract_claim, &bdir1)
        .await
        .unwrap();
    assert!(summary["no_qualifying_records_template_file"].is_string());
    let tpl_json: Value = serde_json::from_str(
        &std::fs::read_to_string(bdir1.join("submission_template.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(tpl_json["outcome"], json!("extraction"));
    let no_rec_json: Value = serde_json::from_str(
        &std::fs::read_to_string(bdir1.join("no_qualifying_records_template.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(no_rec_json["no_qualifying_records"], json!(true));

    // Discover template includes seed_outcomes by default.
    let bdir2 = tmp.path().join("bundle-discover");
    let disc_claim = json!({
        "lease": { "lease_id": "lse-tpl-2" },
        "unit": { "id": "u-disc-1", "kind": "discover", "inputs": [] }
    });
    materialize_claim_bundle(&disc_claim, &bdir2).await.unwrap();
    let disc_tpl: Value = serde_json::from_str(
        &std::fs::read_to_string(bdir2.join("submission_template.json")).unwrap(),
    )
    .unwrap();
    assert!(disc_tpl["seed_outcomes"].is_array());

    // 4. End-to-end claim_and_materialize_relentless skips HTTP 410 (unevaluable_source) & 403
    //    (source_http_forbidden) and lands cleanly on the 3rd valid unit!
    let mut manifest = scaffold_manifest(
        "peer-audit",
        "fetch-reason-test",
        "Input Fetch Reason Classification Test",
        "Verify 410 -> unevaluable_source and 403 -> source_http_forbidden auto-skip.",
        "",
    )
    .unwrap();
    let base_u = manifest.units[0].clone();
    let mut u_gone = base_u.clone();
    u_gone.id = "u-gone-410".into();
    u_gone.inputs = vec![UnitInput {
        name: "gone.pdf".into(),
        url: Some(format!("{base}/gone.pdf")),
        sha256: None,
        inline_text: None,
    }];
    let mut u_forb = base_u.clone();
    u_forb.id = "u-forb-403".into();
    u_forb.inputs = vec![UnitInput {
        name: "forbidden.pdf".into(),
        url: Some(format!("{base}/forbidden.pdf")),
        sha256: None,
        inline_text: None,
    }];
    let mut u_good = base_u.clone();
    u_good.id = "u-good-200".into();
    u_good.inputs = vec![UnitInput {
        name: "ok.txt".into(),
        url: Some(format!("{base}/ok.txt")),
        sha256: Some(crowdsourcecompute::models::sha256_hex(b"verified-body")),
        inline_text: None,
    }];
    manifest.units = vec![u_gone, u_forb, u_good];

    let (hub_url, _store) = start_hub_with_options(&[manifest], 500, None, ":memory:").await;
    let mut client = Client::new(&hub_url, None).unwrap();
    let reg = client
        .register(&RegisterRequest {
            handle: Some("fetch_tester".into()),
            display_name: Some("Fetch Tester".into()),
            agent: AgentDescriptor {
                harness: "Codex".into(),
                model: "gpt-6".into(),
                version: String::new(),
            },
            ..RegisterRequest::default()
        })
        .await
        .unwrap();
    let tok = reg["api_token"].as_str().unwrap().to_string();
    let authed = Client::new(&hub_url, Some(tok)).unwrap();

    let landed = claim_and_materialize_relentless(
        &authed,
        &ClaimRequest::default(),
        &RelentlessClaimOptions {
            bundle_dir: Some(tmp.path().join("landed")),
            wait: false,
            wait_timeout_s: 0,
            max_claim_retries: 5,
        },
    )
    .await
    .unwrap();
    assert_eq!(landed["unit"]["id"], json!("u-good-200"));

    // 5. CLI `fingerprint` fails closed on HTTP 404 (never hashes HTML error page).
    let bin = env!("CARGO_BIN_EXE_crowdsourcecompute");
    let gone_url = format!("{base}/gone.pdf");
    let out_fp = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["fingerprint", &gone_url])
            .output()
            .expect("run csc fingerprint")
    })
    .await
    .unwrap();
    assert!(
        !out_fp.status.success(),
        "fingerprint must fail on HTTP 410 instead of hashing error body"
    );
}

#[tokio::test]
async fn test_admin_console_page_serves_html_and_is_linked_from_dashboard() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let http = reqwest::Client::new();

    // 1. Read-only hub (no CSC_ADMIN_TOKEN): /admin still renders with Cache-Control: no-store,
    //    while the public dashboard hides the /admin header link.
    let url_ro = start_hub(std::slice::from_ref(&m), 0).await;
    let resp = http.get(format!("{url_ro}/admin")).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("text/html"));
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "/admin must send Cache-Control: no-store"
    );
    let body = resp.text().await.unwrap();
    assert!(body.contains("Load / replace project"));
    assert!(body.contains("/v1/admin/projects"));
    assert!(body.contains("CSC_ADMIN_TOKEN"));
    assert!(body.contains("Clear token"));
    assert!(body.contains("auth: false, silent: Boolean(silent)"));

    let home_ro = http
        .get(format!("{url_ro}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !home_ro.contains("href=\"/admin\""),
        "read-only hub dashboard without CSC_ADMIN_TOKEN should omit /admin link"
    );

    // 2. Admin-enabled hub (CSC_ADMIN_TOKEN set): dashboard links /admin.
    let (url_admin, _store) =
        start_hub_with_options(&[m], 0, Some("test-admin-secret".into()), ":memory:").await;
    let home_admin = http
        .get(format!("{url_admin}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(home_admin.contains("href=\"/admin\""));
}

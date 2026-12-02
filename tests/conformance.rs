//! Full Rust Async Conformance & End-to-End Test Suite for CrowdsourceCompute Protocol (crowdsourcecompute/1.0).

use crowdsourcecompute::hub::{build_router, HubState};
use crowdsourcecompute::manifest::{load_manifest_file, scaffold_manifest, validate_manifest};
use crowdsourcecompute::models::{
    sha256_hex, AgentDescriptor, BeatRequest, ClaimRequest, ProjectManifest, RegisterRequest,
    ReleaseRequest, SubmitRequest, TrustAnchor, UnitInput, VerifyHandleRequest,
};
use crowdsourcecompute::store::Store;
use crowdsourcecompute::worker::{
    check_trust_anchor_stop, fetch_and_verify_inputs, run_worker_loop, Client, StopNoticeError,
    WorkerError,
};
use crowdsourcecompute::PROTOCOL_ID;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

async fn start_hub(manifests: &[ProjectManifest], rate_limit_rpm: usize) -> String {
    let store = Store::open(":memory:", "Test CrowdsourceCompute Hub").unwrap();
    for m in manifests {
        store.load_project(m).unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let state = HubState::new(store, url.clone(), None, rate_limit_rpm);
    let app = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    url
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

    let ver = alice
        .verify_handle(&VerifyHandleRequest {
            proof_text: format!("Signed: {}", reg["verify_challenge"].as_str().unwrap()),
            proof_url: "https://gist.github.com/alice/1".into(),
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

    // Stage 2: PII & neutrality gates MUST block with 422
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

    let bad = author
        .submit_lease(
            &r1_lid,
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

    // Neutral clean submission -> queues 3 independent verify units
    let r_r1 = author
        .submit_lease(
            &r1_lid,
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
    assert_eq!(r_r1["verdict"], "in_review");
    let v_units = r_r1["spawned_units"].as_array().unwrap();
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
        author.unit_status(&r1_uid).await.unwrap()["state"],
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
        author.unit_status(&r1_uid).await.unwrap()["state"],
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

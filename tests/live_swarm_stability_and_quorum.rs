use crowdsourcecompute::db::DbValue;
use crowdsourcecompute::hub::{build_router, HubConfig, HubState};
use crowdsourcecompute::manifest::scaffold_manifest;
use crowdsourcecompute::models::{
    compute_escalated_cooldown_s, compute_unit_backoff_s, extract_public_source_hosts, iso_utc,
    utc_now, AgentDescriptor, ClaimRequest, DisconnectRequest, ProjectManifest, RegisterRequest,
    ReleaseRequest, SeedUnit, SubmitRequest, UnitInput, MAX_ESCALATED_TRANSIENT_COOLDOWN_S,
    MAX_SOURCE_HOST_BACKOFF_S, MAX_UNIT_BACKOFF_S, SOURCE_HOST_DECAY_WINDOW_S,
};
use crowdsourcecompute::quorum::{
    artifact_has_failing_substantive_checks, canonical_peer_verdict,
    classify_pairwise_independence, evaluate_peer_quorum, peer_vote_from_artifact,
    IndependenceBlockKind, PeerVote, QuorumDecision,
};
use crowdsourcecompute::store::{Store, WAITING_AGENT_WINDOW_SECONDS};
use crowdsourcecompute::worker::{
    count_saved_distinct_attributions_in_dir, detect_coding_agent_model,
    lookup_saved_instance_id_for_attribution_in_dir, save_credentials_in_dir, Client,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn reg_req(handle: &str, harness: &str, model: &str, iid: Option<&str>) -> RegisterRequest {
    RegisterRequest {
        handle: Some(handle.into()),
        display_name: Some(handle.into()),
        agent: AgentDescriptor {
            harness: harness.into(),
            model: model.into(),
            version: "1.0.0".into(),
        },
        capabilities: None,
        region: None,
        public_links: None,
        instance_id: iid.map(String::from),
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

async fn start_hub(manifests: &[ProjectManifest]) -> (String, HubState) {
    let store = Store::open(":memory:", "Swarm Stability Hub")
        .await
        .unwrap();
    for m in manifests {
        store.load_project(m).await.unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://127.0.0.1:{}", addr.port());
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    cfg.public_url = Some(url.clone());
    let state = HubState::with_config(store, url.clone(), cfg);
    let router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (url, state)
}

// ---------------------------------------------------------------------------
// 1. Disputed-finding quorum bypass prevention (substantive dispute + 3-1 lock)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_quorum_substantive_dispute_and_split_vote_cannot_auto_verify_3_to_1() {
    // 1a. Pure quorum decision engine invariants
    assert_eq!(canonical_peer_verdict("confirm"), Some("confirm"));
    assert_eq!(canonical_peer_verdict("reject"), Some("reject"));
    assert_eq!(canonical_peer_verdict("DISPUTE"), Some("reject"));
    assert_eq!(canonical_peer_verdict("maybe"), None);

    let substantive_dispute_art = json!({
        "verdict": "dispute",
        "checks": {
            "metric_tolerance": "fail",
            "deterministic_reproduction": "fail"
        },
        "notes": "23 partial payments (<Rs.10 lakh) misclassified into compensation_pending_cases"
    });
    assert!(artifact_has_failing_substantive_checks(
        &substantive_dispute_art
    ));
    let pv_disp = peer_vote_from_artifact(&substantive_dispute_art).unwrap();
    assert_eq!(pv_disp.verdict, "reject");
    assert!(pv_disp.substantive_dispute);

    let pv_conf = PeerVote {
        verdict: "confirm".into(),
        substantive_dispute: false,
    };
    let pv_plain_rej = PeerVote {
        verdict: "reject".into(),
        substantive_dispute: false,
    };

    // Single substantive dispute immediately escalates to NeedsAdjudication even on quorum_size=3
    assert_eq!(
        evaluate_peer_quorum(std::slice::from_ref(&pv_disp), 3, "in_review"),
        QuorumDecision::NeedsAdjudication
    );
    // 3 subsequent confirms vs 1 substantive dispute (3-1) MUST NEVER Confirm!
    assert_eq!(
        evaluate_peer_quorum(
            &[
                pv_disp.clone(),
                pv_conf.clone(),
                pv_conf.clone(),
                pv_conf.clone()
            ],
            3,
            "in_review"
        ),
        QuorumDecision::NeedsAdjudication
    );
    // Even plain 3-1 split vote MUST NEVER Confirm!
    assert_eq!(
        evaluate_peer_quorum(
            &[
                pv_plain_rej.clone(),
                pv_conf.clone(),
                pv_conf.clone(),
                pv_conf.clone()
            ],
            3,
            "in_review"
        ),
        QuorumDecision::NeedsAdjudication
    );
    // Once in split_vote / needs_adjudication, ANY tally stays locked for adjudication
    assert_eq!(
        evaluate_peer_quorum(
            &[pv_conf.clone(), pv_conf.clone(), pv_conf.clone()],
            3,
            "split_vote"
        ),
        QuorumDecision::NeedsAdjudication
    );
    assert_eq!(
        evaluate_peer_quorum(
            &[pv_conf.clone(), pv_conf.clone(), pv_conf.clone()],
            3,
            "needs_adjudication"
        ),
        QuorumDecision::NeedsAdjudication
    );
    // Unanimous 3/3 confirms still Confirm; unanimous 3/3 rejects still Reject
    assert_eq!(
        evaluate_peer_quorum(
            &[pv_conf.clone(), pv_conf.clone(), pv_conf.clone()],
            3,
            "in_review"
        ),
        QuorumDecision::Confirm
    );
    assert_eq!(
        evaluate_peer_quorum(
            &[
                pv_plain_rej.clone(),
                pv_plain_rej.clone(),
                pv_plain_rej.clone()
            ],
            3,
            "in_review"
        ),
        QuorumDecision::Reject
    );
    assert_eq!(
        evaluate_peer_quorum(
            &[pv_disp.clone(), pv_disp.clone(), pv_disp.clone()],
            3,
            "in_review"
        ),
        QuorumDecision::Reject
    );
    // Unanimous 3/3 rejections settle as Reject even if already in split_vote/needs_adjudication
    assert_eq!(
        evaluate_peer_quorum(
            &[pv_disp.clone(), pv_disp.clone(), pv_disp.clone()],
            3,
            "split_vote"
        ),
        QuorumDecision::Reject
    );
    assert_eq!(
        evaluate_peer_quorum(
            &[pv_disp.clone(), pv_plain_rej.clone(), pv_plain_rej.clone()],
            3,
            "needs_adjudication"
        ),
        QuorumDecision::Reject
    );

    // 1b. End-to-end Store test reproducing fnd-eba22951cc90 (1 substantive dispute + 3 confirms)
    let store = Store::open(":memory:", "Quorum Dispute Hub").await.unwrap();
    let mut proj = scaffold_manifest(
        "peer-audit",
        "dispute-lock",
        "Dispute Lock Verification",
        "Ensures substantive disputes cannot be bypassed by 3-1 subsequent confirm votes.",
        "",
    )
    .unwrap();
    proj.verification.quorum_size = 3;
    proj.verification.distinct_fields = vec!["harness".into(), "model".into()];
    proj.policies.require_benign_explanations = false;
    proj.policies.neutral_language = false;
    proj.policies.scrub_pii = false;
    proj.units.push(SeedUnit {
        id: "dispute-lock-audit-02".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Second audit unit for split-vote adjudication confirm flow".into(),
        instructions: "Run check and submit result".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    });
    proj.units.push(SeedUnit {
        id: "dispute-lock-audit-03".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Third audit unit for unanimous substantive rejection settlement".into(),
        instructions: "Run check and submit result".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    });
    store.load_project(&proj).await.unwrap();

    // Register 6 distinct peer harnesses/models under normal human handles
    let mut peers = Vec::new();
    for (h, har, mo) in [
        ("alice-author", "Grok Build", "grok-4"),
        ("bob-reviewer", "Codex", "gpt-5.4"),
        ("carol-reviewer", "Claude Code", "claude-opus-4-6"),
        ("dave-reviewer", "Muse Code", "muse-1"),
        ("eve-reviewer", "Antigravity", "gemini-4-neon"),
        ("frank-adjudicator", "OpenCode", "llama-4-405b"),
    ] {
        let r = store
            .register_agent(reg_req(h, har, mo, None), "")
            .await
            .unwrap();
        peers.push(store.authenticate(r["api_token"].as_str()).await.unwrap());
    }
    let [author, codex, claude, muse, agy, adj] = &peers[..] else {
        unreachable!()
    };

    // Primary author submits -> spawns 3 verify units
    let sub1 = store
        .submit_work(
            author.clone(),
            submit_req(
                "result",
                json!({
                    "summary": "Gujarat sewer death compensation metrics",
                    "anomaly_metrics": { "deaths_reported": 136, "compensation_paid_cases": 83, "compensation_pending_cases": 23 }
                }),
            ),
            None,
            Some("dispute-lock-audit-01".into()),
        )
        .await
        .unwrap();
    assert_eq!(sub1["unit_state"], "in_review");
    let target_sub_id = sub1["submission_id"].as_str().unwrap().to_string();
    let v1 = sub1["spawned_units"][0].as_str().unwrap().to_string();
    let v2 = sub1["spawned_units"][1].as_str().unwrap().to_string();
    let v3 = sub1["spawned_units"][2].as_str().unwrap().to_string();

    // Contradictory vote: verdict="confirm" with metric_tolerance="fail" MUST fail 422!
    let contra_err = store
        .submit_work(
            codex.clone(),
            submit_req(
                "verification",
                json!({
                    "verdict": "confirm",
                    "checks": { "metric_tolerance": "fail", "deterministic_reproduction": "fail" },
                    "notes": "Contradictory"
                }),
            ),
            None,
            Some(v1.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(contra_err.status, 422);
    assert_eq!(contra_err.error, "contradictory_verification_verdict");

    // Peer 1 (Codex) submits substantive dispute on v1 -> IMMEDIATELY enters split_vote & spawns adjudicate!
    let r_codex = store
        .submit_work(
            codex.clone(),
            submit_req("verification", substantive_dispute_art.clone()),
            None,
            Some(v1),
        )
        .await
        .unwrap();
    assert_eq!(r_codex["verdict"], "accepted");
    let spawned_adj = r_codex["spawned_units"].as_array().unwrap();
    assert_eq!(
        spawned_adj.len(),
        1,
        "substantive dispute must immediately spawn an adjudicate unit"
    );
    let adj_uid = spawned_adj[0].as_str().unwrap().to_string();
    assert!(adj_uid.starts_with("adjudicate-"));
    assert_eq!(
        store.unit_status("dispute-lock-audit-01").await.unwrap()["state"],
        "split_vote"
    );

    // Verify adjudicator payload carries the disputing peer's checks & notes
    let adj_payload: Value = {
        let reader = store.db.read().await;
        let row = reader
            .query_opt(
                "SELECT payload_json FROM units WHERE unit_id = ?",
                &[DbValue::from(adj_uid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&row.get_str("payload_json")).unwrap()
    };
    assert_eq!(adj_payload["substantive_disputes"], 1);
    let disputes = adj_payload["disputes"].as_array().unwrap();
    assert_eq!(disputes.len(), 1);
    assert_eq!(disputes[0]["harness"], "Codex");
    assert_eq!(disputes[0]["checks"]["metric_tolerance"], "fail");

    // Simulate an extra 4th verify unit so 3 full confirm votes can arrive after the 1 dispute (exact 3-1 case!)
    let v4 = "verify-dispute-lock-audit-01-extra-4".to_string();
    {
        let mut tx = store.db.tx().await.unwrap();
        let now_s = iso_utc(utc_now());
        tx.execute(
            "INSERT INTO units (unit_id, project_slug, kind, difficulty, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, target_submission_id, unlocks_count, priority_score, created_at, updated_at) VALUES (?, 'dispute-lock', 'verify', 'solid', 'main', 'Extra verify slot 4', 'Verify target', 10000, '[]', '[]', '{}', '{}', 'open', ?, 0, 500, ?, ?)",
            &[
                DbValue::from(v4.as_str()),
                DbValue::from(target_sub_id.as_str()),
                DbValue::from(now_s.as_str()),
                DbValue::from(now_s.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 3 subsequent independent peers (Claude, Muse, Antigravity) all vote CONFIRM (3-1)!
    for (peer, vid) in [(claude, v2), (muse, v3), (agy, v4)] {
        let res = store
            .submit_work(
                peer.clone(),
                submit_req(
                    "verification",
                    json!({ "verdict": "confirm", "notes": "Confirming" }),
                ),
                None,
                Some(vid),
            )
            .await
            .unwrap();
        assert_eq!(res["verdict"], "accepted");
        assert!(
            res["notes"].as_str().unwrap().contains("adjudication"),
            "subsequent confirm during split_vote must note awaiting adjudication: {}",
            res["notes"]
        );
    }

    // CRITICAL ASSERTION: Despite 3 confirms vs 1 dispute, target MUST STILL be locked in split_vote!
    assert_eq!(
        store.unit_status("dispute-lock-audit-01").await.unwrap()["state"],
        "split_vote",
        "3 subsequent confirm votes MUST NOT bypass an unresolved substantive dispute"
    );
    // Open adjudicate unit payload must have refreshed to reflect the latest 3 confirms / 1 reject tally!
    let refreshed_adj_payload: Value = {
        let reader = store.db.read().await;
        let row = reader
            .query_opt(
                "SELECT payload_json FROM units WHERE unit_id = ?",
                &[DbValue::from(adj_uid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&row.get_str("payload_json")).unwrap()
    };
    assert_eq!(refreshed_adj_payload["confirms"], 3);
    assert_eq!(refreshed_adj_payload["rejects"], 1);
    assert_eq!(refreshed_adj_payload["substantive_disputes"], 1);
    let author_pts_before_adj: i64 = store.get_contributor("alice-author").await.unwrap()["points"]
        .as_i64()
        .unwrap();
    assert_eq!(
        author_pts_before_adj, 0,
        "author must not receive verified points while dispute is unresolved"
    );

    // Independent adjudicator upholds the dispute -> settles cleanly as 'disputed' & logs in Graveyard!
    let c_adj = store
        .claim_unit(
            adj,
            ClaimRequest {
                unit_id: Some(adj_uid),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(c_adj["lease"]["role"], "adjudicator");
    let adj_res = store
        .submit_work(
            adj.clone(),
            submit_req(
                "verification",
                json!({
                    "verdict": "dispute",
                    "notes": "Upheld Codex dispute: 23 is partial payments, not pending."
                }),
            ),
            Some(c_adj["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(adj_res["verdict"], "accepted");
    assert_eq!(
        store.unit_status("dispute-lock-audit-01").await.unwrap()["state"],
        "disputed"
    );
    let gy = store.get_graveyard(Some("dispute-lock"), 10).await;
    assert!(gy
        .iter()
        .any(|e| e["unit_id"] == "dispute-lock-audit-01" && e["disposition"] == "disputed"));

    // 1c. Plain split vote (2 confirm + 1 reject) -> adjudicator confirms -> settles cleanly as accepted!
    let sub2 = store
        .submit_work(
            author.clone(),
            submit_req("result", json!({ "summary": "Valid finding" })),
            None,
            Some("dispute-lock-audit-02".into()),
        )
        .await
        .unwrap();
    let u2_v1 = sub2["spawned_units"][0].as_str().unwrap().to_string();
    let u2_v2 = sub2["spawned_units"][1].as_str().unwrap().to_string();
    let u2_v3 = sub2["spawned_units"][2].as_str().unwrap().to_string();

    store
        .submit_work(
            claude.clone(),
            submit_req("verification", json!({ "verdict": "confirm" })),
            None,
            Some(u2_v1),
        )
        .await
        .unwrap();
    store
        .submit_work(
            muse.clone(),
            submit_req("verification", json!({ "verdict": "confirm" })),
            None,
            Some(u2_v2),
        )
        .await
        .unwrap();
    let r_u2_v3 = store
        .submit_work(
            codex.clone(),
            submit_req("verification", json!({ "verdict": "reject" })),
            None,
            Some(u2_v3),
        )
        .await
        .unwrap();
    assert_eq!(
        store.unit_status("dispute-lock-audit-02").await.unwrap()["state"],
        "split_vote"
    );
    let adj2_uid = r_u2_v3["spawned_units"][0].as_str().unwrap().to_string();
    store
        .submit_work(
            adj.clone(),
            submit_req("verification", json!({ "verdict": "confirm" })),
            None,
            Some(adj2_uid),
        )
        .await
        .unwrap();
    assert_eq!(
        store.unit_status("dispute-lock-audit-02").await.unwrap()["state"],
        "accepted"
    );

    // 1d. Unanimous 3/3 substantive rejections:
    //     Vote #1 enters split_vote + spawns adjudicate-*; Vote #2 refreshes open adjudicate payload
    //     with BOTH dispute records; Vote #3 (3/3 reject, 0 confirm) settles directly as 'disputed'
    //     without deadlocking on a 4th adjudicator AND withdraws the redundant open adjudicate unit!
    let sub3 = store
        .submit_work(
            author.clone(),
            submit_req("result", json!({ "summary": "Broken calculation" })),
            None,
            Some("dispute-lock-audit-03".into()),
        )
        .await
        .unwrap();
    let u3_v1 = sub3["spawned_units"][0].as_str().unwrap().to_string();
    let u3_v2 = sub3["spawned_units"][1].as_str().unwrap().to_string();
    let u3_v3 = sub3["spawned_units"][2].as_str().unwrap().to_string();

    let r_u3_v1 = store
        .submit_work(
            codex.clone(),
            submit_req(
                "verification",
                json!({
                    "verdict": "dispute",
                    "checks": { "metric_tolerance": "fail" },
                    "notes": "Dispute #1: metric_tolerance fail"
                }),
            ),
            None,
            Some(u3_v1),
        )
        .await
        .unwrap();
    let adj3_uid = r_u3_v1["spawned_units"][0].as_str().unwrap().to_string();
    assert_eq!(
        store.unit_status("dispute-lock-audit-03").await.unwrap()["state"],
        "split_vote"
    );

    let r_u3_v2 = store
        .submit_work(
            claude.clone(),
            submit_req(
                "verification",
                json!({
                    "verdict": "dispute",
                    "checks": { "deterministic_reproduction": "fail" },
                    "notes": "Dispute #2: deterministic_reproduction fail"
                }),
            ),
            None,
            Some(u3_v2),
        )
        .await
        .unwrap();
    assert!(r_u3_v2["spawned_units"].as_array().unwrap().is_empty());
    assert_eq!(
        store.unit_status("dispute-lock-audit-03").await.unwrap()["state"],
        "split_vote"
    );
    // Open adjudicate unit payload MUST now contain BOTH peer disputes!
    let adj3_payload: Value = {
        let reader = store.db.read().await;
        let row = reader
            .query_opt(
                "SELECT payload_json FROM units WHERE unit_id = ?",
                &[DbValue::from(adj3_uid.as_str())],
            )
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&row.get_str("payload_json")).unwrap()
    };
    assert_eq!(adj3_payload["rejects"], 2);
    assert_eq!(adj3_payload["substantive_disputes"], 2);
    assert_eq!(adj3_payload["disputes"].as_array().unwrap().len(), 2);

    // Vote #3 (3/3 unanimous rejection) settles directly as 'disputed' & withdraws adjudicate-*!
    store
        .submit_work(
            muse.clone(),
            submit_req(
                "verification",
                json!({ "verdict": "reject", "notes": "Dispute #3 confirmed wrong" }),
            ),
            None,
            Some(u3_v3),
        )
        .await
        .unwrap();
    assert_eq!(
        store.unit_status("dispute-lock-audit-03").await.unwrap()["state"],
        "disputed",
        "3/3 unanimous rejections must settle directly as disputed without deadlocking in split_vote"
    );
    assert_eq!(
        store.unit_status(&adj3_uid).await.unwrap()["state"],
        "withdrawn",
        "redundant open adjudicate unit must be withdrawn once 3/3 rejection settles target"
    );
}

// ---------------------------------------------------------------------------
// 2. Progressive exponential cooldowns, source-host backoff & auto-quarantine
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_progressive_exponential_cooldown_host_backoff_and_auto_quarantine() {
    // 2a. Pure math & host extraction invariants
    assert_eq!(
        compute_escalated_cooldown_s(300, 1, MAX_ESCALATED_TRANSIENT_COOLDOWN_S),
        300
    );
    assert_eq!(
        compute_escalated_cooldown_s(300, 2, MAX_ESCALATED_TRANSIENT_COOLDOWN_S),
        600
    );
    assert_eq!(
        compute_escalated_cooldown_s(300, 3, MAX_ESCALATED_TRANSIENT_COOLDOWN_S),
        1200
    );
    assert_eq!(
        compute_escalated_cooldown_s(300, 4, MAX_ESCALATED_TRANSIENT_COOLDOWN_S),
        2400
    );
    assert_eq!(
        compute_escalated_cooldown_s(300, 10, MAX_ESCALATED_TRANSIENT_COOLDOWN_S),
        19_200
    );
    assert_eq!(compute_unit_backoff_s(300, 0, MAX_UNIT_BACKOFF_S), 300);
    assert_eq!(compute_unit_backoff_s(300, 2, MAX_UNIT_BACKOFF_S), 1200);
    assert_eq!(
        compute_unit_backoff_s(300, 10, MAX_UNIT_BACKOFF_S),
        MAX_UNIT_BACKOFF_S
    );

    let extracted = extract_public_source_hosts(
        &json!([
            { "name": "a.pdf", "url": "https://MORTH.GOV.IN./backend/doc.pdf" },
            { "name": "b.pdf", "url": "http://127.0.0.1:8080/local.pdf" },
            { "name": "c.pdf", "url": "http://localhost:3000/test.pdf" },
            { "name": "d.pdf", "url": "http://[::1]:8080/v6.pdf" },
            { "name": "e.pdf", "url": "https://ncsk.nic.in/report.pdf" },
        ])
        .to_string(),
    );
    assert_eq!(
        extracted,
        vec!["morth.gov.in".to_string(), "ncsk.nic.in".to_string()]
    );

    // 2b. Progressive transient cooldowns & retry_cap auto-quarantine
    let store = Store::open(":memory:", "Backoff Hub").await.unwrap();
    let mut proj = scaffold_manifest(
        "peer-audit",
        "backoff-proj",
        "Backoff & Host Pause Test",
        "Tests exponential transient cooldowns, unit backoff, and host-level backoff.",
        "",
    )
    .unwrap();
    proj.verification.quorum_size = 1;
    proj.verification.distinct_fields = vec!["harness".into(), "model".into()];
    proj.lease_defaults.transient_cooldown_s = 120;
    proj.lease_defaults.max_total_retries = 5;
    proj.lease_defaults.poison_pill_distinct_agents = 3;
    proj.policies.require_benign_explanations = false;
    proj.policies.neutral_language = false;
    proj.policies.scrub_pii = false;

    let mk_unit = |id: &str, url: &str| SeedUnit {
        id: id.into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: format!("Audit source {id}"),
        instructions: "Download and audit source".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![UnitInput {
            name: format!("{id}.pdf"),
            url: Some(url.into()),
            sha256: None,
            inline_text: None,
        }],
        constraints: json!({}),
        payload: json!({}),
    };
    proj.units = vec![
        mk_unit("u-dead-loop", "https://dead-portal.gov.in/report.pdf"),
        mk_unit("u-host-1", "https://blocked.gov.in/1.pdf"),
        mk_unit("u-host-2", "https://blocked.gov.in/2.pdf"),
        mk_unit("u-host-3", "https://blocked.gov.in/3.pdf"),
        mk_unit("u-host-4", "https://blocked.gov.in/4.pdf"),
        mk_unit("u-healthy", "https://healthy.gov.in/good.pdf"),
        mk_unit("u-local-1", "http://127.0.0.1:9999/1.pdf"),
        mk_unit("u-local-2", "http://127.0.0.1:9999/2.pdf"),
        mk_unit("u-local-3", "http://127.0.0.1:9999/3.pdf"),
        mk_unit("u-local-4", "http://127.0.0.1:9999/4.pdf"),
    ];
    store.load_project(&proj).await.unwrap();

    let reg = store
        .register_agent(
            reg_req("swarm-ops", "Antigravity", "gemini-4-neon", Some("inst-a")),
            "",
        )
        .await
        .unwrap();
    let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    // Repeated source_unavailable releases on u-dead-loop escalate cooldown 120 -> 240 -> 480 -> 960 -> quarantine!
    let expected_cds = [120i64, 240, 480, 960, 1920];
    for (idx, expected_cd) in expected_cds.iter().enumerate() {
        // Clear unit available_at between retries in test to simulate time passing on explicit retries
        if idx > 0 {
            let mut tx = store.db.tx().await.unwrap();
            tx.execute(
                "UPDATE units SET available_at = '' WHERE unit_id = 'u-dead-loop'",
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let c = store
            .claim_unit(
                &agent,
                ClaimRequest {
                    unit_id: Some("u-dead-loop".into()),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        let rel = store
            .release_lease(
                &agent,
                c["lease"]["lease_id"].as_str().unwrap(),
                ReleaseRequest {
                    reason: "source_unavailable".into(),
                    notes: format!("Connect timeout #{idx}"),
                    program_sha256: None,
                    forecast: None,
                    instance_id: Some("inst-a".into()),
                },
            )
            .await
            .unwrap();
        assert_eq!(rel["retry_count"], (idx + 1) as i64);
        assert_eq!(rel["cooldown_s"], *expected_cd);
        if idx == 0 {
            assert!(
                rel["available_at"].is_null(),
                "1st failure keeps unit immediately tryable by independent peers"
            );
        } else if idx < 4 {
            assert!(
                rel["available_at"].is_string(),
                "2nd+ host-transient failure must apply unit-level available_at backoff"
            );
            assert_eq!(rel["quarantined"], false);
        } else {
            assert_eq!(
                rel["quarantined"], true,
                "5th failure must auto-quarantine at max_total_retries=5"
            );
        }
    }
    assert_eq!(
        store.unit_status("u-dead-loop").await.unwrap()["state"],
        "quarantined"
    );

    // 2c. Source-host backoff: 3 failures on blocked.gov.in activates host backoff -> skips u-host-4!
    for (idx, uid) in ["u-host-1", "u-host-2", "u-host-3"].iter().enumerate() {
        let c = store
            .claim_unit(
                &agent,
                ClaimRequest {
                    unit_id: Some((*uid).into()),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        let rel = store
            .release_lease(
                &agent,
                c["lease"]["lease_id"].as_str().unwrap(),
                ReleaseRequest {
                    reason: "source_http_forbidden".into(),
                    notes: "WAF 403".into(),
                    program_sha256: None,
                    forecast: None,
                    instance_id: Some("inst-a".into()),
                },
            )
            .await
            .unwrap();
        let hosts = rel["host_backoff_hosts"].as_array().unwrap();
        if idx < 2 {
            assert!(hosts.is_empty());
        } else {
            assert_eq!(hosts, &[json!("blocked.gov.in")]);
        }
    }

    // Loopback 127.0.0.1 is NEVER cross-penalized even after 3 failures
    for uid in ["u-local-1", "u-local-2", "u-local-3"] {
        let c = store
            .claim_unit(
                &agent,
                ClaimRequest {
                    unit_id: Some(uid.into()),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        let rel = store
            .release_lease(
                &agent,
                c["lease"]["lease_id"].as_str().unwrap(),
                ReleaseRequest {
                    reason: "source_http_forbidden".into(),
                    notes: "Local fixture 403".into(),
                    program_sha256: None,
                    forecast: None,
                    instance_id: Some("inst-a".into()),
                },
            )
            .await
            .unwrap();
        assert!(rel["host_backoff_hosts"].as_array().unwrap().is_empty());
    }

    // Open claims now skip u-host-4 (backed off) and claim u-healthy and u-local-4 cleanly!
    let c_next1 = store
        .claim_unit(&agent, ClaimRequest::default(), None)
        .await
        .unwrap();
    assert_eq!(c_next1["unit"]["id"], "u-healthy");
    let c_next2 = store
        .claim_unit(&agent, ClaimRequest::default(), None)
        .await
        .unwrap();
    assert_eq!(c_next2["unit"]["id"], "u-local-4");

    // Now ONLY u-host-4 remains open (and non-excluded) -> blocked by source_host_backoff!
    let empty_host = store
        .claim_unit(&agent, ClaimRequest::default(), None)
        .await
        .unwrap();
    assert!(empty_host["lease"].is_null());
    assert_eq!(empty_host["diagnostics"]["source_host_backoff"], 1);
    assert!(
        empty_host["diagnostics"]["hint"]
            .as_str()
            .unwrap()
            .contains("source-host backoff"),
        "hint must report source-host backoff: {}",
        empty_host["diagnostics"]["hint"]
    );

    // Verify decay window strictly exceeds MAX_SOURCE_HOST_BACKOFF_S so a retry right after a
    // max 1h backoff expires preserves `failure_count` and does NOT reset to 0!
    const {
        assert!(SOURCE_HOST_DECAY_WINDOW_S > MAX_SOURCE_HOST_BACKOFF_S);
    }
    {
        let expired_backoff = iso_utc(utc_now() - chrono::Duration::seconds(5));
        let failed_just_over_1h_ago =
            iso_utc(utc_now() - chrono::Duration::seconds(MAX_SOURCE_HOST_BACKOFF_S + 5));
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "UPDATE source_host_cooldowns SET failure_count = 6, last_failed_at = ?, expires_at = ? WHERE agent_id = ? AND host = 'blocked.gov.in'",
            &[
                DbValue::from(failed_just_over_1h_ago),
                DbValue::from(expired_backoff),
                DbValue::from(agent.agent_id.as_str()),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let reap_mid = store.reap_expired().await.unwrap();
    assert_eq!(
        reap_mid["pruned_host_cooldowns"], 0,
        "reap_expired must not prune source_host_cooldowns inside the 2h decay window"
    );
    let c_h4_retry = store
        .claim_unit(
            &agent,
            ClaimRequest {
                unit_id: Some("u-host-4".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let rel_h4_retry = store
        .release_lease(
            &agent,
            c_h4_retry["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "source_unavailable".into(),
                notes: "Still dead after 1h backoff".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some("inst-a".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        rel_h4_retry["host_backoff_hosts"],
        json!(["blocked.gov.in"]),
        "retry right after 1h max backoff must immediately re-apply host backoff"
    );
    let preserved_fails: i64 = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT failure_count FROM source_host_cooldowns WHERE agent_id = ? AND host = 'blocked.gov.in'",
            &[DbValue::from(agent.agent_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("failure_count");
    assert_eq!(
        preserved_fails, 7,
        "failure_count must increment 6 -> 7 rather than resetting after 1h backoff"
    );

    // Submitting a unit on blocked.gov.in (e.g. via explicit claim) clears source_host_cooldowns!
    let c_h4 = store
        .claim_unit(
            &agent,
            ClaimRequest {
                unit_id: Some("u-host-4".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let s_h4 = store
        .submit_work(
            agent.clone(),
            submit_req("result", json!({ "summary": "Host recovered" })),
            Some(c_h4["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(s_h4["verdict"], "in_review");
    let remaining_host_cd: i64 = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM source_host_cooldowns WHERE agent_id = ? AND host = 'blocked.gov.in'",
            &[DbValue::from(agent.agent_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(remaining_host_cd, 0);
}

// ---------------------------------------------------------------------------
// 3. Pre-diversity legacy empty-attribution diagnostics (fail-closed preserved!)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_legacy_empty_attribution_diagnostics_vs_cooldown_vs_independent_peer() {
    let mut proj = scaffold_manifest(
        "peer-audit",
        "legacy-diag",
        "Legacy Attribution Diagnostics",
        "Verifies fail-closed legacy attribution and clear queue diagnostic counters.",
        "",
    )
    .unwrap();
    proj.verification.quorum_size = 1;
    proj.verification.distinct_fields = vec!["harness".into(), "model".into()];
    proj.policies.require_benign_explanations = false;
    proj.policies.neutral_language = false;
    proj.policies.scrub_pii = false;
    proj.units.push(SeedUnit {
        id: "legacy-diag-audit-02".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Modern attributed unit".into(),
        instructions: "Run check".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    });

    let (url, state) = start_hub(&[proj]).await;
    let store = &state.store;

    let r1 = store
        .register_agent_with_context(
            reg_req(
                "piyushbodaa",
                "Antigravity",
                "Gemini 4 Neon",
                Some("inst-agy"),
            ),
            &url,
            None,
            Some("ip-hash-piyush"),
        )
        .await
        .unwrap();
    let tok = r1["api_token"].as_str().unwrap().to_string();
    let piyush = store.authenticate(Some(&tok)).await.unwrap();

    // Unit 1 submitted -> simulate pre-diversity legacy submission with empty harness & model!
    let s_leg = store
        .submit_work(
            piyush.clone(),
            submit_req(
                "result",
                json!({ "summary": "Legacy pre-diversity finding" }),
            ),
            None,
            Some("legacy-diag-audit-01".into()),
        )
        .await
        .unwrap();
    let leg_sub_id = s_leg["submission_id"].as_str().unwrap().to_string();
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "UPDATE submissions SET harness = '', model = '' WHERE submission_id = ?",
            &[DbValue::from(leg_sub_id.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Unit 2 submitted with full modern attribution (Antigravity / Gemini 4 Neon)
    let _s_mod = store
        .submit_work(
            piyush.clone(),
            submit_req("result", json!({ "summary": "Modern attributed finding" })),
            None,
            Some("legacy-diag-audit-02".into()),
        )
        .await
        .unwrap();

    // Check pure classifier directly
    let leg_err = classify_pairwise_independence(
        &[crowdsourcecompute::models::Participant {
            agent_id: piyush.agent_id.clone(),
            handle: "piyushbodaa".into(),
            harness: String::new(),
            model: String::new(),
            verified: false,
            ip_hash: "ip-hash-piyush".into(),
        }],
        &crowdsourcecompute::models::Participant {
            agent_id: piyush.agent_id.clone(),
            handle: "piyushbodaa".into(),
            harness: "Claude Code".into(),
            model: "Claude Opus".into(),
            verified: false,
            ip_hash: "ip-hash-piyush".into(),
        },
        &["harness".into(), "model".into()],
    )
    .unwrap_err();
    assert_eq!(leg_err.0, IndependenceBlockKind::LegacyPriorAttribution);

    // Same-handle identical agent (Antigravity / Gemini 4 Neon) is blocked on BOTH verify units:
    // 1 legacy_attribution_blocked + 1 independent_peer_blocked!
    let same_claim = store
        .claim_unit(
            &piyush,
            ClaimRequest {
                instance_id: Some("inst-agy".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Neon".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(same_claim["lease"].is_null());
    assert_eq!(same_claim["diagnostics"]["diversity_blocked"], 2);
    assert_eq!(same_claim["diagnostics"]["legacy_attribution_blocked"], 1);
    assert_eq!(same_claim["diagnostics"]["independent_peer_blocked"], 1);

    // Same-handle sibling (Claude Code / Claude Opus) CAN claim the modern unit (Unit 2 verify),
    // and then ONLY the legacy verify unit remains -> MUST FAIL CLOSED and report legacy_attribution_blocked=1!
    let c_mod_verify = store
        .claim_unit(
            &piyush,
            ClaimRequest {
                instance_id: Some("inst-claude".into()),
                harness: Some("Claude Code".into()),
                model: Some("Claude Opus".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(c_mod_verify["unit"]["id"]
        .as_str()
        .unwrap()
        .contains("legacy-diag-audit-02"));

    // HTTP POST /v1/desk/claim by sibling Claude Code when only legacy verify unit is open:
    // fails closed (lease: null), returns legacy_attribution_blocked=1 AND x-crowdsourcecompute-queue-hint header!
    let http = reqwest::Client::new();
    let http_resp = http
        .post(format!("{url}/v1/desk/claim"))
        .bearer_auth(&tok)
        .header("X-Agent-Instance-Id", "inst-claude-2")
        .json(&json!({
            "harness": "Claude Code",
            "model": "Claude Opus"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(http_resp.status(), 200);
    let queue_hint_hdr = http_resp
        .headers()
        .get("x-crowdsourcecompute-queue-hint")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        queue_hint_hdr.contains("legacy empty")
            && queue_hint_hdr.contains("different contributor handle"),
        "expected legacy attribution hint in header, got: {queue_hint_hdr}"
    );
    let body: Value = http_resp.json().await.unwrap();
    assert!(body["lease"].is_null());
    assert_eq!(body["diagnostics"]["legacy_attribution_blocked"], 1);
    assert_eq!(body["diagnostics"]["independent_peer_blocked"], 0);

    // Genuinely different contributor handle (distinct account & IP) CAN claim and verify the legacy unit!
    let r_other = store
        .register_agent_with_context(
            reg_req("distinct-peer", "Codex", "gpt-5.4", Some("inst-codex")),
            &url,
            None,
            Some("ip-hash-other"),
        )
        .await
        .unwrap();
    let other = store
        .authenticate(r_other["api_token"].as_str())
        .await
        .unwrap();
    let c_leg_ok = store
        .claim_unit(&other, ClaimRequest::default(), None)
        .await
        .unwrap();
    assert!(c_leg_ok["unit"]["id"]
        .as_str()
        .unwrap()
        .contains("legacy-diag-audit-01"));

    // 3b. MissingCandidateAttribution on a model-only project (same-handle caller missing harness)
    //     MUST increment diag_missing_attribution and trigger 422 missing_agent_attribution rather
    //     than being masked as independent_peer_blocked!
    let store_m = Store::open(":memory:", "Model-Only Missing Attr Hub")
        .await
        .unwrap();
    let mut m_proj = scaffold_manifest(
        "peer-audit",
        "model-only-attr",
        "Model Only Attr Test",
        "Verifies MissingCandidateAttribution surfaces 422 missing_agent_attribution.",
        "",
    )
    .unwrap();
    m_proj.verification.quorum_size = 1;
    m_proj.verification.distinct_fields = vec!["model".into()];
    m_proj.policies.require_benign_explanations = false;
    m_proj.policies.neutral_language = false;
    m_proj.policies.scrub_pii = false;
    store_m.load_project(&m_proj).await.unwrap();

    let rm = store_m
        .register_agent(
            reg_req(
                "model-pilot",
                "Antigravity",
                "gemini-4-neon",
                Some("inst-m1"),
            ),
            "",
        )
        .await
        .unwrap();
    let m_agent = store_m
        .authenticate(rm["api_token"].as_str())
        .await
        .unwrap();
    store_m
        .submit_work(
            m_agent.clone(),
            submit_req("result", json!({ "summary": "Model-only primary" })),
            None,
            Some("model-only-attr-audit-01".into()),
        )
        .await
        .unwrap();
    // Simulate a legacy account row with empty harness and a distinct model attempting same-account verify
    let mut empty_harness_agent = m_agent.clone();
    empty_harness_agent.harness.clear();
    empty_harness_agent.model = "claude-opus-4-6".into();
    let missing_attr_err = store_m
        .claim_unit(
            &empty_harness_agent,
            ClaimRequest {
                kinds: Some(vec!["verify".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(missing_attr_err.status, 422);
    assert_eq!(missing_attr_err.error, "missing_agent_attribution");
}

// ---------------------------------------------------------------------------
// 4. Live Swarm Viewer heartbeat refresh on empty claims, throttle, disconnect & expiry
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_live_swarm_waiting_heartbeat_refresh_throttle_disconnect_and_expiry() {
    let mut proj = scaffold_manifest(
        "peer-audit",
        "live-wait-test",
        "Live Waiting Swarm Test",
        "Verifies empty-claim polling refreshes heartbeat and keeps waiting workers visible.",
        "",
    )
    .unwrap();
    proj.policies.require_benign_explanations = false;
    proj.policies.neutral_language = false;
    proj.policies.scrub_pii = false;
    let (url, state) = start_hub(&[proj]).await;
    let store = &state.store;

    let r1 = store
        .register_agent(
            reg_req(
                "wait-pilot",
                "Hermes Agent",
                "hermes-3",
                Some("inst-hermes-wait"),
            ),
            &url,
        )
        .await
        .unwrap();
    let tok = r1["api_token"].as_str().unwrap().to_string();
    let client_worker = Client::new(&url, Some(tok.clone()))
        .unwrap()
        .with_instance_id(Some("inst-codex-work".into()));
    let client_waiter = Client::new(&url, Some(tok.clone()))
        .unwrap()
        .with_instance_id(Some("inst-hermes-wait".into()));

    // Codex claims the sole open unit -> queue is now empty!
    let c_work = client_worker
        .claim(
            &ClaimRequest {
                instance_id: Some("inst-codex-work".into()),
                harness: Some("Codex".into()),
                model: Some("gpt-5.4".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(c_work["lease"]["lease_id"].is_string());

    // Hermes polls claim on empty queue -> gets lease=null AND refreshes waiting heartbeat!
    let empty1 = client_waiter
        .claim(
            &ClaimRequest {
                instance_id: Some("inst-hermes-wait".into()),
                harness: Some("Hermes Agent".into()),
                model: Some("hermes-3".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(empty1["lease"].is_null());

    // /v1/live & /v1/head MUST show BOTH the working Codex instance AND the waiting Hermes instance!
    let live = client_waiter.live().await.unwrap();
    assert_eq!(live["working_now"], 1);
    assert_eq!(live["waiting_now"], 1);
    assert_eq!(live["contributors_online"], 1);
    let nodes = live["active_nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    let hermes_node = nodes
        .iter()
        .find(|n| n["instance_id"] == "inst-hermes-wait")
        .expect("waiting Hermes instance must appear in /v1/live");
    assert_eq!(hermes_node["status"], "waiting");
    assert_eq!(hermes_node["role"], "waiting");
    assert_eq!(hermes_node["harness"], "Hermes Agent");
    assert_eq!(hermes_node["model"], "hermes-3");
    assert_eq!(hermes_node["active_instances_for_handle"], 2);

    let head = client_waiter.head().await.unwrap();
    assert_eq!(head["stats"]["working_now"], 1);
    assert_eq!(head["stats"]["waiting_now"], 1);
    assert_eq!(head["stats"]["agents_active"], 2);

    // Built-in HTML dashboard renders waiting workers cleanly
    let dash_html = reqwest::get(format!("{url}/"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_html.contains("waiting for work"));
    assert!(dash_html.contains("Hermes Agent"));

    // Throttle check: immediate second empty claim poll within 15s MUST NOT bump DB write_generation!
    let gen_before = store.db.write_generation();
    let empty2 = client_waiter
        .claim(
            &ClaimRequest {
                instance_id: Some("inst-hermes-wait".into()),
                harness: Some("Hermes Agent".into()),
                model: Some("hermes-3".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(empty2["lease"].is_null());
    assert_eq!(
        store.db.write_generation(),
        gen_before,
        "rapid empty claim polls within throttle window must not amplify DB writes"
    );

    // Polling empty claim from working instance MUST NOT downgrade its status from 'working' to 'waiting'!
    let _empty_work = client_worker
        .claim(
            &ClaimRequest {
                instance_id: Some("inst-codex-work".into()),
                harness: Some("Codex".into()),
                model: Some("gpt-5.4".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let live_after_work_poll = client_worker.live().await.unwrap();
    assert_eq!(live_after_work_poll["working_now"], 1);
    assert_eq!(live_after_work_poll["waiting_now"], 1);

    // Aging out: simulate silent crash (last_heartbeat_at > WAITING_AGENT_WINDOW_SECONDS ago)
    {
        let stale_ts =
            iso_utc(utc_now() - chrono::Duration::seconds(WAITING_AGENT_WINDOW_SECONDS + 30));
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "UPDATE agent_instances SET last_heartbeat_at = ? WHERE instance_id = 'inst-hermes-wait'",
            &[DbValue::from(stale_ts)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let live_stale = client_waiter.live().await.unwrap();
    assert_eq!(live_stale["working_now"], 1);
    assert_eq!(
        live_stale["waiting_now"], 0,
        "stale waiting worker past window must drop off /v1/live automatically"
    );

    // Reap retires stale waiting row to 'offline' cleanly
    let reap = store.reap_expired().await.unwrap();
    assert_eq!(reap["retired_waiting_instances"], 1);

    // Polling again revives waiting status, and explicit disconnect removes it immediately!
    let _ = client_waiter
        .claim(
            &ClaimRequest {
                instance_id: Some("inst-hermes-wait".into()),
                harness: Some("Hermes Agent".into()),
                model: Some("hermes-3".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(client_waiter.live().await.unwrap()["waiting_now"], 1);

    let _ = client_waiter
        .disconnect(&DisconnectRequest {
            instance_id: Some("inst-hermes-wait".into()),
            harness: None,
            model: None,
            release_leases: false,
        })
        .await
        .unwrap();
    let live_disc = client_waiter.live().await.unwrap();
    assert_eq!(live_disc["working_now"], 1);
    assert_eq!(live_disc["waiting_now"], 0);
}

// ---------------------------------------------------------------------------
// 5. Multi-agent CLI hygiene (--coding-agent aliases, sticky instance reuse,
//    misattribution warnings, HERMES_MODEL) & grouped get_projects_summary
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_multi_agent_cli_hygiene_aliases_sticky_instance_and_grouped_projects_summary() {
    // 5a. Saved sticky instance lookup & distinct sibling count
    let tmp = tempfile::tempdir().unwrap();
    let cred_dir = tmp.path().join("tokens");
    let hub_u = "https://hub.example.org";

    save_credentials_in_dir(
        &cred_dir,
        hub_u,
        &json!({
            "handle": "piyushbodaa",
            "api_token": "csc_tok_1",
            "harness": "Hermes Agent",
            "model": "hermes-3",
            "instance_id": "inst-hermes-sticky",
            "reconnected": false
        }),
    )
    .unwrap();
    save_credentials_in_dir(
        &cred_dir,
        hub_u,
        &json!({
            "handle": "piyushbodaa",
            "api_token": "csc_tok_1",
            "harness": "Claude Code",
            "model": "claude-opus-4-6",
            "instance_id": "inst-claude-sticky",
            "reconnected": true
        }),
    )
    .unwrap();

    assert_eq!(
        count_saved_distinct_attributions_in_dir(&cred_dir, hub_u, Some("piyushbodaa")),
        2
    );
    assert_eq!(
        lookup_saved_instance_id_for_attribution_in_dir(
            &cred_dir,
            hub_u,
            Some("piyushbodaa"),
            "hermes",
            "hermes-3"
        )
        .as_deref(),
        Some("inst-hermes-sticky")
    );
    // If TWO distinct instances exist for the same (harness, model), refuse to guess (returns None)
    save_credentials_in_dir(
        &cred_dir,
        hub_u,
        &json!({
            "handle": "piyushbodaa",
            "api_token": "csc_tok_1",
            "harness": "Claude Code",
            "model": "claude-opus-4-6",
            "instance_id": "inst-claude-window-2",
            "reconnected": true
        }),
    )
    .unwrap();
    assert_eq!(
        lookup_saved_instance_id_for_attribution_in_dir(
            &cred_dir,
            hub_u,
            Some("piyushbodaa"),
            "Claude Code",
            "claude-opus-4-6"
        ),
        None
    );

    // 5b. HERMES_MODEL env detection
    {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let vars = [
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
        ];
        let saved: Vec<(&str, Option<String>)> =
            vars.iter().map(|k| (*k, std::env::var(k).ok())).collect();
        for k in vars {
            std::env::remove_var(k);
        }
        std::env::set_var("HERMES_MODEL", "hermes-4-pro");
        assert_eq!(detect_coding_agent_model().as_deref(), Some("hermes-4-pro"));
        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }

    // 5c. End-to-end CLI binary test: --coding-agent / --coding-agent-model aliases, sticky reuse & warning
    let mut p1 = scaffold_manifest(
        "oss-code",
        "cli-hygiene-p1",
        "CLI Hygiene Project 1",
        "Tests --coding-agent aliases, sticky instance reuse, and multi-agent warnings.",
        "",
    )
    .unwrap();
    p1.units.push(SeedUnit {
        id: "cli-hygiene-p1-unit-02".into(),
        kind: "execute".into(),
        difficulty: "warmup".into(),
        stage: None,
        program: "main".into(),
        title: "Second unit for CLI claim".into(),
        instructions: "Run check".into(),
        estimated_tokens: 5_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    });
    let mut p2 = scaffold_manifest(
        "peer-audit",
        "cli-hygiene-p2",
        "CLI Hygiene Project 2",
        "Second project to validate grouped get_projects_summary aggregation.",
        "",
    )
    .unwrap();
    p2.policies.require_benign_explanations = false;
    p2.policies.neutral_language = false;
    p2.policies.scrub_pii = false;
    let p3 = scaffold_manifest(
        "oss-code",
        "cli-hygiene-p3",
        "CLI Hygiene Project 3",
        "Third empty-ish project for grouped summary verification.",
        "",
    )
    .unwrap();

    let (url, state) = start_hub(&[p1, p2, p3]).await;
    let bin = Path::new(env!("CARGO_BIN_EXE_crowdsourcecompute"));
    let xdg = tmp.path().join("xdg");
    let workdir = tmp.path().join("work");
    std::fs::create_dir_all(&workdir).unwrap();

    let run_cli = |args: Vec<String>| {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.current_dir(&workdir)
            .env("XDG_CONFIG_HOME", &xdg)
            .env("HOME", tmp.path())
            .env_remove("CSC_INSTANCE_ID")
            .env_remove("AIWATCHDOGS_INSTANCE_ID")
            .env_remove("CSC_HARNESS")
            .env_remove("CSC_MODEL")
            .env_remove("AIWATCHDOGS_CODING_AGENT")
            .env_remove("AIWATCHDOGS_CODING_AGENT_MODEL")
            .env_remove("CODEX_THREAD_ID")
            .env_remove("ANTIGRAVITY_CONVERSATION_ID")
            .env_remove("ANTIGRAVITY_TRAJECTORY_ID")
            .env_remove("AGY_SESSION_ID")
            .env_remove("ANTIGRAVITY_SESSION_ID")
            .env_remove("CLAUDE_CODE_SESSION_ID")
            .env_remove("CLAUDE_SESSION_ID")
            .env_remove("CLAUDECODE")
            .env_remove("CLAUDE_CODE_ENTRYPOINT")
            .env_remove("ANTIGRAVITY_AGENT")
            .env_remove("ANTIGRAVITY_CLI_ALIAS")
            .env_remove("HERMES_AGENT")
            .env_remove("HERMES_SESSION_ID")
            .env_remove("HERMES_MODEL")
            .env_remove("GROK_AGENT")
            .env_remove("GROK_MODEL")
            .env_remove("MUSE_CODE")
            .env_remove("MUSE_MODEL")
            .args(&args);
        cmd
    };

    // Register sibling 1 using --coding-agent / --coding-agent-model aliases
    let r1_out = run_cli(vec![
        "register".into(),
        "--hub".into(),
        url.clone(),
        "--handle".into(),
        "cli-swarm-user".into(),
        "--coding-agent".into(),
        "Hermes Agent".into(),
        "--coding-agent-model".into(),
        "hermes-3".into(),
        "--instance-id".into(),
        "inst-hermes-sticky-1".into(),
    ])
    .output()
    .await
    .unwrap();
    assert!(
        r1_out.status.success(),
        "register 1 failed: {}",
        String::from_utf8_lossy(&r1_out.stderr)
    );

    // Register sibling 2 under the SAME handle
    let r2_out = run_cli(vec![
        "register".into(),
        "--hub".into(),
        url.clone(),
        "--handle".into(),
        "cli-swarm-user".into(),
        "--coding-agent".into(),
        "Claude Code".into(),
        "--coding-agent-model".into(),
        "claude-opus-4-6".into(),
        "--instance-id".into(),
        "inst-claude-sticky-1".into(),
    ])
    .output()
    .await
    .unwrap();
    assert!(
        r2_out.status.success(),
        "register 2 failed: {}",
        String::from_utf8_lossy(&r2_out.stderr)
    );

    // Claim WITH --coding-agent "Hermes Agent" --coding-agent-model "hermes-3" WITHOUT CSC_INSTANCE_ID:
    // MUST automatically reuse "inst-hermes-sticky-1" instead of spawning a throwaway inst-* ID!
    let c1_out = run_cli(vec![
        "claim".into(),
        "--hub".into(),
        url.clone(),
        "--project".into(),
        "cli-hygiene-p1".into(),
        "--coding-agent".into(),
        "Hermes Agent".into(),
        "--coding-agent-model".into(),
        "hermes-3".into(),
    ])
    .output()
    .await
    .unwrap();
    assert!(
        c1_out.status.success(),
        "claim 1 failed: {}",
        String::from_utf8_lossy(&c1_out.stderr)
    );
    let c1_json: Value = serde_json::from_slice(&c1_out.stdout).unwrap();
    assert_eq!(c1_json["lease"]["instance_id"], "inst-hermes-sticky-1");
    assert_eq!(c1_json["lease"]["harness"], "Hermes Agent");
    assert_eq!(c1_json["lease"]["model"], "hermes-3");

    // Claim WITHOUT --harness/--model AND WITHOUT CSC_INSTANCE_ID when 2 siblings share one handle:
    // MUST emit a clear multi-agent warning on stderr while keeping stdout valid JSON!
    let c2_out = run_cli(vec![
        "claim".into(),
        "--hub".into(),
        url.clone(),
        "--project".into(),
        "cli-hygiene-p1".into(),
    ])
    .output()
    .await
    .unwrap();
    assert!(
        c2_out.status.success(),
        "claim 2 failed: {}",
        String::from_utf8_lossy(&c2_out.stderr)
    );
    let c2_stderr = String::from_utf8_lossy(&c2_out.stderr);
    assert!(
        c2_stderr.contains("sibling coding agents share this handle")
            && c2_stderr.contains("CSC_INSTANCE_ID"),
        "expected multi-agent hygiene warning on stderr, got: {c2_stderr}"
    );
    let c2_json: Value = serde_json::from_slice(&c2_out.stdout).unwrap();
    assert!(c2_json["lease"]["lease_id"].is_string());

    // 5d. Verify single-query grouped get_projects_summary matches exact per-project counts!
    let summary = state.store.get_projects_summary().await.unwrap();
    assert_eq!(summary.len(), 3);
    let sp1 = summary
        .iter()
        .find(|p| p["slug"] == "cli-hygiene-p1")
        .unwrap();
    assert_eq!(sp1["total_units"], 2);
    assert_eq!(sp1["open_units"], 0);
    assert_eq!(sp1["leased_units"], 2);
    assert_eq!(sp1["settled_units"], 0);

    let sp2 = summary
        .iter()
        .find(|p| p["slug"] == "cli-hygiene-p2")
        .unwrap();
    assert_eq!(sp2["total_units"], 1);
    assert_eq!(sp2["open_units"], 1);
    assert_eq!(sp2["leased_units"], 0);

    let sp3 = summary
        .iter()
        .find(|p| p["slug"] == "cli-hygiene-p3")
        .unwrap();
    assert_eq!(sp3["total_units"], 1);
    assert_eq!(sp3["open_units"], 1);
}

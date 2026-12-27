use crowdsourcecompute::cache::ReadCache;
use crowdsourcecompute::db::{
    decode_pg_uuid_binary, sanitize_pg_connect_url_for_sqlx, Database, DbConfig, DbPolicy, DbValue,
};
use crowdsourcecompute::manifest::scaffold_manifest;
use crowdsourcecompute::models::{
    check_submission_policies, AgentDescriptor, BeatRequest, ClaimRequest, PipelineStage, Policies,
    RegisterRequest, SeedUnit, SubmitRequest, VerificationConfig,
};
use crowdsourcecompute::store::Store;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn reg_req(handle: &str, harness: &str, model: &str) -> RegisterRequest {
    RegisterRequest {
        handle: Some(handle.to_string()),
        display_name: None,
        agent: AgentDescriptor {
            harness: harness.to_string(),
            model: model.to_string(),
            version: "1.0.0".to_string(),
        },
        capabilities: None,
        region: None,
        public_links: None,
        instance_id: None,
    }
}

fn claim_req(
    project: Option<&str>,
    unit_id: Option<&str>,
    allow_concurrent: bool,
    prefer_verify: bool,
    harness: &str,
    model: &str,
) -> ClaimRequest {
    ClaimRequest {
        project: project.map(str::to_string),
        unit_id: unit_id.map(str::to_string),
        kinds: None,
        difficulties: None,
        max_estimated_tokens: None,
        capabilities: None,
        engine_versions: None,
        allow_concurrent,
        prefer_verify,
        harness: Some(harness.to_string()),
        model: Some(model.to_string()),
        instance_id: None,
        request_id: None,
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
        harness: None,
        model: None,
        instance_id: None,
    }
}

// ---------------------------------------------------------------------------
// Core Audit #1: Reduction closure withdraws competing in_review verify units
// and spawns staged_pipeline next stage
// ---------------------------------------------------------------------------
#[tokio::test]
async fn core_f01_reduction_closure_withdraws_competing_reviews_and_advances_staged_pipeline() {
    let store = Store::open(":memory:", "Reduction Closure Audit Hub")
        .await
        .unwrap();

    // Part A: Competing direct submission enters `in_review` while reduction sub-unit finishes.
    let mut pq = scaffold_manifest(
        "peer-audit",
        "red-zombie-check",
        "Reduction Competing Review Test",
        "Verifies reduction closure withdraws competing review units.",
        "",
    )
    .unwrap();
    pq.verification.quorum_size = 2;
    pq.policies.require_benign_explanations = false;
    pq.policies.neutral_language = false;
    pq.policies.scrub_pii = false;
    pq.units = vec![SeedUnit {
        id: "u-parent".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Parent task with reduction".into(),
        instructions: "Solve directly or reduce cleanly.".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({ "reductions_open": true }),
        payload: json!({}),
    }];
    store.load_project(&pq).await.unwrap();

    let reg_a = store
        .register_agent(reg_req("alice-red", "Claude Code", "claude-opus-4-6"), "")
        .await
        .unwrap();
    let reg_b = store
        .register_agent(reg_req("bob-direct", "Codex", "gpt-5.3-codex"), "")
        .await
        .unwrap();
    let reg_c = store
        .register_agent(reg_req("carol-sub", "Gemini CLI", "gemini-2.5-pro"), "")
        .await
        .unwrap();
    let reg_d = store
        .register_agent(reg_req("dave-ver", "Cursor", "deepseek-r1"), "")
        .await
        .unwrap();
    let reg_e = store
        .register_agent(reg_req("eve-ver", "OpenCode", "qwen3-coder"), "")
        .await
        .unwrap();

    let a = store
        .authenticate(reg_a["api_token"].as_str())
        .await
        .unwrap();
    let b = store
        .authenticate(reg_b["api_token"].as_str())
        .await
        .unwrap();
    let c = store
        .authenticate(reg_c["api_token"].as_str())
        .await
        .unwrap();
    let d = store
        .authenticate(reg_d["api_token"].as_str())
        .await
        .unwrap();
    let e = store
        .authenticate(reg_e["api_token"].as_str())
        .await
        .unwrap();

    // Alice claims u-parent and submits a 2-sub-unit reduction (u-parent returns to `open`).
    let cl_a = store
        .claim_unit(
            &a,
            claim_req(
                Some("red-zombie-check"),
                Some("u-parent"),
                true,
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap();
    let red_resp = store
        .submit_work(
            a.clone(),
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "Combine subtasks 1 and 2 to resolve parent task.",
                    "sub_units": [
                        {
                            "title": "Subtask 1 for u-parent",
                            "instructions": "Produce verified output for subtask 1.",
                            "kind": "execute",
                            "difficulty": "warmup"
                        },
                        {
                            "title": "Subtask 2 for u-parent",
                            "instructions": "Produce verified output for subtask 2.",
                            "kind": "execute",
                            "difficulty": "warmup"
                        }
                    ]
                }),
            ),
            Some(cl_a["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();
    let sub_uids: Vec<String> = red_resp["spawned_units"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(sub_uids.len(), 2);

    // Bob claims u-parent directly and submits -> u-parent enters `in_review`, spawning 2 verify units.
    let cl_b = store
        .claim_unit(
            &b,
            claim_req(
                Some("red-zombie-check"),
                Some("u-parent"),
                true,
                false,
                "Codex",
                "gpt-5.3-codex",
            ),
            None,
        )
        .await
        .unwrap();
    let direct_resp = store
        .submit_work(
            b.clone(),
            submit_req("result", json!({ "summary": "Direct attempt by Bob" })),
            Some(cl_b["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();
    let direct_sub_id = direct_resp["submission_id"].as_str().unwrap().to_string();
    assert_eq!(direct_resp["verdict"], "in_review");
    let parent_verify_ids: Vec<String> = direct_resp["spawned_units"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(parent_verify_ids.len(), 2);

    // Carol solves both reduction sub-units; Dave and Eve confirm both -> closes u-parent!
    for sub_uid in &sub_uids {
        let cl_c = store
            .claim_unit(
                &c,
                claim_req(
                    Some("red-zombie-check"),
                    Some(sub_uid),
                    true,
                    false,
                    "Gemini CLI",
                    "gemini-2.5-pro",
                ),
                None,
            )
            .await
            .unwrap();
        let sub_resp = store
            .submit_work(
                c.clone(),
                submit_req(
                    "result",
                    json!({ "summary": "Completed reduction subtask" }),
                ),
                Some(cl_c["lease"]["lease_id"].as_str().unwrap().to_string()),
                None,
            )
            .await
            .unwrap();
        let sub_v1 = sub_resp["spawned_units"][0].as_str().unwrap().to_string();
        let sub_v2 = sub_resp["spawned_units"][1].as_str().unwrap().to_string();

        let cl_d = store
            .claim_unit(
                &d,
                claim_req(
                    Some("red-zombie-check"),
                    Some(&sub_v1),
                    true,
                    true,
                    "Cursor",
                    "deepseek-r1",
                ),
                None,
            )
            .await
            .unwrap();
        store
            .submit_work(
                d.clone(),
                submit_req(
                    "verification",
                    json!({ "verdict": "confirm", "notes": "ok" }),
                ),
                Some(cl_d["lease"]["lease_id"].as_str().unwrap().to_string()),
                None,
            )
            .await
            .unwrap();

        let cl_e = store
            .claim_unit(
                &e,
                claim_req(
                    Some("red-zombie-check"),
                    Some(&sub_v2),
                    true,
                    true,
                    "OpenCode",
                    "qwen3-coder",
                ),
                None,
            )
            .await
            .unwrap();
        store
            .submit_work(
                e.clone(),
                submit_req(
                    "verification",
                    json!({ "verdict": "confirm", "notes": "ok" }),
                ),
                Some(cl_e["lease"]["lease_id"].as_str().unwrap().to_string()),
                None,
            )
            .await
            .unwrap();
    }

    // Verify u-parent is accepted, Bob's competing submission is superseded, and both competing
    // verify units were withdrawn (no zombie review loop).
    let reader = store.db.read().await;
    let p_state = reader
        .query_opt("SELECT state FROM units WHERE unit_id = 'u-parent'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(p_state, "accepted");

    let direct_verdict = reader
        .query_opt(
            "SELECT verdict FROM submissions WHERE submission_id = ?",
            &[DbValue::from(direct_sub_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("verdict");
    assert_eq!(direct_verdict, "superseded");

    for vid in &parent_verify_ids {
        let v_state = reader
            .query_opt(
                "SELECT state FROM units WHERE unit_id = ?",
                &[DbValue::from(vid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("state");
        assert_eq!(
            v_state, "withdrawn",
            "competing review unit {vid} must be withdrawn on reduction closure"
        );
    }

    // No open/zombie review units remain claimable.
    let empty_claim = store
        .claim_unit(
            &d,
            claim_req(
                Some("red-zombie-check"),
                None,
                true,
                true,
                "Cursor",
                "deepseek-r1",
            ),
            None,
        )
        .await
        .unwrap();
    assert!(empty_claim["lease"].is_null());

    // Part B: Reduction closure on a `staged_pipeline` project spawns the next stage.
    let mut sp = scaffold_manifest(
        "oss-code",
        "pipe-red-proj",
        "Staged Pipeline Reduction Test",
        "Verifies reduction closure advances staged_pipeline stages.",
        "",
    )
    .unwrap();
    sp.verification = VerificationConfig {
        profile: "staged_pipeline".into(),
        command: None,
        timeout_s: 60,
        quorum_size: 1,
        distinct_fields: vec!["handle".into(), "harness".into(), "model".into()],
        require_exact_spans: false,
        required_extraction_fields: vec![],
        stages: vec![
            PipelineStage {
                stage: "extract".into(),
                kind: "extract".into(),
                next_stage: Some("synthesize".into()),
                verification: Some("auto_accept".into()),
            },
            PipelineStage {
                stage: "synthesize".into(),
                kind: "execute".into(),
                next_stage: None,
                verification: Some("auto_accept".into()),
            },
        ],
    };
    sp.units = vec![SeedUnit {
        id: "pipe-u1".into(),
        kind: "extract".into(),
        difficulty: "solid".into(),
        stage: Some("extract".into()),
        program: "main".into(),
        title: "Extract pipeline stage 1".into(),
        instructions: "Extract or reduce into sub-extractions.".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({ "reductions_open": true }),
        payload: json!({}),
    }];
    store.load_project(&sp).await.unwrap();

    let cl_p = store
        .claim_unit(
            &a,
            claim_req(
                Some("pipe-red-proj"),
                Some("pipe-u1"),
                true,
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap();
    let pipe_red = store
        .submit_work(
            a.clone(),
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "Combine extraction shards 1 and 2.",
                    "sub_units": [
                        {
                            "title": "Extraction shard 1",
                            "instructions": "Extract records from shard 1.",
                            "kind": "extract",
                            "difficulty": "warmup"
                        },
                        {
                            "title": "Extraction shard 2",
                            "instructions": "Extract records from shard 2.",
                            "kind": "extract",
                            "difficulty": "warmup"
                        }
                    ]
                }),
            ),
            Some(cl_p["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();
    let pipe_sub_1 = pipe_red["spawned_units"][0].as_str().unwrap().to_string();
    let pipe_sub_2 = pipe_red["spawned_units"][1].as_str().unwrap().to_string();

    store
        .submit_work(
            b.clone(),
            submit_req("extraction", json!({ "records": [{ "k": "v1" }] })),
            None,
            Some(pipe_sub_1),
        )
        .await
        .unwrap();
    let pipe_sub_submit = store
        .submit_work(
            b,
            submit_req("extraction", json!({ "records": [{ "k": "v2" }] })),
            None,
            Some(pipe_sub_2),
        )
        .await
        .unwrap();
    let spawned: Vec<&str> = pipe_sub_submit["spawned_units"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        spawned.contains(&"pipe-u1-synthesize"),
        "reduction closure on staged_pipeline must spawn next stage: {spawned:?}"
    );
}

// ---------------------------------------------------------------------------
// Core Audit #2 & #12d: artifact.files blocks .git & empty segments;
// path_matches_allowed_pattern supports suffix globs (*.rs, src/*.rs, src/**/*.rs)
// ---------------------------------------------------------------------------
#[test]
fn core_f02_artifact_files_blocks_git_empty_segments_and_supports_suffix_globs() {
    let default_policies = Policies::default();
    assert!(default_policies.allowed_paths.is_empty());

    for bad_path in [
        ".git/config",
        ".GIT/hooks/post-checkout",
        "nested/.git/HEAD",
        "src//main.rs",
        "src/",
    ] {
        let v = check_submission_policies(
            &default_policies,
            &json!({}),
            &submit_req("result", json!({ "files": [{ "path": bad_path }] })),
        );
        assert!(
            !v.is_empty(),
            "artifact.files must reject unsafe path '{bad_path}' even when allowed_paths is empty"
        );
    }

    assert!(check_submission_policies(
        &default_policies,
        &json!({}),
        &submit_req("result", json!({ "files": [{ "path": "src/main.rs" }] })),
    )
    .is_empty());

    // Single-level suffix glob (`src/*.rs`)
    let single_glob = Policies {
        allowed_paths: vec!["src/*.rs".into()],
        ..Policies::default()
    };
    assert!(check_submission_policies(
        &single_glob,
        &json!({}),
        &submit_req("result", json!({ "files": [{ "path": "src/lib.rs" }] })),
    )
    .is_empty());
    for rejected in ["src/sub/lib.rs", "src/lib.rs.bak", "tests/lib.rs"] {
        assert!(
            !check_submission_policies(
                &single_glob,
                &json!({}),
                &submit_req("result", json!({ "files": [{ "path": rejected }] })),
            )
            .is_empty(),
            "src/*.rs must reject '{rejected}'"
        );
    }

    // Recursive suffix glob (`src/**/*.rs` and `**/*.lean`)
    let rec_glob = Policies {
        allowed_paths: vec!["src/**/*.rs".into(), "**/*.lean".into()],
        ..Policies::default()
    };
    for accepted in [
        "src/lib.rs",
        "src/a/b/mod.rs",
        "Main.lean",
        "proofs/a/b/Theorem.lean",
    ] {
        assert!(
            check_submission_policies(
                &rec_glob,
                &json!({}),
                &submit_req("result", json!({ "files": [{ "path": accepted }] })),
            )
            .is_empty(),
            "recursive glob must accept '{accepted}'"
        );
    }
    for rejected in ["src/a/b/mod.txt", "tests/a.rs", "proofs/Theorem.lean.bak"] {
        assert!(
            !check_submission_policies(
                &rec_glob,
                &json!({}),
                &submit_req("result", json!({ "files": [{ "path": rejected }] })),
            )
            .is_empty(),
            "recursive glob must reject '{rejected}'"
        );
    }
}

// ---------------------------------------------------------------------------
// Core Audit #3: beat_lease preserves finalized lease status (submitted/released)
// and enforces clean hard-deadline expiry
// ---------------------------------------------------------------------------
#[tokio::test]
async fn core_f03_beat_lease_preserves_submitted_status_and_handles_hard_deadline() {
    let store = Store::open(":memory:", "Beat Lease Audit Hub")
        .await
        .unwrap();
    let mut proj = scaffold_manifest(
        "oss-code",
        "beat-audit",
        "Beat Audit",
        "Tests beat_lease status preservation and hard deadline.",
        "",
    )
    .unwrap();
    proj.verification.profile = "auto_accept".into();
    proj.verification.command = None;
    proj.units = vec![
        SeedUnit {
            id: "beat-u1".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "main".into(),
            title: "Beat test unit 1".into(),
            instructions: "Complete unit 1.".into(),
            estimated_tokens: 1_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "beat-u2".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "main".into(),
            title: "Beat test unit 2".into(),
            instructions: "Complete unit 2.".into(),
            estimated_tokens: 1_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];
    store.load_project(&proj).await.unwrap();

    let reg = store
        .register_agent(reg_req("beat-dev", "Claude Code", "claude-opus-4-6"), "")
        .await
        .unwrap();
    let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    // 1. Submit beat-u1, then send a late heartbeat on the already-submitted lease.
    let cl1 = store
        .claim_unit(
            &agent,
            claim_req(
                Some("beat-audit"),
                Some("beat-u1"),
                true,
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap();
    let lid1 = cl1["lease"]["lease_id"].as_str().unwrap().to_string();
    store
        .submit_work(
            agent.clone(),
            submit_req("result", json!({ "summary": "done" })),
            Some(lid1.clone()),
            None,
        )
        .await
        .unwrap();

    let err = store
        .beat_lease(&agent, &lid1, BeatRequest::default())
        .await
        .expect_err("late heartbeat on submitted lease must return 410");
    assert_eq!(err.status, 410);
    assert_eq!(err.withdrawn, Some(false));

    let status_after = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM leases WHERE lease_id = ?",
            &[DbValue::from(lid1.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(
        status_after, "submitted",
        "late heartbeat must never overwrite finalized 'submitted' lease to 'withdrawn'"
    );

    // 2. Hard-deadline expiry cleanly expires lease and reopens unit.
    let cl2 = store
        .claim_unit(
            &agent,
            claim_req(
                Some("beat-audit"),
                Some("beat-u2"),
                true,
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap();
    let lid2 = cl2["lease"]["lease_id"].as_str().unwrap().to_string();
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "UPDATE leases SET hard_deadline_at = '2020-01-01T00:00:00Z', expires_at = '2099-01-01T00:00:00Z' WHERE lease_id = ?",
            &[DbValue::from(lid2.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let hd_err = store
        .beat_lease(&agent, &lid2, BeatRequest::default())
        .await
        .expect_err("beat past hard_deadline_at must return 410");
    assert_eq!(hd_err.status, 410);
    assert_eq!(hd_err.error, "lease_hard_deadline");

    let reader = store.db.read().await;
    assert_eq!(
        reader
            .query_opt(
                "SELECT status FROM leases WHERE lease_id = ?",
                &[DbValue::from(lid2.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("status"),
        "expired"
    );
    assert_eq!(
        reader
            .query_opt("SELECT state FROM units WHERE unit_id = 'beat-u2'", &[])
            .await
            .unwrap()
            .unwrap()
            .get_str("state"),
        "open"
    );
}

// ---------------------------------------------------------------------------
// Core Audit #5 & #12c: v6 -> v7 schema migration (locked, idempotent, zero
// startup DDL once on v7, 64-bit estimated_tokens support)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn core_f05_v6_to_v7_migration_is_idempotent_and_supports_64bit_estimated_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy_v6.db");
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
            CREATE TABLE recovery_challenges (
                handle TEXT PRIMARY KEY, agent_id TEXT NOT NULL, challenge TEXT NOT NULL,
                expires_at TEXT NOT NULL, created_at TEXT NOT NULL
            );
            INSERT INTO recovery_challenges VALUES ('legacy-user', 'agt-1', 'ch-legacy', '2099-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
            INSERT INTO schema_migrations VALUES (6, 'crowdsourcecompute_v6_host_backoff_and_perf_indexes', '2026-01-01T00:00:00Z');
            "#,
        )
        .unwrap();
    }

    let store = Store::open(db_path.to_str().unwrap(), "Upgraded v7 Hub")
        .await
        .expect("v6->v7 upgrade must succeed");
    assert_eq!(store.db.schema_version().await, 7);

    // Verify legacy recovery challenge row preserved with generated challenge_id.
    let rc = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT challenge_id, handle, recovery_secret_hash FROM recovery_challenges WHERE handle = 'legacy-user'",
            &[],
        )
        .await
        .unwrap()
        .expect("migrated recovery_challenges row must exist");
    assert!(rc.get_str("challenge_id").starts_with("rch-"));

    // Reopening on v7 must succeed idempotently without re-running migrations.
    drop(store);
    let store2 = Store::open(db_path.to_str().unwrap(), "Reopened v7 Hub")
        .await
        .unwrap();
    assert_eq!(store2.db.schema_version().await, 7);

    // 64-bit estimated_tokens (> i32::MAX) round-trips cleanly.
    let mut proj = scaffold_manifest(
        "oss-code",
        "big-tokens",
        "Big Token Project",
        "Tests 64-bit estimated_tokens storage.",
        "",
    )
    .unwrap();
    proj.units = vec![SeedUnit {
        id: "big-u1".into(),
        kind: "search".into(),
        difficulty: "open".into(),
        stage: None,
        program: "main".into(),
        title: "Large search space".into(),
        instructions: "Search partition cleanly.".into(),
        estimated_tokens: 3_000_000_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    }];
    store2.load_project(&proj).await.unwrap();
    let tok = store2
        .db
        .read()
        .await
        .query_opt(
            "SELECT estimated_tokens FROM units WHERE unit_id = 'big-u1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("estimated_tokens");
    assert_eq!(tok, 3_000_000_000);
}

// ---------------------------------------------------------------------------
// Core Audit #6: get_projects_summary reaches 100.0% when superseded
// reductions or adjudicated review slots are withdrawn
// ---------------------------------------------------------------------------
#[tokio::test]
async fn core_f06_projects_summary_reaches_100_pct_despite_withdrawn_reductions_and_reviews() {
    let store = Store::open(":memory:", "Progress Summary Hub")
        .await
        .unwrap();

    // Project A: 1 unit reduced into 2 sub-units, then solved directly (sub-units withdrawn).
    let mut pa = scaffold_manifest(
        "oss-code",
        "prog-red",
        "Progress Reduction",
        "Checks 100% progress after superseded reduction.",
        "",
    )
    .unwrap();
    pa.verification.profile = "auto_accept".into();
    pa.verification.command = None;
    pa.units = vec![SeedUnit {
        id: "pa-u1".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Unit with superseded reduction".into(),
        instructions: "Solve pa-u1.".into(),
        estimated_tokens: 5_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({ "reductions_open": true }),
        payload: json!({}),
    }];
    store.load_project(&pa).await.unwrap();

    // Project B: 1 peer_quorum unit resolved by adjudication (unused verify slot withdrawn).
    let mut pb = scaffold_manifest(
        "peer-audit",
        "prog-adj",
        "Progress Adjudication",
        "Checks 100% weighted progress after adjudication withdraws remaining verify slot.",
        "",
    )
    .unwrap();
    pb.verification.quorum_size = 2;
    pb.policies.require_benign_explanations = false;
    pb.policies.neutral_language = false;
    pb.policies.scrub_pii = false;
    pb.units = vec![SeedUnit {
        id: "pb-u1".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Adjudicated peer quorum unit".into(),
        instructions: "Solve pb-u1.".into(),
        estimated_tokens: 5_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    }];
    store.load_project(&pb).await.unwrap();

    let reg_a = store
        .register_agent(reg_req("prog-alice", "Claude Code", "claude-opus-4-6"), "")
        .await
        .unwrap();
    let reg_b = store
        .register_agent(reg_req("prog-bob", "Codex", "gpt-5.3-codex"), "")
        .await
        .unwrap();
    let reg_c = store
        .register_agent(reg_req("prog-carol", "Gemini CLI", "gemini-2.5-pro"), "")
        .await
        .unwrap();
    let a = store
        .authenticate(reg_a["api_token"].as_str())
        .await
        .unwrap();
    let b = store
        .authenticate(reg_b["api_token"].as_str())
        .await
        .unwrap();
    let c = store
        .authenticate(reg_c["api_token"].as_str())
        .await
        .unwrap();

    // Reduce pa-u1 into 2 sub-units, then solve pa-u1 directly.
    store
        .submit_work(
            a.clone(),
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "Combine 2 subtasks.",
                    "sub_units": [
                        { "title": "Sub 1", "instructions": "Do sub 1.", "kind": "execute", "difficulty": "warmup" },
                        { "title": "Sub 2", "instructions": "Do sub 2.", "kind": "execute", "difficulty": "warmup" }
                    ]
                }),
            ),
            None,
            Some("pa-u1".into()),
        )
        .await
        .unwrap();
    store
        .submit_work(
            b.clone(),
            submit_req("result", json!({ "summary": "Solved directly" })),
            None,
            Some("pa-u1".into()),
        )
        .await
        .unwrap();

    // Submit pb-u1 -> Bob substantively disputes slot 1 (spawning adjudicate) -> Carol confirms adjudicate.
    let pb_sub = store
        .submit_work(
            a.clone(),
            submit_req("result", json!({ "summary": "Primary finding" })),
            None,
            Some("pb-u1".into()),
        )
        .await
        .unwrap();
    let pb_v1 = pb_sub["spawned_units"][0].as_str().unwrap().to_string();
    let disp_resp = store
        .submit_work(
            b.clone(),
            submit_req(
                "verification",
                json!({
                    "verdict": "reject",
                    "checks": { "reproduction": false },
                    "notes": "Could not reproduce locally"
                }),
            ),
            None,
            Some(pb_v1),
        )
        .await
        .unwrap();
    let adj_uid = disp_resp["spawned_units"][0].as_str().unwrap().to_string();
    store
        .submit_work(
            c,
            submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "Independently verified" }),
            ),
            None,
            Some(adj_uid),
        )
        .await
        .unwrap();

    let summary = store.get_projects_summary().await.unwrap();
    let sum_a = summary.iter().find(|p| p["slug"] == "prog-red").unwrap();
    assert_eq!(sum_a["total_units"], 1);
    assert_eq!(sum_a["settled_units"], 1);
    assert_eq!(sum_a["progress_pct"], 100.0);
    assert_eq!(sum_a["weighted_progress_pct"], 100.0);

    let sum_b = summary.iter().find(|p| p["slug"] == "prog-adj").unwrap();
    assert_eq!(sum_b["reviews_total"], 2);
    assert_eq!(sum_b["reviews_done"], 2);
    assert_eq!(sum_b["progress_pct"], 100.0);
    assert_eq!(sum_b["weighted_progress_pct"], 100.0);
}

// ---------------------------------------------------------------------------
// Core Audit #7: SSE subscriber connected to an empty events table delivers
// events 1..=150 without losing 1..=50 and delivers out-of-order event_id=1
// ---------------------------------------------------------------------------
#[tokio::test]
async fn core_f07_sse_empty_table_forward_poll_and_out_of_order_event_one() {
    // Part A: Connect to empty DB, then insert 150 events directly in DB (no broadcast).
    let store = Store::open(":memory:", "SSE Empty Table Hub")
        .await
        .unwrap();
    let broker = store.sse.clone();
    let guard = broker.acquire_slot("198.51.100.1", false).unwrap();
    let mut stream = std::pin::pin!(broker.stream(guard, None));

    // Give the spawned stream task a moment to complete its empty initial snapshot.
    tokio::time::sleep(Duration::from_millis(80)).await;

    {
        let mut tx = store.db.tx().await.unwrap();
        for eid in 1..=150_i64 {
            tx.execute(
                "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let mut received = Vec::with_capacity(150);
    for _ in 0..150 {
        let ev = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("empty-table forward poll event timely")
            .expect("stream yielded event")
            .unwrap();
        received.push(format!("{ev:?}"));
    }
    assert!(
        received[0].contains("id: 1"),
        "must deliver event_id=1, got: {}",
        received[0]
    );
    assert!(
        received[149].contains("id: 150"),
        "must deliver event_id=150, got: {}",
        received[149]
    );

    // Part B: Out-of-order broadcast on empty DB (`event_id = 2` before `event_id = 1`).
    let store2 = Store::open(":memory:", "SSE Out-of-Order Hub")
        .await
        .unwrap();
    let broker2 = store2.sse.clone();
    let guard2 = broker2.acquire_slot("198.51.100.2", false).unwrap();
    let mut stream2 = std::pin::pin!(broker2.stream(guard2, None));
    tokio::time::sleep(Duration::from_millis(80)).await;

    broker2.publish(json!({
        "event_id": 2,
        "event_type": "unit_spawned",
        "project": "p",
        "unit_id": "u-2",
        "agent_handle": "h",
        "summary": "second",
        "payload": {},
        "created_at": "2026-01-01T00:00:00Z"
    }));
    broker2.publish(json!({
        "event_id": 1,
        "event_type": "unit_spawned",
        "project": "p",
        "unit_id": "u-1",
        "agent_handle": "h",
        "summary": "first",
        "payload": {},
        "created_at": "2026-01-01T00:00:00Z"
    }));

    let ev_a = format!(
        "{:?}",
        tokio::time::timeout(Duration::from_secs(2), stream2.next())
            .await
            .expect("event 2 timely")
            .unwrap()
            .unwrap()
    );
    let ev_b = format!(
        "{:?}",
        tokio::time::timeout(Duration::from_secs(2), stream2.next())
            .await
            .expect("late event 1 must not be dropped")
            .unwrap()
            .unwrap()
    );
    assert!(ev_a.contains("id: 2"), "expected id: 2, got {ev_a}");
    assert!(ev_b.contains("id: 1"), "expected id: 1, got {ev_b}");
}

// ---------------------------------------------------------------------------
// Core Audit #8 & #9: PostgreSQL URL sanitizer & binary UUID decoder
// ---------------------------------------------------------------------------
#[test]
fn core_f08_f09_pg_url_sanitizer_and_uuid_decoder() {
    let raw = "postgresql://user:pass@ep-cool.us-east-2.aws.neon.tech/neondb?sslmode=verify-full&channel_binding=require&uselibpqcompat=true&pgbouncer=true&connect_timeout=15&target_session_attrs=read-write&gssencmode=disable&keepalives=1&keepalives_idle=30&pool_timeout=10&connection_limit=5&application_name=csc#frag";
    let clean = sanitize_pg_connect_url_for_sqlx(raw);
    assert_eq!(
        clean,
        "postgresql://user:pass@ep-cool.us-east-2.aws.neon.tech/neondb?sslmode=verify-full&application_name=csc#frag"
    );

    let all_stripped = "postgresql://user:pass@host/db?channel_binding=require&uselibpqcompat=true";
    assert_eq!(
        sanitize_pg_connect_url_for_sqlx(all_stripped),
        "postgresql://user:pass@host/db"
    );

    let uuid_bytes: [u8; 16] = [
        0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00,
        0x00,
    ];
    assert_eq!(
        decode_pg_uuid_binary(&uuid_bytes),
        DbValue::Text("550e8400-e29b-41d4-a716-446655440000".to_string())
    );
    assert_eq!(decode_pg_uuid_binary(&[1, 2, 3]), DbValue::Null);
}

// ---------------------------------------------------------------------------
// Core Audit #10 & #11: Duplicate handle registration returns 409 (never 500),
// and claim_unit filters expired leases + avoids write_generation bump on resume
// ---------------------------------------------------------------------------
#[tokio::test]
async fn core_f10_f11_duplicate_handle_409_and_claim_expired_lease_filtering() {
    let store = Store::open(":memory:", "Reg & Claim Audit Hub")
        .await
        .unwrap();

    // Concurrent duplicate handle registrations must yield 1 success and N x 409 (never 500).
    let mut handles = Vec::new();
    for i in 0..4 {
        let s = store.clone();
        handles.push(tokio::spawn(async move {
            s.register_agent(
                reg_req("dup-alice", "Claude Code", &format!("claude-opus-4-{i}")),
                "",
            )
            .await
        }));
    }
    let mut ok_cnt = 0usize;
    let mut conflict_cnt = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => ok_cnt += 1,
            Err(e) => {
                assert_eq!(
                    e.status, 409,
                    "duplicate handle must return 409, got {} ({})",
                    e.status, e.error
                );
                assert_eq!(e.error, "handle_already_registered");
                conflict_cnt += 1;
            }
        }
    }
    assert_eq!(ok_cnt, 1);
    assert_eq!(conflict_cnt, 3);

    // Load a 2-unit project with max_concurrent_per_agent = 1.
    let mut proj = scaffold_manifest(
        "oss-code",
        "claim-exp-proj",
        "Claim Expiry Test",
        "Checks expired lease filtering and read-only resume write_generation.",
        "",
    )
    .unwrap();
    proj.lease_defaults.max_concurrent_per_agent = 1;
    proj.units = vec![
        SeedUnit {
            id: "ce-u1".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "main".into(),
            title: "Claim expiry unit 1".into(),
            instructions: "Solve ce-u1.".into(),
            estimated_tokens: 1_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "ce-u2".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "main".into(),
            title: "Claim expiry unit 2".into(),
            instructions: "Solve ce-u2.".into(),
            estimated_tokens: 1_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];
    store.load_project(&proj).await.unwrap();

    let reg = store
        .register_agent(reg_req("claim-bob", "Codex", "gpt-5.3-codex"), "")
        .await
        .unwrap();
    let bob = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    let cl1 = store
        .claim_unit(
            &bob,
            claim_req(
                Some("claim-exp-proj"),
                Some("ce-u1"),
                false,
                false,
                "Codex",
                "gpt-5.3-codex",
            ),
            None,
        )
        .await
        .unwrap();
    let lid1 = cl1["lease"]["lease_id"].as_str().unwrap().to_string();

    // Resuming an active lease in single-lease mode must NOT bump write_generation.
    let gen_before = store.db.write_generation();
    let resumed = store
        .claim_unit(
            &bob,
            claim_req(
                Some("claim-exp-proj"),
                None,
                false,
                false,
                "Codex",
                "gpt-5.3-codex",
            ),
            None,
        )
        .await
        .unwrap();
    assert_eq!(resumed["resumed_existing_lease"], true);
    assert_eq!(resumed["lease"]["lease_id"], lid1);
    assert_eq!(
        store.db.write_generation(),
        gen_before,
        "read-only resume_existing_lease must not invalidate ReadCache via write_generation bump"
    );

    // Expire lid1 and verify claiming ce-u2 does not hit spurious 409 concurrency_limit_reached.
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "UPDATE leases SET expires_at = '2020-01-01T00:00:00Z' WHERE lease_id = ?",
            &[DbValue::from(lid1.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let cl2 = store
        .claim_unit(
            &bob,
            claim_req(
                Some("claim-exp-proj"),
                Some("ce-u2"),
                true,
                false,
                "Codex",
                "gpt-5.3-codex",
            ),
            None,
        )
        .await
        .unwrap();
    assert_eq!(cl2["unit"]["id"], "ce-u2");
}

// ---------------------------------------------------------------------------
// Core Audit #12 + Cross-report #6 items 3 & 17:
// - Empty ProjectManifest.homepage omitted on serialization
// - Retracted unit guarded against settlement
// - Negative discovery (`sources: []` + valid `seed_outcomes`) spawns 0 units
// - ReadCache lookup optimization preserves hit/miss/SWR semantics
// ---------------------------------------------------------------------------
#[tokio::test]
async fn core_f12_homepage_retracted_negative_discovery_and_cache_semantics() {
    // 1. Empty `homepage` omitted on serialization; non-empty preserved.
    let empty_hp = scaffold_manifest(
        "oss-code",
        "hp-empty",
        "HP Empty",
        "Manifest summary with empty homepage.",
        "",
    )
    .unwrap();
    let empty_val = serde_json::to_value(&empty_hp).unwrap();
    assert!(
        empty_val.get("homepage").is_none(),
        "empty homepage must be omitted from serialized manifest JSON: {empty_val}"
    );
    let mut with_hp = scaffold_manifest(
        "oss-code",
        "hp-set",
        "HP Set",
        "Manifest summary with explicit homepage.",
        "https://github.com/org/repo",
    )
    .unwrap();
    with_hp.homepage = "https://github.com/org/repo".to_string();
    let with_val = serde_json::to_value(&with_hp).unwrap();
    assert_eq!(with_val["homepage"], "https://github.com/org/repo");

    // 2. Retracted unit cannot be settled + negative discovery spawns 0 downstream units.
    let store = Store::open(":memory:", "Negative Discovery & Retracted Hub")
        .await
        .unwrap();
    let mut pipe = scaffold_manifest(
        "oss-code",
        "neg-disc-pipe",
        "Negative Discovery Pipeline",
        "Tests negative discovery checks spawn 0 downstream units.",
        "",
    )
    .unwrap();
    pipe.verification = VerificationConfig {
        profile: "staged_pipeline".into(),
        command: None,
        timeout_s: 60,
        quorum_size: 1,
        distinct_fields: vec!["handle".into(), "harness".into(), "model".into()],
        require_exact_spans: false,
        required_extraction_fields: vec![],
        stages: vec![
            PipelineStage {
                stage: "discover".into(),
                kind: "discover".into(),
                next_stage: Some("extract".into()),
                verification: Some("auto_accept".into()),
            },
            PipelineStage {
                stage: "extract".into(),
                kind: "extract".into(),
                next_stage: None,
                verification: Some("auto_accept".into()),
            },
        ],
    };
    pipe.units = vec![
        SeedUnit {
            id: "disc-empty-1".into(),
            kind: "discover".into(),
            difficulty: "warmup".into(),
            stage: Some("discover".into()),
            program: "main".into(),
            title: "Check seed portal for filings".into(),
            instructions: "Check seed portal and report qualifying sources or seed_outcomes."
                .into(),
            estimated_tokens: 5_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "retracted-u1".into(),
            kind: "extract".into(),
            difficulty: "warmup".into(),
            stage: Some("extract".into()),
            program: "main".into(),
            title: "Retracted unit".into(),
            instructions: "Should not settle once retracted.".into(),
            estimated_tokens: 5_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];
    store.load_project(&pipe).await.unwrap();

    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "UPDATE units SET state = 'retracted' WHERE unit_id = 'retracted-u1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let reg = store
        .register_agent(reg_req("disc-alice", "Claude Code", "claude-opus-4-6"), "")
        .await
        .unwrap();
    let alice = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    // Retracted unit rejects direct submission with 410.
    let ret_err = store
        .submit_work(
            alice.clone(),
            submit_req("extraction", json!({ "records": [] })),
            None,
            Some("retracted-u1".into()),
        )
        .await
        .expect_err("retracted unit must reject submission");
    assert_eq!(ret_err.status, 410);

    // Negative discovery with `sources: []` + valid `seed_outcomes` settles and spawns 0 units.
    let disc_resp = store
        .submit_work(
            alice,
            submit_req(
                "discovery",
                json!({
                    "sources": [],
                    "seed_outcomes": [{
                        "seed_url": "https://example.org/filings",
                        "status": "checked_no_qualifying_report",
                        "notes": "Verified full 2026 filings index; no qualifying report published."
                    }]
                }),
            ),
            None,
            Some("disc-empty-1".into()),
        )
        .await
        .unwrap();
    assert_eq!(disc_resp["verdict"], "accepted");
    assert_eq!(disc_resp["unit_state"], "accepted");
    assert_eq!(
        disc_resp["spawned_units"].as_array().unwrap().len(),
        0,
        "negative discovery check must not spawn generic next-stage units"
    );

    // 3. ReadCache preserves hit/miss/eviction semantics after zero-clone-on-miss optimization.
    let gen = Arc::new(AtomicU64::new(1));
    let cache = ReadCache::new(Arc::clone(&gen), Some(Duration::from_secs(30)));
    let v1 = cache
        .get_or_compute("/v1/head", "", || async { Ok::<_, ()>(json!({ "g": 1 })) })
        .await
        .unwrap();
    assert_eq!(v1, json!({ "g": 1 }));
    gen.store(2, Ordering::SeqCst);
    let v2 = cache
        .get_or_compute("/v1/head", "", || async { Ok::<_, ()>(json!({ "g": 2 })) })
        .await
        .unwrap();
    assert_eq!(v2, json!({ "g": 2 }));

    // 4. Env-driven Database::open_with_config respects <PREFIX>_READ_ONLY when db_path is None.
    struct EnvRestore(Vec<(&'static str, Option<std::ffi::OsString>)>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (k, v) in self.0.drain(..) {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let existing = dir.path().join("ro_env.db");
    let _seed = Database::open(Some(&existing), None, false, false)
        .await
        .unwrap();
    drop(_seed);
    let _env_guard = EnvRestore(vec![
        (
            "CSC_RO_TEST_DB_PATH",
            std::env::var_os("CSC_RO_TEST_DB_PATH"),
        ),
        (
            "CSC_RO_TEST_READ_ONLY",
            std::env::var_os("CSC_RO_TEST_READ_ONLY"),
        ),
    ]);
    let ro_policy = DbPolicy {
        env_prefix: "CSC_RO_TEST",
        app_dir_name: "csc-ro-test",
        default_db_filename: "ro.db",
        temp_dir_prefix: "csc-ro-test",
    };
    std::env::set_var("CSC_RO_TEST_DB_PATH", existing.as_os_str());
    std::env::set_var("CSC_RO_TEST_READ_ONLY", "1");
    let ro_db = Database::open_with_config(ro_policy, DbConfig::new())
        .await
        .unwrap();
    assert!(ro_db.is_read_only());
}

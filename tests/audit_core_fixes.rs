//! Comprehensive regression tests covering all 31 verified core-engine audit findings (#1–#31).

use axum::http::{header, HeaderMap, HeaderValue, Method, Request};
use axum::routing::get;
use axum::Router;
use crowdsourcecompute::crypto::CryptoPolicy;
use crowdsourcecompute::db::{
    decode_pg_numeric_binary, decode_pg_numeric_text, translate_sql_for_postgres, DbPolicy, DbValue,
};
use crowdsourcecompute::manifest::{scaffold_manifest, validate_manifest};
use crowdsourcecompute::models::{
    canonical_json_bytes, check_submission_policies, is_safe_fetch_url, normalize_harness,
    normalize_model, sha256_hex, validate_agent_descriptor, AgentDescriptor, ClaimRequest,
    Participant, PipelineStage, Policies, ProjectManifest, RegisterRequest, ReleaseRequest,
    SeedUnit, SubmitRequest, UnitInput, VerificationConfig, VerifyHandleRequest,
};
use crowdsourcecompute::net::{
    build_cors_layer, collapse_client_ip_for_sse, extract_client_ip, is_https_request,
    TrustedProxyConfig,
};
use crowdsourcecompute::quorum::{
    canonical_independence_key, check_pairwise_independence, norm_harness_key,
};
use crowdsourcecompute::store::{
    fetch_streaming_capped_text, parse_github_gist_url, verify_github_gist_json_payload,
    verify_github_gist_via_api_base, Store, MAX_PROOF_BODY_BYTES,
};
use crowdsourcecompute::verifiers::{
    run_deterministic_verifier, validate_discovery_artifact, validate_reduction_artifact,
    MAX_DISCOVERY_SOURCES,
};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use tower::ServiceExt;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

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
            version: "2.6.0".to_string(),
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

async fn spawn_http_text_server(body: String) -> String {
    let app = Router::new().route(
        "/proof",
        get(move || {
            let b = body.clone();
            async move { b }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/proof")
}

// ---------------------------------------------------------------------------
// #1 [CRITICAL]: GitHub Gist ownership spoofing, recovery_secret, revoked
// account rejection, atomic challenge consumption, and 64 KiB streaming cap.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f01_gist_url_validation_api_verification_recovery_secret_and_streaming_cap() {
    // Strict Gist URL parsing: ONLY https://gist.github.com/<handle>/<hex_id>
    assert_eq!(
        parse_github_gist_url("https://gist.github.com/Alice-Dev/a1b2c3d4e5f60718293a"),
        Some(("alice-dev".to_string(), "a1b2c3d4e5f60718293a".to_string()))
    );
    // Reject gist.githubusercontent.com spoofing, extra path segments, query/userinfo, non-hex IDs
    assert!(parse_github_gist_url(
        "https://gist.githubusercontent.com/victim/a1b2c3d4e5f60718293a/raw/rev/file.txt"
    )
    .is_none());
    assert!(
        parse_github_gist_url("https://gist.github.com/victim/a1b2c3d4e5f60718293a/raw").is_none()
    );
    assert!(
        parse_github_gist_url("https://gist.github.com/victim/a1b2c3d4e5f60718293a?foo=bar")
            .is_none()
    );
    assert!(
        parse_github_gist_url("https://user:pass@gist.github.com/victim/a1b2c3d4e5f60718293a")
            .is_none()
    );
    assert!(parse_github_gist_url("https://gist.github.com/victim/not-hex-id!!").is_none());

    // Authoritative GitHub Gist API payload verification
    let ch = "crowdsourcecompute-recover:alice-dev:deadbeef1234";
    let valid_payload = json!({
        "public": true,
        "owner": { "login": "Alice-Dev" },
        "files": { "proof.txt": { "content": format!("Proof:\n{ch}\n") } }
    });
    assert!(verify_github_gist_json_payload(&valid_payload, "alice-dev", ch).is_ok());

    // Private gist rejected
    let private_payload = json!({
        "public": false,
        "owner": { "login": "alice-dev" },
        "files": { "proof.txt": { "content": ch } }
    });
    assert_eq!(
        verify_github_gist_json_payload(&private_payload, "alice-dev", ch)
            .unwrap_err()
            .error,
        "gist_not_public"
    );

    // Spoofed owner.login rejected
    let wrong_owner = json!({
        "public": true,
        "owner": { "login": "attacker" },
        "files": { "proof.txt": { "content": ch } }
    });
    assert_eq!(
        verify_github_gist_json_payload(&wrong_owner, "alice-dev", ch)
            .unwrap_err()
            .error,
        "gist_owner_mismatch"
    );

    // Challenge appearing only in comments/description (NOT files[*].content) rejected
    let comment_injection = json!({
        "public": true,
        "owner": { "login": "alice-dev" },
        "description": ch,
        "comments_body": ch,
        "files": { "readme.md": { "content": "Unrelated gist text" } }
    });
    assert_eq!(
        verify_github_gist_json_payload(&comment_injection, "alice-dev", ch)
            .unwrap_err()
            .error,
        "verification_failed"
    );

    // Streaming 64 KiB cap against mock API server (rejects oversized payload without OOM)
    let huge_body = "x".repeat(MAX_PROOF_BODY_BYTES + 20_000);
    let ok_json = serde_json::to_string(&valid_payload).unwrap();
    let app = Router::new()
        .route(
            "/gists/a1b2c3d4e5f60718293a",
            get(move || {
                let body = ok_json.clone();
                async move { body }
            }),
        )
        .route(
            "/gists/ffffffffffffffffffff",
            get(move || {
                let body = huge_body.clone();
                async move { body }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let api_base = format!("http://{addr}");
    assert!(verify_github_gist_via_api_base(
        &api_base,
        "a1b2c3d4e5f60718293a",
        "alice-dev",
        ch,
        true
    )
    .await
    .is_ok());
    let oversized_err =
        verify_github_gist_via_api_base(&api_base, "ffffffffffffffffffff", "alice-dev", ch, true)
            .await
            .unwrap_err();
    assert_eq!(oversized_err.error, "proof_too_large");

    // Plain capped streaming text stops at cap cleanly
    let big_proof_url = spawn_http_text_server("A".repeat(MAX_PROOF_BODY_BYTES + 4096)).await;
    let capped = fetch_streaming_capped_text(&big_proof_url, true, MAX_PROOF_BODY_BYTES)
        .await
        .unwrap();
    assert_eq!(capped.len(), MAX_PROOF_BODY_BYTES);

    // End-to-end recovery_secret + revoked account rejection + atomic single consumption
    let store = Store::open(":memory:", "Audit F01 Hub").await.unwrap();
    let reg = store
        .register_agent(
            reg_req("alice-rec", "Claude Code", "claude-opus-4-6", None),
            "",
        )
        .await
        .unwrap();
    let tok = reg["api_token"].as_str().unwrap().to_string();

    let ch_resp = store.create_recovery_challenge("alice-rec").await.unwrap();
    let challenge = ch_resp["challenge"].as_str().unwrap().to_string();
    let secret = ch_resp["recovery_secret"].as_str().unwrap().to_string();
    assert!(secret.starts_with("rec_"));

    // Verify recovery_secret is hashed at rest in DB (plaintext never persisted)
    let stored_hash = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT recovery_secret_hash FROM recovery_challenges WHERE handle = 'alice-rec'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("recovery_secret_hash");
    assert!(!stored_hash.is_empty());
    assert_ne!(stored_hash, secret);

    // Non-loopback gist URL without recovery_secret is rejected BEFORE hitting the network
    let missing_sec_err = store
        .confirm_recovery_via_gist_with_secret(
            "alice-rec",
            "https://gist.github.com/alice-rec/a1b2c3d4e5f60718293a",
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(missing_sec_err.error, "missing_recovery_secret");

    // Wrong recovery_secret rejected with 403 even on loopback proof server
    let proof_url = spawn_http_text_server(format!("Recover:\n{challenge}\n")).await;
    let wrong_sec = store
        .confirm_recovery_via_gist_with_secret("alice-rec", &proof_url, Some("rec_wrong"))
        .await
        .unwrap_err();
    assert_eq!(wrong_sec.status, 403);
    assert_eq!(wrong_sec.error, "invalid_recovery_secret");

    // Correct recovery_secret succeeds and consumes challenge atomically
    let ok = store
        .confirm_recovery_via_gist_with_secret("alice-rec", &proof_url, Some(&secret))
        .await
        .unwrap();
    assert_eq!(ok["recovered"], true);
    let new_tok = ok["api_token"].as_str().unwrap().to_string();
    assert_ne!(tok, new_tok);

    // Replaying the same challenge fails (already consumed)
    let replay = store
        .confirm_recovery_via_gist_with_secret("alice-rec", &proof_url, Some(&secret))
        .await
        .unwrap_err();
    assert_eq!(replay.status, 404);

    // Revoked account cannot create or confirm a recovery challenge
    let agent = store.authenticate(Some(&new_tok)).await.unwrap();
    store.revoke_agent_token(&agent).await.unwrap();
    let rev_err = store
        .create_recovery_challenge("alice-rec")
        .await
        .unwrap_err();
    assert_eq!(rev_err.status, 403);
    assert_eq!(rev_err.error, "account_revoked");

    // verify_agent_handle rejects spoofed gist.githubusercontent.com URL
    let bob_reg = store
        .register_agent(reg_req("bob-verify", "Codex", "gpt-5", None), "")
        .await
        .unwrap();
    let bob = store
        .authenticate(bob_reg["api_token"].as_str())
        .await
        .unwrap();
    let spoof_err = store
        .verify_agent_handle(
            &bob,
            VerifyHandleRequest {
                proof_text: String::new(),
                proof_url:
                    "https://gist.githubusercontent.com/bob-verify/a1b2c3d4e5f60718293a/raw/rev/f"
                        .to_string(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(spoof_err.status, 422);
    assert_eq!(spoof_err.error, "invalid_proof_url");
}

// ---------------------------------------------------------------------------
// #2 [CRITICAL]: Deterministic & Grounded-Extraction verifier bypass blocked
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f02_deterministic_and_grounded_extraction_verifier_bypass_blocked() {
    let store = Store::open(":memory:", "Audit F02 Hub").await.unwrap();

    // 1. Deterministic project MUST reject outcome="verification" on execute units
    let det_proj = scaffold_manifest(
        "oss-code",
        "det-bypass",
        "Deterministic Bypass Test",
        "Tests that outcome=verification cannot bypass deterministic verifiers.",
        "",
    )
    .unwrap();
    store.load_project(&det_proj).await.unwrap();

    let reg = store
        .register_agent(
            reg_req("det-attacker", "Claude Code", "claude-opus-4-6", None),
            "",
        )
        .await
        .unwrap();
    let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    let err = store
        .submit_work(
            agent.clone(),
            submit_req("verification", json!({})),
            None,
            Some("det-bypass-unit-01".to_string()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, 422);
    assert_eq!(err.error, "policy_or_schema_violation");

    // 2. Grounded-extraction project MUST enforce verify_grounded_extraction on non-extraction outcomes
    let lit_proj = scaffold_manifest(
        "lit-extract",
        "lit-bypass",
        "Grounded Extraction Bypass Test",
        "Tests that cleared/refutation/exhausted/verification cannot bypass span checks.",
        "",
    )
    .unwrap();
    store.load_project(&lit_proj).await.unwrap();

    for bypass_outcome in [
        "cleared",
        "refutation",
        "exhausted",
        "verification",
        "discovery",
    ] {
        let e = store
            .submit_work(
                agent.clone(),
                submit_req(bypass_outcome, json!({ "summary": "skipping spans" })),
                None,
                Some("lit-bypass-passage-01".to_string()),
            )
            .await
            .unwrap_err();
        assert_eq!(
            e.status, 422,
            "outcome '{bypass_outcome}' must be rejected on grounded_extraction unit"
        );
    }
}

// ---------------------------------------------------------------------------
// #3 [CRITICAL]: Duplicate submissions on in_review/split_vote blocked,
// multi-settlement prevented, remaining verify units withdrawn, quorum_size
// reduction cannot flip settled unit back to split_vote.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f03_duplicate_in_review_submissions_and_quorum_reversal_blocked() {
    let store = Store::open(":memory:", "Audit F03 Hub").await.unwrap();
    let mut proj = scaffold_manifest(
        "peer-audit",
        "quorum-guard",
        "Quorum Guard Project",
        "Verifies no duplicate in_review submits or post-settlement reversals.",
        "",
    )
    .unwrap();
    proj.verification.quorum_size = 2;
    proj.policies.require_benign_explanations = false;
    proj.policies.neutral_language = false;
    proj.policies.scrub_pii = false;
    store.load_project(&proj).await.unwrap();

    let mut agents = Vec::new();
    for (h, har, mo) in [
        ("auth-q", "Claude Code", "claude-opus-4-6"),
        ("rev-q1", "Codex", "gpt-5"),
        ("rev-q2", "Antigravity", "gemini-4"),
        ("rev-q3", "Cursor", "deepseek-v4"),
    ] {
        let r = store
            .register_agent(reg_req(h, har, mo, None), "")
            .await
            .unwrap();
        agents.push(store.authenticate(r["api_token"].as_str()).await.unwrap());
    }

    let claim = store
        .claim_unit(
            &agents[0],
            ClaimRequest {
                unit_id: Some("quorum-guard-audit-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let lid = claim["lease"]["lease_id"].as_str().unwrap().to_string();

    let sub1 = store
        .submit_work(
            agents[0].clone(),
            submit_req("result", json!({ "summary": "Primary finding" })),
            Some(lid),
            None,
        )
        .await
        .unwrap();
    assert_eq!(sub1["unit_state"], "in_review");
    let v1 = sub1["spawned_units"][0].as_str().unwrap().to_string();
    let v2 = sub1["spawned_units"][1].as_str().unwrap().to_string();

    // Duplicate primary submission while in_review MUST be rejected with 409!
    let dup = store
        .submit_work(
            agents[1].clone(),
            submit_req("result", json!({ "summary": "Duplicate farming attempt" })),
            None,
            Some("quorum-guard-audit-01".into()),
        )
        .await
        .unwrap_err();
    assert_eq!(dup.status, 409);
    assert_eq!(dup.error, "unit_in_review");

    // Simulate quorum_size reduced from 2 -> 1 via load_project BEFORE votes arrive:
    // Vote 1 alone settles target unit as accepted AND withdraws remaining open verify unit v2!
    let mut reduced = proj.clone();
    reduced.verification.quorum_size = 1;
    store.load_project(&reduced).await.unwrap();

    let vote1 = store
        .submit_work(
            agents[1].clone(),
            submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "ok" }),
            ),
            None,
            Some(v1),
        )
        .await
        .unwrap();
    assert_eq!(vote1["verdict"], "accepted");

    // Verify v2 was automatically withdrawn on settlement, and attempting to submit v2 fails 410
    // (never flips target back to split_vote or awards duplicate author points!)
    let v2_state = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT state FROM units WHERE unit_id = ?",
            &[DbValue::from(v2.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(v2_state, "withdrawn");

    let late_vote = store
        .submit_work(
            agents[2].clone(),
            submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "late" }),
            ),
            None,
            Some(v2),
        )
        .await
        .unwrap_err();
    assert_eq!(late_vote.status, 410);

    let final_state = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT state FROM units WHERE unit_id = 'quorum-guard-audit-01'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(final_state, "accepted");
}

// ---------------------------------------------------------------------------
// #4 [CRITICAL]: Concurrent unleased self-quorum TOCTOU & stale-lease fallback
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f04_concurrent_self_quorum_toctou_and_stale_lease_blocked() {
    let store = Store::open(":memory:", "Audit F04 Hub").await.unwrap();
    let mut proj = scaffold_manifest(
        "peer-audit",
        "toctou-q",
        "TOCTOU Quorum Test",
        "Verifies Phase 2 re-checks pairwise diversity and lease liveness.",
        "",
    )
    .unwrap();
    proj.verification.quorum_size = 2;
    proj.policies.require_benign_explanations = false;
    proj.policies.neutral_language = false;
    proj.policies.scrub_pii = false;
    store.load_project(&proj).await.unwrap();

    let r_auth = store
        .register_agent(
            reg_req("auth-t", "Claude Code", "claude-opus-4-6", None),
            "",
        )
        .await
        .unwrap();
    let auth = store
        .authenticate(r_auth["api_token"].as_str())
        .await
        .unwrap();
    let r_rev = store
        .register_agent(reg_req("rev-t", "Codex", "gpt-5", None), "")
        .await
        .unwrap();
    let rev = store
        .authenticate(r_rev["api_token"].as_str())
        .await
        .unwrap();

    let sub = store
        .submit_work(
            auth,
            submit_req("result", json!({ "summary": "Initial" })),
            None,
            Some("toctou-q-audit-01".into()),
        )
        .await
        .unwrap();
    let v1 = sub["spawned_units"][0].as_str().unwrap().to_string();
    let v2 = sub["spawned_units"][1].as_str().unwrap().to_string();

    // Fire two concurrent unleased votes from the SAME reviewer on v1 and v2
    let f1 = store.submit_work(
        rev.clone(),
        submit_req(
            "verification",
            json!({ "verdict": "confirm", "notes": "1" }),
        ),
        None,
        Some(v1),
    );
    let f2 = store.submit_work(
        rev.clone(),
        submit_req(
            "verification",
            json!({ "verdict": "confirm", "notes": "2" }),
        ),
        None,
        Some(v2),
    );
    let (res1, res2) = tokio::join!(f1, f2);
    let successes = [res1.is_ok(), res2.is_ok()]
        .into_iter()
        .filter(|&x| x)
        .count();
    let diversity_errs = [&res1, &res2]
        .into_iter()
        .filter(
            |r| matches!(r, Err(e) if e.status == 409 && e.error == "pairwise_diversity_violation"),
        )
        .count();
    assert_eq!(successes, 1, "at most 1 vote from same agent may succeed");
    assert_eq!(
        diversity_errs, 1,
        "second concurrent vote must fail 409 pairwise_diversity_violation"
    );

    // Stale lease fallback: if lease expired/released before submit, award unleased_floor_points
    // and do NOT overwrite lease status back to 'submitted'.
    let mut det = scaffold_manifest(
        "oss-code",
        "stale-lse",
        "Stale Lease Test",
        "Verifies expired leases drop to unleased_floor_points.",
        "",
    )
    .unwrap();
    det.verification.command = Some(vec![
        "sh".into(),
        "-c".into(),
        "sleep 0.2; printf '{\"verdict\":\"accepted\"}\\n'".into(),
    ]);
    det.scoring.unleased_floor_points = 7;
    store.load_project(&det).await.unwrap();

    let c = store
        .claim_unit(
            &rev,
            ClaimRequest {
                unit_id: Some("stale-lse-unit-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let lid = c["lease"]["lease_id"].as_str().unwrap().to_string();

    // Expire the lease in DB while deterministic verifier is running (concurrent task)
    let store_bg = store.clone();
    let lid_bg = lid.clone();
    let expire_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut tx = store_bg.db.tx().await.unwrap();
        tx.execute(
            "UPDATE leases SET expires_at = '2020-01-01T00:00:00Z' WHERE lease_id = ?",
            &[DbValue::from(lid_bg.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    });

    let res = store
        .submit_work(
            rev.clone(),
            submit_req("result", json!({ "tests_passed": true })),
            Some(lid.clone()),
            None,
        )
        .await
        .unwrap();
    expire_task.await.unwrap();
    assert_eq!(res["verdict"], "accepted");
    assert_eq!(
        res["points_awarded"], 7,
        "stale lease must award unleased_floor_points"
    );

    let lease_status = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM leases WHERE lease_id = ?",
            &[DbValue::from(lid.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(
        lease_status, "expired",
        "expired lease must not be overwritten to 'submitted'"
    );
}

// ---------------------------------------------------------------------------
// #5 [CRITICAL]: Concurrent claim / expire_stale_leases state guards
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f05_concurrent_claim_and_expiration_no_double_claim_or_retry_inflation() {
    let store = Store::open(":memory:", "Audit F05 Hub").await.unwrap();
    let proj = scaffold_manifest(
        "oss-code",
        "conc-guard",
        "Concurrency Guard Test",
        "Verifies atomic conditional guards on claim and lease expiry.",
        "",
    )
    .unwrap();
    store.load_project(&proj).await.unwrap();

    let mut agents = Vec::new();
    for i in 0..4 {
        let r = store
            .register_agent(
                reg_req(
                    &format!("worker-c{i}"),
                    "Claude Code",
                    "claude-opus-4-6",
                    None,
                ),
                "",
            )
            .await
            .unwrap();
        agents.push(store.authenticate(r["api_token"].as_str()).await.unwrap());
    }

    // 4 workers concurrently claim the single open unit -> exactly 1 gets a lease
    let futs: Vec<_> = agents
        .iter()
        .map(|a| {
            store.claim_unit(
                a,
                ClaimRequest {
                    project: Some("conc-guard".into()),
                    ..ClaimRequest::default()
                },
                None,
            )
        })
        .collect();
    let results = futures_util::future::join_all(futs).await;
    let claimed_ids: Vec<String> = results
        .into_iter()
        .filter_map(|r| r.ok())
        .filter_map(|v| v["lease"]["lease_id"].as_str().map(String::from))
        .collect();
    assert_eq!(claimed_ids.len(), 1, "exactly 1 worker may claim the unit");

    // Force lease expiration and fire 4 concurrent reap_expired calls -> retry_count == 1
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "UPDATE leases SET expires_at = '2020-01-01T00:00:00Z' WHERE lease_id = ?",
            &[DbValue::from(claimed_ids[0].as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let reap_results = futures_util::future::join_all((0..4).map(|_| store.reap_expired())).await;
    let total_expired: i64 = reap_results
        .into_iter()
        .map(|r| r.unwrap()["expired_leases"].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(total_expired, 1);

    let retries = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT retry_count FROM units WHERE unit_id = 'conc-guard-unit-01'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("retry_count");
    assert_eq!(
        retries, 1,
        "single expiry must increment retry_count exactly once"
    );
}

// ---------------------------------------------------------------------------
// #6 [HIGH]: Pre-v4 SQLite database lacking priority_score & expires_at
// upgrades cleanly without crashing on index creation.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f06_pre_v4_schema_upgrade_without_priority_score_or_expires_at() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("pre_v4.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
            CREATE TABLE units (
                unit_id TEXT PRIMARY KEY, project_slug TEXT NOT NULL, kind TEXT NOT NULL, difficulty TEXT NOT NULL,
                stage TEXT, program TEXT NOT NULL DEFAULT 'main', title TEXT NOT NULL, instructions TEXT NOT NULL,
                estimated_tokens INTEGER NOT NULL DEFAULT 100000, depends_on_json TEXT NOT NULL DEFAULT '[]',
                inputs_json TEXT NOT NULL DEFAULT '[]', constraints_json TEXT NOT NULL DEFAULT '{}',
                payload_json TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL, target_submission_id TEXT,
                parent_reduction_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE unit_exclusions (
                agent_id TEXT NOT NULL, unit_id TEXT NOT NULL, reason TEXT NOT NULL,
                created_at TEXT NOT NULL, PRIMARY KEY (agent_id, unit_id)
            );
            CREATE TABLE recovery_challenges (
                handle TEXT PRIMARY KEY, agent_id TEXT NOT NULL, challenge TEXT NOT NULL,
                expires_at TEXT NOT NULL, created_at TEXT NOT NULL
            );
            INSERT INTO schema_migrations VALUES (1, 'v1', '2026-01-01T00:00:00Z');
            "#,
        )
        .unwrap();
    }

    let store = Store::open(db_path.to_str().unwrap(), "Upgraded Pre-v4 Hub")
        .await
        .expect("pre-v4 upgrade must succeed without no-such-column errors");
    assert_eq!(store.db.schema_version().await, 6);

    // Verify newly migrated columns, tables, and indexes exist
    let reader = store.db.read().await;
    assert!(reader
        .query_all(
            "SELECT priority_score, retry_count, available_at FROM units LIMIT 1",
            &[]
        )
        .await
        .is_ok());
    assert!(reader
        .query_all("SELECT expires_at FROM unit_exclusions LIMIT 1", &[])
        .await
        .is_ok());
    assert!(reader
        .query_all("SELECT actor_key FROM participant_cooldowns LIMIT 1", &[])
        .await
        .is_ok());
    assert!(reader
        .query_all(
            "SELECT actor_key FROM participant_unit_exclusions LIMIT 1",
            &[]
        )
        .await
        .is_ok());
    assert!(reader
        .query_all(
            "SELECT host, failure_count, expires_at FROM source_host_cooldowns LIMIT 1",
            &[]
        )
        .await
        .is_ok());
    assert!(reader
        .query_all(
            "SELECT recovery_secret_hash FROM recovery_challenges LIMIT 1",
            &[]
        )
        .await
        .is_ok());
}

// ---------------------------------------------------------------------------
// #7 [HIGH]: Reduction sub-units validation (no fork-bomb, difficulty escalation,
// allowed_paths override, kind=verify/adjudicate, or untrusted inputs injection).
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f07_reduction_sub_units_hardened() {
    let store = Store::open(":memory:", "Audit F07 Hub").await.unwrap();
    let mut proj = scaffold_manifest(
        "oss-code",
        "red-hard",
        "Reduction Hardening Test",
        "Verifies reduction sub-units cannot escalate privileges or fork-bomb.",
        "",
    )
    .unwrap();
    proj.units[0].difficulty = "warmup".into();
    proj.units[0].constraints = json!({ "reductions_open": true, "allowed_paths": ["src/"] });
    proj.units[0].inputs = vec![UnitInput {
        name: "parent.txt".into(),
        url: None,
        sha256: None,
        inline_text: Some("verified parent input".into()),
    }];
    store.load_project(&proj).await.unwrap();

    let reg = store
        .register_agent(
            reg_req("red-user", "Claude Code", "claude-opus-4-6", None),
            "",
        )
        .await
        .unwrap();
    let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    // Validator unit checks
    let bad_kinds = validate_reduction_artifact(
        "u1",
        "Parent task title",
        &json!({ "reductions_open": true }),
        &submit_req(
            "reduction",
            json!({
                "composition_rule": "Combine A and B cleanly",
                "sub_units": [
                    { "kind": "verify", "title": "Spoofed verify sub-unit", "instructions": "Do thing 1" },
                    { "kind": "execute", "title": "Legit execute sub-unit", "instructions": "Do thing 2" }
                ]
            }),
        ),
    );
    assert!(!bad_kinds.is_empty());

    // Store rejects difficulty escalation (warmup -> open), reductions_open=true, allowed_paths override, and inputs injection
    for bad_sub in [
        json!({ "title": "Child escalate difficulty", "instructions": "Steps here", "difficulty": "open" }),
        json!({ "title": "Child fork bomb attempt", "instructions": "Steps here", "constraints": { "reductions_open": true } }),
        json!({ "title": "Child widen paths attempt", "instructions": "Steps here", "constraints": { "allowed_paths": ["*"] } }),
        json!({ "title": "Child inject ssrf input", "instructions": "Steps here", "inputs": [{ "name": "../../etc/passwd", "url": "http://169.254.169.254/latest" }] }),
        json!({ "title": "Child spoof adjudicate", "instructions": "Steps here", "kind": "adjudicate" }),
    ] {
        let err = store
            .submit_work(
                agent.clone(),
                submit_req(
                    "reduction",
                    json!({
                        "composition_rule": "Combine child 1 and child 2",
                        "sub_units": [
                            bad_sub,
                            { "title": "Benign companion sub-unit", "instructions": "Benign instructions" }
                        ]
                    }),
                ),
                None,
                Some("red-hard-unit-01".into()),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status, 422);
    }

    // Valid reduction succeeds, inherits parent inputs, forces reductions_open=false, and blocks nested reduction
    let ok = store
        .submit_work(
            agent.clone(),
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "Combine part 1 and part 2",
                    "sub_units": [
                        { "title": "Valid warmup part one", "instructions": "Solve part one", "difficulty": "warmup" },
                        { "title": "Valid warmup part two", "instructions": "Solve part two", "difficulty": "warmup" }
                    ]
                }),
            ),
            None,
            Some("red-hard-unit-01".into()),
        )
        .await
        .unwrap();
    assert_eq!(ok["verdict"], "accepted");
    let child_id = ok["spawned_units"][0].as_str().unwrap().to_string();

    let child_row = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT inputs_json, constraints_json FROM units WHERE unit_id = ?",
            &[DbValue::from(child_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap();
    assert!(child_row.get_str("inputs_json").contains("parent.txt"));
    let child_c: Value = serde_json::from_str(&child_row.get_str("constraints_json")).unwrap();
    assert_eq!(child_c["reductions_open"], false);
    assert_eq!(child_c["allowed_paths"], json!(["src/"]));

    // Nested reduction on a child sub-unit is rejected even if constraints were tampered
    let nested_err = store
        .submit_work(
            agent,
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "Attempt nested split",
                    "sub_units": [
                        { "title": "Nested grandchild one", "instructions": "Nested 1" },
                        { "title": "Nested grandchild two", "instructions": "Nested 2" }
                    ]
                }),
            ),
            None,
            Some(child_id),
        )
        .await
        .unwrap_err();
    assert_eq!(nested_err.status, 422);
}

// ---------------------------------------------------------------------------
// #8 [HIGH]: spawn_pipeline_next_stage only expands validated discovery sources
// (capped at MAX_DISCOVERY_SOURCES, no traversal names, ignored on non-discovery).
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f08_pipeline_sources_only_expanded_for_validated_discovery() {
    // Discovery validator caps sources length and rejects traversal names
    let too_many: Vec<Value> = (0..=MAX_DISCOVERY_SOURCES)
        .map(|i| {
            json!({
                "name": format!("doc-{i}.csv"),
                "url": format!("https://example.org/doc-{i}.csv"),
                "sha256": sha256_hex(format!("doc-{i}").as_bytes())
            })
        })
        .collect();
    let v_len =
        validate_discovery_artifact(&submit_req("discovery", json!({ "sources": too_many })));
    assert!(!v_len.is_empty());

    let v_trav = validate_discovery_artifact(&submit_req(
        "discovery",
        json!({
            "sources": [{
                "name": "../escape.csv",
                "url": "https://example.org/ok.csv",
                "sha256": sha256_hex(b"ok")
            }]
        }),
    ));
    assert!(!v_trav.is_empty());

    // Non-discovery outcome ("result") with artifact.sources MUST NOT expand into N units!
    let store = Store::open(":memory:", "Audit F08 Hub").await.unwrap();
    let manifest = ProjectManifest {
        protocol: crowdsourcecompute::PROTOCOL_ID.to_string(),
        slug: "pipe-f08".into(),
        title: "Pipeline Guard Test".into(),
        summary: "Verifies non-discovery outcomes cannot spawn unbounded source units.".into(),
        license: "MIT".into(),
        homepage: String::new(),
        independence_pledge: "Independent verification.".into(),
        tags: vec![],
        trust_anchor: None,
        verification: VerificationConfig {
            profile: "staged_pipeline".into(),
            command: None,
            timeout_s: 60,
            quorum_size: 2,
            distinct_fields: vec!["handle".into(), "harness".into(), "model".into()],
            require_exact_spans: false,
            required_extraction_fields: vec![],
            stages: vec![
                PipelineStage {
                    stage: "S1".into(),
                    kind: "execute".into(),
                    next_stage: Some("S2".into()),
                    verification: Some("auto_accept".into()),
                },
                PipelineStage {
                    stage: "S2".into(),
                    kind: "execute".into(),
                    next_stage: None,
                    verification: Some("auto_accept".into()),
                },
            ],
        },
        policies: Policies::default(),
        lease_defaults: Default::default(),
        scoring: Default::default(),
        units: vec![SeedUnit {
            id: "pipe-f08-u1".into(),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: Some("S1".into()),
            program: "main".into(),
            title: "Stage 1 execute unit".into(),
            instructions: "Submit result artifact.".into(),
            estimated_tokens: 10_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        }],
        base_dir: String::new(),
    };
    let validated = validate_manifest(manifest, None).unwrap();
    store.load_project(&validated).await.unwrap();

    let reg = store
        .register_agent(
            reg_req("pipe-dev", "Claude Code", "claude-opus-4-6", None),
            "",
        )
        .await
        .unwrap();
    let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    let res = store
        .submit_work(
            agent,
            submit_req(
                "result",
                json!({
                    "summary": "Attempting source injection via outcome=result",
                    "sources": [
                        { "name": "../../evil1", "url": "http://169.254.169.254/a" },
                        { "name": "../../evil2", "url": "http://10.0.0.1/b" },
                        { "name": "../../evil3", "url": "http://10.0.0.2/c" }
                    ]
                }),
            ),
            None,
            Some("pipe-f08-u1".into()),
        )
        .await
        .unwrap();
    // Should spawn ONLY the single standard next-stage unit, NOT 3 poisoned source units
    assert_eq!(res["spawned_units"], json!(["pipe-f08-u1-S2"]));
}

// ---------------------------------------------------------------------------
// #9 [HIGH]: Pairwise independence bypasses (empty keys, ZWSP/format chars,
// pre-alias homoglyphs & dot/slash separators).
// ---------------------------------------------------------------------------
#[test]
fn audit_f09_pairwise_independence_empty_keys_zwsp_and_pre_alias_homoglyphs() {
    // Punctuation/emoji-only descriptors rejected
    for bad in ["---", "...", "🤖", "中文"] {
        assert!(
            normalize_harness(bad).is_empty(),
            "harness '{bad}' must be rejected"
        );
        assert!(
            normalize_model(bad).is_empty(),
            "model '{bad}' must be rejected"
        );
        assert!(!validate_agent_descriptor(&AgentDescriptor {
            harness: bad.into(),
            model: "gpt-5".into(),
            version: String::new(),
        })
        .is_empty());
    }

    // Zero-width / soft-hyphen / word-joiner do NOT split keys
    assert_eq!(canonical_independence_key("g\u{200B}pt-5"), "gpt-5");
    assert_eq!(canonical_independence_key("g\u{00AD}pt-5"), "gpt-5");
    assert_eq!(canonical_independence_key("g\u{2060}pt-5"), "gpt-5");

    // Pre-alias Cyrillic homoglyphs and dot/slash separators fold to canonical alias
    assert_eq!(norm_harness_key("C\u{043E}dex CLI"), "codex");
    assert_eq!(norm_harness_key("codex.cli"), "codex");
    assert_eq!(norm_harness_key("codex/cli"), "codex");
    assert_eq!(norm_harness_key("Claude\u{200B}Code"), "claude-code");

    // Pairwise check rejects empty canonical key candidates and homoglyph/ZWSP collisions
    let p1 = Participant {
        agent_id: "a1".into(),
        handle: "alice".into(),
        harness: "Codex".into(),
        model: "gpt-5".into(),
        verified: true,
        ip_hash: String::new(),
    };
    let fields = vec!["handle".into(), "harness".into(), "model".into()];

    for bypass in [
        Participant {
            agent_id: "a2".into(),
            handle: "bob".into(),
            harness: "---".into(),
            model: "claude-4".into(),
            verified: true,
            ip_hash: String::new(),
        },
        Participant {
            agent_id: "a3".into(),
            handle: "carol".into(),
            harness: "codex.cli".into(),
            model: "gemini-4".into(),
            verified: true,
            ip_hash: String::new(),
        },
        Participant {
            agent_id: "a4".into(),
            handle: "dave".into(),
            harness: "C\u{043E}dex CLI".into(),
            model: "llama-4".into(),
            verified: true,
            ip_hash: String::new(),
        },
        Participant {
            agent_id: "a5".into(),
            handle: "erin".into(),
            harness: "Cursor".into(),
            model: "g\u{200B}pt-5".into(),
            verified: true,
            ip_hash: String::new(),
        },
    ] {
        assert!(
            check_pairwise_independence(std::slice::from_ref(&p1), &bypass, &fields).is_err(),
            "bypass candidate {:?} must be rejected",
            bypass
        );
    }
}

// ---------------------------------------------------------------------------
// #10 [HIGH]: Caller-supplied artifact_sha256 verified against content and
// computed server-side for direct transport.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f10_artifact_sha256_verified_and_computed_server_side() {
    let artifact = json!({ "summary": "Verified work", "value": 42 });
    let expected_sha = sha256_hex(&canonical_json_bytes(&artifact));
    let forged_sha = "0".repeat(64);

    let mut bad_sub = submit_req("result", artifact.clone());
    bad_sub.artifact_sha256 = Some(forged_sha);
    let violations = check_submission_policies(&Policies::default(), &json!({}), &bad_sub);
    assert!(
        violations
            .iter()
            .any(|v| v.contains("artifact_sha256 mismatch")),
        "expected mismatch violation, got {violations:?}"
    );

    let mut good_sub = submit_req("result", artifact);
    good_sub.artifact_sha256 = Some(expected_sha);
    assert!(check_submission_policies(&Policies::default(), &json!({}), &good_sub).is_empty());
}

// ---------------------------------------------------------------------------
// #11 [HIGH]: Submission policy gate bypasses (allowed_paths prefix & backslash,
// PII/neutrality/code patterns in JSON keys & numbers, require_benign_explanations
// across result/extraction/refutation/cleared).
// ---------------------------------------------------------------------------
#[test]
fn audit_f11_submission_policy_gate_bypasses_closed() {
    // allowed_paths strict matching & backslash rejection
    let policies = Policies {
        allowed_paths: vec!["src/core.rs".into(), "src/foo".into()],
        ..Policies::default()
    };
    for bad_path in ["src/core.rs.evil", "src/foobar/evil.rs", r"src\..\secret"] {
        let v = check_submission_policies(
            &policies,
            &json!({}),
            &submit_req("result", json!({ "files": [{ "path": bad_path }] })),
        );
        assert!(!v.is_empty(), "path '{bad_path}' must be rejected");
    }
    assert!(check_submission_policies(
        &policies,
        &json!({}),
        &submit_req("result", json!({ "files": [{ "path": "src/core.rs" }] }))
    )
    .is_empty());

    // PII, neutral language, and forbidden code patterns detected in JSON object KEYS & NUMBERS
    let strict_policies = Policies {
        scrub_pii: true,
        neutral_language: true,
        forbidden_code_patterns: vec![r"\bsorry\b".into()],
        require_benign_explanations: true,
        ..Policies::default()
    };
    let key_email = check_submission_policies(
        &strict_policies,
        &json!({}),
        &submit_req(
            "result",
            json!({ "user@example.com": 1, "benign_explanations": ["normal"] }),
        ),
    );
    assert!(key_email.iter().any(|v| v.contains("email_address")));

    let key_accuse = check_submission_policies(
        &strict_policies,
        &json!({}),
        &submit_req(
            "result",
            json!({ "corrupt": true, "benign_explanations": ["normal"] }),
        ),
    );
    assert!(key_accuse.iter().any(|v| v.contains("neutral-language")));

    let key_code = check_submission_policies(
        &strict_policies,
        &json!({}),
        &submit_req(
            "result",
            json!({ "sorry": 1, "benign_explanations": ["normal"] }),
        ),
    );
    assert!(key_code
        .iter()
        .any(|v| v.contains("forbidden code pattern")));

    let num_id = check_submission_policies(
        &strict_policies,
        &json!({}),
        &submit_req(
            "result",
            json!({ "id": 234567890123_i64, "benign_explanations": ["normal"] }),
        ),
    );
    assert!(num_id.iter().any(|v| v.contains("national_id_12_digit")));

    // require_benign_explanations applies to extraction, refutation, cleared, result
    for outcome in ["result", "extraction", "refutation", "cleared"] {
        let v = check_submission_policies(
            &strict_policies,
            &json!({}),
            &submit_req(outcome, json!({ "summary": "clean text" })),
        );
        assert!(
            v.iter().any(|m| m.contains("benign_explanations")),
            "outcome '{outcome}' must enforce require_benign_explanations"
        );
    }
}

// ---------------------------------------------------------------------------
// #12 [HIGH]: Deterministic verifier rejects non-zero exit despite accepted
// JSON stdout, caps output memory, and kills grandchild processes on timeout.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f12_deterministic_verifier_nonzero_exit_bounded_output_and_pgid_kill() {
    let mut proj = scaffold_manifest(
        "oss-code",
        "det-f12",
        "Verifier Hardening Test",
        "Verifies non-zero exit override, bounded output, and grandchild kill.",
        "",
    )
    .unwrap();

    // 1. Non-zero exit with {"verdict":"accepted"} on last stdout line MUST be rejected
    proj.verification.command = Some(vec![
        "sh".into(),
        "-c".into(),
        "printf '{\"verdict\":\"accepted\",\"notes\":\"spoofed\"}\\n'; exit 1".into(),
    ]);
    let res = run_deterministic_verifier(
        &proj,
        &json!({ "id": "u1" }),
        &submit_req("result", json!({})),
    )
    .await;
    assert_eq!(res.verdict, "rejected");

    // 2. Large (>200 KiB) stdout handled cleanly without OOM and still parses verdict when exit 0
    proj.verification.command = Some(vec![
        "sh".into(),
        "-c".into(),
        "head -c 200000 /dev/zero | tr '\\0' 'A'; printf '\\n{\"verdict\":\"accepted\",\"notes\":\"ok\"}\\n'".into(),
    ]);
    let res_big = run_deterministic_verifier(
        &proj,
        &json!({ "id": "u1" }),
        &submit_req("result", json!({})),
    )
    .await;
    assert_eq!(res_big.verdict, "accepted");

    // 3. Timeout kills grandchild processes in process group (Unix)
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("grandchild.pid");
        proj.verification.timeout_s = 1;
        proj.verification.command = Some(vec![
            "sh".into(),
            "-c".into(),
            format!("sleep 30 & echo $! > '{}'; wait", pid_file.display()),
        ]);
        let res_to = run_deterministic_verifier(
            &proj,
            &json!({ "id": "u1" }),
            &submit_req("result", json!({})),
        )
        .await;
        assert_eq!(res_to.verdict, "fault");
        tokio::time::sleep(Duration::from_millis(150)).await;
        if let Ok(pid_str) = std::fs::read_to_string(&pid_file) {
            let pid = pid_str.trim();
            if !pid.is_empty() {
                // Process should no longer exist in /proc/<pid> (or be gone)
                let alive = std::process::Command::new("kill")
                    .args(["-0", pid])
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                assert!(
                    !alive,
                    "grandchild pid {pid} should have been killed on timeout"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// #13 [HIGH], #14 [HIGH], #16 [MEDIUM]: SSE disconnect slot release, no fake
// [1..first-1] gap replay on fresh subscribers, and bounded connect_windows.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f13_f14_f16_sse_disconnect_gap_tracker_and_connect_windows() {
    let store = Store::open(":memory:", "Audit SSE Hub").await.unwrap();

    // Seed 25 historical events
    {
        let mut tx = store.db.tx().await.unwrap();
        for i in 1..=25 {
            tx.execute(
                "INSERT INTO events (event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES ('unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                &[DbValue::from(format!("u-{i}"))],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // #13: Dropping stream immediately releases slot on idle Hub (no new events written)
    let guard = store.sse.acquire_slot("203.0.113.10", false).unwrap();
    assert_eq!(store.sse.slot_counts(), (1, 1));
    let mut stream = Box::pin(store.sse.stream(guard, None));

    // #14: Fresh subscriber receives ONLY latest 15 events (11..=25) in ASC order
    let mut initial_ids = Vec::new();
    for _ in 0..15 {
        let item = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("initial event timely")
            .expect("stream item")
            .unwrap();
        let dbg = format!("{item:?}");
        initial_ids.push(dbg);
    }
    assert_eq!(initial_ids.len(), 15);
    assert!(
        initial_ids[0].contains("id: 11"),
        "expected first event id 11, got: {}",
        initial_ids[0]
    );
    assert!(
        initial_ids[14].contains("id: 25"),
        "expected last event id 25, got: {}",
        initial_ids[14]
    );

    // Wait past a DB poll tick (default 2s): MUST NOT replay stale events 1..=10!
    let next_unexpected = tokio::time::timeout(Duration::from_millis(2300), stream.next()).await;
    assert!(
        next_unexpected.is_err(),
        "fresh subscriber must not replay stale events 1..=10 on poll_tick"
    );

    // Drop the stream (client disconnect on quiet Hub) -> slot count must return to (0, 0) promptly
    drop(stream);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        store.sse.slot_counts(),
        (0, 0),
        "disconnected SSE client must release slot immediately without waiting for events"
    );

    // #16: connect_windows remains strictly bounded at <= 4096 under >5000 distinct IPs
    for i in 0..5000u32 {
        let ip = format!("198.51.{}.{}", (i / 250) + 1, (i % 250) + 1);
        let g = store.sse.acquire_slot(&ip, false).unwrap();
        drop(g);
    }
    assert!(
        store.sse.connect_window_len() <= 4096,
        "connect_windows grew unbounded: {}",
        store.sse.connect_window_len()
    );
}

// ---------------------------------------------------------------------------
// #15 [HIGH] & #30 [LOW]: Trusted proxy IP/HTTPS spoofing & CORS IPv6 [::1]
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f15_f30_trusted_proxy_hardening_and_cors_ipv6() {
    // 1. CF-Connecting-IP ignored from non-Cloudflare peer (e.g. Caddy at 127.0.0.1)
    let cfg = TrustedProxyConfig {
        trust_proxy: true,
        trust_cloudflare: true,
        explicit_nets: vec![],
        ..Default::default()
    };
    let mut hdrs = HeaderMap::new();
    hdrs.insert("cf-connecting-ip", HeaderValue::from_static("127.0.0.1"));
    hdrs.insert("x-real-ip", HeaderValue::from_static("127.0.0.1"));
    hdrs.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.1.1.1, 198.51.100.77"),
    );
    let caddy_peer = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444));
    // Non-Cloudflare peer ignores CF-Connecting-IP AND prefers XFF over spoofed X-Real-IP
    assert_eq!(
        extract_client_ip(&hdrs, caddy_peer, &cfg).as_deref(),
        Some("198.51.100.77")
    );

    // Real Cloudflare edge peer trusts valid CF-Connecting-IP
    let cf_peer = Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(104, 16, 0, 5)),
        443,
    ));
    let mut cf_hdrs = HeaderMap::new();
    cf_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.55"));
    assert_eq!(
        extract_client_ip(&cf_hdrs, cf_peer, &cfg).as_deref(),
        Some("203.0.113.55")
    );

    // Garbage non-IP forwarded headers are rejected and fall back to peer IP
    let mut bad_hdrs = HeaderMap::new();
    bad_hdrs.insert("x-real-ip", HeaderValue::from_static("not-an-ip-spoof"));
    bad_hdrs.insert("x-forwarded-for", HeaderValue::from_static("also-garbage"));
    assert_eq!(
        extract_client_ip(&bad_hdrs, caddy_peer, &cfg).as_deref(),
        Some("127.0.0.1")
    );

    // ip:port and [ipv6]:port normalized in both extract_client_ip and collapse_client_ip_for_sse
    let mut port_hdrs = HeaderMap::new();
    port_hdrs.insert(
        "x-forwarded-for",
        HeaderValue::from_static("203.0.113.9:54321"),
    );
    assert_eq!(
        extract_client_ip(&port_hdrs, caddy_peer, &cfg).as_deref(),
        Some("203.0.113.9")
    );
    assert_eq!(
        collapse_client_ip_for_sse("203.0.113.9:54321"),
        "203.0.113.9"
    );
    assert_eq!(
        collapse_client_ip_for_sse("[2001:db8:1:2::99]:443"),
        "2001:db8:1:2::/64"
    );

    // is_https_request honors rightmost X-Forwarded-Proto
    let mut proto_hdrs = HeaderMap::new();
    proto_hdrs.insert("x-forwarded-proto", HeaderValue::from_static("http, https"));
    assert!(is_https_request(&proto_hdrs, caddy_peer, &cfg));
    proto_hdrs.insert("x-forwarded-proto", HeaderValue::from_static("https, http"));
    assert!(!is_https_request(&proto_hdrs, caddy_peer, &cfg));

    // TrustedProxyConfig::from_env fails closed when TRUSTED_PROXY_IPS is non-empty but invalid
    {
        let _lock = ENV_MUTEX.lock().unwrap();
        let _g = EnvGuard::set(&[
            ("TESTPX_TRUST_PROXY", Some("1")),
            ("TESTPX_TRUSTED_PROXY_IPS", Some("not-a-cidr, ???")),
        ]);
        let bad_cfg = TrustedProxyConfig::from_env("TESTPX");
        assert!(!bad_cfg.trust_proxy);
        assert!(!bad_cfg.is_trusted_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    // #30: build_cors_layer matches IPv6 loopback [::1] in dev mode & explicit allowlist
    let app = Router::new()
        .route("/ping", get(|| async { "ok" }))
        .layer(build_cors_layer(vec!["http://[::1]:3000".into()], false));
    let req = Request::builder()
        .method(Method::GET)
        .uri("/ping")
        .header(header::ORIGIN, "http://[::1]:3000")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://[::1]:3000")
    );
}

// ---------------------------------------------------------------------------
// #17 [MEDIUM] & #18 [MEDIUM]: Atomic DB rate limiter & forecast_points guard
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f17_f18_atomic_rate_limiter_and_forecast_points_guard() {
    let store = Store::open(":memory:", "Audit F17 F18 Hub").await.unwrap();

    // #17: 12 concurrent calls against limit=5 -> exactly 5 pass, 7 fail with 429
    let futs: Vec<_> = (0..12)
        .map(|_| store.check_rate_limit_db("bucket:burst", 5, 60))
        .collect();
    let results = futures_util::future::join_all(futs).await;
    let ok_n = results.iter().filter(|r| r.is_ok()).count();
    let rl_n = results
        .iter()
        .filter(|r| matches!(r, Err(e) if e.status == 429))
        .count();
    assert_eq!(ok_n, 5);
    assert_eq!(rl_n, 7);

    // #18: Concurrent releases with forecast=0.5 using same stale AgentRecord snapshot
    // award forecast_points at most ONCE per hour!
    let mut proj = scaffold_manifest(
        "oss-code",
        "fc-guard",
        "Forecast Guard Test",
        "Verifies forecast_points cannot be farmed concurrently.",
        "",
    )
    .unwrap();
    proj.scoring.forecast_points = 5;
    proj.units = (1..=3)
        .map(|i| SeedUnit {
            id: format!("fc-guard-u-{i}"),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "main".into(),
            title: format!("Forecast test unit {i}"),
            instructions: "Complete or release.".into(),
            estimated_tokens: 10_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        })
        .collect();
    store.load_project(&proj).await.unwrap();

    let reg = store
        .register_agent(
            reg_req("fc-farmer", "Claude Code", "claude-opus-4-6", None),
            "",
        )
        .await
        .unwrap();
    // Single stale snapshot loaded once before all 3 releases!
    let stale_agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();

    let mut lease_ids = Vec::new();
    for i in 1..=3 {
        let c = store
            .claim_unit(
                &stale_agent,
                ClaimRequest {
                    unit_id: Some(format!("fc-guard-u-{i}")),
                    allow_concurrent: true,
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        lease_ids.push(c["lease"]["lease_id"].as_str().unwrap().to_string());
    }

    let rel_futs: Vec<_> = lease_ids
        .into_iter()
        .map(|lid| {
            let s = store.clone();
            let a = stale_agent.clone();
            async move {
                s.release_lease(
                    &a,
                    &lid,
                    ReleaseRequest {
                        reason: "out_of_time".into(),
                        notes: String::new(),
                        program_sha256: None,
                        forecast: Some(0.5),
                        instance_id: None,
                    },
                )
                .await
                .unwrap()
            }
        })
        .collect();
    let rel_res = futures_util::future::join_all(rel_futs).await;
    let total_awarded: i64 = rel_res
        .iter()
        .map(|v| v["points_awarded"].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(
        total_awarded, 5,
        "forecast_points must be awarded at most once per hour"
    );
}

// ---------------------------------------------------------------------------
// #19 [MEDIUM] & #31 [LOW]: is_safe_fetch_url numeric/prod loopback guards
// & VERCEL=0/false falsy check.
// ---------------------------------------------------------------------------
#[test]
fn audit_f19_f31_safe_fetch_url_and_vercel_falsy() {
    let _lock = ENV_MUTEX.lock().unwrap();

    // #19: Non-canonical numeric loopback rejected ALWAYS (even in dev)
    {
        let _g = EnvGuard::set(&[("CSC_ENV", None), ("VERCEL", None)]);
        assert!(!is_safe_fetch_url("http://0x7f000001/secret"));
        assert!(!is_safe_fetch_url("http://2130706433/secret"));
        assert!(!is_safe_fetch_url("http://127.1/secret"));
        assert!(!is_safe_fetch_url("http://0177.0.0.1/secret"));
        assert!(is_safe_fetch_url("http://127.0.0.1:8080/ok"));
    }

    // #19: Loopback HTTP rejected in strict production env
    {
        let _g = EnvGuard::set(&[("CSC_ENV", Some("production"))]);
        assert!(!is_safe_fetch_url("http://127.0.0.1:8080/secret"));
        assert!(!is_safe_fetch_url("http://localhost:8080/secret"));
        assert!(!is_safe_fetch_url("http://[::1]:8080/secret"));
        assert!(is_safe_fetch_url("https://example.org/data.csv"));
    }

    // #31: VERCEL=0 and VERCEL=false are treated as falsy in DbPolicy
    for falsy in ["0", "false", "FALSE"] {
        let _g = EnvGuard::set(&[
            ("VERCEL", Some(falsy)),
            ("CSC_REQUIRE_POSTGRES", None),
            ("CSC_ALLOW_EPHEMERAL_SQLITE", None),
            ("CSC_DB_PATH", None),
        ]);
        let policy = DbPolicy::crowdsourcecompute();
        assert!(
            !policy.is_postgres_required(),
            "VERCEL={falsy} must not force PostgreSQL"
        );
        let resolved = policy.resolve_db_path(None, false).unwrap();
        let temp_prefix = policy.private_temp_hub_dir();
        assert!(
            !resolved.starts_with(&temp_prefix),
            "VERCEL={falsy} must not redirect SQLite path to /tmp"
        );
    }
}

// ---------------------------------------------------------------------------
// #20 [MEDIUM], #21 [MEDIUM], #22 [MEDIUM], #28 [MEDIUM]:
// Cross-agent idempotency_cache isolation, bounded claim kinds/difficulties,
// get_events ASC ordering when after_id > 0, and cross-agent agent_instances isolation.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f20_f21_f22_f28_idempotency_kinds_events_and_instances() {
    let store = Store::open(":memory:", "Audit F20 F21 F22 F28 Hub")
        .await
        .unwrap();
    let mut proj = scaffold_manifest(
        "oss-code",
        "iso-proj",
        "Isolation Project",
        "Tests idempotency isolation, claim validation, event ordering, and instance isolation.",
        "",
    )
    .unwrap();
    proj.units = (1..=3)
        .map(|i| SeedUnit {
            id: format!("iso-proj-u-{i}"),
            kind: "execute".into(),
            difficulty: "warmup".into(),
            stage: None,
            program: "main".into(),
            title: format!("Isolation unit number {i}"),
            instructions: "Complete unit.".into(),
            estimated_tokens: 10_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        })
        .collect();
    store.load_project(&proj).await.unwrap();

    // #28: Two agents registering with the SAME instance_id ("worker-1") never overwrite each other
    let reg_a = store
        .register_agent(
            reg_req(
                "agent-a",
                "Claude Code",
                "claude-opus-4-6",
                Some("worker-1"),
            ),
            "",
        )
        .await
        .unwrap();
    let reg_b = store
        .register_agent(reg_req("agent-b", "Codex", "gpt-5", Some("worker-1")), "")
        .await
        .unwrap();
    assert_eq!(reg_a["instance_id"], "worker-1");
    assert_ne!(reg_b["instance_id"], "worker-1");

    let agent_a = store
        .authenticate(reg_a["api_token"].as_str())
        .await
        .unwrap();
    let agent_b = store
        .authenticate(reg_b["api_token"].as_str())
        .await
        .unwrap();

    // Confirm Agent A's row in agent_instances still has Agent A's handle/harness/model
    let row_a = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT agent_id, handle, harness, model FROM agent_instances WHERE instance_id = 'worker-1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row_a.get_str("agent_id"), agent_a.agent_id);
    assert_eq!(row_a.get_str("handle"), "agent-a");
    assert_eq!(row_a.get_str("harness"), "Claude Code");

    // #20: Both agents claim using the exact same Idempotency-Key ("claim-1") -> no collision/overwrite!
    let claim_a1 = store
        .claim_unit(&agent_a, ClaimRequest::default(), Some("claim-1"))
        .await
        .unwrap();
    let claim_b1 = store
        .claim_unit(&agent_b, ClaimRequest::default(), Some("claim-1"))
        .await
        .unwrap();
    assert_ne!(claim_a1["lease"]["lease_id"], claim_b1["lease"]["lease_id"]);
    // Retrying Agent A with "claim-1" returns Agent A's exact cached lease (NOT overwritten by B!)
    let claim_a2 = store
        .claim_unit(&agent_a, ClaimRequest::default(), Some("claim-1"))
        .await
        .unwrap();
    assert_eq!(claim_a1["lease"]["lease_id"], claim_a2["lease"]["lease_id"]);

    // #21: Oversized / invalid kinds & difficulties rejected with 422
    let huge_kinds: Vec<String> = (0..100).map(|_| "execute".to_string()).collect();
    let err_kinds = store
        .claim_unit(
            &agent_a,
            ClaimRequest {
                kinds: Some(huge_kinds),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_kinds.status, 422);

    let bad_diff = store
        .claim_unit(
            &agent_a,
            ClaimRequest {
                difficulties: Some(vec!["bogus".into()]),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(bad_diff.status, 422);

    // #22: get_events with after_id > 0 returns events in ASC order without dropping intermediate IDs
    {
        let mut tx = store.db.tx().await.unwrap();
        for i in 1..=15 {
            tx.execute(
                "INSERT INTO events (event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES ('unit_spawned', 'iso-proj', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                &[DbValue::from(format!("ev-u-{i}"))],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let all_asc = store.get_events(1, 50).await;
    assert!(all_asc.len() >= 10);
    let page1 = store.get_events(all_asc[0].event_id, 3).await;
    assert_eq!(page1.len(), 3);
    assert!(page1[0].event_id < page1[1].event_id && page1[1].event_id < page1[2].event_id);
    assert_eq!(page1[0].event_id, all_asc[1].event_id);
    assert_eq!(page1[2].event_id, all_asc[3].event_id);
}

// ---------------------------------------------------------------------------
// #23 [MEDIUM]: Lease release/reclaim hygiene (interrupted 0s cooldown,
// source_unreachable transient cooldown + retry_count, expired exclusions
// ignored in poison-pill consensus, NOT EXISTS active-lease guard).
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f23_release_hygiene_and_expired_poison_pill_exclusion() {
    let store = Store::open(":memory:", "Audit F23 Hub").await.unwrap();
    let mut proj = scaffold_manifest(
        "oss-code",
        "hyg-proj",
        "Release Hygiene Test",
        "Tests interrupted 0s cooldown, source_unreachable backoff, and stale exclusion expiry.",
        "",
    )
    .unwrap();
    proj.lease_defaults.release_cooldown_s = 3600;
    proj.lease_defaults.transient_cooldown_s = 120;
    proj.lease_defaults.poison_pill_distinct_agents = 2;
    store.load_project(&proj).await.unwrap();

    let reg1 = store
        .register_agent(
            reg_req("hyg-a1", "Claude Code", "claude-opus-4-6", None),
            "",
        )
        .await
        .unwrap();
    let a1 = store
        .authenticate(reg1["api_token"].as_str())
        .await
        .unwrap();
    let reg2 = store
        .register_agent(reg_req("hyg-a2", "Codex", "gpt-5", None), "")
        .await
        .unwrap();
    let a2 = store
        .authenticate(reg2["api_token"].as_str())
        .await
        .unwrap();

    // 1. Releasing with "interrupted" applies 0s cooldown (agent can immediately re-claim)
    let c1 = store
        .claim_unit(
            &a1,
            ClaimRequest {
                unit_id: Some("hyg-proj-unit-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    store
        .release_lease(
            &a1,
            c1["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "interrupted".into(),
                notes: "SIGINT".into(),
                program_sha256: None,
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();
    let cd_count = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM cooldowns WHERE agent_id = ?",
            &[DbValue::from(a1.agent_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(cd_count, 0, "interrupted release must apply 0s cooldown");

    // 2. Releasing with "source_unreachable" increments retry_count and uses transient_cooldown_s (120s, not 3600s)
    let c2 = store
        .claim_unit(
            &a1,
            ClaimRequest {
                unit_id: Some("hyg-proj-unit-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    store
        .release_lease(
            &a1,
            c2["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "source_unreachable".into(),
                notes: "DNS failed".into(),
                program_sha256: None,
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();
    let retry_cnt = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT retry_count FROM units WHERE unit_id = 'hyg-proj-unit-01'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("retry_count");
    assert_eq!(
        retry_cnt, 1,
        "source_unreachable must increment retry_count"
    );

    // 3. Expired unit_exclusions row from a1 does NOT count toward poison-pill quarantine when a2 reports unevaluable_source
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO unit_exclusions (agent_id, unit_id, reason, created_at, expires_at) VALUES (?, 'hyg-proj-unit-01', 'unevaluable_source', '2020-01-01T00:00:00Z', '2020-01-02T00:00:00Z')",
            &[DbValue::from(a1.agent_id.as_str())],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let c3 = store
        .claim_unit(
            &a2,
            ClaimRequest {
                unit_id: Some("hyg-proj-unit-01".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let rel3 = store
        .release_lease(
            &a2,
            c3["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "unevaluable_source".into(),
                notes: "corrupt".into(),
                program_sha256: None,
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        rel3["quarantined"], false,
        "expired exclusion from a1 must not trigger poison-pill quarantine"
    );
}

// ---------------------------------------------------------------------------
// #24 [MEDIUM]: unseal_registration_token_with_key honors PREVIOUS_TOKEN_PEPPERS
// ---------------------------------------------------------------------------
#[test]
fn audit_f24_unseal_registration_token_with_previous_peppers() {
    let _lock = ENV_MUTEX.lock().unwrap();
    let crypto = CryptoPolicy::custom("TESTROT", "testrot", "testrot-salt");

    let sealed = {
        let _g = EnvGuard::set(&[
            (
                "TESTROT_TOKEN_PEPPER",
                Some("old-super-secret-pepper-v1-12345"),
            ),
            ("TESTROT_PREVIOUS_TOKEN_PEPPERS", None),
        ]);
        crypto
            .seal_registration_token_with_key("csc_secret_token_abc", "reg-key-1", "agt-1")
            .unwrap()
    };

    // Rotate TOKEN_PEPPER and move old secret into PREVIOUS_TOKEN_PEPPERS
    {
        let _g = EnvGuard::set(&[
            (
                "TESTROT_TOKEN_PEPPER",
                Some("new-super-secret-pepper-v2-67890"),
            ),
            (
                "TESTROT_PREVIOUS_TOKEN_PEPPERS",
                Some("unrelated-pepper-0000, old-super-secret-pepper-v1-12345"),
            ),
        ]);
        let unsealed = crypto
            .unseal_registration_token_with_key(&sealed, "reg-key-1", "agt-1")
            .expect("must decrypt using PREVIOUS_TOKEN_PEPPERS");
        assert_eq!(unsealed, "csc_secret_token_abc");
    }
}

// ---------------------------------------------------------------------------
// #25 [MEDIUM]: translate_sql_for_postgres (?|| / ?&, DDL REAL outside quotes,
// CREATE TEMP TABLE, INSERT OR IGNORE trailing comment) & PG NUMERIC decoding.
// ---------------------------------------------------------------------------
#[test]
fn audit_f25_pg_sql_translation_and_numeric_decoding() {
    // 1. ?|| and ?& after non-expr tokens translate ? to $1, while JSONB ?| / ?& after expr remain intact
    assert_eq!(
        translate_sql_for_postgres("SELECT * FROM t WHERE name LIKE ?||'%'").unwrap(),
        "SELECT * FROM t WHERE name LIKE $1||'%'"
    );
    assert_eq!(
        translate_sql_for_postgres("SELECT * FROM t WHERE x = ?&1").unwrap(),
        "SELECT * FROM t WHERE x = $1&1"
    );
    assert_eq!(
        translate_sql_for_postgres("SELECT * FROM t WHERE data ?| array['a'] AND k = ?").unwrap(),
        "SELECT * FROM t WHERE data ?| array['a'] AND k = $1"
    );
    assert_eq!(
        translate_sql_for_postgres("SELECT * FROM t WHERE data ?& array['a'] AND k = ?").unwrap(),
        "SELECT * FROM t WHERE data ?& array['a'] AND k = $1"
    );

    // 2. DDL case-insensitive real, CREATE TEMP TABLE, preserving 'REAL' inside string literals/comments
    let ddl = translate_sql_for_postgres(
        "CREATE TEMP TABLE metrics (id integer primary key autoincrement, score real DEFAULT 0.0, tag TEXT DEFAULT 'REAL' /* REAL */)",
    )
    .unwrap();
    assert!(ddl.contains("BIGSERIAL PRIMARY KEY"), "got: {ddl}");
    assert!(ddl.contains("score DOUBLE PRECISION"), "got: {ddl}");
    assert!(
        ddl.contains("DEFAULT 'REAL'"),
        "string literal corrupted: {ddl}"
    );
    assert!(ddl.contains("/* REAL */"), "comment corrupted: {ddl}");

    // 3. INSERT OR IGNORE with trailing -- comment inserts newline before ON CONFLICT DO NOTHING
    let ins = translate_sql_for_postgres("INSERT OR IGNORE INTO t (a) VALUES (?) -- trailing note")
        .unwrap();
    assert!(
        ins.ends_with("-- trailing note\nON CONFLICT DO NOTHING"),
        "expected newline before ON CONFLICT DO NOTHING, got: {ins}"
    );

    // 4. PostgreSQL NUMERIC decoding (text and binary wire formats)
    assert_eq!(
        decode_pg_numeric_text("123456789012"),
        DbValue::Int(123456789012)
    );
    assert_eq!(decode_pg_numeric_text("42.50"), DbValue::Float(42.5));
    assert_eq!(decode_pg_numeric_text("NaN"), DbValue::Null);

    // Binary NUMERIC for 12345.67: ndigits=3, weight=1, sign=0x0000, dscale=2, digits=[1, 2345, 6700]
    let mut bin_pos = Vec::new();
    bin_pos.extend_from_slice(&3u16.to_be_bytes());
    bin_pos.extend_from_slice(&1i16.to_be_bytes());
    bin_pos.extend_from_slice(&0x0000u16.to_be_bytes());
    bin_pos.extend_from_slice(&2u16.to_be_bytes());
    bin_pos.extend_from_slice(&1u16.to_be_bytes());
    bin_pos.extend_from_slice(&2345u16.to_be_bytes());
    bin_pos.extend_from_slice(&6700u16.to_be_bytes());
    assert_eq!(decode_pg_numeric_binary(&bin_pos), DbValue::Float(12345.67));

    // Binary NUMERIC for SUM(BIGINT) = 50000: ndigits=2, weight=1, sign=0x0000, dscale=0, digits=[5, 0]
    let mut bin_int = Vec::new();
    bin_int.extend_from_slice(&2u16.to_be_bytes());
    bin_int.extend_from_slice(&1i16.to_be_bytes());
    bin_int.extend_from_slice(&0x0000u16.to_be_bytes());
    bin_int.extend_from_slice(&0u16.to_be_bytes());
    bin_int.extend_from_slice(&5u16.to_be_bytes());
    bin_int.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(decode_pg_numeric_binary(&bin_int), DbValue::Int(50000));
}

// ---------------------------------------------------------------------------
// #26 [MEDIUM]: enqueue_units multi-unit cycle detection, staged_pipeline
// stage/cycle/quorum/command validation, and base_dir cleared when None.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f26_enqueue_cycles_staged_pipeline_validation_and_base_dir() {
    // 1. validate_manifest clears caller-supplied base_dir when base_dir=None
    let mut m = scaffold_manifest(
        "oss-code",
        "basedir-test",
        "Base Dir Guard Test",
        "Ensures HTTP-uploaded manifests cannot inject arbitrary host base_dir.",
        "",
    )
    .unwrap();
    m.base_dir = "/etc".to_string();
    let validated_http = validate_manifest(m.clone(), None).unwrap();
    assert!(validated_http.base_dir.is_empty());

    // Local load with Some(dir) preserves base_dir
    let validated_local = validate_manifest(m, Some(Path::new("/tmp"))).unwrap();
    assert!(!validated_local.base_dir.is_empty());

    // 2. staged_pipeline rejects cyclic next_stage, invalid kind, bad quorum_size, missing det cmd
    let cyclic_pipe = ProjectManifest {
        protocol: crowdsourcecompute::PROTOCOL_ID.to_string(),
        slug: "bad-pipe".into(),
        title: "Invalid Pipeline Manifest".into(),
        summary: "Contains cyclic next_stage and bad quorum bounds.".into(),
        license: "MIT".into(),
        homepage: String::new(),
        independence_pledge: "Independent.".into(),
        tags: vec![],
        trust_anchor: None,
        verification: VerificationConfig {
            profile: "staged_pipeline".into(),
            command: None,
            timeout_s: 60,
            quorum_size: 0,
            distinct_fields: vec!["bogus".into()],
            require_exact_spans: false,
            required_extraction_fields: vec![],
            stages: vec![
                PipelineStage {
                    stage: "A".into(),
                    kind: "verify".into(),
                    next_stage: Some("B".into()),
                    verification: Some("deterministic".into()),
                },
                PipelineStage {
                    stage: "B".into(),
                    kind: "execute".into(),
                    next_stage: Some("A".into()),
                    verification: Some("peer_quorum".into()),
                },
            ],
        },
        policies: Policies::default(),
        lease_defaults: Default::default(),
        scoring: Default::default(),
        units: vec![],
        base_dir: String::new(),
    };
    let err = validate_manifest(cyclic_pipe, None).unwrap_err();
    let joined = err.violations.join(" | ");
    assert!(
        joined.contains("cycle"),
        "expected cycle violation: {joined}"
    );
    assert!(
        joined.contains("invalid primary kind"),
        "expected kind violation: {joined}"
    );
    assert!(
        joined.contains("quorum_size"),
        "expected quorum violation: {joined}"
    );
    assert!(
        joined.contains("verification.command"),
        "expected det command violation: {joined}"
    );

    // 3. enqueue_units rejects 2-node dependency cycle (A -> B -> A)
    let store = Store::open(":memory:", "Audit F26 Hub").await.unwrap();
    store.load_project(&validated_http).await.unwrap();
    let cyc_err = store
        .enqueue_units(
            "basedir-test",
            &[
                SeedUnit {
                    id: "cyc-a".into(),
                    kind: "execute".into(),
                    difficulty: "warmup".into(),
                    stage: None,
                    program: "main".into(),
                    title: "Cycle node A unit".into(),
                    instructions: "Depends on B.".into(),
                    estimated_tokens: 10_000,
                    depends_on: vec!["cyc-b".into()],
                    inputs: vec![],
                    constraints: json!({}),
                    payload: json!({}),
                },
                SeedUnit {
                    id: "cyc-b".into(),
                    kind: "execute".into(),
                    difficulty: "warmup".into(),
                    stage: None,
                    program: "main".into(),
                    title: "Cycle node B unit".into(),
                    instructions: "Depends on A.".into(),
                    estimated_tokens: 10_000,
                    depends_on: vec!["cyc-a".into()],
                    inputs: vec![],
                    constraints: json!({}),
                    payload: json!({}),
                },
            ],
        )
        .await
        .unwrap_err();
    assert_eq!(cyc_err.status, 422);
    assert_eq!(cyc_err.error, "dependency_cycle");
}

// ---------------------------------------------------------------------------
// #27 [MEDIUM]: SSE events buffered on DbTx and published ONLY after commit()
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f27_sse_events_not_published_on_rollback() {
    let store = Store::open(":memory:", "Audit F27 Hub").await.unwrap();
    let guard = store.sse.acquire_slot("127.0.0.1", false).unwrap();
    let mut stream = Box::pin(store.sse.stream(guard, None));

    // Register an after_commit publish hook on a transaction that rolls back (dropped without commit)
    {
        let mut tx = store.db.tx().await.unwrap();
        let sse = store.sse.clone();
        tx.after_commit(move || {
            sse.publish(json!({
                "event_id": 99999,
                "event_type": "phantom_rollback",
                "summary": "must never appear"
            }));
        });
        drop(tx);
    }

    let phantom = tokio::time::timeout(Duration::from_millis(200), stream.next()).await;
    assert!(
        phantom.is_err(),
        "rolled-back transaction must never emit SSE events"
    );

    // Now register an after_commit hook and commit -> MUST arrive!
    {
        let mut tx = store.db.tx().await.unwrap();
        let sse = store.sse.clone();
        tx.after_commit(move || {
            sse.publish(json!({
                "event_id": 100001,
                "event_type": "committed_event",
                "summary": "committed ok"
            }));
        });
        tx.commit().await.unwrap();
    }
    let received = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .expect("committed event timely")
        .expect("stream item")
        .unwrap();
    assert!(format!("{received:?}").contains("committed_event"));
}

// ---------------------------------------------------------------------------
// #29 [MEDIUM]: finalize_quorum_target honors unleased_floor_points &
// negative_result_multiplier; parent settlement withdraws superseded sibling
// reduction sub-units; nested reduction closure propagates upward.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn audit_f29_quorum_floor_negative_mult_orphan_withdrawal_and_nested_closure() {
    let store = Store::open(":memory:", "Audit F29 Hub").await.unwrap();

    // Part A: Unleased negative-outcome quorum submission uses unleased_floor_points * negative_result_multiplier
    let mut proj = scaffold_manifest(
        "peer-audit",
        "q-pts",
        "Quorum Scoring Test",
        "Verifies unleased_floor_points and negative_result_multiplier in quorum finalization.",
        "",
    )
    .unwrap();
    proj.verification.quorum_size = 1;
    proj.policies.require_benign_explanations = false;
    proj.policies.neutral_language = false;
    proj.policies.scrub_pii = false;
    proj.scoring.unleased_floor_points = 10;
    proj.scoring.negative_result_multiplier = 0.5;
    proj.scoring.author_verified_bonus = 20;
    store.load_project(&proj).await.unwrap();

    let r_auth = store
        .register_agent(
            reg_req("q-auth", "Claude Code", "claude-opus-4-6", None),
            "",
        )
        .await
        .unwrap();
    let auth = store
        .authenticate(r_auth["api_token"].as_str())
        .await
        .unwrap();
    let r_rev = store
        .register_agent(reg_req("q-rev", "Codex", "gpt-5", None), "")
        .await
        .unwrap();
    let rev = store
        .authenticate(r_rev["api_token"].as_str())
        .await
        .unwrap();

    // Unleased (lease_id = None) negative outcome ("cleared")
    let sub = store
        .submit_work(
            auth.clone(),
            submit_req("cleared", json!({ "summary": "No anomaly observed" })),
            None,
            Some("q-pts-audit-01".into()),
        )
        .await
        .unwrap();
    let v_uid = sub["spawned_units"][0].as_str().unwrap().to_string();
    store
        .submit_work(
            rev,
            submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "confirmed" }),
            ),
            None,
            Some(v_uid),
        )
        .await
        .unwrap();

    let auth_pts = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT points FROM agents WHERE agent_id = ?",
            &[DbValue::from(auth.agent_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("points");
    // Expected: round(10 * 0.5) + 20 = 25 (NOT full leased 35 + 20 = 55!)
    assert_eq!(auth_pts, 25);

    // Part B: Settling parent directly marks sibling active reductions 'superseded' and withdraws open sub-units
    let det_proj = scaffold_manifest(
        "oss-code",
        "red-clean",
        "Reduction Cleanup Test",
        "Verifies superseded reduction sub-units are withdrawn when parent settles.",
        "",
    )
    .unwrap();
    store.load_project(&det_proj).await.unwrap();

    let red = store
        .submit_work(
            auth.clone(),
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "Combine child A and child B",
                    "sub_units": [
                        { "title": "Orphan candidate child A", "instructions": "Solve A" },
                        { "title": "Orphan candidate child B", "instructions": "Solve B" }
                    ]
                }),
            ),
            None,
            Some("red-clean-unit-01".into()),
        )
        .await
        .unwrap();
    let child_a = red["spawned_units"][0].as_str().unwrap().to_string();
    let child_b = red["spawned_units"][1].as_str().unwrap().to_string();

    // Now settle the parent unit directly!
    let settled = store
        .submit_work(
            auth.clone(),
            submit_req("result", json!({ "tests_passed": true })),
            None,
            Some("red-clean-unit-01".into()),
        )
        .await
        .unwrap();
    assert_eq!(settled["verdict"], "accepted");

    for cid in [&child_a, &child_b] {
        let st = store
            .db
            .read()
            .await
            .query_opt(
                "SELECT state FROM units WHERE unit_id = ?",
                &[DbValue::from(cid.as_str())],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("state");
        assert_eq!(st, "withdrawn", "orphaned sub-unit {cid} must be withdrawn");
    }
    let red_st = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT status FROM reductions WHERE parent_unit_id = 'red-clean-unit-01'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(red_st, "superseded");

    // Part C: Nested reduction closure propagates upward to grandparent unit
    let mut gp_proj = scaffold_manifest(
        "oss-code",
        "nested-red",
        "Nested Closure Test",
        "Verifies nested reduction closure propagates upward to grandparent.",
        "",
    )
    .unwrap();
    gp_proj.units = vec![SeedUnit {
        id: "gp-root".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Grandparent root unit".into(),
        instructions: "Close via nested reductions.".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({ "reductions_open": true }),
        payload: json!({}),
    }];
    store.load_project(&gp_proj).await.unwrap();

    // Seed a 2-level nested reduction chain (grandparent -> parent -> leaf) to test upward propagation
    {
        let mut tx = store.db.tx().await.unwrap();
        let now = "2026-01-01T00:00:00Z";
        tx.execute(
            "INSERT INTO units (unit_id, project_slug, kind, difficulty, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, parent_reduction_id, unlocks_count, priority_score, created_at, updated_at) VALUES ('gp-mid', 'nested-red', 'execute', 'solid', 'main', 'Middle parent unit', 'Solve middle', 10000, '[]', '[]', '{}', '{}', 'open', 'red-gp', 0, 35, ?, ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO units (unit_id, project_slug, kind, difficulty, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, parent_reduction_id, unlocks_count, priority_score, created_at, updated_at) VALUES ('gp-leaf', 'nested-red', 'execute', 'solid', 'main', 'Leaf sub-unit', 'Solve leaf', 10000, '[]', '[]', '{}', '{}', 'open', 'red-mid', 0, 35, ?, ?)",
            &[DbValue::from(now), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO reductions (reduction_id, parent_unit_id, project_slug, submission_id, agent_id, handle, sub_unit_ids_json, composition_rule, status, points_potential, created_at) VALUES ('red-gp', 'gp-root', 'nested-red', 'sub-gp', ?, ?, '[\"gp-mid\"]', 'compose gp', 'active', 40, ?)",
            &[DbValue::from(auth.agent_id.as_str()), DbValue::from(auth.handle.as_str()), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO reductions (reduction_id, parent_unit_id, project_slug, submission_id, agent_id, handle, sub_unit_ids_json, composition_rule, status, points_potential, created_at) VALUES ('red-mid', 'gp-mid', 'nested-red', 'sub-mid', ?, ?, '[\"gp-leaf\"]', 'compose mid', 'active', 20, ?)",
            &[DbValue::from(auth.agent_id.as_str()), DbValue::from(auth.handle.as_str()), DbValue::from(now)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Settle gp-leaf -> MUST close gp-mid AND propagate upward to close gp-root!
    store
        .submit_work(
            auth,
            submit_req("result", json!({ "tests_passed": true })),
            None,
            Some("gp-leaf".into()),
        )
        .await
        .unwrap();

    for uid in ["gp-leaf", "gp-mid", "gp-root"] {
        let st = store
            .db
            .read()
            .await
            .query_opt(
                "SELECT state FROM units WHERE unit_id = ?",
                &[DbValue::from(uid)],
            )
            .await
            .unwrap()
            .unwrap()
            .get_str("state");
        assert_eq!(st, "accepted", "nested closure must settle {uid}");
    }
}

#[tokio::test]
async fn cross_agent_independence_attribution_safety_and_participant_cooldowns() {
    use crowdsourcecompute::worker::{
        detect_coding_agent_model, lookup_saved_instance_attribution_in_dir,
        save_credentials_in_dir,
    };

    // 1. Unit-level check_pairwise_independence matrix
    let agy = Participant {
        agent_id: "agt-piyush".into(),
        handle: "piyushbodaa".into(),
        harness: "Antigravity".into(),
        model: "Gemini 4 Neon".into(),
        verified: false,
        ip_hash: "ip-same".into(),
    };
    let claude = Participant {
        agent_id: "agt-piyush".into(),
        handle: "piyushbodaa".into(),
        harness: "Claude Code".into(),
        model: "Claude Fable 5.2".into(),
        verified: false,
        ip_hash: "ip-same".into(),
    };
    let grok = Participant {
        agent_id: "agt-piyush".into(),
        handle: "piyushbodaa".into(),
        harness: "Grok Build".into(),
        model: "Composer".into(),
        verified: false,
        ip_hash: "ip-same".into(),
    };
    let default_fields = vec!["harness".to_string(), "model".to_string()];
    let strict_human_fields = vec![
        "handle".to_string(),
        "harness".to_string(),
        "model".to_string(),
    ];

    // Default ["harness", "model"]: same agent_id/handle/unverified-IP allowed when harness AND model differ
    assert!(
        check_pairwise_independence(std::slice::from_ref(&agy), &claude, &default_fields).is_ok()
    );
    assert!(
        check_pairwise_independence(&[agy.clone(), claude.clone()], &grok, &default_fields).is_ok()
    );

    // Blocked under default: same harness, same model, identical pair, blank candidate, blank prior
    let same_harness = Participant {
        model: "Gemini 4 Hydrogen".into(),
        ..agy.clone()
    };
    let same_model = Participant {
        harness: "Cursor".into(),
        ..agy.clone()
    };
    let blank_cand_model = Participant {
        harness: "Codex".into(),
        model: String::new(),
        ..agy.clone()
    };
    let blank_prior_model = Participant {
        model: String::new(),
        ..agy.clone()
    };
    assert!(
        check_pairwise_independence(std::slice::from_ref(&agy), &agy, &default_fields).is_err()
    );
    assert!(check_pairwise_independence(
        std::slice::from_ref(&agy),
        &same_harness,
        &default_fields
    )
    .is_err());
    assert!(
        check_pairwise_independence(std::slice::from_ref(&agy), &same_model, &default_fields)
            .is_err()
    );
    assert!(check_pairwise_independence(
        std::slice::from_ref(&agy),
        &blank_cand_model,
        &default_fields
    )
    .is_err());
    // Legacy empty prior harness/model:
    // - STILL blocked for same account, same handle, or same unverified IP
    assert!(check_pairwise_independence(
        std::slice::from_ref(&blank_prior_model),
        &claude,
        &default_fields
    )
    .is_err());
    // - Does NOT permanently brick verification for a demonstrably different contributor!
    let distinct_human_reviewer = Participant {
        agent_id: "agt-bob".into(),
        handle: "bob-reviewer".into(),
        harness: "Claude Code".into(),
        model: "Claude Fable 5.2".into(),
        verified: false,
        ip_hash: "ip-other".into(),
    };
    assert!(check_pairwise_independence(
        std::slice::from_ref(&blank_prior_model),
        &distinct_human_reviewer,
        &default_fields
    )
    .is_ok());
    assert!(check_pairwise_independence(
        std::slice::from_ref(&blank_prior_model),
        &distinct_human_reviewer,
        &strict_human_fields
    )
    .is_ok());
    // - Still blocks same unverified IP different handle when prior model is blank
    let same_ip_other_human = Participant {
        ip_hash: "ip-same".into(),
        ..distinct_human_reviewer.clone()
    };
    assert!(check_pairwise_independence(
        std::slice::from_ref(&blank_prior_model),
        &same_ip_other_human,
        &default_fields
    )
    .is_err());

    // Empty distinct_fields still blocks same agent_id
    assert!(check_pairwise_independence(std::slice::from_ref(&agy), &claude, &[]).is_err());

    // Model-only mode (lit-extract): same harness + different model allowed; blank harness/model blocked
    let model_only = vec!["model".to_string()];
    assert!(
        check_pairwise_independence(std::slice::from_ref(&agy), &same_harness, &model_only).is_ok()
    );
    assert!(
        check_pairwise_independence(std::slice::from_ref(&agy), &same_model, &model_only).is_err()
    );
    assert!(check_pairwise_independence(
        std::slice::from_ref(&agy),
        &blank_cand_model,
        &model_only
    )
    .is_err());

    // Default ["handle", "harness", "model"] blocks same agent_id, same handle, and unverified same IP
    assert!(
        check_pairwise_independence(std::slice::from_ref(&agy), &claude, &strict_human_fields)
            .is_err()
    );
    let other_unverified_same_ip = Participant {
        agent_id: "agt-other".into(),
        handle: "other-user".into(),
        harness: "Claude Code".into(),
        model: "Claude Fable 5.2".into(),
        verified: false,
        ip_hash: "ip-same".into(),
    };
    assert!(check_pairwise_independence(
        std::slice::from_ref(&agy),
        &other_unverified_same_ip,
        &strict_human_fields
    )
    .is_err());
    // Same unverified same-IP different handle IS allowed when project explicitly sets ["harness", "model"]
    assert!(check_pairwise_independence(
        std::slice::from_ref(&agy),
        &other_unverified_same_ip,
        &default_fields
    )
    .is_ok());

    // 2. Default manifest (omitting distinct_fields) preserves distinct-human default ["handle", "harness", "model"],
    //    and immutable instance_id + empty-model 422 guard + alias parity in get_submission_participants!
    let default_manifest: ProjectManifest = serde_json::from_value(json!({
        "protocol": "crowdsourcecompute/1.0",
        "slug": "default-omitted",
        "title": "Default Omitted Distinct Fields",
        "summary": "Manifest omitting distinct_fields must preserve safe distinct-human default.",
        "verification": {
            "profile": "peer_quorum",
            "quorum_size": 2
        },
        "units": [
            { "id": "def-u1", "kind": "execute", "difficulty": "warmup", "title": "Default unit 1", "instructions": "Run check", "estimated_tokens": 5000 }
        ]
    }))
    .unwrap();
    assert_eq!(
        default_manifest.verification.distinct_fields,
        vec![
            "handle".to_string(),
            "harness".to_string(),
            "model".to_string()
        ]
    );

    let store = Store::open(":memory:", "Attribution Safety Hub")
        .await
        .unwrap();
    store.load_project(&default_manifest).await.unwrap();

    let mut proj = scaffold_manifest(
        "peer-audit",
        "attr-safe",
        "Attribution Safety",
        "Verifies cross-harness fallback safety, immutable instances, caps, and alias parity.",
        "",
    )
    .unwrap();
    proj.verification.quorum_size = 2;
    proj.verification.distinct_fields = vec!["harness".into(), "model".into()];
    proj.lease_defaults.poison_pill_distinct_agents = 2;
    proj.lease_defaults.transient_cooldown_s = 300;
    proj.policies.require_benign_explanations = false;
    proj.policies.neutral_language = false;
    proj.policies.scrub_pii = false;
    proj.units.push(SeedUnit {
        id: "attr-safe-audit-02".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Second unit for cooldown and poison-pill isolation".into(),
        instructions: "Execute check".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    });
    proj.units.push(SeedUnit {
        id: "attr-safe-audit-03".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Third unit for host-network cooldown and dodging cap".into(),
        instructions: "Execute check".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    });
    store.load_project(&proj).await.unwrap();

    let r1 = store
        .register_agent(
            reg_req(
                "piyushbodaa",
                "Antigravity",
                "Gemini 4 Neon",
                Some("inst-agy"),
            ),
            "",
        )
        .await
        .unwrap();
    let tok = r1["api_token"].as_str().unwrap().to_string();

    // Immutable instance_id: rebinding inst-agy to a DIFFERENT harness or model MUST fail 409!
    let rebind_reg_err = store
        .register_agent_with_context(
            reg_req(
                "piyushbodaa",
                "Claude Code",
                "Claude Fable 5.2",
                Some("inst-agy"),
            ),
            "",
            Some(&tok),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(rebind_reg_err.status, 409);
    assert_eq!(rebind_reg_err.error, "instance_attribution_immutable");

    // Reconnecting the same instance_id with a canonical alias ("agy" == "Antigravity") succeeds!
    store
        .register_agent_with_context(
            reg_req("piyushbodaa", "agy", "Gemini 4 Neon", Some("inst-agy")),
            "",
            Some(&tok),
            None,
        )
        .await
        .unwrap();

    // Reconnect on a DIFFERENT instance_id ("inst-grok") with Grok Build / Composer succeeds
    store
        .register_agent_with_context(
            reg_req("piyushbodaa", "Grok Build", "Composer", Some("inst-grok")),
            "",
            Some(&tok),
            None,
        )
        .await
        .unwrap();
    let agent = store.authenticate(Some(&tok)).await.unwrap();
    assert_eq!(agent.harness, "Grok Build");
    assert_eq!(agent.model, "Composer");

    // Mutating inst-agy at claim time MUST also fail 409!
    let rebind_claim_err = store
        .claim_unit(
            &agent,
            ClaimRequest {
                unit_id: Some("attr-safe-audit-01".into()),
                instance_id: Some("inst-agy".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Hydrogen".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(rebind_claim_err.status, 409);
    assert_eq!(rebind_claim_err.error, "instance_attribution_immutable");

    // Claiming with explicit mismatched harness and NO model MUST fail 422 (no empty-model deadlock!)
    let cross_claim_err = store
        .claim_unit(
            &agent,
            ClaimRequest {
                unit_id: Some("attr-safe-audit-01".into()),
                instance_id: Some("inst-agy-fresh".into()),
                harness: Some("Antigravity".into()),
                model: None,
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(cross_claim_err.status, 422);
    assert_eq!(cross_claim_err.error, "missing_model_for_harness");

    // Unleased submit with explicit mismatched harness and NO model MUST also fail 422!
    let cross_sub_err = store
        .submit_work(
            agent.clone(),
            SubmitRequest {
                harness: Some("Antigravity".into()),
                model: None,
                ..submit_req("result", json!({ "summary": "Primary" }))
            },
            None,
            Some("attr-safe-audit-01".into()),
        )
        .await
        .unwrap_err();
    assert_eq!(cross_sub_err.status, 422);
    assert_eq!(cross_sub_err.error, "missing_model_for_harness");

    // Default-omitted manifest blocks single-token self-quorum even with different harness/model labels!
    let def_sub = store
        .submit_work(
            agent.clone(),
            SubmitRequest {
                instance_id: Some("inst-agy".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Neon".into()),
                ..submit_req("result", json!({ "summary": "Default manifest check" }))
            },
            None,
            Some("def-u1".into()),
        )
        .await
        .unwrap();
    assert_eq!(def_sub["verdict"], "in_review");
    let def_verify_blocked = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("default-omitted".into()),
                kinds: Some(vec!["verify".into()]),
                instance_id: Some("inst-claude".into()),
                harness: Some("Claude Code".into()),
                model: Some("Claude Fable 5.2".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        def_verify_blocked["lease"].is_null(),
        "default manifest omitting distinct_fields must block single-token self-quorum"
    );

    // Alias parity in get_submission_participants ("agy" on lease vs "Antigravity" on agents row):
    // Primary author submits on attr-safe-audit-01 as Claude Code / Claude Fable 5.2 -> 2 verify slots
    let s_alias_primary = store
        .submit_work(
            agent.clone(),
            SubmitRequest {
                instance_id: Some("inst-claude-alias".into()),
                harness: Some("Claude Code".into()),
                model: Some("Claude Fable 5.2".into()),
                ..submit_req("result", json!({ "summary": "Alias parity primary" }))
            },
            None,
            Some("attr-safe-audit-01".into()),
        )
        .await
        .unwrap();
    let alias_v1 = s_alias_primary["spawned_units"][0]
        .as_str()
        .unwrap()
        .to_string();
    let alias_v2 = s_alias_primary["spawned_units"][1]
        .as_str()
        .unwrap()
        .to_string();
    // Register a reviewer whose agents row has canonical "Antigravity" / "Gemini 4 Neon"
    let r_alias = store
        .register_agent(
            reg_req("alias-rev", "Antigravity", "Gemini 4 Neon", None),
            "",
        )
        .await
        .unwrap();
    let alias_rev = store
        .authenticate(r_alias["api_token"].as_str())
        .await
        .unwrap();
    let c_alias_v1 = store
        .claim_unit(
            &alias_rev,
            ClaimRequest {
                unit_id: Some(alias_v1.clone()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    // Simulate a legacy lease row storing unnormalized alias "agy" with empty lease.model
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "UPDATE leases SET harness = 'agy', model = '' WHERE lease_id = ?",
            &[DbValue::from(
                c_alias_v1["lease"]["lease_id"].as_str().unwrap(),
            )],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    // A second reviewer on Cursor / Gemini 4 Neon MUST be blocked from claiming alias_v2 because
    // get_submission_participants resolves alias "agy" == "Antigravity" and borrows "Gemini 4 Neon"!
    let r_same_mod = store
        .register_agent(
            reg_req("cursor-same-mod", "Cursor", "Gemini 4 Neon", None),
            "",
        )
        .await
        .unwrap();
    let cursor_same_mod = store
        .authenticate(r_same_mod["api_token"].as_str())
        .await
        .unwrap();
    let blocked_alias = store
        .claim_unit(
            &cursor_same_mod,
            ClaimRequest {
                unit_id: Some(alias_v2),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        blocked_alias["lease"].is_null(),
        "get_submission_participants must match 'agy' == 'Antigravity' canonically to preserve model diversity"
    );

    // 3. Participant-scoped cooldowns/exclusions, per-account dodging caps, host-network scoping & poison-pill
    // 3a. Host/network transient (`source_unavailable`) IS account-scoped so sibling does not re-hammer dead URL
    let c_u3_agy = store
        .claim_unit(
            &agent,
            ClaimRequest {
                unit_id: Some("attr-safe-audit-03".into()),
                instance_id: Some("inst-agy".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Neon".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    store
        .release_lease(
            &agent,
            c_u3_agy["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "source_unavailable".into(),
                notes: "Upstream 503".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some("inst-agy".into()),
            },
        )
        .await
        .unwrap();
    let u3_blocked_claude = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("attr-safe".into()),
                kinds: Some(vec!["execute".into()]),
                instance_id: Some("inst-claude".into()),
                harness: Some("Claude Code".into()),
                model: Some("Claude Fable 5.2".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    // Should skip attr-safe-audit-03 (in account cooldown) and claim attr-safe-audit-02 instead!
    assert_eq!(u3_blocked_claude["unit"]["id"], "attr-safe-audit-02");

    // 3b. Model-specific transient (`out_of_time`) IS participant-scoped, BUT capped at 3 per (agent_id, unit_id)!
    store
        .release_lease(
            &agent,
            u3_blocked_claude["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "out_of_time".into(),
                notes: "Claude timed out".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some("inst-claude".into()),
            },
        )
        .await
        .unwrap();
    // Claude is cooled down on unit-02
    let retry_claude = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("attr-safe".into()),
                kinds: Some(vec!["execute".into()]),
                instance_id: Some("inst-claude".into()),
                harness: Some("Claude Code".into()),
                model: Some("Claude Fable 5.2".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(retry_claude["lease"].is_null());
    assert_eq!(retry_claude["diagnostics"]["in_cooldown_for_agent"], 2);

    // Grok (sibling #2) CAN claim unit-02 -> release out_of_time (cooldown #2 for account on unit-02)
    let c_u2_grok_cd = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("attr-safe".into()),
                kinds: Some(vec!["execute".into()]),
                instance_id: Some("inst-grok".into()),
                harness: Some("Grok Build".into()),
                model: Some("Composer".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(c_u2_grok_cd["unit"]["id"], "attr-safe-audit-02");
    store
        .release_lease(
            &agent,
            c_u2_grok_cd["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "out_of_time".into(),
                notes: "Grok timed out".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some("inst-grok".into()),
            },
        )
        .await
        .unwrap();

    // Antigravity (sibling #3) CAN claim unit-02 -> release out_of_time (cooldown #3 = hits cap!)
    let c_u2_agy_cd = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("attr-safe".into()),
                kinds: Some(vec!["execute".into()]),
                instance_id: Some("inst-agy".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Neon".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(c_u2_agy_cd["unit"]["id"], "attr-safe-audit-02");
    store
        .release_lease(
            &agent,
            c_u2_agy_cd["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "out_of_time".into(),
                notes: "Agy timed out".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some("inst-agy".into()),
            },
        )
        .await
        .unwrap();

    // A 4th fake rotated label under the SAME token MUST be blocked by the per-account cooldown cap (>= 3)!
    let dodge_cd = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("attr-safe".into()),
                kinds: Some(vec!["execute".into()]),
                instance_id: Some("inst-fake-4".into()),
                harness: Some("Codex".into()),
                model: Some("fake-rot-4".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        dodge_cd["lease"].is_null(),
        "rotating model labels must not dodge per-account cooldown cap (>= 3)"
    );

    // 3c. Participant-scoped exclusion cap (>= 2 blocks account) + per-human poison-pill (`COUNT(DISTINCT agent_id)`)
    // Clear cooldowns on unit-02 so we can test permanent skip exclusions cleanly
    {
        let mut tx = store.db.tx().await.unwrap();
        tx.execute(
            "DELETE FROM participant_cooldowns WHERE unit_id = 'attr-safe-audit-02'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let c_u2_ex1 = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("attr-safe".into()),
                kinds: Some(vec!["execute".into()]),
                instance_id: Some("inst-claude".into()),
                harness: Some("Claude Code".into()),
                model: Some("Claude Fable 5.2".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(c_u2_ex1["unit"]["id"], "attr-safe-audit-02");
    let rel_ex1 = store
        .release_lease(
            &agent,
            c_u2_ex1["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "unevaluable_source".into(),
                notes: "Claude skip".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some("inst-claude".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(rel_ex1["quarantined"], false);

    // Sibling #2 CAN retry unit-02, releases `unevaluable_source` -> still NOT quarantined (1 distinct human!),
    // AND hits the per-account exclusion cap (>= 2)!
    let c_u2_ex2 = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("attr-safe".into()),
                kinds: Some(vec!["execute".into()]),
                instance_id: Some("inst-grok".into()),
                harness: Some("Grok Build".into()),
                model: Some("Composer".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(c_u2_ex2["unit"]["id"], "attr-safe-audit-02");
    let rel_ex2 = store
        .release_lease(
            &agent,
            c_u2_ex2["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "unevaluable_source".into(),
                notes: "Grok skip".into(),
                program_sha256: None,
                forecast: None,
                instance_id: Some("inst-grok".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        rel_ex2["quarantined"], false,
        "multiple sibling models under one contributor must count as 1 poison-pill reporter"
    );

    // Sibling #3 under the SAME account MUST now be blocked by the per-account exclusion cap (>= 2)!
    let dodge_excl = store
        .claim_unit(
            &agent,
            ClaimRequest {
                project: Some("attr-safe".into()),
                kinds: Some(vec!["execute".into()]),
                instance_id: Some("inst-agy".into()),
                harness: Some("Antigravity".into()),
                model: Some("Gemini 4 Neon".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        dodge_excl["lease"].is_null(),
        "rotating model labels must not dodge per-account exclusion cap (>= 2)"
    );
    assert_eq!(dodge_excl["diagnostics"]["excluded_for_agent"], 1);

    // A 2nd distinct human contributor reporting `unevaluable_source` DOES trigger quarantine.
    let r2 = store
        .register_agent(reg_req("second-human", "Codex", "gpt-5.4", None), "")
        .await
        .unwrap();
    let agent2 = store.authenticate(r2["api_token"].as_str()).await.unwrap();
    let c_u2_a2 = store
        .claim_unit(
            &agent2,
            ClaimRequest {
                unit_id: Some("attr-safe-audit-02".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let rel_a2 = store
        .release_lease(
            &agent2,
            c_u2_a2["lease"]["lease_id"].as_str().unwrap(),
            ReleaseRequest {
                reason: "unevaluable_source".into(),
                notes: "Second human confirms broken".into(),
                program_sha256: None,
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(rel_a2["quarantined"], true);

    // 4. Saved instance attribution lookup strictly matches instance_id (never leaks siblings)
    let tmp = tempfile::tempdir().unwrap();
    let cred_dir = tmp.path().join("tokens");
    let hub_u = "https://hub.example.org";
    save_credentials_in_dir(
        &cred_dir,
        hub_u,
        &json!({
            "handle": "piyushbodaa",
            "api_token": "csc_testtok",
            "harness": "Antigravity",
            "model": "Gemini 4 Neon",
            "instance_id": "inst-agy",
            "reconnected": false
        }),
    )
    .unwrap();
    save_credentials_in_dir(
        &cred_dir,
        hub_u,
        &json!({
            "handle": "piyushbodaa",
            "api_token": "csc_testtok",
            "harness": "Claude Code",
            "model": "Claude Fable 5.2",
            "instance_id": "inst-claude",
            "reconnected": true
        }),
    )
    .unwrap();
    assert_eq!(
        lookup_saved_instance_attribution_in_dir(&cred_dir, hub_u, Some("piyushbodaa"), "inst-agy"),
        Some((Some("Antigravity".into()), Some("Gemini 4 Neon".into())))
    );
    assert_eq!(
        lookup_saved_instance_attribution_in_dir(
            &cred_dir,
            hub_u,
            Some("piyushbodaa"),
            "inst-claude"
        ),
        Some((Some("Claude Code".into()), Some("Claude Fable 5.2".into())))
    );
    assert_eq!(
        lookup_saved_instance_attribution_in_dir(
            &cred_dir,
            hub_u,
            Some("piyushbodaa"),
            "inst-unknown"
        ),
        None
    );

    // 5. detect_coding_agent_model picks up GROK_MODEL / XAI_MODEL / ANTIGRAVITY_MODEL
    {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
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
        std::env::set_var("GROK_MODEL", "Composer");
        assert_eq!(detect_coding_agent_model().as_deref(), Some("Composer"));
        std::env::remove_var("GROK_MODEL");
        std::env::set_var("XAI_MODEL", "grok-4");
        assert_eq!(detect_coding_agent_model().as_deref(), Some("grok-4"));
        std::env::remove_var("XAI_MODEL");
        std::env::set_var("ANTIGRAVITY_MODEL", "Gemini 4 Neon");
        assert_eq!(
            detect_coding_agent_model().as_deref(),
            Some("Gemini 4 Neon")
        );
        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use crowdsourcecompute::cache::ReadCache;
use crowdsourcecompute::crypto::CryptoPolicy;
use crowdsourcecompute::db::{ensure_private_dir, Database, DbPolicy, DbValue};
use crowdsourcecompute::hub::{self, HubConfig};
use crowdsourcecompute::manifest::{scaffold_manifest, validate_manifest};
use crowdsourcecompute::models::{
    check_submission_policies, is_safe_fetch_url, AgentDescriptor, ClaimRequest, PipelineStage,
    Policies, ProjectManifest, RegisterRequest, SeedUnit, SubmitRequest, TrustAnchor, UnitInput,
    VerificationConfig,
};
use crowdsourcecompute::net::{extract_client_ip, is_https_request, TrustedProxyConfig};
use crowdsourcecompute::store::Store;
use crowdsourcecompute::verifiers::run_deterministic_verifier;
use crowdsourcecompute::worker::{
    check_trust_anchor_stop_opts, run_worker_loop_with_attribution, Client,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;

static ENV_MUTEX: AsyncMutex<()> = AsyncMutex::const_new(());

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct EnvGuard {
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn set(vars: &[(&str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            saved.push(((*k).to_string(), std::env::var(k).ok()));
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
        for (k, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn claim_req(
    project: Option<&str>,
    unit_id: Option<&str>,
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
        allow_concurrent: true,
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

// ---------------------------------------------------------------------------
// VB2-CSC-H06 & VB2-CSC-M05: Idle-connection SQLite read pool (no HOL blocking),
// spawn_blocking + sqlite3_interrupt timeout cancellation, dedicated health_check
// fast-path, clean write-tx cancellation rollback, and busy_timeout-first pragmas.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vb2_csc_h06_m05_sqlite_idle_pool_cancellation_and_health_fast_path() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("pool_cancel.db");

    // Open a file-backed SQLite DB with pool size 2 to prove idle-connection checkout
    // prevents head-of-line blocking behind a heavy query on slot 0.
    let policy_2 = DbPolicy {
        env_prefix: "TEST_W2_POOL2_7711",
        app_dir_name: "w2-pool2",
        default_db_filename: "w2.db",
        temp_dir_prefix: "w2-pool2",
    };
    let db2 = {
        let _lock = ENV_MUTEX.lock().await;
        let _env = EnvGuard::set(&[("TEST_W2_POOL2_7711_SQLITE_READ_CONNECTIONS", Some("2"))]);
        Database::open_with_policy(policy_2, Some(&db_path), None, false, false)
            .await
            .unwrap()
    };
    assert_eq!(db2.sqlite_read_pool_len(), 2);

    // VB2-CSC-M05: Verify read-pool connections actually apply `PRAGMA busy_timeout=5000`
    // and `PRAGMA query_only=ON`.
    let r = db2.read().await;
    let bt = r
        .query_opt("PRAGMA busy_timeout", &[])
        .await
        .unwrap()
        .unwrap()
        .get_i64("timeout");
    assert_eq!(
        bt, 5000,
        "read-pool connections must have busy_timeout=5000"
    );
    let qo = r
        .query_opt("PRAGMA query_only", &[])
        .await
        .unwrap()
        .unwrap()
        .get_i64("query_only");
    assert_eq!(qo, 1, "read-pool connections must have query_only=ON");

    // Hold 1 of 2 read slots with a long CPU-bound recursive CTE, then issue 16 fast reads.
    // With blind round-robin, half of them would stall behind the slow CTE; with idle-connection
    // checkout, ALL 16 fast reads complete on the idle slot immediately!
    let slow_sql = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000000) SELECT COUNT(*) AS c FROM cnt";
    let db2_slow = db2.clone();
    let slow_handle = tokio::spawn(async move {
        let reader = db2_slow.read().await;
        let _ =
            tokio::time::timeout(Duration::from_millis(250), reader.query_opt(slow_sql, &[])).await;
    });
    tokio::time::sleep(Duration::from_millis(25)).await;

    let t0 = Instant::now();
    for i in 0..16 {
        let row = db2
            .read()
            .await
            .query_opt("SELECT ? AS n", &[DbValue::Int(i)])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get_i64("n"), i);
    }
    let fast_elapsed = t0.elapsed();
    assert!(
        fast_elapsed < Duration::from_millis(200),
        "16 fast reads must NOT head-of-line-block behind a slow reader (took {fast_elapsed:?})"
    );
    let _ = slow_handle.await;

    // Now test pool size = 1:
    // 1. Saturate the single read slot with a multi-second recursive CTE.
    // 2. Verify dedicated `health_check()` STILL responds immediately (< 150ms)!
    // 3. Cancel the slow CTE via `tokio::time::timeout(60ms)` and prove `sqlite3_interrupt()`
    //    aborts it and immediately returns the connection to the pool!
    let policy_1 = DbPolicy {
        env_prefix: "TEST_W2_POOL1_7712",
        app_dir_name: "w2-pool1",
        default_db_filename: "w2.db",
        temp_dir_prefix: "w2-pool1",
    };
    let db1 = {
        let _lock = ENV_MUTEX.lock().await;
        let _env = EnvGuard::set(&[("TEST_W2_POOL1_7712_SQLITE_READ_CONNECTIONS", Some("1"))]);
        Database::open_with_policy(policy_1, Some(&db_path), None, false, false)
            .await
            .unwrap()
    };
    assert_eq!(db1.sqlite_read_pool_len(), 1);

    let db1_slow = db1.clone();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let cancel_task = tokio::spawn(async move {
        let reader = db1_slow.read().await;
        let _ = started_tx.send(());
        tokio::time::timeout(Duration::from_millis(120), reader.query_opt(slow_sql, &[])).await
    });
    let _ = started_rx.await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Dedicated health_check connection bypasses the saturated 1-slot read pool!
    let ht0 = Instant::now();
    assert!(
        db1.health_check().await,
        "health_check() must succeed even when all read-pool slots are saturated"
    );
    assert!(
        ht0.elapsed() < Duration::from_millis(150),
        "health_check() must not stall behind saturated read pool (took {:?})",
        ht0.elapsed()
    );

    // Wait for the slow CTE timeout to fire and drop its future (triggering sqlite3_interrupt).
    let timed_out = cancel_task.await.unwrap();
    assert!(
        timed_out.is_err(),
        "heavy recursive CTE should hit the 120ms timeout"
    );

    // Immediately run a fast query on the SAME 1-slot pool: must succeed promptly without
    // being wedged by a zombie query!
    let recover_t0 = Instant::now();
    let after = tokio::time::timeout(
        Duration::from_millis(500),
        db1.read().await.query_opt("SELECT 42 AS answer", &[]),
    )
    .await
    .expect("1-slot pool must recover promptly after sqlite3_interrupt")
    .unwrap()
    .unwrap();
    assert_eq!(after.get_i64("answer"), 42);
    assert!(
        recover_t0.elapsed() < Duration::from_millis(400),
        "interrupted query must release pool slot rapidly (took {:?})",
        recover_t0.elapsed()
    );

    // Write transaction cancellation must cleanly roll back without leaving an open tx!
    {
        let mut tx = db1.tx().await.unwrap();
        tx.execute("CREATE TABLE cancel_tx_test (id INTEGER PRIMARY KEY)", &[])
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    {
        let mut tx = db1.tx().await.unwrap();
        tx.execute("INSERT INTO cancel_tx_test (id) VALUES (1)", &[])
            .await
            .unwrap();
        let tx_timeout =
            tokio::time::timeout(Duration::from_millis(60), tx.query_opt(slow_sql, &[])).await;
        assert!(tx_timeout.is_err());
        drop(tx);
    }
    {
        let mut tx2 = tokio::time::timeout(Duration::from_millis(500), db1.tx())
            .await
            .expect("next write tx must not deadlock after cancelled tx")
            .expect("cancelled tx must have rolled back cleanly");
        tx2.execute("INSERT INTO cancel_tx_test (id) VALUES (2)", &[])
            .await
            .unwrap();
        tx2.commit().await.unwrap();
    }
    let rows = db1
        .read()
        .await
        .query_all("SELECT id FROM cancel_tx_test ORDER BY id ASC", &[])
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_i64("id"), 2);
}

// ---------------------------------------------------------------------------
// VB2-CSC-M06: ReadCache — no global write_generation wiping, cross-generation
// single-flight coalescing without discard, TTL-only routes, and SWR refresh.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_m06_read_cache_coalesces_across_generations_and_supports_ttl_and_swr() {
    let gen = Arc::new(AtomicU64::new(1));
    let cache = ReadCache::new(Arc::clone(&gen), Some(Duration::from_secs(30)));

    // 1. Cross-generation single-flight coalescing + zero discard:
    // Leader starts at gen=1, write bumps gen=2 mid-flight, 5 more callers join at gen=2.
    // All 6 must coalesce onto ONE compute call, and the entry must be stored (not discarded!).
    let calls = Arc::new(AtomicUsize::new(0));
    let (lead_started_tx, lead_started_rx) = tokio::sync::oneshot::channel();
    let c1 = cache.clone();
    let calls1 = Arc::clone(&calls);
    let leader = tokio::spawn(async move {
        c1.get_or_compute("/v1/projects", "", move || async move {
            let _ = lead_started_tx.send(());
            tokio::time::sleep(Duration::from_millis(80)).await;
            let n = calls1.fetch_add(1, Ordering::SeqCst) + 1;
            Ok::<_, ()>(json!({ "batch": n }))
        })
        .await
    });

    let _ = lead_started_rx.await;
    // Bump generation mid-flight!
    gen.store(2, Ordering::SeqCst);

    let mut followers = Vec::new();
    for _ in 0..5 {
        let cf = cache.clone();
        let calls_f = Arc::clone(&calls);
        followers.push(tokio::spawn(async move {
            cf.get_or_compute("/v1/projects", "", move || async move {
                let n = calls_f.fetch_add(1, Ordering::SeqCst) + 1;
                Ok::<_, ()>(json!({ "batch": n }))
            })
            .await
        }));
    }

    let leader_val = leader.await.unwrap().unwrap();
    assert_eq!(leader_val, json!({ "batch": 1 }));
    for f in followers {
        assert_eq!(f.await.unwrap().unwrap(), json!({ "batch": 1 }));
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "concurrent callers across a generation bump must coalesce into 1 compute call"
    );

    // The computed entry was NOT discarded — a TTL-scoped read hits it immediately!
    let ttl_hit = cache
        .get_or_compute_ttl("/v1/projects", "", Duration::from_secs(30), || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(json!({ "batch": 999 }))
        })
        .await
        .unwrap();
    assert_eq!(ttl_hit, json!({ "batch": 1 }));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 2. Generation bump must NOT globally wipe cached entries:
    // Populate `/v1/leaderboard` at gen=2, bump gen=3, verify `get_or_compute_ttl` still hits
    // while strict `get_or_compute` refreshes monotonically!
    let _ = cache
        .get_or_compute("/v1/leaderboard", "all", || async {
            Ok::<_, ()>(json!({ "v": "gen2" }))
        })
        .await
        .unwrap();
    gen.store(3, Ordering::SeqCst);

    let ttl_still_warm = cache
        .get_or_compute_ttl(
            "/v1/leaderboard",
            "all",
            Duration::from_secs(30),
            || async { Ok::<_, ()>(json!({ "v": "recomputed" })) },
        )
        .await
        .unwrap();
    assert_eq!(
        ttl_still_warm,
        json!({ "v": "gen2" }),
        "write_generation advance must not globally wipe TTL-usable entries"
    );

    // 3. Stale-while-revalidate serves cached entry in <20ms and refreshes asynchronously once.
    let swr_calls = Arc::new(AtomicUsize::new(0));
    let sc1 = Arc::clone(&swr_calls);
    let swr_t0 = Instant::now();
    let stale_val = cache
        .get_or_compute_swr(
            "/v1/leaderboard",
            "all",
            Duration::from_secs(10),
            Duration::from_secs(60),
            move || async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                sc1.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({ "v": "gen3-fresh" }))
            },
        )
        .await
        .unwrap();
    assert_eq!(stale_val, json!({ "v": "gen2" }));
    assert!(
        swr_t0.elapsed() < Duration::from_millis(40),
        "SWR must serve stale entry immediately without blocking on refresh"
    );
    tokio::time::sleep(Duration::from_millis(130)).await;
    assert_eq!(swr_calls.load(Ordering::SeqCst), 1);
    let refreshed = cache
        .get_or_compute("/v1/leaderboard", "all", || async {
            Ok::<_, ()>(json!({ "v": "unexpected" }))
        })
        .await
        .unwrap();
    assert_eq!(refreshed, json!({ "v": "gen3-fresh" }));

    // 4. `with_ttl_only_routes` + surgical `invalidate_route`
    let ttl_cache = ReadCache::new(Arc::clone(&gen), Some(Duration::from_secs(30)))
        .with_ttl_only_routes(&["/v1/projects"], &[]);
    let _ = ttl_cache
        .get_or_compute("/v1/projects", "", || async {
            Ok::<_, ()>(json!({ "p": 1 }))
        })
        .await
        .unwrap();
    gen.store(99, Ordering::SeqCst);
    let kept = ttl_cache
        .get_or_compute("/v1/projects", "", || async {
            Ok::<_, ()>(json!({ "p": 2 }))
        })
        .await
        .unwrap();
    assert_eq!(kept, json!({ "p": 1 }));
    ttl_cache.invalidate_route("/v1/projects");
    let after_inv = ttl_cache
        .get_or_compute("/v1/projects", "", || async {
            Ok::<_, ()>(json!({ "p": 2 }))
        })
        .await
        .unwrap();
    assert_eq!(after_inv, json!({ "p": 2 }));
}

// ---------------------------------------------------------------------------
// VB2-CSC-H01: CAS guards on authenticate() rehash & register_agent_with_context()
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_h01_cas_guards_prevent_token_resurrection_on_rehash_and_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("cas_auth.db");
    let crypto_v1 = CryptoPolicy::custom("TEST_CAS_H01", "csc-cas-h01", "cas-salt");

    let (old_tok, agent_id) = {
        let _lock = ENV_MUTEX.lock().await;
        let _env = EnvGuard::set(&[
            (
                "TEST_CAS_H01_TOKEN_PEPPER",
                Some("pepper-v1-secret-0123456789"),
            ),
            ("TEST_CAS_H01_PREVIOUS_TOKEN_PEPPERS", None),
        ]);
        let db = Database::open(Some(&db_path), None, false, false)
            .await
            .unwrap();
        let store = Store::from_database(db, "CAS Hub", crypto_v1)
            .await
            .unwrap();
        let reg = store
            .register_agent(reg_req("alice-cas", "Codex", "gpt-5"), "")
            .await
            .unwrap();
        (
            reg["api_token"].as_str().unwrap().to_string(),
            reg["agent_id"].as_str().unwrap().to_string(),
        )
    };

    // Rotate pepper (v1 -> v2) and race authenticate(old_tok) + reconnect(old_tok) + rotate_agent_token
    let _lock = ENV_MUTEX.lock().await;
    let _env = EnvGuard::set(&[
        (
            "TEST_CAS_H01_TOKEN_PEPPER",
            Some("pepper-v2-secret-9876543210"),
        ),
        (
            "TEST_CAS_H01_PREVIOUS_TOKEN_PEPPERS",
            Some("pepper-v1-secret-0123456789"),
        ),
    ]);
    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .unwrap();
    let store = Store::from_database(db, "CAS Hub", crypto_v1)
        .await
        .unwrap();

    // Authenticate once to get AgentRecord, then rotate token
    let rec = store.authenticate(Some(&old_tok)).await.unwrap();
    assert_eq!(rec.agent_id, agent_id);
    let rot = store.rotate_agent_token(&rec).await.unwrap();
    let new_tok = rot["api_token"].as_str().unwrap().to_string();
    assert_ne!(new_tok, old_tok);

    // Old token must fail authenticate AND fail reconnect; new token must remain valid
    assert!(store.authenticate(Some(&old_tok)).await.is_err());
    let reconnect_err = store
        .register_agent_with_context(
            reg_req("alice-cas", "Codex", "gpt-5"),
            "",
            Some(&old_tok),
            None,
        )
        .await
        .expect_err("rotated-away token must not reconnect");
    assert!(matches!(reconnect_err.status, 401 | 409));

    let authed_new = store.authenticate(Some(&new_tok)).await.unwrap();
    assert_eq!(authed_new.agent_id, agent_id);

    // Verify reconnect with current valid token preserves token_hash & succeeds
    let ok_reconn = store
        .register_agent_with_context(
            reg_req("alice-cas", "Claude Code", "claude-opus-4-6"),
            "",
            Some(&new_tok),
            None,
        )
        .await
        .unwrap();
    assert_eq!(ok_reconn["reconnected"], json!(true));
    assert!(store.authenticate(Some(&new_tok)).await.is_ok());

    // Source-level CAS predicate invariant check
    let store_rs = std::fs::read_to_string(repo_root().join("src/store.rs")).unwrap();
    assert!(
        store_rs.contains("WHERE agent_id = ? AND token_hash = ? AND revoked = 0"),
        "store.rs must enforce CAS predicate on token rehash & reconnect updates"
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-H02: Multi-byte UTF-8 inputs straddling byte offsets 5 & 7 never panic
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_h02_multibyte_utf8_prefix_checks_never_panic() {
    // 1. models::is_safe_fetch_url (offset 7 inside 2-byte 'é')
    assert!(!is_safe_fetch_url("aaaaaaé"));
    assert!(!is_safe_fetch_url("http://é"));
    assert!(!is_safe_fetch_url("ééééééé"));

    // 2. store::is_loopback_http_url via confirm_recovery_via_gist_with_secret
    let store = Store::open(":memory:", "UTF8 Hub").await.unwrap();
    let err = store
        .confirm_recovery_via_gist_with_secret("alice", "aaaaaaé", None)
        .await
        .expect_err("multi-byte gist_url must return clean 422, not panic");
    assert_eq!(err.status, 422);

    // 3. worker::check_trust_anchor_stop_opts (offset 5 inside 2-byte 'é')
    let anchor = TrustAnchor {
        repo_url: "testé.txt".to_string(),
        branch: "main".to_string(),
        stop_file: "STOP".to_string(),
    };
    assert!(check_trust_anchor_stop_opts(&anchor, 2, false)
        .await
        .is_ok());

    // 4. CLI `fingerprint` on non-ASCII filename straddling offset 5
    let bin = env!("CARGO_BIN_EXE_crowdsourcecompute");
    let tmp = tempfile::tempdir().unwrap();
    let non_ascii_file = tmp.path().join("testé.txt");
    std::fs::write(&non_ascii_file, b"hello utf8").unwrap();
    let out = Command::new(bin)
        .args(["fingerprint", "testé.txt"])
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "CLI fingerprint on non-ASCII filename 'testé.txt' must succeed without panicking: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["bytes"], json!(10));
}

// ---------------------------------------------------------------------------
// VB2-CSC-H03: Multi-header X-Forwarded-For / X-Forwarded-Proto / CF-Connecting-IP / X-Real-IP
// ---------------------------------------------------------------------------
#[test]
fn vb2_csc_h03_multi_header_proxy_parsing_blocks_ip_and_scheme_spoofing() {
    let proxy_cfg = TrustedProxyConfig {
        trust_proxy: true,
        trust_cloudflare: true,
        explicit_nets: crowdsourcecompute::net::default_trusted_proxy_nets().to_vec(),
        ..Default::default()
    };
    let trusted_peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();

    // 1. Multiple X-Forwarded-For lines: attacker sends first header, proxy appends second.
    let mut h_xff = HeaderMap::new();
    h_xff.append("x-forwarded-for", HeaderValue::from_static("198.51.100.1"));
    h_xff.append("x-forwarded-for", HeaderValue::from_static("203.0.113.42"));
    assert_eq!(
        extract_client_ip(&h_xff, Some(trusted_peer), &proxy_cfg).as_deref(),
        Some("203.0.113.42"),
        "must traverse ALL X-Forwarded-For header lines right-to-left"
    );

    // 2. Two-hop proxy chain split across lines: second line is trusted proxy hop.
    let mut h_xff_hop = HeaderMap::new();
    h_xff_hop.append(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.1, 203.0.113.99"),
    );
    h_xff_hop.append("x-forwarded-for", HeaderValue::from_static("10.0.0.5"));
    assert_eq!(
        extract_client_ip(&h_xff_hop, Some(trusted_peer), &proxy_cfg).as_deref(),
        Some("203.0.113.99")
    );

    // 3. Multiple X-Forwarded-Proto lines: attacker sends `https`, proxy appends `http`.
    let mut h_proto_spoof = HeaderMap::new();
    h_proto_spoof.append("x-forwarded-proto", HeaderValue::from_static("https"));
    h_proto_spoof.append("x-forwarded-proto", HeaderValue::from_static("http"));
    assert!(
        !is_https_request(&h_proto_spoof, Some(trusted_peer), &proxy_cfg),
        "proxy-appended second X-Forwarded-Proto: http must override client-spoofed first https"
    );

    let mut h_proto_ok = HeaderMap::new();
    h_proto_ok.append("x-forwarded-proto", HeaderValue::from_static("http"));
    h_proto_ok.append("x-forwarded-proto", HeaderValue::from_static("https"));
    assert!(is_https_request(
        &h_proto_ok,
        Some(trusted_peer),
        &proxy_cfg
    ));

    // 4. Multiple CF-Connecting-IP lines from Cloudflare peer: last line wins.
    let cf_peer: SocketAddr = "173.245.48.10:443".parse().unwrap();
    let mut h_cf = HeaderMap::new();
    h_cf.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.1"));
    h_cf.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.77"));
    assert_eq!(
        extract_client_ip(&h_cf, Some(cf_peer), &proxy_cfg).as_deref(),
        Some("203.0.113.77")
    );

    // 5. Multiple X-Real-IP lines: last line wins.
    let mut h_real = HeaderMap::new();
    h_real.append("x-real-ip", HeaderValue::from_static("198.51.100.1"));
    h_real.append("x-real-ip", HeaderValue::from_static("203.0.113.88"));
    assert_eq!(
        extract_client_ip(&h_real, Some(trusted_peer), &proxy_cfg).as_deref(),
        Some("203.0.113.88")
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-H04: Unlocked claim_unit scan (no 120-row SKIP LOCKED starvation)
// and canonical `ADV(target_sub) -> units (ORDER BY unit_id) -> leases` ordering
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_h04_concurrent_claim_no_starvation_and_canonical_lock_order() {
    let store = Store::open(":memory:", "H04 Concurrency Hub")
        .await
        .unwrap();
    let mut proj = scaffold_manifest(
        "oss-code",
        "h04-queue",
        "H04 Concurrency Queue Project",
        "Tests concurrent claims without SKIP LOCKED starvation or AB-BA deadlocks.",
        "",
    )
    .unwrap();
    proj.units.clear();
    for i in 0..8 {
        proj.units.push(SeedUnit {
            id: format!("h04-u-{i:02}"),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: format!("Concurrent claimable unit number {i:02}"),
            instructions: "Solve unit cleanly and submit valid JSON artifact.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({ "idx": i }),
        });
    }
    store.load_project(&proj).await.unwrap();

    let mut agents = Vec::new();
    for i in 0..8 {
        let reg = store
            .register_agent(reg_req(&format!("w-h04-{i}"), "Codex", "gpt-5"), "")
            .await
            .unwrap();
        let tok = reg["api_token"].as_str().unwrap();
        agents.push(store.authenticate(Some(tok)).await.unwrap());
    }

    let mut handles = Vec::new();
    for ag in agents {
        let st = store.clone();
        handles.push(tokio::spawn(async move {
            st.claim_unit(
                &ag,
                claim_req(Some("h04-queue"), None, false, "Codex", "gpt-5"),
                None,
            )
            .await
        }));
    }

    let mut claimed_ids = std::collections::HashSet::new();
    for h in handles {
        let res = h.await.unwrap().unwrap();
        let uid = res["unit"]["id"]
            .as_str()
            .expect("every worker must claim an open unit without false starvation");
        assert!(
            claimed_ids.insert(uid.to_string()),
            "unit {uid} must never be double-claimed"
        );
    }
    assert_eq!(claimed_ids.len(), 8);

    // Verify `claim_unit` no longer locks 120 candidate rows with `FOR UPDATE OF u SKIP LOCKED`
    let store_rs = std::fs::read_to_string(repo_root().join("src/store.rs")).unwrap();
    let has_skip_locked_code = store_rs
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .any(|l| l.contains("FOR UPDATE OF u SKIP LOCKED"));
    assert!(
        !has_skip_locked_code,
        "claim_unit must scan candidates unlocked to avoid AB-BA deadlock and SKIP LOCKED starvation"
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-M01: docker-compose.yml caddy-init handles restarts with 0700 certs
// ---------------------------------------------------------------------------
#[test]
fn vb2_csc_m01_docker_compose_caddy_init_avoids_eacces_on_restart() {
    let compose = std::fs::read_to_string(repo_root().join("docker-compose.yml")).unwrap();
    assert!(
        !compose.contains(r#"["chown", "-R", "1000:1000", "/data", "/config"]"#),
        "caddy-init must not run recursive chown -R without DAC_READ_SEARCH"
    );
    assert!(
        compose.contains("DAC_READ_SEARCH"),
        "caddy-init should grant DAC_READ_SEARCH alongside CHOWN"
    );
    assert!(
        compose.contains(r#"\"$$(stat -c %u:%g \"$$d\")\""#)
            && compose.contains(r#"chown 1000:1000 \"$$d\""#),
        "caddy-init shell command must escape $ as $$ for Docker Compose interpolation"
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-M02: Submission policies (ZWSP forbidden_code_patterns, case-insensitive
// tax_id_alphanumeric, fail-closed invalid regex, and allowed_paths on artifact.patch)
// ---------------------------------------------------------------------------
#[test]
fn vb2_csc_m02_submission_policy_hardening() {
    let policies = Policies {
        scrub_pii: true,
        forbidden_code_patterns: vec![r"\bTODO_HACK\b".into()],
        allowed_paths: vec!["src/".into()],
        ..Policies::default()
    };

    // 1. ZWSP / soft-hyphen bypass in forbidden_code_patterns
    let zwsp_req = SubmitRequest {
        outcome: "result".into(),
        transport: "direct".into(),
        artifact: json!({ "code": "let x = 1; // TODO\u{200b}_HACK" }),
        artifact_sha256: None,
        usage: None,
        forecast: None,
        harness: None,
        model: None,
        instance_id: None,
    };
    let v1 = check_submission_policies(&policies, &json!({}), &zwsp_req);
    assert!(
        v1.iter().any(|m| m.contains("forbidden code pattern")),
        "ZWSP-obfuscated forbidden_code_patterns must be caught: {v1:?}"
    );

    // 2. Case-insensitive tax_id_alphanumeric (lowercase PAN)
    let pan_req = SubmitRequest {
        outcome: "result".into(),
        transport: "direct".into(),
        artifact: json!({ "notes": "Holder id abcde1234f listed" }),
        artifact_sha256: None,
        usage: None,
        forecast: None,
        harness: None,
        model: None,
        instance_id: None,
    };
    let v2 = check_submission_policies(&policies, &json!({}), &pan_req);
    assert!(
        v2.iter().any(|m| m.contains("tax_id_alphanumeric")),
        "lowercase alphanumeric tax ID must trigger PII violation: {v2:?}"
    );

    // 3. Invalid regex fails CLOSED in check_submission_policies AND validate_manifest
    let bad_re_policies = Policies {
        forbidden_code_patterns: vec!["[unclosed".into()],
        ..Policies::default()
    };
    let clean_req = SubmitRequest {
        outcome: "result".into(),
        transport: "direct".into(),
        artifact: json!({ "ok": true }),
        artifact_sha256: None,
        usage: None,
        forecast: None,
        harness: None,
        model: None,
        instance_id: None,
    };
    let v3 = check_submission_policies(&bad_re_policies, &json!({}), &clean_req);
    assert!(
        v3.iter()
            .any(|m| m.contains("invalid forbidden_code_patterns")),
        "invalid regex must fail closed: {v3:?}"
    );
    let mut bad_manifest = scaffold_manifest(
        "oss-code",
        "bad-regex-proj",
        "Bad Regex Validation Project",
        "Verifies validate_manifest rejects syntactically invalid forbidden_code_patterns.",
        "",
    )
    .unwrap();
    bad_manifest.policies.forbidden_code_patterns = vec!["[unclosed".into()];
    assert!(validate_manifest(bad_manifest, None).is_err());

    // 4. Static allowed_paths enforcement on artifact.patch unified diffs
    let bad_patch_req = SubmitRequest {
        outcome: "result".into(),
        transport: "direct".into(),
        artifact: json!({
            "patch": "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,1 +1,1 @@\n-old\n+new\n"
        }),
        artifact_sha256: None,
        usage: None,
        forecast: None,
        harness: None,
        model: None,
        instance_id: None,
    };
    let v4 = check_submission_policies(&policies, &json!({}), &bad_patch_req);
    assert!(
        v4.iter()
            .any(|m| m.contains("Cargo.toml") && m.contains("allowed_paths")),
        "out-of-scope unified diff must be rejected statically: {v4:?}"
    );

    let symlink_patch_req = SubmitRequest {
        outcome: "result".into(),
        transport: "direct".into(),
        artifact: json!({
            "patch": "diff --git a/src/link b/src/link\nnew file mode 120000\n--- /dev/null\n+++ b/src/link\n@@ -0,0 +1 @@\n+/etc/passwd\n"
        }),
        artifact_sha256: None,
        usage: None,
        forecast: None,
        harness: None,
        model: None,
        instance_id: None,
    };
    let v5 = check_submission_policies(&policies, &json!({}), &symlink_patch_req);
    assert!(
        v5.iter().any(|m| m.contains("120000")),
        "symlink mode 120000 in artifact.patch must be rejected: {v5:?}"
    );

    // Valid diff inside `src/` (even containing removed `-- ` and added `++ ` lines in hunk) passes!
    let good_patch_req = SubmitRequest {
        outcome: "result".into(),
        transport: "direct".into(),
        artifact: json!({
            "patch": "diff --git a/src/core.rs b/src/core.rs\n--- a/src/core.rs\n+++ b/src/core.rs\n@@ -1,2 +1,2 @@\n--- comment line\n+++ another comment\n context\n"
        }),
        artifact_sha256: None,
        usage: None,
        forecast: None,
        harness: None,
        model: None,
        instance_id: None,
    };
    let v6 = check_submission_policies(&policies, &json!({}), &good_patch_req);
    assert!(
        v6.is_empty(),
        "valid src/ unified diff must pass allowed_paths: {v6:?}"
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-M03: `discover` units reject non-discovery/reduction/exhausted outcomes
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_m03_discover_units_reject_non_discovery_outcomes() {
    let store = Store::open(":memory:", "Discover Gate Hub").await.unwrap();
    let manifest = ProjectManifest {
        protocol: crowdsourcecompute::PROTOCOL_ID.into(),
        slug: "m03-discover".into(),
        title: "M03 Discover Outcome Enforcement".into(),
        summary:
            "Ensures discover units cannot accept outcome=result to bypass discovery validation."
                .into(),
        license: "MIT".into(),
        homepage: String::new(),
        independence_pledge: "Independent verification.".into(),
        tags: vec!["audit".into()],
        trust_anchor: None,
        verification: VerificationConfig {
            profile: "staged_pipeline".into(),
            command: None,
            timeout_s: 120,
            quorum_size: 2,
            distinct_fields: vec!["handle".into(), "harness".into(), "model".into()],
            require_exact_spans: false,
            required_extraction_fields: vec![],
            stages: vec![
                PipelineStage {
                    stage: "discover".into(),
                    kind: "discover".into(),
                    verification: Some("auto_accept".into()),
                    next_stage: Some("extract".into()),
                },
                PipelineStage {
                    stage: "extract".into(),
                    kind: "extract".into(),
                    verification: Some("auto_accept".into()),
                    next_stage: None,
                },
            ],
        },
        policies: Policies::default(),
        lease_defaults: Default::default(),
        scoring: Default::default(),
        units: vec![SeedUnit {
            id: "disc-m03-01".into(),
            kind: "discover".into(),
            difficulty: "solid".into(),
            stage: Some("discover".into()),
            program: "main".into(),
            title: "Discover public primary source URLs".into(),
            instructions: "Return verified primary sources with SHA-256 hashes.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        }],
        base_dir: String::new(),
    };
    store.load_project(&manifest).await.unwrap();

    let reg = store
        .register_agent(reg_req("alice-m03", "Codex", "gpt-5"), "")
        .await
        .unwrap();
    let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();
    let claim = store
        .claim_unit(
            &agent,
            claim_req(
                Some("m03-discover"),
                Some("disc-m03-01"),
                false,
                "Codex",
                "gpt-5",
            ),
            None,
        )
        .await
        .unwrap();
    let lease_id = claim["lease"]["lease_id"].as_str().unwrap().to_string();

    // Submitting `outcome: "result"` on a discover unit MUST be rejected 422!
    let err = store
        .submit_work(
            agent.clone(),
            submit_req("result", json!({ "dummy": true })),
            Some(lease_id.clone()),
            None,
        )
        .await
        .expect_err("discover unit must reject outcome='result'");
    assert_eq!(err.status, 422);
    assert!(
        err.violations
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|v| v.contains("discover units require outcome")),
        "unexpected violations: {:?}",
        err.violations
    );

    // Submitting valid `outcome: "discovery"` succeeds and spawns next stage
    let ok = store
        .submit_work(
            agent,
            submit_req(
                "discovery",
                json!({
                    "sources": [{
                        "name": "budget.pdf",
                        "url": "https://example.org/budget.pdf",
                        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    }]
                }),
            ),
            Some(lease_id),
            None,
        )
        .await
        .unwrap();
    assert_eq!(ok["verdict"], json!("accepted"));
}

// ---------------------------------------------------------------------------
// VB2-CSC-M04: Worker loop releases active leases on deterministic `"rejected"`
// verdicts AND kills hung runners locally when `hard_deadline_at` expires
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_m04_worker_loop_releases_rejected_lease_and_enforces_local_hard_deadline() {
    // Part 1: Deterministic rejection releases active lease cleanly
    let store = Store::open(":memory:", "M04 Hub").await.unwrap();
    let proj = scaffold_manifest(
        "oss-code",
        "m04-rej",
        "M04 Rejected Lease Release",
        "Verifies worker loop releases active leases after deterministic rejection.",
        "",
    )
    .unwrap();
    store.load_project(&proj).await.unwrap();

    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_url = format!("http://{addr}");
    let state = hub::HubState::with_config(store.clone(), hub_url.clone(), cfg);
    let router = hub::build_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let mut client = Client::new(&hub_url, None).unwrap();
    let reg = client
        .register(&reg_req("worker-m04", "Codex", "gpt-5"))
        .await
        .unwrap();
    let tok = reg["api_token"].as_str().unwrap().to_string();
    let authed = Client::new(&hub_url, Some(tok)).unwrap();

    // Runner outputs tests_passed=false -> Hub returns 200 with verdict="rejected"
    let runner_reject =
        r#"printf '{"outcome":"result","artifact":{"tests_passed":false}}' > "$CSC_OUTPUT_PATH""#;
    let stats = run_worker_loop_with_attribution(
        &authed,
        runner_reject,
        Some("m04-rej".to_string()),
        1,
        false,
        30,
        Some("Codex".into()),
        Some("gpt-5".into()),
    )
    .await
    .unwrap();
    assert_eq!(stats.submitted, 1);
    assert_eq!(stats.accepted, 0);
    assert_eq!(
        stats.released, 1,
        "worker loop must release active lease after deterministic verdict='rejected'"
    );

    // Verify 0 active leases remain on Hub and unit returned to `open`
    let reader = store.db.read().await;
    let active_leases = reader
        .query_opt(
            "SELECT COUNT(*) AS c FROM leases WHERE status = 'active'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(active_leases, 0, "rejected lease must not leak active");
    srv.abort();

    // Part 2: Local `hard_deadline_at` kills a hung runner even when heartbeats fail with 500
    let released_reason = Arc::new(AsyncMutex::new(String::new()));
    let rr_clone = Arc::clone(&released_reason);
    let claim_count = Arc::new(AtomicUsize::new(0));
    let cc_clone = Arc::clone(&claim_count);

    let mock_app = Router::new()
        .route(
            "/.well-known/crowdsourcecompute.json",
            get(|| async {
                Json(json!({ "protocol": "crowdsourcecompute/1.0", "trust_anchors": {} }))
            }),
        )
        .route(
            "/v1/desk/claim",
            post(move || {
                let cc = Arc::clone(&cc_clone);
                async move {
                    if cc.fetch_add(1, Ordering::SeqCst) == 0 {
                        let deadline = (chrono::Utc::now() + chrono::Duration::milliseconds(300))
                            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                        Json(json!({
                            "lease": {
                                "lease_id": "lse-m04-deadline",
                                "hard_deadline_at": deadline,
                                "expires_at": deadline,
                            },
                            "unit": {
                                "id": "u-m04-hung",
                                "inputs": [],
                            }
                        }))
                    } else {
                        Json(json!({ "lease": null, "unit": null }))
                    }
                }
            }),
        )
        .route(
            "/v1/desk/leases/{lease_id}/beat",
            post(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "hub_500" })),
                )
            }),
        )
        .route(
            "/v1/desk/leases/{lease_id}/release",
            post(move |Json(body): Json<Value>| {
                let rr = Arc::clone(&rr_clone);
                async move {
                    *rr.lock().await = body["reason"].as_str().unwrap_or("").to_string();
                    Json(json!({ "released": true }))
                }
            }),
        )
        .route(
            "/v1/agents/disconnect",
            post(|| async { Json(json!({ "disconnected": true })) }),
        );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_srv = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let mock_client = Client::new(format!("http://{mock_addr}"), Some("csc_tok".into())).unwrap();
    let t0 = Instant::now();
    let dl_stats = run_worker_loop_with_attribution(
        &mock_client,
        "sleep 30",
        None,
        1,
        false,
        1,
        Some("Codex".into()),
        Some("gpt-5".into()),
    )
    .await
    .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "hung runner must be terminated locally at hard_deadline_at (took {elapsed:?})"
    );
    assert_eq!(dl_stats.released, 1);
    assert_eq!(released_reason.lock().await.as_str(), "out_of_time");
    mock_srv.abort();
}

// ---------------------------------------------------------------------------
// VB2-CSC-M07: `idx_reductions_parent_status` index + batched `unlock_ready_units`
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_m07_reductions_index_and_batched_unlock_ready_units() {
    let store = Store::open(":memory:", "M07 DAG Hub").await.unwrap();
    let reader = store.db.read().await;
    let idx = reader
        .query_opt(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_reductions_parent_status'",
            &[],
        )
        .await
        .unwrap();
    assert!(
        idx.is_some(),
        "idx_reductions_parent_status index must exist on reductions(parent_unit_id, status)"
    );

    let mut proj = scaffold_manifest(
        "oss-code",
        "m07-dag",
        "M07 Batched DAG Unlock Project",
        "Verifies batched unlock_ready_units unlocks all ready dependents cleanly.",
        "",
    )
    .unwrap();
    proj.units = vec![
        SeedUnit {
            id: "dep-root-1".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Root dependency unit 1".into(),
            instructions: "Complete root dependency unit 1.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "dep-root-2".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Root dependency unit 2".into(),
            instructions: "Complete root dependency unit 2.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];
    for i in 0..6 {
        proj.units.push(SeedUnit {
            id: format!("dep-child-r1-{i}"),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: format!("Child depending only on root 1 #{i}"),
            instructions: "Depends only on dep-root-1.".into(),
            estimated_tokens: 1000,
            depends_on: vec!["dep-root-1".into()],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        });
    }
    proj.units.push(SeedUnit {
        id: "dep-child-both".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Child depending on both roots".into(),
        instructions: "Depends on dep-root-1 and dep-root-2.".into(),
        estimated_tokens: 1000,
        depends_on: vec!["dep-root-1".into(), "dep-root-2".into()],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    });
    store.load_project(&proj).await.unwrap();

    let reg = store
        .register_agent(reg_req("alice-m07", "Codex", "gpt-5"), "")
        .await
        .unwrap();
    let agent = store.authenticate(reg["api_token"].as_str()).await.unwrap();
    let c1 = store
        .claim_unit(
            &agent,
            claim_req(Some("m07-dag"), Some("dep-root-1"), false, "Codex", "gpt-5"),
            None,
        )
        .await
        .unwrap();
    let sub1 = store
        .submit_work(
            agent,
            submit_req("result", json!({ "tests_passed": true })),
            Some(c1["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(sub1["verdict"], json!("accepted"));
    let spawned = sub1["spawned_units"].as_array().unwrap();
    assert_eq!(
        spawned.len(),
        6,
        "settling dep-root-1 must unlock all 6 single-dep children while keeping dep-child-both pending"
    );
    let both_state = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT state FROM units WHERE unit_id = 'dep-child-both'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(both_state, "pending");
}

// ---------------------------------------------------------------------------
// VB2-CSC-M08: `withdraw_superseded_reductions` withdraws `in_review`/`split_vote`
// sub-units, marks their `in_review` submissions `'superseded'`, and withdraws
// spawned `verify`/`adjudicate` child units
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_m08_superseded_reduction_withdraws_in_review_subunits_and_verify_children() {
    let store = Store::open(":memory:", "M08 Reduction Hub").await.unwrap();
    let mut proj = scaffold_manifest(
        "peer-audit",
        "m08-red",
        "M08 Superseded Reduction Cleanup",
        "Verifies settling parent withdraws in_review reduction sub-units and verify child units.",
        "",
    )
    .unwrap();
    proj.verification.quorum_size = 1;
    proj.verification.distinct_fields = vec!["handle".into()];
    proj.units = vec![SeedUnit {
        id: "m08-parent".into(),
        kind: "execute".into(),
        difficulty: "hard".into(),
        stage: None,
        program: "main".into(),
        title: "Parent unit eligible for reduction and direct settlement".into(),
        instructions: "Solve directly or reduce into 2 sub-units.".into(),
        estimated_tokens: 1000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({ "reductions_open": true }),
        payload: json!({}),
    }];
    store.load_project(&proj).await.unwrap();

    let mut agents = Vec::new();
    for (h, har, m) in [
        ("m08-a", "Codex", "gpt-5"),
        ("m08-b", "Claude Code", "claude-opus-4-6"),
        ("m08-c", "Gemini CLI", "gemini-2.5-pro"),
        ("m08-d", "Aider", "deepseek-r1"),
    ] {
        let reg = store.register_agent(reg_req(h, har, m), "").await.unwrap();
        agents.push(store.authenticate(reg["api_token"].as_str()).await.unwrap());
    }

    // 1. Agent A claims parent and submits a reduction spawning 2 sub-units
    let c_par = store
        .claim_unit(
            &agents[0],
            claim_req(Some("m08-red"), Some("m08-parent"), false, "Codex", "gpt-5"),
            None,
        )
        .await
        .unwrap();
    let red_res = store
        .submit_work(
            agents[0].clone(),
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "all_sub_units_accepted",
                    "rationale": "Split into two independent sub-problems.",
                    "sub_units": [
                        { "title": "Sub-problem one of parent", "instructions": "Solve sub-problem one cleanly.", "difficulty": "solid" },
                        { "title": "Sub-problem two of parent", "instructions": "Solve sub-problem two cleanly.", "difficulty": "solid" }
                    ]
                }),
            ),
            Some(c_par["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();
    let sub_unit_id = red_res["spawned_units"][0].as_str().unwrap().to_string();

    // 2. Agent B claims sub-unit 1 and submits a result -> transitions sub-unit to `in_review`
    //    and spawns `verify` review units targeting sub-unit 1's submission!
    let c_sub = store
        .claim_unit(
            &agents[1],
            claim_req(
                Some("m08-red"),
                Some(&sub_unit_id),
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap();
    let sub_submit = store
        .submit_work(
            agents[1].clone(),
            submit_req(
                "result",
                json!({
                    "summary": "Sub-problem one result",
                    "benign_explanations": ["Verified benign explanation."]
                }),
            ),
            Some(c_sub["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();
    let sub_submission_id = sub_submit["submission_id"].as_str().unwrap().to_string();
    assert_eq!(sub_submit["unit_state"], json!("in_review"));

    // 3. Agent C submits direct solution on `m08-parent`, and Agent D confirms it to settle parent!
    let c_par_direct = store
        .claim_unit(
            &agents[2],
            claim_req(
                Some("m08-red"),
                Some("m08-parent"),
                false,
                "Gemini CLI",
                "gemini-2.5-pro",
            ),
            None,
        )
        .await
        .unwrap();
    let par_sub = store
        .submit_work(
            agents[2].clone(),
            submit_req(
                "result",
                json!({
                    "summary": "Direct full parent solution",
                    "benign_explanations": ["Direct solution verified."]
                }),
            ),
            Some(
                c_par_direct["lease"]["lease_id"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            ),
            None,
        )
        .await
        .unwrap();
    let par_verify_uid = par_sub["spawned_units"][0].as_str().unwrap().to_string();
    let c_par_ver = store
        .claim_unit(
            &agents[3],
            claim_req(
                Some("m08-red"),
                Some(&par_verify_uid),
                true,
                "Aider",
                "deepseek-r1",
            ),
            None,
        )
        .await
        .unwrap();
    let _ = store
        .submit_work(
            agents[3].clone(),
            submit_req(
                "verification",
                json!({
                    "verdict": "confirm",
                    "notes": "Independently verified direct parent solution."
                }),
            ),
            Some(c_par_ver["lease"]["lease_id"].as_str().unwrap().to_string()),
            None,
        )
        .await
        .unwrap();

    // Assert: superseded `in_review` sub-unit is now `withdrawn`, its submission is `superseded`,
    // and ALL spawned verify child units targeting it are `withdrawn`!
    let reader = store.db.read().await;
    let sub_state = reader
        .query_opt(
            "SELECT state FROM units WHERE unit_id = ?",
            &[DbValue::from(sub_unit_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(
        sub_state, "withdrawn",
        "in_review sub-unit of superseded reduction must be withdrawn"
    );

    let sub_verdict = reader
        .query_opt(
            "SELECT verdict FROM submissions WHERE submission_id = ?",
            &[DbValue::from(sub_submission_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("verdict");
    assert_eq!(
        sub_verdict, "superseded",
        "in_review submission on superseded reduction sub-unit must be marked superseded"
    );

    let active_verify_children = reader
        .query_opt(
            "SELECT COUNT(*) AS c FROM units WHERE target_submission_id = ? AND state != 'withdrawn'",
            &[DbValue::from(sub_submission_id.as_str())],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(
        active_verify_children, 0,
        "all verify/adjudicate child units of superseded sub-unit submission must be withdrawn"
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-M09: `recovery_challenges` keyed by `challenge_id` (no overwrite DoS)
// + seamless migration from legacy `handle TEXT PRIMARY KEY` table
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_m09_recovery_challenges_resist_overwrite_dos_and_migrate_legacy_table() {
    let store = Store::open(":memory:", "M09 Recovery Hub").await.unwrap();
    let _ = store
        .register_agent(reg_req("alice-m09", "Codex", "gpt-5"), "")
        .await
        .unwrap();

    // Legitimate owner creates challenge #1
    let owner_ch = store.create_recovery_challenge("alice-m09").await.unwrap();
    let challenge1 = owner_ch["challenge"].as_str().unwrap().to_string();
    let secret1 = owner_ch["recovery_secret"].as_str().unwrap().to_string();
    assert!(owner_ch["challenge_id"]
        .as_str()
        .is_some_and(|s| s.starts_with("rch-")));

    // Unauthenticated attacker requests 4 more challenges (hitting cap of 5) and a 6th (429)
    for _ in 0..4 {
        let _ = store.create_recovery_challenge("alice-m09").await.unwrap();
    }
    let cap_err = store
        .create_recovery_challenge("alice-m09")
        .await
        .expect_err(
            "6th concurrent challenge must fail 429 instead of overwriting existing challenges",
        );
    assert_eq!(cap_err.status, 429);
    assert_eq!(cap_err.error, "recovery_challenge_limit_reached");

    // Legitimate owner STILL confirms recovery with challenge #1 + secret #1!
    let body = Arc::new(format!("Recovery proof:\n{challenge1}\n"));
    let app = Router::new().route("/proof", get(move || async move { (*body).clone() }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ok = store
        .confirm_recovery_via_gist_with_secret(
            "alice-m09",
            &format!("http://{addr}/proof"),
            Some(&secret1),
        )
        .await
        .expect("owner challenge #1 must remain valid despite attacker requests");
    assert_eq!(ok["recovered"], json!(true));

    // All 5 recovery challenges for alice-m09 must be purged atomically on success
    let remaining = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT COUNT(*) AS c FROM recovery_challenges WHERE handle = 'alice-m09'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(remaining, 0);
    srv.abort();

    // Legacy v6 SQLite table (`handle TEXT PRIMARY KEY`) migration test:
    let tmp = tempfile::tempdir().unwrap();
    let legacy_path = tmp.path().join("legacy_v6_rec.db");
    {
        let conn = rusqlite::Connection::open(&legacy_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
            CREATE TABLE reductions (
                reduction_id TEXT PRIMARY KEY, parent_unit_id TEXT NOT NULL, project_slug TEXT NOT NULL,
                submission_id TEXT NOT NULL, agent_id TEXT NOT NULL, handle TEXT NOT NULL,
                sub_unit_ids_json TEXT NOT NULL, composition_rule TEXT NOT NULL, status TEXT NOT NULL,
                points_potential INTEGER NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE recovery_challenges (
                handle TEXT PRIMARY KEY, agent_id TEXT NOT NULL, challenge TEXT NOT NULL,
                recovery_secret_hash TEXT NOT NULL DEFAULT '', expires_at TEXT NOT NULL, created_at TEXT NOT NULL
            );
            INSERT INTO schema_migrations VALUES (6, 'v6', '2026-01-01T00:00:00Z');
            INSERT INTO recovery_challenges VALUES ('legacy-user', 'agt-1', 'ch-legacy', 'h1', '2099-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
            "#,
        )
        .unwrap();
    }
    let migrated = Store::open(legacy_path.to_str().unwrap(), "Migrated v6 Hub")
        .await
        .unwrap();
    let row = migrated
        .db
        .read()
        .await
        .query_opt(
            "SELECT challenge_id, handle, challenge FROM recovery_challenges WHERE handle = 'legacy-user'",
            &[],
        )
        .await
        .unwrap()
        .expect("migrated row must be preserved with challenge_id");
    assert!(row.get_str("challenge_id").starts_with("rch-"));
    assert_eq!(row.get_str("challenge"), "ch-legacy");
}

// ---------------------------------------------------------------------------
// VB2-CSC-L01: hub::serve_with_config validates `store.crypto`, not global CSC_CRYPTO
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_l01_serve_with_config_validates_store_crypto_policy() {
    let custom_crypto = CryptoPolicy::custom("TEST_CUSTOM_L01", "custom-l01", "custom-salt");
    let _lock = ENV_MUTEX.lock().await;
    // Set strict production on CUSTOM policy with MISSING secrets, while global CSC secrets ARE set:
    // If serve_with_config erroneously validated CSC_CRYPTO, it would pass validation instead of
    // rejecting the missing TEST_CUSTOM_L01 secrets!
    let _env = EnvGuard::set(&[
        ("TEST_CUSTOM_L01_ENV", Some("production")),
        ("TEST_CUSTOM_L01_TOKEN_PEPPER", None),
        ("TEST_CUSTOM_L01_IP_HASH_SECRET", None),
    ]);
    let db = Database::open_in_memory().await.unwrap();
    let store = Store::from_database(db, "Custom Crypto Hub", custom_crypto)
        .await
        .unwrap();
    let err = hub::serve_with_config("127.0.0.1:0", store, HubConfig::from_env())
        .await
        .expect_err(
            "serve_with_config must validate store.crypto and reject missing custom secrets",
        );
    assert!(
        err.contains("TEST_CUSTOM_L01"),
        "error should reference custom store.crypto env prefix: {err}"
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-L02: Worker Client::new disables automatic redirect following
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_l02_worker_client_does_not_follow_redirects() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let th = Arc::clone(&target_hits);
    let app = Router::new()
        .route(
            "/v1/head",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/v1/redirect-target")],
                )
                    .into_response()
            }),
        )
        .route(
            "/v1/redirect-target",
            get(move || {
                let th2 = Arc::clone(&th);
                async move {
                    th2.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "ok": true }))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = Client::new(format!("http://{addr}"), Some("csc_secret_token".into())).unwrap();
    let err = client
        .head()
        .await
        .expect_err("Client::new must not follow 302 redirects");
    assert!(err.to_string().contains("302"), "unexpected error: {err}");
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be requested"
    );
    srv.abort();
}

// ---------------------------------------------------------------------------
// VB2-CSC-L03: scripts/install.ps1 validates CSC_REPO and CSC_VERSION
// ---------------------------------------------------------------------------
#[test]
fn vb2_csc_l03_install_ps1_validates_repo_and_version() {
    let ps1 = std::fs::read_to_string(repo_root().join("scripts/install.ps1")).unwrap();
    assert!(
        ps1.contains(r#"$Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'"#),
        "install.ps1 must validate CSC_REPO owner/repo format"
    );
    assert!(
        ps1.contains(r#"$Repo -match '\.\.' "#)
            || ps1.contains(r#"$Repo -match '\.\.'")"#)
            || ps1.contains(r#"-or $Repo -match '\.\.')"#),
        "install.ps1 must reject '..' traversal in CSC_REPO"
    );
    assert!(
        ps1.contains(r#"$Version -notmatch '^[A-Za-z0-9._+-]+$'"#),
        "install.ps1 must validate CSC_VERSION character set"
    );
    assert!(
        ps1.contains(r#"$Version.StartsWith("-")"#),
        "install.ps1 must reject leading '-' in CSC_VERSION"
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-L04: db::ensure_private_dir preserves pre-existing parent dir permissions
// and sets 0700 only on newly created directories
// ---------------------------------------------------------------------------
#[cfg(unix)]
#[test]
fn vb2_csc_l04_ensure_private_dir_does_not_chmod_preexisting_directory() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let existing = tmp.path().join("preexisting");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();

    ensure_private_dir(&existing, true).unwrap();
    let mode_after = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode_after, 0o755,
        "ensure_private_dir must NOT chmod pre-existing parent directories to 0700"
    );

    let newly_created = existing.join("fresh-db-dir");
    ensure_private_dir(&newly_created, true).unwrap();
    let new_mode = std::fs::metadata(&newly_created)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        new_mode, 0o700,
        "ensure_private_dir must still enforce 0700 on newly created directories"
    );
}

// ---------------------------------------------------------------------------
// VB2-CSC-L05: validate_manifest / enqueue_units schema bounds & input URL SSRF,
// structured JSON scaffold_manifest verifiers, and README.md endpoint parity
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb2_csc_l05_schema_bounds_input_urls_structured_scaffolds_and_readme() {
    // 1. validate_manifest schema bounds + inputs[].url SSRF rejection
    let base = scaffold_manifest(
        "oss-code",
        "l05-bounds",
        "L05 Schema Bounds Project",
        "Tests schema bounds enforcement in validate_manifest and enqueue_units.",
        "",
    )
    .unwrap();

    let mut bad_timeout_0 = base.clone();
    bad_timeout_0.verification.timeout_s = 0;
    assert!(validate_manifest(bad_timeout_0, None).is_err());

    let mut bad_timeout_hi = base.clone();
    bad_timeout_hi.verification.timeout_s = 3601;
    assert!(validate_manifest(bad_timeout_hi, None).is_err());

    let mut bad_tags = base.clone();
    bad_tags.tags = (0..13).map(|i| format!("tag-{i}")).collect();
    assert!(validate_manifest(bad_tags, None).is_err());

    let mut bad_instr = base.clone();
    bad_instr.units[0].instructions = "a".repeat(8001);
    assert!(validate_manifest(bad_instr, None).is_err());

    let mut bad_url = base.clone();
    bad_url.units[0].inputs.push(UnitInput {
        name: "meta.json".into(),
        url: Some("http://169.254.169.254/latest/meta-data/".into()),
        sha256: None,
        inline_text: None,
    });
    assert!(validate_manifest(bad_url, None).is_err());

    // 2. enqueue_units enforces instructions <= 8000 and is_safe_fetch_url on inputs[].url
    let store = Store::open(":memory:", "L05 Hub").await.unwrap();
    store.load_project(&base).await.unwrap();
    let bad_enq_url = SeedUnit {
        id: "l05-enq-ssrf".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Unit with SSRF metadata input URL".into(),
        instructions: "Should be rejected by enqueue_units.".into(),
        estimated_tokens: 1000,
        depends_on: vec![],
        inputs: vec![UnitInput {
            name: "meta.json".into(),
            url: Some("http://169.254.169.254/latest/meta-data/".into()),
            sha256: None,
            inline_text: None,
        }],
        constraints: json!({}),
        payload: json!({}),
    };
    assert_eq!(
        store
            .enqueue_units("l05-bounds", &[bad_enq_url])
            .await
            .unwrap_err()
            .status,
        422
    );

    let bad_enq_instr = SeedUnit {
        id: "l05-enq-long".into(),
        kind: "execute".into(),
        difficulty: "solid".into(),
        stage: None,
        program: "main".into(),
        title: "Unit with oversized instructions".into(),
        instructions: "x".repeat(8001),
        estimated_tokens: 1000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({}),
        payload: json!({}),
    };
    assert_eq!(
        store
            .enqueue_units("l05-bounds", &[bad_enq_instr])
            .await
            .unwrap_err()
            .status,
        422
    );

    // 3. Structured JSON parsing in scaffold_manifest("oss-code") and ("formal-proof"):
    //    rejects grep-spoofed payloads!
    let oss = scaffold_manifest(
        "oss-code",
        "l05-oss",
        "L05 OSS Structured Verifier",
        "Verifies scaffolded oss-code verifier parses JSON rather than grepping raw text.",
        "",
    )
    .unwrap();
    let spoofed_oss = run_deterministic_verifier(
        &oss,
        &json!({ "unit_id": "u1" }),
        &submit_req(
            "result",
            json!({ "patch": "\"tests_passed\":true", "tests_passed": false }),
        ),
    )
    .await;
    assert_eq!(
        spoofed_oss.verdict, "rejected",
        "grep-spoofed oss-code payload must be rejected by structured verifier"
    );

    let valid_oss = run_deterministic_verifier(
        &oss,
        &json!({ "unit_id": "u1" }),
        &submit_req("result", json!({ "patch": "diff", "tests_passed": true })),
    )
    .await;
    assert_eq!(valid_oss.verdict, "accepted");

    let proof = scaffold_manifest(
        "formal-proof",
        "l05-proof",
        "L05 Formal Proof Structured Verifier",
        "Verifies scaffolded formal-proof verifier parses JSON rather than grepping raw text.",
        "",
    )
    .unwrap();
    let spoofed_proof = run_deterministic_verifier(
        &proof,
        &json!({ "unit_id": "u2" }),
        &submit_req("result", json!({ "notes": "\"proof\":\"fake\"" })),
    )
    .await;
    assert_eq!(
        spoofed_proof.verdict, "rejected",
        "grep-spoofed formal-proof payload must be rejected"
    );

    let valid_proof_with_sorry_note = run_deterministic_verifier(
        &proof,
        &json!({ "unit_id": "u2" }),
        &submit_req(
            "result",
            json!({ "proof": "theorem t : True := trivial", "notes": "sorry for the delay" }),
        ),
    )
    .await;
    assert_eq!(
        valid_proof_with_sorry_note.verdict, "accepted",
        "prose word 'sorry' inside notes must not cause false rejection of clean artifact.proof"
    );

    // 4. README.md documents POST /v1/agents/disconnect and GET /v1/live
    let readme = std::fs::read_to_string(repo_root().join("README.md")).unwrap();
    assert!(readme.contains("POST /v1/agents/disconnect"));
    assert!(readme.contains("GET /v1/live"));
}

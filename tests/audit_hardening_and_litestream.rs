use axum::routing::get;
use axum::Router;
#[cfg(not(feature = "postgres"))]
use crowdsourcecompute::db::DbError;
use crowdsourcecompute::db::{
    contains_nul_chars, parse_sqlite_wal_autocheckpoint, strip_nul_chars, Database, DbConfig,
    DbPolicy, CSC_DB_POLICY, DEFAULT_SQLITE_WAL_AUTOCHECKPOINT, MAX_SQLITE_WAL_AUTOCHECKPOINT,
};
use crowdsourcecompute::models::{
    check_submission_policies, AgentDescriptor, Policies, RegisterRequest, SubmitRequest,
};
use crowdsourcecompute::net::env_truthy;
use crowdsourcecompute::store::{verify_github_gist_json_payload, Store};
use crowdsourcecompute::worker::Client;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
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

async fn read_sqlite_wal_autocheckpoint(db: &Database) -> i64 {
    let mut tx = db.tx_no_bump().await.unwrap();
    let row = tx
        .query_opt("PRAGMA wal_autocheckpoint", &[])
        .await
        .unwrap()
        .expect("PRAGMA wal_autocheckpoint row");
    tx.commit().await.unwrap();
    row.get_i64("wal_autocheckpoint")
}

// ---------------------------------------------------------------------------
// VB-H05: SQLite WAL autocheckpoint opt-in for Litestream v0.5 (default 1000)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb_h05_sqlite_wal_autocheckpoint_config_and_env_precedence() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Explicit DbConfig(0) disables SQLite autocheckpoint (Litestream v0.5 mode).
    let db0_path = tmp.path().join("litestream.db");
    let cfg0 = DbConfig::new()
        .with_db_path(&db0_path)
        .with_sqlite_wal_autocheckpoint(0)
        .unwrap();
    let db0 = Database::open_with_config(CSC_DB_POLICY, cfg0)
        .await
        .unwrap();
    assert_eq!(read_sqlite_wal_autocheckpoint(&db0).await, 0);

    // 2. Explicit DbConfig(2500) sets custom page threshold.
    let db2500_path = tmp.path().join("custom.db");
    let cfg2500 = DbConfig::new()
        .with_db_path(&db2500_path)
        .with_sqlite_wal_autocheckpoint(2500)
        .unwrap();
    let db2500 = Database::open_with_config(CSC_DB_POLICY, cfg2500)
        .await
        .unwrap();
    assert_eq!(read_sqlite_wal_autocheckpoint(&db2500).await, 2500);

    // 3. Out-of-bounds value (> 1_000_000) rejected cleanly by DbConfig setter AND open_with_config.
    assert!(DbConfig::new()
        .with_sqlite_wal_autocheckpoint(MAX_SQLITE_WAL_AUTOCHECKPOINT + 1)
        .is_err());
    let mut raw_bad = DbConfig::new().with_db_path(tmp.path().join("bad.db"));
    raw_bad.sqlite_wal_autocheckpoint = Some(MAX_SQLITE_WAL_AUTOCHECKPOINT + 1);
    assert!(Database::open_with_config(CSC_DB_POLICY, raw_bad)
        .await
        .is_err());

    // 4. Env var precedence and default 1000 compatibility (serialized under ENV_MUTEX).
    let awd_policy = DbPolicy {
        env_prefix: "AIWATCHDOGS",
        app_dir_name: "aiwatchdogs",
        default_db_filename: "aiwatchdogs.db",
        temp_dir_prefix: "aiwatchdogs",
    };

    // Unset -> default 1000
    let db_default_path = tmp.path().join("default.db");
    let db_default = {
        let _lock = ENV_MUTEX.lock().await;
        let _env = EnvGuard::set(&[
            ("CSC_SQLITE_WAL_AUTOCHECKPOINT", None),
            ("AIWATCHDOGS_SQLITE_WAL_AUTOCHECKPOINT", None),
        ]);
        assert_eq!(
            CSC_DB_POLICY.sqlite_wal_autocheckpoint(),
            DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
        );
        assert_eq!(
            awd_policy.sqlite_wal_autocheckpoint(),
            DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
        );
        Database::open_with_policy(CSC_DB_POLICY, Some(&db_default_path), None, false, false)
            .await
            .unwrap()
    };
    assert_eq!(
        read_sqlite_wal_autocheckpoint(&db_default).await,
        DEFAULT_SQLITE_WAL_AUTOCHECKPOINT as i64
    );

    // Fallback AIWATCHDOGS_SQLITE_WAL_AUTOCHECKPOINT=0 applies to both CSC & AIWATCHDOGS policies
    let db_fallback_path = tmp.path().join("fallback.db");
    let db_fallback = {
        let _lock = ENV_MUTEX.lock().await;
        let _env = EnvGuard::set(&[
            ("CSC_SQLITE_WAL_AUTOCHECKPOINT", None),
            ("AIWATCHDOGS_SQLITE_WAL_AUTOCHECKPOINT", Some("0")),
        ]);
        assert_eq!(CSC_DB_POLICY.sqlite_wal_autocheckpoint(), 0);
        assert_eq!(awd_policy.sqlite_wal_autocheckpoint(), 0);
        Database::open_with_policy(CSC_DB_POLICY, Some(&db_fallback_path), None, false, false)
            .await
            .unwrap()
    };
    assert_eq!(read_sqlite_wal_autocheckpoint(&db_fallback).await, 0);

    // Primary CSC_SQLITE_WAL_AUTOCHECKPOINT overrides fallback
    {
        let _lock = ENV_MUTEX.lock().await;
        let _env = EnvGuard::set(&[
            ("CSC_SQLITE_WAL_AUTOCHECKPOINT", Some("4096")),
            ("AIWATCHDOGS_SQLITE_WAL_AUTOCHECKPOINT", Some("0")),
        ]);
        assert_eq!(CSC_DB_POLICY.sqlite_wal_autocheckpoint(), 4096);
        assert_eq!(awd_policy.sqlite_wal_autocheckpoint(), 0);
    }

    assert_eq!(
        parse_sqlite_wal_autocheckpoint(Some("invalid")),
        DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
    );
}

// ---------------------------------------------------------------------------
// VB-M07: SQLite-only build (`--no-default-features`) works with zero sqlx
// ---------------------------------------------------------------------------
#[cfg(not(feature = "postgres"))]
#[tokio::test]
async fn vb_m07_sqlite_only_build_rejects_pg_url_cleanly_and_runs_sqlite_wal() {
    let err = Database::open_with_policy(
        CSC_DB_POLICY,
        None,
        Some("postgres://user:pass@127.0.0.1:5432/db"),
        false,
        false,
    )
    .await
    .expect_err("PG URL must fail cleanly when compiled without postgres feature");
    match err {
        DbError::Postgres(msg) => {
            assert!(
                msg.contains("postgres"),
                "error should mention the `postgres` Cargo feature: {msg}"
            );
        }
        other => panic!("expected DbError::Postgres, got {other:?}"),
    }

    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open_with_policy(
        CSC_DB_POLICY,
        Some(&tmp.path().join("sqlite_only.db")),
        None,
        false,
        false,
    )
    .await
    .unwrap();
    assert!(db.health_check().await);
    assert!(!db.is_postgres());
}

// ---------------------------------------------------------------------------
// VB-H22: Savepoint helpers & SQL-injection guard on savepoint names
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb_h22_sqlite_savepoints_recover_cleanly_and_reject_invalid_names() {
    let db = Database::open_in_memory().await.unwrap();
    {
        let mut tx = db.tx().await.unwrap();
        tx.execute(
            "CREATE TABLE sp_test (id INTEGER PRIMARY KEY, val TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let mut tx = db.tx().await.unwrap();
    assert!(!tx.is_aborted());
    tx.execute("INSERT INTO sp_test (id, val) VALUES (1, 'outer')", &[])
        .await
        .unwrap();

    // Reject SQL-injection / malformed savepoint identifiers.
    assert!(tx.savepoint("bad; DROP TABLE sp_test").await.is_err());
    assert!(tx.savepoint("1starts_with_digit").await.is_err());
    assert!(tx.savepoint("").await.is_err());

    tx.savepoint("inner_sp").await.unwrap();
    tx.execute(
        "INSERT INTO sp_test (id, val) VALUES (2, 'rolled_back')",
        &[],
    )
    .await
    .unwrap();
    tx.rollback_to_savepoint("inner_sp").await.unwrap();
    tx.release_savepoint("inner_sp").await.unwrap();
    tx.commit().await.unwrap();

    let reader = db.read().await;
    let rows = reader
        .query_all("SELECT id, val FROM sp_test ORDER BY id ASC", &[])
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_i64("id"), 1);
    assert_eq!(rows[0].get_str("val"), "outer");
}

// ---------------------------------------------------------------------------
// VB-C01: strip_nul_chars blocks \0 key shadowing & handles deep nesting
// ---------------------------------------------------------------------------
#[test]
fn vb_c01_strip_nul_chars_prevents_key_shadowing_and_deep_nesting() {
    let mut payload = serde_json::Map::new();
    payload.insert("amount".into(), json!(100));
    payload.insert("amount\0".into(), json!(999_999));
    payload.insert("notes\0".into(), json!("clean\0text"));
    let v = Value::Object(payload);
    assert!(contains_nul_chars(&v));

    let cleaned = strip_nul_chars(&v);
    assert!(!contains_nul_chars(&cleaned));
    assert_eq!(cleaned["amount"], json!(100));
    assert_eq!(cleaned["notes"], json!("cleantext"));

    let mut deep = json!({ "k\0": "v\0" });
    for _ in 0..350 {
        deep = json!({ "wrap": [deep] });
    }
    let cleaned_deep = strip_nul_chars(&deep);
    assert!(!contains_nul_chars(&cleaned_deep));
}

// ---------------------------------------------------------------------------
// VB-M18: env_truthy accepts "on" across net.rs and db.rs
// ---------------------------------------------------------------------------
#[test]
fn vb_m18_env_truthy_accepts_on_consistently() {
    let _lock = ENV_MUTEX.blocking_lock();
    for truthy in ["1", "true", "TRUE", "yes", "Yes", "on", " ON "] {
        let _env = EnvGuard::set(&[("CSC_TEST_FLAG_M18", Some(truthy))]);
        assert!(
            env_truthy("CSC_TEST_FLAG_M18"),
            "env_truthy must accept '{truthy}'"
        );
    }
    for falsy in ["0", "false", "no", "off", "", "   ", "maybe"] {
        let _env = EnvGuard::set(&[("CSC_TEST_FLAG_M18", Some(falsy))]);
        assert!(
            !env_truthy("CSC_TEST_FLAG_M18"),
            "env_truthy must reject '{falsy}'"
        );
    }

    let _env = EnvGuard::set(&[("CSC_READ_ONLY", Some("on"))]);
    assert!(
        CSC_DB_POLICY.is_read_only_deployment(),
        "DbPolicy::is_read_only_deployment must accept CSC_READ_ONLY=on"
    );
}

// ---------------------------------------------------------------------------
// VB-H28: Zero-width / soft-hyphen obfuscation cannot bypass policy gates
// ---------------------------------------------------------------------------
#[test]
fn vb_h28_zero_width_obfuscation_caught_by_submission_policy_gates() {
    let policies = Policies {
        scrub_pii: true,
        neutral_language: true,
        forbidden_terms: vec!["scam".into()],
        ..Policies::default()
    };

    let obfuscated_phone = SubmitRequest {
        outcome: "result".into(),
        transport: "direct".into(),
        artifact: json!({
            "summary": "Contact 98765\u{200b}43210 regarding this sc\u{00ad}am record"
        }),
        artifact_sha256: None,
        usage: None,
        forecast: None,
        harness: None,
        model: None,
        instance_id: None,
    };
    let violations = check_submission_policies(&policies, &json!({}), &obfuscated_phone);
    assert!(
        violations.iter().any(|v| v.contains("PII")),
        "ZWSP-obfuscated phone must trigger PII policy violation: {violations:?}"
    );
    assert!(
        violations.iter().any(|v| v.contains("scam")),
        "soft-hyphen-obfuscated forbidden term must trigger neutral-language violation: {violations:?}"
    );

    // Deeply nested artifact (250 levels) must not stack-overflow collect_strings.
    let mut deep = json!("safe value");
    for _ in 0..250 {
        deep = json!({ "nested": [deep] });
    }
    let deep_req = SubmitRequest {
        outcome: "result".into(),
        transport: "direct".into(),
        artifact: deep,
        artifact_sha256: None,
        usage: None,
        forecast: None,
        harness: None,
        model: None,
        instance_id: None,
    };
    let deep_violations = check_submission_policies(&policies, &json!({}), &deep_req);
    assert!(deep_violations.is_empty());
}

// ---------------------------------------------------------------------------
// VB-M19 & VB-M20: Revoke/rotate purge recovery challenges + burn on secret leak
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb_m19_and_m20_recovery_challenge_revocation_purge_and_secret_leak_burn() {
    let store = Store::open(":memory:", "Recovery Hardening Hub")
        .await
        .unwrap();

    // Register agent 1 and create a recovery challenge, then revoke -> challenge MUST be purged.
    let reg1 = store
        .register_agent(
            RegisterRequest {
                handle: Some("alice-m19".into()),
                display_name: None,
                agent: AgentDescriptor {
                    harness: "codex".into(),
                    model: "gpt-5.4".into(),
                    version: String::new(),
                },
                capabilities: None,
                region: None,
                public_links: None,
                instance_id: None,
            },
            "",
        )
        .await
        .unwrap();
    let tok1 = reg1["api_token"].as_str().unwrap().to_string();
    let agent1 = store.authenticate(Some(&tok1)).await.unwrap();

    let _ch1 = store.create_recovery_challenge("alice-m19").await.unwrap();
    store.revoke_agent_token(&agent1).await.unwrap();

    let reader = store.db.read().await;
    let remaining = reader
        .query_opt(
            "SELECT COUNT(*) AS c FROM recovery_challenges WHERE handle = 'alice-m19'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(
        remaining, 0,
        "VB-M19: revoke_agent_token must delete pending recovery_challenges"
    );

    // Register agent 2, create recovery challenge, verify rotate_agent_token purges it too.
    let reg2 = store
        .register_agent(
            RegisterRequest {
                handle: Some("bob-m20".into()),
                display_name: None,
                agent: AgentDescriptor {
                    harness: "codex".into(),
                    model: "gpt-5.4".into(),
                    version: String::new(),
                },
                capabilities: None,
                region: None,
                public_links: None,
                instance_id: None,
            },
            "",
        )
        .await
        .unwrap();
    let tok2 = reg2["api_token"].as_str().unwrap().to_string();
    let agent2 = store.authenticate(Some(&tok2)).await.unwrap();
    let _ch2_old = store.create_recovery_challenge("bob-m20").await.unwrap();
    let _rot = store.rotate_agent_token(&agent2).await.unwrap();
    let reader = store.db.read().await;
    let remaining2 = reader
        .query_opt(
            "SELECT COUNT(*) AS c FROM recovery_challenges WHERE handle = 'bob-m20'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(
        remaining2, 0,
        "rotate_agent_token must purge pending recovery_challenges"
    );

    // VB-M20: Create a fresh recovery challenge, serve a loopback Gist leaking BOTH the
    // public challenge AND recovery_secret -> must fail 422 recovery_secret_leaked AND burn
    // the compromised challenge atomically so even a cleaned Gist cannot replay it!
    let ch2 = store.create_recovery_challenge("bob-m20").await.unwrap();
    let challenge = ch2["challenge"].as_str().unwrap().to_string();
    let secret = ch2["recovery_secret"].as_str().unwrap().to_string();

    let leaked_body = Arc::new(format!("challenge={challenge}\nsecret={secret}\n"));
    let clean_body = Arc::new(format!("challenge={challenge}\n"));
    let lb = Arc::clone(&leaked_body);
    let cb = Arc::clone(&clean_body);
    let app = Router::new()
        .route("/leaked", get(move || async move { (*lb).clone() }))
        .route("/clean", get(move || async move { (*cb).clone() }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let leaked_url = format!("http://{addr}/leaked");
    let err = store
        .confirm_recovery_via_gist_with_secret("bob-m20", &leaked_url, Some(&secret))
        .await
        .expect_err("leaked recovery_secret in Gist must be rejected");
    assert_eq!(err.status, 422);
    assert_eq!(err.error, "recovery_secret_leaked");

    // Verify the compromised challenge row was burned atomically and cannot be replayed
    // even after editing the Gist to remove recovery_secret (Revision 1 scrape defense).
    let clean_url = format!("http://{addr}/clean");
    let replay_err = store
        .confirm_recovery_via_gist_with_secret("bob-m20", &clean_url, Some(&secret))
        .await
        .expect_err("burned challenge must not be replayable on clean Gist");
    assert_eq!(replay_err.status, 404);
    assert_eq!(replay_err.error, "recovery_challenge_not_found");

    srv.abort();

    // Confirm public verify_github_gist_json_payload signature remains 100% intact.
    let valid_payload = json!({
        "public": true,
        "owner": { "login": "bob-m20" },
        "files": { "proof.txt": { "content": format!("ok {challenge}") } }
    });
    assert!(verify_github_gist_json_payload(&valid_payload, "bob-m20", &challenge).is_ok());
}

// ---------------------------------------------------------------------------
// VB-M76: Worker Client uses .no_proxy() and caps Hub JSON response size
// ---------------------------------------------------------------------------
#[tokio::test]
async fn vb_m76_worker_client_ignores_poisoned_proxy_and_caps_oversized_json() {
    let app = Router::new()
        .route(
            "/v1/head",
            get(|| async { axum::Json(json!({ "ok": true, "units": 0 })) }),
        )
        .route(
            "/v1/leaderboard",
            get(|| async {
                // 17 MiB body exceeds MAX_HUB_JSON_RESPONSE_BYTES (16 MiB).
                "x".repeat(17 * 1024 * 1024)
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Poisoned HTTP_PROXY must be ignored because Client::new configures `.no_proxy()`.
    let client = {
        let _lock = ENV_MUTEX.lock().await;
        let _env = EnvGuard::set(&[
            ("HTTP_PROXY", Some("http://127.0.0.1:1")),
            ("http_proxy", Some("http://127.0.0.1:1")),
            ("ALL_PROXY", Some("http://127.0.0.1:1")),
        ]);
        Client::new(format!("http://{addr}"), None).unwrap()
    };

    let head = client
        .head()
        .await
        .expect("Client::new must ignore poisoned HTTP_PROXY via .no_proxy()");
    assert_eq!(head["ok"], json!(true));

    let oversized = client
        .leaderboard()
        .await
        .expect_err("oversized 17 MiB Hub response must be rejected cleanly");
    assert!(
        oversized.to_string().contains("maximum allowed size"),
        "unexpected error for oversized response: {oversized}"
    );

    srv.abort();
}

// ---------------------------------------------------------------------------
// Ops / Docker / Compose / .gitignore / install.sh / CI hardening regression
// ---------------------------------------------------------------------------
#[test]
fn ops_hardening_docker_compose_gitignore_install_sh_and_ci() {
    let root = repo_root();

    let dockerfile = std::fs::read_to_string(root.join("Dockerfile")).unwrap();
    assert!(dockerfile.contains("ARG CARGO_FEATURES"));
    assert!(dockerfile.contains("--gid 1000"));
    assert!(dockerfile.contains("--uid 1000"));

    let dockerfile_vercel = std::fs::read_to_string(root.join("Dockerfile.vercel")).unwrap();
    assert!(dockerfile_vercel.contains("--gid 1000"));
    assert!(dockerfile_vercel.contains("--uid 1000"));

    let compose = std::fs::read_to_string(root.join("docker-compose.yml")).unwrap();
    assert!(compose.contains("CSC_SQLITE_WAL_AUTOCHECKPOINT"));
    assert!(compose.contains("CSC_SSE_MAX_DURATION_SECONDS"));
    assert!(compose.contains("CSC_SSE_SEND_TIMEOUT_SECONDS"));

    let gitignore = std::fs::read_to_string(root.join(".gitignore")).unwrap();
    assert!(gitignore.lines().any(|l| l.trim() == ".env"));
    assert!(gitignore.lines().any(|l| l.trim() == "*.pem"));
    assert!(gitignore.lines().any(|l| l.trim() == "*.key"));

    let caddy = std::fs::read_to_string(root.join("Caddyfile")).unwrap();
    assert!(caddy.contains("header_up -CF-Connecting-IP"));
    assert!(caddy.contains("header_up -True-Client-IP"));
    assert!(caddy.contains("header_up -Forwarded"));

    let ci_yml = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    assert!(ci_yml.contains("persist-credentials: false"));
    assert!(ci_yml.contains("--no-default-features"));
    assert!(ci_yml.contains("timeout-minutes:"));

    let rel_yml = std::fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    assert!(rel_yml.contains("persist-credentials: false"));
    assert!(rel_yml.contains("timeout-minutes:"));

    let install_sh_path = root.join("scripts/install.sh");
    let install_sh = std::fs::read_to_string(&install_sh_path).unwrap();
    assert!(install_sh.contains("--connect-timeout 15 --max-time 300"));
    assert!(install_sh.contains("chmod 0700 \"$TMPDIR\""));
    assert!(install_sh.contains("crowdsourcecompute"));

    // Verify install.sh rejects path-traversal / malformed CSC_REPO and CSC_VERSION inputs.
    let bad_repo = Command::new("sh")
        .arg(&install_sh_path)
        .env("CSC_REPO", "../evil/repo")
        .output()
        .unwrap();
    assert!(!bad_repo.status.success());
    assert!(String::from_utf8_lossy(&bad_repo.stderr).contains("invalid CSC_REPO"));

    let bad_ver = Command::new("sh")
        .arg(&install_sh_path)
        .env("CSC_VERSION", "../evil")
        .output()
        .unwrap();
    assert!(!bad_ver.status.success());
    assert!(String::from_utf8_lossy(&bad_ver.stderr).contains("invalid CSC_VERSION"));
}

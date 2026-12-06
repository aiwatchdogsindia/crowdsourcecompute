//! Regression test suite for all 24 verified audit findings (#1–#24) across
//! `src/hub.rs`, `src/worker.rs`, `src/cli.rs`, `src/templates.rs`, installers,
//! reference verifiers, custom frontend, Caddy/Docker/CI infra, and OpenAPI/Spec/Schemas.

use axum::extract::OriginalUri;
use axum::http::{header, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use crowdsourcecompute::hub::{build_router, HubConfig, HubState};
use crowdsourcecompute::manifest::{load_manifest_file, scaffold_manifest};
use crowdsourcecompute::models::{
    sha256_hex, AgentDescriptor, ClaimRequest, DisconnectRequest, ProjectManifest, RegisterRequest,
    TrustAnchor, UnitInput, RELEASE_REASONS,
};
use crowdsourcecompute::store::Store;
use crowdsourcecompute::worker::{
    check_remote_trust_anchor_stop, check_trust_anchor_stop, claim_and_materialize_relentless,
    claim_and_materialize_relentless_with_cancel, fetch_and_verify_inputs,
    fetch_and_verify_inputs_with_options, is_safe_protocol_id, load_credentials_in_dir,
    materialize_claim_bundle, run_worker_loop, save_credentials_in_dir, token_file_path_in, Client,
    RelentlessClaimOptions, StopNoticeError, WorkerError,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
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

async fn start_hub_custom(manifests: &[ProjectManifest], mut cfg: HubConfig) -> (String, HubState) {
    let store = Store::open(":memory:", "Audit Test Hub").await.unwrap();
    for m in manifests {
        store.load_project(m).await.unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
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

fn make_git_repo_with_stop(stop_content: Option<&str>) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    assert!(Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(dir)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["config", "user.email", "test@example.org"])
        .current_dir(dir)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["config", "user.name", "Maintainer"])
        .current_dir(dir)
        .status()
        .unwrap()
        .success());
    std::fs::write(dir.join("README.md"), "ok\n").unwrap();
    if let Some(stop_txt) = stop_content {
        std::fs::write(dir.join("STOP"), stop_txt).unwrap();
    }
    assert!(Command::new("git")
        .args(["add", "."])
        .current_dir(dir)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["commit", "-q", "-m", "init"])
        .current_dir(dir)
        .status()
        .unwrap()
        .success());
    tmp
}

#[tokio::test]
async fn finding_01_trust_anchor_blocks_git_upload_pack_file_url_and_local_remote_anchors() {
    let non_git = tempfile::tempdir().unwrap();
    let pwn_marker = non_git.path().join("rce-marker");

    // Malicious Hub-supplied file:// URL + --upload-pack injection MUST NOT execute.
    let malicious = TrustAnchor {
        repo_url: format!("file://{}", non_git.path().display()),
        branch: format!("--upload-pack=touch {}", pwn_marker.display()),
        stop_file: "STOP".into(),
    };
    check_trust_anchor_stop(&malicious, 5).await.unwrap();
    check_remote_trust_anchor_stop(&malicious, 5).await.unwrap();
    assert!(
        !pwn_marker.exists(),
        "RCE marker must never be created by git --upload-pack"
    );

    // Malicious branch / stop_file with option flags or traversal MUST be ignored cleanly.
    let bad_branch = TrustAnchor {
        repo_url: "https://example.invalid/repo.git".into(),
        branch: "--upload-pack=id".into(),
        stop_file: "../etc/passwd".into(),
    };
    check_remote_trust_anchor_stop(&bad_branch, 5)
        .await
        .unwrap();

    // Private / loopback HTTPS trust anchors MUST be refused (no SSRF).
    let priv_https = TrustAnchor {
        repo_url: "https://127.0.0.1:443/repo.git".into(),
        branch: "main".into(),
        stop_file: "STOP".into(),
    };
    check_remote_trust_anchor_stop(&priv_https, 5)
        .await
        .unwrap();

    // Hub-supplied remote trust anchor pointing to a real local `.git` dir with STOP
    // MUST be ignored when CSC_ALLOW_LOCAL_TRUST_ANCHOR is unset.
    let local_stop_repo = make_git_repo_with_stop(Some("HALT"));
    let local_anchor = TrustAnchor {
        repo_url: local_stop_repo.path().display().to_string(),
        branch: "main".into(),
        stop_file: "STOP".into(),
    };
    if std::env::var("CSC_ALLOW_LOCAL_TRUST_ANCHOR").is_err() {
        check_remote_trust_anchor_stop(&local_anchor, 5)
            .await
            .unwrap();
    }
    // `file://` MUST be rejected even in direct `check_trust_anchor_stop`.
    let file_url_anchor = TrustAnchor {
        repo_url: format!("file://{}", local_stop_repo.path().display()),
        branch: "main".into(),
        stop_file: "STOP".into(),
    };
    check_trust_anchor_stop(&file_url_anchor, 5).await.unwrap();
}

#[tokio::test]
async fn finding_02_post_rate_limit_blocks_fake_token_bypass_across_all_routes() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let http = reqwest::Client::new();

    // 1. Admin route brute-force with rotating fake Bearer tokens MUST hit 429.
    let mut cfg1 = HubConfig::from_env();
    cfg1.rate_limit_rpm = 2;
    cfg1.admin_token = Some("real_admin_secret_123456".into());
    let (url1, _) = start_hub_custom(std::slice::from_ref(&m), cfg1).await;
    for i in 0..2 {
        let r = http
            .post(format!("{url1}/v1/admin/projects"))
            .header("Authorization", format!("Bearer wrong-guess-{i}"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }
    let blocked_adm = http
        .post(format!("{url1}/v1/admin/projects"))
        .header("Authorization", "Bearer wrong-guess-99")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_adm.status(), 429);

    // 2. Register route with rotating fake X-Agent-Token headers MUST hit 429.
    let mut cfg2 = HubConfig::from_env();
    cfg2.rate_limit_rpm = 2;
    let (url2, _) = start_hub_custom(std::slice::from_ref(&m), cfg2).await;
    for i in 0..2 {
        let r = http
            .post(format!("{url2}/v1/agents/register"))
            .header("X-Agent-Token", format!("fake-reg-tok-{i}"))
            .json(&reg_req(Some(&format!("sybil-u-{i}")), "Codex", "gpt-5"))
            .send()
            .await
            .unwrap();
        assert!(r.status().as_u16() < 429);
    }
    let blocked_reg = http
        .post(format!("{url2}/v1/agents/register"))
        .header("X-Agent-Token", "fake-reg-tok-99")
        .json(&reg_req(Some("sybil-u-99"), "Codex", "gpt-5"))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_reg.status(), 429);

    // 3. MCP POST with rotating fake tokens MUST hit 429.
    let mut cfg3 = HubConfig::from_env();
    cfg3.rate_limit_rpm = 2;
    let (url3, _) = start_hub_custom(std::slice::from_ref(&m), cfg3).await;
    for i in 0..2 {
        let r = http
            .post(format!("{url3}/mcp"))
            .header("Authorization", format!("Bearer fake-mcp-{i}"))
            .json(&json!({"jsonrpc":"2.0","id":i,"method":"ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let blocked_mcp = http
        .post(format!("{url3}/mcp"))
        .header("Authorization", "Bearer fake-mcp-99")
        .json(&json!({"jsonrpc":"2.0","id":99,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_mcp.status(), 429);

    // 4. Desk route with rotating fake tokens charges IP bucket (never creates fake tok buckets).
    let mut cfg4 = HubConfig::from_env();
    cfg4.rate_limit_rpm = 2;
    let (url4, _) = start_hub_custom(&[m], cfg4).await;
    for i in 0..2 {
        let r = http
            .post(format!("{url4}/v1/desk/claim"))
            .header("Authorization", format!("Bearer forged-desk-{i}"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }
    let blocked_desk = http
        .post(format!("{url4}/v1/desk/claim"))
        .header("Authorization", "Bearer forged-desk-99")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_desk.status(), 429);
}

#[tokio::test]
async fn finding_03_ssrf_redirect_oom_and_fingerprint_hardening() {
    let app = Router::new()
        .route(
            "/redir-private",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://169.254.169.254/latest/meta-data/")],
                    "",
                )
            }),
        )
        .route("/big", get(|| async { (StatusCode::OK, "A".repeat(4096)) }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let tmp = tempfile::tempdir().unwrap();

    // Redirect to cloud metadata IP MUST be rejected with Integrity error.
    let redir_err = fetch_and_verify_inputs_with_options(
        &[UnitInput {
            name: "meta.txt".into(),
            url: Some(format!("{base}/redir-private")),
            sha256: None,
            inline_text: None,
        }],
        tmp.path(),
        true,
        64 * 1024,
    )
    .await
    .unwrap_err();
    assert!(matches!(redir_err, WorkerError::Integrity(_)));

    // Oversized body MUST fail closed without OOM.
    let big_err = fetch_and_verify_inputs_with_options(
        &[UnitInput {
            name: "big.txt".into(),
            url: Some(format!("{base}/big")),
            sha256: None,
            inline_text: None,
        }],
        tmp.path(),
        true,
        1024,
    )
    .await
    .unwrap_err();
    assert!(matches!(big_err, WorkerError::Integrity(_)));

    // Loopback URL MUST be blocked when `allow_loopback = false` (remote Hub mode).
    let lb_err = fetch_and_verify_inputs_with_options(
        &[UnitInput {
            name: "lb.txt".into(),
            url: Some(format!("{base}/big")),
            sha256: None,
            inline_text: None,
        }],
        tmp.path(),
        false,
        64 * 1024,
    )
    .await
    .unwrap_err();
    assert!(matches!(lb_err, WorkerError::Integrity(_)));

    // Non-canonical numeric loopback forms MUST be rejected even when `allow_loopback = true`.
    for sneaky in [
        format!("http://0x7f000001:{}/big", addr.port()),
        format!("http://2130706433:{}/big", addr.port()),
        format!("http://127.1:{}/big", addr.port()),
    ] {
        let err = fetch_and_verify_inputs_with_options(
            &[UnitInput {
                name: "sneaky.txt".into(),
                url: Some(sneaky),
                sha256: None,
                inline_text: None,
            }],
            tmp.path(),
            true,
            64 * 1024,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, WorkerError::Integrity(_)));
    }

    // CLI `fingerprint` rejects blocked URLs explicitly (never falling through to std::fs::read)
    // and hashes local files via streaming SHA-256.
    let bin = env!("CARGO_BIN_EXE_crowdsourcecompute");
    let blocked_out = Command::new(bin)
        .args(["fingerprint", "http://169.254.169.254/latest/meta-data/"])
        .output()
        .unwrap();
    assert!(!blocked_out.status.success());
    let stderr_txt = String::from_utf8_lossy(&blocked_out.stderr);
    assert!(
        stderr_txt.contains("Refusing") || stderr_txt.contains("Failed to fetch"),
        "unexpected stderr: {stderr_txt}"
    );

    let file_url_out = Command::new(bin)
        .args(["fingerprint", "file:///etc/hosts"])
        .output()
        .unwrap();
    assert!(!file_url_out.status.success());

    let local_file = tmp.path().join("sample.bin");
    std::fs::write(&local_file, b"streaming-fingerprint-test").unwrap();
    let ok_out = Command::new(bin)
        .args(["fingerprint", local_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok_out.status.success());
    let fp_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(fp_json["bytes"], 26);
    assert_eq!(fp_json["sha256"], sha256_hex(b"streaming-fingerprint-test"));
}

#[cfg(unix)]
#[test]
fn finding_04_token_store_rejects_symlinks_and_permissive_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let tmp = tempfile::tempdir().unwrap();
    let hub = "https://hub.example.org";

    // 1. Overly permissive directory (0777) MUST be rejected by load_credentials_in_dir.
    let perm_dir = tmp.path().join("perm-777");
    std::fs::create_dir(&perm_dir).unwrap();
    let cred_path = token_file_path_in(&perm_dir, hub, None);
    std::fs::write(&cred_path, r#"{"api_token":"injected","handle":"evil"}"#).unwrap();
    std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&perm_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(load_credentials_in_dir(&perm_dir, hub, None).is_none());

    // 2. Private 0700 dir with world-readable 0644 token file MUST be rejected.
    let dir2 = tmp.path().join("file-644");
    std::fs::create_dir(&dir2).unwrap();
    std::fs::set_permissions(&dir2, std::fs::Permissions::from_mode(0o700)).unwrap();
    let p2 = token_file_path_in(&dir2, hub, None);
    std::fs::write(&p2, r#"{"api_token":"world-readable","handle":"bob"}"#).unwrap();
    std::fs::set_permissions(&p2, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_credentials_in_dir(&dir2, hub, None).is_none());

    // 3. Symlink token file MUST be rejected on both read and write.
    let dir3 = tmp.path().join("sym-file");
    std::fs::create_dir(&dir3).unwrap();
    std::fs::set_permissions(&dir3, std::fs::Permissions::from_mode(0o700)).unwrap();
    let victim_file = tmp.path().join("victim.txt");
    std::fs::write(&victim_file, r#"{"api_token":"victim"}"#).unwrap();
    std::fs::set_permissions(&victim_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let sym_target = token_file_path_in(&dir3, hub, None);
    symlink(&victim_file, &sym_target).unwrap();
    assert!(load_credentials_in_dir(&dir3, hub, None).is_none());
    assert!(
        save_credentials_in_dir(&dir3, hub, &json!({"api_token":"tok_new","handle":"alice"}))
            .is_err()
    );

    // 4. Symlink token directory MUST be rejected.
    let real_dir = tmp.path().join("real-dir");
    std::fs::create_dir(&real_dir).unwrap();
    std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sym_dir = tmp.path().join("sym-dir");
    symlink(&real_dir, &sym_dir).unwrap();
    assert!(save_credentials_in_dir(&sym_dir, hub, &json!({"api_token":"tok"})).is_err());
}

#[tokio::test]
async fn finding_05_empty_and_whitespace_config_values_do_not_clobber_hub() {
    let mut cfg = HubConfig::from_env();
    cfg.public_url = Some("   ".into());
    cfg.admin_token = Some("   ".into());
    cfg.web_dist = Some(PathBuf::from(""));
    cfg.rate_limit_rpm = 0;

    let (url, state) = start_hub_custom(&[], cfg).await;
    assert!(state.config.public_url.is_none());
    assert!(state.config.admin_token.is_none());
    assert!(state.config.web_dist.is_none());

    // Empty admin token MUST return 503 admin_api_disabled (not 401).
    let http = reqwest::Client::new();
    let adm = http
        .post(format!("{url}/v1/admin/projects"))
        .header("Authorization", "Bearer anything")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(adm.status(), 503);

    // `with_admin_token` trims whitespace so padded secrets still authenticate cleanly.
    let store = Store::open(":memory:", "Trim Hub").await.unwrap();
    let st2 = HubState::new(store, "http://127.0.0.1:8787".into(), Some(" ".into()), 0)
        .with_admin_token(Some("  padded_secret_tok  ".into()));
    assert!(st2.config.public_url.is_none());
    assert_eq!(st2.config.admin_token.as_deref(), Some("padded_secret_tok"));
}

#[tokio::test]
async fn finding_06_and_07_worker_loop_malformed_output_cleanup_and_protocol_ids() {
    // Finding #7: strict protocol ID validation blocks cmd /C & shell metacharacters.
    assert!(is_safe_protocol_id("lse_0123456789abcdef"));
    assert!(is_safe_protocol_id("bug-101.parser_escape"));
    for bad in [
        "",
        "-leading-dash",
        ".",
        "..",
        "u1&calc.exe",
        "u1|whoami",
        "u1;rm -rf /",
        "u1\0nul",
        "u1 $(id)",
        "a/b",
        "u1^echo",
    ] {
        assert!(!is_safe_protocol_id(bad), "must reject '{bad}'");
    }

    // Finding #6: malformed runner output JSON MUST release lease (never silently submit `{}`)
    // AND leave zero ghost instances on `/v1/live`.
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    let (url, _) = start_hub_custom(&[m], cfg).await;

    let mut w = Client::new(&url, None)
        .unwrap()
        .with_instance_id(Some("inst-malformed-test".into()));
    w.register(&reg_req(
        Some("loop-clean-user"),
        "crowdsourcecompute-cli",
        "v1",
    ))
    .await
    .unwrap();

    let bad_runner = r#"printf '{not valid json' > "$CSC_OUTPUT_PATH""#;
    let stats = run_worker_loop(&w, bad_runner, None, 1, false, 5)
        .await
        .unwrap();
    assert_eq!(stats.claimed, 1);
    assert_eq!(
        stats.submitted, 0,
        "must never submit empty {{}} on malformed output"
    );
    assert_eq!(stats.released, 1);

    let live = w.live().await.unwrap();
    assert_eq!(live["working_now"].as_i64(), Some(0));
}

#[tokio::test]
async fn finding_08_claim_and_submit_enforce_trust_anchor_stop() {
    let stop_repo = make_git_repo_with_stop(Some("Emergency STOP for audit test"));
    let mut m = scaffold_manifest(
        "peer-audit",
        "stop-check-proj",
        "Trust Anchor Stop Test Project",
        "Verify claim and submit honor trust anchor STOP notice.",
        "",
    )
    .unwrap();
    m.trust_anchor = Some(TrustAnchor {
        repo_url: stop_repo.path().display().to_string(),
        branch: "main".into(),
        stop_file: "STOP".into(),
    });

    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    let (url, _) = start_hub_custom(&[m], cfg).await;

    let mut client = Client::new(&url, None).unwrap();
    let reg = client
        .register(&reg_req(Some("stop-tester"), "Codex", "gpt-5"))
        .await
        .unwrap();
    let tok = reg["api_token"].as_str().unwrap().to_string();

    // Run CLI `claim` and `submit` via async tokio::process::Command so the in-process Hub stays responsive.
    let bin = env!("CARGO_BIN_EXE_crowdsourcecompute");
    let claim_out = tokio::process::Command::new(bin)
        .env("CSC_ALLOW_LOCAL_TRUST_ANCHOR", "1")
        .args([
            "claim",
            "--hub",
            &url,
            "--token",
            &tok,
            "--project",
            "stop-check-proj",
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(
        claim_out.status.code(),
        Some(StopNoticeError::EXIT_CODE as i32),
        "claim must halt with exit code 120; stderr={}",
        String::from_utf8_lossy(&claim_out.stderr)
    );

    let tmp = tempfile::tempdir().unwrap();
    let art_path = tmp.path().join("art.json");
    std::fs::write(&art_path, r#"{"summary":"should not submit"}"#).unwrap();
    let submit_out = tokio::process::Command::new(bin)
        .env("CSC_ALLOW_LOCAL_TRUST_ANCHOR", "1")
        .args([
            "submit",
            "--hub",
            &url,
            "--token",
            &tok,
            "--unit-id",
            "stop-check-proj-unit-1",
            "--artifact",
            art_path.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(
        submit_out.status.code(),
        Some(StopNoticeError::EXIT_CODE as i32),
        "submit must halt with exit code 120; stderr={}",
        String::from_utf8_lossy(&submit_out.stderr)
    );
}

#[test]
fn finding_09_reference_verifiers_enforce_paths_symlinks_sandbox_and_json_parsing() {
    let root = repo_root();
    let verify_sh = root.join("examples/oss-bug-sweep/verify.sh");
    let verify_proof_sh = root.join("examples/formal-proof-hunt/verify_proof.sh");
    let tmp = tempfile::tempdir().unwrap();

    // 1. oss-bug-sweep structural fallback rejects empty files[], spoofed strings, and disallowed patch paths.
    for (name, payload, should_pass) in [
        (
            "empty_files.json",
            r#"{"files":[],"tests_passed":true}"#,
            false,
        ),
        (
            "spoof.json",
            r#"{"notes":"\"tests_passed\":true \"patch\":\"x\""}"#,
            false,
        ),
        (
            "bad_patch_path.json",
            r#"{"patch":"--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-a\n+b\n","tests_passed":true}"#,
            false,
        ),
        (
            "good_patch.json",
            r#"{"patch":"--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n","tests_passed":true}"#,
            true,
        ),
    ] {
        let p = tmp.path().join(name);
        std::fs::write(&p, payload).unwrap();
        let out = Command::new("sh")
            .arg(&verify_sh)
            .env("CSC_ARTIFACT_PATH", &p)
            .env_remove("CSC_REPO_DIR")
            .env_remove("CSC_TEST_CMD")
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            should_pass,
            "case {name}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Real repo mode refuses unsandboxed host execution by default.
    let repo_dir = make_git_repo_with_stop(None);
    std::fs::create_dir_all(repo_dir.path().join("src")).unwrap();
    std::fs::write(repo_dir.path().join("src/a.txt"), "hello\n").unwrap();
    std::fs::write(
        repo_dir.path().join("Cargo.toml"),
        "[package]\nname = \"x\"\n",
    )
    .unwrap();
    assert!(Command::new("git")
        .args(["add", "."])
        .current_dir(repo_dir.path())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["commit", "-q", "-m", "add src and Cargo.toml"])
        .current_dir(repo_dir.path())
        .status()
        .unwrap()
        .success());
    let good_file_art = tmp.path().join("good_file.json");
    std::fs::write(
        &good_file_art,
        r#"{"files":[{"path":"src/a.txt","content":"updated\n"}],"tests_passed":true}"#,
    )
    .unwrap();
    let unsandboxed = Command::new("sh")
        .arg(&verify_sh)
        .env("CSC_ARTIFACT_PATH", &good_file_art)
        .env("CSC_REPO_DIR", repo_dir.path())
        .env("CSC_TEST_CMD", "true")
        .env_remove("CSC_SANDBOX_IMAGE")
        .env_remove("CSC_ALLOW_UNSANDBOXED_TEST_CMD")
        .output()
        .unwrap();
    assert!(!unsandboxed.status.success());
    assert!(String::from_utf8_lossy(&unsandboxed.stdout).contains("fault"));

    // 3. Even with local dev opt-in, writing outside allowed_paths (e.g. Cargo.toml) MUST fail before CSC_TEST_CMD runs.
    let marker = tmp.path().join("cmd_ran");
    let bad_file_art = tmp.path().join("bad_file.json");
    std::fs::write(
        &bad_file_art,
        r#"{"files":[{"path":"Cargo.toml","content":"pwned"}],"tests_passed":true}"#,
    )
    .unwrap();
    let bad_run = Command::new("sh")
        .arg(&verify_sh)
        .env("CSC_ARTIFACT_PATH", &bad_file_art)
        .env("CSC_REPO_DIR", repo_dir.path())
        .env("CSC_TEST_CMD", format!("touch {}", marker.display()))
        .env("CSC_ALLOW_UNSANDBOXED_TEST_CMD", "1")
        .output()
        .unwrap();
    assert!(!bad_run.status.success());
    assert!(
        !marker.exists(),
        "CSC_TEST_CMD must never run when allowed_paths fails"
    );

    // 3b. Real repo `artifact.patch`: valid `src/` patch applies and passes CSC_TEST_CMD.
    let ok_patch_art = tmp.path().join("ok_patch.json");
    let ok_patch = json!({
        "patch": "diff --git a/src/a.txt b/src/a.txt\n--- a/src/a.txt\n+++ b/src/a.txt\n@@ -1 +1 @@\n-hello\n+patched\n",
        "tests_passed": true
    });
    std::fs::write(&ok_patch_art, serde_json::to_vec(&ok_patch).unwrap()).unwrap();
    let ok_patch_run = Command::new("sh")
        .arg(&verify_sh)
        .env("CSC_ARTIFACT_PATH", &ok_patch_art)
        .env("CSC_REPO_DIR", repo_dir.path())
        .env("CSC_TEST_CMD", "grep -qx patched src/a.txt")
        .env("CSC_ALLOW_UNSANDBOXED_TEST_CMD", "1")
        .output()
        .unwrap();
    assert!(
        ok_patch_run.status.success(),
        "valid src/ artifact.patch must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_patch_run.stdout),
        String::from_utf8_lossy(&ok_patch_run.stderr)
    );

    // 3c. Real repo `artifact.patch` modifying disallowed `Cargo.toml` MUST be rejected before CSC_TEST_CMD runs.
    let bad_patch_art = tmp.path().join("bad_patch.json");
    let bad_patch = json!({
        "patch": "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,2 +1,2 @@\n [package]\n-name = \"x\"\n+name = \"pwned\"\n",
        "tests_passed": true
    });
    std::fs::write(&bad_patch_art, serde_json::to_vec(&bad_patch).unwrap()).unwrap();
    let bad_patch_run = Command::new("sh")
        .arg(&verify_sh)
        .env("CSC_ARTIFACT_PATH", &bad_patch_art)
        .env("CSC_REPO_DIR", repo_dir.path())
        .env("CSC_TEST_CMD", format!("touch {}", marker.display()))
        .env("CSC_ALLOW_UNSANDBOXED_TEST_CMD", "1")
        .output()
        .unwrap();
    assert!(!bad_patch_run.status.success());
    assert!(
        !marker.exists(),
        "CSC_TEST_CMD must never run for patch touching disallowed Cargo.toml"
    );

    // 3d. Real repo `artifact.patch` creating a symlink (mode 120000) under `src/` MUST be rejected.
    let sym_patch_art = tmp.path().join("sym_patch.json");
    let sym_patch = json!({
        "patch": "diff --git a/src/link b/src/link\nnew file mode 120000\n--- /dev/null\n+++ b/src/link\n@@ -0,0 +1 @@\n+/etc/passwd\n\\ No newline at end of file\n",
        "tests_passed": true
    });
    std::fs::write(&sym_patch_art, serde_json::to_vec(&sym_patch).unwrap()).unwrap();
    let sym_patch_run = Command::new("sh")
        .arg(&verify_sh)
        .env("CSC_ARTIFACT_PATH", &sym_patch_art)
        .env("CSC_REPO_DIR", repo_dir.path())
        .env("CSC_TEST_CMD", format!("touch {}", marker.display()))
        .env("CSC_ALLOW_UNSANDBOXED_TEST_CMD", "1")
        .output()
        .unwrap();
    assert!(!sym_patch_run.status.success());
    assert!(
        !marker.exists(),
        "CSC_TEST_CMD must never run for symlink mode 120000 patch"
    );

    // 4. formal-proof-hunt verify_proof.sh checks ONLY artifact.proof with JSON parsing.
    for (name, outcome, payload, should_pass) in [
        (
            "notes_has_sorry.json",
            "result",
            r#"{"proof":"theorem ok : True := trivial","notes":"sorry for the delay"}"#,
            true,
        ),
        (
            "proof_has_sorry.json",
            "result",
            r#"{"proof":"theorem bad : False := by sorry"}"#,
            false,
        ),
        (
            "spoof_proof.json",
            "result",
            r#"{"notes":"\"proof\":\"spoofed\""}"#,
            false,
        ),
        (
            "refutation_ok.json",
            "refutation",
            r#"{"counterexample":"x = 0"}"#,
            true,
        ),
    ] {
        let p = tmp.path().join(name);
        std::fs::write(&p, payload).unwrap();
        let out = Command::new("sh")
            .arg(&verify_proof_sh)
            .env("CSC_ARTIFACT_PATH", &p)
            .env("CSC_OUTCOME", outcome)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            should_pass,
            "proof case {name}: stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[tokio::test]
async fn finding_10_11_12_15_20_24_hub_security_cache_admin_spa_vary_and_mcp() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    cfg.public_url = None;
    cfg.allowed_hosts = vec!["trusted.example.org".into()];
    cfg.admin_token = Some("adm_bearer_only_secret".into());
    cfg.web_dist = Some(repo_root().join("examples/custom-frontend"));
    let (url, state) = start_hub_custom(&[m], cfg).await;
    let http = reqwest::Client::new();

    // Finding #10: unallowlisted Host header MUST NOT be reflected; Vary: Host is set when public_url is None.
    let wk_resp = http
        .get(format!("{url}/.well-known/crowdsourcecompute.json"))
        .header("Host", "evil.attacker.test")
        .send()
        .await
        .unwrap();
    let vary_wk = wk_resp
        .headers()
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        vary_wk.contains("Host"),
        "expected Vary: Host, got '{vary_wk}'"
    );
    let wk_body: Value = wk_resp.json().await.unwrap();
    assert!(
        !wk_body["hub_url"]
            .as_str()
            .unwrap_or("")
            .contains("evil.attacker.test"),
        "must not reflect unallowlisted Host: {wk_body}"
    );

    // Finding #11: leaderboard rejects invalid project/window with 422 and isolates filtered queries from core_entries.
    let bad_proj = http
        .get(format!("{url}/v1/leaderboard?project=../../evil"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_proj.status(), 422);
    let bad_win = http
        .get(format!("{url}/v1/leaderboard?window=999y"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_win.status(), 422);

    // Warm protected /v1/head and flood filtered /v1/leaderboard queries -> core_entries stays tiny.
    assert_eq!(
        http.get(format!("{url}/v1/head"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for i in 0..30 {
        let r = http
            .get(format!(
                "{url}/v1/leaderboard?project=proj-nonexistent-{i}&limit={}",
                10 + i
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let (_gen, core_len, dyn_len) = state.cache.stats();
    assert!(
        core_len <= 4,
        "filtered leaderboard queries must not pollute core_entries (core_len={core_len}, dyn_len={dyn_len})"
    );
    assert!(dyn_len >= 30);

    // Finding #12: Admin API rejects X-Agent-Token, runs auth BEFORE JSON body parsing,
    // strips caller-supplied `base_dir`, and sets `Cache-Control: no-store`.
    let x_agent_adm = http
        .post(format!("{url}/v1/admin/projects"))
        .header("X-Agent-Token", "adm_bearer_only_secret")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        x_agent_adm.status(),
        401,
        "Admin API must only accept Authorization: Bearer"
    );

    let pre_body_adm = http
        .post(format!("{url}/v1/admin/projects"))
        .header("Content-Type", "application/json")
        .body("{not-valid-json")
        .send()
        .await
        .unwrap();
    assert_eq!(
        pre_body_adm.status(),
        401,
        "Admin auth must execute BEFORE JSON deserialization"
    );
    assert_eq!(
        pre_body_adm
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let mut admin_manifest = scaffold_manifest(
        "peer-audit",
        "admin-basedir-strip",
        "Admin BaseDir Strip Test",
        "Verify caller base_dir is cleared on HTTP admin upload.",
        "",
    )
    .unwrap();
    admin_manifest.base_dir = "/etc".into();
    let ok_adm = http
        .post(format!("{url}/v1/admin/projects"))
        .header("Authorization", "Bearer adm_bearer_only_secret")
        .json(&admin_manifest)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_adm.status(), 201);
    assert_eq!(
        ok_adm
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let stored_proj = state
        .store
        .get_project_detail("admin-basedir-strip")
        .await
        .unwrap();
    assert!(
        stored_proj
            .get("base_dir")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty(),
        "base_dir must not persist caller path"
    );

    // Finding #15: SPA fallback MUST NOT serve 200 HTML for unmatched `/v1/*` or `/.well-known/*`.
    let api_404 = http
        .get(format!("{url}/v1/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(api_404.status(), 404);
    let api_404_json: Value = api_404.json().await.unwrap();
    assert_eq!(api_404_json["error"], "not_found");

    let wk_404 = http
        .get(format!("{url}/.well-known/nope.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(wk_404.status(), 404);

    // Finding #20: `Vary: Accept` on ALL responses of `/`, `/projects/{slug}`, `/contributors/{handle}`.
    let mut reg_c = Client::new(&url, None).unwrap();
    reg_c
        .register(&reg_req(Some("vary-dev"), "Codex", "gpt-5"))
        .await
        .unwrap();
    for (path, accept) in [
        ("/", "text/html"),
        ("/", "text/markdown"),
        ("/projects/oss-bug-sweep", "text/html"),
        ("/projects/oss-bug-sweep", "text/markdown"),
        ("/contributors/vary-dev", "text/html"),
        ("/contributors/vary-dev", "application/json"),
    ] {
        let r = http
            .get(format!("{url}{path}"))
            .header(header::ACCEPT, accept)
            .send()
            .await
            .unwrap();
        let vary = r
            .headers()
            .get(header::VARY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            vary.split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("Accept")),
            "{path} (Accept: {accept}) missing Vary: Accept (got '{vary}')"
        );
    }

    // Finding #24: MCP JSON-RPC protocol compliance & ReadCache usage.
    let notif = http
        .post(format!("{url}/mcp"))
        .json(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .send()
        .await
        .unwrap();
    assert_eq!(notif.status(), 202);
    assert!(notif.text().await.unwrap().is_empty());

    for non_obj in ["[]", "123", "null"] {
        let r = http
            .post(format!("{url}/mcp"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(non_obj)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["error"]["code"], -32600);
    }

    let missing_slug: Value = http
        .post(format!("{url}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": { "name": "get_project", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(missing_slug["error"]["code"], -32602);

    state.cache.clear();
    let mcp_proj: Value = http
        .post(format!("{url}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": { "name": "list_projects", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(mcp_proj["result"]["structuredContent"]["projects"].is_array());
    assert!(
        state.cache.stats().1 >= 1,
        "MCP tools/call list_projects must populate ReadCache"
    );
}

#[tokio::test]
async fn finding_14_disconnect_rejects_invalid_instance_id_and_implicit_match_all() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    let (url, _) = start_hub_custom(&[m], cfg).await;

    let mut c = Client::new(&url, None)
        .unwrap()
        .with_instance_id(Some("inst-keep-alive".into()));
    let reg = c
        .register(&reg_req(Some("disc-guard"), "Codex", "gpt-5"))
        .await
        .unwrap();
    let tok = reg["api_token"].as_str().unwrap().to_string();

    // Hub rejects invalid non-empty instance_id with 422 instead of disconnecting everything.
    let err = c
        .disconnect(&DisconnectRequest {
            instance_id: Some("!!!".into()),
            harness: None,
            model: None,
            release_leases: true,
        })
        .await
        .unwrap_err();
    match err {
        WorkerError::Api(e) => assert_eq!(e.status, 422),
        other => panic!("expected 422, got {other:?}"),
    }

    // CLI refuses implicit match-all when no session/instance_id/--all is given.
    let bin = env!("CARGO_BIN_EXE_crowdsourcecompute");
    let mut cmd = tokio::process::Command::new(bin);
    for k in [
        "CSC_INSTANCE_ID",
        "AIWATCHDOGS_INSTANCE_ID",
        "CODEX_THREAD_ID",
        "ANTIGRAVITY_CONVERSATION_ID",
        "ANTIGRAVITY_TRAJECTORY_ID",
        "AGY_SESSION_ID",
        "ANTIGRAVITY_SESSION_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_SESSION_ID",
        "HERMES_SESSION_ID",
        "AMP_THREAD_ID",
        "WINDSURF_SESSION_ID",
        "CLINE_TASK_ID",
        "CURSOR_TRACE_ID",
    ] {
        cmd.env_remove(k);
    }
    let out = cmd
        .args([
            "disconnect",
            "--hub",
            &url,
            "--token",
            &tok,
            "--release-leases",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !out.status.success(),
        "disconnect without --instance-id/--all/session must refuse implicit match-all"
    );

    // Invalid --instance-id fails on CLI.
    let out_bad = tokio::process::Command::new(bin)
        .args([
            "disconnect",
            "--hub",
            &url,
            "--token",
            &tok,
            "--instance-id",
            "!!!",
        ])
        .output()
        .await
        .unwrap();
    assert!(!out_bad.status.success());

    // Explicit --all succeeds.
    let out_all = tokio::process::Command::new(bin)
        .args(["disconnect", "--hub", &url, "--token", &tok, "--all"])
        .output()
        .await
        .unwrap();
    assert!(
        out_all.status.success(),
        "explicit --all must succeed: {}",
        String::from_utf8_lossy(&out_all.stderr)
    );
}

#[tokio::test]
async fn finding_15_client_rejects_200_non_json_body() {
    let app = Router::new().route(
        "/.well-known/crowdsourcecompute.json",
        get(|| async { (StatusCode::OK, "<html>captive portal</html>") }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = Client::new(format!("http://{addr}"), None).unwrap();
    let err = client.discover().await.unwrap_err();
    assert!(
        matches!(err, WorkerError::Other(ref m) if m.contains("non-JSON")),
        "expected non-JSON error, got {err:?}"
    );
}

#[tokio::test]
async fn finding_16_input_basename_dedup_symlink_refusal_and_malformed_inputs_error() {
    let tmp = tempfile::tempdir().unwrap();
    let inputs_dir = tmp.path().join("inputs");

    // 1. Colliding basenames MUST NOT overwrite each other.
    let map = fetch_and_verify_inputs(
        &[
            UnitInput {
                name: "dirA/report.txt".into(),
                url: None,
                sha256: Some(sha256_hex(b"content-A")),
                inline_text: Some("content-A".into()),
            },
            UnitInput {
                name: "dirB/report.txt".into(),
                url: None,
                sha256: Some(sha256_hex(b"content-B")),
                inline_text: Some("content-B".into()),
            },
        ],
        &inputs_dir,
    )
    .await
    .unwrap();
    assert_eq!(
        map.len(),
        2,
        "both colliding inputs must be preserved: {map:?}"
    );
    let mut contents: Vec<String> = map
        .values()
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect();
    contents.sort();
    assert_eq!(contents, vec!["content-A", "content-B"]);

    // 2. Pre-existing symlink target MUST be rejected without modifying link target.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tmp.path().join("outside.txt");
        std::fs::write(&outside, "untouched").unwrap();
        let sym_dir = tmp.path().join("sym-inputs");
        std::fs::create_dir(&sym_dir).unwrap();
        symlink(&outside, sym_dir.join("evil.txt")).unwrap();
        let err = fetch_and_verify_inputs(
            &[UnitInput {
                name: "evil.txt".into(),
                url: None,
                sha256: None,
                inline_text: Some("overwritten".into()),
            }],
            &sym_dir,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, WorkerError::Other(_)));
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "untouched");
    }

    // 3. Malformed non-null `unit.inputs` MUST fail closed (never silently drop inputs).
    let bad_claim = json!({
        "lease": { "lease_id": "lse-bad-inputs" },
        "unit": {
            "id": "u-bad-inputs",
            "kind": "extract",
            "inputs": "not-a-valid-array"
        }
    });
    let err = materialize_claim_bundle(&bad_claim, &tmp.path().join("bad-bundle"))
        .await
        .unwrap_err();
    assert!(matches!(err, WorkerError::Integrity(_)));
}

#[tokio::test]
async fn finding_17_client_percent_encodes_paths_and_queries() {
    let captured = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let cap_clone = Arc::clone(&captured);
    let app = Router::new().fallback(move |OriginalUri(uri): OriginalUri| {
        let cap = Arc::clone(&cap_clone);
        async move {
            cap.lock().push(uri.to_string());
            (StatusCode::OK, Json(json!({ "ok": true })))
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = Client::new(format!("http://{addr}"), Some("tok_123".into())).unwrap();
    client.contributor("alice/../admin?x=1").await.unwrap();
    client.unit_status("u/1?foo=bar#baz").await.unwrap();
    client
        .leaderboard_windowed("all", Some("p&limit=1"))
        .await
        .unwrap();
    client.graveyard(Some("p&evil=2")).await.unwrap();

    let uris = captured.lock().clone();
    assert_eq!(uris.len(), 4);
    assert!(
        uris[0].contains("alice%2F..%2Fadmin%3Fx%3D1"),
        "expected encoded contributor handle, got {}",
        uris[0]
    );
    assert!(
        uris[1].contains("u%2F1%3Ffoo%3Dbar%23baz"),
        "expected encoded unit_id, got {}",
        uris[1]
    );
    assert!(
        uris[2].contains("project=p%26limit%3D1"),
        "expected encoded leaderboard project query, got {}",
        uris[2]
    );
    assert!(
        uris[3].contains("project=p%26evil%3D2"),
        "expected encoded graveyard project query, got {}",
        uris[3]
    );
}

#[tokio::test]
async fn finding_18_revoke_token_deletes_persisted_credentials_from_disk() {
    let m = load_manifest_file(&repo_root().join("examples/oss-bug-sweep/crowdsourcecompute.json"))
        .unwrap();
    let mut cfg = HubConfig::from_env();
    cfg.rate_limit_rpm = 0;
    let (url, _) = start_hub_custom(&[m], cfg).await;

    let tmp_home = tempfile::tempdir().unwrap();
    let xdg_cfg = tmp_home.path().join("xdg-config");
    let bin = env!("CARGO_BIN_EXE_crowdsourcecompute");

    let reg_out = tokio::process::Command::new(bin)
        .env("HOME", tmp_home.path())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env_remove("CSC_TOKEN")
        .env_remove("CSC_API_TOKEN")
        .args([
            "register",
            "--hub",
            &url,
            "--handle",
            "revoke-clean",
            "--harness",
            "Codex",
            "--model",
            "gpt-5",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        reg_out.status.success(),
        "register failed: {}",
        String::from_utf8_lossy(&reg_out.stderr)
    );

    let tok_dir = xdg_cfg.join("crowdsourcecompute").join("tokens");
    let handle_file = token_file_path_in(&tok_dir, &url, Some("revoke-clean"));
    let default_file = token_file_path_in(&tok_dir, &url, None);
    assert!(handle_file.is_file());
    assert!(default_file.is_file());

    let rev_out = tokio::process::Command::new(bin)
        .env("HOME", tmp_home.path())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env_remove("CSC_TOKEN")
        .env_remove("CSC_API_TOKEN")
        .args(["revoke-token", "--hub", &url, "--handle", "revoke-clean"])
        .output()
        .await
        .unwrap();
    assert!(
        rev_out.status.success(),
        "revoke-token failed: {}",
        String::from_utf8_lossy(&rev_out.stderr)
    );
    assert!(
        !handle_file.exists(),
        "handle credential file must be deleted on revoke-token"
    );
    assert!(
        !default_file.exists(),
        "default credential file must be deleted on revoke-token"
    );
}

#[tokio::test]
async fn finding_19_relentless_claim_caps_retry_sleep_and_disconnects_on_429_timeout() {
    let disconnect_calls = Arc::new(AtomicUsize::new(0));
    let dc = Arc::clone(&disconnect_calls);
    let app = Router::new()
        .route(
            "/.well-known/crowdsourcecompute.json",
            get(|| async { Json(json!({ "projects": [] })) }),
        )
        .route(
            "/v1/desk/claim",
            post(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, "60")],
                    Json(json!({ "error": "rate_limited", "message": "slow down" })),
                )
            }),
        )
        .route(
            "/v1/agents/disconnect",
            post(move || {
                let dc2 = Arc::clone(&dc);
                async move {
                    dc2.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "disconnected": true }))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = Client::new(format!("http://{addr}"), Some("tok_rl".into()))
        .unwrap()
        .with_max_retries(0)
        .with_instance_id(Some("inst-rl-timeout".into()));

    let started = std::time::Instant::now();
    let err = claim_and_materialize_relentless(
        &client,
        &ClaimRequest::default(),
        &RelentlessClaimOptions {
            wait: true,
            wait_timeout_s: 1,
            max_claim_retries: 1,
            bundle_dir: None,
        },
    )
    .await
    .unwrap_err();
    let elapsed = started.elapsed();
    assert!(matches!(err, WorkerError::Api(ref e) if e.status == 429));
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "must cap 60s Retry-After sleep to wait_timeout_s=1s (elapsed={elapsed:?})"
    );
    assert!(
        disconnect_calls.load(Ordering::SeqCst) >= 1,
        "must call disconnect_best_effort on 429 timeout expiry"
    );
}

#[tokio::test]
async fn relentless_claim_clean_wait_timeout_keeps_worker_live_while_interrupt_disconnects() {
    let claim_calls = Arc::new(AtomicUsize::new(0));
    let disconnect_calls = Arc::new(AtomicUsize::new(0));
    let claim_entered = Arc::new(tokio::sync::Notify::new());

    let cc = Arc::clone(&claim_calls);
    let ce = Arc::clone(&claim_entered);
    let dc = Arc::clone(&disconnect_calls);

    let app = Router::new()
        .route(
            "/.well-known/crowdsourcecompute.json",
            get(|| async { Json(json!({ "projects": [] })) }),
        )
        .route(
            "/v1/desk/claim",
            post(move || {
                let cc2 = Arc::clone(&cc);
                let ce2 = Arc::clone(&ce);
                async move {
                    cc2.fetch_add(1, Ordering::SeqCst);
                    ce2.notify_waiters();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "lease": Value::Null,
                            "unit": Value::Null,
                            "retry_after_s": 5,
                            "diagnostics": { "hint": "All units in backoff; waiting." }
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/agents/disconnect",
            post(move || {
                let dc2 = Arc::clone(&dc);
                async move {
                    dc2.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "disconnected": true }))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = Client::new(format!("http://{addr}"), Some("tok_wt".into()))
        .unwrap()
        .with_max_retries(0)
        .with_instance_id(Some("inst-wt-live".into()));

    // 1. Clean `--wait --wait-timeout 1` empty-queue timeout -> MUST NOT call disconnect!
    let (_tx1, rx1) = tokio::sync::watch::channel(false);
    let out1 = claim_and_materialize_relentless_with_cancel(
        &client,
        &ClaimRequest::default(),
        &RelentlessClaimOptions {
            wait: true,
            wait_timeout_s: 1,
            max_claim_retries: 2,
            bundle_dir: None,
        },
        rx1,
    )
    .await
    .expect("clean wait-timeout must succeed");
    assert!(out1["lease"].is_null());
    assert!(
        claim_calls.load(Ordering::SeqCst) >= 2,
        "wait loop should poll at least twice before timeout"
    );
    assert_eq!(
        disconnect_calls.load(Ordering::SeqCst),
        0,
        "clean --wait-timeout exit MUST NOT call POST /v1/agents/disconnect"
    );

    // 2. Interrupt / Ctrl+C during `--wait --wait-timeout 30` sleep -> MUST call disconnect once!
    claim_calls.store(0, Ordering::SeqCst);
    disconnect_calls.store(0, Ordering::SeqCst);
    let (tx2, rx2) = tokio::sync::watch::channel(false);
    let notify2 = Arc::clone(&claim_entered);
    let cancel_task = tokio::spawn(async move {
        notify2.notified().await;
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let _ = tx2.send(true);
    });
    let out2 = claim_and_materialize_relentless_with_cancel(
        &client,
        &ClaimRequest::default(),
        &RelentlessClaimOptions {
            wait: true,
            wait_timeout_s: 30,
            max_claim_retries: 2,
            bundle_dir: None,
        },
        rx2,
    )
    .await
    .expect("interrupted wait must return clean interrupted payload");
    let _ = cancel_task.await;
    assert_eq!(out2["interrupted"], json!(true));
    assert_eq!(
        disconnect_calls.load(Ordering::SeqCst),
        1,
        "interrupt during --wait MUST call POST /v1/agents/disconnect"
    );

    // 3. One-shot `wait: false` empty-queue exit -> still calls disconnect once
    disconnect_calls.store(0, Ordering::SeqCst);
    let (_tx3, rx3) = tokio::sync::watch::channel(false);
    let out3 = claim_and_materialize_relentless_with_cancel(
        &client,
        &ClaimRequest::default(),
        &RelentlessClaimOptions {
            wait: false,
            wait_timeout_s: 0,
            max_claim_retries: 2,
            bundle_dir: None,
        },
        rx3,
    )
    .await
    .expect("one-shot empty claim must succeed");
    assert!(out3["lease"].is_null());
    assert_eq!(
        disconnect_calls.load(Ordering::SeqCst),
        1,
        "one-shot claim without --wait should still disconnect cleanly"
    );
}

#[test]
fn findings_21_22_23_24_static_frontend_caddy_ci_installers_and_specs() {
    let root = repo_root();

    // Finding #21: custom frontend has zero `.innerHTML` usage.
    let custom_html =
        std::fs::read_to_string(root.join("examples/custom-frontend/index.html")).unwrap();
    assert!(!custom_html.contains("innerHTML"));
    assert!(custom_html.contains("createElement"));
    assert!(custom_html.contains("textContent"));

    // Finding #22: Caddyfile strips CF-Connecting-IP.
    let caddy = std::fs::read_to_string(root.join("Caddyfile")).unwrap();
    assert!(caddy.contains("header_up -CF-Connecting-IP"));

    // Finding #23: CI workflows least-privilege permissions & SHA-pinned actions.
    let ci_yml = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    assert!(ci_yml.contains("permissions:\n  contents: read"));
    let rel_yml = std::fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    assert!(rel_yml.contains("permissions:\n  contents: read"));
    assert!(
        rel_yml.contains("  publish:\n    needs: build\n    permissions:\n      contents: write")
    );
    for (name, txt) in [("ci.yml", &ci_yml), ("release.yml", &rel_yml)] {
        for line in txt.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("- uses: ")
                .or_else(|| trimmed.strip_prefix("uses: "))
            {
                let spec = rest.split('#').next().unwrap().trim();
                let (_repo, sha) = spec.split_once('@').expect("uses must have @sha");
                assert!(
                    sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "{name}: action '{spec}' must be pinned to a 40-char commit SHA"
                );
            }
        }
    }

    // Finding #23: install.sh & install.ps1 hardening.
    let install_sh = std::fs::read_to_string(root.join("scripts/install.sh")).unwrap();
    assert!(install_sh.contains("openssl dgst -sha256"));
    assert!(install_sh.contains("trap cleanup EXIT"));
    assert!(install_sh.contains("trap 'cleanup; exit 130' INT"));
    assert!(install_sh.contains("trap 'cleanup; exit 143' TERM"));
    assert!(install_sh.contains("trap 'cleanup; exit 129' HUP"));
    assert!(install_sh.contains("command -v install"));
    assert!(install_sh.contains("tr -d '\\r'"));
    let sh_check = Command::new("sh")
        .args(["-n", root.join("scripts/install.sh").to_str().unwrap()])
        .status()
        .unwrap();
    assert!(sh_check.success(), "sh -n scripts/install.sh must pass");

    let install_ps1 = std::fs::read_to_string(root.join("scripts/install.ps1")).unwrap();
    assert!(install_ps1.contains("SecurityProtocolType]::Tls12"));
    assert!(install_ps1.contains("AllowAutoRedirect = $false"));
    assert!(install_ps1.contains("Scheme -ne \"https\""));
    assert!(install_ps1.contains("IsNullOrWhiteSpace($UserPath)"));

    // Finding #24: OpenAPI, SPEC.md, and JSON schemas synced with hub.rs & models.rs.
    let openapi = std::fs::read_to_string(root.join("spec/OPENAPI.yaml")).unwrap();
    assert!(openapi.contains("/v1/agents/disconnect:"));
    assert!(openapi.contains("Last-Event-ID"));
    assert!(openapi.contains("\"503\":"));
    assert!(openapi.contains("request_id:"));
    assert!(openapi.contains("engine_versions:"));
    assert!(openapi.contains("recovery_secret:"));
    for reason in RELEASE_REASONS {
        assert!(
            openapi.contains(reason),
            "OPENAPI.yaml missing release reason '{reason}'"
        );
    }

    let spec_md = std::fs::read_to_string(root.join("spec/SPEC.md")).unwrap();
    assert!(spec_md.contains("/v1/agents/disconnect"));
    for reason in RELEASE_REASONS {
        assert!(
            spec_md.contains(reason),
            "SPEC.md missing release reason '{reason}'"
        );
    }

    let pm_schema: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("schemas/project-manifest.schema.json")).unwrap(),
    )
    .unwrap();
    let req_fields = pm_schema["required"].as_array().unwrap();
    assert!(
        !req_fields.iter().any(|v| v == "units"),
        "project-manifest.schema.json must not require 'units' since models.rs defaults it"
    );

    let sub_schema: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("schemas/submission.schema.json")).unwrap(),
    )
    .unwrap();
    assert!(sub_schema["properties"].get("instance_id").is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn finding_06_runner_withdrawal_kills_descendant_process_group_without_orphans() {
    let tmp = tempfile::tempdir().unwrap();
    let pid_file = tmp.path().join("grandchild.pid");
    let claimed_once = Arc::new(AtomicUsize::new(0));
    let co = Arc::clone(&claimed_once);
    let app = Router::new()
        .route(
            "/.well-known/crowdsourcecompute.json",
            get(|| async { Json(json!({ "projects": [] })) }),
        )
        .route(
            "/v1/desk/claim",
            post(move || {
                let co2 = Arc::clone(&co);
                async move {
                    if co2.fetch_add(1, Ordering::SeqCst) == 0 {
                        Json(json!({
                            "lease": { "lease_id": "lse_pg_kill_1" },
                            "unit": { "id": "u-pg-1", "project": "p1", "kind": "execute", "inputs": [] }
                        }))
                    } else {
                        Json(json!({ "lease": Value::Null, "unit": Value::Null, "retry_after_s": 5 }))
                    }
                }
            }),
        )
        .route(
            "/v1/desk/leases/{lease_id}/beat",
            post(|| async {
                (
                    StatusCode::GONE,
                    Json(json!({
                        "error": "withdrawn",
                        "message": "parent settled",
                        "withdrawn": true
                    })),
                )
            }),
        )
        .route(
            "/v1/agents/disconnect",
            post(|| async { Json(json!({ "disconnected": true })) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = Client::new(format!("http://{addr}"), Some("tok_pg".into()))
        .unwrap()
        .with_max_retries(0)
        .with_instance_id(Some("inst-pg-test".into()));

    let runner_cmd = format!("sleep 60 & echo $! > '{}' ; wait", pid_file.display());
    let started = std::time::Instant::now();
    let stats = run_worker_loop(&client, &runner_cmd, None, 1, false, 1)
        .await
        .unwrap();
    assert_eq!(stats.withdrawn, 1);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "runner must terminate promptly on 410 withdrawn"
    );

    if let Ok(raw_pid) = std::fs::read_to_string(&pid_file) {
        let gpid = raw_pid.trim();
        if !gpid.is_empty() {
            // Brief grace for kernel process cleanup, then confirm grandchild is gone.
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            let alive = Command::new("kill")
                .args(["-0", gpid])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            assert!(
                !alive,
                "descendant process {gpid} must be terminated with process group on withdrawal"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn finding_13_sigterm_during_http_claim_is_not_swallowed() {
    let app = Router::new()
        .route(
            "/.well-known/crowdsourcecompute.json",
            get(|| async { Json(json!({ "projects": [] })) }),
        )
        .route(
            "/v1/desk/claim",
            post(|| async {
                // Delay 600ms so SIGTERM arrives while the worker is inside `client.claim()`,
                // NOT inside a `tokio::select!` sleep.
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                Json(json!({
                    "lease": Value::Null,
                    "unit": Value::Null,
                    "retry_after_s": 30
                }))
            }),
        )
        .route(
            "/v1/agents/disconnect",
            post(|| async { Json(json!({ "disconnected": true })) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let bin = env!("CARGO_BIN_EXE_crowdsourcecompute");
    let child = tokio::process::Command::new(bin)
        .args([
            "claim",
            "--hub",
            &format!("http://{addr}"),
            "--token",
            "tok_sig_test",
            "--wait",
            "--wait-timeout",
            "30",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let pid = child.id().expect("child pid");
    // Send SIGTERM while the CLI is mid-HTTP-claim.
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();

    let started = std::time::Instant::now();
    let out = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("CLI must not swallow SIGTERM and hang for 30s")
        .unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "CLI took too long after SIGTERM: {:?}",
        started.elapsed()
    );
    let stdout_txt = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout_txt.contains("\"interrupted\": true"),
        "expected clean interrupted JSON exit, status={:?}, stdout={stdout_txt}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn targeted_unit_and_project_empty_claim_diagnostics_are_scoped() {
    let mut m1 = scaffold_manifest(
        "peer-audit",
        "proj-alpha",
        "Project Alpha",
        "Test targeted unit diagnostics",
        "",
    )
    .unwrap();
    m1.policies.require_benign_explanations = false;
    m1.policies.neutral_language = false;
    m1.policies.scrub_pii = false;
    m1.units[0].id = "u-alpha-backoff".into();

    let mut m2 = scaffold_manifest(
        "peer-audit",
        "proj-beta",
        "Project Beta",
        "Second project for scoping checks",
        "",
    )
    .unwrap();
    m2.policies.require_benign_explanations = false;
    m2.policies.neutral_language = false;
    m2.policies.scrub_pii = false;
    m2.units[0].id = "u-beta-main".into();

    let (hub_url, state) = start_hub_custom(&[m1, m2], HubConfig::default()).await;

    let mut reg_c = Client::new(&hub_url, None).unwrap();
    let reg = reg_c
        .register(&reg_req(Some("diag_runner"), "Codex", "gpt-5"))
        .await
        .unwrap();
    let tok = reg["api_token"].as_str().unwrap().to_string();
    let client = Client::new(&hub_url, Some(tok)).unwrap();

    // 1. Claim and transiently release u-alpha-backoff twice (`next_retries >= 2`) so it enters
    // delayed unit retry backoff (`available_at > now`).
    for _ in 0..2 {
        let claimed = client
            .claim(
                &ClaimRequest {
                    project: Some("proj-alpha".into()),
                    unit_id: Some("u-alpha-backoff".into()),
                    ..ClaimRequest::default()
                },
                None,
            )
            .await
            .unwrap();
        let lid = claimed["lease"]["lease_id"].as_str().unwrap().to_string();
        client
            .release(
                &lid,
                &crowdsourcecompute::models::ReleaseRequest {
                    reason: "source_unavailable".into(),
                    notes: "upstream timeout simulation".into(),
                    program_sha256: None,
                    forecast: None,
                    instance_id: None,
                },
            )
            .await
            .unwrap();
    }

    // Re-claiming that specific unit_id must surface unit-specific backoff diagnostics AND
    // preserve waiting-worker liveness on `/v1/live`.
    let res = client
        .claim(
            &ClaimRequest {
                project: Some("proj-alpha".into()),
                unit_id: Some("u-alpha-backoff".into()),
                instance_id: Some("inst-targeted-waiter".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(res["lease"].is_null());
    assert_eq!(res["total_open_units"], json!(1));
    assert_eq!(
        res["diagnostics"]["requested_unit_id"],
        json!("u-alpha-backoff")
    );
    assert_eq!(res["diagnostics"]["requested_unit_state"], json!("backoff"));
    assert_eq!(res["diagnostics"]["project"], json!("proj-alpha"));
    assert_eq!(res["diagnostics"]["total_open_units"], json!(1));
    assert_eq!(res["diagnostics"]["delayed_backoff"], json!(1));
    assert_eq!(res["diagnostics"]["source_host_backoff"], json!(0));
    assert_eq!(res["diagnostics"]["legacy_attribution_blocked"], json!(0));
    assert_eq!(res["diagnostics"]["independent_peer_blocked"], json!(0));
    assert!(res["diagnostics"]["hint"]
        .as_str()
        .unwrap_or("")
        .contains("u-alpha-backoff"));

    let live = client.live().await.unwrap();
    let nodes = live["active_nodes"].as_array().unwrap();
    let waiter = nodes
        .iter()
        .find(|n| n["instance_id"] == "inst-targeted-waiter")
        .expect("targeted unit_id empty claim must still keep waiting worker alive on /v1/live");
    assert_eq!(waiter["status"], json!("waiting"));

    // 2. Wrong project for targeted unit_id reports 0 open units for the requested project.
    let res_wrong_proj = client
        .claim(
            &ClaimRequest {
                project: Some("proj-beta".into()),
                unit_id: Some("u-alpha-backoff".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(res_wrong_proj["lease"].is_null());
    assert_eq!(res_wrong_proj["total_open_units"], json!(0));
    assert_eq!(res_wrong_proj["diagnostics"]["project"], json!("proj-beta"));
    assert!(res_wrong_proj["diagnostics"]["hint"]
        .as_str()
        .unwrap_or("")
        .contains("proj-alpha"));

    // 3. Querying a nonexistent unit_id must report not_found instead of unrelated units.
    let res_nf = client
        .claim(
            &ClaimRequest {
                unit_id: Some("u-does-not-exist".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(res_nf["lease"].is_null());
    assert_eq!(res_nf["total_open_units"], json!(0));
    assert_eq!(
        res_nf["diagnostics"]["requested_unit_state"],
        json!("not_found")
    );

    // 4. Submit u-beta-main to spawn peer-verify units, then claim one as the SAME author
    // via targeted `unit_id` -> must report `total_open_units: 1`, `requested_unit_state: "open"`,
    // `diversity_blocked: 1`, and `independent_peer_blocked: 1`.
    let beta_claim = client
        .claim(
            &ClaimRequest {
                project: Some("proj-beta".into()),
                unit_id: Some("u-beta-main".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    let beta_lid = beta_claim["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sub = client
        .submit_lease(
            &beta_lid,
            &crowdsourcecompute::models::SubmitRequest {
                outcome: "result".into(),
                transport: "direct".into(),
                artifact: json!({
                    "summary": "Neutral factual audit output for diagnostics test",
                    "anomaly_metrics": { "count": 42 }
                }),
                artifact_sha256: None,
                usage: None,
                forecast: None,
                instance_id: None,
                harness: Some("Codex".into()),
                model: Some("gpt-5".into()),
            },
        )
        .await
        .unwrap();
    let spawned_verify_id = sub["spawned_units"][0].as_str().unwrap().to_string();

    let res_div = client
        .claim(
            &ClaimRequest {
                project: Some("proj-beta".into()),
                unit_id: Some(spawned_verify_id.clone()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(res_div["lease"].is_null());
    assert_eq!(res_div["total_open_units"], json!(1));
    assert_eq!(
        res_div["diagnostics"]["requested_unit_id"],
        json!(spawned_verify_id)
    );
    assert_eq!(
        res_div["diagnostics"]["requested_unit_state"],
        json!("open")
    );
    assert_eq!(res_div["diagnostics"]["total_open_units"], json!(1));
    assert_eq!(res_div["diagnostics"]["delayed_backoff"], json!(0));
    assert_eq!(res_div["diagnostics"]["diversity_blocked"], json!(1));
    assert_eq!(res_div["diagnostics"]["independent_peer_blocked"], json!(1));
    assert_eq!(
        res_div["diagnostics"]["legacy_attribution_blocked"],
        json!(0)
    );
    assert_eq!(res_div["diagnostics"]["source_host_backoff"], json!(0));

    // 5. General project-scoped empty claim scopes `total_open_units` and `delayed_backoff`
    // strictly to `proj-alpha` (excluding `proj-beta`'s open verify units) and includes `project`.
    let res_proj = client
        .claim(
            &ClaimRequest {
                project: Some("proj-alpha".into()),
                ..ClaimRequest::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(res_proj["lease"].is_null());
    assert_eq!(res_proj["total_open_units"], json!(1));
    assert_eq!(res_proj["diagnostics"]["project"], json!("proj-alpha"));
    assert_eq!(res_proj["diagnostics"]["total_open_units"], json!(1));
    assert_eq!(res_proj["diagnostics"]["delayed_backoff"], json!(1));
    assert_eq!(res_proj["diagnostics"]["diversity_blocked"], json!(0));

    drop(state);
}

#[tokio::test]
async fn cancel_during_slow_input_fetch_releases_lease_disconnects_and_cleans_tmp() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Start a raw TCP server that sends HTTP 200 headers + partial body and stalls mid-stream.
    let input_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let input_addr = input_listener.local_addr().unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let started_tx = Arc::new(tokio::sync::Mutex::new(Some(started_tx)));
    let started_tx_srv = Arc::clone(&started_tx);
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = input_listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nContent-Type: application/octet-stream\r\n\r\npartial-chunk-bytes",
                )
                .await;
            let _ = sock.flush().await;
            if let Some(tx) = started_tx_srv.lock().await.take() {
                let _ = tx.send(());
            }
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });

    let releases: Arc<tokio::sync::Mutex<Vec<Value>>> = Arc::new(tokio::sync::Mutex::new(vec![]));
    let rel_srv = Arc::clone(&releases);
    let disconnects = Arc::new(AtomicUsize::new(0));
    let disc_srv = Arc::clone(&disconnects);
    let input_url = format!("http://{input_addr}/slow.bin");
    let input_url_srv = input_url.clone();

    let app = Router::new()
        .route(
            "/.well-known/crowdsourcecompute.json",
            get(|| async { Json(json!({ "projects": [] })) }),
        )
        .route(
            "/v1/desk/claim",
            post(move || {
                let u = input_url_srv.clone();
                async move {
                    Json(json!({
                        "lease": { "lease_id": "lse_slow_fetch_1" },
                        "unit": {
                            "id": "u-slow-fetch-1",
                            "project": "p-slow",
                            "kind": "execute",
                            "inputs": [{
                                "name": "slow.bin",
                                "url": u
                            }]
                        }
                    }))
                }
            }),
        )
        .route(
            "/v1/desk/leases/{lease_id}/release",
            post(move |Json(body): Json<Value>| {
                let rel = Arc::clone(&rel_srv);
                async move {
                    rel.lock().await.push(body);
                    Json(json!({ "released": true }))
                }
            }),
        )
        .route(
            "/v1/agents/disconnect",
            post(move || {
                let d = Arc::clone(&disc_srv);
                async move {
                    d.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "disconnected": true }))
                }
            }),
        );

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(hub_listener, app).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let inputs_dir = bundle_dir.join("inputs");
    let client = Client::new(format!("http://{hub_addr}"), Some("tok_slow_fetch".into()))
        .unwrap()
        .with_max_retries(0)
        .with_instance_id(Some("inst-slow-fetch".into()));
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);

    let cancel_task = tokio::spawn(async move {
        started_rx.await.expect("slow input request started");
        // Give safe_fetch_streaming a brief moment to write the partial chunk to the temp file.
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let _ = cancel_tx.send(true);
    });

    let started = std::time::Instant::now();
    let out = claim_and_materialize_relentless_with_cancel(
        &client,
        &ClaimRequest {
            instance_id: Some("inst-slow-fetch".into()),
            ..ClaimRequest::default()
        },
        &RelentlessClaimOptions {
            bundle_dir: Some(bundle_dir.clone()),
            wait: true,
            wait_timeout_s: 30,
            ..RelentlessClaimOptions::default()
        },
        cancel_rx,
    )
    .await
    .unwrap();
    cancel_task.await.unwrap();

    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "cancel during slow input fetch must abort promptly"
    );
    assert_eq!(out["interrupted"], json!(true));
    assert!(out["lease"].is_null());

    let rel_log = releases.lock().await;
    assert_eq!(rel_log.len(), 1, "lease must be released once on interrupt");
    assert_eq!(rel_log[0]["reason"], json!("interrupted"));
    assert_eq!(
        disconnects.load(Ordering::SeqCst),
        1,
        "worker must disconnect once on interrupt during input fetch"
    );

    if inputs_dir.exists() {
        let leftovers: Vec<_> = std::fs::read_dir(&inputs_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            leftovers.is_empty(),
            "cancelling input fetch must leave zero orphan temp files, found: {leftovers:?}"
        );
    }
}

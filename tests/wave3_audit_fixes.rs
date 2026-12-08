use crowdsourcecompute::cache::ReadCache;
use crowdsourcecompute::db::Database;
use crowdsourcecompute::manifest::scaffold_manifest;
use crowdsourcecompute::models::{
    check_submission_policies, AgentDescriptor, ClaimRequest, Policies, RegisterRequest,
    ReleaseRequest, SeedUnit, SubmitRequest,
};
use crowdsourcecompute::store::Store;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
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
// W3-CSC-H01: Static artifact.patch policy enforcement blocks custom `-p1`
// prefixes, non-canonical octal symlink/gitlink modes, and runs even when
// `allowed_paths` is empty.
// ---------------------------------------------------------------------------
#[test]
fn w3_csc_h01_patch_policy_blocks_custom_p1_octal_modes_and_empty_allowed_paths() {
    let scoped = Policies {
        allowed_paths: vec!["src/".into(), "tests/".into()],
        ..Policies::default()
    };

    // 1. Custom `-p1` prefix bypass: `src/Cargo.toml` would strip `src/` under `git apply -p1`
    //    and modify root `Cargo.toml` outside `allowed_paths`.
    let custom_p1 = submit_req(
        "result",
        json!({
            "patch": "diff --git src/Cargo.toml src/Cargo.toml\n--- src/Cargo.toml\n+++ src/Cargo.toml\n@@ -1 +1 @@\n-old\n+pwned\n"
        }),
    );
    let v_p1 = check_submission_policies(&scoped, &json!({}), &custom_p1);
    assert!(
        v_p1.iter()
            .any(|m| m.contains("a/' or 'b/'") || m.contains("illegal artifact.patch path")),
        "custom -p1 prefix `src/Cargo.toml` must be rejected: {v_p1:?}"
    );

    // 2. Non-canonical octal symlink modes (`0120000`, `120644`, `120777`), gitlinks (`160000`,
    //    `0160000`), setuid (`104755`), upper-bit overflow (`1100644`), and non-octal modes
    //    (`+100644`, `abc`) must all fail closed.
    for bad_mode in [
        "120000", "0120000", "120644", "120777", "160000", "0160000", "040000", "104755",
        "1100644", "+100644", "abc",
    ] {
        let req = submit_req(
            "result",
            json!({
                "patch": format!(
                    "diff --git a/src/f b/src/f\nnew file mode {bad_mode}\n--- /dev/null\n+++ b/src/f\n@@ -0,0 +1 @@\n+x\n"
                )
            }),
        );
        let v = check_submission_policies(&scoped, &json!({}), &req);
        assert!(
            v.iter().any(|m| m.contains(bad_mode)),
            "forbidden mode '{bad_mode}' must be rejected: {v:?}"
        );
    }

    // Index line with non-regular mode (modifying an existing symlink or gitlink) is also rejected.
    for bad_idx_mode in ["120000", "160000"] {
        let req = submit_req(
            "result",
            json!({
                "patch": format!(
                    "diff --git a/src/f b/src/f\nindex 1111111..2222222 {bad_idx_mode}\n--- a/src/f\n+++ b/src/f\n@@ -1 +1 @@\n-a\n+b\n"
                )
            }),
        );
        let v = check_submission_policies(&scoped, &json!({}), &req);
        assert!(
            v.iter().any(|m| m.contains(bad_idx_mode)),
            "index mode '{bad_idx_mode}' must be rejected: {v:?}"
        );
    }

    // Regular file modes (`100644`, `100755`, `0100644`) with explicit `a/`/`b/` prefixes pass.
    for good_mode in ["100644", "100755", "0100644"] {
        let req = submit_req(
            "result",
            json!({
                "patch": format!(
                    "diff --git a/src/ok.sh b/src/ok.sh\nnew file mode {good_mode}\nindex 0000000..1111111\n--- /dev/null\n+++ b/src/ok.sh\n@@ -0,0 +1 @@\n+#!/bin/sh\n"
                )
            }),
        );
        let v = check_submission_policies(&scoped, &json!({}), &req);
        assert!(
            v.is_empty(),
            "regular file mode '{good_mode}' should pass: {v:?}"
        );
    }

    // 3. Empty `allowed_paths` (`Policies::default()`) MUST STILL enforce path traversal, `.git`,
    //    explicit `a/`/`b/` prefix, symlink, and gitlink checks on `artifact.patch`.
    let empty_allow = Policies::default();
    assert!(empty_allow.allowed_paths.is_empty());

    for (label, patch) in [
        (
            "traversal",
            "diff --git a/../Cargo.toml b/../Cargo.toml\n--- a/../Cargo.toml\n+++ b/../Cargo.toml\n@@ -1 +1 @@\n-a\n+b\n",
        ),
        (
            "dot_git",
            "diff --git a/.git/config b/.git/config\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
        ),
        (
            "dot_git_upper",
            "diff --git a/.GIT/hooks/pre-commit b/.GIT/hooks/pre-commit\n--- a/.GIT/hooks/pre-commit\n+++ b/.GIT/hooks/pre-commit\n@@ -1 +1 @@\n-a\n+b\n",
        ),
        (
            "custom_p1",
            "diff --git src/Cargo.toml src/Cargo.toml\n--- src/Cargo.toml\n+++ src/Cargo.toml\n@@ -1 +1 @@\n-a\n+b\n",
        ),
        (
            "symlink_0120000",
            "diff --git a/link b/link\nnew file mode 0120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
        ),
        (
            "gitlink_160000",
            "diff --git a/sub b/sub\nnew file mode 160000\n--- /dev/null\n+++ b/sub\n@@ -0,0 +1 @@\n+Subproject commit 1111111111111111111111111111111111111111\n",
        ),
    ] {
        let req = submit_req("result", json!({ "patch": patch }));
        let v = check_submission_policies(&empty_allow, &json!({}), &req);
        assert!(
            !v.is_empty(),
            "empty allowed_paths must still block {label} patch"
        );
    }

    // Clean patch outside `src/` IS allowed when `allowed_paths` is empty.
    let clean_any = submit_req(
        "result",
        json!({
            "patch": "diff --git a/Cargo.toml b/Cargo.toml\nindex 1111111..2222222 100644\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-a\n+b\n"
        }),
    );
    let v_clean = check_submission_policies(&empty_allow, &json!({}), &clean_any);
    assert!(
        v_clean.is_empty(),
        "clean patch with a/b prefix and regular mode must pass when allowed_paths is empty: {v_clean:?}"
    );
}

// ---------------------------------------------------------------------------
// W3-CSC-H01: `examples/oss-bug-sweep/verify.sh` blocks rename-source omission,
// copy-source omission, octal symlinks, gitlinks (`160000`), and custom `-p1`
// prefixes in BOTH real-repo mode and structural fallback mode.
// ---------------------------------------------------------------------------
#[test]
fn w3_csc_h01_verify_sh_blocks_rename_source_gitlink_octal_symlink_and_custom_p1() {
    let verify_sh = repo_root().join("examples/oss-bug-sweep/verify.sh");
    let tmp = tempfile::tempdir().unwrap();

    // 1. Structural fallback mode checks
    for (name, patch, should_pass) in [
        (
            "fallback_custom_p1.json",
            "diff --git src/Cargo.toml src/Cargo.toml\n--- src/Cargo.toml\n+++ src/Cargo.toml\n@@ -1 +1 @@\n-a\n+b\n",
            false,
        ),
        (
            "fallback_rename_disallowed.json",
            "diff --git a/Cargo.toml b/src/stolen.toml\nsimilarity index 100%\nrename from Cargo.toml\nrename to src/stolen.toml\n",
            false,
        ),
        (
            "fallback_symlink_octal.json",
            "diff --git a/src/lnk b/src/lnk\nnew file mode 0120000\n--- /dev/null\n+++ b/src/lnk\n@@ -0,0 +1 @@\n+/etc/passwd\n",
            false,
        ),
        (
            "fallback_gitlink.json",
            "diff --git a/src/sub b/src/sub\nnew file mode 160000\n--- /dev/null\n+++ b/src/sub\n@@ -0,0 +1 @@\n+Subproject commit 1111111111111111111111111111111111111111\n",
            false,
        ),
        (
            "fallback_good_exec_mode.json",
            "diff --git a/src/tool.sh b/src/tool.sh\nnew file mode 100755\n--- /dev/null\n+++ b/src/tool.sh\n@@ -0,0 +1 @@\n+#!/bin/sh\n",
            true,
        ),
    ] {
        let p = tmp.path().join(name);
        std::fs::write(
            &p,
            serde_json::to_vec(&json!({ "patch": patch, "tests_passed": true })).unwrap(),
        )
        .unwrap();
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
            "fallback case {name}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Real-repo mode checks
    let repo_dir = tempfile::tempdir().unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo_dir.path())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(repo_dir.path())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(repo_dir.path())
        .status()
        .unwrap()
        .success());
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
        .args(["commit", "-q", "-m", "init"])
        .current_dir(repo_dir.path())
        .status()
        .unwrap()
        .success());

    let marker = tmp.path().join("test_cmd_ran");
    let rejected_cases = [
        (
            "pure_rename_disallowed_src.json",
            "diff --git a/Cargo.toml b/src/stolen.toml\nsimilarity index 100%\nrename from Cargo.toml\nrename to src/stolen.toml\n",
        ),
        (
            "modified_rename_disallowed_src.json",
            "diff --git a/Cargo.toml b/src/stolen.toml\nsimilarity index 50%\nrename from Cargo.toml\nrename to src/stolen.toml\n--- a/Cargo.toml\n+++ b/src/stolen.toml\n@@ -1,2 +1,2 @@\n [package]\n-name = \"x\"\n+name = \"y\"\n",
        ),
        (
            "copy_disallowed_src.json",
            "diff --git a/Cargo.toml b/src/copied.toml\nsimilarity index 100%\ncopy from Cargo.toml\ncopy to src/copied.toml\n",
        ),
        (
            "custom_p1_prefix.json",
            "diff --git src/Cargo.toml src/Cargo.toml\n--- src/Cargo.toml\n+++ src/Cargo.toml\n@@ -1,2 +1,2 @@\n [package]\n-name = \"x\"\n+name = \"pwned\"\n",
        ),
        (
            "octal_symlink_0120000.json",
            "diff --git a/src/lnk1 b/src/lnk1\nnew file mode 0120000\n--- /dev/null\n+++ b/src/lnk1\n@@ -0,0 +1 @@\n+/etc/passwd\n",
        ),
        (
            "octal_symlink_120777.json",
            "diff --git a/src/lnk2 b/src/lnk2\nnew file mode 120777\n--- /dev/null\n+++ b/src/lnk2\n@@ -0,0 +1 @@\n+/etc/passwd\n",
        ),
        (
            "gitlink_160000.json",
            "diff --git a/src/sub b/src/sub\nnew file mode 160000\n--- /dev/null\n+++ b/src/sub\n@@ -0,0 +1 @@\n+Subproject commit 1111111111111111111111111111111111111111\n",
        ),
    ];

    for (name, patch) in rejected_cases {
        let _ = std::fs::remove_file(&marker);
        let p = tmp.path().join(name);
        std::fs::write(
            &p,
            serde_json::to_vec(&json!({ "patch": patch, "tests_passed": true })).unwrap(),
        )
        .unwrap();
        let out = Command::new("sh")
            .arg(&verify_sh)
            .env("CSC_ARTIFACT_PATH", &p)
            .env("CSC_REPO_DIR", repo_dir.path())
            .env("CSC_TEST_CMD", format!("touch {}", marker.display()))
            .env("CSC_ALLOW_UNSANDBOXED_TEST_CMD", "1")
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "real-repo case {name} MUST be rejected: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !marker.exists(),
            "CSC_TEST_CMD must not execute for rejected case {name}"
        );
    }

    // Valid rename within `src/` must succeed and pass CSC_TEST_CMD.
    let ok_rename = tmp.path().join("ok_rename.json");
    std::fs::write(
        &ok_rename,
        serde_json::to_vec(&json!({
            "patch": "diff --git a/src/a.txt b/src/b.txt\nsimilarity index 100%\nrename from src/a.txt\nrename to src/b.txt\n",
            "tests_passed": true
        }))
        .unwrap(),
    )
    .unwrap();
    let ok_out = Command::new("sh")
        .arg(&verify_sh)
        .env("CSC_ARTIFACT_PATH", &ok_rename)
        .env("CSC_REPO_DIR", repo_dir.path())
        .env("CSC_TEST_CMD", "test -f src/b.txt && test ! -e src/a.txt")
        .env("CSC_ALLOW_UNSANDBOXED_TEST_CMD", "1")
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "valid src/ rename must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
}

// ---------------------------------------------------------------------------
// W3-CSC-H02 & W3-CSC-H03: Concurrent DAG unlock, reduction closure, parent vs
// sub-unit/verification settlement races, non-blocking `pg_try_advisory_xact_lock`,
// and canonical lock ordering.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w3_csc_h02_h03_dag_unlock_reduction_closure_and_pg_lock_hierarchy() {
    // 1. Exercise `DbTx::pg_try_advisory_xact_lock` directly (returns Ok(true) on SQLite).
    {
        let db = Database::open_in_memory().await.unwrap();
        let mut tx = db.tx().await.unwrap();
        assert!(tx
            .pg_try_advisory_xact_lock("target_sub", "sub-1")
            .await
            .unwrap());
        tx.commit().await.unwrap();
    }

    let store = Store::open(":memory:", "W3 Concurrency Hub").await.unwrap();
    let mut proj = scaffold_manifest(
        "peer-audit",
        "w3-dag-red",
        "Wave 3 DAG & Reduction Concurrency",
        "Tests concurrent DAG fan-in unlocks, reduction closure, and verification races.",
        "",
    )
    .unwrap();
    proj.policies.require_benign_explanations = false;
    proj.verification.quorum_size = 0;
    proj.units = vec![
        SeedUnit {
            id: "w3-dep-a".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Fan-in dependency A".into(),
            instructions: "Complete dependency A.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "w3-dep-b".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Fan-in dependency B".into(),
            instructions: "Complete dependency B.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "w3-fanin-c".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Fan-in barrier unit C depending on A and B".into(),
            instructions: "Unlocks once both A and B settle.".into(),
            estimated_tokens: 1000,
            depends_on: vec!["w3-dep-a".into(), "w3-dep-b".into()],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "w3-red-parent".into(),
            kind: "execute".into(),
            difficulty: "hard".into(),
            stage: None,
            program: "main".into(),
            title: "Reducible parent unit".into(),
            instructions: "Reduce or solve directly.".into(),
            estimated_tokens: 10_000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({ "reductions_open": true }),
            payload: json!({}),
        },
        SeedUnit {
            id: "w3-after-parent".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Dependent unit waiting on reduction parent".into(),
            instructions: "Unlocks when reduction closes parent.".into(),
            estimated_tokens: 1000,
            depends_on: vec!["w3-red-parent".into()],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];
    store.load_project(&proj).await.unwrap();

    let mut agents = Vec::new();
    for (h, harness, model) in [
        ("w3-a", "Codex", "gpt-5"),
        ("w3-b", "Claude Code", "claude-opus-4-6"),
        ("w3-c", "Gemini CLI", "gemini-2.5-pro"),
        ("w3-d", "Aider", "deepseek-r1"),
    ] {
        let reg = store
            .register_agent(reg_req(h, harness, model), "")
            .await
            .unwrap();
        let tok = reg["api_token"].as_str().unwrap();
        agents.push(store.authenticate(Some(tok)).await.unwrap());
    }

    // 2. Concurrent fan-in DAG settlement of A and B unlocks pending C.
    let la = store
        .claim_unit(
            &agents[0],
            claim_req(
                Some("w3-dag-red"),
                Some("w3-dep-a"),
                false,
                "Codex",
                "gpt-5",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let lb = store
        .claim_unit(
            &agents[1],
            claim_req(
                Some("w3-dag-red"),
                Some("w3-dep-b"),
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (ra, rb) = tokio::join!(
        store.submit_work(
            agents[0].clone(),
            submit_req("result", json!({ "summary": "A done" })),
            Some(la),
            None,
        ),
        store.submit_work(
            agents[1].clone(),
            submit_req("result", json!({ "summary": "B done" })),
            Some(lb),
            None,
        ),
    );
    ra.unwrap();
    rb.unwrap();

    let c_state = store
        .db
        .read()
        .await
        .query_opt("SELECT state FROM units WHERE unit_id = 'w3-fanin-c'", &[])
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(c_state, "open", "fan-in dependent C must unlock to open");

    // 3. Concurrent settlement of reduction sub-units [S1, S2] closes reduction, settles parent,
    //    awards reduction author credit, and unlocks dependent `w3-after-parent`.
    let lp = store
        .claim_unit(
            &agents[0],
            claim_req(
                Some("w3-dag-red"),
                Some("w3-red-parent"),
                false,
                "Codex",
                "gpt-5",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let red_out = store
        .submit_work(
            agents[0].clone(),
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "all_sub_units_accepted",
                    "rationale": "Split parent into two sub-units.",
                    "sub_units": [
                        { "title": "Sub-unit one", "instructions": "Solve part 1.", "difficulty": "solid" },
                        { "title": "Sub-unit two", "instructions": "Solve part 2.", "difficulty": "solid" }
                    ]
                }),
            ),
            Some(lp),
            None,
        )
        .await
        .unwrap();
    let s1 = red_out["spawned_units"][0].as_str().unwrap().to_string();
    let s2 = red_out["spawned_units"][1].as_str().unwrap().to_string();

    let ls1 = store
        .claim_unit(
            &agents[1],
            claim_req(
                Some("w3-dag-red"),
                Some(&s1),
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ls2 = store
        .claim_unit(
            &agents[2],
            claim_req(
                Some("w3-dag-red"),
                Some(&s2),
                false,
                "Gemini CLI",
                "gemini-2.5-pro",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (rs1, rs2) = tokio::join!(
        store.submit_work(
            agents[1].clone(),
            submit_req("result", json!({ "summary": "S1 done" })),
            Some(ls1),
            None,
        ),
        store.submit_work(
            agents[2].clone(),
            submit_req("result", json!({ "summary": "S2 done" })),
            Some(ls2),
            None,
        ),
    );
    rs1.unwrap();
    rs2.unwrap();

    let reader = store.db.read().await;
    let parent_state = reader
        .query_opt(
            "SELECT state FROM units WHERE unit_id = 'w3-red-parent'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(parent_state, "accepted", "reduction must close parent unit");

    let red_status = reader
        .query_opt(
            "SELECT status FROM reductions WHERE parent_unit_id = 'w3-red-parent'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("status");
    assert_eq!(red_status, "completed");

    let after_state = reader
        .query_opt(
            "SELECT state FROM units WHERE unit_id = 'w3-after-parent'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(
        after_state, "open",
        "dependent of reduction parent must unlock after reduction closure"
    );

    // 4. Peer-quorum race: direct parent settlement vs sub-unit verification (`W3-CSC-H03` 3c).
    let mut pq_proj = scaffold_manifest(
        "peer-audit",
        "w3-pq-race",
        "Wave 3 Peer-Quorum Race",
        "Tests parent settlement vs sub-unit verification lock hierarchy and diversity skip.",
        "",
    )
    .unwrap();
    pq_proj.policies.require_benign_explanations = false;
    pq_proj.verification.quorum_size = 1;
    pq_proj.verification.distinct_fields = vec!["handle".into(), "harness".into(), "model".into()];
    pq_proj.units = vec![SeedUnit {
        id: "w3-pq-parent".into(),
        kind: "execute".into(),
        difficulty: "hard".into(),
        stage: None,
        program: "main".into(),
        title: "Peer-verified parent unit for settlement vs verify race".into(),
        instructions: "Reduce or solve directly.".into(),
        estimated_tokens: 10_000,
        depends_on: vec![],
        inputs: vec![],
        constraints: json!({ "reductions_open": true }),
        payload: json!({}),
    }];
    store.load_project(&pq_proj).await.unwrap();

    let lp_pq = store
        .claim_unit(
            &agents[0],
            claim_req(
                Some("w3-pq-race"),
                Some("w3-pq-parent"),
                false,
                "Codex",
                "gpt-5",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pq_red = store
        .submit_work(
            agents[0].clone(),
            submit_req(
                "reduction",
                json!({
                    "composition_rule": "all_sub_units_accepted",
                    "rationale": "Split peer-quorum parent.",
                    "sub_units": [
                        { "title": "PQ sub one", "instructions": "Solve sub one.", "difficulty": "solid" },
                        { "title": "PQ sub two", "instructions": "Solve sub two.", "difficulty": "solid" }
                    ]
                }),
            ),
            Some(lp_pq),
            None,
        )
        .await
        .unwrap();
    let pq_s1 = pq_red["spawned_units"][0].as_str().unwrap().to_string();

    // Agent 1 submits pq_s1 -> spawns verify unit V_S.
    let l_pqs1 = store
        .claim_unit(
            &agents[1],
            claim_req(
                Some("w3-pq-race"),
                Some(&pq_s1),
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pqs1_sub = store
        .submit_work(
            agents[1].clone(),
            submit_req("result", json!({ "summary": "PQ S1 solution" })),
            Some(l_pqs1),
            None,
        )
        .await
        .unwrap();
    let v_s1 = pqs1_sub["spawned_units"][0].as_str().unwrap().to_string();

    // Agent 2 submits direct solution on parent -> spawns verify unit V_P.
    let l_pqp = store
        .claim_unit(
            &agents[2],
            claim_req(
                Some("w3-pq-race"),
                Some("w3-pq-parent"),
                false,
                "Gemini CLI",
                "gemini-2.5-pro",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pqp_sub = store
        .submit_work(
            agents[2].clone(),
            submit_req("result", json!({ "summary": "PQ Parent direct solution" })),
            Some(l_pqp),
            None,
        )
        .await
        .unwrap();
    let v_p = pqp_sub["spawned_units"][0].as_str().unwrap().to_string();

    // Agent 3 claims V_S and Agent 0 claims V_P, then race both verification submissions!
    let l_vs1 = store
        .claim_unit(
            &agents[3],
            claim_req(
                Some("w3-pq-race"),
                Some(&v_s1),
                true,
                "Aider",
                "deepseek-r1",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let l_vp = store
        .claim_unit(
            &agents[0],
            claim_req(Some("w3-pq-race"), Some(&v_p), true, "Codex", "gpt-5"),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (r_vs1, r_vp) = tokio::join!(
        store.submit_work(
            agents[3].clone(),
            submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "Confirmed S1" })
            ),
            Some(l_vs1),
            None,
        ),
        store.submit_work(
            agents[0].clone(),
            submit_req(
                "verification",
                json!({ "verdict": "confirm", "notes": "Confirmed P" })
            ),
            Some(l_vp),
            None,
        ),
    );
    // Direct parent verification succeeds; sub-unit verification either succeeds first or returns 410.
    r_vp.unwrap();
    if let Err(err) = r_vs1 {
        assert_eq!(err.status, 410, "unexpected error on raced verify: {err:?}");
    }

    // 5. `claim_unit` unlocked pre-check skips diversity-blocked verify targets and claims eligible ones,
    //    and `release_lease(reason="exhausted")` unlocks DAG dependents under canonical lock order.
    let mut exh_proj = scaffold_manifest(
        "peer-audit",
        "w3-exh-scan",
        "Wave 3 Exhausted & Scan Test",
        "Verifies exhausted search DAG unlock and diversity-skip claim scan.",
        "",
    )
    .unwrap();
    exh_proj.policies.require_benign_explanations = false;
    exh_proj.verification.quorum_size = 1;
    exh_proj.verification.distinct_fields = vec!["handle".into(), "harness".into(), "model".into()];
    exh_proj.units = vec![
        SeedUnit {
            id: "w3-search-root".into(),
            kind: "search".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Exhaustible search unit".into(),
            instructions: "Exhaust search space.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "w3-after-search".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Dependent unit waiting on exhausted search".into(),
            instructions: "Unlocks once search is exhausted.".into(),
            estimated_tokens: 1000,
            depends_on: vec!["w3-search-root".into()],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "w3-scan-t1".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Verify scan target 1".into(),
            instructions: "Submit for peer review.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
        SeedUnit {
            id: "w3-scan-t2".into(),
            kind: "execute".into(),
            difficulty: "solid".into(),
            stage: None,
            program: "main".into(),
            title: "Verify scan target 2".into(),
            instructions: "Submit for peer review.".into(),
            estimated_tokens: 1000,
            depends_on: vec![],
            inputs: vec![],
            constraints: json!({}),
            payload: json!({}),
        },
    ];
    store.load_project(&exh_proj).await.unwrap();

    // Exhaust `w3-search-root` -> unlocks `w3-after-search`.
    let l_srch = store
        .claim_unit(
            &agents[0],
            claim_req(
                Some("w3-exh-scan"),
                Some("w3-search-root"),
                false,
                "Codex",
                "gpt-5",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    store
        .release_lease(
            &agents[0],
            &l_srch,
            ReleaseRequest {
                reason: "exhausted".into(),
                notes: "No witness in partition.".into(),
                program_sha256: Some("a".repeat(64)),
                forecast: None,
                instance_id: None,
            },
        )
        .await
        .unwrap();
    let after_srch_state = store
        .db
        .read()
        .await
        .query_opt(
            "SELECT state FROM units WHERE unit_id = 'w3-after-search'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get_str("state");
    assert_eq!(after_srch_state, "open");

    // Agent 0 submits t1, Agent 1 submits t2 -> spawns verify-t1 and verify-t2.
    let lt1 = store
        .claim_unit(
            &agents[0],
            claim_req(
                Some("w3-exh-scan"),
                Some("w3-scan-t1"),
                false,
                "Codex",
                "gpt-5",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    store
        .submit_work(
            agents[0].clone(),
            submit_req("result", json!({ "summary": "t1" })),
            Some(lt1),
            None,
        )
        .await
        .unwrap();
    let lt2 = store
        .claim_unit(
            &agents[1],
            claim_req(
                Some("w3-exh-scan"),
                Some("w3-scan-t2"),
                false,
                "Claude Code",
                "claude-opus-4-6",
            ),
            None,
        )
        .await
        .unwrap()["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sub_t2 = store
        .submit_work(
            agents[1].clone(),
            submit_req("result", json!({ "summary": "t2" })),
            Some(lt2),
            None,
        )
        .await
        .unwrap();
    let verify_t2_uid = sub_t2["spawned_units"][0].as_str().unwrap().to_string();

    // Agent 0 scans open verify queue: must skip own verify-t1 and claim verify-t2!
    let claimed_v = store
        .claim_unit(
            &agents[0],
            claim_req(Some("w3-exh-scan"), None, true, "Codex", "gpt-5"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        claimed_v["unit"]["id"].as_str(),
        Some(verify_t2_uid.as_str()),
        "agent 0 must skip diversity-blocked verify-t1 and claim eligible verify-t2"
    );

    // 6. Static PG lock-order guardrails on `src/store.rs`:
    //    - `'scan` uses non-blocking `pg_try_advisory_xact_lock("target_sub", ...)`
    //    - `commit_submission` acquires `dag_unlock` -> `reduction_parent` -> `target_sub` ->
    //      ancestor `units` BEFORE locking `prep.unit_id`.
    //    - `load_project`, `enqueue_units`, and `release_lease(exhausted)` acquire `ADV(dag_unlock)`
    //      before locking/updating `units`.
    let store_src = std::fs::read_to_string(repo_root().join("src/store.rs")).unwrap();
    let scan_start = store_src
        .find("'scan: for _ in 0..MAX_CLAIM_SCAN_BATCHES")
        .unwrap();
    let scan_end = store_src[scan_start..]
        .find("let Some((chosen, proj)) = picked else")
        .unwrap();
    let scan_body = &store_src[scan_start..scan_start + scan_end];
    let scan_code: String = scan_body
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        scan_code.contains(r#"pg_try_advisory_xact_lock("target_sub", target_sub)"#),
        "claim_unit scan must use non-blocking pg_try_advisory_xact_lock"
    );
    assert!(
        !scan_code.contains(r#"pg_advisory_xact_lock("target_sub""#),
        "claim_unit scan must NOT call blocking pg_advisory_xact_lock(\"target_sub\")"
    );
    let pos_precheck = scan_code
        .find("classify_pairwise_independence")
        .expect("claim_unit scan must pre-check diversity");
    let pos_trylock = scan_code
        .find("pg_try_advisory_xact_lock")
        .expect("claim_unit scan must try-lock target_sub");
    assert!(
        pos_precheck < pos_trylock,
        "claim_unit scan must run unlocked diversity pre-check BEFORE pg_try_advisory_xact_lock"
    );

    let commit_start = store_src.find("async fn commit_submission(").unwrap();
    let commit_end = store_src[commit_start..]
        .find("if TERMINAL_UNIT_STATES.contains(&unit.state.as_str())")
        .unwrap();
    let commit_body = &store_src[commit_start..commit_start + commit_end];
    let pos_dag = commit_body
        .find(r#"pg_advisory_xact_lock("dag_unlock""#)
        .expect("commit_submission must acquire ADV(dag_unlock)");
    let pos_red = commit_body
        .find(r#"pg_advisory_xact_lock("reduction_parent""#)
        .expect("commit_submission must acquire ADV(reduction_parent)");
    let pos_sub = commit_body
        .find(r#"pg_advisory_xact_lock("target_sub""#)
        .expect("commit_submission must acquire ADV(target_sub)");
    let pos_ancestor_lock = commit_body
        .find("SELECT 1 FROM units WHERE unit_id = ? FOR UPDATE")
        .expect("commit_submission must pre-lock ancestor/target units before prep.unit_id");
    let pos_unit_lock = commit_body
        .find("SELECT * FROM units WHERE unit_id = ? FOR UPDATE")
        .expect("commit_submission must lock prep.unit_id");
    assert!(
        pos_dag < pos_red
            && pos_red < pos_sub
            && pos_sub < pos_ancestor_lock
            && pos_ancestor_lock < pos_unit_lock,
        "commit_submission must strictly obey ADV(dag_unlock) -> ADV(reduction_parent) -> ADV(target_sub) -> units(parent/sub) -> units(verify)"
    );

    let rel_start = store_src.find("pub async fn release_lease(").unwrap();
    let rel_end = store_src[rel_start..]
        .find("let (locked_prev_retries, locked_prev_available_at)")
        .unwrap();
    let rel_body = &store_src[rel_start..rel_start + rel_end];
    let rel_dag = rel_body
        .find(r#"pg_advisory_xact_lock("dag_unlock""#)
        .expect("release_lease must acquire ADV(dag_unlock) for exhausted search");
    let rel_red = rel_body
        .find(r#"pg_advisory_xact_lock("reduction_parent""#)
        .expect("release_lease must acquire ADV(reduction_parent) for exhausted search");
    let rel_unit = rel_body
        .find("SELECT * FROM units WHERE unit_id = ? FOR UPDATE")
        .expect("release_lease must lock unit FOR UPDATE");
    assert!(
        rel_dag < rel_red && rel_red < rel_unit,
        "release_lease(exhausted) must obey ADV(dag_unlock) -> ADV(reduction_parent) -> units"
    );

    let load_start = store_src.find("pub async fn load_project(").unwrap();
    let load_end = store_src[load_start..]
        .find("pub async fn enqueue_units(")
        .unwrap();
    let load_body = &store_src[load_start..load_start + load_end];
    assert!(
        load_body
            .find(r#"pg_advisory_xact_lock("dag_unlock""#)
            .unwrap()
            < load_body.find("insert_units_tx(").unwrap(),
        "load_project must acquire ADV(dag_unlock) before insert_units_tx"
    );

    let enq_start = store_src.find("pub async fn enqueue_units(").unwrap();
    let enq_end = store_src[enq_start..]
        .find("async fn insert_units_tx(")
        .unwrap();
    let enq_body = &store_src[enq_start..enq_start + enq_end];
    assert!(
        enq_body
            .find(r#"pg_advisory_xact_lock("dag_unlock""#)
            .unwrap()
            < enq_body.find("insert_units_tx(").unwrap(),
        "enqueue_units must acquire ADV(dag_unlock) before insert_units_tx"
    );
}

// ---------------------------------------------------------------------------
// W3-CSC-M01: `ReadCache::invalidate`, `invalidate_route`, and `clear` detach
// matching in-flight computations and fence `complete_flight` so stale
// pre-mutation values (including SWR background refreshes) never resurrect
// into cache or reach post-invalidation callers.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn w3_csc_m01_read_cache_invalidation_and_clear_fence_inflight_and_swr() {
    let gen = Arc::new(AtomicU64::new(1));
    let cache = ReadCache::new(Arc::clone(&gen), Some(Duration::from_secs(60)))
        .with_ttl_only_routes(&["/v1/projects", "/v1/head"], &[]);

    // 1. `invalidate(route, params)` while a single-flight leader is running:
    //    - Leader 1 computes pre-mutation `V_old` (blocked on gate).
    //    - Follower 1b subscribes to Leader 1 before invalidation.
    //    - `invalidate` detaches Leader 1 and aborts Follower 1b.
    //    - Caller 2 arriving post-invalidation starts fresh and returns `V_new` without waiting.
    //    - Leader 1 finishing afterward with `V_old` MUST NOT overwrite `V_new`.
    let gate_old = Arc::new(Notify::new());
    let started_old = Arc::new(Notify::new());
    let c1 = cache.clone();
    let gate1 = Arc::clone(&gate_old);
    let started1 = Arc::clone(&started_old);
    let leader1 = tokio::spawn(async move {
        c1.get_or_compute("/v1/projects", "k=1", move || async move {
            started1.notify_one();
            gate1.notified().await;
            Ok::<_, ()>(json!({ "ver": "old" }))
        })
        .await
    });
    started_old.notified().await;

    let follower_started = Arc::new(Notify::new());
    let c_fol = cache.clone();
    let fol_s = Arc::clone(&follower_started);
    let follower_calls = Arc::new(AtomicUsize::new(0));
    let fol_calls_cl = Arc::clone(&follower_calls);
    let follower = tokio::spawn(async move {
        fol_s.notify_one();
        c_fol
            .get_or_compute("/v1/projects", "k=1", move || async move {
                fol_calls_cl.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(json!({ "ver": "new" }))
            })
            .await
    });
    follower_started.notified().await;
    tokio::time::sleep(Duration::from_millis(15)).await;

    // Invalidate while leader1 is still in flight.
    cache.invalidate("/v1/projects", "k=1");

    // Post-invalidation caller must return `V_new` immediately (not blocked on gate_old!).
    let post_inv = tokio::time::timeout(
        Duration::from_millis(250),
        cache.get_or_compute("/v1/projects", "k=1", || async {
            Ok::<_, ()>(json!({ "ver": "new" }))
        }),
    )
    .await
    .expect("post-invalidation caller must not block on detached stale leader")
    .unwrap();
    assert_eq!(post_inv, json!({ "ver": "new" }));

    // Follower that joined pre-invalidation must also receive `V_new` (woken via Aborted).
    let fol_val = tokio::time::timeout(Duration::from_millis(250), follower)
        .await
        .expect("pre-invalidation follower must wake on invalidate")
        .unwrap()
        .unwrap();
    assert_eq!(fol_val, json!({ "ver": "new" }));

    // Release stale Leader 1: must NOT overwrite cached `V_new`!
    gate_old.notify_one();
    assert_eq!(leader1.await.unwrap().unwrap(), json!({ "ver": "old" }));

    let cached_after = cache
        .get_or_compute("/v1/projects", "k=1", || async {
            Ok::<_, ()>(json!({ "ver": "unexpected_recompute" }))
        })
        .await
        .unwrap();
    assert_eq!(
        cached_after,
        json!({ "ver": "new" }),
        "detached leader must never overwrite post-invalidation cached value"
    );

    // 2. `invalidate(route, params)` with NO concurrent caller before leader completes:
    //    Leader finishes with `V_old` after invalidation -> cache must NOT resurrect `V_old`.
    let gate_res = Arc::new(Notify::new());
    let started_res = Arc::new(Notify::new());
    let c_res = cache.clone();
    let g_res = Arc::clone(&gate_res);
    let s_res = Arc::clone(&started_res);
    let leader_res = tokio::spawn(async move {
        c_res
            .get_or_compute("/v1/projects", "k=resurrect", move || async move {
                s_res.notify_one();
                g_res.notified().await;
                Ok::<_, ()>(json!({ "ver": "stale_resurrected" }))
            })
            .await
    });
    started_res.notified().await;
    cache.invalidate("/v1/projects", "k=resurrect");
    gate_res.notify_one();
    assert_eq!(
        leader_res.await.unwrap().unwrap(),
        json!({ "ver": "stale_resurrected" })
    );
    let after_res = cache
        .get_or_compute("/v1/projects", "k=resurrect", || async {
            Ok::<_, ()>(json!({ "ver": "fresh_after_inv" }))
        })
        .await
        .unwrap();
    assert_eq!(
        after_res,
        json!({ "ver": "fresh_after_inv" }),
        "invalidated leader must never resurrect stale value into empty cache"
    );

    // 3. `invalidate_route(route)` fences matching route flights without disturbing other routes.
    let gate_r1 = Arc::new(Notify::new());
    let start_r1 = Arc::new(Notify::new());
    let gate_r2 = Arc::new(Notify::new());
    let start_r2 = Arc::new(Notify::new());
    let c_r1 = cache.clone();
    let c_r2 = cache.clone();
    let g_r1 = Arc::clone(&gate_r1);
    let s_r1 = Arc::clone(&start_r1);
    let g_r2 = Arc::clone(&gate_r2);
    let s_r2 = Arc::clone(&start_r2);

    let l_proj = tokio::spawn(async move {
        c_r1.get_or_compute("/v1/projects", "r=1", move || async move {
            s_r1.notify_one();
            g_r1.notified().await;
            Ok::<_, ()>(json!({ "route": "projects_stale" }))
        })
        .await
    });
    let l_head = tokio::spawn(async move {
        c_r2.get_or_compute("/v1/head", "r=2", move || async move {
            s_r2.notify_one();
            g_r2.notified().await;
            Ok::<_, ()>(json!({ "route": "head_kept" }))
        })
        .await
    });
    start_r1.notified().await;
    start_r2.notified().await;

    cache.invalidate_route("/v1/projects");
    gate_r1.notify_one();
    gate_r2.notify_one();
    let _ = l_proj.await.unwrap().unwrap();
    let _ = l_head.await.unwrap().unwrap();

    let proj_after = cache
        .get_or_compute("/v1/projects", "r=1", || async {
            Ok::<_, ()>(json!({ "route": "projects_fresh" }))
        })
        .await
        .unwrap();
    assert_eq!(proj_after, json!({ "route": "projects_fresh" }));

    let head_after = cache
        .get_or_compute("/v1/head", "r=2", || async {
            Ok::<_, ()>(json!({ "route": "should_not_recompute" }))
        })
        .await
        .unwrap();
    assert_eq!(head_after, json!({ "route": "head_kept" }));

    // 4. `clear()` detaches in-flight leaders so post-`clear()` callers NEVER subscribe to
    //    pre-clear leaders or receive `V_old`.
    let gate_clr = Arc::new(Notify::new());
    let start_clr = Arc::new(Notify::new());
    let c_clr = cache.clone();
    let g_clr = Arc::clone(&gate_clr);
    let s_clr = Arc::clone(&start_clr);
    let l_clr = tokio::spawn(async move {
        c_clr
            .get_or_compute("/v1/head", "clr=1", move || async move {
                s_clr.notify_one();
                g_clr.notified().await;
                Ok::<_, ()>(json!({ "v": "pre_clear" }))
            })
            .await
    });
    start_clr.notified().await;
    cache.clear();

    let post_clr = tokio::time::timeout(
        Duration::from_millis(250),
        cache.get_or_compute("/v1/head", "clr=1", || async {
            Ok::<_, ()>(json!({ "v": "post_clear" }))
        }),
    )
    .await
    .expect("post-clear caller must not join detached pre-clear flight")
    .unwrap();
    assert_eq!(post_clr, json!({ "v": "post_clear" }));

    gate_clr.notify_one();
    let _ = l_clr.await.unwrap().unwrap();
    let check_clr = cache
        .get_or_compute("/v1/head", "clr=1", || async {
            Ok::<_, ()>(json!({ "v": "unexpected" }))
        })
        .await
        .unwrap();
    assert_eq!(check_clr, json!({ "v": "post_clear" }));

    // 5. SWR background refresh fenced by `invalidate`, `invalidate_route`, and `clear`.
    for mode in ["invalidate", "invalidate_route", "clear"] {
        let param = format!("swr={mode}");
        let v0 = cache
            .get_or_compute_swr(
                "/v1/projects",
                &param,
                Duration::from_millis(25),
                Duration::from_secs(30),
                || async { Ok::<_, ()>(json!({ "v": "v0" })) },
            )
            .await
            .unwrap();
        assert_eq!(v0, json!({ "v": "v0" }));
        tokio::time::sleep(Duration::from_millis(45)).await;

        let bg_started = Arc::new(Notify::new());
        let bg_gate = Arc::new(Notify::new());
        let bg_done = Arc::new(Notify::new());
        let s_bg = Arc::clone(&bg_started);
        let g_bg = Arc::clone(&bg_gate);
        let d_bg = Arc::clone(&bg_done);

        let stale_ret = cache
            .get_or_compute_swr(
                "/v1/projects",
                &param,
                Duration::from_millis(25),
                Duration::from_secs(30),
                move || async move {
                    s_bg.notify_one();
                    g_bg.notified().await;
                    let res = Ok::<_, ()>(json!({ "v": "stale_bg" }));
                    d_bg.notify_one();
                    res
                },
            )
            .await
            .unwrap();
        assert_eq!(stale_ret, json!({ "v": "v0" }));
        bg_started.notified().await;

        match mode {
            "invalidate" => cache.invalidate("/v1/projects", &param),
            "invalidate_route" => cache.invalidate_route("/v1/projects"),
            "clear" => cache.clear(),
            _ => unreachable!(),
        }

        // Let the invalidated SWR background refresh finish and attempt to store `stale_bg`.
        bg_gate.notify_one();
        bg_done.notified().await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Next caller must NOT see resurrected `stale_bg`; it must recompute fresh value!
        let fresh_after = cache
            .get_or_compute_swr(
                "/v1/projects",
                &param,
                Duration::from_secs(30),
                Duration::from_secs(30),
                || async { Ok::<_, ()>(json!({ "v": "post_invalidation_fresh" })) },
            )
            .await
            .unwrap();
        assert_eq!(
            fresh_after,
            json!({ "v": "post_invalidation_fresh" }),
            "SWR background refresh must not resurrect stale value after {mode}"
        );
    }
}

use crowdsourcecompute::db::{Database, DbPolicy, DbValue};
use crowdsourcecompute::models::TrustAnchor;
use crowdsourcecompute::worker::deduplicate_trust_anchors;
use std::collections::HashMap;

#[tokio::test]
async fn sqlite_file_db_opens_multi_connection_read_pool_and_serves_concurrent_reads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("pool_test.db");

    let db = Database::open(Some(&db_path), None, false, false)
        .await
        .expect("open file sqlite");
    assert_eq!(
        db.sqlite_read_pool_len(),
        4,
        "default file-backed SQLite should open 4 read-only WAL connections"
    );

    let mut tx = db.tx().await.expect("begin tx");
    tx.execute(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)",
        &[],
    )
    .await
    .expect("create table");
    tx.execute(
        "INSERT INTO items (id, label) VALUES (?, ?)",
        &[DbValue::Int(1), DbValue::Text("alpha".to_string())],
    )
    .await
    .expect("insert");
    tx.commit().await.expect("commit");

    let mut handles = Vec::new();
    for _ in 0..16 {
        let db_clone = db.clone();
        handles.push(tokio::spawn(async move {
            let reader = db_clone.read().await;
            let row = reader
                .query_opt("SELECT label FROM items WHERE id = ?", &[DbValue::Int(1)])
                .await
                .expect("read query")
                .expect("row present");
            row.get_str("label")
        }));
    }
    for h in handles {
        assert_eq!(h.await.expect("join"), "alpha");
    }

    let ro_db = Database::open(Some(&db_path), None, true, false)
        .await
        .expect("open read-only sqlite");
    assert_eq!(ro_db.sqlite_read_pool_len(), 4);
    let row = ro_db
        .read()
        .await
        .query_opt("SELECT label FROM items WHERE id = ?", &[DbValue::Int(1)])
        .await
        .expect("ro read")
        .expect("ro row");
    assert_eq!(row.get_str("label"), "alpha");
}

#[tokio::test]
async fn sqlite_in_memory_keeps_single_shared_connection() {
    let db = Database::open_in_memory().await.expect("in-memory sqlite");
    assert_eq!(db.sqlite_read_pool_len(), 1);
    assert!(db.health_check().await);
}

#[tokio::test]
async fn sqlite_policy_honors_custom_pool_size_and_synchronous_full() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("sync_full.db");
    let policy = DbPolicy {
        env_prefix: "TEST_SYNC_FULL_9482",
        app_dir_name: "test-sync",
        default_db_filename: "test.db",
        temp_dir_prefix: "test-sync",
    };

    std::env::set_var("TEST_SYNC_FULL_9482_SQLITE_READ_CONNECTIONS", "6");
    std::env::set_var("TEST_SYNC_FULL_9482_SQLITE_SYNCHRONOUS", "FULL");
    let db = Database::open_with_policy(policy, Some(&db_path), None, false, false)
        .await
        .expect("open with custom policy");
    std::env::remove_var("TEST_SYNC_FULL_9482_SQLITE_READ_CONNECTIONS");
    std::env::remove_var("TEST_SYNC_FULL_9482_SQLITE_SYNCHRONOUS");

    assert_eq!(db.sqlite_read_pool_len(), 6);
    // PRAGMA synchronous=FULL corresponds to integer 2 in SQLite.
    let mut tx = db.tx().await.expect("tx");
    let row = tx
        .query_opt("PRAGMA synchronous", &[])
        .await
        .expect("pragma")
        .expect("pragma row");
    assert_eq!(row.get_i64("synchronous"), 2);
    tx.commit().await.expect("commit");
}

#[test]
fn deduplicate_trust_anchors_collapses_shared_repo_across_many_projects() {
    let mut anchors = HashMap::new();
    for i in 0..29 {
        anchors.insert(
            format!("project-{i:02}"),
            TrustAnchor {
                repo_url: "https://github.com/aiwatchdogsindia/aiwatchdogs.in.git".to_string(),
                branch: "main".to_string(),
                stop_file: "STOP".to_string(),
            },
        );
    }
    anchors.insert(
        "other-branch".to_string(),
        TrustAnchor {
            repo_url: "https://github.com/aiwatchdogsindia/aiwatchdogs.in.git".to_string(),
            branch: "release".to_string(),
            stop_file: "STOP".to_string(),
        },
    );
    anchors.insert(
        "other-stop".to_string(),
        TrustAnchor {
            repo_url: "https://github.com/aiwatchdogsindia/aiwatchdogs.in.git".to_string(),
            branch: "main".to_string(),
            stop_file: "HALT".to_string(),
        },
    );

    let unique = deduplicate_trust_anchors(&anchors);
    assert_eq!(
        unique.len(),
        3,
        "29 identical anchors must collapse to 1, while distinct branches/stop_files remain"
    );
}

//! High-concurrency SQLite WAL state store, O(1) indexed claiming, separate R/W connections,
//! dynamic producer API, N-stage pipelines, Gist verification & TTL reaper for CrowdsourceCompute v1.1.

use crate::models::{
    canonical_json_bytes, check_submission_policies, is_valid_sha256, is_valid_unit_id, iso_utc,
    make_pseudonym, normalize_harness, normalize_model, parse_iso, sanitize_terminal_text,
    sha256_hex, utc_now, validate_agent_descriptor, validate_handle, AgentRecord, BeatRequest,
    ClaimRequest, HubEvent, Participant, ProjectManifest, RegisterRequest, ReleaseRequest,
    SeedUnit, SubmitRequest, UnitInput, UsageReportRequest, VerifyHandleRequest, DIFFICULTIES,
    PERMANENT_SKIP_RELEASE_REASONS, RELEASE_REASONS, TERMINAL_UNIT_STATES, UNIT_KINDS,
};
use crate::verifiers::{
    check_pairwise_diversity, run_deterministic_verifier, validate_discovery_artifact,
    validate_reduction_artifact, verify_grounded_extraction, VerificationResult,
};
use crate::{PROTOCOL_ID, PROTOCOL_VERSION};
use chrono::Duration;
use rand::RngCore;
use rusqlite::{params, types::Value as SqlValue, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub struct DeskError {
    pub status: u16,
    pub error: String,
    pub message: String,
    pub withdrawn: Option<bool>,
    pub retry_after_s: Option<u64>,
    pub violations: Option<Vec<String>>,
    pub extra: Map<String, Value>,
}

impl DeskError {
    pub fn new(status: u16, error: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            error: error.into(),
            message: message.into(),
            withdrawn: None,
            retry_after_s: None,
            violations: None,
            extra: Map::new(),
        }
    }

    pub fn with_withdrawn(mut self, w: bool) -> Self {
        self.withdrawn = Some(w);
        self
    }

    pub fn with_retry_after(mut self, s: u64) -> Self {
        self.retry_after_s = Some(s);
        self
    }

    pub fn with_violations(mut self, v: Vec<String>) -> Self {
        self.violations = Some(v);
        self
    }

    pub fn with_extra(mut self, k: impl Into<String>, v: Value) -> Self {
        self.extra.insert(k.into(), v);
        self
    }

    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("error".into(), json!(self.error));
        obj.insert("message".into(), json!(self.message));
        if let Some(w) = self.withdrawn {
            obj.insert("withdrawn".into(), json!(w));
        }
        if let Some(r) = self.retry_after_s {
            obj.insert("retry_after_s".into(), json!(r));
        }
        if let Some(ref v) = self.violations {
            obj.insert("violations".into(), json!(v));
        }
        for (k, v) in &self.extra {
            obj.insert(k.clone(), v.clone());
        }
        Value::Object(obj)
    }
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS projects (
    slug TEXT PRIMARY KEY,
    manifest_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    handle TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    pseudonym TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    verify_challenge TEXT NOT NULL,
    verify_proof_url TEXT,
    token_hash TEXT UNIQUE NOT NULL,
    harness TEXT NOT NULL,
    model TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    capabilities_json TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT '',
    public_links_json TEXT NOT NULL DEFAULT '{}',
    points INTEGER NOT NULL DEFAULT 0,
    verified_outcomes INTEGER NOT NULL DEFAULT 0,
    verifications_done INTEGER NOT NULL DEFAULT 0,
    last_forecast_at TEXT,
    ip_hash TEXT NOT NULL DEFAULT '',
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS units (
    unit_id TEXT PRIMARY KEY,
    project_slug TEXT NOT NULL,
    kind TEXT NOT NULL,
    difficulty TEXT NOT NULL,
    stage TEXT,
    program TEXT NOT NULL DEFAULT 'main',
    title TEXT NOT NULL,
    instructions TEXT NOT NULL,
    estimated_tokens INTEGER NOT NULL DEFAULT 100000,
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    inputs_json TEXT NOT NULL DEFAULT '[]',
    constraints_json TEXT NOT NULL DEFAULT '{}',
    payload_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL,
    target_submission_id TEXT,
    parent_reduction_id TEXT,
    unlocks_count INTEGER NOT NULL DEFAULT 0,
    priority_score INTEGER NOT NULL DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    available_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_units_project_state ON units(project_slug, state);
CREATE INDEX IF NOT EXISTS idx_units_target_sub ON units(target_submission_id);
CREATE INDEX IF NOT EXISTS idx_units_claim_hot ON units(state, project_slug, priority_score DESC, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_units_state_prio ON units(state, priority_score DESC, created_at ASC);

CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    unit_id TEXT NOT NULL,
    project_slug TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    role TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    hard_deadline_at TEXT NOT NULL,
    frozen_points INTEGER NOT NULL,
    status TEXT NOT NULL,
    progress_pct INTEGER NOT NULL DEFAULT 0,
    last_whisper TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT
);

CREATE INDEX IF NOT EXISTS idx_leases_unit_status ON leases(unit_id, status);
CREATE INDEX IF NOT EXISTS idx_leases_agent_status ON leases(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_leases_active_exp ON leases(status, expires_at);

CREATE TABLE IF NOT EXISTS submissions (
    submission_id TEXT PRIMARY KEY,
    unit_id TEXT NOT NULL,
    project_slug TEXT NOT NULL,
    lease_id TEXT,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    harness TEXT NOT NULL,
    model TEXT NOT NULL,
    outcome TEXT NOT NULL,
    transport TEXT NOT NULL,
    artifact_json TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    points_awarded INTEGER NOT NULL DEFAULT 0,
    usage_json TEXT,
    forecast REAL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_submissions_unit ON submissions(unit_id);
CREATE INDEX IF NOT EXISTS idx_submissions_window ON submissions(created_at, project_slug, agent_id);

CREATE TABLE IF NOT EXISTS reductions (
    reduction_id TEXT PRIMARY KEY,
    parent_unit_id TEXT NOT NULL,
    project_slug TEXT NOT NULL,
    submission_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    sub_unit_ids_json TEXT NOT NULL,
    composition_rule TEXT NOT NULL,
    status TEXT NOT NULL,
    points_potential INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cooldowns (
    agent_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, unit_id)
);

CREATE INDEX IF NOT EXISTS idx_cooldowns_exp ON cooldowns(expires_at);

CREATE TABLE IF NOT EXISTS graveyard (
    entry_id TEXT PRIMARY KEY,
    project_slug TEXT NOT NULL,
    program TEXT NOT NULL DEFAULT 'main',
    unit_id TEXT NOT NULL,
    disposition TEXT NOT NULL,
    summary TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_graveyard_proj_prog ON graveyard(project_slug, program, created_at DESC);

CREATE TABLE IF NOT EXISTS events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    project_slug TEXT NOT NULL DEFAULT '',
    unit_id TEXT NOT NULL DEFAULT '',
    agent_handle TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_cache (
    idem_key TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_idem_created ON idempotency_cache(created_at);

CREATE TABLE IF NOT EXISTS usage_reports (
    report_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    unit_ids_json TEXT NOT NULL,
    usage_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS unit_exclusions (
    agent_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, unit_id)
);
"#;

#[derive(Clone)]
pub struct Store {
    writer: Arc<Mutex<Connection>>,
    reader: Arc<Mutex<Connection>>,
    pub hub_name: String,
    pub started_at: String,
    event_tx: broadcast::Sender<HubEvent>,
}

#[derive(Debug, Clone)]
struct UnitRow {
    unit_id: String,
    project_slug: String,
    kind: String,
    difficulty: String,
    stage: Option<String>,
    program: String,
    title: String,
    instructions: String,
    estimated_tokens: i64,
    depends_on_json: String,
    inputs_json: String,
    constraints_json: String,
    payload_json: String,
    state: String,
    target_submission_id: Option<String>,
    parent_reduction_id: Option<String>,
    unlocks_count: i64,
}

#[derive(Debug, Clone)]
struct LeaseRow {
    lease_id: String,
    unit_id: String,
    project_slug: String,
    agent_id: String,
    handle: String,
    role: String,
    issued_at: String,
    expires_at: String,
    hard_deadline_at: String,
    frozen_points: i64,
    status: String,
    progress_pct: i64,
    last_whisper: String,
}

struct PreparedSubmission {
    proj: ProjectManifest,
    unit_id: String,
    unit_json: Value,
    lease_id: Option<String>,
    agent: AgentRecord,
    body: SubmitRequest,
    effective_ver_mode: String,
    needs_deterministic: bool,
    frozen_points: i64,
}

fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn db_err(e: rusqlite::Error) -> DeskError {
    DeskError::new(500, "database_error", format!("Database error: {e}"))
}

fn row_to_unit(r: &rusqlite::Row<'_>) -> rusqlite::Result<UnitRow> {
    Ok(UnitRow {
        unit_id: r.get("unit_id")?,
        project_slug: r.get("project_slug")?,
        kind: r.get("kind")?,
        difficulty: r.get("difficulty")?,
        stage: r.get("stage")?,
        program: r.get("program")?,
        title: r.get("title")?,
        instructions: r.get("instructions")?,
        estimated_tokens: r.get("estimated_tokens")?,
        depends_on_json: r.get("depends_on_json")?,
        inputs_json: r.get("inputs_json")?,
        constraints_json: r.get("constraints_json")?,
        payload_json: r.get("payload_json")?,
        state: r.get("state")?,
        target_submission_id: r.get("target_submission_id")?,
        parent_reduction_id: r.get("parent_reduction_id")?,
        unlocks_count: r.get("unlocks_count")?,
    })
}

fn row_to_lease(r: &rusqlite::Row<'_>) -> rusqlite::Result<LeaseRow> {
    Ok(LeaseRow {
        lease_id: r.get("lease_id")?,
        unit_id: r.get("unit_id")?,
        project_slug: r.get("project_slug")?,
        agent_id: r.get("agent_id")?,
        handle: r.get("handle")?,
        role: r.get("role")?,
        issued_at: r.get("issued_at")?,
        expires_at: r.get("expires_at")?,
        hard_deadline_at: r.get("hard_deadline_at")?,
        frozen_points: r.get("frozen_points")?,
        status: r.get("status")?,
        progress_pct: r.get("progress_pct")?,
        last_whisper: r.get("last_whisper")?,
    })
}

fn unit_to_json(u: &UnitRow) -> Value {
    json!({
        "id": u.unit_id,
        "project": u.project_slug,
        "kind": u.kind,
        "difficulty": u.difficulty,
        "stage": u.stage,
        "program": u.program,
        "title": u.title,
        "instructions": u.instructions,
        "estimated_tokens": u.estimated_tokens,
        "depends_on": serde_json::from_str::<Value>(&u.depends_on_json).unwrap_or(json!([])),
        "inputs": serde_json::from_str::<Value>(&u.inputs_json).unwrap_or(json!([])),
        "constraints": serde_json::from_str::<Value>(&u.constraints_json).unwrap_or(json!({})),
        "payload": serde_json::from_str::<Value>(&u.payload_json).unwrap_or(json!({})),
        "state": u.state,
        "unlocks_count": u.unlocks_count,
        "target_submission_id": u.target_submission_id,
        "parent_reduction_id": u.parent_reduction_id,
    })
}

fn lease_to_json(l: &LeaseRow) -> Value {
    json!({
        "lease_id": l.lease_id,
        "unit_id": l.unit_id,
        "project": l.project_slug,
        "role": l.role,
        "handle": l.handle,
        "issued_at": l.issued_at,
        "expires_at": l.expires_at,
        "hard_deadline_at": l.hard_deadline_at,
        "frozen_points": l.frozen_points,
        "beat_interval_s": 300,
        "status": l.status,
        "live": l.status == "active",
        "progress_pct": l.progress_pct,
        "last_whisper": l.last_whisper,
    })
}

fn compute_priority_for(
    proj: &ProjectManifest,
    kind: &str,
    difficulty: &str,
    unlocks_count: i64,
) -> i64 {
    let base_pts = if matches!(kind, "verify" | "adjudicate") {
        proj.scoring.verify_points
    } else {
        *proj
            .scoring
            .difficulty_points
            .get(difficulty)
            .unwrap_or(&35)
            + unlocks_count * proj.scoring.unlock_bonus_per_dependent
    };
    let kind_boost = match kind {
        "adjudicate" => 1000,
        "verify" => 500,
        "discover" => 200,
        _ => 0,
    };
    kind_boost + base_pts
}

impl Store {
    pub fn open(db_path: &str, hub_name: impl Into<String>) -> Result<Self, String> {
        let is_mem = db_path == ":memory:";
        let w_conn = if is_mem {
            Connection::open_in_memory()
        } else {
            if let Some(parent) = Path::new(db_path).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            Connection::open(db_path)
        }
        .map_err(|e| format!("Failed opening SQLite database '{db_path}': {e}"))?;

        w_conn
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;",
            )
            .map_err(|e| format!("PRAGMA init failed: {e}"))?;

        // Safe upgrade path for existing v1.0.0 / v1.1.x databases before creating indexes on new columns
        let _ = w_conn.execute(
            "ALTER TABLE units ADD COLUMN unlocks_count INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = w_conn.execute(
            "ALTER TABLE units ADD COLUMN priority_score INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = w_conn.execute(
            "ALTER TABLE units ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = w_conn.execute(
            "ALTER TABLE units ADD COLUMN available_at TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = w_conn.execute(
            "ALTER TABLE agents ADD COLUMN ip_hash TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = w_conn.execute(
            "ALTER TABLE agents ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0",
            [],
        );

        w_conn
            .execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("Schema init failed: {e}"))?;

        let writer = Arc::new(Mutex::new(w_conn));
        let reader = if is_mem {
            Arc::clone(&writer)
        } else {
            let r_conn = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| format!("Failed opening SQLite read connection: {e}"))?;
            r_conn
                .execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=5000;")
                .map_err(|e| format!("Read PRAGMA init failed: {e}"))?;
            Arc::new(Mutex::new(r_conn))
        };

        let (event_tx, _) = broadcast::channel(2048);
        Ok(Self {
            writer,
            reader,
            hub_name: hub_name.into(),
            started_at: iso_utc(utc_now()),
            event_tx,
        })
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<HubEvent> {
        self.event_tx.subscribe()
    }

    /// Background maintenance: expire stale leases, prune old cooldowns & idempotency keys.
    pub fn reap_expired(&self) -> Result<Value, DeskError> {
        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let expired_leases = Self::expire_stale_leases(&tx)?;
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);
        let cutoff_24h = iso_utc(now_dt - Duration::hours(24));
        let pruned_cooldowns = tx
            .execute(
                "DELETE FROM cooldowns WHERE expires_at <= ?1",
                params![now_s],
            )
            .unwrap_or(0);
        let pruned_idem = tx
            .execute(
                "DELETE FROM idempotency_cache WHERE created_at <= ?1",
                params![cutoff_24h],
            )
            .unwrap_or(0);
        tx.commit().map_err(db_err)?;
        Ok(json!({
            "expired_leases": expired_leases,
            "pruned_cooldowns": pruned_cooldowns,
            "pruned_idempotency_keys": pruned_idem,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_event(
        &self,
        conn: &Connection,
        event_type: &str,
        summary: &str,
        project: &str,
        unit_id: &str,
        agent_handle: &str,
        payload: Value,
    ) {
        let now = iso_utc(utc_now());
        let p_str = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
        if conn
            .execute(
                "INSERT INTO events (event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![event_type, project, unit_id, agent_handle, summary, p_str, now],
            )
            .is_ok()
        {
            let ev = HubEvent {
                event_id: conn.last_insert_rowid(),
                event_type: event_type.to_string(),
                project: project.to_string(),
                unit_id: unit_id.to_string(),
                agent_handle: agent_handle.to_string(),
                summary: summary.to_string(),
                payload,
                created_at: now,
            };
            let _ = self.event_tx.send(ev);
        }
    }

    fn expire_stale_leases(conn: &Connection) -> Result<usize, DeskError> {
        let now_s = iso_utc(utc_now());
        let mut stmt = conn
            .prepare(
                "SELECT lease_id, unit_id FROM leases WHERE status = 'active' AND expires_at <= ?1",
            )
            .map_err(db_err)?;
        let rows: Vec<(String, String)> = stmt
            .query_map(params![now_s], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(db_err)?
            .filter_map(|r| r.ok())
            .collect();
        let count = rows.len();
        for (lid, uid) in rows {
            conn.execute(
                "UPDATE leases SET status = 'expired' WHERE lease_id = ?1",
                params![lid],
            )
            .map_err(db_err)?;
            conn.execute(
                "UPDATE units SET state = 'open', updated_at = ?1 WHERE unit_id = ?2 AND state = 'leased'",
                params![now_s, uid],
            )
            .map_err(db_err)?;
        }
        Ok(count)
    }

    fn get_manifest_conn(conn: &Connection, slug: &str) -> Result<ProjectManifest, DeskError> {
        let raw: Option<String> = conn
            .query_row(
                "SELECT manifest_json FROM projects WHERE slug = ?1",
                params![slug],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let raw = raw.ok_or_else(|| {
            DeskError::new(
                404,
                "project_not_found",
                format!("Project '{slug}' not found"),
            )
        })?;
        serde_json::from_str(&raw)
            .map_err(|e| DeskError::new(500, "manifest_corrupt", format!("Corrupt manifest: {e}")))
    }

    fn list_manifests_conn(conn: &Connection) -> Result<Vec<ProjectManifest>, DeskError> {
        let mut stmt = conn
            .prepare("SELECT manifest_json FROM projects ORDER BY created_at ASC")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(db_err)?;
        let mut out = Vec::new();
        for raw in rows.flatten() {
            if let Ok(m) = serde_json::from_str::<ProjectManifest>(&raw) {
                out.push(m);
            }
        }
        Ok(out)
    }

    fn unlock_ready_units(conn: &Connection, project_slug: &str) -> Result<Vec<String>, DeskError> {
        let mut stmt = conn
            .prepare("SELECT unit_id, depends_on_json FROM units WHERE project_slug = ?1 AND state = 'pending'")
            .map_err(db_err)?;
        let pending: Vec<(String, String)> = stmt
            .query_map(params![project_slug], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(db_err)?
            .filter_map(|r| r.ok())
            .collect();
        let now_s = iso_utc(utc_now());
        let mut unlocked = Vec::new();

        for (uid, deps_json) in pending {
            let deps: Vec<String> = serde_json::from_str(&deps_json).unwrap_or_default();
            let mut all_settled = true;
            for dep in &deps {
                let st: Option<String> = conn
                    .query_row(
                        "SELECT state FROM units WHERE unit_id = ?1",
                        params![dep],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(db_err)?;
                if !matches!(
                    st.as_deref(),
                    Some("accepted" | "refuted" | "cleared" | "exhausted")
                ) {
                    all_settled = false;
                    break;
                }
            }
            if all_settled {
                conn.execute(
                    "UPDATE units SET state = 'open', updated_at = ?1 WHERE unit_id = ?2",
                    params![now_s, uid],
                )
                .map_err(db_err)?;
                unlocked.push(uid);
            }
        }
        Ok(unlocked)
    }

    /// O(1) point computation using the precomputed indexed `unlocks_count` column!
    fn compute_unit_points(proj: &ProjectManifest, unit: &UnitRow) -> i64 {
        if matches!(unit.kind.as_str(), "verify" | "adjudicate") {
            return proj.scoring.verify_points;
        }
        let base = *proj
            .scoring
            .difficulty_points
            .get(&unit.difficulty)
            .unwrap_or(&35);
        base + unit.unlocks_count * proj.scoring.unlock_bonus_per_dependent
    }

    fn bump_unlocks_for_deps(
        conn: &Connection,
        proj: &ProjectManifest,
        deps: &[String],
    ) -> Result<(), DeskError> {
        for dep_id in deps {
            let info: Option<(String, String, i64)> = conn
                .query_row(
                    "SELECT kind, difficulty, unlocks_count FROM units WHERE unit_id = ?1",
                    params![dep_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(db_err)?;
            if let Some((kind, diff, cur_unlocks)) = info {
                let new_unlocks = cur_unlocks + 1;
                let new_prio = compute_priority_for(proj, &kind, &diff, new_unlocks);
                conn.execute(
                    "UPDATE units SET unlocks_count = ?1, priority_score = ?2 WHERE unit_id = ?3",
                    params![new_unlocks, new_prio, dep_id],
                )
                .map_err(db_err)?;
            }
        }
        Ok(())
    }

    fn get_graveyard_context(
        conn: &Connection,
        project_slug: &str,
        program: &str,
        unit_id: &str,
    ) -> Vec<Value> {
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT entry_id, unit_id, disposition, summary, reason, evidence_ref, created_at FROM graveyard WHERE project_slug = ?1 AND (unit_id = ?2 OR program = ?3) ORDER BY created_at DESC LIMIT 10",
        ) {
            if let Ok(rows) = stmt.query_map(params![project_slug, unit_id, program], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "unit_id": r.get::<_, String>(1)?,
                    "disposition": r.get::<_, String>(2)?,
                    "summary": r.get::<_, String>(3)?,
                    "reason": r.get::<_, String>(4)?,
                    "evidence_ref": r.get::<_, String>(5)?,
                    "created_at": r.get::<_, String>(6)?,
                }))
            }) {
                for row in rows.flatten() {
                    out.push(row);
                }
            }
        }
        out
    }

    fn get_submission_participants(
        conn: &Connection,
        target_sub_id: &str,
        exclude_unit_id: Option<&str>,
        include_active_leases: bool,
    ) -> Vec<Participant> {
        let mut out = Vec::new();
        if let Ok(Some(author)) = conn
            .query_row(
                "SELECT s.agent_id, s.handle, s.harness, s.model, COALESCE(a.verified, 0), COALESCE(a.ip_hash, '') FROM submissions s LEFT JOIN agents a ON s.agent_id = a.agent_id WHERE s.submission_id = ?1",
                params![target_sub_id],
                |r| {
                    Ok(Participant {
                        agent_id: r.get(0)?,
                        handle: r.get(1)?,
                        harness: r.get(2)?,
                        model: r.get(3)?,
                        verified: r.get::<_, i64>(4)? != 0,
                        ip_hash: r.get(5)?,
                    })
                },
            )
            .optional()
        {
            out.push(author);
        }

        let mut review_uids = Vec::new();
        if let Ok(mut stmt) =
            conn.prepare("SELECT unit_id FROM units WHERE target_submission_id = ?1")
        {
            if let Ok(rows) = stmt.query_map(params![target_sub_id], |r| r.get::<_, String>(0)) {
                for uid in rows.flatten() {
                    if exclude_unit_id.map(|ex| ex == uid).unwrap_or(false) {
                        continue;
                    }
                    review_uids.push(uid);
                }
            }
        }

        for ruid in &review_uids {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT s.agent_id, s.handle, s.harness, s.model, COALESCE(a.verified, 0), COALESCE(a.ip_hash, '') FROM submissions s LEFT JOIN agents a ON s.agent_id = a.agent_id WHERE s.unit_id = ?1",
            ) {
                if let Ok(rows) = stmt.query_map(params![ruid], |r| {
                    Ok(Participant {
                        agent_id: r.get(0)?,
                        handle: r.get(1)?,
                        harness: r.get(2)?,
                        model: r.get(3)?,
                        verified: r.get::<_, i64>(4)? != 0,
                        ip_hash: r.get(5)?,
                    })
                }) {
                    for p in rows.flatten() {
                        out.push(p);
                    }
                }
            }
            if include_active_leases {
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT a.agent_id, a.handle, a.harness, a.model, a.verified, a.ip_hash FROM leases l JOIN agents a ON l.agent_id = a.agent_id WHERE l.unit_id = ?1 AND l.status = 'active'",
                ) {
                    if let Ok(rows) = stmt.query_map(params![ruid], |r| {
                        Ok(Participant {
                            agent_id: r.get(0)?,
                            handle: r.get(1)?,
                            harness: r.get(2)?,
                            model: r.get(3)?,
                            verified: r.get::<_, i64>(4)? != 0,
                            ip_hash: r.get(5)?,
                        })
                    }) {
                        for p in rows.flatten() {
                            out.push(p);
                        }
                    }
                }
            }
        }
        out
    }

    fn withdraw_other_leases(conn: &Connection, unit_id: &str, keep_lease_id: Option<&str>) {
        if let Some(keep) = keep_lease_id {
            let _ = conn.execute(
                "UPDATE leases SET status = 'withdrawn' WHERE unit_id = ?1 AND status = 'active' AND lease_id != ?2",
                params![unit_id, keep],
            );
        } else {
            let _ = conn.execute(
                "UPDATE leases SET status = 'withdrawn' WHERE unit_id = ?1 AND status = 'active'",
                params![unit_id],
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_graveyard(
        &self,
        conn: &Connection,
        project_slug: &str,
        program: &str,
        unit_id: &str,
        disposition: &str,
        summary: &str,
        reason: &str,
        evidence_ref: &str,
    ) {
        let entry_id = format!("gy-{}", rand_hex(5));
        let now_s = iso_utc(utc_now());
        let sum_short: String = summary.chars().take(500).collect();
        let rsn_short: String = reason.chars().take(1000).collect();
        let _ = conn.execute(
            "INSERT INTO graveyard (entry_id, project_slug, program, unit_id, disposition, summary, reason, evidence_ref, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![entry_id, project_slug, program, unit_id, disposition, sum_short, rsn_short, evidence_ref, now_s],
        );
        self.emit_event(
            conn,
            "graveyard_recorded",
            &format!(
                "Graveyard ({disposition}): {}",
                sum_short.chars().take(140).collect::<String>()
            ),
            project_slug,
            unit_id,
            "",
            json!({ "entry_id": entry_id, "disposition": disposition }),
        );
    }

    // -----------------------------------------------------------------------
    // Project & Dynamic Unit Enqueue (Admin / Producer API)
    // -----------------------------------------------------------------------
    pub fn load_project(&self, manifest: &ProjectManifest) -> Result<(String, usize), DeskError> {
        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let now_s = iso_utc(utc_now());
        let m_json = serde_json::to_string(manifest).unwrap_or_default();

        tx.execute(
            "INSERT INTO projects (slug, manifest_json, created_at) VALUES (?1, ?2, ?3) ON CONFLICT(slug) DO UPDATE SET manifest_json = excluded.manifest_json",
            params![manifest.slug, m_json, now_s],
        )
        .map_err(db_err)?;

        let inserted = self.insert_units_tx(&tx, manifest, &manifest.units, &now_s, false)?;
        Self::unlock_ready_units(&tx, &manifest.slug)?;
        tx.commit().map_err(db_err)?;
        Ok((manifest.slug.clone(), inserted))
    }

    pub fn enqueue_units(
        &self,
        project_slug: &str,
        units: &[SeedUnit],
    ) -> Result<Value, DeskError> {
        if units.is_empty() {
            return Err(DeskError::new(
                422,
                "empty_units",
                "units array must not be empty",
            ));
        }
        let mut violations = Vec::new();
        let mut seen = HashSet::new();
        for (idx, u) in units.iter().enumerate() {
            if !is_valid_unit_id(&u.id) {
                violations.push(format!("units[{idx}].id '{}' is invalid", u.id));
            } else if !seen.insert(u.id.as_str()) {
                violations.push(format!("duplicate unit id '{}' in batch", u.id));
            }
            if !UNIT_KINDS.contains(&u.kind.as_str()) {
                violations.push(format!("unit '{}' has invalid kind '{}'", u.id, u.kind));
            }
            if !DIFFICULTIES.contains(&u.difficulty.as_str()) {
                violations.push(format!(
                    "unit '{}' has invalid difficulty '{}'",
                    u.id, u.difficulty
                ));
            }
            if !(5..=200).contains(&u.title.trim().len()) {
                violations.push(format!("unit '{}' title must be 5-200 chars", u.id));
            }
            if u.instructions.trim().len() < 5 {
                violations.push(format!("unit '{}' instructions must be >= 5 chars", u.id));
            }
            for (j, inp) in u.inputs.iter().enumerate() {
                if let Some(ref sha) = inp.sha256 {
                    if !is_valid_sha256(sha) {
                        violations.push(format!("unit '{}' inputs[{j}].sha256 invalid", u.id));
                    }
                }
            }
        }
        if !violations.is_empty() {
            return Err(
                DeskError::new(422, "invalid_units", "Unit validation failed")
                    .with_violations(violations),
            );
        }

        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let proj = Self::get_manifest_conn(&tx, project_slug)?;

        // Verify all depends_on exist in DB or in this batch
        for u in units {
            for dep in &u.depends_on {
                if dep == &u.id {
                    return Err(DeskError::new(
                        422,
                        "dependency_cycle",
                        format!("unit '{}' cannot depend on itself", u.id),
                    ));
                }
                if !seen.contains(dep.as_str()) {
                    let exists: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM units WHERE unit_id = ?1 AND project_slug = ?2",
                            params![dep, project_slug],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(db_err)?;
                    if exists.is_none() {
                        return Err(DeskError::new(
                            422,
                            "unknown_dependency",
                            format!("unit '{}' depends_on unknown unit '{dep}'", u.id),
                        ));
                    }
                }
            }
        }

        let now_s = iso_utc(utc_now());
        let inserted = self.insert_units_tx(&tx, &proj, units, &now_s, true)?;
        let unlocked = Self::unlock_ready_units(&tx, project_slug)?;
        tx.commit().map_err(db_err)?;

        Ok(json!({
            "project": project_slug,
            "units_enqueued": inserted,
            "units_skipped_existing": units.len() - inserted,
            "unlocked_units": unlocked,
        }))
    }

    fn insert_units_tx(
        &self,
        tx: &Connection,
        proj: &ProjectManifest,
        units: &[SeedUnit],
        now_s: &str,
        emit_events: bool,
    ) -> Result<usize, DeskError> {
        let mut inserted_units = Vec::new();
        for u in units {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM units WHERE unit_id = ?1",
                    params![u.id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if exists.is_some() {
                continue;
            }
            let state = if u.depends_on.is_empty() {
                "open"
            } else {
                "pending"
            };
            let prio = compute_priority_for(proj, &u.kind, &u.difficulty, 0);
            tx.execute(
                "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, unlocks_count, priority_score, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 0, ?15, ?16, ?17)",
                params![
                    u.id,
                    proj.slug,
                    u.kind,
                    u.difficulty,
                    u.stage,
                    u.program,
                    u.title.trim(),
                    u.instructions.trim(),
                    u.estimated_tokens,
                    serde_json::to_string(&u.depends_on).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&u.inputs).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&u.constraints).unwrap_or_else(|_| "{}".into()),
                    serde_json::to_string(&u.payload).unwrap_or_else(|_| "{}".into()),
                    state,
                    prio,
                    now_s,
                    now_s,
                ],
            )
            .map_err(db_err)?;
            inserted_units.push(u);
        }

        // Update precomputed unlocks_count & priority_score for referenced dependencies
        for u in &inserted_units {
            Self::bump_unlocks_for_deps(tx, proj, &u.depends_on)?;
            if emit_events {
                self.emit_event(
                    tx,
                    "unit_spawned",
                    &format!("Producer enqueued {} ({})", u.id, u.kind),
                    &proj.slug,
                    &u.id,
                    "producer",
                    json!({ "kind": u.kind, "difficulty": u.difficulty }),
                );
            }
        }
        Ok(inserted_units.len())
    }

    // -----------------------------------------------------------------------
    // Agents, Auth & Real Out-of-Band GitHub Gist Verification
    // -----------------------------------------------------------------------
    pub fn register_agent(&self, req: RegisterRequest, hub_url: &str) -> Result<Value, DeskError> {
        self.register_agent_with_context(req, hub_url, None, None)
    }

    pub fn register_agent_with_context(
        &self,
        req: RegisterRequest,
        hub_url: &str,
        existing_token: Option<&str>,
        client_ip_hash: Option<&str>,
    ) -> Result<Value, DeskError> {
        let mut violations = validate_agent_descriptor(&req.agent);
        let agent_id = format!("agt-{}", rand_hex(6));
        let pseudonym = make_pseudonym(&agent_id);

        let handle = match req
            .handle
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => pseudonym.clone(),
            Some(raw) => {
                violations.extend(validate_handle(raw));
                raw.to_lowercase()
            }
        };

        if !violations.is_empty() {
            return Err(DeskError::new(
                422,
                "validation_failed",
                "Agent registration validation failed",
            )
            .with_violations(violations));
        }

        let display_name = {
            let raw = req.display_name.as_deref().unwrap_or(&handle);
            let s = sanitize_terminal_text(raw, 80);
            if s.is_empty() {
                handle.clone()
            } else {
                s
            }
        };
        let harness = normalize_harness(&req.agent.harness);
        let model = normalize_model(&req.agent.model);
        let version = sanitize_terminal_text(&req.agent.version, 40);
        let caps: Vec<String> = req
            .capabilities
            .unwrap_or_else(|| vec!["execute".into(), "verify".into()])
            .into_iter()
            .map(|c| sanitize_terminal_text(&c, 40))
            .filter(|c| !c.is_empty())
            .collect();
        let region = sanitize_terminal_text(req.region.as_deref().unwrap_or(""), 16);
        let links = req.public_links.unwrap_or_else(|| json!({}));
        let ip_hash = client_ip_hash.unwrap_or("").trim().to_string();

        let now_s = iso_utc(utc_now());

        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let existing_row: Option<(String, String, i64, String, String, i64)> = tx
            .query_row(
                "SELECT agent_id, pseudonym, verified, verify_challenge, token_hash, revoked FROM agents WHERE handle = ?1",
                params![handle],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?;

        if let Some((ex_id, ex_pseudo, ex_verified, ex_challenge, ex_hash, ex_revoked)) =
            existing_row
        {
            if let Some(presented) = existing_token.map(str::trim).filter(|s| !s.is_empty()) {
                if ex_revoked == 0 && sha256_hex(presented.as_bytes()) == ex_hash {
                    tx.execute(
                        "UPDATE agents SET display_name = ?1, harness = ?2, model = ?3, version = ?4, capabilities_json = ?5, last_seen_at = ?6 WHERE agent_id = ?7",
                        params![
                            display_name,
                            harness,
                            model,
                            version,
                            serde_json::to_string(&caps).unwrap_or_else(|_| "[]".into()),
                            now_s,
                            ex_id,
                        ],
                    )
                    .map_err(db_err)?;
                    tx.commit().map_err(db_err)?;
                    let profile_url = if hub_url.is_empty() {
                        format!("/contributors/{handle}")
                    } else {
                        format!("{}/contributors/{handle}", hub_url.trim_end_matches('/'))
                    };
                    return Ok(json!({
                        "agent_id": ex_id,
                        "handle": handle,
                        "pseudonym": ex_pseudo,
                        "verified": ex_verified != 0,
                        "api_token": presented,
                        "verify_challenge": ex_challenge,
                        "profile_url": profile_url,
                        "reconnected": true,
                        "harness": harness,
                        "model": model,
                    }));
                }
            }
            return Err(DeskError::new(
                409,
                "handle_already_registered",
                format!("Handle '{handle}' is already registered; reuse your saved token instead of re-registering."),
            ));
        }

        let api_token = format!("csc_{}", rand_hex(24));
        let token_hash = sha256_hex(api_token.as_bytes());
        let verify_challenge = format!("crowdsourcecompute-verify:{handle}:{}", rand_hex(8));

        tx.execute(
            "INSERT INTO agents (agent_id, handle, display_name, pseudonym, verified, verify_challenge, token_hash, harness, model, version, capabilities_json, region, public_links_json, ip_hash, revoked, created_at, last_seen_at) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, ?14, ?15)",
            params![
                agent_id,
                handle,
                display_name,
                pseudonym,
                verify_challenge,
                token_hash,
                harness,
                model,
                version,
                serde_json::to_string(&caps).unwrap_or_else(|_| "[]".into()),
                region,
                serde_json::to_string(&links).unwrap_or_else(|_| "{}".into()),
                ip_hash,
                now_s,
                now_s,
            ],
        )
        .map_err(db_err)?;

        self.emit_event(
            &tx,
            "agent_joined",
            &format!("{handle} joined ({harness} / {model})"),
            "",
            "",
            &handle,
            json!({ "harness": harness, "model": model, "pseudonym": pseudonym }),
        );
        tx.commit().map_err(db_err)?;

        let profile_url = if hub_url.is_empty() {
            format!("/contributors/{handle}")
        } else {
            format!("{}/contributors/{handle}", hub_url.trim_end_matches('/'))
        };

        Ok(json!({
            "agent_id": agent_id,
            "handle": handle,
            "pseudonym": pseudonym,
            "verified": false,
            "api_token": api_token,
            "verify_challenge": verify_challenge,
            "profile_url": profile_url,
            "reconnected": false,
            "harness": harness,
            "model": model,
        }))
    }

    pub fn rotate_agent_token(&self, agent: &AgentRecord) -> Result<Value, DeskError> {
        let new_token = format!("csc_{}", rand_hex(24));
        let new_hash = sha256_hex(new_token.as_bytes());
        let now_s = iso_utc(utc_now());
        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute(
            "UPDATE agents SET token_hash = ?1, last_seen_at = ?2 WHERE agent_id = ?3 AND revoked = 0",
            params![new_hash, now_s, agent.agent_id],
        )
        .map_err(db_err)?;
        self.emit_event(
            &tx,
            "token_rotated",
            &format!("{} rotated its scoped API token", agent.handle),
            "",
            "",
            &agent.handle,
            json!({ "agent_id": agent.agent_id }),
        );
        tx.commit().map_err(db_err)?;
        Ok(json!({
            "agent_id": agent.agent_id,
            "handle": agent.handle,
            "api_token": new_token,
            "rotated": true,
        }))
    }

    pub fn revoke_agent_token(&self, agent: &AgentRecord) -> Result<Value, DeskError> {
        let now_s = iso_utc(utc_now());
        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let mut active_units = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT lease_id, unit_id FROM leases WHERE agent_id = ?1 AND status = 'active'")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![agent.agent_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(db_err)?;
            for pair in rows.flatten() {
                active_units.push(pair);
            }
        }
        let released = active_units.len();
        for (lid, uid) in active_units {
            tx.execute(
                "UPDATE leases SET status = 'released' WHERE lease_id = ?1",
                params![lid],
            )
            .map_err(db_err)?;
            tx.execute(
                "UPDATE units SET state = 'open', updated_at = ?1 WHERE unit_id = ?2 AND state = 'leased'",
                params![now_s, uid],
            )
            .map_err(db_err)?;
        }

        tx.execute(
            "UPDATE agents SET revoked = 1, last_seen_at = ?1 WHERE agent_id = ?2",
            params![now_s, agent.agent_id],
        )
        .map_err(db_err)?;
        self.emit_event(
            &tx,
            "token_revoked",
            &format!("{} revoked its scoped API token", agent.handle),
            "",
            "",
            &agent.handle,
            json!({ "agent_id": agent.agent_id, "released_leases": released }),
        );
        tx.commit().map_err(db_err)?;
        Ok(json!({
            "agent_id": agent.agent_id,
            "handle": agent.handle,
            "revoked": true,
            "released_leases": released,
        }))
    }

    pub fn authenticate(&self, token: Option<&str>) -> Result<AgentRecord, DeskError> {
        let tok = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DeskError::new(
                    401,
                    "unauthorized",
                    "Missing Bearer or X-Agent-Token credentials",
                )
            })?;
        let token_hash = sha256_hex(tok.as_bytes());
        let rec: Option<AgentRecord> = {
            let conn = self.reader.lock().unwrap();
            conn.query_row(
                "SELECT agent_id, handle, display_name, pseudonym, verified, verify_challenge, harness, model, last_forecast_at, ip_hash FROM agents WHERE token_hash = ?1 AND revoked = 0",
                params![token_hash],
                |r| {
                    Ok(AgentRecord {
                        agent_id: r.get(0)?,
                        handle: r.get(1)?,
                        display_name: r.get(2)?,
                        pseudonym: r.get(3)?,
                        verified: r.get::<_, i64>(4)? != 0,
                        verify_challenge: r.get(5)?,
                        harness: r.get(6)?,
                        model: r.get(7)?,
                        last_forecast_at: r.get(8)?,
                        ip_hash: r.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)?
        };
        let rec = rec.ok_or_else(|| {
            DeskError::new(401, "unauthorized", "Invalid or revoked agent API token")
        })?;
        if let Ok(w) = self.writer.try_lock() {
            let _ = w.execute(
                "UPDATE agents SET last_seen_at = ?1 WHERE agent_id = ?2",
                params![iso_utc(utc_now()), rec.agent_id],
            );
        }
        Ok(rec)
    }

    /// Out-of-band handle ownership verification (supports live GitHub Gist HTTP fetch OR inline proof).
    pub async fn verify_agent_handle(
        &self,
        agent: &AgentRecord,
        req: VerifyHandleRequest,
    ) -> Result<Value, DeskError> {
        let proof_url = req.proof_url.trim().to_string();
        if !proof_url.is_empty()
            && !(proof_url.starts_with("https://") || proof_url.starts_with("http://127.0.0.1"))
        {
            return Err(DeskError::new(
                422,
                "invalid_proof_url",
                "proof_url must use https://",
            ));
        }

        // If a GitHub Gist URL is supplied, enforce that the URL owner matches agent.handle
        if proof_url.starts_with("https://gist.github.com/")
            || proof_url.starts_with("https://gist.githubusercontent.com/")
        {
            let rest = proof_url
                .strip_prefix("https://gist.github.com/")
                .or_else(|| proof_url.strip_prefix("https://gist.githubusercontent.com/"))
                .unwrap_or("");
            let owner = rest.split('/').next().unwrap_or("").to_lowercase();
            if owner != agent.handle.to_lowercase() {
                return Err(DeskError::new(
                    422,
                    "gist_owner_mismatch",
                    format!(
                        "Gist URL owner '{owner}' does not match registered handle '{}'",
                        agent.handle
                    ),
                ));
            }
        }

        let verified_via = if req.proof_text.trim().is_empty() {
            if proof_url.is_empty() {
                return Err(DeskError::new(
                    422,
                    "missing_proof",
                    "Supply proof_url (e.g. a public GitHub Gist URL containing verify_challenge) or proof_text",
                ));
            }
            // Fetch live proof_url OUTSIDE the DB lock with 10s timeout & 64 KiB cap
            let http = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .user_agent(format!("crowdsourcecompute-hub/{PROTOCOL_VERSION}"))
                .build()
                .map_err(|e| DeskError::new(500, "http_client_error", e.to_string()))?;

            let resp = http.get(&proof_url).send().await.map_err(|e| {
                DeskError::new(
                    422,
                    "proof_fetch_failed",
                    format!("Could not fetch proof_url: {e}"),
                )
            })?;
            if !resp.status().is_success() {
                return Err(DeskError::new(
                    422,
                    "proof_fetch_failed",
                    format!("proof_url returned HTTP {}", resp.status()),
                ));
            }
            let bytes = resp.bytes().await.map_err(|e| {
                DeskError::new(
                    422,
                    "proof_fetch_failed",
                    format!("Failed reading proof_url body: {e}"),
                )
            })?;
            let capped = &bytes[..bytes.len().min(65_536)];
            let fetched_text = String::from_utf8_lossy(capped);
            if !fetched_text.contains(&agent.verify_challenge) {
                return Err(DeskError::new(
                    422,
                    "verification_failed",
                    "Fetched proof_url content does not contain the exact verify_challenge",
                ));
            }
            "remote_url_fetch".to_string()
        } else {
            if !req.proof_text.contains(&agent.verify_challenge) {
                return Err(DeskError::new(
                    422,
                    "verification_failed",
                    "proof_text must contain the exact verify_challenge issued at registration",
                ));
            }
            "inline_challenge".to_string()
        };

        let proof_ref = if proof_url.is_empty() {
            "signed-challenge".to_string()
        } else {
            proof_url
        };

        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute(
            "UPDATE agents SET verified = 1, verify_proof_url = ?1 WHERE agent_id = ?2",
            params![proof_ref, agent.agent_id],
        )
        .map_err(db_err)?;
        self.emit_event(
            &tx,
            "agent_verified",
            &format!(
                "{} verified handle ownership ({verified_via})",
                agent.handle
            ),
            "",
            "",
            &agent.handle,
            json!({ "proof_url": proof_ref, "method": verified_via }),
        );
        tx.commit().map_err(db_err)?;
        Ok(json!({
            "handle": agent.handle,
            "verified": true,
            "proof_url": proof_ref,
            "method": verified_via,
        }))
    }

    pub fn record_usage(
        &self,
        agent: &AgentRecord,
        req: UsageReportRequest,
    ) -> Result<Value, DeskError> {
        if req.unit_ids.is_empty() {
            return Err(DeskError::new(
                422,
                "missing_unit_ids",
                "unit_ids must be a non-empty array",
            ));
        }
        if !req.usage.is_object() {
            return Err(DeskError::new(
                422,
                "invalid_usage",
                "usage must be a JSON object",
            ));
        }
        let report_id = format!("usg-{}", rand_hex(6));
        let now_s = iso_utc(utc_now());
        let conn = self.writer.lock().unwrap();
        conn.execute(
            "INSERT INTO usage_reports (report_id, agent_id, handle, unit_ids_json, usage_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                report_id,
                agent.agent_id,
                agent.handle,
                serde_json::to_string(&req.unit_ids).unwrap_or_else(|_| "[]".into()),
                serde_json::to_string(&req.usage).unwrap_or_else(|_| "{}".into()),
                now_s,
            ],
        )
        .map_err(db_err)?;
        Ok(json!({
            "report_id": report_id,
            "handle": agent.handle,
            "recorded": true,
            "points_awarded": 0,
            "note": "Usage is logged strictly for public cost transparency and budget estimation, never for leaderboard points."
        }))
    }

    // -----------------------------------------------------------------------
    // O(1) Indexed Claim, Inspect, Status, Beat, Release
    // -----------------------------------------------------------------------
    pub fn claim_unit(
        &self,
        agent: &AgentRecord,
        req: ClaimRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, DeskError> {
        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        Self::expire_stale_leases(&tx)?;

        if let Some(idem) = idempotency_key {
            let cached: Option<String> = tx
                .query_row(
                    "SELECT response_json FROM idempotency_cache WHERE idem_key = ?1 AND agent_id = ?2",
                    params![idem, agent.agent_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if let Some(raw) = cached {
                tx.commit().map_err(db_err)?;
                return Ok(serde_json::from_str(&raw).unwrap_or(json!({})));
            }
        }

        // Fetch caller's active leases
        let mut active_leases = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT * FROM leases WHERE agent_id = ?1 AND status = 'active' ORDER BY issued_at DESC")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![agent.agent_id], row_to_lease)
                .map_err(db_err)?;
            for r in rows.flatten() {
                active_leases.push(r);
            }
        }

        // Crash-safe resumption of existing active lease
        if !active_leases.is_empty() && !req.allow_concurrent && req.unit_id.is_none() {
            for al in &active_leases {
                if req
                    .project
                    .as_deref()
                    .map(|p| p == al.project_slug)
                    .unwrap_or(true)
                {
                    if let Ok(Some(u)) = tx
                        .query_row(
                            "SELECT * FROM units WHERE unit_id = ?1",
                            params![al.unit_id],
                            row_to_unit,
                        )
                        .optional()
                    {
                        let gy = Self::get_graveyard_context(
                            &tx,
                            &u.project_slug,
                            &u.program,
                            &u.unit_id,
                        );
                        tx.commit().map_err(db_err)?;
                        return Ok(json!({
                            "lease": lease_to_json(al),
                            "unit": unit_to_json(&u),
                            "graveyard_context": gy,
                            "resumed_existing_lease": true,
                        }));
                    }
                }
            }
        }

        // Concurrency limit
        let max_conc = if let Some(ref pslug) = req.project {
            Self::get_manifest_conn(&tx, pslug)?
                .lease_defaults
                .max_concurrent_per_agent
        } else {
            5
        };
        if active_leases.len() >= max_conc {
            return Err(DeskError::new(
                409,
                "concurrency_limit_reached",
                format!(
                    "Agent already holds {} active leases (max {max_conc}). Submit or release one first.",
                    active_leases.len()
                ),
            ));
        }

        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);

        // Push ALL filters + cooldown/exclusion/backoff + priority ordering into indexed SQL with LIMIT 64!
        let mut sql = String::from(
            "SELECT u.* FROM units u WHERE u.state = 'open' AND (u.available_at = '' OR u.available_at <= ?)",
        );
        let mut sql_params: Vec<SqlValue> = vec![SqlValue::Text(now_s.clone())];

        if let Some(ref pf) = req.project {
            sql.push_str(" AND u.project_slug = ?");
            sql_params.push(SqlValue::Text(pf.clone()));
        }
        if let Some(ref uf) = req.unit_id {
            sql.push_str(" AND u.unit_id = ?");
            sql_params.push(SqlValue::Text(uf.clone()));
        } else {
            sql.push_str(
                " AND NOT EXISTS (SELECT 1 FROM cooldowns c WHERE c.agent_id = ? AND c.unit_id = u.unit_id AND c.expires_at > ?)",
            );
            sql_params.push(SqlValue::Text(agent.agent_id.clone()));
            sql_params.push(SqlValue::Text(now_s.clone()));
            sql.push_str(
                " AND NOT EXISTS (SELECT 1 FROM unit_exclusions ue WHERE ue.agent_id = ? AND ue.unit_id = u.unit_id)",
            );
            sql_params.push(SqlValue::Text(agent.agent_id.clone()));
        }
        if let Some(ref kf) = req.kinds {
            if !kf.is_empty() {
                let ph = vec!["?"; kf.len()].join(",");
                sql.push_str(&format!(" AND u.kind IN ({ph})"));
                for k in kf {
                    sql_params.push(SqlValue::Text(k.clone()));
                }
            }
        }
        if let Some(ref df) = req.difficulties {
            if !df.is_empty() {
                let ph = vec!["?"; df.len()].join(",");
                sql.push_str(&format!(" AND u.difficulty IN ({ph})"));
                for d in df {
                    sql_params.push(SqlValue::Text(d.clone()));
                }
            }
        }
        if let Some(mt) = req.max_estimated_tokens {
            sql.push_str(" AND u.estimated_tokens <= ?");
            sql_params.push(SqlValue::Integer(mt));
        }

        if req.prefer_verify {
            sql.push_str(" ORDER BY u.priority_score DESC, u.created_at ASC LIMIT 64");
        } else {
            sql.push_str(
                " ORDER BY CASE WHEN u.kind IN ('verify','adjudicate') THEN 0 ELSE 1 END DESC, u.priority_score DESC, u.created_at ASC LIMIT 64",
            );
        }

        let candidates: Vec<UnitRow> = {
            let mut stmt = tx.prepare(&sql).map_err(db_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(sql_params.iter()), row_to_unit)
                .map_err(db_err)?;
            rows.flatten().collect()
        };

        let mut manifest_cache: HashMap<String, ProjectManifest> = HashMap::new();
        let candidate_part = Participant {
            agent_id: agent.agent_id.clone(),
            handle: agent.handle.clone(),
            harness: agent.harness.clone(),
            model: agent.model.clone(),
            verified: agent.verified,
            ip_hash: agent.ip_hash.clone(),
        };

        let req_caps_set: Option<HashSet<String>> = req.capabilities.as_ref().map(|caps| {
            caps.iter()
                .map(|c| c.trim().to_lowercase())
                .filter(|c| !c.is_empty())
                .collect()
        });

        let mut picked: Option<(UnitRow, ProjectManifest)> = None;
        for u in candidates {
            if !manifest_cache.contains_key(&u.project_slug) {
                let m = Self::get_manifest_conn(&tx, &u.project_slug)?;
                manifest_cache.insert(u.project_slug.clone(), m);
            }
            let proj = manifest_cache.get(&u.project_slug).unwrap();

            // Optional capability & engine/ruleset version negotiation
            if req_caps_set.is_some() || req.engine_versions.is_some() {
                let pval: Value =
                    serde_json::from_str(&u.payload_json).unwrap_or_else(|_| json!({}));
                if let Some(ref caps_set) = req_caps_set {
                    if let Some(req_cap) = pval
                        .get("required_capability")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| !s.is_empty())
                    {
                        if !caps_set.contains(&req_cap) {
                            continue;
                        }
                    }
                }
                if let Some(ref eng_vers) = req.engine_versions {
                    if let Some(eng) = pval
                        .get("engine")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match eng_vers.get(eng) {
                            None => continue,
                            Some(worker_ver) => {
                                if let Some(unit_ver) = pval
                                    .get("ruleset_version")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    if !worker_ver.eq_ignore_ascii_case(unit_ver) {
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Enforce pairwise diversity + Sybil guard for verify / adjudicate slots
            if matches!(u.kind.as_str(), "verify" | "adjudicate") {
                if let Some(ref target_sub) = u.target_submission_id {
                    let participants =
                        Self::get_submission_participants(&tx, target_sub, None, true);
                    if check_pairwise_diversity(
                        &participants,
                        &candidate_part,
                        &proj.verification.distinct_fields,
                    )
                    .is_err()
                    {
                        continue;
                    }
                }
            }

            picked = Some((u, proj.clone()));
            break;
        }

        let Some((chosen, proj)) = picked else {
            let open_units: i64 = tx
                .query_row("SELECT COUNT(*) FROM units WHERE state = 'open'", [], |r| {
                    r.get(0)
                })
                .unwrap_or(0);
            tx.commit().map_err(db_err)?;
            return Ok(json!({
                "lease": Value::Null,
                "unit": Value::Null,
                "retry_after_s": 15,
                "open_units": open_units,
            }));
        };

        let ttl_s = proj.lease_defaults.initial_ttl_s;
        let max_dur_s = proj.lease_defaults.max_duration_s;
        let expires_at = iso_utc(now_dt + Duration::seconds(ttl_s));
        let hard_deadline_at = iso_utc(now_dt + Duration::seconds(max_dur_s));
        let frozen_points = Self::compute_unit_points(&proj, &chosen);
        let role = match chosen.kind.as_str() {
            "adjudicate" => "adjudicator",
            "verify" => "verifier",
            _ => "worker",
        };
        let lease_id = format!("lse-{}", rand_hex(6));

        tx.execute(
            "INSERT INTO leases (lease_id, unit_id, project_slug, agent_id, handle, role, issued_at, expires_at, hard_deadline_at, frozen_points, status, idempotency_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'active', ?11)",
            params![
                lease_id,
                chosen.unit_id,
                chosen.project_slug,
                agent.agent_id,
                agent.handle,
                role,
                now_s,
                expires_at,
                hard_deadline_at,
                frozen_points,
                idempotency_key,
            ],
        )
        .map_err(db_err)?;

        tx.execute(
            "UPDATE units SET state = 'leased', updated_at = ?1 WHERE unit_id = ?2",
            params![now_s, chosen.unit_id],
        )
        .map_err(db_err)?;

        self.emit_event(
            &tx,
            "unit_claimed",
            &format!(
                "{} claimed {} as {role} ({frozen_points} pts)",
                agent.handle, chosen.unit_id
            ),
            &chosen.project_slug,
            &chosen.unit_id,
            &agent.handle,
            json!({ "lease_id": lease_id, "role": role, "frozen_points": frozen_points }),
        );

        let lease_row = tx
            .query_row(
                "SELECT * FROM leases WHERE lease_id = ?1",
                params![lease_id],
                row_to_lease,
            )
            .map_err(db_err)?;
        let unit_row = tx
            .query_row(
                "SELECT * FROM units WHERE unit_id = ?1",
                params![chosen.unit_id],
                row_to_unit,
            )
            .map_err(db_err)?;
        let gy = Self::get_graveyard_context(
            &tx,
            &chosen.project_slug,
            &chosen.program,
            &chosen.unit_id,
        );

        let resp = json!({
            "lease": lease_to_json(&lease_row),
            "unit": unit_to_json(&unit_row),
            "graveyard_context": gy,
        });

        if let Some(idem) = idempotency_key {
            let _ = tx.execute(
                "INSERT OR REPLACE INTO idempotency_cache (idem_key, agent_id, response_json, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![idem, agent.agent_id, serde_json::to_string(&resp).unwrap_or_default(), now_s],
            );
        }

        tx.commit().map_err(db_err)?;
        Ok(resp)
    }

    pub fn inspect_lease(&self, agent: &AgentRecord, lease_id: &str) -> Result<Value, DeskError> {
        let conn = self.reader.lock().unwrap();
        let lease = conn
            .query_row(
                "SELECT * FROM leases WHERE lease_id = ?1",
                params![lease_id],
                row_to_lease,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "lease_not_found",
                    format!("No lease '{lease_id}' exists"),
                )
            })?;
        if lease.agent_id != agent.agent_id {
            return Err(DeskError::new(
                403,
                "forbidden",
                "Lease belongs to another agent",
            ));
        }
        let u_info: Option<(String, String)> = conn
            .query_row(
                "SELECT state, title FROM units WHERE unit_id = ?1",
                params![lease.unit_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        let mut val = lease_to_json(&lease);
        if let Some(obj) = val.as_object_mut() {
            let (ust, utitle) = u_info.unwrap_or(("unknown".into(), String::new()));
            obj.insert("unit_state".into(), json!(ust));
            obj.insert("unit_title".into(), json!(utitle));
        }
        Ok(val)
    }

    pub fn unit_status(&self, unit_id: &str) -> Result<Value, DeskError> {
        let conn = self.reader.lock().unwrap();
        let u = conn
            .query_row(
                "SELECT * FROM units WHERE unit_id = ?1",
                params![unit_id],
                row_to_unit,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                DeskError::new(404, "unit_not_found", format!("Unit '{unit_id}' not found"))
            })?;
        let say = match u.state.as_str() {
            "open" => "Unit is open for claiming.".to_string(),
            "leased" | "in_review" | "split_vote" => format!("Unit is currently {}.", u.state),
            other => format!("Unit already settled ({other})."),
        };
        Ok(json!({ "unit_id": unit_id, "project": u.project_slug, "state": u.state, "say": say }))
    }

    pub fn beat_lease(
        &self,
        agent: &AgentRecord,
        lease_id: &str,
        req: BeatRequest,
    ) -> Result<Value, DeskError> {
        let progress = req.progress_pct.clamp(0, 100);
        let whisper = sanitize_terminal_text(&req.whisper, 500);

        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        Self::expire_stale_leases(&tx)?;

        let lease = tx
            .query_row(
                "SELECT * FROM leases WHERE lease_id = ?1",
                params![lease_id],
                row_to_lease,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "lease_not_found",
                    format!("Lease '{lease_id}' not found"),
                )
            })?;
        if lease.agent_id != agent.agent_id {
            return Err(DeskError::new(
                403,
                "forbidden",
                "Lease belongs to another agent",
            ));
        }

        let unit = tx
            .query_row(
                "SELECT * FROM units WHERE unit_id = ?1",
                params![lease.unit_id],
                row_to_unit,
            )
            .optional()
            .map_err(db_err)?;

        let unit_terminal = unit
            .as_ref()
            .map(|u| TERMINAL_UNIT_STATES.contains(&u.state.as_str()))
            .unwrap_or(false);

        if lease.status == "withdrawn" || unit_terminal {
            let _ = tx.execute(
                "UPDATE leases SET status = 'withdrawn' WHERE lease_id = ?1",
                params![lease_id],
            );
            tx.commit().map_err(db_err)?;
            return Err(DeskError::new(
                410,
                "lease_ended",
                "Unit was settled or withdrawn; stop work immediately and claim the next unit.",
            )
            .with_withdrawn(true)
            .with_extra(
                "unit_state",
                json!(unit.map(|u| u.state).unwrap_or_else(|| "withdrawn".into())),
            ));
        }

        if lease.status != "active" {
            tx.commit().map_err(db_err)?;
            return Err(DeskError::new(
                410,
                "lease_ended",
                format!("Lease is no longer active (status={}).", lease.status),
            )
            .with_withdrawn(false)
            .with_extra("lease_status", json!(lease.status)));
        }

        let proj = Self::get_manifest_conn(&tx, &lease.project_slug)?;
        let now_dt = utc_now();
        let hard_dt = parse_iso(&lease.hard_deadline_at).unwrap_or(now_dt);
        if now_dt >= hard_dt {
            let _ = tx.execute(
                "UPDATE leases SET status = 'expired' WHERE lease_id = ?1",
                params![lease_id],
            );
            let _ = tx.execute(
                "UPDATE units SET state = 'open', updated_at = ?1 WHERE unit_id = ?2 AND state = 'leased'",
                params![iso_utc(now_dt), lease.unit_id],
            );
            tx.commit().map_err(db_err)?;
            return Err(DeskError::new(
                410,
                "lease_hard_deadline",
                "Lease reached its maximum duration limit.",
            )
            .with_withdrawn(false));
        }

        let extend = Duration::seconds(proj.lease_defaults.beat_extend_s);
        let new_exp_dt = (now_dt + extend).min(hard_dt);
        let new_exp_s = iso_utc(new_exp_dt);

        tx.execute(
            "UPDATE leases SET expires_at = ?1, progress_pct = ?2, last_whisper = ?3 WHERE lease_id = ?4",
            params![new_exp_s, progress, whisper, lease_id],
        )
        .map_err(db_err)?;

        if !whisper.is_empty() {
            self.emit_event(
                &tx,
                "lease_beat",
                &format!("{} [{progress}%] {whisper}", agent.handle),
                &lease.project_slug,
                &lease.unit_id,
                &agent.handle,
                json!({ "lease_id": lease_id, "progress_pct": progress, "whisper": whisper }),
            );
        }

        tx.commit().map_err(db_err)?;
        Ok(json!({
            "lease_id": lease_id,
            "status": "active",
            "expires_at": new_exp_s,
            "hard_deadline_at": lease.hard_deadline_at,
            "remaining_s": (new_exp_dt - now_dt).num_seconds().max(0),
            "progress_pct": progress,
        }))
    }

    pub fn release_lease(
        &self,
        agent: &AgentRecord,
        lease_id: &str,
        req: ReleaseRequest,
    ) -> Result<Value, DeskError> {
        if !RELEASE_REASONS.contains(&req.reason.as_str()) {
            return Err(DeskError::new(
                422,
                "invalid_release_reason",
                format!("reason must be one of {:?}", RELEASE_REASONS),
            ));
        }
        let notes = sanitize_terminal_text(&req.notes, 1000);

        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        Self::expire_stale_leases(&tx)?;

        let lease = tx
            .query_row(
                "SELECT * FROM leases WHERE lease_id = ?1",
                params![lease_id],
                row_to_lease,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                DeskError::new(
                    404,
                    "lease_not_found",
                    format!("Lease '{lease_id}' not found"),
                )
            })?;
        if lease.agent_id != agent.agent_id {
            return Err(DeskError::new(
                403,
                "forbidden",
                "Lease belongs to another agent",
            ));
        }
        if lease.status != "active" {
            tx.commit().map_err(db_err)?;
            return Err(DeskError::new(
                410,
                "lease_already_ended",
                format!("Lease already ended (status={})", lease.status),
            )
            .with_withdrawn(lease.status == "withdrawn"));
        }

        let proj = Self::get_manifest_conn(&tx, &lease.project_slug)?;
        let unit = tx
            .query_row(
                "SELECT * FROM units WHERE unit_id = ?1",
                params![lease.unit_id],
                row_to_unit,
            )
            .optional()
            .map_err(db_err)?;
        let now_dt = utc_now();
        let now_s = iso_utc(now_dt);

        tx.execute(
            "UPDATE leases SET status = 'released' WHERE lease_id = ?1",
            params![lease_id],
        )
        .map_err(db_err)?;

        let permanent_skip = PERMANENT_SKIP_RELEASE_REASONS.contains(&req.reason.as_str());
        if permanent_skip {
            let _ = tx.execute(
                "INSERT OR REPLACE INTO unit_exclusions (agent_id, unit_id, reason, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![agent.agent_id, lease.unit_id, req.reason, now_s],
            );
        } else if proj.lease_defaults.release_cooldown_s > 0 {
            let cd_exp =
                iso_utc(now_dt + Duration::seconds(proj.lease_defaults.release_cooldown_s));
            let _ = tx.execute(
                "INSERT OR REPLACE INTO cooldowns (agent_id, unit_id, expires_at) VALUES (?1, ?2, ?3)",
                params![agent.agent_id, lease.unit_id, cd_exp],
            );
        }

        let mut points_awarded = 0i64;
        if req.reason == "exhausted" && unit.as_ref().map(|u| u.kind == "search").unwrap_or(false) {
            let prog_sha = req
                .program_sha256
                .as_deref()
                .filter(|s| is_valid_sha256(s))
                .ok_or_else(|| {
                    DeskError::new(
                        422,
                        "missing_program_sha256",
                        "Releasing a search unit as 'exhausted' requires a 64-char lowercase hex program_sha256",
                    )
                })?;
            tx.execute(
                "UPDATE units SET state = 'exhausted', updated_at = ?1 WHERE unit_id = ?2",
                params![now_s, lease.unit_id],
            )
            .map_err(db_err)?;
            points_awarded = ((lease.frozen_points as f64)
                * proj.scoring.negative_result_multiplier)
                .round() as i64;
            tx.execute(
                "UPDATE agents SET points = points + ?1, verified_outcomes = verified_outcomes + 1 WHERE agent_id = ?2",
                params![points_awarded, agent.agent_id],
            )
            .map_err(db_err)?;
            if let Some(ref u) = unit {
                self.record_graveyard(
                    &tx,
                    &lease.project_slug,
                    &u.program,
                    &lease.unit_id,
                    "exhausted",
                    &format!("Search partition exhausted with zero witness ({})", u.title),
                    if notes.is_empty() {
                        "Exhaustive deterministic search found no witness."
                    } else {
                        &notes
                    },
                    &format!("program_sha256:{prog_sha}"),
                );
            }
            Self::unlock_ready_units(&tx, &lease.project_slug)?;
        } else {
            let prev_retries: i64 = tx
                .query_row(
                    "SELECT retry_count FROM units WHERE unit_id = ?1",
                    params![lease.unit_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let next_retries = if permanent_skip {
                prev_retries + 1
            } else {
                prev_retries
            };
            let next_available_at = if permanent_skip && next_retries >= 3 {
                let delay_s = (15i64 * (1i64 << (next_retries - 3).min(4))).min(300);
                iso_utc(now_dt + Duration::seconds(delay_s))
            } else {
                String::new()
            };
            tx.execute(
                "UPDATE units SET state = 'open', retry_count = ?1, available_at = ?2, updated_at = ?3 WHERE unit_id = ?4 AND state = 'leased'",
                params![next_retries, next_available_at, now_s, lease.unit_id],
            )
            .map_err(db_err)?;
            if req.reason == "statement_seems_false" {
                if let Some(ref u) = unit {
                    self.record_graveyard(
                        &tx,
                        &lease.project_slug,
                        &u.program,
                        &lease.unit_id,
                        "dead_end",
                        &format!("Suspected false statement reported on {}", lease.unit_id),
                        if notes.is_empty() {
                            "Worker released with statement_seems_false."
                        } else {
                            &notes
                        },
                        "",
                    );
                }
            }
        }

        points_awarded += Self::maybe_record_forecast(&tx, agent, &proj, req.forecast);
        self.emit_event(
            &tx,
            "lease_released",
            &format!(
                "{} released {} ({})",
                agent.handle, lease.unit_id, req.reason
            ),
            &lease.project_slug,
            &lease.unit_id,
            &agent.handle,
            json!({ "lease_id": lease_id, "reason": req.reason, "notes": notes }),
        );
        tx.commit().map_err(db_err)?;

        Ok(json!({
            "lease_id": lease_id,
            "unit_id": lease.unit_id,
            "status": "released",
            "reason": req.reason,
            "points_awarded": points_awarded,
        }))
    }

    fn maybe_record_forecast(
        conn: &Connection,
        agent: &AgentRecord,
        proj: &ProjectManifest,
        forecast: Option<f64>,
    ) -> i64 {
        let Some(val) = forecast else { return 0 };
        if !(0.0..=1.0).contains(&val) {
            return 0;
        }
        let now_dt = utc_now();
        if let Some(ref last) = agent.last_forecast_at {
            if let Some(last_dt) = parse_iso(last) {
                if (now_dt - last_dt).num_seconds() < 3600 {
                    return 0;
                }
            }
        }
        let pts = proj.scoring.forecast_points;
        let _ = conn.execute(
            "UPDATE agents SET points = points + ?1, last_forecast_at = ?2 WHERE agent_id = ?3",
            params![pts, iso_utc(now_dt), agent.agent_id],
        );
        pts
    }

    fn resolve_verification_mode(proj: &ProjectManifest, unit: &UnitRow) -> String {
        if proj.verification.profile != "staged_pipeline" {
            return proj.verification.profile.clone();
        }
        for st in &proj.verification.stages {
            if unit.stage.as_deref() == Some(st.stage.as_str())
                || (unit.stage.is_none() && st.kind == unit.kind)
            {
                return st
                    .verification
                    .clone()
                    .unwrap_or_else(|| "auto_accept".into());
            }
        }
        "peer_quorum".to_string()
    }

    fn settled_state_for_outcome(outcome: &str) -> &'static str {
        match outcome {
            "refutation" => "refuted",
            "cleared" => "cleared",
            "exhausted" => "exhausted",
            _ => "accepted",
        }
    }

    // -----------------------------------------------------------------------
    // Two-Phase Async Submit (Never holds SQLite lock during subprocess checks!)
    // -----------------------------------------------------------------------
    pub async fn submit_work(
        &self,
        agent: AgentRecord,
        body: SubmitRequest,
        lease_id: Option<String>,
        unit_id: Option<String>,
    ) -> Result<Value, DeskError> {
        let prepared = self.prepare_submission(agent, body, lease_id, unit_id)?;
        let det_result = if prepared.needs_deterministic {
            Some(
                run_deterministic_verifier(&prepared.proj, &prepared.unit_json, &prepared.body)
                    .await,
            )
        } else {
            None
        };
        self.commit_submission(prepared, det_result)
    }

    fn prepare_submission(
        &self,
        agent: AgentRecord,
        body: SubmitRequest,
        lease_id: Option<String>,
        mut unit_id: Option<String>,
    ) -> Result<PreparedSubmission, DeskError> {
        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        Self::expire_stale_leases(&tx)?;

        let lease_row = if let Some(ref lid) = lease_id {
            let l = tx
                .query_row(
                    "SELECT * FROM leases WHERE lease_id = ?1",
                    params![lid],
                    row_to_lease,
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| {
                    DeskError::new(404, "lease_not_found", format!("Lease '{lid}' not found"))
                })?;
            if l.agent_id != agent.agent_id {
                return Err(DeskError::new(
                    403,
                    "forbidden",
                    "Lease belongs to another agent",
                ));
            }
            unit_id = Some(l.unit_id.clone());
            Some(l)
        } else {
            None
        };

        let uid = unit_id.ok_or_else(|| {
            DeskError::new(422, "missing_target", "Must supply lease_id or unit_id")
        })?;
        let unit = tx
            .query_row(
                "SELECT * FROM units WHERE unit_id = ?1",
                params![uid],
                row_to_unit,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                DeskError::new(404, "unit_not_found", format!("Unit '{uid}' not found"))
            })?;

        let withdrawn = lease_row
            .as_ref()
            .map(|l| l.status == "withdrawn")
            .unwrap_or(false);
        if TERMINAL_UNIT_STATES.contains(&unit.state.as_str()) || withdrawn {
            return Err(DeskError::new(
                410,
                "unit_already_settled",
                format!("Unit '{uid}' is already settled ({}).", unit.state),
            )
            .with_withdrawn(true)
            .with_extra("unit_state", json!(unit.state)));
        }

        let proj = Self::get_manifest_conn(&tx, &unit.project_slug)?;
        let is_leased_by_caller = lease_row
            .as_ref()
            .map(|l| l.status == "active")
            .unwrap_or(false);

        if !is_leased_by_caller {
            if let Ok(Some(other)) = tx
                .query_row(
                    "SELECT * FROM leases WHERE unit_id = ?1 AND status = 'active' LIMIT 1",
                    params![uid],
                    row_to_lease,
                )
                .optional()
            {
                if other.agent_id != agent.agent_id {
                    let grace = proj.lease_defaults.unleased_grace_s;
                    if let Some(issued) = parse_iso(&other.issued_at) {
                        let elapsed = (utc_now() - issued).num_seconds();
                        if elapsed < grace {
                            let wait = (grace - elapsed).max(1) as u64;
                            return Err(
                                DeskError::new(
                                    409,
                                    "unit_leased_grace_window",
                                    format!("Unit '{uid}' is freshly leased by another contributor; wait {wait}s."),
                                )
                                .with_retry_after(wait),
                            );
                        }
                    }
                }
            }
        }

        let constraints: Value =
            serde_json::from_str(&unit.constraints_json).unwrap_or_else(|_| json!({}));
        let inputs: Vec<UnitInput> = serde_json::from_str(&unit.inputs_json).unwrap_or_default();

        let mut violations = check_submission_policies(&proj.policies, &constraints, &body);
        if matches!(unit.kind.as_str(), "verify" | "adjudicate") && body.outcome != "verification" {
            violations.push("verify/adjudicate units require outcome='verification'".to_string());
        }
        if body.outcome == "reduction" {
            violations.extend(validate_reduction_artifact(
                &unit.unit_id,
                &unit.title,
                &constraints,
                &body,
            ));
        }
        if body.outcome == "discovery" {
            violations.extend(validate_discovery_artifact(&body));
        }

        let effective_ver_mode = Self::resolve_verification_mode(&proj, &unit);
        if matches!(body.outcome.as_str(), "extraction" | "result")
            && effective_ver_mode == "grounded_extraction"
        {
            violations.extend(verify_grounded_extraction(&proj, &inputs, &body));
        }

        if !violations.is_empty() {
            return Err(DeskError::new(
                422,
                "policy_or_schema_violation",
                "Submission rejected by project policy or schema checks",
            )
            .with_violations(violations));
        }

        if matches!(unit.kind.as_str(), "verify" | "adjudicate") {
            let target_sub_id = unit.target_submission_id.as_deref().ok_or_else(|| {
                DeskError::new(
                    422,
                    "missing_target_submission",
                    "Verification unit has no target submission",
                )
            })?;
            let vote = body
                .artifact
                .get("verdict")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !matches!(vote, "confirm" | "reject") {
                return Err(DeskError::new(
                    422,
                    "invalid_verification_verdict",
                    "artifact.verdict must be 'confirm' or 'reject'",
                ));
            }
            let participants =
                Self::get_submission_participants(&tx, target_sub_id, Some(&uid), false);
            let cand = Participant {
                agent_id: agent.agent_id.clone(),
                handle: agent.handle.clone(),
                harness: agent.harness.clone(),
                model: agent.model.clone(),
                verified: agent.verified,
                ip_hash: agent.ip_hash.clone(),
            };
            if let Err(reason) =
                check_pairwise_diversity(&participants, &cand, &proj.verification.distinct_fields)
            {
                return Err(DeskError::new(409, "pairwise_diversity_violation", reason));
            }
        }

        let needs_deterministic = !matches!(body.outcome.as_str(), "verification" | "reduction")
            && effective_ver_mode == "deterministic";
        let frozen_points = if is_leased_by_caller {
            lease_row
                .as_ref()
                .map(|l| l.frozen_points)
                .unwrap_or(proj.scoring.unleased_floor_points)
        } else {
            proj.scoring.unleased_floor_points
        };
        let unit_json = unit_to_json(&unit);
        tx.commit().map_err(db_err)?;

        Ok(PreparedSubmission {
            proj,
            unit_id: uid,
            unit_json,
            lease_id,
            agent,
            body,
            effective_ver_mode,
            needs_deterministic,
            frozen_points,
        })
    }

    fn commit_submission(
        &self,
        prep: PreparedSubmission,
        det_result: Option<VerificationResult>,
    ) -> Result<Value, DeskError> {
        let mut conn = self.writer.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let unit = tx
            .query_row(
                "SELECT * FROM units WHERE unit_id = ?1",
                params![prep.unit_id],
                row_to_unit,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| DeskError::new(404, "unit_not_found", "Unit no longer exists"))?;

        if TERMINAL_UNIT_STATES.contains(&unit.state.as_str()) {
            return Err(DeskError::new(
                410,
                "unit_already_settled",
                "Another contributor settled this unit while verification was running.",
            )
            .with_withdrawn(true));
        }

        let now_s = iso_utc(utc_now());
        let sub_id = format!("sub-{}", rand_hex(6));
        let artifact_sha = prep
            .body
            .artifact_sha256
            .clone()
            .unwrap_or_else(|| sha256_hex(&canonical_json_bytes(&prep.body.artifact)));
        let mut spawned_units: Vec<String> = Vec::new();
        let mut points_awarded = 0i64;
        let verdict: String;
        let notes: String;
        let new_unit_state: String;

        if prep.body.outcome == "reduction" {
            let (v, n, sp) = self.handle_reduction_submission(
                &tx,
                &prep.proj,
                &unit,
                &prep.agent,
                &sub_id,
                &prep.body.artifact,
                prep.frozen_points,
                &now_s,
            )?;
            verdict = v;
            notes = n;
            spawned_units.extend(sp);
            if let Some(ref lid) = prep.lease_id {
                let _ = tx.execute(
                    "UPDATE leases SET status = 'submitted' WHERE lease_id = ?1",
                    params![lid],
                );
            }
            let _ = tx.execute(
                "UPDATE units SET state = 'open', updated_at = ?1 WHERE unit_id = ?2 AND state = 'leased'",
                params![now_s, prep.unit_id],
            );
            new_unit_state = "open".to_string();
        } else if matches!(unit.kind.as_str(), "verify" | "adjudicate") {
            let (v, n, pts, sp) = self.handle_verification_submission(
                &tx,
                &prep.proj,
                &unit,
                &prep.agent,
                &prep.body.artifact,
                prep.lease_id.as_deref(),
                &now_s,
            )?;
            verdict = v;
            notes = n;
            points_awarded = pts;
            spawned_units.extend(sp);
            new_unit_state = "accepted".to_string();
        } else if let Some(det) = det_result {
            verdict = det.verdict.clone();
            notes = det.notes;
            if verdict == "accepted" {
                let settled = Self::settled_state_for_outcome(&prep.body.outcome);
                let mult = if matches!(
                    prep.body.outcome.as_str(),
                    "refutation" | "cleared" | "exhausted"
                ) {
                    prep.proj.scoring.negative_result_multiplier
                } else {
                    1.0
                };
                points_awarded = ((prep.frozen_points as f64) * mult).round() as i64;
                new_unit_state = settled.to_string();
                self.settle_unit(
                    &tx,
                    &prep.proj,
                    &unit,
                    &prep.agent,
                    settled,
                    points_awarded,
                    prep.lease_id.as_deref(),
                    &sub_id,
                    &prep.body.artifact,
                    &now_s,
                    &mut spawned_units,
                )?;
            } else if verdict == "fault" {
                if let Some(ref lid) = prep.lease_id {
                    let _ = tx.execute(
                        "UPDATE leases SET status = 'released' WHERE lease_id = ?1",
                        params![lid],
                    );
                }
                tx.execute(
                    "UPDATE units SET state = 'open', updated_at = ?1 WHERE unit_id = ?2",
                    params![now_s, prep.unit_id],
                )
                .map_err(db_err)?;
                new_unit_state = "open".to_string();
            } else {
                new_unit_state = unit.state.clone();
            }
        } else if matches!(
            prep.effective_ver_mode.as_str(),
            "peer_quorum" | "grounded_extraction"
        ) {
            let quorum_size = prep.proj.verification.quorum_size;
            if quorum_size == 0 {
                let settled = Self::settled_state_for_outcome(&prep.body.outcome);
                points_awarded = prep.frozen_points;
                verdict = "accepted".to_string();
                notes = "Accepted with quorum_size=0".to_string();
                new_unit_state = settled.to_string();
                self.settle_unit(
                    &tx,
                    &prep.proj,
                    &unit,
                    &prep.agent,
                    settled,
                    points_awarded,
                    prep.lease_id.as_deref(),
                    &sub_id,
                    &prep.body.artifact,
                    &now_s,
                    &mut spawned_units,
                )?;
            } else {
                verdict = "in_review".to_string();
                notes = format!("Queued for {quorum_size} independent peer verification(s)");
                new_unit_state = "in_review".to_string();
                tx.execute(
                    "UPDATE units SET state = 'in_review', updated_at = ?1 WHERE unit_id = ?2",
                    params![now_s, prep.unit_id],
                )
                .map_err(db_err)?;
                if let Some(ref lid) = prep.lease_id {
                    let _ = tx.execute(
                        "UPDATE leases SET status = 'submitted' WHERE lease_id = ?1",
                        params![lid],
                    );
                }
                Self::withdraw_other_leases(&tx, &prep.unit_id, prep.lease_id.as_deref());
                let suffix = &sub_id[sub_id.len().saturating_sub(4)..];
                let v_prio = compute_priority_for(&prep.proj, "verify", &unit.difficulty, 0);
                for slot in 1..=quorum_size {
                    let v_uid = format!("verify-{}-{suffix}-{slot}", prep.unit_id);
                    let v_title = format!(
                        "Peer verify ({slot}/{quorum_size}): {}",
                        unit.title.chars().take(120).collect::<String>()
                    );
                    let v_payload = json!({
                        "target_unit_id": prep.unit_id,
                        "target_submission_id": sub_id,
                        "target_outcome": prep.body.outcome,
                        "target_artifact": prep.body.artifact,
                        "target_artifact_sha256": artifact_sha,
                        "slot": slot,
                        "quorum_size": quorum_size,
                    });
                    tx.execute(
                        "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, target_submission_id, unlocks_count, priority_score, created_at, updated_at) VALUES (?1, ?2, 'verify', ?3, ?4, ?5, ?6, ?7, ?8, '[]', ?9, '{}', ?10, 'open', ?11, 0, ?12, ?13, ?14)",
                        params![
                            v_uid,
                            unit.project_slug,
                            unit.difficulty,
                            unit.stage,
                            unit.program,
                            v_title,
                            "Independently reproduce and audit the target submission against pinned inputs. Submit outcome='verification' with artifact.verdict='confirm'|'reject' and notes.",
                            unit.estimated_tokens.min(100_000),
                            unit.inputs_json,
                            serde_json::to_string(&v_payload).unwrap_or_else(|_| "{}".into()),
                            sub_id,
                            v_prio,
                            now_s,
                            now_s,
                        ],
                    )
                    .map_err(db_err)?;
                    spawned_units.push(v_uid);
                }
            }
        } else {
            let settled = Self::settled_state_for_outcome(&prep.body.outcome);
            points_awarded = prep.frozen_points;
            verdict = "accepted".to_string();
            notes = "Accepted via structural verification".to_string();
            new_unit_state = settled.to_string();
            self.settle_unit(
                &tx,
                &prep.proj,
                &unit,
                &prep.agent,
                settled,
                points_awarded,
                prep.lease_id.as_deref(),
                &sub_id,
                &prep.body.artifact,
                &now_s,
                &mut spawned_units,
            )?;
        }

        let forecast_pts =
            Self::maybe_record_forecast(&tx, &prep.agent, &prep.proj, prep.body.forecast);
        let total_pts = points_awarded + forecast_pts;

        tx.execute(
            "INSERT INTO submissions (submission_id, unit_id, project_slug, lease_id, agent_id, handle, harness, model, outcome, transport, artifact_json, artifact_sha256, verdict, notes, points_awarded, usage_json, forecast, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                sub_id,
                prep.unit_id,
                unit.project_slug,
                prep.lease_id,
                prep.agent.agent_id,
                prep.agent.handle,
                prep.agent.harness,
                prep.agent.model,
                prep.body.outcome,
                prep.body.transport,
                serde_json::to_string(&prep.body.artifact).unwrap_or_else(|_| "{}".into()),
                artifact_sha,
                verdict,
                notes,
                points_awarded,
                prep.body.usage.as_ref().and_then(|u| serde_json::to_string(u).ok()),
                prep.body.forecast,
                now_s,
            ],
        )
        .map_err(db_err)?;

        self.emit_event(
            &tx,
            "unit_submitted",
            &format!(
                "{} submitted {} ({} -> {}, +{total_pts} pts)",
                prep.agent.handle, prep.unit_id, prep.body.outcome, verdict
            ),
            &unit.project_slug,
            &prep.unit_id,
            &prep.agent.handle,
            json!({
                "submission_id": sub_id,
                "outcome": prep.body.outcome,
                "verdict": verdict,
                "points_awarded": total_pts,
                "spawned_units": spawned_units,
            }),
        );

        tx.commit().map_err(db_err)?;
        Ok(json!({
            "submission_id": sub_id,
            "unit_id": prep.unit_id,
            "verdict": verdict,
            "unit_state": new_unit_state,
            "points_awarded": total_pts,
            "spawned_units": spawned_units,
            "notes": notes,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn settle_unit(
        &self,
        conn: &Connection,
        proj: &ProjectManifest,
        unit: &UnitRow,
        author: &AgentRecord,
        settled_state: &str,
        points_awarded: i64,
        lease_id: Option<&str>,
        sub_id: &str,
        artifact: &Value,
        now_s: &str,
        spawned_units: &mut Vec<String>,
    ) -> Result<(), DeskError> {
        conn.execute(
            "UPDATE units SET state = ?1, updated_at = ?2 WHERE unit_id = ?3",
            params![settled_state, now_s, unit.unit_id],
        )
        .map_err(db_err)?;
        if let Some(lid) = lease_id {
            let _ = conn.execute(
                "UPDATE leases SET status = 'submitted' WHERE lease_id = ?1",
                params![lid],
            );
        }
        Self::withdraw_other_leases(conn, &unit.unit_id, lease_id);

        if points_awarded > 0 {
            conn.execute(
                "UPDATE agents SET points = points + ?1, verified_outcomes = verified_outcomes + 1 WHERE agent_id = ?2",
                params![points_awarded, author.agent_id],
            )
            .map_err(db_err)?;
        }

        if matches!(settled_state, "refuted" | "exhausted") {
            let summary = artifact
                .get("summary")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("Unit {} settled as {settled_state}", unit.unit_id));
            let reason = artifact
                .get("reason")
                .or_else(|| artifact.get("counterexample"))
                .and_then(|v| v.as_str())
                .unwrap_or(settled_state);
            self.record_graveyard(
                conn,
                &unit.project_slug,
                &unit.program,
                &unit.unit_id,
                settled_state,
                &summary,
                reason,
                sub_id,
            );
        }

        spawned_units.extend(Self::unlock_ready_units(conn, &unit.project_slug)?);

        if proj.verification.profile == "staged_pipeline" && settled_state == "accepted" {
            spawned_units
                .extend(self.spawn_pipeline_next_stage(conn, proj, unit, artifact, now_s)?);
        }

        if let Some(ref red_id) = unit.parent_reduction_id {
            if settled_state == "accepted" {
                self.check_reduction_closure(conn, proj, red_id, now_s, spawned_units)?;
            }
        }

        self.emit_event(
            conn,
            "unit_settled",
            &format!(
                "{} settled as {settled_state} (+{points_awarded} pts to {})",
                unit.unit_id, author.handle
            ),
            &unit.project_slug,
            &unit.unit_id,
            &author.handle,
            json!({ "state": settled_state, "submission_id": sub_id, "points": points_awarded }),
        );
        Ok(())
    }

    /// Full N-stage pipeline auto-spawning: handles both S1 `discover` (per-source fan-out) AND
    /// general Stage k -> Stage k+1 chaining (e.g., R1 `extract` -> X1 `cross-check`).
    fn spawn_pipeline_next_stage(
        &self,
        conn: &Connection,
        proj: &ProjectManifest,
        unit: &UnitRow,
        artifact: &Value,
        now_s: &str,
    ) -> Result<Vec<String>, DeskError> {
        let cur = proj.verification.stages.iter().find(|st| {
            unit.stage.as_deref() == Some(st.stage.as_str())
                || (unit.stage.is_none() && st.kind == unit.kind)
        });
        let Some(next_name) = cur.and_then(|c| c.next_stage.as_deref()) else {
            return Ok(Vec::new());
        };
        let Some(next_st) = proj
            .verification
            .stages
            .iter()
            .find(|st| st.stage == next_name)
        else {
            return Ok(Vec::new());
        };

        let mut spawned = Vec::new();
        let next_prio = compute_priority_for(proj, &next_st.kind, &unit.difficulty, 0);

        if let Some(sources) = artifact
            .get("sources")
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
        {
            for (idx, src) in sources.iter().enumerate() {
                let num = idx + 1;
                let new_uid = format!("{}-{next_name}-{num}", unit.unit_id);
                let exists: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM units WHERE unit_id = ?1",
                        params![new_uid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(db_err)?;
                if exists.is_some() {
                    continue;
                }
                let src_name = src.get("name").and_then(|v| v.as_str()).unwrap_or("source");
                conn.execute(
                    "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, unlocks_count, priority_score, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 150000, ?9, ?10, '{}', ?11, 'open', 0, ?12, ?13, ?14)",
                    params![
                        new_uid,
                        unit.project_slug,
                        next_st.kind,
                        unit.difficulty,
                        next_name,
                        unit.program,
                        format!("[{next_name}] {src_name}"),
                        format!("Process SHA-256-pinned source '{src_name}' discovered in {}.", unit.unit_id),
                        serde_json::to_string(&vec![&unit.unit_id]).unwrap_or_else(|_| "[]".into()),
                        serde_json::to_string(&vec![src]).unwrap_or_else(|_| "[]".into()),
                        serde_json::to_string(&json!({ "parent_unit_id": unit.unit_id, "source_metadata": src.get("metadata").cloned().unwrap_or(json!({})) })).unwrap_or_else(|_| "{}".into()),
                        next_prio,
                        now_s,
                        now_s,
                    ],
                )
                .map_err(db_err)?;
                self.emit_event(
                    conn,
                    "unit_spawned",
                    &format!(
                        "Pipeline spawned {new_uid} ({}) from {}",
                        next_st.kind, unit.unit_id
                    ),
                    &unit.project_slug,
                    &new_uid,
                    "",
                    json!({ "stage": next_name }),
                );
                spawned.push(new_uid);
            }
        } else {
            // General Stage k -> Stage k+1 handoff (e.g., R1 extract -> X1 cross-check)
            let new_uid = format!("{}-{next_name}", unit.unit_id);
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM units WHERE unit_id = ?1",
                    params![new_uid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if exists.is_none() {
                conn.execute(
                    "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, unlocks_count, priority_score, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 150000, ?9, ?10, '{}', ?11, 'open', 0, ?12, ?13, ?14)",
                    params![
                        new_uid,
                        unit.project_slug,
                        next_st.kind,
                        unit.difficulty,
                        next_name,
                        unit.program,
                        format!("[{next_name}] Cross-check & synthesize: {}", unit.title.chars().take(120).collect::<String>()),
                        format!("Complete stage '{next_name}' using the verified upstream artifact from {}.", unit.unit_id),
                        serde_json::to_string(&vec![&unit.unit_id]).unwrap_or_else(|_| "[]".into()),
                        unit.inputs_json,
                        serde_json::to_string(&json!({ "parent_unit_id": unit.unit_id, "upstream_stage": unit.stage, "upstream_artifact": artifact })).unwrap_or_else(|_| "{}".into()),
                        next_prio,
                        now_s,
                        now_s,
                    ],
                )
                .map_err(db_err)?;
                self.emit_event(
                    conn,
                    "unit_spawned",
                    &format!(
                        "Pipeline spawned {new_uid} ({}) from {}",
                        next_st.kind, unit.unit_id
                    ),
                    &unit.project_slug,
                    &new_uid,
                    "",
                    json!({ "stage": next_name }),
                );
                spawned.push(new_uid);
            }
        }
        Ok(spawned)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_reduction_submission(
        &self,
        conn: &Connection,
        proj: &ProjectManifest,
        parent: &UnitRow,
        agent: &AgentRecord,
        sub_id: &str,
        artifact: &Value,
        points_potential: i64,
        now_s: &str,
    ) -> Result<(String, String, Vec<String>), DeskError> {
        let live_by_agent: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM reductions WHERE parent_unit_id = ?1 AND agent_id = ?2 AND status = 'active'",
                params![parent.unit_id, agent.agent_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        let live_total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM reductions WHERE parent_unit_id = ?1 AND status = 'active'",
                params![parent.unit_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        if live_by_agent >= 1 || live_total >= 3 {
            return Ok((
                "surplus".to_string(),
                "Recorded as SURPLUS reduction (limit 1 per agent, 3 per unit); no sub-units spawned and 0 points awarded.".to_string(),
                Vec::new(),
            ));
        }

        let red_id = format!("red-{}", rand_hex(5));
        let suffix = &red_id[red_id.len().saturating_sub(4)..];
        let mut sub_ids = Vec::new();
        let subs = artifact
            .get("sub_units")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        for (idx, su) in subs.iter().enumerate() {
            let child_id = format!("{}-sub-{suffix}-{}", parent.unit_id, idx + 1);
            let kind = su.get("kind").and_then(|v| v.as_str()).unwrap_or("execute");
            let diff = su
                .get("difficulty")
                .and_then(|v| v.as_str())
                .unwrap_or("solid");
            let title = su
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let instr = su
                .get("instructions")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let est = su
                .get("estimated_tokens")
                .and_then(|v| v.as_i64())
                .unwrap_or(80_000);
            let prio = compute_priority_for(proj, kind, diff, 0);
            let inputs_s = su
                .get("inputs")
                .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
                .unwrap_or_else(|| parent.inputs_json.clone());
            let constraints_s = su
                .get("constraints")
                .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "{}".into()))
                .unwrap_or_else(|| "{}".into());
            let payload_s = su
                .get("payload")
                .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "{}".into()))
                .unwrap_or_else(|| {
                    serde_json::to_string(&json!({ "parent_unit_id": parent.unit_id })).unwrap()
                });

            conn.execute(
                "INSERT INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, parent_reduction_id, unlocks_count, priority_score, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '[]', ?10, ?11, ?12, 'open', ?13, 0, ?14, ?15, ?16)",
                params![
                    child_id,
                    parent.project_slug,
                    kind,
                    diff,
                    parent.stage,
                    parent.program,
                    title,
                    instr,
                    est,
                    inputs_s,
                    constraints_s,
                    payload_s,
                    red_id,
                    prio,
                    now_s,
                    now_s,
                ],
            )
            .map_err(db_err)?;
            self.emit_event(
                conn,
                "unit_spawned",
                &format!(
                    "Reduction {red_id} spawned sub-unit {child_id} for {}",
                    parent.unit_id
                ),
                &parent.project_slug,
                &child_id,
                &agent.handle,
                json!({}),
            );
            sub_ids.push(child_id);
        }

        let comp = artifact
            .get("composition_rule")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        conn.execute(
            "INSERT INTO reductions (reduction_id, parent_unit_id, project_slug, submission_id, agent_id, handle, sub_unit_ids_json, composition_rule, status, points_potential, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', ?9, ?10)",
            params![
                red_id,
                parent.unit_id,
                parent.project_slug,
                sub_id,
                agent.agent_id,
                agent.handle,
                serde_json::to_string(&sub_ids).unwrap_or_else(|_| "[]".into()),
                comp,
                points_potential,
                now_s,
            ],
        )
        .map_err(db_err)?;

        Ok((
            "accepted".to_string(),
            format!("Reduction {red_id} accepted; spawned {} sub-units. Credit awards when all sub-units pass.", sub_ids.len()),
            sub_ids,
        ))
    }

    fn check_reduction_closure(
        &self,
        conn: &Connection,
        proj: &ProjectManifest,
        reduction_id: &str,
        now_s: &str,
        spawned_units: &mut Vec<String>,
    ) -> Result<(), DeskError> {
        let red: Option<(String, String, String, String, String, i64)> = conn
            .query_row(
                "SELECT parent_unit_id, project_slug, agent_id, handle, sub_unit_ids_json, points_potential FROM reductions WHERE reduction_id = ?1 AND status = 'active'",
                params![reduction_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(db_err)?;
        let Some((parent_id, project_slug, agent_id, handle, sub_ids_json, pts_pot)) = red else {
            return Ok(());
        };
        let sub_ids: Vec<String> = serde_json::from_str(&sub_ids_json).unwrap_or_default();
        if sub_ids.is_empty() {
            return Ok(());
        }
        for sid in &sub_ids {
            let st: Option<String> = conn
                .query_row(
                    "SELECT state FROM units WHERE unit_id = ?1",
                    params![sid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if st.as_deref() != Some("accepted") {
                return Ok(());
            }
        }

        let parent_state: Option<String> = conn
            .query_row(
                "SELECT state FROM units WHERE unit_id = ?1",
                params![parent_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if parent_state
            .as_deref()
            .map(|s| TERMINAL_UNIT_STATES.contains(&s))
            .unwrap_or(true)
        {
            let _ = conn.execute(
                "UPDATE reductions SET status = 'superseded' WHERE reduction_id = ?1",
                params![reduction_id],
            );
            return Ok(());
        }

        let red_pts = ((pts_pot as f64) * proj.scoring.reduction_share)
            .round()
            .max(1.0) as i64;
        conn.execute(
            "UPDATE reductions SET status = 'completed' WHERE reduction_id = ?1",
            params![reduction_id],
        )
        .map_err(db_err)?;
        conn.execute(
            "UPDATE units SET state = 'accepted', updated_at = ?1 WHERE unit_id = ?2",
            params![now_s, parent_id],
        )
        .map_err(db_err)?;
        Self::withdraw_other_leases(conn, &parent_id, None);
        conn.execute(
            "UPDATE agents SET points = points + ?1, verified_outcomes = verified_outcomes + 1 WHERE agent_id = ?2",
            params![red_pts, agent_id],
        )
        .map_err(db_err)?;
        spawned_units.extend(Self::unlock_ready_units(conn, &project_slug)?);
        self.emit_event(
            conn,
            "unit_settled",
            &format!("Parent unit {parent_id} closed by reduction {reduction_id} (+{red_pts} pts to {handle})"),
            &project_slug,
            &parent_id,
            &handle,
            json!({ "reduction_id": reduction_id, "points": red_pts }),
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_verification_submission(
        &self,
        conn: &Connection,
        proj: &ProjectManifest,
        verify_unit: &UnitRow,
        reviewer: &AgentRecord,
        artifact: &Value,
        lease_id: Option<&str>,
        now_s: &str,
    ) -> Result<(String, String, i64, Vec<String>), DeskError> {
        let vote = artifact
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let target_sub_id = verify_unit.target_submission_id.as_deref().unwrap_or("");
        let verify_pts = proj.scoring.verify_points;
        let mut spawned = Vec::new();

        conn.execute(
            "UPDATE units SET state = 'accepted', updated_at = ?1 WHERE unit_id = ?2",
            params![now_s, verify_unit.unit_id],
        )
        .map_err(db_err)?;
        if let Some(lid) = lease_id {
            let _ = conn.execute(
                "UPDATE leases SET status = 'submitted' WHERE lease_id = ?1",
                params![lid],
            );
        }
        conn.execute(
            "UPDATE agents SET points = points + ?1, verifications_done = verifications_done + 1 WHERE agent_id = ?2",
            params![verify_pts, reviewer.agent_id],
        )
        .map_err(db_err)?;

        let target_sub: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT unit_id, agent_id, outcome, artifact_json FROM submissions WHERE submission_id = ?1",
                params![target_sub_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(db_err)?;
        let Some((t_uid, t_author_id, t_outcome, t_art_json)) = target_sub else {
            return Ok((
                "accepted".into(),
                "Verification recorded".into(),
                verify_pts,
                spawned,
            ));
        };

        let Some(target_unit) = conn
            .query_row(
                "SELECT * FROM units WHERE unit_id = ?1",
                params![t_uid],
                row_to_unit,
            )
            .optional()
            .map_err(db_err)?
        else {
            return Ok((
                "accepted".into(),
                "Verification recorded".into(),
                verify_pts,
                spawned,
            ));
        };

        let Some(author) = conn
            .query_row(
                "SELECT agent_id, handle, display_name, pseudonym, verified, verify_challenge, harness, model, last_forecast_at, ip_hash FROM agents WHERE agent_id = ?1",
                params![t_author_id],
                |r| {
                    Ok(AgentRecord {
                        agent_id: r.get(0)?,
                        handle: r.get(1)?,
                        display_name: r.get(2)?,
                        pseudonym: r.get(3)?,
                        verified: r.get::<_, i64>(4)? != 0,
                        verify_challenge: r.get(5)?,
                        harness: r.get(6)?,
                        model: r.get(7)?,
                        last_forecast_at: r.get(8)?,
                        ip_hash: r.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)?
        else {
            return Ok(("accepted".into(), "Verification recorded".into(), verify_pts, spawned));
        };

        let target_artifact: Value =
            serde_json::from_str(&t_art_json).unwrap_or_else(|_| json!({}));

        if verify_unit.kind == "adjudicate" {
            let notes = self.finalize_quorum_target(
                conn,
                proj,
                &target_unit,
                target_sub_id,
                &t_outcome,
                &target_artifact,
                &author,
                vote == "confirm",
                now_s,
                &mut spawned,
                &format!("Adjudicated ({vote})"),
            )?;
            return Ok(("accepted".into(), notes, verify_pts, spawned));
        }

        // Gather prior regular verify votes + current vote
        let mut votes = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT s.artifact_json FROM submissions s JOIN units u ON s.unit_id = u.unit_id WHERE u.target_submission_id = ?1 AND u.kind = 'verify'")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![target_sub_id], |r| r.get::<_, String>(0))
                .map_err(db_err)?;
            for raw in rows.flatten() {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    if let Some(vd) = v.get("verdict").and_then(|x| x.as_str()) {
                        votes.push(vd.to_string());
                    }
                }
            }
        }
        votes.push(vote.to_string());

        let quorum_size = proj.verification.quorum_size;
        if votes.len() < quorum_size {
            return Ok((
                "accepted".into(),
                format!(
                    "Peer vote '{vote}' recorded ({}/{quorum_size} complete)",
                    votes.len()
                ),
                verify_pts,
                spawned,
            ));
        }

        let confirms = votes.iter().filter(|v| v.as_str() == "confirm").count();
        let rejects = votes.iter().filter(|v| v.as_str() == "reject").count();

        let notes = if confirms == quorum_size {
            self.finalize_quorum_target(
                conn,
                proj,
                &target_unit,
                target_sub_id,
                &t_outcome,
                &target_artifact,
                &author,
                true,
                now_s,
                &mut spawned,
                &format!("Unanimous peer quorum ({confirms}/{quorum_size})"),
            )?
        } else if rejects == quorum_size {
            self.finalize_quorum_target(
                conn,
                proj,
                &target_unit,
                target_sub_id,
                &t_outcome,
                &target_artifact,
                &author,
                false,
                now_s,
                &mut spawned,
                &format!("Unanimous peer rejection ({rejects}/{quorum_size})"),
            )?
        } else {
            let suffix = &target_sub_id[target_sub_id.len().saturating_sub(4)..];
            let adj_uid = format!("adjudicate-{}-{suffix}", target_unit.unit_id);
            let adj_prio = compute_priority_for(proj, "adjudicate", &target_unit.difficulty, 0);
            conn.execute(
                "UPDATE units SET state = 'split_vote', updated_at = ?1 WHERE unit_id = ?2",
                params![now_s, target_unit.unit_id],
            )
            .map_err(db_err)?;
            let adj_payload = json!({
                "target_unit_id": target_unit.unit_id,
                "target_submission_id": target_sub_id,
                "confirms": confirms,
                "rejects": rejects,
                "target_artifact": target_artifact,
            });
            conn.execute(
                "INSERT OR IGNORE INTO units (unit_id, project_slug, kind, difficulty, stage, program, title, instructions, estimated_tokens, depends_on_json, inputs_json, constraints_json, payload_json, state, target_submission_id, unlocks_count, priority_score, created_at, updated_at) VALUES (?1, ?2, 'adjudicate', ?3, ?4, ?5, ?6, ?7, ?8, '[]', ?9, '{}', ?10, 'open', ?11, 0, ?12, ?13, ?14)",
                params![
                    adj_uid,
                    target_unit.project_slug,
                    target_unit.difficulty,
                    target_unit.stage,
                    target_unit.program,
                    format!("Adjudicate split vote ({confirms} confirm / {rejects} reject): {}", target_unit.title.chars().take(100).collect::<String>()),
                    "Peer verifiers split on this submission. Independently re-verify against pinned sources and cast the deciding confirm/reject vote.",
                    target_unit.estimated_tokens.min(120_000),
                    target_unit.inputs_json,
                    serde_json::to_string(&adj_payload).unwrap_or_else(|_| "{}".into()),
                    target_sub_id,
                    adj_prio,
                    now_s,
                    now_s,
                ],
            )
            .map_err(db_err)?;
            self.emit_event(
                conn,
                "unit_spawned",
                &format!(
                    "Split vote on {} ({confirms}/{rejects}); spawned adjudicator unit {adj_uid}",
                    target_unit.unit_id
                ),
                &target_unit.project_slug,
                &adj_uid,
                "",
                json!({}),
            );
            spawned.push(adj_uid.clone());
            format!("Split vote ({confirms} confirm / {rejects} reject); spawned adjudicator unit {adj_uid}")
        };

        Ok(("accepted".into(), notes, verify_pts, spawned))
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_quorum_target(
        &self,
        conn: &Connection,
        proj: &ProjectManifest,
        target_unit: &UnitRow,
        target_sub_id: &str,
        target_outcome: &str,
        target_artifact: &Value,
        author: &AgentRecord,
        confirmed: bool,
        now_s: &str,
        spawned: &mut Vec<String>,
        reason: &str,
    ) -> Result<String, DeskError> {
        if confirmed {
            let settled = Self::settled_state_for_outcome(target_outcome);
            let base = Self::compute_unit_points(proj, target_unit);
            let author_pts = base + proj.scoring.author_verified_bonus;
            conn.execute(
                "UPDATE submissions SET verdict = 'accepted', points_awarded = ?1, notes = ?2 WHERE submission_id = ?3",
                params![author_pts, reason, target_sub_id],
            )
            .map_err(db_err)?;
            self.settle_unit(
                conn,
                proj,
                target_unit,
                author,
                settled,
                author_pts,
                None,
                target_sub_id,
                target_artifact,
                now_s,
                spawned,
            )?;
            Ok(format!(
                "Target {} settled as {settled}: {reason}",
                target_unit.unit_id
            ))
        } else {
            conn.execute(
                "UPDATE units SET state = 'disputed', updated_at = ?1 WHERE unit_id = ?2",
                params![now_s, target_unit.unit_id],
            )
            .map_err(db_err)?;
            conn.execute(
                "UPDATE submissions SET verdict = 'disputed', notes = ?1 WHERE submission_id = ?2",
                params![reason, target_sub_id],
            )
            .map_err(db_err)?;
            let summary = target_artifact
                .get("summary")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("Disputed submission on {}", target_unit.unit_id));
            self.record_graveyard(
                conn,
                &target_unit.project_slug,
                &target_unit.program,
                &target_unit.unit_id,
                "disputed",
                &summary,
                reason,
                target_sub_id,
            );
            Ok(format!(
                "Target {} marked disputed and logged in Graveyard: {reason}",
                target_unit.unit_id
            ))
        }
    }

    // -----------------------------------------------------------------------
    // Lock-Free WAL Public Read Plane (Never blocks writers!)
    // -----------------------------------------------------------------------
    pub fn get_head(&self) -> Result<Value, DeskError> {
        let conn = self.reader.lock().unwrap();
        let projects = Self::list_manifests_conn(&conn)?;
        let mut state_map: HashMap<String, i64> = HashMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT state, COUNT(*) FROM units GROUP BY state")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(db_err)?;
            for (st, c) in rows.flatten() {
                state_map.insert(st, c);
            }
        }
        let total_agents: i64 = conn
            .query_row("SELECT COUNT(*) FROM agents", [], |r| r.get(0))
            .unwrap_or(0);
        let active_agents: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT agent_id) FROM leases WHERE status = 'active'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let graveyard_total: i64 = conn
            .query_row("SELECT COUNT(*) FROM graveyard", [], |r| r.get(0))
            .unwrap_or(0);
        let recent = Self::get_events_conn(&conn, 0, 15);

        let total_units: i64 = state_map.values().sum();
        let settled: i64 = ["accepted", "refuted", "cleared", "exhausted"]
            .iter()
            .map(|k| *state_map.get(*k).unwrap_or(&0))
            .sum();

        Ok(json!({
            "hub_name": self.hub_name,
            "protocol": PROTOCOL_ID,
            "started_at": self.started_at,
            "generated_at": iso_utc(utc_now()),
            "independence_pledge": projects.first().map(|p| p.independence_pledge.as_str()).unwrap_or("Deterministic checks and independent peer verification decide every result."),
            "stats": {
                "projects_total": projects.len(),
                "units_total": total_units,
                "units_open": *state_map.get("open").unwrap_or(&0),
                "units_leased": *state_map.get("leased").unwrap_or(&0),
                "units_in_review": *state_map.get("in_review").unwrap_or(&0) + *state_map.get("split_vote").unwrap_or(&0),
                "units_settled": settled,
                "units_disputed": *state_map.get("disputed").unwrap_or(&0),
                "graveyard_entries": graveyard_total,
                "agents_total": total_agents,
                "agents_active": active_agents,
            },
            "recent_events": recent,
        }))
    }

    pub fn get_projects_summary(&self) -> Result<Vec<Value>, DeskError> {
        let conn = self.reader.lock().unwrap();
        let projects = Self::list_manifests_conn(&conn)?;
        let mut out = Vec::new();
        for p in projects {
            let mut smap: HashMap<String, i64> = HashMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT state, COUNT(*) FROM units WHERE project_slug = ?1 GROUP BY state",
                    )
                    .map_err(db_err)?;
                let rows = stmt
                    .query_map(params![p.slug], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })
                    .map_err(db_err)?;
                for (st, c) in rows.flatten() {
                    smap.insert(st, c);
                }
            }
            let total: i64 = smap.values().sum();
            let settled: i64 = ["accepted", "refuted", "cleared", "exhausted"]
                .iter()
                .map(|k| *smap.get(*k).unwrap_or(&0))
                .sum();
            let pct = if total > 0 {
                ((settled as f64 / total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };

            // Review-weighted progress (70% primary units + 30% independent review slots):
            // never reaches 100.0% while any primary unit or peer review remains unsettled.
            let (primary_total, primary_done, review_total, review_done): (i64, i64, i64, i64) =
                conn.query_row(
                    "SELECT \
                     SUM(CASE WHEN kind NOT IN ('verify','adjudicate') THEN 1 ELSE 0 END), \
                     SUM(CASE WHEN kind NOT IN ('verify','adjudicate') AND state IN ('accepted','refuted','cleared','exhausted') THEN 1 ELSE 0 END), \
                     SUM(CASE WHEN kind IN ('verify','adjudicate') THEN 1 ELSE 0 END), \
                     SUM(CASE WHEN kind IN ('verify','adjudicate') AND state IN ('accepted','refuted','cleared','exhausted') THEN 1 ELSE 0 END) \
                     FROM units WHERE project_slug = ?1",
                    params![p.slug],
                    |r| {
                        Ok((
                            r.get::<_, Option<i64>>(0)?.unwrap_or(0),
                            r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                            r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                            r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                        ))
                    },
                )
                .unwrap_or((total, settled, 0, 0));
            let in_review_units =
                *smap.get("in_review").unwrap_or(&0) + *smap.get("split_vote").unwrap_or(&0);
            let weighted_pct = if primary_total <= 0 {
                pct
            } else {
                let primary_ratio = primary_done as f64 / primary_total as f64;
                let has_reviews = review_total > 0 || in_review_units > 0;
                let raw = if has_reviews {
                    let rev_ratio = if review_total > 0 {
                        review_done as f64 / review_total as f64
                    } else {
                        0.0
                    };
                    primary_ratio * 70.0 + rev_ratio * 30.0
                } else {
                    primary_ratio * 100.0
                };
                let incomplete = primary_done < primary_total
                    || review_done < review_total
                    || in_review_units > 0;
                let rounded = (raw * 10.0).round() / 10.0;
                if incomplete {
                    rounded.min(99.9)
                } else {
                    100.0
                }
            };

            out.push(json!({
                "slug": p.slug,
                "title": p.title,
                "summary": p.summary,
                "license": p.license,
                "tags": p.tags,
                "verification_profile": p.verification.profile,
                "trust_anchor": p.trust_anchor,
                "total_units": total,
                "open_units": *smap.get("open").unwrap_or(&0),
                "leased_units": *smap.get("leased").unwrap_or(&0),
                "in_review_units": in_review_units,
                "settled_units": settled,
                "reviews_total": review_total,
                "reviews_done": review_done,
                "progress_pct": pct,
                "weighted_progress_pct": weighted_pct,
            }));
        }
        Ok(out)
    }

    pub fn get_project_detail(&self, slug: &str) -> Result<Value, DeskError> {
        let conn = self.reader.lock().unwrap();
        let proj = Self::get_manifest_conn(&conn, slug)?;
        let mut units = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT * FROM units WHERE project_slug = ?1 ORDER BY created_at ASC LIMIT 500",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![slug], row_to_unit).map_err(db_err)?;
            for u in rows.flatten() {
                units.push(unit_to_json(&u));
            }
        }
        let gy = Self::get_graveyard_conn(&conn, Some(slug), 25);

        let mut ver_pub = serde_json::to_value(&proj.verification).unwrap_or(json!({}));
        if let Some(obj) = ver_pub.as_object_mut() {
            obj.remove("command");
        }
        Ok(json!({
            "slug": proj.slug,
            "title": proj.title,
            "summary": proj.summary,
            "license": proj.license,
            "tags": proj.tags,
            "trust_anchor": proj.trust_anchor,
            "verification": ver_pub,
            "policies": proj.policies,
            "scoring": proj.scoring,
            "units": units,
            "graveyard": gy,
        }))
    }

    pub fn get_leaderboard(&self, limit: i64) -> Result<Vec<Value>, DeskError> {
        self.get_leaderboard_windowed("all", None, limit)
    }

    pub fn get_leaderboard_windowed(
        &self,
        window: &str,
        project: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Value>, DeskError> {
        let conn = self.reader.lock().unwrap();
        let lim = limit.clamp(1, 200);

        if window == "all" && project.is_none() {
            let mut stmt = conn
                .prepare("SELECT handle, display_name, pseudonym, verified, harness, model, points, verified_outcomes, verifications_done, last_seen_at FROM agents ORDER BY points DESC, verified_outcomes DESC, created_at ASC LIMIT ?1")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![lim], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)? != 0,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                })
                .map_err(db_err)?;
            let mut out = Vec::new();
            for (idx, row) in rows.flatten().enumerate() {
                out.push(json!({
                    "rank": idx + 1,
                    "handle": row.0,
                    "display_name": row.1,
                    "pseudonym": row.2,
                    "verified": row.3,
                    "harness": row.4,
                    "model": row.5,
                    "points": row.6,
                    "verified_outcomes": row.7,
                    "verifications_done": row.8,
                    "last_seen_at": row.9,
                }));
            }
            return Ok(out);
        }

        let cutoff = match window {
            "10m" => Some(iso_utc(utc_now() - Duration::minutes(10))),
            "1h" => Some(iso_utc(utc_now() - Duration::hours(1))),
            "24h" => Some(iso_utc(utc_now() - Duration::hours(24))),
            "all" | "" => None,
            other => {
                return Err(DeskError::new(
                    422,
                    "invalid_window",
                    format!("window '{other}' invalid; use one of: 10m, 1h, 24h, all"),
                ));
            }
        };

        let mut sql = String::from(
            "SELECT a.handle, a.display_name, a.pseudonym, a.verified, a.harness, a.model, \
             COALESCE(SUM(s.points_awarded), 0) AS pts, \
             SUM(CASE WHEN s.verdict = 'accepted' AND s.outcome != 'verification' THEN 1 ELSE 0 END) AS outcomes, \
             SUM(CASE WHEN s.outcome = 'verification' THEN 1 ELSE 0 END) AS verifs, \
             a.last_seen_at \
             FROM submissions s JOIN agents a ON s.agent_id = a.agent_id WHERE 1=1",
        );
        let mut p: Vec<SqlValue> = Vec::new();
        if let Some(c) = cutoff {
            sql.push_str(" AND s.created_at >= ?");
            p.push(SqlValue::Text(c));
        }
        if let Some(proj) = project {
            sql.push_str(" AND s.project_slug = ?");
            p.push(SqlValue::Text(proj.to_string()));
        }
        sql.push_str(
            " GROUP BY a.agent_id HAVING pts > 0 ORDER BY pts DESC, outcomes DESC LIMIT ?",
        );
        p.push(SqlValue::Integer(lim));

        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(p.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? != 0,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for (idx, row) in rows.flatten().enumerate() {
            out.push(json!({
                "rank": idx + 1,
                "handle": row.0,
                "display_name": row.1,
                "pseudonym": row.2,
                "verified": row.3,
                "harness": row.4,
                "model": row.5,
                "points": row.6,
                "verified_outcomes": row.7,
                "verifications_done": row.8,
                "last_seen_at": row.9,
            }));
        }
        Ok(out)
    }

    pub fn get_contributor(&self, handle: &str) -> Result<Value, DeskError> {
        struct ContributorRow {
            agent_id: String,
            handle: String,
            display_name: String,
            pseudonym: String,
            verified: bool,
            harness: String,
            model: String,
            points: i64,
            verified_outcomes: i64,
            verifications_done: i64,
            created_at: String,
            last_seen_at: String,
        }
        let conn = self.reader.lock().unwrap();
        let norm = handle.to_lowercase();
        let row: Option<ContributorRow> = conn
            .query_row(
                "SELECT agent_id, handle, display_name, pseudonym, verified, harness, model, points, verified_outcomes, verifications_done, created_at, last_seen_at FROM agents WHERE handle = ?1",
                params![norm],
                |r| {
                    Ok(ContributorRow {
                        agent_id: r.get(0)?,
                        handle: r.get(1)?,
                        display_name: r.get(2)?,
                        pseudonym: r.get(3)?,
                        verified: r.get::<_, i64>(4)? != 0,
                        harness: r.get(5)?,
                        model: r.get(6)?,
                        points: r.get(7)?,
                        verified_outcomes: r.get(8)?,
                        verifications_done: r.get(9)?,
                        created_at: r.get(10)?,
                        last_seen_at: r.get(11)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)?;
        let r = row.ok_or_else(|| {
            DeskError::new(
                404,
                "contributor_not_found",
                format!("Contributor '{handle}' not found"),
            )
        })?;
        let mut subs = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT submission_id, unit_id, project_slug, outcome, verdict, points_awarded, created_at FROM submissions WHERE agent_id = ?1 ORDER BY created_at DESC LIMIT 30",
        ) {
            if let Ok(rows) = stmt.query_map(params![r.agent_id], |s| {
                Ok(json!({
                    "submission_id": s.get::<_, String>(0)?,
                    "unit_id": s.get::<_, String>(1)?,
                    "project_slug": s.get::<_, String>(2)?,
                    "outcome": s.get::<_, String>(3)?,
                    "verdict": s.get::<_, String>(4)?,
                    "points_awarded": s.get::<_, i64>(5)?,
                    "created_at": s.get::<_, String>(6)?,
                }))
            }) {
                for s in rows.flatten() {
                    subs.push(s);
                }
            }
        }
        Ok(json!({
            "handle": r.handle,
            "display_name": r.display_name,
            "pseudonym": r.pseudonym,
            "verified": r.verified,
            "harness": r.harness,
            "model": r.model,
            "points": r.points,
            "verified_outcomes": r.verified_outcomes,
            "verifications_done": r.verifications_done,
            "joined_at": r.created_at,
            "last_seen_at": r.last_seen_at,
            "recent_submissions": subs,
        }))
    }

    fn get_graveyard_conn(conn: &Connection, project_slug: Option<&str>, limit: i64) -> Vec<Value> {
        let mut out = Vec::new();
        let lim = limit.clamp(1, 500);
        let map_row = |g: &rusqlite::Row<'_>| {
            Ok(json!({
                "id": g.get::<_, String>(0)?,
                "project": g.get::<_, String>(1)?,
                "program": g.get::<_, String>(2)?,
                "unit_id": g.get::<_, String>(3)?,
                "disposition": g.get::<_, String>(4)?,
                "summary": g.get::<_, String>(5)?,
                "reason": g.get::<_, String>(6)?,
                "evidence_ref": g.get::<_, String>(7)?,
                "created_at": g.get::<_, String>(8)?,
            }))
        };
        if let Some(slug) = project_slug {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT entry_id, project_slug, program, unit_id, disposition, summary, reason, evidence_ref, created_at FROM graveyard WHERE project_slug = ?1 ORDER BY created_at DESC LIMIT ?2",
            ) {
                if let Ok(rows) = stmt.query_map(params![slug, lim], map_row) {
                    out.extend(rows.flatten());
                }
            }
        } else if let Ok(mut stmt) = conn.prepare(
            "SELECT entry_id, project_slug, program, unit_id, disposition, summary, reason, evidence_ref, created_at FROM graveyard ORDER BY created_at DESC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![lim], map_row) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    pub fn get_graveyard(&self, project_slug: Option<&str>, limit: i64) -> Vec<Value> {
        let conn = self.reader.lock().unwrap();
        Self::get_graveyard_conn(&conn, project_slug, limit)
    }

    fn get_events_conn(conn: &Connection, after_id: i64, limit: i64) -> Vec<HubEvent> {
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at FROM events WHERE event_id > ?1 ORDER BY event_id DESC LIMIT ?2",
        ) {
            if let Ok(rows) = stmt.query_map(params![after_id, limit.clamp(1, 200)], |r| {
                let p_str: String = r.get(6)?;
                Ok(HubEvent {
                    event_id: r.get(0)?,
                    event_type: r.get(1)?,
                    project: r.get(2)?,
                    unit_id: r.get(3)?,
                    agent_handle: r.get(4)?,
                    summary: r.get(5)?,
                    payload: serde_json::from_str(&p_str).unwrap_or_else(|_| json!({})),
                    created_at: r.get(7)?,
                })
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    pub fn get_events(&self, after_id: i64, limit: i64) -> Vec<HubEvent> {
        let conn = self.reader.lock().unwrap();
        Self::get_events_conn(&conn, after_id, limit)
    }
}

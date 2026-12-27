//! Dual-backend database engine (PostgreSQL via `sqlx` + SQLite WAL via `rusqlite`)
//! with strict PostgreSQL TLS enforcement, credential redaction, owner-only `0700`/`0600`
//! SQLite + WAL/SHM sidecar hardening, SQLite-to-PostgreSQL SQL translation, and monotonic
//! write-generation tracking.
//!
//! Zero application-specific schema lives in this module; host applications supply their own
//! DDL scripts and migrations on top of [`Database`].

use chrono::{SecondsFormat, Utc};
use regex::Regex;
use serde_json::Value;
#[cfg(feature = "postgres")]
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow, PgValueFormat};
#[cfg(feature = "postgres")]
use sqlx::{Column, Row, TypeInfo, ValueRef};
use std::collections::{HashMap, HashSet, VecDeque};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
#[cfg(feature = "postgres")]
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
#[cfg(feature = "postgres")]
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{Mutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use url::Url;

/// Default SQLite `PRAGMA wal_autocheckpoint` page threshold (SQLite default: 1000 pages).
pub const DEFAULT_SQLITE_WAL_AUTOCHECKPOINT: u32 = 1000;
/// Maximum allowed SQLite `PRAGMA wal_autocheckpoint` page threshold.
pub const MAX_SQLITE_WAL_AUTOCHECKPOINT: u32 = 1_000_000;

/// Validate and parse a `PRAGMA wal_autocheckpoint` value (`0..=1_000_000`).
/// Returns `DEFAULT_SQLITE_WAL_AUTOCHECKPOINT` (`1000`) when unset, blank, or invalid.
pub fn parse_sqlite_wal_autocheckpoint(raw: Option<&str>) -> u32 {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_SQLITE_WAL_AUTOCHECKPOINT;
    };
    match s.parse::<u32>() {
        Ok(pages) if pages <= MAX_SQLITE_WAL_AUTOCHECKPOINT => pages,
        _ => {
            tracing::warn!(
                value = %s,
                max = MAX_SQLITE_WAL_AUTOCHECKPOINT,
                default = DEFAULT_SQLITE_WAL_AUTOCHECKPOINT,
                "Invalid SQLITE_WAL_AUTOCHECKPOINT value (expected integer 0..=1000000); falling back to default"
            );
            DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
        }
    }
}

/// Configurable environment-variable prefix and local SQLite naming policy for [`Database`].
#[derive(Debug, Clone, Copy)]
pub struct DbPolicy {
    pub env_prefix: &'static str,
    pub app_dir_name: &'static str,
    pub default_db_filename: &'static str,
    pub temp_dir_prefix: &'static str,
}

fn vercel_env_is_truthy() -> bool {
    matches!(
        std::env::var("VERCEL")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

impl DbPolicy {
    /// Default database policy for CrowdsourceCompute (`CSC_*` env vars, `crowdsourcecompute.db`).
    pub const fn crowdsourcecompute() -> Self {
        Self {
            env_prefix: "CSC",
            app_dir_name: "crowdsourcecompute",
            default_db_filename: "crowdsourcecompute.db",
            temp_dir_prefix: "crowdsourcecompute-hub",
        }
    }

    /// Custom policy for an application built on top of the CrowdsourceCompute engine.
    pub const fn custom(
        env_prefix: &'static str,
        app_dir_name: &'static str,
        default_db_filename: &'static str,
        temp_dir_prefix: &'static str,
    ) -> Self {
        Self {
            env_prefix,
            app_dir_name,
            default_db_filename,
            temp_dir_prefix,
        }
    }

    fn var_name(&self, suffix: &str) -> String {
        format!("{}_{}", self.env_prefix, suffix)
    }

    fn env_truthy(&self, suffix: &str) -> bool {
        matches!(
            std::env::var(self.var_name(suffix))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes" | "on"
        )
    }

    pub fn is_strict_production_env(&self) -> bool {
        let env_val = std::env::var(self.var_name("ENV"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let vercel_env = std::env::var("VERCEL_ENV")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let vercel = vercel_env_is_truthy();
        vercel
            || matches!(env_val.as_str(), "prod" | "production")
            || vercel_env == "production"
            || self.env_truthy("REQUIRE_CRYPTO_SECRETS")
            || self.env_truthy("ENFORCE_PROD_SECRETS")
    }

    pub fn is_postgres_required(&self) -> bool {
        if self.env_truthy("ALLOW_EPHEMERAL_SQLITE") {
            return false;
        }
        if self.env_truthy("REQUIRE_POSTGRES") {
            return true;
        }
        vercel_env_is_truthy()
    }

    pub fn is_read_only_deployment(&self) -> bool {
        self.env_truthy("READ_ONLY")
    }

    pub fn private_temp_hub_dir(&self) -> PathBuf {
        let base = std::env::temp_dir();
        #[cfg(unix)]
        let uid = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata("/proc/self")
                .map(|m| m.uid().to_string())
                .or_else(|_| std::env::var("UID"))
                .unwrap_or_else(|_| "user".to_string())
        };
        #[cfg(not(unix))]
        let uid = "user".to_string();
        base.join(format!("{}-{uid}", self.temp_dir_prefix))
    }

    pub fn default_local_db_path(&self) -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join(self.app_dir_name)
                    .join(self.default_db_filename);
            }
        }
        if let Some(home) = dirs::home_dir() {
            return home
                .join(".local")
                .join("share")
                .join(self.app_dir_name)
                .join(self.default_db_filename);
        }
        self.private_temp_hub_dir().join(self.default_db_filename)
    }

    pub fn resolve_db_path(
        &self,
        explicit: Option<&Path>,
        create_dir: bool,
    ) -> Result<PathBuf, DbError> {
        let vercel_set = vercel_env_is_truthy();
        let resolved = if let Some(p) = explicit {
            p.to_path_buf()
        } else if let Ok(env_p) = std::env::var(self.var_name("DB_PATH")) {
            let trimmed = env_p.trim();
            if !trimmed.is_empty() {
                PathBuf::from(trimmed)
            } else if vercel_set {
                self.private_temp_hub_dir().join(self.default_db_filename)
            } else {
                self.default_local_db_path()
            }
        } else if vercel_set {
            self.private_temp_hub_dir().join(self.default_db_filename)
        } else {
            self.default_local_db_path()
        };

        if resolved != Path::new(":memory:") {
            if let Some(parent) = resolved.parent() {
                ensure_private_dir(parent, create_dir)?;
            }
        }
        Ok(resolved)
    }

    pub fn enforce_pg_sslmode(&self, url: &str) -> Result<String, DbError> {
        enforce_pg_sslmode_with_flags(
            url,
            self.env_truthy("ALLOW_INSECURE_PG"),
            self.is_strict_production_env(),
            &self.var_name("ALLOW_INSECURE_PG"),
        )
    }

    pub fn pg_max_connections(&self) -> u32 {
        std::env::var(self.var_name("PG_MAX_CONNECTIONS"))
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10)
            .clamp(2, 64)
    }

    /// Number of concurrent read-only SQLite WAL connections for file-backed databases.
    /// Defaults to 4 (clamped to `1..=16`) so multi-core HTTP reads do not serialize behind
    /// a single `Mutex<rusqlite::Connection>`.
    pub fn sqlite_read_pool_size(&self) -> usize {
        std::env::var(self.var_name("SQLITE_READ_CONNECTIONS"))
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4)
            .clamp(1, 16)
    }

    /// SQLite `PRAGMA synchronous` level (`NORMAL` by default; `FULL` when `{PREFIX}_SQLITE_SYNCHRONOUS=FULL`
    /// for RPO=0 crash durability on local NVMe VPS deployments).
    pub fn sqlite_synchronous_pragma(&self) -> &'static str {
        match std::env::var(self.var_name("SQLITE_SYNCHRONOUS"))
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase()
            .as_str()
        {
            "FULL" => "FULL",
            "EXTRA" => "EXTRA",
            _ => "NORMAL",
        }
    }

    /// SQLite `PRAGMA wal_autocheckpoint` page threshold (`0..=1_000_000`, default `1000`).
    ///
    /// Checks `<PREFIX>_SQLITE_WAL_AUTOCHECKPOINT` first, falling back to
    /// `CSC_SQLITE_WAL_AUTOCHECKPOINT` and `AIWATCHDOGS_SQLITE_WAL_AUTOCHECKPOINT`.
    /// Set to `0` when an external WAL replicator such as Litestream v0.5 owns checkpoints.
    pub fn sqlite_wal_autocheckpoint(&self) -> u32 {
        let primary = self.var_name("SQLITE_WAL_AUTOCHECKPOINT");
        let mut candidates = vec![primary.as_str()];
        if primary != "CSC_SQLITE_WAL_AUTOCHECKPOINT" {
            candidates.push("CSC_SQLITE_WAL_AUTOCHECKPOINT");
        }
        if primary != "AIWATCHDOGS_SQLITE_WAL_AUTOCHECKPOINT" {
            candidates.push("AIWATCHDOGS_SQLITE_WAL_AUTOCHECKPOINT");
        }
        for name in candidates {
            if let Ok(val) = std::env::var(name) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return parse_sqlite_wal_autocheckpoint(Some(trimmed));
                }
            }
        }
        DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
    }
}

/// Explicit configuration options for opening a [`Database`] without mutating process env vars.
#[derive(Debug, Clone, Default)]
pub struct DbConfig {
    pub db_path: Option<PathBuf>,
    pub database_url: Option<String>,
    pub read_only: bool,
    pub require_postgres: bool,
    /// Optional explicit `PRAGMA wal_autocheckpoint` page threshold (`0..=1_000_000`).
    /// When `None`, resolved from [`DbPolicy::sqlite_wal_autocheckpoint`] (default `1000`).
    pub sqlite_wal_autocheckpoint: Option<u32>,
}

impl DbConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_db_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.db_path = Some(path.into());
        self
    }

    pub fn with_database_url(mut self, url: impl Into<String>) -> Self {
        self.database_url = Some(url.into());
        self
    }

    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn with_require_postgres(mut self, require_postgres: bool) -> Self {
        self.require_postgres = require_postgres;
        self
    }

    /// Set explicit `PRAGMA wal_autocheckpoint` (`0..=1_000_000`; use `0` with Litestream v0.5).
    pub fn with_sqlite_wal_autocheckpoint(mut self, pages: u32) -> Result<Self, DbError> {
        if pages > MAX_SQLITE_WAL_AUTOCHECKPOINT {
            return Err(DbError::Sqlite(format!(
                "sqlite_wal_autocheckpoint {pages} exceeds maximum allowed value {MAX_SQLITE_WAL_AUTOCHECKPOINT}"
            )));
        }
        self.sqlite_wal_autocheckpoint = Some(pages);
        Ok(self)
    }
}

pub const CSC_DB_POLICY: DbPolicy = DbPolicy::crowdsourcecompute();

#[derive(Debug, Error)]
pub enum DbError {
    #[error("Invalid PostgreSQL URL: {0}")]
    InvalidUrl(String),
    #[error("Insecure PostgreSQL TLS configuration: {0}")]
    InsecureTls(String),
    #[error("Read-only database refused write operation")]
    ReadOnly,
    #[error("Permission / path safety error: {0}")]
    PathSecurity(String),
    #[error("Database integrity error: {0}")]
    Integrity(String),
    #[error("Database temporarily locked/busy: {0}")]
    TransientLock(String),
    #[error("SQLite error: {0}")]
    Sqlite(String),
    #[error("PostgreSQL error: {0}")]
    Postgres(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl DbError {
    pub fn is_integrity(&self) -> bool {
        matches!(self, Self::Integrity(_))
    }

    pub fn is_transient_lock(&self) -> bool {
        matches!(self, Self::TransientLock(_))
    }
}

fn map_sqlite_err(err: rusqlite::Error) -> DbError {
    if let rusqlite::Error::SqliteFailure(code, ref msg) = err {
        let lower = msg.as_deref().unwrap_or("").to_lowercase();
        if matches!(code.code, rusqlite::ErrorCode::ConstraintViolation)
            || lower.contains("unique constraint")
            || lower.contains("foreign key constraint")
            || lower.contains("check constraint")
        {
            return DbError::Integrity(redact_database_url(&err.to_string()));
        }
        if matches!(
            code.code,
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
        ) || lower.contains("locked")
            || lower.contains("busy")
        {
            return DbError::TransientLock(redact_database_url(&err.to_string()));
        }
    }
    DbError::Sqlite(redact_database_url(&err.to_string()))
}

#[cfg(feature = "postgres")]
fn map_sqlx_err(err: sqlx::Error) -> DbError {
    if let sqlx::Error::Database(ref db_err) = err {
        if let Some(code) = db_err.code() {
            match code.as_ref() {
                "23505" | "23503" | "23514" | "23502" => {
                    return DbError::Integrity(redact_database_url(&err.to_string()));
                }
                "55P03" | "40P01" | "40001" => {
                    return DbError::TransientLock(redact_database_url(&err.to_string()));
                }
                "25P02" => {
                    return DbError::Postgres(format!(
                        "PostgreSQL transaction aborted (SQLSTATE 25P02): {}",
                        redact_database_url(&err.to_string())
                    ));
                }
                _ => {}
            }
        }
    }
    DbError::Postgres(redact_database_url(&err.to_string()))
}

/// UTC ISO-8601 timestamp with `Z` suffix (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn utc_now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Return `true` if `value` contains any NUL (`\0`) byte in any string value or object key.
/// Uses an explicit heap stack so deeply nested JSON can never overflow the call stack.
pub fn contains_nul_chars(value: &Value) -> bool {
    let mut stack = vec![value];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::String(s) => {
                if s.contains('\0') {
                    return true;
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    if k.contains('\0') {
                        return true;
                    }
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    false
}

/// Iteratively strip NUL (`\0`) characters so PostgreSQL TEXT/JSONB never fails with
/// UntranslatableCharacter.
///
/// Security invariants:
/// - Never lets a `\0`-tainted object key overwrite a clean key (`{"k": 1, "k\0": 2}` preserves
///   `"k": 1` rather than allowing lexicographical BTreeMap shadowing).
/// - Uses an explicit heap stack so deeply nested JSON can never overflow the call stack.
pub fn strip_nul_chars(value: &Value) -> Value {
    enum Frame<'a> {
        Visit(&'a Value),
        BuildArray(usize),
        BuildObject(Vec<(String, bool)>),
    }

    let mut stack = vec![Frame::Visit(value)];
    let mut results: Vec<Value> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Visit(cur) => match cur {
                Value::String(s) => {
                    let cleaned = if s.contains('\0') {
                        s.replace('\0', "")
                    } else {
                        s.clone()
                    };
                    results.push(Value::String(cleaned));
                }
                Value::Array(arr) => {
                    stack.push(Frame::BuildArray(arr.len()));
                    for item in arr.iter().rev() {
                        stack.push(Frame::Visit(item));
                    }
                }
                Value::Object(map) => {
                    let mut key_meta = Vec::with_capacity(map.len());
                    let mut vals = Vec::with_capacity(map.len());
                    for (k, v) in map {
                        let has_nul = k.contains('\0');
                        let clean_k = if has_nul {
                            k.replace('\0', "")
                        } else {
                            k.clone()
                        };
                        key_meta.push((clean_k, has_nul));
                        vals.push(v);
                    }
                    stack.push(Frame::BuildObject(key_meta));
                    for v in vals.into_iter().rev() {
                        stack.push(Frame::Visit(v));
                    }
                }
                other => results.push(other.clone()),
            },
            Frame::BuildArray(len) => {
                let start = results.len().saturating_sub(len);
                let elems: Vec<Value> = results.drain(start..).collect();
                results.push(Value::Array(elems));
            }
            Frame::BuildObject(key_meta) => {
                let start = results.len().saturating_sub(key_meta.len());
                let vals: Vec<Value> = results.drain(start..).collect();
                let mut out = serde_json::Map::with_capacity(key_meta.len());
                let mut tainted = Vec::new();
                for ((clean_k, has_nul), val) in key_meta.into_iter().zip(vals) {
                    if has_nul {
                        tainted.push((clean_k, val));
                    } else {
                        out.insert(clean_k, val);
                    }
                }
                for (clean_k, val) in tainted {
                    out.entry(clean_k).or_insert(val);
                }
                results.push(Value::Object(out));
            }
        }
    }

    results.pop().unwrap_or(Value::Null)
}

/// Serialize a JSON value strictly (stripping NUL bytes).
pub fn dumps_json(value: &Value) -> String {
    let cleaned = strip_nul_chars(value);
    serde_json::to_string(&cleaned).unwrap_or_else(|_| "{}".to_string())
}

/// Deserialize a JSON column string with fallback default.
pub fn loads_json(raw: Option<&str>, default: Value) -> Value {
    match raw {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s).unwrap_or(default),
        _ => default,
    }
}

/// Parameter value portable across SQLite and PostgreSQL.
///
/// PostgreSQL requires typed NULL parameter OIDs: use `NullInt` for `INTEGER`/`BIGINT`,
/// `NullFloat` for `DOUBLE PRECISION`/`REAL`, and `Null` for `TEXT`.
#[derive(Debug, Clone, PartialEq)]
pub enum DbValue {
    Null,
    NullInt,
    NullFloat,
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
}

impl From<String> for DbValue {
    fn from(v: String) -> Self {
        Self::Text(if v.contains('\0') {
            v.replace('\0', "")
        } else {
            v
        })
    }
}

impl From<&str> for DbValue {
    fn from(v: &str) -> Self {
        Self::Text(if v.contains('\0') {
            v.replace('\0', "")
        } else {
            v.to_string()
        })
    }
}

impl From<&String> for DbValue {
    fn from(v: &String) -> Self {
        Self::from(v.as_str())
    }
}

impl From<i64> for DbValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for DbValue {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<usize> for DbValue {
    fn from(v: usize) -> Self {
        Self::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}

impl From<u64> for DbValue {
    fn from(v: u64) -> Self {
        Self::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}

impl From<f64> for DbValue {
    fn from(v: f64) -> Self {
        if v.is_finite() {
            Self::Float(v)
        } else {
            Self::Float(0.0)
        }
    }
}

impl From<bool> for DbValue {
    fn from(v: bool) -> Self {
        Self::Int(if v { 1 } else { 0 })
    }
}

impl From<Option<String>> for DbValue {
    fn from(v: Option<String>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::Null,
        }
    }
}

impl From<Option<&str>> for DbValue {
    fn from(v: Option<&str>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::Null,
        }
    }
}

impl From<Option<&String>> for DbValue {
    fn from(v: Option<&String>) -> Self {
        match v {
            Some(inner) => Self::from(inner.as_str()),
            None => Self::Null,
        }
    }
}

impl From<Option<i64>> for DbValue {
    fn from(v: Option<i64>) -> Self {
        match v {
            Some(inner) => Self::Int(inner),
            None => Self::NullInt,
        }
    }
}

impl From<Option<i32>> for DbValue {
    fn from(v: Option<i32>) -> Self {
        match v {
            Some(inner) => Self::Int(i64::from(inner)),
            None => Self::NullInt,
        }
    }
}

impl From<Option<usize>> for DbValue {
    fn from(v: Option<usize>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::NullInt,
        }
    }
}

impl From<Option<u64>> for DbValue {
    fn from(v: Option<u64>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::NullInt,
        }
    }
}

impl From<Option<f64>> for DbValue {
    fn from(v: Option<f64>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::NullFloat,
        }
    }
}

impl From<Option<bool>> for DbValue {
    fn from(v: Option<bool>) -> Self {
        match v {
            Some(inner) => Self::from(inner),
            None => Self::NullInt,
        }
    }
}

/// Portable result row returned by both SQLite and PostgreSQL backends.
#[derive(Debug, Clone, Default)]
pub struct DbRow {
    cols: HashMap<String, DbValue>,
}

impl DbRow {
    pub fn new(cols: HashMap<String, DbValue>) -> Self {
        Self { cols }
    }

    pub fn get(&self, key: &str) -> Option<&DbValue> {
        self.cols.get(key)
    }

    pub fn get_str(&self, key: &str) -> String {
        match self.cols.get(key) {
            Some(DbValue::Text(s)) => s.clone(),
            Some(DbValue::Int(i)) => i.to_string(),
            Some(DbValue::Float(f)) => f.to_string(),
            Some(DbValue::Bool(b)) => {
                if *b {
                    "1".to_string()
                } else {
                    "0".to_string()
                }
            }
            _ => String::new(),
        }
    }

    pub fn get_opt_str(&self, key: &str) -> Option<String> {
        match self.cols.get(key) {
            Some(DbValue::Text(s)) => Some(s.clone()),
            Some(DbValue::Int(i)) => Some(i.to_string()),
            Some(DbValue::Float(f)) => Some(f.to_string()),
            Some(DbValue::Bool(b)) => Some(if *b { "1" } else { "0" }.to_string()),
            _ => None,
        }
    }

    pub fn get_i64(&self, key: &str) -> i64 {
        match self.cols.get(key) {
            Some(DbValue::Int(i)) => *i,
            Some(DbValue::Float(f)) if f.is_finite() => *f as i64,
            Some(DbValue::Bool(b)) => i64::from(*b),
            Some(DbValue::Text(s)) => s.trim().parse::<i64>().unwrap_or(0),
            _ => 0,
        }
    }

    pub fn get_opt_i64(&self, key: &str) -> Option<i64> {
        match self.cols.get(key) {
            Some(DbValue::Int(i)) => Some(*i),
            Some(DbValue::Float(f)) if f.is_finite() => Some(*f as i64),
            Some(DbValue::Bool(b)) => Some(i64::from(*b)),
            Some(DbValue::Text(s)) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn get_f64(&self, key: &str) -> f64 {
        match self.cols.get(key) {
            Some(DbValue::Float(f)) if f.is_finite() => *f,
            Some(DbValue::Int(i)) => *i as f64,
            Some(DbValue::Bool(b)) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            Some(DbValue::Text(s)) => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite())
                .unwrap_or(0.0),
            _ => 0.0,
        }
    }

    pub fn get_opt_f64(&self, key: &str) -> Option<f64> {
        match self.cols.get(key) {
            Some(DbValue::Float(f)) if f.is_finite() => Some(*f),
            Some(DbValue::Int(i)) => Some(*i as f64),
            Some(DbValue::Text(s)) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
            _ => None,
        }
    }

    pub fn get_bool(&self, key: &str) -> bool {
        match self.cols.get(key) {
            Some(DbValue::Bool(b)) => *b,
            Some(DbValue::Int(i)) => *i != 0,
            Some(DbValue::Float(f)) => f.is_finite() && *f != 0.0,
            Some(DbValue::Text(s)) => {
                let low = s.trim().to_lowercase();
                matches!(low.as_str(), "1" | "true" | "yes" | "on" | "t" | "y")
            }
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// URL Validation, TLS Enforcement & Credential Redaction
// ---------------------------------------------------------------------------

static EMBEDDED_URL_RE: OnceLock<Regex> = OnceLock::new();
static LIBPQ_SECRET_KV_RE: OnceLock<Regex> = OnceLock::new();
static QUERY_SECRET_RE: OnceLock<Regex> = OnceLock::new();
static BARE_URL_SCHEME_RE: OnceLock<Regex> = OnceLock::new();
static DOLLAR_TAG_RE: OnceLock<Regex> = OnceLock::new();
static SQL_IDENT_WORD_RE: OnceLock<Regex> = OnceLock::new();
static AUTOINC_RE: OnceLock<Regex> = OnceLock::new();
static INSERT_OR_IGNORE_RE: OnceLock<Regex> = OnceLock::new();
static DDL_REAL_RE: OnceLock<Regex> = OnceLock::new();
static REAL_TYPE_RE: OnceLock<Regex> = OnceLock::new();
static ON_CONFLICT_KW_RE: OnceLock<Regex> = OnceLock::new();
static RETURNING_KW_RE: OnceLock<Regex> = OnceLock::new();

fn embedded_url_re() -> &'static Regex {
    EMBEDDED_URL_RE
        .get_or_init(|| Regex::new(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\x22<>]+").expect("regex"))
}

fn libpq_secret_kv_re() -> &'static Regex {
    LIBPQ_SECRET_KV_RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(password|passwd|pgpassword)\s*=\s*(?:'[^']*'|"[^"]*"|[^\s,;)]+)"#)
            .expect("regex")
    })
}

fn query_secret_re() -> &'static Regex {
    QUERY_SECRET_RE.get_or_init(|| {
        Regex::new(r"(?i)([?&](?:password|passwd|pwd|secret|token|api[-_]?key)=)([^&#\s'\x22<>)]*)")
            .expect("regex")
    })
}

fn bare_url_scheme_re() -> &'static Regex {
    BARE_URL_SCHEME_RE
        .get_or_init(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$").expect("regex"))
}

fn dollar_tag_re() -> &'static Regex {
    DOLLAR_TAG_RE.get_or_init(|| Regex::new(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$").expect("regex"))
}

fn sql_ident_word_re() -> &'static Regex {
    SQL_IDENT_WORD_RE.get_or_init(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_$]*").expect("regex"))
}

fn autoinc_re() -> &'static Regex {
    AUTOINC_RE.get_or_init(|| {
        Regex::new(r"(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b").expect("regex")
    })
}

fn insert_or_ignore_re() -> &'static Regex {
    INSERT_OR_IGNORE_RE
        .get_or_init(|| Regex::new(r"(?i)^\s*INSERT\s+OR\s+IGNORE\s+INTO\b").expect("regex"))
}

fn ddl_real_re() -> &'static Regex {
    DDL_REAL_RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(?:CREATE\s+(?:(?:TEMP|TEMPORARY|UNLOGGED)\s+)?|ALTER\s+)TABLE\b")
            .expect("regex")
    })
}

fn real_type_re() -> &'static Regex {
    REAL_TYPE_RE.get_or_init(|| Regex::new(r"(?i)\bREAL\b").expect("regex"))
}

fn on_conflict_kw_re() -> &'static Regex {
    ON_CONFLICT_KW_RE.get_or_init(|| Regex::new(r"(?i)^ON\s+CONFLICT\b").expect("regex"))
}

fn returning_kw_re() -> &'static Regex {
    RETURNING_KW_RE.get_or_init(|| Regex::new(r"(?i)^RETURNING\b").expect("regex"))
}

fn redact_url_token(token: &str) -> String {
    let Some(scheme_sep) = token.find("://") else {
        return token.to_string();
    };
    let scheme_prefix = &token[..scheme_sep + 3];
    let rest = &token[scheme_sep + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = rest[..auth_end].to_string();
    let mut tail = rest[auth_end..].to_string();
    if let Some((userinfo, hostpart)) = authority.rsplit_once('@') {
        if let Some((user, _)) = userinfo.split_once(':') {
            authority = format!("{user}:***@{hostpart}");
        } else {
            authority = format!("***@{hostpart}");
        }
    }
    if !tail.is_empty() {
        tail = query_secret_re().replace_all(&tail, "${1}***").into_owned();
    }
    format!("{scheme_prefix}{authority}{tail}")
}

/// Redact embedded URL credentials and libpq `password=` pairs without blanking free-text diagnostics.
pub fn redact_database_url(msg: &str) -> String {
    let stripped = msg.trim();
    if stripped.is_empty() {
        return String::new();
    }
    if bare_url_scheme_re().is_match(stripped) {
        if let Ok(parsed) = Url::parse(stripped) {
            if let Some(host) = parsed.host_str() {
                let host_fmt = if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host.to_string()
                };
                let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
                let user_part = if !parsed.username().is_empty() || parsed.password().is_some() {
                    format!("{}:***@", parsed.username())
                } else {
                    String::new()
                };
                return format!(
                    "{}://{}{}{}{}",
                    parsed.scheme(),
                    user_part,
                    host_fmt,
                    port_part,
                    parsed.path()
                );
            }
        }
        let redacted = redact_url_token(stripped);
        return redacted.split('?').next().unwrap_or(&redacted).to_string();
    }
    let step1 = embedded_url_re()
        .replace_all(msg, |caps: &regex::Captures<'_>| redact_url_token(&caps[0]))
        .into_owned();
    libpq_secret_kv_re()
        .replace_all(&step1, "${1}=***")
        .into_owned()
}

pub fn is_postgres_url(value: &str) -> bool {
    let low = value.trim().to_ascii_lowercase();
    low.starts_with("postgres://") || low.starts_with("postgresql://")
}

/// Strictly validate an explicit PostgreSQL URL; never silently falls back to SQLite.
pub fn validate_postgres_url(url: &str) -> Result<String, DbError> {
    let cleaned = url.trim();
    if cleaned.is_empty() {
        return Err(DbError::InvalidUrl(
            "expected a non-empty postgres:// or postgresql:// URL".to_string(),
        ));
    }
    if !is_postgres_url(cleaned) {
        return Err(DbError::InvalidUrl(
            "must start with 'postgres://' or 'postgresql://'".to_string(),
        ));
    }
    if cleaned.chars().any(char::is_whitespace) {
        return Err(DbError::InvalidUrl(
            "URL must not contain whitespace".to_string(),
        ));
    }
    let after_scheme = cleaned.split_once("://").map(|(_, r)| r).unwrap_or("");
    let (authority_and_path, query_and_frag) = match after_scheme.split_once('?') {
        Some((a, q)) => (a, Some(q.split('#').next().unwrap_or(""))),
        None => (after_scheme.split('#').next().unwrap_or(""), None),
    };
    let (authority, path) = match authority_and_path.split_once('/') {
        Some((a, p)) => (a, p),
        None => (authority_and_path, ""),
    };
    let hostport_list = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let mut has_netloc_host = false;
    if !hostport_list.is_empty() {
        for entry in hostport_list.split(',') {
            let e = entry.trim();
            if e.is_empty() {
                continue;
            }
            if e.starts_with('[') {
                let Some(end) = e.find(']') else {
                    return Err(DbError::InvalidUrl(
                        "malformed IPv6 host bracket".to_string(),
                    ));
                };
                let rest = &e[end + 1..];
                if let Some(port_s) = rest.strip_prefix(':') {
                    if !port_s.is_empty() && port_s.parse::<u16>().is_err() {
                        return Err(DbError::InvalidUrl("malformed port number".to_string()));
                    }
                } else if !rest.is_empty() {
                    return Err(DbError::InvalidUrl("malformed host/port".to_string()));
                }
                if end > 1 {
                    has_netloc_host = true;
                }
            } else if let Some((h, port_s)) = e.rsplit_once(':') {
                if !port_s.is_empty() && port_s.parse::<u16>().is_err() {
                    return Err(DbError::InvalidUrl("malformed port number".to_string()));
                }
                if !h.is_empty() {
                    has_netloc_host = true;
                }
            } else {
                has_netloc_host = true;
            }
        }
    }
    let query_items = parse_query_items(query_and_frag.unwrap_or(""));
    let has_query_host = query_items.iter().any(|(k, v)| {
        matches!(k.to_ascii_lowercase().as_str(), "host" | "hostaddr") && !v.trim().is_empty()
    });
    let has_db_path = !path.trim_matches('/').is_empty();
    if !has_netloc_host && !has_query_host && !has_db_path {
        return Err(DbError::InvalidUrl(
            "missing host or database name".to_string(),
        ));
    }
    Ok(cleaned.to_string())
}

fn parse_query_items(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn is_loopback_pg_host(host: &str) -> bool {
    let cleaned = host.trim();
    if cleaned.is_empty() {
        return false;
    }
    if cleaned.starts_with('/') {
        return true;
    }
    let lowered = cleaned
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    matches!(lowered.as_str(), "localhost" | "127.0.0.1" | "::1") || lowered.ends_with(".localhost")
}

fn extract_pg_effective_hosts(authority: &str, query_items: &[(String, String)]) -> Vec<String> {
    let mut hosts = Vec::new();
    let hostport_list = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if !hostport_list.is_empty() {
        for entry in hostport_list.split(',') {
            let raw = entry.trim();
            if raw.is_empty() {
                continue;
            }
            let h = if raw.starts_with('[') {
                match raw.find(']') {
                    Some(end) => &raw[1..end],
                    None => raw.trim_matches(|c| c == '[' || c == ']'),
                }
            } else if let Some((left, _)) = raw.rsplit_once(':') {
                left
            } else {
                raw
            };
            let decoded = percent_encoding::percent_decode_str(h)
                .decode_utf8_lossy()
                .trim()
                .to_string();
            if !decoded.is_empty() {
                hosts.push(decoded);
            }
        }
    }
    for (k, v) in query_items {
        if matches!(k.to_ascii_lowercase().as_str(), "host" | "hostaddr") {
            for piece in v.split(',') {
                let cleaned = piece.trim();
                if !cleaned.is_empty() {
                    hosts.push(cleaned.to_string());
                }
            }
        }
    }
    if hosts.is_empty() {
        for env_key in ["PGHOST", "PGHOSTADDR"] {
            if let Ok(raw_env) = std::env::var(env_key) {
                for piece in raw_env.split(',') {
                    let cleaned = piece.trim();
                    if !cleaned.is_empty() {
                        hosts.push(cleaned.to_string());
                    }
                }
            }
        }
    }
    hosts
}

/// Enforce PostgreSQL TLS (`sslmode` in `require` / `verify-ca` / `verify-full`) for all non-loopback hosts.
pub fn enforce_pg_sslmode_with_flags(
    url: &str,
    allow_insecure_raw: bool,
    strict_prod: bool,
    allow_insecure_var_label: &str,
) -> Result<String, DbError> {
    let validated = validate_postgres_url(url)?;
    let normalized = if validated.to_ascii_lowercase().starts_with("postgres://") {
        format!("postgresql://{}", &validated["postgres://".len()..])
    } else if validated.to_ascii_lowercase().starts_with("postgresql://") {
        format!("postgresql://{}", &validated["postgresql://".len()..])
    } else {
        validated
    };
    let after_scheme = &normalized["postgresql://".len()..];
    let (before_frag, frag) = match after_scheme.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (after_scheme, None),
    };
    let (auth_and_path, raw_query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let (authority, path_with_slash) = match auth_and_path.find('/') {
        Some(idx) => (&auth_and_path[..idx], &auth_and_path[idx..]),
        None => (auth_and_path, ""),
    };
    let mut query_items = parse_query_items(raw_query);
    let effective_hosts = extract_pg_effective_hosts(authority, &query_items);
    let is_loopback =
        effective_hosts.is_empty() || effective_hosts.iter().all(|h| is_loopback_pg_host(h));
    if !is_loopback && allow_insecure_raw && strict_prod {
        return Err(DbError::InsecureTls(format!(
            "Refusing {allow_insecure_var_label} in production environment; PostgreSQL TLS (sslmode=require/verify-full) is mandatory."
        )));
    }
    let allow_insecure = allow_insecure_raw && !strict_prod;
    if is_loopback || allow_insecure {
        return Ok(normalized);
    }

    let sslmodes: Vec<String> = query_items
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("sslmode"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .collect();
    let host_label = effective_hosts
        .first()
        .cloned()
        .unwrap_or_else(|| "<remote>".to_string());
    if !sslmodes.is_empty() {
        for mode in &sslmodes {
            if !matches!(mode.as_str(), "require" | "verify-ca" | "verify-full") {
                return Err(DbError::InsecureTls(format!(
                    "Refusing insecure PostgreSQL sslmode '{mode}' for non-loopback host '{host_label}'. Use sslmode=verify-full (or sslmode=require)."
                )));
            }
            if mode == "require" && strict_prod {
                tracing::warn!(
                    host = %host_label,
                    "PostgreSQL connection uses sslmode=require (encrypts transport without CA/hostname verification); prefer sslmode=verify-full in production."
                );
            }
        }
        return Ok(normalized);
    }

    let default_mode = if strict_prod {
        "verify-full"
    } else {
        "require"
    };
    query_items.push(("sslmode".to_string(), default_mode.to_string()));
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in &query_items {
        ser.append_pair(k, v);
    }
    let encoded_q = ser.finish();
    let frag_part = frag.map(|f| format!("#{f}")).unwrap_or_default();
    Ok(format!(
        "postgresql://{authority}{path_with_slash}?{encoded_q}{frag_part}"
    ))
}

/// Strip client-side libpq and connection-pooler query parameters unrecognized by `sqlx`
/// (which `PgConnectOptions::from_str` otherwise warns on or forwards as PostgreSQL startup GUCs).
pub fn sanitize_pg_connect_url_for_sqlx(url: &str) -> String {
    const UNSUPPORTED_SQLX_PG_PARAMS: &[&str] = &[
        "channel_binding",
        "uselibpqcompat",
        "pgbouncer",
        "connect_timeout",
        "target_session_attrs",
        "gssencmode",
        "krbsrvname",
        "sslnegotiation",
        "sslcompression",
        "sslsni",
        "keepalives",
        "keepalives_idle",
        "keepalives_interval",
        "keepalives_count",
        "tcp_user_timeout",
        "pool_timeout",
        "connection_limit",
    ];
    let Some((before_q, rest)) = url.split_once('?') else {
        return url.to_string();
    };
    let (raw_query, frag) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let items = parse_query_items(raw_query);
    let mut dropped_any = false;
    let mut kept = Vec::with_capacity(items.len());
    for (k, v) in items {
        let low = k.to_ascii_lowercase();
        if UNSUPPORTED_SQLX_PG_PARAMS.contains(&low.as_str()) {
            dropped_any = true;
            continue;
        }
        kept.push((k, v));
    }
    if !dropped_any {
        return url.to_string();
    }
    let frag_part = frag.map(|f| format!("#{f}")).unwrap_or_default();
    if kept.is_empty() {
        return format!("{before_q}{frag_part}");
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in kept {
        ser.append_pair(&k, &v);
    }
    format!("{before_q}?{}{frag_part}", ser.finish())
}

pub fn resolve_database_url(explicit: Option<&str>) -> Result<Option<String>, DbError> {
    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        return Ok(Some(validate_postgres_url(trimmed)?));
    }
    for key in ["DATABASE_URL", "POSTGRES_URL"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Some(validate_postgres_url(trimmed)?));
            }
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Private SQLite Directory & Permissions (0700 dir / 0600 DB + WAL/SHM)
// ---------------------------------------------------------------------------

pub fn ensure_private_dir(parent: &Path, create_dir: bool) -> Result<(), DbError> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let clean_parent = parent.components().as_path();
    if let Ok(meta) = std::fs::symlink_metadata(clean_parent) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(DbError::PathSecurity(format!(
                "Refusing non-directory or symlink SQLite directory: {}",
                clean_parent.display()
            )));
        }
        // Do NOT chmod pre-existing parent directories (e.g. `.`, `$HOME`, `/tmp`, or shared
        // project folders when `CSC_DB_PATH=./crowdsourcecompute.db`): SQLite DB + WAL/SHM files
        // are still enforced `0600` individually, while newly created directories get `0700`.
        #[cfg(unix)]
        if create_dir {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                tracing::warn!(
                    path = %clean_parent.display(),
                    mode = format_args!("{mode:04o}"),
                    "Pre-existing SQLite parent directory has group/other permissions; leaving directory mode unchanged (DB and WAL/SHM files are still secured 0600)"
                );
            }
        }
        return Ok(());
    }
    if create_dir {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(clean_parent)?;
            let _ = std::fs::set_permissions(clean_parent, std::fs::Permissions::from_mode(0o700));
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(clean_parent)?;
        }
    }
    Ok(())
}

pub fn ensure_sqlite_file_mode_0600(path: &Path) -> Result<(), DbError> {
    if path == Path::new(":memory:") {
        return Ok(());
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DbError::PathSecurity(format!(
                    "Refusing symlink or non-regular SQLite database file: {}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                if let Err(create_err) = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                {
                    if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(DbError::Io(create_err));
                    }
                    let meta = std::fs::symlink_metadata(path)?;
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(DbError::PathSecurity(format!(
                            "Refusing symlink or non-regular SQLite database file: {}",
                            path.display()
                        )));
                    }
                }
            }
        }
        Err(e) => return Err(DbError::Io(e)),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn ensure_sqlite_wal_sidecars_mode_0600(path: &Path) -> Result<(), DbError> {
    if path == Path::new(":memory:") {
        return Ok(());
    }
    let mut base_os = path.as_os_str().to_os_string();
    for suffix in ["-wal", "-shm"] {
        base_os.clear();
        base_os.push(path.as_os_str());
        base_os.push(suffix);
        let sidecar = PathBuf::from(&base_os);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(DbError::PathSecurity(format!(
                        "Refusing symlink or non-regular SQLite sidecar file: {}",
                        sidecar.display()
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(DbError::Io(e)),
        }
    }
    Ok(())
}

struct FlightCancelState {
    handle: Option<rusqlite::InterruptHandle>,
    cancelled: bool,
}

/// Drop guard held on the async task driving a `spawn_blocking` SQLite operation.
/// If the caller cancels or times out the async future, `Drop` immediately calls
/// `sqlite3_interrupt()` on the active connection so the blocking thread aborts
/// cleanly instead of turning into a wedged zombie query.
struct CancelOnDrop {
    slot: Arc<parking_lot::Mutex<FlightCancelState>>,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let mut st = self.slot.lock();
        st.cancelled = true;
        if let Some(ref handle) = st.handle {
            handle.interrupt();
        }
    }
}

/// Inner drop guard placed on the `spawn_blocking` stack to atomically disarm
/// `FlightCancelState.handle` BEFORE the underlying SQLite connection is returned
/// to the pool or unlocked for the next borrower.
struct ClearCancelSlotOnDrop {
    slot: Arc<parking_lot::Mutex<FlightCancelState>>,
}

impl Drop for ClearCancelSlotOnDrop {
    fn drop(&mut self) {
        let mut st = self.slot.lock();
        st.handle = None;
    }
}

struct SqliteTxGuard {
    conn: Option<OwnedMutexGuard<rusqlite::Connection>>,
    rollback_on_drop: bool,
}

impl SqliteTxGuard {
    fn into_inner(mut self) -> OwnedMutexGuard<rusqlite::Connection> {
        self.rollback_on_drop = false;
        self.conn.take().expect("SqliteTxGuard missing connection")
    }

    fn rollback_now_blocking(&mut self) {
        self.rollback_on_drop = false;
        if let Some(conn) = self.conn.take() {
            let _ = conn.execute_batch("ROLLBACK;");
        }
    }
}

impl Drop for SqliteTxGuard {
    fn drop(&mut self) {
        if self.rollback_on_drop {
            if let Some(conn) = self.conn.take() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn_blocking(move || {
                        let _ = conn.execute_batch("ROLLBACK;");
                    });
                } else {
                    let _ = conn.execute_batch("ROLLBACK;");
                }
            }
        }
    }
}

async fn run_cancellable_sqlite_begin(
    conn: OwnedMutexGuard<rusqlite::Connection>,
) -> Result<OwnedMutexGuard<rusqlite::Connection>, DbError> {
    let cancel_slot = Arc::new(parking_lot::Mutex::new(FlightCancelState {
        handle: Some(conn.get_interrupt_handle()),
        cancelled: false,
    }));
    let _cancel_guard = CancelOnDrop {
        slot: Arc::clone(&cancel_slot),
    };
    let cancel_slot_bg = Arc::clone(&cancel_slot);
    let (tx_out, rx_out) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let mut tx_guard = SqliteTxGuard {
            conn: Some(conn),
            rollback_on_drop: false,
        };
        let clear_cancel = ClearCancelSlotOnDrop {
            slot: cancel_slot_bg,
        };
        if clear_cancel.slot.lock().cancelled {
            return;
        }
        let res = tx_guard
            .conn
            .as_ref()
            .expect("SQLite write connection missing")
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(map_sqlite_err);
        drop(clear_cancel);
        if res.is_ok() {
            tx_guard.rollback_on_drop = true;
        }
        if let Err((mut tx_guard, _)) = tx_out.send((tx_guard, res)) {
            if tx_guard.rollback_on_drop {
                tx_guard.rollback_now_blocking();
            }
        }
    });
    match rx_out.await {
        Ok((tx_guard, Ok(()))) => Ok(tx_guard.into_inner()),
        Ok((mut tx_guard, Err(e))) => {
            tx_guard.rollback_on_drop = false;
            Err(e)
        }
        Err(_) => Err(DbError::Sqlite(
            "SQLite transaction begin task failed".to_string(),
        )),
    }
}

async fn run_cancellable_sqlite_tx_op<T, F>(
    conn: OwnedMutexGuard<rusqlite::Connection>,
    op: F,
    is_commit: bool,
) -> Result<(OwnedMutexGuard<rusqlite::Connection>, Result<T, DbError>), DbError>
where
    T: Send + 'static,
    F: FnOnce(&rusqlite::Connection) -> Result<T, DbError> + Send + 'static,
{
    let cancel_slot = Arc::new(parking_lot::Mutex::new(FlightCancelState {
        handle: Some(conn.get_interrupt_handle()),
        cancelled: false,
    }));
    let _cancel_guard = CancelOnDrop {
        slot: Arc::clone(&cancel_slot),
    };
    let cancel_slot_bg = Arc::clone(&cancel_slot);
    let (tx_out, rx_out) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let mut tx_guard = SqliteTxGuard {
            conn: Some(conn),
            rollback_on_drop: true,
        };
        let clear_cancel = ClearCancelSlotOnDrop {
            slot: cancel_slot_bg,
        };
        if clear_cancel.slot.lock().cancelled {
            drop(clear_cancel);
            tx_guard.rollback_now_blocking();
            return;
        }
        let res = op(tx_guard
            .conn
            .as_ref()
            .expect("SQLite write connection missing"));
        drop(clear_cancel);
        if is_commit && res.is_ok() {
            tx_guard.rollback_on_drop = false;
        }
        if let Err((mut tx_guard, _)) = tx_out.send((tx_guard, res)) {
            if tx_guard.rollback_on_drop {
                tx_guard.rollback_now_blocking();
            }
        }
    });
    match rx_out.await {
        Ok((tx_guard, res)) => Ok((tx_guard.into_inner(), res)),
        Err(_) => Err(DbError::Sqlite(
            "SQLite transaction blocking task failed".to_string(),
        )),
    }
}

async fn run_cancellable_sqlite_mutex_query(
    conn_mutex: &Arc<Mutex<rusqlite::Connection>>,
    sql: &str,
    params: &[DbValue],
) -> Result<Vec<DbRow>, DbError> {
    let conn = Arc::clone(conn_mutex).lock_owned().await;
    let cancel_slot = Arc::new(parking_lot::Mutex::new(FlightCancelState {
        handle: Some(conn.get_interrupt_handle()),
        cancelled: false,
    }));
    let _cancel_guard = CancelOnDrop {
        slot: Arc::clone(&cancel_slot),
    };
    let cancel_slot_bg = Arc::clone(&cancel_slot);
    let sql_owned = sql.to_string();
    let params_owned = params.to_vec();
    let join = tokio::task::spawn_blocking(move || {
        // Declare `conn_holder` BEFORE `clear_cancel` so `clear_cancel` drops first
        // and disarms the interrupt handle before `conn_holder` unlocks the mutex.
        let conn_holder = conn;
        let clear_cancel = ClearCancelSlotOnDrop {
            slot: cancel_slot_bg,
        };
        if clear_cancel.slot.lock().cancelled {
            return Err(DbError::Sqlite("SQLite query cancelled".to_string()));
        }
        let mut stmt = conn_holder.prepare(&sql_owned).map_err(map_sqlite_err)?;
        sqlite_rows_from_stmt(&mut stmt, &params_owned)
    });
    join.await
        .map_err(|e| DbError::Sqlite(format!("SQLite read blocking task failed: {e}")))?
}

// ---------------------------------------------------------------------------
// SQL Statement Splitter & SQLite -> PostgreSQL Translator
// ---------------------------------------------------------------------------

static SQL_VALUE_INTRO_KEYWORDS: OnceLock<HashSet<&'static str>> = OnceLock::new();
static SQL_CLAUSE_FOLLOW_KEYWORDS: OnceLock<HashSet<&'static str>> = OnceLock::new();

fn value_intro_keywords() -> &'static HashSet<&'static str> {
    SQL_VALUE_INTRO_KEYWORDS.get_or_init(|| {
        [
            "SELECT",
            "WHERE",
            "AND",
            "OR",
            "NOT",
            "IN",
            "LIKE",
            "ILIKE",
            "SIMILAR",
            "TO",
            "BETWEEN",
            "IS",
            "LIMIT",
            "OFFSET",
            "VALUES",
            "SET",
            "CASE",
            "WHEN",
            "THEN",
            "ELSE",
            "HAVING",
            "ON",
            "USING",
            "BY",
            "INTO",
            "RETURN",
            "RETURNING",
            "ESCAPE",
            "GLOB",
            "MATCH",
            "REGEXP",
            "COLLATE",
            "AS",
            "FROM",
            "JOIN",
            "DEFAULT",
            "CHECK",
            "FILTER",
            "DISTINCT",
            "ALL",
            "ANY",
            "SOME",
            "EXISTS",
            "UNION",
            "EXCEPT",
            "INTERSECT",
            "OVER",
            "PARTITION",
            "ORDER",
            "GROUP",
            "WINDOW",
            "FETCH",
            "NEXT",
            "FIRST",
            "ONLY",
            "ROWS",
            "RANGE",
            "GROUPS",
            "PRECEDING",
            "FOLLOWING",
            "WITH",
            "DO",
            "UPDATE",
            "DELETE",
            "INSERT",
            "CREATE",
            "ALTER",
            "DROP",
        ]
        .into_iter()
        .collect()
    })
}

fn clause_follow_keywords() -> &'static HashSet<&'static str> {
    SQL_CLAUSE_FOLLOW_KEYWORDS.get_or_init(|| {
        [
            "AND",
            "OR",
            "FROM",
            "WHERE",
            "GROUP",
            "ORDER",
            "HAVING",
            "LIMIT",
            "OFFSET",
            "UNION",
            "INTERSECT",
            "EXCEPT",
            "RETURNING",
            "SET",
            "ON",
            "USING",
            "INTO",
            "VALUES",
            "THEN",
            "ELSE",
            "END",
            "WHEN",
            "AS",
            "ASC",
            "DESC",
            "NULLS",
            "FOR",
            "FETCH",
            "WINDOW",
        ]
        .into_iter()
        .collect()
    })
}

/// Split a multi-statement SQL script safely without breaking on semicolons inside quotes/comments.
pub fn split_sql_statements(script_sql: &str) -> Vec<String> {
    let bytes = script_sql.as_bytes();
    let n = bytes.len();
    let mut statements = Vec::new();
    let mut buf = String::new();
    let mut in_single = false;
    let mut in_escape_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut dollar_tag: Option<String> = None;
    let mut i = 0usize;

    while i < n {
        let ch = script_sql[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        let nxt = if i + ch_len < n {
            script_sql[i + ch_len..].chars().next()
        } else {
            None
        };

        if in_line_comment {
            buf.push(ch);
            if ch == '\n' {
                in_line_comment = false;
            }
            i += ch_len;
            continue;
        }
        if in_block_comment {
            buf.push(ch);
            if ch == '*' && nxt == Some('/') {
                buf.push('/');
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += ch_len;
            continue;
        }
        if let Some(ref tag) = dollar_tag {
            if script_sql[i..].starts_with(tag.as_str()) {
                buf.push_str(tag);
                i += tag.len();
                dollar_tag = None;
                continue;
            }
            buf.push(ch);
            i += ch_len;
            continue;
        }
        if in_escape_single {
            if ch == '\\' {
                buf.push(ch);
                if let Some(nc) = nxt {
                    buf.push(nc);
                    i += ch_len + nc.len_utf8();
                } else {
                    i += ch_len;
                }
                continue;
            }
            buf.push(ch);
            if ch == '\'' && nxt == Some('\'') {
                buf.push('\'');
                i += 2;
                continue;
            }
            if ch == '\'' {
                in_escape_single = false;
            }
            i += ch_len;
            continue;
        }
        if in_single {
            buf.push(ch);
            if ch == '\'' && nxt == Some('\'') {
                buf.push('\'');
                i += 2;
                continue;
            }
            if ch == '\'' {
                in_single = false;
            }
            i += ch_len;
            continue;
        }
        if in_double {
            buf.push(ch);
            if ch == '"' && nxt == Some('"') {
                buf.push('"');
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            i += ch_len;
            continue;
        }

        if ch == '-' && nxt == Some('-') {
            buf.push_str("--");
            in_line_comment = true;
            i += 2;
            continue;
        }
        if ch == '/' && nxt == Some('*') {
            buf.push_str("/*");
            in_block_comment = true;
            i += 2;
            continue;
        }
        if matches!(ch, 'E' | 'e') && nxt == Some('\'') {
            let prev_ident = i > 0
                && script_sql[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$');
            if !prev_ident {
                in_escape_single = true;
                buf.push(ch);
                buf.push('\'');
                i += 2;
                continue;
            }
        }
        if ch == '$' {
            if let Some(m) = dollar_tag_re().find(&script_sql[i..]) {
                let tag = m.as_str().to_string();
                buf.push_str(&tag);
                i += tag.len();
                dollar_tag = Some(tag);
                continue;
            }
        }
        if ch == '\'' {
            in_single = true;
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == ';' {
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                statements.push(trimmed.to_string());
            }
            buf.clear();
            i += 1;
            continue;
        }

        buf.push(ch);
        i += ch_len;
    }

    let tail = buf.trim();
    if !tail.is_empty() {
        statements.push(tail.to_string());
    }
    statements
}

fn strip_leading_sql_comments(sql: &str) -> (&str, &str) {
    let n = sql.len();
    let mut i = 0usize;
    while i < n {
        let rest = &sql[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if let Some(after) = rest.strip_prefix("--") {
            match after.find('\n') {
                Some(off) => i += 2 + off + 1,
                None => i = n,
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            match after.find("*/") {
                Some(off) => i += 2 + off + 2,
                None => i = n,
            }
            continue;
        }
        break;
    }
    (&sql[..i], &sql[i..])
}

fn skip_ws_and_comments(sql: &str, mut pos: usize) -> usize {
    let n = sql.len();
    while pos < n {
        let rest = &sql[pos..];
        let ch = rest.chars().next().unwrap_or('\0');
        if ch.is_whitespace() {
            pos += ch.len_utf8();
            continue;
        }
        if let Some(after) = rest.strip_prefix("--") {
            match after.find('\n') {
                Some(off) => pos += 2 + off + 1,
                None => pos = n,
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            match after.find("*/") {
                Some(off) => pos += 2 + off + 2,
                None => pos = n,
            }
            continue;
        }
        break;
    }
    pos
}

fn find_top_level_sql_keyword(sql: &str, pattern: &Regex, find_last: bool) -> Option<usize> {
    let n = sql.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut found = None;

    while i < n {
        let rest = &sql[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        let nxt = rest[ch_len..].chars().next();

        if ch == '-' && nxt == Some('-') {
            match rest[2..].find('\n') {
                Some(off) => i += 2 + off + 1,
                None => i = n,
            }
            continue;
        }
        if ch == '/' && nxt == Some('*') {
            match rest[2..].find("*/") {
                Some(off) => i += 2 + off + 2,
                None => i = n,
            }
            continue;
        }
        if matches!(ch, 'E' | 'e') && nxt == Some('\'') {
            let prev_ident = i > 0
                && sql[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$');
            if !prev_ident {
                i += 2;
                while i < n {
                    let c = sql[i..].chars().next().unwrap_or('\0');
                    let cl = c.len_utf8();
                    let nc = sql[i + cl..].chars().next();
                    if c == '\\' {
                        i += cl + nc.map(char::len_utf8).unwrap_or(0);
                        continue;
                    }
                    if c == '\'' && nc == Some('\'') {
                        i += 2;
                        continue;
                    }
                    if c == '\'' {
                        i += 1;
                        break;
                    }
                    i += cl;
                }
                continue;
            }
        }
        if ch == '\'' {
            i += 1;
            while i < n {
                let c = sql[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = sql[i + cl..].chars().next();
                if c == '\'' && nc == Some('\'') {
                    i += 2;
                    continue;
                }
                if c == '\'' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            continue;
        }
        if ch == '"' {
            i += 1;
            while i < n {
                let c = sql[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = sql[i + cl..].chars().next();
                if c == '"' && nc == Some('"') {
                    i += 2;
                    continue;
                }
                if c == '"' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            continue;
        }
        if ch == '$' {
            if let Some(m) = dollar_tag_re().find(rest) {
                let tag = m.as_str();
                if let Some(end_off) = rest[tag.len()..].find(tag) {
                    i += tag.len() + end_off + tag.len();
                } else {
                    i = n;
                }
                continue;
            }
        }
        if ch == '(' {
            depth += 1;
            i += 1;
            continue;
        }
        if ch == ')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 {
            let prev_ident = i > 0
                && sql[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_');
            if !prev_ident {
                if let Some(m) = pattern.find(rest) {
                    found = Some(i);
                    if !find_last {
                        return found;
                    }
                    i += m.end();
                    continue;
                }
            }
        }
        i += ch_len;
    }
    found
}

fn is_jsonb_question_operator(sql: &str, q_pos: usize, prev_token_is_expr: bool) -> bool {
    if !prev_token_is_expr {
        return false;
    }
    let nxt_pos = skip_ws_and_comments(sql, q_pos + 1);
    if nxt_pos >= sql.len() {
        return false;
    }
    let rest = &sql[nxt_pos..];
    let ch = rest.chars().next().unwrap_or('\0');
    if matches!(ch, '\'' | '"' | '(' | '?' | '$') {
        return true;
    }
    if let Some(m) = sql_ident_word_re().find(rest) {
        let up = m.as_str().to_ascii_uppercase();
        return !clause_follow_keywords().contains(up.as_str());
    }
    false
}

fn rewrite_ddl_outside_quotes_and_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 32);
    let mut code_start = 0usize;
    let n = sql.len();
    let mut i = 0usize;

    let flush_code = |out: &mut String, span: &str| {
        if span.is_empty() {
            return;
        }
        let step1 = autoinc_re().replace_all(span, "BIGSERIAL PRIMARY KEY");
        let step2 = real_type_re().replace_all(&step1, "DOUBLE PRECISION");
        out.push_str(&step2);
    };

    while i < n {
        let rest = &sql[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        let nxt = rest[ch_len..].chars().next();

        if ch == '-' && nxt == Some('-') {
            flush_code(&mut out, &sql[code_start..i]);
            let end = match rest[2..].find('\n') {
                Some(off) => i + 2 + off + 1,
                None => n,
            };
            out.push_str(&sql[i..end]);
            i = end;
            code_start = i;
            continue;
        }
        if ch == '/' && nxt == Some('*') {
            flush_code(&mut out, &sql[code_start..i]);
            let end = match rest[2..].find("*/") {
                Some(off) => i + 2 + off + 2,
                None => n,
            };
            out.push_str(&sql[i..end]);
            i = end;
            code_start = i;
            continue;
        }
        if matches!(ch, 'E' | 'e') && nxt == Some('\'') {
            let prev_ident = i > 0
                && sql[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$');
            if !prev_ident {
                flush_code(&mut out, &sql[code_start..i]);
                let start = i;
                i += 2;
                while i < n {
                    let c = sql[i..].chars().next().unwrap_or('\0');
                    let cl = c.len_utf8();
                    let nc = sql[i + cl..].chars().next();
                    if c == '\\' {
                        i += cl + nc.map(char::len_utf8).unwrap_or(0);
                        continue;
                    }
                    if c == '\'' && nc == Some('\'') {
                        i += 2;
                        continue;
                    }
                    if c == '\'' {
                        i += 1;
                        break;
                    }
                    i += cl;
                }
                out.push_str(&sql[start..i]);
                code_start = i;
                continue;
            }
        }
        if ch == '\'' {
            flush_code(&mut out, &sql[code_start..i]);
            let start = i;
            i += 1;
            while i < n {
                let c = sql[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = sql[i + cl..].chars().next();
                if c == '\'' && nc == Some('\'') {
                    i += 2;
                    continue;
                }
                if c == '\'' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            out.push_str(&sql[start..i]);
            code_start = i;
            continue;
        }
        if ch == '"' {
            flush_code(&mut out, &sql[code_start..i]);
            let start = i;
            i += 1;
            while i < n {
                let c = sql[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = sql[i + cl..].chars().next();
                if c == '"' && nc == Some('"') {
                    i += 2;
                    continue;
                }
                if c == '"' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            out.push_str(&sql[start..i]);
            code_start = i;
            continue;
        }
        if ch == '$' {
            if let Some(m) = dollar_tag_re().find(rest) {
                flush_code(&mut out, &sql[code_start..i]);
                let tag = m.as_str();
                let end = match rest[tag.len()..].find(tag) {
                    Some(end_off) => i + tag.len() + end_off + tag.len(),
                    None => n,
                };
                out.push_str(&sql[i..end]);
                i = end;
                code_start = i;
                continue;
            }
        }
        i += ch_len;
    }

    flush_code(&mut out, &sql[code_start..]);
    out
}

fn ends_with_unterminated_line_comment(sql: &str) -> bool {
    let n = sql.len();
    let mut i = 0usize;
    let mut ended_in_line_comment = false;

    while i < n {
        let rest = &sql[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        let nxt = rest[ch_len..].chars().next();

        if ch == '-' && nxt == Some('-') {
            match rest[2..].find('\n') {
                Some(off) => {
                    i += 2 + off + 1;
                    ended_in_line_comment = false;
                }
                None => {
                    return true;
                }
            }
            continue;
        }
        if ch == '/' && nxt == Some('*') {
            match rest[2..].find("*/") {
                Some(off) => i += 2 + off + 2,
                None => return false,
            }
            continue;
        }
        if matches!(ch, 'E' | 'e') && nxt == Some('\'') {
            let prev_ident = i > 0
                && sql[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$');
            if !prev_ident {
                i += 2;
                while i < n {
                    let c = sql[i..].chars().next().unwrap_or('\0');
                    let cl = c.len_utf8();
                    let nc = sql[i + cl..].chars().next();
                    if c == '\\' {
                        i += cl + nc.map(char::len_utf8).unwrap_or(0);
                        continue;
                    }
                    if c == '\'' && nc == Some('\'') {
                        i += 2;
                        continue;
                    }
                    if c == '\'' {
                        i += 1;
                        break;
                    }
                    i += cl;
                }
                continue;
            }
        }
        if ch == '\'' {
            i += 1;
            while i < n {
                let c = sql[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = sql[i + cl..].chars().next();
                if c == '\'' && nc == Some('\'') {
                    i += 2;
                    continue;
                }
                if c == '\'' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            continue;
        }
        if ch == '"' {
            i += 1;
            while i < n {
                let c = sql[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = sql[i + cl..].chars().next();
                if c == '"' && nc == Some('"') {
                    i += 2;
                    continue;
                }
                if c == '"' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            continue;
        }
        if ch == '$' {
            if let Some(m) = dollar_tag_re().find(rest) {
                let tag = m.as_str();
                match rest[tag.len()..].find(tag) {
                    Some(end_off) => i += tag.len() + end_off + tag.len(),
                    None => i = n,
                }
                continue;
            }
        }
        ended_in_line_comment = false;
        i += ch_len;
    }

    ended_in_line_comment
}

/// Translate SQLite-style SQL (`?` placeholders, `AUTOINCREMENT`, `REAL` DDL, `INSERT OR IGNORE`)
/// into PostgreSQL-compatible SQL (`$1, $2, ...`, `BIGSERIAL`, `DOUBLE PRECISION`, `ON CONFLICT DO NOTHING`)
/// while preserving string literals, comments, `E'...'`, `$$...$$`, and JSONB `?`/`??`/`?|`/`?&` operators.
pub fn translate_sql_for_postgres(sql: &str) -> Option<String> {
    let stripped = sql.trim();
    if stripped.is_empty() {
        return None;
    }
    let (leading_comments, body_slice) = strip_leading_sql_comments(stripped);
    if body_slice.is_empty() {
        return None;
    }
    if body_slice.to_ascii_uppercase().starts_with("PRAGMA") {
        return None;
    }

    let mut body = body_slice.to_string();
    if ddl_real_re().is_match(&body) {
        body = rewrite_ddl_outside_quotes_and_comments(&body);
    }

    if insert_or_ignore_re().is_match(&body) {
        let has_semi = body.ends_with(';') && !ends_with_unterminated_line_comment(&body);
        let mut core = if has_semi {
            body[..body.len() - 1].trim_end().to_string()
        } else {
            body.clone()
        };
        core = insert_or_ignore_re()
            .replace(&core, "INSERT INTO")
            .into_owned();
        if find_top_level_sql_keyword(&core, on_conflict_kw_re(), false).is_none() {
            if let Some(ret_idx) = find_top_level_sql_keyword(&core, returning_kw_re(), true) {
                let before_ret = core[..ret_idx].trim_end();
                let ret_clause = &core[ret_idx..];
                let sep = if ends_with_unterminated_line_comment(before_ret) {
                    "\n"
                } else {
                    " "
                };
                core = format!("{before_ret}{sep}ON CONFLICT DO NOTHING {ret_clause}");
            } else {
                let sep = if ends_with_unterminated_line_comment(&core) {
                    "\n"
                } else {
                    " "
                };
                core = format!("{core}{sep}ON CONFLICT DO NOTHING");
            }
        }
        body = if has_semi { format!("{core};") } else { core };
    }

    let full = format!("{leading_comments}{body}");
    let mut out = String::with_capacity(full.len() + 16);
    let n = full.len();
    let mut i = 0usize;
    let mut param_idx = 0usize;
    let mut prev_token_is_expr = false;

    while i < n {
        let rest = &full[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        let nxt = rest[ch_len..].chars().next();

        if ch.is_whitespace() {
            out.push(ch);
            i += ch_len;
            continue;
        }
        if ch == '-' && nxt == Some('-') {
            let end = match rest[2..].find('\n') {
                Some(off) => i + 2 + off + 1,
                None => n,
            };
            out.push_str(&full[i..end]);
            i = end;
            continue;
        }
        if ch == '/' && nxt == Some('*') {
            let end = match rest[2..].find("*/") {
                Some(off) => i + 2 + off + 2,
                None => n,
            };
            out.push_str(&full[i..end]);
            i = end;
            continue;
        }
        if matches!(ch, 'E' | 'e') && nxt == Some('\'') {
            let prev_ident = i > 0
                && full[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$');
            if !prev_ident {
                out.push(ch);
                out.push('\'');
                i += 2;
                while i < n {
                    let c = full[i..].chars().next().unwrap_or('\0');
                    let cl = c.len_utf8();
                    let nc = full[i + cl..].chars().next();
                    if c == '\\' {
                        out.push(c);
                        if let Some(nch) = nc {
                            out.push(nch);
                            i += cl + nch.len_utf8();
                        } else {
                            i += cl;
                        }
                        continue;
                    }
                    out.push(c);
                    if c == '\'' && nc == Some('\'') {
                        out.push('\'');
                        i += 2;
                        continue;
                    }
                    if c == '\'' {
                        i += 1;
                        break;
                    }
                    i += cl;
                }
                prev_token_is_expr = true;
                continue;
            }
        }
        if ch == '\'' {
            out.push('\'');
            i += 1;
            while i < n {
                let c = full[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = full[i + cl..].chars().next();
                out.push(c);
                if c == '\'' && nc == Some('\'') {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                if c == '\'' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            prev_token_is_expr = true;
            continue;
        }
        if ch == '"' {
            out.push('"');
            i += 1;
            while i < n {
                let c = full[i..].chars().next().unwrap_or('\0');
                let cl = c.len_utf8();
                let nc = full[i + cl..].chars().next();
                out.push(c);
                if c == '"' && nc == Some('"') {
                    out.push('"');
                    i += 2;
                    continue;
                }
                if c == '"' {
                    i += 1;
                    break;
                }
                i += cl;
            }
            prev_token_is_expr = true;
            continue;
        }
        if ch == '$' {
            if let Some(m) = dollar_tag_re().find(rest) {
                let tag = m.as_str();
                if let Some(end_off) = rest[tag.len()..].find(tag) {
                    let end = i + tag.len() + end_off + tag.len();
                    out.push_str(&full[i..end]);
                    i = end;
                } else {
                    out.push_str(&full[i..]);
                    i = n;
                }
                prev_token_is_expr = true;
                continue;
            }
        }
        if ch == '?' {
            let nxt2 = nxt.and_then(|c| rest[ch_len + c.len_utf8()..].chars().next());
            let is_multi_char_jsonb_op = prev_token_is_expr
                && ((nxt == Some('|') && nxt2 != Some('|'))
                    || (nxt == Some('&') && nxt2 != Some('&'))
                    || nxt == Some('?'));
            if is_multi_char_jsonb_op {
                out.push('?');
                if let Some(nc) = nxt {
                    out.push(nc);
                    i += 2;
                } else {
                    i += 1;
                }
                prev_token_is_expr = false;
                continue;
            }
            if is_jsonb_question_operator(&full, i, prev_token_is_expr) {
                out.push('?');
                i += 1;
                prev_token_is_expr = false;
                continue;
            }
            param_idx += 1;
            out.push('$');
            out.push_str(&param_idx.to_string());
            i += 1;
            prev_token_is_expr = true;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            if let Some(m) = sql_ident_word_re().find(rest) {
                let word = m.as_str();
                out.push_str(word);
                let up = word.to_ascii_uppercase();
                prev_token_is_expr = !value_intro_keywords().contains(up.as_str());
                i += word.len();
                continue;
            }
        }
        if ch.is_ascii_digit() {
            out.push(ch);
            prev_token_is_expr = true;
            i += 1;
            continue;
        }
        if matches!(ch, ')' | ']') {
            out.push(ch);
            prev_token_is_expr = true;
            i += 1;
            continue;
        }

        out.push(ch);
        prev_token_is_expr = false;
        i += ch_len;
    }

    Some(out)
}

// ---------------------------------------------------------------------------
// Dual Backend Database Engine (PostgreSQL + SQLite WAL)
// ---------------------------------------------------------------------------

struct IdleSqlitePool {
    semaphore: Arc<Semaphore>,
    idle: parking_lot::Mutex<VecDeque<rusqlite::Connection>>,
    capacity: usize,
}

impl IdleSqlitePool {
    fn new(conns: Vec<rusqlite::Connection>) -> Arc<Self> {
        let capacity = conns.len();
        Arc::new(Self {
            semaphore: Arc::new(Semaphore::new(capacity)),
            idle: parking_lot::Mutex::new(VecDeque::from(conns)),
            capacity,
        })
    }

    async fn query_all(
        self: &Arc<Self>,
        sql: &str,
        params: &[DbValue],
    ) -> Result<Vec<DbRow>, DbError> {
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| DbError::Sqlite("SQLite read pool closed".to_string()))?;
        let conn = self
            .idle
            .lock()
            .pop_front()
            .ok_or_else(|| DbError::Sqlite("SQLite read pool exhausted".to_string()))?;
        let cancel_slot = Arc::new(parking_lot::Mutex::new(FlightCancelState {
            handle: Some(conn.get_interrupt_handle()),
            cancelled: false,
        }));
        let _cancel_guard = CancelOnDrop {
            slot: Arc::clone(&cancel_slot),
        };
        let cancel_slot_bg = Arc::clone(&cancel_slot);
        let pool_bg = Arc::clone(self);
        let sql_owned = sql.to_string();
        let params_owned = params.to_vec();

        struct ReturnReadConnGuard {
            conn: Option<rusqlite::Connection>,
            pool: Arc<IdleSqlitePool>,
            cancel_slot: Arc<parking_lot::Mutex<FlightCancelState>>,
            // Dropped AFTER `Drop::drop` finishes, ensuring `conn` is back in `idle` before
            // waking the next semaphore waiter.
            _permit: OwnedSemaphorePermit,
        }

        impl Drop for ReturnReadConnGuard {
            fn drop(&mut self) {
                {
                    let mut st = self.cancel_slot.lock();
                    st.handle = None;
                }
                if let Some(conn) = self.conn.take() {
                    self.pool.idle.lock().push_back(conn);
                }
            }
        }

        let join = tokio::task::spawn_blocking(move || {
            let guard = ReturnReadConnGuard {
                conn: Some(conn),
                pool: pool_bg,
                cancel_slot: cancel_slot_bg,
                _permit: permit,
            };
            if guard.cancel_slot.lock().cancelled {
                return Err(DbError::Sqlite("SQLite query cancelled".to_string()));
            }
            let conn_ref = guard
                .conn
                .as_ref()
                .expect("SQLite pooled connection missing");
            let mut stmt = conn_ref.prepare(&sql_owned).map_err(map_sqlite_err)?;
            sqlite_rows_from_stmt(&mut stmt, &params_owned)
        });
        join.await
            .map_err(|e| DbError::Sqlite(format!("SQLite read blocking task failed: {e}")))?
    }
}

#[derive(Clone)]
enum SqliteReadPoolKind {
    IdlePool {
        pool: Arc<IdleSqlitePool>,
        health_conn: Arc<Mutex<rusqlite::Connection>>,
    },
    SharedSingle(Arc<Mutex<rusqlite::Connection>>),
}

/// Idle-connection SQLite read pool supporting cancellable queries and a dedicated fast-path
/// liveness connection for file-backed WAL databases.
#[derive(Clone)]
pub struct SqliteReadPool {
    kind: SqliteReadPoolKind,
}

impl SqliteReadPool {
    fn len(&self) -> usize {
        match &self.kind {
            SqliteReadPoolKind::IdlePool { pool, .. } => pool.capacity,
            SqliteReadPoolKind::SharedSingle(_) => 1,
        }
    }

    async fn query_all(&self, sql: &str, params: &[DbValue]) -> Result<Vec<DbRow>, DbError> {
        match &self.kind {
            SqliteReadPoolKind::IdlePool { pool, .. } => pool.query_all(sql, params).await,
            SqliteReadPoolKind::SharedSingle(conn) => {
                run_cancellable_sqlite_mutex_query(conn, sql, params).await
            }
        }
    }

    async fn health_check(&self) -> bool {
        let conn = match &self.kind {
            SqliteReadPoolKind::IdlePool { health_conn, .. } => health_conn,
            SqliteReadPoolKind::SharedSingle(conn) => conn,
        };
        run_cancellable_sqlite_mutex_query(conn, "SELECT 1 AS ok", &[])
            .await
            .ok()
            .is_some_and(|rows| !rows.is_empty())
    }
}

#[derive(Clone)]
pub enum DbBackend {
    Sqlite {
        path: PathBuf,
        write_conn: Option<Arc<Mutex<rusqlite::Connection>>>,
        read_pool: SqliteReadPool,
    },
    #[cfg(feature = "postgres")]
    Postgres { pool: PgPool, redacted_url: String },
}

#[derive(Clone)]
pub struct Database {
    backend: DbBackend,
    read_only: bool,
    write_generation: Arc<AtomicU64>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("backend", &self.backend_name())
            .field("read_only", &self.read_only)
            .field("write_generation", &self.write_generation())
            .finish()
    }
}

fn sqlite_rows_from_stmt(
    stmt: &mut rusqlite::Statement<'_>,
    params: &[DbValue],
) -> Result<Vec<DbRow>, DbError> {
    let col_names: Vec<String> = stmt.column_names().map(ToString::to_string).collect();
    let rusq_params: Vec<rusqlite::types::Value> = params
        .iter()
        .map(|p| match p {
            DbValue::Null | DbValue::NullInt | DbValue::NullFloat => rusqlite::types::Value::Null,
            DbValue::Int(i) => rusqlite::types::Value::Integer(*i),
            DbValue::Float(f) => rusqlite::types::Value::Real(*f),
            DbValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
            DbValue::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
        })
        .collect();
    let mut rows = stmt
        .query(rusqlite::params_from_iter(rusq_params.iter()))
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().map_err(map_sqlite_err)? {
        let mut map = HashMap::with_capacity(col_names.len());
        for (idx, name) in col_names.iter().enumerate() {
            let val = match r.get_ref(idx).map_err(map_sqlite_err)? {
                rusqlite::types::ValueRef::Null => DbValue::Null,
                rusqlite::types::ValueRef::Integer(i) => DbValue::Int(i),
                rusqlite::types::ValueRef::Real(f) => DbValue::Float(f),
                rusqlite::types::ValueRef::Text(b) => {
                    DbValue::Text(String::from_utf8_lossy(b).into_owned())
                }
                rusqlite::types::ValueRef::Blob(b) => {
                    DbValue::Text(String::from_utf8_lossy(b).into_owned())
                }
            };
            map.insert(name.clone(), val);
        }
        out.push(DbRow::new(map));
    }
    Ok(out)
}

fn sqlite_execute_on_conn(
    conn: &rusqlite::Connection,
    sql: &str,
    params: &[DbValue],
) -> Result<u64, DbError> {
    let rusq_params: Vec<rusqlite::types::Value> = params
        .iter()
        .map(|p| match p {
            DbValue::Null | DbValue::NullInt | DbValue::NullFloat => rusqlite::types::Value::Null,
            DbValue::Int(i) => rusqlite::types::Value::Integer(*i),
            DbValue::Float(f) => rusqlite::types::Value::Real(*f),
            DbValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
            DbValue::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
        })
        .collect();
    let count = conn
        .execute(sql, rusqlite::params_from_iter(rusq_params.iter()))
        .map_err(map_sqlite_err)?;
    Ok(count as u64)
}

/// Parse a PostgreSQL `NUMERIC` textual representation into a [`DbValue`].
pub fn decode_pg_numeric_text(text: &str) -> DbValue {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("nan")
        || trimmed.eq_ignore_ascii_case("infinity")
        || trimmed.eq_ignore_ascii_case("-infinity")
        || trimmed.eq_ignore_ascii_case("+infinity")
    {
        return DbValue::Null;
    }
    if let Some((int_part, frac_part)) = trimmed.split_once('.') {
        if frac_part.chars().all(|c| c == '0') {
            if let Ok(i) = int_part.parse::<i64>() {
                return DbValue::Int(i);
            }
        }
        if let Ok(f) = trimmed.parse::<f64>() {
            if f.is_finite() {
                return DbValue::Float(f);
            }
        }
        return DbValue::Text(trimmed.to_string());
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        DbValue::Int(i)
    } else if let Ok(f) = trimmed.parse::<f64>() {
        if f.is_finite() {
            DbValue::Float(f)
        } else {
            DbValue::Text(trimmed.to_string())
        }
    } else {
        DbValue::Text(trimmed.to_string())
    }
}

/// Decode PostgreSQL's binary wire format (`numeric_send`) for OID 1700 (`NUMERIC`) into a [`DbValue`].
pub fn decode_pg_numeric_binary(bytes: &[u8]) -> DbValue {
    if bytes.len() < 8 {
        return DbValue::Null;
    }
    let ndigits = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let weight = i16::from_be_bytes([bytes[2], bytes[3]]) as i32;
    let sign = u16::from_be_bytes([bytes[4], bytes[5]]);
    let dscale = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    if bytes.len() != 8 + ndigits * 2 {
        return DbValue::Null;
    }
    let negative = match sign {
        0x0000 => false,
        0x4000 => true,
        // NaN (0xC000), +Infinity (0xD000), -Infinity (0xF000), or unknown
        _ => return DbValue::Null,
    };
    if ndigits == 0 {
        return if dscale == 0 {
            DbValue::Int(0)
        } else {
            DbValue::Float(0.0)
        };
    }
    let mut digits = Vec::with_capacity(ndigits);
    for idx in 0..ndigits {
        let d = u16::from_be_bytes([bytes[8 + idx * 2], bytes[9 + idx * 2]]);
        if d >= 10_000 {
            return DbValue::Null;
        }
        digits.push(d);
    }

    // Reject pathological weights that would allocate huge strings.
    if !(-1000..=1000).contains(&weight) {
        return DbValue::Null;
    }

    let mut decimal = String::new();
    if negative {
        decimal.push('-');
    }

    if weight < 0 {
        decimal.push('0');
    } else {
        for idx in 0..=(weight as usize) {
            let d = digits.get(idx).copied().unwrap_or(0);
            if idx == 0 {
                decimal.push_str(&d.to_string());
            } else {
                decimal.push_str(&format!("{d:04}"));
            }
        }
    }

    let frac_start = if weight >= 0 {
        (weight + 1) as usize
    } else {
        0
    };
    let mut frac = String::new();
    if weight < -1 {
        let zero_groups = ((-weight) - 1) as usize;
        for _ in 0..zero_groups {
            frac.push_str("0000");
        }
    }
    for &d in digits.iter().skip(frac_start) {
        frac.push_str(&format!("{d:04}"));
    }
    if dscale > 0 && frac.len() > dscale {
        frac.truncate(dscale);
    }
    let trimmed_frac = frac.trim_end_matches('0');
    if !trimmed_frac.is_empty() {
        decimal.push('.');
        decimal.push_str(trimmed_frac);
    } else if dscale > 0 {
        // Keep exact integer representation if no fractional part remains, matching SUM(BIGINT)
        // and AVG() callers via get_i64/get_f64.
        decimal.push_str(".0");
    }

    decode_pg_numeric_text(&decimal)
}

/// Decode PostgreSQL's 16-byte binary wire format for `UUID` into a canonical hyphenated string.
pub fn decode_pg_uuid_binary(bytes: &[u8]) -> DbValue {
    match uuid::Uuid::from_slice(bytes) {
        Ok(u) => DbValue::Text(u.to_string()),
        Err(_) => DbValue::Null,
    }
}

#[cfg(feature = "postgres")]
fn pg_row_to_db_row(row: &PgRow) -> DbRow {
    let cols = row.columns();
    let mut map = HashMap::with_capacity(cols.len());
    for (idx, col) in cols.iter().enumerate() {
        let name = col.name().to_string();
        let tname = col.type_info().name();
        let val = match tname {
            "BOOL" => row
                .try_get::<Option<bool>, _>(idx)
                .ok()
                .flatten()
                .map(DbValue::Bool)
                .unwrap_or(DbValue::Null),
            "INT2" => row
                .try_get::<Option<i16>, _>(idx)
                .ok()
                .flatten()
                .map(|v| DbValue::Int(i64::from(v)))
                .unwrap_or(DbValue::Null),
            "INT4" => row
                .try_get::<Option<i32>, _>(idx)
                .ok()
                .flatten()
                .map(|v| DbValue::Int(i64::from(v)))
                .unwrap_or(DbValue::Null),
            "INT8" => row
                .try_get::<Option<i64>, _>(idx)
                .ok()
                .flatten()
                .map(DbValue::Int)
                .unwrap_or(DbValue::Null),
            "FLOAT4" => row
                .try_get::<Option<f32>, _>(idx)
                .ok()
                .flatten()
                .map(|v| DbValue::Float(f64::from(v)))
                .unwrap_or(DbValue::Null),
            "FLOAT8" => row
                .try_get::<Option<f64>, _>(idx)
                .ok()
                .flatten()
                .map(DbValue::Float)
                .unwrap_or(DbValue::Null),
            "NUMERIC" => match row.try_get_raw(idx) {
                Ok(raw) if !raw.is_null() => match raw.format() {
                    PgValueFormat::Text => raw
                        .as_str()
                        .ok()
                        .map(decode_pg_numeric_text)
                        .unwrap_or(DbValue::Null),
                    PgValueFormat::Binary => raw
                        .as_bytes()
                        .ok()
                        .map(decode_pg_numeric_binary)
                        .unwrap_or(DbValue::Null),
                },
                _ => DbValue::Null,
            },
            "JSON" | "JSONB" => row
                .try_get::<Option<Value>, _>(idx)
                .ok()
                .flatten()
                .map(|v| DbValue::Text(v.to_string()))
                .unwrap_or(DbValue::Null),
            "TIMESTAMPTZ" => row
                .try_get::<Option<chrono::DateTime<Utc>>, _>(idx)
                .ok()
                .flatten()
                .map(|dt| DbValue::Text(dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)))
                .unwrap_or(DbValue::Null),
            "TIMESTAMP" => row
                .try_get::<Option<chrono::NaiveDateTime>, _>(idx)
                .ok()
                .flatten()
                .map(|dt| DbValue::Text(dt.format("%Y-%m-%dT%H:%M:%S").to_string()))
                .unwrap_or(DbValue::Null),
            "UUID" => match row.try_get_raw(idx) {
                Ok(raw) if !raw.is_null() => match raw.format() {
                    PgValueFormat::Text => raw
                        .as_str()
                        .ok()
                        .map(|s| DbValue::Text(s.to_string()))
                        .unwrap_or(DbValue::Null),
                    PgValueFormat::Binary => raw
                        .as_bytes()
                        .ok()
                        .map(decode_pg_uuid_binary)
                        .unwrap_or(DbValue::Null),
                },
                _ => DbValue::Null,
            },
            _ => {
                if let Ok(Some(s)) = row.try_get::<Option<String>, _>(idx) {
                    DbValue::Text(s)
                } else if let Ok(Some(i)) = row.try_get::<Option<i64>, _>(idx) {
                    DbValue::Int(i)
                } else if let Ok(Some(f)) = row.try_get::<Option<f64>, _>(idx) {
                    DbValue::Float(f)
                } else if let Ok(Some(b)) = row.try_get::<Option<bool>, _>(idx) {
                    DbValue::Bool(b)
                } else if let Ok(raw) = row.try_get_raw(idx) {
                    if !raw.is_null() && matches!(raw.format(), PgValueFormat::Text) {
                        raw.as_str()
                            .ok()
                            .map(|s| DbValue::Text(s.to_string()))
                            .unwrap_or(DbValue::Null)
                    } else {
                        DbValue::Null
                    }
                } else {
                    DbValue::Null
                }
            }
        };
        map.insert(name, val);
    }
    DbRow::new(map)
}

/// Bind parameters onto an unnamed PostgreSQL query (`persistent(false)`) compatible with
/// PgBouncer / Neon transaction pooling.
#[cfg(feature = "postgres")]
pub fn bind_pg_query<'a>(
    sql: &'a str,
    params: &'a [DbValue],
) -> sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments> {
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).persistent(false);
    for p in params {
        q = match p {
            DbValue::Null => q.bind(Option::<String>::None),
            DbValue::NullInt => q.bind(Option::<i64>::None),
            DbValue::NullFloat => q.bind(Option::<f64>::None),
            DbValue::Int(i) => q.bind(*i),
            DbValue::Float(f) => q.bind(*f),
            DbValue::Text(s) => q.bind(s.as_str()),
            DbValue::Bool(b) => q.bind(i64::from(*b)),
        };
    }
    q
}

fn is_valid_savepoint_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && name.len() <= 63
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(any(feature = "postgres", test))]
fn is_rollback_to_savepoint_sql(sql: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let (_, body) = strip_leading_sql_comments(sql.trim());
    RE.get_or_init(|| {
        Regex::new(r"(?i)^ROLLBACK(?:\s+(?:WORK|TRANSACTION))?\s+TO\b").expect("regex")
    })
    .is_match(body)
}

/// Tracks PostgreSQL transaction abort state (`SQLSTATE 25P02`) so a swallowed in-tx SQL error
/// can NEVER cause `DbTx::commit()` to silently return `Ok(())` when PostgreSQL responds
/// `CommandComplete("ROLLBACK")`.
#[cfg(any(feature = "postgres", test))]
#[derive(Debug, Default, Clone)]
pub(crate) struct PgTxAbortState {
    aborted_reason: Option<String>,
}

#[cfg(any(feature = "postgres", test))]
impl PgTxAbortState {
    pub(crate) fn record_error(&mut self, err: &DbError) {
        if self.aborted_reason.is_none() {
            self.aborted_reason = Some(err.to_string());
        }
    }

    pub(crate) fn record_success(&mut self, sql: &str) {
        if self.aborted_reason.is_some() && is_rollback_to_savepoint_sql(sql) {
            self.aborted_reason = None;
        }
    }

    pub(crate) fn is_aborted(&self) -> bool {
        self.aborted_reason.is_some()
    }

    pub(crate) fn check_committable(&self) -> Result<(), DbError> {
        if let Some(ref reason) = self.aborted_reason {
            return Err(DbError::Postgres(format!(
                "Refusing to commit aborted PostgreSQL transaction (SQLSTATE 25P02); prior in-tx error was swallowed: {reason}"
            )));
        }
        Ok(())
    }
}

/// Active transaction handle supporting both SQLite WAL (`BEGIN IMMEDIATE`) and PostgreSQL.
pub struct DbTx<'a> {
    inner: DbTxInner<'a>,
    write_gen: Arc<AtomicU64>,
    bump_generation: bool,
    is_postgres: bool,
    on_commit: Vec<Box<dyn FnOnce() + Send>>,
}

enum DbTxInner<'a> {
    Sqlite {
        guard: Option<OwnedMutexGuard<rusqlite::Connection>>,
        committed: bool,
        _marker: PhantomData<&'a Database>,
    },
    #[cfg(feature = "postgres")]
    Postgres {
        tx: Option<sqlx::Transaction<'a, sqlx::Postgres>>,
        abort_state: PgTxAbortState,
    },
}

impl Drop for DbTx<'_> {
    fn drop(&mut self) {
        #[allow(irrefutable_let_patterns)]
        if let DbTxInner::Sqlite {
            guard, committed, ..
        } = &mut self.inner
        {
            if !*committed {
                if let Some(conn) = guard.take() {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn_blocking(move || {
                            let _ = conn.execute_batch("ROLLBACK;");
                        });
                    } else {
                        let _ = conn.execute_batch("ROLLBACK;");
                    }
                }
            }
        }
    }
}

impl<'a> DbTx<'a> {
    pub fn is_postgres(&self) -> bool {
        self.is_postgres
    }

    /// Returns `true` if a PostgreSQL statement failed inside this transaction and has not been
    /// recovered via `ROLLBACK TO SAVEPOINT`.
    pub fn is_aborted(&self) -> bool {
        match &self.inner {
            DbTxInner::Sqlite { .. } => false,
            #[cfg(feature = "postgres")]
            DbTxInner::Postgres { abort_state, .. } => abort_state.is_aborted(),
        }
    }

    pub fn set_bump_generation(&mut self, bump: bool) {
        self.bump_generation = bump;
    }

    pub fn mark_mutated(&mut self) {
        self.bump_generation = true;
    }

    /// Register a callback to run strictly after `commit()` succeeds.
    /// Dropped without executing if the transaction rolls back or fails to commit.
    pub fn after_commit<F: FnOnce() + Send + 'static>(&mut self, hook: F) {
        self.on_commit.push(Box::new(hook));
    }

    /// Create a named SQL savepoint inside this transaction (safe across SQLite & PostgreSQL).
    pub async fn savepoint(&mut self, name: &str) -> Result<(), DbError> {
        if !is_valid_savepoint_name(name) {
            return Err(DbError::Integrity(format!(
                "Invalid SQL savepoint identifier: '{name}'"
            )));
        }
        self.execute(&format!("SAVEPOINT {name}"), &[]).await?;
        Ok(())
    }

    /// Release a previously created named SQL savepoint.
    pub async fn release_savepoint(&mut self, name: &str) -> Result<(), DbError> {
        if !is_valid_savepoint_name(name) {
            return Err(DbError::Integrity(format!(
                "Invalid SQL savepoint identifier: '{name}'"
            )));
        }
        self.execute(&format!("RELEASE SAVEPOINT {name}"), &[])
            .await?;
        Ok(())
    }

    /// Roll back to a named SQL savepoint (clearing PostgreSQL's `25P02` aborted state when valid).
    pub async fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), DbError> {
        if !is_valid_savepoint_name(name) {
            return Err(DbError::Integrity(format!(
                "Invalid SQL savepoint identifier: '{name}'"
            )));
        }
        self.execute(&format!("ROLLBACK TO SAVEPOINT {name}"), &[])
            .await?;
        Ok(())
    }

    fn pg_advisory_lock_id(scope: &str, key: &str) -> i64 {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(scope.as_bytes());
        h.update(b":");
        h.update(key.as_bytes());
        let digest = h.finalize();
        i64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ])
    }

    /// Acquire a transaction-scoped advisory lock on PostgreSQL (no-op on SQLite, where
    /// `BEGIN IMMEDIATE` already serializes writers).
    pub async fn pg_advisory_xact_lock(&mut self, scope: &str, key: &str) -> Result<(), DbError> {
        if !self.is_postgres {
            let _ = (scope, key);
            return Ok(());
        }
        let lock_id = Self::pg_advisory_lock_id(scope, key);
        let _ = self
            .query_opt("SELECT pg_advisory_xact_lock(?)", &[DbValue::Int(lock_id)])
            .await?;
        Ok(())
    }

    /// Attempt to acquire a transaction-scoped advisory lock on PostgreSQL without blocking.
    /// Returns `Ok(true)` if acquired (and always `Ok(true)` on SQLite, where `BEGIN IMMEDIATE`
    /// already serializes writers), or `Ok(false)` if another transaction currently holds it.
    pub async fn pg_try_advisory_xact_lock(
        &mut self,
        scope: &str,
        key: &str,
    ) -> Result<bool, DbError> {
        if !self.is_postgres {
            let _ = (scope, key);
            return Ok(true);
        }
        let lock_id = Self::pg_advisory_lock_id(scope, key);
        let locked = self
            .query_opt(
                "SELECT pg_try_advisory_xact_lock(?) AS locked",
                &[DbValue::Int(lock_id)],
            )
            .await?
            .map(|r| r.get_bool("locked"))
            .unwrap_or(false);
        Ok(locked)
    }

    pub async fn execute(&mut self, sql: &str, params: &[DbValue]) -> Result<u64, DbError> {
        match &mut self.inner {
            DbTxInner::Sqlite { guard, .. } => {
                let conn = guard.take().ok_or_else(|| {
                    DbError::Sqlite(
                        "SQLite transaction was already closed or cancelled".to_string(),
                    )
                })?;
                let sql_owned = sql.to_string();
                let params_owned = params.to_vec();
                let (conn, res) = run_cancellable_sqlite_tx_op(
                    conn,
                    move |c| sqlite_execute_on_conn(c, &sql_owned, &params_owned),
                    false,
                )
                .await?;
                *guard = Some(conn);
                res
            }
            #[cfg(feature = "postgres")]
            DbTxInner::Postgres { tx, abort_state } => {
                let Some(translated) = translate_sql_for_postgres(sql) else {
                    return Ok(0);
                };
                let Some(pg_tx) = tx.as_mut() else {
                    return Err(DbError::Postgres(
                        "transaction already completed".to_string(),
                    ));
                };
                match bind_pg_query(&translated, params)
                    .execute(&mut **pg_tx)
                    .await
                    .map_err(map_sqlx_err)
                {
                    Ok(res) => {
                        abort_state.record_success(&translated);
                        Ok(res.rows_affected())
                    }
                    Err(err) => {
                        abort_state.record_error(&err);
                        Err(err)
                    }
                }
            }
        }
    }

    pub async fn query_all(
        &mut self,
        sql: &str,
        params: &[DbValue],
    ) -> Result<Vec<DbRow>, DbError> {
        match &mut self.inner {
            DbTxInner::Sqlite { guard, .. } => {
                let conn = guard.take().ok_or_else(|| {
                    DbError::Sqlite(
                        "SQLite transaction was already closed or cancelled".to_string(),
                    )
                })?;
                let sql_owned = sql.to_string();
                let params_owned = params.to_vec();
                let (conn, res) = run_cancellable_sqlite_tx_op(
                    conn,
                    move |c| {
                        let mut stmt = c.prepare(&sql_owned).map_err(map_sqlite_err)?;
                        sqlite_rows_from_stmt(&mut stmt, &params_owned)
                    },
                    false,
                )
                .await?;
                *guard = Some(conn);
                res
            }
            #[cfg(feature = "postgres")]
            DbTxInner::Postgres { tx, abort_state } => {
                let Some(translated) = translate_sql_for_postgres(sql) else {
                    return Ok(Vec::new());
                };
                let Some(pg_tx) = tx.as_mut() else {
                    return Err(DbError::Postgres(
                        "transaction already completed".to_string(),
                    ));
                };
                match bind_pg_query(&translated, params)
                    .fetch_all(&mut **pg_tx)
                    .await
                    .map_err(map_sqlx_err)
                {
                    Ok(rows) => {
                        abort_state.record_success(&translated);
                        Ok(rows.iter().map(pg_row_to_db_row).collect())
                    }
                    Err(err) => {
                        abort_state.record_error(&err);
                        Err(err)
                    }
                }
            }
        }
    }

    pub async fn query_opt(
        &mut self,
        sql: &str,
        params: &[DbValue],
    ) -> Result<Option<DbRow>, DbError> {
        let mut rows = self.query_all(sql, params).await?;
        Ok(if rows.is_empty() {
            None
        } else {
            Some(rows.remove(0))
        })
    }

    /// Execute a multi-statement DDL script inside this transaction.
    pub async fn execute_script(&mut self, script_sql: &str) -> Result<(), DbError> {
        for stmt in split_sql_statements(script_sql) {
            self.execute(&stmt, &[]).await?;
        }
        Ok(())
    }

    pub async fn commit(mut self) -> Result<(), DbError> {
        match &mut self.inner {
            DbTxInner::Sqlite {
                guard, committed, ..
            } => {
                let conn = guard.take().ok_or_else(|| {
                    DbError::Sqlite(
                        "SQLite transaction was already closed or cancelled".to_string(),
                    )
                })?;
                let (conn, res) = run_cancellable_sqlite_tx_op(
                    conn,
                    |c| c.execute_batch("COMMIT;").map_err(map_sqlite_err),
                    true,
                )
                .await?;
                match res {
                    Ok(()) => {
                        *committed = true;
                        drop(conn);
                    }
                    Err(e) => {
                        *guard = Some(conn);
                        return Err(e);
                    }
                }
            }
            #[cfg(feature = "postgres")]
            DbTxInner::Postgres { tx, abort_state } => {
                if let Err(err) = abort_state.check_committable() {
                    if let Some(pg_tx) = tx.take() {
                        let _ = pg_tx.rollback().await;
                    }
                    self.on_commit.clear();
                    return Err(err);
                }
                if let Some(pg_tx) = tx.take() {
                    pg_tx.commit().await.map_err(map_sqlx_err)?;
                }
            }
        }
        if self.bump_generation {
            self.write_gen.fetch_add(1, Ordering::AcqRel);
        }
        for hook in std::mem::take(&mut self.on_commit) {
            hook();
        }
        Ok(())
    }
}

/// Read-only database snapshot/connection handle.
pub struct DbRead<'a> {
    inner: DbReadInner<'a>,
    is_postgres: bool,
}

enum DbReadInner<'a> {
    Sqlite(&'a SqliteReadPool),
    #[cfg(feature = "postgres")]
    Postgres(&'a PgPool),
}

impl<'a> DbRead<'a> {
    pub fn is_postgres(&self) -> bool {
        self.is_postgres
    }

    pub async fn query_all(&self, sql: &str, params: &[DbValue]) -> Result<Vec<DbRow>, DbError> {
        match &self.inner {
            DbReadInner::Sqlite(read_pool) => read_pool.query_all(sql, params).await,
            #[cfg(feature = "postgres")]
            DbReadInner::Postgres(pool) => {
                let Some(translated) = translate_sql_for_postgres(sql) else {
                    return Ok(Vec::new());
                };
                // Execute read-only queries directly against the pool instead of wrapping every
                // single SELECT in explicit BEGIN/COMMIT (which tripled network RTTs and statement
                // counts on serverless/pooled PostgreSQL with no multi-query snapshot benefit).
                let rows = bind_pg_query(&translated, params)
                    .fetch_all(*pool)
                    .await
                    .map_err(map_sqlx_err)?;
                Ok(rows.iter().map(pg_row_to_db_row).collect())
            }
        }
    }

    pub async fn query_opt(&self, sql: &str, params: &[DbValue]) -> Result<Option<DbRow>, DbError> {
        let mut rows = self.query_all(sql, params).await?;
        Ok(if rows.is_empty() {
            None
        } else {
            Some(rows.remove(0))
        })
    }
}

impl Database {
    /// Open either PostgreSQL or SQLite WAL using the provided [`DbPolicy`] and [`DbConfig`].
    /// Does NOT run any application schema DDL; callers bootstrap their own schema via `tx()`.
    pub async fn open_with_config(policy: DbPolicy, config: DbConfig) -> Result<Self, DbError> {
        let db_path = config.db_path.as_deref();
        let database_url = config.database_url.as_deref();
        let read_only = config.read_only || (db_path.is_none() && policy.is_read_only_deployment());
        let require_postgres = config.require_postgres;

        if let Some(pages) = config.sqlite_wal_autocheckpoint {
            if pages > MAX_SQLITE_WAL_AUTOCHECKPOINT {
                return Err(DbError::Sqlite(format!(
                    "sqlite_wal_autocheckpoint {pages} exceeds maximum allowed value {MAX_SQLITE_WAL_AUTOCHECKPOINT}"
                )));
            }
        }

        let pg_required = require_postgres || policy.is_postgres_required();
        let pg_url_opt = if let Some(explicit) = database_url {
            let trimmed = explicit.trim();
            if trimmed.is_empty() {
                if pg_required || db_path.is_none() {
                    resolve_database_url(None)?
                } else {
                    None
                }
            } else {
                Some(validate_postgres_url(trimmed)?)
            }
        } else if pg_required || db_path.is_none() {
            resolve_database_url(None)?
        } else {
            None
        };

        if let Some(pg_raw) = pg_url_opt {
            #[cfg(feature = "postgres")]
            {
                let secure_url = policy.enforce_pg_sslmode(&pg_raw)?;
                let redacted = redact_database_url(&secure_url);
                let max_conns = policy.pg_max_connections();
                let sqlx_url = sanitize_pg_connect_url_for_sqlx(&secure_url);
                let pg_opts = PgConnectOptions::from_str(&sqlx_url)
                    .map_err(map_sqlx_err)?
                    .statement_cache_capacity(0);
                let pool = PgPoolOptions::new()
                    .max_connections(max_conns)
                    .acquire_timeout(Duration::from_secs(10))
                    .idle_timeout(Duration::from_secs(60))
                    .max_lifetime(Duration::from_secs(300))
                    .connect_with(pg_opts)
                    .await
                    .map_err(map_sqlx_err)?;
                return Ok(Self {
                    backend: DbBackend::Postgres {
                        pool,
                        redacted_url: redacted,
                    },
                    read_only,
                    write_generation: Arc::new(AtomicU64::new(0)),
                });
            }
            #[cfg(not(feature = "postgres"))]
            {
                let _ = pg_raw;
                return Err(DbError::Postgres(
                    "PostgreSQL backend is disabled in this build (compile with the `postgres` Cargo feature enabled)."
                        .to_string(),
                ));
            }
        }

        if pg_required {
            return Err(DbError::InvalidUrl(format!(
                "Durable PostgreSQL storage is required (require_postgres / {}_REQUIRE_POSTGRES / VERCEL), but DATABASE_URL and POSTGRES_URL are not configured.",
                policy.env_prefix
            )));
        }

        let resolved = policy.resolve_db_path(db_path, !read_only)?;
        let is_memory = resolved == Path::new(":memory:");

        if read_only {
            if is_memory {
                return Err(DbError::PathSecurity(
                    "Cannot open :memory: SQLite database in read_only mode".to_string(),
                ));
            }
            let meta = std::fs::symlink_metadata(&resolved).map_err(|_| {
                DbError::PathSecurity(format!(
                    "Read-only SQLite database does not exist: {}",
                    resolved.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DbError::PathSecurity(format!(
                    "Refusing symlink or non-regular read-only SQLite database: {}",
                    resolved.display()
                )));
            }
            let read_pool_size = policy.sqlite_read_pool_size();
            let resolved_ro = resolved.clone();
            let (read_conns, health_conn) = tokio::task::spawn_blocking(
                move || -> Result<(Vec<rusqlite::Connection>, rusqlite::Connection), DbError> {
                    let mut conns = Vec::with_capacity(read_pool_size);
                    for _ in 0..read_pool_size {
                        let conn = rusqlite::Connection::open_with_flags(
                            &resolved_ro,
                            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                        )
                        .map_err(map_sqlite_err)?;
                        conn.execute_batch(
                            "PRAGMA busy_timeout=5000; PRAGMA query_only=ON; PRAGMA foreign_keys=ON; PRAGMA cache_size=-16000; PRAGMA temp_store=MEMORY;",
                        )
                        .map_err(map_sqlite_err)?;
                        conns.push(conn);
                    }
                    let health_conn = rusqlite::Connection::open_with_flags(
                        &resolved_ro,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                    )
                    .map_err(map_sqlite_err)?;
                    health_conn
                        .execute_batch(
                            "PRAGMA busy_timeout=5000; PRAGMA query_only=ON; PRAGMA foreign_keys=ON; PRAGMA cache_size=-1000; PRAGMA temp_store=MEMORY;",
                        )
                        .map_err(map_sqlite_err)?;
                    Ok((conns, health_conn))
                },
            )
            .await
            .map_err(|e| DbError::Sqlite(format!("SQLite read-only open task failed: {e}")))??;
            return Ok(Self {
                backend: DbBackend::Sqlite {
                    path: resolved,
                    write_conn: None,
                    read_pool: SqliteReadPool {
                        kind: SqliteReadPoolKind::IdlePool {
                            pool: IdleSqlitePool::new(read_conns),
                            health_conn: Arc::new(Mutex::new(health_conn)),
                        },
                    },
                },
                read_only: true,
                write_generation: Arc::new(AtomicU64::new(0)),
            });
        }

        if !is_memory {
            ensure_sqlite_file_mode_0600(&resolved)?;
        }

        let open_flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;

        let sync_pragma = policy.sqlite_synchronous_pragma();
        let wal_autocheckpoint = config
            .sqlite_wal_autocheckpoint
            .unwrap_or_else(|| policy.sqlite_wal_autocheckpoint());
        let write_pragmas = format!(
            "PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous={sync_pragma}; PRAGMA wal_autocheckpoint={wal_autocheckpoint}; PRAGMA foreign_keys=ON; PRAGMA cache_size=-16000; PRAGMA temp_store=MEMORY;"
        );
        let resolved_w = resolved.clone();
        let write_conn =
            tokio::task::spawn_blocking(move || -> Result<rusqlite::Connection, DbError> {
                let write_conn = if is_memory {
                    rusqlite::Connection::open_in_memory().map_err(map_sqlite_err)?
                } else {
                    rusqlite::Connection::open_with_flags(&resolved_w, open_flags)
                        .map_err(map_sqlite_err)?
                };
                write_conn
                    .execute_batch(&write_pragmas)
                    .map_err(map_sqlite_err)?;
                Ok(write_conn)
            })
            .await
            .map_err(|e| DbError::Sqlite(format!("SQLite write open task failed: {e}")))??;
        if !is_memory {
            ensure_sqlite_file_mode_0600(&resolved)?;
            ensure_sqlite_wal_sidecars_mode_0600(&resolved)?;
        }

        let write_arc = Arc::new(Mutex::new(write_conn));
        let read_pool = if is_memory {
            SqliteReadPool {
                kind: SqliteReadPoolKind::SharedSingle(Arc::clone(&write_arc)),
            }
        } else {
            let read_pool_size = policy.sqlite_read_pool_size();
            let resolved_r = resolved.clone();
            let (read_conns, health_conn) = tokio::task::spawn_blocking(
                move || -> Result<(Vec<rusqlite::Connection>, rusqlite::Connection), DbError> {
                    let mut conns = Vec::with_capacity(read_pool_size);
                    for _ in 0..read_pool_size {
                        let rconn = rusqlite::Connection::open_with_flags(
                            &resolved_r,
                            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                        )
                        .map_err(map_sqlite_err)?;
                        rconn
                            .execute_batch(
                                "PRAGMA busy_timeout=5000; PRAGMA query_only=ON; PRAGMA foreign_keys=ON; PRAGMA cache_size=-16000; PRAGMA temp_store=MEMORY;",
                            )
                            .map_err(map_sqlite_err)?;
                        conns.push(rconn);
                    }
                    let health_conn = rusqlite::Connection::open_with_flags(
                        &resolved_r,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                    )
                    .map_err(map_sqlite_err)?;
                    health_conn
                        .execute_batch(
                            "PRAGMA busy_timeout=5000; PRAGMA query_only=ON; PRAGMA foreign_keys=ON; PRAGMA cache_size=-1000; PRAGMA temp_store=MEMORY;",
                        )
                        .map_err(map_sqlite_err)?;
                    Ok((conns, health_conn))
                },
            )
            .await
            .map_err(|e| DbError::Sqlite(format!("SQLite read-pool open task failed: {e}")))??;
            SqliteReadPool {
                kind: SqliteReadPoolKind::IdlePool {
                    pool: IdleSqlitePool::new(read_conns),
                    health_conn: Arc::new(Mutex::new(health_conn)),
                },
            }
        };

        Ok(Self {
            backend: DbBackend::Sqlite {
                path: resolved,
                write_conn: Some(write_arc),
                read_pool,
            },
            read_only: false,
            write_generation: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Open either PostgreSQL or SQLite WAL using the provided [`DbPolicy`].
    /// Does NOT run any application schema DDL; callers bootstrap their own schema via `tx()`.
    pub async fn open_with_policy(
        policy: DbPolicy,
        db_path: Option<&Path>,
        database_url: Option<&str>,
        read_only: bool,
        require_postgres: bool,
    ) -> Result<Self, DbError> {
        Self::open_with_config(
            policy,
            DbConfig {
                db_path: db_path.map(Path::to_path_buf),
                database_url: database_url.map(str::to_string),
                read_only,
                require_postgres,
                sqlite_wal_autocheckpoint: None,
            },
        )
        .await
    }

    /// Open using the default [`CSC_DB_POLICY`].
    pub async fn open(
        db_path: Option<&Path>,
        database_url: Option<&str>,
        read_only: bool,
        require_postgres: bool,
    ) -> Result<Self, DbError> {
        Self::open_with_policy(
            CSC_DB_POLICY,
            db_path,
            database_url,
            read_only,
            require_postgres,
        )
        .await
    }

    /// Open an isolated in-memory SQLite database (ideal for tests).
    pub async fn open_in_memory() -> Result<Self, DbError> {
        Self::open(Some(Path::new(":memory:")), None, false, false).await
    }

    pub fn is_postgres(&self) -> bool {
        #[cfg(feature = "postgres")]
        {
            matches!(self.backend, DbBackend::Postgres { .. })
        }
        #[cfg(not(feature = "postgres"))]
        {
            false
        }
    }

    pub fn backend_name(&self) -> &'static str {
        if self.is_postgres() {
            "postgres"
        } else {
            "sqlite"
        }
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn write_generation(&self) -> u64 {
        self.write_generation.load(Ordering::Acquire)
    }

    pub fn bump_write_generation(&self) -> u64 {
        self.write_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn write_generation_arc(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.write_generation)
    }

    pub fn sqlite_path(&self) -> Option<&Path> {
        match &self.backend {
            DbBackend::Sqlite { path, .. } => Some(path.as_path()),
            #[cfg(feature = "postgres")]
            DbBackend::Postgres { .. } => None,
        }
    }

    pub fn redacted_url(&self) -> Option<&str> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            DbBackend::Postgres { redacted_url, .. } => Some(redacted_url.as_str()),
            DbBackend::Sqlite { .. } => None,
        }
    }

    pub fn sqlite_read_pool_len(&self) -> usize {
        match &self.backend {
            DbBackend::Sqlite { read_pool, .. } => read_pool.len(),
            #[cfg(feature = "postgres")]
            DbBackend::Postgres { .. } => 0,
        }
    }

    pub async fn read(&self) -> DbRead<'_> {
        match &self.backend {
            DbBackend::Sqlite { read_pool, .. } => DbRead {
                inner: DbReadInner::Sqlite(read_pool),
                is_postgres: false,
            },
            #[cfg(feature = "postgres")]
            DbBackend::Postgres { pool, .. } => DbRead {
                inner: DbReadInner::Postgres(pool),
                is_postgres: true,
            },
        }
    }

    pub async fn tx(&self) -> Result<DbTx<'_>, DbError> {
        self.tx_with_bump(true).await
    }

    pub async fn tx_no_bump(&self) -> Result<DbTx<'_>, DbError> {
        self.tx_with_bump(false).await
    }

    pub async fn tx_with_bump(&self, bump_generation: bool) -> Result<DbTx<'_>, DbError> {
        if self.read_only {
            return Err(DbError::ReadOnly);
        }
        match &self.backend {
            DbBackend::Sqlite { write_conn, .. } => {
                let Some(write_conn) = write_conn else {
                    return Err(DbError::ReadOnly);
                };
                let conn = Arc::clone(write_conn).lock_owned().await;
                let guard = run_cancellable_sqlite_begin(conn).await?;
                Ok(DbTx {
                    inner: DbTxInner::Sqlite {
                        guard: Some(guard),
                        committed: false,
                        _marker: PhantomData,
                    },
                    write_gen: Arc::clone(&self.write_generation),
                    bump_generation,
                    is_postgres: false,
                    on_commit: Vec::new(),
                })
            }
            #[cfg(feature = "postgres")]
            DbBackend::Postgres { pool, .. } => {
                let pg_tx = pool.begin().await.map_err(map_sqlx_err)?;
                Ok(DbTx {
                    inner: DbTxInner::Postgres {
                        tx: Some(pg_tx),
                        abort_state: PgTxAbortState::default(),
                    },
                    write_gen: Arc::clone(&self.write_generation),
                    bump_generation,
                    is_postgres: true,
                    on_commit: Vec::new(),
                })
            }
        }
    }

    pub async fn health_check(&self) -> bool {
        match &self.backend {
            DbBackend::Sqlite { read_pool, .. } => read_pool.health_check().await,
            #[cfg(feature = "postgres")]
            DbBackend::Postgres { .. } => {
                let r = self.read().await;
                r.query_opt("SELECT 1 AS ok", &[])
                    .await
                    .ok()
                    .flatten()
                    .is_some()
            }
        }
    }

    pub async fn schema_version(&self) -> i64 {
        let r = self.read().await;
        r.query_opt(
            "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations",
            &[],
        )
        .await
        .ok()
        .flatten()
        .map(|row| row.get_i64("v"))
        .unwrap_or(0)
    }

    /// Re-enforce `0600` mode on SQLite WAL/SHM sidecars after schema creation.
    pub fn enforce_sqlite_sidecar_permissions(&self) -> Result<(), DbError> {
        if let Some(p) = self.sqlite_path() {
            ensure_sqlite_wal_sidecars_mode_0600(p)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn vb_h22_pg_tx_abort_state_tracks_errors_and_only_clears_on_rollback_to_savepoint() {
        let mut st = PgTxAbortState::default();
        assert!(!st.is_aborted());
        assert!(st.check_committable().is_ok());

        // Normal error transitions transaction into aborted state.
        st.record_error(&DbError::Integrity("unique_violation".into()));
        assert!(st.is_aborted());
        let err = st
            .check_committable()
            .expect_err("commit must fail closed on aborted PG tx");
        assert!(err.to_string().contains("25P02"));

        // Non-rollback SQL must NEVER clear aborted state.
        st.record_success("SELECT 1");
        assert!(st.is_aborted());
        st.record_success("ROLLBACK");
        assert!(st.is_aborted());

        // Successful ROLLBACK TO [SAVEPOINT] clears aborted state (including with leading comments).
        assert!(is_rollback_to_savepoint_sql("ROLLBACK TO SAVEPOINT sp_1"));
        assert!(is_rollback_to_savepoint_sql(
            "  /* recover */ -- line\n  ROLLBACK TRANSACTION TO sp_1 ;"
        ));
        assert!(is_rollback_to_savepoint_sql("ROLLBACK WORK TO sp_2"));
        assert!(!is_rollback_to_savepoint_sql("ROLLBACK;"));
        assert!(!is_rollback_to_savepoint_sql("SELECT 'ROLLBACK TO sp_1'"));

        st.record_success("ROLLBACK TO SAVEPOINT sp_1");
        assert!(!st.is_aborted());
        assert!(st.check_committable().is_ok());
    }

    #[test]
    fn vb_h05_parse_sqlite_wal_autocheckpoint_validates_bounds() {
        assert_eq!(
            parse_sqlite_wal_autocheckpoint(None),
            DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
        );
        assert_eq!(
            parse_sqlite_wal_autocheckpoint(Some("")),
            DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
        );
        assert_eq!(parse_sqlite_wal_autocheckpoint(Some("0")), 0);
        assert_eq!(parse_sqlite_wal_autocheckpoint(Some("  0  ")), 0);
        assert_eq!(parse_sqlite_wal_autocheckpoint(Some("500")), 500);
        assert_eq!(
            parse_sqlite_wal_autocheckpoint(Some("1000000")),
            MAX_SQLITE_WAL_AUTOCHECKPOINT
        );
        assert_eq!(
            parse_sqlite_wal_autocheckpoint(Some("1000001")),
            DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
        );
        assert_eq!(
            parse_sqlite_wal_autocheckpoint(Some("-1")),
            DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
        );
        assert_eq!(
            parse_sqlite_wal_autocheckpoint(Some("off")),
            DEFAULT_SQLITE_WAL_AUTOCHECKPOINT
        );
    }

    #[test]
    fn vb_c01_strip_nul_chars_is_iterative_and_blocks_key_shadowing() {
        let mut obj = serde_json::Map::new();
        obj.insert("amount".to_string(), json!(100));
        obj.insert("amount\0".to_string(), json!(999_999));
        obj.insert("tainted\0key".to_string(), json!("ok\0val"));
        let input = Value::Object(obj);
        assert!(contains_nul_chars(&input));

        let cleaned = strip_nul_chars(&input);
        assert!(!contains_nul_chars(&cleaned));
        assert_eq!(cleaned["amount"], json!(100));
        assert_eq!(cleaned["taintedkey"], json!("okval"));

        // Reverse insertion order: clean key must still win over NUL-tainted key.
        let mut rev = serde_json::Map::new();
        rev.insert("amount\0".to_string(), json!(999_999));
        rev.insert("amount".to_string(), json!(100));
        let cleaned_rev = strip_nul_chars(&Value::Object(rev));
        assert_eq!(cleaned_rev["amount"], json!(100));

        // Deep nesting (300 levels) must not stack-overflow.
        let mut deep = json!("leaf\0value");
        for _ in 0..300 {
            deep = json!([deep]);
        }
        assert!(contains_nul_chars(&deep));
        let cleaned_deep = strip_nul_chars(&deep);
        assert!(!contains_nul_chars(&cleaned_deep));
    }
}

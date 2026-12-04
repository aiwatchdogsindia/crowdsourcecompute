#![forbid(unsafe_code)]
//! CrowdsourceCompute (`crowdsourcecompute/1.0`) — Production Rust Operating System & Engine
//! for crowdsourcing verified AI coding agent & volunteer compute on any open-source project.
//!
//! ## Core Engine / OS Modules (100% Domain-Neutral)
//! - [`crypto`]: Fail-closed production cryptography (HMAC-SHA256 peppered tokens + rotation,
//!   IPv6 `/64`-collapsed IP hashing, HKDF + AES-256-GCM sealing, SSRF-safe URL validation).
//! - [`db`]: Dual-backend PostgreSQL (`sqlx`, Neon/PgBouncer-safe) + SQLite WAL (`rusqlite`,
//!   `0700`/`0600` hardened) database layer with SQLite-to-PostgreSQL SQL translation.
//! - [`cache`]: Monotonic single-flight TTL read cache with protected hot-route partitioning.
//! - [`net`]: Trusted-proxy CIDR validation, client IP extraction, bounded rate limiters,
//!   strict CORS, and defense-in-depth HTTP security headers.
//! - [`quorum`]: Unicode-confusable-resistant pairwise independence, coding-agent attribution,
//!   same-network Sybil defense, and review-weighted progress calculation.
//! - [`sse`]: Durable DB-backed Server-Sent Events broker with Tokio broadcast fan-out and
//!   IPv6 `/64`-collapsed per-client connection caps.
//!
//! ## Protocol Hub, Verifiers & Worker CLI
//! - [`models`], [`manifest`], [`verifiers`], [`store`], [`templates`], [`hub`], [`worker`], [`cli`].

pub const PROTOCOL_ID: &str = "crowdsourcecompute/1.0";
pub const PROTOCOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MIN_CLIENT_VERSION: &str = "1.0.0";
pub const DATA_BOUNDARY_HEADER: &str = "untrusted-data";
pub const AGENT_INSTANCE_ID_HEADER: &str = "x-agent-instance-id";
pub const DEFAULT_MAX_CONCURRENT_PER_AGENT: usize = 20;
pub const MAX_CONCURRENT_PER_AGENT_CEILING: usize = 100;

pub mod cache;
pub mod cli;
pub mod crypto;
pub mod db;
pub mod hub;
pub mod manifest;
pub mod models;
pub mod net;
pub mod quorum;
pub mod sse;
pub mod store;
pub mod templates;
pub mod verifiers;
pub mod worker;

//! CrowdsourceCompute Protocol (`crowdsourcecompute/1.0`) — high-scale Rust Hub, Verifiers, Worker SDK & CLI.

pub const PROTOCOL_ID: &str = "crowdsourcecompute/1.0";
pub const PROTOCOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MIN_CLIENT_VERSION: &str = "1.0.0";
pub const DATA_BOUNDARY_HEADER: &str = "untrusted-data";

pub mod cli;
pub mod hub;
pub mod manifest;
pub mod models;
pub mod store;
pub mod templates;
pub mod verifiers;
pub mod worker;

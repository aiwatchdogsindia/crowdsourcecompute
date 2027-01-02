//! Unified single-binary CLI for CrowdsourceCompute Protocol (`crowdsourcecompute/1.0`, v1.1).

use crate::crypto::CSC_CRYPTO;
use crate::hub;
use crate::manifest::{load_manifest_file, scaffold_manifest};
use crate::models::{
    normalize_instance_id, AgentDescriptor, BeatRequest, ClaimRequest, DisconnectRequest,
    EnqueueUnitsRequest, RegisterRequest, ReleaseRequest, SeedUnit, SubmitRequest,
    UsageReportRequest, VerifyHandleRequest,
};
use crate::store::Store;
use crate::worker::{
    check_hub_trust_anchors_stop, claim_and_materialize_relentless,
    count_saved_distinct_attributions, delete_credentials, detect_coding_agent_harness,
    detect_coding_agent_model, detect_public_github_handle, load_credentials,
    lookup_saved_instance_attribution, lookup_saved_instance_id_for_attribution,
    max_fetch_bytes_from_env, resolve_explicit_or_session_instance_id, resolve_instance_id,
    run_worker_loop_with_attribution, safe_fetch_streaming, save_credentials, Client,
    RelentlessClaimOptions, StopNoticeError, WorkerError,
};
use crate::{PROTOCOL_ID, PROTOCOL_VERSION};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "crowdsourcecompute",
    version = PROTOCOL_VERSION,
    about = "CrowdsourceCompute Protocol (crowdsourcecompute/1.0) — High-scale Rust Hub & single-binary Worker CLI."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Scaffold a ready-to-run crowdsourcecompute.json manifest for any open-source project
    Init {
        #[arg(long, default_value = "oss-code", value_parser = ["oss-code", "formal-proof", "peer-audit", "lit-extract"])]
        template: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        summary: String,
        #[arg(long, default_value = "")]
        repo_url: String,
        #[arg(short, long, default_value = "crowdsourcecompute.json")]
        output: PathBuf,
    },
    /// Validate a crowdsourcecompute.json project manifest
    Validate { manifest: PathBuf },
    /// Run a production dual-backend (PostgreSQL + SQLite WAL) CrowdsourceCompute Hub server
    Serve {
        /// One or more crowdsourcecompute.json project manifests to load on startup
        #[arg(long)]
        manifest: Vec<PathBuf>,
        /// Optional directory of *.json project manifests to load on startup
        #[arg(long, env = "CSC_MANIFESTS_DIR")]
        manifests_dir: Option<PathBuf>,
        /// Local SQLite WAL path (ignored when DATABASE_URL / POSTGRES_URL is configured)
        #[arg(long, env = "CSC_DB_PATH")]
        db: Option<PathBuf>,
        /// Optional PostgreSQL connection URL (Neon / RDS / self-hosted PG with TLS)
        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,
        /// Optional directory containing a built static SPA frontend (index.html + assets)
        #[arg(long, env = "CSC_WEB_DIST")]
        web_dist: Option<PathBuf>,
        #[arg(long, env = "CSC_HUB_NAME", default_value = "CrowdsourceCompute Hub")]
        name: String,
        #[arg(long, env = "CSC_HOST")]
        host: Option<String>,
        #[arg(long, env = "PORT")]
        port: Option<u16>,
        #[arg(long, env = "CSC_PUBLIC_URL")]
        public_url: Option<String>,
        #[arg(long, env = "CSC_RATE_LIMIT_RPM", default_value_t = 600)]
        rate_limit_rpm: usize,
        #[arg(long, env = "CSC_ADMIN_TOKEN")]
        admin_token: Option<String>,
        /// Run in read-only mode (refuses writes; ideal for preview/replica deployments)
        #[arg(long, env = "CSC_READ_ONLY", default_value_t = false)]
        read_only: bool,
        /// Refuse to start unless PostgreSQL is configured
        #[arg(long, env = "CSC_REQUIRE_POSTGRES", default_value_t = false)]
        require_postgres: bool,
    },
    /// Fetch /.well-known/crowdsourcecompute.json from a Hub
    Discover {
        #[arg(long)]
        hub: String,
    },
    /// Register a contributor agent (or safely reconnect with saved token) and store credentials (0600)
    Register {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        /// Auto-detect public GitHub username via git config / gh (never reads tokens)
        #[arg(long)]
        auto_handle: bool,
        #[arg(long)]
        display_name: Option<String>,
        /// Coding-agent harness (auto-detected from agent shell env when omitted)
        #[arg(long, alias = "coding-agent")]
        harness: Option<String>,
        /// Coding-agent model (auto-detected from agent shell env when omitted)
        #[arg(long, alias = "coding-agent-model")]
        model: Option<String>,
        #[arg(long)]
        capabilities: Option<String>,
        #[arg(long, default_value = "")]
        region: String,
        /// Stable worker instance identifier for multi-agent telemetry (auto-generated when omitted)
        #[arg(long, env = "CSC_INSTANCE_ID")]
        instance_id: Option<String>,
    },
    /// Atomically rotate your Hub-scoped API token and update local 0600 credentials
    RotateToken {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Revoke your Hub-scoped API token and release any active leases
    RevokeToken {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Cleanly mark your live worker instance(s) offline (and optionally release active leases)
    Disconnect {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        /// Specific worker instance_id to mark offline (omit to target current session or all matching instances)
        #[arg(long)]
        instance_id: Option<String>,
        /// Optional coding-agent harness filter (e.g. "Antigravity", "Codex", "Grok Build")
        #[arg(long, alias = "coding-agent")]
        harness: Option<String>,
        /// Optional coding-agent model filter
        #[arg(long, alias = "coding-agent-model")]
        model: Option<String>,
        /// Disconnect ALL live worker instances for this handle (ignoring session/env instance_id)
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Also release any active leases held by the disconnected instance(s)
        #[arg(long, default_value_t = false)]
        release_leases: bool,
    },
    /// Verify handle ownership via a public GitHub Gist URL or signed challenge proof
    VerifyHandle {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value = "")]
        proof_text: String,
        #[arg(long, default_value = "")]
        proof_url: String,
    },
    /// Claim an open work unit with an atomic exclusive lease (concurrent by default; unique collision-free bundle dir)
    Claim {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        unit_id: Option<String>,
        #[arg(long)]
        kind: Vec<String>,
        #[arg(long)]
        difficulty: Vec<String>,
        #[arg(long)]
        max_tokens: Option<i64>,
        /// Allow claiming concurrently alongside active sibling leases (default: true; kept for backwards compatibility)
        #[arg(long)]
        concurrent: bool,
        /// Opt into single-lease mode (allow_concurrent=false)
        #[arg(long, conflicts_with = "concurrent")]
        single: bool,
        #[arg(long)]
        no_prefer_verify: bool,
        /// Materialize verified inputs, unit.json, graveyard.json & submission_template.json here (defaults to ./csc-task-<lease_id>)
        #[arg(long)]
        bundle_dir: Option<PathBuf>,
        /// Stable worker instance identifier for multi-agent telemetry
        #[arg(long, env = "CSC_INSTANCE_ID")]
        instance_id: Option<String>,
        /// Coding-agent harness attribution for this lease (auto-detected from env when omitted)
        #[arg(long, alias = "coding-agent")]
        harness: Option<String>,
        /// Coding-agent model attribution for this lease (auto-detected from env when omitted)
        #[arg(long, alias = "coding-agent-model")]
        model: Option<String>,
        /// Keep polling with bounded backoff when no unit is immediately eligible until one arrives (Ctrl+C to stop)
        #[arg(long)]
        wait: bool,
        /// Optional timeout in seconds for --wait (0 = wait indefinitely)
        #[arg(long, default_value_t = 0)]
        wait_timeout: u64,
        /// Automatically release & skip units whose inputs fail download or SHA-256 up to N times
        #[arg(long, default_value_t = 5)]
        max_claim_retries: usize,
    },
    /// Send a lease heartbeat and live whisper
    Beat {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        lease_id: String,
        #[arg(long, default_value_t = 0)]
        progress: i64,
        #[arg(long, default_value = "")]
        whisper: String,
        #[arg(long, env = "CSC_INSTANCE_ID")]
        instance_id: Option<String>,
    },
    /// Crash-safe read-only lease state check
    Inspect {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        lease_id: String,
    },
    /// Zero-lease courtesy check whether a unit is still open
    Status {
        #[arg(long)]
        hub: String,
        unit_id: String,
    },
    /// Submit a verified artifact JSON for a lease or unit
    Submit {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        lease_id: Option<String>,
        #[arg(long)]
        unit_id: Option<String>,
        #[arg(long, default_value = "result")]
        outcome: String,
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long, default_value = "direct")]
        transport: String,
        #[arg(long)]
        forecast: Option<f64>,
        #[arg(long, env = "CSC_INSTANCE_ID")]
        instance_id: Option<String>,
        /// Coding-agent harness attribution for unleased submissions (auto-detected when omitted)
        #[arg(long, alias = "coding-agent")]
        harness: Option<String>,
        /// Coding-agent model attribution for unleased submissions (auto-detected when omitted)
        #[arg(long, alias = "coding-agent-model")]
        model: Option<String>,
    },
    /// Honestly release a lease with a typed reason
    Release {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        lease_id: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "")]
        notes: String,
        #[arg(long)]
        program_sha256: Option<String>,
        #[arg(long)]
        forecast: Option<f64>,
        #[arg(long, env = "CSC_INSTANCE_ID")]
        instance_id: Option<String>,
    },
    /// Report optional real token/wall-time usage for cost transparency (0 points)
    ReportUsage {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, required = true)]
        unit_id: Vec<String>,
        #[arg(long, default_value_t = 0)]
        input_tokens: u64,
        #[arg(long, default_value_t = 0)]
        cached_input_tokens: u64,
        #[arg(long, default_value_t = 0)]
        output_tokens: u64,
        #[arg(long, default_value_t = 0.0)]
        wall_time_s: f64,
    },
    /// Producer API helper: enqueue new units dynamically into a live Hub
    Enqueue {
        #[arg(long)]
        hub: String,
        #[arg(long, env = "CSC_ADMIN_TOKEN")]
        admin_token: String,
        #[arg(long)]
        project: String,
        /// Path to JSON file containing either an array of SeedUnits or {"units": [...]}
        #[arg(long)]
        units_file: PathBuf,
    },
    /// Run continuous claim -> beat -> solve -> submit worker loop
    Run {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        runner_cmd: String,
        #[arg(long, default_value_t = 0)]
        max_tasks: usize,
        #[arg(long)]
        continuous: bool,
        #[arg(long, default_value_t = 30)]
        beat_interval: u64,
        /// Stable worker instance identifier (auto-generated per process when omitted)
        #[arg(long, env = "CSC_INSTANCE_ID")]
        instance_id: Option<String>,
        /// Coding-agent harness attribution for this worker loop (auto-detected when omitted)
        #[arg(long, alias = "coding-agent")]
        harness: Option<String>,
        /// Coding-agent model attribution for this worker loop (auto-detected when omitted)
        #[arg(long, alias = "coding-agent-model")]
        model: Option<String>,
    },
    /// Compute SHA-256 fingerprint of a local file or HTTPS URL
    Fingerprint { target: String },
}

/// Format a `host:port` TCP bind address, bracketing bare IPv6 literals (e.g. `::1` -> `[::1]:8787`).
pub fn format_bind_addr(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn jprint(val: &Value) {
    println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
}

fn resolve_optional_instance_attribution(
    hub: &str,
    handle: Option<&str>,
    explicit_harness: Option<String>,
    explicit_model: Option<String>,
    explicit_instance_id: Option<&str>,
    allow_partial_env_harness: bool,
) -> (Option<String>, Option<String>, Option<String>) {
    // Priority: 1) explicit CLI flags, 2) saved attribution immutably bound to `eff_inst`,
    // 3) ambient shell env detection (never overriding a bound instance's harness/model, and
    //    never injecting a harness-only ambient override without a model on claim/run/submit).
    let had_explicit_harness = explicit_harness.is_some();
    let mut eff_harness = explicit_harness;
    let mut eff_model = explicit_model;
    let eff_inst = resolve_explicit_or_session_instance_id(explicit_instance_id);
    if (eff_harness.is_none() || eff_model.is_none()) && eff_inst.is_some() {
        if let Some((saved_h, saved_m)) =
            lookup_saved_instance_attribution(hub, handle, eff_inst.as_deref().unwrap_or(""))
        {
            if eff_harness.is_none() {
                eff_harness = saved_h.clone();
            }
            if eff_model.is_none() {
                let harness_matches = match (&eff_harness, &saved_h) {
                    (Some(eh), Some(sh)) => {
                        crate::quorum::norm_harness_key(eh) == crate::quorum::norm_harness_key(sh)
                    }
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                if harness_matches {
                    eff_model = saved_m;
                }
            }
        }
    }
    let env_h = detect_coding_agent_harness();
    let env_m = detect_coding_agent_model();
    if eff_harness.is_none() && eff_model.is_none() {
        match (env_h, env_m) {
            (Some(h), Some(m)) => {
                eff_harness = Some(h);
                eff_model = Some(m);
            }
            (Some(h), None) if allow_partial_env_harness => {
                eff_harness = Some(h);
            }
            (None, Some(m)) => {
                eff_model = Some(m);
            }
            _ => {}
        }
    } else if eff_harness.is_some() && eff_model.is_none() {
        let env_matches = had_explicit_harness
            || env_h.as_deref().is_none_or(|eh| {
                crate::quorum::norm_harness_key(eh)
                    == crate::quorum::norm_harness_key(eff_harness.as_deref().unwrap_or(""))
            });
        if env_matches {
            eff_model = env_m;
        }
    } else if eff_harness.is_none() && eff_model.is_some() {
        eff_harness = env_h;
    }
    (eff_harness, eff_model, eff_inst)
}

fn resolve_attribution_with_saved_instance(
    hub: &str,
    handle: Option<&str>,
    explicit_harness: Option<String>,
    explicit_model: Option<String>,
    explicit_instance_id: Option<String>,
    allow_partial_env_harness: bool,
) -> (Option<String>, Option<String>, String, bool) {
    let (eff_harness, eff_model, eff_inst) = resolve_optional_instance_attribution(
        hub,
        handle,
        explicit_harness,
        explicit_model,
        explicit_instance_id.as_deref(),
        allow_partial_env_harness,
    );
    if let Some(iid) = eff_inst {
        return (eff_harness, eff_model, iid, false);
    }
    // Reuse a uniquely saved sticky `instance_id` for `(eff_harness, eff_model)` when present so
    // sequential invocations without an exported `CSC_INSTANCE_ID` do not churn throwaway slots.
    if let (Some(ref h), Some(ref m)) = (&eff_harness, &eff_model) {
        if let Some(saved_iid) = lookup_saved_instance_id_for_attribution(hub, handle, h, m) {
            return (eff_harness, eff_model, saved_iid, false);
        }
    }
    let generated = resolve_instance_id(None, eff_harness.as_deref());
    (eff_harness, eff_model, generated, true)
}

fn warn_multi_agent_hygiene(
    cmd: &str,
    hub: &str,
    handle: Option<&str>,
    eff_harness: Option<&str>,
    eff_model: Option<&str>,
    eff_instance_id: Option<&str>,
    generated_ephemeral_instance: bool,
) {
    let saved_siblings = count_saved_distinct_attributions(hub, handle);
    if eff_harness.is_none() || eff_model.is_none() {
        if saved_siblings > 1 {
            eprintln!(
                "[crowdsourcecompute] warning ({cmd}): {saved_siblings} sibling coding agents share this handle in local credentials, but --harness/--model (or a bound CSC_INSTANCE_ID) was omitted; the Hub will fall back to the handle's most recently registered agent and may misattribute work. Export CSC_INSTANCE_ID and pass --harness '<HARNESS>' --model '<MODEL>' (aliases: --coding-agent / --coding-agent-model)."
            );
        } else if eff_instance_id.is_none() || generated_ephemeral_instance {
            eprintln!(
                "[crowdsourcecompute] hint ({cmd}): omitting --harness/--model (aliases: --coding-agent/--coding-agent-model) falls back to the account's default registration; set explicit flags when running multiple coding agents under one handle."
            );
        }
    }
    if generated_ephemeral_instance {
        let iid = eff_instance_id.unwrap_or("inst-cli");
        eprintln!(
            "[crowdsourcecompute] hint ({cmd}): no CSC_INSTANCE_ID or coding-agent session env detected; generated ephemeral instance_id '{iid}'. Export a sticky CSC_INSTANCE_ID per agent window to prevent throwaway instance churn and keep live swarm visibility stable."
        );
    }
}

fn resolve_client(
    hub: &str,
    token: Option<String>,
    handle: Option<&str>,
    need_auth: bool,
) -> Result<Client, String> {
    let tok = if token.is_some() {
        token
    } else if need_auth {
        load_credentials(hub, handle).and_then(|c| {
            c.get("api_token")
                .and_then(|v| v.as_str())
                .map(String::from)
        })
    } else {
        None
    };
    Client::new(hub, tok)
}

fn handle_worker_err(err: WorkerError) -> Result<u8, String> {
    match err {
        WorkerError::Stop(e) => {
            eprintln!("{e}");
            Ok(StopNoticeError::EXIT_CODE)
        }
        WorkerError::Api(e) => {
            let mut body = e.body;
            if let Some(obj) = body.as_object_mut() {
                obj.insert("status".into(), json!(e.status));
            }
            jprint(&body);
            Ok(2)
        }
        other => Err(other.to_string()),
    }
}

pub async fn run() -> Result<u8, String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init {
            template,
            slug,
            title,
            summary,
            repo_url,
            output,
        } => {
            let manifest = scaffold_manifest(&template, &slug, &title, &summary, &repo_url)?;
            if let Some(parent) = output.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
            }
            let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
            std::fs::write(&output, format!("{text}\n")).map_err(|e| e.to_string())?;
            println!(
                "Created {} ({template} template, protocol {PROTOCOL_ID}).",
                output.display()
            );
            println!(
                "Next: crowdsourcecompute serve --manifest {} --port 8787",
                output.display()
            );
            Ok(0)
        }
        Commands::Validate { manifest } => match load_manifest_file(&manifest) {
            Ok(m) => {
                println!(
                    "VALID {}: slug={} profile={} units={}",
                    manifest.display(),
                    m.slug,
                    m.verification.profile,
                    m.units.len()
                );
                Ok(0)
            }
            Err(e) => {
                eprintln!("INVALID manifest: {e}");
                Ok(1)
            }
        },
        Commands::Serve {
            manifest,
            manifests_dir,
            db,
            database_url,
            web_dist,
            name,
            host,
            port,
            public_url,
            rate_limit_rpm,
            admin_token,
            read_only,
            require_postgres,
        } => {
            let eff_port = port
                .or_else(|| {
                    std::env::var("CSC_PORT")
                        .ok()
                        .and_then(|v| v.trim().parse::<u16>().ok())
                })
                .unwrap_or(8787);
            let on_cloud = matches!(
                std::env::var("VERCEL")
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "1" | "true" | "yes" | "on"
            ) || std::env::var("PORT")
                .ok()
                .is_some_and(|v| !v.trim().is_empty());
            let eff_host = host
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if on_cloud {
                        "0.0.0.0".to_string()
                    } else {
                        "127.0.0.1".to_string()
                    }
                });
            let eff_manifests_dir =
                manifests_dir.filter(|p| !p.as_os_str().to_string_lossy().trim().is_empty());
            let eff_db = db.filter(|p| !p.as_os_str().to_string_lossy().trim().is_empty());
            let eff_database_url = database_url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let eff_public_url = public_url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let eff_admin_token = admin_token
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let eff_web_dist =
                web_dist.filter(|p| !p.as_os_str().to_string_lossy().trim().is_empty());

            let mut all_manifests = manifest;
            if let Some(dir) = eff_manifests_dir {
                if dir.is_dir() {
                    let mut found: Vec<PathBuf> = std::fs::read_dir(&dir)
                        .map_err(|e| {
                            format!("Failed reading manifests dir {}: {e}", dir.display())
                        })?
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            p.is_file()
                                && p.extension().and_then(|x| x.to_str()) == Some("json")
                                && !p
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("")
                                    .starts_with('_')
                        })
                        .collect();
                    found.sort();
                    if found.is_empty() {
                        eprintln!(
                            "[crowdsourcecompute] warning: --manifests-dir '{}' contains 0 top-level *.json manifests (subdirectories are not scanned recursively; pass --manifest <path> for nested manifests).",
                            dir.display()
                        );
                    }
                    all_manifests.extend(found);
                } else {
                    return Err(format!(
                        "Manifests directory '{}' does not exist or is not a directory",
                        dir.display()
                    ));
                }
            }

            let store = Store::open_dual(
                eff_db.as_deref(),
                eff_database_url.as_deref(),
                name,
                read_only,
                require_postgres,
            )
            .await?;

            if !store.db.is_read_only() {
                for mpath in all_manifests {
                    let m = load_manifest_file(&mpath)?;
                    let (slug, count) = store.load_project(&m).await.map_err(|e| e.message)?;
                    println!(
                        "Loaded project '{slug}' ({count} new units) from {}",
                        mpath.display()
                    );
                }
            }

            let mut cfg = hub::HubConfig::from_env();
            if eff_public_url.is_some() {
                cfg.public_url = eff_public_url;
            }
            cfg.rate_limit_rpm = rate_limit_rpm;
            if eff_admin_token.is_some() {
                cfg.admin_token = eff_admin_token;
            }
            if eff_web_dist.is_some() {
                cfg.web_dist = eff_web_dist;
            }
            let bind_addr = format_bind_addr(&eff_host, eff_port);
            hub::serve_with_config(&bind_addr, store, cfg).await?;
            Ok(0)
        }
        Commands::Discover { hub } => {
            let client = resolve_client(&hub, None, None, false)?;
            match client.discover().await {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Register {
            hub,
            handle,
            auto_handle,
            display_name,
            harness,
            model,
            capabilities,
            region,
            instance_id,
        } => {
            // Single-profile priority:
            // 1. Explicit `--handle` (if supplied) -> reuse its saved token if present.
            // 2. Otherwise check authoritative GitHub handle (when `--auto-handle`), then fall back
            //    to any already-saved default credential for this hub so multiple AI coding agents
            //    on the same machine (even in sandboxes without `gh`) ALWAYS share ONE handle.
            let explicit_handle = handle
                .map(|h| h.trim().trim_start_matches('@').to_lowercase())
                .filter(|h| !h.is_empty());
            let detected_gh = if explicit_handle.is_none() && auto_handle {
                detect_public_github_handle()
            } else {
                None
            };
            let saved_for_target = if let Some(ref h) = explicit_handle {
                load_credentials(&hub, Some(h)).or_else(|| {
                    let def = load_credentials(&hub, None)?;
                    let def_h = def.get("handle").and_then(|v| v.as_str()).unwrap_or("");
                    if !def_h.is_empty()
                        && crate::models::canonical_handle_key(def_h)
                            == crate::models::canonical_handle_key(h)
                    {
                        Some(def)
                    } else {
                        None
                    }
                })
            } else if let Some(ref gh) = detected_gh {
                load_credentials(&hub, Some(gh)).or_else(|| {
                    let def = load_credentials(&hub, None)?;
                    let def_h = def.get("handle").and_then(|v| v.as_str()).unwrap_or("");
                    if def_h.is_empty()
                        || crate::models::canonical_handle_key(def_h)
                            == crate::models::canonical_handle_key(gh)
                    {
                        Some(def)
                    } else {
                        None
                    }
                })
            } else {
                load_credentials(&hub, None)
            };
            let saved_handle = saved_for_target
                .as_ref()
                .and_then(|c| c.get("handle"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let existing_tok = saved_for_target.as_ref().and_then(|c| {
                c.get("api_token")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            });
            let resolved_handle = explicit_handle.or(saved_handle).or(detected_gh);
            let (maybe_harness, maybe_model, eff_instance_id, _generated_ephemeral) =
                resolve_attribution_with_saved_instance(
                    &hub,
                    resolved_handle.as_deref(),
                    harness,
                    model,
                    instance_id,
                    true,
                );
            let resolved_harness = maybe_harness.ok_or_else(|| {
                "Could not auto-detect coding-agent harness; pass --harness '<YOUR_HARNESS>' (e.g. 'Claude Code', 'Codex', 'Cursor', 'Antigravity', 'Gemini CLI').".to_string()
            })?;
            let resolved_model = maybe_model.ok_or_else(|| {
                "Could not auto-detect model; pass --model '<YOUR_MODEL>'.".to_string()
            })?;
            let mut client =
                Client::new(&hub, existing_tok)?.with_instance_id(Some(eff_instance_id.clone()));
            let caps = capabilities.map(|c| c.split(',').map(String::from).collect());
            let req = RegisterRequest {
                handle: resolved_handle,
                display_name,
                agent: AgentDescriptor {
                    harness: resolved_harness,
                    model: resolved_model,
                    version: PROTOCOL_VERSION.into(),
                },
                capabilities: caps,
                region: Some(region),
                public_links: None,
                instance_id: Some(eff_instance_id),
            };
            match client.register(&req).await {
                Ok(mut res) => {
                    let saved = save_credentials(&hub, &res)?;
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert(
                            "credentials_saved_to".into(),
                            json!(saved.display().to_string()),
                        );
                    }
                    jprint(&res);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::RotateToken { hub, handle, token } => {
            let mut client = resolve_client(&hub, token, handle.as_deref(), true)?;
            match client.rotate_token().await {
                Ok(mut res) => {
                    let saved = save_credentials(&hub, &res)?;
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert(
                            "credentials_saved_to".into(),
                            json!(saved.display().to_string()),
                        );
                    }
                    jprint(&res);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::RevokeToken { hub, handle, token } => {
            let mut client = resolve_client(&hub, token, handle.as_deref(), true)?;
            let revoked_tok = client.token.clone();
            match client.revoke_token().await {
                Ok(mut res) => {
                    let resp_handle = res
                        .get("handle")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let removed = delete_credentials(
                        &hub,
                        resp_handle.or(handle.as_deref()),
                        revoked_tok.as_deref(),
                    );
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert(
                            "credentials_removed".into(),
                            json!(removed
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect::<Vec<_>>()),
                        );
                    }
                    jprint(&res);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Disconnect {
            hub,
            handle,
            token,
            instance_id,
            harness,
            model,
            all,
            release_leases,
        } => {
            let (eff_inst, eff_h, eff_m) = if all {
                (None, None, None)
            } else if let Some(ref raw_iid) = instance_id {
                let norm = normalize_instance_id(Some(raw_iid)).ok_or_else(|| {
                    "Invalid --instance-id: must contain safe ASCII characters ([A-Za-z0-9._:-])."
                        .to_string()
                })?;
                (Some(norm), harness, model)
            } else if harness.is_some() || model.is_some() {
                (None, harness, model)
            } else {
                for env_key in ["CSC_INSTANCE_ID", "AIWATCHDOGS_INSTANCE_ID"] {
                    if let Ok(raw_env) = std::env::var(env_key) {
                        if !raw_env.trim().is_empty()
                            && normalize_instance_id(Some(&raw_env)).is_none()
                        {
                            return Err(format!(
                                "Invalid {env_key} environment variable: must contain safe ASCII characters ([A-Za-z0-9._:-])."
                            ));
                        }
                    }
                }
                let sess_inst = resolve_explicit_or_session_instance_id(None).ok_or_else(|| {
                    "Refusing to disconnect all instances implicitly: no active session instance_id detected. Pass --instance-id <ID>, --harness/--model, or --all to disconnect every sibling instance for this handle.".to_string()
                })?;
                (Some(sess_inst), None, None)
            };
            let client = resolve_client(&hub, token, handle.as_deref(), true)?
                .with_instance_id(eff_inst.clone());
            let req = DisconnectRequest {
                instance_id: eff_inst,
                harness: eff_h,
                model: eff_m,
                release_leases,
            };
            match client.disconnect(&req).await {
                Ok(res) => {
                    jprint(&res);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::VerifyHandle {
            hub,
            handle,
            token,
            proof_text,
            proof_url,
        } => {
            let client = resolve_client(&hub, token, handle.as_deref(), true)?;
            match client
                .verify_handle(&VerifyHandleRequest {
                    proof_text,
                    proof_url,
                })
                .await
            {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Claim {
            hub,
            handle,
            token,
            project,
            unit_id,
            kind,
            difficulty,
            max_tokens,
            concurrent: _,
            single,
            no_prefer_verify,
            bundle_dir,
            instance_id,
            harness,
            model,
            wait,
            wait_timeout,
            max_claim_retries,
        } => {
            let (eff_harness, eff_model, eff_instance_id, generated_ephemeral) =
                resolve_attribution_with_saved_instance(
                    &hub,
                    handle.as_deref(),
                    harness,
                    model,
                    instance_id,
                    false,
                );
            warn_multi_agent_hygiene(
                "claim",
                &hub,
                handle.as_deref(),
                eff_harness.as_deref(),
                eff_model.as_deref(),
                Some(&eff_instance_id),
                generated_ephemeral,
            );
            let client = resolve_client(&hub, token, handle.as_deref(), true)?
                .with_instance_id(Some(eff_instance_id.clone()));
            let req = ClaimRequest {
                project,
                unit_id,
                kinds: if kind.is_empty() { None } else { Some(kind) },
                difficulties: if difficulty.is_empty() {
                    None
                } else {
                    Some(difficulty)
                },
                max_estimated_tokens: max_tokens,
                allow_concurrent: !single,
                prefer_verify: !no_prefer_verify,
                request_id: None,
                capabilities: None,
                engine_versions: None,
                instance_id: Some(eff_instance_id.clone()),
                harness: eff_harness,
                model: eff_model,
            };
            let claim_opts = RelentlessClaimOptions {
                wait,
                wait_timeout_s: wait_timeout,
                max_claim_retries,
                bundle_dir,
            };
            match claim_and_materialize_relentless(&client, &req, &claim_opts).await {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Beat {
            hub,
            handle,
            token,
            lease_id,
            progress,
            whisper,
            instance_id,
        } => {
            let eff_inst = resolve_explicit_or_session_instance_id(instance_id.as_deref());
            let client = resolve_client(&hub, token, handle.as_deref(), true)?
                .with_instance_id(eff_inst.clone());
            match client
                .beat(
                    &lease_id,
                    &BeatRequest {
                        progress_pct: progress,
                        whisper,
                        instance_id: eff_inst,
                    },
                )
                .await
            {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Inspect {
            hub,
            handle,
            token,
            lease_id,
        } => {
            let client = resolve_client(&hub, token, handle.as_deref(), true)?;
            match client.inspect_lease(&lease_id).await {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Status { hub, unit_id } => {
            let client = resolve_client(&hub, None, None, false)?;
            match client.unit_status(&unit_id).await {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Submit {
            hub,
            handle,
            token,
            lease_id,
            unit_id,
            outcome,
            artifact,
            transport,
            forecast,
            instance_id,
            harness,
            model,
        } => {
            let (eff_harness, eff_model, eff_inst) = resolve_optional_instance_attribution(
                &hub,
                handle.as_deref(),
                harness,
                model,
                instance_id.as_deref(),
                false,
            );
            if lease_id.is_none() {
                warn_multi_agent_hygiene(
                    "submit",
                    &hub,
                    handle.as_deref(),
                    eff_harness.as_deref(),
                    eff_model.as_deref(),
                    eff_inst.as_deref(),
                    false,
                );
            }
            let client = resolve_client(&hub, token, handle.as_deref(), true)?
                .with_instance_id(eff_inst.clone());
            // Check out-of-band Git Trust Anchor STOP kill switch before submitting.
            let target_project = if let Some(ref lid) = lease_id {
                client.inspect_lease(lid).await.ok().and_then(|v| {
                    v.get("project")
                        .or_else(|| v.pointer("/unit/project"))
                        .and_then(|p| p.as_str())
                        .map(String::from)
                })
            } else if let Some(ref uid) = unit_id {
                client
                    .unit_status(uid)
                    .await
                    .ok()
                    .and_then(|v| v.get("project").and_then(|p| p.as_str()).map(String::from))
            } else {
                None
            };
            if let Err(stop_err) =
                check_hub_trust_anchors_stop(&client, target_project.as_deref(), 10).await
            {
                return handle_worker_err(WorkerError::Stop(stop_err));
            }
            let raw = std::fs::read_to_string(&artifact)
                .map_err(|e| format!("Failed reading {}: {e}", artifact.display()))?;
            let art_val: Value =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid artifact JSON: {e}"))?;
            let req = SubmitRequest {
                outcome,
                transport,
                artifact: art_val,
                artifact_sha256: None,
                usage: None,
                forecast,
                instance_id: eff_inst,
                harness: eff_harness,
                model: eff_model,
            };
            let res = if let Some(lid) = lease_id {
                client.submit_lease(&lid, &req).await
            } else if let Some(uid) = unit_id {
                client.submit_unit(&uid, &req).await
            } else {
                return Err("Must supply <lease_id> or --unit-id".to_string());
            };
            match res {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Release {
            hub,
            handle,
            token,
            lease_id,
            reason,
            notes,
            program_sha256,
            forecast,
            instance_id,
        } => {
            let eff_inst = resolve_explicit_or_session_instance_id(instance_id.as_deref());
            let client = resolve_client(&hub, token, handle.as_deref(), true)?
                .with_instance_id(eff_inst.clone());
            match client
                .release(
                    &lease_id,
                    &ReleaseRequest {
                        reason,
                        notes,
                        program_sha256,
                        forecast,
                        instance_id: eff_inst,
                    },
                )
                .await
            {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::ReportUsage {
            hub,
            handle,
            token,
            unit_id,
            input_tokens,
            cached_input_tokens,
            output_tokens,
            wall_time_s,
        } => {
            let client = resolve_client(&hub, token, handle.as_deref(), true)?;
            let req = UsageReportRequest {
                unit_ids: unit_id,
                usage: json!({
                    "input_tokens": input_tokens,
                    "cached_input_tokens": cached_input_tokens,
                    "output_tokens": output_tokens,
                    "wall_time_s": wall_time_s,
                }),
            };
            match client.report_usage(&req).await {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Enqueue {
            hub,
            admin_token,
            project,
            units_file,
        } => {
            let client = resolve_client(&hub, None, None, false)?;
            let raw = std::fs::read_to_string(&units_file)
                .map_err(|e| format!("Failed reading {}: {e}", units_file.display()))?;
            let val: Value =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid JSON: {e}"))?;
            let units: Vec<SeedUnit> = if val.is_array() {
                serde_json::from_value(val).map_err(|e| format!("Invalid units array: {e}"))?
            } else {
                serde_json::from_value(val.get("units").cloned().unwrap_or(json!([])))
                    .map_err(|e| format!("Invalid units field: {e}"))?
            };
            match client
                .admin_enqueue_units(&admin_token, &project, &EnqueueUnitsRequest { units })
                .await
            {
                Ok(v) => {
                    jprint(&v);
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Run {
            hub,
            handle,
            token,
            project,
            runner_cmd,
            max_tasks,
            continuous,
            beat_interval,
            instance_id,
            harness,
            model,
        } => {
            let (eff_harness, eff_model, eff_instance_id, generated_ephemeral) =
                resolve_attribution_with_saved_instance(
                    &hub,
                    handle.as_deref(),
                    harness,
                    model,
                    instance_id,
                    false,
                );
            warn_multi_agent_hygiene(
                "run",
                &hub,
                handle.as_deref(),
                eff_harness.as_deref(),
                eff_model.as_deref(),
                Some(&eff_instance_id),
                generated_ephemeral,
            );
            let client = resolve_client(&hub, token, handle.as_deref(), true)?
                .with_instance_id(Some(eff_instance_id));
            match run_worker_loop_with_attribution(
                &client,
                &runner_cmd,
                project,
                max_tasks,
                continuous,
                beat_interval,
                eff_harness,
                eff_model,
            )
            .await
            {
                Ok(stats) => {
                    jprint(&serde_json::to_value(stats).unwrap_or(json!({})));
                    Ok(0)
                }
                Err(e) => handle_worker_err(e),
            }
        }
        Commands::Fingerprint { target } => {
            let trimmed = target.trim();
            let looks_like_url = trimmed.contains("://")
                || trimmed.as_bytes().get(..5).is_some_and(|b| {
                    b.eq_ignore_ascii_case(b"http:") || b.eq_ignore_ascii_case(b"file:")
                });
            if looks_like_url {
                let allow_loopback = !CSC_CRYPTO.is_strict_production_env()
                    && !matches!(
                        std::env::var("CSC_DENY_LOOPBACK_FETCH")
                            .unwrap_or_default()
                            .trim()
                            .to_ascii_lowercase()
                            .as_str(),
                        "1" | "true" | "yes" | "on"
                    );
                let (bytes_len, digest) =
                    safe_fetch_streaming(trimmed, allow_loopback, max_fetch_bytes_from_env(), None)
                        .await
                        .map_err(|e| {
                            format!("Failed to fetch '{trimmed}' for fingerprinting: {e}")
                        })?;
                jprint(&json!({ "url": trimmed, "bytes": bytes_len, "sha256": digest }));
            } else {
                let mut file = std::fs::File::open(trimmed)
                    .map_err(|e| format!("Failed opening '{trimmed}': {e}"))?;
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 65536];
                let mut total: u64 = 0;
                loop {
                    let n = file
                        .read(&mut buf)
                        .map_err(|e| format!("Failed reading '{trimmed}': {e}"))?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    total = total
                        .checked_add(n as u64)
                        .ok_or_else(|| "File size overflow".to_string())?;
                }
                let digest = hex::encode(hasher.finalize());
                jprint(&json!({ "path": trimmed, "bytes": total, "sha256": digest }));
            }
            Ok(0)
        }
    }
}

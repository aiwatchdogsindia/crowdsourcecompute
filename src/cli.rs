//! Unified single-binary CLI for CrowdsourceCompute Protocol (`crowdsourcecompute/1.0`, v1.1).

use crate::hub;
use crate::manifest::{load_manifest_file, scaffold_manifest};
use crate::models::{
    normalize_instance_id, sha256_hex, AgentDescriptor, BeatRequest, ClaimRequest,
    DisconnectRequest, EnqueueUnitsRequest, RegisterRequest, ReleaseRequest, SeedUnit,
    SubmitRequest, UsageReportRequest, VerifyHandleRequest,
};
use crate::store::Store;
use crate::worker::{
    claim_and_materialize_relentless, detect_coding_agent_harness, detect_coding_agent_model,
    detect_public_github_handle, load_credentials, resolve_explicit_or_session_instance_id,
    resolve_instance_id, run_worker_loop_with_attribution, save_credentials, Client,
    RelentlessClaimOptions, StopNoticeError, WorkerError,
};
use crate::{PROTOCOL_ID, PROTOCOL_VERSION};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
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
        #[arg(long)]
        harness: Option<String>,
        /// Coding-agent model (auto-detected from agent shell env when omitted)
        #[arg(long)]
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
        #[arg(long)]
        harness: Option<String>,
        /// Optional coding-agent model filter
        #[arg(long)]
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
        #[arg(long)]
        harness: Option<String>,
        /// Coding-agent model attribution for this lease (auto-detected from env when omitted)
        #[arg(long)]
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
        #[arg(long)]
        harness: Option<String>,
        /// Coding-agent model attribution for this worker loop (auto-detected when omitted)
        #[arg(long)]
        model: Option<String>,
    },
    /// Compute SHA-256 fingerprint of a local file or HTTPS URL
    Fingerprint { target: String },
}

fn jprint(val: &Value) {
    println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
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
            let on_cloud = !std::env::var("VERCEL")
                .unwrap_or_default()
                .trim()
                .is_empty()
                || std::env::var("PORT").is_ok();
            let eff_host = host.unwrap_or_else(|| {
                if on_cloud {
                    "0.0.0.0".to_string()
                } else {
                    "127.0.0.1".to_string()
                }
            });

            let mut all_manifests = manifest;
            if let Some(dir) = manifests_dir {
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
                    all_manifests.extend(found);
                } else {
                    return Err(format!(
                        "Manifests directory '{}' does not exist or is not a directory",
                        dir.display()
                    ));
                }
            }

            let store = Store::open_dual(
                db.as_deref(),
                database_url.as_deref(),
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
            if public_url.is_some() {
                cfg.public_url = public_url;
            }
            cfg.rate_limit_rpm = rate_limit_rpm;
            if admin_token.is_some() {
                cfg.admin_token = admin_token;
            }
            if web_dist.is_some() {
                cfg.web_dist = web_dist;
            }
            hub::serve_with_config(&format!("{eff_host}:{eff_port}"), store, cfg).await?;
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
            let resolved_harness = harness
                .or_else(detect_coding_agent_harness)
                .ok_or_else(|| {
                    "Could not auto-detect coding-agent harness; pass --harness '<YOUR_HARNESS>' (e.g. 'Claude Code', 'Codex', 'Cursor', 'Antigravity', 'Gemini CLI').".to_string()
                })?;
            let resolved_model = model.or_else(detect_coding_agent_model).ok_or_else(|| {
                "Could not auto-detect model; pass --model '<YOUR_MODEL>'.".to_string()
            })?;
            let eff_instance_id = resolve_instance_id(instance_id, Some(&resolved_harness));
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
            match client.revoke_token().await {
                Ok(res) => {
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
            } else if instance_id.is_some() {
                (
                    normalize_instance_id(instance_id.as_deref()),
                    harness,
                    model,
                )
            } else if harness.is_some() || model.is_some() {
                (None, harness, model)
            } else {
                (resolve_explicit_or_session_instance_id(None), None, None)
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
            let eff_harness = harness.or_else(detect_coding_agent_harness);
            let eff_model = model.or_else(detect_coding_agent_model);
            let eff_instance_id = resolve_instance_id(instance_id, eff_harness.as_deref());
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
        } => {
            let eff_inst = resolve_explicit_or_session_instance_id(instance_id.as_deref());
            let client = resolve_client(&hub, token, handle.as_deref(), true)?
                .with_instance_id(eff_inst.clone());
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
            let eff_harness = harness.or_else(detect_coding_agent_harness);
            let eff_model = model.or_else(detect_coding_agent_model);
            let eff_instance_id = resolve_instance_id(instance_id, eff_harness.as_deref());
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
            if crate::models::is_safe_fetch_url(&target) {
                let http = reqwest::Client::builder()
                    .connect_timeout(std::time::Duration::from_secs(20))
                    .timeout(std::time::Duration::from_secs(60))
                    .user_agent(format!(
                        "crowdsourcecompute-cli/{}",
                        crate::PROTOCOL_VERSION
                    ))
                    .build()
                    .map_err(|e| e.to_string())?;
                let resp = http.get(&target).send().await.map_err(|e| e.to_string())?;
                if !resp.status().is_success() {
                    return Err(format!(
                        "Failed to fetch '{}' for fingerprinting: HTTP {}",
                        target,
                        resp.status()
                    ));
                }
                let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
                jprint(
                    &json!({ "url": target, "bytes": bytes.len(), "sha256": sha256_hex(&bytes) }),
                );
            } else {
                let bytes = std::fs::read(&target).map_err(|e| e.to_string())?;
                jprint(
                    &json!({ "path": target, "bytes": bytes.len(), "sha256": sha256_hex(&bytes) }),
                );
            }
            Ok(0)
        }
    }
}

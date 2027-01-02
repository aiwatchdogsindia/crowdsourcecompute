//! Production Axum 0.8 + Tokio Hub Server for CrowdsourceCompute (`crowdsourcecompute/1.0`).
//!
//! Powered by the full production engine stack:
//! - Dual Neon PostgreSQL + SQLite WAL [`crate::store::Store`]
//! - Monotonic single-flight [`crate::cache::ReadCache`]
//! - Durable DB-backed [`crate::sse::SseBroker`] with IPv6 `/64` per-client caps
//! - Trusted-proxy CIDR extraction & socket peer IP fallback (no spoofable headers)
//! - Per-IP & per-token rate limiting (no global `"anon"` bucket DoS)
//! - Strict CORS, CSP, HSTS, Host-header validation, gzip compression & panic recovery
//! - Pluggable custom frontend (`--web-dist` / `CSC_WEB_DIST`) + composable router extensions

use crate::cache::ReadCache;
use crate::crypto::constant_time_eq_bytes;
use crate::manifest::validate_manifest;
use crate::models::{
    is_valid_slug, normalize_instance_id, AgentRecord, BeatRequest, ClaimRequest,
    DisconnectRequest, EnqueueUnitsRequest, ProjectManifest, RecoverChallengeRequest,
    RecoverConfirmRequest, RegisterRequest, ReleaseRequest, SubmitRequest, UsageReportRequest,
    VerifyHandleRequest,
};
use crate::net::{
    apply_security_headers, build_cors_layer, collapse_client_ip_for_sse, extract_client_ip,
    is_https_request, normalize_public_url, validate_host_header, InMemoryRateLimiter,
    TrustedProxyConfig, DEFAULT_SECURITY_CSP,
};
use crate::store::{DeskError, Store};
use crate::templates::{
    estimate_markdown_tokens, handle_mcp_jsonrpc_cached, render_admin_html, render_api_catalog,
    render_atom_feed, render_contributor_html, render_dashboard_html_with_options,
    render_enlist_txt, render_graveyard_markdown, render_home_markdown, render_join_txt,
    render_leaderboard_markdown, render_llms_txt, render_mcp_discovery, render_project_detail_html,
    render_project_detail_markdown, render_projects_markdown, render_robots_txt,
    render_sitemap_xml, render_well_known,
};
use crate::{
    AGENT_INSTANCE_ID_HEADER, DATA_BOUNDARY_HEADER, MIN_CLIENT_VERSION, PROTOCOL_ID,
    PROTOCOL_VERSION,
};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::CompressionLayer;
use tower_http::services::{ServeDir, ServeFile};

const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Optional peer socket address extractor that gracefully yields `None` in `tower::oneshot` tests
/// while yielding the real client IP in live `axum::serve` deployments.
pub struct OptPeerAddr(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for OptPeerAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0),
        ))
    }
}

#[derive(Clone)]
struct AuthenticatedAgent(AgentRecord);

struct OptAuthenticatedAgent(Option<AgentRecord>);

impl<S: Send + Sync> FromRequestParts<S> for OptAuthenticatedAgent {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts.extensions.remove::<AuthenticatedAgent>().map(|a| a.0),
        ))
    }
}

async fn resolve_authenticated_agent(
    state: &HubState,
    headers: &HeaderMap,
    cached: Option<AgentRecord>,
) -> Result<AgentRecord, DeskError> {
    if let Some(agent) = cached {
        return Ok(agent);
    }
    let tok = extract_token(headers);
    state.store.authenticate(tok.as_deref()).await
}

/// Production Hub runtime configuration (combinable from CLI flags and `CSC_*` env vars).
#[derive(Debug, Clone)]
pub struct HubConfig {
    pub public_url: Option<String>,
    pub rate_limit_rpm: usize,
    pub admin_token: Option<String>,
    pub web_dist: Option<PathBuf>,
    pub allowed_hosts: Vec<String>,
    pub cors_origins: Vec<String>,
    pub proxy_config: TrustedProxyConfig,
    pub max_body_bytes: usize,
    pub enable_sse: bool,
    pub enable_mcp: bool,
    pub allow_dynamic_verifier_cmd: bool,
    pub csp: String,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl HubConfig {
    pub fn from_env() -> Self {
        let env_csv = |name: &str| -> Vec<String> {
            std::env::var(name)
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let env_truthy = |name: &str, default: bool| -> bool {
            match std::env::var(name) {
                Ok(v) if !v.trim().is_empty() => matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ),
                _ => default,
            }
        };
        let on_vercel = env_truthy("VERCEL", false);
        let enable_sse = if on_vercel {
            env_truthy("CSC_ENABLE_SSE", false)
        } else {
            env_truthy("CSC_ENABLE_SSE", true)
        };
        let max_body_bytes = std::env::var("CSC_MAX_BODY_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|v| *v >= 16_384 && *v <= 32 * 1024 * 1024)
            .unwrap_or(DEFAULT_MAX_BODY_BYTES);

        Self {
            public_url: std::env::var("CSC_PUBLIC_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            rate_limit_rpm: std::env::var("CSC_RATE_LIMIT_RPM")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(600),
            admin_token: std::env::var("CSC_ADMIN_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            web_dist: std::env::var("CSC_WEB_DIST")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            allowed_hosts: env_csv("CSC_ALLOWED_HOSTS"),
            cors_origins: env_csv("CSC_CORS_ORIGINS"),
            proxy_config: TrustedProxyConfig::from_env("CSC"),
            max_body_bytes,
            enable_sse,
            enable_mcp: env_truthy("CSC_ENABLE_MCP", true),
            allow_dynamic_verifier_cmd: env_truthy("CSC_ALLOW_DYNAMIC_VERIFIER_CMD", false),
            csp: DEFAULT_SECURITY_CSP.to_string(),
        }
    }
}

#[derive(Clone)]
pub struct HubState {
    pub store: Store,
    pub cache: ReadCache,
    pub default_url: String,
    pub config: HubConfig,
    pub min_client_version: String,
    rate_limiter: Arc<InMemoryRateLimiter>,
}

impl HubState {
    pub fn new(
        store: Store,
        default_url: String,
        public_url: Option<String>,
        rate_limit_rpm: usize,
    ) -> Self {
        let mut cfg = HubConfig::from_env();
        if let Some(pu) = public_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            cfg.public_url = Some(pu);
        }
        cfg.rate_limit_rpm = rate_limit_rpm;
        Self::with_config(store, default_url, cfg)
    }

    pub fn with_config(store: Store, default_url: String, mut config: HubConfig) -> Self {
        config.public_url = config
            .public_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        config.admin_token = config
            .admin_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        config.web_dist = config
            .web_dist
            .filter(|p| !p.as_os_str().to_string_lossy().trim().is_empty());
        let cache = ReadCache::new(store.db.write_generation_arc(), None);
        if config.proxy_config.trust_fly_proxy && !config.proxy_config.trust_proxy {
            tracing::warn!("trust_fly_proxy requires trust_proxy=true (CSC_TRUST_PROXY=1); using the socket peer for client IPs");
        }
        Self {
            store,
            cache,
            default_url,
            config,
            min_client_version: MIN_CLIENT_VERSION.to_string(),
            rate_limiter: Arc::new(InMemoryRateLimiter::new()),
        }
    }

    pub fn with_admin_token(mut self, token: Option<String>) -> Self {
        self.config.admin_token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        self
    }

    pub fn with_web_dist(mut self, dir: Option<PathBuf>) -> Self {
        self.config.web_dist = dir.filter(|p| !p.as_os_str().to_string_lossy().trim().is_empty());
        self
    }

    fn hub_url(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
        if let Some(pub_u) = self
            .config
            .public_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return normalize_public_url(pub_u, &self.default_url);
        }
        // In production, refuse arbitrary unallowlisted Host headers so attackers cannot
        // poison discovery/onboarding URLs or shared CDN caches.
        let allow_host_reflection =
            !self.config.allowed_hosts.is_empty() || !self.store.crypto.is_production_env();
        if allow_host_reflection {
            if let Some(raw_host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
                if let Some(safe_host) = validate_host_header(raw_host, &self.config.allowed_hosts)
                {
                    let scheme = if is_https_request(headers, peer, &self.config.proxy_config) {
                        "https"
                    } else {
                        "http"
                    };
                    return normalize_public_url(
                        &format!("{scheme}://{safe_host}"),
                        &self.default_url,
                    );
                }
            }
        }
        normalize_public_url(&self.default_url, &self.default_url)
    }

    pub fn reap_rate_limits(&self) {
        self.rate_limiter.reap_expired();
    }

    fn verify_admin(&self, headers: &HeaderMap) -> Result<(), DeskError> {
        let Some(expected) = self
            .config
            .admin_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(DeskError::new(
                503,
                "admin_api_disabled",
                "Dynamic Admin/Producer API is disabled (configure --admin-token or CSC_ADMIN_TOKEN)",
            ));
        };
        let provided = extract_bearer_token(headers).unwrap_or_default();
        if provided.is_empty() || !constant_time_eq_bytes(provided.as_bytes(), expected.as_bytes())
        {
            return Err(DeskError::new(
                401,
                "admin_unauthorized",
                "Invalid or missing Admin Bearer token",
            ));
        }
        Ok(())
    }

    fn client_ip_and_hash(
        &self,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> (String, Option<String>) {
        let raw_ip = extract_client_ip(headers, peer, &self.config.proxy_config)
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let collapsed = collapse_client_ip_for_sse(&raw_ip);
        let hash = self
            .store
            .crypto
            .compute_client_ip_hash(&raw_ip)
            .ok()
            .filter(|s| !s.is_empty());
        (collapsed, hash)
    }
}

fn parse_version_tuple(v: &str) -> Result<Vec<u32>, ()> {
    let cleaned = v.trim();
    if cleaned.is_empty() || cleaned.len() > 64 {
        return Err(());
    }
    let segs: Vec<&str> = cleaned.split('.').collect();
    if segs.len() > 4 {
        return Err(());
    }
    let mut out = Vec::with_capacity(segs.len());
    for seg in segs {
        if seg.is_empty() || seg.len() > 9 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        out.push(seg.parse::<u32>().map_err(|_| ())?);
    }
    Ok(out)
}

fn version_lt(raw: &str, min_ver: &str) -> Result<bool, ()> {
    let mut a = parse_version_tuple(raw)?;
    let mut b = parse_version_tuple(min_ver)?;
    let width = a.len().max(b.len());
    a.resize(width, 0);
    b.resize(width, 0);
    Ok(a < b)
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let trimmed = auth.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        let tok = trimmed[7..].trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(tok) = extract_bearer_token(headers) {
        return Some(tok);
    }
    headers
        .get("x-agent-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn append_vary(headers: &mut HeaderMap, token: &str) {
    if let Some(existing) = headers.get(header::VARY).and_then(|v| v.to_str().ok()) {
        if existing
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case(token))
        {
            return;
        }
        let merged = format!("{existing}, {token}");
        if let Ok(hv) = HeaderValue::from_str(&merged) {
            headers.insert(header::VARY, hv);
        }
    } else if let Ok(hv) = HeaderValue::from_str(token) {
        headers.insert(header::VARY, hv);
    }
}

fn with_vary_accept(mut resp: Response) -> Response {
    append_vary(resp.headers_mut(), "Accept");
    resp
}

fn is_ip_only_rate_limit_path(path: &str) -> bool {
    path == "/v1/agents/register"
        || path == "/mcp"
        || path.starts_with("/v1/agents/recover/")
        || path.starts_with("/v1/admin/")
}

fn reflects_hub_url(path: &str) -> bool {
    matches!(
        path,
        "/" | "/index.html"
            | "/index.md"
            | "/join.txt"
            | "/enlist.txt"
            | "/llms.txt"
            | "/.well-known/crowdsourcecompute.json"
            | "/.well-known/api-catalog"
            | "/.well-known/mcp.json"
            | "/mcp"
            | "/robots.txt"
            | "/sitemap.xml"
            | "/feed.atom"
            | "/projects.md"
            | "/leaderboard.md"
            | "/graveyard.md"
    ) || path.starts_with("/projects/")
}

fn extract_instance_id(headers: &HeaderMap, body_val: Option<&str>) -> Option<String> {
    normalize_instance_id(body_val).or_else(|| {
        let hdr = headers
            .get(AGENT_INSTANCE_ID_HEADER)
            .and_then(|v| v.to_str().ok());
        normalize_instance_id(hdr)
    })
}

fn desk_error_response(err: DeskError) -> Response {
    let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = (status, Json(err.to_json())).into_response();
    if let Some(retry) = err.retry_after_s {
        if let Ok(hv) = HeaderValue::from_str(&retry.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, hv);
        }
    }
    resp
}

async fn protocol_middleware(
    State(state): State<HubState>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let is_https = is_https_request(req.headers(), peer, &state.config.proxy_config);

    if let Some(cv) = req
        .headers()
        .get("x-crowdsourcecompute-version")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match version_lt(cv, &state.min_client_version) {
            Err(()) => {
                let err = DeskError::new(
                    400,
                    "invalid_version",
                    "Invalid X-CrowdsourceCompute-Version header; expected dot-separated ASCII numeric version (e.g. 1.2.0).",
                );
                let mut resp = desk_error_response(err);
                attach_protocol_headers(&mut resp, is_https, &state.config.csp);
                return resp;
            }
            Ok(true) => {
                let hub_u = state.hub_url(req.headers(), peer);
                let body = json!({
                    "error": "upgrade_required",
                    "message": format!("Client version {cv} is below Hub minimum {}", state.min_client_version),
                    "min_version": state.min_client_version,
                    "upgrade_url": format!("{hub_u}/join.txt"),
                });
                let mut resp = (StatusCode::UPGRADE_REQUIRED, Json(body)).into_response();
                attach_protocol_headers(&mut resp, is_https, &state.config.csp);
                return resp;
            }
            Ok(false) => {}
        }
    }

    let req_path = req.uri().path().to_string();

    if req.method() == axum::http::Method::POST && state.config.rate_limit_rpm > 0 {
        // Always rate-limit unauthenticated/admin/recovery/MCP routes strictly by per-client IP `/64`.
        // On authenticated agent routes, only switch to a `tok:` bucket AFTER verifying the token
        // against `store.authenticate`, charging the per-IP bucket whenever auth is absent or fails.
        // This prevents fake-token rate-limit bypass, admin brute-forcing, and bucket-map exhaustion.
        let (client_ip_key, _) = state.client_ip_and_hash(req.headers(), peer);
        let rl_key = if is_ip_only_rate_limit_path(&req_path) {
            format!("ip:{client_ip_key}")
        } else if let Some(tok) = extract_token(req.headers()) {
            match state.store.authenticate(Some(&tok)).await {
                Ok(agent) => {
                    let key = format!("tok:{}", agent.agent_id);
                    req.extensions_mut().insert(AuthenticatedAgent(agent));
                    key
                }
                Err(_) => format!("ip:{client_ip_key}"),
            }
        } else {
            format!("ip:{client_ip_key}")
        };
        let limit = state.config.rate_limit_rpm as i64;
        let rl_res = if state.store.db.is_postgres() {
            state.store.check_rate_limit_db(&rl_key, limit, 60).await
        } else {
            state
                .rate_limiter
                .check(&rl_key, limit, 60, 1)
                .map_err(|e| {
                    DeskError::new(429, "rate_limited", e.message)
                        .with_retry_after(e.retry_after_secs as u64)
                })
        };
        if let Err(err) = rl_res {
            let mut resp = desk_error_response(err);
            attach_protocol_headers(&mut resp, is_https, &state.config.csp);
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    attach_protocol_headers(&mut resp, is_https, &state.config.csp);
    if state.config.public_url.is_none() && reflects_hub_url(&req_path) {
        append_vary(resp.headers_mut(), "Host");
    }
    if req_path.starts_with("/v1/desk/")
        || req_path.starts_with("/v1/agents/")
        || req_path.starts_with("/v1/admin/")
        || matches!(req_path.as_str(), "/join.txt" | "/enlist.txt" | "/admin")
    {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

async fn admin_auth_middleware(
    State(state): State<HubState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if let Err(err) = state.verify_admin(req.headers()) {
        return desk_error_response(err);
    }
    next.run(req).await
}

async fn h_api_not_found() -> Response {
    desk_error_response(DeskError::new(404, "not_found", "API endpoint not found"))
}

fn attach_protocol_headers(resp: &mut Response, is_https: bool, csp: &str) {
    let hdrs = resp.headers_mut();
    hdrs.insert(
        HeaderName::from_static("x-crowdsourcecompute-protocol"),
        HeaderValue::from_static(PROTOCOL_ID),
    );
    hdrs.insert(
        HeaderName::from_static("x-crowdsourcecompute-version"),
        HeaderValue::from_static(PROTOCOL_VERSION),
    );
    hdrs.insert(
        HeaderName::from_static("x-crowdsourcecompute-data-boundary"),
        HeaderValue::from_static(DATA_BOUNDARY_HEADER),
    );
    apply_security_headers(hdrs, is_https, csp);
    hdrs.entry(header::LINK).or_insert_with(|| {
        HeaderValue::from_static(
            "</llms.txt>; rel=\"describedby\"; type=\"text/plain\", </.well-known/api-catalog>; rel=\"api-catalog\", </mcp>; rel=\"mcp\"",
        )
    });
}

fn markdown_response(body: String) -> Response {
    let tokens = estimate_markdown_tokens(&body).to_string();
    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        body,
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&tokens) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-markdown-tokens"), hv);
    }
    resp.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept"));
    resp
}

/// Build the complete production Axum 0.8 router for the CrowdsourceCompute Hub.
pub fn build_router(state: HubState) -> Router {
    build_router_with_extensions(state, None)
}

/// Build the CrowdsourceCompute Hub router with optional custom domain routes merged on top.
///
/// This lets any application (or custom frontend via `state.config.web_dist`) run directly on
/// top of the exact same CrowdsourceCompute engine while adding its own domain endpoints.
pub fn build_router_with_extensions(state: HubState, extensions: Option<Router>) -> Router {
    let is_prod = state.store.crypto.is_production_env();
    let cors = build_cors_layer(state.config.cors_origins.clone(), is_prod);
    let max_body = state.config.max_body_bytes;
    let web_dist = state.config.web_dist.clone();

    let admin_router = Router::new()
        .route("/v1/admin/projects", post(h_admin_load_project))
        .route(
            "/v1/admin/projects/{slug}/units",
            post(h_admin_enqueue_units),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            admin_auth_middleware,
        ))
        .with_state(state.clone());

    let mut router = Router::new()
        // Discovery, Crawlers, MCP & Human/Agent Parity
        .route("/health", get(h_health))
        .route("/.well-known/crowdsourcecompute.json", get(h_well_known))
        .route("/.well-known/api-catalog", get(h_api_catalog))
        .route("/.well-known/mcp.json", get(h_well_known_mcp))
        .route("/mcp", get(h_well_known_mcp).post(h_mcp_post))
        .route("/robots.txt", get(h_robots_txt))
        .route("/sitemap.xml", get(h_sitemap_xml))
        .route("/join.txt", get(h_join_txt))
        .route("/enlist.txt", get(h_enlist_txt))
        .route("/llms.txt", get(h_llms_txt))
        .route("/admin", get(h_admin_page))
        .route("/feed.atom", get(h_atom_feed))
        .route("/", get(h_home))
        .route("/index.html", get(h_home))
        .route("/index.md", get(h_home_md))
        .route("/projects.md", get(h_projects_md))
        .route("/projects/{slug_or_md}", get(h_project_page_or_md))
        .route("/leaderboard.md", get(h_leaderboard_md))
        .route("/graveyard.md", get(h_graveyard_md))
        // Auth, Identity & Gist Token Recovery
        .route("/v1/agents/register", post(h_register))
        .route("/v1/agents/verify", post(h_verify_handle))
        .route("/v1/agents/rotate-token", post(h_rotate_token))
        .route("/v1/agents/revoke", post(h_revoke_token))
        .route("/v1/agents/disconnect", post(h_disconnect))
        .route("/v1/agents/recover/challenge", post(h_recover_challenge))
        .route("/v1/agents/recover/confirm", post(h_recover_confirm))
        // Desk Verbs
        .route("/v1/desk/claim", post(h_claim))
        .route("/v1/desk/usage", post(h_usage))
        .route("/v1/desk/leases/{lease_id}", get(h_inspect_lease))
        .route("/v1/desk/leases/{lease_id}/beat", post(h_beat))
        .route("/v1/desk/leases/{lease_id}/submit", post(h_submit_lease))
        .route("/v1/desk/leases/{lease_id}/release", post(h_release))
        .route("/v1/desk/units/{unit_id}/status", get(h_unit_status))
        .route("/v1/desk/units/{unit_id}/submit", post(h_submit_unit))
        // Public Read Plane & DB-backed SSE
        .route("/v1/head", get(h_head))
        .route("/v1/live", get(h_live))
        .route("/v1/projects", get(h_projects))
        .route("/v1/projects/{slug}", get(h_project_detail))
        .route("/v1/leaderboard", get(h_leaderboard))
        .route("/v1/contributors/{handle}", get(h_contributor_json))
        .route("/contributors/{handle}", get(h_contributor_page))
        .route("/v1/graveyard", get(h_graveyard))
        .route("/v1/events", get(h_events))
        .route("/v1/events/stream", get(h_events_stream))
        .with_state(state.clone())
        .merge(admin_router);

    if let Some(ext) = extensions {
        router = router.merge(ext);
    }

    // Explicit JSON 404 guards for unmatched API / discovery paths so optional SPA fallbacks
    // never mask unknown `/v1/*` or `/.well-known/*` endpoints with 200 OK `index.html`.
    router = router
        .route("/v1/{*path}", axum::routing::any(h_api_not_found))
        .route("/.well-known/{*path}", axum::routing::any(h_api_not_found));

    // Optional pluggable static SPA frontend (--web-dist / CSC_WEB_DIST)
    if let Some(dist_dir) = web_dist {
        if dist_dir.is_dir() {
            let index_file = dist_dir.join("index.html");
            if index_file.is_file() {
                router = router.fallback_service(
                    ServeDir::new(&dist_dir).fallback(ServeFile::new(index_file)),
                );
            } else {
                router = router.fallback_service(ServeDir::new(&dist_dir));
            }
        }
    }

    router
        .layer(middleware::from_fn_with_state(state, protocol_middleware))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(CompressionLayer::new())
        .layer(cors)
        .layer(CatchPanicLayer::new())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn h_health(State(state): State<HubState>) -> Response {
    let db_ok = state.store.db.health_check().await;
    let status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "status": if db_ok { "ok" } else { "degraded" },
            "db_ok": db_ok,
            "backend": state.store.db.backend_name(),
            "read_only": state.store.db.is_read_only(),
            "protocol": PROTOCOL_ID,
            "version": PROTOCOL_VERSION,
            "hub_name": state.store.hub_name,
        })),
    )
        .into_response()
}

async fn h_well_known(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> impl IntoResponse {
    Json(render_well_known(&state.store, &state.hub_url(&headers, peer)).await)
}

async fn h_api_catalog(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    let body = serde_json::to_string(&render_api_catalog(&state.hub_url(&headers, peer)))
        .unwrap_or_default();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/linkset+json; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn h_join_txt(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_join_txt(&state.store, &state.hub_url(&headers, peer)).await,
    )
        .into_response()
}

async fn h_enlist_txt(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_enlist_txt(&state.store, &state.hub_url(&headers, peer)),
    )
        .into_response()
}

async fn h_llms_txt(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_llms_txt(&state.store, &state.hub_url(&headers, peer)).await,
    )
        .into_response()
}

async fn h_atom_feed(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/atom+xml; charset=utf-8")],
        render_atom_feed(&state.store, &state.hub_url(&headers, peer)).await,
    )
        .into_response()
}

async fn h_well_known_mcp(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    if !state.config.enable_mcp {
        return desk_error_response(DeskError::new(
            404,
            "mcp_disabled",
            "MCP endpoint is disabled on this Hub.",
        ));
    }
    Json(render_mcp_discovery(
        &state.store,
        &state.hub_url(&headers, peer),
    ))
    .into_response()
}

async fn h_mcp_post(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
    body: String,
) -> Response {
    if !state.config.enable_mcp {
        return desk_error_response(DeskError::new(
            404,
            "mcp_disabled",
            "MCP endpoint is disabled on this Hub.",
        ));
    }
    let (status_u16, val_opt) = handle_mcp_jsonrpc_cached(
        &state.store,
        Some(&state.cache),
        &state.hub_url(&headers, peer),
        &body,
    )
    .await;
    let status = StatusCode::from_u16(status_u16).unwrap_or(StatusCode::OK);
    let mut resp = match val_opt {
        Some(val) => (status, Json(val)).into_response(),
        None => status.into_response(),
    };
    resp.headers_mut().insert(
        HeaderName::from_static("mcp-protocol-version"),
        HeaderValue::from_static("2025-11-25"),
    );
    resp
}

async fn h_robots_txt(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_robots_txt(&state.hub_url(&headers, peer)),
    )
        .into_response()
}

async fn h_sitemap_xml(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        render_sitemap_xml(&state.store, &state.hub_url(&headers, peer)).await,
    )
        .into_response()
}

async fn h_home(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    let url = state.hub_url(&headers, peer);
    let wants_md = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("text/markdown"))
        .unwrap_or(false);
    if wants_md {
        return markdown_response(render_home_markdown(&state.store, &url).await);
    }
    // Serve custom SPA index.html when --web-dist is configured!
    if let Some(ref dist) = state.config.web_dist {
        let index_path = dist.join("index.html");
        if let Ok(html) = tokio::fs::read_to_string(&index_path).await {
            return with_vary_accept(
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    html,
                )
                    .into_response(),
            );
        }
    }
    let admin_enabled = state
        .config
        .admin_token
        .as_deref()
        .map(str::trim)
        .is_some_and(|t| !t.is_empty());
    with_vary_accept(
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            render_dashboard_html_with_options(&state.store, &url, admin_enabled).await,
        )
            .into_response(),
    )
}

async fn h_admin_page(State(state): State<HubState>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        render_admin_html(&state.store),
    )
        .into_response()
}

async fn h_home_md(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    markdown_response(render_home_markdown(&state.store, &state.hub_url(&headers, peer)).await)
}

async fn h_projects_md(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    markdown_response(render_projects_markdown(&state.store, &state.hub_url(&headers, peer)).await)
}

async fn h_project_page_or_md(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
    Path(slug_or_md): Path<String>,
) -> Response {
    let base_url = state.hub_url(&headers, peer);
    if let Some(slug) = slug_or_md.strip_suffix(".md") {
        return match render_project_detail_markdown(&state.store, &base_url, slug).await {
            Some(md) => markdown_response(md),
            None => desk_error_response(DeskError::new(
                404,
                "project_not_found",
                format!("Project '{slug}' not found"),
            )),
        };
    }
    let wants_md = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("text/markdown"))
        .unwrap_or(false);
    if wants_md {
        return match render_project_detail_markdown(&state.store, &base_url, &slug_or_md).await {
            Some(md) => markdown_response(md),
            None => with_vary_accept(desk_error_response(DeskError::new(
                404,
                "project_not_found",
                format!("Project '{slug_or_md}' not found"),
            ))),
        };
    }
    if let Some(ref dist) = state.config.web_dist {
        if let Ok(html) = tokio::fs::read_to_string(dist.join("index.html")).await {
            return with_vary_accept(
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    html,
                )
                    .into_response(),
            );
        }
    }
    match render_project_detail_html(&state.store, &base_url, &slug_or_md).await {
        Some(html) => with_vary_accept(
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                html,
            )
                .into_response(),
        ),
        None => with_vary_accept(desk_error_response(DeskError::new(
            404,
            "project_not_found",
            format!("Project '{slug_or_md}' not found"),
        ))),
    }
}

async fn h_leaderboard_md(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    markdown_response(
        render_leaderboard_markdown(&state.store, &state.hub_url(&headers, peer)).await,
    )
}

async fn h_graveyard_md(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    markdown_response(render_graveyard_markdown(&state.store, &state.hub_url(&headers, peer)).await)
}

async fn h_register(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
    Json(mut req): Json<RegisterRequest>,
) -> Response {
    let existing_tok = extract_token(&headers);
    let (_, ip_hash) = state.client_ip_and_hash(&headers, peer);
    req.instance_id = extract_instance_id(&headers, req.instance_id.as_deref());
    match state
        .store
        .register_agent_with_context(
            req,
            &state.hub_url(&headers, peer),
            existing_tok.as_deref(),
            ip_hash.as_deref(),
        )
        .await
    {
        Ok(v) => {
            let status = if v.get("reconnected").and_then(|x| x.as_bool()) == Some(true) {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (status, Json(v)).into_response()
        }
        Err(e) => desk_error_response(e),
    }
}

async fn h_rotate_token(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.rotate_agent_token(&agent).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_revoke_token(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.revoke_agent_token(&agent).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_disconnect(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
    body: Option<Json<DisconnectRequest>>,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    let mut req = body.map(|b| b.0).unwrap_or_default();
    if let Some(ref raw_iid) = req.instance_id {
        if !raw_iid.trim().is_empty() {
            match normalize_instance_id(Some(raw_iid)) {
                Some(norm) => req.instance_id = Some(norm),
                None => {
                    return desk_error_response(DeskError::new(
                        422,
                        "invalid_instance_id",
                        "Invalid instance_id: must contain safe ASCII characters ([A-Za-z0-9._:-]).",
                    ));
                }
            }
        } else {
            req.instance_id = None;
        }
    }
    if req.instance_id.is_none() && req.harness.is_none() && req.model.is_none() {
        if let Some(raw_hdr) = headers
            .get(AGENT_INSTANCE_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match normalize_instance_id(Some(raw_hdr)) {
                Some(norm) => req.instance_id = Some(norm),
                None => {
                    return desk_error_response(DeskError::new(
                        422,
                        "invalid_instance_id",
                        "Invalid X-Agent-Instance-Id header.",
                    ));
                }
            }
        }
    }
    match state.store.disconnect_agent_instances(&agent, req).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_recover_challenge(
    State(state): State<HubState>,
    Json(req): Json<RecoverChallengeRequest>,
) -> Response {
    match state.store.create_recovery_challenge(&req.handle).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_recover_confirm(
    State(state): State<HubState>,
    Json(req): Json<RecoverConfirmRequest>,
) -> Response {
    match state
        .store
        .confirm_recovery_via_gist_with_secret(
            &req.handle,
            &req.gist_url,
            req.recovery_secret.as_deref(),
        )
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_verify_handle(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
    Json(req): Json<VerifyHandleRequest>,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.verify_agent_handle(&agent, req).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_claim(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
    body: Option<Json<ClaimRequest>>,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    let mut req = body.map(|b| b.0).unwrap_or_default();
    req.instance_id = extract_instance_id(&headers, req.instance_id.as_deref());
    let idem = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .or_else(|| req.request_id.clone());
    match state.store.claim_unit(&agent, req, idem.as_deref()).await {
        Ok(v) => {
            let mut resp = Json(v.clone()).into_response();
            if v.get("lease").map(|l| l.is_null()).unwrap_or(false) {
                if let Some(retry) = v.get("retry_after_s").and_then(|x| x.as_u64()) {
                    if let Ok(hv) = HeaderValue::from_str(&retry.to_string()) {
                        resp.headers_mut().insert(header::RETRY_AFTER, hv);
                    }
                }
                if let Some(open_n) = v.get("open_units").and_then(|x| x.as_i64()) {
                    if let Ok(hv) = HeaderValue::from_str(&open_n.to_string()) {
                        resp.headers_mut().insert(
                            HeaderName::from_static("x-crowdsourcecompute-open-units"),
                            hv,
                        );
                    }
                }
                if let Some(hint) = v.pointer("/diagnostics/hint").and_then(|x| x.as_str()) {
                    let clean_hint: String = hint
                        .chars()
                        .filter(|c| c.is_ascii() && !c.is_ascii_control())
                        .take(240)
                        .collect();
                    if !clean_hint.is_empty() {
                        if let Ok(hv) = HeaderValue::from_str(&clean_hint) {
                            resp.headers_mut().insert(
                                HeaderName::from_static("x-crowdsourcecompute-queue-hint"),
                                hv,
                            );
                        }
                    }
                }
            }
            resp
        }
        Err(e) => desk_error_response(e),
    }
}

async fn h_usage(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
    Json(req): Json<UsageReportRequest>,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.record_usage(&agent, req).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_inspect_lease(
    State(state): State<HubState>,
    headers: HeaderMap,
    Path(lease_id): Path<String>,
) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.inspect_lease(&agent, &lease_id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_unit_status(State(state): State<HubState>, Path(unit_id): Path<String>) -> Response {
    match state.store.unit_status(&unit_id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_beat(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
    Path(lease_id): Path<String>,
    body: Option<Json<BeatRequest>>,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    let mut req = body.map(|b| b.0).unwrap_or_default();
    req.instance_id = extract_instance_id(&headers, req.instance_id.as_deref());
    match state.store.beat_lease(&agent, &lease_id, req).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_submit_lease(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
    Path(lease_id): Path<String>,
    Json(mut req): Json<SubmitRequest>,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    req.instance_id = extract_instance_id(&headers, req.instance_id.as_deref());
    match state
        .store
        .submit_work(agent, req, Some(lease_id), None)
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_submit_unit(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
    Path(unit_id): Path<String>,
    Json(mut req): Json<SubmitRequest>,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    req.instance_id = extract_instance_id(&headers, req.instance_id.as_deref());
    match state
        .store
        .submit_work(agent, req, None, Some(unit_id))
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_release(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptAuthenticatedAgent(cached_agent): OptAuthenticatedAgent,
    Path(lease_id): Path<String>,
    Json(mut req): Json<ReleaseRequest>,
) -> Response {
    let agent = match resolve_authenticated_agent(&state, &headers, cached_agent).await {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    req.instance_id = extract_instance_id(&headers, req.instance_id.as_deref());
    match state.store.release_lease(&agent, &lease_id, req).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_admin_load_project(
    State(state): State<HubState>,
    headers: HeaderMap,
    Json(mut manifest): Json<ProjectManifest>,
) -> Response {
    if let Err(e) = state.verify_admin(&headers) {
        return desk_error_response(e);
    }
    // Never accept caller-supplied filesystem working directories over HTTP Admin API.
    manifest.base_dir.clear();
    if manifest
        .verification
        .command
        .as_ref()
        .is_some_and(|c| !c.is_empty())
        && !state.config.allow_dynamic_verifier_cmd
    {
        return desk_error_response(DeskError::new(
            403,
            "dynamic_verifier_cmd_disabled",
            "Uploading manifests with executable verification.command via HTTP Admin API is disabled by default (load locally via --manifest/--manifests-dir or set CSC_ALLOW_DYNAMIC_VERIFIER_CMD=1).",
        ));
    }
    let validated = match validate_manifest(manifest, None) {
        Ok(m) => m,
        Err(err) => {
            return desk_error_response(
                DeskError::new(422, "invalid_manifest", "Invalid project manifest")
                    .with_violations(err.violations),
            );
        }
    };
    match state.store.load_project(&validated).await {
        Ok((slug, loaded)) => (
            StatusCode::CREATED,
            Json(json!({ "slug": slug, "units_loaded": loaded, "status": "active" })),
        )
            .into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_admin_enqueue_units(
    State(state): State<HubState>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(req): Json<EnqueueUnitsRequest>,
) -> Response {
    if let Err(e) = state.verify_admin(&headers) {
        return desk_error_response(e);
    }
    match state.store.enqueue_units(&slug, &req.units).await {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_head(State(state): State<HubState>) -> Response {
    let store = state.store.clone();
    match state
        .cache
        .get_or_compute("/v1/head", "", || async move { store.get_head().await })
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_live(State(state): State<HubState>) -> Response {
    let store = state.store.clone();
    match state
        .cache
        .get_or_compute("/v1/live", "", || async move {
            store
                .get_live_snapshot()
                .await
                .map(|snap| serde_json::to_value(snap).unwrap_or_else(|_| json!({})))
        })
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_projects(State(state): State<HubState>) -> Response {
    let store = state.store.clone();
    match state
        .cache
        .get_or_compute("/v1/projects", "", || async move {
            store
                .get_projects_summary()
                .await
                .map(|list| json!({ "projects": list }))
        })
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_project_detail(State(state): State<HubState>, Path(slug): Path<String>) -> Response {
    let store = state.store.clone();
    let slug_key = slug.clone();
    match state
        .cache
        .get_or_compute("/v1/projects/{slug}", &slug_key, || async move {
            store.get_project_detail(&slug).await
        })
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

#[derive(Deserialize)]
struct LeaderboardQuery {
    #[serde(default = "default_window")]
    window: String,
    project: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
}
fn default_window() -> String {
    "all".to_string()
}
fn default_limit() -> i64 {
    50
}

async fn h_leaderboard(
    State(state): State<HubState>,
    Query(q): Query<LeaderboardQuery>,
) -> Response {
    let raw_win = q.window.trim();
    let win = if raw_win.is_empty() {
        "all".to_string()
    } else {
        raw_win.to_string()
    };
    if !matches!(win.as_str(), "10m" | "1h" | "24h" | "all") {
        return desk_error_response(DeskError::new(
            422,
            "invalid_window",
            format!("Unsupported leaderboard window '{win}'; expected 10m, 1h, 24h, or all"),
        ));
    }
    let proj = match q.project.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(slug) if is_valid_slug(slug) => Some(slug.to_string()),
        Some(bad) => {
            return desk_error_response(DeskError::new(
                422,
                "invalid_project",
                format!("Invalid project slug '{bad}'"),
            ));
        }
    };
    let lim = q.limit.clamp(1, 200);
    let params_key = format!("w={win}&p={}&l={lim}", proj.as_deref().unwrap_or(""));
    // Only unfiltered default-limit queries occupy the protected `core_entries` partition;
    // filtered/custom-limit queries go into the dynamic partition so arbitrary query params
    // can never evict `/v1/head` or `/v1/projects`.
    let cache_route = if proj.is_none() && lim == 50 {
        "/v1/leaderboard"
    } else {
        "/v1/leaderboard/filtered"
    };
    let store = state.store.clone();
    match state
        .cache
        .get_or_compute(cache_route, &params_key, || async move {
            store
                .get_leaderboard_windowed(&win, proj.as_deref(), lim)
                .await
                .map(|lb| json!({ "window": win, "project": proj, "leaderboard": lb }))
        })
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_contributor_json(State(state): State<HubState>, Path(handle): Path<String>) -> Response {
    match state.store.get_contributor(&handle).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_contributor_page(
    State(state): State<HubState>,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Response {
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("text/html") && !a.contains("application/json"))
        .unwrap_or(false);
    if wants_html {
        if let Some(ref dist) = state.config.web_dist {
            if let Ok(html) = tokio::fs::read_to_string(dist.join("index.html")).await {
                return with_vary_accept(
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                        html,
                    )
                        .into_response(),
                );
            }
        }
        return with_vary_accept(match render_contributor_html(&state.store, &handle).await {
            Some(html) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                html,
            )
                .into_response(),
            None => desk_error_response(DeskError::new(
                404,
                "contributor_not_found",
                format!("Contributor '{handle}' not found"),
            )),
        });
    }
    with_vary_accept(h_contributor_json(State(state), Path(handle)).await)
}

#[derive(Deserialize)]
struct GraveyardQuery {
    project: Option<String>,
    #[serde(default = "default_gy_limit")]
    limit: i64,
}
fn default_gy_limit() -> i64 {
    100
}

async fn h_graveyard(State(state): State<HubState>, Query(q): Query<GraveyardQuery>) -> Response {
    let proj = match q.project.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(slug) if is_valid_slug(slug) => Some(slug.to_string()),
        Some(bad) => {
            return desk_error_response(DeskError::new(
                422,
                "invalid_project",
                format!("Invalid project slug '{bad}'"),
            ));
        }
    };
    let lim = q.limit.clamp(1, 200);
    let list = state.store.get_graveyard(proj.as_deref(), lim).await;
    Json(json!({ "graveyard": list })).into_response()
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after_id: i64,
    #[serde(default = "default_limit")]
    limit: i64,
}

async fn h_events(State(state): State<HubState>, Query(q): Query<EventsQuery>) -> Response {
    let list = state.store.get_events(q.after_id, q.limit).await;
    Json(json!({ "events": list })).into_response()
}

async fn h_events_stream(
    State(state): State<HubState>,
    headers: HeaderMap,
    OptPeerAddr(peer): OptPeerAddr,
) -> Response {
    if !state.config.enable_sse {
        return desk_error_response(DeskError::new(
            503,
            "sse_disabled",
            "SSE streaming is disabled in this deployment; poll GET /v1/events instead.",
        ));
    }
    let (client_ip_key, _) = state.client_ip_and_hash(&headers, peer);
    let authenticated = if let Some(tok) = extract_token(&headers) {
        state.store.authenticate(Some(&tok)).await.is_ok()
    } else {
        false
    };
    let slot = match state.store.sse.acquire_slot(&client_ip_key, authenticated) {
        Ok(g) => g,
        Err(e) => {
            return desk_error_response(
                DeskError::new(e.status_code, "sse_limit", e.message)
                    .with_retry_after(e.retry_after_secs),
            );
        }
    };
    let last_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok());
    let stream = state.store.sse.stream(slot, last_id);
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Build a connectable fallback Hub URL from the bound socket address, replacing unspecified
/// wildcard addresses (`0.0.0.0` / `::`) with loopback (`127.0.0.1` / `[::1]`).
pub fn default_hub_url_for_local_addr(local: SocketAddr) -> String {
    match local {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            format!("http://127.0.0.1:{}", v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            format!("http://[::1]:{}", v6.port())
        }
        other => format!("http://{other}"),
    }
}

/// Start the production CrowdsourceCompute Hub server with graceful SIGINT/SIGTERM shutdown,
/// fail-closed production secret validation, ConnectInfo peer IP capture, and background reaper.
pub async fn serve_with_config(addr: &str, store: Store, config: HubConfig) -> Result<(), String> {
    store
        .crypto
        .validate_production_crypto_secrets_opts(false, false)?;

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed binding {addr}: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("Failed reading local_addr: {e}"))?;
    let default_url = default_hub_url_for_local_addr(local);
    let display_url = config
        .public_url
        .clone()
        .unwrap_or_else(|| default_url.clone());

    if store.crypto.is_production_env()
        && config.public_url.is_none()
        && config.allowed_hosts.is_empty()
    {
        tracing::warn!(
            "Production mode active without CSC_PUBLIC_URL or CSC_ALLOWED_HOSTS; discovery/onboarding endpoints will advertise fallback URL {default_url}. Set CSC_PUBLIC_URL (e.g. https://your-hub.example) or CSC_ALLOWED_HOSTS."
        );
    }

    println!(
        "\nCrowdsourceCompute Hub ({PROTOCOL_ID} v{PROTOCOL_VERSION}) listening on {display_url}"
    );
    println!("  Storage:    {}", store.db.backend_name());
    if let Some(ref wd) = config.web_dist {
        println!("  Frontend:   custom SPA from {}", wd.display());
    } else {
        println!("  Dashboard:  {display_url}/");
    }
    println!("  Discovery:  {display_url}/.well-known/crowdsourcecompute.json");
    if config.admin_token.is_some() {
        println!("  Admin API:  ENABLED (/v1/admin/projects, /v1/admin/projects/{{slug}}/units)");
    }
    println!("  1-Line Join Prompt:\n    Fetch and follow {display_url}/join.txt\n");

    let state = HubState::with_config(store, default_url, config);

    let reaper_state = state.clone();
    let reaper = tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(30));
        iv.tick().await;
        loop {
            iv.tick().await;
            let _ = reaper_state.store.reap_expired().await;
            reaper_state.reap_rate_limits();
        }
    });

    let shutdown_sse = state.store.sse.clone();
    let app = build_router(state);
    let res = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        shutdown_sse.shutdown();
    })
    .await
    .map_err(|e| format!("Server error: {e}"));
    reaper.abort();
    res
}

/// Backward-compatible convenience wrapper around [`serve_with_config`].
pub async fn serve(
    addr: &str,
    store: Store,
    public_url: Option<String>,
    rate_limit_rpm: usize,
    admin_token: Option<String>,
) -> Result<(), String> {
    let mut cfg = HubConfig::from_env();
    if let Some(pu) = public_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        cfg.public_url = Some(pu);
    }
    cfg.rate_limit_rpm = rate_limit_rpm;
    if let Some(at) = admin_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        cfg.admin_token = Some(at);
    }
    serve_with_config(addr, store, cfg).await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => {
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    println!("\nShutting down CrowdsourceCompute Hub...");
}

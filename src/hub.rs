//! High-concurrency Axum async HTTP/1.1 + HTTP/2 Hub Server for CrowdsourceCompute v1.1.

use crate::manifest::validate_manifest;
use crate::models::{
    compute_salted_ip_hash, BeatRequest, ClaimRequest, EnqueueUnitsRequest, ProjectManifest,
    RegisterRequest, ReleaseRequest, SubmitRequest, UsageReportRequest, VerifyHandleRequest,
};
use crate::store::{DeskError, Store};
use crate::templates::{
    estimate_markdown_tokens, handle_mcp_jsonrpc, render_admin_html, render_api_catalog,
    render_atom_feed, render_dashboard_html, render_enlist_txt, render_graveyard_markdown,
    render_home_markdown, render_join_txt, render_leaderboard_markdown, render_llms_txt,
    render_mcp_discovery, render_project_detail_markdown, render_projects_markdown,
    render_robots_txt, render_sitemap_xml, render_well_known,
};
use crate::{DATA_BOUNDARY_HEADER, MIN_CLIENT_VERSION, PROTOCOL_ID, PROTOCOL_VERSION};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::{self, Stream, StreamExt};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_stream::wrappers::BroadcastStream;
use tower_http::cors::{Any, CorsLayer};

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
pub struct HubState {
    pub store: Store,
    pub public_url: Option<String>,
    pub default_url: String,
    pub rate_limit_rpm: usize,
    pub min_client_version: String,
    pub admin_token: Option<String>,
    rl_buckets: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
}

impl HubState {
    pub fn new(
        store: Store,
        default_url: String,
        public_url: Option<String>,
        rate_limit_rpm: usize,
    ) -> Self {
        Self {
            store,
            public_url,
            default_url,
            rate_limit_rpm,
            min_client_version: MIN_CLIENT_VERSION.to_string(),
            admin_token: None,
            rl_buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_admin_token(mut self, token: Option<String>) -> Self {
        self.admin_token = token.filter(|t| !t.trim().is_empty());
        self
    }

    fn hub_url(&self, headers: &HeaderMap) -> String {
        if let Some(ref pub_u) = self.public_url {
            return pub_u.trim_end_matches('/').to_string();
        }
        if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
            let scheme = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("http");
            return format!("{scheme}://{host}");
        }
        self.default_url.clone()
    }

    fn check_rate_limit(&self, key: &str) -> Option<u64> {
        if self.rate_limit_rpm == 0 {
            return None;
        }
        let now = Instant::now();
        let mut guard = self.rl_buckets.lock().unwrap();
        let hits = guard.entry(key.to_string()).or_default();
        hits.retain(|t| now.duration_since(*t).as_secs_f64() < 60.0);
        if hits.len() >= self.rate_limit_rpm {
            let oldest = hits[0];
            let wait = (60.0 - now.duration_since(oldest).as_secs_f64())
                .ceil()
                .max(1.0) as u64;
            return Some(wait);
        }
        hits.push(now);
        None
    }

    /// Prune empty/expired buckets so rate-limiter memory remains strictly bounded over months.
    pub fn reap_rate_limits(&self) {
        let now = Instant::now();
        let mut guard = self.rl_buckets.lock().unwrap();
        guard.retain(|_, hits| {
            hits.retain(|t| now.duration_since(*t).as_secs_f64() < 60.0);
            !hits.is_empty()
        });
    }

    fn verify_admin(&self, headers: &HeaderMap) -> Result<(), DeskError> {
        let Some(ref expected) = self.admin_token else {
            return Err(DeskError::new(
                503,
                "admin_api_disabled",
                "Dynamic Admin/Producer API is disabled (configure --admin-token or CSC_ADMIN_TOKEN)",
            ));
        };
        let provided = extract_token(headers).unwrap_or_default();
        if provided.is_empty() || !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return Err(DeskError::new(
                401,
                "admin_unauthorized",
                "Invalid or missing Admin Bearer token",
            ));
        }
        Ok(())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_version_tuple(v: &str) -> Vec<u32> {
    v.trim()
        .split('.')
        .map(|part| {
            part.chars()
                .filter(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .unwrap_or(0)
        })
        .collect()
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if auth.len() >= 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            return Some(auth[7..].trim().to_string());
        }
    }
    headers
        .get("x-agent-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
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
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if let Some(cv) = req
        .headers()
        .get("x-crowdsourcecompute-version")
        .and_then(|v| v.to_str().ok())
    {
        if parse_version_tuple(cv) < parse_version_tuple(&state.min_client_version) {
            let hub_u = state.hub_url(req.headers());
            let body = json!({
                "error": "upgrade_required",
                "message": format!("Client version {cv} is below Hub minimum {}", state.min_client_version),
                "min_version": state.min_client_version,
                "upgrade_url": format!("{hub_u}/join.txt"),
            });
            let mut resp = (StatusCode::UPGRADE_REQUIRED, Json(body)).into_response();
            attach_protocol_headers(&mut resp);
            return resp;
        }
    }

    if req.method() == axum::http::Method::POST {
        let rl_key = extract_token(req.headers()).unwrap_or_else(|| "anon".to_string());
        if let Some(wait) = state.check_rate_limit(&rl_key) {
            let err = DeskError::new(
                429,
                "rate_limited",
                "Too many requests; honor Retry-After and try again.",
            )
            .with_retry_after(wait);
            let mut resp = desk_error_response(err);
            attach_protocol_headers(&mut resp);
            return resp;
        }
    }

    let req_path = req.uri().path().to_string();
    let mut resp = next.run(req).await;
    attach_protocol_headers(&mut resp);
    if req_path.starts_with("/v1/desk/") || req_path.starts_with("/v1/agents/") {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

fn attach_protocol_headers(resp: &mut Response) {
    let hdrs = resp.headers_mut();
    hdrs.insert(
        HeaderName::from_static("x-crowdsourcecompute-protocol"),
        HeaderValue::from_static(PROTOCOL_ID),
    );
    hdrs.insert(
        HeaderName::from_static("x-crowdsourcecompute-data-boundary"),
        HeaderValue::from_static(DATA_BOUNDARY_HEADER),
    );
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    hdrs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    hdrs.entry(header::LINK).or_insert_with(|| {
        HeaderValue::from_static(
            "</llms.txt>; rel=\"describedby\"; type=\"text/plain\", </.well-known/api-catalog>; rel=\"api-catalog\", </mcp>; rel=\"mcp\"",
        )
    });
}

fn extract_client_ip_hash(headers: &HeaderMap) -> Option<String> {
    let trust_proxy = std::env::var("CSC_TRUST_PROXY")
        .map(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let raw_ip = if trust_proxy {
        headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(',').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    } else {
        None
    };
    raw_ip.map(|ip| {
        let secret = std::env::var("CSC_IP_HASH_SECRET").unwrap_or_default();
        compute_salted_ip_hash(ip, &secret)
    })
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

pub fn build_router(state: HubState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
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
        .route("/projects/:slug_md", get(h_project_detail_md))
        .route("/leaderboard.md", get(h_leaderboard_md))
        .route("/graveyard.md", get(h_graveyard_md))
        // Auth & Identity
        .route("/v1/agents/register", post(h_register))
        .route("/v1/agents/verify", post(h_verify_handle))
        .route("/v1/agents/rotate-token", post(h_rotate_token))
        .route("/v1/agents/revoke", post(h_revoke_token))
        // Desk Verbs
        .route("/v1/desk/claim", post(h_claim))
        .route("/v1/desk/usage", post(h_usage))
        .route("/v1/desk/leases/:lease_id", get(h_inspect_lease))
        .route("/v1/desk/leases/:lease_id/beat", post(h_beat))
        .route("/v1/desk/leases/:lease_id/submit", post(h_submit_lease))
        .route("/v1/desk/leases/:lease_id/release", post(h_release))
        .route("/v1/desk/units/:unit_id/status", get(h_unit_status))
        .route("/v1/desk/units/:unit_id/submit", post(h_submit_unit))
        // Dynamic Admin / Producer API
        .route("/v1/admin/projects", post(h_admin_load_project))
        .route(
            "/v1/admin/projects/:slug/units",
            post(h_admin_enqueue_units),
        )
        // Public Read Plane & SSE
        .route("/v1/head", get(h_head))
        .route("/v1/projects", get(h_projects))
        .route("/v1/projects/:slug", get(h_project_detail))
        .route("/v1/leaderboard", get(h_leaderboard))
        .route("/v1/contributors/:handle", get(h_contributor))
        .route("/contributors/:handle", get(h_contributor))
        .route("/v1/graveyard", get(h_graveyard))
        .route("/v1/events", get(h_events))
        .route("/v1/events/stream", get(h_events_stream))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            protocol_middleware,
        ))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(cors)
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn h_health(State(state): State<HubState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "protocol": PROTOCOL_ID,
        "version": PROTOCOL_VERSION,
        "hub_name": state.store.hub_name,
    }))
}

async fn h_admin_page(State(state): State<HubState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        render_admin_html(&state.store),
    )
        .into_response()
}

async fn h_well_known(State(state): State<HubState>, headers: HeaderMap) -> impl IntoResponse {
    Json(render_well_known(&state.store, &state.hub_url(&headers)))
}

async fn h_api_catalog(State(state): State<HubState>, headers: HeaderMap) -> Response {
    let body =
        serde_json::to_string(&render_api_catalog(&state.hub_url(&headers))).unwrap_or_default();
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

async fn h_join_txt(State(state): State<HubState>, headers: HeaderMap) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_join_txt(&state.store, &state.hub_url(&headers)),
    )
        .into_response()
}

async fn h_enlist_txt(State(state): State<HubState>, headers: HeaderMap) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_enlist_txt(&state.store, &state.hub_url(&headers)),
    )
        .into_response()
}

async fn h_llms_txt(State(state): State<HubState>, headers: HeaderMap) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_llms_txt(&state.store, &state.hub_url(&headers)),
    )
        .into_response()
}

async fn h_atom_feed(State(state): State<HubState>, headers: HeaderMap) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/atom+xml; charset=utf-8")],
        render_atom_feed(&state.store, &state.hub_url(&headers)),
    )
        .into_response()
}

async fn h_well_known_mcp(State(state): State<HubState>, headers: HeaderMap) -> Response {
    Json(render_mcp_discovery(&state.store, &state.hub_url(&headers))).into_response()
}

async fn h_mcp_post(State(state): State<HubState>, headers: HeaderMap, body: String) -> Response {
    let (status_u16, val) = handle_mcp_jsonrpc(&state.store, &state.hub_url(&headers), &body);
    let status = StatusCode::from_u16(status_u16).unwrap_or(StatusCode::OK);
    let mut resp = (status, Json(val)).into_response();
    resp.headers_mut().insert(
        HeaderName::from_static("mcp-protocol-version"),
        HeaderValue::from_static("2025-11-25"),
    );
    resp
}

async fn h_robots_txt(State(state): State<HubState>, headers: HeaderMap) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_robots_txt(&state.hub_url(&headers)),
    )
        .into_response()
}

async fn h_sitemap_xml(State(state): State<HubState>, headers: HeaderMap) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        render_sitemap_xml(&state.store, &state.hub_url(&headers)),
    )
        .into_response()
}

async fn h_home(State(state): State<HubState>, headers: HeaderMap) -> Response {
    let url = state.hub_url(&headers);
    let wants_md = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("text/markdown"))
        .unwrap_or(false);
    if wants_md {
        markdown_response(render_home_markdown(&state.store, &url))
    } else {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            render_dashboard_html(&state.store, &url),
        )
            .into_response()
    }
}

async fn h_home_md(State(state): State<HubState>, headers: HeaderMap) -> Response {
    markdown_response(render_home_markdown(&state.store, &state.hub_url(&headers)))
}

async fn h_projects_md(State(state): State<HubState>, headers: HeaderMap) -> Response {
    markdown_response(render_projects_markdown(
        &state.store,
        &state.hub_url(&headers),
    ))
}

async fn h_project_detail_md(
    State(state): State<HubState>,
    headers: HeaderMap,
    Path(slug_md): Path<String>,
) -> Response {
    let Some(slug) = slug_md.strip_suffix(".md") else {
        return desk_error_response(DeskError::new(
            404,
            "not_found",
            "Use /projects/<slug>.md for Markdown or /v1/projects/<slug> for JSON",
        ));
    };
    match render_project_detail_markdown(&state.store, &state.hub_url(&headers), slug) {
        Some(md) => markdown_response(md),
        None => desk_error_response(DeskError::new(
            404,
            "project_not_found",
            format!("Project '{slug}' not found"),
        )),
    }
}

async fn h_leaderboard_md(State(state): State<HubState>, headers: HeaderMap) -> Response {
    markdown_response(render_leaderboard_markdown(
        &state.store,
        &state.hub_url(&headers),
    ))
}

async fn h_graveyard_md(State(state): State<HubState>, headers: HeaderMap) -> Response {
    markdown_response(render_graveyard_markdown(
        &state.store,
        &state.hub_url(&headers),
    ))
}

async fn h_register(
    State(state): State<HubState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let existing_tok = extract_token(&headers);
    let ip_hash = extract_client_ip_hash(&headers);
    match state.store.register_agent_with_context(
        req,
        &state.hub_url(&headers),
        existing_tok.as_deref(),
        ip_hash.as_deref(),
    ) {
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

async fn h_rotate_token(State(state): State<HubState>, headers: HeaderMap) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.rotate_agent_token(&agent) {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_revoke_token(State(state): State<HubState>, headers: HeaderMap) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.revoke_agent_token(&agent) {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_verify_handle(
    State(state): State<HubState>,
    headers: HeaderMap,
    Json(req): Json<VerifyHandleRequest>,
) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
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
    body: Option<Json<ClaimRequest>>,
) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    let req = body.map(|b| b.0).unwrap_or_default();
    let idem = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .or_else(|| req.request_id.clone());
    match state.store.claim_unit(&agent, req, idem.as_deref()) {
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
            }
            resp
        }
        Err(e) => desk_error_response(e),
    }
}

async fn h_usage(
    State(state): State<HubState>,
    headers: HeaderMap,
    Json(req): Json<UsageReportRequest>,
) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.record_usage(&agent, req) {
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
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.inspect_lease(&agent, &lease_id) {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_unit_status(State(state): State<HubState>, Path(unit_id): Path<String>) -> Response {
    match state.store.unit_status(&unit_id) {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_beat(
    State(state): State<HubState>,
    headers: HeaderMap,
    Path(lease_id): Path<String>,
    body: Option<Json<BeatRequest>>,
) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state
        .store
        .beat_lease(&agent, &lease_id, body.map(|b| b.0).unwrap_or_default())
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_submit_lease(
    State(state): State<HubState>,
    headers: HeaderMap,
    Path(lease_id): Path<String>,
    Json(req): Json<SubmitRequest>,
) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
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
    Path(unit_id): Path<String>,
    Json(req): Json<SubmitRequest>,
) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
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
    Path(lease_id): Path<String>,
    Json(req): Json<ReleaseRequest>,
) -> Response {
    let tok = extract_token(&headers);
    let agent = match state.store.authenticate(tok.as_deref()) {
        Ok(a) => a,
        Err(e) => return desk_error_response(e),
    };
    match state.store.release_lease(&agent, &lease_id, req) {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

// Dynamic Admin / Producer API Handlers
async fn h_admin_load_project(
    State(state): State<HubState>,
    headers: HeaderMap,
    Json(manifest): Json<ProjectManifest>,
) -> Response {
    if let Err(e) = state.verify_admin(&headers) {
        return desk_error_response(e);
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
    match state.store.load_project(&validated) {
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
    match state.store.enqueue_units(&slug, &req.units) {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_head(State(state): State<HubState>) -> Response {
    match state.store.get_head() {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_projects(State(state): State<HubState>) -> Response {
    match state.store.get_projects_summary() {
        Ok(list) => Json(json!({ "projects": list })).into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_project_detail(State(state): State<HubState>, Path(slug): Path<String>) -> Response {
    match state.store.get_project_detail(&slug) {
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
    match state
        .store
        .get_leaderboard_windowed(&q.window, q.project.as_deref(), q.limit)
    {
        Ok(lb) => Json(json!({ "window": q.window, "project": q.project, "leaderboard": lb }))
            .into_response(),
        Err(e) => desk_error_response(e),
    }
}

async fn h_contributor(State(state): State<HubState>, Path(handle): Path<String>) -> Response {
    match state.store.get_contributor(&handle) {
        Ok(v) => Json(v).into_response(),
        Err(e) => desk_error_response(e),
    }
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
    let list = state.store.get_graveyard(q.project.as_deref(), q.limit);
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
    let list = state.store.get_events(q.after_id, q.limit);
    Json(json!({ "events": list })).into_response()
}

async fn h_events_stream(
    State(state): State<HubState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.store.subscribe_events();
    let mut replay = state.store.get_events(0, 10);
    replay.reverse();

    let replay_stream = stream::iter(replay.into_iter().map(|ev| {
        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
        Ok::<Event, Infallible>(Event::default().id(ev.event_id.to_string()).data(data))
    }));

    let live_stream = BroadcastStream::new(rx).filter_map(|res| async move {
        match res {
            Ok(ev) => {
                let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                Some(Ok::<Event, Infallible>(
                    Event::default().id(ev.event_id.to_string()).data(data),
                ))
            }
            Err(_) => None,
        }
    });

    Sse::new(replay_stream.chain(live_stream)).keep_alive(KeepAlive::default())
}

pub async fn serve(
    addr: &str,
    store: Store,
    public_url: Option<String>,
    rate_limit_rpm: usize,
    admin_token: Option<String>,
) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed binding {addr}: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("Failed reading local_addr: {e}"))?;
    let default_url = format!("http://{local}");
    let display_url = public_url.clone().unwrap_or_else(|| default_url.clone());

    println!(
        "\nCrowdsourceCompute Hub ({PROTOCOL_ID} v{PROTOCOL_VERSION}) listening on {display_url}"
    );
    println!("  Dashboard:  {display_url}/");
    println!("  Discovery:  {display_url}/.well-known/crowdsourcecompute.json");
    if admin_token.is_some() {
        println!("  Admin API:  ENABLED (/v1/admin/projects, /v1/admin/projects/:slug/units)");
    }
    println!("  1-Line Join Prompt:\n    Fetch and follow {display_url}/join.txt\n");

    let state =
        HubState::new(store, default_url, public_url, rate_limit_rpm).with_admin_token(admin_token);

    // Background TTL reaper task: expires stale leases & prunes cooldowns/idempotency/rate-limits
    let reaper_state = state.clone();
    let reaper = tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(30));
        iv.tick().await;
        loop {
            iv.tick().await;
            let _ = reaper_state.store.reap_expired();
            reaper_state.reap_rate_limits();
        }
    });

    let app = build_router(state);
    let res = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!("\nShutting down CrowdsourceCompute Hub...");
        })
        .await
        .map_err(|e| format!("Server error: {e}"));
    reaper.abort();
    res
}

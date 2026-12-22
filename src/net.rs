//! Production HTTP hardening, trusted-proxy CIDR validation, client IP extraction,
//! IPv6 `/64` prefix collapsing, bounded in-memory rate limiters, strict origin/URL
//! normalization, CORS policies, and security headers.

use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::Mutex;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::OnceLock;
use tower_http::cors::{AllowOrigin, CorsLayer};
use url::Url;

static DEFAULT_TRUSTED_PROXY_NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
static CLOUDFLARE_PROXY_NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
static SAFE_HOST_RE: OnceLock<Regex> = OnceLock::new();
static SAFE_PATH_RE: OnceLock<Regex> = OnceLock::new();

fn safe_host_re() -> &'static Regex {
    SAFE_HOST_RE
        .get_or_init(|| Regex::new(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$").expect("regex"))
}

fn safe_path_re() -> &'static Regex {
    SAFE_PATH_RE.get_or_init(|| Regex::new(r"^(?:/[A-Za-z0-9._-]*)*$").expect("regex"))
}

/// Standard private/loopback reverse-proxy CIDR blocks (RFC 1918, loopback, link-local, ULA).
pub fn default_trusted_proxy_nets() -> &'static [IpNet] {
    DEFAULT_TRUSTED_PROXY_NETS.get_or_init(|| {
        [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ]
        .into_iter()
        .filter_map(|s| s.parse::<IpNet>().ok())
        .collect()
    })
}

/// Published Cloudflare edge egress ranges (`https://www.cloudflare.com/ips-v4`, `/ips-v6`).
pub fn cloudflare_proxy_nets() -> &'static [IpNet] {
    CLOUDFLARE_PROXY_NETS.get_or_init(|| {
        let v4 = [
            "173.245.48.0/20",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "141.101.64.0/18",
            "108.162.192.0/18",
            "190.93.240.0/20",
            "188.114.96.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
            "162.158.0.0/15",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "172.64.0.0/13",
            "131.0.72.0/22",
        ];
        let v6 = [
            "2400:cb00::/32",
            "2606:4700::/32",
            "2803:f800::/32",
            "2405:b500::/32",
            "2405:8100::/32",
            "2a06:98c0::/29",
            "2c0f:f248::/32",
        ];
        let mut out = Vec::with_capacity(v4.len() + v6.len());
        for s in v4 {
            if let Ok(net) = s.parse::<Ipv4Net>() {
                out.push(IpNet::V4(net));
            }
        }
        for s in v6 {
            if let Ok(net) = s.parse::<Ipv6Net>() {
                out.push(IpNet::V6(net));
            }
        }
        out
    })
}

/// Return `true` when environment variable `var_name` is set to a canonical truthy literal
/// (`"1"`, `"true"`, `"yes"`, `"on"`, case-insensitive, whitespace-trimmed).
pub fn env_truthy(var_name: &str) -> bool {
    matches!(
        std::env::var(var_name)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Configuration for trusting proxy-forwarded IP and scheme headers (`X-Real-IP`, `X-Forwarded-For`,
/// `X-Forwarded-Proto`, `CF-Connecting-IP`, `Fly-Client-IP`).
#[derive(Debug, Clone, Default)]
pub struct TrustedProxyConfig {
    pub trust_proxy: bool,
    pub trust_cloudflare: bool,
    pub trust_fly_proxy: bool,
    pub explicit_nets: Vec<IpNet>,
}

impl TrustedProxyConfig {
    /// Load proxy trust settings from `<PREFIX>_TRUST_PROXY`, `<PREFIX>_TRUSTED_PROXY_IPS`,
    /// `<PREFIX>_TRUST_CLOUDFLARE`, `<PREFIX>_TRUST_FLY_PROXY` (and automatically trust
    /// loopback/private proxies on Vercel).
    pub fn from_env(prefix: &str) -> Self {
        let on_vercel = env_truthy("VERCEL");
        let trust_proxy = on_vercel || env_truthy(&format!("{prefix}_TRUST_PROXY"));
        let trust_cloudflare = env_truthy(&format!("{prefix}_TRUST_CLOUDFLARE"));
        let trust_fly_proxy = env_truthy(&format!("{prefix}_TRUST_FLY_PROXY"));
        let raw_ips = std::env::var(format!("{prefix}_TRUSTED_PROXY_IPS")).unwrap_or_default();
        let explicit_nets = parse_ip_nets(&raw_ips);
        // Fail closed: if `<PREFIX>_TRUSTED_PROXY_IPS` was explicitly configured with non-empty
        // text but none of the entries parsed as valid IPs/CIDRs, disable proxy header trust
        // rather than silently falling back to `default_trusted_proxy_nets()`.
        let (trust_proxy, trust_cloudflare, trust_fly_proxy) = if !raw_ips.trim().is_empty()
            && explicit_nets.is_empty()
        {
            tracing::warn!(
                "{prefix}_TRUSTED_PROXY_IPS is set but contains no valid IP/CIDR entries; failing closed and disabling proxy header trust"
            );
            (false, false, false)
        } else {
            (trust_proxy, trust_cloudflare, trust_fly_proxy)
        };
        if trust_fly_proxy && !trust_proxy {
            tracing::warn!(
                "{prefix}_TRUST_FLY_PROXY requires {prefix}_TRUST_PROXY=1; using the socket peer for client IPs"
            );
        }
        if trust_fly_proxy && trust_cloudflare {
            tracing::warn!(
                "{prefix}_TRUST_FLY_PROXY and {prefix}_TRUST_CLOUDFLARE are both enabled; Fly mode uses Fly-Client-IP directly and ignores CF-Connecting-IP — disable {prefix}_TRUST_FLY_PROXY if Cloudflare fronts Fly"
            );
        }
        Self {
            trust_proxy,
            trust_cloudflare,
            trust_fly_proxy,
            explicit_nets,
        }
    }

    pub fn is_trusted_peer(&self, peer_ip: IpAddr) -> bool {
        if !self.trust_proxy {
            return false;
        }
        let normalized = normalize_ip_addr(peer_ip);
        if !self.explicit_nets.is_empty() {
            if self.explicit_nets.iter().any(|n| n.contains(&normalized)) {
                return true;
            }
            return self.trust_cloudflare
                && cloudflare_proxy_nets()
                    .iter()
                    .any(|n| n.contains(&normalized));
        }
        if default_trusted_proxy_nets()
            .iter()
            .any(|n| n.contains(&normalized))
        {
            return true;
        }
        self.trust_cloudflare
            && cloudflare_proxy_nets()
                .iter()
                .any(|n| n.contains(&normalized))
    }

    /// Return `true` when `peer_ip` is an allowed direct Fly HTTP Proxy socket peer.
    ///
    /// Uses `explicit_nets` exclusively when configured, or falls back to private/loopback
    /// `default_trusted_proxy_nets()` (covering Fly's internal `172.16.0.0/12` and 6PN ranges)
    /// while never trusting public internet or Cloudflare edge peers.
    pub fn is_trusted_fly_peer(&self, peer_ip: IpAddr) -> bool {
        if !self.trust_proxy || !self.trust_fly_proxy {
            return false;
        }
        let normalized = normalize_ip_addr(peer_ip);
        if !self.explicit_nets.is_empty() {
            return self.explicit_nets.iter().any(|n| n.contains(&normalized));
        }
        default_trusted_proxy_nets()
            .iter()
            .any(|n| n.contains(&normalized))
    }
}

pub fn parse_ip_nets(csv: &str) -> Vec<IpNet> {
    let mut out = Vec::new();
    for item in csv.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if let Ok(net) = s.parse::<IpNet>() {
            out.push(net);
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            out.push(IpNet::from(ip));
        }
    }
    out
}

fn normalize_ip_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Parse a forwarded IP header token (supporting bare IPv4/IPv6, `ip:port`, `[ipv6]:port`,
/// and bracketed `[ipv6]`), normalizing IPv4-mapped IPv6 addresses to IPv4.
pub fn parse_forwarded_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(normalize_ip_addr(ip));
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(normalize_ip_addr(sa.ip()));
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<IpAddr>() {
            return Some(normalize_ip_addr(ip));
        }
    }
    None
}

/// Fly Proxy appends the app's public IP to X-Forwarded-For. Use only the
/// single `Fly-Client-IP` it sets, and only from trusted direct Fly socket peers
/// (failing closed when socket peer info is unavailable or the header is ambiguous).
fn extract_fly_client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    proxy_cfg: &TrustedProxyConfig,
) -> Option<String> {
    let peer_ip = normalize_ip_addr(peer?.ip());
    if proxy_cfg.is_trusted_fly_peer(peer_ip) {
        let mut values = headers.get_all("fly-client-ip").iter();
        if let (Some(value), None) = (values.next(), values.next()) {
            if let Some(ip) = value
                .to_str()
                .ok()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                return Some(normalize_ip_addr(ip).to_string());
            }
        }
    }
    Some(peer_ip.to_string())
}

/// Extract the best verified client IP address.
///
/// Never trusts caller-supplied `X-Real-IP` / `X-Forwarded-For` unless `proxy_cfg.trust_proxy`
/// is enabled AND the socket peer address is inside a trusted proxy CIDR (or no peer info is
/// available in unit tests with `trust_proxy = true`). When `proxy_cfg.trust_fly_proxy` is
/// enabled, reads only a single valid `Fly-Client-IP` from a trusted Fly peer (never falling
/// back to `X-Forwarded-For` or `X-Real-IP`). Only trusts `CF-Connecting-IP` when
/// `trust_cloudflare` is enabled AND the socket peer belongs to `cloudflare_proxy_nets()`.
/// Always validates forwarded tokens as real IP addresses and falls back to the socket peer IP.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    proxy_cfg: &TrustedProxyConfig,
) -> Option<String> {
    if proxy_cfg.trust_fly_proxy {
        return extract_fly_client_ip(headers, peer, proxy_cfg);
    }
    let peer_ip = peer.map(|sa| normalize_ip_addr(sa.ip()));
    let peer_trusted = match peer_ip {
        Some(ip) => proxy_cfg.is_trusted_peer(ip),
        None => proxy_cfg.trust_proxy,
    };
    let peer_is_cloudflare = match peer_ip {
        Some(ip) => cloudflare_proxy_nets().iter().any(|n| n.contains(&ip)),
        None => proxy_cfg.trust_proxy && proxy_cfg.trust_cloudflare,
    };

    if peer_trusted {
        if proxy_cfg.trust_cloudflare && peer_is_cloudflare {
            // Inspect the last (proxy-appended) CF-Connecting-IP header line so a client-spoofed
            // earlier header line can never win behind multi-header proxies.
            if let Some(ip) = headers
                .get_all("cf-connecting-ip")
                .iter()
                .next_back()
                .and_then(|v| v.to_str().ok())
                .and_then(parse_forwarded_ip)
            {
                return Some(ip.to_string());
            }
        }
        // Prefer X-Forwarded-For (right-to-left skipping trusted proxy hops) over X-Real-IP,
        // because proxies such as AWS ALB, GCP LB, Envoy, and default Caddy append to XFF
        // without stripping a client-spoofed X-Real-IP header. Collect tokens across ALL
        // X-Forwarded-For header lines in order (RFC 9110) before right-to-left traversal.
        let mut xff_parts: Vec<&str> = Vec::new();
        for hv in headers.get_all("x-forwarded-for") {
            match hv.to_str() {
                Ok(s) => {
                    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                        xff_parts.push(part);
                    }
                }
                Err(_) => {
                    // Preserve positional invalidity so a corrupt rightmost header fails closed
                    // while a corrupt client-supplied left header cannot poison a valid rightmost
                    // proxy-appended hop.
                    xff_parts.push("\0");
                }
            }
        }
        if !xff_parts.is_empty() {
            let mut saw_invalid = false;
            let mut leftmost_valid: Option<IpAddr> = None;
            for candidate in xff_parts.iter().rev() {
                if let Some(ip) = parse_forwarded_ip(candidate) {
                    leftmost_valid = Some(ip);
                    if !proxy_cfg.is_trusted_peer(ip) {
                        return Some(ip.to_string());
                    }
                } else {
                    saw_invalid = true;
                    break;
                }
            }
            if !saw_invalid {
                if let Some(ip) = leftmost_valid {
                    return Some(ip.to_string());
                }
            }
        }
        if let Some(ip) = headers
            .get_all("x-real-ip")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(parse_forwarded_ip)
        {
            return Some(ip.to_string());
        }
    }

    peer_ip.map(|ip| ip.to_string())
}

/// Detect whether the request arrived over HTTPS (honoring the rightmost proxy-appended
/// `X-Forwarded-Proto` entry across all header lines, only from trusted proxies).
pub fn is_https_request(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    proxy_cfg: &TrustedProxyConfig,
) -> bool {
    let peer_trusted = peer
        .map(|sa| proxy_cfg.is_trusted_peer(sa.ip()))
        .unwrap_or(proxy_cfg.trust_proxy);
    if peer_trusted {
        let mut rightmost_proto: Option<String> = None;
        let mut corrupt = false;
        for hv in headers.get_all("x-forwarded-proto") {
            match hv.to_str() {
                Ok(s) => {
                    if let Some(part) = s.rsplit(',').map(str::trim).find(|p| !p.is_empty()) {
                        rightmost_proto = Some(part.to_ascii_lowercase());
                        corrupt = false;
                    }
                }
                Err(_) => {
                    corrupt = true;
                    rightmost_proto = None;
                }
            }
        }
        if !corrupt {
            if let Some(proto) = rightmost_proto {
                return proto == "https";
            }
        }
    }
    false
}

/// Collapse IPv6 client addresses to their `/64` prefix so an IPv6 `/64` holder cannot bypass
/// per-client rate limits or SSE connection caps by rotating interface identifiers.
/// Also strips optional `:port` / `[...]:port` suffixes before collapsing.
pub fn collapse_client_ip_for_sse(raw_ip: &str) -> String {
    let trimmed = raw_ip.trim();
    if let Some(ip) = parse_forwarded_ip(trimmed) {
        match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                if let Some(v4_mapped) = v6.to_ipv4_mapped() {
                    return v4_mapped.to_string();
                }
                let segs = v6.segments();
                format!(
                    "{:x}:{:x}:{:x}:{:x}::/64",
                    segs[0], segs[1], segs[2], segs[3]
                )
            }
        }
    } else {
        trimmed.chars().take(64).collect()
    }
}

/// Parse a bracketed IPv6 literal (`[addr]` or `[addr]:port`) via `IpAddr::from_str`,
/// rejecting zone IDs (`%`), IPv4-in-brackets, and malformed ports.
fn parse_bracketed_ipv6_host_port(input: &str) -> Option<(&str, Option<&str>)> {
    let rest = input.strip_prefix('[')?;
    let close_idx = rest.find(']')?;
    let addr_str = &rest[..close_idx];
    if addr_str.is_empty() || addr_str.contains('%') {
        return None;
    }
    match IpAddr::from_str(addr_str) {
        Ok(IpAddr::V6(_)) => {}
        _ => return None,
    }
    let bracketed = &input[..close_idx + 2];
    let after = &rest[close_idx + 1..];
    if after.is_empty() {
        Some((bracketed, None))
    } else if let Some(port_str) = after.strip_prefix(':') {
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().is_err()
        {
            return None;
        }
        Some((bracketed, Some(port_str)))
    } else {
        None
    }
}

/// Strictly validate and normalize a Hub origin URL before shell/HTML/Markdown template interpolation.
/// Rejects shell metacharacters, credentials, whitespace, control characters, and malformed hosts.
pub fn normalize_public_url(base_url: &str, fallback: &str) -> String {
    let raw = base_url.trim().trim_end_matches('/');
    if raw.is_empty() || raw.len() > 256 {
        return fallback.trim_end_matches('/').to_string();
    }
    if raw.chars().any(|ch| {
        let c = ch as u32;
        c < 32
            || c == 127
            || matches!(
                ch,
                '"' | '\''
                    | '`'
                    | '$'
                    | '\\'
                    | ';'
                    | '<'
                    | '>'
                    | '|'
                    | '&'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '!'
                    | '#'
                    | '*'
                    | ' '
                    | '\t'
                    | '\n'
                    | '\r'
            )
    }) {
        return fallback.trim_end_matches('/').to_string();
    }
    let Ok(parsed) = Url::parse(raw) else {
        return fallback.trim_end_matches('/').to_string();
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return fallback.trim_end_matches('/').to_string();
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return fallback.trim_end_matches('/').to_string();
    }
    let Some(host_raw) = parsed.host_str() else {
        return fallback.trim_end_matches('/').to_string();
    };
    let host = host_raw.to_ascii_lowercase();
    let valid_host = if host.starts_with('[') {
        matches!(parse_bracketed_ipv6_host_port(&host), Some((_, None)))
    } else {
        safe_host_re().is_match(&host)
    };
    if !valid_host {
        return fallback.trim_end_matches('/').to_string();
    }
    let path = parsed.path().trim_end_matches('/');
    if !path.is_empty() && !safe_path_re().is_match(path) {
        return fallback.trim_end_matches('/').to_string();
    }
    let port = parsed.port();
    let is_default_port =
        (scheme == "https" && port == Some(443)) || (scheme == "http" && port == Some(80));
    let netloc = match port {
        Some(p) if !is_default_port => format!("{host}:{p}"),
        _ => host,
    };
    format!("{scheme}://{netloc}{path}")
}

/// Validate a raw HTTP `Host` header against safe syntax and an optional allowlist.
pub fn validate_host_header(raw_host: &str, allowed_hosts: &[String]) -> Option<String> {
    let cleaned = raw_host.trim().to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.len() > 255 {
        return None;
    }
    let (host_only, port_opt) = if cleaned.starts_with('[') {
        parse_bracketed_ipv6_host_port(&cleaned)?
    } else {
        let (h, p_opt) = match cleaned.rsplit_once(':') {
            Some((h, p))
                if !p.is_empty()
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u16>().is_ok() =>
            {
                (h, Some(p))
            }
            _ => (cleaned.as_str(), None),
        };
        if !safe_host_re().is_match(h) {
            return None;
        }
        (h, p_opt)
    };
    if !allowed_hosts.is_empty()
        && !allowed_hosts
            .iter()
            .any(|a| a.eq_ignore_ascii_case(host_only) || a.eq_ignore_ascii_case(&cleaned))
    {
        return None;
    }
    match port_opt {
        Some(p) => Some(format!("{host_only}:{p}")),
        None => Some(host_only.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Bounded Rate Limiters
// ---------------------------------------------------------------------------

/// Error returned when a rate limit is exceeded, carrying `Retry-After` seconds.
#[derive(Debug, Clone)]
pub struct RateLimitExceeded {
    pub retry_after_secs: i64,
    pub message: String,
}

/// Thread-safe bounded fixed-window in-memory rate limiter.
/// Tracks `(win_start, win_end, count)` per key so multi-window callers never wipe longer windows.
pub struct InMemoryRateLimiter {
    buckets: Mutex<HashMap<String, (i64, i64, i64)>>,
    max_buckets: usize,
}

impl InMemoryRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_buckets: 4096,
        }
    }

    pub fn with_max_buckets(max_buckets: usize) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_buckets: max_buckets.max(1),
        }
    }

    pub fn check(
        &self,
        bucket_key: &str,
        limit: i64,
        window_seconds: i64,
        cost: i64,
    ) -> Result<(), RateLimitExceeded> {
        if limit <= 0 {
            return Ok(());
        }
        let now_sec = chrono::Utc::now().timestamp();
        let win = window_seconds.max(1);
        let win_start = (now_sec / win) * win;
        let win_end = win_start + win;
        let retry_after = (win_end - now_sec).max(1);
        let charge = cost.max(1);
        let key: String = bucket_key.chars().take(160).collect();

        let new_count = {
            let mut map = self.buckets.lock();
            if map.len() >= self.max_buckets && !map.contains_key(&key) {
                map.retain(|_, (_, end_ts, _)| *end_ts > now_sec);
                if map.len() >= self.max_buckets {
                    if let Some(evict_key) = map
                        .iter()
                        .min_by_key(|(_, (_, end_ts, count))| (*end_ts, *count))
                        .map(|(k, _)| k.clone())
                    {
                        map.remove(&evict_key);
                    }
                }
            }
            let entry = map.entry(key).or_insert((win_start, win_end, 0));
            if entry.0 == win_start && entry.1 == win_end {
                entry.2 = entry.2.saturating_add(charge);
            } else {
                *entry = (win_start, win_end, charge);
            }
            entry.2
        };

        if new_count > limit {
            return Err(RateLimitExceeded {
                retry_after_secs: retry_after,
                message: "Rate limit exceeded; please retry shortly.".to_string(),
            });
        }
        Ok(())
    }

    /// Prune expired buckets so long-running Hub memory stays strictly bounded.
    pub fn reap_expired(&self) {
        let now_sec = chrono::Utc::now().timestamp();
        let mut map = self.buckets.lock();
        map.retain(|_, (_, end_ts, _)| *end_ts > now_sec);
    }
}

impl Default for InMemoryRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

type DistinctKeyBuckets = HashMap<(String, String), (i64, HashSet<String>)>;

/// Bounded per-`(network_key, resource_key)` distinct-identity limiter to prevent single-IP
/// multi-identity stuffing while letting a single identity repeat/toggle its own action.
pub struct DistinctKeyLimiter {
    buckets: Mutex<DistinctKeyBuckets>,
    max_buckets: usize,
}

impl DistinctKeyLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_buckets: 4096,
        }
    }

    pub fn check_and_record(
        &self,
        network_key: &str,
        resource_key: &str,
        subject_id: &str,
        max_distinct: usize,
        window_seconds: i64,
    ) -> Result<bool, RateLimitExceeded> {
        let now_sec = chrono::Utc::now().timestamp();
        let win = window_seconds.max(1);
        let win_start = (now_sec / win) * win;
        let win_end = win_start + win;
        let retry_after = (win_end - now_sec).max(1);
        let key = (
            network_key.chars().take(80).collect::<String>(),
            resource_key.chars().take(80).collect::<String>(),
        );
        let subject_norm: String = subject_id.chars().take(128).collect();

        let mut map = self.buckets.lock();
        if map.len() >= self.max_buckets && !map.contains_key(&key) {
            map.retain(|_, (end_ts, _)| *end_ts > now_sec);
            if map.len() >= self.max_buckets {
                if let Some(evict_key) = map
                    .iter()
                    .min_by_key(|(_, (end_ts, set))| (*end_ts, set.len()))
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&evict_key);
                }
            }
        }
        let entry = map.entry(key).or_insert_with(|| (win_end, HashSet::new()));
        if entry.0 <= now_sec {
            entry.0 = win_end;
            entry.1.clear();
        }
        if entry.1.contains(&subject_norm) {
            return Ok(false);
        }
        if entry.1.len() >= max_distinct.max(1) {
            return Err(RateLimitExceeded {
                retry_after_secs: retry_after,
                message: "Too many distinct identities from this network for this resource; please retry later.".to_string(),
            });
        }
        entry.1.insert(subject_norm);
        Ok(true)
    }
}

impl Default for DistinctKeyLimiter {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Strict CORS & Security Headers
// ---------------------------------------------------------------------------

/// Build a hardened `CorsLayer` allowing configured explicit origins (plus dev loopback when
/// `!is_prod`) and exposing all `crowdsourcecompute/1.0` headers.
pub fn build_cors_layer(allowed_origins: Vec<String>, is_prod: bool) -> CorsLayer {
    let allow_headers = [
        header::CONTENT_TYPE,
        header::ACCEPT,
        header::AUTHORIZATION,
        HeaderName::from_static("x-agent-token"),
        HeaderName::from_static("x-agent-instance-id"),
        HeaderName::from_static("x-crowdsourcecompute-version"),
        HeaderName::from_static("idempotency-key"),
        HeaderName::from_static("last-event-id"),
        HeaderName::from_static("mcp-protocol-version"),
        HeaderName::from_static("mcp-session-id"),
    ];
    let expose_headers = [
        HeaderName::from_static("x-markdown-tokens"),
        HeaderName::from_static("mcp-protocol-version"),
        header::LINK,
        header::RETRY_AFTER,
        HeaderName::from_static("x-crowdsourcecompute-protocol"),
        HeaderName::from_static("x-crowdsourcecompute-version"),
        HeaderName::from_static("x-crowdsourcecompute-data-boundary"),
        HeaderName::from_static("x-crowdsourcecompute-open-units"),
    ];
    let normalized_origins: Vec<String> = allowed_origins
        .into_iter()
        .map(|s| s.trim().trim_end_matches('/').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _parts| {
            let Ok(raw) = origin.to_str() else {
                return false;
            };
            let cleaned = raw.trim().trim_end_matches('/');
            let Ok(parsed) = Url::parse(cleaned) else {
                return false;
            };
            let scheme = parsed.scheme().to_ascii_lowercase();
            let host = parsed
                .host_str()
                .unwrap_or("")
                .trim_matches(['[', ']'])
                .to_ascii_lowercase();
            if !is_prod && matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
                return true;
            }
            if normalized_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(cleaned))
            {
                if scheme == "http"
                    && (is_prod || !matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1"))
                {
                    return false;
                }
                return true;
            }
            false
        }))
        .allow_credentials(false)
        .allow_methods([Method::GET, Method::HEAD, Method::POST, Method::OPTIONS])
        .allow_headers(allow_headers)
        .expose_headers(expose_headers)
}

pub const DEFAULT_SECURITY_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Apply defense-in-depth HTTP security headers without clobbering headers set by handlers.
pub fn apply_security_headers(headers: &mut HeaderMap, is_https: bool, csp: &str) {
    let insert_if_missing = |h: &mut HeaderMap, name: HeaderName, val: HeaderValue| {
        if !h.contains_key(&name) {
            h.insert(name, val);
        }
    };
    if let Ok(csp_val) = HeaderValue::from_str(csp) {
        insert_if_missing(headers, header::CONTENT_SECURITY_POLICY, csp_val);
    }
    insert_if_missing(
        headers,
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    insert_if_missing(
        headers,
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    insert_if_missing(
        headers,
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    insert_if_missing(
        headers,
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    );
    insert_if_missing(
        headers,
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    insert_if_missing(
        headers,
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if is_https {
        insert_if_missing(
            headers,
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fly_client_ip_requires_one_address_and_a_trusted_fly_peer() {
        let mut cfg = TrustedProxyConfig {
            trust_proxy: true,
            trust_fly_proxy: true,
            explicit_nets: parse_ip_nets("172.16.0.0/16"),
            ..Default::default()
        };
        let peer = Some("[::ffff:172.16.1.2]:1234".parse().unwrap());
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("192.0.2.1"));
        headers.insert("x-real-ip", HeaderValue::from_static("192.0.2.2"));
        let fallback = Some("172.16.1.2".to_string());
        // Missing Fly-Client-IP falls back to peer IP, never XFF/X-Real-IP.
        assert_eq!(extract_client_ip(&headers, peer, &cfg), fallback);
        for invalid in ["bad-ip", "192.0.2.3, 192.0.2.4", "192.0.2.5:8080"] {
            headers.insert("fly-client-ip", HeaderValue::from_static(invalid));
            assert_eq!(extract_client_ip(&headers, peer, &cfg), fallback);
        }
        headers.insert(
            "fly-client-ip",
            HeaderValue::from_static("::ffff:192.0.2.6"),
        );
        assert_eq!(
            extract_client_ip(&headers, peer, &cfg).as_deref(),
            Some("192.0.2.6")
        );
        // Fail closed when peer ConnectInfo is unavailable.
        assert_eq!(extract_client_ip(&headers, None, &cfg), None);
        // Requires trust_proxy=true.
        cfg.trust_proxy = false;
        assert_eq!(extract_client_ip(&headers, peer, &cfg), fallback);
        cfg.trust_proxy = true;
        // Duplicate Fly-Client-IP header lines fall back to peer IP.
        headers.append("fly-client-ip", HeaderValue::from_static("192.0.2.7"));
        assert_eq!(extract_client_ip(&headers, peer, &cfg), fallback);
        headers.insert("fly-client-ip", HeaderValue::from_static("2001:db8::1"));
        assert_eq!(
            extract_client_ip(&headers, peer, &cfg).as_deref(),
            Some("2001:db8::1")
        );
        // Explicit CIDR pinning rejects private peers outside the configured range.
        let other_private = Some("172.19.1.2:1234".parse().unwrap());
        assert_eq!(
            extract_client_ip(&headers, other_private, &cfg).as_deref(),
            Some("172.19.1.2")
        );
        // When explicit_nets is empty, default private/loopback proxy nets (e.g. Fly's 172.19.x.x
        // and 6PN fdaa::) are accepted, while public and Cloudflare edge peers are never trusted.
        cfg.explicit_nets.clear();
        cfg.trust_cloudflare = true;
        assert_eq!(
            extract_client_ip(&headers, other_private, &cfg).as_deref(),
            Some("2001:db8::1")
        );
        let direct_public = Some("192.0.2.10:1234".parse().unwrap());
        assert_eq!(
            extract_client_ip(&headers, direct_public, &cfg).as_deref(),
            Some("192.0.2.10")
        );
        let cf_peer = Some("173.245.48.10:1234".parse().unwrap());
        assert_eq!(
            extract_client_ip(&headers, cf_peer, &cfg).as_deref(),
            Some("173.245.48.10")
        );
    }

    #[test]
    fn ipv6_normalize_public_url_and_validate_host_header() {
        assert_eq!(
            normalize_public_url("http://[::1]:8787/", "http://127.0.0.1:8787"),
            "http://[::1]:8787"
        );
        assert_eq!(
            normalize_public_url("https://[2001:DB8::1]:443/hub/", "http://127.0.0.1:8787"),
            "https://[2001:db8::1]/hub"
        );
        assert_eq!(
            normalize_public_url("http://[::1]:80/", "http://127.0.0.1:8787"),
            "http://[::1]"
        );
        assert_eq!(
            normalize_public_url("http://[::1%25eth0]:8787", "http://127.0.0.1:8787"),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            normalize_public_url("http://[127.0.0.1]:8787", "http://127.0.0.1:8787"),
            "http://127.0.0.1:8787"
        );

        assert_eq!(
            validate_host_header("[::1]", &[]),
            Some("[::1]".to_string())
        );
        assert_eq!(
            validate_host_header("[::1]:8787", &[]),
            Some("[::1]:8787".to_string())
        );
        assert_eq!(
            validate_host_header("[2001:DB8::1]:443", &["[2001:db8::1]".to_string()]),
            Some("[2001:db8::1]:443".to_string())
        );
        assert_eq!(
            validate_host_header("[::1]:8787", &["[::1]:8787".to_string()]),
            Some("[::1]:8787".to_string())
        );
        assert_eq!(
            validate_host_header("[::1]:8787", &["trusted.example.org".to_string()]),
            None
        );

        // Reject zone IDs, malformed ports, IPv4-in-brackets, unbracketed IPv6, and header injection.
        assert_eq!(validate_host_header("[::1%eth0]", &[]), None);
        assert_eq!(validate_host_header("[::1%25eth0]:8787", &[]), None);
        assert_eq!(validate_host_header("[::1]:99999", &[]), None);
        assert_eq!(validate_host_header("[::1]:", &[]), None);
        assert_eq!(validate_host_header("[::1]:+80", &[]), None);
        assert_eq!(validate_host_header("[::1]evil", &[]), None);
        assert_eq!(validate_host_header("[127.0.0.1]", &[]), None);
        assert_eq!(validate_host_header("::1", &[]), None);
        assert_eq!(validate_host_header("example.com:+80", &[]), None);
        assert_eq!(
            validate_host_header("example.com:8080", &["example.com".to_string()]),
            Some("example.com:8080".to_string())
        );
    }
}

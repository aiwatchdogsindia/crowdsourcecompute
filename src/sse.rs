//! Durable database-backed Server-Sent Events (SSE) broker and shared stream primitives:
//! Tokio broadcast fan-out, multi-instance DB tail polling (for Neon/PostgreSQL),
//! server-initialized cursor, IPv6 `/64`-collapsed per-client connection caps, reserved
//! authenticated slots, per-minute open rate limits, finite-JSON sanitization, and
//! contiguous gap tracking.

use crate::db::{loads_json, Database, DbValue};
use crate::net::collapse_client_ip_for_sse;
use axum::response::sse::Event;
use futures_util::stream::Stream;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

pub const DEFAULT_MAX_SUBSCRIBERS: usize = 100;
pub const DEFAULT_MAX_PER_CLIENT: usize = 2;
pub const DEFAULT_AUTH_MAX_PER_CLIENT: usize = 5;
pub const DEFAULT_RESERVED_AUTH_SLOTS_PCT: usize = 20;
pub const DEFAULT_MAX_OPENS_PER_MIN: usize = 12;
pub const DEFAULT_DB_POLL_SECONDS: f64 = 2.0;
pub const MAX_PUBLIC_LIMIT: usize = 500;
const MAX_SEEN_IDS: usize = 2000;
const MAX_PENDING_GAPS: usize = 500;
const DEFAULT_GAP_TTL_SECONDS: f64 = 360.0;
const MAX_CONNECT_TRACKER_KEYS: usize = 4096;

static SAFE_EVENT_TYPE_RE: OnceLock<Regex> = OnceLock::new();

fn safe_event_type_re() -> &'static Regex {
    SAFE_EVENT_TYPE_RE.get_or_init(|| Regex::new(r"^[a-z0-9_.-]{1,64}$").expect("regex"))
}

pub fn sanitize_event_type(event_type: &str) -> String {
    let cleaned = event_type.trim().to_ascii_lowercase();
    if safe_event_type_re().is_match(&cleaned) {
        cleaned
    } else {
        "event".to_string()
    }
}

/// Recursively sanitize JSON values so no NaN/Infinity floats ever serialize into SSE or REST JSON.
pub fn sanitize_json_value(value: Value) -> Value {
    match value {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Value::Null;
                }
            }
            Value::Number(n)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, sanitize_json_value(v));
            }
            Value::Object(out)
        }
        other => other,
    }
}

#[derive(Debug, Clone)]
pub struct SseLimitError {
    pub status_code: u16,
    pub message: String,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone)]
struct GapInterval {
    lo: i64,
    hi: i64,
    ts: Instant,
}

/// Per-subscriber monotonic contiguous gap tracker (strictly subscriber-local; never shared).
pub struct GapTracker {
    pub contiguous_id: i64,
    pub high_water: i64,
    gap_ttl: Duration,
    intervals: Vec<GapInterval>,
}

impl GapTracker {
    pub fn new(initial_id: i64, gap_ttl: Duration) -> Self {
        let floor = initial_id.max(0);
        Self {
            contiguous_id: floor,
            high_water: floor,
            gap_ttl,
            intervals: Vec::new(),
        }
    }

    pub fn has_gaps(&self) -> bool {
        !self.intervals.is_empty()
    }

    fn recompute_contiguous(&mut self) {
        if self.intervals.is_empty() {
            if self.high_water > self.contiguous_id {
                self.contiguous_id = self.high_water;
            }
        } else if let Some(first) = self.intervals.first() {
            let candidate = first.lo.saturating_sub(1);
            if candidate > self.contiguous_id {
                self.contiguous_id = candidate;
            }
        }
    }

    fn remove_id(&mut self, ev_id: i64) {
        if self.intervals.is_empty() {
            return;
        }
        let mut updated = Vec::with_capacity(self.intervals.len() + 1);
        for iv in self.intervals.drain(..) {
            if ev_id < iv.lo || ev_id > iv.hi {
                updated.push(iv);
            } else if iv.lo == iv.hi {
                continue;
            } else if ev_id == iv.lo {
                updated.push(GapInterval {
                    lo: iv.lo + 1,
                    hi: iv.hi,
                    ts: iv.ts,
                });
            } else if ev_id == iv.hi {
                updated.push(GapInterval {
                    lo: iv.lo,
                    hi: iv.hi - 1,
                    ts: iv.ts,
                });
            } else {
                updated.push(GapInterval {
                    lo: iv.lo,
                    hi: ev_id - 1,
                    ts: iv.ts,
                });
                updated.push(GapInterval {
                    lo: ev_id + 1,
                    hi: iv.hi,
                    ts: iv.ts,
                });
            }
        }
        if updated.len() > MAX_PENDING_GAPS {
            let drop_n = updated.len() - MAX_PENDING_GAPS;
            updated.drain(0..drop_n);
        }
        self.intervals = updated;
    }

    pub fn expire(&mut self, now: Instant, suppressed: &HashSet<i64>) {
        if !self.intervals.is_empty() {
            self.intervals
                .retain(|iv| now.saturating_duration_since(iv.ts) <= self.gap_ttl);
            if !self.intervals.is_empty() && !suppressed.is_empty() {
                for &sid in suppressed {
                    self.remove_id(sid);
                    if self.intervals.is_empty() {
                        break;
                    }
                }
            }
        }
        self.recompute_contiguous();
    }

    pub fn observe(&mut self, ev_id: i64, now: Instant, suppressed: &HashSet<i64>) {
        self.expire(now, suppressed);
        if ev_id > self.high_water {
            let added_gap = ev_id > self.high_water + 1;
            if added_gap {
                self.intervals.push(GapInterval {
                    lo: self.high_water + 1,
                    hi: ev_id - 1,
                    ts: now,
                });
                if self.intervals.len() > MAX_PENDING_GAPS {
                    let drop_n = self.intervals.len() - MAX_PENDING_GAPS;
                    self.intervals.drain(0..drop_n);
                }
            }
            self.high_water = ev_id;
            if added_gap && !self.intervals.is_empty() && !suppressed.is_empty() {
                for &sid in suppressed {
                    self.remove_id(sid);
                    if self.intervals.is_empty() {
                        break;
                    }
                }
            }
        } else if !self.intervals.is_empty() {
            self.remove_id(ev_id);
        }
        self.recompute_contiguous();
    }
}

struct BrokerState {
    client_counts: HashMap<String, usize>,
    reserved_slots: usize,
    unauth_reserved_slots: usize,
    connect_windows: HashMap<String, (i64, usize)>,
    last_connect_prune_min: i64,
}

/// Durable DB-backed SSE Broker for `crowdsourcecompute` Hubs (works on SQLite WAL & Neon PostgreSQL).
#[derive(Clone)]
pub struct SseBroker {
    db: Database,
    tx: broadcast::Sender<Value>,
    state: Arc<Mutex<BrokerState>>,
    max_subscribers: usize,
    reserved_auth_slots: usize,
    max_per_client: usize,
    auth_max_per_client: usize,
    max_opens_per_min: usize,
    db_poll_interval: Duration,
}

/// RAII slot guard ensuring connection slots are released on stream drop/disconnect.
pub struct SseSlotGuard {
    broker: SseBroker,
    client_key: String,
    authenticated: bool,
}

impl Drop for SseSlotGuard {
    fn drop(&mut self) {
        let mut st = self.broker.state.lock();
        st.reserved_slots = st.reserved_slots.saturating_sub(1);
        if !self.authenticated {
            st.unauth_reserved_slots = st.unauth_reserved_slots.saturating_sub(1);
        }
        if let Some(cnt) = st.client_counts.get_mut(&self.client_key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                st.client_counts.remove(&self.client_key);
            }
        }
    }
}

impl SseBroker {
    pub fn new(db: Database) -> Self {
        let parse_usize = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(default)
        };
        let max_subscribers =
            parse_usize("CSC_SSE_MAX_SUBSCRIBERS", DEFAULT_MAX_SUBSCRIBERS).max(1);
        let max_per_client = parse_usize("CSC_SSE_MAX_PER_CLIENT", DEFAULT_MAX_PER_CLIENT).max(1);
        let auth_max_per_client =
            parse_usize("CSC_SSE_AUTH_MAX_PER_CLIENT", DEFAULT_AUTH_MAX_PER_CLIENT).max(1);
        let max_opens_per_min = parse_usize("CSC_SSE_MAX_OPENS_PER_MIN", DEFAULT_MAX_OPENS_PER_MIN);
        let reserved_auth_slots = parse_usize(
            "CSC_SSE_RESERVED_AUTH_SLOTS",
            (max_subscribers * DEFAULT_RESERVED_AUTH_SLOTS_PCT) / 100,
        )
        .min(max_subscribers);
        let poll_secs = std::env::var("CSC_SSE_DB_POLL_SECONDS")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.25)
            .unwrap_or(DEFAULT_DB_POLL_SECONDS);

        let (tx, _) = broadcast::channel(2048);
        Self {
            db,
            tx,
            state: Arc::new(Mutex::new(BrokerState {
                client_counts: HashMap::new(),
                reserved_slots: 0,
                unauth_reserved_slots: 0,
                connect_windows: HashMap::new(),
                last_connect_prune_min: -1,
            })),
            max_subscribers,
            reserved_auth_slots,
            max_per_client,
            auth_max_per_client,
            max_opens_per_min,
            db_poll_interval: Duration::from_secs_f64(poll_secs),
        }
    }

    /// Snapshot of currently reserved SSE connection slots `(total_reserved, unauth_reserved)`.
    pub fn slot_counts(&self) -> (usize, usize) {
        let st = self.state.lock();
        (st.reserved_slots, st.unauth_reserved_slots)
    }

    /// Snapshot of tracked connect-window keys (strictly bounded at `<= MAX_CONNECT_TRACKER_KEYS`).
    pub fn connect_window_len(&self) -> usize {
        self.state.lock().connect_windows.len()
    }

    /// Publish an event immediately to local subscribers (DB polling catches cross-instance events).
    pub fn publish(&self, event: Value) {
        let _ = self.tx.send(sanitize_json_value(event));
    }

    /// Reserve a bounded SSE connection slot for `client_ip` (collapsed to `/64` for IPv6).
    pub fn acquire_slot(
        &self,
        raw_client_ip: &str,
        authenticated: bool,
    ) -> Result<SseSlotGuard, SseLimitError> {
        let client_key = collapse_client_ip_for_sse(raw_client_ip);
        let mut st = self.state.lock();

        if self.max_opens_per_min > 0 {
            let now_min = chrono::Utc::now().timestamp() / 60;
            if st.connect_windows.len() >= MAX_CONNECT_TRACKER_KEYS
                && !st.connect_windows.contains_key(&client_key)
            {
                if st.last_connect_prune_min != now_min {
                    st.connect_windows.retain(|_, (m, _)| *m == now_min);
                    st.last_connect_prune_min = now_min;
                }
                if st.connect_windows.len() >= MAX_CONNECT_TRACKER_KEYS {
                    // Evict a bounded batch of lowest-count entries so memory stays strictly
                    // capped and amortized eviction cost is O(1) without O(N^2) mutex contention.
                    let evict_target = (MAX_CONNECT_TRACKER_KEYS / 16).max(1);
                    let mut ranked: Vec<(String, i64, usize)> = st
                        .connect_windows
                        .iter()
                        .map(|(k, &(m, c))| (k.clone(), m, c))
                        .collect();
                    let nth = evict_target.min(ranked.len()).saturating_sub(1);
                    ranked.select_nth_unstable_by_key(nth, |(_, m, c)| (*m, *c));
                    for (k, _, _) in ranked.into_iter().take(evict_target) {
                        st.connect_windows.remove(&k);
                    }
                }
            }
            let entry = st
                .connect_windows
                .entry(client_key.clone())
                .or_insert((now_min, 0));
            if entry.0 != now_min {
                *entry = (now_min, 0);
            }
            if entry.1 >= self.max_opens_per_min {
                return Err(SseLimitError {
                    status_code: 429,
                    message: "Too many SSE connection attempts; please retry shortly.".to_string(),
                    retry_after_secs: 15,
                });
            }
            entry.1 += 1;
        }

        if st.reserved_slots >= self.max_subscribers {
            return Err(SseLimitError {
                status_code: 503,
                message: "SSE stream at subscriber capacity; please retry shortly.".to_string(),
                retry_after_secs: 5,
            });
        }
        let unauth_cap = self
            .max_subscribers
            .saturating_sub(self.reserved_auth_slots);
        if !authenticated && st.unauth_reserved_slots >= unauth_cap {
            return Err(SseLimitError {
                status_code: 503,
                message: "SSE unauthenticated capacity reached; authenticate or retry shortly."
                    .to_string(),
                retry_after_secs: 5,
            });
        }
        let per_client_cap = if authenticated {
            self.auth_max_per_client
        } else {
            self.max_per_client
        };
        let cur_client = st.client_counts.get(&client_key).copied().unwrap_or(0);
        if cur_client >= per_client_cap {
            return Err(SseLimitError {
                status_code: 429,
                message: "Too many concurrent SSE streams for this client.".to_string(),
                retry_after_secs: 5,
            });
        }

        st.reserved_slots += 1;
        if !authenticated {
            st.unauth_reserved_slots += 1;
        }
        *st.client_counts.entry(client_key.clone()).or_insert(0) += 1;

        Ok(SseSlotGuard {
            broker: self.clone(),
            client_key,
            authenticated,
        })
    }

    async fn fetch_events_after(&self, after_id: i64, limit: i64) -> Vec<Value> {
        let lim = limit.clamp(1, MAX_PUBLIC_LIMIT as i64);
        let reader = self.db.read().await;
        let rows = if after_id > 0 {
            reader
                .query_all(
                    "SELECT event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at FROM events WHERE event_id > ? ORDER BY event_id ASC LIMIT ?",
                    &[DbValue::Int(after_id), DbValue::Int(lim)],
                )
                .await
        } else {
            reader
                .query_all(
                    "SELECT event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at FROM events ORDER BY event_id DESC LIMIT ?",
                    &[DbValue::Int(lim)],
                )
                .await
        };
        let mut out: Vec<Value> = rows
            .unwrap_or_default()
            .into_iter()
            .map(|r| {
                sanitize_json_value(json!({
                    "event_id": r.get_i64("event_id"),
                    "event_type": sanitize_event_type(&r.get_str("event_type")),
                    "project": r.get_str("project_slug"),
                    "unit_id": r.get_str("unit_id"),
                    "agent_handle": r.get_str("agent_handle"),
                    "summary": r.get_str("summary"),
                    "payload": loads_json(r.get_opt_str("payload_json").as_deref(), json!({})),
                    "created_at": r.get_str("created_at"),
                }))
            })
            .collect();
        if after_id <= 0 {
            out.reverse();
        }
        out
    }

    /// Create an async SSE event stream that replays recent/missed events from DB, merges live
    /// Tokio broadcast events, and periodically polls DB so multi-replica PostgreSQL deployments
    /// deliver every event without gaps.
    pub fn stream(
        &self,
        slot_guard: SseSlotGuard,
        last_event_id: Option<i64>,
    ) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static {
        let broker = self.clone();
        let mut rx = self.tx.subscribe();
        let poll_interval = self.db_poll_interval;
        let start_after = last_event_id.unwrap_or(0).max(0);

        async_stream_like(move |tx| async move {
            let _guard = slot_guard;
            if tx.is_closed() {
                return;
            }
            let mut seen_order: VecDeque<i64> = VecDeque::new();
            let mut seen_set: HashSet<i64> = HashSet::new();
            let empty_suppressed = HashSet::new();

            let record_seen =
                |set: &mut HashSet<i64>, order: &mut VecDeque<i64>, eid: i64| -> bool {
                    if eid <= 0 || !set.insert(eid) {
                        return false;
                    }
                    order.push_back(eid);
                    while order.len() > MAX_SEEN_IDS {
                        if let Some(old) = order.pop_front() {
                            set.remove(&old);
                        }
                    }
                    true
                };

            let initial = broker
                .fetch_events_after(start_after, if start_after > 0 { 100 } else { 15 })
                .await;
            if tx.is_closed() {
                return;
            }

            // For fresh subscribers (`start_after == 0`), initialize GapTracker at the first
            // replayed event's ID so we never synthesize a permanent bogus `[1..first-1]` gap
            // that pins `contiguous_id = 0` and replays stale events out of order.
            let initial_floor = if start_after > 0 {
                start_after
            } else {
                initial
                    .first()
                    .and_then(|ev| ev.get("event_id"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
            };
            let mut tracker = GapTracker::new(
                initial_floor,
                Duration::from_secs_f64(DEFAULT_GAP_TTL_SECONDS),
            );

            for ev in initial {
                let eid = ev.get("event_id").and_then(Value::as_i64).unwrap_or(0);
                if record_seen(&mut seen_set, &mut seen_order, eid) {
                    tracker.observe(eid, Instant::now(), &empty_suppressed);
                    let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                    if tx
                        .send(Ok(Event::default().id(eid.to_string()).data(data)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }

            let mut poll_tick = tokio::time::interval(poll_interval);
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            poll_tick.tick().await;

            loop {
                tokio::select! {
                    _ = tx.closed() => return,
                    recv = rx.recv() => {
                        match recv {
                            Ok(ev) => {
                                let eid = ev.get("event_id").and_then(Value::as_i64).unwrap_or(0);
                                if record_seen(&mut seen_set, &mut seen_order, eid) {
                                    if start_after == 0 && tracker.high_water == 0 && eid > 1 {
                                        tracker = GapTracker::new(
                                            eid,
                                            Duration::from_secs_f64(DEFAULT_GAP_TTL_SECONDS),
                                        );
                                    } else {
                                        tracker.observe(eid, Instant::now(), &empty_suppressed);
                                    }
                                    let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                                    if tx.send(Ok(Event::default().id(eid.to_string()).data(data))).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if tx.is_closed() {
                                    return;
                                }
                                tracker.expire(Instant::now(), &empty_suppressed);
                                // Catch up from DB on lag
                                let missed = broker.fetch_events_after(tracker.contiguous_id, 100).await;
                                if tx.is_closed() {
                                    return;
                                }
                                if start_after == 0 && tracker.high_water == 0 {
                                    if let Some(first_eid) = missed
                                        .first()
                                        .and_then(|ev| ev.get("event_id"))
                                        .and_then(Value::as_i64)
                                        .filter(|&id| id > 0)
                                    {
                                        tracker = GapTracker::new(
                                            first_eid,
                                            Duration::from_secs_f64(DEFAULT_GAP_TTL_SECONDS),
                                        );
                                    }
                                }
                                for ev in missed {
                                    let eid = ev.get("event_id").and_then(Value::as_i64).unwrap_or(0);
                                    if record_seen(&mut seen_set, &mut seen_order, eid) {
                                        tracker.observe(eid, Instant::now(), &empty_suppressed);
                                        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                                        if tx.send(Ok(Event::default().id(eid.to_string()).data(data))).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                    _ = poll_tick.tick() => {
                        if tx.is_closed() {
                            return;
                        }
                        tracker.expire(Instant::now(), &empty_suppressed);
                        let cursor = tracker.contiguous_id;
                        let rows = broker.fetch_events_after(cursor, 100).await;
                        if tx.is_closed() {
                            return;
                        }
                        if start_after == 0 && tracker.high_water == 0 {
                            if let Some(first_eid) = rows
                                .first()
                                .and_then(|ev| ev.get("event_id"))
                                .and_then(Value::as_i64)
                                .filter(|&id| id > 0)
                            {
                                tracker = GapTracker::new(
                                    first_eid,
                                    Duration::from_secs_f64(DEFAULT_GAP_TTL_SECONDS),
                                );
                            }
                        }
                        for ev in rows {
                            let eid = ev.get("event_id").and_then(Value::as_i64).unwrap_or(0);
                            if record_seen(&mut seen_set, &mut seen_order, eid) {
                                tracker.observe(eid, Instant::now(), &empty_suppressed);
                                let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                                if tx.send(Ok(Event::default().id(eid.to_string()).data(data))).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        })
    }
}

fn async_stream_like<F, Fut>(
    producer: F,
) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static
where
    F: FnOnce(tokio::sync::mpsc::Sender<Result<Event, Infallible>>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(producer(tx));
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

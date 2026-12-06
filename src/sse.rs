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
const DB_POLL_PAGE_SIZE: usize = 100;
const MAX_DB_POLL_PAGES_PER_SWEEP: usize = 50;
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

    pub fn gap_ranges(&self) -> Vec<(i64, i64)> {
        self.intervals.iter().map(|iv| (iv.lo, iv.hi)).collect()
    }

    /// Return `true` when `ev_id` has not yet passed the tracker (either above `high_water`
    /// or inside an active unresolved gap interval).
    pub fn expects(&self, ev_id: i64) -> bool {
        if ev_id <= 0 {
            return false;
        }
        if ev_id > self.high_water {
            return true;
        }
        if ev_id <= self.contiguous_id {
            return false;
        }
        self.intervals
            .iter()
            .any(|iv| ev_id >= iv.lo && ev_id <= iv.hi)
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

            let initial = broker
                .fetch_events_after(start_after, if start_after > 0 { 100 } else { 15 })
                .await;
            if tx.is_closed() {
                return;
            }

            // For fresh subscribers (`start_after == 0`), `StreamEvalState` initializes
            // `GapTracker` on the first valid delivered event (`eid >= 1`) so we never synthesize
            // a permanent bogus `[1..first-1]` gap that pins `contiguous_id = 0`.
            let mut eval = StreamEvalState::new(start_after);
            for ev in initial {
                if !eval.process_event(ev, &tx).await {
                    return;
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
                                if !eval.process_event(ev, &tx).await {
                                    return;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if !eval.sweep_pending(&broker, &tx).await {
                                    return;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                    _ = poll_tick.tick() => {
                        if !eval.sweep_pending(&broker, &tx).await {
                            return;
                        }
                    }
                }
            }
        })
    }
}

struct StreamEvalState {
    start_after: i64,
    tracker: GapTracker,
    seen_set: HashSet<i64>,
    seen_order: VecDeque<i64>,
    empty_suppressed: HashSet<i64>,
}

impl StreamEvalState {
    fn new(start_after: i64) -> Self {
        Self {
            start_after,
            tracker: GapTracker::new(
                start_after,
                Duration::from_secs_f64(DEFAULT_GAP_TTL_SECONDS),
            ),
            seen_set: HashSet::new(),
            seen_order: VecDeque::new(),
            empty_suppressed: HashSet::new(),
        }
    }

    fn record_seen(&mut self, eid: i64) -> bool {
        if eid <= 0 || !self.seen_set.insert(eid) {
            return false;
        }
        self.seen_order.push_back(eid);
        while self.seen_order.len() > MAX_SEEN_IDS {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_set.remove(&old);
            }
        }
        true
    }

    async fn process_event(
        &mut self,
        ev: Value,
        tx: &tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
    ) -> bool {
        let eid = ev.get("event_id").and_then(Value::as_i64).unwrap_or(0);
        if eid <= 0 || !self.tracker.expects(eid) || !self.record_seen(eid) {
            return true;
        }
        if self.start_after == 0 && self.tracker.high_water == 0 {
            self.tracker = GapTracker::new(eid, Duration::from_secs_f64(DEFAULT_GAP_TTL_SECONDS));
        } else {
            self.tracker
                .observe(eid, Instant::now(), &self.empty_suppressed);
        }
        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
        tx.send(Ok(Event::default().id(eid.to_string()).data(data)))
            .await
            .is_ok()
    }

    async fn sweep_pending(
        &mut self,
        broker: &SseBroker,
        tx: &tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
    ) -> bool {
        self.tracker.expire(Instant::now(), &self.empty_suppressed);

        // 1. Check any currently open gaps without re-scanning already-delivered
        //    events between `contiguous_id` and `high_water`.
        let gaps = self.tracker.gap_ranges();
        for (gap_start, gap_end) in gaps {
            let mut gap_cursor = gap_start.saturating_sub(1);
            let mut pages = 0usize;
            while gap_cursor < gap_end && pages < MAX_DB_POLL_PAGES_PER_SWEEP {
                if tx.is_closed() {
                    return false;
                }
                pages += 1;
                let rows = broker
                    .fetch_events_after(gap_cursor, DB_POLL_PAGE_SIZE as i64)
                    .await;
                if tx.is_closed() {
                    return false;
                }
                if rows.is_empty() {
                    break;
                }
                let first_eid = rows[0].get("event_id").and_then(Value::as_i64).unwrap_or(0);
                if first_eid > gap_end {
                    break;
                }
                let row_count = rows.len();
                let mut max_eid_in_batch = gap_cursor;
                for ev in rows {
                    let eid = ev.get("event_id").and_then(Value::as_i64).unwrap_or(0);
                    if eid > max_eid_in_batch {
                        max_eid_in_batch = eid;
                    }
                    if eid <= gap_end && !self.process_event(ev, tx).await {
                        return false;
                    }
                }
                if row_count < DB_POLL_PAGE_SIZE
                    || max_eid_in_batch >= gap_end
                    || max_eid_in_batch <= gap_cursor
                {
                    break;
                }
                gap_cursor = max_eid_in_batch;
            }
        }

        // 2. Poll forward monotonically from `high_water` (which starts at `contiguous_id`
        //    when no gaps exist and advances as unseen events arrive).
        let mut cursor = self.tracker.high_water;
        for _ in 0..MAX_DB_POLL_PAGES_PER_SWEEP {
            if tx.is_closed() {
                return false;
            }
            let rows = broker
                .fetch_events_after(cursor, DB_POLL_PAGE_SIZE as i64)
                .await;
            if tx.is_closed() {
                return false;
            }
            let row_count = rows.len();
            let mut max_eid_in_batch = cursor;
            for ev in rows {
                let eid = ev.get("event_id").and_then(Value::as_i64).unwrap_or(0);
                if eid > max_eid_in_batch {
                    max_eid_in_batch = eid;
                }
                if !self.process_event(ev, tx).await {
                    return false;
                }
            }
            if row_count < DB_POLL_PAGE_SIZE || max_eid_in_batch <= cursor {
                break;
            }
            cursor = max_eid_in_batch;
        }
        true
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use futures_util::StreamExt;

    async fn insert_event_with_id(db: &Database, eid: i64) {
        let mut tx = db.tx().await.unwrap();
        tx.execute(
            "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
            &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    fn fast_poll_broker(store: &Store) -> SseBroker {
        let mut broker = store.sse.clone();
        broker.db_poll_interval = Duration::from_millis(50);
        broker
    }

    #[test]
    fn gap_tracker_expects_tracks_gaps_and_high_water() {
        let now = Instant::now();
        let empty = HashSet::new();
        let mut tracker = GapTracker::new(10, Duration::from_secs(360));
        assert!(!tracker.expects(0));
        assert!(!tracker.expects(10));
        assert!(tracker.expects(11));

        tracker.observe(13, now, &empty);
        assert_eq!(tracker.contiguous_id, 10);
        assert_eq!(tracker.high_water, 13);
        assert!(tracker.expects(11));
        assert!(tracker.expects(12));
        assert!(!tracker.expects(13));
        assert!(tracker.expects(14));

        tracker.observe(11, now, &empty);
        assert_eq!(tracker.contiguous_id, 11);
        assert!(!tracker.expects(11));
        assert!(tracker.expects(12));
        assert!(!tracker.expects(13));
    }

    #[tokio::test]
    async fn cc007_poll_tick_paginates_past_rolled_back_gap_and_delivers_late_commits() {
        let store = Store::open(":memory:", "SSE CC007 Hub").await.unwrap();
        let broker = fast_poll_broker(&store);

        // Seed event 1..=2, leave event 3 as a gap (uncommitted/rolled back), then seed 4..=150.
        insert_event_with_id(&store.db, 1).await;
        insert_event_with_id(&store.db, 2).await;
        for eid in 4..=150 {
            insert_event_with_id(&store.db, eid).await;
        }

        let guard = broker.acquire_slot("127.0.0.1", false).unwrap();
        let mut stream = Box::pin(broker.stream(guard, Some(2)));

        // Initial fetch delivers 100 events (4..=103), leaving 3 as a gap (contiguous_id = 2)
        // and 104..=150 still undelivered.
        let mut received = Vec::new();
        for _ in 0..100 {
            let item = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .expect("initial event timely")
                .expect("stream item")
                .unwrap();
            received.push(format!("{item:?}"));
        }
        assert!(received[0].contains("id: 4"));
        assert!(received[99].contains("id: 103"));

        // Now insert 151..=230 directly in DB (simulating another Postgres replica without local broadcast).
        // Even with gap at 3 (> 100 events behind), poll_tick must paginate past 4..=103 and deliver 104..=230.
        for eid in 151..=230 {
            insert_event_with_id(&store.db, eid).await;
        }

        let mut caught_up = Vec::new();
        for _ in 104..=230 {
            let item = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .expect("paginated poll event timely")
                .expect("stream item")
                .unwrap();
            caught_up.push(format!("{item:?}"));
        }
        assert!(caught_up[0].contains("id: 104"));
        assert!(caught_up.last().unwrap().contains("id: 230"));

        // Now simulate an out-of-order Postgres commit filling gap 3!
        // Because poll_tick sweeps from tracker.contiguous_id (2), it must still deliver 3.
        insert_event_with_id(&store.db, 3).await;
        let late = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("late out-of-order commit timely")
            .expect("stream item")
            .unwrap();
        assert!(format!("{late:?}").contains("id: 3"));
    }

    #[tokio::test]
    async fn cc007_no_duplicate_replay_when_seen_set_evicts_past_gap() {
        let store = Store::open(":memory:", "SSE Evict Hub").await.unwrap();
        let broker = fast_poll_broker(&store);

        insert_event_with_id(&store.db, 1).await;
        let guard = broker.acquire_slot("127.0.0.2", false).unwrap();
        let mut stream = Box::pin(broker.stream(guard, Some(1)));

        // Leave event 2 as a permanent gap, then publish 2050 events (> MAX_SEEN_IDS = 2000)
        // via DB + broadcast so events 3..=52 are evicted from seen_set while gap 2 remains open.
        {
            let mut tx = store.db.tx().await.unwrap();
            for eid in 3..=2052 {
                tx.execute(
                    "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                    &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }

        for expected in 3..=2052 {
            let item = tokio::time::timeout(Duration::from_secs(3), stream.next())
                .await
                .expect("catch-up event timely")
                .expect("stream item")
                .unwrap();
            let dbg = format!("{item:?}");
            assert!(
                dbg.contains(&format!("id: {expected}")),
                "expected id {expected}, got {dbg}"
            );
        }

        // Wait past multiple poll ticks: evicted IDs 3..=52 MUST NOT be re-emitted as duplicates.
        let dup = tokio::time::timeout(Duration::from_millis(200), stream.next()).await;
        assert!(
            dup.is_err(),
            "must not re-emit already delivered events after seen_set eviction"
        );
    }

    #[tokio::test]
    async fn cc007_fresh_stream_syncs_gap_tracker_on_first_broadcast_eid_one_and_lagged_sweep() {
        let store = Store::open(":memory:", "SSE Fresh Hub").await.unwrap();
        let mut broker = store.sse.clone();
        // Long poll interval ensures recovery below proves RecvError::Lagged pagination.
        broker.db_poll_interval = Duration::from_secs(60);

        // Fresh subscriber with empty DB (start_after == 0, high_water == 0).
        let guard = broker.acquire_slot("127.0.0.3", false).unwrap();
        let mut stream = Box::pin(broker.stream(guard, None));

        // First broadcast event arrives with eid == 1.
        broker.publish(json!({
            "event_id": 1,
            "event_type": "unit_spawned",
            "summary": "first"
        }));
        let first = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("first event timely")
            .expect("stream item")
            .unwrap();
        assert!(format!("{first:?}").contains("id: 1"));

        // Flood broadcast channel (> 2048) while also writing 150 events to DB (with gap at 2)
        // to trigger RecvError::Lagged and verify paginated catch-up past 100 rows.
        {
            let mut tx = store.db.tx().await.unwrap();
            for eid in 3..=152 {
                tx.execute(
                    "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                    &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        for i in 0..2100 {
            broker.publish(json!({
                "event_id": 1,
                "event_type": "unit_spawned",
                "summary": format!("lag-{i}")
            }));
        }

        let mut recovered = Vec::new();
        for _ in 3..=152 {
            let item = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .expect("lagged recovery event timely")
                .expect("stream item")
                .unwrap();
            recovered.push(format!("{item:?}"));
        }
        assert!(recovered[0].contains("id: 3"));
        assert!(recovered.last().unwrap().contains("id: 152"));
    }

    #[tokio::test]
    async fn cc007_delivers_more_than_one_sweep_batch_behind_open_gap_and_late_commit() {
        let store = Store::open(":memory:", "SSE Large Batch Gap Hub")
            .await
            .unwrap();
        let broker = fast_poll_broker(&store);

        insert_event_with_id(&store.db, 1).await;
        let guard = broker.acquire_slot("127.0.0.4", false).unwrap();
        let mut stream = Box::pin(broker.stream(guard, Some(1)));

        // Leave event 2 as an open/rolled-back gap and insert 5200 events (3..=5202),
        // exceeding MAX_DB_POLL_PAGES_PER_SWEEP * DB_POLL_PAGE_SIZE (5000).
        {
            let mut tx = store.db.tx().await.unwrap();
            for eid in 3..=5202 {
                tx.execute(
                    "INSERT INTO events (event_id, event_type, project_slug, unit_id, agent_handle, summary, payload_json, created_at) VALUES (?, 'unit_spawned', 'p', ?, 'h', 's', '{}', '2026-01-01T00:00:00Z')",
                    &[DbValue::Int(eid), DbValue::from(format!("u-{eid}"))],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }

        for expected in 3..=5202 {
            let item = tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .expect("event beyond 5000-row sweep cap must not stall")
                .expect("stream item")
                .unwrap();
            let dbg = format!("{item:?}");
            assert!(
                dbg.contains(&format!("id: {expected}")),
                "expected id {expected}, got {dbg}"
            );
        }

        // Now commit the late event 2 and verify it arrives without any duplicate replays.
        insert_event_with_id(&store.db, 2).await;
        let late = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("late commit for gap 2 timely")
            .expect("stream item")
            .unwrap();
        assert!(format!("{late:?}").contains("id: 2"));

        let dup = tokio::time::timeout(Duration::from_millis(200), stream.next()).await;
        assert!(
            dup.is_err(),
            "must not emit duplicate events after delivering 5200 events and late gap commit"
        );
    }
}

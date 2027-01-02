//! Thread-safe monotonic single-flight TTL / stale-while-revalidate read cache with
//! protected core hot-route partitioning.
//!
//! Designed to protect high-traffic public read endpoints (`/v1/head`, `/v1/projects`,
//! `/v1/leaderboard`, or application-defined core routes) from cache eviction by dynamic
//! query floods, while preventing global write-generation cache wiping and cross-generation
//! single-flight stampedes.

use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const DEFAULT_TTL_SECONDS: f64 = 5.0;
pub const DEFAULT_MAX_ENTRIES: usize = 512;
pub const MIN_CORE_ENTRIES: usize = 128;
const MAX_CACHE_TTL_SECONDS: f64 = 86_400.0;

pub const DEFAULT_PROTECTED_ROUTES: &[&str] = &[
    "/v1/head",
    "/v1/projects",
    "/v1/projects/{slug}",
    "/v1/leaderboard",
    "/v1/graveyard",
    "/v1/events",
];

pub const DEFAULT_PROTECTED_PREFIXES: &[&str] = &["head:", "projects:", "project:"];

/// Parse a read-cache TTL in seconds from an environment variable (falling back to `DEFAULT_TTL_SECONDS`).
pub fn read_cache_ttl_from_env_var(env_var: &str) -> Duration {
    let raw = std::env::var(env_var).unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Duration::from_secs_f64(DEFAULT_TTL_SECONDS);
    }
    match trimmed.parse::<f64>() {
        Ok(secs) if secs.is_finite() && secs >= 0.0 => {
            Duration::from_secs_f64(secs.min(MAX_CACHE_TTL_SECONDS))
        }
        _ => Duration::from_secs_f64(DEFAULT_TTL_SECONDS),
    }
}

/// Default TTL parsed from `CSC_READ_CACHE_TTL`.
pub fn read_cache_ttl_from_env() -> Duration {
    read_cache_ttl_from_env_var("CSC_READ_CACHE_TTL")
}

/// Cache key scoped solely by `(route, params)` — intentionally decoupled from
/// `write_generation` so single-flight coalescing never splits across concurrent writes
/// and generation bumps never wipe the entire cache.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    route: String,
    params: String,
}

#[derive(Clone)]
struct CacheEntry<V> {
    generation: u64,
    expires_at: Instant,
    stale_until: Instant,
    value: V,
}

#[derive(Clone)]
enum FlightState<V> {
    Pending,
    Ready(V),
    Aborted,
}

struct LruPartition<V> {
    map: HashMap<CacheKey, CacheEntry<V>>,
    order: VecDeque<CacheKey>,
    cap: usize,
}

impl<V: Clone> LruPartition<V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn get_fresh(&mut self, key: &CacheKey, required_gen: Option<u64>, now: Instant) -> Option<V> {
        let state = self.map.get(key).map(|entry| {
            let gen_ok = required_gen.is_none_or(|g| entry.generation >= g);
            let time_ok = entry.expires_at > now;
            let hard_expired = entry.stale_until <= now;
            if gen_ok && time_ok {
                (Some(entry.value.clone()), false)
            } else {
                (None, hard_expired)
            }
        });
        match state {
            Some((Some(val), _)) => {
                self.touch(key);
                Some(val)
            }
            Some((None, true)) => {
                self.map.remove(key);
                self.order.retain(|k| k != key);
                None
            }
            _ => None,
        }
    }

    /// Look up an entry for stale-while-revalidate serving.
    /// Returns `(value, needs_background_refresh)`.
    fn get_swr(
        &mut self,
        key: &CacheKey,
        required_gen: Option<u64>,
        now: Instant,
    ) -> Option<(V, bool)> {
        let state = self.map.get(key).map(|entry| {
            let gen_ok = required_gen.is_none_or(|g| entry.generation >= g);
            let fresh = gen_ok && entry.expires_at > now;
            let stale_ok = entry.stale_until > now;
            if fresh {
                Some((entry.value.clone(), false))
            } else if stale_ok {
                Some((entry.value.clone(), true))
            } else {
                None
            }
        });
        match state {
            Some(Some((val, needs_refresh))) => {
                self.touch(key);
                Some((val, needs_refresh))
            }
            Some(None) => {
                self.map.remove(key);
                self.order.retain(|k| k != key);
                None
            }
            None => None,
        }
    }

    fn insert(&mut self, key: CacheKey, entry: CacheEntry<V>, now: Instant) {
        if let Some(existing) = self.map.get(&key) {
            if existing.generation > entry.generation && existing.expires_at > now {
                return;
            }
        }
        self.map.insert(key.clone(), entry);
        self.touch(&key);
        if self.map.len() > self.cap {
            self.prune(now);
        }
    }

    fn touch(&mut self, key: &CacheKey) {
        self.order.retain(|k| k != key);
        self.order.push_back(key.clone());
    }

    fn prune(&mut self, now: Instant) {
        let stale: Vec<CacheKey> = self
            .map
            .iter()
            .filter(|(_, v)| v.stale_until <= now)
            .map(|(k, _)| k.clone())
            .collect();
        if !stale.is_empty() {
            for k in &stale {
                self.map.remove(k);
            }
            self.order.retain(|item| self.map.contains_key(item));
        }
        while self.map.len() > self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn remove(&mut self, key: &CacheKey) {
        if self.map.remove(key).is_some() {
            self.order.retain(|k| k != key);
        }
    }

    fn remove_route(&mut self, route: &str) {
        self.map.retain(|k, _| k.route != route);
        self.order.retain(|k| k.route != route);
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

struct CacheInner<V> {
    last_generation: Option<u64>,
    clear_epoch: u64,
    entries: LruPartition<V>,
    core_entries: LruPartition<V>,
    /// Per-`(route, params)` single-flight channels (decoupled from `write_generation`).
    in_flight: HashMap<CacheKey, Arc<watch::Sender<FlightState<V>>>>,
}

impl<V: Clone> CacheInner<V> {
    /// Advance `last_generation` monotonically WITHOUT wiping cached partitions, so
    /// TTL-only and stale-while-revalidate entries remain warm across concurrent writes.
    fn advance_generation_locked(&mut self, gen: u64) {
        match self.last_generation {
            None => {
                self.last_generation = Some(gen);
            }
            Some(prev) if gen > prev => {
                self.last_generation = Some(gen);
            }
            Some(_) => {}
        }
    }
}

struct FlightLeaderGuard<V: Clone> {
    inner: Arc<Mutex<CacheInner<V>>>,
    key: CacheKey,
    tx: Arc<watch::Sender<FlightState<V>>>,
    completed: bool,
}

impl<V: Clone> Drop for FlightLeaderGuard<V> {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut st = self.inner.lock();
                if st
                    .in_flight
                    .get(&self.key)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &self.tx))
                {
                    st.in_flight.remove(&self.key);
                }
            }
            let _ = self.tx.send(FlightState::Aborted);
        }
    }
}

/// Async single-flight TTL / stale-while-revalidate read cache keyed by `(route, params)`.
#[derive(Clone)]
pub struct ReadCache {
    generation: Arc<AtomicU64>,
    ttl: Duration,
    protected_routes: Arc<Vec<String>>,
    protected_prefixes: Arc<Vec<String>>,
    ttl_only_routes: Arc<Vec<String>>,
    ttl_only_prefixes: Arc<Vec<String>>,
    inner: Arc<Mutex<CacheInner<serde_json::Value>>>,
}

impl ReadCache {
    pub fn new(generation: Arc<AtomicU64>, ttl: Option<Duration>) -> Self {
        Self::with_limits(
            generation,
            ttl,
            DEFAULT_MAX_ENTRIES,
            MIN_CORE_ENTRIES.max(DEFAULT_MAX_ENTRIES),
        )
    }

    pub fn with_limits(
        generation: Arc<AtomicU64>,
        ttl: Option<Duration>,
        max_entries: usize,
        max_core_entries: usize,
    ) -> Self {
        Self::with_config(
            generation,
            ttl,
            max_entries,
            max_core_entries,
            DEFAULT_PROTECTED_ROUTES,
            DEFAULT_PROTECTED_PREFIXES,
        )
    }

    pub fn with_config(
        generation: Arc<AtomicU64>,
        ttl: Option<Duration>,
        max_entries: usize,
        max_core_entries: usize,
        protected_routes: &[&str],
        protected_prefixes: &[&str],
    ) -> Self {
        let eff_max = max_entries.max(1);
        let eff_core = max_core_entries.max(1);
        Self {
            generation,
            ttl: ttl.unwrap_or_else(read_cache_ttl_from_env),
            protected_routes: Arc::new(protected_routes.iter().map(|s| (*s).to_string()).collect()),
            protected_prefixes: Arc::new(
                protected_prefixes
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            ),
            ttl_only_routes: Arc::new(Vec::new()),
            ttl_only_prefixes: Arc::new(Vec::new()),
            inner: Arc::new(Mutex::new(CacheInner {
                last_generation: None,
                clear_epoch: 0,
                entries: LruPartition::new(eff_max),
                core_entries: LruPartition::new(eff_core),
                in_flight: HashMap::new(),
            })),
        }
    }

    /// Configure routes/prefixes whose `get_or_compute` calls use pure TTL freshness
    /// decoupled from global `write_generation` invalidation.
    pub fn with_ttl_only_routes(mut self, routes: &[&str], prefixes: &[&str]) -> Self {
        self.ttl_only_routes = Arc::new(routes.iter().map(|s| (*s).to_string()).collect());
        self.ttl_only_prefixes = Arc::new(prefixes.iter().map(|s| (*s).to_string()).collect());
        self
    }

    pub fn is_protected_route(&self, route: &str) -> bool {
        self.protected_routes.iter().any(|r| r == route)
            || self
                .protected_prefixes
                .iter()
                .any(|p| route.starts_with(p.as_str()))
    }

    pub fn is_ttl_only_route(&self, route: &str) -> bool {
        self.ttl_only_routes.iter().any(|r| r == route)
            || self
                .ttl_only_prefixes
                .iter()
                .any(|p| route.starts_with(p.as_str()))
    }

    pub async fn get_or_compute<F, Fut, E>(
        &self,
        route: &str,
        params: &str,
        compute: F,
    ) -> Result<serde_json::Value, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<serde_json::Value, E>>,
    {
        let enforce_generation = !self.is_ttl_only_route(route);
        self.get_or_compute_inner(
            route,
            params,
            self.ttl,
            Duration::ZERO,
            enforce_generation,
            compute,
        )
        .await
    }

    /// Route-scoped TTL cache lookup decoupled from global `write_generation` invalidation,
    /// with full single-flight deduplication keyed on `(route, params)`.
    pub async fn get_or_compute_ttl<F, Fut, E>(
        &self,
        route: &str,
        params: &str,
        ttl: Duration,
        compute: F,
    ) -> Result<serde_json::Value, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<serde_json::Value, E>>,
    {
        self.get_or_compute_inner(route, params, ttl, Duration::ZERO, false, compute)
            .await
    }

    /// Stale-while-revalidate lookup:
    /// - Returns immediately on a fresh hit (`now < expires_at`).
    /// - On a stale-usable hit (`now < expires_at + stale_ttl`, including entries superseded by a
    ///   `write_generation` bump), returns the cached value immediately and spawns at most one
    ///   single-flight background refresh task.
    /// - On a cold or hard-expired miss, coalesces concurrent callers via single-flight so only
    ///   one caller runs `compute`.
    pub async fn get_or_compute_swr<F, Fut, E>(
        &self,
        route: &str,
        params: &str,
        fresh_ttl: Duration,
        stale_ttl: Duration,
        compute: F,
    ) -> Result<serde_json::Value, E>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<serde_json::Value, E>> + Send + 'static,
        E: Send + 'static,
    {
        if fresh_ttl.is_zero() && stale_ttl.is_zero() {
            return compute().await;
        }

        let is_core = self.is_protected_route(route);
        let enforce_generation = !self.is_ttl_only_route(route);
        let key = CacheKey {
            route: route.to_string(),
            params: params.to_string(),
        };

        let stale_hit = {
            let now = Instant::now();
            let mut st = self.inner.lock();
            let gen = self.generation.load(Ordering::Acquire);
            st.advance_generation_locked(gen);
            let required_gen = if enforce_generation { Some(gen) } else { None };
            let rollback = enforce_generation && st.last_generation.is_some_and(|last| gen < last);
            if rollback {
                None
            } else {
                let swr = if is_core {
                    st.core_entries.get_swr(&key, required_gen, now)
                } else {
                    st.entries.get_swr(&key, required_gen, now)
                };
                match swr {
                    Some((val, false)) => return Ok(val),
                    Some((val, true)) => {
                        let bg_guard = if st.in_flight.contains_key(&key) {
                            None
                        } else {
                            let (tx, _rx) = watch::channel(FlightState::Pending);
                            let tx = Arc::new(tx);
                            st.in_flight.insert(key.clone(), Arc::clone(&tx));
                            Some((
                                FlightLeaderGuard {
                                    inner: Arc::clone(&self.inner),
                                    key: key.clone(),
                                    tx,
                                    completed: false,
                                },
                                gen,
                                st.clear_epoch,
                            ))
                        };
                        Some((val, bg_guard))
                    }
                    None => None,
                }
            }
        };

        if let Some((stale_val, bg_opt)) = stale_hit {
            if let Some((leader_guard, start_gen, start_clear_epoch)) = bg_opt {
                let cache = self.clone();
                tokio::spawn(async move {
                    if let Ok(fresh_val) = compute().await {
                        cache.complete_flight(
                            leader_guard,
                            is_core,
                            start_gen,
                            start_clear_epoch,
                            fresh_ttl,
                            stale_ttl,
                            fresh_val,
                        );
                    }
                });
            }
            return Ok(stale_val);
        }

        self.get_or_compute_inner(
            route,
            params,
            fresh_ttl,
            stale_ttl,
            enforce_generation,
            compute,
        )
        .await
    }

    async fn get_or_compute_inner<F, Fut, E>(
        &self,
        route: &str,
        params: &str,
        ttl: Duration,
        stale_ttl: Duration,
        enforce_generation: bool,
        compute: F,
    ) -> Result<serde_json::Value, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<serde_json::Value, E>>,
    {
        if ttl.is_zero() && stale_ttl.is_zero() {
            return compute().await;
        }

        let is_core = self.is_protected_route(route);
        let key = CacheKey {
            route: route.to_string(),
            params: params.to_string(),
        };

        enum Decision {
            Hit(serde_json::Value),
            Bypass,
            Wait(watch::Receiver<FlightState<serde_json::Value>>),
            Lead {
                guard: FlightLeaderGuard<serde_json::Value>,
                start_gen: u64,
                start_clear_epoch: u64,
            },
        }

        let mut compute_opt = Some(compute);

        loop {
            let decision = {
                let now = Instant::now();
                let mut st = self.inner.lock();
                let gen = self.generation.load(Ordering::Acquire);
                st.advance_generation_locked(gen);
                if enforce_generation && st.last_generation.is_some_and(|last| gen < last) {
                    Decision::Bypass
                } else {
                    let required_gen = if enforce_generation { Some(gen) } else { None };
                    let hit = if is_core {
                        st.core_entries.get_fresh(&key, required_gen, now)
                    } else {
                        st.entries.get_fresh(&key, required_gen, now)
                    };
                    if let Some(val) = hit {
                        Decision::Hit(val)
                    } else if let Some(tx) = st.in_flight.get(&key) {
                        Decision::Wait(tx.subscribe())
                    } else {
                        let (tx, _rx) = watch::channel(FlightState::Pending);
                        let tx = Arc::new(tx);
                        st.in_flight.insert(key.clone(), Arc::clone(&tx));
                        Decision::Lead {
                            guard: FlightLeaderGuard {
                                inner: Arc::clone(&self.inner),
                                key: key.clone(),
                                tx,
                                completed: false,
                            },
                            start_gen: gen,
                            start_clear_epoch: st.clear_epoch,
                        }
                    }
                }
            };

            match decision {
                Decision::Hit(val) => return Ok(val),
                Decision::Bypass => {
                    let f = compute_opt.take().expect("compute called once");
                    return f().await;
                }
                Decision::Wait(mut rx) => {
                    if let Ok(state_ref) = rx.wait_for(|s| !matches!(s, FlightState::Pending)).await
                    {
                        if let FlightState::Ready(val) = &*state_ref {
                            return Ok(val.clone());
                        }
                    }
                    // Leader failed or was cancelled; loop to re-check cache or become leader.
                }
                Decision::Lead {
                    guard,
                    start_gen,
                    start_clear_epoch,
                } => {
                    let f = compute_opt.take().expect("compute called once");
                    let value = f().await?;
                    self.complete_flight(
                        guard,
                        is_core,
                        start_gen,
                        start_clear_epoch,
                        ttl,
                        stale_ttl,
                        value.clone(),
                    );
                    return Ok(value);
                }
            }
        }
    }

    /// Atomically fence, store, and complete an in-flight leader computation (`W3-CSC-M01`).
    ///
    /// A leader is only allowed to persist its result and deliver `FlightState::Ready` if
    /// `clear_epoch` has not changed AND its exact `watch::Sender` (`Arc::ptr_eq`) is still
    /// installed in `st.in_flight`. Any concurrent `invalidate`, `invalidate_route`, or `clear`
    /// detaches the flight from `st.in_flight`, preventing stale pre-mutation values (including
    /// SWR background refreshes) from resurrecting into the cache or reaching waiters.
    #[allow(clippy::too_many_arguments)]
    fn complete_flight(
        &self,
        mut guard: FlightLeaderGuard<serde_json::Value>,
        is_core: bool,
        start_gen: u64,
        start_clear_epoch: u64,
        ttl: Duration,
        stale_ttl: Duration,
        value: serde_json::Value,
    ) {
        guard.completed = true;
        let still_active = {
            let mut st = self.inner.lock();
            let cur_gen = self.generation.load(Ordering::Acquire);
            st.advance_generation_locked(cur_gen);
            let active = st.clear_epoch == start_clear_epoch
                && st
                    .in_flight
                    .get(&guard.key)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &guard.tx));
            if active {
                st.in_flight.remove(&guard.key);
                let now_store = Instant::now();
                let expires_at = now_store + ttl;
                let stale_until = expires_at + stale_ttl;
                // Always persist the computed entry under `start_gen` even if `cur_gen` moved
                // forward during compute: TTL-only and SWR callers immediately get a warm entry
                // instead of discarding work, while strict generation-checked callers remain
                // monotonic.
                let entry = CacheEntry {
                    generation: start_gen,
                    expires_at,
                    stale_until,
                    value: value.clone(),
                };
                if is_core {
                    st.core_entries.insert(guard.key.clone(), entry, now_store);
                } else {
                    st.entries.insert(guard.key.clone(), entry, now_store);
                }
            }
            active
        };
        if still_active {
            let _ = guard.tx.send(FlightState::Ready(value));
        } else {
            let _ = guard.tx.send(FlightState::Aborted);
        }
    }

    /// Invalidate a single `(route, params)` cache entry and detach any in-flight computation
    /// for that key without touching other routes (`W3-CSC-M01`).
    pub fn invalidate(&self, route: &str, params: &str) {
        let key = CacheKey {
            route: route.to_string(),
            params: params.to_string(),
        };
        let detached = {
            let mut st = self.inner.lock();
            st.entries.remove(&key);
            st.core_entries.remove(&key);
            st.in_flight.remove(&key)
        };
        if let Some(tx) = detached {
            let _ = tx.send(FlightState::Aborted);
        }
    }

    /// Invalidate all cached entries for a given `route` and detach all matching in-flight
    /// computations without wiping unrelated routes (`W3-CSC-M01`).
    pub fn invalidate_route(&self, route: &str) {
        let detached: Vec<Arc<watch::Sender<FlightState<serde_json::Value>>>> = {
            let mut st = self.inner.lock();
            st.entries.remove_route(route);
            st.core_entries.remove_route(route);
            let mut out = Vec::new();
            st.in_flight.retain(|k, tx| {
                if k.route == route {
                    out.push(Arc::clone(tx));
                    false
                } else {
                    true
                }
            });
            out
        };
        for tx in detached {
            let _ = tx.send(FlightState::Aborted);
        }
    }

    pub fn clear(&self) {
        let detached: Vec<Arc<watch::Sender<FlightState<serde_json::Value>>>> = {
            let mut st = self.inner.lock();
            st.clear_epoch = st.clear_epoch.wrapping_add(1);
            st.entries.clear();
            st.core_entries.clear();
            st.in_flight.drain().map(|(_, tx)| tx).collect()
        };
        for tx in detached {
            let _ = tx.send(FlightState::Aborted);
        }
    }

    /// Snapshot diagnostics `(last_generation, core_entries_len, dynamic_entries_len)`.
    pub fn stats(&self) -> (Option<u64>, usize, usize) {
        let st = self.inner.lock();
        (st.last_generation, st.core_entries.len(), st.entries.len())
    }
}

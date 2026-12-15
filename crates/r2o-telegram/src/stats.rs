//! Ограниченная внутрипроцессная статистика и локальный Unix-сокет чтения.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use r2o_core::telegram_cf::{ATTEMPT_LIMIT, HISTORY_LIMIT};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::info;

const MAX_COUNTER_KEYS: usize = 96;
const MAX_TTFB_SAMPLES: usize = 128;
const MAX_ACTIVE_ROUTE_SESSIONS: usize = 64;
const MAX_ROUTE_EVENTS: usize = 6;
/// C `TG_ROUTE_HEALTH_COOLDOWN_MS`.
const R2O_ROUTE_COOLDOWN_MS: u32 = 30_000;
/// C `TG_CLIENT_LATENCY_SAMPLE_COUNT`.
const CLIENT_LATENCY_SAMPLES: usize = 128;
/// C `TG_EPOLL_MAX_ROUTE_COOLDOWNS`.
const MAX_ROUTE_COOLDOWNS: usize = 256;

static GLOBAL: LazyLock<Arc<RuntimeStats>> = LazyLock::new(|| Arc::new(RuntimeStats::new()));

#[cfg(target_has_atomic = "64")]
type AtomicCounterU64 = std::sync::atomic::AtomicU64;
#[cfg(target_has_atomic = "64")]
type AtomicCounterI64 = std::sync::atomic::AtomicI64;

#[cfg(not(target_has_atomic = "64"))]
#[derive(Default)]
struct AtomicCounterU64(Mutex<u64>);

#[cfg(not(target_has_atomic = "64"))]
impl AtomicCounterU64 {
    fn new(value: u64) -> Self {
        Self(Mutex::new(value))
    }

    fn load(&self, _ordering: Ordering) -> u64 {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn store(&self, value: u64, _ordering: Ordering) {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = value;
    }

    fn fetch_add(&self, value: u64, _ordering: Ordering) -> u64 {
        let mut current = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = *current;
        *current = current.wrapping_add(value);
        previous
    }
}

#[cfg(not(target_has_atomic = "64"))]
#[derive(Default)]
struct AtomicCounterI64(Mutex<i64>);

#[cfg(not(target_has_atomic = "64"))]
impl AtomicCounterI64 {
    fn load(&self, _ordering: Ordering) -> i64 {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn store(&self, value: i64, _ordering: Ordering) {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = value;
    }
}

pub fn global() -> Arc<RuntimeStats> {
    Arc::clone(&GLOBAL)
}

#[derive(Default)]
pub struct RuntimeStats {
    started_at: AtomicCounterU64,
    listener_ready: AtomicBool,
    mtproto_address: Mutex<Option<std::net::SocketAddr>>,
    active_connections: AtomicUsize,
    max_connections: AtomicUsize,
    memory_budget: std::sync::Mutex<Option<Arc<crate::memory_budget::MemoryBudget>>>,
    accepted_connections: AtomicCounterU64,
    bytes_from_clients: AtomicCounterU64,
    bytes_from_upstreams: AtomicCounterU64,
    active_wss_connections: AtomicUsize,
    wss_attempts: AtomicCounterU64,
    wss_failures: AtomicCounterU64,
    wss_responses: AtomicCounterU64,
    cf_wss_responses: AtomicCounterU64,
    last_success_ms: AtomicCounterU64,
    last_success_dc: AtomicUsize,
    last_success_route: AtomicUsize,
    last_success_latency_ms: AtomicCounterU64,
    last_failure_ms: AtomicCounterU64,
    last_failure_dc: AtomicUsize,
    last_failure_route: AtomicUsize,
    last_failure_stage: AtomicUsize,
    client_latency: Mutex<ClientLatency>,
    route_cooldowns: Mutex<BTreeMap<(u32, bool, u32), RouteCooldown>>,
    route_cooldowns_truncated: AtomicBool,
    wss_established: AtomicCounterU64,
    mtproto_success: AtomicCounterU64,
    mtproto_failure: AtomicCounterU64,
    last_mtproto_response_at: AtomicCounterU64,
    dc_generation: AtomicCounterU64,
    dc_fetched_at: AtomicCounterI64,
    counters: Mutex<BTreeMap<String, u64>>,
    ttfb_samples: Mutex<BTreeMap<String, VecDeque<u64>>>,
    sessions_by_route: Mutex<BTreeMap<String, u64>>,
    workers: Mutex<BTreeMap<String, WorkerState>>,
    cf_domains: Mutex<Vec<String>>,
    cf_fetched_at: AtomicCounterU64,
    next_route_session_id: AtomicCounterU64,
    route_sessions: Mutex<BTreeMap<u64, RouteSession>>,
    history: Mutex<VecDeque<ClosedSession>>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct WorkerState {
    pub state: &'static str,
    pub last_success_at: u64,
    pub last_failure_at: u64,
    pub last_failure: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LatencyPercentiles {
    pub count: usize,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatsSnapshot {
    pub process_started_at: u64,
    pub listener_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtproto_address: Option<std::net::SocketAddr>,
    pub active_connections: usize,
    pub active_sessions: Vec<ActiveRouteSession>,
    pub route_sessions_truncated: bool,
    pub max_connections: usize,
    pub buffer_bytes_current: usize,
    pub buffer_bytes_peak: usize,
    pub accepted_connections: u64,
    pub wss_established: u64,
    pub mtproto_success: u64,
    pub mtproto_failure: u64,
    pub last_mtproto_response_at: u64,
    pub dc_map: DcMapStats,
    pub cf_domain_pool: CfPoolStats,
    pub workers: BTreeMap<String, WorkerState>,
    pub sessions_by_dc_transport: BTreeMap<String, u64>,
    pub failures: BTreeMap<String, u64>,
    pub ttfb: BTreeMap<String, LatencyPercentiles>,
    pub rss_kib: Option<u64>,
    pub rss_hwm_kib: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActiveRouteSession {
    pub id: u64,
    pub dc: Option<u32>,
    pub is_media: Option<bool>,
    pub bytes_from_clients: u64,
    pub bytes_from_upstreams: u64,
    pub stage: &'static str,
    pub direct_state: &'static str,
    pub direct_transport: Option<&'static str>,
    pub fallback_state: &'static str,
    pub fallback_transport: Option<&'static str>,
    pub selected_transport: Option<&'static str>,
    pub telegram_response_seen: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_response_ms: Option<u64>,
    pub events: VecDeque<ActiveRouteEvent>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActiveRouteEvent {
    pub sequence: u64,
    #[serde(skip)]
    pub timestamp_ms: u64,
    pub branch: &'static str,
    pub transport: &'static str,
    pub state: &'static str,
    #[serde(skip)]
    pub failure_stage: u32,
}

// Only numeric Telegram destinations, pool indices and fixed result codes.
// Never retain client addresses, hostnames, MTProto bytes or free-form errors.
#[derive(Serialize)]
struct DialAttempt {
    transport: &'static str,
    candidate: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_port: Option<u16>,
    start_ms: u32,
    duration_ms: u32,
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
}

#[derive(Default, Serialize)]
struct SessionDetails {
    destination_ip: Option<IpAddr>,
    destination_port: Option<u16>,
    dc_lookup: Option<&'static str>,
    route_reason: Option<&'static str>,
    attempts: VecDeque<DialAttempt>,
    attempts_dropped: u32,
    worker: Option<u16>,
    #[serde(serialize_with = "serialize_ray")]
    cf_ray: Option<u64>,
    last_progress_ms: Option<u64>,
    observer: &'static str,
    end: &'static str,
    timeout: Option<&'static str>,
    socket_errno: Option<i32>,
    socket_error: Option<String>,
    ws_close_code: Option<u16>,
}

fn serialize_ray<S: serde::Serializer>(
    ray: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match ray {
        Some(id) => serializer.collect_str(&format_args!("{id:016x}")),
        None => serializer.serialize_none(),
    }
}

#[derive(Serialize)]
struct ClosedSession {
    id: u64,
    ended_at_ms: u64,
    duration_ms: u64,
    dc: Option<u32>,
    is_media: Option<bool>,
    route: Option<&'static str>,
    bytes_from_clients: u64,
    bytes_from_upstreams: u64,
    telegram_response_seen: bool,
    #[serde(flatten)]
    details: SessionDetails,
}

struct RouteSession {
    details: SessionDetails,
    snapshot: ActiveRouteSession,
    next_event_sequence: u64,
}

impl RouteSession {
    fn new(id: u64) -> Self {
        Self {
            details: SessionDetails {
                observer: "inactive",
                end: "released",
                ..SessionDetails::default()
            },
            snapshot: ActiveRouteSession {
                id,
                dc: None,
                is_media: None,
                bytes_from_clients: 0,
                bytes_from_upstreams: 0,
                stage: "accepted",
                direct_state: "idle",
                direct_transport: None,
                fallback_state: "idle",
                fallback_transport: None,
                selected_transport: None,
                telegram_response_seen: false,
                upstream_host: None,
                edge_ip: None,
                wire: None,
                first_response_ms: None,
                events: VecDeque::with_capacity(MAX_ROUTE_EVENTS),
            },
            next_event_sequence: 1,
        }
    }

    fn event(&mut self, branch: &'static str, transport: &'static str, state: &'static str) {
        if self.snapshot.events.len() == MAX_ROUTE_EVENTS {
            self.snapshot.events.pop_front();
        }
        // C `route_session_event`: failed-событие несёт route_failure_stage;
        // для сетевых ошибок WSS это стадия WebSocket (4).
        let failure_stage = u32::from(state == "failed").saturating_mul(4);
        self.snapshot.events.push_back(ActiveRouteEvent {
            sequence: self.next_event_sequence,
            timestamp_ms: monotonic_ms(),
            branch,
            transport,
            state,
            failure_stage,
        });
        self.next_event_sequence = self.next_event_sequence.saturating_add(1);
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DcMapStats {
    pub generation: u64,
    pub fetched_at: i64,
    pub freshness_seconds: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CfPoolStats {
    pub domains: Vec<String>,
    pub fetched_at: u64,
    pub freshness_seconds: Option<u64>,
}

#[derive(Default)]
struct ClientLatency {
    samples: VecDeque<u64>,
    total: u64,
}

#[derive(Clone, Copy)]
struct RouteCooldown {
    until_ms: u64,
    failure_stage: u32,
}

/// D2O `stats_socket.c`: точная схема и порядок полей.
#[derive(Clone, Debug, Serialize)]
pub struct R2oStatsSnapshot {
    pub active_connections: usize,
    pub process_started_at: u64,
    pub accepted_connections: u64,
    pub active_sessions: Vec<R2oActiveSession>,
    pub route_sessions_truncated: bool,
    pub route_cooldown_ms: u32,
    pub route_cooldowns: Vec<R2oRouteCooldown>,
    pub route_cooldowns_truncated: bool,
    pub max_connections: usize,
    pub active_wss_connections: usize,
    pub max_wss_connections: usize,
    pub buffer_bytes_current: usize,
    pub buffer_bytes_peak: usize,
    pub buffer_bytes_limit: usize,
    pub connections_started: u64,
    pub bytes_from_clients: u64,
    pub bytes_from_upstreams: u64,
    pub wss_attempts: u64,
    pub wss_failures: u64,
    pub wss_responses: u64,
    pub cf_wss_responses: u64,
    pub last_success_dc: u32,
    pub last_success_route: u32,
    pub last_success_latency_ms: u64,
    pub last_success_age_ms: u64,
    pub last_failure_dc: u32,
    pub last_failure_route: u32,
    pub last_failure_stage: u32,
    pub last_failure_age_ms: u64,
    pub client_response_latency_total: u64,
    pub client_response_latency_samples: usize,
    pub client_response_latency_last_us: u64,
    pub client_response_latency_p50_us: u64,
    pub client_response_latency_p95_us: u64,
    // Явные R2O-расширения, которые читает панель.
    pub listener_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtproto_address: Option<std::net::SocketAddr>,
    pub wss_established: u64,
    pub mtproto_success: u64,
    pub mtproto_failure: u64,
    pub last_mtproto_response_at: u64,
    pub dc_map: DcMapStats,
    pub cf_domain_pool: CfPoolStats,
    pub workers: BTreeMap<String, WorkerState>,
    pub sessions_by_dc_transport: BTreeMap<String, u64>,
    pub failures: BTreeMap<String, u64>,
    pub ttfb: BTreeMap<String, LatencyPercentiles>,
    pub rss_kib: Option<u64>,
    pub rss_hwm_kib: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct R2oActiveSession {
    pub id: u64,
    pub dc: Option<u32>,
    pub is_media: Option<bool>,
    pub stage: &'static str,
    pub direct_state: &'static str,
    pub direct_transport: Option<&'static str>,
    pub fallback_state: &'static str,
    pub fallback_transport: Option<&'static str>,
    pub selected_transport: Option<&'static str>,
    pub telegram_response_seen: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_response_ms: Option<u64>,
    pub bytes_from_clients: u64,
    pub bytes_from_upstreams: u64,
    pub events: Vec<R2oRouteEvent>,
}

#[derive(Clone, Debug, Serialize)]
pub struct R2oRouteEvent {
    pub sequence: u64,
    pub age_ms: u64,
    pub failure_stage: u32,
    pub branch: &'static str,
    pub transport: &'static str,
    pub state: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct R2oRouteCooldown {
    pub dc: u32,
    pub is_media: bool,
    pub transport: &'static str,
    pub remaining_ms: u64,
    pub failure_stage: u32,
}

impl RuntimeStats {
    pub fn new() -> Self {
        Self {
            started_at: AtomicCounterU64::new(unix_time()),
            next_route_session_id: AtomicCounterU64::new(0),
            ..Self::default()
        }
    }

    pub fn set_started_at(&self, started_at: u64) {
        self.started_at.store(started_at, Ordering::Release);
    }

    pub fn set_listener_ready(&self, ready: bool) {
        self.listener_ready.store(ready, Ordering::Release);
    }

    pub(crate) fn set_mtproto_address(&self, address: Option<std::net::SocketAddr>) {
        *self.mtproto_address.lock().expect("MTProto address lock") = address;
    }

    pub fn listener_ready(&self) -> bool {
        self.listener_ready.load(Ordering::Acquire)
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    // The remote overview needs no session details, history or latency samples.
    #[cfg(any(unix, test))]
    fn monitor_status(&self) -> &'static str {
        if !self.listener_ready() {
            return "connecting";
        }
        if self.active_connections() > 0 {
            return if self
                .route_sessions
                .lock()
                .expect("маршруты заняты")
                .values()
                .any(|session| session.snapshot.telegram_response_seen)
            {
                "connected"
            } else {
                "connecting"
            };
        }
        // As in the full overview, a later success supersedes a route error.
        if self.last_failure_stage.load(Ordering::Acquire) != 0
            && self.last_failure_ms.load(Ordering::Acquire)
                >= self.last_success_ms.load(Ordering::Acquire)
        {
            return "unavailable";
        }
        "local"
    }

    pub fn set_max_connections(&self, max: usize) {
        self.max_connections.store(max, Ordering::Release);
    }

    pub fn set_memory_budget(&self, budget: Arc<crate::memory_budget::MemoryBudget>) {
        *self
            .memory_budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(budget);
    }

    pub fn memory_budget(&self) -> Option<Arc<crate::memory_budget::MemoryBudget>> {
        self.memory_budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn connection_started(self: &Arc<Self>) -> ConnectionGuard {
        self.accepted_connections.fetch_add(1, Ordering::Relaxed);
        self.active_connections.fetch_add(1, Ordering::AcqRel);
        let id = self.next_route_session_id.fetch_add(1, Ordering::Relaxed) + 1;
        let tracked = {
            let mut sessions = self.route_sessions.lock().expect("маршруты заняты");
            if sessions.len() >= MAX_ACTIVE_ROUTE_SESSIONS {
                false
            } else {
                sessions.insert(id, RouteSession::new(id));
                true
            }
        };
        ConnectionGuard {
            stats: Arc::clone(self),
            telemetry: ConnectionTelemetry {
                stats: Arc::clone(self),
                id,
                tracked,
                accepted_at_us: monotonic_us(),
            },
        }
    }

    pub fn record_wss_established(&self) {
        self.wss_established.fetch_add(1, Ordering::Relaxed);
    }

    /// Учесть активное WSS-соединение на время моста.
    pub fn wss_connection(self: &Arc<Self>) -> WssConnectionGuard {
        self.active_wss_connections.fetch_add(1, Ordering::AcqRel);
        WssConnectionGuard {
            stats: Arc::clone(self),
        }
    }

    pub fn record_wss_attempt(&self, transport: &str) {
        if wss_transport_number(transport).is_some() {
            self.wss_attempts.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// C `route_health_failed_at`: сетевой отказ и активный cooldown.
    pub fn record_route_failure(
        &self,
        dc: u32,
        is_media: bool,
        transport: &str,
        failure_stage: u32,
    ) {
        let now = monotonic_ms();
        if now >= self.last_failure_ms.load(Ordering::Acquire) {
            self.last_failure_ms.store(now, Ordering::Release);
            self.last_failure_dc.store(dc as usize, Ordering::Release);
            self.last_failure_route.store(
                wss_transport_number(transport)
                    .or_else(|| route_kind_number(transport))
                    .unwrap_or(0) as usize,
                Ordering::Release,
            );
            self.last_failure_stage
                .store(failure_stage as usize, Ordering::Release);
        }
        if let Some(transport_number) = wss_transport_number(transport) {
            self.wss_failures.fetch_add(1, Ordering::Relaxed);
            self.set_cooldown(dc, is_media, transport_number, failure_stage, now);
        }
    }

    fn set_cooldown(&self, dc: u32, is_media: bool, transport: u32, failure_stage: u32, now: u64) {
        let mut cooldowns = self.route_cooldowns.lock().expect("route cooldowns заняты");
        cooldowns.retain(|_, entry| entry.until_ms > now);
        if cooldowns.len() >= MAX_ROUTE_COOLDOWNS
            && !cooldowns.contains_key(&(dc, is_media, transport))
        {
            self.route_cooldowns_truncated
                .store(true, Ordering::Release);
            if let Some(first) = cooldowns.keys().next().copied() {
                cooldowns.remove(&first);
            }
        }
        cooldowns.insert(
            (dc, is_media, transport),
            RouteCooldown {
                until_ms: now.saturating_add(u64::from(R2O_ROUTE_COOLDOWN_MS)),
                failure_stage,
            },
        );
    }

    fn clear_cooldown(&self, dc: u32, is_media: bool, transport: u32) {
        self.route_cooldowns
            .lock()
            .expect("route cooldowns заняты")
            .remove(&(dc, is_media, transport));
    }

    pub fn record_failure(&self, stage: &str) {
        let key = bounded_failure_key(stage);
        let mut counters = self.counters.lock().expect("счётчики статистики заняты");
        if counters.len() < MAX_COUNTER_KEYS || counters.contains_key(&key) {
            *counters.entry(key).or_default() += 1;
        }
    }

    pub fn record_mtproto_response(&self, dc: u32, transport: &str, ttfb: Duration) {
        self.record_mtproto_response_with_client_latency(
            dc,
            transport,
            ttfb,
            ttfb.as_micros().min(u128::from(u64::MAX)) as u64,
        );
    }

    pub fn record_mtproto_response_with_client_latency(
        &self,
        dc: u32,
        transport: &str,
        ttfb: Duration,
        client_latency_us: u64,
    ) {
        self.mtproto_success.fetch_add(1, Ordering::Relaxed);
        self.last_mtproto_response_at
            .store(unix_time(), Ordering::Release);
        let key = if dc == 0 {
            format!("unknown:{transport}")
        } else {
            format!("dc{dc}:{transport}")
        };
        {
            let mut sessions = self
                .sessions_by_route
                .lock()
                .expect("счётчики маршрутов заняты");
            if sessions.len() < MAX_COUNTER_KEYS || sessions.contains_key(&key) {
                *sessions.entry(key.clone()).or_default() += 1;
            }
        }
        let millis = ttfb.as_millis().min(u128::from(u64::MAX)) as u64;
        let mut samples = self.ttfb_samples.lock().expect("выборка TTFB занята");
        if samples.len() < MAX_COUNTER_KEYS || samples.contains_key(&key) {
            let values = samples.entry(key).or_default();
            if values.len() == MAX_TTFB_SAMPLES {
                values.pop_front();
            }
            values.push_back(millis);
        }
        drop(samples);

        let wss = wss_transport_number(transport);
        if let Some(transport_number) = wss.or_else(|| (transport == "cf-h2").then_some(3)) {
            let now = monotonic_ms();
            if let Some(wss) = wss {
                self.wss_responses.fetch_add(1, Ordering::Relaxed);
                if wss >= 2 {
                    self.cf_wss_responses.fetch_add(1, Ordering::Relaxed);
                }
                self.clear_cooldown(dc, false, wss);
                self.clear_cooldown(dc, true, wss);
            }
            self.last_success_ms.store(now, Ordering::Release);
            self.last_success_dc.store(dc as usize, Ordering::Release);
            self.last_success_route
                .store(transport_number as usize, Ordering::Release);
            self.last_success_latency_ms
                .store(millis, Ordering::Release);
            let mut latency = self.client_latency.lock().expect("latency занята");
            if latency.samples.len() == CLIENT_LATENCY_SAMPLES {
                latency.samples.pop_front();
            }
            latency.samples.push_back(client_latency_us);
            latency.total = latency.total.saturating_add(1);
        }
    }

    pub fn record_mtproto_failure(&self, stage: &str) {
        self.mtproto_failure.fetch_add(1, Ordering::Relaxed);
        self.record_failure(stage);
    }

    pub(crate) fn set_configured_workers(&self, domains: &[String]) {
        let mut workers = self.workers.lock().expect("состояние Worker занято");
        workers.clear();
        for domain in domains.iter().take(8) {
            workers.insert(
                domain.clone(),
                WorkerState {
                    state: "configured",
                    ..Default::default()
                },
            );
        }
    }

    pub fn record_worker_success(&self, domain: &str) {
        let mut workers = self.workers.lock().expect("состояние Worker занято");
        if workers.len() < 8 || workers.contains_key(domain) {
            workers.insert(
                domain.to_string(),
                WorkerState {
                    state: "healthy",
                    last_success_at: unix_time(),
                    last_failure_at: 0,
                    last_failure: None,
                },
            );
        }
    }

    pub fn record_worker_failure(&self, domain: &str, reason: &str) {
        let mut workers = self.workers.lock().expect("состояние Worker занято");
        if workers.len() < 8 || workers.contains_key(domain) {
            let last_success_at = workers.get(domain).map_or(0, |state| state.last_success_at);
            workers.insert(
                domain.to_string(),
                WorkerState {
                    state: "unavailable",
                    last_success_at,
                    last_failure_at: unix_time(),
                    last_failure: Some(reason.chars().take(160).collect()),
                },
            );
        }
    }

    pub fn set_dc_map(&self, generation: u64, fetched_at: i64) {
        self.dc_generation.store(generation, Ordering::Release);
        self.dc_fetched_at.store(fetched_at, Ordering::Release);
    }

    pub fn set_cf_pool(&self, domains: &[String], fetched_at: u64) {
        let mut current = self.cf_domains.lock().expect("снимок CF pool занят");
        *current = domains.iter().take(256).cloned().collect();
        self.cf_fetched_at.store(fetched_at, Ordering::Release);
    }

    // Separate request keeps history off the frequently polled stats path.
    pub(crate) fn history_json(&self) -> serde_json::Result<Vec<u8>> {
        let history = self.history.lock().expect("история Telegram занята");
        serde_json::to_vec(&*history)
    }

    /// Снимок строгой D2O-схемы `stats_socket.c` плюс R2O-расширения панели.
    pub fn stats_snapshot(&self) -> R2oStatsSnapshot {
        let now_ms = monotonic_ms();
        let donor = self.snapshot();
        let active_connections = donor.active_connections;
        let active_sessions = donor
            .active_sessions
            .into_iter()
            .map(|snapshot| R2oActiveSession {
                id: snapshot.id,
                dc: snapshot.dc,
                is_media: snapshot.is_media,
                stage: snapshot.stage,
                direct_state: snapshot.direct_state,
                direct_transport: snapshot.direct_transport,
                fallback_state: snapshot.fallback_state,
                fallback_transport: snapshot.fallback_transport,
                selected_transport: snapshot.selected_transport,
                telegram_response_seen: snapshot.telegram_response_seen,
                upstream_host: snapshot.upstream_host,
                edge_ip: snapshot.edge_ip,
                wire: snapshot.wire,
                first_response_ms: snapshot.first_response_ms,
                bytes_from_clients: snapshot.bytes_from_clients,
                bytes_from_upstreams: snapshot.bytes_from_upstreams,
                events: snapshot
                    .events
                    .into_iter()
                    .map(|event| R2oRouteEvent {
                        sequence: event.sequence,
                        age_ms: now_ms.saturating_sub(event.timestamp_ms),
                        failure_stage: event.failure_stage,
                        branch: event.branch,
                        transport: event.transport,
                        state: event.state,
                    })
                    .collect(),
            })
            .collect::<Vec<_>>();
        let (route_cooldowns, route_cooldowns_truncated) = {
            let mut cooldowns = self.route_cooldowns.lock().expect("route cooldowns заняты");
            cooldowns.retain(|_, entry| entry.until_ms > now_ms);
            let values = cooldowns
                .iter()
                .map(|((dc, is_media, transport), entry)| R2oRouteCooldown {
                    dc: *dc,
                    is_media: *is_media,
                    transport: transport_name(*transport),
                    remaining_ms: entry.until_ms - now_ms,
                    failure_stage: entry.failure_stage,
                })
                .collect::<Vec<_>>();
            (
                values,
                self.route_cooldowns_truncated.load(Ordering::Acquire),
            )
        };
        let (mut sorted, last_latency, latency_total) = {
            let latency = self.client_latency.lock().expect("latency занята");
            (
                latency.samples.iter().copied().collect::<Vec<_>>(),
                latency.samples.back().copied().unwrap_or(0),
                latency.total,
            )
        };
        sorted.sort_unstable();
        let percentile = |p: usize| {
            if sorted.is_empty() {
                0
            } else {
                let index = ((sorted.len() * p).div_ceil(100)).saturating_sub(1);
                sorted[index]
            }
        };
        let last_success_ms = self.last_success_ms.load(Ordering::Acquire);
        let last_failure_ms = self.last_failure_ms.load(Ordering::Acquire);
        R2oStatsSnapshot {
            active_connections,
            process_started_at: donor.process_started_at,
            accepted_connections: donor.accepted_connections,
            route_sessions_truncated: active_connections > active_sessions.len(),
            active_sessions,
            route_cooldown_ms: R2O_ROUTE_COOLDOWN_MS,
            route_cooldowns,
            route_cooldowns_truncated,
            max_connections: donor.max_connections,
            active_wss_connections: self.active_wss_connections.load(Ordering::Acquire),
            max_wss_connections: donor.max_connections,
            buffer_bytes_current: donor.buffer_bytes_current,
            buffer_bytes_peak: donor.buffer_bytes_peak,
            buffer_bytes_limit: self
                .memory_budget()
                .as_ref()
                .map_or(0, |budget| budget.limit()),
            connections_started: donor.accepted_connections,
            bytes_from_clients: self.bytes_from_clients.load(Ordering::Acquire),
            bytes_from_upstreams: self.bytes_from_upstreams.load(Ordering::Acquire),
            wss_attempts: self.wss_attempts.load(Ordering::Acquire),
            wss_failures: self.wss_failures.load(Ordering::Acquire),
            wss_responses: self.wss_responses.load(Ordering::Acquire),
            cf_wss_responses: self.cf_wss_responses.load(Ordering::Acquire),
            last_success_dc: self.last_success_dc.load(Ordering::Acquire) as u32,
            last_success_route: self.last_success_route.load(Ordering::Acquire) as u32,
            last_success_latency_ms: self.last_success_latency_ms.load(Ordering::Acquire),
            last_success_age_ms: if last_success_ms == 0 {
                0
            } else {
                now_ms.saturating_sub(last_success_ms)
            },
            last_failure_dc: self.last_failure_dc.load(Ordering::Acquire) as u32,
            last_failure_route: self.last_failure_route.load(Ordering::Acquire) as u32,
            last_failure_stage: self.last_failure_stage.load(Ordering::Acquire) as u32,
            last_failure_age_ms: if last_failure_ms == 0 {
                0
            } else {
                now_ms.saturating_sub(last_failure_ms)
            },
            client_response_latency_total: latency_total,
            client_response_latency_samples: sorted.len(),
            client_response_latency_last_us: last_latency,
            client_response_latency_p50_us: percentile(50),
            client_response_latency_p95_us: percentile(95),
            listener_ready: donor.listener_ready,
            mtproto_address: donor.mtproto_address,
            wss_established: donor.wss_established,
            mtproto_success: donor.mtproto_success,
            mtproto_failure: donor.mtproto_failure,
            last_mtproto_response_at: donor.last_mtproto_response_at,
            dc_map: donor.dc_map,
            cf_domain_pool: donor.cf_domain_pool,
            workers: donor.workers,
            sessions_by_dc_transport: donor.sessions_by_dc_transport,
            failures: donor.failures,
            ttfb: donor.ttfb,
            rss_kib: donor.rss_kib,
            rss_hwm_kib: donor.rss_hwm_kib,
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let now = unix_time();
        let dc_fetched_at = self.dc_fetched_at.load(Ordering::Acquire);
        let cf_fetched_at = self.cf_fetched_at.load(Ordering::Acquire);
        let ttfb = self
            .ttfb_samples
            .lock()
            .expect("выборка TTFB занята")
            .iter()
            .filter_map(|(key, samples)| {
                percentile_stats(samples).map(|stats| (key.clone(), stats))
            })
            .collect();
        let active_sessions = {
            let sessions = self.route_sessions.lock().expect("маршруты заняты");
            sessions
                .values()
                .map(|session| session.snapshot.clone())
                .collect::<Vec<_>>()
        };
        let active_connections = self.active_connections.load(Ordering::Acquire);
        let route_sessions_truncated = active_connections > active_sessions.len();
        let memory_budget = self.memory_budget();
        let (buffer_bytes_current, buffer_bytes_peak) = memory_budget
            .as_ref()
            .map_or((0, 0), |budget| (budget.used(), budget.peak()));
        StatsSnapshot {
            process_started_at: self.started_at.load(Ordering::Acquire),
            listener_ready: self.listener_ready.load(Ordering::Acquire),
            mtproto_address: *self.mtproto_address.lock().expect("MTProto address lock"),
            active_connections,
            route_sessions_truncated,
            active_sessions,
            max_connections: self.max_connections.load(Ordering::Acquire),
            buffer_bytes_current,
            buffer_bytes_peak,
            accepted_connections: self.accepted_connections.load(Ordering::Acquire),
            wss_established: self.wss_established.load(Ordering::Acquire),
            mtproto_success: self.mtproto_success.load(Ordering::Acquire),
            mtproto_failure: self.mtproto_failure.load(Ordering::Acquire),
            last_mtproto_response_at: self.last_mtproto_response_at.load(Ordering::Acquire),
            dc_map: DcMapStats {
                generation: self.dc_generation.load(Ordering::Acquire),
                fetched_at: dc_fetched_at,
                freshness_seconds: (dc_fetched_at > 0)
                    .then_some(now.saturating_sub(dc_fetched_at as u64)),
            },
            cf_domain_pool: CfPoolStats {
                domains: self
                    .cf_domains
                    .lock()
                    .expect("снимок CF pool занят")
                    .clone(),
                fetched_at: cf_fetched_at,
                freshness_seconds: (cf_fetched_at > 0).then_some(now.saturating_sub(cf_fetched_at)),
            },
            workers: self
                .workers
                .lock()
                .expect("состояние Worker занято")
                .clone(),
            sessions_by_dc_transport: self
                .sessions_by_route
                .lock()
                .expect("счётчики маршрутов заняты")
                .clone(),
            failures: self
                .counters
                .lock()
                .expect("счётчики статистики заняты")
                .clone(),
            ttfb,
            rss_kib: read_proc_kib("VmRSS"),
            rss_hwm_kib: read_proc_kib("VmHWM"),
        }
    }
}

pub struct WssConnectionGuard {
    stats: Arc<RuntimeStats>,
}

impl Drop for WssConnectionGuard {
    fn drop(&mut self) {
        self.stats
            .active_wss_connections
            .fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct ConnectionGuard {
    stats: Arc<RuntimeStats>,
    telemetry: ConnectionTelemetry,
}

impl ConnectionGuard {
    pub fn telemetry(&self) -> ConnectionTelemetry {
        self.telemetry.clone()
    }
}

#[derive(Clone)]
pub struct ConnectionTelemetry {
    stats: Arc<RuntimeStats>,
    id: u64,
    tracked: bool,
    accepted_at_us: u64,
}

impl ConnectionTelemetry {
    fn update_details(&self, f: impl FnOnce(&mut SessionDetails)) {
        if self.tracked
            && let Some(session) = self
                .stats
                .route_sessions
                .lock()
                .expect("маршруты заняты")
                .get_mut(&self.id)
        {
            f(&mut session.details);
        }
    }

    pub(crate) fn set_destination(
        &self,
        destination: SocketAddr,
        lookup: &'static str,
        reason: &'static str,
    ) {
        self.update_details(|d| {
            d.destination_ip = Some(destination.ip());
            d.destination_port = Some(destination.port());
            d.dc_lookup = Some(lookup);
            d.route_reason = Some(reason);
        });
    }

    pub(crate) fn reject_destination(&self, destination: SocketAddr, lookup: &'static str) {
        self.set_destination(destination, lookup, "unverified_destination");
        self.finish("route_rejected", None);
    }

    pub(crate) fn dial(
        &self,
        transport: &'static str,
        candidate: Option<u16>,
        telegram_dst: Option<SocketAddr>,
        deadline: tokio::time::Instant,
    ) -> DialGuard<'_> {
        let start_ms = (self.client_elapsed_us() / 1000).min(u32::MAX as u64) as u32;
        let mut index = 0;
        self.update_details(|details| {
            if details.attempts.len() == ATTEMPT_LIMIT {
                details.attempts.pop_front();
                details.attempts_dropped += 1;
            }
            index = details.attempts_dropped + details.attempts.len() as u32;
            details.attempts.push_back(DialAttempt {
                transport,
                candidate,
                destination_ip: telegram_dst.map(|dst| dst.ip()),
                destination_port: telegram_dst.map(|dst| dst.port()),
                start_ms,
                duration_ms: 0,
                result: "cancelled",
                http_status: None,
            });
        });
        DialGuard {
            telemetry: self,
            index,
            deadline,
            result: None,
        }
    }

    pub(crate) fn set_ws_route(&self, worker: Option<u16>, ray: Option<u64>) {
        self.update_details(|d| {
            d.worker = worker;
            d.cf_ray = ray;
            d.observer = "watching";
        });
    }

    pub(crate) fn set_observer(&self, observer: &'static str) {
        self.update_details(|d| d.observer = observer);
    }

    pub(crate) fn socket_error(&self, error: &std::io::Error) {
        self.update_details(|d| {
            d.socket_errno = error.raw_os_error();
            d.socket_error = Some(format!("{:?}", error.kind()));
        });
    }

    pub(crate) fn ws_close_code(&self, code: u16) {
        self.update_details(|d| d.ws_close_code = Some(code));
    }

    pub(crate) fn finish(&self, end: &'static str, timeout: Option<&'static str>) {
        self.update_details(|d| {
            d.end = end;
            d.timeout = timeout;
        });
    }

    pub fn record_client_bytes(&self, bytes: u64) {
        self.stats
            .bytes_from_clients
            .fetch_add(bytes, Ordering::Relaxed);
        if !self.tracked {
            return;
        }
        if let Some(session) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get_mut(&self.id)
        {
            if bytes > 0 {
                session.details.last_progress_ms = Some(monotonic_ms());
            }
            session.snapshot.bytes_from_clients =
                session.snapshot.bytes_from_clients.saturating_add(bytes);
        }
    }

    pub fn record_upstream_bytes(&self, bytes: u64) {
        self.stats
            .bytes_from_upstreams
            .fetch_add(bytes, Ordering::Relaxed);
        if !self.tracked {
            return;
        }
        if let Some(session) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get_mut(&self.id)
        {
            if bytes > 0 {
                session.details.last_progress_ms = Some(monotonic_ms());
            }
            session.snapshot.bytes_from_upstreams =
                session.snapshot.bytes_from_upstreams.saturating_add(bytes);
        }
    }

    pub fn set_stage(&self, stage: &'static str) {
        if !self.tracked {
            return;
        }
        if let Some(session) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get_mut(&self.id)
        {
            session.snapshot.stage = stage;
        }
    }

    pub fn set_dc(&self, dc: u32, is_media: bool) {
        if !self.tracked {
            return;
        }
        if let Some(session) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get_mut(&self.id)
        {
            session.snapshot.dc = (dc != 0).then_some(dc);
            session.snapshot.is_media = (dc != 0).then_some(is_media);
        }
    }

    pub fn client_elapsed_us(&self) -> u64 {
        monotonic_us().saturating_sub(self.accepted_at_us)
    }

    pub fn begin_attempt(
        &self,
        branch: &'static str,
        transport: &'static str,
    ) -> RouteAttemptGuard {
        self.stats.record_wss_attempt(transport);
        self.set_attempt_state(branch, transport, "connecting");
        RouteAttemptGuard {
            telemetry: self.clone(),
            branch,
            transport,
            complete: false,
        }
    }

    pub fn mark_cooldown(&self, branch: &'static str, transport: &'static str) {
        self.set_attempt_state(branch, transport, "cooldown");
        let Some(transport_number) = wss_transport_number(transport) else {
            return;
        };
        let (dc, is_media) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get(&self.id)
            .map_or((0, false), |session| {
                (
                    session.snapshot.dc.unwrap_or(0),
                    session.snapshot.is_media.unwrap_or(false),
                )
            });
        self.stats
            .set_cooldown(dc, is_media, transport_number, 0, monotonic_ms());
    }

    pub fn select_transport(&self, branch: &'static str, transport: &'static str) {
        if !self.tracked {
            return;
        }
        if let Some(session) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get_mut(&self.id)
        {
            let losing_branch = if branch == "direct" {
                "fallback"
            } else {
                "direct"
            };
            let (losing_state, losing_transport) = if losing_branch == "direct" {
                (
                    session.snapshot.direct_state,
                    session.snapshot.direct_transport,
                )
            } else {
                (
                    session.snapshot.fallback_state,
                    session.snapshot.fallback_transport,
                )
            };
            if losing_state == "connected" {
                if losing_branch == "direct" {
                    session.snapshot.direct_state = "cancelled";
                } else {
                    session.snapshot.fallback_state = "cancelled";
                }
                if let Some(losing_transport) = losing_transport {
                    session.event(losing_branch, losing_transport, "cancelled");
                }
            }
            session.snapshot.stage = "upstream_ready";
            session.snapshot.selected_transport = Some(transport);
            session.snapshot.telegram_response_seen = false;
            session.snapshot.first_response_ms = None;
            if branch == "direct" {
                session.snapshot.direct_state = "selected";
                session.snapshot.direct_transport = Some(transport);
            } else {
                session.snapshot.fallback_state = "selected";
                session.snapshot.fallback_transport = Some(transport);
            }
            session.event(branch, transport, "selected");
        }
    }

    pub fn set_upstream(&self, host: Option<&str>, edge: IpAddr, wire: &'static str) {
        if let Some(session) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get_mut(&self.id)
        {
            session.snapshot.upstream_host = host.map(str::to_owned);
            session.snapshot.edge_ip = Some(edge);
            session.snapshot.wire = Some(wire);
        }
    }

    pub(crate) fn mark_mtproto_response(&self, latency: Duration) {
        self.mark_first_response(Some(latency.as_millis() as u64));
    }

    pub fn mark_first_wss_binary(&self) {
        self.mark_first_response(None);
    }

    fn mark_first_response(&self, latency_ms: Option<u64>) {
        if !self.tracked {
            return;
        }
        if let Some(session) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get_mut(&self.id)
        {
            let transport = session.snapshot.selected_transport.unwrap_or("unknown");
            let branch = if transport == "direct_wss" {
                "direct"
            } else {
                "fallback"
            };
            session.snapshot.stage = "first_wss_binary_response";
            session.snapshot.telegram_response_seen = true;
            session.snapshot.first_response_ms = latency_ms;
            if branch == "direct" {
                session.snapshot.direct_state = "first_binary_response";
            } else {
                session.snapshot.fallback_state = "first_binary_response";
            }
            session.event(branch, transport, "first_binary_response");
        }
    }

    fn record_attempt_failure(&self, transport: &'static str) {
        if wss_transport_number(transport).is_none() {
            return;
        }
        let (dc, is_media) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get(&self.id)
            .map_or((0, false), |session| {
                (
                    session.snapshot.dc.unwrap_or(0),
                    session.snapshot.is_media.unwrap_or(false),
                )
            });
        self.stats.record_route_failure(dc, is_media, transport, 4);
    }

    fn set_attempt_state(
        &self,
        branch: &'static str,
        transport: &'static str,
        state: &'static str,
    ) {
        if !self.tracked {
            return;
        }
        if let Some(session) = self
            .stats
            .route_sessions
            .lock()
            .expect("маршруты заняты")
            .get_mut(&self.id)
        {
            session.snapshot.stage = "routing";
            if branch == "direct" {
                session.snapshot.direct_state = state;
                session.snapshot.direct_transport = Some(transport);
            } else {
                session.snapshot.fallback_state = state;
                session.snapshot.fallback_transport = Some(transport);
            }
            session.event(branch, transport, state);
        }
    }
}

// One entry per candidate, independent of aggregate route counters. Parallel
// attempts can finish out of order or be cancelled when another wins.
pub(crate) struct DialGuard<'a> {
    telemetry: &'a ConnectionTelemetry,
    index: u32,
    deadline: tokio::time::Instant,
    result: Option<(&'static str, Option<u16>)>,
}

impl DialGuard<'_> {
    pub(crate) fn finish(mut self, result: &'static str, status: Option<u16>) {
        self.result = Some((result, status));
    }
}

impl Drop for DialGuard<'_> {
    fn drop(&mut self) {
        let elapsed = (self.telemetry.client_elapsed_us() / 1000).min(u32::MAX as u64) as u32;
        self.telemetry.update_details(|details| {
            if let Some(index) = self.index.checked_sub(details.attempts_dropped)
                && let Some(attempt) = details.attempts.get_mut(index as usize)
            {
                attempt.duration_ms = elapsed.saturating_sub(attempt.start_ms);
                (attempt.result, attempt.http_status) = self.result.unwrap_or_else(|| {
                    if tokio::time::Instant::now() >= self.deadline {
                        ("timeout", None)
                    } else {
                        ("cancelled", None)
                    }
                });
            }
        });
    }
}

pub struct RouteAttemptGuard {
    telemetry: ConnectionTelemetry,
    branch: &'static str,
    transport: &'static str,
    complete: bool,
}

impl RouteAttemptGuard {
    pub fn finish(mut self, state: &'static str) {
        self.telemetry
            .set_attempt_state(self.branch, self.transport, state);
        if state == "failed" {
            self.telemetry.record_attempt_failure(self.transport);
        }
        self.complete = true;
    }
}

impl Drop for RouteAttemptGuard {
    fn drop(&mut self) {
        if !self.complete {
            self.telemetry
                .set_attempt_state(self.branch, self.transport, "cancelled");
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if self.telemetry.tracked {
            let session = self
                .stats
                .route_sessions
                .lock()
                .expect("маршруты заняты")
                .remove(&self.telemetry.id);
            if let Some(RouteSession {
                snapshot,
                mut details,
                ..
            }) = session
            {
                let ended_at_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                let now = monotonic_ms();
                details.last_progress_ms = details
                    .last_progress_ms
                    .map(|last| ended_at_ms.saturating_sub(now.saturating_sub(last)));
                let mut history = self.stats.history.lock().expect("история Telegram занята");
                if history.len() == HISTORY_LIMIT {
                    history.pop_front();
                }
                history.push_back(ClosedSession {
                    id: snapshot.id,
                    ended_at_ms,
                    duration_ms: now.saturating_sub(self.telemetry.accepted_at_us / 1000),
                    dc: snapshot.dc,
                    is_media: snapshot.is_media,
                    route: snapshot.selected_transport,
                    bytes_from_clients: snapshot.bytes_from_clients,
                    bytes_from_upstreams: snapshot.bytes_from_upstreams,
                    telegram_response_seen: snapshot.telegram_response_seen,
                    details,
                });
            }
        }
        self.stats.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
pub async fn serve_unix(path: PathBuf, stats: Arc<RuntimeStats>) -> Result<(), String> {
    serve_with_runtime(path, stats, None, None).await
}

#[cfg(unix)]
pub(crate) async fn serve_with_runtime(
    path: PathBuf,
    stats: Arc<RuntimeStats>,
    runtime: Option<Arc<crate::runtime::Runtime>>,
    progress_path: Option<PathBuf>,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| format!("создание каталога сокета: {error}"))?;
    }
    remove_stale_socket(&path).await?;
    let listener =
        UnixListener::bind(&path).map_err(|error| format!("создание Unix-сокета: {error}"))?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("ограничение доступа к Unix-сокету: {error}"))?;
    info!("Статистика Telegram доступна через локальный защищённый Unix-сокет");
    let mut checks = tokio::task::JoinSet::new();
    loop {
        let (mut stream, _) = listener.accept().await.map_err(|error| error.to_string())?;
        let mut request = Vec::with_capacity(9);
        let read = tokio::time::timeout(Duration::from_millis(1250), async {
            while request.len() < r2o_core::telegram_cf::PROXY_CHECK_REQUEST.len() + 254 {
                let mut byte = [0u8; 1];
                match stream.read(&mut byte).await {
                    Ok(0) => break,
                    Ok(_) => {
                        request.push(byte[0]);
                        if byte[0] == b'\n' {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "клиент статистики закрыл чтение с ошибкой");
                        break;
                    }
                }
            }
            request
        })
        .await;
        let request = read.unwrap_or_default();
        let extended = request == b"check-extended\n";
        let domain = std::str::from_utf8(&request)
            .ok()
            .and_then(|request| request.strip_prefix(r2o_core::telegram_cf::PROXY_CHECK_REQUEST))
            .and_then(|domain| domain.strip_suffix('\n'))
            .and_then(r2o_core::telegram_cf::normalize_proxy_domain);
        if (extended || request == b"check\n" || domain.is_some())
            && let Some(runtime) = runtime.as_ref()
        {
            while checks.try_join_next().is_some() {}
            if checks.is_empty() {
                let runtime = Arc::clone(runtime);
                let progress_path = progress_path.clone();
                checks.spawn(async move {
                    let response = if let Some(domain) = domain {
                        serde_json::to_vec(
                            &crate::diagnostics::check_proxy_domain(&runtime, domain).await,
                        )
                    } else {
                        serde_json::to_vec(
                            &crate::diagnostics::run_with_runtime(
                                &runtime,
                                extended,
                                progress_path.as_deref(),
                            )
                            .await,
                        )
                    };
                    if let Ok(response) = response {
                        write_socket_response(&mut stream, &response).await;
                    }
                });
            } else {
                write_socket_response(&mut stream, b"{\"error\":\"diagnostics busy\"}").await;
            }
            continue;
        }
        if request == b"monitor\n" {
            if let Ok(response) = serde_json::to_vec(stats.monitor_status()) {
                write_socket_response(&mut stream, &response).await;
            }
            continue;
        }
        if request == b"history\n" {
            if let Ok(response) = stats.history_json() {
                write_socket_response(&mut stream, &response).await;
            }
            continue;
        }
        // D2O stats_socket отдаёт снимок сразу после connect, не ожидая
        // запроса. Таймаут не даёт молчащему клиенту заблокировать цикл.
        if !request.is_empty() && request != b"snapshot\n" {
            if tokio::time::timeout(
                Duration::from_millis(1250),
                stream.write_all(b"{\"error\":\"unsupported request\"}\n"),
            )
            .await
            .is_err()
            {
                tracing::debug!("не удалось ответить клиенту статистики");
            }
            continue;
        }
        let response = serde_json::to_vec(&stats.stats_snapshot())
            .map_err(|error| format!("сериализация статистики: {error}"))?;
        write_socket_response(&mut stream, &response).await;
    }
}

#[cfg(unix)]
async fn write_socket_response(stream: &mut UnixStream, response: &[u8]) {
    if !matches!(
        tokio::time::timeout(Duration::from_millis(1250), async {
            stream.write_all(response).await?;
            stream.write_all(b"\n").await
        })
        .await,
        Ok(Ok(()))
    ) {
        tracing::debug!("не удалось передать ответ по локальному сокету Telegram");
    }
}

#[cfg(not(unix))]
pub(crate) async fn serve_with_runtime(
    path: PathBuf,
    stats: Arc<RuntimeStats>,
    _runtime: Option<Arc<crate::runtime::Runtime>>,
    _progress_path: Option<PathBuf>,
) -> Result<(), String> {
    serve_unix(path, stats).await
}

#[cfg(not(unix))]
pub async fn serve_unix(_path: PathBuf, _stats: Arc<RuntimeStats>) -> Result<(), String> {
    Err("локальный сокет статистики поддерживается только в Unix".into())
}

#[cfg(unix)]
async fn remove_stale_socket(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            match tokio::time::timeout(
                Duration::from_millis(200),
                tokio::net::UnixStream::connect(path),
            )
            .await
            {
                Ok(Ok(_)) => {
                    return Err("сокет статистики уже обслуживается другим процессом".into());
                }
                Err(_) => return Err("не удалось проверить владельца сокета статистики".into()),
                Ok(Err(_)) => {}
            }
            fs::remove_file(path).map_err(|error| format!("удаление старого сокета: {error}"))
        }
        Ok(_) => Err("путь статистики занят файлом, не являющимся сокетом".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("проверка пути сокета: {error}")),
    }
}

pub async fn read_socket(path: &Path) -> Result<Vec<u8>, String> {
    request_socket(path, b"snapshot\n", Duration::from_secs(1), 64 * 1024).await
}

pub async fn read_live_check(
    path: &Path,
    extended: bool,
) -> Result<Option<serde_json::Value>, String> {
    let request: &[u8] = if extended {
        b"check-extended\n"
    } else {
        b"check\n"
    };
    let response =
        request_socket(path, request, crate::diagnostics::SOCKET_WAIT, 256 * 1024).await?;
    let report: serde_json::Value =
        serde_json::from_slice(&response).map_err(|error| error.to_string())?;
    match report.get("error").and_then(serde_json::Value::as_str) {
        Some("unsupported request") => Ok(None),
        Some(error) => Err(error.to_owned()),
        None => Ok(Some(report)),
    }
}

async fn request_socket(
    path: &Path,
    request: &[u8],
    timeout: Duration,
    limit: usize,
) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        let mut stream = tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path))
            .await
            .map_err(|_| "истёк тайм-аут соединения с сокетом Telegram".to_owned())?
            .map_err(|error| format!("не удалось подключиться к сокету Telegram: {error}"))?;
        let mut response = Vec::new();
        tokio::time::timeout(timeout, async {
            stream.write_all(request).await?;
            stream
                .take((limit + 1) as u64)
                .read_to_end(&mut response)
                .await
        })
        .await
        .map_err(|_| "истёк тайм-аут сокета Telegram".to_owned())?
        .map_err(|error| error.to_string())?;
        if response.len() > limit {
            return Err("ответ сокета Telegram превышает допустимый размер".into());
        }
        Ok(response)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request, timeout, limit);
        Err("локальный сокет статистики поддерживается только в Unix".into())
    }
}

fn percentile_stats(samples: &VecDeque<u64>) -> Option<LatencyPercentiles> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.iter().copied().collect::<Vec<_>>();
    sorted.sort_unstable();
    let percentile = |p: usize| {
        let index = ((sorted.len() - 1) * p).div_ceil(100);
        sorted[index]
    };
    Some(LatencyPercentiles {
        count: sorted.len(),
        p50_ms: percentile(50),
        p95_ms: percentile(95),
        p99_ms: percentile(99),
    })
}

fn bounded_failure_key(stage: &str) -> String {
    match stage {
        "dns" | "tcp" | "tls" | "websocket" | "http_429" | "http_503" | "mtproto" | "timeout"
        | "fd_exhaustion" | "http" | "tcp_timeout" | "tcp_stall" => stage.to_string(),
        _ => "other".to_string(),
    }
}

fn wss_transport_number(transport: &str) -> Option<u32> {
    match transport {
        "direct_wss" | "direct-wss" => Some(1),
        "cloudflare_worker" | "cf-worker" => Some(2),
        "cloudflare_proxy" | "cf-proxy" => Some(3),
        _ => None,
    }
}

fn route_kind_number(transport: &str) -> Option<u32> {
    match transport {
        "tcp_fallback" => Some(4),
        "tcp_passthrough" => Some(5),
        _ => None,
    }
}

fn transport_name(transport: u32) -> &'static str {
    match transport {
        1 => "direct_wss",
        2 => "cloudflare_worker",
        3 => "cloudflare_proxy",
        4 => "tcp_fallback",
        5 => "tcp_passthrough",
        _ => "direct_wss",
    }
}

fn monotonic_us() -> u64 {
    #[cfg(unix)]
    {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } == 0 {
            return (time.tv_sec as u64)
                .saturating_mul(1_000_000)
                .saturating_add((time.tv_nsec as u64) / 1_000);
        }
    }
    0
}

fn monotonic_ms() -> u64 {
    monotonic_us() / 1_000
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn read_proc_kib(field: &str) -> Option<u64> {
    let contents = fs::read_to_string("/proc/self/status").ok()?;
    contents.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name != field {
            return None;
        }
        value.split_whitespace().next()?.parse().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::{AtomicCounterI64, AtomicCounterU64, RuntimeStats};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn history_bounds_parallel_attempts_and_fits_panel_response() {
        let stats = Arc::new(RuntimeStats::new());
        let target = "[2001:abcd:abcd:abcd:abcd:abcd:abcd:abcd]:5222"
            .parse()
            .unwrap();
        let now = tokio::time::Instant::now();
        for _ in 0..super::HISTORY_LIMIT {
            let guard = stats.connection_started();
            let t = guard.telemetry();
            t.set_destination(target, "resolved", "require_worker_5222");
            t.set_dc(203, true);
            t.set_ws_route(Some(u16::MAX), Some(u64::MAX));
            let stale = t.dial("cloudflare_worker", Some(1), Some(target), now);
            for _ in 0..super::ATTEMPT_LIMIT - 2 {
                t.dial("cloudflare_worker", Some(u16::MAX), Some(target), now)
                    .finish("http_error", Some(504));
            }
            let losing = t.dial(
                "cloudflare_worker",
                Some(3),
                Some(target),
                now + Duration::from_secs(30),
            );
            drop(t.dial("cloudflare_worker", Some(4), Some(target), now));
            drop(losing);
            stale.finish("connected", None);
            t.finish("cf_exhausted", None);
        }
        let bytes = stats.history_json().unwrap();
        assert!(
            bytes.len() < r2o_core::telegram_cf::HISTORY_BYTES,
            "{}",
            bytes.len()
        );
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rows.len(), super::HISTORY_LIMIT);
        for row in rows {
            assert_eq!(row["attempts_dropped"], 1);
            let attempts = row["attempts"].as_array().unwrap();
            assert_eq!(attempts.len(), super::ATTEMPT_LIMIT);
            assert_eq!(attempts[0]["http_status"], 504);
            assert_eq!(attempts[0]["destination_port"], 5222);
            assert_eq!(attempts[attempts.len() - 2]["result"], "cancelled");
            assert_eq!(attempts.last().unwrap()["result"], "timeout");
            assert!(row["route"].is_null());
        }
    }

    #[test]
    fn history_is_bounded_and_does_not_retain_private_text() {
        let stats = Arc::new(RuntimeStats::new());
        for _ in 0..super::HISTORY_LIMIT + 3 {
            let guard = stats.connection_started();
            let t = guard.telemetry();
            t.set_dc(2, true);
            t.select_transport("fallback", "cloudflare_worker");
            t.set_upstream(
                Some("private.example/?key=sensitive"),
                "192.0.2.1".parse().unwrap(),
                "ws/80",
            );
            t.set_ws_route(Some(3), Some(0x0123456789abcdef));
            t.record_client_bytes(100);
            t.record_upstream_bytes(256);
            t.socket_error(&std::io::Error::other("sensitive"));
            t.set_observer("progress_only");
            t.ws_close_code(1001);
            t.finish("client_read_error", None);
        }
        let bytes = stats.history_json().unwrap();
        assert!(bytes.len() < 16 * 1024);
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            !text.contains("sensitive") && !text.contains("192.0.2.1") && !text.contains("private")
        );
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rows.len(), super::HISTORY_LIMIT);
        let r = &rows[0];
        assert_eq!(r["id"], 4);
        assert_eq!(r["dc"], 2);
        assert_eq!(r["is_media"], true);
        assert_eq!(r["cf_ray"], "0123456789abcdef");
        assert_eq!(r["worker"], 3);
        assert_eq!(r["route"], "cloudflare_worker");
        assert_eq!(r["ws_close_code"], 1001);
        assert_eq!(r["bytes_from_clients"], 100);
        assert_eq!(r["bytes_from_upstreams"], 256);
        assert_eq!(r["observer"], "progress_only");
        assert_eq!(r["socket_error"], "Other");
        assert!(r["last_progress_ms"].as_u64().unwrap() <= r["ended_at_ms"].as_u64().unwrap());
        assert!(stats.stats_snapshot().active_sessions.is_empty());
    }

    #[test]
    fn counters_keep_atomic_api_semantics_on_every_target() {
        let counter = AtomicCounterU64::new(4);
        assert_eq!(
            counter.fetch_add(3, std::sync::atomic::Ordering::Relaxed),
            4
        );
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 7);

        let timestamp = AtomicCounterI64::default();
        timestamp.store(-9, std::sync::atomic::Ordering::Release);
        assert_eq!(timestamp.load(std::sync::atomic::Ordering::Acquire), -9);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_stats_socket_times_out_silent_client_and_continues() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-stats-socket-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("stats.sock");
        let stats = Arc::new(RuntimeStats::new());
        let server = tokio::spawn(super::serve_unix(path.clone(), stats));

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !path.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "stats socket not bound"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Молчащий клиент не должен заблокировать цикл: C отдаёт снимок сразу.
        let mut silent = UnixStream::connect(&path).await.unwrap();
        let mut buffer = [0u8; 4096];
        let read = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut buffer))
            .await
            .expect("silent client must not block stats server")
            .unwrap();
        assert!(read > 0 && buffer[..read].starts_with(b"{"));
        drop(silent);

        let mut client = UnixStream::connect(&path).await.unwrap();
        client.write_all(b"snapshot\n").await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"{"));
        assert!(response.ends_with(b"\n"));

        server.abort();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn соединение_освобождает_активный_слот_после_отмены() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        assert_eq!(stats.snapshot().active_connections, 1);
        assert_eq!(stats.snapshot().active_sessions.len(), 1);
        drop(guard);
        assert_eq!(stats.snapshot().active_connections, 0);
        assert!(stats.snapshot().active_sessions.is_empty());
        assert_eq!(stats.snapshot().accepted_connections, 1);
    }

    #[test]
    fn снимок_сессии_содержит_раздельные_счётчики_полученных_байтов() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();

        telemetry.record_client_bytes(120);
        telemetry.record_client_bytes(8);
        telemetry.record_upstream_bytes(64);

        let session = &stats.snapshot().active_sessions[0];
        assert_eq!(session.bytes_from_clients, 128);
        assert_eq!(session.bytes_from_upstreams, 64);
        drop(guard);
    }

    #[test]
    fn попытка_маршрута_сохраняет_фактические_состояния_и_ограниченный_журнал() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();
        telemetry.set_dc(2, false);

        for _ in 0..4 {
            telemetry
                .begin_attempt("direct", "direct_wss")
                .finish("failed");
        }

        let snapshot = stats.snapshot();
        let session = &snapshot.active_sessions[0];
        assert_eq!(session.dc, Some(2));
        assert_eq!(session.direct_state, "failed");
        assert_eq!(session.direct_transport, Some("direct_wss"));
        assert_eq!(session.events.len(), super::MAX_ROUTE_EVENTS);
        assert_eq!(session.events.front().unwrap().sequence, 3);
        assert_eq!(session.events.back().unwrap().sequence, 8);
        drop(guard);
        assert!(stats.snapshot().active_sessions.is_empty());
    }

    #[test]
    fn отменённая_параллельная_попытка_не_остаётся_подключающейся() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();
        let attempt = telemetry.begin_attempt("fallback", "cloudflare_proxy");
        drop(attempt);

        let session = &stats.snapshot().active_sessions[0];
        assert_eq!(session.fallback_state, "cancelled");
        assert!(
            session
                .events
                .iter()
                .any(|event| { event.branch == "fallback" && event.state == "cancelled" })
        );
    }

    #[test]
    fn cooldown_добавляется_в_ограниченную_телеметрию_маршрута() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();
        telemetry.set_dc(2, false);
        telemetry
            .begin_attempt("direct", "direct_wss")
            .finish("failed");

        telemetry.mark_cooldown("direct", "direct_wss");

        let session = &stats.snapshot().active_sessions[0];
        assert_eq!(session.direct_state, "cooldown");
        assert_eq!(session.events.back().unwrap().state, "cooldown");
        assert_eq!(session.events.back().unwrap().transport, "direct_wss");
        drop(guard);
    }

    #[test]
    fn проигравшая_подключённая_ветка_отменяется_при_выборе_победителя() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();
        telemetry
            .begin_attempt("direct", "direct_wss")
            .finish("connected");
        telemetry
            .begin_attempt("fallback", "cloudflare_proxy")
            .finish("connected");

        telemetry.select_transport("direct", "direct_wss");

        let snapshot = stats.snapshot();
        let session = &snapshot.active_sessions[0];
        assert_eq!(session.direct_state, "selected");
        assert_eq!(session.selected_transport, Some("direct_wss"));
        assert_eq!(session.fallback_state, "cancelled");
        assert!(
            session
                .events
                .iter()
                .any(|event| { event.branch == "fallback" && event.state == "cancelled" })
        );
    }

    #[test]
    fn monitor_status_requires_a_live_telegram_response() {
        let stats = Arc::new(RuntimeStats::new());
        assert_eq!(stats.monitor_status(), "connecting");
        stats.set_listener_ready(true);
        assert_eq!(stats.monitor_status(), "local");
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();
        telemetry.set_dc(2, false);
        telemetry
            .begin_attempt("fallback", "cloudflare_worker")
            .finish("connected");
        assert_eq!(stats.monitor_status(), "connecting");
        telemetry.mark_mtproto_response(Duration::from_millis(20));
        assert_eq!(stats.monitor_status(), "connected");
        stats.record_route_failure(3, true, "cloudflare_worker", 4);
        assert_eq!(stats.monitor_status(), "connected");
        drop(guard);
        assert_eq!(stats.monitor_status(), "unavailable");
        // A past success never makes an idle proxy look connected.
        stats
            .last_success_ms
            .store(u64::MAX, std::sync::atomic::Ordering::Release);
        assert_eq!(stats.monitor_status(), "local");
    }

    #[test]
    fn stats_tracks_wss_failures_cooldowns_and_client_latency() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();
        telemetry.set_dc(2, false);
        telemetry
            .begin_attempt("direct", "direct_wss")
            .finish("connected");
        stats.record_mtproto_response_with_client_latency(
            2,
            "direct_wss",
            Duration::from_millis(120),
            500,
        );
        stats.record_route_failure(3, true, "cloudflare_worker", 4);

        let snapshot = stats.stats_snapshot();
        assert_eq!(snapshot.wss_attempts, 1);
        assert_eq!(snapshot.wss_responses, 1);
        assert_eq!(snapshot.cf_wss_responses, 0);
        assert_eq!(snapshot.wss_failures, 1);
        assert_eq!(snapshot.last_success_dc, 2);
        assert_eq!(snapshot.last_success_route, 1);
        assert_eq!(snapshot.last_success_latency_ms, 120);
        assert_eq!(snapshot.last_failure_dc, 3);
        assert_eq!(snapshot.last_failure_stage, 4);
        assert_eq!(snapshot.client_response_latency_samples, 1);
        assert_eq!(snapshot.client_response_latency_last_us, 500);
        assert_eq!(snapshot.route_cooldowns.len(), 1);
        assert_eq!(snapshot.route_cooldowns[0].dc, 3);
        assert!(snapshot.route_cooldowns[0].is_media);
        assert_eq!(snapshot.route_cooldowns[0].transport, "cloudflare_worker");
        assert_eq!(snapshot.route_cooldowns[0].failure_stage, 4);
        drop(guard);
    }

    #[test]
    fn переполнение_активных_снимков_помечается_без_роста_памяти() {
        let stats = Arc::new(RuntimeStats::new());
        let connections = (0..=super::MAX_ACTIVE_ROUTE_SESSIONS)
            .map(|_| {
                let guard = stats.connection_started();
                let telemetry = guard.telemetry();
                telemetry.set_dc(2, false);
                for _ in 0..3 {
                    telemetry
                        .begin_attempt("fallback", "cloudflare_proxy")
                        .finish("failed");
                }
                guard
            })
            .collect::<Vec<_>>();
        let snapshot = stats.snapshot();
        assert_eq!(
            snapshot.active_connections,
            super::MAX_ACTIVE_ROUTE_SESSIONS + 1
        );
        assert_eq!(
            snapshot.active_sessions.len(),
            super::MAX_ACTIVE_ROUTE_SESSIONS
        );
        assert!(snapshot.route_sessions_truncated);
        assert!(
            serde_json::to_vec(&snapshot).unwrap().len() < 64 * 1024,
            "активная телеметрия не должна переполнять ограниченный stats API"
        );
        drop(connections);
        assert!(stats.snapshot().active_sessions.is_empty());
    }

    #[test]
    fn ответ_mtproto_обновляет_счётчик_маршрута_и_ttfb() {
        let stats = RuntimeStats::new();
        stats.record_mtproto_response(2, "cf-worker", Duration::from_millis(37));
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.mtproto_success, 1);
        assert_eq!(
            snapshot.sessions_by_dc_transport.get("dc2:cf-worker"),
            Some(&1)
        );
        assert_eq!(snapshot.ttfb["dc2:cf-worker"].p50_ms, 37);
        assert!(snapshot.last_mtproto_response_at > 0);
    }

    #[test]
    fn причины_отказа_ограничены_известным_набором() {
        let stats = RuntimeStats::new();
        stats.record_failure("dns");
        stats.record_failure("tcp_timeout");
        stats.record_failure("произвольный текст с адресами");
        assert_eq!(stats.snapshot().failures.get("dns"), Some(&1));
        assert_eq!(stats.snapshot().failures.get("tcp_timeout"), Some(&1));
        assert_eq!(stats.snapshot().failures.get("other"), Some(&1));
    }

    #[test]
    fn configured_worker_does_not_count_as_a_telegram_response() {
        let stats = RuntimeStats::new();
        stats.set_configured_workers(&["saved.example".to_owned()]);
        let snapshot = stats.stats_snapshot();
        let state = &snapshot.workers["saved.example"];
        assert_eq!(state.state, "configured");
        assert_eq!(state.last_success_at, 0);
        assert_eq!(snapshot.mtproto_success, 0);
        stats.record_worker_success("saved.example");
        assert_eq!(
            stats.stats_snapshot().workers["saved.example"].state,
            "healthy"
        );
    }

    #[test]
    fn состояние_worker_содержит_время_последнего_отказа() {
        let stats = RuntimeStats::new();
        stats.record_worker_failure("worker.example", "TLS timeout");
        let snapshot = stats.snapshot();
        let state = &snapshot.workers["worker.example"];
        assert_eq!(state.state, "unavailable");
        assert!(state.last_failure_at > 0);
        assert_eq!(state.last_failure.as_deref(), Some("TLS timeout"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn локальный_сокет_статистики_доступен_только_владельцу() {
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!("r2o-tg-stats-{}", std::process::id()));
        let path = directory.join("stats.sock");
        let stats = Arc::new(RuntimeStats::new());
        stats.set_listener_ready(true);
        let server = tokio::spawn(super::serve_unix(path.clone(), Arc::clone(&stats)));
        for _ in 0..100 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let summary = super::request_socket(&path, b"monitor\n", Duration::from_secs(1), 64)
            .await
            .unwrap();
        assert_eq!(summary, b"\"local\"\n");
        let snapshot = super::read_socket(&path).await.unwrap();
        let snapshot: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
        assert_eq!(snapshot["listener_ready"], true);
        assert!(
            super::serve_unix(path.clone(), Arc::clone(&stats))
                .await
                .unwrap_err()
                .contains("уже обслуживается")
        );
        assert!(super::read_socket(&path).await.is_ok());
        server.abort();
        let _ = server.await;
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }
}

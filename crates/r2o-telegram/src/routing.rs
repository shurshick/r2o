//! Выбор direct WSS, Cloudflare fallback и TCP по проверенному DC/media маршруту.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::time::{Instant, timeout_at};
use tracing::{debug, info, warn};

use crate::cf_domain_pool::CfDomainPool;
use crate::config::CfTransportMode;
use crate::config::{Config, WsRoutingPolicy};
use crate::runtime::Runtime;
use crate::stats::{ConnectionTelemetry, RouteAttemptGuard};
use crate::ws_client::{
    CfDialOpts, CooldownMap, ProbeGuard, ProbeSet, TgWsStream, WorkerTarget, WsAttempt,
    WsConnectResult, connect_cf_domain_with_outbound_opts,
    connect_cf_worker_ws_for_dc_with_outbound_opts, connect_ws_for_dc_with_outbound, media_tag,
    race_ws_candidates as race_candidates,
};
// ─── Пауза после ошибок ──────────────────────────────────────────────────────

type DirectRouteKey = (u32, bool, String);
type WorkerRouteKey = (u32, bool, String, String);
type CfProxyRouteKey = (u32, bool, String, String);
const CF_PREFERENCE_TTL: Duration = Duration::from_secs(30);
const ROUTE_LATENCY_TTL: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
enum RouteClass {
    Direct,
    Cloudflare,
}

#[derive(Clone, Copy)]
struct RouteLatencySample {
    micros: u64,
    measured_at: std::time::Instant,
    success: u16,
}

#[derive(Default)]
struct RouteLatencyState {
    direct: Option<RouteLatencySample>,
    cloudflare: Option<RouteLatencySample>,
}

impl RouteLatencyState {
    fn is_recent(&self, now: std::time::Instant) -> bool {
        self.direct
            .is_some_and(|sample| now.duration_since(sample.measured_at) <= ROUTE_LATENCY_TTL)
            || self
                .cloudflare
                .is_some_and(|sample| now.duration_since(sample.measured_at) <= ROUTE_LATENCY_TTL)
    }
}

static ROUTE_LATENCIES: LazyLock<Mutex<HashMap<DirectRouteKey, RouteLatencyState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn update_route_latency(
    route_key: &DirectRouteKey,
    route_class: RouteClass,
    latency: Option<Duration>,
) -> Option<bool> {
    let now = std::time::Instant::now();
    let mut measurements = ROUTE_LATENCIES
        .lock()
        .expect("повреждена блокировка задержек маршрутов");
    measurements.retain(|_, state| state.is_recent(now));
    if measurements.len() >= 512
        && !measurements.contains_key(route_key)
        && let Some(oldest) = measurements
            .iter()
            .min_by_key(|(_, state)| {
                [state.direct, state.cloudflare]
                    .into_iter()
                    .flatten()
                    .map(|sample| sample.measured_at)
                    .max()
            })
            .map(|(key, _)| key.clone())
    {
        measurements.remove(&oldest);
    }
    let state = measurements.entry(route_key.clone()).or_default();
    if state
        .direct
        .is_some_and(|sample| now.duration_since(sample.measured_at) > ROUTE_LATENCY_TTL)
    {
        state.direct = None;
    }
    if state
        .cloudflare
        .is_some_and(|sample| now.duration_since(sample.measured_at) > ROUTE_LATENCY_TTL)
    {
        state.cloudflare = None;
    }
    let slot = match route_class {
        RouteClass::Direct => &mut state.direct,
        RouteClass::Cloudflare => &mut state.cloudflare,
    };
    let previous = *slot;
    let previous_success = previous.map_or(1024, |sample| sample.success);
    let observation = if latency.is_some() { 1024 } else { 0 };
    let micros = match (previous, latency) {
        (Some(sample), Some(latency)) if sample.micros > 0 => {
            (sample.micros.saturating_mul(3) + latency.as_micros() as u64) / 4
        }
        (_, Some(latency)) => latency.as_micros() as u64,
        (Some(sample), None) => sample.micros,
        (None, None) => 0,
    };
    *slot = Some(RouteLatencySample {
        micros,
        measured_at: now,
        success: (previous_success * 3 + observation) / 4,
    });

    match (state.direct, state.cloudflare) {
        (Some(direct), Some(cloudflare)) if direct.micros > 0 && cloudflare.micros > 0 => Some(
            cloudflare.micros * u64::from(direct.success.max(1))
                < direct.micros * u64::from(cloudflare.success.max(1)),
        ),
        _ => None,
    }
}

enum RecoveryProbe {
    Direct {
        _permit: ProbeGuard<'static, DirectRouteKey>,
    },
    Worker {
        _permit: ProbeGuard<'static, WorkerRouteKey>,
    },
    Proxy {
        _route: Option<ProbeGuard<'static, DirectRouteKey>>,
        _endpoint: Option<ProbeGuard<'static, CfProxyRouteKey>>,
    },
}

#[derive(Clone)]
pub(crate) struct RouteFeedback {
    direct_key: DirectRouteKey,
    kind: RouteFeedbackKind,
    edge: Option<(String, SocketAddr)>,
    pub(crate) ray_id: Option<u64>,
    probe: Option<Arc<Mutex<Option<RecoveryProbe>>>>,
}

#[derive(Clone)]
enum RouteFeedbackKind {
    Direct {
        cooldown: Duration,
    },
    CfWorker {
        route_key: WorkerRouteKey,
        cooldown: Duration,
    },
    CfProxy {
        route_key: CfProxyRouteKey,
        dc: u32,
        domain: String,
        pool: Arc<CfDomainPool>,
        cooldown: Duration,
    },
}

impl RouteFeedback {
    pub(crate) fn direct(dc: u32, is_media: bool, target_ip: &str, cooldown: Duration) -> Self {
        Self {
            direct_key: direct_route_key(dc, is_media, target_ip),
            kind: RouteFeedbackKind::Direct { cooldown },
            edge: None,
            ray_id: None,
            probe: None,
        }
    }

    pub(crate) fn cf_worker(
        dc: u32,
        is_media: bool,
        target_ip: &str,
        worker_domain: &str,
        cooldown: Duration,
    ) -> Self {
        Self {
            direct_key: direct_route_key(dc, is_media, target_ip),
            edge: None,
            ray_id: None,
            probe: None,
            kind: RouteFeedbackKind::CfWorker {
                route_key: (
                    dc,
                    is_media,
                    target_ip.to_string(),
                    worker_domain.to_string(),
                ),
                cooldown,
            },
        }
    }

    pub(crate) fn cf_proxy(
        dc: u32,
        is_media: bool,
        target_ip: String,
        domain: String,
        pool: Arc<CfDomainPool>,
        cooldown: Duration,
    ) -> Self {
        Self {
            direct_key: direct_route_key(dc, is_media, &target_ip),
            edge: None,
            ray_id: None,
            probe: None,
            kind: RouteFeedbackKind::CfProxy {
                route_key: (dc, is_media, target_ip, domain.clone()),
                dc,
                domain,
                pool,
                cooldown,
            },
        }
    }

    fn with_probe(mut self, probe: Option<RecoveryProbe>) -> Self {
        self.probe = probe.map(|probe| Arc::new(Mutex::new(Some(probe))));
        self
    }

    fn release_probe(&self) {
        if let Some(probe) = &self.probe {
            probe.lock().unwrap().take();
        }
    }

    fn with_ray(mut self, ray: Option<u64>) -> Self {
        self.ray_id = ray;
        self
    }

    pub(crate) fn with_edge(mut self, host: String, ws: &TgWsStream) -> Self {
        if let Some(peer) = crate::ws_client::ws_peer(ws) {
            self.edge = Some((host, peer));
        }
        self
    }

    pub(crate) fn with_peer(mut self, host: String, peer: SocketAddr) -> Self {
        self.edge = Some((host, peer));
        self
    }

    fn edge_scope(&self) -> String {
        let (dc, media, dst) = &self.direct_key;
        match self.kind {
            RouteFeedbackKind::CfWorker { .. } => {
                crate::ws_client::cf_worker_scope(*dc, *media, dst)
            }
            _ => crate::ws_client::cf_proxy_scope(*dc, *media),
        }
    }

    pub(crate) fn edge(&self) -> Option<(&str, SocketAddr)> {
        self.edge
            .as_ref()
            .map(|(host, peer)| (host.as_str(), *peer))
    }
}

#[cfg(test)]
pub(crate) fn record_mtproto_response(feedback: &RouteFeedback, latency: Duration) {
    record_mtproto_response_with_client_latency(
        feedback,
        latency,
        latency.as_micros().min(u128::from(u64::MAX)) as u64,
    );
}

pub(crate) fn record_mtproto_response_with_client_latency(
    feedback: &RouteFeedback,
    latency: Duration,
    client_latency_us: u64,
) {
    confirm_route(feedback, latency);

    let transport = match &feedback.kind {
        RouteFeedbackKind::Direct { .. } => "direct-wss",
        RouteFeedbackKind::CfWorker { .. } => "cf-worker",
        RouteFeedbackKind::CfProxy { .. } => "cf-proxy",
    };
    crate::stats::global().record_mtproto_response_with_client_latency(
        feedback.direct_key.0,
        transport,
        latency,
        client_latency_us,
    );
}

pub(crate) fn confirm_route(feedback: &RouteFeedback, latency: Duration) {
    let route_class = match &feedback.kind {
        RouteFeedbackKind::Direct { .. } => RouteClass::Direct,
        RouteFeedbackKind::CfWorker { .. } | RouteFeedbackKind::CfProxy { .. } => {
            RouteClass::Cloudflare
        }
    };
    let cf_is_faster = update_route_latency(&feedback.direct_key, route_class, Some(latency));
    if let Some((host, peer)) = feedback.edge() {
        crate::ws_client::confirm_cf_ws(host, &feedback.edge_scope(), peer);
    }
    match &feedback.kind {
        RouteFeedbackKind::Direct { .. } => {
            WS_FAIL.clear(&feedback.direct_key);
            WS_PROBE_WAIT.clear(&feedback.direct_key);
            IP_FAIL.clear(&feedback.direct_key);
        }
        RouteFeedbackKind::CfWorker { route_key, .. } => {
            CF_WORKER_FAIL.clear(route_key);
            crate::stats::global().record_worker_success(&route_key.3);
        }
        RouteFeedbackKind::CfProxy {
            route_key,
            dc,
            domain,
            pool,
            ..
        } => {
            CF_PROXY_FAIL.clear(route_key);
            CF_PROXY_503_FAIL.clear(route_key);
            CF_PROXY_ROUTE_FAIL.clear(&feedback.direct_key);
            pool.mark_available(domain);
            let domains = pool.snapshot();
            remember_cf_proxy_success((*dc, feedback.direct_key.1), &domains.domains, domain);
        }
    }

    if cf_is_faster.unwrap_or(matches!(route_class, RouteClass::Cloudflare)) {
        PREFERRED_CF.set(feedback.direct_key.clone(), CF_PREFERENCE_TTL);
    } else {
        PREFERRED_CF.clear(&feedback.direct_key);
    }
    feedback.release_probe();
}

pub(crate) fn record_mtproto_failure(feedback: &RouteFeedback, reason: &str) {
    let class = match &feedback.kind {
        RouteFeedbackKind::Direct { .. } => RouteClass::Direct,
        _ => RouteClass::Cloudflare,
    };
    update_route_latency(&feedback.direct_key, class, None);
    let worker_domain = match &feedback.kind {
        RouteFeedbackKind::CfWorker { route_key, .. } => Some(route_key.3.as_str()),
        _ => None,
    };
    crate::stats::global().record_mtproto_failure("mtproto");
    let transport = match &feedback.kind {
        RouteFeedbackKind::Direct { .. } => "direct_wss",
        RouteFeedbackKind::CfWorker { .. } => "cloudflare_worker",
        RouteFeedbackKind::CfProxy { .. } => "cloudflare_proxy",
    };
    warn!(
        dc = feedback.direct_key.0,
        media = feedback.direct_key.1,
        transport,
        reason,
        "Сбой MTProto"
    );
    crate::stats::global().record_route_failure(
        feedback.direct_key.0,
        feedback.direct_key.1,
        transport,
        5,
    );
    if let Some(domain) = worker_domain {
        crate::stats::global().record_worker_failure(domain, reason);
    }
    reject_route(feedback, true);
}

pub(crate) fn reject_route(feedback: &RouteFeedback, clear_preference: bool) {
    if clear_preference {
        PREFERRED_CF.clear(&feedback.direct_key);
    }
    if let Some((host, peer)) = feedback.edge() {
        let cooldown = match &feedback.kind {
            RouteFeedbackKind::CfWorker { cooldown, .. }
            | RouteFeedbackKind::CfProxy { cooldown, .. } => *cooldown,
            RouteFeedbackKind::Direct { .. } => {
                unreachable!("Edge используется только для Cloudflare")
            }
        };
        crate::ws_client::fail_cf_ws(host, &feedback.edge_scope(), peer, cooldown);
    }
    match &feedback.kind {
        RouteFeedbackKind::Direct { cooldown } => {
            WS_FAIL.fail(feedback.direct_key.clone(), *cooldown);
        }
        RouteFeedbackKind::CfWorker {
            route_key,
            cooldown,
        } => {
            CF_WORKER_FAIL.fail(route_key.clone(), *cooldown);
        }
        RouteFeedbackKind::CfProxy {
            route_key,
            cooldown,
            ..
        } => {
            // При известном адресе fail_cf_ws уже исключил отказавший узел.
            // Пауза всей зоны отсекла бы и другие IP, порт и второе имя для медиа.
            if feedback.edge().is_none() {
                CF_PROXY_FAIL.fail(route_key.clone(), *cooldown);
            }
        }
    }
    feedback.release_probe();
}

pub(crate) fn record_tcp_connect_success(dc: u32, is_media: bool, target_ip: &str) {
    IP_FAIL.clear(&direct_route_key(dc, is_media, target_ip));
}

pub(crate) fn record_tcp_connect_failure(
    dc: u32,
    is_media: bool,
    target_ip: &str,
    cooldown: Duration,
) {
    IP_FAIL.set(direct_route_key(dc, is_media, target_ip), cooldown);
}

/// Состояние direct WSS хранится отдельно для DC, media hint и точного IP.
static WS_FAIL: CooldownMap<DirectRouteKey> = CooldownMap::new();
static IP_FAIL: CooldownMap<DirectRouteKey> = CooldownMap::new();
static WS_PROBE_WAIT: CooldownMap<DirectRouteKey> = CooldownMap::new();
static ACTIVE_DIRECT_PROBES: ProbeSet<DirectRouteKey> = ProbeSet::new();
/// Ошибка Worker относится к конкретному DC, media hint, IP и домену Worker.
static CF_WORKER_FAIL: CooldownMap<WorkerRouteKey> = CooldownMap::new();
static CF_WORKER_DOMAIN_FAIL: CooldownMap<String> = CooldownMap::new();
static ACTIVE_CF_WORKER_PROBES: ProbeSet<WorkerRouteKey> = ProbeSet::new();
/// Ошибка CF proxy относится к конкретному DC, media hint, IP и домену.
static CF_PROXY_FAIL: CooldownMap<CfProxyRouteKey> = CooldownMap::new();
static CF_PROXY_503_FAIL: CooldownMap<CfProxyRouteKey> = CooldownMap::new();
static ACTIVE_CF_PROXY_PROBES: ProbeSet<CfProxyRouteKey> = ProbeSet::new();
static CF_PROXY_ROUTE_FAIL: CooldownMap<DirectRouteKey> = CooldownMap::new();
static ACTIVE_CF_PROXY_ROUTE_PROBES: ProbeSet<DirectRouteKey> = ProbeSet::new();
const CF_PROXY_503_COOLDOWN: Duration = Duration::from_secs(15);
const CF_ROUTE_NOT_FOUND_COOLDOWN: Duration = Duration::from_secs(15);
/// Недавно победивший в hedge CF маршрут временно выбирается первым.
static PREFERRED_CF: CooldownMap<DirectRouteKey> = CooldownMap::new();
static ACTIVE_HEDGES: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn network_changed() {
    WS_FAIL.clear_all();
    IP_FAIL.clear_all();
    WS_PROBE_WAIT.clear_all();
    CF_WORKER_FAIL.clear_all();
    CF_PROXY_FAIL.clear_all();
    CF_PROXY_503_FAIL.clear_all();
    CF_PROXY_ROUTE_FAIL.clear_all();
    PREFERRED_CF.clear_all();
    ROUTE_LATENCIES.lock().unwrap().clear();
    crate::ws_client::network_changed();
}

fn direct_route_key(dc: u32, is_media: bool, ip: &str) -> DirectRouteKey {
    (dc, is_media, ip.to_string())
}

struct HedgePermit;

impl HedgePermit {
    // `try_update` is newer than the workspace's pinned Rust 1.98 toolchain.
    #[allow(deprecated)]
    fn try_acquire(limit: usize) -> Option<Self> {
        if limit == 0 {
            return None;
        }
        ACTIVE_HEDGES
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < limit).then_some(active + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

fn should_hedge_direct_recovery(
    policy: WsRoutingPolicy,
    has_fallback: bool,
    hedge_limit: usize,
) -> bool {
    has_fallback
        && hedge_limit > 0
        && matches!(policy, WsRoutingPolicy::Hedged | WsRoutingPolicy::Adaptive)
}

impl Drop for HedgePermit {
    fn drop(&mut self) {
        ACTIVE_HEDGES.fetch_sub(1, Ordering::AcqRel);
    }
}

// ─── Балансировка доменов Cloudflare ─────────────────────────────────────────

/// Счётчик циклического выбора домена CF (`--cf-balance`).
static CF_BALANCE_COUNTER: AtomicUsize = AtomicUsize::new(0);
/// Счётчик циклического выбора домена CF Worker (`--cf-balance`).
static CF_WORKER_BALANCE_COUNTER: AtomicUsize = AtomicUsize::new(0);
static CF_PROXY_STICKY: LazyLock<Mutex<HashMap<(u32, bool), String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static CF_PROXY_OFFSET: LazyLock<Mutex<HashMap<(u32, bool), usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static CF_DIALS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
const CF_PROXY_HEDGE_DELAY: Duration = Duration::from_millis(125);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CfFailureAction {
    RateLimited,
    ServiceUnavailable,
    RouteNotFound,
    RouteCooldown,
    Rotate,
}

#[derive(Debug)]
enum CfCandidateFailure {
    ProbeBusy,
    Connect(Box<WsConnectResult>),
}

fn cf_failure_action(result: &WsConnectResult) -> CfFailureAction {
    match result {
        WsConnectResult::HttpStatus(429) => CfFailureAction::RateLimited,
        WsConnectResult::HttpStatus(503) => CfFailureAction::ServiceUnavailable,
        WsConnectResult::HttpStatus(404) => CfFailureAction::RouteNotFound,
        WsConnectResult::HttpStatus(_) | WsConnectResult::Redirect(_) => CfFailureAction::Rotate,
        WsConnectResult::Connected(..) | WsConnectResult::Cooling => CfFailureAction::Rotate,
        WsConnectResult::Failed(_)
        | WsConnectResult::DnsFailed(_)
        | WsConnectResult::ConnectTimedOut(_)
        | WsConnectResult::TimedOut => CfFailureAction::RouteCooldown,
    }
}

fn record_worker_connect_failure(
    target: WorkerTarget<'_>,
    key: WorkerRouteKey,
    result: &WsConnectResult,
    route_cooldown: Duration,
    since_epoch: Duration,
) {
    match result {
        WsConnectResult::HttpStatus(429) => {
            const DAY: u64 = 86_400;
            CF_WORKER_DOMAIN_FAIL.extend(
                key.3,
                Duration::from_secs(DAY - since_epoch.as_secs() % DAY),
            );
        }
        _ if matches!(target, WorkerTarget::Exact5222(_)) => {
            CF_WORKER_FAIL.extend(key, route_cooldown)
        }
        WsConnectResult::HttpStatus(404) => CF_WORKER_FAIL.extend(key, CF_ROUTE_NOT_FOUND_COOLDOWN),
        // Наш Worker возвращает 502/504, когда не смог открыть TCP к конкретному dst.
        // Ошибка upgrade тоже может произойти уже после подключения к Cloudflare.
        WsConnectResult::HttpStatus(502 | 504)
        | WsConnectResult::Failed(_)
        | WsConnectResult::TimedOut => {
            CF_WORKER_FAIL.extend(key, route_cooldown);
        }
        WsConnectResult::HttpStatus(500..=599)
        | WsConnectResult::DnsFailed(_)
        | WsConnectResult::ConnectTimedOut(_) => {
            CF_WORKER_DOMAIN_FAIL.extend(key.3, Duration::from_secs(60));
        }
        _ => {}
    }
}

pub(crate) fn worker_domain_cooling(domain: &str) -> bool {
    CF_WORKER_DOMAIN_FAIL.active(domain)
}

fn should_stop_cf_proxy_race(failures: &[(String, CfCandidateFailure)]) -> bool {
    failures
        .iter()
        .filter(|(_, failure)| {
            matches!(
                failure,
                CfCandidateFailure::Connect(result)
                    if cf_failure_action(result) == CfFailureAction::RouteCooldown
            )
        })
        .take(2)
        .count()
        == 2
}

fn cf_proxy_domain_order(domains: &[String], route: (u32, bool), balance: bool) -> Vec<String> {
    if domains.is_empty() {
        return Vec::new();
    }
    let sticky = confirmed_cf_proxy_domain(route);
    let first = if let Some(sticky) = sticky.as_ref()
        && let Some(index) = domains.iter().position(|domain| domain == sticky)
    {
        index
    } else if balance {
        balance_offset(domains, true, &CF_BALANCE_COUNTER)
    } else {
        *CF_PROXY_OFFSET
            .lock()
            .expect("повреждена блокировка смещения доменов Cloudflare")
            .entry(route)
            .or_insert(0)
            % domains.len()
    };
    domain_order(domains, first).map(str::to_owned).collect()
}

fn confirmed_cf_proxy_domain(route: (u32, bool)) -> Option<String> {
    CF_PROXY_STICKY
        .lock()
        .expect("повреждена блокировка закреплённых доменов Cloudflare")
        .get(&route)
        .cloned()
}

fn remember_cf_proxy_success(route: (u32, bool), domains: &[String], domain: &str) {
    CF_PROXY_STICKY
        .lock()
        .expect("повреждена блокировка закреплённых доменов Cloudflare")
        .insert(route, domain.to_string());
    if let Some(index) = domains.iter().position(|candidate| candidate == domain) {
        CF_PROXY_OFFSET
            .lock()
            .expect("повреждена блокировка смещения доменов Cloudflare")
            .insert(route, index);
    }
}

fn advance_cf_proxy_domain(route: (u32, bool), domains: &[String], failed: usize) {
    if domains.is_empty() {
        return;
    }
    CF_PROXY_STICKY
        .lock()
        .expect("повреждена блокировка закреплённых доменов Cloudflare")
        .remove(&route);
    let mut offsets = CF_PROXY_OFFSET
        .lock()
        .expect("повреждена блокировка смещения доменов Cloudflare");
    let offset = offsets.entry(route).or_insert(0);
    let step = if failed >= domains.len() {
        1
    } else {
        failed.max(1)
    };
    *offset = (*offset + step) % domains.len();
}

fn balance_offset(domains: &[String], enabled: bool, counter: &AtomicUsize) -> usize {
    let n = domains.len();
    if !enabled || n <= 1 {
        return 0;
    }

    counter.fetch_add(1, Ordering::Relaxed) % n
}

fn domain_order(domains: &[String], first: usize) -> impl Iterator<Item = &str> {
    (0..domains.len()).map(move |offset| domains[(first + offset) % domains.len()].as_str())
}

struct Timeouts {
    ws_connect: Duration,
    ws_fail_probe: Duration,
    ws_fail_cooldown: Duration,
    ws_redirect_cooldown: Duration,
    ip_fail_cooldown: Duration,
    tcp_fallback: Duration,
    cf_connect: Duration,
    cf_fail_cooldown: Duration,
}

impl Timeouts {
    fn from_config(config: &Config) -> Self {
        Self {
            ws_connect: Duration::from_secs(config.ws_connect_timeout),
            ws_fail_probe: Duration::from_secs(config.ws_fail_probe_timeout),
            ws_fail_cooldown: Duration::from_secs(config.ws_fail_cooldown),
            ws_redirect_cooldown: Duration::from_secs(config.ws_redirect_cooldown),
            ip_fail_cooldown: Duration::from_secs(config.ip_fail_cooldown),
            tcp_fallback: Duration::from_secs(config.tcp_fallback_timeout),
            cf_connect: Duration::from_secs(config.cf_connect_timeout),
            cf_fail_cooldown: Duration::from_secs(config.cf_fail_cooldown),
        }
    }
}
// ─── Маршрутизация ───────────────────────────────────────────────────────────

/// Как разделять поток байтов клиента на сообщения WebSocket.
///
/// Два типа удалённых узлов требуют разной обработки; ошибка проявляется под нагрузкой:
///
/// * Собственный endpoint Telegram `/apiws` (прямой или через Cloudflare proxy)
///   считает каждое сообщение WebSocket одним пакетом MTProto; поток нужно
///   передать через [`MsgSplitter`].
/// * Cloudflare Worker работает как TCP-туннель и сразу записывает полезные
///   данные каждого сообщения в сокет, поэтому границы сообщений ничего не значат.
///   Выравнивание по пакетам здесь вредно: Cloudflare ограничивает сообщение
///   WebSocket одним МиБ, а медиазагрузка может создавать более крупные пакеты
///   MTProto и обрывать передачу (Flowseal/tg-ws-proxy#1161, исправлено в v1.9.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum WsFraming {
    /// Одно сообщение WebSocket на пакет MTProto.
    Packets,
    /// Непрозрачный поток байтов, разбитый по размеру чтения клиента.
    Tunnel,
}

impl WsFraming {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Packets => "пакетное",
            Self::Tunnel => "потоковое",
        }
    }
}

pub(crate) enum Upstream {
    Ws {
        ws: Box<TgWsStream>,
        framing: WsFraming,
        route_type: &'static str,
        feedback: RouteFeedback,
    },
    H2 {
        client: Box<crate::cf_h2::MediaClient>,
        zone: String,
        route: crate::cf_h2::LiveRoute,
    },
    Tcp(String),
}

/// Данные, необходимые цепочке резервных маршрутов для соединения клиента.
pub(crate) struct Route<'a> {
    label: SocketAddr,
    config: &'a Config,
    runtime: &'a Runtime,
    timeouts: Timeouts,
    dc: u32,
    is_media: bool,
    pub(crate) worker_media_fallback: Option<std::net::IpAddr>,
    telemetry: Option<ConnectionTelemetry>,
    /// Кэшированная [`media_tag`] этого DC для записей журнала.
    media: &'static str,
}

impl<'a> Route<'a> {
    pub(crate) fn new(
        label: SocketAddr,
        config: &'a Config,
        runtime: &'a Runtime,
        dc: u32,
        is_media: bool,
        telemetry: Option<ConnectionTelemetry>,
    ) -> Self {
        Self {
            label,
            config,
            runtime,
            timeouts: Timeouts::from_config(config),
            dc,
            is_media,
            worker_media_fallback: None,
            telemetry,
            media: media_tag(is_media),
        }
    }

    fn hedging_budget(&self) -> usize {
        let configured = self.config.ws_hedge_limit;
        let Some(budget) = self.runtime.stats().memory_budget() else {
            return configured;
        };
        let available = budget.limit().saturating_sub(budget.used());
        if available < crate::limits::WS_RX_INITIAL * 4 {
            0
        } else if budget.limit() < 12 * 1024 * 1024 {
            configured.min(1)
        } else {
            configured
        }
    }

    fn hedge_delay(&self, target: &str, class: RouteClass, default: Duration) -> Duration {
        let key = direct_route_key(self.dc, self.is_media, target);
        let entries = ROUTE_LATENCIES.lock().unwrap();
        entries
            .get(&key)
            .and_then(|state| match class {
                RouteClass::Direct => state.direct,
                RouteClass::Cloudflare => state.cloudflare,
            })
            .filter(|sample| sample.measured_at.elapsed() < ROUTE_LATENCY_TTL && sample.micros > 0)
            .map_or(default, |sample| {
                let delay = sample.micros * u64::from(sample.success) / 1024;
                Duration::from_micros(delay.clamp(25_000, 400_000))
            })
    }

    pub(crate) fn tcp_fallback_timeout(&self) -> Duration {
        self.timeouts.tcp_fallback
    }

    pub(crate) fn tcp_fallback_failure_cooldown(&self) -> Duration {
        self.timeouts.ip_fail_cooldown
    }
}

async fn first_wss_success<D, C, T>(direct: D, cf: C, hedge_delay: Duration) -> Option<T>
where
    D: std::future::Future<Output = Option<T>>,
    C: std::future::Future<Output = Option<T>>,
{
    tokio::pin!(direct);
    tokio::pin!(cf);
    let delay = tokio::time::sleep(hedge_delay);
    tokio::pin!(delay);

    let mut direct_done = false;
    let mut cf_done = false;

    tokio::select! {
        result = &mut direct => match result {
            Some(value) => return Some(value),
            None => direct_done = true,
        },
        _ = &mut delay => {}
    }

    if direct_done {
        return cf.await;
    }

    loop {
        tokio::select! {
            result = &mut direct, if !direct_done => match result {
                Some(value) => return Some(value),
                None => direct_done = true,
            },
            result = &mut cf, if !cf_done => match result {
                Some(value) => return Some(value),
                None => cf_done = true,
            }
        }

        if direct_done {
            return cf.await;
        }
        if cf_done {
            return direct.await;
        }
    }
}

/// Перебрать резервные маршруты и вернуть узел для моста либо `None`, если
/// соединение невозможно направить.
///
/// `target_ip` берётся только из проверенного SO_ORIGINAL_DST и dcOption.
pub(crate) async fn select_upstream(route: &Route<'_>, target_ip: &str) -> Option<Upstream> {
    if !route.config.direct_wss {
        return route
            .cf_tiers(target_ip, "приоритет Cloudflare")
            .await
            .or_else(|| route.tcp_last_resort(target_ip, "сбой Cloudflare"));
    }
    let has_fallback = route.has_fallback();
    let route_key = direct_route_key(route.dc, route.is_media, target_ip);
    let ip_cooling = IP_FAIL.active(&route_key);
    let hedges = route.hedging_budget();

    if ip_cooling {
        route.mark_cooldown("direct", "direct_wss");
        info!(
            "[{}] DC{}{}: прямой WSS для {} на паузе; пробую CF-маршрут",
            route.label, route.dc, route.media, target_ip
        );
        if should_hedge_direct_recovery(route.config.ws_routing, has_fallback, hedges) {
            if let Some(_permit) = HedgePermit::try_acquire(hedges) {
                let configured = Duration::from_millis(route.config.ws_hedge_delay_ms);
                let delay = if route.config.ws_routing == WsRoutingPolicy::Adaptive {
                    route.hedge_delay(target_ip, RouteClass::Direct, configured)
                } else {
                    configured
                };
                if let Some(upstream) = first_wss_success(
                    route.direct_ws_tier(target_ip),
                    route.fallback_chain(target_ip, "проверка восстановления direct WSS"),
                    delay,
                )
                .await
                {
                    return Some(upstream);
                }
            } else if let Some(upstream) =
                route.fallback_chain(target_ip, "ожидание direct IP").await
            {
                return Some(upstream);
            }
        } else if has_fallback
            && let Some(upstream) = route.fallback_chain(target_ip, "ожидание direct IP").await
        {
            return Some(upstream);
        }
        return route.tcp_last_resort(target_ip, "ожидание direct IP");
    }

    let direct_cooling = WS_FAIL.active(&route_key);
    if direct_cooling {
        route.mark_cooldown("direct", "direct_wss");
        info!(
            "[{}] DC{}{}: прямой WSS для {} на паузе; пропускаю его до следующей проверки",
            route.label, route.dc, route.media, target_ip
        );
        if has_fallback
            && let Some(upstream) = route.fallback_chain(target_ip, "ожидание direct WSS").await
        {
            return Some(upstream);
        }
        return route.tcp_last_resort(target_ip, "ожидание direct WSS");
    }

    if has_fallback
        && PREFERRED_CF.active(&route_key)
        && matches!(
            route.config.ws_routing,
            WsRoutingPolicy::Hedged | WsRoutingPolicy::Adaptive
        )
    {
        if let Some(upstream) = route
            .fallback_chain(target_ip, "недавно победивший CF маршрут")
            .await
        {
            return Some(upstream);
        }
        if let Some(upstream) = route.direct_ws_tier(target_ip).await {
            PREFERRED_CF.clear(&route_key);
            return Some(upstream);
        }
        return route.tcp_last_resort(target_ip, "отказ недавних WSS маршрутов");
    }

    let cf_first = route.config.ws_routing == WsRoutingPolicy::CfFirst;
    if cf_first
        && has_fallback
        && let Some(upstream) = route.fallback_chain(target_ip, "CF-first").await
    {
        return Some(upstream);
    }

    if matches!(
        route.config.ws_routing,
        WsRoutingPolicy::Hedged | WsRoutingPolicy::Adaptive
    ) && has_fallback
        && let Some(_permit) = HedgePermit::try_acquire(hedges)
    {
        let configured = Duration::from_millis(route.config.ws_hedge_delay_ms);
        let delay = if route.config.ws_routing == WsRoutingPolicy::Adaptive {
            route.hedge_delay(target_ip, RouteClass::Direct, configured)
        } else {
            configured
        };
        if let Some(upstream) = first_wss_success(
            route.direct_ws_tier(target_ip),
            route.fallback_chain(target_ip, "hedged WSS"),
            delay,
        )
        .await
        {
            return Some(upstream);
        }
        return route.tcp_last_resort(target_ip, "сбой WSS");
    }

    if let Some(upstream) = route.direct_ws_tier(target_ip).await {
        return Some(upstream);
    }

    if !cf_first && let Some(upstream) = route.fallback_chain(target_ip, "сбой WSS").await {
        return Some(upstream);
    }
    route.tcp_last_resort(target_ip, "сбой WSS")
}

impl Route<'_> {
    fn attempt(&self, branch: &'static str, transport: &'static str) -> Option<RouteAttemptGuard> {
        self.telemetry
            .as_ref()
            .map(|telemetry| telemetry.begin_attempt(branch, transport))
    }

    fn mark_cooldown(&self, branch: &'static str, transport: &'static str) {
        if let Some(telemetry) = &self.telemetry {
            telemetry.mark_cooldown(branch, transport);
        }
    }

    /// Открыть direct WSS к проверенному IP назначения.
    async fn direct_ws_tier(&self, target_ip: &str) -> Option<Upstream> {
        let attempt = self.attempt("direct", "direct_wss");
        match self.direct_ws(target_ip).await {
            Some((ws, feedback)) => {
                if let Some(attempt) = attempt {
                    attempt.finish("connected");
                }
                Some(Upstream::Ws {
                    ws: Box::new(ws),
                    framing: WsFraming::Packets,
                    route_type: "прямой WSS",
                    feedback,
                })
            }
            None => {
                if let Some(attempt) = attempt {
                    attempt.finish("failed");
                }
                self.mark_cooldown("direct", "direct_wss");
                None
            }
        }
    }

    /// Перебрать Cloudflare Worker и Cloudflare proxy.
    fn fallback_chain<'a>(
        &'a self,
        dst: &'a str,
        reason: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Upstream>> + Send + 'a>> {
        // Один экземпляр цепочки на попытку: select_upstream вызывает её из нескольких ветвей.
        Box::pin(self.cf_tiers(dst, reason))
    }

    /// Оба уровня Cloudflare в порядке удалённого списка: сначала туннель Worker,
    /// затем Cloudflare proxy.
    ///
    /// Это единый шаг, чтобы `--cf-priority` и переход после ошибки проходили
    /// одну цепочку. Раньше конфигурация только с Worker игнорировала
    /// `--cf-priority` и на каждом соединении ждала полный тайм-аут прямого WS,
    /// прежде чем перейти к единственному рабочему маршруту.
    pub(crate) async fn cf_tiers(&self, dst: &str, reason: &str) -> Option<Upstream> {
        let started = Instant::now();
        let deadline = started + self.timeouts.cf_connect;
        let has_proxy = !self.runtime.cf_domains().domains.is_empty();
        let worker_deadline = if has_proxy {
            started + self.timeouts.cf_connect / 2
        } else {
            deadline
        };
        let first = self.worker_start();
        let alternate = self.worker_media_fallback.map(|ip| ip.to_string());
        let (preferred, reserve) = match alternate.as_deref() {
            Some(ip) if self.prefer_media_reserve(first, dst, ip) => (ip, Some(dst)),
            _ => (dst, alternate.as_deref()),
        };
        let primary = self.worker_tier(
            WorkerTarget::Standard(preferred),
            reason,
            worker_deadline,
            first,
        );
        let worker = if let Some(reserve) = reserve {
            let budget = worker_deadline - started;
            let backup = async {
                let dial = self.worker_tier(
                    WorkerTarget::Standard(reserve),
                    "резервный адрес того же DC для медиа MTProto",
                    Instant::now() + budget,
                    self.worker_start(),
                );
                // Отмена при исчерпании общего бюджета не означает отказ резервного адреса.
                timeout_at(worker_deadline, Box::pin(dial))
                    .await
                    .ok()
                    .flatten()
            };
            let permit = HedgePermit::try_acquire(self.hedging_budget());
            // При занятом лимите резерв начинает работу только после отказа основного.
            let delay = if permit.is_some() { budget / 3 } else { budget };
            first_wss_success(Box::pin(primary), backup, delay).await
        } else {
            primary.await
        };
        if worker.is_some() {
            return worker;
        }
        // Оставить время на KWS, если HTTP/2 не подтвердит /api.
        let now = Instant::now();
        let media_deadline = now + deadline.saturating_duration_since(now) / 2;
        if let Ok(Some(upstream)) = timeout_at(media_deadline, self.cf_media()).await {
            return Some(upstream);
        }

        timeout_at(deadline, self.cf_proxy(dst, reason, deadline))
            .await
            .ok()
            .flatten()
            .map(|(ws, feedback)| Upstream::Ws {
                ws: Box::new(ws),
                framing: WsFraming::Packets,
                route_type: "WSS через Cloudflare proxy",
                feedback,
            })
    }

    async fn cf_media(&self) -> Option<Upstream> {
        if !self.is_media
            || !(1..=5).contains(&self.dc)
            || self.config.cf_transport == CfTransportMode::Plain
        {
            return None;
        }
        let pool = self.runtime.cf_domains();
        let qualifies = |zone: &str| {
            !self.runtime.cf_domain_pool().is_rate_limited(zone)
                && !crate::cf_h2::cooling(self.dc, zone)
        };
        let sticky = confirmed_cf_proxy_domain((self.dc, self.is_media));
        let zone = sticky
            .as_ref()
            .filter(|zone| pool.domains.contains(zone) && qualifies(zone))
            .or_else(|| pool.domains.iter().find(|zone| qualifies(zone)))?;
        let route = crate::cf_h2::LiveRoute::admit(self.dc)?;
        let attempt = self.attempt("fallback", "cloudflare_h2");
        match crate::cf_h2::connect(self.runtime, self.dc, zone).await {
            Ok(Some((client, _))) => {
                if let Some(attempt) = attempt {
                    attempt.finish("connected");
                }
                Some(Upstream::H2 {
                    client: Box::new(client),
                    zone: zone.clone(),
                    route,
                })
            }
            Ok(None) => None,
            Err(error) => {
                if let Some(attempt) = attempt {
                    attempt.finish("failed");
                }
                if error.http_status == Some(429) {
                    self.runtime.cf_domain_pool().mark_rate_limited(zone);
                }
                if error.is_upstream_failure() {
                    route.failed(zone);
                }
                debug!(
                    "[{}] DC{}m: HTTP/2 /api через {}: {}: {}; пробую WebSocket",
                    self.label, self.dc, zone, error.stage, error.reason
                );
                None
            }
        }
    }

    /// Настроен ли какой-либо маршрут помимо прямого WebSocket.
    fn has_fallback(&self) -> bool {
        has_cf_fallback(self.config, self.runtime)
    }

    fn worker_start(&self) -> usize {
        balance_offset(
            self.config.cf_worker_domains(),
            self.config.cf_balance,
            &CF_WORKER_BALANCE_COUNTER,
        )
    }

    // При победе резерва медленная попытка отменяется без ошибки. На следующем
    // соединении учитываем последний ответ MTProto именно у выбранного Worker.
    fn prefer_media_reserve(&self, first: usize, dst: &str, reserve: &str) -> bool {
        let Some(host) = domain_order(self.config.cf_worker_domains(), first)
            .find(|host| !worker_domain_cooling(host))
        else {
            return false;
        };
        let confirmed = |ip: &str| {
            if CF_WORKER_FAIL.active(&(self.dc, self.is_media, ip.to_owned(), host.to_owned())) {
                return None;
            }
            crate::ws_client::confirmed_cf_route(
                host,
                &crate::ws_client::cf_worker_scope(self.dc, self.is_media, ip),
                self.runtime.cf_transport(),
                self.runtime.cf_ips(),
            )
        };
        confirmed(reserve) > confirmed(dst)
    }

    /// Перебрать настроенные Cloudflare Worker по порядку балансировки.
    pub(crate) async fn worker_5222(&self, destination: SocketAddr) -> Option<Upstream> {
        self.worker_tier(
            WorkerTarget::Exact5222(destination),
            "точный TCP 5222",
            Instant::now() + self.timeouts.cf_connect,
            self.worker_start(),
        )
        .await
    }

    async fn worker_tier(
        &self,
        target: WorkerTarget<'_>,
        reason: &str,
        deadline: Instant,
        first_worker: usize,
    ) -> Option<Upstream> {
        let (ws, feedback) = timeout_at(
            deadline,
            self.cf_worker(target, reason, deadline, first_worker),
        )
        .await
        .ok()??;
        Some(Upstream::Ws {
            ws: Box::new(ws),
            framing: WsFraming::Tunnel,
            route_type: "WSS через Cloudflare Worker",
            feedback,
        })
    }

    async fn cf_worker(
        &self,
        target: WorkerTarget<'_>,
        reason: &str,
        deadline: Instant,
        first_worker: usize,
    ) -> Option<(TgWsStream, RouteFeedback)> {
        let worker_domains = self.config.cf_worker_domains();
        if worker_domains.is_empty() {
            return None;
        }

        let dst = target.key();
        let candidate_budget = deadline.saturating_duration_since(Instant::now())
            / if worker_domains.len() > 1 { 2 } else { 1 };
        for worker_domain in domain_order(worker_domains, first_worker) {
            let route_key = (
                self.dc,
                self.is_media,
                dst.to_string(),
                worker_domain.to_string(),
            );
            if worker_domain_cooling(worker_domain) || CF_WORKER_FAIL.active(&route_key) {
                self.mark_cooldown("fallback", "cloudflare_worker");
                debug!(
                    "[{}] DC{}{}: Cloudflare Worker {} на паузе, пропуск",
                    self.label, self.dc, self.media, worker_domain
                );
                continue;
            }
            let _probe = if CF_WORKER_FAIL.contains(&route_key) {
                let Some(permit) = ACTIVE_CF_WORKER_PROBES.try_acquire(route_key.clone()) else {
                    continue;
                };
                Some(permit)
            } else {
                None
            };

            debug!(
                "[{}] DC{}{}: {} — проверка Cloudflare Worker {} для {}",
                self.label, self.dc, self.media, reason, worker_domain, dst
            );

            let attempt = self.attempt("fallback", "cloudflare_worker");

            let _dial = CF_DIALS.acquire().await.expect("semaphore CF");
            if worker_domain_cooling(worker_domain) {
                continue;
            }
            let now = Instant::now();
            let timeout = candidate_budget.min(deadline.saturating_duration_since(now));
            if timeout.is_zero() {
                return None;
            }
            let connect = connect_cf_worker_ws_for_dc_with_outbound_opts(
                worker_domain,
                target,
                self.dc,
                self.is_media,
                timeout,
                self.runtime.outbound(),
                CfDialOpts {
                    cf_ips: self.runtime.cf_ips(),
                    fail_cooldown: self.timeouts.cf_fail_cooldown,
                    transport: self.runtime.cf_transport(),
                    ca_bundle: self.runtime.ca_bundle(),
                },
            );
            let result = match timeout_at(now + timeout, connect).await {
                Ok(result) => result,
                Err(_) => WsConnectResult::TimedOut,
            };

            match result {
                WsConnectResult::Connected(ws, ray) => {
                    if let Some(attempt) = attempt {
                        attempt.finish("connected");
                    }
                    info!(
                        telegram_dst = %dst,
                        "[{}] DC{}{}: {} — соединение Cloudflare Worker установлено ({})",
                        self.label, self.dc, self.media, reason, worker_domain
                    );
                    let feedback = RouteFeedback::cf_worker(
                        self.dc,
                        self.is_media,
                        &dst,
                        worker_domain,
                        self.timeouts.cf_fail_cooldown,
                    )
                    .with_edge(worker_domain.to_string(), &ws)
                    .with_ray(ray)
                    .with_probe(_probe.map(|_permit| RecoveryProbe::Worker { _permit }));
                    return Some((ws, feedback));
                }
                WsConnectResult::Cooling => {
                    if let Some(attempt) = attempt {
                        attempt.finish("cooldown");
                    }
                }
                result => {
                    if let Some(attempt) = attempt {
                        attempt.finish("failed");
                    }
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default();
                    record_worker_connect_failure(
                        target,
                        route_key,
                        &result,
                        self.timeouts.cf_fail_cooldown,
                        now,
                    );
                    self.runtime.stats().record_worker_failure(
                        worker_domain,
                        &format!("не установлено WSS-соединение до DC: {result:?}"),
                    );
                    debug!(
                        "[{}] DC{}{}: отказ Cloudflare Worker {}: {:?}",
                        self.label, self.dc, self.media, worker_domain, result
                    );
                }
            }
        }

        None
    }

    /// Перебрать CF proxy-домены в порядке `--cf-balance`, помня сбой отдельно
    /// для DC, media hint, проверенного адреса и домена.
    async fn cf_proxy(
        &self,
        dst: &str,
        reason: &str,
        deadline: Instant,
    ) -> Option<(TgWsStream, RouteFeedback)> {
        let route_key = direct_route_key(self.dc, self.is_media, dst);
        if CF_PROXY_ROUTE_FAIL.active(&route_key) {
            self.mark_cooldown("fallback", "cloudflare_proxy");
            debug!(
                "[{}] DC{}{}: CF proxy для {} на паузе после сетевых отказов",
                self.label, self.dc, self.media, dst
            );
            return None;
        }
        let _route_probe = if CF_PROXY_ROUTE_FAIL.contains(&route_key) {
            Some(ACTIVE_CF_PROXY_ROUTE_PROBES.try_acquire(route_key.clone())?)
        } else {
            None
        };

        let pool = self.runtime.cf_domains();
        if pool.domains.is_empty() {
            if _route_probe.is_some() {
                CF_PROXY_ROUTE_FAIL.fail(route_key, self.timeouts.cf_fail_cooldown);
            }
            return None;
        }

        let ordered = cf_proxy_domain_order(
            &pool.domains,
            (self.dc, self.is_media),
            self.config.cf_balance,
        );

        debug!(
            "[{}] DC{}{}: {} — проверка CF-прокси через {:?}",
            self.label, self.dc, self.media, reason, ordered
        );

        let mut candidates = Vec::with_capacity(ordered.len());
        for domain in ordered {
            if self.runtime.cf_domain_pool().is_rate_limited(&domain) {
                debug!(
                    "[{}] DC{}{}: CF-домен {} пропущен после HTTP 429",
                    self.label, self.dc, self.media, domain
                );
                continue;
            }
            let route_key = (self.dc, self.is_media, dst.to_string(), domain.clone());
            if CF_PROXY_FAIL.active(&route_key) || CF_PROXY_503_FAIL.active(&route_key) {
                debug!(
                    "[{}] DC{}{}: CF proxy {} на паузе после ошибки маршрута, пропуск",
                    self.label, self.dc, self.media, domain
                );
                continue;
            }
            candidates.push(domain);
        }

        if candidates.is_empty() {
            if _route_probe.is_some() {
                CF_PROXY_ROUTE_FAIL.fail(route_key, self.timeouts.cf_fail_cooldown);
            }
            self.mark_cooldown("fallback", "cloudflare_proxy");
            return None;
        }

        let candidate_count = candidates.len();
        let dc = self.dc;
        let is_media = self.is_media;
        let destination = dst.to_string();
        let candidate_budget = deadline.saturating_duration_since(Instant::now())
            / if candidates.len() > 1 { 2 } else { 1 };
        let sticky_media =
            is_media && confirmed_cf_proxy_domain((dc, is_media)).as_ref() == candidates.first();
        let attempt = self.attempt("fallback", "cloudflare_proxy");
        let hedge_limit = if sticky_media {
            0
        } else {
            self.hedging_budget()
        };
        let hedge = HedgePermit::try_acquire(hedge_limit);
        let delay = hedge
            .as_ref()
            .map(|_| self.hedge_delay(dst, RouteClass::Cloudflare, CF_PROXY_HEDGE_DELAY));
        let (winner, failures) = race_candidates(
            candidates,
            delay,
            move |domain| {
                let route = self;
                let destination = destination.clone();
                async move {
                    let candidate_route_key = (dc, is_media, destination, domain.clone());
                    let _probe = if CF_PROXY_FAIL.contains(&candidate_route_key)
                        || CF_PROXY_503_FAIL.contains(&candidate_route_key)
                    {
                        let Some(permit) =
                            ACTIVE_CF_PROXY_PROBES.try_acquire(candidate_route_key.clone())
                        else {
                            return Err(CfCandidateFailure::ProbeBusy);
                        };
                        Some(permit)
                    } else {
                        None
                    };
                    let _dial = CF_DIALS
                        .acquire()
                        .await
                        .expect("семафор подключений CF-прокси неожиданно закрыт");
                    let timeout =
                        candidate_budget.min(deadline.saturating_duration_since(Instant::now()));
                    let connect = connect_cf_domain_with_outbound_opts(
                        dc,
                        &domain,
                        is_media,
                        timeout,
                        route.runtime.outbound(),
                        CfDialOpts {
                            cf_ips: route.runtime.cf_ips(),
                            fail_cooldown: route.timeouts.cf_fail_cooldown,
                            transport: route.config.cf_transport,
                            ca_bundle: route.runtime.ca_bundle(),
                        },
                    );
                    match tokio::time::timeout(timeout, connect).await {
                        Ok((WsConnectResult::Connected(ws, ray), host)) => {
                            Ok((ws, host, ray, _probe))
                        }
                        Ok((result, _)) => Err(CfCandidateFailure::Connect(Box::new(result))),
                        Err(_) => Err(CfCandidateFailure::Connect(Box::new(
                            WsConnectResult::TimedOut,
                        ))),
                    }
                }
            },
            should_stop_cf_proxy_race,
        )
        .await;

        let route_unavailable = should_stop_cf_proxy_race(&failures);
        let has_failure = failures.iter().any(|(_, failure)| {
            matches!(failure, CfCandidateFailure::Connect(result) if !matches!(**result, WsConnectResult::Cooling))
        });
        for (domain, failure) in failures {
            match failure {
                CfCandidateFailure::ProbeBusy => debug!(
                    "[{}] DC{}{}: параллельная проверка CF-домена {} уже выполняется",
                    self.label, self.dc, self.media, domain
                ),
                CfCandidateFailure::Connect(result)
                    if matches!(*result, WsConnectResult::Cooling) => {}
                CfCandidateFailure::Connect(result) => match cf_failure_action(&result) {
                    CfFailureAction::RateLimited => {
                        self.runtime.cf_domain_pool().mark_rate_limited(&domain);
                        warn!(
                            "[{}] DC{}{}: CF-домен {} ограничил частоту (HTTP 429); включён cooldown",
                            self.label, self.dc, self.media, domain
                        );
                    }
                    CfFailureAction::ServiceUnavailable => {
                        let route_key = (self.dc, self.is_media, dst.to_string(), domain.clone());
                        CF_PROXY_503_FAIL.fail(route_key, CF_PROXY_503_COOLDOWN);
                        warn!(
                            "[{}] DC{}{}: CF-домен {} ответил HTTP 503; маршрут приостановлен на {} с",
                            self.label,
                            self.dc,
                            self.media,
                            domain,
                            CF_PROXY_503_COOLDOWN.as_secs()
                        );
                    }
                    CfFailureAction::RouteNotFound => {
                        let route_key = (self.dc, self.is_media, dst.to_string(), domain);
                        CF_PROXY_FAIL.extend(route_key, CF_ROUTE_NOT_FOUND_COOLDOWN);
                    }
                    CfFailureAction::RouteCooldown => {
                        let route_key = (self.dc, self.is_media, dst.to_string(), domain.clone());
                        CF_PROXY_FAIL.fail(route_key, self.timeouts.cf_fail_cooldown);
                        warn!(
                            "[{}] DC{}{}: CF-домен {}: {:?}; маршрут приостановлен на {} с",
                            self.label,
                            self.dc,
                            self.media,
                            domain,
                            result,
                            self.timeouts.cf_fail_cooldown.as_secs()
                        );
                    }
                    CfFailureAction::Rotate => warn!(
                        "[{}] DC{}{}: CF-домен {} ответил {:?}; пробую следующий без сетевого cooldown",
                        self.label, self.dc, self.media, domain, result
                    ),
                },
            }
        }

        if let Some((domain, (ws, host, ray, probe))) = winner {
            if let Some(attempt) = attempt {
                attempt.finish("connected");
            }
            info!(
                "[{}] DC{}{}: {} — подключение CF-прокси установлено ({})",
                self.label, self.dc, self.media, reason, domain
            );
            let feedback = RouteFeedback::cf_proxy(
                self.dc,
                self.is_media,
                dst.to_string(),
                domain,
                Arc::clone(self.runtime.cf_domain_pool()),
                self.timeouts.cf_fail_cooldown,
            )
            .with_edge(host, &ws)
            .with_ray(ray)
            .with_probe((probe.is_some() || _route_probe.is_some()).then(|| {
                RecoveryProbe::Proxy {
                    _route: _route_probe,
                    _endpoint: probe,
                }
            }));
            return Some((ws, feedback));
        }

        if route_unavailable {
            CF_PROXY_ROUTE_FAIL.fail(route_key, self.timeouts.cf_fail_cooldown);
            self.mark_cooldown("fallback", "cloudflare_proxy");
            warn!(
                "[{}] DC{}{}: CF proxy для {} получил два сетевых отказа; повторная проверка через {} с",
                self.label,
                self.dc,
                self.media,
                dst,
                self.timeouts.cf_fail_cooldown.as_secs()
            );
        }

        if let Some(attempt) = attempt {
            attempt.finish(if has_failure { "failed" } else { "cooldown" });
        }

        if has_failure {
            advance_cf_proxy_domain((self.dc, self.is_media), &pool.domains, candidate_count);
        }
        None
    }

    /// Открыть новое прямое WebSocket-соединение к `target_ip`; если задан
    /// `--fronting-domain`, сразу использовать его, а при ошибке включить
    /// паузу только для этого маршрута.
    async fn direct_ws(&self, target_ip: &str) -> Option<(TgWsStream, RouteFeedback)> {
        // При `--fronting-domain` первое сообщение ClientHello уже содержит
        // подменённый SNI. Переключение «использовать маскировку только после
        // тайм-аута прямого SNI» сначала отправило бы настоящий `telegram.org`;
        // сети, сразу отвечающие RST, его не пропускают (#111). Поэтому при
        // заданном параметре маскировать сразу, иначе не маскировать.
        // Повторная проверка известного маршрута выполняется коротко и не
        // чаще одного раза за интервал; параллельные подключения используют CF.
        let route_key = direct_route_key(self.dc, self.is_media, target_ip);
        let was_ip_failure = IP_FAIL.contains(&route_key);
        let probing = WS_FAIL.contains(&route_key) || was_ip_failure;
        let _probe = if probing {
            if WS_PROBE_WAIT.active(&route_key) {
                return None;
            }
            let permit = ACTIVE_DIRECT_PROBES.try_acquire(route_key.clone())?;
            WS_PROBE_WAIT.set(route_key.clone(), self.timeouts.ws_fail_probe);
            Some(permit)
        } else {
            None
        };
        let attempt = self.connect_ws(target_ip, probing).await;

        if let Some(ws) = attempt.ws {
            info!(
                "[{}] DC{}{}: WSS подключение установлено через {}",
                self.label, self.dc, self.media, target_ip
            );

            let feedback = RouteFeedback::direct(
                self.dc,
                self.is_media,
                target_ip,
                self.timeouts.ws_fail_cooldown,
            )
            .with_probe(_probe.map(|_permit| RecoveryProbe::Direct { _permit }));
            return Some((ws, feedback));
        }

        self.cool_down_ws(&route_key, attempt.all_redirects);

        // Недоступность адреса подтверждает только тайм-аут TCP-подключения.
        // Перенаправление, отказ или зависшее рукопожатие означают, что узел
        // отвечает; исключать его из ротации на час в этих случаях неверно.
        if attempt.connect_timed_out && (!probing || was_ip_failure) {
            self.cool_down_ip(&route_key, target_ip);
        } else if !attempt.connect_timed_out {
            IP_FAIL.clear(&route_key);
        }

        None
    }

    async fn connect_ws(&self, target_ip: &str, probing: bool) -> WsAttempt {
        let timeout = if probing {
            self.timeouts.ws_fail_probe
        } else {
            self.timeouts.ws_connect
        };

        connect_ws_for_dc_with_outbound(
            target_ip,
            self.runtime.websocket_dc(self.dc),
            self.is_media,
            timeout,
            self.runtime.outbound(),
        )
        .await
    }

    /// Приостановить WebSocket-маршрут этого DC после ошибки.
    ///
    /// Это временная пауза, а не постоянная блокировка: прокси восстановит
    /// маршрут, когда WS снова станет доступен, например после смены сети
    /// или политики перенаправлений Telegram.
    fn cool_down_ws(&self, route_key: &DirectRouteKey, all_redirects: bool) {
        let cooldown = if all_redirects {
            self.timeouts.ws_redirect_cooldown
        } else {
            self.timeouts.ws_fail_cooldown
        };
        WS_FAIL.fail(route_key.clone(), cooldown);

        if all_redirects {
            warn!(
                "[{}] DC{}{}: пауза WS {} с (все домены перенаправили запрос)",
                self.label,
                self.dc,
                self.media,
                cooldown.as_secs()
            );
        } else {
            info!(
                "[{}] DC{}{}: пауза WS {} с",
                self.label,
                self.dc,
                self.media,
                cooldown.as_secs()
            );
        }
    }

    /// Приостановить адрес, на котором истёк тайм-аут TCP-подключения.
    ///
    fn cool_down_ip(&self, route_key: &DirectRouteKey, target_ip: &str) {
        IP_FAIL.set(route_key.clone(), self.timeouts.ip_fail_cooldown);
        info!(
            "[{}] DC{}{}: истекло время TCP-подключения к {}, пауза {} с",
            self.label,
            self.dc,
            self.media,
            target_ip,
            self.timeouts.ip_fail_cooldown.as_secs()
        );
    }

    /// Последний direct TCP путь к проверенному адресу назначения.
    pub(crate) fn tcp_last_resort(&self, target_ip: &str, reason: &str) -> Option<Upstream> {
        let route_key = direct_route_key(self.dc, self.is_media, target_ip);
        if self.timeouts.tcp_fallback.is_zero() {
            info!(
                "[{}] DC{}{}: прямой TCP fallback отключён настройкой",
                self.label, self.dc, self.media
            );
            return None;
        }
        if IP_FAIL.active(&route_key) {
            self.mark_cooldown("fallback", "tcp_fallback");
            info!(
                "[{}] DC{}{}: прямой TCP к {} пропущен до истечения cooldown",
                self.label, self.dc, self.media, target_ip
            );
            return None;
        }
        Some(self.tcp_fallback(target_ip, reason))
    }

    fn tcp_fallback(&self, dst: &str, reason: &str) -> Upstream {
        info!(
            "[{}] DC{}{}: {} — резервное TCP-подключение к {}",
            self.label, self.dc, self.media, reason, dst
        );

        Upstream::Tcp(dst.to_string())
    }
}

pub(crate) fn has_cf_fallback(config: &Config, runtime: &Runtime) -> bool {
    !config.cf_worker_domains().is_empty() || !runtime.cf_domains().domains.is_empty()
}

#[cfg(test)]
mod tests {
    use super::{
        ACTIVE_CF_PROXY_ROUTE_PROBES, ACTIVE_DIRECT_PROBES, CF_DIALS, CF_PROXY_503_COOLDOWN,
        CF_PROXY_503_FAIL, CF_PROXY_FAIL, CF_PROXY_OFFSET, CF_PROXY_ROUTE_FAIL, CF_PROXY_STICKY,
        CfCandidateFailure, CfFailureAction, HedgePermit, IP_FAIL, PREFERRED_CF, ROUTE_LATENCIES,
        Route, RouteFeedback, WS_FAIL, WsConnectResult, advance_cf_proxy_domain, cf_failure_action,
        cf_proxy_domain_order, first_wss_success, race_candidates, record_mtproto_failure,
        record_mtproto_response, remember_cf_proxy_success, should_hedge_direct_recovery,
        should_stop_cf_proxy_race,
    };
    use crate::config::{Config, WsRoutingPolicy};
    use crate::outbound::OutboundConnector;
    use crate::runtime::Runtime;
    use std::io::{self, Write};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    static HEDGE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn повторная_проверка_direct_при_ip_cooldown_требует_adaptive_hedge() {
        assert!(should_hedge_direct_recovery(
            WsRoutingPolicy::Adaptive,
            true,
            1
        ));
        assert!(should_hedge_direct_recovery(
            WsRoutingPolicy::Hedged,
            true,
            1
        ));
        assert!(!should_hedge_direct_recovery(
            WsRoutingPolicy::Sequential,
            true,
            1
        ));
        assert!(!should_hedge_direct_recovery(
            WsRoutingPolicy::CfFirst,
            true,
            1
        ));
        assert!(!should_hedge_direct_recovery(
            WsRoutingPolicy::Adaptive,
            false,
            1
        ));
        assert!(!should_hedge_direct_recovery(
            WsRoutingPolicy::Adaptive,
            true,
            0
        ));
    }

    #[test]
    fn повторное_медиа_соединение_учитывает_ответ_только_своего_worker() {
        use crate::config::CfTransportMode;
        use crate::ws_client::{cf_worker_scope, confirm_cf_ws, fail_cf_ws};

        let host = "media-retry.example";
        let dst = "149.154.175.102";
        let reserve = "149.154.175.100";
        let edge = SocketAddr::from(([192, 0, 2, 42], 443));
        let mut config = Config::try_from_cli_line("").unwrap();
        config.cf_worker_domains = vec![host.into(), "other-worker.example".into()];
        let runtime =
            Runtime::new(OutboundConnector::direct()).with_cf_transport(CfTransportMode::Auto);
        let prefers = |runtime: &Runtime, first| {
            Route::new(edge, &config, runtime, 3, true, None)
                .prefer_media_reserve(first, dst, reserve)
        };
        confirm_cf_ws(host, &cf_worker_scope(3, false, reserve), edge);
        assert!(!prefers(&runtime, 0));
        let scope = cf_worker_scope(3, true, reserve);
        confirm_cf_ws(host, &scope, edge);
        assert!(prefers(&runtime, 0));
        assert!(!prefers(&runtime, 1));
        let plain =
            Runtime::new(OutboundConnector::direct()).with_cf_transport(CfTransportMode::Plain);
        assert!(!prefers(&plain, 0));
        let pinned = Runtime::new(OutboundConnector::direct())
            .with_cf_ips(vec!["192.0.2.43".parse().unwrap()])
            .with_cf_transport(CfTransportMode::Tls);
        assert!(!prefers(&pinned, 0));
        fail_cf_ws(host, &scope, edge, Duration::from_secs(30));
        assert!(!prefers(&runtime, 0));
    }

    #[test]
    fn worker_504_is_scoped_to_the_destination_but_quota_is_domain_wide() {
        use super::{
            CF_WORKER_DOMAIN_FAIL, CF_WORKER_FAIL, WorkerTarget, record_worker_connect_failure,
            worker_domain_cooling,
        };
        let domain = "worker-cooldown.example";
        let media = "149.154.175.102";
        let key = (3, true, media.to_owned(), domain.to_owned());
        let target = WorkerTarget::Standard(media);
        let now = Duration::from_secs(2 * 86_400 - 3_600);
        let cooldown = Duration::from_secs(60);
        record_worker_connect_failure(
            target,
            key.clone(),
            &WsConnectResult::HttpStatus(504),
            cooldown,
            now,
        );
        assert!(CF_WORKER_FAIL.active(&key));
        assert!(!CF_WORKER_FAIL.active(&(3, false, "149.154.175.100".into(), domain.into())));
        assert!(!worker_domain_cooling(domain));
        record_worker_connect_failure(
            target,
            key.clone(),
            &WsConnectResult::HttpStatus(429),
            cooldown,
            now,
        );
        record_worker_connect_failure(
            target,
            key.clone(),
            &WsConnectResult::TimedOut,
            cooldown,
            now,
        );
        assert!(worker_domain_cooling(domain));
        assert!(!worker_domain_cooling("other.example"));
        CF_WORKER_DOMAIN_FAIL.clear(domain);
        CF_WORKER_FAIL.clear(&key);
    }

    #[test]
    fn cf_proxy_dial_budget_allows_eight_parallel_connections() {
        let permits = CF_DIALS
            .try_acquire_many(8)
            .expect("CF fallback must allow eight simultaneous WSS dials");
        assert_eq!(CF_DIALS.available_permits(), 0);
        drop(permits);
    }

    #[tokio::test]
    async fn cf_route_cooldown_skips_retries_and_releases_single_flight_probe() {
        let dc = 995;
        let ip = "149.154.167.55";
        let key = (dc, false, ip.to_string());
        let config = Config::try_from_cli_line("--tcp-fallback-timeout=1").unwrap();
        let runtime = Runtime::new(OutboundConnector::direct());
        let route = Route::new(
            "127.0.0.1:12345".parse().unwrap(),
            &config,
            &runtime,
            dc,
            false,
            None,
        );

        CF_PROXY_ROUTE_FAIL.fail(key.clone(), Duration::from_secs(30));
        assert!(
            route
                .cf_proxy(ip, "test", super::Instant::now() + Duration::from_secs(1))
                .await
                .is_none()
        );
        assert!(CF_PROXY_ROUTE_FAIL.active(&key));

        CF_PROXY_ROUTE_FAIL.fail(key.clone(), Duration::ZERO);
        assert!(!CF_PROXY_ROUTE_FAIL.active(&key));
        assert!(CF_PROXY_ROUTE_FAIL.contains(&key));
        assert!(
            route
                .cf_proxy(ip, "test", super::Instant::now() + Duration::from_secs(1))
                .await
                .is_none()
        );
        assert!(CF_PROXY_ROUTE_FAIL.active(&key));
        let probe = ACTIVE_CF_PROXY_ROUTE_PROBES
            .try_acquire(key.clone())
            .expect("probe permit is released after an empty candidate pool");

        drop(probe);
        CF_PROXY_ROUTE_FAIL.clear(&key);
    }

    #[derive(Clone)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn first_success_cancels_the_losing_attempt() {
        let direct_cancelled = Arc::new(AtomicBool::new(false));
        let cf_started = Arc::new(AtomicBool::new(false));
        let direct_flag = Arc::clone(&direct_cancelled);
        let cf_flag = Arc::clone(&cf_started);

        let result = first_wss_success(
            async move {
                let _drop_flag = DropFlag(direct_flag);
                tokio::time::sleep(Duration::from_secs(1)).await;
                Some("direct")
            },
            async move {
                cf_flag.store(true, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1)).await;
                Some("cf")
            },
            Duration::from_millis(5),
        )
        .await;

        assert_eq!(result, Some("cf"));
        assert!(cf_started.load(Ordering::SeqCst));
        assert!(direct_cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn гонка_доменов_отменяет_проигравшее_подключение() {
        let slow_cancelled = Arc::new(AtomicBool::new(false));
        let fast_started = Arc::new(AtomicBool::new(false));
        let slow_flag = Arc::clone(&slow_cancelled);
        let fast_flag = Arc::clone(&fast_started);

        let (winner, failures) = race_candidates(
            vec!["slow.example".to_string(), "fast.example".to_string()],
            Duration::from_millis(5),
            move |domain| {
                let slow_flag = Arc::clone(&slow_flag);
                let fast_flag = Arc::clone(&fast_flag);
                async move {
                    if domain == "slow.example" {
                        let _drop_flag = DropFlag(slow_flag);
                        std::future::pending::<Result<&'static str, &'static str>>().await
                    } else {
                        fast_flag.store(true, Ordering::SeqCst);
                        Ok("fast")
                    }
                }
            },
            |_| false,
        )
        .await;

        assert_eq!(winner, Some(("fast.example".to_string(), "fast")));
        assert!(failures.is_empty());
        assert!(fast_started.load(Ordering::SeqCst));
        assert!(slow_cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn гонка_доменов_ограничивает_число_попыток_двумя() {
        use std::sync::atomic::AtomicUsize;

        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let active_for_dial = Arc::clone(&active);
        let maximum_for_dial = Arc::clone(&maximum);
        let domains = (0..8).map(|i| format!("d{i}.example")).collect();

        let (winner, _) = race_candidates(
            domains,
            Duration::from_millis(5),
            move |domain| {
                let active = Arc::clone(&active_for_dial);
                let maximum = Arc::clone(&maximum_for_dial);
                async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum.fetch_max(now, Ordering::SeqCst);
                    let _active = Active(active);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    if domain == "d5.example" {
                        Ok(domain)
                    } else {
                        Err(domain)
                    }
                }
            },
            |_| false,
        )
        .await;

        assert!(winner.is_some());
        assert_eq!(maximum.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn гонка_cf_останавливается_после_двух_сетевых_ошибок() {
        use std::sync::atomic::AtomicUsize;

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_for_connect = Arc::clone(&attempts);
        let domains = (0..20).map(|i| format!("d{i}.example")).collect();
        let (winner, failures) = race_candidates(
            domains,
            Duration::from_millis(1),
            move |domain| {
                let attempts = Arc::clone(&attempts_for_connect);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err::<(), CfCandidateFailure>(CfCandidateFailure::Connect(Box::new(
                        WsConnectResult::ConnectTimedOut(domain),
                    )))
                }
            },
            should_stop_cf_proxy_race,
        )
        .await;

        assert!(winner.is_none());
        assert!(attempts.load(Ordering::SeqCst) <= 3);
        assert_eq!(failures.len(), 2);
    }

    #[tokio::test]
    async fn cf_гонка_продолжается_после_http_ответа_и_принимает_следующий_домен() {
        let (winner, failures) = race_candidates(
            vec![
                "a.example".to_string(),
                "b.example".to_string(),
                "c.example".to_string(),
            ],
            Duration::from_millis(1),
            |domain| async move {
                match domain.as_str() {
                    "a.example" => Err(CfCandidateFailure::Connect(Box::new(
                        WsConnectResult::ConnectTimedOut("a unreachable".to_string()),
                    ))),
                    "b.example" => Err(CfCandidateFailure::Connect(Box::new(
                        WsConnectResult::HttpStatus(503),
                    ))),
                    _ => Ok::<String, CfCandidateFailure>(domain),
                }
            },
            should_stop_cf_proxy_race,
        )
        .await;

        assert_eq!(
            winner,
            Some(("c.example".to_string(), "c.example".to_string()))
        );
        assert_eq!(failures.len(), 2);
    }

    #[test]
    fn cf_proxy_различает_429_503_и_тайм_аут() {
        assert_eq!(
            cf_failure_action(&WsConnectResult::HttpStatus(429)),
            CfFailureAction::RateLimited
        );
        assert_eq!(
            cf_failure_action(&WsConnectResult::HttpStatus(503)),
            CfFailureAction::ServiceUnavailable
        );
        assert_eq!(
            cf_failure_action(&WsConnectResult::TimedOut),
            CfFailureAction::RouteCooldown
        );
    }

    #[test]
    fn короткий_503_cooldown_ограничен_конкретным_dc_и_назначением() {
        let route = (
            1995,
            false,
            "149.154.167.50".to_string(),
            "alpha.example".to_string(),
        );
        let other_dc = (1996, false, route.2.clone(), route.3.clone());
        let other_destination = (1995, false, "149.154.167.51".to_string(), route.3.clone());

        CF_PROXY_503_FAIL.fail(route.clone(), CF_PROXY_503_COOLDOWN);

        assert!(CF_PROXY_503_FAIL.active(&route));
        assert!(!CF_PROXY_503_FAIL.active(&other_dc));
        assert!(!CF_PROXY_503_FAIL.active(&other_destination));
        CF_PROXY_503_FAIL.clear(&route);
    }

    #[test]
    fn cf_proxy_сохраняет_маршрут_dc_и_вращает_его_после_сбоя() {
        let dc = 997;
        let domains = [
            "alpha.example".to_string(),
            "beta.example".to_string(),
            "gamma.example".to_string(),
        ];
        remember_cf_proxy_success((dc, false), &domains, "beta.example");
        assert_eq!(
            cf_proxy_domain_order(&domains, (dc, false), false)[0],
            "beta.example"
        );

        let refreshed = [
            "beta.example".to_string(),
            "gamma.example".to_string(),
            "delta.example".to_string(),
        ];
        assert_eq!(
            cf_proxy_domain_order(&refreshed, (dc, false), false)[0],
            "beta.example"
        );
        advance_cf_proxy_domain((dc, false), &refreshed, 1);
        assert_eq!(
            cf_proxy_domain_order(&refreshed, (dc, false), false)[0],
            "delta.example"
        );

        CF_PROXY_STICKY.lock().unwrap().remove(&(dc, false));
        CF_PROXY_OFFSET.lock().unwrap().remove(&(dc, false));
    }

    #[test]
    fn полный_отказ_cf_пула_сдвигает_следующий_стартовый_домен() {
        let dc = 996;
        let domains = [
            "alpha.example".to_string(),
            "beta.example".to_string(),
            "gamma.example".to_string(),
        ];
        remember_cf_proxy_success((dc, false), &domains, "beta.example");

        advance_cf_proxy_domain((dc, false), &domains, domains.len());

        assert_eq!(
            cf_proxy_domain_order(&domains, (dc, false), false)[0],
            "gamma.example"
        );
        CF_PROXY_STICKY.lock().unwrap().remove(&(dc, false));
        CF_PROXY_OFFSET.lock().unwrap().remove(&(dc, false));
    }

    #[test]
    fn direct_cooldowns_are_scoped_by_dc_media_and_ip() {
        let route = (2, true, "149.154.167.151".to_string());
        let other_ip = (2, true, "149.154.167.152".to_string());
        let non_media = (2, false, "149.154.167.151".to_string());
        let other_dc = (4, true, "149.154.167.151".to_string());

        WS_FAIL.fail(route.clone(), Duration::from_secs(60));
        IP_FAIL.set(route.clone(), Duration::from_secs(60));
        assert!(WS_FAIL.active(&route));
        assert!(IP_FAIL.active(&route));
        for other in [&other_ip, &non_media, &other_dc] {
            assert!(!WS_FAIL.active(other));
            assert!(!IP_FAIL.active(other));
        }
        WS_FAIL.clear(&route);
        IP_FAIL.clear(&route);
    }

    #[test]
    fn прямой_tcp_fallback_пропускается_пока_ip_на_паузе() {
        let config = Config::try_from_cli_line("--tcp-fallback-timeout=1").unwrap();
        let runtime = Runtime::new(OutboundConnector::direct());
        let route = Route::new(
            "127.0.0.1:12345".parse().unwrap(),
            &config,
            &runtime,
            2,
            false,
            None,
        );
        let target_ip = "149.154.167.51";
        let route_key = (2, false, target_ip.to_string());
        super::record_tcp_connect_failure(2, false, target_ip, Duration::from_secs(60));
        assert!(IP_FAIL.active(&route_key));

        assert!(
            route
                .tcp_last_resort(target_ip, "регрессионный тест")
                .is_none()
        );

        super::record_tcp_connect_success(2, false, target_ip);
        assert!(!IP_FAIL.active(&route_key));
        assert!(route.tcp_last_resort(target_ip, "после cooldown").is_some());

        let disabled_config = Config::try_from_cli_line("--tcp-fallback-timeout=0").unwrap();
        let disabled_route = Route::new(
            "127.0.0.1:12345".parse().unwrap(),
            &disabled_config,
            &runtime,
            2,
            false,
            None,
        );
        assert!(
            disabled_route
                .tcp_last_resort(target_ip, "резерв отключён")
                .is_none()
        );
    }

    #[test]
    fn direct_route_probe_is_single_flight_and_released_on_drop() {
        let route = (2, true, "149.154.167.151".to_string());
        let first = ACTIVE_DIRECT_PROBES
            .try_acquire(route.clone())
            .expect("первая проверка маршрута должна получить слот");
        assert!(ACTIVE_DIRECT_PROBES.try_acquire(route.clone()).is_none());
        drop(first);
        assert!(ACTIVE_DIRECT_PROBES.try_acquire(route).is_some());
    }

    #[test]
    fn cloudflare_proxy_cooldowns_are_scoped_by_dc_media_ip_and_domain() {
        let route = (
            2,
            true,
            "149.154.167.151".to_string(),
            "edge.example".to_string(),
        );
        let other_ip = (
            2,
            true,
            "149.154.167.152".to_string(),
            "edge.example".to_string(),
        );
        let non_media = (
            2,
            false,
            "149.154.167.151".to_string(),
            "edge.example".to_string(),
        );
        let other_dc = (
            4,
            true,
            "149.154.167.151".to_string(),
            "edge.example".to_string(),
        );
        let other_domain = (
            2,
            true,
            "149.154.167.151".to_string(),
            "other.example".to_string(),
        );

        CF_PROXY_FAIL.fail(route.clone(), Duration::from_secs(60));
        assert!(CF_PROXY_FAIL.active(&route));
        for other in [&other_ip, &non_media, &other_dc, &other_domain] {
            assert!(!CF_PROXY_FAIL.active(other));
        }
        CF_PROXY_FAIL.clear(&route);
    }

    #[test]
    fn recent_cf_route_preference_is_scoped_by_dc_media_and_ip() {
        let route = (2, true, "149.154.167.151".to_string());
        let other_ip = (2, true, "149.154.167.152".to_string());
        let non_media = (2, false, "149.154.167.151".to_string());

        PREFERRED_CF.set(route.clone(), Duration::from_secs(60));
        assert!(PREFERRED_CF.active(&route));
        assert!(!PREFERRED_CF.active(&other_ip));
        assert!(!PREFERRED_CF.active(&non_media));
        PREFERRED_CF.clear(&route);
    }

    #[test]
    fn cf_маршрут_становится_предпочтительным_после_ответа_mtproto() {
        let dc = 987;
        let ip = "149.154.167.151".to_string();
        let domain = "alpha.example.co.uk".to_string();
        let route = (dc, true, ip.clone());
        let cf_route = (dc, true, ip.clone(), domain.clone());
        let direct_feedback = RouteFeedback::direct(dc, true, &ip, Duration::from_secs(30));
        let pool = Arc::new(crate::cf_domain_pool::CfDomainPool::new(
            Vec::new(),
            false,
            std::env::temp_dir().join(format!("r2o-tg-cf-feedback-{}.json", std::process::id())),
        ));
        let feedback = RouteFeedback::cf_proxy(
            dc,
            true,
            ip,
            domain.clone(),
            Arc::clone(&pool),
            Duration::from_secs(30),
        );

        assert!(
            !PREFERRED_CF.active(&route),
            "HTTP 101 сам по себе не выбирает CF первым"
        );
        record_mtproto_response(&direct_feedback, Duration::from_millis(250));
        assert!(
            !PREFERRED_CF.active(&route),
            "одного измеренного маршрута недостаточно"
        );
        CF_PROXY_FAIL.fail(cf_route.clone(), Duration::from_secs(30));
        pool.mark_rate_limited(&domain);
        record_mtproto_response(&feedback, Duration::from_millis(80));

        assert!(PREFERRED_CF.active(&route));
        assert!(!CF_PROXY_FAIL.active(&cf_route));
        assert!(!pool.is_rate_limited(&domain));
        assert_eq!(
            CF_PROXY_STICKY.lock().unwrap().get(&(dc, true)),
            Some(&domain)
        );
        PREFERRED_CF.clear(&route);
        CF_PROXY_FAIL.clear(&cf_route);
        CF_PROXY_STICKY.lock().unwrap().remove(&(dc, true));
        ROUTE_LATENCIES.lock().unwrap().remove(&route);
    }

    #[test]
    fn успешный_cf_маршрут_предпочитается_пока_direct_не_доказан_быстрее() {
        let dc = 989;
        let ip = "149.154.167.153".to_string();
        let domain = "known-fast.example.co.uk".to_string();
        let route = (dc, true, ip.clone());
        let pool = Arc::new(crate::cf_domain_pool::CfDomainPool::new(
            Vec::new(),
            false,
            std::env::temp_dir().join(format!(
                "r2o-tg-cf-unknown-direct-{}.json",
                std::process::id()
            )),
        ));
        let feedback = RouteFeedback::cf_proxy(dc, true, ip, domain, pool, Duration::from_secs(30));

        record_mtproto_response(&feedback, Duration::from_millis(80));

        assert!(PREFERRED_CF.active(&route));
        CF_PROXY_STICKY.lock().unwrap().remove(&(dc, true));
        PREFERRED_CF.clear(&route);
        ROUTE_LATENCIES.lock().unwrap().remove(&route);
    }

    #[test]
    fn быстрый_direct_wss_остаётся_предпочтительным() {
        let dc = 986;
        let ip = "149.154.167.151";
        let route = (dc, true, ip.to_string());
        let direct = RouteFeedback::direct(dc, true, ip, Duration::from_secs(30));
        let pool = Arc::new(crate::cf_domain_pool::CfDomainPool::new(
            Vec::new(),
            false,
            std::env::temp_dir().join(format!("r2o-tg-cf-latency-{}.json", std::process::id())),
        ));
        let cf = RouteFeedback::cf_proxy(
            dc,
            true,
            ip.to_string(),
            "edge.example.co.uk".to_string(),
            pool,
            Duration::from_secs(30),
        );

        record_mtproto_response(&direct, Duration::from_millis(40));
        record_mtproto_response(&cf, Duration::from_millis(160));

        assert!(!PREFERRED_CF.active(&route));
        ROUTE_LATENCIES.lock().unwrap().remove(&route);
        CF_PROXY_STICKY.lock().unwrap().remove(&(dc, true));
    }

    #[test]
    fn cf_маршрут_без_ответа_mtproto_получает_паузы() {
        let dc = 988;
        let ip = "149.154.167.151".to_string();
        let domain = "beta.example.co.uk".to_string();
        let route = (dc, true, ip.clone());
        let cf_route = (dc, true, ip.clone(), domain.clone());
        let pool = Arc::new(crate::cf_domain_pool::CfDomainPool::new(
            Vec::new(),
            false,
            std::env::temp_dir().join(format!("r2o-tg-cf-feedback-{}.json", std::process::id())),
        ));
        let feedback = RouteFeedback::cf_proxy(dc, true, ip, domain, pool, Duration::from_secs(30));

        PREFERRED_CF.set(route.clone(), Duration::from_secs(30));
        super::reject_route(&feedback, false);
        assert!(PREFERRED_CF.active(&route));
        record_mtproto_failure(&feedback, "не получен MTProto-ответ");

        assert!(CF_PROXY_FAIL.active(&cf_route));
        assert!(!PREFERRED_CF.active(&route));
        CF_PROXY_FAIL.clear(&cf_route);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cloudflare_worker_uses_the_validated_dynamic_dc_address() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(LogBuffer(Arc::clone(&output)))
            .finish();
        let dispatch = tracing::Dispatch::new(subscriber);
        let _guard = tracing::dispatcher::set_default(&dispatch);

        let mut config = Config::try_from_cli_line("--cf-connect-timeout=1").unwrap();
        // IP запрещён в пользовательской конфигурации Worker; этот loopback
        // используется только как локальная цель трассировки в unit-тесте.
        config.cf_worker_domains.push("127.0.0.1".to_string());
        let runtime = Runtime::new(OutboundConnector::direct());
        let route = Route::new(
            SocketAddr::from(([127, 0, 0, 1], 1443)),
            &config,
            &runtime,
            2,
            true,
            None,
        );

        let _ = route
            .cf_worker(
                super::WorkerTarget::Standard("149.154.167.151"),
                "тест динамического media DC",
                super::Instant::now() + Duration::from_secs(10),
                0,
            )
            .await;

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("для 149.154.167.151"),
            "Worker должен получить проверенный адрес media DC, логи: {logs}"
        );
    }

    #[tokio::test]
    async fn hedge_limit_is_bounded_and_released_by_drop() {
        let _guard = HEDGE_TEST_LOCK.lock().await;
        let first = HedgePermit::try_acquire(1).expect("первый hedge должен получить слот");
        assert!(HedgePermit::try_acquire(1).is_none());
        drop(first);
        assert!(HedgePermit::try_acquire(1).is_some());
        assert!(HedgePermit::try_acquire(0).is_none());
    }

    #[tokio::test]
    async fn direct_wss_по_умолчанию_не_попадает_в_перебор() {
        let config = Config::try_from_cli_line("--ws-routing hedged").unwrap();
        let runtime = Runtime::new(OutboundConnector::direct());
        let connection = runtime.stats().connection_started();
        let route = Route::new(
            "127.0.0.1:32000".parse().unwrap(),
            &config,
            &runtime,
            2,
            false,
            Some(connection.telemetry()),
        );
        let upstream = super::select_upstream(&route, "127.0.0.1").await;
        assert!(matches!(upstream, Some(super::Upstream::Tcp(_))));
        assert_eq!(
            runtime.stats().snapshot().active_sessions[0].direct_state,
            "idle"
        );
    }

    #[tokio::test]
    #[ignore = "требуется изолированный сетевой namespace с портом 80"]
    #[allow(clippy::result_large_err)]
    async fn отказ_worker_переключает_на_cf_proxy() {
        use crate::config::Config;
        use crate::runtime::Runtime;
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

        let config = Config::try_from_cli_line(
            "--cf-domain pool.example --cf-worker-domain worker.example --cf-ip 127.0.0.1 --cf-transport plain",
        ).unwrap();
        let runtime = Runtime::new(config.outbound_connector())
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_transport(config.cf_transport)
            .with_cf_domain_pool(config.cf_domains.clone(), false, std::path::PathBuf::new())
            .with_cf_worker_domains(config.cf_worker_domains.clone());
        let listener = TcpListener::bind("127.0.0.1:80").await.unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let worker =
                tokio_tungstenite::accept_hdr_async(tcp, |request: &Request, _: Response| {
                    assert_eq!(request.headers()["Host"], "worker.example");
                    assert_eq!(
                        request.uri().query(),
                        Some("dst=149.154.167.51&dc=2&media=0")
                    );
                    Err(tokio_tungstenite::tungstenite::http::Response::builder()
                        .status(503)
                        .body(Some("Worker недоступен".to_owned()))
                        .unwrap())
                })
                .await;
            assert!(worker.is_err());
            let (tcp, _) = listener.accept().await.unwrap();
            let _ws = tokio_tungstenite::accept_hdr_async(
                tcp,
                |request: &Request, mut response: Response| {
                    assert_eq!(request.headers()["Host"], "kws2.pool.example");
                    response
                        .headers_mut()
                        .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                    Ok(response)
                },
            )
            .await
            .unwrap();
        });
        let route = Route::new(
            "127.0.0.1:32000".parse().unwrap(),
            &config,
            &runtime,
            2,
            false,
            None,
        );
        let upstream = tokio::time::timeout(
            Duration::from_secs(4),
            super::select_upstream(&route, "149.154.167.51"),
        )
        .await
        .unwrap()
        .unwrap();
        let super::Upstream::Ws { feedback, .. } = upstream else {
            panic!("ожидался CF Proxy")
        };
        assert_eq!(feedback.edge().unwrap().0, "kws2.pool.example");
        server.await.unwrap();
    }
}

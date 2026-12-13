//! Активная проверка доступности маршрутов Telegram без запуска listener.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use serde::Serialize;
use tokio::time::Instant;

use crate::config::{CfTransportMode, Config, default_dc_ips};
use crate::dc_discovery::{probe_res_pq, start_ws_byte_stream};
use crate::routing::{RouteFeedback, confirm_route, reject_route};
use crate::runtime::Runtime;
use crate::ws_client::{
    WsProbeError, WsProbeTiming, cf_pool_tls_name, cf_ws_domains, connect_probe_plain_ws,
    connect_probe_ws, race_ws_candidates,
};

const WS_UPGRADE_TIMEOUT: Duration = Duration::from_secs(4);
// worker.js ждёт TCP до Telegram до 5 с, прежде чем вернуть 101 или 504.
const WORKER_UPGRADE_TIMEOUT: Duration = Duration::from_secs(6);
const DC_PHASE_TIMEOUT: Duration = Duration::from_secs(10);
const MTPROTO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PARALLEL_ROUTES: usize = 3;
const EDGE_HEDGE_DELAY: Duration = Duration::from_millis(125);
const MAX_EDGE_ATTEMPTS: usize = 3;
// Шесть фаз, по десять проверок (чат и медиа), плюс время на передачу отчёта.
pub(crate) const SOCKET_WAIT: Duration = Duration::from_secs(
    6 * 10_usize.div_ceil(MAX_PARALLEL_ROUTES) as u64 * DC_PHASE_TIMEOUT.as_secs() + 5,
);

#[derive(Clone, Debug, Serialize)]
pub struct DiagnosticReport {
    pub checked_at: u64,
    pub state: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<&'static str>,
    pub data_centers: Vec<DcDiagnostic>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DcDiagnostic {
    pub dc: u32,
    pub state: &'static str,
    #[serde(skip_serializing_if = "no_pending")]
    pub pending: usize,
    pub routes: Vec<RouteDiagnostic>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RouteDiagnostic {
    pub transport: &'static str,
    pub domain: Option<String>,
    pub selected_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram_dst: Option<SocketAddr>,
    pub state: &'static str,
    pub failed_stage: Option<&'static str>,
    pub http_status: Option<u16>,
    pub reason: Option<String>,
    pub dns_ms: Option<u64>,
    pub tcp_ms: Option<u64>,
    pub tls_ms: Option<u64>,
    pub websocket_ms: Option<u64>,
    pub mtproto_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_response_ms: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub extended: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_media: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct ProxyDomainDiagnostic {
    domain: String,
    dc: u32,
    route: RouteDiagnostic,
}

pub(crate) async fn check_proxy_domain(runtime: &Runtime, domain: String) -> ProxyDomainDiagnostic {
    let dc = 2;
    let host = format!("kws{dc}.{domain}");
    let mut route = RouteDiagnostic::empty("cf-proxy", Some(host.clone()), None);
    if runtime.cf_domains().domains.contains(&domain) {
        let started = std::time::Instant::now();
        let spec = RouteSpec {
            dc,
            transport: "cf-proxy",
            domain: Some(host),
            target_ip: None,
            path: "/apiws".into(),
            binary_subprotocol: true,
            is_media: false,
        };
        let deadline = Instant::now() + spec.upgrade_timeout() + MTPROTO_TIMEOUT;
        match tokio::time::timeout_at(deadline, probe_route(runtime, spec, deadline)).await {
            Ok(result) => route = result,
            Err(_) => route.fail("timeout", "истёк лимит времени проверки домена".into()),
        }
        if route.mtproto_ms.is_some() {
            route.first_response_ms = Some(elapsed_ms(started));
        }
    } else {
        route.fail("config", "домен не входит в активный пул CF Proxy".into());
    }
    ProxyDomainDiagnostic { domain, dc, route }
}

impl DiagnosticReport {
    pub fn has_healthy_route(&self) -> bool {
        self.data_centers.iter().all(|dc| dc.state == "healthy")
    }
}

#[derive(Clone)]
struct RouteSpec {
    dc: u32,
    transport: &'static str,
    domain: Option<String>,
    target_ip: Option<IpAddr>,
    path: String,
    binary_subprotocol: bool,
    is_media: bool,
}

impl RouteSpec {
    fn upgrade_timeout(&self) -> Duration {
        if self.transport == "cf-worker" {
            WORKER_UPGRADE_TIMEOUT
        } else {
            WS_UPGRADE_TIMEOUT
        }
    }
}

/// Проверить DC1–DC5 по активным маршрутам из текущей конфигурации.
/// Успех засчитывается только после получения и разбора `resPQ`.
pub async fn run(config: &Config) -> Result<DiagnosticReport, String> {
    if let Some(path) = config.ca_bundle.as_deref() {
        crate::cf_proxy_doh::validate_doh_ca_bundle(path)?;
    }
    let runtime = Runtime::new(config.outbound_connector())
        .with_dc_map_path(config.dc_map_path.clone())
        .with_configured_cf_pool(config)
        .with_cf_ips(config.cf_ips.clone())
        .with_cf_worker_domains(config.cf_worker_domains.clone())
        .with_cf_transport(config.cf_transport)
        .with_cf_fail_cooldown(Duration::from_secs(config.cf_fail_cooldown))
        .with_ca_bundle(config.ca_bundle.clone());

    Ok(run_with_runtime(
        &runtime,
        config.check_extended,
        config.check_progress_path.as_deref(),
    )
    .await)
}

pub(crate) async fn run_with_runtime(
    runtime: &Runtime,
    extended: bool,
    progress_path: Option<&Path>,
) -> DiagnosticReport {
    let routes = route_specs(runtime);
    check_routes(
        &routes,
        extended,
        |spec, deadline| probe_route(runtime, spec, deadline),
        |spec, result| update_route(runtime, spec.dc, spec, result),
        |report| {
            if let Some(path) = progress_path
                && let Err(error) = write_progress(path, report)
            {
                tracing::debug!(%error, "не удалось сохранить прогресс проверки Telegram");
            }
        },
    )
    .await
}

#[derive(Clone, Copy)]
enum Phase {
    Worker,
    Proxy,
    Public,
    Extended,
}

impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::Worker => "worker",
            Self::Proxy => "proxy",
            Self::Public => "fallback",
            Self::Extended => "extended",
        }
    }

    fn routes(self, target: &TargetRoutes) -> &[RouteSpec] {
        match self {
            Self::Worker => &target.worker,
            Self::Proxy => &target.proxy,
            Self::Public | Self::Extended => &target.public,
        }
    }
}

struct TargetRoutes {
    dc: u32,
    is_media: bool,
    worker: Vec<RouteSpec>,
    proxy: Vec<RouteSpec>,
    public: Vec<RouteSpec>,
}

async fn check_routes<F>(
    targets: &[TargetRoutes],
    extended: bool,
    probe: impl Fn(RouteSpec, Instant) -> F + Sync,
    feedback: impl Fn(&RouteSpec, &RouteDiagnostic) + Sync,
    progress: impl Fn(&DiagnosticReport) + Sync,
) -> DiagnosticReport
where
    F: Future<Output = RouteDiagnostic> + Send,
{
    let mut report = DiagnosticReport {
        checked_at: unix_time(),
        state: "unverified",
        running: true,
        phase: None,
        data_centers: (1..=5)
            .map(|dc| DcDiagnostic {
                dc,
                state: "unverified",
                pending: 0,
                routes: Vec::new(),
            })
            .collect(),
    };
    progress(&report);
    for phase in [Phase::Worker, Phase::Proxy, Phase::Public, Phase::Extended] {
        if matches!(phase, Phase::Extended) && !extended {
            break;
        }
        let mut lanes = Vec::new();
        for target in targets {
            let center = &mut report.data_centers[(target.dc - 1) as usize];
            let candidates = phase.routes(target);
            if candidates.is_empty()
                || (matches!(phase, Phase::Public) && confirmed(&center.routes, target.is_media))
            {
                continue;
            }
            center.pending += 1;
            lanes.push((target.dc, candidates));
        }
        if lanes.is_empty() {
            continue;
        }

        report.phase = Some(phase.label());
        progress(&report);
        let report_lock = Mutex::new(&mut report);
        futures_util::stream::iter(lanes)
            .for_each_concurrent(MAX_PARALLEL_ROUTES, |(dc, candidates)| {
                let report_lock = &report_lock;
                let probe = &probe;
                let feedback = &feedback;
                let progress = &progress;
                async move {
                    let deadline = Instant::now() + DC_PHASE_TIMEOUT;
                    for spec in candidates {
                        let started = std::time::Instant::now();
                        let attempt_deadline =
                            deadline.min(Instant::now() + spec.upgrade_timeout() + MTPROTO_TIMEOUT);
                        let mut result = tokio::time::timeout_at(
                            attempt_deadline,
                            probe(spec.clone(), attempt_deadline),
                        )
                        .await
                        .unwrap_or_else(|_| {
                            let mut result =
                                RouteDiagnostic::empty(spec.transport, spec.domain.clone(), None);
                            let reason = if Instant::now() >= deadline {
                                "истёк лимит времени проверки этого DC"
                            } else {
                                "истёк лимит времени проверки маршрута"
                            };
                            result.fail("timeout", reason.into());
                            result
                        });
                        if spec.transport == "cf-worker" && result.telegram_dst.is_none() {
                            result.telegram_dst = spec.target_ip.map(|ip| SocketAddr::new(ip, 443));
                        }
                        result.is_media = Some(spec.is_media);
                        result.extended = matches!(phase, Phase::Extended);
                        let healthy = result.state == "healthy";
                        if healthy {
                            result.first_response_ms = Some(elapsed_ms(started));
                        }
                        if !result.extended {
                            feedback(spec, &result);
                        }

                        let mut report = report_lock.lock().unwrap();
                        report.data_centers[(dc - 1) as usize].routes.push(result);
                        update_report_state(&mut report);
                        progress(&report);
                        if healthy || Instant::now() >= deadline {
                            break;
                        }
                    }
                    let mut report = report_lock.lock().unwrap();
                    report.data_centers[(dc - 1) as usize].pending -= 1;
                    progress(&report);
                }
            })
            .await;
    }

    report.running = false;
    report.phase = None;
    progress(&report);
    report
}

fn update_report_state(report: &mut DiagnosticReport) {
    for center in &mut report.data_centers {
        center.state = dc_state(&center.routes);
    }
    report.state = if report.has_healthy_route() {
        "healthy"
    } else if report
        .data_centers
        .iter()
        .any(|center| matches!(center.state, "healthy" | "partial"))
    {
        "partial"
    } else if report
        .data_centers
        .iter()
        .all(|center| center.state == "unverified")
    {
        "unverified"
    } else {
        "unavailable"
    };
}

fn write_progress(path: &Path, report: &DiagnosticReport) -> std::io::Result<()> {
    let temporary = path.with_extension(format!("new.{}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&temporary)?;
    let result = serde_json::to_writer(file, report)
        .map_err(std::io::Error::other)
        .and_then(|()| std::fs::rename(&temporary, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn route_specs(runtime: &Runtime) -> Vec<TargetRoutes> {
    let fallback = default_dc_ips();
    let map = runtime.dc_map().current();
    let pool = runtime.cf_domain_pool();
    let configured = pool.manual_domains();
    let snapshot = pool.snapshot();
    let public: Vec<String> = snapshot
        .domains
        .iter()
        .filter(|zone| !configured.contains(zone))
        .take(8)
        .cloned()
        .collect();
    let mut targets = Vec::new();

    for is_media in [false, true] {
        for dc in 1..=5 {
            let dc_ip = |media| {
                map.as_ref()?
                    .endpoints
                    .iter()
                    .find(|endpoint| {
                        endpoint.id == dc
                            && endpoint.port == 443
                            && endpoint.media_only == media
                            && !endpoint.tcpo_only
                            && !endpoint.cdn
                            && endpoint.secret.is_none()
                    })
                    .map(|endpoint| endpoint.address)
            };
            let chat_ip = dc_ip(false).or_else(|| fallback.get(&dc)?.parse().ok());
            let media_ip = dc_ip(true);
            let target_ip = if is_media {
                media_ip.or(chat_ip)
            } else {
                chat_ip
            };
            let spec = |transport, domain, path: String, binary_subprotocol| RouteSpec {
                dc,
                transport,
                domain,
                target_ip,
                path,
                binary_subprotocol,
                is_media,
            };
            let worker = runtime
                .dc_map()
                .mtproto_destination(dc, is_media)
                .into_iter()
                .flat_map(|dst| {
                    runtime
                        .cf_worker_domains()
                        .iter()
                        .map(move |domain| RouteSpec {
                            target_ip: Some(dst.ip()),
                            ..spec(
                                "cf-worker",
                                Some(domain.clone()),
                                crate::ws_client::cf_worker_path(
                                    &dst.ip().to_string(),
                                    dc,
                                    is_media,
                                ),
                                false,
                            )
                        })
                })
                .collect();
            let cf = |zones: &[String]| {
                let mut routes = Vec::new();
                for zone in zones.iter().take(8) {
                    if is_media && runtime.cf_transport() != CfTransportMode::Plain {
                        routes.push(spec("cf-h2", Some(zone.clone()), "/api".into(), false));
                    }
                    for domain in cf_ws_domains(dc, std::slice::from_ref(zone), is_media) {
                        routes.push(spec("cf-proxy", Some(domain), "/apiws".into(), true));
                    }
                }
                routes
            };
            targets.push(TargetRoutes {
                dc,
                is_media,
                worker,
                proxy: cf(configured),
                public: cf(&public),
            });
        }
    }
    targets
}

async fn probe_route(runtime: &Runtime, spec: RouteSpec, deadline: Instant) -> RouteDiagnostic {
    let Some(domain) = spec.domain.clone() else {
        return RouteDiagnostic::unverified(spec.transport);
    };
    if route_requires_target_ip(&spec) && spec.target_ip.is_none() {
        return RouteDiagnostic::unverified(spec.transport);
    }
    if spec.transport == "cf-h2" {
        return probe_h2(runtime, &spec, &domain, deadline).await;
    }
    if spec.transport == "cf-worker"
        && spec.is_media
        && let Some(ip) = spec.target_ip
        && let Some(backup) = runtime
            .dc_map()
            .worker_media_fallback(spec.dc, SocketAddr::new(ip, 443))
    {
        let delay = deadline.saturating_duration_since(Instant::now()) / 3;
        let (winner, mut failures) = race_ws_candidates(
            vec![ip.to_string(), backup.to_string()],
            EDGE_HEDGE_DELAY.max(delay),
            |target| {
                let mut candidate = spec.clone();
                let domain = &domain;
                async move {
                    let ip = target.parse().expect("IP из карты DC");
                    candidate.target_ip = Some(ip);
                    candidate.path = crate::ws_client::cf_worker_path(&target, candidate.dc, true);
                    let mut result = probe_wss(runtime, &candidate, domain, deadline).await;
                    result.telegram_dst = Some(SocketAddr::new(ip, 443));
                    if result.mtproto_ms.is_some() {
                        Ok(result)
                    } else {
                        Err(result)
                    }
                }
            },
            |_| false,
        )
        .await;
        if let Some((_, mut result)) = winner {
            if result.telegram_dst.is_some_and(|dst| dst.ip() == backup) {
                result.reason = Some(format!(
                    "Ответ получен через резервный адрес того же DC. Основной адрес {ip}."
                ));
            }
            return result;
        }
        failures.sort_by_key(|(_, r)| r.telegram_dst.is_some_and(|dst| dst.ip() == ip));
        if let Some((_, mut result)) = failures.pop() {
            if let Some((other_ip, other)) = failures.pop()
                && let Some(reason) = other.reason
            {
                result
                    .reason
                    .get_or_insert_default()
                    .push_str(&format!(" · Telegram {other_ip}: {reason}"));
            }
            return result;
        }
    }
    probe_wss(runtime, &spec, &domain, deadline).await
}

fn route_requires_target_ip(spec: &RouteSpec) -> bool {
    spec.transport != "cf-proxy"
}

async fn probe_h2(
    runtime: &Runtime,
    spec: &RouteSpec,
    zone: &str,
    deadline: Instant,
) -> RouteDiagnostic {
    let mut result = RouteDiagnostic::empty("cf-h2", Some(format!("kws{}.{zone}", spec.dc)), None);
    result.wire = Some("h2/443");
    result.sni = Some(zone.to_owned());
    let deadline = deadline.min(Instant::now() + crate::cf_h2::MAX_SETUP_TIMEOUT);
    match crate::cf_h2::connect(runtime, spec.dc, zone, deadline).await {
        Ok(Some((client, latency))) => {
            result.selected_ip = Some(client.peer.ip());
            result.mtproto_ms = Some(latency.as_millis() as u64);
            result.state = "healthy";
            crate::cf_h2::clear_cooldown(spec.dc, zone);
        }
        Ok(None) => {
            result.state = "unverified";
            result.reason = Some("занят лимит HTTP/2".into());
        }
        Err(error) => {
            result.selected_ip = error.ip;
            result.http_status = error.http_status;
            result.fail(error.stage, error.reason);
        }
    }
    result
}

fn update_route(runtime: &Runtime, dc: u32, spec: &RouteSpec, result: &RouteDiagnostic) {
    let Some(ip) = result.telegram_dst.map(|dst| dst.ip()).or(spec.target_ip) else {
        return;
    };
    let ip = ip.to_string();
    let media = spec.is_media;
    let timeout = runtime.cf_fail_cooldown();
    let feedback = match (
        spec.transport,
        spec.domain.as_deref(),
        result.selected_ip,
        result.wire,
    ) {
        ("cf-worker", Some(host), Some(edge), Some(wire)) => {
            RouteFeedback::cf_worker(dc, media, &ip, host, timeout)
                .with_peer(host.to_owned(), SocketAddr::new(edge, wire_port(wire)))
        }
        ("cf-proxy", Some(host), Some(edge), Some(wire)) => {
            let Some(zone) = cf_pool_tls_name(host) else {
                return;
            };
            RouteFeedback::cf_proxy(
                dc,
                media,
                ip,
                zone.to_owned(),
                Arc::clone(runtime.cf_domain_pool()),
                timeout,
            )
            .with_peer(host.to_owned(), SocketAddr::new(edge, wire_port(wire)))
        }
        _ => return,
    };
    if let Some(latency_ms) = result.mtproto_ms {
        confirm_route(&feedback, Duration::from_millis(latency_ms));
    } else if result.failed_stage == Some("mtproto") {
        // Отказ отдельной пробы не отменяет уже подтверждённый маршрут через другой транспорт.
        reject_route(&feedback);
    }
}

fn wire_port(wire: &str) -> u16 {
    if wire == "ws/80" { 80 } else { 443 }
}

async fn probe_wss(
    runtime: &Runtime,
    spec: &RouteSpec,
    domain: &str,
    deadline: Instant,
) -> RouteDiagnostic {
    let mut result = RouteDiagnostic::empty(spec.transport, spec.domain.clone(), None);
    let (ips, dns_ms) = if !runtime.cf_ips().is_empty() {
        (runtime.cf_ips().to_vec(), None)
    } else {
        result.selected_ip = None;
        let started = std::time::Instant::now();
        match tokio::time::timeout(
            Duration::from_secs(3),
            crate::cf_proxy_doh::resolve_cf_ips(domain, runtime.outbound(), runtime.ca_bundle()),
        )
        .await
        {
            Ok(Ok(ips)) => (ips, Some(elapsed_ms(started))),
            Ok(Err(error)) => {
                result.fail("dns", error);
                return result;
            }
            Err(_) => {
                result.fail("dns", "истёк тайм-аут DNS".into());
                return result;
            }
        }
    };
    result.dns_ms = dns_ms;
    let candidates = ips
        .into_iter()
        .take(MAX_EDGE_ATTEMPTS)
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        result.fail("dns", "DNS не вернул пригодных IP-адресов".into());
        return result;
    }

    let mode = runtime.cf_transport();
    // Сохраняем измеренные ошибки, даже если следующая попытка исчерпает лимит маршрута.
    let errors = Mutex::new(Vec::new());
    let observed = &errors;
    let race = race_ws_candidates(
        candidates,
        EDGE_HEDGE_DELAY,
        |target| async move {
            probe_wss_edge(runtime.outbound(), &target, domain, spec, mode, observed).await
        },
        |_| false,
    );
    let winner = tokio::time::timeout_at(deadline, race)
        .await
        .ok()
        .and_then(|(winner, _)| winner);
    if let Some((selected_ip, (timing, mtproto_ms, use_tls))) = winner {
        result.selected_ip = selected_ip.parse().ok();
        result.set_wire(spec, domain, use_tls);
        result.tcp_ms = timing.tcp_ms;
        result.tls_ms = timing.tls_ms;
        result.websocket_ms = timing.websocket_ms;
        result.mtproto_ms = Some(mtproto_ms);
        result.state = "healthy";
        return result;
    }
    result.set_wire_failures(spec, domain, errors.into_inner().unwrap());
    result
}

struct WireFailure {
    ip: String,
    tls: bool,
    error: WsProbeError,
}

async fn probe_wss_edge(
    outbound: &crate::outbound::OutboundConnector,
    ip: &str,
    domain: &str,
    spec: &RouteSpec,
    mode: CfTransportMode,
    errors: &Mutex<Vec<WireFailure>>,
) -> Result<(WsProbeTiming, u64, bool), ()> {
    let modes = match mode {
        CfTransportMode::Auto if spec.transport == "cf-worker" => {
            vec!["wss".to_owned(), "ws".to_owned()]
        }
        CfTransportMode::Auto => vec!["ws".to_owned(), "wss".to_owned()],
        CfTransportMode::Plain => vec!["ws".to_owned()],
        CfTransportMode::Tls => vec!["wss".to_owned()],
    };
    let (winner, _) = race_ws_candidates(
        modes,
        EDGE_HEDGE_DELAY,
        |wire| async move {
            let use_tls = wire == "wss";
            probe_wss_edge_mode(outbound, ip, domain, spec, use_tls)
                .await
                .map(|(timing, elapsed)| (timing, elapsed, use_tls))
                .map_err(|error| {
                    errors.lock().unwrap().push(WireFailure {
                        ip: ip.to_owned(),
                        tls: use_tls,
                        error,
                    })
                })
        },
        |_| false,
    )
    .await;
    winner.map(|(_, result)| result).ok_or(())
}

fn wire_label(use_tls: bool) -> &'static str {
    if use_tls { "wss/443" } else { "ws/80" }
}

fn probe_stage(error: &WsProbeError) -> u8 {
    match error.phase {
        "mtproto" => 5,
        "websocket" if error.http_status.is_some() => 4,
        "websocket" => 3,
        "tls" => 2,
        "tcp" => 1,
        _ => 0,
    }
}

async fn probe_wss_edge_mode(
    outbound: &crate::outbound::OutboundConnector,
    ip: &str,
    domain: &str,
    spec: &RouteSpec,
    use_tls: bool,
) -> Result<(WsProbeTiming, u64), WsProbeError> {
    let (ws, timing) = if use_tls {
        connect_probe_ws(
            ip,
            domain,
            &spec.path,
            spec.binary_subprotocol,
            spec.upgrade_timeout(),
            outbound,
        )
        .await?
    } else {
        connect_probe_plain_ws(
            ip,
            domain,
            &spec.path,
            spec.binary_subprotocol,
            spec.upgrade_timeout(),
            outbound,
        )
        .await?
    };
    probe_mtproto(ws, spec.binary_subprotocol, timing).await
}

async fn probe_mtproto(
    ws: crate::ws_client::TgWsStream,
    framed: bool,
    timing: WsProbeTiming,
) -> Result<(WsProbeTiming, u64), WsProbeError> {
    let mut stream = start_ws_byte_stream(ws, framed);
    let started = std::time::Instant::now();
    match tokio::time::timeout(MTPROTO_TIMEOUT, probe_res_pq(&mut stream)).await {
        Ok(Ok(_)) => Ok((timing, elapsed_ms(started))),
        Ok(Err(reason)) => Err(WsProbeError {
            phase: "mtproto",
            reason,
            http_status: None,
            timing,
        }),
        Err(_) => Err(WsProbeError {
            phase: "mtproto",
            reason: "истёк тайм-аут req_pq_multi/resPQ".into(),
            http_status: None,
            timing,
        }),
    }
}

impl RouteDiagnostic {
    fn empty(transport: &'static str, domain: Option<String>, ip: Option<IpAddr>) -> Self {
        Self {
            transport,
            domain,
            selected_ip: ip,
            telegram_dst: None,
            state: "unavailable",
            failed_stage: None,
            http_status: None,
            reason: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            websocket_ms: None,
            mtproto_ms: None,
            first_response_ms: None,
            extended: false,
            is_media: None,
            wire: None,
            sni: None,
        }
    }

    fn unverified(transport: &'static str) -> Self {
        let mut result = Self::empty(transport, None, None);
        result.state = "unverified";
        result
    }

    fn fail(&mut self, stage: &'static str, reason: String) {
        self.failed_stage = Some(stage);
        self.state = route_failure_state(stage, &reason);
        self.reason = Some(reason);
    }

    fn set_wire(&mut self, spec: &RouteSpec, domain: &str, use_tls: bool) {
        self.wire = Some(wire_label(use_tls));
        if use_tls {
            self.sni = Some(if spec.transport == "cf-proxy" {
                cf_pool_tls_name(domain).unwrap_or(domain).to_owned()
            } else {
                domain.to_owned()
            });
        }
    }

    fn set_wire_failures(&mut self, spec: &RouteSpec, domain: &str, mut errors: Vec<WireFailure>) {
        errors.sort_by_key(|failure| probe_stage(&failure.error));
        let Some(primary) = errors.pop() else {
            self.selected_ip = None;
            self.fail("timeout", "истёк лимит времени проверки маршрута".into());
            return;
        };
        self.selected_ip = primary.ip.parse().ok();
        self.set_wire(spec, domain, primary.tls);
        self.apply_ws_error(primary.error);
        if let Some(other) = errors
            .iter()
            .rev()
            .find(|f| f.ip == primary.ip && f.tls != primary.tls)
            && let Some(reason) = &mut self.reason
        {
            reason.push_str(&format!(
                " · {} ({}): {}",
                wire_label(other.tls),
                other.error.phase,
                other.error.reason
            ));
        }
    }

    fn apply_ws_error(&mut self, error: WsProbeError) {
        self.dns_ms = self.dns_ms.or(error.timing.dns_ms);
        self.tcp_ms = error.timing.tcp_ms;
        self.tls_ms = error.timing.tls_ms;
        self.websocket_ms = error.timing.websocket_ms;
        self.http_status = error.http_status;
        self.fail(error.phase, error.reason);
    }
}

fn route_failure_state(stage: &str, reason: &str) -> &'static str {
    if stage == "dns" {
        return "unavailable";
    }
    if stage == "websocket" && (reason.contains("HTTP 403") || reason.contains("HTTP 451")) {
        return "blocked";
    }
    "unavailable"
}

fn confirmed(routes: &[RouteDiagnostic], is_media: bool) -> bool {
    routes.iter().any(|route| {
        !route.extended
            && route.state == "healthy"
            && route.is_media.is_none_or(|media| media == is_media)
    })
}

fn no_pending(pending: &usize) -> bool {
    *pending == 0
}

fn dc_state(routes: &[RouteDiagnostic]) -> &'static str {
    match (confirmed(routes, false), confirmed(routes, true)) {
        (true, true) => "healthy",
        (true, false) | (false, true) => "partial",
        _ => {
            let primary = routes.iter().filter(|route| !route.extended);
            if primary.clone().all(|route| route.state == "unverified") {
                "unverified"
            } else if primary.clone().any(|route| route.state == "blocked") {
                "blocked"
            } else {
                "unavailable"
            }
        }
    }
}

fn elapsed_ms(started: std::time::Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{
        RouteDiagnostic, RouteSpec, dc_state, route_failure_state, route_requires_target_ip,
    };

    fn targets(public: bool) -> Vec<super::TargetRoutes> {
        let runtime = super::Runtime::new(crate::outbound::OutboundConnector::direct())
            .with_cf_worker_domains(vec!["worker.example".into(), "unused.example".into()])
            .with_cf_domain_pool(vec!["proxy.example".into()], public, Default::default())
            .with_cf_transport(super::CfTransportMode::Plain);
        super::route_specs(&runtime)
    }

    fn simulated_result(spec: &RouteSpec, healthy: bool) -> RouteDiagnostic {
        let mut result = RouteDiagnostic::empty(spec.transport, spec.domain.clone(), None);
        if healthy {
            result.state = "healthy";
            result.mtproto_ms = Some(1);
        } else {
            result.fail("websocket", "HTTP 403".into());
        }
        result
    }

    #[tokio::test]
    async fn подтверждённый_worker_пропускает_публичный_резерв_и_следующий_worker() {
        let report = super::check_routes(
            &targets(true),
            false,
            |spec, _| async move {
                let domain = spec.domain.as_deref().unwrap();
                match spec.transport {
                    "cf-worker" => {
                        assert_eq!(domain, "worker.example");
                        simulated_result(&spec, true)
                    }
                    "cf-proxy" => {
                        assert!(domain.ends_with(".proxy.example"));
                        simulated_result(&spec, false)
                    }
                    transport => panic!("лишняя проверка {transport}"),
                }
            },
            |_, _| {},
            |report| {
                if report.phase == Some("proxy") {
                    assert!(report.data_centers.iter().all(|dc| dc.state == "healthy"));
                    assert!(report.running);
                }
            },
        )
        .await;
        assert_eq!(report.state, "healthy");
    }

    #[tokio::test]
    async fn only_cloudflare_routes_are_checked_even_after_all_failures() {
        let report = super::check_routes(
            &targets(false),
            false,
            |spec, _| async move {
                let healthy = match spec.transport {
                    "cf-worker" => spec.dc <= 2,
                    "cf-proxy" if spec.domain.as_deref().unwrap().ends_with(".proxy.example") => {
                        spec.dc == 2 || spec.dc == 3
                    }
                    other => panic!("unexpected route {other}"),
                };
                simulated_result(&spec, healthy)
            },
            |_, _| {},
            |_| {},
        )
        .await;
        assert_eq!(report.state, "partial");
        assert_eq!(
            report
                .data_centers
                .iter()
                .map(|dc| dc.state)
                .collect::<Vec<_>>(),
            ["healthy", "healthy", "healthy", "blocked", "blocked"]
        );
        let dc2 = &report.data_centers[1];
        assert!(
            dc2.routes
                .iter()
                .any(|r| r.transport == "cf-worker" && r.state == "healthy")
        );
        assert!(
            dc2.routes
                .iter()
                .any(|r| r.transport == "cf-proxy" && r.state == "healthy")
        );
        assert!(report.data_centers.iter().all(|dc| {
            dc.routes
                .iter()
                .all(|r| matches!(r.transport, "cf-worker" | "cf-proxy" | "cf-h2"))
        }));
    }

    #[tokio::test]
    async fn все_маршруты_недоступны() {
        let report = super::check_routes(
            &targets(false),
            false,
            |spec, _| async move { simulated_result(&spec, false) },
            |_, _| {},
            |_| {},
        )
        .await;
        assert_eq!(report.state, "unavailable");
        assert!(!report.has_healthy_route());
        assert!(
            report
                .data_centers
                .iter()
                .all(|dc| dc.state == "blocked" && dc.pending == 0)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn таймаут_расширения_отменяет_пробы_и_оставляет_результат_worker() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Pending<'a>(&'a AtomicUsize);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let cancelled = AtomicUsize::new(0);
        let started = tokio::time::Instant::now();
        let report = super::check_routes(
            &targets(true),
            true,
            |spec, _| {
                let cancelled = &cancelled;
                async move {
                    if spec.transport == "cf-proxy"
                        && !spec.domain.as_deref().unwrap().ends_with(".proxy.example")
                    {
                        let _pending = Pending(cancelled);
                        std::future::pending::<()>().await;
                    }
                    simulated_result(&spec, spec.transport == "cf-worker")
                }
            },
            |_, route| assert!(!route.extended),
            |report| {
                if report.phase == Some("extended") {
                    assert!(report.has_healthy_route());
                    assert!(report.running);
                }
            },
        )
        .await;
        assert_eq!(report.state, "healthy");
        assert!(!report.running);
        assert_eq!(cancelled.load(Ordering::Relaxed), 20);
        assert!(started.elapsed() <= 4 * super::DC_PHASE_TIMEOUT);
        assert!(report.data_centers.iter().all(|dc| {
            dc.routes
                .iter()
                .any(|r| r.extended && r.failed_stage == Some("timeout"))
                && dc.pending == 0
        }));
    }

    #[test]
    fn cold_worker_probe_uses_dc3_media_endpoint() {
        let routes = targets(false);
        let media = &routes
            .iter()
            .find(|r| r.dc == 3 && r.is_media)
            .unwrap()
            .worker[0];
        let chat = &routes
            .iter()
            .find(|r| r.dc == 3 && !r.is_media)
            .unwrap()
            .worker[0];
        assert_eq!(media.path, "/apiws?dst=149.154.175.102&dc=3&media=1");
        assert_eq!(chat.path, "/apiws?dst=149.154.175.100&dc=3&media=0");
    }

    #[tokio::test(start_paused = true)]
    async fn worker_allows_delayed_upgrade_and_mtproto_within_phase_deadline() {
        let mut lanes = targets(false);
        lanes.truncate(1);
        let lane = &mut lanes[0];
        lane.worker.truncate(1);
        lane.proxy.clear();
        let report = super::check_routes(
            &lanes,
            false,
            |spec, _| async move {
                // Worker открывает TCP за 4,5 с, затем через 2,8 с приходит resPQ.
                tokio::time::timeout(
                    spec.upgrade_timeout(),
                    tokio::time::sleep(std::time::Duration::from_millis(4500)),
                )
                .await
                .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(2800)).await;
                simulated_result(&spec, true)
            },
            |_, _| {},
            |_| {},
        )
        .await;
        let route = &report.data_centers[0].routes[0];
        assert_eq!(route.state, "healthy");
        let ip = lanes[0].worker[0].target_ip.unwrap();
        assert_eq!(route.telegram_dst, Some(std::net::SocketAddr::new(ip, 443)));
    }

    #[test]
    fn auto_keeps_both_wire_failures_on_the_selected_edge() {
        let lanes = targets(false);
        let spec = &lanes[0].worker[0];
        let failure = |ip: &str, tls, phase, status, reason: &str| super::WireFailure {
            ip: ip.to_owned(),
            tls,
            error: super::WsProbeError {
                phase,
                reason: reason.into(),
                http_status: status,
                timing: Default::default(),
            },
        };
        let mut result = RouteDiagnostic::empty("cf-worker", None, None);
        result.set_wire_failures(
            spec,
            "worker.example",
            vec![
                failure("127.0.0.1", true, "tls", None, "TLS alert"),
                failure("127.0.0.2", true, "websocket", Some(403), "HTTP 403"),
                failure("127.0.0.1", false, "websocket", Some(504), "HTTP 504"),
            ],
        );
        assert_eq!(result.selected_ip.unwrap().to_string(), "127.0.0.1");
        assert_eq!(result.wire, Some("ws/80"));
        assert_eq!(result.http_status, Some(504));
        assert_eq!(result.state, "unavailable");
        assert_eq!(
            result.reason.as_deref(),
            Some("HTTP 504 · wss/443 (tls): TLS alert")
        );
    }

    #[test]
    fn только_res_pq_может_пометить_dc_работающим() {
        let mut route = RouteDiagnostic::empty("cf-proxy", Some("kws1.proxy.example".into()), None);
        assert_eq!(route.state, "unavailable");
        route.state = "healthy";
        assert_eq!(dc_state(&[route]), "healthy");
    }

    #[tokio::test]
    async fn только_свои_запрещает_публичные_пробы_даже_в_расширенной_проверке() {
        let report = super::check_routes(
            &targets(false),
            true,
            |spec, _| async move {
                match spec.transport {
                    "cf-worker" => simulated_result(&spec, true),
                    "cf-proxy" => {
                        assert!(spec.domain.as_deref().unwrap().ends_with(".proxy.example"));
                        simulated_result(&spec, false)
                    }
                    transport => panic!("незапрошенный транспорт {transport}"),
                }
            },
            |_, _| {},
            |_| {},
        )
        .await;
        assert!(report.has_healthy_route());
        assert!(report.data_centers.iter().all(|dc| {
            dc.routes
                .iter()
                .any(|route| route.transport == "cf-proxy" && route.state == "blocked")
                && dc.routes.iter().all(|route| !route.extended)
        }));
    }

    #[test]
    fn различает_непроверенный_недоступный_и_явно_заблокированный_маршрут() {
        assert_eq!(route_failure_state("dns", "NXDOMAIN"), "unavailable");
        assert_eq!(
            route_failure_state("websocket", "сервер ответил HTTP 403"),
            "blocked"
        );
        assert_eq!(
            dc_state(&[RouteDiagnostic::unverified("cf-worker")]),
            "unverified"
        );
    }

    #[test]
    fn cf_proxy_route_resolves_its_own_edge_without_a_dc_ip_hint() {
        let route = RouteSpec {
            dc: 1,
            transport: "cf-proxy",
            domain: Some("kws1.cf.example".into()),
            target_ip: None,
            path: "/apiws".into(),
            binary_subprotocol: true,
            is_media: false,
        };
        assert!(!route_requires_target_ip(&route));
        let worker = RouteSpec {
            dc: 1,
            transport: "cf-worker",
            domain: Some("worker.example".into()),
            target_ip: None,
            path: "/telegram".into(),
            binary_subprotocol: false,
            is_media: false,
        };
        assert!(route_requires_target_ip(&worker));
    }

    #[tokio::test]
    async fn http_101_worker_без_mtproto_завершается_таймаутом() {
        use futures_util::StreamExt;
        use tokio::net::{TcpListener, TcpStream};
        use tokio_tungstenite::MaybeTlsStream;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            assert!(ws.next().await.unwrap().unwrap().is_binary());
            assert!(ws.next().await.unwrap().unwrap().is_binary());
            std::future::pending::<()>().await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (ws, response) = tokio_tungstenite::client_async(
            "ws://worker.example/apiws?dst=149.154.167.51",
            MaybeTlsStream::Plain(tcp),
        )
        .await
        .unwrap();
        assert_eq!(response.status().as_u16(), 101);
        let error = super::probe_mtproto(
            ws,
            false,
            super::WsProbeTiming {
                websocket_ms: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.phase, "mtproto");
        assert_eq!(error.timing.websocket_ms, Some(1));
        assert!(error.reason.contains("тайм-аут"));
        server.abort();
    }

    #[test]
    fn чат_и_медиа_подтверждаются_отдельно() {
        let mut chat = RouteDiagnostic::empty("cf-proxy", None, None);
        chat.is_media = Some(false);
        chat.state = "healthy";
        let mut media = chat.clone();
        media.is_media = Some(true);
        assert_ne!(dc_state(std::slice::from_ref(&chat)), "healthy");
        assert_eq!(dc_state(&[chat, media]), "healthy");
    }
}

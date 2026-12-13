//! R2O's router policy and service lifecycle around the upstream Telegram engine.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use ring::rand::{SecureRandom, SystemRandom};
use tg_ws_proxy_rs::router::{
    BridgeEnd, InterceptedRoute, MediaBridge, MediaClient, RouteRequest, RouterPolicy,
    RouterUpstream, WorkerPort, WsObserver,
};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::warn;
use zeroize::Zeroizing;

use crate::config::{CfTransportMode, Config};
use crate::crypto::ProtoTag;
use crate::response_observer::MtprotoResponseObserver;
use crate::routing::{self, RouteFeedback, Upstream, WsFraming};
use crate::runtime::Runtime;
use crate::server::RunError;
use crate::stats::{ConnectionGuard, ConnectionTelemetry, WssConnectionGuard};
use crate::{transparent, transparent_proxy};

struct Policy {
    config: Arc<Config>,
    runtime: Arc<Runtime>,
    interception_ip: Option<IpAddr>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("R2O REDIRECT and dcOption policy")
    }
}

impl RouterPolicy for Policy {
    fn interception_ip(&self) -> Option<IpAddr> {
        self.interception_ip
    }

    fn original_destination(&self, stream: &TcpStream) -> Option<SocketAddr> {
        let address = transparent::original_destination(stream).ok()?;
        let address = SocketAddr::new(address.ip().to_canonical(), address.port());
        if address.port() == self.config.port {
            return None;
        }
        let in_policy = transparent::destination_allowed(
            address,
            &self.config.transparent_ports,
            &self.config.transparent_cidrs,
        );
        let ports = &self.config.transparent_ports;
        (in_policy
            || (address.port() == 5222
                && transparent::supports_destination_port(address.port(), ports)
                && !transparent::is_self_dial_destination(address)
                && self.runtime.dc_map().has_exact_endpoint(address)))
        .then_some(address)
    }

    fn intercepted_route(
        &self,
        destination: SocketAddr,
        header: &mut [u8; 64],
    ) -> Option<InterceptedRoute> {
        let map = self.runtime.dc_map();
        let secrets = map.handshake_secrets_for(destination.ip(), destination.port());
        // Some iOS builds put the plain Abridged marker in the random prefix.
        // Byte zero is outside both AES keys/IVs. Keep every other prefix check.
        let abridged_prefix = destination.port() != 80 && header[0] == 0xef;
        if abridged_prefix {
            header[0] = 0;
        }
        let reject = |reason| {
            let guard = self.runtime.stats().connection_started();
            guard.telemetry().reject_destination(destination, reason);
            None
        };
        let Some(init) = transparent::parse_client_init_with_secrets(header, &secrets) else {
            return reject("invalid_handshake");
        };
        let (dc, is_media, worker_port) = match transparent_proxy::resolve_intercept(
            map,
            &self.config,
            destination,
            &init,
            abridged_prefix,
        ) {
            Ok(route) => route,
            Err(reason) => return reject(reason),
        };
        let dc = i16::try_from(dc).ok()?;
        let dc_idx = if is_media { -dc } else { dc };
        let proto = match init.proto {
            ProtoTag::Abridged => tg_ws_proxy_rs::crypto::ProtoTag::Abridged,
            ProtoTag::Intermediate => tg_ws_proxy_rs::crypto::ProtoTag::Intermediate,
            ProtoTag::PaddedIntermediate => tg_ws_proxy_rs::crypto::ProtoTag::PaddedIntermediate,
        };
        let secret = if init.used_official_secret {
            Some(
                secrets
                    .into_iter()
                    .find(|key| crate::crypto::parse_handshake(header, key).is_some())?,
            )
        } else {
            None
        };
        Some(InterceptedRoute::Tunnel {
            dc_idx,
            proto,
            worker_port,
            secret,
        })
    }

    fn dc_destination(&self, dc: u32, media: bool) -> Option<SocketAddr> {
        let destination = self.runtime.dc_map().mtproto_destination(dc, media);
        if destination.is_none() {
            let guard = self.runtime.stats().connection_started();
            let telemetry = guard.telemetry();
            telemetry.set_dc(dc, media);
            telemetry.finish("dc_unavailable", None);
        }
        destination
    }

    fn select_upstream(&self, request: RouteRequest) -> BoxFuture<'_, Option<RouterUpstream>> {
        Box::pin(async move {
            let RouteRequest {
                peer,
                destination,
                dc,
                media,
                intercepted,
                worker_port,
            } = request;
            let guard = self.runtime.stats().connection_started();
            let telemetry = guard.telemetry();
            telemetry.set_dc(dc, media);
            telemetry.set_stage("routing");
            let mut route = routing::Route::new(
                peer,
                &self.config,
                &self.runtime,
                dc,
                media,
                Some(telemetry.clone()),
            );
            if media
                && worker_port == WorkerPort::Standard
                && !self.config.cf_worker_domains().is_empty()
            {
                route.worker_media_fallback =
                    self.runtime.dc_map().worker_media_fallback(dc, destination);
            }
            let selected = route.connect(destination, worker_port, intercepted).await?;
            Some(match selected {
                Upstream::Ws {
                    ws,
                    framing,
                    route_type,
                    feedback,
                } => {
                    let (branch, transport) = match route_type {
                        "WSS через Cloudflare Worker" => ("fallback", "cloudflare_worker"),
                        _ => ("fallback", "cloudflare_proxy"),
                    };
                    telemetry.select_transport(branch, transport);
                    let worker = feedback.edge().and_then(|(host, _)| {
                        if transport != "cloudflare_worker" {
                            return None;
                        }
                        self.config
                            .cf_worker_domains()
                            .iter()
                            .position(|v| v == host)
                            .and_then(|i| u16::try_from(i + 1).ok())
                    });
                    telemetry.set_ws_route(worker, feedback.ray_id);
                    if let Some((host, edge)) = feedback.edge() {
                        telemetry.set_upstream(
                            Some(host),
                            edge.ip(),
                            if edge.port() == 80 {
                                "ws/80"
                            } else {
                                "wss/443"
                            },
                        );
                    }
                    tracing::debug!(ingress = if intercepted { "redirect" } else { "mtproto" },
                        dc, media, %destination, transport, edge = ?feedback.edge(),
                        "выбран маршрут Telegram");
                    RouterUpstream::Ws {
                        stream: *ws,
                        packet_framing: framing == WsFraming::Packets,
                        observer: Arc::new(WssFeedback {
                            feedback,
                            telemetry,
                            _guard: guard,
                            _wss: self.runtime.stats().wss_connection(),
                            pending: Mutex::new(WssResponse::default()),
                            request: Notify::new(),
                            watch_media: media
                                || dc == 0
                                || (intercepted
                                    && transparent_proxy::dc_candidate_for_unmapped(destination)
                                        == Some(dc)),
                        }),
                    }
                }
                Upstream::H2 {
                    client,
                    zone,
                    route,
                } => {
                    telemetry.select_transport("fallback", "cloudflare_h2");
                    telemetry.set_observer("watching");
                    telemetry.set_upstream(Some(&client.host), client.peer.ip(), "h2/443");
                    RouterUpstream::Media(Box::new(RouterMedia {
                        client,
                        zone,
                        route,
                        telemetry,
                        _guard: guard,
                        runtime: Arc::clone(&self.runtime),
                    }))
                }
            })
        })
    }
}

fn bridge_end_label(reason: BridgeEnd) -> &'static str {
    match reason {
        BridgeEnd::ClientClosed => "client_closed",
        BridgeEnd::ClientReadError => "client_read_error",
        BridgeEnd::ClientWriteError => "client_write_error",
        BridgeEnd::UpstreamClosed => "upstream_closed",
        BridgeEnd::UpstreamEof | BridgeEnd::UpstreamReadError => "upstream_read_error",
        BridgeEnd::UpstreamSendError => "upstream_send_error",
        BridgeEnd::Stalled => "stalled",
        BridgeEnd::TaskFailed => "task_failed",
    }
}

fn local_proto(proto: tg_ws_proxy_rs::crypto::ProtoTag) -> ProtoTag {
    match proto {
        tg_ws_proxy_rs::crypto::ProtoTag::Abridged => ProtoTag::Abridged,
        tg_ws_proxy_rs::crypto::ProtoTag::Intermediate => ProtoTag::Intermediate,
        tg_ws_proxy_rs::crypto::ProtoTag::PaddedIntermediate => ProtoTag::PaddedIntermediate,
    }
}

// Observed idle EOFs at ~92 s and ~125 s. Only classify an existing EOF,
// never close a connection or move a reply deadline at this threshold.
const WSS_IDLE_EOF: Duration = Duration::from_secs(90);

#[derive(Default)]
struct WssResponse {
    observer: Option<MtprotoResponseObserver>,
    progress_only: bool,
    awaiting_reply: bool,
    first_sent: Option<Instant>,
    pending_since: Option<Instant>,
    idle_since: Option<Instant>,
    confirmed: bool,
}

struct WssFeedback {
    feedback: RouteFeedback,
    telemetry: ConnectionTelemetry,
    pending: Mutex<WssResponse>,
    request: Notify,
    watch_media: bool,
    _guard: ConnectionGuard,
    _wss: WssConnectionGuard,
}

impl WsObserver for WssFeedback {
    fn start(
        &self,
        proto: tg_ws_proxy_rs::crypto::ProtoTag,
        reply_cipher: Option<crate::crypto::AesCtr256>,
    ) {
        let proto = local_proto(proto);
        self.pending.lock().expect("MTProto response lock").observer =
            Some(MtprotoResponseObserver::with_cipher(reply_cipher, proto));
    }

    fn upload(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut state = self.pending.lock().expect("MTProto response lock");
        state.idle_since = None;
        state.awaiting_reply = true;
        if state.pending_since.is_none() && (!state.confirmed || self.watch_media) {
            let now = Instant::now();
            state.first_sent.get_or_insert(now);
            state.pending_since = Some(now);
            self.request.notify_one();
        }
    }

    fn sent(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.telemetry.record_client_bytes(bytes as u64);
        let mut state = self.pending.lock().expect("MTProto response lock");
        state.idle_since = None;
        // Only a completed write is progress. Repeated attempts alone cannot defer the timer.
        if state.progress_only
            && let Some(last) = &mut state.pending_since
        {
            *last = Instant::now();
        }
    }

    fn socket_error(&self, error: &io::Error) {
        self.telemetry.socket_error(error);
    }

    fn close_code(&self, code: u16) {
        self.telemetry.ws_close_code(code);
    }

    fn download(&self, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        self.telemetry.record_upstream_bytes(payload.len() as u64);
        let mut state = self.pending.lock().expect("MTProto response lock");
        let now = Instant::now();
        state.idle_since = None;
        // The observer is optional. Losing packet boundaries must not freeze
        // an outstanding deadline or manufacture a successful MTProto reply.
        if let Some(last) = &mut state.pending_since {
            *last = now;
        }
        let Some(observer) = &mut state.observer else {
            // On regular DCs parsing stops after the first complete reply.
            if state.confirmed && !state.progress_only {
                state.idle_since = Some(now);
            }
            return;
        };
        let Ok(complete) = observer.observe(payload) else {
            state.observer = None;
            state.progress_only = true;
            self.telemetry.set_observer("progress_only");
            return;
        };
        let partial = observer.packet_pending();
        let Some(started) = state.first_sent else {
            return;
        };
        if complete && !state.confirmed {
            let latency = started.elapsed();
            state.confirmed = true;
            self.telemetry.set_observer("confirmed");
            self.telemetry.mark_mtproto_response(latency);
            routing::record_mtproto_response_with_client_latency(
                &self.feedback,
                latency,
                self.telemetry.client_elapsed_us(),
            );
            if !self.watch_media {
                state.observer = None;
            }
        }
        if complete {
            state.awaiting_reply = false;
        }
        // An unsolicited split ACK stops being partial on its last byte.
        // An ACK for an outstanding request must still wait for the full reply.
        if state.confirmed && (!self.watch_media || (!state.awaiting_reply && !partial)) {
            state.pending_since = None;
            if !partial {
                state.idle_since = Some(now);
            }
        } else if partial && state.pending_since.is_none() {
            state.pending_since = Some(now);
            self.request.notify_one();
        }
    }

    fn client_write_resumed(&self) {
        let mut state = self.pending.lock().expect("MTProto response lock");
        if let Some(last) = &mut state.idle_since {
            *last = Instant::now();
        }
        if let Some(last) = &mut state.pending_since {
            *last = Instant::now();
        }
    }

    fn finished(&self, reason: BridgeEnd) {
        let state = self.pending.lock().expect("MTProto response lock");
        if reason == BridgeEnd::UpstreamEof
            && state
                .idle_since
                .is_some_and(|last| last.elapsed() >= WSS_IDLE_EOF)
        {
            self.telemetry.finish("upstream_idle_eof", None);
            return;
        }
        let timeout = (reason == BridgeEnd::Stalled).then_some(if state.progress_only {
            "no_byte_progress"
        } else if state.confirmed {
            "media_response"
        } else {
            "first_response"
        });
        self.telemetry.finish(bridge_end_label(reason), timeout);
        let (stage, message) = match reason {
            BridgeEnd::Stalled if state.progress_only => ("ws_idle", "нет передачи данных WSS"),
            BridgeEnd::Stalled if state.confirmed => ("media_stall", "загрузка медиа остановилась"),
            BridgeEnd::Stalled => ("mtproto_timeout", "истекло ожидание первого ответа MTProto"),
            BridgeEnd::UpstreamClosed if state.pending_since.is_some() => {
                ("mtproto_upstream_error", "WSS закрыт до полного ответа")
            }
            BridgeEnd::UpstreamEof | BridgeEnd::UpstreamReadError => {
                ("mtproto_upstream_error", "ошибка чтения WSS")
            }
            BridgeEnd::UpstreamSendError => ("mtproto_upstream_error", "ошибка отправки WSS"),
            _ => return,
        };
        drop(state);
        routing::record_mtproto_failure(&self.feedback, message);
        self.telemetry.set_stage(stage);
    }

    fn wait_for_stall(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            loop {
                let deadline = {
                    let state = self.pending.lock().expect("MTProto response lock");
                    state.pending_since.map(|last| {
                        last + if state.confirmed {
                            crate::bridge::MEDIA_RESPONSE_TIMEOUT
                        } else {
                            crate::bridge::FIRST_RESPONSE_TIMEOUT
                        }
                    })
                };
                match deadline {
                    Some(end) if end <= Instant::now() => return,
                    Some(end) => tokio::time::sleep_until(end).await,
                    None => self.request.notified().await,
                }
            }
        })
    }
}

struct RouterMedia {
    client: Box<crate::cf_h2::MediaClient>,
    zone: String,
    route: crate::cf_h2::LiveRoute,
    telemetry: ConnectionTelemetry,
    runtime: Arc<Runtime>,
    _guard: ConnectionGuard,
}

impl MediaBridge for RouterMedia {
    fn relay(self: Box<Self>, client: MediaClient) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let Self {
                client: upstream,
                zone,
                mut route,
                telemetry,
                runtime,
                _guard,
            } = *self;
            if let Err(error) = upstream
                .relay_with_ciphers(
                    (client.reader, client.writer),
                    (client.decrypt, client.encrypt),
                    local_proto(client.proto),
                    &mut route,
                    &telemetry,
                )
                .await
            {
                telemetry.finish(error.stage, error.timeout);
                if error.is_upstream_failure() {
                    route.failed(&zone);
                    runtime.stats().record_mtproto_failure(error.stage);
                    if error.http_status == Some(429) {
                        runtime.cf_domain_pool().mark_rate_limited(&zone);
                    }
                    telemetry.set_stage("mtproto_upstream_error");
                }
                warn!(
                    "Telegram HTTP/2 через {zone}: {}: {}",
                    error.stage, error.reason
                );
            }
        })
    }
}

fn load_or_create_secret(path: &Path) -> io::Result<Zeroizing<[u8; 16]>> {
    use r2o_core::telegram_mtproto::read_secret;

    match read_secret(path) {
        Ok(secret) => return Ok(Zeroizing::new(secret)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut secret = Zeroizing::new([0; 16]);
    SystemRandom::new()
        .fill(&mut secret[..])
        .map_err(|_| io::Error::other("не удалось сгенерировать секрет Telegram"))?;
    match crate::identity::save_no_replace(path, parent, &secret[..]) {
        Ok(()) => Ok(secret),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            read_secret(path).map(Zeroizing::new)
        }
        Err(error) => Err(error),
    }
}

pub(crate) async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), RunError> {
    let interception_ip = if config.no_transparent {
        None
    } else {
        match config.host.as_deref() {
            None | Some("::") => None,
            Some(host) => Some(
                host.parse::<IpAddr>()
                    .map_err(|_| RunError::InvalidListenAddress(host.to_owned()))?,
            ),
        }
    };
    if let Some(path) = config.ca_bundle.as_deref() {
        crate::cf_proxy_doh::validate_doh_ca_bundle(path).map_err(RunError::CaBundle)?;
    }
    let runtime = Arc::new(
        Runtime::new(config.outbound_connector())
            .with_dc_map_path(config.dc_map_path.clone())
            .with_configured_cf_pool(&config)
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_worker_domains(config.cf_worker_domains.clone())
            .with_cf_transport(config.cf_transport)
            .with_cf_fail_cooldown(Duration::from_secs(config.cf_fail_cooldown))
            .with_ca_bundle(config.ca_bundle.clone()),
    );
    let fd_limit = crate::limits::soft_nofile_limit();
    let memory_budget_bytes = crate::limits::proxy_memory_budget();
    let configured_max = config
        .max_connections
        .unwrap_or(crate::limits::R2O_CONFIGURED_MAX_CONNECTIONS);
    let reserve = crate::limits::connection_reserve_bytes();
    let max = crate::limits::auto_max_connections(
        fd_limit,
        memory_budget_bytes,
        reserve.saturating_add(crate::limits::WS_RX_INITIAL),
        0,
        configured_max,
    );
    if max == 0 {
        return Err(RunError::ResourceLimits {
            fd_limit,
            memory_budget_bytes,
            configured_max,
        });
    }
    runtime.stats().set_max_connections(max);
    runtime
        .stats()
        .set_memory_budget(Arc::new(crate::memory_budget::MemoryBudget::new(
            memory_budget_bytes.saturating_sub(max.saturating_mul(reserve)),
        )));
    if let Some(snapshot) = runtime.dc_map().current() {
        runtime
            .stats()
            .set_dc_map(snapshot.config_date as u64, snapshot.fetched_at);
    }
    runtime
        .stats()
        .set_configured_workers(config.cf_worker_domains());
    let domains = runtime.cf_domains();
    runtime
        .stats()
        .set_cf_pool(&domains.domains, domains.fetched_at);

    let config = Arc::new(config);
    let mut proxy = tg_ws_proxy_rs::config::Config::embedded_defaults();
    if let Some(address) = config.mtproto_listen {
        if address.port() == 0
            || !r2o_core::telegram_mtproto::valid_bind_ip(address.ip())
            || (!config.no_transparent && address.port() == config.port)
        {
            return Err(RunError::InvalidListenAddress(address.to_string()));
        }
        let path = config
            .mtproto_secret_file
            .as_deref()
            .ok_or_else(|| RunError::Upstream("для MTProto требуется файл секрета".into()))?;
        let secret = load_or_create_secret(path).map_err(|source| {
            RunError::Upstream(format!("секрет MTProto {}: {source}", path.display()))
        })?;
        proxy.secrets.push(hex::encode(&secret[..]));
        proxy.port = address.port();
        proxy.host = Some(address.ip().to_string());
        if !config.no_transparent {
            proxy.transparent_port = Some(config.port);
        }
    } else {
        if config.no_transparent {
            return Err(RunError::Upstream(
                "Telegram требует хотя бы один вход".into(),
            ));
        }
        proxy.port = config.port;
        proxy.transparent = true;
    }
    proxy.pool_size = 0;
    proxy.max_connections = Some(max);
    proxy.no_outbound_proxy = true;
    proxy.outbound_mark = Some(0x31);
    proxy.cf_domains = domains.domains.clone();
    proxy.cf_worker_domains = config.cf_worker_domains.clone();
    proxy.cf_ips = config.cf_ips.clone();
    proxy.cf_balance = config.cf_balance;
    proxy.cf_disable_tls = config.cf_transport == CfTransportMode::Plain;
    proxy.handshake_timeout = config.handshake_timeout;
    proxy.ws_connect_timeout = config.ws_connect_timeout;
    proxy.ws_fail_probe_timeout = config.ws_fail_probe_timeout;
    proxy.ws_fail_cooldown = config.ws_fail_cooldown;
    proxy.ws_redirect_cooldown = config.ws_redirect_cooldown;
    proxy.ip_fail_cooldown = config.ip_fail_cooldown;
    proxy.tcp_fallback_timeout = 0;
    proxy.cf_connect_timeout = config.cf_connect_timeout;
    proxy.cf_fail_cooldown = config.cf_fail_cooldown;
    proxy.router = Some(Arc::new(Policy {
        config: Arc::clone(&config),
        runtime: Arc::clone(&runtime),
        interception_ip,
    }));

    let mut background = JoinSet::new();
    #[cfg(target_os = "linux")]
    if let Ok(events) = crate::outbound::NetworkEvents::subscribe(runtime.outbound().network()) {
        let runtime = Arc::clone(&runtime);
        background.spawn(async move {
            while events.changed(runtime.outbound().network()).await.is_ok() {
                crate::routing::network_changed();
                runtime.dc_map().request_refresh();
            }
        });
    }
    if runtime.cf_domain_pool().enabled() {
        background.spawn(crate::cf_domain_pool::refresh_loop(Arc::clone(&runtime)));
    }
    background.spawn(crate::dc_discovery::refresh_loop(
        Arc::clone(&runtime),
        config.dc_map_refresh_secs,
        config.dc_map_endpoints_path.clone(),
        config.transparent_ports.clone(),
    ));
    if !config.no_transparent
        && !config.transparent_ports.is_empty()
        && let Some(sync_path) =
            std::env::var_os("R2O_TG_DC_MAP_SYNC").map(std::path::PathBuf::from)
    {
        background.spawn(crate::dc_discovery::periodic_platform_sync_loop(
            Arc::clone(runtime.dc_map()),
            config.dc_map_endpoints_path.clone(),
            config.transparent_ports.clone(),
            sync_path,
        ));
    }
    {
        let config = Arc::clone(&config);
        let runtime = Arc::clone(&runtime);
        background.spawn(async move {
            if let Err(error) = crate::stats::serve_with_runtime(
                config.stats_socket_path.clone(),
                Arc::clone(runtime.stats()),
                Some(runtime),
                config.check_progress_path.clone(),
            )
            .await
            {
                warn!("Локальный сокет статистики Telegram: {error}");
            }
        });
    }
    if let Some(path) = &config.health_file {
        let writer = crate::health::HealthWriter::new(path.clone())
            .map_err(|source| RunError::Upstream(format!("файл состояния Telegram: {source}")))?;
        let stats = Arc::clone(runtime.stats());
        background.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                if let Err(error) = writer.write(
                    stats.active_connections() > 0,
                    stats.listener_ready(),
                    false,
                ) {
                    warn!("Файл состояния Telegram: {error}");
                }
            }
        });
    }

    let stats = Arc::clone(runtime.stats());
    let result = tg_ws_proxy_rs::server::run_with_listen(proxy.with_defaults(), shutdown, |info| {
        stats.set_mtproto_address(info.mtproto_addr);
        stats.set_listener_ready(true);
    })
    .await;
    stats.set_listener_ready(false);
    stats.set_mtproto_address(None);
    background.shutdown().await;
    result.map_err(|error| RunError::Upstream(error.to_string()))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::stats::RuntimeStats;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Barrier;

    fn intercept_policy(worker: &str) -> Policy {
        let config = Config::try_from_cli_line(
            &format!("--transparent-ports 443,5222,80 --transparent-cidrs 149.154.160.0/20,91.108.56.0/22,93.184.216.0/24 --cf-worker-domain {worker} --cf-domain reserve.example --cf-ip 127.0.0.1 --cf-transport plain"),
        ).unwrap();
        let runtime = Runtime::new(crate::outbound::OutboundConnector::direct())
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_transport(config.cf_transport)
            .with_cf_worker_domains(config.cf_worker_domains.clone())
            .with_cf_domain_pool(config.cf_domains.clone(), false, Default::default());
        Policy {
            config: Arc::new(config),
            runtime: Arc::new(runtime),
            interception_ip: None,
        }
    }

    #[test]
    fn exact_worker_without_dc_requires_valid_header_and_both_address_policies() {
        let policy = intercept_policy("exact-worker.example");
        let header = crate::crypto::generate_relay_init(ProtoTag::Intermediate, -2);
        // Local policy alone, Telegram ranges alone, and a valid host on an
        // unverified port must each fail even with a configured Worker.
        for address in [
            "93.184.216.34:443",
            "91.108.8.199:443",
            "91.108.56.140:5222",
            "91.108.56.140:80",
            "127.0.0.1:443",
            "149.154.165.136:5222",
            "149.154.165.136:80",
        ] {
            assert!(
                policy
                    .intercepted_route(address.parse().unwrap(), &mut header.clone())
                    .is_none(),
                "{address}"
            );
        }
        let target = "91.108.56.142:443".parse().unwrap();
        assert!(policy.intercepted_route(target, &mut [0; 64]).is_none());
        let mut repaired = header;
        repaired[0] = 0xef;
        assert!(policy.intercepted_route(target, &mut repaired).is_none());
        let mut policy = policy;
        Arc::get_mut(&mut policy.config)
            .unwrap()
            .cf_worker_domains
            .clear();
        assert!(
            policy
                .intercepted_route(target, &mut header.clone())
                .is_none()
        );
    }

    #[tokio::test]
    async fn reported_media_destinations_use_worker_first_and_preserve_original_ip() {
        use futures_util::{SinkExt, StreamExt};
        use tungstenite::{
            Message,
            handshake::server::{Request, Response},
        };
        const RESPONSE_SIZE: usize = 4 + 24 + 64 * 1024;
        let policy = intercept_policy("exact-worker.example");
        for (ip, incoming_port, expected_dc) in [
            ("149.154.165.136", 443, -4),
            ("149.154.167.151", 80, -2),
            ("91.108.56.140", 443, 5),
            ("91.108.56.142", 443, 0),
        ] {
            let destination = SocketAddr::new(ip.parse().unwrap(), incoming_port);
            // The final bytes of an ordinary obfuscated2 header are padding,
            // not a request for DC2.
            let mut header = crate::crypto::generate_relay_init(ProtoTag::Intermediate, -2);
            let original = header;
            let Some(InterceptedRoute::Tunnel {
                dc_idx,
                worker_port,
                proto,
                ..
            }) = policy.intercepted_route(destination, &mut header)
            else {
                panic!("no route to {ip}");
            };
            assert_eq!(dc_idx, expected_dc);
            assert!(
                worker_port
                    == if dc_idx == 0 {
                        WorkerPort::Require443
                    } else {
                        WorkerPort::Standard
                    }
            );
            let edge = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = edge.local_addr().unwrap().port();
            let server = async {
                let (conn, _) = edge.accept().await.unwrap();
                let mut ws =
                    tokio_tungstenite::accept_hdr_async(conn, |req: &Request, res: Response| {
                        assert_eq!(req.headers()["Host"], "exact-worker.example");
                        let suffix = match dc_idx {
                            0 => "",
                            -4 => "&dc=4&media=1",
                            -2 => "&dc=2&media=1",
                            5 => "&dc=5&media=0",
                            _ => unreachable!(),
                        };
                        assert_eq!(
                            req.uri().path_and_query().unwrap().as_str(),
                            format!("/apiws?dst={ip}{suffix}")
                        );
                        Ok(res)
                    })
                    .await
                    .unwrap();
                assert_eq!(ws.next().await.unwrap().unwrap().into_data(), original);
                let mut reply = vec![0x31; RESPONSE_SIZE];
                reply[..4].copy_from_slice(&((RESPONSE_SIZE - 4) as u32).to_le_bytes());
                let mut cipher = crate::crypto::direct_server_stream_cipher(&original);
                crate::crypto::apply_keystream(&mut cipher, &mut reply);
                for part in reply.chunks(3071) {
                    ws.send(Message::Binary(part.to_vec())).await.unwrap();
                }
            };
            let client = async {
                let selected = policy
                    .select_upstream(RouteRequest {
                        peer: "127.0.0.1:31789".parse().unwrap(),
                        destination,
                        dc: dc_idx.unsigned_abs().into(),
                        media: dc_idx < 0,
                        intercepted: true,
                        worker_port,
                    })
                    .await;
                let Some(RouterUpstream::Ws {
                    mut stream,
                    observer,
                    packet_framing: false,
                }) = selected
                else {
                    panic!("not a Worker tunnel");
                };
                observer.start(
                    proto,
                    Some(crate::crypto::direct_server_stream_cipher(&header)),
                );
                observer.upload(header.len());
                stream.send(Message::Binary(header.to_vec())).await.unwrap();
                observer.sent(header.len());
                let mut count = 0;
                while count < RESPONSE_SIZE {
                    let bytes = stream.next().await.unwrap().unwrap().into_data();
                    observer.download(&bytes);
                    count += bytes.len();
                }
                assert_eq!(count, RESPONSE_SIZE);
                observer.finished(BridgeEnd::ClientClosed);
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(crate::ws_client::TEST_WS_PORT.scope(port, client), server);
            })
            .await
            .unwrap();
            let rows: Vec<serde_json::Value> =
                serde_json::from_slice(&policy.runtime.stats().history_json().unwrap()).unwrap();
            let row = rows
                .iter()
                .rev()
                .find(|r| r["destination_ip"] == ip && r["route"] == "cloudflare_worker")
                .unwrap();
            assert_eq!(row["attempts"].as_array().unwrap().len(), 1);
            assert_eq!(row["attempts"][0]["destination_ip"], ip);
            assert_eq!(row["worker"], 1);
            assert_eq!(row["bytes_from_upstreams"], RESPONSE_SIZE);
            assert_eq!(row["telegram_response_seen"], true);
            if dc_idx == 0 {
                assert!(row["dc"].is_null() && row["is_media"].is_null());
                assert_eq!(row["dc_lookup"], "address_not_listed");
                assert_eq!(row["route_reason"], "require_worker_443");
            } else {
                assert_eq!(row["dc"], expected_dc.unsigned_abs());
                assert_eq!(row["is_media"], expected_dc < 0);
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)]
    async fn verified_dc5_uses_proxy_after_worker_504() {
        use tungstenite::handshake::server::{Request, Response};
        let policy = intercept_policy("dc5-worker.example");
        let destination = "91.108.56.140:443".parse().unwrap();
        let mut header = crate::crypto::generate_relay_init(ProtoTag::Intermediate, -2);
        let Some(InterceptedRoute::Tunnel {
            dc_idx,
            worker_port,
            ..
        }) = policy.intercepted_route(destination, &mut header)
        else {
            panic!("no DC5 route");
        };
        assert_eq!(dc_idx, 5);
        let edge = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = edge.local_addr().unwrap().port();
        let server = async {
            let (socket, _) = edge.accept().await.unwrap();
            let failed =
                tokio_tungstenite::accept_hdr_async(socket, |req: &Request, _: Response| {
                    assert_eq!(req.headers()["Host"], "dc5-worker.example");
                    assert_eq!(req.uri().query(), Some("dst=91.108.56.140&dc=5&media=0"));
                    Err(tungstenite::http::Response::builder()
                        .status(504)
                        .body(None)
                        .unwrap())
                })
                .await;
            assert!(failed.is_err());
            let (socket, _) = edge.accept().await.unwrap();
            tokio_tungstenite::accept_hdr_async(socket, |req: &Request, mut res: Response| {
                assert_eq!(req.headers()["Host"], "kws5.reserve.example");
                assert_eq!(req.uri().path_and_query().unwrap().as_str(), "/apiws");
                res.headers_mut()
                    .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                Ok(res)
            })
            .await
            .unwrap()
        };
        let request = RouteRequest {
            peer: "127.0.0.1:31235".parse().unwrap(),
            destination,
            dc: dc_idx.unsigned_abs().into(),
            media: dc_idx < 0,
            intercepted: true,
            worker_port,
        };
        let dial = crate::ws_client::TEST_WS_PORT.scope(port, policy.select_upstream(request));
        let (selected, _) =
            tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(dial, server) })
                .await
                .unwrap();
        assert!(matches!(
            selected,
            Some(RouterUpstream::Ws {
                packet_framing: true,
                ..
            })
        ));
        drop(selected);
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&policy.runtime.stats().history_json().unwrap()).unwrap();
        let row = rows
            .iter()
            .find(|r| r["destination_ip"] == "91.108.56.140" && r["route"] == "cloudflare_proxy")
            .unwrap();
        assert_eq!(row["dc"], 5);
        assert_eq!(row["route"], "cloudflare_proxy");
        assert_eq!(row["attempts"].as_array().unwrap().len(), 2);
        assert_eq!(row["attempts"][0]["http_status"], 504);
        assert_eq!(row["attempts"][1]["result"], "connected");
    }

    #[tokio::test]
    async fn unknown_dc_worker_failure_does_not_use_the_configured_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let policy = intercept_policy("failed-worker.example");
        let destination = "91.108.56.141:443".parse().unwrap();
        let mut header = crate::crypto::generate_relay_init(ProtoTag::Intermediate, -4);
        let Some(InterceptedRoute::Tunnel {
            dc_idx,
            worker_port,
            ..
        }) = policy.intercepted_route(destination, &mut header)
        else {
            panic!("no Worker route");
        };
        assert_eq!(dc_idx, 0);
        let edge = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = edge.local_addr().unwrap().port();
        let server = async {
            let (mut socket, _) = edge.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /apiws?dst=91.108.56.141 HTTP/"));
            socket
                .write_all(b"HTTP/1.1 504 Timeout\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        };
        let request = RouteRequest {
            peer: "127.0.0.1:31234".parse().unwrap(),
            destination,
            dc: 0,
            media: false,
            intercepted: true,
            worker_port,
        };
        let dial = crate::ws_client::TEST_WS_PORT.scope(port, policy.select_upstream(request));
        let (selected, ()) =
            tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(dial, server) })
                .await
                .unwrap();
        assert!(selected.is_none());
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&policy.runtime.stats().history_json().unwrap()).unwrap();
        let row = rows
            .iter()
            .find(|r| r["destination_ip"] == "91.108.56.141")
            .unwrap();
        assert!(row["dc"].is_null() && row["route"].is_null());
        assert_eq!(row["attempts"].as_array().unwrap().len(), 1);
        assert_eq!(row["attempts"][0]["transport"], "cloudflare_worker");
        assert_eq!(row["attempts"][0]["http_status"], 504);
        assert_eq!(row["end"], "cf_exhausted");
    }

    #[test]
    fn unlisted_destination_is_rejected_with_evidence_before_dial() {
        let policy = Policy {
            config: Arc::new(
                Config::try_from_cli_line("--direct-wss --tcp-fallback-timeout 10").unwrap(),
            ),
            runtime: Arc::new(Runtime::new(crate::outbound::OutboundConnector::direct())),
            interception_ip: None,
        };
        let mut header = crate::crypto::generate_relay_init(ProtoTag::Intermediate, -2);
        let target = "149.154.165.253:443".parse().unwrap();
        assert!(policy.intercepted_route(target, &mut header).is_none());
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&policy.runtime.stats().history_json().unwrap()).unwrap();
        let row = rows
            .iter()
            .find(|r| r["destination_ip"] == "149.154.165.253")
            .unwrap();
        assert_eq!(row["destination_port"], 443);
        assert!(row["dc"].is_null() && row["route"].is_null() && row["is_media"].is_null());
        assert_eq!(row["dc_lookup"], "address_not_listed");
        assert_eq!(row["route_reason"], "unverified_destination");
        assert_eq!(row["end"], "route_rejected");
        assert!(row["attempts"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn required_worker_never_falls_back_to_proxy_or_direct_tcp() {
        let config = Config::try_from_cli_line(
            "--direct-wss --tcp-fallback-timeout 10 --cf-domain unused.example",
        )
        .unwrap();
        let runtime = Runtime::new(crate::outbound::OutboundConnector::direct())
            .with_cf_domain_pool(config.cf_domains.clone(), false, Default::default())
            .with_cf_ips(vec!["127.0.0.1".parse().unwrap()]);
        let policy = Policy {
            config: Arc::new(config),
            runtime: Arc::new(runtime),
            interception_ip: None,
        };
        for (port, mode) in [
            (443, WorkerPort::Require443),
            (5222, WorkerPort::Require5222),
        ] {
            let result = policy
                .select_upstream(RouteRequest {
                    peer: "127.0.0.1:31123".parse().unwrap(),
                    destination: SocketAddr::from(([192, 0, 2, 217], port)),
                    dc: 2,
                    media: true,
                    intercepted: true,
                    worker_port: mode,
                })
                .await;
            assert!(result.is_none());
            let rows: Vec<serde_json::Value> =
                serde_json::from_slice(&policy.runtime.stats().history_json().unwrap()).unwrap();
            let row = rows
                .iter()
                .find(|r| r["destination_ip"] == "192.0.2.217" && r["destination_port"] == port)
                .unwrap();
            assert_eq!(row["end"], "worker_required");
            assert_eq!(row["route_reason"], format!("require_worker_{port}"));
            assert!(row["attempts"].as_array().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn failed_worker_and_proxy_leave_two_attempts_and_no_selected_route() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let config = Config::try_from_cli_line("--cf-worker-domain history-worker.example --cf-domain history-proxy.example --cf-ip 127.0.0.1 --cf-transport plain --direct-wss --tcp-fallback-timeout 10").unwrap();
        let runtime = Runtime::new(crate::outbound::OutboundConnector::direct())
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_transport(config.cf_transport)
            .with_cf_worker_domains(config.cf_worker_domains.clone())
            .with_cf_domain_pool(config.cf_domains.clone(), false, Default::default());
        let policy = Policy {
            config: Arc::new(config),
            runtime: Arc::new(runtime),
            interception_ip: None,
        };
        let edge = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = edge.local_addr().unwrap().port();
        let server = async {
            for code in [504, 403] {
                let (mut socket, _) = edge.accept().await.unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(socket.read_u8().await.unwrap());
                }
                socket
                    .write_all(
                        format!("HTTP/1.1 {code} private\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        };
        let request = RouteRequest {
            peer: "127.0.0.1:31789".parse().unwrap(),
            destination: "192.0.2.218:443".parse().unwrap(),
            dc: 4,
            media: false,
            intercepted: false,
            worker_port: WorkerPort::Standard,
        };
        let dial = crate::ws_client::TEST_WS_PORT.scope(port, policy.select_upstream(request));
        tokio::time::timeout(Duration::from_secs(4), async {
            let (selected, ()) = tokio::join!(dial, server);
            assert!(selected.is_none());
        })
        .await
        .unwrap();
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&policy.runtime.stats().history_json().unwrap()).unwrap();
        let row = rows
            .iter()
            .find(|r| r["destination_ip"] == "192.0.2.218")
            .unwrap();
        assert!(row["route"].is_null());
        assert_eq!(row["end"], "cf_exhausted");
        assert_eq!(row["dc_lookup"], "mtproto");
        assert_eq!(row["route_reason"], "cloudflare_only");
        let attempts = row["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0]["transport"], "cloudflare_worker");
        assert_eq!(attempts[0]["http_status"], 504);
        assert_eq!(attempts[1]["transport"], "cloudflare_proxy");
        assert_eq!(attempts[1]["http_status"], 403);
        for attempt in attempts {
            assert_eq!(attempt["candidate"], 1);
            assert_eq!(attempt["result"], "http_error");
            assert!(attempt["start_ms"].is_u64() && attempt["duration_ms"].is_u64());
        }
        for sensitive in ["private", ".example", "127.0.0.1", ":31789"] {
            assert!(!row.to_string().contains(sensitive));
        }
    }

    #[test]
    fn port_80_requires_enabled_mapped_obfuscated_transport() {
        let mut policy = Policy {
            config: Arc::new(Config::try_from_cli_line("r2o-telegram").unwrap()),
            runtime: Arc::new(Runtime::new(crate::outbound::OutboundConnector::direct())),
            interception_ip: None,
        };
        let known = "149.154.175.100:80".parse().unwrap();
        let init = crate::crypto::generate_relay_init(ProtoTag::Intermediate, -3);
        assert!(policy.intercepted_route(known, &mut init.clone()).is_none());
        policy.config = Arc::new(
            Config::try_from_cli_line(
                "r2o-telegram --transparent-ports 80,443,5222 --transparent-cidrs 149.154.160.0/20",
            )
            .unwrap(),
        );
        for tag in [
            ProtoTag::Abridged,
            ProtoTag::Intermediate,
            ProtoTag::PaddedIntermediate,
        ] {
            let init = crate::crypto::generate_relay_init(tag, -3);
            let mut input = init;
            assert!(matches!(
                policy.intercepted_route(known, &mut input),
                Some(InterceptedRoute::Tunnel {
                    worker_port: WorkerPort::Standard,
                    ..
                })
            ));
            assert_eq!(input, init);
            for prefix in [*b"POST", *b"GET ", [0xef; 4], [0xee; 4], [0xdd; 4]] {
                input[..4].copy_from_slice(&prefix);
                assert!(policy.intercepted_route(known, &mut input).is_none());
            }
        }
        for address in ["149.154.165.254:80", "127.0.0.1:80", "91.108.56.137:80"] {
            assert!(
                policy
                    .intercepted_route(address.parse().unwrap(), &mut init.clone())
                    .is_none()
            );
        }
    }

    #[test]
    fn redirect_repairs_only_recognized_prefix_at_known_destination() {
        let policy = Policy {
            config: Arc::new(Config::try_from_cli_line("r2o-telegram").unwrap()),
            runtime: Arc::new(Runtime::new(crate::outbound::OutboundConnector::direct())),
            interception_ip: None,
        };
        let known = "149.154.175.100:443".parse().unwrap();
        for tag in [
            ProtoTag::Abridged,
            ProtoTag::Intermediate,
            ProtoTag::PaddedIntermediate,
        ] {
            let init = crate::crypto::generate_relay_init(tag, -3);
            let mut input = init;
            assert!(policy.intercepted_route(known, &mut input).is_some());
            assert_eq!(input, init);
            input[0] = 0xef;
            assert!(
                policy
                    .intercepted_route("149.154.165.254:443".parse().unwrap(), &mut input.clone())
                    .is_none()
            );
            assert!(policy.intercepted_route(known, &mut input).is_some());
            assert_ne!(input[0], 0xef);
            assert_eq!(input[1..], init[1..]);
            input[0] = 0xef;
            input[56] ^= 1;
            assert!(policy.intercepted_route(known, &mut input).is_none());
            input = init;
            input[0] = 0xef;
            input[4..8].fill(0);
            assert!(policy.intercepted_route(known, &mut input).is_none());
        }
    }

    #[tokio::test]
    async fn cf_proxy_chat_reconnects_on_another_ip_after_close_before_reply() {
        check_cf_reconnect(false).await;
    }

    #[tokio::test]
    async fn cf_proxy_media_reconnects_on_another_host_after_close_before_reply() {
        check_cf_reconnect(true).await;
    }

    #[allow(clippy::result_large_err)]
    async fn check_cf_reconnect(media: bool) {
        use futures_util::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tungstenite::Message;
        use tungstenite::handshake::server::{Request, Response};

        // Один домен, без Worker, direct WSS и TCP. Первый узел принимает
        // Upgrade, затем закрывает соединение до ответа на запрос.
        let mut config = Config::try_from_cli_line(
            "--cf-domain retry.example --cf-ip 127.0.0.1 --cf-transport plain --tcp-fallback-timeout 0",
        ).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let backup = if media {
            None
        } else {
            // До первого обрыва закрепляем исходный IP независимо от ротации.
            let peer = SocketAddr::from(([127, 0, 0, 1], 80));
            crate::ws_client::confirm_cf_ws(
                "kws2.retry.example",
                &crate::ws_client::cf_proxy_scope(2, false),
                peer,
            );
            let backup = SocketAddr::from(([127, 0, 0, 2], port));
            config.cf_ips.push(backup.ip());
            Some(TcpListener::bind(backup).await.unwrap())
        };
        let runtime = Runtime::new(crate::outbound::OutboundConnector::direct())
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_transport(config.cf_transport)
            .with_cf_domain_pool(config.cf_domains.clone(), false, Default::default());
        let policy = Policy {
            config: Arc::new(config),
            runtime: Arc::new(runtime),
            interception_ip: None,
        };
        let server = tokio::spawn(async move {
            let second_host = if media {
                "kws2-1.retry.example"
            } else {
                "kws2.retry.example"
            };
            for (index, host) in ["kws2.retry.example", second_host].into_iter().enumerate() {
                let accept = if index == 0 {
                    &listener
                } else {
                    backup.as_ref().unwrap_or(&listener)
                };
                let (tcp, _) = accept.accept().await.unwrap();
                let mut ws =
                    tokio_tungstenite::accept_hdr_async(tcp, |req: &Request, mut res: Response| {
                        assert_eq!(req.headers()["Host"], host);
                        res.headers_mut()
                            .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                        Ok(res)
                    })
                    .await
                    .unwrap();
                assert!(matches!(ws.next().await, Some(Ok(Message::Binary(_)))));
                if index == 0 {
                    ws.close(None).await.unwrap();
                } else {
                    let mut reply = vec![40, 0, 0, 0];
                    reply.resize(44, 1);
                    ws.send(Message::Binary(reply)).await.unwrap();
                }
            }
        });
        let stats = policy.runtime.stats();
        let before = stats.snapshot();
        let run = async {
            for attempt in 0..2 {
                let selected = policy
                    .select_upstream(RouteRequest {
                        peer: "127.0.0.1:32000".parse().unwrap(),
                        destination: "192.0.2.82:443".parse().unwrap(),
                        dc: 2,
                        media,
                        intercepted: false,
                        worker_port: WorkerPort::Standard,
                    })
                    .await;
                let Some(RouterUpstream::Ws {
                    mut stream,
                    observer,
                    packet_framing: true,
                }) = selected
                else {
                    panic!("CF Proxy недоступен при попытке {}", attempt + 1);
                };
                observer.start(tg_ws_proxy_rs::crypto::ProtoTag::Intermediate, None);
                observer.upload(44);
                let mut request = vec![40, 0, 0, 0];
                request.resize(44, 1);
                stream.send(Message::Binary(request)).await.unwrap();
                let message = stream.next().await.unwrap().unwrap();
                if attempt == 0 {
                    assert!(matches!(message, Message::Close(_)));
                    observer.finished(BridgeEnd::UpstreamClosed);
                    assert!(stats.snapshot().mtproto_failure > before.mtproto_failure);
                } else {
                    let Message::Binary(reply) = message else {
                        panic!("нет ответа через резервный узел")
                    };
                    observer.download(&reply);
                    let snapshot = stats.snapshot();
                    assert!(snapshot.mtproto_failure > before.mtproto_failure);
                    assert!(snapshot.mtproto_success > before.mtproto_success);
                    assert!(
                        snapshot
                            .active_sessions
                            .iter()
                            .any(|session| session.telegram_response_seen)
                    );
                }
            }
            server.await.unwrap();
        };
        tokio::time::timeout(
            Duration::from_secs(5),
            crate::ws_client::TEST_WS_PORT.scope(port, run),
        )
        .await
        .unwrap();
    }

    #[derive(Clone, Copy, PartialEq)]
    enum MediaPath {
        Worker,
        Proxy,
        Failover,
    }

    #[tokio::test]
    async fn encrypted_media_roundtrip_records_worker_and_proxy_close() {
        for path in [MediaPath::Worker, MediaPath::Proxy, MediaPath::Failover] {
            tokio::time::timeout(Duration::from_secs(8), media_roundtrip(path, false))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn idle_eof_after_delivered_response_keeps_the_proxy_healthy() {
        tokio::time::timeout(
            Duration::from_secs(133),
            media_roundtrip(MediaPath::Proxy, true),
        )
        .await
        .unwrap();
    }

    #[allow(clippy::result_large_err)]
    async fn media_roundtrip(path: MediaPath, idle_eof: bool) {
        use futures_util::{SinkExt, StreamExt};
        use tg_ws_proxy_rs::{crypto, pool::WsPool, proxy};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tungstenite::{
            Message,
            handshake::server::{Request, Response},
            protocol::CloseFrame,
        };

        let worker = path == MediaPath::Worker;
        let (mode, ray) = match path {
            MediaPath::Worker => (
                "--cf-worker-domain media-worker.example",
                "0123456789abcdef",
            ),
            MediaPath::Proxy if idle_eof => ("--cf-domain idle-proxy.example", "eefcba9876543210"),
            MediaPath::Proxy => ("--cf-domain media-proxy.example", "fedcba9876543210"),
            MediaPath::Failover => (
                "--cf-worker-domain unavailable.example --cf-domain fallback.example",
                "abcd0123456789ef",
            ),
        };
        let config = Config::try_from_cli_line(&format!(
            "{mode} --cf-ip 127.0.0.1 --cf-transport plain --tcp-fallback-timeout 0"
        ))
        .unwrap();
        let runtime = Runtime::new(crate::outbound::OutboundConnector::direct())
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_transport(config.cf_transport)
            .with_cf_worker_domains(config.cf_worker_domains.clone())
            .with_cf_domain_pool(config.cf_domains.clone(), false, Default::default());
        let stats = Arc::clone(runtime.stats());
        let mut router = tg_ws_proxy_rs::config::Config::embedded_defaults();
        let secret = [0x42; 16];
        router.secrets.push(hex::encode(secret));
        router.router = Some(Arc::new(Policy {
            config: Arc::new(config),
            runtime: Arc::new(runtime),
            interception_ip: None,
        }));
        let edge = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = edge.local_addr().unwrap().port();
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut phone = TcpStream::connect(local.local_addr().unwrap())
            .await
            .unwrap();
        let (tcp, peer) = local.accept().await.unwrap();
        let bridge = crate::ws_client::TEST_WS_PORT.scope(
            port,
            proxy::handle_client(
                tcp,
                peer,
                Arc::new(router),
                Arc::new(WsPool::new(0, Duration::ZERO)),
            ),
        );
        // Intermediate transport, 24-byte MTProto prefix and full AES blocks.
        let len = 24u32 + 64 * 1024;
        let mut data = vec![0x31; len as usize + 4];
        data[..4].copy_from_slice(&len.to_le_bytes());
        let delivered = Notify::new();
        let client = async {
            let dc = if idle_eof { 4 } else { -4 };
            let (init, mut enc, mut dec) =
                crypto::generate_client_handshake(&secret, dc, crypto::ProtoTag::Intermediate);
            phone.write_all(&init).await.unwrap();
            let mut upload = data.clone();
            crate::crypto::apply_keystream(&mut enc, &mut upload);
            phone.write_all(&upload).await.unwrap();
            let mut got = vec![0u8; data.len()];
            phone.read_exact(&mut got).await.unwrap();
            crate::crypto::apply_keystream(&mut dec, &mut got);
            assert_eq!(got.as_slice(), data.as_slice());
            delivered.notify_one();
            assert_eq!(phone.read(&mut [0]).await.unwrap(), 0);
        };
        let server = async {
            if path == MediaPath::Failover {
                // Отказ обоих назначений Worker до отправки клиентских данных.
                for ip in ["149.154.164.250", "149.154.167.91"] {
                    let (conn, _) = edge.accept().await.unwrap();
                    let rejected =
                        tokio_tungstenite::accept_hdr_async(conn, |req: &Request, _: Response| {
                            assert_eq!(req.headers()["Host"], "unavailable.example");
                            assert_eq!(
                                req.uri().query().unwrap(),
                                format!("dst={ip}&dc=4&media=1")
                            );
                            Err(tungstenite::http::Response::builder()
                                .status(504)
                                .body(None)
                                .unwrap())
                        })
                        .await;
                    assert!(rejected.is_err());
                }
            }
            let (conn, _) = edge.accept().await.unwrap();
            let mut ws =
                tokio_tungstenite::accept_hdr_async(conn, |req: &Request, mut res: Response| {
                    if path == MediaPath::Failover {
                        assert_eq!(req.headers()["Host"], "kws4.fallback.example");
                    }
                    res.headers_mut()
                        .insert("CF-Ray", format!("{ray}-TEST").parse().unwrap());
                    if !worker {
                        res.headers_mut()
                            .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                    }
                    Ok(res)
                })
                .await
                .unwrap();
            let init: [u8; 64] = ws
                .next()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .try_into()
                .unwrap();
            let mut received = Vec::new();
            while received.len() < data.len() {
                received.extend(ws.next().await.unwrap().unwrap().into_data());
            }
            let mut decrypt = crate::crypto::make_cipher(&init[8..40], &init[40..56]);
            crate::crypto::apply_keystream(&mut decrypt, &mut [0; 64]);
            crate::crypto::apply_keystream(&mut decrypt, &mut received);
            assert_eq!(received.as_slice(), data.as_slice());
            let mut cipher = crate::crypto::direct_server_stream_cipher(&init);
            crate::crypto::apply_keystream(&mut cipher, &mut received);
            for chunk in received.chunks(3071) {
                ws.send(Message::Binary(chunk.to_vec())).await.unwrap();
            }
            if idle_eof {
                delivered.notified().await;
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(125)).await;
                tokio::time::resume();
                return; // Drop the socket without a WebSocket Close frame.
            }
            ws.close(Some(CloseFrame {
                code: 1000.into(),
                reason: "private".into(),
            }))
            .await
            .unwrap();
        };
        tokio::join!(bridge, client, server);
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&stats.history_json().unwrap()).unwrap();
        let row = rows.iter().find(|r| r["cf_ray"] == ray).unwrap();
        assert_eq!(row["worker"].as_u64(), worker.then_some(1));
        assert_eq!(
            row["route"],
            if worker {
                "cloudflare_worker"
            } else {
                "cloudflare_proxy"
            }
        );
        let attempts = row["attempts"].as_array().unwrap();
        assert_eq!(
            attempts.len(),
            if path == MediaPath::Failover { 3 } else { 1 }
        );
        for attempt in &attempts[..attempts.len() - 1] {
            assert_eq!(attempt["transport"], "cloudflare_worker");
            assert_eq!(attempt["http_status"], 504);
        }
        let selected = attempts.last().unwrap();
        assert_eq!(selected["transport"], row["route"]);
        assert_eq!(selected["result"], "connected");
        assert_eq!(row["dc_lookup"], "mtproto");
        if idle_eof {
            assert_eq!(row["end"], "upstream_idle_eof");
            assert!(row["ws_close_code"].is_null());
            assert!(
                crate::ws_client::confirmed_cf_route(
                    "kws4.idle-proxy.example",
                    &crate::ws_client::cf_proxy_scope(4, false),
                    CfTransportMode::Plain,
                    &[],
                )
                .is_some()
            );
        } else {
            assert_eq!(row["end"], "upstream_closed");
            assert_eq!(row["ws_close_code"], 1000);
        }
        assert!(row["timeout"].is_null());
        assert_eq!(row["telegram_response_seen"], true);
        assert_eq!(row["bytes_from_clients"], data.len());
        assert_eq!(row["bytes_from_upstreams"], data.len());
        assert!(!row.to_string().contains("private"));
    }

    fn ws_feedback(media: bool) -> (WssFeedback, Arc<RuntimeStats>) {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let feedback = WssFeedback {
            feedback: RouteFeedback::cf_worker(
                983,
                media,
                "192.0.2.3",
                "mock.example",
                Duration::from_secs(30),
            ),
            telemetry: guard.telemetry(),
            pending: Mutex::default(),
            request: Notify::new(),
            watch_media: media,
            _guard: guard,
            _wss: stats.wss_connection(),
        };
        feedback.start(tg_ws_proxy_rs::crypto::ProtoTag::Intermediate, None);
        (feedback, stats)
    }

    #[tokio::test(start_paused = true)]
    async fn idle_eof_never_excuses_active_or_failed_wss_sessions() {
        let mut reply = [1; 44];
        reply[..4].copy_from_slice(&40u32.to_le_bytes());
        for case in [
            "first",
            "recent",
            "upload",
            "partial",
            "malformed",
            "read",
            "send",
        ] {
            let (feedback, stats) = ws_feedback(matches!(case, "partial" | "malformed"));
            feedback.upload(44);
            if case != "first" {
                feedback.download(&reply);
            }
            tokio::time::advance(Duration::from_secs(125)).await;
            let reason = match case {
                "read" => BridgeEnd::UpstreamReadError,
                "send" => BridgeEnd::UpstreamSendError,
                _ => BridgeEnd::UpstreamEof,
            };
            match case {
                "recent" => feedback.download(&reply),
                "upload" => {
                    feedback.upload(44);
                    feedback.sent(44);
                }
                "partial" => feedback.download(&reply[..8]),
                "malformed" => feedback.download(&[0; 4]),
                _ => {}
            }
            tokio::time::advance(Duration::from_secs(if case == "recent" { 89 } else { 125 }))
                .await;
            feedback.finished(reason);
            assert_eq!(
                stats.snapshot().active_sessions[0].stage,
                "mtproto_upstream_error",
                "{case}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_header_falls_back_to_progress_without_faking_a_reply() {
        for confirmed in [false, true] {
            let (feedback, stats) = ws_feedback(true);
            feedback.upload(44);
            if confirmed {
                let mut valid = vec![40, 0, 0, 0];
                valid.resize(44, 1);
                feedback.download(&valid);
                feedback.upload(44);
            }
            let limit = if confirmed {
                crate::bridge::MEDIA_RESPONSE_TIMEOUT
            } else {
                crate::bridge::FIRST_RESPONSE_TIMEOUT
            };
            let timeout = feedback.wait_for_stall();
            tokio::pin!(timeout);
            assert!(futures_util::poll!(&mut timeout).is_pending());
            for data in [[0; 4], [1; 4], [2; 4], [3; 4]] {
                tokio::time::advance(limit - Duration::from_secs(1)).await;
                feedback.download(&data);
                assert!(futures_util::poll!(&mut timeout).is_pending());
            }
            assert_eq!(
                stats.snapshot().active_sessions[0].telegram_response_seen,
                confirmed
            );
            tokio::time::advance(limit - Duration::from_secs(1)).await;
            feedback.download(&[]);
            assert!(futures_util::poll!(&mut timeout).is_pending());
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(futures_util::poll!(&mut timeout).is_ready());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn split_quick_ack_does_not_confirm_a_reply_or_disable_timeout() {
        let (feedback, stats) = ws_feedback(true);
        feedback.upload(44);
        let timeout = feedback.wait_for_stall();
        tokio::pin!(timeout);
        for b in [1, 0, 0, 128] {
            tokio::time::advance(Duration::from_secs(6)).await;
            feedback.download(&[b]);
            assert!(futures_util::poll!(&mut timeout).is_pending());
        }
        assert!(!stats.snapshot().active_sessions[0].telegram_response_seen);
        tokio::time::advance(crate::bridge::FIRST_RESPONSE_TIMEOUT).await;
        assert!(futures_util::poll!(&mut timeout).is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn first_reply_deadline_survives_fragment_and_empty_frame_on_regular_dc() {
        let (feedback, stats) = ws_feedback(false);
        feedback.upload(44);
        {
            let timeout = feedback.wait_for_stall();
            tokio::pin!(timeout);
            assert!(futures_util::poll!(&mut timeout).is_pending());
            tokio::time::advance(Duration::from_secs(8)).await;
            feedback.download(&[40, 0, 0, 0, 1]);
            tokio::time::advance(Duration::from_secs(8)).await;
            feedback.download(&[]);
            feedback.upload(44);
            assert!(futures_util::poll!(&mut timeout).is_pending());
            tokio::time::advance(Duration::from_secs(2)).await;
            assert!(futures_util::poll!(&mut timeout).is_ready());
        }
        feedback.finished(BridgeEnd::Stalled);
        let session = &stats.snapshot().active_sessions[0];
        assert!(!session.telegram_response_seen);
        assert_eq!(session.stage, "mtproto_timeout");
        drop(feedback);
        let history: serde_json::Value =
            serde_json::from_slice(&stats.history_json().unwrap()).unwrap();
        assert_eq!(history[0]["timeout"], "first_response");
    }

    #[tokio::test(start_paused = true)]
    async fn confirmed_media_waits_only_for_outstanding_or_incomplete_packets() {
        let (feedback, stats) = ws_feedback(true);
        feedback.upload(44);
        let mut response = vec![40, 0, 0, 0];
        response.resize(44, 1);
        feedback.download(&response);
        let timeout = feedback.wait_for_stall();
        tokio::pin!(timeout);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(futures_util::poll!(&mut timeout).is_pending());
        feedback.download(&response[..2]);
        tokio::time::advance(Duration::from_secs(19)).await;
        feedback.download(&response[2..6]);
        tokio::time::advance(Duration::from_secs(19)).await;
        assert!(futures_util::poll!(&mut timeout).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures_util::poll!(&mut timeout).is_ready());
        feedback.finished(BridgeEnd::Stalled);
        let session = &stats.snapshot().active_sessions[0];
        assert!(session.telegram_response_seen);
        assert_eq!(session.stage, "media_stall");
    }

    #[tokio::test(start_paused = true)]
    async fn time_blocked_writing_to_client_is_not_a_dc_timeout() {
        let (feedback, _) = ws_feedback(true);
        feedback.upload(44);
        feedback.download(&[40, 0, 0, 0, 1]);
        tokio::time::advance(Duration::from_secs(30)).await;
        feedback.client_write_resumed();
        let timeout = feedback.wait_for_stall();
        tokio::pin!(timeout);
        assert!(futures_util::poll!(&mut timeout).is_pending());
        tokio::time::advance(crate::bridge::FIRST_RESPONSE_TIMEOUT).await;
        assert!(futures_util::poll!(&mut timeout).is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn split_unsolicited_ack_after_media_does_not_arm_a_new_deadline() {
        let (feedback, _) = ws_feedback(true);
        feedback.upload(44);
        let mut frame = vec![40, 0, 0, 0];
        frame.resize(44, 1);
        frame.extend([1, 0]);
        feedback.download(&frame);
        feedback.download(&[0, 128]);
        tokio::time::advance(Duration::from_secs(30)).await;
        let timeout = feedback.wait_for_stall();
        tokio::pin!(timeout);
        assert!(futures_util::poll!(&mut timeout).is_pending());
        feedback.upload(44);
        feedback.download(&[1, 0]);
        feedback.download(&[0, 128]);
        tokio::time::advance(crate::bridge::MEDIA_RESPONSE_TIMEOUT).await;
        assert!(futures_util::poll!(&mut timeout).is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn only_successful_writes_extend_an_unparsed_upload() {
        let (feedback, stats) = ws_feedback(true);
        feedback.upload(44);
        feedback.download(&[0; 4]);
        let timeout = feedback.wait_for_stall();
        tokio::pin!(timeout);
        for _ in 0..5 {
            tokio::time::advance(Duration::from_secs(8)).await;
            feedback.sent(4096);
            assert!(futures_util::poll!(&mut timeout).is_pending());
        }
        tokio::time::advance(Duration::from_secs(9)).await;
        feedback.upload(44);
        feedback.sent(0);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures_util::poll!(&mut timeout).is_ready());
        assert_eq!(
            stats.snapshot().active_sessions[0].bytes_from_clients,
            20480
        );
        assert!(!stats.snapshot().active_sessions[0].telegram_response_seen);
    }

    #[tokio::test]
    async fn client_error_records_errno_without_charging_the_dc() {
        let (feedback, stats) = ws_feedback(true);
        feedback.upload(44);
        feedback.socket_error(&io::Error::from_raw_os_error(libc::ECONNRESET));
        feedback.finished(BridgeEnd::ClientReadError);
        drop(feedback);
        let history: serde_json::Value =
            serde_json::from_slice(&stats.history_json().unwrap()).unwrap();
        assert_eq!(history[0]["end"], "client_read_error");
        assert_eq!(history[0]["socket_errno"], libc::ECONNRESET);
        assert!(history[0]["timeout"].is_null());
        assert_eq!(stats.snapshot().mtproto_failure, 0);
    }

    #[test]
    fn concurrent_startups_preserve_the_same_private_secret() {
        let path = std::env::temp_dir().join(format!(
            "r2o-mtproto-secret-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>(),
        ));
        let barrier = Barrier::new(4);
        let keys = std::thread::scope(|scope| {
            (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        *load_or_create_secret(&path).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|task| task.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(keys.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(*load_or_create_secret(&path).unwrap(), keys[0]);
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn rejects_equal_ingress_ports_before_creating_a_secret() {
        let config = Config::try_from_cli_line(
            "r2o-telegram --port 1443 --mtproto-listen 127.0.0.1:1443 --mtproto-secret-file should-not-exist"
        ).unwrap();
        assert!(matches!(
            run(config, std::future::pending()).await,
            Err(RunError::InvalidListenAddress(_))
        ));
    }
}

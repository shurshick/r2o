//! Прозрачный MTProto перехват и выбор проверенного маршрута Cloudflare.

use crate::config::Config;
use crate::dc_map::{DcMapStore, RouteLookupError, RouteMapSource};
use crate::routing::{self, Upstream};
use crate::runtime::Runtime;
use crate::stats::ConnectionTelemetry;
use crate::transparent::{self, TransparentSelection};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tg_ws_proxy_rs::router::WorkerPort;
use tokio::io::{AsyncReadExt, Interest};
use tokio::net::TcpStream;
use tracing::{debug, warn};

const INITIAL_PREFIX_LEN: usize = 8;

async fn read_client_exact(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    telemetry: &ConnectionTelemetry,
) -> io::Result<()> {
    stream.read_exact(buffer).await?;
    telemetry.record_client_bytes(buffer.len() as u64);
    Ok(())
}

async fn read_initial_prefix(
    stream: &mut TcpStream,
    telemetry: &ConnectionTelemetry,
) -> io::Result<[u8; INITIAL_PREFIX_LEN]> {
    let mut prefix = [0u8; INITIAL_PREFIX_LEN];
    read_client_exact(stream, &mut prefix, telemetry).await?;
    Ok(prefix)
}

// Both listeners must enforce the same destination policy. An ordinary
// obfuscated2 header carries no trusted DC. Never use its padding to pick one.
pub(crate) fn resolve_intercept(
    map: &DcMapStore,
    config: &Config,
    destination: SocketAddr,
    init: &transparent::ClientInit,
    repaired_prefix: bool,
) -> Result<(u32, bool, WorkerPort), &'static str> {
    // Port 80 identifies neither HTTP nor a particular MTProto transport.
    // Accept only parsed obfuscated2 within the same policy as REDIRECT.
    if destination.port() == 80
        && (config.port == 80
            || !transparent::destination_allowed(
                destination,
                &config.transparent_ports,
                &config.transparent_cidrs,
            ))
    {
        return Err("port_not_allowed");
    }
    let (ep, source) =
        match map.resolve_transparent_client(destination.ip(), destination.port(), init) {
            Ok(value) => value,
            Err(error) => {
                if matches!(
                    error,
                    RouteLookupError::AddressNotListed | RouteLookupError::Ambiguous
                ) {
                    map.request_refresh();
                }
                if !repaired_prefix
                    && !init.used_official_secret
                    && error == RouteLookupError::AddressNotListed
                    && destination.port() == 443
                {
                    if let Some(dc) = dc_candidate_for_unmapped(destination) {
                        return Ok((dc, init.is_media, WorkerPort::Standard));
                    }
                    // A Worker can carry the original bytes to the identical IP:443
                    // without a DC. Require both the local policy and Telegram's ranges.
                    // Zero is internal only; no KWS, media alternate or TCP fallback.
                    if !config.cf_worker_domains().is_empty()
                        && transparent::destination_allowed(
                            destination,
                            &config.transparent_ports,
                            &config.transparent_cidrs,
                        )
                        && tg_ws_proxy_rs::inbound::socks::is_telegram(
                            destination.ip().to_canonical(),
                        )
                    {
                        return Ok((0, false, WorkerPort::Require443));
                    }
                }
                return Err(match error {
                    RouteLookupError::AddressNotListed => "address_not_listed",
                    RouteLookupError::Ambiguous => "ambiguous",
                    RouteLookupError::PortNotAllowed => "port_not_allowed",
                    RouteLookupError::MediaFlagMismatch => "media_mismatch",
                    RouteLookupError::DcMismatch => "dc_mismatch",
                    RouteLookupError::CdnEndpoint => "cdn_endpoint",
                });
            }
        };
    // Neither CF Proxy nor the current Worker has an exact-port-80 route.
    // Never silently remap a port-restricted option to standard WSS.
    if destination.port() == 80 && ep.this_port_only {
        return Err("unsupported_worker_port");
    }
    let (dc, media, worker_only) = match transparent::select_transparent_route(init, Some(&ep)) {
        TransparentSelection::Wss { dc, is_media } => (dc, is_media, false),
        TransparentSelection::WorkerOnly { dc, is_media } => (dc, is_media, true),
        TransparentSelection::Reject => return Err("unconfirmed_dc"),
    };
    let mode =
        if destination.port() == 5222 && ep.port == 5222 && source == RouteMapSource::OfficialCache
        {
            if ep.this_port_only || worker_only {
                WorkerPort::Require5222
            } else {
                WorkerPort::Prefer5222
            }
        } else if worker_only {
            if destination.port() != 443 || ep.port != 443 {
                return Err("unsupported_worker_port");
            }
            WorkerPort::Require443
        } else {
            WorkerPort::Standard
        };
    Ok((dc, media, mode))
}

pub(crate) fn dc_candidate_for_unmapped(destination: SocketAddr) -> Option<u32> {
    // Оба адреса подтвердили this_dc=5 в зашифрованном help.getConfig,
    // но отсутствуют в dcOptions. Не распространять на всю подсеть.
    const DC5: [Ipv4Addr; 2] = [
        Ipv4Addr::new(91, 108, 56, 137),
        Ipv4Addr::new(91, 108, 56, 140),
    ];
    match (destination.ip().to_canonical(), destination.port()) {
        (std::net::IpAddr::V4(ip), 443) if DC5.contains(&ip) => Some(5),
        _ => None,
    }
}

async fn wait_for_client_reset(client: &TcpStream) {
    // EPOLLERR distinguishes RST from a TCP read-side EOF, including when
    // client data is already queued and there is no reader during dialing.
    let _ = client
        .async_io(Interest::ERROR, || {
            client
                .take_error()?
                .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
        })
        .await;
}

async fn complete_unless_client_resets<F: Future>(
    client: &TcpStream,
    operation: F,
) -> Option<F::Output> {
    tokio::select! {
        result = operation => Some(result),
        _ = wait_for_client_reset(client) => None,
    }
}

/// Путь для прозрачного перехвата правилами REDIRECT на роутере. Начальный
/// пакет обычного obfuscated2 определяет только формат MTProto.
/// DC и media определяются по SO_ORIGINAL_DST и карте dcOption.
/// Начальный пакет и все последующие байты передаются выбранному узлу без изменений.
pub async fn handle_transparent_client_with_runtime(
    mut stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    runtime: Arc<Runtime>,
    telemetry: ConnectionTelemetry,
) {
    telemetry.set_stage("reading_original_destination");
    let destination = match transparent::original_destination(&stream) {
        Ok(destination) => match destination {
            SocketAddr::V6(address) => address
                .ip()
                .to_ipv4_mapped()
                .map_or(destination, |ip| SocketAddr::new(ip.into(), address.port())),
            SocketAddr::V4(_) => destination,
        },
        Err(error) => {
            warn!(
                "[{}] прозрачное перенаправление: SO_ORIGINAL_DST недоступен: {}",
                peer, error
            );
            return;
        }
    };
    debug!(
        "[{}] исходное назначение прозрачного потока: {}",
        peer, destination
    );
    if destination.port() == config.port
        || !transparent::destination_allowed(
            destination,
            &config.transparent_ports,
            &config.transparent_cidrs,
        )
    {
        debug!(
            "[{}] прозрачное перенаправление отклонено политикой портов/CIDR/self-dial: {}",
            peer, destination
        );
        return;
    }
    telemetry.set_destination(destination, "handshake", "cloudflare_only");
    let _ = stream.set_nodelay(true);

    let handshake_deadline =
        tokio::time::Instant::now() + Duration::from_secs(config.handshake_timeout);
    let first_bytes = match tokio::time::timeout_at(
        handshake_deadline,
        read_initial_prefix(&mut stream, &telemetry),
    )
    .await
    {
        Ok(Ok(prefix)) => prefix,
        Ok(Err(error)) => {
            telemetry.socket_error(&error);
            telemetry.finish("client_read_error", None);
            debug!(
                "[{}] не удалось прочитать начало MTProto-потока: {}",
                peer, error
            );
            return;
        }
        Err(_) => {
            telemetry.finish("stalled", Some("handshake"));
            debug!("[{}] истекло время ожидания начала MTProto-потока", peer);
            return;
        }
    };

    let mut init = [0u8; crate::crypto::HANDSHAKE_LEN];
    init[..INITIAL_PREFIX_LEN].copy_from_slice(&first_bytes);
    match tokio::time::timeout_at(
        handshake_deadline,
        read_client_exact(&mut stream, &mut init[INITIAL_PREFIX_LEN..], &telemetry),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            telemetry.socket_error(&error);
            telemetry.finish("client_read_error", None);
            debug!(
                "[{}] не удалось прочитать начальный пакет obfuscated2: {}",
                peer, error
            );
            return;
        }
        Err(_) => {
            telemetry.finish("stalled", Some("handshake"));
            debug!(
                "[{}] истекло время ожидания начального пакета obfuscated2",
                peer
            );
            return;
        }
    }
    let secret_candidates = runtime
        .dc_map()
        .handshake_secrets_for(destination.ip(), destination.port());
    let Some(init_info) = transparent::parse_client_init_with_secrets(&init, &secret_candidates)
    else {
        telemetry.reject_destination(destination, "invalid_handshake");
        debug!(
            "[{}] неизвестное или повреждённое рукопожатие MTProto для назначения {}",
            peer, destination
        );
        return;
    };
    let (dc, is_media, mode) =
        match resolve_intercept(runtime.dc_map(), &config, destination, &init_info, false) {
            Ok(route) => route,
            Err(reason) => {
                telemetry.reject_destination(destination, reason);
                return;
            }
        };
    telemetry.set_dc(dc, is_media);
    telemetry.set_stage("routing");
    let label = peer;
    let route = routing::Route::new(
        label,
        &config,
        &runtime,
        dc,
        is_media,
        Some(telemetry.clone()),
    );
    let upstream = match complete_unless_client_resets(
        &stream,
        route.connect(destination, mode, true),
    )
    .await
    {
        Some(Some(upstream)) => upstream,
        Some(None) | None => return,
    };
    match upstream {
        Upstream::Ws {
            ws,
            framing,
            route_type,
            feedback,
        } => {
            let (branch, transport) = match route_type {
                "WSS через Cloudflare Worker" => ("fallback", "cloudflare_worker"),
                "WSS через Cloudflare proxy" => ("fallback", "cloudflare_proxy"),
                _ => ("fallback", "unknown_wss"),
            };
            telemetry.select_transport(branch, transport);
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
            } else if let Some(edge) = crate::ws_client::ws_peer(&ws) {
                telemetry.set_upstream(None, edge.ip(), "wss/443");
            }
            let _wss_connection = runtime.stats().wss_connection();
            crate::bridge::bridge_transparent_ws(
                stream,
                *ws,
                init,
                label,
                destination,
                dc,
                is_media,
                init_info.proto,
                framing,
                route_type,
                feedback,
                telemetry.clone(),
                runtime.stats().memory_budget(),
                is_media || dc == 0 || dc_candidate_for_unmapped(destination) == Some(dc),
            )
            .await;
        }
        Upstream::H2 {
            client,
            zone,
            mut route,
        } => {
            telemetry.select_transport("fallback", "cloudflare_h2");
            telemetry.set_upstream(Some(&client.host), client.peer.ip(), "h2/443");
            if let Err(error) = client
                .relay(stream, init, init_info.proto, &mut route, &telemetry)
                .await
            {
                if error.is_upstream_failure() {
                    route.failed(&zone);
                    runtime.stats().record_mtproto_failure(error.stage);
                    if error.http_status == Some(429) {
                        runtime.cf_domain_pool().mark_rate_limited(&zone);
                    }
                    telemetry.set_stage("mtproto_upstream_error");
                }
                warn!(
                    "[{}] DC{}m: HTTP/2 /api через {} закрыт: {}: {}",
                    label, dc, zone, error.stage, error.reason
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{complete_unless_client_resets, dc_candidate_for_unmapped};
    use crate::dc_map::{DcEndpoint, DcMapStore, DcSnapshot, RouteLookupError, lookup_endpoint};
    use std::net::IpAddr;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn unmapped_addresses_cannot_be_confirmed_by_hint_alone() {
        let store = DcMapStore::without_cache("/tmp/tg-transparent-unmapped-test.json");
        for (address, dc) in [
            ("149.154.167.43", 2),
            ("91.108.56.137", 5),
            ("91.108.56.140", 5),
        ] {
            for hint in [None, Some(dc)] {
                let error = store
                    .resolve_for_transparent_with_source(address.parse().unwrap(), 443, true, hint)
                    .unwrap_err();
                assert_eq!(error, RouteLookupError::AddressNotListed, "{address}");
            }
        }
    }

    #[test]
    fn dc2_media_80_443_and_5222_ignore_unsecret_padding_without_weakening_proxy_checks() {
        use crate::crypto::{ProtoTag, generate_client_handshake, generate_relay_init};
        use crate::transparent::{parse_client_init, parse_client_init_with_secrets};

        let store = DcMapStore::without_cache("unused");
        let address = "149.154.167.151".parse().unwrap();
        for port in [80, 443, 5222] {
            for padding in [0, 222, 572, -222, -572] {
                let packet = generate_relay_init(ProtoTag::Intermediate, padding);
                let init = parse_client_init(&packet).unwrap();
                let (endpoint, _) = store
                    .resolve_transparent_client(address, port, &init)
                    .unwrap();
                assert_eq!(
                    (endpoint.id, endpoint.media_only, endpoint.port),
                    (2, true, port)
                );
            }
            for (dc, expected) in [
                (222, RouteLookupError::MediaFlagMismatch),
                (572, RouteLookupError::MediaFlagMismatch),
                (-222, RouteLookupError::DcMismatch),
                (-572, RouteLookupError::DcMismatch),
            ] {
                let secret = vec![0x12, 0x34, 0x56, 0x78];
                let (packet, _, _) = generate_client_handshake(&secret, dc, ProtoTag::Intermediate);
                let init = parse_client_init_with_secrets(&packet, &[secret]).unwrap();
                assert_eq!(
                    store.resolve_transparent_client(address, port, &init),
                    Err(expected)
                );
            }
        }
    }

    #[test]
    fn official_regular_dc_option_keeps_media_session_and_media_only_validation() {
        let now = 1_800_000_000;
        let regular = DcEndpoint {
            id: 2,
            address: "149.154.167.151".parse::<IpAddr>().unwrap(),
            port: 443,
            ipv6: false,
            media_only: false,
            tcpo_only: false,
            cdn: false,
            is_static: false,
            this_port_only: false,
            secret: None,
            last_seen: now,
        };
        let snapshot = DcSnapshot {
            schema_version: 1,
            fetched_at: now,
            config_date: now,
            config_expires: now + 86_400,
            this_dc: 2,
            endpoints: vec![regular],
        };
        let route = lookup_endpoint(
            &snapshot,
            "149.154.167.151".parse().unwrap(),
            443,
            true,
            Some(2),
        )
        .unwrap();
        assert!(!route.media_only);

        let mut media_only_snapshot = snapshot;
        media_only_snapshot.endpoints[0].media_only = true;
        assert_eq!(
            lookup_endpoint(
                &media_only_snapshot,
                "149.154.167.151".parse().unwrap(),
                443,
                false,
                Some(2),
            ),
            Err(RouteLookupError::MediaFlagMismatch)
        );
    }

    #[test]
    fn unmapped_cloudflare_route_requires_the_exact_verified_endpoint() {
        for address in [
            "91.108.56.137:443",
            "[::ffff:91.108.56.137]:443",
            "91.108.56.140:443",
            "[::ffff:91.108.56.140]:443",
        ] {
            assert_eq!(dc_candidate_for_unmapped(address.parse().unwrap()), Some(5));
        }
        for address in [
            "91.108.56.137:5222",
            "91.108.56.140:5222",
            "91.108.56.141:443",
            "8.8.8.8:443",
            "149.154.167.199:443",
            "[2001:b28:f23c:f001::be]:443",
        ] {
            assert_eq!(dc_candidate_for_unmapped(address.parse().unwrap()), None);
        }
    }

    #[tokio::test]
    async fn reset_client_cancels_pending_route_selection() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (proxy_side, _) = listener.accept().await.unwrap();
        socket2::SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();

        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_for_operation = Arc::clone(&dropped);
        let operation = async move {
            let _drop_flag = DropFlag(dropped_for_operation);
            std::future::pending::<()>().await;
        };
        let task =
            tokio::spawn(
                async move { complete_unless_client_resets(&proxy_side, operation).await },
            );
        drop(client);

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap(),
            None
        );
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn tcp_half_close_does_not_cancel_pending_route_selection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (proxy_side, _) = listener.accept().await.unwrap();
        client.shutdown().await.unwrap();

        let result = complete_unless_client_resets(&proxy_side, async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            7
        })
        .await;

        assert_eq!(result, Some(7));
    }
}

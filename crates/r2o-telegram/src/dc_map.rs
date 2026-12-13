use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

const CACHE_SCHEMA_VERSION: u32 = 1;
const CACHE_MAX_BYTES: u64 = 1024 * 1024;
const CACHE_MAX_OPTIONS: usize = 512;
const CACHE_MAX_AGE_SECS: i64 = 90 * 24 * 60 * 60;
const RETAIN_OLD_OPTION_SECS: i64 = 90 * 24 * 60 * 60;
const FUTURE_CLOCK_TOLERANCE_SECS: i64 = 5 * 60;

static TEMP_FILE_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

/// Одна запись `dcOption`, полученная из официального `help.getConfig`.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcEndpoint {
    pub id: u32,
    pub address: IpAddr,
    pub port: u16,
    pub ipv6: bool,
    pub media_only: bool,
    pub tcpo_only: bool,
    pub cdn: bool,
    pub is_static: bool,
    pub this_port_only: bool,
    pub secret: Option<String>,
    pub last_seen: i64,
}

impl fmt::Debug for DcEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DcEndpoint")
            .field("id", &self.id)
            .field("address", &self.address)
            .field("port", &self.port)
            .field("ipv6", &self.ipv6)
            .field("media_only", &self.media_only)
            .field("tcpo_only", &self.tcpo_only)
            .field("cdn", &self.cdn)
            .field("is_static", &self.is_static)
            .field("this_port_only", &self.this_port_only)
            .field("secret_present", &self.secret.is_some())
            .field("last_seen", &self.last_seen)
            .finish()
    }
}

/// Проверенная копия конфигурации DC с датой получения и исходным сроком действия.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcSnapshot {
    pub schema_version: u32,
    pub fetched_at: i64,
    pub config_date: i64,
    pub config_expires: i64,
    pub this_dc: u32,
    pub endpoints: Vec<DcEndpoint>,
}

impl fmt::Debug for DcSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DcSnapshot")
            .field("schema_version", &self.schema_version)
            .field("fetched_at", &self.fetched_at)
            .field("config_date", &self.config_date)
            .field("config_expires", &self.config_expires)
            .field("this_dc", &self.this_dc)
            .field("endpoint_count", &self.endpoints.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteLookupError {
    AddressNotListed,
    PortNotAllowed,
    MediaFlagMismatch,
    DcMismatch,
    CdnEndpoint,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteMapSource {
    OfficialCache,
    BuiltInFallback,
}

impl RouteMapSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OfficialCache => "официальный кэш help.getConfig",
            Self::BuiltInFallback => "встроенная точная резервная карта",
        }
    }
}

impl fmt::Display for RouteLookupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AddressNotListed => "адрес отсутствует в проверенной карте Telegram DC",
            Self::PortNotAllowed => "адрес разрешён только на другом порту",
            Self::MediaFlagMismatch => "признак media не совпадает с dcOption",
            Self::DcMismatch => "DC из рукопожатия не совпадает с dcOption",
            Self::CdnEndpoint => "адрес относится к CDN DC и не подходит для обычного MTProto",
            Self::Ambiguous => "для адреса найдено несколько несовместимых dcOption",
        })
    }
}

impl std::error::Error for RouteLookupError {}

/// Кэш с резервной точной картой для первого запуска и offline-режима.
pub struct DcMapStore {
    path: PathBuf,
    snapshot: RwLock<Option<Arc<DcSnapshot>>>,
    refresh_requested: Notify,
}

/// Получить точные пары адрес/порт из проверенной карты для набора nft.
/// Адреса CDN обслуживает только Worker с точным назначением.
pub fn endpoint_pairs(snapshot: &DcSnapshot, allowed_ports: &[u16]) -> Vec<(IpAddr, u16)> {
    let mut pairs = BTreeSet::new();
    for endpoint in &snapshot.endpoints {
        let ports = if endpoint.this_port_only {
            vec![endpoint.port]
        } else {
            allowed_ports.to_vec()
        };
        for port in ports {
            if !crate::transparent::supports_destination_port(port, allowed_ports)
                || (port == 80 && (endpoint.this_port_only || endpoint.tcpo_only || endpoint.cdn))
                || (endpoint.this_port_only && port != endpoint.port)
            {
                continue;
            }
            pairs.insert((endpoint.address, port));
        }
    }
    pairs.into_iter().collect()
}

/// Атомарно опубликовать проверенные пары для платформенного адаптера.
pub fn write_endpoint_manifest(
    path: &Path,
    snapshot: &DcSnapshot,
    allowed_ports: &[u16],
) -> Result<usize, String> {
    validate_snapshot(snapshot, unix_time())?;
    let pairs = endpoint_pairs(snapshot, allowed_ports);
    if pairs.is_empty() {
        return Err("в проверенной карте DC нет допустимых пар IP и TCP-порта".to_string());
    }
    let mut contents = format!(
        "r2o-tg-dc-options-v1 {} {}\n",
        snapshot.config_date, snapshot.fetched_at
    );
    for (address, port) in &pairs {
        contents.push_str(&format!("{address} {port}\n"));
    }
    let contents = contents.into_bytes();
    let same_regular_file = fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.file_type().is_file())
        && fs::read(path).is_ok_and(|current| current == contents);
    if !same_regular_file {
        atomic_write(path, &contents)
            .map_err(|error| format!("не удалось атомарно сохранить пары для nft: {error}"))?;
    }
    Ok(pairs.len())
}

impl DcMapStore {
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let now = unix_time();
        let snapshot = read_valid_snapshot(&path, now)
            .or_else(|| read_valid_snapshot(&last_good_path(&path), now))
            .map(|(snapshot, augmented)| {
                if augmented && let Ok(bytes) = serde_json::to_vec_pretty(&snapshot) {
                    let _ = atomic_write(&path, &bytes);
                }
                Arc::new(snapshot)
            });
        Self {
            path,
            snapshot: RwLock::new(snapshot),
            refresh_requested: Notify::new(),
        }
    }

    pub fn without_cache(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            snapshot: RwLock::new(None),
            refresh_requested: Notify::new(),
        }
    }

    pub fn current(&self) -> Option<Arc<DcSnapshot>> {
        self.snapshot
            .read()
            .ok()
            .and_then(|snapshot| snapshot.as_ref().map(Arc::clone))
    }

    /// Allow a firewall map pair outside the static CIDRs only for its published port.
    pub(crate) fn has_exact_endpoint(&self, destination: std::net::SocketAddr) -> bool {
        self.current().is_some_and(|snapshot| {
            unix_time().saturating_sub(snapshot.fetched_at) <= CACHE_MAX_AGE_SECS
                && snapshot.endpoints.iter().any(|ep| {
                    ep.address.to_canonical() == destination.ip() && ep.port == destination.port()
                })
        })
    }

    /// Вернуть уникальные секреты точных TCP-only опций для разбора рукопожатия.
    pub fn handshake_secrets_for(&self, address: IpAddr, original_port: u16) -> Vec<Vec<u8>> {
        self.handshake_secrets_for_at(address, original_port, unix_time())
    }

    /// То же с явным временем, как C `tg_dc_handshake_secrets(snapshot, ..., now)`.
    pub fn handshake_secrets_for_at(
        &self,
        address: IpAddr,
        original_port: u16,
        now: i64,
    ) -> Vec<Vec<u8>> {
        let Some(snapshot) = self.current() else {
            return Vec::new();
        };
        if original_port == 0 {
            return Vec::new();
        }
        if now >= snapshot.fetched_at && now - snapshot.fetched_at > CACHE_MAX_AGE_SECS {
            return Vec::new();
        }
        // C `destination_equals`: IPv4-mapped IPv6 сравнивается как IPv4.
        let address = match address {
            IpAddr::V6(ip) => ip
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(ip)),
            IpAddr::V4(_) => address,
        };

        let mut secrets = Vec::new();
        for endpoint in snapshot.endpoints.iter().filter(|endpoint| {
            endpoint.address == address
                && endpoint.tcpo_only
                && (!endpoint.this_port_only || endpoint.port == original_port)
        }) {
            let Some(secret) = &endpoint.secret else {
                continue;
            };
            let Ok(secret) = hex::decode(secret) else {
                continue;
            };
            if secret.is_empty() {
                continue;
            }
            if !secrets.contains(&secret) {
                secrets.push(secret);
            }
        }
        secrets
    }

    pub fn refresh_due(&self, now: i64, refresh_secs: u64) -> bool {
        self.next_refresh_in(now, refresh_secs).is_zero()
    }

    pub(crate) fn next_refresh_in(&self, now: i64, refresh_secs: u64) -> Duration {
        self.current().map_or(Duration::ZERO, |cached| {
            let age = now.saturating_sub(cached.fetched_at).max(0) as u64;
            let until_expiry = cached.config_expires.saturating_sub(now).max(0) as u64;
            Duration::from_secs(refresh_secs.saturating_sub(age).min(until_expiry))
        })
    }

    pub(crate) fn request_refresh(&self) {
        self.refresh_requested.notify_one();
    }

    pub(crate) async fn wait_for_refresh_request(&self) {
        self.refresh_requested.notified().await;
    }

    /// Точный поиск сначала использует последнюю проверенную конфигурацию,
    /// затем компактную встроенную карту. CIDR для назначения DC не применяется.
    pub fn resolve(
        &self,
        address: IpAddr,
        original_port: u16,
        media_hint: bool,
        dc_hint: Option<u32>,
    ) -> Result<DcEndpoint, RouteLookupError> {
        self.resolve_with_source(address, original_port, media_hint, dc_hint)
            .map(|(endpoint, _)| endpoint)
    }

    pub fn resolve_with_source(
        &self,
        address: IpAddr,
        original_port: u16,
        media_hint: bool,
        dc_hint: Option<u32>,
    ) -> Result<(DcEndpoint, RouteMapSource), RouteLookupError> {
        self.resolve_with_source_policy(address, original_port, Some(media_hint), dc_hint, false)
    }

    /// Разрешает официальный CDN endpoint только для прозрачного TCP-маршрута.
    /// Обычный resolver остаётся закрытым для CDN, чтобы не направлять его через WSS.
    pub fn resolve_for_transparent_with_source(
        &self,
        address: IpAddr,
        original_port: u16,
        media_hint: bool,
        dc_hint: Option<u32>,
    ) -> Result<(DcEndpoint, RouteMapSource), RouteLookupError> {
        self.resolve_with_source_policy(address, original_port, Some(media_hint), dc_hint, true)
    }

    pub(crate) fn resolve_transparent_client(
        &self,
        address: IpAddr,
        original_port: u16,
        init: &crate::transparent::ClientInit,
    ) -> Result<(DcEndpoint, RouteMapSource), RouteLookupError> {
        let media_hint = init.used_official_secret.then_some(init.is_media);
        self.resolve_with_source_policy(
            address.to_canonical(),
            original_port,
            media_hint,
            init.dc,
            true,
        )
    }

    fn resolve_with_source_policy(
        &self,
        address: IpAddr,
        original_port: u16,
        media_hint: Option<bool>,
        dc_hint: Option<u32>,
        allow_cdn: bool,
    ) -> Result<(DcEndpoint, RouteMapSource), RouteLookupError> {
        if let Some(snapshot) = self.current()
            && unix_time().saturating_sub(snapshot.fetched_at) <= CACHE_MAX_AGE_SECS
        {
            match lookup_endpoint_with_policy(
                &snapshot,
                address,
                original_port,
                media_hint,
                dc_hint,
                allow_cdn,
            ) {
                Ok(endpoint) => return Ok((endpoint, RouteMapSource::OfficialCache)),
                Err(RouteLookupError::AddressNotListed) => {}
                Err(error) => return Err(error),
            }
        }

        let (id, media_only) = crate::config::default_dc_route_for_ip(address)
            .or_else(|| {
                // The embedded Telegram engine also tracks exact media endpoints.
                // Its address table carries no permission for other ports.
                if original_port != 443 {
                    return None;
                }
                tg_ws_proxy_rs::inbound::socks::DC_IPS
                    .iter()
                    .find(|(_, ip)| *ip == address)
                    .map(|&(dc, _)| (u32::from(dc.unsigned_abs()), dc < 0))
            })
            .ok_or(RouteLookupError::AddressNotListed)?;
        if media_only && media_hint == Some(false) {
            return Err(RouteLookupError::MediaFlagMismatch);
        }
        if dc_hint.is_some_and(|hint| hint != id) {
            return Err(RouteLookupError::DcMismatch);
        }
        Ok((
            DcEndpoint {
                id,
                address,
                port: original_port,
                ipv6: address.is_ipv6(),
                media_only,
                tcpo_only: false,
                cdn: false,
                is_static: true,
                this_port_only: false,
                secret: None,
                last_seen: 0,
            },
            RouteMapSource::BuiltInFallback,
        ))
    }

    pub(crate) fn mtproto_destination(&self, dc: u32, media: bool) -> Option<std::net::SocketAddr> {
        if let Some(snapshot) = self.current()
            && unix_time().saturating_sub(snapshot.fetched_at) <= CACHE_MAX_AGE_SECS
            && let Some(endpoint) = snapshot
                .endpoints
                .iter()
                .filter(|endpoint| {
                    endpoint.id == dc
                        && !endpoint.cdn
                        && !endpoint.tcpo_only
                        && endpoint.secret.is_none()
                        && (!endpoint.media_only || media)
                        && endpoint.port == 443
                })
                .min_by_key(|endpoint| {
                    (
                        endpoint.media_only != media,
                        endpoint.ipv6,
                        !endpoint.is_static,
                    )
                })
        {
            return Some(std::net::SocketAddr::new(endpoint.address, endpoint.port));
        }
        crate::config::mtproto_bootstrap_ip(dc, media).map(|ip| std::net::SocketAddr::new(ip, 443))
    }

    pub(crate) fn worker_media_fallback(
        &self,
        dc: u32,
        destination: std::net::SocketAddr,
    ) -> Option<IpAddr> {
        if destination.port() != 443 {
            return None;
        }
        let primary = self.resolve(destination.ip(), 443, true, Some(dc)).ok()?;
        if primary.port != 443
            || !primary.media_only
            || primary.tcpo_only
            || primary.this_port_only
            || primary.secret.is_some()
        {
            return None;
        }
        self.mtproto_destination(dc, false)
            .filter(|&peer| peer != destination)
            .map(|peer| peer.ip())
    }

    /// Принимает только полную, структурно корректную конфигурацию.
    /// Ошибка проверки или записи оставляет активную last-known-good карту нетронутой.
    pub fn install(&self, incoming: DcSnapshot, now: i64) -> Result<DcSnapshot, String> {
        validate_snapshot(&incoming, now)?;
        let previous = self.current();
        let merged = merge_optional(previous.as_deref(), &incoming, now)?;
        persist_snapshot(&self.path, previous.as_deref(), &merged)?;
        let mut current = self
            .snapshot
            .write()
            .map_err(|_| "не удалось заблокировать карту DC".to_string())?;
        *current = Some(Arc::new(merged.clone()));
        Ok(merged)
    }
}

pub fn lookup_endpoint(
    snapshot: &DcSnapshot,
    address: IpAddr,
    original_port: u16,
    media_hint: bool,
    dc_hint: Option<u32>,
) -> Result<DcEndpoint, RouteLookupError> {
    lookup_endpoint_with_policy(
        snapshot,
        address,
        original_port,
        Some(media_hint),
        dc_hint,
        false,
    )
}

fn lookup_endpoint_with_policy(
    snapshot: &DcSnapshot,
    address: IpAddr,
    original_port: u16,
    media_hint: Option<bool>,
    dc_hint: Option<u32>,
    allow_cdn: bool,
) -> Result<DcEndpoint, RouteLookupError> {
    let for_address = snapshot
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.address == address);
    if for_address.clone().next().is_none() {
        return Err(RouteLookupError::AddressNotListed);
    }

    let for_port =
        for_address.filter(|endpoint| !endpoint.this_port_only || endpoint.port == original_port);
    if for_port.clone().next().is_none() {
        return Err(RouteLookupError::PortNotAllowed);
    }

    let use_exact_port = media_hint.is_none()
        && for_port
            .clone()
            .any(|endpoint| endpoint.port == original_port);
    let for_media = for_port.filter(|endpoint| {
        (!use_exact_port || endpoint.port == original_port)
            && (!endpoint.media_only || media_hint != Some(false))
    });
    if for_media.clone().next().is_none() {
        return Err(RouteLookupError::MediaFlagMismatch);
    }

    let mut for_dc = for_media.filter(|endpoint| dc_hint.is_none_or(|hint| endpoint.id == hint));
    let first = for_dc.next().ok_or(RouteLookupError::DcMismatch)?;
    if !allow_cdn && first.cdn && for_dc.clone().all(|endpoint| endpoint.cdn) {
        return Err(RouteLookupError::CdnEndpoint);
    }
    if for_dc.clone().any(|endpoint| {
        endpoint.id != first.id
            || endpoint.media_only != first.media_only
            || endpoint.cdn != first.cdn
            || (media_hint.is_none() && endpoint.tcpo_only != first.tcpo_only)
    }) {
        return Err(RouteLookupError::Ambiguous);
    }

    let selected = if first.this_port_only && first.port == original_port {
        first
    } else {
        for_dc
            .find(|endpoint| endpoint.this_port_only && endpoint.port == original_port)
            .unwrap_or(first)
    };
    Ok(selected.clone())
}

pub fn validate_snapshot(snapshot: &DcSnapshot, now: i64) -> Result<(), String> {
    if snapshot.schema_version != CACHE_SCHEMA_VERSION {
        return Err("версия схемы кэша DC не поддерживается".to_string());
    }
    if snapshot.fetched_at <= 0 || snapshot.fetched_at > now + FUTURE_CLOCK_TOLERANCE_SECS {
        return Err("дата получения карты DC некорректна".to_string());
    }
    if snapshot.config_date <= 0 || snapshot.config_date > now + FUTURE_CLOCK_TOLERANCE_SECS {
        return Err("дата конфигурации Telegram некорректна".to_string());
    }
    if snapshot.config_expires <= snapshot.config_date || !(1..=999).contains(&snapshot.this_dc) {
        return Err("срок или текущий DC в конфигурации Telegram некорректны".to_string());
    }
    if snapshot.endpoints.is_empty() || snapshot.endpoints.len() > CACHE_MAX_OPTIONS {
        return Err("число адресов DC вне допустимого диапазона".to_string());
    }

    for endpoint in &snapshot.endpoints {
        if !(1..=999).contains(&endpoint.id) || endpoint.port == 0 {
            return Err("идентификатор DC или порт некорректен".to_string());
        }
        if endpoint.ipv6 != endpoint.address.is_ipv6() || !is_public_address(endpoint.address) {
            return Err("IP-адрес dcOption некорректен".to_string());
        }
        if endpoint.last_seen <= 0 || endpoint.last_seen > now + FUTURE_CLOCK_TOLERANCE_SECS {
            return Err("дата подтверждения адреса DC некорректна".to_string());
        }
        if endpoint.secret.as_ref().is_some_and(|secret| {
            secret.len() > 512 || secret.len() % 2 != 0 || hex::decode(secret).is_err()
        }) {
            return Err("секрет dcOption имеет неверный формат".to_string());
        }
    }

    if !has_primary_coverage(&snapshot.endpoints) {
        return Err("ответ help.getConfig неполный: отсутствует основной IPv4 DC".to_string());
    }
    Ok(())
}

pub fn merge_snapshots(
    previous: &DcSnapshot,
    incoming: &DcSnapshot,
    now: i64,
) -> Result<DcSnapshot, String> {
    merge_optional(Some(previous), incoming, now)
}

fn merge_optional(
    previous: Option<&DcSnapshot>,
    incoming: &DcSnapshot,
    now: i64,
) -> Result<DcSnapshot, String> {
    validate_snapshot(incoming, now)?;
    if let Some(previous) = previous {
        if incoming.config_date < previous.config_date {
            return Err("ответ help.getConfig старше уже сохранённой конфигурации".to_string());
        }
    }
    let mut merged = incoming.clone();

    if let Some(previous) = previous {
        for old in &previous.endpoints {
            let replaced_by_new_option = incoming.endpoints.iter().any(|new| {
                new.address == old.address
                    && new.port == old.port
                    && (new.id != old.id
                        || new.media_only != old.media_only
                        || new.tcpo_only != old.tcpo_only
                        || new.cdn != old.cdn
                        || new.this_port_only != old.this_port_only)
            });
            if replaced_by_new_option || now.saturating_sub(old.last_seen) > RETAIN_OLD_OPTION_SECS
            {
                continue;
            }
            if !merged
                .endpoints
                .iter()
                .any(|new| same_option_identity(new, old))
            {
                merged.endpoints.push(old.clone());
            }
        }
    }

    append_builtin_endpoints(&mut merged, now)?;
    merged.endpoints.sort_by_key(|endpoint| {
        (
            endpoint.id,
            endpoint.address,
            endpoint.port,
            endpoint.media_only,
            endpoint.cdn,
            endpoint.this_port_only,
        )
    });
    if merged.endpoints.len() > CACHE_MAX_OPTIONS {
        return Err("объединённая карта DC превышает допустимый размер".to_string());
    }
    validate_snapshot(&merged, now)?;
    Ok(merged)
}

/// Встроенные адреса C `dc_map.c:builtin_endpoints`.
const BUILTIN_ENDPOINTS: &[(u32, &str, bool)] = &[
    (1, "149.154.175.50", false),
    (1, "149.154.175.51", false),
    (1, "149.154.175.52", true),
    (1, "149.154.175.53", false),
    (1, "149.154.175.54", false),
    (2, "149.154.167.41", false),
    (2, "149.154.167.50", false),
    (2, "149.154.167.51", false),
    (2, "149.154.167.220", false),
    (2, "95.161.76.100", false),
    (2, "149.154.167.151", true),
    (2, "149.154.167.222", true),
    (2, "149.154.167.223", true),
    (2, "149.154.162.123", true),
    (3, "149.154.175.100", false),
    (3, "149.154.175.101", false),
    (3, "149.154.175.102", true),
    (4, "149.154.167.91", false),
    (4, "149.154.167.43", true),
    (4, "149.154.167.92", false),
    (4, "149.154.164.250", true),
    (4, "149.154.166.120", true),
    (4, "149.154.166.121", true),
    (4, "149.154.167.118", true),
    (4, "149.154.165.111", true),
    (5, "91.108.56.100", false),
    (5, "91.108.56.101", false),
    (5, "91.108.56.116", false),
    (5, "91.108.56.126", false),
    (5, "149.154.171.5", false),
    (5, "91.108.56.102", true),
    (5, "91.108.56.128", true),
    (5, "91.108.56.151", true),
    (203, "91.105.192.100", false),
    (1, "2001:b28:f23d:f001::a", false),
    (2, "2001:67c:4e8:f002::a", false),
    (3, "2001:b28:f23d:f003::a", false),
    (4, "2001:67c:4e8:f004::a", false),
    (5, "2001:b28:f23f:f005::a", false),
];

fn append_builtin_endpoints(snapshot: &mut DcSnapshot, now: i64) -> Result<(), String> {
    for &(id, address, media_only) in BUILTIN_ENDPOINTS {
        let address: IpAddr = address
            .parse()
            .map_err(|error| format!("встроенный адрес DC: {error}"))?;
        let builtin = DcEndpoint {
            id,
            address,
            port: 443,
            ipv6: address.is_ipv6(),
            media_only,
            tcpo_only: false,
            cdn: false,
            is_static: true,
            this_port_only: false,
            secret: None,
            last_seen: now,
        };
        let mut duplicate = false;
        let mut conflict = false;
        for known in &snapshot.endpoints {
            if known.address != builtin.address {
                continue;
            }
            if same_route(known, &builtin) {
                duplicate = true;
            } else {
                conflict = true;
            }
        }
        if duplicate || conflict {
            continue;
        }
        if snapshot.endpoints.len() == CACHE_MAX_OPTIONS {
            return Err("встроенная карта DC превышает допустимый размер".to_string());
        }
        snapshot.endpoints.push(builtin);
    }
    Ok(())
}

fn same_route(left: &DcEndpoint, right: &DcEndpoint) -> bool {
    left.id == right.id
        && left.media_only == right.media_only
        && left.tcpo_only == right.tcpo_only
        && left.cdn == right.cdn
        && left.this_port_only == right.this_port_only
}

fn same_option_identity(left: &DcEndpoint, right: &DcEndpoint) -> bool {
    left.id == right.id
        && left.address == right.address
        && left.port == right.port
        && left.media_only == right.media_only
        && left.tcpo_only == right.tcpo_only
        && left.cdn == right.cdn
        && left.this_port_only == right.this_port_only
        && left.secret == right.secret
}

fn has_primary_coverage(endpoints: &[DcEndpoint]) -> bool {
    (1..=5).all(|dc| {
        endpoints
            .iter()
            .any(|endpoint| endpoint.id == dc && !endpoint.media_only && !endpoint.cdn)
    })
}

pub(crate) fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => !ipv4_non_global(ip),
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            if octets[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                return !ipv4_non_global(std::net::Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ));
            }
            octets != [0; 16]
                && !(octets[..15] == [0; 15] && octets[15] == 1)
                && (octets[0] & 0xfe) != 0xfc
                && octets[0] != 0xff
                && !(octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80)
                && !(octets[0] == 0x20
                    && octets[1] == 0x01
                    && octets[2] == 0x0d
                    && octets[3] == 0xb8)
        }
    }
}

/// C `ipv4_non_global`: точный список непубличных диапазонов D2O.
fn ipv4_non_global(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || o[0] >= 224
        || (o[0] == 100 && (o[1] & 0xc0) == 0x40)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && (o[1] == 168 || (o[1] == 0 && (o[2] == 0 || o[2] == 2))))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19 || (o[1] == 51 && o[2] == 100)))
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

fn read_valid_snapshot(path: &Path, now: i64) -> Option<(DcSnapshot, bool)> {
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() > CACHE_MAX_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(CACHE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > CACHE_MAX_BYTES {
        return None;
    }
    let mut snapshot: DcSnapshot = serde_json::from_slice(&bytes).ok()?;
    validate_snapshot(&snapshot, now).ok()?;
    let before = snapshot.endpoints.len();
    append_builtin_endpoints(&mut snapshot, now).ok()?;
    validate_snapshot(&snapshot, now).ok()?;
    let augmented = snapshot.endpoints.len() != before;
    Some((snapshot, augmented))
}

fn persist_snapshot(
    path: &Path,
    previous: Option<&DcSnapshot>,
    incoming: &DcSnapshot,
) -> Result<(), String> {
    let encoded = serde_json::to_vec_pretty(incoming)
        .map_err(|error| format!("не удалось подготовить кэш DC: {error}"))?;
    let backup = last_good_path(path);
    if let Some(previous) = previous {
        let previous_bytes = serde_json::to_vec_pretty(previous)
            .map_err(|error| format!("не удалось подготовить last-known-good кэш DC: {error}"))?;
        atomic_write(&backup, &previous_bytes)
            .map_err(|error| format!("не удалось сохранить last-known-good кэш DC: {error}"))?;
    }
    atomic_write(path, &encoded)
        .map_err(|error| format!("не удалось атомарно сохранить кэш DC: {error}"))
}

fn last_good_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.last-good", path.display()))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("telegram-dc-map"))
        .to_string_lossy();
    let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let write_result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        DcEndpoint, DcMapStore, DcSnapshot, RouteLookupError, endpoint_pairs, lookup_endpoint,
        merge_snapshots, unix_time, validate_snapshot, write_endpoint_manifest,
    };

    fn endpoint(
        id: u32,
        ip: &str,
        media_only: bool,
        cdn: bool,
        this_port_only: bool,
    ) -> DcEndpoint {
        DcEndpoint {
            id,
            address: ip.parse().unwrap(),
            port: 443,
            ipv6: ip.contains(':'),
            media_only,
            tcpo_only: true,
            cdn,
            is_static: true,
            this_port_only,
            secret: Some("aabbccdd".to_string()),
            last_seen: 1_797_000_000,
        }
    }

    fn complete(endpoints: Vec<DcEndpoint>) -> DcSnapshot {
        DcSnapshot {
            schema_version: 1,
            fetched_at: 1_797_000_000,
            config_date: 1_797_000_000,
            config_expires: 1_797_086_400,
            this_dc: 2,
            endpoints,
        }
    }

    fn primary_endpoints() -> Vec<DcEndpoint> {
        (1..=5)
            .map(|id| endpoint(id, &format!("149.154.160.{id}"), false, false, false))
            .collect()
    }

    fn endpoint_at(
        id: u32,
        ip: &str,
        media_only: bool,
        cdn: bool,
        this_port_only: bool,
        last_seen: i64,
    ) -> DcEndpoint {
        let mut endpoint = endpoint(id, ip, media_only, cdn, this_port_only);
        endpoint.last_seen = last_seen;
        endpoint
    }

    fn primary_endpoints_at(now: i64) -> Vec<DcEndpoint> {
        (1..=5)
            .map(|id| endpoint_at(id, &format!("149.154.160.{id}"), false, false, false, now))
            .collect()
    }

    fn current_complete(endpoints: Vec<DcEndpoint>) -> DcSnapshot {
        let now = unix_time();
        DcSnapshot {
            schema_version: 1,
            fetched_at: now,
            config_date: now,
            config_expires: now + 86_400,
            this_dc: 2,
            endpoints,
        }
    }

    #[test]
    fn only_a_known_ordinary_media_endpoint_can_use_another_worker_destination() {
        let map = super::DcMapStore::without_cache("unused");
        let known = "149.154.175.102:443".parse().unwrap();
        assert_eq!(
            map.worker_media_fallback(3, known),
            Some("149.154.175.100".parse().unwrap())
        );
        assert!(map.worker_media_fallback(2, known).is_none());
        for addr in [
            "149.154.175.102:5222",
            "149.154.175.100:443",
            "192.0.2.1:443",
        ] {
            assert!(
                map.worker_media_fallback(3, addr.parse().unwrap())
                    .is_none()
            );
        }
    }

    #[test]
    fn обновление_карты_ждёт_только_до_истечения_конфигурации() {
        let store = DcMapStore::without_cache("/tmp/r2o-test-dc-refresh-unused.json");
        let mut snapshot = complete(primary_endpoints());
        let now = snapshot.fetched_at;
        snapshot.config_expires = now + 120;
        *store.snapshot.write().unwrap() = Some(std::sync::Arc::new(snapshot));
        assert_eq!(store.next_refresh_in(now, 21_600).as_secs(), 120);
        assert_eq!(store.next_refresh_in(now + 90, 21_600).as_secs(), 30);
        assert!(store.refresh_due(now + 120, 21_600));
        assert_eq!(store.next_refresh_in(now, 110).as_secs(), 110);
    }

    #[tokio::test(start_paused = true)]
    async fn запросы_обновления_карты_копятся_не_больше_одного() {
        let store = DcMapStore::without_cache("/tmp/r2o-test-dc-notify-unused.json");
        store.request_refresh();
        store.request_refresh();
        let limit = std::time::Duration::from_secs(1);
        assert!(
            tokio::time::timeout(limit, store.wait_for_refresh_request())
                .await
                .is_ok()
        );
        assert!(
            tokio::time::timeout(limit, store.wait_for_refresh_request())
                .await
                .is_err()
        );
    }

    #[test]
    fn nft_pairs_respect_endpoint_transport_and_port_flags() {
        let mut endpoints = primary_endpoints();
        let mut media = endpoint(2, "149.154.175.52", true, false, false);
        media.port = 443;
        endpoints.push(media);
        let mut exact_port = endpoint(2, "149.154.167.151", true, false, true);
        exact_port.port = 5222;
        endpoints.push(exact_port);
        endpoints.push(endpoint(2, "149.154.167.152", false, true, false));
        let mut tcp_only_without_secret = endpoint(3, "149.154.167.153", false, false, false);
        tcp_only_without_secret.secret = None;
        endpoints.push(tcp_only_without_secret);
        let mut ipv6 = endpoint(4, "2001:db8::4", false, false, false);
        ipv6.tcpo_only = false;
        ipv6.secret = None;
        endpoints.push(ipv6);
        let mut legacy_port = endpoint(5, "149.154.167.155", false, false, true);
        legacy_port.port = 80;
        endpoints.push(legacy_port);

        let pairs = endpoint_pairs(&complete(endpoints), &[80, 443, 5222]);
        assert!(!pairs.contains(&("149.154.175.52".parse().unwrap(), 80)));
        assert!(pairs.contains(&("2001:db8::4".parse().unwrap(), 80)));
        assert!(pairs.contains(&("149.154.175.52".parse().unwrap(), 443)));
        assert!(pairs.contains(&("149.154.175.52".parse().unwrap(), 5222)));
        assert!(pairs.contains(&("149.154.167.151".parse().unwrap(), 5222)));
        assert!(!pairs.contains(&("149.154.167.151".parse().unwrap(), 443)));
        assert!(pairs.contains(&("149.154.167.152".parse().unwrap(), 443)));
        assert!(pairs.contains(&("149.154.167.152".parse().unwrap(), 5222)));
        assert!(pairs.contains(&("149.154.167.153".parse().unwrap(), 443)));
        assert!(pairs.contains(&("2001:db8::4".parse().unwrap(), 443)));
        assert!(!pairs.contains(&("149.154.167.155".parse().unwrap(), 80)));
    }

    #[test]
    fn endpoint_manifest_is_atomic_and_keeps_last_good_on_invalid_policy() {
        let directory = test_directory("endpoint-manifest");
        let path = directory.join("telegram-dc-endpoints.tsv");
        let snapshot = current_complete(primary_endpoints_at(unix_time()));
        let count = write_endpoint_manifest(&path, &snapshot, &[443, 5222]).unwrap();
        let previous = fs::read_to_string(&path).unwrap();
        assert_eq!(count, 10);
        assert!(previous.starts_with("r2o-tg-dc-options-v1 "));
        assert!(previous.contains("149.154.160.1 443\n"));
        assert!(!previous.lines().any(|line| line.ends_with(" 80")));
        assert!(write_endpoint_manifest(&path, &snapshot, &[0]).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), previous);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn unlisted_observed_endpoints_stay_fail_closed() {
        let directory = test_directory("unlisted-observed");
        let store = DcMapStore::without_cache(directory.join("map.json"));
        let now = unix_time();
        store
            .install(current_complete(primary_endpoints_at(now)), now)
            .unwrap();

        for address in ["8.8.8.8", "91.108.56.137"] {
            for media_hint in [false, true] {
                assert_eq!(
                    store.resolve(address.parse().unwrap(), 5222, media_hint, None),
                    Err(RouteLookupError::AddressNotListed),
                    "адрес {address} вне проверенной карты не должен получать назначение DC"
                );
            }
        }

        fs::remove_dir_all(directory).unwrap();
    }

    fn test_directory(label: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "r2o-tg-dc-map-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn current_reads_share_the_immutable_snapshot_generation() {
        let directory = test_directory("shared-snapshot");
        let store = DcMapStore::without_cache(directory.join("map.json"));
        let now = unix_time();
        let first_snapshot = current_complete(primary_endpoints_at(now));
        store.install(first_snapshot.clone(), now).unwrap();

        let first = store.current().unwrap();
        let second = store.current().unwrap();
        assert!(Arc::ptr_eq(&first, &second));

        let mut next_snapshot = first_snapshot;
        next_snapshot.fetched_at = now + 1;
        next_snapshot.config_date = now + 1;
        store.install(next_snapshot, now + 1).unwrap();
        let next = store.current().unwrap();

        assert!(!Arc::ptr_eq(&first, &next));
        assert_eq!(first.config_date, now);
        assert_eq!(next.config_date, now + 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn corrupted_primary_cache_loads_last_known_good_copy() {
        let directory = test_directory("lkg");
        let path = directory.join("map.json");
        let backup = PathBuf::from(format!("{}.last-good", path.display()));
        let now = unix_time();
        let mut endpoints = primary_endpoints_at(now);
        endpoints.push(endpoint_at(2, "149.154.167.43", false, false, false, now));
        let snapshot = current_complete(endpoints);
        fs::write(&path, b"{").unwrap();
        fs::write(&backup, serde_json::to_vec(&snapshot).unwrap()).unwrap();

        let store = DcMapStore::load(&path);
        let current = store.current().unwrap();
        for endpoint in &snapshot.endpoints {
            assert!(
                current.endpoints.contains(endpoint),
                "после load потерян endpoint {:?}",
                endpoint.address
            );
        }
        assert_eq!(
            store
                .resolve("149.154.167.43".parse().unwrap(), 5222, false, Some(2))
                .unwrap()
                .id,
            2
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn refresh_persists_new_map_and_keeps_previous_verified_copy() {
        let directory = test_directory("persist");
        let path = directory.join("map.json");
        let store = DcMapStore::without_cache(&path);
        let now = unix_time();
        let first = current_complete(primary_endpoints_at(now));
        let first = store.install(first, now).unwrap();

        let mut changed = first.clone();
        changed.fetched_at = now + 1;
        changed.config_date = now + 1;
        changed.config_expires = now + 86_401;
        changed.endpoints.push(endpoint_at(
            2,
            "149.154.167.43",
            false,
            false,
            false,
            now + 1,
        ));
        let installed = store.install(changed, now + 1).unwrap();
        let primary: DcSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let last_good: DcSnapshot = serde_json::from_slice(
            &fs::read(PathBuf::from(format!("{}.last-good", path.display()))).unwrap(),
        )
        .unwrap();
        assert_eq!(primary, installed);
        assert_eq!(last_good, first);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(fs::read_dir(&directory).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn dynamic_lookup_uses_the_official_dc_and_preserves_non_fixed_port() {
        let mut endpoints = primary_endpoints();
        endpoints.push(endpoint(2, "149.154.167.43", false, false, false));
        let snapshot = complete(endpoints);

        let route = lookup_endpoint(
            &snapshot,
            "149.154.167.43".parse().unwrap(),
            5222,
            false,
            None,
        )
        .unwrap();

        assert_eq!(route.id, 2);
        assert_eq!(route.port, 443);
        assert_eq!(route.address, "149.154.167.43".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn media_route_can_use_a_regular_dc_option() {
        let mut endpoints = primary_endpoints();
        endpoints.push(endpoint(2, "149.154.167.51", false, false, false));
        let snapshot = complete(endpoints);

        let route = lookup_endpoint(
            &snapshot,
            "149.154.167.51".parse().unwrap(),
            443,
            true,
            Some(2),
        )
        .unwrap();

        assert_eq!(route.id, 2);
        assert!(!route.media_only);
        assert!(!route.cdn);
    }

    #[test]
    fn media_route_can_use_a_regular_builtin_fallback() {
        let directory = test_directory("media-fallback");
        let store = DcMapStore::without_cache(directory.join("map.json"));

        let route = store
            .resolve("149.154.167.51".parse().unwrap(), 443, true, Some(2))
            .unwrap();

        assert_eq!(route.id, 2);
        assert!(!route.media_only);
        assert!(!route.cdn);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn resolution_reports_official_or_exact_fallback_source() {
        let directory = test_directory("source");
        let path = directory.join("map.json");
        let store = DcMapStore::without_cache(&path);

        let (fallback, source) = store
            .resolve_with_source("149.154.167.51".parse().unwrap(), 443, false, Some(2))
            .unwrap();
        assert_eq!(fallback.id, 2);
        assert_eq!(source, super::RouteMapSource::BuiltInFallback);

        let now = unix_time();
        let mut endpoints = primary_endpoints_at(now);
        endpoints.push(endpoint_at(2, "149.154.167.43", false, false, false, now));
        store.install(current_complete(endpoints), now).unwrap();
        let (official, source) = store
            .resolve_with_source("149.154.167.43".parse().unwrap(), 5222, false, Some(2))
            .unwrap();
        assert_eq!(official.id, 2);
        assert_eq!(source, super::RouteMapSource::OfficialCache);

        assert!(
            store
                .resolve_with_source("149.154.167.44".parse().unwrap(), 443, false, Some(2))
                .is_err()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn handshake_secrets_are_scoped_to_exact_address_port_and_tcpo_only() {
        let directory = test_directory("handshake-secret");
        let store = DcMapStore::without_cache(directory.join("map.json"));
        let now = unix_time();
        let mut endpoints = primary_endpoints_at(now);
        let mut secret_endpoint = endpoint_at(2, "149.154.167.151", true, false, true, now);
        secret_endpoint.port = 5222;
        secret_endpoint.secret = Some("aabbccdd".to_string());
        endpoints.push(secret_endpoint.clone());
        endpoints.push(secret_endpoint);
        let mut non_tcp_option = endpoint_at(1, "149.154.175.52", true, false, true, now);
        non_tcp_option.port = 5222;
        non_tcp_option.tcpo_only = false;
        endpoints.push(non_tcp_option);
        let mut cdn_option = endpoint_at(3, "149.154.175.102", false, true, true, now);
        cdn_option.port = 5222;
        endpoints.push(cdn_option);
        let mut empty_secret = endpoint_at(4, "149.154.167.99", false, false, true, now);
        empty_secret.port = 5222;
        empty_secret.secret = Some(String::new());
        endpoints.push(empty_secret);
        store.install(current_complete(endpoints), now).unwrap();

        assert_eq!(
            store.handshake_secrets_for("149.154.167.151".parse().unwrap(), 5222),
            [vec![0xaa, 0xbb, 0xcc, 0xdd]],
            "секрет берётся из точной TCP-only опции и дубликат удаляется"
        );
        assert!(
            store
                .handshake_secrets_for("149.154.167.151".parse().unwrap(), 443)
                .is_empty(),
            "опция только для порта 5222 не применяется к порту 443"
        );
        assert!(
            store
                .handshake_secrets_for("149.154.175.52".parse().unwrap(), 5222)
                .is_empty(),
            "секрет без признака TCP-only не применяется к обфускации"
        );
        assert_eq!(
            store.handshake_secrets_for("149.154.175.102".parse().unwrap(), 5222),
            [vec![0xaa, 0xbb, 0xcc, 0xdd]],
            "секрет TCP-only CDN применяется только к точному официальному адресу и порту"
        );
        assert_eq!(
            store.handshake_secrets_for("::ffff:149.154.167.151".parse().unwrap(), 5222),
            [vec![0xaa, 0xbb, 0xcc, 0xdd]],
            "IPv4-mapped IPv6 нормализуется как IPv4, как C destination_equals"
        );
        assert!(
            store
                .handshake_secrets_for("149.154.167.151".parse().unwrap(), 0)
                .is_empty(),
            "порт 0 не даёт секретов"
        );
        assert!(
            store
                .handshake_secrets_for_at(
                    "149.154.167.151".parse().unwrap(),
                    5222,
                    now + super::CACHE_MAX_AGE_SECS + 1,
                )
                .is_empty(),
            "просроченный снимок не даёт секретов"
        );
        assert!(
            store
                .handshake_secrets_for("149.154.167.99".parse().unwrap(), 5222)
                .is_empty(),
            "пустой secret игнорируется"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn this_port_only_rejects_another_original_port() {
        let mut endpoints = primary_endpoints();
        endpoints.push(endpoint(2, "149.154.167.43", false, false, true));
        let snapshot = complete(endpoints);

        assert!(
            lookup_endpoint(
                &snapshot,
                "149.154.167.43".parse().unwrap(),
                5222,
                false,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn media_only_and_cdn_remain_separate_flags() {
        let mut endpoints = primary_endpoints();
        endpoints.push(endpoint(2, "149.154.167.43", true, false, false));
        endpoints.push(endpoint(203, "91.105.192.203", false, true, false));
        let snapshot = complete(endpoints);

        let media = lookup_endpoint(
            &snapshot,
            "149.154.167.43".parse().unwrap(),
            443,
            true,
            Some(2),
        )
        .unwrap();
        let cdn = snapshot
            .endpoints
            .iter()
            .find(|endpoint| endpoint.cdn)
            .unwrap();

        assert!(media.media_only);
        assert!(!media.cdn);
        assert!(!cdn.media_only);
        assert!(cdn.cdn);
    }

    #[test]
    fn cdn_only_option_is_rejected_for_transparent_mtproto() {
        let mut endpoints = primary_endpoints();
        endpoints.push(endpoint(203, "91.105.192.203", false, true, false));
        let snapshot = complete(endpoints);

        let result = lookup_endpoint(
            &snapshot,
            "91.105.192.203".parse().unwrap(),
            443,
            false,
            Some(203),
        );

        assert!(
            result.is_err(),
            "CDN-only dcOption нельзя направлять в обычный MTProto DC"
        );
    }

    #[test]
    fn direct_obfuscated2_uses_exact_port_and_preserves_ambiguous_and_cdn_routes() {
        use crate::crypto::{ProtoTag, generate_relay_init};
        use crate::transparent::{
            TransparentSelection, parse_client_init, select_transparent_route,
        };

        let directory = test_directory("obfuscated2-routing");
        let now = unix_time();
        let media_address = "149.154.167.151";
        let cdn_address = "91.105.192.203";
        let mut endpoints = primary_endpoints_at(now);
        let mut media = endpoint_at(2, media_address, true, false, false, now);
        media.tcpo_only = false;
        media.secret = None;
        endpoints.push(media);
        let mut port_specific = endpoint_at(2, media_address, false, false, true, now);
        port_specific.port = 5222;
        port_specific.tcpo_only = false;
        port_specific.secret = None;
        endpoints.push(port_specific);
        let mut cdn = endpoint_at(203, cdn_address, true, true, true, now);
        cdn.port = 443;
        endpoints.push(cdn);
        let store = DcMapStore::without_cache(directory.join("map.json"));
        store
            .install(current_complete(endpoints.clone()), now)
            .unwrap();
        let packet = generate_relay_init(ProtoTag::Intermediate, -572);
        let init = parse_client_init(&packet).unwrap();
        let media_address = media_address.parse().unwrap();
        for (port, is_media) in [(443, true), (5222, false)] {
            let (route, _) = store
                .resolve_transparent_client(media_address, port, &init)
                .unwrap();
            assert_eq!(
                select_transparent_route(&init, Some(&route)),
                TransparentSelection::Wss { dc: 2, is_media }
            );
        }
        let cdn_address = cdn_address.parse().unwrap();
        let (cdn, _) = store
            .resolve_transparent_client(cdn_address, 443, &init)
            .unwrap();
        assert_eq!(
            select_transparent_route(&init, Some(&cdn)),
            TransparentSelection::WorkerOnly {
                dc: 203,
                is_media: true
            }
        );
        assert_eq!(
            store.resolve_transparent_client(cdn_address, 5222, &init),
            Err(RouteLookupError::PortNotAllowed)
        );
        assert_eq!(
            store.resolve_transparent_client("149.154.167.199".parse().unwrap(), 443, &init),
            Err(RouteLookupError::AddressNotListed)
        );
        let mut same_port = endpoint_at(4, "149.154.167.151", false, false, false, now);
        same_port.port = 443;
        endpoints.push(same_port);
        store.install(current_complete(endpoints), now).unwrap();
        assert_eq!(
            store.resolve_transparent_client(media_address, 443, &init),
            Err(RouteLookupError::Ambiguous)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn transparent_cdn_lookup_requires_an_exact_official_option() {
        let directory = test_directory("transparent-cdn");
        let now = unix_time();
        let mut endpoints = primary_endpoints_at(now);
        let mut cdn = endpoint_at(203, "91.105.192.203", false, true, true, now);
        cdn.port = 443;
        endpoints.push(cdn);
        let store = DcMapStore::without_cache(directory.join("map.json"));
        store.install(current_complete(endpoints), now).unwrap();

        assert_eq!(
            store.resolve_with_source("91.105.192.203".parse().unwrap(), 443, true, Some(203)),
            Err(RouteLookupError::CdnEndpoint),
            "обычный resolver сохраняет запрет CDN для WSS"
        );
        let (route, source) = store
            .resolve_for_transparent_with_source(
                "91.105.192.203".parse().unwrap(),
                443,
                true,
                Some(203),
            )
            .unwrap();
        assert!(route.cdn);
        assert_eq!(route.id, 203);
        assert_eq!(source, super::RouteMapSource::OfficialCache);
        assert_eq!(
            store.resolve_for_transparent_with_source(
                "91.105.192.203".parse().unwrap(),
                443,
                true,
                Some(2),
            ),
            Err(RouteLookupError::DcMismatch)
        );
        assert_eq!(
            store.resolve_for_transparent_with_source(
                "91.105.192.203".parse().unwrap(),
                5222,
                true,
                Some(203),
            ),
            Err(RouteLookupError::PortNotAllowed)
        );
        assert_eq!(
            store.resolve_for_transparent_with_source(
                "91.105.192.204".parse().unwrap(),
                443,
                true,
                Some(203),
            ),
            Err(RouteLookupError::AddressNotListed)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn an_explicit_dc_hint_must_match_the_exact_endpoint() {
        let mut endpoints = primary_endpoints();
        endpoints.push(endpoint(2, "149.154.167.43", false, false, false));
        let snapshot = complete(endpoints);

        assert!(
            lookup_endpoint(
                &snapshot,
                "149.154.167.43".parse().unwrap(),
                443,
                false,
                Some(4),
            )
            .is_err()
        );
    }

    #[test]
    fn incomplete_refresh_keeps_the_last_known_good_entries() {
        let old = complete(primary_endpoints());
        let partial = complete(vec![endpoint(2, "149.154.167.43", false, false, false)]);

        let result = merge_snapshots(&old, &partial, old.fetched_at + 60);

        assert!(result.is_err());
        assert_eq!(old.endpoints.len(), 5);
        validate_snapshot(&old, old.fetched_at).unwrap();
    }

    #[test]
    fn older_config_date_preserves_last_known_good() {
        let directory = test_directory("stale-config");
        let path = directory.join("map.json");
        let backup = PathBuf::from(format!("{}.last-good", path.display()));
        let store = DcMapStore::without_cache(&path);
        let now = unix_time();

        let first = current_complete(primary_endpoints_at(now));
        store.install(first.clone(), now).unwrap();

        let mut newer = first.clone();
        newer.fetched_at = now + 1;
        newer.config_date = now + 1;
        newer.config_expires = now + 86_401;
        newer.endpoints.push(endpoint_at(
            2,
            "149.154.167.43",
            false,
            false,
            false,
            now + 1,
        ));
        let newer = store.install(newer, now + 1).unwrap();
        let previous_last_good: DcSnapshot =
            serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();

        let mut stale = current_complete(primary_endpoints_at(now + 2));
        stale.config_date = now;
        let result = store.install(stale, now + 2);

        assert!(
            result.is_err(),
            "устаревшая конфигурация должна быть отклонена"
        );
        assert_eq!(store.current().as_deref(), Some(&newer));
        let cached: DcSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let last_good: DcSnapshot = serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
        assert_eq!(cached, newer);
        assert_eq!(last_good, previous_last_good);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn valid_refresh_merges_region_specific_addresses_without_dropping_old_ones() {
        let old = complete(primary_endpoints());
        let mut endpoints = primary_endpoints();
        endpoints.push(endpoint(2, "149.154.167.43", false, false, false));
        let new = complete(endpoints);

        let merged = merge_snapshots(&old, &new, old.fetched_at + 60).unwrap();

        assert!(
            merged
                .endpoints
                .iter()
                .any(|entry| { entry.address == "149.154.167.43".parse::<IpAddr>().unwrap() })
        );
        assert!(merged.endpoints.len() >= 6);
    }
}

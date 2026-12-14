use crate::plan::{PROTO_VOICE, Plan};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

pub const PROTOCOL_VERSION: u16 = 48;
pub const FRAME_MAX: usize = 65_536;
pub const KEY_LEN: usize = 38;
pub const MAX_DNS_NAME_LEN: usize = 253;
pub const TCP_TIMESTAMP_METADATA_MARKER: u8 = 0xa5;
const TCP_CLIENT_SIDE_METADATA_MARKER: u8 = 0xa6;

pub fn append_tcp_hello_metadata(
    body: &mut Vec<u8>,
    tcp_has_timestamp: Option<bool>,
    tcp_client_is_low: Option<bool>,
) {
    if let Some(tcp_has_timestamp) = tcp_has_timestamp {
        body.extend_from_slice(&[TCP_TIMESTAMP_METADATA_MARKER, u8::from(tcp_has_timestamp)]);
    }
    if let Some(tcp_client_is_low) = tcp_client_is_low {
        body.extend_from_slice(&[TCP_CLIENT_SIDE_METADATA_MARKER, u8::from(tcp_client_is_low)]);
    }
}

fn decode_tcp_hello_metadata(
    mut bytes: &[u8],
) -> Result<(Option<bool>, Option<bool>), &'static str> {
    let mut tcp_has_timestamp = None;
    if let [TCP_TIMESTAMP_METADATA_MARKER, value @ (0 | 1), tail @ ..] = bytes {
        tcp_has_timestamp = Some(*value != 0);
        bytes = tail;
    }
    let tcp_client_is_low = match bytes {
        [] => None,
        [TCP_CLIENT_SIDE_METADATA_MARKER, value @ (0 | 1)] => Some(*value != 0),
        _ => return Err("неверные метаданные TCP ClientHello"),
    };
    Ok((tcp_has_timestamp, tcp_client_is_low))
}
pub const EVENT_HELLO: u16 = 0x0001;
pub const EVENT_STATS: u16 = 0x0006;
pub const EVENT_REFUSED: u16 = 0x0004;
pub const EVENT_APPLIED: u16 = 0x0009;
pub const EVENT_ACK: u16 = 0x0008;
pub const EVENT_PROTOCOL: u16 = 0x000a;
pub const EVENT_HTTP_PORTAL: u16 = 0x000b;
pub const EVENT_HTTP_RESPONSE: u16 = 0x000c;
pub const HTTP_RESET_BEFORE_RESPONSE: u8 = 5;
pub const HTTP_RETRY_BEFORE_RESPONSE: u8 = 6;
pub const EVENT_R2O_VOICE_SUSPECT: u16 = 0x000d;
pub const EVENT_R2O_VOICE_PROOF: u16 = 0x000e;
pub const EVENT_R2O_QUIC_SUSPECT: u16 = 0x000f;
pub const EVENT_R2O_TCP_SILENT: u16 = 0x0010;
pub const EVENT_R2O_TCP_STALL: u16 = 0x0011;
pub const EVENT_R2O_TCP_FIN_RETRY: u16 = 0x0012;
pub const EVENT_R2O_TCP_RST_AFTER_APP: u16 = 0x0013;
pub const EVENT_R2O_QUIC_STALL: u16 = 0x0016;
pub const EVENT_CLIENT_SHAPE: u16 = 0x0017;
pub const EVENT_R2O_TCP_CLEAN_HANDSHAKE: u16 = 0x0018;
pub const EVENT_R2O_TCP_EARLY_RST: u16 = 0x0019;
pub const EVENT_R2O_TCP_REPEAT: u16 = 0x001a;
pub const EVENT_R2O_TCP_RST_CUT: u16 = 0x001b;
pub const EVENT_R2O_TCP_EXCHANGE: u16 = 0x001c;
pub const EVENT_R2O_VOICE_STUN_PROOF: u16 = 0x001d;
pub const EVENT_R2O_VOICE_RTP_PROOF: u16 = 0x001e;
pub const EVENT_R2O_STUN_SUSPECT: u16 = 0x001f;
pub const EVENT_R2O_STUN_EXCHANGE: u16 = 0x0020;
pub const EVENT_META_DNS_NAME: u16 = 0x0021;
/// Дополнительные исходы HTTP/80 для контроллеров R2O.
pub const EVENT_HTTP_EARLY_END: u16 = 0x0022;
pub const EVENT_R2O_VOICE_DISCOVERY_OBSERVATION: u16 = 0x0028;
pub const EVENT_R2O_JOURNAL_ENTRY: u16 = 0x0014;
pub const EVENT_R2O_JOURNAL_END: u16 = 0x0015;

/// Сигналы, по которым контроллер рассматривает сетевой сбой для Discovery.
pub fn is_discovery_signal(kind: u16) -> bool {
    matches!(
        kind,
        EVENT_R2O_TCP_SILENT
            | EVENT_R2O_TCP_STALL
            | EVENT_R2O_TCP_FIN_RETRY
            | EVENT_R2O_TCP_RST_AFTER_APP
            | EVENT_R2O_TCP_EARLY_RST
            | EVENT_R2O_TCP_REPEAT
            | EVENT_R2O_TCP_RST_CUT
            | EVENT_R2O_QUIC_SUSPECT
            | EVENT_R2O_QUIC_STALL
            | EVENT_R2O_VOICE_SUSPECT
            | EVENT_R2O_STUN_SUSPECT
            | EVENT_LEGACY_SUSPECT
    )
}
pub const COMMAND_SET_NAME: u16 = 0x0081;
pub const COMMAND_SET_ADDR: u16 = 0x0082;
pub const COMMAND_DEL_NAME: u16 = 0x0083;
pub const COMMAND_DEL_ADDR: u16 = 0x0084;
pub const COMMAND_CLEAR: u16 = 0x0085;
pub const COMMAND_STATS: u16 = 0x0086;
pub const COMMAND_ARM_SHAPE: u16 = 0x0087;
pub const COMMAND_SET_NAME_PROBE: u16 = 0x0088;
pub const COMMAND_DEL_NAME_PROBE: u16 = 0x008b;
pub const COMMAND_SET_SUFFIX: u16 = 0x008c;
pub const COMMAND_DEL_SUFFIX: u16 = 0x008d;
pub const COMMAND_SET_BYPASS: u16 = 0x008e;
pub const COMMAND_DEL_BYPASS: u16 = 0x008f;
pub const COMMAND_SET_HTTPS: u16 = 0x0090;
pub const COMMAND_SET_TCP_STALL_BUDGETS: u16 = 0x0091;
pub const COMMAND_SET_NAME_BOUND: u16 = 0x0092;
pub const COMMAND_DEL_NAME_BOUND: u16 = 0x0093;

const DNS_TCP_PLAN_PREFIX: &str = "@dns-tcp/";
const TCP_ORDER_PLAN_PREFIX: &str = "@tcp-order/";
const DNS_DOQ_PLAN_PREFIX: &str = "@dns-doq/";
const DNS_DOH3_PLAN_PREFIX: &str = "@dns-doh3/";
pub const DNS_PLAN_LEASE: std::time::Duration = std::time::Duration::from_secs(300);

pub fn tcp_order_plan_key(endpoint: SocketAddr, sni: &[u8]) -> Option<String> {
    if sni.is_empty() {
        return None;
    }
    dns_plan_key(TCP_ORDER_PLAN_PREFIX, endpoint, sni)
}

pub fn tcp_order_plan_endpoint(key: &[u8]) -> Option<SocketAddr> {
    dns_plan_endpoint(TCP_ORDER_PLAN_PREFIX, key)
}

/// Ключ TLS-привязки с адресом, портом и видимым SNI. Пустое имя обозначает TLS без SNI.
pub fn dns_tcp_plan_key(endpoint: SocketAddr, sni: &[u8]) -> Option<String> {
    dns_plan_key(DNS_TCP_PLAN_PREFIX, endpoint, sni)
}

pub fn dns_doq_plan_key(endpoint: SocketAddr, sni: &[u8]) -> Option<String> {
    dns_plan_key(DNS_DOQ_PLAN_PREFIX, endpoint, sni)
}

/// У DoH3 и обычного HTTP/3 общий ALPN, поэтому ключ включает UID отдельного DNS-процесса.
pub fn dns_doh3_plan_key(endpoint: SocketAddr, sni: &[u8], uid: u32) -> Option<String> {
    if matches!(uid, 0 | u32::MAX) {
        return None;
    }
    dns_plan_key(&format!("{DNS_DOH3_PLAN_PREFIX}{uid}/"), endpoint, sni)
}

fn dns_plan_key(prefix: &str, endpoint: SocketAddr, sni: &[u8]) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;

    if endpoint.port() == 0
        || matches!(endpoint, SocketAddr::V6(addr) if addr.scope_id() != 0 || addr.flowinfo() != 0)
    {
        return None;
    }
    let mut digest = Sha256::new();
    let name = sni.strip_suffix(b".").unwrap_or(sni);
    if (name.is_empty() && !sni.is_empty())
        || name.len() > 253
        || !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return None;
    }
    for byte in name {
        digest.update([byte.to_ascii_lowercase()]);
    }
    let mut key = format!("{prefix}{endpoint}/");
    for byte in digest.finalize() {
        write!(key, "{byte:02x}").ok()?;
    }
    Some(key)
}

pub fn dns_tcp_plan_endpoint(key: &[u8]) -> Option<SocketAddr> {
    dns_plan_endpoint(DNS_TCP_PLAN_PREFIX, key)
}

pub fn dns_doq_plan_endpoint(key: &[u8]) -> Option<SocketAddr> {
    dns_plan_endpoint(DNS_DOQ_PLAN_PREFIX, key)
}

pub fn dns_doh3_plan_scope(key: &[u8]) -> Option<(SocketAddr, u32)> {
    let key = std::str::from_utf8(key)
        .ok()?
        .strip_prefix(DNS_DOH3_PLAN_PREFIX)?;
    let (raw_uid, endpoint) = key.split_once('/')?;
    let uid = raw_uid.parse::<u32>().ok()?;
    if matches!(uid, 0 | u32::MAX) || uid.to_string() != raw_uid {
        return None;
    }
    Some((dns_plan_endpoint("", endpoint.as_bytes())?, uid))
}

fn dns_plan_endpoint(prefix: &str, key: &[u8]) -> Option<SocketAddr> {
    let key = std::str::from_utf8(key).ok()?.strip_prefix(prefix)?;
    let (address, name) = key.split_once('/')?;
    let endpoint = address.parse::<SocketAddr>().ok()?;
    if endpoint.port() == 0
        || matches!(endpoint, SocketAddr::V6(addr) if addr.scope_id() != 0 || addr.flowinfo() != 0)
        || endpoint.to_string() != address
        || name.len() != 64
        || !name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    Some(endpoint)
}
pub const COMMAND_SET_VOICE_ADDR: u16 = 0x0094;
pub const COMMAND_SET_VOICE_ADDR_PROBE: u16 = 0x0095;
pub const COMMAND_DEL_VOICE_ADDR_PROBE: u16 = 0x0096;
// Команды сетевых целей V22 занимают номера, отданные голосовым командам в V48.
pub const COMMAND_SET_ENDPOINT: u16 = 0x00a0;
pub const COMMAND_DEL_ENDPOINT: u16 = 0x00a1;
pub const COMMAND_SET_ENDPOINT_BOUND: u16 = 0x00a2;
pub const COMMAND_INSTALL_CATALOG_BINDING: u16 = 0x00a3;

/// Установка постоянной привязки с идентификатором запроса.
pub fn encode_catalog_binding_install(
    command: &[u8],
    request: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let inner = command.get(4..).ok_or("кадр установки каталога обрезан")?;
    let mut body = Vec::with_capacity(request.len() + inner.len());
    body.extend_from_slice(&request);
    body.extend_from_slice(inner);
    decode_catalog_binding_install(&body).ok_or("неверная команда привязки каталога")?;
    encode_frame(COMMAND_INSTALL_CATALOG_BINDING, &body)
}

pub fn decode_catalog_binding_install(body: &[u8]) -> Option<([u8; 16], u16, &[u8])> {
    let (&request, inner) = body.split_first_chunk::<16>()?;
    let (&kind, payload) = inner.split_first_chunk::<2>()?;
    let kind = u16::from_be_bytes(kind);
    (request != [0; 16]
        && matches!(
            kind,
            COMMAND_SET_NAME | COMMAND_SET_ADDR | COMMAND_SET_ENDPOINT
        ))
    .then_some((request, kind, payload))
}
pub const COMMAND_SET_DNS_PROBE: u16 = 0x009c;
pub const COMMAND_SET_DNS_ENDPOINT: u16 = 0x009d;
pub const ENDPOINT_KEY_LEN: usize = 20;
pub const COMMAND_SET_ADDR_PROBE: u16 = 0x0089;
pub const COMMAND_DEL_ADDR_PROBE: u16 = 0x008a;
pub const MAX_TCP_STALL_BUDGETS: usize = 8;
pub const VOICE_ADDR_PROBE_LEASE_MAX_MS: u32 = 120_000;
pub const VOICE_RTP_PROOF_MIN_PACKETS: u8 = 3;
pub const ADDR_PROBE_LEASE_MAX_MS: u32 = 120_000;
/// Верхняя граница срока действия HTTPS-имени.
/// C-датапат не отвергает больший TTL, а обрезает его до семи суток.
pub const MAX_HTTPS_TTL_SECONDS: u32 = 7 * 24 * 60 * 60;
pub const ACK_OK: u8 = 0;
pub const ACK_BAD_PLAN: u8 = 1;
pub const ACK_NO_ROOM: u8 = 2;
pub const ACK_BAD_ARGS: u8 = 3;
pub const BINDING_CONTEXT_LEN: usize = 28;

/// Профиль управляющего протокола. V22 нужен для совместимости, V48 используется в R2O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireProfile {
    V22,
    V48,
}

pub const SHAPE_MODERN: u8 = 1;
pub const SHAPE_LEGACY: u8 = 2;
pub const SHAPE_QUIC: u8 = 3;
/// Compatibility shape for persisted name bindings created before TLS form was recorded.
pub const SHAPE_GRANDFATHER: u8 = 4;
pub const SHAPE_VOICE: u8 = 5;
pub const SHAPE_ECH_TCP: u8 = 6;
pub const SHAPE_HTTP: u8 = 7;
/// TCP TLS plan contexts: отличают план, подтверждённый с TCP timestamps,
/// от плана без них.
pub const SHAPE_MODERN_NO_TS: u8 = 8;
pub const SHAPE_LEGACY_NO_TS: u8 = 9;
pub const SHAPE_ECH_NO_TS: u8 = 10;
pub const SHAPE_MODERN_TS: u8 = 11;
pub const SHAPE_LEGACY_TS: u8 = 12;
pub const SHAPE_ECH_TS: u8 = 13;
pub const SHAPE_DNS_PROBE: u8 = 14;
pub const SHAPE_DNS_TCP: u8 = 15;
pub const TCP_PROFILE_UNKNOWN: u8 = 0;
pub const TCP_PROFILE_NO_TS: u8 = 1;
pub const TCP_PROFILE_TS: u8 = 2;

/// Базовая TLS-форма по контексту 8–13.
pub const fn r2o_link_shape_tcp_profile(shape: u8) -> u8 {
    match shape {
        SHAPE_MODERN_NO_TS | SHAPE_LEGACY_NO_TS | SHAPE_ECH_NO_TS => TCP_PROFILE_NO_TS,
        SHAPE_MODERN_TS | SHAPE_LEGACY_TS | SHAPE_ECH_TS => TCP_PROFILE_TS,
        _ => TCP_PROFILE_UNKNOWN,
    }
}

/// Базовая форма 1/2/6 по контексту 8–13; прочие значения возвращаются как есть.
pub const fn r2o_link_shape_tcp_base(shape: u8) -> u8 {
    match shape {
        SHAPE_MODERN_NO_TS | SHAPE_MODERN_TS => SHAPE_MODERN,
        SHAPE_LEGACY_NO_TS | SHAPE_LEGACY_TS => SHAPE_LEGACY,
        SHAPE_ECH_NO_TS | SHAPE_ECH_TS => SHAPE_ECH_TCP,
        _ => shape,
    }
}

/// Контекст 8–13 по базовой форме и TCP-профилю.
pub const fn r2o_link_shape_tcp_context(shape: u8, profile: u8) -> u8 {
    if profile == TCP_PROFILE_UNKNOWN {
        return shape;
    }
    match shape {
        SHAPE_MODERN => {
            if profile == TCP_PROFILE_TS {
                SHAPE_MODERN_TS
            } else {
                SHAPE_MODERN_NO_TS
            }
        }
        SHAPE_LEGACY => {
            if profile == TCP_PROFILE_TS {
                SHAPE_LEGACY_TS
            } else {
                SHAPE_LEGACY_NO_TS
            }
        }
        SHAPE_ECH_TCP => {
            if profile == TCP_PROFILE_TS {
                SHAPE_ECH_TS
            } else {
                SHAPE_ECH_NO_TS
            }
        }
        _ => shape,
    }
}

/// Контекстная TLS-форма: базовая 1/2/6 либо 8–13.
pub const fn is_tcp_context_shape(shape: u8) -> bool {
    matches!(
        shape,
        SHAPE_MODERN_NO_TS
            | SHAPE_LEGACY_NO_TS
            | SHAPE_ECH_NO_TS
            | SHAPE_MODERN_TS
            | SHAPE_LEGACY_TS
            | SHAPE_ECH_TS
    )
}

/// Любая допустимая TCP TLS-форма: базовая 1/2/6, HTTP 7, контекст 8–13.
pub const fn is_tcp_plan_shape(shape: u8) -> bool {
    matches!(
        shape,
        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP | SHAPE_HTTP
    ) || is_tcp_context_shape(shape)
}

/// TCP-профиль по признаку timestamp option: None — неизвестно.
pub const fn tcp_profile_from_has_timestamp(has_timestamp: Option<bool>) -> u8 {
    match has_timestamp {
        Some(false) => TCP_PROFILE_NO_TS,
        Some(true) => TCP_PROFILE_TS,
        None => TCP_PROFILE_UNKNOWN,
    }
}

const HTTP_CONTEXT_HEADER_LEN: usize = 50;
const HTTP_BINDING_LEN: usize = BINDING_CONTEXT_LEN;
const HTTP_RESPONSE_SUFFIX_LEN: usize = 18;
const EXECUTION_CONTEXT_LEN: usize = 36;
const ACK_BINDING_CONTEXT_MAGIC: &[u8; 4] = b"R2BC";
const ACK_BINDING_CONTEXT_LEN: usize = 4 + HTTP_BINDING_LEN;

pub const RELEASE_ID: &str = match option_env!("R2O_RELEASE_ID") {
    Some(value) => value,
    None => "dev",
};

/// Вернуть путь отдельного канала наблюдения для ClientHello.
pub fn r2o_snapshot_socket_path(control_path: &Path) -> PathBuf {
    let mut path = OsString::from(control_path.as_os_str());
    path.push(".snapshot");
    PathBuf::from(path)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub kind: u16,
    pub body: Vec<u8>,
}

/// Счётчики STATS. Датапат отправляет их с нулевым ключом вне потока.
pub fn decode_stats(frame: &Frame) -> Result<(u32, u32), &'static str> {
    if frame.kind != EVENT_STATS || frame.body.len() < KEY_LEN {
        return Err("кадр STATS короче ключа или имеет другой тип");
    }
    let key = &frame.body[..KEY_LEN];
    let valid_key = match key[0] {
        0 => key.iter().all(|byte| *byte == 0),
        4 => key[5..17].iter().chain(&key[21..33]).all(|byte| *byte == 0),
        6 => true,
        _ => false,
    };
    if !valid_key {
        return Err("недопустимое семейство или хвост IPv4 ключа STATS");
    }
    let rest = &frame.body[KEY_LEN..];
    if rest.len() < 8 {
        return Ok((0, 0));
    }
    Ok((
        u32::from_be_bytes(rest[..4].try_into().unwrap()),
        u32::from_be_bytes(rest[4..8].try_into().unwrap()),
    ))
}

/// Дополнительные счётчики NFQUEUE после обычного V48 STATS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NfqueueStats {
    pub queue: u16,
    pub owner: u32,
    pub capacity: u32,
    pub p95_packet_age_us: u32,
    pub timed_packets: u32,
    pub sampled_at_ms: u64,
}

impl NfqueueStats {
    const MAGIC: [u8; 4] = *b"R2NQ";

    pub fn append(self, body: &mut Vec<u8>) {
        body.extend_from_slice(&Self::MAGIC);
        body.extend_from_slice(&self.queue.to_be_bytes());
        body.extend_from_slice(&self.owner.to_be_bytes());
        body.extend_from_slice(&self.capacity.to_be_bytes());
        body.extend_from_slice(&self.p95_packet_age_us.to_be_bytes());
        body.extend_from_slice(&self.timed_packets.to_be_bytes());
        body.extend_from_slice(&self.sampled_at_ms.to_be_bytes());
    }

    pub fn decode(frame: &Frame) -> Option<Self> {
        if frame.kind != EVENT_STATS {
            return None;
        }
        let stats = frame.body.get(KEY_LEN + 8..)?.strip_prefix(&Self::MAGIC)?;
        if stats.len() != 26 {
            return None;
        }
        let capacity = u32::from_be_bytes(stats[6..10].try_into().ok()?);
        (capacity != 0).then_some(Self {
            queue: u16::from_be_bytes(stats[..2].try_into().ok()?),
            owner: u32::from_be_bytes(stats[2..6].try_into().ok()?),
            capacity,
            p95_packet_age_us: u32::from_be_bytes(stats[10..14].try_into().ok()?),
            timed_packets: u32::from_be_bytes(stats[14..18].try_into().ok()?),
            sampled_at_ms: u64::from_be_bytes(stats[18..].try_into().ok()?),
        })
    }
}

/// Поля procfs для одной зарегистрированной NFQUEUE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NfqueueKernelEntry {
    pub owner: u32,
    pub depth: u32,
    pub kernel_drops: Option<u32>,
    pub userspace_drops: Option<u32>,
}

pub fn nfqueue_kernel_stats(text: &str, queue: u16) -> Option<NfqueueKernelEntry> {
    text.lines().find_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        if fields.next()?.parse::<u16>().ok()? != queue {
            return None;
        }
        let owner = fields.next()?.parse::<u32>().ok()?;
        let depth = fields.next()?.parse::<u32>().ok()?;
        let mut drops = fields.skip(2);
        (owner != 0).then(|| NfqueueKernelEntry {
            owner,
            depth,
            kernel_drops: drops.next().and_then(|value| value.parse().ok()),
            userspace_drops: drops.next().and_then(|value| value.parse().ok()),
        })
    })
}

pub fn nfqueue_kernel_entry(text: &str, queue: u16) -> Option<(u32, u32)> {
    let entry = nfqueue_kernel_stats(text, queue)?;
    Some((entry.owner, entry.depth))
}

#[cfg(test)]
mod stats_tests {
    use super::*;

    #[test]
    fn nfqueue_stats_keep_the_legacy_counters() {
        let mut frame = Frame {
            kind: EVENT_STATS,
            body: vec![0; KEY_LEN + 8],
        };
        frame.body[KEY_LEN + 3] = 7;
        assert_eq!(NfqueueStats::decode(&frame), None);
        let stats = NfqueueStats {
            queue: 2001,
            owner: 42,
            capacity: 1024,
            p95_packet_age_us: 63,
            timed_packets: 112,
            sampled_at_ms: 1000,
        };
        stats.append(&mut frame.body);
        assert_eq!(decode_stats(&frame), Ok((7, 0)));
        assert_eq!(NfqueueStats::decode(&frame), Some(stats));
        frame.body.pop();
        assert_eq!(NfqueueStats::decode(&frame), None);
        assert_eq!(decode_stats(&frame), Ok((7, 0)));
    }

    #[test]
    fn stats_wire_matches_donor_parser() {
        let mut output = String::new();
        for family in [0, 4, 6] {
            let mut body = vec![0; KEY_LEN + 8];
            body[0] = family;
            if family == 0 {
                body[1] = 1;
            }
            body[KEY_LEN + 3] = 7;
            body[KEY_LEN + 7] = 19;
            let frame = Frame {
                kind: EVENT_STATS,
                body,
            };
            let decoded = decode_stats(&frame);
            assert_eq!(decoded.is_ok(), family != 0);
            let (result, dropped, sent) = match decoded {
                Ok((dropped, sent)) => (0, dropped, sent),
                Err(_) => (-1, 0, 0),
            };
            output.push_str(&format!(
                "family={family} result={result} dropped={dropped} sent={sent}\n"
            ));
            for length in [KEY_LEN, KEY_LEN + 7] {
                let mut short = frame.clone();
                short.body.truncate(length);
                assert_eq!(decode_stats(&short).ok(), (family != 0).then_some((0, 0)));
            }
        }
        // Служебный STATS датапата целиком обнуляет ключ.
        let mut stats = Frame {
            kind: EVENT_STATS,
            body: vec![0; KEY_LEN],
        };
        assert_eq!(decode_stats(&stats), Ok((0, 0)));
        stats.body.extend_from_slice(&[0, 0, 0, 7, 0, 0, 0, 19]);
        assert_eq!(decode_stats(&stats), Ok((7, 19)));
        assert!(
            decode_stats(&Frame {
                kind: EVENT_STATS,
                body: vec![4; KEY_LEN - 1]
            })
            .is_err()
        );
        let mut invalid = vec![0; KEY_LEN];
        invalid[0] = 4;
        invalid[5] = 1;
        assert!(
            decode_stats(&Frame {
                kind: EVENT_STATS,
                body: invalid
            })
            .is_err()
        );
        if let Ok(path) = std::env::var("R2O_STATS_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArmShapeCommand {
    pub name: Vec<u8>,
    pub transport: u8,
    pub family: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Greeting {
    pub version: u16,
    pub send_maxlen: u32,
    pub release_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ack {
    pub command: u16,
    pub ok: bool,
    pub reason: u8,
    pub trial_id: Option<[u8; 16]>,
    pub area_id: Option<[u8; 16]>,
    pub binding_context: Option<BindingContext>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BindingContext {
    pub generation: u64,
    pub kind: u8,
    pub family: u8,
    pub shape: u8,
    pub temporary: bool,
    pub epoch: [u8; 16],
}

impl BindingContext {
    pub fn is_known(&self) -> bool {
        self.generation != 0 && self.kind != 0 && self.epoch.iter().any(|byte| *byte != 0)
    }
}

/// Обе identity известны и поля совпадают.
pub fn r2o_binding_equal(left: &BindingContext, right: &BindingContext) -> bool {
    left.is_known() && right.is_known() && left == right
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedEvent {
    pub key: [u8; KEY_LEN],
    pub plan_id: [u8; 16],
    pub trial_id: [u8; 16],
    pub execution_id: u64,
    pub binding: BindingContext,
}

impl AppliedEvent {
    pub fn is_stun_trial_execution(&self) -> bool {
        self.key[37] == 17
            && self.binding.is_known()
            && self.binding.kind == 2
            && self.binding.family == self.key[0]
            && self.binding.shape == SHAPE_VOICE
            && self.binding.temporary
            && self.execution_id != 0
            && self.trial_id != [0; 16]
            && self.plan_id != [0; 16]
    }

    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || !valid_binding(&self.binding) {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 16 + 16 + EXECUTION_CONTEXT_LEN);
        body.extend_from_slice(&self.key);
        body.extend_from_slice(&self.plan_id);
        body.extend_from_slice(&self.trial_id);
        body.extend_from_slice(&self.execution_id.to_be_bytes());
        body.extend_from_slice(&self.binding.generation.to_be_bytes());
        body.extend_from_slice(&[
            self.binding.kind,
            self.binding.family,
            self.binding.shape,
            u8::from(self.binding.temporary),
        ]);
        body.extend_from_slice(&self.binding.epoch);
        Some(body)
    }
}

/// Refused or incompletely sent plan, correlated with its original trial.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefusedEvent {
    pub key: [u8; KEY_LEN],
    pub code: u8,
    pub plan_id: [u8; 16],
    pub trial_id: [u8; 16],
    pub client_shape: Option<u8>,
    pub execution_id: Option<u64>,
    pub binding: Option<BindingContext>,
}

impl RefusedEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.client_shape.is_some_and(|shape| shape > SHAPE_ECH_TS)
        {
            return None;
        }
        let execution_context = match (self.execution_id, self.binding) {
            (Some(execution_id), Some(binding)) if valid_binding(&binding) => {
                Some((execution_id, binding))
            }
            (None, None) => None,
            _ => return None,
        };
        let mut body = Vec::with_capacity(
            KEY_LEN
                + 1
                + 16
                + 16
                + usize::from(self.client_shape.is_some())
                + execution_context.map_or(0, |_| EXECUTION_CONTEXT_LEN),
        );
        body.extend_from_slice(&self.key);
        body.push(self.code);
        body.extend_from_slice(&self.plan_id);
        body.extend_from_slice(&self.trial_id);
        if let Some(shape) = self.client_shape {
            body.push(shape);
        }
        if let Some((execution_id, binding)) = execution_context {
            body.extend_from_slice(&execution_id.to_be_bytes());
            body.extend_from_slice(&binding.generation.to_be_bytes());
            body.extend_from_slice(&[
                binding.kind,
                binding.family,
                binding.shape,
                u8::from(binding.temporary),
            ]);
            body.extend_from_slice(&binding.epoch);
        }
        Some(body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HelloEvent {
    pub key: [u8; KEY_LEN],
    pub host: Option<Vec<u8>>,
    /// Форма захваченного ClientHello; отсутствует только в старом формате события.
    pub shape: Option<u8>,
    /// Длина полной TLS-записи TCP вместе с пятибайтовым заголовком.
    pub r2o_wire_len: Option<usize>,
    /// Исходные QUIC Initial для последующей точной пробы.
    pub quic_snapshot: Option<Vec<u8>>,
    /// Есть ли TCP timestamp option в начальном SYN клиента; None — SYN не наблюдался.
    pub tcp_has_timestamp: Option<bool>,
    /// Отправитель ClientHello занимает младший конец канонического ключа.
    pub tcp_client_is_low: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientShapeEvent {
    pub key: [u8; KEY_LEN],
    /// Пустое имя допустимо только для полного ClientHello без расширения SNI.
    pub host: Vec<u8>,
    pub shape: u8,
    pub client_hello: Vec<u8>,
    /// Есть ли TCP timestamp option в начальном SYN клиента; None — SYN не наблюдался.
    pub tcp_has_timestamp: Option<bool>,
    /// Отправитель ClientHello занимает младший конец канонического ключа.
    pub tcp_client_is_low: Option<bool>,
}

impl ClientShapeEvent {
    /// Закодировать полный ClientHello вместе с потоком и проверяемой формой.
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key)
            || self.key[37] != 6
            || self.host.len() > MAX_DNS_NAME_LEN
            || !matches!(self.shape, SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP)
            || self.client_hello.len() > 4096
            || self.client_hello.len() < 5
        {
            return None;
        }
        let tls = crate::tls::parse(&self.client_hello);
        let client_shape = if tls.ech_offer {
            SHAPE_ECH_TCP
        } else if tls.is_tls13 {
            SHAPE_MODERN
        } else {
            SHAPE_LEGACY
        };
        let sni = tls
            .sni_range
            .as_ref()
            .and_then(|range| self.client_hello.get(range.clone()));
        if !tls.is_client_hello
            || tls.extensions_truncated
            || tls.record_end != Some(self.client_hello.len())
            || client_shape != self.shape
            || if self.host.is_empty() {
                sni.is_some() || !valid_no_sni_client_hello(&self.client_hello)
            } else {
                sni.is_none_or(|name| !name.eq_ignore_ascii_case(&self.host))
            }
        {
            return None;
        }
        let mut body = Vec::with_capacity(
            KEY_LEN
                + 1
                + self.host.len()
                + 5
                + self.client_hello.len()
                + 2 * usize::from(self.tcp_has_timestamp.is_some())
                + 2 * usize::from(self.tcp_client_is_low.is_some()),
        );
        body.extend_from_slice(&self.key);
        body.push(self.host.len() as u8);
        body.extend_from_slice(&self.host);
        body.push(self.shape);
        body.extend_from_slice(&(self.client_hello.len() as u16).to_be_bytes());
        body.extend_from_slice(&(self.client_hello.len() as u16).to_be_bytes());
        body.extend_from_slice(&self.client_hello);
        append_tcp_hello_metadata(&mut body, self.tcp_has_timestamp, self.tcp_client_is_low);
        Some(body)
    }
}

/// Отсутствие найденного имени ещё не доказывает отсутствие SNI: повреждённое
/// расширение тоже даёт `None`. Для адресного снимка проверяем все границы
/// ClientHello и отвергаем любое расширение server_name, даже пустое.
pub fn valid_no_sni_client_hello(bytes: &[u8]) -> bool {
    let tls = crate::tls::parse(bytes);
    tls.is_client_hello
        && !tls.extensions_truncated
        && tls.record_end == Some(bytes.len())
        && tls.sni_range.is_none()
        && complete_client_hello_without_sni(bytes).is_some()
}

fn complete_client_hello_without_sni(bytes: &[u8]) -> Option<()> {
    let handshake = bytes.get(5..)?;
    if handshake.first().copied()? != 1 {
        return None;
    }
    let length = (usize::from(*handshake.get(1)?) << 16)
        | (usize::from(*handshake.get(2)?) << 8)
        | usize::from(*handshake.get(3)?);
    if length.checked_add(4)? != handshake.len() {
        return None;
    }
    let mut rest = handshake.get(4 + 34..)?;
    let session_len = usize::from(*rest.first()?);
    if session_len > 32 {
        return None;
    }
    rest = rest.get(1 + session_len..)?;
    let cipher_len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    if cipher_len < 2 || cipher_len % 2 != 0 {
        return None;
    }
    rest = rest.get(2 + cipher_len..)?;
    let compression_len = usize::from(*rest.first()?);
    if compression_len == 0 {
        return None;
    }
    rest = rest.get(1 + compression_len..)?;
    if rest.is_empty() {
        return Some(());
    }
    let extensions_len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    rest = rest.get(2..)?;
    if rest.len() != extensions_len {
        return None;
    }
    while !rest.is_empty() {
        let header = rest.get(..4)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if kind == 0 {
            return None;
        }
        rest = rest.get(4 + length..)?;
    }
    Some(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVoiceSuspectEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
}

/// Поколение пассивного наблюдения Discord Discovery и факт ответа по нему.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVoiceDiscoveryObservation {
    pub flow: R2oVoiceSuspectEvent,
    pub generation: u64,
    pub answered: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oUdpSuspectEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub planned: bool,
}

pub type R2oQuicSuspectEvent = R2oUdpSuspectEvent;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oTcpSilenceEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub planned: bool,
    pub elapsed_ms: u32,
}

/// Чистое TCP-рукопожатие без применённого плана.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpSynEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
}

impl R2oTcpSynEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 1);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        Some(body)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpCleanHandshakeEvent {
    pub key: [u8; KEY_LEN],
}

impl R2oTcpCleanHandshakeEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 {
            return None;
        }
        Some(self.key.to_vec())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpEarlyRstEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub planned: bool,
    pub ttl: u8,
    pub reference_ttl: u8,
    pub traffic_class: u8,
    pub ip_id: u16,
}

/// TCP RST, снятый защитой до первого ответа на ClientHello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpRstCutSignalEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub ttl: u8,
    pub reference_ttl: u8,
    pub traffic_class: u8,
    pub ip_id: u16,
}

/// Полный ответный TLS-обмен одного TCP-потока, нужный для точечной проверки.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpExchangeEvent {
    pub key: [u8; KEY_LEN],
    pub first_record_type: u8,
    pub bytes_after_client_hello: u32,
    /// Биты типов TLS-записей 20–23.
    pub record_types: u8,
    pub server_hello: bool,
    pub planned: bool,
}

impl R2oTcpExchangeEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 || self.record_types & !0x0f != 0 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 8);
        body.extend_from_slice(&self.key);
        body.push(self.first_record_type);
        body.extend_from_slice(&self.bytes_after_client_hello.to_be_bytes());
        body.push(self.record_types);
        body.push(u8::from(self.server_hello));
        body.push(u8::from(self.planned));
        Some(body)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Повторный ClientHello TCP без распознанного ответа сервера.
pub struct R2oTcpRepeatEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub planned: bool,
}

impl R2oTcpRepeatEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 2);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.push(u8::from(self.planned));
        Some(body)
    }
}

impl R2oTcpEarlyRstEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 7);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.push(u8::from(self.planned));
        body.push(self.ttl);
        body.push(self.reference_ttl);
        body.push(self.traffic_class);
        body.extend_from_slice(&self.ip_id.to_be_bytes());
        Some(body)
    }
}

impl R2oTcpRstCutSignalEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 6);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.push(self.ttl);
        body.push(self.reference_ttl);
        body.push(self.traffic_class);
        body.extend_from_slice(&self.ip_id.to_be_bytes());
        Some(body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oTcpStallEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub elapsed_ms: u32,
    pub estimated_packets: u32,
    pub planned: bool,
    /// Был ли ServerHello до зависания.
    pub server_hello: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oTcpFinRetryEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub planned: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oTcpRstAfterAppEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub planned: bool,
}

impl R2oTcpFinRetryEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 2);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.push(u8::from(self.planned));
        Some(body)
    }
}

impl R2oTcpRstAfterAppEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 2);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.push(u8::from(self.planned));
        Some(body)
    }
}

impl R2oTcpStallEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key)
            || self.key[37] != 6
            || self.elapsed_ms == 0
            || self.estimated_packets == 0
        {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 11);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.extend_from_slice(&self.elapsed_ms.to_be_bytes());
        body.extend_from_slice(&self.estimated_packets.to_be_bytes());
        body.push(u8::from(self.planned));
        body.push(u8::from(self.server_hello));
        Some(body)
    }
}

impl R2oTcpSilenceEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 || self.elapsed_ms == 0 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 6);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.push(u8::from(self.planned));
        body.extend_from_slice(&self.elapsed_ms.to_be_bytes());
        Some(body)
    }
}

impl R2oUdpSuspectEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 17 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 2);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.push(u8::from(self.planned));
        Some(body)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oVoiceProofKind {
    DiscordDiscovery {
        mapped_ip: std::net::Ipv4Addr,
        mapped_port: u16,
    },
    StunBinding,
    RtpMedia {
        outbound_packets: u8,
        inbound_packets: u8,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVoiceProofEvent {
    pub key: [u8; KEY_LEN],
    pub trial_id: [u8; 16],
    pub proof: R2oVoiceProofKind,
}

impl R2oVoiceProofEvent {
    pub fn event_type(&self) -> u16 {
        match self.proof {
            R2oVoiceProofKind::DiscordDiscovery { .. } => EVENT_R2O_VOICE_PROOF,
            R2oVoiceProofKind::StunBinding => EVENT_R2O_VOICE_STUN_PROOF,
            R2oVoiceProofKind::RtpMedia { .. } => EVENT_R2O_VOICE_RTP_PROOF,
        }
    }

    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key)
            || self.key[0] != 4
            || self.key[37] != 17
            || self.trial_id.iter().all(|byte| *byte == 0)
        {
            return None;
        }
        let extra_len = match self.proof {
            R2oVoiceProofKind::DiscordDiscovery {
                mapped_ip,
                mapped_port,
            } if mapped_ip.is_unspecified() || mapped_ip.is_multicast() || mapped_port == 0 => {
                return None;
            }
            R2oVoiceProofKind::DiscordDiscovery { .. } => 22,
            R2oVoiceProofKind::StunBinding => 0,
            R2oVoiceProofKind::RtpMedia {
                outbound_packets,
                inbound_packets,
            } if outbound_packets < VOICE_RTP_PROOF_MIN_PACKETS
                || inbound_packets < VOICE_RTP_PROOF_MIN_PACKETS =>
            {
                return None;
            }
            R2oVoiceProofKind::RtpMedia { .. } => 2,
        };
        let mut r2o_body = Vec::with_capacity(KEY_LEN + 16 + extra_len);
        r2o_body.extend_from_slice(&self.key);
        r2o_body.extend_from_slice(&self.trial_id);
        if let R2oVoiceProofKind::DiscordDiscovery {
            mapped_ip,
            mapped_port,
        } = self.proof
        {
            r2o_body.extend_from_slice(&mapped_ip.octets());
            r2o_body.extend_from_slice(&mapped_port.to_be_bytes());
        }
        if let R2oVoiceProofKind::RtpMedia {
            outbound_packets,
            inbound_packets,
        } = self.proof
        {
            r2o_body.extend_from_slice(&[outbound_packets, inbound_packets]);
        }
        Some(r2o_body)
    }
}

impl R2oVoiceSuspectEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[0] != 4 || self.key[37] != 17 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 1);
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        Some(body)
    }
}

impl R2oVoiceDiscoveryObservation {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if self.generation == 0 {
            return None;
        }
        let mut body = self.flow.event_body()?;
        body.extend_from_slice(&self.generation.to_be_bytes());
        body.push(u8::from(self.answered));
        Some(body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpPortalEvent {
    pub key: [u8; KEY_LEN],
    /// Успел ли r2o-datapath ответить клиенту перенаправлением на HTTPS.
    pub answered: bool,
    pub host: Vec<u8>,
}

impl HttpPortalEvent {
    /// Кодирует минимальное событие HTTP-портала протокола r2o v22.
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if self.key[37] != 6 || self.host.is_empty() || self.host.len() > MAX_DNS_NAME_LEN {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 2 + self.host.len());
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.answered));
        body.push(self.host.len() as u8);
        body.extend_from_slice(&self.host);
        Some(body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpResponseEvent {
    pub key: [u8; KEY_LEN],
    /// Исход: 1 — полный ответ, 2 — неизвестен, 3 — портал, 4 — обрыв.
    pub code: u8,
    pub host: Vec<u8>,
    pub execution_id: u64,
    pub plan_id: [u8; 16],
    pub trial_id: [u8; 16],
    pub request_ms: u64,
    pub path: Vec<u8>,
    pub binding: BindingContext,
    pub status: u16,
    pub body_bytes: u64,
    pub request_no: u64,
}

impl HttpResponseEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key)
            || self.key[37] != 6
            || self.host.is_empty()
            || self.host.len() > u8::MAX as usize
            || self.path.len() >= 1024
            || !matches!(self.code, 1..=HTTP_RETRY_BEFORE_RESPONSE)
            || self.status > 599
            || self.code == 1 && self.status < 200
            || self.code >= HTTP_RESET_BEFORE_RESPONSE && (self.status != 0 || self.body_bytes != 0)
            || self.request_no == 0
            || !valid_binding(&self.binding)
        {
            return None;
        }

        let mut body = Vec::with_capacity(
            KEY_LEN
                + 2
                + self.host.len()
                + HTTP_CONTEXT_HEADER_LEN
                + self.path.len()
                + HTTP_BINDING_LEN
                + HTTP_RESPONSE_SUFFIX_LEN,
        );
        body.extend_from_slice(&self.key);
        body.push(self.code);
        body.push(self.host.len() as u8);
        body.extend_from_slice(&self.host);
        body.extend_from_slice(&self.execution_id.to_be_bytes());
        body.extend_from_slice(&self.plan_id);
        body.extend_from_slice(&self.trial_id);
        body.extend_from_slice(&self.request_ms.to_be_bytes());
        body.extend_from_slice(&(self.path.len() as u16).to_be_bytes());
        body.extend_from_slice(&self.path);
        body.extend_from_slice(&self.binding.generation.to_be_bytes());
        body.extend_from_slice(&[
            self.binding.kind,
            self.binding.family,
            self.binding.shape,
            u8::from(self.binding.temporary),
        ]);
        body.extend_from_slice(&self.binding.epoch);
        body.extend_from_slice(&self.status.to_be_bytes());
        body.extend_from_slice(&self.body_bytes.to_be_bytes());
        body.extend_from_slice(&self.request_no.to_be_bytes());
        Some(body)
    }
}

/// Request one retained or future ClientHello snapshot for a name and address family.
pub fn encode_arm_shape(name: &str, transport: u8, family: u8) -> Result<Vec<u8>, &'static str> {
    // Пустое имя — wildcard C `d2k_session_want_shape_family` (len==0
    // подходит любому сохранённому приветствию, `session.c:2938-2958`).
    // Имя может занимать до 255 байт.
    if name.len() > u8::MAX as usize || !matches!(transport, 6 | 17) || !matches!(family, 4 | 6) {
        return Err("запрос снимка требует транспорт и IP family из протокола");
    }
    let mut body = Vec::with_capacity(name.len() + 3);
    body.push(name.len() as u8);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&[transport, family]);
    encode_frame(COMMAND_ARM_SHAPE, &body)
}

pub fn decode_arm_shape(frame: &Frame) -> Result<ArmShapeCommand, &'static str> {
    if frame.kind != COMMAND_ARM_SHAPE || frame.body.len() < 3 {
        return Err("неверная команда ARM_SHAPE");
    }
    let name_len = usize::from(frame.body[0]);
    // Имя может занимать до 255 байт.
    if frame.body.len() != name_len + 3
        || !matches!(frame.body[name_len + 1], 6 | 17)
        || !matches!(frame.body[name_len + 2], 4 | 6)
    {
        return Err("неверные имя, транспорт или IP family команды ARM_SHAPE");
    }
    Ok(ArmShapeCommand {
        name: frame.body[1..name_len + 1].to_vec(),
        transport: frame.body[name_len + 1],
        family: frame.body[name_len + 2],
    })
}

pub fn encode_frame(kind: u16, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut frame = start_frame(kind, body.len())?;
    frame.extend_from_slice(body);
    Ok(frame)
}

fn start_frame(kind: u16, body_len: usize) -> Result<Vec<u8>, &'static str> {
    if body_len > FRAME_MAX - 2 {
        return Err("кадр слишком длинный");
    }
    let length = body_len + 2;
    let mut frame = Vec::with_capacity(length + 4);
    frame.extend_from_slice(&(length as u32).to_be_bytes());
    frame.extend_from_slice(&kind.to_be_bytes());
    Ok(frame)
}

pub fn read_frame(reader: &mut impl Read) -> io::Result<Frame> {
    let mut header = [0; 6];
    reader.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header[..4].try_into().expect("fixed frame header")) as usize;
    if !(2..=FRAME_MAX).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "длина управляющего кадра вне допустимого диапазона",
        ));
    }
    let mut body = vec![0; length - 2];
    reader.read_exact(&mut body)?;
    Ok(Frame {
        kind: u16::from_be_bytes([header[4], header[5]]),
        body,
    })
}

pub fn write_frame(writer: &mut impl Write, kind: u16, body: &[u8]) -> io::Result<()> {
    let frame = encode_frame(kind, body)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    writer.write_all(&frame)
}

pub const PROTOCOL_VERSION_V22: u16 = 22;

pub fn encode_greeting(send_maxlen: u32) -> Result<Vec<u8>, &'static str> {
    encode_greeting_profile(WireProfile::V48, RELEASE_ID, send_maxlen)
}

pub fn encode_greeting_profile(
    profile: WireProfile,
    release_id: &str,
    send_maxlen: u32,
) -> Result<Vec<u8>, &'static str> {
    if !valid_release_id(release_id) {
        return Err("RELEASE_ID имеет недопустимый формат");
    }
    let version = match profile {
        WireProfile::V22 => PROTOCOL_VERSION_V22,
        WireProfile::V48 => PROTOCOL_VERSION,
    };
    let release = release_id.as_bytes();
    let mut body = vec![0; KEY_LEN + 7 + release.len()];
    body[0] = 4;
    body[KEY_LEN..KEY_LEN + 2].copy_from_slice(&version.to_be_bytes());
    body[KEY_LEN + 2..KEY_LEN + 6].copy_from_slice(&send_maxlen.to_be_bytes());
    body[KEY_LEN + 6] = release.len() as u8;
    body[KEY_LEN + 7..].copy_from_slice(release);
    encode_frame(EVENT_PROTOCOL, &body)
}

pub fn decode_greeting(frame: &Frame) -> Result<Greeting, &'static str> {
    if frame.kind != EVENT_PROTOCOL || frame.body.len() < KEY_LEN + 7 {
        return Err("неверное приветствие датапата");
    }
    validate_zero_key(&frame.body[..KEY_LEN])?;
    let version = u16::from_be_bytes([frame.body[KEY_LEN], frame.body[KEY_LEN + 1]]);
    let send_maxlen = u32::from_be_bytes(
        frame.body[KEY_LEN + 2..KEY_LEN + 6]
            .try_into()
            .expect("fixed greeting header"),
    );
    let release_len = usize::from(frame.body[KEY_LEN + 6]);
    let release = frame
        .body
        .get(KEY_LEN + 7..KEY_LEN + 7 + release_len)
        .filter(|_| frame.body.len() == KEY_LEN + 7 + release_len)
        .ok_or("обрезанный release ID в приветствии")?;
    let release_id = std::str::from_utf8(release).map_err(|_| "release ID не UTF-8")?;
    if !valid_release_id(release_id) {
        return Err("release ID в приветствии недопустим");
    }
    Ok(Greeting {
        version,
        send_maxlen,
        release_id: release_id.to_owned(),
    })
}

pub const EVENT_LEGACY_SUSPECT: u16 = 0x0002;
pub const EVENT_LEGACY_EXCHANGE: u16 = 0x0005;
pub const EVENT_LEGACY_SHAPE: u16 = 0x0007;
pub const EVENT_LEGACY_CLIENT_TCP: u16 = 0x000d;

pub const LEGACY_PLANNED_UNKNOWN: u8 = 0;
pub const LEGACY_PLANNED_YES: u8 = 1;
pub const LEGACY_PLANNED_NO: u8 = 2;

/// Подозрение v22: ключ, код причины и необязательные подробности.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegacySuspectEvent {
    pub key: [u8; KEY_LEN],
    pub code: u8,
    pub ttl: u8,
    pub reference_ttl: u8,
    pub traffic_class: u8,
    pub ip_id: u16,
    pub planned: u8,
    pub client_shape: u8,
    pub num: u16,
}

impl LegacySuspectEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 || self.code == 0 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 10);
        body.extend_from_slice(&self.key);
        body.push(self.code);
        body.push(self.ttl);
        body.push(self.reference_ttl);
        body.push(self.traffic_class);
        body.extend_from_slice(&self.ip_id.to_be_bytes());
        body.push(self.planned);
        body.push(self.client_shape);
        body.extend_from_slice(&self.num.to_be_bytes());
        Some(body)
    }
}

/// Ответный TLS-обмен v22: первая запись, маска типов, длина и приёмка.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegacyExchangeEvent {
    pub key: [u8; KEY_LEN],
    pub first_record_type: u8,
    pub seen_types: u8,
    pub num: u32,
    pub server_hello: bool,
    pub planned: u8,
}

impl LegacyExchangeEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key) || self.key[37] != 6 || self.seen_types & !0x0f != 0 {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 8);
        body.extend_from_slice(&self.key);
        body.push(self.first_record_type);
        body.push(self.seen_types);
        body.extend_from_slice(&self.num.to_be_bytes());
        body.push(u8::from(self.server_hello));
        body.push(self.planned);
        Some(body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyShapeEvent {
    pub key: [u8; KEY_LEN],
    pub client_hello: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyClientTcpEvent {
    pub key: [u8; KEY_LEN],
    pub options: Vec<u8>,
}

pub fn decode_legacy_suspect(frame: &Frame) -> Result<LegacySuspectEvent, &'static str> {
    if frame.kind != EVENT_LEGACY_SUSPECT || frame.body.len() < KEY_LEN + 1 {
        return Err("неверное событие SUSPECT v22");
    }
    let key: [u8; KEY_LEN] = frame
        .body
        .get(..KEY_LEN)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("неверный ключ SUSPECT v22")?;
    if !valid_flow_key(&key) || key[37] != 6 {
        return Err("SUSPECT v22 привязан не к TCP-потоку");
    }
    let rest = &frame.body[KEY_LEN..];
    let byte = |index: usize| rest.get(index).copied().unwrap_or(0);
    let code = rest[0];
    if code == 0 {
        return Err("SUSPECT v22 без кода причины");
    }
    Ok(LegacySuspectEvent {
        key,
        code,
        ttl: byte(1),
        reference_ttl: byte(2),
        traffic_class: byte(3),
        ip_id: u16::from_be_bytes([byte(4), byte(5)]),
        planned: byte(6),
        client_shape: byte(7),
        num: u16::from_be_bytes([byte(8), byte(9)]),
    })
}

pub fn decode_legacy_exchange(frame: &Frame) -> Result<LegacyExchangeEvent, &'static str> {
    if frame.kind != EVENT_LEGACY_EXCHANGE || frame.body.len() < KEY_LEN + 6 {
        return Err("неверное событие EXCHANGE v22");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ EXCHANGE v22")?;
    if !valid_flow_key(&key) {
        return Err("EXCHANGE v22 содержит неверный ключ потока");
    }
    let rest = &frame.body[KEY_LEN..];
    Ok(LegacyExchangeEvent {
        key,
        first_record_type: rest[0],
        seen_types: rest[1],
        num: u32::from_be_bytes([rest[2], rest[3], rest[4], rest[5]]),
        server_hello: rest.get(6).is_some_and(|byte| *byte != 0),
        planned: rest.get(7).copied().unwrap_or(LEGACY_PLANNED_UNKNOWN),
    })
}

pub fn decode_legacy_shape(frame: &Frame) -> Result<LegacyShapeEvent, &'static str> {
    if frame.kind != EVENT_LEGACY_SHAPE || frame.body.len() <= KEY_LEN {
        return Err("неверное событие SHAPE v22");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ SHAPE v22")?;
    if !valid_flow_key(&key) || key[37] != 6 {
        return Err("SHAPE v22 привязан не к TCP-потоку");
    }
    Ok(LegacyShapeEvent {
        key,
        client_hello: frame.body[KEY_LEN..].to_vec(),
    })
}

pub fn decode_legacy_client_tcp(frame: &Frame) -> Result<LegacyClientTcpEvent, &'static str> {
    if frame.kind != EVENT_LEGACY_CLIENT_TCP {
        return Err("неверное событие CLIENT_TCP v22");
    }
    let key: [u8; KEY_LEN] = frame
        .body
        .get(..KEY_LEN)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("неверный ключ CLIENT_TCP v22")?;
    if !valid_flow_key(&key) || key[37] != 6 {
        return Err("CLIENT_TCP v22 привязан не к TCP-потоку");
    }
    let options = frame.body[KEY_LEN..].to_vec();
    if options.len() > 40 {
        return Err("набор опций TCP клиента длиннее 40 байт");
    }
    Ok(LegacyClientTcpEvent { key, options })
}

/// Перевести R2O v48 событие в набор кадров протокола v22.
///
/// Возвращает пустой список для R2O-only событий, чтобы не отправлять C
/// контроллеру неизвестные ему номера. События, совпадающие по формату,
/// вызывающий код отправляет без преобразования.
pub fn translate_event_to_v22(kind: u16, body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let frame = Frame {
        kind,
        body: body.to_vec(),
    };
    match kind {
        EVENT_CLIENT_SHAPE => {
            let Ok(event) = decode_client_shape(&frame) else {
                return Vec::new();
            };
            let client_tcp = LegacyClientTcpEvent {
                key: event.key,
                options: Vec::new(),
            };
            let mut frames = Vec::with_capacity(2);
            let mut tcp_body = Vec::with_capacity(KEY_LEN);
            tcp_body.extend_from_slice(&client_tcp.key);
            frames.push((EVENT_LEGACY_CLIENT_TCP, tcp_body));
            let mut shape_body = Vec::with_capacity(KEY_LEN + event.client_hello.len());
            shape_body.extend_from_slice(&event.key);
            shape_body.extend_from_slice(&event.client_hello);
            frames.push((EVENT_LEGACY_SHAPE, shape_body));
            frames
        }
        EVENT_R2O_TCP_EARLY_RST => {
            let Ok(event) = decode_r2o_tcp_early_rst(&frame) else {
                return Vec::new();
            };
            let suspect = LegacySuspectEvent {
                key: event.key,
                code: 1,
                ttl: event.ttl,
                reference_ttl: event.reference_ttl,
                traffic_class: event.traffic_class,
                ip_id: event.ip_id,
                planned: if event.planned {
                    LEGACY_PLANNED_YES
                } else {
                    LEGACY_PLANNED_NO
                },
                client_shape: 0,
                num: 0,
            };
            suspect
                .event_body()
                .map(|body| vec![(EVENT_LEGACY_SUSPECT, body)])
                .unwrap_or_default()
        }
        EVENT_R2O_TCP_REPEAT => {
            let Ok(event) = decode_r2o_tcp_repeat(&frame) else {
                return Vec::new();
            };
            legacy_suspect_from_planned(event.key, 2, event.planned, 0, 0, 0, 0, 0)
        }
        EVENT_R2O_TCP_SILENT => {
            let Ok(event) = decode_r2o_tcp_silence(&frame) else {
                return Vec::new();
            };
            legacy_suspect_from_planned(event.key, 3, event.planned, 0, 0, 0, 0, 0)
        }
        EVENT_R2O_TCP_RST_CUT => {
            let Ok(event) = decode_r2o_tcp_rst_cut_signal(&frame) else {
                return Vec::new();
            };
            let suspect = LegacySuspectEvent {
                key: event.key,
                code: 4,
                ttl: event.ttl,
                reference_ttl: event.reference_ttl,
                traffic_class: event.traffic_class,
                ip_id: event.ip_id,
                planned: LEGACY_PLANNED_UNKNOWN,
                client_shape: 0,
                num: 0,
            };
            suspect
                .event_body()
                .map(|body| vec![(EVENT_LEGACY_SUSPECT, body)])
                .unwrap_or_default()
        }
        EVENT_R2O_TCP_RST_AFTER_APP => {
            let Ok(event) = decode_r2o_tcp_rst_after_app(&frame) else {
                return Vec::new();
            };
            legacy_suspect_from_planned(event.key, 5, event.planned, 0, 0, 0, 0, 0)
        }
        EVENT_R2O_TCP_FIN_RETRY => {
            let Ok(event) = decode_r2o_tcp_fin_retry(&frame) else {
                return Vec::new();
            };
            legacy_suspect_from_planned(event.key, 6, event.planned, 0, 0, 0, 0, 0)
        }
        EVENT_R2O_TCP_STALL => {
            let Ok(event) = decode_r2o_tcp_stall(&frame) else {
                return Vec::new();
            };
            let num =
                u16::try_from(event.estimated_packets.min(u32::from(u16::MAX))).unwrap_or(u16::MAX);
            legacy_suspect_from_planned(event.key, 8, event.planned, 0, 0, 0, 0, num)
        }
        EVENT_R2O_TCP_EXCHANGE => {
            let Ok(event) = decode_r2o_tcp_exchange(&frame) else {
                return Vec::new();
            };
            let exchange = LegacyExchangeEvent {
                key: event.key,
                first_record_type: event.first_record_type,
                seen_types: event.record_types,
                num: event.bytes_after_client_hello,
                server_hello: event.server_hello,
                planned: if event.planned {
                    LEGACY_PLANNED_YES
                } else {
                    LEGACY_PLANNED_NO
                },
            };
            exchange
                .event_body()
                .map(|body| vec![(EVENT_LEGACY_EXCHANGE, body)])
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

fn legacy_suspect_from_planned(
    key: [u8; KEY_LEN],
    code: u8,
    planned: bool,
    ttl: u8,
    reference_ttl: u8,
    traffic_class: u8,
    ip_id: u16,
    num: u16,
) -> Vec<(u16, Vec<u8>)> {
    let suspect = LegacySuspectEvent {
        key,
        code,
        ttl,
        reference_ttl,
        traffic_class,
        ip_id,
        planned: if planned {
            LEGACY_PLANNED_YES
        } else {
            LEGACY_PLANNED_NO
        },
        client_shape: 0,
        num,
    };
    suspect
        .event_body()
        .map(|body| vec![(EVENT_LEGACY_SUSPECT, body)])
        .unwrap_or_default()
}

pub fn encode_set_name(
    name: &str,
    shape: u8,
    family: u8,
    plan_records: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if name.is_empty() || name.len() > u8::MAX as usize {
        return Err("имя должно занимать от 1 до 255 байт");
    }
    if !matches!(family, 4 | 6) {
        return Err("семейство должно быть 4 или 6");
    }
    // Совместимость формы и плана проверяет datapath.
    let mut frame = start_frame(COMMAND_SET_NAME, 3 + name.len() + plan_records.len())?;
    frame.push(name.len() as u8);
    frame.extend_from_slice(name.as_bytes());
    frame.extend_from_slice(&[shape, family]);
    frame.extend_from_slice(plan_records);
    Ok(frame)
}

/// При нулевом порте источника формирует SET_NAME, иначе SET_NAME_PROBE.
pub fn encode_set_name_family(
    name: &str,
    transport: u8,
    shape: u8,
    family: u8,
    source_port: u16,
    plan_records: &[u8],
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    // Проверяем транспорт запроса. В кадре передаётся форма привязки.
    if !matches!(transport, 6 | 17) {
        return Err("транспорт должен быть 6 (TCP) или 17 (UDP)");
    }
    if source_port == 0 {
        encode_set_name(name, shape, family, plan_records)
    } else {
        encode_set_name_probe(name, shape, family, source_port, plan_records, trial_id)
    }
}

pub fn encode_set_name_bound(
    name: &str,
    shape: u8,
    family: u8,
    plan_records: &[u8],
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    if name.is_empty() || name.len() > u8::MAX as usize {
        return Err("имя должно занимать от 1 до 255 байт");
    }
    if !matches!(family, 4 | 6) {
        return Err("семейство должно быть 4 или 6");
    }
    let mut frame = start_frame(
        COMMAND_SET_NAME_BOUND,
        3 + name.len() + plan_records.len() + trial_id.len(),
    )?;
    frame.push(name.len() as u8);
    frame.extend_from_slice(name.as_bytes());
    frame.extend_from_slice(&[shape, family]);
    frame.extend_from_slice(plan_records);
    frame.extend_from_slice(&trial_id);
    Ok(frame)
}

/// Ключ сетевой цели: семейство, канонический адрес, форма, серверный порт.
pub fn decode_endpoint_key(bytes: &[u8]) -> Option<(SocketAddr, u8)> {
    let &[family, ip @ .., shape, port_hi, port_lo]: &[u8; ENDPOINT_KEY_LEN] =
        bytes.try_into().ok()?;
    let ip = match family {
        4 if ip[4..].iter().all(|byte| *byte == 0) => {
            IpAddr::from(<[u8; 4]>::try_from(&ip[..4]).ok()?)
        }
        6 => IpAddr::from(ip),
        _ => return None,
    };
    let port = u16::from_be_bytes([port_hi, port_lo]);
    (endpoint_shape_valid(shape) && port != 0 && !ip.is_unspecified() && !ip.is_multicast())
        .then_some((SocketAddr::new(ip, port), shape))
}

const fn endpoint_shape_valid(shape: u8) -> bool {
    matches!(
        shape,
        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_QUIC | SHAPE_VOICE | SHAPE_DNS_PROBE | SHAPE_DNS_TCP
    ) || is_tcp_context_shape(shape)
}

pub const fn dns_endpoint_shape(transport: u8) -> Option<u8> {
    match transport {
        6 => Some(SHAPE_DNS_TCP),
        17 => Some(SHAPE_DNS_PROBE),
        _ => None,
    }
}

pub const fn dns_endpoint_transport(shape: u8) -> Option<u8> {
    match shape {
        SHAPE_DNS_TCP => Some(6),
        SHAPE_DNS_PROBE => Some(17),
        _ => None,
    }
}

fn endpoint_key(endpoint: SocketAddr, shape: u8) -> Result<[u8; ENDPOINT_KEY_LEN], &'static str> {
    if !endpoint_shape_valid(shape)
        || endpoint.port() == 0
        || endpoint.ip().is_unspecified()
        || endpoint.ip().is_multicast()
        || matches!(endpoint, SocketAddr::V6(addr) if addr.scope_id() != 0 || addr.flowinfo() != 0)
    {
        return Err("неверный ключ адресной привязки");
    }
    let mut key = [0; ENDPOINT_KEY_LEN];
    match endpoint.ip() {
        IpAddr::V4(ip) => {
            key[0] = 4;
            key[1..5].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            key[0] = 6;
            key[1..17].copy_from_slice(&ip.octets());
        }
    }
    key[17] = shape;
    key[18..20].copy_from_slice(&endpoint.port().to_be_bytes());
    Ok(key)
}

pub fn encode_set_endpoint(
    endpoint: SocketAddr,
    shape: u8,
    plan_records: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let key = endpoint_key(endpoint, shape)?;
    let mut frame = start_frame(COMMAND_SET_ENDPOINT, key.len() + plan_records.len())?;
    frame.extend_from_slice(&key);
    frame.extend_from_slice(plan_records);
    Ok(frame)
}

pub fn encode_delete_endpoint(endpoint: SocketAddr, shape: u8) -> Result<Vec<u8>, &'static str> {
    encode_frame(COMMAND_DEL_ENDPOINT, &endpoint_key(endpoint, shape)?)
}

pub fn encode_set_endpoint_bound(
    endpoint: SocketAddr,
    shape: u8,
    plan_records: &[u8],
    token: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    if token == [0; 16] {
        return Err("подтверждаемая UDP-привязка требует ненулевой токен");
    }
    let key = endpoint_key(endpoint, shape)?;
    let mut frame = start_frame(
        COMMAND_SET_ENDPOINT_BOUND,
        key.len() + plan_records.len() + token.len(),
    )?;
    frame.extend_from_slice(&key);
    frame.extend_from_slice(plan_records);
    frame.extend_from_slice(&token);
    Ok(frame)
}

/// Закрепляем измеренную форму DNS/UDP за точным endpoint.
pub fn encode_set_dns_endpoint(
    endpoint: SocketAddr,
    query_len: u16,
    plan_records: &[u8],
    token: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    encode_set_dns_endpoint_for_transport(endpoint, 17, query_len, plan_records, token)
}

/// Длина относится к байтам на проводе, включая двухбайтный префикс DNS/TCP.
pub fn encode_set_dns_endpoint_for_transport(
    endpoint: SocketAddr,
    transport: u8,
    query_len: u16,
    plan_records: &[u8],
    token: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let shape = dns_endpoint_shape(transport).ok_or("неподдерживаемый транспорт DNS")?;
    let key = endpoint_key(endpoint, shape)?;
    if token == [0; 16]
        || !crate::dns_probe::is_dns_probe_wire_length(usize::from(query_len), transport)
    {
        return Err("DNS endpoint требует измеренную длину запроса и ненулевой токен");
    }
    let mut frame = start_frame(
        COMMAND_SET_DNS_ENDPOINT,
        key.len() + 2 + plan_records.len() + token.len(),
    )?;
    frame.extend_from_slice(&key);
    frame.extend_from_slice(&query_len.to_be_bytes());
    frame.extend_from_slice(plan_records);
    frame.extend_from_slice(&token);
    Ok(frame)
}

pub fn encode_set_addr(
    address: IpAddr,
    shape: u8,
    plan_records: &[u8],
) -> Result<Vec<u8>, &'static str> {
    encode_addr(COMMAND_SET_ADDR, address, shape, plan_records)
}

pub fn encode_delete_addr(address: IpAddr, shape: u8) -> Result<Vec<u8>, &'static str> {
    encode_addr(COMMAND_DEL_ADDR, address, shape, &[])
}

fn encode_addr(
    command: u16,
    address: IpAddr,
    shape: u8,
    plan_records: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if !valid_addr_shape(shape) {
        return Err("адресная привязка требует поддерживаемую форму");
    }
    let mut frame = start_frame(command, 18 + plan_records.len())?;
    match address {
        IpAddr::V4(address) => {
            frame.push(4);
            frame.extend_from_slice(&address.octets());
            frame.extend_from_slice(&[0; 12]);
        }
        IpAddr::V6(address) => {
            frame.push(6);
            frame.extend_from_slice(&address.octets());
        }
    }
    frame.push(shape);
    frame.extend_from_slice(plan_records);
    Ok(frame)
}

fn valid_addr_shape(shape: u8) -> bool {
    matches!(
        shape,
        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_QUIC | SHAPE_VOICE | SHAPE_ECH_TCP
    ) || is_tcp_context_shape(shape)
}

pub fn encode_set_suffix(
    suffix: &str,
    shape: u8,
    family: u8,
    plan_records: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if suffix.is_empty() || suffix.len() > MAX_DNS_NAME_LEN {
        return Err("суффикс должен занимать от 1 до 253 байт");
    }
    if !matches!(family, 4 | 6)
        || !(matches!(
            shape,
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_QUIC | SHAPE_ECH_TCP
        ) || is_tcp_context_shape(shape))
        || !valid_domain_plan_records(shape, plan_records)
    {
        return Err("суффикс требует поддерживаемые форму, семейство и план");
    }
    let mut frame = start_frame(COMMAND_SET_SUFFIX, 3 + suffix.len() + plan_records.len())?;
    frame.push(suffix.len() as u8);
    frame.extend_from_slice(suffix.as_bytes());
    frame.extend_from_slice(&[shape, family]);
    frame.extend_from_slice(plan_records);
    Ok(frame)
}

pub fn encode_delete_suffix(
    suffix: &str,
    transport: u8,
    shape: u8,
    family: u8,
) -> Result<Vec<u8>, &'static str> {
    encode_domain_area_key(COMMAND_DEL_SUFFIX, suffix, transport, shape, family)
}

pub fn encode_set_bypass(
    name: &str,
    transport: u8,
    shape: u8,
    family: u8,
) -> Result<Vec<u8>, &'static str> {
    encode_domain_area_key(COMMAND_SET_BYPASS, name, transport, shape, family)
}

/// Срок временного пропуска стартовой пробы после прямой проверки HTTPS.
pub fn initial_https_lease(shape: u8) -> std::time::Duration {
    std::time::Duration::from_secs(if r2o_link_shape_tcp_base(shape) == SHAPE_ECH_TCP {
        60
    } else {
        1800
    })
}

pub fn encode_set_initial_https_direct(
    name: &str,
    endpoint: SocketAddr,
    shape: u8,
    lease: std::time::Duration,
) -> Result<Vec<u8>, &'static str> {
    let seconds = lease.min(initial_https_lease(shape)).as_secs() as u16;
    if name.is_empty()
        || name.len() > MAX_DNS_NAME_LEN
        || endpoint.port() != 443
        || !is_tcp_context_shape(shape)
        || seconds == 0
    {
        return Err("недопустимая область прямой проверки HTTPS");
    }
    let family = if endpoint.is_ipv4() { 4 } else { 6 };
    let address_bytes = if endpoint.is_ipv4() { 4 } else { 16 };
    let mut frame = start_frame(COMMAND_SET_BYPASS, name.len() + 6 + address_bytes)?;
    frame.push(name.len() as u8);
    frame.extend_from_slice(name.as_bytes());
    frame.extend_from_slice(&[6, shape, family]);
    match endpoint.ip() {
        std::net::IpAddr::V4(address) => frame.extend_from_slice(&address.octets()),
        std::net::IpAddr::V6(address) => frame.extend_from_slice(&address.octets()),
    }
    frame.extend_from_slice(&seconds.to_be_bytes());
    Ok(frame)
}

pub fn encode_delete_bypass(
    name: &str,
    transport: u8,
    shape: u8,
    family: u8,
) -> Result<Vec<u8>, &'static str> {
    encode_domain_area_key(COMMAND_DEL_BYPASS, name, transport, shape, family)
}

fn encode_domain_area_key(
    command: u16,
    name: &str,
    transport: u8,
    shape: u8,
    family: u8,
) -> Result<Vec<u8>, &'static str> {
    if name.is_empty() || name.len() > MAX_DNS_NAME_LEN {
        return Err("имя области должно занимать от 1 до 253 байт");
    }
    if !valid_domain_area_context(transport, shape, family) {
        return Err("область требует поддерживаемые транспорт, форму и семейство");
    }
    let mut frame = start_frame(command, 4 + name.len())?;
    frame.push(name.len() as u8);
    frame.extend_from_slice(name.as_bytes());
    frame.extend_from_slice(&[transport, shape, family]);
    Ok(frame)
}

fn valid_domain_area_context(transport: u8, shape: u8, family: u8) -> bool {
    matches!(family, 4 | 6)
        && ((transport == 6
            && (matches!(shape, SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP)
                || is_tcp_context_shape(shape)))
            || (transport == 17 && shape == SHAPE_QUIC))
}

fn valid_domain_plan_records(shape: u8, records: &[u8]) -> bool {
    Plan::parse_wire(records).is_ok_and(|plan| match shape {
        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP => plan.transport == 6 && plan.proto == 1,
        _ if is_tcp_context_shape(shape) => plan.transport == 6 && plan.proto == 1,
        SHAPE_QUIC => plan.r2o_is_quic_address_plan(),
        _ => false,
    })
}

pub fn encode_set_voice_addr(
    server: std::net::Ipv4Addr,
    plan_records: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if server.is_unspecified() || server.is_multicast() || !valid_voice_plan_records(plan_records) {
        return Err("адресная голосовая привязка требует IPv4 и UDP voice-план");
    }
    let mut body = Vec::with_capacity(4 + plan_records.len());
    body.extend_from_slice(&server.octets());
    body.extend_from_slice(plan_records);
    encode_frame(COMMAND_SET_VOICE_ADDR, &body)
}

pub fn encode_set_voice_addr_probe(
    client: std::net::Ipv4Addr,
    server: std::net::SocketAddrV4,
    lease_ms: u32,
    plan_records: &[u8],
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    // Нулевой сервер (`0.0.0.0:0`) — дикая карта только для первого
    // Discord IP Discovery на голосовых портах 50000–50099 и стримовых
    // 19294–19344: до ответа сервера контроллер ещё не знает конкретный
    // endpoint. План обязан быть discovery-only, поэтому RTP и обычные
    // STUN-запросы под эту привязку не попадают.
    let discovery_wildcard = server.ip().is_unspecified()
        && server.port() == 0
        && Plan::parse_wire(plan_records).is_ok_and(|plan| plan.r2o_is_discord_discovery_only());
    if client.is_unspecified()
        || client.is_multicast()
        || ((server.ip().is_unspecified() || server.ip().is_multicast() || server.port() == 0)
            && !discovery_wildcard)
        || lease_ms == 0
        || lease_ms > VOICE_ADDR_PROBE_LEASE_MAX_MS
        || trial_id.iter().all(|byte| *byte == 0)
        || !valid_voice_plan_records(plan_records)
    {
        return Err("временная голосовая привязка имеет недопустимые параметры");
    }
    let mut body = Vec::with_capacity(14 + plan_records.len() + trial_id.len());
    body.extend_from_slice(&client.octets());
    body.extend_from_slice(&server.ip().octets());
    body.extend_from_slice(&server.port().to_be_bytes());
    body.extend_from_slice(&lease_ms.to_be_bytes());
    body.extend_from_slice(plan_records);
    body.extend_from_slice(&trial_id);
    encode_frame(COMMAND_SET_VOICE_ADDR_PROBE, &body)
}

pub fn encode_delete_voice_addr_probe(
    client: std::net::Ipv4Addr,
    server: std::net::SocketAddrV4,
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let discovery_wildcard = server.ip().is_unspecified() && server.port() == 0;
    if client.is_unspecified()
        || client.is_multicast()
        || ((server.ip().is_unspecified() || server.ip().is_multicast() || server.port() == 0)
            && !discovery_wildcard)
        || trial_id.iter().all(|byte| *byte == 0)
    {
        return Err("удаление временной голосовой привязки имеет недопустимые параметры");
    }
    let mut body = Vec::with_capacity(10 + trial_id.len());
    body.extend_from_slice(&client.octets());
    body.extend_from_slice(&server.ip().octets());
    body.extend_from_slice(&server.port().to_be_bytes());
    body.extend_from_slice(&trial_id);
    encode_frame(COMMAND_DEL_VOICE_ADDR_PROBE, &body)
}

pub fn encode_set_addr_probe(
    source: SocketAddr,
    destination: SocketAddr,
    lease_ms: u32,
    plan_records: &[u8],
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let flow = addr_probe_flow(source, destination, 17)?;
    if lease_ms == 0 || lease_ms > ADDR_PROBE_LEASE_MAX_MS || trial_id.iter().all(|byte| *byte == 0)
    {
        return Err("временная QUIC-привязка имеет недопустимые параметры");
    }
    let mut frame = start_frame(COMMAND_SET_ADDR_PROBE, KEY_LEN + 20 + plan_records.len())?;
    frame.extend_from_slice(&flow);
    frame.extend_from_slice(&trial_id);
    frame.extend_from_slice(&lease_ms.to_be_bytes());
    frame.extend_from_slice(plan_records);
    Ok(frame)
}

pub fn encode_delete_addr_probe(
    source: SocketAddr,
    destination: SocketAddr,
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let flow = addr_probe_flow(source, destination, 17)?;
    delete_addr_probe_flow(flow, trial_id)
}

pub fn encode_delete_dns_tcp_probe(
    source: SocketAddr,
    destination: SocketAddr,
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    delete_addr_probe_flow(dns_probe_flow(source, destination, 6)?, trial_id)
}

fn delete_addr_probe_flow(
    flow: [u8; KEY_LEN],
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    if trial_id.iter().all(|byte| *byte == 0) {
        return Err("идентификатор временной адресной привязки не может быть нулевым");
    }
    let mut body = Vec::with_capacity(KEY_LEN + 16);
    body.extend_from_slice(&flow);
    body.extend_from_slice(&trial_id);
    encode_frame(COMMAND_DEL_ADDR_PROBE, &body)
}

/// Временный план DNS/UDP для собственного сокета и точных байтов вопроса.
pub fn encode_set_dns_probe(
    source: SocketAddr,
    destination: SocketAddr,
    lease_ms: u32,
    plan_records: &[u8],
    trial_id: [u8; 16],
    question: &[u8],
) -> Result<Vec<u8>, &'static str> {
    encode_dns_probe(
        dns_probe_flow(source, destination, 17)?,
        lease_ms,
        plan_records,
        trial_id,
        question,
    )
}

/// Временный план DNS/TCP, защищённый длиной и байтами полного DNS-кадра.
pub fn encode_set_dns_tcp_probe(
    source: SocketAddr,
    destination: SocketAddr,
    lease_ms: u32,
    plan_records: &[u8],
    trial_id: [u8; 16],
    frame: &[u8],
) -> Result<Vec<u8>, &'static str> {
    encode_dns_probe(
        dns_probe_flow(source, destination, 6)?,
        lease_ms,
        plan_records,
        trial_id,
        frame,
    )
}

fn dns_probe_flow(
    source: SocketAddr,
    destination: SocketAddr,
    transport: u8,
) -> Result<[u8; KEY_LEN], &'static str> {
    let flow = addr_probe_flow(source, destination, transport)?;
    if source.is_ipv4() != destination.is_ipv4()
        || [source, destination].into_iter().any(|address| {
            matches!(address, SocketAddr::V6(address) if address.scope_id() != 0
                || address.flowinfo() != 0 || address.ip().to_ipv4_mapped().is_some())
        })
        || !valid_exact_addr_probe_flow(&flow, transport)
    {
        return Err("некорректные параметры временной DNS-пробы");
    }
    Ok(flow)
}

fn encode_dns_probe(
    flow: [u8; KEY_LEN],
    lease_ms: u32,
    plan_records: &[u8],
    trial_id: [u8; 16],
    wire: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if lease_ms == 0 || lease_ms > ADDR_PROBE_LEASE_MAX_MS || trial_id == [0; 16] {
        return Err("некорректные параметры временной DNS-пробы");
    }
    let guard = crate::dns_probe::DnsProbeGuard::from_wire(wire, flow[37])
        .ok_or("DNS-проба требует одного полного вопроса класса IN")?;
    let mut body = Vec::with_capacity(KEY_LEN + 54 + plan_records.len());
    body.extend_from_slice(&flow);
    body.extend_from_slice(&trial_id);
    body.extend_from_slice(&lease_ms.to_be_bytes());
    body.extend_from_slice(&guard.length.to_be_bytes());
    body.extend_from_slice(&guard.sha256);
    body.extend_from_slice(plan_records);
    encode_frame(COMMAND_SET_DNS_PROBE, &body)
}

fn address_bytes_16(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(address) => {
            let mut bytes = [0; 16];
            bytes[..4].copy_from_slice(&address.octets());
            bytes
        }
        IpAddr::V6(address) => address.octets(),
    }
}

fn addr_probe_flow(
    source: SocketAddr,
    destination: SocketAddr,
    transport: u8,
) -> Result<[u8; KEY_LEN], &'static str> {
    // C `addr_probe_flow_bytes`: только dst_port != 0; src_port 0, нулевые
    // адреса и разные семейства допускаются, ширина — по family источника.
    if destination.port() == 0 {
        return Err("поток временной привязки имеет недопустимый dst port");
    }
    let family = if source.is_ipv4() { 4 } else { 6 };
    let width = if family == 4 { 4 } else { 16 };
    let mut flow = [0; KEY_LEN];
    flow[0] = family;
    let src = address_bytes_16(source.ip());
    let dst = address_bytes_16(destination.ip());
    flow[1..1 + width].copy_from_slice(&src[..width]);
    flow[17..17 + width].copy_from_slice(&dst[..width]);
    flow[33..35].copy_from_slice(&source.port().to_be_bytes());
    flow[35..37].copy_from_slice(&destination.port().to_be_bytes());
    flow[37] = transport;
    Ok(flow)
}

pub fn valid_udp_addr_probe_flow(flow: &[u8; KEY_LEN]) -> bool {
    valid_exact_addr_probe_flow(flow, 17)
}

pub fn valid_tcp_addr_probe_flow(flow: &[u8; KEY_LEN]) -> bool {
    valid_exact_addr_probe_flow(flow, 6)
}

fn valid_exact_addr_probe_flow(flow: &[u8; KEY_LEN], transport: u8) -> bool {
    if !matches!(flow[0], 4 | 6) || flow[37] != transport {
        return false;
    }
    if u16::from_be_bytes([flow[33], flow[34]]) == 0
        || u16::from_be_bytes([flow[35], flow[36]]) == 0
    {
        return false;
    }
    if flow[0] == 4 {
        flow[5..17].iter().all(|byte| *byte == 0)
            && flow[21..33].iter().all(|byte| *byte == 0)
            && flow[1..5].iter().any(|byte| *byte != 0)
            && flow[17..21].iter().any(|byte| *byte != 0)
    } else {
        flow[1..17].iter().any(|byte| *byte != 0) && flow[17..33].iter().any(|byte| *byte != 0)
    }
}

fn valid_voice_plan_records(plan_records: &[u8]) -> bool {
    Plan::parse_wire(plan_records)
        .is_ok_and(|plan| plan.transport == 17 && plan.proto == PROTO_VOICE)
}

pub fn decode_r2o_voice_proof(frame: &Frame) -> Result<R2oVoiceProofEvent, &'static str> {
    let proof = match frame.kind {
        EVENT_R2O_VOICE_PROOF if frame.body.len() == KEY_LEN + 22 => {
            let mapped_ip = std::net::Ipv4Addr::from(
                <[u8; 4]>::try_from(&frame.body[KEY_LEN + 16..KEY_LEN + 20])
                    .map_err(|_| "неверный адрес ответа Discord Discovery")?,
            );
            let mapped_port = u16::from_be_bytes(
                frame.body[KEY_LEN + 20..KEY_LEN + 22]
                    .try_into()
                    .map_err(|_| "неверный порт ответа Discord Discovery")?,
            );
            R2oVoiceProofKind::DiscordDiscovery {
                mapped_ip,
                mapped_port,
            }
        }
        EVENT_R2O_VOICE_STUN_PROOF if frame.body.len() == KEY_LEN + 16 => {
            R2oVoiceProofKind::StunBinding
        }
        EVENT_R2O_VOICE_RTP_PROOF if frame.body.len() == KEY_LEN + 18 => {
            R2oVoiceProofKind::RtpMedia {
                outbound_packets: frame.body[KEY_LEN + 16],
                inbound_packets: frame.body[KEY_LEN + 17],
            }
        }
        EVENT_R2O_VOICE_PROOF => {
            return Err("неверное событие подтверждения Discord Discovery");
        }
        EVENT_R2O_VOICE_STUN_PROOF => return Err("неверное событие подтверждения STUN"),
        _ => return Err("неизвестный тип подтверждения голосового потока"),
    };
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ подтверждения Discord Discovery")?;
    if !valid_flow_key(&key) || key[0] != 4 || key[37] != 17 {
        return Err("подтверждение Discord Discovery содержит неверный IPv4 UDP-поток");
    }
    let trial_id: [u8; 16] = frame.body[KEY_LEN..KEY_LEN + 16]
        .try_into()
        .map_err(|_| "неверный идентификатор опыта Discord Discovery")?;
    let event = R2oVoiceProofEvent {
        key,
        trial_id,
        proof,
    };
    if event.event_body().is_none() {
        return Err("подтверждение Discord Discovery содержит пустую или недопустимую метку");
    }
    Ok(event)
}

pub fn encode_set_https(name: &str, ttl_seconds: u32) -> Result<Vec<u8>, &'static str> {
    if !valid_control_dns_name(name) {
        return Err("имя HTTPS должно быть корректным DNS-именем длиной до 253 байт");
    }
    // C-кодировщик `d2k_link_set_https` передаёт любой `u32` как есть:
    // обрезку до семи суток выполняет датапат (`ctlsrv.c:446`). Поэтому
    // кодировщик не отвергает больший срок — иначе команда, которую C
    // принял бы, до датапата не доходит.
    let mut body = Vec::with_capacity(5 + name.len());
    body.push(name.len() as u8);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&ttl_seconds.to_be_bytes());
    encode_frame(COMMAND_SET_HTTPS, &body)
}

/// Кодирует полевой бюджет и измеренные пороги потока TCP.
pub fn encode_set_tcp_stall_budgets(budgets: &[u16]) -> Result<Vec<u8>, &'static str> {
    if budgets.len() > MAX_TCP_STALL_BUDGETS || budgets.contains(&0) {
        return Err("для бюджета TCP допустимы не более восьми ненулевых значений");
    }
    let mut body = Vec::with_capacity(1 + budgets.len() * 2);
    body.push(budgets.len() as u8);
    for budget in budgets {
        body.extend_from_slice(&budget.to_be_bytes());
    }
    encode_frame(COMMAND_SET_TCP_STALL_BUDGETS, &body)
}

/// Разбирает список бюджетов TCP; пустой список возвращает полевой порог.
pub fn decode_set_tcp_stall_budgets(frame: &Frame) -> Result<Vec<u16>, &'static str> {
    if frame.kind != COMMAND_SET_TCP_STALL_BUDGETS || frame.body.is_empty() {
        return Err("неверный кадр установки бюджета TCP");
    }
    let count = usize::from(frame.body[0]);
    if count > MAX_TCP_STALL_BUDGETS || frame.body.len() != 1 + count * 2 {
        return Err("неверная длина списка бюджетов TCP");
    }
    let mut budgets = Vec::with_capacity(count);
    for pair in frame.body[1..].chunks_exact(2) {
        let budget = u16::from_be_bytes([pair[0], pair[1]]);
        if budget == 0 {
            return Err("бюджет TCP не может быть нулевым");
        }
        budgets.push(budget);
    }
    Ok(budgets)
}

pub fn encode_set_name_probe(
    name: &str,
    shape: u8,
    family: u8,
    source_port: u16,
    plan_records: &[u8],
    trial_id: [u8; 16],
) -> Result<Vec<u8>, &'static str> {
    if name.is_empty() || name.len() > u8::MAX as usize {
        return Err("имя должно занимать от 1 до 255 байт");
    }
    if !matches!(family, 4 | 6) || source_port == 0 {
        return Err("временная TCP-проба требует IP family и ненулевой source port");
    }
    let mut frame = start_frame(
        COMMAND_SET_NAME_PROBE,
        5 + name.len() + plan_records.len() + trial_id.len(),
    )?;
    frame.push(name.len() as u8);
    frame.extend_from_slice(name.as_bytes());
    frame.extend_from_slice(&[shape, family]);
    frame.extend_from_slice(&source_port.to_be_bytes());
    frame.extend_from_slice(plan_records);
    frame.extend_from_slice(&trial_id);
    Ok(frame)
}

pub fn encode_delete_name(
    name: &str,
    transport: u8,
    shape: u8,
    family: u8,
) -> Result<Vec<u8>, &'static str> {
    if name.is_empty() || name.len() > u8::MAX as usize {
        return Err("имя должно занимать от 1 до 255 байт");
    }
    // Имя 1..255, family 4/6, transport 6/17,
    // shape != 0; пару transport+shape не сверяет — это делает датапат.
    if !matches!(family, 4 | 6) || !matches!(transport, 6 | 17) || shape == 0 {
        return Err("привязка требует поддерживаемые транспорт, форму и семейство");
    }
    let mut frame = start_frame(COMMAND_DEL_NAME, 4 + name.len())?;
    frame.push(name.len() as u8);
    frame.extend_from_slice(name.as_bytes());
    frame.extend_from_slice(&[transport, shape, family]);
    Ok(frame)
}

pub fn encode_delete_name_bound(
    name: &str,
    transport: u8,
    binding: BindingContext,
) -> Result<Vec<u8>, &'static str> {
    if name.is_empty() || name.len() > u8::MAX as usize {
        return Err("имя должно занимать от 1 до 255 байт");
    }
    let dns_quic = transport == 17
        && binding.kind == 2
        && binding.shape == SHAPE_QUIC
        && (dns_doq_plan_endpoint(name.as_bytes()).is_some()
            || dns_doh3_plan_scope(name.as_bytes()).is_some());
    if !matches!(transport, 6 | 17)
        || !binding.is_known()
        || binding.kind != 1 && !dns_quic
        || binding.temporary
    {
        return Err("DEL_NAME_BOUND требует известную постоянную привязку имени");
    }
    let mut body = Vec::with_capacity(2 + name.len() + BINDING_CONTEXT_LEN);
    body.push(name.len() as u8);
    body.extend_from_slice(name.as_bytes());
    body.push(transport);
    body.extend_from_slice(&binding.generation.to_be_bytes());
    body.extend_from_slice(&[
        binding.kind,
        binding.family,
        binding.shape,
        u8::from(binding.temporary),
    ]);
    body.extend_from_slice(&binding.epoch);
    encode_frame(COMMAND_DEL_NAME_BOUND, &body)
}

pub fn encode_delete_name_probe(
    name: &str,
    shape: u8,
    family: u8,
    source_port: u16,
) -> Result<Vec<u8>, &'static str> {
    encode_delete_name_probe_with_trial(name, shape, family, source_port, None)
}

pub fn encode_delete_name_probe_with_trial(
    name: &str,
    shape: u8,
    family: u8,
    source_port: u16,
    trial_id: Option<[u8; 16]>,
) -> Result<Vec<u8>, &'static str> {
    if name.is_empty() || name.len() > u8::MAX as usize {
        return Err("имя должно занимать от 1 до 255 байт");
    }
    if !matches!(family, 4 | 6) || source_port == 0 {
        return Err("удаление временной TCP-пробы требует IP family и ненулевой source port");
    }
    if trial_id == Some([0; 16]) {
        return Err("снятие временной TCP-пробы требует непустой trial ID");
    }
    let mut body = Vec::with_capacity(5 + name.len() + trial_id.map_or(0, |_| 16));
    body.push(name.len() as u8);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&[shape, family]);
    body.extend_from_slice(&source_port.to_be_bytes());
    if let Some(trial_id) = trial_id {
        body.extend_from_slice(&trial_id);
    }
    encode_frame(COMMAND_DEL_NAME_PROBE, &body)
}

pub fn name_probe_delete_trial_id(body: &[u8]) -> Option<[u8; 16]> {
    let name_len = usize::from(*body.first()?);
    body.get(5 + name_len..)?.try_into().ok()
}

pub fn encode_ack(command: u16, ok: bool, reason: u8) -> Result<Vec<u8>, &'static str> {
    encode_ack_for_trial(command, ok, reason, None)
}

pub fn encode_ack_for_trial(
    command: u16,
    ok: bool,
    reason: u8,
    trial_id: Option<[u8; 16]>,
) -> Result<Vec<u8>, &'static str> {
    encode_ack_with_binding(command, ok, reason, trial_id, None)
}

pub fn encode_ack_with_binding(
    command: u16,
    ok: bool,
    reason: u8,
    trial_id: Option<[u8; 16]>,
    binding_context: Option<BindingContext>,
) -> Result<Vec<u8>, &'static str> {
    encode_ack_with_identifiers(command, ok, reason, trial_id, None, binding_context)
}

pub fn encode_ack_with_identifiers(
    command: u16,
    ok: bool,
    reason: u8,
    trial_id: Option<[u8; 16]>,
    area_id: Option<[u8; 16]>,
    binding_context: Option<BindingContext>,
) -> Result<Vec<u8>, &'static str> {
    encode_ack_with_identifiers_profile(
        WireProfile::V48,
        command,
        ok,
        reason,
        trial_id,
        area_id,
        binding_context,
    )
}

pub fn encode_ack_with_identifiers_profile(
    profile: WireProfile,
    command: u16,
    ok: bool,
    reason: u8,
    trial_id: Option<[u8; 16]>,
    area_id: Option<[u8; 16]>,
    binding_context: Option<BindingContext>,
) -> Result<Vec<u8>, &'static str> {
    let bound_install = matches!(
        command,
        COMMAND_SET_NAME_BOUND | COMMAND_SET_ENDPOINT_BOUND | COMMAND_SET_DNS_ENDPOINT
    );
    if bound_install && (trial_id.is_none() || binding_context.is_none()) {
        return Err("ACK подтверждаемой установки требует токен и контекст привязки");
    }
    if trial_id.is_some()
        && !matches!(
            command,
            COMMAND_SET_NAME_BOUND
                | COMMAND_SET_ENDPOINT_BOUND
                | COMMAND_SET_DNS_ENDPOINT
                | COMMAND_SET_NAME_PROBE
                | COMMAND_SET_VOICE_ADDR_PROBE
                | COMMAND_DEL_VOICE_ADDR_PROBE
                | COMMAND_SET_ADDR_PROBE
                | COMMAND_SET_DNS_PROBE
                | COMMAND_DEL_ADDR_PROBE
        )
        && !(profile == WireProfile::V48
            && matches!(
                command,
                COMMAND_DEL_NAME_PROBE | crate::raw_flow::COMMAND_RAW_TRIAL
            ))
    {
        return Err("trial ID ACK разрешён только для временной привязки");
    }
    if area_id.is_some()
        && !matches!(
            command,
            COMMAND_SET_SUFFIX
                | COMMAND_DEL_SUFFIX
                | COMMAND_SET_BYPASS
                | COMMAND_DEL_BYPASS
                | COMMAND_INSTALL_CATALOG_BINDING
        )
    {
        return Err("area ID ACK разрешён только для команды области");
    }
    if let Some(binding) = binding_context {
        let valid_binding = valid_install_ack_binding(command, &binding);
        if bound_install {
            if ok && !valid_binding || !ok && binding != BindingContext::default() {
                return Err("ACK подтверждаемой установки содержит неверный контекст привязки");
            }
        } else if !ok
            || (trial_id.is_some() && command != COMMAND_SET_NAME_PROBE)
            || !matches!(
                command,
                COMMAND_SET_NAME | COMMAND_INSTALL_CATALOG_BINDING | COMMAND_SET_NAME_PROBE
            )
            || !valid_binding
        {
            return Err("контекст привязки ACK допустим только для постоянного HTTP-плана имени");
        }
    }
    let mut body = Vec::with_capacity(
        KEY_LEN
            + 4
            + trial_id.map_or(0, |_| 16)
            + area_id.map_or(0, |_| 16)
            + binding_context.map_or(0, |_| match profile {
                WireProfile::V22 => BINDING_CONTEXT_LEN,
                WireProfile::V48 => ACK_BINDING_CONTEXT_LEN,
            }),
    );
    body.resize(KEY_LEN + 4, 0);
    body[0] = 4;
    body[KEY_LEN..KEY_LEN + 2].copy_from_slice(&command.to_be_bytes());
    body[KEY_LEN + 2] = u8::from(ok);
    body[KEY_LEN + 3] = if ok { ACK_OK } else { reason };
    if let Some(trial_id) = trial_id {
        body.extend_from_slice(&trial_id);
    }
    if let Some(area_id) = area_id {
        body.extend_from_slice(&area_id);
    }
    if let Some(binding) = binding_context {
        if profile == WireProfile::V48 {
            body.extend_from_slice(ACK_BINDING_CONTEXT_MAGIC);
        }
        body.extend_from_slice(&binding.generation.to_be_bytes());
        body.extend_from_slice(&[
            binding.kind,
            binding.family,
            binding.shape,
            u8::from(binding.temporary),
        ]);
        body.extend_from_slice(&binding.epoch);
    }
    encode_frame(EVENT_ACK, &body)
}

pub fn decode_ack(frame: &Frame) -> Result<Ack, &'static str> {
    decode_ack_profile(WireProfile::V48, frame)
}

pub fn decode_ack_profile(profile: WireProfile, frame: &Frame) -> Result<Ack, &'static str> {
    if frame.kind != EVENT_ACK || frame.body.len() < KEY_LEN + 4 {
        return Err("неверное подтверждение команды");
    }
    validate_zero_key(&frame.body[..KEY_LEN])?;
    let command = u16::from_be_bytes([frame.body[KEY_LEN], frame.body[KEY_LEN + 1]]);
    let ok = match frame.body[KEY_LEN + 2] {
        0 => false,
        1 => true,
        _ => return Err("неверный признак успеха в подтверждении"),
    };
    let reason = frame.body[KEY_LEN + 3];
    if ok && reason != ACK_OK {
        return Err("успешное подтверждение содержит код отказа");
    }
    let bound_install = matches!(
        command,
        COMMAND_SET_NAME_BOUND | COMMAND_SET_ENDPOINT_BOUND | COMMAND_SET_DNS_ENDPOINT
    );
    let supports_trial_id = matches!(
        command,
        COMMAND_SET_NAME_BOUND
            | COMMAND_SET_ENDPOINT_BOUND
            | COMMAND_SET_DNS_ENDPOINT
            | COMMAND_SET_NAME_PROBE
            | COMMAND_SET_VOICE_ADDR_PROBE
            | COMMAND_DEL_VOICE_ADDR_PROBE
            | COMMAND_SET_ADDR_PROBE
            | COMMAND_SET_DNS_PROBE
            | COMMAND_DEL_ADDR_PROBE
    ) || profile == WireProfile::V48
        && matches!(
            command,
            COMMAND_DEL_NAME_PROBE | crate::raw_flow::COMMAND_RAW_TRIAL
        );
    let supports_area_id = matches!(
        command,
        COMMAND_SET_SUFFIX
            | COMMAND_DEL_SUFFIX
            | COMMAND_SET_BYPASS
            | COMMAND_DEL_BYPASS
            | COMMAND_INSTALL_CATALOG_BINDING
    );
    let mut cursor = KEY_LEN + 4;
    let remaining = frame.body.len() - cursor;
    let trial_id = if supports_trial_id
        && (remaining == 16
            || (bound_install || command == COMMAND_SET_NAME_PROBE)
                && (remaining == 16 + ACK_BINDING_CONTEXT_LEN
                    || remaining == 16 + BINDING_CONTEXT_LEN))
    {
        let trial_id = frame.body[cursor..cursor + 16]
            .try_into()
            .map_err(|_| "неверный trial ID в подтверждении")?;
        cursor += 16;
        Some(trial_id)
    } else {
        None
    };
    let remaining = frame.body.len() - cursor;
    let area_id = if supports_area_id
        && (remaining == 16 || command == COMMAND_INSTALL_CATALOG_BINDING && remaining > 16)
    {
        let area_id = frame.body[cursor..cursor + 16]
            .try_into()
            .map_err(|_| "неверный area ID в подтверждении")?;
        cursor += 16;
        Some(area_id)
    } else {
        None
    };
    let binding_context = if cursor == frame.body.len() {
        None
    } else if bound_install
        || matches!(
            command,
            COMMAND_SET_NAME | COMMAND_INSTALL_CATALOG_BINDING | COMMAND_SET_NAME_PROBE
        )
    {
        let context = if frame.body.len() == cursor + ACK_BINDING_CONTEXT_LEN
            && frame.body[cursor..cursor + 4] == *ACK_BINDING_CONTEXT_MAGIC
        {
            &frame.body[cursor + 4..]
        } else if frame.body.len() == cursor + BINDING_CONTEXT_LEN {
            &frame.body[cursor..]
        } else {
            return Err("неверная длина подтверждения команды");
        };
        let binding = BindingContext {
            generation: u64::from_be_bytes(
                context[..8]
                    .try_into()
                    .map_err(|_| "неверное поколение привязки ACK")?,
            ),
            kind: context[8],
            family: context[9],
            shape: context[10],
            temporary: match context[11] {
                0 => false,
                1 => true,
                _ => return Err("неверный признак временной привязки ACK"),
            },
            epoch: context[12..28]
                .try_into()
                .map_err(|_| "неверная эпоха таблицы привязок ACK")?,
        };
        let valid_binding = valid_install_ack_binding(command, &binding);
        if bound_install {
            if ok && !valid_binding || !ok && binding != BindingContext::default() {
                return Err("ACK содержит неверный контекст подтверждаемой установки");
            }
        } else if !valid_binding || !ok {
            return Err("ACK содержит неверный HTTP-контекст привязки");
        }
        Some(binding)
    } else {
        return Err("неверная длина подтверждения команды");
    };
    if bound_install && (trial_id.is_none() || binding_context.is_none()) {
        return Err("ACK подтверждаемой установки не содержит токен или контекст привязки");
    }
    Ok(Ack {
        command,
        ok,
        reason,
        trial_id,
        area_id,
        binding_context,
    })
}

fn valid_install_ack_binding(command: u16, binding: &BindingContext) -> bool {
    if command == COMMAND_SET_NAME_PROBE {
        return binding.is_known()
            && matches!(binding.family, 4 | 6)
            && binding.temporary
            && binding.kind == 1
            && (binding.shape == 0 || is_tcp_plan_shape(binding.shape));
    }
    binding.is_known()
        && matches!(binding.family, 4 | 6)
        && !binding.temporary
        && match command {
            COMMAND_SET_ENDPOINT_BOUND => {
                binding.kind == 2 && matches!(binding.shape, SHAPE_QUIC | SHAPE_VOICE)
            }
            COMMAND_SET_DNS_ENDPOINT => matches!(
                (binding.kind, binding.shape),
                (2, SHAPE_DNS_PROBE) | (1, SHAPE_DNS_TCP)
            ),
            COMMAND_SET_NAME_BOUND => {
                binding.kind == 1 && is_tcp_plan_shape(binding.shape)
                    || binding.kind == 2 && binding.shape == SHAPE_QUIC
            }
            _ => binding.kind == 1 && binding.shape == SHAPE_HTTP,
        }
}

#[cfg(test)]
mod ack_binding_context_tests {
    use super::{
        BindingContext, COMMAND_DEL_NAME_BOUND, COMMAND_SET_BYPASS, COMMAND_SET_NAME,
        COMMAND_SET_NAME_BOUND, SHAPE_HTTP, WireProfile, decode_ack, encode_ack_for_trial,
        encode_ack_with_binding, encode_ack_with_identifiers, encode_ack_with_identifiers_profile,
        encode_delete_name_bound, encode_set_name_bound, read_frame,
    };
    use std::io::Cursor;

    #[test]
    fn ack_round_trips_current_permanent_binding_context() {
        let binding = BindingContext {
            generation: 42,
            kind: 1,
            family: 4,
            shape: SHAPE_HTTP,
            temporary: false,
            epoch: [7; 16],
        };
        let bytes = encode_ack_with_binding(COMMAND_SET_NAME, true, 0, None, Some(binding))
            .expect("valid HTTP ACK context");
        let frame = read_frame(&mut Cursor::new(bytes)).unwrap();
        let ack = decode_ack(&frame).unwrap();
        assert_eq!(ack.command, COMMAND_SET_NAME);
        assert_eq!(ack.binding_context, Some(binding));
    }

    #[test]
    fn bound_set_name_round_trips_command_and_ack_identity() {
        let trial_id = [9; 16];
        let command =
            encode_set_name_bound("www.example.test", SHAPE_HTTP, 4, &[1, 2, 3], trial_id).unwrap();
        let frame = read_frame(&mut Cursor::new(command.clone())).unwrap();
        assert_eq!(frame.kind, COMMAND_SET_NAME_BOUND);
        assert_eq!(&frame.body[frame.body.len() - 16..], &trial_id);
        assert_eq!(
            u32::from_be_bytes(command[..4].try_into().unwrap()) as usize,
            command.len() - 4
        );

        let binding = BindingContext {
            generation: 42,
            kind: 1,
            family: 4,
            shape: SHAPE_HTTP,
            temporary: false,
            epoch: [7; 16],
        };
        let bytes = encode_ack_with_binding(
            COMMAND_SET_NAME_BOUND,
            true,
            0,
            Some(trial_id),
            Some(binding),
        )
        .unwrap();
        let ack = decode_ack(&read_frame(&mut Cursor::new(bytes)).unwrap()).unwrap();
        assert_eq!(ack.trial_id, Some(trial_id));
        assert_eq!(ack.binding_context, Some(binding));

        let failed = encode_ack_with_binding(
            COMMAND_SET_NAME_BOUND,
            false,
            1,
            Some(trial_id),
            Some(BindingContext::default()),
        )
        .unwrap();
        let failed = decode_ack(&read_frame(&mut Cursor::new(failed)).unwrap()).unwrap();
        assert!(!failed.ok);
        assert_eq!(failed.trial_id, Some(trial_id));
        assert_eq!(failed.binding_context, Some(BindingContext::default()));
    }

    #[test]
    fn bound_set_name_accepts_any_shape_and_zero_trial_like_c() {
        // C `d2k_link_set_name_bound` проверяет только token; shape/trial
        // не ограничивает.
        let command =
            encode_set_name_bound("x.test", super::SHAPE_MODERN, 4, &[1, 2], [0; 16]).unwrap();
        let frame = read_frame(&mut Cursor::new(command)).unwrap();
        assert_eq!(frame.kind, COMMAND_SET_NAME_BOUND);
        assert_eq!(frame.body[0], 6);
        assert_eq!(&frame.body[frame.body.len() - 16..], &[0; 16]);
    }

    #[test]
    fn conditional_http_delete_serializes_the_exact_binding_identity() {
        let binding = BindingContext {
            generation: 42,
            kind: 1,
            family: 4,
            shape: SHAPE_HTTP,
            temporary: false,
            epoch: [7; 16],
        };
        let bytes = encode_delete_name_bound("example.test", 6, binding).unwrap();
        let frame = read_frame(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(frame.kind, COMMAND_DEL_NAME_BOUND);
        assert_eq!(&frame.body[..14], b"\x0cexample.test\x06");
        assert_eq!(
            &frame.body[14..],
            &[
                0, 0, 0, 0, 0, 0, 0, 42, 1, 4, SHAPE_HTTP, 0, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                7, 7, 7, 7
            ]
        );
        assert!(encode_delete_name_bound("example.test", 6, BindingContext::default()).is_err());
    }

    #[test]
    fn temporary_tcp_probe_ack_round_trips_generation_and_shape_zero() {
        let binding = BindingContext {
            generation: 77,
            kind: 1,
            family: 4,
            shape: 0,
            temporary: true,
            epoch: [3; 16],
        };
        let bytes = encode_ack_with_binding(
            super::COMMAND_SET_NAME_PROBE,
            true,
            0,
            Some([4; 16]),
            Some(binding),
        )
        .expect("temporary TCP probe ACK");
        let frame = read_frame(&mut Cursor::new(bytes)).unwrap();
        let ack = decode_ack(&frame).unwrap();
        assert_eq!(ack.trial_id, Some([4; 16]));
        assert_eq!(ack.binding_context, Some(binding));
    }

    #[test]
    fn legacy_ack_without_binding_context_remains_valid() {
        let bytes =
            encode_ack_for_trial(super::COMMAND_SET_NAME_PROBE, true, 0, Some([9; 16])).unwrap();
        let frame = read_frame(&mut Cursor::new(bytes)).unwrap();
        let ack = decode_ack(&frame).unwrap();
        assert_eq!(ack.trial_id, Some([9; 16]));
        assert_eq!(ack.binding_context, None);
    }

    #[test]
    fn area_ack_round_trips_its_identifying_id() {
        let bytes =
            encode_ack_with_identifiers(COMMAND_SET_BYPASS, true, 0, None, Some([3; 16]), None)
                .unwrap();
        let frame = read_frame(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(decode_ack(&frame).unwrap().area_id, Some([3; 16]));
    }

    #[test]
    fn v22_bound_ack_uses_raw_binding_without_r2bc() {
        let binding = BindingContext {
            generation: 0x0102_0304_0506_0708,
            kind: 1,
            family: 4,
            shape: SHAPE_HTTP,
            temporary: false,
            epoch: [0x11; 16],
        };
        let bytes = encode_ack_with_identifiers_profile(
            WireProfile::V22,
            COMMAND_SET_NAME_BOUND,
            true,
            0,
            Some([0x22; 16]),
            None,
            Some(binding),
        )
        .unwrap();
        let frame = read_frame(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(frame.body.len(), super::KEY_LEN + 4 + 16 + 28);
        let context = &frame.body[super::KEY_LEN + 4 + 16..];
        assert_ne!(&context[..4], b"R2BC");
        assert_eq!(context[..8], 0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(decode_ack(&frame).unwrap().binding_context, Some(binding));

        let v48 = encode_ack_with_identifiers_profile(
            WireProfile::V48,
            COMMAND_SET_NAME_BOUND,
            true,
            0,
            Some([0x22; 16]),
            None,
            Some(binding),
        )
        .unwrap();
        let v48_frame = read_frame(&mut Cursor::new(v48)).unwrap();
        assert_eq!(v48_frame.body.len(), super::KEY_LEN + 4 + 16 + 32);
        assert_eq!(
            &v48_frame.body[super::KEY_LEN + 4 + 16..super::KEY_LEN + 4 + 20],
            b"R2BC"
        );
    }

    #[test]
    fn ack_rejects_malformed_runtime_binding_context() {
        let binding = BindingContext {
            generation: 42,
            kind: 1,
            family: 4,
            shape: SHAPE_HTTP,
            temporary: false,
            epoch: [7; 16],
        };
        let bytes = encode_ack_with_binding(COMMAND_SET_NAME, true, 0, None, Some(binding))
            .expect("valid HTTP ACK context");
        let mut frame = read_frame(&mut Cursor::new(bytes)).unwrap();
        let family_offset = super::KEY_LEN + 4 + 4 + 8 + 1;
        frame.body[family_offset] = 0;
        assert!(decode_ack(&frame).is_err());

        let temporary = BindingContext {
            temporary: true,
            ..binding
        };
        assert!(encode_ack_with_binding(COMMAND_SET_NAME, true, 0, None, Some(temporary)).is_err());
    }
}

pub fn decode_applied(frame: &Frame) -> Result<AppliedEvent, &'static str> {
    if frame.kind != EVENT_APPLIED {
        return Err("неверный тип события APPLIED");
    }
    decode_applied_body(&frame.body)
}

/// Binding-ответ клиента с контекстом фактически выполненного временного плана.
pub fn decode_stun_exchange(frame: &Frame) -> Result<AppliedEvent, &'static str> {
    if frame.kind != EVENT_R2O_STUN_EXCHANGE {
        return Err("неверный тип события STUN-обмена");
    }
    let event = decode_applied_body(&frame.body)?;
    if !event.is_stun_trial_execution() {
        return Err("STUN-обмен не связан с исполнением временной UDP-пробы");
    }
    Ok(event)
}

fn decode_applied_body(body: &[u8]) -> Result<AppliedEvent, &'static str> {
    let base_len = KEY_LEN + 16 + 16;
    if body.len() != base_len && body.len() != base_len + EXECUTION_CONTEXT_LEN {
        return Err("неверный размер события APPLIED");
    }
    let key: [u8; KEY_LEN] = body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ события APPLIED")?;
    if !valid_flow_key(&key) {
        return Err("событие APPLIED содержит неверный ключ потока");
    }
    let plan_id = body[KEY_LEN..KEY_LEN + 16]
        .try_into()
        .map_err(|_| "неверный идентификатор плана в событии APPLIED")?;
    let trial_id = body[KEY_LEN + 16..KEY_LEN + 32]
        .try_into()
        .map_err(|_| "неверный идентификатор испытания в событии APPLIED")?;
    let context = &body[base_len..];
    let (execution_id, binding) = if context.is_empty() {
        // d2k_link_next accepts the pre-context APPLIED form; zeroes mean
        // unknown, matching the zero-initialized C event.
        (
            0,
            BindingContext {
                generation: 0,
                kind: 0,
                family: 0,
                shape: 0,
                temporary: false,
                epoch: [0; 16],
            },
        )
    } else {
        let binding = BindingContext {
            generation: u64::from_be_bytes(
                context[8..16]
                    .try_into()
                    .map_err(|_| "неверное поколение привязки APPLIED")?,
            ),
            kind: context[16],
            family: context[17],
            shape: context[18],
            temporary: match context[19] {
                0 => false,
                1 => true,
                _ => return Err("неверный признак временной привязки APPLIED"),
            },
            epoch: context[20..36]
                .try_into()
                .map_err(|_| "неверная эпоха таблицы привязок APPLIED")?,
        };
        let execution_id = u64::from_be_bytes(
            context[..8]
                .try_into()
                .map_err(|_| "неверный идентификатор исполнения APPLIED")?,
        );
        (execution_id, binding)
    };
    if !valid_binding(&binding) {
        return Err("событие APPLIED содержит неверную привязку");
    }
    Ok(AppliedEvent {
        key,
        plan_id,
        trial_id,
        execution_id,
        binding,
    })
}

pub fn decode_refused(frame: &Frame) -> Result<RefusedEvent, &'static str> {
    const BASE_LEN: usize = KEY_LEN + 1 + 16 + 16;
    if frame.kind != EVENT_REFUSED
        || !(frame.body.len() == BASE_LEN
            || frame.body.len() == BASE_LEN + 1
            || frame.body.len() == BASE_LEN + 1 + EXECUTION_CONTEXT_LEN)
    {
        return Err("неверный размер события REFUSED");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ события REFUSED")?;
    if !valid_flow_key(&key) {
        return Err("событие REFUSED содержит неверный ключ потока");
    }
    let code = frame.body[KEY_LEN];
    let plan_start = KEY_LEN + 1;
    let plan_id = frame.body[plan_start..plan_start + 16]
        .try_into()
        .map_err(|_| "неверный идентификатор плана в событии REFUSED")?;
    let trial_start = plan_start + 16;
    let trial_id = frame.body[trial_start..trial_start + 16]
        .try_into()
        .map_err(|_| "неверный идентификатор испытания в событии REFUSED")?;
    let client_shape = if frame.body.len() > BASE_LEN {
        let shape = frame.body[BASE_LEN];
        if shape > SHAPE_ECH_TS {
            return Err("событие REFUSED содержит неизвестную форму ClientHello");
        }
        Some(shape)
    } else {
        None
    };

    let (execution_id, binding) = if frame.body.len() == BASE_LEN + 1 + EXECUTION_CONTEXT_LEN {
        let context = &frame.body[BASE_LEN + 1..];
        let binding = BindingContext {
            generation: u64::from_be_bytes(
                context[8..16]
                    .try_into()
                    .map_err(|_| "неверное поколение привязки REFUSED")?,
            ),
            kind: context[16],
            family: context[17],
            shape: context[18],
            temporary: match context[19] {
                0 => false,
                1 => true,
                _ => return Err("неверный признак временной привязки REFUSED"),
            },
            epoch: context[20..36]
                .try_into()
                .map_err(|_| "неверная эпоха таблицы привязок REFUSED")?,
        };
        if !valid_binding(&binding) {
            return Err("событие REFUSED содержит неверную привязку");
        }
        (
            Some(u64::from_be_bytes(
                context[..8]
                    .try_into()
                    .map_err(|_| "неверный идентификатор исполнения REFUSED")?,
            )),
            Some(binding),
        )
    } else {
        (None, None)
    };

    Ok(RefusedEvent {
        key,
        code,
        plan_id,
        trial_id,
        client_shape,
        execution_id,
        binding,
    })
}

#[cfg(test)]
mod refused_event_tests {
    use super::{
        BindingContext, EVENT_APPLIED, EVENT_REFUSED, Frame, KEY_LEN, RefusedEvent, SHAPE_LEGACY,
        decode_refused,
    };

    fn key() -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 5]);
        key[17..21].copy_from_slice(&[198, 51, 100, 9]);
        key[33..35].copy_from_slice(&443_u16.to_be_bytes());
        key[35..37].copy_from_slice(&51_234_u16.to_be_bytes());
        key[37] = 6;
        key
    }

    #[test]
    fn refused_decodes_exact_trial_and_execution_context() {
        let expected = RefusedEvent {
            key: key(),
            code: 3,
            plan_id: [7; 16],
            trial_id: [8; 16],
            client_shape: Some(SHAPE_LEGACY),
            execution_id: Some(9),
            binding: Some(BindingContext {
                generation: 10,
                kind: 1,
                family: 4,
                shape: SHAPE_LEGACY,
                temporary: true,
                epoch: [11; 16],
            }),
        };
        assert_eq!(
            decode_refused(&Frame {
                kind: EVENT_REFUSED,
                body: expected.event_body().unwrap(),
            }),
            Ok(expected)
        );
    }

    #[test]
    fn refused_encodes_flow_unfit_without_execution_proof() {
        let expected = RefusedEvent {
            key: key(),
            code: 6,
            plan_id: [7; 16],
            trial_id: [8; 16],
            client_shape: Some(SHAPE_LEGACY),
            execution_id: None,
            binding: None,
        };
        let frame = Frame {
            kind: EVENT_REFUSED,
            body: expected.event_body().unwrap(),
        };
        assert_eq!(frame.body.len(), KEY_LEN + 1 + 16 + 16 + 1);
        assert_eq!(decode_refused(&frame), Ok(expected));
    }

    fn refused_with_binding(kind: u8, family: u8, shape: u8, temporary: u8) -> Frame {
        let mut body = Vec::new();
        body.extend_from_slice(&key());
        body.push(3);
        body.extend_from_slice(&[7; 16]);
        body.extend_from_slice(&[8; 16]);
        body.push(SHAPE_LEGACY);
        body.extend_from_slice(&9_u64.to_be_bytes());
        let mut binding = [0; 28];
        binding[..8].copy_from_slice(&10_u64.to_be_bytes());
        binding[8] = kind;
        binding[9] = family;
        binding[10] = shape;
        binding[11] = temporary;
        binding[12..].copy_from_slice(&[11; 16]);
        body.extend_from_slice(&binding);
        Frame {
            kind: EVENT_REFUSED,
            body,
        }
    }

    #[test]
    fn refused_binding_read_enforces_c_bounds_for_each_field() {
        // Kind<=4, family 0/4/6, shape<=MAX,
        // temporary 0/1. Границы проверяются независимо.
        assert!(decode_refused(&refused_with_binding(4, 6, SHAPE_LEGACY, 1)).is_ok());
        assert!(decode_refused(&refused_with_binding(5, 4, SHAPE_LEGACY, 0)).is_err());
        assert!(decode_refused(&refused_with_binding(1, 1, SHAPE_LEGACY, 0)).is_err());
        assert!(decode_refused(&refused_with_binding(1, 4, u8::MAX, 0)).is_err());
        assert!(decode_refused(&refused_with_binding(1, 4, SHAPE_LEGACY, 2)).is_err());
    }

    #[test]
    fn applied_binding_read_enforces_c_bounds_for_each_field() {
        fn applied_with_binding(kind: u8, family: u8, shape: u8, temporary: u8) -> Frame {
            let mut body = Vec::new();
            body.extend_from_slice(&key());
            body.extend_from_slice(&[7; 16]);
            body.extend_from_slice(&[8; 16]);
            body.extend_from_slice(&9_u64.to_be_bytes());
            let mut binding = [0; 28];
            binding[..8].copy_from_slice(&10_u64.to_be_bytes());
            binding[8] = kind;
            binding[9] = family;
            binding[10] = shape;
            binding[11] = temporary;
            binding[12..].copy_from_slice(&[11; 16]);
            body.extend_from_slice(&binding);
            Frame {
                kind: EVENT_APPLIED,
                body,
            }
        }
        assert!(super::decode_applied(&applied_with_binding(0, 0, 0, 0)).is_ok());
        assert!(super::decode_applied(&applied_with_binding(5, 4, SHAPE_LEGACY, 0)).is_err());
        assert!(super::decode_applied(&applied_with_binding(1, 1, SHAPE_LEGACY, 0)).is_err());
        assert!(super::decode_applied(&applied_with_binding(1, 4, u8::MAX, 0)).is_err());
        assert!(super::decode_applied(&applied_with_binding(1, 4, SHAPE_LEGACY, 2)).is_err());
    }

    #[test]
    fn refused_accepts_legacy_identity_and_rejects_truncation() {
        let mut body = Vec::new();
        body.extend_from_slice(&key());
        body.push(0);
        body.extend_from_slice(&[1; 16]);
        body.extend_from_slice(&[2; 16]);
        let frame = Frame {
            kind: EVENT_REFUSED,
            body,
        };
        let event = decode_refused(&frame).unwrap();
        assert_eq!(event.code, 0);
        assert_eq!(event.client_shape, None);
        assert_eq!(event.execution_id, None);
        assert_eq!(event.binding, None);

        let mut truncated = frame;
        truncated.body.pop();
        assert!(decode_refused(&truncated).is_err());
    }
}

pub fn decode_hello(frame: &Frame) -> Result<HelloEvent, &'static str> {
    if frame.kind != EVENT_HELLO || frame.body.len() < KEY_LEN + 1 {
        return Err("неверное событие TLS ClientHello");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ TLS ClientHello")?;
    if !matches!(key[0], 4 | 6) || !matches!(key[37], 6 | 17) {
        return Err("событие ClientHello содержит неверный ключ транспорта");
    }
    let host_len = usize::from(frame.body[KEY_LEN]);
    if host_len > MAX_DNS_NAME_LEN {
        return Err("неверная длина имени в событии ClientHello");
    }
    let host_end = KEY_LEN + 1 + host_len;
    let no_tcp_metadata = (None, None);
    let (shape, r2o_wire_len, quic_snapshot, tcp_metadata) = match frame.body.len() {
        length if length == host_end && key[37] == 6 => (None, None, None, no_tcp_metadata),
        length if length == host_end + 1 || length >= host_end + 3 => {
            let shape = frame.body[host_end];
            let valid_shape = match key[37] {
                6 => matches!(
                    shape,
                    SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP | SHAPE_HTTP
                ),
                17 => shape == SHAPE_QUIC,
                _ => false,
            };
            if !valid_shape {
                return Err("событие ClientHello содержит неизвестную форму");
            }
            if length == host_end + 1 {
                (Some(shape), None, None, no_tcp_metadata)
            } else if key[37] == 6 {
                if !matches!(shape, SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP) {
                    return Err("длина TLS разрешена только для ClientHello TCP");
                }
                let r2o_wire_len = usize::from(u16::from_be_bytes([
                    frame.body[host_end + 1],
                    frame.body[host_end + 2],
                ]));
                if !(5..=4096).contains(&r2o_wire_len) {
                    return Err("неверная длина TLS-записи в событии ClientHello");
                }
                let tcp_metadata = decode_tcp_hello_metadata(&frame.body[host_end + 3..])?;
                (Some(shape), Some(r2o_wire_len), None, tcp_metadata)
            } else {
                if shape != SHAPE_QUIC {
                    return Err("снимок разрешён только для QUIC Initial");
                }
                let snapshot_len = usize::from(u16::from_be_bytes([
                    frame.body[host_end + 1],
                    frame.body[host_end + 2],
                ]));
                let snapshot_end = host_end + 3 + snapshot_len;
                if snapshot_len == 0 || snapshot_end != length {
                    return Err("неверная длина снимка QUIC Initial");
                }
                let snapshot = &frame.body[host_end + 3..snapshot_end];
                let parsed = crate::quic_snapshot::r2o_quic_snapshot_parse(snapshot)
                    .ok_or("неверный снимок QUIC Initial")?;
                let snapshot_host =
                    crate::quic::r2o_quic_initial_sni_result_from_datagrams(parsed.datagrams())
                        .map_err(|_| "снимок QUIC не содержит полного ClientHello")?;
                if snapshot_host.as_deref()
                    != (host_len != 0).then_some(&frame.body[KEY_LEN + 1..host_end])
                {
                    return Err("имя события не совпадает со снимком QUIC");
                }
                (Some(shape), None, Some(snapshot.to_vec()), no_tcp_metadata)
            }
        }
        _ => return Err("неверная длина события ClientHello"),
    };
    let host = (host_len != 0).then(|| frame.body[KEY_LEN + 1..host_end].to_vec());
    let (tcp_has_timestamp, tcp_client_is_low) = tcp_metadata;
    Ok(HelloEvent {
        key,
        host,
        shape,
        r2o_wire_len,
        quic_snapshot,
        tcp_has_timestamp,
        tcp_client_is_low,
    })
}

pub fn decode_client_shape(frame: &Frame) -> Result<ClientShapeEvent, &'static str> {
    if frame.kind != EVENT_CLIENT_SHAPE || frame.body.len() < KEY_LEN + 6 {
        return Err("неверное событие полного ClientHello TCP");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ события полного ClientHello")?;
    if !valid_flow_key(&key) || key[37] != 6 {
        return Err("снимок ClientHello привязан не к TCP-потоку");
    }
    let host_len = usize::from(frame.body[KEY_LEN]);
    if host_len > MAX_DNS_NAME_LEN {
        return Err("неверная длина имени полного ClientHello");
    }
    let shape_at = KEY_LEN + 1 + host_len;
    let wire_len_at = shape_at + 1;
    let snapshot_len_at = wire_len_at + 2;
    let snapshot_at = snapshot_len_at + 2;
    if frame.body.len() < snapshot_at {
        return Err("усечён заголовок полного ClientHello");
    }
    let shape = frame.body[shape_at];
    if !matches!(shape, SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP) {
        return Err("полный ClientHello имеет неподдерживаемую форму");
    }
    let wire_len = usize::from(u16::from_be_bytes([
        frame.body[wire_len_at],
        frame.body[wire_len_at + 1],
    ]));
    let snapshot_len = usize::from(u16::from_be_bytes([
        frame.body[snapshot_len_at],
        frame.body[snapshot_len_at + 1],
    ]));
    let snapshot_end = snapshot_at
        .checked_add(snapshot_len)
        .ok_or("переполнена длина полного ClientHello")?;
    if !(5..=4096).contains(&snapshot_len)
        || wire_len != snapshot_len
        || frame.body.len() < snapshot_end
    {
        return Err("неверная длина полного ClientHello");
    }
    let (tcp_has_timestamp, tcp_client_is_low) =
        decode_tcp_hello_metadata(&frame.body[snapshot_end..])?;
    let event = ClientShapeEvent {
        key,
        host: frame.body[KEY_LEN + 1..shape_at].to_vec(),
        shape,
        client_hello: frame.body[snapshot_at..snapshot_end].to_vec(),
        tcp_has_timestamp,
        tcp_client_is_low,
    };
    if event.event_body().is_none() {
        return Err("форма, SNI или TLS-запись не совпадает со снимком ClientHello");
    }
    Ok(event)
}

pub(crate) fn valid_flow_key(key: &[u8; KEY_LEN]) -> bool {
    matches!(key[0], 4 | 6)
        && matches!(key[37], 6 | 17)
        && (key[0] != 4
            || key[5..17].iter().all(|byte| *byte == 0)
                && key[21..33].iter().all(|byte| *byte == 0))
}

#[cfg(test)]
mod client_shape_no_sni_tests {
    use super::{ClientShapeEvent, EVENT_CLIENT_SHAPE, Frame, KEY_LEN, SHAPE_MODERN};

    fn hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x42; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        record.push(1);
        record.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        record.extend_from_slice(&body);
        record
    }

    fn event(family: u8) -> ClientShapeEvent {
        let mut key = [0; KEY_LEN];
        key[0] = family;
        if family == 4 {
            key[1..5].copy_from_slice(&[192, 0, 2, 1]);
            key[17..21].copy_from_slice(&[198, 51, 100, 2]);
        } else {
            key[1..17].copy_from_slice(
                &"2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            );
            key[17..33].copy_from_slice(
                &"2001:db8::2"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            );
        }
        key[33..35].copy_from_slice(&40_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&8443_u16.to_be_bytes());
        key[37] = 6;
        ClientShapeEvent {
            key,
            host: Vec::new(),
            shape: SHAPE_MODERN,
            client_hello: hello(&[0, 43, 0, 3, 2, 3, 4, 0, 16, 0, 5, 0, 3, 2, b'h', b'2']),
            tcp_has_timestamp: Some(family == 6),
            tcp_client_is_low: Some(family == 4),
        }
    }

    #[test]
    fn no_sni_client_shape_round_trip_preserves_alpn_and_wire_profiles() {
        for family in [4, 6] {
            let event = event(family);
            let frame = Frame {
                kind: EVENT_CLIENT_SHAPE,
                body: event.event_body().unwrap(),
            };
            assert_eq!(frame.body[KEY_LEN], 0);
            assert_eq!(super::decode_client_shape(&frame), Ok(event.clone()));
            let mut invalid = frame.clone();
            *invalid.body.last_mut().unwrap() = 2;
            assert!(super::decode_client_shape(&invalid).is_err());
            let legacy = super::translate_event_to_v22(frame.kind, &frame.body);
            assert_eq!(legacy.len(), 2);
            assert_eq!(legacy[0].0, super::EVENT_LEGACY_CLIENT_TCP);
            assert_eq!(legacy[1].0, super::EVENT_LEGACY_SHAPE);
            assert_eq!(&legacy[1].1[KEY_LEN..], event.client_hello);
        }
    }

    #[test]
    fn no_sni_client_shape_rejects_hidden_sni_and_malformed_complete_records() {
        let valid = event(4);
        let mut forged = Frame {
            kind: EVENT_CLIENT_SHAPE,
            body: valid.event_body().unwrap(),
        };
        // Превращаем supported_versions в повреждённый server_name, не меняя длин.
        let snapshot_at = KEY_LEN + 6;
        forged.body[snapshot_at + 53] = 0;
        forged.body[KEY_LEN + 1] = super::SHAPE_LEGACY;
        assert!(super::decode_client_shape(&forged).is_err());

        for extensions in [
            vec![0, 0, 0, 0],
            vec![0, 43, 0, 3, 2, 3, 4, 0],
            vec![0, 43, 0, 8, 2, 3, 4],
        ] {
            let mut bad = valid.clone();
            bad.client_hello = hello(&extensions);
            bad.shape = if crate::tls::parse(&bad.client_hello).is_tls13 {
                SHAPE_MODERN
            } else {
                super::SHAPE_LEGACY
            };
            assert!(bad.event_body().is_none(), "{extensions:?}");
        }
        let mut truncated = valid.clone();
        truncated.client_hello.pop();
        assert!(truncated.event_body().is_none());
        let mut invalid_vectors = valid.clone();
        invalid_vectors.client_hello[43] = 255;
        assert!(invalid_vectors.event_body().is_none());
        let mut wrong_shape = valid.clone();
        wrong_shape.shape = super::SHAPE_LEGACY;
        assert!(wrong_shape.event_body().is_none());
        let mut fake_name = valid;
        fake_name.host = b"example.test".to_vec();
        assert!(fake_name.event_body().is_none());
    }
}

#[cfg(test)]
mod r2o_tcp_exchange_control_tests {
    use super::{EVENT_R2O_TCP_EXCHANGE, Frame, R2oTcpExchangeEvent, decode_r2o_tcp_exchange};

    fn event() -> R2oTcpExchangeEvent {
        let mut key = [0; super::KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 4]);
        key[17..21].copy_from_slice(&[198, 51, 100, 7]);
        key[33..35].copy_from_slice(&443_u16.to_be_bytes());
        key[35..37].copy_from_slice(&52_314_u16.to_be_bytes());
        key[37] = 6;
        R2oTcpExchangeEvent {
            key,
            first_record_type: 22,
            bytes_after_client_hello: 1_380,
            record_types: 0x0c,
            server_hello: true,
            planned: true,
        }
    }

    #[test]
    fn tcp_exchange_round_trips_server_hello_and_application_record_evidence() {
        let expected = event();
        let frame = Frame {
            kind: EVENT_R2O_TCP_EXCHANGE,
            body: expected.event_body().unwrap(),
        };
        assert_eq!(decode_r2o_tcp_exchange(&frame), Ok(expected));
    }

    #[test]
    fn tcp_exchange_rejects_invalid_tls_type_bits_and_non_tcp_keys() {
        let mut expected = event();
        expected.record_types = 0x10;
        assert!(expected.event_body().is_none());

        let mut frame = Frame {
            kind: EVENT_R2O_TCP_EXCHANGE,
            body: event().event_body().unwrap(),
        };
        frame.body[super::KEY_LEN + 7] = 2;
        assert!(decode_r2o_tcp_exchange(&frame).is_err());
    }
}

pub fn decode_r2o_voice_suspect(frame: &Frame) -> Result<R2oVoiceSuspectEvent, &'static str> {
    if frame.kind != EVENT_R2O_VOICE_SUSPECT {
        return Err("неверное событие подозрения голосового потока");
    }
    decode_r2o_voice_suspect_body(&frame.body)
}

fn decode_r2o_voice_suspect_body(body: &[u8]) -> Result<R2oVoiceSuspectEvent, &'static str> {
    if body.len() != KEY_LEN + 1 {
        return Err("неверное событие подозрения голосового потока");
    }
    let key: [u8; KEY_LEN] = body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ голосового потока")?;
    if !valid_flow_key(&key) || key[0] != 4 || key[37] != 17 || body[KEY_LEN] > 1 {
        return Err("подозрение содержит неверный IPv4 UDP-поток или направление клиента");
    }
    Ok(R2oVoiceSuspectEvent {
        key,
        client_is_low: body[KEY_LEN] == 1,
    })
}

pub fn decode_r2o_voice_discovery_observation(
    frame: &Frame,
) -> Result<R2oVoiceDiscoveryObservation, &'static str> {
    if frame.kind != EVENT_R2O_VOICE_DISCOVERY_OBSERVATION || frame.body.len() != KEY_LEN + 10 {
        return Err("неверное событие наблюдения Discord Discovery");
    }
    let flow = decode_r2o_voice_suspect_body(&frame.body[..KEY_LEN + 1])?;
    let generation = u64::from_be_bytes(
        frame.body[KEY_LEN + 1..KEY_LEN + 9]
            .try_into()
            .map_err(|_| "неверное поколение наблюдения Discord Discovery")?,
    );
    let status = frame.body[KEY_LEN + 9];
    if generation == 0 || status > 1 {
        return Err("неверное поколение или состояние наблюдения Discord Discovery");
    }
    Ok(R2oVoiceDiscoveryObservation {
        flow,
        generation,
        answered: status == 1,
    })
}

pub fn decode_r2o_quic_suspect(frame: &Frame) -> Result<R2oQuicSuspectEvent, &'static str> {
    if frame.kind != EVENT_R2O_QUIC_SUSPECT {
        return Err("неверное событие подозрения молчания QUIC");
    }
    decode_udp_suspect(&frame.body)
}

pub fn decode_r2o_quic_stall(frame: &Frame) -> Result<R2oQuicSuspectEvent, &'static str> {
    if frame.kind != EVENT_R2O_QUIC_STALL {
        return Err("неверное событие зависания QUIC после ответа");
    }
    decode_udp_suspect(&frame.body)
}

pub fn decode_stun_suspect(frame: &Frame) -> Result<R2oUdpSuspectEvent, &'static str> {
    if frame.kind != EVENT_R2O_STUN_SUSPECT {
        return Err("неверное событие молчания STUN");
    }
    decode_udp_suspect(&frame.body)
}

fn decode_udp_suspect(body: &[u8]) -> Result<R2oUdpSuspectEvent, &'static str> {
    if body.len() != KEY_LEN + 2 {
        return Err("неверная длина события молчания UDP");
    }
    let key: [u8; KEY_LEN] = body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ UDP-потока")?;
    if !valid_flow_key(&key) || key[37] != 17 || body[KEY_LEN] > 1 || body[KEY_LEN + 1] > 1 {
        return Err("подозрение содержит неверный UDP-поток или направление клиента");
    }
    Ok(R2oUdpSuspectEvent {
        key,
        client_is_low: body[KEY_LEN] == 1,
        planned: body[KEY_LEN + 1] == 1,
    })
}

pub fn decode_r2o_tcp_silence(frame: &Frame) -> Result<R2oTcpSilenceEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_SILENT || frame.body.len() != KEY_LEN + 6 {
        return Err("неверная длина события молчания TCP");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ TCP-потока")?;
    let client_is_low = frame.body[KEY_LEN];
    let planned = frame.body[KEY_LEN + 1];
    let elapsed_ms = u32::from_be_bytes(
        frame.body[KEY_LEN + 2..KEY_LEN + 6]
            .try_into()
            .map_err(|_| "обрезан интервал молчания TCP")?,
    );
    if !valid_flow_key(&key) || key[37] != 6 || client_is_low > 1 || planned > 1 || elapsed_ms == 0
    {
        return Err("событие молчания содержит неверный TCP-поток");
    }
    Ok(R2oTcpSilenceEvent {
        key,
        client_is_low: client_is_low == 1,
        planned: planned == 1,
        elapsed_ms,
    })
}

pub fn decode_r2o_tcp_syn(frame: &Frame) -> Result<R2oTcpSynEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_SYN || frame.body.len() != KEY_LEN + 1 {
        return Err("неверный размер события первого SYN");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ события первого SYN")?;
    let client_is_low = frame.body[KEY_LEN];
    if !valid_flow_key(&key) || key[37] != 6 || client_is_low > 1 {
        return Err("событие первого SYN содержит неверный TCP-поток");
    }
    Ok(R2oTcpSynEvent {
        key,
        client_is_low: client_is_low == 1,
    })
}

pub fn decode_r2o_tcp_clean_handshake(
    frame: &Frame,
) -> Result<R2oTcpCleanHandshakeEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_CLEAN_HANDSHAKE || frame.body.len() != KEY_LEN {
        return Err("неверный размер события чистого TCP-рукопожатия");
    }
    let key: [u8; KEY_LEN] = frame.body[..]
        .try_into()
        .map_err(|_| "неверный ключ чистого TCP-рукопожатия")?;
    if !valid_flow_key(&key) || key[37] != 6 {
        return Err("событие чистого рукопожатия содержит неверный TCP-поток");
    }
    Ok(R2oTcpCleanHandshakeEvent { key })
}

pub fn decode_r2o_tcp_early_rst(frame: &Frame) -> Result<R2oTcpEarlyRstEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_EARLY_RST || frame.body.len() != KEY_LEN + 7 {
        return Err("неверная длина события раннего TCP RST");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ раннего TCP RST")?;
    let client_is_low = frame.body[KEY_LEN];
    let planned = frame.body[KEY_LEN + 1];
    if !valid_flow_key(&key) || key[37] != 6 || client_is_low > 1 || planned > 1 {
        return Err("событие раннего TCP RST содержит неверный поток");
    }
    Ok(R2oTcpEarlyRstEvent {
        key,
        client_is_low: client_is_low == 1,
        planned: planned == 1,
        ttl: frame.body[KEY_LEN + 2],
        reference_ttl: frame.body[KEY_LEN + 3],
        traffic_class: frame.body[KEY_LEN + 4],
        ip_id: u16::from_be_bytes([frame.body[KEY_LEN + 5], frame.body[KEY_LEN + 6]]),
    })
}

/// A companion to APPLIED and the TCP exchange/recheck events. Its absence
/// leaves client evidence unknown, including with v22 and older datapaths.
pub const EVENT_R2O_CLIENT_TLS: u16 = 0x0026;
/// Первый SYN клиентского TCP-потока до ClientHello.
pub const EVENT_R2O_TCP_SYN: u16 = 0x0027;
/// Экспериментальный ранний TCP-preflight: SYN удержан, имя получено из DNS.
pub const EVENT_R2O_TCP_EARLY: u16 = 0x0029;
/// Освобождение удержанного ранним preflight первого SYN.
pub const COMMAND_EARLY_TCP_RELEASE: u16 = 0x00a4;
/// Отбросить удержанный IPv6 SYN, чтобы клиент перешёл на IPv4.
pub const COMMAND_EARLY_TCP_DROP: u16 = 0x00a5;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oEarlyTcpEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    /// Для того же имени уже наблюдался A-ответ; IPv6 SYN можно
    /// отбросить при включённом предпочтении IPv4.
    pub has_ipv4_answer: bool,
    /// DNS-имя, сопоставленное ответу для этого клиента и адреса.
    /// Пустая строка означает адресный путь без имени.
    pub host: Vec<u8>,
}

impl R2oEarlyTcpEvent {
    pub fn event_body(&self) -> Option<Vec<u8>> {
        if !valid_flow_key(&self.key)
            || self.key[37] != 6
            || self.host.len() > MAX_DNS_NAME_LEN
            || self.host.contains(&0)
            || !self.host.is_ascii()
        {
            return None;
        }
        let mut body = Vec::with_capacity(KEY_LEN + 3 + self.host.len());
        body.extend_from_slice(&self.key);
        body.push(u8::from(self.client_is_low));
        body.push(u8::from(self.has_ipv4_answer));
        body.push(self.host.len() as u8);
        body.extend_from_slice(&self.host);
        Some(body)
    }
}

pub fn decode_r2o_early_tcp(frame: &Frame) -> Result<R2oEarlyTcpEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_EARLY || frame.body.len() < KEY_LEN + 3 {
        return Err("неверный размер события раннего TCP-preflight");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ раннего TCP-preflight")?;
    let client_is_low = frame.body[KEY_LEN];
    let has_ipv4_answer = frame.body[KEY_LEN + 1];
    let host_len = usize::from(frame.body[KEY_LEN + 2]);
    let host = frame.body[KEY_LEN + 3..].to_vec();
    if !valid_flow_key(&key)
        || key[37] != 6
        || client_is_low > 1
        || has_ipv4_answer > 1
        || host_len != host.len()
        || host.len() > MAX_DNS_NAME_LEN
        || host.contains(&0)
        || !host.is_ascii()
    {
        return Err("событие раннего TCP-preflight содержит неверные поля");
    }
    Ok(R2oEarlyTcpEvent {
        key,
        client_is_low: client_is_low == 1,
        has_ipv4_answer: has_ipv4_answer == 1,
        host,
    })
}

pub fn encode_early_tcp_release(
    key: &[u8; KEY_LEN],
    installed: bool,
) -> Result<Vec<u8>, &'static str> {
    if !valid_flow_key(key) || key[37] != 6 {
        return Err("освобождение раннего SYN требует TCP-поток");
    }
    let mut body = Vec::with_capacity(KEY_LEN + 1);
    body.extend_from_slice(key);
    body.push(u8::from(installed));
    encode_frame(COMMAND_EARLY_TCP_RELEASE, &body)
}

pub fn decode_early_tcp_release(frame: &Frame) -> Result<([u8; KEY_LEN], bool), &'static str> {
    if frame.kind != COMMAND_EARLY_TCP_RELEASE || frame.body.len() != KEY_LEN + 1 {
        return Err("неверная длина освобождения раннего SYN");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ освобождения раннего SYN")?;
    let installed = frame.body[KEY_LEN];
    if !valid_flow_key(&key) || key[37] != 6 || installed > 1 {
        return Err("освобождение раннего SYN содержит неверный поток");
    }
    Ok((key, installed == 1))
}

pub fn encode_early_tcp_drop(key: &[u8; KEY_LEN]) -> Result<Vec<u8>, &'static str> {
    if !valid_flow_key(key) || key[37] != 6 {
        return Err("отбрасывание раннего SYN требует TCP-поток");
    }
    let mut body = Vec::with_capacity(KEY_LEN);
    body.extend_from_slice(key);
    encode_frame(COMMAND_EARLY_TCP_DROP, &body)
}

pub fn decode_early_tcp_drop(frame: &Frame) -> Result<[u8; KEY_LEN], &'static str> {
    if frame.kind != COMMAND_EARLY_TCP_DROP || frame.body.len() != KEY_LEN {
        return Err("неверная длина отбрасывания раннего SYN");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ отбрасывания раннего SYN")?;
    if !valid_flow_key(&key) || key[37] != 6 {
        return Err("отбрасывание раннего SYN содержит неверный поток");
    }
    Ok(key)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ClientTlsLevel {
    Applied,
    Recheck,
    Ack,
    EncryptedRecord,
    FatalAlert,
    ServerHello,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientTlsPath {
    Unknown,
    Different,
    Comparable([u8; 16]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientTlsEvent {
    pub key: [u8; KEY_LEN],
    pub execution_id: u64,
    pub generation: u64,
    pub epoch: [u8; 16],
    pub level: ClientTlsLevel,
    pub path: ClientTlsPath,
    /// Measured SNI, TLS form, SYN profile and client direction. Zero means absent.
    pub target_digest: [u8; 16],
}

/// A compact equality check for the named target observed at execution.
pub fn client_tls_target_digest(
    sni: &[u8],
    shape: u8,
    tcp_profile: u8,
    client_is_low: bool,
) -> Option<[u8; 16]> {
    use sha2::{Digest, Sha256};

    if sni.is_empty()
        || sni.len() > MAX_DNS_NAME_LEN
        || !matches!(shape, SHAPE_LEGACY | SHAPE_MODERN)
        || !matches!(tcp_profile, TCP_PROFILE_NO_TS | TCP_PROFILE_TS)
    {
        return None;
    }
    let mut digest = Sha256::new();
    digest.update([shape, tcp_profile, u8::from(client_is_low)]);
    digest.update(sni);
    Some(digest.finalize()[..16].try_into().unwrap())
}

impl ClientTlsEvent {
    const LEGACY_LEN: usize = KEY_LEN + 50;
    pub const MAX_LEN: usize = Self::LEGACY_LEN + 16;

    pub fn event_body(self, out: &mut [u8; Self::MAX_LEN]) -> &[u8] {
        out[..KEY_LEN].copy_from_slice(&self.key);
        out[KEY_LEN..KEY_LEN + 8].copy_from_slice(&self.execution_id.to_be_bytes());
        out[KEY_LEN + 8..KEY_LEN + 16].copy_from_slice(&self.generation.to_be_bytes());
        out[KEY_LEN + 16..KEY_LEN + 32].copy_from_slice(&self.epoch);
        out[KEY_LEN + 32] = self.level as u8;
        let route = &mut out[KEY_LEN + 34..Self::LEGACY_LEN];
        route.fill(0);
        out[KEY_LEN + 33] = match self.path {
            ClientTlsPath::Unknown => 0,
            ClientTlsPath::Different => 1,
            ClientTlsPath::Comparable(path) => {
                route.copy_from_slice(&path);
                2
            }
        };
        if self.level == ClientTlsLevel::FatalAlert {
            // Even without proof, older controllers must ignore this alert.
            out[Self::LEGACY_LEN..].copy_from_slice(&self.target_digest);
            out
        } else {
            &out[..Self::LEGACY_LEN]
        }
    }
}

pub fn decode_client_tls(frame: &Frame) -> Result<ClientTlsEvent, &'static str> {
    let legacy = frame.body.len() == ClientTlsEvent::LEGACY_LEN;
    if frame.kind != EVENT_R2O_CLIENT_TLS
        || (!legacy && frame.body.len() != ClientTlsEvent::MAX_LEN)
    {
        return Err("неверная длина наблюдения клиентского TLS");
    }
    let body = &frame.body;
    let key = body[..KEY_LEN].try_into().unwrap();
    let execution_id = u64::from_be_bytes(body[KEY_LEN..KEY_LEN + 8].try_into().unwrap());
    let generation = u64::from_be_bytes(body[KEY_LEN + 8..KEY_LEN + 16].try_into().unwrap());
    let epoch = body[KEY_LEN + 16..KEY_LEN + 32].try_into().unwrap();
    if !valid_flow_key(&key)
        || key[37] != 6
        || execution_id == 0
        || generation == 0
        || epoch == [0; 16]
    {
        return Err("неизвестное исполнение клиентского TLS");
    }
    let level = match body[KEY_LEN + 32] {
        0 => ClientTlsLevel::Applied,
        1 => ClientTlsLevel::Recheck,
        2 => ClientTlsLevel::Ack,
        3 => ClientTlsLevel::EncryptedRecord,
        4 => ClientTlsLevel::FatalAlert,
        5 => ClientTlsLevel::ServerHello,
        _ => return Err("неизвестный уровень клиентского TLS"),
    };
    if !legacy && level != ClientTlsLevel::FatalAlert {
        return Err("отпечаток цели допустим только для отказа клиентского TLS");
    }
    let path = match body[KEY_LEN + 33] {
        0 => ClientTlsPath::Unknown,
        1 => ClientTlsPath::Different,
        2 if level == ClientTlsLevel::FatalAlert => ClientTlsPath::Comparable(
            body[KEY_LEN + 34..ClientTlsEvent::LEGACY_LEN]
                .try_into()
                .unwrap(),
        ),
        _ => return Err("неверный маршрут наблюдения клиентского TLS"),
    };
    Ok(ClientTlsEvent {
        key,
        execution_id,
        generation,
        epoch,
        level,
        path,
        target_digest: if legacy {
            [0; 16]
        } else {
            body[ClientTlsEvent::LEGACY_LEN..].try_into().unwrap()
        },
    })
}

pub fn decode_r2o_tcp_exchange(frame: &Frame) -> Result<R2oTcpExchangeEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_EXCHANGE || frame.body.len() != KEY_LEN + 8 {
        return Err("неверная длина события TCP-обмена");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ события TCP-обмена")?;
    let first_record_type = frame.body[KEY_LEN];
    let bytes_after_client_hello = u32::from_be_bytes(
        frame.body[KEY_LEN + 1..KEY_LEN + 5]
            .try_into()
            .expect("длина проверена"),
    );
    let record_types = frame.body[KEY_LEN + 5];
    let server_hello = frame.body[KEY_LEN + 6];
    let planned = frame.body[KEY_LEN + 7];
    if !valid_flow_key(&key)
        || key[37] != 6
        || record_types & !0x0f != 0
        || server_hello > 1
        || planned > 1
    {
        return Err("событие TCP-обмена содержит неверный поток или признаки");
    }
    Ok(R2oTcpExchangeEvent {
        key,
        first_record_type,
        bytes_after_client_hello,
        record_types,
        server_hello: server_hello == 1,
        planned: planned == 1,
    })
}

pub fn decode_r2o_tcp_rst_cut_signal(
    frame: &Frame,
) -> Result<R2oTcpRstCutSignalEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_RST_CUT || frame.body.len() != KEY_LEN + 6 {
        return Err("неверная длина события защитно снятого TCP RST");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ защитно снятого TCP RST")?;
    if !valid_flow_key(&key) || key[37] != 6 || frame.body[KEY_LEN] > 1 {
        return Err("событие защитно снятого RST содержит неверный поток или направление");
    }
    Ok(R2oTcpRstCutSignalEvent {
        key,
        client_is_low: frame.body[KEY_LEN] == 1,
        ttl: frame.body[KEY_LEN + 1],
        reference_ttl: frame.body[KEY_LEN + 2],
        traffic_class: frame.body[KEY_LEN + 3],
        ip_id: u16::from_be_bytes([frame.body[KEY_LEN + 4], frame.body[KEY_LEN + 5]]),
    })
}

pub fn decode_r2o_tcp_repeat(frame: &Frame) -> Result<R2oTcpRepeatEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_REPEAT || frame.body.len() != KEY_LEN + 2 {
        return Err("неверная длина события повторного ClientHello TCP");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ повторного ClientHello TCP")?;
    let client_is_low = frame.body[KEY_LEN];
    let planned = frame.body[KEY_LEN + 1];
    if !valid_flow_key(&key) || key[37] != 6 || client_is_low > 1 || planned > 1 {
        return Err("повтор ClientHello содержит неверный TCP-поток");
    }
    Ok(R2oTcpRepeatEvent {
        key,
        client_is_low: client_is_low == 1,
        planned: planned == 1,
    })
}

pub fn decode_r2o_tcp_fin_retry(frame: &Frame) -> Result<R2oTcpFinRetryEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_FIN_RETRY || frame.body.len() != KEY_LEN + 2 {
        return Err("неверная длина события повтора FIN в TCP");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ TCP-потока с повтором FIN")?;
    let client_is_low = frame.body[KEY_LEN];
    let planned = frame.body[KEY_LEN + 1];
    if !valid_flow_key(&key) || key[37] != 6 || client_is_low > 1 || planned > 1 {
        return Err("событие повтора FIN содержит неверный TCP-поток");
    }
    Ok(R2oTcpFinRetryEvent {
        key,
        client_is_low: client_is_low == 1,
        planned: planned == 1,
    })
}

pub fn decode_r2o_tcp_rst_after_app(frame: &Frame) -> Result<R2oTcpRstAfterAppEvent, &'static str> {
    if frame.kind != EVENT_R2O_TCP_RST_AFTER_APP || frame.body.len() != KEY_LEN + 2 {
        return Err("неверная длина события позднего RST после TLS app-data");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ TCP-потока с поздним RST")?;
    let client_is_low = frame.body[KEY_LEN];
    let planned = frame.body[KEY_LEN + 1];
    if !valid_flow_key(&key) || key[37] != 6 || client_is_low > 1 || planned > 1 {
        return Err("событие позднего RST содержит неверный TCP-поток");
    }
    Ok(R2oTcpRstAfterAppEvent {
        key,
        client_is_low: client_is_low == 1,
        planned: planned == 1,
    })
}

pub fn decode_r2o_tcp_stall(frame: &Frame) -> Result<R2oTcpStallEvent, &'static str> {
    // Длина 10 — прежний кадр без server_hello; 11 — текущий.
    if frame.kind != EVENT_R2O_TCP_STALL
        || (frame.body.len() != KEY_LEN + 10 && frame.body.len() != KEY_LEN + 11)
    {
        return Err("неверный размер события зависшего TCP-потока");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ зависшего TCP-потока")?;
    if !valid_flow_key(&key) || key[37] != 6 {
        return Err("событие зависшего TCP-потока содержит неверный ключ");
    }
    let client_is_low = match frame.body[KEY_LEN] {
        0 => false,
        1 => true,
        _ => return Err("неверное направление события зависшего TCP-потока"),
    };
    let elapsed_ms = u32::from_be_bytes(
        frame.body[KEY_LEN + 1..KEY_LEN + 5]
            .try_into()
            .expect("длина проверена"),
    );
    let estimated_packets = u32::from_be_bytes(
        frame.body[KEY_LEN + 5..KEY_LEN + 9]
            .try_into()
            .expect("длина проверена"),
    );
    let planned = frame.body[KEY_LEN + 9];
    let server_hello = match frame.body.get(KEY_LEN + 10) {
        None => false,
        Some(0) => false,
        Some(1) => true,
        Some(_) => return Err("неверный ServerHello события зависшего TCP-потока"),
    };
    if elapsed_ms == 0 || estimated_packets == 0 || planned > 1 {
        return Err("событие зависшего TCP-потока содержит пустую оценку");
    }
    Ok(R2oTcpStallEvent {
        key,
        client_is_low,
        elapsed_ms,
        estimated_packets,
        planned: planned == 1,
        server_hello,
    })
}

fn valid_binding(binding: &BindingContext) -> bool {
    binding.kind <= 4
        && matches!(binding.family, 0 | 4 | 6)
        && (binding.shape <= SHAPE_ECH_TS
            || binding.shape == SHAPE_DNS_PROBE
                && binding.family != 0
                && (binding.kind == 2 || (binding.kind == 1 && binding.temporary))
            || binding.shape == SHAPE_DNS_TCP
                && binding.kind == 1
                && binding.family != 0
                && !binding.temporary)
}

/// Разбирает событие HTTP-портала v22 с необязательным контекстом запроса.
pub fn decode_http_portal(frame: &Frame) -> Result<HttpPortalEvent, &'static str> {
    if frame.kind != EVENT_HTTP_PORTAL || frame.body.len() < KEY_LEN + 2 {
        return Err("неверное событие HTTP portal");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ HTTP portal")?;
    if !matches!(key[0], 4 | 6) || key[37] != 6 {
        return Err("HTTP portal содержит неверный TCP-ключ");
    }
    let rest = &frame.body[KEY_LEN..];
    if rest[0] > 1 {
        return Err("HTTP portal содержит неверный признак HTTPS-ответа");
    }
    let host_len = usize::from(rest[1]);
    let context_offset = 2 + host_len;
    if host_len == 0 || host_len > MAX_DNS_NAME_LEN || rest.len() < context_offset {
        return Err("HTTP portal содержит обрезанное имя");
    }
    let context_len = rest.len() - context_offset;
    if context_len != 0 {
        if context_len < HTTP_CONTEXT_HEADER_LEN {
            return Err("HTTP portal содержит обрезанный контекст запроса");
        }
        let path_len = usize::from(u16::from_be_bytes([
            rest[context_offset + 48],
            rest[context_offset + 49],
        ]));
        if path_len >= 1024
            || !matches!(
                context_len,
                length if length == HTTP_CONTEXT_HEADER_LEN + path_len
                    || length == HTTP_CONTEXT_HEADER_LEN + path_len + HTTP_BINDING_LEN
            )
        {
            return Err("HTTP portal содержит неверную длину пути или привязки");
        }
    }
    Ok(HttpPortalEvent {
        key,
        answered: rest[0] != 0,
        host: rest[2..context_offset].to_vec(),
    })
}

pub fn decode_http_response(frame: &Frame) -> Result<HttpResponseEvent, &'static str> {
    if !matches!(frame.kind, EVENT_HTTP_RESPONSE | EVENT_HTTP_EARLY_END)
        || frame.body.len() < KEY_LEN + 2
    {
        return Err("неверное событие HTTP_RESPONSE");
    }
    let key: [u8; KEY_LEN] = frame.body[..KEY_LEN]
        .try_into()
        .map_err(|_| "неверный ключ HTTP_RESPONSE")?;
    if !valid_flow_key(&key) || key[37] != 6 {
        return Err("HTTP_RESPONSE содержит неверный TCP-ключ");
    }

    let rest = &frame.body[KEY_LEN..];
    let code = rest[0];
    let host_len = usize::from(rest[1]);
    let valid_code = if frame.kind == EVENT_HTTP_EARLY_END {
        matches!(
            code,
            HTTP_RESET_BEFORE_RESPONSE | HTTP_RETRY_BEFORE_RESPONSE
        )
    } else {
        matches!(code, 1..=4)
    };
    if !valid_code || host_len == 0 {
        return Err("HTTP_RESPONSE содержит неверный исход или пустое имя");
    }
    let context_offset = 2 + host_len;
    let minimum_len =
        context_offset + HTTP_CONTEXT_HEADER_LEN + HTTP_BINDING_LEN + HTTP_RESPONSE_SUFFIX_LEN;
    if rest.len() < minimum_len {
        return Err("HTTP_RESPONSE содержит обрезанный контекст");
    }

    let context = &rest[context_offset..];
    let path_len = usize::from(u16::from_be_bytes([context[48], context[49]]));
    if path_len >= 1024
        || context.len()
            != HTTP_CONTEXT_HEADER_LEN + path_len + HTTP_BINDING_LEN + HTTP_RESPONSE_SUFFIX_LEN
    {
        return Err("HTTP_RESPONSE содержит неверную длину пути или данных");
    }

    let binding_offset = HTTP_CONTEXT_HEADER_LEN + path_len;
    let binding_bytes = &context[binding_offset..binding_offset + HTTP_BINDING_LEN];
    let binding = BindingContext {
        generation: u64::from_be_bytes(
            binding_bytes[..8]
                .try_into()
                .map_err(|_| "неверное поколение привязки HTTP_RESPONSE")?,
        ),
        kind: binding_bytes[8],
        family: binding_bytes[9],
        shape: binding_bytes[10],
        temporary: match binding_bytes[11] {
            0 => false,
            1 => true,
            _ => return Err("неверный признак временной привязки HTTP_RESPONSE"),
        },
        epoch: binding_bytes[12..28]
            .try_into()
            .map_err(|_| "неверная эпоха привязки HTTP_RESPONSE")?,
    };
    if !valid_binding(&binding) {
        return Err("HTTP_RESPONSE содержит неверную привязку");
    }

    let response = &context[binding_offset + HTTP_BINDING_LEN..];
    let status = u16::from_be_bytes([response[0], response[1]]);
    let body_bytes = u64::from_be_bytes(
        response[2..10]
            .try_into()
            .map_err(|_| "неверный размер тела HTTP_RESPONSE")?,
    );
    let request_no = u64::from_be_bytes(
        response[10..18]
            .try_into()
            .map_err(|_| "неверный номер запроса HTTP_RESPONSE")?,
    );
    if status > 599
        || code == 1 && status < 200
        || code >= HTTP_RESET_BEFORE_RESPONSE && (status != 0 || body_bytes != 0)
        || request_no == 0
    {
        return Err("HTTP_RESPONSE содержит неверный статус или номер запроса");
    }

    Ok(HttpResponseEvent {
        key,
        code,
        host: rest[2..context_offset].to_vec(),
        execution_id: u64::from_be_bytes(
            context[..8]
                .try_into()
                .map_err(|_| "неверный execution ID HTTP_RESPONSE")?,
        ),
        plan_id: context[8..24]
            .try_into()
            .map_err(|_| "неверный plan ID HTTP_RESPONSE")?,
        trial_id: context[24..40]
            .try_into()
            .map_err(|_| "неверный trial ID HTTP_RESPONSE")?,
        request_ms: u64::from_be_bytes(
            context[40..48]
                .try_into()
                .map_err(|_| "неверное время запроса HTTP_RESPONSE")?,
        ),
        path: context[HTTP_CONTEXT_HEADER_LEN..binding_offset].to_vec(),
        binding,
        status,
        body_bytes,
        request_no,
    })
}

fn validate_zero_key(key: &[u8]) -> Result<(), &'static str> {
    if key.len() != KEY_LEN || key[0] != 4 || key[1..].iter().any(|byte| *byte != 0) {
        return Err("ожидался нулевой IPv4-ключ события");
    }
    Ok(())
}

pub fn valid_release_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes.iter().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphanumeric() || index > 0 && matches!(byte, b'.' | b'_' | b'-')
        })
}

fn valid_control_dns_name(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_DNS_NAME_LEN || !value.is_ascii() {
        return false;
    }
    let value = value.strip_suffix('.').unwrap_or(value);
    let labels = value.split('.').collect::<Vec<_>>();
    labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        && labels
            .iter()
            .any(|label| label.bytes().any(|byte| !byte.is_ascii_digit()))
}

#[cfg(test)]
mod clean_handshake_event_tests {
    use super::{
        EVENT_R2O_TCP_CLEAN_HANDSHAKE, Frame, KEY_LEN, R2oTcpCleanHandshakeEvent,
        decode_r2o_tcp_clean_handshake,
    };

    #[test]
    fn событие_чистого_tcp_рукопожатия_принимает_только_tcp_ключ() {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        let event = R2oTcpCleanHandshakeEvent { key };
        let frame = Frame {
            kind: EVENT_R2O_TCP_CLEAN_HANDSHAKE,
            body: event.event_body().unwrap(),
        };

        assert_eq!(decode_r2o_tcp_clean_handshake(&frame), Ok(event));

        let mut udp_key = key;
        udp_key[37] = 17;
        assert!(
            R2oTcpCleanHandshakeEvent { key: udp_key }
                .event_body()
                .is_none()
        );
    }
}

#[cfg(test)]
mod tcp_syn_event_tests {
    use super::{EVENT_R2O_TCP_SYN, Frame, KEY_LEN, R2oTcpSynEvent, decode_r2o_tcp_syn};

    fn key() -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        key
    }

    #[test]
    fn tcp_syn_event_roundtrip_and_rejects_invalid_body() {
        let event = R2oTcpSynEvent {
            key: key(),
            client_is_low: true,
        };
        let frame = Frame {
            kind: EVENT_R2O_TCP_SYN,
            body: event.event_body().unwrap(),
        };
        assert_eq!(decode_r2o_tcp_syn(&frame), Ok(event));

        let mut bad_flag = frame.clone();
        bad_flag.body[KEY_LEN] = 2;
        assert!(decode_r2o_tcp_syn(&bad_flag).is_err());

        let mut udp_key = key();
        udp_key[37] = 17;
        assert!(
            R2oTcpSynEvent {
                key: udp_key,
                client_is_low: false,
            }
            .event_body()
            .is_none()
        );
    }
}

#[cfg(test)]
mod early_tcp_event_tests {
    use super::{
        COMMAND_EARLY_TCP_DROP, COMMAND_EARLY_TCP_RELEASE, EVENT_R2O_TCP_EARLY, Frame, KEY_LEN,
        R2oEarlyTcpEvent, decode_early_tcp_drop, decode_early_tcp_release, decode_r2o_early_tcp,
        encode_early_tcp_drop, encode_early_tcp_release,
    };

    fn key() -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        key
    }

    #[test]
    fn early_tcp_event_keeps_dns_name_and_rejects_bad_lengths() {
        let event = R2oEarlyTcpEvent {
            key: key(),
            client_is_low: true,
            has_ipv4_answer: true,
            host: b"example.test".to_vec(),
        };
        let frame = Frame {
            kind: EVENT_R2O_TCP_EARLY,
            body: event.event_body().unwrap(),
        };
        assert_eq!(decode_r2o_early_tcp(&frame), Ok(event));
        let mut bad = frame;
        bad.body.push(b'!');
        assert!(decode_r2o_early_tcp(&bad).is_err());
    }

    #[test]
    fn early_tcp_release_roundtrip_and_zero_plan_flag() {
        let command = encode_early_tcp_release(&key(), true).unwrap();
        let frame = Frame {
            kind: COMMAND_EARLY_TCP_RELEASE,
            body: command[6..].to_vec(),
        };
        assert_eq!(decode_early_tcp_release(&frame), Ok((key(), true)));
        let frame = Frame {
            kind: COMMAND_EARLY_TCP_RELEASE,
            body: command[6..command.len() - 1].to_vec(),
        };
        assert!(decode_early_tcp_release(&frame).is_err());
    }

    #[test]
    fn early_tcp_drop_roundtrip() {
        let command = encode_early_tcp_drop(&key()).unwrap();
        let frame = Frame {
            kind: COMMAND_EARLY_TCP_DROP,
            body: command[6..].to_vec(),
        };
        assert_eq!(decode_early_tcp_drop(&frame), Ok(key()));
        let bad = Frame {
            kind: COMMAND_EARLY_TCP_DROP,
            body: command[6..command.len() - 1].to_vec(),
        };
        assert!(decode_early_tcp_drop(&bad).is_err());
    }
}

#[cfg(test)]
mod early_rst_event_tests {
    use super::{
        EVENT_R2O_TCP_EARLY_RST, Frame, KEY_LEN, R2oTcpEarlyRstEvent, decode_r2o_tcp_early_rst,
    };

    #[test]
    fn событие_раннего_rst_проверяет_tcp_направление_и_исполнение_плана() {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        let event = R2oTcpEarlyRstEvent {
            key,
            client_is_low: true,
            planned: false,
            ttl: 127,
            reference_ttl: 61,
            traffic_class: 0x88,
            ip_id: 54321,
        };
        let frame = Frame {
            kind: EVENT_R2O_TCP_EARLY_RST,
            body: event.event_body().unwrap(),
        };

        assert_eq!(decode_r2o_tcp_early_rst(&frame), Ok(event));

        let mut invalid = frame;
        invalid.body[KEY_LEN + 1] = 2;
        assert!(decode_r2o_tcp_early_rst(&invalid).is_err());
    }
}

#[cfg(test)]
mod tcp_repeat_event_tests {
    use super::{EVENT_R2O_TCP_REPEAT, Frame, KEY_LEN, R2oTcpRepeatEvent, decode_r2o_tcp_repeat};

    #[test]
    fn событие_повторного_clienthello_проверяет_ключ_направление_и_план() {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        let event = R2oTcpRepeatEvent {
            key,
            client_is_low: true,
            planned: false,
        };
        let frame = Frame {
            kind: EVENT_R2O_TCP_REPEAT,
            body: event.event_body().unwrap(),
        };

        assert_eq!(decode_r2o_tcp_repeat(&frame), Ok(event));

        let mut invalid = frame;
        invalid.body[KEY_LEN] = 2;
        assert!(decode_r2o_tcp_repeat(&invalid).is_err());
    }
}

#[cfg(test)]
mod quic_suspect_event_tests {
    use super::{
        EVENT_R2O_QUIC_SUSPECT, Frame, KEY_LEN, R2oQuicSuspectEvent, decode_r2o_quic_suspect,
    };

    #[test]
    fn событие_молчания_quic_сохраняет_направление_и_применение_плана() {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 17;
        let event = R2oQuicSuspectEvent {
            key,
            client_is_low: true,
            planned: true,
        };
        let frame = Frame {
            kind: EVENT_R2O_QUIC_SUSPECT,
            body: event.event_body().unwrap(),
        };

        assert_eq!(decode_r2o_quic_suspect(&frame), Ok(event));

        let mut invalid = frame;
        invalid.body[KEY_LEN + 1] = 2;
        assert!(decode_r2o_quic_suspect(&invalid).is_err());
    }
}

#[cfg(test)]
mod tcp_rst_cut_event_tests {
    use super::{
        EVENT_R2O_TCP_RST_CUT, Frame, KEY_LEN, R2oTcpRstCutSignalEvent,
        decode_r2o_tcp_rst_cut_signal,
    };

    #[test]
    fn защитно_снятый_rst_передаёт_направление_потока() {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        let event = R2oTcpRstCutSignalEvent {
            key,
            client_is_low: true,
            ttl: 126,
            reference_ttl: 62,
            traffic_class: 0x88,
            ip_id: 12345,
        };
        let frame = Frame {
            kind: EVENT_R2O_TCP_RST_CUT,
            body: event.event_body().unwrap(),
        };

        assert_eq!(decode_r2o_tcp_rst_cut_signal(&frame), Ok(event));

        let mut invalid = frame;
        invalid.body[KEY_LEN] = 2;
        assert!(decode_r2o_tcp_rst_cut_signal(&invalid).is_err());
    }
}

#[cfg(test)]
mod arm_shape_command_tests {
    use super::{COMMAND_ARM_SHAPE, Frame, decode_arm_shape, encode_arm_shape};

    #[test]
    fn arm_shape_roundtrips_name_transport_and_family() {
        let bytes = encode_arm_shape("ask.example", 6, 6).unwrap();
        let frame = super::read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(frame.kind, COMMAND_ARM_SHAPE);
        assert_eq!(
            decode_arm_shape(&frame),
            Ok(super::ArmShapeCommand {
                name: b"ask.example".to_vec(),
                transport: 6,
                family: 6,
            })
        );
    }

    #[test]
    fn arm_shape_accepts_empty_name_wildcard_and_rejects_invalid_transport_family() {
        let bytes = encode_arm_shape("", 17, 4).unwrap();
        let frame = super::read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(
            decode_arm_shape(&frame),
            Ok(super::ArmShapeCommand {
                name: Vec::new(),
                transport: 17,
                family: 4,
            })
        );
        assert!(encode_arm_shape("ask.example", 17, 4).is_ok());
        assert!(encode_arm_shape("ask.example", 6, 5).is_err());
        assert!(encode_arm_shape("ask.example", 5, 4).is_err());

        let frame = Frame {
            kind: COMMAND_ARM_SHAPE,
            body: vec![3, b'a', b'b', b'c', 5, 4],
        };
        assert!(decode_arm_shape(&frame).is_err());
    }
}

/// C `say` (`core/link.c:56-64`): текст пишется в буфер `cap` байт через
/// `vsnprintf`, поэтому помещается не более `cap-1` байт и ставится NUL.
/// При `cap == 0` записи нет. Rust возвращает строку, а не буфер; граница
/// обрезки — байтовая, как у C, но по границе UTF-8, чтобы `String`
/// оставалась валидной.
#[cfg(unix)]
pub fn r2o_say(cap: usize, text: &str) -> String {
    if cap == 0 {
        return String::new();
    }
    let length = text.len().min(cap - 1);
    let mut end = length;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Причина ошибки `connect` в тексте C: `strerror(errno)` без суффикса
/// `(os error N)`, который добавляет `std::io::Error`.
#[cfg(unix)]
fn r2o_link_errno_text(error: &std::io::Error) -> String {
    if let Some(errno) = error.raw_os_error() {
        let text = unsafe { libc::strerror(errno) };
        if !text.is_null() {
            return unsafe { std::ffi::CStr::from_ptr(text) }
                .to_string_lossy()
                .into_owned();
        }
    }
    error.to_string()
}

/// Пустой путь и путь длиной
/// `>= sun_path` отвергаются до `connect`; ошибка `connect` содержит путь и
/// `strerror`. Возвращает уже подключённый AF_UNIX SOCK_STREAM.
#[cfg(unix)]
pub fn r2o_link_open(path: &Path) -> Result<std::os::unix::net::UnixStream, String> {
    let text = path.to_string_lossy();
    if text.is_empty() {
        return Err(r2o_say(256, "путь управляющего сокета пуст"));
    }
    if text.len() >= 108 {
        return Err(r2o_say(256, "путь сокета длиннее 107 байт"));
    }
    std::os::unix::net::UnixStream::connect(path).map_err(|error| {
        r2o_say(
            256,
            &format!("connect {text}: {}", r2o_link_errno_text(&error)),
        )
    })
}

#[cfg(all(test, unix))]
mod link_say_tests {
    use super::{r2o_link_open, r2o_say};
    use std::path::Path;

    fn link_error(label: &str, path: &Path, output: &mut String) {
        match r2o_link_open(path) {
            Ok(_) => output.push_str(&format!("{label} rc=0 err=\n")),
            Err(error) => output.push_str(&format!("{label} rc=-1 err={error}\n")),
        }
    }

    #[test]
    fn link_say_matches_c() {
        let mut output = String::new();
        output.push_str(&format!(
            "say_cap0={}\n",
            u8::from(r2o_say(0, "abc").is_empty())
        ));
        output.push_str(&format!("say_cap1={}\n", r2o_say(1, "abc").len()));
        output.push_str(&format!("say_cap8={}\n", r2o_say(8, "abcdefghij")));
        output.push_str(&format!("say_ru={}\n", r2o_say(64, "путь")));

        link_error("empty", Path::new(""), &mut output);
        let long = "x".repeat(108);
        link_error("long", Path::new(&long), &mut output);
        let missing = "/tmp/r2o-link-say-differential.sock";
        let _ = std::fs::remove_file(missing);
        link_error("missing", Path::new(missing), &mut output);

        if let Ok(path) = std::env::var("R2O_LINK_SAY_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }
}

#[cfg(test)]
mod tcp_shape_context_tests {
    use super::{
        SHAPE_ECH_NO_TS, SHAPE_ECH_TCP, SHAPE_ECH_TS, SHAPE_GRANDFATHER, SHAPE_HTTP, SHAPE_LEGACY,
        SHAPE_LEGACY_NO_TS, SHAPE_LEGACY_TS, SHAPE_MODERN, SHAPE_MODERN_NO_TS, SHAPE_MODERN_TS,
        SHAPE_QUIC, SHAPE_VOICE, TCP_PROFILE_NO_TS, TCP_PROFILE_TS, TCP_PROFILE_UNKNOWN,
        is_tcp_context_shape, is_tcp_plan_shape, r2o_link_shape_tcp_base,
        r2o_link_shape_tcp_context, r2o_link_shape_tcp_profile,
    };

    /// Вектор снят с production C `d2k_link_shape_tcp_{profile,base,context}`
    /// (`core/include/d2k_link.h`) harness-вызовом на локальном D2O `a378e23`.
    #[test]
    fn tcp_shape_context_table() {
        let expected: &[(u8, u8, u8, [u8; 4])] = &[
            (0, 0, 0, [0, 0, 0, 0]),
            (1, 0, 1, [1, 8, 11, 8]),
            (2, 0, 2, [2, 9, 12, 9]),
            (3, 0, 3, [3, 3, 3, 3]),
            (4, 0, 4, [4, 4, 4, 4]),
            (5, 0, 5, [5, 5, 5, 5]),
            (6, 0, 6, [6, 10, 13, 10]),
            (7, 0, 7, [7, 7, 7, 7]),
            (8, 1, 1, [8, 8, 8, 8]),
            (9, 1, 2, [9, 9, 9, 9]),
            (10, 1, 6, [10, 10, 10, 10]),
            (11, 2, 1, [11, 11, 11, 11]),
            (12, 2, 2, [12, 12, 12, 12]),
            (13, 2, 6, [13, 13, 13, 13]),
            (14, 0, 14, [14, 14, 14, 14]),
            (15, 0, 15, [15, 15, 15, 15]),
        ];
        for &(shape, profile, base, contexts) in expected {
            assert_eq!(
                r2o_link_shape_tcp_profile(shape),
                profile,
                "profile {shape}"
            );
            assert_eq!(r2o_link_shape_tcp_base(shape), base, "base {shape}");
            for (index, &expected_context) in contexts.iter().enumerate() {
                assert_eq!(
                    r2o_link_shape_tcp_context(shape, index as u8),
                    expected_context,
                    "context {shape}/{index}"
                );
            }
        }
    }

    #[test]
    fn tcp_plan_shape_set_validation() {
        for shape in [
            SHAPE_MODERN,
            SHAPE_LEGACY,
            SHAPE_ECH_TCP,
            SHAPE_HTTP,
            SHAPE_MODERN_NO_TS,
            SHAPE_LEGACY_NO_TS,
            SHAPE_ECH_NO_TS,
            SHAPE_MODERN_TS,
            SHAPE_LEGACY_TS,
            SHAPE_ECH_TS,
        ] {
            assert!(is_tcp_plan_shape(shape), "shape {shape}");
        }
        for shape in [SHAPE_QUIC, SHAPE_GRANDFATHER, SHAPE_VOICE, 14, 15] {
            assert!(!is_tcp_plan_shape(shape), "shape {shape}");
        }
        for shape in [
            SHAPE_MODERN_NO_TS,
            SHAPE_LEGACY_NO_TS,
            SHAPE_ECH_NO_TS,
            SHAPE_MODERN_TS,
            SHAPE_LEGACY_TS,
            SHAPE_ECH_TS,
        ] {
            assert!(is_tcp_context_shape(shape), "context {shape}");
        }
        assert!(!is_tcp_context_shape(SHAPE_MODERN));
        assert_eq!(TCP_PROFILE_UNKNOWN, 0);
        assert_eq!(TCP_PROFILE_NO_TS, 1);
        assert_eq!(TCP_PROFILE_TS, 2);
    }
}

#[cfg(test)]
mod legacy_v22_wire_tests {
    use super::{
        EVENT_LEGACY_CLIENT_TCP, EVENT_LEGACY_EXCHANGE, EVENT_LEGACY_SHAPE, EVENT_LEGACY_SUSPECT,
        EVENT_R2O_TCP_EARLY_RST, EVENT_R2O_TCP_EXCHANGE, EVENT_R2O_TCP_STALL, Frame, KEY_LEN,
        LEGACY_PLANNED_NO, LEGACY_PLANNED_YES, LegacyExchangeEvent, LegacySuspectEvent,
        PROTOCOL_VERSION_V22, R2oTcpEarlyRstEvent, R2oTcpExchangeEvent, R2oTcpStallEvent,
        WireProfile, decode_greeting, decode_legacy_client_tcp, decode_legacy_exchange,
        decode_legacy_shape, decode_legacy_suspect, encode_ack_with_identifiers_profile,
        encode_greeting_profile, read_frame, translate_event_to_v22,
    };
    use std::io::Cursor;

    fn tcp_key() -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        key
    }

    fn client_hello(host: &str) -> Vec<u8> {
        let host = host.as_bytes();
        let mut server_name = Vec::with_capacity(host.len() + 5);
        server_name.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        server_name.push(0);
        server_name.extend_from_slice(&(host.len() as u16).to_be_bytes());
        server_name.extend_from_slice(host);

        let mut extensions = vec![0x00, 0x00];
        extensions.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&server_name);
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[0x42; 32]);
        hello.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);

        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&[
            ((hello.len() >> 16) & 0xff) as u8,
            ((hello.len() >> 8) & 0xff) as u8,
            (hello.len() & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&hello);

        let mut payload = vec![0x16, 0x03, 0x01];
        payload.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        payload.extend_from_slice(&handshake);
        payload
    }

    #[test]
    fn v22_greeting_carries_version_22_and_release_id() {
        let bytes = encode_greeting_profile(WireProfile::V22, "dev", 1500).unwrap();
        let frame = read_frame(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(frame.kind, super::EVENT_PROTOCOL);
        assert_eq!(&frame.body[..KEY_LEN], &{
            let mut zero = [0u8; KEY_LEN];
            zero[0] = 4;
            zero
        });
        assert_eq!(
            u16::from_be_bytes([frame.body[KEY_LEN], frame.body[KEY_LEN + 1]]),
            PROTOCOL_VERSION_V22
        );
        assert_eq!(
            u32::from_be_bytes(frame.body[KEY_LEN + 2..KEY_LEN + 6].try_into().unwrap()),
            1500
        );
        assert_eq!(&frame.body[KEY_LEN + 7..], b"dev");
        let greeting = decode_greeting(&frame).unwrap();
        assert_eq!(greeting.version, 22);
        assert_eq!(greeting.release_id, "dev");
    }

    #[test]
    fn v22_suspect_and_exchange_round_trip_with_c_layout() {
        let key = tcp_key();
        let suspect = LegacySuspectEvent {
            key,
            code: 1,
            ttl: 63,
            reference_ttl: 64,
            traffic_class: 0x88,
            ip_id: 0x1234,
            planned: LEGACY_PLANNED_YES,
            client_shape: 0,
            num: 7,
        };
        let body = suspect.event_body().unwrap();
        assert_eq!(body.len(), KEY_LEN + 10);
        assert_eq!(body[KEY_LEN], 1);
        assert_eq!(&body[KEY_LEN + 4..KEY_LEN + 6], &[0x12, 0x34]);
        let frame = Frame {
            kind: EVENT_LEGACY_SUSPECT,
            body,
        };
        assert_eq!(decode_legacy_suspect(&frame), Ok(suspect));

        let exchange = LegacyExchangeEvent {
            key,
            first_record_type: 22,
            seen_types: 0b1001,
            num: 1234,
            server_hello: true,
            planned: LEGACY_PLANNED_NO,
        };
        let body = exchange.event_body().unwrap();
        assert_eq!(body.len(), KEY_LEN + 8);
        assert_eq!(&body[KEY_LEN..KEY_LEN + 2], &[22, 0b1001]);
        let frame = Frame {
            kind: EVENT_LEGACY_EXCHANGE,
            body,
        };
        assert_eq!(decode_legacy_exchange(&frame), Ok(exchange));
    }

    #[test]
    fn translates_r2o_tcp_stall_and_exchange_to_v22() {
        let key = tcp_key();
        let stall = R2oTcpStallEvent {
            key,
            client_is_low: true,
            elapsed_ms: 4200,
            estimated_packets: 700,
            planned: true,
            server_hello: true,
        };
        let frames = translate_event_to_v22(EVENT_R2O_TCP_STALL, &stall.event_body().unwrap());
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, EVENT_LEGACY_SUSPECT);
        let decoded = decode_legacy_suspect(&Frame {
            kind: frames[0].0,
            body: frames[0].1.clone(),
        })
        .unwrap();
        assert_eq!(decoded.code, 8);
        assert_eq!(decoded.num, 700);
        assert_eq!(decoded.planned, LEGACY_PLANNED_YES);

        let exchange = R2oTcpExchangeEvent {
            key,
            first_record_type: 22,
            bytes_after_client_hello: 900,
            record_types: 0b1010,
            server_hello: true,
            planned: false,
        };
        let frames =
            translate_event_to_v22(EVENT_R2O_TCP_EXCHANGE, &exchange.event_body().unwrap());
        assert_eq!(frames.len(), 1);
        let decoded = decode_legacy_exchange(&Frame {
            kind: frames[0].0,
            body: frames[0].1.clone(),
        })
        .unwrap();
        assert_eq!(decoded.first_record_type, 22);
        assert_eq!(decoded.seen_types, 0b1010);
        assert_eq!(decoded.num, 900);
        assert!(decoded.server_hello);
        assert_eq!(decoded.planned, LEGACY_PLANNED_NO);
    }

    #[test]
    fn translates_r2o_early_rst_details_and_shape_pair() {
        let key = tcp_key();
        let rst = R2oTcpEarlyRstEvent {
            key,
            client_is_low: true,
            planned: true,
            ttl: 63,
            reference_ttl: 64,
            traffic_class: 0x88,
            ip_id: 0x4321,
        };
        let frames = translate_event_to_v22(EVENT_R2O_TCP_EARLY_RST, &rst.event_body().unwrap());
        let decoded = decode_legacy_suspect(&Frame {
            kind: frames[0].0,
            body: frames[0].1.clone(),
        })
        .unwrap();
        assert_eq!(decoded.code, 1);
        assert_eq!(decoded.ttl, 63);
        assert_eq!(decoded.ip_id, 0x4321);

        // SHAPE v22 — только ключ и сырой ClientHello; CLIENT_TCP идёт первым.
        let hello = client_hello("example.com");
        let event = super::ClientShapeEvent {
            key,
            host: b"example.com".to_vec(),
            shape: super::SHAPE_MODERN,
            client_hello: hello.clone(),
            tcp_has_timestamp: Some(true),
            tcp_client_is_low: None,
        };
        let frames =
            translate_event_to_v22(super::EVENT_CLIENT_SHAPE, &event.event_body().unwrap());
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].0, EVENT_LEGACY_CLIENT_TCP);
        assert_eq!(frames[1].0, EVENT_LEGACY_SHAPE);
        assert_eq!(
            decode_legacy_client_tcp(&Frame {
                kind: frames[0].0,
                body: frames[0].1.clone(),
            })
            .unwrap()
            .options,
            Vec::<u8>::new()
        );
        let shape = decode_legacy_shape(&Frame {
            kind: frames[1].0,
            body: frames[1].1.clone(),
        })
        .unwrap();
        assert_eq!(shape.client_hello, hello);

        let ack = encode_ack_with_identifiers_profile(
            WireProfile::V22,
            super::COMMAND_SET_NAME_BOUND,
            true,
            0,
            Some([0x22; 16]),
            None,
            Some(super::BindingContext {
                generation: 1,
                kind: 1,
                family: 4,
                shape: super::SHAPE_HTTP,
                temporary: false,
                epoch: [1; 16],
            }),
        );
        assert!(ack.is_ok());
    }
}

#[cfg(test)]
mod binding_layout_tests {
    use super::{AppliedEvent, BindingContext, KEY_LEN};

    #[test]
    fn binding_write_matches_c_layout() {
        // Generation BE u64, kind/family/shape/
        // temporary, 16-байтная epoch. Событие кладёт те же 28 байт в хвост.
        let mut key = [0u8; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 20]);
        key[33..35].copy_from_slice(&41_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        let event = AppliedEvent {
            key,
            plan_id: [0x11; 16],
            trial_id: [0x22; 16],
            execution_id: 0x0102_0304_0506_0708,
            binding: BindingContext {
                generation: 0x1112_1314_1516_1718,
                kind: 2,
                family: 4,
                shape: 3,
                temporary: true,
                epoch: [0x33; 16],
            },
        };
        let body = event.event_body().expect("валидное событие");
        assert_eq!(body.len(), KEY_LEN + 16 + 16 + 36);
        let tail = &body[body.len() - 28..];
        assert_eq!(&tail[..8], &0x1112_1314_1516_1718_u64.to_be_bytes());
        assert_eq!(&tail[8..12], &[2, 4, 3, 1]);
        assert_eq!(&tail[12..], &[0x33; 16]);
    }
}

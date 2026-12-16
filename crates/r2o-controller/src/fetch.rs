//! Прямая HTTPS-проверка с измерением полноты HTTP-ответа.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::http_search::repeatable_path;
use r2o_core::http_response::HttpResponseParser;
use rustls::pki_types::ServerName;
use rustls::{ProtocolVersion, RootCertStore, StreamOwned};

const SO_MARK: libc::c_int = 36;
pub const R2O_VERIFY_STEP_TIMEOUT: Duration = Duration::from_secs(5);
const R2O_DISCOVERY_EXCHANGE_DEADLINE: &str = "истёк общий срок сетевой проверки Discovery";

#[derive(Clone, Copy)]
pub struct R2oFetchPhaseBudget {
    pub timeout: Duration,
    pub deadline: Option<Instant>,
    pub rtc_transport: R2oRtcProbe,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum R2oRtcProbe {
    #[default]
    Disabled,
    Plain,
    EchGrease,
}

impl From<Duration> for R2oFetchPhaseBudget {
    fn from(timeout: Duration) -> Self {
        Self {
            timeout,
            deadline: None,
            rtc_transport: R2oRtcProbe::Disabled,
        }
    }
}

impl R2oFetchPhaseBudget {
    fn phase_end(self, started: Instant) -> Option<Instant> {
        let end = started.checked_add(self.timeout)?;
        Some(self.deadline.map_or(end, |deadline| deadline.min(end)))
    }
}

const R2O_VOLUME_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const R2O_VOLUME_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const R2O_VOLUME_TX_STEPS: usize = 10;
const R2O_VOLUME_TX_CHUNK_BYTES: usize = 4000;
pub const R2O_ECH_PEER_REJECTED: &str =
    "ECH не принят сервером: публичное имя не подтверждает origin";
const R2O_VOLUME_TX_INITIAL_READ: Duration = Duration::from_secs(12);
const R2O_VOLUME_TX_READ_MIN: Duration = Duration::from_millis(1500);
const R2O_VOLUME_TX_READ_MAX: Duration = Duration::from_secs(12);
const R2O_VOLUME_TX_CHUNK_GAP: Duration = Duration::from_millis(50);
pub const R2O_VOLUME_RX_TIMEOUT: Duration = Duration::from_secs(6);
pub const R2O_VOLUME_RX_PROBE_GAP: Duration = Duration::from_millis(500);
/// D2O diagnostic site `tcp.tls_rx_buffer`; учитывает реальный Vec ответа.
const R2O_DIAG_TCP_TLS_RX_BUFFER: usize = 3;

struct R2oRxBufferTracking {
    bytes: usize,
    tracked: bool,
}

impl R2oRxBufferTracking {
    fn new(bytes: usize) -> Self {
        Self {
            bytes,
            tracked: crate::diagnostics::memory_acquire(R2O_DIAG_TCP_TLS_RX_BUFFER, bytes),
        }
    }
}

impl Drop for R2oRxBufferTracking {
    fn drop(&mut self) {
        if self.tracked {
            crate::diagnostics::memory_release(R2O_DIAG_TCP_TLS_RX_BUFFER, self.bytes, true);
        }
    }
}

/// Дождаться ClientHello TCP с заданным именем и вернуть длину его TLS-записи.
pub fn r2o_fetch_snapshot_wire_len(
    name: &str,
    control_path: &Path,
    r2o_wait: Duration,
) -> Result<usize, String> {
    let r2o_host = crate::domain::normalize(name)
        .map_err(|error| format!("имя для снимка ClientHello недопустимо: {error}"))?;
    let r2o_path = r2o_core::control::r2o_snapshot_socket_path(control_path);
    let mut r2o_stream = UnixStream::connect(&r2o_path).map_err(|error| {
        format!(
            "не удалось подключиться к каналу снимка {}: {error}",
            r2o_path.display()
        )
    })?;
    let r2o_deadline = Instant::now()
        .checked_add(r2o_wait)
        .ok_or_else(|| "срок ожидания снимка слишком велик".to_owned())?;
    let r2o_greeting = loop {
        let r2o_remaining = r2o_deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| format!("не дождались приветствия браузера к {name}"))?;
        r2o_stream
            .set_read_timeout(Some(r2o_remaining))
            .map_err(|error| format!("не удалось настроить ожидание снимка: {error}"))?;
        let r2o_frame = r2o_core::control::read_frame(&mut r2o_stream).map_err(|error| {
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                format!("не дождались приветствия датапата для {name}")
            } else {
                format!("связь с каналом снимка прервана: {error}")
            }
        })?;
        if r2o_frame.kind == r2o_core::control::EVENT_PROTOCOL {
            break r2o_core::control::decode_greeting(&r2o_frame)
                .map_err(|error| format!("приветствие канала снимка: {error}"))?;
        }
        return Err("канал снимка не прислал приветствие датапата первым".into());
    };
    if r2o_greeting.version != r2o_core::control::PROTOCOL_VERSION
        || r2o_greeting.release_id != r2o_core::control::RELEASE_ID
    {
        return Err(format!(
            "несовместимый r2o-datapath: wire={}, release={}, нужен wire={}, release={}",
            r2o_greeting.version,
            r2o_greeting.release_id,
            r2o_core::control::PROTOCOL_VERSION,
            r2o_core::control::RELEASE_ID
        ));
    }

    eprintln!(
        "жду приветствие браузера к {name} (до {} мс): откройте сайт",
        r2o_wait.as_millis()
    );
    loop {
        let r2o_remaining = r2o_deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| format!("не дождались приветствия браузера к {name}"))?;
        r2o_stream
            .set_read_timeout(Some(r2o_remaining))
            .map_err(|error| format!("не удалось настроить ожидание снимка: {error}"))?;
        let r2o_frame = r2o_core::control::read_frame(&mut r2o_stream).map_err(|error| {
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                format!("не дождались приветствия браузера к {name}")
            } else {
                format!("связь с каналом снимка прервана: {error}")
            }
        })?;
        if r2o_frame.kind != r2o_core::control::EVENT_HELLO {
            continue;
        }
        let r2o_hello = r2o_core::control::decode_hello(&r2o_frame)
            .map_err(|error| format!("событие снимка ClientHello: {error}"))?;
        if r2o_hello.key[37] != 6
            || r2o_hello
                .host
                .as_deref()
                .is_none_or(|host| !host.eq_ignore_ascii_case(r2o_host.as_bytes()))
        {
            continue;
        }
        let Some(r2o_wire_len) = r2o_hello.r2o_wire_len else {
            continue;
        };
        eprintln!("снято приветствие браузера: {r2o_wire_len} байт");
        return Ok(r2o_wire_len);
    }
}

/// Параметры одного GET через TLS.
#[derive(Clone, Debug)]
pub struct FetchOptions {
    pub name: String,
    pub ip: Option<IpAddr>,
    pub port: u16,
    pub path: String,
    pub deadline: Duration,
    pub tls12: bool,
    pub wire_len: Option<usize>,
    pub mark: Option<u32>,
}

fn effective_mark(mark: Option<u32>) -> Option<u32> {
    mark.filter(|mark| *mark != 0)
}

impl FetchOptions {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.bytes().any(|byte| {
                byte.is_ascii_control() || matches!(byte, b' ' | b'/' | b'\\' | b'@' | b'[' | b']')
            })
            || ServerName::try_from(self.name.clone()).is_err()
        {
            return Err("имя цели недопустимо для SNI и заголовка Host".into());
        }
        if self.port == 0 {
            return Err("порт должен быть в диапазоне 1–65535".into());
        }
        let path_ok = if r2o_fetch_doh_query().is_some() {
            // C `d2k_verify_doh_on` разрешает query в request target; запрещены
            // только управляющие символы, кавычка и обратный слэш.
            let bytes = self.path.as_bytes();
            !bytes.is_empty()
                && bytes[0] == b'/'
                && bytes.iter().all(|byte| {
                    *byte > 32 && *byte != 127 && !matches!(*byte, b'\\' | b'"' | b'\r' | b'\n')
                })
        } else {
            repeatable_path(self.path.as_bytes())
                || crate::r2o_resource::r2o_resource_path_ok(&self.path)
        };
        if !path_ok {
            return Err(
                "путь должен быть безопасным абсолютным путём без фрагмента; параметры допустимы только для версии CSS".into(),
            );
        }
        if self.deadline.is_zero() {
            return Err("срок ожидания должен быть больше нуля".into());
        }
        if self
            .wire_len
            .is_some_and(|length| length == 0 || length > 4096)
        {
            return Err("длина ClientHello должна быть от 1 до 4096 байт".into());
        }
        Ok(())
    }
}

/// Результат TLS-рукопожатия и чтения одного HTTP-ответа.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchResult {
    pub address: SocketAddr,
    pub local_port: u16,
    pub tls: Option<&'static str>,
    pub peer_name_ok: Option<bool>,
    pub ech_accepted: Option<bool>,
    pub status: u16,
    pub http_outcome: R2oFetchHttpOutcome,
    pub cloudflare_challenge: bool,
    pub body_bytes: u64,
    pub body_expected: Option<u64>,
    pub body_has_length: bool,
    pub location: String,
    pub chunked: bool,
    pub gzip: bool,
    pub complete: bool,
    pub application_verified: bool,
    pub rtc_transport: R2oRtcTransport,
    pub handshake_verified: bool,
    /// Сервер закроет соединение после ответа
    /// (HTTP/1.0, `Connection: close` или EOF). `verify_confirm` использует
    /// этот признак в гейте объёмной лестницы: без закрытия соединения
    /// непроверенный бюджет не считается обрывом.
    pub connection_close: bool,
    pub dns_probe: Option<DnsTcpProtocol>,
    /// DNS-ответ соответствует отправленному запросу.
    pub dns_reply: bool,
    pub elapsed: Duration,
    pub reason: Option<String>,
    pub r2o_volume_observation: crate::r2o_volume::R2oVolumeObservation,
    /// C `budget_say`: заметка об исходе проверки бюджета пакетов.
    pub budget_note: Option<String>,
    pub r2o_resources: Vec<crate::r2o_resource::R2oResourceHint>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum R2oRtcTransport {
    #[default]
    NotMeasured,
    Inconclusive,
    FirstPongTimeout,
    SecondPongTimeout,
    TwoPongs,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsTcpProtocol {
    Doh,
    Dot,
}

impl FetchResult {
    /// Only the TLS-only and ClientHello replay probes may finish at this level.
    /// An HTTP status or body belongs to the application verifier.
    pub fn verified_tls_only(&self) -> bool {
        self.handshake_verified
            && self.dns_probe.is_none()
            && self.status == 0
            && self.body_bytes == 0
            && self.body_expected.is_none()
            && !self.chunked
            && !self.body_has_length
            && self.r2o_volume_observation.status == 0
            && !self.r2o_volume_observation.local_limit
    }

    pub fn verified_dns_reply(&self) -> bool {
        self.dns_probe.is_some()
            && self.tls.is_some()
            && self.peer_name_ok == Some(true)
            && self.complete
            && self.dns_reply
    }
}

/// Поля одного разобранного HTTP-ответа.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oHttpReadResponse {
    pub status: u16,
    pub body_bytes: u64,
    pub complete: bool,
    pub location: String,
    pub reply: R2oFetchHttpOutcome,
    pub reply_evidence: String,
    pub local_limit: bool,
    pub connection_close: bool,
}

/// Уровень C `d2k_ver_level`, который выставляет `request_page_budget`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum R2oRequestPageLevel {
    #[default]
    NotMeasured = 0,
    Transport = 1,
    Handshake = 2,
    Application = 3,
    Challenge = 4,
    BlockPage = 5,
    Denied = 6,
    /// Полный 4xx/5xx: протокол ответил, но это не подтверждение
    /// прикладного обмена и не повод повторять бюджет пакетов.
    ProtocolResponse = 7,
}

/// Уже разобранный ответ/IO-исход одного шага `request_page_budget`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oRequestPageResponse {
    pub status: u16,
    pub body_bytes: u64,
    pub body_expected: u64,
    pub complete: bool,
    pub framing_valid: bool,
    pub range_expected: Option<u64>,
    pub css_content_type: bool,
    pub cloudflare_challenge: bool,
    pub location: String,
    pub outcome: R2oFetchHttpOutcome,
    pub evidence: String,
    pub connection_close: bool,
    pub local_limit: bool,
    /// Текст ошибки чтения, который C передаёт в `read_status_rd`.
    pub read_error: String,
}

/// Результат одного шага C `request_page_budget`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oRequestPageBudgetOutcome {
    pub level: R2oRequestPageLevel,
    pub status: u16,
    pub complete: bool,
    pub budget: crate::r2o_volume::R2oVolumePacketBudget,
    pub location: String,
    pub reason: String,
}

/// `Follow` — same-origin redirect, который C проходит следующим запросом.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum R2oRequestPageDecision {
    Follow(String),
    Final(R2oRequestPageBudgetOutcome),
}

/// Вход чистого `request_page_budget`: ответ, путь и уже полученный
/// бюджетный исход. `initial_path == None` — корневой verifier-зонд C
/// (`initial_path == NULL`), `Some` — явный ресурсный путь.
#[derive(Clone, Debug)]
pub struct R2oRequestPageBudgetState<'a> {
    pub host: &'a str,
    pub initial_path: Option<&'a str>,
    pub requested_range: bool,
    pub redirects: u32,
    pub tls12: bool,
    pub response: &'a R2oRequestPageResponse,
    pub budget: Option<&'a crate::r2o_volume::R2oPacketBudgetOutcome>,
    pub write_error: Option<&'a str>,
}

fn r2o_request_page_reason_arg(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn r2o_request_page_budget_value(
    state: &R2oRequestPageBudgetState<'_>,
    level: R2oRequestPageLevel,
    complete: bool,
) -> crate::r2o_volume::R2oVolumePacketBudget {
    if level == R2oRequestPageLevel::Application && complete {
        state.budget.map_or(
            crate::r2o_volume::R2oVolumePacketBudget::NotMeasured,
            |budget| budget.budget,
        )
    } else {
        crate::r2o_volume::R2oVolumePacketBudget::NotMeasured
    }
}

fn r2o_request_page_final(
    state: &R2oRequestPageBudgetState<'_>,
    level: R2oRequestPageLevel,
    reason: String,
) -> R2oRequestPageDecision {
    let response = state.response;
    R2oRequestPageDecision::Final(R2oRequestPageBudgetOutcome {
        level,
        status: response.status,
        complete: response.complete,
        budget: r2o_request_page_budget_value(state, level, response.complete),
        location: response.location.clone(),
        reason,
    })
}

/// C `request_page_budget` без IO: принимает уже разобранный ответ и
/// возвращает ровно те level/status/complete/budget/location/reason, которые
/// C выставил бы после `read_status_rd`/`budget_tcp`.
pub fn r2o_request_page_budget_from_state(
    state: &R2oRequestPageBudgetState<'_>,
) -> R2oRequestPageDecision {
    let response = state.response;
    if let Some(error) = state.write_error {
        return r2o_request_page_final(
            state,
            R2oRequestPageLevel::NotMeasured,
            format!(
                "запрос не ушёл: {}",
                r2o_request_page_reason_arg(error, 150)
            ),
        );
    }
    if response.cloudflare_challenge {
        return r2o_request_page_final(state, R2oRequestPageLevel::Challenge, String::new());
    }
    if response.outcome == R2oFetchHttpOutcome::Blocked {
        return r2o_request_page_final(
            state,
            R2oRequestPageLevel::BlockPage,
            format!("HTTP отказ: {}", response.evidence),
        );
    }
    if response.outcome == R2oFetchHttpOutcome::LegalDenial {
        return r2o_request_page_final(
            state,
            R2oRequestPageLevel::Denied,
            format!("HTTP отказ: {}", response.evidence),
        );
    }
    if (300..400).contains(&response.status) {
        if state.requested_range {
            return r2o_request_page_final(
                state,
                R2oRequestPageLevel::Handshake,
                "перенаправление не подтверждает диапазон исходного ресурса".into(),
            );
        }
        let same_origin = r2o_fetch_same_origin_redirect(&response.location, state.host);
        if response.framing_valid
            && state.redirects < 3
            && let Some(next_path) = same_origin.as_ref()
        {
            let stylesheet = state
                .initial_path
                .is_some_and(crate::r2o_resource::r2o_stylesheet_path_ok);
            let valid_path = if stylesheet {
                crate::r2o_resource::r2o_stylesheet_path_ok(next_path)
            } else {
                crate::r2o_resource::r2o_resource_path_ok(next_path)
            };
            if state.initial_path.is_some() && !valid_path {
                return r2o_request_page_final(
                    state,
                    R2oRequestPageLevel::Handshake,
                    if stylesheet {
                        "stylesheet перенаправлен не на ресурс; не подтверждено".into()
                    } else {
                        "ресурс перенаправлен на неподтверждённый путь".into()
                    },
                );
            }
            return R2oRequestPageDecision::Follow(next_path.clone());
        }
        if state.initial_path.is_none()
            && response.complete
            && same_origin.is_none()
            && r2o_fetch_external_https_redirect(response.status, response.location.as_bytes())
        {
            return r2o_request_page_final(
                state,
                R2oRequestPageLevel::Application,
                format!(
                    "HTTP {}, HTTPS redirect получен полностью ({} байт); цель перехода не проверялась",
                    response.status, response.body_bytes
                ),
            );
        }
        return r2o_request_page_final(
            state,
            R2oRequestPageLevel::Handshake,
            format!(
                "HTTP {} redirect не является подтверждением страницы этой цели",
                response.status
            ),
        );
    }
    if response.status != 0
        && response.framing_valid
        && state
            .initial_path
            .is_some_and(crate::r2o_resource::r2o_stylesheet_path_ok)
        && (!matches!(response.status, 200 | 206) || !response.css_content_type)
    {
        return r2o_request_page_final(
            state,
            if response.status >= 400 && response.complete {
                R2oRequestPageLevel::ProtocolResponse
            } else {
                R2oRequestPageLevel::Handshake
            },
            format!("HTTP {}: таблица стилей не получена", response.status),
        );
    }
    if response.status >= 400 && response.complete && response.framing_valid {
        return r2o_request_page_final(
            state,
            R2oRequestPageLevel::ProtocolResponse,
            format!(
                "HTTP {}: полный ответ протокола, а не подтверждение прикладного обмена",
                response.status
            ),
        );
    }
    if (200..300).contains(&response.status)
        && response.complete
        && response.framing_valid
        && (!state.requested_range || matches!(response.status, 200 | 206))
        && (response.status != 206 || response.range_expected == Some(response.body_bytes))
    {
        return r2o_request_page_final(
            state,
            R2oRequestPageLevel::Application,
            format!(
                "HTTP {}, тело загружено полностью ({} байт){}",
                response.status,
                response.body_bytes,
                if state.tls12 { " по TLS 1.2" } else { "" }
            ),
        );
    }
    if response.status != 0 {
        return r2o_request_page_final(
            state,
            R2oRequestPageLevel::NotMeasured,
            format!(
                "HTTP {}, тело оборвалось ({}/{} байт): {}",
                response.status,
                response.body_bytes,
                response.body_expected,
                r2o_request_page_reason_arg(&response.read_error, 80)
            ),
        );
    }
    r2o_request_page_final(
        state,
        R2oRequestPageLevel::NotMeasured,
        format!(
            "нет полных заголовков окончательного HTTP-ответа: {}",
            r2o_request_page_reason_arg(&response.read_error, 100)
        ),
    )
}

/// Шаг C `budget_tcp` без IO: порог, keep-alive-закрытие и рост счётчика.
/// Production `r2o_measure_http_packet_budget` использует те же решения.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oBudgetTcpAction {
    Uncountable,
    Passed,
    ConnectionClose,
    NotGrowing,
    Repeat,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oBudgetTcpState {
    pub need: u32,
    pub requests: u32,
    last_packets: Option<u32>,
}

impl R2oBudgetTcpState {
    pub fn r2o_new(budget: u32) -> Self {
        Self {
            need: budget.saturating_mul(2),
            requests: 1,
            last_packets: None,
        }
    }

    pub fn r2o_step(&mut self, packets: Option<u32>, connection_close: bool) -> R2oBudgetTcpAction {
        let Some(packets) = packets else {
            return R2oBudgetTcpAction::Uncountable;
        };
        if packets >= self.need {
            return R2oBudgetTcpAction::Passed;
        }
        if connection_close {
            return R2oBudgetTcpAction::ConnectionClose;
        }
        if self
            .last_packets
            .is_some_and(|previous| packets <= previous)
        {
            return R2oBudgetTcpAction::NotGrowing;
        }
        self.last_packets = Some(packets);
        R2oBudgetTcpAction::Repeat
    }
}

/// Подтвердить только TLS-рукопожатие с ALPN, предложенным исходным клиентом.
/// Этот путь намеренно не отправляет HTTP-запрос для MQTT и прочих протоколов.
pub fn r2o_verify_tls_connected_stream_with_alpn(
    options: &FetchOptions,
    socket: TcpStream,
    alpn_protocols: &[Vec<u8>],
    phase_timeout: Duration,
) -> Result<FetchResult, String> {
    r2o_verify_tls_connected_stream_with_alpn_inner(
        options,
        socket,
        alpn_protocols,
        phase_timeout,
        None,
    )
}

/// Подтвердить TLS по адресу без SNI и без предположения о HTTP. В отличие
/// от диагностического клиента, финальная проба проверяет Finished сервера.
pub fn r2o_verify_tls_address_connected_stream_with_alpn(
    options: &FetchOptions,
    socket: TcpStream,
    alpn_protocols: &[Vec<u8>],
    phase_timeout: Duration,
) -> Result<FetchResult, String> {
    let address = options
        .name
        .parse::<IpAddr>()
        .map_err(|_| "адресная TLS-проба требует IP вместо имени".to_owned())?;
    if options.ip != Some(address)
        || socket
            .peer_addr()
            .map_err(|error| format!("не удалось получить адрес TLS-сервера: {error}"))?
            != SocketAddr::new(address, options.port)
    {
        return Err("сокет адресной TLS-пробы не совпадает с целью".into());
    }
    r2o_verify_tls_connected_stream_with_alpn_inner(
        options,
        socket,
        alpn_protocols,
        phase_timeout,
        Some(address),
    )
}

fn r2o_verify_tls_connected_stream_with_alpn_inner(
    options: &FetchOptions,
    mut socket: TcpStream,
    alpn_protocols: &[Vec<u8>],
    phase_timeout: Duration,
    address_only: Option<IpAddr>,
) -> Result<FetchResult, String> {
    options.validate()?;
    if phase_timeout.is_zero() {
        return Err("срок TLS-рукопожатия должен быть больше нуля".into());
    }
    let started = Instant::now();
    let deadline = started
        .checked_add(phase_timeout)
        .ok_or_else(|| "срок TLS-рукопожатия слишком велик".to_owned())?;
    socket
        .set_nodelay(true)
        .map_err(|error| format!("не удалось настроить TCP-сокет: {error}"))?;
    let mut connection = match address_only {
        Some(address) => crate::r2o_tls::r2o_tls_address_client_connection_with_alpn(
            address,
            options.tls12,
            options.wire_len,
            alpn_protocols,
        ),
        None => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            crate::r2o_tls::r2o_tls_client_connection_with_alpn(
                &options.name,
                options.tls12,
                options.wire_len,
                roots,
                alpn_protocols,
            )
        }
    }?;
    while connection.is_handshaking() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("срок TLS-рукопожатия истёк".into());
        }
        socket
            .set_read_timeout(Some(remaining))
            .and_then(|()| socket.set_write_timeout(Some(remaining)))
            .map_err(|error| format!("не удалось установить срок TLS-сокета: {error}"))?;
        match connection.complete_io(&mut socket) {
            Ok(_) => {}
            // SO_RCVTIMEO на Linux возвращает EAGAIN: это не разрыв
            // рукопожатия, а истёкший квант ожидания. Повторяем до дедлайна.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "TLS-рукопожатие с ALPN клиента не завершилось: {error}"
                    ));
                }
                continue;
            }
            Err(error) => {
                return Err(format!(
                    "TLS-рукопожатие с ALPN клиента не завершилось: {error}"
                ));
            }
        }
    }
    let address = socket
        .peer_addr()
        .map_err(|error| format!("не удалось получить адрес TLS-сервера: {error}"))?;
    let local_port = socket
        .local_addr()
        .map_err(|error| format!("не удалось получить местный порт TLS-сокета: {error}"))?
        .port();
    let tls = match connection.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => Some("1.3"),
        Some(ProtocolVersion::TLSv1_2) => Some("1.2"),
        _ => None,
    };
    let peer_name_ok = address_only
        .is_none()
        .then(|| {
            connection
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .and_then(|certificate| {
                    crate::response::https_certificate_name_matches(
                        certificate.as_ref(),
                        &options.name,
                    )
                })
        })
        .flatten();
    Ok(FetchResult {
        address,
        local_port,
        tls,
        peer_name_ok,
        ech_accepted: None,
        status: 0,
        http_outcome: R2oFetchHttpOutcome::Neutral,
        cloudflare_challenge: false,
        body_bytes: 0,
        body_expected: None,
        body_has_length: false,
        location: String::new(),
        chunked: false,
        gzip: false,
        complete: false,
        application_verified: false,
        rtc_transport: R2oRtcTransport::NotMeasured,
        handshake_verified: true,
        connection_close: false,
        dns_probe: None,
        dns_reply: false,
        elapsed: started.elapsed(),
        reason: Some("TLS-рукопожатие с ALPN клиента завершено; приложение не измерялось".into()),
        r2o_volume_observation: crate::r2o_volume::R2oVolumeObservation::default(),
        budget_note: None,
        r2o_resources: Vec::new(),
    })
}

/// Повторить сохранённый ClientHello и зафиксировать только донорский критерий
/// ServerHello. Приложение и закрытый ключ клиента остаются неизмеренными.
pub fn r2o_verify_tls_replayed_client_hello(
    options: &FetchOptions,
    mut socket: TcpStream,
    client_hello: &[u8],
    phase_timeout: Duration,
) -> Result<FetchResult, String> {
    options.validate()?;
    let started = Instant::now();
    let proof =
        crate::r2o_tls::r2o_tls_replay_client_hello(&mut socket, client_hello, phase_timeout)
            .map_err(|error| format!("не удалось повторить ClientHello: {error}"))?;
    let address = socket
        .peer_addr()
        .map_err(|error| format!("не удалось получить адрес TLS-сервера: {error}"))?;
    let local_port = socket
        .local_addr()
        .map_err(|error| format!("не удалось получить местный порт TLS-сокета: {error}"))?
        .port();
    Ok(FetchResult {
        address,
        local_port,
        tls: None,
        peer_name_ok: None,
        ech_accepted: None,
        status: 0,
        http_outcome: R2oFetchHttpOutcome::Neutral,
        cloudflare_challenge: false,
        body_bytes: 0,
        body_expected: None,
        body_has_length: false,
        location: String::new(),
        chunked: false,
        gzip: false,
        complete: false,
        application_verified: false,
        rtc_transport: R2oRtcTransport::NotMeasured,
        handshake_verified: proof,
        connection_close: false,
        dns_probe: None,
        dns_reply: false,
        elapsed: started.elapsed(),
        reason: Some(if proof {
            "ServerHello получен на повтор ClientHello; приложение не измерялось".into()
        } else {
            "повтор ClientHello не получил ServerHello".into()
        }),
        r2o_volume_observation: crate::r2o_volume::R2oVolumeObservation::default(),
        budget_note: None,
        r2o_resources: Vec::new(),
    })
}

/// Проверяет завершённый HTTP-ответ для прямого RX-результата.
pub fn r2o_fetch_result_is_direct_complete(result: &FetchResult) -> bool {
    (200..300).contains(&result.status)
        && result.complete
        && result.application_verified
        && !result.r2o_volume_observation.resource_mismatch
        && !matches!(
            result.http_outcome,
            R2oFetchHttpOutcome::Blocked | R2oFetchHttpOutcome::LegalDenial
        )
}

/// Проверяет, можно ли сохранить ресурсы ответа как подсказки планировщика.
pub fn r2o_fetch_result_can_remember_resources(result: &FetchResult) -> bool {
    (200..300).contains(&result.status)
        && result.status != 206
        && result.complete
        && !matches!(
            result.http_outcome,
            R2oFetchHttpOutcome::Blocked | R2oFetchHttpOutcome::LegalDenial
        )
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum R2oFetchHttpOutcome {
    #[default]
    Neutral,
    Positive,
    Blocked,
    LegalDenial,
}

/// Ошибка прямого HTTPS-замера с отдельной отметкой локального отказа.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oFetchError {
    pub connect_error: Option<io::ErrorKind>,
    pub message: String,
    pub local_refusal: bool,
}

impl From<String> for R2oFetchError {
    fn from(message: String) -> Self {
        Self {
            connect_error: None,
            message,
            local_refusal: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oFetchEncoding {
    Identity,
    Gzip,
    GzipDeflate,
    IdentityRange(u64),
    GzipRange(u64),
}

impl R2oFetchEncoding {
    pub fn with_range(self, bytes: Option<u64>) -> Self {
        match (self, bytes.filter(|&bytes| bytes > 0)) {
            (Self::Identity, Some(bytes)) => Self::IdentityRange(bytes),
            (Self::Gzip, Some(bytes)) => Self::GzipRange(bytes),
            _ => self,
        }
    }

    pub fn range_bytes(self) -> Option<u64> {
        match self {
            Self::IdentityRange(bytes) | Self::GzipRange(bytes) if bytes > 0 => Some(bytes),
            _ => None,
        }
    }
}

/// Обычный verifier d2o использует gzip, deflate без выбранного пути.
/// В discovery отсутствие пути представлено корнем; явный ресурсный путь
/// проверяется identity, как в `d2k_verify_probe_path_on(..., encoding=0)`.
pub fn r2o_verification_encoding(path: &str) -> R2oFetchEncoding {
    if path == "/" {
        R2oFetchEncoding::GzipDeflate
    } else {
        R2oFetchEncoding::Identity
    }
}

/// Candidate checks after the volume probe use d2o's RX verifier only when
/// the incoming cut was proved. A TX-only cut keeps the ordinary verifier.
pub fn r2o_volume_candidate_encoding(path: &str, rx_cut: bool) -> R2oFetchEncoding {
    if rx_cut {
        R2oFetchEncoding::Identity
    } else {
        r2o_verification_encoding(path)
    }
}

pub fn r2o_layered_rx_candidate_encoding(phase: usize) -> Option<R2oFetchEncoding> {
    match phase {
        0 | 1 => Some(R2oFetchEncoding::Identity),
        2 => Some(R2oFetchEncoding::Gzip),
        _ => None,
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct R2oFetchVolumeRxResult {
    pub first: Option<FetchResult>,
    pub second: Option<FetchResult>,
    pub third: Option<FetchResult>,
    pub gzip: Option<FetchResult>,
    pub evidence: Option<crate::r2o_volume::R2oVolumeRxEvidence>,
    pub short_bytes: Option<u64>,
    pub direct_complete: bool,
    pub rx_unmeasured: bool,
    pub rx_tls_unavailable: bool,
    pub measured_path: Option<String>,
    pub range_bytes: Option<u64>,
    pub retry_path: Option<String>,
    pub failures: Vec<String>,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oFetchVolumeTxVerdict {
    Unreachable,
    Short,
    Cut,
    Passed,
}

impl R2oFetchVolumeTxVerdict {
    pub const fn r2o_label(self) -> &'static str {
        match self {
            Self::Unreachable => "мишень не ответила",
            Self::Short => "объём не набран — вердикта нет",
            Self::Cut => "обрыв по объёму",
            Self::Passed => "объём прошёл",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oFetchVolumeTxResult {
    pub address: SocketAddr,
    pub verdict: R2oFetchVolumeTxVerdict,
    pub at_kb: u32,
    pub elapsed: Duration,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oQuicFetchResult {
    pub address: SocketAddr,
    pub local_port: u16,
    pub elapsed: Duration,
    pub data: crate::r2o_quic_http3::R2oQuicHttp3Result,
}

/// Выполнить один GET через QUIC и HTTP/3.
pub fn r2o_fetch_quic(options: &FetchOptions) -> Result<R2oQuicFetchResult, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_quic_with_roots(options, roots)
}

/// Выполнить QUIC GET с явно заданными корнями доверия.
pub fn r2o_fetch_quic_with_roots(
    options: &FetchOptions,
    roots: RootCertStore,
) -> Result<R2oQuicFetchResult, String> {
    r2o_fetch_quic_with_roots_and_budget(options, roots, 0)
}

/// Выполнить HTTP/3-замер с системными корнями и бюджетом датаграмм.
pub fn r2o_fetch_quic_with_budget(
    options: &FetchOptions,
    budget_packets: u32,
) -> Result<R2oQuicFetchResult, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_quic_with_roots_and_budget(options, roots, budget_packets)
}

/// Выполнить HTTP/3-замер с заданными корнями и бюджетом датаграмм.
pub fn r2o_fetch_quic_with_roots_and_budget(
    options: &FetchOptions,
    roots: RootCertStore,
    budget_packets: u32,
) -> Result<R2oQuicFetchResult, String> {
    options.validate()?;
    if options.tls12 {
        return Err("QUIC использует TLS 1.3 и не поддерживает --tls12".into());
    }
    let started = Instant::now();
    let address = resolve_target(options)?;
    let socket =
        match crate::r2o_quic_http3::r2o_quic_http3_udp_socket_detailed(address, options.mark) {
            Ok(socket) => socket,
            Err(error) if error.local_refusal => {
                return Ok(r2o_quic_fetch_setup_failure(
                    address,
                    started,
                    "метка измерительного сокета не поставилась".into(),
                    true,
                    budget_packets > 0,
                ));
            }
            Err(error) => {
                return Ok(r2o_quic_fetch_setup_failure(
                    address,
                    started,
                    format!(
                        "рукопожатия нет: не удалось подготовить UDP-сокет для {address}: {}",
                        error.source
                    ),
                    false,
                    budget_packets > 0,
                ));
            }
        };
    let local_port = match socket.local_addr() {
        Ok(address) => address.port(),
        Err(error) => {
            return Ok(r2o_quic_fetch_setup_failure(
                address,
                started,
                format!("рукопожатия нет: не удалось получить местный UDP-порт: {error}"),
                false,
                budget_packets > 0,
            ));
        }
    };
    let r2o_socket_monitor = socket.try_clone().ok();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return Ok(r2o_quic_fetch_setup_failure(
                address,
                started,
                format!("рукопожатия нет: не удалось запустить QUIC runtime: {error}"),
                false,
                budget_packets > 0,
            ));
        }
    };
    let mut data = runtime.block_on(crate::r2o_quic_http3::r2o_quic_http3_measure_with_wire_len(
        socket,
        address,
        &options.name,
        &options.path,
        options.deadline,
        roots,
        budget_packets,
        options.wire_len,
    ));
    if !data.handshake_confirmed && data.status == 0 {
        if let Some(monitor) = r2o_socket_monitor {
            if let Ok(Some(error)) = monitor.take_error() {
                data.error = Some(format!(
                    "рукопожатия нет: датаграмма не прочиталась: {error}"
                ));
            }
        }
    }
    Ok(R2oQuicFetchResult {
        address,
        local_port,
        elapsed: started.elapsed(),
        data,
    })
}

fn r2o_quic_fetch_setup_failure(
    address: SocketAddr,
    started: Instant,
    reason: String,
    local_refusal: bool,
    budget_required: bool,
) -> R2oQuicFetchResult {
    R2oQuicFetchResult {
        address,
        local_port: 0,
        elapsed: started.elapsed(),
        data: crate::r2o_quic_http3::R2oQuicHttp3Result {
            local_refusal,
            budget_required,
            error: Some(reason),
            ..Default::default()
        },
    }
}

/// Выполнить один HTTPS GET и дождаться конца HTTP-тела либо срока ожидания.
pub fn fetch(options: &FetchOptions) -> Result<FetchResult, String> {
    r2o_fetch_with_encoding(options, R2oFetchEncoding::Identity)
}

/// Выполнить HTTPS GET по уже соединённому TCP-сокету.
///
/// Сокет можно заранее привязать к точному локальному порту для временной
/// сетевой пробы. Адрес соединения сверяется с параметрами запроса.
pub fn r2o_fetch_connected_stream(
    options: &FetchOptions,
    stream: TcpStream,
) -> Result<FetchResult, String> {
    r2o_fetch_connected_stream_with_packet_budget(options, stream, None)
}

/// Выполнить GET по временному плану и проверить keep-alive поток до заданного бюджета TCP-пакетов.
pub fn r2o_fetch_connected_stream_with_packet_budget(
    options: &FetchOptions,
    stream: TcpStream,
    packet_budget: Option<u32>,
) -> Result<FetchResult, String> {
    r2o_fetch_connected_stream_with_packet_budget_and_phase_timeout(
        options,
        stream,
        packet_budget,
        None,
    )
}

/// Выполнить временную пробу с отдельным донорским сроком на TLS и HTTP.
pub fn r2o_fetch_connected_stream_with_packet_budget_and_phase_timeout(
    options: &FetchOptions,
    stream: TcpStream,
    packet_budget: Option<u32>,
    phase_timeout: Option<Duration>,
) -> Result<FetchResult, String> {
    r2o_fetch_connected_stream_with_packet_budget_phase_timeout_and_encoding(
        options,
        stream,
        packet_budget,
        phase_timeout,
        r2o_verification_encoding(&options.path),
    )
}

/// Выполнить HTTPS-проверку по соединённому потоку с указанным режимом
/// кодирования. Нужен для специальных d2o RX-фаз, которые выбирают identity
/// или gzip независимо от стандартного verifier.
pub fn r2o_fetch_connected_stream_with_packet_budget_phase_timeout_and_encoding(
    options: &FetchOptions,
    stream: TcpStream,
    packet_budget: Option<u32>,
    phase_timeout: Option<Duration>,
    encoding: R2oFetchEncoding,
) -> Result<FetchResult, String> {
    r2o_fetch_connected_stream_with_packet_budget_phase_budget_and_encoding(
        options,
        stream,
        packet_budget,
        phase_timeout.map(Into::into),
        encoding,
    )
}

pub fn r2o_fetch_connected_stream_with_packet_budget_phase_budget_and_encoding(
    options: &FetchOptions,
    stream: TcpStream,
    packet_budget: Option<u32>,
    phase_budget: Option<R2oFetchPhaseBudget>,
    encoding: R2oFetchEncoding,
) -> Result<FetchResult, String> {
    options.validate()?;
    if phase_budget.is_some_and(|budget| budget.timeout.is_zero()) {
        return Err("срок шага должен быть больше нуля".into());
    }
    if packet_budget == Some(0) {
        return Err("бюджет TCP-пакетов должен быть больше нуля".into());
    }
    let address = resolve_target(options)?;
    let peer = stream
        .peer_addr()
        .map_err(|error| format!("не удалось проверить адрес HTTPS-зонда: {error}"))?;
    if peer != address {
        return Err(format!(
            "TCP-сокет подключён к {peer}, ожидался HTTPS-адрес {address}"
        ));
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_connected_stream_with_roots_and_encoding(
        options,
        stream,
        address,
        Instant::now(),
        encoding,
        roots,
        None,
        packet_budget,
        phase_budget,
    )
}

/// Laboratory-only trust seam for a controlled QEMU origin. Production runs
/// leave `R2O_LAB_CA_FILE` unset and use only the compiled WebPKI roots.
pub fn r2o_fetch_connected_stream_with_optional_lab_ca(
    options: &FetchOptions,
    stream: TcpStream,
) -> Result<FetchResult, String> {
    options.validate()?;
    let address = resolve_target(options)?;
    let peer = stream
        .peer_addr()
        .map_err(|error| format!("не удалось проверить адрес HTTPS-зонда: {error}"))?;
    if peer != address {
        return Err(format!(
            "TCP-сокет подключён к {peer}, ожидался HTTPS-адрес {address}"
        ));
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = std::env::var_os("R2O_LAB_CA_FILE") {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("лабораторный CA не прочитан: {error}"))?;
        for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
            let Some(end) = block.find("-----END CERTIFICATE-----") else {
                continue;
            };
            let encoded: String = block[..end]
                .chars()
                .filter(|character| !character.is_ascii_whitespace())
                .collect();
            use base64::Engine as _;
            let der = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|error| format!("лабораторный CA повреждён: {error}"))?;
            roots
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|error| format!("лабораторный CA отвергнут: {error}"))?;
        }
    }
    r2o_fetch_connected_stream_with_roots_and_encoding(
        options,
        stream,
        address,
        Instant::now(),
        R2oFetchEncoding::Identity,
        roots,
        None,
        None,
        None,
    )
}

/// Run the same HTTP verifier with a TLS connection that can reproduce the
/// exact measured layout. A preparation error occurs before any TLS write.
pub fn fetch_tcp_order(
    options: &FetchOptions,
    stream: TcpStream,
    wire_len: usize,
    sni_offset: usize,
    encoding: R2oFetchEncoding,
) -> Result<FetchResult, String> {
    options.validate()?;
    let address = resolve_target(options)?;
    if stream.peer_addr().map_err(|error| error.to_string())? != address {
        return Err("HTTPS TCP order: unexpected peer".into());
    }
    let connection =
        crate::r2o_tls::tcp_order_connection(&options.name, options.tls12, wire_len, sni_offset)?;
    r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
        options,
        stream,
        address,
        Instant::now(),
        encoding,
        RootCertStore::empty(),
        None,
        None,
        None,
        Some(connection),
        |socket| r2o_tcp_counters(socket).data_packets,
    )
}

pub const TCP_ORDER_PEER_FAILURE: &str = "HTTPS TCP order: peer exchange failed";

/// Выполнить HTTP GET по ECH и завершиться ошибкой, если сервер его отклонил.
pub fn r2o_fetch_ech_connected_stream(
    options: &FetchOptions,
    stream: TcpStream,
    ech: &rustls::client::EchConfig,
) -> Result<FetchResult, String> {
    r2o_fetch_ech_connected_stream_with_phase_budget(
        options,
        stream,
        ech,
        None,
        R2oFetchEncoding::Identity,
    )
}

/// Выполнить ECH-проверку с отдельным донорским сроком на TLS и HTTP.
pub fn r2o_fetch_ech_connected_stream_with_phase_timeout(
    options: &FetchOptions,
    stream: TcpStream,
    ech: &rustls::client::EchConfig,
    phase_timeout: Duration,
) -> Result<FetchResult, String> {
    r2o_fetch_ech_connected_stream_with_phase_budget(
        options,
        stream,
        ech,
        Some(phase_timeout.into()),
        R2oFetchEncoding::Identity,
    )
}

pub fn r2o_fetch_ech_connected_stream_with_phase_budget(
    options: &FetchOptions,
    stream: TcpStream,
    ech: &rustls::client::EchConfig,
    phase_budget: Option<R2oFetchPhaseBudget>,
    encoding: R2oFetchEncoding,
) -> Result<FetchResult, String> {
    options.validate()?;
    if phase_budget.is_some_and(|budget| budget.timeout.is_zero()) {
        return Err("срок шага должен быть больше нуля".into());
    }
    let address = resolve_target(options)?;
    let peer = stream
        .peer_addr()
        .map_err(|error| format!("не удалось проверить адрес ECH-зонда: {error}"))?;
    if peer != address {
        return Err(format!(
            "TCP-сокет подключён к {peer}, ожидался HTTPS-адрес {address}"
        ));
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_connected_stream_with_roots_and_encoding(
        options,
        stream,
        address,
        Instant::now(),
        encoding,
        roots,
        Some(ech),
        None,
        phase_budget,
    )
}

const R2O_ECH_PROBE_CONFIG_REASON: &str = "нет ECH-конфигурации/origin; опыт не состоялся";
const R2O_ECH_PROBE_PATH_REASON: &str = "недопустимый путь stylesheet-пробы";
const R2O_ECH_PROBE_HOST_REASON: &str = "недопустимый символ в имени HTTP";
const R2O_ECH_PROBE_WITNESS_REASON: &str = "ECH witness/config не совпали; опыт не состоялся";
const R2O_ECH_PROBE_MARK_REASON: &str = "метка измерительного сокета не поставилась";
/// Contact не наследует deadline
/// TLS/HTTP-фазы.
const R2O_ECH_PROBE_CONTACT_TIMEOUT: Duration = Duration::from_secs(5);

/// C `d2k_ver_result` в объёме ECH-пробы. Сокет остаётся открытым до
/// `r2o_ech_probe_close`, как у C (комментарий `d2k_verify_close`).
#[derive(Debug)]
pub struct R2oEchProbeOutcome {
    pub level: i32,
    pub name_ok: i32,
    pub ech_accepted: bool,
    pub status: u16,
    pub body_complete: bool,
    pub body_bytes: u64,
    pub local_port: u16,
    pub reason: String,
    stream: Option<TcpStream>,
    /// C `r.fd`. На ветви «недопустимый символ в имени HTTP» C оставляет
    /// use_fd открытым, но в результате пишет -1; Rust повторяет поле и
    /// хранит сокет до `close`, чтобы не терять владение.
    reported_fd: i32,
}

impl R2oEchProbeOutcome {
    /// Дескриптор в смысле C `r.fd`; -1, если результата-сокета нет.
    pub fn fd(&self) -> i32 {
        self.reported_fd
    }

    /// Фактически удерживаемый дескриптор (для закрытия/диагностики).
    pub fn retained_fd(&self) -> i32 {
        self.stream.as_ref().map_or(-1, TcpStream::as_raw_fd)
    }

    /// Закрыть сокет; C `d2k_verify_close`.
    pub fn close(&mut self) {
        self.stream.take();
        self.reported_fd = -1;
    }
}

fn r2o_ech_probe_outcome(stream: Option<TcpStream>) -> R2oEchProbeOutcome {
    let reported_fd = stream.as_ref().map_or(-1, TcpStream::as_raw_fd);
    R2oEchProbeOutcome {
        level: crate::live::R2O_VER_NOT_MEASURED,
        name_ok: -1,
        ech_accepted: false,
        status: 0,
        body_complete: false,
        body_bytes: 0,
        local_port: 0,
        reason: String::new(),
        stream,
        reported_fd,
    }
}

fn r2o_ech_stream_local_port(stream: &Option<TcpStream>) -> u16 {
    stream
        .as_ref()
        .and_then(|stream| stream.local_addr().ok())
        .map_or(0, |address| address.port())
}

/// C `verify_contact` с `use_fd >= 0` соединяет уже открытый (обычно bound)
/// сокет. Rust ECH-путь принимает и уже соединённый `TcpStream`, поэтому
/// connect выполняется только для несоединённого дескриптора.
fn r2o_ech_connect_existing(
    stream: &TcpStream,
    address: SocketAddr,
    timeout: Duration,
) -> Result<(), String> {
    if stream.peer_addr().is_ok() {
        return Ok(());
    }
    let fd = stream.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let result = (|| {
        let rc = connect_socket(fd, address).map_err(|error| error.to_string())?;
        if rc != 0 {
            let error = io::Error::last_os_error();
            if !matches!(
                error.raw_os_error(),
                Some(libc::EINPROGRESS | libc::EALREADY | libc::EINTR)
            ) {
                return Err(error.to_string());
            }
            let deadline = Instant::now()
                .checked_add(timeout)
                .ok_or_else(|| "слишком долгий срок".to_owned())?;
            let mut descriptor = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("срок подключения истёк".to_owned());
                }
                let milliseconds = remaining.as_millis().min(libc::c_int::MAX as u128);
                let ready =
                    unsafe { libc::poll(&mut descriptor, 1, milliseconds.max(1) as libc::c_int) };
                if ready > 0 {
                    break;
                }
                if ready < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error.to_string());
                    }
                }
            }
            if let Some(error) = stream.take_error().map_err(|error| error.to_string())? {
                return Err(error.to_string());
            }
        }
        Ok(())
    })();
    let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    result
}

/// C `ech_http_denial` + уровни `request_page_budget`: 429 становится
/// CHALLENGE только если ответ ещё не DENIED/BLOCKPAGE.
fn r2o_ech_fetch_level(fetch: &FetchResult, host: &str) -> i32 {
    let base = if fetch.cloudflare_challenge {
        crate::live::R2O_VER_CHALLENGE
    } else if fetch.http_outcome == R2oFetchHttpOutcome::Blocked {
        crate::live::R2O_VER_BLOCKPAGE
    } else if fetch.http_outcome == R2oFetchHttpOutcome::LegalDenial {
        crate::live::R2O_VER_DENIED
    } else if (300..400).contains(&fetch.status) {
        if fetch.complete
            && r2o_fetch_external_https_redirect(fetch.status, fetch.location.as_bytes())
            && r2o_fetch_same_origin_redirect(&fetch.location, host).is_none()
        {
            crate::live::R2O_VER_APPLICATION
        } else {
            crate::live::R2O_VER_HANDSHAKE
        }
    } else if fetch.status != 0 && fetch.complete && !fetch.r2o_volume_observation.resource_mismatch
    {
        crate::live::R2O_VER_APPLICATION
    } else {
        crate::live::R2O_VER_HANDSHAKE
    };
    if fetch.status == 429
        && base != crate::live::R2O_VER_DENIED
        && base != crate::live::R2O_VER_BLOCKPAGE
    {
        crate::live::R2O_VER_CHALLENGE
    } else {
        base
    }
}

fn r2o_ech_probe_reason(fetch: &FetchResult, level: i32) -> String {
    if fetch.status == 429 && level == crate::live::R2O_VER_CHALLENGE {
        return format!(
            "ECH origin ответил HTTP {}; подбор не должен усиливать отказ сервера",
            fetch.status
        );
    }
    fetch.reason.clone().unwrap_or_default()
}

/// Origin + config обязательны, затем
/// `verify_probe13_internal` с ECH и `ech_http_denial`.
///
/// `use_fd=None` — C `use_fd < 0`: сокет создаётся здесь с `mark`.
/// `use_fd=Some` — уже открытый (обычно подтверждённый) сокет; при ошибке
/// контракта он закрывается, как `close(use_fd)` в C.
#[allow(clippy::too_many_arguments)]
pub fn r2o_verify_probe_ech_on(
    use_fd: Option<TcpStream>,
    ip: IpAddr,
    port: u16,
    origin: Option<&str>,
    config: Option<&rustls::client::EchConfig>,
    deadline: Duration,
    wire_len: Option<usize>,
    mark: Option<u32>,
    path: Option<&str>,
) -> R2oEchProbeOutcome {
    let use_fd_present = use_fd.is_some();
    if config.is_none() || origin.is_none_or(str::is_empty) {
        drop(use_fd);
        let mut outcome = r2o_ech_probe_outcome(None);
        outcome.reason = R2O_ECH_PROBE_CONFIG_REASON.into();
        return outcome;
    }
    if let Some(path) = path
        && !crate::r2o_resource::r2o_resource_path_ok(path)
    {
        drop(use_fd);
        let mut outcome = r2o_ech_probe_outcome(None);
        outcome.reason = R2O_ECH_PROBE_PATH_REASON.into();
        return outcome;
    }
    let origin = origin.unwrap_or_default();
    // C `verify_probe13_internal` не закрывает use_fd на этой ветви: сокет
    // ещё не передавался в contact, и вызывающий закрывает его сам.
    if origin.bytes().any(|byte| byte <= 32 || byte == 127) {
        let mut outcome = r2o_ech_probe_outcome(use_fd);
        outcome.reason = R2O_ECH_PROBE_HOST_REASON.into();
        // C `verify_probe13_internal` выходит до contact: local_port остаётся 0,
        // r.fd — -1, а use_fd не закрывается.
        outcome.reported_fd = -1;
        return outcome;
    }
    let config = config.expect("config проверен выше");
    let address = SocketAddr::new(ip, port);
    let deadline = if deadline.is_zero() {
        Duration::from_secs(8)
    } else {
        deadline
    };
    let stream = if use_fd_present {
        let Some(stream) = use_fd else {
            unreachable!("use_fd_present выставлен по Some");
        };
        if let Some(mark) = effective_mark(mark)
            && set_socket_option(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_MARK,
                mark as libc::c_int,
            )
            .is_err()
        {
            drop(stream);
            let mut outcome = r2o_ech_probe_outcome(None);
            outcome.reason = R2O_ECH_PROBE_MARK_REASON.into();
            return outcome;
        }
        if r2o_ech_connect_existing(&stream, address, R2O_ECH_PROBE_CONTACT_TIMEOUT).is_err() {
            drop(stream);
            let mut outcome = r2o_ech_probe_outcome(None);
            outcome.reason = "нет TCP".into();
            return outcome;
        }
        stream
    } else {
        match connect_target(address, mark, R2O_ECH_PROBE_CONTACT_TIMEOUT) {
            Ok(stream) => stream,
            Err(error) => {
                let mut outcome = r2o_ech_probe_outcome(None);
                outcome.reason = if error.local_refusal {
                    R2O_ECH_PROBE_MARK_REASON.into()
                } else {
                    "нет TCP".into()
                };
                return outcome;
            }
        }
    };
    let mut outcome = r2o_ech_probe_outcome(Some(stream));
    outcome.level = crate::live::R2O_VER_TRANSPORT;
    outcome.local_port = r2o_ech_stream_local_port(&outcome.stream);
    let options = FetchOptions {
        name: origin.to_owned(),
        ip: Some(ip),
        port,
        path: path.unwrap_or("/").to_owned(),
        deadline,
        tls12: false,
        wire_len,
        // Метка уже стоит на use_fd; connect_target ставит её только при
        // собственном сокете, как C `verify_contact`.
        mark: if use_fd_present { None } else { mark },
    };
    let stream = outcome
        .stream
        .as_ref()
        .expect("сокет только что создан")
        .try_clone();
    let Ok(stream) = stream else {
        outcome.reason = "нет TCP".into();
        return outcome;
    };
    match r2o_fetch_ech_connected_stream_with_phase_timeout(&options, stream, config, deadline) {
        Ok(fetch) => {
            outcome.level = r2o_ech_fetch_level(&fetch, origin);
            outcome.name_ok = match fetch.peer_name_ok {
                Some(true) => 1,
                Some(false) => 0,
                None => -1,
            };
            outcome.ech_accepted = fetch.ech_accepted == Some(true);
            outcome.status = fetch.status;
            outcome.body_complete = fetch.complete;
            outcome.body_bytes = fetch.body_bytes;
            outcome.local_port = fetch.local_port;
            outcome.reason = r2o_ech_probe_reason(&fetch, outcome.level);
        }
        Err(error) => {
            outcome.level = crate::live::R2O_VER_TRANSPORT;
            outcome.reason = format!("нет TLS: {error}");
        }
    }
    outcome
}

/// C `d2k_verify_probe_ech_origin_on` с уже разрешённой конфигурацией.
/// `use_fd >= 0` не получает dns_mark (`use_fd < 0 ? dns_mark : 0`).
#[allow(clippy::too_many_arguments)]
pub fn r2o_verify_probe_ech_origin_on_with_config(
    use_fd: Option<TcpStream>,
    ip: IpAddr,
    port: u16,
    outer_name: Option<&str>,
    origin: Option<&str>,
    config: Option<&crate::ech::R2oEchConfig>,
    deadline: Duration,
    wire_len: Option<usize>,
    dns_mark: Option<u32>,
    path: Option<&str>,
) -> R2oEchProbeOutcome {
    let use_fd_present = use_fd.is_some();
    let guard_failed = match (outer_name, origin, config) {
        (Some(_), Some(origin), Some(config)) => {
            origin.is_empty() || config.public_name != outer_name.unwrap_or_default()
        }
        _ => true,
    };
    if guard_failed {
        drop(use_fd);
        let mut outcome = r2o_ech_probe_outcome(None);
        outcome.reason = R2O_ECH_PROBE_WITNESS_REASON.into();
        return outcome;
    }
    let config = config.expect("config проверен выше");
    let Ok(ech) = crate::ech::r2o_ech_tls_config(config) else {
        drop(use_fd);
        let mut outcome = r2o_ech_probe_outcome(None);
        outcome.reason = R2O_ECH_PROBE_WITNESS_REASON.into();
        return outcome;
    };
    let mark = if use_fd_present {
        None
    } else {
        effective_mark(dns_mark)
    };
    r2o_verify_probe_ech_on(
        use_fd,
        ip,
        port,
        origin,
        Some(&ech),
        deadline,
        wire_len,
        mark,
        path,
    )
}

/// Bounded HTTPS-RR resolve of origin с
/// `dns_mark`, затем сверка `outer_name == config.public_name`.
#[allow(clippy::too_many_arguments)]
pub fn r2o_verify_probe_ech_origin_on(
    use_fd: Option<TcpStream>,
    ip: IpAddr,
    port: u16,
    outer_name: Option<&str>,
    origin: Option<&str>,
    deadline: Duration,
    wire_len: Option<usize>,
    dns_mark: Option<u32>,
    path: Option<&str>,
) -> R2oEchProbeOutcome {
    let resolved = match (outer_name, origin) {
        (Some(_), Some(origin)) if !origin.is_empty() => {
            crate::ech::resolve_ech_config(origin, effective_mark(dns_mark)).ok()
        }
        _ => None,
    };
    r2o_verify_probe_ech_origin_on_with_config(
        use_fd,
        ip,
        port,
        outer_name,
        origin,
        resolved.as_ref(),
        deadline,
        wire_len,
        dns_mark,
        path,
    )
}

/// Выполнить HTTPS GET с выбранным кодированием тела и собрать сетевые признаки.
pub fn r2o_fetch_with_encoding(
    options: &FetchOptions,
    r2o_encoding: R2oFetchEncoding,
) -> Result<FetchResult, String> {
    r2o_fetch_with_encoding_detailed(options, r2o_encoding).map_err(|error| error.message)
}

pub fn r2o_fetch_with_encoding_detailed(
    options: &FetchOptions,
    r2o_encoding: R2oFetchEncoding,
) -> Result<FetchResult, R2oFetchError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_with_roots_and_encoding_detailed(options, r2o_encoding, roots)
}

/// Проверить двусторонний обмен WebSocket после Hello, сохранив общий срок зонда.
pub fn r2o_fetch_rtc_transport(
    options: &FetchOptions,
    probe: R2oRtcProbe,
) -> Result<FetchResult, String> {
    r2o_fetch_rtc_transport_detailed(options, probe).map_err(|error| error.message)
}

pub fn r2o_fetch_rtc_transport_detailed(
    options: &FetchOptions,
    probe: R2oRtcProbe,
) -> Result<FetchResult, R2oFetchError> {
    let deadline = Instant::now()
        .checked_add(options.deadline)
        .ok_or_else(|| "срок проверки WebSocket слишком велик".to_owned())?;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_with_roots_and_encoding_detailed_with_timeouts(
        options,
        R2oFetchEncoding::Identity,
        roots,
        None,
        Some(R2oFetchPhaseBudget {
            timeout: options.deadline,
            deadline: Some(deadline),
            rtc_transport: probe,
        }),
    )
}

/// Выполнить HTTPS GET и сохранить признак локального отказа SO_MARK для CLI.
pub fn r2o_fetch_detailed(options: &FetchOptions) -> Result<FetchResult, R2oFetchError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_with_roots_and_encoding_detailed(options, R2oFetchEncoding::Identity, roots)
}

#[cfg(test)]
fn r2o_fetch_with_roots_and_encoding(
    options: &FetchOptions,
    r2o_encoding: R2oFetchEncoding,
    roots: RootCertStore,
) -> Result<FetchResult, String> {
    r2o_fetch_with_roots_and_encoding_detailed(options, r2o_encoding, roots)
        .map_err(|error| error.message)
}

fn r2o_fetch_with_roots_and_encoding_detailed(
    options: &FetchOptions,
    r2o_encoding: R2oFetchEncoding,
    roots: RootCertStore,
) -> Result<FetchResult, R2oFetchError> {
    r2o_fetch_with_roots_and_encoding_detailed_with_timeouts(
        options,
        r2o_encoding,
        roots,
        None,
        None,
    )
}

/// Разобрать один HTTP-ответ.
pub fn r2o_http_read_response(reader: &mut impl Read) -> std::io::Result<R2oHttpReadResponse> {
    let mut parser = HttpResponseParser::with_verify_header_capacity(false, 65_536);
    let mut buffer = [0_u8; 16 * 1024];
    let mut raw = Vec::new();
    loop {
        if parser.is_complete() || parser.is_invalid() || parser.is_halted() {
            break;
        }
        match reader.read(&mut buffer) {
            Ok(0) => {
                parser.feed(&[], true);
                break;
            }
            Ok(length) => {
                raw.extend_from_slice(&buffer[..length]);
                parser.feed(&buffer[..length], false);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }

    let headers = parser.headers();
    let body_start = if headers.is_empty() {
        raw.len()
    } else {
        raw.windows(headers.len())
            .rposition(|window| window == headers)
            .map_or(raw.len(), |start| start + headers.len())
    };
    let body_prefix = &raw[body_start.min(raw.len())..raw.len().min(body_start + 4096)];
    let location = header_value(headers, b"location")
        .map(|value| String::from_utf8_lossy(trim_ascii(value)).into_owned())
        .unwrap_or_default();
    let identity =
        r2o_fetch_body_encoding(headers) == crate::r2o_volume::R2oVolumeRxEncoding::Identity;
    let reply = r2o_http_reply_classify(
        parser.status(),
        location.as_bytes(),
        identity,
        body_prefix,
        parser.body_bytes(),
    );
    Ok(R2oHttpReadResponse {
        status: parser.status(),
        body_bytes: parser.body_bytes(),
        complete: parser.is_complete(),
        location,
        reply: reply.outcome,
        reply_evidence: reply.evidence.to_owned(),
        local_limit: r2o_http_local_limit(&parser),
        connection_close: r2o_http_connection_closes(headers),
    })
}

/// Один verify-прогон с донорским фазовым сроком.
pub fn r2o_verify_probe(options: &FetchOptions) -> Result<FetchResult, String> {
    r2o_fetch_with_phase_timeout(options, R2O_VERIFY_STEP_TIMEOUT)
}

fn r2o_verify_probe_with_encoding(
    options: &FetchOptions,
    encoding: R2oFetchEncoding,
) -> Result<FetchResult, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_with_roots_and_encoding_detailed_with_timeouts(
        options,
        encoding,
        roots,
        Some(R2O_VERIFY_STEP_TIMEOUT),
        Some(R2O_VERIFY_STEP_TIMEOUT.into()),
    )
    .map_err(|error| error.message)
}

/// Закрыть fd и обнулить его (−1), идемпотентно.
pub fn r2o_verify_close(fd: &mut i32) {
    if *fd >= 0 {
        // SAFETY: вызывающий передал владение этим fd и просит его закрыть,
        // как C `d2k_verify_close`; после close значение становится -1,
        // поэтому повторный вызов не закрывает чужой дескриптор.
        unsafe {
            libc::close(*fd);
        }
        *fd = -1;
    }
}

/// Encoding 0, TLS-версия из options.
pub fn r2o_verify_probe_identity(options: &FetchOptions) -> Result<FetchResult, String> {
    r2o_verify_probe_with_encoding(options, R2oFetchEncoding::Identity)
}

/// Encoding 1, TLS-версия из options.
pub fn r2o_verify_probe_gzip(options: &FetchOptions) -> Result<FetchResult, String> {
    r2o_verify_probe_with_encoding(options, R2oFetchEncoding::Gzip)
}

/// Encoding 0/1 (enum исключает иное).
pub fn r2o_verify_probe_baseline(
    options: &FetchOptions,
    encoding: R2oFetchEncoding,
) -> Result<FetchResult, String> {
    r2o_verify_probe_with_encoding(options, encoding)
}

/// Проверить сертификат и HTTP-ответ и вернуть реально согласованный TCP-профиль.
#[cfg(target_os = "linux")]
pub fn verify_initial_https(
    options: &FetchOptions,
    shape: u8,
) -> Result<(FetchResult, u8), String> {
    use r2o_core::control;
    use std::os::fd::AsRawFd;

    options.validate()?;
    let address = resolve_target(options)?;
    let started = Instant::now();
    let socket = connect_target(address, options.mark, options.deadline)
        .map_err(|error| error.source.to_string())?;
    const TCPI_OPT_TIMESTAMPS: u8 = 1;
    let timestamps = r2o_tcp_info(socket.as_raw_fd())
        .filter(|(_, len)| *len > std::mem::offset_of!(libc::tcp_info, tcpi_options))
        .map(|(info, _)| info.tcpi_options & TCPI_OPT_TIMESTAMPS != 0);
    let profile = control::tcp_profile_from_has_timestamp(timestamps);
    if profile == control::TCP_PROFILE_UNKNOWN || !control::is_tcp_context_shape(shape) {
        return Err("TCP-профиль прямого соединения неизвестен".into());
    }

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let connection = if control::r2o_link_shape_tcp_base(shape) == control::SHAPE_ECH_TCP {
        crate::r2o_tls::r2o_tls_ech_mode_connection(
            &options.name,
            crate::ech::r2o_ech_grease_mode()?,
            None,
            Some(roots),
            None,
        )?
    } else {
        crate::dns_health::trusted_dns_tls_connection(
            &options.name,
            options.tls12,
            None,
            &[b"http/1.1".to_vec()],
            std::sync::Arc::new(roots),
            None,
        )?
    };
    let result = r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
        options,
        socket,
        address,
        started,
        R2oFetchEncoding::Identity,
        RootCertStore::empty(),
        None,
        None,
        None,
        Some(connection),
        |socket| r2o_tcp_counters(socket).data_packets,
    )?;
    let measured_shape =
        control::r2o_link_shape_tcp_context(control::r2o_link_shape_tcp_base(shape), profile);
    Ok((result, measured_shape))
}

/// Path/mark в options, encoding 0..2.
pub fn r2o_verify_probe_path(
    options: &FetchOptions,
    encoding: R2oFetchEncoding,
) -> Result<FetchResult, String> {
    r2o_verify_probe_with_encoding(options, encoding)
}

/// Выполнить HTTPS GET с отдельным донорским сроком на TCP, TLS и HTTP шаги.
pub fn r2o_fetch_with_phase_timeout(
    options: &FetchOptions,
    phase_timeout: Duration,
) -> Result<FetchResult, String> {
    if phase_timeout.is_zero() {
        return Err("срок шага должен быть больше нуля".into());
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_with_roots_and_encoding_detailed_with_timeouts(
        options,
        r2o_verification_encoding(&options.path),
        roots,
        Some(phase_timeout),
        Some(phase_timeout.into()),
    )
    .map_err(|error| error.message)
}

fn r2o_fetch_with_roots_and_encoding_detailed_with_timeouts(
    options: &FetchOptions,
    r2o_encoding: R2oFetchEncoding,
    roots: RootCertStore,
    connect_timeout: Option<Duration>,
    phase_budget: Option<R2oFetchPhaseBudget>,
) -> Result<FetchResult, R2oFetchError> {
    options.validate()?;
    let address = resolve_target(options)?;
    let started = Instant::now();
    let connect_timeout = connect_timeout.unwrap_or(options.deadline);
    let deadline = started
        .checked_add(connect_timeout)
        .ok_or_else(|| "срок ожидания слишком велик".to_owned())?;
    let socket = connect_target(address, options.mark, remaining(deadline)?).map_err(|error| {
        R2oFetchError {
            connect_error: (!error.local_refusal).then_some(error.source.kind()),
            message: if error.local_refusal {
                "метка измерительного сокета не поставилась".into()
            } else {
                format!("не удалось подключиться к {address}: {}", error.source)
            },
            local_refusal: error.local_refusal,
        }
    })?;
    r2o_fetch_connected_stream_with_roots_and_encoding(
        options,
        socket,
        address,
        started,
        r2o_encoding,
        roots,
        None,
        None,
        phase_budget,
    )
    .map_err(Into::into)
}

fn r2o_fetch_connected_stream_with_roots_and_encoding(
    options: &FetchOptions,
    socket: TcpStream,
    address: SocketAddr,
    started: Instant,
    r2o_encoding: R2oFetchEncoding,
    roots: RootCertStore,
    ech: Option<&rustls::client::EchConfig>,
    packet_budget: Option<u32>,
    phase_budget: Option<R2oFetchPhaseBudget>,
) -> Result<FetchResult, String> {
    r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
        options,
        socket,
        address,
        started,
        r2o_encoding,
        roots,
        ech,
        packet_budget,
        phase_budget,
        None,
        |socket| r2o_tcp_counters(socket).data_packets,
    )
}

fn r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
    options: &FetchOptions,
    socket: TcpStream,
    address: SocketAddr,
    started: Instant,
    r2o_encoding: R2oFetchEncoding,
    roots: RootCertStore,
    ech: Option<&rustls::client::EchConfig>,
    packet_budget: Option<u32>,
    phase_budget: Option<R2oFetchPhaseBudget>,
    order_connection: Option<rustls::ClientConnection>,
    mut packet_counter: impl FnMut(&TcpStream) -> Option<u32>,
) -> Result<FetchResult, String> {
    let deadline = match phase_budget {
        Some(budget) => budget.phase_end(Instant::now()),
        None => started.checked_add(options.deadline),
    }
    .ok_or_else(|| "срок ожидания слишком велик".to_owned())?;
    let application_deadline = || {
        phase_budget
            .map_or(Some(deadline), |budget| budget.phase_end(Instant::now()))
            .ok_or_else(|| "срок HTTP-шага слишком велик".to_owned())
    };
    let overall_deadline = phase_budget.and_then(|budget| budget.deadline);
    let overall_elapsed = || overall_deadline.is_some_and(|end| Instant::now() >= end);
    socket
        .set_nodelay(true)
        .map_err(|error| format!("не удалось настроить TCP-сокет: {error}"))?;

    let dot = r2o_fetch_dot_query();
    let doh = r2o_fetch_doh_query();
    let dot_query = dot.as_ref().map(|query| query.body.as_slice());
    let doh_query = doh.as_ref().map(|query| &query.body);
    let doh_path = doh_query
        .map(|query| query.request_path(&options.path))
        .transpose()?;
    let pin = dot
        .as_ref()
        .map(|query| query.spki_pin)
        .or_else(|| doh.as_ref().map(|query| query.spki_pin))
        .flatten();
    let dns_probe = dot_query.is_some() || doh_query.is_some();
    let tcp_order = order_connection.is_some();
    let (mut connection, socket) = if let Some(query) = doh_query.filter(|_| ech.is_none()) {
        let session = crate::dns_health::connect_doh_tls(
            socket,
            &options.name,
            options.tls12,
            options.wire_len,
            deadline,
            std::sync::Arc::new(roots),
            pin,
        )
        .map_err(|(_, reason)| reason)?;
        match session {
            crate::dns_health::DohTls::Http1(stream) => (stream.conn, stream.sock),
            crate::dns_health::DohTls::Http2(stream) => {
                let exchange = stream.exchange(
                    &options.name,
                    options.port,
                    doh_path.as_deref().unwrap_or(&options.path),
                    query,
                    application_deadline()?,
                );
                let health = exchange.health;
                let local_limit = overall_elapsed();
                let confirmed = health.dns_reply && !local_limit;
                let local_port = health
                    .local_endpoint
                    .ok_or("не удалось получить местный порт DoH-зонда")?
                    .port();
                let status = health.http_status as u16;
                let body_bytes = exchange.body_len as u64;
                let body_expected = exchange.content_length.map(|length| length as u64);
                let negotiated_tls = match exchange.tls {
                    Some("1.3") => Some(0x0304),
                    Some("1.2") => Some(0x0303),
                    _ => None,
                };
                return Ok(FetchResult {
                    address,
                    local_port,
                    tls: exchange.tls,
                    peer_name_ok: Some(true),
                    ech_accepted: None,
                    status,
                    http_outcome: R2oFetchHttpOutcome::Neutral,
                    cloudflare_challenge: false,
                    body_bytes,
                    body_expected,
                    body_has_length: body_expected.is_some(),
                    location: String::new(),
                    chunked: false,
                    gzip: false,
                    complete: confirmed,
                    application_verified: confirmed,
                    rtc_transport: R2oRtcTransport::NotMeasured,
                    handshake_verified: false,
                    connection_close: false,
                    dns_probe: Some(DnsTcpProtocol::Doh),
                    dns_reply: confirmed,
                    elapsed: started.elapsed(),
                    reason: Some(if local_limit {
                        R2O_DISCOVERY_EXCHANGE_DEADLINE.into()
                    } else {
                        health.reason
                    }),
                    r2o_volume_observation: crate::r2o_volume::R2oVolumeObservation {
                        stage: if status == 0 {
                            crate::r2o_volume::R2oVolumeProbeStage::Handshake
                        } else {
                            crate::r2o_volume::R2oVolumeProbeStage::Application
                        },
                        name_valid: negotiated_tls.is_some(),
                        negotiated_tls,
                        status,
                        local_limit,
                        body_complete: confirmed,
                        body_bytes,
                        body_expected: body_expected.unwrap_or(0),
                        body_has_length: body_expected.is_some(),
                        body_framing_valid: health.dns_reply,
                        ..Default::default()
                    },
                    budget_note: None,
                    r2o_resources: Vec::new(),
                });
            }
        }
    } else {
        let connection = if let Some(connection) = order_connection {
            connection
        } else if let Some(ech) = ech {
            crate::r2o_tls::r2o_tls_ech_connection(
                &options.name,
                ech.clone(),
                options.wire_len,
                dns_probe.then_some(roots),
                pin,
            )?
        } else if dot_query.is_some() {
            crate::dns_health::trusted_dns_tls_connection(
                &options.name,
                options.tls12,
                options.wire_len,
                &[b"dot".to_vec()],
                std::sync::Arc::new(roots),
                pin,
            )?
        } else if phase_budget.is_some_and(|budget| budget.rtc_transport == R2oRtcProbe::EchGrease)
        {
            crate::r2o_tls::r2o_tls_ech_mode_connection(
                &options.name,
                crate::ech::r2o_ech_grease_mode()?,
                options.wire_len,
                Some(roots),
                None,
            )?
        } else {
            crate::r2o_tls::r2o_tls_client_connection(
                &options.name,
                options.tls12,
                options.wire_len,
                roots,
            )?
        };
        (connection, socket)
    };
    let mut r2o_socket = R2oTlsTcpStream::new(socket);
    while connection.is_handshaking() {
        set_deadline(&r2o_socket.socket, deadline)?;
        match connection.complete_io(&mut r2o_socket) {
            Ok(_) => {}
            // EAGAIN/TimedOut от SO_RCVTIMEO — не отказ сервера. D2O ждёт
            // полный фазовый таймаут, а не первый истёкший квант.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    if tcp_order {
                        return Err(format!("{TCP_ORDER_PEER_FAILURE}: {error}"));
                    }
                    return Err(format!("TLS-рукопожатие не завершилось: {error}"));
                }
                continue;
            }
            Err(error) => {
                if tcp_order
                    && matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
                    )
                {
                    return Err(format!("{TCP_ORDER_PEER_FAILURE}: {error}"));
                }
                if ech.is_some()
                    && matches!(
                        error
                            .get_ref()
                            .and_then(|error| error.downcast_ref::<rustls::Error>()),
                        Some(rustls::Error::PeerIncompatible(
                            rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(_)
                        ))
                    )
                {
                    return Err(R2O_ECH_PEER_REJECTED.into());
                }
                return Err(format!("TLS-рукопожатие не завершилось: {error}"));
            }
        }
    }
    if ech.is_some() && !crate::r2o_tls::r2o_tls_ech_accepted(Some(connection.ech_status())) {
        // Отвергнутый ECH — ошибка рукопожатия ровно
        // с этим текстом, а не продолжение обычной внешней сессии.
        return Err(R2O_ECH_PEER_REJECTED.into());
    }
    let ech_accepted =
        ech.map(|_| crate::r2o_tls::r2o_tls_ech_accepted(Some(connection.ech_status())));
    r2o_socket.r2o_reset_after_handshake();
    let tls = match connection.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => Some("1.3"),
        Some(ProtocolVersion::TLSv1_2) => Some("1.2"),
        _ => None,
    };
    let peer_name_ok = if dns_probe {
        // Для DNS имя и цепочку уже проверил rustls при рукопожатии.
        Some(true)
    } else {
        connection
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .and_then(|certificate| {
                crate::response::https_certificate_name_matches(certificate.as_ref(), &options.name)
            })
    };

    let mut stream = StreamOwned::new(connection, r2o_socket);
    let local_port = stream
        .sock
        .socket
        .local_addr()
        .map_err(|error| format!("не удалось получить местный порт: {error}"))?
        .port();
    // Не HTTP, а length-prefixed DNS-обмен через
    // уже установленный TLS. DoH идёт ниже обычным fetch с POST.
    if let Some(frame) = dot_query.as_ref() {
        let mut reason = None;
        let mut body_bytes = 0_u64;
        let exchange = (|| -> Result<Vec<u8>, String> {
            set_deadline(&stream.sock.socket, deadline)?;
            stream
                .write_all(frame)
                .and_then(|()| stream.flush())
                .map_err(|error| format!("DoT: отправка: {error}"))?;
            let mut length = [0_u8; 2];
            stream
                .read_exact(&mut length)
                .map_err(|error| format!("DoT: ответ не получен: {error}"))?;
            let length = usize::from(u16::from_be_bytes(length));
            if length == 0 || length > 4096 {
                return Err("DoT: неверная длина DNS-ответа".into());
            }
            let mut body = vec![0_u8; length];
            stream
                .read_exact(&mut body)
                .map_err(|error| format!("DoT: ответ не дочитан: {error}"))?;
            Ok(body)
        })();
        let mut dns_reply = match exchange {
            Ok(body) => {
                body_bytes = body.len() as u64;
                let id = frame
                    .get(2..4)
                    .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
                    .unwrap_or(0);
                if let Some((_, detail)) = crate::dns_health::dns_probe_status(&body, id).failure()
                {
                    reason = Some(format!("DoT: {detail}"));
                    false
                } else {
                    true
                }
            }
            Err(error) => {
                reason = Some(error);
                false
            }
        };
        let local_limit = overall_elapsed();
        if local_limit {
            dns_reply = false;
            reason = Some(R2O_DISCOVERY_EXCHANGE_DEADLINE.into());
        } else if dns_reply {
            reason = Some("DoT: получен корректный DNS-ответ".into());
        } else if reason.is_none() {
            reason = Some("DoT: нет подтверждённого DNS-ответа".into());
        }
        let negotiated_tls = match tls {
            Some("1.3") => Some(0x0304),
            Some("1.2") => Some(0x0303),
            _ => None,
        };
        return Ok(FetchResult {
            address,
            local_port,
            tls,
            peer_name_ok,
            ech_accepted,
            status: 0,
            http_outcome: R2oFetchHttpOutcome::Neutral,
            cloudflare_challenge: false,
            body_bytes,
            body_expected: None,
            body_has_length: false,
            location: String::new(),
            chunked: false,
            gzip: false,
            complete: dns_reply,
            application_verified: dns_reply,
            rtc_transport: R2oRtcTransport::NotMeasured,
            handshake_verified: false,
            connection_close: false,
            dns_probe: Some(DnsTcpProtocol::Dot),
            dns_reply,
            elapsed: started.elapsed(),
            reason,
            r2o_volume_observation: crate::r2o_volume::R2oVolumeObservation {
                stage: crate::r2o_volume::R2oVolumeProbeStage::Handshake,
                name_valid: negotiated_tls.is_some(),
                negotiated_tls,
                local_limit,
                status: 0,
                body_complete: dns_reply,
                body_bytes,
                packet_budget: crate::r2o_volume::R2oVolumePacketBudget::NotApplicable,
                ..Default::default()
            },
            budget_note: None,
            r2o_resources: Vec::new(),
        });
    }

    let mut request_path = doh_path.map_or_else(|| options.path.clone(), |path| path.into_owned());
    let authority = doh_query
        .map(|_| crate::dns_health::doh_authority(&options.name, options.port))
        .transpose()?;
    let root_probe = options.path == "/";
    let mut redirects = 0;
    // DoH-запрос того же потока. Обычный GET его не
    // несёт; запрос ставится вызывающим до `fetch`.
    // D2O различает корневой verifier-зонд (initial_path == NULL) и явный
    // ресурсный путь. В R2O корневой зонд представлен как "/", поэтому
    // Gateway-протокол проверяется для этого же пути.
    let voice_websocket = r2o_is_discord_voice_websocket(&options.name, options.port);
    if !dns_probe
        && root_probe
        && (options.name.eq_ignore_ascii_case("gateway.discord.gg") || voice_websocket)
    {
        let gateway_deadline = application_deadline()?;
        let voice_request;
        let (request, hello_op) = if voice_websocket {
            voice_request = format!(
                "GET /?v=8 HTTP/1.1\r\nHost: {}:{}\r\n\
                 Origin: https://discord.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                options.name, options.port,
            );
            (voice_request.as_bytes(), 8)
        } else {
            (R2O_GATEWAY_REQUEST, 10)
        };
        let r2o_gateway = r2o_gateway_websocket_exchange(
            &mut stream,
            gateway_deadline,
            request,
            hello_op,
            voice_websocket
                && peer_name_ok == Some(true)
                && phase_budget.is_some_and(|budget| budget.rtc_transport != R2oRtcProbe::Disabled),
        );
        let local_limit = overall_elapsed();
        let complete = r2o_gateway.complete && !local_limit;
        let r2o_negotiated_tls = match tls {
            Some("1.3") => Some(0x0304),
            Some("1.2") => Some(0x0303),
            _ => None,
        };
        let r2o_stage = if r2o_gateway.complete {
            crate::r2o_volume::R2oVolumeProbeStage::Application
        } else {
            crate::r2o_volume::R2oVolumeProbeStage::Handshake
        };
        return Ok(FetchResult {
            address,
            local_port,
            tls,
            peer_name_ok,
            ech_accepted,
            status: r2o_gateway.status,
            http_outcome: R2oFetchHttpOutcome::Neutral,
            cloudflare_challenge: false,
            body_bytes: 0,
            body_expected: None,
            body_has_length: false,
            location: String::new(),
            chunked: false,
            gzip: false,
            complete,
            application_verified: complete && (!voice_websocket || peer_name_ok == Some(true)),
            rtc_transport: r2o_gateway.rtc_transport,
            handshake_verified: false,
            connection_close: false,
            dns_probe: None,
            dns_reply: false,
            elapsed: started.elapsed(),
            reason: Some(if local_limit {
                R2O_DISCOVERY_EXCHANGE_DEADLINE.into()
            } else {
                r2o_gateway.reason
            }),
            r2o_volume_observation: crate::r2o_volume::R2oVolumeObservation {
                stage: r2o_stage,
                name_valid: r2o_negotiated_tls.is_some(),
                negotiated_tls: r2o_negotiated_tls,
                status: r2o_gateway.status,
                local_limit,
                body_complete: complete,
                packet_budget: crate::r2o_volume::R2oVolumePacketBudget::NotApplicable,
                ..Default::default()
            },
            budget_note: None,
            r2o_resources: Vec::new(),
        });
    }
    loop {
        let response_deadline = application_deadline()?;
        let request = build_request(
            authority.as_deref().unwrap_or(&options.name),
            &request_path,
            r2o_encoding,
            doh_query,
        );
        let write_result = set_deadline(&stream.sock.socket, response_deadline).and_then(|()| {
            stream
                .write_all(&request)
                .and_then(|()| stream.flush())
                .map_err(|error| format!("не удалось отправить HTTP-запрос: {error}"))
        });
        let mut reason = if overall_elapsed() {
            Some(R2O_DISCOVERY_EXCHANGE_DEADLINE.into())
        } else {
            write_result?;
            None
        };

        let mut parser = HttpResponseParser::with_verify_header_capacity(false, 65_536);
        let _r2o_http_buffer = R2oHttpResponseBufferTracking::new();
        let mut buffer = [0_u8; 16 * 1024];
        let mut r2o_framing_valid = true;
        let mut r2o_local_limit = false;
        let mut r2o_body_expected_at_eof = None;
        let mut r2o_pending_response = Vec::with_capacity(16 * 1024);
        let _r2o_pending_response_tracking =
            R2oRxBufferTracking::new(r2o_pending_response.capacity());
        let mut r2o_pending_overflow = false;
        let mut r2o_resource_tap: Option<crate::r2o_resource::R2oResourceBodyTap> = None;
        let mut r2o_reply_body_tap: Option<crate::r2o_resource::R2oResourceBodyTap> = None;
        let mut r2o_doh_body_tap: Option<crate::r2o_resource::R2oResourceBodyTap> = None;
        while reason.is_none() {
            if parser.is_complete() || parser.is_invalid() || parser.is_halted() {
                break;
            }
            if let Err(error) = set_deadline(&stream.sock.socket, response_deadline) {
                reason = Some(error);
                break;
            }
            match stream.read(&mut buffer) {
                Ok(0) => {
                    r2o_framing_valid &= parser.headers_complete() && !parser.is_invalid();
                    r2o_body_expected_at_eof = parser
                        .fixed_body_remaining()
                        .map(|remaining| parser.body_bytes().saturating_add(remaining));
                    parser.feed(&[], true);
                    if !parser.is_complete() {
                        reason = Some(r2o_body_read_reason(true).into());
                    }
                    break;
                }
                Ok(length) => {
                    let r2o_bytes = &buffer[..length];
                    if parser.headers_complete() {
                        if let Some(tap) = &mut r2o_resource_tap {
                            tap.feed(r2o_bytes);
                        }
                        if let Some(tap) = &mut r2o_reply_body_tap {
                            tap.feed(r2o_bytes);
                        }
                        if let Some(tap) = &mut r2o_doh_body_tap {
                            tap.feed(r2o_bytes);
                        }
                    } else if !r2o_pending_overflow {
                        if r2o_pending_response.len() + length <= 64 * 1024 {
                            r2o_pending_response.extend_from_slice(r2o_bytes);
                        } else {
                            r2o_pending_response.clear();
                            r2o_pending_overflow = true;
                        }
                    }
                    parser.feed(&buffer[..length], false);
                    if parser.headers_complete() && r2o_resource_tap.is_none() {
                        let r2o_headers = parser.headers();
                        if !parser.is_invalid()
                            && !r2o_pending_overflow
                            && r2o_fetch_resource_scan_allowed(parser.status(), r2o_headers)
                            && let Some(r2o_header_start) = r2o_pending_response
                                .windows(r2o_headers.len())
                                .rposition(|window| window == r2o_headers)
                        {
                            let r2o_body_start = r2o_header_start + r2o_headers.len();
                            let mut r2o_tap = crate::r2o_resource::R2oResourceBodyTap::for_document(
                                r2o_fetch_chunked(r2o_headers),
                                &options.name,
                                &request_path,
                            );
                            r2o_tap.feed(&r2o_pending_response[r2o_body_start..]);
                            r2o_resource_tap = Some(r2o_tap);
                        }
                        if !parser.is_invalid()
                            && !r2o_pending_overflow
                            && (400..=599).contains(&parser.status())
                            && r2o_fetch_body_encoding(r2o_headers)
                                == crate::r2o_volume::R2oVolumeRxEncoding::Identity
                            && let Some(r2o_header_start) = r2o_pending_response
                                .windows(r2o_headers.len())
                                .rposition(|window| window == r2o_headers)
                        {
                            let r2o_body_start = r2o_header_start + r2o_headers.len();
                            let mut r2o_tap =
                                crate::r2o_resource::R2oResourceBodyTap::new_body_only(
                                    r2o_fetch_chunked(r2o_headers),
                                );
                            r2o_tap.feed(&r2o_pending_response[r2o_body_start..]);
                            r2o_reply_body_tap = Some(r2o_tap);
                        }
                        if doh_query.is_some()
                            && !parser.is_invalid()
                            && !r2o_pending_overflow
                            && let Some(r2o_header_start) = r2o_pending_response
                                .windows(r2o_headers.len())
                                .rposition(|window| window == r2o_headers)
                        {
                            let r2o_body_start = r2o_header_start + r2o_headers.len();
                            let mut r2o_tap =
                                crate::r2o_resource::R2oResourceBodyTap::new_body_only(
                                    r2o_fetch_chunked(r2o_headers),
                                );
                            r2o_tap.feed(&r2o_pending_response[r2o_body_start..]);
                            r2o_doh_body_tap = Some(r2o_tap);
                        }
                        r2o_pending_response.clear();
                    }
                    if parser.is_invalid() {
                        r2o_framing_valid = false;
                        r2o_local_limit = r2o_http_local_limit(&parser);
                        reason = Some(r2o_http_error_reason(&parser).into());
                        break;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    reason = Some("срок ожидания HTTP-ответа истёк".into());
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    r2o_framing_valid &= parser.headers_complete() && !parser.is_invalid();
                    r2o_body_expected_at_eof = parser
                        .fixed_body_remaining()
                        .map(|remaining| parser.body_bytes().saturating_add(remaining));
                    parser.feed(&[], true);
                    reason = Some(r2o_body_read_reason(false).into());
                    break;
                }
                Err(error) => {
                    reason = Some(format!("ошибка чтения HTTP-ответа: {error}"));
                    break;
                }
            }
        }

        if parser.is_invalid() && reason.is_none() {
            reason = Some("HTTP-ответ содержит неверное обрамление".into());
        }
        let body_expected = r2o_http_body_expected(&parser, r2o_body_expected_at_eof);
        let headers = parser.headers();
        let cloudflare_challenge = r2o_fetch_is_cloudflare_challenge(headers);
        let r2o_body_encoding = r2o_fetch_body_encoding(headers);
        let r2o_body_has_length = header_value(headers, b"content-length").is_some();
        let location = header_value(headers, b"location")
            .map(|value| String::from_utf8_lossy(trim_ascii(value)).into_owned())
            .unwrap_or_default();
        let r2o_body_chunked = header_value(headers, b"transfer-encoding")
            .is_some_and(|value| value.eq_ignore_ascii_case(b"chunked"));
        let chunked = header_value(headers, b"transfer-encoding")
            .is_some_and(|value| value.eq_ignore_ascii_case(b"chunked"));
        let gzip = header_value(headers, b"content-encoding").is_some_and(|value| {
            value
                .split(|byte| *byte == b',')
                .any(|encoding| trim_ascii(encoding).eq_ignore_ascii_case(b"gzip"))
        });
        let location_count = header_values(headers, b"location").count();
        let location_valid = location_count <= 1
            && (location.is_empty() || !location.bytes().any(|byte| byte <= 0x20 || byte == 0x7f));
        r2o_framing_valid &= location_valid;
        let requested_range = r2o_encoding.range_bytes().filter(|_| doh_query.is_none());
        let is_partial_response = parser.status() == 206;
        let range_expected = if is_partial_response {
            requested_range.and_then(|bytes| {
                r2o_fetch_content_range(
                    headers,
                    bytes,
                    body_expected.filter(|_| r2o_body_has_length),
                )
            })
        } else {
            None
        };
        let range_valid = !is_partial_response
            || range_expected.is_some_and(|expected| {
                if parser.is_complete() {
                    parser.body_bytes() == expected
                } else {
                    parser.body_bytes() < expected
                }
            });
        r2o_framing_valid &= range_valid;
        if !range_valid && reason.is_none() {
            reason = Some("HTTP 206 не соответствует запрошенному диапазону".into());
        }
        let body_expected = range_expected.or(body_expected);
        let response_late = overall_elapsed();
        if response_late {
            r2o_local_limit = true;
            reason = Some(R2O_DISCOVERY_EXCHANGE_DEADLINE.into());
        }
        let complete =
            parser.is_complete() && !parser.is_invalid() && r2o_framing_valid && !response_late;
        let http_reply = r2o_http_reply_classify(
            parser.status(),
            location.as_bytes(),
            r2o_body_encoding == crate::r2o_volume::R2oVolumeRxEncoding::Identity,
            r2o_reply_body_tap
                .as_ref()
                .map_or(&[][..], crate::r2o_resource::R2oResourceBodyTap::prefix),
            parser.body_bytes().saturating_add(u64::from(!complete)),
        );
        let http_outcome = http_reply.outcome;
        let mut application_verified = complete
            && (200..400).contains(&parser.status())
            && !cloudflare_challenge
            && !matches!(
                http_outcome,
                R2oFetchHttpOutcome::Blocked | R2oFetchHttpOutcome::LegalDenial
            );
        let is_redirect = (300..400).contains(&parser.status());
        if is_redirect && doh_query.is_some() {
            // Другой цели DoH-зонд не посещает.
            application_verified = false;
            if reason.is_none() {
                reason = Some(format!(
                    "DoH: HTTP {} redirect не подтверждает endpoint",
                    parser.status()
                ));
            }
        }
        let request_page_initial_path = if root_probe {
            None
        } else {
            Some(options.path.as_str())
        };
        let stylesheet_probe = doh_query.is_none()
            && request_page_initial_path.is_some_and(crate::r2o_resource::r2o_stylesheet_path_ok);
        let css_content_type = stylesheet_probe && r2o_fetch_css_content_type(headers);
        let resource_mismatch = !range_valid
            || (requested_range.is_some()
                && parser.headers_complete()
                && !matches!(parser.status(), 200 | 206))
            || (stylesheet_probe
                && parser.headers_complete()
                && (!matches!(parser.status(), 200 | 206) || !css_content_type));
        let mut request_page_response = None;
        if doh_query.is_none() && !response_late {
            // C `request_page_budget`: уже разобранный ответ решает
            // level/complete/reason; IO-повторы бюджета добавляются ниже.
            let read_error = reason.as_deref().map_or_else(String::new, |text| {
                if text == "срок ожидания HTTP-ответа истёк" {
                    "HTTP read timeout".to_owned()
                } else {
                    text.to_owned()
                }
            });
            let page_response = R2oRequestPageResponse {
                status: parser.status(),
                body_bytes: parser.body_bytes(),
                body_expected: body_expected.unwrap_or(0),
                complete,
                framing_valid: r2o_framing_valid,
                range_expected,
                css_content_type,
                cloudflare_challenge,
                location: location.clone(),
                outcome: http_outcome,
                evidence: http_reply.evidence.to_owned(),
                connection_close: r2o_http_connection_closes(headers),
                local_limit: r2o_local_limit,
                read_error,
            };
            let page_state = R2oRequestPageBudgetState {
                host: &options.name,
                initial_path: request_page_initial_path,
                requested_range: requested_range.is_some(),
                redirects,
                tls12: options.tls12,
                response: &page_response,
                budget: None,
                write_error: None,
            };
            match r2o_request_page_budget_from_state(&page_state) {
                R2oRequestPageDecision::Follow(next_path) => {
                    request_path.clone_from(&next_path);
                    redirects += 1;
                    continue;
                }
                R2oRequestPageDecision::Final(outcome) => {
                    application_verified = outcome.level == R2oRequestPageLevel::Application;
                    reason = if outcome.reason.is_empty() {
                        None
                    } else {
                        Some(outcome.reason)
                    };
                    request_page_response = Some(page_response);
                }
            }
        }
        let doh_probe = doh_query.is_some();
        let dns_reply = if let Some(query) = doh_query {
            let mut types = header_values(headers, b"content-type");
            let type_ok = types.next().is_some_and(|value| query.accepts_type(value))
                && types.next().is_none();
            if complete
                && parser.status() == 200
                && type_ok
                && peer_name_ok == Some(true)
                && let Some(tap) = r2o_doh_body_tap
                    .as_ref()
                    .filter(|tap| tap.prefix().len() as u64 == parser.body_bytes())
            {
                if let Some((_, detail)) = query.reply_status(tap.prefix()).failure() {
                    reason = Some(format!("DoH: {detail}"));
                    false
                } else {
                    true
                }
            } else {
                false
            }
        } else {
            false
        };
        if doh_probe {
            if dns_reply {
                reason = Some("DoH: получен корректный DNS-ответ".into());
            } else {
                application_verified = false;
                if reason.is_none() {
                    reason = Some("DoH: нет подтверждённого DNS-ответа".into());
                }
            }
        }
        let r2o_resources = if complete
            && !resource_mismatch
            && r2o_fetch_resource_scan_allowed(parser.status(), headers)
        {
            r2o_resource_tap
                .as_ref()
                .map(|tap| tap.resources().to_vec())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let (r2o_packet_budget, r2o_budget_note) = if let Some(need) = packet_budget {
            // C `request_page_budget` вызывает `budget_tcp` только после
            // успешной/подтверждённой страницы; challenge, BLOCKED/LEGAL_DENIAL
            // и неподтверждённый redirect выходят раньше, оставляя
            // NOT_CHECKED (0), а не NOT_APPLICABLE.
            if complete
                && parser.status() >= 100
                && parser.headers_complete()
                && application_verified
            {
                let outcome = r2o_measure_http_packet_budget(
                    &mut stream,
                    &request,
                    R2oFetchPhaseBudget {
                        timeout: options.deadline,
                        deadline: overall_deadline,
                        rtc_transport: R2oRtcProbe::Disabled,
                    },
                    need,
                    r2o_http_connection_closes(parser.headers()),
                    &mut packet_counter,
                );
                let mut page_budget = outcome.budget;
                if let Some(page_response) = request_page_response.as_ref() {
                    let page_state = R2oRequestPageBudgetState {
                        host: &options.name,
                        initial_path: request_page_initial_path,
                        requested_range: requested_range.is_some(),
                        redirects,
                        tls12: options.tls12,
                        response: page_response,
                        budget: Some(&outcome),
                        write_error: None,
                    };
                    if let R2oRequestPageDecision::Final(page_outcome) =
                        r2o_request_page_budget_from_state(&page_state)
                    {
                        page_budget = page_outcome.budget;
                        if !page_outcome.reason.is_empty() {
                            reason = Some(page_outcome.reason);
                        }
                    }
                }
                if overall_elapsed() {
                    r2o_local_limit = true;
                    reason = Some(R2O_DISCOVERY_EXCHANGE_DEADLINE.into());
                }
                (page_budget, Some(outcome.note))
            } else {
                // C оставляет `r.budget` равным NOT_CHECKED до вызова
                // `budget_tcp`; это ноль, а не NOT_APPLICABLE.
                (crate::r2o_volume::R2oVolumePacketBudget::NotMeasured, None)
            }
        } else {
            (crate::r2o_volume::R2oVolumePacketBudget::NotMeasured, None)
        };
        let r2o_tcp_after = r2o_tcp_counters(&stream.sock.socket);
        let r2o_tls_wire_bytes = stream.sock.r2o_wire_bytes;
        let r2o_data_packets = r2o_tcp_after.data_packets.unwrap_or(0);
        let r2o_negotiated_tls = match tls {
            Some("1.3") => Some(0x0304),
            Some("1.2") => Some(0x0303),
            _ => None,
        };
        let r2o_stage = if parser.status() != 0 || parser.headers_complete() {
            crate::r2o_volume::R2oVolumeProbeStage::Application
        } else {
            crate::r2o_volume::R2oVolumeProbeStage::Handshake
        };
        let r2o_volume_observation = crate::r2o_volume::R2oVolumeObservation {
            stage: r2o_stage,
            name_valid: r2o_negotiated_tls.is_some(),
            negotiated_tls: r2o_negotiated_tls,
            local_limit: r2o_local_limit,
            status: parser.status(),
            body_complete: complete,
            body_encoding: r2o_body_encoding,
            body_framing_valid: parser.headers_complete() && r2o_framing_valid,
            resource_mismatch,
            body_has_length: r2o_body_has_length,
            body_chunked: r2o_body_chunked,
            body_expected: body_expected.unwrap_or(0),
            body_bytes: parser.body_bytes(),
            rx_tls_wire_bytes: r2o_tls_wire_bytes,
            rx_tls_record_missing: stream.sock.r2o_record_missing(),
            data_packets: r2o_data_packets,
            packet_budget: r2o_packet_budget,
            ..Default::default()
        };

        return Ok(FetchResult {
            address,
            local_port,
            tls,
            peer_name_ok,
            ech_accepted,
            status: parser.status(),
            http_outcome,
            cloudflare_challenge,
            body_bytes: parser.body_bytes(),
            body_expected,
            body_has_length: r2o_body_has_length,
            location,
            chunked,
            gzip,
            complete,
            application_verified,
            rtc_transport: R2oRtcTransport::NotMeasured,
            handshake_verified: false,
            connection_close: r2o_http_connection_closes(parser.headers()),
            dns_probe: doh_probe.then_some(DnsTcpProtocol::Doh),
            dns_reply,
            elapsed: started.elapsed(),
            reason,
            r2o_volume_observation,
            budget_note: r2o_budget_note,
            r2o_resources,
        });
    }
}

fn r2o_fetch_resource_scan_allowed(status: u16, headers: &[u8]) -> bool {
    (200..300).contains(&status)
        && status != 206
        && header_value(headers, b"content-type").is_some_and(|value| {
            value
                .split(|byte| *byte == b';')
                .next()
                .is_some_and(|media_type| trim_ascii(media_type).eq_ignore_ascii_case(b"text/html"))
        })
        && r2o_fetch_body_encoding(headers) == crate::r2o_volume::R2oVolumeRxEncoding::Identity
        && !r2o_fetch_is_cloudflare_challenge(headers)
}

fn r2o_fetch_css_content_type(headers: &[u8]) -> bool {
    let mut types = header_values(headers, b"content-type");
    types.next().is_some_and(|value| {
        value
            .split(|byte| *byte == b';')
            .next()
            .is_some_and(|media_type| trim_ascii(media_type).eq_ignore_ascii_case(b"text/css"))
    }) && types.next().is_none()
}

fn r2o_fetch_content_range(
    headers: &[u8],
    requested: u64,
    content_length: Option<u64>,
) -> Option<u64> {
    let mut ranges = header_values(headers, b"content-range");
    let range = ranges.next()?;
    if ranges.next().is_some()
        || header_values(headers, b"content-type").any(|value| {
            value
                .split(|byte| *byte == b';')
                .next()
                .is_some_and(|media_type| {
                    trim_ascii(media_type).eq_ignore_ascii_case(b"multipart/byteranges")
                })
        })
    {
        return None;
    }
    let (unit, range) = std::str::from_utf8(range).ok()?.split_once(' ')?;
    let (positions, total) = range.split_once('/')?;
    let (start, end) = positions.split_once('-')?;
    let decimal = |value: &str| {
        if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
            value.parse::<u64>().ok()
        } else {
            None
        }
    };
    if !unit.eq_ignore_ascii_case("bytes") || decimal(start)? != 0 {
        return None;
    }
    let length = decimal(end)?.checked_add(1)?;
    let total = if total == "*" {
        None
    } else {
        Some(decimal(total)?)
    };
    if length > requested
        || (length != requested && total != Some(length))
        || total.is_some_and(|total| total < length)
        || content_length.is_some_and(|content_length| content_length != length)
    {
        return None;
    }
    Some(length)
}

fn r2o_fetch_is_cloudflare_challenge(headers: &[u8]) -> bool {
    headers.split(|byte| *byte == b'\n').skip(1).any(|line| {
        line.strip_suffix(b"\r")
            .and_then(|line| {
                let colon = line.iter().position(|byte| *byte == b':')?;
                line[..colon]
                    .eq_ignore_ascii_case(b"cf-mitigated")
                    .then_some(trim_ascii(&line[colon + 1..]))
            })
            .is_some_and(|value| value.eq_ignore_ascii_case(b"challenge"))
    })
}

/// C `body_read_reason`: текст причины обрыва тела.
fn r2o_body_read_reason(empty: bool) -> &'static str {
    if empty {
        "сервер закрыл соединение посреди тела"
    } else {
        "ошибка чтения TLS в теле"
    }
}

/// C `body_say`: текст ошибки тела, если парсер его знает.
fn r2o_http_error_reason(parser: &HttpResponseParser) -> &'static str {
    parser
        .body_error()
        .unwrap_or("HTTP-ответ содержит неверное обрамление")
}

/// C `read_status_rd`: размер heap-буфера HTTP-ответа.
const R2O_HTTP_RESPONSE_BUFFER_BYTES: usize = 65_537;

/// C `read_status_rd`: malloc 65537 и diag-учёт `TCP_TLS_RX`.
struct R2oHttpResponseBufferTracking {
    tracked: bool,
}

impl R2oHttpResponseBufferTracking {
    fn new() -> Self {
        Self {
            tracked: crate::diagnostics::memory_acquire(
                crate::diagnostics::MEMORY_SITE_TCP_TLS_RX,
                R2O_HTTP_RESPONSE_BUFFER_BYTES,
            ),
        }
    }
}

impl Drop for R2oHttpResponseBufferTracking {
    fn drop(&mut self) {
        if self.tracked {
            crate::diagnostics::memory_release(
                crate::diagnostics::MEMORY_SITE_TCP_TLS_RX,
                R2O_HTTP_RESPONSE_BUFFER_BYTES,
                true,
            );
        }
    }
}

/// rustls `EchStatus::Accepted` означает проверенный accept_confirmation.
#[cfg(test)]
fn r2o_ech_accepted(status: rustls::client::EchStatus) -> bool {
    crate::r2o_tls::r2o_tls_ech_accepted(Some(status))
}

/// C `read_http_body`: для chunked/close-delimited `body_expected=body_bytes`.
fn r2o_http_body_expected(parser: &HttpResponseParser, at_eof: Option<u64>) -> Option<u64> {
    parser
        .fixed_body_remaining()
        .map(|remaining| parser.body_bytes().saturating_add(remaining))
        .or(at_eof)
        .or_else(|| parser.headers_complete().then_some(parser.body_bytes()))
}

/// C `body_line`: переполнение chunk-строки или заголовков выставляет
/// `local_limit`, а не общий `invalid`.
fn r2o_http_local_limit(parser: &HttpResponseParser) -> bool {
    parser.line_overflow()
        || (!parser.headers_complete()
            && parser.headers().len() >= r2o_core::http_response::MAX_HTTP_RESPONSE_HEADER_BYTES)
}

fn r2o_fetch_chunked(headers: &[u8]) -> bool {
    header_value(headers, b"transfer-encoding")
        .is_some_and(|value| value.eq_ignore_ascii_case(b"chunked"))
}

/// Выполнить отдельную RX-проверку identity/gzip с донорскими повторами.
pub fn r2o_fetch_measure_rx_volume(options: &FetchOptions) -> R2oFetchVolumeRxResult {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_measure_rx_volume_with_roots(options, roots)
}

pub fn r2o_fetch_measure_rx_volume_with_fallback_path(
    options: &FetchOptions,
    fallback_path: Option<&str>,
) -> R2oFetchVolumeRxResult {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_measure_rx_volume_with_fallback_path_and_roots(options, fallback_path, roots)
}

/// Выполнить RX-проверку с донорским сроком на TCP, TLS и HTTP шаги.
pub fn r2o_fetch_measure_rx_volume_with_fallback_path_and_phase_timeout(
    options: &FetchOptions,
    fallback_path: Option<&str>,
    phase_timeout: Duration,
) -> R2oFetchVolumeRxResult {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_measure_rx_volume_with_fallback_path_and_roots_and_timeouts(
        options,
        fallback_path,
        roots,
        Some(phase_timeout),
        Some(phase_timeout),
    )
}

/// Выполнить RX-проверку с отдельными донорскими сроками на TCP и TLS/HTTP.
pub fn r2o_fetch_measure_rx_volume_with_fallback_path_and_timeouts(
    options: &FetchOptions,
    fallback_path: Option<&str>,
    connect_timeout: Duration,
    phase_timeout: Duration,
) -> R2oFetchVolumeRxResult {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_measure_rx_volume_with_fallback_path_and_roots_and_timeouts(
        options,
        fallback_path,
        roots,
        Some(connect_timeout),
        Some(phase_timeout),
    )
}

fn r2o_fetch_rx_probe(
    options: &FetchOptions,
    encoding: R2oFetchEncoding,
    roots: RootCertStore,
    connect_timeout: Option<Duration>,
    phase_timeout: Option<Duration>,
) -> Result<FetchResult, String> {
    let first = r2o_fetch_with_roots_and_encoding_with_timeouts(
        options,
        encoding,
        roots.clone(),
        connect_timeout,
        phase_timeout,
    )?;
    if !r2o_fetch_rx_probe_needs_repeat(&first) {
        return Ok(first);
    }

    drop(first);
    std::thread::sleep(R2O_VOLUME_RX_PROBE_GAP);
    r2o_fetch_with_roots_and_encoding_with_timeouts(
        options,
        encoding,
        roots,
        connect_timeout,
        phase_timeout,
    )
}

fn r2o_fetch_with_roots_and_encoding_with_timeouts(
    options: &FetchOptions,
    encoding: R2oFetchEncoding,
    roots: RootCertStore,
    connect_timeout: Option<Duration>,
    phase_timeout: Option<Duration>,
) -> Result<FetchResult, String> {
    r2o_fetch_with_roots_and_encoding_detailed_with_timeouts(
        options,
        encoding,
        roots,
        connect_timeout,
        phase_timeout.map(Into::into),
    )
    .map_err(|error| error.message)
}

fn r2o_fetch_rx_probe_needs_repeat(result: &FetchResult) -> bool {
    let observation = &result.r2o_volume_observation;
    let early_success = (200..300).contains(&result.status)
        && !result.complete
        && result.body_bytes < crate::r2o_volume::R2O_VOLUME_MIN_BYTES;
    (result.status == 0 || early_success)
        // C `rx_probe`: при status==0 повторяем только если TLS-рукопожатие
        // дошло до уровня HANDSHAKE. `application_verified` здесь не годится:
        // ранний неполный ответ ещё не application, но рукопожатие уже было.
        && (result.status != 0 || result.handshake_verified)
        && observation.name_valid
        && !observation.resource_mismatch
        && matches!(observation.negotiated_tls, Some(0x0303 | 0x0304))
        && !observation.local_limit
        && !crate::r2o_volume::r2o_volume_rx_partial(observation)
}

fn r2o_fetch_rx_probe_is_unmeasured(result: &FetchResult) -> bool {
    r2o_fetch_rx_probe_needs_repeat(result)
}

fn r2o_fetch_measure_rx_volume_with_fallback_path_and_roots(
    options: &FetchOptions,
    fallback_path: Option<&str>,
    roots: RootCertStore,
) -> R2oFetchVolumeRxResult {
    r2o_fetch_measure_rx_volume_with_fallback_path_and_roots_and_timeouts(
        options,
        fallback_path,
        roots,
        None,
        None,
    )
}

fn r2o_fetch_measure_rx_volume_with_fallback_path_and_roots_and_timeouts(
    options: &FetchOptions,
    fallback_path: Option<&str>,
    roots: RootCertStore,
    connect_timeout: Option<Duration>,
    phase_timeout: Option<Duration>,
) -> R2oFetchVolumeRxResult {
    let primary = r2o_fetch_measure_rx_volume_with_roots_and_phase_timeout(
        options,
        roots.clone(),
        connect_timeout,
        phase_timeout,
    );
    let Some(short_bytes) = primary.short_bytes else {
        return primary;
    };
    let Some(path) = fallback_path.filter(|path| {
        r2o_fallback_path_allowed(&options.path, primary.retry_path.as_deref(), path)
    }) else {
        return primary;
    };

    std::thread::sleep(R2O_VOLUME_RX_PROBE_GAP);
    let mut fallback_options = options.clone();
    fallback_options.path = path.into();
    let fallback = r2o_fetch_measure_rx_volume_with_roots_and_phase_timeout(
        &fallback_options,
        roots,
        connect_timeout,
        phase_timeout,
    );
    r2o_fetch_rx_fallback_result(primary, fallback, path, short_bytes)
}

/// C `resource_retry_path`: путь не равен текущему, не повторяет уже
/// выбранный retry и проходит `d2k_resource_path_ok`.
fn r2o_fallback_path_allowed(current: &str, primary_retry: Option<&str>, candidate: &str) -> bool {
    candidate != current
        && primary_retry != Some(candidate)
        && crate::r2o_resource::r2o_resource_path_ok(candidate)
}

fn r2o_fetch_rx_fallback_result(
    mut primary: R2oFetchVolumeRxResult,
    mut fallback: R2oFetchVolumeRxResult,
    path: &str,
    short_bytes: u64,
) -> R2oFetchVolumeRxResult {
    if fallback.evidence.is_some() {
        if fallback.measured_path.is_none() {
            fallback.measured_path = Some(path.into());
        }
        fallback.retry_path = Some(path.into());
        fallback.reason = format!(
            "запасной путь {path} подтвердил RX-обрыв после короткого ответа ({short_bytes} байт): {}",
            fallback.reason
        );
        fallback
    } else {
        primary.retry_path = Some(path.into());
        primary.reason = format!(
            "{}; запасной путь {path} не подтвердил RX-обрыв: {}",
            primary.reason, fallback.reason
        );
        primary
    }
}

fn r2o_fetch_measure_rx_volume_with_roots(
    options: &FetchOptions,
    roots: RootCertStore,
) -> R2oFetchVolumeRxResult {
    r2o_fetch_measure_rx_volume_with_roots_and_phase_timeout(options, roots, None, None)
}

/// C `probe_response_volume`: неудачный повтор не отменяет честный
/// `rx_short`, если повтор не дал измерения (`rx_tls_unavailable` или
/// `rx_unmeasured`), но не доказал обрыв и не вернул короткое тело.
fn r2o_volume_retry_keeps_short(retry: &R2oFetchVolumeRxResult) -> bool {
    (retry.rx_tls_unavailable || retry.rx_unmeasured)
        && retry.evidence.is_none()
        && retry.short_bytes.is_none()
}

fn r2o_fetch_measure_rx_volume_with_roots_and_phase_timeout(
    options: &FetchOptions,
    roots: RootCertStore,
    connect_timeout: Option<Duration>,
    phase_timeout: Option<Duration>,
) -> R2oFetchVolumeRxResult {
    let r2o_result =
        r2o_fetch_measure_rx_volume_once(options, roots.clone(), connect_timeout, phase_timeout);
    let Some(r2o_short_bytes) = r2o_result.short_bytes else {
        return r2o_result;
    };
    let r2o_direct_complete = r2o_result.direct_complete;
    let r2o_original_first = r2o_result.first.clone();
    let Some(r2o_first) = r2o_result.first.as_ref() else {
        return r2o_result;
    };
    let Some(r2o_resource) = r2o_first.r2o_resources.iter().find(|resource| {
        resource.host.eq_ignore_ascii_case(&options.name)
            && crate::r2o_resource::r2o_resource_path_ok(&resource.path)
            && resource.path != options.path
    }) else {
        return r2o_result;
    };
    let r2o_retry_path = r2o_resource.path.clone();
    std::thread::sleep(R2O_VOLUME_RX_PROBE_GAP);
    let mut r2o_retry_options = options.clone();
    r2o_retry_options.path = r2o_retry_path.clone();
    let mut r2o_retry =
        r2o_fetch_measure_rx_volume_once(&r2o_retry_options, roots, connect_timeout, phase_timeout);
    if r2o_retry
        .first
        .as_ref()
        .is_some_and(|fetch| fetch.r2o_volume_observation.resource_mismatch)
    {
        let mut original = r2o_result;
        original.retry_path = Some(r2o_retry_path.clone());
        original.reason = format!(
            "{}; CSS по {r2o_retry_path} не получен: {}",
            original.reason, r2o_retry.reason
        );
        return original;
    }
    r2o_retry.retry_path = Some(r2o_retry_path.clone());
    if r2o_volume_retry_keeps_short(&r2o_retry) {
        r2o_retry.short_bytes = Some(r2o_short_bytes);
        r2o_retry.direct_complete = r2o_direct_complete;
        if r2o_retry.first.is_none() {
            r2o_retry.first = r2o_original_first;
        }
        r2o_retry.reason = format!(
            "повтор по {r2o_retry_path} (было {r2o_short_bytes} байт) не дал измерения; исходный ответ завершился на {r2o_short_bytes} байтах: {}",
            r2o_retry.reason
        );
    } else {
        r2o_retry.reason = format!(
            "повтор по CSS-пути {r2o_retry_path} после короткого ответа ({r2o_short_bytes} байт): {}",
            r2o_retry.reason
        );
    }
    r2o_retry
}

fn r2o_volume_identity_reason(result: &FetchResult) -> String {
    format!(
        "identity-1 HTTP {}, тело {}/{}, complete={}, TLS={:04x} wire={} missing={}: {}",
        result.status,
        result.body_bytes,
        result.body_expected.unwrap_or(0),
        u8::from(result.complete),
        result.r2o_volume_observation.negotiated_tls.unwrap_or(0),
        result.r2o_volume_observation.rx_tls_wire_bytes,
        result.r2o_volume_observation.rx_tls_record_missing,
        r2o_budget_error(result.reason.as_deref().unwrap_or(""))
    )
}

/// C `measure_response_volume`: `rx_tls_unavailable` — TCP поднялся
/// (`level == TRANSPORT`), но рукопожатие/HTTP не дали статуса. В Rust
/// ошибка контакта приходит строкой, поэтому отказ TCP (`нет TCP`/`dial`)
/// обязан остаться false; только TLS-ошибка даёт true.
fn r2o_volume_error_is_tls_unavailable(error: &str) -> bool {
    error.starts_with("TLS-рукопожатие не завершилось:")
}

fn r2o_fetch_measure_rx_volume_once(
    options: &FetchOptions,
    roots: RootCertStore,
    connect_timeout: Option<Duration>,
    phase_timeout: Option<Duration>,
) -> R2oFetchVolumeRxResult {
    let mut r2o_result = R2oFetchVolumeRxResult::default();
    if options.port == 80 {
        r2o_result.reason = "для обычного HTTP отдельная TLS RX-проверка не применяется".into();
        return r2o_result;
    }
    let mut r2o_options = options.clone();
    r2o_options.deadline = R2O_VOLUME_RX_TIMEOUT;
    let range = (crate::r2o_resource::r2o_resource_path_ok(&options.path)
        && !crate::r2o_resource::r2o_stylesheet_path_ok(&options.path))
    .then_some(2 * crate::r2o_volume::R2O_VOLUME_MIN_BYTES);
    let identity = R2oFetchEncoding::Identity.with_range(range);
    let gzip = R2oFetchEncoding::Gzip.with_range(range);
    r2o_result.range_bytes = range;
    let mut r2o_first = match r2o_fetch_rx_probe(
        &r2o_options,
        identity,
        roots.clone(),
        connect_timeout,
        phase_timeout,
    ) {
        Ok(result) => result,
        Err(error) => {
            r2o_result.rx_tls_unavailable = r2o_volume_error_is_tls_unavailable(&error);
            r2o_result.failures.push(error.clone());
            r2o_result.reason = format!("первая identity-проверка не установила TLS/HTTP: {error}");
            return r2o_result;
        }
    };
    // C `measure_response_volume` копирует `resources` только для complete
    // 2xx не-Blocked/Legal. Иначе короткий 401/403 не должен запускать
    // resource_retry_path.
    if !r2o_fetch_result_can_remember_resources(&r2o_first) {
        r2o_first.r2o_resources.clear();
    }
    r2o_result.direct_complete = r2o_fetch_result_is_direct_complete(&r2o_first);
    let r2o_first_observation = r2o_first.r2o_volume_observation;
    if !crate::r2o_volume::r2o_volume_rx_partial(&r2o_first_observation) {
        r2o_result.rx_unmeasured = r2o_fetch_rx_probe_is_unmeasured(&r2o_first)
            && !r2o_result.direct_complete
            && !r2o_result.rx_tls_unavailable;
        if r2o_first.status > 0
            && r2o_first.complete
            && !r2o_first_observation.resource_mismatch
            && r2o_first.body_bytes < 12 * 1024
        {
            r2o_result.short_bytes = Some(r2o_first.body_bytes);
        }
        r2o_result.reason = r2o_volume_identity_reason(&r2o_first);
        r2o_result.first = Some(r2o_first);
        return r2o_result;
    }
    r2o_result.first = Some(r2o_first);
    std::thread::sleep(R2O_VOLUME_RX_PROBE_GAP);
    let r2o_second = match r2o_fetch_rx_probe(
        &r2o_options,
        identity,
        roots.clone(),
        connect_timeout,
        phase_timeout,
    ) {
        Ok(result) => result,
        Err(error) => {
            r2o_result.failures.push(error.clone());
            r2o_result.reason = format!("повтор identity не завершился: {error}");
            return r2o_result;
        }
    };
    let r2o_second_observation = r2o_second.r2o_volume_observation;
    let mut r2o_confirming_observation = r2o_second_observation;
    if !crate::r2o_volume::r2o_volume_rx_pair_agrees(
        &r2o_first_observation,
        &r2o_second_observation,
    ) {
        if !crate::r2o_volume::r2o_volume_rx_needs_repeat(
            &r2o_first_observation,
            &r2o_second_observation,
        ) {
            r2o_result.reason = format!(
                "identity-обрывы не согласовались: HTTP {}, {} байт, complete={}",
                r2o_second.status, r2o_second.body_bytes, r2o_second.complete
            );
            r2o_result.second = Some(r2o_second);
            return r2o_result;
        }
        r2o_result.second = Some(r2o_second);
        std::thread::sleep(R2O_VOLUME_RX_PROBE_GAP);
        let r2o_third = match r2o_fetch_rx_probe(
            &r2o_options,
            identity,
            roots.clone(),
            connect_timeout,
            phase_timeout,
        ) {
            Ok(result) => result,
            Err(error) => {
                r2o_result.failures.push(error.clone());
                r2o_result.reason = format!("третий identity-замер не завершился: {error}");
                return r2o_result;
            }
        };
        r2o_confirming_observation = r2o_third.r2o_volume_observation;
        if !crate::r2o_volume::r2o_volume_rx_pair_agrees(
            &r2o_first_observation,
            &r2o_confirming_observation,
        ) {
            r2o_result.reason = format!(
                "третий identity-замер не подтвердил первый: HTTP {}, {} байт",
                r2o_third.status, r2o_third.body_bytes
            );
            r2o_result.third = Some(r2o_third);
            return r2o_result;
        }
        r2o_result.third = Some(r2o_third);
    } else {
        r2o_result.second = Some(r2o_second);
    }

    std::thread::sleep(R2O_VOLUME_RX_PROBE_GAP);
    let r2o_gzip =
        match r2o_fetch_rx_probe(&r2o_options, gzip, roots, connect_timeout, phase_timeout) {
            Ok(result) => result,
            Err(error) => {
                r2o_result.failures.push(error.clone());
                r2o_result.reason = format!("gzip-контроль не завершился: {error}");
                return r2o_result;
            }
        };
    r2o_result.evidence = crate::r2o_volume::r2o_volume_rx_evidence(
        &r2o_first_observation,
        &r2o_confirming_observation,
        &r2o_gzip.r2o_volume_observation,
    );
    if let Some(evidence) = &r2o_result.evidence {
        r2o_result.reason = evidence.reason.clone();
        r2o_result.measured_path = Some(options.path.clone());
    } else {
        r2o_result.reason = format!(
            "gzip не подтвердил identity-обрыв: HTTP {}, {} байт, complete={}",
            r2o_gzip.status, r2o_gzip.body_bytes, r2o_gzip.complete
        );
    }
    r2o_result.gzip = Some(r2o_gzip);
    r2o_result
}

/// Выполнить десять HEAD-шагов по одному TLS/TCP-соединению.
pub fn r2o_fetch_measure_tx_volume(
    options: &FetchOptions,
) -> Result<R2oFetchVolumeTxResult, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r2o_fetch_measure_tx_volume_with_roots(options, roots)
}

fn r2o_fetch_measure_tx_volume_with_roots(
    options: &FetchOptions,
    roots: RootCertStore,
) -> Result<R2oFetchVolumeTxResult, String> {
    options.validate()?;
    let r2o_started = Instant::now();
    let r2o_address = resolve_target(options)?;
    let r2o_socket = match connect_target(r2o_address, options.mark, R2O_VOLUME_CONNECT_TIMEOUT) {
        Ok(socket) => socket,
        Err(error) => {
            return Ok(R2oFetchVolumeTxResult {
                address: r2o_address,
                verdict: R2oFetchVolumeTxVerdict::Unreachable,
                at_kb: 0,
                elapsed: r2o_started.elapsed(),
                reason: format!("нет TCP к {r2o_address}: {error}"),
            });
        }
    };
    if let Err(error) = r2o_socket.set_nodelay(true) {
        return Ok(R2oFetchVolumeTxResult {
            address: r2o_address,
            verdict: R2oFetchVolumeTxVerdict::Unreachable,
            at_kb: 0,
            elapsed: r2o_started.elapsed(),
            reason: format!("не удалось настроить TCP-сокет: {error}"),
        });
    }
    let r2o_stream = if options.port == 80 {
        R2oFetchVolumeStream::Plain(r2o_socket)
    } else {
        let r2o_deadline = Instant::now()
            .checked_add(R2O_VOLUME_HANDSHAKE_TIMEOUT)
            .ok_or_else(|| "срок TLS-рукопожатия слишком велик".to_owned())?;
        let mut connection = match crate::r2o_tls::r2o_tls_client_connection(
            &options.name,
            options.tls12,
            options.wire_len,
            roots,
        ) {
            Ok(connection) => connection,
            Err(error) => {
                return Ok(R2oFetchVolumeTxResult {
                    address: r2o_address,
                    verdict: R2oFetchVolumeTxVerdict::Unreachable,
                    at_kb: 0,
                    elapsed: r2o_started.elapsed(),
                    reason: format!("не удалось подготовить TLS: {error}"),
                });
            }
        };
        let mut r2o_tracked_socket = R2oTlsTcpStream::new(r2o_socket);
        while connection.is_handshaking() {
            if let Err(error) = set_deadline(&r2o_tracked_socket.socket, r2o_deadline) {
                return Ok(R2oFetchVolumeTxResult {
                    address: r2o_address,
                    verdict: R2oFetchVolumeTxVerdict::Unreachable,
                    at_kb: 0,
                    elapsed: r2o_started.elapsed(),
                    reason: error,
                });
            }
            match connection.complete_io(&mut r2o_tracked_socket) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if Instant::now() >= r2o_deadline {
                        return Ok(R2oFetchVolumeTxResult {
                            address: r2o_address,
                            verdict: R2oFetchVolumeTxVerdict::Unreachable,
                            at_kb: 0,
                            elapsed: r2o_started.elapsed(),
                            reason: format!("TLS-рукопожатие не завершилось: {error}"),
                        });
                    }
                    continue;
                }
                Err(error) => {
                    return Ok(R2oFetchVolumeTxResult {
                        address: r2o_address,
                        verdict: R2oFetchVolumeTxVerdict::Unreachable,
                        at_kb: 0,
                        elapsed: r2o_started.elapsed(),
                        reason: format!("TLS-рукопожатие не завершилось: {error}"),
                    });
                }
            }
        }
        r2o_tracked_socket.r2o_reset_after_handshake();
        R2oFetchVolumeStream::Tls(StreamOwned::new(connection, r2o_tracked_socket))
    };
    let mut r2o_stream = r2o_stream;
    if let Err(error) = r2o_stream.r2o_set_write_timeout(R2O_VOLUME_CONNECT_TIMEOUT) {
        return Ok(R2oFetchVolumeTxResult {
            address: r2o_address,
            verdict: R2oFetchVolumeTxVerdict::Unreachable,
            at_kb: 0,
            elapsed: r2o_started.elapsed(),
            reason: format!("не удалось настроить срок отправки: {error}"),
        });
    }
    let mut r2o_read_timeout = R2O_VOLUME_TX_INITIAL_READ;
    let mut sent_bytes = 0;
    for r2o_step in 0..R2O_VOLUME_TX_STEPS {
        let padding = if r2o_step == 0 {
            Vec::new()
        } else {
            r2o_volume_padding()
        };
        let r2o_request = r2o_volume_head_request(&options.name, &padding, r2o_step != 0);
        let r2o_request_started = Instant::now();
        let failure = if r2o_step > 0 && r2o_stream.peer_sent_fin() {
            Some((
                false,
                "сервер закрыл соединение (FIN) после предыдущего ответа".into(),
            ))
        } else {
            match r2o_stream.send_head(&r2o_request, &mut sent_bytes) {
                Err(error) => Some((false, format!("неполная отправка HEAD: {error}"))),
                Ok(()) => r2o_drain_head_response(&mut r2o_stream, r2o_read_timeout)
                    .err()
                    .map(|error| {
                        let transport = matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::WouldBlock
                        ) && !r2o_stream.peer_sent_fin();
                        (transport, error.to_string())
                    }),
            }
        };
        if let Some((transport, reason)) = failure {
            let at_kb = (sent_bytes / 1024) as u32;
            let verdict = match (transport, r2o_step, at_kb) {
                (true, 0, _) => R2oFetchVolumeTxVerdict::Unreachable,
                (true, _, 12..) => R2oFetchVolumeTxVerdict::Cut,
                _ => R2oFetchVolumeTxVerdict::Short,
            };
            return Ok(R2oFetchVolumeTxResult {
                address: r2o_address,
                verdict,
                at_kb,
                elapsed: r2o_started.elapsed(),
                reason: format!("HEAD-шаг {} не прошёл: {reason}", r2o_step + 1),
            });
        }
        if r2o_step == 0 {
            let r2o_rtt_ms = r2o_request_started.elapsed().as_millis();
            let r2o_read_ms = crate::now_ms::clamp_ms(
                r2o_rtt_ms.saturating_mul(3),
                R2O_VOLUME_TX_READ_MIN.as_millis(),
                R2O_VOLUME_TX_READ_MAX.as_millis(),
            );
            r2o_read_timeout = Duration::from_millis(r2o_read_ms as u64);
        }
        std::thread::sleep(R2O_VOLUME_TX_CHUNK_GAP);
    }

    Ok(R2oFetchVolumeTxResult {
        address: r2o_address,
        verdict: R2oFetchVolumeTxVerdict::Passed,
        at_kb: (sent_bytes / 1024) as u32,
        elapsed: r2o_started.elapsed(),
        reason: "лестница пройдена целиком".into(),
    })
}

/// Запрос Gateway-проверки байт в байт как `request_gateway_websocket` из
/// D2O: обычный GET корня для `gateway.discord.gg` отвечает 404 и ничего не
/// говорит о том, что кандидат несёт протокол Gateway.
const R2O_GATEWAY_REQUEST: &[u8] = b"GET /?v=10&encoding=json HTTP/1.1\r\n\
Host: gateway.discord.gg\r\n\
User-Agent: Mozilla/5.0\r\n\
Origin: https://discord.com\r\n\
Connection: Upgrade\r\n\
Upgrade: websocket\r\n\
Sec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
/// Фиксированный RFC 6455 nonce: донор использует его же, поэтому и
/// `Sec-WebSocket-Accept` проверяется по одной константе.
const R2O_GATEWAY_ACCEPT: &[u8] = b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const R2O_GATEWAY_BUFFER: usize = 4096;

/// Голосовой шлюз Discord наблюдался на стандартном HTTPS и отдельных RTC-портах.
pub fn r2o_is_discord_voice_websocket(name: &str, port: u16) -> bool {
    r2o_core::tls::is_discord_rtc_websocket(name.as_bytes(), port)
}

#[derive(Debug, Eq, PartialEq)]
struct R2oGatewayReply {
    status: u16,
    complete: bool,
    reason: String,
    rtc_transport: R2oRtcTransport,
}

fn r2o_gateway_reply(status: u16, complete: bool, reason: impl Into<String>) -> R2oGatewayReply {
    R2oGatewayReply {
        status,
        complete,
        reason: reason.into(),
        rtc_transport: R2oRtcTransport::NotMeasured,
    }
}

fn r2o_gateway_trim(value: &[u8]) -> &[u8] {
    let mut value = value;
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

fn r2o_gateway_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn r2o_gateway_header_value<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let colon = line.iter().position(|byte| *byte == b':')?;
    if colon != name.len() || !line[..colon].eq_ignore_ascii_case(name) {
        return None;
    }
    Some(r2o_gateway_trim(&line[colon + 1..]))
}

fn r2o_gateway_connection_upgrade(value: &[u8]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|token| r2o_gateway_trim(token).eq_ignore_ascii_case(b"Upgrade"))
}

/// `HTTP/1.1 %d` из строки статуса, включая допустимый по C пробел перед
/// числом. Значение вне 100..=599 считается битой строкой.
fn r2o_gateway_status_code(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.1")?;
    let rest = r2o_gateway_trim(rest);
    let (negative, rest) = match rest.first() {
        Some(b'-') => (true, &rest[1..]),
        Some(b'+') => (false, &rest[1..]),
        _ => (false, rest),
    };
    let mut digits = false;
    let mut value: i64 = 0;
    for byte in rest {
        if !byte.is_ascii_digit() {
            break;
        }
        digits = true;
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(byte - b'0'));
    }
    if !digits {
        return None;
    }
    if negative {
        value = -value;
    }
    (100..=599).contains(&value).then_some(value as u16)
}

fn r2o_gateway_json_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// Верхнеуровневый `op` первого WebSocket-кадра, как `gateway_json_hello`.
/// Возвращает `Some` только для разобранного числа не больше 100000:
/// вложенные `op` не считаются, а переполнение остаётся неразобранным.
fn r2o_gateway_json_op(json: &[u8]) -> Option<u64> {
    let mut index = 0;
    while index < json.len() && r2o_gateway_json_space(json[index]) {
        index += 1;
    }
    if index == json.len() || json[index] != b'{' {
        return None;
    }
    index += 1;
    let mut depth = 1_i32;
    while index < json.len() && depth > 0 {
        let byte = json[index];
        if r2o_gateway_json_space(byte) {
            index += 1;
            continue;
        }
        if byte == b'"' {
            index += 1;
            let start = index;
            let mut closed = false;
            while index < json.len() {
                if json[index] == b'\\' {
                    if index + 1 >= json.len() {
                        return None;
                    }
                    index += 2;
                } else {
                    let current = json[index];
                    index += 1;
                    if current == b'"' {
                        closed = true;
                        break;
                    }
                }
            }
            if !closed {
                return None;
            }
            let end = index - 1;
            let mut colon = index;
            while colon < json.len() && r2o_gateway_json_space(json[colon]) {
                colon += 1;
            }
            if depth == 1 && colon < json.len() && json[colon] == b':' {
                if end - start == 2 && &json[start..start + 2] == b"op" {
                    let mut position = colon + 1;
                    let mut value: u64 = 0;
                    let mut digits = false;
                    let mut overflow = false;
                    while position < json.len() && r2o_gateway_json_space(json[position]) {
                        position += 1;
                    }
                    while position < json.len() && json[position].is_ascii_digit() {
                        digits = true;
                        if value > 100_000 {
                            overflow = true;
                        } else {
                            value = value * 10 + u64::from(json[position] - b'0');
                        }
                        if value > 100_000 {
                            overflow = true;
                        }
                        position += 1;
                    }
                    while position < json.len() && r2o_gateway_json_space(json[position]) {
                        position += 1;
                    }
                    if !digits
                        || position >= json.len()
                        || (json[position] != b',' && json[position] != b'}')
                    {
                        return None;
                    }
                    return (!overflow).then_some(value);
                }
                index = colon + 1;
                continue;
            }
            continue;
        }
        if byte == b'{' || byte == b'[' {
            depth += 1;
        } else if byte == b'}' || byte == b']' {
            depth -= 1;
        }
        index += 1;
    }
    None
}

fn r2o_gateway_fill(
    stream: &mut StreamOwned<rustls::ClientConnection, R2oTlsTcpStream>,
    deadline: Instant,
    buffer: &mut [u8],
    used: &mut usize,
    need: usize,
) -> io::Result<()> {
    while *used < need {
        if *used == buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket-ответ больше локального предела",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "тайм-аут WebSocket Gateway",
            ));
        }
        stream
            .sock
            .socket
            .set_read_timeout(Some(remaining))
            .map_err(|error| {
                io::Error::other(format!(
                    "не удалось установить срок WebSocket-чтения: {error}"
                ))
            })?;
        match stream.read(&mut buffer[*used..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Gateway закрыл WebSocket",
                ));
            }
            Ok(length) => *used += length,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "тайм-аут WebSocket Gateway",
                ));
            }
            Err(error) => {
                return Err(io::Error::other(format!(
                    "ошибка чтения WebSocket Gateway: {error}"
                )));
            }
        }
    }
    Ok(())
}

fn r2o_gateway_rtc_transport(
    stream: &mut StreamOwned<rustls::ClientConnection, R2oTlsTcpStream>,
    deadline: Instant,
    buffer: &mut [u8],
    mut used: usize,
    mut consumed: usize,
) -> R2oRtcTransport {
    const GAP: Duration = Duration::from_millis(50);
    const PONG_TIMEOUT: Duration = Duration::from_millis(1_250);

    for round in 0..2 {
        let gap = if round == 0 { Duration::ZERO } else { GAP };
        if Instant::now() + gap + PONG_TIMEOUT >= deadline {
            return R2oRtcTransport::Inconclusive;
        }
        std::thread::sleep(gap);
        buffer.copy_within(consumed..used, 0);
        used -= consumed;

        let mut frame = [0_u8; 14];
        frame[..2].copy_from_slice(&[0x89, 0x88]);
        if rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut frame[2..])
            .is_err()
        {
            return R2oRtcTransport::Inconclusive;
        }
        let challenge: [u8; 8] = frame[6..].try_into().expect("длина данных Ping");
        for index in 0..challenge.len() {
            frame[6 + index] ^= frame[2 + index % 4];
        }
        if stream
            .sock
            .socket
            .set_write_timeout(Some(
                PONG_TIMEOUT.min(deadline.saturating_duration_since(Instant::now())),
            ))
            .and_then(|()| stream.write_all(&frame))
            .and_then(|()| stream.flush())
            .is_err()
        {
            return R2oRtcTransport::Inconclusive;
        }

        let pong_deadline = Instant::now() + PONG_TIMEOUT;
        if pong_deadline >= deadline {
            return R2oRtcTransport::Inconclusive;
        }
        if let Err(error) = r2o_gateway_fill(stream, pong_deadline, buffer, &mut used, 2) {
            if used != 0 || error.kind() != io::ErrorKind::TimedOut {
                return R2oRtcTransport::Inconclusive;
            }
            return if round == 0 {
                R2oRtcTransport::FirstPongTimeout
            } else {
                R2oRtcTransport::SecondPongTimeout
            };
        }
        // Посторонний или неполный кадр не подтверждает ни обмен, ни потерю ответа.
        if buffer[..2] != [0x8a, 8]
            || r2o_gateway_fill(stream, pong_deadline, buffer, &mut used, 10).is_err()
            || buffer[2..10] != challenge
        {
            return R2oRtcTransport::Inconclusive;
        }
        consumed = 10;
    }
    R2oRtcTransport::TwoPongs
}

/// Проверяет Upgrade, контрольное значение и первый Hello-кадр шлюза.
fn r2o_gateway_websocket_exchange(
    stream: &mut StreamOwned<rustls::ClientConnection, R2oTlsTcpStream>,
    deadline: Instant,
    request: &[u8],
    hello_op: u64,
    measure_rtc_transport: bool,
) -> R2oGatewayReply {
    if let Err(error) = stream
        .sock
        .socket
        .set_write_timeout(Some(
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        ))
        .and_then(|()| stream.write_all(request))
        .and_then(|()| stream.flush())
    {
        return r2o_gateway_reply(0, false, format!("WebSocket-запрос не ушёл: {error}"));
    }

    let mut buffer = [0_u8; R2O_GATEWAY_BUFFER];
    let mut used = 0_usize;
    let header_end = loop {
        if let Some(end) = r2o_gateway_header_end(&buffer[..used]) {
            break end;
        }
        let need = used + 1;
        if let Err(error) = r2o_gateway_fill(stream, deadline, &mut buffer, &mut used, need) {
            return r2o_gateway_reply(
                0,
                false,
                format!("нет полного WebSocket-заголовка: {:.100}", error),
            );
        }
    };

    let mut status_end = 0_usize;
    while status_end + 1 < header_end
        && !(buffer[status_end] == b'\r' && buffer[status_end + 1] == b'\n')
    {
        status_end += 1;
    }
    if status_end + 1 >= header_end || status_end >= 128 {
        return r2o_gateway_reply(0, false, "битая строка статуса WebSocket Gateway");
    }
    let Some(code) = r2o_gateway_status_code(&buffer[..status_end]) else {
        return r2o_gateway_reply(0, false, "битая строка статуса WebSocket Gateway");
    };
    if code != 101 {
        return r2o_gateway_reply(
            code,
            false,
            format!("Gateway ответил HTTP {code} без WebSocket Upgrade"),
        );
    }

    let mut upgrades = 0_u32;
    let mut connection_upgrade = false;
    let mut accepts = 0_u32;
    let mut position = status_end + 2;
    while position < header_end {
        let mut end = position;
        while end <= header_end && !(buffer[end] == b'\r' && buffer[end + 1] == b'\n') {
            end += 1;
        }
        if end > header_end {
            break;
        }
        let line = &buffer[position..end];
        if let Some(value) = r2o_gateway_header_value(line, b"Upgrade") {
            upgrades += 1;
            if !value.eq_ignore_ascii_case(b"websocket") {
                upgrades = 2;
            }
        } else if let Some(value) = r2o_gateway_header_value(line, b"Connection") {
            if r2o_gateway_connection_upgrade(value) {
                connection_upgrade = true;
            }
        } else if let Some(value) = r2o_gateway_header_value(line, b"Sec-WebSocket-Accept") {
            accepts += 1;
            if value != R2O_GATEWAY_ACCEPT {
                accepts = 2;
            }
        }
        position = end + 2;
    }
    if upgrades != 1 || !connection_upgrade || accepts != 1 {
        return r2o_gateway_reply(101, false, "Gateway 101 не подтвердил WebSocket Upgrade");
    }

    let frame = header_end + 4;
    if let Err(error) = r2o_gateway_fill(stream, deadline, &mut buffer, &mut used, frame + 2) {
        return r2o_gateway_reply(
            101,
            false,
            format!("Gateway не прислал Hello: {:.100}", error),
        );
    }
    let first = buffer[frame];
    let second = buffer[frame + 1];
    if first & 0x80 == 0 || first & 0x70 != 0 || first & 0x0f != 1 || second & 0x80 != 0 {
        return r2o_gateway_reply(
            101,
            false,
            "Gateway прислал неподдерживаемый первый WebSocket frame",
        );
    }
    let mut frame_header = 2_usize;
    let mut payload_len = u64::from(second & 0x7f);
    if payload_len == 126 {
        if let Err(error) = r2o_gateway_fill(stream, deadline, &mut buffer, &mut used, frame + 4) {
            return r2o_gateway_reply(101, false, format!("неполная длина Gateway Hello: {error}"));
        }
        payload_len = (u64::from(buffer[frame + 2]) << 8) | u64::from(buffer[frame + 3]);
        frame_header = 4;
    } else if payload_len == 127 {
        if let Err(error) = r2o_gateway_fill(stream, deadline, &mut buffer, &mut used, frame + 10) {
            return r2o_gateway_reply(101, false, format!("неполная длина Gateway Hello: {error}"));
        }
        payload_len = 0;
        for byte in &buffer[frame + 2..frame + 10] {
            payload_len = (payload_len << 8) | u64::from(*byte);
        }
        frame_header = 10;
    }
    let Some(payload_start) = frame.checked_add(frame_header) else {
        return r2o_gateway_reply(101, false, "Gateway Hello превышает предел или неполон");
    };
    let Some(payload_end) = payload_len
        .try_into()
        .ok()
        .and_then(|length: usize| payload_start.checked_add(length))
    else {
        return r2o_gateway_reply(101, false, "Gateway Hello превышает предел или неполон");
    };
    if payload_end > buffer.len()
        || r2o_gateway_fill(stream, deadline, &mut buffer, &mut used, payload_end).is_err()
    {
        return r2o_gateway_reply(101, false, "Gateway Hello превышает предел или неполон");
    }
    match r2o_gateway_json_op(&buffer[payload_start..payload_end]) {
        Some(opcode) if opcode == hello_op => {
            let mut reply = r2o_gateway_reply(
                101,
                true,
                format!("Gateway WebSocket принят, получен Hello op={hello_op}"),
            );
            if measure_rtc_transport {
                reply.rtc_transport =
                    r2o_gateway_rtc_transport(stream, deadline, &mut buffer, used, payload_end);
            }
            reply
        }
        Some(opcode) => r2o_gateway_reply(
            101,
            false,
            format!("первый WebSocket frame Gateway op={opcode}, не Hello op={hello_op}"),
        ),
        None => r2o_gateway_reply(
            101,
            false,
            format!("первый WebSocket frame Gateway не содержит top-level op={hello_op}"),
        ),
    }
}

#[derive(Clone)]
struct DnsTcpQuery<T> {
    body: T,
    spki_pin: Option<[u8; 32]>,
}

thread_local! {
    /// DoH-запрос текущего потока зонда, привязанный к профилю DNS-службы.
    static DOH_QUERY: std::cell::RefCell<Option<DnsTcpQuery<crate::dns_health::DohQuery>>> = const {
        std::cell::RefCell::new(None)
    };
    /// DoT-кадр (2-байтная длина + DNS message) текущего потока зонда.
    static DOT_QUERY: std::cell::RefCell<Option<DnsTcpQuery<Vec<u8>>>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Включить DoH-запрос для следующего `fetch` в этом
/// потоке. `None` — обычный GET.
pub fn r2o_fetch_doh_query_set(
    query: Option<crate::dns_health::DohQuery>,
    spki_pin: Option<[u8; 32]>,
) {
    DOH_QUERY.with(|slot| *slot.borrow_mut() = query.map(|body| DnsTcpQuery { body, spki_pin }));
}

fn r2o_fetch_doh_query() -> Option<DnsTcpQuery<crate::dns_health::DohQuery>> {
    DOH_QUERY.with(|slot| slot.borrow().clone())
}

/// Length-prefixed DNS-обмен на том же TLS.
pub fn r2o_fetch_dot_query_set(query: Option<Vec<u8>>, spki_pin: Option<[u8; 32]>) {
    DOT_QUERY.with(|slot| *slot.borrow_mut() = query.map(|body| DnsTcpQuery { body, spki_pin }));
}

fn r2o_fetch_dot_query() -> Option<DnsTcpQuery<Vec<u8>>> {
    DOT_QUERY.with(|slot| slot.borrow().clone())
}

fn build_request(
    name: &str,
    path: &str,
    encoding: R2oFetchEncoding,
    doh_query: Option<&crate::dns_health::DohQuery>,
) -> Vec<u8> {
    if let Some(query) = doh_query {
        return query.http1_request(name, path, "keep-alive");
    }
    let mut request = Vec::with_capacity(name.len() + path.len() + 256);
    request.extend_from_slice(b"GET ");
    request.extend_from_slice(path.as_bytes());
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(b"\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Encoding: ");
    request.extend_from_slice(match encoding {
        R2oFetchEncoding::Identity | R2oFetchEncoding::IdentityRange(_) => b"identity",
        R2oFetchEncoding::Gzip | R2oFetchEncoding::GzipRange(_) => b"gzip",
        R2oFetchEncoding::GzipDeflate => b"gzip, deflate",
    });
    if let Some(bytes) = encoding.range_bytes() {
        request.extend_from_slice(format!("\r\nRange: bytes=0-{}", bytes - 1).as_bytes());
    }
    request.extend_from_slice(b"\r\nConnection: keep-alive\r\n\r\n");
    request
}

fn r2o_fetch_body_encoding(headers: &[u8]) -> crate::r2o_volume::R2oVolumeRxEncoding {
    let mut r2o_encoding = None;
    for r2o_line in headers.split(|byte| *byte == b'\n').skip(1) {
        let r2o_line = r2o_line.strip_suffix(b"\r").unwrap_or(r2o_line);
        let Some(r2o_colon) = r2o_line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if !r2o_line[..r2o_colon].eq_ignore_ascii_case(b"content-encoding") {
            continue;
        }
        if r2o_encoding.is_some() {
            return crate::r2o_volume::R2oVolumeRxEncoding::Other;
        }
        let r2o_value = trim_ascii(&r2o_line[r2o_colon + 1..]);
        r2o_encoding = Some(if r2o_value.eq_ignore_ascii_case(b"gzip") {
            crate::r2o_volume::R2oVolumeRxEncoding::Gzip
        } else if r2o_value.eq_ignore_ascii_case(b"identity") {
            crate::r2o_volume::R2oVolumeRxEncoding::Identity
        } else {
            crate::r2o_volume::R2oVolumeRxEncoding::Other
        });
    }
    r2o_encoding.unwrap_or(crate::r2o_volume::R2oVolumeRxEncoding::Identity)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct R2oTcpCounters {
    data_packets: Option<u32>,
}

/// Считает байты и границы TLS-записей после рукопожатия, отделяя обрыв записи от FIN после полной записи.
#[derive(Clone, Debug)]
struct R2oTlsRecordTracker {
    header: [u8; 5],
    header_len: usize,
    body_remaining: usize,
    valid: bool,
}

impl Default for R2oTlsRecordTracker {
    fn default() -> Self {
        Self {
            header: [0; 5],
            header_len: 0,
            body_remaining: 0,
            valid: true,
        }
    }
}

impl R2oTlsRecordTracker {
    fn observe(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if !self.valid {
                return;
            }
            if self.body_remaining != 0 {
                self.body_remaining -= 1;
                continue;
            }
            self.header[self.header_len] = byte;
            self.header_len += 1;
            if self.header_len != self.header.len() {
                continue;
            }
            let content_type = self.header[0];
            let version_major = self.header[1];
            let version_minor = self.header[2];
            let body_len = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            self.valid = matches!(content_type, 20..=24)
                && version_major == 3
                && (1..=3).contains(&version_minor)
                && body_len <= 18_432;
            self.header_len = 0;
            self.body_remaining = body_len;
        }
    }

    fn body_missing_bytes(&self) -> u32 {
        if self.valid {
            self.body_remaining.min(u32::MAX as usize) as u32
        } else {
            0
        }
    }
}

struct R2oTlsTcpStream {
    socket: TcpStream,
    r2o_wire_bytes: u64,
    r2o_records: R2oTlsRecordTracker,
}

impl R2oTlsTcpStream {
    fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            r2o_wire_bytes: 0,
            r2o_records: R2oTlsRecordTracker::default(),
        }
    }

    fn r2o_reset_after_handshake(&mut self) {
        self.r2o_wire_bytes = 0;
        self.r2o_records = R2oTlsRecordTracker::default();
    }

    fn r2o_record_missing(&self) -> u32 {
        self.r2o_records.body_missing_bytes()
    }
}

impl Read for R2oTlsTcpStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = self.socket.read(buffer)?;
        if length != 0 {
            self.r2o_wire_bytes = self.r2o_wire_bytes.saturating_add(length as u64);
            self.r2o_records.observe(&buffer[..length]);
        }
        Ok(length)
    }
}

impl Write for R2oTlsTcpStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.socket.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

enum R2oFetchVolumeStream {
    Plain(TcpStream),
    Tls(StreamOwned<rustls::ClientConnection, R2oTlsTcpStream>),
}

impl R2oFetchVolumeStream {
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => &stream.sock.socket,
        }
    }

    fn r2o_set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.socket().set_read_timeout(Some(timeout))
    }

    fn r2o_set_write_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.socket().set_write_timeout(Some(timeout))
    }

    fn send_head(&mut self, request: &[u8], sent: &mut usize) -> io::Result<()> {
        match self {
            Self::Plain(stream) => r2o_send_plain_head(stream, request, sent),
            Self::Tls(stream) => {
                stream.write_all(request)?;
                stream.flush()?;
                // rustls may buffer the plaintext before TCP accepts the record.
                *sent += request.len();
                Ok(())
            }
        }
    }

    fn peer_sent_fin(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            const TCP_CLOSE_WAIT: u8 = 8;
            r2o_tcp_info(self.socket().as_raw_fd())
                .is_some_and(|(info, len)| len >= 1 && info.tcpi_state == TCP_CLOSE_WAIT)
        }
        #[cfg(not(target_os = "linux"))]
        false
    }
}

impl Read for R2oFetchVolumeStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
        }
    }
}

fn r2o_send_plain_head(
    stream: &mut impl Write,
    mut request: &[u8],
    sent: &mut usize,
) -> io::Result<()> {
    while !request.is_empty() {
        match stream.write(request) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => {
                *sent += written;
                request = &request[written..];
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn r2o_volume_head_request(name: &str, padding: &[u8], padded: bool) -> Vec<u8> {
    let mut request = Vec::with_capacity(name.len() + padding.len() + 128);
    request.extend_from_slice(b"HEAD / HTTP/1.1\r\nHost: ");
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(b"\r\nUser-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n");
    if padded {
        request.extend_from_slice(b"X-Pad: ");
        request.extend_from_slice(padding);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    request
}

fn r2o_volume_padding() -> Vec<u8> {
    const R2O_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut random = vec![0_u8; R2O_VOLUME_TX_CHUNK_BYTES];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .is_err()
    {
        for (index, byte) in random.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(31).wrapping_add(7);
        }
    }
    random
        .into_iter()
        .map(|byte| R2O_ALPHABET[usize::from(byte) % R2O_ALPHABET.len()])
        .collect()
}

fn r2o_drain_head_response(stream: &mut R2oFetchVolumeStream, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "слишком долгий срок ответа"))?;
    let mut parser = HttpResponseParser::with_header_capacity(true, 65_536);
    let _r2o_http_buffer = R2oHttpResponseBufferTracking::new();
    let mut buffer = [0_u8; 4096];
    loop {
        if parser.is_complete() {
            let status = parser.status();
            if status >= 400 {
                return Err(io::Error::other(format!(
                    "сервер отклонил HEAD: HTTP {status}"
                )));
            }
            let headers = parser.headers();
            let mut keep_alive = headers.starts_with(b"HTTP/1.1 ");
            for token in header_values(headers, b"Connection")
                .flat_map(|value| value.split(|byte| *byte == b','))
                .map(trim_ascii)
            {
                if token.eq_ignore_ascii_case(b"close") {
                    return Err(io::Error::other(
                        "сервер завершает обмен: Connection: close",
                    ));
                }
                keep_alive |= token.eq_ignore_ascii_case(b"keep-alive");
            }
            if !keep_alive {
                return Err(io::Error::other(
                    "сервер ответил по HTTP/1.0 без keep-alive",
                ));
            }
            return Ok(());
        }
        if parser.is_invalid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ответ HEAD содержит неверное обрамление",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "истёк срок ожидания ответа HEAD",
            ));
        }
        stream.r2o_set_read_timeout(remaining)?;
        match stream.read(&mut buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "сервер закрыл соединение (FIN) до конца заголовков HEAD",
                ));
            }
            Ok(length) => parser.feed(&buffer[..length], false),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

#[cfg(target_os = "linux")]
fn r2o_tcp_info(fd: std::os::fd::RawFd) -> Option<(libc::tcp_info, usize)> {
    let mut r2o_info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    let mut r2o_length = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let r2o_result = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            r2o_info.as_mut_ptr().cast(),
            &mut r2o_length,
        )
    };
    if r2o_result != 0 {
        return None;
    }
    Some((unsafe { r2o_info.assume_init() }, r2o_length as usize))
}

#[cfg(target_os = "linux")]
fn r2o_tcp_info_data_packets(fd: std::os::fd::RawFd) -> Option<u32> {
    let (r2o_info, r2o_length) = r2o_tcp_info(fd)?;
    let r2o_packets_end = std::mem::offset_of!(libc::tcp_info, tcpi_data_segs_out)
        + std::mem::size_of_val(&r2o_info.tcpi_data_segs_out);
    (r2o_length >= r2o_packets_end).then_some(
        r2o_info
            .tcpi_data_segs_in
            .saturating_add(r2o_info.tcpi_data_segs_out),
    )
}

#[cfg(target_os = "linux")]
fn r2o_tcp_counters(stream: &TcpStream) -> R2oTcpCounters {
    R2oTcpCounters {
        data_packets: r2o_tcp_info_data_packets(stream.as_raw_fd()),
    }
}

#[cfg(target_os = "linux")]
pub fn r2o_verify_tcp_data_packets(stream: &TcpStream) -> i64 {
    r2o_tcp_counters(stream).data_packets.map_or(-1, i64::from)
}

/// C `fd_packets`/`d2k_verify_packets_hook`: пакеты с данными или -1.
#[cfg(target_os = "linux")]
pub fn r2o_fd_packets(fd: std::os::fd::RawFd) -> i64 {
    r2o_tcp_info_data_packets(fd).map_or(-1, i64::from)
}

/// C `fd_peer_spoke`: poll(POLLIN, 0) и POLLIN/POLLHUP/POLLERR.
#[cfg(target_os = "linux")]
pub fn r2o_fd_peer_spoke(fd: std::os::fd::RawFd) -> bool {
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut descriptor, 1, 0) };
    ready > 0 && descriptor.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
}

/// C `read_eof`: обёртка чтения, запоминающая eof/failed/bytes.
pub struct R2oEofReader<R> {
    reader: R,
    eof: bool,
    failed: bool,
    bytes: u64,
}

impl<R> R2oEofReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            eof: false,
            failed: false,
            bytes: 0,
        }
    }

    pub fn eof(&self) -> bool {
        self.eof
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn captured_bytes(&self) -> u64 {
        self.bytes
    }
}

impl<R: Read> Read for R2oEofReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let result = self.reader.read(buffer);
        match &result {
            // C `read_eof`: n==0 — eof; failed=n<0; bytes+=n при n>0.
            Ok(0) => {
                self.eof = true;
                self.failed = false;
            }
            Ok(length) => {
                self.failed = false;
                self.bytes = self.bytes.saturating_add(*length as u64);
            }
            Err(_) => self.failed = true,
        }
        result
    }
}

fn r2o_http_connection_closes(headers: &[u8]) -> bool {
    headers
        .split(|byte| *byte == b'\n')
        .skip(1)
        .filter_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|byte| *byte == b':')?;
            line[..colon]
                .eq_ignore_ascii_case(b"connection")
                .then_some(&line[colon + 1..])
        })
        .any(|value| {
            value
                .split(|byte| *byte == b',')
                .any(|token| trim_ascii(token).eq_ignore_ascii_case(b"close"))
        })
}

fn r2o_budget_passed_note(packets: u32, need: u32, requests: u32) -> String {
    format!(
        "поток перенёс {packets} пакетов с данными из нужных {need} за {requests} запросов, сервер ответил на каждый"
    )
}

fn r2o_budget_conn_close_note(requests: u32, packets: u32, need: u32) -> String {
    format!(
        "сервер закрывает keep-alive после {requests}-го ответа, на {packets} пакетах из {need} — бюджет не проверен"
    )
}

fn r2o_budget_not_growing_note(packets: u32) -> String {
    format!("счётчик пакетов не растёт ({packets}) — бюджет не проверен")
}

fn r2o_budget_closed_note(requests: u32, packets: u32, need: u32, error: &str) -> String {
    format!(
        "сервер закрыл поток на {requests}-м запросе, {packets} пакетов из {need} — бюджет не проверен: {}",
        r2o_budget_error(error)
    )
}

fn r2o_budget_replay_note(requests: u32, local_limit: bool, error: &str) -> String {
    format!(
        "повтор {requests} не измерен ({}): {} — бюджет не проверен",
        if local_limit {
            "наш предел"
        } else {
            "ответ битый или отказ TLS, не молчание"
        },
        r2o_budget_error(error)
    )
}

fn r2o_budget_cut_note(requests: u32, packets: u32, need: u32, error: &str) -> String {
    format!(
        "сервер замолчал посреди повторов: {requests}-й запрос, поток перенёс {packets} пакетов с данными из нужных {need}: {}",
        r2o_budget_error(error)
    )
}

/// C `budget_say` `%.60s`: заметка обрезается по 60 байтам.
fn r2o_budget_error(error: &str) -> String {
    let bytes = error.as_bytes();
    String::from_utf8_lossy(&bytes[..bytes.len().min(60)]).into_owned()
}

fn r2o_budget_say(
    budget: crate::r2o_volume::R2oVolumePacketBudget,
    note: impl Into<String>,
) -> crate::r2o_volume::R2oPacketBudgetOutcome {
    crate::r2o_volume::R2oPacketBudgetOutcome {
        budget,
        note: note.into(),
    }
}

fn r2o_measure_http_packet_budget(
    stream: &mut StreamOwned<rustls::ClientConnection, R2oTlsTcpStream>,
    request: &[u8],
    budget: R2oFetchPhaseBudget,
    need: u32,
    mut connection_close: bool,
    packet_counter: &mut impl FnMut(&TcpStream) -> Option<u32>,
) -> crate::r2o_volume::R2oPacketBudgetOutcome {
    use crate::r2o_volume::R2oVolumePacketBudget as Budget;

    // C `budget_tcp`: `need = budget * 2` — поток должен перенести две
    // серии, а не один исходный ответ.
    let mut state = R2oBudgetTcpState::r2o_new(need);
    let need = state.need;
    let Some(mut packets) = packet_counter(&stream.sock.socket) else {
        return r2o_budget_say(
            Budget::NotApplicable,
            "пакеты потока не считаются (нет TCP_INFO data_segs) — бюджет не проверен",
        );
    };
    loop {
        if budget.deadline.is_some_and(|end| Instant::now() >= end) {
            return r2o_budget_say(Budget::NotMeasured, R2O_DISCOVERY_EXCHANGE_DEADLINE);
        }
        match state.r2o_step(Some(packets), connection_close) {
            R2oBudgetTcpAction::Uncountable => {
                return r2o_budget_say(
                    Budget::NotApplicable,
                    "пакеты потока не считаются (нет TCP_INFO data_segs) — бюджет не проверен",
                );
            }
            R2oBudgetTcpAction::Passed => {
                return r2o_budget_say(
                    Budget::Passed,
                    r2o_budget_passed_note(packets, need, state.requests),
                );
            }
            R2oBudgetTcpAction::ConnectionClose => {
                return r2o_budget_say(
                    Budget::NotApplicable,
                    r2o_budget_conn_close_note(state.requests, packets, need),
                );
            }
            R2oBudgetTcpAction::NotGrowing => {
                return r2o_budget_say(Budget::NotApplicable, r2o_budget_not_growing_note(packets));
            }
            R2oBudgetTcpAction::Repeat => {}
        }

        let repeat_deadline = budget
            .phase_end(Instant::now())
            .unwrap_or_else(Instant::now);
        let timed_out = |requests, packets, detail| {
            if budget.deadline == Some(repeat_deadline) {
                r2o_budget_say(Budget::NotMeasured, R2O_DISCOVERY_EXCHANGE_DEADLINE)
            } else {
                r2o_budget_say(
                    Budget::Cut,
                    r2o_budget_cut_note(requests, packets, need, detail),
                )
            }
        };
        let remaining = repeat_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return timed_out(state.requests, packets, "истёк срок ожидания повтора");
        }
        if stream
            .sock
            .socket
            .set_write_timeout(Some(remaining))
            .is_err()
        {
            return r2o_budget_say(
                Budget::NotApplicable,
                r2o_budget_replay_note(state.requests, false, "не удалось задать срок записи"),
            );
        }
        state.requests += 1;
        if stream
            .write_all(request)
            .and_then(|()| stream.flush())
            .is_err()
        {
            return r2o_budget_say(
                Budget::NotApplicable,
                r2o_budget_closed_note(state.requests, packets, need, "запись запроса не прошла"),
            );
        }
        let mut parser = HttpResponseParser::with_verify_header_capacity(false, 65_536);
        let _r2o_http_buffer = R2oHttpResponseBufferTracking::new();
        let mut buffer = [0_u8; 16 * 1024];
        let mut eof = false;
        while !parser.is_complete() && !parser.is_invalid() && !parser.is_halted() {
            let remaining = repeat_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return timed_out(state.requests, packets, "тайм-аут чтения повтора");
            }
            let silent_after = repeat_deadline
                .checked_sub(Duration::from_millis(20))
                .unwrap_or(repeat_deadline);
            if stream
                .sock
                .socket
                .set_read_timeout(Some(remaining))
                .is_err()
            {
                return r2o_budget_say(
                    Budget::NotApplicable,
                    r2o_budget_replay_note(state.requests, false, "не удалось задать срок чтения"),
                );
            }
            match stream.read(&mut buffer) {
                Ok(0) => {
                    eof = true;
                    parser.feed(&[], true);
                    break;
                }
                Ok(length) => parser.feed(&buffer[..length], false),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    // C `budget_tcp`: CUT только если срок истёк целиком
                    // (с допуском 20 мс); ранний тайм-аут — не измерение.
                    if Instant::now() < silent_after {
                        return r2o_budget_say(
                            Budget::NotApplicable,
                            r2o_budget_replay_note(
                                state.requests,
                                false,
                                "ранний тайм-аут чтения повтора",
                            ),
                        );
                    }
                    return timed_out(state.requests, packets, "тайм-аут чтения повтора");
                }
                Err(error) => {
                    return r2o_budget_say(
                        Budget::NotApplicable,
                        r2o_budget_replay_note(state.requests, false, &error.to_string()),
                    );
                }
            }
        }
        if parser.is_invalid() {
            return r2o_budget_say(
                Budget::NotApplicable,
                r2o_budget_replay_note(
                    state.requests,
                    r2o_http_local_limit(&parser),
                    r2o_http_error_reason(&parser),
                ),
            );
        }
        if !parser.is_complete() {
            return r2o_budget_say(
                Budget::NotApplicable,
                r2o_budget_closed_note(state.requests, packets, need, "ответ не дочитан"),
            );
        }
        connection_close = eof || r2o_http_connection_closes(parser.headers());
        let Some(current) = packet_counter(&stream.sock.socket) else {
            return r2o_budget_say(
                Budget::NotApplicable,
                r2o_budget_replay_note(state.requests, false, "счётчик пакетов пропал"),
            );
        };
        packets = current;
    }
}

#[cfg(not(target_os = "linux"))]
fn r2o_tcp_counters(_stream: &TcpStream) -> R2oTcpCounters {
    R2oTcpCounters::default()
}

fn header_value<'a>(headers: &'a [u8], expected: &'a [u8]) -> Option<&'a [u8]> {
    header_values(headers, expected).next()
}

fn header_values<'a>(headers: &'a [u8], expected: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    headers
        .split(|byte| *byte == b'\n')
        .skip(1)
        .filter_map(|line| line.strip_suffix(b"\r"))
        .filter_map(move |line| {
            let colon = line.iter().position(|byte| *byte == b':')?;
            line[..colon]
                .eq_ignore_ascii_case(expected)
                .then_some(trim_ascii(&line[colon + 1..]))
        })
}

fn r2o_fetch_same_origin_redirect(location: &str, host: &str) -> Option<String> {
    let value = location.as_bytes();
    if value
        .iter()
        .any(|&byte| byte <= 0x20 || byte == 0x7f || byte == b'#')
    {
        return None;
    }

    let mut path = value;
    if value.len() >= 8 && value[..8].eq_ignore_ascii_case(b"https://") {
        let authority_start = 8;
        let authority_end = value[authority_start..]
            .iter()
            .position(|&byte| matches!(byte, b'/' | b'?' | b'#'))
            .map_or(value.len(), |offset| authority_start + offset);
        let authority = &value[authority_start..authority_end];
        let same_host = authority.eq_ignore_ascii_case(host.as_bytes())
            || authority.len() == host.len() + 4
                && authority[..host.len()].eq_ignore_ascii_case(host.as_bytes())
                && authority[host.len()..].eq_ignore_ascii_case(b":443");
        if !same_host {
            return None;
        }
        path = &value[authority_end..];
        if path.first() == Some(&b'?') {
            let mut with_root = Vec::with_capacity(path.len() + 1);
            with_root.push(b'/');
            with_root.extend_from_slice(path);
            return String::from_utf8(with_root).ok();
        }
        if path.first() != Some(&b'/') {
            path = b"/";
        }
    } else if path.first() != Some(&b'/') {
        return None;
    }

    if path.is_empty()
        || path.len() >= 1024
        || path[0] != b'/'
        || path
            .iter()
            .any(|&byte| byte <= 0x20 || byte == 0x7f || byte == b'#')
    {
        return None;
    }
    String::from_utf8(path.to_vec()).ok()
}

fn r2o_fetch_external_https_redirect(status: u16, location: &[u8]) -> bool {
    if !matches!(status, 301 | 302 | 303 | 307 | 308)
        || location.len() < 9
        || !location[..8].eq_ignore_ascii_case(b"https://")
    {
        return false;
    }
    let authority_end = location[8..]
        .iter()
        .position(|&byte| matches!(byte, b'/' | b'?' | b'#'))
        .map_or(location.len(), |offset| offset + 8);
    let authority = &location[8..authority_end];
    let host_chars = authority
        .iter()
        .filter(|&&byte| byte.is_ascii_alphanumeric())
        .count();
    host_chars != 0
        && authority.iter().all(|&byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        })
        && location[authority_end..]
            .iter()
            .all(|&byte| byte > 0x20 && byte != 0x7f)
}

/// Исход и доказательство.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oHttpReplyResult {
    pub outcome: R2oFetchHttpOutcome,
    pub evidence: &'static str,
}

const R2O_HTTP_REPLY_NEUTRAL: R2oHttpReplyResult = R2oHttpReplyResult {
    outcome: R2oFetchHttpOutcome::Neutral,
    evidence: "",
};

/// Исход и строка-доказательство.
///
/// HTTP-search использует ту же классификацию тела/редиректа, что и проверка
/// страницы: без неё `403` с подписью РКН считался бы ответом сервера.
pub(crate) fn r2o_http_reply_classify(
    code: u16,
    location: &[u8],
    identity_encoding: bool,
    body: &[u8],
    total: u64,
) -> R2oHttpReplyResult {
    if code == 451 {
        return R2oHttpReplyResult {
            outcome: R2oFetchHttpOutcome::LegalDenial,
            evidence: "HTTP 451",
        };
    }
    if (200..300).contains(&code) || code == 304 {
        return R2oHttpReplyResult {
            outcome: R2oFetchHttpOutcome::Positive,
            evidence: "",
        };
    }
    if matches!(code, 301 | 302 | 303 | 307 | 308) {
        if let Some(host) = r2o_fetch_portal_location(location) {
            return R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::Blocked,
                evidence: host,
            };
        }
        return if location.first() == Some(&b'/')
            && location.get(1).is_some_and(|byte| *byte != b'/')
        {
            R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::Positive,
                evidence: "",
            }
        } else {
            R2O_HTTP_REPLY_NEUTRAL
        };
    }
    if !(400..=599).contains(&code) || !identity_encoding {
        return R2O_HTTP_REPLY_NEUTRAL;
    }
    if r2o_fetch_ascii_contains(body, b"access blocked by rkn") {
        return R2oHttpReplyResult {
            outcome: R2oFetchHttpOutcome::Blocked,
            evidence: "access blocked by rkn",
        };
    }
    if let Some(host) = r2o_fetch_body_portal(body, total) {
        return R2oHttpReplyResult {
            outcome: R2oFetchHttpOutcome::Blocked,
            evidence: host,
        };
    }
    R2O_HTTP_REPLY_NEUTRAL
}

#[cfg(test)]
fn r2o_fetch_http_outcome(
    status: u16,
    location: &[u8],
    identity_encoding: bool,
    body_prefix: &[u8],
    body_total: u64,
) -> R2oFetchHttpOutcome {
    r2o_http_reply_classify(status, location, identity_encoding, body_prefix, body_total).outcome
}

fn r2o_fetch_portal_location(location: &[u8]) -> Option<&'static str> {
    let mut authority = if location.len() >= 7 && location[..7].eq_ignore_ascii_case(b"http://") {
        &location[7..]
    } else if location.len() >= 8 && location[..8].eq_ignore_ascii_case(b"https://") {
        &location[8..]
    } else if location.starts_with(b"//") {
        &location[2..]
    } else {
        return None;
    };
    let end = authority
        .iter()
        .position(|&byte| matches!(byte, b'/' | b'?' | b'#') || byte <= 0x20)
        .unwrap_or(authority.len());
    authority = &authority[..end];
    if let Some(userinfo) = authority.iter().rposition(|&byte| byte == b'@') {
        authority = &authority[userinfo + 1..];
    }
    if let Some(colon) = authority.iter().rposition(|&byte| byte == b':')
        && colon + 1 < authority.len()
        && authority[colon + 1..].iter().all(u8::is_ascii_digit)
    {
        authority = &authority[..colon];
    }
    let authority = authority.strip_suffix(b".").unwrap_or(authority);
    [
        (b"eais.rkn.gov.ru" as &[u8], "eais.rkn.gov.ru"),
        (b"lawfilter.ertelecom.ru", "lawfilter.ertelecom.ru"),
        (b"blackhole.svyaztelecom.ru", "blackhole.svyaztelecom.ru"),
        (b"warning.rt.ru", "warning.rt.ru"),
        (b"warn.beeline.ru", "warn.beeline.ru"),
        (b"deny.megafon.ru", "deny.megafon.ru"),
    ]
    .into_iter()
    .find_map(|(known, name)| authority.eq_ignore_ascii_case(known).then_some(name))
}

fn r2o_fetch_ascii_contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn r2o_fetch_body_portal(body: &[u8], total: u64) -> Option<&'static str> {
    const PORTALS: [(&[u8], &str); 6] = [
        (b"eais.rkn.gov.ru", "eais.rkn.gov.ru"),
        (b"lawfilter.ertelecom.ru", "lawfilter.ertelecom.ru"),
        (b"blackhole.svyaztelecom.ru", "blackhole.svyaztelecom.ru"),
        (b"warning.rt.ru", "warning.rt.ru"),
        (b"warn.beeline.ru", "warn.beeline.ru"),
        (b"deny.megafon.ru", "deny.megafon.ru"),
    ];
    PORTALS.iter().find_map(|(portal, name)| {
        body.windows(portal.len())
            .enumerate()
            .any(|(start, window)| {
                if !window.eq_ignore_ascii_case(portal)
                    || start != 0 && r2o_fetch_http_host_char(body[start - 1])
                    || start + portal.len() == body.len() && total > body.len() as u64
                {
                    return false;
                }
                start + portal.len() == body.len()
                    || !r2o_fetch_http_host_char(body[start + portal.len()])
            })
            .then_some(*name)
    })
}

fn r2o_fetch_http_host_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

fn resolve_target(options: &FetchOptions) -> Result<SocketAddr, String> {
    let cdn_node = crate::discovery::cdn_node_cluster(&options.name).is_some();
    if let Some(ip) = options.ip {
        if crate::discovery::excluded(ip) && !cdn_node {
            return Err("Адрес исключён из Discovery".into());
        }
        return Ok(SocketAddr::new(ip, options.port));
    }
    (options.name.as_str(), options.port)
        .to_socket_addrs()
        .map_err(|error| format!("имя {} не разрешилось: {error}", options.name))?
        .find(|addr| !crate::discovery::excluded(addr.ip()) || cdn_node)
        .ok_or_else(|| format!("для имени {} не найден адрес", options.name))
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        Err("срок ожидания TLS/HTTP-запроса истёк".into())
    } else {
        Ok(duration)
    }
}

fn set_deadline(stream: &TcpStream, deadline: Instant) -> Result<(), String> {
    let timeout = remaining(deadline)?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|error| format!("не удалось задать срок ожидания сокета: {error}"))
}

#[derive(Debug)]
pub(crate) struct ConnectTargetError {
    pub(crate) source: io::Error,
    pub(crate) local_refusal: bool,
}

impl ConnectTargetError {
    fn ordinary(source: io::Error) -> Self {
        Self {
            source,
            local_refusal: false,
        }
    }

    fn local_refusal(source: io::Error) -> Self {
        Self {
            source,
            local_refusal: true,
        }
    }
}

impl From<io::Error> for ConnectTargetError {
    fn from(source: io::Error) -> Self {
        Self::ordinary(source)
    }
}

impl std::fmt::Display for ConnectTargetError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

pub(crate) fn connect_target(
    address: SocketAddr,
    mark: Option<u32>,
    timeout: Duration,
) -> Result<TcpStream, ConnectTargetError> {
    if let Some(mark) = effective_mark(mark) {
        return connect_marked(address, mark, timeout);
    }
    TcpStream::connect_timeout(&address, timeout).map_err(Into::into)
}

#[cfg(target_os = "linux")]
fn connect_marked(
    address: SocketAddr,
    mark: u32,
    timeout: Duration,
) -> Result<TcpStream, ConnectTargetError> {
    connect_marked_with_setter(address, mark, timeout, |fd, mark| {
        set_socket_option(fd, libc::SOL_SOCKET, SO_MARK, mark as libc::c_int)
    })
}

#[cfg(target_os = "linux")]
fn connect_marked_with_setter(
    address: SocketAddr,
    mark: u32,
    timeout: Duration,
    set_mark: impl FnOnce(std::os::fd::RawFd, u32) -> io::Result<()>,
) -> Result<TcpStream, ConnectTargetError> {
    use std::os::fd::RawFd;

    let domain = if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let raw_fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::IPPROTO_TCP,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned.as_raw_fd();
    set_mark(fd, mark).map_err(ConnectTargetError::local_refusal)?;
    set_socket_option(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
    let connect_result = connect_socket(fd, address)?;
    if connect_result != 0 {
        let error = io::Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(libc::EINPROGRESS | libc::EALREADY | libc::EINTR)
        ) {
            return Err(error.into());
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "слишком долгий срок"))?;
        let mut poll_descriptor = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(
                    io::Error::new(io::ErrorKind::TimedOut, "истёк срок подключения").into(),
                );
            }
            let millis = remaining.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
            let result = unsafe { libc::poll(&mut poll_descriptor, 1, millis) };
            if result > 0 {
                break;
            }
            if result == 0 {
                continue;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
        let mut socket_error: libc::c_int = 0;
        let mut length = std::mem::size_of_val(&socket_error) as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut socket_error as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error().into());
        }
        if socket_error != 0 {
            return Err(io::Error::from_raw_os_error(socket_error).into());
        }
    }
    let fd: RawFd = owned.into_raw_fd();
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(not(target_os = "linux"))]
fn connect_marked(
    _address: SocketAddr,
    _mark: u32,
    _timeout: Duration,
) -> Result<TcpStream, ConnectTargetError> {
    Err(ConnectTargetError::local_refusal(io::Error::new(
        io::ErrorKind::Unsupported,
        "метка SO_MARK доступна только в Linux",
    )))
}

#[cfg(target_os = "linux")]
fn set_socket_option(
    fd: libc::c_int,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn connect_socket(fd: libc::c_int, address: SocketAddr) -> io::Result<libc::c_int> {
    match address {
        SocketAddr::V4(address) => {
            let raw = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            let result = unsafe {
                libc::connect(
                    fd,
                    (&raw as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&raw) as libc::socklen_t,
                )
            };
            Ok(result)
        }
        SocketAddr::V6(address) => {
            let raw = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            };
            let result = unsafe {
                libc::connect(
                    fd,
                    (&raw as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of_val(&raw) as libc::socklen_t,
                )
            };
            Ok(result)
        }
    }
}

#[cfg(test)]
mod address_verifier_tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn адресный_verifier_завершает_tls_и_не_отправляет_http() {
        for (bind, tls12) in [
            ("127.0.0.1:0", false),
            ("127.0.0.1:0", true),
            ("[::1]:0", false),
            ("[::1]:0", true),
        ] {
            let listener = TcpListener::bind(bind).unwrap();
            let address = listener.local_addr().unwrap();
            let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certificate.serialize_private_key_der(),
            ));
            let versions = if tls12 {
                &[&rustls::version::TLS12][..]
            } else {
                &[&rustls::version::TLS13][..]
            };
            let mut config = rustls::ServerConfig::builder_with_protocol_versions(versions)
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(certificate.serialize_der().unwrap())],
                    key,
                )
                .unwrap();
            config.alpn_protocols = vec![b"h2".to_vec()];
            config.send_tls13_tickets = 0;
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
                while connection.is_handshaking() {
                    connection.complete_io(&mut socket).unwrap();
                }
                assert!(connection.server_name().is_none());
                assert_eq!(connection.alpn_protocol(), Some(b"h2".as_slice()));
                let mut stream = rustls::StreamOwned::new(connection, socket);
                let mut byte = [0; 1];
                match stream.read(&mut byte) {
                    Ok(0) => {}
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                    other => panic!("адресная TLS-проба отправила прикладные байты: {other:?}"),
                }
            });
            let options = FetchOptions {
                name: address.ip().to_string(),
                ip: Some(address.ip()),
                port: address.port(),
                path: "/".into(),
                deadline: Duration::from_secs(2),
                tls12,
                wire_len: None,
                mark: None,
            };
            let result = r2o_verify_tls_address_connected_stream_with_alpn(
                &options,
                TcpStream::connect(address).unwrap(),
                &[b"h2".to_vec()],
                Duration::from_secs(2),
            )
            .unwrap();
            server.join().unwrap();
            assert!(result.handshake_verified);
            assert!(!result.application_verified);
            assert!(!result.complete);
            assert_eq!(result.status, 0);
            assert_eq!(result.body_bytes, 0);
            assert_eq!(result.peer_name_ok, None);
            assert_eq!(result.tls, Some(if tls12 { "1.2" } else { "1.3" }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r2o_volume::R2oVolumeRxEncoding;

    #[test]
    fn нулевая_tcp_метка_означает_обычный_непомеченный_сокет() {
        assert_eq!(effective_mark(None), None);
        assert_eq!(effective_mark(Some(0)), None);
        assert_eq!(effective_mark(Some(0x2f)), Some(0x2f));
    }

    fn response_for_classification(
        status: u16,
        http_outcome: R2oFetchHttpOutcome,
        complete: bool,
        application_verified: bool,
    ) -> FetchResult {
        FetchResult {
            address: "127.0.0.1:443".parse().unwrap(),
            local_port: 0,
            tls: Some("1.3"),
            peer_name_ok: None,
            ech_accepted: None,
            status,
            http_outcome,
            cloudflare_challenge: false,
            body_bytes: 20 * 1024,
            body_expected: Some(20 * 1024),
            body_has_length: true,
            location: String::new(),
            chunked: false,
            gzip: false,
            complete,
            application_verified,
            rtc_transport: R2oRtcTransport::NotMeasured,
            handshake_verified: false,
            connection_close: false,
            dns_probe: None,
            dns_reply: false,
            elapsed: Duration::ZERO,
            reason: None,
            r2o_volume_observation: crate::r2o_volume::R2oVolumeObservation::default(),
            budget_note: None,
            r2o_resources: Vec::new(),
        }
    }

    #[test]
    fn rx_probe_повторяет_только_рукопожатие_как_c() {
        let mut result = response_for_classification(0, R2oFetchHttpOutcome::Neutral, false, false);
        result.handshake_verified = false;
        result.r2o_volume_observation.name_valid = true;
        result.r2o_volume_observation.negotiated_tls = Some(0x0304);
        assert!(
            !r2o_fetch_rx_probe_needs_repeat(&result),
            "status 0 без рукопожатия — transport, C не повторяет"
        );
        result.handshake_verified = true;
        assert!(
            r2o_fetch_rx_probe_needs_repeat(&result),
            "status 0 с рукопожатием — C повторяет"
        );

        let mut early =
            response_for_classification(200, R2oFetchHttpOutcome::Neutral, false, false);
        early.body_bytes = 128;
        early.body_expected = Some(20 * 1024);
        early.r2o_volume_observation.name_valid = true;
        early.r2o_volume_observation.negotiated_tls = Some(0x0303);
        assert!(
            r2o_fetch_rx_probe_needs_repeat(&early),
            "ранний неполный 2xx повторяется"
        );
    }

    #[test]
    fn volume_tls_unavailable_matches_transport_without_status() {
        assert!(!r2o_volume_error_is_tls_unavailable(
            "нет TCP к 127.0.0.1:443: Connection refused"
        ));
        assert!(!r2o_volume_error_is_tls_unavailable(
            "dial tcp 127.0.0.1:443: i/o timeout"
        ));
        assert!(r2o_volume_error_is_tls_unavailable(
            "TLS-рукопожатие не завершилось: unexpected eof"
        ));
    }

    #[test]
    fn rx_short_восстанавливается_при_tls_или_unmeasured_повторе_как_c() {
        let retry = |tls_unavailable: bool,
                     unmeasured: bool,
                     evidence: bool,
                     short_bytes: Option<u64>| R2oFetchVolumeRxResult {
            rx_tls_unavailable: tls_unavailable,
            rx_unmeasured: unmeasured,
            evidence: evidence.then(|| crate::r2o_volume::R2oVolumeRxEvidence {
                domain: crate::r2o_volume::R2oVolumeRxDomain::HttpBody,
                cut_kb: 16,
                expected_kb: 20,
                cut_packets: 0,
                compressed_complete: true,
                reason: "обрыв доказан".into(),
            }),
            short_bytes,
            ..Default::default()
        };
        assert!(r2o_volume_retry_keeps_short(&retry(
            true, false, false, None
        )));
        assert!(r2o_volume_retry_keeps_short(&retry(
            false, true, false, None
        )));
        assert!(!r2o_volume_retry_keeps_short(&retry(
            true, false, true, None
        )));
        assert!(!r2o_volume_retry_keeps_short(&retry(
            false,
            true,
            false,
            Some(128)
        )));
        assert!(!r2o_volume_retry_keeps_short(&retry(
            false, false, false, None
        )));
    }

    #[test]
    fn volume_identity_reason_matches_c_format() {
        let mut result =
            response_for_classification(403, R2oFetchHttpOutcome::Blocked, true, false);
        result.body_bytes = 243;
        result.body_expected = Some(0);
        result.reason = Some("forbidden".into());
        result.r2o_volume_observation.negotiated_tls = Some(0x0304);
        result.r2o_volume_observation.rx_tls_wire_bytes = 777;
        result.r2o_volume_observation.rx_tls_record_missing = 12;
        assert_eq!(
            r2o_volume_identity_reason(&result),
            "identity-1 HTTP 403, тело 243/0, complete=1, TLS=0304 wire=777 missing=12: forbidden"
        );
    }

    #[test]
    fn http_отказы_не_становятся_прямым_ответом_или_подсказками_ресурсов() {
        let accepted = response_for_classification(200, R2oFetchHttpOutcome::Neutral, true, true);
        assert!(r2o_fetch_result_is_direct_complete(&accepted));
        assert!(r2o_fetch_result_can_remember_resources(&accepted));

        for outcome in [
            R2oFetchHttpOutcome::Blocked,
            R2oFetchHttpOutcome::LegalDenial,
        ] {
            let refusal = response_for_classification(200, outcome, true, false);
            assert!(!r2o_fetch_result_is_direct_complete(&refusal));
            assert!(!r2o_fetch_result_can_remember_resources(&refusal));
        }

        let incomplete =
            response_for_classification(200, R2oFetchHttpOutcome::Neutral, false, false);
        assert!(!r2o_fetch_result_is_direct_complete(&incomplete));
        assert!(!r2o_fetch_result_can_remember_resources(&incomplete));

        let missing_page =
            response_for_classification(404, R2oFetchHttpOutcome::Neutral, true, true);
        assert!(!r2o_fetch_result_is_direct_complete(&missing_page));
        assert!(!r2o_fetch_result_can_remember_resources(&missing_page));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ошибка_установки_tcp_метки_классифицируется_как_локальный_отказ() {
        let error = connect_marked_with_setter(
            "127.0.0.1:443".parse().unwrap(),
            0x2f,
            Duration::from_secs(1),
            |_, _| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "тестовый отказ SO_MARK",
                ))
            },
        )
        .unwrap_err();

        assert!(error.local_refusal);
        assert_eq!(error.source.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn запрос_проверки_передаёт_выбранное_кодирование() {
        let identity = build_request("example.com", "/", R2oFetchEncoding::Identity, None);
        let gzip = build_request("example.com", "/", R2oFetchEncoding::Gzip, None);
        let gzip_deflate = build_request("example.com", "/", R2oFetchEncoding::GzipDeflate, None);

        assert!(
            identity
                .windows(b"Accept-Encoding: identity".len())
                .any(|window| window == b"Accept-Encoding: identity")
        );
        assert!(
            gzip.windows(b"Accept-Encoding: gzip".len())
                .any(|window| window == b"Accept-Encoding: gzip")
        );
        assert!(
            gzip_deflate
                .windows(b"Accept-Encoding: gzip, deflate".len())
                .any(|window| window == b"Accept-Encoding: gzip, deflate")
        );
    }

    #[test]
    fn doh_request_is_post_with_dns_message_body() {
        let query = crate::dns_health::dns_query_message(crate::dns_health::DNS_QUERY_ID_DOH);
        let request = build_request(
            "dns.example",
            "/dns-query",
            R2oFetchEncoding::Identity,
            Some(&crate::dns_health::DohQuery::Message(query.clone())),
        );
        assert!(request.starts_with(b"POST /dns-query HTTP/1.1\r\nHost: dns.example\r\n"));
        assert!(
            request
                .windows(b"Accept: application/dns-message".len())
                .any(|window| window == b"Accept: application/dns-message")
        );
        assert!(
            request
                .windows(b"Content-Type: application/dns-message".len())
                .any(|window| window == b"Content-Type: application/dns-message")
        );
        let content_length = format!("Content-Length: {}", query.len());
        assert!(
            request
                .windows(content_length.len())
                .any(|window| window == content_length.as_bytes())
        );
        assert!(request.ends_with(&query));
        // Потокобезопасный setter нужен потому, что fetch идёт в worker'е
        // Discovery; после запроса он обязан сброситься.
        r2o_fetch_doh_query_set(
            Some(crate::dns_health::DohQuery::Message(query.clone())),
            None,
        );
        assert_eq!(
            r2o_fetch_doh_query().map(|query| query.body),
            Some(crate::dns_health::DohQuery::Message(query.clone()))
        );
        let mut options = FetchOptions {
            name: "dns.example".into(),
            ip: None,
            port: 443,
            path: "/dns-query?token=secret".into(),
            deadline: Duration::from_secs(1),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        assert!(options.validate().is_ok(), "DoH допускает query в path");
        r2o_fetch_doh_query_set(None, None);
        assert!(r2o_fetch_doh_query().is_none());
        assert!(
            options.validate().is_err(),
            "обычный GET query не допускает"
        );
        options.path = "/".into();
        assert!(options.validate().is_ok());
    }

    #[test]
    fn doh_fetch_marks_valid_dns_reply_and_rejects_invalid_body() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::io::Read;
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let query = crate::dns_health::dns_query_message(crate::dns_health::DNS_QUERY_ID_DOH);
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[6..8].copy_from_slice(&1_u16.to_be_bytes());
        reply.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть DoH-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять DoH-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            let mut content_length = 0usize;
            loop {
                let length = stream.read(&mut buffer).expect("прочитать DoH-запрос");
                if length == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..length]);
                if let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    if content_length == 0
                        && let Some(header) = request[..header_end]
                            .split(|byte| *byte == b'\n')
                            .find(|line| line.to_ascii_lowercase().starts_with(b"content-length:"))
                    {
                        content_length = std::str::from_utf8(header)
                            .ok()
                            .and_then(|line| line.split(':').nth(1))
                            .and_then(|value| value.trim().parse().ok())
                            .unwrap_or(0);
                    }
                    if request.len() >= header_end + 4 + content_length {
                        break;
                    }
                }
            }
            request_sender.send(request).unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(&reply).unwrap();
            stream.flush().unwrap();
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/dns-query".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        r2o_fetch_doh_query_set(
            Some(crate::dns_health::DohQuery::Message(query.clone())),
            None,
        );
        let result = r2o_fetch_with_roots_and_encoding(&options, R2oFetchEncoding::Identity, roots);
        r2o_fetch_doh_query_set(None, None);
        let request = request_receiver.recv().expect("получить DoH-запрос");
        server.join().unwrap();
        let result = result.expect("DoH fetch должен завершиться");
        assert!(request.starts_with(b"POST /dns-query HTTP/1.1\r\n"));
        assert!(request.ends_with(&query));
        assert_eq!(result.dns_probe, Some(crate::fetch::DnsTcpProtocol::Doh));
        assert!(result.dns_reply, "{}", result.reason.unwrap_or_default());
        assert_eq!(result.status, 200);
        assert!(result.application_verified);

        // Невалидное тело: DoH-проба не выдаёт DNS-ответ и не подтверждает
        // приложение, даже если HTTP 200.
        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть DoH-приёмник");
        let address = listener.local_addr().unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots_invalid = RootCertStore::empty();
        roots_invalid.add(certificate_der).unwrap();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять DoH-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut buffer = [0_u8; 4096];
            let _ = stream.read(&mut buffer);
            let response =
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope";
            stream.write_all(response).unwrap();
            stream.flush().unwrap();
        });
        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/dns-query".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        r2o_fetch_doh_query_set(Some(crate::dns_health::DohQuery::Message(query)), None);
        let result =
            r2o_fetch_with_roots_and_encoding(&options, R2oFetchEncoding::Identity, roots_invalid);
        r2o_fetch_doh_query_set(None, None);
        server.join().unwrap();
        let result = result.expect("DoH fetch с невалидным телом завершается");
        assert_eq!(result.dns_probe, Some(crate::fetch::DnsTcpProtocol::Doh));
        assert!(!result.dns_reply);
        assert!(!result.application_verified);
    }

    #[test]
    fn doh_http2_health_and_connected_fetch_require_the_dns_reply() {
        use crate::dns_health::{DNS_QUERY_ID_DOH, DnsHealthFailure, DohQuery, dns_query_message};
        use bytes::Bytes;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use sha2::{Digest, Sha256};
        use std::net::TcpListener;
        use std::sync::Arc;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(certificate.serialize_der().unwrap());
        let (_, leaf) = x509_parser::parse_x509_certificate(der.as_ref()).unwrap();
        let pin: [u8; 32] = Sha256::digest(leaf.tbs_certificate.subject_pki.raw).into();
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    certificate.serialize_private_key_der(),
                )),
            )
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let mut roots = RootCertStore::empty();
        roots.add(der).unwrap();
        let query = dns_query_message(DNS_QUERY_ID_DOH);
        let mut dns_reply = query.clone();
        dns_reply[2..4].copy_from_slice(&[0x81, 0x80]);
        dns_reply[6..8].copy_from_slice(&[0, 1]);
        dns_reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 8]);
        let mut wrong_id = dns_reply.clone();
        wrong_id[1] ^= 1;
        let json_reply = r#"{"Status":0,"TC":false,"Question":[{"name":"example.com.","type":1}],"Answer":[{"name":"example.com.","type":1,"data":"192.0.2.8"}]}"#;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let path = "/dns-query?route=%2Fprobe&profile=one";
        let expected_query = query.clone();
        let server = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(12), async {
                        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                        let (connection, _) = listener.accept().await.unwrap();
                        assert!(acceptor.accept(connection).await.is_err());
                        for (json, status, body) in [
                            (false, 200, dns_reply.clone()),
                            (false, 200, wrong_id.clone()),
                            (false, 403, Vec::new()),
                            (false, 200, vec![0; crate::dns_health::DOH_BODY_MAX + 1]),
                            (false, 200, dns_reply),
                            (false, 200, wrong_id),
                            (true, 200, json_reply.as_bytes().to_vec()),
                            (true, 200, json_reply.as_bytes().to_vec()),
                            (
                                true,
                                200,
                                json_reply
                                    .replacen("example.com.", "wrong.example.", 1)
                                    .into_bytes(),
                            ),
                        ] {
                            let (socket, _) = listener.accept().await.unwrap();
                            let tls = acceptor.accept(socket).await.unwrap();
                            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                            let mut connection = h2::server::handshake(tls).await.unwrap();
                            let (request, mut respond) =
                                connection.accept().await.unwrap().unwrap();
                            assert_eq!(
                                request.uri().authority().unwrap().as_str(),
                                format!("localhost:{}", address.port())
                            );
                            let expected = if json {
                                assert_eq!(request.method(), http::Method::GET);
                                assert_eq!(
                                    request.uri().path_and_query().unwrap().as_str(),
                                    format!("{path}&name=example.com&type=1")
                                );
                                assert_eq!(
                                    request.headers()[http::header::ACCEPT],
                                    "application/dns-json"
                                );
                                assert!(
                                    request
                                        .headers()
                                        .get(http::header::CONTENT_LENGTH)
                                        .is_none()
                                );
                                Vec::new()
                            } else {
                                assert_eq!(request.method(), http::Method::POST);
                                assert_eq!(request.uri().path_and_query().unwrap().as_str(), path);
                                assert_eq!(
                                    request.headers()[http::header::CONTENT_TYPE],
                                    "application/dns-message"
                                );
                                expected_query.clone()
                            };
                            let reply_task = tokio::spawn(async move {
                                let mut received = Vec::new();
                                let mut stream = request.into_body();
                                while let Some(chunk) = stream.data().await {
                                    received.extend_from_slice(&chunk.unwrap());
                                }
                                assert_eq!(received, expected);
                                let response = http::Response::builder()
                                    .status(status)
                                    .header(
                                        http::header::CONTENT_TYPE,
                                        if json {
                                            "application/dns-json"
                                        } else {
                                            "application/dns-message"
                                        },
                                    )
                                    .body(())
                                    .unwrap();
                                respond
                                    .send_response(response, false)
                                    .unwrap()
                                    .send_data(Bytes::from(body), true)
                                    .unwrap();
                            });
                            while connection.accept().await.is_some_and(|next| next.is_ok()) {}
                            reply_task.await.unwrap();
                        }
                        let (socket, _) = listener.accept().await.unwrap();
                        assert!(acceptor.accept(socket).await.is_err());
                    })
                    .await
                    .unwrap();
                });
        });
        let mut service = r2o_core::dns_config::DnsService {
            protocol: "doh".into(),
            host: address.ip().to_string(),
            sni: "wrong.local".into(),
            port: address.port(),
            path: path.into(),
            ..Default::default()
        };
        let probe = |service: &r2o_core::dns_config::DnsService| {
            crate::dns_health::probe_dns_health_with_roots(
                service,
                None,
                Duration::from_secs(2),
                Arc::new(roots.clone()),
            )
        };
        assert_eq!(probe(&service).failure, Some(DnsHealthFailure::Certificate));
        service.sni = "localhost".into();
        for (status, failure) in [
            (200, None),
            (200, Some(DnsHealthFailure::DnsResponse)),
            (403, Some(DnsHealthFailure::Server)),
            (200, Some(DnsHealthFailure::DnsResponse)),
        ] {
            let result = probe(&service);
            assert_eq!(result.http_status, status, "{result:?}");
            assert_eq!(result.failure, failure, "{result:?}");
            assert_eq!(result.dns_reply, failure.is_none());
            assert_eq!(result.answer_rtt_ms.is_some(), failure.is_none());
        }
        let options = FetchOptions {
            name: service.sni,
            port: address.port(),
            ip: Some(address.ip()),
            path: path.into(),
            deadline: Duration::from_secs(2),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let mut json_service = r2o_core::dns_config::parse_keenetic(&format!(
            "proxy-https:\nserver-https:\n  uri: https://localhost:{}{path}\n  format: json\n",
            address.port(),
        ))
        .remove(0);
        json_service.host = address.ip().to_string();
        for (query, valid) in [
            (DohQuery::Message(query.clone()), true),
            (DohQuery::Message(query.clone()), false),
            (DohQuery::Json, true),
            (DohQuery::Json, false),
        ] {
            if query == DohQuery::Json && valid {
                let result = probe(&json_service);
                assert!(result.dns_reply, "{result:?}");
                assert!(result.reason.contains("JSON (HTTP/2)"));
            }
            let socket = TcpStream::connect(address).unwrap();
            let local_port = socket.local_addr().unwrap().port();
            r2o_fetch_doh_query_set(Some(query), Some(pin));
            let fetch = r2o_fetch_connected_stream_with_roots_and_encoding(
                &options,
                socket,
                address,
                Instant::now(),
                R2oFetchEncoding::Identity,
                RootCertStore::empty(),
                None,
                None,
                None,
            );
            r2o_fetch_doh_query_set(None, None);
            let fetch = fetch.unwrap();
            assert_eq!(fetch.local_port, local_port);
            assert_eq!(fetch.status, 200);
            assert_eq!(fetch.verified_dns_reply(), valid, "{fetch:?}");
            assert_eq!(fetch.application_verified, valid);
        }
        let socket = TcpStream::connect(address).unwrap();
        r2o_fetch_doh_query_set(
            Some(crate::dns_health::DohQuery::Message(query)),
            Some([0; 32]),
        );
        let rejected = r2o_fetch_connected_stream_with_roots_and_encoding(
            &options,
            socket,
            address,
            Instant::now(),
            R2oFetchEncoding::Identity,
            roots,
            None,
            None,
            None,
        );
        r2o_fetch_doh_query_set(None, None);
        assert!(rejected.unwrap_err().contains("SPKI"));
        server.join().unwrap();
    }

    #[test]
    fn dot_fetch_exchanges_length_prefixed_dns_and_marks_reply() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::io::Read;
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let query = crate::dns_health::dns_query_message(1);
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[6..8].copy_from_slice(&1_u16.to_be_bytes());
        reply.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть DoT-приёмник");
        let address = listener.local_addr().unwrap();
        let (frame_sender, frame_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять DoT-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut length = [0_u8; 2];
            stream.read_exact(&mut length).expect("прочитать длину");
            let mut frame = vec![0_u8; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut frame).expect("прочитать DNS-кадр");
            frame_sender.send(frame).unwrap();
            stream
                .write_all(&(reply.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
            stream.flush().unwrap();
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let frame = {
            let mut frame = (query.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&query);
            frame
        };
        r2o_fetch_dot_query_set(Some(frame.clone()), None);
        let result = r2o_fetch_with_roots_and_encoding(&options, R2oFetchEncoding::Identity, roots);
        r2o_fetch_dot_query_set(None, None);
        let received = frame_receiver.recv().expect("получить DoT-кадр");
        server.join().unwrap();
        let result = result.expect("DoT fetch должен завершиться");
        assert_eq!(received, query);
        assert_eq!(result.dns_probe, Some(crate::fetch::DnsTcpProtocol::Dot));
        assert!(result.dns_reply, "{}", result.reason.unwrap_or_default());
        assert!(result.application_verified);
        assert_eq!(result.status, 0);
    }

    #[test]
    fn обычный_verifier_выбирает_кодирование_по_наличию_ресурсного_пути() {
        assert_eq!(
            r2o_verification_encoding("/"),
            R2oFetchEncoding::GzipDeflate
        );
        assert_eq!(
            r2o_verification_encoding("/css/site.css"),
            R2oFetchEncoding::Identity
        );
    }

    #[test]
    fn verifier_объёмного_кандидата_выбирает_identity_только_при_rx_обрыве() {
        assert_eq!(
            r2o_volume_candidate_encoding("/", false),
            R2oFetchEncoding::GzipDeflate
        );
        assert_eq!(
            r2o_volume_candidate_encoding("/", true),
            R2oFetchEncoding::Identity
        );
        assert_eq!(
            r2o_volume_candidate_encoding("/css/site.css", false),
            R2oFetchEncoding::Identity
        );
    }

    #[test]
    fn layered_rx_candidate_sequence() {
        use crate::r2o_volume::{
            R2oVolumeObservation, R2oVolumeRxEncoding, r2o_volume_rx_evidence,
            r2o_volume_rx_layered_repeat_agrees,
        };

        let observations = include_str!("../tests/fixtures/layered_rx.tsv")
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(|line| {
                let fields = line
                    .split_whitespace()
                    .map(|field| field.parse::<u64>().expect("числовое поле fixture"))
                    .collect::<Vec<_>>();
                assert_eq!(fields.len(), 8);
                R2oVolumeObservation {
                    status: fields[0] as u16,
                    body_complete: fields[1] != 0,
                    body_encoding: match fields[2] {
                        0 => R2oVolumeRxEncoding::Identity,
                        1 => R2oVolumeRxEncoding::Gzip,
                        _ => panic!("неизвестное кодирование fixture"),
                    },
                    body_framing_valid: fields[3] != 0,
                    body_has_length: fields[4] != 0,
                    body_chunked: fields[5] != 0,
                    body_expected: fields[6],
                    body_bytes: fields[7],
                    ..R2oVolumeObservation::default()
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(observations.len(), 3);
        assert!(r2o_volume_rx_layered_repeat_agrees(
            &observations[0],
            &observations[1]
        ));
        assert!(
            r2o_volume_rx_evidence(&observations[0], &observations[1], &observations[2]).is_some()
        );

        let encodings = (0..3)
            .map(|phase| r2o_layered_rx_candidate_encoding(phase).expect("d2o layered RX phase"))
            .map(|encoding| match encoding {
                R2oFetchEncoding::Identity => "identity",
                R2oFetchEncoding::Gzip => "gzip",
                other => panic!("неожиданное кодирование layered RX: {other:?}"),
            })
            .collect::<Vec<_>>()
            .join(",");
        let output = format!("encodings={encodings};cut=1;phase-reset=1\n");
        if let Ok(path) = std::env::var("R2O_LAYERED_RX_DIFF_OUTPUT") {
            std::fs::write(path, output).expect("записать C/Rust differential output");
        }
    }

    #[test]
    fn сканирование_ресурсов_доступно_только_для_identity_html_без_challenge() {
        let html = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n";
        assert!(r2o_fetch_resource_scan_allowed(200, html));
        assert!(!r2o_fetch_resource_scan_allowed(
            200,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n"
        ));
        assert!(!r2o_fetch_resource_scan_allowed(
            200,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\ncf-mitigated: challenge\r\n\r\n"
        ));
        assert!(!r2o_fetch_resource_scan_allowed(
            200,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\n"
        ));
        assert!(!r2o_fetch_resource_scan_allowed(403, html));
    }

    #[test]
    fn r2o_fetch_отличает_точный_cf_challenge_от_похожих_заголовков() {
        assert!(r2o_fetch_is_cloudflare_challenge(
            b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\n\r\n"
        ));
        assert!(!r2o_fetch_is_cloudflare_challenge(
            b"HTTP/1.1 403 Forbidden\r\nx-cf-mitigated: challenge\r\n\r\n"
        ));
        assert!(!r2o_fetch_is_cloudflare_challenge(
            b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: not-a-challenge\r\n\r\n"
        ));
    }

    #[test]
    fn классификатор_кодирования_отвергает_неизвестную_и_составную_форму() {
        assert_eq!(
            r2o_fetch_body_encoding(b"HTTP/1.1 200 OK\r\n\r\n"),
            R2oVolumeRxEncoding::Identity
        );
        assert_eq!(
            r2o_fetch_body_encoding(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"),
            R2oVolumeRxEncoding::Gzip
        );
        assert_eq!(
            r2o_fetch_body_encoding(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip, br\r\n\r\n"),
            R2oVolumeRxEncoding::Other
        );
        assert_eq!(
            r2o_fetch_body_encoding(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n\r\n"
            ),
            R2oVolumeRxEncoding::Other
        );
    }

    #[test]
    fn same_origin_redirects_are_safe_and_portals_match_donor_signatures() {
        assert_eq!(
            r2o_fetch_same_origin_redirect("/next?q=1", "example.com").as_deref(),
            Some("/next?q=1")
        );
        assert_eq!(
            r2o_fetch_same_origin_redirect("https://EXAMPLE.com:443/next", "example.com")
                .as_deref(),
            Some("/next")
        );
        assert_eq!(
            r2o_fetch_same_origin_redirect("https://example.com?next=1", "example.com").as_deref(),
            Some("/?next=1")
        );
        assert_eq!(
            r2o_fetch_same_origin_redirect("https://example.com", "example.com").as_deref(),
            Some("/")
        );
        assert_eq!(
            r2o_fetch_same_origin_redirect("https://example.com:443?x=1", "example.com").as_deref(),
            Some("/?x=1")
        );
        assert!(
            r2o_fetch_same_origin_redirect(&format!("/{}", "a".repeat(1023)), "example.com")
                .is_none()
        );
        assert!(r2o_fetch_same_origin_redirect("/next\x7f", "example.com").is_none());
        assert!(r2o_fetch_same_origin_redirect("https://other.example/", "example.com").is_none());
        assert!(r2o_fetch_same_origin_redirect("/next#fragment", "example.com").is_none());
        assert!(r2o_fetch_same_origin_redirect("/bad path", "example.com").is_none());
        assert!(r2o_fetch_external_https_redirect(
            302,
            b"https://other.example/next"
        ));
        assert!(!r2o_fetch_external_https_redirect(
            300,
            b"https://other.example/next"
        ));

        assert_eq!(
            r2o_fetch_http_outcome(
                302,
                b"https://user@WARNING.RT.RU.:443/blocked",
                true,
                &[],
                0,
            ),
            R2oFetchHttpOutcome::Blocked
        );
        assert_eq!(
            r2o_fetch_http_outcome(302, b"https://warning.rt.ru.evil.example/", true, &[], 0),
            R2oFetchHttpOutcome::Neutral
        );
        assert_eq!(
            r2o_fetch_http_outcome(302, b"/login", true, &[], 0),
            R2oFetchHttpOutcome::Positive
        );
        assert_eq!(
            r2o_fetch_http_outcome(403, b"", true, b"Access Blocked By RKN", 21),
            R2oFetchHttpOutcome::Blocked
        );
        assert_eq!(
            r2o_fetch_http_outcome(403, b"", true, b"eais.rkn.gov.ru", 15),
            R2oFetchHttpOutcome::Blocked
        );
        assert_eq!(
            r2o_fetch_http_outcome(403, b"", true, b"eais.rkn.gov.ru", 16),
            R2oFetchHttpOutcome::Neutral
        );
        assert_eq!(
            r2o_fetch_http_outcome(403, b"", false, b"access blocked by rkn", 21),
            R2oFetchHttpOutcome::Neutral
        );
        assert_eq!(
            r2o_fetch_http_outcome(403, b"", true, b"xnot-eais.rkn.gov.ru", 20),
            R2oFetchHttpOutcome::Neutral
        );
        assert_eq!(
            r2o_fetch_http_outcome(451, b"", true, &[], 0),
            R2oFetchHttpOutcome::LegalDenial
        );

        let mut body = crate::r2o_resource::R2oResourceBodyTap::new_body_only(true);
        body.feed(b"5\r\neais.");
        body.feed(b"\r\nA\r\nrkn.gov.ru\r\n0\r\n\r\n");
        assert_eq!(body.prefix(), b"eais.rkn.gov.ru");
    }

    #[test]
    fn http_reply_classify_preserves_c_evidence() {
        assert_eq!(
            r2o_http_reply_classify(451, b"", true, &[], 0),
            R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::LegalDenial,
                evidence: "HTTP 451",
            }
        );
        assert_eq!(
            r2o_http_reply_classify(200, b"", true, &[], 0),
            R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::Positive,
                evidence: "",
            }
        );
        assert_eq!(
            r2o_http_reply_classify(304, b"", true, &[], 0).outcome,
            R2oFetchHttpOutcome::Positive
        );
        assert_eq!(
            r2o_http_reply_classify(
                302,
                b"https://user@WARNING.RT.RU.:443/blocked",
                true,
                &[],
                0
            ),
            R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::Blocked,
                evidence: "warning.rt.ru",
            }
        );
        assert_eq!(
            r2o_http_reply_classify(302, b"//eais.rkn.gov.ru/x", true, &[], 0).evidence,
            "eais.rkn.gov.ru"
        );
        assert_eq!(
            r2o_http_reply_classify(303, b"/login", true, &[], 0),
            R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::Positive,
                evidence: "",
            }
        );
        assert_eq!(
            r2o_http_reply_classify(307, b"//other.example/", true, &[], 0),
            R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::Neutral,
                evidence: "",
            }
        );
        assert_eq!(
            r2o_http_reply_classify(403, b"", true, b"Access Blocked By RKN", 21),
            R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::Blocked,
                evidence: "access blocked by rkn",
            }
        );
        assert_eq!(
            r2o_http_reply_classify(403, b"", true, b"x eais.rkn.gov.ru y", 19),
            R2oHttpReplyResult {
                outcome: R2oFetchHttpOutcome::Blocked,
                evidence: "eais.rkn.gov.ru",
            }
        );
        // Портал у самого конца префикса при total>len — доказательство неполно.
        assert_eq!(
            r2o_http_reply_classify(403, b"", true, b"eais.rkn.gov.ru", 16).outcome,
            R2oFetchHttpOutcome::Neutral
        );
        // Сжатое тело не сканируется.
        assert_eq!(
            r2o_http_reply_classify(403, b"", false, b"access blocked by rkn", 21).outcome,
            R2oFetchHttpOutcome::Neutral
        );
        assert_eq!(
            r2o_http_reply_classify(301, b"", true, &[], 0).outcome,
            R2oFetchHttpOutcome::Neutral
        );
    }

    #[test]
    fn content_range_проверяет_границы_и_длину_представления() {
        let parse = |value: &str, content_length| {
            let headers = format!("HTTP/1.1 206 Partial Content\r\nContent-Range: {value}\r\n\r\n");
            super::r2o_fetch_content_range(headers.as_bytes(), 8, content_length)
        };
        assert_eq!(parse("Bytes 0-7/20", Some(8)), Some(8));
        assert_eq!(parse("bytes 0-7/*", None), Some(8));
        assert_eq!(parse("bytes 0-3/4", Some(4)), Some(4));
        for invalid in [
            "bytes 0-3/*",
            "bytes 0-3/20",
            "bytes 1-7/20",
            "bytes 0-8/20",
            "bytes 0-7/7",
            "bytes 0-7/0",
            "bytes 0-7/+8",
            "bytes 0-18446744073709551615/*",
            "bytes 0-7/20, bytes 0-7/20",
            "bytes 0-7/20\r\nContent-Range: bytes 0-7/20",
            "bytes 0-7/20\r\nContent-Type: multipart/byteranges; boundary=range",
        ] {
            assert_eq!(parse(invalid, None), None, "{invalid}");
        }
        assert_eq!(parse("bytes 0-7/20", Some(7)), None);
    }

    #[test]
    fn ошибка_отправки_исключает_прикладное_подтверждение() {
        let response = super::R2oRequestPageResponse {
            status: 206,
            body_bytes: 8,
            body_expected: 8,
            complete: true,
            framing_valid: true,
            range_expected: Some(8),
            css_content_type: false,
            cloudflare_challenge: false,
            location: String::new(),
            outcome: R2oFetchHttpOutcome::Positive,
            evidence: String::new(),
            connection_close: false,
            local_limit: false,
            read_error: String::new(),
        };
        let state = super::R2oRequestPageBudgetState {
            host: "localhost",
            initial_path: Some("/clip.mp4"),
            requested_range: true,
            redirects: 0,
            tls12: false,
            response: &response,
            budget: None,
            write_error: None,
        };
        let verdict = |state: &super::R2oRequestPageBudgetState<'_>| {
            let super::R2oRequestPageDecision::Final(verdict) =
                super::r2o_request_page_budget_from_state(state)
            else {
                panic!("ожидался итог прикладной проверки");
            };
            verdict
        };
        assert_eq!(
            verdict(&state).level,
            super::R2oRequestPageLevel::Application
        );
        let failed = verdict(&super::R2oRequestPageBudgetState {
            write_error: Some("TCP-поток закрылся при записи"),
            ..state
        });
        assert_eq!(failed.level, super::R2oRequestPageLevel::NotMeasured);
        assert_eq!(
            failed.budget,
            crate::r2o_volume::R2oVolumePacketBudget::NotMeasured
        );
        assert!(failed.reason.contains("запрос не ушёл"));
    }

    #[test]
    fn complete_4xx_is_protocol_response_not_application() {
        let response = super::R2oRequestPageResponse {
            status: 403,
            body_bytes: 6,
            body_expected: 6,
            complete: true,
            framing_valid: true,
            range_expected: None,
            css_content_type: false,
            cloudflare_challenge: false,
            location: String::new(),
            outcome: R2oFetchHttpOutcome::Positive,
            evidence: "HTTP 403".into(),
            connection_close: false,
            local_limit: false,
            read_error: String::new(),
        };
        let state = super::R2oRequestPageBudgetState {
            host: "localhost",
            initial_path: Some("/"),
            requested_range: false,
            redirects: 0,
            tls12: false,
            response: &response,
            budget: None,
            write_error: None,
        };
        let super::R2oRequestPageDecision::Final(outcome) =
            super::r2o_request_page_budget_from_state(&state)
        else {
            panic!("ожидался итог протокольного ответа");
        };
        assert_eq!(outcome.level, super::R2oRequestPageLevel::ProtocolResponse);
        assert_eq!(
            outcome.budget,
            crate::r2o_volume::R2oVolumePacketBudget::NotMeasured
        );
        assert!(outcome.reason.contains("HTTP 403"), "{}", outcome.reason);
        for status in [400, 404] {
            let response = super::R2oRequestPageResponse {
                status,
                ..response.clone()
            };
            let css = super::R2oRequestPageBudgetState {
                initial_path: Some("/style.css"),
                response: &response,
                ..state
            };
            let super::R2oRequestPageDecision::Final(result) =
                super::r2o_request_page_budget_from_state(&css)
            else {
                panic!("HTTP {status}")
            };
            assert_eq!(result.level, super::R2oRequestPageLevel::ProtocolResponse);
            assert!(result.reason.contains("таблица стилей не получена"));
        }
    }

    #[test]
    fn https_range_требует_свой_запрос_и_полное_тело() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::{net::TcpListener, sync::Arc, thread};

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let full = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/20\r\nContent-Length: 8\r\n\r\n12345678";
        let cases = [
            (None, full, 206, false, true),
            (Some(8), full, 206, true, false),
            (
                Some(8),
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/20\r\nContent-Length: 8\r\n\r\n123",
                206,
                false,
                false,
            ),
            (
                Some(8),
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/20\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n12345678\r\n0\r\n\r\n",
                206,
                true,
                false,
            ),
            (
                Some(8),
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/20\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n123\r\n0\r\n\r\n",
                206,
                false,
                true,
            ),
            (
                Some(8),
                "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789",
                200,
                true,
                false,
            ),
            (
                Some(8),
                "HTTP/1.1 302 Found\r\nLocation: /another.mp4\r\nContent-Length: 0\r\n\r\n",
                302,
                false,
                true,
            ),
        ];
        let server = thread::spawn(move || {
            for (range, response, _, _, _) in cases {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut stream = StreamOwned::new(
                    ServerConnection::new(server_config.clone()).unwrap(),
                    socket,
                );
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                let request = std::str::from_utf8(&request).unwrap();
                assert!(request.starts_with("GET /clip.mp4 HTTP/1.1\r\n"));
                assert_eq!(
                    request.contains("\r\nRange: bytes=0-7\r\n"),
                    range.is_some()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
                if response.starts_with("HTTP/1.1 302") {
                    assert!(!matches!(stream.read(&mut byte), Ok(1)));
                }
            }
        });
        let options = FetchOptions {
            name: "localhost".into(),
            ip: Some(address.ip()),
            port: address.port(),
            path: "/clip.mp4".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        for (range, _, status, verified, mismatch) in cases {
            let encoding = R2oFetchEncoding::Identity.with_range(range);
            let result = r2o_fetch_with_roots_and_encoding(&options, encoding, roots.clone())
                .expect("прочитать ответ локального HTTPS-сервера");
            assert_eq!(result.status, status);
            assert_eq!(result.application_verified, verified, "{result:?}");
            assert_eq!(result.r2o_volume_observation.resource_mismatch, mismatch);
        }
        server.join().unwrap();
    }

    #[test]
    fn https_fetch_follows_same_origin_redirects_on_the_original_tls_connection() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut requests = Vec::new();
            for response in [
                &b"HTTP/1.1 302 Found\r\nLocation: /landing\r\nContent-Length: 0\r\n\r\n"[..],
                &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage"[..],
            ]
            .into_iter()
            {
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream
                        .read_exact(&mut byte)
                        .expect("прочитать заголовки запроса");
                    request.push(byte[0]);
                }
                requests.push(request);
                stream.write_all(response).expect("отправить HTTP-ответ");
                stream.flush().expect("сбросить HTTP-ответ");
            }
            request_sender.send(requests).unwrap();
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_with_roots_and_encoding(&options, R2oFetchEncoding::Identity, roots)
            .expect("завершить HTTPS-замер с redirect");
        let requests = request_receiver.recv().expect("получить оба HTTP-запроса");
        server.join().unwrap();

        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with(b"GET / HTTP/1.1\r\n"));
        assert!(requests[1].starts_with(b"GET /landing HTTP/1.1\r\n"));
        assert_eq!(result.status, 200);
        assert_eq!(result.http_outcome, R2oFetchHttpOutcome::Positive);
        assert!(result.complete);
        assert!(result.application_verified);
    }

    #[test]
    fn https_ответ_после_общего_срока_не_подтверждает_план() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();
        for (limited, repeat, redirect, late_counter) in [
            (false, false, false, false),
            (true, false, false, false),
            (true, false, true, false),
            (true, true, false, false),
            (true, true, false, true),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let config = Arc::clone(&config);
            let server = thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let connection = ServerConnection::new(config).unwrap();
                let mut stream = StreamOwned::new(connection, socket);
                let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage";
                let read_request = |stream: &mut StreamOwned<_, _>| {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        let mut byte = [0];
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                    }
                    assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
                };
                thread::sleep(Duration::from_millis(450));
                read_request(&mut stream);
                if repeat {
                    stream.write_all(response).unwrap();
                    read_request(&mut stream);
                }
                if redirect {
                    stream
                        .write_all(b"HTTP/1.1 302 Found\r\nLocation: /landing\r\nContent-Length: 4\r\n\r\n")
                        .unwrap();
                }
                if !late_counter {
                    thread::sleep(Duration::from_millis(950));
                }
                let _ = stream.write_all(if redirect { b"page" } else { response });
                if redirect {
                    assert!(
                        !matches!(stream.read(&mut [0]), Ok(1)),
                        "клиент повторил запрос после истечения срока"
                    );
                }
            });
            let options = FetchOptions {
                name: "localhost".into(),
                port: address.port(),
                ip: Some(address.ip()),
                path: "/".into(),
                deadline: Duration::from_secs(1),
                tls12: false,
                wire_len: None,
                mark: None,
            };
            let socket = TcpStream::connect(address).unwrap();
            let started = Instant::now();
            let mut counter_calls = 0;
            let result = r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
                &options,
                socket,
                address,
                started,
                R2oFetchEncoding::Identity,
                roots.clone(),
                None,
                repeat.then_some(5),
                Some(R2oFetchPhaseBudget {
                    timeout: Duration::from_secs(2),
                    deadline: limited.then(|| started + options.deadline),
                    rtc_transport: R2oRtcProbe::Disabled,
                }),
                None,
                |_| {
                    counter_calls += 1;
                    if late_counter && counter_calls == 2 {
                        thread::sleep(Duration::from_millis(950));
                        return Some(100);
                    }
                    Some(1)
                },
            )
            .unwrap();
            server.join().unwrap();

            assert!(result.tls.is_some());
            if redirect {
                assert_eq!(result.status, 302);
            }
            assert_eq!(result.complete, !limited || repeat);
            assert_eq!(result.application_verified, !limited || repeat);
            assert_eq!(result.r2o_volume_observation.local_limit, limited);
            assert_eq!(
                result.r2o_volume_observation.packet_budget,
                crate::r2o_volume::R2oVolumePacketBudget::NotMeasured
            );
            eprintln!(
                "ограничение={limited}, повтор={repeat}, перенаправление={redirect}, поздний_счётчик={late_counter}, обмен={:?}",
                result.elapsed
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tx_packet_budget_repeats_complete_gets_on_the_same_tls_connection() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let large_body = vec![b'x'; 256 * 1024];
            let mut requests = 0;
            for body in [&b"denied"[..], &b"denied-again"[..], large_body.as_slice()] {
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream
                        .read_exact(&mut byte)
                        .expect("прочитать заголовки запроса");
                    request.push(byte[0]);
                }
                requests += 1;
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    body.len()
                );
                stream.write_all(headers.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
                stream.flush().unwrap();
            }
            let mut extra = [0_u8; 1];
            let third_request = stream.read(&mut extra).unwrap_or(0) != 0;
            request_sender.send((requests, third_request)).unwrap();
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/denied".into(),
            deadline: Duration::from_secs(5),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let stream = TcpStream::connect(address).expect("подключить HTTPS-пробу");
        let mut packet_counts = [4, 51, 120].into_iter();
        let result = r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
            &options,
            stream,
            address,
            Instant::now(),
            R2oFetchEncoding::Identity,
            roots,
            None,
            Some(50),
            None,
            None,
            |_| packet_counts.next(),
        )
        .expect("завершить HTTP-проверку бюджета TCP");
        assert_eq!(result.status, 200);
        assert!(result.complete);
        assert!(result.application_verified);
        assert_eq!(
            result.r2o_volume_observation.packet_budget,
            crate::r2o_volume::R2oVolumePacketBudget::Passed
        );
        assert_eq!(
            request_receiver.recv().expect("получить число запросов"),
            (3, false)
        );
        server.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn budget_repeats_reuse_the_actual_redirected_request_like_c() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut requests = Vec::new();
            for index in 0..3 {
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream
                        .read_exact(&mut byte)
                        .expect("прочитать заголовки запроса");
                    request.push(byte[0]);
                }
                requests.push(String::from_utf8_lossy(&request).into_owned());
                let response = if index == 0 {
                    b"HTTP/1.1 302 Found\r\nLocation: /landing\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                        .as_slice()
                };
                stream.write_all(response).unwrap();
                stream.flush().unwrap();
            }
            request_sender.send(requests).unwrap();
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(5),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let stream = TcpStream::connect(address).expect("подключить HTTPS-пробу");
        // need = 5 * 2 = 10: первый замер 4, повтор доводит до 12.
        let mut packet_counts = [4_u32, 12].into_iter();
        let result = r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
            &options,
            stream,
            address,
            Instant::now(),
            R2oFetchEncoding::Identity,
            roots,
            None,
            Some(5),
            None,
            None,
            |_| packet_counts.next(),
        )
        .expect("завершить HTTP-проверку бюджета с redirect");
        let requests = request_receiver.recv().expect("получить HTTP-запросы");
        server.join().unwrap();

        assert_eq!(
            result.r2o_volume_observation.packet_budget,
            crate::r2o_volume::R2oVolumePacketBudget::Passed
        );
        assert_eq!(requests.len(), 3);
        assert!(requests[0].starts_with("GET / HTTP/1.1\r\n"));
        assert!(requests[1].starts_with("GET /landing HTTP/1.1\r\n"));
        assert!(
            requests[2].starts_with("GET /landing HTTP/1.1\r\n"),
            "C budget_tcp повторяет фактический req: {}",
            requests[2]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_budget_remaining_branches_match_current_donor() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::thread;

        fn serve_case(case: &'static str, config: Arc<ServerConfig>, listener: TcpListener) {
            let Ok((socket, _)) = listener.accept() else {
                return;
            };
            let connection = ServerConnection::new(config).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, socket);
            let read_request = |stream: &mut rustls::StreamOwned<ServerConnection, TcpStream>| {
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                loop {
                    if stream.read_exact(&mut byte).is_err() {
                        return false;
                    }
                    request.push(byte[0]);
                    if request.ends_with(b"\r\n\r\n") {
                        return true;
                    }
                }
            };
            let full = |stream: &mut rustls::StreamOwned<ServerConnection, TcpStream>,
                        close: bool| {
                let connection = if close { "close" } else { "keep-alive" };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: {connection}\r\n\r\nok"
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            };

            if !read_request(&mut stream) {
                return;
            }
            if case == "challenge" {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\n\r\n",
                );
                let _ = stream.flush();
                return;
            }
            if case == "denied" {
                let _ = stream.write_all(
                    b"HTTP/1.1 451 Unavailable For Legal Reasons\r\nContent-Length: 0\r\n\r\n",
                );
                let _ = stream.flush();
                return;
            }
            full(&mut stream, case == "conn-close");
            if case == "conn-close" {
                return;
            }
            if !read_request(&mut stream) {
                return;
            }
            match case {
                "passed" | "not-growing" => full(&mut stream, false),
                "peer-spoke" => {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab");
                    let _ = stream.flush();
                }
                "silent" | "deadline" => {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab");
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(350));
                }
                "eof" => {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab");
                    let _ = stream.flush();
                }
                "closed" => {}
                _ => panic!("неизвестный case {case}"),
            }
        }

        fn run_case(case: &'static str) -> crate::r2o_volume::R2oVolumePacketBudget {
            let certificate =
                rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
            let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certificate.serialize_private_key_der(),
            ));
            let config = Arc::new(
                ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(vec![certificate_der.clone()], private_key)
                    .unwrap(),
            );
            let mut roots = RootCertStore::empty();
            roots.add(certificate_der).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || serve_case(case, config, listener));
            let stream = TcpStream::connect(address).unwrap();
            let mut counts = if case == "passed" {
                vec![4_u32, 12].into_iter()
            } else if case == "below-threshold" {
                vec![4_u32, 8].into_iter()
            } else {
                vec![4_u32, 4].into_iter()
            };
            let options = FetchOptions {
                name: "localhost".into(),
                port: address.port(),
                ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                path: "/".into(),
                deadline: if case == "silent" || case == "deadline" {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(2)
                },
                tls12: false,
                wire_len: None,
                mark: None,
            };
            let result = r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
                &options,
                stream,
                address,
                Instant::now(),
                R2oFetchEncoding::Identity,
                roots,
                None,
                Some(5),
                None,
                None,
                |_| counts.next(),
            )
            .expect("завершить HTTP budget differential");
            let _ = server.join();
            result.r2o_volume_observation.packet_budget
        }

        fn out_budget(budget: crate::r2o_volume::R2oVolumePacketBudget) -> u8 {
            match budget {
                crate::r2o_volume::R2oVolumePacketBudget::NotMeasured => 0,
                crate::r2o_volume::R2oVolumePacketBudget::NotApplicable => 3,
                crate::r2o_volume::R2oVolumePacketBudget::Cut => 2,
                crate::r2o_volume::R2oVolumePacketBudget::Passed => 1,
            }
        }

        let mut output = String::new();
        for case in [
            "passed",
            "conn-close",
            "not-growing",
            "peer-spoke",
            "silent",
            "eof",
            "closed",
            "deadline",
            "below-threshold",
            "challenge",
            "denied",
        ] {
            output.push_str(&format!(
                "case={case} budget={}\n",
                out_budget(run_case(case))
            ));
        }
        if let Ok(path) = std::env::var("R2O_HTTP_BUDGET_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert_eq!(
            output,
            "case=passed budget=1\ncase=conn-close budget=3\ncase=not-growing budget=3\ncase=peer-spoke budget=3\ncase=silent budget=2\ncase=eof budget=3\ncase=closed budget=3\ncase=deadline budget=2\ncase=below-threshold budget=3\ncase=challenge budget=0\ncase=denied budget=0\n"
        );
    }

    #[test]
    fn https_замер_сохраняет_частичное_тело_tls_и_сетевые_счётчики() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream
                    .read_exact(&mut byte)
                    .expect("прочитать заголовки запроса");
                request.push(byte[0]);
            }
            request_sender.send(request).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Encoding: gzip\r\n\r\nabc",
                )
                .expect("отправить неполный ответ");
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_with_roots_and_encoding(&options, R2oFetchEncoding::Gzip, roots)
            .expect("завершить HTTPS-замер");
        let request = request_receiver.recv().expect("получить HTTP-запрос");
        server.join().unwrap();

        assert!(
            request
                .windows(b"Accept-Encoding: gzip".len())
                .any(|window| window == b"Accept-Encoding: gzip")
        );
        assert_eq!(result.status, 200);
        assert_eq!(result.body_bytes, 3);
        assert_eq!(result.body_expected, Some(12));
        assert!(!result.complete);
        assert_eq!(
            result.r2o_volume_observation.body_encoding,
            R2oVolumeRxEncoding::Gzip
        );
        assert!(result.r2o_volume_observation.body_framing_valid);
        assert_eq!(result.r2o_volume_observation.rx_tls_record_missing, 0);
        assert!(result.r2o_volume_observation.rx_tls_wire_bytes > 0);
    }

    #[test]
    fn https_замер_подтверждает_неполное_тело_tls_записи() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let mut server_config =
            ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (alpn_sender, alpn_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream
                    .read_exact(&mut byte)
                    .expect("прочитать заголовки запроса");
                request.push(byte[0]);
            }
            alpn_sender
                .send(stream.conn.alpn_protocol().map(<[u8]>::to_vec))
                .unwrap();
            stream
                .conn
                .writer()
                .write_all(&vec![b'x'; 16_000])
                .expect("поставить TLS-данные в очередь");
            let mut encrypted = Vec::new();
            stream
                .conn
                .write_tls(&mut encrypted)
                .expect("зашифровать TLS-запись");
            assert!(encrypted.len() > 12 * 1024);
            stream
                .sock
                .write_all(&encrypted[..12 * 1024])
                .expect("отправить только часть TLS-записи");
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: true,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_with_roots_and_encoding(&options, R2oFetchEncoding::Identity, roots)
            .expect("завершить HTTPS-замер");
        server.join().unwrap();

        assert_eq!(result.status, 0);
        assert_eq!(result.tls, Some("1.2"));
        // C `ch12_build` не предлагает ALPN: сервер не должен выбрать
        // протокол, даже если его TLS1.2-конфигурация его объявляет.
        assert_eq!(alpn_receiver.recv().unwrap(), None);
        assert_ne!(result.r2o_volume_observation.rx_tls_record_missing, 0);
        assert!(result.r2o_volume_observation.rx_tls_wire_bytes >= 12 * 1024);
        assert!(crate::r2o_volume::r2o_volume_rx_partial(
            &result.r2o_volume_observation
        ));
    }

    #[test]
    fn tls13_offer_downgrades_to_tls12_like_donor_resume_path() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let mut server_config =
            ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть TLS1.2-приёмник");
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять TLS1.2-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("прочитать запрос");
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            stream.flush().unwrap();
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            // Как C `tls_connect`: TLS1.3 CH предлагает и 1.2; сервер выбрал
            // 1.2 — рукопожатие продолжается в том же соединении.
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let stream = TcpStream::connect(address).unwrap();
        let result = r2o_fetch_connected_stream_with_roots_and_encoding_and_counter(
            &options,
            stream,
            address,
            Instant::now(),
            R2oFetchEncoding::Identity,
            roots,
            None,
            None,
            None,
            None,
            |_| None,
        )
        .expect("завершить downgrade-замер");
        server.join().unwrap();

        assert_eq!(result.tls, Some("1.2"));
        assert_eq!(result.peer_name_ok, Some(true));
        assert_eq!(result.status, 200);
        assert!(result.complete);
    }

    #[test]
    fn rx_повторяет_тот_же_запрос_после_незавершённого_tls_ответа() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        fn accept_before(listener: &TcpListener) -> TcpStream {
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            loop {
                match listener.accept() {
                    Ok((socket, _)) => return socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "повторный RX-запрос не пришёл"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("принять RX-запрос: {error}"),
                }
            }
        }

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            for attempt in 0..2 {
                let socket = accept_before(&listener);
                let connection = ServerConnection::new(server_config.clone()).unwrap();
                let mut stream = StreamOwned::new(connection, socket);
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).expect("прочитать RX-запрос");
                    request.push(byte[0]);
                }
                request_sender.send(request).unwrap();
                if attempt == 0 {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx")
                        .expect("оборвать первый RX-ответ");
                } else {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Type: text/plain\r\n\r\nx")
                        .expect("завершить повторный RX-ответ");
                }
            }
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/same".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_rx_probe(&options, R2oFetchEncoding::Identity, roots, None, None)
            .expect("завершить повторный RX-запрос");
        let requests = request_receiver.try_iter().collect::<Vec<_>>();
        server.join().unwrap();

        assert_eq!(requests.len(), 2);
        assert!(
            requests
                .iter()
                .all(|request| request.starts_with(b"GET /same HTTP/1.1\r\n"))
        );
        assert_eq!(result.status, 200);
        assert!(result.complete);
        assert_eq!(result.body_bytes, 1);
    }

    #[test]
    fn rx_объём_решает_противоречие_третьим_identity_и_gzip_контролем() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            for attempt in 0..4 {
                let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
                let connection = ServerConnection::new(server_config.clone()).unwrap();
                let mut stream = StreamOwned::new(connection, socket);
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream
                        .read_exact(&mut byte)
                        .expect("прочитать заголовки запроса");
                    request.push(byte[0]);
                }
                request_sender.send(request).unwrap();
                let (encoding, length, body_length) = match attempt {
                    0 | 2 => ("identity", 20 * 1024, 16 * 1024),
                    1 => ("identity", 16 * 1024, 16 * 1024),
                    _ => ("gzip", 2 * 1024, 2 * 1024),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nContent-Encoding: {encoding}\r\n\r\n"
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("отправить заголовки ответа");
                stream
                    .write_all(&vec![b'x'; body_length])
                    .expect("отправить тело ответа");
            }
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_measure_rx_volume_with_roots(&options, roots);
        let requests = request_receiver
            .try_iter()
            .map(|request| String::from_utf8_lossy(&request).to_ascii_lowercase())
            .collect::<Vec<_>>();
        server.join().unwrap();

        assert_eq!(requests.len(), 4);
        assert!(requests[0].contains("accept-encoding: identity"));
        assert!(requests[1].contains("accept-encoding: identity"));
        assert!(requests[2].contains("accept-encoding: identity"));
        assert!(requests[3].contains("accept-encoding: gzip"));
        assert!(result.first.is_some());
        assert!(
            result
                .second
                .as_ref()
                .is_some_and(|response| response.complete)
        );
        assert!(result.third.is_some());
        assert!(
            result
                .gzip
                .as_ref()
                .is_some_and(|response| response.complete)
        );
        let evidence = result.evidence.expect("получить RX-вердикт");
        assert_eq!(
            evidence.domain,
            crate::r2o_volume::R2oVolumeRxDomain::HttpBody
        );
        assert_eq!(evidence.cut_kb, 16);
        assert!(result.reason.contains("identity-тело"));
    }

    #[test]
    fn rx_не_запрашивает_gzip_для_несовместимых_обрывов() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::{Arc, mpsc};
        use std::thread;

        fn measure(second_body_bytes: usize) -> (Vec<String>, R2oFetchVolumeRxResult, Duration) {
            let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
                .expect("создать сертификат localhost");
            let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
            let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certificate.serialize_private_key_der(),
            ));
            let server_config = Arc::new(
                ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(vec![certificate_der.clone()], private_key)
                    .unwrap(),
            );
            let mut roots = RootCertStore::empty();
            roots.add(certificate_der).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let (finished, stop) = mpsc::channel();
            let server = thread::spawn(move || {
                let mut requests = Vec::new();
                while let Err(mpsc::TryRecvError::Empty) = stop.try_recv() {
                    let (socket, _) = match listener.accept() {
                        Ok(accepted) => accepted,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(error) => panic!("принять локальный HTTPS-запрос: {error}"),
                    };
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let connection = ServerConnection::new(Arc::clone(&server_config)).unwrap();
                    let mut stream = StreamOwned::new(connection, socket);
                    let mut request = Vec::new();
                    let mut byte = [0; 1];
                    while !request.ends_with(b"\r\n\r\n") {
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                    }
                    let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
                    if request.contains("accept-encoding: gzip\r\n") {
                        let gzip = [
                            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 206, 207, 43, 41, 202, 207, 1,
                            0, 75, 44, 219, 237, 7, 0, 0, 0,
                        ];
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                            gzip.len()
                        )
                        .unwrap();
                        stream.write_all(&gzip).unwrap();
                    } else {
                        assert!(request.contains("accept-encoding: identity\r\n"));
                        let bytes = if requests.is_empty() {
                            16 * 1024
                        } else {
                            second_body_bytes
                        };
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n")
                            .unwrap();
                        stream.write_all(&vec![b'x'; bytes]).unwrap();
                    }
                    requests.push(request);
                    stream.conn.send_close_notify();
                    stream.flush().unwrap();
                }
                requests
            });
            let options = FetchOptions {
                name: "localhost".into(),
                ip: Some(address.ip()),
                port: address.port(),
                path: "/".into(),
                deadline: Duration::from_secs(3),
                tls12: false,
                wire_len: None,
                mark: None,
            };
            let started = Instant::now();
            let result = r2o_fetch_measure_rx_volume_with_roots(&options, roots);
            let elapsed = started.elapsed();
            finished.send(()).unwrap();
            (server.join().unwrap(), result, elapsed)
        }

        let (compatible, accepted, compatible_time) = measure(20 * 1024);
        let (incompatible, rejected, incompatible_time) = measure(20 * 1024 + 1);
        println!(
            "Совместимая пара: {} запросов за {:?}; несовместимая пара: {} запросов за {:?}",
            compatible.len(),
            compatible_time,
            incompatible.len(),
            incompatible_time
        );
        assert_eq!(compatible.len(), 3);
        assert!(compatible[2].contains("accept-encoding: gzip\r\n"));
        assert!(accepted.evidence.unwrap().compressed_complete);
        assert!(rejected.evidence.is_none());
        assert_eq!(incompatible.len(), 2);
        assert!(rejected.gzip.is_none());
    }

    #[test]
    fn rx_короткий_html_один_раз_повторяется_по_css_того_же_имени() {
        let result = r2o_test_rx_relative_stylesheet("200 OK", "text/css", vec![b'x'; 128]);
        assert_eq!(result.short_bytes, Some(128));
        assert!(result.reason.contains("после короткого ответа"));
        assert!(result.first.unwrap().application_verified);
    }

    #[test]
    fn ошибка_css_не_отменяет_полностью_полученную_страницу() {
        for (status, content_type, body) in [
            ("500 Internal Server Error", "text/html", Vec::new()),
            ("200 OK", "text/html", b"<html>server error</html>".to_vec()),
        ] {
            let result = r2o_test_rx_relative_stylesheet(status, content_type, body);
            assert!(result.direct_complete);
            assert!(result.short_bytes.is_some_and(|bytes| bytes > 0));
            assert!(result.evidence.is_none());
            assert!(result.reason.contains("таблица стилей не получена"));
            let page = result.first.unwrap();
            assert_eq!(page.status, 200);
            assert!(page.application_verified);
        }
    }

    fn r2o_test_rx_relative_stylesheet(
        status: &'static str,
        content_type: &'static str,
        stylesheet: Vec<u8>,
    ) -> R2oFetchVolumeRxResult {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            for attempt in 0..2 {
                let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
                let connection = ServerConnection::new(server_config.clone()).unwrap();
                let mut stream = StreamOwned::new(connection, socket);
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream
                        .read_exact(&mut byte)
                        .expect("прочитать заголовки запроса");
                    request.push(byte[0]);
                }
                request_sender
                    .send(String::from_utf8_lossy(&request).into_owned())
                    .unwrap();
                let (status, content_type, body) = if attempt == 0 {
                    (
                        "200 OK",
                        "text/html",
                        b"<link rel=stylesheet href='/css/site.css?v=3.4'>".as_slice(),
                    )
                } else {
                    (status, content_type, stylesheet.as_slice())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("отправить заголовки ответа");
                stream.write_all(body).expect("отправить тело ответа");
            }
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_measure_rx_volume_with_roots(&options, roots);
        let requests = request_receiver.try_iter().collect::<Vec<_>>();
        server.join().unwrap();

        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("GET / HTTP/1.1\r\n"));
        assert!(requests[1].starts_with("GET /css/site.css?v=3.4 HTTP/1.1\r\n"));
        assert_eq!(result.retry_path.as_deref(), Some("/css/site.css?v=3.4"));
        result
    }

    #[test]
    fn запасной_путь_принимается_только_с_доказанным_rx_обрывом() {
        let primary = R2oFetchVolumeRxResult {
            short_bytes: Some(243),
            direct_complete: true,
            reason: "основной путь ответил коротким телом".into(),
            ..Default::default()
        };
        let fallback = R2oFetchVolumeRxResult {
            short_bytes: Some(512),
            reason: "запасной путь тоже короткий".into(),
            ..Default::default()
        };

        let kept = r2o_fetch_rx_fallback_result(primary.clone(), fallback, "/css/known.css", 243);
        assert_eq!(kept.short_bytes, Some(243));
        assert!(kept.evidence.is_none());
        assert!(kept.reason.contains("основной путь"));

        let proven = R2oFetchVolumeRxResult {
            evidence: Some(crate::r2o_volume::R2oVolumeRxEvidence {
                domain: crate::r2o_volume::R2oVolumeRxDomain::HttpBody,
                cut_kb: 16,
                expected_kb: 20,
                cut_packets: 0,
                compressed_complete: true,
                reason: "identity-тело оборвано".into(),
            }),
            ..Default::default()
        };
        let selected = r2o_fetch_rx_fallback_result(primary, proven, "/css/known.css", 243);
        assert!(selected.evidence.is_some());
        assert_eq!(selected.measured_path.as_deref(), Some("/css/known.css"));
        assert_eq!(selected.retry_path.as_deref(), Some("/css/known.css"));
    }

    #[test]
    fn rx_короткий_ответ_повторяется_по_уже_наблюдавшемуся_пути() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            for attempt in 0..5 {
                let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
                let connection = ServerConnection::new(server_config.clone()).unwrap();
                let mut stream = StreamOwned::new(connection, socket);
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream
                        .read_exact(&mut byte)
                        .expect("прочитать заголовки запроса");
                    request.push(byte[0]);
                }
                request_sender.send(request).unwrap();
                let (encoding, length, body_length) = match attempt {
                    0 => ("identity", 128, 128),
                    1 | 3 => ("identity", 20 * 1024, 16 * 1024),
                    2 => ("identity", 16 * 1024, 16 * 1024),
                    _ => ("gzip", 2 * 1024, 2 * 1024),
                };
                let content_type = if attempt == 0 {
                    "text/html"
                } else {
                    "text/css"
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {length}\r\nContent-Encoding: {encoding}\r\n\r\n"
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("отправить заголовки ответа");
                stream
                    .write_all(&vec![b'x'; body_length])
                    .expect("отправить тело ответа");
            }
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_measure_rx_volume_with_fallback_path_and_roots(
            &options,
            Some("/css/known.css"),
            roots,
        );
        let requests = request_receiver
            .try_iter()
            .map(|request| String::from_utf8_lossy(&request).to_ascii_lowercase())
            .collect::<Vec<_>>();
        server.join().unwrap();

        assert_eq!(requests.len(), 5);
        assert!(requests[0].starts_with("get / http/1.1\r\n"));
        assert!(
            requests[1..]
                .iter()
                .all(|request| request.starts_with("get /css/known.css http/1.1\r\n"))
        );
        assert_eq!(result.measured_path.as_deref(), Some("/css/known.css"));
        assert_eq!(result.retry_path.as_deref(), Some("/css/known.css"));
        assert_eq!(
            result.evidence.as_ref().map(|evidence| evidence.cut_kb),
            Some(16)
        );
        assert!(result.reason.contains("запасной путь"));
    }

    #[test]
    fn rx_сохраняет_исходный_короткий_ответ_если_tls_css_повтор_не_начался() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private_key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять исходный запрос");
            let connection = ServerConnection::new(server_config.clone()).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream
                    .read_exact(&mut byte)
                    .expect("прочитать исходный запрос");
                request.push(byte[0]);
            }
            let body = b"<link rel=stylesheet href='https://localhost/css/site.css'>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("отправить заголовки исходного ответа");
            stream
                .write_all(body)
                .expect("отправить исходное короткое тело");
            drop(stream);

            let (socket, _) = listener.accept().expect("принять CSS-повтор");
            drop(socket);
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_measure_rx_volume_with_roots(&options, roots);
        server.join().unwrap();

        assert_eq!(result.retry_path.as_deref(), Some("/css/site.css"));
        assert_eq!(
            result.short_bytes,
            result.first.as_ref().map(|response| response.body_bytes)
        );
        assert!(result.direct_complete);
        assert!(
            result
                .first
                .as_ref()
                .is_some_and(|response| response.complete)
        );
        assert!(result.rx_tls_unavailable);
        assert!(result.reason.contains("исходный ответ завершился"));
    }

    #[test]
    fn исходящая_лестница_отправляет_десять_head_шагов_в_одном_tls_потоке() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            for _ in 0..R2O_VOLUME_TX_STEPS {
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).expect("прочитать HEAD-запрос");
                    request.push(byte[0]);
                }
                request_sender.send(request).unwrap();
                stream
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.0 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                    .expect("ответить на HEAD-запрос");
            }
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_measure_tx_volume_with_roots(&options, roots).unwrap();
        let requests = request_receiver
            .try_iter()
            .map(|request| String::from_utf8_lossy(&request).into_owned())
            .collect::<Vec<_>>();
        server.join().unwrap();

        assert_eq!(result.verdict, R2oFetchVolumeTxVerdict::Passed);
        assert_eq!(
            result.at_kb as usize,
            requests.iter().map(String::len).sum::<usize>() / 1024
        );
        assert_eq!(requests.len(), 10);
        assert!(requests[0].starts_with("HEAD / HTTP/1.1\r\n"));
        assert!(!requests[0].contains("X-Pad:"));
        for request in &requests[1..] {
            let padding = request
                .split_once("\r\nX-Pad: ")
                .and_then(|(_, tail)| tail.split_once("\r\n"))
                .map(|(padding, _)| padding)
                .unwrap();
            assert_eq!(padding.len(), R2O_VOLUME_TX_CHUNK_BYTES);
            assert!(padding.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        }
        assert_ne!(requests[1], requests[2]);
    }

    fn tx_ladder_server_case(
        reply: Option<&'static [u8]>,
        keep_socket_open: bool,
    ) -> (R2oFetchVolumeTxResult, Vec<usize>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::thread;

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("создать сертификат localhost");
        let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть HTTPS-приёмник");
        let address = listener.local_addr().unwrap();
        let (request_sender, request_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("принять HTTPS-соединение");
            let connection = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            for step in 0..5 {
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).expect("прочитать HEAD-запрос");
                    request.push(byte[0]);
                }
                request_sender.send(request.len()).unwrap();
                if step != 4 {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .expect("ответить на HEAD-запрос");
                } else if let Some(reply) = reply {
                    stream.write_all(reply).unwrap();
                    stream.flush().unwrap();
                }
            }
            if keep_socket_open {
                stream
                    .sock
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let _ = stream.read(&mut [0]);
            }
        });

        let options = FetchOptions {
            name: "localhost".into(),
            port: address.port(),
            ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let result = r2o_fetch_measure_tx_volume_with_roots(&options, roots).unwrap();
        server.join().unwrap();
        (result, request_receiver.try_iter().collect())
    }

    #[test]
    fn tx_ladder_distinguishes_server_fin_refusal_and_connection_close() {
        for reply in [
            None,
            Some(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n".as_slice()),
            Some(b"HTTP/1.1 200 OK\r\nConnection: Keep-Alive, Close\r\n\r\n".as_slice()),
            Some(b"HTTP/1.0 200 OK\r\n\r\n".as_slice()),
            Some(b"HTTP/1.1 101 Switching Protocols\r\n\r\n".as_slice()),
            Some(b"HTTP/1.1 2000 OK\r\n\r\n".as_slice()),
        ] {
            let (result, requests) = tx_ladder_server_case(reply, false);
            assert_eq!(requests.len(), 5);
            assert_eq!(result.verdict, R2oFetchVolumeTxVerdict::Short, "{result:?}");
            assert_eq!(result.at_kb as usize, requests.iter().sum::<usize>() / 1024);
        }
    }

    #[test]
    fn tx_ladder_keeps_a_transport_cut_after_the_sent_threshold() {
        let (result, requests) = tx_ladder_server_case(None, true);
        assert_eq!(requests.len(), 5);
        assert_eq!(result.verdict, R2oFetchVolumeTxVerdict::Cut, "{result:?}");
        assert_eq!(result.at_kb as usize, requests.iter().sum::<usize>() / 1024);
    }

    #[test]
    fn tx_ladder_counts_only_written_bytes_on_a_partial_plain_request() {
        let mut buffer = [0; 5];
        let mut writer = &mut buffer[..];
        let mut sent = 1024;
        let error =
            super::r2o_send_plain_head(&mut writer, b"partial request", &mut sent).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(sent, 1029);
        assert_eq!(&buffer, b"parti");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn счётчики_tcp_info_содержат_принятые_байты_и_пакеты() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть TCP-приёмник");
        let address = listener.local_addr().expect("адрес TCP-приёмника");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("принять соединение");
            let mut request = [0_u8; 8];
            stream.read_exact(&mut request).expect("прочитать запрос");
            stream.write_all(b"answer!!").expect("отправить ответ");
        });
        let mut stream = TcpStream::connect(address).expect("подключиться к TCP-приёмнику");
        stream.write_all(b"request!").expect("отправить запрос");
        let mut response = [0_u8; 8];
        stream.read_exact(&mut response).expect("прочитать ответ");
        server.join().expect("дождаться TCP-приёмника");

        let counters = r2o_tcp_counters(&stream);
        assert!(counters.data_packets.is_none_or(|packets| packets >= 2));
        assert!(r2o_verify_tcp_data_packets(&stream) >= 2);
        assert!(r2o_fd_packets(stream.as_raw_fd()) >= 2);
        // Сервер уже закрыл свою сторону после ответа — poll видит POLLIN/HUP,
        // как C `fd_peer_spoke` в бюджетном цикле.
        assert!(r2o_fd_peer_spoke(stream.as_raw_fd()));
    }

    #[test]
    fn eof_reader_matches_c() {
        use std::io::Cursor;

        let mut empty = R2oEofReader::new(Cursor::new(Vec::<u8>::new()));
        let mut buffer = [0_u8; 4];
        assert_eq!(empty.read(&mut buffer).unwrap(), 0);
        assert!(empty.eof());
        assert!(!empty.failed());
        assert_eq!(empty.captured_bytes(), 0);

        let mut reader = R2oEofReader::new(Cursor::new(b"hello".to_vec()));
        assert_eq!(reader.read(&mut buffer).unwrap(), 4);
        assert_eq!(reader.captured_bytes(), 4);
        assert!(!reader.eof());
        assert_eq!(reader.read(&mut buffer).unwrap(), 1);
        assert_eq!(reader.captured_bytes(), 5);
        assert_eq!(reader.read(&mut buffer).unwrap(), 0);
        assert!(reader.eof());

        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(libc::ECONNRESET))
            }
        }
        let mut failing = R2oEofReader::new(Failing);
        assert!(failing.read(&mut buffer).is_err());
        assert!(failing.failed());
        assert!(!failing.eof());
        assert_eq!(failing.captured_bytes(), 0);
    }

    #[test]
    fn fd_peer_spoke_and_packets_match_c() {
        use std::os::unix::net::UnixStream;

        let (reader, mut writer) = UnixStream::pair().expect("пара Unix-сокетов");
        assert!(!r2o_fd_peer_spoke(reader.as_raw_fd()));
        writer.write_all(b"x").expect("записать байт");
        assert!(r2o_fd_peer_spoke(reader.as_raw_fd()));
        // Не-TCP сокет: TCP_INFO недоступен — как C hook, отдаём -1.
        assert_eq!(r2o_fd_packets(reader.as_raw_fd()), -1);
    }

    #[test]
    fn http_parser_buffer_tracking_uses_tcp_tls_rx_site() {
        use crate::diagnostics::{memory_active, memory_enable};
        let was_active = memory_active();
        memory_enable(true);
        let guard = R2oHttpResponseBufferTracking::new();
        assert!(guard.tracked);
        drop(guard);
        memory_enable(was_active);
    }

    #[test]
    fn http_read_response_matches_c_fields() {
        use std::io::Cursor;

        let response = r2o_http_read_response(&mut Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nLocation: /next\r\nConnection: close\r\n\r\nhello",
        ))
        .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body_bytes, 5);
        assert!(response.complete);
        assert_eq!(response.location, "/next");
        assert_eq!(response.reply, R2oFetchHttpOutcome::Positive);
        assert!(response.reply_evidence.is_empty());
        assert!(!response.local_limit);
        assert!(response.connection_close);

        let portal = r2o_http_read_response(&mut Cursor::new(
            b"HTTP/1.1 302 Found\r\nLocation: https://eais.rkn.gov.ru/blocked\r\n\r\n",
        ))
        .unwrap();
        assert_eq!(portal.reply, R2oFetchHttpOutcome::Blocked);
        assert_eq!(portal.reply_evidence, "eais.rkn.gov.ru");

        let legal = r2o_http_read_response(&mut Cursor::new(
            b"HTTP/1.1 451 Unavailable For Legal Reasons\r\n\r\n",
        ))
        .unwrap();
        assert_eq!(legal.reply, R2oFetchHttpOutcome::LegalDenial);
        assert_eq!(legal.reply_evidence, "HTTP 451");

        let blocked = r2o_http_read_response(&mut Cursor::new(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 21\r\n\r\naccess blocked by rkn",
        ))
        .unwrap();
        assert_eq!(blocked.reply, R2oFetchHttpOutcome::Blocked);
        assert_eq!(blocked.reply_evidence, "access blocked by rkn");

        let chunked = r2o_http_read_response(&mut Cursor::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ))
        .unwrap();
        assert!(chunked.complete);
        assert_eq!(chunked.body_bytes, 3);
    }

    #[test]
    fn budget_say_notes_match_c() {
        assert_eq!(
            r2o_budget_passed_note(40, 20, 3),
            "поток перенёс 40 пакетов с данными из нужных 20 за 3 запросов, сервер ответил на каждый"
        );
        assert_eq!(
            r2o_budget_conn_close_note(2, 10, 20),
            "сервер закрывает keep-alive после 2-го ответа, на 10 пакетах из 20 — бюджет не проверен"
        );
        assert_eq!(
            r2o_budget_not_growing_note(7),
            "счётчик пакетов не растёт (7) — бюджет не проверен"
        );
        // C `%.60s`: длинная причина обрезается по 60 байтам.
        assert_eq!(
            r2o_budget_closed_note(2, 10, 20, &"x".repeat(100)),
            format!(
                "сервер закрыл поток на 2-м запросе, 10 пакетов из 20 — бюджет не проверен: {}",
                "x".repeat(60)
            )
        );
        assert_eq!(
            r2o_budget_replay_note(3, false, "битый ответ"),
            "повтор 3 не измерен (ответ битый или отказ TLS, не молчание): битый ответ — бюджет не проверен"
        );
        assert_eq!(
            r2o_budget_replay_note(3, true, "строка длиннее предела"),
            "повтор 3 не измерен (наш предел): строка длиннее предела — бюджет не проверен"
        );
        assert_eq!(
            r2o_budget_cut_note(4, 11, 20, "тайм-аут чтения повтора"),
            "сервер замолчал посреди повторов: 4-й запрос, поток перенёс 11 пакетов с данными из нужных 20: тайм-аут чтения повтора"
        );
        let outcome = r2o_budget_say(
            crate::r2o_volume::R2oVolumePacketBudget::Passed,
            r2o_budget_passed_note(40, 20, 3),
        );
        assert_eq!(
            outcome.budget,
            crate::r2o_volume::R2oVolumePacketBudget::Passed
        );
        assert!(outcome.note.starts_with("поток перенёс 40"));
    }

    #[test]
    fn verify_probe_encoding_wrappers_validate_options_like_c() {
        let options = FetchOptions {
            name: String::new(),
            ip: Some("127.0.0.1".parse().unwrap()),
            port: 443,
            path: "/".into(),
            deadline: Duration::from_secs(1),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        assert!(r2o_verify_probe_identity(&options).is_err());
        assert!(r2o_verify_probe_gzip(&options).is_err());
        assert!(r2o_verify_probe_baseline(&options, R2oFetchEncoding::Identity).is_err());
        assert!(r2o_verify_probe_path(&options, R2oFetchEncoding::GzipDeflate).is_err());
    }

    #[test]
    fn verify_close_closes_once_and_zeroes_fd_like_c() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;

        let (mut peer, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut fd = writer.into_raw_fd();
        r2o_verify_close(&mut fd);
        assert_eq!(fd, -1);
        // Идемпотентно: повторный вызов не трогает чужие дескрипторы.
        r2o_verify_close(&mut fd);
        assert_eq!(fd, -1);
        // Закрытие реально произошло: пир видит EOF.
        let mut buffer = [0_u8; 1];
        assert_eq!(peer.read(&mut buffer).unwrap(), 0);
    }

    #[test]
    fn verify_probe_wrapper_uses_verify_options() {
        let options = FetchOptions {
            name: String::new(),
            ip: Some("127.0.0.1".parse().unwrap()),
            port: 443,
            path: "/".into(),
            deadline: Duration::from_secs(1),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        let error = r2o_verify_probe(&options).unwrap_err();
        assert!(error.contains("имя"), "{error}");
    }

    #[test]
    fn ech_acceptance_requires_rustls_accepted_status() {
        use rustls::client::EchStatus;
        assert!(r2o_ech_accepted(EchStatus::Accepted));
        assert!(crate::r2o_tls::r2o_tls_ech_accepted(Some(
            EchStatus::Accepted
        )));
        assert!(!crate::r2o_tls::r2o_tls_ech_accepted(None));
        for status in [
            EchStatus::NotOffered,
            EchStatus::Grease,
            EchStatus::Offered,
            EchStatus::Rejected,
        ] {
            assert!(!r2o_ech_accepted(status), "{status:?}");
            assert!(!crate::r2o_tls::r2o_tls_ech_accepted(Some(status)));
        }
    }

    #[test]
    fn ech_probe_levels_match_request_page_budget_and_ech_http_denial() {
        use crate::live::{
            R2O_VER_APPLICATION, R2O_VER_BLOCKPAGE, R2O_VER_CHALLENGE, R2O_VER_DENIED,
            R2O_VER_HANDSHAKE,
        };

        let mut fetch = response_for_classification(200, R2oFetchHttpOutcome::Neutral, true, true);
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_APPLICATION
        );

        fetch.complete = false;
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_HANDSHAKE
        );

        fetch.status = 403;
        fetch.complete = true;
        fetch.http_outcome = R2oFetchHttpOutcome::Blocked;
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_BLOCKPAGE
        );

        fetch.http_outcome = R2oFetchHttpOutcome::LegalDenial;
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_DENIED
        );

        fetch.status = 429;
        fetch.http_outcome = R2oFetchHttpOutcome::Neutral;
        fetch.complete = true;
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_CHALLENGE
        );
        assert_eq!(
            r2o_ech_probe_reason(&fetch, R2O_VER_CHALLENGE),
            "ECH origin ответил HTTP 429; подбор не должен усиливать отказ сервера"
        );

        fetch.http_outcome = R2oFetchHttpOutcome::Blocked;
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_BLOCKPAGE
        );
        fetch.http_outcome = R2oFetchHttpOutcome::LegalDenial;
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_DENIED
        );

        fetch.status = 302;
        fetch.http_outcome = R2oFetchHttpOutcome::Neutral;
        fetch.location = "https://other.example/next".into();
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_APPLICATION
        );
        fetch.location = "/next".into();
        assert_eq!(
            r2o_ech_fetch_level(&fetch, "origin.example"),
            R2O_VER_HANDSHAKE
        );
    }

    #[test]
    fn http_body_expected_matches_c_for_chunked_and_close_delimited() {
        let mut chunked = HttpResponseParser::new(false);
        chunked.feed(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            false,
        );
        assert!(chunked.is_complete());
        assert_eq!(chunked.body_bytes(), 5);
        // C `read_http_body`: для chunked body_expected=body_bytes.
        assert_eq!(r2o_http_body_expected(&chunked, None), Some(5));

        let mut close = HttpResponseParser::new(false);
        close.feed(b"HTTP/1.1 200 OK\r\n\r\nhello", true);
        assert_eq!(close.body_bytes(), 5);
        assert_eq!(r2o_http_body_expected(&close, None), Some(5));

        let mut fixed = HttpResponseParser::new(false);
        fixed.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nabc", false);
        assert_eq!(fixed.body_bytes(), 3);
        assert_eq!(r2o_http_body_expected(&fixed, None), Some(12));
    }

    #[test]
    fn http_local_limit_matches_c_for_line_and_header_overflow() {
        // C `body_line`: переполнение chunk-строки — local_limit.
        let mut line = HttpResponseParser::new(false);
        let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;".to_vec();
        response.extend(std::iter::repeat_n(b'a', 510));
        response.extend_from_slice(b"\r\n");
        line.feed(&response, false);
        assert!(line.is_invalid());
        assert!(line.line_overflow());
        assert!(r2o_http_local_limit(&line));

        // Переполнение заголовков — тоже local_limit.
        let mut header = HttpResponseParser::new(false);
        let mut response = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        response.extend(std::iter::repeat_n(
            b'a',
            r2o_core::http_response::MAX_HTTP_RESPONSE_HEADER_BYTES + 1,
        ));
        header.feed(&response, false);
        assert!(header.is_invalid());
        assert!(!header.line_overflow());
        assert!(r2o_http_local_limit(&header));

        // Иной сбой обрамления — не local_limit.
        let mut ordinary = HttpResponseParser::new(false);
        ordinary.feed(b"HTTP/1.1 200 OK\r\nX: \x00\r\n\r\n", false);
        assert!(ordinary.is_invalid());
        assert!(!ordinary.line_overflow());
        assert!(!r2o_http_local_limit(&ordinary));
    }

    #[test]
    fn body_read_reason_matches_c() {
        assert_eq!(
            r2o_body_read_reason(true),
            "сервер закрыл соединение посреди тела"
        );
        assert_eq!(r2o_body_read_reason(false), "ошибка чтения TLS в теле");
    }

    #[test]
    fn http_body_error_texts_match_c() {
        // C `body_say`: точные тексты ошибок chunked-строк.
        let mut lf = HttpResponseParser::new(false);
        lf.feed(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\n",
            false,
        );
        assert_eq!(
            lf.body_error(),
            Some("chunked: строка оканчивается LF без CR")
        );
        assert_eq!(
            r2o_http_error_reason(&lf),
            "chunked: строка оканчивается LF без CR"
        );

        let mut cr = HttpResponseParser::new(false);
        cr.feed(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\rX",
            false,
        );
        assert_eq!(cr.body_error(), Some("chunked: после CR нет LF"));

        let mut long = HttpResponseParser::new(false);
        let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;".to_vec();
        response.extend(std::iter::repeat_n(b'a', 510));
        long.feed(&response, false);
        assert_eq!(
            long.body_error(),
            Some("chunked: строка длиннее 510 байт (предел C)")
        );
        assert!(long.line_overflow());

        let mut ordinary = HttpResponseParser::new(false);
        ordinary.feed(b"HTTP/1.1 200 OK\r\nX: \x00\r\n\r\n", false);
        assert_eq!(ordinary.body_error(), None);
        assert_eq!(
            r2o_http_error_reason(&ordinary),
            "HTTP-ответ содержит неверное обрамление"
        );
    }

    #[test]
    fn tls_stream_counts_wire_bytes_and_resets_like_c() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("открыть TCP-приёмник");
        let address = listener.local_addr().expect("адрес TCP-приёмника");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("принять соединение");
            stream
                .write_all(&[1, 2, 3, 4, 5])
                .expect("отправить пять байт");
        });
        let socket = TcpStream::connect(address).expect("подключиться к TCP-приёмнику");
        let mut stream = R2oTlsTcpStream::new(socket);
        let mut buffer = [0_u8; 5];
        stream.read_exact(&mut buffer).expect("прочитать пять байт");
        // Счётчик
        // увеличивается на каждый принятый байт.
        assert_eq!(stream.r2o_wire_bytes, 5);
        stream.r2o_reset_after_handshake();
        assert_eq!(stream.r2o_wire_bytes, 0);
        server.join().expect("дождаться TCP-приёмника");
    }

    #[test]
    fn tls_счётчик_отличает_неполное_тело_записи_от_полной_записи() {
        let mut tracker = R2oTlsRecordTracker::default();
        tracker.observe(&[23, 3, 3, 0, 10, 1, 2, 3]);
        assert_eq!(tracker.body_missing_bytes(), 7);
        tracker.observe(&[4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(tracker.body_missing_bytes(), 0);
        let mut invalid = R2oTlsRecordTracker::default();
        invalid.observe(&[99, 3, 3, 0, 10]);
        assert_eq!(invalid.body_missing_bytes(), 0);
    }

    #[test]
    fn заданная_длина_client_hello_учитывает_заголовок_tls_записи() {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut connection =
            crate::r2o_tls::r2o_tls_client_connection("example.com", false, Some(1275), roots)
                .expect("создать TLS-соединение");
        let mut bytes = Vec::new();
        connection
            .write_tls(&mut bytes)
            .expect("записать ClientHello");

        let record_len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        assert_eq!(record_len + 5, 1275);
    }

    #[test]
    fn discord_voice_websocket_checks_upgrade_and_hello() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::net::TcpListener;
        use std::sync::Arc;

        let name = "voice.discord.media";
        assert!(r2o_is_discord_voice_websocket("Voice.Discord.Media", 2053));
        assert!(r2o_is_discord_voice_websocket(name, 2048));
        assert!(r2o_is_discord_voice_websocket(name, 2096));
        assert!(!r2o_is_discord_voice_websocket("example.test", 2096));
        assert!(r2o_is_discord_voice_websocket(name, 443));
        for port in [2083, 2087, 8443] {
            assert!(r2o_is_discord_voice_websocket(name, port), "port {port}");
            assert!(!r2o_is_discord_voice_websocket("example.test", port));
        }
        assert!(!r2o_is_discord_voice_websocket(name, 8444));
        assert!(!r2o_is_discord_voice_websocket("notdiscord.media", 2053));
        assert!(!r2o_is_discord_voice_websocket("discord.media", 2053));

        let certificate = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        let der = CertificateDer::from(certificate.serialize_der().unwrap());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.serialize_private_key_der(),
        ));
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![der.clone()], key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(der).unwrap();
        let options = FetchOptions {
            name: name.into(),
            ip: None,
            port: 2053,
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: false,
            wire_len: None,
            mark: None,
        };
        use R2oRtcProbe::{Disabled, EchGrease, Plain};
        use R2oRtcTransport::{
            FirstPongTimeout, Inconclusive, NotMeasured, SecondPongTimeout, TwoPongs,
        };
        for (payload, verified, probe, measurement) in [
            (b"{\"op\":8}".as_slice(), true, Disabled, NotMeasured),
            (b"{\"op\":10}".as_slice(), false, Disabled, NotMeasured),
            (b"{\"op\":8}".as_slice(), true, Plain, TwoPongs),
            (b"{\"op\":8}".as_slice(), true, EchGrease, TwoPongs),
            (b"{\"op\":8}".as_slice(), true, Plain, FirstPongTimeout),
            (b"{\"op\":8}".as_slice(), true, Plain, SecondPongTimeout),
            (b"{\"op\":8}".as_slice(), true, Plain, Inconclusive),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let config = Arc::clone(&config);
            let server = std::thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let connection = rustls::ServerConnection::new(config).unwrap();
                let mut stream = StreamOwned::new(connection, socket);
                let mut request = Vec::new();
                loop {
                    let mut buffer = [0; 256];
                    let length = stream.read(&mut buffer).unwrap();
                    assert!(length > 0);
                    request.extend_from_slice(&buffer[..length]);
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                assert!(
                    request
                        .starts_with(b"GET /?v=8 HTTP/1.1\r\nHost: voice.discord.media:2053\r\n")
                );
                let mut response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                    Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".to_vec();
                response.extend_from_slice(&[0x81, payload.len() as u8]);
                response.extend_from_slice(payload);
                stream.write_all(&response).unwrap();
                if measurement != NotMeasured {
                    for round in 0..2 {
                        let mut ping = [0; 14];
                        stream.read_exact(&mut ping).unwrap();
                        assert_eq!(ping[..2], [0x89, 0x88]);
                        if matches!(
                            (round, measurement),
                            (0, FirstPongTimeout) | (1, SecondPongTimeout)
                        ) {
                            let _ = stream.read(&mut [0]);
                            return;
                        }
                        let mut pong = [0_u8; 10];
                        pong[..2].copy_from_slice(&[0x8a, 8]);
                        for index in 0..8 {
                            pong[2 + index] = ping[6 + index] ^ ping[2 + index % 4];
                        }
                        if round == 1 && measurement == Inconclusive {
                            pong[9] ^= 1;
                        }
                        stream.write_all(&pong).unwrap();
                    }
                }
            });
            let socket = TcpStream::connect(address).unwrap();
            let result = r2o_fetch_connected_stream_with_roots_and_encoding(
                &options,
                socket,
                address,
                Instant::now(),
                R2oFetchEncoding::Identity,
                roots.clone(),
                None,
                None,
                (measurement != NotMeasured).then_some(R2oFetchPhaseBudget {
                    timeout: options.deadline,
                    deadline: Some(Instant::now() + options.deadline),
                    rtc_transport: probe,
                }),
            )
            .unwrap();
            server.join().unwrap();
            assert_eq!(result.status, 101);
            assert_eq!(result.complete, verified);
            assert_eq!(result.application_verified, verified);
            assert_eq!(result.rtc_transport, measurement);
        }
    }

    #[test]
    fn gateway_json_hello_reads_only_the_top_level_op() {
        assert_eq!(r2o_gateway_json_op(b"{\"op\":10}"), Some(10));
        assert_eq!(
            r2o_gateway_json_op(b" \r\n{\"op\" : 10 , \"d\":{}}"),
            Some(10)
        );
        assert_eq!(r2o_gateway_json_op(b"{\"d\":{},\"op\":10}"), Some(10));
        assert_eq!(
            r2o_gateway_json_op(b"{\"d\":{\"op\":10},\"op\":9}"),
            Some(9)
        );
        assert_eq!(r2o_gateway_json_op(b"{\"d\":{\"op\":10}}"), None);
        assert_eq!(r2o_gateway_json_op(b"{\"op\":\"10\"}"), None);
        assert_eq!(r2o_gateway_json_op(b"{\"op\":10},\"x\":1"), Some(10));
        assert_eq!(r2o_gateway_json_op(b"{\"op\":100000}"), Some(100_000));
        assert_eq!(r2o_gateway_json_op(b"{\"op\":100001}"), None);
        assert_eq!(r2o_gateway_json_op(b"{\"op\":999999999999}"), None);
        assert_eq!(r2o_gateway_json_op(b"{\"op\":10x}"), None);
        assert_eq!(r2o_gateway_json_op(b"{\"op\":}"), None);
        assert_eq!(r2o_gateway_json_op(b"[]"), None);
        assert_eq!(
            r2o_gateway_json_op(b"{\"escaped\\\"key\":1,\"op\":10}"),
            Some(10)
        );
    }

    #[test]
    fn gateway_upgrade_headers_follow_parsing() {
        assert_eq!(
            r2o_gateway_header_value(b"Upgrade: WebSocket", b"Upgrade"),
            Some(b"WebSocket".as_slice())
        );
        assert_eq!(
            r2o_gateway_header_value(b"upgrade:\t websocket \t", b"Upgrade"),
            Some(b"websocket".as_slice())
        );
        assert_eq!(
            r2o_gateway_header_value(b"UpgradeX: websocket", b"Upgrade"),
            None
        );
        assert_eq!(
            r2o_gateway_header_value(b"Upgrade : websocket", b"Upgrade"),
            None
        );
        assert!(r2o_gateway_connection_upgrade(b"keep-alive, Upgrade"));
        assert!(r2o_gateway_connection_upgrade(b"upgrade"));
        assert!(!r2o_gateway_connection_upgrade(b"keep-alive"));
        assert!(!r2o_gateway_connection_upgrade(b"UpgradeX"));
        assert_eq!(r2o_gateway_status_code(b"HTTP/1.1 101"), Some(101));
        assert_eq!(r2o_gateway_status_code(b"HTTP/1.1\t404"), Some(404));
        assert_eq!(r2o_gateway_status_code(b"HTTP/1.1 99"), None);
        assert_eq!(r2o_gateway_status_code(b"HTTP/1.1 600"), None);
        assert_eq!(r2o_gateway_status_code(b"HTTP/1.0 200"), None);
        assert_eq!(r2o_gateway_status_code(b"HTTP/1.1"), None);
    }

    #[test]
    fn fallback_path_filter_matches_c() {
        assert!(super::r2o_fallback_path_allowed("/", None, "/css/site.css"));
        assert!(!super::r2o_fallback_path_allowed(
            "/css/site.css",
            None,
            "/css/site.css"
        ));
        assert!(!super::r2o_fallback_path_allowed(
            "/",
            Some("/css/site.css"),
            "/css/site.css"
        ));
        assert!(!super::r2o_fallback_path_allowed("/", None, ""));
        assert!(!super::r2o_fallback_path_allowed("/", None, "css/site.css"));
        assert!(!super::r2o_fallback_path_allowed("/", None, "/../site.css"));
    }

    #[test]
    fn volume_verdict_names_match_c() {
        use super::R2oFetchVolumeTxVerdict;
        assert_eq!(R2oFetchVolumeTxVerdict::Cut.r2o_label(), "обрыв по объёму");
        assert_eq!(R2oFetchVolumeTxVerdict::Passed.r2o_label(), "объём прошёл");
        assert_eq!(
            R2oFetchVolumeTxVerdict::Short.r2o_label(),
            "объём не набран — вердикта нет"
        );
        assert_eq!(
            R2oFetchVolumeTxVerdict::Unreachable.r2o_label(),
            "мишень не ответила"
        );
    }

    #[test]
    fn external_https_redirect_matches_c() {
        use super::r2o_fetch_external_https_redirect;
        for status in [301, 302, 303, 307, 308] {
            assert!(
                r2o_fetch_external_https_redirect(status, b"https://example.com/path"),
                "{status}"
            );
        }
        assert!(!r2o_fetch_external_https_redirect(
            200,
            b"https://example.com/"
        ));
        assert!(!r2o_fetch_external_https_redirect(
            301,
            b"http://example.com/"
        ));
        assert!(!r2o_fetch_external_https_redirect(301, b"https:///"));
        assert!(!r2o_fetch_external_https_redirect(
            301,
            b"https://exa_mple.com/"
        ));
        assert!(!r2o_fetch_external_https_redirect(
            301,
            b"https://example.com/\x01"
        ));
        assert!(r2o_fetch_external_https_redirect(
            301,
            b"https://example.com:8443/[::1]"
        ));
    }

    #[test]
    fn request_page_budget_c_regression() {
        use super::{
            R2oBudgetTcpAction, R2oBudgetTcpState, R2oFetchHttpOutcome, R2oRequestPageBudgetState,
            R2oRequestPageDecision, R2oRequestPageLevel, R2oRequestPageResponse,
            r2o_budget_passed_note, r2o_budget_say, r2o_request_page_budget_from_state,
        };
        use crate::r2o_volume::{R2oPacketBudgetOutcome, R2oVolumePacketBudget};

        fn response(
            status: u16,
            body_bytes: u64,
            body_expected: u64,
            complete: bool,
            framing_valid: bool,
            cloudflare_challenge: bool,
            location: &str,
            outcome: R2oFetchHttpOutcome,
            evidence: &str,
            connection_close: bool,
            read_error: &str,
        ) -> R2oRequestPageResponse {
            R2oRequestPageResponse {
                status,
                body_bytes,
                body_expected,
                complete,
                framing_valid,
                range_expected: None,
                css_content_type: false,
                cloudflare_challenge,
                location: location.into(),
                outcome,
                evidence: evidence.into(),
                connection_close,
                local_limit: false,
                read_error: read_error.into(),
            }
        }

        fn budget_number(budget: R2oVolumePacketBudget) -> u8 {
            match budget {
                R2oVolumePacketBudget::NotMeasured => 0,
                R2oVolumePacketBudget::NotApplicable => 3,
                R2oVolumePacketBudget::Cut => 2,
                R2oVolumePacketBudget::Passed => 1,
            }
        }

        fn emit(
            name: &str,
            response: &R2oRequestPageResponse,
            initial_path: Option<&str>,
            budget: Option<&R2oPacketBudgetOutcome>,
            output: &mut String,
        ) {
            let state = R2oRequestPageBudgetState {
                host: "budget.example",
                initial_path,
                requested_range: false,
                redirects: 0,
                tls12: false,
                response,
                budget,
                write_error: None,
            };
            match r2o_request_page_budget_from_state(&state) {
                R2oRequestPageDecision::Follow(path) => {
                    output.push_str(&format!("request|{name}|follow={path}\n"));
                }
                R2oRequestPageDecision::Final(result) => {
                    output.push_str(&format!(
                        "request|{name}|level={}|status={}|complete={}|budget={}|location={}|reason={}\n",
                        result.level as u8,
                        result.status,
                        u8::from(result.complete),
                        budget_number(result.budget),
                        result.location,
                        result.reason
                    ));
                }
            }
        }

        let mut output = String::new();
        let same_origin = response(
            302,
            0,
            0,
            true,
            true,
            false,
            "/next",
            R2oFetchHttpOutcome::Positive,
            "",
            false,
            "",
        );
        emit("same-origin", &same_origin, Some("/"), None, &mut output);
        let external = response(
            302,
            0,
            0,
            true,
            true,
            false,
            "https://other.example/x",
            R2oFetchHttpOutcome::Positive,
            "",
            false,
            "",
        );
        emit("external-redirect", &external, Some("/"), None, &mut output);
        let challenge = response(
            403,
            0,
            0,
            true,
            true,
            true,
            "",
            R2oFetchHttpOutcome::Positive,
            "",
            false,
            "",
        );
        emit("challenge", &challenge, Some("/"), None, &mut output);
        let denied = response(
            451,
            0,
            0,
            true,
            true,
            false,
            "",
            R2oFetchHttpOutcome::LegalDenial,
            "HTTP 451",
            false,
            "",
        );
        emit("denied-451", &denied, Some("/"), None, &mut output);
        let ok = response(
            200,
            2,
            2,
            true,
            true,
            false,
            "",
            R2oFetchHttpOutcome::Positive,
            "",
            false,
            "",
        );
        emit("complete-2xx", &ok, Some("/"), None, &mut output);
        let short = response(
            200,
            2,
            10,
            false,
            true,
            false,
            "",
            R2oFetchHttpOutcome::Positive,
            "",
            false,
            "сервер закрыл соединение посреди тела",
        );
        emit("short-body", &short, Some("/"), None, &mut output);
        let mut keepalive = R2oBudgetTcpState::r2o_new(3);
        assert_eq!(
            keepalive.r2o_step(Some(2), false),
            R2oBudgetTcpAction::Repeat
        );
        assert_eq!(
            keepalive.r2o_step(Some(6), false),
            R2oBudgetTcpAction::Passed
        );
        let keepalive_budget = r2o_budget_say(
            R2oVolumePacketBudget::Passed,
            r2o_budget_passed_note(6, keepalive.need, keepalive.requests),
        );
        emit(
            "keepalive-pass",
            &ok,
            Some("/"),
            Some(&keepalive_budget),
            &mut output,
        );
        let mut close = R2oBudgetTcpState::r2o_new(3);
        assert_eq!(
            close.r2o_step(Some(2), true),
            R2oBudgetTcpAction::ConnectionClose
        );
        let close_budget = R2oPacketBudgetOutcome {
            budget: R2oVolumePacketBudget::NotApplicable,
            note: String::new(),
        };
        emit(
            "conn-close",
            &ok,
            Some("/"),
            Some(&close_budget),
            &mut output,
        );
        let silence = response(
            0,
            0,
            0,
            false,
            false,
            false,
            "",
            R2oFetchHttpOutcome::Neutral,
            "",
            false,
            "HTTP read timeout",
        );
        emit("silence", &silence, Some("/"), None, &mut output);
        emit("no-budget-complete-2xx", &ok, Some("/"), None, &mut output);
        emit("no-budget-short-body", &short, Some("/"), None, &mut output);
        emit(
            "no-budget-challenge",
            &challenge,
            Some("/"),
            None,
            &mut output,
        );
        emit(
            "no-budget-denied-451",
            &denied,
            Some("/"),
            None,
            &mut output,
        );
        assert_eq!(R2oRequestPageLevel::Application as u8, 3);
        if let Ok(path) = std::env::var("R2O_REQUEST_PAGE_BUDGET_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }
}

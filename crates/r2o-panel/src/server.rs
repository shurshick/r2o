use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{IoSlice, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const REQUEST_MAX: usize = 32 * 1024;
const BODY_MAX: usize = 4 * 1024 * 1024;
const LIVE_STATUS_MAX: usize = 1024 * 1024;
const STATIC_ASSET_MAX: usize = 1024 * 1024;
const WORKER_CONFIG_MAX: usize = 1024 * 1024;
const TELEGRAM_BODY_MAX: usize = 4096;
const WORKER_MAX: usize = 8;
const TELEGRAM_DIAGNOSTICS_MAX: usize = 256 * 1024;
// D2O reserves the last byte of its 131072-byte buffer and requires a separate EOF read.
const TELEGRAM_STATS_MAX: usize = 131_071;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(60);
const LISTS_REFRESH_TIMEOUT: Duration = Duration::from_secs(10 * 60);
// Включает предел фаз диагностики Telegram и передачу отчёта через локальный сокет.
const TELEGRAM_CHECK_TIMEOUT: Duration = Duration::from_secs(255);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
const UPDATE_INSTALL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static LAST_HEARTBEAT: Mutex<u64> = Mutex::new(0);

#[path = "cpu_history.rs"]
mod cpu_history;
#[path = "exclusions.rs"]
mod exclusions;
#[path = "policies.rs"]
mod policies;
#[path = "process_memory.rs"]
mod process_memory;
#[path = "remote_access.rs"]
mod remote_access;
pub(crate) use remote_access::{AccessChange, access_status, change_access};
#[path = "telegram_proxy.rs"]
mod telegram_proxy;
#[path = "warp.rs"]
mod warp;

#[derive(Clone, Debug)]
pub struct Config {
    pub live_path: PathBuf,
    pub live_extra_paths: Vec<PathBuf>,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub asset_dir: PathBuf,
    pub health_path: PathBuf,
    pub service_path: PathBuf,
    pub update_state_path: PathBuf,
    pub updater_path: PathBuf,
    pub manager_path: PathBuf,
    pub manager_root: PathBuf,
    pub engine_pid_path: PathBuf,
    pub engine_pid_fallback: Option<PathBuf>,
    pub controller_pid_path: PathBuf,
    pub controller_pid_fallback: Option<PathBuf>,
    pub telegram_pid_path: PathBuf,
    pub telegram_status_path: PathBuf,
    pub telegram_stats_path: PathBuf,
    pub mode: String,
    pub panel_listen: String,
    pub keenetic: bool,
    pub openwrt: bool,
    pub version: String,
    pub commit: String,
    pub built: String,
    pub queue_num: u16,
    pub queue_num6: u16,
    pub flow_capacity: u32,
    pub ipv6_enabled: bool,
    pub mark: String,
    pub probe_mark: String,
    pub only_mark: String,
    pub firewall_backend: String,
    pub ports: String,
    pub connbytes: String,
    pub voice_ports: String,
    pub voice_connbytes: String,
    pub http_keepalive_ports: String,
    pub dns_ports: String,
    pub tg_port: u16,
    pub ppe_deoffload: bool,
    pub log_max: u32,
    pub log_keep: u32,
    pub log_every: u16,
    pub config_exists: bool,
    pub dirty: bool,
    pub control_enabled: bool,
    pub started_epoch: i64,
    pub unknown_keys: Vec<String>,
    telegram_check_running: Arc<AtomicBool>,
    telegram_proxy_check_running: Arc<AtomicBool>,
    update_worker_running: Arc<AtomicBool>,
    action: Arc<Mutex<String>>,
    cpu_history: Arc<Mutex<cpu_history::History>>,
    process_memory: Arc<Mutex<process_memory::Cache>>,
    remote_sessions: Arc<Mutex<remote_access::Sessions>>,
    warp_work: Arc<Mutex<warp::Work>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            live_path: "/opt/r2o/state/live.json".into(),
            live_extra_paths: Vec::new(),
            config_path: "/opt/r2o/config".into(),
            state_dir: "/opt/r2o/state".into(),
            asset_dir: "/opt/r2o/panel".into(),
            health_path: "/tmp/r2o/r2o-panel.health".into(),
            service_path: "/opt/etc/init.d/S99r2o".into(),
            update_state_path: "/opt/r2o/state/update.json".into(),
            updater_path: "/opt/r2o/r2o-update.sh".into(),
            manager_path: "/opt/r2o/r2o-manager".into(),
            manager_root: "/opt/r2o".into(),
            engine_pid_path: "/opt/r2o/run/r2o-datapath.pid".into(),
            engine_pid_fallback: None,
            controller_pid_path: "/opt/r2o/run/r2o.pid".into(),
            controller_pid_fallback: None,
            telegram_pid_path: "/opt/r2o/run/r2o-telegram.pid".into(),
            telegram_status_path: "/opt/r2o/state/telegram.status".into(),
            telegram_stats_path: "/opt/r2o/state/telegram.stats.sock".into(),
            mode: "observe".into(),
            panel_listen: "127.0.0.1:8090".into(),
            keenetic: false,
            openwrt: false,
            version: "dev".into(),
            commit: String::new(),
            built: String::new(),
            queue_num: 2000,
            queue_num6: 2001,
            flow_capacity: 2048,
            ipv6_enabled: true,
            mark: "45".into(),
            probe_mark: "0".into(),
            only_mark: String::new(),
            firewall_backend: "auto".into(),
            ports: "0:65535".into(),
            connbytes: "0:8".into(),
            voice_ports: "50000:50099,1400,3478:3481,5349,19294:19344".into(),
            voice_connbytes: "0:4".into(),
            http_keepalive_ports: "80".into(),
            dns_ports: "53,853".into(),
            tg_port: 1443,
            ppe_deoffload: true,
            log_max: 2_097_152,
            log_keep: 1_048_576,
            log_every: 60,
            config_exists: false,
            dirty: false,
            control_enabled: false,
            started_epoch: 0,
            unknown_keys: Vec::new(),
            telegram_check_running: Arc::new(AtomicBool::new(false)),
            telegram_proxy_check_running: Arc::new(AtomicBool::new(false)),
            update_worker_running: Arc::new(AtomicBool::new(false)),
            action: Arc::new(Mutex::new("idle".into())),
            cpu_history: Default::default(),
            process_memory: Arc::new(Mutex::new(process_memory::Cache::default())),
            remote_sessions: Arc::new(Mutex::new(remote_access::Sessions::default())),
            warp_work: Arc::new(Mutex::new(warp::Work::default())),
        }
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Cow<'static, [u8]>,
    pub headers: Vec<(String, String)>,
}

impl Response {
    fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self::with_body(status, content_type, Cow::Owned(body.into()))
    }

    fn with_body(status: u16, content_type: &str, body: Cow<'static, [u8]>) -> Self {
        Self {
            status,
            content_type: content_type.into(),
            body,
            headers: Vec::new(),
        }
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Полные байты HTTP/1.1-ответа в том же порядке заголовков, что C
    /// `response_ex`. Нужен differential-тестам и не скрывает extra-заголовки.
    pub fn to_http_bytes(&self) -> Vec<u8> {
        let mut bytes = self.http_head();
        bytes.extend_from_slice(&self.body);
        bytes
    }

    fn http_head(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            202 => "Accepted",
            304 => "Not Modified",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            415 => "Unsupported Media Type",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            409 => "Conflict",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let mut bytes = Vec::new();
        write!(
            &mut bytes,
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nContent-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n",
            self.status,
            reason,
            self.content_type,
            self.body.len()
        )
        .expect("Vec writer is infallible");
        for (name, value) in &self.headers {
            write!(&mut bytes, "{name}: {value}\r\n").expect("Vec writer is infallible");
        }
        bytes.extend_from_slice(b"\r\n");
        bytes
    }

    fn send(self, stream: &mut TcpStream) -> std::io::Result<()> {
        self.send_before(stream, std::time::Instant::now() + RESPONSE_TIMEOUT)
    }

    fn send_before(
        self,
        stream: &mut TcpStream,
        deadline: std::time::Instant,
    ) -> std::io::Result<()> {
        let head = self.http_head();
        let mut parts = [IoSlice::new(&head), IoSlice::new(&self.body)];
        let mut remaining_parts = &mut parts[..];

        // D2O `response_ex`: один абсолютный дедлайн на заголовки и тело,
        // включая повторные частичные записи.
        while !remaining_parts.is_empty() {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "panel response deadline",
                ));
            }
            stream.set_write_timeout(Some(remaining))?;
            match stream.write_vectored(remaining_parts) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "panel response write returned zero",
                    ));
                }
                Ok(written) => IoSlice::advance_slices(&mut remaining_parts, written),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if std::time::Instant::now() >= deadline {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Request<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    query_present: bool,
    headers: Vec<(&'a str, &'a str)>,
    body: &'a [u8],
    https_proxy: bool,
    keendns_host: Option<&'a str>,
    any_network: bool,
    remote: bool,
}

impl<'a> Request<'a> {
    fn parse(raw: &'a [u8]) -> Result<Self, u16> {
        let end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(400u16)?;
        if end > REQUEST_MAX {
            return Err(431);
        }
        let head = std::str::from_utf8(&raw[..end]).map_err(|_| 400u16)?;
        let mut lines = head.split("\r\n");
        let mut first = lines.next().ok_or(400u16)?.split_ascii_whitespace();
        let method = first.next().ok_or(400u16)?;
        let target = first.next().ok_or(400u16)?;
        let version = first.next().ok_or(400u16)?;
        if first.next().is_some()
            || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
            || !target.starts_with('/')
            || target.len() > 255
        {
            return Err(400);
        }
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line.split_once(':').ok_or(400u16)?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(400);
            }
            headers.push((name, value.trim_matches([' ', '\t'])));
        }
        let query_present = target.contains('?');
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        Ok(Self {
            method,
            path,
            query,
            query_present,
            headers,
            body: &raw[end + 4..],
            https_proxy: false,
            keendns_host: None,
            any_network: false,
            remote: false,
        })
    }

    fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    }

    fn panel_authority(&self) -> Option<&'a str> {
        self.keendns_host.or_else(|| self.unique_header("Host"))
    }

    fn unique_header(&self, name: &str) -> Option<&'a str> {
        let mut values = self
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value);
        let value = values.next()?;
        values.next().is_none().then_some(value)
    }
}

pub fn handle_request(config: &Config, raw: &[u8]) -> Response {
    handle_request_at(config, raw, None)
}

fn handle_request_at(config: &Config, raw: &[u8], stream: Option<&TcpStream>) -> Response {
    let request = match Request::parse(raw) {
        Ok(request) => request,
        Err(431) => return text_response(431, "request too large\n"),
        Err(_) => return text_response(400, "bad request\n"),
    };
    remote_access::route(config, request, stream)
}

fn route_request(config: &Config, request: Request<'_>, stream: Option<&TcpStream>) -> Response {
    if request.path.starts_with("/assets/warp/") {
        return warp::asset(config, &request, stream);
    }
    if request.path == "/api/warp" || request.path.starts_with("/api/warp/") {
        return warp::api(config, &request, stream);
    }
    if request.path == "/api/telegram/mtproto-link" {
        return telegram_mtproto_link(config, &request);
    }
    if request.path == policies::PATH {
        return policies::handle(config, &request, stream);
    }
    if request.path == exclusions::PATH {
        return exclusions::handle(config, &request);
    }
    if request.path == "/api/telegram/workers" {
        if !matches!(request.method, "GET" | "POST") {
            return text_response(405, "method not allowed\n");
        }
        return api_workers(config, &request);
    }
    if matches!(
        request.path,
        telegram_proxy::SETTINGS_PATH | telegram_proxy::CHECK_PATH
    ) {
        return telegram_proxy::handle(config, &request);
    }
    if matches!(request.path, "/api/update" | "/api/update/catalog") {
        if request.method != "GET" {
            return text_response(405, "method not allowed\n");
        }
        if request.path == "/api/update/catalog" {
            return match read_regular_file(
                &config.manager_root.join("state/update-catalog.json"),
                1024 * 1024,
            ) {
                Ok(bytes) => Response::new(200, "application/json; charset=utf-8", bytes)
                    .header("Cache-Control", "no-store"),
                Err(_) => json_response(200, &json!({"releases":[]})),
            };
        }
        return api_update(config);
    }
    if request.path == "/api/diagnostics" {
        if !matches!(request.method, "GET" | "POST") {
            return Response::new(405, "text/plain; charset=utf-8", Vec::new())
                .header("Cache-Control", "no-store");
        }
        return api_diagnostics(config, &request);
    }
    if request.path == "/tunnel/history" {
        if request.method != "GET" {
            return text_response(405, "method not allowed\n");
        }
        return match read_telegram_history(&config.telegram_stats_path) {
            Some(rows) => diagnostic_response(200, serde_json::to_vec(&rows).unwrap_or_default()),
            None => diagnostic_response(503, b"{\"available\":false}".to_vec()),
        };
    }
    if request.path == "/tunnel/stats" {
        if request.method != "GET" {
            return text_response(405, "method not allowed\n");
        }
        return match read_telegram_stats(&config.telegram_stats_path) {
            Some(stats) => json_response(200, &stats),
            None => json_response(
                503,
                &json!({"ok": false, "error": "процесс Telegram не вернул статистику"}),
            ),
        };
    }
    if request.path == "/tunnel/check" {
        if request.method == "GET" {
            return json_response(200, &telegram_diagnostics_snapshot(config));
        }
        if request.method == "POST" {
            return match start_telegram_check(config, "telegram-check") {
                Ok(()) => json_response(202, &json!({"ok": true})),
                Err(ActionError::Busy) => json_response(
                    409,
                    &json!({"ok": false, "error": "диагностика Telegram уже выполняется"}),
                ),
                Err(_) => json_response(
                    500,
                    &json!({"ok": false, "error": "не удалось запустить диагностику Telegram"}),
                ),
            };
        }
        return text_response(405, "method not allowed\n");
    }
    if request.path == "/tunnel/enable" || request.path == "/tunnel/disable" {
        if request.method != "POST" {
            return text_response(405, "method not allowed\n");
        }
        let control_path = if request.path.ends_with("enable") {
            "/api/control/telegram-enable"
        } else {
            "/api/control/telegram-disable"
        };
        return api_control_path(config, &request, control_path);
    }
    if request.path.starts_with("/api/control/") {
        if request.method != "POST" {
            return text_response(405, "method not allowed\n");
        }
        return api_control(config, &request);
    }
    if request.method != "GET" {
        return text_response(405, "method not allowed\n");
    }
    if request.path == "/api/status" {
        return api_status(config, request.query, false);
    }
    panel_asset(config, &request)
}

fn panel_asset(config: &Config, request: &Request<'_>) -> Response {
    if request.path == "/" {
        return static_asset(config, request, "index.html", "text/html; charset=utf-8");
    }
    for (route, file, content_type) in [
        ("/assets/favicon.svg", "favicon.svg", "image/svg+xml"),
        ("/assets/meta-marks.png", "meta-marks.png", "image/png"),
        (
            "/assets/refresh-mask.svg",
            "refresh-mask.svg",
            "image/svg+xml",
        ),
        ("/assets/panel.css", "panel.css", "text/css; charset=utf-8"),
        (
            "/assets/panel.js",
            "panel.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/marked.js",
            "marked.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/release-markdown.js",
            "release-markdown.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/diagnostics.js",
            "diagnostics.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/telegram-flow.js",
            "telegram-flow.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/telegram-flow-prototype.js",
            "telegram-flow-prototype.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/gsap.js",
            "gsap.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/panel-motion.js",
            "panel-motion.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/supporter-gallery.css",
            "supporter-gallery.css",
            "text/css; charset=utf-8",
        ),
        (
            "/assets/supporter-gallery.js",
            "supporter-gallery.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/supporter-art.js",
            "supporter-art.js",
            "application/javascript; charset=utf-8",
        ),
        (
            "/assets/supporters.js",
            "supporters.js",
            "application/javascript; charset=utf-8",
        ),
        ("/assets/onest.woff2", "fonts/onest.woff2", "font/woff2"),
        ("/assets/jbmono.woff2", "fonts/jbmono.woff2", "font/woff2"),
        (
            "/assets/nunito-cyrillic.woff2",
            "fonts/nunito-cyrillic.woff2",
            "font/woff2",
        ),
        (
            "/assets/nunito-latin.woff2",
            "fonts/nunito-latin.woff2",
            "font/woff2",
        ),
        (
            "/assets/manrope-cyrillic.woff2",
            "fonts/manrope-cyrillic.woff2",
            "font/woff2",
        ),
        (
            "/assets/manrope-latin.woff2",
            "fonts/manrope-latin.woff2",
            "font/woff2",
        ),
        (
            "/assets/unbounded-cyrillic.woff2",
            "fonts/unbounded-cyrillic.woff2",
            "font/woff2",
        ),
        (
            "/assets/unbounded-latin.woff2",
            "fonts/unbounded-latin.woff2",
            "font/woff2",
        ),
        (
            "/assets/unbounded-wordmark.woff2",
            "fonts/unbounded-wordmark.woff2",
            "font/woff2",
        ),
        (
            "/assets/plexmono-cyrillic.woff2",
            "fonts/plexmono-cyrillic.woff2",
            "font/woff2",
        ),
        (
            "/assets/plexmono-latin.woff2",
            "fonts/plexmono-latin.woff2",
            "font/woff2",
        ),
        (
            "/assets/plexmono-semibold-cyrillic.woff2",
            "fonts/plexmono-semibold-cyrillic.woff2",
            "font/woff2",
        ),
        (
            "/assets/plexmono-semibold-latin.woff2",
            "fonts/plexmono-semibold-latin.woff2",
            "font/woff2",
        ),
    ] {
        if request.path == route {
            return static_asset(config, request, file, content_type);
        }
    }
    text_response(404, "not found\n")
}

pub fn serve(listener: TcpListener, config: Config) -> std::io::Result<()> {
    STOP_REQUESTED.store(false, Ordering::Release);
    #[cfg(unix)]
    unsafe {
        let handler = stop_signal as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
    listener.set_nonblocking(true)?;
    let mut next_cpu = std::time::Instant::now();
    while !STOP_REQUESTED.load(Ordering::Acquire) {
        let now = std::time::Instant::now();
        if now >= next_cpu {
            next_cpu = now + cpu_history::INTERVAL;
            let sample = cpu_history::read_cpu();
            config
                .cpu_history
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record(now, sample);
        }
        let _ = runtime_heartbeat(&config.health_path);
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                wait_for_connection(&listener)?;
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if handle_connection(&mut stream, &config).is_err() {
            continue;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn wait_for_connection(listener: &TcpListener) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let mut watch = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // Таймаут сохраняет период проверки heartbeat, а входящее соединение будит панель раньше.
    if unsafe { libc::poll(&mut watch, 1, 100) } < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn wait_for_connection(_: &TcpListener) -> std::io::Result<()> {
    std::thread::sleep(Duration::from_millis(100));
    Ok(())
}

fn handle_connection(stream: &mut TcpStream, config: &Config) -> std::io::Result<()> {
    if stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .is_err()
        || stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .is_err()
    {
        return Ok(());
    }
    let request = read_request(stream)?;
    let response = match request {
        Ok(raw)
            if Request::parse(&raw)
                .is_ok_and(|r| r.method == "POST" && r.path == telegram_proxy::CHECK_PATH) =>
        {
            return telegram_proxy::serve_check(stream, config, raw);
        }
        Ok(raw) => handle_request_at(config, &raw, Some(stream)),
        Err(status) => text_response(
            status,
            if status == 408 {
                "request timeout\n"
            } else if status == 431 {
                "request too large\n"
            } else {
                "bad request\n"
            },
        ),
    };
    response.send(stream)
}

#[cfg(unix)]
extern "C" fn stop_signal(_: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Release);
}

#[cfg(unix)]
fn runtime_heartbeat(path: &Path) -> std::io::Result<()> {
    let now = monotonic_ms();
    let mut last = LAST_HEARTBEAT.lock().expect("heartbeat clock lock");
    if *last != 0 && now >= *last && now - *last < 1000 {
        return Ok(());
    }
    let pid = std::process::id();
    let start_ticks = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| {
            let close = stat.rfind(')')?;
            stat[close + 1..]
                .split_whitespace()
                .nth(19)?
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0);
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".into());
    let release = option_env!("R2O_RELEASE_ID").unwrap_or("dev");
    let body = format!("R2OH1 {pid} {start_ticks} {now} {boot} {release} 20 - 0 1 1\n");
    let temp = PathBuf::from(format!("{}.tmp.{pid}", path.display()));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
    let mut file = options.open(&temp)?;
    if let Err(error) = file
        .write_all(body.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    drop(file);
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    *last = now;
    static LAST_MEMORY: Mutex<u64> = Mutex::new(0);
    r2o_core::memory_diagnostics::from_heartbeat(
        path,
        start_ticks,
        now,
        &mut LAST_MEMORY.lock().expect("memory heartbeat clock lock"),
    );
    Ok(())
}

#[cfg(not(unix))]
fn runtime_heartbeat(_: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn monotonic_ms() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
        return 0;
    }
    (time.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add((time.tv_nsec as u64) / 1_000_000)
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<Result<Vec<u8>, u16>> {
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if raw.len() >= REQUEST_MAX {
            return Ok(Err(431));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Ok(Err(408));
        }
        stream.set_read_timeout(Some(remaining))?;
        let available = chunk.len().min(REQUEST_MAX + 1 - raw.len());
        match stream.read(&mut chunk[..available]) {
            Ok(0) => return Ok(Err(400)),
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(Err(408));
            }
            Err(e) => return Err(e),
        }
        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = end + 4;
            break;
        }
    }
    let header = String::from_utf8_lossy(&raw[..header_end]);
    let post_path = header
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("POST "))
        .and_then(|line| line.split_once(' '))
        .map(|(path, _)| path);
    let limit = match post_path {
        Some(exclusions::PATH) => exclusions::MAX_REQUEST,
        Some(
            "/api/panel/access"
            | remote_access::RCI_TOKEN
            | "/api/panel/policies"
            | "/api/panel/login"
            | "/api/panel/keendns/login"
            | "/api/panel/keendns",
        ) => remote_access::MAX_BODY,
        Some(
            "/api/telegram/workers" | telegram_proxy::SETTINGS_PATH | telegram_proxy::CHECK_PATH,
        ) => TELEGRAM_BODY_MAX,
        Some("/api/warp/configure") => warp::ROUTING_MAX,
        Some("/api/warp/configure-games") => warp::GAMES_MAX,
        Some(path)
            if path.starts_with("/api/warp/connect/")
                || path.starts_with("/api/warp/connect-auto/")
                || path.starts_with("/api/warp/connect-foreign/")
                || path.starts_with("/api/warp/connect-foreign-edge/") =>
        {
            warp::CONNECT_MAX
        }
        _ => return Ok(Ok(raw)),
    };
    let length = header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    if length > limit {
        return Ok(Err(400));
    }
    let expected = header_end.saturating_add(length);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while raw.len() < expected {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Ok(Err(400));
        }
        stream.set_read_timeout(Some(remaining))?;
        let available = (expected - raw.len()).min(chunk.len());
        match stream.read(&mut chunk[..available]) {
            Ok(0) => return Ok(Err(400)),
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(Err(400));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(Ok(raw))
}

fn text_response(status: u16, body: &str) -> Response {
    Response::new(
        status,
        "text/plain; charset=utf-8",
        body.as_bytes().to_vec(),
    )
}
fn json_response(status: u16, value: &Value) -> Response {
    Response::new(
        status,
        "application/json; charset=utf-8",
        serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

fn json_error(status: u16, message: &str) -> Response {
    json_response(status, &json!({"ok":false,"message":message}))
}

#[path = "diagnostic_export.rs"]
mod diagnostic_export;

fn diagnostic_response(status: u16, body: impl Into<Vec<u8>>) -> Response {
    Response::new(status, "application/json; charset=utf-8", body)
        .header("Cache-Control", "no-store")
}

fn api_diagnostics(config: &Config, request: &Request<'_>) -> Response {
    let dir = config.state_dir.join("diagnostics");
    if request.method == "POST" {
        if !config.control_enabled || !same_origin(request) {
            return diagnostic_response(
                403,
                "{\"error\":\"требуется запрос с того же источника\"}"
                    .as_bytes()
                    .to_vec(),
            );
        }
        if !matches!(request.query, "enable" | "disable" | "pause" | "clear") {
            return diagnostic_response(400, b"{}".to_vec());
        }
        if diagnostics_control(&dir, request.query).is_err() {
            return diagnostic_response(
                500,
                "{\"error\":\"не удалось изменить состояние диагностики\"}"
                    .as_bytes()
                    .to_vec(),
            );
        }
        return diagnostic_response(
            200,
            if diagnostics_enabled(&dir) {
                b"{\"enabled\":true}".to_vec()
            } else {
                b"{\"enabled\":false}".to_vec()
            },
        )
        .header("X-R2O-Diagnostics-Paused", diagnostics_paused(&dir));
    }
    if !diagnostics_enabled(&dir) {
        return diagnostic_response(200, b"{\"enabled\":false}".to_vec());
    }
    if !request.query_present || request.query == "status" {
        return diagnostic_response(200, b"{\"enabled\":true}".to_vec())
            .header("X-R2O-Diagnostics-Paused", diagnostics_paused(&dir));
    }
    let paused = diagnostics_paused(&dir);
    let Some(mut report) =
        diagnostic_export::collect(&dir, request.query == "download", paused == "true")
    else {
        return diagnostic_response(503, b"{\"enabled\":true,\"pending\":true}".to_vec())
            .header("X-R2O-Diagnostics-Paused", paused);
    };
    if request.query == "download"
        && paused != "true"
        && report.is_object()
        && let Some(history) = read_telegram_history(&config.telegram_stats_path)
    {
        report["telegram_sessions"] = history;
    }
    let response = diagnostic_response(200, serde_json::to_vec(&report).unwrap_or_default())
        .header("X-R2O-Diagnostics-Paused", paused);
    if request.query == "download" {
        response.header(
            "Content-Disposition",
            "attachment; filename=\"r2o-diagnostics.json\"",
        )
    } else {
        response
    }
}

fn diagnostics_dir_valid(dir: &Path, create: bool) -> bool {
    if create {
        match fs::create_dir(dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).is_err() {
                        return false;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return false,
        }
    }
    let Ok(metadata) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        metadata.uid() == unsafe { libc::geteuid() } && metadata.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn diagnostics_enabled(dir: &Path) -> bool {
    if !diagnostics_dir_valid(dir, false) {
        return false;
    }
    let Ok(metadata) = fs::symlink_metadata(dir.join("enabled")) else {
        return false;
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        metadata.uid() == unsafe { libc::geteuid() } && metadata.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn diagnostics_paused(dir: &Path) -> &'static str {
    if dir.join("paused").is_file() {
        "true"
    } else {
        "false"
    }
}

fn diagnostics_control(dir: &Path, action: &str) -> std::io::Result<()> {
    if !diagnostics_dir_valid(dir, true) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "каталог диагностики небезопасен",
        ));
    }
    #[cfg(unix)]
    let _guard = {
        let dir = File::open(dir)?;
        dir.lock()?;
        dir
    };
    fn create(path: &Path) -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)?.sync_all()
    }
    fn remove(dir: &Path, names: &[&str]) -> std::io::Result<()> {
        for name in names {
            match fs::remove_file(dir.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    let enabled = diagnostics_enabled(dir);
    match action {
        "pause" if enabled && diagnostics_paused(dir) == "false" => create(&dir.join("paused")),
        "enable" => {
            if !enabled {
                create(&dir.join("enabled"))?;
            }
            remove(dir, &["paused"])
        }
        "clear" if enabled => {
            remove(dir, &["enabled.next"])?;
            create(&dir.join("enabled.next"))?;
            fs::rename(dir.join("enabled.next"), dir.join("enabled"))?;
            remove(
                dir,
                &[
                    "report.json",
                    "report.new",
                    "report6.json",
                    "report6.new",
                    "runtime.json",
                    "refresh.request",
                ],
            )
        }
        "disable" => remove(
            dir,
            &[
                "enabled",
                "paused",
                "report.json",
                "report.new",
                "enabled.next",
            ],
        ),
        _ => Ok(()),
    }
}

fn api_status(config: &Config, query: &str, monitor: bool) -> Response {
    let live_bytes = read_regular_file(&config.live_path, LIVE_STATUS_MAX).ok();
    let mut live_revision = live_bytes.as_deref().and_then(catalog_revision);
    let mut live = live_bytes
        .as_deref()
        .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
        .filter(Value::is_object);
    drop(live_bytes);
    let engine_pid = pid_path_running(&config.engine_pid_path).or_else(|| {
        config
            .engine_pid_fallback
            .as_deref()
            .and_then(pid_path_running)
    });
    if let Some(snapshot) = &mut live {
        normalize_dns_profiles(snapshot);
    }
    let controller_running = pid_path_running(&config.controller_pid_path).is_some()
        || config
            .controller_pid_fallback
            .as_deref()
            .and_then(pid_path_running)
            .is_some();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    for path in &config.live_extra_paths {
        let Ok(extra_bytes) = read_regular_file(path, BODY_MAX) else {
            continue;
        };
        let Ok(mut extra @ Value::Object(_)) = serde_json::from_slice::<Value>(&extra_bytes) else {
            continue;
        };
        let extra_mtime = fs::metadata(path)
            .ok()
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
            .map(|modified| modified.as_secs());
        let extra_fresh = extra_mtime.is_some_and(|modified| {
            let within_window = if modified > now {
                modified - now <= 5
            } else {
                now - modified <= 15
            };
            let after_engine = engine_pid.is_none_or(|(_, started)| modified >= started);
            within_window && after_engine
        });
        if extra_fresh && extra.get("linked").and_then(Value::as_bool) == Some(true) {
            if let Some(live) = &mut live {
                let use_extra_catalog = extra["confirms"].as_u64().unwrap_or(0)
                    > live["confirms"].as_u64().unwrap_or(0)
                    || extra["targets"].as_u64().unwrap_or(0)
                        > live["targets"].as_u64().unwrap_or(0);
                if use_extra_catalog {
                    // Если массивы взяты из разных файлов, пока не используем общую ревизию.
                    live_revision = if extra.get("boxes").is_some() && extra.get("groups").is_some()
                    {
                        catalog_revision(&extra_bytes)
                    } else {
                        None
                    };
                }
                drop(extra_bytes);
                normalize_dns_profiles(&mut extra);
                merge_live_snapshot(live, &mut extra, use_extra_catalog);
            }
        }
    }
    let live_mtime = live
        .as_ref()
        .and_then(|_| fs::metadata(&config.live_path).ok())
        .and_then(|m| m.modified().ok())
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|modified| modified.as_secs());
    let live_fresh = live_mtime.is_some_and(|modified| {
        let within_window = if modified > now {
            modified - now <= 5
        } else {
            now - modified <= 15
        };
        let after_engine = engine_pid.is_none_or(|(_, started)| modified >= started);
        within_window && after_engine
    });
    let have_catalog = live
        .as_ref()
        .and_then(|v| v.get("catalog_at"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let linked = live
        .as_ref()
        .and_then(|v| v.get("linked"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && live_fresh
        && engine_pid.is_some()
        && controller_running;
    let (mut knowledge, revision, unchanged) = match live {
        Some(mut value) => {
            let revision = live_revision;
            let unchanged = revision
                .as_ref()
                .is_some_and(|r| query.strip_prefix("catalog_revision=") == Some(r.as_str()));
            if let Some(object) = value.as_object_mut() {
                if object.contains_key("linked") {
                    object.insert("linked".into(), Value::Bool(linked));
                }
                if unchanged {
                    for key in ["boxes", "groups"] {
                        if object.contains_key(key) {
                            object.insert(key.into(), Value::Null);
                        }
                    }
                }
                (value, revision, unchanged)
            } else {
                unavailable_knowledge()
            }
        }
        None => unavailable_knowledge(),
    };
    // Build the overview from counters, not a redacted copy of a live report.
    // Unknown fields, host names, configuration and per-process IDs stay private.
    let mut snapshot = if monitor {
        json!({"monitor_only":true})
    } else {
        let mut snapshot = snapshot(config, linked, have_catalog);
        let meta_searches: Vec<_> = knowledge["searches"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|search| {
                let product = r2o_core::meta::product(search["target"].as_str()?)?;
                Some(json!({
                    "product":product,"host":search["target"],"phase":search["phase"],
                    "plan":search["plan"],"last_result":search["last_result"],
                    "application":search["application"],"transport":search["transport"],
                }))
            })
            .take(20)
            .collect();
        snapshot["meta_protection"]["searches"] = Value::Array(meta_searches);
        snapshot
    };
    snapshot["mode"] = Value::String(config.mode.clone());
    for (name, value) in [
        ("controls_enabled", !monitor && config.control_enabled),
        ("engine_running", engine_pid.is_some()),
        ("controller_running", controller_running),
        ("live_fresh", live_fresh),
    ] {
        snapshot[name] = Value::Bool(value);
    }
    snapshot["cpu_history"] = config
        .cpu_history
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .snapshot(std::time::Instant::now());
    snapshot["memory"] = config
        .process_memory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .snapshot(config);
    if monitor {
        if let Some(rows) = snapshot["memory"]["components"].as_array_mut() {
            for row in rows {
                if let Some(fields) = row.as_object_mut() {
                    fields.remove("identity");
                }
            }
        }
        let active = knowledge["searches"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| {
                row["completed_at"].is_null()
                    && row["phase"] != "подтверждено, смотрим живой трафик"
            })
            .count();
        let mut counters = numeric_fields(&knowledge, &["confirms", "probes_used", "client_unfit"]);
        counters["linked"] = Value::Bool(linked);
        counters["active_searches"] = active.into();
        counters["measurements"] = numeric_fields(
            &knowledge["measurements"],
            &[
                "limit",
                "active",
                "cpu_usage_pct",
                "busiest_core_usage_pct",
                "scheduler_cpu_reserve_pct",
                "free_pct",
                "discovery_queued",
                "worker_threads_finishing",
            ],
        );
        knowledge = counters;
    }
    let mut result = serde_json::Map::new();
    result.insert("snapshot".into(), snapshot);
    result.insert("knowledge".into(), knowledge);
    if !monitor && let Some(revision) = revision {
        result.insert("catalog_revision".into(), Value::String(revision));
        result.insert("catalog_unchanged".into(), Value::Bool(unchanged));
    }
    json_response(200, &Value::Object(result))
}

fn numeric_fields(source: &Value, names: &[&str]) -> Value {
    let mut fields = serde_json::Map::new();
    for &name in names {
        if let Value::Number(number) = &source[name] {
            fields.insert(name.into(), Value::Number(number.clone()));
        }
    }
    Value::Object(fields)
}

fn merge_live_snapshot(primary: &mut Value, extra: &mut Value, use_extra_catalog: bool) {
    let primary_has_searches = primary
        .get("searches")
        .and_then(Value::as_array)
        .is_some_and(|searches| !searches.is_empty());
    let extra_searches = extra.get("searches").and_then(Value::as_array);
    let extra_has_searches = extra_searches.is_some_and(|searches| !searches.is_empty());
    let primary_events = primary["autopick"]["datapath_events"].as_u64().unwrap_or(0);
    let extra_events = extra["autopick"]["datapath_events"].as_u64().unwrap_or(0);
    let primary_suspects = primary["autopick"]["suspect_events"].as_u64().unwrap_or(0);
    let extra_suspects = extra["autopick"]["suspect_events"].as_u64().unwrap_or(0);
    let take_extra_autopick = extra_has_searches && !primary_has_searches
        || (extra_has_searches == primary_has_searches && extra_events > primary_events);

    let mut seen = HashSet::new();
    if let Some(searches) = primary.get("searches").and_then(Value::as_array) {
        for search in searches {
            seen.insert(live_search_key(search));
        }
    }
    if let Some(searches) = primary.get_mut("searches").and_then(Value::as_array_mut) {
        if let Some(extra_searches) = extra_searches {
            for search in extra_searches {
                if seen.insert(live_search_key(search)) {
                    searches.push(search.clone());
                }
            }
        }
    }
    merge_live_dns(primary, extra);
    merge_live_recipes(primary, extra);

    for key in ["probes_used", "client_unfit"] {
        add_live_counter(primary, extra, key);
    }
    if let Some(primary_autopick) = primary.get_mut("autopick").and_then(Value::as_object_mut) {
        for key in ["datapath_events", "suspect_events"] {
            let sum = primary_autopick
                .get(key)
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_add(extra["autopick"][key].as_u64().unwrap_or(0));
            primary_autopick.insert(key.into(), Value::from(sum));
        }
    }
    if take_extra_autopick && let Some(autopick) = extra.get("autopick") {
        primary["autopick"] = autopick.clone();
        if let Some(primary_autopick) = primary.get_mut("autopick").and_then(Value::as_object_mut) {
            primary_autopick.insert(
                "datapath_events".into(),
                Value::from(primary_events.saturating_add(extra_events)),
            );
            primary_autopick.insert(
                "suspect_events".into(),
                Value::from(primary_suspects.saturating_add(extra_suspects)),
            );
        }
    }

    if let Some(primary_measurements) = primary
        .get_mut("measurements")
        .and_then(Value::as_object_mut)
    {
        let shared = primary_measurements.get("shared").and_then(Value::as_bool) == Some(true)
            && extra["measurements"]["shared"].as_bool() == Some(true);
        for key in ["discovery_queued", "worker_threads_finishing"] {
            if let Some(extra_count) = extra["measurements"][key].as_u64() {
                let count = primary_measurements
                    .get(key)
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                primary_measurements
                    .insert(key.into(), Value::from(count.saturating_add(extra_count)));
            }
        }
        // Общий допуск уже целиком присутствует в основном снимке.
        if !shared {
            for key in ["active", "queued", "limit"] {
                let sum = primary_measurements
                    .get(key)
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .saturating_add(extra["measurements"][key].as_u64().unwrap_or(0));
                primary_measurements.insert(key.into(), Value::from(sum));
            }
            merge_live_min(primary_measurements, extra, "free_pct");
            merge_live_min(
                primary_measurements,
                extra,
                "scheduler_cpu_available_millicores",
            );
            merge_live_min(
                primary_measurements,
                extra,
                "scheduler_cpu_headroom_millicores",
            );
            merge_live_max(primary_measurements, extra, "discovery_cost_millicores");
            if primary_measurements
                .get("cpu_cores")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
                && let Some(cores) = extra["measurements"]["cpu_cores"].as_array()
            {
                primary_measurements.insert("cpu_cores".into(), Value::Array(cores.clone()));
            }
            if let Some(queues) = extra["measurements"]["nfqueue"].as_array()
                && let Some(current) = primary_measurements
                    .entry("nfqueue")
                    .or_insert_with(|| Value::Array(Vec::new()))
                    .as_array_mut()
            {
                for queue in queues.iter().filter(|row| row["queue"].is_number()) {
                    if !current.iter().any(|row| row["queue"] == queue["queue"]) {
                        current.push(queue.clone());
                    }
                }
            }
            merge_live_min(primary_measurements, extra, "scheduler_cpu_reserve_pct");
            if let Some(explicit) = primary_measurements
                .get("scheduler_cpu_reserve_pct")
                .and_then(Value::as_u64)
                && let Some(legacy) = primary_measurements.get("free_pct").and_then(Value::as_u64)
            {
                primary_measurements.insert(
                    "scheduler_cpu_reserve_pct".into(),
                    Value::from(explicit.min(legacy)),
                );
            }
            for key in ["cpu_usage_pct", "busiest_core_usage_pct"] {
                if primary_measurements
                    .get(key)
                    .and_then(Value::as_u64)
                    .is_none()
                    && let Some(value) = extra["measurements"][key].as_u64()
                {
                    primary_measurements.insert(key.into(), Value::from(value));
                }
            }
            merge_live_min(primary_measurements, extra, "mem_avail_mb");
            merge_live_max(primary_measurements, extra, "cores");
            merge_live_max(primary_measurements, extra, "mem_total_mb");
            merge_live_max(primary_measurements, extra, "conntrack_pct");
            if primary_measurements
                .get("limited_by")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
                && let Some(value) = extra["measurements"].get("limited_by")
            {
                primary_measurements.insert("limited_by".into(), value.clone());
            }
        }
    }

    if use_extra_catalog && let Some(object) = extra.as_object_mut() {
        for key in ["boxes", "groups", "targets"] {
            if let Some(value) = object.remove(key) {
                primary[key] = value;
            }
        }
    }
    add_live_counter(primary, extra, "confirms");
}

// Old live files can still be read while the controller is being updated.
fn normalize_dns_profiles(snapshot: &mut Value) {
    let Some(rows) = snapshot
        .get_mut("dns_services")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    if rows.iter().all(|row| row["connections"].is_array()) {
        return;
    }
    let mut profiles: Vec<Value> = Vec::with_capacity(rows.len());
    for mut row in std::mem::take(rows) {
        if row["scope"] != "router" || row["profile_id"].as_str().is_none() {
            continue;
        }
        if !row["connections"].is_array() {
            let configured = row["host"].as_str().and_then(|host| host.parse().ok());
            let resolved = row["resolved_ip"].as_str().and_then(|ip| ip.parse().ok());
            let endpoint = configured.or_else(|| {
                (row["dns_answer_confirmed"] == true && row["failure"] != "no_route")
                    .then_some(resolved)
                    .flatten()
            });
            let mut profile = json!({ "connections": [] });
            let fields = row.as_object_mut().expect("legacy DNS object");
            for key in [
                "profile_id",
                "protocol",
                "host",
                "port",
                "sni",
                "path",
                "source",
                "scope",
                "configured",
                "service_active",
                "parallel",
                "usage_observed",
                "requests_sent",
                "shared_listener_observed",
                "router_seen_at",
            ] {
                if let Some(value) = fields.remove(key) {
                    profile[key] = value;
                }
            }
            if let Some(address) = endpoint {
                let address: std::net::IpAddr = address;
                row["family"] = json!(if address.is_ipv4() { 4 } else { 6 });
                row["resolved_ip"] = json!(address.to_string());
                profile["connections"] = json!([row]);
            }
            row = profile;
        }
        if let Some(current) = profiles
            .iter_mut()
            .find(|current| current["profile_id"] == row["profile_id"])
        {
            merge_dns_connections(current, &row);
        } else {
            profiles.push(row);
        }
    }
    *rows = profiles;
}

fn merge_live_dns(primary: &mut Value, extra: &Value) {
    let configured = |status| matches!(status, Some("known" | "activity_unknown"));
    if !configured(primary["dns_source_status"].as_str())
        || !configured(extra["dns_source_status"].as_str())
    {
        return;
    }
    let Some(extra_rows) = extra["dns_services"].as_array() else {
        return;
    };
    let Some(rows) = primary
        .get_mut("dns_services")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for row in extra_rows {
        let Some(profile) = row["profile_id"].as_str() else {
            continue;
        };
        if let Some(current) = rows.iter_mut().find(|current| {
            current["profile_id"].as_str() == Some(profile) && current["configured"] == true
        }) {
            if row["configured"] == true
                && current["service_active"] != false
                && row["service_active"] != false
            {
                if current["requests_sent"].as_u64().is_none() {
                    if let Some(sent) = row["requests_sent"].as_u64() {
                        current["requests_sent"] = json!(sent);
                        current["usage_observed"] = json!(
                            sent > 0
                                || current["usage_observed"] == true
                                || row["usage_observed"] == true
                        );
                    } else if row["usage_observed"] == true {
                        current["usage_observed"] = json!(true);
                    }
                }
                if row["shared_listener_observed"] == true {
                    current["shared_listener_observed"] = json!(true);
                }
                if row["parallel"] == true {
                    current["parallel"] = json!(true);
                }
                merge_dns_connections(current, row);
            }
        }
    }
}

const PANEL_RECIPES_MAX: usize = 16;
const PANEL_HISTORY_MAX: usize = 64;

fn merge_live_recipes(primary: &mut Value, extra: &Value) {
    let Some(extra_recipes) = extra.get("recipes").filter(|value| value.is_object()) else {
        return;
    };
    if primary.get("recipes").and_then(Value::as_object).is_none() {
        primary["recipes"] = extra_recipes.clone();
        return;
    }
    let usable = |value: &str| matches!(value, "ok" | "empty");
    let primary_state = recipe_panel_state(&primary["recipes"]);
    let extra_state = recipe_panel_state(extra_recipes);
    if !usable(primary_state) && usable(extra_state) {
        primary["recipes"] = extra_recipes.clone();
        return;
    }
    if !usable(extra_state) {
        return;
    }
    let Some(primary_recipes) = primary.get_mut("recipes").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(extra_recipes) = extra_recipes.as_object() else {
        return;
    };
    let mut rows = primary_recipes
        .get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(incoming) = extra_recipes.get("rows").and_then(Value::as_array) {
        for row in incoming {
            let key = recipe_row_key(row);
            if let Some(existing) = rows
                .iter_mut()
                .find(|current| recipe_row_key(current) == key)
            {
                let current_at = existing["confirmed_at"].as_u64().unwrap_or(0);
                let next_at = row["confirmed_at"].as_u64().unwrap_or(0);
                if next_at > current_at
                    || (next_at == current_at && row["state"].as_str() == Some("confirmed"))
                {
                    *existing = row.clone();
                }
            } else if rows.len() < PANEL_RECIPES_MAX {
                rows.push(row.clone());
            }
        }
    }
    rows.truncate(PANEL_RECIPES_MAX);

    let has_history =
        primary_recipes.contains_key("history") || extra_recipes.contains_key("history");
    let mut history_rows = primary_recipes
        .get("history")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(incoming) = extra_recipes.get("history").and_then(Value::as_array) {
        for row in incoming {
            let key = history_row_key(row);
            if let Some(existing) = history_rows
                .iter_mut()
                .find(|current| history_row_key(current) == key)
            {
                let current_at = existing["confirmed_at"].as_u64().unwrap_or(0);
                let next_at = row["confirmed_at"].as_u64().unwrap_or(0);
                if next_at > current_at
                    || (next_at == current_at && row["state"].as_str() == Some("confirmed"))
                {
                    *existing = row.clone();
                }
            } else if history_rows.len() < PANEL_HISTORY_MAX {
                history_rows.push(row.clone());
            }
        }
    }
    history_rows.truncate(PANEL_HISTORY_MAX);

    let history = primary_recipes
        .get("history_records")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .saturating_add(
            extra_recipes
                .get("history_records")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
    let known = merge_recipe_count(primary_recipes, extra_recipes, "known_plan_records", true);
    let orphans = merge_recipe_count(primary_recipes, extra_recipes, "orphan_records", true);
    let modeled = merge_recipe_count(primary_recipes, extra_recipes, "modeled_records", true);
    let saved_plans = merge_recipe_count(primary_recipes, extra_recipes, "saved_plans", false);
    let saved_bindings =
        merge_recipe_count(primary_recipes, extra_recipes, "saved_bindings", false);
    let active_bindings =
        merge_recipe_count(primary_recipes, extra_recipes, "active_bindings", false);
    let ech_bindings = merge_recipe_count(primary_recipes, extra_recipes, "ech_bindings", false);
    let supported_plans =
        merge_recipe_count(primary_recipes, extra_recipes, "supported_plans", false);
    let supported_history =
        merge_recipe_count(primary_recipes, extra_recipes, "supported_history", true);
    let unique = rows
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect::<HashSet<_>>()
        .len();
    let fresh = rows
        .iter()
        .filter(|row| row["state"].as_str() == Some("confirmed"))
        .filter_map(|row| row["id"].as_str())
        .collect::<HashSet<_>>()
        .len();
    let state = if rows.is_empty() && history == 0 && saved_plans == 0 {
        "empty"
    } else {
        "ok"
    };
    primary_recipes.insert("state".into(), Value::from(state));
    primary_recipes.insert("history_records".into(), Value::from(history));
    primary_recipes.insert("known_plan_records".into(), Value::from(known));
    primary_recipes.insert("orphan_records".into(), Value::from(orphans));
    primary_recipes.insert("modeled_records".into(), Value::from(modeled));
    primary_recipes.insert("saved_plans".into(), Value::from(saved_plans));
    primary_recipes.insert("saved_bindings".into(), Value::from(saved_bindings));
    primary_recipes.insert("active_bindings".into(), Value::from(active_bindings));
    primary_recipes.insert("ech_bindings".into(), Value::from(ech_bindings));
    primary_recipes.insert("supported_plans".into(), Value::from(supported_plans));
    primary_recipes.insert("supported_history".into(), Value::from(supported_history));
    primary_recipes.insert("recipe_rows".into(), Value::from(rows.len()));
    primary_recipes.insert("unique_recipes".into(), Value::from(unique));
    primary_recipes.insert("fresh_recipes".into(), Value::from(fresh));
    primary_recipes.insert("rows".into(), Value::Array(rows));
    if has_history {
        let truncated = history_rows.len() < history as usize;
        primary_recipes.insert("history".into(), Value::Array(history_rows));
        primary_recipes.insert("history_truncated".into(), Value::from(truncated));
    }
    merge_recipe_families(primary_recipes, extra_recipes);
    let has_diagnostics = primary_recipes
        .get("diagnostics")
        .is_some_and(|value| !value.is_null());
    if has_diagnostics {
        if let (Some(current), Some(incoming)) = (
            primary_recipes
                .get_mut("diagnostics")
                .and_then(Value::as_object_mut),
            extra_recipes.get("diagnostics").and_then(Value::as_object),
        ) {
            merge_live_recipe_diagnostics(current, incoming);
        }
    } else if let Some(incoming) = extra_recipes.get("diagnostics") {
        primary_recipes.insert("diagnostics".into(), incoming.clone());
    }
}

fn merge_recipe_count(
    primary: &serde_json::Map<String, Value>,
    extra: &serde_json::Map<String, Value>,
    field: &str,
    sum: bool,
) -> u64 {
    let first = primary.get(field).and_then(Value::as_u64).unwrap_or(0);
    let second = extra.get(field).and_then(Value::as_u64).unwrap_or(0);
    if sum {
        first.saturating_add(second)
    } else {
        first.max(second)
    }
}

fn merge_recipe_families(
    primary: &mut serde_json::Map<String, Value>,
    extra: &serde_json::Map<String, Value>,
) {
    if !primary.contains_key("families") && !extra.contains_key("families") {
        return;
    }
    let mut families = primary
        .get("families")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(incoming) = extra.get("families").and_then(Value::as_array) {
        for row in incoming {
            let name = row
                .get("family")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Some(existing) = families
                .iter_mut()
                .find(|current| current.get("family").and_then(Value::as_str) == Some(name))
            {
                for field in ["plans", "plans_without_history", "bindings", "ech_bindings"] {
                    let first = existing.get(field).and_then(Value::as_u64).unwrap_or(0);
                    let second = row.get(field).and_then(Value::as_u64).unwrap_or(0);
                    existing[field] = Value::from(first.max(second));
                }
                for field in [
                    "history",
                    "history_known",
                    "history_orphan",
                    "history_modeled",
                    "recipe_rows",
                ] {
                    let first = existing.get(field).and_then(Value::as_u64).unwrap_or(0);
                    let second = row.get(field).and_then(Value::as_u64).unwrap_or(0);
                    existing[field] = Value::from(first.saturating_add(second));
                }
                if let Some(incoming) = row.get("outcomes").and_then(Value::as_object) {
                    if let Some(current) =
                        existing.get_mut("outcomes").and_then(Value::as_object_mut)
                    {
                        for (field, count) in incoming {
                            if let Some(count) = count.as_u64() {
                                let previous =
                                    current.get(field).and_then(Value::as_u64).unwrap_or(0);
                                current.insert(
                                    field.clone(),
                                    Value::from(previous.saturating_add(count)),
                                );
                            }
                        }
                    } else {
                        existing["outcomes"] = Value::Object(incoming.clone());
                    }
                }
            } else if families.len() < 16 {
                families.push(row.clone());
            }
        }
    }
    families.sort_by(|left, right| {
        left.get("family")
            .and_then(Value::as_str)
            .cmp(&right.get("family").and_then(Value::as_str))
    });
    let represented = families
        .iter()
        .filter(|row| {
            row.get("family").and_then(Value::as_str) != Some("unknown")
                && ["plans", "history", "recipe_rows"]
                    .iter()
                    .any(|field| row.get(field).and_then(Value::as_u64).unwrap_or(0) > 0)
        })
        .count();
    primary.insert("families".into(), Value::Array(families));
    primary.insert("represented_families".into(), Value::from(represented));
}

fn history_row_key(row: &Value) -> String {
    let value = |field: &str| row.get(field).and_then(Value::as_str).unwrap_or_default();
    let scope = row.get("scope").and_then(Value::as_object);
    let scope_value = |field: &str| {
        scope
            .and_then(|scope| scope.get(field))
            .and_then(|value| match value {
                Value::String(text) => Some(text.clone()),
                other => serde_json::to_string(other).ok(),
            })
            .unwrap_or_default()
    };
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        value("plan_hash"),
        value("program_hash"),
        scope_value("route"),
        scope_value("port"),
        scope_value("family"),
        scope_value("shape"),
        scope_value("profile")
    )
}

fn recipe_panel_state(value: &Value) -> &str {
    value
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

// Compare the original JSON fields without allocating a formatted key for each pair.
fn recipe_row_key(row: &Value) -> [&Value; 6] {
    let scope = &row["scope"];
    [
        &row["id"],
        &scope["family"],
        &scope["port"],
        &scope["shape"],
        &scope["profile"],
        &scope["route"],
    ]
}

fn merge_live_recipe_diagnostics(
    current: &mut serde_json::Map<String, Value>,
    incoming: &serde_json::Map<String, Value>,
) {
    for key in [
        "events",
        "application",
        "handshake",
        "transport_ack",
        "protocol_response",
        "transport_rejected",
        "rejected",
        "unknown",
        "local_error",
        "cancelled",
        "applied",
        "transport_established",
        "probes",
        "ranked_searches",
        "changed_first",
        "recipe_lookups",
        "recipe_selected",
        "recipe_load_errors",
        "history_saves",
        "history_save_errors",
    ] {
        let sum = current
            .get(key)
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .saturating_add(incoming.get(key).and_then(Value::as_u64).unwrap_or(0));
        current.insert(key.into(), Value::from(sum));
    }
    for group in ["recipe_rejections", "recipe_skipped"] {
        let (Some(current), Some(incoming)) = (
            current.get_mut(group).and_then(Value::as_object_mut),
            incoming.get(group).and_then(Value::as_object),
        ) else {
            continue;
        };
        for (key, value) in incoming {
            let sum = current
                .get(key)
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_add(value.as_u64().unwrap_or(0));
            current.insert(key.clone(), Value::from(sum));
        }
    }
    if let Some(incoming) = incoming.get("tls_evidence").and_then(Value::as_object) {
        let modes = current.entry("tls_evidence").or_insert_with(|| json!({}));
        if let Some(modes) = modes.as_object_mut() {
            for (mode, counts) in incoming {
                let existing = modes.entry(mode.clone()).or_insert_with(|| json!({}));
                let Some(existing) = existing.as_object_mut() else {
                    continue;
                };
                for proof in ["application", "handshake"] {
                    let sum = existing
                        .get(proof)
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        .saturating_add(counts[proof].as_u64().unwrap_or(0));
                    existing.insert(proof.into(), Value::from(sum));
                }
            }
        }
    }
    for key in [
        "last_result",
        "last_family",
        "last_found_family",
        "recipe_last_rejection",
        "last_recipe_skip",
    ] {
        if current.get(key).is_none_or(Value::is_null)
            && let Some(value) = incoming.get(key)
        {
            current.insert(key.into(), value.clone());
        }
    }
}

fn merge_dns_connections(profile: &mut Value, extra: &Value) {
    let (Some(current), Some(incoming)) = (
        profile["connections"].as_array_mut(),
        extra["connections"].as_array(),
    ) else {
        return;
    };
    for connection in incoming {
        let family = connection["family"].as_u64();
        if !matches!(family, Some(4 | 6)) {
            continue;
        }
        if let Some(existing) = current.iter_mut().find(|c| c["family"].as_u64() == family) {
            if connection["checked_at"].as_str() > existing["checked_at"].as_str()
                || (existing["availability"] == "unknown"
                    && connection["availability"] == "checking")
            {
                *existing = connection.clone();
            }
        } else {
            current.push(connection.clone());
        }
    }
    current.sort_by_key(|connection| connection["family"].as_u64());
}

fn live_search_key(search: &Value) -> String {
    let identity = ["target", "family", "transport", "ip", "port"]
        .map(|field| search.get(field).cloned().unwrap_or(Value::Null));
    serde_json::to_string(&identity).unwrap_or_default()
}

fn add_live_counter(primary: &mut Value, extra: &Value, key: &str) {
    let sum = primary[key]
        .as_u64()
        .unwrap_or(0)
        .saturating_add(extra[key].as_u64().unwrap_or(0));
    primary[key] = Value::from(sum);
}

fn merge_live_min(primary: &mut serde_json::Map<String, Value>, extra: &Value, key: &str) {
    if let Some(value) = extra["measurements"][key].as_u64() {
        let current = primary.get(key).and_then(Value::as_u64).unwrap_or(value);
        primary.insert(key.into(), Value::from(current.min(value)));
    }
}

fn merge_live_max(primary: &mut serde_json::Map<String, Value>, extra: &Value, key: &str) {
    if let Some(value) = extra["measurements"][key].as_u64() {
        let current = primary.get(key).and_then(Value::as_u64).unwrap_or(value);
        primary.insert(key.into(), Value::from(current.max(value)));
    }
}

fn unavailable_knowledge() -> (Value, Option<String>, bool) {
    (
        json!({"linked":false,"link_note":"движок не отдаёт состояние","catalog_at":"","boxes":[],"searches":[],"targets":0,"confirms":0,"probes_used":0,"client_unfit":0}),
        None,
        false,
    )
}

fn snapshot(config: &Config, linked: bool, have_catalog: bool) -> Value {
    let now = OffsetDateTime::now_utc();
    let taken = now
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
    let started = if config.started_epoch > 0 {
        OffsetDateTime::from_unix_timestamp(config.started_epoch)
            .ok()
            .and_then(|v| v.format(&Rfc3339).ok())
            .unwrap_or_else(|| "0001-01-01T00:00:00Z".into())
    } else {
        "0001-01-01T00:00:00Z".into()
    };
    let uptime = if config.started_epoch > 0 {
        now.unix_timestamp()
            .saturating_sub(config.started_epoch)
            .max(0) as u64
    } else {
        0
    };
    let telegram_config = read_regular_file(&config.config_path, BODY_MAX).ok();
    let (tg_enabled, tg_configured) = telegram_config
        .as_deref()
        .map(telegram_config_flags_from_bytes)
        .unwrap_or_default();
    let proxy_settings = telegram_config
        .as_deref()
        .and_then(|raw| telegram_proxy::Settings::read(raw).ok())
        .map(|settings| settings.json());
    let worker_domains = telegram_config
        .as_deref()
        .and_then(|raw| worker_domains_from_bytes(raw).ok());
    let tg_running = pid_path_running(&config.telegram_pid_path).is_some();
    let tg_mtproto = telegram_config
        .as_deref()
        .is_some_and(telegram_mtproto_enabled);
    let tg_status = telegram_status(config, tg_enabled || tg_mtproto, tg_configured, tg_running);
    let action = config
        .action
        .lock()
        .map(|s| s.clone())
        .unwrap_or_else(|_| "failed".into());
    let stages = vec![
        stage(
            "config",
            "Конфигурация",
            true,
            if config.config_exists {
                "Прочитана из конфигурационного файла."
            } else {
                "Файла конфигурации нет, действуют умолчания."
            },
        ),
        stage(
            "capture",
            "Чтение пакетов",
            linked,
            if linked {
                "Очередь ядра открыта, пакеты читаются: контроллер получает события датапата."
            } else {
                "Контроллер не подключён к датапату — сказать, читаются ли пакеты, нечем."
            },
        ),
        stage(
            "flow",
            "Состояние потоков",
            linked,
            if linked {
                "Датапат ведёт учёт соединений и сообщает о подозрениях."
            } else {
                "Контроллер не подключён к датапату."
            },
        ),
        stage(
            "plan",
            "Исполнение планов",
            linked,
            if linked {
                "Планы ставятся датапату и исполняются на живых соединениях."
            } else {
                "Контроллер не подключён к датапату: применяется ли обход, отсюда не видно."
            },
        ),
        stage(
            "boxes",
            "Каталог коробок",
            have_catalog,
            if have_catalog {
                "Каталог открыт: изученные коробки и цели доступны."
            } else {
                "Каталог не открыт."
            },
        ),
        stage("panel", "Панель", true, "Показывает этот снимок."),
    ];
    let mut absent = vec![stage(
        "outages",
        "Здоровье наблюдения",
        false,
        "Нечем: сколько пакетов не дошло до очереди, снаружи не измеряется.",
    )];
    if !linked {
        absent.push(stage("traffic", "Наблюдаемый трафик", false, "Нечем: контроллер не подключён к датапату. Это не «ноль соединений», а отсутствие измерения."));
    }
    let meta_enabled = r2o_core::meta::protection_enabled(&config.state_dir);
    let meta_running = meta_enabled
        && pid_path_running(&config.manager_root.join("run/meta-dns-scheduler.pid")).is_some();
    let mut meta = read_json_object(&config.state_dir.join("meta-status.json"), 64 * 1024)
        .unwrap_or_else(|| json!({}));
    meta["enabled"] = json!(meta_enabled);
    meta["running"] = json!(meta_running);
    if let Some(runtime) = config.live_path.parent() {
        let check = meta_enabled
            .then(|| pid_path_running(&runtime.join(r2o_core::meta::CHECK_PID_FILE)))
            .flatten();
        meta["checking"] = json!(check.is_some());
        if let Some((pid, started)) = check {
            let stage = read_regular_file(&runtime.join(r2o_core::meta::CHECK_STAGE_FILE), 64)
                .ok()
                .and_then(|raw| meta_check_stage(&raw, pid));
            meta["check_stage"] = json!(stage);
            meta["check_elapsed_seconds"] =
                json!((now.unix_timestamp().max(0) as u64).saturating_sub(started));
        }
        meta["list_refresh_requested"] = json!(runtime.join("meta-list-refresh.request").is_file());
        if let Some(lists) =
            read_json_object(&runtime.join(r2o_core::meta::LIST_STATUS_FILE), 32 * 1024)
        {
            meta["list_sync"] = lists;
        }
    }
    meta["disabled_products"] = json!(r2o_core::meta::disabled_products(&config.state_dir));
    let mut snapshot = json!({
        "config_path":config.config_path, "state_dir":config.state_dir,
        "unknown_keys":config.unknown_keys,
        "stages":stages,"absent":absent,
        "telegram_worker_count":worker_domains.as_ref().map(Vec::len),
        "telegram_worker_domains":worker_domains
    });
    for (name, value) in [
        ("config_exists", config.config_exists),
        ("dirty", config.dirty),
        ("catalog_available", have_catalog),
        ("telegram_enabled", tg_enabled || tg_mtproto),
        ("telegram_transparent_enabled", tg_enabled),
        ("telegram_mtproto_enabled", tg_mtproto),
        ("telegram_configured", tg_configured),
        ("telegram_running", tg_running),
    ] {
        snapshot[name] = Value::Bool(value);
    }
    for (name, value) in [
        ("version", &config.version),
        ("commit", &config.commit),
        ("built", &config.built),
        ("panel_listen", &config.panel_listen),
    ] {
        snapshot[name] = Value::String(value.clone());
    }
    snapshot["taken"] = taken.into();
    snapshot["started_at"] = started.into();
    snapshot["uptime_seconds"] = uptime.into();
    snapshot["control_state"] = action.into();
    snapshot["state_dir_note"] = state_dir_note(&config.state_dir).into();
    snapshot["queue_num"] = config.queue_num.into();
    snapshot["meta_protection"] = meta;
    snapshot["telegram_port"] = config.tg_port.into();
    snapshot["telegram_status"] = tg_status.into();
    snapshot["telegram_stats"] = read_telegram_stats(&config.telegram_stats_path).into();
    snapshot["telegram_diagnostics"] = telegram_diagnostics_snapshot(config);
    snapshot["telegram_cf_proxy"] = proxy_settings.into();
    snapshot
}

fn meta_check_stage(raw: &[u8], pid: u32) -> Option<&'static str> {
    let (writer, phase) = std::str::from_utf8(raw).ok()?.trim().split_once(' ')?;
    if writer.parse::<u32>().ok()? != pid {
        return None;
    }
    match phase {
        "preparing" => Some("preparing"),
        "stored" => Some("stored"),
        "resolving" => Some("resolving"),
        "verifying" => Some("verifying"),
        "applying" => Some("applying"),
        _ => None,
    }
}

#[test]
fn этап_meta_засчитывается_только_для_текущего_процесса() {
    assert_eq!(meta_check_stage(b"42 applying\n", 42), Some("applying"));
    assert_eq!(meta_check_stage(b"41 verifying\n", 42), None);
    assert_eq!(meta_check_stage(b"42 unknown\n", 42), None);
}

fn stage(key: &str, title: &str, built: bool, detail: &str) -> Value {
    json!({"key":key,"title":title,"built":built,"detail":detail})
}
fn state_dir_note(path: &Path) -> &'static str {
    match fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "не создан",
        Err(_) => "недоступен",
        Ok(m) if !m.is_dir() => "существует, но это не каталог",
        Ok(_) => "есть",
    }
}

fn api_update(config: &Config) -> Response {
    let updater_present = is_executable_file(&config.updater_path);
    let manager_present = is_executable_file(&config.manager_path);
    if !updater_present && !manager_present {
        return json_response(200, &json!({"absent":true}));
    }
    match read_update_state_body(&config.update_state_path) {
        Some(body) => {
            if let Some(progress) = read_json_object(
                &config.manager_root.join("state/update-transfer.json"),
                2048,
            ) && let Ok(mut state) = serde_json::from_slice::<Value>(&body)
                && state["busy"] == "staging"
                && state["install_stage"] == 0
            {
                state["transfer"] = progress;
                return json_response(200, &state);
            }
            Response::new(200, "application/json; charset=utf-8", body)
        }
        None => json_response(200, &json!({"never":true})),
    }
}

fn api_control(config: &Config, request: &Request<'_>) -> Response {
    api_control_path(config, request, request.path)
}

fn api_control_path(config: &Config, request: &Request<'_>, path: &str) -> Response {
    let actions = [
        ("/api/control/start", "engine-start", "Запуск движка"),
        ("/api/control/stop", "engine-stop", "Остановка движка"),
        (
            "/api/control/restart",
            "engine-restart",
            "Перезапуск движка",
        ),
        ("/api/control/reapply", "reapply", "Восстановление правил"),
        (
            "/api/control/clear-found",
            "clear-found",
            "Очистка подобранного",
        ),
        (
            "/api/control/telegram-enable",
            "telegram-enable",
            "Включение Telegram-туннеля",
        ),
        (
            "/api/control/telegram-disable",
            "telegram-disable",
            "Отключение Telegram-туннеля",
        ),
        (
            "/api/control/telegram-mtproto-enable",
            "telegram-mtproto-enable",
            "Включение входа MTProto",
        ),
        (
            "/api/control/telegram-mtproto-disable",
            "telegram-mtproto-disable",
            "Отключение входа MTProto",
        ),
        (
            "/api/control/telegram-check",
            "telegram-check",
            "Проверка Telegram-туннеля",
        ),
        (
            "/api/control/telegram-check-extended",
            "telegram-check-extended",
            "Расширенная проверка Telegram-туннеля",
        ),
        (
            "/api/control/meta-protection-on",
            "meta-protection-on",
            "Включение Meta Protection",
        ),
        (
            "/api/control/meta-protection-off",
            "meta-protection-off",
            "Отключение Meta Protection",
        ),
        (
            "/api/control/meta-lists-refresh",
            "meta-lists-refresh",
            "Обновление базы Meta",
        ),
        (
            "/api/control/lists-refresh",
            "lists-refresh",
            "Обновление базы IP РФ",
        ),
        (
            "/api/control/update-check",
            "update-check",
            "Проверка обновлений",
        ),
        (
            "/api/control/update-install",
            "update-install",
            "Установка обновления",
        ),
        (
            "/api/control/update-rollback",
            "update-rollback",
            "Откат обновления",
        ),
        (
            "/api/control/update-cancel",
            "update-cancel",
            "Отмена обновления",
        ),
        (
            "/api/control/update-auto-on",
            "update-auto-on",
            "Включение автообновления",
        ),
        (
            "/api/control/update-auto-off",
            "update-auto-off",
            "Выключение автообновления",
        ),
    ];
    let meta_product = path
        .strip_prefix("/api/control/meta-product/")
        .and_then(|rest| rest.split_once('/'))
        .filter(|(product, state)| {
            r2o_core::meta::PRODUCTS.contains(product) && matches!(*state, "on" | "off")
        });
    let selection = path
        .strip_prefix("/api/control/update-select/")
        .and_then(|rest| rest.split_once('/'))
        .filter(|(tag, source)| {
            tag.starts_with("r2o-")
                && tag.len() <= 128
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && matches!(
                    *source,
                    "auto" | "github" | "r2" | "gh-proxy" | "ghproxy" | "ghfast"
                )
        });
    let action = actions.iter().copied().find(|(route, _, _)| *route == path);
    let (command, label) = if let Some((_, command, label)) = action {
        (command, label)
    } else if selection.is_some() {
        ("update-install", "Установка выбранного выпуска")
    } else if let Some((_, state)) = meta_product {
        let label = if state == "on" {
            "Включение защиты сервиса Meta"
        } else {
            "Отключение защиты сервиса Meta"
        };
        ("meta-protection-product", label)
    } else {
        return json_error(404, "Неизвестная операция");
    };
    if !config.control_enabled || !same_origin(request) {
        return json_error(403, "Управление разрешено только с этой панели");
    }
    if matches!(command, "engine-start" | "engine-restart") && config.mode == "off" {
        return json_error(
            409,
            "В config задан MODE=off; сначала измените режим движка",
        );
    }
    let telegram_check = matches!(command, "telegram-check" | "telegram-check-extended");
    if (matches!(command, "telegram-enable" | "telegram-mtproto-enable") || telegram_check)
        && !telegram_config_flags(&config.config_path).1
    {
        return json_error(409, "Укажите TG_MODE=local в конфигурации Telegram");
    }
    if request.header("Transfer-Encoding").is_some()
        || request.header("Content-Length").is_some_and(|v| v != "0")
    {
        return json_error(400, "Тело запроса запрещено");
    }
    let manager_present = is_executable_file(&config.manager_path);
    let result = if let Some((product, state)) = meta_product {
        start_service_action(config, command, &[product, state])
    } else if telegram_check {
        start_telegram_check(config, command)
    } else if manager_present
        && matches!(
            command,
            "update-check" | "update-install" | "update-rollback" | "update-cancel"
        )
    {
        if matches!(command, "update-install" | "update-rollback")
            && !is_executable_file(&config.service_path)
        {
            return json_error(409, "Недоступен адаптер роутера");
        }
        start_update_worker(config, command, selection)
    } else if selection.is_some() || matches!(command, "update-rollback" | "update-cancel") {
        return json_error(409, "Менеджер обновлений недоступен");
    } else {
        start_service_action(config, command, &[])
    };
    match result {
        Ok(()) => json_response(
            202,
            &json!({"ok":true,"action":label,"message":"Команда запущена"}),
        ),
        Err(ActionError::Busy) => json_error(409, "Предыдущая команда ещё выполняется"),
        Err(ActionError::Start | ActionError::ConfigWrite) => {
            json_error(500, "Команда службы завершилась ошибкой")
        }
    }
}

fn same_origin(request: &Request<'_>) -> bool {
    let Some(host) = request.panel_authority() else {
        return false;
    };
    if (request.https_proxy || request.any_network)
        && request.header("Sec-Fetch-Site").is_some()
        && request.unique_header("Sec-Fetch-Site") != Some("same-origin")
    {
        return false;
    }
    // KeenDNS can remove Origin and replace Host. A cross-site form cannot
    // supply this header, and R2O never grants CORS preflights. A legacy
    // password still requires an exact match against the configured name.
    if (request.any_network || request.keendns_host.is_some())
        && request.header("X-R2O-Origin").is_some()
    {
        let Some(page) = request.unique_header("X-R2O-Origin") else {
            return false;
        };
        if request.header("Origin").is_some() && request.unique_header("Origin") != Some(page) {
            return false;
        }
        if request.any_network {
            return page
                .strip_prefix("https://")
                .or_else(|| page.strip_prefix("http://"))
                .is_some_and(remote_access::valid_authority);
        }
        return https_origin(page, host);
    }
    let Some(origin) = request.unique_header("Origin") else {
        return false;
    };
    if request.https_proxy {
        return https_origin(origin, host);
    }
    origin
        .strip_prefix("http://")
        .is_some_and(|authority| !authority.is_empty() && authority == host)
}

fn https_origin(origin: &str, host: &str) -> bool {
    origin.strip_prefix("https://").is_some_and(|authority| {
        authority.eq_ignore_ascii_case(host.strip_suffix(":443").unwrap_or(host))
    })
}

#[derive(Debug)]
enum ActionError {
    Busy,
    Start,
    ConfigWrite,
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn start_service_action(config: &Config, command: &str, args: &[&str]) -> Result<(), ActionError> {
    if config.service_path.as_os_str().is_empty() {
        return Err(ActionError::Start);
    }
    let mut child_command = Command::new(config.service_path.clone());
    child_command.arg(command).args(args);
    let timeout = match command {
        "update-install" => UPDATE_INSTALL_TIMEOUT,
        "lists-refresh" => LISTS_REFRESH_TIMEOUT,
        _ => CONTROL_TIMEOUT,
    };
    start_action_command(config, child_command, timeout)
}

fn start_telegram_check(config: &Config, action: &str) -> Result<(), ActionError> {
    if config.service_path.as_os_str().is_empty() {
        return Err(ActionError::Start);
    }
    if config
        .telegram_check_running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(ActionError::Busy);
    }
    let running = Arc::clone(&config.telegram_check_running);
    let mut command = Command::new(config.service_path.clone());
    command.arg(action);
    let result =
        start_action_command_with_completion(config, command, TELEGRAM_CHECK_TIMEOUT, move || {
            running.store(false, Ordering::Release)
        });
    if result.is_err() {
        config
            .telegram_check_running
            .store(false, Ordering::Release);
    }
    result
}

#[cfg(unix)]
fn manager_update_busy(root: &Path) -> Result<bool, ActionError> {
    use std::fs::TryLockError;
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;

    let lock = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join("state/update-router.lock"))
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(ActionError::Start),
    };
    if !lock.metadata().map_err(|_| ActionError::Start)?.is_file() {
        return Err(ActionError::Start);
    }
    // Менеджер и процесс восстановления удерживают исключительную блокировку.
    loop {
        match lock.try_lock_shared() {
            Ok(()) => return Ok(false),
            Err(TryLockError::WouldBlock) => return Ok(true),
            Err(TryLockError::Error(error)) if error.kind() == ErrorKind::Interrupted => {}
            Err(TryLockError::Error(_)) => return Err(ActionError::Start),
        }
    }
}

#[cfg(not(unix))]
fn manager_update_busy(_root: &Path) -> Result<bool, ActionError> {
    Ok(false)
}

fn start_update_worker(
    config: &Config,
    action: &str,
    selection: Option<(&str, &str)>,
) -> Result<(), ActionError> {
    let running = (action != "update-cancel").then(|| Arc::clone(&config.update_worker_running));
    if let Some(flag) = &running {
        if manager_update_busy(&config.manager_root)? {
            return Err(ActionError::Busy);
        }
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ActionError::Busy)?;
    }

    let mut command = if matches!(action, "update-install" | "update-rollback") {
        let mut command = Command::new(&config.service_path);
        command.arg(action);
        if let Some((tag, source)) = selection {
            command.args(["--release", tag, "--source", source]);
        }
        command
    } else {
        let mut command = Command::new(&config.manager_path);
        command.arg(action).arg("--root").arg(&config.manager_root);
        command
    };
    command.stdin(Stdio::null());
    // Вывод установки и отката сохраняется в журнале панели после её остановки.
    if !matches!(action, "update-install" | "update-rollback") {
        command.stdout(Stdio::null()).stderr(Stdio::null());
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let worker_running = running.clone();
    std::thread::Builder::new()
        .name("r2o-update-reaper".into())
        .spawn(move || {
            if let Ok(mut child) = command.spawn() {
                let _ = child.wait();
            }
            if let Some(flag) = worker_running {
                flag.store(false, Ordering::Release);
            }
        })
        .map_err(|_| {
            if let Some(flag) = running {
                flag.store(false, Ordering::Release);
            }
            ActionError::Start
        })?;
    Ok(())
}

fn start_action_command(
    config: &Config,
    child_command: Command,
    timeout: Duration,
) -> Result<(), ActionError> {
    start_action_command_with_completion(config, child_command, timeout, || {})
}

fn start_action_command_with_completion<F>(
    config: &Config,
    child_command: Command,
    timeout: Duration,
    on_complete: F,
) -> Result<(), ActionError>
where
    F: FnOnce() + Send + 'static,
{
    start_action_command_with_setup(config, child_command, timeout, || Ok(()), on_complete)
}

fn start_action_command_with_setup<F, S>(
    config: &Config,
    mut child_command: Command,
    timeout: Duration,
    setup: S,
    on_complete: F,
) -> Result<(), ActionError>
where
    F: FnOnce() + Send + 'static,
    S: FnOnce() -> Result<(), ActionError>,
{
    let mut state = config.action.lock().map_err(|_| ActionError::Start)?;
    if *state == "running" {
        return Err(ActionError::Busy);
    }
    let previous_state = state.clone();
    *state = "running".into();
    if let Err(error) = setup() {
        *state = previous_state;
        return Err(error);
    }
    let shared = Arc::clone(&config.action);
    std::thread::Builder::new()
        .name("r2o-panel-action".into())
        .spawn(move || {
            child_command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                child_command.process_group(0);
            }
            let outcome = child_command
                .spawn()
                .ok()
                .and_then(|mut child| {
                    let start = std::time::Instant::now();
                    loop {
                        match child.try_wait() {
                            Ok(Some(status)) => {
                                return Some(if status.success() {
                                    "done"
                                } else if status.code() == Some(124) {
                                    "timeout"
                                } else {
                                    "failed"
                                });
                            }
                            Ok(None) if start.elapsed() < timeout => {
                                std::thread::sleep(Duration::from_millis(20))
                            }
                            Ok(None) => {
                                #[cfg(unix)]
                                unsafe {
                                    libc::kill(-(child.id() as i32), libc::SIGTERM);
                                }
                                #[cfg(not(unix))]
                                {
                                    let _ = child.kill();
                                }
                                std::thread::sleep(Duration::from_secs(1));
                                #[cfg(unix)]
                                unsafe {
                                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                                }
                                #[cfg(not(unix))]
                                {
                                    let _ = child.kill();
                                }
                                let _ = child.wait();
                                return Some("timeout");
                            }
                            Err(_) => return Some("failed"),
                        }
                    }
                })
                .unwrap_or("failed");
            if let Ok(mut state) = shared.lock() {
                *state = outcome.into();
            }
            on_complete();
        })
        .map_err(|_| {
            *state = "failed".into();
            ActionError::Start
        })?;
    Ok(())
}

/// Read the daemon's validated dcOption cache, not the firewall manifest:
/// the latter also expands port-flexible 443 entries to 5222.
fn worker_5222_targets(state_dir: &Path) -> Option<Value> {
    let bytes = read_regular_file(&state_dir.join("telegram-dc-map.json"), 1024 * 1024).ok()?;
    let map: Value = serde_json::from_slice(&bytes).ok()?;
    if map["schema_version"] != 1 {
        return None;
    }
    let date = map["config_date"].as_i64()?;
    let fetched = map["fetched_at"].as_i64()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if date <= 0 || fetched <= 0 || fetched > now + 300 || date > now + 300 {
        return None;
    }
    let stale = now.saturating_sub(fetched) > 90 * 86400;
    let mut addresses = std::collections::BTreeSet::new();
    if !stale {
        for entry in map["endpoints"].as_array()? {
            if entry["port"].as_u64() == Some(5222) {
                let ip: std::net::IpAddr = entry["address"].as_str()?.parse().ok()?;
                addresses.insert(ip.to_canonical());
            }
        }
    }
    Some(json!({"date": date, "stale": stale, "addresses": addresses}))
}

fn api_workers(config: &Config, request: &Request<'_>) -> Response {
    if request.method == "GET" {
        return match worker_domains_from_config(&config.config_path) {
            Ok(domains) => json_response(
                200,
                &json!({"domains":domains, "tcp_5222":worker_5222_targets(&config.state_dir)}),
            ),
            Err(_) => json_error(500, "Не удалось прочитать настройки Workers"),
        };
    }
    if !config.control_enabled || !same_origin(request) {
        return json_error(403, "Изменять настройки можно только с этой панели");
    }
    if !request.header("Content-Type").is_some_and(|s| {
        s.get(..16)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/json"))
    }) {
        return json_error(415, "Ожидается JSON со списком доменов");
    }
    if request.header("Transfer-Encoding").is_some() {
        return json_error(400, "Проверьте домены: до 8 имён без URL и пути");
    }
    let length = request.header("Content-Length").and_then(|s| {
        (!s.is_empty() && s.len() <= 4 && s.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| s.parse::<usize>().ok())
            .flatten()
    });
    if length.is_none_or(|n| n == 0 || n > TELEGRAM_BODY_MAX) || length != Some(request.body.len())
    {
        return json_error(400, "Проверьте домены: до 8 имён без URL и пути");
    }
    let domains = match worker_domains_from_json(request.body) {
        Ok(domains) => domains,
        Err(_) => {
            return json_error(400, "Проверьте домены: до 8 имён без URL и пути");
        }
    };
    let config_path = config.config_path.clone();
    let service_missing = config.service_path.as_os_str().is_empty();
    let mut command = Command::new(config.service_path.clone());
    command.arg(telegram_proxy::APPLY_SETTINGS_ACTION);
    match start_action_command_with_setup(
        config,
        command,
        CONTROL_TIMEOUT,
        || {
            write_worker_config(&config_path, &domains).map_err(|_| ActionError::ConfigWrite)?;
            if service_missing {
                return Err(ActionError::Start);
            }
            Ok(())
        },
        || {},
    ) {
        Ok(()) => json_response(
            202,
            &json!({"ok":true,"message":"Настройки сохранены. Обновляется локальный прокси."}),
        ),
        Err(ActionError::Busy) => json_error(409, "Дождитесь завершения текущей команды"),
        Err(ActionError::Start) => json_error(
            500,
            "Настройки сохранены, но прокси не удалось перезапустить",
        ),
        Err(ActionError::ConfigWrite) => json_error(500, "Не удалось сохранить настройки Workers"),
    }
}

fn worker_domains_from_json(body: &[u8]) -> Result<Vec<String>, ()> {
    if body.len() > TELEGRAM_BODY_MAX {
        return Err(());
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    let list = top_level_raw_value(body, "domains").ok_or(())?;
    let mut domains = Vec::new();
    let mut at = skip_ws(list, 0);
    if list.get(at) != Some(&b'[') {
        return Err(());
    }
    at = skip_ws(list, at + 1);
    if list.get(at) == Some(&b']') {
        return Ok(domains);
    }
    loop {
        if list.get(at) != Some(&b'"') {
            return Err(());
        }
        let start = at + 1;
        at = start;
        while at < list.len() && list[at] != b'"' {
            if list[at] == b'\\' || !list[at].is_ascii() {
                return Err(());
            }
            at += 1;
        }
        if at >= list.len() {
            return Err(());
        }
        let raw = std::str::from_utf8(&list[start..at]).map_err(|_| ())?;
        if raw.contains(['/', '?', '#']) {
            return Err(());
        }
        add_domain(&mut domains, raw, false)?;
        at = skip_ws(list, at + 1);
        match list.get(at) {
            Some(b',') => at = skip_ws(list, at + 1),
            Some(b']') if skip_ws(list, at + 1) == list.len() => return Ok(domains),
            _ => return Err(()),
        }
    }
}

fn worker_domains_from_config(path: &Path) -> Result<Vec<String>, ()> {
    let raw = read_regular_file(path, WORKER_CONFIG_MAX).map_err(|_| ())?;
    worker_domains_from_bytes(&raw)
}

fn worker_domains_from_bytes(raw: &[u8]) -> Result<Vec<String>, ()> {
    let text = String::from_utf8_lossy(raw);
    let mut domains = Vec::new();
    for line in text.lines() {
        let line = line.trim_start_matches([' ', '\t']);
        if worker_line(line) {
            let value = line.split_once('=').ok_or(())?.1.trim();
            let value = strip_config_quotes(value)?;
            let mut found = Vec::new();
            for item in value.split(',').filter(|s| !s.is_empty()) {
                add_domain(&mut found, item, true)?;
            }
            domains = found;
        }
    }
    Ok(domains)
}

fn worker_line(line: &str) -> bool {
    worker_line_bytes(line.as_bytes())
}

fn worker_line_bytes(line: &[u8]) -> bool {
    config_key_bytes(line) == Some(b"TG_CF_WORKER_DOMAIN")
}

fn config_key_bytes(line: &[u8]) -> Option<&[u8]> {
    let mut start = 0;
    while line
        .get(start)
        .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
    {
        start += 1;
    }
    if start == line.len() || line[start] == b'#' {
        return None;
    }
    let equal = line[start..].iter().position(|byte| *byte == b'=')?;
    let mut end = start + equal;
    while end > start && matches!(line[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    Some(&line[start..end])
}

fn strip_config_quotes(value: &str) -> Result<&str, ()> {
    let value = value.trim();
    if value.starts_with('"') || value.starts_with('\'') {
        let quote = value.as_bytes()[0] as char;
        let close = value[1..].find(quote).map(|i| i + 1).ok_or(())?;
        if value
            .as_bytes()
            .get(close + 1)
            .is_some_and(|byte| !byte.is_ascii_whitespace())
        {
            return Err(());
        }
        let tail = value[close + 1..].trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err(());
        }
        Ok(&value[1..close])
    } else {
        let cut = value.char_indices().find_map(|(i, c)| {
            (c == '#' && (i == 0 || value.as_bytes()[i - 1].is_ascii_whitespace())).then_some(i)
        });
        let plain = cut.map_or(value, |i| &value[..i]).trim();
        if plain.ends_with(['\'', '"']) {
            return Err(());
        }
        Ok(plain)
    }
}

fn add_domain(domains: &mut Vec<String>, input: &str, allow_url: bool) -> Result<(), ()> {
    let mut value = input.trim();
    if allow_url {
        if value
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            value = &value[7..];
        } else if value
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            value = &value[8..];
        }
        value = value.split(['/', '?', '#']).next().unwrap_or("");
    }
    if !r2o_core::telegram_cf::valid_proxy_domain(value) {
        return Err(());
    }
    let normalized = value.to_ascii_lowercase();
    if domains.iter().any(|domain| domain == &normalized) {
        return Ok(());
    }
    if domains.len() == WORKER_MAX {
        return Err(());
    }
    domains.push(normalized);
    Ok(())
}

fn write_worker_config(path: &Path, domains: &[String]) -> std::io::Result<()> {
    let (source, metadata) = read_regular_file_with_metadata(path, WORKER_CONFIG_MAX)?;
    if source.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "nul byte in config",
        ));
    }
    let mut output = Vec::with_capacity(source.len().saturating_add(64));
    let mut offset = 0;
    while offset < source.len() {
        let end = source[offset..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(source.len(), |length| offset + length);
        let mut line_end = end;
        if line_end > offset && source[line_end - 1] == b'\r' {
            line_end -= 1;
        }
        if !worker_line_bytes(&source[offset..line_end]) {
            let copy_end = if end < source.len() { end + 1 } else { end };
            output.extend_from_slice(&source[offset..copy_end]);
        }
        offset = if end < source.len() {
            end + 1
        } else {
            source.len()
        };
    }
    // Пустая настройка перекрывает домены, унаследованные от предыдущего запуска.
    if !output.is_empty() && !output.ends_with(b"\n") {
        output.push(b'\n');
    }
    output.extend_from_slice(b"TG_CF_WORKER_DOMAIN=");
    for (index, domain) in domains.iter().enumerate() {
        if index != 0 {
            output.push(b',');
        }
        output.extend_from_slice(domain.as_bytes());
    }
    output.push(b'\n');
    r2o_write_config_atomically(path, &output, Some(&metadata), "workers")
}

fn r2o_write_config_atomically(
    path: &Path,
    output: &[u8],
    metadata: Option<&fs::Metadata>,
    suffix: &str,
) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "config filename"))?;
    for attempt in 0..8 {
        let temporary = parent.join(format!(
            ".{name}.{suffix}.{}.{}",
            std::process::id(),
            attempt
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        let desired_mode = {
            use std::os::unix::fs::PermissionsExt;
            metadata.map_or(0o600, |m| m.permissions().mode() & 0o777)
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(desired_mode);
        }
        match options.open(&temporary) {
            Ok(mut file) => {
                // C `worker_config_write`: fchmod(out, st.st_mode & 0777)
                // после mkstemp. `OpenOptions::mode` маскируется umask, поэтому
                // режим выставляется явно и не зависит от umask процесса.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(error) =
                        file.set_permissions(fs::Permissions::from_mode(desired_mode))
                    {
                        let _ = fs::remove_file(&temporary);
                        return Err(error);
                    }
                }
                let result = (|| {
                    file.write_all(output)?;
                    file.sync_all()?;
                    fs::rename(&temporary, path)?;
                    File::open(parent)?.sync_all()?;
                    Ok(())
                })();
                if result.is_err() {
                    let _ = fs::remove_file(&temporary);
                }
                return result;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "temporary config collision",
    ))
}

fn static_asset(
    config: &Config,
    request: &Request<'_>,
    name: &str,
    content_type: &str,
) -> Response {
    match fs::symlink_metadata(&config.asset_dir) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return embedded_response(request, name, content_type);
        }
        _ => return text_response(404, "not found\n"),
    }

    let Ok((bytes, metadata)) = read_asset(config, name) else {
        return text_response(404, "not found\n");
    };
    let etag = format!(
        "\"{:x}-{:x}\"",
        metadata.len(),
        asset_modified_time(&metadata)
    );
    let not_modified = request.header("If-None-Match") == Some(etag.as_str());
    asset_response(Cow::Owned(bytes), content_type, etag, false, not_modified)
}

fn accepts_gzip(request: &Request<'_>) -> bool {
    request.header("Accept-Encoding").is_some_and(|header| {
        header.split(',').any(|entry| {
            let (encoding, params) = entry.split_once(';').unwrap_or((entry, ""));
            encoding.trim().eq_ignore_ascii_case("gzip")
                && (params.is_empty()
                    || params
                        .trim()
                        .split_once('=')
                        .is_some_and(|(parameter, value)| {
                            parameter.trim().eq_ignore_ascii_case("q")
                                && positive_quality(value.trim())
                        }))
        })
    })
}

fn positive_quality(value: &str) -> bool {
    let (whole, digits) = value.split_once('.').unwrap_or((value, ""));
    if digits.len() > 3 || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
        return false;
    }
    let nonzero = digits.bytes().any(|digit| digit != b'0');
    match whole {
        "0" => nonzero,
        "1" => !nonzero,
        _ => false,
    }
}

struct EmbeddedAsset {
    bytes: &'static [u8],
    etag: &'static str,
    plain: Option<(&'static str, usize)>,
}

include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));

fn embedded_response(request: &Request<'_>, name: &str, content_type: &str) -> Response {
    let Some(asset) = embedded_asset(name) else {
        return text_response(404, "not found\n");
    };
    let gzip = asset.plain.is_some() && accepts_gzip(request);
    let plain = asset.plain.filter(|_| !gzip);
    let etag = plain.map_or(asset.etag, |(tag, _)| tag);
    let not_modified = request.header("If-None-Match") == Some(etag);
    let mut body = Cow::Borrowed(asset.bytes);
    if let Some((_, size)) = plain.filter(|_| !not_modified) {
        let deflate = &asset.bytes[10..asset.bytes.len() - 8];
        let Ok(decoded) = miniz_oxide::inflate::decompress_to_vec_with_limit(deflate, size) else {
            return text_response(404, "not found\n");
        };
        if decoded.len() != size {
            return text_response(404, "not found\n");
        }
        body = Cow::Owned(decoded);
    }
    asset_response(body, content_type, etag, gzip, not_modified)
}

fn asset_response(
    body: Cow<'static, [u8]>,
    content_type: &str,
    etag: impl Into<String>,
    gzip: bool,
    not_modified: bool,
) -> Response {
    let (status, body) = if not_modified {
        (304, Cow::Borrowed(&[][..]))
    } else {
        (200, body)
    };
    let mut response = Response::with_body(status, content_type, body)
        .header("Cache-Control", "no-cache")
        .header("ETag", etag)
        .header("Vary", "Accept-Encoding");
    if gzip {
        response = response.header("Content-Encoding", "gzip");
    }
    response
}

fn read_asset(config: &Config, name: &str) -> std::io::Result<(Vec<u8>, fs::Metadata)> {
    if name.starts_with("fonts/")
        && fs::symlink_metadata(config.asset_dir.join("fonts"))
            .is_ok_and(|m| !m.is_dir() || m.file_type().is_symlink())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "asset directory unsafe",
        ));
    }
    let path = config.asset_dir.join(name);
    if fs::symlink_metadata(&path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() > STATIC_ASSET_MAX as u64)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "asset exceeds static file limit",
        ));
    }
    read_regular_file_with_metadata(&path, STATIC_ASSET_MAX)
}

fn asset_modified_time(metadata: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.mtime() as u64
    }
    #[cfg(not(unix))]
    {
        metadata
            .modified()
            .ok()
            .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |duration| duration.as_secs())
    }
}

fn read_json_object(path: &Path, limit: usize) -> Option<Value> {
    let bytes = read_regular_file(path, limit).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value.is_object().then_some(value)
}

/// D2O `api_update` не разбирает `state/update.json`: он обрезает хвостовые
/// CR/LF и проверяет только первую `{` и последнюю `}`. Тело отдаётся
/// байт-в-байт, поэтому порядок ключей и пробелы сохраняются.
fn read_update_state_body(path: &Path) -> Option<Vec<u8>> {
    let bytes = read_regular_file(path, 16 * 1024).ok()?;
    if bytes.len() >= 16 * 1024 {
        return None;
    }
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    if end < 2 || bytes[0] != b'{' || bytes[end - 1] != b'}' {
        return None;
    }
    Some(bytes[..end].to_vec())
}

fn read_regular_file(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    read_regular_file_with_metadata(path, limit).map(|(bytes, _)| bytes)
}

fn read_regular_file_with_metadata(
    path: &Path,
    limit: usize,
) -> std::io::Result<(Vec<u8>, fs::Metadata)> {
    read_open_file(path, limit).map(|(bytes, metadata, _)| (bytes, metadata))
}

fn read_open_file(path: &Path, limit: usize) -> std::io::Result<(Vec<u8>, fs::Metadata, File)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() as usize > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a bounded regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    (&file).take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file too large",
        ));
    }
    Ok((bytes, metadata, file))
}

fn catalog_revision(raw: &[u8]) -> Option<String> {
    let mut hash = 14_695_981_039_346_656_037u64;
    let mut found = false;
    for (index, key) in ["boxes", "groups"].iter().enumerate() {
        let raw_value = top_level_raw_value(raw, key);
        hash ^= (index + 1) as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
        hash ^= raw_value.map_or(0, <[u8]>::len) as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
        if let Some(value) = raw_value {
            found = true;
            for byte in value {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(1_099_511_628_211);
            }
        }
    }
    found.then(|| format!("{hash:016x}"))
}

fn top_level_raw_value<'a>(raw: &'a [u8], wanted: &str) -> Option<&'a [u8]> {
    let mut at = skip_ws(raw, 0);
    if raw.get(at)? != &b'{' {
        return None;
    }
    at += 1;
    loop {
        at = skip_ws(raw, at);
        if raw.get(at)? == &b'}' {
            return None;
        }
        let key_start = at;
        at = scan_string(raw, at)?;
        let key: String = serde_json::from_slice(&raw[key_start..at]).ok()?;
        at = skip_ws(raw, at);
        if raw.get(at)? != &b':' {
            return None;
        }
        at = skip_ws(raw, at + 1);
        let value_start = at;
        at = scan_json_value(raw, at)?;
        if key == wanted {
            return Some(&raw[value_start..at]);
        }
        at = skip_ws(raw, at);
        match raw.get(at)? {
            b',' => at += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

fn skip_ws(raw: &[u8], mut at: usize) -> usize {
    while raw.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}
fn scan_string(raw: &[u8], start: usize) -> Option<usize> {
    if raw.get(start)? != &b'"' {
        return None;
    }
    let mut at = start + 1;
    while at < raw.len() {
        match raw[at] {
            b'\\' => at += 2,
            b'"' => return Some(at + 1),
            _ => at += 1,
        }
    }
    None
}
fn scan_json_value(raw: &[u8], start: usize) -> Option<usize> {
    match *raw.get(start)? {
        b'"' => scan_string(raw, start),
        b'{' | b'[' => {
            let mut at = start;
            let mut depth = 0usize;
            let mut in_string = false;
            while at < raw.len() {
                let byte = raw[at];
                if in_string {
                    if byte == b'\\' {
                        at += 2;
                        continue;
                    }
                    if byte == b'"' {
                        in_string = false;
                    }
                } else {
                    match byte {
                        b'"' => in_string = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(at + 1);
                            }
                        }
                        _ => {}
                    }
                }
                at += 1;
            }
            None
        }
        _ => {
            let mut at = start;
            while at < raw.len()
                && !matches!(raw[at], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                at += 1;
            }
            (at > start).then_some(at)
        }
    }
}

fn pid_path_running(path: &Path) -> Option<(u32, u64)> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return None;
    }
    let started = metadata
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    let raw = read_regular_file(path, 32).ok()?;
    let text = std::str::from_utf8(&raw).ok()?.trim();
    let pid: u32 = text.parse().ok()?;
    if pid <= 1 || pid > 4_194_304 {
        return None;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
            return Some((pid, started));
        }
    }
    None
}

fn telegram_config_flags(path: &Path) -> (bool, bool) {
    let Ok(raw) = read_regular_file(path, BODY_MAX) else {
        return (false, false);
    };
    telegram_config_flags_from_bytes(&raw)
}

fn telegram_config_flags_from_bytes(raw: &[u8]) -> (bool, bool) {
    let mut enabled = false;
    let mut mode_seen = false;
    let mut configured = true;
    let mut local = false;
    for physical_line in raw.split(|byte| *byte == b'\n') {
        for line in physical_line.chunks(2047) {
            let line_end = line
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(line.len());
            let mut line = &line[..line_end];
            while line
                .first()
                .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
            {
                line = &line[1..];
            }
            if line.first() == Some(&b'#') {
                continue;
            }
            let Some(equal) = line.iter().position(|byte| *byte == b'=') else {
                continue;
            };
            let mut key = &line[..equal];
            while key
                .last()
                .is_some_and(|byte| matches!(*byte, b' ' | b'\t' | b'\r' | b'\n'))
            {
                key = &key[..key.len() - 1];
            }
            let mut value = &line[equal + 1..];
            while value
                .first()
                .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
            {
                value = &value[1..];
            }
            while value
                .last()
                .is_some_and(|byte| matches!(*byte, b' ' | b'\t' | b'\r' | b'\n'))
            {
                value = &value[..value.len() - 1];
            }
            if let Some(&quote) = value.first() {
                if quote == b'\'' || quote == b'"' {
                    if value.len() < 2 || value.last() != Some(&quote) {
                        return (false, false);
                    }
                    value = &value[1..value.len() - 1];
                    if value.contains(&quote) {
                        return (false, false);
                    }
                }
            }
            match key {
                b"TG_ENABLED" => enabled = value == b"1" || value == b"yes",
                b"TG_MODE" => {
                    if mode_seen {
                        configured = false;
                    }
                    mode_seen = true;
                    local = value == b"local";
                    if !local {
                        configured = false;
                    }
                }
                _ => {}
            }
        }
    }
    (enabled, configured && mode_seen && local)
}

fn telegram_mtproto_enabled(raw: &[u8]) -> bool {
    raw.split(|&byte| byte == b'\n')
        .filter(|line| config_key_bytes(line) == Some(b"TG_MTPROTO_ENABLED"))
        .filter_map(|line| {
            std::str::from_utf8(line)
                .ok()?
                .split_once('=')
                .map(|(_, value)| value)
        })
        .filter_map(|value| strip_config_quotes(value.trim()).ok())
        .last()
        .is_some_and(|value| matches!(value, "1" | "yes"))
}

fn telegram_mtproto_link(config: &Config, request: &Request<'_>) -> Response {
    use qrcodegen::{QrCode, QrCodeEcc};
    use r2o_core::telegram_mtproto::{SECRET_FILE, read_secret, valid_bind_ip};
    use std::fmt::Write as _;
    use std::net::SocketAddr;

    if request.method != "POST" {
        return text_response(405, "method not allowed\n");
    }
    if !config.control_enabled || !same_origin(request) {
        return json_response(
            403,
            &json!({"message":"Ссылка доступна из панели управления"}),
        );
    }
    let unavailable = || {
        json_response(503, &json!({"message":"Вход MTProto ещё не готов"}))
            .header("Cache-Control", "no-store")
    };
    if !read_regular_file(&config.config_path, BODY_MAX)
        .is_ok_and(|config| telegram_mtproto_enabled(&config))
    {
        return unavailable();
    }
    let Some(address) = read_telegram_stats(&config.telegram_stats_path)
        .and_then(|stats| {
            stats["mtproto_address"]
                .as_str()?
                .parse::<SocketAddr>()
                .ok()
        })
        .filter(|address| valid_bind_ip(address.ip()))
    else {
        return unavailable();
    };
    let Ok(secret) = read_secret(&config.state_dir.join(SECRET_FILE)) else {
        return unavailable();
    };
    let ip = address.ip().to_string().replace(':', "%3A");
    let mut link = format!("tg://proxy?server={ip}&port={}&secret=dd", address.port());
    for byte in secret {
        write!(link, "{byte:02x}").expect("writing to a string");
    }
    // Phone cameras recognize an HTTPS URL and the Telegram app handles
    // this proxy link. The local action button uses the tg: scheme directly.
    let qr_link = link.replacen("tg://", "https://t.me/", 1);
    let Ok(qr) = QrCode::encode_text(&qr_link, QrCodeEcc::Medium) else {
        return unavailable();
    };
    let rows: Vec<String> = (0..qr.size())
        .map(|y| {
            (0..qr.size())
                .map(|x| if qr.get_module(x, y) { '1' } else { '0' })
                .collect()
        })
        .collect();
    json_response(
        200,
        &json!({"address":address.to_string(), "link":link, "qr":rows}),
    )
    .header("Cache-Control", "no-store")
    .header("Referrer-Policy", "no-referrer")
}

fn telegram_status(
    config: &Config,
    enabled: bool,
    configured: bool,
    running: bool,
) -> &'static str {
    if !configured {
        return "not_configured";
    }
    if !enabled {
        return "stopped";
    }
    let stored = read_regular_file(&config.telegram_status_path, 64)
        .ok()
        .and_then(|raw| {
            std::str::from_utf8(&raw).ok().map(|value| {
                value
                    .trim_end_matches(|byte| matches!(byte, '\r' | '\n' | ' ' | '\t'))
                    .to_owned()
            })
        });
    if !running {
        return "stopped";
    }
    match stored.as_deref().unwrap_or("") {
        "connected" => "connected",
        "connecting" => "connecting",
        "local" => "local",
        "firewall_error" => "firewall_error",
        "stopped" => "stopped",
        "not_configured" => "not_configured",
        _ => "connecting",
    }
}

fn read_telegram_socket(
    path: &Path,
    request: &[u8],
    timeout: Duration,
    limit: usize,
) -> Option<Value> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        telegram_exchange(UnixStream::connect(path).ok()?, request, timeout, limit)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request, timeout, limit);
        None
    }
}

#[cfg(unix)]
fn telegram_exchange(
    mut stream: std::os::unix::net::UnixStream,
    request: &[u8],
    timeout: Duration,
    limit: usize,
) -> Option<Value> {
    let deadline = std::time::Instant::now() + timeout;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1250)));
    stream.write_all(request).ok()?;
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let mut complete = false;
    while raw.len() < limit {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => {
                complete = true;
                break;
            }
            Ok(read) => raw.extend_from_slice(&chunk[..read]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return None;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if !complete || raw.is_empty() || raw.len() >= limit {
        return None;
    }
    serde_json::from_slice(&raw).ok()
}

fn read_telegram_history(path: &Path) -> Option<Value> {
    read_telegram_socket(
        path,
        b"history\n",
        Duration::from_millis(350),
        r2o_core::telegram_cf::HISTORY_BYTES,
    )
    .and_then(telegram_history_fields)
}

fn telegram_code(value: &str, codes: &str) -> bool {
    codes.split_ascii_whitespace().any(|code| value == code)
}

fn telegram_attempts(value: &mut Value) -> bool {
    let Some(attempts) = value.as_array_mut() else {
        return false;
    };
    if attempts.len() > r2o_core::telegram_cf::ATTEMPT_LIMIT {
        return false;
    }
    attempts.retain_mut(|entry| filter_telegram_fields(entry, true));
    true
}

// Filter nested candidates and sessions separately. The proxy emits only the
// Telegram destination here, never a client address, edge host or error text.
fn filter_telegram_fields(row: &mut Value, attempt: bool) -> bool {
    let Some(fields) = row.as_object_mut() else {
        return false;
    };
    fields.retain(|key, v| match key.as_str() {
        "destination_ip" => v.is_null() || v.as_str().is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok()),
        "destination_port" => v.is_null() || matches!(v.as_u64(), Some(1..=65535)),
        "duration_ms" => v.is_u64(),
        key if attempt => match key {
            "transport" => telegram_code(v.as_str().unwrap_or_default(), "cloudflare_worker cloudflare_proxy cloudflare_h2"),
            "candidate" => v.is_null() || matches!(v.as_u64(), Some(1..=65535)),
            "start_ms" => v.is_u64(),
            "http_status" => matches!(v.as_u64(), Some(100..=599)),
            "result" => telegram_code(v.as_str().unwrap_or_default(), "connected cancelled timeout connect_timeout http_error dns_error transport_error cooldown busy capacity dns tcp tls http mtproto memory"),
            _ => false,
        },
        "attempts" => telegram_attempts(v),
        "dc_lookup" => v.is_null() || telegram_code(v.as_str().unwrap_or_default(), "resolved mtproto handshake invalid_handshake address_not_listed ambiguous port_not_allowed media_mismatch dc_mismatch cdn_endpoint unconfirmed_dc unsupported_worker_port"),
        "route_reason" => v.is_null() || telegram_code(v.as_str().unwrap_or_default(), "cloudflare_only unverified_destination prefer_worker_5222 require_worker_5222 require_worker_443"),
        key if telegram_code(key, "id attempts_dropped ended_at_ms dc worker last_progress_ms bytes_from_clients bytes_from_upstreams socket_errno ws_close_code") => v.is_null() || v.is_u64(),
        "is_media" | "telegram_response_seen" => v.is_null() || v.is_boolean(),
        "cf_ray" => v.is_null() || v.as_str().is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())),
        key if telegram_code(key, "route end timeout socket_error observer") => v.is_null() || v.as_str().is_some_and(|name| {
            name.len() <= 32 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }),
        _ => false,
    });
    if attempt {
        ["transport", "result", "start_ms", "duration_ms"]
            .iter()
            .all(|&key| fields.contains_key(key))
    } else {
        fields.get("ended_at_ms").is_some_and(Value::is_u64)
    }
}

fn telegram_history_fields(mut history: Value) -> Option<Value> {
    let rows = history.as_array_mut()?;
    (rows.len() <= r2o_core::telegram_cf::HISTORY_LIMIT
        && rows
            .iter_mut()
            .all(|row| filter_telegram_fields(row, false)))
    .then_some(history)
}

fn read_telegram_stats(path: &Path) -> Option<Value> {
    read_telegram_socket(
        path,
        b"snapshot\n",
        Duration::from_millis(1250),
        TELEGRAM_STATS_MAX,
    )
    .filter(valid_telegram_stats)
}

#[cfg(test)]
mod http_tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn router_proxy_separates_monitoring_from_full_remote_access() {
        use sha2::{Digest, Sha256};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend = listener.local_addr().unwrap().to_string();
        let _client = TcpStream::connect(&backend).unwrap();
        let (proxy, _) = listener.accept().unwrap();
        let mut nonce = [0; 8];
        assert!(r2o_core::random::fill_exact(&mut nonce));
        let root = std::env::temp_dir().join(format!("r2o-proxy-{}", hex::encode(nonce)));
        fs::create_dir_all(root.join("state")).unwrap();
        let config = Config {
            keenetic: cfg!(feature = "keenetic"),
            openwrt: !cfg!(feature = "keenetic"),
            panel_listen: backend.clone(),
            live_path: root.join("live"),
            mode: "off".into(),
            control_enabled: true,
            manager_root: root.clone(),
            state_dir: root.join("state"),
            ..Config::default()
        };
        fs::write(
            &config.live_path,
            json!({
                "groups": [{"name":"hidden.example"}], "boxes": [], "confirms":12,
                "searches":[{"target":"hidden.example"},{"completed_at":12}],
                "access_key":"hidden.example","client_unfit":"hidden.example",
                "measurements":{"active":2,"cpu_usage_pct":{"data":"hidden.example"}}
            })
            .to_string(),
        )
        .unwrap();
        let access = |value: &str| {
            r2o_write_config_atomically(
                &root.join("state/panel-access.json"),
                value.as_bytes(),
                None,
                "fixture",
            )
            .unwrap()
        };
        let send = |target: &str, host: &str, headers: &str, body: &str| {
            let raw = format!("{target} HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n{body}");
            handle_request_at(&config, raw.as_bytes(), Some(&proxy))
        };
        let public = "r2o.home.keenetic.pro";
        let ip = "X-Real-IP: 192.0.2.19\r\n";
        let page = "X-R2O-Origin: https://r2o.home.keenetic.pro\r\n";
        let post = "POST /api/control/start";
        let status = "GET /api/status";
        assert_eq!(send(status, &backend, ip, "").status, 200);
        assert_eq!(send("GET /api/update", &backend, "", "").status, 200);
        assert_eq!(
            send("GET /", &backend, "Sec-Fetch-Site: none\r\n", "").status,
            200
        );
        {
            for host in [public, &backend] {
                for proxy in [ip, ""] {
                    assert_eq!(send("GET /", host, proxy, "").status, 200);
                    assert_eq!(send("GET /assets/panel.js", host, proxy, "").status, 200);
                    let response = send("GET /api/status?catalog_revision=fake", host, proxy, "");
                    assert_eq!(response.status, 200);
                    assert!(
                        response
                            .headers
                            .iter()
                            .any(|(k, v)| k == "Cache-Control" && v == "no-store")
                    );
                    let data: Value = serde_json::from_slice(&response.body).unwrap();
                    assert_eq!(data["snapshot"]["monitor_only"], true);
                    assert_eq!(data["snapshot"]["controls_enabled"], false);
                    assert_eq!(data["knowledge"]["confirms"], 12);
                    assert_eq!(data["knowledge"]["active_searches"], 1);
                    assert_eq!(data["knowledge"]["measurements"]["active"], 2);
                    assert!(data.get("catalog_revision").is_none());
                    assert!(data["snapshot"].get("memory").is_some());
                    let raw = String::from_utf8_lossy(&response.body);
                    for field in [
                        "hidden.example",
                        "identity",
                        "access_key",
                        "panel_listen",
                        "boxes",
                        "groups",
                    ] {
                        assert!(!raw.contains(&format!("\"{field}\"")), "{field}");
                    }
                    for path in [
                        post,
                        "POST /api/panel/login",
                        "GET /api/diagnostics",
                        "GET /api/panel/access",
                        "GET /api/panel/rci-token",
                        "GET /api/exclusions",
                        "GET /api/telegram/history",
                        "GET /tunnel/stats",
                        "POST /api/status",
                    ] {
                        assert_eq!(
                            send(path, host, &format!("{proxy}{page}"), "").status,
                            403,
                            "{path}"
                        );
                    }
                }
            }
            assert_eq!(send("GET /api/update", &backend, ip, "").status, 403);
            access("{}");
            assert_eq!(send(status, &backend, ip, "").status, 403);
            access(r#"{"networks":"10.8.0.2","without_key":true}"#);
            assert_eq!(send(status, &backend, ip, "").status, 403);
        }
        access(r#"{"any_network":true,"without_key":true}"#);
        for host in [public, &backend] {
            for proxy in [
                ip,
                "",
                "X-Forwarded-Proto: http\r\n",
                "X-Forwarded-Host: r2o.home.keenetic.pro\r\n",
            ] {
                assert_eq!(send(status, host, proxy, "").status, 200);
                for origin in ["", "Origin: https://r2o.home.keenetic.pro\r\n"] {
                    let headers = format!("{proxy}{origin}{page}Sec-Fetch-Site: same-origin\r\n");
                    // MODE=off reaches the control handler without starting a service.
                    assert_eq!(send(post, host, &headers, "").status, 409);
                }
            }
        }
        let http = "X-R2O-Origin: http://panel.example.net:8080\r\nX-Forwarded-Proto: http\r\n";
        assert_eq!(send(post, &backend, http, "").status, 409);
        for bad in [
            "Sec-Fetch-Site: cross-site\r\n",
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n",
            "Origin: null\r\n",
            "Origin: https://other.example\r\n",
            "Origin: https://r2o.home.keenetic.pro\r\nOrigin: https://other.example\r\n",
            page,
        ] {
            assert_eq!(
                send(post, &backend, &format!("{ip}{page}{bad}"), "").status,
                403
            );
        }
        for bad in [
            "",
            "X-R2O-Origin: null\r\n",
            "X-R2O-Origin: https://a.example/path\r\n",
        ] {
            assert_eq!(send(post, &backend, &format!("{ip}{bad}"), "").status, 403);
        }
        let settings = "POST /api/panel/access";
        let api = "GET /api/panel/access";
        let json_headers = format!("{page}Content-Type: application/json\r\n");
        for host in [public, &backend] {
            assert_eq!(send(api, host, ip, "").status, 200);
            assert_eq!(
                send(
                    settings,
                    host,
                    "Origin: https://other.example\r\n",
                    r#"{"disable":true}"#
                )
                .status,
                403
            );
        }
        let rci = "POST /api/panel/rci-token";
        #[cfg(all(unix, feature = "keenetic"))]
        {
            assert_eq!(send("GET /api/panel/keendns", &backend, ip, "").status, 200);
            let result = send(
                rci,
                &backend,
                &json_headers,
                r#"{"token":"fixture-secret"}"#,
            );
            assert_eq!(result.status, 200);
            assert!(!String::from_utf8_lossy(&result.body).contains("fixture-secret"));
            assert_eq!(
                fs::read_to_string(root.join("state/rci.token")).unwrap(),
                "fixture-secret"
            );
        }
        assert_eq!(
            send(
                settings,
                &backend,
                &json_headers,
                r#"{"networks":"10.8.0.1","accept_risk":true}"#
            )
            .status,
            409
        );
        assert_eq!(
            send(
                settings,
                &backend,
                &json_headers,
                r#"{"networks":"invalid","accept_risk":true,"replace_any":true}"#
            )
            .status,
            400
        );
        assert_eq!(send(api, &backend, ip, "").status, 200);
        assert_eq!(
            send(settings, &backend, &json_headers, r#"{"disable":true}"#).status,
            200
        );
        assert_eq!(send(api, &backend, ip, "").status, 403);
        access(
            &json!({"any_network":true, "digest":hex::encode(Sha256::digest(b"test-key"))})
                .to_string(),
        );
        assert_eq!(send(status, &backend, ip, "").status, 401);
        for route in [api, settings, rci, "GET /api/panel/keendns"] {
            assert_eq!(send(route, &backend, &json_headers, "").status, 401);
        }
        let login = send(
            "POST /api/panel/login",
            &backend,
            &format!("{ip}{page}Content-Type: application/json\r\n"),
            r#"{"password":"test-key"}"#,
        );
        assert_eq!(login.status, 200);
        let cookie = &login
            .headers
            .iter()
            .find(|h| h.0 == "Set-Cookie")
            .unwrap()
            .1;
        assert!(cookie.starts_with("__Host-r2o-panel=") && cookie.contains("; Secure;"));
        let headers = format!(
            "{ip}{page}Cookie: {}\r\n",
            cookie.split(';').next().unwrap()
        );
        assert_eq!(send(post, &backend, &headers, "").status, 409);
        let plain_hop = headers.replace(ip, "");
        assert_eq!(send(status, &backend, &plain_hop, "").status, 200);
        assert_eq!(send(post, &backend, &plain_hop, "").status, 409);
        let renamed = headers.replace("__Host-r2o-panel=", "r2o-vpn=");
        assert_eq!(send(status, &backend, &renamed, "").status, 401);
        let auth = format!("{headers}Content-Type: application/json\r\n");
        assert_eq!(send(api, &backend, &headers, "").status, 200);
        #[cfg(all(unix, feature = "keenetic"))]
        {
            assert_eq!(send(rci, &backend, &auth, r#"{"remove":true}"#).status, 200);
            assert!(!root.join("state/rci.token").exists());
        }
        let switch = r#"{"networks":"10.8.0.2","accept_risk":true,"replace_any":true}"#;
        let result = send(settings, &backend, &auth, switch);
        assert_eq!(result.status, 200);
        let reply: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(reply["key"].as_str().unwrap().len(), 48);
        let stored: Value =
            serde_json::from_slice(&fs::read(root.join("state/panel-access.json")).unwrap())
                .unwrap();
        assert_eq!(stored["networks"], "10.8.0.2");
        assert!(stored.get("any_network").is_none());
        assert_eq!(
            send(settings, &backend, &auth, r#"{"disable":true}"#).status,
            403
        );
        access("null");
        assert_eq!(send(status, &backend, &headers, "").status, 200);
        assert_eq!(send(post, &backend, &headers, "").status, 403);
        assert_eq!(send(post, &backend, page, "").status, 403);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "keendns")]
    #[test]
    fn keendns_requires_keenetic_local_configuration_and_a_password_session() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (proxy, _) = listener.accept().unwrap();
        let mut nonce = [0; 8];
        assert!(r2o_core::random::fill_exact(&mut nonce));
        let root = std::env::temp_dir().join(format!("r2o-keendns-{}", hex::encode(nonce)));
        fs::create_dir_all(root.join("state")).unwrap();
        let mut config = Config {
            mode: "off".into(),
            control_enabled: true,
            manager_root: root.clone(),
            ..Config::default()
        };
        let setup = b"GET /api/panel/keendns HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n\r\n";
        assert_eq!(handle_request(&config, setup).status, 404);
        config.keenetic = true;
        assert_eq!(handle_request(&config, setup).status, 200);
        assert_eq!(handle_request_at(&config, setup, Some(&proxy)).status, 403);
        let remote = b"GET / HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\n\r\n";
        assert_eq!(handle_request_at(&config, remote, Some(&proxy)).status, 200);
        let rewritten =
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nX-Forwarded-Proto: https\r\n\r\n";
        assert_eq!(
            handle_request_at(&config, rewritten, Some(&proxy)).status,
            200
        );
        let enable = b"POST /api/panel/keendns HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nOrigin: http://127.0.0.1:8090\r\nContent-Type: application/json\r\n\r\n{\"host\":\"r2o.home.keenetic.pro\",\"password\":\"long-password-129\"}";
        assert_eq!(handle_request(&config, enable).status, 403);
        // Existing deployments retain their HTTPS-only password and session contract.
        remote_access::legacy_fixture(&config);
        // A separate KeenDNS password survives turning off the any-network mode.
        r2o_write_config_atomically(
            &root.join("state/panel-access.json"),
            br#"{"any_network":true,"without_key":true}"#,
            None,
            "fixture",
        )
        .unwrap();
        let disable_any = b"POST /api/panel/access HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nOrigin: http://127.0.0.1:8090\r\nContent-Type: application/json\r\n\r\n{\"disable\":true}";
        assert_eq!(handle_request(&config, disable_any).status, 200);
        let name = "X-Forwarded-Host: r2o.home.keenetic.pro\r\n";
        let page = "X-R2O-Origin: https://r2o.home.keenetic.pro\r\n";
        let forwarded = |target: &str, headers: &str| {
            format!("{target} HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n{headers}\r\n")
        };
        let entry = forwarded("GET /", name);
        assert_eq!(handle_request(&config, entry.as_bytes()).status, 403);
        assert_eq!(
            handle_request_at(&config, entry.as_bytes(), Some(&proxy)).status,
            200
        );
        let status = forwarded("GET /api/status", name);
        assert_eq!(
            handle_request_at(&config, status.as_bytes(), Some(&proxy)).status,
            401
        );
        let record = fs::read_to_string(root.join("state/panel-keendns.json")).unwrap();
        assert!(!record.contains("long-password-129"));
        assert_eq!(handle_request(&config, remote).status, 403);
        assert_eq!(handle_request_at(&config, remote, Some(&proxy)).status, 200);
        let warp = b"GET /api/warp?summary HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\n\r\n";
        assert_eq!(handle_request_at(&config, warp, Some(&proxy)).status, 401);
        let login = |origin: &str, password: &str| {
            format!(
                "POST /api/panel/keendns/login HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\nOrigin: {origin}\r\nContent-Type: application/json\r\n\r\n{{\"password\":\"{password}\"}}"
            )
        };
        assert_eq!(
            handle_request_at(
                &config,
                login("http://r2o.home.keenetic.pro", "long-password-129").as_bytes(),
                Some(&proxy)
            )
            .status,
            403
        );
        let success = handle_request_at(
            &config,
            login("https://r2o.home.keenetic.pro", "long-password-129").as_bytes(),
            Some(&proxy),
        );
        assert_eq!(success.status, 200);
        let cookie = success
            .headers
            .iter()
            .find(|(name, _)| name == "Set-Cookie")
            .unwrap()
            .1
            .as_str();
        assert!(cookie.contains("; Secure; HttpOnly; SameSite=Strict"));
        let cookie = cookie.split(';').next().unwrap();

        let control_via_proxy = |headers: &str| {
            let raw = forwarded(
                "POST /api/control/start",
                &format!("Cookie: {cookie}\r\n{headers}"),
            );
            handle_request_at(&config, raw.as_bytes(), Some(&proxy)).status
        };
        assert_eq!(control_via_proxy(&format!("{name}{page}")), 409);
        for headers in [
            page.to_string(),
            format!("X-Forwarded-Host: other.example\r\n{page}"),
            format!("{name}{name}{page}"),
            format!("{name}{page}{page}"),
            format!("{name}X-R2O-Origin: http://r2o.home.keenetic.pro\r\n"),
            format!("{name}X-R2O-Origin: https://other.example\r\n"),
            format!("{name}{page}Origin: https://other.example\r\n"),
            format!("{name}{page}Sec-Fetch-Site: cross-site\r\n"),
        ] {
            assert_eq!(control_via_proxy(&headers), 403, "{headers}");
        }

        for headers in [
            "Origin: http://r2o.home.keenetic.pro\r\n",
            "Origin: https://other.home.keenetic.pro\r\n",
            "Origin: https://r2o.home.keenetic.pro\r\nSec-Fetch-Site: cross-site\r\n",
            "Origin: https://r2o.home.keenetic.pro\r\nOrigin: https://other.example\r\n",
            "Origin: https://r2o.home.keenetic.pro\r\nHost: other.example\r\n",
        ] {
            let raw = format!(
                "POST /api/control/start HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\nCookie: {cookie}\r\n{headers}\r\n"
            );
            assert_eq!(
                handle_request_at(&config, raw.as_bytes(), Some(&proxy)).status,
                if headers.contains("Host:") { 400 } else { 403 }
            );
        }
        let control = format!(
            "POST /api/control/start HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\nCookie: {cookie}\r\nOrigin: https://r2o.home.keenetic.pro\r\n\r\n"
        );
        // MODE=off reaches the control handler without starting a service in this test.
        assert_eq!(
            handle_request_at(&config, control.as_bytes(), Some(&proxy)).status,
            409
        );
        let warp = format!(
            "GET /api/warp?summary HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\nCookie: {cookie}\r\n\r\n"
        );
        let response = handle_request_at(&config, warp.as_bytes(), Some(&proxy));
        assert_eq!(response.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&response.body).unwrap()["controls"],
            true
        );
        let disable = b"POST /api/panel/keendns HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nOrigin: http://127.0.0.1:8090\r\nContent-Type: application/json\r\n\r\n{\"disable\":true}";
        assert_eq!(handle_request(&config, disable).status, 200);
        assert_eq!(
            handle_request_at(&config, warp.as_bytes(), Some(&proxy)).status,
            403
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn response_send_honors_absolute_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _slow_client = TcpStream::connect(address).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let response = Response::new(
            200,
            "application/octet-stream",
            vec![0x5a; 16 * 1024 * 1024],
        );
        let started = Instant::now();
        let result = response.send_before(&mut server, started + Duration::from_millis(100));
        assert!(
            result.is_err(),
            "slow client must hit the absolute deadline"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn recipe_keys_keep_scope_and_history_field_types_compatible() {
        let row =
            json!({"id":"a","scope":{"family":4,"port":443,"shape":1,"profile":2,"route":"a:b"}});
        for field in ["family", "port", "shape", "profile", "route"] {
            let mut other = row.clone();
            other["scope"][field] = json!("different");
            assert_ne!(recipe_row_key(&row), recipe_row_key(&other));
        }
        let mut other = row.clone();
        other["scope"]["port"] = json!("443");
        assert_ne!(recipe_row_key(&row), recipe_row_key(&other));
        assert_eq!(history_row_key(&row), history_row_key(&other));
        other["scope"]["port"] = json!(443);
        other["state"] = json!("confirmed");
        assert_eq!(recipe_row_key(&row), recipe_row_key(&other));
        other["id"] = json!("b");
        assert_ne!(recipe_row_key(&row), recipe_row_key(&other));
    }

    #[test]
    fn live_recipe_merge_keeps_history_and_unique_recipe_counts_separate() {
        let mut primary = json!({
            "recipes": {
                "schema": 1,
                "state": "ok",
                "history_records": 5,
                "recipe_rows": 1,
                "unique_recipes": 1,
                "fresh_recipes": 1,
                "rows": [{
                    "id": "010203ffff00ea60",
                    "state": "confirmed",
                    "confirmed_at": 100,
                    "scope": {"family": 4, "port": 443, "shape": 1, "profile": 2, "route": "aa"}
                }],
                "diagnostics": {
                    "events": 2,
                    "application": 1,
                    "handshake": 0,
                    "transport_ack": 1,
                    "rejected": 0,
                    "unknown": 0,
                    "local_error": 0,
                    "cancelled": 0,
                    "applied": 1,
                    "transport_established": 1,
                    "probes": 2,
                    "ranked_searches": 2,
                    "changed_first": 1,
                    "recipe_lookups": 3,
                    "recipe_selected": 0,
                    "recipe_rejections": {"empty": 0},
                    "recipe_skipped": {"unsupported_family": 0}
                }
            }
        });
        let extra = json!({
            "recipes": {
                "schema": 1,
                "state": "ok",
                "history_records": 4,
                "rows": [
                    {
                        "id": "010203ffff00ea60",
                        "state": "stale",
                        "confirmed_at": 50,
                        "scope": {"family": 6, "port": 443, "shape": 1, "profile": 2, "route": "bb"}
                    },
                    {
                        "id": "010204ffff00ea60",
                        "state": "confirmed",
                        "confirmed_at": 200,
                        "scope": {"family": 6, "port": 443, "shape": 1, "profile": 2, "route": "cc"}
                    }
                ],
                "diagnostics": {
                    "events": 4,
                    "application": 1,
                    "handshake": 1,
                    "protocol_response": 1,
                    "rejected": 1,
                    "unknown": 0,
                    "local_error": 0,
                    "cancelled": 0,
                    "applied": 2,
                    "transport_established": 2,
                    "probes": 4,
                    "ranked_searches": 1,
                    "changed_first": 0,
                    "recipe_lookups": 2,
                    "recipe_selected": 1,
                    "recipe_rejections": {"empty": 1},
                    "recipe_skipped": {"unsupported_family": 2}
                }
            }
        });

        merge_live_recipes(&mut primary, &extra);

        let recipes = &primary["recipes"];
        assert_eq!(recipes["state"], "ok");
        assert_eq!(recipes["history_records"], 9);
        assert_eq!(recipes["recipe_rows"], 3);
        assert_eq!(recipes["unique_recipes"], 2);
        assert_eq!(recipes["fresh_recipes"], 2);
        assert_eq!(recipes["diagnostics"]["events"], 6);
        assert_eq!(recipes["diagnostics"]["application"], 2);
        assert_eq!(recipes["diagnostics"]["transport_ack"], 1);
        assert_eq!(recipes["diagnostics"]["protocol_response"], 1);
        assert_eq!(recipes["diagnostics"]["recipe_selected"], 1);
        assert_eq!(recipes["diagnostics"]["ranked_searches"], 3);
        assert_eq!(recipes["diagnostics"]["changed_first"], 1);
        assert_eq!(recipes["diagnostics"]["recipe_lookups"], 5);
        assert_eq!(recipes["diagnostics"]["recipe_rejections"]["empty"], 1);
        assert_eq!(
            recipes["diagnostics"]["recipe_skipped"]["unsupported_family"],
            2
        );
    }

    #[test]
    fn live_recipe_merge_keeps_saved_plans_and_history_rows_without_double_counting() {
        let mut primary = json!({
            "recipes": {
                "schema": 1,
                "state": "ok",
                "history_records": 2,
                "saved_plans": 1,
                "saved_bindings": 2,
                "active_bindings": 2,
                "ech_bindings": 0,
                "represented_families": 1,
                "supported_plans": 1,
                "supported_history": 2,
                "rows": [],
                "history": [
                    {
                        "plan_hash": "1111111111111111",
                        "program_hash": "2222222222222222",
                        "plan_id": "plan-1",
                        "family": "composite",
                        "plan_model": 7,
                        "state": "confirmed",
                        "confirmed_at": 100,
                        "scope": {"family": 4, "port": 443, "shape": 1, "profile": 2, "route": "aa"}
                    },
                    {
                        "plan_hash": "3333333333333333",
                        "program_hash": "4444444444444444",
                        "plan_id": null,
                        "family": null,
                        "plan_model": 0,
                        "state": "plan_missing",
                        "confirmed_at": 50,
                        "scope": {"family": 4, "port": 443, "shape": 1, "profile": 2, "route": "bb"}
                    }
                ],
                "families": [
                    {"family": "composite", "plans": 1, "bindings": 2, "history": 1, "history_orphan": 0,
                        "outcomes": {"events": 1, "probes": 4, "application": 1}, "recipe_supported": false},
                    {"family": "quic", "plans": 0, "history": 0, "outcomes": null},
                    {"family": "voice", "plans": 0, "history": 0, "outcomes": null}
                ]
            }
        });
        let extra = json!({
            "recipes": {
                "schema": 1,
                "state": "ok",
                "history_records": 2,
                "saved_plans": 1,
                "saved_bindings": 2,
                "active_bindings": 2,
                "ech_bindings": 1,
                "represented_families": 1,
                "supported_plans": 1,
                "supported_history": 1,
                "rows": [],
                "history": [
                    {
                        "plan_hash": "1111111111111111",
                        "program_hash": "2222222222222222",
                        "plan_id": "plan-1",
                        "family": "composite",
                        "plan_model": 7,
                        "state": "confirmed",
                        "confirmed_at": 150,
                        "scope": {"family": 4, "port": 443, "shape": 1, "profile": 2, "route": "aa"}
                    },
                    {
                        "plan_hash": "5555555555555555",
                        "program_hash": "6666666666666666",
                        "plan_id": null,
                        "family": "quic",
                        "plan_model": 9,
                        "state": "plan_missing",
                        "confirmed_at": 70,
                        "scope": {"family": 6, "port": 443, "shape": 3, "profile": 0, "route": "cc"}
                    }
                ],
                "families": [
                    {"family": "composite", "plans": 1, "bindings": 2, "history": 1, "history_orphan": 0,
                        "outcomes": {"events": 1, "probes": 2, "local_error": 1}, "recipe_supported": false},
                    {"family": "quic", "plans": 0, "bindings": 0, "history": 1, "history_orphan": 1,
                        "outcomes": {"events": 1, "protocol_response": 1}},
                    {"family": "voice", "plans": 0, "history": 0, "outcomes": null}
                ]
            }
        });

        merge_live_recipes(&mut primary, &extra);

        let recipes = &primary["recipes"];
        assert_eq!(recipes["state"], "ok");
        assert_eq!(recipes["history_records"], 4);
        assert_eq!(recipes["history"].as_array().unwrap().len(), 3);
        assert_eq!(recipes["history"][0]["confirmed_at"], 150);
        assert_eq!(recipes["saved_plans"], 1);
        assert_eq!(recipes["active_bindings"], 2);
        assert_eq!(recipes["ech_bindings"], 1);
        assert_eq!(recipes["supported_plans"], 1);
        assert_eq!(recipes["supported_history"], 3);
        assert_eq!(recipes["represented_families"], 2);
        let composite = recipes["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["family"] == "composite")
            .unwrap();
        assert_eq!(composite["plans"], 1);
        assert_eq!(composite["bindings"], 2);
        assert_eq!(composite["history"], 2);
        assert_eq!(composite["recipe_supported"], false);
        assert_eq!(
            composite["outcomes"],
            json!({"events": 2, "probes": 6, "application": 1, "local_error": 1})
        );
        let quic = recipes["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["family"] == "quic")
            .unwrap();
        assert_eq!(quic["plans"], 0);
        assert_eq!(quic["history"], 1);
        assert_eq!(quic["outcomes"]["protocol_response"], 1);
        assert_eq!(quic["history_orphan"], 1);

        let mut saved_only = json!({
            "recipes": {
                "schema": 1,
                "state": "empty",
                "history_records": 0,
                "saved_plans": 2,
                "active_bindings": 3,
                "rows": [],
                "history": []
            }
        });
        merge_live_recipes(
            &mut saved_only,
            &json!({"recipes": {"schema": 1, "state": "empty", "history_records": 0, "saved_plans": 2, "rows": [], "history": []}}),
        );
        assert_eq!(saved_only["recipes"]["state"], "ok");
        assert_eq!(saved_only["recipes"]["saved_plans"], 2);
    }

    #[test]
    fn connection_io_error_does_not_kill_serve() {
        STOP_REQUESTED.store(false, Ordering::Release);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let config = Config {
            asset_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("assets"),
            ..Config::default()
        };
        let handle = std::thread::spawn(move || serve(listener, config));

        let mut first = TcpStream::connect(address).unwrap();
        first
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let _ = first.shutdown(std::net::Shutdown::Both);
        drop(first);
        std::thread::sleep(Duration::from_millis(100));

        let mut second = TcpStream::connect(address).unwrap();
        second
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        second.shutdown(std::net::Shutdown::Write).unwrap();
        second
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match second.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        panic!("second client did not receive a response");
                    }
                }
                Err(error) => panic!("second client read failed: {error}"),
            }
        }
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "second request must be served after the first client abort"
        );
        STOP_REQUESTED.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(150));
        let _ = handle.join();
    }

    #[test]
    #[ignore = "проверка запускает и останавливает общий сервер панели"]
    fn client_disconnect_keeps_serve_alive() {
        STOP_REQUESTED.store(false, Ordering::Release);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || serve(listener, Config::default()));

        let mut first = TcpStream::connect(address).unwrap();
        first.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap();
        let _ = first.shutdown(std::net::Shutdown::Both);
        drop(first);
        std::thread::sleep(Duration::from_millis(100));

        let mut second = TcpStream::connect(address).unwrap();
        second
            .write_all(b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        second.shutdown(std::net::Shutdown::Write).unwrap();
        second
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match second.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        panic!("second client did not receive a response");
                    }
                }
                Err(error) => panic!("second client read failed: {error}"),
            }
        }
        assert!(
            !handle.is_finished(),
            "serve завершился после обрыва клиента"
        );
        let status = std::str::from_utf8(&response)
            .unwrap()
            .lines()
            .next()
            .and_then(|line| line.split_ascii_whitespace().nth(1))
            .and_then(|status| status.parse::<u16>().ok())
            .expect("HTTP status");
        assert_eq!(status, 404);
        STOP_REQUESTED.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(150));
        let _ = handle.join();
    }

    #[test]
    #[ignore = "длительная проверка дедлайна записи в сокет"]
    fn response_send_stops_at_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _slow_client = TcpStream::connect(address).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let response = Response::new(200, "application/octet-stream", vec![0x5a; 8 * 1024 * 1024]);
        let started = Instant::now();
        let result = response.send(&mut server);
        println!(
            "R2O_RESPONSE_DEADLINE rc={} elapsed_ms={}",
            result.is_err(),
            started.elapsed().as_millis()
        );
        assert!(result.is_err());
        assert!(started.elapsed() >= Duration::from_millis(4900));
        assert!(started.elapsed() < Duration::from_secs(7));
    }

    #[test]
    fn telegram_history_filters_legacy_data_and_bounds_rows() {
        let row = json!({"ended_at_ms":64,"worker":1,"cf_ray":"0123456789abcdef","upstream_host":"private","reason":"private","socket_error":"https://private"});
        assert!(telegram_history_fields(json!({"error":"unsupported request"})).is_none());
        assert!(telegram_history_fields(json!(vec![row.clone(); 25])).is_none());
        assert_eq!(
            telegram_history_fields(json!([row])),
            Some(json!([{"ended_at_ms":64,"worker":1,"cf_ray":"0123456789abcdef"}]))
        );
    }

    #[test]
    fn telegram_history_preserves_route_evidence_without_private_text() {
        let mut row = json!({"ended_at_ms":64, "route":null, "destination_ip":"2001:db8::1", "destination_port":5222,
            "dc_lookup":"address_not_listed", "route_reason":"unverified_destination", "attempts_dropped":1,
            "attempts":[{"candidate":2, "transport":"cloudflare_worker", "result":"http_error", "http_status":504,
                "start_ms":1, "duration_ms":60, "destination_ip":"2001:db8::1","destination_port":5222}]});
        let mut input = row.clone();
        input["attempts"][0]["host"] = json!("private.example");
        input["attempts"][0]["error"] = json!("secret");
        input["attempts"]
            .as_array_mut()
            .unwrap()
            .push(json!({"transport":"unknown", "result":"private"}));
        input["client_ip"] = json!("192.0.2.1");
        assert_eq!(telegram_history_fields(json!([input])), Some(json!([row])));
        row["attempts"] = json!(vec![row["attempts"][0].clone(); 9]);
        row["destination_ip"] = json!("private.example");
        row["destination_port"] = json!(65536);
        row["route_reason"] = json!("secret");
        row["dc_lookup"] = json!("private");
        let filtered = telegram_history_fields(json!([row])).unwrap();
        assert_eq!(
            filtered[0],
            json!({"ended_at_ms":64,"route":null,"attempts_dropped":1})
        );
    }

    #[cfg(unix)]
    #[test]
    fn telegram_history_reads_full_ring_larger_than_legacy_socket_limit() {
        use r2o_core::telegram_cf::{ATTEMPT_LIMIT, HISTORY_BYTES, HISTORY_LIMIT};
        use std::os::unix::net::UnixStream;
        let attempt = json!({"transport":"cloudflare_worker","candidate":2,
            "destination_ip":"2001:db8::1","destination_port":5222,"start_ms":123,
            "duration_ms":5600,"result":"http_error","http_status":504});
        let row = json!({"ended_at_ms":64,"destination_ip":"2001:db8::1","destination_port":5222,
            "route":null,"route_reason":"require_worker_5222","dc_lookup":"resolved","end":"cf_exhausted",
            "attempts":vec![attempt;ATTEMPT_LIMIT],"attempts_dropped":1});
        let history = json!(vec![row; HISTORY_LIMIT]);
        let raw = serde_json::to_vec(&history).unwrap();
        assert!((16 * 1024..HISTORY_BYTES).contains(&raw.len()));
        let (client, mut server) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            let mut query = [0; 8];
            server.read_exact(&mut query).unwrap();
            assert_eq!(&query, b"history\n");
            server.write_all(&raw).unwrap();
        });
        let result = telegram_exchange(client, b"history\n", Duration::from_secs(2), HISTORY_BYTES)
            .and_then(telegram_history_fields);
        writer.join().unwrap();
        assert_eq!(result, Some(history));
    }

    #[cfg(unix)]
    #[test]
    fn telegram_history_handles_fragmented_and_truncated_streams() {
        use std::os::unix::net::UnixStream;
        for valid in [true, false] {
            let (client, mut server) = UnixStream::pair().unwrap();
            let writer = std::thread::spawn(move || {
                let mut request = [0; 8];
                server.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"history\n");
                server
                    .write_all(br#"[{"ended_at_ms":64,"worker":2,"reason":""#)
                    .unwrap();
                if valid {
                    server.write_all(br#"private"}]"#).unwrap();
                }
            });
            let rows = telegram_exchange(client, b"history\n", Duration::from_secs(2), 16 * 1024)
                .and_then(telegram_history_fields);
            writer.join().unwrap();
            assert_eq!(rows, valid.then(|| json!([{"ended_at_ms":64,"worker":2}])));
        }
    }

    #[cfg(unix)]
    #[test]
    fn telegram_history_is_on_demand_and_skips_sensitive_fields() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!("tg-history-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut query = [0; 8];
            stream.read_exact(&mut query).unwrap();
            assert_eq!(&query, b"history\n");
            stream.write_all(br#"[{"ended_at_ms":64,"worker":1,"cf_ray":"0123456789abcdef","upstream_host":"private","reason":"private","socket_error":"https://private"}]"#).unwrap();
        });
        let config = Config {
            telegram_stats_path: path.clone(),
            ..Config::default()
        };
        let response = handle_request(
            &config,
            b"GET /tunnel/history HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(response.status, 200);
        let rows: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            rows,
            json!([{"ended_at_ms":64,"worker":1,"cf_ray":"0123456789abcdef"}])
        );
        server.join().unwrap();
        fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn telegram_stats_read_has_absolute_deadline() {
        use std::os::unix::net::UnixListener;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-stats-deadline-{}-{nonce}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("stats.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 9];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(b"{\"active_connections\":1").unwrap();
            std::thread::sleep(Duration::from_millis(2000));
        });
        let started = Instant::now();
        assert!(read_telegram_stats(&path).is_none());
        assert!(started.elapsed() < Duration::from_millis(1800));
        server.join().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }
}

fn telegram_diagnostics_snapshot(config: &Config) -> Value {
    let progress = config
        .live_path
        .with_file_name("telegram-diagnostics-progress.json");
    let saved = config.state_dir.join("telegram-diagnostics.json");
    let mut report = if config.telegram_check_running.load(Ordering::Acquire) {
        read_telegram_diagnostics(&progress).unwrap_or_else(|| json!({"state":"running"}))
    } else {
        let mut report =
            read_telegram_diagnostics(&saved).unwrap_or_else(|| json!({"state":"never"}));
        if report["running"] == true {
            report["running"] = json!(false);
            report["interrupted"] = json!(true);
        }
        report
    };
    for (key, file) in [
        ("ipv4", "telegram-firewall.ipv4"),
        ("ipv6", "telegram-firewall.ipv6"),
    ] {
        let path = config.live_path.with_file_name(file);
        if let Ok(raw) = read_regular_file(&path, 4096) {
            let line = String::from_utf8_lossy(&raw);
            let (state, message) = line.trim_end().split_once(' ').unwrap_or(("", ""));
            if matches!(state, "active" | "unavailable") {
                report["firewall"][key] = json!({"state": state, "message": message});
            }
        }
    }
    report
}

fn read_telegram_diagnostics(path: &Path) -> Option<Value> {
    let report = read_json_object(path, TELEGRAM_DIAGNOSTICS_MAX)?;
    valid_telegram_diagnostics(&report).then_some(report)
}

fn valid_telegram_diagnostics(report: &Value) -> bool {
    match report.get("state").and_then(Value::as_str) {
        Some("error") => report.get("message").and_then(Value::as_str).is_some(),
        Some("healthy" | "partial" | "unavailable" | "unverified") => {
            report.get("checked_at").and_then(Value::as_u64).is_some()
                && report
                    .get("data_centers")
                    .and_then(Value::as_array)
                    .is_some_and(|centers| {
                        centers.len() == 5
                            && centers.iter().enumerate().all(|(index, center)| {
                                center.get("dc").and_then(Value::as_u64) == Some(index as u64 + 1)
                                    && center.get("state").and_then(Value::as_str).is_some_and(
                                        |state| {
                                            matches!(
                                                state,
                                                "healthy"
                                                    | "partial"
                                                    | "blocked"
                                                    | "unavailable"
                                                    | "unverified"
                                            )
                                        },
                                    )
                                    && center.get("routes").and_then(Value::as_array).is_some()
                            })
                    })
        }
        _ => false,
    }
}

fn valid_telegram_stats(stats: &Value) -> bool {
    let Some(object) = stats.as_object() else {
        return false;
    };
    let required_numbers = [
        "active_connections",
        "max_connections",
        "accepted_connections",
        "process_started_at",
    ];
    if required_numbers
        .iter()
        .any(|key| object.get(*key).and_then(Value::as_u64).is_none())
        || !object.get("active_sessions").is_some_and(Value::is_array)
        || !object
            .get("route_sessions_truncated")
            .is_some_and(Value::is_boolean)
    {
        return false;
    }

    let is_rust_snapshot =
        object.contains_key("mtproto_success") || object.contains_key("wss_established");
    if is_rust_snapshot {
        let required_rust_numbers = [
            "wss_established",
            "mtproto_success",
            "mtproto_failure",
            "last_mtproto_response_at",
        ];
        let required_objects = [
            "dc_map",
            "cf_domain_pool",
            "workers",
            "sessions_by_dc_transport",
            "failures",
            "ttfb",
        ];
        return object.get("listener_ready").is_some_and(Value::is_boolean)
            && required_rust_numbers
                .iter()
                .all(|key| object.get(*key).and_then(Value::as_u64).is_some())
            && required_objects
                .iter()
                .all(|key| object.get(*key).is_some_and(Value::is_object));
    }

    let required_legacy_numbers = [
        "connections_started",
        "bytes_from_clients",
        "bytes_from_upstreams",
        "wss_attempts",
        "wss_failures",
        "wss_responses",
        "cf_wss_responses",
    ];
    let optional_legacy_numbers = [
        "last_success_dc",
        "last_success_route",
        "last_success_latency_ms",
        "last_success_age_ms",
        "last_failure_dc",
        "last_failure_route",
        "last_failure_stage",
        "last_failure_age_ms",
    ];
    required_legacy_numbers
        .iter()
        .all(|key| object.get(*key).and_then(Value::as_u64).is_some())
        && !optional_legacy_numbers.iter().any(|key| {
            object
                .get(*key)
                .is_some_and(|value| value.as_u64().is_none())
        })
}

pub fn parse_config(
    path: &Path,
    config: &mut Config,
    cli_overrides: &[&str],
) -> std::io::Result<()> {
    let raw = match read_regular_file(path, BODY_MAX) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            config.config_exists = false;
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    config.config_exists = true;
    let known = [
        "SCHEMA",
        "MODE",
        "PANEL_LISTEN",
        "STATE_DIR",
        "QUEUE_NUM",
        "QUEUE_NUM6",
        "R2O_FLOW_CAPACITY",
        "R2O_MEASUREMENT_LIMIT",
        "IPV6_ENABLED",
        "CONTROL_SOCKET",
        "DECOY_SNI",
        "MARK",
        "PROBE_MARK",
        "MEASURE_MARK",
        "ONLY_MARK",
        "R2O_RCI_TOKEN_FILE",
        "KEENETIC_POLICY_MODE",
        "KEENETIC_POLICY",
        "FLOWS",
        "STATS_SEC",
        "HEAL_EVERY",
        "LOGMAX",
        "LOGKEEP",
        "LOG_EVERY",
        "FW_BACKEND",
        "R2O_RUNTIME_DIR",
        "D2K_RUNTIME_DIR",
        "PORTS",
        "CONNBYTES",
        "VOICE_PORTS",
        "VOICE_CONNBYTES",
        "HTTP_KEEPALIVE_PORTS",
        "DNS_PORTS",
        "DNS_DISCOVERY_ENDPOINTS",
        "AUTOUPDATE",
        "R2O_GATE",
        "D2K_GATE",
        "TG_ENABLED",
        "TG_MTPROTO_ENABLED",
        "TG_MTPROTO_PORT",
        "TG_MTPROTO_IP",
        "TG_MODE",
        "TG_DC_MAP_PATH",
        "TG_RELAY_URL",
        "TG_RELAY_SECRET",
        "TG_IDENTITY",
        "TG_CA_BUNDLE",
        "TG_STATUS",
        "TG_STATS_SOCKET",
        "TG_PORT",
        "TG_ENROLL_PORT",
        "TG_DIAGNOSTIC_DIRECT_TCP",
        "TG_CF_WORKER_DOMAIN",
        "TG_CF_DOMAIN",
        "TG_CF_PROXY_MODE",
        "TG_DEFAULT_DOMAINS",
        "R2O_PPE_DEOFFLOAD",
        "R2O_EARLY_TCP_PREFLIGHT",
        "R2O_EXCLUDE_RU",
        "R2O_IPV4_PREFERENCE",
        "R2O_SOFTWARE_PATH_ENDPOINTS",
        "D2K_PPE_DEOFFLOAD",
    ];
    let ignored = [
        "R2O_RCI_TOKEN_FILE",
        "KEENETIC_POLICY_MODE",
        "KEENETIC_POLICY",
        "CONTROL_SOCKET",
        "DECOY_SNI",
        "FLOWS",
        "STATS_SEC",
        "HEAL_EVERY",
        "R2O_RUNTIME_DIR",
        "D2K_RUNTIME_DIR",
        "DNS_DISCOVERY_ENDPOINTS",
        "AUTOUPDATE",
        "R2O_GATE",
        "D2K_GATE",
        "TG_ENABLED",
        "TG_MTPROTO_ENABLED",
        "TG_MTPROTO_PORT",
        "TG_MTPROTO_IP",
        "TG_MODE",
        "TG_DC_MAP_PATH",
        "TG_RELAY_URL",
        "TG_RELAY_SECRET",
        "TG_IDENTITY",
        "TG_CA_BUNDLE",
        "TG_STATUS",
        "TG_STATS_SOCKET",
        "TG_ENROLL_PORT",
        "TG_DIAGNOSTIC_DIRECT_TCP",
        "TG_CF_WORKER_DOMAIN",
        "TG_CF_DOMAIN",
        "TG_CF_PROXY_MODE",
        "TG_DEFAULT_DOMAINS",
        "R2O_EARLY_TCP_PREFLIGHT",
        "R2O_EXCLUDE_RU",
        "R2O_SOFTWARE_PATH_ENDPOINTS",
        "D2K_PPE_DEOFFLOAD",
    ];
    let sanitized;
    let bytes = if std::str::from_utf8(&raw).is_ok() {
        raw.as_slice()
    } else {
        sanitized = sanitize_config_bytes(&raw, &known, &ignored)?;
        sanitized.as_slice()
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    for line in text.lines() {
        if line.len() >= 2047 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "configuration line exceeds 2046 bytes",
            ));
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !known.contains(&key) {
            if config.unknown_keys.len() < 64
                && key.len() < 128
                && !config.unknown_keys.iter().any(|k| k == key)
            {
                config.unknown_keys.push(key.into());
            }
            continue;
        }
        if ignored.contains(&key) {
            continue;
        }
        let value = strip_shell_value(raw_value.trim()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid config value for {key}"),
            )
        })?;
        match key {
            "SCHEMA" => {
                if value.is_empty()
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                    || value.parse::<u8>().map_or(true, |schema| schema > 1)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid SCHEMA",
                    ));
                }
            }
            "MODE" => {
                if !matches!(value, "off" | "observe" | "apply") {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid MODE",
                    ));
                }
                if !cli_overrides.contains(&"mode") {
                    config.mode = value.into();
                }
            }
            "PANEL_LISTEN" if !cli_overrides.contains(&"listen") => {
                config.panel_listen = value.into()
            }
            "STATE_DIR" if !cli_overrides.contains(&"state-dir") => {
                if !value.is_empty() && !value.starts_with('/') {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "STATE_DIR must be absolute",
                    ));
                }
                config.state_dir = value.into();
            }
            "QUEUE_NUM" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid QUEUE_NUM",
                    ));
                }
                let n: u16 = value
                    .parse()
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                if !cli_overrides.contains(&"queue") {
                    config.queue_num = n;
                }
            }
            "QUEUE_NUM6" => {
                config.queue_num6 = r2o_config_number(key, value)?;
            }
            "R2O_FLOW_CAPACITY" => {
                let capacity: u32 = r2o_config_number(key, value)?;
                if capacity == 0 {
                    return Err(r2o_invalid_config(key));
                }
                config.flow_capacity = capacity;
            }
            "IPV6_ENABLED" => {
                config.ipv6_enabled = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(r2o_invalid_config(key)),
                };
            }
            "MARK" => {
                if !valid_mark(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.mark = value.into();
            }
            "PROBE_MARK" => {
                if !valid_mark(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.probe_mark = value.into();
            }
            "ONLY_MARK" => {
                if !valid_only_mark(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.only_mark = value.into();
            }
            "FW_BACKEND" => {
                if !matches!(value, "auto" | "iptables" | "nft") {
                    return Err(r2o_invalid_config(key));
                }
                config.firewall_backend = value.into();
            }
            "PORTS" => {
                if !valid_port_list(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.ports = value.into();
            }
            "CONNBYTES" => {
                let value = if value == "auto" { "0:8" } else { value };
                if !valid_connbytes_window(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.connbytes = value.into();
            }
            "VOICE_PORTS" => {
                if !valid_port_list(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.voice_ports = value.into();
            }
            "VOICE_CONNBYTES" => {
                if !valid_connbytes_window(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.voice_connbytes = value.into();
            }
            "HTTP_KEEPALIVE_PORTS" => {
                if !valid_port_list(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.http_keepalive_ports = value.into();
            }
            "DNS_PORTS" => {
                if !valid_port_list(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.dns_ports = value.into();
            }
            "TG_PORT" => {
                let port: u16 = r2o_config_number(key, value)?;
                if port == 0 {
                    return Err(r2o_invalid_config(key));
                }
                config.tg_port = port;
            }
            "R2O_PPE_DEOFFLOAD" => {
                config.ppe_deoffload = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(r2o_invalid_config(key)),
                };
            }
            "LOGMAX" => {
                config.log_max = r2o_config_log_size(key, value)?;
            }
            "LOGKEEP" => {
                config.log_keep = r2o_config_log_size(key, value)?;
            }
            "LOG_EVERY" => {
                let seconds: u16 = r2o_config_number(key, value)?;
                if !(1..=3600).contains(&seconds) {
                    return Err(r2o_invalid_config(key));
                }
                config.log_every = seconds;
            }
            _ => {}
        }
    }
    if config.queue_num == config.queue_num6
        || parse_mark(&config.probe_mark).is_some_and(|probe| {
            probe != 0 && parse_mark(&config.mark).is_some_and(|route| route == probe)
        })
    {
        return Err(r2o_invalid_config(
            "QUEUE_NUM/QUEUE_NUM6 or PROBE_MARK/MARK",
        ));
    }
    Ok(())
}

fn sanitize_config_bytes(raw: &[u8], known: &[&str], ignored: &[&str]) -> std::io::Result<Vec<u8>> {
    let mut sanitized = raw.to_vec();
    let mut line_start = 0;
    while line_start < raw.len() {
        let line_end = raw[line_start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(raw.len(), |offset| line_start + offset);
        let line = &raw[line_start..line_end];
        if std::str::from_utf8(line).is_err() {
            let trimmed = trim_config_ascii(line);
            if trimmed.is_empty() || trimmed[0] == b'#' {
                sanitized[line_start..line_end].fill(b' ');
            } else if let Some(equals) = line.iter().position(|byte| *byte == b'=') {
                let key = trim_config_ascii(&line[..equals]);
                let Ok(key) = std::str::from_utf8(key) else {
                    for (offset, byte) in line[..equals].iter().enumerate() {
                        if !byte.is_ascii() {
                            sanitized[line_start + offset] = b'?';
                        }
                    }
                    sanitized[line_start + equals + 1..line_end].fill(b' ');
                    line_start = line_end.saturating_add(1);
                    continue;
                };
                if !known.contains(&key) || ignored.contains(&key) {
                    sanitized[line_start + equals + 1..line_end].fill(b' ');
                } else if let Some(comment) = config_comment_offset(&line[equals + 1..]) {
                    let value_prefix = &line[equals + 1..equals + 1 + comment];
                    if std::str::from_utf8(value_prefix).is_ok() {
                        sanitized[line_start + equals + 1 + comment..line_end].fill(b' ');
                    } else {
                        return Err(invalid_config_encoding());
                    }
                } else {
                    return Err(invalid_config_encoding());
                }
            } else {
                sanitized[line_start..line_end].fill(b' ');
            }
        }
        line_start = line_end.saturating_add(1);
    }
    std::str::from_utf8(&sanitized).map_err(|_| invalid_config_encoding())?;
    Ok(sanitized)
}

fn invalid_config_encoding() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "invalid UTF-8 config value",
    )
}

fn trim_config_ascii(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        bytes = &bytes[1..];
    }
    while matches!(bytes.last(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn config_comment_offset(raw_value: &[u8]) -> Option<usize> {
    let value = trim_config_ascii(raw_value);
    let leading = raw_value
        .len()
        .saturating_sub(raw_value.trim_ascii_start().len());
    if matches!(value.first(), Some(b'\'' | b'"')) {
        let quote = value[0];
        let close = value[1..].iter().position(|byte| *byte == quote)? + 1;
        let after_quote = close + 1;
        if after_quote == value.len() || !matches!(value[after_quote], b' ' | b'\t') {
            return None;
        }
        let mut tail = after_quote;
        while matches!(value.get(tail), Some(b' ' | b'\t')) {
            tail += 1;
        }
        (value.get(tail) == Some(&b'#')).then_some(leading + tail)
    } else {
        value.iter().enumerate().find_map(|(index, byte)| {
            (*byte == b'#' && (index == 0 || matches!(value[index - 1], b' ' | b'\t')))
                .then_some(leading + index)
        })
    }
}

fn r2o_invalid_config(key: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("invalid config value for {key}"),
    )
}

fn r2o_config_number<T: std::str::FromStr>(key: &str, value: &str) -> std::io::Result<T> {
    value.parse().map_err(|_| r2o_invalid_config(key))
}

fn r2o_config_log_size(key: &str, value: &str) -> std::io::Result<u32> {
    let bytes: u32 = r2o_config_number(key, value)?;
    if !(1024..=67_108_864).contains(&bytes) {
        return Err(r2o_invalid_config(key));
    }
    Ok(bytes)
}

fn valid_port_list(value: &str) -> bool {
    let mut slots = 0;
    for item in value.split(',') {
        let (start, end) = match item.split_once(':') {
            Some((start, end)) if !end.contains(':') => (start, end),
            Some(_) => return false,
            None => (item, item),
        };
        let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) else {
            return false;
        };
        if start > end || (item.contains(':') && start == end) {
            return false;
        }
        slots += if item.contains(':') { 2 } else { 1 };
        if slots > 15 {
            return false;
        }
    }
    slots > 0
}

fn valid_connbytes_window(value: &str) -> bool {
    let Some((start, end)) = value.split_once(':') else {
        return false;
    };
    if end.contains(':') {
        return false;
    }
    let (Ok(start), Ok(end)) = (start.parse::<u64>(), end.parse::<u64>()) else {
        return false;
    };
    start < end
}

fn parse_mark(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if hex.is_empty() || hex.len() > 8 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse::<u32>().ok()
    }
}

fn valid_mark(value: &str) -> bool {
    parse_mark(value).is_some()
}

fn valid_only_mark(value: &str) -> bool {
    if value.is_empty() || value == "none" {
        return true;
    }
    if let Some((mark, mask)) = value.split_once('/') {
        !mask.contains('/') && valid_mark(mark) && parse_mark(mask).is_some_and(|mask| mask != 0)
    } else {
        valid_mark(value)
    }
}

fn strip_shell_value(raw: &str) -> Option<&str> {
    if raw.starts_with('"') || raw.starts_with('\'') {
        let quote = raw.as_bytes()[0] as char;
        let end = raw[1..].find(quote)? + 1;
        let tail = &raw[end + 1..];
        if !tail.is_empty() && !matches!(tail.as_bytes()[0], b' ' | b'\t') {
            return None;
        }
        let tail = tail.trim_matches([' ', '\t', '\r', '\n']);
        (tail.is_empty() || tail.starts_with('#')).then_some(&raw[1..end])
    } else {
        let bytes = raw.as_bytes();
        let comment = bytes.iter().enumerate().find_map(|(index, byte)| {
            (*byte == b'#' && (index == 0 || matches!(bytes[index - 1], b' ' | b'\t')))
                .then_some(index)
        });
        let value = raw[..comment.unwrap_or(raw.len())].trim_matches([' ', '\t', '\r', '\n']);
        // D2O `normalize_shell_value`: незакрытая кавычка в некавыченном
        // значении — ошибка конфигурации, а не часть значения.
        if value
            .as_bytes()
            .last()
            .is_some_and(|byte| matches!(byte, b'\'' | b'"'))
        {
            return None;
        }
        Some(value)
    }
}

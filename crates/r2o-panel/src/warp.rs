use super::{
    Config, Request, Response, is_executable_file, json_response, read_json_object,
    read_regular_file_with_metadata, same_origin, text_response,
};
use r2o_core::process_diagnostics::ProcStat;
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) const ROUTING_MAX: usize = 16 * 1024;
pub(super) const GAMES_MAX: usize = 64 * 1024;
pub(super) const CONNECT_MAX: usize = 192;
const SCAN_MAX: usize = 128 * 1024;

#[derive(Debug, Default)]
pub(super) struct Work {
    pending: Option<&'static str>,
    last: Option<(&'static str, bool)>,
    connecting: bool,
    stopping: bool,
    game_job: Option<&'static str>,
    game_last: Option<(&'static str, bool)>,
}

pub(super) fn asset(
    config: &Config,
    request: &Request<'_>,
    stream: Option<&TcpStream>,
) -> Response {
    if request.method != "GET" {
        return text_response(405, "method not allowed\n");
    }
    if !panel_host(config, request, stream)
        || request
            .header("Sec-Fetch-Site")
            .is_some_and(|site| !matches!(site, "same-origin" | "none"))
    {
        return text_response(403, "forbidden\n");
    }
    (!request.query_present)
        .then(|| warp_asset_body(config, request.path))
        .flatten()
        .unwrap_or_else(|| text_response(404, "not found\n"))
}

fn warp_asset_body(config: &Config, path: &str) -> Option<Response> {
    let (release, name) = path.strip_prefix("/assets/warp/")?.split_once('/')?;
    if !release_id(release) {
        return None;
    }
    let (content_type, limit) = match name {
        "warp.html" => ("text/html; charset=utf-8", 64 * 1024),
        "warp.css" => ("text/css; charset=utf-8", 64 * 1024),
        "warp.js" => ("application/javascript; charset=utf-8", 128 * 1024),
        "warp-flags.webp" => ("image/webp", 128 * 1024),
        _ => return None,
    };
    let module = fs::canonicalize(config.manager_root.join("modules/warp")).ok()?;
    let slot = fs::canonicalize(module.join("current")).ok()?;
    if slot != module.join("slots").join(release) && slot != module.join("current") {
        return None;
    }
    if !trusted_dir(&module)
        || !trusted_dir(&slot)
        || !is_executable_file(&slot.join("r2o-warp"))
        || read_json_object(&slot.join("release.json"), 4096)?["release_id"].as_str()? != release
    {
        return None;
    }
    let asset = slot.join(name);
    if !regular_file_exists(&asset) {
        return None;
    }
    let (bytes, metadata) = read_regular_file_with_metadata(&asset, limit).ok()?;
    if bytes.is_empty() || !trusted(&metadata) {
        return None;
    }
    Some(Response::new(200, content_type, bytes).header("Cache-Control", "no-store"))
}

fn trusted_dir(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|metadata| metadata.is_dir() && trusted(&metadata))
}

#[cfg(unix)]
fn trusted(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid не принимает указателей.
    metadata.mode() & 0o022 == 0 && metadata.uid() == unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn trusted(_metadata: &fs::Metadata) -> bool {
    true
}

pub(super) fn api(config: &Config, request: &Request<'_>, stream: Option<&TcpStream>) -> Response {
    let controls = config.control_enabled && panel_host(config, request, stream);
    if request.path == "/api/warp" && request.method == "GET" {
        return status(config, request.query != "summary", controls);
    }
    if matches!(request.path, "/api/warp/games" | "/api/warp/devices") && request.method == "GET" {
        if !controls
            || request.query_present
            || request
                .header("Sec-Fetch-Site")
                .is_some_and(|site| !matches!(site, "same-origin" | "none"))
        {
            return error(403, "Откройте настройки игр и устройств в панели R2O");
        }
        return games(config, request.path == "/api/warp/devices");
    }
    if request.method != "POST" {
        return text_response(405, "method not allowed\n");
    }
    if !controls
        || !same_origin(request)
        || request
            .header("Sec-Fetch-Site")
            .is_some_and(|site| site != "same-origin")
    {
        return error(
            403,
            "Откройте панель по её настроенному адресу для управления WARP",
        );
    }
    if request.query_present
        || request.header("Transfer-Encoding").is_some()
        || request
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("Content-Length"))
            .count()
            > 1
    {
        return error(400, "Недопустимый запрос WARP");
    }
    let Some(action) = request.path.strip_prefix("/api/warp/") else {
        return error(404, "Неизвестная операция WARP");
    };
    let (action, protocol) = action.split_once('/').unwrap_or((action, ""));
    let foreign = matches!(
        action,
        "connect-foreign" | "scan-foreign" | "scan-foreign-speed"
    );
    let foreign_edge = matches!(
        action,
        "connect-foreign-edge" | "scan-foreign-edge" | "scan-foreign-edge-speed"
    );
    if foreign_edge && !matches!(protocol, "wireguard" | "amnezia-wg") {
        return error(
            400,
            "Для прямого подключения выберите WireGuard или AmneziaWG",
        );
    }
    let auto_scan = matches!(
        action,
        "scan-auto"
            | "scan-auto-speed"
            | "scan-foreign"
            | "scan-foreign-speed"
            | "scan-foreign-edge"
            | "scan-foreign-edge-speed"
    );
    let body_limit = match action {
        "configure" => ROUTING_MAX,
        "configure-games" => GAMES_MAX,
        "connect" | "connect-auto" | "connect-foreign" | "connect-foreign-edge"
            if !request.body.is_empty() =>
        {
            CONNECT_MAX
        }
        _ => 0,
    };
    let (input, endpoint, via_masque) = if body_limit > 0 {
        if !request.header("Content-Type").is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return error(415, "Ожидается JSON с настройками WARP");
        }
        let length = request
            .header("Content-Length")
            .and_then(|value| value.parse::<usize>().ok());
        if request.body.is_empty()
            || request.body.len() > body_limit
            || length != Some(request.body.len())
        {
            return error(400, "Проверьте размер и формат настроек WARP");
        }
        let Ok(Value::Object(body)) = serde_json::from_slice(request.body) else {
            return error(400, "Проверьте размер и формат настроек WARP");
        };
        if matches!(
            action,
            "connect" | "connect-auto" | "connect-foreign" | "connect-foreign-edge"
        ) {
            let address = |name| {
                body.get(name).and_then(Value::as_str).and_then(|value| {
                    value
                        .parse::<SocketAddr>()
                        .ok()
                        .filter(|address| address.port() != 0)
                })
            };
            let Some(endpoint) = address("endpoint") else {
                return error(400, "Выберите адрес узла в формате IP:порт");
            };
            let via_masque = address("via_masque");
            let valid = match via_masque {
                None => body.len() == 1,
                Some(outer) => {
                    action == "connect"
                        && body.len() == 2
                        && endpoint.is_ipv4()
                        && outer.port() == 443
                        && matches!(protocol, "wireguard" | "amnezia-wg")
                }
            };
            if !valid {
                return error(
                    400,
                    "Для подключения через MASQUE укажите IPv4:порт узла WireGuard и IP:443 узла MASQUE",
                );
            }
            (&[][..], Some(endpoint), via_masque)
        } else {
            (request.body, None, None)
        }
    } else {
        if !request.body.is_empty()
            || request
                .header("Content-Length")
                .is_some_and(|value| value != "0")
        {
            return error(400, "Для этой операции тело запроса не требуется");
        }
        (&[][..], None, None)
    };
    let manager = matches!(
        (action, protocol),
        ("install" | "rollback" | "remove" | "refresh-games", "")
    );
    let executable = config.manager_root.join("modules/warp/current/r2o-warp");
    let mut command = Command::new(if manager {
        &config.manager_path
    } else {
        &executable
    });
    let args = match (action, protocol) {
        ("install", "") => ("install", "warp-install", None),
        ("rollback", "") => ("rollback", "warp-rollback", None),
        ("remove", "") => ("remove", "warp-remove", None),
        ("stop", "") => ("stop", "stop", None),
        ("configure", "") => ("configure", "configure", None),
        ("configure-games", "") => ("configure-games", "configure-games", None),
        ("refresh-games", "") => ("refresh-games", "exec", None),
        ("register", "wireguard") => ("register", "register", None),
        ("register", "masque") => ("register", "register", Some("masque")),
        ("enable-account", "wireguard") => ("enable-account", "enable-account", None),
        ("enable-account", "masque") => ("enable-account", "enable-account", Some("masque")),
        ("revoke", "wireguard") => ("revoke", "revoke", None),
        ("revoke", "masque") => ("revoke", "revoke", Some("masque")),
        ("scan", protocol) if is_transport(protocol) => ("scan", "scan", Some(protocol)),
        ("scan-speed", protocol) if is_transport(protocol) => ("scan", "scan", Some(protocol)),
        (_, protocol) if auto_scan && is_transport(protocol) => ("scan", "scan", Some(protocol)),
        ("connect", protocol) if is_transport(protocol) => ("connect", "connect", Some(protocol)),
        ("connect-auto" | "connect-foreign" | "connect-foreign-edge", protocol)
            if is_transport(protocol) =>
        {
            ("connect", "connect", Some(protocol))
        }
        _ => return error(404, "Неизвестная операция WARP"),
    };
    let (kind, verb, protocol) = args;
    command
        .arg(verb)
        .env("R2O_WARP_RUNTIME_DIR", runtime_dir(config));
    let state_dir = config.manager_root.join("state/warp");
    if manager {
        if kind == "refresh-games" && !is_executable_file(&executable) {
            return error(409, "Установите WARP в разделе «Диагностика»");
        }
        if !is_executable_file(&config.manager_path) {
            return error(409, "Менеджер пакетов R2O недоступен");
        }
        if super::manager_update_busy(&config.manager_root).unwrap_or(true) {
            return error(409, "Дождитесь завершения обновления R2O");
        }
        command.arg("--root").arg(&config.manager_root);
        if kind == "refresh-games" {
            command.env("R2O_DIR", &config.manager_root).args([
                "--component",
                "r2o-telegram",
                "--",
                "--refresh-warp-games",
            ]);
        }
    } else {
        if !is_executable_file(&executable) {
            return error(409, "Установите WARP в разделе «Диагностика»");
        }
        command.arg(&state_dir);
        if let Some(protocol) = protocol {
            command.arg(protocol);
        }
        if auto_scan
            || matches!(
                action,
                "connect-auto" | "connect-foreign" | "connect-foreign-edge"
            )
        {
            command.arg("--auto");
        }
        if action == "connect-foreign" {
            command.arg("--foreign");
        }
        if action == "connect-foreign-edge" {
            command.arg("--foreign-edge");
        }
        if let Some(address) = endpoint {
            command.arg("--endpoint").arg(address.to_string());
        }
        if let Some(address) = via_masque {
            command.arg("--via-masque").arg(address.to_string());
        }
    }

    let mut work = config.warp_work.lock().expect("состояние панели WARP");
    let active = operation(&state_dir);
    let stop = kind == "stop";
    let game = matches!(kind, "configure-games" | "refresh-games");
    let another_operation = work.pending.is_some() || work.connecting || active.is_some();
    let replace = auto_scan && active == Some("connect") && work.pending.is_none();
    if replace {
        command.arg("--replace");
    }
    if foreign && auto_scan {
        command.arg("--foreign");
    }
    if foreign_edge && auto_scan {
        command.arg("--foreign-edge");
    }
    if matches!(
        action,
        "scan-speed" | "scan-auto-speed" | "scan-foreign-speed" | "scan-foreign-edge-speed"
    ) {
        command.arg("--speed");
    }
    let conflict = if game {
        work.game_job.is_some() || work.pending.is_some()
    } else {
        !stop && (another_operation && !replace || manager && work.game_job.is_some())
    };
    if work.stopping || conflict {
        return error(409, "Сначала завершите текущую операцию WARP");
    }
    if stop && active.is_none() && another_operation {
        return error(409, "Дождитесь запуска процесса WARP");
    }

    let connect = kind == "connect";
    if game {
        work.game_job = Some(kind);
        work.game_last = None;
    } else if stop {
        work.stopping = true;
    } else if connect {
        work.connecting = true;
    } else {
        work.pending = Some(kind);
    }
    if !game {
        work.last = None;
    }
    let shared = Arc::clone(&config.warp_work);
    let input = input.to_owned();
    let result = std::thread::Builder::new()
        .name("r2o-warp-reaper".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let success = supervise(command, &input);
            let mut work = shared.lock().expect("состояние панели WARP");
            if game {
                work.game_job = None;
                work.game_last = Some((kind, success));
            } else if stop {
                work.stopping = false;
                work.last = Some((kind, success));
            } else if connect {
                work.connecting = false;
                if !success && !work.stopping && work.pending.is_none() {
                    work.last = Some((kind, false));
                }
            } else {
                work.pending = None;
                if !work.stopping && work.last.is_none() {
                    work.last = Some((kind, success));
                }
            }
        });
    if result.is_err() {
        if game {
            work.game_job = None;
        } else if stop {
            work.stopping = false;
        } else if connect {
            work.connecting = false;
        } else {
            work.pending = None;
        }
        return error(500, "Не удалось запустить операцию WARP");
    }
    response(202, &json!({"ok": true}))
}

fn games(config: &Config, devices_only: bool) -> Response {
    let executable = config.manager_root.join("modules/warp/current/r2o-warp");
    if !is_executable_file(&executable) {
        return error(409, "Установите WARP в разделе «Диагностика»");
    }
    {
        let mut work = config.warp_work.lock().expect("состояние панели WARP");
        if work.game_job.is_some() || work.pending.is_some() {
            return error(409, "Дождитесь завершения операции WARP");
        }
        work.game_job = Some("read-games");
    }
    let state = config.manager_root.join("state/warp");
    let result = (|| {
        let devices = read_game_data(&executable, &state, "devices")?;
        if devices_only {
            return Ok(devices);
        }
        let catalog = read_game_data(&executable, &state, "game-list")?;
        let settings = read_game_data(&executable, &state, "game-settings")?;
        Ok::<_, io::Error>(json!({"catalog": catalog, "devices": devices, "settings": settings}))
    })();
    config
        .warp_work
        .lock()
        .expect("состояние панели WARP")
        .game_job = None;
    match result {
        Ok(value) => response(200, &value),
        Err(_) => error(
            500,
            "Не удалось прочитать игровые профили, устройства и списки WARP",
        ),
    }
}

fn read_game_data(executable: &Path, state: &Path, verb: &str) -> io::Result<Value> {
    const LIMIT: u64 = 128 * 1024;
    let mut child = Command::new(executable)
        .arg(verb)
        .arg(state)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let out = child.stdout.take().expect("вывод команды профилей WARP");
    let reader = std::thread::Builder::new()
        .name("r2o-warp-output".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut bytes = Vec::new();
            out.take(LIMIT + 1).read_to_end(&mut bytes)?;
            Ok::<_, io::Error>(bytes)
        });
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = if reader.is_ok() {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => break None,
            }
        }
    } else {
        None
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let bytes = reader?
        .join()
        .map_err(|_| io::Error::other("ошибка чтения профилей WARP"))??;
    if !status.is_some_and(|status| status.success()) || bytes.len() as u64 > LIMIT {
        return Err(io::Error::other("некорректный ответ команды профилей WARP"));
    }
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn is_transport(protocol: &str) -> bool {
    matches!(
        protocol,
        "wireguard" | "amnezia-wg" | "masque-h2" | "masque-h3"
    )
}

pub(super) fn panel_host(
    config: &Config,
    request: &Request<'_>,
    stream: Option<&TcpStream>,
) -> bool {
    if request.https_proxy || request.remote {
        return true;
    }
    let Some(host) = request.unique_header("Host") else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    // Сверяем Host с адресом слушателя, чтобы отвергать DNS rebinding для операций WARP.
    let configured = config.panel_listen.as_str();
    let configured_host = configured.strip_suffix(":80").unwrap_or(configured);
    if host.eq_ignore_ascii_case(configured) || host.eq_ignore_ascii_case(configured_host) {
        return !configured
            .parse::<SocketAddr>()
            .is_ok_and(|addr| addr.ip().is_unspecified());
    }
    let requested = host.parse::<SocketAddr>().ok().or_else(|| {
        let address = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        address
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 80))
    });
    requested.is_some() && requested == stream.and_then(|stream| stream.local_addr().ok())
}

fn supervise(mut command: Command, input: &[u8]) -> bool {
    command
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    let input_ok = child
        .stdin
        .take()
        .is_none_or(|mut stdin| stdin.write_all(input).is_ok());
    let result = child.wait();
    input_ok && result.is_ok_and(|status| status.success())
}

pub(super) fn installed_package(config: &Config) -> Option<PathBuf> {
    let current = config.manager_root.join("modules/warp/current");
    is_executable_file(&current.join("r2o-warp")).then_some(current)
}

fn status(config: &Config, details: bool, controls: bool) -> Response {
    let package = installed_package(config);
    let installed = package.is_some();
    let release = package.and_then(|path| read_json_object(&path.join("release.json"), 4096));
    let (pending, connecting, last, game_job, game_last) = {
        let work = config.warp_work.lock().expect("состояние панели WARP");
        (
            work.stopping.then_some("stop").or(work.pending),
            work.connecting,
            work.last,
            work.game_job.filter(|kind| *kind != "read-games"),
            work.game_last,
        )
    };
    let mut body = json!({
        "installed": installed,
        "manageable": controls && is_executable_file(&config.manager_path),
        "controls": controls,
        "busy": pending,
        "last": last.map(|(action, ok)| json!({"action":action,"ok":ok})),
        "game_busy": game_job,
        "game_last": game_last.map(|(action, ok)| json!({"action":action,"ok":ok})),
        "release": release.as_ref().and_then(|value| value["release_id"].as_str()),
        "version": release.as_ref().and_then(|value| value["version"].as_str()),
        "rollback": release.as_ref().is_some_and(|value| previous_exists(config, value)),
    });
    if !installed || !details {
        return response(200, &body);
    }
    let dir = config.manager_root.join("state/warp");
    let runtime = runtime_dir(config);
    let active = operation(&dir);
    body["operation"] = json!(active);
    body["starting"] = json!(connecting && active.is_none());
    body["wireguard_account"] = json!(regular_file_exists(&dir.join("account.json")));
    body["masque_account"] = json!(regular_file_exists(&dir.join("masque-account.json")));
    if active == Some("connect") || last == Some(("connect", false)) {
        let tunnel = tunnel_state(&runtime);
        if active == Some("connect")
            || tunnel.as_ref().is_some_and(|item| {
                matches!(
                    item["phase"].as_str(),
                    Some("foreign-unavailable" | "foreign-edge-unavailable")
                )
            })
        {
            body["tunnel"] = json!(tunnel);
        }
    }
    body["scan"] = json!(scan_state(&runtime));
    if controls {
        body["routing"] = json!(public_state(
            &dir.join("routing.json"),
            ROUTING_MAX,
            &["lan", "domains", "destinations", "devices"],
        ));
    }
    response(200, &body)
}

fn tunnel_state(runtime: &Path) -> Option<Value> {
    let mut value = public_state(
        &runtime.join("tunnel.json"),
        8192,
        &[
            "phase",
            "protocol",
            "endpoint",
            "via_masque",
            "latency_ms",
            "region",
            "exit",
            "exit_ipv6",
            "node",
            "node_city",
            "node_country",
            "rx_bps",
            "tx_bps",
            "rss_kib",
            "cpu_percent",
            "sampled_at_ms",
        ],
    )?;
    for field in ["exit", "exit_ipv6"] {
        if let Some(exit) = value.get_mut(field) {
            keep_fields(exit, &["ip", "country"]);
        }
    }
    if value["phase"] == "ready" {
        let fresh = value["sampled_at_ms"].as_u64().is_some_and(|updated| {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            now.checked_sub(u128::from(updated))
                .is_some_and(|age| age < 12_000)
        });
        if !fresh {
            value["phase"] = json!("stale");
        }
    }
    Some(value)
}

fn runtime_dir(config: &Config) -> PathBuf {
    // В штатном запуске heartbeat панели уже лежит во временном каталоге R2O.
    config
        .health_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/tmp/r2o"))
        .join("warp")
}

fn previous_exists(config: &Config, value: &Value) -> bool {
    value["previous"].as_str().is_some_and(|release| {
        release_id(release)
            && is_executable_file(
                &config
                    .manager_root
                    .join("modules/warp/slots")
                    .join(release)
                    .join("r2o-warp"),
            )
    })
}

fn release_id(release: &str) -> bool {
    release.len() <= 128
        && release
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && release
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn public_state(path: &Path, limit: usize, fields: &[&str]) -> Option<Value> {
    if !regular_file_exists(path) {
        return None;
    }
    let mut value = read_json_object(path, limit)?;
    keep_fields(&mut value, fields);
    Some(value)
}

fn keep_fields(value: &mut Value, fields: &[&str]) {
    if let Some(object) = value.as_object_mut() {
        object.retain(|field, _| fields.contains(&field.as_str()));
    }
}

fn scan_state(dir: &Path) -> Option<Value> {
    let mut value = public_state(
        &dir.join("scan.json"),
        SCAN_MAX,
        &[
            "protocol",
            "phase",
            "done",
            "total",
            "parallel",
            "elapsed_ms",
            "foreign_only",
            "foreign_edge_only",
            "rows",
        ],
    )?;
    if let Some(rows) = value["rows"].as_array_mut() {
        for row in rows {
            keep_fields(
                row,
                &[
                    "endpoint",
                    "via_masque",
                    "outcome",
                    "handshake_ms",
                    "https_ms",
                    "loss_percent",
                    "https_loss_percent",
                    "region",
                    "exit",
                    "node",
                    "node_city",
                    "node_country",
                    "speed_bps",
                    "tested_at",
                ],
            );
            if let Some(endpoint) = row.get_mut("endpoint") {
                keep_fields(endpoint, &["protocol", "address"]);
            }
            if let Some(exit) = row.get_mut("exit") {
                keep_fields(exit, &["ip", "country"]);
            }
        }
    }
    Some(value)
}

pub(super) struct ActiveOperation {
    pub(super) pid: u32,
    pub(super) start_ticks: u64,
    kind: &'static str,
}

pub(super) fn read_operation(dir: &Path) -> Option<ActiveOperation> {
    let op = public_state(
        &dir.join("operation.json"),
        1024,
        &["pid", "start_ticks", "kind"],
    )?;
    let pid = u32::try_from(op["pid"].as_u64()?)
        .ok()
        .filter(|&pid| pid != 0)?;
    let kind = match op["kind"].as_str()? {
        "scan" => "scan",
        "connect" => "connect",
        _ => return None,
    };
    Some(ActiveOperation {
        pid,
        start_ticks: op["start_ticks"].as_u64()?,
        kind,
    })
}

fn operation(dir: &Path) -> Option<&'static str> {
    let active = read_operation(dir)?;
    let stat = ProcStat::read(&Path::new("/proc").join(active.pid.to_string()))?;
    (!matches!(stat.state, b'Z' | b'X' | b'x') && stat.start_ticks == active.start_ticks)
        .then_some(active.kind)
}

fn regular_file_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|file| file.is_file())
}

fn error(status: u16, message: &str) -> Response {
    response(status, &json!({"ok":false,"message":message}))
}

fn response(status: u16, body: &Value) -> Response {
    json_response(status, body).header("Cache-Control", "no-store")
}

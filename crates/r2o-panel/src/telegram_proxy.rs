use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use r2o_core::telegram_cf::{PROXY_CHECK_REQUEST, ProxyDomainMode, normalize_proxy_domain};
use serde_json::{Value, json};

use super::{
    ActionError, CONTROL_TIMEOUT, Config, Request, Response, TELEGRAM_BODY_MAX, WORKER_CONFIG_MAX,
    config_key_bytes, handle_request_at, json_error, json_response, r2o_write_config_atomically,
    read_regular_file, read_regular_file_with_metadata, read_telegram_socket, same_origin,
    start_action_command_with_setup, strip_config_quotes, text_response,
};

pub(super) const SETTINGS_PATH: &str = "/api/telegram/cf-proxy";
pub(super) const CHECK_PATH: &str = "/api/telegram/cf-proxy/check";
pub(super) const APPLY_SETTINGS_ACTION: &str = "telegram-cf-proxy-apply";
const MODE_KEY: &[u8] = b"TG_CF_PROXY_MODE";
const DOMAINS_KEY: &[u8] = b"TG_CF_DOMAIN";
const LEGACY_KEY: &[u8] = b"TG_DEFAULT_DOMAINS";

pub(super) struct Settings {
    mode: ProxyDomainMode,
    domains: Vec<String>,
}

impl Settings {
    pub(super) fn read(raw: &[u8]) -> Result<Self, ()> {
        let mut mode = None;
        // Штатный сервис включает публичный пул, если прежний флаг не задан.
        let mut legacy_public = true;
        let mut domains = Vec::new();
        for line in raw.split(|byte| *byte == b'\n') {
            let Some(key @ (MODE_KEY | DOMAINS_KEY | LEGACY_KEY)) = config_key_bytes(line) else {
                continue;
            };
            let offset = line.iter().position(|byte| *byte == b'=').ok_or(())?;
            let value =
                strip_config_quotes(std::str::from_utf8(&line[offset + 1..]).map_err(|_| ())?)?;
            match key {
                MODE_KEY => mode = Some(value.parse().map_err(|_| ())?),
                DOMAINS_KEY => domains = dedup(value.split(',').filter_map(normalize_proxy_domain)),
                _ => {
                    legacy_public = matches!(
                        value.to_ascii_lowercase().as_str(),
                        "true" | "1" | "on" | "yes"
                    )
                }
            }
        }
        Ok(Self {
            mode: mode.unwrap_or_else(|| ProxyDomainMode::from_legacy(legacy_public)),
            domains,
        })
    }

    fn from_json(body: &Value) -> Result<Self, ()> {
        let mode = body["mode"].as_str().ok_or(())?.parse().map_err(|_| ())?;
        let domains = body["domains"]
            .as_array()
            .ok_or(())?
            .iter()
            .map(|value| value.as_str().and_then(normalize_proxy_domain).ok_or(()))
            .collect::<Result<Vec<_>, _>>()?;
        let domains = dedup(domains);
        // Панель поддерживает строки конфигурации короче 2047 байт.
        if DOMAINS_KEY.len() + 1 + domains.join(",").len() >= 2047 {
            return Err(());
        }
        Ok(Self { mode, domains })
    }

    pub(super) fn json(&self) -> Value {
        json!({"mode": self.mode.as_str(), "domains": self.domains})
    }

    fn save(&self, path: &Path) -> std::io::Result<()> {
        let (source, metadata) = read_regular_file_with_metadata(path, WORKER_CONFIG_MAX)?;
        if source.contains(&0) {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let mut output = Vec::with_capacity(source.len());
        for line in source.split_inclusive(|byte| *byte == b'\n') {
            if !matches!(config_key_bytes(line), Some(MODE_KEY | DOMAINS_KEY)) {
                output.extend_from_slice(line);
            }
        }
        if !output.is_empty() && !output.ends_with(b"\n") {
            output.push(b'\n');
        }
        output.extend_from_slice(
            format!(
                "TG_CF_PROXY_MODE={}\nTG_CF_DOMAIN={}\n",
                self.mode.as_str(),
                self.domains.join(","),
            )
            .as_bytes(),
        );
        r2o_write_config_atomically(path, &output, Some(&metadata), "cf-proxy")
    }
}

fn dedup(domains: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut result = Vec::new();
    for domain in domains {
        if !result.contains(&domain) {
            result.push(domain);
        }
    }
    result
}

pub(super) fn handle(config: &Config, request: &Request<'_>) -> Response {
    if request.method == "GET" && request.path == SETTINGS_PATH {
        return match read_regular_file(&config.config_path, WORKER_CONFIG_MAX)
            .map_err(|_| ())
            .and_then(|raw| Settings::read(&raw))
        {
            Ok(settings) => json_response(200, &settings.json()),
            Err(_) => json_error(500, "Не удалось прочитать настройки CF Proxy"),
        };
    }
    if request.method != "POST" {
        return text_response(405, "method not allowed\n");
    }
    if !config.control_enabled || !same_origin(request) {
        return json_error(403, "Действие доступно только с этой панели");
    }
    if !request.header("Content-Type").is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return json_error(415, "Ожидается JSON");
    }
    if request.header("Transfer-Encoding").is_some()
        || request.body.is_empty()
        || request.body.len() > TELEGRAM_BODY_MAX
        || request
            .header("Content-Length")
            .and_then(|n| n.parse::<usize>().ok())
            != Some(request.body.len())
    {
        return json_error(400, "Некорректный запрос CF Proxy");
    }
    let Ok(body) = serde_json::from_slice::<Value>(request.body) else {
        return json_error(400, "Некорректный JSON");
    };
    if request.path == CHECK_PATH {
        return check(config, &body);
    }
    let Ok(settings) = Settings::from_json(&body) else {
        return json_error(
            400,
            "Проверьте режим и домены. Введите имена без схемы, порта и пути.",
        );
    };
    let mut command = Command::new(&config.service_path);
    command.arg(APPLY_SETTINGS_ACTION);
    match start_action_command_with_setup(
        config,
        command,
        CONTROL_TIMEOUT,
        || {
            settings
                .save(&config.config_path)
                .map_err(|_| ActionError::ConfigWrite)?;
            if config.service_path.as_os_str().is_empty() {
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
        Err(ActionError::ConfigWrite) => json_error(500, "Не удалось сохранить настройки CF Proxy"),
    }
}

fn check(config: &Config, body: &Value) -> Response {
    let Some(domain) = body["domain"].as_str().and_then(normalize_proxy_domain) else {
        return json_error(400, "Выберите корректный домен CF Proxy");
    };
    if config
        .action
        .lock()
        .is_ok_and(|action| *action == "running")
    {
        return json_error(409, "Дождитесь применения настроек");
    }
    let request = format!("{PROXY_CHECK_REQUEST}{domain}\n");
    match read_telegram_socket(
        &config.telegram_stats_path,
        request.as_bytes(),
        Duration::from_secs(10),
        8 * 1024,
    ) {
        Some(report)
            if report["domain"] == domain
                && report["route"]["transport"] == "cf-proxy"
                && report["route"]["state"].is_string() =>
        {
            json_response(200, &report)
        }
        Some(report) if report["error"] == "diagnostics busy" => {
            json_error(409, "Проверка Telegram уже выполняется")
        }
        _ => json_error(503, "Локальный прокси не вернул результат проверки домена"),
    }
}

struct RunningCheck(std::sync::Arc<AtomicBool>);

impl Drop for RunningCheck {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(super) fn serve_check(
    stream: &mut TcpStream,
    config: &Config,
    raw: Vec<u8>,
) -> std::io::Result<()> {
    if config
        .telegram_proxy_check_running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return json_error(409, "Проверка CF Proxy уже выполняется").send(stream);
    }
    let guard = RunningCheck(config.telegram_proxy_check_running.clone());
    let mut stream = stream.try_clone()?;
    let config = config.clone();
    // Проверка сети выполняется по запросу и не блокирует HTTP-цикл панели.
    std::thread::Builder::new()
        .name("cf-proxy-check".into())
        .spawn(move || {
            let _guard = guard;
            let _ = handle_request_at(&config, &raw, Some(&stream)).send(&mut stream);
        })?;
    Ok(())
}

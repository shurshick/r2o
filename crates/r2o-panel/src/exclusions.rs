use super::*;
use r2o_core::cidr::{Cidrs, USER_FILE, endpoint_ip};

pub(super) const PATH: &str = "/api/exclusions";
pub(super) const MAX_REQUEST: usize = 2 * r2o_core::cidr::MAX_BYTES + 1024;

pub(super) fn handle(config: &Config, request: &Request<'_>) -> Response {
    if !matches!(request.method, "GET" | "POST") {
        return text_response(405, "method not allowed\n");
    }
    if request.method == "POST" && (!config.control_enabled || !same_origin(request)) {
        return json_error(403, "Изменять исключения можно только с этой панели");
    }
    let Ok(previous) = Cidrs::read_text(&config.state_dir) else {
        return json_error(500, "Не удалось прочитать список исключений");
    };
    if request.method == "GET" {
        return json_response(200, &json!({"list":previous}));
    }
    if request.header("Transfer-Encoding").is_some()
        || request
            .unique_header("Content-Length")
            .and_then(|v| v.parse::<usize>().ok())
            != Some(request.body.len())
        || request.body.len() > MAX_REQUEST
        || !request.unique_header("Content-Type").is_some_and(|s| {
            s.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return json_error(400, "Ожидается список исключений в формате JSON");
    }
    let Ok(edit) = serde_json::from_slice::<Value>(request.body) else {
        return json_error(400, "Не удалось прочитать изменения");
    };
    let next = match (edit.get("endpoint"), edit.get("domain"), edit.get("list")) {
        (Some(_), None, None) | (None, Some(_), None) => {
            let Ok(nets) = Cidrs::user(&previous) else {
                return json_error(409, "Сначала исправьте ошибки в списке исключений");
            };
            let add = if let Some(ep) = edit.get("endpoint") {
                let Some(ip) = ep.as_str().and_then(endpoint_ip) else {
                    return json_error(400, "У привязки нет IP-адреса");
                };
                (!nets.contains(ip)).then(|| ip.to_string())
            } else {
                let Some(name) = edit["domain"].as_str().and_then(r2o_core::cidr::domain) else {
                    return json_error(400, "Некорректное доменное имя");
                };
                (!nets.domains.contains(name)).then(|| name.to_ascii_lowercase())
            };
            let mut list = previous.clone();
            if let Some(item) = add {
                if !list.is_empty() && !list.ends_with('\n') {
                    list.push('\n');
                }
                list.push_str(&item);
                list.push('\n');
            }
            list
        }
        (None, None, Some(Value::String(list))) => {
            if edit["previous"].as_str() != Some(&previous) {
                return json_error(
                    409,
                    "Список уже изменён. Скопируйте свои правки и перечитайте список.",
                );
            }
            list.clone()
        }
        _ => return json_error(400, "Укажите IP, домен или список исключений"),
    };
    let stored = match Cidrs::for_storage(&next) {
        Ok(text) => text,
        Err(e) => return json_error(400, &e.to_string()),
    };
    if let Some(preview) = edit.get("preview") {
        if preview != true || !edit["list"].is_string() {
            return json_error(400, "Для проверки нужен список исключений");
        }
        // Только проверка. Импорт до подтверждения не записывает файл и не запускает службу.
        return json_response(200, &json!({"valid":true}));
    }
    if !is_executable_file(&config.service_path) {
        return json_error(409, "Адаптер роутера недоступен");
    }
    let path = config.state_dir.join(USER_FILE);
    let mut command = Command::new(&config.service_path);
    command.arg("exclusions-apply");
    let result = start_action_command_with_setup(
        config,
        command,
        CONTROL_TIMEOUT,
        || {
            if manager_update_busy(&config.manager_root)?
                || Cidrs::read_text(&config.state_dir).map_err(|_| ActionError::ConfigWrite)?
                    != previous
            {
                return Err(ActionError::Busy);
            }
            if next != previous {
                let metadata = fs::symlink_metadata(&path).ok();
                r2o_write_config_atomically(
                    &path,
                    stored.as_bytes(),
                    metadata.as_ref(),
                    "exclusions",
                )
                .map_err(|_| ActionError::ConfigWrite)?;
            }
            Ok(())
        },
        || {},
    );
    match result {
        Ok(()) => json_response(
            202,
            &json!({"ok":true,"list":next,"message":"Список сохранён. Применяем исключения…"}),
        ),
        Err(ActionError::Busy) => json_error(
            409,
            "Выполняется другая команда или список изменился. Перечитайте список.",
        ),
        Err(ActionError::ConfigWrite) => json_error(500, "Не удалось записать список исключений"),
        Err(ActionError::Start) => json_error(500, "Не удалось запустить применение исключений"),
    }
}

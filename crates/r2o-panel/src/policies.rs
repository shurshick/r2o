use super::*;

pub(super) const PATH: &str = "/api/panel/policies";

pub(super) fn handle(config: &Config, req: &Request<'_>, stream: Option<&TcpStream>) -> Response {
    if !cfg!(feature = "keenetic") || !config.keenetic {
        return text_response(404, "not found\n");
    }
    if !config.control_enabled || !warp::panel_host(config, req, stream) || req.query_present {
        return json_error(403, "Откройте настройки по адресу панели");
    }
    let mut list = Command::new(&config.service_path);
    list.arg("policies");
    let edit = match req.method {
        "GET" => None,
        "POST" if same_origin(req) => {
            let Some(input) = remote_access::json_input(req) else {
                return json_error(400, "Некорректный выбор политик");
            };
            let (Some(mode), Some(ids)) = (
                input.get("mode").and_then(Value::as_str),
                input.get("ids").and_then(Value::as_str),
            ) else {
                return json_error(400, "Укажите режим и политики");
            };
            if !matches!(mode, "include" | "exclude" | "all")
                || ids.len() > 1900
                || (mode == "all") != ids.is_empty()
                || !ids
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-,@".contains(&b))
            {
                return json_error(400, "Проверьте режим и идентификаторы");
            }
            list.args([mode, ids]);
            let mode = if mode == "all" { "" } else { mode };
            Some(format!(
                "KEENETIC_POLICY_MODE={mode}\nKEENETIC_POLICY={ids}\n"
            ))
        }
        "POST" => return json_error(403, "Изменять настройки можно только с этой панели"),
        _ => return text_response(405, "method not allowed\n"),
    };
    // Only the platform adapter knows which IDs belong to this router.
    let Ok(result) = list.output() else {
        return json_error(503, "Адаптер Keenetic недоступен");
    };
    if !result.status.success() || result.stdout.len() > 65536 {
        return json_error(
            409,
            "Обновите список политик и проверьте подключение к KeeneticOS",
        );
    }
    let Ok(snapshot) = serde_json::from_slice::<Value>(&result.stdout) else {
        return json_error(503, "Не удалось получить политики KeeneticOS");
    };
    let Some(edit) = edit else {
        return json_response(200, &snapshot);
    };
    let mut command = Command::new(&config.service_path);
    command.arg("policies-apply");
    match start_action_command_with_setup(
        config,
        command,
        CONTROL_TIMEOUT,
        || {
            if manager_update_busy(&config.manager_root)? {
                return Err(ActionError::Busy);
            }
            let (raw, meta) =
                read_regular_file_with_metadata(&config.config_path, WORKER_CONFIG_MAX)
                    .map_err(|_| ActionError::ConfigWrite)?;
            let mut output = Vec::with_capacity(raw.len() + edit.len() + 1);
            for line in raw.split_inclusive(|b| *b == b'\n') {
                if !matches!(
                    config_key_bytes(line),
                    Some(b"KEENETIC_POLICY" | b"KEENETIC_POLICY_MODE")
                ) {
                    output.extend_from_slice(line);
                }
            }
            if !output.is_empty() && !output.ends_with(b"\n") {
                output.push(b'\n');
            }
            output.extend_from_slice(edit.as_bytes());
            if output.len() > WORKER_CONFIG_MAX {
                return Err(ActionError::ConfigWrite);
            }
            r2o_write_config_atomically(&config.config_path, &output, Some(&meta), "policies")
                .map_err(|_| ActionError::ConfigWrite)
        },
        || {},
    ) {
        Ok(()) => json_response(202, &snapshot),
        Err(ActionError::Busy) => json_error(409, "Дождитесь завершения текущей команды"),
        Err(_) => json_error(500, "Не удалось применить политики"),
    }
}

use crate as r2o_panel;
use r2o_core::control::PROTOCOL_VERSION;
use r2o_panel::server::{Config, parse_config, serve};
use std::error::Error;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const RELEASE: &str = match option_env!("R2O_RELEASE_ID") {
    Some(value) => value,
    None => "dev",
};
const RELEASE_TITLE: &str = match option_env!("R2O_RELEASE_TITLE") {
    Some(value) => value,
    None => RELEASE,
};
const COMMIT: &str = match option_env!("R2O_COMMIT") {
    Some(value) => value,
    None => "",
};
const BUILT: &str = match option_env!("R2O_BUILT") {
    Some(value) => value,
    None => "",
};

fn build_config() -> Config {
    let mut config = Config::default();
    config.version = RELEASE_TITLE.to_owned();
    config.commit = COMMIT.to_owned();
    config.built = BUILT.to_owned();
    if let Some(platform) = std::env::var_os("R2O_PANEL_PLATFORM") {
        config.keenetic = cfg!(feature = "keenetic") && platform == "keenetic";
        config.openwrt = platform == "openwrt";
    }
    config
}

pub fn run_cli() {
    if let Err(error) = run() {
        eprintln!("r2o-panel: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        usage();
        return Ok(());
    }
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!(
            "r2o-panel release={RELEASE} wire={PROTOCOL_VERSION} features=telegram-control update-control"
        );
        return Ok(());
    }
    if args.len() == 1 && args[0] == "--release-id" {
        println!("{RELEASE}");
        return Ok(());
    }
    if args.len() == 1 && args[0] == "--self-check" {
        let valid = split_listen("127.0.0.1:8090").is_ok()
            && split_listen("[::1]:8090").is_ok()
            && split_listen("127.0.0.1:65536").is_err();
        if !valid {
            return Err("panel self-check failed".into());
        }
        println!("r2o-panel self-check=ok release={RELEASE} wire={PROTOCOL_VERSION}");
        return Ok(());
    }
    if let Some(cmd @ ("check" | "recover" | "on" | "off")) = args
        .first()
        .and_then(|arg| arg.to_str())
        .and_then(|arg| arg.strip_prefix("access-"))
    {
        use r2o_panel::server::AccessChange;
        use std::io::{self, IsTerminal};
        let mut config = Config::default();
        match &args[1..] {
            [] => {}
            [option, root] if option == "--manager-root" => config.manager_root = root.into(),
            _ => return Err("ожидается только --manager-root DIR".into()),
        }
        if cmd == "check" {
            return Ok(r2o_panel::server::access_status(&config)?);
        }
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal()
        {
            return Err("нужен интерактивный терминал".into());
        }
        let off = cmd == "off";
        if off {
            eprintln!("Выключить полный доступ? Удалённый обзор может остаться.");
        } else {
            eprintln!("ВНИМАНИЕ! Полный доступ из любых сетей заменит ключ и список VPN.");
        }
        eprintln!("Для подтверждения введите ПОДТВЕРЖДАЮ");
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if answer.trim() != "ПОДТВЕРЖДАЮ" {
            return Err("отменено".into());
        }
        let change = if off {
            AccessChange::Off
        } else if cmd == "recover" {
            AccessChange::Key
        } else {
            eprintln!(
                "Без ключа любой, кто откроет панель, сможет управлять R2O.\nНужен ключ R2O? [Да/нет]"
            );
            answer.clear();
            if io::stdin().read_line(&mut answer)? == 0 {
                return Err("отменено".into());
            }
            match answer.trim() {
                "" | "да" | "Да" | "ДА" | "y" => AccessChange::Key,
                "нет" | "Нет" | "НЕТ" | "n" => AccessChange::WithoutKey,
                _ => return Err("отменено".into()),
            }
        };
        if let Some(key) = r2o_panel::server::change_access(&config, change)? {
            println!("Новый ключ R2O — {key}");
        } else {
            r2o_panel::server::access_status(&config)?;
        }
        return Ok(());
    }
    if args.first().is_none_or(|arg| arg != "serve") {
        usage();
        return Err("используйте `r2o-panel serve`".into());
    }

    let mut config = build_config();
    let mut log_path = None;
    let mut cli_overrides = Vec::new();
    let mut explicit_live = false;
    let mut explicit_telegram_status = false;
    let mut explicit_telegram_stats = false;
    let mut i = 1;
    while i < args.len() {
        let option = args[i].to_str().ok_or("имя аргумента должно быть UTF-8")?;
        i += 1;
        if i >= args.len() {
            return Err(format!("для {option} требуется значение").into());
        }
        let value = args[i]
            .to_str()
            .ok_or("значение аргумента должно быть UTF-8")?;
        i += 1;
        let path = match option {
            "--config" => &mut config.config_path,
            "--live" => {
                explicit_live = true;
                &mut config.live_path
            }
            "--live-extra" => {
                config.live_extra_paths.push(PathBuf::from(value));
                continue;
            }
            "--assets" => &mut config.asset_dir,
            "--health-file" => &mut config.health_path,
            "--listen" => {
                config.panel_listen = value.into();
                cli_overrides.push("listen");
                continue;
            }
            "--mode" => {
                config.mode = value.into();
                cli_overrides.push("mode");
                continue;
            }
            "--state-dir" => {
                cli_overrides.push("state-dir");
                &mut config.state_dir
            }
            "--queue" => {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err("QUEUE_NUM должен содержать цифры от 0 до 65535".into());
                }
                config.queue_num = value.parse()?;
                cli_overrides.push("queue");
                continue;
            }
            "--service" => &mut config.service_path,
            "--manager" => &mut config.manager_path,
            "--manager-root" => &mut config.manager_root,
            "--engine-pid" => &mut config.engine_pid_path,
            "--engine-pid-fallback" => config.engine_pid_fallback.get_or_insert_default(),
            "--controller-pid" => &mut config.controller_pid_path,
            "--controller-pid-fallback" => config.controller_pid_fallback.get_or_insert_default(),
            "--telegram-pid" => &mut config.telegram_pid_path,
            "--telegram-status" => {
                explicit_telegram_status = true;
                &mut config.telegram_status_path
            }
            "--telegram-stats" => {
                explicit_telegram_stats = true;
                &mut config.telegram_stats_path
            }
            "--log" => log_path.get_or_insert_default(),
            _ => return Err(format!("неизвестный параметр: {option}").into()),
        };
        *path = PathBuf::from(value);
    }
    let config_path = config.config_path.clone();
    parse_config(&config_path, &mut config, &cli_overrides)?;
    if !explicit_live {
        config.live_path = config.state_dir.join("live.json");
    }
    config.update_state_path = config.manager_root.join("state/update.json");
    if !explicit_telegram_status {
        config.telegram_status_path = config.state_dir.join("telegram.status");
    }
    if !explicit_telegram_stats {
        config.telegram_stats_path = config.state_dir.join("telegram.stats.sock");
    }
    if !matches!(config.mode.as_str(), "off" | "observe" | "apply") {
        return Err(format!("недопустимый MODE: {}", config.mode).into());
    }
    if config.panel_listen.is_empty() {
        eprintln!("PANEL_LISTEN пуст — панель выключена");
        return Ok(());
    }
    let (listen_host, listen_port) = split_listen(&config.panel_listen)?;
    if let Some(path) = log_path {
        redirect_logs(&path)?;
    }
    let listener = TcpListener::bind((listen_host, listen_port))?;
    eprintln!("внимание: по умолчанию панель в доверенной локальной сети доступна без пароля");
    config.started_epoch = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    config.control_enabled = true;
    println!(
        "r2o-panel {}\nhttp://{}/",
        config.version, config.panel_listen
    );
    serve(listener, config)?;
    Ok(())
}

fn split_listen(listen: &str) -> Result<(&str, u16), Box<dyn Error>> {
    let (host, port) = if let Some(rest) = listen.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or("неверный PANEL_LISTEN")?;
        let port = suffix.strip_prefix(':').ok_or("неверный PANEL_LISTEN")?;
        (host, port)
    } else {
        listen.rsplit_once(':').ok_or("неверный PANEL_LISTEN")?
    };
    if host.is_empty()
        || host.len() >= 256
        || port.is_empty()
        || port.len() >= 16
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || !matches!(port.parse::<u32>(), Ok(1..=65535))
    {
        return Err("неверный PANEL_LISTEN".into());
    }
    Ok((host, port.parse()?))
}

fn redirect_logs(path: &std::path::Path) -> std::io::Result<()> {
    use std::fs::OpenOptions;
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();
        if unsafe { libc::dup2(fd, libc::STDOUT_FILENO) } < 0
            || unsafe { libc::dup2(fd, libc::STDERR_FILENO) } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn usage() {
    println!(
        "r2o-panel --version | --release-id | --self-check | (access-check|access-recover|access-on|access-off) [--manager-root DIR] | serve [--config FILE] [--live FILE] [--live-extra FILE] [--assets DIR] [--listen HOST:PORT] [--state-dir DIR] [--mode MODE] [--queue N] [--service FILE] [--manager FILE] [--manager-root DIR] [--engine-pid FILE] [--engine-pid-fallback FILE] [--controller-pid FILE] [--controller-pid-fallback FILE] [--telegram-stats PATH] [--log FILE]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_config_uses_embedded_release_metadata() {
        let config = build_config();
        assert_eq!(config.version, RELEASE_TITLE);
        assert_eq!(config.commit, COMMIT);
        assert_eq!(config.built, BUILT);
    }
}

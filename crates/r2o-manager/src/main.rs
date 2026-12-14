use r2o_manager::{
    activate_bundle, active_component_path, cancel_router_update, check_update,
    compact_install_rollback, config::initialize_config, decode_public_key, finish_router_update,
    install_archive, link_active_applets, mark_bad_previous_release, read_install_architecture,
    recover_router_update, rollback, run_router_update, set_auto_update, verify_release_archive,
};
use r2o_manager::{run_update_schedule, watch_router_update};
use serde_json::json;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

const MANIFEST_MAX: u64 = 64 * 1024;
const SIGNATURE_MAX: u64 = 64;
const KEY_MAX: u64 = 4096;

pub fn main() {
    r2o_core::memory_diagnostics::retain_build_identity();
    if let Err(error) = run() {
        eprintln!("r2o-manager: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().ok_or_else(usage_error)?;
    if command == "--help" || command == "-h" {
        usage();
        return Ok(());
    }
    if command == "--version" || command == "-V" {
        println!("r2o-manager {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    match command.to_str() {
        Some("verify-release") => verify_release_command(args),
        Some("install-archive") => install_archive_command(args),
        Some("update-watch") => {
            let root = PathBuf::from(args.next().ok_or_else(usage_error)?);
            let service = PathBuf::from(args.next().ok_or_else(usage_error)?);
            if args.next().is_some() {
                return Err(usage_error());
            }
            watch_router_update(&root, &service).map_err(Into::into)
        }
        Some("update-schedule") => schedule_command(args),
        Some("update-check") => update_command(args, false, false, false),
        Some("update-install") => update_command(args, true, false, false),
        Some("update-install-auto") => update_command(args, true, true, false),
        Some("update-rollback") => update_command(args, true, false, true),
        Some("update-recover") => recover_router_update(&root_only(args)?).map_err(Into::into),
        Some("compact-rollback") => compact_install_rollback(&root_only(args)?).map_err(Into::into),
        Some("link-active-applets") => link_active_applets(&root_only(args)?).map_err(Into::into),
        Some("update-cancel") => cancel_router_update(&root_only(args)?).map_err(Into::into),
        Some("update-ping-panel") => ping_panel(args),
        Some("update-runtime-ok") => finish_command(args, true),
        Some("update-runtime-error") => finish_command(args, false),
        Some("update-auto") => update_auto_command(args),
        Some("update-mark-bad-previous") => update_mark_bad_previous_command(args),
        Some("exec") => exec_command(args),
        Some("install-local") => install_local_command(args),
        Some("config-init") => config_init_command(args),
        Some("rollback") => rollback_command(args),
        Some("warp-status") => print_warp_status(r2o_manager::warp::status(&root_only(args)?)?),
        Some("warp-install") => print_warp_status(r2o_manager::warp::install(&root_only(args)?)?),
        Some("warp-install-local") => warp_install_command(args),
        Some("warp-rollback") => print_warp_status(r2o_manager::warp::rollback(&root_only(args)?)?),
        Some("warp-remove") => print_warp_status(r2o_manager::warp::remove(&root_only(args)?)?),
        _ => Err(usage_error()),
    }
}

fn print_warp_status(status: r2o_manager::warp::Status) -> Result<(), Box<dyn Error>> {
    println!("{}", serde_json::to_string(&status)?);
    Ok(())
}

fn warp_install_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let (mut root, mut manifest, mut signature, mut archive) = (None, None, None, None);
    while let Some(option) = args.next() {
        let path = PathBuf::from(args.next().ok_or_else(usage_error)?);
        match option.to_str() {
            Some("--root") => set_once(&mut root, path, "--root")?,
            Some("--manifest") => set_once(&mut manifest, path, "--manifest")?,
            Some("--signature") => set_once(&mut signature, path, "--signature")?,
            Some("--archive") => set_once(&mut archive, path, "--archive")?,
            _ => return Err(usage_error()),
        }
    }
    print_warp_status(r2o_manager::warp::install_local(
        &required(root, "--root")?,
        &required(manifest, "--manifest")?,
        &required(signature, "--signature")?,
        &required(archive, "--archive")?,
    )?)
}

fn exec_command(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    let mut component: Option<String> = None;
    let mut passthrough = Vec::new();
    while let Some(option) = args.next() {
        if option == "--" {
            passthrough.extend(args);
            break;
        }
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {}", option.to_string_lossy()))?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            Some("--component") => set_once(
                &mut component,
                value.into_string().map_err(|_| "component must be UTF-8")?,
                "--component",
            )?,
            _ => return Err(format!("unknown option: {}", option.to_string_lossy()).into()),
        }
    }
    let root = required(root, "--root")?;
    let component = component.ok_or("missing required option --component")?;
    let path = active_component_path(&root, &component)?;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = std::process::Command::new(path).args(passthrough).exec();
        Err(error.into())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, passthrough);
        Err("active component exec is supported only on Unix".into())
    }
}

fn update_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
    install: bool,
    automatic: bool,
    previous: bool,
) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    let mut adapter = None;
    let mut release = None;
    let mut source = None;
    let mut architecture: Option<String> = None;
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {}", option.to_string_lossy()))?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            Some("--service") if install => {
                set_once(&mut adapter, PathBuf::from(value), "--service")?
            }
            Some("--release") if install && !automatic && !previous => set_once(
                &mut release,
                value.into_string().map_err(|_| "неверный id выпуска")?,
                "--release",
            )?,
            Some("--source") if install && !automatic && !previous => set_once(
                &mut source,
                value.into_string().map_err(|_| "неверный источник")?,
                "--source",
            )?,
            Some("--architecture") => set_once(
                &mut architecture,
                value
                    .into_string()
                    .map_err(|_| "architecture must be UTF-8")?,
                "--architecture",
            )?,
            _ => return Err(format!("unknown option: {}", option.to_string_lossy()).into()),
        }
    }
    let root = required(root, "--root")?;
    let architecture = match architecture {
        Some(value) => value,
        None => read_install_architecture(&root)?
            .ok_or("missing --architecture and no active release records one")?,
    };
    let result = if install {
        let adapter = adapter.unwrap_or_else(|| PathBuf::from("/opt/etc/init.d/S99r2o"));
        run_router_update(
            &root,
            &adapter,
            &architecture,
            automatic,
            release.as_deref(),
            source.as_deref(),
            previous,
        )?
    } else {
        check_update(&root, &architecture)?
    };
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

fn schedule_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    let mut adapter = None;
    let mut enabled = None;
    while let Some(option) = args.next() {
        let value = args.next().ok_or_else(usage_error)?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            Some("--service") => set_once(&mut adapter, PathBuf::from(value), "--service")?,
            Some("--enabled") => {
                let enabled_value = match value.to_str() {
                    Some("0") => false,
                    Some("1") => true,
                    _ => return Err(usage_error()),
                };
                set_once(&mut enabled, enabled_value, "--enabled")?;
            }
            _ => return Err(usage_error()),
        }
    }
    run_update_schedule(
        &required(root, "--root")?,
        &required(adapter, "--service")?,
        enabled.unwrap_or(true),
    )?;
    Ok(())
}

fn root_only(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<PathBuf, Box<dyn Error>> {
    if args.next().as_deref().and_then(std::ffi::OsStr::to_str) != Some("--root") {
        return Err(usage_error());
    }
    let path = PathBuf::from(args.next().ok_or("не задан --root")?);
    if args.next().is_some() {
        return Err(usage_error());
    }
    Ok(path)
}

fn ping_panel(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<(), Box<dyn Error>> {
    use std::io::{BufReader, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    use std::time::Duration;
    let mut addr: SocketAddr = args
        .next()
        .ok_or("не задан адрес панели")?
        .into_string()
        .map_err(|_| "некорректный адрес панели")?
        .parse()?;
    if args.next().is_some() {
        return Err(usage_error());
    }
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }
    let timeout = Duration::from_secs(2);
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    write!(
        tcp,
        "GET /api/update HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    panel_probe_response(BufReader::new(tcp.take(1024)))
}

fn panel_probe_response(mut response: impl std::io::BufRead) -> Result<(), Box<dyn Error>> {
    let mut line = String::new();
    response.read_line(&mut line)?;
    match line.split_ascii_whitespace().nth(1) {
        Some("200") => return Ok(()),
        // Only a challenge issued by the protected R2O update endpoint is
        // healthy. A generic 401, a disabled network or a broken file isn't.
        Some("401") => loop {
            line.clear();
            if response.read_line(&mut line)? == 0 || line == "\r\n" {
                break;
            }
            if line == "X-R2O-Panel: login-required\r\n" {
                return Ok(());
            }
        },
        _ => {}
    }
    Err("HTTP API панели не готов".into())
}

#[test]
fn panel_probe_only_accepts_the_panel_challenge_in_headers() {
    let check = |reply: &str| panel_probe_response(reply.as_bytes()).is_ok();
    assert!(check("HTTP/1.1 200 OK\r\n\r\n"));
    let marker = "X-R2O-Panel: login-required\r\n";
    assert!(check(&format!("HTTP/1.1 401 Unauthorized\r\n{marker}\r\n")));
    assert!(!check("HTTP/1.1 401 Unauthorized\r\n\r\n"));
    assert!(!check(&format!(
        "HTTP/1.1 401 Unauthorized\r\n\r\n{marker}"
    )));
    assert!(!check(&format!("HTTP/1.1 403 Forbidden\r\n{marker}\r\n")));
}

fn update_auto_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    let mut enabled = None;
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {}", option.to_string_lossy()))?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            Some("--enabled") => {
                let text = value.into_string().map_err(|_| "enabled must be UTF-8")?;
                let parsed = match text.as_str() {
                    "1" | "true" => true,
                    "0" | "false" => false,
                    _ => return Err("--enabled must be 0, 1, false or true".into()),
                };
                set_once(&mut enabled, parsed, "--enabled")?;
            }
            _ => return Err(format!("unknown option: {}", option.to_string_lossy()).into()),
        }
    }
    let root = required(root, "--root")?;
    let enabled = enabled.ok_or("missing required option --enabled")?;
    let result = set_auto_update(&root, enabled)?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

fn finish_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
    healthy: bool,
) -> Result<(), Box<dyn Error>> {
    if args.next().as_deref().and_then(std::ffi::OsStr::to_str) != Some("--root") {
        return Err(usage_error());
    }
    let root = PathBuf::from(args.next().ok_or("missing --root directory")?);
    if args.next().is_some() {
        return Err(usage_error());
    }
    finish_router_update(&root, healthy)?;
    Ok(())
}

fn update_mark_bad_previous_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {}", option.to_string_lossy()))?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            _ => return Err(format!("unknown option: {}", option.to_string_lossy()).into()),
        }
    }
    let root = required(root, "--root")?;
    let result = mark_bad_previous_release(&root)?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

fn install_archive_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    let mut archive = None;
    let mut manifest = None;
    let mut signature = None;
    let mut key = None;
    let mut architecture: Option<String> = None;
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {}", option.to_string_lossy()))?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            Some("--archive") => set_once(&mut archive, PathBuf::from(value), "--archive")?,
            Some("--manifest") => set_once(&mut manifest, PathBuf::from(value), "--manifest")?,
            Some("--signature") => set_once(&mut signature, PathBuf::from(value), "--signature")?,
            Some("--public-key") => set_once(&mut key, PathBuf::from(value), "--public-key")?,
            Some("--architecture") => set_once(
                &mut architecture,
                value
                    .into_string()
                    .map_err(|_| "architecture must be UTF-8")?,
                "--architecture",
            )?,
            _ => return Err(format!("unknown option: {}", option.to_string_lossy()).into()),
        }
    }
    let root = required(root, "--root")?;
    let archive_path = required(archive, "--archive")?;
    let manifest_path = required(manifest, "--manifest")?;
    let signature_path = required(signature, "--signature")?;
    let key_path = required(key, "--public-key")?;
    let architecture = architecture.ok_or("missing required option --architecture")?;
    let manifest = read_bounded(&manifest_path, MANIFEST_MAX)?;
    let signature = read_bounded(&signature_path, SIGNATURE_MAX)?;
    let key_file = read_bounded(&key_path, KEY_MAX)?;
    let key = decode_public_key(&key_file)?;
    let slots = install_archive(
        &root,
        &archive_path,
        &manifest,
        &signature,
        &key,
        &architecture,
    )?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "installed": true,
            "current": slots.current,
            "previous": slots.previous,
            "architecture": architecture,
        }))?
    );
    Ok(())
}

fn verify_release_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let mut manifest = None;
    let mut signature = None;
    let mut key = None;
    let mut architecture: Option<String> = None;
    let mut archive = None;
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {}", option.to_string_lossy()))?;
        let value = PathBuf::from(value);
        match option.to_str() {
            Some("--manifest") => set_once(&mut manifest, value, "--manifest")?,
            Some("--signature") => set_once(&mut signature, value, "--signature")?,
            Some("--public-key") => set_once(&mut key, value, "--public-key")?,
            Some("--architecture") => {
                let value = value
                    .into_os_string()
                    .into_string()
                    .map_err(|_| "architecture must be UTF-8")?;
                set_once(&mut architecture, value, "--architecture")?;
            }
            Some("--archive") => set_once(&mut archive, value, "--archive")?,
            _ => return Err(format!("unknown option: {}", option.to_string_lossy()).into()),
        }
    }

    let manifest_path = required(manifest, "--manifest")?;
    let signature_path = required(signature, "--signature")?;
    let key_path = required(key, "--public-key")?;
    let architecture = architecture.ok_or("missing required option --architecture")?;
    let archive_path = required(archive, "--archive")?;

    let manifest = read_bounded(&manifest_path, MANIFEST_MAX)?;
    let signature = read_bounded(&signature_path, SIGNATURE_MAX)?;
    let key_file = read_bounded(&key_path, KEY_MAX)?;
    let key = decode_public_key(&key_file)?;
    let mut archive = File::open(archive_path)?;
    let (manifest, sha256) =
        verify_release_archive(&manifest, &signature, &key, &architecture, &mut archive)?;

    println!(
        "{}",
        serde_json::to_string(&json!({
            "verified": true,
            "release_id": manifest.release_id,
            "version": manifest.version,
            "architecture": architecture,
            "sha256": sha256,
        }))?
    );
    Ok(())
}

fn install_local_command(
    args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    let mut bundle = None;
    let mut release_id: Option<String> = None;
    let mut architecture: Option<String> = None;
    let mut args = args;
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {}", option.to_string_lossy()))?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            Some("--bundle") => set_once(&mut bundle, PathBuf::from(value), "--bundle")?,
            Some("--release-id") => set_once(
                &mut release_id,
                value
                    .into_string()
                    .map_err(|_| "release ID must be UTF-8")?,
                "--release-id",
            )?,
            Some("--architecture") => set_once(
                &mut architecture,
                value
                    .into_string()
                    .map_err(|_| "architecture must be UTF-8")?,
                "--architecture",
            )?,
            _ => return Err(format!("unknown option: {}", option.to_string_lossy()).into()),
        }
    }
    let root = required(root, "--root")?;
    let bundle = required(bundle, "--bundle")?;
    let release_id = release_id.ok_or("missing required option --release-id")?;
    let architecture = architecture.ok_or("missing required option --architecture")?;
    let slots = activate_bundle(&root, &bundle, &release_id, &architecture)?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "activated": true,
            "current": slots.current,
            "previous": slots.previous,
            "architecture": architecture,
        }))?
    );
    Ok(())
}

fn config_init_command(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    let mut defaults = None;
    let mut donor_config = None;
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("для {} не задан путь", option.to_string_lossy()))?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            Some("--defaults") => set_once(&mut defaults, PathBuf::from(value), "--defaults")?,
            Some("--donor-config") => {
                set_once(&mut donor_config, PathBuf::from(value), "--donor-config")?
            }
            _ => return Err(format!("неизвестный параметр: {}", option.to_string_lossy()).into()),
        }
    }
    let root = required(root, "--root")?;
    let defaults = required(defaults, "--defaults")?;
    let result = initialize_config(&root, &defaults, donor_config.as_deref())?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

fn rollback_command(args: impl Iterator<Item = std::ffi::OsString>) -> Result<(), Box<dyn Error>> {
    let mut root = None;
    let mut args = args;
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {}", option.to_string_lossy()))?;
        match option.to_str() {
            Some("--root") => set_once(&mut root, PathBuf::from(value), "--root")?,
            _ => return Err(format!("unknown option: {}", option.to_string_lossy()).into()),
        }
    }
    let root = required(root, "--root")?;
    let slots = rollback(&root)?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "rolled_back": true,
            "current": slots.current,
            "previous": slots.previous,
        }))?
    );
    Ok(())
}

fn set_once<T>(slot: &mut Option<T>, value: T, option: &str) -> Result<(), Box<dyn Error>> {
    if slot.replace(value).is_some() {
        return Err(format!("параметр {option} можно указать только один раз").into());
    }
    Ok(())
}

fn required(value: Option<PathBuf>, option: &str) -> Result<PathBuf, Box<dyn Error>> {
    value.ok_or_else(|| format!("не задан обязательный параметр {option}").into())
}

fn read_bounded(path: &std::path::Path, max: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    if size > max {
        return Err(format!("{} exceeds the {} byte limit", path.display(), max).into());
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size)?);
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(format!("{} exceeds the {} byte limit", path.display(), max).into());
    }
    Ok(bytes)
}

fn usage_error() -> Box<dyn Error> {
    "неверная команда; запустите `r2o-manager --help`".into()
}

fn usage() {
    println!("r2o-manager {} |", env!("CARGO_PKG_VERSION"));
    println!(
        "  verify-release --manifest FILE --signature FILE --public-key FILE --architecture ARCH --archive FILE"
    );
    println!(
        "  install-archive --root DIR --archive FILE --manifest FILE --signature FILE --public-key FILE --architecture ARCH"
    );
    println!("  update-check --root DIR [--architecture ARCH]");
    println!("  update-install --root DIR [--service PATH] [--release TAG] [--source SOURCE]");
    println!("  update-rollback --root DIR [--service PATH]");
    println!("  update-recover --root DIR");
    println!("  compact-rollback --root DIR");
    println!("  update-cancel --root DIR");
    println!("  update-install-auto --root DIR [--architecture ARCH]");
    println!("  update-mark-bad-previous --root DIR");
    println!("  update-auto --root DIR --enabled 0|1");
    println!("  exec --root DIR --component NAME [-- ARGS...]");
    println!("  link-active-applets --root DIR");
    println!("  install-local --root DIR --bundle DIR --release-id ID --architecture ARCH");
    println!("  config-init --root КАТАЛОГ --defaults ФАЙЛ [--donor-config ФАЙЛ]");
    println!("  rollback --root DIR");
    println!("  warp-status|warp-install|warp-rollback|warp-remove --root DIR");
    println!("  warp-install-local --root DIR --manifest FILE --signature FILE --archive FILE");
}

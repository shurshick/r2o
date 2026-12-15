use r2o_panel::server::{Config, handle_request, parse_config};
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "r2o-panel-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(config: &Config, raw: &str) -> (u16, String, String) {
    let response = handle_request(config, raw.as_bytes());
    (
        response.status,
        response.content_type,
        String::from_utf8(response.body.into_owned()).unwrap(),
    )
}

#[test]
fn warp_status_reveals_installation_and_public_results_without_account_data() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.manager_root = temp.0.clone();
    config.health_path = temp.file("run/panel.health");
    config.control_enabled = true;
    let raw = "GET /api/warp HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n\r\n";

    let (status, _, body) = request(&config, raw);
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["installed"],
        false
    );

    fs::create_dir_all(temp.file("modules/warp/current")).unwrap();
    fs::create_dir_all(temp.file("state/warp")).unwrap();
    fs::create_dir_all(temp.file("run/warp")).unwrap();
    let executable = temp.file("modules/warp/current/r2o-warp");
    fs::write(&executable, []).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(
        temp.file("modules/warp/current/release.json"),
        br#"{"release_id":"r2o-warp-fixture","version":"0.1"}"#,
    )
    .unwrap();
    fs::write(
        temp.file("state/warp/account.json"),
        br#"{"secret":"never-in-response","token":"never-in-response"}"#,
    )
    .unwrap();
    fs::write(
        temp.file("run/warp/scan.json"),
        br#"{"phase":"complete","done":1,"private_key":"never-in-response","rows":[{"outcome":"confirmed","token":"never-in-response","endpoint":{"address":"162.159.192.2:2408","secret":"never-in-response"}}]}"#,
    )
    .unwrap();
    fs::write(
        temp.file("state/warp/operation.json"),
        br#"{"kind":"connect","pid":4294967295,"start_ticks":1}"#,
    )
    .unwrap();
    fs::write(
        temp.file("run/warp/tunnel.json"),
        br#"{"phase":"ready","endpoint":"stale-state"}"#,
    )
    .unwrap();
    let response = handle_request(&config, raw.as_bytes());
    assert!(
        response
            .headers
            .iter()
            .any(|(key, value)| key == "Cache-Control" && value == "no-store")
    );
    let body = String::from_utf8(response.body.into_owned()).unwrap();
    assert!(!body.contains("never-in-response"));
    assert!(!body.contains("stale-state"));
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["installed"], true);
    assert_eq!(json["wireguard_account"], true);
    assert_eq!(json["release"], "r2o-warp-fixture");
    assert_eq!(
        json["scan"]["rows"][0]["endpoint"]["address"],
        "162.159.192.2:2408"
    );

    let (_, _, summary) = request(
        &config,
        "GET /api/warp?summary HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n\r\n",
    );
    assert!(
        serde_json::from_str::<Value>(&summary)
            .unwrap()
            .get("scan")
            .is_none()
    );
}

#[test]
fn warp_ui_assets_require_active_package_version_and_panel_host() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.manager_root = temp.0.clone();
    let raw = "GET /assets/warp/warp-new/warp.js HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n\r\n";
    assert_eq!(request(&config, raw).0, 404);

    fs::create_dir_all(temp.file("modules/warp/current")).unwrap();
    let executable = temp.file("modules/warp/current/r2o-warp");
    fs::write(&executable, []).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(
        temp.file("modules/warp/current/release.json"),
        br#"{"release_id":"warp-new"}"#,
    )
    .unwrap();
    let script_path = temp.file("modules/warp/current/warp.js");
    fs::write(&script_path, "export class WarpPanel {}").unwrap();
    let (status, content_type, body) = request(&config, raw);
    assert_eq!(status, 200);
    assert_eq!(content_type, "application/javascript; charset=utf-8");
    assert_eq!(body, "export class WarpPanel {}");
    fs::write(temp.file("modules/warp/current/warp-flags.webp"), b"image").unwrap();
    let (status, content_type, _) = request(&config, &raw.replace("warp.js", "warp-flags.webp"));
    assert_eq!((status, content_type.as_str()), (200, "image/webp"));
    assert_eq!(
        request(&config, &raw.replace("warp-new", "warp-old")).0,
        404
    );
    assert_eq!(
        request(&config, &raw.replace("warp.js", "release.json")).0,
        404
    );
    assert_eq!(
        request(
            &config,
            &raw.replace("warp.js", "../../state/warp/account.json")
        )
        .0,
        404
    );
    assert_eq!(
        request(&config, &raw.replace("127.0.0.1:8090", "evil.test")).0,
        403
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(request(&config, raw).0, 404);
        fs::remove_file(&script_path).unwrap();
        symlink("release.json", &script_path).unwrap();
        assert_eq!(request(&config, raw).0, 404);
    }
    fs::remove_file(&executable).unwrap();
    assert_eq!(request(&config, raw).0, 404);
}

#[test]
fn warp_mutations_require_panel_host_and_same_origin_and_validate_requests() {
    let mut config = Config::default();
    let host = "127.0.0.1:8090";
    let same = format!("Host: {host}\r\nOrigin: http://{host}\r\n");
    let post = |path: &str, headers: &str, body: &str, config: &Config| {
        request(
            config,
            &format!("POST /api/warp/{path} HTTP/1.1\r\n{headers}\r\n{body}"),
        )
        .0
    };
    assert_eq!(post("install", &same, "", &config), 403);
    config.control_enabled = true;
    assert_eq!(
        post(
            "remove",
            "Host: evil.test\r\nOrigin: http://evil.test\r\n",
            "",
            &config
        ),
        403
    );
    assert_eq!(
        post(
            "install",
            &format!("Host: {host}\r\nOrigin: http://evil.test\r\n"),
            "",
            &config
        ),
        403
    );
    assert_eq!(
        post(
            "install",
            &format!("{same}Sec-Fetch-Site: cross-site\r\n"),
            "",
            &config
        ),
        403
    );
    assert_eq!(
        post(
            "install",
            &format!("{same}Transfer-Encoding: chunked\r\n"),
            "",
            &config
        ),
        400
    );
    assert_eq!(post("configure", &same, "", &config), 415);
    assert_eq!(
        post(
            "configure",
            &format!("{same}Content-Type: application/json\r\nContent-Length: 1\r\n"),
            "{",
            &config
        ),
        400
    );
    assert_eq!(
        post(
            "configure",
            &format!(
                "{same}Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n"
            ),
            "{}",
            &config
        ),
        400
    );
    let game_get = format!("GET /api/warp/games HTTP/1.1\r\nHost: {host}\r\n\r\n");
    assert_eq!(request(&config, &game_get).0, 409);
    assert_eq!(
        request(&config, &game_get.replace(host, "evil.test")).0,
        403
    );
    assert_eq!(post("refresh-games", &same, "", &config), 409);
    assert_eq!(post("configure-games", &same, "", &config), 415);
    let oversize = format!("{{\"entries\": \"{}\"}}", "x".repeat(64 * 1024));
    let game_headers = format!(
        "{same}Content-Type: application/json\r\nContent-Length: {}\r\n",
        oversize.len()
    );
    assert_eq!(
        post("configure-games", &game_headers, &oversize, &config),
        400
    );
    assert_eq!(post("scan/not-a-protocol", &same, "", &config), 404);
    assert_eq!(
        request(&config, &game_get.replace("/games", "/devices")).0,
        409
    );
    for (body, expected) in [
        (r#"{"endpoint":"[2606:4700:100::a2]:2408"}"#, 409),
        (r#"{"endpoint":"cloudflare.example:2408"}"#, 400),
        (r#"{"endpoint":"162.159.192.1:2408","extra":true}"#, 400),
    ] {
        let headers = format!(
            "{same}Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        assert_eq!(post("connect/wireguard", &headers, body, &config), expected);
    }
    assert_eq!(post("export", &same, "", &config), 404);
}

#[cfg(target_os = "linux")]
#[test]
fn current_process_memory_is_available_without_diagnostics_history() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.state_dir = temp.file("state");
    config.config_path = temp.file("config");
    config.live_path = temp.file("live4.json");
    config.manager_root = temp.file("manager");
    config.engine_pid_path = temp.file("r2o-datapath.pid");
    config.controller_pid_path = temp.file("r2o-controller.pid");
    config.telegram_pid_path = temp.file("r2o-telegram.pid");
    let (status, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(status, 200);
    let response: Value = serde_json::from_str(&body).unwrap();
    let memory = &response["snapshot"]["memory"];
    let components = memory["components"].as_array().unwrap();
    let panel = components.iter().find(|row| row["id"] == "panel").unwrap();
    assert_eq!(panel["state"], "running");
    assert_eq!(panel["instances"], 1);
    assert!(panel["rss_bytes"].as_u64().unwrap() > 0);
    assert_eq!(memory["total_rss_bytes"], panel["rss_bytes"]);
    assert_eq!(memory["complete"], true);
    assert!(!config.state_dir.join("diagnostics").exists());
}

#[test]
fn panel_default_bind_config_and_server_fallback() {
    let router_default = include_str!("fixtures/d2o-panel-listen-default.txt")
        .lines()
        .find_map(|line| line.strip_prefix("PANEL_LISTEN="))
        .unwrap();
    assert_eq!(Config::default().panel_listen, router_default);
}

#[cfg(unix)]
#[test]
fn diagnostics_api_opt_in_download_and_same_origin_contract() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let state = temp.file("state");
    fs::create_dir(&state).unwrap();
    let mut config = Config::default();
    config.state_dir = state.clone();
    config.control_enabled = true;

    let disabled = handle_request(
        &config,
        b"GET /api/diagnostics?report HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(disabled.status, 200);
    assert_eq!(disabled.body.as_ref(), br#"{"enabled":false}"#);
    assert!(
        disabled
            .headers
            .iter()
            .any(|(name, value)| name == "Cache-Control" && value == "no-store")
    );

    let forged = handle_request(
        &config,
        b"POST /api/diagnostics?enable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://attacker.local\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(forged.status, 403);

    let enabled = handle_request(
        &config,
        b"POST /api/diagnostics?enable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(enabled.status, 200);
    let dir = state.join("diagnostics");
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(dir.join("enabled"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let pending = handle_request(
        &config,
        b"GET /api/diagnostics?report HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(pending.status, 503);
    assert_eq!(pending.body.as_ref(), br#"{"enabled":true,"pending":true}"#);
    fs::write(
        dir.join("report.json"),
        br#"{"schema":1,"events":[],"samples":[]}"#,
    )
    .unwrap();
    let download = handle_request(
        &config,
        b"GET /api/diagnostics?download HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(download.status, 200);
    assert!(download.headers.iter().any(
        |(name, value)| name == "Content-Disposition" && value.contains("r2o-diagnostics.json")
    ));
    assert!(
        download
            .headers
            .iter()
            .any(|(name, value)| name == "Cache-Control" && value == "no-store")
    );

    let disabled = handle_request(
        &config,
        b"POST /api/diagnostics?disable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(disabled.status, 200);
    assert!(!dir.join("enabled").exists());
    assert!(!dir.join("report.json").exists());
}

#[cfg(unix)]
#[test]
fn z2kow_tunnel_routes_follow_telegram_contract() {
    let mut config = Config::default();
    config.control_enabled = true;
    config.config_path = PathBuf::from("/nonexistent/r2o-panel-test-config");

    let (status, _, body) = request(
        &config,
        "POST /tunnel/enable HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 409);
    assert!(body.contains("TG_MODE=local"));

    config.control_enabled = false;
    let (status, _, _) = request(
        &config,
        "POST /tunnel/disable HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 403);
    config.control_enabled = true;

    let (status, _, body) = request(
        &config,
        "GET /tunnel/check HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(body.contains("not_checked") || body.contains("state"));

    let mut config = Config::default();
    config.telegram_stats_path = PathBuf::from("/nonexistent/r2o-stats.sock");
    let (status, _, body) = request(
        &config,
        "GET /tunnel/stats HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 503);
    assert!(body.contains("не вернул статистику"));
}

#[cfg(unix)]
#[test]
fn tunnel_stats_returns_z2kow_snapshot() {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixListener;

    let directory = TempDir::new();
    let path = directory.file("stats.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let payload = br#"{"active_connections":1,"max_connections":64,"accepted_connections":9,"process_started_at":1800000000,"active_sessions":[],"route_sessions_truncated":false,"connections_started":9,"bytes_from_clients":1234,"bytes_from_upstreams":5678,"wss_attempts":8,"wss_failures":2,"wss_responses":5,"cf_wss_responses":3}"#.to_vec();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 9];
        stream.read_exact(&mut request).unwrap();
        stream.write_all(&payload).unwrap();
        let _ = stream.shutdown(Shutdown::Write);
    });
    let mut config = Config::default();
    config.telegram_stats_path = path;
    let (status, _, body) = request(
        &config,
        "GET /tunnel/stats HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    let stats: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(stats["active_connections"], 1);
    server.join().unwrap();
}

#[test]
fn status_without_live_file_returns_the_panel_contract() {
    let mut config = Config::default();
    config.live_path =
        std::env::temp_dir().join(format!("r2o-missing-live-{}", std::process::id()));
    let (status, content_type, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(content_type.starts_with("application/json"));
    let value: Value = serde_json::from_str(&body).unwrap();
    assert!(value["snapshot"].is_object());
    assert!(value["knowledge"].is_object());
    assert_eq!(value["knowledge"]["linked"], false);
    assert_eq!(value["knowledge"]["boxes"], serde_json::json!([]));
    for counter in ["targets", "confirms", "probes_used", "client_unfit"] {
        assert_eq!(
            value["knowledge"][counter],
            Value::from(0),
            "{counter} uses D2O's unavailable-state sentinel"
        );
    }
    assert_eq!(value["snapshot"]["controls_enabled"], false);
}

#[test]
fn status_reports_configured_release_metadata() {
    let mut config = Config::default();
    config.version = "R2O 19.11.2026 (test)".into();
    config.commit = "0123456789abcdef".into();
    config.built = "2026-11-19T17:00:00Z".into();
    config.live_path =
        std::env::temp_dir().join(format!("r2o-missing-live-meta-{}", std::process::id()));
    let (status, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["version"], "R2O 19.11.2026 (test)");
    assert_eq!(value["snapshot"]["commit"], "0123456789abcdef");
    assert_eq!(value["snapshot"]["built"], "2026-11-19T17:00:00Z");
}

#[cfg(unix)]
#[test]
fn monitor_requests_only_telegram_state_and_whitelists_the_result() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let temp = TempDir::new();
    let mut config = Config::default();
    config.version = "R2O 15.12.2026 (abcdef0)".into();
    config.commit = "private.full.hash".into();
    config.config_path = temp.file("config");
    config.manager_root = temp.0.clone();
    config.telegram_pid_path = temp.file("telegram.pid");
    config.telegram_status_path = temp.file("telegram.status");
    config.telegram_stats_path = temp.file("telegram.sock");
    fs::write(
        &config.config_path,
        "TG_MODE=local\nTG_ENABLED=0\nTG_MTPROTO_ENABLED=1\nTG_CF_WORKER_DOMAIN=private.example\n",
    )
    .unwrap();
    fs::write(&config.telegram_pid_path, std::process::id().to_string()).unwrap();
    fs::write(&config.telegram_status_path, "local\n").unwrap();
    let read = || {
        let reply = handle_request(
            &config,
            b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.8.0.2\r\n\r\n",
        );
        assert_monitor(&reply);
        let value: Value = serde_json::from_slice(&reply.body).unwrap();
        let snap = &value["snapshot"];
        assert_eq!(snap["version"], config.version);
        assert!(snap.get("telegram_status").is_some());
        assert!(!String::from_utf8_lossy(&reply.body).contains("private."));
        for name in [
            "telegram_stats",
            "telegram_diagnostics",
            "telegram_worker_domains",
            "telegram_cf_proxy",
            "telegram_port",
            "commit",
            "built",
        ] {
            assert!(snap.get(name).is_none(), "{name}");
        }
        snap["telegram_status"].clone()
    };
    assert!(read().is_null());
    let listener = UnixListener::bind(&config.telegram_stats_path).unwrap();
    for state in [
        "connected",
        "connecting",
        "local",
        "unavailable",
        "private.example",
    ] {
        let value = std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut query = [0; 8];
                stream.read_exact(&mut query).unwrap();
                assert_eq!(&query, b"monitor\n");
                writeln!(stream, "{}", json!(state)).unwrap();
            });
            read()
        });
        if state == "private.example" {
            assert!(value.is_null());
        } else {
            assert_eq!(value, state);
        }
    }
    drop(listener);
    fs::write(&config.telegram_status_path, "firewall_error\n").unwrap();
    assert_eq!(read(), "firewall_error");
    fs::remove_file(&config.telegram_pid_path).unwrap();
    assert_eq!(read(), "stopped");
}

#[cfg(unix)]
#[test]
fn status_accepts_rust_telegram_stats_snapshot() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let temp = TempDir::new();
    let socket_path = temp.file("telegram-stats.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let stats = serde_json::json!({
        "process_started_at": 1_800_000_000_u64,
        "listener_ready": true,
        "active_connections": 1,
        "active_sessions": [{
            "id": 1,
            "dc": 2,
            "is_media": false,
            "stage": "upstream_ready",
            "direct_state": "connected",
            "direct_transport": "direct_wss",
            "fallback_state": "idle",
            "fallback_transport": null,
            "selected_transport": "direct_wss",
            "telegram_response_seen": true,
            "events": []
        }],
        "route_sessions_truncated": false,
        "max_connections": 128,
        "accepted_connections": 7,
        "wss_established": 5,
        "mtproto_success": 4,
        "mtproto_failure": 1,
        "last_mtproto_response_at": 1_800_000_001_u64,
        "dc_map": {"generation": 1, "fetched_at": 1, "freshness_seconds": 5},
        "cf_domain_pool": {"domains": [], "fetched_at": 1, "freshness_seconds": 5},
        "workers": {},
        "sessions_by_dc_transport": {"dc2:direct-wss": 4},
        "failures": {"tls": 1},
        "ttfb": {},
        "rss_kib": 1024,
        "rss_hwm_kib": 2048
    });
    let encoded = serde_json::to_vec(&stats).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 32];
        let _ = stream.read(&mut request).unwrap();
        stream.write_all(&encoded).unwrap();
    });
    let mut config = Config::default();
    config.telegram_stats_path = socket_path;
    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    server.join().unwrap();
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["telegram_stats"]["mtproto_success"], 4);
    assert_eq!(
        value["snapshot"]["telegram_stats"]["ttfb"],
        serde_json::json!({})
    );
}

#[test]
fn control_requires_same_origin() {
    let mut config = Config::default();
    config.control_enabled = true;
    let (status, _, _) = request(
        &config,
        "POST /api/control/start HTTP/1.1\r\nHost: router.local\r\nOrigin: http://attacker.local\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 403);
}

#[test]
fn telegram_start_failure_is_reported_as_stopped() {
    let temp = TempDir::new();
    let config_path = temp.file("config");
    fs::write(&config_path, "TG_ENABLED=1\nTG_MODE=local\n").unwrap();
    let telegram_status_path = temp.file("telegram.status");
    fs::write(&telegram_status_path, "error\n").unwrap();
    let mut config = Config::default();
    config.config_path = config_path;
    config.telegram_status_path = telegram_status_path.clone();
    config.telegram_pid_path = temp.file("missing-telegram.pid");

    let (status, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["telegram_running"], false);
    // D2O отдаёт `stopped` при отсутствующем PID, даже если status-файл
    // содержит `error`; исходный файл не перезаписывается.
    assert_eq!(value["snapshot"]["telegram_status"], "stopped");
    assert_eq!(fs::read_to_string(telegram_status_path).unwrap(), "error\n");
}

#[test]
fn control_routes_reject_get() {
    let (status, _, _) = request(
        &Config::default(),
        "GET /api/control/start HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 405);
}

#[test]
fn root_serves_panel_layout_without_non_settings_controls() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.asset_dir = temp.file("missing-assets");
    let (status, content_type, body) =
        request(&config, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(status, 200);
    assert!(content_type.starts_with("text/html"));
    assert!(body.contains("<!doctype html") || body.contains("<!DOCTYPE html"));
    assert!(body.contains(r#"<main id="app">"#));
    assert!(body.contains("id=\"diagnostics\""));
    assert!(body.contains("id=\"diagnostic-memory-title\">История памяти<"));
    assert!(body.contains("id=\"diagnostic-memory-process\""));
    assert!(body.contains("id=\"diagnostic-process-tables\""));
    assert!(!body.contains("id=\"diagnostic-memory-title\">Память контроллера IPv4<"));
    assert!(!body.contains("href=\"#r2o-settings\""));
    assert!(!body.contains("id=\"r2o-settings\""));
    assert!(!body.contains("id=\"r2o-settings-form\""));
    let (status, _, _) = request(
        &Config::default(),
        "GET /api/config HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(
        status, 404,
        "панель не должна предоставлять API управления настройками"
    );
}

#[test]
fn updater_absence_is_reported_as_json() {
    let mut config = Config::default();
    config.updater_path =
        std::env::temp_dir().join(format!("r2o-no-updater-{}", std::process::id()));
    let (status, content_type, body) = request(
        &config,
        "GET /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(content_type.starts_with("application/json"));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["absent"],
        true
    );
}

#[cfg(unix)]
#[test]
fn installed_manager_exposes_update_state_and_drives_update_actions() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let manager = temp.file("r2o-manager");
    let arguments = temp.file("manager-arguments");
    let finish_check = temp.file("finish-check");
    fs::write(
        &manager,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ni=0; while [ ! -e '{}' ] && [ $i -lt 150 ]; do sleep .02; i=$((i+1)); done\n",
            arguments.display(), finish_check.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o700)).unwrap();
    let root = temp.file("install-root");
    let service_arguments = temp.file("service-arguments");
    let service = temp.file("S99r2o");
    fs::write(
        &service,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n",
            service_arguments.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = Config::default();
    config.manager_path = manager;
    config.manager_root = root.clone();
    config.update_state_path = root.join("state/update.json");
    config.service_path = service.clone();
    config.control_enabled = true;

    let (status, _, body) = request(
        &config,
        "GET /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["never"], true);

    let (status, _, body) = request(
        &config,
        "POST /api/control/update-check HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 202);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["ok"], true);
    let expected = format!("update-check\n--root\n{}\n", root.display());
    let deadline = Instant::now() + Duration::from_secs(2);
    while fs::read_to_string(&arguments).ok().as_deref() != Some(expected.as_str())
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fs::read_to_string(arguments).unwrap(), expected);

    for action in [
        "update-auto-on",
        "update-auto-off",
        "meta-protection-on",
        "meta-protection-off",
        "meta-product/whatsapp/off",
        "lists-refresh",
    ] {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (status, _, body) = request(
                &config,
                &format!(
                    "POST /api/control/{action} HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n"
                ),
            );
            if status == 202 {
                break;
            }
            assert_eq!(status, 409, "{body}");
            assert!(Instant::now() < deadline, "service action stayed busy");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while !fs::read_to_string(&service_arguments)
        .is_ok_and(|args| args.contains("meta-protection-product\nwhatsapp\noff\n"))
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while !fs::read_to_string(&service_arguments).is_ok_and(|args| args.contains("lists-refresh\n"))
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::write(&finish_check, []).unwrap();
    let service_log = fs::read_to_string(&service_arguments).unwrap();
    assert!(service_log.contains("update-auto-on\n"));
    assert!(service_log.contains("update-auto-off\n"));
    assert!(service_log.contains("meta-protection-on\n"));
    assert!(service_log.contains("meta-protection-off\n"));
    assert!(service_log.contains("meta-protection-product\nwhatsapp\noff\n"));
    assert!(service_log.contains("lists-refresh\n"));
    let (status, _, _) = request(
        &config,
        "POST /api/control/meta-product/whatsapp/bad HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 404);

    let mut install_config = Config::default();
    install_config.manager_path = config.manager_path.clone();
    install_config.manager_root = root;
    install_config.service_path = service;
    install_config.control_enabled = true;
    let (status, _, _) = request(
        &install_config,
        "POST /api/control/update-install HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 202);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !fs::read_to_string(&service_arguments)
        .is_ok_and(|arguments| arguments.ends_with("update-install\n"))
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        fs::read_to_string(service_arguments)
            .unwrap()
            .ends_with("update-install\n")
    );
}

#[cfg(unix)]
#[test]
fn router_actions_use_service_when_manager_is_installed() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let manager = temp.file("r2o-manager");
    fs::write(&manager, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o700)).unwrap();
    let service_arguments = temp.file("service-arguments");
    let service = temp.file("S99r2o");
    fs::write(
        &service,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n",
            service_arguments.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();

    for (enabled, action) in [
        ("0", "telegram-enable"),
        ("1", "telegram-disable"),
        ("0", "clear-found"),
    ] {
        let config_name = format!("config-{enabled}");
        let config_path = temp.file(&config_name);
        fs::write(
            &config_path,
            format!("TG_ENABLED={enabled}\nTG_MODE=local\n"),
        )
        .unwrap();
        let mut config = Config::default();
        config.manager_path = manager.clone();
        config.service_path = service.clone();
        config.config_path = config_path;
        config.control_enabled = true;

        let (status, _, body) = request(
            &config,
            &format!(
                "POST /api/control/{action} HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n"
            ),
        );
        assert_eq!(status, 202, "{body}");
        let expected = format!("{action}\n");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if fs::read_to_string(&service_arguments).is_ok_and(|args| args.ends_with(&expected)) {
                break;
            }
            assert!(Instant::now() < deadline, "router service was not called");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn live_catalog_revision_reuses_only_catalog_arrays() {
    let temp = TempDir::new();
    let live = temp.file("live.json");
    let engine_pid = temp.file("engine.pid");
    let controller_pid = temp.file("controller.pid");
    fs::write(&engine_pid, format!("{}\n", std::process::id())).unwrap();
    fs::write(&controller_pid, format!("{}\n", std::process::id())).unwrap();
    let source = "{ \"linked\":true, \"catalog_at\":\"now\", \"boxes\":[{\"id\": \"one\"}], \"groups\":[{\"suffix\":\"example.test\"}], \"searches\":[], \"probes_used\":7 }";
    fs::write(&live, source).unwrap();
    let mut config = Config::default();
    config.live_path = live;
    config.engine_pid_path = engine_pid;
    config.controller_pid_path = controller_pid;

    let (_, _, full_body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let full: Value = serde_json::from_str(&full_body).unwrap();
    let revision = full["catalog_revision"].as_str().unwrap();
    #[cfg(unix)]
    {
        assert_eq!(full["snapshot"]["live_fresh"], true);
        assert_eq!(full["knowledge"]["linked"], true);
    }
    assert_eq!(full["knowledge"]["probes_used"], 7);

    let (_, _, slim_body) = request(
        &config,
        &format!("GET /api/status?catalog_revision={revision} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    let slim: Value = serde_json::from_str(&slim_body).unwrap();
    assert_eq!(slim["catalog_unchanged"], true);
    assert_eq!(slim["knowledge"]["boxes"], Value::Null);
    assert_eq!(slim["knowledge"]["groups"], Value::Null);
    assert_eq!(slim["knowledge"]["probes_used"], 7);
}

#[test]
fn ревизия_каталога_следует_за_выбранным_снимком_ipv6() {
    let temp = TempDir::new();
    let live4 = temp.file("live4.json");
    let live6 = temp.file("live6.json");
    fs::write(
        &live4,
        json!({"linked":true,"boxes":[],"groups":[],"searches":[],"targets":0}).to_string(),
    )
    .unwrap();
    let write_extra = |box_id| {
        fs::write(
            &live6,
            json!({
                "linked": true,
                "boxes": [{"id": box_id}],
                "groups": [{"suffix": "ipv6.example"}],
                "searches": [{"target": "v6.example", "family": 6}],
                "targets": 1,
            })
            .to_string(),
        )
        .unwrap()
    };
    write_extra("before");
    let mut config = Config::default();
    config.live_path = live4;
    config.live_extra_paths = vec![live6.clone()];
    config.engine_pid_path = temp.file("engine.pid");
    config.controller_pid_path = temp.file("controller.pid");
    let get = |query: &str| {
        let (_, _, body) = request(
            &config,
            &format!("GET /api/status{query} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        );
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let before = get("");
    assert_eq!(before["knowledge"]["boxes"][0]["id"], "before");
    write_extra("after");
    let revision = before["catalog_revision"].as_str().unwrap();
    let after = get(&format!("?catalog_revision={revision}"));
    assert_eq!(after["catalog_unchanged"], false);
    assert_eq!(after["knowledge"]["boxes"][0]["id"], "after");
    assert_eq!(after["knowledge"]["groups"][0]["suffix"], "ipv6.example");
    assert_eq!(after["knowledge"]["searches"][0]["target"], "v6.example");

    let new_revision = after["catalog_revision"].as_str().unwrap();
    let reused = get(&format!("?catalog_revision={new_revision}"));
    assert_eq!(reused["catalog_unchanged"], true);
    assert_eq!(reused["knowledge"]["boxes"], Value::Null);
    assert_eq!(reused["knowledge"]["searches"][0]["target"], "v6.example");
}

#[test]
fn status_merges_independent_controller_live_snapshots() {
    let temp = TempDir::new();
    let live4 = temp.file("live4.json");
    let live6 = temp.file("live6.json");
    let engine_pid = temp.file("engine.pid");
    let controller_pid = temp.file("controller.pid");
    fs::write(&engine_pid, format!("{}\n", std::process::id())).unwrap();
    fs::write(&controller_pid, format!("{}\n", std::process::id())).unwrap();
    fs::write(
        &live4,
        r#"{"linked":true,"catalog_at":"catalog.json","boxes":[],"groups":[],"searches":[{"target":"v4.example","family":4,"transport":6,"ip":"192.0.2.4","port":443,"phase":"проверка"}],"measurements":{"active":2,"queued":1,"discovery_queued":3,"limit":4,"cores":2,"free_pct":90,"scheduler_cpu_available_millicores":1050,"nfqueue":[{"queue":2000,"depth":0}],"cpu_usage_pct":48,"busiest_core_usage_pct":null,"scheduler_cpu_reserve_pct":90},"autopick":{"datapath_events":12,"suspect_events":3,"target":"v4.example"},"targets":0,"confirms":0,"probes_used":7,"client_unfit":1}"#,
    )
    .unwrap();
    fs::write(
        &live6,
        r#"{"linked":true,"catalog_at":"catalog.json","boxes":[{"id":"box6"}],"groups":[{"suffix":"ipv6.example"}],"searches":[{"target":"v6.example","family":6,"transport":6,"ip":"2001:db8::6","port":443,"phase":"кандидат"}],"measurements":{"active":1,"queued":0,"discovery_queued":4,"limit":2,"cores":2,"free_pct":88,"scheduler_cpu_available_millicores":540,"cpu_cores":[{"cpu":0,"usage_pct":100}],"nfqueue":[{"queue":2001,"depth":12}],"cpu_usage_pct":74,"busiest_core_usage_pct":100,"scheduler_cpu_reserve_pct":88},"autopick":{"datapath_events":8,"suspect_events":2,"target":"v6.example"},"targets":1,"confirms":1,"probes_used":5,"client_unfit":2}"#,
    )
    .unwrap();
    let connection = |family, ip, state, checked| {
        serde_json::json!({
            "family": family, "resolved_ip": ip, "state": state, "checked_at": checked,
        })
    };
    let profile = |id, requests_sent: Option<u64>, connections: Vec<Value>| {
        serde_json::json!({
            "profile_id": id, "scope": "router", "configured": true, "service_active": true,
            "requests_sent": requests_sent,
            "usage_observed": requests_sent.map(|sent| sent > 0),
            "connections": connections,
        })
    };
    let recent = Some("2026-11-25T08:00:00Z");
    for (path, dns_services) in [
        (
            &live4,
            vec![
                profile(
                    "a",
                    Some(0),
                    vec![connection(4, "192.0.2.42", "direct_ok", recent)],
                ),
                profile("b", None, vec![]),
                profile(
                    "c",
                    None,
                    vec![connection(4, "192.0.2.42", "failed", recent)],
                ),
            ],
        ),
        (
            &live6,
            vec![
                profile(
                    "a",
                    Some(42),
                    vec![
                        connection(6, "2001:db8::6", "recovered", recent),
                        connection(4, "192.0.2.43", "detected", None),
                    ],
                ),
                profile(
                    "b",
                    Some(7),
                    vec![connection(6, "2001:db8::7", "direct_ok", recent)],
                ),
                serde_json::json!({
                    "profile_id":"c", "scope":"router", "configured":true, "service_active":true,
                    "host":"resolver.example", "resolved_ip":"2001:db8::8", "failure":"no_route",
                    "availability":"unavailable", "checked_at":recent,
                    "shared_listener_observed":true, "parallel":true,
                }),
                profile(
                    "obsolete",
                    None,
                    vec![connection(6, "2001:db8::f", "direct_ok", recent)],
                ),
            ],
        ),
    ] {
        let mut snapshot: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        snapshot["dns_source_status"] = serde_json::json!("known");
        snapshot["dns_services"] = serde_json::json!(dns_services);
        fs::write(path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    }
    let mut config = Config::default();
    config.live_path = live4;
    config.live_extra_paths = vec![live6];
    config.engine_pid_path = engine_pid;
    config.controller_pid_path = controller_pid;

    let (status, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    let value: Value = serde_json::from_str(&body).unwrap();
    let knowledge = &value["knowledge"];
    assert_eq!(knowledge["searches"].as_array().unwrap().len(), 2);
    assert_eq!(knowledge["measurements"]["active"], 3);
    assert_eq!(knowledge["measurements"]["queued"], 1);
    assert_eq!(knowledge["measurements"]["limit"], 6);
    assert_eq!(knowledge["measurements"]["cpu_usage_pct"], 48);
    assert_eq!(knowledge["measurements"]["busiest_core_usage_pct"], 100);
    assert_eq!(knowledge["measurements"]["scheduler_cpu_reserve_pct"], 88);
    assert_eq!(
        knowledge["measurements"]["scheduler_cpu_available_millicores"],
        540
    );
    assert_eq!(knowledge["measurements"]["discovery_queued"], 7);
    assert_eq!(knowledge["measurements"]["cpu_cores"][0]["usage_pct"], 100);
    assert_eq!(knowledge["measurements"]["nfqueue"][0]["queue"], 2000);
    assert_eq!(knowledge["measurements"]["nfqueue"][1]["queue"], 2001);
    assert_eq!(knowledge["probes_used"], 12);
    assert_eq!(knowledge["confirms"], 1);
    assert_eq!(knowledge["client_unfit"], 3);
    assert_eq!(knowledge["autopick"]["datapath_events"], 20);
    assert_eq!(knowledge["boxes"][0]["id"], "box6");
    let dns = knowledge["dns_services"].as_array().unwrap();
    assert_eq!(dns.len(), 3);
    assert_eq!(dns[0]["profile_id"], "a");
    assert_eq!(dns[0]["requests_sent"], 0);
    assert_eq!(dns[0]["usage_observed"], false);
    assert_eq!(dns[1]["requests_sent"], 7);
    assert_eq!(dns[1]["usage_observed"], true);
    assert_eq!(dns[0]["connections"].as_array().unwrap().len(), 2);
    assert_eq!(dns[0]["connections"][0]["resolved_ip"], "192.0.2.42");
    assert_eq!(dns[0]["connections"][0]["state"], "direct_ok");
    assert_eq!(dns[0]["connections"][1]["resolved_ip"], "2001:db8::6");
    assert_eq!(dns[0]["connections"][1]["state"], "recovered");
    assert_eq!(dns[1]["connections"].as_array().unwrap().len(), 1);
    assert_eq!(dns[1]["connections"][0]["family"], 6);
    assert_eq!(dns[1]["connections"][0]["resolved_ip"], "2001:db8::7");
    assert_eq!(dns[2]["connections"].as_array().unwrap().len(), 1);
    assert_eq!(dns[2]["connections"][0]["family"], 4);
    assert_eq!(dns[2]["connections"][0]["state"], "failed");
    assert_eq!(dns[2]["shared_listener_observed"], true);
    assert_eq!(dns[2]["parallel"], true);
    assert!(dns[2]["usage_observed"].is_null());
    assert!(dns[2]["requests_sent"].is_null());
    let revision = value["catalog_revision"].as_str().unwrap();
    let (_, _, cached_body) = request(
        &config,
        &format!("GET /api/status?catalog_revision={revision} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    let cached: Value = serde_json::from_str(&cached_body).unwrap();
    assert_eq!(cached["catalog_unchanged"], true);
    assert_eq!(cached["knowledge"]["boxes"], Value::Null);
    assert_eq!(cached["knowledge"]["searches"].as_array().unwrap().len(), 2);

    for (path, reason, finishing, sequence) in [
        (&config.live_path, "память", 1, 21),
        (&config.live_extra_paths[0], "IRQ/softirq", 2, 22),
    ] {
        let mut snapshot: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let measurements = &mut snapshot["measurements"];
        measurements["shared"] = Value::Bool(true);
        measurements["limited_by"] = json!(reason);
        measurements["worker_threads_finishing"] = json!(finishing);
        measurements["resource_sequence"] = json!(sequence);
        if path == &config.live_path {
            measurements["limit"] = json!(1);
            snapshot["confirms"] = json!(2);
        }
        fs::write(path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    }
    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let shared: Value = serde_json::from_str(&body).unwrap();
    let measurements = &shared["knowledge"]["measurements"];
    assert_eq!(measurements["active"], 2);
    assert_eq!(measurements["limit"], 1);
    assert_eq!(measurements["worker_threads_finishing"], 3);
    assert_eq!(measurements["discovery_queued"], 7);
    assert_eq!(measurements["resource_sequence"], 21);
    assert_eq!(measurements["limited_by"], "память");
    assert_eq!(measurements["scheduler_cpu_reserve_pct"], 90);
    assert_eq!(measurements["scheduler_cpu_available_millicores"], 1050);
    assert_eq!(measurements["busiest_core_usage_pct"], Value::Null);
    assert_eq!(measurements["nfqueue"].as_array().unwrap().len(), 1);
    assert_eq!(shared["knowledge"]["confirms"], 3);
    assert_eq!(shared["knowledge"]["searches"].as_array().unwrap().len(), 2);
}

#[test]
fn static_assets_use_etag_and_return_not_modified() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.asset_dir = temp.file("missing-assets");
    let first = handle_request(
        &config,
        b"GET /assets/panel.js HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(first.status, 200);
    let etag = first
        .headers
        .iter()
        .find(|(name, _)| name == "ETag")
        .unwrap()
        .1
        .clone();
    assert_eq!(
        first
            .headers
            .iter()
            .find(|(name, _)| name == "Cache-Control")
            .unwrap()
            .1,
        "no-cache"
    );
    let raw = format!(
        "GET /assets/panel.js HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {etag}\r\n\r\n"
    );
    let unchanged = handle_request(&config, raw.as_bytes());
    assert_eq!(unchanged.status, 304);
    assert!(unchanged.body.is_empty());
}

#[test]
fn embedded_gzip_asset_preserves_identity_bytes_and_has_a_distinct_etag() {
    use std::io::Read;

    let temp = TempDir::new();
    let mut config = Config::default();
    config.asset_dir = temp.file("missing-assets");
    let get = |encoding: &str| {
        handle_request(
            &config,
            format!("GET /assets/panel.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: {encoding}\r\n\r\n").as_bytes(),
        )
    };
    let compressed = get("br, gzip;q=0.5");
    let identity = get("gzip;q=0");
    assert_eq!(compressed.status, 200);
    assert_eq!(identity.status, 200);
    fn header<'a>(response: &'a r2o_panel::server::Response, name: &str) -> Option<&'a str> {
        response
            .headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
    assert_eq!(header(&compressed, "Content-Encoding"), Some("gzip"));
    assert_eq!(header(&identity, "Content-Encoding"), None);
    assert_eq!(header(&compressed, "Vary"), Some("Accept-Encoding"));
    assert_ne!(header(&compressed, "ETag"), header(&identity, "ETag"));
    for (quality, uses_gzip) in [
        ("0.000", false),
        ("0.001", true),
        ("1.000", true),
        ("1.001", false),
        ("NaN", false),
    ] {
        let response = get(&format!("GZip; q={quality}"));
        assert_eq!(
            header(&response, "Content-Encoding") == Some("gzip"),
            uses_gzip
        );
    }

    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(compressed.body.as_ref())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, identity.body.as_ref());
    assert!(decoded.len() < include_bytes!("../assets/panel.js").len());
    assert!(compressed.body.as_ref() == include_bytes!(concat!(env!("OUT_DIR"), "/panel.js.gz")));
    assert!(matches!(compressed.body, std::borrow::Cow::Borrowed(_)));
    let unchanged = handle_request(
        &config,
        format!(
            "GET /assets/panel.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip;q=0\r\nIf-None-Match: {}\r\n\r\n",
            header(&identity, "ETag").unwrap()
        )
        .as_bytes(),
    );
    assert_eq!(unchanged.status, 304);
    assert!(matches!(unchanged.body, std::borrow::Cow::Borrowed([])));
}

#[test]
fn embedded_static_assets_are_an_explicit_extension_without_asset_dir() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.asset_dir = temp.file("absent-assets");
    for (name, expected) in [
        ("manrope-latin.woff2", 200),
        ("panel.css", 200),
        ("favicon.svg", 200),
        ("fonts/manrope-latin.woff2", 404),
        ("keendns-login.html", 404),
        ("nested/panel.js", 404),
        ("../config", 404),
    ] {
        let req = format!("GET /assets/{name} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(
            handle_request(&config, req.as_bytes()).status,
            expected,
            "{name}"
        );
    }
    let response = handle_request(&config, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(response.status, 200);
    assert!(
        String::from_utf8_lossy(&response.body).contains("id=\"app\""),
        "embedded index.html must be served when the asset directory is absent"
    );
}

#[test]
fn embedded_diagnostics_asset_is_served_without_asset_dir() {
    let mut config = Config::default();
    config.asset_dir = PathBuf::from("/nonexistent/r2o-panel-assets");
    let response = handle_request(
        &config,
        b"GET /assets/diagnostics.js HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body);
    assert!(
        body.contains("diagnostic-toggle") && body.contains("/api/diagnostics"),
        "diagnostics.js должен отдаваться из встроенных ресурсов"
    );
}

#[test]
fn worker_targets_export_only_explicit_5222_addresses_from_the_current_map() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.config_path = temp.file("config");
    config.state_dir = temp.0.clone();
    fs::write(&config.config_path, "").unwrap();
    let read = || {
        let (status, _, body) = request(
            &config,
            "GET /api/telegram/workers HTTP/1.1\r\nHost: router.local\r\n\r\n",
        );
        assert_eq!(status, 200);
        assert!(!body.contains("never-export-this-secret"));
        serde_json::from_str::<Value>(&body).unwrap()["tcp_5222"].clone()
    };
    assert!(read().is_null());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut map = serde_json::json!({"schema_version":1,"config_date":now,"fetched_at":now,
    "endpoints":[
        {"address":"149.154.175.100","port":443,"this_port_only":false},
        {"address":"2001:67c:4e8::1","port":5222,"this_port_only":true},
        {"address":"149.154.175.102","port":5222,"this_port_only":false,"secret":"never-export-this-secret"},
        {"address":"::ffff:149.154.175.102","port":5222}
    ]});
    let path = temp.file("telegram-dc-map.json");
    fs::write(&path, map.to_string()).unwrap();
    assert_eq!(
        read()["addresses"],
        serde_json::json!(["149.154.175.102", "2001:67c:4e8::1"])
    );
    map["fetched_at"] = 1.into();
    fs::write(&path, map.to_string()).unwrap();
    let stale = read();
    assert_eq!(stale["stale"], true);
    assert_eq!(stale["addresses"], serde_json::json!([]));
}

#[test]
fn worker_domains_are_normalized_and_saved_without_losing_other_config() {
    let temp = TempDir::new();
    let config_path = temp.file("config");
    let service_path = temp.file("service.sh");
    fs::write(
        &config_path,
        "MODE=apply\nKEEP_ME=yes\nTG_CF_WORKER_DOMAIN=https://Example.COM/path,media.example.net\n",
    )
    .unwrap();
    fs::write(&service_path, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&service_path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut config = Config::default();
    config.config_path = config_path.clone();
    config.service_path = service_path;
    config.control_enabled = true;
    let (status, _, body) = request(
        &config,
        "GET /api/telegram/workers HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["domains"],
        serde_json::json!(["example.com", "media.example.net"])
    );

    let body = r#"{"domains":["New.Workers.Dev","new.workers.dev"]}"#;
    let raw = format!(
        "POST /api/telegram/workers HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = handle_request(&config, raw.as_bytes());
    assert_eq!(response.status, 202);
    let saved = fs::read_to_string(config_path).unwrap();
    assert!(saved.contains("KEEP_ME=yes"));
    assert_eq!(saved.matches("TG_CF_WORKER_DOMAIN=").count(), 1);
    assert!(saved.contains("TG_CF_WORKER_DOMAIN=new.workers.dev\n"));
}

#[cfg(unix)]
#[test]
fn removing_last_worker_restarts_proxy_with_explicit_empty_list() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let mut config = Config::default();
    config.config_path = temp.file("config");
    config.service_path = temp.file("service.sh");
    config.control_enabled = true;
    fs::write(&config.config_path, "TG_CF_WORKER_DOMAIN=old.example\n").unwrap();
    fs::write(
        &config.service_path,
        format!(
            "#!/bin/sh\n[ \"$1\" = telegram-cf-proxy-apply ] && grep -qx 'TG_CF_WORKER_DOMAIN=' '{}'\n",
            config.config_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&config.service_path, fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(
        proxy_post(&config, "/api/telegram/workers", r#"{"domains":[]}"#).status,
        202
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (_, _, body) = request(
            &config,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let status: Value = serde_json::from_str(&body).unwrap();
        let state = &status["snapshot"]["control_state"];
        if state != "running" {
            assert_eq!(state, "done");
            break;
        }
        assert!(Instant::now() < deadline, "прокси не применил настройки");
        std::thread::sleep(Duration::from_millis(10));
    }

    let (_, _, body) = request(
        &config,
        "GET /api/telegram/workers HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["domains"],
        serde_json::json!([])
    );
}

#[test]
fn status_accepts_only_complete_telegram_diagnostics() {
    let temp = TempDir::new();
    let state = temp.file("state");
    fs::create_dir(&state).unwrap();
    let report_path = state.join("telegram-diagnostics.json");
    let report = serde_json::json!({
        "checked_at": 1_800_000_000_u64,
        "state": "partial",
        "data_centers": [
            {"dc":1,"state":"healthy","routes":[{"transport":"direct-wss","state":"healthy"}]},
            {"dc":2,"state":"blocked","routes":[]},
            {"dc":3,"state":"unavailable","routes":[]},
            {"dc":4,"state":"unverified","routes":[]},
            {"dc":5,"state":"healthy","routes":[]}
        ]
    });
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let mut config = Config::default();
    config.state_dir = state;

    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["telegram_diagnostics"], report);

    fs::write(
        &report_path,
        br#"{"checked_at":1800000000,"state":"healthy","data_centers":[]}"#,
    )
    .unwrap();
    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["telegram_diagnostics"]["state"], "never");
}

#[cfg(unix)]
#[test]
fn cf_proxy_modes_keep_saved_domains_and_worker_settings() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let mut config = Config::default();
    config.config_path = temp.file("config");
    config.service_path = temp.file("service.sh");
    config.control_enabled = true;
    fs::write(&config.config_path,
        "MODE=apply\nTG_CF_DOMAIN=Proxy.Example,proxy.example.\nTG_DEFAULT_DOMAINS=false\nTG_CF_WORKER_DOMAIN=worker.example\n")
        .unwrap();
    fs::write(
        &config.service_path,
        "#!/bin/sh\n[ \"$1\" = telegram-cf-proxy-apply ]\n",
    )
    .unwrap();
    fs::set_permissions(&config.service_path, fs::Permissions::from_mode(0o700)).unwrap();
    let get = "GET /api/telegram/cf-proxy HTTP/1.1\r\nHost: router.local\r\n\r\n";
    let saved = |config: &Config| serde_json::from_str::<Value>(&request(config, get).2).unwrap();
    assert_eq!(
        saved(&config),
        serde_json::json!({"mode":"own","domains":["proxy.example"]})
    );
    for mode in ["public", "mixed", "own"] {
        let body =
            format!(r#"{{"mode":"{mode}","domains":["Private.Example","private.example."]}}"#);
        assert_eq!(
            proxy_post(&config, "/api/telegram/cf-proxy", &body).status,
            202
        );
        let mut restarted = Config::default();
        restarted.config_path = config.config_path.clone();
        assert_eq!(
            saved(&restarted),
            serde_json::json!({"mode":mode,"domains":["private.example"]})
        );
        let contents = fs::read_to_string(&config.config_path).unwrap();
        assert!(contents.contains("TG_CF_WORKER_DOMAIN=worker.example\n"));
        assert!(contents.contains("TG_DEFAULT_DOMAINS=false\n"));
        for _ in 0..200 {
            let (_, _, status) = request(
                &config,
                "GET /api/status HTTP/1.1\r\nHost: router.local\r\n\r\n",
            );
            if serde_json::from_str::<Value>(&status).unwrap()["snapshot"]["control_state"]
                != "running"
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    let malformed = r#"{"mode":"own","domains":["https://bad.example/"]}"#;
    assert_eq!(
        proxy_post(&config, "/api/telegram/cf-proxy", malformed).status,
        400
    );
    assert_eq!(
        saved(&config),
        serde_json::json!({"mode":"own","domains":["private.example"]})
    );
    assert_eq!(
        proxy_post(
            &config,
            "/api/telegram/cf-proxy",
            r#"{"mode":"own","domains":[]}"#
        )
        .status,
        202
    );
    assert_eq!(
        saved(&config),
        serde_json::json!({"mode":"own","domains":[]})
    );
}

fn proxy_post(config: &Config, path: &str, body: &str) -> r2o_panel::server::Response {
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    handle_request(config, raw.as_bytes())
}

#[cfg(unix)]
#[test]
fn cf_proxy_check_only_accepts_the_requested_domain_result() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let temp = TempDir::new();
    let mut config = Config::default();
    config.control_enabled = true;
    config.telegram_stats_path = temp.file("tg.sock");
    let listener = UnixListener::bind(&config.telegram_stats_path).unwrap();
    let server = std::thread::spawn(move || {
        for (domain, answer) in [
            ("offline.example", "offline.example"),
            ("other.example", "public.example"),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            assert_eq!(line, format!("check-proxy {domain}\n"));
            writeln!(stream, "{}", serde_json::json!({
                "domain":answer, "dc":2,
                "route":{"transport":"cf-proxy","state":"unavailable","reason":"HTTP 503","mtproto_ms":null}
            })).unwrap();
        }
    });
    let uri = "/api/telegram/cf-proxy/check";
    let response = proxy_post(&config, uri, r#"{"domain":"offline.example"}"#);
    assert_eq!(response.status, 200);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["domain"], "offline.example");
    assert_eq!(body["route"]["reason"], "HTTP 503");
    assert_eq!(
        proxy_post(&config, uri, r#"{"domain":"other.example"}"#).status,
        503
    );
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn telegram_check_runs_as_an_authenticated_async_service_action() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let config_path = temp.file("config");
    let service = temp.file("service.sh");
    let started = temp.file("started");
    let release = temp.file("release");
    fs::write(&config_path, "TG_ENABLED=0\nTG_MODE=local\n").unwrap();
    fs::write(
        &service,
        format!(
            "#!/bin/sh\n[ \"$1\" = telegram-check-extended ] || exit 8\nprintf started > '{}'\nwhile [ ! -e '{}' ]; do sleep 0.01; done\n",
            started.display(),
            release.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = Config::default();
    config.config_path = config_path;
    config.service_path = service;
    config.state_dir = temp.file("state");
    config.live_path = temp.file("live.json");
    config.control_enabled = true;

    let raw = b"POST /api/control/telegram-check HTTP/1.1\r\nHost: router.local\r\nOrigin: http://other.local\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(handle_request(&config, raw).status, 403);
    let raw = b"POST /api/control/telegram-check-extended HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(handle_request(&config, raw).status, 202);

    let deadline = Instant::now() + Duration::from_secs(10);
    while !started.exists() {
        assert!(
            Instant::now() < deadline,
            "проверка Telegram не запустилась"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        value["snapshot"]["telegram_diagnostics"]["state"],
        "running"
    );
    let progress = json!({
        "state":"partial", "checked_at":1, "running":true, "phase":"extended",
        "data_centers": (1..=5).map(|dc| json!({
            "dc":dc, "state":if dc == 1 { "partial" } else { "unverified" },
            "routes": if dc == 1 { vec![json!({"transport":"cf-worker","state":"healthy"})] } else { vec![] }
        })).collect::<Vec<_>>()
    });
    fs::write(
        temp.file("telegram-diagnostics-progress.json"),
        progress.to_string(),
    )
    .unwrap();
    let (_, _, body) = request(
        &config,
        "GET /tunnel/check HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), progress);
    fs::create_dir(&config.state_dir).unwrap();
    fs::write(
        config.state_dir.join("telegram-diagnostics.json"),
        progress.to_string(),
    )
    .unwrap();
    fs::write(&release, "done").unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, _, body) = request(
            &config,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let value: Value = serde_json::from_str(&body).unwrap();
        let report = &value["snapshot"]["telegram_diagnostics"];
        if value["snapshot"]["control_state"] == "done" && report["running"] != true {
            assert_eq!(report["state"], "partial");
            assert_eq!(report["interrupted"], true);
            assert_eq!(report["running"], false);
            assert_eq!(report["data_centers"], progress["data_centers"]);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "проверка Telegram не завершилась"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
#[test]
fn r2o_служебная_команда_панели_остаётся_асинхронной() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TempDir::new();
    let service = temp.file("service.sh");
    let r2o_started_marker = temp.file("r2o-started");
    let r2o_release_marker = temp.file("r2o-release");
    fs::write(
        &service,
        "#!/bin/sh\nr2o_base=${0%/*}\nprintf started >\"$r2o_base/r2o-started\"\nr2o_count=0\nwhile [ ! -e \"$r2o_base/r2o-release\" ] && [ \"$r2o_count\" -lt 300 ]; do\n sleep 0.01\n r2o_count=$((r2o_count + 1))\ndone\nexit 7\n",
    )
    .unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = Config::default();
    config.service_path = service;
    config.control_enabled = true;
    let raw = b"POST /api/control/stop HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(handle_request(&config, raw).status, 202);
    // The service starts on a background thread; allow a loaded CI worker to schedule it.
    let started_deadline = Instant::now() + Duration::from_secs(30);
    while !r2o_started_marker.exists() {
        let (_, _, current) = request(
            &config,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let state = serde_json::from_str::<Value>(&current).unwrap()["snapshot"]["control_state"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            state, "running",
            "service action stopped before its start marker"
        );
        assert!(
            Instant::now() < started_deadline,
            "команда службы не запустилась"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (_, _, running) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(
        serde_json::from_str::<Value>(&running).unwrap()["snapshot"]["control_state"],
        "running"
    );
    fs::write(r2o_release_marker, "готово").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, _, finished) = request(
            &config,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let state = serde_json::from_str::<Value>(&finished).unwrap()["snapshot"]["control_state"]
            .as_str()
            .unwrap()
            .to_owned();
        if state == "failed" {
            break;
        }
        assert_eq!(state, "running");
        assert!(
            Instant::now() < deadline,
            "slow service action did not finish"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn config_parser_accepts_all_shipped_and_donor_known_keys() {
    let temp = TempDir::new();
    let path = temp.file("config");
    fs::write(&path, include_str!("../../../router/config.default")).unwrap();
    let mut config = Config::default();
    parse_config(&path, &mut config, &[]).unwrap();
    assert!(config.unknown_keys.is_empty(), "{:?}", config.unknown_keys);

    fs::write(
        &path,
        "SCHEMA=1\nMODE=apply\nPANEL_LISTEN=127.0.0.1:8090\nSTATE_DIR=/opt/r2o/state\nQUEUE_NUM=2000\nQUEUE_NUM6=2001\nR2O_FLOW_CAPACITY=2048\nR2O_MEASUREMENT_LIMIT=64\nIPV6_ENABLED=1\nMARK=45\nPROBE_MARK=46\nMEASURE_MARK=0x30\nONLY_MARK=\nAUTOUPDATE=1\nLOGMAX=2097152\nLOGKEEP=1048576\nLOG_EVERY=60\nFW_BACKEND=auto\nPORTS=0:65535\nCONNBYTES=0:8\nVOICE_PORTS=50000:50099\nVOICE_CONNBYTES=0:4\nHTTP_KEEPALIVE_PORTS=80\nDNS_PORTS=53,853\nD2K_GATE=\nTG_ENABLED=1\nTG_MODE=local\nTG_PORT=1443\nTG_RELAY_URL=\nTG_RELAY_SECRET=\nTG_ENROLL_PORT=9443\nD2K_PPE_DEOFFLOAD=1\nR2O_PPE_DEOFFLOAD=1\n",
    )
    .unwrap();
    let mut config = Config::default();
    parse_config(&path, &mut config, &[]).unwrap();
    assert!(config.unknown_keys.is_empty(), "{:?}", config.unknown_keys);
    fs::write(
        &path,
        "CONNBYTES=auto\nR2O_RCI_TOKEN_FILE=/opt/r2o/state/rci.token\n",
    )
    .unwrap();
    config.connbytes = "0:1".into();
    parse_config(&path, &mut config, &[]).unwrap();
    assert!(config.unknown_keys.is_empty(), "{:?}", config.unknown_keys);
    assert_eq!(config.connbytes, "0:8");
}

#[test]
fn config_parser_honors_overrides_and_keeps_unknown_keys_visible() {
    let temp = TempDir::new();
    let path = temp.file("config");
    fs::write(
        &path,
        concat!(
            "MODE=apply\nQUEUE_NUM=1234\nR2O_PPE_DEOFFLOAD=1\n",
            "DNS_DISCOVERY_ENDPOINTS='192.0.2.53:53 tcp://[2001:db8::53]:53'\n",
            "FUTURE_KEY='not parsed'\n",
        ),
    )
    .unwrap();
    let mut config = Config::default();
    parse_config(&path, &mut config, &["mode"]).unwrap();
    assert_eq!(config.mode, "observe");
    assert_eq!(config.queue_num, 1234);
    assert_eq!(config.unknown_keys, ["FUTURE_KEY"]);
    let (code, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(code, 200);
    let status: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        status["snapshot"]["unknown_keys"],
        serde_json::json!(["FUTURE_KEY"])
    );
    fs::write(&path, "MODE=broken\n").unwrap();
    assert!(parse_config(&path, &mut config, &["mode"]).is_err());
    fs::write(&path, "SCHEMA=+1\n").unwrap();
    assert!(parse_config(&path, &mut config, &[]).is_err());
    fs::write(&path, "QUEUE_NUM=+2000\n").unwrap();
    assert!(parse_config(&path, &mut config, &[]).is_err());
    fs::write(&path, format!("FUTURE_KEY={}\n", "x".repeat(2040))).unwrap();
    assert!(parse_config(&path, &mut config, &[]).is_err());
}

#[test]
#[cfg(unix)]
fn exclusions_validate_before_replacing_and_never_edit_ru_list() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TempDir::new();
    let mut config = Config::default();
    config.state_dir = temp.0.clone();
    config.manager_root = temp.0.clone();
    config.service_path = temp.file("service.sh");
    fs::write(
        &config.service_path,
        "#!/bin/sh\n[ \"$1\" = exclusions-apply ]\n",
    )
    .unwrap();
    fs::set_permissions(&config.service_path, fs::Permissions::from_mode(0o700)).unwrap();
    let path = temp.file("user-cidr.txt");
    fs::create_dir(temp.file("lists")).unwrap();
    let ru = temp.file("lists/ru-cidr.txt");
    fs::write(&ru, "192.0.2.0/24\n").unwrap();
    let route = "/api/exclusions";
    let next = "192.0.2.7 # VPN\n2001:db8:1::/48 # Дом\n";
    let edit = json!({"previous":"","list":next}).to_string();
    assert_eq!(proxy_post(&config, route, &edit).status, 403);
    config.control_enabled = true;
    assert_eq!(
        request(
            &config,
            "POST /api/exclusions HTTP/1.1\r\nHost: router.local\r\nOrigin: http://other\r\n\r\n"
        )
        .0,
        403
    );
    let preview = json!({"preview":true,"previous":"","list":"*.Example.org"});
    assert_eq!(proxy_post(&config, route, &preview.to_string()).status, 200);
    for invalid in [
        json!({"endpoint":"example.org:443"}),
        json!({"domain":"host.com\n1.2.3.4"}),
        json!({"domain":"a.b","endpoint":"1.2.3.4"}),
        json!({"previous":"","list":"1.2.3.4\n::1/129"}),
    ] {
        assert_eq!(proxy_post(&config, route, &invalid.to_string()).status, 400);
    }
    assert!(!path.exists());
    let post = |body: &str| {
        let reply = proxy_post(&config, route, body);
        assert_eq!(
            reply.status,
            202,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            let status = request(
                &config,
                "GET /api/status HTTP/1.1\r\nHost: router.local\r\n\r\n",
            )
            .2;
            if serde_json::from_str::<Value>(&status).unwrap()["snapshot"]["control_state"]
                == "done"
            {
                break;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    post(&edit);
    assert_eq!(proxy_post(&config, route, &edit).status, 409);
    post(r#"{"endpoint":"[2001:db8:1::123]:443"}"#);
    assert_eq!(fs::read_to_string(&path).unwrap(), next);
    post(r#"{"endpoint":"[2001:db8::7]:443"}"#);
    let list = format!("{next}2001:db8::7\n");
    assert_eq!(fs::read_to_string(&path).unwrap(), list);
    fs::remove_file(&ru).unwrap();
    let res = request(
        &config,
        "GET /api/exclusions HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(serde_json::from_str::<Value>(&res.2).unwrap()["list"], list);
    post(r#"{"domain":"Test.EXAMPLE.org."}"#);
    post(r#"{"domain":"cdn.test.example.org"}"#);
    let list = format!("{list}test.example.org\n");
    assert_eq!(r2o_core::cidr::Cidrs::read_text(&temp.0).unwrap(), list);
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .ends_with("#@r2o-host test.example.org\n")
    );
    post(&json!({"previous":list,"list":""}).to_string());
    assert_eq!(fs::read_to_string(&path).unwrap(), "");
    assert!(!ru.exists());
}

#[test]
#[cfg(unix)]
fn policies_use_stable_ids_and_preserve_unrelated_settings() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TempDir::new();
    let mut config = Config::default();
    config.control_enabled = true;
    config.panel_listen = "router.local".into();
    config.manager_root = temp.0.clone();
    config.service_path = temp.file("service.sh");
    config.config_path = temp.file("config");
    let original = "# VPN\nKEENETIC_POLICY='Старое имя'\nMARK=123\nPANEL_LISTEN=192.168.1.1:8090";
    fs::write(&config.config_path, original).unwrap();
    fs::write(&config.service_path,r#"#!/bin/sh
case "$*" in
    "policies exclude A_4,@default") echo '{"policies":[],"mode":"exclude","selected":["A_4","@default"]}' ;;
    "policies-apply") exit 0 ;;
    *) exit 1 ;;
esac
"#).unwrap();
    fs::set_permissions(&config.service_path, fs::Permissions::from_mode(0o700)).unwrap();
    let path = "/api/panel/policies";
    let good = r#"{"mode":"exclude","ids":"A_4,@default"}"#;
    assert_eq!(proxy_post(&config, path, good).status, 404);
    config.keenetic = true;
    if !cfg!(feature = "keenetic") {
        assert_eq!(proxy_post(&config, path, good).status, 404);
        assert_eq!(fs::read_to_string(&config.config_path).unwrap(), original);
        return;
    }
    for invalid in ["", "A;B", "A\nMARK=1", "unknown", "A,missing"] {
        let reply = proxy_post(
            &config,
            path,
            &json!({"mode":"exclude","ids":invalid}).to_string(),
        );
        assert!(matches!(reply.status, 400 | 409));
        assert_eq!(fs::read_to_string(&config.config_path).unwrap(), original);
    }
    assert_eq!(proxy_post(&config, path, good).status, 202);
    assert_eq!(
        fs::read_to_string(&config.config_path).unwrap(),
        "# VPN\nMARK=123\nPANEL_LISTEN=192.168.1.1:8090\nKEENETIC_POLICY_MODE=exclude\nKEENETIC_POLICY=A_4,@default\n"
    );
    parse_config(&temp.file("config"), &mut config, &[]).unwrap();
    assert_eq!(config.mark, "123");
}

#[test]
#[cfg(unix)]
fn rci_token_is_write_only_and_replaceable() {
    use std::os::unix::fs::{MetadataExt, symlink};
    let temp = TempDir::new();
    let mut config = Config::default();
    config.manager_root = temp.0.clone();
    config.control_enabled = true;
    config.panel_listen = "router.local".into();
    fs::create_dir(temp.file("state")).unwrap();
    let file = temp.file("state/rci.token");
    let path = "/api/panel/rci-token";
    let good = r#"{"token":"test-fixture+/="}"#;
    let remove = r#"{"remove":true}"#;
    assert_eq!(proxy_post(&config, path, good).status, 404);
    config.keenetic = true;
    if !cfg!(feature = "keenetic") {
        assert_eq!(proxy_post(&config, path, good).status, 404);
        return;
    }
    config.control_enabled = false;
    assert_eq!(proxy_post(&config, path, good).status, 403);
    config.control_enabled = true;
    let bad_origin = format!(
        "POST {path} HTTP/1.1\r\nHost: router.local\r\nOrigin: http://other.local\r\nContent-Type: application/json\r\n\r\n{good}"
    );
    assert_eq!(handle_request(&config, bad_origin.as_bytes()).status, 403);
    assert!(!file.exists());
    let state = |response: r2o_panel::server::Response, expected: &str| {
        assert_eq!(response.status, 200);
        let raw = String::from_utf8(response.to_http_bytes()).unwrap();
        assert!(raw.contains("Cache-Control: no-store"));
        assert!(!raw.contains("test-fixture"));
        let data: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(data, json!({"state":expected,"explicit":false}));
    };
    let get = || {
        handle_request(
            &config,
            b"GET /api/panel/rci-token HTTP/1.1\r\nHost: router.local\r\n\r\n",
        )
    };
    state(get(), "empty");
    state(proxy_post(&config, path, good), "saved");
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    state(get(), "saved");
    for invalid in ["", "a\nb", "a b", "a\rb", "🙂", &"a".repeat(1025)] {
        let body = json!({"token":invalid}).to_string();
        assert_eq!(proxy_post(&config, path, &body).status, 400);
    }
    assert_eq!(
        proxy_post(&config, path, r#"{"token":"x","remove":true}"#).status,
        400
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "test-fixture+/=");
    fs::write(&file, "bad format").unwrap();
    state(get(), "invalid");
    state(
        proxy_post(&config, path, r#"{"token":"test-fixture-new"}"#),
        "saved",
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "test-fixture-new");
    state(proxy_post(&config, path, remove), "empty");
    assert!(!file.exists());
    let other = temp.file("other");
    fs::write(&other, "unchanged").unwrap();
    symlink(&other, &file).unwrap();
    assert_eq!(proxy_post(&config, path, good).status, 409);
    assert_eq!(proxy_post(&config, path, remove).status, 409);
    assert!(file.is_symlink());
    assert_eq!(fs::read_to_string(other).unwrap(), "unchanged");
}

#[cfg(not(feature = "keenetic"))]
#[test]
fn remote_openwrt_ignores_legacy_keendns_settings() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.manager_root = temp.0.clone();
    config.panel_listen = "router.local".into();
    config.control_enabled = true;
    config.keenetic = true;
    fs::create_dir(temp.file("state")).unwrap();
    let legacy = temp.file("state/panel-keendns.json");
    fs::write(&legacy, "invalid").unwrap();
    let post = proxy_post(&config, "/api/panel/keendns", r#"{"disable":true}"#);
    assert_eq!(post.status, 404);
    assert_eq!(fs::read_to_string(&legacy).unwrap(), "invalid");
    let proxied = b"GET /api/status HTTP/1.1\r\nHost: router.local\r\nX-Real-IP: 192.0.2.1\r\n\r\n";
    assert_monitor(&handle_request(&config, proxied));
}

#[test]
fn remote_access_requires_explicit_consent_and_private_ranges() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.manager_root = temp.0.clone();
    config.panel_listen = "router.local".into();
    config.control_enabled = true;
    fs::create_dir(temp.file("state")).unwrap();
    let path = "/api/panel/access";
    let settings = temp.file("state/panel-access.json");
    for params in [
        json!({"networks":"10.0.0.1"}),
        json!({"networks":"10.0.0.1","accept_risk":false}),
    ] {
        assert_eq!(proxy_post(&config, path, &params.to_string()).status, 403);
    }
    for bad in [
        "",
        "0.0.0.0/0",
        "::/0",
        "192.168.0.1/8",
        "fd42::/6",
        "192.0.2.1",
        "localhost",
        "172.16.0.1/8",
        "10.1.1.1\n::1",
    ] {
        assert_eq!(
            proxy_post(
                &config,
                path,
                &json!({"networks":bad,"accept_risk":true}).to_string()
            )
            .status,
            400
        );
    }
    assert!(!settings.exists());
    let reply = proxy_post(
        &config,
        path,
        r#"{"networks":"10.1.0.0/24\nfd42::1","accept_risk":true}"#,
    );
    assert_eq!(reply.status, 200);
    let value: Value = serde_json::from_slice(&reply.body).unwrap();
    let key = value["key"].as_str().unwrap();
    assert_eq!(key.len(), 48);
    assert!(!fs::read_to_string(&settings).unwrap().contains(key));
    let replace = json!({"any_network":true,"confirm":"ПОДТВЕРЖДАЮ","accept_risk":true});
    assert_eq!(proxy_post(&config, path, &replace.to_string()).status, 409);
    let state = handle_request(
        &config,
        b"GET /api/panel/access HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    let public: Value = serde_json::from_slice(&state.body).unwrap();
    assert_eq!(public["enabled"], true);
    assert!(public.get("key").is_none() && public.get("digest").is_none());
    assert_eq!(handle_request(&config,b"GET /api/panel/access HTTP/1.1\r\nHost: router.local\r\nX-Forwarded-For: 192.168.1.1\r\n\r\n").status,403);
    assert_eq!(proxy_post(&config, path, r#"{"disable":true}"#).status, 200);
    assert_eq!(fs::read_to_string(settings).unwrap(), "null");
}

fn assert_monitor(response: &r2o_panel::server::Response) {
    assert_eq!(response.status, 200);
    let status: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(status["snapshot"]["monitor_only"], true);
    assert_eq!(status["snapshot"]["controls_enabled"], false);
    assert!(status["knowledge"].get("boxes").is_none());
}

#[test]
fn remote_any_network_requires_explicit_consent_key_and_matching_origin() {
    let temp = TempDir::new();
    let make_config = || {
        let mut config = Config::default();
        config.manager_root = temp.0.clone();
        config.panel_listen = "router.local".into();
        config.control_enabled = true;
        config
    };
    fs::create_dir(temp.file("state")).unwrap();
    let config = make_config();
    let file = temp.file("state/panel-access.json");
    let path = "/api/panel/access";
    let word = "ПОДТВЕРЖДАЮ";
    let enable = json!({"any_network":true,"confirm":word,"accept_risk":true}).to_string();
    let forwarded = "X-Forwarded-Proto: https\r\nX-Forwarded-For: 127.0.0.1\r\n";
    let cloudflare =
        format!("{forwarded}CF-Connecting-IP: 192.0.2.1\r\nCF-Access-Jwt-Assertion: test\r\n");
    let host = "panel.example.org:8443";
    let get = |cfg: &Config, name: &str, path: &str, headers: &str| {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {name}\r\n{headers}\r\n");
        handle_request(cfg, req.as_bytes())
    };
    let post = |cfg: &Config, path: &str, origin: &str, headers: &str, body: &str| {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n{headers}Content-Type: application/json\r\n\r\n{body}"
        );
        handle_request(cfg, req.as_bytes())
    };
    assert_eq!(get(&config, host, "/", &cloudflare).status, 200);
    assert_monitor(&get(&config, host, "/api/status", &cloudflare));
    assert_eq!(get(&config, host, path, &cloudflare).status, 403);
    for invalid in [
        json!({"any_network":true,"accept_risk":true}),
        json!({"any_network":true,"confirm":word}),
        json!({"any_network":true,"confirm":"подтверждаю","accept_risk":true}),
        json!({"any_network":true,"confirm":word,"accept_risk":false}),
        json!({"any_network":true,"confirm":word,"accept_risk":true,"networks":"10.2.0.1"}),
    ] {
        assert_eq!(proxy_post(&config, path, &invalid.to_string()).status, 403);
    }
    let origin = format!("https://{host}");
    assert_eq!(
        post(&config, path, &origin, &cloudflare, &enable).status,
        403
    );
    assert!(!file.exists());
    let saved = proxy_post(&config, path, &enable);
    assert_eq!(saved.status, 200);
    let response: Value = serde_json::from_slice(&saved.body).unwrap();
    let key = response["key"].as_str().unwrap();
    assert_eq!(key.len(), 48);
    assert!(!fs::read_to_string(&file).unwrap().contains(key));
    assert_eq!(
        get(&config, "localhost:8443", "/api/status", forwarded).status,
        401
    );
    let login = "/api/panel/login";
    let body = json!({"password":key}).to_string();
    // A restart reloads the mode, but never restores a session.
    let config = make_config();
    assert_eq!(get(&config, host, "/", &cloudflare).status, 200);
    for name in ["router.local", "192.0.2.1:8090", "[2001:db8::1]:8090", host] {
        assert_eq!(get(&config, name, "/api/status", "").status, 401);
    }
    assert_eq!(
        get(&config, "router.local", "/api/status", &cloudflare).status,
        401
    );
    // Forwarding headers are not credentials. The key is still required.
    for proxy in [
        "X-Forwarded-Proto: http\r\n",
        "X-Forwarded-Proto: https\r\nX-Forwarded-Proto: http\r\n",
        "X-Real-IP: 127.0.0.1\r\n",
    ] {
        assert_eq!(get(&config, host, "/api/status", proxy).status, 401);
    }
    for invalid in [
        "panel.example.org/path",
        "example.org:0",
        "*.example.org",
        "user@panel.example.org",
    ] {
        assert_eq!(get(&config, invalid, "/", forwarded).status, 403);
    }
    for invalid in [
        "http://panel.example.org:8443",
        "https://other.example.org",
        "https://panel.example.org",
    ] {
        assert_eq!(post(&config, login, invalid, forwarded, &body).status, 403);
    }
    assert_eq!(
        post(
            &config,
            login,
            &origin,
            forwarded,
            r#"{"password":"wrong"}"#
        )
        .status,
        401
    );
    assert_eq!(post(&config, login, &origin, forwarded, &body).status, 429);
    let config = make_config();
    let session = post(&config, login, &origin, &cloudflare, &body);
    assert_eq!(session.status, 200);
    let cookie = &session
        .headers
        .iter()
        .find(|h| h.0 == "Set-Cookie")
        .unwrap()
        .1;
    assert!(cookie.starts_with("__Host-r2o-panel="));
    for flag in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(cookie.contains(flag));
    }
    let headers = format!(
        "{forwarded}Cookie: {}\r\n",
        cookie.split(';').next().unwrap()
    );
    let status = get(&config, host, "/api/status", &headers);
    assert_eq!(status.status, 200);
    assert!(
        status
            .headers
            .iter()
            .any(|(k, v)| k == "Cache-Control" && v == "no-store")
    );
    assert_eq!(
        get(&config, "other.example.org:8443", "/api/status", &headers).status,
        401
    );
    assert_eq!(
        get(&make_config(), host, "/api/status", &headers).status,
        401
    );
    assert_eq!(
        post(
            &config,
            "/api/control/start",
            "https://other.example.org",
            &headers,
            ""
        )
        .status,
        403
    );
    for route in [path, "/api/panel/keendns", "/api/panel/rci-token"] {
        assert_eq!(get(&config, host, route, forwarded).status, 401);
        assert_eq!(
            post(&config, route, &origin, forwarded, r#"{"disable":true}"#).status,
            401
        );
        assert_eq!(
            post(
                &config,
                route,
                "https://other.example.org",
                &headers,
                r#"{"disable":true}"#
            )
            .status,
            403
        );
        // Keenetic-only routes are absent on this platform, just like LAN.
        assert_eq!(
            get(&config, host, route, &headers).status,
            if route == path { 200 } else { 404 }
        );
    }
    let local = make_config();
    let admin = proxy_post(&local, login, &body);
    let local_cookie = admin
        .headers
        .iter()
        .find(|h| h.0 == "Set-Cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap();
    let state = get(
        &local,
        "router.local",
        path,
        &format!("Cookie: {local_cookie}\r\n"),
    );
    let state: Value = serde_json::from_slice(&state.body).unwrap();
    assert_eq!(state["any_network"], true);
    assert!(state.get("digest").is_none() && state.get("key").is_none());
    assert_eq!(proxy_post(&local, path, r#"{"disable":true}"#).status, 401);
    let disable = format!(
        "POST {path} HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nCookie: {local_cookie}\r\nContent-Type: application/json\r\n\r\n{{\"disable\":true}}"
    );
    assert_eq!(handle_request(&local, disable.as_bytes()).status, 200);
    assert_monitor(&get(&config, host, "/api/status", &headers));
    assert_eq!(get(&config, host, path, &headers).status, 403);
    assert_eq!(get(&config, "router.local", "/api/status", "").status, 200);
    for broken in ["{", r#"{"any_network":true}"#, r#"{"any_network":false}"#] {
        fs::write(&file, broken).unwrap();
        assert_eq!(get(&config, "router.local", "/api/status", "").status, 403);
    }
}

#[cfg(unix)]
#[test]
fn remote_copied_access_is_repaired_only_for_trusted_files() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let temp = TempDir::new();
    let dir = temp.file("state");
    fs::create_dir(&dir).unwrap();
    let chmod = |path: &std::path::Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap()
    };
    chmod(&dir, 0o700);
    let mut config = Config::default();
    config.manager_root = temp.0.clone();
    config.keenetic = true;
    config.panel_listen = "192.168.1.1:8090".into();
    let file = dir.join("panel-access.json");
    let status = |header: &str| {
        let req = format!("GET /api/status HTTP/1.1\r\nHost: 192.168.1.1:8090\r\n{header}\r\n");
        handle_request(&config, req.as_bytes()).status
    };
    let proxy = "X-Real-IP: 192.0.2.7\r\n";
    let keyless = r#"{"any_network":true,"without_key":true}"#;
    let put = |body: &str, mode| {
        fs::write(&file, body).unwrap();
        chmod(&file, mode);
    };
    let mode = || fs::metadata(&file).unwrap().mode() & 0o777;
    for permissions in [0o640, 0o644] {
        let copy = format!("\u{feff}{keyless}\r\n");
        put(&copy, permissions);
        assert_eq!(status(proxy), 200);
        assert_eq!(mode(), 0o600);
        assert_eq!(status(""), 200);
        assert_eq!(fs::read_to_string(&file).unwrap(), copy);
    }
    put(
        r#"{"enabled":true,"keenetic":true,"any_network":true,"networks":null,"without_key":true}"#,
        0o600,
    );
    assert_eq!(status(proxy), 200);
    let keyed =
        json!({"enabled":true,"any_network":true,"without_key":false,"digest":"12".repeat(32)});
    put(&keyed.to_string(), 0o644);
    assert_eq!(status(proxy), 401);
    assert_eq!(mode(), 0o600);
    for invalid in [
        "{",
        r#"{"any_network":true,"without_key":false}"#,
        r#"{"enabled":false,"any_network":true,"without_key":true}"#,
        r#"{"networks":"0.0.0.0/0","without_key":true}"#,
        r#"{"any_network":true,"networks":"10.8.0.2","without_key":true}"#,
        r#"{"any_network":true,"without_key":true,"digest":""}"#,
        r#"{"any_network":true,"without_key":true,"unexpected":true}"#,
    ] {
        put(invalid, 0o644);
        assert_eq!(status(proxy), 403);
        assert_eq!(status(""), 403);
        assert_eq!(mode(), 0o644);
    }
    for permissions in [0o666, 0o664, 0o777] {
        put(keyless, permissions);
        assert_eq!(status(proxy), 403);
        assert_eq!(status(""), 403);
        assert_eq!(mode(), permissions);
    }
    put(keyless, 0o644);
    chmod(&dir, 0o777);
    assert_eq!(status(proxy), 403);
    chmod(&dir, 0o700);
    let link = dir.join("other");
    fs::hard_link(&file, &link).unwrap();
    assert_eq!(status(proxy), 403);
    fs::remove_file(&file).unwrap();
    symlink(&link, &file).unwrap();
    assert_eq!(status(proxy), 403);
    assert_eq!(mode(), 0o644);
}

#[test]
fn remote_change_login_keeps_proxy_access_until_explicit_disable() {
    let dir = TempDir::new();
    fs::create_dir(dir.file("state")).unwrap();
    let panel = || {
        let mut cfg = Config::default();
        cfg.manager_root = dir.0.clone();
        cfg.panel_listen = "router.local".into();
        cfg.control_enabled = true;
        cfg
    };
    let config = panel();
    let path = "/api/panel/access";
    let args = json!({"any_network":true,"confirm":"ПОДТВЕРЖДАЮ","accept_risk":true});
    let action = |cookie: &str, body: &Value| {
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nCookie: {cookie}\r\nContent-Type: application/json\r\n\r\n{body}"
        );
        handle_request(&config, raw.as_bytes())
    };
    let proxy = |target: &str, cookie: &str, body: &str| {
        let raw = format!(
            "{target} HTTP/1.1\r\nHost: router.local\r\nX-Real-IP: 192.0.2.4\r\nCookie: {cookie}\r\nX-R2O-Origin: https://r2o.home.keenetic.pro\r\nAccept: text/html\r\nContent-Type: application/json\r\n\r\n{body}"
        );
        handle_request(&config, raw.as_bytes())
    };
    let cookie = |response: r2o_panel::server::Response| {
        assert_eq!(response.status, 200);
        response
            .headers
            .iter()
            .find(|h| h.0 == "Set-Cookie")
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .to_string()
    };
    let mut change = args.clone();
    change["change_login"] = json!(true);
    change["without_key"] = json!(true);
    assert_eq!(action("", &change).status, 409);
    let response = action("", &args);
    let data: Value = serde_json::from_slice(&response.body).unwrap();
    let login = json!({"password":data["key"]}).to_string();
    let local = cookie(proxy_post(&config, "/api/panel/login", &login));
    assert_eq!(action("", &change).status, 401);
    assert_eq!(
        proxy("POST /api/panel/access", "", &change.to_string()).status,
        401
    );
    let mut invalid = change.clone();
    invalid["confirm"] = json!("нет");
    assert_eq!(action(&local, &invalid).status, 403);
    assert_eq!(proxy("GET /api/status", "", "").status, 401);
    assert_eq!(
        proxy("POST /api/panel/access", &local, &change.to_string()).status,
        200
    );
    assert_eq!(action("", &change).status, 409);
    assert_eq!(proxy("GET /api/status", "", "").status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(dir.file("state/panel-access.json")).unwrap())
            .unwrap(),
        json!({"any_network":true,"without_key":true})
    );
    change["without_key"] = json!(false);
    let response = proxy("POST /api/panel/access", "", &change.to_string());
    assert_eq!(response.status, 200);
    let fresh: Value = serde_json::from_slice(&response.body).unwrap();
    assert_ne!(fresh["key"], data["key"]);
    let disable = json!({"disable":true});
    assert_eq!(action(&local, &disable).status, 401);
    let password = json!({"password":fresh["key"]}).to_string();
    let remote = cookie(proxy("POST /api/panel/login", "", &password));
    assert_eq!(proxy("GET /api/status", &remote, "").status, 200);
    // A restart forgets sessions but reads the latest key from disk.
    let restarted = panel();
    let admin = cookie(proxy_post(&restarted, "/api/panel/login", &password));
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nCookie: {admin}\r\nContent-Type: application/json\r\n\r\n{disable}"
    );
    assert_eq!(handle_request(&restarted, raw.as_bytes()).status, 200);
    for token in ["", &remote] {
        let page = proxy("GET /", token, "");
        assert_eq!(page.status, 200);
        assert!(page.content_type.starts_with("text/html"));
        assert!(
            page.headers
                .iter()
                .any(|(key, value)| key == "Cache-Control" && value == "no-store")
        );
        assert_eq!(
            proxy("POST /api/panel/access", token, &disable.to_string()).status,
            403
        );
        let api = proxy("GET /api/status", token, "");
        assert_monitor(&api);
        assert!(api.content_type.starts_with("application/json"));
    }
    assert_eq!(
        action("", &json!({"networks":"10.8.0.2","accept_risk":true})).status,
        200
    );
    assert_eq!(action("", &change).status, 409);
    let closed = proxy("GET /", "", "");
    assert_eq!(closed.status, 403);
    assert!(String::from_utf8_lossy(&closed.body).contains("Проверить снова"));
}

#[test]
fn remote_without_key_is_explicit_persistent_and_still_checks_origin() {
    let temp = TempDir::new();
    fs::create_dir(temp.file("state")).unwrap();
    let panel = || {
        let mut config = Config::default();
        config.manager_root = temp.0.clone();
        config.state_dir = temp.file("state");
        config.panel_listen = "router.local".into();
        config.control_enabled = true;
        config
    };
    let config = panel();
    let path = "/api/panel/access";
    let file = temp.file("state/panel-access.json");
    for invalid in [
        json!({"any_network":true,"without_key":true,"accept_risk":true}),
        json!({"any_network":true,"without_key":true,"confirm":"ПОДТВЕРЖДАЮ"}),
        json!({"any_network":true,"without_key":"true","confirm":"ПОДТВЕРЖДАЮ","accept_risk":true}),
        json!({"networks":"10.8.0.2","without_key":null,"accept_risk":true}),
    ] {
        assert_eq!(proxy_post(&config, path, &invalid.to_string()).status, 403);
    }
    assert!(!file.exists());
    let enable =
        json!({"any_network":true,"without_key":true,"accept_risk":true,"confirm":"ПОДТВЕРЖДАЮ"});
    let response = proxy_post(&config, path, &enable.to_string());
    assert_eq!(response.status, 200);
    let status: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(status["without_key"], true);
    assert!(status.get("key").is_none() && status.get("digest").is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap(),
        json!({"any_network":true,"without_key":true})
    );

    let config = panel();
    let request = |target: &str, headers: &str| {
        let raw = format!(
            "{target} HTTP/1.1\r\nHost: panel.example.org\r\nX-Forwarded-Proto: https\r\n{headers}\r\n"
        );
        handle_request(&config, raw.as_bytes())
    };
    let home = request("GET /", "");
    assert_eq!(home.status, 200);
    assert!(!String::from_utf8_lossy(&home.body).contains("keendns-login-form"));
    let status = request("GET /api/status", "CF-Connecting-IP: 192.0.2.1\r\n");
    assert_eq!(status.status, 200);
    assert!(!status.headers.iter().any(|(name, _)| name == "Set-Cookie"));
    assert!(
        status
            .headers
            .iter()
            .any(|(k, v)| k == "Cache-Control" && v == "no-store")
    );
    for host in ["192.0.2.1:8090", "[2001:db8::1]:8090", "router.local"] {
        let raw = format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(handle_request(&config, raw.as_bytes()).status, 200);
    }
    let change = "POST /api/diagnostics?enable";
    for bad in [
        "",
        "Origin: https://other.example.org\r\n",
        "Origin: http://panel.example.org\r\n",
    ] {
        assert_eq!(request(change, bad).status, 403);
    }
    let origin = "Origin: https://panel.example.org\r\n";
    assert_eq!(request(change, origin).status, 200);
    for route in [path, "/api/panel/keendns", "/api/panel/rci-token"] {
        assert_eq!(
            request(&format!("GET {route}"), "").status,
            if route == path { 200 } else { 404 }
        );
        assert_eq!(request(&format!("POST {route}"), "").status, 403);
    }
    let local = handle_request(
        &config,
        b"GET /api/panel/access HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&local.body).unwrap()["without_key"],
        true
    );
    assert_eq!(proxy_post(&config, path, r#"{"disable":true}"#).status, 200);
    assert_monitor(&request("GET /api/status", ""));
    assert_eq!(request("GET /api/panel/access", "").status, 403);
    let protected =
        json!({"any_network":true,"without_key":false,"accept_risk":true,"confirm":"ПОДТВЕРЖДАЮ"});
    assert_eq!(
        proxy_post(&config, path, &protected.to_string()).status,
        200
    );
    assert_eq!(request("GET /api/status?without_key=true", "").status, 401);
    for invalid in [
        json!({"any_network":true,"without_key":1}),
        json!({"any_network":true,"without_key":false}),
        json!({"any_network":true,"without_key":true,"digest":""}),
    ] {
        fs::write(&file, invalid.to_string()).unwrap();
        assert_eq!(request("GET /api/status", "").status, 403);
    }
}

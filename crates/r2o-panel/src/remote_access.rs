use super::r2o_write_config_atomically;
use super::{
    Config, Request, Response, json_response, read_open_file, route_request, same_origin,
    static_asset, text_response, warp,
};
#[cfg(feature = "keendns")]
use pbkdf2::pbkdf2_hmac_array;
use r2o_core::cidr::Cidrs;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub(super) const RCI_TOKEN: &str = "/api/panel/rci-token";
const SETTINGS: &str = "/api/panel/keendns";
const LOGIN: &str = "/api/panel/login";
const COOKIE: &str = "__Host-r2o-panel";
const MAX_AGE: u64 = 8 * 60 * 60;
const MAX_SESSIONS: usize = 8;
pub(super) const MAX_BODY: usize = 4096;
const VPN_COOKIE: &str = "r2o-vpn";
const KEY_SETTINGS: &str = "/api/panel/access";
#[cfg(feature = "keendns")]
const ITERATIONS: u32 = 600_000;

struct Access {
    host: String,
    password: Option<Password>,
}

struct Password {
    salt: [u8; 16],
    digest: [u8; 32],
}

impl Password {
    #[cfg(feature = "keendns")]
    fn derive(password: &str, salt: &[u8; 16]) -> [u8; 32] {
        pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), salt, ITERATIONS)
    }
}

struct Session {
    token: [u8; 32],
    salt: [u8; 16],
    peer: Option<IpAddr>,
    secure: bool,
    host: String,
    expires: Instant,
}

#[derive(Default)]
pub(super) struct Sessions {
    active: Vec<Session>,
    next_attempt: Option<Instant>,
    lan: Option<(IpAddr, IpAddr, Instant)>,
}

impl fmt::Debug for Sessions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Sessions").finish_non_exhaustive()
    }
}

impl Access {
    fn path(config: &Config) -> PathBuf {
        config.manager_root.join("state/panel-keendns.json")
    }

    fn load(config: &Config) -> io::Result<Option<Self>> {
        let Some(value) = read_record(&Self::path(config), false)? else {
            return Ok(None);
        };
        let invalid = || io::Error::other("некорректные настройки KeenDNS");
        let host = value["host"]
            .as_str()
            .filter(|host| valid_host(host))
            .ok_or_else(invalid)?;
        let password = match value.get("password") {
            Some(Value::Null) => None,
            Some(record) => Some(Password {
                salt: read_byte_array(&record["salt"]).ok_or_else(invalid)?,
                digest: read_byte_array(&record["digest"]).ok_or_else(invalid)?,
            }),
            None => return Err(invalid()),
        };
        Ok(Some(Self {
            host: host.to_owned(),
            password,
        }))
    }
}
#[cfg(unix)]
fn trusted_state(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no arguments or preconditions.
    let uid = unsafe { libc::geteuid() };
    path.parent()
        .and_then(|dir| dir.symlink_metadata().ok())
        .is_some_and(|dir| dir.is_dir() && dir.uid() == uid && dir.mode() & 0o022 == 0)
}

fn panel_record(config: &Config) -> io::Result<Option<Value>> {
    read_record(&access_path(config), true)
}

fn read_record(path: &std::path::Path, panel: bool) -> io::Result<Option<Value>> {
    let (bytes, metadata, file) = match read_open_file(path, 8192) {
        Ok(data) => data,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    #[cfg(unix)]
    let tighten = {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        if metadata.uid() != uid || metadata.nlink() != 1 {
            return Err(io::Error::other(
                "проверьте владельца и ссылки на файл доступа",
            ));
        }
        let mode = metadata.mode() & 0o7777;
        let extra = mode & 0o077 != 0;
        // Transfers often add read bits. Never trust contents another user
        // could have written, or change permissions through a link.
        if extra && !(panel && matches!(mode, 0o640 | 0o644) && trusted_state(path)) {
            return Err(io::Error::other(
                "небезопасные права файла доступа или каталога state",
            ));
        }
        extra
    };
    #[cfg(not(unix))]
    let _ = (metadata, file);
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    let mut value: Value = serde_json::from_slice(bytes)
        .map_err(|_| io::Error::other("ошибка JSON в файле доступа"))?;
    if panel && !value.is_null() {
        normalize_access(&mut value)?;
    }
    #[cfg(unix)]
    if tighten {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if value["networks"]
            .as_str()
            .is_some_and(|nets| allowed(nets).is_none())
        {
            return Err(io::Error::other("неверный список IP и подсетей VPN"));
        }
        // fchmod the validated descriptor, never a replacement at this path.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        if file.metadata()?.mode() & 0o777 != 0o600 {
            return Err(io::Error::other("не удалось установить права 600"));
        }
    }
    Ok((!value.is_null()).then_some(value))
}

// Accept only unambiguous fields from the panel's own status format. In
// particular, a redacted keyed response can never grant anonymous access.
fn normalize_access(value: &mut Value) -> io::Result<()> {
    let invalid = || io::Error::other("проверьте режим, сети и ключ в panel-access.json");
    let fields = value.as_object_mut().ok_or_else(invalid)?;
    if fields.remove("enabled").is_some_and(|v| v != true)
        || fields.remove("keenetic").is_some_and(|v| !v.is_boolean())
    {
        return Err(invalid());
    }
    if fields.get("any_network") == Some(&Value::Bool(true)) {
        if fields.remove("networks").is_some_and(|v| !v.is_null()) {
            return Err(invalid());
        }
    } else if fields.remove("any_network").is_some_and(|v| v != false)
        || !fields.get("networks").is_some_and(Value::is_string)
    {
        return Err(invalid());
    }
    if fields.get("without_key") == Some(&Value::Bool(false)) {
        fields.remove("without_key");
    }
    if fields.len() != 2 || !(value["without_key"] == true || key_from_record(value).is_some()) {
        return Err(invalid());
    }
    Ok(())
}

fn read_byte_array<const N: usize>(value: &Value) -> Option<[u8; N]> {
    let values = value.as_array()?;
    if values.len() != N {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, value) in bytes.iter_mut().zip(values) {
        *byte = u8::try_from(value.as_u64()?).ok()?;
    }
    Some(bytes)
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    if !r2o_core::random::fill_exact(&mut bytes) {
        return Err(io::Error::other("источник случайных чисел недоступен"));
    }
    Ok(bytes)
}

fn valid_host(host: &str) -> bool {
    r2o_core::telegram_cf::valid_proxy_domain(host)
}

pub(super) fn valid_authority(host: &str) -> bool {
    if host.len() > 259 {
        return false;
    }
    if host
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.port() != 0)
    {
        return true;
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return ip.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let name = match host.split_once(':') {
        Some((name, port))
            if port.parse::<u16>().is_ok_and(|n| n != 0)
                && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            name
        }
        Some(_) => return false,
        None => host,
    };
    valid_host(name)
        || (name.len() <= 63
            && !name.starts_with('-')
            && !name.ends_with('-')
            && name.bytes().any(|b| b.is_ascii_alphabetic())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn private(response: Response) -> Response {
    let mut response = response;
    response
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("Cache-Control"));
    response.header("Cache-Control", "no-store")
}

fn error(status: u16, message: &str) -> Response {
    private(json_response(status, &json!({"message":message})))
}

pub(super) fn route(
    config: &Config,
    mut request: Request<'_>,
    stream: Option<&TcpStream>,
) -> Response {
    let endpoints = if let Some(stream) = stream {
        let (Ok(client), Ok(local)) = (stream.peer_addr(), stream.local_addr()) else {
            return denied();
        };
        Some((client.ip().to_canonical(), local.ip().to_canonical()))
    } else {
        None
    };
    let panel_host = warp::panel_host(config, &request, stream);
    if let Some(response) = restrict(config, &mut request, panel_host, endpoints) {
        if response.status == 403
            && request.method == "GET"
            && request.path == "/"
            && request.header("Accept").is_some_and(|v| {
                v.split(',').any(|mime| {
                    mime.split(';')
                        .next()
                        .is_some_and(|name| name.trim().eq_ignore_ascii_case("text/html"))
                })
            })
        {
            // The closed panel must not need cookies, assets or a privileged endpoint.
            return private(Response::new(
                403,
                "text/html; charset=utf-8",
                include_str!("access-denied.html"),
            ));
        }
        return response;
    }
    let proxied = request.https_proxy || request.remote;
    let response = route_request(config, request, stream);
    if proxied { private(response) } else { response }
}

// A monitor has a separate allowlist: several other GET endpoints expose
// configuration, per-client activity or downloadable reports.
fn monitor(config: &Config, request: &Request<'_>) -> Response {
    if request.method != "GET" || !request.unique_header("Host").is_some_and(valid_authority) {
        return denied();
    }
    private(match request.path {
        "/api/status" => super::api_status(config, "", true),
        "/" => super::panel_asset(config, request),
        path if path.starts_with("/assets/") => super::panel_asset(config, request),
        _ => return denied(),
    })
}

fn restrict(
    config: &Config,
    request: &mut Request<'_>,
    panel_host: bool,
    endpoints: Option<(IpAddr, IpAddr)>,
) -> Option<Response> {
    let host = request.unique_header("Host");
    if host.is_none() && request.header("Host").is_some() {
        return Some(error(400, "Дублированный Host"));
    }
    let local_proxy = endpoints.is_some_and(|(peer, local)| peer.is_loopback() || peer == local);
    // A reverse proxy on the router can strip all forwarding headers.
    let router_proxy = local_proxy && (config.keenetic || config.openwrt);
    let dns_host = host
        .and_then(|host| host.split(':').next())
        .filter(|host| valid_host(host));
    let proxy_header = [
        "Forwarded",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Real-IP",
        "CF-Connecting-IP",
        "CF-Access-Jwt-Assertion",
        "CF-Visitor",
    ]
    .iter()
    .any(|name| request.header(name).is_some());
    let setup = matches!(request.path, SETTINGS | KEY_SETTINGS | RCI_TOKEN);
    let public_host = dns_host.is_some() && !panel_host;
    let access = match panel_record(config) {
        Ok(value) => value,
        Err(_) => return Some(denied()),
    };
    let full_access = access.as_ref().filter(|v| v["any_network"] == true);
    let any = full_access.is_some();
    let proxied = proxy_header
        || public_host && (endpoints.is_some() || any)
        || !any
            && (router_proxy && request.header("Sec-Fetch-Site").is_some()
                || request
                    .header("X-R2O-Origin")
                    .is_some_and(|origin| origin.starts_with("https://")));
    if !any && (proxied || router_proxy || config.keenetic && dns_host.is_some()) {
        // The manager's loopback readiness check needs no update data.
        if router_proxy && !proxied && request.method == "GET" && request.path == "/api/update" {
            return Some(private(json_response(200, &json!({}))));
        }
        let legacy = if cfg!(feature = "keenetic") && config.keenetic {
            match Access::load(config) {
                Ok(access) => access,
                Err(_) => return Some(error(503, "Настройки доступа KeenDNS недоступны")),
            }
        } else {
            None
        };
        // The old password can only be used for its configured HTTPS name.
        // Accept a forwarded name only from the router's own proxy when it
        // rewrites Host to the actual panel listener.
        let authority = if local_proxy && panel_host && request.header("X-Forwarded-Host").is_some()
        {
            request.unique_header("X-Forwarded-Host")
        } else {
            host
        };
        let exact = legacy.as_ref().is_some_and(|access| {
            authority.is_some_and(|host| {
                host.strip_suffix(":443")
                    .unwrap_or(host)
                    .eq_ignore_ascii_case(&access.host)
            })
        });
        if exact || proxied || router_proxy {
            if access.is_none() && legacy.as_ref().is_none_or(|a| a.password.is_none()) {
                return Some(monitor(config, request));
            }
            let Some(password) = legacy
                .as_ref()
                .filter(|_| exact && local_proxy && !setup)
                .and_then(|a| a.password.as_ref())
            else {
                return Some(denied());
            };
            request.keendns_host = authority;
            request.https_proxy = true;
            return require_login(config, request, password, None);
        }
    }

    // Only the explicit any-network mode extends full panel rights beyond
    // LAN. Its login and origin checks below also cover the settings APIs.
    if setup && (!config.control_enabled || !any && !panel_host) {
        return Some(denied());
    }
    // Forwarding headers never determine which peer gets a VPN session.
    let peer = endpoints.map(|(ip, _)| ip);
    if !any
        && !local_proxy
        && let Some((ip, local)) = endpoints
    {
        // An SSTP address can share the LAN prefix. The list takes precedence.
        if let Some(value) = vpn_access(access.as_ref(), ip) {
            if setup || !panel_host || !private_ip(local) {
                return Some(denied());
            }
            request.remote = true;
            return check_access(config, request, value, peer);
        }
        if !same_lan(config, ip, local) {
            return Some(if access.is_none() {
                monitor(config, request)
            } else {
                denied()
            });
        }
    }
    // A proxy can be a LAN peer even with no forwarding headers. Apply
    // the selected login policy to every connection, including LAN.
    if let Some(value) = full_access {
        // Forwarding headers describe individual hops, not the browser's
        // scheme. Their presence, contents and order never grant access.
        if !host.is_some_and(valid_authority) {
            return Some(denied());
        }
        request.any_network = true;
        request.https_proxy = proxied;
        request.remote = true;
        let reply = check_access(config, request, value, peer);
        if reply.is_some() || !setup {
            return reply;
        }
    }
    if setup {
        if request.path == RCI_TOKEN {
            #[cfg(all(unix, feature = "keenetic"))]
            return Some(rci_settings(config, request));
            #[cfg(not(all(unix, feature = "keenetic")))]
            return Some(text_response(404, "not found\n"));
        }
        return Some(settings(config, request, peer, access.as_ref()));
    }
    None
}

fn denied() -> Response {
    error(403, "Доступ к панели из этой сети закрыт")
}

fn check_access(
    config: &Config,
    request: &Request<'_>,
    value: &Value,
    peer: Option<IpAddr>,
) -> Option<Response> {
    // Missing or damaged key material must never enable anonymous access.
    match value.get("without_key") {
        Some(Value::Bool(true)) if value.as_object().is_some_and(|v| v.len() == 2) => {
            check_origin(request)
        }
        None => match key_from_record(value) {
            Some(password) => require_login(config, request, &password, peer),
            None => Some(denied()),
        },
        _ => Some(denied()),
    }
}

fn check_origin(request: &Request<'_>) -> Option<Response> {
    (request.method != "GET" && !same_origin(request))
        .then(|| error(403, "Управление разрешено только с этой панели"))
}

fn require_login(
    config: &Config,
    request: &Request<'_>,
    password: &Password,
    peer: Option<IpAddr>,
) -> Option<Response> {
    if request.path == LOGIN
        || (!request.remote && peer.is_none() && request.path == "/api/panel/keendns/login")
    {
        return Some(login(config, request, password, peer));
    }
    if authenticated(config, request, password, peer) {
        return check_origin(request);
    }
    Some(match (request.method, request.path) {
        ("GET", "/") => private(static_asset(
            config,
            request,
            "keendns-login.html",
            "text/html; charset=utf-8",
        )),
        ("GET", "/assets/keendns-login.js") => private(static_asset(
            config,
            request,
            "keendns-login.js",
            "application/javascript; charset=utf-8",
        )),
        ("GET", "/assets/panel.css") => private(static_asset(
            config,
            request,
            "panel.css",
            "text/css; charset=utf-8",
        )),
        route => {
            let login = error(401, "Войдите в панель");
            match route {
                ("GET", "/api/status") if request.any_network => login.header("X-R2O-Panel", "key"),
                ("GET", "/api/update") => login.header("X-R2O-Panel", "login-required"),
                _ => login,
            }
        }
    })
}

// Only after checking the configured VPN list and ruling out a LAN client.
fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_private()
                || (u32::from(v) >> 22) == (u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) >> 22)
        }
        IpAddr::V6(v) => v.is_unique_local(),
    }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u32::from(v).into(),
        IpAddr::V6(v) => v.into(),
    }
}

// Compare with the subnet of the address actually serving this connection.
// Point-to-point links are never a trusted LAN. Ignore unrelated interfaces.
#[cfg(target_os = "linux")]
fn lan_mask(local: IpAddr, peer: IpAddr) -> Option<u128> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut list = std::ptr::null_mut();
    // SAFETY: getifaddrs owns the linked list until freeifaddrs. Both pointers
    // are checked and the address family selects the matching sockaddr type.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return None;
        }
        let mut node = list;
        let mut result = None;
        while let Some(ifa) = node.as_ref() {
            node = ifa.ifa_next;
            let read = |addr: *const libc::sockaddr| match (*addr).sa_family as i32 {
                libc::AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                    (*(addr.cast::<libc::sockaddr_in>()))
                        .sin_addr
                        .s_addr
                        .to_ne_bytes(),
                ))),
                libc::AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(
                    (*(addr.cast::<libc::sockaddr_in6>())).sin6_addr.s6_addr,
                ))),
                _ => None,
            };
            if ifa.ifa_flags & libc::IFF_POINTOPOINT as u32 != 0 {
                // Some SSTP pools share the LAN prefix. The kernel knows
                // which remote address belongs to a point-to-point link.
                if !ifa.ifa_ifu.is_null() && read(ifa.ifa_ifu) == Some(peer) {
                    result = None;
                    break;
                }
            } else if !ifa.ifa_addr.is_null()
                && !ifa.ifa_netmask.is_null()
                && read(ifa.ifa_addr) == Some(local)
            {
                result = read(ifa.ifa_netmask)
                    .filter(|m| m.is_ipv4() == local.is_ipv4())
                    .map(bits);
            }
        }
        libc::freeifaddrs(list);
        result.filter(|m| *m != 0)
    }
}
#[cfg(not(target_os = "linux"))]
fn lan_mask(_: IpAddr, _: IpAddr) -> Option<u128> {
    None
}

fn same_lan(config: &Config, ip: IpAddr, local: IpAddr) -> bool {
    if !private_ip(local) || !private_ip(ip) || local.is_ipv4() != ip.is_ipv4() {
        return false;
    }
    let mut sessions = config.remote_sessions.lock().expect("сеансы панели");
    let now = Instant::now();
    if sessions
        .lan
        .is_some_and(|(addr, client, until)| (addr, client) == (local, ip) && until > now)
    {
        return true;
    }
    // A VPN client never gains local management rights, even without a key.
    if lan_mask(local, ip).is_some_and(|mask| (bits(local) ^ bits(ip)) & mask == 0) {
        sessions.lan = Some((local, ip, now + Duration::from_secs(5)));
        return true;
    }
    false
}

fn allowed(text: &str) -> Option<Cidrs> {
    if text.len() > 2048 || text.contains('#') {
        return None;
    }
    for line in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let (addr, prefix) = line.split_once('/').unwrap_or((line, ""));
        let ip = addr.parse::<IpAddr>().ok()?;
        let min = match ip {
            IpAddr::V4(v)
                if (u32::from(v) >> 22)
                    == (u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) >> 22) =>
            {
                10
            }
            IpAddr::V4(v) if v.is_private() => match v.octets()[0] {
                10 => 8,
                172 => 12,
                _ => 16,
            },
            IpAddr::V6(v) if v.is_unique_local() => 7,
            _ => return None,
        };
        if !prefix.is_empty() && prefix.parse::<u8>().ok()? < min {
            return None;
        }
    }
    Cidrs::user(text).ok().filter(|c| !c.is_empty())
}

fn access_path(config: &Config) -> PathBuf {
    config.manager_root.join("state/panel-access.json")
}

fn vpn_access(access: Option<&Value>, ip: IpAddr) -> Option<&Value> {
    let value = access?;
    allowed(value["networks"].as_str()?)?
        .contains(ip)
        .then_some(value)
}

fn key_from_record(value: &Value) -> Option<Password> {
    let mut digest = [0; 32];
    hex::decode_to_slice(value["digest"].as_str()?, &mut digest).ok()?;
    Some(Password {
        salt: digest[..16].try_into().ok()?,
        digest,
    })
}

#[cfg(all(unix, feature = "keenetic"))]
fn rci_settings(config: &Config, request: &Request<'_>) -> Response {
    use r2o_core::rci;
    use std::fs;

    if !config.keenetic {
        return text_response(404, "not found\n");
    }
    if request.query_present || !matches!(request.method, "GET" | "POST") {
        return error(400, "Некорректный запрос");
    }
    let path = config.manager_root.join(rci::PANEL_FILE);
    let explicit = rci::configured_file();
    // Путь никогда не берём из HTTP. Указанный вручную сторонний файл
    // не открываем для редактирования и не удаляем.
    if explicit.as_ref().is_some_and(|p| *p != path) {
        return if request.method == "GET" {
            private(json_response(200, &json!({"state":"external"})))
        } else {
            error(409, "Файл токена задан в конфигурации")
        };
    }
    if !fs::symlink_metadata(config.manager_root.join("state")).is_ok_and(|m| m.is_dir()) {
        return error(500, "Каталог настроек R2O недоступен");
    }
    let exists = match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        _ => return error(409, "Проверьте файл токена RCI на роутере"),
    };
    let status = |state: &str| {
        private(json_response(
            200,
            &json!({"state":state,"explicit":explicit.is_some()}),
        ))
    };
    if request.method == "GET" {
        return status(if !exists {
            "empty"
        } else if rci::read_token(&path).is_ok() {
            "saved"
        } else {
            "invalid"
        });
    }
    if !same_origin(request) {
        return denied();
    }
    let Some(input) = json_input(request).filter(|v| v.len() == 1) else {
        return error(400, "Некорректные параметры токена");
    };
    if input.get("remove") == Some(&Value::Bool(true)) {
        if exists && fs::remove_file(&path).is_err() {
            return error(500, "Не удалось удалить токен RCI");
        }
        return status("empty");
    }
    let Some(token) = input
        .get("token")
        .and_then(Value::as_str)
        .filter(|s| rci::valid_token(s))
    else {
        return error(400, "Вставьте только токен, без пробелов и переносов строк");
    };
    if r2o_write_config_atomically(&path, token.as_bytes(), None, "rci").is_err() {
        return error(500, "Не удалось сохранить токен RCI");
    }
    status("saved")
}

fn settings(
    config: &Config,
    request: &Request<'_>,
    admin: Option<IpAddr>,
    expected: Option<&Value>,
) -> Response {
    let legacy = request.path == SETTINGS;
    if legacy && (!cfg!(feature = "keenetic") || !config.keenetic) {
        return text_response(404, "not found\n");
    }
    if request.method == "GET" {
        if legacy {
            return match Access::load(config) {
                Ok(a) => private(json_response(
                    200,
                    &json!({"enabled":a.is_some_and(|v|v.password.is_some())}),
                )),
                Err(_) => denied(),
            };
        }
        return private(json_response(
            200,
            &json!({
                "enabled": expected.is_some(),
                "any_network": expected.is_some_and(|v|v["any_network"] == true),
                "without_key": expected.is_some_and(|v|v["without_key"] == true),
                "networks": expected.and_then(|v|v["networks"].as_str()),
                "keenetic": config.keenetic,
            }),
        ));
    }
    if request.method != "POST" || !same_origin(request) {
        return denied();
    }
    let Some(mut input) = json_input(request) else {
        return error(400, "Некорректные настройки доступа");
    };
    let mut sessions = config.remote_sessions.lock().expect("сеансы панели");
    // The policy used to authenticate this request must still be current.
    let Ok(current) = panel_record(config) else {
        return denied();
    };
    if current.as_ref() != expected {
        return error(409, "Режим изменился. Обновите страницу.");
    }
    if input.len() == 1 && input.get("disable") == Some(&Value::Bool(true)) {
        let result = if legacy {
            Access::load(config).and_then(|access| match access {
                Some(a) => r2o_write_config_atomically(
                    &Access::path(config),
                    &serde_json::to_vec(&json!({"host":a.host,"password":null}))?,
                    None,
                    "disable",
                ),
                None => Ok(()),
            })
        } else {
            disable_access(config)
        };
        if result.is_err() {
            return error(500, "Не удалось выключить доступ");
        }
        *sessions = Sessions::default();
        return private(json_response(200, &json!({"enabled":false})));
    }
    if legacy || input.get("accept_risk") != Some(&Value::Bool(true)) {
        return denied();
    }
    let change_login = match input.remove("change_login") {
        None => false,
        Some(Value::Bool(true)) if input.contains_key("without_key") => true,
        _ => return denied(),
    };
    let without_key = match input.remove("without_key") {
        None => false,
        Some(Value::Bool(flag)) => flag,
        _ => return denied(),
    };
    let (any, replace_any) = match input.get("any_network") {
        Some(Value::Bool(true))
            if input.len() == 3
                && input.get("confirm").and_then(Value::as_str) == Some("ПОДТВЕРЖДАЮ") =>
        {
            (true, false)
        }
        None if input.len() == 2 => (false, false),
        // Replace full access with a validated VPN list in one write.
        // Disabling it first would lock the remote administrator out.
        None if request.any_network
            && !change_login
            && input.len() == 3
            && input.get("replace_any") == Some(&Value::Bool(true)) =>
        {
            (false, true)
        }
        _ => return denied(),
    };
    if change_login {
        if !any
            || !request.any_network
            || expected.is_some_and(|old| (old["without_key"] == true) == without_key)
        {
            return error(409, "Режим изменился. Обновите страницу.");
        }
    } else if current.is_some() && !replace_any {
        return error(409, "Режим доступа уже включён");
    }
    let stored = if any {
        json!({"any_network":true})
    } else {
        let networks = input
            .get("networks")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(ranges) = allowed(networks) else {
            return error(400, "Укажите IP или подсеть VPN, по одному на строку");
        };
        if !replace_any && admin.is_some_and(|ip| ranges.contains(ip)) {
            return error(400, "Уберите свой IP из списка VPN");
        }
        json!({"networks":networks})
    };
    let mut reply = json!({
        "enabled": true, "any_network": any, "networks": stored["networks"],
        "without_key": without_key,
    });
    match save_access(config, stored, without_key) {
        Ok(Some(key)) => reply["key"] = Value::String(key),
        Ok(None) => {}
        Err(_) => return error(500, "Не удалось сохранить доступ"),
    }
    *sessions = Sessions::default();
    private(json_response(200, &reply))
}

fn save_access(
    config: &Config,
    mut stored: Value,
    without_key: bool,
) -> io::Result<Option<String>> {
    let key = if without_key {
        stored["without_key"] = Value::Bool(true);
        None
    } else {
        let key = hex::encode(random::<24>()?);
        stored["digest"] = Value::String(hex::encode(Sha256::digest(key.as_bytes())));
        Some(key)
    };
    r2o_write_config_atomically(
        &access_path(config),
        &serde_json::to_vec(&stored)?,
        None,
        "access",
    )?;
    Ok(key)
}

pub(crate) fn access_status(config: &Config) -> io::Result<()> {
    println!("{}", access_path(config).display());
    let Some(value) = panel_record(config)? else {
        println!("Режимы доступа по IP и из любых сетей выключены");
        return Ok(());
    };
    if let Some(networks) = value["networks"].as_str() {
        if allowed(networks).is_none() {
            return Err(io::Error::other("неверный список IP и подсетей VPN"));
        }
        println!("Вход по списку IP и подсетей VPN");
    } else {
        println!("Вход из любых сетей");
    }
    println!(
        "{}",
        if value["without_key"] == true {
            "Ключ отключён"
        } else {
            "Требуется ключ R2O"
        }
    );
    Ok(())
}

fn disable_access(config: &Config) -> io::Result<()> {
    r2o_write_config_atomically(&access_path(config), b"null", None, "disable")
}

pub(crate) enum AccessChange {
    Key,
    WithoutKey,
    Off,
}

// Local CLI only. Never use an unsafe file as the source for recovery.
pub(crate) fn change_access(config: &Config, change: AccessChange) -> io::Result<Option<String>> {
    let path = access_path(config);
    #[cfg(unix)]
    if !trusted_state(&path) {
        return Err(io::Error::other(
            "проверьте владельца и права каталога state",
        ));
    }
    match path.symlink_metadata() {
        Ok(meta) if !meta.is_file() => {
            return Err(io::Error::other("ожидается обычный файл доступа"));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    if matches!(change, AccessChange::Off) {
        // Only undo the red switch. Never clear a VPN list or a damaged policy.
        if panel_record(config)?.is_some_and(|v| v["any_network"] == true) {
            disable_access(config)?;
        }
        return Ok(None);
    }
    save_access(
        config,
        json!({"any_network":true}),
        matches!(change, AccessChange::WithoutKey),
    )
}

pub(super) fn json_input(request: &Request<'_>) -> Option<Map<String, Value>> {
    if request.body.len() > MAX_BODY
        || request.header("Transfer-Encoding").is_some()
        || request.header("Content-Length").is_some()
            && request
                .unique_header("Content-Length")
                .and_then(|v| v.parse::<usize>().ok())
                != Some(request.body.len())
        || request.query_present
        || !request
            .unique_header("Content-Type")
            .is_some_and(|value| value.split(';').next() == Some("application/json"))
    {
        return None;
    }
    match serde_json::from_slice(request.body).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}

#[cfg(feature = "keendns")]
fn valid_password(password: &str) -> bool {
    password.len() <= 128
        && password.chars().count() >= 12
        && !password.chars().any(char::is_control)
}

fn login(
    config: &Config,
    request: &Request<'_>,
    password: &Password,
    peer: Option<IpAddr>,
) -> Response {
    if request.method != "POST" {
        return text_response(405, "method not allowed\n");
    }
    if !same_origin(request) {
        return error(403, "Откройте панель по её адресу");
    }
    let Some(input) = json_input(request) else {
        return error(400, "Некорректный запрос входа");
    };
    let Some(candidate) = input
        .get("password")
        .and_then(Value::as_str)
        .filter(|_| input.len() == 1)
    else {
        return error(400, "Некорректный запрос входа");
    };
    let now = Instant::now();
    let mut sessions = config.remote_sessions.lock().expect("сеансы панели");
    if sessions.next_attempt.is_some_and(|next| now < next) {
        return error(429, "Повторите попытку через несколько секунд").header("Retry-After", "3");
    }
    sessions.next_attempt = Some(now + Duration::from_secs(3));
    drop(sessions);
    let verified = if request.remote || peer.is_some() {
        let hash: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
        bool::from(hash.ct_eq(&password.digest))
    } else {
        #[cfg(feature = "keendns")]
        {
            valid_password(candidate)
                && bool::from(Password::derive(candidate, &password.salt).ct_eq(&password.digest))
        }
        #[cfg(not(feature = "keendns"))]
        {
            false
        }
    };
    if !verified {
        return error(401, "Неверный ключ или пароль");
    }
    let Ok(token) = random() else {
        return error(500, "Не удалось создать сеанс");
    };
    let mut sessions = config.remote_sessions.lock().expect("сеансы панели");
    sessions.active.retain(|session| session.expires > now);
    if sessions.active.len() == MAX_SESSIONS {
        sessions.active.remove(0);
    }
    // A proxy can rewrite Host and omit the external scheme. The browser
    // sends its own origin on login, even if subsequent GETs contain neither.
    let secure = if request.any_network
        && let Some(origin) = request
            .unique_header("X-R2O-Origin")
            .or_else(|| request.unique_header("Origin"))
    {
        origin.starts_with("https://")
    } else {
        request.https_proxy
    };
    sessions.active.push(Session {
        secure,
        token,
        peer,
        salt: password.salt,
        host: request.panel_authority().unwrap_or_default().into(),
        expires: now + Duration::from_secs(MAX_AGE),
    });
    let (name, secure) = if secure {
        (COOKIE, " Secure;")
    } else {
        (VPN_COOKIE, "")
    };
    private(json_response(200, &json!({"ok":true}))).header(
        "Set-Cookie",
        format!(
            "{name}={}; Path=/; Max-Age={MAX_AGE};{secure} HttpOnly; SameSite=Strict",
            hex::encode(token)
        ),
    )
}

fn authenticated(
    config: &Config,
    request: &Request<'_>,
    password: &Password,
    peer: Option<IpAddr>,
) -> bool {
    let Some(cookies) = request.unique_header("Cookie") else {
        return false;
    };
    let read = |name| {
        let value = cookies
            .split(';')
            .filter_map(|cookie| cookie.trim().split_once('='))
            .find_map(|(key, value)| (key == name).then_some(value))?;
        let mut token = [0; 32];
        hex::decode_to_slice(value, &mut token).ok()?;
        Some(token)
    };
    let tls = read(COOKIE);
    let plain = read(VPN_COOKIE);
    if tls.is_none() && plain.is_none() {
        return false;
    }
    let Some(host) = request.panel_authority() else {
        return false;
    };
    let now = Instant::now();
    config
        .remote_sessions
        .lock()
        .expect("сеансы панели")
        .active
        .iter()
        .any(|session| {
            let token = if session.secure { tls } else { plain };
            (request.any_network || session.secure == request.https_proxy)
                && session.expires > now
                && session.peer == peer
                && session.host.eq_ignore_ascii_case(host)
                && session.salt == password.salt
                && token.is_some_and(|token| session.token.ct_eq(&token).into())
        })
}

#[cfg(feature = "keendns")]
#[test]
fn password_digest_is_compatible_with_pbkdf2_sha256() {
    let digest = Password::derive("keendns-test-password", b"0123456789abcdef");
    assert_eq!(
        hex::encode(digest),
        "7ccc5772ebc4aae2642f4de7ec6655e6fa9909bbef151a9bfefc5a4ff94d8090"
    );
}

#[cfg(all(test, feature = "keendns"))]
pub(super) fn legacy_fixture(config: &Config) {
    let salt = [1u8; 16];
    let digest = Password::derive("long-password-129", &salt);
    let value = json!({"host":"r2o.home.keenetic.pro","password":{"salt":salt,"digest":digest}});
    r2o_write_config_atomically(
        &Access::path(config),
        value.to_string().as_bytes(),
        None,
        "fixture",
    )
    .unwrap();
}

#[test]
fn remote_monitor_uses_the_same_read_only_routes_on_all_networks() {
    let root =
        std::env::temp_dir().join(format!("r2o-view-{}", hex::encode(random::<8>().unwrap())));
    std::fs::create_dir_all(root.join("state")).unwrap();
    std::fs::write(
        root.join("config"),
        "TG_ENABLED=0\nTG_MODE=local\nTG_CF_WORKER_DOMAIN=private.example\n",
    )
    .unwrap();
    for keenetic in [true, false] {
        let config = Config {
            keenetic,
            openwrt: !keenetic,
            config_path: root.join("config"),
            version: "R2O 15.12.2026 (abcdef0)".into(),
            telegram_pid_path: root.join("absent.pid"),
            control_enabled: true,
            manager_root: root.clone(),
            live_path: root.join("live"),
            ..Config::default()
        };
        let request = |target: &str, peer: &str, local: &str, host: &str, extra: &str| {
            let raw = format!("{target} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n");
            let mut req = Request::parse(raw.as_bytes()).unwrap();
            let endpoints = (peer.parse().unwrap(), local.parse().unwrap());
            restrict(&config, &mut req, host == local, Some(endpoints)).expect("remote request")
        };
        for (peer, local, host, headers) in [
            ("10.8.0.3", "192.168.1.1", "192.168.1.1", ""),
            ("100.72.0.2", "172.20.0.1", "router", ""),
            ("fd42:abcd::2", "fd42::1", "[fd42::1]:8090", ""),
            ("2001:db8:1::2", "2001:db8:2::1", "[2001:db8:2::1]", ""),
            ("198.51.100.5", "192.168.1.1", "203.0.113.1:8080", ""),
            ("10.8.0.3", "192.168.1.1", "vpn.example.org", ""),
            (
                "192.168.1.2",
                "192.168.1.1",
                "192.168.1.1",
                "X-Forwarded-For: 10.8.0.3\r\n",
            ),
            ("127.0.0.1", "127.0.0.1", "127.0.0.1", ""),
        ] {
            let send = |target| request(target, peer, local, host, headers);
            assert_eq!(send("GET /").status, 200);
            assert_eq!(send("GET /assets/panel.js").status, 200);
            let status = send("GET /api/status");
            assert_eq!(status.status, 200);
            let data: Value = serde_json::from_slice(&status.body).unwrap();
            assert_eq!(data["snapshot"]["monitor_only"], true);
            assert_eq!(data["snapshot"]["controls_enabled"], false);
            let snap = &data["snapshot"];
            assert_eq!(snap["version"], config.version);
            assert_eq!(snap["telegram_status"], "stopped");
            assert!(snap.get("telegram_stats").is_none());
            assert!(snap.get("telegram_worker_domains").is_none());
            assert!(!String::from_utf8_lossy(&status.body).contains("private.example"));
            for path in [
                "GET /api/panel/access",
                "GET /api/telegram/history",
                "GET /tunnel/stats",
                "GET /api/diagnostics",
                "POST /api/control/start",
                "POST /api/panel/access",
                "POST /api/panel/rci-token",
            ] {
                assert_eq!(send(path).status, 403, "{peer} {path}");
            }
        }
        let status = |ip| request("GET /api/status", ip, "192.168.1.1", "192.168.1.1", "");
        let path = access_path(&config);
        r2o_write_config_atomically(
            &path,
            br#"{"networks":"10.8.0.2","without_key":true}"#,
            None,
            "fixture",
        )
        .unwrap();
        assert_eq!(status("10.8.0.3").status, 403);
        std::fs::remove_file(path).unwrap();
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn vpn_key_and_cookie_are_scoped_to_the_allowed_peer() {
    let mut config = Config::default();
    config.manager_root =
        std::env::temp_dir().join(format!("r2o-vpn-{}", hex::encode(random::<8>().unwrap())));
    std::fs::create_dir_all(config.manager_root.join("state")).unwrap();
    let peer = "10.2.0.1".parse().unwrap();
    let other = "10.2.0.2".parse().unwrap();
    let saved = || panel_record(&config).unwrap();
    assert!(vpn_access(saved().as_ref(), peer).is_none());
    let set=Request::parse(b"POST /api/panel/access HTTP/1.1\r\nHost: router\r\nOrigin: http://router\r\nContent-Type: application/json\r\n\r\n{\"networks\":\"10.2.0.0/24\\nfd42::1\",\"accept_risk\":true}").unwrap();
    assert_eq!(settings(&config, &set, Some(peer), None).status, 400);
    let data: Value = serde_json::from_slice(&settings(&config, &set, None, None).body).unwrap();
    let key = vpn_access(saved().as_ref(), peer)
        .and_then(key_from_record)
        .unwrap();
    assert!(vpn_access(saved().as_ref(), "fd42::1".parse().unwrap()).is_some());
    assert!(vpn_access(saved().as_ref(), "10.2.1.1".parse().unwrap()).is_none());
    let get = Request::parse(b"GET /api/status HTTP/1.1\r\nHost: router\r\n\r\n").unwrap();
    assert_eq!(
        require_login(&config, &get, &key, Some(peer))
            .unwrap()
            .status,
        401
    );
    let raw = format!(
        "POST {LOGIN} HTTP/1.1\r\nHost: router\r\nOrigin: http://router\r\nContent-Type: application/json\r\n\r\n{}",
        json!({"password":data["key"]})
    );
    let login = Request::parse(raw.as_bytes()).unwrap();
    let reply = require_login(&config, &login, &key, Some(peer)).unwrap();
    assert_eq!(reply.status, 200);
    let cookie = reply
        .headers
        .iter()
        .find(|h| h.0 == "Set-Cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap();
    let raw = format!("GET /api/status HTTP/1.1\r\nHost: router\r\nCookie: {cookie}\r\n\r\n");
    let req = Request::parse(raw.as_bytes()).unwrap();
    assert!(require_login(&config, &req, &key, Some(peer)).is_none());
    assert!(!authenticated(&config, &req, &key, Some(other)));
    assert!(!authenticated(&config, &req, &key, None));
    let disable = Request::parse(b"POST /api/panel/access HTTP/1.1\r\nHost: router\r\nOrigin: http://router\r\nContent-Type: application/json\r\n\r\n{\"disable\":true}").unwrap();
    assert_eq!(
        settings(&config, &disable, None, saved().as_ref()).status,
        200
    );
    assert!(!authenticated(&config, &req, &key, Some(peer)));
    std::fs::remove_dir_all(&config.manager_root).unwrap();
}

#[test]
fn vpn_without_key_still_requires_an_allowed_client_and_same_origin() {
    let config = Config::default();
    let value = json!({"networks":"10.8.0.2\nfd42::/64","without_key":true});
    for addr in ["10.8.0.3", "fd43::1"] {
        assert!(vpn_access(Some(&value), addr.parse().unwrap()).is_none());
    }
    for addr in ["10.8.0.2", "fd42::4"] {
        let peer = addr.parse().unwrap();
        let scoped = vpn_access(Some(&value), peer).unwrap();
        let get = Request::parse(b"GET /api/status HTTP/1.1\r\nHost: router\r\n\r\n").unwrap();
        assert!(check_access(&config, &get, scoped, Some(peer)).is_none());
        let post = Request::parse(
            b"POST /api/control/start HTTP/1.1\r\nHost: router\r\nOrigin: http://other\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            check_access(&config, &post, scoped, Some(peer))
                .unwrap()
                .status,
            403
        );
    }
}

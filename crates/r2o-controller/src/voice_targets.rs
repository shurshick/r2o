use std::io::{self, BufRead, BufReader, Read};
use std::net::Ipv4Addr;
use std::path::Path;

pub const R2O_VOICE_MAX_TARGETS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oVoiceTarget {
    pub server_ip: Ipv4Addr,
    pub server_port: u16,
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub packets: i32,
    pub replied: bool,
}

pub fn r2o_parse_voice_targets(r2o_contents: &str) -> Vec<R2oVoiceTarget> {
    let mut r2o_targets = Vec::new();
    for r2o_target in r2o_contents.lines().filter_map(r2o_parse_voice_target) {
        r2o_add_voice_target(&mut r2o_targets, r2o_target);
    }
    r2o_sort_voice_targets(&mut r2o_targets);
    r2o_targets
}

pub fn r2o_read_voice_targets(r2o_path: Option<&Path>) -> Vec<R2oVoiceTarget> {
    let mut r2o_targets = Vec::new();
    if let Ok(r2o_reader) = r2o_open_voice_targets(r2o_path) {
        let _ = r2o_scan_voice_targets(r2o_reader, |r2o_target| {
            r2o_add_voice_target(&mut r2o_targets, r2o_target);
            Ok(())
        });
    }
    r2o_sort_voice_targets(&mut r2o_targets);
    r2o_targets
}

/// Полный просмотр conntrack без ограничения восемью самыми нагруженными
/// целями: для выбора предварительного плана важно увидеть даже молодой
/// голосовой поток на 50000–50099.
pub fn r2o_client_has_voice_flow_except(
    r2o_path: Option<&Path>,
    client: Ipv4Addr,
    server_ip: Ipv4Addr,
    server_port: u16,
) -> bool {
    let mut found = false;
    if let Ok(r2o_reader) = r2o_open_voice_targets(r2o_path) {
        let _ = r2o_scan_voice_targets(r2o_reader, |r2o_target| {
            if r2o_target.client_ip == client
                && (r2o_target.server_ip, r2o_target.server_port) != (server_ip, server_port)
                && (50_000..=50_099).contains(&r2o_target.server_port)
            {
                found = true;
                return Err(io::Error::new(io::ErrorKind::Other, "voice flow found"));
            }
            Ok(())
        });
    }
    found
}

fn r2o_open_voice_targets(r2o_path: Option<&Path>) -> io::Result<BufReader<std::fs::File>> {
    let r2o_path = r2o_path.unwrap_or_else(|| Path::new("/proc/net/nf_conntrack"));
    std::fs::File::open(r2o_path).map(BufReader::new)
}

/// Клиенты с живым голосовым потоком на 50000–50099. Стримовые потоки
/// 19294–19344 и старые полуоткрытые записи голосовыми не считаются:
/// по голосовому потоку продлевается только реальное голосовое соединение.
pub fn r2o_clients_with_voice_flow(r2o_path: Option<&Path>) -> Vec<Ipv4Addr> {
    let mut clients = Vec::new();
    if let Ok(r2o_reader) = r2o_open_voice_targets(r2o_path) {
        let _ = r2o_scan_voice_targets(r2o_reader, |r2o_target| {
            if (50_000..=50_099).contains(&r2o_target.server_port)
                && !clients.contains(&r2o_target.client_ip)
            {
                clients.push(r2o_target.client_ip);
            }
            Ok(())
        });
    }
    clients
}

fn r2o_scan_voice_targets(
    mut r2o_reader: impl BufRead,
    mut r2o_observe: impl FnMut(R2oVoiceTarget) -> io::Result<()>,
) -> io::Result<()> {
    let mut r2o_line = Vec::with_capacity(2047);
    loop {
        r2o_line.clear();
        let r2o_bytes = (&mut r2o_reader)
            .take(2047)
            .read_until(b'\n', &mut r2o_line)?;
        if r2o_bytes == 0 {
            return Ok(());
        }
        if let Some(r2o_target) = r2o_parse_voice_target(&String::from_utf8_lossy(&r2o_line)) {
            r2o_observe(r2o_target)?;
        }
    }
}

pub(crate) fn r2o_read_exact_voice_target(
    r2o_path: Option<&Path>,
    r2o_flow: R2oVoiceTarget,
) -> io::Result<Option<R2oVoiceTarget>> {
    r2o_exact_voice_target_from_reader(r2o_open_voice_targets(r2o_path)?, r2o_flow)
}

fn r2o_exact_voice_target_from_reader(
    r2o_reader: impl BufRead,
    r2o_flow: R2oVoiceTarget,
) -> io::Result<Option<R2oVoiceTarget>> {
    let mut r2o_target = None;
    r2o_scan_voice_targets(r2o_reader, |r2o_current| {
        if r2o_same_voice_flow(r2o_current, r2o_flow) && r2o_target.replace(r2o_current).is_some() {
            // Событие датапата не указывает зону conntrack. Две строки могут описывать разные потоки.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "точному голосовому потоку соответствует несколько строк conntrack",
            ));
        }
        Ok(())
    })?;
    Ok(r2o_target)
}

fn r2o_same_voice_flow(r2o_left: R2oVoiceTarget, r2o_right: R2oVoiceTarget) -> bool {
    r2o_left.server_ip == r2o_right.server_ip
        && r2o_left.server_port == r2o_right.server_port
        && r2o_left.client_ip == r2o_right.client_ip
        && r2o_left.client_port == r2o_right.client_port
}

pub fn r2o_format_voice_targets(r2o_targets: &[R2oVoiceTarget]) -> String {
    if r2o_targets.is_empty() {
        return "Живых разговоров не видно. Начните звонок и повторите.\n".into();
    }

    let mut r2o_output = String::from("Живые разговоры (по убыванию нагрузки):\n");
    for r2o_target in r2o_targets {
        let r2o_reply = if r2o_target.replied {
            ""
        } else {
            "  (ответов нет)"
        };
        r2o_output.push_str(&format!(
            "  {}:{}  <- {}:{}  пакетов {}{}\n",
            r2o_target.server_ip,
            r2o_target.server_port,
            r2o_target.client_ip,
            r2o_target.client_port,
            r2o_target.packets,
            r2o_reply
        ));
    }
    r2o_output
}

fn r2o_parse_voice_target(r2o_line: &str) -> Option<R2oVoiceTarget> {
    if !r2o_line.contains("udp") {
        return None;
    }

    let r2o_server_ip = r2o_field(r2o_line, "dst")?.parse().ok()?;
    if r2o_is_private(r2o_server_ip) {
        return None;
    }
    let r2o_server_port = r2o_field(r2o_line, "dport")
        .and_then(|r2o_value| r2o_value.parse::<u16>().ok())
        .filter(|r2o_port| r2o_is_voice_port(*r2o_port))?;
    let r2o_client_ip = r2o_field(r2o_line, "src")?.parse().ok()?;

    let r2o_client_port = r2o_field(r2o_line, "sport")
        .and_then(|r2o_value| r2o_value.parse::<u16>().ok())
        .unwrap_or(0);
    let r2o_packets = r2o_field(r2o_line, "packets")
        .and_then(|r2o_value| r2o_value.parse::<i32>().ok())
        .unwrap_or(0);
    let r2o_replied = !r2o_line.contains("[UNREPLIED]");

    Some(R2oVoiceTarget {
        server_ip: r2o_server_ip,
        server_port: r2o_server_port,
        client_ip: r2o_client_ip,
        client_port: r2o_client_port,
        packets: r2o_packets,
        replied: r2o_replied,
    })
}

fn r2o_add_voice_target(r2o_targets: &mut Vec<R2oVoiceTarget>, r2o_target: R2oVoiceTarget) {
    if let Some(r2o_existing) = r2o_targets
        .iter_mut()
        .find(|r2o_existing| r2o_same_voice_flow(**r2o_existing, r2o_target))
    {
        r2o_existing.packets = r2o_existing.packets.saturating_add(r2o_target.packets);
        r2o_existing.replied |= r2o_target.replied;
    } else if r2o_targets.len() < R2O_VOICE_MAX_TARGETS {
        r2o_targets.push(r2o_target);
    }
}

fn r2o_field<'a>(r2o_line: &'a str, r2o_name: &str) -> Option<&'a str> {
    let mut r2o_offset = 0;
    while let Some(r2o_relative) = r2o_line[r2o_offset..].find(r2o_name) {
        let r2o_start = r2o_offset + r2o_relative;
        let r2o_after_name = r2o_start + r2o_name.len();
        if (r2o_start == 0 || r2o_line.as_bytes()[r2o_start - 1] == b' ')
            && r2o_line.as_bytes().get(r2o_after_name) == Some(&b'=')
        {
            let r2o_value_start = r2o_after_name + 1;
            let r2o_value_end = r2o_line[r2o_value_start..]
                .find(char::is_whitespace)
                .map_or(r2o_line.len(), |r2o_end| r2o_value_start + r2o_end);
            return Some(&r2o_line[r2o_value_start..r2o_value_end]);
        }
        r2o_offset = r2o_after_name;
    }
    None
}

fn r2o_is_private(r2o_ip: Ipv4Addr) -> bool {
    let [r2o_first, r2o_second, _, _] = r2o_ip.octets();
    r2o_first == 127
        || r2o_first == 10
        || (r2o_first == 172 && r2o_second & 0xf0 == 16)
        || (r2o_first == 192 && r2o_second == 168)
        || (r2o_first == 169 && r2o_second == 254)
        || (r2o_first == 100 && r2o_second & 0xc0 == 64)
        || r2o_ip.is_unspecified()
}

fn r2o_is_voice_port(r2o_port: u16) -> bool {
    (50_000..=50_099).contains(&r2o_port)
        || r2o_port == 1400
        || (3478..=3481).contains(&r2o_port)
        || r2o_port == 5349
        || (19_294..=19_344).contains(&r2o_port)
}

fn r2o_sort_voice_targets(r2o_targets: &mut [R2oVoiceTarget]) {
    r2o_targets.sort_by(|r2o_left, r2o_right| r2o_right.packets.cmp(&r2o_left.packets));
}

#[cfg(test)]
mod tests {
    use super::{
        R2O_VOICE_MAX_TARGETS, R2oVoiceTarget, r2o_format_voice_targets, r2o_is_private,
        r2o_is_voice_port, r2o_parse_voice_targets, r2o_read_exact_voice_target,
        r2o_read_voice_targets,
    };
    use std::net::Ipv4Addr;

    #[test]
    fn отбирает_udp_голосовые_порты_и_публичные_адреса() {
        let r2o_targets = r2o_parse_voice_targets(
            "ipv4 2 udp 17 29 src=192.168.1.2 dst=35.217.0.67 sport=50001 dport=50000 packets=4\n\
             ipv4 2 udp 17 29 src=192.168.1.2 dst=35.217.0.68 sport=50001 dport=50099 packets=9\n\
             ipv4 2 udp 17 29 src=192.168.1.2 dst=35.217.0.69 sport=50001 dport=50100 packets=99\n\
             ipv4 2 tcp 6 29 src=192.168.1.2 dst=35.217.0.70 sport=50001 dport=50004 packets=99\n\
             ipv4 2 udp 17 29 src=192.168.1.2 dst=100.64.0.1 sport=50001 dport=50004 packets=99\n\
             ipv4 2 udp 17 29 src=192.168.1.2 dst=2001:db8::1 sport=50001 dport=50004 packets=99\n",
        );

        assert_eq!(r2o_targets.len(), 2);
        assert_eq!(r2o_targets[0].server_ip, Ipv4Addr::new(35, 217, 0, 68));
        assert_eq!(r2o_targets[0].server_port, 50_099);
        assert_eq!(r2o_targets[1].server_port, 50_000);
    }

    #[test]
    fn объединяет_только_одинаковые_потоки_и_сводит_ответы_по_или() {
        let r2o_targets = r2o_parse_voice_targets(
            "udp src=192.0.2.10 dst=35.217.0.67 sport=50001 dport=50004 packets=7 [UNREPLIED]\n\
             udp src=192.0.2.10 dst=35.217.0.67 sport=50001 dport=50004 packets=5\n\
             udp src=192.0.2.10 dst=35.217.0.67 sport=50002 dport=50004 packets=8 [UNREPLIED]\n",
        );

        assert_eq!(r2o_targets.len(), 2);
        assert_eq!(r2o_targets[0].client_port, 50_001);
        assert_eq!(r2o_targets[0].packets, 12);
        assert!(r2o_targets[0].replied);
        assert_eq!(r2o_targets[1].client_port, 50_002);
        assert!(!r2o_targets[1].replied);
    }

    #[test]
    fn ограничивает_список_восемью_потоками_и_сохраняет_порядок_равных() {
        let r2o_contents = (1..=10)
            .map(|r2o_index| {
                format!(
                    "udp src=192.0.2.{r2o_index} dst=35.217.0.{r2o_index} sport=50000 dport=50004 packets=10\n"
                )
            })
            .collect::<String>();
        let r2o_targets = r2o_parse_voice_targets(&r2o_contents);

        assert_eq!(r2o_targets.len(), R2O_VOICE_MAX_TARGETS);
        assert_eq!(r2o_targets[0].client_ip, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(r2o_targets[7].client_ip, Ipv4Addr::new(192, 0, 2, 8));
    }

    #[test]
    fn точный_голосовой_поток_находится_за_пределами_общего_списка() {
        let r2o_path = std::env::temp_dir().join(format!(
            "r2o-voice-exact-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut r2o_contents = String::new();
        for r2o_port in 51_000..51_008 {
            r2o_contents.push_str(&format!(
                "udp src=192.0.2.10 dst=198.51.100.40 sport={r2o_port} dport=50004 packets=12\n"
            ));
        }
        r2o_contents.push_str(
            "udp src=192.0.2.10 dst=198.51.100.40 sport=51008 dport=50004 packets=3 [UNREPLIED]\n",
        );
        let r2o_expected = R2oVoiceTarget {
            server_ip: Ipv4Addr::new(198, 51, 100, 40),
            server_port: 50_004,
            client_ip: Ipv4Addr::new(192, 0, 2, 10),
            client_port: 51_008,
            packets: 3,
            replied: false,
        };
        std::fs::write(&r2o_path, r2o_contents).unwrap();
        let r2o_targets = r2o_read_voice_targets(Some(&r2o_path));
        let r2o_exact = r2o_read_exact_voice_target(Some(&r2o_path), r2o_expected);
        std::fs::remove_file(r2o_path).unwrap();

        assert_eq!(r2o_targets.len(), R2O_VOICE_MAX_TARGETS);
        assert!(r2o_targets.iter().all(|target| target.replied));
        assert_eq!(r2o_exact.unwrap(), Some(r2o_expected));
    }

    #[test]
    fn точный_голосовой_поток_не_подтверждается_частичным_чтением() {
        use std::io::{self, BufReader, Cursor, Read};

        struct ОшибкаЧтения;
        impl Read for ОшибкаЧтения {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("ошибка источника"))
            }
        }

        let row = "udp src=192.0.2.10 dst=198.51.100.40 sport=51008 dport=50004 packets=3\n";
        let target = r2o_parse_voice_targets(row)[0];
        let incomplete = BufReader::new(Cursor::new(row).chain(ОшибкаЧтения));
        let failure = super::r2o_exact_voice_target_from_reader(incomplete, target).unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::Other);
        assert_eq!(
            super::r2o_exact_voice_target_from_reader(Cursor::new(""), target).unwrap(),
            None
        );
    }

    #[test]
    fn точный_голосовой_поток_не_объединяет_две_строки_conntrack() {
        use std::io::{Cursor, ErrorKind};

        let row = "udp src=192.0.2.10 dst=198.51.100.40 sport=51008 dport=50004 packets=3 [UNREPLIED] zone=0\n";
        let target = r2o_parse_voice_targets(row)[0];
        let another_port = row
            .replace("sport=51008", "sport=51009")
            .replace("[UNREPLIED] ", "");
        let single = Cursor::new(format!("{row}{another_port}"));
        assert_eq!(
            super::r2o_exact_voice_target_from_reader(single, target).unwrap(),
            Some(target)
        );

        for duplicate in [
            row.replace("zone=0", "zone=1"),
            row.replace("[UNREPLIED] ", ""),
        ] {
            let ambiguous = Cursor::new(format!("{row}{another_port}{duplicate}"));
            let error = super::r2o_exact_voice_target_from_reader(ambiguous, target).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn принимает_только_границы_голосовых_диапазонов_портов() {
        let r2o_allowed = [1400, 3478, 3481, 5349, 19_294, 19_344, 50_000, 50_099];
        let r2o_rejected = [
            1399, 1401, 3477, 3482, 5348, 5350, 19_293, 19_345, 49_999, 50_100,
        ];

        assert!(r2o_allowed.into_iter().all(r2o_is_voice_port));
        assert!(
            r2o_rejected
                .into_iter()
                .all(|r2o_port| !r2o_is_voice_port(r2o_port))
        );
    }

    #[test]
    fn исключает_частные_адреса_и_оставляет_соседние_публичные() {
        let r2o_private = [
            "0.0.0.0",
            "10.255.255.255",
            "127.0.0.1",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
        ];
        let r2o_public = [
            "0.0.0.1",
            "8.8.8.8",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.1.1",
            "169.253.1.1",
            "100.63.255.255",
            "100.128.0.1",
        ];

        assert!(
            r2o_private
                .into_iter()
                .all(|r2o_ip| r2o_is_private(r2o_ip.parse().unwrap()))
        );
        assert!(
            r2o_public
                .into_iter()
                .all(|r2o_ip| !r2o_is_private(r2o_ip.parse().unwrap()))
        );
    }

    #[test]
    fn ограничивает_длину_строки_таблицы_двумя_тысячами_сорока_семью_байтами() {
        let r2o_path = std::env::temp_dir().join(format!(
            "r2o-voice-list-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let r2o_contents = format!(
            "udp {} src=192.0.2.10 dst=35.217.0.67 sport=50001 dport=50004 packets=9\n",
            "x".repeat(2100)
        );
        std::fs::write(&r2o_path, r2o_contents).unwrap();
        let r2o_targets = r2o_read_voice_targets(Some(&r2o_path));
        std::fs::remove_file(r2o_path).unwrap();

        assert!(r2o_targets.is_empty());
    }

    #[test]
    fn форматирует_ответ_и_пустой_список_по_русски() {
        let r2o_target = R2oVoiceTarget {
            server_ip: Ipv4Addr::new(35, 217, 0, 67),
            server_port: 50_004,
            client_ip: Ipv4Addr::new(192, 0, 2, 10),
            client_port: 54_321,
            packets: 812,
            replied: false,
        };

        assert_eq!(
            r2o_format_voice_targets(&[r2o_target]),
            "Живые разговоры (по убыванию нагрузки):\n  35.217.0.67:50004  <- 192.0.2.10:54321  пакетов 812  (ответов нет)\n"
        );
        assert_eq!(
            r2o_format_voice_targets(&[]),
            "Живых разговоров не видно. Начните звонок и повторите.\n"
        );
    }
}

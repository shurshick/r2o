//! Общий индекс адресных списков. Разбор, сортировка и устранение вложенных
//! сетей выполняются при загрузке, исходные строки с комментариями не меняются.
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

pub const USER_FILE: &str = "user-cidr.txt";
pub const MAX_BYTES: usize = 64 * 1024;

#[derive(Default, Debug, Eq, PartialEq)]
pub struct Cidrs {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    pub domains: Domains,
}

// При откате старый IP-парсер пропустит имена, сохранённые панелью.
const HOST_LINE: &str = "#@r2o-host ";

#[derive(Default, Debug, Eq, PartialEq)]
pub struct Domains {
    names: Vec<Box<str>>,
    pub skip_ru: bool,
}

pub fn domain(item: &str) -> Option<&str> {
    let name = item
        .strip_prefix("*.")
        .or_else(|| item.strip_prefix('.'))
        .unwrap_or(item);
    let name = name.strip_suffix('.').unwrap_or(name);
    (name.len() <= 253
        && name.contains('.')
        && name
            .rsplit('.')
            .next()?
            .bytes()
            .any(|b| b.is_ascii_alphabetic())
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some(name)
}

fn labels(host: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(host.trim_end_matches('.')), |name| {
        name.split_once('.').map(|(_, tail)| tail)
    })
}

// Зоны и известные сервисы из прежней проверки прямого HTTPS.
pub fn is_ru_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let mut parts = host.rsplitn(3, '.');
    let tld = parts.next().unwrap_or_default();
    if tld.eq_ignore_ascii_case("ru")
        || tld.eq_ignore_ascii_case("xn--p1ai")
        || matches!(tld, "рф" | "РФ" | "Рф" | "рФ")
    {
        return true;
    }
    let Some(label) = parts.next() else {
        return false;
    };
    let base = &host[host.len() - tld.len() - label.len() - 1..];
    [
        "yandex.net",
        "yandex.com",
        "yastatic.net",
        "yandexcloud.net",
        "vk.com",
        "userapi.com",
        "vk-cdn.net",
        "mycdn.me",
    ]
    .iter()
    .any(|suffix| base.eq_ignore_ascii_case(suffix))
}

impl Domains {
    pub fn contains(&self, host: &str) -> bool {
        if self.names.is_empty() || host.len() > 254 {
            return false;
        }
        // Имена на проводе обычно уже в нижнем регистре. Сравнение без аллокаций.
        labels(host).any(|suffix| {
            self.names
                .binary_search_by(|name| {
                    name.bytes()
                        .cmp(suffix.bytes().map(|b| b.to_ascii_lowercase()))
                })
                .is_ok()
        })
    }

    pub fn excludes(&self, host: &str) -> bool {
        self.skip_ru && is_ru_host(host) || self.contains(host)
    }
}

fn normalize<T: Ord + Copy>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut previous = None;
    ranges.retain(|&(_, end)| {
        if previous.is_some_and(|last| end <= last) {
            return false;
        }
        previous = Some(end);
        true
    });
}

fn matches<T: Ord + Copy>(ranges: &[(T, T)], ip: T) -> bool {
    let i = ranges.partition_point(|&(start, _)| start <= ip);
    i > 0 && ip <= ranges[i - 1].1
}

pub fn endpoint_ip(value: &str) -> Option<IpAddr> {
    value
        .parse::<SocketAddr>()
        .ok()
        .map(|addr| addr.ip())
        .or_else(|| value.parse().ok())
}

impl Cidrs {
    /// Штатные IPv4-списки могут содержать служебные или повреждённые строки.
    pub fn provider_v4(text: &str) -> Self {
        Self::parse(text, false).unwrap_or_default()
    }

    pub fn user(text: &str) -> io::Result<Self> {
        if text.len() > MAX_BYTES || text.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Список должен быть текстом до 64 КиБ",
            ));
        }
        Self::parse(text, true)
    }

    pub fn read_text(state: &Path) -> io::Result<String> {
        let path = state.join(USER_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(e),
            Ok(m) if !m.is_file() || m.len() > MAX_BYTES as u64 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Ожидается обычный файл до 64 КиБ",
                ));
            }
            _ => {}
        }
        let mut text = String::new();
        std::fs::File::open(path)?
            .take(MAX_BYTES as u64 + 1)
            .read_to_string(&mut text)?;
        if text.contains(HOST_LINE) {
            text = text
                .split_inclusive('\n')
                .map(|line| line.strip_prefix(HOST_LINE).unwrap_or(line))
                .collect();
        }
        Ok(text)
    }

    pub fn for_storage(text: &str) -> io::Result<String> {
        let text = text.trim_start_matches('\u{feff}');
        Self::user(text)?;
        let mut out = String::new();
        for line in text.split_inclusive('\n') {
            let item = line.split('#').next().unwrap_or_default().trim();
            if line.starts_with(HOST_LINE) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Служебную метку домена указывать не нужно",
                ));
            }
            if domain(item).is_some() && item.parse::<IpAddr>().is_err() {
                out.push_str(HOST_LINE);
            }
            out.push_str(line);
        }
        if out.len() > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Список с разметкой доменов превышает 64 КиБ",
            ));
        }
        Ok(out)
    }

    pub fn load(state: &Path) -> io::Result<Self> {
        let mut list = Self::user(&Self::read_text(state)?)?;
        list.domains.skip_ru = std::env::var("R2O_EXCLUDE_RU").as_deref() != Ok("0");
        Ok(list)
    }

    fn parse(text: &str, strict: bool) -> io::Result<Self> {
        let mut nets = Self::default();
        for (i, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let item = line.split('#').next().unwrap_or_default().trim();
            if item.is_empty() {
                continue;
            }
            let (addr, bits) = match item.split_once('/') {
                Some((ip, mask)) if mask.bytes().all(|b| b.is_ascii_digit()) => {
                    (ip, mask.parse::<u8>().ok())
                }
                None if strict => (item, Some(if item.contains(':') { 128 } else { 32 })),
                _ => ("", None),
            };
            match (addr.parse::<IpAddr>(), bits) {
                (Ok(IpAddr::V4(ip)), Some(n @ 0..=32)) => {
                    let host = u32::MAX.checked_shr(n.into()).unwrap_or(0);
                    let ip = u32::from(ip);
                    nets.v4.push((ip & !host, ip | host));
                }
                (Ok(IpAddr::V6(ip)), Some(n @ 0..=128)) if strict => {
                    let host = u128::MAX.checked_shr(n.into()).unwrap_or(0);
                    let ip = u128::from(ip);
                    nets.v6.push((ip & !host, ip | host));
                }
                _ if strict && let Some(host) = domain(item) => {
                    nets.domains
                        .names
                        .push(host.to_ascii_lowercase().into_boxed_str());
                }
                _ if strict => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Строка {} содержит неверный IP, CIDR или домен (для IDN нужен Punycode)",
                            i + 1
                        ),
                    ));
                }
                _ => {}
            }
        }
        nets.domains.names.sort_unstable();
        nets.domains.names.dedup();
        normalize(&mut nets.v4);
        normalize(&mut nets.v6);
        Ok(nets)
    }

    /// Есть ли адресные сети для firewall, независимо от доменов.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => matches(&self.v4, u32::from(v)),
            IpAddr::V6(v) => matches(&self.v6, u128::from(v)),
        }
    }

    pub fn contains_endpoint(&self, endpoint: &str) -> bool {
        !self.is_empty() && endpoint_ip(endpoint).is_some_and(|ip| self.contains(ip))
    }

    pub fn networks(&self, version: u8) -> impl Iterator<Item = String> + '_ {
        let v4 = if version == 4 { &self.v4[..] } else { &[] };
        let v6 = if version == 6 { &self.v6[..] } else { &[] };
        v4.iter()
            .map(|&(a, b)| format!("{}/{}", Ipv4Addr::from(a), (a ^ b).leading_zeros()))
            .chain(
                v6.iter()
                    .map(|&(a, b)| format!("{}/{}", Ipv6Addr::from(a), (a ^ b).leading_zeros())),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_bits_duplicates_boundaries_and_comments() {
        let c=Cidrs::user("# VPN\n192.0.2.127 # A\r\n192.0.2.65/26\n192.0.2.64/26\n192.0.2.129\n2001:db8::3/127\n2001:db8::2\n::1").unwrap();
        assert_eq!(
            c.networks(4).collect::<Vec<_>>(),
            ["192.0.2.64/26", "192.0.2.129/32"]
        );
        assert_eq!(
            c.networks(6).collect::<Vec<_>>(),
            ["::1/128", "2001:db8::2/127"]
        );
        for ep in [
            "192.0.2.64:80",
            "192.0.2.127",
            "192.0.2.129",
            "[2001:db8::3]:443",
            "::1",
        ] {
            assert!(c.contains_endpoint(ep));
        }
        for ep in ["192.0.2.63", "192.0.2.128", "2001:db8::4", "example.org"] {
            assert!(!c.contains_endpoint(ep));
        }
    }
    #[test]
    fn host_rules_are_label_scoped_and_never_become_firewall_entries() {
        let text = "# note\n*.EXample.org. # CDN\r\nexample.org\n192.0.2.3\nxn--e1afmkfd.xn--p1ai";
        let mut c = Cidrs::user(text).unwrap();
        c.domains.skip_ru = true;
        assert_eq!(c.domains.names.len(), 2);
        for name in [
            "example.org",
            "A.b.Example.ORG.",
            "cdn.VK.com",
            "test.RU.",
            "пример.РФ",
            "x.xn--p1ai",
        ] {
            assert!(c.domains.excludes(name), "{name}");
        }
        for name in [
            "notexample.org",
            "example.org.uk",
            "ru.test.com",
            "notvk.com",
            "foo.rus",
        ] {
            assert!(!c.domains.excludes(name), "{name}");
        }
        assert_eq!(c.networks(4).collect::<Vec<_>>(), ["192.0.2.3/32"]);
        let stored = Cidrs::for_storage(text).unwrap();
        assert!(stored.contains("#@r2o-host *.EXample.org. # CDN"));
        for item in [
            "https://a.com",
            "a..com",
            "*.*.ru",
            "-a.com",
            "999.0.0.1",
            "1.1.1.1/99",
            "site.ru:443",
        ] {
            assert!(Cidrs::user(item).is_err(), "{item}");
        }
    }

    #[test]
    fn strict_user_and_tolerant_provider() {
        for invalid in [
            "::/129",
            "1.2.3.4/33",
            "::/+1",
            "host",
            "1.1.1.1:53",
            "::1; echo",
            "1.1.1.1 2.2.2.2",
            "::1/",
            "::1\0",
        ] {
            assert!(Cidrs::user(invalid).is_err());
        }
        assert!(Cidrs::user("# only").unwrap().is_empty());
        let c = Cidrs::provider_v4("bad\n::/0\n192.0.2.1\n203.0.113.0/24");
        assert_eq!(c.networks(4).count(), 1);
        assert!(!c.contains_endpoint("::1"));
        let all = Cidrs::user("0.0.0.0/0\n::/0").unwrap();
        assert!(all.contains_endpoint("255.255.255.255") && all.contains_endpoint("ffff::"));
    }
}

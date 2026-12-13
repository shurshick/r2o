use std::str::FromStr;

// Limits for the on-demand Telegram history response, separate from snapshots.
pub const HISTORY_LIMIT: usize = 24;
pub const ATTEMPT_LIMIT: usize = 8;
pub const HISTORY_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyDomainMode {
    Own,
    Public,
    Mixed,
}

impl ProxyDomainMode {
    pub fn from_legacy(public: bool) -> Self {
        if public { Self::Mixed } else { Self::Own }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Public => "public",
            Self::Mixed => "mixed",
        }
    }

    pub fn uses_own(self) -> bool {
        self != Self::Public
    }

    pub fn uses_public(self) -> bool {
        self != Self::Own
    }
}

impl FromStr for ProxyDomainMode {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "own" => Ok(Self::Own),
            "public" => Ok(Self::Public),
            "mixed" => Ok(Self::Mixed),
            _ => Err("неизвестный режим доменов CF Proxy"),
        }
    }
}

pub const PROXY_CHECK_REQUEST: &str = "check-proxy ";

pub fn normalize_proxy_domain(value: &str) -> Option<String> {
    let domain = value.trim().trim_end_matches('.').to_ascii_lowercase();
    valid_proxy_domain(&domain).then_some(domain)
}

pub fn valid_proxy_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    tld.len() >= 2
        && tld.bytes().any(|byte| byte.is_ascii_alphabetic())
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

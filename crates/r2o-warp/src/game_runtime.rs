use crate::games::{Plan, Settings};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

const WATCH_INTERVAL: Duration = Duration::from_secs(1);
const DNS_INTERVAL: Duration = Duration::from_secs(60);
const DNS_BUDGET: Duration = Duration::from_secs(12);
const MAX_ADDRESSES: usize = 4096;
const MAX_PROFILE_ADDRESSES: usize = 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp(u64, i64, i64, u64);

fn stamp(path: &Path) -> Option<Stamp> {
    let metadata = path.symlink_metadata().ok()?;
    Some(Stamp(
        metadata.ino(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.len(),
    ))
}

type Addresses = Vec<BTreeSet<IpAddr>>;

pub(crate) struct LiveGames {
    pub plan: Plan,
    files: [Option<Stamp>; 2],
    generation: u64,
    next_check: Instant,
    next_lookup: Instant,
    lookup: Option<(u64, Receiver<Addresses>)>,
    resolved: Addresses,
    observed: Vec<BTreeMap<IpAddr, Instant>>,
    dirty: bool,
}

impl LiveGames {
    pub fn new(dir: &Path) -> io::Result<Self> {
        let now = Instant::now();
        let plan = Plan::load(dir)?;
        let mut games = Self {
            files: Settings::filenames(dir).each_ref().map(|path| stamp(path)),
            generation: 1,
            next_check: now + WATCH_INTERVAL,
            next_lookup: now,
            lookup: None,
            resolved: vec![BTreeSet::new(); plan.targets.len()],
            observed: vec![BTreeMap::new(); plan.targets.len()],
            dirty: !plan.targets.is_empty() || !plan.devices.is_empty(),
            plan,
        };
        games.poll(dir)?;
        Ok(games)
    }

    pub fn changed(&self) -> bool {
        self.dirty
    }

    pub fn applied(&mut self) {
        self.dirty = false;
    }

    pub fn poll(&mut self, dir: &Path) -> io::Result<()> {
        let now = Instant::now();
        if now >= self.next_check {
            self.next_check = now + WATCH_INTERVAL;
            let newer = Settings::filenames(dir).each_ref().map(|path| stamp(path));
            if newer != self.files {
                let plan = Plan::load(dir)?;
                self.files = newer;
                self.generation = self.generation.wrapping_add(1);
                self.resolved = vec![BTreeSet::new(); plan.targets.len()];
                self.observed = vec![BTreeMap::new(); plan.targets.len()];
                self.next_lookup = now;
                self.plan = plan;
                self.dirty = true;
            }
            let mut expired = false;
            for observed in &mut self.observed {
                let entries = observed.len();
                observed.retain(|_, expiry| *expiry > now);
                expired |= observed.len() != entries;
            }
            if expired {
                self.merge_addresses();
            }
        }
        if let Some((generation, receiver)) = &self.lookup {
            match receiver.try_recv() {
                Ok(addresses) => {
                    let current = *generation == self.generation;
                    self.lookup = None;
                    if current {
                        self.resolved = addresses;
                        self.merge_addresses();
                    }
                }
                Err(TryRecvError::Disconnected) => self.lookup = None,
                Err(TryRecvError::Empty) => return Ok(()),
            }
        }
        if now >= self.next_lookup {
            self.next_lookup = now + DNS_INTERVAL;
            let mut names = BTreeMap::<String, Vec<usize>>::new();
            for (index, target) in self.plan.targets.iter().enumerate() {
                for domain in target.domains.iter().filter(|name| !name.starts_with("*.")) {
                    names.entry(domain.clone()).or_default().push(index);
                }
            }
            if !names.is_empty() {
                let profile_count = self.plan.targets.len();
                let (sender, receiver) = mpsc::sync_channel(1);
                std::thread::Builder::new()
                    .name("r2o-warp-games-dns".into())
                    .stack_size(128 * 1024)
                    .spawn(move || {
                        let addresses = resolve(names, profile_count);
                        let _ = sender.send(addresses);
                    })?;
                self.lookup = Some((self.generation, receiver));
            }
        }
        Ok(())
    }

    pub fn observe(&mut self, host: &str, address: IpAddr, ttl: Duration) {
        if ttl.is_zero() || !route_address(address) {
            return;
        }
        let expiry = Instant::now() + ttl.min(DNS_INTERVAL * 5);
        let mut total = self.observed.iter().map(BTreeMap::len).sum::<usize>();
        for (index, target) in self.plan.targets.iter_mut().enumerate() {
            if target
                .domains
                .iter()
                .any(|pattern| matches_domain(pattern, host))
            {
                let observed = &mut self.observed[index];
                if let Some(existing) = observed.get_mut(&address) {
                    *existing = expiry;
                } else if total < MAX_ADDRESSES && observed.len() < MAX_PROFILE_ADDRESSES {
                    observed.insert(address, expiry);
                    total += 1;
                    self.dirty |= target.addresses.insert(address);
                }
            }
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn dns_patterns(&self) -> Vec<String> {
        self.plan
            .targets
            .iter()
            .flat_map(|target| target.domains.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn merge_addresses(&mut self) {
        for (index, target) in self.plan.targets.iter_mut().enumerate() {
            let mut addresses = self.resolved[index].clone();
            addresses.extend(self.observed[index].keys().copied());
            if addresses != target.addresses {
                target.addresses = addresses;
                self.dirty = true;
            }
        }
    }
}

fn route_address(address: IpAddr) -> bool {
    !address.is_unspecified() && !address.is_loopback() && !address.is_multicast()
}

fn matches_domain(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.strip_suffix(suffix)
            .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
    } else {
        pattern == host
    }
}

fn resolve(names: BTreeMap<String, Vec<usize>>, profile_count: usize) -> Addresses {
    let mut resolved = vec![BTreeSet::new(); profile_count];
    let deadline = Instant::now() + DNS_BUDGET;
    let mut total = 0;
    for (name, profiles) in names {
        if Instant::now() >= deadline || total >= MAX_ADDRESSES {
            break;
        }
        let Ok(addresses) = (name.as_str(), 0).to_socket_addrs() else {
            continue;
        };
        for address in addresses
            .map(|socket| socket.ip())
            .filter(|address| route_address(*address))
            .take(16)
        {
            for &profile in &profiles {
                let target = &mut resolved[profile];
                if total < MAX_ADDRESSES
                    && target.len() < MAX_PROFILE_ADDRESSES
                    && target.insert(address)
                {
                    total += 1;
                }
            }
        }
    }
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_dns_survives_repeated_refresh_deadlines() {
        let path = std::env::temp_dir().join(format!("r2o-games-empty-{}", std::process::id()));
        let mut games = LiveGames::new(&path).unwrap();
        games.plan.targets.push(crate::games::Targets {
            domains: vec!["192.0.2.1".into()],
            ..Default::default()
        });
        games.observed.push(Default::default());
        let (sender, receiver) = mpsc::sync_channel(1);
        games.lookup = Some((games.generation, receiver));
        for _ in 0..32 {
            games.next_lookup = Instant::now();
            games.poll(&path).unwrap();
        }
        let answer = vec![BTreeSet::from([IpAddr::from([192, 0, 2, 2])])];
        sender.send(answer.clone()).unwrap();
        games.next_lookup = Instant::now() + DNS_INTERVAL;
        games.poll(&path).unwrap();
        assert_eq!(games.resolved, answer);
        assert!(games.lookup.is_none());
    }

    #[test]
    fn wildcard_matches_only_subdomains_with_label_boundary() {
        assert!(matches_domain("*.example.com", "eu.match.example.com"));
        assert!(!matches_domain("*.example.com", "badexample.com"));
        assert!(!matches_domain("*.example.com", "example.com"));
        assert!(matches_domain("example.com", "example.com"));
    }
}

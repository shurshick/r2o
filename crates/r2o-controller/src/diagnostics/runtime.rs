//! Ограниченный сбор системных снимков и идентичности вне сетевого цикла.

use super::{
    datapath_identity, diagnostics_session, identity::Identity, lock_diagnostics_dir, read_bounded,
    read_number, runtime_health,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(15);
const SLOW_INTERVAL: Duration = Duration::from_secs(60);
const PROC_LIMIT: u64 = 128 * 1024;
const CPU_FIELDS: [&str; 8] = [
    "user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
];
const IF_FIELDS: [&str; 8] = [
    "rx_bytes",
    "rx_packets",
    "rx_errors",
    "rx_drops",
    "tx_bytes",
    "tx_packets",
    "tx_errors",
    "tx_drops",
];

pub(super) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn unavailable(reason: &'static str) -> Value {
    json!({"status":"unavailable","reason":reason})
}

pub(super) struct RuntimeSampler {
    control: Sender<bool>,
    #[cfg(test)]
    worker: std::thread::JoinHandle<()>,
}

#[derive(serde::Serialize)]
struct Snapshot<'a> {
    schema: u8,
    request_id: Option<u64>,
    started_at_ms: u64,
    finished_at_ms: u64,
    collector_pid: u32,
    collector_start_ticks: Option<u64>,
    resources: &'a Value,
    installation: &'a Value,
    platform: &'a Value,
    datapath: &'a Value,
}

impl RuntimeSampler {
    pub(super) fn start(
        dir: PathBuf,
        proc: PathBuf,
        run: PathBuf,
        health: PathBuf,
        root: PathBuf,
    ) -> io::Result<Self> {
        let (control, receiver) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("r2o-diagnostics".into())
            .stack_size(256 * 1024)
            .spawn(move || sample_until_stopped(receiver, dir, proc, run, health, root))?;
        #[cfg(not(test))]
        drop(worker);
        Ok(Self {
            control,
            #[cfg(test)]
            worker,
        })
    }

    #[cfg(test)]
    pub(super) fn stop_and_join(self) {
        drop(self.control);
        self.worker.join().expect("diagnostics sampler");
    }

    pub(super) fn set_active(&self, active: bool) {
        let _ = self.control.send(active);
    }
}

fn sample_until_stopped(
    receiver: Receiver<bool>,
    dir: PathBuf,
    proc: PathBuf,
    run: PathBuf,
    health: PathBuf,
    root: PathBuf,
) {
    // Под Linux приоритет меняется только у этого потока.
    unsafe {
        libc::nice(10);
    }
    let mut recording = true;
    let mut session = None;
    let mut sample = SystemSampler::default();
    let mut identity = Identity::default();
    let mut last_sample = None::<Instant>;
    let mut last_slow = None::<Instant>;
    let mut platform = unavailable("not_sampled");
    let mut last_platform_success = Value::Null;
    let mut installed = unavailable("not_sampled");
    let mut request_seen = None;
    loop {
        if !recording {
            match receiver.recv() {
                Ok(active) => {
                    recording = active;
                    sample = SystemSampler::default();
                    last_sample = None;
                    last_slow = None;
                }
                Err(_) => break,
            }
            continue;
        }
        let active = diagnostics_session(&dir);
        if session != active {
            session = active;
            sample = SystemSampler::default();
            last_sample = None;
            last_slow = None;
            platform = unavailable("not_sampled");
            last_platform_success = Value::Null;
            installed = unavailable("not_sampled");
            request_seen = None;
        }
        if active.is_some() && !dir.join("paused").is_file() {
            let request = proc_lines(&dir.join("refresh.request"))
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok());
            let requested = request.is_some() && request != request_seen;
            let now = Instant::now();
            if requested
                || last_sample.is_none_or(|last| now.duration_since(last) >= SAMPLE_INTERVAL)
            {
                last_sample = Some(now);
                let at = unix_ms();
                let resources = sample.collect(&proc, Path::new("/sys"), now, at);
                if requested
                    || last_slow.is_none_or(|last| now.duration_since(last) >= SLOW_INTERVAL)
                {
                    last_slow = Some(now);
                    platform = platform_status(&root);
                    if platform["status"] == "unavailable" {
                        platform["previous"] = last_platform_success.clone();
                    } else {
                        last_platform_success = platform.clone();
                    }
                    installed = identity.collect(&proc, &run, &root, requested);
                    installed["collected_at_ms"] = json!(unix_ms());
                    installed["source"] = json!("active release and /proc/<pid>/exe");
                }
                let datapath = datapath_status(&proc, &health, &platform);
                let report = Snapshot {
                    schema: 2,
                    request_id: request,
                    started_at_ms: at,
                    finished_at_ms: unix_ms(),
                    collector_pid: std::process::id(),
                    collector_start_ticks: super::process_memory::start_ticks(&proc.join("self")),
                    resources: &resources,
                    installation: &installed,
                    platform: &platform,
                    datapath: &datapath,
                };
                if let Some(active) = active
                    && publish(&dir, active, &report).is_ok()
                {
                    request_seen = request;
                }
            }
        }
        match receiver.recv_timeout(Duration::from_millis(400)) {
            Ok(active) => {
                recording = active;
                if active {
                    last_sample = None;
                    last_slow = None;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn publish(dir: &Path, session: (u64, u64, SystemTime), report: &Snapshot<'_>) -> io::Result<()> {
    let temp = dir.join(format!("runtime.{}.new", std::process::id()));
    match fs::remove_file(&temp) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        let mut writer = io::BufWriter::new(file);
        serde_json::to_writer(&mut writer, report)?;
        writer.flush()?;
        let _guard = lock_diagnostics_dir(dir)?;
        if diagnostics_session(dir) != Some(session) || dir.join("paused").is_file() {
            return Err(io::Error::other("сеанс диагностики сменился"));
        }
        fs::rename(&temp, dir.join("runtime.json"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn datapath_status(proc: &Path, health: &Path, platform: &Value) -> Value {
    let at = unix_ms();
    let rows = [4, 6].map(|family| {
        let source = format!("datapath-health.{family}.json");
        let (file_age, state, reason) = runtime_health(&health.join(&source));
        let captured = state["captured_at_ms"].as_u64();
        let identity = datapath_identity(proc, family, &state);
        let age = match captured {
            Some(time) => at.checked_sub(time),
            None => file_age.map(|age| age.saturating_mul(1000)),
        };
        let (status, reason) = match (reason, identity, age) {
            ("missing", _, _) if family == 6 && platform["ipv6"]["configured"] == false => {
                ("unsupported", Some("ipv6_disabled"))
            }
            (reason, _, _) if reason != "ok" => ("unavailable", Some(reason)),
            (_, Some(false), _) => ("stale", Some("process_changed")),
            (_, None, _) => ("unavailable", Some("process_identity_unavailable")),
            (_, _, None) => ("unavailable", Some("clock_before_snapshot")),
            (_, _, Some(age)) if age > 15_000 => ("stale", Some("snapshot_too_old")),
            _ => ("ok", None),
        };
        let mut row = json!({
            "family":family,"source":source,"status":status,"reason":reason,
            "checked_at_ms":at,"collected_at_ms":captured,"age_ms":age,
            "age_source":if captured.is_some() {"timestamp"} else {"mtime"},
            "pid":state["pid"],"start_ticks":state["start_ticks"],
        });
        row["state"] = state;
        row
    });
    Value::Array(Vec::from(rows))
}

fn platform_status(root: &Path) -> Value {
    let mut value = collect_platform(root);
    value["collected_at_ms"] = json!(unix_ms());
    value["source"] = json!("r2o-firewall.sh diagnostics");
    value
}

fn collect_platform(root: &Path) -> Value {
    let Ok(path) = r2o_manager::active_component_path(root, "r2o-datapath") else {
        return unavailable("active_datapath_binary_unavailable");
    };
    let Some(slot) = path.parent().and_then(Path::parent) else {
        return unavailable("platform_adapter_unavailable");
    };
    // Штатный адаптер передаёт Rust те же параметры, с которыми ставились правила.
    let Ok(mut child) = Command::new(slot.join("router/r2o-firewall.sh"))
        .arg("diagnostics")
        .env("R2O_DIR", root)
        .env("R2O_DATAPATH_BIN", path)
        .env("R2O_IPV6_ENABLED_RUNTIME", "")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
    else {
        return unavailable("platform_probe_spawn_failed");
    };
    let timeout = Instant::now() + Duration::from_millis(700);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                return child
                    .stdout
                    .take()
                    .and_then(|stdout| {
                        if unsafe {
                            libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK)
                        } == -1
                        {
                            return None;
                        }
                        read_bounded(stdout, 16384).ok()
                    })
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                    .filter(Value::is_object)
                    .unwrap_or_else(|| unavailable("invalid_platform_snapshot"));
            }
            Ok(Some(_)) => return unavailable("platform_probe_failed_or_unsupported"),
            Ok(None) if Instant::now() < timeout => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                // Завершаем также дочерние nft/iptables или ndmc этой проверки.
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.wait();
                return unavailable("platform_probe_timeout");
            }
        }
    }
}

fn proc_lines(path: &Path) -> io::Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(
            "источник диагностики не является обычным файлом",
        ));
    }
    let bytes = read_bounded(file, PROC_LIMIT)?;
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

type Counters = [u64; 8];
type InterfaceCounters = BTreeMap<String, Counters>;
type QueueCounters = BTreeMap<(u64, u64), Counters>;

fn cpu(path: &Path) -> io::Result<BTreeMap<String, Counters>> {
    let text = proc_lines(&path.join("stat"))?;
    Ok(text
        .lines()
        .take_while(|line| line.starts_with("cpu"))
        .take(257)
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let id = fields.next()?;
            let mut row = [0; 8];
            for field in &mut row {
                *field = fields.next()?.parse().ok()?;
            }
            Some((id.into(), row))
        })
        .collect())
}

fn interfaces(path: &Path) -> io::Result<InterfaceCounters> {
    let text = proc_lines(&path.join("net/dev"))?;
    Ok(text
        .lines()
        .skip(2)
        .take(64)
        .filter_map(|line| {
            let (name, body) = line.rsplit_once(':')?;
            let name = name.trim();
            if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
                return None;
            }
            let mut row = [0; 8];
            let mut fields = body.split_ascii_whitespace();
            for target in &mut row[..4] {
                *target = fields.next()?.parse().ok()?;
            }
            fields.nth(3)?;
            for target in &mut row[4..] {
                *target = fields.next()?.parse().ok()?;
            }
            Some((name.into(), row))
        })
        .collect())
}

fn queues(path: &Path) -> io::Result<QueueCounters> {
    let text = proc_lines(&path.join("net/netfilter/nfnetlink_queue"))?;
    Ok(text
        .lines()
        .take(32)
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let mut row = [0; 8];
            for target in &mut row {
                *target = fields.next()?.parse().ok()?;
            }
            Some(((row[0], row[1]), row))
        })
        .collect())
}

#[derive(Default)]
struct SystemSampler {
    cpu: BTreeMap<String, Counters>,
    interfaces: InterfaceCounters,
    queues: QueueCounters,
    maximum_depth: BTreeMap<(u64, u64), u64>,
    last: Option<Instant>,
}

impl SystemSampler {
    fn collect(&mut self, proc: &Path, sys: &Path, now: Instant, at: u64) -> Value {
        let elapsed = self.last.map(|last| now.duration_since(last));
        self.last = Some(now);
        let cpu = match cpu(proc) {
            Ok(cpus) if !cpus.is_empty() => {
                let rows: Vec<_> =
                    cpus.iter()
                        .map(|(id, row)| {
                            let delta = difference(row, self.cpu.get(id));
                            let total = delta
                                .as_ref()
                                .map(|row| row.iter().map(|&v| v as f64).sum::<f64>());
                            let percentages = delta.zip(total.filter(|total| *total > 0.0)).map(
                                |(delta, total)| {
                                    values(
                                        &CPU_FIELDS,
                                        delta.map(|tick| tick as f64 * 100.0 / total),
                                    )
                                },
                            );
                            json!({"cpu":id,"ticks":values(&CPU_FIELDS,*row),"percent":percentages})
                        })
                        .collect();
                self.cpu = cpus;
                json!({"status":"ok","source":"/proc/stat","rows":rows})
            }
            _ => {
                self.cpu.clear();
                unavailable("cpu_counters_unavailable")
            }
        };
        let interfaces = match interfaces(proc) {
            Ok(interfaces) => {
                let rows: Vec<_> = interfaces.iter().map(|(name, row)| {
                    let delta = difference(row, self.interfaces.get(name));
                    let speed = read_number(&sys.join("class/net").join(name).join("speed"));
                    let rates = elapsed.filter(|elapsed| !elapsed.is_zero()).zip(delta)
                        .map(|(elapsed, delta)| values(&IF_FIELDS, delta.map(|value| value as f64 / elapsed.as_secs_f64())));
                    json!({"name":name,"link_speed_mbps":speed,"counters":values(&IF_FIELDS,*row),
                           "per_second":rates})
                }).collect();
                self.interfaces = interfaces;
                json!({"status":"ok","source":"/proc/net/dev","speed_source":"/sys/class/net/*/speed","rows":rows})
            }
            Err(_) => {
                self.interfaces.clear();
                unavailable("interface_counters_unavailable")
            }
        };
        let queue_state = match queues(proc) {
            Ok(queues) => {
                self.maximum_depth.retain(|key, _| queues.contains_key(key));
                let rows: Vec<_> = queues
                    .iter()
                    .map(|(key, row)| {
                        let (_, peer) = *key;
                        let old = self.queues.get(key);
                        let peak = self.maximum_depth.entry(*key).or_default();
                        if old.is_some_and(|old| row[5] < old[5] || row[6] < old[6]) {
                            *peak = 0;
                        }
                        *peak = (*peak).max(row[2]);
                        json!({"queue":row[0],"peer":peer,"depth":row[2],"sampled_peak_depth":*peak,
                        "kernel_drops":row[5],"userspace_drops":row[6],"sequence":row[7],
                        "kernel_drops_delta":old.and_then(|old| row[5].checked_sub(old[5])),
                        "userspace_drops_delta":old.and_then(|old| row[6].checked_sub(old[6]))})
                    })
                    .collect();
                self.queues = queues;
                json!({"status":"ok","source":"/proc/net/netfilter/nfnetlink_queue","rows":rows})
            }
            Err(_) => {
                self.queues.clear();
                self.maximum_depth.clear();
                unavailable("kernel_nfqueue_counters_unavailable")
            }
        };
        json!({"collected_at_ms":at,"interval_ms":elapsed.map(|elapsed| elapsed.as_millis()),
               "cpu":cpu,"interfaces":interfaces,"nfqueue":queue_state})
    }
}

fn difference(row: &Counters, old: Option<&Counters>) -> Option<Counters> {
    let mut delta = [0; 8];
    for (slot, (new, old)) in delta.iter_mut().zip(row.iter().zip(old?)) {
        *slot = new.checked_sub(*old)?;
    }
    Some(delta)
}

fn values<T: serde::Serialize>(names: &[&str; 8], row: [T; 8]) -> Value {
    Value::Object(
        names
            .iter()
            .zip(row)
            .map(|(&key, value)| (key.to_owned(), json!(value)))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_counters_use_a_monotonic_window_and_queue_owner() {
        let fixture = super::super::TestDir::new();
        let root = fixture.path();
        fs::create_dir_all(root.join("net/netfilter")).unwrap();
        let update = |cpu: &str, interface: &str, queue: &str| {
            fs::write(root.join("stat"), cpu).unwrap();
            fs::write(root.join("net/dev"), format!("\n\n eth0: {interface}\n")).unwrap();
            fs::write(root.join("net/netfilter/nfnetlink_queue"), queue).unwrap();
        };
        update(
            "cpu 10 0 20 30 40 50 60 0\ncpu0 10 0 20 30 40 50 60 0\n",
            "10 5 0 2 0 0 0 0 20 5 0 0 0 0 0 0",
            "2000 50 8 2 65535 1 4 200 1\n",
        );
        let mut sampler = SystemSampler::default();
        let start = Instant::now();
        let first = sampler.collect(root, root, start, 1000);
        assert!(first["cpu"]["rows"][1]["percent"].is_null());
        assert!(first["nfqueue"]["rows"][0]["kernel_drops_delta"].is_null());
        update(
            "cpu 20 0 30 50 40 50 60 0\ncpu0 20 0 30 50 40 50 60 0\n",
            "30 15 0 4 0 0 0 0 80 20 0 0 0 0 0 0",
            "2000 50 3 2 65535 3 7 203 1\n",
        );
        let next = sampler.collect(root, root, start + Duration::from_secs(2), 500);
        assert_eq!(next["interval_ms"], 2000);
        assert_eq!(next["cpu"]["rows"][1]["percent"]["idle"], 50.0);
        assert_eq!(
            next["interfaces"]["rows"][0]["per_second"]["rx_packets"],
            5.0
        );
        assert_eq!(next["nfqueue"]["rows"][0]["sampled_peak_depth"], 8);
        assert_eq!(next["nfqueue"]["rows"][0]["kernel_drops_delta"], 2);
        assert_eq!(next["nfqueue"]["rows"][0]["userspace_drops_delta"], 3);
        fs::write(
            root.join("net/netfilter/nfnetlink_queue"),
            "2000 99 2 2 65535 1 0 20 1\n",
        )
        .unwrap();
        let restarted = sampler.collect(root, root, start + Duration::from_secs(4), 4500);
        assert_eq!(restarted["nfqueue"]["rows"][0]["sampled_peak_depth"], 2);
        assert!(restarted["nfqueue"]["rows"][0]["kernel_drops_delta"].is_null());
    }

    #[test]
    fn datapath_reads_large_ipv4_independently_of_ipv6() {
        let fixture = super::super::TestDir::new();
        let root = fixture.path();
        fs::create_dir_all(root.join("123")).unwrap();
        fs::write(root.join("123/comm"), "r2o-datapath-li\n").unwrap();
        fs::write(
            root.join("123/stat"),
            format!("123 (r2o-datapath) S {} 42 0 0\n", "0 ".repeat(18)),
        )
        .unwrap();
        let snapshot = json!({"family":4,"pid":123,"start_ticks":42,"captured_at_ms":unix_ms(),
            "route_monitor":{"fixture":"x".repeat(20 * 1024)}});
        fs::write(
            root.join("datapath-health.4.json"),
            serde_json::to_vec(&snapshot).unwrap(),
        )
        .unwrap();
        let report = datapath_status(root, root, &Value::Null);
        assert_eq!(report[0]["status"], "ok");
        assert_eq!(report[1]["reason"], "missing");
    }
}

use r2o_core::control::{NfqueueStats, nfqueue_kernel_stats};
use r2o_core::cpu::{
    R2oCpuCoreCounters, R2oCpuCounters, r2o_cpu_delta, r2o_parse_cpu_core, r2o_parse_cpu_stat,
};
use std::collections::VecDeque;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const R2O_DEFAULT_MEASUREMENT_LIMIT: usize = 2;
const R2O_MAX_MEASUREMENT_WORKERS: usize = 64;
const R2O_MEASUREMENT_START_GAP_MS: u64 = 250;
const R2O_MEASUREMENT_CANCEL_POLL: Duration = Duration::from_millis(100);
const R2O_CPU_SAMPLE_INTERVAL_MS: u64 = 1000;
const R2O_CPU_EWMA_INTERVAL_MS: u64 = 10_000;
const R2O_CPU_RECOVERY_EWMA_INTERVAL_MS: u64 = 2 * R2O_CPU_SAMPLE_INTERVAL_MS;
const R2O_DISCOVERY_COST_MAX_AGE: Duration = Duration::from_secs(60);
const R2O_DISCOVERY_COST_SAMPLES: usize = 4;
pub const R2O_DISCOVERY_WORKER_STACK_BYTES: usize = 1 << 20;
const R2O_CPU_SHRINK_FREE: u64 = 250_000;
const R2O_CPU_GROW_FREE: u64 = 400_000;
const R2O_CPU_CRITICAL_FREE: u64 = 150_000;
const R2O_IRQ_HOT_CORE_PCT: u64 = 90;
const R2O_IRQ_BUSY_PCT: u64 = 50;
const R2O_PRESSURE_RECOVERY_MS: u64 = 2 * R2O_CPU_SAMPLE_INTERVAL_MS;
const CPU_PPM: u64 = 1_000_000;
const R2O_MEMORY_RESERVE_MIN_KB: u64 = 16 * 1024;
const R2O_WORKER_STACK_KB: u64 = (R2O_DISCOVERY_WORKER_STACK_BYTES / 1024) as u64;
// Оценка нового замера включает стек и временные выделения. В полевом
// замере D2K один поток с сокетами занимал 1–2 МиБ (6178b33).
const R2O_MEMORY_MEASUREMENT_ESTIMATE_KB: u64 = R2O_WORKER_STACK_KB + 1024;
const R2O_CONNTRACK_LIMIT_PERCENT: u64 = 60;
const R2O_LIMIT_LOG_STABLE_MS: u64 = 10_000;
const R2O_MEASUREMENT_LIMIT_CPU: u8 = 1;
const R2O_MEASUREMENT_LIMIT_MEMORY: u8 = 2;
const R2O_MEASUREMENT_LIMIT_CONNTRACK: u8 = 4;
const R2O_MEASUREMENT_LIMIT_SLOTS: u8 = 8;
pub(crate) const R2O_MEASUREMENT_LIMIT_NFQUEUE: u8 = 16;
pub(crate) const R2O_MEASUREMENT_LIMIT_IRQ: u8 = 32;
const NFQUEUE_STATS_MAX_AGE_MS: u64 = 3_000;
// Гистограмма сообщает верхнюю границу: 65 535 означает возраст выше 32 767 мкс.
const NFQUEUE_BUSY_P95_US: u32 = 65_535;
const NFQUEUE_MIN_TIMED_PACKETS: u32 = 20;

pub(crate) fn limiter_thresholds() -> serde_json::Value {
    serde_json::json!({
        "cpu":{"shrink_reserve_ppm":R2O_CPU_SHRINK_FREE,"growth_reserve_ppm":R2O_CPU_GROW_FREE,
            "critical_reserve_ppm":R2O_CPU_CRITICAL_FREE,"min_low_windows":2},
        "irq":{"core_busy_pct":R2O_IRQ_HOT_CORE_PCT,"irq_and_softirq_pct":R2O_IRQ_BUSY_PCT,"min_busy_windows":2},
        "memory":{"reserve_min_kib":R2O_MEMORY_RESERVE_MIN_KB,
            "next_measurement_estimate_kib":R2O_MEMORY_MEASUREMENT_ESTIMATE_KB,
            "next_worker_stack_bytes":R2O_DISCOVERY_WORKER_STACK_BYTES},
        "conntrack":{"occupancy_pct":R2O_CONNTRACK_LIMIT_PERCENT},
        "nfqueue":{"max_timing_age_ms":NFQUEUE_STATS_MAX_AGE_MS,"busy_p95_us_upper_bound":NFQUEUE_BUSY_P95_US,
            "min_timed_packets":NFQUEUE_MIN_TIMED_PACKETS,"busy_depth_fraction":0.5,"min_busy_windows":2},
        "pressure_hold_ms":R2O_PRESSURE_RECOVERY_MS,
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum NfqueuePressure {
    #[default]
    Clear,
    Busy,
    Congested,
    Full,
}

#[derive(Clone, Copy)]
struct NfqueueSample {
    stats: NfqueueStats,
    slow_windows: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct R2oNfqueueReading {
    queue: u16,
    owner: u32,
    capacity: u32,
    depth: Option<u32>,
    kernel_drops: Option<u32>,
    userspace_drops: Option<u32>,
    p95_packet_age_us: Option<u32>,
    timed_packets: Option<u32>,
    slow_windows: Option<u8>,
    sustained_depth: bool,
    losses_in_last_window: bool,
    pressure: NfqueuePressure,
}

fn nfqueue_reading(
    sample: NfqueueSample,
    proc_queues: &str,
    now_ms: Option<u64>,
    previous: Option<R2oNfqueueReading>,
) -> Option<R2oNfqueueReading> {
    let stats = sample.stats;
    let kernel = nfqueue_kernel_stats(proc_queues, stats.queue);
    if kernel.is_some_and(|entry| entry.owner != stats.owner) {
        return None;
    }
    let fresh = now_ms
        .and_then(|now| now.checked_sub(stats.sampled_at_ms))
        .is_some_and(|age| age <= NFQUEUE_STATS_MAX_AGE_MS);
    if kernel.is_none() && !fresh {
        return None;
    }
    let depth = kernel.map(|entry| entry.depth);
    let kernel_drops = kernel.and_then(|entry| entry.kernel_drops);
    let userspace_drops = kernel.and_then(|entry| entry.userspace_drops);
    let counter_increased = |previous: Option<u32>, current: Option<u32>| {
        previous.zip(current).is_some_and(|(old, new)| new > old)
    };
    let previous = previous.filter(|old| old.queue == stats.queue && old.owner == stats.owner);
    let lost_packets = previous.is_some_and(|old| {
        counter_increased(old.kernel_drops, kernel_drops)
            || counter_increased(old.userspace_drops, userspace_drops)
    });
    let half_capacity = stats.capacity.div_ceil(2);
    let busy = depth.is_some_and(|depth| depth >= half_capacity);
    let sustained_depth = busy
        && previous.is_some_and(|old| {
            old.capacity == stats.capacity && old.depth.is_some_and(|depth| depth >= half_capacity)
        });
    let pressure = if depth.is_some_and(|depth| depth >= stats.capacity) {
        NfqueuePressure::Full
    } else if lost_packets || sustained_depth || (fresh && sample.slow_windows >= 2) {
        NfqueuePressure::Congested
    } else if busy {
        NfqueuePressure::Busy
    } else {
        NfqueuePressure::Clear
    };

    Some(R2oNfqueueReading {
        queue: stats.queue,
        owner: stats.owner,
        capacity: stats.capacity,
        depth,
        kernel_drops,
        userspace_drops,
        p95_packet_age_us: (fresh && stats.timed_packets != 0).then_some(stats.p95_packet_age_us),
        timed_packets: fresh.then_some(stats.timed_packets),
        slow_windows: fresh.then_some(sample.slow_windows),
        sustained_depth,
        losses_in_last_window: lost_packets,
        pressure,
    })
}

fn unix_time_ms() -> Option<u64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    now.as_millis().try_into().ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct R2oCpuCoreLoad {
    cpu: u32,
    usage_pct: u64,
    irq_pct: Option<u64>,
    softirq_pct: Option<u64>,
    available_to_controller: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oMemoryStats {
    available_kb: u64,
    total_kb: u64,
}

impl R2oMemoryStats {
    fn extra_workers(self, cost_kb: u64) -> usize {
        let available = self.available_kb.saturating_sub(R2O_MEMORY_RESERVE_MIN_KB);
        (available / cost_kb).min(R2O_MAX_MEASUREMENT_WORKERS as u64) as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oConntrackStats {
    count: u64,
    max: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct R2oResourceReading {
    cpu: Option<R2oCpuCounters>,
    cpu_cores: Vec<(u32, R2oCpuCoreCounters)>,
    memory: Option<R2oMemoryStats>,
    conntrack: Option<R2oConntrackStats>,
}

fn r2o_cpu_fraction(ticks: u64, total: u64) -> u64 {
    ticks.checked_mul(CPU_PPM).map_or_else(
        || (u128::from(ticks) * u128::from(CPU_PPM) / u128::from(total)) as u64,
        |scaled| scaled / total,
    )
}

fn r2o_cpu_free(previous: R2oCpuCounters, current: R2oCpuCounters) -> Option<u64> {
    let (busy, total) = r2o_cpu_delta(previous, current)?;
    Some(CPU_PPM - r2o_cpu_fraction(busy, total))
}

#[cfg(target_os = "linux")]
fn r2o_cpu_affinity() -> Option<libc::cpu_set_t> {
    let mut mask = std::mem::MaybeUninit::<libc::cpu_set_t>::zeroed();
    // Все измерения используют маску лидера процесса, даже при чтении из worker.
    let result = unsafe {
        libc::sched_getaffinity(
            libc::getpid(),
            std::mem::size_of::<libc::cpu_set_t>(),
            mask.as_mut_ptr(),
        )
    };
    (result == 0).then(|| unsafe { mask.assume_init() })
}

fn r2o_cpu_percent(fraction: u64) -> u64 {
    (fraction.saturating_add(5_000) / 10_000).min(100)
}

fn r2o_meminfo_field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        line.strip_prefix(key)?
            .strip_prefix(':')?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

fn r2o_parse_meminfo(text: &str) -> Option<R2oMemoryStats> {
    let total_kb = r2o_meminfo_field(text, "MemTotal")?;
    let available_kb = r2o_meminfo_field(text, "MemAvailable")
        .or_else(|| {
            // Linux 3.4 не публикует MemAvailable. Учитываем лишь часть
            // неактивного файлового кэша и освобождаемого slab.
            let free = r2o_meminfo_field(text, "MemFree")?;
            let file = r2o_meminfo_field(text, "Inactive(file)").unwrap_or(0);
            let slab = r2o_meminfo_field(text, "SReclaimable").unwrap_or(0);
            Some(free.saturating_add(file / 2).saturating_add(slab / 2))
        })?
        .min(total_kb);
    (total_kb > 0).then_some(R2oMemoryStats {
        available_kb,
        total_kb,
    })
}

fn r2o_read_counter(path: &str) -> Option<u64> {
    fs::read_to_string(path)
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

impl R2oResourceReading {
    fn r2o_read_proc() -> Self {
        let (cpu, cpu_cores) = fs::read_to_string("/proc/stat")
            .map(|text| {
                let mut lines = text.lines();
                let cpu = lines.next().and_then(r2o_parse_cpu_stat);
                #[cfg(target_os = "linux")]
                let affinity = r2o_cpu_affinity();
                let cores = lines
                    .take_while(|line| line.starts_with("cpu"))
                    .filter_map(r2o_parse_cpu_core)
                    .collect::<Vec<_>>();
                #[cfg(target_os = "linux")]
                let cores = if let Some(mask) = &affinity {
                    let mut cores = cores;
                    for (id, core) in &mut cores {
                        core.available_to_controller = *id < libc::CPU_SETSIZE as u32
                            && unsafe { libc::CPU_ISSET(*id as usize, mask) };
                    }
                    cores
                } else {
                    cores
                };
                (cpu, cores)
            })
            .unwrap_or_default();
        let memory = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|text| r2o_parse_meminfo(&text));
        let conntrack = r2o_read_counter("/proc/sys/net/netfilter/nf_conntrack_count")
            .zip(r2o_read_counter("/proc/sys/net/netfilter/nf_conntrack_max"))
            .filter(|(_, max)| *max > 0)
            .map(|(count, max)| R2oConntrackStats { count, max });
        Self {
            cpu,
            cpu_cores,
            memory,
            conntrack,
        }
    }
}

fn r2o_measurement_worker_cap(total_memory_kb: Option<u64>) -> usize {
    total_memory_kb.map_or(R2O_MAX_MEASUREMENT_WORKERS, |total_kb| {
        let memory = R2oMemoryStats {
            total_kb,
            available_kb: total_kb,
        };
        memory
            .extra_workers(R2O_WORKER_STACK_KB)
            .clamp(1, R2O_MAX_MEASUREMENT_WORKERS)
    })
}

pub fn r2o_system_measurement_worker_cap() -> usize {
    let memory = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| r2o_meminfo_field(&text, "MemTotal").filter(|&total_kb| total_kb != 0));
    let max = r2o_measurement_worker_cap(memory);
    let configured = std::env::var("R2O_MEASUREMENT_LIMIT")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|count| (1..=R2O_MAX_MEASUREMENT_WORKERS).contains(count));
    configured.map_or(max, |limit| limit.min(max))
}

#[derive(Default)]
struct R2oDiscoveryCosts {
    recent: [Option<(Instant, u16)>; R2O_DISCOVERY_COST_SAMPLES],
    next: usize,
}

impl R2oDiscoveryCosts {
    fn record(&mut self, now: Instant, millicores: u16) {
        self.recent[self.next] = Some((now, millicores));
        self.next = (self.next + 1) % self.recent.len();
    }

    fn estimate(&self, now: Instant) -> Option<u16> {
        let mut samples = self
            .recent
            .iter()
            .flatten()
            .filter(|(at, _)| now.saturating_duration_since(*at) <= R2O_DISCOVERY_COST_MAX_AGE)
            .map(|(_, millicores)| *millicores);
        // Два независимых измерения нужны перед изменением допуска. Берём
        // максимум свежих значений, чтобы не прятать дорогую задачу за сетевым ожиданием.
        let first = samples.next()?;
        samples.max().map(|maximum| maximum.max(first))
    }
}

struct R2oAdaptiveLimit {
    max_slots: usize,
    limit: usize,
    grow_pending: bool,
    res_seq: u64,
    limit_seq: u64,
    cpu_previous: Option<R2oCpuCounters>,
    cpu_cores_previous: Vec<(u32, R2oCpuCoreCounters)>,
    cpu_free_u: Option<u64>,
    cpu_usage_pct: Option<u64>,
    busiest_core_usage_pct: Option<u64>,
    core_loads: Vec<R2oCpuCoreLoad>,
    available_millicores: Option<u64>,
    cpu_headroom_millicores: Option<u64>,
    discovery_cost_millicores: Option<u16>,
    network_observed: bool,
    cpu_low_windows: u8,
    irq_busy_windows: u8,
    cpu_recovery_until_ms: u64,
    nfqueue_recovery_until_ms: u64,
    cpu_try_ms: Option<u64>,
    memory: Option<R2oMemoryStats>,
    conntrack: Option<R2oConntrackStats>,
    nfqueue: NfqueuePressure,
    limiter: u8,
    limit_since_ms: u64,
    logged_valid: bool,
    logged_limit: usize,
    logged_limiter: u8,
}

impl R2oAdaptiveLimit {
    fn new(max_slots: usize) -> Self {
        let max_slots = max_slots.max(1);
        let default_limit = R2O_DEFAULT_MEASUREMENT_LIMIT.min(max_slots);
        Self {
            max_slots,
            limit: default_limit,
            grow_pending: false,
            res_seq: 0,
            limit_seq: 0,
            cpu_previous: None,
            cpu_cores_previous: Vec::new(),
            cpu_free_u: None,
            cpu_usage_pct: None,
            busiest_core_usage_pct: None,
            core_loads: Vec::new(),
            available_millicores: None,
            cpu_headroom_millicores: None,
            discovery_cost_millicores: None,
            network_observed: false,
            cpu_low_windows: 0,
            irq_busy_windows: 0,
            cpu_recovery_until_ms: 0,
            nfqueue_recovery_until_ms: 0,
            cpu_try_ms: None,
            memory: None,
            conntrack: None,
            nfqueue: NfqueuePressure::Clear,
            limiter: 0,
            limit_since_ms: 0,
            logged_valid: false,
            logged_limit: default_limit,
            logged_limiter: 0,
        }
    }

    fn limit(&self) -> usize {
        self.limit
    }

    fn r2o_sample(
        &mut self,
        now_ms: u64,
        reading: R2oResourceReading,
        active: usize,
        queued: usize,
    ) -> Option<String> {
        let previous_limit = self.limit;
        let previous_limiter = self.limiter;
        self.res_seq = self.res_seq.saturating_add(1);
        let elapsed_ms = self
            .cpu_try_ms
            .map_or(0, |previous| now_ms.saturating_sub(previous).max(1));
        self.cpu_try_ms = Some(now_ms);
        self.memory = reading.memory.filter(|memory| memory.total_kb > 0);
        self.conntrack = reading.conntrack.filter(|stats| stats.max > 0);

        // При hotplug и смене маски сравниваем только показания одного CPU.
        let cpu_scope =
            |&(id, core): &(u32, R2oCpuCoreCounters)| (id, core.available_to_controller);
        if !self
            .cpu_cores_previous
            .iter()
            .map(cpu_scope)
            .eq(reading.cpu_cores.iter().map(cpu_scope))
        {
            self.cpu_free_u = None;
            self.cpu_low_windows = 0;
            self.irq_busy_windows = 0;
        }
        self.core_loads.clear();
        let mut available_ppm = 0_u64;
        let mut reachable_busy = 0_u64;
        let mut reachable_total = 0_u64;
        let mut irq_hot = false;
        for &(id, current) in &reading.cpu_cores {
            let Ok(index) = self
                .cpu_cores_previous
                .binary_search_by_key(&id, |&(id, _)| id)
            else {
                continue;
            };
            let previous = self.cpu_cores_previous[index].1;
            let Some((busy, total)) = r2o_cpu_delta(previous.usage, current.usage) else {
                continue;
            };
            let busy_ppm = r2o_cpu_fraction(busy, total);
            if current.available_to_controller {
                reachable_busy = reachable_busy.saturating_add(busy);
                reachable_total = reachable_total.saturating_add(total);
                available_ppm += CPU_PPM - busy_ppm;
            }
            let usage_pct = r2o_cpu_percent(busy_ppm);
            let (irq_pct, softirq_pct) = previous.interrupts.zip(current.interrupts).map_or(
                (None, None),
                |((old_irq, old_softirq), (irq, softirq))| {
                    let percent = |old, new: u64| {
                        new.checked_sub(old)
                            .filter(|&ticks| ticks <= busy)
                            .map(|ticks| r2o_cpu_percent(r2o_cpu_fraction(ticks, total)))
                    };
                    (percent(old_irq, irq), percent(old_softirq, softirq))
                },
            );
            irq_hot |= usage_pct >= R2O_IRQ_HOT_CORE_PCT
                && irq_pct.unwrap_or(0) + softirq_pct.unwrap_or(0) >= R2O_IRQ_BUSY_PCT;
            self.core_loads.push(R2oCpuCoreLoad {
                cpu: id,
                usage_pct,
                irq_pct,
                softirq_pct,
                available_to_controller: current.available_to_controller,
            });
        }
        self.available_millicores = (reachable_total != 0).then_some((available_ppm + 500) / 1_000);
        self.busiest_core_usage_pct = self.core_loads.iter().map(|core| core.usage_pct).max();
        self.irq_busy_windows = if irq_hot {
            self.irq_busy_windows.saturating_add(1)
        } else {
            0
        };
        let aggregate_free = self
            .cpu_previous
            .zip(reading.cpu)
            .and_then(|(previous, current)| r2o_cpu_free(previous, current));
        self.cpu_usage_pct = aggregate_free.map(|free| r2o_cpu_percent(CPU_PPM - free));
        // Учитываем свободную долю доступных CPU и общий резерв для роутера.
        let instant_free = aggregate_free.map(|aggregate| {
            if reachable_total == 0 {
                aggregate
            } else {
                aggregate.min(CPU_PPM - r2o_cpu_fraction(reachable_busy, reachable_total))
            }
        });
        self.cpu_previous = reading.cpu;
        self.cpu_cores_previous = reading.cpu_cores;
        self.cpu_free_u = instant_free.map(|instant| match self.cpu_free_u {
            None => instant,
            Some(previous) => {
                let delta = instant as i64 - previous as i64;
                let elapsed_ms = elapsed_ms.min(u64::from(u32::MAX)) as i64;
                let interval = if delta > 0 {
                    R2O_CPU_RECOVERY_EWMA_INTERVAL_MS
                } else {
                    R2O_CPU_EWMA_INTERVAL_MS
                };
                let change = delta * elapsed_ms / (elapsed_ms + interval as i64);
                (previous as i64 + change) as u64
            }
        });

        let valid = self.cpu_free_u.is_some() && self.memory.is_some();
        let cpu_free = self.cpu_free_u.unwrap_or_default();
        let cpu_critical = instant_free.is_some_and(|free| free <= R2O_CPU_CRITICAL_FREE);
        let cpu_low = instant_free.is_some_and(|free| free < R2O_CPU_SHRINK_FREE);
        self.cpu_low_windows = if cpu_low {
            self.cpu_low_windows.saturating_add(1)
        } else {
            0
        };
        let cpu_overloaded = cpu_critical || self.cpu_low_windows >= 2;
        if cpu_overloaded {
            self.cpu_recovery_until_ms = now_ms.saturating_add(R2O_PRESSURE_RECOVERY_MS);
        }
        if self.nfqueue >= NfqueuePressure::Congested {
            self.nfqueue_recovery_until_ms = now_ms.saturating_add(R2O_PRESSURE_RECOVERY_MS);
        }
        let nfqueue_hold =
            self.nfqueue != NfqueuePressure::Clear || now_ms < self.nfqueue_recovery_until_ms;
        let cpu_shrink = cpu_overloaded
            || self
                .cpu_free_u
                .is_some_and(|free| free < R2O_CPU_SHRINK_FREE);
        let safe_free = instant_free
            .zip(self.cpu_free_u)
            .map(|(instant, smoothed)| instant.min(smoothed));
        self.cpu_headroom_millicores = self
            .available_millicores
            .zip(instant_free)
            .zip(safe_free)
            .and_then(|((available, instant), free)| {
                // Конвертируем только часть свободных CPU сверх защищённого резерва.
                (available * free.saturating_sub(R2O_CPU_SHRINK_FREE)).checked_div(instant)
            });
        let conventional_growth = safe_free.is_some_and(|free| free >= R2O_CPU_GROW_FREE);
        let growth_fits = self
            .cpu_headroom_millicores
            .zip(self.discovery_cost_millicores)
            .map_or(conventional_growth, |(headroom, cost)| {
                (conventional_growth || self.network_observed) && u64::from(cost) <= headroom
            });
        let cpu_hold = now_ms < self.cpu_recovery_until_ms || (safe_free.is_some() && !growth_fits);
        let irq_hold = self.irq_busy_windows >= 2;
        let memory_short = self
            .memory
            .is_some_and(|memory| memory.available_kb < R2O_MEMORY_RESERVE_MIN_KB);
        // Резидентная память начатых и приостановленных работ уже учтена
        // в MemAvailable. Оцениваем только стоимость новых замеров.
        let extra_measurements = self
            .memory
            .map(|memory| memory.extra_workers(R2O_MEMORY_MEASUREMENT_ESTIMATE_KB));
        let memory_hold = extra_measurements == Some(0);
        let conntrack_short = self.conntrack.is_some_and(|stats| {
            u128::from(stats.count) * 100
                >= u128::from(stats.max) * u128::from(R2O_CONNTRACK_LIMIT_PERCENT)
        });

        if self.nfqueue >= NfqueuePressure::Congested
            || cpu_shrink
            || memory_short
            || conntrack_short
        {
            self.limit = (self.limit / 2).max(1);
            self.grow_pending = false;
        } else if !valid {
            self.limit = self.limit.min(R2O_DEFAULT_MEASUREMENT_LIMIT);
            self.grow_pending = false;
        } else {
            if !cpu_hold
                && !irq_hold
                && !nfqueue_hold
                && !memory_hold
                && (self.grow_pending || (active >= self.limit && queued > 0))
                && self.limit < self.max_slots
            {
                self.limit += 1;
            }
            self.grow_pending = false;
        }
        let memory_capped = extra_measurements.is_some_and(|extra| {
            // Сохраняем один слот для последовательной работы при низкой памяти.
            let cap = if memory_short {
                1
            } else {
                active.saturating_add(extra).max(1)
            };
            let capped = self.limit > cap;
            self.limit = self.limit.min(cap);
            capped
        });

        let mut limiter = if nfqueue_hold {
            R2O_MEASUREMENT_LIMIT_NFQUEUE
        } else {
            0
        };
        if irq_hold {
            limiter |= R2O_MEASUREMENT_LIMIT_IRQ;
        }
        if cpu_shrink || cpu_hold {
            limiter |= R2O_MEASUREMENT_LIMIT_CPU;
        }
        if memory_hold || memory_capped {
            limiter |= R2O_MEASUREMENT_LIMIT_MEMORY;
        }
        if conntrack_short {
            limiter |= R2O_MEASUREMENT_LIMIT_CONNTRACK;
        }
        if valid && limiter == 0 && self.limit >= self.max_slots {
            limiter |= R2O_MEASUREMENT_LIMIT_SLOTS;
        }
        if self.limit != previous_limit || limiter != previous_limiter {
            self.limit_since_ms = now_ms;
            self.limit_seq = self.res_seq;
        }
        self.limiter = limiter;

        if valid == self.logged_valid
            && ((self.limit == self.logged_limit && limiter == self.logged_limiter)
                || now_ms.saturating_sub(self.limit_since_ms) < R2O_LIMIT_LOG_STABLE_MS)
        {
            return None;
        }
        self.logged_valid = valid;
        self.logged_limit = self.limit;
        self.logged_limiter = limiter;
        let reason = r2o_limiter_text(limiter);
        if !valid {
            return Some(format!(
                "замеров {active} из {} (неполные данные о CPU или памяти{}{})",
                self.limit,
                if reason.is_empty() { "" } else { ", " },
                reason,
            ));
        }

        let memory = self.memory.expect("проверенная память");
        let conntrack = self
            .conntrack
            .map(|stats| format!("{} %", r2o_conntrack_percent(stats)))
            .unwrap_or_else(|| "нет данных".into());
        Some(format!(
            "замеров {active} из {}, {}, резерв CPU планировщика {} %, память доступна {} МБ из {}, conntrack {conntrack}",
            self.limit,
            if reason.is_empty() {
                "запас по всем ресурсам"
            } else {
                &reason
            },
            r2o_cpu_percent(cpu_free),
            memory.available_kb / 1024,
            memory.total_kb / 1024,
        ))
    }

    fn r2o_mark_slot_demand(&mut self, active: usize, waiting: bool) {
        if waiting && active >= self.limit {
            self.grow_pending = true;
        }
    }
}

fn r2o_conntrack_percent(stats: R2oConntrackStats) -> u64 {
    if stats.count >= stats.max {
        100
    } else {
        (u128::from(stats.count) * 100 / u128::from(stats.max)) as u64
    }
}

fn r2o_limiter_text(limiter: u8) -> String {
    [
        (R2O_MEASUREMENT_LIMIT_CPU, "процессор"),
        (R2O_MEASUREMENT_LIMIT_MEMORY, "память"),
        (R2O_MEASUREMENT_LIMIT_CONNTRACK, "conntrack"),
        (R2O_MEASUREMENT_LIMIT_SLOTS, "слоты"),
        (R2O_MEASUREMENT_LIMIT_NFQUEUE, "NFQUEUE"),
        (R2O_MEASUREMENT_LIMIT_IRQ, "IRQ/softirq"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (limiter & bit != 0).then_some(name))
    .collect::<Vec<_>>()
    .join(" / ")
}

struct R2oGateState {
    adaptive: R2oAdaptiveLimit,
    nfqueue: [Option<NfqueueSample>; 2],
    nfqueue_readings: [Option<R2oNfqueueReading>; 2],
    discovery_costs: R2oDiscoveryCosts,
    active: usize,
    pending_tcp_discovery: [usize; 2],
    tcp_admission_sequence: u64,
    initial_start_limit: usize,
    initial_starts: usize,
    waiters: VecDeque<R2oMeasurementWaiter>,
    next_waiter: u64,
    live_workers: Vec<R2oLiveWorker>,
    next_worker: u64,
    last_sample: Option<Instant>,
    last_started: Option<Instant>,
    scheduler_tick_seen: bool,
}

impl R2oGateState {
    fn live_worker_mut(&mut self, id: u64) -> Option<&mut R2oLiveWorker> {
        self.live_workers.iter_mut().find(|worker| worker.id == id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum R2oMeasurementWaiterKind {
    Tcp,
    FamilyRecovery,
    Discovery,
    Other,
    QuicYield,
}

/// C `task_job` + транспорт для `worker_type` (`core/sched.c:6026-6034`).
/// R2O не заводит отдельный поток на CONTACT/DNS_HEALTH, но тип существует:
/// `worker_type` — чистое отображение job/transport, а не список потоков.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oWorkerType {
    Unknown,
    ClassifyTcp,
    ClassifyQuic,
    Contact,
    Verify,
    Voice,
    DnsHealth,
    Raw,
}

/// C `worker_type`: тип worker'а для диагностики (`worker_oldest_type`).
pub const fn r2o_worker_type(worker: R2oWorkerType) -> &'static str {
    match worker {
        R2oWorkerType::ClassifyTcp => "TCP",
        R2oWorkerType::ClassifyQuic => "QUIC",
        R2oWorkerType::Verify => "VERIFY",
        R2oWorkerType::Contact => "CONTACT",
        R2oWorkerType::Voice => "VOICE",
        R2oWorkerType::DnsHealth => "DNS_HEALTH",
        R2oWorkerType::Raw => "RAW",
        R2oWorkerType::Unknown => "UNKNOWN",
    }
}

/// C-коды `task_job` (`JOB_NONE=0`, `JOB_CLASSIFY=1`, `JOB_CONTACT=2`,
/// `JOB_VERIFY=3`, `JOB_VOICE=4`, `JOB_DNS_HEALTH=5`) для differential.
pub const fn r2o_worker_type_for_c(job: u8, transport: u8) -> &'static str {
    match job {
        1 => {
            if transport == 17 {
                "QUIC"
            } else {
                "TCP"
            }
        }
        2 => "CONTACT",
        3 => "VERIFY",
        4 => "VOICE",
        5 => "DNS_HEALTH",
        _ => "UNKNOWN",
    }
}

#[derive(Clone, Copy, Debug)]
struct R2oLiveWorker {
    id: u64,
    worker_type: R2oWorkerType,
    started: Instant,
    discovery_cpu: Option<R2oLiveDiscoveryCpu>,
}

#[derive(Clone, Copy, Debug)]
struct R2oLiveDiscoveryCpu {
    clock: i32,
    sampled_at: Instant,
    cpu_ns: u64,
}

fn r2o_register_live_worker(
    state: &mut R2oGateState,
    worker_type: R2oWorkerType,
    now: Instant,
) -> u64 {
    let id = state.next_worker;
    state.next_worker = state.next_worker.wrapping_add(1);
    state.live_workers.push(R2oLiveWorker {
        id,
        worker_type,
        started: now,
        discovery_cpu: None,
    });
    id
}

fn r2o_forget_live_worker(state: &mut R2oGateState, id: u64) {
    state.live_workers.retain(|worker| worker.id != id);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oMeasurementWaiter {
    id: u64,
    kind: R2oMeasurementWaiterKind,
    tcp_target: bool,
    ipv6: bool,
    quic_tcp_turn: u64,
    /// `Some` — при выдаче слота зарегистрировать живого worker'а этого типа.
    /// `None` — замена после yield: запись уже существует и переживает паузу.
    worker_type: Option<R2oWorkerType>,
}

fn r2o_queue_measurement_waiter(
    state: &mut R2oGateState,
    kind: R2oMeasurementWaiterKind,
    tcp_target: bool,
    worker: Option<(R2oWorkerType, bool)>,
) -> u64 {
    let waiter = R2oMeasurementWaiter {
        id: state.next_waiter,
        kind,
        tcp_target: tcp_target || kind == R2oMeasurementWaiterKind::Tcp,
        ipv6: worker.is_some_and(|(_, ipv6)| ipv6),
        quic_tcp_turn: state.tcp_admission_sequence,
        worker_type: worker.map(|(kind, _)| kind),
    };
    state.next_waiter = state.next_waiter.wrapping_add(1);
    state.waiters.push_back(waiter);
    if kind != R2oMeasurementWaiterKind::QuicYield {
        state.adaptive.r2o_mark_slot_demand(state.active, true);
    }
    waiter.id
}

fn r2o_next_measurement_position(state: &R2oGateState) -> Option<usize> {
    let waiters = &state.waiters;
    if let Some(position) = waiters
        .iter()
        .position(|waiter| waiter.kind == R2oMeasurementWaiterKind::QuicYield)
    {
        let quic = &waiters[position];
        let pending_tcp = state.pending_tcp_discovery != [0; 2];
        let tcp = waiters.iter().position(|waiter| {
            waiter.tcp_target
                || (pending_tcp
                    && waiter.kind == R2oMeasurementWaiterKind::Discovery
                    && state.pending_tcp_discovery[usize::from(waiter.ipv6)] != 0)
        });
        if quic.quic_tcp_turn != state.tcp_admission_sequence {
            return Some(position);
        }
        // TCP может быть ещё в очереди целей. В этом случае QUIC ждёт его
        // допуска, даже если ещё не создан поток, запрашивающий слот.
        return tcp.or((!pending_tcp).then_some(position));
    }
    waiters
        .iter()
        .position(|waiter| waiter.kind == R2oMeasurementWaiterKind::FamilyRecovery)
        .or_else(|| (!waiters.is_empty()).then_some(0))
}

#[cfg(test)]
fn r2o_next_measurement_waiter(state: &R2oGateState) -> Option<u64> {
    r2o_next_measurement_position(state).map(|position| state.waiters[position].id)
}

struct R2oGateShared {
    state: Mutex<R2oGateState>,
    changed: Condvar,
    started: Instant,
    minimum_start_gap: Option<Duration>,
}

#[derive(Clone)]
pub struct R2oMeasurementGate {
    shared: Arc<R2oGateShared>,
    dual_stack_family: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oMeasurementSnapshot {
    pub active: usize,
    pub limit: usize,
    pub queued: usize,
    pub cores: Option<u32>,
    pub cpu_usage_pct: Option<u64>,
    pub busiest_core_usage_pct: Option<u64>,
    pub scheduler_cpu_reserve_pct: Option<u64>,
    pub scheduler_cpu_available_millicores: Option<u64>,
    pub scheduler_cpu_headroom_millicores: Option<u64>,
    pub discovery_cost_millicores: Option<u16>,
    pub cpu_cores: Vec<R2oCpuCoreLoad>,
    pub nfqueue: [Option<R2oNfqueueReading>; 2],
    pub limiter_evidence: R2oLimiterEvidence,
    pub limiter_mask: u8,
    pub memory_kb: Option<(u64, u64, u64)>,
    pub conntrack: Option<(u64, u64)>,
    pub mem_avail_mb: Option<u64>,
    pub mem_total_mb: Option<u64>,
    pub conntrack_pct: Option<u64>,
    pub limited_by: Option<String>,
    pub grow_pending: bool,
    pub resource_sequence: u64,
    pub limit_sequence: u64,
    /// C `worker_oldest_age_ms`: возраст самого старого живого worker'а.
    pub worker_oldest_age_ms: Option<u64>,
    /// C `worker_oldest_type`: его тип (`TCP`/`QUIC`/…), пусто — живых нет.
    pub worker_oldest_type: &'static str,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct R2oLimiterEvidence {
    sample_age_ms: Option<u64>,
    limiter_age_ms: u64,
    cpu_reserve_ppm: Option<u64>,
    available_millicores: Option<u64>,
    headroom_millicores: Option<u64>,
    next_measurement_millicores: Option<u16>,
    low_cpu_windows: u8,
    busy_irq_windows: u8,
    memory_extra_worker_stacks: Option<usize>,
    memory_extra_measurements: Option<usize>,
    nfqueue: [Option<R2oNfqueueReading>; 2],
    cpu_hold_remaining_ms: u64,
    nfqueue_hold_remaining_ms: u64,
}

/// Время CPU относится к тому потоку, который начал отсчёт.
pub struct R2oDiscoveryCpuSample {
    cpu_ns: u64,
    started: Instant,
    thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl R2oDiscoveryCpuSample {
    fn start() -> Option<Self> {
        Some(Self {
            cpu_ns: r2o_thread_cpu_ns()?,
            started: Instant::now(),
            thread: std::marker::PhantomData,
        })
    }
}

fn r2o_thread_cpu_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        r2o_cpu_clock_ns(libc::CLOCK_THREAD_CPUTIME_ID)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn r2o_current_thread_clock() -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        let mut clock = 0;
        let result = unsafe { libc::pthread_getcpuclockid(libc::pthread_self(), &mut clock) };
        (result == 0).then_some(clock)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn r2o_cpu_clock_ns(_clock: i32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
        // Эта форма clock_gettime доступна и на Linux до появления time64.
        if unsafe { libc::clock_gettime(_clock, time.as_mut_ptr()) } != 0 {
            return None;
        }
        let time = unsafe { time.assume_init() };
        let seconds = u64::try_from(time.tv_sec).ok()?;
        let nanos = u64::try_from(time.tv_nsec).ok()?;
        seconds.checked_mul(1_000_000_000)?.checked_add(nanos)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn r2o_discovery_cpu_millicores(cpu_ns: u64, elapsed: Duration) -> Option<u16> {
    // Не используем короткие локальные исходы и часы с недостаточным временем наблюдения.
    if elapsed < Duration::from_millis(R2O_MEASUREMENT_START_GAP_MS) {
        return None;
    }
    let wall_ns = elapsed.as_nanos().min(u128::from(u64::MAX)) as u64;
    Some(
        cpu_ns
            .saturating_mul(1_000)
            .div_ceil(wall_ns)
            .clamp(1, 1_000) as u16,
    )
}

pub struct R2oMeasurementPermit {
    shared: Arc<R2oGateShared>,
    active: bool,
    yielded_duration: Duration,
    worker_id: Option<u64>,
    discovery_cpu_millicores: Option<u16>,
}

impl R2oMeasurementGate {
    pub fn new(max_slots: usize) -> Self {
        Self::r2o_new(max_slots, None)
    }

    pub fn r2o_with_start_gap(max_slots: usize) -> Self {
        Self::r2o_new(
            max_slots,
            Some(Duration::from_millis(R2O_MEASUREMENT_START_GAP_MS)),
        )
    }

    pub fn r2o_dual_stack_family(&self, ipv6: bool) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            dual_stack_family: Some(ipv6),
        }
    }

    pub fn r2o_is_dual_stack(&self) -> bool {
        self.dual_stack_family.is_some()
    }

    pub fn dual_stack_ip_family(&self) -> Option<u8> {
        self.dual_stack_family.map(|ipv6| if ipv6 { 6 } else { 4 })
    }

    pub fn note_nfqueue_stats(&self, stats: NfqueueStats) {
        if !unix_time_ms()
            .and_then(|now| now.checked_sub(stats.sampled_at_ms))
            .is_some_and(|age| age <= NFQUEUE_STATS_MAX_AGE_MS)
        {
            return;
        }
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let slot = &mut state.nfqueue[usize::from(self.dual_stack_family == Some(true))];
        if slot.is_some_and(|previous| previous.stats.sampled_at_ms >= stats.sampled_at_ms) {
            return;
        }
        let consecutive = slot
            .filter(|previous| {
                previous.stats.queue == stats.queue
                    && previous.stats.owner == stats.owner
                    && previous.stats.capacity == stats.capacity
                    && stats.sampled_at_ms - previous.stats.sampled_at_ms <= 2_000
            })
            .map_or(0, |previous| previous.slow_windows);
        let slow_windows = if stats.timed_packets >= NFQUEUE_MIN_TIMED_PACKETS
            && stats.p95_packet_age_us >= NFQUEUE_BUSY_P95_US
        {
            consecutive.saturating_add(1)
        } else {
            0
        };
        *slot = Some(NfqueueSample {
            stats,
            slow_windows,
        });
    }

    pub fn r2o_scheduler_tick(&self) {
        if self.shared.minimum_start_gap.is_none() {
            return;
        }
        self.r2o_refresh_if_due();
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.scheduler_tick_seen {
            return;
        }
        state.scheduler_tick_seen = true;
        if state.last_started.is_some() {
            state.last_started = Some(Instant::now());
        }
        if !state.waiters.is_empty() {
            self.shared.changed.notify_all();
        }
    }

    pub fn r2o_live_snapshot(&self) -> R2oMeasurementSnapshot {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let memory = state.adaptive.memory;
        let mut limited_by = r2o_limiter_text(state.adaptive.limiter);
        if limited_by.is_empty() && (state.adaptive.cpu_free_u.is_none() || memory.is_none()) {
            limited_by = "неполные данные о CPU или памяти".into();
        }
        let now = Instant::now();
        let oldest = state
            .live_workers
            .iter()
            .min_by_key(|worker| worker.started);
        let (worker_oldest_age_ms, worker_oldest_type) = oldest.map_or((None, ""), |worker| {
            (
                Some(now.saturating_duration_since(worker.started).as_millis() as u64),
                r2o_worker_type(worker.worker_type),
            )
        });
        let now_ms = now
            .saturating_duration_since(self.shared.started)
            .as_millis() as u64;
        R2oMeasurementSnapshot {
            active: state.active,
            limit: state.adaptive.limit,
            queued: state.waiters.len(),
            cores: u32::try_from(
                state
                    .adaptive
                    .cpu_cores_previous
                    .iter()
                    .filter(|(_, core)| core.available_to_controller)
                    .count(),
            )
            .ok()
            .filter(|&cores| cores != 0),
            cpu_usage_pct: state.adaptive.cpu_usage_pct,
            busiest_core_usage_pct: state.adaptive.busiest_core_usage_pct,
            scheduler_cpu_reserve_pct: state.adaptive.cpu_free_u.map(r2o_cpu_percent),
            scheduler_cpu_available_millicores: state.adaptive.available_millicores,
            scheduler_cpu_headroom_millicores: state.adaptive.cpu_headroom_millicores,
            discovery_cost_millicores: state.adaptive.discovery_cost_millicores,
            cpu_cores: state.adaptive.core_loads.clone(),
            nfqueue: state.nfqueue_readings,
            limiter_evidence: R2oLimiterEvidence {
                sample_age_ms: state
                    .last_sample
                    .map(|time| now.saturating_duration_since(time).as_millis() as u64),
                limiter_age_ms: now_ms.saturating_sub(state.adaptive.limit_since_ms),
                cpu_reserve_ppm: state.adaptive.cpu_free_u,
                available_millicores: state.adaptive.available_millicores,
                headroom_millicores: state.adaptive.cpu_headroom_millicores,
                next_measurement_millicores: state.adaptive.discovery_cost_millicores,
                low_cpu_windows: state.adaptive.cpu_low_windows,
                busy_irq_windows: state.adaptive.irq_busy_windows,
                memory_extra_worker_stacks: memory.map(|m| m.extra_workers(R2O_WORKER_STACK_KB)),
                memory_extra_measurements: memory
                    .map(|m| m.extra_workers(R2O_MEMORY_MEASUREMENT_ESTIMATE_KB)),
                nfqueue: state.nfqueue_readings,
                cpu_hold_remaining_ms: state.adaptive.cpu_recovery_until_ms.saturating_sub(now_ms),
                nfqueue_hold_remaining_ms: state
                    .adaptive
                    .nfqueue_recovery_until_ms
                    .saturating_sub(now_ms),
            },
            limiter_mask: state.adaptive.limiter,
            memory_kb: memory.map(|memory| {
                (
                    memory.available_kb,
                    memory.total_kb,
                    R2O_MEMORY_RESERVE_MIN_KB,
                )
            }),
            conntrack: state
                .adaptive
                .conntrack
                .map(|stats| (stats.count, stats.max)),
            mem_avail_mb: memory.map(|memory| memory.available_kb / 1024),
            mem_total_mb: memory.map(|memory| memory.total_kb / 1024),
            conntrack_pct: state.adaptive.conntrack.map(r2o_conntrack_percent),
            limited_by: (!limited_by.is_empty()).then_some(limited_by),
            grow_pending: state.adaptive.grow_pending,
            resource_sequence: state.adaptive.res_seq,
            limit_sequence: state.adaptive.limit_seq,
            worker_oldest_age_ms,
            worker_oldest_type,
        }
    }

    pub fn r2o_max_slots(&self) -> usize {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .adaptive
            .max_slots
    }

    pub fn r2o_discovery_thread_budget(&self, live: usize, configured: usize) -> usize {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let parked = state
            .waiters
            .iter()
            .filter(|waiter| waiter.kind == R2oMeasurementWaiterKind::QuicYield)
            .count();
        let configured = configured.min(state.adaptive.max_slots);
        // Один ожидающий worker сообщает AIMD о спросе, пока все слоты заняты.
        let desired = (state.adaptive.limit() + parked + 1).min(configured);
        if desired == 0 {
            return 0;
        }
        let budget = state.adaptive.memory.map_or(desired, |memory| {
            let families = if self.dual_stack_family.is_some() {
                2
            } else {
                1
            };
            desired
                .min(live + memory.extra_workers(R2O_WORKER_STACK_KB) / families)
                .max(1)
        });
        if parked != 0
            && state.pending_tcp_discovery[usize::from(self.dual_stack_family.unwrap_or(false))] > 0
        {
            // QUIC ждёт TCP, сохраняя поток. При исчерпании бюджета TCP нужен
            // один дополнительный поток, но он всё равно проходит общий допуск.
            budget.max((parked + 1).min(configured + 1))
        } else {
            budget
        }
    }

    fn r2o_new(max_slots: usize, minimum_start_gap: Option<Duration>) -> Self {
        Self {
            shared: Arc::new(R2oGateShared {
                state: Mutex::new(R2oGateState {
                    adaptive: R2oAdaptiveLimit::new(max_slots),
                    nfqueue: [None; 2],
                    nfqueue_readings: [None; 2],
                    discovery_costs: R2oDiscoveryCosts::default(),
                    active: 0,
                    pending_tcp_discovery: [0; 2],
                    tcp_admission_sequence: 0,
                    initial_start_limit: R2O_DEFAULT_MEASUREMENT_LIMIT.min(max_slots.max(1)),
                    initial_starts: 0,
                    waiters: VecDeque::new(),
                    next_waiter: 1,
                    live_workers: Vec::new(),
                    next_worker: 1,
                    last_sample: None,
                    last_started: None,
                    scheduler_tick_seen: false,
                }),
                changed: Condvar::new(),
                started: Instant::now(),
                minimum_start_gap,
            }),
            dual_stack_family: None,
        }
    }

    pub fn r2o_try_acquire(&self) -> Option<R2oMeasurementPermit> {
        self.r2o_try_acquire_worker(R2oWorkerType::ClassifyQuic)
    }

    fn r2o_try_acquire_worker(&self, worker_type: R2oWorkerType) -> Option<R2oMeasurementPermit> {
        self.r2o_refresh_if_due();
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        if state.active >= state.adaptive.limit() {
            let active = state.active;
            state.adaptive.r2o_mark_slot_demand(active, true);
            return None;
        }
        if state.scheduler_tick_seen
            && r2o_start_gap_remaining(state.last_started, now, self.shared.minimum_start_gap)
                .is_some()
        {
            return None;
        }
        state.active += 1;
        if self.shared.minimum_start_gap.is_some() && !state.scheduler_tick_seen {
            state.initial_starts = state.initial_starts.saturating_add(1);
        }
        state.last_started = Some(now);
        let active = state.active;
        let waiting = !state.waiters.is_empty();
        state.adaptive.r2o_mark_slot_demand(active, waiting);
        let worker_id = r2o_register_live_worker(&mut state, worker_type, now);
        Some(R2oMeasurementPermit {
            shared: Arc::clone(&self.shared),
            active: true,
            yielded_duration: Duration::ZERO,
            worker_id: Some(worker_id),
            discovery_cpu_millicores: None,
        })
    }

    /// Немедленно берёт слот только для уже ожидающей работы и сохраняет её очередь.
    pub fn r2o_try_acquire_queued(&self) -> Option<R2oMeasurementPermit> {
        self.r2o_refresh_if_due();
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        if state.active >= state.adaptive.limit() {
            let active = state.active;
            state.adaptive.r2o_mark_slot_demand(active, true);
            return None;
        }
        if !state.waiters.is_empty()
            || r2o_initial_queue_waits_for_tick(&state, self.shared.minimum_start_gap)
            || (state.scheduler_tick_seen
                && r2o_start_gap_remaining(state.last_started, now, self.shared.minimum_start_gap)
                    .is_some())
        {
            return None;
        }
        state.active += 1;
        if self.shared.minimum_start_gap.is_some() && !state.scheduler_tick_seen {
            state.initial_starts = state.initial_starts.saturating_add(1);
        }
        state.last_started = Some(now);
        let worker_id = r2o_register_live_worker(&mut state, R2oWorkerType::ClassifyQuic, now);
        Some(R2oMeasurementPermit {
            shared: Arc::clone(&self.shared),
            active: true,
            yielded_duration: Duration::ZERO,
            worker_id: Some(worker_id),
            discovery_cpu_millicores: None,
        })
    }

    pub fn r2o_acquire(&self, cancel: &AtomicBool) -> Option<R2oMeasurementPermit> {
        self.r2o_acquire_with_kind(
            cancel,
            R2oMeasurementWaiterKind::Other,
            false,
            R2oWorkerType::Unknown,
        )
    }

    pub fn r2o_acquire_until(
        &self,
        cancel: &AtomicBool,
        deadline: Instant,
    ) -> Option<R2oMeasurementPermit> {
        self.r2o_acquire_with_kind_until(
            cancel,
            R2oMeasurementWaiterKind::Other,
            false,
            R2oWorkerType::Unknown,
            Some(deadline),
        )
    }

    /// Voice Discovery: C `JOB_VOICE`, отдельный тип живого worker'а.
    pub fn r2o_acquire_voice_until(
        &self,
        cancel: &AtomicBool,
        deadline: Instant,
    ) -> Option<R2oMeasurementPermit> {
        self.r2o_acquire_with_kind_until(
            cancel,
            R2oMeasurementWaiterKind::Other,
            false,
            R2oWorkerType::Voice,
            Some(deadline),
        )
    }

    pub fn r2o_acquire_tcp(&self, cancel: &AtomicBool) -> Option<R2oMeasurementPermit> {
        self.r2o_acquire_with_kind(
            cancel,
            R2oMeasurementWaiterKind::Tcp,
            true,
            R2oWorkerType::Verify,
        )
    }

    pub fn r2o_acquire_family_recovery(
        &self,
        cancel: &AtomicBool,
        tcp_target: bool,
    ) -> Option<R2oMeasurementPermit> {
        self.r2o_acquire_with_kind(
            cancel,
            R2oMeasurementWaiterKind::FamilyRecovery,
            tcp_target,
            R2oWorkerType::Verify,
        )
    }

    pub fn r2o_acquire_family_recovery_until(
        &self,
        cancel: &AtomicBool,
        tcp_target: bool,
        deadline: Instant,
    ) -> Option<R2oMeasurementPermit> {
        self.r2o_acquire_with_kind_until(
            cancel,
            R2oMeasurementWaiterKind::FamilyRecovery,
            tcp_target,
            R2oWorkerType::Verify,
            Some(deadline),
        )
    }

    pub fn r2o_acquire_discovery(&self, cancel: &AtomicBool) -> Option<R2oMeasurementPermit> {
        self.r2o_acquire_with_kind(
            cancel,
            R2oMeasurementWaiterKind::Discovery,
            false,
            R2oWorkerType::Unknown,
        )
    }

    pub fn r2o_set_pending_tcp_discovery(&self, count: usize) {
        self.r2o_update_tcp_discovery(count, false);
    }

    pub fn r2o_update_tcp_discovery(&self, count: usize, admitted: bool) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let family = usize::from(self.dual_stack_family.unwrap_or(false));
        if state.pending_tcp_discovery[family] == count && !admitted {
            return;
        }
        state.pending_tcp_discovery[family] = count;
        if admitted {
            state.tcp_admission_sequence = state.tcp_admission_sequence.wrapping_add(1);
        }
        let waiting = state.active < state.adaptive.limit() && !state.waiters.is_empty();
        drop(state);
        if waiting {
            self.shared.changed.notify_all();
        }
    }

    pub fn r2o_quic_yield_waiting_for_tcp(&self) -> bool {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.pending_tcp_discovery != [0; 2]
            && state.waiters.iter().any(|waiter| {
                waiter.kind == R2oMeasurementWaiterKind::QuicYield
                    && waiter.quic_tcp_turn == state.tcp_admission_sequence
            })
    }

    fn r2o_acquire_with_kind(
        &self,
        cancel: &AtomicBool,
        kind: R2oMeasurementWaiterKind,
        tcp_target: bool,
        worker_type: R2oWorkerType,
    ) -> Option<R2oMeasurementPermit> {
        self.r2o_acquire_with_kind_until(cancel, kind, tcp_target, worker_type, None)
    }

    fn r2o_acquire_with_kind_until(
        &self,
        cancel: &AtomicBool,
        kind: R2oMeasurementWaiterKind,
        tcp_target: bool,
        worker_type: R2oWorkerType,
        deadline: Option<Instant>,
    ) -> Option<R2oMeasurementPermit> {
        let waiter = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            r2o_queue_measurement_waiter(
                &mut state,
                kind,
                tcp_target,
                Some((worker_type, self.dual_stack_family.unwrap_or(false))),
            )
        };

        self.r2o_wait_for_measurement_turn(waiter, cancel, deadline)
    }

    fn r2o_wait_for_measurement_turn(
        &self,
        waiter: u64,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Option<R2oMeasurementPermit> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        loop {
            let now = Instant::now();
            if cancel.load(Ordering::Relaxed) || r2o_measurement_deadline_expired(now, deadline) {
                state.waiters.retain(|queued| queued.id != waiter);
                if state.active < state.adaptive.limit() && !state.waiters.is_empty() {
                    self.shared.changed.notify_all();
                }
                return None;
            }
            if state
                .waiters
                .front()
                .is_some_and(|front| front.id == waiter)
                && r2o_resource_sample_due(state.last_sample, now)
            {
                drop(state);
                self.r2o_refresh_if_due();
                state = self
                    .shared
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                continue;
            }
            let mut wait = deadline.map_or(R2O_MEASUREMENT_CANCEL_POLL, |deadline| {
                R2O_MEASUREMENT_CANCEL_POLL.min(deadline.saturating_duration_since(now))
            });
            if state.active < state.adaptive.limit()
                && !r2o_initial_queue_waits_for_tick(&state, self.shared.minimum_start_gap)
                && let Some(position) = r2o_next_measurement_position(&state)
                && state.waiters[position].id == waiter
            {
                let gap = if state.scheduler_tick_seen {
                    self.shared.minimum_start_gap
                } else {
                    None
                };
                if let Some(delay) = r2o_start_gap_remaining(state.last_started, now, gap) {
                    wait = wait.min(delay);
                } else {
                    let selected = state
                        .waiters
                        .remove(position)
                        .expect("selected waiter stays queued");
                    if selected.tcp_target {
                        state.tcp_admission_sequence = state.tcp_admission_sequence.wrapping_add(1);
                    }
                    state.active += 1;
                    if self.shared.minimum_start_gap.is_some() && !state.scheduler_tick_seen {
                        state.initial_starts = state.initial_starts.saturating_add(1);
                    }
                    state.last_started = Some(now);
                    let active = state.active;
                    let waiting = state
                        .waiters
                        .iter()
                        .any(|waiter| waiter.kind != R2oMeasurementWaiterKind::QuicYield);
                    state.adaptive.r2o_mark_slot_demand(active, waiting);
                    let worker_id = selected
                        .worker_type
                        .map(|worker_type| r2o_register_live_worker(&mut state, worker_type, now));
                    if active < state.adaptive.limit() && !state.waiters.is_empty() {
                        self.shared.changed.notify_all();
                    }
                    return Some(R2oMeasurementPermit {
                        shared: Arc::clone(&self.shared),
                        active: true,
                        yielded_duration: Duration::ZERO,
                        worker_id,
                        discovery_cpu_millicores: None,
                    });
                }
            }
            // Флаг отмены меняют и внешние владельцы, которые не будят эту
            // Condvar. 100 мс остаются верхней границей проверки отмены.
            (state, _) = self
                .shared
                .changed
                .wait_timeout(state, wait)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    fn r2o_refresh_if_due(&self) {
        let now = Instant::now();
        let (queues, previous_queues, mut discovery_clocks) = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !r2o_resource_sample_due(state.last_sample, now) {
                return;
            }
            state.last_sample = Some(now);
            let clocks = state
                .live_workers
                .iter()
                .filter_map(|worker| worker.discovery_cpu.map(|cpu| (worker.id, cpu.clock, None)))
                .collect::<Vec<_>>();
            (state.nfqueue, state.nfqueue_readings, clocks)
        };

        // Опрос только для активных задач, вне блокировки очереди. Идентификатор
        // работы сверяется повторно после чтения. Завершившиеся потоки пропускаются.
        let clocks_at = Instant::now();
        for (_, clock, cpu_ns) in &mut discovery_clocks {
            *cpu_ns = r2o_cpu_clock_ns(*clock);
        }
        let reading = R2oResourceReading::r2o_read_proc();
        let nfqueue_readings = if queues.iter().any(Option::is_some) {
            let stats =
                fs::read_to_string("/proc/net/netfilter/nfnetlink_queue").unwrap_or_default();
            let wall_ms = unix_time_ms();
            std::array::from_fn(|family| {
                nfqueue_reading(queues[family]?, &stats, wall_ms, previous_queues[family])
            })
        } else {
            [None; 2]
        };
        let now_ms = now
            .saturating_duration_since(self.shared.started)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let status = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.last_sample != Some(now) {
                return;
            }
            let active = state.active;
            let queued = state
                .waiters
                .iter()
                .filter(|waiter| waiter.kind != R2oMeasurementWaiterKind::QuicYield)
                .count();
            let previous_limit = state.adaptive.limit();
            state.nfqueue_readings = nfqueue_readings;
            let mut active_cost = None;
            let mut active_samples = 0;
            for worker in &mut state.live_workers {
                let Some(cpu) = &mut worker.discovery_cpu else {
                    continue;
                };
                let Ok(index) = discovery_clocks.binary_search_by_key(&worker.id, |&(id, _, _)| id)
                else {
                    continue;
                };
                let Some(cpu_ns) = discovery_clocks[index].2 else {
                    continue;
                };
                // Пока часы читались вне блокировки, QUIC мог уступить слот
                // и начать новое окно. Старый снимок не заменяет новую базу.
                if clocks_at <= cpu.sampled_at {
                    continue;
                }
                let elapsed = clocks_at.duration_since(cpu.sampled_at);
                if let Some(cost) = cpu_ns
                    .checked_sub(cpu.cpu_ns)
                    .and_then(|delta| r2o_discovery_cpu_millicores(delta, elapsed))
                {
                    active_cost = active_cost.max(Some(cost));
                    active_samples += 1;
                }
                cpu.sampled_at = clocks_at;
                cpu.cpu_ns = cpu_ns;
            }
            let completed = state.discovery_costs.estimate(now);
            state.adaptive.discovery_cost_millicores = if completed.is_some() || active_samples >= 2
            {
                completed.max(active_cost)
            } else {
                None
            };
            state.adaptive.network_observed = nfqueue_readings
                .iter()
                .flatten()
                .any(|queue| queue.depth.is_some() || queue.p95_packet_age_us.is_some());
            state.adaptive.nfqueue = nfqueue_readings
                .iter()
                .flatten()
                .map(|queue| queue.pressure)
                .max()
                .unwrap_or_default();
            let status = state.adaptive.r2o_sample(now_ms, reading, active, queued);
            if state.adaptive.limit() > previous_limit && !state.waiters.is_empty() {
                self.shared.changed.notify_all();
            }
            status
        };
        if let Some(status) = status {
            println!("r2o-controller: {status}");
        }
    }
}

fn r2o_resource_sample_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| {
        now.saturating_duration_since(last) >= Duration::from_millis(R2O_CPU_SAMPLE_INTERVAL_MS)
    })
}

fn r2o_initial_queue_waits_for_tick(
    state: &R2oGateState,
    minimum_start_gap: Option<Duration>,
) -> bool {
    minimum_start_gap.is_some()
        && !state.scheduler_tick_seen
        && state.initial_starts >= state.initial_start_limit
}

impl R2oMeasurementPermit {
    pub fn r2o_begin_discovery_cpu(
        &mut self,
        worker_type: R2oWorkerType,
    ) -> Option<R2oDiscoveryCpuSample> {
        let sample = R2oDiscoveryCpuSample::start();
        let clock = r2o_current_thread_clock();
        let live = sample
            .as_ref()
            .zip(clock)
            .map(|(sample, clock)| R2oLiveDiscoveryCpu {
                clock,
                sampled_at: sample.started,
                cpu_ns: sample.cpu_ns,
            });
        self.r2o_update_live_worker(worker_type, live);
        sample
    }

    pub fn r2o_finish_discovery_cpu(&mut self, sample: R2oDiscoveryCpuSample) {
        let elapsed_ns = sample
            .started
            .elapsed()
            .saturating_sub(self.yielded_duration);
        self.discovery_cpu_millicores = r2o_thread_cpu_ns()
            .and_then(|end| end.checked_sub(sample.cpu_ns))
            .and_then(|cpu_ns| r2o_discovery_cpu_millicores(cpu_ns, elapsed_ns));
    }

    pub fn r2o_yielded_duration(&self) -> Duration {
        self.yielded_duration
    }

    pub fn r2o_yield_if_contended(&mut self) {
        let _ = self.r2o_yield_if_contended_with_cancel(&AtomicBool::new(false));
    }

    pub fn r2o_yield_if_contended_with_cancel(&mut self, cancel: &AtomicBool) -> bool {
        if !self.active {
            return false;
        }
        let shared = Arc::clone(&self.shared);
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cancel.load(Ordering::Relaxed) {
            self.active = false;
            if let Some(id) = self.worker_id.take() {
                r2o_forget_live_worker(&mut state, id);
            }
            state.active = state.active.saturating_sub(1);
            drop(state);
            shared.changed.notify_all();
            return false;
        }
        let tcp_waiting = state.waiters.iter().any(|waiter| waiter.tcp_target)
            || state.pending_tcp_discovery != [0; 2];
        if !tcp_waiting || state.active < state.adaptive.limit() {
            return true;
        }
        let r2o_yield_started = Instant::now();
        self.active = false;
        let parked_clock = self
            .worker_id
            .and_then(|id| state.live_worker_mut(id))
            .and_then(|worker| worker.discovery_cpu.take())
            .map(|cpu| cpu.clock);
        let gate = R2oMeasurementGate {
            shared: Arc::clone(&shared),
            dual_stack_family: None,
        };
        let waiter = r2o_queue_measurement_waiter(
            &mut state,
            R2oMeasurementWaiterKind::QuicYield,
            false,
            None,
        );
        state.active = state.active.saturating_sub(1);
        drop(state);
        shared.changed.notify_all();

        let Some(mut replacement) = gate.r2o_wait_for_measurement_turn(waiter, cancel, None) else {
            self.r2o_forget_worker();
            return false;
        };
        let resumed_at = Instant::now();
        self.yielded_duration = self
            .yielded_duration
            .saturating_add(resumed_at.duration_since(r2o_yield_started));
        std::mem::swap(&mut self.active, &mut replacement.active);
        if let Some((id, clock)) = self.worker_id.zip(parked_clock)
            && let Some(cpu_ns) = r2o_thread_cpu_ns()
        {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(worker) = state.live_worker_mut(id) {
                worker.discovery_cpu = Some(R2oLiveDiscoveryCpu {
                    clock,
                    sampled_at: resumed_at,
                    cpu_ns,
                });
            }
        }
        true
    }

    /// Записать настоящий тип worker'а после выбора задачи из очереди.
    pub fn r2o_set_worker_type(&mut self, worker_type: R2oWorkerType) {
        self.r2o_update_live_worker(worker_type, None);
    }

    fn r2o_update_live_worker(&self, worker_type: R2oWorkerType, cpu: Option<R2oLiveDiscoveryCpu>) {
        let Some(id) = self.worker_id else {
            return;
        };
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(worker) = state.live_worker_mut(id) {
            worker.worker_type = worker_type;
            worker.discovery_cpu = cpu;
        }
    }

    fn r2o_forget_worker(&mut self) {
        let Some(id) = self.worker_id.take() else {
            return;
        };
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        r2o_forget_live_worker(&mut state, id);
    }
}

fn r2o_start_gap_remaining(
    last_started: Option<Instant>,
    now: Instant,
    minimum_start_gap: Option<Duration>,
) -> Option<Duration> {
    let last_started = last_started?;
    let minimum_start_gap = minimum_start_gap?;
    let elapsed = now.saturating_duration_since(last_started);
    (elapsed < minimum_start_gap).then(|| minimum_start_gap - elapsed)
}

fn r2o_measurement_deadline_expired(now: Instant, deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| now > deadline)
}

impl Drop for R2oMeasurementPermit {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(id) = self.worker_id.take() {
            r2o_forget_live_worker(&mut state, id);
        }
        state.active = state.active.saturating_sub(1);
        if let Some(cost) = self.discovery_cpu_millicores {
            state.discovery_costs.record(Instant::now(), cost);
        }
        if state.active < state.adaptive.limit() && !state.waiters.is_empty() {
            self.shared.changed.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        R2oAdaptiveLimit, R2oConntrackStats, R2oCpuCounters, R2oGateState, R2oMeasurementGate,
        R2oMeasurementWaiterKind, R2oMemoryStats, R2oResourceReading,
        r2o_measurement_deadline_expired, r2o_measurement_worker_cap, r2o_next_measurement_waiter,
        r2o_parse_cpu_stat, r2o_parse_meminfo, r2o_queue_measurement_waiter,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    use std::time::{Duration, Instant};

    fn cpu_counts(busy: u64, total: u64) -> R2oCpuCounters {
        R2oCpuCounters {
            busy,
            total,
            iowait: 0,
        }
    }

    #[test]
    fn adaptive_limit_tracks_res_seq_and_grow_pending() {
        let mut limit = R2oAdaptiveLimit::new(8);
        assert_eq!(
            (limit.res_seq, limit.limit_seq, limit.grow_pending),
            (0, 0, false)
        );
        let reading = R2oResourceReading {
            cpu_cores: Vec::new(),
            cpu: None,
            memory: None,
            conntrack: None,
        };
        let _ = limit.r2o_sample(1000, reading, 0, 0);
        assert_eq!(limit.res_seq, 1);
        limit.r2o_mark_slot_demand(limit.limit(), false);
        assert!(!limit.grow_pending);
        limit.r2o_mark_slot_demand(limit.limit(), true);
        assert!(limit.grow_pending);
        let reading = R2oResourceReading {
            cpu_cores: Vec::new(),
            cpu: None,
            memory: None,
            conntrack: None,
        };
        let _ = limit.r2o_sample(2000, reading, 0, 0);
        assert_eq!(limit.res_seq, 2);
        assert!(!limit.grow_pending);
    }

    #[test]
    fn worker_slots_are_bounded_by_stack_reservation() {
        assert_eq!(r2o_measurement_worker_cap(Some(1_048_576)), 64);
        assert_eq!(r2o_measurement_worker_cap(Some(65_536)), 48);
        assert_eq!(r2o_measurement_worker_cap(Some(32_768)), 16);
        assert_eq!(r2o_measurement_worker_cap(Some(16_384)), 1);
        assert_eq!(r2o_measurement_worker_cap(None), 64);
    }

    #[test]
    fn memory_pressure_distinguishes_draining_from_waiting_for_one_more_measurement() {
        let mut limit = R2oAdaptiveLimit::new(4);
        limit.cpu_previous = Some(cpu_counts(0, 0));
        let tick = |limit: &mut R2oAdaptiveLimit, second: u64, available_kb, active| {
            let _ = limit.r2o_sample(
                second * 1000,
                R2oResourceReading {
                    cpu: Some(cpu_counts(second * 3, second * 100)),
                    memory: Some(R2oMemoryStats {
                        total_kb: 128 * 1024,
                        available_kb,
                    }),
                    ..R2oResourceReading::default()
                },
                active,
                1,
            );
        };
        tick(&mut limit, 1, 16 * 1024 - 1, 2);
        assert_eq!(
            (limit.limit(), limit.limiter),
            (1, super::R2O_MEASUREMENT_LIMIT_MEMORY)
        );
        tick(&mut limit, 2, 18 * 1024 - 1, 1);
        assert_eq!(
            (limit.limit(), limit.limiter),
            (1, super::R2O_MEASUREMENT_LIMIT_MEMORY)
        );
        tick(&mut limit, 3, 18 * 1024, 1);
        assert_eq!((limit.limit(), limit.limiter), (2, 0));
        tick(&mut limit, 4, 16 * 1024, 2);
        assert_eq!(
            (limit.limit(), limit.limiter),
            (2, super::R2O_MEASUREMENT_LIMIT_MEMORY)
        );
    }

    #[test]
    fn measurement_limit_recovers_on_a_489_mib_router_with_24_mib_available() {
        let mut limit = R2oAdaptiveLimit::new(8);
        limit.limit = 1;
        limit.cpu_previous = Some(cpu_counts(0, 0));
        for active in 1..=4 {
            let _ = limit.r2o_sample(
                active as u64 * 1000,
                R2oResourceReading {
                    cpu: Some(cpu_counts(active as u64 * 3, active as u64 * 100)),
                    memory: Some(R2oMemoryStats {
                        total_kb: 489 * 1024,
                        available_kb: 24 * 1024,
                    }),
                    ..R2oResourceReading::default()
                },
                active,
                1,
            );
            assert_eq!((limit.limit(), limit.limiter), (active + 1, 0));
        }
    }

    #[test]
    fn memory_headroom_limits_shared_slots_with_work_already_in_progress() {
        use super::R2oWorkerType;

        let gate = R2oMeasurementGate::new(8);
        let ipv4 = gate.r2o_dual_stack_family(false);
        let ipv6 = gate.r2o_dual_stack_family(true);
        {
            let mut state = gate.shared.state.lock().unwrap();
            state.last_sample = Some(Instant::now() + Duration::from_secs(60));
            state.adaptive.limit = 8;
            state.adaptive.cpu_previous = Some(cpu_counts(0, 0));
        }
        let voice = ipv4.r2o_try_acquire_worker(R2oWorkerType::Voice).unwrap();
        let http = ipv6.r2o_try_acquire_worker(R2oWorkerType::Verify).unwrap();
        let quic = ipv4
            .r2o_try_acquire_worker(R2oWorkerType::ClassifyQuic)
            .unwrap();
        {
            let mut state = gate.shared.state.lock().unwrap();
            let active = state.active;
            let _ = state.adaptive.r2o_sample(
                1000,
                R2oResourceReading {
                    cpu: Some(cpu_counts(3, 100)),
                    memory: Some(R2oMemoryStats {
                        total_kb: 489 * 1024,
                        available_kb: 18 * 1024,
                    }),
                    ..R2oResourceReading::default()
                },
                active,
                1,
            );
        }
        let snapshot = ipv4.r2o_live_snapshot();
        assert_eq!((snapshot.active, snapshot.limit), (3, 4));
        let other_family = ipv6.r2o_live_snapshot();
        assert_eq!((other_family.active, other_family.limit), (3, 4));
        assert_eq!(other_family.memory_kb, snapshot.memory_kb);
        assert_eq!(snapshot.limiter_mask, super::R2O_MEASUREMENT_LIMIT_MEMORY);
        assert_eq!(snapshot.limiter_evidence.memory_extra_measurements, Some(1));
        assert_eq!(snapshot.memory_kb, Some((18 * 1024, 489 * 1024, 16 * 1024)));
        let tcp = ipv6
            .r2o_try_acquire_worker(R2oWorkerType::ClassifyTcp)
            .unwrap();
        assert!(ipv4.r2o_try_acquire().is_none());
        {
            let mut state = gate.shared.state.lock().unwrap();
            let active = state.active;
            let _ = state.adaptive.r2o_sample(
                2000,
                R2oResourceReading {
                    cpu: Some(cpu_counts(6, 200)),
                    memory: Some(R2oMemoryStats {
                        total_kb: 489 * 1024,
                        available_kb: 10 * 1024,
                    }),
                    ..R2oResourceReading::default()
                },
                active,
                1,
            );
        }
        let pressured = gate.r2o_live_snapshot();
        assert_eq!((pressured.active, pressured.limit), (4, 1));
        assert!(ipv6.r2o_try_acquire().is_none());
        drop((voice, http, quic, tcp));
        assert_eq!(gate.r2o_live_snapshot().active, 0);
        let single = ipv4.r2o_try_acquire().unwrap();
        assert!(ipv6.r2o_try_acquire().is_none());
        drop(single);
    }

    #[test]
    fn queued_measurements_resume_in_order_when_memory_recovers() {
        let gate = R2oMeasurementGate::new(4);
        let reading = |tick: u64, available_kb| R2oResourceReading {
            cpu: Some(cpu_counts(tick * 3, tick * 100)),
            memory: Some(R2oMemoryStats {
                available_kb,
                total_kb: 128 * 1024,
            }),
            ..R2oResourceReading::default()
        };
        {
            let mut state = gate.shared.state.lock().unwrap();
            state.last_sample = Some(Instant::now() + Duration::from_secs(60));
            state.adaptive.cpu_previous = Some(cpu_counts(0, 0));
            state
                .adaptive
                .r2o_sample(1_000, reading(1, 10 * 1024), 0, 0);
        }
        let running = gate.r2o_try_acquire_queued().unwrap();
        assert!(gate.r2o_try_acquire_queued().is_none());

        let (first, second) = {
            let mut state = gate.shared.state.lock().unwrap();
            let first = r2o_queue_measurement_waiter(
                &mut state,
                R2oMeasurementWaiterKind::Other,
                false,
                None,
            );
            let second = r2o_queue_measurement_waiter(
                &mut state,
                R2oMeasurementWaiterKind::Other,
                false,
                None,
            );
            assert_eq!(state.adaptive.limit(), 1);
            let active = state.active;
            let queued = state.waiters.len();
            state
                .adaptive
                .r2o_sample(2_000, reading(2, 18 * 1024), active, queued);
            (first, second)
        };
        assert!(gate.r2o_try_acquire_queued().is_none());
        let cancel = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(1);
        let first = gate
            .r2o_wait_for_measurement_turn(first, &cancel, Some(deadline))
            .unwrap();
        let occupied = gate.r2o_live_snapshot();
        assert_eq!(
            (occupied.active, occupied.limit, occupied.queued),
            (2, 2, 1)
        );
        drop(first);
        let second = gate
            .r2o_wait_for_measurement_turn(second, &cancel, Some(deadline))
            .unwrap();
        assert_eq!(gate.r2o_live_snapshot().queued, 0);
        drop((running, second));
        assert_eq!(gate.r2o_live_snapshot().active, 0);
    }

    #[test]
    fn scheduler_uses_measurement_start_gap() {
        let gate = R2oMeasurementGate::r2o_with_start_gap(64);
        assert_eq!(gate.r2o_max_slots(), 64);
        assert_eq!(
            gate.shared.minimum_start_gap,
            Some(Duration::from_millis(250))
        );
    }

    #[test]
    fn discovery_threads_follow_adaptive_slots_and_allow_parked_quic() {
        let gate = R2oMeasurementGate::r2o_with_start_gap(64);
        assert_eq!(gate.r2o_max_slots(), 64);
        assert_eq!(gate.r2o_discovery_thread_budget(0, 64), 3);
        {
            let mut state = gate.shared.state.lock().unwrap();
            state.adaptive.limit = 9;
            r2o_queue_measurement_waiter(
                &mut state,
                R2oMeasurementWaiterKind::QuicYield,
                false,
                None,
            );
        }
        assert_eq!(gate.r2o_discovery_thread_budget(0, 64), 11);
    }

    #[test]
    fn discovery_thread_budget_reserves_tcp_progress_when_quic_is_parked() {
        let gate = R2oMeasurementGate::new(1);
        {
            let mut state = gate.shared.state.lock().unwrap();
            state.adaptive.memory = Some(R2oMemoryStats {
                total_kb: 64 * 1024,
                available_kb: 16 * 1024,
            });
            r2o_queue_measurement_waiter(
                &mut state,
                R2oMeasurementWaiterKind::QuicYield,
                false,
                None,
            );
        }
        assert_eq!(gate.r2o_discovery_thread_budget(1, 1), 1);
        gate.r2o_set_pending_tcp_discovery(1);
        assert_eq!(gate.r2o_discovery_thread_budget(1, 1), 2);
        assert_eq!(gate.r2o_live_snapshot().limit, 1);
        gate.r2o_set_pending_tcp_discovery(0);
        assert_eq!(gate.r2o_discovery_thread_budget(1, 1), 1);
    }

    #[test]
    fn worker_stack_budget_uses_only_memory_over_the_reserve() {
        let gate = R2oMeasurementGate::new(16);
        let mut state = gate.shared.state.lock().unwrap();
        state.adaptive.limit = 10;
        state.adaptive.memory = Some(R2oMemoryStats {
            total_kb: 65_536,
            available_kb: 18 * 1024,
        });
        drop(state);
        assert_eq!(gate.r2o_discovery_thread_budget(2, 16), 4);
        assert_eq!(
            gate.r2o_dual_stack_family(false)
                .r2o_discovery_thread_budget(2, 16),
            3
        );
    }

    #[test]
    fn scheduler_tick_samples_resources_without_measurement_jobs() {
        let gate = R2oMeasurementGate::r2o_with_start_gap(2);
        let before = gate.r2o_live_snapshot();
        assert_eq!(before.resource_sequence, 0);
        gate.r2o_scheduler_tick();
        let after = gate.r2o_live_snapshot();
        assert_eq!(after.resource_sequence, 1);
        assert_eq!((after.active, after.queued), (0, 0));
    }

    #[test]
    fn r2o_live_snapshot_reports_actual_gate_occupancy() {
        let gate = R2oMeasurementGate::new(3);
        let initial = gate.r2o_live_snapshot();
        assert_eq!((initial.active, initial.limit, initial.queued), (0, 2, 0));

        let permit = gate.r2o_try_acquire().unwrap();
        let active = gate.r2o_live_snapshot();
        assert_eq!((active.active, active.limit, active.queued), (1, 2, 0));
        drop(permit);
        assert_eq!(gate.r2o_live_snapshot().active, 0);
    }

    #[test]
    fn dual_stack_shares_permits_and_keeps_pending_counts_for_both_families() {
        let gate = R2oMeasurementGate::new(1);
        let ipv4 = gate.r2o_dual_stack_family(false);
        let ipv6 = gate.r2o_dual_stack_family(true);
        let permit = ipv4.r2o_try_acquire().unwrap();
        assert_eq!(ipv6.r2o_live_snapshot().active, 1);
        assert!(ipv6.r2o_try_acquire().is_none());
        drop(permit);
        assert!(ipv6.r2o_try_acquire().is_some());

        ipv4.r2o_set_pending_tcp_discovery(1);
        ipv6.r2o_set_pending_tcp_discovery(2);
        ipv4.r2o_set_pending_tcp_discovery(0);
        assert_eq!(
            gate.shared.state.lock().unwrap().pending_tcp_discovery,
            [0, 2]
        );
    }

    #[test]
    fn queued_measurement_releases_its_waiter_after_its_deadline() {
        let gate = R2oMeasurementGate::new(1);
        let held = gate.r2o_try_acquire().unwrap();
        let worker_gate = gate.clone();
        let (expired_tx, expired_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let permit = worker_gate.r2o_acquire_until(
                &AtomicBool::new(false),
                Instant::now() + Duration::from_millis(25),
            );
            expired_tx.send(permit.is_none()).unwrap();
        });

        assert!(expired_rx.recv_timeout(Duration::from_secs(1)).unwrap());
        worker.join().unwrap();
        assert_eq!(gate.r2o_live_snapshot().queued, 0);
        drop(held);
        assert!(gate.r2o_try_acquire().is_some());
    }

    #[test]
    fn queued_measurement_deadline_matches_strict_timeout() {
        let queued_at = Instant::now();
        let deadline = queued_at + Duration::from_secs(600);
        assert!(!r2o_measurement_deadline_expired(deadline, Some(deadline)));
        assert!(r2o_measurement_deadline_expired(
            deadline + Duration::from_nanos(1),
            Some(deadline)
        ));
        assert!(!r2o_measurement_deadline_expired(
            deadline + Duration::from_secs(1),
            None
        ));
    }

    #[test]
    fn r2o_разбор_cpu_исключает_idle_и_iowait() {
        assert_eq!(
            r2o_parse_cpu_stat("cpu  100 5 50 800 40 3 2 0 0 0\n"),
            Some(R2oCpuCounters {
                busy: 160,
                total: 1000,
                iowait: 40
            }),
        );
        assert_eq!(r2o_parse_cpu_stat("cpu0 1 2 3 4\n"), None);
        assert_eq!(r2o_parse_cpu_stat("cpu 1 2 3\n"), None);
        assert_eq!(
            r2o_parse_cpu_stat("cpu 1 2 3 4 18446744073709551616\n"),
            None
        );
    }

    #[test]
    fn decreasing_iowait_preserves_cpu_admission_sample() {
        let reading = |counters| R2oResourceReading {
            cpu: r2o_parse_cpu_stat(&format!("cpu {counters}")),
            cpu_cores: vec![super::r2o_parse_cpu_core(&format!("cpu0 {counters}")).unwrap()],
            memory: Some(R2oMemoryStats {
                available_kb: 100_000,
                total_kb: 128_000,
            }),
            conntrack: None,
        };
        let mut limit = R2oAdaptiveLimit::new(4);
        limit.r2o_sample(1_000, reading("100 0 0 500 1000 0 0"), 2, 1);
        limit.r2o_sample(2_000, reading("105 0 0 595 20 0 0"), 2, 1);
        assert_eq!(limit.cpu_usage_pct, Some(5));
        assert_eq!(limit.busiest_core_usage_pct, Some(5));
        assert_eq!(limit.available_millicores, Some(950));
        assert_eq!(limit.limit(), 3);

        limit.r2o_sample(3_000, reading("4 0 0 90 2 0 0"), 3, 1);
        assert_eq!(limit.cpu_usage_pct, None);
        assert_eq!(limit.available_millicores, None);
    }

    #[test]
    fn nfqueue_pressure_is_shared_and_clears_after_recovery() {
        use super::{NfqueuePressure, NfqueueStats, nfqueue_reading, unix_time_ms};
        let gate = R2oMeasurementGate::new(4);
        let ipv4 = gate.r2o_dual_stack_family(false);
        let ipv6 = gate.r2o_dual_stack_family(true);
        let now = unix_time_ms().unwrap();
        let mut sample = NfqueueStats {
            queue: 2001,
            owner: 43,
            capacity: 64,
            p95_packet_age_us: 65_535,
            timed_packets: 24,
            sampled_at_ms: now - 1_000,
        };
        ipv6.note_nfqueue_stats(sample);
        ipv6.note_nfqueue_stats(sample);
        ipv4.note_nfqueue_stats(NfqueueStats {
            queue: 2000,
            ..sample
        });
        let read = |text: &str, wall| {
            gate.shared
                .state
                .lock()
                .unwrap()
                .nfqueue
                .into_iter()
                .flatten()
                .filter_map(|sample| nfqueue_reading(sample, text, Some(wall), None))
                .map(|reading| reading.pressure)
                .max()
                .unwrap_or_default()
        };
        assert_eq!(read("2001 42 24", now), NfqueuePressure::Clear);
        assert_eq!(read("61234 42 64", now), NfqueuePressure::Clear);
        sample.sampled_at_ms = now;
        ipv6.note_nfqueue_stats(sample);
        assert_eq!(read("2001 42 24", now), NfqueuePressure::Clear);
        assert_eq!(read("2001 43 24", now), NfqueuePressure::Congested);
        assert_eq!(read("", now), NfqueuePressure::Congested);
        assert_eq!(
            read("2000 42 0\n2001 43 64 2 1600 0 0", now),
            NfqueuePressure::Full
        );
        assert_eq!(read("2001 42 64", now + 4_000), NfqueuePressure::Clear);
        assert_eq!(read("2001 43 64", now + 4_000), NfqueuePressure::Full);

        let reading = |t| R2oResourceReading {
            cpu: Some(cpu_counts(10 * t, 100 * t)),
            memory: Some(R2oMemoryStats {
                available_kb: 400_000,
                total_kb: 512_000,
            }),
            ..R2oResourceReading::default()
        };
        let mut limit = R2oAdaptiveLimit::new(4);
        limit.r2o_sample(0, reading(1_u64), 0, 0);
        limit.nfqueue = NfqueuePressure::Busy;
        limit.r2o_sample(1_000, reading(2), 2, 1);
        assert_eq!(limit.limit(), 2);
        limit.nfqueue = NfqueuePressure::Congested;
        limit.r2o_sample(2_000, reading(3), 2, 1);
        assert_eq!(limit.limit(), 1);
        limit.nfqueue = NfqueuePressure::Busy;
        let mut missing_memory = reading(4);
        missing_memory.memory = None;
        limit.r2o_sample(3_000, missing_memory, 1, 1);
        assert_eq!(limit.limit(), 1);
        limit.nfqueue = NfqueuePressure::Clear;
        limit.r2o_sample(4_000, reading(5), 1, 1);
        assert_eq!(limit.limit(), 2);
    }

    #[test]
    fn nfqueue_drop_counters_need_the_same_owner_and_two_readings() {
        use super::{NfqueuePressure, NfqueueSample, NfqueueStats, nfqueue_reading};
        let mut sample = NfqueueSample {
            slow_windows: 0,
            stats: NfqueueStats {
                queue: 2001,
                owner: 43,
                capacity: 64,
                p95_packet_age_us: 0,
                timed_packets: 0,
                sampled_at_ms: 1_000,
            },
        };
        let read = |sample, text, previous| nfqueue_reading(sample, text, Some(1_500), previous);
        let first = read(sample, "2001 43 0 2 1600 10 20", None).unwrap();
        assert_eq!(first.pressure, NfqueuePressure::Clear);
        assert_eq!(first.kernel_drops, Some(10));
        assert_eq!(first.userspace_drops, Some(20));
        for text in ["2001 43 0 2 1600 11 20", "2001 43 0 2 1600 10 21"] {
            assert_eq!(
                read(sample, text, Some(first)).unwrap().pressure,
                NfqueuePressure::Congested
            );
        }
        for text in [
            "2001 43 0 2 1600 10 20",
            "2001 43 0 2 1600 0 0",
            "2001 43 0",
        ] {
            assert_eq!(
                read(sample, text, Some(first)).unwrap().pressure,
                NfqueuePressure::Clear
            );
        }
        let busy = read(sample, "2001 43 32 2 1600 10 20", Some(first)).unwrap();
        assert_eq!(busy.pressure, NfqueuePressure::Busy);
        assert_eq!(
            read(sample, "2001 43 33 2 1600 10 20", Some(busy))
                .unwrap()
                .pressure,
            NfqueuePressure::Congested,
        );
        sample.stats.owner = 44;
        let restarted = read(sample, "2001 44 1 2 1600 12 22", Some(first)).unwrap();
        assert_eq!(restarted.pressure, NfqueuePressure::Clear);
    }

    #[test]
    fn cpu_affinity_scope_and_hotplug_use_only_comparable_cpus() {
        let memory = Some(R2oMemoryStats {
            available_kb: 400_000,
            total_kb: 512_000,
        });
        let sample = |scale: u64, cores: &[&str]| R2oResourceReading {
            // Host has one saturated CPU and one idle CPU.
            cpu: Some(cpu_counts(100 * scale, 200 * scale)),
            cpu_cores: cores
                .iter()
                .map(|line| {
                    let (id, mut core) = super::r2o_parse_cpu_core(line).unwrap();
                    core.available_to_controller = id != 0;
                    (id, core)
                })
                .collect(),
            memory,
            conntrack: None,
        };
        let mut limit = R2oAdaptiveLimit::new(4);
        limit.r2o_sample(0, sample(1, &["cpu0 0 0 0 100", "cpu1 100 0 0 0"]), 0, 0);
        limit.r2o_sample(
            1_000,
            sample(2, &["cpu0 0 0 0 200", "cpu1 200 0 0 0"]),
            2,
            1,
        );
        assert!(!limit.core_loads[0].available_to_controller);
        assert_eq!(limit.limit(), 1);
        assert_eq!(limit.cpu_free_u, Some(0));
        assert_eq!(limit.cpu_usage_pct, Some(50));
        assert_eq!(limit.available_millicores, Some(0));

        limit.r2o_sample(2_000, sample(3, &["cpu7 0 0 0 30"]), 1, 1);
        assert_eq!(limit.available_millicores, None);
        assert_eq!(limit.busiest_core_usage_pct, None);
        assert_eq!(limit.limit(), 1); // выдерживаем паузу восстановления
        limit.r2o_sample(3_000, sample(4, &["cpu7 0 0 0 130"]), 1, 1);
        assert_eq!(limit.available_millicores, Some(1_000));
        assert_eq!(limit.busiest_core_usage_pct, Some(0));
        assert_eq!(limit.limit(), 2);
    }

    #[test]
    fn slot_limit_compares_skewed_and_balanced_cpu_at_equal_aggregate_load() {
        let sample = |load: [u64; 4], tick: u64, include_cores: bool| {
            let busy: u64 = load.iter().sum::<u64>() * tick;
            let cpu = r2o_parse_cpu_stat(&format!("cpu {busy} 0 0 {}", 400 * tick - busy));
            let cpu_cores = load
                .into_iter()
                .enumerate()
                .filter(|_| include_cores)
                .map(|(id, usage)| {
                    super::r2o_parse_cpu_core(&format!(
                        "cpu{id} {} 0 0 {}",
                        usage * tick,
                        (100 - usage) * tick,
                    ))
                    .unwrap()
                })
                .collect();
            R2oResourceReading {
                cpu,
                cpu_cores,
                memory: Some(R2oMemoryStats {
                    available_kb: 400_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 10,
                    max: 100,
                }),
            }
        };
        let run = |load, include_cores| {
            let mut limit = R2oAdaptiveLimit::new(4);
            for tick in 1..=4 {
                limit.r2o_sample(
                    tick * 1_000,
                    sample(load, tick, include_cores),
                    limit.limit(),
                    1,
                );
            }
            (
                limit.limit(),
                limit.cpu_usage_pct,
                limit.busiest_core_usage_pct,
                limit.cpu_free_u.map(super::r2o_cpu_percent),
                limit.available_millicores,
            )
        };
        assert_eq!(
            run([33, 100, 26, 34], true),
            (4, Some(48), Some(100), Some(52), Some(2_070))
        );
        assert_eq!(
            run([48, 48, 48, 49], true),
            (4, Some(48), Some(49), Some(52), Some(2_070))
        );
        assert_eq!(
            run([33, 100, 26, 34], false),
            (4, Some(48), None, Some(52), None)
        );
        assert_eq!(
            run([90, 90, 90, 90], true),
            (1, Some(90), Some(90), Some(10), Some(400))
        );
    }

    #[test]
    fn critical_cpu_load_reduces_slots_before_the_ewma_catches_up() {
        let sample = |busy, total| R2oResourceReading {
            cpu: Some(cpu_counts(busy, total)),
            memory: Some(R2oMemoryStats {
                available_kb: 100_000,
                total_kb: 128_000,
            }),
            ..R2oResourceReading::default()
        };
        for critical in [86, 90] {
            let mut limit = R2oAdaptiveLimit::new(8);
            limit.r2o_sample(0, sample(0, 100), 0, 0);
            // Первый снимок задаёт базу счётчиков. Восемь слотов уже набраны до пика.
            limit.limit = 8;
            limit.r2o_sample(1_000, sample(10, 200), 8, 1);
            limit.r2o_sample(2_000, sample(10 + critical, 300), 8, 1);
            assert_eq!(limit.cpu_usage_pct, Some(critical));
            assert!(limit.cpu_free_u.unwrap() > super::R2O_CPU_GROW_FREE);
            assert_eq!(limit.limit(), 4);
            // Восстановление оставляет один полный интервал без роста.
            limit.r2o_sample(3_000, sample(20 + critical, 400), 4, 1);
            assert_eq!(limit.limit(), 4);
            limit.r2o_sample(4_000, sample(30 + critical, 500), 4, 1);
            assert_eq!(limit.limit(), 5);
        }
    }

    #[test]
    fn sustained_irq_pressure_on_one_cpu_holds_growth() {
        let sample = |tick| R2oResourceReading {
            cpu: r2o_parse_cpu_stat(&format!(
                "cpu 0 0 0 {} 0 {} {}",
                100 * tick,
                10 * tick,
                90 * tick
            )),
            cpu_cores: [
                super::r2o_parse_cpu_core(&format!("cpu0 0 0 0 {}", 100 * tick)).unwrap(),
                super::r2o_parse_cpu_core(&format!("cpu1 0 0 0 0 0 {} {}", 10 * tick, 90 * tick))
                    .unwrap(),
            ]
            .into(),
            memory: Some(R2oMemoryStats {
                available_kb: 100_000,
                total_kb: 128_000,
            }),
            conntrack: None,
        };
        let mut limit = R2oAdaptiveLimit::new(4);
        limit.r2o_sample(0, sample(1), 0, 0);
        limit.r2o_sample(1_000, sample(2), 1, 0);
        limit.r2o_sample(2_000, sample(3), 2, 1);
        assert_eq!(
            (limit.limit(), limit.limiter),
            (2, super::R2O_MEASUREMENT_LIMIT_IRQ)
        );
        assert_eq!(limit.core_loads[1].softirq_pct, Some(90));
        assert_eq!(limit.core_loads[1].irq_pct, Some(10));
    }

    #[test]
    fn growth_uses_observed_cpu_cost_above_the_protected_reserve() {
        let sample = |tick: u64| R2oResourceReading {
            cpu: Some(cpu_counts(140 * tick, 200 * tick)),
            cpu_cores: (0..2)
                .map(|cpu| {
                    let busy = 70 * tick;
                    let idle = 30 * tick;
                    super::r2o_parse_cpu_core(&format!("cpu{cpu} {busy} 0 0 {idle}")).unwrap()
                })
                .collect(),
            memory: Some(R2oMemoryStats {
                total_kb: 128_000,
                available_kb: 100_000,
            }),
            conntrack: None,
        };
        for (cost, observed, pressure, expected) in [
            (None, true, super::NfqueuePressure::Clear, 2),
            (Some(75), true, super::NfqueuePressure::Clear, 3),
            (Some(200), true, super::NfqueuePressure::Clear, 2),
            (Some(75), false, super::NfqueuePressure::Clear, 2),
            (Some(75), true, super::NfqueuePressure::Busy, 2),
            (Some(75), true, super::NfqueuePressure::Congested, 1),
        ] {
            let mut limit = R2oAdaptiveLimit::new(8);
            limit.discovery_cost_millicores = cost;
            limit.network_observed = observed;
            limit.nfqueue = pressure;
            limit.r2o_sample(0, sample(1), 0, 0);
            // Давление применяется только к проверяемому второму отсчёту.
            limit.limit = 2;
            limit.r2o_sample(1_000, sample(2), 2, 1);
            assert_eq!(limit.cpu_headroom_millicores, Some(100));
            assert_eq!(limit.limit(), expected);
        }
    }

    #[test]
    fn sustained_cpu_pressure_drains_slots_and_recovery_ignores_old_overload() {
        let sample = |busy, total| R2oResourceReading {
            cpu: Some(cpu_counts(busy, total)),
            memory: Some(R2oMemoryStats {
                total_kb: 128_000,
                available_kb: 100_000,
            }),
            ..R2oResourceReading::default()
        };
        let mut limit = R2oAdaptiveLimit::new(16);
        limit.r2o_sample(0, sample(0, 100), 0, 0);
        limit.limit = 8;
        limit.r2o_sample(1_000, sample(10, 200), 8, 1);
        assert_eq!(limit.limit(), 9);
        limit.r2o_sample(2_000, sample(90, 300), 9, 1);
        assert_eq!(limit.limit(), 9);
        for tick in 3..=23 {
            limit.r2o_sample(
                tick * 1_000,
                sample(90 + (tick - 2) * 80, 100 * (tick + 1)),
                9,
                1,
            );
        }
        assert_eq!(limit.limit(), 1);
        limit.r2o_sample(24_000, sample(1_780, 2_500), 1, 1);
        assert_eq!(limit.limit(), 1);
        limit.r2o_sample(25_000, sample(1_790, 2_600), 1, 1);
        assert_eq!(limit.limit(), 2);
    }

    #[test]
    fn cpu_cost_uses_independent_recent_windows_and_ignores_short_outcomes() {
        let now = Instant::now();
        let mut history = super::R2oDiscoveryCosts::default();
        history.record(now, 5);
        assert_eq!(history.estimate(now), None);
        history.record(now + Duration::from_secs(1), 400);
        assert_eq!(history.estimate(now + Duration::from_secs(2)), Some(400));
        assert_eq!(history.estimate(now + Duration::from_secs(61)), None);
        assert_eq!(
            super::r2o_discovery_cpu_millicores(50_000_000, Duration::from_secs(1)),
            Some(50)
        );
        assert_eq!(
            super::r2o_discovery_cpu_millicores(1, Duration::from_millis(5)),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parked_quic_restarts_its_live_cpu_window_after_tcp() {
        let gate = R2oMeasurementGate::new(1);
        gate.shared.state.lock().unwrap().last_sample =
            Some(Instant::now() + Duration::from_secs(60));
        let quic_gate = gate.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (park_tx, park_rx) = mpsc::channel();
        let (resumed_tx, resumed_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut quic = quic_gate.r2o_try_acquire().unwrap();
            quic.r2o_begin_discovery_cpu(super::R2oWorkerType::ClassifyQuic)
                .unwrap();
            let id = quic.worker_id.unwrap();
            ready_tx.send(id).unwrap();
            park_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(quic.r2o_yield_if_contended_with_cancel(&AtomicBool::new(false)));
            let cpu = quic_gate
                .shared
                .state
                .lock()
                .unwrap()
                .live_worker_mut(id)
                .unwrap()
                .discovery_cpu
                .unwrap();
            resumed_tx.send(cpu.sampled_at).unwrap();
        });
        let id = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        gate.r2o_set_pending_tcp_discovery(1);
        park_tx.send(()).unwrap();
        let tcp = gate
            .r2o_acquire_with_kind_until(
                &AtomicBool::new(false),
                R2oMeasurementWaiterKind::Tcp,
                true,
                super::R2oWorkerType::Verify,
                Some(Instant::now() + Duration::from_secs(2)),
            )
            .unwrap();
        {
            let mut state = gate.shared.state.lock().unwrap();
            let parked = state.live_worker_mut(id).unwrap();
            assert_eq!(parked.worker_type, super::R2oWorkerType::ClassifyQuic);
            assert!(parked.discovery_cpu.is_none());
        }
        let tcp_released_at = Instant::now();
        drop(tcp);
        assert!(resumed_rx.recv_timeout(Duration::from_secs(2)).unwrap() >= tcp_released_at);
        worker.join().unwrap();
        assert_eq!(gate.r2o_live_snapshot().active, 0);
    }

    #[test]
    fn r2o_разбор_cpu_сохраняет_unsigned_арифметику_донора() {
        assert_eq!(
            r2o_parse_cpu_stat("cpu 18446744073709551615 1 1 0\n"),
            Some(cpu_counts(1, 1)),
        );
        assert_eq!(
            r2o_parse_cpu_stat("cpu 0 0 0 18446744073709551615 1\n"),
            Some(R2oCpuCounters {
                busy: 0,
                total: 0,
                iowait: 1
            }),
        );
        assert_eq!(
            r2o_parse_cpu_stat("cpu 1 2 3 4x\n"),
            Some(cpu_counts(6, 10)),
        );
    }

    #[test]
    fn r2o_разбор_meminfo_использует_счётчики_старого_ядра_без_memavailable() {
        assert_eq!(
            r2o_parse_meminfo(
                "MemTotal:         254000 kB\nMemFree: 10000 kB\nMemAvailable: 120000 kB\n"
            ),
            Some(R2oMemoryStats {
                available_kb: 120000,
                total_kb: 254000
            }),
        );
        assert_eq!(
            r2o_parse_meminfo(
                "MemTotal: 254000 kB\nMemFree: 10000 kB\nInactive(file): 40000 kB\nSReclaimable: 12000 kB\n"
            ),
            Some(R2oMemoryStats {
                available_kb: 36000,
                total_kb: 254000
            })
        );
        assert_eq!(
            r2o_parse_meminfo("MemTotal: 0 kB\nMemAvailable: 1 kB\n"),
            None
        );
    }

    #[test]
    fn r2o_aimd_снижает_предел_по_conntrack_при_недоступной_памяти() {
        let mut limit = R2oAdaptiveLimit::new(8);
        let reading = |count| R2oResourceReading {
            cpu_cores: Vec::new(),
            cpu: None,
            memory: None,
            conntrack: Some(R2oConntrackStats { count, max: 100 }),
        };
        limit.r2o_sample(1000, reading(95), 2, 1);
        assert_eq!(limit.limit(), 1);
        assert_eq!(limit.limiter, super::R2O_MEASUREMENT_LIMIT_CONNTRACK);
        limit.r2o_sample(2000, reading(10), 1, 1);
        assert_eq!(limit.limit(), 1);
    }

    #[test]
    fn r2o_предел_растёт_по_одному_и_снижается_вдвое_при_нехватке_памяти() {
        let mut limit = R2oAdaptiveLimit::new(4);
        limit.r2o_sample(
            0,
            R2oResourceReading {
                cpu_cores: Vec::new(),
                cpu: Some(cpu_counts(100, 1000)),
                memory: Some(R2oMemoryStats {
                    available_kb: 400_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 10,
                    max: 100,
                }),
            },
            0,
            0,
        );
        assert_eq!(limit.limit(), 2);

        limit.r2o_sample(
            1000,
            R2oResourceReading {
                cpu_cores: Vec::new(),
                cpu: Some(cpu_counts(200, 2000)),
                memory: Some(R2oMemoryStats {
                    available_kb: 400_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 10,
                    max: 100,
                }),
            },
            2,
            1,
        );
        assert_eq!(limit.limit(), 3);

        limit.r2o_sample(
            2000,
            R2oResourceReading {
                cpu_cores: Vec::new(),
                cpu: Some(cpu_counts(300, 3000)),
                memory: Some(R2oMemoryStats {
                    available_kb: 10_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 10,
                    max: 100,
                }),
            },
            3,
            1,
        );
        assert_eq!(limit.limit(), 1);

        limit.r2o_sample(
            3000,
            R2oResourceReading {
                cpu_cores: Vec::new(),
                cpu: Some(cpu_counts(400, 4000)),
                memory: Some(R2oMemoryStats {
                    available_kb: 400_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 10,
                    max: 100,
                }),
            },
            1,
            1,
        );
        assert_eq!(limit.limit(), 2);
    }

    #[test]
    fn r2o_cpu_и_conntrack_ограничивают_новые_замеры() {
        let mut limit = R2oAdaptiveLimit::new(4);
        limit.r2o_sample(
            0,
            R2oResourceReading {
                cpu_cores: Vec::new(),
                cpu: Some(cpu_counts(100, 1000)),
                memory: Some(R2oMemoryStats {
                    available_kb: 400_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 10,
                    max: 100,
                }),
            },
            0,
            0,
        );
        limit.r2o_sample(
            1000,
            R2oResourceReading {
                cpu_cores: Vec::new(),
                cpu: Some(cpu_counts(900, 2000)),
                memory: Some(R2oMemoryStats {
                    available_kb: 400_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 10,
                    max: 100,
                }),
            },
            2,
            1,
        );
        assert_eq!(limit.limit(), 1);

        let mut limit = R2oAdaptiveLimit::new(4);
        limit.r2o_sample(
            0,
            R2oResourceReading {
                cpu_cores: Vec::new(),
                cpu: Some(cpu_counts(100, 1000)),
                memory: Some(R2oMemoryStats {
                    available_kb: 400_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 10,
                    max: 100,
                }),
            },
            0,
            0,
        );
        limit.r2o_sample(
            1000,
            R2oResourceReading {
                cpu_cores: Vec::new(),
                cpu: Some(cpu_counts(200, 2000)),
                memory: Some(R2oMemoryStats {
                    available_kb: 400_000,
                    total_kb: 512_000,
                }),
                conntrack: Some(R2oConntrackStats {
                    count: 60,
                    max: 100,
                }),
            },
            2,
            1,
        );
        assert_eq!(limit.limit(), 1);
    }

    #[test]
    fn r2o_полоса_cpu_от_двадцати_пяти_до_сорока_процентов_не_меняет_предел() {
        let mut limit = R2oAdaptiveLimit::new(4);
        let reading = |busy, total| R2oResourceReading {
            cpu_cores: Vec::new(),
            cpu: Some(cpu_counts(busy, total)),
            memory: Some(R2oMemoryStats {
                available_kb: 400_000,
                total_kb: 512_000,
            }),
            conntrack: None,
        };
        limit.r2o_sample(0, reading(100, 1000), 0, 0);
        limit.r2o_sample(1000, reading(800, 2000), 2, 1);
        assert_eq!(limit.limit(), 2);
        limit.r2o_sample(2000, reading(1500, 3000), 2, 1);
        assert_eq!(limit.limit(), 2);
    }

    #[test]
    fn r2o_conntrack_без_счётчика_не_ограничивает_замеры() {
        let mut limit = R2oAdaptiveLimit::new(4);
        let reading = |busy, total| R2oResourceReading {
            cpu_cores: Vec::new(),
            cpu: Some(cpu_counts(busy, total)),
            memory: Some(R2oMemoryStats {
                available_kb: 400_000,
                total_kb: 512_000,
            }),
            conntrack: None,
        };
        limit.r2o_sample(0, reading(100, 1000), 0, 0);
        limit.r2o_sample(1000, reading(200, 2000), 2, 1);
        assert_eq!(limit.limit(), 3);
    }

    #[test]
    fn r2o_причина_ограничения_журналируется_после_десяти_секунд_без_дребезга() {
        let mut limit = R2oAdaptiveLimit::new(4);
        let reading = |busy, total, available_kb| R2oResourceReading {
            cpu_cores: Vec::new(),
            cpu: Some(cpu_counts(busy, total)),
            memory: Some(R2oMemoryStats {
                available_kb,
                total_kb: 512_000,
            }),
            conntrack: Some(R2oConntrackStats {
                count: 10,
                max: 100,
            }),
        };
        assert!(
            limit
                .r2o_sample(0, reading(100, 1000, 400_000), 0, 0)
                .is_none()
        );
        assert!(
            limit
                .r2o_sample(1000, reading(200, 2000, 400_000), 0, 0)
                .is_some()
        );
        assert!(
            limit
                .r2o_sample(2000, reading(300, 3000, 10_000), 0, 0)
                .is_none()
        );
        assert!(
            limit
                .r2o_sample(11_999, reading(400, 4000, 10_000), 0, 0)
                .is_none()
        );
        assert!(
            limit
                .r2o_sample(12_000, reading(500, 5000, 10_000), 0, 0)
                .is_some()
        );
    }

    #[test]
    fn r2o_ожидающий_замер_отменяется_без_удержания_слота() {
        let gate = R2oMeasurementGate::new(1);
        let held = gate.r2o_acquire(&AtomicBool::new(false)).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_gate = gate.clone();
        let (sender, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let acquired = worker_gate.r2o_acquire(&worker_cancel).is_some();
            sender.send(acquired).unwrap();
        });

        std::thread::sleep(Duration::from_millis(30));
        cancel.store(true, Ordering::Relaxed);
        assert!(!receiver.recv_timeout(Duration::from_secs(2)).unwrap());
        drop(held);
        worker.join().unwrap();
        assert!(gate.r2o_acquire(&AtomicBool::new(false)).is_some());
    }

    #[test]
    fn r2o_неблокирующий_замер_уважает_предел_и_освобождение_слота() {
        let gate = R2oMeasurementGate::new(1);
        let first = gate.r2o_try_acquire().unwrap();
        assert!(gate.r2o_try_acquire().is_none());
        drop(first);
        assert!(gate.r2o_try_acquire().is_some());
    }

    #[test]
    fn r2o_quic_уступает_слот_ожидающему_замеру() {
        let gate = R2oMeasurementGate::new(1);
        let mut quic = gate.r2o_acquire(&AtomicBool::new(false)).unwrap();
        let worker_gate = gate.clone();
        let (sender, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let permit = worker_gate
                .r2o_acquire_tcp(&AtomicBool::new(false))
                .unwrap();
            sender.send(()).unwrap();
            drop(permit);
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let queued = gate
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .waiters
                .len();
            if queued == 1 {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }

        quic.r2o_yield_if_contended();

        receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            gate.shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active,
            1
        );
        drop(quic);
        worker.join().unwrap();
    }

    #[test]
    fn r2o_quic_не_уступает_слот_пока_лимит_не_достигнут() {
        let gate = R2oMeasurementGate::r2o_with_start_gap(2);
        let mut quic = gate.r2o_try_acquire().unwrap();
        gate.r2o_scheduler_tick();

        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_gate = gate.clone();
        let (sender, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let acquired = worker_gate.r2o_acquire_tcp(&worker_cancel).is_some();
            sender.send(acquired).unwrap();
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let state = gate
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.waiters.len() == 1 {
                assert_eq!((state.active, state.adaptive.limit()), (1, 2));
                break;
            }
            drop(state);
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }

        assert!(quic.r2o_yield_if_contended_with_cancel(&AtomicBool::new(false)));
        assert!(quic.active);
        assert_eq!(quic.r2o_yielded_duration(), Duration::ZERO);
        cancel.store(true, Ordering::Relaxed);
        assert!(!receiver.recv_timeout(Duration::from_secs(2)).unwrap());
        drop(quic);
        worker.join().unwrap();
    }

    #[test]
    fn r2o_quic_не_уступает_слот_ожидающему_не_tcp_замеру() {
        let gate = R2oMeasurementGate::new(1);
        let mut quic = gate.r2o_acquire(&AtomicBool::new(false)).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_gate = gate.clone();
        let worker = std::thread::spawn(move || worker_gate.r2o_acquire(&worker_cancel).is_some());

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let state = gate
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.waiters.len() == 1 {
                assert_eq!(
                    state.waiters.front().unwrap().kind,
                    R2oMeasurementWaiterKind::Other
                );
                break;
            }
            drop(state);
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }

        assert!(quic.r2o_yield_if_contended_with_cancel(&AtomicBool::new(false)));
        assert!(quic.active);
        assert_eq!(gate.shared.state.lock().unwrap().active, 1);
        cancel.store(true, Ordering::Relaxed);
        assert!(!worker.join().unwrap());
        drop(quic);
    }

    #[test]
    fn quic_does_not_yield_to_quic_only_discovery_queue() {
        let line = include_str!("../tests/fixtures/worker_permit.tsv")
            .lines()
            .find(|line| line.starts_with("quic_only "))
            .expect("shared donor QUIC-only queue case");
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let slots = fields[1].parse::<usize>().unwrap();
        assert!(fields[9..].iter().all(|entry| {
            entry
                .split('/')
                .nth(1)
                .and_then(|transport| transport.parse::<u8>().ok())
                == Some(17)
        }));

        let gate = R2oMeasurementGate::new(slots);
        gate.r2o_set_pending_tcp_discovery(0);
        let mut quic = gate.r2o_try_acquire().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_gate = gate.clone();
        let worker =
            std::thread::spawn(move || worker_gate.r2o_acquire_discovery(&worker_cancel).is_some());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while gate.r2o_live_snapshot().queued != 1 {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }

        assert!(quic.r2o_yield_if_contended_with_cancel(&AtomicBool::new(false)));
        let yielded = quic.r2o_yielded_duration();
        cancel.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        drop(quic);
        let output = format!(
            "quic_only yield={} pick=- resume=no\n",
            if yielded > Duration::ZERO {
                "yes"
            } else {
                "no"
            },
        );
        if let Ok(path) = std::env::var("R2O_WORKER_PERMIT_NO_TCP_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
        assert_eq!(
            yielded,
            Duration::ZERO,
            "donor yields only for queued TCP work"
        );
    }

    #[test]
    fn parked_quic_resumes_after_one_tcp_admission() {
        let line = include_str!("../tests/fixtures/worker_permit.tsv")
            .lines()
            .find(|line| line.starts_with("resume_after_one_tcp "))
            .expect("shared donor one-TCP-turn case");
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let slots = fields[1].parse::<usize>().unwrap();
        let other_active = fields[2].parse::<usize>().unwrap();
        let gate = R2oMeasurementGate::new(slots);
        // This fixture checks the donor's TCP/QUIC turn policy at a fixed
        // capacity; live host memory pressure is covered by separate AIMD tests.
        gate.shared.state.lock().unwrap().last_sample =
            Some(Instant::now() + Duration::from_secs(60));
        let mut quic = gate.r2o_try_acquire().unwrap();
        let other = (0..other_active)
            .map(|_| gate.r2o_try_acquire().unwrap())
            .collect::<Vec<_>>();

        let first_gate = gate.clone();
        let (first_tx, first_rx) = mpsc::channel();
        let first = std::thread::spawn(move || {
            let permit = first_gate.r2o_acquire_tcp(&AtomicBool::new(false)).unwrap();
            first_tx.send(permit).unwrap();
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while gate.r2o_live_snapshot().queued != 1 {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }

        let quic_cancel = Arc::new(AtomicBool::new(false));
        let quic_cancel_thread = Arc::clone(&quic_cancel);
        let (quic_tx, quic_rx) = mpsc::channel();
        let quic_thread = std::thread::spawn(move || {
            let resumed = quic.r2o_yield_if_contended_with_cancel(&quic_cancel_thread);
            quic_tx.send(resumed).unwrap();
        });
        let first_permit = first_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        first.join().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while gate.r2o_live_snapshot().queued != 1 {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }

        let second_cancel = Arc::new(AtomicBool::new(false));
        let second_cancel_thread = Arc::clone(&second_cancel);
        let second_gate = gate.clone();
        let (second_started_tx, second_started_rx) = mpsc::channel();
        let (second_release_tx, second_release_rx) = mpsc::channel();
        let second = std::thread::spawn(move || {
            let Some(permit) = second_gate.r2o_acquire_tcp(&second_cancel_thread) else {
                return;
            };
            second_started_tx.send(()).unwrap();
            let _ = second_release_rx.recv_timeout(Duration::from_secs(2));
            drop(permit);
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while gate.r2o_live_snapshot().queued != 2 {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(first_permit);

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let (mut quic_resumed_first, mut second_started_first) = (false, false);
        while std::time::Instant::now() < deadline {
            if quic_rx.try_recv().is_ok() {
                quic_resumed_first = true;
                break;
            }
            if second_started_rx.try_recv().is_ok() {
                // The QUIC send can occur between the two channel reads above.
                quic_resumed_first = quic_rx.try_recv().is_ok();
                second_started_first = !quic_resumed_first;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if !second_started_first {
            second_cancel.store(true, Ordering::Relaxed);
        }
        let _ = second_release_tx.send(());
        second.join().unwrap();
        if !quic_resumed_first {
            quic_cancel.store(true, Ordering::Relaxed);
        }
        let _ = quic_rx.recv_timeout(Duration::from_secs(2));
        quic_thread.join().unwrap();
        drop(other);
        let output = format!(
            "resume_after_one_tcp yield=no pick=- resume={}\n",
            if quic_resumed_first { "yes" } else { "no" },
        );
        if let Ok(path) = std::env::var("R2O_WORKER_PERMIT_TURN_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
        assert!(
            quic_resumed_first && !second_started_first,
            "a second TCP waiter must not extend the donor QUIC yield"
        );
    }

    #[test]
    fn queued_turn_matches_family_recovery_and_quic_tcp_priority() {
        let gate = R2oMeasurementGate::new(1);
        let mut state = gate.shared.state.lock().unwrap();
        let other =
            r2o_queue_measurement_waiter(&mut state, R2oMeasurementWaiterKind::Other, false, None);
        let recovery = r2o_queue_measurement_waiter(
            &mut state,
            R2oMeasurementWaiterKind::FamilyRecovery,
            true,
            None,
        );
        assert_eq!(r2o_next_measurement_waiter(&state), Some(recovery));

        let quic = r2o_queue_measurement_waiter(
            &mut state,
            R2oMeasurementWaiterKind::QuicYield,
            false,
            None,
        );
        let tcp =
            r2o_queue_measurement_waiter(&mut state, R2oMeasurementWaiterKind::Tcp, true, None);
        assert_eq!(r2o_next_measurement_waiter(&state), Some(recovery));
        state.waiters.retain(|waiter| waiter.id != recovery);
        assert_eq!(r2o_next_measurement_waiter(&state), Some(tcp));
        state.waiters.retain(|waiter| waiter.id != tcp);
        assert_eq!(r2o_next_measurement_waiter(&state), Some(quic));
        state.waiters.retain(|waiter| waiter.id != quic);
        assert_eq!(r2o_next_measurement_waiter(&state), Some(other));
    }

    #[test]
    fn scheduler_quic_yield_priority_matches_donor() {
        let mut output = Vec::new();
        for line in include_str!("../tests/fixtures/scheduler_queue.tsv").lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.is_empty() || fields[0].starts_with('#') {
                continue;
            }
            let [case_name, expected, mode, count, entries @ ..] = fields.as_slice() else {
                panic!("malformed d2o scheduler queue fixture: {line}");
            };
            if *mode != "quic_yield" {
                continue;
            }
            let count = count.parse::<usize>().unwrap();
            assert_eq!(entries.len(), count, "fixture task count: {line}");
            let mut state = R2oGateState {
                adaptive: R2oAdaptiveLimit::new(64),
                nfqueue: [None; 2],
                nfqueue_readings: [None; 2],
                discovery_costs: super::R2oDiscoveryCosts::default(),
                active: 64,
                pending_tcp_discovery: [0; 2],
                tcp_admission_sequence: 0,
                initial_start_limit: 2,
                initial_starts: 2,
                waiters: std::collections::VecDeque::new(),
                next_waiter: 1,
                live_workers: Vec::new(),
                next_worker: 1,
                last_sample: None,
                last_started: None,
                scheduler_tick_seen: true,
            };
            let mut waiter_names = Vec::new();
            let mut parked_names = Vec::new();
            for entry in entries.iter().copied() {
                let parts = entry.split('/').collect::<Vec<_>>();
                let [name, transport, _queued_event, _hot_event, _age, task_state] =
                    parts.as_slice()
                else {
                    panic!("malformed d2o scheduler queue task: {entry}");
                };
                let transport = transport.parse::<u8>().unwrap();
                let kind = match (*task_state, transport) {
                    ("parked", 17) => R2oMeasurementWaiterKind::QuicYield,
                    ("queued", 6) => R2oMeasurementWaiterKind::Tcp,
                    ("queued", 17) => R2oMeasurementWaiterKind::Other,
                    _ => panic!("invalid d2o scheduler queue state: {entry}"),
                };
                if kind == R2oMeasurementWaiterKind::QuicYield {
                    parked_names.push((*name, kind));
                    continue;
                }
                let waiter = r2o_queue_measurement_waiter(
                    &mut state,
                    kind,
                    kind == R2oMeasurementWaiterKind::Tcp,
                    None,
                );
                waiter_names.push((waiter, *name));
            }
            for (name, kind) in parked_names {
                let waiter = r2o_queue_measurement_waiter(&mut state, kind, false, None);
                waiter_names.push((waiter, name));
            }
            let selected = r2o_next_measurement_waiter(&state).unwrap();
            let selected_name = waiter_names
                .iter()
                .find_map(|(waiter, name)| (*waiter == selected).then_some(*name))
                .unwrap();
            assert_eq!(selected_name, *expected, "donor queue case {case_name}");
            output.push(format!("{case_name} {selected_name}"));
        }
        if let Ok(path) = std::env::var("R2O_SCHED_YIELD_DIFF_OUTPUT") {
            std::fs::write(path, format!("{}\n", output.join("\n"))).unwrap();
        }
    }

    #[test]
    fn r2o_quic_возобновляется_после_одного_ожидающего_замера() {
        let gate = R2oMeasurementGate::new(1);
        let mut quic = gate.r2o_acquire(&AtomicBool::new(false)).unwrap();
        let first_gate = gate.clone();
        let (first_started_tx, first_started_rx) = mpsc::channel();
        let (release_first_tx, release_first_rx) = mpsc::channel();
        let first = std::thread::spawn(move || {
            let _permit = first_gate.r2o_acquire_tcp(&AtomicBool::new(false)).unwrap();
            first_started_tx.send(()).unwrap();
            release_first_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap();
        });
        let first_waiting_deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let queued = gate
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .waiters
                .len();
            if queued == 1 {
                break;
            }
            assert!(std::time::Instant::now() < first_waiting_deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        let second_gate = gate.clone();
        let (second_started_tx, second_started_rx) = mpsc::channel();
        let second = std::thread::spawn(move || {
            let _permit = second_gate
                .r2o_acquire_tcp(&AtomicBool::new(false))
                .unwrap();
            second_started_tx.send(()).unwrap();
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let queued = gate
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .waiters
                .len();
            if queued == 2 {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }

        let (resumed_tx, resumed_rx) = mpsc::channel();
        let resume = std::thread::spawn(move || {
            let resumed = quic.r2o_yield_if_contended_with_cancel(&AtomicBool::new(false));
            resumed_tx.send((resumed, quic)).unwrap();
        });
        first_started_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert!(matches!(
            second_started_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        std::thread::sleep(Duration::from_millis(20));
        release_first_tx.send(()).unwrap();

        let (resumed, quic) = resumed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(resumed);
        assert!(quic.r2o_yielded_duration() >= Duration::from_millis(10));
        assert!(matches!(
            second_started_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        drop(quic);
        second_started_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        first.join().unwrap();
        second.join().unwrap();
        resume.join().unwrap();
        assert_eq!(
            gate.shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active,
            0
        );
    }

    #[test]
    fn r2o_quic_отменяется_без_утечки_слота() {
        let gate = R2oMeasurementGate::new(1);
        let mut quic = gate.r2o_acquire(&AtomicBool::new(false)).unwrap();
        let worker_gate = gate.clone();
        let (sender, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let permit = worker_gate
                .r2o_acquire_tcp(&AtomicBool::new(false))
                .unwrap();
            sender.send(()).unwrap();
            drop(permit);
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let queued = gate
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .waiters
                .len();
            if queued == 1 {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }

        let cancel = AtomicBool::new(true);
        assert!(!quic.r2o_yield_if_contended_with_cancel(&cancel));
        receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(quic);
        worker.join().unwrap();
        assert_eq!(
            gate.shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active,
            0
        );
        assert!(gate.r2o_try_acquire().is_some());
    }

    #[test]
    fn r2o_quic_отмена_без_ожидающих_слотов_освобождает_слот() {
        let gate = R2oMeasurementGate::new(1);
        let mut quic = gate.r2o_acquire(&AtomicBool::new(false)).unwrap();

        assert!(!quic.r2o_yield_if_contended_with_cancel(&AtomicBool::new(true)));
        assert_eq!(
            gate.shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active,
            0
        );
        assert!(gate.r2o_try_acquire().is_some());
    }

    #[test]
    fn r2o_ожидающие_старты_разделены_интервалом_в_250_мс() {
        let gate = R2oMeasurementGate::r2o_with_start_gap(2);
        let first_started = std::time::Instant::now();
        let first = gate.r2o_try_acquire().unwrap();
        gate.r2o_scheduler_tick();

        assert!(gate.r2o_try_acquire().is_none());

        let worker_gate = gate.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let acquired = worker_gate.r2o_acquire(&AtomicBool::new(false)).is_some();
            sender.send(acquired).unwrap();
        });

        assert!(matches!(
            receiver.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        assert_eq!(
            gate.shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active,
            1
        );
        assert!(receiver.recv_timeout(Duration::from_secs(1)).unwrap());
        assert!(first_started.elapsed() >= Duration::from_millis(250));

        drop(first);
        worker.join().unwrap();
    }

    #[test]
    fn r2o_до_первого_тика_разрешает_начальную_пачку_до_лимита() {
        let gate = R2oMeasurementGate::r2o_with_start_gap(2);
        let first = gate.r2o_try_acquire().unwrap();
        let second = gate.r2o_try_acquire().unwrap();

        assert!(gate.r2o_try_acquire().is_none());
        drop(first);
        let third = gate.r2o_try_acquire().unwrap();

        gate.r2o_scheduler_tick();
        drop(second);
        drop(third);
        assert!(gate.r2o_try_acquire().is_none());
    }

    #[test]
    fn r2o_aimd_shared_inputs_match_d2o() {
        let mut output = Vec::new();
        for line in include_str!("../tests/fixtures/aimd.tsv").lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.is_empty() || fields[0].starts_with('#') {
                continue;
            }
            let [
                name,
                initial_limit,
                cpu_free,
                mem_available,
                mem_total,
                ct_count,
                ct_max,
                active,
                queued,
                max_slots,
                expected_limit,
                expected_limiter,
            ] = fields.as_slice()
            else {
                panic!("bad d2o AIMD fixture row: {line}");
            };
            let parse = |value: &str| value.parse::<u64>().unwrap();
            let cpu_free = (*cpu_free != "-1").then(|| parse(cpu_free));
            let memory = (*mem_available != "-1").then(|| R2oMemoryStats {
                available_kb: parse(mem_available),
                total_kb: parse(mem_total),
            });
            let conntrack = (*ct_max != "-1").then(|| R2oConntrackStats {
                count: parse(ct_count),
                max: parse(ct_max),
            });
            let active = parse(active) as usize;
            let queued = parse(queued) as usize;
            let mut limit = R2oAdaptiveLimit::new(parse(max_slots) as usize);
            limit.limit = parse(initial_limit) as usize;
            limit.cpu_previous = cpu_free.map(|_| cpu_counts(0, 1));
            limit.cpu_try_ms = Some(0);
            limit.memory = memory;
            limit.conntrack = conntrack;
            limit.r2o_mark_slot_demand(active, queued != 0);
            let cpu = cpu_free.map(|free| cpu_counts(1_000_000 - free, 1_000_001));
            limit.r2o_sample(
                1000,
                R2oResourceReading {
                    cpu_cores: Vec::new(),
                    cpu,
                    memory,
                    conntrack,
                },
                active,
                queued,
            );
            let actual = format!("{name} {} {}", limit.limit, limit.limiter);
            assert_eq!(
                actual,
                format!("{name} {expected_limit} {expected_limiter}"),
                "shared d2o AIMD fixture"
            );
            output.push(actual);
        }
        if let Ok(path) = std::env::var("R2O_AIMD_DIFF_OUTPUT") {
            std::fs::write(path, format!("{}\n", output.join("\n"))).unwrap();
        }
    }

    #[test]
    fn worker_oldest_reports_real_worker_types() {
        use super::{R2oWorkerType, r2o_worker_type};
        let gate = super::R2oMeasurementGate::new(4);
        let cancel = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(5);

        let voice = gate
            .r2o_acquire_voice_until(&cancel, deadline)
            .expect("voice permit");
        let snapshot = gate.r2o_live_snapshot();
        assert_eq!(snapshot.worker_oldest_type, "VOICE");
        assert!(snapshot.worker_oldest_age_ms.is_some());
        drop(voice);
        assert_eq!(gate.r2o_live_snapshot().worker_oldest_type, "");

        let mut discovery = gate
            .r2o_acquire_discovery(&cancel)
            .expect("discovery permit");
        assert_eq!(gate.r2o_live_snapshot().worker_oldest_type, "UNKNOWN");
        discovery.r2o_set_worker_type(R2oWorkerType::ClassifyQuic);
        assert_eq!(
            gate.r2o_live_snapshot().worker_oldest_type,
            r2o_worker_type(R2oWorkerType::ClassifyQuic)
        );
        drop(discovery);
        let snapshot = gate.r2o_live_snapshot();
        assert_eq!(snapshot.worker_oldest_type, "");
        assert_eq!(snapshot.worker_oldest_age_ms, None);
    }
}

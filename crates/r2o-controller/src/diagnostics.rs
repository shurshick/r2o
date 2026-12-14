//! Локальный opt-in снимок истории поиска и ресурсов для панели.

mod evidence;
mod process_memory;
pub use evidence::{Components, GroupTransferTotals, RawControllerStatus};
mod report;

use crate::portable_atomic::R2oAtomicU64;
use process_memory::{Growth, Measurement, ProcCpuStat, ProcessCpu};
#[cfg(all(test, target_os = "linux"))]
use r2o_core::process_diagnostics::proc_field;
use r2o_core::process_diagnostics::status_number;
use report::{MemoryRow, Report};
use serde_json::{Value, json, value::RawValue};
use std::collections::{HashMap, VecDeque};
use std::ffi::{c_int, c_long};
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
mod identity;
#[cfg(target_os = "linux")]
mod runtime;

fn read_bounded(reader: impl Read, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::other("превышен размер снимка"));
    }
    Ok(bytes)
}

#[cfg(all(test, target_os = "linux"))]
struct TestDir(PathBuf);

#[cfg(all(test, target_os = "linux"))]
impl TestDir {
    fn new() -> Self {
        let name = format!(
            "r2o-diagnostics-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        );
        let dir = std::env::temp_dir().join(name);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub const MEMORY_SITE_COUNT: usize = 6;
/// Сайт HTTP/TLS receive buffer.
pub const MEMORY_SITE_TCP_TLS_RX: usize = 3;
pub const MADVISE_ERRNO_SLOTS: usize = 4;
const MEMORY_SITE_SPECS: [(&str, &str, &str); MEMORY_SITE_COUNT] = [
    (
        "tcp.worker_arg",
        "TCP worker argument",
        "core/sched.c:start_worker",
    ),
    (
        "tls12.session",
        "TLS 1.2 session",
        "core/tls12.c:d2k_tls12_connect/resume",
    ),
    (
        "tls13.session",
        "TLS 1.3 session",
        "core/tls13.c:tls_connect_internal",
    ),
    (
        "tcp.tls_rx_buffer",
        "TCP/TLS receive buffer",
        "core/verify.c:TCP/TLS response buffer",
    ),
    (
        "quic.connection",
        "QUIC connection",
        "core/quicconn.c:d2k_qc_first_initial/connect",
    ),
    (
        "quic.response_header",
        "QUIC response header",
        "core/verify.c and quicprobe.c:HTTP/3 response buffers",
    ),
];
static MEMORY_ENABLED: AtomicBool = AtomicBool::new(false);
static MEMORY_SITES: [MemorySiteCounters; MEMORY_SITE_COUNT] = [
    MemorySiteCounters::new(),
    MemorySiteCounters::new(),
    MemorySiteCounters::new(),
    MemorySiteCounters::new(),
    MemorySiteCounters::new(),
    MemorySiteCounters::new(),
];

struct MemorySiteCounters {
    live_bytes: R2oAtomicU64,
    peak_bytes: R2oAtomicU64,
    live_objects: R2oAtomicU64,
    created: R2oAtomicU64,
    destroyed: R2oAtomicU64,
    alloc_failures: R2oAtomicU64,
}

impl MemorySiteCounters {
    const fn new() -> Self {
        Self {
            live_bytes: R2oAtomicU64::new(0),
            peak_bytes: R2oAtomicU64::new(0),
            live_objects: R2oAtomicU64::new(0),
            created: R2oAtomicU64::new(0),
            destroyed: R2oAtomicU64::new(0),
            alloc_failures: R2oAtomicU64::new(0),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemorySite {
    pub live_bytes: u64,
    pub peak_bytes: u64,
    pub live_objects: u64,
    pub created: u64,
    pub destroyed: u64,
    pub alloc_failures: u64,
}

pub fn memory_enable(enabled: bool) {
    MEMORY_ENABLED.store(enabled, Ordering::Release);
}

pub fn memory_active() -> bool {
    MEMORY_ENABLED.load(Ordering::Relaxed)
}

/// Учесть объект, выделенный при включённом сборе. Возвращает true, если
/// объект нужно освобождать парным `memory_release`.
pub fn memory_acquire(site: usize, bytes: usize) -> bool {
    if site >= MEMORY_SITE_COUNT || !memory_active() || bytes > u32::MAX as usize {
        return false;
    }
    let counters = &MEMORY_SITES[site];
    let bytes = bytes as u64;
    let live = counters.live_bytes.fetch_add(bytes, Ordering::AcqRel) + bytes;
    counters.live_objects.fetch_add(1, Ordering::AcqRel);
    counters.created.fetch_add(1, Ordering::AcqRel);
    let mut peak = counters.peak_bytes.load(Ordering::Acquire);
    while live > peak {
        match counters.peak_bytes.compare_exchange_weak(
            peak,
            live,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(seen) => peak = seen,
        }
    }
    true
}

pub fn memory_release(site: usize, bytes: usize, tracked: bool) {
    if !tracked || site >= MEMORY_SITE_COUNT || bytes > u32::MAX as usize {
        return;
    }
    let counters = &MEMORY_SITES[site];
    counters
        .live_bytes
        .fetch_sub(bytes as u64, Ordering::AcqRel);
    counters.live_objects.fetch_sub(1, Ordering::AcqRel);
    counters.destroyed.fetch_add(1, Ordering::AcqRel);
}

pub fn memory_alloc_failure(site: usize) {
    if site < MEMORY_SITE_COUNT && memory_active() {
        MEMORY_SITES[site]
            .alloc_failures
            .fetch_add(1, Ordering::AcqRel);
    }
}

pub fn memory_snapshot() -> [MemorySite; MEMORY_SITE_COUNT] {
    std::array::from_fn(|index| {
        let counters = &MEMORY_SITES[index];
        MemorySite {
            live_bytes: counters.live_bytes.load(Ordering::Acquire),
            peak_bytes: counters.peak_bytes.load(Ordering::Acquire),
            live_objects: counters.live_objects.load(Ordering::Acquire),
            created: counters.created.load(Ordering::Acquire),
            destroyed: counters.destroyed.load(Ordering::Acquire),
            alloc_failures: counters.alloc_failures.load(Ordering::Acquire),
        }
    })
}

/// (tracked_tcp, tracked_tls, tracked_quic) в байтах, как в C
/// `d2k_diag_memory_counts`.
pub fn tracked_memory_bytes() -> (u64, u64, u64) {
    let sites = memory_snapshot();
    (
        sites[0].live_bytes + sites[3].live_bytes,
        sites[1].live_bytes + sites[2].live_bytes,
        sites[4].live_bytes + sites[5].live_bytes,
    )
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MadviseErrno {
    pub error: i32,
    pub count: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MadviseStats {
    pub successes: u64,
    pub failures: u64,
    pub requested_bytes: u64,
    pub failed_requested_bytes: u64,
    pub last_errno: i32,
    pub other_errno_count: u64,
    pub errno_hist: [MadviseErrno; MADVISE_ERRNO_SLOTS],
}

pub fn memory_tracking_json() -> Value {
    let sites = memory_snapshot();
    let entries: Vec<Value> = sites
        .iter()
        .enumerate()
        .map(|(index, site)| {
            json!({
                "id": MEMORY_SITE_SPECS[index].0,
                "name": MEMORY_SITE_SPECS[index].1,
                "location": MEMORY_SITE_SPECS[index].2,
                "live_bytes": site.live_bytes,
                "peak_bytes": site.peak_bytes,
                "live_objects": site.live_objects,
                "created": site.created,
                "destroyed": site.destroyed,
                "alloc_failures": site.alloc_failures,
            })
        })
        .collect();
    json!({
        "enabled": memory_active(),
        "coverage": "учитываются объекты, выделенные при включённом сборе; уже существующие объекты задним числом не учитываются",
        "sites": entries,
    })
}

pub fn madvise_json(stats: &MadviseStats) -> Value {
    let errno: Vec<Value> = stats
        .errno_hist
        .iter()
        .filter(|entry| entry.error != 0)
        .map(|entry| json!({"code": entry.error, "count": entry.count}))
        .collect();
    json!({
        "successes": stats.successes,
        "failures": stats.failures,
        "requested_bytes": stats.requested_bytes,
        "failed_requested_bytes": stats.failed_requested_bytes,
        "last_errno": if stats.last_errno == 0 { Value::Null } else { json!(stats.last_errno) },
        "other_errno_count": stats.other_errno_count,
        "errno": errno,
    })
}

const EVENT_CAPACITY: usize = 64;
const LIMIT_CAPACITY: usize = 32;
const SAMPLE_CAPACITY: usize = 120;
const MEMORY_HISTORY_CAPACITY: usize = 1440;
const ANOMALY_CAPACITY: usize = 8;
const GROWTH_CAPACITY: usize = 10;
const CLIENT_HTTP_CAPACITY: usize = 8;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(60);
// D2O: D2K_DIAG_REPORT_MAX (448 КиБ). История 1440 строк не помещается
// в прежние 256 КиБ и молча перестала бы записываться.
const REPORT_MAX: usize = 448 * 1024;
const MEMORY_HISTORY_FIELDS: [&str; 20] = [
    "at_delta_s",
    "mono_delta_s",
    "rss_kib",
    "vm_data_kib",
    "vm_swap_kib",
    "smaps_rollup_status_code",
    "smaps_rollup_errno",
    "smaps_rollup_kib",
    "rss_anon_kib",
    "catalog_bytes",
    "http_bytes",
    "snapshot_bytes",
    "tracked_tcp_bytes",
    "tracked_quic_bytes",
    "tracked_tls_bytes",
    "tasks",
    "workers_live",
    "workers_result_pending",
    "workers_join_pending",
    "d2kc_epoch",
];
const TASK_STATE_NAMES: [&str; 15] = [
    "free",
    "queued",
    "asking",
    "shape_wait",
    "props_contact",
    "props_wait",
    "planning",
    "trial_settle",
    "verify",
    "verify_wait",
    "watching",
    "resting",
    "voice_measure",
    "voice_trial",
    "voice_watch",
];
const R2O_PROCESS_CAPACITY: usize = 3;
const PROCESS_SPECS: [ProcessSpec; 6] = [
    ProcessSpec {
        name: "r2o-controller",
        comm: "r2o-controller",
        pidfile: "r2o-controller.pid",
        fallback_pidfile: Some("r2o-controller4.pid"),
    },
    ProcessSpec {
        name: "r2o-datapath",
        comm: "r2o-datapath",
        pidfile: "r2o-datapath.pid",
        fallback_pidfile: Some("r2o-datapath4.pid"),
    },
    ProcessSpec {
        name: "r2o-panel",
        comm: "r2o-panel",
        pidfile: "r2o-panel.pid",
        fallback_pidfile: None,
    },
    ProcessSpec {
        name: "r2o-telegram",
        comm: "r2o-telegram",
        pidfile: "r2o-telegram.pid",
        fallback_pidfile: None,
    },
    ProcessSpec {
        name: "r2o-controller6",
        comm: "r2o-controller",
        pidfile: "r2o-controller6.pid",
        fallback_pidfile: None,
    },
    ProcessSpec {
        name: "r2o-datapath6",
        comm: "r2o-datapath",
        pidfile: "r2o-datapath6.pid",
        fallback_pidfile: None,
    },
];

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticProcMem {
    pid: c_long,
    rss: i64,
    hwm: i64,
    anon: i64,
    threads: i64,
    vm_data: i64,
    vm_swap: i64,
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticMemoryDetail {
    pid: c_long,
    at: i64,
    mono: i64,
    rss: i64,
    start_ticks: i64,
    vm: [i64; 4],
    fds: i64,
    rollup_status: c_int,
    rollup_errno: c_int,
    rollup_source: c_int,
    rollup: [i64; 5],
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticEvent {
    id: u64,
    at: i64,
    elapsed: i64,
    queued: i64,
    units: i64,
    family: u32,
    trigger: u32,
    shape: u32,
    target: [u8; 256],
    protocol: [u8; 16],
    outcome: [u8; 32],
    reason: [u8; 256],
    ip: [u8; 48],
    path: [u8; 16],
    kind: [u8; 8],
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticErrnoCount {
    error: c_int,
    count: u64,
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticMadvise {
    successes: u64,
    failures: u64,
    requested_bytes: u64,
    failed_requested_bytes: u64,
    other_errno_count: u64,
    last_errno: c_int,
    errno_hist: [R2oDiagnosticErrnoCount; 4],
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticCounts {
    boxes: u64,
    bindings: u64,
    plans: u64,
    observations: u64,
    active: u64,
    queued: u64,
    tasks: u64,
    snapshots: u64,
    http_records: u64,
    http_queued: u64,
    task_states: [u64; 15],
    snapshot_bytes: u64,
    catalog_bytes: u64,
    tracked_tcp_bytes: u64,
    tracked_quic_bytes: u64,
    tracked_tls_bytes: u64,
    workers_running: u64,
    workers_live: u64,
    workers_result_pending: u64,
    workers_join_pending: u64,
    worker_oldest_age_ms: i64,
    last_measurement_age_ms: i64,
    workers_started: u64,
    workers_joined: u64,
    worker_start_failures: u64,
    worker_join_failures: u64,
    http_failures: u64,
    http_bytes: u64,
    http_records_bytes: u64,
    http_queue_bytes: u64,
    http_failure_bytes: u64,
    http_records_limit_bytes: u64,
    http_queue_limit_bytes: u64,
    http_failure_limit_bytes: u64,
    http_failure_record_limit_bytes: u64,
    http_failure_limit_hits: u64,
    http_failure_record_limit_hits: u64,
    http_failure_alloc_failures: u64,
    http_record_limit_hits: u64,
    http_record_alloc_failures: u64,
    http_queue_limit_hits: u64,
    http_queue_alloc_failures: u64,
    worker_oldest_type: [u8; 12],
    measurement_limit: u64,
    measurement_slots: u64,
    resource_sequence: u64,
    limit_sequence: u64,
    limit_age_ms: u64,
    mem_avail_kb: u64,
    mem_total_kb: u64,
    mem_reserve_kb: u64,
    conntrack_count: u64,
    conntrack_max: u64,
    cpu_free_pct: i64,
    limiter_mask: u32,
    resources_valid: c_int,
    cpu_valid: c_int,
    mem_valid: c_int,
    conntrack_valid: c_int,
    grow_pending: c_int,
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticLimitEvent {
    at: i64,
    mono: i64,
    cpu_free_pct: i64,
    limit: u64,
    slots: u64,
    resource_seq: u64,
    limit_seq: u64,
    mem_avail: u64,
    mem_total: u64,
    mem_reserve: u64,
    ct_count: u64,
    ct_max: u64,
    mask: u32,
    flags: u32,
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticSample {
    at: i64,
    mono: i64,
    total: i64,
    available: i64,
    conntrack: i64,
    counts: R2oDiagnosticCounts,
    procs: [R2oDiagnosticProcMem; R2O_PROCESS_CAPACITY],
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticMemorySample {
    at_s: u32,
    mono_s: u32,
    rss: i32,
    vm_data: i32,
    vm_swap: i32,
    rollup: [i32; 5],
    rollup_errno: i32,
    rollup_status: u8,
    controller_epoch: u16,
    rss_anon_kib: i32,
    catalog_bytes: i32,
    http_bytes: i32,
    snapshot_bytes: i32,
    tracked_tcp_bytes: i32,
    tracked_quic_bytes: i32,
    tracked_tls_bytes: i32,
    tasks: u8,
    workers_live: u8,
    workers_result_pending: u8,
    workers_join_pending: u8,
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticGrowthPoint {
    mono: i64,
    rss: i32,
    accounted: i32,
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticAnomaly {
    at: u64,
    code: i32,
    rss_delta: i32,
    accounted_delta: i32,
    kind: u8,
    stage: [u8; 24],
}

#[allow(dead_code)]
#[repr(C)]
struct R2oDiagnosticRing {
    first: [R2oDiagnosticMemoryDetail; R2O_PROCESS_CAPACITY],
    latest: [R2oDiagnosticMemoryDetail; R2O_PROCESS_CAPACITY],
    events: [R2oDiagnosticEvent; EVENT_CAPACITY],
    limits: [R2oDiagnosticLimitEvent; LIMIT_CAPACITY],
    samples: [R2oDiagnosticSample; SAMPLE_CAPACITY],
    memory_history: [R2oDiagnosticMemorySample; MEMORY_HISTORY_CAPACITY],
    anomalies: [R2oDiagnosticAnomaly; ANOMALY_CAPACITY],
    growth: [R2oDiagnosticGrowthPoint; GROWTH_CAPACITY],
    madvise: R2oDiagnosticMadvise,
    ne: usize,
    nl: usize,
    ns: usize,
    nm: usize,
    na: usize,
    ng: usize,
    growth_next: usize,
    event_total: u64,
    limit_total: u64,
    sample_total: u64,
    memory_total: u64,
    anomaly_total: u64,
    write_failures: u64,
    growth_pid: i32,
    memory_pid: c_long,
    memory_start_ticks: i64,
    last_unattributed_ms: i64,
    last_ms: i64,
    controller_epoch: u16,
    memory_pid_seen: c_int,
    sampled: c_int,
}

fn diagnostic_ring_bytes() -> usize {
    size_of::<R2oDiagnosticRing>()
}

#[derive(Clone, Copy)]
struct ProcessSpec {
    name: &'static str,
    comm: &'static str,
    pidfile: &'static str,
    // При аварийном откате S99r2o поднимает раздельные процессы. Диагностика
    // должна продолжать показывать работающий IPv4-компонент, а не нули.
    fallback_pidfile: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub components: Components,
    pub boxes: usize,
    pub bindings: usize,
    pub plans: usize,
    pub observations: usize,
    pub active: usize,
    pub queued: usize,
    pub tasks: usize,
    pub snapshots: usize,
    pub http_records: usize,
    pub http_queued: usize,
    pub http_failures: u64,
    pub catalog_bytes: u64,
    pub snapshot_bytes: u64,
    pub http_bytes: u64,
    pub http_records_bytes: u64,
    pub http_queue_bytes: u64,
    pub http_failure_bytes: u64,
    pub http_records_limit_bytes: u64,
    pub http_queue_limit_bytes: u64,
    pub http_failure_limit_bytes: u64,
    pub http_failure_record_limit_bytes: u64,
    pub http_failure_limit_hits: u64,
    pub http_failure_record_limit_hits: u64,
    pub http_failure_alloc_failures: u64,
    pub http_record_limit_hits: u64,
    pub http_record_alloc_failures: u64,
    pub http_queue_limit_hits: u64,
    pub http_queue_alloc_failures: u64,
    pub measurement_limit: u64,
    pub measurement_slots: u64,
    pub limiter_mask: u32,
    pub limiter_evidence: Option<crate::r2o_resource_limit::R2oLimiterEvidence>,
    pub grow_pending: bool,
    pub resource_sequence: u64,
    pub limit_sequence: u64,
    pub resources_valid: bool,
    pub cpu_valid: bool,
    pub cpu_free_pct: Option<u64>,
    pub cpu_usage_pct: Option<u64>,
    pub busiest_core_usage_pct: Option<u64>,
    pub scheduler_cpu_available_millicores: Option<u64>,
    pub discovery_queued: usize,
    pub mem_valid: bool,
    pub mem_avail_kb: u64,
    pub mem_total_kb: u64,
    pub mem_reserve_kb: u64,
    pub conntrack_valid: bool,
    pub conntrack_count: u64,
    pub conntrack_max: u64,
    pub tracked_tcp_bytes: u64,
    pub tracked_quic_bytes: u64,
    pub tracked_tls_bytes: u64,
    pub workers_running: u64,
    pub workers_live: u64,
    pub workers_result_pending: u64,
    pub workers_join_pending: u64,
    pub worker_oldest_age_ms: Option<u64>,
    pub last_measurement_age_ms: Option<u64>,
    pub workers_started: u64,
    pub workers_joined: u64,
    pub worker_start_failures: u64,
    pub discovery_signals_received: u64,
    pub charged_probes: Option<u64>,
    pub worker_join_failures: u64,
    pub worker_oldest_type: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceAdmissionRejection {
    SameCurrent,
    SamePending,
    WorkerBusy,
    WorkerUnavailable,
    ActiveTrial,
    PreviousTrialRetained,
    Disabled,
}

const VOICE_REJECTION_CAPACITY: usize = 8;

#[derive(serde::Serialize)]
struct VoiceAdmissionSample {
    at: u64,
    recorder_elapsed_ms: u64,
    client_port: Option<u16>,
    server: std::net::SocketAddrV4,
    reason: VoiceAdmissionRejection,
}

const EVENT_BYTES: usize = 80 * 1024;
const EVENT_LIMIT: usize = 16 * 1024;

#[derive(serde::Serialize)]
#[serde(transparent)]
struct StoredEvent {
    raw: Box<RawValue>,
    #[serde(skip)]
    terminal: bool,
}

impl std::ops::Deref for StoredEvent {
    type Target = RawValue;
    fn deref(&self) -> &RawValue {
        &self.raw
    }
}

pub struct Recorder {
    dir: PathBuf,
    run_dir: PathBuf,
    health_dir: PathBuf,
    proc_dir: PathBuf,
    enabled: bool,
    secondary: bool,
    family: Option<u8>,
    process_start_ticks: Option<u64>,
    #[cfg(target_os = "linux")]
    runtime: Option<runtime::RuntimeSampler>,
    session: Option<(u64, u64, SystemTime)>,
    collection_started_at: Option<u64>,
    collection_active_ms: u64,
    started: Instant,
    checked: Option<Instant>,
    sampled: Option<Instant>,
    event_total: u64,
    sample_total: u64,
    events: VecDeque<StoredEvent>,
    event_bytes: usize,
    oversized_events: u64,
    voice_rejection_total: u64,
    voice_rejections: VecDeque<VoiceAdmissionSample>,
    client_http: VecDeque<Value>,
    samples: VecDeque<Box<RawValue>>,
    limit_total: u64,
    limits: VecDeque<Value>,
    last_counts: Option<Counts>,
    last_limit_change: Option<Instant>,
    memory_total: u64,
    memory_history: VecDeque<MemoryRow>,
    anomaly_total: u64,
    anomalies: VecDeque<Value>,
    write_failures: u64,
    process_growth: [Growth; PROCESS_SPECS.len()],
    process_cpu: [ProcessCpu; PROCESS_SPECS.len()],
    cpu_ticks_per_second: Option<u64>,
    memory_pid: Option<u64>,
    memory_start_ticks: Option<u64>,
    memory_epoch: u64,
    first_details: HashMap<String, Value>,
    madvise: MadviseStats,
}

impl Recorder {
    pub fn new(dir: PathBuf, run_dir: PathBuf) -> Self {
        Self {
            dir,
            health_dir: std::env::var_os("R2O_RUNTIME_DIR")
                .map_or_else(|| run_dir.clone(), PathBuf::from),
            run_dir,
            proc_dir: PathBuf::from("/proc"),
            enabled: false,
            secondary: std::env::var("R2O_DNS_DISCOVERY_FAMILY").as_deref() == Ok("6"),
            family: None,
            process_start_ticks: None,
            #[cfg(target_os = "linux")]
            runtime: None,
            session: None,
            collection_started_at: None,
            collection_active_ms: 0,
            started: Instant::now(),
            checked: None,
            sampled: None,
            event_total: 0,
            sample_total: 0,
            events: VecDeque::new(),
            event_bytes: 0,
            oversized_events: 0,
            voice_rejection_total: 0,
            voice_rejections: VecDeque::new(),
            client_http: VecDeque::new(),
            samples: VecDeque::new(),
            limit_total: 0,
            limits: VecDeque::new(),
            last_counts: None,
            last_limit_change: None,
            memory_total: 0,
            memory_history: VecDeque::new(),
            anomaly_total: 0,
            anomalies: VecDeque::new(),
            write_failures: 0,
            process_growth: std::array::from_fn(|_| Growth::default()),
            process_cpu: std::array::from_fn(|_| ProcessCpu::default()),
            cpu_ticks_per_second: process_memory::cpu_ticks_per_second(),
            memory_pid: None,
            memory_start_ticks: None,
            memory_epoch: 0,
            first_details: HashMap::new(),
            madvise: MadviseStats::default(),
        }
    }

    pub fn configure_family(&mut self, family: Option<u8>, secondary: bool) {
        self.family = family;
        self.secondary = secondary;
        self.process_start_ticks = process_memory::start_ticks(&self.proc_dir.join("self"));
    }

    #[cfg(target_os = "linux")]
    fn set_runtime_active(&mut self, active: bool) {
        if self.secondary {
            return;
        }
        if let Some(worker) = &self.runtime {
            worker.set_active(active);
        } else if active {
            let root = std::env::var_os("R2O_DIR").map_or_else(
                || self.run_dir.parent().unwrap_or(&self.run_dir).to_owned(),
                PathBuf::from,
            );
            self.runtime = runtime::RuntimeSampler::start(
                self.dir.clone(),
                self.proc_dir.clone(),
                self.run_dir.clone(),
                self.health_dir.clone(),
                root,
            )
            .ok();
        }
    }

    fn report_names(&self) -> (&'static str, &'static str) {
        if self.secondary {
            ("report6.json", "report6.new")
        } else {
            ("report.json", "report.new")
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_madvise(&mut self, stats: MadviseStats) {
        self.madvise = stats;
    }

    pub fn madvise_stats(&self) -> MadviseStats {
        self.madvise
    }

    pub fn reset_madvise(&mut self) {
        self.madvise = MadviseStats::default();
    }

    pub fn record_voice_rejection(
        &mut self,
        client_port: Option<u16>,
        server: std::net::SocketAddrV4,
        reason: VoiceAdmissionRejection,
    ) {
        if !self.enabled || self.dir.join("paused").is_file() {
            return;
        }
        self.voice_rejection_total = self.voice_rejection_total.saturating_add(1);
        if self.voice_rejections.len() == VOICE_REJECTION_CAPACITY {
            self.voice_rejections.pop_front();
        }
        // Пропуски допуска не вытесняют завершённые измерения из основного журнала.
        self.voice_rejections.push_back(VoiceAdmissionSample {
            at: unix_seconds(),
            recorder_elapsed_ms: self.started.elapsed().as_millis() as u64,
            client_port,
            server,
            reason,
        });
    }

    pub fn record(&mut self, mut event: Value) {
        if !self.enabled || self.dir.join("paused").is_file() {
            return;
        }
        let Some(object) = event.as_object_mut() else {
            return;
        };
        self.event_total = self.event_total.saturating_add(1);
        if !object.get("id").is_some_and(Value::is_u64) {
            object.insert("id".into(), json!(self.event_total));
        }
        object.insert("at".into(), json!(unix_seconds()));
        object.insert(
            "recorder_elapsed_ms".into(),
            json!(self.started.elapsed().as_millis() as u64),
        );
        object.insert("controller_pid".into(), json!(std::process::id()));
        object.insert(
            "controller_start_ticks".into(),
            json!(self.process_start_ticks),
        );
        object.insert("record_sequence".into(), json!(self.event_total));
        if let Some(reason) = object
            .get("reason")
            .filter(|reason| {
                reason.is_object()
                    || reason.is_array()
                    || reason.as_str().is_some_and(|text| text.len() > 255)
            })
            .cloned()
        {
            object.entry("reason_detail").or_insert(reason);
        }
        for (key, limit) in [
            ("target", 255),
            ("protocol", 15),
            ("outcome", 31),
            // C `event.reason[256]`: предел 255 байт, как у остальных строк.
            ("reason", 255),
            ("ip", 47),
            ("path", 15),
            ("kind", 7),
        ] {
            let value = object
                .get_mut(key)
                .and_then(|value| value.as_str())
                .map(str::to_owned)
                .unwrap_or_default();
            object.insert(key.into(), json!(bounded_event_text(value, limit)));
        }
        let terminal = object.get("terminal").and_then(Value::as_bool) != Some(false);
        let Ok(event) = serde_json::value::to_raw_value(&event) else {
            self.oversized_events = self.oversized_events.saturating_add(1);
            return;
        };
        let length = event.get().len();
        if length > EVENT_LIMIT {
            self.oversized_events = self.oversized_events.saturating_add(1);
            return;
        }
        // Preserve terminal evidence on both limits. A large intermediate
        // measurement must never evict a terminal or flush the whole queue.
        if !terminal
            && (self.events.len() >= EVENT_CAPACITY || self.event_bytes + length > EVENT_BYTES)
        {
            let mut freed = 0;
            let mut found = false;
            for old in self.events.iter().filter(|old| !old.terminal) {
                freed += old.get().len();
                if self.event_bytes - freed + length <= EVENT_BYTES {
                    found = true;
                    break;
                }
            }
            if !found {
                return;
            }
        }
        while self.events.len() >= EVENT_CAPACITY || self.event_bytes + length > EVENT_BYTES {
            let idx = self
                .events
                .iter()
                .position(|old| !old.terminal)
                .unwrap_or(0);
            let old = self
                .events
                .remove(idx)
                .expect("non-empty bounded event ring");
            self.event_bytes -= old.get().len();
        }
        self.events.push_back(StoredEvent {
            raw: event,
            terminal,
        });
        self.event_bytes += length;
    }

    /// Только ответ запроса с подтверждённой владельцем каталога привязкой.
    pub fn record_client_http(&mut self, response: &r2o_core::control::HttpResponseEvent) {
        if !self.enabled || self.dir.join("paused").is_file() {
            return;
        }
        let target = std::str::from_utf8(&response.host).ok().filter(|host| {
            host.len() <= 255
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        });
        if self.client_http.len() == CLIENT_HTTP_CAPACITY {
            self.client_http.pop_front();
        }
        self.client_http.push_back(json!({
            "at": unix_seconds(),
            "target": target,
            "family": response.key[0],
            "scope": "client-http-request",
            "execution_id": response.execution_id,
            "plan_id": format!("{:032x}", u128::from_be_bytes(response.plan_id)),
            "binding_generation": response.binding.generation,
            "request_no": response.request_no,
            "observed_outcome_code": response.code,
            "complete_response": (response.code == 1).then_some(true),
            "http_status": (response.status != 0).then_some(response.status),
            "response_body_bytes": response.body_bytes,
            "connection_result": null,
        }));
    }

    pub fn tick(&mut self, collect_counts: impl FnOnce() -> Counts) {
        let now = Instant::now();
        if self
            .checked
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(1))
        {
            return;
        }
        let previous_check = self.checked.replace(now);
        let session = diagnostics_session(&self.dir);
        if session != self.session {
            if !self.secondary {
                memory_enable(false);
            }
            #[cfg(target_os = "linux")]
            if session.is_none() {
                self.set_runtime_active(false);
            }
            self.events = VecDeque::new();
            self.event_bytes = 0;
            self.oversized_events = 0;
            self.client_http = VecDeque::new();
            self.samples = VecDeque::new();
            self.limits = VecDeque::new();
            self.memory_history = VecDeque::new();
            self.anomalies = VecDeque::new();
            self.process_growth = std::array::from_fn(|_| Growth::default());
            self.process_cpu = std::array::from_fn(|_| ProcessCpu::default());
            self.event_total = 0;
            self.voice_rejection_total = 0;
            self.voice_rejections = VecDeque::new();
            self.sample_total = 0;
            self.limit_total = 0;
            self.memory_total = 0;
            self.anomaly_total = 0;
            self.write_failures = 0;
            self.last_counts = None;
            self.last_limit_change = None;
            self.memory_pid = None;
            self.memory_start_ticks = None;
            self.memory_epoch = 0;
            self.first_details = HashMap::new();
            self.sampled = None;
            self.collection_started_at = None;
            self.collection_active_ms = 0;
            self.session = session;
            self.enabled = false;
            if session.is_none() {
                self.remove_disabled_report();
            }
        }
        let recording = session.is_some() && !self.dir.join("paused").is_file();
        if self.enabled
            && recording
            && let Some(last) = previous_check
        {
            self.collection_active_ms = self
                .collection_active_ms
                .saturating_add(now.saturating_duration_since(last).as_millis() as u64);
        }
        if self.enabled != recording {
            self.enabled = recording;
            #[cfg(target_os = "linux")]
            self.set_runtime_active(recording);
            if !self.secondary {
                memory_enable(recording);
            }
        }
        if !self.enabled {
            return;
        }
        if self
            .sampled
            .is_some_and(|last| now.saturating_duration_since(last) < SAMPLE_INTERVAL)
        {
            return;
        }
        let counts = collect_counts();
        self.sampled = Some(now);
        self.sample_total = self.sample_total.saturating_add(1);
        let at = unix_seconds();
        let mono_ms = self.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.collection_started_at.get_or_insert(at);

        if self.secondary {
            let ticks = process_memory::start_ticks(&self.proc_dir.join("self"));
            if let Some(ticks) = ticks {
                let path = self.health_dir.join("r2o-controller6.memory");
                let _ = r2o_core::memory_diagnostics::publish(&path, ticks);
            }
            let current = json!({
                "schema":2, "enabled":true, "secondary":true, "family":self.family,
                "controller_pid":std::process::id(), "controller_start_ticks":ticks,
                "captured_at":at, "collection":self.collection_json(mono_ms),
                "counters": {
                    "workers_running":counts.workers_running,"workers_live":counts.workers_live,
                    "workers_result_pending":counts.workers_result_pending,"workers_join_pending":counts.workers_join_pending,
                    "tasks":counts.tasks,"queued":counts.discovery_queued,"charged_probes":counts.charged_probes,
                    "discovery_signals_received":counts.discovery_signals_received,
                },
                "limit":limit_event_json(at,mono_ms,&counts),
                "limit_thresholds":crate::r2o_resource_limit::limiter_thresholds(),
                "events_overwritten":self.event_total.saturating_sub(self.events.len() as u64),
                "client_http":self.client_http,
            });
            let report = Report::new(self, current);
            if let Err((stage, errno)) = self.publish_report(&report, 0) {
                self.record_write_error(stage, errno);
            }
            return;
        }

        // D2O пишет переход AIMD только при смене маски/лимита, а не каждый снимок.
        let limit_changed = self.last_counts.is_none_or(|previous| {
            previous.limiter_mask != counts.limiter_mask
                || previous.measurement_limit != counts.measurement_limit
                || previous.measurement_slots != counts.measurement_slots
                || previous.resources_valid != counts.resources_valid
                || previous.cpu_valid != counts.cpu_valid
                || previous.mem_valid != counts.mem_valid
                || previous.conntrack_valid != counts.conntrack_valid
        });
        if limit_changed {
            self.limit_total = self.limit_total.saturating_add(1);
            let event = limit_event_json(at, mono_ms, &counts);
            if self.limits.len() == LIMIT_CAPACITY {
                self.limits.pop_front();
            }
            self.limits.push_back(event);
            self.last_limit_change = Some(now);
        }
        self.last_counts = Some(counts);

        let mut processes = Vec::with_capacity(PROCESS_SPECS.len());
        let datapath = [4, 6].map(|family| {
            let name = format!("datapath-health.{family}.json");
            let (age, value, reason) = runtime_health(&self.health_dir.join(name));
            let fresh = age.is_some_and(|age| age <= 20);
            (family, age, value, fresh, reason)
        });
        let mut details = Vec::with_capacity(PROCESS_SPECS.len());
        for (index, spec) in PROCESS_SPECS.iter().enumerate() {
            let name = spec.name;
            let Some(pid) = process_pid(spec, &self.proc_dir, &self.run_dir) else {
                processes.push(empty_process(name));
                self.process_growth[index].reset_window();
                self.process_cpu[index] = ProcessCpu::default();
                details
                    .push(json!({"name":name,"first":self.first_details.get(name),"latest":null}));
                continue;
            };
            let base = self.proc_dir.join(pid.to_string());
            let proc_stat = ProcCpuStat::read(&base);
            let ticks = proc_stat.as_ref().map(|stat| stat.start_ticks);
            let status = fs::read_to_string(base.join("status")).unwrap_or_default();
            let mut process = process_status(name, pid, &status);
            let mut detail = process_detail(&process, at, mono_ms, &base, &status, ticks);
            let (anonymous, source) = process_memory::anonymous(&process, &detail, &base);
            let sidecar = match name {
                "r2o-controller6" => "r2o-controller6.memory",
                "r2o-datapath" => "datapath-health.4.memory",
                "r2o-datapath6" => "datapath-health.6.memory",
                "r2o-panel" => "r2o-panel.memory",
                "r2o-telegram" => "r2o-telegram.memory",
                _ => "",
            };
            let mut build = ticks.and_then(|ticks| {
                if name == "r2o-controller" && pid == u64::from(std::process::id()) {
                    return Some(process_memory::local_build());
                }
                if sidecar.is_empty() {
                    return None;
                }
                process_memory::read_build(&self.health_dir.join(sidecar), pid, ticks).or_else(
                    || {
                        let alternate = match name {
                            "r2o-datapath" => "datapath-health.6.memory",
                            "r2o-telegram" => "d2ktg.memory",
                            _ => return None,
                        };
                        process_memory::read_build(&self.health_dir.join(alternate), pid, ticks)
                    },
                )
            });
            let linkage = process_memory::linkage(&base.join("exe"));
            if linkage != Some("static")
                && let Some(build) = &mut build
                && !build["allocator"]
                    .as_str()
                    .is_some_and(|name| name.starts_with("DSO "))
            {
                build["allocator"] = Value::Null;
            }
            let cpu = self.process_cpu[index].sample(
                &base,
                pid,
                proc_stat,
                mono_ms,
                self.cpu_ticks_per_second,
            );
            // A restart between procfs reads invalidates the entire sample.
            if ticks.is_some() && process_memory::start_ticks(&base) != ticks {
                processes.push(empty_process(name));
                self.process_growth[index].reset_window();
                self.process_cpu[index] = ProcessCpu::default();
                details
                    .push(json!({"name":name,"first":self.first_details.get(name),"latest":null}));
                continue;
            }
            process["cpu_ticks"] = json!(cpu.as_ref().and_then(|cpu| cpu.cpu_ticks));
            process["cpu_pct"] = json!(cpu.as_ref().and_then(|cpu| cpu.cpu_pct));
            process["start_ticks"] = json!(ticks);
            process["anon_kib"] = json!(anonymous);
            if let Some(build) = &build {
                process["heap_live_bytes"] = build["heap"]["live_bytes"].clone();
                process["heap_peak_bytes"] = build["heap"]["peak_bytes"].clone();
            }
            detail["rss_anon_source"] = json!(source);
            detail["linkage"] = json!(linkage);
            detail["build"] = json!(build);
            detail["tables"] = if name == "r2o-controller" && pid == u64::from(std::process::id()) {
                json!({
                    "measurements": [json!(counts.tasks), json!(counts.measurement_slots)],
                    "catalog": [json!(counts.plans), Value::Null],
                    "http-records-bytes": [counts.http_records_bytes, counts.http_records_limit_bytes],
                    "http-queue-bytes": [counts.http_queue_bytes, counts.http_queue_limit_bytes],
                    "http-evidence-bytes": [counts.http_failure_bytes, counts.http_failure_limit_bytes],
                })
            } else {
                let mut tables = serde_json::Map::new();
                for (family, _, health, fresh, _) in &datapath {
                    if *fresh
                        && health["pid"].as_u64() == Some(pid)
                        && ticks.is_some()
                        && health["start_ticks"].as_u64() == ticks
                        && let Some(snapshot) = health["memory_tables"].as_object()
                    {
                        for (key, value) in snapshot {
                            tables.insert(format!("IPv{family} {key}"), value.clone());
                        }
                    }
                }
                json!(tables)
            };
            let measurement = Measurement::from_report(&process, &detail, mono_ms);
            if let Some(anomaly) = self.process_growth[index].record(measurement, name, at) {
                self.record_anomaly(anomaly);
            }
            let previous = self.first_details.get(name);
            if previous.is_none_or(|old| {
                old["pid"] != detail["pid"]
                    || ticks.is_some_and(|ticks| old["start_ticks"].as_u64() != Some(ticks))
            }) {
                self.first_details.insert(name.to_owned(), detail.clone());
            }
            detail["cpu_threads"] = cpu.map_or(Value::Null, |cpu| cpu.threads);
            processes.push(process);
            details.push(json!({
                "name": name,
                "first": self.first_details.get(name),
                "latest": detail,
            }));
        }

        // Строка истории памяти по объединённому контроллеру.
        let primary = processes
            .iter()
            .find(|process| process["name"] == "r2o-controller")
            .or_else(|| processes.first());
        let primary_pid = primary
            .and_then(|process| process["pid"].as_u64())
            .unwrap_or(0);
        let primary_start_ticks = details
            .iter()
            .find(|detail| detail["name"] == "r2o-controller")
            .and_then(|detail| detail["latest"]["start_ticks"].as_u64());
        if primary_pid != 0
            && (self.memory_pid != Some(primary_pid)
                || primary_start_ticks.is_some()
                    && self.memory_start_ticks.is_some()
                    && self.memory_start_ticks != primary_start_ticks)
        {
            self.memory_epoch = self.memory_epoch.saturating_add(1);
            self.memory_pid = Some(primary_pid);
            self.memory_start_ticks = primary_start_ticks;
        }
        let field_i64 = |process: Option<&Value>, key: &str| {
            process
                .and_then(|process| process.get(key))
                .and_then(|value| {
                    value
                        .as_i64()
                        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
                })
        };
        let primary_name = primary
            .and_then(|process| process["name"].as_str())
            .unwrap_or_default();
        let primary_detail = details
            .iter()
            .find(|detail| detail["name"].as_str() == Some(primary_name))
            .map(|detail| &detail["latest"]);
        let detail_i64 = |key: &str| {
            primary_detail
                .and_then(|detail| detail.get(key))
                .and_then(|value| {
                    value
                        .as_i64()
                        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
                })
        };
        let rollup_status = rollup_status_code(
            primary_detail
                .and_then(|detail| detail["smaps_rollup_status"].as_str())
                .unwrap_or("not-read"),
        );
        let rollup_errno = detail_i64("smaps_rollup_errno").filter(|error| *error != 0);
        let rollup_value = |key: &str| {
            primary_detail
                .and_then(|detail| detail.get("smaps_rollup"))
                .and_then(|rollup| rollup.get(key))
                .and_then(|value| {
                    value
                        .as_i64()
                        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
                })
                .unwrap_or(-1)
        };
        let rollup = if rollup_status != ROLLUP_OK && rollup_value("rss_kib") < 0 {
            None
        } else {
            Some(
                [
                    "rss_kib",
                    "pss_kib",
                    "anonymous_kib",
                    "private_dirty_kib",
                    "swap_kib",
                ]
                .map(|key| compact_kib(rollup_value(key))),
            )
        };
        let rss_kib = compact_kib(field_i64(primary, "rss_kib").unwrap_or(-1));
        let vm_data_kib = compact_kib(field_i64(primary, "vm_data_kib").unwrap_or(-1));
        let vm_swap_kib = compact_kib(field_i64(primary, "vm_swap_kib").unwrap_or(-1));
        let rss_anon_kib = compact_kib(field_i64(primary, "anon_kib").unwrap_or(-1));
        let row = MemoryRow {
            at,
            mono_s: mono_ms / 1000,
            rss_kib,
            vm_data_kib,
            vm_swap_kib,
            rollup_status,
            rollup_errno: rollup_errno.and_then(|errno| i32::try_from(errno).ok()),
            rollup,
            rss_anon_kib,
            bytes: [
                counts.catalog_bytes,
                counts.http_bytes,
                counts.snapshot_bytes,
                counts.tracked_tcp_bytes,
                counts.tracked_quic_bytes,
                counts.tracked_tls_bytes,
            ]
            .map(compact_bytes),
            counts: [
                counts.tasks as u64,
                counts.workers_live,
                counts.workers_result_pending,
                counts.workers_join_pending,
            ]
            .map(compact_count),
            epoch: self.memory_epoch,
        };
        self.memory_total = self.memory_total.saturating_add(1);
        if self.memory_history.len() == MEMORY_HISTORY_CAPACITY {
            self.memory_history.pop_front();
        } else if self.memory_history.len() == self.memory_history.capacity() {
            let remaining = MEMORY_HISTORY_CAPACITY - self.memory_history.len();
            self.memory_history
                .reserve_exact(remaining.min(self.memory_history.len().max(4)));
        }
        self.memory_history.push_back(row);

        let conntrack_count =
            read_number(&self.proc_dir.join("sys/net/netfilter/nf_conntrack_count"));
        let limit_age_ms = self.last_limit_change.map(|started| {
            now.saturating_duration_since(started)
                .as_millis()
                .min(u64::MAX as u128) as u64
        });
        let process_totals = evidence::process_totals(&processes);
        let datapath_identity = datapath
            .each_ref()
            .map(|(family, _, health, _, _)| datapath_identity(&self.proc_dir, *family, health));
        let datapath_flows = datapath
            .iter()
            .zip(datapath_identity)
            .filter(|((_, _, _, fresh, _), identity)| *fresh && *identity == Some(true))
            .filter_map(|((_, _, value, _, _), _)| value["flows"].as_u64())
            .reduce(u64::saturating_add);
        let telegram = processes.iter().find(|row| row["name"] == "r2o-telegram");
        let telegram = evidence::telegram(
            &self.health_dir,
            &self.proc_dir,
            telegram
                .and_then(|row| row["pid"].as_u64())
                .filter(|pid| *pid != 0),
            telegram.and_then(|row| row["start_ticks"].as_u64()),
        );
        let [mem_total_kib, mem_available_kib] = meminfo(&self.proc_dir);
        let sample = json!({
            "at": at,
            "mono_ms": mono_ms,
            "mem_total_kib": mem_total_kib,
            "mem_available_kib": mem_available_kib,
            "system_conntrack": conntrack_count,
            "datapath_flows": datapath_flows,
            "datapath_packets_v4_v6": datapath.each_ref().into_iter().zip(datapath_identity).map(|((_, _, value, fresh, _), identity)| {
                (*fresh && identity == Some(true)).then(|| value["nfqueue"]["packets"].as_u64()).flatten()
            }).collect::<Vec<_>>(),
            "primary_controller_discovery_signals_received": counts.discovery_signals_received,
            "charged_probes":counts.charged_probes,
            "http_records": counts.http_records,
            "http_queued": counts.http_queued,
            "boxes": counts.boxes,
            "bindings": counts.bindings,
            "plans": counts.plans,
            "observations": counts.observations,
            "active": counts.active,
            "queued": counts.queued,
            "tasks": counts.tasks,
            "snapshots": counts.snapshots,
            "snapshot_bytes": counts.snapshot_bytes,
            "catalog_bytes": counts.catalog_bytes,
            "workers_running": counts.workers_running,
            "workers_live": counts.workers_live,
            "workers_result_pending": counts.workers_result_pending,
            "workers_join_pending": counts.workers_join_pending,
            "worker_oldest_age_ms": counts.worker_oldest_age_ms,
            "worker_oldest_type": counts.worker_oldest_type,
            "last_measurement_age_ms": counts.last_measurement_age_ms,
            "workers_started": counts.workers_started,
            "workers_joined": counts.workers_joined,
            "worker_start_failures": counts.worker_start_failures,
            "worker_join_failures": counts.worker_join_failures,
            "http_failures": counts.http_failures,
            "http_bytes": counts.http_bytes,
            "http_records_bytes": counts.http_records_bytes,
            "http_queue_bytes": counts.http_queue_bytes,
            "http_failure_bytes": counts.http_failure_bytes,
            "http_failure_limit_hits": counts.http_failure_limit_hits,
            "http_failure_record_limit_hits": counts.http_failure_record_limit_hits,
            "http_failure_alloc_failures": counts.http_failure_alloc_failures,
            "http_record_limit_hits": counts.http_record_limit_hits,
            "http_record_alloc_failures": counts.http_record_alloc_failures,
            "http_queue_limit_hits": counts.http_queue_limit_hits,
            "http_queue_alloc_failures": counts.http_queue_alloc_failures,
            "measurement_limit": counts.measurement_limit,
            "measurement_slots": counts.measurement_slots,
            "resources_valid": counts.resources_valid,
            "cpu_valid": counts.cpu_valid,
            "cpu_free_pct": counts.cpu_free_pct,
            "cpu_usage_pct": counts.cpu_usage_pct,
            "busiest_core_usage_pct": counts.busiest_core_usage_pct,
            "scheduler_cpu_reserve_pct": counts.cpu_free_pct,
            "scheduler_cpu_available_millicores": counts.scheduler_cpu_available_millicores,
            "discovery_queued": counts.discovery_queued,
            "mem_valid": counts.mem_valid,
            "scheduler_mem_avail_kib": counts.mem_valid.then_some(counts.mem_avail_kb),
            "scheduler_mem_total_kib": counts.mem_valid.then_some(counts.mem_total_kb),
            "scheduler_mem_reserve_kib": counts.mem_valid.then_some(counts.mem_reserve_kb),
            "conntrack_valid": counts.conntrack_valid,
            "conntrack_count": counts.conntrack_valid.then_some(counts.conntrack_count),
            "conntrack_max": counts.conntrack_valid.then_some(counts.conntrack_max),
            "limiter_mask": counts.limiter_mask,
            "grow_pending": counts.grow_pending,
            "resource_sequence": counts.resource_sequence,
            "limit_sequence": counts.limit_sequence,
            "limit_age_ms": limit_age_ms,
            "task_states": task_states_json(&counts),
            "limit_reason": limit_reason_values(&counts),
            "processes": processes,
        });
        let Ok(sample) = serde_json::value::to_raw_value(&sample) else {
            self.record_write_error("serialize", 0);
            return;
        };
        if self.samples.len() == SAMPLE_CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);

        let (worker_age, worker_state, worker_reason) =
            runtime_health(&self.health_dir.join("platform-health.json"));
        let (start_age, start_state, start_reason) =
            runtime_health(&self.health_dir.join("platform-start-health.json"));
        let (firewall_age, firewall_state, firewall_source, firewall_reason) =
            if worker_age.is_some_and(|worker| start_age.is_none_or(|start| worker <= start)) {
                (
                    worker_age,
                    worker_state,
                    "platform-health.json",
                    worker_reason,
                )
            } else {
                (
                    start_age,
                    start_state,
                    "platform-start-health.json",
                    if start_reason != "missing" {
                        start_reason
                    } else {
                        worker_reason
                    },
                )
            };
        let state = self.dir.parent();
        let current = json!({
            "schema": 2,
            "enabled": true,
            "controller_pid": std::process::id(),
            "controller_start_ticks":primary_start_ticks.or_else(|| process_memory::start_ticks(&self.proc_dir.join("self"))),
            "family": self.family,
            "captured_at": at,
            "collection": self.collection_json(mono_ms),
            "limit":limit_event_json(at,mono_ms,&counts),
            "limit_thresholds":crate::r2o_resource_limit::limiter_thresholds(),
            "counters": {
                "workers_running":counts.workers_running,"workers_live":counts.workers_live,
                "workers_result_pending":counts.workers_result_pending,"workers_join_pending":counts.workers_join_pending,
                "tasks":counts.tasks,"queued":counts.discovery_queued,"charged_probes":counts.charged_probes,
                "discovery_signals_received":counts.discovery_signals_received,
            },
            "release": option_env!("R2O_RELEASE_ID").unwrap_or("dev"),
            "release_source":"controller_build",
            "ring_bytes": diagnostic_ring_bytes(),
            "event_capacity": EVENT_CAPACITY,
            "limit_transition_capacity": LIMIT_CAPACITY,
            "sample_capacity": SAMPLE_CAPACITY,
            "sample_interval_ms": SAMPLE_INTERVAL.as_millis(),
            "cpu_ticks_per_second": self.cpu_ticks_per_second,
            "memory_history_capacity": MEMORY_HISTORY_CAPACITY,
            "memory_history_interval_ms": SAMPLE_INTERVAL.as_millis(),
            "events_overwritten": self.event_total.saturating_sub(self.events.len() as u64),
            "limit_transitions_overwritten": self.limit_total.saturating_sub(self.limits.len() as u64),
            "samples_overwritten": self.sample_total.saturating_sub(self.samples.len() as u64),
            "http_storage_limits": {
                "records_bytes": counts.http_records_limit_bytes,
                "queue_bytes": counts.http_queue_limit_bytes,
                "failures_bytes": counts.http_failure_limit_bytes,
                "failure_record_bytes": counts.http_failure_record_limit_bytes,
            },
            "memory_tracking": memory_tracking_json(),
            "memory_platform": process_memory::platform(&self.proc_dir),
            "madvise": madvise_json(&self.madvise),
            "anomalies_overwritten": self.anomaly_total.saturating_sub(self.anomalies.len() as u64),
            "diagnostic_write_failures": self.write_failures,
            "observation_pipeline": {
                "voice_admission_rejections": {
                    "total": self.voice_rejection_total,
                    "recent": self.voice_rejections,
                },
                "families": datapath.into_iter().zip(datapath_identity).map(|((family, age, mut value, fresh, reason), identity)| {
                    if let Some(state) = value.as_object_mut() {
                        state.remove("flow_evidence");
                        state.remove("route_monitor");
                        state.remove("keenetic");
                    }
                    json!({
                    "family": family, "sample_age_s": age, "fresh": fresh && identity == Some(true),
                    "process_identity_confirmed": identity,
                    "source": format!("datapath-health.{family}.json"),
                    "captured_at_ms":value["captured_at_ms"],
                    "status":match (age, fresh, identity) {
                        (None,_,_) => "unavailable",
                        (_,_,Some(false)) => "stale_process",
                        (_,false,_) => "stale",
                        (_,_,None) => "identity_unavailable",
                        _ => "ok",
                    },
                    "reason": (reason != "ok").then_some(reason),
                    "datapath": value,
                    "detail_source":"runtime.datapath",
                })}).collect::<Vec<_>>(),
                "kernel_nfqueue": kernel_nfqueue(&self.proc_dir),
                "firewall": {
                    "active_marker": self.run_dir.join("platform.active").is_file(),
                    "sample_age_s": firewall_age,
                    "source":firewall_source,"status":match firewall_age {
                        Some(age) if age <= 30 => "ok",
                        Some(_) => "stale",
                        None => "unavailable",
                    },
                    "reason": (firewall_reason != "ok").then_some(firewall_reason),
                    "state": firewall_state,
                },
            },
            "memory_details": details,
            "runtime_evidence": {
                "process_memory_totals": process_totals,
                "network_environment": evidence::network(&self.proc_dir),
                "components": counts.components,
                "dns_source_order": ["keenetic-system", "keenetic-filter", "dnsproxy", "doqd", "other-known", "other"],
                "raw_trial_field_order": ["pending", "executed", "dedup_entries"],
                "telegram": telegram,
                "telegram_explicit_check": state.map(evidence::telegram_check),
                "meta_verification": state.and_then(evidence::meta_result),
                "client_http": self.client_http,
                "collector_storage": {
                    "compacted_sample_bytes": self.samples.iter().map(|row| row.get().len()).sum::<usize>(),
                    "memory_history_capacity_bytes": self.memory_history.capacity() * size_of::<MemoryRow>(),
                },
            },
        });
        let report = Report::new(self, current);
        if let Err(error) = self.publish_report(&report, self.memory_history.len()) {
            self.record_write_error(error.0, error.1);
        }
    }

    fn remove_disabled_report(&self) {
        if !ensure_diagnostics_dir(&self.dir, false) {
            return;
        }
        #[cfg(unix)]
        let Ok(_guard) = lock_diagnostics_dir(&self.dir) else {
            return;
        };
        if diagnostics_session(&self.dir).is_none() {
            let (report, temporary) = self.report_names();
            for name in [report, temporary] {
                let _ = fs::remove_file(self.dir.join(name));
            }
        }
    }

    fn collection_json(&self, recorder_elapsed_ms: u64) -> Value {
        json!({
            "started_at":self.collection_started_at,"active_ms":self.collection_active_ms,
            "recorder_elapsed_ms":recorder_elapsed_ms,"events_seen":self.event_total,
            "event_bytes": self.event_bytes, "event_byte_capacity": EVENT_BYTES,
            "oversized_events_dropped":self.oversized_events,"event_clock":"recorder_elapsed_ms",
        })
    }

    fn record_anomaly(&mut self, anomaly: Value) {
        self.anomaly_total = self.anomaly_total.saturating_add(1);
        if self.anomalies.len() == ANOMALY_CAPACITY {
            self.anomalies.pop_front();
        }
        self.anomalies.push_back(anomaly);
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn record_write_error(&mut self, stage: &'static str, error_code: i32) {
        self.write_failures = self.write_failures.saturating_add(1);
        let anomaly = json!({
            "kind": "diagnostic-json-write-error",
            "at": unix_seconds(),
            "error_code": error_code,
            "stage": stage,
            "rss_delta_kib": null,
            "accounted_delta_kib": null,
            "window_samples": 0,
        });
        self.record_anomaly(anomaly);
    }

    #[cfg(test)]
    fn write_report(&mut self, report: &Value) {
        if let Err(error) = self.publish_report(report, 0) {
            self.record_write_error(error.0, error.1);
        }
    }

    fn publish_report(
        &self,
        report: &impl report::SerializeReport,
        memory_rows: usize,
    ) -> Result<(), (&'static str, i32)> {
        let error = |stage, err: std::io::Error| (stage, err.raw_os_error().unwrap_or(0));
        if !ensure_diagnostics_dir(&self.dir, true) {
            return Err(("path", Self::last_errno()));
        }
        #[cfg(unix)]
        let _guard = lock_diagnostics_dir(&self.dir).map_err(|err| error("lock", err))?;
        let current = diagnostics_session(&self.dir);
        if current.is_none()
            || self.dir.join("paused").is_file()
            || self.session.is_some_and(|session| Some(session) != current)
        {
            return Ok(());
        }
        let (report_name, tmp_name) = self.report_names();
        let tmp = self.dir.join(tmp_name);
        let path = self.dir.join(report_name);
        if let Err(err) = fs::remove_file(&tmp)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error("remove-old-temp", err));
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(|err| error("open-temp", err))?;
        let result = report::write_bounded(&mut file, report, memory_rows)
            .and_then(|()| file.sync_all().map_err(|err| error("flush-close", err)));
        drop(file);
        if result.is_err()
            || diagnostics_session(&self.dir) != current
            || self.dir.join("paused").is_file()
        {
            let _ = fs::remove_file(&tmp);
            return result;
        }
        fs::rename(&tmp, &path).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            error("rename", err)
        })
    }
}

/// C `compact_kib`: отрицательное или слишком большое значение — null.
fn compact_kib(value: i64) -> Option<i32> {
    (0..=i64::from(i32::MAX))
        .contains(&value)
        .then_some(value as i32)
}

/// C `compact_bytes_kib`: байты в KiB с округлением вверх.
#[cfg(test)]
fn compact_bytes_kib(bytes: u64) -> Option<i32> {
    let kib = bytes / 1024 + u64::from(bytes % 1024 != 0);
    (kib <= i32::MAX as u64).then_some(kib as i32)
}

/// C `compact_bytes`: байты в i32 или null при переполнении.
fn compact_bytes(bytes: u64) -> Option<i32> {
    (bytes <= i32::MAX as u64).then_some(bytes as i32)
}

/// C `compact_count`: счётчик в u8 с насыщением.
fn compact_count(count: u64) -> u8 {
    count.min(u64::from(u8::MAX)) as u8
}

fn limit_reason_values(counts: &Counts) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if !counts.resources_valid {
        reasons.push("resource-data-unavailable");
    } else if counts.limiter_mask == 0 {
        reasons.push("no-current-resource-limit");
    }
    if counts.limiter_mask & 1 != 0 {
        reasons.push("cpu");
    }
    if counts.limiter_mask & 2 != 0 {
        reasons.push("memory");
    }
    if counts.limiter_mask & 4 != 0 {
        reasons.push("conntrack");
    }
    if counts.limiter_mask & 8 != 0 {
        reasons.push("slots");
    }
    if counts.limiter_mask & u32::from(crate::r2o_resource_limit::R2O_MEASUREMENT_LIMIT_NFQUEUE)
        != 0
    {
        reasons.push("nfqueue");
    }
    if counts.limiter_mask & u32::from(crate::r2o_resource_limit::R2O_MEASUREMENT_LIMIT_IRQ) != 0 {
        reasons.push("irq");
    }
    reasons
}

fn limit_event_json(at: u64, mono_ms: u64, counts: &Counts) -> Value {
    json!({
        "at": at,
        "mono_ms": mono_ms,
        "measurement_limit": counts.measurement_limit,
        "measurement_slots": counts.measurement_slots,
        "limiter_mask": counts.limiter_mask,
        "grow_pending": counts.grow_pending,
        "resource_sequence": counts.resource_sequence,
        "limit_sequence": counts.limit_sequence,
        "resources_valid": counts.resources_valid,
        "cpu_valid": counts.cpu_valid,
        "cpu_free_pct": counts.cpu_free_pct,
        "mem_valid": counts.mem_valid,
        "mem_available_kib": counts.mem_valid.then_some(counts.mem_avail_kb),
        "mem_total_kib": counts.mem_valid.then_some(counts.mem_total_kb),
        "mem_reserve_kib": counts.mem_valid.then_some(counts.mem_reserve_kb),
        "conntrack_valid": counts.conntrack_valid,
        "conntrack_count": counts.conntrack_valid.then_some(counts.conntrack_count),
        "conntrack_max": counts.conntrack_valid.then_some(counts.conntrack_max),
        "limit_reason": limit_reason_values(counts),
        "evidence":counts.limiter_evidence,
    })
}

fn task_states_json(counts: &Counts) -> Value {
    let mut states = serde_json::Map::new();
    for name in TASK_STATE_NAMES {
        states.insert(name.to_owned(), json!(0));
    }
    states.insert("queued".into(), json!(counts.queued));
    states.insert("planning".into(), json!(counts.active));
    states.insert(
        "free".into(),
        json!(
            counts
                .tasks
                .saturating_sub(counts.active.saturating_add(counts.queued))
        ),
    );
    Value::Object(states)
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn truncate_utf8(mut value: String, max_bytes: usize) -> String {
    if value.len() > max_bytes {
        let mut end = max_bytes;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
    }
    value
}

fn bounded_event_text(value: String, max_bytes: usize) -> String {
    let value = value.split('\0').next().unwrap_or_default();
    truncate_utf8(
        value
            .chars()
            .map(|character| {
                if character < ' ' && character != '\n' {
                    '?'
                } else {
                    character
                }
            })
            .collect(),
        max_bytes,
    )
}

fn ensure_diagnostics_dir(dir: &Path, create: bool) -> bool {
    if create && !dir.exists() {
        if let Err(error) = fs::create_dir(dir) {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return false;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).is_err() {
                return false;
            }
        }
    }
    let Ok(metadata) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        metadata.uid() == unsafe { libc::geteuid() } && metadata.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(unix)]
fn lock_diagnostics_dir(dir: &Path) -> std::io::Result<File> {
    let file = File::open(dir)?;
    file.lock()?;
    Ok(file)
}

fn datapath_identity(proc: &Path, family: u64, health: &Value) -> Option<bool> {
    if health["family"]
        .as_u64()
        .is_some_and(|observed| observed != family)
    {
        return Some(false);
    }
    let pid = health["pid"].as_u64()?;
    let ticks = health["start_ticks"].as_u64()?;
    let base = proc.join(pid.to_string());
    Some(
        process_memory::start_ticks(&base) == Some(ticks)
            && process_comm_matches(&base, "r2o-datapath"),
    )
}

fn runtime_health(path: &Path) -> (Option<u64>, Value, &'static str) {
    const MAX_BYTES: u64 = 96 * 1024;
    let result = (|| {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        let file = options.open(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                "missing"
            } else {
                "open_failed"
            }
        })?;
        let metadata = file.metadata().map_err(|_| "stat_failed")?;
        if !metadata.is_file() {
            return Err("not_regular");
        }
        if metadata.len() > MAX_BYTES {
            return Err("snapshot_too_large");
        }
        let age = metadata
            .modified()
            .map_err(|_| "mtime_unavailable")?
            .elapsed()
            .map_err(|_| "clock_before_snapshot")?
            .as_secs();
        let contents =
            read_bounded(file, MAX_BYTES).map_err(|_| "read_failed_or_snapshot_too_large")?;
        let value: Value = serde_json::from_slice(&contents).map_err(|_| "invalid_json")?;
        if !value.is_object() {
            return Err("invalid_snapshot");
        }
        Ok((Some(age), value, "ok"))
    })();
    result.unwrap_or_else(|reason| (None, Value::Null, reason))
}

fn kernel_nfqueue(proc_dir: &Path) -> Value {
    let input = proc_dir.join("net/netfilter/nfnetlink_queue");
    let Ok(text) = fs::read_to_string(input) else {
        return Value::Null;
    };
    let queues: Vec<_> = text
        .lines()
        .take(32)
        .filter_map(|line| {
            let mut fields = line.split_whitespace().take(8).map(|s| s.parse::<u64>());
            Some(json!({
                "queue": fields.next()?.ok()?, "peer": fields.next()?.ok()?,
                "depth": fields.next()?.ok()?, "copy_mode": fields.next()?.ok()?,
                "copy_range": fields.next()?.ok()?, "kernel_drops": fields.next()?.ok()?,
                "userspace_drops": fields.next()?.ok()?, "sequence": fields.next()?.ok()?,
            }))
        })
        .collect();
    json!(queues)
}

fn diagnostics_session(dir: &Path) -> Option<(u64, u64, SystemTime)> {
    if !ensure_diagnostics_dir(dir, false) {
        return None;
    }
    let metadata = fs::symlink_metadata(dir.join("enabled")).ok()?;
    if !metadata.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o077 != 0
        {
            return None;
        }
        Some((metadata.dev(), metadata.ino(), metadata.modified().ok()?))
    }
    #[cfg(not(unix))]
    {
        Some((0, 0, metadata.modified().ok()?))
    }
}

fn read_number(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn meminfo(proc_dir: &Path) -> [Option<u64>; 2] {
    let Ok(text) = fs::read_to_string(proc_dir.join("meminfo")) else {
        return [None; 2];
    };
    ["MemTotal:", "MemAvailable:"].map(|key| {
        text.lines().find_map(|line| {
            line.strip_prefix(key)
                .and_then(|value| value.split_whitespace().next()?.parse().ok())
        })
    })
}

fn process_pid(spec: &ProcessSpec, proc_dir: &Path, run_dir: &Path) -> Option<u64> {
    let read_pid = |pidfile: &str| {
        fs::read_to_string(run_dir.join(pidfile))
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|pid| *pid > 0 && *pid <= i32::MAX as u64)
            .filter(|pid| process_comm_matches(&proc_dir.join(pid.to_string()), spec.comm))
    };
    read_pid(spec.pidfile).or_else(|| spec.fallback_pidfile.and_then(read_pid))
}

fn process_comm_matches(base: &Path, expected: &str) -> bool {
    // Ядро усекает имя процесса до 15 символов.
    fs::read_to_string(base.join("comm"))
        .is_ok_and(|comm| comm.trim_end_matches(['\r', '\n']).starts_with(expected))
}

fn process_status(name: &str, pid: u64, status: &str) -> Value {
    let field = |key| status_number(status, key);
    json!({
        "name":name,"pid":pid,"rss_kib":field("VmRSS"),"hwm_kib":field("VmHWM"),
        "anon_kib":field("RssAnon"),"threads":field("Threads"),
        "vm_data_kib":field("VmData"),"vm_swap_kib":field("VmSwap")
    })
}

fn empty_process(name: &str) -> Value {
    json!({"name":name,"pid":0,"rss_kib":null,"hwm_kib":null,"anon_kib":null,"threads":null,
        "vm_data_kib":null,"vm_swap_kib":null})
}

fn process_detail(
    process: &Value,
    at: u64,
    mono_ms: u64,
    base: &Path,
    status: &str,
    start_ticks: Option<u64>,
) -> Value {
    let field = |key| status_number(status, key);
    let fd_count = read_fd_count(&base.join("fd"));
    // D2O читает только smaps_rollup; полный smaps не обходит даже как
    // fallback, потому что это дорого и не требуется для отчёта.
    let (rollup_status, rollup_source, rollup_errno, rollup) = read_smaps_rollup(base);
    json!({
        "pid":process["pid"],"at":at,"mono_ms":mono_ms,"rss_kib":process["rss_kib"],
        "start_ticks":start_ticks,"vm_size_kib":field("VmSize"),"vm_data_kib":field("VmData"),
        "vm_stack_kib":field("VmStk"),"vm_swap_kib":field("VmSwap"),"fd_count":fd_count,
        "smaps_rollup_status":rollup_status,
        "smaps_rollup_source":rollup_source,
        "smaps_rollup_errno":rollup_errno,
        "smaps_rollup":rollup,
        "smaps_status":"not-read",
        "smaps_errno":null,
        "smaps":null
    })
}

/// Повторяет семантику D2O `read_detail`: отсутствие smaps_rollup при
/// существующем каталоге процесса — ожидаемое ограничение ядра
/// (unsupported без errno), а не ошибка чтения.
const ROLLUP_UNAVAILABLE: u8 = 1;
const ROLLUP_OK: u8 = 2;
const ROLLUP_PARSE_ERROR: u8 = 3;
const ROLLUP_UNSUPPORTED: u8 = 4;

/// C `proc_pid_dir_present`: каталог `/proc/<pid>` существует.
fn proc_pid_dir_present(base: &Path) -> bool {
    base.is_dir()
}

/// C `optional_proc_status`: ENOENT при живом pid — unsupported без errno,
/// иначе unavailable с errno.
fn optional_proc_status(error: &std::io::Error, pid_dir_present: bool) -> (u8, Option<i32>) {
    if error.kind() == std::io::ErrorKind::NotFound && pid_dir_present {
        (ROLLUP_UNSUPPORTED, None)
    } else {
        (ROLLUP_UNAVAILABLE, error.raw_os_error())
    }
}

/// C `read_status`: код статуса smaps_rollup в строку.
fn rollup_status_text(code: u8) -> &'static str {
    match code {
        ROLLUP_UNAVAILABLE => "unavailable",
        ROLLUP_OK => "ok",
        ROLLUP_PARSE_ERROR => "parse-error",
        ROLLUP_UNSUPPORTED => "unsupported",
        _ => "not-read",
    }
}

/// Обратное отображение строки статуса в код C `read_status`.
fn rollup_status_code(text: &str) -> u8 {
    match text {
        "unavailable" => ROLLUP_UNAVAILABLE,
        "ok" => ROLLUP_OK,
        "parse-error" => ROLLUP_PARSE_ERROR,
        "unsupported" => ROLLUP_UNSUPPORTED,
        _ => 0,
    }
}

fn read_smaps_rollup(base: &Path) -> (&'static str, &'static str, Option<i32>, Option<Value>) {
    let path = base.join("smaps_rollup");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            let (code, errno) = optional_proc_status(&error, proc_pid_dir_present(base));
            return (rollup_status_text(code), "unavailable", errno, None);
        }
    };
    let mut values = [None; 5];
    let keys = ["Rss", "Pss", "Anonymous", "Private_Dirty", "Swap"];
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(index) = keys.iter().position(|key| *key == name) else {
            continue;
        };
        values[index] = rest
            .split_whitespace()
            .next()
            .and_then(|value| value.parse::<u64>().ok());
    }
    if values.iter().any(Option::is_none) {
        return (
            rollup_status_text(ROLLUP_PARSE_ERROR),
            "unavailable",
            None,
            None,
        );
    }
    let value = json!({
        "rss_kib": values[0],
        "pss_kib": values[1],
        "anonymous_kib": values[2],
        "private_dirty_kib": values[3],
        "swap_kib": values[4],
    });
    (
        rollup_status_text(ROLLUP_OK),
        "smaps_rollup",
        None,
        Some(value),
    )
}

fn read_fd_count(path: &Path) -> Option<u64> {
    let entries = fs::read_dir(path).ok()?;
    let mut count = 0_u64;
    for entry in entries {
        let entry = entry.ok()?;
        if !entry.file_name().to_string_lossy().starts_with('.') {
            count = count.checked_add(1)?;
        }
    }
    Some(count)
}

#[cfg(test)]
mod tests {
    use super::{
        Counts, EVENT_CAPACITY, MADVISE_ERRNO_SLOTS, MEMORY_SITE_COUNT, MadviseErrno, MadviseStats,
        Recorder, bounded_event_text, compact_bytes, compact_bytes_kib, compact_count, compact_kib,
        diagnostic_ring_bytes, limit_event_json, limit_reason_values, madvise_json, memory_acquire,
        memory_active, memory_alloc_failure, memory_enable, memory_release, memory_snapshot,
        memory_tracking_json, optional_proc_status, proc_field, proc_pid_dir_present,
        read_smaps_rollup, rollup_status_text, tracked_memory_bytes, truncate_utf8,
    };
    use serde_json::json;
    use std::fs::{self, OpenOptions};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    static MEMORY_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(unix)]
    impl Recorder {
        fn remove_test_dir(self, dir: std::path::PathBuf) {
            // The Linux sampler can still be publishing runtime.json after tick returns.
            #[cfg(target_os = "linux")]
            if let Some(worker) = self.runtime {
                worker.stop_and_join();
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn madvise_get_and_reset_match_c() {
        let mut recorder = Recorder::new(std::env::temp_dir(), std::env::temp_dir());
        let mut stats = MadviseStats::default();
        stats.successes = 3;
        stats.failures = 2;
        stats.requested_bytes = 4096;
        stats.failed_requested_bytes = 512;
        stats.last_errno = libc::EINVAL;
        stats.other_errno_count = 1;
        stats.errno_hist[0] = MadviseErrno {
            error: libc::EINVAL,
            count: 1,
        };
        recorder.set_madvise(stats);
        assert_eq!(recorder.madvise_stats(), stats);
        recorder.reset_madvise();
        assert_eq!(recorder.madvise_stats(), MadviseStats::default());
    }

    #[test]
    fn memory_tracking_and_madvise_json_match_shape() {
        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        memory_enable(true);
        let tracked = memory_acquire(2, 77);
        let tracking = memory_tracking_json();
        assert_eq!(tracking["enabled"], true);
        let sites = tracking["sites"].as_array().unwrap();
        assert_eq!(sites.len(), 6);
        assert_eq!(sites[2]["id"], "tls13.session");
        assert_eq!(sites[2]["location"], "core/tls13.c:tls_connect_internal");
        assert!(sites[2]["live_bytes"].as_u64().unwrap() >= 77);
        assert!(sites[2]["peak_bytes"].as_u64().unwrap() >= 77);
        assert_eq!(
            tracking["coverage"],
            "учитываются объекты, выделенные при включённом сборе; уже существующие объекты задним числом не учитываются"
        );
        for site in sites {
            for key in [
                "id",
                "name",
                "location",
                "live_bytes",
                "peak_bytes",
                "live_objects",
                "created",
                "destroyed",
                "alloc_failures",
            ] {
                assert!(site.get(key).is_some(), "memory site missing {key}");
            }
        }
        assert!(sites[2]["live_objects"].as_u64().unwrap() >= 1);
        assert!(sites[2]["created"].as_u64().unwrap() >= 1);
        memory_release(2, 77, tracked);
        memory_enable(false);

        let mut stats = MadviseStats {
            successes: 3,
            failures: 2,
            requested_bytes: 1000,
            failed_requested_bytes: 500,
            last_errno: 0,
            other_errno_count: 1,
            errno_hist: [MadviseErrno::default(); MADVISE_ERRNO_SLOTS],
        };
        let madvise = madvise_json(&stats);
        assert_eq!(madvise["successes"], 3);
        assert_eq!(madvise["failures"], 2);
        assert_eq!(madvise["requested_bytes"], 1000);
        assert_eq!(madvise["failed_requested_bytes"], 500);
        assert_eq!(madvise["other_errno_count"], 1);
        assert!(madvise["last_errno"].is_null());
        assert_eq!(madvise["errno"].as_array().unwrap().len(), 0);

        stats.last_errno = libc::EINVAL;
        stats.errno_hist[0] = MadviseErrno {
            error: libc::EINVAL,
            count: 1,
        };
        stats.errno_hist[1] = MadviseErrno {
            error: libc::EACCES,
            count: 2,
        };
        let madvise = madvise_json(&stats);
        assert_eq!(madvise["last_errno"], json!(libc::EINVAL));
        let errno = madvise["errno"].as_array().unwrap();
        assert_eq!(errno.len(), 2);
        assert_eq!(errno[0]["code"], json!(libc::EINVAL));
        assert_eq!(errno[0]["count"], json!(1));
        assert_eq!(errno[1]["code"], json!(libc::EACCES));
        assert_eq!(errno[1]["count"], json!(2));
    }

    #[cfg(unix)]
    #[test]
    fn report_anomalies_match_c_shape() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let dir = std::env::temp_dir().join(format!("r2o-diag-anomalies-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("enabled"))
            .unwrap();
        let mut recorder = Recorder::new(dir.clone(), dir.join("run"));
        recorder.record_write_error("open-temp", libc::EACCES);
        recorder.record_write_error("rename", libc::ENOENT);
        let report = json!({
            "diagnostic_write_failures": recorder.write_failures,
            "anomalies_overwritten": recorder.anomaly_total.saturating_sub(recorder.anomalies.len() as u64),
            "anomalies": recorder.anomalies.clone(),
        });
        recorder.write_report(&report);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["diagnostic_write_failures"], json!(2));
        assert_eq!(report["anomalies_overwritten"], json!(0));
        let anomalies = report["anomalies"].as_array().unwrap();
        assert_eq!(anomalies.len(), 2);
        assert_eq!(anomalies[0]["kind"], "diagnostic-json-write-error");
        assert_eq!(anomalies[0]["stage"], "open-temp");
        assert_eq!(anomalies[0]["error_code"], json!(libc::EACCES));
        assert_eq!(anomalies[1]["stage"], "rename");
        assert_eq!(anomalies[1]["error_code"], json!(libc::ENOENT));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn memory_tracking_branches_match_c() {
        let _guard = MEMORY_TEST_LOCK.lock().unwrap();

        // Выключенный сбор блокирует
        // acquire и alloc_failure, счётчики не меняются.
        memory_enable(false);
        assert!(!memory_active());
        assert!(!memory_acquire(0, 1));
        let frozen = memory_snapshot();
        memory_alloc_failure(0);
        assert_eq!(memory_snapshot(), frozen);

        memory_enable(true);
        assert!(memory_active());
        let before = memory_snapshot();

        // acquire: live/objects/created/peak; peak только растёт.
        assert!(memory_acquire(0, 100));
        assert!(memory_acquire(0, 50));
        let after = memory_snapshot();
        assert_eq!(after[0].live_bytes, before[0].live_bytes + 150);
        assert_eq!(after[0].live_objects, before[0].live_objects + 2);
        assert_eq!(after[0].created, before[0].created + 2);
        assert_eq!(after[0].peak_bytes, after[0].live_bytes);
        let peak = after[0].peak_bytes;

        // site >= 6 и bytes > UINT32_MAX отвергаются без изменения пика.
        assert!(!memory_acquire(MEMORY_SITE_COUNT, 1));
        if let Ok(oversized) = usize::try_from(u32::MAX as u64 + 1) {
            assert!(!memory_acquire(0, oversized));
        }
        assert_eq!(memory_snapshot()[0].peak_bytes, peak);

        // release: tracked=false / site>=6 / bytes>UINT32_MAX ничего не меняют.
        let before_release = memory_snapshot();
        memory_release(0, 100, false);
        memory_release(MEMORY_SITE_COUNT, 1, true);
        if let Ok(oversized) = usize::try_from(u32::MAX as u64 + 1) {
            memory_release(0, oversized, true);
        }
        assert_eq!(memory_snapshot(), before_release);

        // Корректный release: live−=bytes, objects−=1, destroyed+=1, peak не падает.
        memory_release(0, 100, true);
        let after_release = memory_snapshot();
        assert_eq!(
            after_release[0].live_bytes,
            before_release[0].live_bytes - 100
        );
        assert_eq!(
            after_release[0].live_objects,
            before_release[0].live_objects - 1
        );
        assert_eq!(after_release[0].destroyed, before_release[0].destroyed + 1);
        assert_eq!(after_release[0].peak_bytes, peak);

        // alloc_failure: активный валидный сайт +1; site>=6 — нет.
        let before_failure = memory_snapshot();
        memory_alloc_failure(0);
        memory_alloc_failure(MEMORY_SITE_COUNT);
        let after_failure = memory_snapshot();
        assert_eq!(
            after_failure[0].alloc_failures,
            before_failure[0].alloc_failures + 1
        );
        for site in 1..MEMORY_SITE_COUNT {
            assert_eq!(
                after_failure[site].alloc_failures,
                before_failure[site].alloc_failures
            );
        }

        // counts: tcp = site0+site3, tls = site1+site2, quic = site4+site5.
        let counts_before = tracked_memory_bytes();
        for (site, bytes) in [(0, 11), (1, 22), (2, 33), (3, 44), (4, 55), (5, 66)] {
            assert!(memory_acquire(site, bytes));
        }
        let counts_after = tracked_memory_bytes();
        assert_eq!(counts_after.0 - counts_before.0, 11 + 44);
        assert_eq!(counts_after.1 - counts_before.1, 22 + 33);
        assert_eq!(counts_after.2 - counts_before.2, 55 + 66);
        for (site, bytes) in [(0, 11), (1, 22), (2, 33), (3, 44), (4, 55), (5, 66)] {
            memory_release(site, bytes, true);
        }

        // Отключение не сбрасывает накопленное, но блокирует новые записи.
        memory_enable(false);
        let frozen = memory_snapshot();
        assert!(!memory_acquire(0, 1));
        memory_alloc_failure(0);
        assert_eq!(memory_snapshot(), frozen);
    }

    #[test]
    fn record_write_error_stores_code_and_keeps_last_eight_anomalies() {
        let mut recorder = Recorder::new(std::env::temp_dir(), std::env::temp_dir());
        recorder.record_write_error("open-temp", libc::EACCES);
        assert_eq!(recorder.write_failures, 1);
        assert_eq!(recorder.anomalies.len(), 1);
        let anomaly = recorder.anomalies.back().unwrap();
        assert_eq!(anomaly["kind"], "diagnostic-json-write-error");
        assert_eq!(anomaly["stage"], "open-temp");
        // C `d2k_diag_record_write_error` сохраняет error в anomaly.code.
        assert_eq!(anomaly["error_code"], json!(libc::EACCES));
        assert!(anomaly["rss_delta_kib"].is_null());
        assert!(anomaly["accounted_delta_kib"].is_null());
        assert_eq!(anomaly["window_samples"], json!(0));

        for code in 1..=10 {
            recorder.record_write_error("rename", code);
        }
        assert_eq!(recorder.write_failures, 11);
        assert_eq!(recorder.anomaly_total, 11);
        assert_eq!(recorder.anomalies.len(), 8);
        assert_eq!(recorder.anomalies.back().unwrap()["error_code"], json!(10));
    }

    #[test]
    fn terminal_events_survive_count_and_byte_pressure() {
        for size in [4, 2800] {
            let mut r = Recorder::new(std::env::temp_dir(), std::env::temp_dir());
            r.enabled = true;
            r.record(json!({"terminal":true,"outcome":"application-refused","id":9}));
            for id in 10..120 {
                r.record(json!({"terminal":false,"id":id,"data":"a".repeat(size)}));
                assert!(r.event_bytes <= super::EVENT_BYTES && r.events.len() <= EVENT_CAPACITY);
            }
            let rows = serde_json::to_value(&r.events).unwrap();
            assert_eq!(rows[0]["id"], 9);
            assert_eq!(rows[r.events.len() - 1]["id"], 119);
            assert_eq!(r.events.len() == EVENT_CAPACITY, size == 4);
            for _ in 0..EVENT_CAPACITY {
                r.record(json!({"terminal":true,"outcome":"plan-found"}));
            }
            let before = r.event_bytes;
            r.record(json!({"terminal":false,"data":"x".repeat(9000)}));
            assert_eq!(r.event_bytes, before);
            assert_eq!(r.events.len(), EVENT_CAPACITY);
            assert!(r.events.iter().all(|v| v.terminal));
            assert_eq!(
                r.event_bytes,
                r.events.iter().map(|v| v.get().len()).sum::<usize>()
            );
        }
    }

    #[test]
    fn record_event_ring_and_text_limits_match_c() {
        let mut recorder = Recorder::new(std::env::temp_dir(), std::env::temp_dir());
        recorder.enabled = true;
        for id in 1..=70 {
            recorder.record(json!({
                "id": id,
                "target": "a".repeat(300),
                "protocol": "b".repeat(20),
                "outcome": "c".repeat(40),
                "reason": "d".repeat(300),
                "ip": "e".repeat(60),
                "path": "f".repeat(20),
                "kind": "g".repeat(10),
            }));
        }
        assert_eq!(recorder.event_total, 70);
        assert_eq!(recorder.events.len(), EVENT_CAPACITY);
        let decode = |event: &serde_json::value::RawValue| {
            serde_json::from_str::<serde_json::Value>(event.get()).unwrap()
        };
        assert_eq!(decode(recorder.events.front().unwrap())["id"], json!(7));

        // C `copy` режет строки по размерам полей event (cap-1 байт).
        let last = decode(recorder.events.back().unwrap());
        assert_eq!(last["id"], json!(70));
        assert_eq!(last["target"].as_str().unwrap().len(), 255);
        assert_eq!(last["protocol"].as_str().unwrap().len(), 15);
        assert_eq!(last["outcome"].as_str().unwrap().len(), 31);
        assert_eq!(last["reason"].as_str().unwrap().len(), 255);
        assert_eq!(last["ip"].as_str().unwrap().len(), 47);
        assert_eq!(last["path"].as_str().unwrap().len(), 15);
        assert_eq!(last["kind"].as_str().unwrap().len(), 7);
        assert!(last["at"].is_u64());

        // Событие без id получает event_total; не-объект и выключенный
        // сбор игнорируются.
        recorder.record(json!({"target": "x"}));
        assert_eq!(decode(recorder.events.back().unwrap())["id"], json!(71));
        assert_eq!(
            recorder.event_bytes,
            recorder
                .events
                .iter()
                .map(|event| event.get().len())
                .sum::<usize>()
        );
        let total = recorder.event_total;
        recorder.record(json!(1));
        assert_eq!(recorder.event_total, total);
        recorder.enabled = false;
        recorder.record(json!({"id": 99}));
        assert_eq!(recorder.event_total, total);
    }

    #[test]
    fn diagnostic_copy_and_js_match_c() {
        // C `copy`: cap-1 байт, не разрезать многобайтовый UTF-8.
        assert_eq!(truncate_utf8("abcdef".into(), 4), "abcd");
        // «привет» — 12 байт; предел 8 попадает внутрь «и», обрезка до «при».
        assert_eq!(truncate_utf8("привет".into(), 7), "при");
        assert_eq!(truncate_utf8("привет".into(), 100), "привет");
        assert_eq!(truncate_utf8(String::new(), 4), "");

        // C `js`: control → '?', \n сохраняется, NUL обрывает строку.
        assert_eq!(bounded_event_text("a\nb".into(), 255), "a\nb");
        assert_eq!(bounded_event_text("a\u{1}b".into(), 255), "a?b");
        assert_eq!(bounded_event_text("a\0b".into(), 255), "a");
        assert_eq!(bounded_event_text("\"\\".into(), 255), "\"\\");
        // Валидный UTF-8 проходит без изменений, предел режет по границе.
        assert_eq!(bounded_event_text("привет".into(), 7), "при");
    }

    #[test]
    fn compact_helpers_and_proc_field_match_c() {
        // C `compact_kib`: v<0 || v>INT32_MAX → -1 (в JSON null).
        assert_eq!(compact_kib(-1), None);
        assert_eq!(compact_kib(0), Some(0));
        assert_eq!(compact_kib(i64::from(i32::MAX)), Some(i32::MAX));
        assert_eq!(compact_kib(i64::from(i32::MAX) + 1), None);

        // C `compact_bytes_kib`: ceil(bytes/1024), переполнение → -1.
        assert_eq!(compact_bytes_kib(0), Some(0));
        assert_eq!(compact_bytes_kib(1), Some(1));
        assert_eq!(compact_bytes_kib(1024), Some(1));
        assert_eq!(compact_bytes_kib(1025), Some(2));
        assert_eq!(compact_bytes_kib(i32::MAX as u64 * 1024), Some(i32::MAX));
        assert_eq!(compact_bytes_kib(i32::MAX as u64 * 1024 + 1), None);

        // C `compact_bytes`: bytes>INT32_MAX → -1.
        assert_eq!(compact_bytes(i32::MAX as u64), Some(i32::MAX));
        assert_eq!(compact_bytes(i32::MAX as u64 + 1), None);

        // C `compact_count`: насыщение до UINT8_MAX.
        assert_eq!(compact_count(0), 0);
        assert_eq!(compact_count(255), 255);
        assert_eq!(compact_count(256), 255);
        assert_eq!(compact_count(u64::MAX), 255);

        // C `value(line,key)`: число после ключа, отрицательное — отказ.
        assert_eq!(proc_field("VmRSS:\t 2048 kB\n", "VmRSS:"), Some(2048));
        assert_eq!(proc_field("VmRSS:\t 2048 kB\n", "VmRSS"), Some(2048));
        assert_eq!(proc_field("VmRSS: -1 kB\n", "VmRSS:"), None);
        assert_eq!(proc_field("VmHWM: 4096 kB\n", "VmRSS:"), None);
        assert_eq!(proc_field("VmRSS:\n", "VmRSS:"), None);
    }

    #[cfg(unix)]
    #[test]
    fn smaps_rollup_statuses_match_c() {
        // C `read_status`: 1 unavailable, 2 ok, 3 parse-error, 4 unsupported,
        // иначе not-read.
        assert_eq!(rollup_status_text(1), "unavailable");
        assert_eq!(rollup_status_text(2), "ok");
        assert_eq!(rollup_status_text(3), "parse-error");
        assert_eq!(rollup_status_text(4), "unsupported");
        assert_eq!(rollup_status_text(0), "not-read");
        assert_eq!(rollup_status_text(5), "not-read");

        // C `optional_proc_status`: ENOENT при живом pid — unsupported без
        // errno, иначе unavailable с errno.
        assert_eq!(
            optional_proc_status(&std::io::Error::from_raw_os_error(libc::ENOENT), true),
            (4, None)
        );
        assert_eq!(
            optional_proc_status(&std::io::Error::from_raw_os_error(libc::ENOENT), false),
            (1, Some(libc::ENOENT))
        );
        assert_eq!(
            optional_proc_status(&std::io::Error::from_raw_os_error(libc::EACCES), true),
            (1, Some(libc::EACCES))
        );

        let root = std::env::temp_dir().join(format!("r2o-rollup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        assert!(proc_pid_dir_present(&root));
        assert!(!proc_pid_dir_present(&root.join("999")));

        // Каталог pid есть, файла нет — unsupported без errno.
        let (status, source, errno, values) = read_smaps_rollup(&root);
        assert_eq!(status, "unsupported");
        assert_eq!(source, "unavailable");
        assert_eq!(errno, None);
        assert!(values.is_none());

        // Каталога pid нет — unavailable с ENOENT.
        let (status, _, errno, _) = read_smaps_rollup(&root.join("999"));
        assert_eq!(status, "unavailable");
        assert_eq!(errno, Some(libc::ENOENT));

        // Неполный набор ключей — parse-error.
        fs::write(root.join("smaps_rollup"), "Rss: 1 kB\n").unwrap();
        let (status, _, _, values) = read_smaps_rollup(&root);
        assert_eq!(status, "parse-error");
        assert!(values.is_none());

        // Полный набор — ok и пять полей.
        fs::write(
            root.join("smaps_rollup"),
            "Rss: 1 kB\nPss: 2 kB\nAnonymous: 3 kB\nPrivate_Dirty: 4 kB\nSwap: 5 kB\n",
        )
        .unwrap();
        let (status, source, errno, values) = read_smaps_rollup(&root);
        assert_eq!(status, "ok");
        assert_eq!(source, "smaps_rollup");
        assert_eq!(errno, None);
        let values = values.unwrap();
        assert_eq!(values["rss_kib"], json!(1));
        assert_eq!(values["pss_kib"], json!(2));
        assert_eq!(values["anonymous_kib"], json!(3));
        assert_eq!(values["private_dirty_kib"], json!(4));
        assert_eq!(values["swap_kib"], json!(5));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn limit_reason_branches_match_c() {
        let mut counts = Counts::default();
        counts.resources_valid = false;
        assert_eq!(
            limit_reason_values(&counts),
            vec!["resource-data-unavailable"]
        );
        counts.resources_valid = true;
        counts.limiter_mask = 0;
        assert_eq!(
            limit_reason_values(&counts),
            vec!["no-current-resource-limit"]
        );
        for (mask, expected) in [
            (1, vec!["cpu"]),
            (2, vec!["memory"]),
            (4, vec!["conntrack"]),
            (8, vec!["slots"]),
            (5, vec!["cpu", "conntrack"]),
            (15, vec!["cpu", "memory", "conntrack", "slots"]),
            (48, vec!["nfqueue", "irq"]),
        ] {
            counts.limiter_mask = mask;
            assert_eq!(limit_reason_values(&counts), expected, "mask {mask}");
        }
    }

    #[test]
    fn limit_event_json_matches_c_fields() {
        let mut counts = Counts::default();
        counts.measurement_limit = 7;
        counts.measurement_slots = 12;
        counts.limiter_mask = 3;
        counts.grow_pending = true;
        counts.resource_sequence = 14;
        counts.limit_sequence = 12;
        counts.resources_valid = true;
        counts.cpu_valid = true;
        let event = limit_event_json(100, 200, &counts);
        // Grow_pending и
        // resource/limit sequence берутся из снимка ресурсов.
        assert_eq!(event["grow_pending"], true);
        assert_eq!(event["resource_sequence"], json!(14));
        assert_eq!(event["limit_sequence"], json!(12));
        assert_eq!(event["limiter_mask"], json!(3));
        assert_eq!(event["limit_reason"], json!(["cpu", "memory"]));
    }

    #[cfg(unix)]
    #[test]
    fn memory_history_rollup_fields_match_c() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!("r2o-diag-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let proc_dir = root.join("proc");
        let run_dir = root.join("run");
        let diag_dir = root.join("diag");
        fs::create_dir_all(proc_dir.join("124/fd")).unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        fs::create_dir_all(&diag_dir).unwrap();
        fs::set_permissions(&diag_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(proc_dir.join("124/comm"), "r2o-controller\n").unwrap();
        fs::write(
            proc_dir.join("124/status"),
            "VmRSS: 1024 kB\nVmHWM: 2048 kB\nRssAnon: 512 kB\nThreads: 3\nVmData: 4096 kB\nVmSwap: 8 kB\nVmSize: 8192 kB\nVmStk: 132 kB\n",
        )
        .unwrap();
        fs::write(
            proc_dir.join("124/stat"),
            "124 (r2o-controller) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21\n",
        )
        .unwrap();
        fs::write(proc_dir.join("124/fd/0"), "").unwrap();
        fs::write(proc_dir.join("124/fd/1"), "").unwrap();
        fs::write(
            proc_dir.join("124/smaps_rollup"),
            "Rss: 1024 kB\nPss: 2048 kB\nAnonymous: 512 kB\nPrivate_Dirty: 256 kB\nSwap: 8 kB\n",
        )
        .unwrap();
        fs::write(run_dir.join("r2o-controller4.pid"), "124\n").unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(diag_dir.join("enabled"))
            .unwrap();

        let mut recorder = Recorder::new(diag_dir, run_dir);
        recorder.proc_dir = proc_dir;
        recorder.tick(|| Counts::default());
        assert_eq!(recorder.memory_history.len(), 1);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(recorder.dir.join("report.json")).unwrap()).unwrap();
        let row = &report["memory_history"]["samples"][0];
        assert_eq!(row[2], json!(1024));
        assert_eq!(row[3], json!(4096));
        assert_eq!(row[4], json!(8));
        assert_eq!(row[5], json!(2));
        assert_eq!(row[6], json!(null));
        assert_eq!(row[7], json!([1024, 2048, 512, 256, 8]));
        assert_eq!(row[8], json!(512));
        recorder.remove_test_dir(root);
    }

    #[cfg(unix)]
    #[test]
    fn recorder_toggles_memory_tracking_with_enabled_file() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let root =
            std::env::temp_dir().join(format!("r2o-diag-memory-toggle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let diag = root.join("diag");
        let run = root.join("run");
        fs::create_dir_all(&diag).unwrap();
        fs::create_dir_all(&run).unwrap();
        fs::set_permissions(&diag, fs::Permissions::from_mode(0o700)).unwrap();
        let enabled = diag.join("enabled");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&enabled)
            .unwrap();

        let mut recorder = Recorder::new(diag.clone(), run);
        // Пустые кольца и нулевые счётчики.
        assert!(recorder.events.is_empty());
        assert!(recorder.samples.is_empty());
        assert!(recorder.memory_history.is_empty());
        assert!(recorder.limits.is_empty());
        assert!(recorder.anomalies.is_empty());
        assert_eq!(recorder.event_total, 0);
        assert_eq!(recorder.sample_total, 0);
        assert_eq!(recorder.memory_total, 0);

        recorder.tick(|| Counts::default());
        assert!(
            memory_active(),
            "включённая диагностика включает memory tracking"
        );
        // Tick добавил
        // по одной записи в каждое кольцо.
        assert_eq!(recorder.samples.len(), 1);
        assert_eq!(recorder.memory_history.len(), 1);

        // Второй tick после интервала добавляет ещё по записи.
        recorder.checked = Some(Instant::now() - Duration::from_secs(2));
        recorder.sampled = Some(Instant::now() - Duration::from_secs(60));
        recorder.tick(|| Counts::default());
        assert_eq!(recorder.samples.len(), 2);
        assert_eq!(recorder.memory_history.len(), 2);

        fs::remove_file(&enabled).unwrap();
        recorder.checked = Some(Instant::now() - Duration::from_secs(2));
        recorder.tick(|| Counts::default());
        assert!(
            !memory_active(),
            "выключенная диагностика выключает memory tracking"
        );
        // C-очистка при выключении: кольца пусты.
        assert!(recorder.samples.is_empty());
        assert!(recorder.memory_history.is_empty());
        recorder.remove_test_dir(root);
    }

    #[test]
    fn пропуски_голосовых_замеров_не_вытесняют_результаты_и_сохраняют_порт() {
        use super::{VOICE_REJECTION_CAPACITY, VoiceAdmissionRejection};
        use std::time::SystemTime;

        let nonce = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "r2o-voice-admission-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let mut recorder = Recorder::new(dir.clone(), dir.join("run"));
        let server = "198.51.100.40:50004".parse().unwrap();
        recorder.record_voice_rejection(Some(40_001), server, VoiceAdmissionRejection::SameCurrent);
        assert!(recorder.voice_rejections.is_empty());

        recorder.enabled = true;
        recorder.record(json!({"outcome":"confirmed"}));
        for port in 40_010..40_022 {
            recorder.record_voice_rejection(
                Some(port),
                server,
                VoiceAdmissionRejection::WorkerBusy,
            );
        }
        recorder.record_voice_rejection(Some(40_022), server, VoiceAdmissionRejection::SamePending);
        fs::write(dir.join("paused"), b"").unwrap();
        recorder.record_voice_rejection(Some(40_023), server, VoiceAdmissionRejection::SameCurrent);

        assert_eq!(recorder.voice_rejection_total, 13);
        assert_eq!(recorder.voice_rejections.len(), VOICE_REJECTION_CAPACITY);
        assert_eq!(recorder.events.len(), 1);
        let event: serde_json::Value = serde_json::from_str(recorder.events[0].get()).unwrap();
        assert_eq!(event["outcome"], "confirmed");
        let first = serde_json::to_value(recorder.voice_rejections.front().unwrap()).unwrap();
        let last = serde_json::to_value(recorder.voice_rejections.back().unwrap()).unwrap();
        assert_eq!(first["client_port"], 40_015);
        assert_eq!(last["client_port"], 40_022);
        assert_eq!(last["server"], "198.51.100.40:50004");
        assert_eq!(last["reason"], "same_pending");
        assert!(last.get("client").is_none());
        fs::remove_file(dir.join("paused")).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn records_only_while_enabled_and_exports_ring_shape() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("r2o-diagnostics-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut recorder = Recorder::new(dir.clone(), dir.join("run"));
        recorder.record(json!({"target":"ignored"}));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("enabled"))
            .unwrap();
        recorder.tick(|| Counts {
            boxes: 2,
            bindings: 3,
            plans: 4,
            observations: 5,
            active: 1,
            queued: 2,
            tasks: 3,
            snapshots: 4,
            http_records: 5,
            http_queued: 6,
            workers_started: 12,
            workers_joined: 9,
            ..Counts::default()
        });
        for id in 0..64 {
            recorder.record(json!({"target":format!("target-{id}"),"outcome":"inconclusive"}));
        }
        recorder.record(json!({"target":"я".repeat(200),"outcome":"plan-found"}));
        recorder.record_voice_rejection(
            Some(51_002),
            "198.51.100.40:50004".parse().unwrap(),
            super::VoiceAdmissionRejection::SameCurrent,
        );
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["schema"], 2);
        assert_eq!(report["event_capacity"], 64);
        assert_eq!(report["sample_capacity"], 120);
        assert_eq!(report["samples"][0]["bindings"], 3);
        assert_eq!(report["samples"][0]["snapshots"], 4);
        assert_eq!(report["samples"][0]["http_records"], 5);
        assert_eq!(report["samples"][0]["http_queued"], 6);
        assert_eq!(report["samples"][0]["workers_started"], 12);
        assert_eq!(report["samples"][0]["workers_joined"], 9);
        assert_eq!(
            report["samples"][0]["processes"].as_array().unwrap().len(),
            super::PROCESS_SPECS.len()
        );
        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.sampled = Some(Instant::now() - Duration::from_secs(60));
        recorder.tick(Counts::default);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["events"].as_array().unwrap().len(), 64);
        assert_eq!(report["events_overwritten"], 1);
        assert_eq!(report["events"][63]["target"].as_str().unwrap().len(), 254);
        let voice = &report["observation_pipeline"]["voice_admission_rejections"];
        assert_eq!(voice["total"], 1);
        assert_eq!(voice["recent"][0]["reason"], "same_current");
        assert_eq!(voice["recent"][0]["client_port"], 51_002);
        recorder.remove_test_dir(dir);
    }

    #[cfg(unix)]
    #[test]
    fn legacy_split_pidfile_is_visible_under_merged_process_name() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!("r2o-diag-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let diag = root.join("diag");
        let proc_dir = root.join("proc");
        let run = root.join("run");
        fs::create_dir_all(proc_dir.join("321")).unwrap();
        fs::create_dir_all(&run).unwrap();
        fs::create_dir_all(&diag).unwrap();
        fs::set_permissions(&diag, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(diag.join("enabled"))
            .unwrap();
        fs::write(run.join("r2o-controller4.pid"), "321\n").unwrap();
        fs::write(proc_dir.join("321/comm"), "r2o-controller\n").unwrap();
        fs::write(proc_dir.join("321/status"), "VmRSS: 2048 kB\n").unwrap();
        let mut recorder = Recorder::new(diag.clone(), run);
        recorder.proc_dir = proc_dir;
        recorder.tick(Counts::default);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(diag.join("report.json")).unwrap()).unwrap();
        let process = report["samples"][0]["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|process| process["name"] == "r2o-controller")
            .unwrap();
        assert_eq!(process["pid"], 321);
        assert_eq!(process["rss_kib"], 2048);
        recorder.remove_test_dir(root);
    }

    #[cfg(unix)]
    #[test]
    fn diagnostic_restart_between_ticks_discards_the_previous_collection() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let dir =
            std::env::temp_dir().join(format!("r2o-diagnostics-restart-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let marker = dir.join("enabled");
        let enable = || {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&marker)
                .unwrap()
        };
        let old = enable();
        let mut recorder = Recorder::new(dir.clone(), dir.join("run"));
        recorder.tick(Counts::default);
        recorder.record(json!({ "target": "old.example" }));
        assert_eq!(recorder.events.len(), 1);

        fs::remove_file(&marker).unwrap();
        let _new = enable();
        recorder.checked = None;
        recorder.tick(Counts::default);
        assert!(recorder.events.is_empty());
        assert_eq!(recorder.samples.len(), 1);
        assert!(marker.exists());
        let report_path = dir.join("report.json");
        assert!(report_path.is_file());
        recorder.started -= Duration::from_secs(60);
        recorder.checked = None;
        recorder.sampled = None;
        recorder.tick(Counts::default);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(report_path).unwrap()).unwrap();
        assert_eq!(report["memory_history"]["samples"][1][1], 60);
        assert!(report["samples"][1]["mono_ms"].as_u64().unwrap() >= 60_000);
        drop(old);
        fs::remove_file(marker).unwrap();
        recorder.checked = None;
        recorder.tick(Counts::default);
        assert!(!dir.join("report.json").exists());
        recorder.remove_test_dir(dir);
    }

    #[cfg(unix)]
    #[test]
    fn diagnostic_tick_lifecycle() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let root =
            std::env::temp_dir().join(format!("r2o-diagnostics-tick-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = root.join("diagnostics");
        let mut recorder = Recorder::new(dir.clone(), root.join("run"));
        recorder.tick(Counts::default);
        let mut output = format!("disabled_start_dir={}\n", dir.exists() as u8);
        assert!(!dir.exists());

        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("enabled"))
            .unwrap();
        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.tick(Counts::default);
        output.push_str(&format!(
            "first={} report={}\n",
            recorder.samples.len(),
            dir.join("report.json").is_file() as u8
        ));

        recorder.checked = Some(Instant::now() - Duration::from_millis(500));
        recorder.tick(Counts::default);
        output.push_str(&format!("subsecond={}\n", recorder.samples.len()));

        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.sampled = Some(Instant::now() - Duration::from_secs(60));
        recorder.tick(Counts::default);
        output.push_str(&format!("minute={}\n", recorder.samples.len()));

        fs::write(dir.join("report.new"), b"unfinished").unwrap();
        fs::remove_file(dir.join("enabled")).unwrap();
        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.tick(Counts::default);
        output.push_str(&format!(
            "disabled={} report={} pending={}\n",
            (!recorder.enabled) as u8,
            dir.join("report.json").exists() as u8,
            dir.join("report.new").exists() as u8
        ));
        assert!(!recorder.enabled);
        assert!(!dir.join("enabled").exists());
        assert!(!dir.join("report.json").exists());
        assert!(!dir.join("report.new").exists());
        if let Ok(path) = std::env::var("R2O_DIAGNOSTIC_TICK_DIFF_OUTPUT") {
            fs::write(path, output).unwrap();
        }
        recorder.remove_test_dir(root);
    }

    #[cfg(unix)]
    #[test]
    fn diagnostics_id_and_counts_match_d2o() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("r2o-diagnostics-diff-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("enabled"))
            .unwrap();
        let counts = Counts {
            snapshots: 4,
            http_records: 5,
            http_queued: 6,
            http_failures: 2,
            grow_pending: true,
            resource_sequence: 14,
            limit_sequence: 12,
            limiter_mask: 3,
            resources_valid: true,
            ..Counts::default()
        };
        let mut recorder = Recorder::new(dir.clone(), dir.join("run"));
        recorder.tick(|| counts);
        recorder.record(json!({
            "id": 77,
            "family": 4,
            "trigger": 3,
            "elapsed_ms": null,
            "queue_ms": null,
            "probe_units": null,
            "target": "example.com",
            "ip": null,
            "path": "httpsearch",
            "kind": "name",
            "shape": 1,
            "protocol": "http",
            "outcome": "inconclusive",
            "reason": "bad\t\u{1}line\n\0ignored",
            "reason_source": "terminal-code"
        }));
        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.sampled = Some(Instant::now() - Duration::from_secs(60));
        recorder.tick(|| counts);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("report.json")).unwrap()).unwrap();
        let mut event = report["events"][0].clone();
        event.as_object_mut().unwrap().remove("at");
        let sample = &report["samples"][0];
        assert_eq!(report["ring_bytes"], diagnostic_ring_bytes());
        assert_eq!(event["id"], 77);
        assert_eq!(event["reason"], "bad??line\n");
        assert_eq!(event["ip"], "");
        assert_eq!(sample["snapshots"], 4);
        assert_eq!(sample["http_records"], 5);
        assert_eq!(sample["http_queued"], 6);
        assert_eq!(sample["http_failures"], 2);
        assert_eq!(sample["grow_pending"], true);
        assert_eq!(sample["resource_sequence"], 14);
        assert_eq!(sample["limit_sequence"], 12);
        assert_eq!(sample["limiter_mask"], 3);
        assert_eq!(sample["limit_reason"], json!(["cpu", "memory"]));
        assert_eq!(event["reason_source"], "terminal-code");
        assert!(report["http_storage_limits"]["records_bytes"].is_u64());
        if let Ok(path) = std::env::var("R2O_DIAGNOSTICS_DIFF_OUTPUT") {
            fs::write(
                path,
                format!(
                    "ring_bytes={}\nevent_json={}\nevent_id={}\nreason_hex={}\nsnapshots={}\nhttp_records={}\nhttp_queued={}\n",
                    report["ring_bytes"],
                    serde_json::to_string(&event).unwrap(),
                    event["id"],
                    event["reason"]
                        .as_str()
                        .unwrap()
                        .as_bytes()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>(),
                    sample["snapshots"],
                    sample["http_records"],
                    sample["http_queued"]
                ),
            )
            .unwrap();
        }
        recorder.remove_test_dir(dir);
    }

    #[cfg(unix)]
    #[test]
    fn first_process_detail_survives_process_exit() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!("r2o-diag-exit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let diag = root.join("diag");
        let proc_dir = root.join("proc");
        let run = root.join("run");
        fs::create_dir_all(proc_dir.join("123")).unwrap();
        fs::create_dir_all(&run).unwrap();
        fs::create_dir(&diag).unwrap();
        fs::set_permissions(&diag, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(diag.join("enabled"))
            .unwrap();
        fs::write(run.join("r2o-controller.pid"), "123\n").unwrap();
        fs::write(proc_dir.join("123/comm"), "r2o-controller\n").unwrap();
        fs::write(proc_dir.join("123/status"), "VmRSS: 1024 kB\n").unwrap();
        let mut recorder = Recorder::new(diag.clone(), run.clone());
        recorder.proc_dir = proc_dir;
        recorder.tick(Counts::default);
        fs::remove_file(run.join("r2o-controller.pid")).unwrap();
        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.sampled = Some(Instant::now() - Duration::from_secs(60));
        recorder.tick(Counts::default);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(diag.join("report.json")).unwrap()).unwrap();
        let detail = &report["memory_details"][0];
        if let Ok(path) = std::env::var("R2O_DIAG_EXIT_DIFF_OUTPUT") {
            fs::write(
                path,
                format!(
                    "first_pid={}\nlatest_null={}\n",
                    detail["first"]["pid"],
                    detail["latest"].is_null()
                ),
            )
            .unwrap();
        }
        assert_eq!(detail["first"]["pid"], 123);
        assert!(detail["latest"].is_null());
        recorder.remove_test_dir(root);
    }

    #[cfg(unix)]
    #[test]
    fn process_memory_follows_pidfiles_and_restarts_first_detail_on_pid_reuse() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _guard = MEMORY_TEST_LOCK.lock().unwrap();
        let root =
            std::env::temp_dir().join(format!("r2o-diagnostics-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let proc_dir = root.join("proc");
        let run_dir = root.join("run");
        let diag_dir = root.join("state/diagnostics");
        fs::create_dir_all(proc_dir.join("sys/net/netfilter")).unwrap();
        fs::create_dir_all(diag_dir.parent().unwrap()).unwrap();
        fs::set_permissions(
            diag_dir.parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::create_dir(&diag_dir).unwrap();
        fs::set_permissions(&diag_dir, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(diag_dir.join("enabled"))
            .unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        fs::create_dir_all(proc_dir.join("123")).unwrap();
        fs::write(run_dir.join("r2o-controller.pid"), "123\n").unwrap();
        fs::write(proc_dir.join("123/comm"), "r2o-controller\n").unwrap();
        fs::write(
            proc_dir.join("123/status"),
            "VmRSS: 1024 kB\nVmHWM: 2048 kB\nRssAnon: 512 kB\nThreads: 3\n",
        )
        .unwrap();
        fs::write(
            proc_dir.join("123/smaps_rollup"),
            "Rss: 32 kB\nPss: 30 kB\nAnonymous: 24 kB\nPrivate_Dirty: 24 kB\nSwap: 0 kB\n",
        )
        .unwrap();
        fs::create_dir_all(proc_dir.join("124")).unwrap();
        fs::write(proc_dir.join("124/comm"), "r2o-controller\n").unwrap();
        fs::write(proc_dir.join("124/status"), "VmRSS: 9999 kB\n").unwrap();
        fs::create_dir_all(proc_dir.join("125")).unwrap();
        fs::write(proc_dir.join("125/comm"), "r2o-controller\n").unwrap();
        fs::write(proc_dir.join("125/status"), "VmRSS: 8192 kB\n").unwrap();
        fs::write(
            proc_dir.join("meminfo"),
            "MemTotal: 65536 kB\nMemAvailable: 8192 kB\n",
        )
        .unwrap();

        fs::create_dir_all(proc_dir.join("128")).unwrap();
        fs::write(run_dir.join("r2o-datapath.pid"), "128\n").unwrap();
        fs::write(proc_dir.join("128/comm"), "r2o-datapath\n").unwrap();
        fs::write(
            proc_dir.join("128/stat"),
            "128 (r2o-datapath) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21\n",
        )
        .unwrap();
        fs::write(proc_dir.join("128/status"), "VmRSS: 2048 kB\n").unwrap();
        fs::write(
            run_dir.join("datapath-health.4.json"),
            r#"{"pid":128,"start_ticks":987654}"#,
        )
        .unwrap();
        fs::write(
            run_dir.join("datapath-health.6.json"),
            r#"{"pid":128,"start_ticks":987655}"#,
        )
        .unwrap();

        let mut recorder = Recorder::new(diag_dir.clone(), run_dir);
        recorder.proc_dir = proc_dir.clone();
        recorder.tick(Counts::default);
        let read_report = || -> serde_json::Value {
            serde_json::from_slice(&fs::read(diag_dir.join("report.json")).unwrap()).unwrap()
        };
        let first = read_report();
        let families = &first["observation_pipeline"]["families"];
        assert_eq!(families[0]["process_identity_confirmed"], true);
        assert_eq!(families[1]["process_identity_confirmed"], false);
        let total = &first["runtime_evidence"]["process_memory_totals"];
        assert_eq!(total["processes"], 2);
        assert_eq!(total["rss_kib"]["sum"], 3072);
        assert_eq!(total["rss_anon_kib"]["measured"], 1);

        let process = first["samples"][0]["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|process| process["name"] == "r2o-controller")
            .unwrap();
        assert_eq!(process["pid"], 123);
        assert_eq!(process["rss_kib"], 1024);
        assert!(
            !first["samples"][0]["processes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|process| process["pid"] == 124 || process["pid"] == 125)
        );
        assert_eq!(first["samples"][0]["mem_available_kib"], 8192);
        assert_eq!(first["samples"][0]["mem_total_kib"], 65536);
        assert_eq!(
            first["samples"][0]["system_conntrack"],
            serde_json::Value::Null
        );
        assert_eq!(first["memory_details"][0]["first"]["rss_kib"], 1024);
        assert_eq!(
            first["memory_details"][0]["first"]["fd_count"],
            serde_json::Value::Null
        );
        assert_eq!(
            first["memory_details"][0]["first"]["smaps_rollup_status"],
            "ok"
        );
        assert_eq!(
            first["memory_details"][0]["first"]["smaps_rollup"]["rss_kib"],
            32
        );
        assert_eq!(
            first["memory_details"][0]["first"]["smaps_rollup"]["pss_kib"],
            30
        );
        assert!(first["memory_details"][0]["first"]["smaps"].is_null());
        assert_eq!(
            first["memory_details"][0]["first"]["smaps_status"],
            "not-read"
        );
        assert!(!first.to_string().contains("never-export-me"));

        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.sampled = Some(Instant::now() - Duration::from_secs(60));
        fs::write(
            proc_dir.join("123/status"),
            "VmRSS: 4096 kB\nVmHWM: 4096 kB\nVmSize: 8192 kB\nVmData: 4096 kB\nVmStk: 128 kB\nVmSwap: 0 kB\nRssAnon: 3072 kB\nThreads: 1\n",
        )
        .unwrap();
        recorder.tick(Counts::default);
        let second = read_report();
        let detail = &second["memory_details"][0];
        assert_eq!(detail["first"]["rss_kib"], 1024);
        assert_eq!(detail["latest"]["rss_kib"], 4096);
        assert_eq!(detail["latest"]["vm_size_kib"], 8192);
        assert_eq!(detail["latest"]["fd_count"], serde_json::Value::Null);
        assert_eq!(detail["latest"]["smaps_rollup_status"], "ok");
        assert_eq!(detail["latest"]["smaps_rollup"]["rss_kib"], 32);
        assert!(detail["latest"]["smaps"].is_null());

        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.sampled = Some(Instant::now() - Duration::from_secs(60));
        fs::write(
            proc_dir.join("123/stat"),
            "123 (r2o-controller) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 12345 0\n",
        )
        .unwrap();
        fs::create_dir_all(proc_dir.join("123/fd")).unwrap();
        fs::write(proc_dir.join("123/fd/0"), "").unwrap();
        fs::write(proc_dir.join("123/fd/1"), "").unwrap();
        recorder.tick(Counts::default);
        let identified = read_report();
        assert_eq!(identified["memory_details"][0]["first"]["rss_kib"], 4096);
        assert_eq!(
            identified["memory_details"][0]["first"]["start_ticks"],
            12345
        );
        assert_eq!(identified["memory_details"][0]["first"]["fd_count"], 2);

        recorder.checked = Some(Instant::now() - Duration::from_secs(1));
        recorder.sampled = Some(Instant::now() - Duration::from_secs(60));
        fs::write(
            proc_dir.join("123/stat"),
            "123 (r2o-controller) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 222 0\n",
        )
        .unwrap();
        fs::write(
            proc_dir.join("123/status"),
            "VmRSS: 5120 kB\nVmHWM: 5120 kB\nRssAnon: 512 kB\nThreads: 3\nVmSize: 4096 kB\nVmData: 1024 kB\nVmStk: 64 kB\nVmSwap: 0 kB\n",
        )
        .unwrap();
        recorder.tick(Counts::default);
        let reused = read_report();
        assert_eq!(reused["memory_details"][0]["first"]["rss_kib"], 5120);
        assert_eq!(reused["memory_details"][0]["first"]["start_ticks"], 222);
        recorder.remove_test_dir(root);
    }

    #[test]
    fn json_string_escaping_matches_c() {
        // C `write_json_string`/`json_string`: 7 escape, control <0x20 →
        // `\u00xx`, валидный UTF-8 как есть. serde_json даёт те же escape.
        let value = json!("a\"b\\c\n\r\t\u{8}\u{c}\u{1}\u{1f}пример");
        let text = serde_json::to_string(&value).unwrap();
        assert!(text.contains("\\\""), "{text}");
        assert!(text.contains("\\\\"), "{text}");
        assert!(text.contains("\\n"), "{text}");
        assert!(text.contains("\\r"), "{text}");
        assert!(text.contains("\\t"), "{text}");
        assert!(text.contains("\\b"), "{text}");
        assert!(text.contains("\\f"), "{text}");
        assert!(text.contains("\\u0001"), "{text}");
        assert!(text.contains("\\u001f"), "{text}");
        assert!(text.contains("пример"), "{text}");
    }
}

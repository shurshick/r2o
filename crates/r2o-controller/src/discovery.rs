//! Разбор событий и постоянное хранение измеренных результатов TCP-поиска.

pub mod generated_recipe;
pub mod outcomes;
pub mod plan_model;
pub mod recipe_use;

use r2o_core::control::{
    HelloEvent, HttpPortalEvent, HttpResponseEvent, SHAPE_ECH_NO_TS, SHAPE_ECH_TCP, SHAPE_ECH_TS,
    SHAPE_GRANDFATHER, SHAPE_HTTP, SHAPE_LEGACY, SHAPE_MODERN, SHAPE_QUIC, r2o_link_shape_tcp_base,
    r2o_link_shape_tcp_profile,
};
use r2o_core::plan::Plan as RuntimePlan;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU64;

use crate::catalog::{
    Binding, BoxRecord, Catalog, DomainObservation, DomainState, Fingerprint, GroupKey, Plan,
};

use r2o_core::cidr::Cidrs;
use std::time::{Duration, SystemTime};

pub struct R2oCidrCache {
    path: std::path::PathBuf,
    modified: Option<SystemTime>,
    checked: std::time::Instant,
    revision: u64,
    cidrs: Cidrs,
}

impl R2oCidrCache {
    pub fn load(path: std::path::PathBuf) -> Self {
        let modified = std::fs::metadata(&path)
            .ok()
            .and_then(|metadata| metadata.modified().ok());
        let cidrs = r2o_load_ipv4_cidrs(&path);
        Self {
            path,
            modified,
            checked: std::time::Instant::now(),
            revision: 0,
            cidrs,
        }
    }

    /// Список обновляется отдельно от контроллера. Перечитываем его не
    /// чаще раза в 30 секунд, чтобы кнопка в панели применялась без
    /// перезапуска R2O и без лишних обращений к файлу на каждом SYN.
    fn refresh_if_changed(&mut self) {
        if self.checked.elapsed() < Duration::from_secs(30) {
            return;
        }
        self.checked = std::time::Instant::now();
        let modified = match std::fs::metadata(&self.path).and_then(|meta| meta.modified()) {
            Ok(time) => Some(time),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return,
        };
        if modified == self.modified {
            return;
        }
        let cidrs = if modified.is_some() {
            let Ok(text) = std::fs::read_to_string(&self.path) else {
                return; // При ошибке чтения оставляем предыдущий снимок и повторяем позже.
            };
            Cidrs::provider_v4(&text)
        } else {
            Cidrs::default()
        };
        self.modified = modified;
        self.cidrs = cidrs;
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn contains(&mut self, ip: std::net::IpAddr) -> bool {
        self.refresh_if_changed();
        self.cidrs.contains(ip)
    }
}

static R2O_RU_CIDRS: std::sync::OnceLock<std::sync::Mutex<R2oCidrCache>> =
    std::sync::OnceLock::new();

pub fn r2o_load_ipv4_cidrs(path: &std::path::Path) -> Cidrs {
    std::fs::read_to_string(path)
        .map(|text| Cidrs::provider_v4(&text))
        .unwrap_or_default()
}

pub fn r2o_ru_ip(ip: IpAddr) -> bool {
    ip.is_ipv4()
        && R2O_RU_CIDRS.get().is_some_and(|cache| {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cidrs
                .contains(ip)
        })
}

/// Обновляем только в цикле контроллера. Изменение требует сверки каталога
/// и установленных планов, даже если новых результатов Discovery нет.
pub fn refresh_ru(seen: &mut u64) -> bool {
    R2O_RU_CIDRS.get().is_some_and(|cache| {
        let mut cache = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.refresh_if_changed();
        // Один снимок на процесс, но каждый из двух контроллеров сверяет свой каталог.
        let changed = *seen != cache.revision;
        *seen = cache.revision;
        changed
    })
}

// Один неизменяемый снимок на поколение контроллеров IPv4/IPv6.
// Смена пользовательской политики останавливает старые задания до очистки каталога.
static USER_CIDRS: std::sync::OnceLock<r2o_core::cidr::Cidrs> = std::sync::OnceLock::new();

pub fn load_exclusions(catalog: &std::path::Path) -> std::io::Result<()> {
    let list = r2o_core::cidr::Cidrs::load(catalog.parent().unwrap_or(std::path::Path::new(".")))?;
    R2O_RU_CIDRS.get_or_init(|| {
        std::sync::Mutex::new(R2oCidrCache::load(
            catalog.with_file_name("lists/ru-cidr.txt"),
        ))
    });
    if let Err(other) = USER_CIDRS.set(list)
        && USER_CIDRS.get() != Some(&other)
    {
        return Err(std::io::Error::other(
            "Изменились исключения между запусками контроллеров",
        ));
    }
    Ok(())
}

pub fn excluded(ip: IpAddr) -> bool {
    USER_CIDRS
        .get()
        .is_some_and(|list| list.contains(ip) || list.domains.skip_ru && r2o_ru_ip(ip))
}

/// Явное исключение пользователем, без правила «не трогать российские сети».
pub fn explicitly_excluded(ip: IpAddr) -> bool {
    USER_CIDRS.get().is_some_and(|list| list.contains(ip))
}

pub fn explicitly_excluded_host(host: &str) -> bool {
    USER_CIDRS
        .get()
        .is_some_and(|list| list.domains.contains(host))
}

/// Метка кластера CDN видеосерверов из имени `rN---sn-...` / `rrN---sn-...`.
/// Узлы таких кластеров могут находиться в российских сетях, но остаются
/// частью внешнего видеосервиса и требуют обычного обхода DPI.
pub fn cdn_node_cluster(host: &str) -> Option<&str> {
    let label = host.split('.').next()?;
    let (prefix, cluster) = label.split_once("---")?;
    let digits = prefix
        .strip_prefix("rr")
        .or_else(|| prefix.strip_prefix('r'))?;
    (!digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && cluster.starts_with("sn-")
        && cluster.len() > 3
        && cluster
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
    .then_some(cluster)
}

pub fn excluded_host(host: &str) -> bool {
    USER_CIDRS
        .get()
        .is_some_and(|list| list.domains.excludes(host))
}

pub fn excluded_endpoint(value: &str) -> bool {
    r2o_core::cidr::endpoint_ip(value).is_some_and(excluded)
}

pub fn prune_excluded(catalog: &mut Catalog) -> Result<usize, crate::catalog::CatalogError> {
    let Some(list) = USER_CIDRS.get() else {
        return Ok(0);
    };
    let cache = R2O_RU_CIDRS
        .get()
        .filter(|_| list.domains.skip_ru)
        .map(|c| c.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    catalog.remove_excluded_with_ru(list, cache.as_ref().map(|cache| &cache.cidrs))
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DiscoveryTarget {
    pub host: String,
    pub endpoint: String,
    pub family: u8,
    pub shape: u8,
    /// C `t->trigger_tcp_profile`: измеренный профиль TCP-опций (0 — не
    /// измерено, 1 — без метки, 2 — с меткой). Ноль при shape 8–13 означает
    /// «взять профиль из контекстной формы», как раньше.
    pub tcp_profile: u8,
}

/// ECH-форма в любом TCP-контексте: базовая 6 и измеренные 10/13.
pub const fn is_ech_shape(shape: u8) -> bool {
    matches!(shape, SHAPE_ECH_TCP | SHAPE_ECH_NO_TS | SHAPE_ECH_TS)
}

/// Перевести неподтверждённый ECH offer на обычный TLS-путь GREASE.
pub fn regrade_ech_grease(target: &mut DiscoveryTarget) -> bool {
    if !is_ech_shape(target.shape) {
        return false;
    }
    target.shape = SHAPE_MODERN;
    true
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirectClearBindingUpdate {
    pub marked: usize,
    pub removed: usize,
    pub waiting: usize,
    pub delete_runtime: bool,
    /// Битовая маска wire-shape привязок, снятых с runtime (C
    /// `binding_wire_shape`), чтобы DEL_NAME шёл точной формой привязки.
    pub delete_shape_mask: u32,
    pub delete_endpoint_shape_mask: u32,
}

impl DirectClearBindingUpdate {
    /// Wire-shape привязок, которые нужно снять с runtime.
    pub fn delete_shapes(&self) -> impl Iterator<Item = u8> + '_ {
        (0_u8..=31).filter(move |shape| self.delete_shape_mask & (1_u32 << shape) != 0)
    }

    pub fn delete_endpoint_shapes(&self) -> impl Iterator<Item = u8> + '_ {
        (0_u8..=31).filter(move |shape| self.delete_endpoint_shape_mask & (1_u32 << shape) != 0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnPlanCandidate {
    pub box_id: String,
    pub plan_id: String,
    pub text: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnownPlanCandidate {
    pub box_id: String,
    pub text: String,
}

/// Выбирает сохранённый план в области привязки цели по правилам
/// `core/sched.c::bound_plan_here`.
#[inline]
pub fn own_first_bound_plan_id(
    catalog: &Catalog,
    target: &DiscoveryTarget,
    shape: u8,
) -> Option<String> {
    if catalog.boxes.is_empty() {
        return None;
    }
    find_bound_plan(catalog, target, shape)
}

#[inline(never)]
fn find_bound_plan(catalog: &Catalog, target: &DiscoveryTarget, shape: u8) -> Option<String> {
    let target_transport = if target.shape == SHAPE_QUIC { 17 } else { 6 };
    let target_port = target.address_endpoint().map(|endpoint| endpoint.port());
    let target_kind = if target_port.is_some() {
        "addr"
    } else {
        "name"
    };
    let target_tcp_profile = target.tcp_profile();
    let can_select = |binding: &Binding| target_transport != 17 || binding.verified_by != 2;
    // При равном ранге клиентское подтверждение QUIC не вытесняет привязку зонда.
    let rank = |binding: &Binding| {
        (
            binding_budget_rank(binding.budget),
            binding.confirmed,
            can_select(binding),
        )
    };
    let mut exact: Option<&Binding> = None;
    let mut legacy: Option<&Binding> = None;
    for box_record in &catalog.boxes {
        for binding in &box_record.bindings {
            if !binding.enabled
                || binding.recheck_since.is_some_and(|since| since != 0)
                || binding.level > 0 && binding.level < 3
                || binding.kind != target_kind
                || binding.target != target.host
                || (binding.port != 0 && Some(binding.port) != target_port)
                || normalized_transport(binding.transport) != target_transport
                || normalized_family(binding.family) != target.family
                || binding.shape != shape
                || (target_transport == 6 && binding.tcp_profile != target_tcp_profile)
                || !box_record
                    .plans
                    .iter()
                    .any(|plan| plan.id == binding.plan_id)
            {
                continue;
            }
            let winner = if target_port.is_some() && binding.port == 0 {
                &mut legacy
            } else {
                &mut exact
            };
            if winner.is_none_or(|current| rank(binding) > rank(current)) {
                *winner = Some(binding);
            }
        }
    }
    exact
        .filter(|binding| can_select(binding))
        .or_else(|| legacy.filter(|binding| can_select(binding)))
        .map(|binding| binding.plan_id.clone())
}

fn normalized_transport(transport: u8) -> u8 {
    if transport == 0 { 6 } else { transport }
}

fn normalized_family(family: u8) -> u8 {
    if family == 0 { 4 } else { family }
}

fn binding_budget_rank(budget: u8) -> u8 {
    match budget {
        1 => 2, // D2K_CAT_BUDGET_PASSED
        3 => 0, // D2K_CAT_BUDGET_CUT
        _ => 1,
    }
}

struct RankedOwnPlan {
    index: OwnPlanIndex,
    plan_successes: i32,
    lead: bool,
    tier: u8,
    experience: u32,
    compatible_successes: i32,
    confirmed: i64,
}

const _: () = assert!(std::mem::size_of::<RankedOwnPlan>() <= 32);

#[derive(Default)]
struct SavedPlanPrograms<'a> {
    texts: HashSet<&'a str>,
    fixed_splits: HashSet<Vec<u8>>,
}

impl<'a> SavedPlanPrograms<'a> {
    fn insert(&mut self, text: &'a str) -> bool {
        self.texts.insert(text)
            && fixed_split_program(text).is_none_or(|wire| self.fixed_splits.insert(wire))
    }
}

fn fixed_split_program(text: &str) -> Option<Vec<u8>> {
    let mut has_split = false;
    for line in text
        .lines()
        .map(|line| line.trim_matches([' ', '\t', '\r']))
    {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.split([' ', '\t']).next()? {
            "split" => has_split = true,
            "r2o-plan" | "d2k-plan" | "id" | "proto" | "order" => {}
            _ => return None,
        }
    }
    // Reuse the compiler's parsing, validation and encoding. A failed
    // compile or a program with other actions only deduplicates by text.
    has_split
        .then(|| crate::plan_text::compile_text(text).ok())
        .flatten()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnFirstResultAction {
    TryNext,
    Accept,
    StopForChallenge,
    ContinueFullClassifier,
}

pub fn own_first_result_action(
    phase_time_available: bool,
    verified: bool,
    cloudflare_challenge: bool,
) -> OwnFirstResultAction {
    if !phase_time_available {
        OwnFirstResultAction::ContinueFullClassifier
    } else if verified {
        OwnFirstResultAction::Accept
    } else if cloudflare_challenge {
        OwnFirstResultAction::StopForChallenge
    } else {
        OwnFirstResultAction::TryNext
    }
}

const OWN_PLAN_BATCH: usize = 8;
const OWN_PLAN_SEEN_CAP: usize = 256;

/// Select one batch for callers that do not continue on the same snapshot.
pub fn own_first_plans(
    catalog: &Catalog,
    target: &DiscoveryTarget,
    ech_replay: bool,
    bound_plan_id: Option<&str>,
    tried: &[u64],
    seen: &[u64],
) -> Vec<OwnPlanCandidate> {
    let limit = OWN_PLAN_BATCH.min(OWN_PLAN_SEEN_CAP.saturating_sub(seen.len()));
    if limit == 0 {
        return Vec::new();
    }
    let mut ranked = collect_own_plans(catalog, target, ech_replay, bound_plan_id, None);
    ranked.sort_by_key(RankedOwnPlan::rank);
    let mut programs = previously_offered_programs(
        ranked
            .iter()
            .map(|entry| entry.index.get(catalog).1.text.as_str()),
        tried,
        seen,
    );
    ranked
        .into_iter()
        .map(|entry| entry.index.get(catalog))
        .filter(|(_, plan)| programs.insert(&plan.text))
        .take(limit)
        .map(|(box_id, plan)| OwnPlanCandidate {
            box_id: box_id.to_owned(),
            plan_id: plan.id.clone(),
            text: plan.text.clone(),
        })
        .collect()
}

fn collect_own_plans(
    catalog: &Catalog,
    target: &DiscoveryTarget,
    ech_replay: bool,
    bound_plan_id: Option<&str>,
    experience: Option<&outcomes::Ranking>,
) -> Vec<RankedOwnPlan> {
    let target_shape = r2o_link_shape_tcp_base(target.shape);
    if target_shape == SHAPE_ECH_TCP && !ech_replay
        || !matches!(
            target_shape,
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP | SHAPE_QUIC
        )
    {
        return Vec::new();
    }
    // C `own_first_plans`: для QUIC — форма/протокол QUIC и подтверждение
    // только собственным зондом (`verified_by == PROBE`); TCP-профиль и
    // cross-форма к QUIC не применяются.
    let quic = target_shape == SHAPE_QUIC;
    let want = if quic {
        SHAPE_QUIC
    } else if target_shape == SHAPE_LEGACY {
        SHAPE_LEGACY
    } else {
        SHAPE_MODERN
    };
    let cross = if quic {
        None
    } else if want == SHAPE_LEGACY {
        Some(SHAPE_MODERN)
    } else {
        Some(SHAPE_LEGACY)
    };
    let plan_proto = if quic { "quic" } else { "tls" };
    let target_transport = if quic { 17 } else { 6 };
    let target_profile = target.tcp_profile();
    let address_target = std::cell::OnceCell::new();
    let mut ranked = Vec::<RankedOwnPlan>::new();
    let mut ranked_by_text = HashMap::new();
    let mut best_by_plan = HashMap::<&str, (u8, i32, i64)>::new();
    for (box_index, box_record) in catalog.boxes.iter().enumerate() {
        best_by_plan.clear();
        for binding in &box_record.bindings {
            let transport = if binding.transport == 0 {
                6
            } else {
                binding.transport
            };
            let family = if binding.family == 0 {
                4
            } else {
                binding.family
            };
            let binding_shape = r2o_link_shape_tcp_base(binding.shape);
            let shape_matches = if quic {
                binding_shape == SHAPE_QUIC && binding.ech_origin.is_empty()
            } else if ech_replay {
                binding_shape == want && binding.ech_origin.is_empty()
                    || binding_shape == SHAPE_ECH_TCP
            } else {
                (binding_shape == want || Some(binding_shape) == cross)
                    && binding.ech_origin.is_empty()
            };
            if !binding.enabled
                || binding.level < 3
                || binding.recheck_since.is_some()
                || transport != target_transport
                || family != target.family
                || (!quic && !binding_matches_tcp_profile(binding, target_profile))
                || (quic && binding.verified_by != 1)
                || !shape_matches
                || (binding.kind != "name"
                    && !(binding.kind == "addr"
                        && binding.verified_by == 5
                        && *address_target.get_or_init(|| target.address_key().is_some())
                        && binding.target.parse::<IpAddr>().is_ok()))
            {
                continue;
            }
            let tier = u8::from(binding_shape != want);
            let best = best_by_plan.entry(binding.plan_id.as_str()).or_insert((
                tier,
                0,
                binding.confirmed,
            ));
            if tier < best.0 {
                *best = (tier, 0, binding.confirmed);
            }
            if tier == best.0 {
                best.1 = best.1.saturating_add(binding.successes.max(1));
                best.2 = best.2.max(binding.confirmed);
            }
        }
        if best_by_plan.is_empty() {
            continue;
        }
        for (plan_index, plan) in box_record.plans.iter().enumerate() {
            if !plan.enabled || plan.proto != plan_proto || plan.text.len() >= 4096 {
                continue;
            }
            let Some(&(tier, compatible_successes, confirmed)) = best_by_plan.get(plan.id.as_str())
            else {
                continue;
            };
            let candidate = RankedOwnPlan {
                index: OwnPlanIndex::new(box_index, plan_index),
                plan_successes: plan.successes,
                lead: bound_plan_id == Some(plan.id.as_str()),
                tier,
                experience: experience.map_or(0, |ranks| ranks.for_plan(&plan.id, &plan.text)),
                compatible_successes,
                confirmed,
            };
            if let Some(&index) = ranked_by_text.get(plan.text.as_str()) {
                let duplicate = &mut ranked[index];
                if own_rank_before(&candidate, duplicate) {
                    *duplicate = candidate;
                }
            } else {
                ranked_by_text.insert(plan.text.as_str(), ranked.len());
                ranked.push(candidate);
            }
        }
    }
    ranked
}

pub struct OwnFirstPlan<'a> {
    pub box_id: &'a str,
    pub plan: &'a Plan,
    pub key: u64,
}

/// Two 32-bit indexes, leaving zero available as an empty slot. Counts in
/// a catalog bounded by the on-disk size limit fit in either index.
#[derive(Clone, Copy)]
struct OwnPlanIndex(NonZeroU64);

impl OwnPlanIndex {
    fn new(box_index: usize, plan_index: usize) -> Self {
        let box_index = u32::try_from(box_index + 1).expect("catalog box index");
        let plan_index = u32::try_from(plan_index).expect("catalog plan index");
        Self(NonZeroU64::new(u64::from(box_index) << 32 | u64::from(plan_index)).unwrap())
    }

    fn get(self, catalog: &Catalog) -> (&str, &Plan) {
        let index = self.0.get();
        let record = &catalog.boxes[(index >> 32) as usize - 1];
        (&record.id, &record.plans[index as u32 as usize])
    }
}

/// Selection for one search on an immutable snapshot. Each offered batch is
/// consumed in full, including when its network trials stop early.
#[derive(Default)]
pub struct OwnFirstBatches<'a> {
    ready: VecDeque<OwnFirstPlan<'a>>,
    pending: Option<PendingOwnPlans<'a>>,
    pub first_reordered: bool,
}

struct PendingOwnPlans<'a> {
    catalog: &'a Catalog,
    ranked: Vec<Option<OwnPlanIndex>>,
    programs: HashSet<Vec<u8>>,
    aliases: Option<HashMap<u64, Vec<usize>>>,
    previous_keys: [u64; OWN_PLAN_BATCH],
    next: usize,
    limit: usize,
}

impl<'a> OwnFirstBatches<'a> {
    // Bound the state held across network trials. An oversized selection
    // resolves the remaining batches to references without truncating the rank.
    const DEFERRED_BYTES: usize = 128 * 1024;

    pub fn new(
        catalog: &'a Catalog,
        target: &DiscoveryTarget,
        ech_replay: bool,
        bound_plan_id: Option<&str>,
        tried: &[u64],
        seen: &[u64],
    ) -> Self {
        Self::with_experience(
            catalog,
            target,
            ech_replay,
            bound_plan_id,
            tried,
            seen,
            None,
        )
    }

    pub fn with_experience(
        catalog: &'a Catalog,
        target: &DiscoveryTarget,
        ech_replay: bool,
        bound_plan_id: Option<&str>,
        tried: &[u64],
        seen: &[u64],
        experience: Option<&outcomes::Ranking>,
    ) -> Self {
        let limit = OWN_PLAN_SEEN_CAP.saturating_sub(seen.len());
        if limit == 0 {
            return Self::default();
        }
        let mut ranked = collect_own_plans(catalog, target, ech_replay, bound_plan_id, experience);
        let mut programs = HashSet::new();
        if !tried.is_empty() || !seen.is_empty() {
            ranked.retain(|entry| {
                let text = &entry.index.get(catalog).1.text;
                let key = crate::r2o_fallback::tried_key(text);
                if tried.contains(&key) || seen.contains(&key) {
                    programs.extend(fixed_split_program(text));
                    false
                } else {
                    true
                }
            });
        }
        let base_first = experience.filter(|ranks| !ranks.is_empty()).and_then(|_| {
            ranked
                .iter()
                .min_by_key(|entry| entry.base_rank())
                .map(|first| first.index.get(catalog).1.text.as_str())
        });
        ranked.sort_by_key(RankedOwnPlan::rank);
        let first_reordered =
            base_first.is_some_and(|first| ranked[0].index.get(catalog).1.text != first);
        let mut ranked = ranked.into_iter();
        let ready: VecDeque<_> = ranked
            .by_ref()
            .map(|entry| entry.index.get(catalog))
            .filter(|(_, plan)| {
                fixed_split_program(&plan.text).is_none_or(|wire| programs.insert(wire))
            })
            .take(OWN_PLAN_BATCH.min(limit))
            .map(|(box_id, plan)| OwnFirstPlan {
                box_id,
                plan,
                key: crate::r2o_fallback::tried_key(&plan.text),
            })
            .collect();
        let limit = limit - ready.len();
        let mut batches = Self {
            ready,
            pending: None,
            first_reordered,
        };
        if limit > 0 && ranked.len() > 0 {
            let mut remaining = Vec::with_capacity(ranked.len());
            remaining.extend(ranked.map(|entry| Some(entry.index)));
            batches.defer(PendingOwnPlans {
                catalog,
                ranked: remaining,
                programs,
                aliases: None,
                previous_keys: std::array::from_fn(|index| batches.ready[index].key),
                next: 0,
                limit,
            });
        }
        batches
    }

    pub fn next_batch(&mut self) -> Vec<OwnFirstPlan<'a>> {
        if self.ready.is_empty()
            && let Some(mut pending) = self.pending.take()
        {
            pending.take_batch(&mut self.ready);
            self.defer(pending);
        }
        let len = OWN_PLAN_BATCH.min(self.ready.len());
        self.ready.drain(..len).collect()
    }

    fn defer(&mut self, mut pending: PendingOwnPlans<'a>) {
        if pending.limit == 0 {
            return;
        }
        if pending.deferred_bytes() <= Self::DEFERRED_BYTES {
            self.pending = Some(pending);
        } else {
            while pending.limit > 0 {
                pending.take_batch(&mut self.ready);
            }
        }
    }
}

impl<'a> PendingOwnPlans<'a> {
    fn deferred_bytes(&self) -> usize {
        self.ranked.capacity() * std::mem::size_of::<Option<OwnPlanIndex>>()
            + self.programs.capacity() * (std::mem::size_of::<Vec<u8>>() + 8)
            + self.programs.iter().map(Vec::capacity).sum::<usize>()
            + self.aliases.as_ref().map_or(0, |aliases| {
                aliases.capacity() * (std::mem::size_of::<(u64, Vec<usize>)>() + 8)
                    + aliases
                        .values()
                        .map(|indices| indices.capacity() * std::mem::size_of::<usize>())
                        .sum::<usize>()
            })
    }

    fn seed_plan(&mut self, index: usize) {
        if let Some(entry) = self.ranked[index].take() {
            let (_, plan) = entry.get(self.catalog);
            self.programs.extend(fixed_split_program(&plan.text));
        }
    }

    fn index_aliases(&mut self) -> HashMap<u64, Vec<usize>> {
        // tried_key normalizes the header (and can collide). At each batch
        // boundary the old selector seeded all remaining plans with those keys,
        // including aliases below as-yet unoffered plans. Singletons can match
        // the first batch, but cannot match a different plan in the tail.
        let mut positions = HashMap::with_capacity(self.ranked.len());
        let mut aliases: HashMap<u64, Vec<usize>> = HashMap::new();
        for (index, &entry) in self.ranked.iter().enumerate() {
            let (_, plan) = entry.expect("unvisited plan").get(self.catalog);
            let key = crate::r2o_fallback::tried_key(&plan.text);
            if let Some(previous) = positions.insert(key, index) {
                aliases.entry(key).or_default().push(previous);
            }
        }
        for (key, indices) in &mut aliases {
            indices.push(positions.remove(key).expect("ranked alias"));
        }
        for key in self.previous_keys {
            if let Some(index) = positions.remove(&key) {
                self.seed_plan(index);
            }
        }
        aliases
    }

    fn take_batch(&mut self, ready: &mut VecDeque<OwnFirstPlan<'a>>) {
        let mut aliases = self.aliases.take().unwrap_or_else(|| self.index_aliases());
        for key in self.previous_keys {
            if let Some(indices) = aliases.remove(&key) {
                indices.into_iter().for_each(|index| self.seed_plan(index));
            }
        }
        self.aliases = Some(aliases);

        let mut offered = 0;
        let batch_size = OWN_PLAN_BATCH.min(self.limit);
        while offered < batch_size && self.next < self.ranked.len() {
            let entry = self.ranked[self.next]
                .take()
                .map(|entry| entry.get(self.catalog));
            self.next += 1;
            if let Some((box_id, plan)) = entry
                && fixed_split_program(&plan.text).is_none_or(|wire| self.programs.insert(wire))
            {
                let key = crate::r2o_fallback::tried_key(&plan.text);
                ready.push_back(OwnFirstPlan { box_id, plan, key });
                self.previous_keys[offered] = key;
                offered += 1;
            }
        }
        self.limit = if self.next == self.ranked.len() {
            0
        } else {
            self.limit - offered
        };
    }
}

fn previously_offered_programs<'a>(
    texts: impl Iterator<Item = &'a str>,
    tried: &[u64],
    seen: &[u64],
) -> SavedPlanPrograms<'a> {
    let mut programs = SavedPlanPrograms::default();
    if !tried.is_empty() || !seen.is_empty() {
        for text in texts {
            let key = crate::r2o_fallback::tried_key(text);
            if tried.contains(&key) || seen.contains(&key) {
                programs.insert(text);
            }
        }
    }
    programs
}

/// C `binding_for` (`core/sched.c:4931-4946`): первая name-привязка с
/// указанными транспортом/семейством, без фильтров enabled/level/shape.
pub fn r2o_binding_for<'a>(
    catalog: &'a Catalog,
    name: &str,
    transport: u8,
    family: u8,
) -> Option<&'a crate::catalog::Binding> {
    for box_record in &catalog.boxes {
        for binding in &box_record.bindings {
            let binding_transport = if binding.transport == 0 {
                6
            } else {
                binding.transport
            };
            let binding_family = if binding.family == 0 {
                4
            } else {
                binding.family
            };
            if binding_transport == transport
                && binding_family == family
                && binding.kind
                    == if name.parse::<IpAddr>().is_ok() {
                        "addr"
                    } else {
                        "name"
                    }
                && binding.target == name
            {
                return Some(binding);
            }
        }
    }
    None
}

/// C `known_plans` (`core/sched.c`): выбрать планы коробки по отпечатку.
pub fn known_plans(
    catalog: &Catalog,
    target: &DiscoveryTarget,
    observed: &crate::catalog::Fingerprint,
    tried: &[u64],
) -> Vec<KnownPlanCandidate> {
    if observed.signals.is_empty() {
        return Vec::new();
    }
    let proto = if target.shape == SHAPE_QUIC {
        "quic"
    } else {
        "tls"
    };
    let mut ranked = Vec::new();
    for box_record in &catalog.boxes {
        if !box_record.fingerprint.is_compatible_with(observed) {
            continue;
        }
        let same_volume_bucket = observed.signals.iter().any(|signal| {
            matches!(
                signal.kind.as_str(),
                "volume" | "rx-volume" | "rx-volume-wire"
            ) && volume_bucket(signal.volume) > 0
                && box_record.fingerprint.signals.iter().any(|saved| {
                    saved.kind == signal.kind
                        && volume_bucket(saved.volume) == volume_bucket(signal.volume)
                })
        });
        for plan in &box_record.plans {
            if !plan.enabled || plan.proto != proto || plan.text.len() >= 4096 {
                continue;
            }
            ranked.push((
                same_volume_bucket,
                plan.successes,
                box_record.id.as_str(),
                plan.text.as_str(),
            ));
        }
    }
    ranked.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
    let mut programs = previously_offered_programs(ranked.iter().map(|entry| entry.3), tried, &[]);
    ranked
        .into_iter()
        .filter(|entry| programs.insert(entry.3))
        .take(8)
        .map(|(_, _, box_id, text)| KnownPlanCandidate {
            box_id: box_id.to_owned(),
            text: text.to_owned(),
        })
        .collect()
}

fn volume_bucket(volume: i32) -> i32 {
    if volume <= 0 {
        return 0;
    }
    (i32::BITS - volume.leading_zeros()) as i32
}

/// C `fnv1a` (`core/sched.c`): полный 64-битный хеш без замены `r2o-plan`.
fn r2o_box_fnv1a(text: &str) -> u64 {
    text.bytes()
        .fold(1_469_598_103_934_665_603_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(1_099_511_628_211)
        })
}

fn r2o_is_volume_signal(kind: &str) -> bool {
    matches!(kind, "volume" | "rx-volume" | "rx-volume-wire")
}

const UNCLASSIFIED_BOX_ID: &str = "box-без-приметы";

/// C `box_id_for` (`core/sched.c:7648-7729`): имя коробки из отпечатка,
/// `t->box_id`, текста плана и соли конфликта.
pub(crate) fn r2o_box_id_for(
    catalog: &Catalog,
    plan_text: &str,
    observed: Option<&crate::catalog::Fingerprint>,
    preferred_box_id: Option<&str>,
) -> String {
    if let Some(box_id) = preferred_box_id {
        return box_id.to_owned();
    }
    let Some(observed) = observed else {
        return UNCLASSIFIED_BOX_ID.to_owned();
    };
    if observed.signals.is_empty() {
        return UNCLASSIFIED_BOX_ID.to_owned();
    }
    let mut matches = catalog.boxes.iter().filter(|record| {
        record.id != UNCLASSIFIED_BOX_ID && record.fingerprint.is_compatible_with(observed)
    });
    if let Some(only) = matches.next()
        && matches.next().is_none()
    {
        return only.id.clone();
    }

    let mut hash = 1_469_598_103_934_665_603_u64;
    for signal in &observed.signals {
        let evidence = if r2o_is_volume_signal(&signal.kind) {
            format!(
                "{}/{}/{}/{}/b{}",
                signal.kind,
                signal.ttl,
                signal.tos,
                signal.ipid,
                volume_bucket(signal.volume)
            )
        } else {
            format!(
                "{}/{}/{}/{}",
                signal.kind, signal.ttl, signal.tos, signal.ipid
            )
        };
        hash ^= r2o_box_fnv1a(&evidence);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash ^= r2o_box_fnv1a(plan_text);
    let mut box_id = format!("box-{:08x}", (hash & 0xffff_ffff) as u32);
    for salt in 1..64_u64 {
        let Some(clash) = catalog.boxes.iter().find(|record| record.id == box_id) else {
            break;
        };
        if clash.fingerprint.signals.is_empty() || clash.fingerprint.is_compatible_with(observed) {
            break;
        }
        hash = (hash ^ salt).wrapping_mul(1_099_511_628_211);
        box_id = format!("box-{:08x}", (hash & 0xffff_ffff) as u32);
    }
    box_id
}

impl RankedOwnPlan {
    fn base_rank(&self) -> impl Ord + use<> {
        use std::cmp::Reverse;
        (
            Reverse(self.lead),
            self.tier,
            Reverse(self.compatible_successes),
            Reverse(self.plan_successes),
            Reverse(self.confirmed),
        )
    }

    fn rank(&self) -> impl Ord + use<> {
        use std::cmp::Reverse;
        let repeated = if self.experience >= outcomes::REPEATED_EVIDENCE_RANK {
            self.experience
        } else {
            0
        };
        (
            Reverse(self.lead),
            self.tier,
            Reverse(repeated),
            self.base_rank(),
            Reverse(self.experience),
        )
    }
}

fn own_rank_before(left: &RankedOwnPlan, right: &RankedOwnPlan) -> bool {
    left.rank() < right.rank()
}

/// C `EPHEMERAL_FROM` (`core/sched.c:1778`): с этого порта начинается
/// клиентский (эфемерный) диапазон.
pub const EPHEMERAL_FROM: u16 = 32_768;

/// C `server_is_low` (`core/sched.c:1798-1805`): сервер — тот конец, чей
/// порт не эфемерный; если оба одинаковы по «эфемерности» — меньший порт.
pub const fn server_is_low(low_port: u16, high_port: u16) -> bool {
    let low_ephemeral = low_port >= EPHEMERAL_FROM;
    let high_ephemeral = high_port >= EPHEMERAL_FROM;
    if low_ephemeral != high_ephemeral {
        return high_ephemeral;
    }
    low_port <= high_port
}

/// C `client_ip_of` (`core/sched.c:1807-1811`): IP клиента — противоположный
/// серверу конец, младшие 4 байта для IPv4, все 16 для IPv6.
pub fn client_ip_of(
    family: u8,
    low_ip: [u8; 16],
    high_ip: [u8; 16],
    low_port: u16,
    high_port: u16,
) -> [u8; 16] {
    let mut client = if server_is_low(low_port, high_port) {
        high_ip
    } else {
        low_ip
    };
    if family != 6 {
        client[4..].fill(0);
    }
    client
}

/// C `server_of` (`core/sched.c:1813-1822`): адрес и порт серверного конца.
pub fn server_of(
    family: u8,
    low_ip: [u8; 16],
    low_port: u16,
    high_ip: [u8; 16],
    high_port: u16,
) -> Option<(IpAddr, u16)> {
    let (address, port) = if server_is_low(low_port, high_port) {
        (low_ip, low_port)
    } else {
        (high_ip, high_port)
    };
    ip_from_flow_key(family, address).map(|ip| (ip, port))
}

fn ip_from_flow_key(family: u8, address: [u8; 16]) -> Option<IpAddr> {
    match family {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            address[0], address[1], address[2], address[3],
        ))),
        6 => Some(IpAddr::V6(Ipv6Addr::from(address))),
        _ => None,
    }
}

/// Резолв имени для цели, у которой `server_of` дал unspecified-адрес
/// (`0.0.0.0`/`::`). C-планировщик получает адрес из события, но классификатор
/// `detect/classify.c` резолвит host через `getaddrinfo`; R2O классификатор
/// работает по endpoint, поэтому адрес обязан быть разрешён до проб.
/// Резолвер внедряется, чтобы unit-тесты не зависели от DNS.
pub fn resolve_unspecified_endpoint_with<F>(
    target: &DiscoveryTarget,
    mut resolve: F,
) -> Result<DiscoveryTarget, String>
where
    F: FnMut(&str, u16, u8) -> Result<Vec<IpAddr>, String>,
{
    let cdn_node = cdn_node_cluster(&target.host).is_some();
    if excluded_host(&target.host) || excluded_endpoint(&target.host) {
        return Err("Цель исключена из Discovery".into());
    }
    let Ok(address) = target.endpoint.parse::<std::net::SocketAddr>() else {
        // Цель без разбираемого endpoint — не наша забота: её отвергнет
        // классификатор с собственной причиной.
        return Ok(target.clone());
    };
    if excluded(address.ip()) && !cdn_node {
        return Err("Адрес исключён из Discovery".into());
    }
    if !address.ip().is_unspecified() {
        return Ok(target.clone());
    }
    if !matches!(target.family, 4 | 6) || address.is_ipv4() != (target.family == 4) {
        return Ok(target.clone());
    }
    let addresses = resolve(&target.host, address.port(), target.family)?;
    let Some(resolved) = addresses.into_iter().find(|ip| {
        ip.is_ipv4() == (target.family == 4) && !ip.is_unspecified() && (!excluded(*ip) || cdn_node)
    }) else {
        return Err(format!(
            "dial tcp: {}: нет IPv{} адреса",
            target.host, target.family
        ));
    };
    let mut target = target.clone();
    target.endpoint = match resolved {
        IpAddr::V4(ip) => format!("{ip}:{}", address.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", address.port()),
    };
    Ok(target)
}

/// Production-резолвер: host → адреса нужного семейства через системный
/// `getaddrinfo`. Ошибка формулируется как C `dial tcp: ...`.
pub fn resolve_unspecified_endpoint(target: &DiscoveryTarget) -> Result<DiscoveryTarget, String> {
    resolve_unspecified_endpoint_with(target, |host, port, _| {
        use std::net::ToSocketAddrs;
        let addresses = (host, port)
            .to_socket_addrs()
            .map_err(|error| format!("dial tcp: {error}"))?;
        Ok(addresses.map(|address| address.ip()).collect())
    })
}

impl DiscoveryTarget {
    /// Адресный ключ существует только для канонического IP того же сервера.
    /// Строка IP — внутренний идентификатор задачи, а не TLS SNI.
    pub fn address_key(&self) -> Option<IpAddr> {
        let address = self.host.parse::<IpAddr>().ok()?;
        let endpoint = self.endpoint.parse::<std::net::SocketAddr>().ok()?;
        (self.host == address.to_string()
            && !address.is_unspecified()
            && endpoint.ip() == address
            && endpoint.port() != 0
            && matches!(self.family, 4 | 6)
            && address.is_ipv4() == (self.family == 4))
            .then_some(address)
    }

    /// Тип постоянной привязки: отсутствие SNI не превращается в имя домена.
    pub fn binding_kind(&self) -> &'static str {
        if self.address_key().is_some() {
            "addr"
        } else {
            "name"
        }
    }

    pub fn address_endpoint(&self) -> Option<std::net::SocketAddr> {
        self.address_key()?;
        self.endpoint.parse().ok()
    }

    fn matches_binding_port(&self, binding: &Binding) -> bool {
        binding.port == 0
            || self
                .address_endpoint()
                .is_some_and(|endpoint| endpoint.port() == binding.port)
    }

    /// Временный TCP-опыт по IP ограничен ещё и серверным портом.
    /// Ключ передаётся только по control socket и никогда не идёт в SNI.
    pub fn probe_key(&self) -> String {
        if self.address_key().is_some() {
            self.endpoint
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .to_string()
        } else {
            self.host.clone()
        }
    }

    /// TCP-профиль цели: измеренный `trigger_tcp_profile`, иначе контекст
    /// формы 8–13, иначе UNKNOWN (0), как C.
    pub const fn tcp_profile(&self) -> u8 {
        if self.tcp_profile != 0 {
            self.tcp_profile
        } else {
            r2o_core::control::r2o_link_shape_tcp_profile(self.shape)
        }
    }

    pub fn is_excluded(&self) -> bool {
        if explicitly_excluded_host(&self.host)
            || r2o_core::cidr::endpoint_ip(&self.endpoint).is_some_and(explicitly_excluded)
            || r2o_core::cidr::endpoint_ip(&self.host).is_some_and(explicitly_excluded)
        {
            return true;
        }
        if cdn_node_cluster(&self.host).is_some() {
            return false;
        }
        excluded_host(&self.host)
            || excluded_endpoint(&self.endpoint)
            || excluded_endpoint(&self.host)
    }

    /// Кэш SYN должен помнить и исключённые имена, чтобы для того же
    /// адреса не использовать предыдущий сайт на общем CDN.
    pub fn syn_hint(event: &HelloEvent) -> Option<Self> {
        Self::from_hello(event, event.shape?, false)
    }

    pub fn from_event(event: &HelloEvent) -> Option<Self> {
        Self::syn_hint(event).filter(|target| !target.is_excluded())
    }

    /// В v22 HELLO подтверждает наблюдение, а форма передаётся в SUSPECT.
    pub fn from_legacy_suspect(event: &HelloEvent, shape: u8) -> Option<Self> {
        Self::from_hello(event, r2o_link_shape_tcp_base(shape), true)
            .filter(|target| !target.is_excluded())
    }

    fn from_hello(event: &HelloEvent, shape: u8, legacy: bool) -> Option<Self> {
        if event.key[37] != 6 {
            return None;
        }
        if !matches!(
            shape,
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP | SHAPE_ECH_NO_TS | SHAPE_ECH_TS
        ) {
            return None;
        }
        let family = event.key[0];
        let low_port = u16::from_be_bytes([event.key[33], event.key[34]]);
        let high_port = u16::from_be_bytes([event.key[35], event.key[36]]);
        let low_ip: [u8; 16] = event.key[1..17].try_into().ok()?;
        let high_ip: [u8; 16] = event.key[17..33].try_into().ok()?;
        // Старые события без направления используют эвристику портов D2K.
        let (address, port) = match event.tcp_client_is_low {
            Some(true) => (ip_from_flow_key(family, high_ip)?, high_port),
            Some(false) => (ip_from_flow_key(family, low_ip)?, low_port),
            None => server_of(family, low_ip, low_port, high_ip, high_port)?,
        };
        let host = match event.host.as_deref().filter(|host| !host.is_empty()) {
            Some(host) => {
                let host = std::str::from_utf8(host).ok()?;
                let host = crate::domain::normalize(host).ok()?;
                crate::domain::registrable_domain(&host)?;
                host
            }
            None if !address.is_unspecified()
                && port != 0
                && (legacy || event.r2o_wire_len.is_some())
                && matches!(r2o_link_shape_tcp_base(shape), SHAPE_MODERN | SHAPE_LEGACY) =>
            {
                address.to_string()
            }
            None => return None,
        };
        let endpoint = match address {
            IpAddr::V4(address) => format!("{address}:{port}"),
            IpAddr::V6(address) => format!("[{address}]:{port}"),
        };
        Some(Self {
            host,
            endpoint,
            family,
            shape,
            tcp_profile: r2o_core::control::tcp_profile_from_has_timestamp(event.tcp_has_timestamp),
        })
    }

    /// Преобразовать полный снимок TCP в цель того же классификатора.
    pub fn from_client_shape(event: &r2o_core::control::ClientShapeEvent) -> Option<Self> {
        Self::from_event(&HelloEvent {
            key: event.key,
            host: Some(event.host.clone()),
            shape: Some(event.shape),
            r2o_wire_len: Some(event.client_hello.len()),
            quic_snapshot: None,
            tcp_has_timestamp: event.tcp_has_timestamp,
            tcp_client_is_low: event.tcp_client_is_low,
        })
    }

    /// Выбрать цель пассивного наблюдения портала HTTP на порту 80.
    pub fn from_http_portal(event: &HttpPortalEvent) -> Option<Self> {
        if event.answered || event.key[37] != 6 || !matches!(event.key[0], 4 | 6) {
            return None;
        }
        let host = String::from_utf8(event.host.clone()).ok()?;
        let host = crate::domain::normalize(&host).ok()?;
        crate::domain::registrable_domain(&host)?;

        let low_port = u16::from_be_bytes([event.key[33], event.key[34]]);
        let high_port = u16::from_be_bytes([event.key[35], event.key[36]]);
        let (address, port) = match (low_port, high_port) {
            (80, 80) => return None,
            (80, _) => (&event.key[1..17], 80),
            (_, 80) => (&event.key[17..33], 80),
            _ => return None,
        };
        let endpoint = match event.key[0] {
            4 => format!(
                "{}:{port}",
                Ipv4Addr::new(address[0], address[1], address[2], address[3])
            ),
            6 => {
                let address: [u8; 16] = address.try_into().ok()?;
                format!("[{}]:{port}", Ipv6Addr::from(address))
            }
            _ => return None,
        };
        if excluded_host(&host) || excluded_endpoint(&endpoint) {
            return None;
        }
        Some(Self {
            host,
            endpoint,
            family: event.key[0],
            shape: SHAPE_HTTP,
            tcp_profile: 0,
        })
    }

    /// Выбрать поток HTTP-ответа, путь которого можно повторить при поиске.
    pub fn from_http_response(event: &HttpResponseEvent) -> Option<Self> {
        if !matches!(
            event.code,
            3 | 4
                | r2o_core::control::HTTP_RESET_BEFORE_RESPONSE
                | r2o_core::control::HTTP_RETRY_BEFORE_RESPONSE
        ) || event.key[37] != 6
            || !matches!(event.key[0], 4 | 6)
            || event.trial_id.iter().any(|byte| *byte != 0)
            || event.code != 3 && !crate::http_search::repeatable_path(&event.path)
        {
            return None;
        }
        let host = String::from_utf8(event.host.clone()).ok()?;
        let host = crate::domain::normalize(&host).ok()?;
        crate::domain::registrable_domain(&host)?;

        let low_port = u16::from_be_bytes([event.key[33], event.key[34]]);
        let high_port = u16::from_be_bytes([event.key[35], event.key[36]]);
        if low_port == 80 || high_port != 80 {
            return None;
        }
        let address = &event.key[17..33];
        let endpoint = match event.key[0] {
            4 => format!(
                "{}:80",
                Ipv4Addr::new(address[0], address[1], address[2], address[3])
            ),
            6 => {
                let address: [u8; 16] = address.try_into().ok()?;
                format!("[{}]:80", Ipv6Addr::from(address))
            }
            _ => return None,
        };
        if excluded_host(&host) || excluded_endpoint(&endpoint) {
            return None;
        }
        Some(Self {
            host,
            endpoint,
            family: event.key[0],
            shape: SHAPE_HTTP,
            tcp_profile: 0,
        })
    }
}

pub const R2O_ECH_WITNESS_LIMIT: usize = 32;

/// Собрать ограниченный список HTTPS-владельцев, способных подтвердить ECH.
pub fn r2o_ech_witness_candidates(
    catalog: &Catalog,
    target: &DiscoveryTarget,
    recent_names: &[(String, bool)],
) -> Vec<String> {
    if !is_ech_shape(target.shape) {
        return Vec::new();
    }

    let mut candidates = Vec::with_capacity(R2O_ECH_WITNESS_LIMIT);
    let mut add = |name: &str| {
        if !name.is_empty()
            && name != target.host
            && candidates.len() < R2O_ECH_WITNESS_LIMIT
            && !candidates.iter().any(|candidate| candidate == name)
        {
            candidates.push(name.to_owned());
        }
    };

    for family_pass in [target.family, if target.family == 4 { 6 } else { 4 }] {
        for binding in catalog.boxes.iter().flat_map(|record| &record.bindings) {
            if binding.enabled
                && binding.level >= 3
                && binding.transport == 6
                && binding.family == family_pass
                && binding.target == target.host
                && !binding.ech_origin.is_empty()
            {
                add(&binding.ech_origin);
            }
        }
    }

    for binding in catalog.boxes.iter().flat_map(|record| &record.bindings) {
        if binding.enabled && binding.level >= 3 && !binding.ech_origin.is_empty() {
            add(&binding.ech_origin);
        }
    }

    for (name, same_address) in recent_names {
        if *same_address {
            add(name);
        }
    }

    let mut confirmed_names: Vec<_> = catalog
        .boxes
        .iter()
        .flat_map(|record| &record.bindings)
        .filter(|binding| {
            binding.enabled
                && binding.level >= 3
                && binding.kind == "name"
                && !binding.target.is_empty()
                && binding.ech_origin.is_empty()
        })
        .map(|binding| (binding.confirmed, binding.target.as_str()))
        .collect();
    confirmed_names.sort_by(|left, right| right.0.cmp(&left.0));
    for (_, name) in confirmed_names {
        add(name);
    }

    for (name, same_address) in recent_names {
        if !same_address {
            add(name);
        }
    }

    candidates
}

pub fn r2o_ech_witness_challenge_order(
    candidates: &[String],
    challenged: &[String],
) -> Vec<String> {
    candidates
        .iter()
        .filter(|candidate| {
            !challenged
                .iter()
                .any(|name| name.as_str() == candidate.as_str())
        })
        .chain(candidates.iter().filter(|candidate| {
            challenged
                .iter()
                .any(|name| name.as_str() == candidate.as_str())
        }))
        .cloned()
        .collect()
}

/// Проверить, что live-ответ относится к действующему сохранённому HTTP-плану.
pub fn matches_confirmed_http_catalog_owner(
    catalog: &Catalog,
    event: &HttpResponseEvent,
    acknowledged_binding: r2o_core::control::BindingContext,
) -> bool {
    let zero = [0; 16];
    if !matches!(event.code, 1 | 2)
        || event.key[37] != 6
        || u16::from_be_bytes([event.key[35], event.key[36]]) != 80
        || event.trial_id != zero
        || event.execution_id == 0
        || event.request_ms == 0
        || event.request_no == 0
        || !event.binding.is_known()
        || event.binding.temporary
        || event.binding.kind != 1
        || event.binding.family != event.key[0]
        || event.binding.shape != SHAPE_HTTP
        || event.binding != acknowledged_binding
        || !matches!(event.key[0], 4 | 6)
    {
        return false;
    }
    let Ok(host) = std::str::from_utf8(&event.host) else {
        return false;
    };
    let Some(host) = crate::domain::normalize(host).ok() else {
        return false;
    };
    let plan_id: String = event
        .plan_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if plan_id.bytes().all(|byte| byte == b'0') {
        return false;
    }

    catalog.boxes.iter().any(|box_record| {
        box_record
            .plans
            .iter()
            .any(|plan| plan.enabled && plan.id.eq_ignore_ascii_case(&plan_id))
            && box_record.bindings.iter().any(|binding| {
                binding.enabled
                    && binding.recheck_since.is_none()
                    && binding.level >= 3
                    && binding.kind == "name"
                    && crate::domain::normalize(&binding.target).is_ok_and(|target| target == host)
                    && binding.plan_id.eq_ignore_ascii_case(&plan_id)
                    && binding.transport == 6
                    && binding.family == event.key[0]
                    && binding.shape == SHAPE_HTTP
            })
    })
}

/// Отозвать HTTP-привязку только при совпадении сохранённого плана и живого события.
pub fn revoke_http_response_binding(
    catalog: &mut Catalog,
    event: &HttpResponseEvent,
    target: &DiscoveryTarget,
    now: i64,
) -> bool {
    let zero = [0; 16];
    if now < 0
        || event.code != 3
        || event.key[37] != 6
        || event.key[0] != target.family
        || target.shape != SHAPE_HTTP
        || !crate::http_search::repeatable_path(&event.path)
        || event.trial_id != zero
        || event.execution_id == 0
        || event.request_ms == 0
        || event.request_no == 0
        || !event.binding.is_known()
        || event.binding.temporary
        || event.binding.kind != 1
        || event.binding.family != target.family
        || event.binding.shape != SHAPE_HTTP
    {
        return false;
    }
    let Ok(host) = std::str::from_utf8(&event.host) else {
        return false;
    };
    if crate::domain::normalize(host).ok().as_deref() != Some(target.host.as_str()) {
        return false;
    }
    let Ok(endpoint) = target.endpoint.parse::<std::net::SocketAddr>() else {
        return false;
    };
    if endpoint.port() != 80 || endpoint.is_ipv4() != (target.family == 4) {
        return false;
    }
    let high_port = u16::from_be_bytes([event.key[35], event.key[36]]);
    if high_port != 80 {
        return false;
    }
    let server_matches = match endpoint.ip() {
        std::net::IpAddr::V4(ip) => event.key[17..21] == ip.octets()[..],
        std::net::IpAddr::V6(ip) => event.key[17..33] == ip.octets()[..],
    };
    if !server_matches {
        return false;
    }
    let plan_id: String = event
        .plan_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if plan_id.bytes().all(|byte| byte == b'0') {
        return false;
    }
    let mut revoked = false;
    for box_record in &mut catalog.boxes {
        if !box_record
            .plans
            .iter()
            .any(|plan| plan.enabled && plan.id.eq_ignore_ascii_case(&plan_id))
        {
            continue;
        }
        for binding in &mut box_record.bindings {
            if binding.enabled
                && binding.kind == "name"
                && binding.target == target.host
                && binding.plan_id.eq_ignore_ascii_case(&plan_id)
                && binding.transport == 6
                && binding.family == target.family
                && binding.shape == SHAPE_HTTP
                && binding.verified_by == 1
                && binding.input == 2
            {
                binding.enabled = false;
                binding.recheck_since = Some(now);
                revoked = true;
            }
        }
    }
    revoked
}

/// Отозвать текущую HTTP-привязку только для точного сохранённого plan ID.
pub fn revoke_http_search_binding(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    plan_id: [u8; 16],
    now: i64,
) -> bool {
    if now < 0 || target.shape != SHAPE_HTTP || !matches!(target.family, 4 | 6) {
        return false;
    }
    let Ok(host) = crate::domain::normalize(&target.host) else {
        return false;
    };
    if host != target.host || plan_id.iter().all(|byte| *byte == 0) {
        return false;
    }
    let plan_id: String = plan_id.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut revoked = false;
    for box_record in &mut catalog.boxes {
        let owns_plan = box_record.plans.iter().any(|plan| {
            plan.enabled
                && plan.proto.eq_ignore_ascii_case("http")
                && plan.id.eq_ignore_ascii_case(&plan_id)
        });
        if !owns_plan {
            continue;
        }
        let previous_len = box_record.bindings.len();
        box_record.bindings.retain(|binding| {
            let owned = binding.enabled
                && binding.recheck_since.is_none()
                && binding.kind == "name"
                && binding.target == host
                && binding.plan_id.eq_ignore_ascii_case(&plan_id)
                // Предварительная HTTP-привязка уровня 2 тоже принадлежит
                // этому поиску и должна отзываться.
                && binding.level >= 2
                && binding.transport == 6
                && binding.family == target.family
                && binding.shape == SHAPE_HTTP
                && binding.verified_by == 1
                && binding.input == 2;
            if owned {
                revoked = true;
            }
            !owned
        });
        if box_record.bindings.len() != previous_len {
            box_record.updated = box_record.updated.max(now.max(1));
        }
    }
    revoked
}

/// Проверить, покрывает ли пригодная точная привязка это имя и форму TLS.
pub fn has_usable_binding(catalog: &Catalog, target: &DiscoveryTarget) -> bool {
    has_usable_binding_with_input(catalog, target, None)
}

/// Проверить, покрывает ли цель привязка, измеренная только профилем.
pub fn has_usable_profile_binding(catalog: &Catalog, target: &DiscoveryTarget) -> bool {
    has_usable_binding_with_input(catalog, target, Some(2))
}

/// Проверить, покрывает ли активная подтверждённая привязка видимую форму потока.
/// Мягкие привязки и привязки на повторной проверке не подавляют новое наблюдение.
pub fn has_covering_binding(catalog: &Catalog, target: &DiscoveryTarget) -> bool {
    has_covering_binding_for_shape(catalog, target, target.shape, target.tcp_profile())
}

/// C `binding_covering` (`sched.c:8192-8218`): форма и TCP-профиль берутся
/// из самого SUSPECT-события. Каталог R2O может хранить TCP-профиль
/// в отдельном поле или внутри контекстной формы 8–13.
pub fn has_covering_binding_for_shape(
    catalog: &Catalog,
    target: &DiscoveryTarget,
    shape: u8,
    tcp_profile: u8,
) -> bool {
    let shape = r2o_link_shape_tcp_base(shape);
    catalog.boxes.iter().any(|box_record| {
        box_record.bindings.iter().any(|binding| {
            let family = if binding.family == 0 {
                4
            } else {
                binding.family
            };
            let transport = if binding.transport == 0 {
                6
            } else {
                binding.transport
            };
            let binding_shape = r2o_link_shape_tcp_base(binding.shape);
            binding.enabled
                && binding.level >= 3
                && binding.recheck_since.is_none()
                && binding.kind == target.binding_kind()
                && binding.target == target.host
                && target.matches_binding_port(binding)
                && family == target.family
                && transport == 6
                && binding_matches_tcp_profile(binding, tcp_profile)
                && (binding_shape == 0
                    || binding_shape == shape
                    || binding_shape == SHAPE_MODERN && shape == SHAPE_ECH_TCP)
        })
    })
}

/// Проверить профиль привязки независимо от способа его хранения.
pub fn binding_matches_tcp_profile(binding: &Binding, tcp_profile: u8) -> bool {
    match r2o_link_shape_tcp_profile(binding.shape) {
        0 => binding.tcp_profile == tcp_profile,
        profile => {
            profile == tcp_profile
                && (binding.tcp_profile == 0 || binding.tcp_profile == tcp_profile)
        }
    }
}

/// C `own_exact_confirmed` (`sched.c:6278-6293`): точное имя, транспорт и
/// семейство; для TCP — `!shape || tcp_context(shape, tcp_profile)==key.shape`.
pub fn has_confirmed_exact_binding(catalog: &Catalog, observation: &DomainObservation) -> bool {
    catalog.boxes.iter().any(|box_record| {
        box_record.bindings.iter().any(|binding| {
            let transport = normalized_transport(binding.transport);
            let family = normalized_family(binding.family);
            let shape_matches = if transport == 6 {
                binding.shape == 0
                    || r2o_core::control::r2o_link_shape_tcp_context(
                        binding.shape,
                        binding.tcp_profile,
                    ) == observation.key.shape
            } else {
                binding.shape == observation.key.shape
            };
            binding.enabled
                && binding.level >= 3
                && binding.recheck_since.is_none()
                && binding.kind == "name"
                && binding.target == observation.name
                && transport == observation.key.transport
                && family == observation.key.family
                && shape_matches
        })
    })
}

fn has_usable_binding_with_input(
    catalog: &Catalog,
    target: &DiscoveryTarget,
    input: Option<u8>,
) -> bool {
    let shape = r2o_link_shape_tcp_base(target.shape);
    let tcp_profile = target.tcp_profile();
    catalog.boxes.iter().any(|box_record| {
        box_record.bindings.iter().any(|binding| {
            // Старую профильную привязку можно перемерить по снимку,
            // если при её сохранении TCP-профиль ещё не записывался.
            let legacy_remeasure = input == Some(2) && binding_matches_tcp_profile(binding, 0);
            if !binding.enabled
                || matches!(binding.level, 1 | 2)
                || binding.recheck_since.is_some()
                || binding.kind != target.binding_kind()
                || binding.target != target.host
                || !target.matches_binding_port(binding)
                || !(binding.family == target.family || binding.family == 0 && target.family == 4)
                || !(binding.transport == 6 || binding.transport == 0)
                || !(binding.shape == 0
                    || r2o_link_shape_tcp_base(binding.shape) == shape
                        && (binding_matches_tcp_profile(binding, tcp_profile) || legacy_remeasure))
                || input.is_some_and(|expected| binding.input != expected)
            {
                return false;
            }
            box_record
                .plans
                .iter()
                .find(|plan| plan.id == binding.plan_id && plan.enabled)
                .is_some_and(|saved| {
                    crate::plan_text::compile_plan(&saved.text)
                        .ok()
                        .is_some_and(|compiled| {
                            let plan = compiled.plan();
                            usable_runtime_plan(plan, target.shape)
                                && r2o_datapath::engine::validate_runtime_plan(plan).is_ok()
                        })
                })
        })
    })
}

/// C `clear_binding_matches` (`core/sched.c:5253-5260`): привязка относится к
/// прямому проходу этой цели. Ноль в транспорте/семействе — старое значение
/// по умолчанию; форма сравнивается через `d2k_cat_shape_fits` (ноль с любой
/// стороны — «не измерено»); MODERN не покрывает ECH в этой проверке.
pub(crate) fn r2o_clear_binding_matches(
    kind: &str,
    binding_target: &str,
    binding_transport: u8,
    binding_family: u8,
    binding_tcp_profile: u8,
    binding_shape: u8,
    target_host: &str,
    transport: u8,
    family: u8,
    target_tcp_profile: u8,
    measured_shape: u8,
) -> bool {
    let tr = if binding_transport == 0 {
        6
    } else {
        binding_transport
    };
    kind == if target_host.parse::<IpAddr>().is_ok() {
        "addr"
    } else {
        "name"
    } && binding_target == target_host
        && tr == transport
        && (if binding_family == 0 {
            4
        } else {
            binding_family
        }) == family
        && (tr != 6 || binding_tcp_profile == target_tcp_profile)
        && (binding_shape == 0 || measured_shape == 0 || binding_shape == measured_shape)
}

/// C `binding_wire_shape` (`core/sched.c:3849-3854`): форма привязки для
/// провода. Ноль — GRANDFATHER; TCP добавляет TCP-профиль контекстом 8–13.
pub fn r2o_binding_wire_shape(
    binding_shape: u8,
    binding_transport: u8,
    binding_tcp_profile: u8,
) -> u8 {
    let shape = if binding_shape == 0 {
        SHAPE_GRANDFATHER
    } else {
        binding_shape
    };
    let transport = if binding_transport == 0 {
        6
    } else {
        binding_transport
    };
    if transport == 6 {
        r2o_core::control::r2o_link_shape_tcp_context(shape, binding_tcp_profile)
    } else {
        shape
    }
}

/// Сохранить прямой проход для точной TLS-привязки, не затрагивая другие формы.
pub fn update_direct_clear_bindings(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    now: i64,
    monotonic_now: std::time::Instant,
) -> DirectClearBindingUpdate {
    const RECHECK_GAP: std::time::Duration = std::time::Duration::from_secs(60);

    let mut update = DirectClearBindingUpdate::default();
    if now < 0
        || !matches!(target.family, 4 | 6)
        || !matches!(
            target.shape,
            SHAPE_MODERN
                | SHAPE_LEGACY
                | SHAPE_ECH_TCP
                | SHAPE_ECH_NO_TS
                | SHAPE_ECH_TS
                | SHAPE_QUIC
        )
    {
        return update;
    }
    let target_transport = if target.shape == SHAPE_QUIC { 17 } else { 6 };

    for box_record in &mut catalog.boxes {
        let mut changed = false;
        let mut index = 0;
        while index < box_record.bindings.len() {
            let binding = &mut box_record.bindings[index];
            // MODERN-привязка покрывает ECH/TLS 1.3 только в
            // has_covering_binding; clear_binding_matches сравнивает форму
            // строго, как C.
            let matches_target = r2o_clear_binding_matches(
                &binding.kind,
                &binding.target,
                binding.transport,
                binding.family,
                binding.tcp_profile,
                binding.shape,
                &target.host,
                target_transport,
                target.family,
                target.tcp_profile(),
                target.shape,
            );
            if !matches_target || !target.matches_binding_port(binding) {
                index += 1;
                continue;
            }

            if binding.recheck_since.is_some() {
                let independent = binding.recheck_mono.is_none_or(|started| {
                    monotonic_now.saturating_duration_since(started) >= RECHECK_GAP
                });
                if independent {
                    box_record.bindings.remove(index);
                    update.removed += 1;
                    changed = true;
                    continue;
                }
                update.waiting += 1;
                index += 1;
                continue;
            }

            binding.recheck_since = Some(now.max(1));
            binding.recheck_mono = Some(monotonic_now);
            update.marked += 1;
            changed = true;
            // C снимает с провода ровно форму привязки, а не форму цели:
            // `binding_wire_shape(bd)`.
            let wire_shape =
                r2o_binding_wire_shape(binding.shape, binding.transport, binding.tcp_profile);
            update.delete_runtime = true;
            let mask = if binding.port == 0 {
                &mut update.delete_shape_mask
            } else {
                &mut update.delete_endpoint_shape_mask
            };
            *mask |= 1_u32 << wire_shape.min(31);
            index += 1;
        }
        if changed {
            box_record.updated = now.max(1);
        }
    }

    update
}

/// C `bind_confirmed` (`core/sched.c:3463-3571`): записать подтверждённую
/// привязку в указанную коробку. Ключ — цель, транспорт, вид, семейство,
/// TCP-профиль и совместимая форма; найденная привязка обновляется на месте.
/// Уровень, `enabled`, `probe_path`, `ech_origin` и `budget` при обновлении
/// не сбрасываются: C меняет только измеренные поля.
#[allow(clippy::too_many_arguments)]
pub fn bind_confirmed(
    catalog: &mut Catalog,
    box_id: &str,
    plan_id: &str,
    plan_text: &str,
    proto: &str,
    target: &str,
    kind: &str,
    transport: u8,
    family: u8,
    shape: u8,
    tcp_profile: u8,
    verified_by: u8,
    input: u8,
    at: i64,
    port: u16,
    endpoint: &str,
    fingerprint: Option<&Fingerprint>,
) -> Result<(), String> {
    let cdn = cdn_node_cluster(target).is_some();
    let explicit = explicitly_excluded_host(target)
        || r2o_core::cidr::endpoint_ip(endpoint).is_some_and(explicitly_excluded)
        || r2o_core::cidr::endpoint_ip(target).is_some_and(explicitly_excluded);
    if explicit
        || excluded_host(target)
        || (!cdn && (excluded_endpoint(endpoint) || excluded_endpoint(target)))
    {
        return Err("Адрес исключён из каталога".into());
    }
    if box_id.is_empty() || box_id.len() >= 40 {
        return Err("catalog box id is invalid".into());
    }
    if plan_id.is_empty() || plan_id.len() >= 40 {
        return Err("catalog plan id is invalid".into());
    }
    if kind.is_empty() || kind.len() >= 8 || target.is_empty() || target.len() > 255 {
        return Err("catalog binding kind or target is invalid".into());
    }
    let endpoint_shape = match kind {
        "addr" => {
            transport == 17
                || transport == 6
                    && (matches!(r2o_link_shape_tcp_base(shape), SHAPE_MODERN | SHAPE_LEGACY)
                        || shape == r2o_core::control::SHAPE_DNS_TCP)
        }
        "raw" => transport == 6 && shape == r2o_core::raw_flow::SHAPE_RAW_TCP && proto == "raw",
        "tcpord" => transport == 6 && crate::tcp_order::valid_shape(shape) && proto == "tls",
        _ => false,
    };
    if port != 0 && !endpoint_shape || matches!(kind, "raw" | "tcpord") && port == 0 {
        return Err("неверная область привязки конечной точки".into());
    }
    if !matches!(family, 4 | 6) {
        return Err("catalog binding family is invalid".into());
    }
    let index = match catalog.boxes.iter().position(|record| record.id == box_id) {
        Some(index) => index,
        None => {
            catalog.boxes.push(BoxRecord {
                id: box_id.to_owned(),
                created: at,
                updated: at,
                ..BoxRecord::default()
            });
            catalog.boxes.len() - 1
        }
    };
    let selected = &mut catalog.boxes[index];
    if selected.created == 0 {
        selected.created = at;
    }
    if let Some(observed) = fingerprint {
        if selected.fingerprint.signals.is_empty() {
            if !observed.signals.is_empty() {
                selected.fingerprint = observed.clone();
            }
        } else {
            // C обновляет только бюджет пакетов RX-объёма и не переписывает
            // identity-приметы; `seen` здесь не растёт.
            for signal in &observed.signals {
                if !matches!(signal.kind.as_str(), "rx-volume" | "rx-volume-wire")
                    || signal.packets <= 0
                {
                    continue;
                }
                for saved in &mut selected.fingerprint.signals {
                    let delta = (i64::from(saved.volume) - i64::from(signal.volume)).abs();
                    if saved.kind == signal.kind
                        && delta <= crate::catalog::VOLUME_SLACK
                        && saved.packets != signal.packets
                    {
                        saved.packets = signal.packets;
                    }
                }
            }
        }
    }
    selected.updated = at;
    if let Some(saved) = selected.plans.iter_mut().find(|plan| plan.id == plan_id) {
        saved.successes = saved.successes.saturating_add(1);
    } else {
        selected.plans.push(Plan {
            id: plan_id.to_owned(),
            proto: proto.to_owned(),
            text: plan_text.to_owned(),
            added: at,
            successes: 1,
            enabled: true,
        });
    }
    if let Some(saved) = selected.bindings.iter_mut().find(|binding| {
        binding.transport == transport
            && binding.port == port
            && binding.target == target
            && binding.kind == kind
            && (if binding.family == 0 {
                4
            } else {
                binding.family
            }) == family
            && binding.tcp_profile == tcp_profile
            && crate::catalog::binding_shape_fits(binding.shape, shape)
    }) {
        saved.successes = saved.successes.saturating_add(1);
        // Новая привязка начинается с level 2 и становится сильной
        // только после второго независимого подтверждения.
        if saved.level < 3 && saved.successes >= 2 {
            saved.level = 3;
        }
        saved.confirmed = at;
        saved.recheck_since = None;
        saved.recheck_mono = None;
        if !endpoint.is_empty() {
            saved.endpoint = endpoint.to_owned();
        }
        if saved.plan_id != plan_id {
            saved.budget = 0;
        }
        saved.plan_id = plan_id.to_owned();
        if shape != 0 {
            saved.shape = shape;
        }
        saved.tcp_profile = tcp_profile;
        if verified_by != 0 {
            saved.verified_by = verified_by;
        }
        // Полнота входа пишется только сильнее прежней: замер байтами
        // клиента отменяет прежнюю заготовку, обратное — нет.
        if input == 1 || saved.input == 0 {
            saved.input = input;
        }
        return Ok(());
    }
    selected.bindings.push(Binding {
        kind: kind.to_owned(),
        target: target.to_owned(),
        plan_id: plan_id.to_owned(),
        // `R2O_VERBY_CLIENT` = 2; replay-handshake (6) не даёт
        // прикладного подтверждения и остаётся предварительным.
        level: if input == R2O_INPUT_CLIENT || verified_by == 2 {
            3
        } else {
            2
        },
        confirmed: at,
        successes: 1,
        enabled: true,
        transport,
        port,
        endpoint: endpoint.to_owned(),
        family,
        shape,
        tcp_profile,
        verified_by,
        input,
        ..Binding::default()
    });
    Ok(())
}

/// Сохранить измеренный план и соответствующую точную привязку имени.
pub fn add_measured_binding(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    source_text: &str,
    now: i64,
) -> Result<String, String> {
    add_measured_binding_with_input(catalog, target, source_text, now, 2)
}

/// Сохранить измеренный план с источником входного ClientHello.
pub fn add_measured_binding_with_input(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    source_text: &str,
    now: i64,
    input: u8,
) -> Result<String, String> {
    add_measured_binding_with_fingerprint(catalog, target, source_text, now, input, None)
}

/// Сохранить план и связать его с отпечатком, подтверждённым тем же замером.
pub fn add_measured_binding_with_fingerprint(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    source_text: &str,
    now: i64,
    input: u8,
    observed_fingerprint: Option<&crate::catalog::Fingerprint>,
) -> Result<String, String> {
    add_measured_binding_with_fingerprint_in_box(
        catalog,
        target,
        source_text,
        now,
        input,
        observed_fingerprint,
        None,
    )
}

/// Сохранить подтверждённый план в той же коробке, откуда он был взят.
pub fn add_measured_binding_with_fingerprint_in_box(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    source_text: &str,
    now: i64,
    input: u8,
    observed_fingerprint: Option<&crate::catalog::Fingerprint>,
    preferred_box_id: Option<&str>,
) -> Result<String, String> {
    add_measured_binding_with_fingerprint_in_box_learn(
        catalog,
        target,
        source_text,
        now,
        input,
        observed_fingerprint,
        preferred_box_id,
        true,
    )
}

/// Как `add_measured_binding_with_fingerprint_in_box`, но без неявной записи
/// группы: C `verify_confirm` пишет её отдельным `group_record` только при
/// `group_block_proven`.
pub fn add_measured_binding_with_fingerprint_in_box_without_group(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    source_text: &str,
    now: i64,
    input: u8,
    observed_fingerprint: Option<&crate::catalog::Fingerprint>,
    preferred_box_id: Option<&str>,
) -> Result<String, String> {
    add_measured_binding_with_fingerprint_in_box_learn(
        catalog,
        target,
        source_text,
        now,
        input,
        observed_fingerprint,
        preferred_box_id,
        false,
    )
}

/// C `D2K_INPUT_CLIENT/PROFILE/TRANSFER` (`core/include/d2k_catalog.h:250-256`):
/// полнота входа, которой добыта привязка.
pub const R2O_INPUT_CLIENT: u8 = 1;
pub const R2O_INPUT_PROFILE: u8 = 2;
pub const R2O_INPUT_TRANSFER: u8 = 3;

fn add_measured_binding_with_fingerprint_in_box_learn(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    source_text: &str,
    now: i64,
    input: u8,
    observed_fingerprint: Option<&crate::catalog::Fingerprint>,
    preferred_box_id: Option<&str>,
    learn_group: bool,
) -> Result<String, String> {
    if target.is_excluded() {
        return Err("Адрес исключён из Discovery".into());
    }
    if !matches!(target.family, 4 | 6)
        || !(matches!(
            target.shape,
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP | SHAPE_HTTP
        ) || r2o_core::control::is_tcp_context_shape(target.shape))
        || !matches!(
            input,
            R2O_INPUT_CLIENT | R2O_INPUT_PROFILE | R2O_INPUT_TRANSFER
        )
    {
        return Err("discovery target or input source is unsupported".into());
    }
    let address_target = target.address_key().is_some();
    if !address_target {
        let normalized = crate::domain::normalize(&target.host)
            .map_err(|_| "discovery target has an invalid hostname or address")?;
        // Точная привязка записей TLS не строит доменную группу и может
        // хранить подтверждённый SNI из локальной зоны.
        if normalized != target.host
            || (crate::domain::registrable_domain(&normalized).is_none()
                && outcomes::PlanFamily::classify(source_text) != outcomes::PlanFamily::TlsRecord)
        {
            return Err(
                "discovery target must have a canonical name or its observed IP address".into(),
            );
        }
    } else if !matches!(
        r2o_link_shape_tcp_base(target.shape),
        SHAPE_MODERN | SHAPE_LEGACY
    ) {
        return Err(
            "address discovery supports only observed TLS 1.2 or TLS 1.3 without ECH".into(),
        );
    }
    let endpoint: std::net::SocketAddr = target
        .endpoint
        .parse()
        .map_err(|_| "discovery endpoint must be an IP socket address")?;
    // C `bind_confirmed` принимает любой серверный порт: d2k охватывает весь
    // IP-трафик, а не только 443/80. Порт 80 для HTTP задаёт
    // `from_http_portal`, здесь проверяется лишь семейство и ненулевой порт.
    if endpoint.port() == 0 || endpoint.is_ipv4() != (target.family == 4) {
        return Err("discovery endpoint disagrees with its target family or port".into());
    }
    if now < 0 {
        return Err("discovery timestamp must be nonnegative".into());
    }
    let canonical_text = canonical_plan_text(source_text)?;
    if canonical_text
        .lines()
        .any(|line| line.starts_with("scope "))
    {
        return crate::tcp_order::save(catalog, target, &canonical_text, now, input);
    }
    let compatible_boxes: Vec<usize> = observed_fingerprint
        .map(|observed| {
            catalog
                .boxes
                .iter()
                .enumerate()
                .filter_map(|(index, box_record)| {
                    box_record
                        .fingerprint
                        .is_compatible_with(observed)
                        .then_some(index)
                })
                .collect()
        })
        .unwrap_or_default();
    let preferred_box_index = if let Some(box_id) = preferred_box_id {
        // Коробка-источник нужна для поиска уже сохранённого идентификатора
        // программы, даже когда измерения относят цель к другой коробке.
        let index = catalog
            .boxes
            .iter()
            .position(|box_record| box_record.id == box_id)
            .ok_or("known plan owner disappeared from the catalog")?;
        Some(index)
    } else {
        None
    };
    let plan_search_boxes: Vec<usize> = if observed_fingerprint.is_some() {
        if let Some(preferred) = preferred_box_index {
            std::iter::once(preferred)
                .chain(
                    compatible_boxes
                        .iter()
                        .copied()
                        .filter(|index| *index != preferred),
                )
                .collect()
        } else {
            compatible_boxes.clone()
        }
    } else {
        (0..catalog.boxes.len()).collect()
    };
    let proto = if target.shape == SHAPE_HTTP {
        "http"
    } else {
        "tls"
    };
    let mut plan_id = plan_search_boxes
        .iter()
        .filter_map(|index| catalog.boxes.get(*index))
        .find_map(|box_record| {
            box_record.plans.iter().find(|plan| {
                plan.enabled
                    && plan.proto == proto
                    && (observed_fingerprint.is_some()
                        || box_record.bindings.iter().any(|binding| {
                            binding.enabled
                                && binding.transport == 6
                                && binding.family == target.family
                                && binding.shape == target.shape
                                && binding.plan_id == plan.id
                        }))
                    && matches_canonical_plan_text(&plan.text, &canonical_text)
            })
        })
        .map(|plan| plan.id.clone())
        .unwrap_or_else(|| stable_plan_id(target.family, target.shape, &canonical_text));
    let mut plan_text = text_with_id(&canonical_text, &plan_id)?;
    let transfer_observed = observed_fingerprint
        .filter(|observed| input == R2O_INPUT_TRANSFER && !observed.signals.is_empty());
    let binding_box_id = preferred_box_id.filter(|id| {
        transfer_observed.is_none_or(|_| {
            *id != UNCLASSIFIED_BOX_ID
                && preferred_box_index.is_some_and(|index| compatible_boxes.contains(&index))
        })
    });
    let box_id = r2o_box_id_for(catalog, &plan_text, observed_fingerprint, binding_box_id);
    // У программы может быть несколько независимо подтверждённых контекстов
    // в одной коробке. Повторно используем её ID, сохраняя контекст привязки.
    if binding_box_id == preferred_box_id
        && let Some(saved) = catalog
            .boxes
            .iter()
            .find(|record| record.id == box_id)
            .and_then(|record| {
                record.plans.iter().find(|saved| {
                    saved.enabled
                        && saved.proto == proto
                        && valid_plan_id(&saved.id)
                        && matches_canonical_plan_text(&saved.text, &canonical_text)
                })
            })
        && saved.id != plan_id
    {
        plan_id.clone_from(&saved.id);
        plan_text = text_with_id(&canonical_text, &plan_id)?;
    }
    let compiled = crate::plan_text::compile_plan(&plan_text)?;
    let plan = compiled.plan();
    if !usable_runtime_plan(plan, target.shape) {
        return Err("measured plan does not match the target TCP shape".into());
    }
    r2o_datapath::engine::validate_runtime_plan(plan)
        .map_err(|error| format!("r2o-datapath runtime rejected measured plan: {error}"))?;

    let box_index = if let Some(index) = catalog
        .boxes
        .iter()
        .position(|box_record| box_record.id == box_id)
    {
        index
    } else {
        catalog.boxes.push(BoxRecord {
            id: box_id.clone(),
            created: now,
            updated: now,
            ..BoxRecord::default()
        });
        catalog.boxes.len() - 1
    };
    let (kind, port) = if address_target {
        ("addr", endpoint.port())
    } else {
        ("name", 0)
    };
    if let Some(observed) = transfer_observed {
        if let Some(source) = preferred_box_index.filter(|&index| index != box_index) {
            // Переносим лишь заново подтверждённую привязку той же программы
            // в точной области. Соседние порты, профили и формы остаются на месте.
            let same_scope = |binding: &Binding| {
                binding.target == target.host
                    && binding.kind == kind
                    && binding.transport == 6
                    && binding.port == port
                    && (binding.family == target.family
                        || binding.family == 0 && target.family == 4)
                    && binding.tcp_profile == target.tcp_profile()
            };
            if let Some(index) = catalog.boxes[source].bindings.iter().position(|binding| {
                same_scope(binding) && binding.shape == target.shape && binding.plan_id == plan_id
            }) {
                let old = catalog.boxes[source].bindings.remove(index);
                catalog.boxes[source].updated = now;
                let bindings = &mut catalog.boxes[box_index].bindings;
                if !bindings.iter().any(|binding| {
                    same_scope(binding)
                        && crate::catalog::binding_shape_fits(binding.shape, target.shape)
                }) {
                    bindings.push(old);
                }
            }
        }
        catalog.boxes[box_index]
            .fingerprint
            .note_confirmed(observed);
    }
    bind_confirmed(
        catalog,
        &box_id,
        &plan_id,
        &plan_text,
        proto,
        &target.host,
        kind,
        6,
        target.family,
        target.shape,
        target.tcp_profile(),
        if address_target { 5 } else { 1 },
        input,
        now,
        port,
        &target.endpoint,
        observed_fingerprint,
    )?;

    if learn_group && !address_target && target.shape != SHAPE_HTTP {
        let state = catalog
            .domain_state
            .get_or_insert_with(DomainState::default);
        state
            .learn(DomainObservation {
                name: target.host.clone(),
                plan_id: plan_id.clone(),
                key: GroupKey {
                    transport: 6,
                    family: target.family,
                    shape: target.shape,
                    network_id: crate::network_scope::r2o_network_id_for_endpoint(&target.endpoint),
                    client_profile: crate::network_scope::r2o_client_profile(target.tcp_profile()),
                    cluster_id: crate::catalog::cluster_id_for_endpoint(
                        &target.endpoint,
                        proto,
                        target.shape,
                        target.tcp_profile(),
                    ),
                    cluster_id_legacy: crate::catalog::legacy_cluster_id_for_endpoint(
                        &target.endpoint,
                        proto,
                        target.shape,
                        target.tcp_profile(),
                    ),
                    ..GroupKey::default()
                },
                evidence: 1,
                at: now,
                source: 1,
                verified_by: if address_target { 5 } else { 1 },
                cost_ms: 0,
                probes: 0,
                last_success: now,
            })
            .map_err(|error| format!("catalog domain observation: {error}"))?;
    }

    Ok(plan_id)
}

/// Сохранить QUIC-адрес только после подтверждённого повтора рукопожатия.
pub fn add_confirmed_quic_address_binding(
    catalog: &mut Catalog,
    address: std::net::IpAddr,
    source_text: &str,
    now: i64,
) -> Result<String, String> {
    if address.is_unspecified() || address.is_multicast() || now < 0 {
        return Err("QUIC-привязка имеет недопустимый адрес или время".into());
    }
    let family = if address.is_ipv4() { 4 } else { 6 };
    add_confirmed_quic_binding(
        catalog,
        "addr",
        &address.to_string(),
        family,
        0,
        "",
        "",
        source_text,
        now,
    )
}

pub fn add_confirmed_quic_endpoint_binding(
    catalog: &mut Catalog,
    endpoint: std::net::SocketAddr,
    source_text: &str,
    now: i64,
) -> Result<String, String> {
    // Валидируем полный ключ, который будет отправлен датапату.
    r2o_core::control::encode_delete_endpoint(endpoint, SHAPE_QUIC)?;
    if now < 0 {
        return Err("недопустимое время подтверждения QUIC".into());
    }
    let family = if endpoint.is_ipv4() { 4 } else { 6 };
    add_confirmed_quic_binding(
        catalog,
        "addr",
        &endpoint.ip().to_string(),
        family,
        endpoint.port(),
        "",
        "",
        source_text,
        now,
    )
}

pub fn add_confirmed_stun_endpoint_binding(
    catalog: &mut Catalog,
    endpoint: std::net::SocketAddr,
    source_text: &str,
    now: i64,
) -> Result<String, String> {
    let shape = r2o_core::control::SHAPE_VOICE;
    r2o_core::control::encode_delete_endpoint(endpoint, shape)?;
    if now < 0 {
        return Err("недопустимое время подтверждения STUN".into());
    }
    if has_confirmed_voice_endpoint_matching(catalog, endpoint, |binding| binding.input == 2) {
        return Err("на этом UDP-порту уже подтверждён голосовой план Discovery".into());
    }
    let family = if endpoint.is_ipv4() { 4 } else { 6 };
    let canonical = canonical_plan_text(source_text)?;
    let plan_id = stable_plan_id(family, shape, &canonical);
    let plan_text = text_with_id(&canonical, &plan_id)?;
    let compiled = crate::plan_text::compile_plan(&plan_text)?;
    let plan = compiled.plan();
    if plan.transport != 17 || plan.proto != r2o_core::plan::PROTO_VOICE || plan.ipfrag != 1 {
        return Err("адресный STUN-план требует UDP voice с ipfrag 1".into());
    }
    r2o_datapath::engine::validate_runtime_plan(plan)?;
    bind_confirmed(
        catalog,
        "auto-voice",
        &plan_id,
        &plan_text,
        "voice",
        &endpoint.ip().to_string(),
        "addr",
        17,
        family,
        shape,
        0,
        3,
        1,
        now,
        endpoint.port(),
        &endpoint.to_string(),
        None,
    )?;
    Ok(plan_id)
}

pub fn has_confirmed_voice_endpoint(catalog: &Catalog, endpoint: std::net::SocketAddr) -> bool {
    has_confirmed_voice_endpoint_matching(catalog, endpoint, |_| true)
}

pub(crate) fn has_confirmed_voice_endpoint_matching(
    catalog: &Catalog,
    endpoint: std::net::SocketAddr,
    matches_source: impl Fn(&Binding) -> bool,
) -> bool {
    let target = endpoint.ip().to_string();
    let family = if endpoint.is_ipv4() { 4 } else { 6 };
    catalog.boxes.iter().any(|record| {
        record.bindings.iter().any(|binding| {
            binding.kind == "addr"
                && binding.transport == 17
                && binding.shape == r2o_core::control::SHAPE_VOICE
                && binding.family == family
                && binding.target == target
                && binding.port == endpoint.port()
                && binding.port != 0
                && binding.enabled
                && binding.level >= 3
                && matches!(binding.verified_by, 3 | 4)
                && matches_source(binding)
                && binding.recheck_since.unwrap_or(0) == 0
                && record
                    .plans
                    .iter()
                    .any(|plan| plan.enabled && plan.id == binding.plan_id)
        })
    })
}

pub fn dns_endpoint_binding(
    binding: &Binding,
    endpoint: r2o_core::dns_config::PlainDnsEndpoint,
) -> bool {
    binding.kind == "addr"
        && binding.transport == endpoint.transport
        && r2o_core::control::dns_endpoint_transport(binding.shape) == Some(endpoint.transport)
        && binding.family == if endpoint.address.is_ipv4() { 4 } else { 6 }
        && binding.port == endpoint.address.port()
        && binding.target.parse::<IpAddr>().ok() == Some(endpoint.address.ip())
}

pub fn confirmed_dns_endpoint(
    catalog: &Catalog,
    endpoint: r2o_core::dns_config::PlainDnsEndpoint,
) -> Option<(&Binding, &Plan)> {
    catalog
        .boxes
        .iter()
        .flat_map(|record| record.bindings.iter().map(move |binding| (record, binding)))
        .filter(|(_, binding)| {
            dns_endpoint_binding(binding, endpoint)
                && binding.enabled
                && binding.level >= 3
                && binding.verified_by == 1
                && binding.recheck_since.unwrap_or(0) == 0
                && r2o_core::dns_probe::is_dns_probe_wire_length(
                    usize::from(binding.dns_query_bytes),
                    endpoint.transport,
                )
        })
        .filter_map(|(record, binding)| {
            record
                .plans
                .iter()
                .find(|plan| plan.enabled && plan.id == binding.plan_id)
                .map(|plan| (binding, plan))
        })
        .max_by_key(|(binding, _)| binding.confirmed)
}

pub fn add_confirmed_dns_endpoint(
    catalog: &mut Catalog,
    endpoint: r2o_core::dns_config::PlainDnsEndpoint,
    source_text: &str,
    query_len: u16,
    now: i64,
) -> Result<(), String> {
    let shape = r2o_core::control::dns_endpoint_shape(endpoint.transport)
        .ok_or("неподдерживаемый транспорт DNS")?;
    let family = if endpoint.address.is_ipv4() { 4 } else { 6 };
    let canonical = canonical_plan_text(source_text)?;
    let plan_id = stable_plan_id(family, shape, &canonical);
    let plan_text = text_with_id(&canonical, &plan_id)?;
    let compiled = crate::plan_text::compile_plan(&plan_text)?;
    let plan = compiled.plan();
    let compatible = if endpoint.transport == 6 {
        r2o_datapath::engine::is_dns_tcp_split_plan(plan, usize::from(query_len))
    } else {
        r2o_datapath::engine::is_dns_udp_fragment_plan(plan)
    };
    if now < 0
        || !r2o_core::dns_probe::is_dns_probe_wire_length(
            usize::from(query_len),
            endpoint.transport,
        )
        || !compatible
    {
        return Err("DNS-привязка требует измеренную форму запроса и точный DNS-план".into());
    }
    r2o_core::control::encode_delete_endpoint(endpoint.address, shape)?;
    let box_id = format!("auto-{plan_id}");
    bind_confirmed(
        catalog,
        &box_id,
        &plan_id,
        &plan_text,
        "dns",
        &endpoint.address.ip().to_string(),
        "addr",
        endpoint.transport,
        family,
        shape,
        0,
        1,
        1,
        now,
        endpoint.address.port(),
        &endpoint.address.to_string(),
        None,
    )?;
    let binding = catalog
        .boxes
        .iter_mut()
        .find(|record| record.id == box_id)
        .and_then(|record| {
            record
                .bindings
                .iter_mut()
                .find(|binding| dns_endpoint_binding(binding, endpoint))
        })
        .ok_or("сохранённая привязка DNS отсутствует")?;
    binding.dns_query_bytes = query_len;
    Ok(())
}

pub fn add_confirmed_quic_name_binding(
    catalog: &mut Catalog,
    host: &str,
    server: std::net::SocketAddr,
    probe_path: &str,
    source_text: &str,
    now: i64,
) -> Result<String, String> {
    let host = crate::domain::normalize(host)
        .map_err(|error| format!("имя QUIC-привязки недопустимо: {error}"))?;
    if host.parse::<std::net::IpAddr>().is_ok()
        || crate::domain::registrable_domain(&host).is_none()
        || server.ip().is_unspecified()
        || server.ip().is_multicast()
        || server.port() == 0
        || (!probe_path.is_empty() && !crate::r2o_resource::r2o_resource_path_ok(probe_path))
        || now < 0
    {
        return Err("QUIC-привязка имени имеет недопустимые имя, путь или семейство".into());
    }
    add_confirmed_quic_binding(
        catalog,
        "name",
        &host,
        if server.is_ipv4() { 4 } else { 6 },
        0,
        &server.to_string(),
        probe_path,
        source_text,
        now,
    )
}

fn add_confirmed_quic_binding(
    catalog: &mut Catalog,
    kind: &str,
    target: &str,
    family: u8,
    port: u16,
    endpoint: &str,
    probe_path: &str,
    source_text: &str,
    now: i64,
) -> Result<String, String> {
    let cdn = cdn_node_cluster(target).is_some();
    let explicit = explicitly_excluded_host(target)
        || r2o_core::cidr::endpoint_ip(endpoint).is_some_and(explicitly_excluded)
        || r2o_core::cidr::endpoint_ip(target).is_some_and(explicitly_excluded);
    if explicit
        || excluded_host(target)
        || (!cdn && (excluded_endpoint(target) || excluded_endpoint(endpoint)))
    {
        return Err("Цель исключена из каталога".into());
    }
    let canonical = canonical_plan_text(source_text)?;
    let plan_id = stable_plan_id(family, SHAPE_QUIC, &canonical);
    let plan_text = text_with_id(&canonical, &plan_id)?;
    let compiled = crate::plan_text::compile_plan(&plan_text)?;
    let plan = compiled.plan();
    if !plan.r2o_is_quic_address_plan() {
        return Err("подтверждённый QUIC-кандидат имеет неподдерживаемую форму".into());
    }
    r2o_datapath::engine::validate_runtime_plan(plan)
        .map_err(|error| format!("r2o-datapath отверг подтверждённый QUIC-план: {error}"))?;

    let box_index = if let Some(index) = catalog
        .boxes
        .iter()
        .position(|record| record.plans.iter().any(|saved| saved.id == plan_id))
    {
        index
    } else {
        let index = catalog.r2o_box_ensure(&format!("auto-{plan_id}"));
        if catalog.boxes[index].created == 0 {
            catalog.boxes[index].created = now;
        }
        catalog.boxes[index].updated = now;
        index
    };

    let box_id = catalog.boxes[box_index].id.clone();
    bind_confirmed(
        catalog, &box_id, &plan_id, &plan_text, "quic", target, kind, 17, family, SHAPE_QUIC, 0, 6,
        1, now, port, endpoint, None,
    )?;
    // C `verify_confirm` (`sched.c:9475-9489`) переносит измеренный путь в
    // подтверждённую привязку уже после `bind_confirmed`; пустой путь
    // прежнюю отметку не стирает.
    if !probe_path.is_empty()
        && let Some(record) = catalog.boxes.iter_mut().find(|record| record.id == box_id)
    {
        for binding in &mut record.bindings {
            if binding.kind == kind
                && binding.target == target
                && binding.plan_id == plan_id
                && binding.transport == 17
                && binding.family == family
                && binding.port == port
                && binding.shape == SHAPE_QUIC
            {
                binding.probe_path = probe_path.to_owned();
            }
        }
    }
    // C `verify_confirm` для QUIC/ECH с replay-proof: бюджет потока не
    // применим, привязка помечается «бюджет не проверен» только на пустую
    // отметку.
    if let Some(record) = catalog.boxes.iter_mut().find(|record| record.id == box_id) {
        for binding in &mut record.bindings {
            if binding.kind == kind
                && binding.target == target
                && binding.plan_id == plan_id
                && binding.transport == 17
                && binding.family == family
                && binding.port == port
                && binding.shape == SHAPE_QUIC
                && binding.budget == 0
            {
                binding.budget = 2;
            }
        }
    }
    Ok(plan_id)
}

/// Проверить, что у адреса уже есть применимый QUIC-план с replay-доказательством.
pub fn has_usable_quic_address_binding(catalog: &Catalog, address: std::net::IpAddr) -> bool {
    has_usable_quic_binding(catalog, std::net::SocketAddr::new(address, 0))
}

pub fn has_usable_quic_endpoint_binding(catalog: &Catalog, endpoint: std::net::SocketAddr) -> bool {
    endpoint.port() != 0 && has_usable_quic_binding(catalog, endpoint)
}

fn has_usable_quic_binding(catalog: &Catalog, endpoint: std::net::SocketAddr) -> bool {
    let address = endpoint.ip();
    let family = if address.is_ipv4() { 4 } else { 6 };
    let target = address.to_string();
    catalog.boxes.iter().any(|record| {
        record.bindings.iter().any(|binding| {
            quic_binding_key(binding, &target, family)
                && binding.port == endpoint.port()
                && binding.enabled
                && binding.recheck_since.unwrap_or(0) == 0
                && binding.verified_by == 6
                && binding.input == 1
                && record
                    .plans
                    .iter()
                    .find(|saved| saved.enabled && saved.id == binding.plan_id)
                    .and_then(|saved| crate::plan_text::compile_plan(&saved.text).ok())
                    .is_some_and(|compiled| {
                        let plan = compiled.plan();
                        plan.r2o_is_quic_address_plan()
                            && r2o_datapath::engine::validate_runtime_plan(plan).is_ok()
                    })
        })
    })
}

fn quic_binding_key(binding: &Binding, target: &str, family: u8) -> bool {
    binding.kind == "addr"
        && binding.target == target
        && binding.transport == 17
        && binding.family == family
        && binding.shape == SHAPE_QUIC
}

#[cfg(test)]
fn exact_key(binding: &Binding, target: &DiscoveryTarget) -> bool {
    binding.kind == "name"
        && binding.target == target.host
        && (binding.family == target.family || binding.family == 0 && target.family == 4)
        && (binding.transport == 6 || binding.transport == 0)
        && (binding.shape == target.shape || binding.shape == 0)
        && binding.tcp_profile == target.tcp_profile()
}

fn usable_runtime_plan(plan: &RuntimePlan, shape: u8) -> bool {
    plan.transport == 6
        && match shape {
            SHAPE_HTTP => plan.proto == r2o_core::plan::PROTO_HTTP,
            // ECH-предложение — тоже TLS 1.3 по TCP: C-оракул пишет привязку
            // формой D2K_LINK_SHAPE_ECH_TCP и принимает те же TLS-планы.
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP => plan.proto == 1,
            _ if r2o_core::control::is_tcp_context_shape(shape) => plan.proto == 1,
            _ => false,
        }
}

const ZERO_ID_DIRECTIVE: &str = "id 00000000000000000000000000000000";

pub(crate) fn valid_plan_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn canonical_plan_text(text: &str) -> Result<String, String> {
    let mut canonical = String::with_capacity(text.len());
    visit_canonical_plan(text, |part| canonical.push_str(part))?;
    Ok(canonical)
}

// Emit complete lines and their newline separators. Both the persisted
// program and its history key must use the same normalization.
fn visit_canonical_plan(text: &str, mut write: impl FnMut(&str)) -> Result<(), &'static str> {
    let mut found = false;
    for (index, line) in text.lines().enumerate() {
        if index != 0 {
            write("\n");
        }
        if let Some(value) = line.strip_prefix("id ") {
            if found || !valid_plan_id(value) {
                return Err("measured plan must have one 32-digit hex id");
            }
            found = true;
            write(ZERO_ID_DIRECTIVE);
        } else {
            write(line);
        }
    }
    if !found {
        return Err("measured plan is missing its id directive");
    }
    if text.ends_with('\n') {
        write("\n");
    }
    Ok(())
}

fn matches_canonical_plan_text(text: &str, canonical: &str) -> bool {
    if text.ends_with('\n') != canonical.ends_with('\n') {
        return false;
    }
    let mut expected = canonical.split_terminator('\n');
    let mut found = false;
    for line in text.lines() {
        let Some(other) = expected.next() else {
            return false;
        };
        if let Some(id) = line.strip_prefix("id ") {
            if found || !valid_plan_id(id) || other != ZERO_ID_DIRECTIVE {
                return false;
            }
            found = true;
        } else if line != other {
            return false;
        }
    }
    found && expected.next().is_none()
}

pub(crate) fn same_plan_program(left: &str, right: &str) -> bool {
    let Ok(canonical) = canonical_plan_text(right) else {
        return false;
    };
    matches_canonical_plan_text(left, &canonical)
}

fn zero_id_offset(canonical: &str) -> Result<usize, String> {
    let Some((before, after)) = canonical.split_once(ZERO_ID_DIRECTIVE) else {
        return Err("canonical plan id directive is missing".into());
    };
    if after.contains(ZERO_ID_DIRECTIVE) {
        return Err("measured plan has multiple id directives".into());
    }
    Ok(before.len() + "id ".len())
}

pub(crate) fn text_with_id(canonical: &str, id: &str) -> Result<String, String> {
    if !valid_plan_id(id) {
        return Err("catalog plan id is invalid".into());
    }
    let offset = zero_id_offset(canonical)?;
    Ok(format!(
        "{}{id}{}",
        &canonical[..offset],
        &canonical[offset + id.len()..]
    ))
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// C `plan_ident` (`core/sched.c:3598-3605`): `plan-%08x` от младших 32 бит
/// FNV-1a текста плана; на провод уходят ASCII-байты строки, добитые нулями до 16.
pub fn plan_ident(text: &str) -> Result<(String, [u8; 16]), String> {
    let canonical = canonical_plan_text(text)?;
    let wire = canonical_plan_ident(&canonical);
    let name = std::str::from_utf8(&wire[..13])
        .expect("ASCII plan identifier")
        .to_owned();
    Ok((name, wire))
}

fn canonical_plan_ident(canonical: &str) -> [u8; 16] {
    let mut hash = 1_469_598_103_934_665_603_u64;
    for byte in canonical.bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(1_099_511_628_211);
    }
    let mut wire = *b"plan-00000000\0\0\0";
    for (digit, shift) in wire[5..13].iter_mut().zip((0..32).step_by(4).rev()) {
        *digit = HEX_DIGITS[((hash >> shift) & 0xf) as usize];
    }
    wire
}

/// Prepare the existing trial text and wire identifier from one canonical program.
pub fn identified_trial_plan(text: &str) -> Result<(String, [u8; 16]), String> {
    let canonical = canonical_plan_text(text)?;
    let ident = canonical_plan_ident(&canonical);
    Ok((canonical_text_for_trial(canonical, ident)?, ident))
}

/// Подставить отдельный идентификатор для временной проверки измеренного плана.
pub fn plan_text_for_trial(text: &str, id: [u8; 16]) -> Result<String, String> {
    canonical_text_for_trial(canonical_plan_text(text)?, id)
}

fn canonical_text_for_trial(mut canonical: String, id: [u8; 16]) -> Result<String, String> {
    let mut encoded = [0_u8; 32];
    for (pair, byte) in encoded.chunks_exact_mut(2).zip(id) {
        pair[0] = HEX_DIGITS[usize::from(byte >> 4)];
        pair[1] = HEX_DIGITS[usize::from(byte & 0xf)];
    }
    let offset = zero_id_offset(&canonical)?;
    let id = std::str::from_utf8(&encoded).expect("ASCII plan identifier");
    canonical.replace_range(offset..offset + id.len(), id);
    Ok(canonical)
}

/// Стабильный id, который получит план после сохранения. Нужен бинарнику,
/// чтобы записать исход до создания записи каталога тем же идентификатором.
pub fn stable_plan_id_for_text(family: u8, shape: u8, text: &str) -> Result<String, String> {
    let canonical = canonical_plan_text(text)?;
    Ok(stable_plan_id(family, shape, &canonical))
}

pub(crate) fn stable_plan_id(family: u8, shape: u8, text: &str) -> String {
    fn hash(seed: u64, bytes: impl IntoIterator<Item = u8>) -> u64 {
        bytes.into_iter().fold(seed, |value, byte| {
            (value ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        })
    }
    let bytes = [family, shape].into_iter().chain(text.bytes());
    let first = hash(0xcbf29ce484222325, bytes.clone());
    let second = hash(0x84222325cbf29ce4, bytes.rev());
    format!("{first:016x}{second:016x}")
}

#[cfg(test)]
mod tests {
    use crate::catalog::{Binding, BoxRecord, Catalog, Plan};

    use super::{
        DiscoveryTarget, OwnFirstResultAction, SHAPE_QUIC, exact_key, has_covering_binding,
        known_plans, own_first_bound_plan_id, own_first_plans, own_first_result_action,
        r2o_ech_witness_candidates, r2o_ech_witness_challenge_order, update_direct_clear_bindings,
    };
    use r2o_core::control::{
        BindingContext, HttpResponseEvent, KEY_LEN, SHAPE_ECH_TCP, SHAPE_HTTP, SHAPE_MODERN,
    };
    use std::net::{IpAddr, Ipv4Addr};

    fn hello_key(
        family: u8,
        low_ip: &[u8],
        high_ip: &[u8],
        low_port: u16,
        high_port: u16,
    ) -> [u8; KEY_LEN] {
        let mut key = [0_u8; KEY_LEN];
        key[0] = family;
        key[1..1 + low_ip.len()].copy_from_slice(low_ip);
        key[17..17 + high_ip.len()].copy_from_slice(high_ip);
        key[33..35].copy_from_slice(&low_port.to_be_bytes());
        key[35..37].copy_from_slice(&high_port.to_be_bytes());
        key[37] = 6;
        key
    }

    #[test]
    fn unnamed_tls_uses_the_observed_address_without_inventing_a_domain() {
        for (family, client, server, expected) in [
            (
                4,
                vec![192, 0, 2, 10],
                vec![198, 51, 100, 20],
                "198.51.100.20:8443",
            ),
            (
                6,
                "2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
                "2001:db8::2"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
                "[2001:db8::2]:8443",
            ),
        ] {
            for host in [None, Some(Vec::new())] {
                let event = r2o_core::control::HelloEvent {
                    key: hello_key(family, &client, &server, 40_000, 8443),
                    host,
                    shape: Some(SHAPE_MODERN),
                    r2o_wire_len: Some(512),
                    quic_snapshot: None,
                    tcp_has_timestamp: Some(true),
                    tcp_client_is_low: None,
                };
                let target = DiscoveryTarget::from_event(&event)
                    .expect("полный TLS ClientHello без SNI должен давать адресную цель");
                let endpoint: std::net::SocketAddr = expected.parse().unwrap();
                assert_eq!(target.host, endpoint.ip().to_string());
                assert_eq!(target.endpoint, expected);
                assert_eq!(target.family, family);
                assert_eq!(target.tcp_profile(), r2o_core::control::TCP_PROFILE_TS);
            }
        }
    }

    #[test]
    fn address_tls_confirmation_is_not_a_domain_or_application_proof() {
        let target = DiscoveryTarget {
            host: "198.51.100.20".into(),
            endpoint: "198.51.100.20:8443".into(),
            family: 4,
            shape: SHAPE_MODERN,
            tcp_profile: r2o_core::control::TCP_PROFILE_TS,
        };
        let mut catalog = crate::catalog::Catalog::default();
        super::add_measured_binding(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit payload_start +1\n",
            100,
        )
        .expect("подтверждённый безымянный TLS должен сохраняться по IP");
        let binding = &catalog.boxes[0].bindings[0];
        assert_eq!(binding.kind, "addr");
        assert_eq!(binding.target, target.host);
        assert_eq!(binding.verified_by, 5);
        assert_eq!(binding.transport, 6);
        assert_eq!(binding.port, 8443);
        assert_eq!(binding.tcp_profile, target.tcp_profile);
        assert!(catalog.domain_state.is_none());
        assert!(!super::has_usable_binding(&catalog, &target));
        assert!(!super::has_covering_binding(&catalog, &target));
        super::add_measured_binding(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit payload_start +1\n",
            101,
        )
        .unwrap();
        assert!(super::has_usable_binding(&catalog, &target));
        assert!(super::has_covering_binding(&catalog, &target));

        let mut wrong_target = target.clone();
        wrong_target.host = "198.51.100.21".into();
        wrong_target.endpoint = "198.51.100.21:8443".into();
        assert!(!super::has_usable_binding(&catalog, &wrong_target));
        assert!(!super::has_covering_binding(&catalog, &wrong_target));
        wrong_target = target.clone();
        wrong_target.endpoint = "198.51.100.20:443".into();
        assert!(!super::has_usable_binding(&catalog, &wrong_target));
        assert!(!super::has_covering_binding(&catalog, &wrong_target));
        wrong_target = target.clone();
        wrong_target.tcp_profile = r2o_core::control::TCP_PROFILE_NO_TS;
        assert!(!super::has_usable_binding(&catalog, &wrong_target));
        assert!(!super::has_covering_binding(&catalog, &wrong_target));

        let roundtrip =
            crate::catalog::Catalog::parse(catalog.to_json_at(100).unwrap().as_bytes()).unwrap();
        assert_eq!(roundtrip.boxes[0].bindings[0].kind, "addr");
        assert_eq!(roundtrip.boxes[0].bindings[0].verified_by, 5);
    }

    #[test]
    fn unnamed_target_requires_a_real_tls_shape_and_consistent_endpoint() {
        let mut event = r2o_core::control::HelloEvent {
            key: hello_key(4, &[192, 0, 2, 10], &[198, 51, 100, 20], 40_000, 443),
            host: None,
            shape: None,
            r2o_wire_len: None,
            quic_snapshot: None,
            tcp_has_timestamp: None,
            tcp_client_is_low: None,
        };
        assert!(DiscoveryTarget::from_event(&event).is_none());
        event.shape = Some(SHAPE_HTTP);
        assert!(DiscoveryTarget::from_event(&event).is_none());
        event.shape = Some(SHAPE_ECH_TCP);
        assert!(DiscoveryTarget::from_event(&event).is_none());
        event.shape = Some(SHAPE_MODERN);
        event.key[37] = 17;
        assert!(DiscoveryTarget::from_event(&event).is_none());
        event.key[37] = 6;
        event.host = Some(b"invalid name".to_vec());
        assert!(DiscoveryTarget::from_event(&event).is_none());
        event.host = None;
        assert!(DiscoveryTarget::from_event(&event).is_none());
        event.r2o_wire_len = Some(512);
        let target = DiscoveryTarget::from_event(&event).unwrap();
        assert_eq!(target.binding_kind(), "addr");
        assert_eq!(target.probe_key(), "198.51.100.20:443");
        for bad_endpoint in ["198.51.100.21:443", "198.51.100.20:0", "[2001:db8::2]:443"] {
            let mut invalid = target.clone();
            invalid.endpoint = bad_endpoint.into();
            assert!(invalid.address_key().is_none());
            let mut catalog = crate::catalog::Catalog::default();
            assert!(super::add_measured_binding(
                &mut catalog, &invalid,
                "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit payload_start +1\n",
                100,
            ).is_err());
            assert!(catalog.boxes.is_empty());
        }
        event.key[17..33].fill(0);
        assert!(DiscoveryTarget::from_event(&event).is_none());
    }

    #[test]
    fn address_tls_reuses_compatible_knowledge_and_retires_only_its_binding() {
        let target = DiscoveryTarget {
            host: "198.51.100.20".into(),
            endpoint: "198.51.100.20:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
            tcp_profile: r2o_core::control::TCP_PROFILE_TS,
        };
        let mut catalog = crate::catalog::Catalog::default();
        super::add_measured_binding(
            &mut catalog, &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit payload_start +1\n",
            100,
        ).unwrap();
        assert_eq!(
            super::own_first_bound_plan_id(&catalog, &target, SHAPE_MODERN),
            None
        );
        let plan_id = super::add_measured_binding(
            &mut catalog, &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit payload_start +1\n",
            101,
        ).unwrap();
        assert_eq!(
            super::own_first_bound_plan_id(&catalog, &target, SHAPE_MODERN),
            Some(plan_id.clone())
        );
        let mut peer = target.clone();
        peer.host = "198.51.100.21".into();
        peer.endpoint = "198.51.100.21:443".into();
        assert_eq!(
            super::own_first_plans(&catalog, &peer, false, None, &[], &[]).len(),
            1
        );
        peer.tcp_profile = r2o_core::control::TCP_PROFILE_NO_TS;
        assert!(super::own_first_plans(&catalog, &peer, false, None, &[], &[]).is_empty());

        // Другая цель с теми же байтами плана не принадлежит этой перепроверке.
        let mut neighbor = catalog.boxes[0].bindings[0].clone();
        neighbor.target = peer.host;
        catalog.boxes[0].bindings.push(neighbor);
        let mut other_port = catalog.boxes[0].bindings[0].clone();
        other_port.port = 8443;
        catalog.boxes[0].bindings.push(other_port);
        let now = std::time::Instant::now();
        let update = super::update_direct_clear_bindings(&mut catalog, &target, 101, now);
        assert_eq!(update.marked, 1);
        assert!(update.delete_runtime);
        assert_eq!(
            update.delete_endpoint_shapes().collect::<Vec<_>>(),
            vec![r2o_core::control::SHAPE_MODERN_TS]
        );
        assert!(catalog.boxes[0].bindings[1].recheck_since.is_none());
        assert!(catalog.boxes[0].bindings[2].recheck_since.is_none());
        let update = super::update_direct_clear_bindings(
            &mut catalog,
            &target,
            162,
            now + std::time::Duration::from_secs(61),
        );
        assert_eq!(update.removed, 1);
        assert_eq!(catalog.boxes[0].bindings.len(), 2);
        assert_eq!(catalog.boxes[0].bindings[0].target, "198.51.100.21");
    }

    #[test]
    fn server_selection_matches_c_sched_helpers() {
        // C `server_is_low`: эфемерный конец — клиент.
        assert!(!super::server_is_low(51_000, 443));
        assert!(super::server_is_low(443, 51_000));
        // Оба не эфемерные — сервер меньший порт; оба эфемерные — тоже меньший.
        assert!(super::server_is_low(80, 8443));
        assert!(!super::server_is_low(8443, 80));
        assert!(super::server_is_low(50_000, 60_000));

        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut low = [0_u8; 16];
        low[..4].copy_from_slice(&client);
        let mut high = [0_u8; 16];
        high[..4].copy_from_slice(&server);
        assert_eq!(
            &super::client_ip_of(4, low, high, 51_000, 443)[..4],
            &client
        );
        assert_eq!(
            super::server_of(4, low, 51_000, high, 443),
            Some((IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 443))
        );
        assert_eq!(
            super::server_of(4, low, 443, high, 51_000),
            Some((IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 443))
        );

        // Нестандартный серверный порт 8443 теперь тоже даёт цель.
        let event = r2o_core::control::HelloEvent {
            key: hello_key(4, &client, &server, 40_000, 8443),
            host: Some(b"example.com".to_vec()),
            shape: Some(super::SHAPE_MODERN),
            r2o_wire_len: None,
            quic_snapshot: None,
            tcp_has_timestamp: None,
            tcp_client_is_low: None,
        };
        let target = DiscoveryTarget::from_event(&event).unwrap();
        assert_eq!(target.endpoint, "198.51.100.20:8443");
        assert_eq!(target.host, "example.com");

        let event = r2o_core::control::HelloEvent {
            key: hello_key(4, &client, &server, 8443, 40_000),
            host: Some(b"example.com".to_vec()),
            shape: Some(super::SHAPE_MODERN),
            r2o_wire_len: None,
            quic_snapshot: None,
            tcp_has_timestamp: None,
            tcp_client_is_low: None,
        };
        let target = DiscoveryTarget::from_event(&event).unwrap();
        assert_eq!(target.endpoint, "192.0.2.10:8443");

        let event = r2o_core::control::HelloEvent {
            key: hello_key(4, &client, &server, 443, 443),
            host: Some(b"example.com".to_vec()),
            shape: Some(super::SHAPE_MODERN),
            r2o_wire_len: None,
            quic_snapshot: None,
            tcp_has_timestamp: None,
            tcp_client_is_low: None,
        };
        let target = DiscoveryTarget::from_event(&event).unwrap();
        assert_eq!(target.endpoint, "192.0.2.10:443");
    }

    #[test]
    fn unspecified_event_with_host_resolves_to_family_address() {
        use super::{DiscoveryTarget, resolve_unspecified_endpoint_with};

        let unspecified4 = [0_u8; 4];
        let event = r2o_core::control::HelloEvent {
            key: hello_key(4, &unspecified4, &unspecified4, 40_000, 443),
            host: Some(b"example.com".to_vec()),
            shape: Some(SHAPE_MODERN),
            r2o_wire_len: None,
            quic_snapshot: None,
            tcp_has_timestamp: None,
            tcp_client_is_low: None,
        };
        let target = DiscoveryTarget::from_event(&event).unwrap();
        assert_eq!(target.endpoint, "0.0.0.0:443");
        let resolved = resolve_unspecified_endpoint_with(&target, |host, port, family| {
            assert_eq!(host, "example.com");
            assert_eq!(port, 443);
            assert_eq!(family, 4);
            Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
        })
        .unwrap();
        assert_eq!(resolved.endpoint, "93.184.216.34:443");

        // IPv6 unspecified: `server_of` даёт `::`, резолв — в AAAA.
        let unspecified6 = [0_u8; 16];
        let event = r2o_core::control::HelloEvent {
            key: hello_key(6, &unspecified6, &unspecified6, 40_000, 443),
            host: Some(b"example.com".to_vec()),
            shape: Some(SHAPE_MODERN),
            r2o_wire_len: None,
            quic_snapshot: None,
            tcp_has_timestamp: None,
            tcp_client_is_low: None,
        };
        let target = DiscoveryTarget::from_event(&event).unwrap();
        assert_eq!(target.endpoint, "[::]:443");
        let resolved = resolve_unspecified_endpoint_with(&target, |_, _, family| {
            assert_eq!(family, 6);
            Ok(vec![IpAddr::V6(
                "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
            )])
        })
        .unwrap();
        assert_eq!(
            resolved.endpoint,
            "[2606:2800:220:1:248:1893:25c8:1946]:443"
        );

        // Конкретный адрес не трогается и резолвер не зовётся.
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut concrete = DiscoveryTarget::from_event(&r2o_core::control::HelloEvent {
            key: hello_key(4, &client, &server, 40_000, 443),
            host: Some(b"example.com".to_vec()),
            shape: Some(SHAPE_MODERN),
            r2o_wire_len: None,
            quic_snapshot: None,
            tcp_has_timestamp: None,
            tcp_client_is_low: None,
        })
        .unwrap();
        let untouched = resolve_unspecified_endpoint_with(&concrete, |_, _, _| {
            panic!("резолвер не должен зваться для конкретного IP")
        })
        .unwrap();
        assert_eq!(untouched, concrete);
        concrete.endpoint = "198.51.100.20:8443".into();
        assert_eq!(
            resolve_unspecified_endpoint_with(&concrete, |_, _, _| {
                panic!("резолвер не должен зваться для конкретного IP")
            })
            .unwrap()
            .endpoint,
            "198.51.100.20:8443"
        );

        // Ошибка резолва обязана вернуть Err, а не оставить 0.0.0.0.
        let failed = resolve_unspecified_endpoint_with(&target, |_, _, _| {
            Err("dial tcp: Name or service not known".to_string())
        });
        assert_eq!(
            failed,
            Err("dial tcp: Name or service not known".to_string())
        );
        let empty = resolve_unspecified_endpoint_with(&target, |_, _, _| Ok(Vec::new()));
        assert!(empty.is_err());
    }

    #[test]
    fn quic_direct_clear_marks_then_removes_binding() {
        use super::{DiscoveryTarget, update_direct_clear_bindings};
        use crate::catalog::{Binding, BoxRecord, Catalog};
        use r2o_core::control::SHAPE_QUIC;
        use std::time::{Duration, Instant};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "doq.example".into(),
            endpoint: "198.51.100.90:853".into(),
            family: 4,
            shape: SHAPE_QUIC,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    enabled: true,
                    level: 3,
                    transport: 17,
                    family: 4,
                    shape: SHAPE_QUIC,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let mono = Instant::now();
        let first = update_direct_clear_bindings(&mut catalog, &target, 100, mono);
        assert_eq!(first.marked, 1);
        assert!(first.delete_runtime);
        assert!(catalog.boxes[0].bindings[0].recheck_since.is_some());
        let waiting = update_direct_clear_bindings(&mut catalog, &target, 101, mono);
        assert_eq!(waiting.waiting, 1);
        let removed = update_direct_clear_bindings(
            &mut catalog,
            &target,
            102,
            mono + Duration::from_secs(61),
        );
        assert_eq!(removed.removed, 1);
        assert!(catalog.boxes[0].bindings.is_empty());
    }

    #[test]
    fn production_resolver_selects_ipv4_and_ipv6_by_family() {
        use super::{DiscoveryTarget, resolve_unspecified_endpoint_with};

        // Резолвер инжектируется: результат не должен зависеть от
        // /etc/hosts и IPv6-настроек конкретного runner'а.
        let resolve = |_: &str, _: u16, _: u8| {
            Ok(vec![
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ])
        };

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "localhost".into(),
            endpoint: "0.0.0.0:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let resolved = resolve_unspecified_endpoint_with(&target, resolve).unwrap();
        let address: std::net::SocketAddr = resolved.endpoint.parse().unwrap();
        assert_eq!(address.ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(address.port(), 443);

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "localhost".into(),
            endpoint: "[::]:443".into(),
            family: 6,
            shape: SHAPE_MODERN,
        };
        let resolved = resolve_unspecified_endpoint_with(&target, resolve).unwrap();
        let address: std::net::SocketAddr = resolved.endpoint.parse().unwrap();
        assert_eq!(address.ip(), std::net::Ipv6Addr::LOCALHOST);
        assert_eq!(address.port(), 443);
    }

    #[test]
    fn own_first_plan_batches_match_donor_scheduler() {
        use crate::catalog::{Binding, BoxRecord, Catalog, Plan};
        use crate::r2o_fallback::tried_key;

        let mut catalog = Catalog::default();
        let mut tried = Vec::new();
        for row in include_str!("../tests/fixtures/own_first.tsv").lines() {
            if row.starts_with('#') || row.is_empty() {
                continue;
            }
            let columns: Vec<_> = row.split('\t').collect();
            assert_eq!(columns.len(), 14, "fixture row: {row}");
            let box_index = catalog
                .boxes
                .iter()
                .position(|box_record| box_record.id == columns[0])
                .unwrap_or_else(|| {
                    catalog.boxes.push(BoxRecord {
                        id: columns[0].into(),
                        ..BoxRecord::default()
                    });
                    catalog.boxes.len() - 1
                });
            let number = |index: usize| columns[index].parse::<i64>().unwrap();
            let plan_id = columns[1].to_owned();
            let text = columns[2].to_owned();
            catalog.boxes[box_index].plans.push(Plan {
                id: plan_id.clone(),
                proto: "tls".into(),
                text: text.clone(),
                successes: number(3) as i32,
                enabled: number(4) != 0,
                ..Plan::default()
            });
            catalog.boxes[box_index].bindings.push(Binding {
                kind: "name".into(),
                target: "other.example".into(),
                plan_id,
                level: number(6) as i32,
                confirmed: number(12),
                enabled: number(5) != 0,
                transport: number(7) as u8,
                family: number(8) as u8,
                shape: number(9) as u8,
                recheck_since: (number(10) != 0).then_some(100),
                ech_origin: columns[11].into(),
                ..Binding::default()
            });
            if number(13) != 0 {
                tried.push(tried_key(&text));
            }
        }
        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "other.example".into(),
            endpoint: "192.0.2.1:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let planned = std::env::var("R2O_OWN_FIRST_DIFF_PLANNED").is_ok_and(|value| value == "1");
        let bound_plan = planned
            .then(|| own_first_bound_plan_id(&catalog, &target, target.shape))
            .flatten();
        let mut seen = Vec::new();
        let mut output = String::new();
        loop {
            let batch = own_first_plans(
                &catalog,
                &target,
                false,
                bound_plan.as_deref(),
                &tried,
                &seen,
            );
            if batch.is_empty() {
                break;
            }
            for candidate in batch {
                output.push_str(&format!("{}\t{}\n", candidate.box_id, candidate.text));
                seen.push(tried_key(&candidate.text));
            }
        }
        if let Ok(path) = std::env::var("R2O_OWN_FIRST_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
        assert!(
            seen.len() >= 8,
            "the fixture exercises multiple donor batches"
        );
    }

    fn save_own_candidate(record: &mut BoxRecord, text: String, successes: i32) -> &mut Binding {
        let id = format!("plan-{}", record.plans.len());
        record.plans.push(Plan {
            id: id.clone(),
            proto: "tls".into(),
            text,
            enabled: true,
            ..Plan::default()
        });
        record.bindings.push(Binding {
            kind: "name".into(),
            target: "saved.example".into(),
            plan_id: id,
            level: 3,
            enabled: true,
            transport: 6,
            family: 4,
            shape: SHAPE_MODERN,
            successes,
            ..Binding::default()
        });
        record.bindings.last_mut().unwrap()
    }

    // Repeated calls to the original one-batch selector are the oracle. Tried
    // can grow only from the current batch, which is already recorded as seen.
    fn compare_own_batches(
        catalog: &Catalog,
        target: &DiscoveryTarget,
        ech_replay: bool,
        bound: Option<&str>,
        initial_tried: &[u64],
        initial_seen: &[u64],
        stop_after: Option<usize>,
    ) -> Vec<String> {
        use crate::r2o_fallback::tried_key;

        let mut prepared = super::OwnFirstBatches::new(
            catalog,
            target,
            ech_replay,
            bound,
            initial_tried,
            initial_seen,
        );
        let mut seen = initial_seen.to_vec();
        let mut tried = initial_tried.to_vec();
        let mut reference_seen = seen.clone();
        let mut reference_tried = tried.clone();
        let mut offered = Vec::new();
        let mut attempts = 0;
        loop {
            let expected = own_first_plans(
                catalog,
                target,
                ech_replay,
                bound,
                &reference_tried,
                &reference_seen,
            );
            let actual = prepared.next_batch();
            assert_eq!(actual.len(), expected.len());
            if expected.is_empty() {
                break;
            }
            for (actual, expected) in actual.iter().zip(&expected) {
                assert_eq!(actual.box_id, expected.box_id);
                assert_eq!(actual.plan.id, expected.plan_id);
                assert_eq!(actual.plan.text, expected.text);
                assert_eq!(actual.key, tried_key(&expected.text));
                seen.push(actual.key);
                reference_seen.push(tried_key(&expected.text));
                offered.push(actual.plan.text.clone());
            }
            assert_eq!(seen, reference_seen);
            for (actual, expected) in actual.iter().zip(&expected) {
                if stop_after == Some(attempts) {
                    // An early success or cancellation leaves the suffix of
                    // an offered batch in seen, without adding it to tried.
                    assert!(attempts < offered.len());
                    assert_eq!(tried, reference_tried);
                    return offered;
                }
                if attempts % 3 == 1 {
                    tried.push(actual.key);
                    reference_tried.push(tried_key(&expected.text));
                }
                attempts += 1;
            }
            assert_eq!(tried, reference_tried);
        }
        offered
    }

    #[test]
    fn prepared_own_batches_match_history_aliases_and_batch_boundaries() {
        use crate::r2o_fallback::tried_key;
        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "new.example".into(),
            endpoint: "192.0.2.10:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let mut record = BoxRecord::default();
        for index in 0..520 {
            save_own_candidate(
                &mut record,
                format!("# alias {index}\nr2o-plan 1 10\nproto tcp tls\nsplit payload_start 3\n"),
                4000 - index,
            );
        }
        for (rank, comment, header) in [
            (3200, "r2o-plan", "d2k-plan"),
            (3199, "d2k-plan", "r2o-plan"),
            (8, "d2k-plan", "d2k-plan"),
        ] {
            save_own_candidate(
                &mut record,
                format!("# {comment}\n{header} 1 10\nproto tcp tls\nsplit payload_start bogus\n"),
                rank,
            );
        }
        for index in 4..300 {
            save_own_candidate(
                &mut record,
                format!("r2o-plan 1 10\nproto tcp tls\nsplit payload_start {index}\n"),
                3000 - index,
            );
        }
        let duplicate = record.plans[0].text.clone();
        save_own_candidate(&mut record, duplicate, 1);
        let mut catalog = Catalog {
            boxes: vec![record],
            ..Catalog::default()
        };
        let offered = compare_own_batches(&catalog, &target, false, None, &[], &[], None);
        assert_eq!(offered.len(), 256);
        assert_eq!(
            offered.iter().filter(|text| text.contains("bogus")).count(),
            2
        );
        assert_eq!(
            offered
                .iter()
                .filter(|text| text.starts_with("# alias"))
                .count(),
            1
        );

        let seen = [tried_key(&offered[0])];
        let tried = [tried_key(&offered[1])];
        let lead = catalog.boxes[0].plans[540].id.clone();
        let next = compare_own_batches(
            &catalog,
            &target,
            false,
            Some(&lead),
            &tried,
            &seen,
            Some(2),
        );
        assert_eq!(next.len(), 8);
        assert_eq!(next[0], catalog.boxes[0].plans[540].text);
        assert!(
            !next
                .iter()
                .any(|text| text.contains("bogus") || text.starts_with("# alias"))
        );

        let short_history = vec![0; 254];
        assert_eq!(
            compare_own_batches(&catalog, &target, false, None, &[], &short_history, None).len(),
            2
        );
        // Exercise the eager path above the retained rank budget.
        let overflow = super::OwnFirstBatches::DEFERRED_BYTES
            / std::mem::size_of::<Option<super::OwnPlanIndex>>();
        for index in 0..overflow {
            save_own_candidate(&mut catalog.boxes[0], format!("# other {index}\n"), 1);
        }
        assert_eq!(
            compare_own_batches(&catalog, &target, false, None, &[], &[], None),
            offered
        );
    }

    #[test]
    fn prepared_own_batches_are_scoped_to_snapshot_profile_and_binding_kind() {
        use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_QUIC};
        let mut target = DiscoveryTarget {
            tcp_profile: 2,
            host: "new.example".into(),
            endpoint: "192.0.2.10:443".into(),
            family: 6,
            shape: SHAPE_ECH_TCP,
        };
        let mut record = BoxRecord::default();
        for index in 0..52 {
            let binding = save_own_candidate(&mut record, format!("# plan {index}\n"), 100 + index);
            binding.shape = SHAPE_ECH_TCP;
            binding.family = 6;
            binding.tcp_profile = 2;
            binding.ech_origin = "witness.example".into();
            match index % 6 {
                0 => binding.kind = "tcpord".into(),
                1 => binding.kind = "raw".into(),
                2 => binding.family = 4,
                3 => binding.tcp_profile = 1,
                4 => binding.recheck_since = Some(0),
                _ => {}
            }
        }
        let mut catalog = Catalog {
            boxes: vec![record],
            ..Catalog::default()
        };
        let offered = compare_own_batches(&catalog, &target, true, None, &[], &[], None);
        assert_eq!(offered.len(), 8);
        assert!(offered.iter().all(|text| {
            text.trim()
                .rsplit_once(' ')
                .unwrap()
                .1
                .parse::<usize>()
                .unwrap()
                % 6
                == 5
        }));
        assert!(compare_own_batches(&catalog, &target, false, None, &[], &[], None).is_empty());

        let snapshot = catalog.clone();
        target.shape = SHAPE_QUIC;
        let binding = save_own_candidate(&mut catalog.boxes[0], "# fresh QUIC\n".into(), 1000);
        binding.shape = SHAPE_QUIC;
        binding.transport = 17;
        binding.family = 6;
        binding.verified_by = 1;
        catalog.boxes[0].plans.last_mut().unwrap().proto = "quic".into();
        assert!(compare_own_batches(&snapshot, &target, false, None, &[], &[], None).is_empty());
        assert_eq!(
            compare_own_batches(&catalog, &target, false, None, &[], &[], None),
            ["# fresh QUIC\n"]
        );
    }

    #[test]
    fn own_first_deadline_precedes_late_verified_and_challenge_results() {
        let mut output = String::new();
        for (label, elapsed_ms, verified, challenge) in [
            ("on_time_verified", 600_000_u64, true, false),
            ("late_verified", 600_001, true, false),
            ("on_time_challenge", 600_000, false, true),
            ("late_challenge", 600_001, false, true),
        ] {
            let phase_time_available = elapsed_ms <= 600_000;
            let action = own_first_result_action(phase_time_available, verified, challenge);
            let accepted = action == OwnFirstResultAction::Accept;
            let continue_full = action == OwnFirstResultAction::ContinueFullClassifier;
            output.push_str(&format!(
                "{label}:accepted={},continue_full={}\n",
                u8::from(accepted),
                u8::from(continue_full)
            ));
        }
        if let Ok(path) = std::env::var("R2O_OWN_FIRST_DEADLINE_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert_eq!(
            output,
            concat!(
                "on_time_verified:accepted=1,continue_full=0\n",
                "late_verified:accepted=0,continue_full=1\n",
                "on_time_challenge:accepted=0,continue_full=0\n",
                "late_challenge:accepted=0,continue_full=1\n",
            )
        );
    }

    #[test]
    fn ech_witness_search_retries_challenged_names_after_unchallenged_names() {
        let candidates = ["u1", "challenged-c1", "u2"].map(str::to_owned);
        let challenged = ["challenged-c1".to_owned()];
        let order = r2o_ech_witness_challenge_order(&candidates, &challenged);
        let selected = order
            .iter()
            .find(|name| {
                matches!(name.as_str(), "u1" | "u2")
                    .then_some("other.example")
                    .or_else(|| (name.as_str() == "challenged-c1").then_some("public.example"))
                    == Some("public.example")
            })
            .map(String::as_str)
            .unwrap_or("none");
        let output = format!("witnesses:chosen={selected}\n");
        if let Ok(path) = std::env::var("R2O_ECH_WITNESS_ORDER_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert_eq!(order, ["u1", "u2", "challenged-c1"]);
        assert_eq!(output, "witnesses:chosen=challenged-c1\n");
    }

    #[test]
    fn known_plan_candidates_match_donor_scheduler() {
        use crate::catalog::{BoxRecord, Catalog, Fingerprint, Plan, Signal};
        use crate::r2o_fallback::tried_key;

        struct Case {
            id: String,
            catalog: Catalog,
            observed: Fingerprint,
            transport: u8,
            tried: Vec<u64>,
        }
        let mut cases: Vec<Case> = Vec::new();
        for row in include_str!("../tests/fixtures/known_plans.tsv").lines() {
            if row.starts_with('#') || row.is_empty() {
                continue;
            }
            let columns: Vec<_> = row.split('\t').collect();
            assert_eq!(columns.len(), 21, "fixture row: {row}");
            let number = |index: usize| columns[index].parse::<i32>().unwrap();
            let index = cases
                .iter()
                .position(|case| case.id == columns[0])
                .unwrap_or_else(|| {
                    cases.push(Case {
                        id: columns[0].into(),
                        catalog: Catalog::default(),
                        observed: Fingerprint {
                            method: number(20),
                            signals: Vec::new(),
                        },
                        transport: number(17) as u8,
                        tried: Vec::new(),
                    });
                    cases.len() - 1
                });
            let case = &mut cases[index];
            assert_eq!(
                case.transport,
                number(17) as u8,
                "fixture case: {}",
                case.id
            );
            assert_eq!(
                case.observed.method,
                number(20),
                "fixture case: {}",
                case.id
            );
            if columns[1].is_empty() {
                continue;
            }
            let box_index = case
                .catalog
                .boxes
                .iter()
                .position(|box_record| box_record.id == columns[1])
                .unwrap_or_else(|| {
                    case.catalog.boxes.push(BoxRecord {
                        id: columns[1].into(),
                        fingerprint: Fingerprint {
                            method: crate::catalog::FINGERPRINT_METHOD,
                            signals: Vec::new(),
                        },
                        ..BoxRecord::default()
                    });
                    case.catalog.boxes.len() - 1
                });
            let box_record = &mut case.catalog.boxes[box_index];
            box_record.fingerprint.method = number(19);
            if !columns[2].is_empty() {
                if !box_record.plans.iter().any(|plan| plan.id == columns[2]) {
                    box_record.plans.push(Plan {
                        id: columns[2].into(),
                        proto: columns[3].into(),
                        text: columns[4].into(),
                        successes: number(5),
                        enabled: number(6) != 0,
                        ..Plan::default()
                    });
                }
                if number(18) != 0 {
                    case.tried.push(tried_key(columns[4]));
                }
            }
            let signal = |kind: &str, ttl, tos, ipid, volume| {
                (kind != "-").then(|| Signal {
                    kind: kind.into(),
                    ttl,
                    tos,
                    ipid,
                    volume,
                    seen: 1,
                    ..Signal::default()
                })
            };
            if let Some(signal) = signal(
                columns[7],
                number(8) as u8,
                number(9) as u8,
                number(10) as u16,
                number(11),
            ) {
                box_record.fingerprint.signals.push(signal);
            }
            if let Some(signal) = signal(
                columns[12],
                number(13) as u8,
                number(14) as u8,
                number(15) as u16,
                number(16),
            ) {
                case.observed.merge_observed(&Fingerprint {
                    method: crate::catalog::FINGERPRINT_METHOD,
                    signals: vec![signal],
                });
            }
        }

        let mut output = String::new();
        for case in cases {
            let target = DiscoveryTarget {
                tcp_profile: 0,
                host: case.id.clone(),
                endpoint: "192.0.2.1:443".into(),
                family: 4,
                shape: if case.transport == 17 {
                    r2o_core::control::SHAPE_QUIC
                } else {
                    SHAPE_MODERN
                },
            };
            for candidate in known_plans(&case.catalog, &target, &case.observed, &case.tried) {
                output.push_str(&format!(
                    "{}\t{}\t{}\n",
                    case.id, candidate.box_id, candidate.text
                ));
            }
            if case.id == "empty" {
                assert!(case.observed.signals.is_empty());
            }
        }
        if let Ok(path) = std::env::var("R2O_KNOWN_PLANS_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn r2o_ech_свидетели_сохраняют_приоритет_каталога_и_семейства() {
        use crate::catalog::{Binding, BoxRecord, Catalog};

        fn binding(target: &str, origin: &str, family: u8, confirmed: i64) -> Binding {
            Binding {
                kind: "name".into(),
                target: target.into(),
                ech_origin: origin.into(),
                level: 3,
                confirmed,
                enabled: true,
                transport: 6,
                family,
                ..Binding::default()
            }
        }

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "cloudflare-ech.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: r2o_core::control::SHAPE_ECH_TCP,
        };
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![
                    binding(&target.host, "family-witness.example", 4, 50),
                    binding(&target.host, "other-family.example", 6, 40),
                    binding("other-target.example", "third-witness.example", 6, 30),
                    binding("new-target.example", "", 4, 200),
                    binding("old-target.example", "", 6, 100),
                ],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };

        assert_eq!(
            r2o_ech_witness_candidates(&catalog, &target, &[]),
            [
                "family-witness.example",
                "other-family.example",
                "third-witness.example",
                "new-target.example",
                "old-target.example",
            ]
        );
    }

    #[test]
    fn современная_привязка_покрывает_ech_и_снятая_с_проверки_не_покрывает() {
        use crate::catalog::{Binding, BoxRecord, Catalog};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_ECH_TCP,
        };
        let binding = Binding {
            kind: "name".into(),
            target: target.host.clone(),
            level: 3,
            enabled: true,
            transport: 6,
            family: 4,
            shape: SHAPE_MODERN,
            ..Binding::default()
        };
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![binding.clone()],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        assert!(super::has_covering_binding(&catalog, &target));

        let mut recheck = binding;
        recheck.recheck_since = Some(1);
        let recheck_catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![recheck],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        assert!(!super::has_covering_binding(&recheck_catalog, &target));
    }

    #[test]
    fn suspect_берёт_профиль_из_события_а_не_из_сохранённого_hello() {
        use crate::catalog::{Binding, BoxRecord, Catalog};

        // Цель помнит TCP-метку времени из HELLO, а SUSPECT принёс базовую
        // форму без профиля — как C `binding_covering(ev->client_shape)`.
        let target = DiscoveryTarget {
            tcp_profile: r2o_core::control::TCP_PROFILE_TS,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    level: 3,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: SHAPE_MODERN,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        assert!(!super::has_covering_binding(&catalog, &target));
        assert!(super::has_covering_binding_for_shape(
            &catalog,
            &target,
            SHAPE_MODERN,
            r2o_core::control::TCP_PROFILE_UNKNOWN
        ));
    }

    #[test]
    fn сохранённый_tcp_контекст_покрывает_базовую_форму_того_же_профиля() {
        use crate::catalog::{Binding, BoxRecord, Catalog};
        use r2o_core::control::{SHAPE_MODERN_TS, TCP_PROFILE_NO_TS, TCP_PROFILE_TS};

        let mut target = DiscoveryTarget {
            tcp_profile: TCP_PROFILE_TS,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        for stored_profile in [0, TCP_PROFILE_TS] {
            let catalog = Catalog {
                boxes: vec![BoxRecord {
                    bindings: vec![Binding {
                        kind: "name".into(),
                        target: target.host.clone(),
                        level: 3,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: SHAPE_MODERN_TS,
                        tcp_profile: stored_profile,
                        ..Binding::default()
                    }],
                    ..BoxRecord::default()
                }],
                ..Catalog::default()
            };
            assert!(super::has_covering_binding(&catalog, &target));
            assert!(!super::has_covering_binding_for_shape(
                &catalog,
                &target,
                SHAPE_MODERN,
                TCP_PROFILE_NO_TS,
            ));
            target.shape = SHAPE_ECH_TCP;
            assert!(super::has_covering_binding(&catalog, &target));
            target.shape = SHAPE_MODERN;
        }
    }

    #[test]
    fn measured_binding_берёт_профиль_цели_а_не_базовую_форму() {
        use crate::catalog::Catalog;

        let target = DiscoveryTarget {
            tcp_profile: r2o_core::control::TCP_PROFILE_TS,
            host: "profile.example.com".into(),
            endpoint: "198.51.100.20:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let mut catalog = Catalog::default();
        super::add_measured_binding_with_fingerprint(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n",
            100,
            2,
            None,
        )
        .unwrap();
        let binding = &catalog.boxes[0].bindings[0];
        assert_eq!(binding.tcp_profile, r2o_core::control::TCP_PROFILE_TS);
    }

    #[test]
    fn direct_clear_ech_не_трогает_modern_привязку() {
        use crate::catalog::{Binding, BoxRecord, Catalog};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "discord.com".into(),
            endpoint: "198.51.100.81:443".into(),
            family: 4,
            shape: SHAPE_ECH_TCP,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    level: 3,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: SHAPE_MODERN,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        // C `clear_binding_matches`: измеренная форма ECH (6) не подходит к
        // MODERN (1), поэтому прямой проход ECH эту привязку не помечает.
        let update = super::update_direct_clear_bindings(
            &mut catalog,
            &target,
            100,
            std::time::Instant::now(),
        );
        assert_eq!(update.marked, 0);
        assert!(!update.delete_runtime);
        assert_eq!(catalog.boxes[0].bindings[0].recheck_since, None);
    }

    #[test]
    fn неподтверждённый_ech_offer_переходит_на_обычную_форму_tls13() {
        let mut target = DiscoveryTarget {
            tcp_profile: 0,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_ECH_TCP,
        };
        assert!(super::regrade_ech_grease(&mut target));
        assert_eq!(target.shape, SHAPE_MODERN);
        assert!(!super::regrade_ech_grease(&mut target));
    }

    #[test]
    fn r2o_ech_свидетели_ставят_свежие_имена_по_приоритету_адреса() {
        use crate::catalog::{Binding, BoxRecord, Catalog};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "cloudflare-ech.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: r2o_core::control::SHAPE_ECH_TCP,
        };
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "own.example".into(),
                    level: 3,
                    confirmed: 100,
                    enabled: true,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };

        let recent_names = vec![
            ("same-address.example".into(), true),
            ("other-address.example".into(), false),
        ];
        assert_eq!(
            r2o_ech_witness_candidates(&catalog, &target, &recent_names),
            [
                "same-address.example",
                "own.example",
                "other-address.example"
            ]
        );
    }

    fn response() -> HttpResponseEvent {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 80]);
        key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&80_u16.to_be_bytes());
        key[37] = 6;
        HttpResponseEvent {
            key,
            code: 4,
            host: b"Example.com".to_vec(),
            execution_id: 0,
            plan_id: [0; 16],
            trial_id: [0; 16],
            request_ms: 0,
            path: b"/watch/42".to_vec(),
            binding: BindingContext {
                generation: 0,
                kind: 0,
                family: 0,
                shape: 0,
                temporary: false,
                epoch: [0; 16],
            },
            status: 200,
            body_bytes: 1024,
            request_no: 1,
        }
    }

    #[test]
    fn response_cut_target_uses_the_http_server_and_safe_original_path() {
        let event = response();
        let target = DiscoveryTarget::from_http_response(&event).unwrap();

        assert_eq!(target.host, "example.com");
        assert_eq!(target.endpoint, "198.51.100.80:80");
        assert_eq!(target.family, 4);
        assert_eq!(target.shape, SHAPE_HTTP);
        assert_eq!(event.path, b"/watch/42");
        assert_eq!(
            target
                .endpoint
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .ip(),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 80))
        );
    }

    #[test]
    fn профильная_привязка_отличается_от_проверенной_живыми_байтами() {
        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: r2o_core::control::SHAPE_MODERN,
        };
        let mut catalog = crate::catalog::Catalog::default();
        super::add_measured_binding(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n",
            100,
        )
        .unwrap();
        catalog.boxes[0].bindings[0].level = 3;

        assert!(super::has_usable_binding(&catalog, &target));
        assert!(super::has_usable_profile_binding(&catalog, &target));
        catalog.boxes[0].bindings[0].input = 1;
        assert!(!super::has_usable_profile_binding(&catalog, &target));
    }

    #[test]
    fn пригодный_план_не_подавляет_поиск_для_другого_tcp_профиля() {
        use r2o_core::control::{SHAPE_MODERN_TS, TCP_PROFILE_NO_TS, TCP_PROFILE_TS};

        let mut target = DiscoveryTarget {
            tcp_profile: TCP_PROFILE_TS,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let mut catalog = crate::catalog::Catalog::default();
        super::add_measured_binding(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n",
            100,
        )
        .unwrap();
        catalog.boxes[0].bindings[0].level = 3;

        assert!(super::has_usable_profile_binding(&catalog, &target));
        target.tcp_profile = TCP_PROFILE_NO_TS;
        assert!(!super::has_usable_binding(&catalog, &target));
        catalog.boxes[0].bindings[0].shape = SHAPE_MODERN_TS;
        target.tcp_profile = TCP_PROFILE_TS;
        assert!(super::has_usable_profile_binding(&catalog, &target));

        catalog.boxes[0].bindings[0].shape = SHAPE_MODERN;
        catalog.boxes[0].bindings[0].tcp_profile = 0;
        assert!(!super::has_usable_binding(&catalog, &target));
        assert!(super::has_usable_profile_binding(&catalog, &target));
    }

    #[test]
    fn ech_предложение_сохраняет_подтверждённый_tls_план_формой_ech() {
        // C-оракул: record_shape ECH-задачи — D2K_LINK_SHAPE_ECH_TCP,
        // bind_confirmed пишет привязку этой формой. Сохранение не должно
        // отвергать цель только за то, что клиент предложил ECH.
        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "gateway.discord.gg".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_ECH_TCP,
        };
        let mut catalog = crate::catalog::Catalog::default();
        let plan_id = super::add_measured_binding_with_fingerprint(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n",
            100,
            2,
            None,
        )
        .unwrap();

        assert!(!plan_id.is_empty());
        {
            let binding = &catalog.boxes[0].bindings[0];
            assert_eq!(binding.target, "gateway.discord.gg");
            assert_eq!(binding.shape, SHAPE_ECH_TCP);
            assert_eq!(binding.input, 2);
            assert_eq!(binding.successes, 1);
            assert_eq!(binding.level, 2);
        }
        assert!(!super::has_usable_binding(&catalog, &target));

        super::add_measured_binding_with_fingerprint(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n",
            101,
            2,
            None,
        )
        .unwrap();
        let binding = &catalog.boxes[0].bindings[0];
        assert_eq!(binding.successes, 2);
        assert_eq!(binding.level, 3);
        assert!(super::has_usable_binding(&catalog, &target));
    }

    #[test]
    fn provisional_binding_promotes_after_second_confirmation() {
        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "provisional.example.org".into(),
            endpoint: "198.51.100.81:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let plan_a = "r2o-plan 1 11\nid 11111111111111111111111111111111\nproto tcp tls\nsplit sni_middle +0\n";
        let mut catalog = crate::catalog::Catalog::default();
        super::add_measured_binding_with_fingerprint(&mut catalog, &target, plan_a, 100, 2, None)
            .unwrap();
        assert_eq!(catalog.boxes[0].bindings[0].level, 2);
        assert_eq!(catalog.boxes[0].bindings[0].successes, 1);
        super::add_measured_binding_with_fingerprint(&mut catalog, &target, plan_a, 101, 2, None)
            .unwrap();
        assert_eq!(catalog.boxes[0].bindings[0].level, 3);
        assert_eq!(catalog.boxes[0].bindings[0].successes, 2);
    }

    #[test]
    fn client_input_binding_is_strong_immediately() {
        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "client.example.org".into(),
            endpoint: "198.51.100.82:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let mut catalog = crate::catalog::Catalog::default();
        super::add_measured_binding_with_fingerprint(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 33333333333333333333333333333333\nproto tcp tls\nsplit sni_middle +0\n",
            100,
            super::R2O_INPUT_CLIENT,
            None,
        )
        .unwrap();
        assert_eq!(catalog.boxes[0].bindings[0].level, 3);
        assert!(super::has_usable_binding(&catalog, &target));
    }

    #[test]
    fn подтверждение_известной_коробки_принимает_чужой_отпечаток_без_смешивания_identity() {
        use crate::catalog::{BoxRecord, Catalog, Fingerprint, Signal};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "updates.discord.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "known-box".into(),
                fingerprint: Fingerprint {
                    method: 2,
                    signals: vec![
                        Signal {
                            kind: "rx-volume".into(),
                            volume: 16,
                            seen: 3,
                            packets: 10,
                            ..Signal::default()
                        },
                        Signal {
                            kind: "rst".into(),
                            ttl: 128,
                            ..Signal::default()
                        },
                    ],
                },
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let observed = Fingerprint {
            method: 2,
            signals: vec![
                Signal {
                    kind: "rx-volume".into(),
                    volume: 16,
                    seen: 1,
                    packets: 22,
                    ..Signal::default()
                },
                Signal {
                    kind: "rst".into(),
                    ttl: 64,
                    ttl_delta: 63,
                    ..Signal::default()
                },
            ],
        };

        super::add_measured_binding_with_fingerprint_in_box(
            &mut catalog,
            &target,
            "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n",
            100,
            1,
            Some(&observed),
            Some("known-box"),
        )
        .unwrap();

        assert_eq!(catalog.boxes.len(), 1);
        assert_eq!(catalog.boxes[0].id, "known-box");
        assert_eq!(catalog.boxes[0].bindings[0].target, "updates.discord.com");
        let volume = catalog.boxes[0]
            .fingerprint
            .signals
            .iter()
            .find(|signal| signal.kind == "rx-volume")
            .unwrap();
        assert_eq!(volume.packets, 22);
        // C `bind_confirmed` обновляет у заведённой коробки только бюджет
        // пакетов RX-объёма; счётчик встреч `seen` не растёт.
        assert_eq!(volume.seen, 3);
        let rst = catalog.boxes[0]
            .fingerprint
            .signals
            .iter()
            .find(|signal| signal.kind == "rst")
            .unwrap();
        assert_eq!(rst.ttl, 128, "identity чужого замера не перезаписывается");
    }

    #[test]
    fn прямой_проход_помечает_привязку_ech_цели() {
        use super::update_direct_clear_bindings;
        use crate::catalog::{Binding, BoxRecord, Catalog};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "gateway.discord.gg".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_ECH_TCP,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: SHAPE_ECH_TCP,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };

        let result =
            update_direct_clear_bindings(&mut catalog, &target, 100, std::time::Instant::now());

        assert_eq!(result.marked, 1);
        assert_eq!(result.removed, 0);
        assert!(result.delete_runtime);
        assert_eq!(catalog.boxes[0].bindings[0].recheck_since, Some(100));
    }

    #[test]
    fn measured_volume_plan_updates_only_its_unambiguous_compatible_box() {
        use crate::catalog::{BoxRecord, Fingerprint, Signal};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: r2o_core::control::SHAPE_MODERN,
        };
        let observed = Fingerprint {
            method: 2,
            signals: vec![Signal {
                kind: "rx-volume".into(),
                volume: 19,
                seen: 1,
                packets: 22,
                ..Signal::default()
            }],
        };
        let mut catalog = crate::catalog::Catalog {
            boxes: vec![BoxRecord {
                id: "rx-volume-16kb".into(),
                fingerprint: Fingerprint {
                    method: 2,
                    signals: vec![Signal {
                        kind: "rx-volume".into(),
                        volume: 16,
                        seen: 3,
                        packets: 30,
                        ..Signal::default()
                    }],
                },
                ..BoxRecord::default()
            }],
            ..crate::catalog::Catalog::default()
        };
        let text = "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +8\n";
        super::add_measured_binding_with_fingerprint(
            &mut catalog,
            &target,
            text,
            100,
            2,
            Some(&observed),
        )
        .unwrap();

        assert_eq!(catalog.boxes.len(), 1);
        assert_eq!(catalog.boxes[0].id, "rx-volume-16kb");
        let saved = &catalog.boxes[0].fingerprint.signals[0];
        assert_eq!(saved.volume, 16);
        // C `bind_confirmed` не увеличивает `seen` при обновлении бюджета
        // пакетов уже заведённой коробки.
        assert_eq!(saved.seen, 3);
        assert_eq!(saved.packets, 22);
        assert_eq!(catalog.boxes[0].plans.len(), 1);

        let mut ambiguous = catalog.clone();
        ambiguous.boxes.push(BoxRecord {
            id: "rx-volume-20kb".into(),
            fingerprint: Fingerprint {
                method: 2,
                signals: vec![Signal {
                    kind: "rx-volume".into(),
                    volume: 20,
                    seen: 1,
                    packets: 18,
                    ..Signal::default()
                }],
            },
            ..BoxRecord::default()
        });
        let another_target = DiscoveryTarget {
            tcp_profile: 0,
            host: "other.example.com".into(),
            ..target
        };
        super::add_measured_binding_with_fingerprint(
            &mut ambiguous,
            &another_target,
            "r2o-plan 1 11\nid 11111111111111111111111111111111\nproto tcp tls\nsplit sni_middle +9\n",
            101,
            2,
            Some(&observed),
        )
        .unwrap();
        assert_eq!(ambiguous.boxes.len(), 3);
        assert_eq!(ambiguous.boxes[0].plans.len(), 1);
        assert_eq!(ambiguous.boxes[1].plans.len(), 0);
        assert_eq!(ambiguous.boxes[2].fingerprint.signals[0].volume, 19);
        assert_eq!(ambiguous.boxes[2].plans.len(), 1);
    }

    #[test]
    fn measured_known_plan_keeps_the_box_that_supplied_it() {
        use crate::catalog::{BoxRecord, Fingerprint, Plan, Signal};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: r2o_core::control::SHAPE_MODERN,
        };
        let observed = Fingerprint {
            method: 2,
            signals: vec![Signal {
                kind: "rx-volume".into(),
                volume: 19,
                seen: 1,
                packets: 22,
                ..Signal::default()
            }],
        };
        let plan_a_id = "aa".repeat(16);
        let plan_b_id = "bb".repeat(16);
        let plan_text =
            |id: &str| format!("r2o-plan 1 11\nid {id}\nproto tcp tls\nsplit sni_middle +8\n");
        let mut catalog = crate::catalog::Catalog {
            boxes: vec![
                BoxRecord {
                    id: "box-a".into(),
                    fingerprint: Fingerprint {
                        method: 2,
                        signals: vec![Signal {
                            kind: "rx-volume".into(),
                            volume: 16,
                            seen: 1,
                            ..Signal::default()
                        }],
                    },
                    plans: vec![Plan {
                        id: plan_a_id.clone(),
                        proto: "tls".into(),
                        text: plan_text(&plan_a_id),
                        enabled: true,
                        ..Plan::default()
                    }],
                    ..BoxRecord::default()
                },
                BoxRecord {
                    id: "box-b".into(),
                    fingerprint: Fingerprint {
                        method: 2,
                        signals: vec![Signal {
                            kind: "rx-volume".into(),
                            volume: 20,
                            seen: 1,
                            ..Signal::default()
                        }],
                    },
                    plans: vec![Plan {
                        id: plan_b_id.clone(),
                        proto: "tls".into(),
                        text: plan_text(&plan_b_id),
                        enabled: true,
                        ..Plan::default()
                    }],
                    ..BoxRecord::default()
                },
            ],
            ..crate::catalog::Catalog::default()
        };

        let saved_plan_id = super::add_measured_binding_with_fingerprint_in_box(
            &mut catalog,
            &target,
            &plan_text(&plan_b_id),
            100,
            2,
            Some(&observed),
            Some("box-b"),
        )
        .unwrap();

        assert_eq!(saved_plan_id, plan_b_id);
        assert_eq!(catalog.boxes[0].bindings.len(), 0);
        assert_eq!(catalog.boxes[1].bindings[0].target, target.host);
        assert_eq!(catalog.boxes[1].bindings[0].plan_id, plan_b_id);
        assert_eq!(catalog.boxes[0].fingerprint.signals[0].seen, 1);
        assert_eq!(catalog.boxes[1].fingerprint.signals[0].seen, 1);
    }

    #[test]
    fn bind_confirmed_updates_the_binding_in_place_like_c() {
        use crate::catalog::{Binding, BoxRecord, Plan};

        let mut catalog = crate::catalog::Catalog {
            boxes: vec![BoxRecord {
                id: "box-1".into(),
                created: 10,
                updated: 20,
                plans: vec![Plan {
                    id: "plan-1".into(),
                    proto: "tls".into(),
                    text: "old text".into(),
                    added: 15,
                    successes: 4,
                    enabled: true,
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "example.com".into(),
                    plan_id: "plan-1".into(),
                    level: 5,
                    confirmed: 20,
                    successes: 4,
                    enabled: false,
                    transport: 6,
                    family: 4,
                    // Старый каталог: форма не измерена и совместима с любой.
                    shape: 0,
                    tcp_profile: 0,
                    verified_by: 2,
                    input: 1,
                    probe_path: "/main.css".into(),
                    ech_origin: "edge.example".into(),
                    recheck_since: Some(30),
                    budget: 3,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..crate::catalog::Catalog::default()
        };

        super::bind_confirmed(
            &mut catalog,
            "box-1",
            "plan-1",
            "new text",
            "tls",
            "example.com",
            "name",
            6,
            4,
            1,
            0,
            1,
            2,
            40,
            0,
            "",
            None,
        )
        .unwrap();

        assert_eq!(catalog.boxes.len(), 1);
        assert_eq!(catalog.boxes[0].updated, 40);
        let plan = &catalog.boxes[0].plans[0];
        // C увеличивает только счётчик успехов; текст, протокол и дата
        // добавления плана не переписываются.
        assert_eq!(plan.successes, 5);
        assert_eq!(plan.text, "old text");
        assert_eq!(plan.added, 15);
        let binding = &catalog.boxes[0].bindings[0];
        assert_eq!(catalog.boxes[0].bindings.len(), 1);
        assert_eq!(binding.successes, 5);
        assert_eq!(binding.confirmed, 40);
        assert_eq!(binding.level, 5);
        assert!(!binding.enabled);
        assert_eq!(binding.shape, 1);
        assert_eq!(binding.tcp_profile, 0);
        assert_eq!(binding.verified_by, 1);
        // Вход не откатывается с клиентского на профильный.
        assert_eq!(binding.input, 1);
        assert_eq!(binding.probe_path, "/main.css");
        assert_eq!(binding.ech_origin, "edge.example");
        assert_eq!(binding.recheck_since, None);
        assert_eq!(binding.budget, 3);

        // Смена плана снимает отметку бюджета и добавляет новый план, не
        // трогая прежний.
        super::bind_confirmed(
            &mut catalog,
            "box-1",
            "plan-2",
            "second text",
            "tls",
            "example.com",
            "name",
            6,
            4,
            1,
            0,
            1,
            2,
            50,
            0,
            "",
            None,
        )
        .unwrap();
        let binding = &catalog.boxes[0].bindings[0];
        assert_eq!(binding.plan_id, "plan-2");
        assert_eq!(binding.budget, 0);
        assert_eq!(binding.successes, 6);
        assert_eq!(catalog.boxes[0].plans.len(), 2);
        assert_eq!(catalog.boxes[0].plans[0].successes, 5);
        assert_eq!(catalog.boxes[0].plans[1].successes, 1);
    }

    #[test]
    fn bind_confirmed_keeps_other_boxes_and_creates_success_one_like_c() {
        use crate::catalog::{Binding, BoxRecord};

        let mut catalog = crate::catalog::Catalog {
            boxes: vec![BoxRecord {
                id: "old-box".into(),
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "example.com".into(),
                    plan_id: "plan-1".into(),
                    level: 4,
                    successes: 9,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..crate::catalog::Catalog::default()
        };

        super::bind_confirmed(
            &mut catalog,
            "new-box",
            "plan-1",
            "text",
            "tls",
            "example.com",
            "name",
            6,
            4,
            1,
            0,
            1,
            2,
            60,
            0,
            "",
            None,
        )
        .unwrap();

        // C ищет ключ только в коробке `box_id`; привязка другой коробки
        // остаётся на месте, а новая начинается с одного успеха.
        assert_eq!(catalog.boxes.len(), 2);
        assert_eq!(catalog.boxes[0].bindings[0].successes, 9);
        assert_eq!(catalog.boxes[1].bindings[0].successes, 1);
        assert_eq!(catalog.boxes[1].bindings[0].level, 2);
    }

    #[test]
    fn bind_confirmed_regression() {
        use crate::catalog::{Catalog, Fingerprint, Signal};
        use serde_json::{Value, json};

        fn do_bind(
            catalog: &mut Catalog,
            box_id: &str,
            plan_id: &str,
            text: &str,
            target: &str,
            shape: u8,
            verified_by: u8,
            input: u8,
            at: i64,
            fingerprint: Option<&Fingerprint>,
        ) {
            super::bind_confirmed(
                catalog,
                box_id,
                plan_id,
                text,
                "tls",
                target,
                "name",
                6,
                4,
                shape,
                0,
                verified_by,
                input,
                at,
                0,
                "",
                fingerprint,
            )
            .unwrap();
        }

        fn dump(catalog: &Catalog) -> Value {
            json!({
                "boxes": catalog.boxes.iter().map(|box_record| json!({
                    "id": box_record.id,
                    "created": box_record.created,
                    "updated": box_record.updated,
                    "plans": box_record.plans.iter().map(|plan| json!({
                        "id": plan.id,
                        "proto": plan.proto,
                        "text": plan.text,
                        "added": plan.added,
                        "successes": plan.successes,
                        "enabled": plan.enabled,
                    })).collect::<Vec<_>>(),
                    "bindings": box_record.bindings.iter().map(|binding| json!({
                        "kind": binding.kind,
                        "target": binding.target,
                        "plan_id": binding.plan_id,
                        "level": binding.level,
                        "confirmed": binding.confirmed,
                        "successes": binding.successes,
                        "enabled": binding.enabled,
                        "transport": binding.transport,
                        "family": binding.family,
                        "shape": binding.shape,
                        "tcp_profile": binding.tcp_profile,
                        "verified_by": binding.verified_by,
                        "input": binding.input,
                        "probe_path": binding.probe_path,
                        "ech_origin": binding.ech_origin,
                        "recheck_since": binding.recheck_since.unwrap_or(0),
                        "budget": binding.budget,
                    })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })
        }

        let fingerprint = |packets: u16| Fingerprint {
            method: 2,
            signals: vec![
                Signal {
                    kind: "rx-volume".into(),
                    volume: if packets == 30 { 16 } else { 19 },
                    seen: if packets == 30 { 3 } else { 4 },
                    packets: i32::from(packets),
                    ..Signal::default()
                },
                Signal {
                    kind: "volume".into(),
                    volume: 40,
                    seen: 2,
                    packets: 99,
                    ..Signal::default()
                },
            ],
        };

        let mut catalog = Catalog::default();
        let mut steps = Vec::new();
        do_bind(
            &mut catalog,
            "box-1",
            "plan-1",
            "old text",
            "example.com",
            0,
            2,
            1,
            20,
            None,
        );
        steps.push(json!({"step": "new_binding", "boxes": dump(&catalog)["boxes"]}));
        do_bind(
            &mut catalog,
            "box-1",
            "plan-1",
            "new text",
            "example.com",
            1,
            1,
            2,
            40,
            None,
        );
        steps.push(json!({"step": "update_same_plan", "boxes": dump(&catalog)["boxes"]}));
        {
            let binding = &mut catalog.boxes[0].bindings[0];
            binding.level = 5;
            binding.enabled = false;
            binding.budget = 3;
            binding.recheck_since = Some(30);
            binding.probe_path = "/main.css".into();
            binding.ech_origin = "edge.example".into();
        }
        do_bind(
            &mut catalog,
            "box-1",
            "plan-1",
            "new text",
            "example.com",
            1,
            1,
            1,
            50,
            None,
        );
        steps.push(json!({"step": "update_preserves_state", "boxes": dump(&catalog)["boxes"]}));
        do_bind(
            &mut catalog,
            "box-1",
            "plan-2",
            "second text",
            "example.com",
            1,
            1,
            2,
            60,
            None,
        );
        steps.push(json!({"step": "new_plan_resets_budget", "boxes": dump(&catalog)["boxes"]}));
        do_bind(
            &mut catalog,
            "box-2",
            "plan-1",
            "old text",
            "example.com",
            1,
            1,
            2,
            70,
            None,
        );
        steps.push(json!({"step": "second_box_new_success_one", "boxes": dump(&catalog)["boxes"]}));
        do_bind(
            &mut catalog,
            "box-3",
            "plan-3",
            "text",
            "fp.example.com",
            1,
            1,
            2,
            80,
            Some(&fingerprint(30)),
        );
        steps.push(json!({"step": "fingerprint_seeded", "boxes": dump(&catalog)["boxes"]}));
        do_bind(
            &mut catalog,
            "box-3",
            "plan-3",
            "text",
            "fp.example.com",
            1,
            1,
            2,
            90,
            Some(&fingerprint(22)),
        );
        steps.push(json!({"step": "fingerprint_packets_only", "boxes": dump(&catalog)["boxes"]}));
        do_bind(
            &mut catalog,
            "box-4",
            "plan-4",
            "text",
            "shape.example.com",
            1,
            1,
            2,
            100,
            None,
        );
        do_bind(
            &mut catalog,
            "box-4",
            "plan-4",
            "text",
            "shape.example.com",
            2,
            1,
            2,
            101,
            None,
        );
        steps.push(json!({"step": "shape_mismatch_new_binding", "boxes": dump(&catalog)["boxes"]}));
        do_bind(
            &mut catalog,
            "box-5",
            "plan-5",
            "text",
            "legacy.example.com",
            1,
            1,
            2,
            110,
            None,
        );
        catalog.boxes[4].bindings[0].family = 0;
        do_bind(
            &mut catalog,
            "box-5",
            "plan-5",
            "text",
            "legacy.example.com",
            1,
            1,
            2,
            111,
            None,
        );
        steps.push(json!({"step": "legacy_family_zero_kept", "boxes": dump(&catalog)["boxes"]}));

        if let Ok(path) = std::env::var("R2O_BIND_CONFIRMED_DIFF_OUTPUT") {
            std::fs::write(path, serde_json::to_string(&steps).unwrap()).unwrap();
        }
        assert_eq!(
            catalog.boxes[2].fingerprint.signals[0].packets, 22,
            "C обновляет только packets RX-объёма"
        );
        assert_eq!(catalog.boxes[2].fingerprint.signals[0].seen, 3);
    }

    #[test]
    fn canonical_plan_comparison_matches_the_saved_form() {
        let common = "d2k-plan 1 5\nid 0123456789ABCDEF0123456789abcdef\nproto tcp tls\n";
        let cases = [
            common.to_string(),
            common.replace('\n', "\r\n"),
            common.replace('\n', "\r\r\n"),
            common.trim_end().to_string(),
            common.replace("id ", " id "),
            format!("{common}id 0123456789ABCDEF0123456789abcdef\n"),
            common.replace("0123456789ABCDEF", "Z123456789ABCDEF"),
        ];
        for text in &cases {
            for other in &cases {
                let Ok(canonical) = super::canonical_plan_text(other) else {
                    continue;
                };
                assert_eq!(
                    super::matches_canonical_plan_text(text, &canonical),
                    super::canonical_plan_text(text).as_deref() == Ok(canonical.as_str()),
                    "{text:?} against {other:?}"
                );
            }
        }
    }

    #[test]
    fn plan_ident_matches_c_fnv_and_ascii_wire_id() {
        let text = "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n";
        let (name, wire) = super::plan_ident(text).unwrap();
        // C-вектор: FNV-1a(text) & 0xffffffff = 0x6dcd9d91.
        assert_eq!(name, "plan-6dcd9d91");
        assert_eq!(
            wire,
            [
                0x70, 0x6c, 0x61, 0x6e, 0x2d, 0x36, 0x64, 0x63, 0x64, 0x39, 0x64, 0x39, 0x31, 0, 0,
                0
            ]
        );
        let stamped = super::plan_text_for_trial(text, wire).unwrap();
        assert!(stamped.contains("id 706c616e2d3664636439643931000000"));
        for same_program in [text.to_owned(), stamped.clone(), text.replace('\n', "\r\n")] {
            assert_eq!(
                super::identified_trial_plan(&same_program).unwrap(),
                (stamped.clone(), wire)
            );
        }
    }

    #[test]
    fn временный_план_получает_уникальный_id_без_изменения_его_содержимого() {
        let text = "r2o-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +8\n";
        let trial = super::plan_text_for_trial(text, [0x5a; 16]).unwrap();

        assert!(trial.contains("id 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\n"));
        assert!(trial.ends_with("proto tcp tls\nsplit sni_middle +8\n"));
    }

    #[test]
    fn сохраняет_адресный_quic_план_только_для_точного_адреса() {
        let address = "198.51.100.23".parse().unwrap();
        let mut catalog = crate::catalog::Catalog::default();
        let plan_id = super::add_confirmed_quic_address_binding(
            &mut catalog,
            address,
            "r2o-plan 1 10\nid 00000000000000000000000000000000\nproto udp quic\nquicsplit 1\n",
            123,
        )
        .unwrap();

        assert_eq!(catalog.boxes.len(), 1);
        assert_eq!(catalog.boxes[0].plans[0].proto, "quic");
        assert_eq!(catalog.boxes[0].bindings[0].kind, "addr");
        assert_eq!(catalog.boxes[0].bindings[0].target, "198.51.100.23");
        assert_eq!(catalog.boxes[0].bindings[0].transport, 17);
        assert_eq!(
            catalog.boxes[0].bindings[0].shape,
            r2o_core::control::SHAPE_QUIC
        );
        assert_eq!(catalog.boxes[0].bindings[0].verified_by, 6);
        assert_eq!(catalog.boxes[0].bindings[0].input, 1);
        assert_eq!(catalog.boxes[0].bindings[0].plan_id, plan_id);
        assert!(super::has_usable_quic_address_binding(&catalog, address));
        assert!(!super::has_usable_quic_address_binding(
            &catalog,
            "198.51.100.24".parse().unwrap()
        ));
    }

    #[test]
    fn сохраняет_quic_именную_привязку_с_путём_проверки() {
        let mut catalog = crate::catalog::Catalog::default();
        let plan_id = super::add_confirmed_quic_name_binding(
            &mut catalog,
            "media.example.net",
            "198.51.100.24:443".parse().unwrap(),
            "/static/app.css",
            "r2o-plan 1 10\nid 00000000000000000000000000000000\nproto udp quic\nquicsplit 1\n",
            125,
        )
        .unwrap();

        let binding = &catalog.boxes[0].bindings[0];
        assert_eq!(binding.kind, "name");
        assert_eq!(binding.endpoint, "198.51.100.24:443");
        assert_eq!(binding.target, "media.example.net");
        assert_eq!(binding.transport, 17);
        assert_eq!(binding.shape, r2o_core::control::SHAPE_QUIC);
        assert_eq!(binding.probe_path, "/static/app.css");
        assert_eq!(binding.plan_id, plan_id);
    }

    #[test]
    fn r2o_сохраняет_подтверждённые_quic_планы_других_форм() {
        let plans = [
            "r2o-plan 1 10\nid 00000000000000000000000000000000\nproto udp quic\npayload 1 00000000000000000000000000000000\nfake payload=1 poison=0 repeats=1 gap_us=0 place=before\n",
            "r2o-plan 1 9\nid 00000000000000000000000000000000\nproto udp quic\nudplen 100\n",
        ];
        for (index, text) in plans.into_iter().enumerate() {
            let address = std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30 + index as u8));
            let mut catalog = crate::catalog::Catalog::default();
            super::add_confirmed_quic_address_binding(&mut catalog, address, text, 124).unwrap();
            assert!(super::has_usable_quic_address_binding(&catalog, address));
        }
    }

    #[test]
    fn response_cut_target_rejects_unrepeatable_or_temporary_events() {
        let mut event = response();
        event.path = b"/search?q=private".to_vec();
        assert!(DiscoveryTarget::from_http_response(&event).is_none());

        let mut event = response();
        event.trial_id = [1; 16];
        assert!(DiscoveryTarget::from_http_response(&event).is_none());

        let mut event = response();
        event.key[33..35].copy_from_slice(&80_u16.to_be_bytes());
        event.key[35..37].copy_from_slice(&45000_u16.to_be_bytes());
        assert!(DiscoveryTarget::from_http_response(&event).is_none());
    }

    #[test]
    fn live_portal_failure_revokes_only_its_confirmed_http_binding() {
        use super::revoke_http_response_binding;
        use crate::catalog::{Binding, BoxRecord, Catalog, Plan};

        let mut event = response();
        event.code = 3;
        event.execution_id = 5;
        event.request_ms = 10;
        event.plan_id = [0x11; 16];
        event.binding = BindingContext {
            generation: 7,
            kind: 1,
            family: 4,
            shape: SHAPE_HTTP,
            temporary: false,
            epoch: [3; 16],
        };
        let target = DiscoveryTarget::from_http_response(&event).unwrap();
        let binding = Binding {
            kind: "name".into(),
            target: "example.com".into(),
            plan_id: "11".repeat(16),
            enabled: true,
            transport: 6,
            family: 4,
            shape: SHAPE_HTTP,
            verified_by: 1,
            input: 2,
            ..Binding::default()
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                plans: vec![Plan {
                    id: "11".repeat(16),
                    proto: "http".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![binding],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };

        assert!(revoke_http_response_binding(
            &mut catalog,
            &event,
            &target,
            100
        ));
        assert!(!catalog.boxes[0].bindings[0].enabled);
        assert_eq!(catalog.boxes[0].bindings[0].recheck_since, Some(100));

        let mut unrelated = catalog.clone();
        unrelated.boxes[0].bindings[0].enabled = true;
        event.execution_id += 1;
        event.plan_id = [0x22; 16];
        assert!(!revoke_http_response_binding(
            &mut unrelated,
            &event,
            &target,
            101
        ));
        assert!(unrelated.boxes[0].bindings[0].enabled);
    }

    #[test]
    fn live_http_diagnostic_requires_a_confirmed_catalog_owner() {
        use super::matches_confirmed_http_catalog_owner;
        use crate::catalog::{Binding, BoxRecord, Catalog, Plan};
        use r2o_core::control::BindingContext;

        let mut event = response();
        event.code = 1;
        event.execution_id = 5;
        event.request_ms = 10;
        event.plan_id = [0x11; 16];
        event.binding = BindingContext {
            generation: 7,
            kind: 1,
            family: 4,
            shape: SHAPE_HTTP,
            temporary: false,
            epoch: [3; 16],
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                plans: vec![Plan {
                    id: "11".repeat(16),
                    proto: "http".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "example.com".into(),
                    plan_id: "11".repeat(16),
                    level: 3,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: SHAPE_HTTP,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };

        let acknowledged_binding = event.binding;
        assert!(matches_confirmed_http_catalog_owner(
            &catalog,
            &event,
            acknowledged_binding
        ));

        event.code = 2;
        assert!(matches_confirmed_http_catalog_owner(
            &catalog,
            &event,
            acknowledged_binding
        ));

        let mut stale_generation = event.clone();
        stale_generation.binding.generation += 1;
        assert!(!matches_confirmed_http_catalog_owner(
            &catalog,
            &stale_generation,
            acknowledged_binding
        ));

        let mut foreign_plan = event.clone();
        foreign_plan.plan_id = [0x22; 16];
        assert!(!matches_confirmed_http_catalog_owner(
            &catalog,
            &foreign_plan,
            acknowledged_binding
        ));

        let mut probe = event.clone();
        probe.trial_id = [1; 16];
        assert!(!matches_confirmed_http_catalog_owner(
            &catalog,
            &probe,
            acknowledged_binding
        ));

        let mut temporary = event.clone();
        temporary.binding.temporary = true;
        assert!(!matches_confirmed_http_catalog_owner(
            &catalog,
            &temporary,
            acknowledged_binding
        ));

        catalog.boxes[0].bindings[0].recheck_since = Some(100);
        assert!(!matches_confirmed_http_catalog_owner(
            &catalog,
            &event,
            acknowledged_binding
        ));
    }

    #[test]
    fn прямой_clear_снимает_только_точную_форму_и_ждёт_независимого_повтора() {
        use super::{DiscoveryTarget, update_direct_clear_bindings};
        use crate::catalog::{Binding, BoxRecord, Catalog};
        use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN, SHAPE_QUIC};
        use std::time::{Duration, Instant};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "example.com".into(),
            endpoint: "198.51.100.80:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let binding = |host: &str, family, shape| Binding {
            kind: "name".into(),
            target: host.into(),
            enabled: true,
            transport: 6,
            family,
            shape,
            ..Binding::default()
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![
                    binding("example.com", 4, SHAPE_MODERN),
                    binding("example.com", 4, SHAPE_LEGACY),
                    binding("example.com", 4, SHAPE_ECH_TCP),
                    binding("example.com", 4, SHAPE_QUIC),
                    binding("example.com", 6, SHAPE_MODERN),
                    binding("other.example", 4, SHAPE_MODERN),
                ],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let started = Instant::now();

        let first = update_direct_clear_bindings(&mut catalog, &target, 100, started);

        assert_eq!(first.marked, 1);
        assert_eq!(first.removed, 0);
        assert_eq!(first.waiting, 0);
        assert!(first.delete_runtime);
        assert_eq!(catalog.boxes[0].bindings[0].recheck_since, Some(100));
        assert_eq!(catalog.boxes[0].bindings[0].recheck_mono, Some(started));
        assert!(
            catalog.boxes[0].bindings[1..]
                .iter()
                .all(|binding| binding.recheck_since.is_none())
        );

        let same_measurement = update_direct_clear_bindings(
            &mut catalog,
            &target,
            159,
            started + Duration::from_secs(59),
        );
        assert_eq!(same_measurement.waiting, 1);
        assert_eq!(same_measurement.removed, 0);
        assert!(!same_measurement.delete_runtime);

        let independent_measurement = update_direct_clear_bindings(
            &mut catalog,
            &target,
            160,
            started + Duration::from_secs(60),
        );
        assert_eq!(independent_measurement.removed, 1);
        assert_eq!(independent_measurement.marked, 0);
        assert_eq!(independent_measurement.waiting, 0);
        assert!(!independent_measurement.delete_runtime);
        assert_eq!(catalog.boxes[0].bindings.len(), 5);
        assert!(
            catalog.boxes[0]
                .bindings
                .iter()
                .all(|binding| binding.shape != SHAPE_MODERN
                    || binding.target != "example.com"
                    || binding.family != 4)
        );
        assert!(catalog.boxes[0].bindings.iter().any(|binding| {
            binding.target == "example.com" && binding.family == 6 && binding.shape == SHAPE_MODERN
        }));
    }

    #[test]
    fn метка_перепроверки_после_перезапуска_считается_отдельным_замером() {
        use super::{DiscoveryTarget, update_direct_clear_bindings};
        use crate::catalog::{Binding, BoxRecord, Catalog};
        use r2o_core::control::SHAPE_MODERN;

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "restart.example".into(),
            endpoint: "198.51.100.81:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: SHAPE_MODERN,
                    recheck_since: Some(99),
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };

        let result =
            update_direct_clear_bindings(&mut catalog, &target, 100, std::time::Instant::now());

        assert_eq!(result.removed, 1);
        assert_eq!(result.marked, 0);
        assert!(catalog.boxes[0].bindings.is_empty());
    }

    #[test]
    fn direct_clear_uses_measured_trigger_tcp_profile() {
        use crate::catalog::{Binding, BoxRecord, Catalog};
        use r2o_core::control::{SHAPE_MODERN_TS, TCP_PROFILE_TS};

        let client = std::net::Ipv4Addr::new(192, 0, 2, 10);
        let server = std::net::Ipv4Addr::new(198, 51, 100, 20);
        let mut key = [0_u8; r2o_core::control::KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&client.octets());
        key[17..21].copy_from_slice(&server.octets());
        key[33..35].copy_from_slice(&40_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        let event = r2o_core::control::HelloEvent {
            key,
            host: Some(b"example.com".to_vec()),
            shape: Some(SHAPE_MODERN),
            r2o_wire_len: None,
            quic_snapshot: None,
            tcp_has_timestamp: Some(true),
            tcp_client_is_low: None,
        };
        let target = DiscoveryTarget::from_event(&event).unwrap();
        assert_eq!(target.tcp_profile(), TCP_PROFILE_TS);
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    level: 3,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: SHAPE_MODERN,
                    tcp_profile: TCP_PROFILE_TS,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let update =
            update_direct_clear_bindings(&mut catalog, &target, 100, std::time::Instant::now());
        assert_eq!(update.marked, 1);
        assert!(update.delete_runtime);
        assert_eq!(
            update.delete_shapes().collect::<Vec<_>>(),
            vec![SHAPE_MODERN_TS]
        );
    }

    #[test]
    fn direct_clear_requires_the_target_tcp_profile() {
        use crate::catalog::{Binding, BoxRecord, Catalog};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "profile.example".into(),
            endpoint: String::new(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    level: 3,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: SHAPE_MODERN,
                    tcp_profile: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let update =
            update_direct_clear_bindings(&mut catalog, &target, 100, std::time::Instant::now());
        assert_eq!(update.marked, 0, "измеренный профиль не совпадает с base=0");
        catalog.boxes[0].bindings[0].tcp_profile = 0;
        let update =
            update_direct_clear_bindings(&mut catalog, &target, 100, std::time::Instant::now());
        assert_eq!(update.marked, 1);
    }

    #[test]
    fn exact_key_and_covering_binding_respect_tcp_profile() {
        use crate::catalog::{Binding, BoxRecord, Catalog};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "profile.example".into(),
            endpoint: String::new(),
            family: 4,
            shape: 8,
        };
        let binding = Binding {
            kind: "name".into(),
            target: target.host.clone(),
            family: 4,
            transport: 6,
            shape: 8,
            tcp_profile: 1,
            ..Binding::default()
        };
        assert_eq!(target.tcp_profile(), 1);
        assert!(exact_key(&binding, &target));
        let mut mismatched = binding.clone();
        mismatched.tcp_profile = 2;
        assert!(!exact_key(&mismatched, &target));

        let catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box".into(),
                bindings: vec![Binding {
                    enabled: true,
                    level: 3,
                    ..binding
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        assert!(has_covering_binding(&catalog, &target));
        let mut mismatched_catalog = catalog.clone();
        mismatched_catalog.boxes[0].bindings[0].tcp_profile = 2;
        assert!(!has_covering_binding(&mismatched_catalog, &target));
    }

    #[test]
    fn own_first_bound_plan_id_ranks_only_same_profile_and_preserves_ties() {
        use crate::catalog::{Binding, BoxRecord, Catalog, Plan};

        let target = DiscoveryTarget {
            host: "profile.example".into(),
            endpoint: "198.51.100.11:443".into(),
            family: 4,
            shape: 8,
            tcp_profile: 1,
        };
        let binding = Binding {
            kind: "name".into(),
            target: target.host.clone(),
            plan_id: "old".into(),
            level: 3,
            enabled: true,
            transport: 6,
            family: 4,
            shape: 8,
            tcp_profile: 1,
            confirmed: 10,
            ..Binding::default()
        };
        let newer = Binding {
            plan_id: "new".into(),
            tcp_profile: 2,
            confirmed: 20,
            ..binding.clone()
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box".into(),
                plans: ["old", "new"]
                    .into_iter()
                    .map(|id| Plan {
                        id: id.into(),
                        ..Plan::default()
                    })
                    .collect(),
                bindings: vec![binding, newer],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let selected = |catalog: &Catalog| own_first_bound_plan_id(catalog, &target, target.shape);
        assert_eq!(selected(&catalog).as_deref(), Some("old"));
        catalog.boxes[0].bindings[1].tcp_profile = 1;
        assert_eq!(selected(&catalog).as_deref(), Some("new"));
        catalog.boxes[0].bindings[1].confirmed = 10;
        assert_eq!(selected(&catalog).as_deref(), Some("old"));
        catalog.boxes[0].bindings[1].budget = 1;
        assert_eq!(selected(&catalog).as_deref(), Some("new"));
        catalog.boxes[0].plans.pop();
        assert_eq!(selected(&catalog).as_deref(), Some("old"));
    }

    #[test]
    fn own_first_bound_plan_id_accepts_quic_probe_only_like_c() {
        use crate::catalog::{Binding, BoxRecord, Catalog, Plan};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "quic-bound.example".into(),
            endpoint: "198.51.100.11:443".into(),
            family: 4,
            shape: SHAPE_QUIC,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box".into(),
                plans: vec![Plan {
                    id: "plan".into(),
                    proto: "quic".into(),
                    text: "r2o-plan 1 10 proto udp quic".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    plan_id: "plan".into(),
                    level: 3,
                    enabled: true,
                    transport: 17,
                    family: 4,
                    shape: SHAPE_QUIC,
                    verified_by: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        assert_eq!(
            own_first_bound_plan_id(&catalog, &target, SHAPE_QUIC).as_deref(),
            Some("plan")
        );
        catalog.boxes[0].bindings[0].verified_by = 2;
        assert!(own_first_bound_plan_id(&catalog, &target, SHAPE_QUIC).is_none());
        let probe = Binding {
            verified_by: 1,
            ..catalog.boxes[0].bindings[0].clone()
        };
        catalog.boxes[0].bindings.push(probe);
        assert_eq!(
            own_first_bound_plan_id(&catalog, &target, SHAPE_QUIC).as_deref(),
            Some("plan")
        );
        catalog.boxes[0].bindings[0].confirmed = 1;
        assert!(own_first_bound_plan_id(&catalog, &target, SHAPE_QUIC).is_none());
        let output = "probe=plan\nclient_verified=none\n";
        if let Ok(path) = std::env::var("R2O_BOUND_PLAN_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn binding_for_matches_c() {
        use crate::catalog::{Binding, BoxRecord, Catalog};

        let binding = |plan: &str, transport: u8, family: u8, input: u8, shape: u8| Binding {
            kind: "name".into(),
            target: "alpha.example".into(),
            plan_id: plan.into(),
            transport,
            family,
            input,
            shape,
            ..Binding::default()
        };
        let catalog = Catalog {
            boxes: vec![
                BoxRecord {
                    id: "box-a".into(),
                    bindings: vec![binding("plan-a", 0, 0, 2, 8)],
                    ..BoxRecord::default()
                },
                BoxRecord {
                    id: "box-b".into(),
                    bindings: vec![binding("plan-b", 6, 4, 1, 1)],
                    ..BoxRecord::default()
                },
            ],
            ..Catalog::default()
        };
        let mut output = String::new();
        let mut emit =
            |label: &str, name: &str, transport: u8, family: u8| match super::r2o_binding_for(
                &catalog, name, transport, family,
            ) {
                Some(binding) => output.push_str(&format!(
                    "{label}={}:{}:{}:{}\n",
                    binding.target, binding.plan_id, binding.input, binding.shape
                )),
                None => output.push_str(&format!("{label}=none\n")),
            };
        emit("tcp4", "alpha.example", 6, 4);
        emit("quic4", "alpha.example", 17, 4);
        emit("tcp6", "alpha.example", 6, 6);
        emit("other", "beta.example", 6, 4);
        if let Ok(path) = std::env::var("R2O_BINDING_FOR_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn own_rank_before_matches_c() {
        use crate::catalog::Plan;

        fn ranked(plan: &Plan, lead: bool, tier: u8, confirmed: i64) -> super::RankedOwnPlan {
            super::RankedOwnPlan {
                index: super::OwnPlanIndex::new(0, 0),
                plan_successes: plan.successes,
                lead,
                tier,
                experience: 0,
                compatible_successes: 0,
                confirmed,
            }
        }
        let mut output = String::new();
        let mut emit = |label: &str,
                        lead_a: bool,
                        tier_a: u8,
                        successes_a: i32,
                        fresh_a: i64,
                        lead_b: bool,
                        tier_b: u8,
                        successes_b: i32,
                        fresh_b: i64| {
            let plan_a = Plan {
                successes: successes_a,
                ..Plan::default()
            };
            let plan_b = Plan {
                successes: successes_b,
                ..Plan::default()
            };
            let left = ranked(&plan_a, lead_a, tier_a, fresh_a);
            let right = ranked(&plan_b, lead_b, tier_b, fresh_b);
            output.push_str(&format!(
                "{label}={}\n",
                u8::from(super::own_rank_before(&left, &right))
            ));
        };
        emit("lead", true, 5, 0, 0, false, 5, 0, 0);
        emit("tier", false, 1, 0, 0, false, 2, 0, 0);
        emit("tier_reverse", false, 2, 0, 0, false, 1, 0, 0);
        emit("successes", false, 1, 5, 0, false, 1, 3, 0);
        emit("successes_reverse", false, 1, 3, 0, false, 1, 5, 0);
        emit("fresh", false, 1, 5, 10, false, 1, 5, 5);
        emit("fresh_reverse", false, 1, 5, 5, false, 1, 5, 10);
        emit("equal", false, 1, 5, 5, false, 1, 5, 5);
        if let Ok(path) = std::env::var("R2O_OWN_RANK_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn saved_plans_rank_compatible_successes_and_skip_fixed_split_aliases() {
        use crate::catalog::{Binding, BoxRecord, Catalog, Fingerprint, Plan, Signal};
        use crate::r2o_fallback::tried_key;
        use r2o_core::control::SHAPE_LEGACY;

        let target = DiscoveryTarget {
            tcp_profile: 2,
            host: "target.example".into(),
            endpoint: "192.0.2.10:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
        };
        let observed = Fingerprint {
            signals: vec![Signal {
                kind: "rst".into(),
                ..Signal::default()
            }],
            ..Fingerprint::default()
        };
        let plain = "r2o-plan 1 10\nproto tcp tls\nsplit payload_start 3\n";
        let alias = "# same split\nd2k-plan 1 10\nproto\ttcp tls\nsplit payload_start +3\n";
        let distinct = "r2o-plan 1 10\nproto tcp tls\nsplit payload_start 7\n";
        let make_box =
            |id: &str, text: &str, successes: i32, bindings: &[(u8, u8, i32)]| BoxRecord {
                id: id.into(),
                fingerprint: observed.clone(),
                plans: vec![Plan {
                    id: id.into(),
                    text: text.into(),
                    proto: "tls".into(),
                    enabled: true,
                    successes,
                    ..Plan::default()
                }],
                bindings: bindings
                    .iter()
                    .map(|&(shape, tcp_profile, successes)| Binding {
                        kind: "name".into(),
                        target: "other.example".into(),
                        plan_id: id.into(),
                        shape,
                        tcp_profile,
                        successes,
                        level: 3,
                        enabled: true,
                        ..Binding::default()
                    })
                    .collect(),
                ..BoxRecord::default()
            };
        let catalog = Catalog {
            boxes: vec![
                make_box("alias", alias, 200, &[(SHAPE_MODERN, 2, 2)]),
                make_box(
                    "popular",
                    distinct,
                    300,
                    &[
                        (SHAPE_LEGACY, 2, 100),
                        (SHAPE_MODERN, 1, 100),
                        (SHAPE_MODERN, 2, 3),
                    ],
                ),
                make_box(
                    "compatible",
                    plain,
                    5,
                    &[(SHAPE_MODERN, 2, 2), (SHAPE_MODERN, 2, 2)],
                ),
            ],
            ..Catalog::default()
        };

        let own = own_first_plans(&catalog, &target, false, None, &[], &[]);
        assert_eq!(
            own.iter()
                .map(|entry| entry.box_id.as_str())
                .collect::<Vec<_>>(),
            ["compatible", "popular"]
        );
        let seen = [tried_key(plain)];
        let next = own_first_plans(&catalog, &target, false, None, &[], &seen);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].text, distinct);

        let known = known_plans(&catalog, &target, &observed, &[]);
        assert_eq!(
            known
                .iter()
                .map(|entry| entry.box_id.as_str())
                .collect::<Vec<_>>(),
            ["popular", "alias"]
        );
        let known = known_plans(&catalog, &target, &observed, &seen);
        assert_eq!(known.len(), 1);
        assert_eq!(known[0].text, distinct);

        assert!(
            super::fixed_split_program(
                "r2o-plan 1 10\nproto tcp tls\nsplit payload_start 3\nfake 1 1 1 0 0 0\n"
            )
            .is_none()
        );
        assert!(
            super::fixed_split_program("r2o-plan 1 10\nproto tcp tls\nsplit payload_start bogus\n")
                .is_none()
        );
    }

    #[test]
    fn own_first_plans_reuse_confirmed_quic_plans_like_c() {
        use crate::catalog::{Binding, BoxRecord, Catalog, Plan};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "quic.example".into(),
            endpoint: "198.51.100.10:443".into(),
            family: 4,
            shape: SHAPE_QUIC,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box-quic".into(),
                plans: vec![Plan {
                    id: "plan-quic".into(),
                    proto: "quic".into(),
                    text: "r2o-plan 1 10 proto udp quic".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    plan_id: "plan-quic".into(),
                    level: 3,
                    enabled: true,
                    transport: 17,
                    family: 4,
                    shape: SHAPE_QUIC,
                    verified_by: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let plans = own_first_plans(&catalog, &target, false, None, &[], &[]);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].plan_id, "plan-quic");
        catalog.boxes[0].bindings[0].verified_by = 2;
        let client_verified = own_first_plans(&catalog, &target, false, None, &[], &[]);
        assert!(client_verified.is_empty());
        catalog.boxes[0].bindings[0].verified_by = 1;
        catalog.boxes[0].bindings[0].transport = 6;
        let tcp_transport = own_first_plans(&catalog, &target, false, None, &[], &[]);
        assert!(tcp_transport.is_empty());
        let output = format!(
            "confirmed=1:{}:{}\nclient_verified=0\ntcp_transport=0\n",
            plans[0].text, plans[0].box_id
        );
        if let Ok(path) = std::env::var("R2O_OWN_FIRST_QUIC_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn own_first_binding_and_plans_require_the_target_tcp_profile() {
        use crate::catalog::{Binding, BoxRecord, Catalog, Plan};

        let target = DiscoveryTarget {
            tcp_profile: 0,
            host: "profile.example".into(),
            endpoint: String::new(),
            family: 4,
            shape: 8,
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box".into(),
                plans: vec![Plan {
                    id: "plan".into(),
                    proto: "tls".into(),
                    text: "r2o-plan 1 1".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.host.clone(),
                    plan_id: "plan".into(),
                    level: 3,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: 8,
                    tcp_profile: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        assert_eq!(
            own_first_bound_plan_id(&catalog, &target, 8).as_deref(),
            Some("plan")
        );
        catalog.boxes[0].bindings[0].tcp_profile = 2;
        assert!(own_first_bound_plan_id(&catalog, &target, 8).is_none());

        // Базовой форме 1 соответствует «профиль не измерен» (0).
        let base_target = DiscoveryTarget {
            tcp_profile: 0,
            shape: SHAPE_MODERN,
            ..target
        };
        catalog.boxes[0].bindings[0].shape = SHAPE_MODERN;
        catalog.boxes[0].bindings[0].tcp_profile = 1;
        assert!(own_first_plans(&catalog, &base_target, false, None, &[], &[]).is_empty());
        catalog.boxes[0].bindings[0].tcp_profile = 0;
        assert_eq!(
            own_first_plans(&catalog, &base_target, false, None, &[], &[]).len(),
            1
        );
    }

    #[test]
    fn own_first_учитывает_сохранённую_форму_с_tcp_профилем() {
        use r2o_core::control::{
            SHAPE_LEGACY, SHAPE_LEGACY_NO_TS, SHAPE_LEGACY_TS, TCP_PROFILE_NO_TS,
        };

        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box".into(),
                plans: vec![Plan {
                    id: "stored".into(),
                    proto: "tls".into(),
                    text: "r2o-plan 1 11\nproto tcp tls\nsplit hello_middle +0\n".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "previous.example".into(),
                    plan_id: "stored".into(),
                    level: 3,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: SHAPE_LEGACY_NO_TS,
                    tcp_profile: TCP_PROFILE_NO_TS,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let target = DiscoveryTarget {
            host: "next.example".into(),
            endpoint: "198.51.100.6:443".into(),
            family: 4,
            shape: SHAPE_LEGACY,
            tcp_profile: TCP_PROFILE_NO_TS,
        };
        let count = |catalog: &Catalog, target: &DiscoveryTarget| {
            own_first_plans(catalog, target, false, None, &[], &[]).len()
        };
        assert_eq!(count(&catalog, &target), 1);
        assert_eq!(
            count(
                &catalog,
                &DiscoveryTarget {
                    shape: SHAPE_LEGACY_NO_TS,
                    tcp_profile: 0,
                    ..target.clone()
                }
            ),
            1
        );
        catalog.boxes[0].bindings[0].tcp_profile = 0;
        assert_eq!(count(&catalog, &target), 1);
        catalog.boxes[0].bindings[0].shape = SHAPE_LEGACY_TS;
        assert_eq!(count(&catalog, &target), 0);
        catalog.boxes[0].bindings[0].tcp_profile = TCP_PROFILE_NO_TS;
        assert_eq!(count(&catalog, &target), 0);
    }

    #[test]
    fn reused_plan_groups_targets_by_measured_signals() {
        use crate::catalog::{FINGERPRINT_METHOD, Fingerprint, Signal};

        const TEXT: &str = "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n";
        let endpoint = DiscoveryTarget {
            host: "192.0.2.90".into(),
            endpoint: "192.0.2.90:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
            tcp_profile: 0,
        };
        let other_port = DiscoveryTarget {
            endpoint: "192.0.2.90:8443".into(),
            ..endpoint.clone()
        };
        let other_name = DiscoveryTarget {
            host: "other.example.com".into(),
            ..endpoint.clone()
        };
        let silent = Fingerprint {
            method: FINGERPRINT_METHOD,
            signals: vec![Signal {
                kind: "silent".into(),
                seen: 1,
                ..Default::default()
            }],
        };
        let reset = Fingerprint {
            method: FINGERPRINT_METHOD,
            signals: vec![Signal {
                kind: "rst".into(),
                ttl: 110,
                ttl_delta: 13,
                seen: 1,
                ..Default::default()
            }],
        };
        let mut catalog = Catalog::default();
        let plan_id = super::add_measured_binding_with_input(
            &mut catalog,
            &endpoint,
            TEXT,
            1,
            super::R2O_INPUT_CLIENT,
        )
        .unwrap();
        super::add_measured_binding(&mut catalog, &other_port, TEXT, 2).unwrap();
        let source = super::UNCLASSIFIED_BOX_ID;
        let saved_text = catalog.boxes[0].plans[0].text.clone();
        // Старый каталог мог уже записать примету первой цели в общую коробку.
        catalog.boxes[0].fingerprint = silent.clone();
        catalog.boxes[0].bindings[0].probe_path = "/saved".into();

        for (target, observed, time) in [
            (&endpoint, Some(&silent), 3),
            (&other_name, Some(&silent), 4),
            (&other_port, None, 5),
        ] {
            assert_eq!(
                super::add_measured_binding_with_fingerprint_in_box_without_group(
                    &mut catalog,
                    target,
                    &saved_text,
                    time,
                    super::R2O_INPUT_TRANSFER,
                    observed,
                    Some(source),
                )
                .unwrap(),
                plan_id
            );
        }
        let observed_box = &catalog.boxes[1];
        assert_eq!(observed_box.fingerprint.signals[0].kind, "silent");
        assert_eq!(observed_box.fingerprint.signals[0].seen, 2);
        assert_eq!(observed_box.bindings.len(), 2);
        assert_eq!(observed_box.bindings[0].port, 443);
        assert_eq!(observed_box.bindings[0].successes, 2);
        assert_eq!(observed_box.bindings[0].input, super::R2O_INPUT_CLIENT);
        assert_eq!(observed_box.bindings[0].probe_path, "/saved");
        assert_eq!(catalog.boxes[0].bindings.len(), 1);
        assert_eq!(catalog.boxes[0].bindings[0].port, 8443);

        let donor = observed_box.id.clone();
        assert_eq!(
            super::add_measured_binding_with_fingerprint_in_box_without_group(
                &mut catalog,
                &other_name,
                &saved_text,
                6,
                super::R2O_INPUT_TRANSFER,
                Some(&reset),
                Some(&donor),
            )
            .unwrap(),
            plan_id
        );
        assert_eq!(catalog.boxes[1].bindings.len(), 1);
        assert_eq!(catalog.boxes[1].bindings[0].port, 443);
        assert_eq!(catalog.boxes[2].fingerprint, reset);
        assert_eq!(catalog.boxes[2].bindings[0].target, other_name.host);
        assert_eq!(catalog.boxes[2].bindings[0].successes, 2);

        let live = crate::live::snapshot(
            &catalog,
            std::path::Path::new("catalog.json"),
            &Default::default(),
            Vec::new(),
            serde_json::Value::Null,
            Default::default(),
        )
        .unwrap();
        let boxes = live["boxes"].as_array().unwrap();
        let behavior = |id: &str| {
            boxes.iter().find(|record| record["id"] == id).unwrap()["signals"][0]["human"]
                .as_str()
                .unwrap()
        };
        assert!(behavior(&donor).contains("ответа на ClientHello не было"));
        assert!(behavior(&catalog.boxes[2].id).contains("признак поддельного сброса"));
    }

    #[test]
    fn box_id_for_matches_c() {
        use crate::catalog::{BoxRecord, Catalog, Fingerprint, Signal};
        use std::fmt::Write as _;

        const TEXT: &str = "r2o-plan 1 11\nproto tcp tls\nsplit sni_middle +0\n";
        let fp = |kind: &str, volume: i32, ttl: u8, tos: u8, ipid: u16| Fingerprint {
            method: 2,
            signals: vec![Signal {
                kind: kind.into(),
                volume,
                ttl,
                tos,
                ipid,
                ..Signal::default()
            }],
        };
        let boxrec = |id: &str, fingerprint: Fingerprint| BoxRecord {
            id: id.into(),
            fingerprint,
            ..BoxRecord::default()
        };
        let id_for =
            |catalog: &Catalog, observed: Option<&Fingerprint>, preferred: Option<&str>| {
                super::r2o_box_id_for(catalog, TEXT, observed, preferred)
            };
        let mut output = String::new();
        let volume = fp("volume", 40, 0, 0, 0);
        let rst = fp("rst", 0, 1, 0x88, 7);

        let case1 = id_for(&Catalog::default(), Some(&Fingerprint::default()), None);
        writeln!(output, "case1_no_fp={case1}").unwrap();

        let one = Catalog {
            boxes: vec![boxrec("box-existing", volume.clone())],
            ..Catalog::default()
        };
        writeln!(output, "case2_one_fp={}", id_for(&one, Some(&volume), None)).unwrap();

        let multi = Catalog {
            boxes: vec![
                boxrec("box-existing", volume.clone()),
                boxrec("box-second", volume.clone()),
            ],
            ..Catalog::default()
        };
        let base = id_for(&multi, Some(&volume), None);
        writeln!(output, "case3_multi_fp={base}").unwrap();

        writeln!(
            output,
            "case4_preferred={}",
            id_for(&Catalog::default(), Some(&volume), Some("box-preferred"))
        )
        .unwrap();

        let conflict = Catalog {
            boxes: vec![boxrec(&base, rst.clone())],
            ..Catalog::default()
        };
        let salt1 = id_for(&conflict, Some(&volume), None);
        writeln!(output, "case5_conflict={salt1}").unwrap();

        let conflict2 = Catalog {
            boxes: vec![boxrec(&base, rst.clone()), boxrec(&salt1, rst.clone())],
            ..Catalog::default()
        };
        writeln!(
            output,
            "case6_salt2={}",
            id_for(&conflict2, Some(&volume), None)
        )
        .unwrap();

        let empty_clash = Catalog {
            boxes: vec![BoxRecord {
                id: base.clone(),
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        writeln!(
            output,
            "case7_empty_clash={}",
            id_for(&empty_clash, Some(&volume), None)
        )
        .unwrap();

        writeln!(
            output,
            "case8_other_text={}",
            super::r2o_box_id_for(
                &Catalog::default(),
                "r2o-plan 1 11\nproto tcp tls\nsplit payload_start +1\n",
                Some(&volume),
                None
            )
        )
        .unwrap();

        let bucket = fp("volume", 80, 0, 0, 0);
        writeln!(
            output,
            "case9_bucket={}",
            id_for(&Catalog::default(), Some(&bucket), None)
        )
        .unwrap();

        // В Rust нет поля revision; посторонняя коробка играет ту же роль:
        // имя новой коробки от неё не зависит.
        let revision = Catalog {
            boxes: vec![boxrec("box-unrelated", rst.clone())],
            ..Catalog::default()
        };
        writeln!(
            output,
            "case10_revision={}",
            id_for(&revision, Some(&volume), None)
        )
        .unwrap();

        if let Ok(path) = std::env::var("R2O_BOX_ID_FOR_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }
}

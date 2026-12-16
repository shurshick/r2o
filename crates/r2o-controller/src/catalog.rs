use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, HashSet};
use std::error::Error as StdError;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::hash::Hash;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

const MAX_JSON_DEPTH: usize = 64;
const MAX_CATALOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CATALOG_PATH_BYTES: usize = 255;
const MAX_SIGNALS: usize = 8;
const MAX_DOMAIN_GROUPS: usize = 64;
const MAX_DOMAIN_OBSERVATIONS: usize = 256;
const TTL_SLACK: u8 = 2;
pub(crate) const VOLUME_SLACK: i64 = 4;
pub const FINGERPRINT_METHOD: i32 = 2;
static NEXT_DONOR_IMPORT: AtomicUsize = AtomicUsize::new(0);
static NEXT_ATOMIC_REPLACEMENT: AtomicUsize = AtomicUsize::new(0);

struct CatalogFileWriter<W> {
    inner: W,
    remaining: u64,
}

impl<W: Write> Write for CatalogFileWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "serialized file exceeds its size limit",
            ));
        }
        let written = self.inner.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Catalog {
    pub boxes: Vec<BoxRecord>,
    pub domain_state: Option<DomainState>,
    pub network_whitelist: Option<NetworkWhitelist>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct BoxRecord {
    pub id: String,
    #[serde(with = "timestamp")]
    pub created: i64,
    #[serde(with = "timestamp")]
    pub updated: i64,
    pub fingerprint: Fingerprint,
    #[serde(deserialize_with = "null_to_default")]
    pub plans: Vec<Plan>,
    #[serde(rename = "bindings", deserialize_with = "null_to_default")]
    pub bindings: Vec<Binding>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Fingerprint {
    pub method: i32,
    #[serde(deserialize_with = "null_to_default")]
    pub signals: Vec<Signal>,
}

impl Fingerprint {
    /// Сравнить новое наблюдение с сохранённым отпечатком.
    ///
    /// По контракту источника сохранённые данные идут первыми, поэтому сравнение
    /// направленное: отсутствие сохранённых типов сигналов не противоречит
    /// неполному наблюдению, но известные типы должны совпадать.
    pub fn is_compatible_with(&self, observed: &Self) -> bool {
        if self.method != observed.method {
            return false;
        }
        let mut any_agreement = false;
        for new_signal in &observed.signals {
            let mut kind_seen = false;
            let mut signal_agrees = false;
            for old_signal in self
                .signals
                .iter()
                .filter(|old_signal| old_signal.kind == new_signal.kind)
            {
                kind_seen = true;
                if same_signal(old_signal, new_signal) {
                    signal_agrees = true;
                }
            }
            if kind_seen && !signal_agrees {
                return false;
            }
            any_agreement |= signal_agrees;
        }
        any_agreement
    }

    /// Обновить только объёмные приметы, не смешивая identity (как bind_confirmed D2O).
    pub fn merge_volume_observed(&mut self, observed: &Self) {
        if self.method != observed.method {
            return;
        }
        for signal in &observed.signals {
            if !matches!(
                signal.kind.as_str(),
                "volume" | "rx-volume" | "rx-volume-wire"
            ) {
                continue;
            }
            if let Some(saved) = self
                .signals
                .iter_mut()
                .find(|saved| saved.kind == signal.kind && same_signal(saved, signal))
            {
                saved.seen = saved.seen.saturating_add(signal.seen);
                if signal.packets > 0 {
                    saved.packets = signal.packets;
                }
            }
        }
    }

    /// Учесть повторное подтверждение известных примет без изменения
    /// отпечатка остальных целей этой коробки.
    pub(crate) fn note_confirmed(&mut self, observed: &Self) {
        if self.method == observed.method {
            for signal in &mut self.signals {
                if let Some(new) = observed
                    .signals
                    .iter()
                    .find(|new| new.kind == signal.kind && same_signal(signal, new))
                {
                    signal.seen = signal.seen.saturating_add(new.seen);
                }
            }
        }
    }

    /// Добавить наблюдённые признаки по тем же допускам, что и донорский каталог.
    pub fn merge_observed(&mut self, observed: &Self) {
        if self.signals.is_empty() {
            self.method = observed.method;
        } else if self.method != observed.method {
            return;
        }
        for signal in &observed.signals {
            if let Some(saved) = self
                .signals
                .iter_mut()
                .find(|saved| saved.kind == signal.kind && same_signal(saved, signal))
            {
                saved.seen = saved.seen.saturating_add(signal.seen);
                if matches!(
                    signal.kind.as_str(),
                    "volume" | "rx-volume" | "rx-volume-wire"
                ) && signal.packets > 0
                {
                    saved.packets = signal.packets;
                }
            } else if self.signals.len() < MAX_SIGNALS {
                self.signals.push(signal.clone());
            }
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Signal {
    pub kind: String,
    pub ttl: u8,
    pub ttl_delta: i32,
    pub tos: u8,
    pub ipid: u16,
    pub volume: i32,
    pub seen: i32,
    #[serde(skip_serializing_if = "is_zero")]
    pub packets: i32,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Plan {
    pub id: String,
    pub proto: String,
    pub text: String,
    #[serde(with = "timestamp")]
    pub added: i64,
    pub successes: i32,
    pub enabled: bool,
}

impl Plan {
    fn has_explicit_wire_id(&self) -> bool {
        crate::discovery::valid_plan_id(&self.id)
            && self
                .text
                .lines()
                .find_map(|line| line.strip_prefix("id "))
                .is_some_and(|id| id == self.id)
    }

    fn same_program(&self, other: &Self) -> bool {
        self.proto == other.proto
            && self.enabled == other.enabled
            && crate::discovery::same_plan_program(&self.text, &other.text)
    }
}

impl BoxRecord {
    fn fold_plan_aliases(&mut self, globally_referenced: &HashSet<&str>) {
        if self.plans.len() < 2 {
            return;
        }
        let aliases = {
            let mut ids = HashSet::new();
            let mut repeated_ids = HashSet::new();
            for plan in &self.plans {
                if !ids.insert(plan.id.as_str()) {
                    repeated_ids.insert(plan.id.as_str());
                }
            }
            let mut representatives: HashMap<u64, Vec<usize>> = HashMap::new();
            let mut aliases = Vec::new();
            for (index, plan) in self.plans.iter().enumerate() {
                if !plan.has_explicit_wire_id() || repeated_ids.contains(plan.id.as_str()) {
                    continue;
                }
                let bucket = representatives
                    .entry(crate::discovery::outcomes::program_key(&plan.text))
                    .or_default();
                if !globally_referenced.contains(plan.id.as_str())
                    && let Some(&representative) = bucket
                        .iter()
                        .find(|&&candidate| plan.same_program(&self.plans[candidate]))
                {
                    aliases.push((index, representative));
                } else {
                    bucket.push(index);
                }
            }
            aliases
        };
        if aliases.is_empty() {
            return;
        }
        // При последующем слиянии каталога ключ привязки включает ID плана и
        // контекст. Сохраняем обе программы, если их привязки иначе совпадут.
        let mut occupied = HashSet::new();
        let mut remaps = HashMap::new();
        let mut removed = HashSet::new();
        let mut confirmations = Vec::new();
        for binding in &self.bindings {
            occupied.insert(binding_merge_key(binding));
        }
        for (alias, representative) in aliases {
            let old = &self.plans[alias];
            let new = &self.plans[representative];
            let mut keys = HashSet::new();
            if self
                .bindings
                .iter()
                .filter(|binding| binding.plan_id == old.id)
                .any(|binding| {
                    let mut key = binding_merge_key(binding);
                    key.2 = &new.id;
                    occupied.contains(&key) || !keys.insert(key)
                })
            {
                continue;
            }
            occupied.extend(keys);
            remaps.insert(old.id.as_str(), new.id.as_str());
            removed.insert(alias);
            confirmations.push((representative, old.added, old.successes));
        }
        drop(occupied);
        for binding in &mut self.bindings {
            if let Some(&id) = remaps.get(binding.plan_id.as_str()) {
                binding.plan_id = id.to_owned();
            }
        }
        drop(remaps);
        for (index, added, successes) in confirmations {
            let plan = &mut self.plans[index];
            plan.added = plan.added.min(added);
            plan.successes = plan.successes.saturating_add(successes);
        }
        let mut index = 0;
        self.plans.retain(|_| {
            let keep = !removed.contains(&index);
            index += 1;
            keep
        });
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Binding {
    pub kind: String,
    pub target: String,
    pub plan_id: String,
    pub level: i32,
    #[serde(with = "timestamp")]
    pub confirmed: i64,
    pub successes: i32,
    pub enabled: bool,
    /// Ненулевой порт ограничивает адресную привязку одним endpoint.
    #[serde(skip_serializing_if = "is_zero")]
    pub port: u16,
    /// Последний endpoint (IP:порт), на котором план был подтверждён.
    /// Нужен холодному SYN, чтобы применить именную привязку до появления SNI.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    /// Измеренное число байтов запроса обычного DNS.
    #[serde(skip_serializing_if = "is_zero")]
    pub dns_query_bytes: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub raw_profile: String,
    pub transport: u8,
    #[serde(default = "default_family", serialize_with = "serialize_family")]
    pub family: u8,
    pub shape: u8,
    /// Измеренный TCP-профиль (0 — неизвестен, 1 — без TS, 2 — с TS).
    /// C читает и всегда пишет поле (`catalog.c:862-868,1307`).
    pub tcp_profile: u8,
    pub verified_by: u8,
    pub input: u8,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub probe_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ech_origin: String,
    #[serde(
        default,
        with = "optional_timestamp",
        skip_serializing_if = "option_is_zero"
    )]
    pub recheck_since: Option<i64>,
    /// Монотонная отметка текущего процесса, не попадающая в файл каталога.
    #[serde(skip)]
    pub recheck_mono: Option<std::time::Instant>,
    #[serde(skip_serializing_if = "is_zero")]
    pub budget: u8,
}

/// Ноль означает
/// «форма не измерена» и совместим с любой формой; иначе требуется
/// точное равенство.
pub fn binding_shape_fits(stored: u8, observed: u8) -> bool {
    stored == 0 || observed == 0 || stored == observed
}

#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default)]
pub struct GroupKey {
    pub transport: u8,
    pub family: u8,
    pub shape: u8,
    pub probe_path: String,
    pub ech_origin: String,
    /// Сеть, в которой подтверждён групповой план. 0 — wildcard для
    /// старых записей и для случаев, когда маршрут ещё не измерен.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub network_id: u64,
    /// Профиль клиента: 0 — wildcard, иначе компактный класс профиля.
    /// Сейчас это TCP-профиль (1 — без TS, 2 — с TS); сюда же можно
    /// добавить JA4-класс без изменения формата.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub client_profile: u16,
    /// Необязательный CDN-кластер: /24 (IPv4) или /64 (IPv6) вместе с
    /// семейством плана, формой и профилем. 0 — wildcard, в том числе для
    /// старых записей каталога без этого поля.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cluster_id: u32,
    /// Cluster id, вычисленный до нормализации контекстной формы к базовой
    /// TCP-форме. Нужен только для чтения каталогов, записанных раньше;
    /// 0 — у записей, где старая и новая формула совпадают.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cluster_id_legacy: u32,
}

impl GroupKey {
    /// Совместимость сохранённой группы с текущим наблюдением.
    /// Нулевые network_id/client_profile — wildcard; остальные поля точные.
    /// Форма сравнивается по базовой TCP-форме: контексты 8–13 отличаются
    /// только TCP timestamp, который уже учтён в client_profile, а ECH-
    /// контекст совместим с базовой modern-формой того же плана.
    fn shape_fits(&self, observed: &Self) -> bool {
        use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_MODERN, r2o_link_shape_tcp_base};
        let left = r2o_link_shape_tcp_base(self.shape);
        let right = r2o_link_shape_tcp_base(observed.shape);
        left == right
            || (left == SHAPE_ECH_TCP && right == SHAPE_MODERN)
            || (left == SHAPE_MODERN && right == SHAPE_ECH_TCP)
    }

    fn cluster_fits(&self, observed: &Self) -> bool {
        if self.cluster_id == 0
            || observed.cluster_id == 0
            || self.cluster_id == observed.cluster_id
        {
            return true;
        }
        let legacy_matches = |legacy: u32, other: &Self| {
            legacy != 0
                && (legacy == other.cluster_id
                    || (other.cluster_id_legacy != 0 && legacy == other.cluster_id_legacy))
        };
        legacy_matches(self.cluster_id_legacy, observed)
            || legacy_matches(observed.cluster_id_legacy, self)
    }

    pub fn fits(&self, observed: &Self) -> bool {
        let path_matches = if self.transport == 17 {
            true
        } else {
            let left = if self.probe_path.is_empty() {
                "/"
            } else {
                self.probe_path.as_str()
            };
            let right = if observed.probe_path.is_empty() {
                "/"
            } else {
                observed.probe_path.as_str()
            };
            left == right
        };
        self.transport == observed.transport
            && self.family == observed.family
            && self.shape_fits(observed)
            && path_matches
            && self.ech_origin == observed.ech_origin
            && (self.network_id == 0
                || observed.network_id == 0
                || self.network_id == observed.network_id)
            && (self.client_profile == 0
                || observed.client_profile == 0
                || self.client_profile == observed.client_profile)
            && self.cluster_fits(observed)
    }
}

/// Компактный cluster_id для CDN-узла. Использует только уже известные
/// признаки: /24 (IPv4) или /64 (IPv6), семейство плана, форму и профиль.
/// Если endpoint не является IP:port или семейство плана неизвестно,
/// возвращается 0 — wildcard, старые записи читаются так же.
pub fn cluster_id_for_endpoint(endpoint: &str, plan_family: &str, shape: u8, profile: u8) -> u32 {
    cluster_id_for_endpoint_with_shape(
        endpoint,
        plan_family,
        r2o_core::control::r2o_link_shape_tcp_base(shape),
        profile,
    )
}

/// Старый cluster id до нормализации контекстной формы. Возвращается только
/// для форм, у которых базовая форма отличается, чтобы новые записи не
/// раздували каталог лишним полем.
pub fn legacy_cluster_id_for_endpoint(
    endpoint: &str,
    plan_family: &str,
    shape: u8,
    profile: u8,
) -> u32 {
    if r2o_core::control::r2o_link_shape_tcp_base(shape) == shape {
        return 0;
    }
    cluster_id_for_endpoint_with_shape(endpoint, plan_family, shape, profile)
}

fn cluster_id_for_endpoint_with_shape(
    endpoint: &str,
    plan_family: &str,
    shape: u8,
    profile: u8,
) -> u32 {
    if plan_family.is_empty() {
        return 0;
    }
    let Ok(endpoint) = endpoint.parse::<std::net::SocketAddr>() else {
        return 0;
    };
    let mut hash = 0x811c_9dc5_u32;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
    };
    match endpoint.ip() {
        std::net::IpAddr::V4(ip) => feed(&ip.octets()[..3]),
        std::net::IpAddr::V6(ip) => feed(&ip.octets()[..8]),
    }
    feed(plan_family.as_bytes());
    feed(&[shape, profile]);
    hash.max(1)
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct DomainObservation {
    pub name: String,
    pub plan_id: String,
    #[serde(flatten)]
    pub key: GroupKey,
    pub evidence: u8,
    #[serde(with = "timestamp")]
    pub at: i64,
    /// 0 — неизвестно, 1 — probe, 2 — replay, 3 — client.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub source: u8,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub verified_by: u8,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cost_ms: u16,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub probes: u8,
    /// Время последнего успешного наблюдения; 0 — успеха не было.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_success: i64,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct DomainGroup {
    pub suffix: String,
    pub plan_id: String,
    #[serde(flatten)]
    pub key: GroupKey,
    pub evidence_count: u32,
    #[serde(skip)]
    pub at: i64,
    /// Время последнего успешного голоса группы.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_success: i64,
    /// 0 — неизвестно, 1 — probe, 2 — replay, 3 — client.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub source: u8,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DomainState {
    /// Производный кеш; источником истины остаётся `domain_observations`.
    pub groups: Vec<DomainGroup>,
    pub observations: Vec<DomainObservation>,
    pub frozen: bool,
    pub disabled: bool,
    pub disabled_at: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct NetworkWhitelist {
    pub name: String,
    pub searched: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tx_only: bool,
    #[serde(
        rename = "confirmed_utc",
        default,
        with = "optional_timestamp",
        skip_serializing_if = "option_is_zero"
    )]
    pub confirmed_at: Option<i64>,
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Debug)]
pub struct CatalogError(String);

impl CatalogError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl StdError for CatalogError {}

impl DomainState {
    /// Проверить сохранённые наблюдения и заново собрать рабочий кеш.
    /// Сохранённым `domain_groups` намеренно не доверяем.
    pub fn restore(&mut self) -> Result<(), CatalogError> {
        crate::groups::restore(self)
    }

    /// Найти самую точную активную группу, охватывающую имя узла.
    pub fn match_domain(&self, name: &str, key: &GroupKey) -> Option<&DomainGroup> {
        crate::groups::match_domain(self, name, key)
    }

    /// Сохранить измеренное наблюдение и обновить производный рабочий кеш.
    pub fn learn(&mut self, observation: DomainObservation) -> Result<bool, CatalogError> {
        crate::groups::learn(self, observation)
    }

    /// Забыть неудачные планы для недоступной точки и обновить кеш.
    pub fn forget_failures(&mut self, name: &str, transport: u8, family: u8) -> usize {
        crate::groups::forget_failures(self, name, transport, family)
    }

    /// Удалить устаревшие записи неудачных планов. Подтверждённые успехи не стареют.
    pub fn expire_failures(&mut self, now: i64, max_age: i64) -> usize {
        crate::groups::expire_failures(self, now, max_age)
    }
}

impl Catalog {
    /// C `box_ensure` (`core/sched.c`): найти коробку по id или создать
    /// пустую запись с этим id. Новые поля — нули, как `memset` в C;
    /// вызывающий заполняет created/updated.
    pub fn r2o_box_ensure(&mut self, id: &str) -> usize {
        if let Some(index) = self.boxes.iter().position(|record| record.id == id) {
            return index;
        }
        self.boxes.push(BoxRecord {
            id: id.to_owned(),
            ..BoxRecord::default()
        });
        self.boxes.len() - 1
    }

    /// Убираем привязки всех портов и протоколов к серверу. У имени
    /// могут остаться другие адреса с тем же планом и профилем.
    pub fn remove_excluded(&mut self, list: &r2o_core::cidr::Cidrs) -> Result<usize, CatalogError> {
        self.remove_excluded_with_ru(list, None)
    }

    pub(crate) fn remove_excluded_with_ru(
        &mut self,
        list: &r2o_core::cidr::Cidrs,
        ru: Option<&r2o_core::cidr::Cidrs>,
    ) -> Result<usize, CatalogError> {
        let explicit = |value: &str| list.contains_endpoint(value);
        let ru_address = |value: &str| ru.is_some_and(|net| net.contains_endpoint(value));
        let mut removed = 0;
        let mut names = HashSet::new();
        let scope = |b: &Binding| {
            (
                b.target.clone(),
                b.plan_id.clone(),
                if b.family == 0 { 4 } else { b.family },
                if b.transport == 0 { 6 } else { b.transport },
                b.shape,
            )
        };
        for record in &mut self.boxes {
            record.bindings.retain(|b| {
                // Узлы видеосетей в российских подсетях — часть внешнего
                // сервиса; правило «не трогать российские сети» к ним не
                // применяется, но явное исключение пользователя сохраняется.
                let cdn = crate::discovery::cdn_node_cluster(&b.target).is_some();
                let excluded = explicit(&b.endpoint)
                    || explicit(&b.target)
                    || list.domains.excludes(&b.target)
                    || (!cdn && (ru_address(&b.endpoint) || ru_address(&b.target)));
                if !excluded {
                    return true;
                }
                removed += 1;
                if b.kind == "name" {
                    names.insert(scope(b));
                }
                false
            });
        }
        if let Some(state) = &mut self.domain_state {
            if !names.is_empty() {
                for b in self
                    .boxes
                    .iter()
                    .flat_map(|r| &r.bindings)
                    .filter(|b| b.kind == "name")
                {
                    names.remove(&scope(b));
                }
            }
            // Отрицательные и семейные наблюдения могут существовать без привязки.
            let before = state.observations.len();
            state.observations.retain(|o| {
                !list.domains.excludes(&o.name)
                    && (names.is_empty()
                        || !names.contains(&(
                            o.name.clone(),
                            o.plan_id.clone(),
                            o.key.family,
                            o.key.transport,
                            o.key.shape,
                        )))
            });
            if state.observations.len() != before {
                if removed == 0 {
                    removed = before - state.observations.len();
                }
                state.restore()?;
            }
        }
        if removed == 0 {
            return Ok(0);
        }
        self.prune_empty_boxes();
        self.prune_unavailable_domain_groups();
        Ok(removed)
    }

    /// Combine the local changes made since `base` with a newer persisted snapshot.
    ///
    /// Catalog persistence is intentionally delayed. Family-specific controllers
    /// can therefore hold stale in-memory snapshots at the same time; applying
    /// only one full snapshot would discard the other controller's changes.
    pub fn merge_concurrent_changes(
        base: &Self,
        local: &Self,
        latest: &Self,
    ) -> Result<Self, CatalogError> {
        let mut merged = Self {
            boxes: merge_entries(
                &base.boxes,
                &local.boxes,
                &latest.boxes,
                |record| record.id.as_str(),
                merge_box_record,
            ),
            domain_state: merge_optional(
                base.domain_state.as_ref(),
                local.domain_state.as_ref(),
                latest.domain_state.as_ref(),
                merge_domain_state,
            ),
            network_whitelist: merge_optional(
                base.network_whitelist.as_ref(),
                local.network_whitelist.as_ref(),
                latest.network_whitelist.as_ref(),
                merge_network_whitelist,
            ),
        };
        if let Some(state) = &mut merged.domain_state {
            state.restore()?;
        }
        merged.validate()?;
        Ok(merged)
    }

    pub fn parse(input: &[u8]) -> Result<Self, CatalogError> {
        if input.len() as u64 > MAX_CATALOG_BYTES {
            return Err(CatalogError::new("catalog file exceeds 64 MiB"));
        }
        check_json_depth(input)?;
        let decoded: CatalogInput = serde_json::from_slice(input)
            .map_err(|error| CatalogError::new(format!("invalid catalog JSON: {error}")))?;
        if decoded.schema.is_some_and(|schema| schema != 1) {
            return Err(CatalogError::new("unsupported catalog schema"));
        }
        if decoded
            .domain_observations
            .as_ref()
            .is_some_and(|observations| observations.len() > MAX_DOMAIN_OBSERVATIONS)
        {
            return Err(CatalogError::new("too many domain observations"));
        }

        let domain_state = if decoded.domain_observations.is_some()
            || decoded.domain_groups_frozen.is_some()
            || decoded.domain_groups_disabled.is_some()
            || decoded.domain_groups_disabled_at.is_some()
        {
            Some(DomainState {
                groups: Vec::new(),
                observations: decoded.domain_observations.unwrap_or_default(),
                frozen: decoded.domain_groups_frozen.unwrap_or_default(),
                disabled: decoded.domain_groups_disabled.unwrap_or_default(),
                disabled_at: decoded.domain_groups_disabled_at,
            })
        } else {
            None
        };
        let mut catalog = Self {
            boxes: decoded.boxes,
            domain_state,
            network_whitelist: decoded.network_whitelist,
        };
        // Schema 1 controllers predating RAW keep the binding kind but omit
        // raw_profile on save. Its exact scope cannot be recovered.
        for record in &mut catalog.boxes {
            record
                .bindings
                .retain(|binding| binding.kind != "raw" || !binding.raw_profile.is_empty());
        }
        catalog.validate()?;
        if let Some(state) = &mut catalog.domain_state {
            state.restore()?;
        }
        catalog.prune_unavailable_domain_groups();
        catalog.prune_weak_generic_bindings();
        catalog.merge_voice_boxes();
        catalog.prune_empty_boxes();
        Ok(catalog)
    }

    /// Убирает одинаковые программы до установки привязок в datapath.
    pub fn fold_equivalent_plans(&mut self) -> usize {
        let globally_referenced = self
            .domain_state
            .iter()
            .flat_map(|state| &state.observations)
            .map(|observation| observation.plan_id.as_str())
            .collect();
        self.boxes
            .iter_mut()
            .map(|record| {
                let before = record.plans.len();
                record.fold_plan_aliases(&globally_referenced);
                before - record.plans.len()
            })
            .sum()
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, CatalogError> {
        let path = path.as_ref();
        let file = File::open(path)
            .map_err(|error| CatalogError::new(format!("{}: {error}", path.display())))?;
        let metadata = file
            .metadata()
            .map_err(|error| CatalogError::new(format!("{}: {error}", path.display())))?;
        if metadata.len() > MAX_CATALOG_BYTES {
            return Err(CatalogError::new("catalog file exceeds 64 MiB"));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_CATALOG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| CatalogError::new(format!("{}: {error}", path.display())))?;
        Self::parse(&bytes)
    }

    /// Импортировать каталог донора, переименовав заголовки планов и не заменяя цель.
    pub fn import_donor_file(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        updated: i64,
    ) -> Result<bool, CatalogError> {
        let source = source.as_ref();
        let destination = destination.as_ref();
        if destination_exists(destination)? {
            return Ok(false);
        }
        let metadata = fs::symlink_metadata(source)
            .map_err(|error| CatalogError::new(format!("не открыть каталог донора: {error}")))?;
        if !metadata.file_type().is_file() {
            return Err(CatalogError::new(
                "каталог донора должен быть обычным файлом",
            ));
        }
        validate_donor_plan_texts(source)?;
        let mut catalog = Self::load(source)?;
        for record in &mut catalog.boxes {
            for plan in &mut record.plans {
                rename_donor_plan_header(&mut plan.text).map_err(|error| {
                    CatalogError::new(format!(
                        "план {} нельзя безопасно перенести: {error}",
                        plan.id
                    ))
                })?;
                crate::plan_text::compile_text(&plan.text).map_err(|error| {
                    CatalogError::new(format!(
                        "план {} не проходит проверку R2O: {error}",
                        plan.id
                    ))
                })?;
            }
        }
        let content = catalog.serialize_json_at(updated, false)?;
        if content.len() as u64 > MAX_CATALOG_BYTES {
            return Err(CatalogError::new(
                "импортированный каталог превышает предел 64 МиБ",
            ));
        }
        let sequence = NEXT_DONOR_IMPORT.fetch_add(1, Ordering::Relaxed);
        write_new_catalog(destination, content.as_bytes(), sequence)
    }

    /// In-memory размер записей/планов/привязок.
    ///
    /// Считаются массивы записей/планов/привязок и текст планов (`strlen+1`),
    /// плюс `DomainState`, если группы загружены. Содержимое `Vec` внутри
    /// групп C тоже не учитывает (`groups` — одна структура).
    pub fn memory_bytes(&self) -> u64 {
        let mut bytes = (self.boxes.len() * std::mem::size_of::<BoxRecord>()) as u64;
        for box_record in &self.boxes {
            bytes += (box_record.plans.len() * std::mem::size_of::<Plan>()) as u64;
            bytes += (box_record.bindings.len() * std::mem::size_of::<Binding>()) as u64;
            for plan in &box_record.plans {
                bytes += plan.text.len() as u64 + 1;
            }
        }
        if self.domain_state.is_some() {
            bytes += std::mem::size_of::<DomainState>() as u64;
        }
        bytes
    }

    pub fn to_json_at(&self, updated: i64) -> Result<String, CatalogError> {
        self.serialize_json_at(updated, true)
    }

    fn serialize_json_at(&self, updated: i64, pretty: bool) -> Result<String, CatalogError> {
        let mut bytes = Vec::with_capacity(128);
        self.write_json_at(&mut bytes, updated, pretty)?;
        String::from_utf8(bytes)
            .map_err(|error| CatalogError::new(format!("serialize catalog: {error}")))
    }

    fn write_json_at(
        &self,
        mut writer: impl Write,
        updated: i64,
        pretty: bool,
    ) -> Result<(), CatalogError> {
        self.validate()?;
        timestamp_date(updated)?;
        let mut rebuilt_domain_state = self.domain_state.clone();
        if let Some(state) = &mut rebuilt_domain_state {
            state.restore()?;
        }
        let domain_groups = rebuilt_domain_state
            .as_ref()
            .map(|state| state.groups.as_slice());
        let domain_observations = self
            .domain_state
            .as_ref()
            .map(|state| state.observations.as_slice());
        let domain_groups_frozen = self.domain_state.as_ref().map(|state| state.frozen);
        let domain_groups_disabled = self.domain_state.as_ref().map(|state| state.disabled);
        let domain_groups_disabled_at = self
            .domain_state
            .as_ref()
            .and_then(|state| state.disabled_at.filter(|at| *at != 0));
        let network_whitelist = self
            .network_whitelist
            .as_ref()
            .filter(|network| network.searched || !network.name.is_empty());
        let output = CatalogOutput {
            schema: 1,
            updated,
            boxes: &self.boxes,
            domain_groups,
            domain_observations,
            domain_groups_frozen,
            domain_groups_disabled,
            domain_groups_disabled_at,
            network_whitelist,
        };
        if pretty {
            serde_json::to_writer_pretty(&mut writer, &output)
        } else {
            serde_json::to_writer(&mut writer, &output)
        }
        .map_err(|error| CatalogError::new(format!("serialize catalog: {error}")))?;
        writer
            .write_all(b"\n")
            .map_err(|error| CatalogError::new(format!("write catalog: {error}")))
    }

    /// Сохранить полный снимок и синхронизировать файл и каталог до и после переименования.
    pub fn save_atomic(&self, path: impl AsRef<Path>, updated: i64) -> Result<(), CatalogError> {
        write_atomic(
            path.as_ref(),
            16 * 1024,
            MAX_CATALOG_BYTES,
            false,
            |writer| self.write_json_at(writer, updated, false),
        )
    }
}

pub(crate) fn write_atomic(
    path: &Path,
    buffer: usize,
    limit: u64,
    private: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<(), CatalogError>,
) -> Result<(), CatalogError> {
    let path_bytes = path.to_string_lossy().len();
    if path_bytes > MAX_CATALOG_PATH_BYTES {
        return Err(CatalogError::new("catalog path exceeds 255 bytes"));
    }
    replace_file_atomic(path, private, |file| {
        let mut writer = CatalogFileWriter {
            inner: BufWriter::with_capacity(buffer, file),
            remaining: limit,
        };
        write(&mut writer)?;
        writer
            .flush()
            .map_err(|error| CatalogError::new(format!("write catalog: {error}")))?;
        writer
            .inner
            .get_ref()
            .sync_all()
            .map_err(|error| CatalogError::new(format!("sync catalog: {error}")))
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| CatalogError::new(format!("sync catalog directory: {error}")))
}

pub(crate) fn replace_file_atomic(
    path: &Path,
    private: bool,
    write: impl FnOnce(File) -> Result<(), CatalogError>,
) -> Result<(), CatalogError> {
    if path.file_name().is_none() {
        return Err(CatalogError::new("нет имени файла для записи"));
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| CatalogError::new(format!("system clock: {error}")))?
        .as_nanos();
    let sequence = NEXT_ATOMIC_REPLACEMENT.fetch_add(1, Ordering::Relaxed);
    let temporary_path = path.with_file_name(format!(
        ".r2o-new.{}.{nonce}.{sequence}",
        std::process::id()
    ));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let file = options
        .open(&temporary_path)
        .map_err(|error| CatalogError::new(format!("{}: {error}", temporary_path.display())))?;
    let result = write(file).and_then(|()| {
        fs::rename(&temporary_path, path)
            .map_err(|error| CatalogError::new(format!("не заменить {}: {error}", path.display())))
    });
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

impl Catalog {
    pub fn match_fingerprint(&self, observed: &Fingerprint) -> Option<usize> {
        self.boxes
            .iter()
            .position(|box_record| box_record.fingerprint.is_compatible_with(observed))
    }

    /// C `prune_unavailable_domain_groups`: удалить группы без enabled-плана.
    fn prune_unavailable_domain_groups(&mut self) {
        let Self {
            domain_state,
            boxes,
            ..
        } = self;
        let Some(state) = domain_state else {
            return;
        };
        state.groups.retain(|group| {
            // C `transport==17 ? "quic" : "tls"`, `strcmp` по id/proto.
            let proto = if group.key.transport == 17 {
                "quic"
            } else {
                "tls"
            };
            boxes.iter().any(|box_record| {
                box_record.plans.iter().any(|plan| {
                    plan.enabled
                        && !plan.text.is_empty()
                        && plan.id == group.plan_id
                        && plan.proto == proto
                })
            })
        });
    }

    /// Replay handshake не доказывает приложение. В безымянной коробке
    /// одиночное такое подтверждение не должно закреплять здоровый домен
    /// в обходе; при загрузке такие привязки удаляются.
    fn prune_weak_generic_bindings(&mut self) {
        for box_record in &mut self.boxes {
            if !box_record.fingerprint.signals.is_empty() {
                continue;
            }
            box_record
                .bindings
                .retain(|binding| !(binding.verified_by == 6 && binding.successes < 2));
        }
    }

    /// Свести голосовые auto-коробки в одну. Каждый голосовой канал
    /// добавлял отдельную коробку `auto-{plan_id}`, потому что план
    /// привязан к точной UDP-точке. Для каталога это один голосовой
    /// сервис: планы и привязки сохраняются, а лишние коробки исчезают.
    fn merge_voice_boxes(&mut self) {
        const VOICE_BOX: &str = "auto-voice";
        let is_voice_only = |record: &BoxRecord| {
            record.id.starts_with("auto-")
                && record.id != VOICE_BOX
                && record.fingerprint.signals.is_empty()
                && (!record.plans.is_empty() || !record.bindings.is_empty())
                && record.plans.iter().all(|plan| plan.proto == "voice")
                && record.bindings.iter().all(|binding| {
                    binding.transport == 17 && binding.shape == r2o_core::control::SHAPE_VOICE
                })
        };
        if !self.boxes.iter().any(is_voice_only) {
            return;
        }
        let mut plans = Vec::new();
        let mut bindings = Vec::new();
        let mut created = 0_i64;
        let mut updated = 0_i64;
        for record in self.boxes.iter().filter(|record| is_voice_only(record)) {
            plans.extend(record.plans.iter().cloned());
            bindings.extend(record.bindings.iter().cloned());
            if record.created != 0 {
                created = if created == 0 {
                    record.created
                } else {
                    created.min(record.created)
                };
            }
            updated = updated.max(record.updated);
        }
        self.boxes.retain(|record| !is_voice_only(record));
        let target =
            if let Some(index) = self.boxes.iter().position(|record| record.id == VOICE_BOX) {
                &mut self.boxes[index]
            } else {
                self.boxes.push(BoxRecord {
                    id: VOICE_BOX.into(),
                    created,
                    updated,
                    ..BoxRecord::default()
                });
                self.boxes.last_mut().expect("just pushed")
            };
        for plan in plans {
            if !target.plans.iter().any(|saved| saved.id == plan.id) {
                target.plans.push(plan);
            }
        }
        for binding in bindings {
            if !target.bindings.iter().any(|saved| {
                saved.kind == binding.kind
                    && saved.target == binding.target
                    && saved.port == binding.port
                    && saved.transport == binding.transport
                    && saved.family == binding.family
                    && saved.shape == binding.shape
                    && saved.plan_id == binding.plan_id
            }) {
                target.bindings.push(binding);
            }
        }
        if target.created == 0 {
            target.created = created;
        }
        target.updated = target.updated.max(updated);
    }

    /// Удалить коробки, которые не дают ни одной цели: нет привязок и
    /// примет, а планы не используются доменными наблюдениями/группами.
    pub fn prune_empty_boxes(&mut self) {
        let Self {
            boxes,
            domain_state,
            ..
        } = self;
        let referenced: HashSet<&str> = domain_state
            .as_ref()
            .map(|state| {
                state
                    .observations
                    .iter()
                    .map(|observation| observation.plan_id.as_str())
                    .chain(state.groups.iter().map(|group| group.plan_id.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        boxes.retain(|box_record| {
            !box_record.bindings.is_empty()
                || !box_record.fingerprint.signals.is_empty()
                || box_record
                    .plans
                    .iter()
                    .any(|plan| referenced.contains(plan.id.as_str()))
        });
    }

    fn validate(&self) -> Result<(), CatalogError> {
        for (box_index, box_record) in self.boxes.iter().enumerate() {
            validate_string(&box_record.id, 39, "box.id")?;
            if box_record.fingerprint.signals.len() > MAX_SIGNALS {
                return Err(CatalogError::new(format!(
                    "box {box_index}: fingerprint has more than {MAX_SIGNALS} signals"
                )));
            }
            timestamp_date(box_record.created)?;
            timestamp_date(box_record.updated)?;
            for signal in &box_record.fingerprint.signals {
                validate_string(&signal.kind, 23, "signal.kind")?;
            }
            for plan in &box_record.plans {
                validate_string(&plan.id, 39, "plan.id")?;
                validate_string(&plan.proto, 7, "plan.proto")?;
                validate_string(&plan.text, usize::MAX, "plan.text")?;
                timestamp_date(plan.added)?;
            }
            for binding in &box_record.bindings {
                validate_string(&binding.kind, 7, "binding.kind")?;
                validate_string(&binding.target, 255, "binding.target")?;
                validate_string(&binding.plan_id, 39, "binding.plan_id")?;
                validate_string(&binding.probe_path, 511, "binding.probe_path")?;
                validate_string(&binding.ech_origin, 255, "binding.ech_origin")?;
                timestamp_date(binding.confirmed)?;
                if !matches!(binding.family, 4 | 6) {
                    return Err(CatalogError::new(format!(
                        "box {box_index}: binding.family must be 4 or 6"
                    )));
                }
                if binding.tcp_profile > 2 {
                    return Err(CatalogError::new(format!(
                        "box {box_index}: binding.tcp_profile must be 0, 1 or 2"
                    )));
                }
                if (binding.kind == "raw" || !binding.raw_profile.is_empty())
                    && !crate::raw_discovery::valid_binding(binding)
                {
                    return Err(CatalogError::new(format!(
                        "box {box_index}: invalid RAW endpoint binding"
                    )));
                }
                if let Some(recheck_since) = binding.recheck_since {
                    timestamp_date(recheck_since)?;
                }
            }
        }
        if let Some(groups) = &self.domain_state {
            if groups.groups.len() > MAX_DOMAIN_GROUPS {
                return Err(CatalogError::new("too many domain groups"));
            }
            if groups.observations.len() > MAX_DOMAIN_OBSERVATIONS {
                return Err(CatalogError::new("too many domain observations"));
            }
            for group in &groups.groups {
                validate_string(&group.suffix, 255, "domain_group.suffix")?;
                validate_string(&group.plan_id, 39, "domain_group.plan_id")?;
                validate_group_key(&group.key)?;
            }
            for observation in &groups.observations {
                validate_string(&observation.name, 255, "domain_observation.name")?;
                validate_string(&observation.plan_id, 39, "domain_observation.plan_id")?;
                validate_group_key(&observation.key)?;
                timestamp_date(observation.at)?;
            }
            if let Some(disabled_at) = groups.disabled_at {
                timestamp_date(disabled_at)?;
            }
        }
        if let Some(network) = &self.network_whitelist {
            validate_string(&network.name, 255, "network_whitelist.name")?;
            if let Some(confirmed_at) = network.confirmed_at {
                timestamp_date(confirmed_at)?;
            }
        }
        Ok(())
    }
}

fn validate_donor_plan_texts(source: &Path) -> Result<(), CatalogError> {
    let raw = fs::read(source)
        .map_err(|error| CatalogError::new(format!("не прочитать каталог донора: {error}")))?;
    let value: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|error| CatalogError::new(format!("каталог донора не разобран: {error}")))?;
    let Some(boxes) = value.get("boxes").and_then(serde_json::Value::as_array) else {
        return Ok(());
    };
    for record in boxes {
        let Some(plans) = record.get("plans").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for plan in plans {
            let Some(text) = plan.get("text").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let id = plan
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let mut text = text.to_owned();
            rename_donor_plan_header(&mut text).map_err(|error| {
                CatalogError::new(format!("план {id} нельзя безопасно перенести: {error}"))
            })?;
            crate::plan_text::compile_text(&text).map_err(|error| {
                CatalogError::new(format!("план {id} не проходит проверку R2O: {error}"))
            })?;
        }
    }
    Ok(())
}

fn rename_donor_plan_header(text: &mut String) -> Result<(), String> {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        let trimmed = content.trim_matches([' ', '\t', '\r']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            offset += line.len();
            continue;
        }
        let leading = content.len() - content.trim_start_matches([' ', '\t']).len();
        let start = offset + leading;
        if let Some(rest) = trimmed.strip_prefix("d2k-plan") {
            if rest.is_empty() || rest.starts_with([' ', '\t']) {
                text.replace_range(start..start + "d2k-plan".len(), "r2o-plan");
                return Ok(());
            }
        }
        if trimmed.starts_with("r2o-plan ") {
            return Ok(());
        }
        return Err("первая директива должна задавать заголовок плана".into());
    }
    Err("текст плана пуст".into())
}

fn destination_exists(path: &Path) -> Result<bool, CatalogError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(CatalogError::new(format!(
            "не проверить целевой каталог: {error}"
        ))),
    }
}

fn write_new_catalog(path: &Path, content: &[u8], sequence: usize) -> Result<bool, CatalogError> {
    if path.to_string_lossy().len() > MAX_CATALOG_PATH_BYTES {
        return Err(CatalogError::new("путь целевого каталога длиннее 255 байт"));
    }
    if destination_exists(path)? {
        return Ok(false);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| CatalogError::new(format!("не создать каталог состояния: {error}")))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| CatalogError::new("у целевого каталога нет имени файла"))?;
    let mut temporary_name = file_name.to_os_string();
    temporary_name.push(format!(".import.{}.{}", std::process::id(), sequence));
    let temporary = path.with_file_name(temporary_name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|error| CatalogError::new(format!("не создать временный каталог: {error}")))?;
    let result = (|| {
        file.write_all(content)
            .map_err(|error| CatalogError::new(format!("не записать каталог: {error}")))?;
        file.sync_all()
            .map_err(|error| CatalogError::new(format!("не синхронизировать каталог: {error}")))?;
        drop(file);
        match fs::hard_link(&temporary, path) {
            Ok(()) => {
                File::open(parent)
                    .and_then(|directory| directory.sync_all())
                    .map_err(|error| {
                        CatalogError::new(format!("не закрепить каталог состояния: {error}"))
                    })?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(CatalogError::new(format!(
                "не опубликовать импортированный каталог: {error}"
            ))),
        }
    })();
    let _ = fs::remove_file(&temporary);
    result
}

#[cfg(test)]
#[test]
fn импорт_не_удаляет_файл_который_ему_не_удалось_создать() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("r2o-import-temp-{}-{nonce}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("catalog.json");
    let sequence = usize::MAX;
    let occupied = path.with_file_name(format!(
        "catalog.json.import.{}.{sequence}",
        std::process::id()
    ));
    let another_snapshot = "снимок другой операции".as_bytes();
    fs::write(&occupied, another_snapshot).unwrap();

    assert!(write_new_catalog(&path, br#"{"boxes":[]}"#, sequence).is_err());
    assert_eq!(fs::read(&occupied).unwrap(), another_snapshot);
    assert!(!path.exists());
    fs::remove_file(occupied).unwrap();
    fs::remove_dir(directory).unwrap();
}

fn merge_optional<T: Clone + PartialEq>(
    base: Option<&T>,
    local: Option<&T>,
    latest: Option<&T>,
    merge: impl Fn(Option<&T>, &T, &T) -> T,
) -> Option<T> {
    if local == base {
        return latest.cloned();
    }
    if latest == base || local == latest {
        return local.cloned();
    }
    match (local, latest) {
        (Some(local), Some(latest)) => Some(merge(base, local, latest)),
        // A deletion based on the shared baseline wins over a stale edit.
        _ => None,
    }
}

fn merge_entries<'a, T, K>(
    base: &'a [T],
    local: &'a [T],
    latest: &'a [T],
    key: impl Fn(&'a T) -> K,
    merge: impl Fn(Option<&T>, &T, &T) -> T,
) -> Vec<T>
where
    T: Clone + PartialEq,
    K: Eq + Hash,
{
    let capacity = base.len().max(local.len()).max(latest.len());
    let mut index = HashMap::with_capacity(capacity);
    let mut rows = Vec::with_capacity(capacity);
    for (snapshot, records) in [base, local, latest].into_iter().enumerate() {
        for record in records {
            let row = *index.entry(key(record)).or_insert_with(|| {
                let next = rows.len();
                rows.push([None; 3]);
                next
            });
            // Как и при последовательном поиске, берём первую строку снимка.
            rows[row][snapshot].get_or_insert(record);
        }
    }
    drop(index);
    let mut merged = Vec::with_capacity(rows.len());
    merged.extend(
        rows.into_iter()
            .filter_map(|[base, local, latest]| merge_optional(base, local, latest, &merge)),
    );
    merged
}

fn merge_field<T: Clone + PartialEq>(base: Option<&T>, local: &T, latest: &T) -> T {
    if base.is_some_and(|base| local == base) {
        latest.clone()
    } else {
        local.clone()
    }
}

fn merge_counter(base: Option<i32>, local: i32, latest: i32) -> i32 {
    match base {
        Some(base) if local == base => latest,
        Some(base) if latest == base => local,
        Some(base) => {
            let merged = i64::from(base) + i64::from(local) - i64::from(base) + i64::from(latest)
                - i64::from(base);
            merged.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
        }
        None => local.saturating_add(latest),
    }
}

fn merge_box_record(base: Option<&BoxRecord>, local: &BoxRecord, latest: &BoxRecord) -> BoxRecord {
    let base_fingerprint = base.map(|base| &base.fingerprint);
    let base_fingerprint_default = Fingerprint::default();
    let base_fingerprint = base_fingerprint.unwrap_or(&base_fingerprint_default);
    let signals = merge_entries(
        &base_fingerprint.signals,
        &local.fingerprint.signals,
        &latest.fingerprint.signals,
        |signal| {
            (
                signal.kind.as_str(),
                signal.ttl,
                signal.ttl_delta,
                signal.tos,
                signal.ipid,
                signal.volume,
            )
        },
        merge_signal,
    );
    let fingerprint = Fingerprint {
        method: merge_field(
            Some(&base_fingerprint.method),
            &local.fingerprint.method,
            &latest.fingerprint.method,
        ),
        signals,
    };
    let base_plans = base.map_or(&[][..], |base| base.plans.as_slice());
    let plans = merge_entries(
        base_plans,
        &local.plans,
        &latest.plans,
        |plan| plan.id.as_str(),
        merge_plan,
    );
    let base_bindings = base.map_or(&[][..], |base| base.bindings.as_slice());
    let bindings = merge_entries(
        base_bindings,
        &local.bindings,
        &latest.bindings,
        binding_merge_key,
        merge_binding,
    );

    BoxRecord {
        id: local.id.clone(),
        created: local.created.min(latest.created),
        updated: local.updated.max(latest.updated),
        fingerprint,
        plans,
        bindings,
    }
}

fn merge_signal(base: Option<&Signal>, local: &Signal, latest: &Signal) -> Signal {
    Signal {
        kind: merge_field(base.map(|base| &base.kind), &local.kind, &latest.kind),
        ttl: merge_field(base.map(|base| &base.ttl), &local.ttl, &latest.ttl),
        ttl_delta: merge_field(
            base.map(|base| &base.ttl_delta),
            &local.ttl_delta,
            &latest.ttl_delta,
        ),
        tos: merge_field(base.map(|base| &base.tos), &local.tos, &latest.tos),
        ipid: merge_field(base.map(|base| &base.ipid), &local.ipid, &latest.ipid),
        volume: merge_field(base.map(|base| &base.volume), &local.volume, &latest.volume),
        seen: merge_counter(base.map(|base| base.seen), local.seen, latest.seen),
        packets: merge_field(
            base.map(|base| &base.packets),
            &local.packets,
            &latest.packets,
        ),
    }
}

fn merge_plan(base: Option<&Plan>, local: &Plan, latest: &Plan) -> Plan {
    Plan {
        id: local.id.clone(),
        proto: merge_field(base.map(|base| &base.proto), &local.proto, &latest.proto),
        text: merge_field(base.map(|base| &base.text), &local.text, &latest.text),
        added: local.added.max(latest.added),
        successes: merge_counter(
            base.map(|base| base.successes),
            local.successes,
            latest.successes,
        ),
        enabled: merge_field(
            base.map(|base| &base.enabled),
            &local.enabled,
            &latest.enabled,
        ),
    }
}

fn binding_merge_key(binding: &Binding) -> (&str, &str, &str, u8, u8, u8, u16, &str, &str) {
    (
        binding.kind.as_str(),
        binding.target.as_str(),
        binding.plan_id.as_str(),
        binding.transport,
        binding.family,
        binding.shape,
        binding.port,
        binding.probe_path.as_str(),
        binding.ech_origin.as_str(),
    )
}

fn merge_binding(base: Option<&Binding>, local: &Binding, latest: &Binding) -> Binding {
    Binding {
        kind: local.kind.clone(),
        target: local.target.clone(),
        plan_id: local.plan_id.clone(),
        level: merge_field(base.map(|base| &base.level), &local.level, &latest.level),
        confirmed: local.confirmed.max(latest.confirmed),
        successes: merge_counter(
            base.map(|base| base.successes),
            local.successes,
            latest.successes,
        ),
        enabled: merge_field(
            base.map(|base| &base.enabled),
            &local.enabled,
            &latest.enabled,
        ),
        transport: local.transport,
        port: local.port,
        endpoint: if latest.endpoint.is_empty() {
            local.endpoint.clone()
        } else {
            latest.endpoint.clone()
        },
        dns_query_bytes: merge_field(
            base.map(|base| &base.dns_query_bytes),
            &local.dns_query_bytes,
            &latest.dns_query_bytes,
        ),
        raw_profile: merge_field(
            base.map(|base| &base.raw_profile),
            &local.raw_profile,
            &latest.raw_profile,
        ),
        family: local.family,
        shape: local.shape,
        tcp_profile: merge_field(
            base.map(|base| &base.tcp_profile),
            &local.tcp_profile,
            &latest.tcp_profile,
        ),
        verified_by: merge_field(
            base.map(|base| &base.verified_by),
            &local.verified_by,
            &latest.verified_by,
        ),
        input: merge_field(base.map(|base| &base.input), &local.input, &latest.input),
        probe_path: local.probe_path.clone(),
        ech_origin: local.ech_origin.clone(),
        recheck_since: merge_optional_timestamp(
            base.and_then(|base| base.recheck_since),
            local.recheck_since,
            latest.recheck_since,
        ),
        recheck_mono: merge_field(
            base.map(|base| &base.recheck_mono),
            &local.recheck_mono,
            &latest.recheck_mono,
        ),
        budget: merge_field(base.map(|base| &base.budget), &local.budget, &latest.budget),
    }
}

fn merge_optional_timestamp(
    base: Option<i64>,
    local: Option<i64>,
    latest: Option<i64>,
) -> Option<i64> {
    match (base, local, latest) {
        (Some(base), Some(local), Some(latest)) if local == base => Some(latest),
        (Some(base), Some(local), Some(latest)) if latest == base => Some(local),
        (_, Some(local), Some(latest)) => Some(local.max(latest)),
        (_, local, latest) if local == latest => local,
        (Some(base), None, latest) if latest == Some(base) => None,
        (_, None, _) => None,
        (_, local, _) => local,
    }
}

fn domain_observation_key(observation: &DomainObservation) -> (&str, &str, &GroupKey) {
    (
        observation.name.as_str(),
        observation.plan_id.as_str(),
        &observation.key,
    )
}

fn merge_domain_observation(
    _base: Option<&DomainObservation>,
    local: &DomainObservation,
    latest: &DomainObservation,
) -> DomainObservation {
    if local.at > latest.at {
        local.clone()
    } else if latest.at > local.at {
        latest.clone()
    } else {
        let mut merged = local.clone();
        merged.evidence |= latest.evidence;
        merged
    }
}

fn merge_domain_state(
    base: Option<&DomainState>,
    local: &DomainState,
    latest: &DomainState,
) -> DomainState {
    let base_observations = base.map_or(&[][..], |base| base.observations.as_slice());
    let mut observations = merge_entries(
        base_observations,
        &local.observations,
        &latest.observations,
        domain_observation_key,
        merge_domain_observation,
    );

    // A non-failure observation replaces another plan's non-failure observation
    // for the same domain and group, matching DomainState::learn's bounded slots.
    let mut normalized = Vec::with_capacity(observations.len());
    for observation in observations.drain(..) {
        if observation.evidence & 4 == 0
            && let Some(slot) = normalized.iter().position(|previous: &DomainObservation| {
                previous.name == observation.name
                    && previous.key == observation.key
                    && previous.evidence & 4 == 0
            })
        {
            if observation.at >= normalized[slot].at {
                normalized[slot] = observation;
            }
        } else {
            normalized.push(observation);
        }
    }
    if normalized.len() > 256 {
        normalized.sort_by(|left, right| {
            left.at
                .cmp(&right.at)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.plan_id.cmp(&right.plan_id))
        });
        normalized.drain(..normalized.len() - 256);
    }

    let base_disabled_at = base.and_then(|base| base.disabled_at);
    let disabled_at = match (base_disabled_at, local.disabled_at, latest.disabled_at) {
        (Some(base), local, latest) if local == Some(base) => latest,
        (Some(base), local, latest) if latest == Some(base) => local,
        (_, Some(local), Some(latest)) => Some(local.max(latest)),
        (_, local, latest) if local == latest => local,
        (_, Some(value), None) | (_, None, Some(value)) => Some(value),
        _ => None,
    };
    DomainState {
        groups: Vec::new(),
        observations: normalized,
        frozen: merge_field(base.map(|base| &base.frozen), &local.frozen, &latest.frozen),
        disabled: merge_field(
            base.map(|base| &base.disabled),
            &local.disabled,
            &latest.disabled,
        ),
        disabled_at,
    }
}

fn merge_network_whitelist(
    base: Option<&NetworkWhitelist>,
    local: &NetworkWhitelist,
    latest: &NetworkWhitelist,
) -> NetworkWhitelist {
    let local_confirmed = local.confirmed_at.unwrap_or_default();
    let latest_confirmed = latest.confirmed_at.unwrap_or_default();
    let name = if local_confirmed > latest_confirmed {
        local.name.clone()
    } else if latest_confirmed > local_confirmed {
        latest.name.clone()
    } else {
        merge_field(base.map(|base| &base.name), &local.name, &latest.name)
    };
    let confirmed_at = match (
        base.and_then(|base| base.confirmed_at),
        local.confirmed_at,
        latest.confirmed_at,
    ) {
        (Some(base), Some(local), latest) if local == base => latest,
        (Some(base), local, Some(latest)) if latest == base => local,
        (_, Some(local), Some(latest)) => Some(local.max(latest)),
        (_, local, latest) if local == latest => local,
        (_, Some(value), None) | (_, None, Some(value)) => Some(value),
        _ => None,
    };
    NetworkWhitelist {
        name,
        searched: local.searched || latest.searched,
        tx_only: merge_field(
            base.map(|base| &base.tx_only),
            &local.tx_only,
            &latest.tx_only,
        ),
        confirmed_at,
    }
}

fn same_signal(saved: &Signal, observed: &Signal) -> bool {
    match saved.kind.as_str() {
        "volume" | "rx-volume" | "rx-volume-wire" => {
            (i64::from(saved.volume) - i64::from(observed.volume)).abs() <= VOLUME_SLACK
        }
        _ => {
            saved.ttl.abs_diff(observed.ttl) <= TTL_SLACK
                && saved.tos == observed.tos
                && saved.ipid == observed.ipid
        }
    }
}

fn validate_group_key(key: &GroupKey) -> Result<(), CatalogError> {
    validate_string(&key.probe_path, 255, "domain.probe_path")?;
    validate_string(&key.ech_origin, 255, "domain.ech_origin")
}

fn validate_string(value: &str, max_bytes: usize, field: &str) -> Result<(), CatalogError> {
    if value.as_bytes().contains(&0) {
        return Err(CatalogError::new(format!("{field} contains NUL")));
    }
    if value.len() > max_bytes {
        return Err(CatalogError::new(format!(
            "{field} exceeds {max_bytes} bytes"
        )));
    }
    Ok(())
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

fn default_family() -> u8 {
    4
}

fn serialize_family<S>(family: &u8, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_u8(if *family == 0 { 4 } else { *family })
}

fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn check_json_depth(mut input: &[u8]) -> Result<(), CatalogError> {
    let mut depth = 0_usize;
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        match byte {
            b'"' => loop {
                let Some(index) = memchr::memchr2(b'"', b'\\', input) else {
                    return Ok(());
                };
                let quote = input[index] == b'"';
                let Some(rest) = input.get(index + if quote { 1 } else { 2 }..) else {
                    return Ok(());
                };
                input = rest;
                if quote {
                    break;
                }
            },
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(CatalogError::new(format!(
                        "JSON nesting exceeds {MAX_JSON_DEPTH} levels"
                    )));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn parse_timestamp(value: &str) -> Result<i64, String> {
    if !value.ends_with('Z') {
        return Err("timestamp must be UTC RFC3339 with a Z suffix".into());
    }
    let parsed = OffsetDateTime::parse(value, &Rfc3339).map_err(|error| error.to_string())?;
    if parsed.offset() != UtcOffset::UTC {
        return Err("timestamp must use UTC".into());
    }
    Ok(parsed.unix_timestamp())
}

fn timestamp_date(value: i64) -> Result<OffsetDateTime, CatalogError> {
    let date = OffsetDateTime::from_unix_timestamp(value)
        .map_err(|error| CatalogError::new(format!("invalid Unix timestamp {value}: {error}")))?;
    if !(0..=9999).contains(&date.year()) {
        let error = time::error::Format::InvalidComponent("year");
        return Err(CatalogError::new(format!(
            "format Unix timestamp {value}: {error}"
        )));
    }
    Ok(date)
}

fn format_timestamp(value: i64, buffer: &mut [u8; 20]) -> Result<&str, CatalogError> {
    // Целые секунды UTC занимают ровно 20 байт, включая суффикс Z.
    let length = timestamp_date(value)?
        .format_into(&mut buffer.as_mut_slice(), &Rfc3339)
        .map_err(|error| CatalogError::new(format!("format Unix timestamp {value}: {error}")))?;
    std::str::from_utf8(&buffer[..length]).map_err(|error| CatalogError::new(error.to_string()))
}

#[cfg(test)]
#[test]
fn legacy_group_key_reads_as_network_and_profile_wildcard() {
    let legacy: GroupKey = serde_json::from_str(
        r#"{"transport":6,"family":4,"shape":1,"probe_path":"/","ech_origin":""}"#,
    )
    .unwrap();
    assert_eq!(legacy.network_id, 0);
    assert_eq!(legacy.client_profile, 0);
    assert_eq!(legacy.cluster_id, 0);
    let current = GroupKey {
        network_id: 42,
        client_profile: 2,
        cluster_id: 7,
        ..legacy.clone()
    };
    assert!(legacy.fits(&current));
    assert!(current.fits(&legacy));
    let mut root = legacy.clone();
    root.probe_path = "/".into();
    let mut empty = legacy.clone();
    empty.probe_path.clear();
    assert!(root.fits(&empty));
    assert!(empty.fits(&root));
    let modern_ts = GroupKey {
        shape: r2o_core::control::SHAPE_MODERN_TS,
        ..legacy.clone()
    };
    assert!(modern_ts.fits(&legacy));
    let ech_ts = GroupKey {
        shape: r2o_core::control::SHAPE_ECH_TS,
        ..legacy.clone()
    };
    assert!(ech_ts.fits(&legacy));
    let legacy_shape = GroupKey {
        shape: r2o_core::control::SHAPE_LEGACY,
        ..legacy.clone()
    };
    assert!(!legacy_shape.fits(&legacy));
    let other_network = GroupKey {
        network_id: 43,
        ..current.clone()
    };
    assert!(!current.fits(&other_network));
    let other_cluster = GroupKey {
        cluster_id: 8,
        ..current.clone()
    };
    assert!(!current.fits(&other_cluster));
    let unknown_cluster = GroupKey {
        cluster_id: 0,
        ..current.clone()
    };
    assert!(current.fits(&unknown_cluster));
    assert!(unknown_cluster.fits(&current));
}

#[cfg(test)]
#[test]
fn cluster_id_uses_ip_prefix_family_and_profile() {
    let base = cluster_id_for_endpoint("173.194.160.161:443", "tls", 11, 2);
    assert_ne!(base, 0);
    assert_eq!(
        base,
        cluster_id_for_endpoint("173.194.160.164:443", "tls", 11, 2)
    );
    assert_ne!(
        base,
        cluster_id_for_endpoint("173.194.161.161:443", "tls", 11, 2)
    );
    assert_ne!(
        base,
        cluster_id_for_endpoint("173.194.160.161:443", "quic", 11, 2)
    );
    assert_eq!(
        base,
        cluster_id_for_endpoint(
            "173.194.160.161:443",
            "tls",
            r2o_core::control::SHAPE_MODERN_TS,
            2
        ),
        "MODERN and MODERN_TS share the same base cluster"
    );
    assert_ne!(
        base,
        cluster_id_for_endpoint(
            "173.194.160.161:443",
            "tls",
            r2o_core::control::SHAPE_LEGACY,
            2
        )
    );
    assert_ne!(
        base,
        cluster_id_for_endpoint("173.194.160.161:443", "tls", 11, 1)
    );
    assert_eq!(
        cluster_id_for_endpoint("rr1---sn-aj5go5-5i.c.youtube.com:443", "tls", 11, 2),
        0
    );
    assert_eq!(cluster_id_for_endpoint("173.194.160.161:443", "", 11, 2), 0);
}

#[cfg(test)]
#[test]
fn legacy_cluster_id_bridges_old_context_records_without_cross_subnet_leak() {
    let endpoint = "173.194.160.161:443";
    let modern = cluster_id_for_endpoint(endpoint, "tls", r2o_core::control::SHAPE_MODERN, 2);
    let modern_ts = cluster_id_for_endpoint(endpoint, "tls", r2o_core::control::SHAPE_MODERN_TS, 2);
    assert_eq!(modern, modern_ts);
    let legacy =
        legacy_cluster_id_for_endpoint(endpoint, "tls", r2o_core::control::SHAPE_MODERN_TS, 2);
    assert_ne!(legacy, 0);
    assert_ne!(legacy, modern);

    let old_record = GroupKey {
        transport: 6,
        family: 4,
        shape: r2o_core::control::SHAPE_MODERN_TS,
        client_profile: 2,
        cluster_id: legacy,
        ..GroupKey::default()
    };
    let current_target = GroupKey {
        cluster_id: modern,
        cluster_id_legacy: legacy,
        ..old_record.clone()
    };
    assert!(current_target.fits(&old_record));
    assert!(old_record.fits(&current_target));

    let neighbour_legacy = legacy_cluster_id_for_endpoint(
        "173.194.161.161:443",
        "tls",
        r2o_core::control::SHAPE_MODERN_TS,
        2,
    );
    let neighbour = GroupKey {
        cluster_id: cluster_id_for_endpoint(
            "173.194.161.161:443",
            "tls",
            r2o_core::control::SHAPE_MODERN_TS,
            2,
        ),
        cluster_id_legacy: neighbour_legacy,
        ..old_record.clone()
    };
    assert!(!current_target.fits(&neighbour));
    assert!(!neighbour.fits(&current_target));
}

#[cfg(test)]
#[test]
fn replay_only_generic_bindings_are_pruned_on_load() {
    let binding = Binding {
        kind: "name".into(),
        target: "healthy.example.org".into(),
        plan_id: "p".into(),
        verified_by: 6,
        successes: 1,
        transport: 6,
        family: 4,
        shape: 1,
        ..Binding::default()
    };
    let mut fingerprinted = BoxRecord {
        id: "fingerprinted".into(),
        created: 1,
        updated: 1,
        bindings: vec![binding.clone()],
        ..BoxRecord::default()
    };
    fingerprinted.fingerprint.signals.push(Signal {
        kind: "rst".into(),
        ..Signal::default()
    });
    let catalog = Catalog {
        boxes: vec![
            BoxRecord {
                id: "generic".into(),
                created: 1,
                updated: 1,
                bindings: vec![binding],
                ..BoxRecord::default()
            },
            fingerprinted,
        ],
        ..Catalog::default()
    };
    let encoded = catalog.to_json_at(1_700_000_000).unwrap();
    let parsed = Catalog::parse(encoded.as_bytes()).unwrap();
    assert_eq!(parsed.boxes.len(), 1);
    assert_eq!(parsed.boxes[0].id, "fingerprinted");
    assert_eq!(parsed.boxes[0].bindings.len(), 1);
}

#[cfg(test)]
#[test]
fn empty_generic_boxes_are_pruned_on_load() {
    let plan = Plan {
        id: "p".into(),
        proto: "tls".into(),
        text: "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n".into(),
        added: 1,
        successes: 1,
        enabled: true,
    };
    let binding = Binding {
        kind: "name".into(),
        target: "kept.example.org".into(),
        plan_id: "p".into(),
        transport: 6,
        family: 4,
        shape: 1,
        ..Binding::default()
    };
    let catalog = Catalog {
        boxes: vec![
            BoxRecord {
                id: "empty".into(),
                created: 1,
                updated: 1,
                plans: vec![plan],
                ..BoxRecord::default()
            },
            BoxRecord {
                id: "kept".into(),
                created: 1,
                updated: 1,
                bindings: vec![binding],
                ..BoxRecord::default()
            },
        ],
        ..Catalog::default()
    };
    let encoded = catalog.to_json_at(1_700_000_000).unwrap();
    let parsed = Catalog::parse(encoded.as_bytes()).unwrap();
    assert_eq!(parsed.boxes.len(), 1);
    assert_eq!(parsed.boxes[0].id, "kept");
}

#[cfg(test)]
#[test]
fn voice_auto_boxes_merge_on_load() {
    let voice_plan = |id: &str| Plan {
        id: id.into(),
        proto: "voice".into(),
        text: format!("r2o-plan 1 5\nid {id}\nproto udp voice\nipfrag 1\n"),
        added: 1,
        successes: 1,
        enabled: true,
    };
    let voice_binding = |target: &str, plan_id: &str| Binding {
        kind: "addr".into(),
        target: target.into(),
        plan_id: plan_id.into(),
        level: 3,
        transport: 17,
        family: 4,
        shape: r2o_core::control::SHAPE_VOICE,
        ..Binding::default()
    };
    let catalog = Catalog {
        boxes: vec![
            BoxRecord {
                id: "auto-v1".into(),
                created: 1,
                updated: 2,
                plans: vec![voice_plan("v1")],
                bindings: vec![voice_binding("35.214.156.14", "v1")],
                ..BoxRecord::default()
            },
            BoxRecord {
                id: "auto-v2".into(),
                created: 2,
                updated: 3,
                plans: vec![voice_plan("v2")],
                bindings: vec![voice_binding("104.29.153.155", "v2")],
                ..BoxRecord::default()
            },
        ],
        ..Catalog::default()
    };
    let encoded = catalog.to_json_at(1_700_000_000).unwrap();
    let parsed = Catalog::parse(encoded.as_bytes()).unwrap();
    assert_eq!(parsed.boxes.len(), 1);
    assert_eq!(parsed.boxes[0].id, "auto-voice");
    assert_eq!(parsed.boxes[0].plans.len(), 2);
    assert_eq!(parsed.boxes[0].bindings.len(), 2);
}

#[cfg(test)]
#[test]
fn restored_old_cluster_group_matches_same_subnet_but_not_neighbour() {
    use r2o_core::control::{SHAPE_MODERN, SHAPE_MODERN_TS};

    let endpoint = "173.194.160.161:443";
    let legacy = legacy_cluster_id_for_endpoint(endpoint, "tls", SHAPE_MODERN_TS, 2);
    let key = GroupKey {
        transport: 6,
        family: 4,
        shape: SHAPE_MODERN_TS,
        client_profile: 2,
        cluster_id: legacy,
        ..GroupKey::default()
    };
    let mut state = DomainState {
        observations: ["a", "b", "c"]
            .iter()
            .enumerate()
            .map(|(index, label)| DomainObservation {
                name: format!("{label}.example.org"),
                plan_id: "p1".into(),
                key: key.clone(),
                evidence: 1,
                at: 1_700_000_000 + index as i64,
                source: 1,
                ..DomainObservation::default()
            })
            .collect(),
        ..DomainState::default()
    };
    state.restore().unwrap();
    assert_eq!(state.groups.len(), 1);
    assert_eq!(state.groups[0].suffix, "example.org");

    let current = GroupKey {
        shape: SHAPE_MODERN_TS,
        cluster_id: cluster_id_for_endpoint(endpoint, "tls", SHAPE_MODERN, 2),
        cluster_id_legacy: legacy,
        ..key.clone()
    };
    assert!(state.match_domain("a.example.org", &current).is_some());

    let neighbour = GroupKey {
        shape: SHAPE_MODERN_TS,
        cluster_id: cluster_id_for_endpoint("173.194.161.161:443", "tls", SHAPE_MODERN, 2),
        cluster_id_legacy: legacy_cluster_id_for_endpoint(
            "173.194.161.161:443",
            "tls",
            SHAPE_MODERN_TS,
            2,
        ),
        ..key
    };
    assert!(state.match_domain("a.example.org", &neighbour).is_none());
}

struct Timestamp(i64);

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, Visitor};

        struct TimestampVisitor;

        impl Visitor<'_> for TimestampVisitor {
            type Value = Timestamp;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a UTC RFC3339 timestamp")
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Timestamp, E> {
                parse_timestamp(value).map(Timestamp).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TimestampVisitor)
    }
}

mod timestamp {
    use super::*;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        Timestamp::deserialize(deserializer).map(|timestamp| timestamp.0)
    }

    pub fn serialize<S>(value: &i64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut buffer = [0; 20];
        let value = format_timestamp(*value, &mut buffer).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&value)
    }
}

mod optional_timestamp {
    use super::*;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<Timestamp>::deserialize(deserializer)
            .map(|value| value.map(|timestamp| timestamp.0))
    }

    pub fn serialize<S>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(value) => {
                let mut buffer = [0; 20];
                let value =
                    format_timestamp(*value, &mut buffer).map_err(serde::ser::Error::custom)?;
                serializer.serialize_some(value)
            }
            None => serializer.serialize_none(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct CatalogInput {
    schema: Option<u32>,
    #[serde(deserialize_with = "null_to_default")]
    boxes: Vec<BoxRecord>,
    domain_observations: Option<Vec<DomainObservation>>,
    domain_groups_frozen: Option<bool>,
    domain_groups_disabled: Option<bool>,
    #[serde(with = "optional_timestamp")]
    domain_groups_disabled_at: Option<i64>,
    network_whitelist: Option<NetworkWhitelist>,
}

#[derive(Serialize)]
struct CatalogOutput<'a> {
    schema: u8,
    #[serde(serialize_with = "timestamp::serialize")]
    updated: i64,
    boxes: &'a [BoxRecord],
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_groups: Option<&'a [DomainGroup]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_observations: Option<&'a [DomainObservation]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_groups_frozen: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_groups_disabled: Option<bool>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_timestamp_ref::serialize"
    )]
    domain_groups_disabled_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_whitelist: Option<&'a NetworkWhitelist>,
}

mod optional_timestamp_ref {
    use super::*;

    pub fn serialize<S>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        optional_timestamp::serialize(value, serializer)
    }
}

fn option_is_zero(value: &Option<i64>) -> bool {
    value.is_none_or(|timestamp| timestamp == 0)
}

#[test]
fn excluded_server_does_not_remove_other_addresses_or_names() {
    let list = r2o_core::cidr::Cidrs::user("192.0.2.0/25\n2001:db8::5").unwrap();
    let mut catalog = Catalog::default();
    let i = catalog.r2o_box_ensure("shared");
    for (kind, target, endpoint) in [
        ("addr", "192.0.2.3", ""),
        ("name", "a.example.org", "192.0.2.1:443"),
        ("name", "a.example.org", "192.0.2.254:443"),
        ("name", "b.example.org", "[2001:db8::5]:22"),
        ("name", "legacy.example.org", ""),
        ("addr", "2001:db8::6", ""),
    ] {
        catalog.boxes[i].bindings.push(Binding {
            kind: kind.into(),
            target: target.into(),
            endpoint: endpoint.into(),
            plan_id: "shared".into(),
            family: if target.contains(':') || endpoint.starts_with('[') {
                6
            } else {
                4
            },
            shape: 1,
            transport: 6,
            ..Default::default()
        });
    }
    for (name, family) in [("a.example.org", 4), ("b.example.org", 6)] {
        catalog
            .domain_state
            .get_or_insert_with(Default::default)
            .observations
            .push(DomainObservation {
                name: name.into(),
                plan_id: "shared".into(),
                key: GroupKey {
                    family,
                    shape: 1,
                    transport: 6,
                    ..Default::default()
                },
                evidence: 1,
                ..Default::default()
            });
    }
    assert_eq!(catalog.remove_excluded(&list).unwrap(), 3);
    assert_eq!(catalog.remove_excluded(&list).unwrap(), 0);
    let b = &catalog.boxes[i].bindings;
    assert_eq!(b.len(), 3);
    assert_eq!(b[0].endpoint, "192.0.2.254:443");
    assert_eq!(b[1].target, "legacy.example.org");
    assert_eq!(b[2].target, "2001:db8::6");
    assert_eq!(catalog.domain_state.unwrap().observations.len(), 1);
}

#[test]
fn excluded_domain_clears_observations_without_bindings() {
    let list = r2o_core::cidr::Cidrs::user("example.org").unwrap();
    let mut catalog = Catalog::default();
    let state = catalog.domain_state.get_or_insert_with(Default::default);
    for name in ["x.example.org", "notexample.org"] {
        state.observations.push(DomainObservation {
            name: name.into(),
            key: GroupKey {
                family: 4,
                shape: 1,
                transport: 6,
                ..Default::default()
            },
            plan_id: "shared".into(),
            evidence: 1,
            ..Default::default()
        });
    }
    assert_eq!(catalog.remove_excluded(&list).unwrap(), 1);
    let observations = catalog.domain_state.unwrap().observations;
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].name, "notexample.org");
}

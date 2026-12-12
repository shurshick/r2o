//! KeeneticOS already classifies hosts, whole segments and VPN clients. Only
//! resolve policy IDs to the marks NDM actually assigned, never infer a mark
//! from an ordinal or rebuild the router's binding/routing tables.
use super::*;
use serde_json::{Value, json};
use std::sync::Arc;

const DEFAULT: &str = "@default";

#[derive(Debug, PartialEq)]
struct Policy {
    id: String,
    title: String,
    mark: u32,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn hex_mark(mark: &str) -> Option<u32> {
    let digits = mark
        .strip_prefix("0x")
        .or_else(|| mark.strip_prefix("0X"))
        .unwrap_or(mark);
    (digits.len() <= 8 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u32::from_str_radix(digits, 16).ok())?
}

fn normalize(mut rows: Vec<Policy>) -> Option<Vec<Policy>> {
    let mut ids = BTreeSet::new();
    let mut marks = BTreeSet::new();
    let mut default = false;
    for row in &mut rows {
        if !valid_id(&row.id)
            || !marks.insert(row.mark)
            || !ids.insert(row.id.clone())
            || row.title.len() > 512
            || row.title.chars().any(char::is_control)
        {
            return None;
        }
        if row.id.eq_ignore_ascii_case("default") || row.mark == 0 {
            if default {
                return None;
            }
            row.id = DEFAULT.into();
            default = true;
        }
    }
    // A missing NFQA_MARK and a zero mark both mean unmarked traffic.
    if !default {
        rows.insert(
            0,
            Policy {
                id: DEFAULT.into(),
                title: String::new(),
                mark: 0,
            },
        );
    }
    Some(rows)
}

fn from_rci(text: &str) -> Option<Vec<Policy>> {
    let root: Value = serde_json::from_str(text).ok()?;
    let list = root.get("policy").unwrap_or(&root);
    let read = |key: Option<&str>, row: &Value| {
        let id = row.get("name").and_then(Value::as_str).or(key)?;
        let mark = match &row["mark"] {
            Value::String(s) => hex_mark(s)?,
            n => u32::try_from(n.as_u64()?).ok()?,
        };
        Some(Policy {
            id: id.to_owned(),
            title: row["description"].as_str().unwrap_or_default().into(),
            mark,
        })
    };
    let rows = match list {
        Value::Array(values) => values
            .iter()
            .map(|value| read(None, value))
            .collect::<Option<Vec<_>>>()?,
        Value::Object(map) if map.contains_key("mark") => vec![read(None, list)?],
        Value::Object(map) if !map.is_empty() => map
            .iter()
            .map(|(id, value)| read(Some(id), value))
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    normalize(rows)
}

fn from_cli(text: &str) -> Option<Vec<Policy>> {
    let rows = text
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let mut fields = line.splitn(3, '\t');
            Some(Policy {
                id: fields.next()?.into(),
                mark: hex_mark(fields.next()?)?,
                title: fields.next()?.into(),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    normalize(rows)
}

fn discover() -> Result<Vec<Policy>> {
    if let Ok(RciRead::Snapshot(body)) = read_rci(
        &["http://127.0.0.1:79/rci/show/ip/policy"],
        Instant::now() + Duration::from_secs(1),
    ) && let Some(rows) = from_rci(&body)
    {
        return Ok(rows);
    }
    let helper = env::var("R2O_POLICY_HELPER").map_err(|_| error("нет адаптера политик"))?;
    let text = command("sh", &[&helper, "--policy-snapshot"], None)?;
    from_cli(&text).ok_or_else(|| error("неоднозначный список политик"))
}

#[derive(Debug)]
struct Selection {
    exclude: bool,
    ids: Vec<String>,
    legacy: Option<String>,
}

impl Selection {
    fn parse(mode: &str, text: &str) -> Option<Self> {
        if mode.is_empty() && text.is_empty() {
            return None;
        }
        let legacy = mode.is_empty().then(|| text.to_owned());
        let ids = if matches!(mode, "include" | "exclude") {
            text.split(',').map(str::to_owned).collect()
        } else {
            Vec::new()
        };
        Some(Self {
            exclude: mode == "exclude",
            ids,
            legacy,
        })
    }

    fn configured() -> Option<Self> {
        Self::parse(
            &value("KEENETIC_POLICY_MODE", ""),
            &value("KEENETIC_POLICY", ""),
        )
    }

    fn bind_legacy(&mut self, rows: &[Policy]) {
        let Some(name) = &self.legacy else {
            return;
        };
        let mut matches = rows.iter().filter(|row| &row.title == name);
        if let Some(row) = rows.iter().find(|row| &row.id == name).or_else(|| {
            let first = matches.next()?;
            matches.next().is_none().then_some(first)
        }) {
            self.ids = vec![row.id.clone()];
            self.legacy = None;
        }
    }

    fn allowed(&self, rows: &[Policy]) -> Option<Arc<[u32]>> {
        let ids: BTreeSet<_> = self.ids.iter().collect();
        if ids.is_empty()
            || ids.len() != self.ids.len()
            || !ids.iter().all(|id| rows.iter().any(|row| &row.id == *id))
        {
            return None;
        }
        let mut marks: Vec<_> = rows
            .iter()
            .filter(|row| ids.contains(&row.id) != self.exclude)
            .map(|row| row.mark)
            .collect();
        marks.sort_unstable();
        Some(marks.into())
    }
}

// Both families share one read of NDM per TTL in merged mode. Route snapshots
// hold only a sorted slice of allowed marks. There is no per-packet I/O.
pub struct PolicyMonitor {
    selection: Selection,
    next: Instant,
    ttl: Duration,
    marks: Arc<[u32]>,
}

impl PolicyMonitor {
    pub fn configured() -> Option<Self> {
        let selection = Selection::configured()?;
        let ttl = Duration::from_secs(
            value("R2O_KEENETIC_POLICY_TTL", "60")
                .parse::<u32>()
                .unwrap_or(60)
                .into(),
        );
        Some(Self {
            selection,
            next: Instant::now(),
            ttl,
            marks: Arc::default(),
        })
    }

    pub fn refresh(&mut self) -> Arc<[u32]> {
        static CACHE: Mutex<Option<(Instant, Option<Vec<Policy>>)>> = Mutex::new(None);
        let now = Instant::now();
        if now >= self.next {
            let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
            if cache
                .as_ref()
                .is_none_or(|(at, _)| now.saturating_duration_since(*at) >= self.ttl)
            {
                *cache = Some((now, discover().ok()));
            }
            let (at, rows) = cache.as_ref().unwrap();
            self.next = *at + self.ttl;
            let allowed = rows.as_ref().and_then(|rows| {
                self.selection.bind_legacy(rows);
                self.selection.allowed(rows)
            });
            self.marks = allowed.unwrap_or_else(|| {
                eprintln!("r2o: не удалось подтвердить выбранные политики Keenetic, клиентские потоки пропускаются");
                Arc::default()
            });
        }
        self.marks.clone()
    }
}

pub fn panel(args: &[String]) -> Result<()> {
    if !is_keenetic() {
        return Err(error("политики доступны только на Keenetic"));
    }
    let manual = !value("ONLY_MARK", "").is_empty();
    let rows = discover()?;
    let mut selection = match args {
        [] => Selection::configured(),
        [mode, ids] if !manual && mode == "all" && ids.is_empty() => None,
        [mode, ids]
            if !manual && matches!(mode.as_str(), "include" | "exclude") && ids.len() <= 1900 =>
        {
            let selected = Selection::parse(mode, ids).unwrap();
            if selected.allowed(&rows).is_none() {
                return Err(error("неизвестная политика"));
            }
            Some(selected)
        }
        _ => return Err(error("неверный выбор политик")),
    };
    if let Some(selected) = &mut selection {
        selected.bind_legacy(&rows);
    }
    let mode = match &selection {
        None => "all",
        Some(s) if s.exclude => "exclude",
        _ => "include",
    };
    let missing = selection
        .as_ref()
        .is_some_and(|s| s.allowed(&rows).is_none());
    let selected = selection.map(|s| s.ids).unwrap_or_default();
    let policies: Vec<_> = rows
        .iter()
        .map(|row| json!({"id":row.id,"title":row.title}))
        .collect();
    println!(
        "{}",
        json!({"policies":policies,"mode":mode,"selected":selected,"missing":missing,"manual":manual})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const DUMP: &str = "Home7\tff010201\tВся семья\nVPNX\t00ab\tОфис, VPN\n";
    #[test]
    fn cli_and_rci_keep_names_and_network_order_independent_of_host() {
        let cli = from_cli(DUMP).unwrap();
        for rci in [
            r#"{"policy":[{"name":"Home7","mark":"ff010201","description":"Вся семья"},{"name":"VPNX","mark":171,"description":"Офис, VPN"}]}"#,
            r#"{"Home7":{"mark":"0xff010201","description":"Вся семья"},"VPNX":{"mark":"00ab","description":"Офис, VPN"}}"#,
        ] {
            assert_eq!(from_rci(rci).unwrap(), cli);
        }
        assert_eq!(cli[0].id, DEFAULT);
        assert!(from_rci(r#"{"error":401}"#).is_none());
        assert!(from_rci(r#"[{"name":"P","mark":"123456789"}]"#).is_none());
        assert!(from_cli("A\t1\tA\nA\t2\tB").is_none());
        assert!(from_cli("A\t1\tA\nB\t01\tB").is_none());
    }
    #[test]
    fn rename_reassignment_and_deletion_use_stable_id() {
        let rows = from_cli(DUMP).unwrap();
        let mut pick = Selection::parse("", "Вся семья").unwrap();
        pick.bind_legacy(&rows);
        assert_eq!(pick.allowed(&rows).unwrap().as_ref(), [0xff010201]);
        let moved = from_cli("Home7\t13\tКвартира\nX\t1234\tВся семья").unwrap();
        pick.bind_legacy(&moved);
        assert_eq!(pick.allowed(&moved).unwrap().as_ref(), [0x13]);
        assert!(
            pick.allowed(&from_cli("X\t13\tВся семья").unwrap())
                .is_none()
        );
        let mut ambiguous = Selection::parse("", "X").unwrap();
        ambiguous.bind_legacy(&from_cli("A\t1\tX\nB\t2\tX").unwrap());
        assert!(ambiguous.allowed(&rows).is_none());
        ambiguous.bind_legacy(&from_cli("A\t1\tX\nX\t2\tX").unwrap());
        assert_eq!(ambiguous.ids, ["X"]);
    }
    #[test]
    fn include_exclude_and_default_fail_closed() {
        let rows = from_cli(DUMP).unwrap();
        let select = |mode, ids| Selection::parse(mode, ids).unwrap().allowed(&rows);
        assert_eq!(
            select("include", "VPNX,@default").unwrap().as_ref(),
            [0, 171]
        );
        assert_eq!(
            select("exclude", "VPNX,@default").unwrap().as_ref(),
            [0xff010201]
        );
        assert_eq!(select("exclude", "Home7,VPNX").unwrap().as_ref(), [0]);
        for mode in ["include", "exclude"] {
            for ids in ["", "VPNX,VPNX", "Home7,Deleted", "VPNX,", "*"] {
                assert!(select(mode, ids).is_none());
            }
        }
        assert!(Selection::parse("", "").is_none());
        assert!(select("whatever", "VPNX").is_none());
    }
}

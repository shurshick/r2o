use r2o_core::cpu::{R2oCpuCounters, r2o_cpu_delta, r2o_parse_cpu_stat};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::Read;
use std::time::{Duration, Instant};

pub(super) const INTERVAL: Duration = Duration::from_secs(2);
const WINDOW: Duration = Duration::from_secs(300);
const CAPACITY: usize = (WINDOW.as_secs() / INTERVAL.as_secs()) as usize + 1;

pub(super) fn read_cpu() -> Option<R2oCpuCounters> {
    let mut data = [0; 256];
    let len = std::fs::File::open("/proc/stat")
        .ok()?
        .read(&mut data)
        .ok()?;
    let (line, _) = std::str::from_utf8(&data[..len]).ok()?.split_once('\n')?;
    r2o_parse_cpu_stat(line)
}

#[derive(Debug, Default)]
pub(super) struct History {
    previous: Option<(Instant, R2oCpuCounters)>,
    points: VecDeque<(Instant, u8)>,
}

impl History {
    pub(super) fn record(&mut self, now: Instant, counters: Option<R2oCpuCounters>) {
        let previous = self.previous.take();
        self.previous = counters.map(|c| (now, c));
        let (Some((then, before)), Some(after)) = (previous, counters) else {
            return;
        };
        // Не усреднять пропущенные интервалы, например при долгой операции панели.
        if now.duration_since(then) > INTERVAL + INTERVAL / 2 {
            return;
        }
        let Some((busy, total)) = r2o_cpu_delta(before, after) else {
            return;
        };
        let Some(percent) = busy.checked_mul(100).and_then(|n| n.checked_add(total / 2)) else {
            return;
        };
        if self.points.is_empty() {
            self.points.reserve_exact(CAPACITY);
        }
        if self.points.len() == CAPACITY {
            self.points.pop_front();
        }
        self.points.push_back((now, (percent / total) as u8));
    }

    // Плоские пары [возраст в мс, процент, ...] без привязки к часам роутера.
    pub(super) fn snapshot(&self, now: Instant) -> Value {
        let mut data = Vec::with_capacity(self.points.len() * 2);
        for &(at, pct) in &self.points {
            let age = now.saturating_duration_since(at);
            if age <= WINDOW {
                data.push(Value::from(age.as_millis() as u32));
                data.push(Value::from(pct));
            }
        }
        Value::Array(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ticks(n: u64) -> Option<R2oCpuCounters> {
        r2o_parse_cpu_stat(&format!("cpu  {} 0 0 {}", n, 3 * n))
    }

    #[test]
    fn bounded_without_viewers_and_expires() {
        let start = Instant::now();
        let mut h = History::default();
        for n in 0..=500 {
            h.record(start + INTERVAL * n, ticks(u64::from(n)));
        }
        assert_eq!(h.points.len(), CAPACITY);
        let now = start + INTERVAL * 500;
        assert_eq!(h.snapshot(now)[0], 300000);
        assert_eq!(h.snapshot(now)[1], 25);
        assert_eq!(h.snapshot(now + WINDOW + INTERVAL), serde_json::json!([]));
    }

    #[test]
    fn gaps_and_restarts_do_not_produce_cpu_values() {
        let start = Instant::now();
        let mut h = History::default();
        for (n, sample) in [
            (0, ticks(1)),
            (1, ticks(2)),
            (2, None),
            (3, ticks(4)),
            (4, ticks(5)),
            (7, ticks(8)),
            (8, ticks(1)),
            (9, ticks(1)),
            (10, ticks(2)),
        ] {
            h.record(start + INTERVAL * n, sample);
        }
        let now = start + INTERVAL * 10;
        assert_eq!(
            h.snapshot(now),
            serde_json::json!([18000, 25, 12000, 25, 0, 25])
        );
        assert_eq!(History::default().snapshot(now), serde_json::json!([]));
    }
}

//! Общий расчёт нагрузки по счётчикам /proc/stat.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oCpuCounters {
    pub busy: u64,
    pub total: u64,
    pub iowait: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oCpuCoreCounters {
    pub usage: R2oCpuCounters,
    pub interrupts: Option<(u64, u64)>,
    pub available_to_controller: bool,
}

pub fn r2o_parse_cpu_stat(line: &str) -> Option<R2oCpuCounters> {
    Some(r2o_parse_cpu_counters(line.strip_prefix("cpu ")?.as_bytes())?.usage)
}

pub fn r2o_parse_cpu_core(line: &str) -> Option<(u32, R2oCpuCoreCounters)> {
    let (core, counters) = line.strip_prefix("cpu")?.split_once(' ')?;
    Some((
        core.parse().ok()?,
        r2o_parse_cpu_counters(counters.as_bytes())?,
    ))
}

fn r2o_parse_cpu_counters(bytes: &[u8]) -> Option<R2oCpuCoreCounters> {
    let mut position = 0;
    let mut values = [0_u64; 8];
    let mut count = 0;
    while count < values.len() {
        while bytes
            .get(position)
            .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
        {
            position += 1;
        }
        if !bytes.get(position).is_some_and(u8::is_ascii_digit) {
            break;
        }
        let mut value = 0_u64;
        while let Some(&byte) = bytes.get(position).filter(|byte| byte.is_ascii_digit()) {
            value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
            position += 1;
        }
        values[count] = value;
        count += 1;
    }
    if count < 4 {
        return None;
    }
    let total = values[..count]
        .iter()
        .fold(0_u64, |sum, value| sum.wrapping_add(*value));
    let idle = values[3].wrapping_add(values[4]);
    Some(R2oCpuCoreCounters {
        usage: R2oCpuCounters {
            busy: total.checked_sub(idle)?,
            total,
            iowait: values[4],
        },
        interrupts: (count >= 7).then_some((values[5], values[6])),
        available_to_controller: true,
    })
}

pub fn r2o_cpu_delta(previous: R2oCpuCounters, current: R2oCpuCounters) -> Option<(u64, u64)> {
    // Linux иногда уменьшает iowait. В этом окне считаем его прирост нулевым.
    let restored_iowait = previous.iowait.saturating_sub(current.iowait);
    let total = current
        .total
        .checked_add(restored_iowait)?
        .checked_sub(previous.total)?;
    let busy = current.busy.checked_sub(previous.busy)?;
    (total != 0 && busy <= total).then_some((busy, total))
}

//! Numbers for people: counts with separators, byte sizes, durations, dates.

use super::run::Receipt;

/// `52510` → `52,510`.
pub fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Binary units with one decimal: `9.8 GiB`.
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// `2 h 04 min`, `3 min 05 s`, `12 s`.
pub fn duration(ms: i64) -> String {
    let s = (ms.max(0) / 1000) as u64;
    match (s / 3600, (s / 60) % 60, s % 60) {
        (0, 0, s) => format!("{s} s"),
        (0, m, s) => format!("{m} min {s:02} s"),
        (h, m, _) => format!("{h} h {m:02} min"),
    }
}

/// Epoch milliseconds as `YYYY-MM-DD HH:MM UTC`.
pub fn date(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        (rem / 60) % 60
    )
}

/// What the person reads when a run ends. `audit` is `stored`, `pending` or `local_only`.
pub fn finished(receipt: &Receipt, audit: &str) -> Vec<String> {
    let t = &receipt.terminal;
    let c = &t.counts;
    let took = duration(t.finished_ms - t.started_ms);
    let mut lines = vec![match t.outcome.as_str() {
        "succeeded" => format!("✔ Done in {took}."),
        "cancelled" => format!("■ Stopped after {took}: you pressed Ctrl-C."),
        _ => format!(
            "✘ Failed after {took}: {}.",
            receipt.reason.as_deref().unwrap_or("unknown error")
        ),
    }];
    lines.push(format!(
        "  Messages     {} read · {} stored · {} duplicates · {} failed",
        count(c.examined),
        count(c.stored),
        count(c.duplicates),
        count(c.failed)
    ));
    lines.push(format!(
        "  Bytes        {} read · {} stored",
        bytes(c.bytes_read),
        bytes(c.bytes_written)
    ));
    lines.push(format!(
        "  Receipt      {}",
        match audit {
            "stored" => "sent to the space's Jobs audit".to_string(),
            "pending" => "sent; the space will add it to its Jobs audit shortly".to_string(),
            _ => "kept only in this Mac's journal (the space did not take it)".to_string(),
        }
    ));
    lines.push(format!("  Run          {}", t.run_id));
    lines.push(String::new());
    lines.push(if t.outcome == "succeeded" {
        "  Next: run `pigeon data import --resume` again any time to pick up new mail.".to_string()
    } else {
        "  Next: `pigeon data import --resume` continues from the last committed message."
            .to_string()
    });
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(52_510), "52,510");
        assert_eq!(count(1_234_567), "1,234,567");
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(10 * 1024 * 1024 * 1024 / 10 * 98 / 10), "9.8 GiB");
        assert_eq!(duration(7_440_000), "2 h 04 min");
        assert_eq!(duration(185_000), "3 min 05 s");
        assert_eq!(duration(12_000), "12 s");
        assert_eq!(date(0), "1970-01-01 00:00 UTC");
        assert_eq!(date(1_796_310_120_000), "2026-12-03 15:02 UTC");
    }
}

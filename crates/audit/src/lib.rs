//! Append-only JSONL audit log. One line per request. Records secret *names* only,
//! never values.

use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Record {
    /// RFC 3339, UTC.
    pub time: String,
    /// "exec" or "list".
    pub action: String,
    pub agent: String,
    pub peer: Option<String>,
    pub project: Option<String>,
    pub cwd: Option<String>,
    /// Secret names (policy names), never values.
    pub secrets: Vec<String>,
    pub command: Vec<String>,
    /// "allow", "deny" or "error".
    pub decision: String,
    pub reason: Option<String>,
    pub exit_code: Option<i64>,
    pub duration_ms: u64,
}

pub fn now() -> String {
    format_time(SystemTime::now())
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC).
pub fn format_time(t: SystemTime) -> String {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (y, m, day) = civil_from_days(secs.div_euclid(86400));
    let s = secs.rem_euclid(86400);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        s / 3600,
        s % 3600 / 60,
        s % 60,
        d.subsec_millis()
    )
}

/// Parse `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SS[.fff]Z` (UTC only).
pub fn parse_time(s: &str) -> Option<SystemTime> {
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let b = s.as_bytes();
    if s.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let mut secs = days_from_civil(y, mo, d) * 86400;
    let mut millis = 0u64;
    if s.len() > 10 {
        let rest = s[10..].strip_prefix(['T', ' '])?.strip_suffix(['Z', 'z'])?;
        let (hms, frac) = rest.split_once('.').unwrap_or((rest, ""));
        let p: Vec<i64> = hms.split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
        let [h, mi, sec] = p[..] else { return None };
        if h > 23 || mi > 59 || sec > 60 {
            return None;
        }
        secs += h * 3600 + mi * 60 + sec;
        if !frac.is_empty() {
            let f: String = frac.chars().chain("000".chars()).take(3).collect();
            millis = f.parse().ok()?;
        }
    }
    let secs = u64::try_from(secs).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_millis(millis))
}

// Howard Hinnant's civil date algorithms (proleptic Gregorian calendar).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `90s`, `30m`, `2h`, `7d`.
fn parse_duration(s: &str) -> Option<Duration> {
    let unit = match s.chars().last()? {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return None,
    };
    let n: u64 = s[..s.len() - 1].parse().ok()?;
    Some(Duration::from_secs(n.checked_mul(unit)?))
}

pub struct AuditLog(Mutex<File>);

impl AuditLog {
    pub fn open(path: &Path) -> io::Result<AuditLog> {
        let mut o = OpenOptions::new();
        o.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        Ok(AuditLog(Mutex::new(o.open(path)?)))
    }

    pub fn write(&self, r: &Record) -> io::Result<()> {
        let mut line = serde_json::to_vec(r)?;
        line.push(b'\n');
        let mut f = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f.write_all(&line)?;
        f.flush()
    }
}

/// Parse `--since`: a duration ago ("90m", "2h", "7d") or an RFC 3339 timestamp.
pub fn parse_since(s: &str) -> Result<SystemTime, String> {
    if let Some(d) = parse_duration(s) {
        return Ok(SystemTime::now() - d);
    }
    parse_time(s)
        .ok_or_else(|| format!("invalid --since '{s}': use e.g. 2h, 7d or 2026-01-31T12:00:00Z"))
}

/// Read records, newest last, filtered by agent and time.
pub fn query(
    path: &Path,
    agent: Option<&str>,
    since: Option<SystemTime>,
) -> io::Result<Vec<Record>> {
    let mut out = Vec::new();
    for line in BufReader::new(File::open(path)?).lines() {
        let line = line?;
        let Ok(r) = serde_json::from_str::<Record>(&line) else { continue };
        if agent.is_some_and(|a| a != r.agent) {
            continue;
        }
        let t = parse_time(&r.time).unwrap_or(SystemTime::UNIX_EPOCH);
        if since.is_some_and(|s| t < s) {
            continue;
        }
        out.push(r);
    }
    Ok(out)
}

pub fn ms(d: Duration) -> u64 {
    d.as_millis().try_into().unwrap_or(u64::MAX)
}

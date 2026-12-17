use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::config::Config;
use crate::model::{AuditEntry, Decision};

pub fn resolve_log_path(cli_override: Option<&Path>, cfg: &Config) -> Option<PathBuf> {
    if let Some(p) = cli_override {
        return Some(p.to_path_buf());
    }
    if let Ok(env_path) = std::env::var("CMDFENCE_AUDIT_LOG")
        && !env_path.trim().is_empty()
    {
        return Some(PathBuf::from(env_path));
    }
    if let Some(p) = &cfg.audit_log {
        return Some(p.clone());
    }
    if let Some(data_dir) = dirs::data_local_dir() {
        return Some(data_dir.join("cmdfence").join("audit.jsonl"));
    }
    dirs::home_dir().map(|h| h.join(".cmdfence").join("audit.jsonl"))
}

pub fn append_entry(path: &Path, entry: &AuditEntry) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create audit log directory {}", parent.display())
        })?;
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to open audit log {}", path.display()))?;
    let line = serde_json::to_string(entry).context("failed to serialize audit entry")?;
    writeln!(file, "{line}")
        .with_context(|| format!("failed to write audit log {}", path.display()))?;
    Ok(())
}

pub struct LogRead {
    pub entries: Vec<AuditEntry>,
    pub skipped_lines: usize,
}

pub fn read_entries(
    path: &Path,
    decision_filter: Option<Decision>,
    tail: usize,
) -> Result<LogRead> {
    let file = fs::File::open(path)
        .with_context(|| format!("failed to open audit log {}", path.display()))?;
    let reader = BufReader::new(file);

    let mut entries = Vec::new();
    let mut skipped_lines = 0usize;

    for line in reader.lines() {
        let line = line.with_context(|| format!("failed reading {}", path.display()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(trimmed) {
            Ok(entry) => {
                if decision_filter.is_none_or(|want| entry.decision == want) {
                    entries.push(entry);
                }
            }
            Err(_) => {
                skipped_lines += 1;
            }
        }
    }

    if tail > 0 && entries.len() > tail {
        let drop_count = entries.len() - tail;
        entries.drain(..drop_count);
    }

    Ok(LogRead {
        entries,
        skipped_lines,
    })
}

pub fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_unix_utc(secs)
}

/// Converts Unix epoch seconds to RFC 3339 UTC without external date crates.
pub fn format_unix_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_utc_timestamps() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_797_541_200), "2026-12-17T21:00:00Z");
    }
}

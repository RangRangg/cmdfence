use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::model::RedactionStats;
use crate::redact::{Redactor, StreamRedactor};

const SENSITIVE_ENV_NEEDLES: &[&str] = &[
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
    "COOKIE",
    "SESSION_ID",
];

const SAFE_ENV_NEEDLES: &[&str] = &[
    "PUBLIC_KEY",
    "KEY_PATH",
    "KEY_FILE",
    "TOKEN_LIMIT",
    "MAX_TOKENS",
    "AUTH_URL",
    "AUTH_MODE",
];

pub enum TargetCommand<'a> {
    Argv(&'a [String]),
    Shell(&'a str),
}

pub struct ExecOptions<'a> {
    pub scrub_env: bool,
    pub keep_env: &'a [String],
    pub redact: bool,
    pub timeout: Option<Duration>,
}

pub struct ExecResult {
    pub exit_code: i32,
    pub timed_out: bool,
    pub redactions: RedactionStats,
}

pub fn execute(
    target: TargetCommand<'_>,
    opts: ExecOptions<'_>,
    redactor: Arc<Redactor>,
) -> Result<ExecResult> {
    let mut cmd = match target {
        TargetCommand::Argv(argv) => {
            let (program, args) = argv
                .split_first()
                .ok_or_else(|| anyhow::anyhow!("no command supplied"))?;
            let mut c = Command::new(resolve_executable(program));
            c.args(args);
            c
        }
        TargetCommand::Shell(script) => build_shell_command(script),
    };

    if opts.scrub_env {
        let kept: Vec<_> = std::env::vars_os()
            .filter(|(k, _)| {
                let name = k.to_string_lossy();
                opts.keep_env
                    .iter()
                    .any(|allow| allow.eq_ignore_ascii_case(&name))
                    || !is_sensitive_env_name(&name)
            })
            .collect();
        cmd.env_clear();
        cmd.envs(kept);
    }

    cmd.stdin(Stdio::inherit());
    if opts.redact {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    } else {
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    }

    let mut child = cmd.spawn().context("failed to spawn command")?;

    let stdout_handle = child.stdout.take().map(|out| {
        let r = Arc::clone(&redactor);
        thread::spawn(move || {
            let mut sr = StreamRedactor::new(&r);
            let _ = sr.copy_stream(BufReader::new(out), io::stdout());
            sr.into_stats()
        })
    });

    let stderr_handle = child.stderr.take().map(|err| {
        let r = Arc::clone(&redactor);
        thread::spawn(move || {
            let mut sr = StreamRedactor::new(&r);
            let _ = sr.copy_stream(BufReader::new(err), io::stderr());
            sr.into_stats()
        })
    });

    let (status_opt, timed_out) = wait_with_timeout(&mut child, opts.timeout)?;

    let mut stats = RedactionStats::default();
    if let Some(h) = stdout_handle
        && let Ok(s) = h.join()
    {
        stats.merge(&s);
    }
    if let Some(h) = stderr_handle
        && let Ok(s) = h.join()
    {
        stats.merge(&s);
    }

    let exit_code = if timed_out {
        124
    } else {
        status_opt.map(status_to_code).unwrap_or(1)
    };

    Ok(ExecResult {
        exit_code,
        timed_out,
        redactions: stats,
    })
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Option<Duration>,
) -> Result<(Option<std::process::ExitStatus>, bool)> {
    let Some(limit) = timeout else {
        return Ok((Some(child.wait()?), false));
    };

    let deadline = Instant::now() + limit;
    let mut poll = Duration::from_millis(10);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((Some(status), false));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok((None, true));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(poll.min(remaining));
        poll = (poll * 2).min(Duration::from_millis(50));
    }
}

fn status_to_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

fn build_shell_command(script: &str) -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("cmd.exe");
        c.args(["/C", script]);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    }
}

pub fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if SAFE_ENV_NEEDLES.iter().any(|s| upper.contains(s)) {
        return false;
    }
    SENSITIVE_ENV_NEEDLES.iter().any(|s| upper.contains(s))
}

fn resolve_executable(command: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let p = std::path::Path::new(command);
        if p.components().count() > 1 || p.extension().is_some() {
            return p.to_path_buf();
        }
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_string());
        let exts: Vec<String> = pathext
            .split(';')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                for ext in &exts {
                    let candidate = dir.join(format!("{command}{ext}"));
                    if candidate.is_file() {
                        return candidate;
                    }
                }
            }
        }
        p.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_sensitive_env_names() {
        assert!(is_sensitive_env_name("AWS_SECRET_ACCESS_KEY"));
        assert!(is_sensitive_env_name("GITHUB_TOKEN"));
        assert!(!is_sensitive_env_name("PATH"));
        assert!(!is_sensitive_env_name("MAX_TOKENS"));
    }
}

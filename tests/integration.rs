use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::tempdir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cmdfence"))
}

fn synthetic_gh_token() -> String {
    format!("{}_{}", "ghp", "TestOnlyToken0123456789abcd")
}

#[test]
fn check_returns_expected_exit_codes_and_json() {
    let allow = bin()
        .args([
            "--no-audit",
            "--color",
            "never",
            "check",
            "--",
            "cargo",
            "test",
        ])
        .output()
        .unwrap();
    assert_eq!(allow.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&allow.stdout).starts_with("ALLOW"));

    let ask = bin()
        .args([
            "--no-audit",
            "--color",
            "never",
            "check",
            "--shell",
            "git reset --hard",
        ])
        .output()
        .unwrap();
    assert_eq!(ask.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&ask.stdout).starts_with("ASK"));

    let deny = bin()
        .args([
            "--no-audit",
            "check",
            "--format",
            "json",
            "--shell",
            "cat .env",
        ])
        .output()
        .unwrap();
    assert_eq!(deny.status.code(), Some(126));
    let body: Value = serde_json::from_slice(&deny.stdout).unwrap();
    assert_eq!(body["decision"], "deny");

    let path_deny = bin()
        .args([
            "--no-audit",
            "--color",
            "never",
            "check",
            "--path",
            "~/.aws/credentials",
        ])
        .output()
        .unwrap();
    assert_eq!(path_deny.status.code(), Some(126));
}

#[test]
fn run_redacts_secrets_in_stdout_and_audit_log() {
    let dir = tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let tok = synthetic_gh_token();
    let shell_cmd = format!("echo leaked={tok}");

    let out = bin()
        .args([
            "--audit-log",
            log.to_str().unwrap(),
            "--color",
            "never",
            "run",
            "--shell",
            &shell_cmd,
        ])
        .output()
        .unwrap();

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains(&tok));
    assert!(stdout.contains("[REDACTED:github-token]"));
    assert!(stderr.contains("redacted 1 secret(s)"));

    let raw_log = fs::read_to_string(&log).unwrap();
    assert!(!raw_log.contains(&tok));
    let entry: Value = serde_json::from_str(raw_log.trim()).unwrap();
    assert_eq!(entry["mode"], "run");
    assert_eq!(entry["decision"], "allow");
    assert_eq!(entry["executed"], true);
    assert_eq!(entry["redactions"], 1);
}

#[test]
fn run_blocks_deny_even_with_yes_and_blocks_ask_non_interactively() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join(".cmdfence.toml");
    fs::write(
        &cfg,
        r#"
        ask_commands = ["echo ask-me*"]
        deny_commands = ["echo never*"]
        "#,
    )
    .unwrap();

    let denied = bin()
        .args([
            "--no-audit",
            "--config",
            cfg.to_str().unwrap(),
            "run",
            "--yes",
            "--shell",
            "echo never",
        ])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(126));
    assert!(denied.stdout.is_empty());

    let asked_blocked = bin()
        .args([
            "--no-audit",
            "--config",
            cfg.to_str().unwrap(),
            "run",
            "--non-interactive",
            "--shell",
            "echo ask-me",
        ])
        .output()
        .unwrap();
    assert_eq!(asked_blocked.status.code(), Some(126));

    let asked_approved = bin()
        .args([
            "--no-audit",
            "--config",
            cfg.to_str().unwrap(),
            "run",
            "--yes",
            "--shell",
            "echo ask-me",
        ])
        .output()
        .unwrap();
    assert!(asked_approved.status.success());
    assert!(String::from_utf8_lossy(&asked_approved.stdout).contains("ask-me"));
}

#[test]
fn run_scrubs_sensitive_env_vars() {
    let script = if cfg!(windows) {
        "if defined DEMO_API_KEY (echo LEAK) else (echo CLEAN)"
    } else {
        "if [ -n \"$DEMO_API_KEY\" ]; then echo LEAK; else echo CLEAN; fi"
    };
    let out = bin()
        .env("DEMO_API_KEY", "should_not_reach_child")
        .args([
            "--no-audit",
            "--quiet",
            "run",
            "--scrub-env",
            "--shell",
            script,
        ])
        .output()
        .unwrap();

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("CLEAN"), "unexpected stdout: {stdout}");
    assert!(!stdout.contains("LEAK"));
}

#[test]
fn hook_evaluates_stdin_payload_and_respects_exit_code_flag() {
    let mut child = bin()
        .args(["--no-audit", "hook", "--format", "claude", "--exit-code"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}"#)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let resp: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");

    let mut bad = bin()
        .args(["--no-audit", "hook"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad.stdin.as_mut().unwrap().write_all(b"{invalid").unwrap();
    let bad_out = bad.wait_with_output().unwrap();
    assert_eq!(bad_out.status.code(), Some(2));
}

#[test]
fn redact_subcommand_streams_and_reports_stats() {
    let tok = synthetic_gh_token();
    let mut child = bin()
        .args(["--no-audit", "--color", "never", "redact", "--stats"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    write!(child.stdin.as_mut().unwrap(), "ok\nval={tok}\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ok\nval=[REDACTED:github-token]"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("redacted 1 secret(s)"));
}

#[test]
fn log_handles_missing_file_filtering_and_corrupt_lines() {
    let dir = tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");

    let missing = bin()
        .args(["--audit-log", log.to_str().unwrap(), "log"])
        .output()
        .unwrap();
    assert!(missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stdout).contains("No audit log found"));

    let _ = bin()
        .args([
            "--audit-log",
            log.to_str().unwrap(),
            "check",
            "--",
            "cargo",
            "test",
        ])
        .output()
        .unwrap();
    let _ = bin()
        .args([
            "--audit-log",
            log.to_str().unwrap(),
            "check",
            "--shell",
            "cat .env",
        ])
        .output()
        .unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(b"not-json\n")
        .unwrap();

    let filtered = bin()
        .args([
            "--audit-log",
            log.to_str().unwrap(),
            "--color",
            "never",
            "log",
            "--decision",
            "deny",
        ])
        .output()
        .unwrap();
    assert!(filtered.status.success());
    let text = String::from_utf8_lossy(&filtered.stdout);
    assert!(text.contains("cat .env"));
    assert!(!text.contains("cargo test"));
    assert!(text.contains("Skipped 1 malformed line(s)"));
}

#[test]
fn init_creates_config_and_refuses_overwrite_without_force() {
    let dir = tempdir().unwrap();
    let first = bin().current_dir(dir.path()).arg("init").output().unwrap();
    assert!(first.status.success());
    assert!(dir.path().join(".cmdfence.toml").is_file());

    let second = bin().current_dir(dir.path()).arg("init").output().unwrap();
    assert_eq!(second.status.code(), Some(2));

    let forced = bin()
        .current_dir(dir.path())
        .args(["init", "--force"])
        .output()
        .unwrap();
    assert!(forced.status.success());
}

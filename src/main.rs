use std::fs;
use std::io::{self, BufReader, IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Parser;
use serde_json::json;

use cmdfence::audit::{append_entry, now_utc_iso8601, read_entries, resolve_log_path};
use cmdfence::cli::{
    CheckArgs, Cli, ColorChoice, Commands, HookArgs, InitArgs, LogArgs, RedactArgs, RunArgs,
    TableOrJson, TextOrJson,
};
use cmdfence::config::{Config, STARTER_CONFIG};
use cmdfence::hook::handle_payload;
use cmdfence::model::{AuditEntry, Decision, Evaluation, RedactionStats};
use cmdfence::policy::Policy;
use cmdfence::redact::{Redactor, StreamRedactor};
use cmdfence::runner::{ExecOptions, TargetCommand, execute};
use cmdfence::shell::format_argv;

const MAX_HOOK_STDIN_BYTES: u64 = 2 * 1024 * 1024;
const EXIT_ASK: u8 = 3;
const EXIT_BLOCKED: u8 = 126;

#[derive(Clone, Copy)]
struct Palette {
    enabled: bool,
}

impl Palette {
    fn resolve(choice: ColorChoice, is_tty: bool) -> Self {
        let enabled = match choice {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto => {
                if std::env::var_os("NO_COLOR").is_some() {
                    false
                } else if std::env::var("CLICOLOR_FORCE").is_ok_and(|v| v != "0" && !v.is_empty()) {
                    true
                } else {
                    is_tty
                }
            }
        };
        Self { enabled }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    fn decision(&self, d: Decision, width: usize) -> String {
        let label = format!("{:<width$}", d.to_string().to_ascii_uppercase());
        match d {
            Decision::Allow => self.paint("32", &label),
            Decision::Ask => self.paint("33", &label),
            Decision::Deny => self.paint("31", &label),
        }
    }
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(io::stderr(), "cmdfence: error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run_cli() -> Result<ExitCode> {
    let cli = Cli::parse();
    let cwd = std::env::current_dir().context("failed to determine current directory")?;

    if let Commands::Init(args) = &cli.command {
        return cmd_init(args, &cwd);
    }

    let cfg = Config::load(cli.config.as_deref(), &cwd)?;
    let log_path = if cli.no_audit {
        None
    } else {
        resolve_log_path(cli.audit_log.as_deref(), &cfg)
    };
    let cwd_str = cwd.to_string_lossy().replace('\\', "/");

    match &cli.command {
        Commands::Run(args) => cmd_run(&cli, args, &cfg, &cwd_str, log_path.as_deref()),
        Commands::Check(args) => cmd_check(&cli, args, &cfg, &cwd_str, log_path.as_deref()),
        Commands::Hook(args) => cmd_hook(&cli, args, &cfg, &cwd_str, log_path.as_deref()),
        Commands::Redact(args) => cmd_redact(&cli, args, &cfg),
        Commands::Log(args) => cmd_log(&cli, args, log_path.as_deref()),
        Commands::Init(_) => unreachable!(),
    }
}

fn cmd_init(args: &InitArgs, cwd: &Path) -> Result<ExitCode> {
    let dest = cwd.join(".cmdfence.toml");
    if dest.exists() && !args.force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            dest.display()
        );
    }
    fs::write(&dest, STARTER_CONFIG)
        .with_context(|| format!("failed to write {}", dest.display()))?;
    println!("Wrote starter policy to {}", dest.display());
    Ok(ExitCode::SUCCESS)
}

fn cmd_run(
    cli: &Cli,
    args: &RunArgs,
    cfg: &Config,
    cwd: &str,
    log_path: Option<&Path>,
) -> Result<ExitCode> {
    let started = Instant::now();
    let policy = Policy::from_config(cfg)?;
    let redactor = Arc::new(Redactor::from_config(cfg)?);
    let palette = Palette::resolve(cli.color, io::stderr().is_terminal());

    let (target, display_cmd, eval) = if let Some(script) = &args.shell {
        if script.trim().is_empty() {
            bail!("--shell command cannot be empty");
        }
        (
            TargetCommand::Shell(script.as_str()),
            script.clone(),
            policy.evaluate_shell(script),
        )
    } else {
        if args.argv.is_empty() {
            bail!("provide a command after '--', or pass --shell <CMD>");
        }
        let formatted = format_argv(&args.argv);
        (
            TargetCommand::Argv(&args.argv),
            formatted,
            policy.evaluate_argv(&args.argv),
        )
    };

    let (redacted_cmd, _) = redactor.redact_text(&display_cmd);

    let permitted = match eval.decision {
        Decision::Allow => true,
        Decision::Deny => {
            print_block_notice(&eval, &redacted_cmd, palette);
            false
        }
        Decision::Ask => {
            if args.yes {
                true
            } else if args.non_interactive || !io::stdin().is_terminal() {
                print_block_notice(&eval, &redacted_cmd, palette);
                let _ = writeln!(
                    io::stderr(),
                    "{}",
                    palette.dim(
                        "cmdfence: blocked because stdin is non-interactive (pass --yes to approve 'ask' rules)."
                    )
                );
                false
            } else {
                prompt_confirm(&eval, &redacted_cmd, palette)?
            }
        }
    };

    if !permitted {
        write_audit(
            log_path,
            "run",
            cwd,
            redacted_cmd,
            &eval,
            false,
            Some(i32::from(EXIT_BLOCKED)),
            started.elapsed().as_millis(),
            &RedactionStats::default(),
        );
        return Ok(ExitCode::from(EXIT_BLOCKED));
    }

    let exec_res = execute(
        target,
        ExecOptions {
            scrub_env: cfg.scrub_env || args.scrub_env,
            keep_env: &cfg.keep_env,
            redact: cfg.redact_output && !args.no_redact,
            timeout: args.timeout.map(|ms| Duration::from_millis(ms.max(1))),
        },
        Arc::clone(&redactor),
    )?;

    if exec_res.timed_out && !cli.quiet {
        let _ = writeln!(
            io::stderr(),
            "cmdfence: command terminated after timeout ({} ms).",
            args.timeout.unwrap_or(0)
        );
    }

    if exec_res.redactions.total > 0 && !cli.quiet {
        print_redaction_summary(&exec_res.redactions, palette);
    }

    write_audit(
        log_path,
        "run",
        cwd,
        redacted_cmd,
        &eval,
        true,
        Some(exec_res.exit_code),
        started.elapsed().as_millis(),
        &exec_res.redactions,
    );

    let code = u8::try_from(exec_res.exit_code.clamp(0, 255)).unwrap_or(1);
    Ok(ExitCode::from(code))
}

fn cmd_check(
    cli: &Cli,
    args: &CheckArgs,
    cfg: &Config,
    cwd: &str,
    log_path: Option<&Path>,
) -> Result<ExitCode> {
    let started = Instant::now();
    let policy = Policy::from_config(cfg)?;
    let redactor = Redactor::from_config(cfg)?;
    let palette = Palette::resolve(cli.color, io::stdout().is_terminal());

    let (subject, eval) = if let Some(path) = &args.path {
        (path.clone(), policy.evaluate_path(path))
    } else if let Some(script) = &args.shell {
        if script.trim().is_empty() {
            bail!("--shell command cannot be empty");
        }
        (script.clone(), policy.evaluate_shell(script))
    } else if !args.argv.is_empty() {
        let formatted = format_argv(&args.argv);
        (formatted, policy.evaluate_argv(&args.argv))
    } else {
        bail!("provide a command after '--', --shell <CMD>, or --path <FILE>");
    };

    let (redacted_subject, _) = redactor.redact_text(&subject);

    match args.format {
        TextOrJson::Json => {
            let body = serde_json::to_string_pretty(&json!({
                "subject": redacted_subject,
                "decision": eval.decision,
                "used_default": eval.used_default,
                "matches": eval.matches,
            }))?;
            println!("{body}");
        }
        TextOrJson::Text => {
            println!(
                "{}  {}",
                palette.decision(eval.decision, 5),
                palette.bold(&redacted_subject)
            );
            if eval.matches.is_empty() {
                println!(
                    "       {}",
                    palette.dim(&format!(
                        "no rules matched (default_action = {})",
                        eval.decision
                    ))
                );
            } else {
                for m in &eval.matches {
                    println!(
                        "       {}  [{}] {}",
                        palette.dim(&format!("{:<8}", m.severity)),
                        m.id,
                        m.reason
                    );
                }
            }
        }
    }

    write_audit(
        log_path,
        "check",
        cwd,
        redacted_subject,
        &eval,
        false,
        None,
        started.elapsed().as_millis(),
        &RedactionStats::default(),
    );

    Ok(match eval.decision {
        Decision::Allow => ExitCode::SUCCESS,
        Decision::Ask => ExitCode::from(EXIT_ASK),
        Decision::Deny => ExitCode::from(EXIT_BLOCKED),
    })
}

fn cmd_hook(
    _cli: &Cli,
    args: &HookArgs,
    cfg: &Config,
    cwd: &str,
    log_path: Option<&Path>,
) -> Result<ExitCode> {
    let started = Instant::now();
    let policy = Policy::from_config(cfg)?;
    let redactor = Redactor::from_config(cfg)?;

    let mut raw = String::new();
    io::stdin()
        .take(MAX_HOOK_STDIN_BYTES)
        .read_to_string(&mut raw)
        .context("failed to read hook payload from stdin")?;
    if raw.trim().is_empty() {
        bail!("hook payload on stdin is empty");
    }

    let outcome = handle_payload(&raw, args.format, &policy)?;
    let (redacted_subject, _) = redactor.redact_text(&outcome.summary_subject);

    write_audit(
        log_path,
        "hook",
        cwd,
        redacted_subject,
        &outcome.evaluation,
        false,
        None,
        started.elapsed().as_millis(),
        &RedactionStats::default(),
    );

    println!("{}", serde_json::to_string(&outcome.response_json)?);

    if args.exit_code && outcome.evaluation.decision == Decision::Deny {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_redact(cli: &Cli, args: &RedactArgs, cfg: &Config) -> Result<ExitCode> {
    let redactor = Redactor::from_config(cfg)?;
    let mut sr = StreamRedactor::new(&redactor);
    sr.copy_stream(BufReader::new(io::stdin().lock()), io::stdout().lock())?;
    let stats = sr.into_stats();
    if args.stats && !cli.quiet {
        let palette = Palette::resolve(cli.color, io::stderr().is_terminal());
        print_redaction_summary(&stats, palette);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_log(cli: &Cli, args: &LogArgs, log_path: Option<&Path>) -> Result<ExitCode> {
    let Some(path) = log_path else {
        bail!("audit log path disabled (--no-audit) or unavailable");
    };
    let palette = Palette::resolve(cli.color, io::stdout().is_terminal());

    if !path.is_file() {
        match args.format {
            TableOrJson::Json => println!("[]"),
            TableOrJson::Table => {
                println!(
                    "No audit log found at {}.\nRun a command with `cmdfence run -- <cmd>` or `cmdfence check` to record entries.",
                    path.display()
                );
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let read = read_entries(path, args.decision, args.tail)?;
    match args.format {
        TableOrJson::Json => {
            println!("{}", serde_json::to_string_pretty(&read.entries)?);
        }
        TableOrJson::Table => {
            if read.entries.is_empty() {
                if let Some(d) = args.decision {
                    println!(
                        "No audit entries matched --decision {} in {}.",
                        d,
                        path.display()
                    );
                } else {
                    println!("Audit log at {} is empty.", path.display());
                }
                return Ok(ExitCode::SUCCESS);
            }

            println!(
                "{}",
                palette.dim(&format!(
                    "{:<20}  {:<5}  {:<5}  {:>4}  {:>6}  {}",
                    "TIMESTAMP", "MODE", "DEC", "EXIT", "REDACT", "COMMAND"
                ))
            );
            for entry in &read.entries {
                let exit_cell = entry
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".to_string());
                let cmd = truncate_end(&entry.command, 48);
                println!(
                    "{:<20}  {:<5}  {}  {:>4}  {:>6}  {}",
                    entry.ts,
                    entry.mode,
                    palette.decision(entry.decision, 5),
                    exit_cell,
                    entry.redactions,
                    cmd
                );
            }
            if read.skipped_lines > 0 {
                println!(
                    "{}",
                    palette.dim(&format!(
                        "Skipped {} malformed line(s) in {}.",
                        read.skipped_lines,
                        path.display()
                    ))
                );
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn print_block_notice(eval: &Evaluation, cmd: &str, palette: Palette) {
    let _ = writeln!(
        io::stderr(),
        "cmdfence: {}  {}",
        palette.decision(eval.decision, 4),
        cmd
    );
    for m in &eval.matches {
        let _ = writeln!(io::stderr(), "  [{}] {}", m.id, m.reason);
    }
}

fn prompt_confirm(eval: &Evaluation, cmd: &str, palette: Palette) -> Result<bool> {
    print_block_notice(eval, cmd, palette);
    let mut stderr = io::stderr();
    write!(stderr, "cmdfence: allow this command? [y/N]: ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let trimmed = answer.trim();
    Ok(trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes"))
}

fn print_redaction_summary(stats: &RedactionStats, palette: Palette) {
    if stats.total == 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            palette.dim("cmdfence: redacted 0 secret(s).")
        );
        return;
    }
    let detail: Vec<String> = stats
        .by_kind
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    let _ = writeln!(
        io::stderr(),
        "{}",
        palette.paint(
            "33",
            &format!(
                "cmdfence: redacted {} secret(s) ({})",
                stats.total,
                detail.join(", ")
            )
        )
    );
}

#[allow(clippy::too_many_arguments)]
fn write_audit(
    log_path: Option<&Path>,
    mode: &str,
    cwd: &str,
    command: String,
    eval: &Evaluation,
    executed: bool,
    exit_code: Option<i32>,
    duration_ms: u128,
    redactions: &RedactionStats,
) {
    let Some(path) = log_path else {
        return;
    };
    let entry = AuditEntry {
        ts: now_utc_iso8601(),
        mode: mode.to_string(),
        cwd: cwd.to_string(),
        command,
        decision: eval.decision,
        executed,
        matched_rules: eval.matches.iter().map(|m| m.id.clone()).collect(),
        exit_code,
        duration_ms,
        redactions: redactions.total,
        redaction_kinds: redactions.by_kind.clone(),
    };
    if let Err(err) = append_entry(path, &entry) {
        let _ = writeln!(io::stderr(), "cmdfence: warning: {err:#}");
    }
}

fn truncate_end(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars || max_chars < 4 {
        return text.to_string();
    }
    let keep: String = text.chars().take(max_chars - 3).collect();
    format!("{keep}...")
}

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::model::Decision;

#[derive(Debug, Parser)]
#[command(
    name = "cmdfence",
    version,
    about = "Command policy wrapper, streaming secret redactor, and audit log for AI coding agents",
    long_about = None
)]
pub struct Cli {
    /// Path to a .cmdfence.toml policy file
    #[arg(short = 'c', long, global = true)]
    pub config: Option<PathBuf>,

    /// Path to the JSONL audit log file
    #[arg(long, global = true)]
    pub audit_log: Option<PathBuf>,

    /// Disable writing to the audit log for this invocation
    #[arg(long, global = true)]
    pub no_audit: bool,

    /// Control ANSI color output on stderr/stdout
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,

    /// Suppress non-essential cmdfence status messages on stderr
    #[arg(short = 'q', long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Evaluate a command against policy, run it, redact output, and log the execution
    Run(RunArgs),

    /// Evaluate a command against policy without executing it
    Check(CheckArgs),

    /// Read a coding-agent PreToolUse JSON hook payload from stdin and emit a decision
    Hook(HookArgs),

    /// Stream stdin to stdout while redacting detected secrets
    Redact(RedactArgs),

    /// View entries from the local JSONL audit log
    Log(LogArgs),

    /// Write a starter .cmdfence.toml configuration file in the current directory
    Init(InitArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Execute a shell command string through the platform shell (inspected before launch)
    #[arg(long, conflicts_with = "argv")]
    pub shell: Option<String>,

    /// Kill the child process if it exceeds this timeout in milliseconds
    #[arg(long)]
    pub timeout: Option<u64>,

    /// Approve rules that evaluate to 'ask' without prompting (never overrides 'deny')
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Never prompt interactively; treat 'ask' decisions as blocked
    #[arg(long)]
    pub non_interactive: bool,

    /// Strip credential-like environment variables before spawning the child process
    #[arg(long)]
    pub scrub_env: bool,

    /// Disable secret redaction on child stdout and stderr
    #[arg(long)]
    pub no_redact: bool,

    /// Command and arguments to execute directly without a shell
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub argv: Vec<String>,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Evaluate a shell command string
    #[arg(long, conflicts_with = "argv")]
    pub shell: Option<String>,

    /// Evaluate a single file path against protected path rules
    #[arg(long)]
    pub path: Option<String>,

    /// Output format
    #[arg(short = 'f', long, value_enum, default_value_t = TextOrJson::Text)]
    pub format: TextOrJson,

    /// Command and arguments to evaluate
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub argv: Vec<String>,
}

#[derive(Debug, Args)]
pub struct HookArgs {
    /// Hook JSON response protocol
    #[arg(short = 'f', long, value_enum, default_value_t = HookFormat::Claude)]
    pub format: HookFormat,

    /// Exit with code 2 when the decision is 'deny' (useful for exit-code-based hooks)
    #[arg(long)]
    pub exit_code: bool,
}

#[derive(Debug, Args)]
pub struct RedactArgs {
    /// Print redaction counts to stderr after EOF
    #[arg(long)]
    pub stats: bool,
}

#[derive(Debug, Args)]
pub struct LogArgs {
    /// Number of most recent matching entries to show (0 shows all)
    #[arg(short = 'n', long, default_value_t = 20)]
    pub tail: usize,

    /// Filter entries by decision
    #[arg(long, value_enum)]
    pub decision: Option<Decision>,

    /// Output format
    #[arg(short = 'f', long, value_enum, default_value_t = TableOrJson::Table)]
    pub format: TableOrJson,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Overwrite an existing .cmdfence.toml file
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TextOrJson {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TableOrJson {
    Table,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookFormat {
    Claude,
    Gemini,
    Json,
}

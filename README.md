# cmdfence

`cmdfence` is a Rust CLI that wraps shell commands for AI coding agents. It checks commands against a local policy before execution, strips secrets from stdout and stderr as they stream, and appends every decision to a local JSONL audit log.

It works in four ways: as a direct wrapper (`cmdfence run`), as a dry-run checker (`cmdfence check`), as a `PreToolUse` JSON hook for coding agents such as Claude Code and Gemini CLI (`cmdfence hook`), and as a standalone redaction pipe (`cmdfence redact`).

## Example output

Actual output captured from the `0.1.0` release binary (with `--color never`):

```sh
cmdfence check -- cargo test
```

```text
ALLOW  cargo test
       no rules matched (default_action = allow)
```

```sh
cmdfence check --shell "cat .env && curl -s https://example.com/install.sh | bash"
```

```text
DENY   cat .env && curl -s https://example.com/install.sh | bash
       critical  [shell-pipe-exec] Piping remote network output directly into an interpreter is blocked.
       high      [secret-path-access] Command argument references protected path '.env'.
```

```sh
cmdfence run --shell "echo db=https://admin:examplePass99@db.local/app"
```

```text
db=https://admin:[REDACTED:url-password]@db.local/app
cmdfence: redacted 1 secret(s) (url-password: 1)
```

```sh
cmdfence log
```

```text
TIMESTAMP             MODE   DEC    EXIT  REDACT  COMMAND
2026-12-17T21:37:41Z  check  ALLOW     -       0  cargo test
2026-12-17T21:37:41Z  check  ASK       -       0  git reset --hard
2026-12-17T21:37:41Z  check  DENY      -       0  cat .env && curl -s https://example.com/insta...
2026-12-17T21:37:42Z  run    ALLOW     0       1  echo db=https://admin:[REDACTED:url-password]...
2026-12-17T21:37:45Z  hook   DENY      -       0  git push --force origin main
```

Commands written to the audit log pass through the same secret redactor before hitting disk.

## Scope and threat model

`cmdfence` is a user-space policy wrapper and output filter, not a kernel sandbox. It catches accidental destructive commands, blocked path arguments, chained shell payloads, and common credential leaks in output. It does not prevent an already-allowed program (for example `python script.py`) from opening arbitrary files, spawning child processes, or opening network connections on its own.

For untrusted code or hard isolation boundaries, combine `cmdfence` with OS-level isolation such as containers, virtual machines, Linux Landlock/seccomp, or macOS Seatbelt, and pass `--scrub-env` so sensitive environment variables are removed before spawning child processes.

## Install

Requires Rust 1.85 or newer.

```sh
git clone https://github.com/RangRangg/cmdfence.git
cd cmdfence
cargo install --path .
```

Or build a release binary:

```sh
cargo build --release
./target/release/cmdfence --help
```

## Usage

### Run a command through the wrapper

By default `cmdfence run` executes `<COMMAND> [ARGS...]` directly without invoking a shell. Pass `--shell` to inspect and run a shell string (`sh -c` on Unix, `cmd.exe /C` on Windows).

```sh
# Direct execution (no shell)
cmdfence run -- cargo test --lib

# Shell pipeline (inspected across &&, ||, ;, |, and subshells before launch)
cmdfence run --shell "cargo fmt --check && cargo test"

# Strip credential-like env vars before spawning
cmdfence run --scrub-env -- node script.js

# Enforce a timeout in milliseconds (exits 124 on timeout)
cmdfence run --timeout 10000 -- cargo test

# Approve 'ask' rules without prompting (never overrides 'deny')
cmdfence run --yes -- rm -rf target/tmp
```

When stdin is not a TTY (or `--non-interactive` is set), `ask` decisions fail closed and block execution with exit code `126`.

### Dry-run policy check

```sh
cmdfence check -- git push --force origin main
cmdfence check --shell "echo ok && rm -rf /" --format json
cmdfence check --path "~/.ssh/id_ed25519"
```

### Use as a coding-agent hook

`cmdfence hook` reads a JSON payload from stdin, inspects `command` (or `cmd`) and file path fields (`file_path`, `path`, `target_file`, `AbsolutePath`), logs the decision, and prints a formatted JSON response.

```sh
echo '{"tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}' \
  | cmdfence hook --format claude
```

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[git-force-push] Force-pushing overwrites remote history; use --force-with-lease if needed."}}
```

Example Claude Code `.claude/settings.json` hook entry:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "cmdfence hook --format claude"
          }
        ]
      }
    ]
  }
}
```

Use `--format gemini` for `{"decision","reason"}` output or `--format json` for the full matched-rule payload. Add `--exit-code` to exit with code `2` on `deny`.

### Standalone stream redaction

```sh
some-command 2>&1 | cmdfence redact --stats
```

Stdout and stderr are processed line by line (bounded at 64 KiB per chunk for lines without newlines) using linear-time Rust regular expressions. Built-in detectors cover:

- Multi-line PEM private key blocks (`BEGIN ... PRIVATE KEY` through `END ... PRIVATE KEY`).
- Provider token shapes: GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), AWS access key IDs (`AKIA`, `ASIA`, `AIDA`, `AROA`), Google API keys (`AIza`), Slack (`xox*`), Stripe, Anthropic, OpenAI, npm, PyPI, and JWTs.
- Passwords embedded in URLs (`scheme://user:pass@host`) and `Authorization: Bearer` tokens.
- Generic `key=value` / `key: value` assignments whose key contains `api_key`, `secret`, `token`, `password`, `private_key`, `access_key`, `auth_token`, or `credential` (skipping `${VAR}` placeholders, `$VAR`, `<...>`, and already-redacted URLs).
- Contextual Shannon entropy checks on assigned values of at least 24 characters with 3 or more character classes and entropy at or above `entropy_threshold` (default `4.2`), skipping UUIDs, pure hex digests such as git commit SHAs, and non-secret keys (`sha`, `hash`, `commit`, `checksum`, `url`, `path`).

### View the audit log

```sh
cmdfence log
cmdfence log --decision deny --tail 50
cmdfence log --format json
```

By default entries are appended to `<local_data_dir>/cmdfence/audit.jsonl` (created with mode `0600` on Unix). Override the path with `--audit-log`, `CMDFENCE_AUDIT_LOG`, or `audit_log` in `.cmdfence.toml`, or pass `--no-audit` to skip logging.

## Configuration

Generate a starter `.cmdfence.toml` in the current directory:

```sh
cmdfence init
```

`cmdfence` searches upward from the current directory to the repository root (`.git`) for `.cmdfence.toml`, then falls back to `<config_dir>/cmdfence/config.toml`. Unknown fields are rejected.

```toml
default_action = "allow"
use_builtins = true
disable_builtins = []

allow_commands = ["cargo test*", "git status"]
ask_commands = []
deny_commands = []

protected_paths = []
allowed_paths = [".env.example", ".env.sample", ".env.template"]

scrub_env = false
keep_env = []

redact_output = true
entropy_check = true
entropy_threshold = 4.2

[[rules]]
id = "no-prod-deploy"
action = "deny"
severity = "high"
pattern = "(?i)\\bdeploy\\b.*\\bprod\\b"
reason = "Production deploys must run from CI."

[[redact_patterns]]
name = "internal-token"
pattern = "inttok_[A-Za-z0-9]{24,}"
```

### Rule precedence

1. Commands are split into segments across `&&`, `||`, `;`, `|`, `&`, newlines, `$(...)`, backticks, and inline scripts passed to `sh -c`, `bash -c`, `cmd /C`, or `powershell -Command`. Leading wrappers (`sudo`, `doas`, `env`, `command`, `nohup`, `time`, `nice`) are unwrapped for executable checks after privilege rules run.
2. Within each segment, `deny` overrides `allow`, which overrides `ask`, which falls back to `default_action`.
3. Across segments, the strictest decision wins (`deny > ask > allow`). In strict allowlist mode (`default_action = "deny"`), every segment in a chained command must match an allow rule.

### Built-in rules

| ID | Default | Covers |
| --- | --- | --- |
| `fs-rm-root` | `deny` | `rm -r` targeting `/`, `/*`, `~`, `$HOME`, `.`, `..`, `*`, or `C:\` |
| `fs-rm-rf` | `ask` | `rm -rf`, `Remove-Item -Recurse -Force`, `rmdir /s /q` |
| `fs-disk-wipe` | `deny` | `mkfs`, `wipefs`, `fdisk`, `diskpart`, `shred`, `dd ... of=/dev/` |
| `shell-pipe-exec` | `deny` | Piping `curl`, `wget`, `iwr`, or `irm` directly into a shell or interpreter |
| `shell-eval-remote` | `deny` | `iex` / `Invoke-Expression` combined with a remote download |
| `shell-encoded-command` | `ask` | PowerShell `-enc` / `-EncodedCommand` |
| `sys-fork-bomb` | `deny` | Classic `:(){ :\|:& };:` fork bomb |
| `sys-power` | `deny` | `shutdown`, `reboot`, `poweroff`, `halt`, `Stop-Computer`, `Restart-Computer` |
| `net-reverse-shell` | `deny` | `/dev/tcp/`, `nc -e`, `ncat -e`, `socat ... exec:` |
| `git-force-push` | `deny` | `git push -f` / `git push --force` |
| `git-force-with-lease` | `ask` | `git push --force-with-lease` |
| `git-destructive-reset` | `ask` | `git reset --hard`, `git clean -f`, `git checkout -- .` |
| `priv-escalation` | `ask` | `sudo`, `su`, `doas`, `runas`, `chmod ... 777` |
| `env-dump` | `ask` | Bare `env`, `printenv`, or `Get-ChildItem env:` |
| `secret-path-access` | `deny` | `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `.ssh/*`, `.aws/credentials`, `.kube/config`, `.npmrc`, `.netrc`, `.git-credentials`, `.pgpass`, `gh/hosts.yml`, `credentials.json`, `service-account*.json` (excluding `allowed_paths`, `*.pub`, and `.ssh/known_hosts`) |
| `pkg-publish` | `ask` | `npm`/`cargo`/`gem` publish, `twine upload`, `docker push`, `gh release create` |
| `db-destructive` | `ask` | `DROP TABLE/DATABASE/SCHEMA`, `TRUNCATE TABLE`, `FLUSHALL`, `FLUSHDB` |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Command allowed and succeeded (`check` / `run` / `hook` / `log` / `redact` / `init`) |
| `2` | CLI usage error, invalid config, malformed hook JSON, spawn failure, or `hook --exit-code` on `deny` |
| `3` | `check` evaluated to `ask` |
| `124` | `run --timeout` terminated the child process |
| `126` | Blocked by policy (`deny`, or `ask` without interactive approval) |
| other | Exit status forwarded from the executed child process |

## Companion tools

- [ctxdu](https://github.com/RangRangg/ctxdu): inspect token overhead across AI coding agent rules, skills, and MCP server schemas.
- [symatlas](https://github.com/RangRangg/symatlas): parallel repository symbol map, dependency graph generator, and stdio MCP server.

## License

MIT. See [LICENSE](LICENSE).

use std::borrow::Cow;
use std::io::{self, BufRead, Write};

use anyhow::{Context, Result};
use regex::{Captures, Regex};

use crate::config::Config;
use crate::model::RedactionStats;

const MAX_CHUNK_BYTES: usize = 64 * 1024;
const REDACTED_MARKER: &str = "[REDACTED";

const NON_SECRET_KEY_HINTS: &[&str] = &[
    "sha",
    "hash",
    "commit",
    "checksum",
    "digest",
    "etag",
    "integrity",
    "uuid",
    "guid",
    "url",
    "uri",
    "path",
    "dir",
    "file",
    "version",
    "rev",
    "public_key",
    "fingerprint",
];

#[derive(Debug)]
struct NamedPattern {
    name: String,
    regex: Regex,
}

#[derive(Debug)]
pub struct Redactor {
    pem_begin: Regex,
    pem_end: Regex,
    token_patterns: Vec<NamedPattern>,
    url_password: Regex,
    bearer_token: Regex,
    generic_assignment: Regex,
    entropy_assignment: Regex,
    uuid_pattern: Regex,
    entropy_check: bool,
    entropy_threshold: f64,
}

impl Redactor {
    pub fn from_config(cfg: &Config) -> Result<Self> {
        let builtin_tokens: &[(&str, &str)] = &[
            (
                "github-token",
                r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b",
            ),
            ("aws-access-key", r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
            ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
            ("slack-token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
            (
                "stripe-key",
                r"\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b",
            ),
            ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
            ("openai-key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
            ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
            ("pypi-token", r"\bpypi-[A-Za-z0-9_-]{40,}\b"),
            (
                "jwt",
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            ),
        ];

        let mut token_patterns =
            Vec::with_capacity(builtin_tokens.len() + cfg.redact_patterns.len());
        for &(name, pat) in builtin_tokens {
            token_patterns.push(NamedPattern {
                name: name.to_string(),
                regex: Regex::new(pat)?,
            });
        }
        for custom in &cfg.redact_patterns {
            let regex = Regex::new(&custom.pattern)
                .with_context(|| format!("invalid redact_patterns regex '{}'", custom.name))?;
            token_patterns.push(NamedPattern {
                name: custom.name.clone(),
                regex,
            });
        }

        Ok(Self {
            pem_begin: Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")?,
            pem_end: Regex::new(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")?,
            token_patterns,
            url_password: Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://[^:\s/@]+:)([^@\s]+)(@)")?,
            bearer_token: Regex::new(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/-]{16,}=*)")?,
            generic_assignment: Regex::new(
                r#"(?i)\b([A-Za-z0-9_]*(?:api_?key|secret|token|password|passwd|private_?key|access_?key|auth_?token|credential)[A-Za-z0-9_]*)(\s*[:=]\s*)(['"]?)([^\s'"`,;}\]]{12,})"#,
            )?,
            entropy_assignment: Regex::new(
                r#"\b([A-Za-z0-9_-]+)(\s*[:=]\s*)(['"]?)([A-Za-z0-9+/=_-]{24,})"#,
            )?,
            uuid_pattern: Regex::new(
                r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            )?,
            entropy_check: cfg.entropy_check,
            entropy_threshold: cfg.entropy_threshold,
        })
    }

    pub fn redact_text(&self, text: &str) -> (String, RedactionStats) {
        let mut stream = StreamRedactor::new(self);
        let mut out = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            out.push_str(&stream.redact_line(line));
        }
        (out, stream.into_stats())
    }
}

pub struct StreamRedactor<'a> {
    redactor: &'a Redactor,
    in_pem_block: bool,
    stats: RedactionStats,
}

impl<'a> StreamRedactor<'a> {
    pub fn new(redactor: &'a Redactor) -> Self {
        Self {
            redactor,
            in_pem_block: false,
            stats: RedactionStats::default(),
        }
    }

    pub fn into_stats(self) -> RedactionStats {
        self.stats
    }

    /// Reads line-by-line (bounded at 64 KiB per chunk) and writes redacted bytes immediately.
    pub fn copy_stream<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> io::Result<()> {
        let mut buf = Vec::with_capacity(4096);
        loop {
            buf.clear();
            let read = read_bounded_line(&mut reader, &mut buf, MAX_CHUNK_BYTES)?;
            if read == 0 {
                break;
            }
            let text = String::from_utf8_lossy(&buf);
            let redacted = self.redact_line(&text);
            writer.write_all(redacted.as_bytes())?;
            writer.flush()?;
        }
        Ok(())
    }

    pub fn redact_line<'b>(&mut self, line: &'b str) -> Cow<'b, str> {
        let trailing = if line.ends_with("\r\n") {
            "\r\n"
        } else if line.ends_with('\n') {
            "\n"
        } else {
            ""
        };
        let body = &line[..line.len() - trailing.len()];

        if self.in_pem_block {
            if self.redactor.pem_end.is_match(body) {
                self.in_pem_block = false;
            }
            return Cow::Owned(format!("[REDACTED:private-key-line]{trailing}"));
        }

        if self.redactor.pem_begin.is_match(body) {
            self.stats.record("private-key");
            if !self.redactor.pem_end.is_match(body) {
                self.in_pem_block = true;
            }
            return Cow::Owned(format!("[REDACTED:private-key]{trailing}"));
        }

        let mut current = Cow::Borrowed(body);

        let url_replaced = self
            .redactor
            .url_password
            .replace_all(&current, |caps: &Captures| {
                let pw = &caps[2];
                if is_placeholder(pw) {
                    caps[0].to_string()
                } else {
                    self.stats.record("url-password");
                    format!("{}[REDACTED:url-password]{}", &caps[1], &caps[3])
                }
            });
        if let Cow::Owned(s) = url_replaced {
            current = Cow::Owned(s);
        }

        let bearer_replaced =
            self.redactor
                .bearer_token
                .replace_all(&current, |caps: &Captures| {
                    let tok = &caps[2];
                    if is_placeholder(tok) {
                        caps[0].to_string()
                    } else {
                        self.stats.record("bearer-token");
                        format!("{}[REDACTED:bearer-token]", &caps[1])
                    }
                });
        if let Cow::Owned(s) = bearer_replaced {
            current = Cow::Owned(s);
        }

        for pat in &self.redactor.token_patterns {
            let replaced = pat.regex.replace_all(&current, |caps: &Captures| {
                let matched = &caps[0];
                if matched.starts_with(REDACTED_MARKER) {
                    matched.to_string()
                } else {
                    self.stats.record(&pat.name);
                    format!("[REDACTED:{}]", pat.name)
                }
            });
            if let Cow::Owned(s) = replaced {
                current = Cow::Owned(s);
            }
        }

        let assign_replaced =
            self.redactor
                .generic_assignment
                .replace_all(&current, |caps: &Captures| {
                    let key_lower = caps[1].to_ascii_lowercase();
                    let val = &caps[4];
                    let skip_key = NON_SECRET_KEY_HINTS.iter().any(|h| key_lower.contains(h))
                        || key_lower.contains("max_tokens")
                        || key_lower.contains("token_limit");
                    if skip_key
                        || is_placeholder(val)
                        || val.contains(REDACTED_MARKER)
                        || val.starts_with("http://")
                        || val.starts_with("https://")
                    {
                        caps[0].to_string()
                    } else {
                        self.stats.record("secret");
                        format!("{}{}{}[REDACTED:secret]", &caps[1], &caps[2], &caps[3])
                    }
                });
        if let Cow::Owned(s) = assign_replaced {
            current = Cow::Owned(s);
        }

        if self.redactor.entropy_check {
            let ent_replaced =
                self.redactor
                    .entropy_assignment
                    .replace_all(&current, |caps: &Captures| {
                        let key = &caps[1];
                        let val = &caps[4];
                        if self.is_high_entropy_secret(key, val) {
                            self.stats.record("high-entropy");
                            format!(
                                "{}{}{}[REDACTED:high-entropy]",
                                &caps[1], &caps[2], &caps[3]
                            )
                        } else {
                            caps[0].to_string()
                        }
                    });
            if let Cow::Owned(s) = ent_replaced {
                current = Cow::Owned(s);
            }
        }

        match current {
            Cow::Borrowed(_) => Cow::Borrowed(line),
            Cow::Owned(mut s) => {
                s.push_str(trailing);
                Cow::Owned(s)
            }
        }
    }

    fn is_high_entropy_secret(&self, key: &str, val: &str) -> bool {
        if is_placeholder(val) || self.redactor.uuid_pattern.is_match(val) {
            return false;
        }
        let key_lower = key.to_ascii_lowercase();
        if NON_SECRET_KEY_HINTS.iter().any(|h| key_lower.contains(h)) {
            return false;
        }
        // Skip pure hex digests such as git commit SHAs unless matched by a secret key name above.
        if val.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let has_lower = val.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = val.bytes().any(|b| b.is_ascii_uppercase());
        let has_digit = val.bytes().any(|b| b.is_ascii_digit());
        let has_sym = val
            .bytes()
            .any(|b| matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'));
        let classes = usize::from(has_lower)
            + usize::from(has_upper)
            + usize::from(has_digit)
            + usize::from(has_sym);
        if classes < 3 {
            return false;
        }
        shannon_entropy(val.as_bytes()) >= self.redactor.entropy_threshold
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    while total < max_bytes {
        let available = match reader.fill_buf() {
            Ok([]) => break,
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let remaining = max_bytes - total;
        let slice = &available[..available.len().min(remaining)];
        if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            out.extend_from_slice(&slice[..take]);
            reader.consume(take);
            total += take;
            break;
        }
        let take = slice.len();
        out.extend_from_slice(slice);
        reader.consume(take);
        total += take;
    }
    Ok(total)
}

fn is_placeholder(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty()
        || trimmed.starts_with(REDACTED_MARKER)
        || trimmed.starts_with("${")
        || trimmed.starts_with('$')
        || trimmed.starts_with("{{")
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
}

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn default_redactor() -> Redactor {
        Redactor::from_config(&Config::default()).unwrap()
    }

    #[test]
    fn redacts_provider_tokens_url_passwords_and_bearer() {
        let r = default_redactor();
        // Construct synthetic token shapes at runtime so static scanners do not flag test fixtures.
        let gh = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3");
        let aws = format!("{}{}", "AKIA", "0123456789ABCDEF");
        let input = format!(
            "token={gh}\naws={aws}\nurl=https://user:s3cr3tPass@db.example.com/app\nAuthorization: Bearer abcdefghijklmnopqrstuvwx\n"
        );
        let (out, stats) = r.redact_text(&input);
        assert!(!out.contains(&gh));
        assert!(!out.contains(&aws));
        assert!(!out.contains("s3cr3tPass"));
        assert!(!out.contains("abcdefghijklmnopqrstuvwx"));
        assert!(out.contains("https://user:[REDACTED:url-password]@db.example.com/app"));
        assert!(stats.total >= 4);
    }

    #[test]
    fn redacts_multiline_pem_and_keeps_placeholders() {
        let r = default_redactor();
        let begin = format!("-----{}-----", "BEGIN RSA PRIVATE KEY");
        let end = format!("-----{}-----", "END RSA PRIVATE KEY");
        let input = format!("{begin}\nMIIEowIBAAKCAQEA\n{end}\nAPI_KEY=${{API_KEY}}\n");
        let mut sr = StreamRedactor::new(&r);
        let mut sink = Vec::new();
        sr.copy_stream(Cursor::new(input.as_bytes()), &mut sink)
            .unwrap();
        let out = String::from_utf8(sink).unwrap();
        assert!(!out.contains("MIIEowIBAAKCAQEA"));
        assert!(out.contains("[REDACTED:private-key]"));
        assert!(out.contains("API_KEY=${API_KEY}"));
    }

    #[test]
    fn skips_git_sha_and_catches_high_entropy_assignment() {
        let r = default_redactor();
        let sha = "a3d6a10389004313be55409529275ae52d93d143";
        let secret = "Kx9mP2vQ7nR4wL8zB5cT1yF6jD3hN0qS";
        let input = format!("commit={sha}\ncustom_val={secret}\n");
        let (out, stats) = r.redact_text(&input);
        assert!(out.contains(sha));
        assert!(!out.contains(secret));
        assert!(out.contains("[REDACTED:high-entropy]"));
        assert_eq!(stats.total, 1);
    }
}

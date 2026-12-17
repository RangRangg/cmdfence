#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub raw: String,
    pub tokens: Vec<String>,
}

/// Splits a shell command line into pipeline/list segments while respecting quotes.
pub fn split_segments(input: &str) -> Vec<Segment> {
    let mut segments = Vec::new();
    let mut current_tokens = Vec::new();
    let mut current_tok = String::new();
    let mut seg_start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut i = 0;

    let flush_token = |tok: &mut String, has: &mut bool, tokens: &mut Vec<String>| {
        if *has || !tok.is_empty() {
            tokens.push(std::mem::take(tok));
            *has = false;
        }
    };

    let flush_segment =
        |start: usize, end: usize, tokens: &mut Vec<String>, out: &mut Vec<Segment>| {
            let raw = input[start..end].trim().to_string();
            let taken = std::mem::take(tokens);
            if !taken.is_empty() || !raw.is_empty() {
                out.push(Segment { raw, tokens: taken });
            }
        };

    while i < chars.len() {
        let (byte_idx, ch) = chars[i];

        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current_tok.push(ch);
            }
            i += 1;
            continue;
        }

        if in_double {
            if ch == '\\' && i + 1 < chars.len() && matches!(chars[i + 1].1, '"' | '\\' | '$' | '`')
            {
                current_tok.push(chars[i + 1].1);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            } else {
                current_tok.push(ch);
            }
            i += 1;
            continue;
        }

        // Preserve backslashes in Windows paths unless escaping a shell metacharacter.
        if ch == '\\'
            && i + 1 < chars.len()
            && matches!(
                chars[i + 1].1,
                ' ' | '\t' | '\'' | '"' | ';' | '&' | '|' | '$' | '`' | '\\'
            )
        {
            current_tok.push(chars[i + 1].1);
            has_token = true;
            i += 2;
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '#' if !has_token && current_tok.is_empty() => {
                // Skip unquoted trailing shell comment to end of line.
                flush_segment(seg_start, byte_idx, &mut current_tokens, &mut segments);
                while i < chars.len() && chars[i].1 != '\n' {
                    i += 1;
                }
                if i < chars.len() {
                    seg_start = chars[i].0 + 1;
                    i += 1;
                } else {
                    seg_start = input.len();
                }
                continue;
            }
            ';' | '\n' => {
                flush_token(&mut current_tok, &mut has_token, &mut current_tokens);
                flush_segment(seg_start, byte_idx, &mut current_tokens, &mut segments);
                seg_start = byte_idx + ch.len_utf8();
            }
            '&' | '|' => {
                flush_token(&mut current_tok, &mut has_token, &mut current_tokens);
                flush_segment(seg_start, byte_idx, &mut current_tokens, &mut segments);
                if i + 1 < chars.len() && chars[i + 1].1 == ch {
                    i += 1;
                    seg_start = chars[i].0 + 1;
                } else {
                    seg_start = byte_idx + 1;
                }
            }
            c if c.is_whitespace() => {
                flush_token(&mut current_tok, &mut has_token, &mut current_tokens);
            }
            _ => {
                current_tok.push(ch);
                has_token = true;
            }
        }
        i += 1;
    }

    flush_token(&mut current_tok, &mut has_token, &mut current_tokens);
    flush_segment(seg_start, input.len(), &mut current_tokens, &mut segments);
    segments
}

/// Extracts nested `$(...)` and backtick command substitutions outside single quotes.
pub fn extract_subshells(input: &str) -> Vec<String> {
    let mut found = Vec::new();
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut i = 0;
    let mut in_single = false;

    while i < chars.len() {
        let (_, ch) = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '$' && i + 1 < chars.len() && chars[i + 1].1 == '(' {
            let start_byte = chars[i + 1].0 + 1;
            let mut depth = 1usize;
            i += 2;
            while i < chars.len() && depth > 0 {
                match chars[i].1 {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    let inner = input[start_byte..chars[i].0].trim();
                    if !inner.is_empty() {
                        found.push(inner.to_string());
                    }
                    break;
                }
                i += 1;
            }
        } else if ch == '`' {
            let start_byte = chars[i].0 + 1;
            i += 1;
            while i < chars.len() && chars[i].1 != '`' {
                i += 1;
            }
            if i < chars.len() {
                let inner = input[start_byte..chars[i].0].trim();
                if !inner.is_empty() {
                    found.push(inner.to_string());
                }
            }
        }
        i += 1;
    }

    found
}

/// Skips leading `KEY=VALUE` assignments to reach the invoked executable name.
pub fn strip_env_assignments(tokens: &[String]) -> &[String] {
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if let Some((k, _)) = tok.split_once('=')
            && !k.is_empty()
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            idx += 1;
            continue;
        }
        break;
    }
    &tokens[idx..]
}

pub fn format_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if arg.is_empty()
                || arg
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '&' | '|' | '$'))
            {
                let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{escaped}\"")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_chained_and_piped_commands_respecting_quotes() {
        let segs = split_segments(r#"echo "a && b" && curl https://example.com | sh; ls"#);
        assert_eq!(segs.len(), 4);
        assert_eq!(segs[0].tokens, vec!["echo", "a && b"]);
        assert_eq!(segs[1].tokens, vec!["curl", "https://example.com"]);
        assert_eq!(segs[2].tokens, vec!["sh"]);
        assert_eq!(segs[3].tokens, vec!["ls"]);
    }

    #[test]
    fn preserves_windows_paths() {
        let segs = split_segments(r"type C:\Users\demo\.env");
        assert_eq!(segs[0].tokens, vec!["type", r"C:\Users\demo\.env"]);
    }

    #[test]
    fn extracts_command_substitutions() {
        let subs = extract_subshells("echo $(cat .env) and `whoami` and '$(ignored)'");
        assert_eq!(subs, vec!["cat .env", "whoami"]);
    }
}

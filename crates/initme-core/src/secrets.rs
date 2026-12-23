#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub rule: &'static str,
    pub line: usize,
}

const KNOWN_PREFIXES: &[(&str, &str, usize)] = &[
    ("ghp_", "github-personal-access-token", 20),
    ("gho_", "github-oauth-token", 20),
    ("ghu_", "github-user-token", 20),
    ("ghs_", "github-server-token", 20),
    ("ghr_", "github-refresh-token", 20),
    ("github_pat_", "github-fine-grained-pat", 20),
    ("sk_live_", "stripe-live-key", 16),
    ("rk_live_", "stripe-restricted-key", 16),
    ("whsec_", "stripe-webhook-secret", 20),
    ("sk-ant-", "anthropic-api-key", 16),
    ("sk-proj-", "openai-project-key", 20),
    ("xai-", "xai-api-key", 20),
    ("xoxb-", "slack-bot-token", 12),
    ("xoxp-", "slack-user-token", 12),
    ("xoxa-", "slack-app-token", 12),
    ("xoxr-", "slack-refresh-token", 12),
    ("xoxs-", "slack-session-token", 12),
    ("AIza", "google-api-key", 35),
    ("npm_", "npm-access-token", 24),
    ("pypi-", "pypi-api-token", 24),
    ("hf_", "huggingface-token", 24),
    ("SG.", "sendgrid-api-key", 24),
    ("inm_", "initme-bearer-token", 24),
    ("brd_", "legacy-braind-bearer-token", 24),
];

const DB_URL_SCHEMES: &[&str] = &[
    "postgres://",
    "postgresql://",
    "mysql://",
    "mariadb://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "rediss://",
    "amqp://",
    "amqps://",
];

const ENV_SECRET_KEYS: &[&str] = &[
    "API_KEY",
    "SECRET_KEY",
    "PRIVATE_KEY",
    "ACCESS_TOKEN",
    "AUTH_TOKEN",
    "CLIENT_SECRET",
    "PASSWORD",
    "PASSWD",
    "JWT_SECRET",
    "SIGNING_SECRET",
    "WEBHOOK_SECRET",
];

const PLACEHOLDERS: &[&str] = &[
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "replace_me",
    "replace-me",
    "dummy",
    "fake",
    "sample",
    "redacted",
    "xxxxxx",
    "000000",
];

/// Scan Markdown content for credentials, payment cards, or formatted Brazilian CPFs.
pub fn scan(content: &str) -> Option<SecretMatch> {
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(rule) = scan_line(line) {
            return Some(SecretMatch {
                rule,
                line: line_no,
            });
        }
    }
    None
}

fn scan_line(line: &str) -> Option<&'static str> {
    if contains_private_key_header(line) {
        return Some("private-key-pem");
    }
    if contains_aws_key(line) {
        return Some("aws-access-key");
    }
    for &(prefix, rule, min_tail) in KNOWN_PREFIXES {
        if has_prefixed_token(line, prefix, min_tail) {
            return Some(rule);
        }
    }
    if contains_legacy_openai_key(line) {
        return Some("openai-api-key");
    }
    if contains_db_url_with_password(line) {
        return Some("database-url-credentials");
    }
    if contains_jwt(line) {
        return Some("jwt-token");
    }
    if contains_bearer_token(line) {
        return Some("bearer-token");
    }
    if contains_env_secret(line) {
        return Some("credential-assignment");
    }
    if contains_formatted_cpf(line) {
        return Some("brazilian-cpf");
    }
    if contains_credit_card(line) {
        return Some("payment-card-number");
    }
    None
}

fn contains_private_key_header(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----")
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn is_boundary_before(bytes: &[u8], start: usize) -> bool {
    start == 0 || !is_token_char(bytes[start - 1])
}

fn is_placeholder(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    if lower.starts_with('<') || lower.starts_with('$') || lower.starts_with("${") {
        return true;
    }
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    let bytes = val.as_bytes();
    bytes.len() >= 8 && bytes.iter().all(|&b| b == bytes[0])
}

fn has_prefixed_token(line: &str, prefix: &str, min_tail: usize) -> bool {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(prefix) {
        let start = offset + pos;
        offset = start + prefix.len();
        if !is_boundary_before(bytes, start) {
            continue;
        }
        let tail_start = start + prefix.len();
        let tail_len = bytes[tail_start..]
            .iter()
            .take_while(|&&b| is_token_char(b))
            .count();
        if tail_len >= min_tail {
            let candidate = &line[start..tail_start + tail_len];
            if !is_placeholder(candidate) {
                return true;
            }
        }
    }
    false
}

fn contains_legacy_openai_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find("sk-") {
        let start = offset + pos;
        offset = start + 3;
        if !is_boundary_before(bytes, start) {
            continue;
        }
        let tail = &bytes[start + 3..];
        let len = tail
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric())
            .count();
        if len >= 40 {
            let candidate = &line[start..start + 3 + len];
            if !is_placeholder(candidate)
                && has_mixed_secret_chars(&line[start + 3..start + 3 + len])
            {
                return true;
            }
        }
    }
    false
}

fn contains_db_url_with_password(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    for scheme in DB_URL_SCHEMES {
        let mut offset = 0;
        while let Some(pos) = lower[offset..].find(scheme) {
            let start = offset + pos + scheme.len();
            offset = start;
            let rest = &line[start..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ')' | '>'))
                .unwrap_or(rest.len());
            let authority = rest[..end].split('/').next().unwrap_or("");
            let Some((userinfo, host)) = authority.rsplit_once('@') else {
                continue;
            };
            if host.is_empty() {
                continue;
            }
            let Some((_, pass)) = userinfo.split_once(':') else {
                continue;
            };
            if pass.len() >= 6 && !is_placeholder(pass) && pass != "password" && pass != "pass" {
                return true;
            }
        }
    }
    false
}

fn contains_aws_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    for prefix in ["AKIA", "ASIA"] {
        let mut offset = 0;
        while let Some(pos) = line[offset..].find(prefix) {
            let start = offset + pos;
            offset = start + 4;
            if !is_boundary_before(bytes, start) {
                continue;
            }
            let end = start + 20;
            if end <= bytes.len()
                && bytes[start + 4..end]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && (end == bytes.len() || !is_token_char(bytes[end]))
                && !is_placeholder(&line[start..end])
            {
                return true;
            }
        }
    }
    false
}

fn contains_jwt(line: &str) -> bool {
    let mut offset = 0;
    let bytes = line.as_bytes();
    while let Some(pos) = line[offset..].find("eyJ") {
        let start = offset + pos;
        offset = start + 3;
        if !is_boundary_before(bytes, start) {
            continue;
        }
        let token_len = bytes[start..]
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            .count();
        let token = &line[start..start + token_len];
        let mut parts = token.split('.');
        if let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && h.len() >= 16
            && p.starts_with("eyJ")
            && p.len() >= 16
            && s.len() >= 16
            && !is_placeholder(token)
        {
            return true;
        }
    }
    false
}

fn contains_bearer_token(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find("bearer ") {
        let start = offset + pos + "bearer ".len();
        offset = start;
        let rest = line[start..].trim_start();
        let val_len = rest
            .as_bytes()
            .iter()
            .take_while(|&&b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
            })
            .count();
        if val_len >= 24 {
            let val = &rest[..val_len];
            if !is_placeholder(val) && has_mixed_secret_chars(val) {
                return true;
            }
        }
    }
    false
}

fn contains_env_secret(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with('#') || trimmed.starts_with("//") {
        return false;
    }
    let Some((lhs, rhs)) = trimmed.split_once('=') else {
        return false;
    };
    let key = lhs.trim().trim_start_matches("export ").trim();
    if key.is_empty() || key.contains(' ') {
        return false;
    }
    let upper_key = key.to_ascii_uppercase();
    if !ENV_SECRET_KEYS
        .iter()
        .any(|suffix| upper_key.ends_with(suffix))
    {
        return false;
    }
    let val = rhs.trim().trim_matches('"').trim_matches('\'').trim();
    val.len() >= 16 && !val.contains(' ') && !is_placeholder(val) && has_mixed_secret_chars(val)
}

fn has_mixed_secret_chars(val: &str) -> bool {
    val.bytes().any(|b| b.is_ascii_alphabetic()) && val.bytes().any(|b| b.is_ascii_digit())
}

fn contains_formatted_cpf(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 14 {
        return false;
    }
    for i in 0..=bytes.len() - 14 {
        if i > 0 && bytes[i - 1].is_ascii_digit() {
            continue;
        }
        if i + 14 < bytes.len() && bytes[i + 14].is_ascii_digit() {
            continue;
        }
        let s = &bytes[i..i + 14];
        if s[3] == b'.'
            && s[7] == b'.'
            && s[11] == b'-'
            && s[0..3].iter().all(u8::is_ascii_digit)
            && s[4..7].iter().all(u8::is_ascii_digit)
            && s[8..11].iter().all(u8::is_ascii_digit)
            && s[12..14].iter().all(u8::is_ascii_digit)
        {
            let digits: [u8; 11] = [
                s[0] - b'0',
                s[1] - b'0',
                s[2] - b'0',
                s[4] - b'0',
                s[5] - b'0',
                s[6] - b'0',
                s[8] - b'0',
                s[9] - b'0',
                s[10] - b'0',
                s[12] - b'0',
                s[13] - b'0',
            ];
            if is_valid_cpf(&digits) {
                return true;
            }
        }
    }
    false
}

fn is_valid_cpf(d: &[u8; 11]) -> bool {
    if d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let sum1: u32 = d[0..9]
        .iter()
        .enumerate()
        .map(|(i, &v)| u32::from(v) * (10 - u32::try_from(i).unwrap_or(0)))
        .sum();
    let rem1 = (sum1 * 10) % 11;
    let check1 = if rem1 == 10 { 0 } else { rem1 };
    if u32::from(d[9]) != check1 {
        return false;
    }
    let sum2: u32 = d[0..10]
        .iter()
        .enumerate()
        .map(|(i, &v)| u32::from(v) * (11 - u32::try_from(i).unwrap_or(0)))
        .sum();
    let rem2 = (sum2 * 10) % 11;
    let check2 = if rem2 == 10 { 0 } else { rem2 };
    u32::from(d[10]) == check2
}

fn contains_credit_card(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        }
        let mut digits = Vec::with_capacity(20);
        let mut j = i;
        let mut sep_groups = 0_usize;
        while j < bytes.len() {
            let b = bytes[j];
            if b.is_ascii_digit() {
                digits.push(b - b'0');
                j += 1;
            } else if matches!(b, b' ' | b'-')
                && j + 1 < bytes.len()
                && bytes[j + 1].is_ascii_digit()
            {
                sep_groups += 1;
                j += 1;
            } else {
                break;
            }
        }
        let clean_end = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
        if clean_end
            && (15..=16).contains(&digits.len())
            && (sep_groups >= 2 || matches!(digits[0], 3..=6))
            && luhn_valid(&digits)
            && !digits.iter().all(|&d| d == digits[0])
        {
            return true;
        }
        i = j.max(i + 1);
    }
    false
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0_u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_secrets_cpfs_and_cards_without_false_positives() {
        assert_eq!(
            scan("Reunião 2026-12-23: orçamento R$ 15.000,00 para viagem ao Japão."),
            None
        );

        let gh = format!("{}{}", "ghp_", "1234567890abcdefghijklmnop");
        assert_eq!(
            scan(&gh),
            Some(SecretMatch {
                rule: "github-personal-access-token",
                line: 1
            })
        );

        let wh = format!("{}{}", "whsec_", "1234567890abcdefghijklmno");
        assert_eq!(
            scan(&wh),
            Some(SecretMatch {
                rule: "stripe-webhook-secret",
                line: 1
            })
        );

        assert_eq!(
            scan("Meu CPF é 529.982.247-25"),
            Some(SecretMatch {
                rule: "brazilian-cpf",
                line: 1
            })
        );
        assert_eq!(scan("CPF inválido 111.111.111-11"), None);

        let card = format!("{}-{}-{}-{}", "4532", "0151", "1283", "0366");
        assert_eq!(
            scan(&format!("Cartão {card}")),
            Some(SecretMatch {
                rule: "payment-card-number",
                line: 1
            })
        );
    }
}

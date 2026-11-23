//! Refuses writes that look like credentials. Context is fair game for agents; passwords,
//! keys, and card numbers aren't context, and once committed they'd live in git history.
//! Only text is scanned: binaries are stored untouched and never opened.

use regex::Regex;
use std::sync::LazyLock;

struct Pattern {
    kind: &'static str,
    re: Regex,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let p = |kind, re: &str| Pattern {
        kind,
        re: Regex::new(re).expect("valid pattern"),
    };
    vec![
        p(
            "a private key",
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
        ),
        p(
            "a GitHub token",
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}",
        ),
        p("a GitHub token", r"\bgithub_pat_[A-Za-z0-9_]{40,}"),
        p("an API key", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
        p("an AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        p("a Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        p("a Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
        p("a Stripe key", r"\b[rs]k_live_[0-9A-Za-z]{20,}"),
        p(
            "a PAS API key",
            r"\bpas_[1-9A-HJ-NP-Za-km-z]{6,}_[A-Za-z0-9_-]{30,}",
        ),
        p("a PAS device token", r"\bpdt_[A-Za-z0-9_-]{30,}"),
    ]
});

static PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:password|passwd|pwd|passcode|passphrase)\s*[:=]\s*(\S{6,})").unwrap()
});

static CARD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d(?:[ -]?\d){14,15}\b").unwrap());

fn line_of(text: &str, offset: usize) -> usize {
    text[..offset].matches('\n').count() + 1
}

fn luhn(digits: &[u32]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Visa, Mastercard, Amex, Discover prefixes.
fn card_prefix(d: &str) -> bool {
    let n2: u32 = d[..2].parse().unwrap_or(0);
    let n4: u32 = d[..4].parse().unwrap_or(0);
    d.starts_with('4')
        || (51..=55).contains(&n2)
        || (2221..=2720).contains(&n4)
        || ((n2 == 34 || n2 == 37) && d.len() == 15)
        || d.starts_with("6011")
        || d.starts_with("65")
}

/// `Some((kind, line))` for the first thing that looks like a credential.
pub fn scan(text: &str) -> Option<(&'static str, usize)> {
    let mut found: Vec<(usize, &'static str)> = Vec::new();
    for p in PATTERNS.iter() {
        if let Some(m) = p.re.find(text) {
            found.push((m.start(), p.kind));
        }
    }
    for c in PASSWORD.captures_iter(text) {
        let v = c.get(1).unwrap();
        let value = v.as_str();
        // Placeholders and masks are fine: [redacted: …], <in vault>, ********.
        let placeholder = value.starts_with(['[', '<', '(', '{'])
            || value
                .chars()
                .all(|ch| ch == '*' || ch == '•' || ch == 'x' || ch == 'X');
        if !placeholder {
            found.push((v.start(), "a password"));
            break;
        }
    }
    for m in CARD.find_iter(text) {
        let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
        let ds: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
        if (15..=16).contains(&digits.len()) && card_prefix(&digits) && luhn(&ds) {
            found.push((m.start(), "a card number"));
            break;
        }
    }
    found
        .into_iter()
        .min_by_key(|(o, _)| *o)
        .map(|(o, k)| (k, line_of(text, o)))
}

#[cfg(test)]
mod tests {
    use super::scan;

    #[test]
    fn finds_credentials() {
        let key = format!("ghp_{}", "a".repeat(36));
        assert_eq!(
            scan(&format!("ok\ntoken {key}")),
            Some(("a GitHub token", 2))
        );
        assert_eq!(
            scan("-----BEGIN RSA PRIVATE KEY-----\nMII"),
            Some(("a private key", 1))
        );
        assert_eq!(
            scan("-----BEGIN OPENSSH PRIVATE KEY-----"),
            Some(("a private key", 1))
        );
        assert!(scan(&format!("k: sk-ant-{}", "x".repeat(30))).is_some());
        assert!(scan("AKIAIOSFODNN7EXAMPLE").is_some());
        assert_eq!(
            scan("Chase login\npassword: hunter2hunter2"),
            Some(("a password", 2))
        );
        assert_eq!(
            scan("card 4111 1111 1111 1111 exp 12/29"),
            Some(("a card number", 1))
        );
        assert!(scan("amex 3782-822463-10005").is_some());
    }

    #[test]
    fn allows_context() {
        for ok in [
            "password: [redacted: Chase — in your vault]",
            "Password: ********",
            "No passwords, API keys, card numbers, or one-time codes.",
            "Phone +1 (765) 555-0134, order 1234567890123456 placeholder",
            "Use your password manager.",
            "Authorization: Bearer <your PAS API key>",
            "student id 0034123456, gpa 3.9",
        ] {
            assert_eq!(scan(ok), None, "{ok}");
        }
        assert_eq!(
            scan(include_str!("../template/README.md")),
            None,
            "README must pass its own check"
        );
    }
}

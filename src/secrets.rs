//! Masks provider credentials in text before it's stored. Nothing is refused: anything
//! that reached an agent has already passed through an LLM, so PAS just keeps known keys
//! out of git history and tells the writer what it masked. Binaries are never opened.
//!
//! The rules are the high-confidence, prefix-anchored provider rules from gitleaks'
//! default config (https://github.com/gitleaks/gitleaks, `config/gitleaks.toml` at commit
//! 5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c, MIT License, Copyright (c) 2019 Zachary Rice;
//! see `third_party/gitleaks-LICENSE`). Regexes and entropy thresholds are copied as-is.
//! Go's `\w` is ASCII-only, so it's spelled `[0-9A-Za-z_]` here (Rust's is Unicode).
//! Generic and entropy-only rules are left out on purpose, as are password lines and card
//! numbers. PAS's own key formats are added at the end.

use regex::Regex;
use std::sync::LazyLock;

/// Something that was masked, reported to the writer without its value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Masked {
    /// Rule id, e.g. `github-pat` (gitleaks' ids).
    pub kind: &'static str,
    pub line: usize,
}

struct Rule {
    id: &'static str,
    /// Minimum Shannon entropy of the secret (gitleaks' `entropy`), if any.
    entropy: Option<f64>,
}

const B: &str = r#"(?:[\x60'"\s;]|\\[nr]|$)"#;

/// (id, regex with `{B}` for gitleaks' trailing boundary, entropy)
const RULES: &[(&str, &str, Option<f64>)] = &[
    (
        "openai-api-key",
        r"\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}){B}",
        Some(3.0),
    ),
    (
        "anthropic-api-key",
        r"\b(sk-ant-api03-[a-zA-Z0-9_\-]{93}AA){B}",
        None,
    ),
    (
        "anthropic-admin-api-key",
        r"\b(sk-ant-admin01-[a-zA-Z0-9_\-]{93}AA){B}",
        None,
    ),
    (
        "stripe-access-token",
        r"\b((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99}){B}",
        Some(2.0),
    ),
    ("github-pat", r"ghp_[0-9a-zA-Z]{36}", Some(3.0)),
    (
        "github-fine-grained-pat",
        r"github_pat_[0-9A-Za-z_]{82}",
        Some(3.0),
    ),
    ("github-oauth", r"gho_[0-9a-zA-Z]{36}", Some(3.0)),
    (
        "github-app-token",
        r"(?:ghu|ghs)_[0-9a-zA-Z]{36}",
        Some(3.0),
    ),
    ("github-refresh-token", r"ghr_[0-9a-zA-Z]{36}", Some(3.0)),
    (
        "aws-access-token",
        r"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b",
        Some(3.0),
    ),
    (
        "slack-bot-token",
        r"xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
        Some(3.0),
    ),
    (
        "slack-user-token",
        r"xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}",
        Some(2.0),
    ),
    (
        "slack-app-token",
        r"(?i)xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+",
        Some(2.0),
    ),
    (
        "slack-config-access-token",
        r"(?i)xoxe.xox[bp]-\d-[A-Z0-9]{163,166}",
        Some(2.0),
    ),
    (
        "slack-config-refresh-token",
        r"(?i)xoxe-\d-[A-Z0-9]{146}",
        Some(2.0),
    ),
    (
        "slack-legacy-bot-token",
        r"xoxb-[0-9]{8,14}-[a-zA-Z0-9]{18,26}",
        Some(2.0),
    ),
    (
        "slack-webhook-url",
        r"(?:https?://)?hooks.slack.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}",
        None,
    ),
    ("gcp-api-key", r"\b(AIza[0-9A-Za-z_-]{35}){B}", Some(4.0)),
    (
        "private-key",
        r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S-]{64,}?KEY(?: BLOCK)?-----",
        None,
    ),
    ("gitlab-pat", r"glpat-[0-9A-Za-z_-]{20}", Some(3.0)),
    (
        "gitlab-pat-routable",
        r"\bglpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b",
        Some(4.0),
    ),
    (
        "huggingface-access-token",
        r"\b(hf_(?i:[a-z]{34})){B}",
        Some(2.0),
    ),
    (
        "sendgrid-api-token",
        r"\b(SG\.(?i)[a-z0-9=_\-\.]{66}){B}",
        Some(2.0),
    ),
    (
        "npm-access-token",
        r"(?i)\b(npm_[a-z0-9]{36}){B}",
        Some(2.0),
    ),
    (
        "pypi-upload-token",
        r"pypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{50,1000}",
        Some(3.0),
    ),
    ("shopify-access-token", r"shpat_[a-fA-F0-9]{32}", Some(2.0)),
    ("digitalocean-pat", r"\b(dop_v1_[a-f0-9]{64}){B}", Some(3.0)),
    ("doppler-api-token", r"dp\.pt\.(?i)[a-z0-9]{43}", Some(2.0)),
    ("linear-api-key", r"lin_api_(?i)[a-z0-9]{40}", Some(2.0)),
    (
        "notion-api-token",
        r"\b(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3}){B}",
        Some(4.0),
    ),
    (
        "perplexity-api-key",
        r"\b(pplx-[a-zA-Z0-9]{48})(?:[\x60'\x22\s;]|\\[nr]|$|\b)",
        Some(4.0),
    ),
    (
        "1password-service-account-token",
        r"ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}",
        Some(4.0),
    ),
    (
        "postman-api-token",
        r"\b(PMAK-(?i)[a-f0-9]{24}\-[a-f0-9]{34}){B}",
        Some(3.0),
    ),
    (
        "databricks-api-token",
        r"\b(dapi[a-f0-9]{32}(?:-\d)?){B}",
        Some(3.0),
    ),
    (
        "cloudflare-origin-ca-key",
        r"\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146}){B}",
        Some(2.0),
    ),
    // PAS's own credentials (not in gitleaks).
    (
        "pas-api-key",
        r"\b(pas_[1-9A-HJ-NP-Za-km-z]{6,}_[A-Za-z0-9_-]{30,})",
        None,
    ),
    ("pas-device-token", r"\b(pdt_[A-Za-z0-9_-]{30,})", None),
];

static COMPILED: LazyLock<Vec<(Rule, Regex)>> = LazyLock::new(|| {
    RULES
        .iter()
        .map(|(id, re, entropy)| {
            let regex = re.replace("{B}", B);
            let compiled = Regex::new(&regex).unwrap_or_else(|e| panic!("rule {id}: {e}"));
            (
                Rule {
                    id,
                    entropy: *entropy,
                },
                compiled,
            )
        })
        .collect()
});

/// Provider prefixes kept in front of the mask, longest first.
const PREFIXES: &[&str] = &[
    "sk-ant-admin01-",
    "sk-ant-api03-",
    "sk-svcacct-",
    "sk-admin-",
    "sk-proj-",
    "github_pat_",
    "xoxe.xoxb-",
    "xoxe.xoxp-",
    "lin_api_",
    "dop_v1_",
    "sk_live_",
    "sk_test_",
    "sk_prod_",
    "rk_live_",
    "rk_test_",
    "rk_prod_",
    "shpat_",
    "glpat-",
    "dp.pt.",
    "PMAK-",
    "xoxb-",
    "xoxp-",
    "xoxe-",
    "xapp-",
    "pplx-",
    "pypi-",
    "v1.0-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "npm_",
    "ntn_",
    "ops_",
    "pas_",
    "pdt_",
    "AIza",
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "A3T",
    "dapi",
    "sk-",
    "hf_",
    "SG.",
];

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    let n = s.chars().count() as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// The text that replaces a secret: its provider prefix (or a private key's header and
/// footer) followed by `***`.
fn mask_for(id: &str, secret: &str) -> String {
    if id == "private-key" {
        return "-----BEGIN PRIVATE KEY-----\n***\n-----END PRIVATE KEY-----".into();
    }
    if id == "slack-webhook-url" {
        // Keep https://hooks.slack.com/services/ (the service and kind), mask the path.
        if let Some(i) = secret.find("hooks.slack.com/") {
            let after = &secret[i + "hooks.slack.com/".len()..];
            let seg = after.split('/').next().unwrap_or("");
            return format!("{}{seg}/***", &secret[..i + "hooks.slack.com/".len()]);
        }
    }
    let lower = secret.to_ascii_lowercase();
    let prefix = PREFIXES
        .iter()
        .find(|p| lower.starts_with(&p.to_ascii_lowercase()))
        .map(|p| &secret[..p.len()])
        .unwrap_or("");
    format!("{prefix}***")
}

/// Replaces every high-confidence credential in `text` with a mask. Returns the new text
/// and what was masked (kind and line, never the value).
pub fn mask(text: &str) -> (String, Vec<Masked>) {
    // (start, end, rule id) of each secret; the secret is capture group 1 when the rule has
    // one (as in gitleaks), otherwise the whole match.
    let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();
    for (rule, re) in COMPILED.iter() {
        for caps in re.captures_iter(text) {
            let m = caps.get(1).or_else(|| caps.get(0)).expect("match");
            if let Some(min) = rule.entropy
                && shannon_entropy(m.as_str()) < min
            {
                continue;
            }
            spans.push((m.start(), m.end(), rule.id));
        }
    }
    if spans.is_empty() {
        return (text.to_owned(), Vec::new());
    }
    // Earliest first; for overlaps keep the longest (a private key block beats a token inside it).
    spans.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut out = String::with_capacity(text.len());
    let mut found = Vec::new();
    let mut pos = 0;
    let mut line = 1;
    for (start, end, id) in spans {
        if start < pos {
            continue;
        }
        out.push_str(&text[pos..start]);
        out.push_str(&mask_for(id, &text[start..end]));
        line += text[pos..start].bytes().filter(|&b| b == b'\n').count();
        found.push(Masked { kind: id, line });
        line += text[start..end].bytes().filter(|&b| b == b'\n').count();
        pos = end;
    }
    out.push_str(&text[pos..]);
    (out, found)
}

#[cfg(test)]
mod tests {
    use super::mask;

    fn one(text: &str) -> (String, &'static str, usize) {
        let (out, found) = mask(text);
        assert_eq!(
            found.len(),
            1,
            "expected one mask in {text:?}, got {found:?}"
        );
        (out, found[0].kind, found[0].line)
    }

    #[test]
    fn masks_provider_keys_keeping_the_prefix() {
        let ghp = "ghp_1a2B3c4D5e6F7g8H9i0JkLmNoPqRsTuVwXyZ";
        let (out, kind, line) = one(&format!("notes\ntoken: {ghp}\n"));
        assert_eq!(
            (out.as_str(), kind, line),
            ("notes\ntoken: ghp_***\n", "github-pat", 2)
        );

        let fill = |n: usize| -> String {
            "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zC2"
                .chars()
                .cycle()
                .take(n)
                .collect()
        };
        let ant = format!("sk-ant-api03-{}AA", fill(93));
        let (out, kind, _) = one(&format!("ANTHROPIC_API_KEY=\"{ant}\"\n"));
        assert_eq!(
            (out.as_str(), kind),
            (
                "ANTHROPIC_API_KEY=\"sk-ant-api03-***\"\n",
                "anthropic-api-key"
            )
        );

        let stripe = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";
        let (out, kind, _) = one(&format!("stripe {stripe} ok"));
        assert_eq!(
            (out.as_str(), kind),
            ("stripe sk_live_*** ok", "stripe-access-token")
        );

        let (out, kind, _) = one("aws AKIAQ7BYXRV3LGT6PNSW done");
        assert_eq!(
            (out.as_str(), kind),
            ("aws AKIA*** done", "aws-access-token")
        );

        let openai = format!("sk-proj-{}T3BlbkFJ{}", fill(74), fill(74));
        let (out, kind, _) = one(&format!("key {openai}\n"));
        assert_eq!(
            (out.as_str(), kind),
            ("key sk-proj-***\n", "openai-api-key")
        );
    }

    #[test]
    fn masks_private_key_blocks() {
        let pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEA1b2c3d4e5f6g7h8i9j0".repeat(3)
        );
        let (out, kind, line) = one(&format!("deploy key:\n{pem}\nafter"));
        assert_eq!(kind, "private-key");
        assert_eq!(line, 2);
        assert_eq!(
            out,
            "deploy key:\n-----BEGIN PRIVATE KEY-----\n***\n-----END PRIVATE KEY-----\nafter"
        );
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for ok in [
            "password: hunter2hunter2",
            "Visa 4111 1111 1111 1111",
            "sk-short and ghp_tooShort",
            "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "No passwords, API keys, card numbers, or one-time codes.",
            "masked already: ghp_*** sk-proj-*** sk_live_***",
            include_str!("../template/README.md"),
        ] {
            let (out, found) = mask(ok);
            assert!(found.is_empty(), "{ok:?} → {found:?}");
            assert_eq!(out, ok);
        }
    }

    #[test]
    fn masking_is_idempotent() {
        let text = "a ghp_1a2B3c4D5e6F7g8H9i0JkLmNoPqRsTuVwXyZ and AKIAQ7BYXRV3LGT6PNSW";
        let (once, f1) = mask(text);
        assert_eq!(f1.len(), 2);
        let (twice, f2) = mask(&once);
        assert_eq!(once, twice);
        assert!(f2.is_empty());
    }
}

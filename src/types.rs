//! Validated newtypes. A `MemPath`, `AgentName`, or `OrgSlug` can only be built by
//! parsing, so every handler that holds one knows it's valid.

use crate::error::ApiError;
use std::fmt;

pub const MAX_DEPTH: usize = 8;
pub const MAX_SEGMENT: usize = 100;
/// Text files (UTF-8, no NUL bytes).
pub const MAX_TEXT_BYTES: usize = 1024 * 1024;
/// Any other file, stored byte for byte and never opened.
pub const MAX_BINARY_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_REPO_BYTES: u64 = 500 * 1024 * 1024;

/// Extensions served and diffed as text. Everything else is treated as binary in `/changes`
/// when GitHub sends no diff. Text files are always served as `text/plain`, never rendered.
const TEXT_EXTENSIONS: &[&str] = &[
    "md", "markdown", "txt", "text", "tex", "bib", "cls", "sty", "csv", "tsv", "json", "jsonl",
    "yaml", "yml", "toml", "ini", "xml", "html", "htm", "org", "rst", "adoc", "log", "ics", "vcf",
    "eml", "srt", "vtt", "sql", "py", "js", "ts", "rs", "go", "sh", "rb", "java", "c", "h", "css",
];

pub fn is_text_path(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| TEXT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    File,
    Dir,
}

/// A path inside the memory tree: lowercase `[a-z0-9._-]` segments (plus the names
/// `README.md` and `AGENTS.md`), no leading dot
/// (so `.pas/` and dotfiles are unreachable), at most 8 levels. Files need an extension
/// (any type is allowed: `.md`, `.tex`, `.pdf`, …).
/// The root directory is the empty path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemPath(String);

impl MemPath {
    pub fn parse(raw: &str, kind: PathKind) -> Result<Self, ApiError> {
        let p = raw.trim_start_matches('/').trim_end_matches('/');
        if p.is_empty() {
            return match kind {
                PathKind::Dir => Ok(MemPath(String::new())),
                PathKind::File => Err(ApiError::BadPath("empty path".into())),
            };
        }
        let parts: Vec<&str> = p.split('/').collect();
        if parts.len() > MAX_DEPTH {
            return Err(ApiError::BadPath(format!(
                "more than {MAX_DEPTH} levels deep"
            )));
        }
        for s in &parts {
            if !segment_ok(s) {
                return Err(ApiError::BadPath(format!(
                    "segment '{s}': use lowercase letters, digits, '.', '_', '-'; no leading dot"
                )));
            }
        }
        if kind == PathKind::File {
            let name = parts.last().copied().unwrap_or("");
            if !name[1..].contains('.') || name.ends_with('.') {
                return Err(ApiError::BadFileType);
            }
        }
        Ok(MemPath(p.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// Parent directory ("" for top-level files).
    pub fn parent(&self) -> MemPath {
        match self.0.rfind('/') {
            Some(i) => MemPath(self.0[..i].to_owned()),
            None => MemPath(String::new()),
        }
    }
}

/// Conventional entry-point names agents look for, allowed despite the lowercase rule.
const UPPERCASE_NAMES: &[&str] = &["README.md", "AGENTS.md", "INDEX.md", "MANIFEST.md"];

fn segment_ok(s: &str) -> bool {
    if UPPERCASE_NAMES.contains(&s) {
        return true;
    }
    !s.is_empty()
        && s.len() <= MAX_SEGMENT
        && s != ".."
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// True for any repo path the relay must never show agents (`.pas/`, dotfiles, anything
/// a valid `MemPath` couldn't name).
pub fn is_hidden(repo_path: &str) -> bool {
    repo_path
        .split('/')
        .any(|s| s.starts_with('.') || !segment_ok(s))
}

impl fmt::Display for MemPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn simple_name(raw: &str, max: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max
        && raw.as_bytes()[0].is_ascii_alphanumeric()
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// An agent's name within its org, e.g. `grok`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentName(String);

impl AgentName {
    pub fn parse(raw: &str) -> Result<Self, ApiError> {
        let s = raw.trim().to_ascii_lowercase();
        if simple_name(&s, 32) {
            Ok(AgentName(s))
        } else {
            Err(ApiError::Unprocessable(
                "agent name: 1-32 lowercase letters, digits, or '-'".into(),
            ))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An org's login namespace, e.g. `prajwal` in `grok@prajwal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgSlug(String);

impl OrgSlug {
    pub fn parse(raw: &str) -> Result<Self, ApiError> {
        let s = raw.trim().to_ascii_lowercase();
        if simple_name(&s, 39) {
            Ok(OrgSlug(s))
        } else {
            Err(ApiError::Unprocessable(
                "org: 1-39 lowercase letters, digits, or '-'".into(),
            ))
        }
    }
    /// Turn a GitHub login into a slug candidate.
    pub fn from_login(login: &str) -> Self {
        let s: String = login
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let s = s.trim_matches('-').to_owned();
        OrgSlug(if s.is_empty() { "user".into() } else { s })
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a request may do with memory files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Read, create, update, delete, move.
    Full,
    /// Device-code tokens: read everything, create new files only.
    Device,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert!(MemPath::parse("people/mom.md", PathKind::File).is_ok());
        assert!(MemPath::parse("/people/mom.md", PathKind::File).is_ok());
        assert!(MemPath::parse("notes.txt", PathKind::File).is_ok());
        assert!(MemPath::parse("README.md", PathKind::File).is_ok());
        assert!(MemPath::parse("people/README.md", PathKind::File).is_ok());
        assert!(MemPath::parse("Readme.md", PathKind::File).is_err());
        assert!(MemPath::parse("people/", PathKind::Dir).is_ok());
        assert!(MemPath::parse("", PathKind::Dir).unwrap().is_root());
        for bad in [
            ".pas/config.md",
            "people/.hidden.md",
            "../etc/passwd.md",
            "People/Mom.md",
            "people/mom",
            "people/mom.",
            "a b.md",
            "a/b/c/d/e/f/g/h/i.md",
            "",
            "people//mom.md",
        ] {
            assert!(
                MemPath::parse(bad, PathKind::File).is_err(),
                "should reject {bad:?}"
            );
        }
        assert!(MemPath::parse("a/b/c/d/e/f/g/h.md", PathKind::File).is_ok());
        for any_type in [
            "career/resume.tex",
            "career/resume.pdf",
            "tracker.csv",
            "a.b.c.json",
            "sources/drive/INDEX.md",
            "sources/drive/MANIFEST.md",
        ] {
            assert!(
                MemPath::parse(any_type, PathKind::File).is_ok(),
                "should accept {any_type}"
            );
        }
    }

    #[test]
    fn text_paths() {
        assert!(is_text_path("resume.tex") && is_text_path("a/b.CSV") && is_text_path("x.md"));
        assert!(
            !is_text_path("resume.pdf") && !is_text_path("photo.jpg") && !is_text_path("noext")
        );
    }

    #[test]
    fn hidden() {
        assert!(is_hidden(".pas/agents.json"));
        assert!(is_hidden("people/.gitkeep"));
        assert!(!is_hidden("people/mom.md"));
    }

    #[test]
    fn names() {
        assert_eq!(AgentName::parse("Grok").unwrap().as_str(), "grok");
        assert!(AgentName::parse("grok bot").is_err());
        assert_eq!(
            OrgSlug::from_login("Prajwal_Shah19").as_str(),
            "prajwal-shah19"
        );
    }

    #[test]
    fn parent() {
        let p = MemPath::parse("people/mom.md", PathKind::File).unwrap();
        assert_eq!(p.parent().as_str(), "people");
        let p = MemPath::parse("readme.md", PathKind::File).unwrap();
        assert!(p.parent().is_root());
    }
}

/// How the owner reaches an agent by text, if it has a number they can save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Sms,
    WhatsApp,
}

/// A kind of personal agent, and how PAS hands it the onboarding message.
#[derive(Debug)]
pub struct Provider {
    pub id: &'static str,
    pub label: &'static str,
    /// Opened in a new tab after copying the message, when there's no number to text.
    pub web: Option<&'static str>,
    /// Each user's agent has its own number on this channel, which the owner can save.
    pub texts: Option<Channel>,
}

/// Agent types PAS offers. Each one must have (1) a vault that signs in to websites without the
/// model seeing the password, since agents log in to PAS from their vault, and (2) its own cloud
/// browser, since the onboarding flow is browser-based. "Other" covers anything else.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "muse",
        label: "Muse",
        web: Some("https://muse.ai/"),
        texts: Some(Channel::WhatsApp),
    },
    Provider {
        id: "grok",
        label: "Grok Bot",
        web: None,
        texts: None,
    },
    Provider {
        id: "instinct",
        label: "Instinct",
        web: None,
        texts: Some(Channel::Sms),
    },
    Provider {
        id: "hark",
        label: "Hark",
        web: Some("https://hark.com/"),
        texts: Some(Channel::Sms),
    },
    Provider {
        id: "dots",
        label: "Dots",
        web: Some("https://chatgpt.com/dots"),
        texts: Some(Channel::Sms),
    },
    Provider {
        id: "other",
        label: "Other",
        web: None,
        texts: None,
    },
];

/// The provider with this id; unknown ids are treated as "other".
pub fn provider(id: &str) -> &'static Provider {
    PROVIDERS
        .iter()
        .find(|p| p.id == id)
        .unwrap_or(&PROVIDERS[PROVIDERS.len() - 1])
}

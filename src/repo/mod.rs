//! Where memory files live. The relay only talks to a `RepoBackend`; GitHub is the
//! production backend, and an in-memory backend serves development and tests.

pub mod github;
pub mod memory;

use async_trait::async_trait;

/// Which repo an org's memory is in.
#[derive(Clone)]
pub struct RepoRef {
    pub installation_id: i64,
    pub repo_id: i64,
    pub full_name: String,
    /// Decrypted GitHub OAuth user token when connected via 1-click OAuth App (`scope=repo`).
    /// `None` uses the GitHub App installation token instead.
    pub oauth_token: Option<String>,
}

impl std::fmt::Debug for RepoRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoRef")
            .field("installation_id", &self.installation_id)
            .field("repo_id", &self.repo_id)
            .field("full_name", &self.full_name)
            .field(
                "oauth_token",
                &self.oauth_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// A file's bytes, stored and returned untouched. PAS never opens, parses, renders, or
/// executes them; `text()` only checks whether they're plain UTF-8 text.
#[derive(Debug, Clone)]
pub struct FileBlob {
    pub sha: String,
    pub bytes: Vec<u8>,
}

impl FileBlob {
    /// The content as text, if it is valid UTF-8 without NUL bytes.
    pub fn text(&self) -> Option<&str> {
        as_text(&self.bytes)
    }
}

/// PDF structure (including offsets) must stay byte-exact even in all-ASCII files.
/// Otherwise treat NUL-free UTF-8 as text.
pub fn as_text(bytes: &[u8]) -> Option<&str> {
    if bytes.starts_with(b"%PDF-") || bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

/// Git's blob id (`sha1("blob <len>\0" + bytes)`), used as a file's ETag by every backend.
pub fn git_blob_sha(bytes: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(format!("blob {}\0", bytes.len()).as_bytes());
    h.update(bytes);
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
}

#[derive(Debug, Clone)]
pub struct Entry {
    /// Full path from the repo root.
    pub path: String,
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub sha: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}

impl ChangeStatus {
    pub fn letter(self) -> char {
        match self {
            ChangeStatus::Added => 'A',
            ChangeStatus::Modified => 'M',
            ChangeStatus::Deleted => 'D',
            ChangeStatus::Renamed => 'R',
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChangedFile {
    pub status: ChangeStatus,
    pub path: String,
    pub from: Option<String>,
    pub sha: Option<String>,
    /// Unified diff hunks, when available.
    pub patch: Option<String>,
    /// A binary file: no diff, only the status.
    pub binary: bool,
}

#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub sha: String,
    pub author: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct CommitDetail {
    pub sha: String,
    pub parent: Option<String>,
    pub is_merge: bool,
    pub author: String,
    pub message: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone)]
pub enum Compare {
    /// `base` is an ancestor of `head` (or equal to it).
    Ahead {
        files: Vec<ChangedFile>,
        commits: Vec<CommitInfo>,
    },
    /// `base` isn't in `head`'s history.
    NotAncestor,
}

/// One file change in a commit. `content: None` deletes the file.
#[derive(Debug, Clone)]
pub struct Change {
    pub path: String,
    pub content: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Author {
    pub name: String,
    pub email: String,
}

#[derive(Debug, Clone)]
pub enum CommitOutcome {
    Committed(String),
    /// `main` moved since `expected_head`: another write landed first.
    NotFastForward,
}

#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    #[error("GitHub rate limit; retry after {0}s")]
    RateLimited(u64),
    #[error("repo not found or access removed")]
    NoAccess,
    #[error("backend: {0}")]
    Other(String),
}

impl From<RepoError> for crate::error::ApiError {
    fn from(e: RepoError) -> Self {
        use crate::error::ApiError;
        match e {
            RepoError::RateLimited(s) => ApiError::RateLimited { retry_after: s },
            RepoError::NoAccess => ApiError::SetupIncomplete,
            RepoError::Other(m) => {
                tracing::warn!(error = %m, "backend error");
                ApiError::Busy { retry_after: 5 }
            }
        }
    }
}

pub type RepoResult<T> = Result<T, RepoError>;

#[async_trait]
pub trait RepoBackend: Send + Sync {
    /// Current head of `main`. `fresh` skips any cached value (used on the write path).
    async fn head(&self, r: &RepoRef, fresh: bool) -> RepoResult<String>;
    async fn read_file(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<FileBlob>>;
    /// `None` if `path` isn't a directory. `path` "" is the root.
    async fn list_dir(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<Vec<Entry>>>;
    /// Every file in the tree at `sha`.
    async fn list_all(&self, r: &RepoRef, sha: &str) -> RepoResult<Vec<Entry>>;
    async fn compare(&self, r: &RepoRef, base: &str, head: &str) -> RepoResult<Compare>;
    /// Walk backwards from `head` along first-parent history, returning at most `limit` commits
    /// (newest first) and whether earlier history was truncated.
    async fn history(
        &self,
        r: &RepoRef,
        head: &str,
        limit: usize,
    ) -> RepoResult<(Vec<CommitDetail>, bool)>;
    async fn commit(
        &self,
        r: &RepoRef,
        expected_head: &str,
        changes: &[Change],
        author: &Author,
        message: &str,
    ) -> RepoResult<CommitOutcome>;
    /// Stage bytes as a git blob in the repo without touching `main`. Returns the blob SHA.
    async fn stage_blob(&self, r: &RepoRef, bytes: &[u8]) -> RepoResult<String>;
    /// Read a previously staged blob by its git blob SHA.
    async fn read_blob(&self, r: &RepoRef, blob_sha: &str) -> RepoResult<Option<Vec<u8>>>;
    /// If the repo has no commits yet, creates `main` with `first` and returns `true`.
    /// Returns `false` when `main` already exists. Backends without empty repos keep the default.
    async fn initialize(
        &self,
        _r: &RepoRef,
        _first: &Change,
        _author: &Author,
        _message: &str,
    ) -> RepoResult<bool> {
        Ok(false)
    }
    /// Forget cached state for a repo (on a `push` webhook).
    fn invalidate(&self, _repo_id: i64) {}
    /// Unix time of the last successful backend call, for `/healthz`.
    fn last_ok(&self) -> i64 {
        0
    }
}

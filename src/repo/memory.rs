//! In-memory backend: linear commit history per repo, with the same compare-and-swap
//! semantics as GitHub's `PATCH refs` with `force: false`. For development and tests.

use super::*;
use crate::runtime::{Clock, SystemClock};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Clone)]
struct Commit {
    sha: String,
    tree: BTreeMap<String, Vec<u8>>,
    author: String,
    message: String,
    timestamp: i64,
}

#[derive(Default)]
struct MemRepo {
    commits: Vec<Commit>,
    blobs: HashMap<String, Vec<u8>>,
}

pub struct MemoryBackend {
    repos: Mutex<HashMap<i64, MemRepo>>,
    clock: Arc<dyn Clock>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn commit_sha(parent: &str, tree: &BTreeMap<String, Vec<u8>>, message: &str) -> String {
    let mut s = format!("{parent}\n{message}\n");
    for (p, c) in tree {
        s.push_str(p);
        s.push('\0');
        s.push_str(&git_blob_sha(c));
        s.push('\n');
    }
    s.push_str(&crate::crypto::random_token(8));
    hex::encode(crate::crypto::sha256(s.as_bytes()))[..40].to_owned()
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::new_with_clock(Arc::new(SystemClock))
    }

    pub fn new_with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            repos: Mutex::new(HashMap::new()),
            clock,
        }
    }

    fn lock_repos(&self) -> MutexGuard<'_, HashMap<i64, MemRepo>> {
        self.repos
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Create a repo with an initial commit of `files`.
    pub fn seed(&self, repo_id: i64, files: &[(&str, &str)]) {
        let tree: BTreeMap<String, Vec<u8>> = files
            .iter()
            .map(|(p, c)| (p.to_string(), c.as_bytes().to_vec()))
            .collect();
        let sha = commit_sha("", &tree, "initial");
        self.lock_repos().insert(
            repo_id,
            MemRepo {
                commits: vec![Commit {
                    sha,
                    tree,
                    author: "pas".into(),
                    message: "initial".into(),
                    timestamp: self.clock.now(),
                }],
                blobs: HashMap::new(),
            },
        );
    }

    pub fn commit_count(&self, repo_id: i64) -> usize {
        self.lock_repos()
            .get(&repo_id)
            .map(|r| r.commits.len())
            .unwrap_or(0)
    }

    /// Test helper: remove a staged blob to simulate GC / expiration.
    pub fn drop_staged_blob(&self, repo_id: i64, blob_sha: &str) {
        if let Some(r) = self.lock_repos().get_mut(&repo_id) {
            r.blobs.remove(blob_sha);
        }
    }

    /// Test helper: drop all staged blobs in `repo_id`.
    pub fn drop_all_staged_blobs(&self, repo_id: i64) {
        if let Some(r) = self.lock_repos().get_mut(&repo_id) {
            r.blobs.clear();
        }
    }

    /// Test helper: adjust a commit's recorded timestamp.
    pub fn set_commit_timestamp(&self, repo_id: i64, sha: &str, ts: i64) {
        if let Some(r) = self.lock_repos().get_mut(&repo_id)
            && let Some(c) = r.commits.iter_mut().find(|c| c.sha == sha)
        {
            c.timestamp = ts;
        }
    }

    fn with_mem<T>(
        &self,
        r: &RepoRef,
        f: impl FnOnce(&mut MemRepo) -> RepoResult<T>,
    ) -> RepoResult<T> {
        let mut repos = self.lock_repos();
        let repo = repos.get_mut(&r.repo_id).ok_or(RepoError::NoAccess)?;
        f(repo)
    }

    fn with_repo<T>(
        &self,
        r: &RepoRef,
        f: impl FnOnce(&mut Vec<Commit>) -> RepoResult<T>,
    ) -> RepoResult<T> {
        self.with_mem(r, |m| f(&mut m.commits))
    }
}

fn find<'a>(commits: &'a [Commit], sha: &str) -> RepoResult<&'a Commit> {
    commits
        .iter()
        .find(|c| c.sha == sha)
        .ok_or_else(|| RepoError::Other(format!("unknown commit {sha}")))
}

/// A changed file, with a diff only when both sides are text.
fn changed(
    status: ChangeStatus,
    path: &str,
    old: Option<&[u8]>,
    new: Option<&[u8]>,
) -> ChangedFile {
    let old_t = old.map(as_text).unwrap_or(Some(""));
    let new_t = new.map(as_text).unwrap_or(Some(""));
    let (patch, binary) = match (old_t, new_t) {
        (Some(o), Some(n)) => (Some(unified(o, n)), false),
        _ => (None, true),
    };
    ChangedFile {
        status,
        path: path.to_owned(),
        from: None,
        sha: new.map(git_blob_sha),
        patch,
        binary,
    }
}

#[async_trait]
impl RepoBackend for MemoryBackend {
    async fn head(&self, r: &RepoRef, _fresh: bool) -> RepoResult<String> {
        self.with_repo(r, |c| {
            c.last()
                .map(|x| x.sha.clone())
                .ok_or_else(|| RepoError::Other("empty repo".into()))
        })
    }

    async fn read_file(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<FileBlob>> {
        self.with_repo(r, |c| {
            Ok(find(c, sha)?.tree.get(path).map(|bytes| FileBlob {
                sha: git_blob_sha(bytes),
                bytes: bytes.clone(),
            }))
        })
    }

    async fn list_dir(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<Vec<Entry>>> {
        self.with_repo(r, |c| {
            let tree = &find(c, sha)?.tree;
            let prefix = if path.is_empty() {
                String::new()
            } else {
                format!("{path}/")
            };
            let mut out: BTreeMap<String, Entry> = BTreeMap::new();
            for (p, content) in tree.range(prefix.clone()..) {
                let Some(rest) = p.strip_prefix(&prefix) else {
                    break;
                };
                let (name, kind) = match rest.split_once('/') {
                    Some((dir, _)) => (dir.to_owned(), EntryKind::Dir),
                    None => (rest.to_owned(), EntryKind::File),
                };
                let full = format!("{prefix}{name}");
                let is_file = kind == EntryKind::File;
                out.entry(name.clone()).or_insert(Entry {
                    path: full,
                    name,
                    size: if is_file { content.len() as u64 } else { 0 },
                    sha: if is_file {
                        git_blob_sha(content)
                    } else {
                        String::new()
                    },
                    kind,
                });
            }
            if out.is_empty() && !path.is_empty() {
                return Ok(None);
            }
            Ok(Some(out.into_values().collect()))
        })
    }

    async fn list_all(&self, r: &RepoRef, sha: &str) -> RepoResult<Vec<Entry>> {
        self.with_repo(r, |c| {
            Ok(find(c, sha)?
                .tree
                .iter()
                .map(|(p, content)| Entry {
                    path: p.clone(),
                    name: p.rsplit('/').next().unwrap_or(p).to_owned(),
                    kind: EntryKind::File,
                    size: content.len() as u64,
                    sha: git_blob_sha(content),
                })
                .collect())
        })
    }

    async fn compare(&self, r: &RepoRef, base: &str, head: &str) -> RepoResult<Compare> {
        self.with_repo(r, |c| {
            let Some(bi) = c.iter().position(|x| x.sha == base) else {
                return Ok(Compare::NotAncestor);
            };
            let hi = c
                .iter()
                .position(|x| x.sha == head)
                .ok_or_else(|| RepoError::Other("unknown head".into()))?;
            if bi > hi {
                return Ok(Compare::NotAncestor);
            }
            let (a, b) = (&c[bi].tree, &c[hi].tree);
            let mut files = Vec::new();
            for (p, new) in b {
                match a.get(p) {
                    None => files.push(changed(ChangeStatus::Added, p, None, Some(new))),
                    Some(old) if old != new => {
                        files.push(changed(ChangeStatus::Modified, p, Some(old), Some(new)))
                    }
                    _ => {}
                }
            }
            for (p, old) in a {
                if !b.contains_key(p) {
                    files.push(changed(ChangeStatus::Deleted, p, Some(old), None));
                }
            }
            let commits = c[bi + 1..=hi]
                .iter()
                .map(|x| CommitInfo {
                    sha: x.sha.clone(),
                    author: x.author.clone(),
                    message: x.message.clone(),
                })
                .collect();
            Ok(Compare::Ahead { files, commits })
        })
    }

    async fn history(
        &self,
        r: &RepoRef,
        head: &str,
        limit: usize,
    ) -> RepoResult<(Vec<CommitDetail>, bool)> {
        self.with_repo(r, |c| {
            let hi = c
                .iter()
                .position(|x| x.sha == head)
                .ok_or_else(|| RepoError::Other(format!("unknown head {head}")))?;
            let mut out = Vec::new();
            let mut idx = hi;
            loop {
                if out.len() >= limit {
                    return Ok((out, true));
                }
                let x = &c[idx];
                let parent = if idx > 0 {
                    Some(c[idx - 1].sha.clone())
                } else {
                    None
                };
                out.push(CommitDetail {
                    sha: x.sha.clone(),
                    parent,
                    is_merge: false,
                    author: x.author.clone(),
                    message: x.message.clone(),
                    timestamp: x.timestamp,
                });
                if idx == 0 {
                    break;
                }
                idx -= 1;
            }
            Ok((out, false))
        })
    }

    async fn commit(
        &self,
        r: &RepoRef,
        expected_head: &str,
        changes: &[Change],
        author: &Author,
        message: &str,
    ) -> RepoResult<CommitOutcome> {
        let now = self.clock.now();
        self.with_repo(r, |c| {
            let head = c
                .last()
                .ok_or_else(|| RepoError::Other("empty repo".into()))?;
            if head.sha != expected_head {
                return Ok(CommitOutcome::NotFastForward);
            }
            let mut tree = head.tree.clone();
            for ch in changes {
                match &ch.content {
                    Some(content) => {
                        tree.insert(ch.path.clone(), content.clone());
                    }
                    None => {
                        tree.remove(&ch.path);
                    }
                }
            }
            let sha = commit_sha(&head.sha, &tree, message);
            c.push(Commit {
                sha: sha.clone(),
                tree,
                author: author.name.clone(),
                message: message.to_owned(),
                timestamp: now,
            });
            Ok(CommitOutcome::Committed(sha))
        })
    }

    async fn stage_blob(&self, r: &RepoRef, bytes: &[u8]) -> RepoResult<String> {
        let sha = git_blob_sha(bytes);
        self.with_mem(r, |m| {
            m.blobs.insert(sha.clone(), bytes.to_vec());
            Ok(sha)
        })
    }

    async fn read_blob(&self, r: &RepoRef, blob_sha: &str) -> RepoResult<Option<Vec<u8>>> {
        self.with_mem(r, |m| Ok(m.blobs.get(blob_sha).cloned()))
    }

    fn last_ok(&self) -> i64 {
        self.clock.now()
    }
}

/// Unified diff hunks (no file header), like GitHub's `patch` field.
pub fn unified(old: &str, new: &str) -> String {
    similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .to_string()
}

//! In-memory backend: linear commit history per repo, with the same compare-and-swap
//! semantics as GitHub's `PATCH refs` with `force: false`. For development and tests.

use super::*;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

#[derive(Clone)]
struct Commit {
    sha: String,
    tree: BTreeMap<String, String>,
    author: String,
    message: String,
}

#[derive(Default)]
pub struct MemoryBackend {
    repos: Mutex<HashMap<i64, Vec<Commit>>>,
}

fn blob_sha(content: &str) -> String {
    hex::encode(crate::crypto::sha256(
        format!("blob {}\0{content}", content.len()).as_bytes(),
    ))[..40]
        .to_owned()
}

fn commit_sha(parent: &str, tree: &BTreeMap<String, String>, message: &str) -> String {
    let mut s = format!("{parent}\n{message}\n");
    for (p, c) in tree {
        s.push_str(p);
        s.push('\0');
        s.push_str(&blob_sha(c));
        s.push('\n');
    }
    s.push_str(&crate::crypto::random_token(8));
    hex::encode(crate::crypto::sha256(s.as_bytes()))[..40].to_owned()
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a repo with an initial commit of `files`.
    pub fn seed(&self, repo_id: i64, files: &[(&str, &str)]) {
        let tree: BTreeMap<String, String> = files
            .iter()
            .map(|(p, c)| (p.to_string(), c.to_string()))
            .collect();
        let sha = commit_sha("", &tree, "initial");
        self.repos.lock().unwrap().insert(
            repo_id,
            vec![Commit {
                sha,
                tree,
                author: "pas".into(),
                message: "initial".into(),
            }],
        );
    }

    pub fn commit_count(&self, repo_id: i64) -> usize {
        self.repos
            .lock()
            .unwrap()
            .get(&repo_id)
            .map(|v| v.len())
            .unwrap_or(0)
    }

    fn with_repo<T>(
        &self,
        r: &RepoRef,
        f: impl FnOnce(&mut Vec<Commit>) -> RepoResult<T>,
    ) -> RepoResult<T> {
        let mut repos = self.repos.lock().unwrap();
        let commits = repos.get_mut(&r.repo_id).ok_or(RepoError::NoAccess)?;
        f(commits)
    }
}

fn find<'a>(commits: &'a [Commit], sha: &str) -> RepoResult<&'a Commit> {
    commits
        .iter()
        .find(|c| c.sha == sha)
        .ok_or_else(|| RepoError::Other(format!("unknown commit {sha}")))
}

#[async_trait]
impl RepoBackend for MemoryBackend {
    async fn head(&self, r: &RepoRef, _fresh: bool) -> RepoResult<String> {
        self.with_repo(r, |c| Ok(c.last().expect("seeded").sha.clone()))
    }

    async fn read_file(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<FileBlob>> {
        self.with_repo(r, |c| {
            Ok(find(c, sha)?.tree.get(path).map(|content| FileBlob {
                sha: blob_sha(content),
                content: content.clone(),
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
                out.entry(name.clone()).or_insert(Entry {
                    path: full,
                    name,
                    size: if kind == EntryKind::File {
                        content.len() as u64
                    } else {
                        0
                    },
                    sha: if kind == EntryKind::File {
                        blob_sha(content)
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
                    sha: blob_sha(content),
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
                    None => files.push(ChangedFile {
                        status: ChangeStatus::Added,
                        path: p.clone(),
                        from: None,
                        sha: Some(blob_sha(new)),
                        patch: Some(unified("", new)),
                    }),
                    Some(old) if old != new => files.push(ChangedFile {
                        status: ChangeStatus::Modified,
                        path: p.clone(),
                        from: None,
                        sha: Some(blob_sha(new)),
                        patch: Some(unified(old, new)),
                    }),
                    _ => {}
                }
            }
            for (p, old) in a {
                if !b.contains_key(p) {
                    files.push(ChangedFile {
                        status: ChangeStatus::Deleted,
                        path: p.clone(),
                        from: None,
                        sha: None,
                        patch: Some(unified(old, "")),
                    });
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

    async fn commit(
        &self,
        r: &RepoRef,
        expected_head: &str,
        changes: &[Change],
        author: &Author,
        message: &str,
    ) -> RepoResult<CommitOutcome> {
        self.with_repo(r, |c| {
            let head = c.last().expect("seeded");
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
            });
            Ok(CommitOutcome::Committed(sha))
        })
    }

    fn blob_sha(&self, content: &str) -> String {
        blob_sha(content)
    }

    fn last_ok(&self) -> i64 {
        crate::now()
    }
}

/// Unified diff hunks (no file header), like GitHub's `patch` field.
pub fn unified(old: &str, new: &str) -> String {
    similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .to_string()
}

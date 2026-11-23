//! `GET /changes?since=<cursor>`: what changed between two points in history.

use crate::auth::Principal;
use crate::error::{ApiError, ApiResult};
use crate::repo::{ChangeStatus, ChangedFile, CommitInfo, Compare};
use crate::state::{Shared, cache_put};
use crate::types::is_hidden;
use crate::web::{Fmt, negotiate, text, with_cursor};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
pub struct ChangesQuery {
    pub since: Option<String>,
    /// `status` (default), `diff`, or `json` (status as JSON).
    pub format: Option<String>,
}

pub async fn changes(
    State(st): State<Shared>,
    p: Principal,
    headers: HeaderMap,
    Query(q): Query<ChangesQuery>,
) -> ApiResult<Response> {
    let repo = p.repo()?;
    let head = st.backend.head(&repo, false).await?;
    let diff = q.format.as_deref() == Some("diff");
    let json = negotiate(&headers, q.format.as_deref()) == Fmt::Json;
    let since = q.since.filter(|s| !s.is_empty());
    if let Some(s) = &since
        && (!s.chars().all(|c| c.is_ascii_hexdigit()) || s.len() > 64)
    {
        return Err(ApiError::CursorInvalid);
    }

    let key = format!(
        "{}:{}:{head}:{}:{}",
        repo.repo_id,
        since.as_deref().unwrap_or("-"),
        diff,
        json
    );
    let cached = st.changes_cache.lock().unwrap().get(&key).cloned();
    let (body, content_type) = match cached {
        Some(v) => v,
        None => {
            let (files, commits) = match &since {
                None => {
                    let all = st.backend.list_all(&repo, &head).await?;
                    let files = all
                        .into_iter()
                        .map(|e| ChangedFile {
                            status: ChangeStatus::Added,
                            binary: !crate::types::is_text_path(&e.path),
                            path: e.path,
                            from: None,
                            sha: Some(e.sha),
                            patch: None,
                        })
                        .collect();
                    (files, Vec::new())
                }
                Some(s) if s == &head => (Vec::new(), Vec::new()),
                Some(s) => match st.backend.compare(&repo, s, &head).await? {
                    Compare::Ahead { files, commits } => (files, commits),
                    Compare::NotAncestor => return Err(ApiError::CursorInvalid),
                },
            };
            let files: Vec<ChangedFile> = files
                .into_iter()
                .filter(|f| !is_hidden(&f.path) && !f.from.as_deref().is_some_and(is_hidden))
                .collect();
            let v = render(&files, &commits, &head, diff, json, since.is_none());
            cache_put(&st.changes_cache, key, v.clone());
            v
        }
    };
    st.store
        .audit(
            &p.org.id,
            &p.actor(),
            "changes",
            since.as_deref(),
            200,
            Some(&head),
        )
        .await;
    let ct: &'static str = if content_type == "json" {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    Ok(with_cursor(text(body, ct), &head))
}

fn render(
    files: &[ChangedFile],
    commits: &[CommitInfo],
    head: &str,
    diff: bool,
    json: bool,
    first_sync: bool,
) -> (String, String) {
    if json {
        let v = json!({
            "changes": files.iter().map(|f| json!({
                "status": f.status.letter().to_string(),
                "path": f.path,
                "from": f.from,
                "sha": f.sha,
                "patch": if diff { f.patch.clone() } else { None },
                "binary": f.binary,
            })).collect::<Vec<_>>(),
            "commits": commits.iter().map(|c| json!({ "sha": c.sha, "author": c.author, "message": c.message.lines().next().unwrap_or("") })).collect::<Vec<_>>(),
            "first_sync": first_sync,
            "cursor": head,
        });
        return (v.to_string(), "json".into());
    }
    let mut out = String::new();
    for f in files {
        // Binaries never get a diff: just their status, marked as binary.
        let tag = if f.binary { " (binary)" } else { "" };
        if f.binary {
            match (&f.status, &f.from) {
                (ChangeStatus::Renamed, Some(from)) => {
                    out.push_str(&format!("R {from} -> {}{tag}\n", f.path))
                }
                _ => out.push_str(&format!("{} {}{tag}\n", f.status.letter(), f.path)),
            }
            continue;
        }
        if diff && !first_sync {
            match &f.patch {
                Some(p) => {
                    let from = f.from.as_deref().unwrap_or(&f.path);
                    out.push_str(&format!(
                        "diff --git a/{from} b/{}\n--- a/{from}\n+++ b/{}\n{p}",
                        f.path, f.path
                    ));
                    if !p.ends_with('\n') {
                        out.push('\n');
                    }
                }
                None => out.push_str(&format!(
                    "{} {} (diff omitted)\n",
                    f.status.letter(),
                    f.path
                )),
            }
        } else {
            match (&f.status, &f.from) {
                (ChangeStatus::Renamed, Some(from)) => {
                    out.push_str(&format!("R {from} -> {}\n", f.path))
                }
                _ => out.push_str(&format!("{} {}\n", f.status.letter(), f.path)),
            }
        }
    }
    out.push_str(&format!("cursor: {head}\n"));
    (out, "text".into())
}

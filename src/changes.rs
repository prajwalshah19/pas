//! `GET /changes?since=<cursor>`: what changed between two points in history.

use crate::auth::{Principal, Who};
use crate::error::{ApiError, ApiResult};
use crate::repo::{ChangeStatus, ChangedFile, CommitInfo, Compare, RepoRef};
use crate::state::Shared;
use crate::store::Review;
use crate::types::is_hidden;
use crate::web::{Fmt, negotiate, text, with_cursor};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue};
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
    let as_json = negotiate(&headers, q.format.as_deref()) == Fmt::Json;
    let since = q.since.filter(|s| !s.is_empty());
    validate_cursor(since.as_deref())?;

    let (mut body, content_type) =
        load_or_render(&st, &repo, since.as_deref(), &head, diff, as_json).await?;
    assert!(
        !body.contains("pending_reviews"),
        "shared changes_cache must never store per-agent pending_reviews"
    );

    let pending_count = attach_pending_reviews(&st, &p, &head, &content_type, &mut body).await?;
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
    let mut resp = with_cursor(text(body, ct), &head);
    if pending_count > 0
        && let Ok(v) = HeaderValue::from_str(&pending_count.to_string())
    {
        resp.headers_mut().insert("x-pending-reviews", v);
    }
    Ok(resp)
}

fn validate_cursor(since: Option<&str>) -> ApiResult<()> {
    if let Some(s) = since
        && (!s.chars().all(|c| c.is_ascii_hexdigit()) || s.len() > 64)
    {
        return Err(ApiError::CursorInvalid);
    }
    Ok(())
}

async fn load_or_render(
    st: &Shared,
    repo: &RepoRef,
    since: Option<&str>,
    head: &str,
    diff: bool,
    as_json: bool,
) -> ApiResult<(String, String)> {
    let key = format!(
        "{}:{}:{head}:{diff}:{as_json}",
        repo.repo_id,
        since.unwrap_or("-")
    );
    if let Some(v) = st.changes_cache.get(&key) {
        return Ok(v);
    }
    let (files, commits) = fetch_delta(st, repo, since, head).await?;
    let visible: Vec<ChangedFile> = files
        .into_iter()
        .filter(|f| !is_hidden(&f.path) && !f.from.as_deref().is_some_and(is_hidden))
        .collect();
    let rendered = render(&visible, &commits, head, diff, as_json, since.is_none());
    let byte_cost = rendered.0.len().saturating_add(rendered.1.len());
    st.changes_cache.insert(key, rendered.clone(), byte_cost);
    Ok(rendered)
}

async fn fetch_delta(
    st: &Shared,
    repo: &RepoRef,
    since: Option<&str>,
    head: &str,
) -> ApiResult<(Vec<ChangedFile>, Vec<CommitInfo>)> {
    match since {
        None => {
            let all = st.backend.list_all(repo, head).await?;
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
            Ok((files, Vec::new()))
        }
        Some(s) if s == head => Ok((Vec::new(), Vec::new())),
        Some(s) => match st.backend.compare(repo, s, head).await? {
            Compare::Ahead { files, commits } => Ok((files, commits)),
            Compare::NotAncestor => Err(ApiError::CursorInvalid),
        },
    }
}

/// Piggyback per-agent peer reviews outside the shared cache so scheduled GET /changes
/// reliably signals peers without leaking an agent's own pending writes back to itself.
async fn attach_pending_reviews(
    st: &Shared,
    p: &Principal,
    head: &str,
    content_type: &str,
    body: &mut String,
) -> ApiResult<usize> {
    let Who::Agent { id: caller_id, .. } = &p.who else {
        return Ok(0);
    };
    let pending = st
        .store
        .pending_reviews_for_peer(&p.org.id, caller_id)
        .await?;
    assert!(
        pending.iter().all(|r| r.agent_id != *caller_id),
        "peer pending reviews must never include the caller's own write"
    );
    inject_pending_into_body(&pending, head, content_type, body);
    Ok(pending.len())
}

fn inject_pending_into_body(pending: &[Review], head: &str, content_type: &str, body: &mut String) {
    if content_type == "json" {
        if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(body) {
            v["pending_reviews"] = json!(
                pending
                    .iter()
                    .map(|r| json!({
                        "id": r.id,
                        "agent": r.agent_name,
                        "summary": r.summary,
                        "reasons": r.reason_list(),
                        "proposer_reason": r.proposer_reason,
                        "required_approvals": r.required_approvals,
                        "require_cross_provider": r.require_cross_provider != 0,
                        "peer_url": format!("/reviews/{}/peer", r.id),
                        "vote_url": format!("/reviews/{}/vote", r.id),
                    }))
                    .collect::<Vec<_>>()
            );
            *body = v.to_string();
        }
        return;
    }
    if pending.is_empty() {
        return;
    }
    let cursor_line = format!("cursor: {head}\n");
    let notice = format!(
        "pending_reviews: {} (review and vote at GET /reviews/pending)\n",
        pending.len()
    );
    if let Some(prefix) = body.strip_suffix(&cursor_line) {
        *body = format!("{prefix}{notice}{cursor_line}");
    } else {
        body.push_str(&notice);
    }
}

fn render(
    files: &[ChangedFile],
    commits: &[CommitInfo],
    head: &str,
    diff: bool,
    as_json: bool,
    first_sync: bool,
) -> (String, String) {
    if as_json {
        return (
            render_json(files, commits, head, diff, first_sync),
            "json".into(),
        );
    }
    let mut out = String::new();
    for f in files {
        render_file_line(&mut out, f, diff && !first_sync);
    }
    out.push_str(&format!("cursor: {head}\n"));
    (out, "text".into())
}

fn render_json(
    files: &[ChangedFile],
    commits: &[CommitInfo],
    head: &str,
    diff: bool,
    first_sync: bool,
) -> String {
    json!({
        "changes": files.iter().map(|f| json!({
            "status": f.status.letter().to_string(),
            "path": f.path,
            "from": f.from,
            "sha": f.sha,
            "patch": if diff { f.patch.clone() } else { None },
            "binary": f.binary,
        })).collect::<Vec<_>>(),
        "commits": commits.iter().map(|c| json!({
            "sha": c.sha,
            "author": c.author,
            "message": c.message.lines().next().unwrap_or("")
        })).collect::<Vec<_>>(),
        "first_sync": first_sync,
        "cursor": head,
    })
    .to_string()
}

fn render_file_line(out: &mut String, f: &ChangedFile, show_diff: bool) {
    if f.binary {
        match (&f.status, &f.from) {
            (ChangeStatus::Renamed, Some(from)) => {
                out.push_str(&format!("R {from} -> {} (binary)\n", f.path))
            }
            _ => out.push_str(&format!("{} {} (binary)\n", f.status.letter(), f.path)),
        }
        return;
    }
    if show_diff {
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
        return;
    }
    match (&f.status, &f.from) {
        (ChangeStatus::Renamed, Some(from)) => out.push_str(&format!("R {from} -> {}\n", f.path)),
        _ => out.push_str(&format!("{} {}\n", f.status.letter(), f.path)),
    }
}

//! The filesystem API: `ls`, `cat`, write, `rm`, `mv` over HTTP, plus the browser edit form.

use crate::auth::{Principal, Who};
use crate::error::{ApiError, ApiResult};
use crate::repo::{Change, CommitOutcome, Entry, EntryKind, RepoRef};
use crate::state::{Shared, cache_put};
use crate::types::{MAX_FILE_BYTES, MAX_REPO_BYTES, MemPath, PathKind, Scope, is_hidden};
use crate::views;
use crate::web::{Fmt, header_str, if_match, negotiate, see_other, text, with_cursor};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Deserialize, Default)]
pub struct FsQuery {
    pub format: Option<String>,
    pub mv: Option<String>,
}

/// The raw path after `/fs/` or `/edit/`, percent-decoded.
fn raw_path(uri: &Uri, prefix: &str) -> ApiResult<(String, bool)> {
    let p = uri.path().strip_prefix(prefix).unwrap_or("");
    let decoded = urlencoding::decode(p)
        .map_err(|_| ApiError::BadPath("bad encoding".into()))?
        .into_owned();
    let is_dir = decoded.is_empty() || decoded.ends_with('/');
    Ok((decoded, is_dir))
}

fn visible(entries: Vec<Entry>) -> Vec<Entry> {
    entries
        .into_iter()
        .filter(|e| !is_hidden(&e.path))
        .collect()
}

// ---- reads ----

pub async fn get(
    State(st): State<Shared>,
    p: Principal,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<FsQuery>,
) -> ApiResult<Response> {
    let repo = p.repo()?;
    let (raw, is_dir) = raw_path(&uri, "/fs/")?;
    let fmt = negotiate(&headers, q.format.as_deref());
    let head = st.backend.head(&repo, false).await?;

    // A path without an extension (e.g. /fs/people) is a directory too.
    let file_path = if is_dir {
        None
    } else {
        MemPath::parse(&raw, PathKind::File).ok()
    };
    match file_path {
        Some(path) => {
            let Some(blob) = st.backend.read_file(&repo, &head, path.as_str()).await? else {
                st.store
                    .audit(
                        &p.org.id,
                        &p.actor(),
                        "read",
                        Some(path.as_str()),
                        404,
                        Some(&head),
                    )
                    .await;
                return Err(ApiError::NotFound);
            };
            st.store
                .audit(
                    &p.org.id,
                    &p.actor(),
                    "read",
                    Some(path.as_str()),
                    200,
                    Some(&head),
                )
                .await;
            let mut resp = match fmt {
                Fmt::Json => Json(json!({ "path": path.as_str(), "sha": blob.sha, "content": blob.content, "cursor": head })).into_response(),
                Fmt::Html => Html(views::file_view(path.as_str(), &blob.content, &blob.sha, &head).into_string()).into_response(),
                Fmt::Text => {
                    let ct = if path.as_str().ends_with(".md") { "text/markdown; charset=utf-8" } else { "text/plain; charset=utf-8" };
                    text(blob.content, ct)
                }
            };
            if let Ok(v) = format!("\"{}\"", blob.sha).parse() {
                resp.headers_mut().insert(header::ETAG, v);
            }
            Ok(with_cursor(resp, &head))
        }
        None => {
            let dir = MemPath::parse(&raw, PathKind::Dir)?;
            let Some(entries) = st.backend.list_dir(&repo, &head, dir.as_str()).await? else {
                return Err(ApiError::NotFound);
            };
            let entries = visible(entries);
            st.store
                .audit(
                    &p.org.id,
                    &p.actor(),
                    "list",
                    Some(dir.as_str()),
                    200,
                    Some(&head),
                )
                .await;
            let resp = match fmt {
                Fmt::Json => Json(json!({
                    "path": dir.as_str(),
                    "entries": entries.iter().map(|e| json!({
                        "name": e.name,
                        "type": if e.kind == EntryKind::Dir { "dir" } else { "file" },
                        "size": e.size,
                        "sha": e.sha,
                    })).collect::<Vec<_>>(),
                    "cursor": head,
                }))
                .into_response(),
                Fmt::Html => Html(views::listing(dir.as_str(), &entries, &head).into_string())
                    .into_response(),
                Fmt::Text => {
                    let mut out = String::new();
                    for e in &entries {
                        match e.kind {
                            EntryKind::Dir => out.push_str(&format!("{}/\n", e.name)),
                            EntryKind::File => {
                                out.push_str(&format!("{}\t{}\t{}\n", e.name, e.size, e.sha))
                            }
                        }
                    }
                    out.push_str(&format!("cursor: {head}\n"));
                    text(out, "text/plain; charset=utf-8")
                }
            };
            Ok(with_cursor(resp, &head))
        }
    }
}

// ---- writes ----

#[derive(Debug, Clone)]
pub enum WriteOp {
    Put(String),
    Delete,
    Move(MemPath),
}

impl WriteOp {
    fn verb(&self) -> &'static str {
        match self {
            WriteOp::Put(_) => "put",
            WriteOp::Delete => "delete",
            WriteOp::Move(_) => "mv",
        }
    }
}

async fn repo_size(st: &Shared, repo: &RepoRef, head: &str) -> ApiResult<u64> {
    let key = format!("{}:{head}", repo.repo_id);
    if let Some(s) = st.size_cache.lock().unwrap().get(&key) {
        return Ok(*s);
    }
    let total = st
        .backend
        .list_all(repo, head)
        .await?
        .iter()
        .map(|e| e.size)
        .sum();
    cache_put(&st.size_cache, key, total);
    Ok(total)
}

/// One write: checks permissions, limits, idempotency, and `If-Match`, then commits with
/// compare-and-swap on `main`, retrying when an unrelated write landed first.
pub async fn write(
    st: &Shared,
    p: &Principal,
    path: &MemPath,
    op: WriteOp,
    expected: Option<String>,
    idem_key: Option<String>,
) -> ApiResult<(StatusCode, Value)> {
    let repo = p.repo()?;
    if p.scope == Scope::Device && !matches!(op, WriteOp::Put(_)) {
        return Err(ApiError::Forbidden(
            "device tokens can only read and create files".into(),
        ));
    }
    if let WriteOp::Put(content) = &op {
        if content.len() > MAX_FILE_BYTES {
            return Err(ApiError::TooLarge(format!(
                "files are limited to {} KB",
                MAX_FILE_BYTES / 1024
            )));
        }
        if content.contains('\0') {
            return Err(ApiError::Unprocessable(
                "files must be text (no NUL bytes)".into(),
            ));
        }
    }
    if let WriteOp::Move(to) = &op
        && to == path
    {
        return Err(ApiError::Unprocessable(
            "source and target are the same".into(),
        ));
    }

    let request_sig = match &op {
        WriteOp::Move(to) => format!("mv {path} {to}"),
        other => format!("{} {path}", other.verb()),
    };
    if let Some(key) = &idem_key {
        if key.len() > 100 {
            return Err(ApiError::Unprocessable(
                "Idempotency-Key is limited to 100 characters".into(),
            ));
        }
        if let Some((req, status, body)) = st.store.idempotent(p.subject_id(), key).await? {
            if req != request_sig {
                return Err(ApiError::Unprocessable(
                    "Idempotency-Key was already used for a different request".into(),
                ));
            }
            let status = StatusCode::from_u16(status as u16).unwrap_or(StatusCode::OK);
            return Ok((status, serde_json::from_str(&body).unwrap_or(Value::Null)));
        }
    }

    let used = st.store.writes_this_hour(p.subject_id()).await?;
    if used >= st.cfg.writes_per_hour {
        return Err(ApiError::RateLimited {
            retry_after: (3600 - crate::now() % 3600) as u64,
        });
    }

    let author = p.author(&st.cfg.host());
    let agent_trailer = match &p.who {
        Who::Owner => format!("PAS-Owner: {}", p.org.id),
        Who::Agent { id, .. } => format!("PAS-Agent: {id}"),
    };

    for attempt in 0..5u32 {
        let head = st.backend.head(&repo, true).await?;
        let current = st.backend.read_file(&repo, &head, path.as_str()).await?;
        if let Some(want) = &expected
            && current.as_ref().map(|c| &c.sha) != Some(want)
        {
            st.store
                .audit(
                    &p.org.id,
                    &p.actor(),
                    op.verb(),
                    Some(path.as_str()),
                    412,
                    Some(&head),
                )
                .await;
            return Err(ApiError::PreconditionFailed {
                sha: current.as_ref().map(|c| c.sha.clone()),
                content: current.map(|c| c.content),
            });
        }

        let (changes, created, summary) = match &op {
            WriteOp::Put(content) => {
                if p.scope == Scope::Device && current.is_some() {
                    return Err(ApiError::Forbidden(
                        "device tokens can only create new files".into(),
                    ));
                }
                if let Some(c) = &current
                    && &c.content == content
                {
                    return Ok((
                        StatusCode::OK,
                        json!({ "path": path.as_str(), "sha": c.sha, "cursor": head, "unchanged": true }),
                    ));
                }
                let old = current
                    .as_ref()
                    .map(|c| c.content.len() as u64)
                    .unwrap_or(0);
                if repo_size(st, &repo, &head).await? - old + content.len() as u64 > MAX_REPO_BYTES
                {
                    return Err(ApiError::TooLarge(
                        "the memory is limited to 50 MB in total".into(),
                    ));
                }
                (
                    vec![Change {
                        path: path.to_string(),
                        content: Some(content.clone()),
                    }],
                    current.is_none(),
                    format!("put {path}"),
                )
            }
            WriteOp::Delete => {
                if current.is_none() {
                    return Err(ApiError::NotFound);
                }
                (
                    vec![Change {
                        path: path.to_string(),
                        content: None,
                    }],
                    false,
                    format!("delete {path}"),
                )
            }
            WriteOp::Move(to) => {
                let Some(cur) = &current else {
                    return Err(ApiError::NotFound);
                };
                if st
                    .backend
                    .read_file(&repo, &head, to.as_str())
                    .await?
                    .is_some()
                {
                    return Err(ApiError::Conflict(format!("{to} already exists")));
                }
                (
                    vec![
                        Change {
                            path: to.to_string(),
                            content: Some(cur.content.clone()),
                        },
                        Change {
                            path: path.to_string(),
                            content: None,
                        },
                    ],
                    false,
                    format!("mv {path} -> {to}"),
                )
            }
        };

        let message = format!("{}: {summary}\n\n{agent_trailer}", p.display_name());
        match st
            .backend
            .commit(&repo, &head, &changes, &author, &message)
            .await?
        {
            CommitOutcome::Committed(sha) => {
                st.store.count_write(p.subject_id()).await?;
                let (status, body) = match &op {
                    WriteOp::Put(content) => (
                        if created {
                            StatusCode::CREATED
                        } else {
                            StatusCode::OK
                        },
                        json!({ "path": path.as_str(), "sha": st.backend.blob_sha(content), "cursor": sha }),
                    ),
                    WriteOp::Delete => (
                        StatusCode::OK,
                        json!({ "path": path.as_str(), "deleted": true, "cursor": sha }),
                    ),
                    WriteOp::Move(to) => (
                        StatusCode::OK,
                        json!({ "path": to.as_str(), "from": path.as_str(), "cursor": sha }),
                    ),
                };
                if let Some(key) = &idem_key {
                    st.store
                        .save_idempotent(
                            p.subject_id(),
                            key,
                            &request_sig,
                            status.as_u16() as i64,
                            &body.to_string(),
                        )
                        .await?;
                }
                st.store
                    .audit(
                        &p.org.id,
                        &p.actor(),
                        op.verb(),
                        Some(path.as_str()),
                        status.as_u16(),
                        Some(&sha),
                    )
                    .await;
                return Ok((status, body));
            }
            CommitOutcome::NotFastForward => {
                // Someone else's write landed between our read and commit. Back off and redo.
                let base = 100u64 << attempt;
                let jitter = rand::random::<u64>() % (base / 2 + 1);
                tokio::time::sleep(Duration::from_millis(base / 2 + jitter)).await;
            }
        }
    }
    Err(ApiError::Busy { retry_after: 5 })
}

fn file_path(uri: &Uri, prefix: &str) -> ApiResult<MemPath> {
    let (raw, _) = raw_path(uri, prefix)?;
    MemPath::parse(&raw, PathKind::File)
}

fn json_response(status: StatusCode, body: Value) -> Response {
    let cursor = body["cursor"].as_str().unwrap_or("").to_owned();
    with_cursor((status, Json(body)).into_response(), &cursor)
}

pub async fn put(
    State(st): State<Shared>,
    p: Principal,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    p.check_csrf(header_str(&headers, "x-csrf").as_deref())?;
    let path = file_path(&uri, "/fs/")?;
    let content = String::from_utf8(body.to_vec())
        .map_err(|_| ApiError::Unprocessable("body must be UTF-8 text".into()))?;
    let (status, body) = write(
        &st,
        &p,
        &path,
        WriteOp::Put(content),
        if_match(&headers),
        header_str(&headers, "idempotency-key"),
    )
    .await?;
    Ok(json_response(status, body))
}

pub async fn delete(
    State(st): State<Shared>,
    p: Principal,
    uri: Uri,
    headers: HeaderMap,
) -> ApiResult<Response> {
    p.check_csrf(header_str(&headers, "x-csrf").as_deref())?;
    let path = file_path(&uri, "/fs/")?;
    let (status, body) = write(
        &st,
        &p,
        &path,
        WriteOp::Delete,
        if_match(&headers),
        header_str(&headers, "idempotency-key"),
    )
    .await?;
    Ok(json_response(status, body))
}

#[derive(Deserialize, Default)]
pub struct FsForm {
    #[serde(rename = "_method")]
    pub method: Option<String>,
    pub content: Option<String>,
    pub if_match: Option<String>,
    pub csrf: Option<String>,
    pub idempotency_key: Option<String>,
}

/// `POST /fs/<a>?mv=<b>` moves a file; a browser form posts here with `_method=PUT|DELETE`.
pub async fn post(
    State(st): State<Shared>,
    p: Principal,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<FsQuery>,
    body: Bytes,
) -> ApiResult<Response> {
    let path = file_path(&uri, "/fs/")?;
    if let Some(to) = q.mv {
        p.check_csrf(header_str(&headers, "x-csrf").as_deref())?;
        let to = MemPath::parse(&to, PathKind::File)?;
        let (status, body) = write(
            &st,
            &p,
            &path,
            WriteOp::Move(to),
            if_match(&headers),
            header_str(&headers, "idempotency-key"),
        )
        .await?;
        return Ok(json_response(status, body));
    }

    let form: FsForm = serde_urlencoded::from_bytes(&body)
        .map_err(|_| ApiError::BadRequest("expected a form or ?mv=".into()))?;
    p.check_csrf(form.csrf.as_deref())?;
    let expected = form.if_match.filter(|s| !s.is_empty());
    let op = match form.method.as_deref() {
        Some("PUT") => WriteOp::Put(
            form.content
                .clone()
                .unwrap_or_default()
                .replace("\r\n", "\n"),
        ),
        Some("DELETE") => WriteOp::Delete,
        _ => return Err(ApiError::BadRequest("_method must be PUT or DELETE".into())),
    };
    let attempted = match &op {
        WriteOp::Put(c) => Some(c.clone()),
        _ => None,
    };
    match write(&st, &p, &path, op.clone(), expected, form.idempotency_key).await {
        Ok(_) => Ok(match op {
            WriteOp::Delete => see_other(&format!("/fs/{}/", path.parent()).replace("//", "/")),
            _ => see_other(&format!("/fs/{path}")),
        }),
        Err(ApiError::PreconditionFailed { sha, content }) => {
            // Show the browser agent the current text, with its own edit below, to redo.
            let csrf = p.csrf.clone().unwrap_or_default();
            let page = views::edit_form(views::EditView {
                path: path.as_str(),
                content: content.as_deref().unwrap_or(""),
                if_match: sha.as_deref(),
                csrf: &csrf,
                notice: Some(
                    "Someone changed this file since you opened it. The current text is in the box; redo your edit on top of it and save again.",
                ),
                attempted: attempted.as_deref(),
            });
            Ok((StatusCode::PRECONDITION_FAILED, Html(page.into_string())).into_response())
        }
        Err(e) => Err(e),
    }
}

pub async fn edit(State(st): State<Shared>, p: Principal, uri: Uri) -> ApiResult<Response> {
    let Some(csrf) = p.csrf.clone() else {
        return Err(ApiError::Forbidden(
            "the edit page needs a browser session; API clients use PUT /fs/<path>".into(),
        ));
    };
    if p.scope == Scope::Device {
        return Err(ApiError::Forbidden("device tokens can't edit files".into()));
    }
    let repo = p.repo()?;
    let path = file_path(&uri, "/edit/")?;
    let head = st.backend.head(&repo, false).await?;
    let current = st.backend.read_file(&repo, &head, path.as_str()).await?;
    let page = views::edit_form(views::EditView {
        path: path.as_str(),
        content: current.as_ref().map(|c| c.content.as_str()).unwrap_or(""),
        if_match: current.as_ref().map(|c| c.sha.as_str()),
        csrf: &csrf,
        notice: current
            .is_none()
            .then_some("This file doesn't exist yet. Saving creates it."),
        attempted: None,
    });
    Ok(Html(page.into_string()).into_response())
}

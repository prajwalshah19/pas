//! The filesystem API: `ls`, `cat`, write, `rm`, `mv` over HTTP, plus the browser edit form.
//!
//! Any file type is accepted. Bytes are stored and returned untouched: PAS never opens,
//! parses, renders, or executes them. Binaries are only ever served as downloads
//! (`application/octet-stream`, `Content-Disposition: attachment`, `nosniff`); text is
//! always served as plain text, never as HTML.

use crate::auth::{Principal, Who};
use crate::error::{ApiError, ApiResult};
use crate::repo::{
    Change, CommitOutcome, Entry, EntryKind, FileBlob, RepoRef, as_text, git_blob_sha,
};
use crate::state::{Shared, cache_put};
use crate::types::{
    MAX_BINARY_BYTES, MAX_REPO_BYTES, MAX_TEXT_BYTES, MemPath, PathKind, is_hidden,
};
use crate::views;
use crate::web::{Fmt, header_str, if_match, negotiate, see_other, text, with_cursor};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Deserialize, Default)]
pub struct FsQuery {
    pub format: Option<String>,
    pub mv: Option<String>,
    /// `?raw=1`: the file's exact bytes (always a download for binaries).
    pub raw: Option<String>,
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

/// The exact bytes as a download. Never rendered by a browser, whatever the file contains.
fn download(path: &MemPath, blob: FileBlob) -> Response {
    let name = path.as_str().rsplit('/').next().unwrap_or("file");
    let mut resp = blob.bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

fn text_content_type(path: &MemPath) -> &'static str {
    if path.as_str().ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    }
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

    // A path without an extension (e.g. /fs/people) is a directory.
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
            let sha = blob.sha.clone();
            let wants_raw = q.raw.as_deref().is_some_and(|v| v != "0");
            let mut resp = match (blob.text().map(str::to_owned), fmt) {
                // Binary: metadata as JSON, a link page in a browser, otherwise the bytes as a download.
                (None, Fmt::Json) if !wants_raw => Json(json!({
                    "path": path.as_str(),
                    "sha": sha,
                    "size": blob.bytes.len(),
                    "binary": true,
                    "download": format!("/fs/{path}?raw=1"),
                    "text_copy": format!("/fs/{path}.md"),
                    "cursor": head,
                }))
                .into_response(),
                (None, Fmt::Html) if !wants_raw => Html(
                    views::binary_view(path.as_str(), blob.bytes.len(), &sha, &head).into_string(),
                )
                .into_response(),
                (None, _) => download(&path, blob),
                (Some(t), _) if wants_raw => text(t, text_content_type(&path)),
                (Some(t), Fmt::Json) => {
                    Json(json!({ "path": path.as_str(), "sha": sha, "content": t, "cursor": head }))
                        .into_response()
                }
                (Some(t), Fmt::Html) => {
                    Html(views::file_view(path.as_str(), &t, &sha, &head).into_string())
                        .into_response()
                }
                (Some(t), Fmt::Text) => text(t, text_content_type(&path)),
            };
            if let Ok(v) = format!("\"{sha}\"").parse() {
                resp.headers_mut().insert(header::ETAG, v);
            }
            let resp = with_pending_reviews_header(&st, &p, resp).await;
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
            let resp = with_pending_reviews_header(&st, &p, resp).await;
            Ok(with_cursor(resp, &head))
        }
    }
}

async fn with_pending_reviews_header(st: &Shared, p: &Principal, mut resp: Response) -> Response {
    if let Who::Agent { id, .. } = &p.who
        && let Ok(pending) = st.store.pending_reviews_for_peer(&p.org.id, id).await
        && !pending.is_empty()
        && let Ok(v) = HeaderValue::from_str(&pending.len().to_string())
    {
        resp.headers_mut().insert("x-pending-reviews", v);
    }
    resp
}

fn sanitize_reason(raw: Option<String>) -> Option<String> {
    raw.map(|s| {
        crate::secrets::mask(&s)
            .0
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(240)
            .collect::<String>()
    })
    .filter(|s| !s.is_empty())
}

// ---- writes ----

#[derive(Debug, Clone)]
pub enum WriteOp {
    Put(Vec<u8>),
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

/// Size limits, then masking for text: known provider credentials are replaced with their
/// prefix plus `***` (see `secrets`). Nothing is refused for its content. Binaries are
/// never inspected or changed.
pub fn prepare_content(bytes: Vec<u8>) -> ApiResult<(Vec<u8>, Vec<crate::secrets::Masked>)> {
    match as_text(&bytes) {
        Some(t) => {
            if bytes.len() > MAX_TEXT_BYTES {
                return Err(ApiError::TooLarge(format!(
                    "text files are limited to {} MB; split it into several files",
                    MAX_TEXT_BYTES / (1024 * 1024)
                )));
            }
            let (masked_text, masked) = crate::secrets::mask(t);
            if masked.is_empty() {
                Ok((bytes, masked))
            } else {
                Ok((masked_text.into_bytes(), masked))
            }
        }
        None if bytes.len() > MAX_BINARY_BYTES => Err(ApiError::TooLarge(format!(
            "files are limited to {} MB",
            MAX_BINARY_BYTES / (1024 * 1024)
        ))),
        None => Ok((bytes, Vec::new())),
    }
}

fn today_utc() -> String {
    crate::views::fmt_time(crate::now())
        .get(..10)
        .unwrap_or("1970-01-01")
        .to_owned()
}

/// One write: checks permissions, canonical layout, limits, frontmatter, idempotency, and `If-Match`,
/// then commits with compare-and-swap on `main` (or stages for peer review when high-impact).
pub async fn write(
    st: &Shared,
    p: &Principal,
    path: &MemPath,
    op: WriteOp,
    expected: Option<String>,
    idem_key: Option<String>,
    proposer_reason: Option<String>,
) -> ApiResult<(StatusCode, Value)> {
    let proposer_reason = sanitize_reason(proposer_reason);
    let repo = p.repo()?;
    let path_check = match &op {
        WriteOp::Put(_) => crate::policy::check_agent_write_paths(&p.who, &[path.as_str()]),
        WriteOp::Delete => crate::policy::check_agent_paths(&p.who, &[path.as_str()]),
        WriteOp::Move(to) => crate::policy::check_agent_paths(&p.who, &[path.as_str()])
            .and_then(|_| crate::policy::check_agent_write_paths(&p.who, &[to.as_str()])),
    };
    if let Err(e) = path_check {
        let status = e.status().as_u16();
        st.store
            .audit(
                &p.org.id,
                &p.actor(),
                op.verb(),
                Some(path.as_str()),
                status,
                None,
            )
            .await;
        return Err(e);
    }
    let (op, masked, frontmatter_filled) = match op {
        WriteOp::Put(content) => match prepare_content(content) {
            Ok((content, masked)) => {
                let (content, fm_filled) = if matches!(p.who, Who::Agent { .. }) {
                    crate::policy::ensure_frontmatter(
                        path.as_str(),
                        &p.actor(),
                        &today_utc(),
                        content,
                    )
                } else {
                    (content, Vec::new())
                };
                (WriteOp::Put(content), masked, fm_filled)
            }
            Err(e) => {
                let status = e.status().as_u16();
                st.store
                    .audit(
                        &p.org.id,
                        &p.actor(),
                        "put",
                        Some(path.as_str()),
                        status,
                        None,
                    )
                    .await;
                return Err(e);
            }
        },
        other => (other, Vec::new(), Vec::new()),
    };
    if let WriteOp::Move(to) = &op
        && to == path
    {
        return Err(ApiError::Unprocessable(
            "source and target are the same".into(),
        ));
    }

    let request_sig = match &op {
        WriteOp::Put(content) => format!("put {path} {}", git_blob_sha(content)),
        WriteOp::Move(to) => format!("mv {path} {to}"),
        WriteOp::Delete => format!("delete {path}"),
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
                content: current.as_ref().and_then(|c| c.text()).map(str::to_owned),
            });
        }

        let (changes, created, summary) = match &op {
            WriteOp::Put(content) => {
                if let Some(c) = &current
                    && &c.bytes == content
                {
                    return Ok((
                        StatusCode::OK,
                        json!({ "path": path.as_str(), "sha": c.sha, "cursor": head, "unchanged": true, "masked": masked }),
                    ));
                }
                let old = current.as_ref().map(|c| c.bytes.len() as u64).unwrap_or(0);
                if repo_size(st, &repo, &head).await? - old + content.len() as u64 > MAX_REPO_BYTES
                {
                    return Err(ApiError::TooLarge(format!(
                        "the memory is limited to {} MB in total",
                        MAX_REPO_BYTES / (1024 * 1024)
                    )));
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
                            content: Some(cur.bytes.clone()),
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
        let proposed: Vec<crate::policy::ProposedChange<'_>> = match &op {
            WriteOp::Put(_) => vec![crate::policy::ProposedChange {
                path: path.as_str(),
                is_delete: false,
                is_move: false,
                existed_before: current.is_some(),
            }],
            WriteOp::Delete => vec![crate::policy::ProposedChange {
                path: path.as_str(),
                is_delete: true,
                is_move: false,
                existed_before: true,
            }],
            WriteOp::Move(to) => vec![
                crate::policy::ProposedChange {
                    path: to.as_str(),
                    is_delete: false,
                    is_move: true,
                    existed_before: false,
                },
                crate::policy::ProposedChange {
                    path: path.as_str(),
                    is_delete: true,
                    is_move: true,
                    existed_before: true,
                },
            ],
        };
        let reasons = crate::policy::review_reasons(&p.who, &proposed);
        if !reasons.is_empty()
            && let Who::Agent {
                id: author_id,
                provider: author_provider,
                ..
            } = &p.who
        {
            let peers = st.store.active_peers(&p.org.id, author_id).await?;
            let peer_providers: Vec<&str> = peers.iter().map(|a| a.provider.as_str()).collect();
            let bulk = crate::policy::is_bulk_destructive(&proposed);
            if let Some(quorum) =
                crate::policy::quorum_for_peers(author_provider, &peer_providers, bulk)
            {
                let (stage_items, extra) = match &op {
                    WriteOp::Put(content) => {
                        let mut m = serde_json::Map::new();
                        m.insert("path".into(), json!(path.as_str()));
                        m.insert("sha".into(), json!(git_blob_sha(content)));
                        m.insert("binary".into(), json!(as_text(content).is_none()));
                        m.insert("masked".into(), json!(masked));
                        m.insert("frontmatter_filled".into(), json!(frontmatter_filled));
                        (
                            vec![crate::review::StageItem {
                                path: path.to_string(),
                                from_path: None,
                                op: if created { "create" } else { "modify" },
                                base_sha: current.as_ref().map(|c| c.sha.clone()),
                                content: Some(content.clone()),
                                masked: masked.clone(),
                            }],
                            m,
                        )
                    }
                    WriteOp::Delete => {
                        let mut m = serde_json::Map::new();
                        m.insert("path".into(), json!(path.as_str()));
                        (
                            vec![crate::review::StageItem {
                                path: path.to_string(),
                                from_path: None,
                                op: "delete",
                                base_sha: current.as_ref().map(|c| c.sha.clone()),
                                content: None,
                                masked: Vec::new(),
                            }],
                            m,
                        )
                    }
                    WriteOp::Move(to) => {
                        let cur = current.as_ref().expect("checked above");
                        let mut m = serde_json::Map::new();
                        m.insert("path".into(), json!(to.as_str()));
                        m.insert("from".into(), json!(path.as_str()));
                        (
                            vec![
                                crate::review::StageItem {
                                    path: to.to_string(),
                                    from_path: Some(path.to_string()),
                                    op: "move_to",
                                    base_sha: None,
                                    content: Some(cur.bytes.clone()),
                                    masked: Vec::new(),
                                },
                                crate::review::StageItem {
                                    path: path.to_string(),
                                    from_path: None,
                                    op: "move_from",
                                    base_sha: Some(cur.sha.clone()),
                                    content: None,
                                    masked: Vec::new(),
                                },
                            ],
                            m,
                        )
                    }
                };
                let (status, body) = crate::review::enqueue(
                    st,
                    p,
                    &repo,
                    &head,
                    op.verb(),
                    &summary,
                    &reasons,
                    quorum,
                    bulk,
                    proposer_reason.as_deref(),
                    &message,
                    &stage_items,
                    extra,
                )
                .await?;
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
                return Ok((status, body));
            }
        }

        match st
            .backend
            .commit(&repo, &head, &changes, &author, &message)
            .await?
        {
            CommitOutcome::Committed(sha) => {
                let (agent_id, source) = match &p.who {
                    Who::Owner => (None, "owner"),
                    Who::Agent { id, .. } => (Some(id.as_str()), "direct"),
                };
                st.store
                    .record_commit(
                        &p.org.id,
                        repo.repo_id,
                        &sha,
                        agent_id,
                        &p.actor(),
                        source,
                        None,
                    )
                    .await;
                st.store.count_write(p.subject_id()).await?;
                let (status, body) = match &op {
                    WriteOp::Put(content) => (
                        if created {
                            StatusCode::CREATED
                        } else {
                            StatusCode::OK
                        },
                        json!({
                            "path": path.as_str(),
                            "sha": git_blob_sha(content),
                            "binary": as_text(content).is_none(),
                            "masked": masked,
                            "frontmatter_filled": frontmatter_filled,
                            "cursor": sha,
                        }),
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
    let (status, body) = write(
        &st,
        &p,
        &path,
        WriteOp::Put(body.to_vec()),
        if_match(&headers),
        header_str(&headers, "idempotency-key"),
        header_str(&headers, "x-reason"),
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
        header_str(&headers, "x-reason"),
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
    pub reason: Option<String>,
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
            header_str(&headers, "x-reason"),
        )
        .await?;
        return Ok(json_response(status, body));
    }

    let form: FsForm = serde_urlencoded::from_bytes(&body)
        .map_err(|_| ApiError::BadRequest("expected a form or ?mv=".into()))?;
    p.check_csrf(form.csrf.as_deref())?;
    let expected = form.if_match.filter(|s| !s.is_empty());
    let attempted = form
        .content
        .clone()
        .unwrap_or_default()
        .replace("\r\n", "\n");
    let op = match form.method.as_deref() {
        Some("PUT") => WriteOp::Put(attempted.clone().into_bytes()),
        Some("DELETE") => WriteOp::Delete,
        _ => return Err(ApiError::BadRequest("_method must be PUT or DELETE".into())),
    };
    let is_put = matches!(op, WriteOp::Put(_));
    match write(
        &st,
        &p,
        &path,
        op,
        expected,
        form.idempotency_key,
        form.reason,
    )
    .await
    {
        Ok((StatusCode::ACCEPTED, body)) => {
            let review_id = body["review_id"].as_str().unwrap_or("");
            let status_url = body["status_url"].as_str().unwrap_or("/reviews");
            let reasons: Vec<String> = body["reasons"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let masked: Vec<String> = body["masked"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| {
                            Some(format!(
                                "masked {} on line {}",
                                v["kind"].as_str()?,
                                v["line"].as_u64()?
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let page =
                views::review_queued(path.as_str(), review_id, status_url, &reasons, &masked);
            Ok((StatusCode::ACCEPTED, Html(page.into_string())).into_response())
        }
        Ok((status, body)) if body["masked"].as_array().is_some_and(|v| !v.is_empty()) => {
            Ok(json_response(status, body))
        }
        Ok(_) if is_put => Ok(see_other(&format!("/fs/{path}"))),
        Ok(_) => Ok(see_other(
            &format!("/fs/{}/", path.parent()).replace("//", "/"),
        )),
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
                attempted: is_put.then_some(crate::secrets::mask(&attempted).0.as_str()),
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
    let repo = p.repo()?;
    let path = file_path(&uri, "/edit/")?;
    crate::policy::check_agent_write_paths(&p.who, &[path.as_str()])?;
    let head = st.backend.head(&repo, false).await?;
    let current = st.backend.read_file(&repo, &head, path.as_str()).await?;
    if current.as_ref().is_some_and(|c| c.text().is_none()) {
        return Err(ApiError::Unprocessable(format!(
            "{path} is a binary file: it can't be edited in the browser. Replace it with PUT /fs/{path}, and keep its text copy at /fs/{path}.md"
        )));
    }
    let page = views::edit_form(views::EditView {
        path: path.as_str(),
        content: current.as_ref().and_then(|c| c.text()).unwrap_or(""),
        if_match: current.as_ref().map(|c| c.sha.as_str()),
        csrf: &csrf,
        notice: current
            .is_none()
            .then_some("This file doesn't exist yet. Saving creates it."),
        attempted: None,
    });
    Ok(Html(page.into_string()).into_response())
}

// ---- batch writes ----

#[derive(Deserialize)]
pub struct BatchWrite {
    pub path: String,
    /// Text content.
    pub content: Option<String>,
    /// Binary content, base64 (standard alphabet).
    pub content_base64: Option<String>,
    pub if_match: Option<String>,
}

#[derive(Deserialize)]
pub struct BatchDelete {
    pub path: String,
    pub if_match: Option<String>,
}

#[derive(Deserialize)]
pub struct BatchRequest {
    #[serde(default)]
    pub writes: Vec<BatchWrite>,
    #[serde(default)]
    pub deletes: Vec<BatchDelete>,
    /// Optional short description for the commit message.
    pub message: Option<String>,
}

pub const BATCH_MAX_ITEMS: usize = 100;
pub const BATCH_MAX_BINARIES: usize = 25;
pub const BATCH_MAX_BYTES: usize = 30 * 1024 * 1024;

/// `POST /batch`: many file writes and deletes as one commit (all or nothing). Counts as
/// one write for rate limits. Meant for imports and multi-file updates.
pub async fn batch(
    State(st): State<Shared>,
    p: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    use base64::Engine;
    p.check_csrf(header_str(&headers, "x-csrf").as_deref())?;
    let req: BatchRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("expected JSON {{writes, deletes}}: {e}")))?;
    let repo = p.repo()?;
    let n = req.writes.len() + req.deletes.len();
    if n == 0 {
        return Err(ApiError::Unprocessable("nothing to write".into()));
    }
    if n > BATCH_MAX_ITEMS {
        return Err(ApiError::Unprocessable(format!(
            "at most {BATCH_MAX_ITEMS} files per batch"
        )));
    }

    // Validate everything before touching the repo.
    let today = today_utc();
    let actor = p.actor();
    let mut writes = Vec::new();
    let mut total = 0usize;
    let mut binaries = 0usize;
    for w in req.writes {
        let path = MemPath::parse(&w.path, PathKind::File)?;
        let bytes = match (w.content, w.content_base64) {
            (Some(t), None) => t.into_bytes(),
            (None, Some(b)) => base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .map_err(|_| {
                    ApiError::Unprocessable(format!("{path}: content_base64 isn't valid base64"))
                })?,
            _ => {
                return Err(ApiError::Unprocessable(format!(
                    "{path}: give exactly one of content or content_base64"
                )));
            }
        };
        let (bytes, masked) = prepare_content(bytes).map_err(|e| match e {
            ApiError::TooLarge(m) => ApiError::TooLarge(format!("{path}: {m}")),
            other => other,
        })?;
        let (bytes, fm_filled) = if matches!(p.who, Who::Agent { .. }) {
            crate::policy::ensure_frontmatter(path.as_str(), &actor, &today, bytes)
        } else {
            (bytes, Vec::new())
        };
        if as_text(&bytes).is_none() {
            binaries += 1;
        }
        total += bytes.len();
        writes.push((
            path,
            bytes,
            w.if_match.map(|m| m.trim_matches('"').to_owned()),
            masked,
            fm_filled,
        ));
    }
    if binaries > BATCH_MAX_BINARIES {
        return Err(ApiError::Unprocessable(format!(
            "at most {BATCH_MAX_BINARIES} binary files per batch"
        )));
    }
    if total > BATCH_MAX_BYTES {
        return Err(ApiError::TooLarge(format!(
            "a batch is limited to {} MB",
            BATCH_MAX_BYTES / (1024 * 1024)
        )));
    }
    let mut deletes: Vec<(MemPath, Option<String>)> = Vec::new();
    for d in req.deletes {
        deletes.push((
            MemPath::parse(&d.path, PathKind::File)?,
            d.if_match.map(|m| m.trim_matches('"').to_owned()),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for path in writes
        .iter()
        .map(|w| &w.0)
        .chain(deletes.iter().map(|d| &d.0))
    {
        if !seen.insert(path.as_str()) {
            return Err(ApiError::Unprocessable(format!(
                "{path} appears twice in the batch"
            )));
        }
    }
    let write_paths: Vec<&str> = writes.iter().map(|w| w.0.as_str()).collect();
    let delete_paths: Vec<&str> = deletes.iter().map(|d| d.0.as_str()).collect();
    if let Err(e) = crate::policy::check_agent_paths(&p.who, &delete_paths)
        .and_then(|_| crate::policy::check_agent_write_paths(&p.who, &write_paths))
    {
        st.store
            .audit(
                &p.org.id,
                &p.actor(),
                "batch",
                Some("policy violation"),
                e.status().as_u16(),
                None,
            )
            .await;
        return Err(e);
    }

    let idem_key = header_str(&headers, "idempotency-key");
    let mut sig_parts: Vec<String> = writes
        .iter()
        .map(|(path, bytes, _, _, _)| format!("W:{path}:{}", git_blob_sha(bytes)))
        .chain(deletes.iter().map(|(path, _)| format!("D:{path}")))
        .collect();
    sig_parts.sort_unstable();
    let request_sig = format!(
        "batch {n} {}",
        crate::crypto::sha256(sig_parts.join("\n").as_bytes())
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    if let Some(key) = &idem_key
        && let Some((req, status, body)) = st.store.idempotent(p.subject_id(), key).await?
    {
        if req != request_sig {
            return Err(ApiError::Unprocessable(
                "Idempotency-Key was already used for a different request".into(),
            ));
        }
        let status = StatusCode::from_u16(status as u16).unwrap_or(StatusCode::OK);
        return Ok(json_response(
            status,
            serde_json::from_str(&body).unwrap_or(Value::Null),
        ));
    }
    if st.store.writes_this_hour(p.subject_id()).await? >= st.cfg.writes_per_hour {
        return Err(ApiError::RateLimited {
            retry_after: (3600 - crate::now() % 3600) as u64,
        });
    }

    let author = p.author(&st.cfg.host());
    let trailer = match &p.who {
        Who::Owner => format!("PAS-Owner: {}", p.org.id),
        Who::Agent { id, .. } => format!("PAS-Agent: {id}"),
    };
    let what: String = crate::secrets::mask(req.message.as_deref().unwrap_or_default())
        .0
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let message = format!(
        "{}: batch of {} write(s), {} delete(s){}{}\n\n{trailer}",
        p.display_name(),
        writes.len(),
        deletes.len(),
        if what.is_empty() { "" } else { ": " },
        what
    );

    let written = writes
        .iter()
        .map(|(path, bytes, _, masked, fm_filled)| {
            json!({
                "path": path.as_str(),
                "sha": git_blob_sha(bytes),
                "binary": as_text(bytes).is_none(),
                "masked": masked,
                "frontmatter_filled": fm_filled,
            })
        })
        .collect::<Vec<_>>();
    for attempt in 0..5u32 {
        let head = st.backend.head(&repo, true).await?;
        // One tree listing gives every file's current sha.
        let tree: std::collections::HashMap<String, (String, u64)> = st
            .backend
            .list_all(&repo, &head)
            .await?
            .into_iter()
            .map(|e| (e.path, (e.sha, e.size)))
            .collect();
        let mut conflicts = Vec::new();
        for (path, _, want, _, _) in &writes {
            let cur = tree.get(path.as_str()).map(|(s, _)| s);
            if want.as_ref().is_some_and(|w| cur != Some(w)) {
                conflicts.push(json!({ "path": path.as_str(), "sha": cur }));
            }
        }
        for (path, want) in &deletes {
            let cur = tree.get(path.as_str()).map(|(s, _)| s);
            if cur.is_none() {
                return Err(ApiError::Unprocessable(format!(
                    "{path}: no such file to delete"
                )));
            }
            if want.as_ref().is_some_and(|w| cur != Some(w)) {
                conflicts.push(json!({ "path": path.as_str(), "sha": cur }));
            }
        }
        if !conflicts.is_empty() {
            st.store
                .audit(&p.org.id, &p.actor(), "batch", None, 412, Some(&head))
                .await;
            let mut resp = (
                StatusCode::PRECONDITION_FAILED,
                Json(json!({ "error": {
                    "code": "precondition_failed",
                    "message": "some files changed since you read them; re-read them, redo those edits, and resend",
                    "conflicts": conflicts,
                }})),
            )
                .into_response();
            resp = with_cursor(resp, &head);
            return Ok(resp);
        }
        let current_total: u64 = tree.values().map(|(_, s)| *s).sum();
        let replaced: u64 = writes
            .iter()
            .filter_map(|(p, _, _, _, _)| tree.get(p.as_str()).map(|(_, s)| *s))
            .sum();
        if current_total - replaced + total as u64 > MAX_REPO_BYTES {
            return Err(ApiError::TooLarge(format!(
                "the memory is limited to {} MB in total",
                MAX_REPO_BYTES / (1024 * 1024)
            )));
        }

        let eff_writes: Vec<_> = writes
            .iter()
            .filter(|(path, bytes, _, _, _)| {
                tree.get(path.as_str()).map(|(s, _)| s) != Some(&git_blob_sha(bytes))
            })
            .collect();
        let mut changes: Vec<Change> = eff_writes
            .iter()
            .map(|(path, bytes, _, _, _)| Change {
                path: path.to_string(),
                content: Some(bytes.clone()),
            })
            .collect();
        changes.extend(deletes.iter().map(|(path, _)| Change {
            path: path.to_string(),
            content: None,
        }));
        if changes.is_empty() {
            return Ok(json_response(
                StatusCode::OK,
                json!({ "cursor": head, "unchanged": true, "written": written, "deleted": [] }),
            ));
        }

        let mut proposed: Vec<crate::policy::ProposedChange<'_>> = eff_writes
            .iter()
            .map(|(path, _, _, _, _)| crate::policy::ProposedChange {
                path: path.as_str(),
                is_delete: false,
                is_move: false,
                existed_before: tree.contains_key(path.as_str()),
            })
            .collect();
        proposed.extend(
            deletes
                .iter()
                .map(|(path, _)| crate::policy::ProposedChange {
                    path: path.as_str(),
                    is_delete: true,
                    is_move: false,
                    existed_before: true,
                }),
        );
        let reasons = crate::policy::review_reasons(&p.who, &proposed);
        if !reasons.is_empty()
            && let Who::Agent {
                id: author_id,
                provider: author_provider,
                ..
            } = &p.who
        {
            let peers = st.store.active_peers(&p.org.id, author_id).await?;
            let peer_providers: Vec<&str> = peers.iter().map(|a| a.provider.as_str()).collect();
            let bulk = crate::policy::is_bulk_destructive(&proposed);
            if let Some(quorum) =
                crate::policy::quorum_for_peers(author_provider, &peer_providers, bulk)
            {
                let mut stage_items: Vec<crate::review::StageItem> = eff_writes
                    .iter()
                    .map(|(path, bytes, _, masked, _)| {
                        let base_sha = tree.get(path.as_str()).map(|(s, _)| s.clone());
                        crate::review::StageItem {
                            path: path.to_string(),
                            from_path: None,
                            op: if base_sha.is_some() {
                                "modify"
                            } else {
                                "create"
                            },
                            base_sha,
                            content: Some(bytes.clone()),
                            masked: masked.clone(),
                        }
                    })
                    .collect();
                stage_items.extend(deletes.iter().map(|(path, _)| crate::review::StageItem {
                    path: path.to_string(),
                    from_path: None,
                    op: "delete",
                    base_sha: tree.get(path.as_str()).map(|(s, _)| s.clone()),
                    content: None,
                    masked: Vec::new(),
                }));
                let mut extra = serde_json::Map::new();
                extra.insert("written".into(), json!(written));
                extra.insert(
                    "deleted".into(),
                    json!(
                        deletes
                            .iter()
                            .map(|(path, _)| path.as_str())
                            .collect::<Vec<_>>()
                    ),
                );
                let summary = format!(
                    "batch of {} write(s), {} delete(s)",
                    eff_writes.len(),
                    deletes.len()
                );
                let proposer_reason = sanitize_reason(
                    req.message
                        .clone()
                        .or_else(|| header_str(&headers, "x-reason")),
                );
                let (status, body) = crate::review::enqueue(
                    &st,
                    &p,
                    &repo,
                    &head,
                    "batch",
                    &summary,
                    &reasons,
                    quorum,
                    bulk,
                    proposer_reason.as_deref(),
                    &message,
                    &stage_items,
                    extra,
                )
                .await?;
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
                return Ok(json_response(status, body));
            }
        }

        match st
            .backend
            .commit(&repo, &head, &changes, &author, &message)
            .await?
        {
            CommitOutcome::Committed(sha) => {
                let (agent_id, source) = match &p.who {
                    Who::Owner => (None, "owner"),
                    Who::Agent { id, .. } => (Some(id.as_str()), "direct"),
                };
                st.store
                    .record_commit(
                        &p.org.id,
                        repo.repo_id,
                        &sha,
                        agent_id,
                        &p.actor(),
                        source,
                        None,
                    )
                    .await;
                st.store.count_write(p.subject_id()).await?;
                let body = json!({
                    "cursor": sha,
                    "written": written,
                    "deleted": deletes.iter().map(|(path, _)| path.as_str()).collect::<Vec<_>>(),
                });
                if let Some(key) = &idem_key {
                    st.store
                        .save_idempotent(p.subject_id(), key, &request_sig, 200, &body.to_string())
                        .await?;
                }
                st.store
                    .audit(
                        &p.org.id,
                        &p.actor(),
                        "batch",
                        Some(&format!("{} files", changes.len())),
                        200,
                        Some(&sha),
                    )
                    .await;
                return Ok(json_response(StatusCode::OK, body));
            }
            CommitOutcome::NotFastForward => {
                let base = 100u64 << attempt;
                let jitter = rand::random::<u64>() % (base / 2 + 1);
                tokio::time::sleep(Duration::from_millis(base / 2 + jitter)).await;
            }
        }
    }
    Err(ApiError::Busy { retry_after: 5 })
}

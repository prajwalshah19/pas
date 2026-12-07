//! The filesystem API: `ls`, `cat`, write, `rm`, `mv` over HTTP, plus the browser edit form.
//!
//! Any file type is accepted. Bytes are stored and returned untouched: PAS never opens,
//! parses, renders, or executes them. Binaries are only ever served as downloads
//! (`application/octet-stream`, `Content-Disposition: attachment`, `nosniff`); text is
//! always served as plain text, never as HTML.

use crate::auth::{Principal, Who};
use crate::error::{ApiError, ApiResult};
use crate::policy::{ProposedChange, Quorum};
use crate::repo::{
    Author, Change, CommitOutcome, Entry, EntryKind, FileBlob, RepoRef, as_text, git_blob_sha,
};
use crate::review::StageItem;
use crate::state::Shared;
use crate::store::ReviewOp;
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
use std::collections::{HashMap, HashSet};

const MAX_CAS_ATTEMPTS: u32 = 5;

#[derive(Deserialize, Default)]
pub struct FsQuery {
    pub format: Option<String>,
    pub mv: Option<String>,
    /// `?raw=1`: the file's exact bytes (always a download for binaries).
    pub raw: Option<String>,
}

/// Checked repo byte-budget check (safe against subtraction underflow and addition overflow).
pub fn fits_repo_budget(current_total: u64, replaced: u64, added: u64) -> bool {
    current_total
        .saturating_sub(replaced)
        .checked_add(added)
        .is_some_and(|next| next <= MAX_REPO_BYTES)
}

fn repo_too_large_err() -> ApiError {
    ApiError::TooLarge(format!(
        "the memory is limited to {} MB in total",
        MAX_REPO_BYTES / (1024 * 1024)
    ))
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

    let file_path = if is_dir {
        None
    } else {
        MemPath::parse(&raw, PathKind::File).ok()
    };
    let resp = match file_path {
        Some(path) => serve_file(&st, &p, &repo, &head, &path, fmt, q.raw.as_deref()).await?,
        None => serve_dir(&st, &p, &repo, &head, &raw, fmt).await?,
    };
    let resp = with_pending_reviews_header(&st, &p, resp).await;
    Ok(with_cursor(resp, &head))
}

async fn serve_file(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    head: &str,
    path: &MemPath,
    fmt: Fmt,
    raw_q: Option<&str>,
) -> ApiResult<Response> {
    let Some(blob) = st.backend.read_file(repo, head, path.as_str()).await? else {
        st.store
            .audit(
                &p.org.id,
                &p.actor(),
                "read",
                Some(path.as_str()),
                404,
                Some(head),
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
            Some(head),
        )
        .await;
    let sha = blob.sha.clone();
    let wants_raw = raw_q.is_some_and(|v| v != "0");
    let mut resp = match (blob.text().map(str::to_owned), fmt) {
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
        (None, Fmt::Html) if !wants_raw => {
            Html(views::binary_view(path.as_str(), blob.bytes.len(), &sha, head).into_string())
                .into_response()
        }
        (None, _) => download(path, blob),
        (Some(t), _) if wants_raw => text(t, text_content_type(path)),
        (Some(t), Fmt::Json) => {
            Json(json!({ "path": path.as_str(), "sha": sha, "content": t, "cursor": head }))
                .into_response()
        }
        (Some(t), Fmt::Html) => {
            Html(views::file_view(path.as_str(), &t, &sha, head).into_string()).into_response()
        }
        (Some(t), Fmt::Text) => text(t, text_content_type(path)),
    };
    if let Ok(v) = format!("\"{sha}\"").parse() {
        resp.headers_mut().insert(header::ETAG, v);
    }
    Ok(resp)
}

async fn serve_dir(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    head: &str,
    raw: &str,
    fmt: Fmt,
) -> ApiResult<Response> {
    let dir = MemPath::parse(raw, PathKind::Dir)?;
    let Some(entries) = st.backend.list_dir(repo, head, dir.as_str()).await? else {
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
            Some(head),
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
        Fmt::Html => {
            Html(views::listing(dir.as_str(), &entries, head).into_string()).into_response()
        }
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
    Ok(resp)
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

// ---- writes (shared helpers) ----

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
    if let Some(s) = st.size_cache.get(&key) {
        return Ok(s);
    }
    let total: u64 = st
        .backend
        .list_all(repo, head)
        .await?
        .iter()
        .map(|e| e.size)
        .sum();
    st.size_cache.insert(key, total, std::mem::size_of::<u64>());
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

fn today_utc(now: i64) -> String {
    crate::views::fmt_time(now)
        .get(..10)
        .unwrap_or("1970-01-01")
        .to_owned()
}

/// Check idempotency replay and hourly write rate limit. Returns `Some(cached)` on replay.
async fn check_idempotency_and_rate(
    st: &Shared,
    p: &Principal,
    idem_key: Option<&str>,
    request_sig: &str,
) -> ApiResult<Option<(StatusCode, Value)>> {
    if let Some(key) = idem_key {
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
            return Ok(Some((
                status,
                serde_json::from_str(&body).unwrap_or(Value::Null),
            )));
        }
    }
    if st.store.writes_this_hour(p.subject_id()).await? >= st.cfg.writes_per_hour {
        let now = st.now().max(0);
        return Err(ApiError::RateLimited {
            retry_after: (3600 - now % 3600) as u64,
        });
    }
    Ok(None)
}

async fn save_idempotency_if_key(
    st: &Shared,
    p: &Principal,
    idem_key: Option<&str>,
    request_sig: &str,
    status: StatusCode,
    body: &Value,
) -> ApiResult<()> {
    if let Some(key) = idem_key {
        st.store
            .save_idempotent(
                p.subject_id(),
                key,
                request_sig,
                status.as_u16() as i64,
                &body.to_string(),
            )
            .await?;
    }
    Ok(())
}

/// Returns `Some((reasons, quorum, bulk))` when an agent write must stage for peer review.
async fn resolve_peer_quorum(
    st: &Shared,
    p: &Principal,
    proposed: &[ProposedChange<'_>],
) -> ApiResult<Option<(Vec<String>, Quorum, bool)>> {
    let reasons = crate::policy::review_reasons(&p.who, proposed);
    if reasons.is_empty() {
        return Ok(None);
    }
    let Who::Agent {
        id: author_id,
        provider: author_provider,
        ..
    } = &p.who
    else {
        unreachable!("policy::review_reasons always returns empty for Owner");
    };
    let peers = st.store.active_peers(&p.org.id, author_id).await?;
    let peer_providers: Vec<&str> = peers.iter().map(|a| a.provider.as_str()).collect();
    let bulk = crate::policy::is_bulk_destructive(proposed);
    Ok(
        crate::policy::quorum_for_peers(author_provider, &peer_providers, bulk)
            .map(|q| (reasons, q, bulk)),
    )
}

fn agent_trailer(p: &Principal) -> String {
    match &p.who {
        Who::Owner => format!("PAS-Owner: {}", p.org.id),
        Who::Agent { id, .. } => format!("PAS-Agent: {id}"),
    }
}

async fn record_direct_commit(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    sha: &str,
    action: &str,
    audit_path: &str,
    status: StatusCode,
) -> ApiResult<()> {
    let (agent_id, source) = match &p.who {
        Who::Owner => (None, "owner"),
        Who::Agent { id, .. } => (Some(id.as_str()), "direct"),
    };
    st.store
        .record_commit(
            &p.org.id,
            repo.repo_id,
            sha,
            agent_id,
            &p.actor(),
            source,
            None,
        )
        .await;
    st.store.count_write(p.subject_id()).await?;
    st.store
        .audit(
            &p.org.id,
            &p.actor(),
            action,
            Some(audit_path),
            status.as_u16(),
            Some(sha),
        )
        .await;
    Ok(())
}

// ---- single write ----

struct PreparedSingle {
    op: WriteOp,
    masked: Vec<crate::secrets::Masked>,
    frontmatter_filled: Vec<&'static str>,
    request_sig: String,
    proposer_reason: Option<String>,
}

fn check_single_path_policy(p: &Principal, path: &MemPath, op: &WriteOp) -> ApiResult<()> {
    match op {
        WriteOp::Put(_) => crate::policy::check_agent_write_paths(&p.who, &[path.as_str()]),
        WriteOp::Delete => crate::policy::check_agent_paths(&p.who, &[path.as_str()]),
        WriteOp::Move(to) => crate::policy::check_agent_paths(&p.who, &[path.as_str()])
            .and_then(|_| crate::policy::check_agent_write_paths(&p.who, &[to.as_str()])),
    }
}

async fn prepare_single_write(
    st: &Shared,
    p: &Principal,
    path: &MemPath,
    op: WriteOp,
    proposer_reason: Option<String>,
) -> ApiResult<PreparedSingle> {
    if let Err(e) = check_single_path_policy(p, path, &op) {
        st.store
            .audit(
                &p.org.id,
                &p.actor(),
                op.verb(),
                Some(path.as_str()),
                e.status().as_u16(),
                None,
            )
            .await;
        return Err(e);
    }
    let (op, masked, frontmatter_filled) = match op {
        WriteOp::Put(content) => match prepare_content(content) {
            Ok((content, masked)) => {
                let (content, fm) = if matches!(p.who, Who::Agent { .. }) {
                    crate::policy::ensure_frontmatter(
                        path.as_str(),
                        &p.actor(),
                        &today_utc(st.now()),
                        content,
                    )
                } else {
                    (content, Vec::new())
                };
                (WriteOp::Put(content), masked, fm)
            }
            Err(e) => {
                st.store
                    .audit(
                        &p.org.id,
                        &p.actor(),
                        "put",
                        Some(path.as_str()),
                        e.status().as_u16(),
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
    Ok(PreparedSingle {
        op,
        masked,
        frontmatter_filled,
        request_sig,
        proposer_reason: sanitize_reason(proposer_reason),
    })
}

struct SinglePlan<'a> {
    changes: Vec<Change>,
    created: bool,
    summary: String,
    proposed: Vec<ProposedChange<'a>>,
    stage_items: Vec<StageItem>,
    review_extra: serde_json::Map<String, Value>,
}

enum SingleEval<'a> {
    NoOp(Value),
    Apply(SinglePlan<'a>),
}

async fn evaluate_single_against_head<'a>(
    st: &Shared,
    repo: &RepoRef,
    head: &str,
    path: &'a MemPath,
    prep: &'a PreparedSingle,
    current: Option<&FileBlob>,
) -> ApiResult<SingleEval<'a>> {
    match &prep.op {
        WriteOp::Put(content) => {
            if let Some(c) = current
                && &c.bytes == content
            {
                return Ok(SingleEval::NoOp(json!({
                    "path": path.as_str(), "sha": c.sha, "cursor": head,
                    "unchanged": true, "masked": prep.masked
                })));
            }
            let old = current.map(|c| c.bytes.len() as u64).unwrap_or(0);
            let total = repo_size(st, repo, head).await?;
            if !fits_repo_budget(total, old, content.len() as u64) {
                return Err(repo_too_large_err());
            }
            let mut extra = serde_json::Map::new();
            extra.insert("path".into(), json!(path.as_str()));
            extra.insert("sha".into(), json!(git_blob_sha(content)));
            extra.insert("binary".into(), json!(as_text(content).is_none()));
            extra.insert("masked".into(), json!(prep.masked));
            extra.insert("frontmatter_filled".into(), json!(prep.frontmatter_filled));
            let created = current.is_none();
            Ok(SingleEval::Apply(SinglePlan {
                changes: vec![Change {
                    path: path.to_string(),
                    content: Some(content.clone()),
                }],
                created,
                summary: format!("put {path}"),
                proposed: vec![ProposedChange {
                    path: path.as_str(),
                    is_delete: false,
                    is_move: false,
                    existed_before: !created,
                }],
                stage_items: vec![StageItem {
                    path: path.to_string(),
                    from_path: None,
                    op: if created {
                        ReviewOp::Create
                    } else {
                        ReviewOp::Modify
                    },
                    base_sha: current.map(|c| c.sha.clone()),
                    content: Some(content.clone()),
                    masked: prep.masked.clone(),
                }],
                review_extra: extra,
            }))
        }
        WriteOp::Delete => evaluate_single_delete(path, current),
        WriteOp::Move(to) => evaluate_single_move(st, repo, head, path, to, current).await,
    }
}

fn evaluate_single_delete<'a>(
    path: &'a MemPath,
    current: Option<&FileBlob>,
) -> ApiResult<SingleEval<'a>> {
    let Some(cur) = current else {
        return Err(ApiError::NotFound);
    };
    let mut extra = serde_json::Map::new();
    extra.insert("path".into(), json!(path.as_str()));
    Ok(SingleEval::Apply(SinglePlan {
        changes: vec![Change {
            path: path.to_string(),
            content: None,
        }],
        created: false,
        summary: format!("delete {path}"),
        proposed: vec![ProposedChange {
            path: path.as_str(),
            is_delete: true,
            is_move: false,
            existed_before: true,
        }],
        stage_items: vec![StageItem {
            path: path.to_string(),
            from_path: None,
            op: ReviewOp::Delete,
            base_sha: Some(cur.sha.clone()),
            content: None,
            masked: Vec::new(),
        }],
        review_extra: extra,
    }))
}

async fn evaluate_single_move<'a>(
    st: &Shared,
    repo: &RepoRef,
    head: &str,
    path: &'a MemPath,
    to: &'a MemPath,
    current: Option<&FileBlob>,
) -> ApiResult<SingleEval<'a>> {
    let Some(cur) = current else {
        return Err(ApiError::NotFound);
    };
    if st
        .backend
        .read_file(repo, head, to.as_str())
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict(format!("{to} already exists")));
    }
    let mut extra = serde_json::Map::new();
    extra.insert("path".into(), json!(to.as_str()));
    extra.insert("from".into(), json!(path.as_str()));
    Ok(SingleEval::Apply(SinglePlan {
        changes: vec![
            Change {
                path: to.to_string(),
                content: Some(cur.bytes.clone()),
            },
            Change {
                path: path.to_string(),
                content: None,
            },
        ],
        created: false,
        summary: format!("mv {path} -> {to}"),
        proposed: vec![
            ProposedChange {
                path: to.as_str(),
                is_delete: false,
                is_move: true,
                existed_before: false,
            },
            ProposedChange {
                path: path.as_str(),
                is_delete: true,
                is_move: true,
                existed_before: true,
            },
        ],
        stage_items: vec![
            StageItem {
                path: to.to_string(),
                from_path: Some(path.to_string()),
                op: ReviewOp::MoveTo,
                base_sha: None,
                content: Some(cur.bytes.clone()),
                masked: Vec::new(),
            },
            StageItem {
                path: path.to_string(),
                from_path: None,
                op: ReviewOp::MoveFrom,
                base_sha: Some(cur.sha.clone()),
                content: None,
                masked: Vec::new(),
            },
        ],
        review_extra: extra,
    }))
}

fn single_commit_body(
    path: &MemPath,
    prep: &PreparedSingle,
    created: bool,
    sha: &str,
) -> (StatusCode, Value) {
    match &prep.op {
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
                "masked": prep.masked,
                "frontmatter_filled": prep.frontmatter_filled,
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
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_single_write_attempt(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    path: &MemPath,
    prep: &PreparedSingle,
    expected: Option<&str>,
    idem_key: Option<&str>,
    author: &Author,
    trailer: &str,
) -> ApiResult<Option<(StatusCode, Value)>> {
    let head = st.backend.head(repo, true).await?;
    let current = st.backend.read_file(repo, &head, path.as_str()).await?;
    if let Some(want) = expected
        && current.as_ref().map(|c| c.sha.as_str()) != Some(want)
    {
        st.store
            .audit(
                &p.org.id,
                &p.actor(),
                prep.op.verb(),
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
    let plan =
        match evaluate_single_against_head(st, repo, &head, path, prep, current.as_ref()).await? {
            SingleEval::NoOp(v) => return Ok(Some((StatusCode::OK, v))),
            SingleEval::Apply(plan) => plan,
        };
    let message = format!("{}: {}\n\n{trailer}", p.display_name(), plan.summary);
    if let Some((reasons, quorum, bulk)) = resolve_peer_quorum(st, p, &plan.proposed).await? {
        let (status, body) = crate::review::enqueue(
            st,
            p,
            repo,
            &head,
            prep.op.verb(),
            &plan.summary,
            &reasons,
            quorum,
            bulk,
            prep.proposer_reason.as_deref(),
            &message,
            &plan.stage_items,
            plan.review_extra,
        )
        .await?;
        save_idempotency_if_key(st, p, idem_key, &prep.request_sig, status, &body).await?;
        return Ok(Some((status, body)));
    }
    assert!(!plan.changes.is_empty(), "direct write must have changes");
    match st
        .backend
        .commit(repo, &head, &plan.changes, author, &message)
        .await?
    {
        CommitOutcome::Committed(sha) => {
            let (status, body) = single_commit_body(path, prep, plan.created, &sha);
            record_direct_commit(st, p, repo, &sha, prep.op.verb(), path.as_str(), status).await?;
            save_idempotency_if_key(st, p, idem_key, &prep.request_sig, status, &body).await?;
            Ok(Some((status, body)))
        }
        CommitOutcome::NotFastForward => Ok(None),
    }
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
    let repo = p.repo()?;
    let prep = prepare_single_write(st, p, path, op, proposer_reason).await?;
    if let Some(replay) =
        check_idempotency_and_rate(st, p, idem_key.as_deref(), &prep.request_sig).await?
    {
        return Ok(replay);
    }

    let author = p.author(&st.cfg.host());
    let trailer = agent_trailer(p);
    for attempt in 0..MAX_CAS_ATTEMPTS {
        if let Some(res) = try_single_write_attempt(
            st,
            p,
            &repo,
            path,
            &prep,
            expected.as_deref(),
            idem_key.as_deref(),
            &author,
            &trailer,
        )
        .await?
        {
            return Ok(res);
        }
        tokio::time::sleep(st.backoff.delay(attempt)).await;
    }
    Err(ApiError::Busy { retry_after: 5 })
}

// ---- HTTP handlers ----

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

fn render_queued_html(path: &MemPath, body: &Value) -> Response {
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
    let page = views::review_queued(path.as_str(), review_id, status_url, &reasons, &masked);
    (StatusCode::ACCEPTED, Html(page.into_string())).into_response()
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
    let attempted = form.content.unwrap_or_default().replace("\r\n", "\n");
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
        Ok((StatusCode::ACCEPTED, body)) => Ok(render_queued_html(&path, &body)),
        Ok((status, body)) if body["masked"].as_array().is_some_and(|v| !v.is_empty()) => {
            Ok(json_response(status, body))
        }
        Ok(_) if is_put => Ok(see_other(&format!("/fs/{path}"))),
        Ok(_) => Ok(see_other(
            &format!("/fs/{}/", path.parent()).replace("//", "/"),
        )),
        Err(ApiError::PreconditionFailed { sha, content }) => {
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
    pub content: Option<String>,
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
    pub message: Option<String>,
}

pub const BATCH_MAX_ITEMS: usize = 100;
pub const BATCH_MAX_BINARIES: usize = 25;
pub const BATCH_MAX_BYTES: usize = 30 * 1024 * 1024;

struct PreparedBatchWrite {
    path: MemPath,
    bytes: Vec<u8>,
    if_match: Option<String>,
    masked: Vec<crate::secrets::Masked>,
    fm_filled: Vec<&'static str>,
}

struct PreparedBatch {
    writes: Vec<PreparedBatchWrite>,
    deletes: Vec<(MemPath, Option<String>)>,
    total_bytes: u64,
    request_sig: String,
    commit_message: String,
    proposer_reason: Option<String>,
    written_json: Vec<Value>,
}

fn decode_batch_bytes(path: &MemPath, w: &BatchWrite) -> ApiResult<Vec<u8>> {
    use base64::Engine;
    match (&w.content, &w.content_base64) {
        (Some(t), None) => Ok(t.as_bytes().to_vec()),
        (None, Some(b)) => base64::engine::general_purpose::STANDARD
            .decode(b.trim())
            .map_err(|_| {
                ApiError::Unprocessable(format!("{path}: content_base64 isn't valid base64"))
            }),
        _ => Err(ApiError::Unprocessable(format!(
            "{path}: give exactly one of content or content_base64"
        ))),
    }
}

async fn prepare_batch(
    st: &Shared,
    p: &Principal,
    req: BatchRequest,
    header_reason: Option<String>,
) -> ApiResult<PreparedBatch> {
    let n = req.writes.len().saturating_add(req.deletes.len());
    if n == 0 {
        return Err(ApiError::Unprocessable("nothing to write".into()));
    }
    if n > BATCH_MAX_ITEMS {
        return Err(ApiError::Unprocessable(format!(
            "at most {BATCH_MAX_ITEMS} files per batch"
        )));
    }
    let today = today_utc(st.now());
    let actor = p.actor();
    let mut writes = Vec::with_capacity(req.writes.len());
    let mut total = 0usize;
    let mut binaries = 0usize;
    for w in req.writes {
        let path = MemPath::parse(&w.path, PathKind::File)?;
        let raw_bytes = decode_batch_bytes(&path, &w)?;
        let (bytes, masked) = prepare_content(raw_bytes).map_err(|e| match e {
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
        total = total.saturating_add(bytes.len());
        writes.push(PreparedBatchWrite {
            path,
            bytes,
            if_match: w.if_match.map(|m| m.trim_matches('"').to_owned()),
            masked,
            fm_filled,
        });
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
    let deletes: Vec<(MemPath, Option<String>)> = req
        .deletes
        .into_iter()
        .map(|d| {
            Ok((
                MemPath::parse(&d.path, PathKind::File)?,
                d.if_match.map(|m| m.trim_matches('"').to_owned()),
            ))
        })
        .collect::<ApiResult<_>>()?;
    validate_batch_paths(st, p, &writes, &deletes).await?;
    Ok(finalize_prepared_batch(
        p,
        writes,
        deletes,
        total as u64,
        req.message,
        header_reason,
    ))
}

async fn validate_batch_paths(
    st: &Shared,
    p: &Principal,
    writes: &[PreparedBatchWrite],
    deletes: &[(MemPath, Option<String>)],
) -> ApiResult<()> {
    let mut seen = HashSet::new();
    for path in writes
        .iter()
        .map(|w| &w.path)
        .chain(deletes.iter().map(|d| &d.0))
    {
        if !seen.insert(path.as_str()) {
            return Err(ApiError::Unprocessable(format!(
                "{path} appears twice in the batch"
            )));
        }
    }
    let write_paths: Vec<&str> = writes.iter().map(|w| w.path.as_str()).collect();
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
    Ok(())
}

fn finalize_prepared_batch(
    p: &Principal,
    writes: Vec<PreparedBatchWrite>,
    deletes: Vec<(MemPath, Option<String>)>,
    total_bytes: u64,
    req_message: Option<String>,
    header_reason: Option<String>,
) -> PreparedBatch {
    let n = writes.len() + deletes.len();
    let mut sig_parts: Vec<String> = writes
        .iter()
        .map(|w| format!("W:{}:{}", w.path, git_blob_sha(&w.bytes)))
        .chain(deletes.iter().map(|(path, _)| format!("D:{path}")))
        .collect();
    sig_parts.sort_unstable();
    let sig_hash: String = crate::crypto::sha256(sig_parts.join("\n").as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    let what: String = crate::secrets::mask(req_message.as_deref().unwrap_or_default())
        .0
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let commit_message = format!(
        "{}: batch of {} write(s), {} delete(s){}{}\n\n{}",
        p.display_name(),
        writes.len(),
        deletes.len(),
        if what.is_empty() { "" } else { ": " },
        what,
        agent_trailer(p)
    );
    let written_json = writes
        .iter()
        .map(|w| {
            json!({
                "path": w.path.as_str(),
                "sha": git_blob_sha(&w.bytes),
                "binary": as_text(&w.bytes).is_none(),
                "masked": w.masked,
                "frontmatter_filled": w.fm_filled,
            })
        })
        .collect();
    PreparedBatch {
        writes,
        deletes,
        total_bytes,
        request_sig: format!("batch {n} {sig_hash}"),
        commit_message,
        proposer_reason: sanitize_reason(req_message.or(header_reason)),
        written_json,
    }
}

enum BatchTreeCheck {
    Conflicts(Vec<Value>),
    NoOp,
    Ready {
        changes: Vec<Change>,
        eff_write_indices: Vec<usize>,
    },
}

fn check_batch_against_tree(
    prep: &PreparedBatch,
    tree: &HashMap<String, (String, u64)>,
) -> ApiResult<BatchTreeCheck> {
    let mut conflicts = Vec::new();
    for w in &prep.writes {
        let cur = tree.get(w.path.as_str()).map(|(s, _)| s);
        if w.if_match.as_ref().is_some_and(|want| cur != Some(want)) {
            conflicts.push(json!({ "path": w.path.as_str(), "sha": cur }));
        }
    }
    for (path, want) in &prep.deletes {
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
        return Ok(BatchTreeCheck::Conflicts(conflicts));
    }
    let current_total: u64 = tree.values().map(|(_, s)| *s).sum();
    let replaced: u64 = prep
        .writes
        .iter()
        .filter_map(|w| tree.get(w.path.as_str()).map(|(_, s)| *s))
        .sum();
    if !fits_repo_budget(current_total, replaced, prep.total_bytes) {
        return Err(repo_too_large_err());
    }
    let eff_write_indices: Vec<usize> = prep
        .writes
        .iter()
        .enumerate()
        .filter(|(_, w)| tree.get(w.path.as_str()).map(|(s, _)| s) != Some(&git_blob_sha(&w.bytes)))
        .map(|(i, _)| i)
        .collect();
    let mut changes: Vec<Change> = eff_write_indices
        .iter()
        .map(|&i| Change {
            path: prep.writes[i].path.to_string(),
            content: Some(prep.writes[i].bytes.clone()),
        })
        .collect();
    changes.extend(prep.deletes.iter().map(|(path, _)| Change {
        path: path.to_string(),
        content: None,
    }));
    if changes.is_empty() {
        return Ok(BatchTreeCheck::NoOp);
    }
    Ok(BatchTreeCheck::Ready {
        changes,
        eff_write_indices,
    })
}

fn batch_conflict_response(head: &str, conflicts: Vec<Value>) -> Response {
    let resp = (
        StatusCode::PRECONDITION_FAILED,
        Json(json!({ "error": {
            "code": "precondition_failed",
            "message": "some files changed since you read them; re-read them, redo those edits, and resend",
            "conflicts": conflicts,
        }})),
    )
        .into_response();
    with_cursor(resp, head)
}

fn build_batch_stage_items(
    prep: &PreparedBatch,
    tree: &HashMap<String, (String, u64)>,
    eff_write_indices: &[usize],
) -> Vec<StageItem> {
    let mut items: Vec<StageItem> = eff_write_indices
        .iter()
        .map(|&i| {
            let w = &prep.writes[i];
            let base_sha = tree.get(w.path.as_str()).map(|(s, _)| s.clone());
            StageItem {
                path: w.path.to_string(),
                from_path: None,
                op: if base_sha.is_some() {
                    ReviewOp::Modify
                } else {
                    ReviewOp::Create
                },
                base_sha,
                content: Some(w.bytes.clone()),
                masked: w.masked.clone(),
            }
        })
        .collect();
    items.extend(prep.deletes.iter().map(|(path, _)| StageItem {
        path: path.to_string(),
        from_path: None,
        op: ReviewOp::Delete,
        base_sha: tree.get(path.as_str()).map(|(s, _)| s.clone()),
        content: None,
        masked: Vec::new(),
    }));
    items
}

async fn maybe_enqueue_batch(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    head: &str,
    prep: &PreparedBatch,
    tree: &HashMap<String, (String, u64)>,
    eff_write_indices: &[usize],
) -> ApiResult<Option<(StatusCode, Value)>> {
    let mut proposed: Vec<ProposedChange<'_>> = eff_write_indices
        .iter()
        .map(|&i| ProposedChange {
            path: prep.writes[i].path.as_str(),
            is_delete: false,
            is_move: false,
            existed_before: tree.contains_key(prep.writes[i].path.as_str()),
        })
        .collect();
    proposed.extend(prep.deletes.iter().map(|(path, _)| ProposedChange {
        path: path.as_str(),
        is_delete: true,
        is_move: false,
        existed_before: true,
    }));
    let Some((reasons, quorum, bulk)) = resolve_peer_quorum(st, p, &proposed).await? else {
        return Ok(None);
    };
    let stage_items = build_batch_stage_items(prep, tree, eff_write_indices);
    let mut extra = serde_json::Map::new();
    extra.insert("written".into(), json!(prep.written_json));
    extra.insert(
        "deleted".into(),
        json!(
            prep.deletes
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>()
        ),
    );
    let summary = format!(
        "batch of {} write(s), {} delete(s)",
        eff_write_indices.len(),
        prep.deletes.len()
    );
    let res = crate::review::enqueue(
        st,
        p,
        repo,
        head,
        "batch",
        &summary,
        &reasons,
        quorum,
        bulk,
        prep.proposer_reason.as_deref(),
        &prep.commit_message,
        &stage_items,
        extra,
    )
    .await?;
    Ok(Some(res))
}

async fn try_batch_attempt(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    prep: &PreparedBatch,
    idem_key: Option<&str>,
    author: &Author,
) -> ApiResult<Option<Response>> {
    let head = st.backend.head(repo, true).await?;
    let tree: HashMap<String, (String, u64)> = st
        .backend
        .list_all(repo, &head)
        .await?
        .into_iter()
        .map(|e| (e.path, (e.sha, e.size)))
        .collect();
    let (changes, eff_write_indices) = match check_batch_against_tree(prep, &tree)? {
        BatchTreeCheck::Conflicts(c) => {
            st.store
                .audit(&p.org.id, &p.actor(), "batch", None, 412, Some(&head))
                .await;
            return Ok(Some(batch_conflict_response(&head, c)));
        }
        BatchTreeCheck::NoOp => {
            let body = json!({
                "cursor": head, "unchanged": true, "written": prep.written_json, "deleted": []
            });
            return Ok(Some(json_response(StatusCode::OK, body)));
        }
        BatchTreeCheck::Ready {
            changes,
            eff_write_indices,
        } => (changes, eff_write_indices),
    };
    if let Some((status, body)) =
        maybe_enqueue_batch(st, p, repo, &head, prep, &tree, &eff_write_indices).await?
    {
        save_idempotency_if_key(st, p, idem_key, &prep.request_sig, status, &body).await?;
        return Ok(Some(json_response(status, body)));
    }
    assert!(!changes.is_empty(), "batch commit must have changes");
    match st
        .backend
        .commit(repo, &head, &changes, author, &prep.commit_message)
        .await?
    {
        CommitOutcome::Committed(sha) => {
            let body = json!({
                "cursor": sha,
                "written": prep.written_json,
                "deleted": prep.deletes.iter().map(|(path, _)| path.as_str()).collect::<Vec<_>>(),
            });
            let audit_label = format!("{} files", changes.len());
            record_direct_commit(st, p, repo, &sha, "batch", &audit_label, StatusCode::OK).await?;
            save_idempotency_if_key(st, p, idem_key, &prep.request_sig, StatusCode::OK, &body)
                .await?;
            Ok(Some(json_response(StatusCode::OK, body)))
        }
        CommitOutcome::NotFastForward => Ok(None),
    }
}

/// `POST /batch`: many file writes and deletes as one commit (all or nothing). Counts as
/// one write for rate limits. Meant for imports and multi-file updates.
pub async fn batch(
    State(st): State<Shared>,
    p: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    p.check_csrf(header_str(&headers, "x-csrf").as_deref())?;
    let req: BatchRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("expected JSON {{writes, deletes}}: {e}")))?;
    let repo = p.repo()?;
    let prep = prepare_batch(&st, &p, req, header_str(&headers, "x-reason")).await?;
    let idem_key = header_str(&headers, "idempotency-key");
    if let Some((status, body)) =
        check_idempotency_and_rate(&st, &p, idem_key.as_deref(), &prep.request_sig).await?
    {
        return Ok(json_response(status, body));
    }

    let author = p.author(&st.cfg.host());
    for attempt in 0..MAX_CAS_ATTEMPTS {
        if let Some(resp) =
            try_batch_attempt(&st, &p, &repo, &prep, idem_key.as_deref(), &author).await?
        {
            return Ok(resp);
        }
        tokio::time::sleep(st.backoff.delay(attempt)).await;
    }
    Err(ApiError::Busy { retry_after: 5 })
}

//! The filesystem API: `GET /fs/*`, `PUT /fs/*`, `POST /batch` (writes, deletes, moves),
//! and the browser edit form (`GET/POST /edit/*`).
//!
//! All mutations funnel through one unified batch pipeline with conditional preconditions
//! (`If-Match` for edits, `If-None-Match: *` for creates), secret masking, canonical layout
//! enforcement, review queueing for protected paths/deletes/moves, and CAS commits on `main`.

use crate::auth::{Principal, Who};
use crate::error::{ApiError, ApiResult};
use crate::policy::ProposedChange;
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
pub const BATCH_MAX_ITEMS: usize = 100;
pub const BATCH_MAX_BINARIES: usize = 25;
pub const BATCH_MAX_BYTES: usize = 30 * 1024 * 1024;

#[derive(Deserialize, Default)]
pub struct FsQuery {
    pub format: Option<String>,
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

fn file_path(uri: &Uri, prefix: &str) -> ApiResult<MemPath> {
    let (raw, _) = raw_path(uri, prefix)?;
    MemPath::parse(&raw, PathKind::File)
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

    let path = if is_dir {
        None
    } else {
        MemPath::parse(&raw, PathKind::File).ok()
    };
    let resp = match path {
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
            "path": path.as_str(), "sha": sha, "size": blob.bytes.len(), "binary": true,
            "download": format!("/fs/{path}?raw=1"), "text_copy": format!("/fs/{path}.md"),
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

// ---- conditional preconditions & content prep ----

#[derive(Debug, Clone, PartialEq, Eq)]
enum Precondition {
    Match(String),
    NoneMatch,
}

fn parse_precondition(
    label: &str,
    if_match_val: Option<String>,
    if_none_match_val: Option<String>,
) -> ApiResult<Precondition> {
    let im = if_match_val
        .map(|s| s.trim().trim_matches('"').to_owned())
        .filter(|s| !s.is_empty());
    let inm = if_none_match_val
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    match (im, inm) {
        (Some(_), Some(_)) => Err(ApiError::BadRequest(format!(
            "{label}: send either if_match or if_none_match, not both"
        ))),
        (None, None) => Err(ApiError::PreconditionRequired(format!(
            "{label}: send If-Match with the current ETag to edit, or If-None-Match: * to create"
        ))),
        (Some(sha), None) if sha == "*" => Err(ApiError::BadRequest(format!(
            "{label}: If-Match must be the file's ETag, not *"
        ))),
        (Some(sha), None) => Ok(Precondition::Match(sha)),
        (None, Some(v)) if v == "*" => Ok(Precondition::NoneMatch),
        (None, Some(_)) => Err(ApiError::BadRequest(format!(
            "{label}: If-None-Match only supports *"
        ))),
    }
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
            .take(300)
            .collect::<String>()
    })
    .filter(|s| !s.is_empty())
}

/// Checks per-file size limits and masks known provider credentials in UTF-8 text.
fn prepare_content(bytes: Vec<u8>) -> ApiResult<(Vec<u8>, Vec<crate::secrets::Masked>)> {
    match as_text(&bytes) {
        Some(_) if bytes.len() > MAX_TEXT_BYTES => Err(ApiError::TooLarge(format!(
            "text files are limited to {} MB (split bigger ones)",
            MAX_TEXT_BYTES / (1024 * 1024)
        ))),
        Some(text) => {
            let (masked_text, masked) = crate::secrets::mask(text);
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

fn agent_trailer(p: &Principal) -> String {
    match &p.who {
        Who::Owner => format!("PAS-Owner: {}", p.org.id),
        Who::Agent { id, .. } => format!("PAS-Agent: {id}"),
    }
}

async fn check_rate_limit(st: &Shared, p: &Principal) -> ApiResult<()> {
    if st.store.writes_this_hour(p.subject_id()).await? >= st.cfg.writes_per_hour {
        let retry_after = (3600 - (st.now() % 3600)).max(1) as u64;
        return Err(ApiError::RateLimited { retry_after });
    }
    Ok(())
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

// ---- unified batch pipeline ----

#[derive(Deserialize)]
pub struct BatchWrite {
    pub path: String,
    pub content: Option<String>,
    pub content_base64: Option<String>,
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
}

#[derive(Deserialize)]
pub struct BatchDelete {
    pub path: String,
    pub if_match: Option<String>,
}

#[derive(Deserialize)]
pub struct BatchMove {
    pub from: String,
    pub to: String,
    pub if_match: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct BatchRequest {
    #[serde(default)]
    pub writes: Vec<BatchWrite>,
    #[serde(default)]
    pub deletes: Vec<BatchDelete>,
    #[serde(default)]
    pub moves: Vec<BatchMove>,
    pub message: Option<String>,
}

struct PreparedWrite {
    path: MemPath,
    bytes: Vec<u8>,
    precondition: Precondition,
    masked: Vec<crate::secrets::Masked>,
}

struct PreparedMove {
    from: MemPath,
    to: MemPath,
    if_match: Option<String>,
}

struct PreparedBatch {
    writes: Vec<PreparedWrite>,
    deletes: Vec<(MemPath, Option<String>)>,
    moves: Vec<PreparedMove>,
    action: &'static str,
    audit_path: String,
    summary: String,
    commit_message: String,
    proposer_reason: Option<String>,
    written_json: Vec<Value>,
}

#[derive(Clone, Copy)]
enum ResponseShape {
    Batch,
    SinglePut,
    SingleDelete,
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

fn check_batch_paths_and_dupes(
    p: &Principal,
    writes: &[PreparedWrite],
    deletes: &[(MemPath, Option<String>)],
    moves: &[PreparedMove],
) -> ApiResult<()> {
    let mut seen = HashSet::new();
    let mut insert = |path: &MemPath| {
        if !seen.insert(path.as_str().to_owned()) {
            return Err(ApiError::Unprocessable(format!(
                "{path}: listed more than once in the batch"
            )));
        }
        Ok(())
    };
    for w in writes {
        insert(&w.path)?;
    }
    for (d, _) in deletes {
        insert(d)?;
    }
    for m in moves {
        if m.from == m.to {
            return Err(ApiError::Unprocessable(
                "source and target are the same".into(),
            ));
        }
        insert(&m.from)?;
        insert(&m.to)?;
    }
    let write_targets: Vec<&str> = writes
        .iter()
        .map(|w| w.path.as_str())
        .chain(moves.iter().map(|m| m.to.as_str()))
        .collect();
    let touch_targets: Vec<&str> = deletes
        .iter()
        .map(|(d, _)| d.as_str())
        .chain(moves.iter().map(|m| m.from.as_str()))
        .collect();
    crate::policy::check_agent_write_paths(&p.who, &write_targets)?;
    crate::policy::check_agent_paths(&p.who, &touch_targets)?;
    Ok(())
}

fn build_prepared_batch(
    p: &Principal,
    writes: Vec<PreparedWrite>,
    deletes: Vec<(MemPath, Option<String>)>,
    moves: Vec<PreparedMove>,
    action: &'static str,
    message: Option<String>,
) -> PreparedBatch {
    let n = writes.len() + deletes.len() + moves.len();
    let summary = match action {
        "put" => format!("put {}", writes[0].path),
        "delete" => format!("delete {}", deletes[0].0),
        _ => format!(
            "batch of {} write(s), {} delete(s), {} move(s)",
            writes.len(),
            deletes.len(),
            moves.len()
        ),
    };
    let audit_path = match action {
        "put" => writes[0].path.to_string(),
        "delete" => deletes[0].0.to_string(),
        _ => format!("{n} files"),
    };
    let what: String = message
        .as_deref()
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(120)
        .collect();
    let commit_message = if what.is_empty() {
        format!("{}: {summary}\n\n{}", p.display_name(), agent_trailer(p))
    } else {
        format!(
            "{}: {summary}: {what}\n\n{}",
            p.display_name(),
            agent_trailer(p)
        )
    };
    let written_json = writes
        .iter()
        .map(|w| {
            json!({
                "path": w.path.as_str(),
                "sha": git_blob_sha(&w.bytes),
                "binary": as_text(&w.bytes).is_none(),
                "masked": w.masked,
            })
        })
        .collect();
    PreparedBatch {
        writes,
        deletes,
        moves,
        action,
        audit_path,
        summary,
        commit_message,
        proposer_reason: sanitize_reason(message),
        written_json,
    }
}

fn prepare_batch_writes(raw: Vec<BatchWrite>) -> ApiResult<Vec<PreparedWrite>> {
    let mut writes = Vec::with_capacity(raw.len());
    let mut total = 0usize;
    let mut binaries = 0usize;
    for w in raw {
        let path = MemPath::parse(&w.path, PathKind::File)?;
        let precondition =
            parse_precondition(path.as_str(), w.if_match.clone(), w.if_none_match.clone())?;
        let raw_bytes = decode_batch_bytes(&path, &w)?;
        let (bytes, masked) = prepare_content(raw_bytes).map_err(|e| match e {
            ApiError::TooLarge(m) => ApiError::TooLarge(format!("{path}: {m}")),
            other => other,
        })?;
        if as_text(&bytes).is_none() {
            binaries += 1;
        }
        total = total.saturating_add(bytes.len());
        writes.push(PreparedWrite {
            path,
            bytes,
            precondition,
            masked,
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
    Ok(writes)
}

async fn prepare_batch(
    st: &Shared,
    p: &Principal,
    req: BatchRequest,
    header_reason: Option<String>,
) -> ApiResult<PreparedBatch> {
    let n = req.writes.len() + req.deletes.len() + req.moves.len();
    if n == 0 {
        return Err(ApiError::Unprocessable("nothing to write".into()));
    }
    if n > BATCH_MAX_ITEMS {
        return Err(ApiError::Unprocessable(format!(
            "at most {BATCH_MAX_ITEMS} files per batch"
        )));
    }
    let writes = prepare_batch_writes(req.writes)?;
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
    let moves: Vec<PreparedMove> = req
        .moves
        .into_iter()
        .map(|m| {
            Ok(PreparedMove {
                from: MemPath::parse(&m.from, PathKind::File)?,
                to: MemPath::parse(&m.to, PathKind::File)?,
                if_match: m.if_match.map(|s| s.trim_matches('"').to_owned()),
            })
        })
        .collect::<ApiResult<_>>()?;
    if let Err(e) = check_batch_paths_and_dupes(p, &writes, &deletes, &moves) {
        st.store
            .audit(
                &p.org.id,
                &p.actor(),
                "batch",
                None,
                e.status().as_u16(),
                None,
            )
            .await;
        return Err(e);
    }
    Ok(build_prepared_batch(
        p,
        writes,
        deletes,
        moves,
        "batch",
        req.message.or(header_reason),
    ))
}

struct ResolvedBatch {
    changes: Vec<Change>,
    eff_write_indices: Vec<usize>,
    move_blobs: Vec<Vec<u8>>,
}

enum BatchTreeCheck {
    Conflicts(Vec<Value>),
    NoOp,
    Ready(ResolvedBatch),
}

fn check_write_precondition(w: &PreparedWrite, cur_sha: Option<&str>) -> Option<Value> {
    match &w.precondition {
        Precondition::NoneMatch if cur_sha.is_some() => Some(json!({
            "path": w.path.as_str(), "expected": Value::Null, "current": cur_sha
        })),
        Precondition::Match(want) if cur_sha != Some(want.as_str()) => Some(json!({
            "path": w.path.as_str(), "expected": want, "current": cur_sha
        })),
        _ => None,
    }
}

async fn resolve_batch_moves(
    st: &Shared,
    repo: &RepoRef,
    head: &str,
    moves: &[PreparedMove],
    tree: &HashMap<String, (String, u64)>,
    conflicts: &mut Vec<Value>,
    changes: &mut Vec<Change>,
) -> ApiResult<Vec<Vec<u8>>> {
    let mut move_blobs = Vec::with_capacity(moves.len());
    for m in moves {
        let cur = tree.get(m.from.as_str());
        let cur_sha = cur.map(|(s, _)| s.as_str());
        if let Some(want) = &m.if_match {
            if cur_sha != Some(want.as_str()) {
                conflicts
                    .push(json!({ "path": m.from.as_str(), "expected": want, "current": cur_sha }));
                continue;
            }
        } else if cur.is_none() {
            return Err(ApiError::NotFound);
        }
        if tree.contains_key(m.to.as_str()) {
            return Err(ApiError::Conflict(format!("{} already exists", m.to)));
        }
        let Some(blob) = st.backend.read_file(repo, head, m.from.as_str()).await? else {
            return Err(ApiError::NotFound);
        };
        changes.push(Change {
            path: m.to.to_string(),
            content: Some(blob.bytes.clone()),
        });
        changes.push(Change {
            path: m.from.to_string(),
            content: None,
        });
        move_blobs.push(blob.bytes);
    }
    Ok(move_blobs)
}

async fn resolve_batch_against_tree(
    st: &Shared,
    repo: &RepoRef,
    head: &str,
    prep: &PreparedBatch,
    tree: &HashMap<String, (String, u64)>,
) -> ApiResult<BatchTreeCheck> {
    let mut conflicts = Vec::new();
    let mut changes = Vec::new();
    let mut eff_write_indices = Vec::new();
    let mut replaced: u64 = 0;
    let mut added: u64 = 0;

    for (i, w) in prep.writes.iter().enumerate() {
        let cur = tree.get(w.path.as_str());
        let cur_sha = cur.map(|(s, _)| s.as_str());
        if let Some(c) = check_write_precondition(w, cur_sha) {
            conflicts.push(c);
            continue;
        }
        if cur_sha == Some(git_blob_sha(&w.bytes).as_str()) {
            continue;
        }
        replaced = replaced.saturating_add(cur.map_or(0, |(_, sz)| *sz));
        added = added.saturating_add(w.bytes.len() as u64);
        eff_write_indices.push(i);
        changes.push(Change {
            path: w.path.to_string(),
            content: Some(w.bytes.clone()),
        });
    }
    for (path, want) in &prep.deletes {
        let cur = tree.get(path.as_str());
        let cur_sha = cur.map(|(s, _)| s.as_str());
        if let Some(want) = want {
            if cur_sha != Some(want.as_str()) {
                conflicts
                    .push(json!({ "path": path.as_str(), "expected": want, "current": cur_sha }));
                continue;
            }
        } else if cur.is_none() {
            return Err(ApiError::NotFound);
        }
        if let Some((_, sz)) = cur {
            replaced = replaced.saturating_add(*sz);
            changes.push(Change {
                path: path.to_string(),
                content: None,
            });
        }
    }
    let move_blobs = resolve_batch_moves(
        st,
        repo,
        head,
        &prep.moves,
        tree,
        &mut conflicts,
        &mut changes,
    )
    .await?;

    if !conflicts.is_empty() {
        return Ok(BatchTreeCheck::Conflicts(conflicts));
    }
    if changes.is_empty() {
        return Ok(BatchTreeCheck::NoOp);
    }
    let tree_total: u64 = tree.values().map(|(_, s)| *s).sum();
    if !fits_repo_budget(tree_total, replaced, added) {
        return Err(repo_too_large_err());
    }
    Ok(BatchTreeCheck::Ready(ResolvedBatch {
        changes,
        eff_write_indices,
        move_blobs,
    }))
}

fn build_stage_items(
    prep: &PreparedBatch,
    tree: &HashMap<String, (String, u64)>,
    resolved: &ResolvedBatch,
) -> Vec<StageItem> {
    let mut items: Vec<StageItem> = resolved
        .eff_write_indices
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
    for (m, bytes) in prep.moves.iter().zip(&resolved.move_blobs) {
        items.push(StageItem {
            path: m.to.to_string(),
            from_path: Some(m.from.to_string()),
            op: ReviewOp::MoveTo,
            base_sha: None,
            content: Some(bytes.clone()),
            masked: Vec::new(),
        });
        items.push(StageItem {
            path: m.from.to_string(),
            from_path: None,
            op: ReviewOp::MoveFrom,
            base_sha: tree.get(m.from.as_str()).map(|(s, _)| s.clone()),
            content: None,
            masked: Vec::new(),
        });
    }
    items
}

fn build_review_extra(
    prep: &PreparedBatch,
    shape: ResponseShape,
) -> serde_json::Map<String, Value> {
    let mut extra = serde_json::Map::new();
    match shape {
        ResponseShape::SinglePut => {
            let w = &prep.writes[0];
            extra.insert("path".into(), json!(w.path.as_str()));
            extra.insert("sha".into(), json!(git_blob_sha(&w.bytes)));
            extra.insert("binary".into(), json!(as_text(&w.bytes).is_none()));
            extra.insert("masked".into(), json!(w.masked));
        }
        ResponseShape::SingleDelete => {
            extra.insert("path".into(), json!(prep.deletes[0].0.as_str()));
        }
        ResponseShape::Batch => {
            extra.insert("written".into(), json!(prep.written_json));
            extra.insert(
                "deleted".into(),
                json!(
                    prep.deletes
                        .iter()
                        .map(|(d, _)| d.as_str())
                        .collect::<Vec<_>>()
                ),
            );
            extra.insert(
                "moved".into(),
                json!(
                    prep.moves
                        .iter()
                        .map(|m| json!({ "from": m.from.as_str(), "to": m.to.as_str() }))
                        .collect::<Vec<_>>()
                ),
            );
        }
    }
    extra
}

#[allow(clippy::too_many_arguments)]
async fn maybe_enqueue_review(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    head: &str,
    prep: &PreparedBatch,
    tree: &HashMap<String, (String, u64)>,
    resolved: &ResolvedBatch,
    shape: ResponseShape,
) -> ApiResult<Option<(StatusCode, Value)>> {
    let mut proposed: Vec<ProposedChange<'_>> = resolved
        .eff_write_indices
        .iter()
        .map(|&i| ProposedChange {
            path: prep.writes[i].path.as_str(),
            is_delete: false,
            is_move: false,
        })
        .collect();
    proposed.extend(prep.deletes.iter().map(|(path, _)| ProposedChange {
        path: path.as_str(),
        is_delete: true,
        is_move: false,
    }));
    for m in &prep.moves {
        proposed.push(ProposedChange {
            path: m.to.as_str(),
            is_delete: false,
            is_move: true,
        });
        proposed.push(ProposedChange {
            path: m.from.as_str(),
            is_delete: true,
            is_move: true,
        });
    }
    let reasons = crate::policy::review_reasons(&p.who, &proposed);
    if reasons.is_empty() {
        return Ok(None);
    }
    let stage_items = build_stage_items(prep, tree, resolved);
    let extra = build_review_extra(prep, shape);
    let res = crate::review::enqueue(
        st,
        p,
        repo,
        head,
        prep.action,
        &prep.summary,
        &reasons,
        prep.proposer_reason.as_deref(),
        &prep.commit_message,
        &stage_items,
        extra,
    )
    .await?;
    Ok(Some(res))
}

fn commit_response_body(
    prep: &PreparedBatch,
    shape: ResponseShape,
    sha: &str,
) -> (StatusCode, Value) {
    match shape {
        ResponseShape::SinglePut => {
            let w = &prep.writes[0];
            let status = if w.precondition == Precondition::NoneMatch {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            (
                status,
                json!({
                    "path": w.path.as_str(),
                    "sha": git_blob_sha(&w.bytes),
                    "binary": as_text(&w.bytes).is_none(),
                    "masked": w.masked,
                    "cursor": sha,
                }),
            )
        }
        ResponseShape::SingleDelete => (
            StatusCode::OK,
            json!({ "path": prep.deletes[0].0.as_str(), "deleted": true, "cursor": sha }),
        ),
        ResponseShape::Batch => (
            StatusCode::OK,
            json!({
                "cursor": sha,
                "written": prep.written_json,
                "deleted": prep.deletes.iter().map(|(d, _)| d.as_str()).collect::<Vec<_>>(),
                "moved": prep.moves.iter().map(|m| json!({ "from": m.from.as_str(), "to": m.to.as_str() })).collect::<Vec<_>>(),
            }),
        ),
    }
}

fn noop_response_body(
    prep: &PreparedBatch,
    shape: ResponseShape,
    head: &str,
) -> (StatusCode, Value) {
    match shape {
        ResponseShape::SinglePut => {
            let w = &prep.writes[0];
            (
                StatusCode::OK,
                json!({
                    "path": w.path.as_str(),
                    "sha": git_blob_sha(&w.bytes),
                    "cursor": head,
                    "unchanged": true,
                    "masked": w.masked,
                }),
            )
        }
        _ => (
            StatusCode::OK,
            json!({
                "cursor": head,
                "unchanged": true,
                "written": prep.written_json,
                "deleted": [],
                "moved": [],
            }),
        ),
    }
}

enum ExecuteOutcome {
    Done(StatusCode, Value),
    BatchConflict { head: String, conflicts: Vec<Value> },
}

async fn try_execute_attempt(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    prep: &PreparedBatch,
    shape: ResponseShape,
    author: &Author,
) -> ApiResult<Option<ExecuteOutcome>> {
    let head = st.backend.head(repo, true).await?;
    let tree: HashMap<String, (String, u64)> = st
        .backend
        .list_all(repo, &head)
        .await?
        .into_iter()
        .map(|e| (e.path, (e.sha, e.size)))
        .collect();
    let resolved = match resolve_batch_against_tree(st, repo, &head, prep, &tree).await? {
        BatchTreeCheck::Conflicts(conflicts) => {
            st.store
                .audit(
                    &p.org.id,
                    &p.actor(),
                    prep.action,
                    Some(&prep.audit_path),
                    412,
                    Some(&head),
                )
                .await;
            if matches!(
                shape,
                ResponseShape::SinglePut | ResponseShape::SingleDelete
            ) {
                let target = if matches!(shape, ResponseShape::SinglePut) {
                    prep.writes[0].path.as_str()
                } else {
                    prep.deletes[0].0.as_str()
                };
                let cur = st.backend.read_file(repo, &head, target).await?;
                return Err(ApiError::PreconditionFailed {
                    sha: cur.as_ref().map(|c| c.sha.clone()),
                    content: cur.as_ref().and_then(|c| c.text()).map(str::to_owned),
                });
            }
            return Ok(Some(ExecuteOutcome::BatchConflict { head, conflicts }));
        }
        BatchTreeCheck::NoOp => {
            let (status, body) = noop_response_body(prep, shape, &head);
            return Ok(Some(ExecuteOutcome::Done(status, body)));
        }
        BatchTreeCheck::Ready(r) => r,
    };
    if let Some((status, body)) =
        maybe_enqueue_review(st, p, repo, &head, prep, &tree, &resolved, shape).await?
    {
        return Ok(Some(ExecuteOutcome::Done(status, body)));
    }
    assert!(
        !resolved.changes.is_empty(),
        "direct commit must have changes"
    );
    match st
        .backend
        .commit(repo, &head, &resolved.changes, author, &prep.commit_message)
        .await?
    {
        CommitOutcome::Committed(sha) => {
            let (status, body) = commit_response_body(prep, shape, &sha);
            record_direct_commit(st, p, repo, &sha, prep.action, &prep.audit_path, status).await?;
            Ok(Some(ExecuteOutcome::Done(status, body)))
        }
        CommitOutcome::NotFastForward => Ok(None),
    }
}

async fn execute_batch(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    prep: &PreparedBatch,
    shape: ResponseShape,
) -> ApiResult<ExecuteOutcome> {
    check_rate_limit(st, p).await?;
    let author = p.author(&st.cfg.host());
    for attempt in 0..MAX_CAS_ATTEMPTS {
        if let Some(outcome) = try_execute_attempt(st, p, repo, prep, shape, &author).await? {
            return Ok(outcome);
        }
        tokio::time::sleep(st.backoff.delay(attempt)).await;
    }
    Err(ApiError::Busy { retry_after: 5 })
}

/// Internal MCP entrypoint for single-file write through the unified batch pipeline.
pub(crate) async fn put_value(
    st: &Shared,
    p: &Principal,
    raw_path: &str,
    content: Vec<u8>,
    if_match_val: Option<String>,
    if_none_match_val: Option<String>,
    reason: Option<String>,
) -> ApiResult<(StatusCode, Value)> {
    let repo = p.repo()?;
    let path = MemPath::parse(raw_path, PathKind::File)?;
    let precondition = parse_precondition(path.as_str(), if_match_val, if_none_match_val)?;
    if let Err(e) = crate::policy::check_agent_write_paths(&p.who, &[path.as_str()]) {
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
    let (bytes, masked) = prepare_content(content)?;
    let prep = build_prepared_batch(
        p,
        vec![PreparedWrite {
            path,
            bytes,
            precondition,
            masked,
        }],
        Vec::new(),
        Vec::new(),
        "put",
        reason,
    );
    match execute_batch(st, p, &repo, &prep, ResponseShape::SinglePut).await? {
        ExecuteOutcome::Done(status, body) => Ok((status, body)),
        ExecuteOutcome::BatchConflict { head, conflicts } => Ok((
            StatusCode::PRECONDITION_FAILED,
            json!({
                "error": { "code": "precondition_failed", "conflicts": conflicts },
                "cursor": head,
            }),
        )),
    }
}

/// Internal MCP entrypoint for atomic multi-file writes, deletes, and moves.
pub(crate) async fn batch_value(
    st: &Shared,
    p: &Principal,
    req: BatchRequest,
    reason: Option<String>,
) -> ApiResult<(StatusCode, Value)> {
    let repo = p.repo()?;
    let prep = prepare_batch(st, p, req, reason).await?;
    match execute_batch(st, p, &repo, &prep, ResponseShape::Batch).await? {
        ExecuteOutcome::Done(status, body) => Ok((status, body)),
        ExecuteOutcome::BatchConflict { head, conflicts } => Ok((
            StatusCode::PRECONDITION_FAILED,
            json!({
                "error": { "code": "precondition_failed", "conflicts": conflicts },
                "cursor": head,
            }),
        )),
    }
}

// ---- HTTP handlers ----

fn json_response(status: StatusCode, body: Value) -> Response {
    let cursor = body["cursor"].as_str().unwrap_or("").to_owned();
    let mut resp = (status, Json(body)).into_response();
    if let Ok(v) = cursor.parse()
        && !cursor.is_empty()
    {
        resp.headers_mut().insert("x-cursor", v);
    }
    resp
}

fn batch_conflict_response(head: &str, conflicts: Vec<Value>) -> Response {
    let resp = (
        StatusCode::PRECONDITION_FAILED,
        Json(json!({
            "error": {
                "code": "precondition_failed",
                "message": "one or more files changed since you read them",
                "conflicts": conflicts,
            },
            "cursor": head,
        })),
    )
        .into_response();
    with_cursor(resp, head)
}

/// `PUT /fs/{*path}`: runs as a one-file batch through the unified pipeline.
/// Requires `If-Match: "<sha>"` for edits or `If-None-Match: *` for creates.
pub async fn put(
    State(st): State<Shared>,
    p: Principal,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    p.check_csrf(header_str(&headers, "x-csrf").as_deref())?;
    let repo = p.repo()?;
    let path = file_path(&uri, "/fs/")?;
    let precondition = parse_precondition(
        path.as_str(),
        if_match(&headers),
        header_str(&headers, "if-none-match"),
    )?;
    if let Err(e) = crate::policy::check_agent_write_paths(&p.who, &[path.as_str()]) {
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
    let (bytes, masked) = match prepare_content(body.to_vec()) {
        Ok(v) => v,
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
    };
    let prep = build_prepared_batch(
        &p,
        vec![PreparedWrite {
            path,
            bytes,
            precondition,
            masked,
        }],
        Vec::new(),
        Vec::new(),
        "put",
        header_str(&headers, "x-reason"),
    );
    match execute_batch(&st, &p, &repo, &prep, ResponseShape::SinglePut).await? {
        ExecuteOutcome::Done(status, body) => Ok(json_response(status, body)),
        ExecuteOutcome::BatchConflict { head, conflicts } => {
            Ok(batch_conflict_response(&head, conflicts))
        }
    }
}

/// `POST /batch`: atomic multi-file writes, deletes, and moves as one commit.
pub async fn batch(
    State(st): State<Shared>,
    p: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    p.check_csrf(header_str(&headers, "x-csrf").as_deref())?;
    let req: BatchRequest = serde_json::from_slice(&body).map_err(|e| {
        ApiError::BadRequest(format!("expected JSON {{writes?, deletes?, moves?}}: {e}"))
    })?;
    let repo = p.repo()?;
    let prep = prepare_batch(&st, &p, req, header_str(&headers, "x-reason")).await?;
    match execute_batch(&st, &p, &repo, &prep, ResponseShape::Batch).await? {
        ExecuteOutcome::Done(status, body) => Ok(json_response(status, body)),
        ExecuteOutcome::BatchConflict { head, conflicts } => {
            Ok(batch_conflict_response(&head, conflicts))
        }
    }
}

// ---- browser edit form ----

#[derive(Deserialize, Default)]
pub struct FsForm {
    #[serde(rename = "_method")]
    pub method: Option<String>,
    pub content: Option<String>,
    pub if_match: Option<String>,
    pub csrf: Option<String>,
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

fn prepare_edit_form_batch(
    p: &Principal,
    path: MemPath,
    form: &FsForm,
    attempted: &str,
) -> ApiResult<(PreparedBatch, ResponseShape)> {
    let expected = form.if_match.clone().filter(|s| !s.is_empty());
    match form.method.as_deref() {
        Some("PUT") => {
            crate::policy::check_agent_write_paths(&p.who, &[path.as_str()])?;
            let (bytes, masked) = prepare_content(attempted.as_bytes().to_vec())?;
            let precondition = match expected {
                Some(sha) => Precondition::Match(sha),
                None => Precondition::NoneMatch,
            };
            let prep = build_prepared_batch(
                p,
                vec![PreparedWrite {
                    path,
                    bytes,
                    precondition,
                    masked,
                }],
                Vec::new(),
                Vec::new(),
                "put",
                form.reason.clone(),
            );
            Ok((prep, ResponseShape::SinglePut))
        }
        Some("DELETE") => {
            crate::policy::check_agent_paths(&p.who, &[path.as_str()])?;
            let prep = build_prepared_batch(
                p,
                Vec::new(),
                vec![(path, expected)],
                Vec::new(),
                "delete",
                form.reason.clone(),
            );
            Ok((prep, ResponseShape::SingleDelete))
        }
        _ => Err(ApiError::BadRequest("_method must be PUT or DELETE".into())),
    }
}

/// `POST /edit/{*path}`: browser edit/delete form submission routed through the unified batch pipeline.
pub async fn edit_post(
    State(st): State<Shared>,
    p: Principal,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Response> {
    let path = file_path(&uri, "/edit/")?;
    let form: FsForm = serde_urlencoded::from_bytes(&body)
        .map_err(|_| ApiError::BadRequest("expected form submission".into()))?;
    p.check_csrf(form.csrf.as_deref())?;
    let attempted = form
        .content
        .clone()
        .unwrap_or_default()
        .replace("\r\n", "\n");
    let (prep, shape) = prepare_edit_form_batch(&p, path.clone(), &form, &attempted)?;
    let is_put = matches!(shape, ResponseShape::SinglePut);
    let repo = p.repo()?;
    match execute_batch(&st, &p, &repo, &prep, shape).await {
        Ok(ExecuteOutcome::Done(StatusCode::ACCEPTED, body)) => {
            Ok(render_queued_html(&path, &body))
        }
        Ok(ExecuteOutcome::Done(status, body))
            if body["masked"].as_array().is_some_and(|v| !v.is_empty()) =>
        {
            Ok(json_response(status, body))
        }
        Ok(ExecuteOutcome::Done(_, _)) if is_put => Ok(see_other(&format!("/fs/{path}"))),
        Ok(ExecuteOutcome::Done(_, _)) => Ok(see_other(
            &format!("/fs/{}/", path.parent()).replace("//", "/"),
        )),
        Ok(ExecuteOutcome::BatchConflict { head, conflicts }) => {
            Ok(batch_conflict_response(&head, conflicts))
        }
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

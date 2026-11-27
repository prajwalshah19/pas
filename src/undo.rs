//! Owner-only selective undo: preview and revert one agent's commits since a cutoff time
//! as a single forward commit on `main`, preserving other authors' later work and skipping
//! any file modified later by someone else.

use crate::auth::Admin;
use crate::error::{ApiError, ApiResult};
use crate::repo::{Change, CommitDetail, CommitOutcome, Compare, RepoRef, as_text};
use crate::state::Shared;
use crate::store::Agent;
use crate::types::{MAX_REPO_BYTES, is_hidden};
use crate::views;
use crate::web::{Fmt, negotiate, with_cursor};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Maximum commits walked backwards from `head` when planning an undo.
pub const MAX_HISTORY: usize = 200;
/// Maximum commits inspected between the earliest target commit and `head`.
pub const MAX_WINDOW_COMMITS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoKind {
    /// Restore a modified file to its earlier contents.
    Restore,
    /// Re-create a file the agent deleted.
    Recreate,
    /// Delete a file the agent created.
    Delete,
}

impl UndoKind {
    pub fn label(self) -> &'static str {
        match self {
            UndoKind::Restore => "restore",
            UndoKind::Recreate => "recreate",
            UndoKind::Delete => "delete",
        }
    }
}

pub struct UndoAction {
    pub path: String,
    pub kind: UndoKind,
    /// Content to write (`None` deletes).
    pub content: Option<Vec<u8>>,
    pub binary: bool,
    /// Unified diff from current `head` to the undone state (text files only).
    pub diff: Option<String>,
}

pub struct UndoConflict {
    pub path: String,
    pub later_sha: String,
    pub later_author: String,
    pub later_message: String,
}

pub struct UndoPlan {
    pub head: String,
    pub since: i64,
    pub truncated: bool,
    pub warning: Option<String>,
    pub target_commits: Vec<CommitDetail>,
    pub actions: Vec<UndoAction>,
    pub conflicts: Vec<UndoConflict>,
}

struct PathTouch {
    parent: String,
    sha: String,
    author: String,
    message: String,
    is_target: bool,
}

/// Parse a user-supplied `since` string (`YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, RFC 3339, or unix
/// timestamp) or a preset (`1h`, `24h`, `7d`, `30d`, `all`).
pub fn parse_since(raw: Option<&str>, preset: Option<&str>, now: i64) -> ApiResult<(i64, String)> {
    if let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        if s.chars().all(|c| c.is_ascii_digit()) {
            let ts: i64 = s
                .parse()
                .map_err(|_| ApiError::BadRequest("invalid unix timestamp for since".into()))?;
            return Ok((ts, views::fmt_time(ts)));
        }
        if let Some(ts) = parse_date_only_utc(s) {
            return Ok((ts, format!("{s} 00:00")));
        }
        if let Some(ts) = crate::repo::github::parse_iso8601_unix(s) {
            return Ok((ts, views::fmt_time(ts)));
        }
        return Err(ApiError::BadRequest(
            "since must be YYYY-MM-DD, YYYY-MM-DD HH:MM (UTC), or a unix timestamp".into(),
        ));
    }
    let p = preset.unwrap_or("24h").trim();
    let ts = match p {
        "1h" => (now - 3600).max(0),
        "24h" => (now - 86400).max(0),
        "7d" => (now - 7 * 86400).max(0),
        "30d" => (now - 30 * 86400).max(0),
        "all" => 0,
        _ => {
            return Err(ApiError::BadRequest(
                "preset must be one of 1h, 24h, 7d, 30d, all".into(),
            ));
        }
    };
    Ok((ts, views::fmt_time(ts)))
}

fn parse_date_only_utc(s: &str) -> Option<i64> {
    let mut parts = s.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let date =
        time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let dt = time::PrimitiveDateTime::new(date, time::Time::MIDNIGHT).assume_utc();
    Some(dt.unix_timestamp())
}

/// Compute a selective undo plan for `agent` since `since` against the current fresh `main` head.
/// Attribution uses authenticated SQLite commit records (`commit_log` + legacy `audit`), never
/// spoofable git author strings.
pub async fn compute_plan(
    st: &Shared,
    org_id: &str,
    repo: &RepoRef,
    agent: &Agent,
    since: i64,
) -> ApiResult<UndoPlan> {
    let head = st.backend.head(repo, true).await?;
    let (newest_first, history_truncated) = st.backend.history(repo, &head, MAX_HISTORY).await?;
    let auth_shas = st
        .store
        .agent_commit_shas_since(org_id, repo.repo_id, &agent.id, &agent.name, since)
        .await?;

    let history_shas: HashSet<&str> = newest_first.iter().map(|c| c.sha.as_str()).collect();
    let oldest_in_window = newest_first
        .last()
        .is_some_and(|oldest| oldest.timestamp >= since);
    let missing_auth = auth_shas.iter().any(|s| !history_shas.contains(s.as_str()));

    if history_truncated && (missing_auth || (oldest_in_window && !auth_shas.is_empty())) {
        return Ok(UndoPlan {
            head,
            since,
            truncated: true,
            warning: Some(format!(
                "History exceeded the {MAX_HISTORY}-commit inspection cap for this window, so the result would be incomplete. Pick a more recent 'since' time."
            )),
            target_commits: Vec::new(),
            actions: Vec::new(),
            conflicts: Vec::new(),
        });
    }

    let mut chronological = newest_first;
    chronological.reverse();

    let Some(first_idx) = chronological
        .iter()
        .position(|c| auth_shas.contains(&c.sha))
    else {
        return Ok(UndoPlan {
            head,
            since,
            truncated: false,
            warning: None,
            target_commits: Vec::new(),
            actions: Vec::new(),
            conflicts: Vec::new(),
        });
    };

    let window = &chronological[first_idx..];
    if window.len() > MAX_WINDOW_COMMITS {
        return Ok(UndoPlan {
            head,
            since,
            truncated: true,
            warning: Some(format!(
                "There are {} commits since {}'s earliest change in this window (limit {MAX_WINDOW_COMMITS}). Pick a more recent 'since' time.",
                window.len(),
                agent.name
            )),
            target_commits: Vec::new(),
            actions: Vec::new(),
            conflicts: Vec::new(),
        });
    }

    if window.iter().any(|c| c.is_merge) {
        return Err(ApiError::Conflict(
            "a merge commit falls inside this window; selective undo only runs across linear history"
                .into(),
        ));
    }

    let target_commits: Vec<CommitDetail> = window
        .iter()
        .filter(|c| auth_shas.contains(&c.sha))
        .cloned()
        .collect();

    let mut touches_by_path: BTreeMap<String, Vec<PathTouch>> = BTreeMap::new();
    for c in window {
        let Some(parent) = c.parent.as_deref() else {
            return Err(ApiError::Conflict(
                "cannot undo the repository's initial commit".into(),
            ));
        };
        let Compare::Ahead { files, .. } = st.backend.compare(repo, parent, &c.sha).await? else {
            return Err(ApiError::Conflict(
                "repository history changed unexpectedly; retry preview".into(),
            ));
        };
        let is_target = auth_shas.contains(&c.sha);
        let mut touched_here = BTreeSet::new();
        for f in files {
            if !is_hidden(&f.path) {
                touched_here.insert(f.path);
            }
            if let Some(from) = f.from
                && !is_hidden(&from)
            {
                touched_here.insert(from);
            }
        }
        for path in touched_here {
            touches_by_path.entry(path).or_default().push(PathTouch {
                parent: parent.to_owned(),
                sha: c.sha.clone(),
                author: c.author.clone(),
                message: c.message.lines().next().unwrap_or("").to_owned(),
                is_target,
            });
        }
    }

    let mut actions = Vec::new();
    let mut conflicts = Vec::new();
    let mut added_bytes: u64 = 0;
    let mut removed_bytes: u64 = 0;

    for (path, touches) in touches_by_path {
        let Some(first_target_pos) = touches.iter().position(|t| t.is_target) else {
            continue;
        };
        // If any non-target commit touched this path after the agent's first touch, skip it
        // rather than silently clobbering work that may depend on the agent's edit.
        if let Some(later) = touches[first_target_pos + 1..]
            .iter()
            .find(|t| !t.is_target)
        {
            conflicts.push(UndoConflict {
                path,
                later_sha: later.sha.clone(),
                later_author: later.author.clone(),
                later_message: later.message.clone(),
            });
            continue;
        }

        let restore_ref = &touches[first_target_pos].parent;
        let before = st.backend.read_file(repo, restore_ref, &path).await?;
        let current = st.backend.read_file(repo, &head, &path).await?;

        if before.as_ref().map(|b| &b.sha) == current.as_ref().map(|b| &b.sha) {
            continue;
        }

        let kind = match (&before, &current) {
            (Some(_), Some(_)) => UndoKind::Restore,
            (Some(_), None) => UndoKind::Recreate,
            (None, Some(_)) => UndoKind::Delete,
            (None, None) => continue,
        };
        if let Some(b) = &before {
            added_bytes += b.bytes.len() as u64;
        }
        if let Some(cur) = &current {
            removed_bytes += cur.bytes.len() as u64;
        }

        let cur_t = current
            .as_ref()
            .map(|b| as_text(&b.bytes))
            .unwrap_or(Some(""));
        let bef_t = before
            .as_ref()
            .map(|b| as_text(&b.bytes))
            .unwrap_or(Some(""));
        let (diff, binary) = match (cur_t, bef_t) {
            (Some(c), Some(b)) => (Some(crate::repo::memory::unified(c, b)), false),
            _ => (None, true),
        };

        actions.push(UndoAction {
            path,
            kind,
            content: before.map(|b| b.bytes),
            binary,
            diff,
        });
    }

    if !actions.is_empty() && added_bytes > removed_bytes {
        let tree_total: u64 = st
            .backend
            .list_all(repo, &head)
            .await?
            .iter()
            .map(|e| e.size)
            .sum();
        if tree_total + (added_bytes - removed_bytes) > MAX_REPO_BYTES {
            return Err(ApiError::TooLarge(format!(
                "restoring these files would exceed the {} MB memory limit",
                MAX_REPO_BYTES / (1024 * 1024)
            )));
        }
    }

    Ok(UndoPlan {
        head,
        since,
        truncated: false,
        warning: None,
        target_commits,
        actions,
        conflicts,
    })
}

#[derive(Deserialize, Default)]
pub struct UndoQuery {
    pub agent: Option<String>,
    pub since: Option<String>,
    pub preset: Option<String>,
    pub format: Option<String>,
}

/// `GET /undo`: owner form to pick an agent + cutoff time, and preview the selective undo plan.
pub async fn page(
    State(st): State<Shared>,
    Admin(p): Admin,
    headers: HeaderMap,
    Query(q): Query<UndoQuery>,
) -> ApiResult<Response> {
    let agents = st.store.agents(&p.org.id).await?;
    let csrf = p.csrf.clone().unwrap_or_default();
    let wants_json = negotiate(&headers, q.format.as_deref()) == Fmt::Json;

    let selected_id = q.agent.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let has_cutoff = q.since.as_deref().is_some_and(|s| !s.trim().is_empty())
        || q.preset.as_deref().is_some_and(|s| !s.trim().is_empty());

    let mut error: Option<String> = None;
    let mut plan: Option<(Agent, String, UndoPlan)> = None;

    if let Some(aid) = selected_id {
        let agent = agents
            .iter()
            .find(|a| a.id == aid || a.name == aid)
            .cloned()
            .ok_or(ApiError::NotFound)?;
        if has_cutoff {
            match parse_since(q.since.as_deref(), q.preset.as_deref(), crate::now()) {
                Ok((since_ts, since_label)) => {
                    let repo = p.repo()?;
                    let p_res = compute_plan(&st, &p.org.id, &repo, &agent, since_ts).await?;
                    plan = Some((agent, since_label, p_res));
                }
                Err(e) => {
                    if wants_json {
                        return Err(e);
                    }
                    error = Some(e.to_string());
                }
            }
        }
    }

    if wants_json {
        let Some((agent, _, pl)) = plan else {
            return Err(ApiError::BadRequest(
                "pass agent and since (or preset) to preview undo".into(),
            ));
        };
        return Ok(Json(plan_json(&agent, &pl)).into_response());
    }

    Ok(Html(
        views::undo_page(views::UndoView {
            agents: &agents,
            selected_agent: selected_id,
            since_input: q.since.as_deref().unwrap_or(""),
            preset: q.preset.as_deref().unwrap_or("24h"),
            csrf: &csrf,
            error: error.as_deref(),
            notice: None,
            plan: plan.as_ref().map(|(a, lbl, pl)| (a, lbl.as_str(), pl)),
        })
        .into_string(),
    )
    .into_response())
}

#[derive(Deserialize)]
pub struct UndoApplyForm {
    pub agent: String,
    pub since: String,
    pub expected_head: String,
    pub csrf: Option<String>,
}

/// `POST /undo`: apply a previewed selective undo as one forward CAS commit on `main`.
/// Fails with `409 Conflict` if `main` moved since the preview so the owner never commits a stale diff.
pub async fn apply(
    State(st): State<Shared>,
    Admin(p): Admin,
    headers: HeaderMap,
    axum::Form(f): axum::Form<UndoApplyForm>,
) -> ApiResult<Response> {
    let csrf = f
        .csrf
        .as_deref()
        .or_else(|| headers.get("x-csrf").and_then(|v| v.to_str().ok()));
    p.check_csrf(csrf)?;

    let wants_json = negotiate(&headers, None) == Fmt::Json;
    let agents = st.store.agents(&p.org.id).await?;
    let agent = agents
        .iter()
        .find(|a| a.id == f.agent)
        .cloned()
        .ok_or(ApiError::NotFound)?;

    let (since_ts, since_label) = parse_since(Some(&f.since), None, crate::now())?;
    let repo = p.repo()?;
    let plan = compute_plan(&st, &p.org.id, &repo, &agent, since_ts).await?;

    if plan.truncated {
        return Err(ApiError::Unprocessable(plan.warning.unwrap_or_else(|| {
            "undo history was truncated; narrow the time window".into()
        })));
    }
    if plan.head != f.expected_head {
        if wants_json {
            return Err(ApiError::Conflict(
                "memory changed since this undo was previewed; preview again".into(),
            ));
        }
        let csrf = p.csrf.clone().unwrap_or_default();
        let page = views::undo_page(views::UndoView {
            agents: &agents,
            selected_agent: Some(&agent.id),
            since_input: &f.since,
            preset: "24h",
            csrf: &csrf,
            error: None,
            notice: Some(
                "Memory changed since you generated that preview. Review the updated preview below before applying.",
            ),
            plan: Some((&agent, &since_label, &plan)),
        });
        return Ok((StatusCode::CONFLICT, Html(page.into_string())).into_response());
    }
    if plan.actions.is_empty() {
        return Err(ApiError::Conflict(
            "nothing cleanly revertible to apply".into(),
        ));
    }

    let changes: Vec<Change> = plan
        .actions
        .iter()
        .map(|a| Change {
            path: a.path.clone(),
            content: a.content.clone(),
        })
        .collect();
    let author = p.author(&st.cfg.host());
    let message = format!(
        "owner: undo {} since {} UTC ({} file(s))\n\nPAS-Owner: {}\nPAS-Undo-Agent: {}",
        agent.name,
        views::fmt_time(since_ts),
        changes.len(),
        p.org.id,
        agent.id
    );

    match st
        .backend
        .commit(&repo, &f.expected_head, &changes, &author, &message)
        .await?
    {
        CommitOutcome::Committed(sha) => {
            st.store
                .record_commit(&p.org.id, repo.repo_id, &sha, None, "owner", "undo", None)
                .await;
            st.store
                .audit(
                    &p.org.id,
                    "owner",
                    "undo",
                    Some(&format!("{} ({} file(s))", agent.name, changes.len())),
                    200,
                    Some(&sha),
                )
                .await;
            let reverted: Vec<&str> = plan.actions.iter().map(|a| a.path.as_str()).collect();
            let skipped: Vec<&str> = plan.conflicts.iter().map(|c| c.path.as_str()).collect();
            if wants_json {
                let resp = Json(json!({
                    "cursor": sha,
                    "agent": agent.name,
                    "reverted": reverted,
                    "skipped_conflicts": skipped,
                }))
                .into_response();
                return Ok(with_cursor(resp, &sha));
            }
            let summary = if skipped.is_empty() {
                format!(
                    "Reverted {} file(s) written by {} since {} UTC in commit {}.",
                    reverted.len(),
                    agent.name,
                    views::fmt_time(since_ts),
                    &sha[..sha.len().min(8)]
                )
            } else {
                format!(
                    "Reverted {} file(s) written by {} in commit {}. Skipped {} conflicting file(s): {}.",
                    reverted.len(),
                    agent.name,
                    &sha[..sha.len().min(8)],
                    skipped.len(),
                    skipped.join(", ")
                )
            };
            Ok(Html(views::message("Undo committed", &summary).into_string()).into_response())
        }
        CommitOutcome::NotFastForward => Err(ApiError::Conflict(
            "memory changed while applying undo; preview again".into(),
        )),
    }
}

fn plan_json(agent: &Agent, plan: &UndoPlan) -> serde_json::Value {
    json!({
        "agent_id": agent.id,
        "agent": agent.name,
        "head": plan.head,
        "since": plan.since,
        "truncated": plan.truncated,
        "warning": plan.warning,
        "target_commits": plan.target_commits.iter().map(|c| json!({
            "sha": c.sha,
            "author": c.author,
            "message": c.message.lines().next().unwrap_or(""),
            "timestamp": c.timestamp,
        })).collect::<Vec<_>>(),
        "actions": plan.actions.iter().map(|a| json!({
            "path": a.path,
            "kind": a.kind.label(),
            "binary": a.binary,
            "diff": a.diff,
        })).collect::<Vec<_>>(),
        "conflicts": plan.conflicts.iter().map(|c| json!({
            "path": c.path,
            "later_sha": c.later_sha,
            "later_author": c.later_author,
            "later_message": c.later_message,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_since_formats_and_presets() {
        let now = 1_795_700_000;
        let (ts, _) = parse_since(Some("2026-11-24"), None, now).unwrap();
        assert_eq!(views::fmt_time(ts), "2026-11-24 00:00");

        let (ts2, _) = parse_since(Some("2026-11-24 14:30"), None, now).unwrap();
        assert_eq!(views::fmt_time(ts2), "2026-11-24 14:30");

        let (ts3, _) = parse_since(Some("1795600000"), None, now).unwrap();
        assert_eq!(ts3, 1_795_600_000);

        let (ts4, _) = parse_since(None, Some("24h"), now).unwrap();
        assert_eq!(ts4, now - 86400);

        assert!(parse_since(Some("not-a-date"), None, now).is_err());
    }
}

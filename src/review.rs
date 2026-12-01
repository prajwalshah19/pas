//! Peer-agent consensus review queue for high-impact agent writes.
//!
//! Pending file bytes live in the org's private repo as staged git blobs (never on `main`,
//! never in SQLite, never served on `/changes` or `/fs/`). When peer agents exist in the org,
//! they see pending reviews in their scheduled `GET /changes` sync, inspect full diffs at
//! `GET /reviews/pending`, and vote at `POST /reviews/{id}/vote`.
//!
//! Reaching quorum re-validates paths, author status, repo identity, blob integrity, size
//! limits, and touched file SHAs before committing atomically to `main`. A peer rejection
//! returns directly to the proposing agent without pinging the owner. Reviews unreviewed
//! after 24h surface passively on `/reviews` and Home for the owner.

use crate::auth::{Admin, Principal, Who};
use crate::error::{ApiError, ApiResult};
use crate::policy::{self, Quorum};
use crate::repo::{Author, Change, CommitOutcome, RepoRef, as_text, git_blob_sha};
use crate::state::Shared;
use crate::store::{NewReview, NewReviewItem, Review, ReviewItem, ReviewVote};
use crate::types::{MAX_REPO_BYTES, MemPath, PathKind};
use crate::views;
use crate::web::{Fmt, negotiate, see_other, with_cursor};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// One change to stage into a pending review.
pub struct StageItem {
    pub path: String,
    pub from_path: Option<String>,
    /// `"create" | "modify" | "delete" | "move_to" | "move_from"`
    pub op: &'static str,
    /// Current blob SHA on `main` when queued (`None` if the file did not exist).
    pub base_sha: Option<String>,
    /// New file bytes (`None` for delete).
    pub content: Option<Vec<u8>>,
    pub masked: Vec<crate::secrets::Masked>,
}

/// Stage an agent write in the private repo and record a pending peer review.
/// Returns `202 Accepted` with the review id, quorum info, and status URL.
#[allow(clippy::too_many_arguments)]
pub async fn enqueue(
    st: &Shared,
    p: &Principal,
    repo: &RepoRef,
    base_head: &str,
    action: &str,
    summary: &str,
    reasons: &[String],
    quorum: Quorum,
    bulk_destructive: bool,
    proposer_reason: Option<&str>,
    commit_message: &str,
    stage_items: &[StageItem],
    mut extra: Map<String, Value>,
) -> ApiResult<(StatusCode, Value)> {
    let Who::Agent {
        id: agent_id,
        name: agent_name,
        provider: author_provider,
    } = &p.who
    else {
        return Err(ApiError::Internal(
            "only agent writes can be queued for review".into(),
        ));
    };

    // Defense in depth: root instruction files are hard-denied, never queued.
    let paths: Vec<&str> = stage_items.iter().map(|i| i.path.as_str()).collect();
    policy::check_agent_paths(&p.who, &paths)?;

    let mut db_items = Vec::with_capacity(stage_items.len());
    for item in stage_items {
        let (staged_sha, size, binary) = match &item.content {
            Some(bytes) => {
                let sha = st.backend.stage_blob(repo, bytes).await?;
                (Some(sha), bytes.len() as i64, as_text(bytes).is_none())
            }
            None => (None, 0, false),
        };
        let masked_json = serde_json::to_string(&item.masked).unwrap_or_else(|_| "[]".into());
        db_items.push(NewReviewItem {
            path: item.path.clone(),
            from_path: item.from_path.clone(),
            op: item.op.to_owned(),
            base_sha: item.base_sha.clone(),
            staged_sha,
            size,
            binary,
            masked_json,
        });
    }

    let rev = st
        .store
        .create_review(
            NewReview {
                org_id: &p.org.id,
                repo_id: repo.repo_id,
                agent_id,
                agent_name,
                author_provider,
                action,
                summary,
                reasons,
                commit_message,
                base_head,
                required_approvals: quorum.required_approvals,
                require_cross_provider: quorum.require_cross_provider,
                bulk_destructive,
                proposer_reason,
            },
            &db_items,
        )
        .await?;

    st.store.count_write(p.subject_id()).await?;
    st.store
        .audit(
            &p.org.id,
            &p.actor(),
            "review_queued",
            Some(&format!("{} ({summary})", rev.id)),
            StatusCode::ACCEPTED.as_u16(),
            Some(base_head),
        )
        .await;

    let review_url = format!("/reviews/{}", rev.id);
    let status_url = format!("/reviews/{}/status", rev.id);
    extra.insert("status".into(), json!("pending_review"));
    extra.insert("review_id".into(), json!(rev.id));
    extra.insert("review_url".into(), json!(review_url));
    extra.insert("status_url".into(), json!(status_url));
    extra.insert("reasons".into(), json!(reasons));
    extra.insert(
        "required_approvals".into(),
        json!(quorum.required_approvals),
    );
    extra.insert(
        "require_cross_provider".into(),
        json!(quorum.require_cross_provider),
    );
    extra.insert("cursor".into(), json!(base_head));

    Ok((StatusCode::ACCEPTED, Value::Object(extra)))
}

#[derive(Deserialize, Default)]
pub struct FormatQuery {
    pub format: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MaskedInfo {
    pub kind: String,
    pub line: usize,
}

pub struct ReviewItemPreview {
    pub path: String,
    pub from_path: Option<String>,
    pub op: String,
    pub size: i64,
    pub binary: bool,
    pub diff: Option<String>,
    pub conflict: Option<String>,
    pub missing_blob: bool,
    pub masked: Vec<MaskedInfo>,
}

async fn build_previews(
    st: &Shared,
    current_repo: Option<&RepoRef>,
    rev: &Review,
    items: &[ReviewItem],
) -> (Vec<ReviewItemPreview>, Vec<String>, bool) {
    let mut warnings = Vec::new();
    let mut previews = Vec::with_capacity(items.len());

    let repo_matches = current_repo.is_some_and(|r| r.repo_id == rev.repo_id);
    if rev.status == "pending" && !repo_matches {
        warnings.push("The connected memory repo changed since this review was queued.".into());
    }

    let live_tree: Option<HashMap<String, String>> = if rev.status == "pending" && repo_matches {
        let repo = current_repo.unwrap();
        match st.backend.head(repo, true).await {
            Ok(head) => match st.backend.list_all(repo, &head).await {
                Ok(all) => Some(all.into_iter().map(|e| (e.path, e.sha)).collect()),
                Err(_) => None,
            },
            Err(_) => None,
        }
    } else {
        None
    };

    for item in items {
        let masked: Vec<MaskedInfo> = serde_json::from_str(&item.masked_json).unwrap_or_default();
        let conflict = live_tree.as_ref().and_then(|tree| {
            let cur = tree.get(&item.path).map(String::as_str);
            if cur != item.base_sha.as_deref() {
                Some(match (item.base_sha.as_deref(), cur) {
                    (None, Some(_)) => "file was created on main while waiting for review".into(),
                    (Some(_), None) => "file was deleted on main while waiting for review".into(),
                    (Some(_), Some(_)) => "file changed on main while waiting for review".into(),
                    (None, None) => unreachable!(),
                })
            } else {
                None
            }
        });

        let mut diff = None;
        let mut missing_blob = false;
        if let Some(repo) = current_repo.filter(|_| repo_matches) {
            let old_bytes = if item.base_sha.is_some() {
                st.backend
                    .read_file(repo, &rev.base_head, &item.path)
                    .await
                    .ok()
                    .flatten()
                    .map(|b| b.bytes)
            } else {
                None
            };
            let new_bytes = match &item.staged_sha {
                Some(sha) => match st.backend.read_blob(repo, sha).await {
                    Ok(Some(b)) => Some(b),
                    Ok(None) => {
                        if rev.status == "pending" {
                            missing_blob = true;
                        }
                        None
                    }
                    Err(_) => None,
                },
                None => None,
            };
            if !missing_blob && item.binary == 0 {
                let old_t = old_bytes.as_deref().map(as_text).unwrap_or(Some(""));
                let new_t = new_bytes.as_deref().map(as_text).unwrap_or(Some(""));
                if let (Some(o), Some(n)) = (old_t, new_t) {
                    diff = Some(crate::repo::memory::unified(o, n));
                }
            }
        }
        if missing_blob {
            warnings.push(format!(
                "{}: staged content is no longer available in the repository.",
                item.path
            ));
        }

        previews.push(ReviewItemPreview {
            path: item.path.clone(),
            from_path: item.from_path.clone(),
            op: item.op.clone(),
            size: item.size,
            binary: item.binary != 0,
            diff,
            conflict,
            missing_blob,
            masked,
        });
    }

    (previews, warnings, repo_matches)
}

pub struct PeerReviewEntry {
    pub review: Review,
    pub items: Vec<ReviewItemPreview>,
    pub votes: Vec<ReviewVote>,
    pub warnings: Vec<String>,
}

/// `GET /reviews`: passive owner list of pending, timed-out, and recent reviews.
pub async fn list(
    State(st): State<Shared>,
    Admin(p): Admin,
    headers: HeaderMap,
    Query(q): Query<FormatQuery>,
) -> ApiResult<Response> {
    let rows = st.store.reviews(&p.org.id, 100).await?;
    let now = crate::now();
    if negotiate(&headers, q.format.as_deref()) == Fmt::Json {
        let items: Vec<Value> = rows.iter().map(|r| review_summary_json(r, now)).collect();
        return Ok(Json(json!({ "reviews": items })).into_response());
    }
    Ok(Html(views::reviews_list(&rows, now).into_string()).into_response())
}

/// `GET /reviews/{id}`: owner detail page with full diffs, peer votes, and manual approve/reject.
pub async fn detail(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<FormatQuery>,
) -> ApiResult<Response> {
    let rev = st.store.review(&id).await?.ok_or(ApiError::NotFound)?;
    if rev.org_id != p.org.id {
        return Err(ApiError::NotFound);
    }
    let items = st.store.review_items(&rev.id).await?;
    let votes = st.store.review_votes(&rev.id).await?;
    let csrf = p.csrf.clone().unwrap_or_default();
    let now = crate::now();

    let current_repo = p.repo().ok();
    let (previews, mut warnings, repo_matches) =
        build_previews(&st, current_repo.as_ref(), &rev, &items).await;

    let agent_revoked = st
        .store
        .agent(&rev.agent_id)
        .await?
        .map(|a| a.revoked_at.is_some())
        .unwrap_or(true);
    if rev.status == "pending" && agent_revoked {
        warnings.insert(
            0,
            "This agent has been revoked. Reject this review instead of approving.".into(),
        );
    }

    let can_approve = rev.status == "pending"
        && !agent_revoked
        && repo_matches
        && previews
            .iter()
            .all(|i| i.conflict.is_none() && !i.missing_blob);

    if negotiate(&headers, q.format.as_deref()) == Fmt::Json {
        return Ok(Json(json!({
            "review": review_summary_json(&rev, now),
            "can_approve": can_approve,
            "warnings": warnings,
            "votes": votes.iter().map(vote_json).collect::<Vec<_>>(),
            "items": previews.iter().map(preview_json).collect::<Vec<_>>(),
        }))
        .into_response());
    }

    Ok(Html(
        views::review_detail(&rev, &previews, &votes, &warnings, can_approve, now, &csrf)
            .into_string(),
    )
    .into_response())
}

#[derive(Deserialize, Default)]
pub struct DecisionForm {
    pub csrf: Option<String>,
    pub note: Option<String>,
}

/// `POST /reviews/{id}/approve`: owner override approval. Re-validates everything and commits.
pub async fn approve(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let form: DecisionForm = serde_urlencoded::from_bytes(&body).unwrap_or_default();
    let csrf = form
        .csrf
        .as_deref()
        .or_else(|| headers.get("x-csrf").and_then(|v| v.to_str().ok()));
    p.check_csrf(csrf)?;

    let rev = st.store.review(&id).await?.ok_or(ApiError::NotFound)?;
    if rev.org_id != p.org.id {
        return Err(ApiError::NotFound);
    }
    let repo = p.repo()?;
    if repo.repo_id != rev.repo_id {
        return Err(ApiError::Conflict(
            "the connected memory repo changed since this review was queued".into(),
        ));
    }
    let agent = st
        .store
        .agent(&rev.agent_id)
        .await?
        .filter(|a| a.org_id == p.org.id)
        .ok_or_else(|| ApiError::Conflict("this agent no longer exists".into()))?;
    if agent.revoked_at.is_some() {
        return Err(ApiError::Conflict(
            "this agent has been revoked; reject this review instead".into(),
        ));
    }

    if !st.store.claim_review_for_commit(&rev.id, &p.org.id).await? {
        return Err(ApiError::Conflict("review is no longer pending".into()));
    }

    let result = commit_claimed_review(
        &st,
        &p.org.id,
        &repo,
        &rev,
        &agent.id,
        &agent.name,
        "owner",
        "owner",
    )
    .await;
    match result {
        Ok(sha) => {
            if negotiate(&headers, None) == Fmt::Json {
                let resp = Json(json!({
                    "id": rev.id,
                    "status": "approved",
                    "decided_by": "owner",
                    "cursor": sha,
                }))
                .into_response();
                return Ok(with_cursor(resp, &sha));
            }
            Ok(see_other(&format!("/reviews/{}", rev.id)))
        }
        Err(e) => {
            let _ = st.store.release_review_claim(&rev.id, &p.org.id).await;
            Err(e)
        }
    }
}

/// `POST /reviews/{id}/reject`: owner override rejection.
pub async fn reject(
    State(st): State<Shared>,
    Admin(p): Admin,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let form: DecisionForm = serde_urlencoded::from_bytes(&body).unwrap_or_default();
    let csrf = form
        .csrf
        .as_deref()
        .or_else(|| headers.get("x-csrf").and_then(|v| v.to_str().ok()));
    p.check_csrf(csrf)?;

    let rev = st.store.review(&id).await?.ok_or(ApiError::NotFound)?;
    if rev.org_id != p.org.id {
        return Err(ApiError::NotFound);
    }
    let note: Option<String> = form
        .note
        .map(|s| s.trim().chars().take(300).collect::<String>())
        .filter(|s| !s.is_empty());

    if !st
        .store
        .reject_review(&rev.id, &p.org.id, "owner", note.as_deref())
        .await?
    {
        return Err(ApiError::Conflict("review is no longer pending".into()));
    }
    st.store
        .audit(
            &p.org.id,
            "owner",
            "review_rejected",
            Some(&format!("{} ({})", rev.id, rev.summary)),
            200,
            None,
        )
        .await;

    if negotiate(&headers, None) == Fmt::Json {
        return Ok(Json(json!({
            "id": rev.id,
            "status": "rejected",
            "decided_by": "owner",
            "note": note,
        }))
        .into_response());
    }
    Ok(see_other(&format!("/reviews/{}", rev.id)))
}

// ---- peer consensus (agent-to-agent) ----

/// `GET /reviews/pending`: pending reviews needing this peer agent's vote, with full diffs.
pub async fn peer_pending(
    State(st): State<Shared>,
    p: Principal,
    headers: HeaderMap,
    Query(q): Query<FormatQuery>,
) -> ApiResult<Response> {
    let Who::Agent { id: caller_id, .. } = &p.who else {
        if negotiate(&headers, q.format.as_deref()) == Fmt::Html {
            return Ok(see_other("/reviews"));
        }
        return Err(ApiError::Forbidden(
            "owners inspect reviews at /reviews".into(),
        ));
    };
    let rows = st
        .store
        .pending_reviews_for_peer(&p.org.id, caller_id)
        .await?;
    let current_repo = p.repo().ok();
    let now = crate::now();

    let mut out = Vec::with_capacity(rows.len());
    for review in rows {
        let items = st.store.review_items(&review.id).await?;
        let votes = st.store.review_votes(&review.id).await?;
        let (items, warnings, _) =
            build_previews(&st, current_repo.as_ref(), &review, &items).await;
        out.push(PeerReviewEntry {
            review,
            items,
            votes,
            warnings,
        });
    }

    if negotiate(&headers, q.format.as_deref()) == Fmt::Html {
        let csrf = p.csrf.clone().unwrap_or_default();
        return Ok(Html(views::peer_reviews_list(&out, &csrf, now).into_string()).into_response());
    }

    let json_rows: Vec<Value> = out
        .iter()
        .map(|entry| {
            let rev = &entry.review;
            json!({
                "id": rev.id,
                "agent": rev.agent_name,
                "author_provider": rev.author_provider,
                "action": rev.action,
                "summary": rev.summary,
                "reasons": rev.reason_list(),
                "proposer_reason": rev.proposer_reason,
                "required_approvals": rev.required_approvals,
                "require_cross_provider": rev.require_cross_provider != 0,
                "bulk_destructive": rev.bulk_destructive != 0,
                "created_at": rev.created_at,
                "peer_url": format!("/reviews/{}/peer", rev.id),
                "vote_url": format!("/reviews/{}/vote", rev.id),
                "warnings": entry.warnings,
                "votes": entry.votes.iter().map(vote_json).collect::<Vec<_>>(),
                "items": entry.items.iter().map(preview_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({ "pending_reviews": json_rows })).into_response())
}

/// `GET /reviews/{id}/peer`: single review full diff + vote form for a peer agent.
pub async fn peer_detail(
    State(st): State<Shared>,
    p: Principal,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<FormatQuery>,
) -> ApiResult<Response> {
    let Who::Agent { id: caller_id, .. } = &p.who else {
        if negotiate(&headers, q.format.as_deref()) == Fmt::Html {
            return Ok(see_other(&format!("/reviews/{id}")));
        }
        return Err(ApiError::Forbidden(
            "owners inspect reviews at /reviews/{id}".into(),
        ));
    };
    let rev = st.store.review(&id).await?.ok_or(ApiError::NotFound)?;
    if rev.org_id != p.org.id {
        return Err(ApiError::NotFound);
    }
    if rev.agent_id == *caller_id {
        return Err(ApiError::Forbidden(
            "you cannot peer-review your own write; check /reviews/{id}/status instead".into(),
        ));
    }
    let items = st.store.review_items(&rev.id).await?;
    let votes = st.store.review_votes(&rev.id).await?;
    let already_voted = votes.iter().any(|v| v.agent_id == *caller_id);
    let current_repo = p.repo().ok();
    let (previews, warnings, _) = build_previews(&st, current_repo.as_ref(), &rev, &items).await;
    let now = crate::now();

    if negotiate(&headers, q.format.as_deref()) == Fmt::Html {
        let csrf = p.csrf.clone().unwrap_or_default();
        return Ok(Html(
            views::peer_review_detail(
                &rev,
                &previews,
                &votes,
                &warnings,
                already_voted,
                now,
                &csrf,
            )
            .into_string(),
        )
        .into_response());
    }

    Ok(Json(json!({
        "review": review_summary_json(&rev, now),
        "already_voted": already_voted,
        "warnings": warnings,
        "votes": votes.iter().map(vote_json).collect::<Vec<_>>(),
        "items": previews.iter().map(preview_json).collect::<Vec<_>>(),
        "vote_url": format!("/reviews/{}/vote", rev.id),
    }))
    .into_response())
}

#[derive(Deserialize, Default)]
pub struct VoteInput {
    pub decision: String,
    pub reason: Option<String>,
    pub csrf: Option<String>,
}

/// `POST /reviews/{id}/vote`: peer agent casts `approve` or `reject` on another agent's review.
pub async fn vote(
    State(st): State<Shared>,
    p: Principal,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let Who::Agent {
        id: voter_id,
        name: voter_name,
        provider: voter_provider,
    } = &p.who
    else {
        return Err(ApiError::Forbidden(
            "owners approve or reject at /reviews/{id}/approve or /reject".into(),
        ));
    };

    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let input: VoteInput = if ct.contains("application/x-www-form-urlencoded") {
        serde_urlencoded::from_bytes(&body)
            .map_err(|_| ApiError::BadRequest("expected decision=approve|reject".into()))?
    } else {
        serde_json::from_slice(&body).map_err(|e| {
            ApiError::BadRequest(format!("expected JSON {{decision, reason?}}: {e}"))
        })?
    };

    let csrf = input
        .csrf
        .as_deref()
        .or_else(|| headers.get("x-csrf").and_then(|v| v.to_str().ok()));
    p.check_csrf(csrf)?;

    let decision = input.decision.trim().to_ascii_lowercase();
    if decision != "approve" && decision != "reject" {
        return Err(ApiError::BadRequest(
            "decision must be \"approve\" or \"reject\"".into(),
        ));
    }

    let rev = st.store.review(&id).await?.ok_or(ApiError::NotFound)?;
    if rev.org_id != p.org.id {
        return Err(ApiError::NotFound);
    }
    if rev.agent_id == *voter_id {
        return Err(ApiError::Forbidden(
            "you cannot vote on your own write".into(),
        ));
    }
    if rev.status != "pending" {
        return Err(ApiError::Conflict("review is no longer pending".into()));
    }

    let reason: Option<String> = input
        .reason
        .map(|s| {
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
        .filter(|s| !s.is_empty());

    let inserted = st
        .store
        .add_review_vote(
            &rev.id,
            voter_id,
            voter_name,
            voter_provider,
            &decision,
            reason.as_deref(),
        )
        .await?;
    if !inserted {
        return Err(ApiError::Conflict(
            "you already voted on this review".into(),
        ));
    }
    st.store
        .audit(
            &p.org.id,
            &p.actor(),
            "review_vote",
            Some(&format!("{} ({decision})", rev.id)),
            200,
            None,
        )
        .await;

    let wants_html = negotiate(&headers, None) == Fmt::Html;

    // Peer rejection returns directly to the proposing agent (never pings the owner).
    if decision == "reject" {
        let note = format!(
            "{voter_name}: {}",
            reason.as_deref().unwrap_or("rejected by peer review")
        );
        let decided_by = p.actor();
        st.store
            .reject_review(&rev.id, &p.org.id, &decided_by, Some(&note))
            .await?;
        st.store
            .audit(
                &p.org.id,
                &decided_by,
                "review_rejected",
                Some(&format!("{} ({})", rev.id, rev.summary)),
                200,
                None,
            )
            .await;
        if wants_html {
            return Ok(Html(
                views::message(
                    "Review rejected",
                    &format!("Rejected {} back to {}: {note}", rev.id, rev.agent_name),
                )
                .into_string(),
            )
            .into_response());
        }
        return Ok(Json(json!({
            "id": rev.id,
            "status": "rejected",
            "decision": "reject",
            "decided_by": decided_by,
            "note": note,
        }))
        .into_response());
    }

    // Evaluate peer quorum across active (non-revoked) peers.
    let active_peers = st.store.active_peers(&p.org.id, &rev.agent_id).await?;
    let active_peer_ids: HashSet<&str> = active_peers.iter().map(|a| a.id.as_str()).collect();
    let votes = st.store.review_votes(&rev.id).await?;
    let approvals: Vec<&ReviewVote> = votes
        .iter()
        .filter(|v| v.decision == "approve" && active_peer_ids.contains(v.agent_id.as_str()))
        .collect();

    let effective_required = rev
        .required_approvals
        .min(active_peers.len().max(1) as i64)
        .max(1);
    let need_cross = rev.require_cross_provider != 0
        && active_peers
            .iter()
            .any(|a| a.provider != rev.author_provider);
    let has_cross = !need_cross
        || approvals
            .iter()
            .any(|v| v.agent_provider != rev.author_provider);
    let quorum_met = (approvals.len() as i64) >= effective_required && has_cross;

    if !quorum_met {
        if wants_html {
            return Ok(Html(
                views::message(
                    "Vote recorded",
                    &format!(
                        "Recorded approval on {} ({}/{} approvals{}).",
                        rev.id,
                        approvals.len(),
                        effective_required,
                        if !has_cross {
                            "; waiting for a different-provider peer"
                        } else {
                            ""
                        }
                    ),
                )
                .into_string(),
            )
            .into_response());
        }
        return Ok(Json(json!({
            "id": rev.id,
            "status": "pending",
            "decision": "approve",
            "approvals": approvals.len(),
            "required_approvals": effective_required,
            "needs_cross_provider": !has_cross,
        }))
        .into_response());
    }

    // Quorum reached — verify repo + author still active, claim atomically, and commit!
    let repo = p.repo()?;
    if repo.repo_id != rev.repo_id {
        return Err(ApiError::Conflict(
            "the connected memory repo changed since this review was queued".into(),
        ));
    }
    let author_agent = st
        .store
        .agent(&rev.agent_id)
        .await?
        .filter(|a| a.org_id == p.org.id);
    if author_agent.as_ref().is_none_or(|a| a.revoked_at.is_some()) {
        let _ = st
            .store
            .reject_review(
                &rev.id,
                &p.org.id,
                "system",
                Some("author agent was revoked before quorum completed"),
            )
            .await;
        return Err(ApiError::Conflict(
            "the proposing agent has been revoked".into(),
        ));
    }
    let author_agent = author_agent.unwrap();

    if !st.store.claim_review_for_commit(&rev.id, &p.org.id).await? {
        return Err(ApiError::Conflict("review is no longer pending".into()));
    }

    let approver_label = approvals
        .iter()
        .map(|v| format!("agent:{}", v.agent_name))
        .collect::<Vec<_>>()
        .join(",");

    let result = commit_claimed_review(
        &st,
        &p.org.id,
        &repo,
        &rev,
        &author_agent.id,
        &author_agent.name,
        &approver_label,
        &p.actor(),
    )
    .await;

    match result {
        Ok(sha) => {
            if wants_html {
                return Ok(Html(
                    views::message(
                        "Review approved and committed",
                        &format!(
                            "Quorum reached for {}; committed at {}.",
                            rev.id,
                            &sha[..sha.len().min(8)]
                        ),
                    )
                    .into_string(),
                )
                .into_response());
            }
            let resp = Json(json!({
                "id": rev.id,
                "status": "approved",
                "decision": "approve",
                "decided_by": approver_label,
                "cursor": sha,
            }))
            .into_response();
            Ok(with_cursor(resp, &sha))
        }
        Err(e) => {
            // Terminal drift/expiration closes the review as stale so peers don't spin on it.
            let terminal = matches!(
                e,
                ApiError::Conflict(_) | ApiError::Gone(_) | ApiError::Forbidden(_)
            );
            if terminal {
                let _ = st
                    .store
                    .reject_claimed_review(&rev.id, &p.org.id, "system", Some(&e.to_string()))
                    .await;
            } else {
                let _ = st.store.release_review_claim(&rev.id, &p.org.id).await;
            }
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn commit_claimed_review(
    st: &Shared,
    org_id: &str,
    repo: &RepoRef,
    rev: &Review,
    agent_id: &str,
    agent_name: &str,
    approver_label: &str,
    audit_actor: &str,
) -> ApiResult<String> {
    let items = st.store.review_items(&rev.id).await?;
    if items.is_empty() {
        return Err(ApiError::Conflict("review has no items".into()));
    }

    // Re-validate every path (valid MemPath, never root README.md/AGENTS.md) and load staged blobs.
    let mut loaded: Vec<(&ReviewItem, Option<Vec<u8>>)> = Vec::with_capacity(items.len());
    let mut added_bytes: u64 = 0;
    for item in &items {
        MemPath::parse(&item.path, PathKind::File)?;
        if policy::is_owner_only(&item.path) {
            return Err(ApiError::Forbidden(
                "only the owner can change root README.md and AGENTS.md".into(),
            ));
        }
        let content = match &item.staged_sha {
            Some(expected_sha) => {
                let bytes = st
                    .backend
                    .read_blob(repo, expected_sha)
                    .await?
                    .ok_or_else(|| {
                        ApiError::Gone(format!(
                            "{}: staged content expired in the repository; ask the agent to resubmit",
                            item.path
                        ))
                    })?;
                if git_blob_sha(&bytes) != *expected_sha {
                    return Err(ApiError::Conflict(format!(
                        "{}: staged content hash mismatch",
                        item.path
                    )));
                }
                added_bytes += bytes.len() as u64;
                Some(bytes)
            }
            None => None,
        };
        loaded.push((item, content));
    }

    let author = Author {
        name: agent_name.to_owned(),
        email: format!("{agent_name}@agents.{}", st.cfg.host()),
    };
    let message = format!(
        "{}\nPAS-Approved-By: {approver_label}\nPAS-Review: {}",
        rev.commit_message, rev.id
    );

    for attempt in 0..5u32 {
        let head = st.backend.head(repo, true).await?;
        let tree: HashMap<String, (String, u64)> = st
            .backend
            .list_all(repo, &head)
            .await?
            .into_iter()
            .map(|e| (e.path, (e.sha, e.size)))
            .collect();

        // Re-check every touched file's SHA on main so approval never silently clobbers newer edits.
        let mut conflicts = Vec::new();
        let mut replaced_bytes: u64 = 0;
        for (item, _) in &loaded {
            let cur = tree.get(&item.path);
            let cur_sha = cur.map(|(s, _)| s.as_str());
            if cur_sha != item.base_sha.as_deref() {
                conflicts.push(item.path.clone());
            }
            if let Some((_, sz)) = cur {
                replaced_bytes += *sz;
            }
        }
        if !conflicts.is_empty() {
            return Err(ApiError::Conflict(format!(
                "changed on main since this review was queued: {}; resubmit against current head",
                conflicts.join(", ")
            )));
        }

        let current_total: u64 = tree.values().map(|(_, s)| *s).sum();
        if current_total - replaced_bytes + added_bytes > MAX_REPO_BYTES {
            return Err(ApiError::TooLarge(format!(
                "the memory is limited to {} MB in total",
                MAX_REPO_BYTES / (1024 * 1024)
            )));
        }

        let changes: Vec<Change> = loaded
            .iter()
            .map(|(item, content)| Change {
                path: item.path.clone(),
                content: content.clone(),
            })
            .collect();

        match st
            .backend
            .commit(repo, &head, &changes, &author, &message)
            .await?
        {
            CommitOutcome::Committed(sha) => {
                st.store
                    .finish_review_approved(&rev.id, org_id, &sha, approver_label)
                    .await?;
                st.store
                    .record_commit(
                        org_id,
                        repo.repo_id,
                        &sha,
                        Some(agent_id),
                        &format!("agent:{agent_name}"),
                        "review",
                        Some(&rev.id),
                    )
                    .await;
                st.store
                    .audit(
                        org_id,
                        audit_actor,
                        "review_approved",
                        Some(&format!("{} ({})", rev.id, rev.summary)),
                        200,
                        Some(&sha),
                    )
                    .await;
                return Ok(sha);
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

/// `GET /reviews/{id}/status`: status check for the originating agent or the owner.
/// Other agents (even in the same org) get 404. Never returns staged bytes.
pub async fn status(
    State(st): State<Shared>,
    p: Principal,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<FormatQuery>,
) -> ApiResult<Response> {
    let rev = st.store.review(&id).await?.ok_or(ApiError::NotFound)?;
    if rev.org_id != p.org.id {
        return Err(ApiError::NotFound);
    }
    if let Who::Agent { id: caller_id, .. } = &p.who
        && caller_id != &rev.agent_id
    {
        return Err(ApiError::NotFound);
    }
    let items = st.store.review_items(&rev.id).await?;
    let votes = st.store.review_votes(&rev.id).await?;
    let paths: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();
    let now = crate::now();
    let external_status = rev.external_status(now);

    if negotiate(&headers, q.format.as_deref()) == Fmt::Html {
        return Ok(
            Html(views::review_status(&rev, external_status, &paths, &votes).into_string())
                .into_response(),
        );
    }
    let approvals = votes.iter().filter(|v| v.decision == "approve").count();
    let body = json!({
        "id": rev.id,
        "status": external_status,
        "action": rev.action,
        "summary": rev.summary,
        "reasons": rev.reason_list(),
        "proposer_reason": rev.proposer_reason,
        "paths": paths,
        "approvals": approvals,
        "required_approvals": rev.required_approvals,
        "require_cross_provider": rev.require_cross_provider != 0,
        "votes": votes.iter().map(vote_json).collect::<Vec<_>>(),
        "created_at": rev.created_at,
        "decided_at": rev.decided_at,
        "decided_by": rev.decided_by,
        "cursor": rev.commit_sha,
        "note": rev.decision_note,
    });
    let resp = Json(body).into_response();
    match &rev.commit_sha {
        Some(c) => Ok(with_cursor(resp, c)),
        None => Ok(resp),
    }
}

fn review_summary_json(rev: &Review, now: i64) -> Value {
    json!({
        "id": rev.id,
        "agent_id": rev.agent_id,
        "agent": rev.agent_name,
        "author_provider": rev.author_provider,
        "action": rev.action,
        "summary": rev.summary,
        "reasons": rev.reason_list(),
        "proposer_reason": rev.proposer_reason,
        "required_approvals": rev.required_approvals,
        "require_cross_provider": rev.require_cross_provider != 0,
        "bulk_destructive": rev.bulk_destructive != 0,
        "status": rev.external_status(now),
        "created_at": rev.created_at,
        "decided_at": rev.decided_at,
        "decided_by": rev.decided_by,
        "cursor": rev.commit_sha,
        "note": rev.decision_note,
    })
}

fn vote_json(v: &ReviewVote) -> Value {
    json!({
        "agent": v.agent_name,
        "provider": v.agent_provider,
        "decision": v.decision,
        "reason": v.reason,
        "at": v.created_at,
    })
}

fn preview_json(i: &ReviewItemPreview) -> Value {
    json!({
        "path": i.path,
        "from_path": i.from_path,
        "op": i.op,
        "size": i.size,
        "binary": i.binary,
        "diff": i.diff,
        "conflict": i.conflict,
        "missing_blob": i.missing_blob,
        "masked": i.masked,
    })
}

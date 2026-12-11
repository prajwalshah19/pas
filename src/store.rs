//! SQLite access. Identity data only (orgs, agents, sessions, codes, audit).

use crate::crypto::{new_id, sha256};
use crate::repo::RepoRef;
use crate::runtime::{Clock, SystemClock};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{FromRow, SqlitePool};
use std::str::FromStr;
use std::sync::Arc;

/// How long a `committing` review lease remains valid before recovery reclaims it.
pub const COMMIT_LEASE_SECS: i64 = 120;

#[derive(Clone)]
pub struct Store {
    pub pool: SqlitePool,
    clock: Arc<dyn Clock>,
}

#[derive(Debug, Clone, FromRow)]
pub struct Org {
    pub id: String,
    pub slug: String,
    pub admin_gh_id: i64,
    pub admin_gh_login: String,
    pub admin_name: String,
    pub installation_id: Option<i64>,
    pub repo_id: Option<i64>,
    pub repo_full_name: Option<String>,
    pub created_at: i64,
}

impl Org {
    pub fn repo(&self) -> Option<RepoRef> {
        Some(RepoRef {
            installation_id: self.installation_id?,
            repo_id: self.repo_id?,
            full_name: self.repo_full_name.clone()?,
        })
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct Agent {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub provider: String,
    pub contact: Option<String>,
    pub password_hash: Option<String>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, FromRow)]
pub struct Session {
    pub id_hash: Vec<u8>,
    pub kind: String,
    pub subject_id: String,
    pub sliding: i64,
    pub csrf: String,
    pub expires_at: i64,
    pub created_at: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct ApiKey {
    pub id: String,
    pub agent_id: String,
    pub secret_hash: Vec<u8>,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, FromRow)]
pub struct AuditRow {
    pub id: i64,
    pub org_id: String,
    pub actor: String,
    pub action: String,
    pub path: Option<String>,
    pub status: Option<i64>,
    pub cursor: Option<String>,
    pub at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewStatus {
    Pending,
    Committing,
    Approved,
    Rejected,
}

impl ReviewStatus {
    pub fn parse(raw: &str) -> Self {
        match raw {
            "pending" => Self::Pending,
            "committing" => Self::Committing,
            "approved" => Self::Approved,
            "rejected" => Self::Rejected,
            other => {
                tracing::error!(status = other, "unknown review status in database");
                Self::Pending
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Committing => "committing",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Pending, Self::Committing)
                | (Self::Pending, Self::Rejected)
                | (Self::Committing, Self::Pending)
                | (Self::Committing, Self::Approved)
                | (Self::Committing, Self::Rejected)
                | (Self::Committing, Self::Committing)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewOp {
    Create,
    Modify,
    Delete,
    MoveTo,
    MoveFrom,
}

impl ReviewOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Modify => "modify",
            Self::Delete => "delete",
            Self::MoveTo => "move_to",
            Self::MoveFrom => "move_from",
        }
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct Review {
    pub id: String,
    pub org_id: String,
    pub repo_id: i64,
    pub agent_id: String,
    pub agent_name: String,
    pub author_provider: String,
    pub action: String,
    pub summary: String,
    pub reasons: String,
    pub commit_message: String,
    pub base_head: String,
    pub status: String,
    pub proposer_reason: Option<String>,
    pub created_at: i64,
    pub committing_at: Option<i64>,
    pub decided_at: Option<i64>,
    pub decided_by: Option<String>,
    pub commit_sha: Option<String>,
    pub decision_note: Option<String>,
}

impl Review {
    pub fn status_enum(&self) -> ReviewStatus {
        ReviewStatus::parse(&self.status)
    }

    pub fn reason_list(&self) -> Vec<String> {
        serde_json::from_str(&self.reasons).unwrap_or_default()
    }

    pub fn external_status(&self) -> &'static str {
        match self.status_enum() {
            ReviewStatus::Pending | ReviewStatus::Committing => "pending",
            ReviewStatus::Approved => "approved",
            ReviewStatus::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct ReviewVote {
    pub id: i64,
    pub review_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub agent_provider: String,
    pub decision: String,
    pub reason: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct ReviewItem {
    pub id: i64,
    pub review_id: String,
    pub path: String,
    pub from_path: Option<String>,
    pub op: String,
    pub base_sha: Option<String>,
    pub staged_sha: Option<String>,
    pub size: i64,
    pub binary: i64,
    pub masked_json: String,
}

pub struct NewReview<'a> {
    pub org_id: &'a str,
    pub repo_id: i64,
    pub agent_id: &'a str,
    pub agent_name: &'a str,
    pub author_provider: &'a str,
    pub action: &'a str,
    pub summary: &'a str,
    pub reasons: &'a [String],
    pub commit_message: &'a str,
    pub base_head: &'a str,
    pub proposer_reason: Option<&'a str>,
}

pub struct NewReviewItem {
    pub path: String,
    pub from_path: Option<String>,
    pub op: String,
    pub base_sha: Option<String>,
    pub staged_sha: Option<String>,
    pub size: i64,
    pub binary: bool,
    pub masked_json: String,
}

pub struct NewSession {
    /// The value to hand out (cookie or bearer token). Only its hash is stored.
    pub token: String,
    pub csrf: String,
}

impl Store {
    pub async fn connect(url: &str) -> Result<Self, sqlx::Error> {
        Self::connect_with_clock(url, Arc::new(SystemClock)).await
    }

    pub async fn connect_with_clock(url: &str, clock: Arc<dyn Clock>) -> Result<Self, sqlx::Error> {
        let opts = SqliteConnectOptions::from_str(url)?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(5));
        // Migrate on one connection with foreign keys off, as SQLite requires for rebuilding a
        // table that others reference (sqlx wraps each migration in a transaction, where the
        // pragma can't change). Then check nothing was left dangling before serving.
        {
            use sqlx::Connection;
            let mut conn =
                sqlx::SqliteConnection::connect_with(&opts.clone().foreign_keys(false)).await?;
            sqlx::migrate!("./migrations").run(&mut conn).await?;
            let dangling: Vec<(String,)> =
                sqlx::query_as("select \"table\" from pragma_foreign_key_check")
                    .fetch_all(&mut conn)
                    .await?;
            if !dangling.is_empty() {
                return Err(sqlx::Error::Protocol(format!(
                    "foreign key check failed after migrating: {dangling:?}"
                )));
            }
            conn.close().await?;
        }
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts.foreign_keys(true))
            .await?;
        let store = Store { pool, clock };
        let recovered = store.recover_stuck_reviews().await?;
        if recovered > 0 {
            tracing::warn!(recovered, "recovered stuck committing reviews on startup");
        }
        Ok(store)
    }

    pub fn now(&self) -> i64 {
        self.clock.now()
    }

    pub async fn ping(&self) -> bool {
        sqlx::query("select 1").execute(&self.pool).await.is_ok()
    }

    // ---- orgs ----

    pub async fn org(&self, id: &str) -> sqlx::Result<Option<Org>> {
        sqlx::query_as("select * from orgs where id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn org_by_slug(&self, slug: &str) -> sqlx::Result<Option<Org>> {
        sqlx::query_as("select * from orgs where slug = ?")
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn org_by_admin(&self, gh_id: i64) -> sqlx::Result<Option<Org>> {
        sqlx::query_as("select * from orgs where admin_gh_id = ?")
            .bind(gh_id)
            .fetch_optional(&self.pool)
            .await
    }

    /// Creates an org with a unique slug derived from `slug` (adds -2, -3, … on collision).
    pub async fn create_org(
        &self,
        slug: &str,
        gh_id: i64,
        gh_login: &str,
        name: &str,
    ) -> sqlx::Result<Org> {
        let mut candidate = slug.to_owned();
        for n in 2..1000 {
            if self.org_by_slug(&candidate).await?.is_none() {
                break;
            }
            candidate = format!("{slug}-{n}");
        }
        let id = new_id("org");
        sqlx::query("insert into orgs (id, slug, admin_gh_id, admin_gh_login, admin_name, created_at) values (?,?,?,?,?,?)")
            .bind(&id)
            .bind(&candidate)
            .bind(gh_id)
            .bind(gh_login)
            .bind(name)
            .bind(self.now())
            .execute(&self.pool)
            .await?;
        self.org(&id).await?.ok_or(sqlx::Error::RowNotFound)
    }

    pub async fn set_installation(
        &self,
        org_id: &str,
        inst: i64,
        repo_id: i64,
        full_name: &str,
    ) -> sqlx::Result<()> {
        sqlx::query(
            "update orgs set installation_id = ?, repo_id = ?, repo_full_name = ? where id = ?",
        )
        .bind(inst)
        .bind(repo_id)
        .bind(full_name)
        .bind(org_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn clear_installation(&self, inst: i64) -> sqlx::Result<()> {
        sqlx::query("update orgs set installation_id = null, repo_id = null, repo_full_name = null where installation_id = ?")
            .bind(inst)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn clear_repo(&self, repo_id: i64) -> sqlx::Result<()> {
        sqlx::query("update orgs set installation_id = null, repo_id = null, repo_full_name = null where repo_id = ?")
            .bind(repo_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- agents ----

    pub async fn create_agent(
        &self,
        org_id: &str,
        name: &str,
        provider: &str,
        password_hash: Option<&str>,
    ) -> sqlx::Result<Agent> {
        let id = new_id("agt");
        sqlx::query("insert into agents (id, org_id, name, provider, password_hash, created_at) values (?,?,?,?,?,?)")
            .bind(&id)
            .bind(org_id)
            .bind(name)
            .bind(provider)
            .bind(password_hash)
            .bind(self.now())
            .execute(&self.pool)
            .await?;
        self.agent(&id).await?.ok_or(sqlx::Error::RowNotFound)
    }

    pub async fn agent(&self, id: &str) -> sqlx::Result<Option<Agent>> {
        sqlx::query_as("select * from agents where id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn agent_by_name(&self, org_id: &str, name: &str) -> sqlx::Result<Option<Agent>> {
        sqlx::query_as("select * from agents where org_id = ? and name = ?")
            .bind(org_id)
            .bind(name)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn agents(&self, org_id: &str) -> sqlx::Result<Vec<Agent>> {
        sqlx::query_as(
            "select * from agents where org_id = ? order by revoked_at is not null, name",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
    }

    pub async fn set_contact(&self, agent_id: &str, contact: Option<&str>) -> sqlx::Result<()> {
        sqlx::query("update agents set contact = ? where id = ?")
            .bind(contact)
            .bind(agent_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_credentials(&self, agent_id: &str, password_hash: &str) -> sqlx::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("update agents set password_hash = ? where id = ?")
            .bind(password_hash)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        // New credentials end existing browser sessions.
        sqlx::query("delete from sessions where kind = 'agent' and subject_id = ?")
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }

    /// Revokes the agent, its sessions, and its API keys in one transaction.
    pub async fn revoke_agent(&self, agent_id: &str) -> sqlx::Result<()> {
        let t = self.now();
        let mut tx = self.pool.begin().await?;
        sqlx::query("update agents set revoked_at = ? where id = ? and revoked_at is null")
            .bind(t)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from sessions where kind = 'agent' and subject_id = ?")
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("update api_keys set revoked_at = ? where agent_id = ? and revoked_at is null")
            .bind(t)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from oauth_codes where agent_id = ?")
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from oauth_tokens where agent_id = ?")
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("delete from oauth_refresh_tokens where agent_id = ?")
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }

    // ---- api keys ----

    /// Returns the full key `pas_<id>_<secret>`, shown once.
    pub async fn create_api_key(&self, agent_id: &str, ttl_secs: i64) -> sqlx::Result<String> {
        let id: String = bs58::encode(crate::crypto::random_bytes(9)).into_string();
        let secret = crate::crypto::random_token(32);
        sqlx::query("insert into api_keys (id, agent_id, secret_hash, expires_at, created_at) values (?,?,?,?,?)")
            .bind(&id)
            .bind(agent_id)
            .bind(sha256(secret.as_bytes()))
            .bind(self.now() + ttl_secs)
            .bind(self.now())
            .execute(&self.pool)
            .await?;
        Ok(format!("pas_{id}_{secret}"))
    }

    pub async fn api_key(&self, id: &str) -> sqlx::Result<Option<ApiKey>> {
        sqlx::query_as("select * from api_keys where id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn api_keys(&self, agent_id: &str) -> sqlx::Result<Vec<ApiKey>> {
        sqlx::query_as("select * from api_keys where agent_id = ? order by created_at desc")
            .bind(agent_id)
            .fetch_all(&self.pool)
            .await
    }

    // ---- sessions ----

    pub async fn create_session(
        &self,
        kind: &str,
        subject_id: &str,
        ttl: i64,
        sliding: bool,
    ) -> sqlx::Result<NewSession> {
        let token = crate::crypto::random_token(32);
        let csrf = crate::crypto::random_token(16);
        let t = self.now();
        sqlx::query("insert into sessions (id_hash, kind, subject_id, sliding, csrf, expires_at, created_at, last_seen) values (?,?,?,?,?,?,?,?)")
            .bind(sha256(token.as_bytes()))
            .bind(kind)
            .bind(subject_id)
            .bind(sliding as i64)
            .bind(&csrf)
            .bind(t + ttl)
            .bind(t)
            .bind(t)
            .execute(&self.pool)
            .await?;
        Ok(NewSession { token, csrf })
    }

    /// Looks up a live session by its token, extending sliding sessions at most once an hour.
    pub async fn session(&self, token: &str, sliding_ttl: i64) -> sqlx::Result<Option<Session>> {
        let hash = sha256(token.as_bytes());
        let s: Option<Session> = sqlx::query_as("select * from sessions where id_hash = ?")
            .bind(&hash)
            .fetch_optional(&self.pool)
            .await?;
        let Some(s) = s else { return Ok(None) };
        let t = self.now();
        if s.expires_at <= t {
            sqlx::query("delete from sessions where id_hash = ?")
                .bind(&hash)
                .execute(&self.pool)
                .await?;
            return Ok(None);
        }
        if s.sliding == 1 && t - s.last_seen > 3600 {
            sqlx::query("update sessions set last_seen = ?, expires_at = ? where id_hash = ?")
                .bind(t)
                .bind(t + sliding_ttl)
                .bind(&hash)
                .execute(&self.pool)
                .await?;
        }
        Ok(Some(s))
    }

    pub async fn delete_session(&self, token: &str) -> sqlx::Result<()> {
        sqlx::query("delete from sessions where id_hash = ?")
            .bind(sha256(token.as_bytes()))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- rate limits ----

    pub async fn writes_this_hour(&self, agent_id: &str) -> sqlx::Result<i64> {
        let w: Option<(i64,)> =
            sqlx::query_as("select writes from rate where agent_id = ? and window = ?")
                .bind(agent_id)
                .bind(self.now() / 3600)
                .fetch_optional(&self.pool)
                .await?;
        Ok(w.map(|x| x.0).unwrap_or(0))
    }

    pub async fn count_write(&self, agent_id: &str) -> sqlx::Result<()> {
        sqlx::query("insert into rate (agent_id, window, writes) values (?, ?, 1) on conflict (agent_id, window) do update set writes = writes + 1")
            .bind(agent_id)
            .bind(self.now() / 3600)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Fixed-window throttle. Returns true if `key` is over `max` within `window` seconds.
    pub async fn throttled(&self, key: &str, max: i64, window: i64) -> sqlx::Result<bool> {
        let row: Option<(i64, i64)> =
            sqlx::query_as("select count, window_start from login_failures where key = ?")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?;
        Ok(
            matches!(row, Some((count, start)) if self.now().saturating_sub(start) < window && count >= max),
        )
    }

    pub async fn record_failure(&self, key: &str, window: i64) -> sqlx::Result<()> {
        let t = self.now();
        sqlx::query(
            "insert into login_failures (key, count, window_start) values (?, 1, ?)
             on conflict (key) do update set
               count = case when ? - window_start >= ? then 1 else count + 1 end,
               window_start = case when ? - window_start >= ? then ? else window_start end",
        )
        .bind(key)
        .bind(t)
        .bind(t)
        .bind(window)
        .bind(t)
        .bind(window)
        .bind(t)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn clear_failures(&self, key: &str) -> sqlx::Result<()> {
        sqlx::query("delete from login_failures where key = ?")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- audit ----

    pub async fn audit(
        &self,
        org_id: &str,
        actor: &str,
        action: &str,
        path: Option<&str>,
        status: u16,
        cursor: Option<&str>,
    ) {
        let r = sqlx::query("insert into audit (org_id, actor, action, path, status, cursor, at) values (?,?,?,?,?,?,?)")
            .bind(org_id)
            .bind(actor)
            .bind(action)
            .bind(path)
            .bind(status as i64)
            .bind(cursor)
            .bind(self.now())
            .execute(&self.pool)
            .await;
        if let Err(e) = r {
            tracing::error!(error = %e, "audit write failed");
        }
    }

    /// Each agent's first and last successful sync (`GET /changes`), keyed by agent name.
    pub async fn sync_times(
        &self,
        org_id: &str,
    ) -> sqlx::Result<std::collections::HashMap<String, (i64, i64)>> {
        let rows: Vec<(String, i64, i64)> = sqlx::query_as(
            "select substr(actor, 7), min(at), max(at) from audit \
             where org_id = ? and action = 'changes' and status = 200 and actor like 'agent:%' \
             group by actor",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|(n, f, l)| (n, (f, l))).collect())
    }

    pub async fn audit_rows(
        &self,
        org_id: &str,
        actor: Option<&str>,
        path_prefix: Option<&str>,
        limit: i64,
    ) -> sqlx::Result<Vec<AuditRow>> {
        sqlx::query_as(
            "select * from audit where org_id = ? and (? is null or actor = ?) and (? is null or path like ? || '%') order by id desc limit ?",
        )
        .bind(org_id)
        .bind(actor)
        .bind(actor)
        .bind(path_prefix)
        .bind(path_prefix)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
    }

    /// Writes a consistent copy with `VACUUM INTO` and keeps the newest `keep` copies.
    pub async fn backup(&self, dir: &str, keep: usize) -> Result<String, String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let stamp = crate::views::fmt_time(self.now()).replace([' ', ':'], "-");
        let path = format!("{}/pas-{stamp}.db", dir.trim_end_matches('/'));
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("removing existing backup {path}: {e}"));
        }
        sqlx::query("vacuum into ?")
            .bind(&path)
            .execute(&self.pool)
            .await
            .map_err(|e| e.to_string())?;
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("pas-") && n.ends_with(".db"))
            })
            .collect();
        files.sort();
        while files.len() > keep {
            let old = files.remove(0);
            if let Err(e) = std::fs::remove_file(&old)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %old.display(), error = %e, "could not prune old backup");
            }
        }
        Ok(path)
    }

    /// Periodic cleanup of expired rows and stuck committing review leases.
    pub async fn purge(&self) -> sqlx::Result<()> {
        let t = self.now();
        sqlx::query("delete from sessions where expires_at <= ?")
            .bind(t)
            .execute(&self.pool)
            .await?;
        sqlx::query("delete from rate where window < ?")
            .bind((t / 3600).saturating_sub(48))
            .execute(&self.pool)
            .await?;
        sqlx::query("delete from login_failures where window_start <= ?")
            .bind(t.saturating_sub(86400))
            .execute(&self.pool)
            .await?;
        self.purge_oauth(t).await?;
        let _recovered = self.recover_stuck_reviews().await?;
        Ok(())
    }

    // ---- reviews ----

    pub async fn create_review(
        &self,
        r: NewReview<'_>,
        items: &[NewReviewItem],
    ) -> sqlx::Result<Review> {
        let id = new_id("rev");
        let t = self.now();
        let reasons_json = serde_json::to_string(r.reasons).unwrap_or_else(|_| "[]".into());
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "insert into reviews (id, org_id, repo_id, agent_id, agent_name, author_provider, action, summary, reasons, commit_message, base_head, status, required_approvals, require_cross_provider, bulk_destructive, proposer_reason, created_at) \
             values (?,?,?,?,?,?,?,?,?,?,?,'pending',1,0,0,?,?)",
        )
        .bind(&id)
        .bind(r.org_id)
        .bind(r.repo_id)
        .bind(r.agent_id)
        .bind(r.agent_name)
        .bind(r.author_provider)
        .bind(r.action)
        .bind(r.summary)
        .bind(&reasons_json)
        .bind(r.commit_message)
        .bind(r.base_head)
        .bind(r.proposer_reason)
        .bind(t)
        .execute(&mut *tx)
        .await?;

        for item in items {
            sqlx::query(
                "insert into review_items (review_id, path, from_path, op, base_sha, staged_sha, size, binary, masked_json) \
                 values (?,?,?,?,?,?,?,?,?)",
            )
            .bind(&id)
            .bind(&item.path)
            .bind(&item.from_path)
            .bind(&item.op)
            .bind(&item.base_sha)
            .bind(&item.staged_sha)
            .bind(item.size)
            .bind(item.binary as i64)
            .bind(&item.masked_json)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        self.review(&id).await?.ok_or(sqlx::Error::RowNotFound)
    }

    pub async fn review(&self, id: &str) -> sqlx::Result<Option<Review>> {
        sqlx::query_as("select * from reviews where id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn review_items(&self, review_id: &str) -> sqlx::Result<Vec<ReviewItem>> {
        sqlx::query_as("select * from review_items where review_id = ? order by id")
            .bind(review_id)
            .fetch_all(&self.pool)
            .await
    }

    pub async fn reviews(&self, org_id: &str, limit: i64) -> sqlx::Result<Vec<Review>> {
        sqlx::query_as(
            "select * from reviews where org_id = ? \
             order by case when status = 'pending' then 0 else 1 end, created_at desc limit ?",
        )
        .bind(org_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
    }

    /// Pending reviews in `org_id` that need a vote from `peer_agent_id`
    /// (authored by another agent, and this peer hasn't voted yet).
    pub async fn pending_reviews_for_peer(
        &self,
        org_id: &str,
        peer_agent_id: &str,
    ) -> sqlx::Result<Vec<Review>> {
        sqlx::query_as(
            "select * from reviews r \
             where r.org_id = ? and r.status = 'pending' and r.agent_id != ? \
               and not exists (select 1 from review_votes v where v.review_id = r.id and v.agent_id = ?) \
             order by r.created_at asc limit 50",
        )
        .bind(org_id)
        .bind(peer_agent_id)
        .bind(peer_agent_id)
        .fetch_all(&self.pool)
        .await
    }

    pub async fn pending_review_count(&self, org_id: &str) -> sqlx::Result<i64> {
        let row: (i64,) =
            sqlx::query_as("select count(*) from reviews where org_id = ? and status = 'pending'")
                .bind(org_id)
                .fetch_one(&self.pool)
                .await?;
        Ok(row.0)
    }

    /// Record one immutable peer vote. Returns `false` if this agent already voted on this review.
    pub async fn add_review_vote(
        &self,
        review_id: &str,
        agent_id: &str,
        agent_name: &str,
        agent_provider: &str,
        decision: &str,
        reason: Option<&str>,
    ) -> sqlx::Result<bool> {
        let r = sqlx::query(
            "insert into review_votes (review_id, agent_id, agent_name, agent_provider, decision, reason, created_at) \
             values (?,?,?,?,?,?,?)",
        )
        .bind(review_id)
        .bind(agent_id)
        .bind(agent_name)
        .bind(agent_provider)
        .bind(decision)
        .bind(reason)
        .bind(self.now())
        .execute(&self.pool)
        .await;
        match r {
            Ok(_) => Ok(true),
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub async fn review_votes(&self, review_id: &str) -> sqlx::Result<Vec<ReviewVote>> {
        sqlx::query_as("select * from review_votes where review_id = ? order by id")
            .bind(review_id)
            .fetch_all(&self.pool)
            .await
    }

    /// Reclaim any review stuck in `committing` past `COMMIT_LEASE_SECS` (e.g. after a crash).
    pub async fn recover_stuck_reviews(&self) -> sqlx::Result<u64> {
        let cutoff = self.now().saturating_sub(COMMIT_LEASE_SECS);
        let r = sqlx::query(
            "update reviews set status = 'pending', committing_at = null \
             where status = 'committing' and coalesce(committing_at, 0) <= ?",
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected())
    }

    /// Atomically claim a pending review for commit (`pending` -> `committing`), or reclaim an
    /// expired `committing` lease. Returns false if another live request already holds it or it
    /// was decided.
    pub async fn claim_review_for_commit(&self, id: &str, org_id: &str) -> sqlx::Result<bool> {
        let t = self.now();
        let expired = t.saturating_sub(COMMIT_LEASE_SECS);
        let r = sqlx::query(
            "update reviews set status = 'committing', committing_at = ? \
             where id = ? and org_id = ? \
               and (status = 'pending' or (status = 'committing' and coalesce(committing_at, 0) <= ?))",
        )
        .bind(t)
        .bind(id)
        .bind(org_id)
        .bind(expired)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Restore a claimed review back to `pending` when commit failed before landing.
    pub async fn release_review_claim(&self, id: &str, org_id: &str) -> sqlx::Result<()> {
        sqlx::query(
            "update reviews set status = 'pending', committing_at = null \
             where id = ? and org_id = ? and status = 'committing'",
        )
        .bind(id)
        .bind(org_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn finish_review_approved(
        &self,
        id: &str,
        org_id: &str,
        commit_sha: &str,
        decided_by: &str,
    ) -> sqlx::Result<bool> {
        let r = sqlx::query(
            "update reviews set status = 'approved', committing_at = null, decided_at = ?, decided_by = ?, commit_sha = ? \
             where id = ? and org_id = ? and status = 'committing'",
        )
        .bind(self.now())
        .bind(decided_by)
        .bind(commit_sha)
        .bind(id)
        .bind(org_id)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn reject_review(
        &self,
        id: &str,
        org_id: &str,
        decided_by: &str,
        note: Option<&str>,
    ) -> sqlx::Result<bool> {
        let r = sqlx::query(
            "update reviews set status = 'rejected', committing_at = null, decided_at = ?, decided_by = ?, decision_note = ? \
             where id = ? and org_id = ? and status = 'pending'",
        )
        .bind(self.now())
        .bind(decided_by)
        .bind(note)
        .bind(id)
        .bind(org_id)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Mark a claimed review rejected (used when peer approval discovers stale main / expired blob).
    pub async fn reject_claimed_review(
        &self,
        id: &str,
        org_id: &str,
        decided_by: &str,
        note: Option<&str>,
    ) -> sqlx::Result<bool> {
        let r = sqlx::query(
            "update reviews set status = 'rejected', committing_at = null, decided_at = ?, decided_by = ?, decision_note = ? \
             where id = ? and org_id = ? and status = 'committing'",
        )
        .bind(self.now())
        .bind(decided_by)
        .bind(note)
        .bind(id)
        .bind(org_id)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    // ---- commit attribution ----

    #[allow(clippy::too_many_arguments)]
    pub async fn record_commit(
        &self,
        org_id: &str,
        repo_id: i64,
        sha: &str,
        agent_id: Option<&str>,
        actor: &str,
        source: &str,
        review_id: Option<&str>,
    ) {
        let r = sqlx::query(
            "insert or ignore into commit_log (org_id, repo_id, sha, agent_id, actor, source, review_id, at) \
             values (?,?,?,?,?,?,?,?)",
        )
        .bind(org_id)
        .bind(repo_id)
        .bind(sha)
        .bind(agent_id)
        .bind(actor)
        .bind(source)
        .bind(review_id)
        .bind(self.now())
        .execute(&self.pool)
        .await;
        if let Err(e) = r {
            tracing::error!(error = %e, "commit_log write failed");
        }
    }

    /// Test helper: adjust a commit_log row's timestamp.
    pub async fn set_commit_log_time(&self, org_id: &str, sha: &str, at: i64) -> sqlx::Result<()> {
        sqlx::query("update commit_log set at = ? where org_id = ? and sha = ?")
            .bind(at)
            .bind(org_id)
            .bind(sha)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Authenticated commit SHAs for `agent_id` (with fallback to pre-migration `audit` rows
    /// for `agent:<agent_name>`) at or after `since`. Never matches owner commits or unauthenticated
    /// commits pushed directly to GitHub.
    pub async fn agent_commit_shas_since(
        &self,
        org_id: &str,
        repo_id: i64,
        agent_id: &str,
        agent_name: &str,
        since: i64,
    ) -> sqlx::Result<std::collections::HashSet<String>> {
        let mut shas: Vec<(String,)> = sqlx::query_as(
            "select sha from commit_log where org_id = ? and repo_id = ? and agent_id = ? and at >= ?",
        )
        .bind(org_id)
        .bind(repo_id)
        .bind(agent_id)
        .bind(since)
        .fetch_all(&self.pool)
        .await?;

        let actor = format!("agent:{agent_name}");
        let legacy: Vec<(String,)> = sqlx::query_as(
            "select cursor from audit \
             where org_id = ? and actor = ? and action in ('put', 'delete', 'mv', 'batch') \
               and status in (200, 201) and cursor is not null and at >= ? \
               and cursor not in (select sha from commit_log where org_id = ? and repo_id = ?)",
        )
        .bind(org_id)
        .bind(&actor)
        .bind(since)
        .bind(org_id)
        .bind(repo_id)
        .fetch_all(&self.pool)
        .await?;
        shas.extend(legacy);
        Ok(shas.into_iter().map(|(s,)| s).collect())
    }

    // ---- OAuth 2.1 (MCP remote clients) ----

    async fn purge_oauth(&self, t: i64) -> sqlx::Result<()> {
        sqlx::query("delete from oauth_codes where expires_at <= ?")
            .bind(t)
            .execute(&self.pool)
            .await?;
        sqlx::query("delete from oauth_tokens where expires_at <= ? or revoked_at is not null")
            .bind(t)
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "delete from oauth_refresh_tokens where expires_at <= ? or (revoked_at is not null and revoked_at <= ?)",
        )
        .bind(t)
        .bind(t.saturating_sub(86400))
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "delete from oauth_clients where created_at <= ? \
             and client_id not in (select distinct client_id from oauth_tokens) \
             and client_id not in (select distinct client_id from oauth_refresh_tokens)",
        )
        .bind(t.saturating_sub(30 * 86400))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn create_oauth_client(
        &self,
        client_name: &str,
        redirect_uris: &[String],
    ) -> sqlx::Result<OAuthClient> {
        let client_id = new_id("pmc");
        let uris_json = serde_json::to_string(redirect_uris).unwrap_or_else(|_| "[]".into());
        sqlx::query(
            "insert into oauth_clients (client_id, client_name, redirect_uris, created_at) values (?,?,?,?)",
        )
        .bind(&client_id)
        .bind(client_name)
        .bind(&uris_json)
        .bind(self.now())
        .execute(&self.pool)
        .await?;
        self.oauth_client(&client_id)
            .await?
            .ok_or(sqlx::Error::RowNotFound)
    }

    pub async fn oauth_client(&self, client_id: &str) -> sqlx::Result<Option<OAuthClient>> {
        sqlx::query_as("select * from oauth_clients where client_id = ?")
            .bind(client_id)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn create_oauth_code(&self, c: NewOAuthCode<'_>) -> sqlx::Result<String> {
        let code = format!("pmc_code_{}", crate::crypto::random_token(32));
        let deny_json = serde_json::to_string(c.deny_prefixes).unwrap_or_else(|_| "[]".into());
        sqlx::query(
            "insert into oauth_codes (code_hash, client_id, redirect_uri, code_challenge, resource, org_id, agent_id, scope, deny_prefixes, expires_at) \
             values (?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(sha256(code.as_bytes()))
        .bind(c.client_id)
        .bind(c.redirect_uri)
        .bind(c.code_challenge)
        .bind(c.resource)
        .bind(c.org_id)
        .bind(c.agent_id)
        .bind(c.scope)
        .bind(&deny_json)
        .bind(self.now() + c.ttl_secs)
        .execute(&self.pool)
        .await?;
        Ok(code)
    }

    /// Atomically consumes a single-use authorization code if unused and unexpired.
    pub async fn consume_oauth_code(&self, code: &str) -> sqlx::Result<Option<OAuthCode>> {
        let hash = sha256(code.as_bytes());
        let t = self.now();
        let mut tx = self.pool.begin().await?;
        let r = sqlx::query(
            "update oauth_codes set used_at = ? where code_hash = ? and used_at is null and expires_at > ?",
        )
        .bind(t)
        .bind(&hash)
        .bind(t)
        .execute(&mut *tx)
        .await?;
        if r.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(None);
        }
        let row: Option<OAuthCode> =
            sqlx::query_as("select * from oauth_codes where code_hash = ?")
                .bind(&hash)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_oauth_token_pair(
        &self,
        family_id: Option<&str>,
        client_id: &str,
        org_id: &str,
        agent_id: &str,
        scope: &str,
        deny_prefixes_json: &str,
        resource: Option<&str>,
        access_ttl: i64,
        refresh_ttl: i64,
    ) -> sqlx::Result<(String, String)> {
        let fam = family_id
            .map(str::to_owned)
            .unwrap_or_else(|| new_id("fam"));
        let access = format!("pmt_{}", crate::crypto::random_token(32));
        let refresh = format!("pmr_{}", crate::crypto::random_token(32));
        let t = self.now();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "insert into oauth_tokens (token_hash, family_id, client_id, org_id, agent_id, scope, deny_prefixes, resource, expires_at, created_at) \
             values (?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(sha256(access.as_bytes()))
        .bind(&fam)
        .bind(client_id)
        .bind(org_id)
        .bind(agent_id)
        .bind(scope)
        .bind(deny_prefixes_json)
        .bind(resource)
        .bind(t + access_ttl)
        .bind(t)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "insert into oauth_refresh_tokens (token_hash, family_id, client_id, org_id, agent_id, scope, deny_prefixes, resource, expires_at, created_at) \
             values (?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(sha256(refresh.as_bytes()))
        .bind(&fam)
        .bind(client_id)
        .bind(org_id)
        .bind(agent_id)
        .bind(scope)
        .bind(deny_prefixes_json)
        .bind(resource)
        .bind(t + refresh_ttl)
        .bind(t)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((access, refresh))
    }

    pub async fn oauth_token(&self, access_token: &str) -> sqlx::Result<Option<OAuthToken>> {
        sqlx::query_as(
            "select * from oauth_tokens where token_hash = ? and revoked_at is null and expires_at > ?",
        )
        .bind(sha256(access_token.as_bytes()))
        .bind(self.now())
        .fetch_optional(&self.pool)
        .await
    }

    pub async fn oauth_refresh_token(
        &self,
        refresh_token: &str,
    ) -> sqlx::Result<Option<OAuthRefreshToken>> {
        sqlx::query_as("select * from oauth_refresh_tokens where token_hash = ?")
            .bind(sha256(refresh_token.as_bytes()))
            .fetch_optional(&self.pool)
            .await
    }

    /// Marks a refresh token rotated once; returns `false` if already rotated or revoked.
    pub async fn mark_refresh_rotated(&self, refresh_token: &str) -> sqlx::Result<bool> {
        let r = sqlx::query(
            "update oauth_refresh_tokens set rotated_at = ? \
             where token_hash = ? and rotated_at is null and revoked_at is null and expires_at > ?",
        )
        .bind(self.now())
        .bind(sha256(refresh_token.as_bytes()))
        .bind(self.now())
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Revokes every access and refresh token in `family_id` (used on refresh-token reuse detection).
    pub async fn revoke_oauth_family(&self, family_id: &str) -> sqlx::Result<()> {
        let t = self.now();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "update oauth_tokens set revoked_at = ? where family_id = ? and revoked_at is null",
        )
        .bind(t)
        .bind(family_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "update oauth_refresh_tokens set revoked_at = ? where family_id = ? and revoked_at is null",
        )
        .bind(t)
        .bind(family_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: String,
    pub created_at: i64,
}

impl OAuthClient {
    pub fn redirect_uri_list(&self) -> Vec<String> {
        serde_json::from_str(&self.redirect_uris).unwrap_or_default()
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct OAuthCode {
    pub code_hash: Vec<u8>,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub resource: Option<String>,
    pub org_id: String,
    pub agent_id: String,
    pub scope: String,
    pub deny_prefixes: String,
    pub expires_at: i64,
    pub used_at: Option<i64>,
}

#[derive(Debug, Clone, FromRow)]
pub struct OAuthToken {
    pub token_hash: Vec<u8>,
    pub family_id: String,
    pub client_id: String,
    pub org_id: String,
    pub agent_id: String,
    pub scope: String,
    pub deny_prefixes: String,
    pub resource: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

impl OAuthToken {
    pub fn deny_prefix_list(&self) -> Vec<String> {
        serde_json::from_str(&self.deny_prefixes).unwrap_or_default()
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct OAuthRefreshToken {
    pub token_hash: Vec<u8>,
    pub family_id: String,
    pub client_id: String,
    pub org_id: String,
    pub agent_id: String,
    pub scope: String,
    pub deny_prefixes: String,
    pub resource: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
    pub rotated_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

pub struct NewOAuthCode<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub code_challenge: &'a str,
    pub resource: Option<&'a str>,
    pub org_id: &'a str,
    pub agent_id: &'a str,
    pub scope: &'a str,
    pub deny_prefixes: &'a [String],
    pub ttl_secs: i64,
}

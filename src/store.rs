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
    pub oauth_token: Option<Vec<u8>>,
    pub created_at: i64,
}

impl Org {
    pub fn repo(&self) -> Option<RepoRef> {
        Some(RepoRef {
            installation_id: self.installation_id?,
            repo_id: self.repo_id?,
            full_name: self.repo_full_name.clone()?,
            oauth_token: None,
        })
    }

    /// Resolves the connected repo, decrypting the stored OAuth user token when present.
    pub fn repo_with_key(&self, secret_key: &[u8; 32]) -> Option<RepoRef> {
        let repo_id = self.repo_id?;
        let full_name = self.repo_full_name.clone()?;
        if let Some(enc) = &self.oauth_token
            && let Some(bytes) = crate::crypto::decrypt(secret_key, enc)
            && let Ok(tok) = String::from_utf8(bytes)
        {
            return Some(RepoRef {
                installation_id: self.installation_id.unwrap_or(0),
                repo_id,
                full_name,
                oauth_token: Some(tok),
            });
        }
        Some(RepoRef {
            installation_id: self.installation_id?,
            repo_id,
            full_name,
            oauth_token: None,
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
    pub totp_secret: Option<Vec<u8>>,
    pub last_bundle_cursor: Option<String>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, FromRow)]
pub struct Session {
    pub id_hash: Vec<u8>,
    pub kind: String,
    pub subject_id: String,
    pub scope: String,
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
    pub required_approvals: i64,
    pub require_cross_provider: i64,
    pub bulk_destructive: i64,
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

    pub fn is_timed_out(&self, current_time: i64) -> bool {
        matches!(
            self.status_enum(),
            ReviewStatus::Pending | ReviewStatus::Committing
        ) && current_time.saturating_sub(self.created_at) >= crate::policy::REVIEW_TIMEOUT_SECS
    }

    pub fn external_status(&self, current_time: i64) -> &'static str {
        if self.is_timed_out(current_time) {
            "timed_out"
        } else {
            match self.status_enum() {
                ReviewStatus::Pending | ReviewStatus::Committing => "pending",
                ReviewStatus::Approved => "approved",
                ReviewStatus::Rejected => "rejected",
            }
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
    pub required_approvals: i64,
    pub require_cross_provider: bool,
    pub bulk_destructive: bool,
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

    pub async fn set_oauth_repo(
        &self,
        org_id: &str,
        repo_id: i64,
        full_name: &str,
        oauth_token: &[u8],
    ) -> sqlx::Result<()> {
        sqlx::query(
            "update orgs set repo_id = ?, repo_full_name = ?, oauth_token = ? where id = ?",
        )
        .bind(repo_id)
        .bind(full_name)
        .bind(oauth_token)
        .bind(org_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_oauth_token(&self, org_id: &str, oauth_token: &[u8]) -> sqlx::Result<()> {
        sqlx::query("update orgs set oauth_token = ? where id = ?")
            .bind(oauth_token)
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
        sqlx::query("insert into agents (id, org_id, name, provider, password_hash, totp_secret, created_at) values (?,?,?,?,?,null,?)")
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
        sqlx::query("update agents set password_hash = ?, totp_secret = null where id = ?")
            .bind(password_hash)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        // New credentials end existing browser sessions.
        sqlx::query(
            "delete from sessions where kind = 'agent' and subject_id = ? and scope = 'full'",
        )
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
        scope: &str,
        ttl: i64,
        sliding: bool,
    ) -> sqlx::Result<NewSession> {
        let token = crate::crypto::random_token(32);
        let csrf = crate::crypto::random_token(16);
        let t = self.now();
        sqlx::query("insert into sessions (id_hash, kind, subject_id, scope, sliding, csrf, expires_at, created_at, last_seen) values (?,?,?,?,?,?,?,?,?)")
            .bind(sha256(token.as_bytes()))
            .bind(kind)
            .bind(subject_id)
            .bind(scope)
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

    // ---- idempotency ----

    pub async fn idempotent(
        &self,
        agent_id: &str,
        key: &str,
    ) -> sqlx::Result<Option<(String, i64, String)>> {
        sqlx::query_as("select request, status, response from idempotency where agent_id = ? and key = ? and created_at > ?")
            .bind(agent_id)
            .bind(key)
            .bind(self.now().saturating_sub(86400))
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn save_idempotent(
        &self,
        agent_id: &str,
        key: &str,
        request: &str,
        status: i64,
        response: &str,
    ) -> sqlx::Result<()> {
        sqlx::query("insert or replace into idempotency (agent_id, key, request, status, response, created_at) values (?,?,?,?,?,?)")
            .bind(agent_id)
            .bind(key)
            .bind(request)
            .bind(status)
            .bind(response)
            .bind(self.now())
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
        sqlx::query("delete from device_codes where expires_at <= ?")
            .bind(t.saturating_sub(86400))
            .execute(&self.pool)
            .await?;
        sqlx::query("delete from idempotency where created_at <= ?")
            .bind(t.saturating_sub(86400))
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
        let _recovered = self.recover_stuck_reviews().await?;
        Ok(())
    }

    // ---- reviews ----

    /// Active (non-revoked) peer agents in `org_id` other than `exclude_agent_id`.
    pub async fn active_peers(
        &self,
        org_id: &str,
        exclude_agent_id: &str,
    ) -> sqlx::Result<Vec<Agent>> {
        sqlx::query_as(
            "select * from agents where org_id = ? and id != ? and revoked_at is null order by name",
        )
        .bind(org_id)
        .bind(exclude_agent_id)
        .fetch_all(&self.pool)
        .await
    }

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
             values (?,?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?,?)",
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
        .bind(r.required_approvals)
        .bind(r.require_cross_provider as i64)
        .bind(r.bulk_destructive as i64)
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

    /// Pending reviews that exceeded the 24h peer-review window (surfaced passively to the owner).
    pub async fn timed_out_review_count(&self, org_id: &str) -> sqlx::Result<i64> {
        let cutoff = self
            .now()
            .saturating_sub(crate::policy::REVIEW_TIMEOUT_SECS);
        let row: (i64,) = sqlx::query_as(
            "select count(*) from reviews where org_id = ? and status = 'pending' and created_at <= ?",
        )
        .bind(org_id)
        .bind(cutoff)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.0)
    }

    /// Test helper: adjust a review's created_at timestamp (e.g. to simulate 24h timeout).
    pub async fn set_review_created_at(&self, id: &str, at: i64) -> sqlx::Result<()> {
        sqlx::query("update reviews set created_at = ? where id = ?")
            .bind(at)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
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
}

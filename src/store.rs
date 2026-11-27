//! SQLite access. Identity data only (orgs, agents, sessions, codes, audit).

use crate::crypto::{new_id, sha256};
use crate::now;
use crate::repo::RepoRef;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{FromRow, SqlitePool};
use std::str::FromStr;

#[derive(Clone)]
pub struct Store {
    pub pool: SqlitePool,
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
pub struct DeviceCode {
    pub device_code_hash: Vec<u8>,
    pub user_code: String,
    pub org_id: String,
    pub agent_name: String,
    pub status: String,
    pub agent_id: Option<String>,
    pub expires_at: i64,
    pub last_poll: Option<i64>,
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

pub struct NewSession {
    /// The value to hand out (cookie or bearer token). Only its hash is stored.
    pub token: String,
    pub csrf: String,
}

impl Store {
    pub async fn connect(url: &str) -> Result<Self, sqlx::Error> {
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
        Ok(Store { pool })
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
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(self.org(&id).await?.expect("just inserted"))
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
        totp: Option<&[u8]>,
    ) -> sqlx::Result<Agent> {
        let id = new_id("agt");
        sqlx::query("insert into agents (id, org_id, name, provider, password_hash, totp_secret, created_at) values (?,?,?,?,?,?,?)")
            .bind(&id)
            .bind(org_id)
            .bind(name)
            .bind(provider)
            .bind(password_hash)
            .bind(totp)
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(self.agent(&id).await?.expect("just inserted"))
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

    pub async fn set_credentials(
        &self,
        agent_id: &str,
        password_hash: &str,
        totp: Option<&[u8]>,
    ) -> sqlx::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("update agents set password_hash = ?, totp_secret = ? where id = ?")
            .bind(password_hash)
            .bind(totp)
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
        let t = now();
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

    pub async fn set_bundle_cursor(&self, agent_id: &str, cursor: &str) -> sqlx::Result<()> {
        sqlx::query("update agents set last_bundle_cursor = ? where id = ?")
            .bind(cursor)
            .bind(agent_id)
            .execute(&self.pool)
            .await?;
        Ok(())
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
            .bind(now() + ttl_secs)
            .bind(now())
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
        let t = now();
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
        let t = now();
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

    // ---- device codes ----

    pub async fn create_device_code(
        &self,
        org_id: &str,
        agent_name: &str,
        ttl: i64,
    ) -> sqlx::Result<(String, String)> {
        let device_code = crate::crypto::random_token(32);
        for _ in 0..5 {
            let user_code = crate::crypto::user_code();
            let r = sqlx::query("insert into device_codes (device_code_hash, user_code, org_id, agent_name, status, expires_at) values (?,?,?,?, 'pending', ?)")
                .bind(sha256(device_code.as_bytes()))
                .bind(&user_code)
                .bind(org_id)
                .bind(agent_name)
                .bind(now() + ttl)
                .execute(&self.pool)
                .await;
            match r {
                Ok(_) => return Ok((device_code, user_code)),
                Err(sqlx::Error::Database(e)) if e.is_unique_violation() => continue,
                Err(e) => return Err(e),
            }
        }
        Err(sqlx::Error::Protocol(
            "could not allocate a unique user code".into(),
        ))
    }

    pub async fn device_by_code(&self, device_code: &str) -> sqlx::Result<Option<DeviceCode>> {
        sqlx::query_as("select * from device_codes where device_code_hash = ?")
            .bind(sha256(device_code.as_bytes()))
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn device_by_user_code(
        &self,
        org_id: &str,
        user_code: &str,
    ) -> sqlx::Result<Option<DeviceCode>> {
        sqlx::query_as("select * from device_codes where org_id = ? and user_code = ?")
            .bind(org_id)
            .bind(user_code)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn pending_devices(&self, org_id: &str) -> sqlx::Result<Vec<DeviceCode>> {
        sqlx::query_as("select * from device_codes where org_id = ? and status = 'pending' and expires_at > ? order by expires_at")
            .bind(org_id)
            .bind(now())
            .fetch_all(&self.pool)
            .await
    }

    pub async fn set_device_status(
        &self,
        hash: &[u8],
        status: &str,
        agent_id: Option<&str>,
    ) -> sqlx::Result<()> {
        sqlx::query("update device_codes set status = ?, agent_id = coalesce(?, agent_id) where device_code_hash = ?")
            .bind(status)
            .bind(agent_id)
            .bind(hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Marks an approved code used. Returns false if another poll already used it.
    pub async fn use_device_code(&self, hash: &[u8]) -> sqlx::Result<bool> {
        let r = sqlx::query("update device_codes set status = 'used' where device_code_hash = ? and status = 'approved'").bind(hash).execute(&self.pool).await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn touch_device_poll(&self, hash: &[u8]) -> sqlx::Result<()> {
        sqlx::query("update device_codes set last_poll = ? where device_code_hash = ?")
            .bind(now())
            .bind(hash)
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
            .bind(now() - 86400)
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
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- rate limits ----

    pub async fn writes_this_hour(&self, agent_id: &str) -> sqlx::Result<i64> {
        let w: Option<(i64,)> =
            sqlx::query_as("select writes from rate where agent_id = ? and window = ?")
                .bind(agent_id)
                .bind(now() / 3600)
                .fetch_optional(&self.pool)
                .await?;
        Ok(w.map(|x| x.0).unwrap_or(0))
    }

    pub async fn count_write(&self, agent_id: &str) -> sqlx::Result<()> {
        sqlx::query("insert into rate (agent_id, window, writes) values (?, ?, 1) on conflict (agent_id, window) do update set writes = writes + 1")
            .bind(agent_id)
            .bind(now() / 3600)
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
        Ok(matches!(row, Some((count, start)) if now() - start < window && count >= max))
    }

    pub async fn record_failure(&self, key: &str, window: i64) -> sqlx::Result<()> {
        let t = now();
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
            .bind(now())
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
        let stamp = crate::views::fmt_time(now()).replace([' ', ':'], "-");
        let path = format!("{}/pas-{stamp}.db", dir.trim_end_matches('/'));
        let _ = std::fs::remove_file(&path);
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
            let _ = std::fs::remove_file(files.remove(0));
        }
        Ok(path)
    }

    /// Daily cleanup of expired rows.
    pub async fn purge(&self) -> sqlx::Result<()> {
        let t = now();
        sqlx::query("delete from sessions where expires_at <= ?")
            .bind(t)
            .execute(&self.pool)
            .await?;
        sqlx::query("delete from device_codes where expires_at <= ?")
            .bind(t - 86400)
            .execute(&self.pool)
            .await?;
        sqlx::query("delete from idempotency where created_at <= ?")
            .bind(t - 86400)
            .execute(&self.pool)
            .await?;
        sqlx::query("delete from rate where window < ?")
            .bind(t / 3600 - 48)
            .execute(&self.pool)
            .await?;
        sqlx::query("delete from login_failures where window_start <= ?")
            .bind(t - 86400)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

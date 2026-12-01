//! GitHub backend: the PAS GitHub App reads and commits to each org's memory repo.
//! Agents never see any GitHub credential; the relay mints installation tokens here.

use super::*;
use crate::config::{AppCredentials, GitHubConfig};
use base64::Engine;
use reqwest::{Method, StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

const TOKEN_TTL: i64 = 50 * 60;

pub struct GitHub {
    cfg: GitHubConfig,
    http: reqwest::Client,
    key: Option<jsonwebtoken::EncodingKey>,
    /// (installation_id, repo_id) → (token, minted_at)
    tokens: Mutex<HashMap<(i64, i64), (String, i64)>>,
    /// repo_id → (etag, head sha)
    heads: Mutex<HashMap<i64, (String, String)>>,
    last_ok: AtomicI64,
}

#[derive(Debug, Deserialize)]
pub struct GhUser {
    pub id: i64,
    pub login: String,
    pub name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GhRepo {
    pub id: i64,
    pub full_name: String,
}

fn other(e: impl std::fmt::Display) -> RepoError {
    RepoError::Other(e.to_string())
}

impl GitHub {
    pub fn new(cfg: GitHubConfig) -> Result<Self, String> {
        let key = if cfg.private_key_pem.is_empty() {
            if !cfg.is_oauth_one_click() {
                return Err(
                    "GitHub backend needs either a GitHub App private key or GITHUB_OAUTH_CLIENT_ID/SECRET"
                        .into(),
                );
            }
            None
        } else {
            Some(
                jsonwebtoken::EncodingKey::from_rsa_pem(cfg.private_key_pem.as_bytes())
                    .map_err(|e| format!("GitHub App private key: {e}"))?,
            )
        };
        let http = reqwest::Client::builder()
            .user_agent("pas-relay")
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(GitHub {
            cfg,
            http,
            key,
            tokens: Mutex::new(HashMap::new()),
            heads: Mutex::new(HashMap::new()),
            last_ok: AtomicI64::new(0),
        })
    }

    pub fn config(&self) -> &GitHubConfig {
        &self.cfg
    }

    fn app_jwt(&self) -> RepoResult<String> {
        let key = self.key.as_ref().ok_or(RepoError::NoAccess)?;
        #[derive(serde::Serialize)]
        struct Claims {
            iat: i64,
            exp: i64,
            iss: String,
        }
        let now = crate::now();
        let claims = Claims {
            iat: now - 60,
            exp: now + 9 * 60,
            iss: self.cfg.app_id.clone(),
        };
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
            &claims,
            key,
        )
        .map_err(other)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.cfg.api_url.trim_end_matches('/'), path)
    }

    fn base(&self, method: Method, url: String, bearer: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, url)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(bearer)
    }

    fn rate_limited(resp: &reqwest::Response) -> Option<u64> {
        let s = resp.status();
        if s != StatusCode::TOO_MANY_REQUESTS && s != StatusCode::FORBIDDEN {
            return None;
        }
        let h = resp.headers();
        if let Some(ra) = h
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
        {
            return Some(ra);
        }
        if h.get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()) == Some("0") {
            let reset: i64 = h
                .get("x-ratelimit-reset")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            return Some((reset - crate::now()).clamp(1, 3600) as u64);
        }
        if s == StatusCode::TOO_MANY_REQUESTS {
            return Some(60);
        }
        None
    }

    async fn installation_token(&self, r: &RepoRef) -> RepoResult<String> {
        if let Some(tok) = &r.oauth_token {
            return Ok(tok.clone());
        }
        let key = (r.installation_id, r.repo_id);
        if let Some((tok, at)) = self.tokens.lock().unwrap().get(&key)
            && crate::now() - at < TOKEN_TTL
        {
            return Ok(tok.clone());
        }
        let jwt = self.app_jwt()?;
        let resp = self
            .base(
                Method::POST,
                self.url(&format!(
                    "/app/installations/{}/access_tokens",
                    r.installation_id
                )),
                &jwt,
            )
            .json(&json!({ "repository_ids": [r.repo_id] }))
            .send()
            .await
            .map_err(other)?;
        if let Some(s) = Self::rate_limited(&resp) {
            return Err(RepoError::RateLimited(s));
        }
        match resp.status() {
            StatusCode::CREATED | StatusCode::OK => {}
            StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY | StatusCode::FORBIDDEN => {
                return Err(RepoError::NoAccess);
            }
            s => return Err(other(format!("installation token: HTTP {s}"))),
        }
        let v: Value = resp.json().await.map_err(other)?;
        let tok = v["token"]
            .as_str()
            .ok_or_else(|| other("no token in response"))?
            .to_owned();
        self.tokens
            .lock()
            .unwrap()
            .insert(key, (tok.clone(), crate::now()));
        Ok(tok)
    }

    /// Calls the API as the installation. Retries once with a fresh token on 401.
    /// Returns `None` on 404.
    async fn call(
        &self,
        r: &RepoRef,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> RepoResult<Option<(StatusCode, Value)>> {
        for attempt in 0..2 {
            let tok = self.installation_token(r).await?;
            let mut req = self.base(method.clone(), self.url(path), &tok);
            if let Some(b) = &body {
                req = req.json(b);
            }
            let resp = req.send().await.map_err(other)?;
            if let Some(s) = Self::rate_limited(&resp) {
                return Err(RepoError::RateLimited(s));
            }
            let status = resp.status();
            if status == StatusCode::UNAUTHORIZED {
                if r.oauth_token.is_some() {
                    return Err(RepoError::NoAccess);
                }
                if attempt == 0 {
                    self.tokens
                        .lock()
                        .unwrap()
                        .remove(&(r.installation_id, r.repo_id));
                    continue;
                }
            }
            if status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let v: Value = if status == StatusCode::NO_CONTENT {
                Value::Null
            } else {
                resp.json().await.map_err(other)?
            };
            if status.is_success()
                || status == StatusCode::UNPROCESSABLE_ENTITY
                || status == StatusCode::CONFLICT
            {
                self.last_ok.store(crate::now(), Ordering::Relaxed);
                return Ok(Some((status, v)));
            }
            return Err(other(format!(
                "{method} {path}: HTTP {status}: {}",
                v["message"]
            )));
        }
        Err(other("unauthorized after token refresh"))
    }

    async fn get_ok(&self, r: &RepoRef, path: &str) -> RepoResult<Option<Value>> {
        match self.call(r, Method::GET, path, None).await? {
            Some((s, v)) if s.is_success() => Ok(Some(v)),
            Some((s, v)) => Err(other(format!("GET {path}: HTTP {s}: {}", v["message"]))),
            None => Ok(None),
        }
    }

    fn decode_content(v: &Value) -> RepoResult<Vec<u8>> {
        let raw = v["content"].as_str().unwrap_or("").replace('\n', "");
        base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(other)
    }

    async fn create_blob(&self, r: &RepoRef, bytes: &[u8]) -> RepoResult<String> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        match self
            .call(
                r,
                Method::POST,
                &format!("/repos/{}/git/blobs", r.full_name),
                Some(json!({ "content": b64, "encoding": "base64" })),
            )
            .await?
        {
            Some((s, v)) if s.is_success() => v["sha"]
                .as_str()
                .ok_or_else(|| other("blob without sha"))
                .map(str::to_owned),
            Some((s, v)) => Err(other(format!("create blob: HTTP {s}: {}", v["message"]))),
            None => Err(RepoError::NoAccess),
        }
    }

    fn tree_entries(v: &Value) -> Vec<Entry> {
        v["tree"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or_default()
            .iter()
            .filter(|e| e["type"] == "blob")
            .map(|e| {
                let path = e["path"].as_str().unwrap_or("").to_owned();
                Entry {
                    name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
                    path,
                    kind: EntryKind::File,
                    size: e["size"].as_u64().unwrap_or(0),
                    sha: e["sha"].as_str().unwrap_or("").to_owned(),
                }
            })
            .collect()
    }

    // ---- user OAuth (admin sign-in) ----

    pub fn authorize_url(&self, redirect_uri: &str, state: &str) -> String {
        if let Some(cid) = &self.cfg.oauth_client_id
            && self.cfg.oauth_client_secret.is_some()
        {
            return format!(
                "{}/login/oauth/authorize?client_id={}&redirect_uri={}&state={}&scope=repo",
                self.cfg.web_url,
                urlencoding::encode(cid),
                urlencoding::encode(redirect_uri),
                urlencoding::encode(state)
            );
        }
        format!(
            "{}/login/oauth/authorize?client_id={}&redirect_uri={}&state={}",
            self.cfg.web_url,
            urlencoding::encode(&self.cfg.client_id),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(state)
        )
    }

    pub fn install_url(&self) -> String {
        format!(
            "{}/apps/{}/installations/new",
            self.cfg.web_url, self.cfg.app_slug
        )
    }

    pub async fn exchange_code(&self, code: &str, redirect_uri: &str) -> Result<String, String> {
        let (client_id, client_secret) =
            match (&self.cfg.oauth_client_id, &self.cfg.oauth_client_secret) {
                (Some(cid), Some(csec)) => (cid.as_str(), csec.as_str()),
                _ => (self.cfg.client_id.as_str(), self.cfg.client_secret.as_str()),
            };
        let resp = self
            .http
            .post(format!("{}/login/oauth/access_token", self.cfg.web_url))
            .header(header::ACCEPT, "application/json")
            .form(&[
                ("client_id", client_id),
                ("client_secret", client_secret),
                ("code", code),
                ("redirect_uri", redirect_uri),
            ])
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let v: Value = resp.json().await.map_err(|e| e.to_string())?;
        v["access_token"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("GitHub sign-in failed: {}", v["error"]))
    }

    /// Find `<login>/pas-memory` or create it as a new private repo using the user's OAuth token.
    pub async fn ensure_memory_repo(&self, token: &str, login: &str) -> Result<GhRepo, String> {
        let existing_path = format!("/repos/{login}/pas-memory");
        let resp = self
            .base(Method::GET, self.url(&existing_path), token)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status().is_success() {
            return resp.json().await.map_err(|e| e.to_string());
        }
        if resp.status() != StatusCode::NOT_FOUND {
            return Err(format!("GET {existing_path}: HTTP {}", resp.status()));
        }
        let resp = self
            .base(Method::POST, self.url("/user/repos"), token)
            .json(&json!({
                "name": "pas-memory",
                "description": "Personal agent memory (PAS)",
                "private": true,
                "auto_init": false,
            }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or(Value::Null);
            return Err(format!(
                "POST /user/repos: HTTP {status}: {}",
                v["message"].as_str().unwrap_or("")
            ));
        }
        resp.json().await.map_err(|e| e.to_string())
    }

    async fn user_get<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        path: &str,
    ) -> Result<T, String> {
        let resp = self
            .base(Method::GET, self.url(path), token)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("GET {path}: HTTP {}", resp.status()));
        }
        resp.json().await.map_err(|e| e.to_string())
    }

    pub async fn user(&self, token: &str) -> Result<GhUser, String> {
        self.user_get(token, "/user").await
    }

    /// Installations of *this* App that the signed-in user can access.
    pub async fn user_installation_ids(&self, token: &str) -> Result<Vec<i64>, String> {
        let v: Value = self
            .user_get(token, "/user/installations?per_page=100")
            .await?;
        let app_id: i64 = self.cfg.app_id.parse().unwrap_or(-1);
        Ok(v["installations"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or_default()
            .iter()
            .filter(|i| i["app_id"].as_i64() == Some(app_id))
            .filter_map(|i| i["id"].as_i64())
            .collect())
    }

    pub async fn installation_repos(
        &self,
        token: &str,
        installation_id: i64,
    ) -> Result<Vec<GhRepo>, String> {
        #[derive(Deserialize)]
        struct R {
            repositories: Vec<GhRepo>,
        }
        let r: R = self
            .user_get(
                token,
                &format!("/user/installations/{installation_id}/repositories?per_page=100"),
            )
            .await?;
        Ok(r.repositories)
    }
}

#[async_trait]
impl RepoBackend for GitHub {
    async fn head(&self, r: &RepoRef, fresh: bool) -> RepoResult<String> {
        let cached = if fresh {
            None
        } else {
            self.heads.lock().unwrap().get(&r.repo_id).cloned()
        };
        let path = format!("/repos/{}/git/ref/heads/main", r.full_name);
        for attempt in 0..2 {
            let tok = self.installation_token(r).await?;
            let mut req = self.base(Method::GET, self.url(&path), &tok);
            if let Some((etag, _)) = &cached {
                req = req.header(header::IF_NONE_MATCH, etag);
            }
            let resp = req.send().await.map_err(other)?;
            if let Some(s) = Self::rate_limited(&resp) {
                return Err(RepoError::RateLimited(s));
            }
            match resp.status() {
                StatusCode::NOT_MODIFIED => {
                    self.last_ok.store(crate::now(), Ordering::Relaxed);
                    return Ok(cached.expect("304 only with an etag").1);
                }
                StatusCode::UNAUTHORIZED => {
                    if r.oauth_token.is_some() {
                        return Err(RepoError::NoAccess);
                    }
                    if attempt == 0 {
                        self.tokens
                            .lock()
                            .unwrap()
                            .remove(&(r.installation_id, r.repo_id));
                        continue;
                    }
                    return Err(other("head: unauthorized"));
                }
                StatusCode::NOT_FOUND => return Err(RepoError::NoAccess),
                s if s.is_success() => {
                    let etag = resp
                        .headers()
                        .get(header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let v: Value = resp.json().await.map_err(other)?;
                    let sha = v["object"]["sha"]
                        .as_str()
                        .ok_or_else(|| other("ref without sha"))?
                        .to_owned();
                    if let Some(etag) = etag {
                        self.heads
                            .lock()
                            .unwrap()
                            .insert(r.repo_id, (etag, sha.clone()));
                    }
                    self.last_ok.store(crate::now(), Ordering::Relaxed);
                    return Ok(sha);
                }
                s => return Err(other(format!("head: HTTP {s}"))),
            }
        }
        Err(other("head: unauthorized"))
    }

    async fn read_file(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<FileBlob>> {
        let Some(v) = self
            .get_ok(
                r,
                &format!("/repos/{}/contents/{path}?ref={sha}", r.full_name),
            )
            .await?
        else {
            return Ok(None);
        };
        if v.is_array() || v["type"] != "file" {
            return Ok(None);
        }
        let blob_sha = v["sha"].as_str().unwrap_or("").to_owned();
        let bytes = if v["encoding"] == "base64" {
            Self::decode_content(&v)?
        } else {
            // Files over 1 MB come back without content; fetch the blob instead.
            let b = self
                .get_ok(r, &format!("/repos/{}/git/blobs/{blob_sha}", r.full_name))
                .await?
                .ok_or_else(|| other("blob missing"))?;
            Self::decode_content(&b)?
        };
        Ok(Some(FileBlob {
            sha: blob_sha,
            bytes,
        }))
    }

    async fn list_dir(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<Vec<Entry>>> {
        let url = if path.is_empty() {
            format!("/repos/{}/contents?ref={sha}", r.full_name)
        } else {
            format!("/repos/{}/contents/{path}?ref={sha}", r.full_name)
        };
        let Some(v) = self.get_ok(r, &url).await? else {
            return Ok(None);
        };
        let Some(items) = v.as_array() else {
            return Ok(None);
        };
        Ok(Some(
            items
                .iter()
                .filter_map(|e| {
                    let kind = match e["type"].as_str()? {
                        "file" => EntryKind::File,
                        "dir" => EntryKind::Dir,
                        _ => return None,
                    };
                    Some(Entry {
                        path: e["path"].as_str()?.to_owned(),
                        name: e["name"].as_str()?.to_owned(),
                        size: e["size"].as_u64().unwrap_or(0),
                        sha: e["sha"].as_str().unwrap_or("").to_owned(),
                        kind,
                    })
                })
                .collect(),
        ))
    }

    async fn list_all(&self, r: &RepoRef, sha: &str) -> RepoResult<Vec<Entry>> {
        let v = self
            .get_ok(
                r,
                &format!("/repos/{}/git/trees/{sha}?recursive=1", r.full_name),
            )
            .await?
            .ok_or_else(|| other("tree not found"))?;
        if v["truncated"] == true {
            tracing::warn!(repo = %r.full_name, "recursive tree truncated");
        }
        Ok(Self::tree_entries(&v))
    }

    async fn compare(&self, r: &RepoRef, base: &str, head: &str) -> RepoResult<Compare> {
        let Some(v) = self
            .get_ok(
                r,
                &format!("/repos/{}/compare/{base}...{head}", r.full_name),
            )
            .await?
        else {
            return Ok(Compare::NotAncestor);
        };
        match v["status"].as_str() {
            Some("ahead") | Some("identical") => {}
            _ => return Ok(Compare::NotAncestor),
        }
        let commits = v["commits"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or_default()
            .iter()
            .map(|c| CommitInfo {
                sha: c["sha"].as_str().unwrap_or("").to_owned(),
                author: c["commit"]["author"]["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned(),
                message: c["commit"]["message"].as_str().unwrap_or("").to_owned(),
            })
            .collect();
        let raw_files = v["files"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or_default();
        if raw_files.len() >= 300 {
            // GitHub caps compare at 300 files: diff the two trees instead (no patches).
            let (a, b) = (self.list_all(r, base).await?, self.list_all(r, head).await?);
            let old: HashMap<&str, &str> = a
                .iter()
                .map(|e| (e.path.as_str(), e.sha.as_str()))
                .collect();
            let new: HashMap<&str, &str> = b
                .iter()
                .map(|e| (e.path.as_str(), e.sha.as_str()))
                .collect();
            let mut files = Vec::new();
            for (p, s) in &new {
                match old.get(p) {
                    None => files.push(ChangedFile {
                        status: ChangeStatus::Added,
                        path: p.to_string(),
                        from: None,
                        sha: Some(s.to_string()),
                        patch: None,
                        binary: !crate::types::is_text_path(p),
                    }),
                    Some(o) if o != s => files.push(ChangedFile {
                        status: ChangeStatus::Modified,
                        path: p.to_string(),
                        from: None,
                        sha: Some(s.to_string()),
                        patch: None,
                        binary: !crate::types::is_text_path(p),
                    }),
                    _ => {}
                }
            }
            for p in old.keys() {
                if !new.contains_key(p) {
                    files.push(ChangedFile {
                        status: ChangeStatus::Deleted,
                        path: p.to_string(),
                        from: None,
                        sha: None,
                        patch: None,
                        binary: !crate::types::is_text_path(p),
                    });
                }
            }
            files.sort_by(|a, b| a.path.cmp(&b.path));
            return Ok(Compare::Ahead { files, commits });
        }
        let files = raw_files
            .iter()
            .map(|f| {
                let status = match f["status"].as_str() {
                    Some("added") | Some("copied") => ChangeStatus::Added,
                    Some("removed") => ChangeStatus::Deleted,
                    Some("renamed") => ChangeStatus::Renamed,
                    _ => ChangeStatus::Modified,
                };
                let path = f["filename"].as_str().unwrap_or("").to_owned();
                let patch = f["patch"].as_str().map(str::to_owned);
                // GitHub sends no patch for binaries (and for very large text diffs).
                let binary = patch.is_none() && !crate::types::is_text_path(&path);
                ChangedFile {
                    status,
                    path,
                    from: f["previous_filename"].as_str().map(str::to_owned),
                    sha: if status == ChangeStatus::Deleted {
                        None
                    } else {
                        f["sha"].as_str().map(str::to_owned)
                    },
                    patch,
                    binary,
                }
            })
            .collect();
        Ok(Compare::Ahead { files, commits })
    }

    async fn history(
        &self,
        r: &RepoRef,
        head: &str,
        limit: usize,
    ) -> RepoResult<(Vec<CommitDetail>, bool)> {
        if limit == 0 {
            return Ok((Vec::new(), true));
        }
        let mut out = Vec::new();
        let mut page = 1usize;
        let per_page = limit.min(100);
        while out.len() < limit {
            let path = format!(
                "/repos/{}/commits?sha={head}&per_page={per_page}&page={page}",
                r.full_name
            );
            let Some(v) = self.get_ok(r, &path).await? else {
                return Err(RepoError::NoAccess);
            };
            let items = v
                .as_array()
                .ok_or_else(|| other("commits response was not an array"))?;
            if items.is_empty() {
                break;
            }
            for c in items {
                if out.len() >= limit {
                    break;
                }
                let parents = c["parents"]
                    .as_array()
                    .map(|a| a.as_slice())
                    .unwrap_or_default();
                let parent = parents
                    .first()
                    .and_then(|p| p["sha"].as_str())
                    .map(str::to_owned);
                let date_str = c["commit"]["author"]["date"]
                    .as_str()
                    .or_else(|| c["commit"]["committer"]["date"].as_str())
                    .unwrap_or("");
                out.push(CommitDetail {
                    sha: c["sha"].as_str().unwrap_or("").to_owned(),
                    parent,
                    is_merge: parents.len() > 1,
                    author: c["commit"]["author"]["name"]
                        .as_str()
                        .unwrap_or("")
                        .to_owned(),
                    message: c["commit"]["message"].as_str().unwrap_or("").to_owned(),
                    timestamp: parse_iso8601_unix(date_str).unwrap_or(0),
                });
            }
            if items.len() < per_page {
                return Ok((out, false));
            }
            page += 1;
        }
        let truncated = out.last().and_then(|c| c.parent.as_ref()).is_some();
        Ok((out, truncated))
    }

    async fn commit(
        &self,
        r: &RepoRef,
        expected_head: &str,
        changes: &[Change],
        author: &Author,
        message: &str,
    ) -> RepoResult<CommitOutcome> {
        let repo = &r.full_name;
        let head_commit = self
            .get_ok(r, &format!("/repos/{repo}/git/commits/{expected_head}"))
            .await?
            .ok_or_else(|| other("head commit not found"))?;
        let base_tree = head_commit["tree"]["sha"]
            .as_str()
            .ok_or_else(|| other("commit without tree"))?;

        let mut entries: Vec<Value> = Vec::with_capacity(changes.len());
        for c in changes {
            entries.push(match &c.content {
                None => {
                    json!({ "path": c.path, "mode": "100644", "type": "blob", "sha": Value::Null })
                }
                // Text goes inline in the tree; anything else is uploaded as a base64 blob,
                // byte for byte.
                Some(bytes) => match as_text(bytes) {
                    Some(text) => {
                        json!({ "path": c.path, "mode": "100644", "type": "blob", "content": text })
                    }
                    None => {
                        let sha = self.create_blob(r, bytes).await?;
                        json!({ "path": c.path, "mode": "100644", "type": "blob", "sha": sha })
                    }
                },
            });
        }
        let tree = match self
            .call(
                r,
                Method::POST,
                &format!("/repos/{repo}/git/trees"),
                Some(json!({ "base_tree": base_tree, "tree": entries })),
            )
            .await?
        {
            Some((s, v)) if s.is_success() => v["sha"]
                .as_str()
                .ok_or_else(|| other("tree without sha"))?
                .to_owned(),
            Some((s, v)) => return Err(other(format!("create tree: HTTP {s}: {}", v["message"]))),
            None => return Err(RepoError::NoAccess),
        };

        let commit = match self
            .call(
                r,
                Method::POST,
                &format!("/repos/{repo}/git/commits"),
                Some(json!({
                    "message": message,
                    "tree": tree,
                    "parents": [expected_head],
                    "author": { "name": author.name, "email": author.email },
                })),
            )
            .await?
        {
            Some((s, v)) if s.is_success() => v["sha"]
                .as_str()
                .ok_or_else(|| other("commit without sha"))?
                .to_owned(),
            Some((s, v)) => {
                return Err(other(format!("create commit: HTTP {s}: {}", v["message"])));
            }
            None => return Err(RepoError::NoAccess),
        };

        match self
            .call(
                r,
                Method::PATCH,
                &format!("/repos/{repo}/git/refs/heads/main"),
                Some(json!({ "sha": commit, "force": false })),
            )
            .await?
        {
            Some((s, _)) if s.is_success() => {
                self.heads.lock().unwrap().remove(&r.repo_id);
                Ok(CommitOutcome::Committed(commit))
            }
            // GitHub answers 422 "Update is not a fast forward" when main moved.
            Some((StatusCode::UNPROCESSABLE_ENTITY, v)) | Some((StatusCode::CONFLICT, v))
                if v["message"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("fast forward") =>
            {
                self.heads.lock().unwrap().remove(&r.repo_id);
                Ok(CommitOutcome::NotFastForward)
            }
            Some((s, v)) => Err(other(format!("update ref: HTTP {s}: {}", v["message"]))),
            None => Err(RepoError::NoAccess),
        }
    }

    async fn stage_blob(&self, r: &RepoRef, bytes: &[u8]) -> RepoResult<String> {
        self.create_blob(r, bytes).await
    }

    async fn read_blob(&self, r: &RepoRef, blob_sha: &str) -> RepoResult<Option<Vec<u8>>> {
        let Some(v) = self
            .get_ok(r, &format!("/repos/{}/git/blobs/{blob_sha}", r.full_name))
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(Self::decode_content(&v)?))
    }

    async fn initialize(
        &self,
        r: &RepoRef,
        first: &Change,
        author: &Author,
        message: &str,
    ) -> RepoResult<bool> {
        let repo = &r.full_name;
        let main_ref = format!("/repos/{repo}/git/ref/heads/main");
        match self.call(r, Method::GET, &main_ref, None).await? {
            Some((s, _)) if s.is_success() => return Ok(false),
            // GitHub answers 409 "Git Repository is empty." for a repo without commits.
            Some((StatusCode::CONFLICT, _)) => {}
            Some((s, v)) => return Err(other(format!("GET main: HTTP {s}: {}", v["message"]))),
            None => {
                return Err(other(
                    "the repo has commits but no main branch; PAS reads and writes main",
                ));
            }
        }
        // The Git Data API refuses an empty repo; the Contents API makes its first commit.
        let content = base64::engine::general_purpose::STANDARD
            .encode(first.content.as_deref().unwrap_or_default());
        let who = json!({ "name": author.name, "email": author.email });
        let sha = match self
            .call(
                r,
                Method::PUT,
                &format!("/repos/{repo}/contents/{}", first.path),
                Some(json!({ "message": message, "content": content, "author": who, "committer": who })),
            )
            .await?
        {
            Some((s, v)) if s.is_success() => v["commit"]["sha"]
                .as_str()
                .ok_or_else(|| other("first commit without sha"))?
                .to_owned(),
            Some((s, v)) => {
                return Err(other(format!("first commit: HTTP {s}: {}", v["message"])));
            }
            None => return Err(RepoError::NoAccess),
        };
        // That commit lands on the account's default branch name; PAS needs `main`.
        if self.get_ok(r, &main_ref).await?.is_none() {
            match self
                .call(
                    r,
                    Method::POST,
                    &format!("/repos/{repo}/git/refs"),
                    Some(json!({ "ref": "refs/heads/main", "sha": sha })),
                )
                .await?
            {
                Some((s, _)) if s.is_success() => {}
                Some((s, v)) => {
                    return Err(other(format!("create main: HTTP {s}: {}", v["message"])));
                }
                None => return Err(RepoError::NoAccess),
            }
        }
        self.heads.lock().unwrap().remove(&r.repo_id);
        Ok(true)
    }

    fn invalidate(&self, repo_id: i64) {
        self.heads.lock().unwrap().remove(&repo_id);
    }

    fn last_ok(&self) -> i64 {
        self.last_ok.load(Ordering::Relaxed)
    }
}

/// Parse an ISO-8601 / RFC 3339 timestamp (as returned by GitHub commits) into unix seconds.
pub fn parse_iso8601_unix(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date_part, rest) = s.split_once(['T', 't', ' '])?;
    let mut d = date_part.split('-');
    let year: i32 = d.next()?.parse().ok()?;
    let month: u8 = d.next()?.parse().ok()?;
    let day: u8 = d.next()?.parse().ok()?;
    let date =
        time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;

    let (time_part, offset_secs) = if let Some(t) = rest.strip_suffix(['Z', 'z']) {
        (t, 0i64)
    } else if let Some((t, off)) = rest.rsplit_once('+') {
        (t, parse_offset(off)?)
    } else if let Some((t, off)) = rest.rsplit_once('-') {
        (t, -parse_offset(off)?)
    } else {
        (rest, 0i64)
    };
    let time_part = time_part.split('.').next()?;
    let mut t = time_part.split(':');
    let hour: u8 = t.next()?.parse().ok()?;
    let min: u8 = t.next()?.parse().ok()?;
    let sec: u8 = t.next().unwrap_or("0").parse().ok()?;
    let tm = time::Time::from_hms(hour, min, sec).ok()?;
    let dt = time::PrimitiveDateTime::new(date, tm).assume_utc();
    Some(dt.unix_timestamp() - offset_secs)
}

fn parse_offset(off: &str) -> Option<i64> {
    let (h, m) = off.split_once(':')?;
    let hh: i64 = h.parse().ok()?;
    let mm: i64 = m.parse().ok()?;
    Some(hh * 3600 + mm * 60)
}

/// The App the relay runs as. Set at startup, or later by first-run setup without a
/// restart. Until then every repo call answers `NoAccess` (setup incomplete).
#[derive(Default)]
pub struct GitHubSlot(RwLock<Option<Arc<GitHub>>>);

impl GitHubSlot {
    pub fn new(gh: Option<GitHub>) -> Self {
        GitHubSlot(RwLock::new(gh.map(Arc::new)))
    }

    pub fn get(&self) -> Option<Arc<GitHub>> {
        self.0.read().unwrap().clone()
    }

    pub fn set(&self, gh: GitHub) {
        *self.0.write().unwrap() = Some(Arc::new(gh));
    }

    fn need(&self) -> RepoResult<Arc<GitHub>> {
        self.get().ok_or(RepoError::NoAccess)
    }
}

#[async_trait]
impl RepoBackend for GitHubSlot {
    async fn head(&self, r: &RepoRef, fresh: bool) -> RepoResult<String> {
        self.need()?.head(r, fresh).await
    }
    async fn read_file(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<FileBlob>> {
        self.need()?.read_file(r, sha, path).await
    }
    async fn list_dir(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<Vec<Entry>>> {
        self.need()?.list_dir(r, sha, path).await
    }
    async fn list_all(&self, r: &RepoRef, sha: &str) -> RepoResult<Vec<Entry>> {
        self.need()?.list_all(r, sha).await
    }
    async fn compare(&self, r: &RepoRef, base: &str, head: &str) -> RepoResult<Compare> {
        self.need()?.compare(r, base, head).await
    }
    async fn history(
        &self,
        r: &RepoRef,
        head: &str,
        limit: usize,
    ) -> RepoResult<(Vec<CommitDetail>, bool)> {
        self.need()?.history(r, head, limit).await
    }
    async fn commit(
        &self,
        r: &RepoRef,
        expected_head: &str,
        changes: &[Change],
        author: &Author,
        message: &str,
    ) -> RepoResult<CommitOutcome> {
        self.need()?
            .commit(r, expected_head, changes, author, message)
            .await
    }
    async fn stage_blob(&self, r: &RepoRef, bytes: &[u8]) -> RepoResult<String> {
        self.need()?.stage_blob(r, bytes).await
    }
    async fn read_blob(&self, r: &RepoRef, blob_sha: &str) -> RepoResult<Option<Vec<u8>>> {
        self.need()?.read_blob(r, blob_sha).await
    }
    async fn initialize(
        &self,
        r: &RepoRef,
        first: &Change,
        author: &Author,
        message: &str,
    ) -> RepoResult<bool> {
        self.need()?.initialize(r, first, author, message).await
    }
    fn invalidate(&self, repo_id: i64) {
        if let Some(gh) = self.get() {
            gh.invalidate(repo_id);
        }
    }
    fn last_ok(&self) -> i64 {
        self.get().map(|gh| gh.last_ok()).unwrap_or(0)
    }
}

/// Finishes GitHub's App manifest flow: trades the one-time `code` for the new App's
/// credentials. Returns them with the login of the account that owns the App.
pub async fn convert_manifest(
    api_url: &str,
    code: &str,
) -> Result<(AppCredentials, String), String> {
    if code.is_empty() || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("bad manifest code".into());
    }
    let resp = reqwest::Client::builder()
        .user_agent("pas-relay")
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?
        .post(format!(
            "{}/app-manifests/{code}/conversions",
            api_url.trim_end_matches('/')
        ))
        .header(header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("GitHub answered HTTP {status}: {}", v["message"]));
    }
    let owner = v["owner"]["login"].as_str().unwrap_or("").to_owned();
    let creds: AppCredentials = serde_json::from_value(v).map_err(|e| e.to_string())?;
    Ok((creds, owner))
}

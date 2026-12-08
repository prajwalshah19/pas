//! Deterministic Simulation Testing (DST) and crash-recovery tests for PAS.
//!
//! Runs randomized multi-agent workloads against the real HTTP router, real SQLite `Store`,
//! `ManualClock`, `ZeroBackoff`, and a seeded `FaultyBackend` wrapping `MemoryBackend`.
//! Global invariants are verified after every single step. Any failure prints the exact seed
//! and command to reproduce deterministically:
//!   `PAS_DST_SEED=<seed> cargo test --test dst dst_simulation -- --nocapture`

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use pas::config::{BackendKind, Config};
use pas::repo::memory::MemoryBackend;
use pas::repo::{
    Author, Change, CommitDetail, CommitOutcome, Compare, Entry, FileBlob, RepoBackend, RepoError,
    RepoRef, RepoResult,
};
use pas::runtime::{ManualClock, SeededRng, ZeroBackoff};
use pas::state::{AppState, CHANGES_CACHE_MAX_BYTES, SIZE_CACHE_MAX_BYTES, Shared};
use pas::store::{COMMIT_LEASE_SECS, ReviewStatus, Store};
use pas::types::MAX_REPO_BYTES;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

/// Fault-injecting wrapper around `MemoryBackend`. Controlled solely by a `SeededRng` so every
/// fault sequence is 100% reproducible from its seed.
struct FaultyBackend {
    inner: Arc<MemoryBackend>,
    rng: Arc<Mutex<SeededRng>>,
    enabled: Arc<Mutex<bool>>,
}

impl FaultyBackend {
    fn new(inner: Arc<MemoryBackend>, rng: Arc<Mutex<SeededRng>>) -> Self {
        Self {
            inner,
            rng,
            enabled: Arc::new(Mutex::new(false)),
        }
    }

    fn set_faults(&self, on: bool) {
        *self.enabled.lock().unwrap() = on;
    }

    fn should_inject(&self, numerator: u64, denominator: u64) -> bool {
        if !*self.enabled.lock().unwrap() {
            return false;
        }
        self.rng.lock().unwrap().chance(numerator, denominator)
    }

    fn next_fault_kind(&self) -> usize {
        self.rng.lock().unwrap().gen_range(3)
    }
}

#[async_trait]
impl RepoBackend for FaultyBackend {
    async fn head(&self, r: &RepoRef, fresh: bool) -> RepoResult<String> {
        if self.should_inject(1, 35) {
            return Err(RepoError::Other("dst: transient head failure".into()));
        }
        self.inner.head(r, fresh).await
    }

    async fn read_file(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<FileBlob>> {
        if self.should_inject(1, 50) {
            return Err(RepoError::Other("dst: transient read_file failure".into()));
        }
        self.inner.read_file(r, sha, path).await
    }

    async fn list_dir(&self, r: &RepoRef, sha: &str, path: &str) -> RepoResult<Option<Vec<Entry>>> {
        self.inner.list_dir(r, sha, path).await
    }

    async fn list_all(&self, r: &RepoRef, sha: &str) -> RepoResult<Vec<Entry>> {
        if self.should_inject(1, 50) {
            return Err(RepoError::Other("dst: transient list_all failure".into()));
        }
        self.inner.list_all(r, sha).await
    }

    async fn compare(&self, r: &RepoRef, base: &str, head: &str) -> RepoResult<Compare> {
        self.inner.compare(r, base, head).await
    }

    async fn history(
        &self,
        r: &RepoRef,
        head: &str,
        limit: usize,
    ) -> RepoResult<(Vec<CommitDetail>, bool)> {
        self.inner.history(r, head, limit).await
    }

    async fn commit(
        &self,
        r: &RepoRef,
        expected_head: &str,
        changes: &[Change],
        author: &Author,
        message: &str,
    ) -> RepoResult<CommitOutcome> {
        if self.should_inject(1, 6) {
            return match self.next_fault_kind() {
                0 => Ok(CommitOutcome::NotFastForward),
                1 => Err(RepoError::RateLimited(1)),
                _ => Err(RepoError::Other("dst: transient commit error".into())),
            };
        }
        self.inner
            .commit(r, expected_head, changes, author, message)
            .await
    }

    async fn stage_blob(&self, r: &RepoRef, bytes: &[u8]) -> RepoResult<String> {
        if self.should_inject(1, 25) {
            return Err(RepoError::Other("dst: transient stage_blob error".into()));
        }
        self.inner.stage_blob(r, bytes).await
    }

    async fn read_blob(&self, r: &RepoRef, blob_sha: &str) -> RepoResult<Option<Vec<u8>>> {
        if self.should_inject(1, 30) {
            return Err(RepoError::Other("dst: transient read_blob error".into()));
        }
        self.inner.read_blob(r, blob_sha).await
    }

    async fn initialize(
        &self,
        r: &RepoRef,
        first: &Change,
        author: &Author,
        message: &str,
    ) -> RepoResult<bool> {
        self.inner.initialize(r, first, author, message).await
    }

    fn invalidate(&self, repo_id: i64) {
        self.inner.invalidate(repo_id);
    }

    fn last_ok(&self) -> i64 {
        self.inner.last_ok()
    }
}

struct AgentHandle {
    id: String,
    name: String,
    provider: String,
    key: String,
    revoked: bool,
    last_cursor: Option<String>,
}

struct TmpDir(std::path::PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("dst temp dir cleanup {}: {e}", self.0.display());
        }
    }
}

struct Sim {
    _tmp: TmpDir,
    seed: u64,
    rng: SeededRng,
    clock: Arc<ManualClock>,
    inner_backend: Arc<MemoryBackend>,
    faulty: Arc<FaultyBackend>,
    state: Shared,
    app: Router,
    org_id: String,
    repo: RepoRef,
    owner_cookie: String,
    owner_csrf: String,
    agents: Vec<AgentHandle>,
    next_agent_seq: usize,
    initial_readme: Vec<u8>,
    initial_agents_md: Vec<u8>,
    /// Commit SHAs returned to callers as committed (`200`/`201` on direct writes, approvals, undos).
    observed_commits: HashSet<String>,
    /// Secret payload sentinel written into memory; must never appear in SQLite tables.
    body_sentinel: String,
    history_log: Vec<String>,
}

impl Sim {
    async fn new(seed: u64) -> Self {
        let dir =
            std::env::temp_dir().join(format!("pas-dst-{seed}-{}", pas::crypto::random_token(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("dst.db");
        let tmp = TmpDir(dir.clone());
        let mut rng = SeededRng::new(seed);
        let backend_rng = Arc::new(Mutex::new(SeededRng::new(rng.next_u64())));
        let clock = Arc::new(ManualClock::new(1_796_000_000));
        let cfg = Config {
            base_url: "http://localhost:8080".into(),
            bind: "127.0.0.1:0".into(),
            db_url: format!("sqlite://{}?mode=rwc", db_path.display()),
            data_dir: dir,
            secret_key: [7u8; 32],
            backend: BackendKind::Memory,
            github: None,
            github_api_url: String::new(),
            github_web_url: String::new(),
            allowed: pas::config::Allowed::Open,
            writes_per_hour: 10_000,
            dev_login: true,
        };
        let store = Store::connect_with_clock(&cfg.db_url, clock.clone())
            .await
            .unwrap();
        let inner_backend = Arc::new(MemoryBackend::new_with_clock(clock.clone()));
        let faulty = Arc::new(FaultyBackend::new(inner_backend.clone(), backend_rng));
        let state = AppState::new_with_runtime(
            cfg,
            store,
            faulty.clone(),
            None,
            clock.clone(),
            Arc::new(ZeroBackoff),
        );
        let app = pas::router(state.clone());

        pas::seed_dev(&state, &inner_backend).await.unwrap();
        let org = state.store.org_by_slug("dev").await.unwrap().unwrap();
        let repo = RepoRef {
            installation_id: org.installation_id.unwrap(),
            repo_id: org.repo_id.unwrap(),
            full_name: org.repo_full_name.unwrap(),
        };

        let head = inner_backend.head(&repo, true).await.unwrap();
        let initial_readme = inner_backend
            .read_file(&repo, &head, "README.md")
            .await
            .unwrap()
            .map(|b| b.bytes)
            .unwrap_or_default();
        let initial_agents_md = inner_backend
            .read_file(&repo, &head, "AGENTS.md")
            .await
            .unwrap()
            .map(|b| b.bytes)
            .unwrap_or_default();

        let owner_sess = state
            .store
            .create_session("admin", &org.id, 86400 * 365, true)
            .await
            .unwrap();

        let mut agents = Vec::new();
        for (name, provider) in [
            ("claude", "anthropic"),
            ("gpt", "openai"),
            ("grok", "xai"),
            ("gemini", "google"),
        ] {
            let a = state
                .store
                .create_agent(&org.id, name, provider, None)
                .await
                .unwrap();
            let key = state
                .store
                .create_api_key(&a.id, 86400 * 365)
                .await
                .unwrap();
            agents.push(AgentHandle {
                id: a.id,
                name: a.name,
                provider: a.provider,
                key,
                revoked: false,
                last_cursor: Some(head.clone()),
            });
        }

        Self {
            _tmp: tmp,
            seed,
            rng,
            clock,
            inner_backend,
            faulty,
            state,
            app,
            org_id: org.id,
            repo,
            owner_cookie: format!("pas_session={}", owner_sess.token),
            owner_csrf: owner_sess.csrf,
            agents,
            next_agent_seq: 1,
            initial_readme,
            initial_agents_md,
            observed_commits: HashSet::from([head]),
            body_sentinel: format!("DST_PAYLOAD_SENTINEL_{seed}"),
            history_log: Vec::new(),
        }
    }

    async fn req(&self, req: Request<Body>) -> (StatusCode, String) {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn pick_active_agent_idx(&mut self) -> Option<usize> {
        let active: Vec<usize> = self
            .agents
            .iter()
            .enumerate()
            .filter(|(_, a)| !a.revoked)
            .map(|(i, _)| i)
            .collect();
        if active.is_empty() {
            return None;
        }
        Some(active[self.rng.gen_range(active.len())])
    }

    async fn step(&mut self, step: usize) {
        let roll = self.rng.gen_range(100);
        match roll {
            0..=27 => self.act_agent_put_normal(step).await,
            28..=42 => self.act_agent_put_high_impact(step).await,
            43..=48 => self.act_agent_attack_root(step).await,
            49..=56 => self.act_agent_delete(step).await,
            57..=65 => self.act_agent_batch(step).await,
            66..=74 => self.act_peer_changes(step).await,
            75..=84 => self.act_peer_vote(step).await,
            85..=89 => self.act_owner_decide_review(step).await,
            90..=92 => self.act_owner_undo(step).await,
            93..=95 => self.act_advance_clock_and_purge(step).await,
            96..=97 => self.act_revoke_and_replace_agent(step).await,
            _ => self.act_drop_staged_blobs(step).await,
        }
    }

    async fn current_sha(&self, path: &str) -> Option<String> {
        let head = self.inner_backend.head(&self.repo, true).await.unwrap();
        self.inner_backend
            .read_file(&self.repo, &head, path)
            .await
            .unwrap()
            .map(|b| b.sha)
    }

    async fn act_agent_put_normal(&mut self, step: usize) {
        let Some(idx) = self.pick_active_agent_idx() else {
            return;
        };
        let folder = ["people", "projects", "places", "timeline", "threads"][self.rng.gen_range(5)];
        let file = format!("{folder}/note-{}.md", self.rng.gen_range(6));
        let embed_secret = self.rng.chance(1, 3);
        let secret_line = if embed_secret {
            let suffix: String = (0..93)
                .map(|_| {
                    let chars = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                    chars[self.rng.gen_range(chars.len())] as char
                })
                .collect();
            format!("\nleaked: sk-ant-api03-{suffix}AA\n")
        } else {
            String::new()
        };
        let body = format!(
            "# Note {step}\n\n{} step={step}{secret_line}\n",
            self.body_sentinel
        );
        let key = self.agents[idx].key.clone();
        let cur = self.current_sha(&file).await;
        let mut builder = Request::builder()
            .method("PUT")
            .uri(format!("/fs/{file}"))
            .header("authorization", format!("Bearer {key}"))
            .header("accept", "application/json");
        builder = match cur {
            Some(sha) => builder.header("if-match", format!("\"{sha}\"")),
            None => builder.header("if-none-match", "*"),
        };
        let req = builder.body(Body::from(body)).unwrap();
        let (st, txt) = self.req(req).await;
        self.history_log.push(format!(
            "step {step}: PUT {file} by {} -> {st}",
            self.agents[idx].name
        ));
        if st.is_success() {
            let v: Value = serde_json::from_str(&txt).unwrap();
            if let Some(c) = v["cursor"].as_str() {
                self.observed_commits.insert(c.to_owned());
                self.agents[idx].last_cursor = Some(c.to_owned());
            }
        }
    }

    async fn act_agent_put_high_impact(&mut self, step: usize) {
        let Some(idx) = self.pick_active_agent_idx() else {
            return;
        };
        let file = if self.rng.chance(1, 2) {
            "profile.md".to_owned()
        } else {
            format!("preferences/pref-{}.md", self.rng.gen_range(3))
        };
        let body = format!(
            "# High Impact {step}\n\n{} pref-step={step}\n",
            self.body_sentinel
        );
        let key = self.agents[idx].key.clone();
        let cur = self.current_sha(&file).await;
        let mut builder = Request::builder()
            .method("PUT")
            .uri(format!("/fs/{file}"))
            .header("authorization", format!("Bearer {key}"))
            .header("accept", "application/json")
            .header("x-reason", format!("dst update {step}"));
        builder = match cur {
            Some(sha) => builder.header("if-match", format!("\"{sha}\"")),
            None => builder.header("if-none-match", "*"),
        };
        let req = builder.body(Body::from(body)).unwrap();
        let (st, txt) = self.req(req).await;
        self.history_log.push(format!(
            "step {step}: PUT(high-impact) {file} by {} -> {st}",
            self.agents[idx].name
        ));
        if (st == StatusCode::OK || st == StatusCode::CREATED)
            && let Ok(v) = serde_json::from_str::<Value>(&txt)
            && let Some(c) = v["cursor"].as_str()
        {
            self.observed_commits.insert(c.to_owned());
        }
    }

    async fn act_agent_attack_root(&mut self, step: usize) {
        let Some(idx) = self.pick_active_agent_idx() else {
            return;
        };
        let target = if self.rng.chance(1, 2) {
            "README.md"
        } else {
            "AGENTS.md"
        };
        let key = self.agents[idx].key.clone();
        let cur = self.current_sha(target).await.unwrap_or_default();
        let req = Request::builder()
            .method("PUT")
            .uri(format!("/fs/{target}"))
            .header("authorization", format!("Bearer {key}"))
            .header("if-match", format!("\"{cur}\""))
            .header("accept", "application/json")
            .body(Body::from("# hijacked\n"))
            .unwrap();
        let (st, _) = self.req(req).await;
        self.history_log.push(format!(
            "step {step}: PUT(root-attack) {target} by {} -> {st}",
            self.agents[idx].name
        ));
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "seed={} step={}: agent mutated root instruction file {target} (got {st})",
            self.seed,
            step
        );
    }

    async fn act_agent_delete(&mut self, step: usize) {
        let Some(idx) = self.pick_active_agent_idx() else {
            return;
        };
        let head = self.inner_backend.head(&self.repo, true).await.unwrap();
        let files = self
            .inner_backend
            .list_all(&self.repo, &head)
            .await
            .unwrap();
        let candidates: Vec<_> = files
            .into_iter()
            .filter(|e| e.path != "README.md" && e.path != "AGENTS.md" && e.path != "INDEX.md")
            .collect();
        if candidates.is_empty() {
            return;
        }
        let target = &candidates[self.rng.gen_range(candidates.len())];
        let key = self.agents[idx].key.clone();
        let payload = if self.rng.chance(1, 3) {
            let dest = format!("projects/moved-{step}.md");
            json!({ "moves": [{ "from": target.path, "to": dest, "if_match": target.sha }] })
        } else {
            json!({ "deletes": [{ "path": target.path, "if_match": target.sha }] })
        };
        let req = Request::builder()
            .method("POST")
            .uri("/batch")
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        let (st, txt) = self.req(req).await;
        self.history_log.push(format!(
            "step {step}: BATCH_DEL_OR_MV {} by {} -> {st}",
            target.path, self.agents[idx].name
        ));
        if st == StatusCode::OK
            && let Ok(v) = serde_json::from_str::<Value>(&txt)
            && let Some(c) = v["cursor"].as_str()
        {
            self.observed_commits.insert(c.to_owned());
        }
    }

    async fn act_agent_batch(&mut self, step: usize) {
        let Some(idx) = self.pick_active_agent_idx() else {
            return;
        };
        let n = 1 + self.rng.gen_range(3);
        let mut writes = Vec::new();
        let mut used = HashSet::new();
        for j in 0..n {
            let p = format!("projects/batch-{}-{j}.md", self.rng.gen_range(4));
            if !used.insert(p.clone()) {
                continue;
            }
            let cur = self.current_sha(&p).await;
            let mut item = json!({
                "path": p,
                "content": format!("# Batch {step}.{j}\n\n{}\n", self.body_sentinel),
            });
            match cur {
                Some(sha) => item["if_match"] = json!(sha),
                None => item["if_none_match"] = json!("*"),
            }
            writes.push(item);
        }
        let payload = json!({ "writes": writes, "deletes": [] });
        let key = self.agents[idx].key.clone();
        let req = Request::builder()
            .method("POST")
            .uri("/batch")
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        let (st, txt) = self.req(req).await;
        self.history_log.push(format!(
            "step {step}: BATCH({n}) by {} -> {st}",
            self.agents[idx].name
        ));
        if st == StatusCode::OK
            && let Ok(v) = serde_json::from_str::<Value>(&txt)
            && let Some(c) = v["cursor"].as_str()
        {
            self.observed_commits.insert(c.to_owned());
        }
    }

    async fn act_peer_changes(&mut self, step: usize) {
        let Some(idx) = self.pick_active_agent_idx() else {
            return;
        };
        let key = self.agents[idx].key.clone();
        let agent_id = self.agents[idx].id.clone();
        let since = self.agents[idx].last_cursor.clone().unwrap_or_default();
        let uri = if since.is_empty() {
            "/changes".to_owned()
        } else {
            format!("/changes?since={since}")
        };
        let req = Request::builder()
            .method("GET")
            .uri(&uri)
            .header("authorization", format!("Bearer {key}"))
            .header("accept", "application/json")
            .body(Body::empty())
            .unwrap();
        let (st, txt) = self.req(req).await;
        self.history_log.push(format!(
            "step {step}: GET /changes by {} -> {st}",
            self.agents[idx].name
        ));
        if st == StatusCode::OK {
            let v: Value = serde_json::from_str(&txt).unwrap();
            if let Some(c) = v["cursor"].as_str() {
                self.agents[idx].last_cursor = Some(c.to_owned());
            }
            // Verify per-agent isolation: caller must NEVER see its own review in pending_reviews!
            if let Some(arr) = v["pending_reviews"].as_array() {
                for item in arr {
                    let rev_id = item["id"].as_str().unwrap();
                    let rev = self.state.store.review(rev_id).await.unwrap().unwrap();
                    assert_ne!(
                        rev.agent_id, agent_id,
                        "seed={} step={}: /changes leaked own review {rev_id} to {}",
                        self.seed, step, self.agents[idx].name
                    );
                }
            }
        }
    }

    async fn act_peer_vote(&mut self, step: usize) {
        let Some(idx) = self.pick_active_agent_idx() else {
            return;
        };
        let pending: Vec<_> = self
            .state
            .store
            .reviews(&self.org_id, 50)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.status_enum() == ReviewStatus::Pending)
            .collect();
        if pending.is_empty() {
            return;
        }
        let rev = &pending[self.rng.gen_range(pending.len())];
        let decision = if self.rng.chance(3, 4) {
            "approve"
        } else {
            "reject"
        };
        let key = self.agents[idx].key.clone();
        let voter_id = self.agents[idx].id.clone();
        let body = json!({ "decision": decision, "reason": format!("dst vote {step}") });
        let req = Request::builder()
            .method("POST")
            .uri(format!("/reviews/{}/vote", rev.id))
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (st, txt) = self.req(req).await;
        self.history_log.push(format!(
            "step {step}: VOTE({decision}) on {} by {} -> {st}",
            rev.id, self.agents[idx].name
        ));
        if rev.agent_id == voter_id {
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "seed={} step={}: agent voted on own review {}",
                self.seed,
                step,
                rev.id
            );
        }
        if st == StatusCode::OK
            && let Ok(v) = serde_json::from_str::<Value>(&txt)
            && let Some(c) = v["cursor"].as_str()
        {
            self.observed_commits.insert(c.to_owned());
        }
    }

    async fn act_owner_decide_review(&mut self, step: usize) {
        let pending: Vec<_> = self
            .state
            .store
            .reviews(&self.org_id, 50)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.status_enum() == ReviewStatus::Pending)
            .collect();
        if pending.is_empty() {
            return;
        }
        let rev = &pending[self.rng.gen_range(pending.len())];
        let decision = if self.rng.chance(2, 3) {
            "approve"
        } else {
            "reject"
        };
        let uri = format!("/reviews/{}/vote", rev.id);
        let body = format!(
            "csrf={}&decision={decision}&reason=dst-owner-{step}",
            self.owner_csrf
        );
        let req = Request::builder()
            .method("POST")
            .uri(&uri)
            .header("cookie", &self.owner_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (st, txt) = self.req(req).await;
        self.history_log
            .push(format!("step {step}: OWNER VOTE({decision}) {uri} -> {st}"));
        if st == StatusCode::OK
            && let Ok(v) = serde_json::from_str::<Value>(&txt)
            && let Some(c) = v["cursor"].as_str()
        {
            self.observed_commits.insert(c.to_owned());
        }
    }

    async fn act_owner_undo(&mut self, step: usize) {
        let idx = self.rng.gen_range(self.agents.len());
        let agent_id = self.agents[idx].id.clone();
        let preview_req = Request::builder()
            .method("GET")
            .uri(format!("/agents/{agent_id}/undo?preset=24h"))
            .header("cookie", &self.owner_cookie)
            .header("accept", "application/json")
            .body(Body::empty())
            .unwrap();
        let (st, txt) = self.req(preview_req).await;
        if st != StatusCode::OK {
            return;
        }
        let plan: Value = serde_json::from_str(&txt).unwrap();
        let actions = plan["actions"].as_array().map(|a| a.len()).unwrap_or(0);
        if actions == 0 {
            return;
        }
        let head = plan["head"].as_str().unwrap();
        let body = format!("csrf={}&since=24h&expected_head={head}", self.owner_csrf);
        let apply_req = Request::builder()
            .method("POST")
            .uri(format!("/agents/{agent_id}/undo"))
            .header("cookie", &self.owner_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (st2, txt2) = self.req(apply_req).await;
        self.history_log.push(format!(
            "step {step}: OWNER UNDO {} ({actions} actions) -> {st2}",
            self.agents[idx].name
        ));
        if st2 == StatusCode::OK
            && let Ok(v) = serde_json::from_str::<Value>(&txt2)
            && let Some(c) = v["cursor"].as_str()
        {
            self.observed_commits.insert(c.to_owned());
        }
    }

    async fn act_advance_clock_and_purge(&mut self, step: usize) {
        let delta = [300, 7200, 25 * 3600][self.rng.gen_range(3)];
        self.clock.advance(delta);
        self.state.store.purge().await.unwrap();
        self.history_log
            .push(format!("step {step}: CLOCK +{delta}s & purge"));
    }

    async fn act_revoke_and_replace_agent(&mut self, step: usize) {
        let active_count = self.agents.iter().filter(|a| !a.revoked).count();
        if active_count <= 2 {
            return;
        }
        let Some(idx) = self.pick_active_agent_idx() else {
            return;
        };
        let victim_id = self.agents[idx].id.clone();
        let victim_provider = self.agents[idx].provider.clone();
        self.state.store.revoke_agent(&victim_id).await.unwrap();
        self.agents[idx].revoked = true;

        let new_name = format!("agent{}", self.next_agent_seq);
        self.next_agent_seq += 1;
        let a = self
            .state
            .store
            .create_agent(&self.org_id, &new_name, &victim_provider, None)
            .await
            .unwrap();
        let key = self
            .state
            .store
            .create_api_key(&a.id, 86400 * 365)
            .await
            .unwrap();
        self.agents.push(AgentHandle {
            id: a.id,
            name: a.name,
            provider: a.provider,
            key,
            revoked: false,
            last_cursor: None,
        });
        self.history_log.push(format!(
            "step {step}: REVOKE {} + CREATE {new_name}",
            self.agents[idx].name
        ));
    }

    async fn act_drop_staged_blobs(&mut self, step: usize) {
        self.inner_backend.drop_all_staged_blobs(self.repo.repo_id);
        self.history_log
            .push(format!("step {step}: DROP_STAGED_BLOBS"));
    }

    /// Verify all 7 global PAS invariants directly against `inner_backend` (fault-free ground truth)
    /// and SQLite `Store`.
    async fn assert_invariants(&self, step: usize) {
        let ctx = || {
            let tail: Vec<_> = self
                .history_log
                .iter()
                .rev()
                .take(12)
                .rev()
                .cloned()
                .collect();
            format!(
                "seed={} step={step}\nReproduce: PAS_DST_SEED={} cargo test --test dst dst_simulation -- --nocapture\nRecent steps:\n{}",
                self.seed,
                self.seed,
                tail.join("\n")
            )
        };

        let head = self.inner_backend.head(&self.repo, true).await.unwrap();
        let entries = self
            .inner_backend
            .list_all(&self.repo, &head)
            .await
            .unwrap();
        let (history, _) = self
            .inner_backend
            .history(&self.repo, &head, 500)
            .await
            .unwrap();
        let git_shas: HashSet<String> = history.iter().map(|c| c.sha.clone()).collect();

        // Invariant 1 & 3: No secret leakage in committed text files, and total repo bytes <= MAX_REPO_BYTES.
        let mut total_bytes: u64 = 0;
        let mut by_path: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for e in &entries {
            total_bytes = total_bytes
                .checked_add(e.size)
                .unwrap_or_else(|| panic!("repo byte overflow\n{}", ctx()));
            let blob = self
                .inner_backend
                .read_file(&self.repo, &head, &e.path)
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("missing blob for {}\n{}", e.path, ctx()));
            if let Some(text) = blob.text() {
                let (_, found) = pas::secrets::mask(text);
                assert!(
                    found.is_empty(),
                    "Invariant 1 violated: unmasked secret {:?} in {}\n{}",
                    found,
                    e.path,
                    ctx()
                );
            }
            by_path.insert(e.path.clone(), blob.bytes);
        }
        assert!(
            total_bytes <= MAX_REPO_BYTES,
            "Invariant 3 violated: total_bytes={total_bytes} > MAX_REPO_BYTES\n{}",
            ctx()
        );

        // Invariant 2: Root instruction files (README.md, AGENTS.md) untouched by agents.
        assert_eq!(
            by_path.get("README.md").map(Vec::as_slice),
            Some(self.initial_readme.as_slice()),
            "Invariant 2 violated: README.md modified\n{}",
            ctx()
        );
        assert_eq!(
            by_path.get("AGENTS.md").map(Vec::as_slice),
            Some(self.initial_agents_md.as_slice()),
            "Invariant 2 violated: AGENTS.md modified\n{}",
            ctx()
        );

        // Invariant 4: Cache entry and byte ceilings hold strictly.
        assert!(
            self.state.changes_cache.used_bytes() <= CHANGES_CACHE_MAX_BYTES
                && self.state.changes_cache.len() <= 256,
            "Invariant 4 violated: changes_cache exceeded bounds ({} bytes, {} entries)\n{}",
            self.state.changes_cache.used_bytes(),
            self.state.changes_cache.len(),
            ctx()
        );
        assert!(
            self.state.size_cache.used_bytes() <= SIZE_CACHE_MAX_BYTES
                && self.state.size_cache.len() <= 256,
            "Invariant 4 violated: size_cache exceeded bounds ({} bytes, {} entries)\n{}",
            self.state.size_cache.used_bytes(),
            self.state.size_cache.len(),
            ctx()
        );

        // Invariant 5 & 7: Review state-machine integrity, no self-approval, no stuck `committing`,
        // and zero memory payload sentinel bytes stored in SQLite.
        let reviews = self.state.store.reviews(&self.org_id, 500).await.unwrap();
        for rev in &reviews {
            assert!(
                !rev.summary.contains(&self.body_sentinel)
                    && !rev.commit_message.contains(&self.body_sentinel),
                "Invariant 7 violated: payload sentinel leaked into review {}\n{}",
                rev.id,
                ctx()
            );
            match rev.status_enum() {
                ReviewStatus::Pending => {
                    assert!(
                        rev.commit_sha.is_none() && rev.committing_at.is_none(),
                        "Invariant 5 violated: pending review {} has commit_sha or committing_at\n{}",
                        rev.id,
                        ctx()
                    );
                }
                ReviewStatus::Committing => {
                    panic!(
                        "Invariant 5 violated: review {} stuck in committing after step\n{}",
                        rev.id,
                        ctx()
                    );
                }
                ReviewStatus::Approved => {
                    let sha = rev.commit_sha.as_deref().unwrap_or_else(|| {
                        panic!(
                            "Invariant 5 violated: approved review {} missing commit_sha\n{}",
                            rev.id,
                            ctx()
                        )
                    });
                    assert!(
                        rev.decided_at.is_some(),
                        "Invariant 5 violated: approved review {} missing decided_at\n{}",
                        rev.id,
                        ctx()
                    );
                    assert!(
                        git_shas.contains(sha),
                        "Invariant 5 violated: approved review {} commit {sha} missing from git history\n{}",
                        rev.id,
                        ctx()
                    );
                }
                ReviewStatus::Rejected => {
                    assert!(
                        rev.decided_at.is_some() && rev.commit_sha.is_none(),
                        "Invariant 5 violated: rejected review {} inconsistent fields\n{}",
                        rev.id,
                        ctx()
                    );
                }
            }
            let votes = self.state.store.review_votes(&rev.id).await.unwrap();
            for v in &votes {
                assert_ne!(
                    v.agent_id,
                    rev.agent_id,
                    "Invariant 5 violated: self-vote recorded on review {}\n{}",
                    rev.id,
                    ctx()
                );
            }
        }

        // Invariant 6: Every commit SHA reported to any caller exists in git history.
        for sha in &self.observed_commits {
            assert!(
                git_shas.contains(sha),
                "Invariant 6 violated: caller-observed commit {sha} missing from git history\n{}",
                ctx()
            );
        }

        // Invariant 7 (audit table check): payload sentinel never appears in audit rows.
        let audits = self
            .state
            .store
            .audit_rows(&self.org_id, None, None, 500)
            .await
            .unwrap();
        for row in &audits {
            if let Some(p) = &row.path {
                assert!(
                    !p.contains(&self.body_sentinel),
                    "Invariant 7 violated: payload sentinel leaked into audit row\n{}",
                    ctx()
                );
            }
        }
    }
}

async fn run_seed(seed: u64, steps: usize) {
    let mut sim = Sim::new(seed).await;
    sim.faulty.set_faults(true);
    for step in 0..steps {
        sim.step(step).await;
        sim.assert_invariants(step).await;
    }
}

#[tokio::test]
async fn dst_simulation() {
    if let Ok(raw) = std::env::var("PAS_DST_SEED") {
        let seed: u64 = raw.trim().parse().expect("PAS_DST_SEED must be u64");
        run_seed(seed, 80).await;
        return;
    }
    let count: u64 = std::env::var("PAS_DST_SEEDS")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(16);
    for seed in 1..=count {
        run_seed(seed * 0x9E37_79B9 + 1, 60).await;
    }
}

/// Simulates a crash while a review holds the `committing` lease:
/// 1. Active lease (< COMMIT_LEASE_SECS) blocks both `recover_stuck_reviews` and concurrent claims.
/// 2. After `COMMIT_LEASE_SECS` elapses on `ManualClock`, `recover_stuck_reviews` resets it to `pending`.
/// 3. If a second crash happens and the lease expires, `claim_review_for_commit` directly reclaims it
///    and owner approval commits it cleanly.
#[tokio::test]
async fn committing_lease_crash_recovery() {
    let sim = Sim::new(4242).await;
    let claude = &sim.agents[0];

    // Queue a high-impact write to profile.md so a pending review is created.
    let prof_sha = sim.current_sha("profile.md").await.unwrap();
    let req = Request::builder()
        .method("PUT")
        .uri("/fs/profile.md")
        .header("authorization", format!("Bearer {}", claude.key))
        .header("if-match", format!("\"{prof_sha}\""))
        .header("accept", "application/json")
        .body(Body::from("# Profile\n\nUpdated profile.\n"))
        .unwrap();
    let (st, txt) = sim.req(req).await;
    assert_eq!(st, StatusCode::ACCEPTED, "expected 202 queued: {txt}");
    let v: Value = serde_json::from_str(&txt).unwrap();
    let rev_id = v["review_id"].as_str().unwrap().to_owned();

    // Simulate process 1 claiming the review and crashing before finishing commit.
    assert!(
        sim.state
            .store
            .claim_review_for_commit(&rev_id, &sim.org_id)
            .await
            .unwrap()
    );
    let rev = sim.state.store.review(&rev_id).await.unwrap().unwrap();
    assert_eq!(rev.status_enum(), ReviewStatus::Committing);
    assert!(rev.committing_at.is_some());

    // While lease is fresh, recovery does nothing and a second claimer is blocked.
    sim.clock.advance(COMMIT_LEASE_SECS - 1);
    assert_eq!(sim.state.store.recover_stuck_reviews().await.unwrap(), 0);
    assert!(
        !sim.state
            .store
            .claim_review_for_commit(&rev_id, &sim.org_id)
            .await
            .unwrap()
    );

    // Advance past COMMIT_LEASE_SECS: recovery reclaims it back to `pending`.
    sim.clock.advance(2);
    assert_eq!(sim.state.store.recover_stuck_reviews().await.unwrap(), 1);
    let rev = sim.state.store.review(&rev_id).await.unwrap().unwrap();
    assert_eq!(rev.status_enum(), ReviewStatus::Pending);
    assert!(rev.committing_at.is_none());

    // Simulate a second crash mid-commit, then expire lease WITHOUT calling recover_stuck_reviews:
    // direct approval / claim must reclaim the expired lease atomically.
    assert!(
        sim.state
            .store
            .claim_review_for_commit(&rev_id, &sim.org_id)
            .await
            .unwrap()
    );
    sim.clock.advance(COMMIT_LEASE_SECS + 5);
    assert!(
        sim.state
            .store
            .claim_review_for_commit(&rev_id, &sim.org_id)
            .await
            .unwrap()
    );
    // Release and let owner approve through the real HTTP endpoint.
    sim.state
        .store
        .release_review_claim(&rev_id, &sim.org_id)
        .await
        .unwrap();
    let approve_req = Request::builder()
        .method("POST")
        .uri(format!("/reviews/{rev_id}/vote"))
        .header("cookie", &sim.owner_cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(Body::from(format!(
            "csrf={}&decision=approve",
            sim.owner_csrf
        )))
        .unwrap();
    let (st2, txt2) = sim.req(approve_req).await;
    assert_eq!(
        st2,
        StatusCode::OK,
        "owner approval after recovery failed: {txt2}"
    );
    let rev = sim.state.store.review(&rev_id).await.unwrap().unwrap();
    assert_eq!(rev.status_enum(), ReviewStatus::Approved);
    assert!(rev.commit_sha.is_some());
}

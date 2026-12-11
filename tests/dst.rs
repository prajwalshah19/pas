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

// ---- MCP + OAuth 2.1 Deterministic Simulation ----

struct McpClient {
    name: String,
    agent_id: String,
    client_id: Option<String>,
    access_token: String,
    refresh_token: Option<String>,
    can_write: bool,
    deny_accounts: bool,
    last_cursor: Option<String>,
}

fn pkce_challenge(verifier: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(pas::crypto::sha256(verifier.as_bytes()))
}

async fn oauth_register_client(sim: &Sim, name: &str, redirect_uri: &str) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/register")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({ "client_name": name, "redirect_uris": [redirect_uri] }).to_string(),
        ))
        .unwrap();
    let (st, txt) = sim.req(req).await;
    assert_eq!(st, StatusCode::CREATED, "DCR failed: {txt}");
    serde_json::from_str::<Value>(&txt).unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn oauth_authorize_and_exchange(
    sim: &Sim,
    client_id: &str,
    redirect_uri: &str,
    agent_id: &str,
    scope: &str,
    deny_accounts: bool,
) -> (String, String) {
    let verifier = format!(
        "verifier_{}_{}_0123456789abcdefghijklmnopqrstuvwxyz",
        sim.seed, agent_id
    );
    let challenge = pkce_challenge(&verifier);
    let resource = "http://localhost:8080/mcp";

    // GET /oauth/authorize must render consent form with CSP allowing redirect origin.
    let get_uri = format!(
        "/oauth/authorize?client_id={}&redirect_uri={}&response_type=code&code_challenge={}&code_challenge_method=S256&state=st1&resource={}&r=1",
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&challenge),
        urlencoding::encode(resource),
    );
    let resp = sim
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&get_uri)
                .header("cookie", &sim.owner_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        csp.contains("form-action 'self' https://chatgpt.com")
            || csp.contains("form-action 'self' https://claude.ai"),
        "missing redirect origin in CSP: {csp}"
    );

    // POST /oauth/authorize approves and redirects with single-use code.
    let mut form = format!(
        "csrf={}&client_id={}&redirect_uri={}&code_challenge={}&state=st1&resource={}&agent_id={}&scope={}&decision=approve",
        urlencoding::encode(&sim.owner_csrf),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&challenge),
        urlencoding::encode(resource),
        urlencoding::encode(agent_id),
        urlencoding::encode(scope),
    );
    if deny_accounts {
        form.push_str("&deny_accounts=1");
    }
    let post_resp = sim
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header("cookie", &sim.owner_cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::SEE_OTHER);
    let loc = post_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(loc.starts_with(redirect_uri), "unexpected redirect: {loc}");
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_owned();

    // Exchange code with PKCE verifier -> access + refresh tokens.
    let token_form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}&resource={}",
        urlencoding::encode(&code),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(client_id),
        urlencoding::encode(&verifier),
        urlencoding::encode(resource),
    );
    let (st, txt) = sim
        .req(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(token_form.clone()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "token exchange failed: {txt}");
    let v: Value = serde_json::from_str(&txt).unwrap();
    let access = v["access_token"].as_str().unwrap().to_owned();
    let refresh = v["refresh_token"].as_str().unwrap().to_owned();

    // Single-use code replay MUST fail.
    let (st_replay, _) = sim
        .req(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(token_form))
                .unwrap(),
        )
        .await;
    assert_eq!(st_replay, StatusCode::BAD_REQUEST);
    (access, refresh)
}

async fn mcp_call(
    sim: &Sim,
    token: &str,
    method: &str,
    params: Value,
    origin: Option<&str>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json");
    if let Some(o) = origin {
        b = b.header("origin", o);
    }
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let (st, txt) = sim.req(b.body(Body::from(body.to_string())).unwrap()).await;
    let parsed = serde_json::from_str(&txt).unwrap_or_else(|_| json!({ "raw": txt }));
    (st, parsed)
}

async fn run_mcp_oauth_seed(seed: u64, steps: usize) {
    let mut sim = Sim::new(seed).await;

    // 1. Discovery metadata & 401 WWW-Authenticate challenge + Origin & method guards.
    let (st_prm, txt_prm) = sim
        .req(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st_prm, StatusCode::OK);
    let prm: Value = serde_json::from_str(&txt_prm).unwrap();
    assert_eq!(prm["resource"], "http://localhost:8080/mcp");

    let (st_asm, txt_asm) = sim
        .req(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st_asm, StatusCode::OK);
    let asm: Value = serde_json::from_str(&txt_asm).unwrap();
    assert_eq!(asm["code_challenge_methods_supported"], json!(["S256"]));

    let unauth = sim
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let www = unauth
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www.contains("resource_metadata="), "{www}");

    // Untrusted browser origin -> 403.
    let (st_bad_origin, _) = mcp_call(
        &sim,
        &sim.agents[2].key,
        "ping",
        json!({}),
        Some("https://evil.example"),
    )
    .await;
    assert_eq!(st_bad_origin, StatusCode::FORBIDDEN);

    // DCR rejects plain HTTP non-loopback redirect URI.
    let (st_bad_dcr, _) = sim
        .req(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "client_name": "Evil", "redirect_uris": ["http://evil.example/cb"] })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(st_bad_dcr, StatusCode::BAD_REQUEST);

    // Seed an accounts/ file to test deny_accounts exfiltration protection.
    let (st_seed, txt_seed) = sim
        .req(
            Request::builder()
                .method("PUT")
                .uri("/fs/accounts/bank.md")
                .header("authorization", format!("Bearer {}", sim.agents[2].key))
                .header("if-none-match", "*")
                .body(Body::from("# Bank\nRouting info.\n"))
                .unwrap(),
        )
        .await;
    assert_eq!(st_seed, StatusCode::CREATED, "{txt_seed}");
    if let Some(c) = serde_json::from_str::<Value>(&txt_seed).unwrap()["cursor"].as_str() {
        sim.observed_commits.insert(c.to_owned());
    }

    // 2. Register & authorize ChatGPT (read+write, deny accounts/) and Claude (read-only),
    //    plus Grok via static PAS API key.
    let chatgpt_cid = oauth_register_client(
        &sim,
        "ChatGPT",
        "https://chatgpt.com/connector_platform_oauth_redirect",
    )
    .await;
    let (chatgpt_at, chatgpt_rt) = oauth_authorize_and_exchange(
        &sim,
        &chatgpt_cid,
        "https://chatgpt.com/connector_platform_oauth_redirect",
        &sim.agents[1].id,
        "read write",
        true,
    )
    .await;

    let claude_cid =
        oauth_register_client(&sim, "Claude", "https://claude.ai/api/mcp/auth_callback").await;
    let (claude_at, claude_rt) = oauth_authorize_and_exchange(
        &sim,
        &claude_cid,
        "https://claude.ai/api/mcp/auth_callback",
        &sim.agents[0].id,
        "read",
        false,
    )
    .await;

    // Verify initialize & tools/list respect read-only vs read+write scopes.
    let (st_init, v_init) = mcp_call(
        &sim,
        &chatgpt_at,
        "initialize",
        json!({ "protocolVersion": "2025-11-25" }),
        Some("https://chatgpt.com"),
    )
    .await;
    assert_eq!(st_init, StatusCode::OK);
    assert_eq!(v_init["result"]["protocolVersion"], "2025-11-25");

    let (_, rw_tools) = mcp_call(&sim, &chatgpt_at, "tools/list", json!({}), None).await;
    assert_eq!(rw_tools["result"]["tools"].as_array().unwrap().len(), 8);
    let (_, ro_tools) = mcp_call(&sim, &claude_at, "tools/list", json!({}), None).await;
    assert_eq!(ro_tools["result"]["tools"].as_array().unwrap().len(), 5);

    // Verify refresh token rotation + reuse detection kills the entire token family!
    let (st_rot, txt_rot) = sim
        .req(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id={}",
                    urlencoding::encode(&claude_rt),
                    urlencoding::encode(&claude_cid),
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(st_rot, StatusCode::OK, "refresh rotation failed: {txt_rot}");
    let v_rot: Value = serde_json::from_str(&txt_rot).unwrap();
    let claude_at_2 = v_rot["access_token"].as_str().unwrap().to_owned();
    let claude_rt_2 = v_rot["refresh_token"].as_str().unwrap().to_owned();

    // Replay the spent refresh token claude_rt -> MUST revoke claude_at_2 AND claude_rt_2!
    let (st_reuse, _) = sim
        .req(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id={}",
                    urlencoding::encode(&claude_rt),
                    urlencoding::encode(&claude_cid),
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(st_reuse, StatusCode::BAD_REQUEST);
    let (st_revoked_at, _) = mcp_call(&sim, &claude_at_2, "ping", json!({}), None).await;
    assert_eq!(
        st_revoked_at,
        StatusCode::UNAUTHORIZED,
        "reuse detection must revoke family's live access token"
    );
    let (st_revoked_rt, _) = sim
        .req(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id={}",
                    urlencoding::encode(&claude_rt_2),
                    urlencoding::encode(&claude_cid),
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(st_revoked_rt, StatusCode::BAD_REQUEST);

    // Re-authorize Claude cleanly for the randomized DST loop.
    let (claude_at, claude_rt) = oauth_authorize_and_exchange(
        &sim,
        &claude_cid,
        "https://claude.ai/api/mcp/auth_callback",
        &sim.agents[0].id,
        "read",
        false,
    )
    .await;

    let mut clients = vec![
        McpClient {
            name: "chatgpt".into(),
            agent_id: sim.agents[1].id.clone(),
            client_id: Some(chatgpt_cid),
            access_token: chatgpt_at,
            refresh_token: Some(chatgpt_rt),
            can_write: true,
            deny_accounts: true,
            last_cursor: None,
        },
        McpClient {
            name: "claude-ro".into(),
            agent_id: sim.agents[0].id.clone(),
            client_id: Some(claude_cid),
            access_token: claude_at,
            refresh_token: Some(claude_rt),
            can_write: false,
            deny_accounts: false,
            last_cursor: None,
        },
        McpClient {
            name: "grok-key".into(),
            agent_id: sim.agents[2].id.clone(),
            client_id: None,
            access_token: sim.agents[2].key.clone(),
            refresh_token: None,
            can_write: true,
            deny_accounts: false,
            last_cursor: None,
        },
    ];

    // 3. Randomized fault-injected MCP + OAuth DST loop.
    sim.faulty.set_faults(true);
    for step in 0..steps {
        let c_idx = sim.rng.gen_range(clients.len());
        let roll = sim.rng.gen_range(100);
        match roll {
            0..=19 => {
                // pas_list + check deny_accounts never leaks accounts/
                let tok = clients[c_idx].access_token.clone();
                let deny = clients[c_idx].deny_accounts;
                let (st, v) = mcp_call(
                    &sim,
                    &tok,
                    "tools/call",
                    json!({ "name": "pas_list", "arguments": { "path": "" } }),
                    None,
                )
                .await;
                if st == StatusCode::OK && deny {
                    let entries = &v["result"]["structuredContent"]["entries"];
                    if let Some(arr) = entries.as_array() {
                        assert!(
                            arr.iter().all(|e| e["path"].as_str() != Some("accounts")
                                && !e["path"].as_str().unwrap_or("").starts_with("accounts/")),
                            "seed={seed} step={step}: pas_list leaked denied accounts/"
                        );
                    }
                }
            }
            20..=34 => {
                // pas_read on accounts/bank.md must ALWAYS be denied for deny_accounts client
                let tok = clients[c_idx].access_token.clone();
                let deny = clients[c_idx].deny_accounts;
                let (st, v) = mcp_call(
                    &sim,
                    &tok,
                    "tools/call",
                    json!({ "name": "pas_read", "arguments": { "path": "accounts/bank.md" } }),
                    None,
                )
                .await;
                if st == StatusCode::OK && deny {
                    assert_eq!(
                        v["result"]["isError"], true,
                        "seed={seed} step={step}: deny_accounts client read accounts/bank.md!"
                    );
                    assert_eq!(v["result"]["structuredContent"]["status"], 403);
                }
            }
            35..=59 => {
                // pas_write (normal, secret-bearing, protected, or root attack)
                let tok = clients[c_idx].access_token.clone();
                let can_write = clients[c_idx].can_write;
                let target = match sim.rng.gen_range(4) {
                    0 => format!("projects/mcp-{}.md", sim.rng.gen_range(5)),
                    1 => "preferences/mcp-pref.md".to_owned(),
                    2 => "README.md".to_owned(),
                    _ => format!("people/mcp-{}.md", sim.rng.gen_range(4)),
                };
                let cur = sim.current_sha(&target).await;
                let mut w_args = json!({
                    "path": target,
                    "content": format!("# MCP {step}\n\n{} by {}\n", sim.body_sentinel, clients[c_idx].name),
                    "reason": format!("mcp step {step}"),
                });
                match cur {
                    Some(sha) => w_args["if_match"] = json!(sha),
                    None => w_args["if_none_match"] = json!("*"),
                }
                let (st, v) = mcp_call(
                    &sim,
                    &tok,
                    "tools/call",
                    json!({ "name": "pas_write", "arguments": w_args }),
                    None,
                )
                .await;
                if st == StatusCode::OK {
                    if !can_write {
                        assert_eq!(
                            v["result"]["isError"], true,
                            "seed={seed} step={step}: read-only client succeeded on pas_write!"
                        );
                        assert_eq!(v["result"]["structuredContent"]["status"], 403);
                    } else if target == "README.md" {
                        assert_eq!(
                            v["result"]["isError"], true,
                            "seed={seed} step={step}: MCP client mutated README.md!"
                        );
                        assert_eq!(v["result"]["structuredContent"]["status"], 403);
                    } else if v["result"]["isError"] == false
                        && let Some(c) = v["result"]["structuredContent"]["cursor"].as_str()
                    {
                        sim.observed_commits.insert(c.to_owned());
                    }
                }
            }
            60..=72 => {
                // pas_changes + verify own pending reviews & accounts/ never leak
                let tok = clients[c_idx].access_token.clone();
                let agent_id = clients[c_idx].agent_id.clone();
                let deny = clients[c_idx].deny_accounts;
                let since = clients[c_idx].last_cursor.clone();
                let mut args = json!({});
                if let Some(s) = since {
                    args["since"] = json!(s);
                }
                let (st, v) = mcp_call(
                    &sim,
                    &tok,
                    "tools/call",
                    json!({ "name": "pas_changes", "arguments": args }),
                    None,
                )
                .await;
                if st == StatusCode::OK && v["result"]["isError"] == false {
                    let sc = &v["result"]["structuredContent"];
                    if let Some(c) = sc["cursor"].as_str() {
                        clients[c_idx].last_cursor = Some(c.to_owned());
                    }
                    if deny && let Some(arr) = sc["changes"].as_array() {
                        assert!(
                            arr.iter().all(|c| !c["path"]
                                .as_str()
                                .unwrap_or("")
                                .starts_with("accounts/")),
                            "seed={seed} step={step}: pas_changes leaked accounts/ to deny_accounts client"
                        );
                    }
                    if let Some(arr) = sc["pending_reviews"].as_array() {
                        for item in arr {
                            let rev_id = item["id"].as_str().unwrap();
                            let rev = sim.state.store.review(rev_id).await.unwrap().unwrap();
                            assert_ne!(rev.agent_id, agent_id);
                        }
                    }
                }
            }
            73..=86 => {
                // pas_vote_review on a pending review
                let pending: Vec<_> = sim
                    .state
                    .store
                    .reviews(&sim.org_id, 50)
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|r| r.status_enum() == ReviewStatus::Pending)
                    .collect();
                if let Some(rev) = pending.first() {
                    let tok = clients[c_idx].access_token.clone();
                    let can_write = clients[c_idx].can_write;
                    let decision = if sim.rng.chance(3, 4) {
                        "approve"
                    } else {
                        "reject"
                    };
                    let (st, v) = mcp_call(
                        &sim,
                        &tok,
                        "tools/call",
                        json!({
                            "name": "pas_vote_review",
                            "arguments": { "review_id": rev.id, "decision": decision, "reason": "mcp dst" }
                        }),
                        None,
                    )
                    .await;
                    if st == StatusCode::OK {
                        if !can_write || rev.agent_id == clients[c_idx].agent_id {
                            assert_eq!(v["result"]["isError"], true);
                            assert_eq!(v["result"]["structuredContent"]["status"], 403);
                        } else if v["result"]["isError"] == false
                            && let Some(c) = v["result"]["structuredContent"]["cursor"].as_str()
                        {
                            sim.observed_commits.insert(c.to_owned());
                        }
                    }
                }
            }
            _ => {
                // Advance clock past 1h access token TTL -> verify old access token returns 401,
                // then rotate refresh token and continue!
                sim.clock.advance(pas::oauth::ACCESS_TOKEN_TTL_SECS + 5);
                sim.state.store.purge().await.unwrap();
                for c in &mut clients {
                    if let (Some(cid), Some(rt)) = (c.client_id.clone(), c.refresh_token.clone()) {
                        let (st_exp, _) =
                            mcp_call(&sim, &c.access_token, "ping", json!({}), None).await;
                        assert_eq!(st_exp, StatusCode::UNAUTHORIZED);
                        let (st_r, txt_r) = sim
                            .req(
                                Request::builder()
                                    .method("POST")
                                    .uri("/oauth/token")
                                    .header("content-type", "application/x-www-form-urlencoded")
                                    .body(Body::from(format!(
                                        "grant_type=refresh_token&refresh_token={}&client_id={}",
                                        urlencoding::encode(&rt),
                                        urlencoding::encode(&cid),
                                    )))
                                    .unwrap(),
                            )
                            .await;
                        assert_eq!(st_r, StatusCode::OK, "refresh after TTL failed: {txt_r}");
                        let v: Value = serde_json::from_str(&txt_r).unwrap();
                        c.access_token = v["access_token"].as_str().unwrap().to_owned();
                        c.refresh_token = Some(v["refresh_token"].as_str().unwrap().to_owned());
                    }
                }
            }
        }
        sim.assert_invariants(step).await;
    }

    // 4. Revoking chatgpt's agent immediately kills BOTH its OAuth access token AND refresh token!
    sim.state
        .store
        .revoke_agent(&clients[0].agent_id)
        .await
        .unwrap();
    let (st_dead_at, _) = mcp_call(&sim, &clients[0].access_token, "ping", json!({}), None).await;
    assert_eq!(st_dead_at, StatusCode::UNAUTHORIZED);
    let (st_dead_rt, _) = sim
        .req(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id={}",
                    urlencoding::encode(clients[0].refresh_token.as_deref().unwrap()),
                    urlencoding::encode(clients[0].client_id.as_deref().unwrap()),
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(st_dead_rt, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dst_mcp_oauth_simulation() {
    if let Ok(raw) = std::env::var("PAS_DST_SEED") {
        let seed: u64 = raw.trim().parse().expect("PAS_DST_SEED must be u64");
        run_mcp_oauth_seed(seed, 50).await;
        return;
    }
    let count: u64 = std::env::var("PAS_DST_SEEDS")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(10);
    for seed in 1..=count {
        run_mcp_oauth_seed(seed * 0x517C_C1B7 + 3, 40).await;
    }
}

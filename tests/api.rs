//! End-to-end tests of the HTTP API against the in-memory backend.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use pas::config::{BackendKind, Config};
use pas::repo::memory::MemoryBackend;
use pas::state::{AppState, Shared};
use pas::store::Store;
use std::sync::Arc;
use tower::ServiceExt;

struct T {
    app: Router,
    st: Shared,
    mem: Arc<MemoryBackend>,
    org_id: String,
    key: String,
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
    bytes: Vec<u8>,
}

impl Resp {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
    fn header(&self, k: &str) -> String {
        self.headers
            .get(k)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default()
    }
    fn cookie(&self) -> String {
        let c = self.header("set-cookie");
        c.split(';').next().unwrap_or("").to_owned()
    }
}

async fn setup(writes_per_hour: i64) -> T {
    let db = std::env::temp_dir().join(format!("pas-test-{}.db", pas::crypto::random_token(8)));
    let cfg = Config {
        base_url: "http://localhost:8080".into(),
        bind: "127.0.0.1:0".into(),
        db_url: format!("sqlite://{}?mode=rwc", db.display()),
        secret_key: [9u8; 32],
        backend: BackendKind::Memory,
        github: None,
        data_dir: std::env::temp_dir(),
        github_api_url: "https://api.github.com".into(),
        github_web_url: "https://github.com".into(),
        allowed: pas::config::Allowed::Anyone,
        writes_per_hour,
        dev_login: true,
    };
    let store = Store::connect(&cfg.db_url).await.unwrap();
    let mem = Arc::new(MemoryBackend::new());
    let st = AppState::new(cfg, store, mem.clone(), None);
    pas::seed_dev(&st, &mem).await.unwrap();
    let org = st.store.org_by_slug("dev").await.unwrap().unwrap();
    let hash = pas::crypto::hash_password("correct horse battery staple");
    let agent = st
        .store
        .create_agent(&org.id, "grok", "other", Some(&hash))
        .await
        .unwrap();
    let key = st.store.create_api_key(&agent.id, 86400).await.unwrap();
    T {
        app: pas::router(st.clone()),
        st,
        mem,
        org_id: org.id,
        key,
    }
}

impl T {
    async fn req(
        &self,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Resp {
        let mut b = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let resp = self
            .app
            .clone()
            .oneshot(b.body(body.into()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        Resp {
            status,
            headers,
            body,
            bytes,
        }
    }

    async fn api(
        &self,
        method: &str,
        uri: &str,
        extra: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Resp {
        let auth = format!("Bearer {}", self.key);
        let mut h = vec![("authorization", auth.as_str())];
        h.extend_from_slice(extra);
        self.req(method, uri, &h, body).await
    }

    async fn admin_cookie(&self) -> String {
        self.req("GET", "/auth/dev", &[], "").await.cookie()
    }
}

fn csrf_from(html: &str) -> String {
    let i =
        html.find("name=\"csrf\" value=\"").expect("csrf field") + "name=\"csrf\" value=\"".len();
    html[i..].split('"').next().unwrap().to_owned()
}

#[tokio::test]
async fn agent_reads_writes_and_syncs() {
    let t = setup(1000).await;

    let r = t.api("GET", "/fs/", &[], "").await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("README.md\t"), "{}", r.body);
    assert!(r.body.contains("people/"));
    let c0 = r.header("x-cursor");
    assert!(!c0.is_empty());

    let r = t.api("GET", "/fs/README.md", &[], "").await;
    assert_eq!(r.status, 200);
    assert!(
        r.body.contains("Dev Owner's memory"),
        "README should be personalized"
    );
    assert!(!r.body.contains("{{"), "no template placeholders left");
    assert!(r.header("etag").starts_with('"'));

    // create
    let r = t
        .api("PUT", "/fs/people/mom.md", &[], "# Mom\n- Birthday May 3\n")
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let sha1 = r.json()["sha"].as_str().unwrap().to_owned();

    let r = t.api("GET", "/fs/people/mom.md", &[], "").await;
    assert!(
        r.body
            .starts_with("---\nid: people/mom.md\nsource: agent:grok\nas_of: ")
            && r.body.ends_with("# Mom\n- Birthday May 3\n"),
        "{}",
        r.body
    );
    assert_eq!(r.header("etag"), format!("\"{sha1}\""));

    // stale If-Match → 412 with the current content
    let r = t
        .api(
            "PUT",
            "/fs/people/mom.md",
            &[("if-match", "\"0000\"")],
            "# Mom\n",
        )
        .await;
    assert_eq!(r.status, 412);
    assert_eq!(r.json()["error"]["current"]["sha"], sha1.as_str());
    assert!(
        r.json()["error"]["current"]["content"]
            .as_str()
            .unwrap()
            .ends_with("# Mom\n- Birthday May 3\n")
    );

    // matching If-Match → 200
    let im = format!("\"{sha1}\"");
    let r = t
        .api(
            "PUT",
            "/fs/people/mom.md",
            &[("if-match", &im)],
            "# Mom\n- Birthday May 3\n- Likes tulips\n",
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);

    // identical content is a no-op
    let r = t
        .api(
            "PUT",
            "/fs/people/mom.md",
            &[],
            "# Mom\n- Birthday May 3\n- Likes tulips\n",
        )
        .await;
    assert_eq!(r.json()["unchanged"], true);

    // changes since the first cursor
    let r = t.api("GET", &format!("/changes?since={c0}"), &[], "").await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("A people/mom.md"), "{}", r.body);
    let c1 = r
        .body
        .lines()
        .last()
        .unwrap()
        .strip_prefix("cursor: ")
        .unwrap()
        .to_owned();

    let r = t
        .api("GET", &format!("/changes?since={c0}&format=diff"), &[], "")
        .await;
    assert!(r.body.contains("+- Likes tulips"), "{}", r.body);
    let r = t
        .api("GET", &format!("/changes?since={c0}&format=json"), &[], "")
        .await;
    let j = r.json();
    assert_eq!(j["changes"][0]["status"], "A");
    assert!(
        j["commits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["author"] == "grok")
    );

    // nothing new since the latest cursor
    let r = t.api("GET", &format!("/changes?since={c1}"), &[], "").await;
    assert_eq!(r.body, format!("cursor: {c1}\n"));

    // first sync lists everything
    let r = t.api("GET", "/changes", &[], "").await;
    assert!(r.body.contains("A README.md") && r.body.contains("A people/mom.md"));

    // Single-agent org: high-impact move and delete auto-commit directly (no peer exists).
    let r = t
        .api("POST", "/fs/people/mom.md?mv=people/mother.md", &[], "")
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(t.api("GET", "/fs/people/mom.md", &[], "").await.status, 404);
    let r = t.api("GET", &format!("/changes?since={c1}"), &[], "").await;
    assert!(
        r.body.contains("A people/mother.md") && r.body.contains("D people/mom.md"),
        "{}",
        r.body
    );
    let r = t.api("DELETE", "/fs/people/mother.md", &[], "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        t.api("DELETE", "/fs/people/mother.md", &[], "")
            .await
            .status,
        404
    );

    // json listing
    let r = t.api("GET", "/fs/people/?format=json", &[], "").await;
    assert!(
        r.json()["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "README.md")
    );

    // whoami
    assert_eq!(
        t.api("GET", "/whoami", &[], "").await.json()["who"],
        "agent:grok"
    );

    // audit captured reads and writes
    let rows =
        t.st.store
            .audit_rows(&t.org_id, Some("agent:grok"), None, 100)
            .await
            .unwrap();
    assert!(rows.iter().any(|r| r.action == "put") && rows.iter().any(|r| r.action == "read"));
}

#[tokio::test]
async fn path_rules_and_limits() {
    let t = setup(1000).await;
    for bad in [
        "/fs/.pas/agents.md",
        "/fs/people/.hidden.md",
        "/fs/People/Mom.md",
        "/fs/notes",
        "/fs/a/b/c/d/e/f/g/h/i.md",
    ] {
        let r = t.api("PUT", bad, &[], "x").await;
        assert_eq!(r.status, 422, "{bad}: {}", r.body);
    }
    assert_eq!(t.api("GET", "/fs/.pas/", &[], "").await.status, 422);
    let big = "x".repeat(1024 * 1024 + 1);
    assert_eq!(
        t.api("PUT", "/fs/projects/big.md", &[], big).await.status,
        413
    );
    let big_bin = vec![0u8; 10 * 1024 * 1024 + 1];
    assert_eq!(
        t.api("PUT", "/fs/sources/big.bin", &[], big_bin)
            .await
            .status,
        413
    );
    // Any type with an extension is fine inside the canonical folders.
    assert_eq!(
        t.api("PUT", "/fs/projects/notes.json", &[], "{}")
            .await
            .status,
        201
    );
    assert_eq!(
        t.api("GET", "/changes?since=deadbeef", &[], "")
            .await
            .status,
        409
    );
    assert_eq!(
        t.api("GET", "/changes?since=not-hex", &[], "").await.status,
        409
    );
}

#[tokio::test]
async fn idempotency_and_rate_limit() {
    let t = setup(3).await;
    let before = t.mem.commit_count(1);
    let r1 = t
        .api(
            "PUT",
            "/fs/projects/a.md",
            &[("idempotency-key", "k1")],
            "one\n",
        )
        .await;
    let r2 = t
        .api(
            "PUT",
            "/fs/projects/a.md",
            &[("idempotency-key", "k1")],
            "one\n",
        )
        .await;
    assert_eq!(r1.status, 201);
    assert_eq!(r2.status, 201, "replay returns the original status");
    assert_eq!(r1.json()["cursor"], r2.json()["cursor"]);
    assert_eq!(t.mem.commit_count(1), before + 1);
    assert_eq!(
        t.api(
            "PUT",
            "/fs/projects/b.md",
            &[("idempotency-key", "k1")],
            "x\n"
        )
        .await
        .status,
        422
    );

    assert_eq!(
        t.api("PUT", "/fs/projects/b.md", &[], "two\n").await.status,
        201
    );
    assert_eq!(
        t.api("PUT", "/fs/projects/c.md", &[], "three\n")
            .await
            .status,
        201
    );
    let r = t.api("PUT", "/fs/projects/d.md", &[], "four\n").await;
    assert_eq!(r.status, 429);
    assert!(!r.header("retry-after").is_empty());
}

#[tokio::test]
async fn auth_failures_and_revocation() {
    let t = setup(1000).await;
    assert_eq!(t.req("GET", "/fs/", &[], "").await.status, 401);
    let r = t.req("GET", "/fs/", &[("accept", "text/html")], "").await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/login");
    assert_eq!(
        t.req(
            "GET",
            "/fs/",
            &[("authorization", "Bearer pas_nope_nope")],
            ""
        )
        .await
        .status,
        401
    );
    assert_eq!(
        t.req(
            "GET",
            "/fs/",
            &[("authorization", "Bearer github_pat_x")],
            ""
        )
        .await
        .status,
        401
    );

    let agent =
        t.st.store
            .agent_by_name(&t.org_id, "grok")
            .await
            .unwrap()
            .unwrap();
    t.st.store.revoke_agent(&agent.id).await.unwrap();
    assert_eq!(t.api("GET", "/fs/", &[], "").await.status, 403);
}

#[tokio::test]
async fn browser_login_csrf_and_edit_form() {
    let t = setup(1000).await;
    let form = [("content-type", "application/x-www-form-urlencoded")];

    let r = t
        .req(
            "POST",
            "/login",
            &form,
            "username=grok%40dev&password=wrong",
        )
        .await;
    assert_eq!(r.status, 401);
    assert!(r.body.contains("Wrong username"));

    let r = t
        .req(
            "POST",
            "/login",
            &form,
            "username=grok%40dev&password=correct+horse+battery+staple",
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let set = r.header("set-cookie");
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict"),
        "{set}"
    );
    let cookie = r.cookie();

    let r = t
        .req(
            "GET",
            "/fs/",
            &[("cookie", &cookie), ("accept", "text/html")],
            "",
        )
        .await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("Index of /"));
    // A browser can ask for raw JSON.
    let r = t
        .req(
            "GET",
            "/fs/README.md?format=json",
            &[("cookie", &cookie), ("accept", "text/html")],
            "",
        )
        .await;
    assert!(r.json()["content"].as_str().unwrap().contains("README"));

    let r = t
        .req("GET", "/edit/people/new.md", &[("cookie", &cookie)], "")
        .await;
    assert_eq!(r.status, 200);
    let csrf = csrf_from(&r.body);

    let mut h = vec![("cookie", cookie.as_str())];
    h.extend_from_slice(&form);
    // no CSRF → refused
    let r = t
        .req("POST", "/fs/people/new.md", &h, "_method=PUT&content=hi")
        .await;
    assert_eq!(r.status, 403);
    // with CSRF → saved, redirect to the file
    let r = t
        .req(
            "POST",
            "/fs/people/new.md",
            &h,
            format!("_method=PUT&content=hello%0A&if_match=&csrf={csrf}"),
        )
        .await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(r.header("location"), "/fs/people/new.md");
    // a stale edit form gets the current text back to redo
    let r = t
        .req(
            "POST",
            "/fs/people/new.md",
            &h,
            format!("_method=PUT&content=other&if_match=stale&csrf={csrf}"),
        )
        .await;
    assert_eq!(r.status, 412);
    assert!(r.body.contains("Someone changed this file") && r.body.contains("hello"));
    // cookie + PUT without X-CSRF → refused
    let r = t
        .req("PUT", "/fs/people/new.md", &[("cookie", &cookie)], "x")
        .await;
    assert_eq!(r.status, 403);

    // throttling after repeated failures
    for _ in 0..5 {
        t.req("POST", "/login", &form, "username=grok%40dev&password=bad")
            .await;
    }
    let r = t
        .req(
            "POST",
            "/login",
            &form,
            "username=grok%40dev&password=correct+horse+battery+staple",
        )
        .await;
    assert!(r.body.contains("Too many failed sign-ins"));
}

#[tokio::test]
async fn admin_pages_and_agent_creation() {
    let t = setup(1000).await;
    let admin = t.admin_cookie().await;
    let home = t.req("GET", "/", &[("cookie", &admin)], "").await;
    assert!(home.body.contains("Memory of Dev Owner"), "{}", home.body);
    // Navbar only exposes core agent-native admin links.
    assert!(home.body.contains("href=\"/agents\"") && home.body.contains("href=\"/reviews\""));
    assert!(home.body.contains("href=\"/audit\"") && home.body.contains("href=\"/fs/\""));
    for removed in [
        "/device",
        "/device/approve",
        "/import",
        "/bundle",
        "/paste",
        "/undo",
    ] {
        assert!(!home.body.contains(&format!("href=\"{removed}\"")));
        assert_eq!(
            t.req("GET", removed, &[("cookie", &admin)], "")
                .await
                .status,
            404,
            "{removed} should be removed"
        );
    }

    let page = t.req("GET", "/agents", &[("cookie", &admin)], "").await;
    assert!(!page.body.contains("TOTP"));
    let csrf = csrf_from(&page.body);
    let r = t
        .req(
            "POST",
            "/agents",
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}&name=muse"),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("muse@dev") && !r.body.contains("otpauth://totp/"));

    // agents can't use admin pages
    let auth = format!("Bearer {}", t.key);
    assert_eq!(
        t.req("GET", "/agents", &[("authorization", &auth)], "")
            .await
            .status,
        403
    );

    let r = t.req("GET", "/audit", &[("cookie", &admin)], "").await;
    assert!(r.body.contains("agent_create"));
}

/// 8 agents × 25 read-modify-write appends to 5 shared files, using If-Match and retrying
/// on 412 until accepted. Nothing may be lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_writers_lose_nothing() {
    let t = Arc::new(setup(100_000).await);
    for f in 0..5 {
        assert_eq!(
            t.api(
                "PUT",
                &format!("/fs/projects/f{f}.md"),
                &[],
                format!("# f{f}\n")
            )
            .await
            .status,
            201
        );
    }
    let before = t.mem.commit_count(1);
    let mut tasks = Vec::new();
    for a in 0..8 {
        let t = t.clone();
        tasks.push(tokio::spawn(async move {
            let mut retries = 0;
            for i in 0..25 {
                let path = format!("/fs/projects/f{}.md", (a + i) % 5);
                loop {
                    let r = t.api("GET", &path, &[], "").await;
                    assert_eq!(r.status, 200);
                    let etag = r.header("etag");
                    let new = format!("{}- agent {a} line {i}\n", r.body);
                    let w = t.api("PUT", &path, &[("if-match", &etag)], new).await;
                    match w.status.as_u16() {
                        200 => break,
                        412 => retries += 1,
                        s => panic!("unexpected {s}: {}", w.body),
                    }
                }
            }
            retries
        }));
    }
    let mut total_retries = 0;
    for task in tasks {
        total_retries += task.await.unwrap();
    }
    let mut lines = 0;
    for f in 0..5 {
        let body = t
            .api("GET", &format!("/fs/projects/f{f}.md"), &[], "")
            .await
            .body;
        for a in 0..8 {
            for i in 0..25 {
                if (a + i) % 5 == f {
                    assert!(
                        body.contains(&format!("- agent {a} line {i}\n")),
                        "lost agent {a} line {i} in f{f}"
                    );
                }
            }
        }
        lines += body.lines().filter(|l| l.starts_with("- agent ")).count();
    }
    let commits = t.mem.commit_count(1) - before;
    println!("lines={lines} commits={commits} retries(412)={total_retries}");
    assert_eq!(lines, 200);
    assert_eq!(commits, 200);
}

#[tokio::test]
async fn database_backup() {
    let t = setup(10).await;
    let dir = std::env::temp_dir().join(format!("pas-backup-{}", pas::crypto::random_token(6)));
    let path = t.st.store.backup(dir.to_str().unwrap(), 14).await.unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() > 0);
}

/// Bytes that are not text: a PDF header, NUL bytes, and invalid UTF-8.
fn fake_pdf() -> Vec<u8> {
    let mut b = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    b.extend([0u8, 159, 146, 150, 0, 255, 254]);
    b.extend(b"<script>alert(1)</script>");
    b
}

#[tokio::test]
async fn binaries_are_stored_untouched_and_only_downloaded() {
    let t = setup(1000).await;
    let c0 = t.api("GET", "/fs/", &[], "").await.header("x-cursor");
    let pdf = fake_pdf();
    let r = t
        .api("PUT", "/fs/sources/drive/doc.pdf", &[], pdf.clone())
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.json()["binary"], true);
    assert_eq!(r.json()["sha"], pas::repo::git_blob_sha(&pdf).as_str());

    // Raw bytes back, as a download, never sniffed or rendered.
    for accept in ["*/*", "text/html"] {
        let r = t
            .api(
                "GET",
                "/fs/sources/drive/doc.pdf?raw=1",
                &[("accept", accept)],
                "",
            )
            .await;
        assert_eq!(r.status, 200);
        assert_eq!(r.bytes, pdf, "bytes must round-trip exactly");
        assert_eq!(r.header("content-type"), "application/octet-stream");
        assert_eq!(
            r.header("content-disposition"),
            "attachment; filename=\"doc.pdf\""
        );
        assert_eq!(r.header("x-content-type-options"), "nosniff");
    }
    let r = t.api("GET", "/fs/sources/drive/doc.pdf", &[], "").await;
    assert_eq!(r.bytes, pdf);
    assert!(r.header("content-disposition").starts_with("attachment"));
    // In a browser: a page that links to the file, never the file inline.
    let r = t
        .api(
            "GET",
            "/fs/sources/drive/doc.pdf",
            &[("accept", "text/html")],
            "",
        )
        .await;
    assert!(
        r.body.contains("Download the original") && !r.body.contains("alert(1)"),
        "{}",
        r.body
    );
    assert!(
        r.header("content-security-policy")
            .contains("default-src 'none'")
    );
    let j = t
        .api("GET", "/fs/sources/drive/doc.pdf?format=json", &[], "")
        .await
        .json();
    assert_eq!(j["binary"], true);
    assert_eq!(j["text_copy"], "/fs/sources/drive/doc.pdf.md");
    // Binaries can't be edited in the browser form.
    assert_eq!(
        t.api("GET", "/edit/sources/drive/doc.pdf", &[], "")
            .await
            .status,
        403
    );

    // /changes marks binaries.
    let r = t.api("GET", &format!("/changes?since={c0}"), &[], "").await;
    assert!(
        r.body.contains("A sources/drive/doc.pdf (binary)"),
        "{}",
        r.body
    );
    let r = t
        .api("GET", &format!("/changes?since={c0}&format=diff"), &[], "")
        .await;
    assert!(
        r.body.contains("A sources/drive/doc.pdf (binary)") && !r.body.contains("PDF-1.7"),
        "{}",
        r.body
    );
    let j = t
        .api("GET", &format!("/changes?since={c0}&format=json"), &[], "")
        .await
        .json();
    assert_eq!(j["changes"][0]["binary"], true);

    // Text files are always plain text, even .html.
    t.api(
        "PUT",
        "/fs/projects/page.html",
        &[],
        "<script>alert(1)</script>",
    )
    .await;
    let r = t.api("GET", "/fs/projects/page.html", &[], "").await;
    assert_eq!(r.header("content-type"), "text/plain; charset=utf-8");
    assert_eq!(r.header("x-content-type-options"), "nosniff");
}

#[tokio::test]
async fn known_keys_are_masked_not_refused() {
    let t = setup(1000).await;
    let token = "ghp_1a2B3c4D5e6F7g8H9i0JkLmNoPqRsTuVwXyZ";
    let r = t
        .api(
            "PUT",
            "/fs/accounts/github.md",
            &[],
            format!("# GitHub\ntoken {token}\n"),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(
        r.json()["masked"],
        serde_json::json!([{ "kind": "github-pat", "line": 2 }])
    );
    assert!(
        !r.body.contains(token),
        "the response must not echo the key"
    );
    let stored = t.api("GET", "/fs/accounts/github.md", &[], "").await;
    assert!(
        stored.body.ends_with("# GitHub\ntoken ghp_***\n"),
        "{}",
        stored.body
    );
    // The ETag/sha returned is the stored (masked) file's.
    assert_eq!(
        r.json()["sha"].as_str().unwrap(),
        stored.header("etag").trim_matches('"')
    );

    let retry = t
        .api(
            "PUT",
            "/fs/accounts/github.md",
            &[],
            format!("# GitHub\ntoken {token}\n"),
        )
        .await;
    assert_eq!(retry.json()["unchanged"], true);
    assert_eq!(retry.json()["masked"], r.json()["masked"]);
    let pdf = format!("%PDF-1.7\n{token}\n%%EOF");
    let pdf_write = t
        .api("PUT", "/fs/sources/sample.pdf", &[], pdf.clone())
        .await;
    assert_eq!(pdf_write.json()["binary"], true);
    assert_eq!(
        t.api("GET", "/fs/sources/sample.pdf?raw=1", &[], "")
            .await
            .bytes,
        pdf.as_bytes()
    );

    // Passwords and card numbers aren't touched any more.
    for text in [
        "Chase\npassword: hunter2hunter2\n",
        "Visa 4111 1111 1111 1111\n",
    ] {
        let r = t.api("PUT", "/fs/accounts/plain.md", &[], text).await;
        assert!(r.status.is_success(), "{}", r.body);
        assert_eq!(r.json()["masked"], serde_json::json!([]));
        assert!(
            t.api("GET", "/fs/accounts/plain.md", &[], "")
                .await
                .body
                .ends_with(text)
        );
    }

    // Binaries are never inspected or changed, even if they contain a key.
    let mut bin = vec![0u8, 255, 1];
    bin.extend(token.as_bytes());
    let r = t.api("PUT", "/fs/sources/blob.bin", &[], bin.clone()).await;
    assert_eq!(r.json()["masked"], serde_json::json!([]));
    assert_eq!(
        t.api("GET", "/fs/sources/blob.bin?raw=1", &[], "")
            .await
            .bytes,
        bin
    );
}

#[tokio::test]
async fn batch_writes_are_one_atomic_commit() {
    use base64::Engine;
    let t = setup(1000).await;
    let before = t.mem.commit_count(1);
    let pdf = fake_pdf();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&pdf);
    let body = serde_json::json!({
        "message": "import career",
        "writes": [
            { "path": "sources/drive/career/resume.tex", "content": "\\documentclass{article}\n" },
            { "path": "sources/drive/career/transcript.pdf", "content_base64": b64 },
            { "path": "sources/drive/career/transcript.pdf.md", "content": "---\nid: x\nstatus: current\n---\nGPA 3.9\n" },
            { "path": "sources/drive/MANIFEST.md", "content": "| PAS path | original |\n" },
        ],
    });
    let r = t
        .api(
            "POST",
            "/batch",
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "b1"),
            ],
            body.to_string(),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        t.mem.commit_count(1),
        before + 1,
        "one commit for the whole batch"
    );
    assert_eq!(r.json()["written"].as_array().unwrap().len(), 4);
    let r2 = t
        .api(
            "POST",
            "/batch",
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "b1"),
            ],
            body.to_string(),
        )
        .await;
    assert_eq!(r2.json()["cursor"], r.json()["cursor"], "idempotent replay");
    assert_eq!(t.mem.commit_count(1), before + 1);
    assert_eq!(
        t.api(
            "GET",
            "/fs/sources/drive/career/transcript.pdf?raw=1",
            &[],
            ""
        )
        .await
        .bytes,
        pdf
    );

    // A stale if_match anywhere → 412 with the conflicts, and nothing is written.
    let body = serde_json::json!({ "writes": [
        { "path": "sources/drive/career/new.md", "content": "new\n" },
        { "path": "sources/drive/career/resume.tex", "content": "changed\n", "if_match": "stale" },
    ]});
    let r = t.api("POST", "/batch", &[], body.to_string()).await;
    assert_eq!(r.status, 412, "{}", r.body);
    assert_eq!(
        r.json()["error"]["conflicts"][0]["path"],
        "sources/drive/career/resume.tex"
    );
    assert_eq!(
        t.api("GET", "/fs/sources/drive/career/new.md", &[], "")
            .await
            .status,
        404
    );

    // Keys in a batch are masked per file and reported; duplicates are refused.
    let stripe = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";
    let body = serde_json::json!({ "writes": [{ "path": "projects/a.md", "content": format!("x\nkey {stripe}\n") }] });
    let r = t.api("POST", "/batch", &[], body.to_string()).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.json()["written"][0]["masked"],
        serde_json::json!([{ "kind": "stripe-access-token", "line": 2 }])
    );
    assert!(
        t.api("GET", "/fs/projects/a.md", &[], "")
            .await
            .body
            .ends_with("x\nkey sk_live_***\n")
    );
    let retry = t.api("POST", "/batch", &[], body.to_string()).await;
    assert_eq!(retry.json()["unchanged"], true);
    assert_eq!(retry.json()["written"], r.json()["written"]);
    let body = serde_json::json!({ "writes": [{ "path": "projects/a.md", "content": "1" }, { "path": "projects/a.md", "content": "2" }] });
    assert_eq!(
        t.api("POST", "/batch", &[], body.to_string()).await.status,
        422
    );
    // Single-agent org: batch delete auto-commits directly.
    let body = serde_json::json!({ "deletes": [{ "path": "sources/drive/MANIFEST.md" }] });
    let r = t.api("POST", "/batch", &[], body.to_string()).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        t.api("GET", "/fs/sources/drive/MANIFEST.md", &[], "")
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn prompts_credentials_page_and_readme_upgrade() {
    let t = setup(1000).await;
    // Prompts are public plain text with no secrets.
    let r = t
        .req("GET", "/prompts/onboard?org=dev&agent=muse", &[], "")
        .await;
    assert_eq!(r.status, 200);
    assert!(
        r.body.contains("muse@dev") && r.body.contains("http://localhost:8080/fs/README.md"),
        "{}",
        r.body
    );
    let r = t
        .req(
            "GET",
            "/prompts/import?source=my%20Google%20Drive%20folder&origin=google-drive",
            &[],
            "",
        )
        .await;
    assert!(
        r.body.contains("Import my Google Drive folder")
            && r.body.contains("sources/google-drive/MANIFEST.md")
    );

    // The credentials page shows the onboarding prompt.
    let admin = t.admin_cookie().await;
    let csrf = csrf_from(
        &t.req("GET", "/agents", &[("cookie", &admin)], "")
            .await
            .body,
    );
    let form = [
        ("cookie", admin.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let r = t
        .req(
            "POST",
            "/agents",
            &form,
            format!("csrf={csrf}&provider=muse&name=marley"),
        )
        .await;
    assert!(
        r.body
            .contains("/prompts/onboard?org=dev&amp;agent=marley&amp;signin=vault"),
        "{}",
        r.body
    );

    // Authorize exactly the inline bytes the browser receives, not arbitrary scripts.
    let js = r
        .body
        .split_once("<script>")
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(js));
    let csp = r.header("content-security-policy");
    assert!(
        csp.split("; ")
            .any(|d| d == format!("script-src 'sha256-{hash}'"))
    );
    assert_eq!(r.header("cache-control"), "no-store");
    for target in ["username", "password", "handoff", "full-prompt"] {
        assert!(r.body.contains(&format!("data-copy=\"{target}\"")));
    }
    assert!(!r.body.contains("Login URL"));
    assert!(r.body.contains("id=\"password\" type=\"password\""));
    assert!(r.body.contains("Copy and open Muse"));
    assert!(!r.body.contains("wa.me"));
    assert_eq!(
        t.st.store
            .agent_by_name(&t.org_id, "marley")
            .await
            .unwrap()
            .unwrap()
            .provider,
        "muse"
    );
    let agent =
        t.st.store
            .agent_by_name(&t.org_id, "marley")
            .await
            .unwrap()
            .unwrap();
    let manage = format!("/agents/{}/manage", agent.id);
    let list = t.req("GET", "/agents", &[("cookie", &admin)], "").await;
    assert!(list.body.contains(&manage));
    let page = t.req("GET", &manage, &[("cookie", &admin)], "").await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Manage marley") && page.body.contains("Copy and open Muse"));
    for op in ["key", "reset", "revoke"] {
        let action = format!("action=\"/agents/{}/{op}\"", agent.id);
        assert!(page.body.contains(&action) && !list.body.contains(&action));
    }
    assert!(!page.body.contains("id=\"password\""));
    let r = t
        .req(
            "POST",
            "/agents",
            &form,
            format!("csrf={csrf}&provider=other&name=muse"),
        )
        .await;
    assert!(!r.body.contains("Copy and open Muse"));

    // Instinct: each user's Instinct has its own number; once saved, the page texts it.
    let r = t
        .req(
            "POST",
            "/agents",
            &form,
            format!("csrf={csrf}&provider=instinct&name=scout"),
        )
        .await;
    assert!(
        r.body.contains("Each Instinct has its own number") && !r.body.contains("sms:"),
        "{}",
        r.body
    );
    let scout =
        t.st.store
            .agent_by_name(&t.org_id, "scout")
            .await
            .unwrap()
            .unwrap();
    let r = t
        .req(
            "POST",
            &format!("/agents/{}/contact", scout.id),
            &form,
            format!("csrf={csrf}&contact=bad%3Cnumber"),
        )
        .await;
    assert_eq!(r.status, 422);
    let r = t
        .req(
            "POST",
            &format!("/agents/{}/contact", scout.id),
            &form,
            format!("csrf={csrf}&contact=%2B1%20(415)%20555-0100"),
        )
        .await;
    assert_eq!(r.status, 303);
    let page = t
        .req(
            "GET",
            &format!("/agents/{}/manage", scout.id),
            &[("cookie", &admin)],
            "",
        )
        .await;
    assert!(
        page.body
            .contains("href=\"sms:+14155550100&amp;body=Follow%20the%20instructions"),
        "{}",
        page.body
    );
    assert!(page.body.contains("Text Instinct"));
    // Hark and dots are types too; Muse with a saved number opens its WhatsApp chat directly.
    for kind in ["hark", "dots"] {
        let r = t
            .req(
                "POST",
                "/agents",
                &form,
                format!("csrf={csrf}&provider={kind}&name={kind}-test"),
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
    let marley =
        t.st.store
            .agent_by_name(&t.org_id, "marley")
            .await
            .unwrap()
            .unwrap();
    t.req(
        "POST",
        &format!("/agents/{}/contact", marley.id),
        &form,
        format!("csrf={csrf}&contact=%2B1%20555%20010%200199"),
    )
    .await;
    let page = t
        .req(
            "GET",
            &format!("/agents/{}/manage", marley.id),
            &[("cookie", &admin)],
            "",
        )
        .await;
    assert!(
        page.body
            .contains("href=\"https://wa.me/15550100199?text=Follow"),
        "{}",
        page.body
    );
    let r = t
        .req(
            "POST",
            "/agents",
            &form,
            format!("csrf={csrf}&provider=bogus&name=nope"),
        )
        .await;
    assert_eq!(r.status, 422);

    // Agents page shows each agent's first and last successful sync.
    let list = t.req("GET", "/agents", &[("cookie", &admin)], "").await;
    assert!(
        list.body.contains("Last sync") && list.body.contains("never"),
        "{}",
        list.body
    );
    t.st.store
        .audit(&t.org_id, "agent:marley", "changes", None, 200, Some("abc"))
        .await;
    t.st.store
        .audit(&t.org_id, "agent:marley", "changes", None, 500, None)
        .await;
    let syncs = t.st.store.sync_times(&t.org_id).await.unwrap();
    let (first, last) = syncs["marley"];
    assert!(first <= last);
    let list = t.req("GET", "/agents", &[("cookie", &admin)], "").await;
    assert!(list.body.contains("just now"), "{}", list.body);
    assert_eq!(pas::views::ago(59), "just now");
    assert_eq!(pas::views::ago(3 * 3600 + 5), "3 h ago");

    // Onboarding prompt asks the agent to prompt for vault login if missing, sync both ways,
    // and avoids chaining external /prompts/import fetches.
    let onboard = t
        .req("GET", "/prompts/onboard?org=dev&agent=marley", &[], "")
        .await;
    assert_eq!(onboard.status, 200);
    assert!(
        onboard
            .body
            .contains("prompt me to save it through your vault first")
            && onboard.body.contains("Share relevant notes and context")
            && !onboard.body.contains("/prompts/import"),
        "{}",
        onboard.body
    );

    // README upgrade: one pas commit, then a no-op.
    let before = t.mem.commit_count(1);
    let r = t
        .req("POST", "/setup/readme", &form, format!("csrf={csrf}"))
        .await;
    assert!(
        r.body.contains("README updated") || r.body.contains("README is current"),
        "{}",
        r.body
    );
    let readme = t.api("GET", "/fs/README.md", &[], "").await.body;
    assert!(readme.contains("INDEX.md") && readme.contains("sources/<origin>"));
    let r = t
        .req("POST", "/setup/readme", &form, format!("csrf={csrf}"))
        .await;
    assert!(r.body.contains("README is current"), "{}", r.body);
    assert!(t.mem.commit_count(1) <= before + 1);
}

#[tokio::test]
async fn owner_only_root_instruction_files() {
    let t = setup(1000).await;
    // Seed a note for move tests.
    assert_eq!(
        t.api("PUT", "/fs/projects/a.md", &[], "hello\n")
            .await
            .status,
        201
    );

    // Agent cannot overwrite, create, delete, or move to/from root README.md or AGENTS.md.
    for (method, uri, body) in [
        ("PUT", "/fs/README.md", "hijack\n"),
        ("PUT", "/fs/AGENTS.md", "hijack\n"),
        ("PUT", "/fs/readme.md", "hijack\n"),
        ("PUT", "/fs/agents.md", "hijack\n"),
        ("DELETE", "/fs/README.md", ""),
        ("DELETE", "/fs/AGENTS.md", ""),
        ("POST", "/fs/README.md?mv=projects/stolen.md", ""),
        ("POST", "/fs/AGENTS.md?mv=projects/stolen.md", ""),
        ("POST", "/fs/projects/a.md?mv=README.md", ""),
        ("POST", "/fs/projects/a.md?mv=AGENTS.md", ""),
    ] {
        let r = t.api(method, uri, &[], body).await;
        assert_eq!(r.status, 403, "{method} {uri}: {}", r.body);
    }

    // Browser agent cannot open /edit/README.md or /edit/AGENTS.md.
    let login = t
        .req(
            "POST",
            "/login",
            &[("content-type", "application/x-www-form-urlencoded")],
            "username=grok%40dev&password=correct+horse+battery+staple",
        )
        .await;
    assert_eq!(login.status, 200);
    let agent_cookie = login.cookie();
    assert_eq!(
        t.req("GET", "/edit/README.md", &[("cookie", &agent_cookie)], "")
            .await
            .status,
        403
    );
    assert_eq!(
        t.req("GET", "/edit/AGENTS.md", &[("cookie", &agent_cookie)], "")
            .await
            .status,
        403
    );

    // Mixed batch containing a normal file + root README.md/AGENTS.md fails atomically with 403
    // and leaves no partial write and no pending review.
    let batch = serde_json::json!({
        "writes": [
            { "path": "projects/should-not-land.md", "content": "nope\n" },
            { "path": "AGENTS.md", "content": "new rules\n" }
        ]
    });
    assert_eq!(
        t.api("POST", "/batch", &[], batch.to_string()).await.status,
        403
    );
    let batch_del = serde_json::json!({
        "writes": [{ "path": "projects/should-not-land.md", "content": "nope\n" }],
        "deletes": [{ "path": "README.md" }]
    });
    assert_eq!(
        t.api("POST", "/batch", &[], batch_del.to_string())
            .await
            .status,
        403
    );
    assert_eq!(
        t.api("GET", "/fs/projects/should-not-land.md", &[], "")
            .await
            .status,
        404
    );
    assert_eq!(t.st.store.pending_review_count(&t.org_id).await.unwrap(), 0);

    // Nested area README.md files remain writable directly by agents.
    let r = t
        .api("PUT", "/fs/people/README.md", &[], "# People\n- Mom\n")
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = t
        .api(
            "PUT",
            "/fs/sources/google-drive/README.md",
            &[],
            "# Drive hub\n",
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);

    // Owner can edit root README.md and AGENTS.md directly.
    let admin = t.admin_cookie().await;
    let edit_page = t
        .req("GET", "/edit/AGENTS.md", &[("cookie", &admin)], "")
        .await;
    assert_eq!(edit_page.status, 200);
    let csrf = csrf_from(&edit_page.body);
    let save = t
        .req(
            "POST",
            "/fs/AGENTS.md",
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("_method=PUT&content=%23+Owner+rules%0A&if_match=&csrf={csrf}"),
        )
        .await;
    assert_eq!(save.status, 303, "{}", save.body);
    assert_eq!(
        t.api("GET", "/fs/AGENTS.md", &[], "").await.body,
        "# Owner rules\n"
    );
}

#[tokio::test]
async fn selective_owner_review_queue_and_lifecycle() {
    let t = setup(1000).await;
    let admin = t.admin_cookie().await;
    let c0 = t.api("GET", "/fs/", &[], "").await.header("x-cursor");

    // Second agent to verify review status isolation.
    let muse =
        t.st.store
            .create_agent(&t.org_id, "muse", "muse", None)
            .await
            .unwrap();
    let muse_key = t.st.store.create_api_key(&muse.id, 86400).await.unwrap();
    let muse_auth = format!("Bearer {muse_key}");

    // 1. Brand-new file under preferences/ triggers review (protected path beats "new file").
    let r = t
        .api(
            "PUT",
            "/fs/preferences/coffee.md",
            &[("idempotency-key", "pref-1")],
            "Oat cortado\n",
        )
        .await;
    assert_eq!(r.status, 202, "{}", r.body);
    let j = r.json();
    assert_eq!(j["status"], "pending_review");
    let rev_pref = j["review_id"].as_str().unwrap().to_owned();
    let status_url = j["status_url"].as_str().unwrap().to_owned();

    // Idempotent replay returns the exact same review_id without creating a duplicate.
    let r_dup = t
        .api(
            "PUT",
            "/fs/preferences/coffee.md",
            &[("idempotency-key", "pref-1")],
            "Oat cortado\n",
        )
        .await;
    assert_eq!(r_dup.status, 202);
    assert_eq!(r_dup.json()["review_id"], rev_pref);
    assert_eq!(t.st.store.pending_review_count(&t.org_id).await.unwrap(), 1);
    // Same key with different payload is rejected.
    assert_eq!(
        t.api(
            "PUT",
            "/fs/preferences/coffee.md",
            &[("idempotency-key", "pref-1")],
            "Espresso\n",
        )
        .await
        .status,
        422
    );

    // Pending content is NOT published on /fs/ or /changes.
    assert_eq!(
        t.api("GET", "/fs/preferences/coffee.md", &[], "")
            .await
            .status,
        404
    );
    let ch = t.api("GET", &format!("/changes?since={c0}"), &[], "").await;
    assert!(!ch.body.contains("preferences/coffee.md"), "{}", ch.body);

    // Originating agent can check status; other agent gets 404; agents get 403 on owner review UI.
    let st_resp = t.api("GET", &status_url, &[], "").await;
    assert_eq!(st_resp.status, 200);
    assert_eq!(st_resp.json()["status"], "pending");
    assert!(!st_resp.body.contains("Oat cortado"));
    assert_eq!(
        t.req("GET", &status_url, &[("authorization", &muse_auth)], "")
            .await
            .status,
        404
    );
    assert_eq!(t.api("GET", "/reviews", &[], "").await.status, 403);
    assert_eq!(
        t.api("POST", &format!("/reviews/{rev_pref}/approve"), &[], "")
            .await
            .status,
        403
    );

    // Owner detail page shows diff + CSRF; missing CSRF is refused; approving lands on main.
    let detail = t
        .req(
            "GET",
            &format!("/reviews/{rev_pref}"),
            &[("cookie", &admin)],
            "",
        )
        .await;
    assert_eq!(detail.status, 200);
    assert!(detail.body.contains("Oat cortado"), "{}", detail.body);
    let csrf = csrf_from(&detail.body);
    assert_eq!(
        t.req(
            "POST",
            &format!("/reviews/{rev_pref}/approve"),
            &[("cookie", &admin)],
            "",
        )
        .await
        .status,
        403
    );
    let approved = t
        .req(
            "POST",
            &format!("/reviews/{rev_pref}/approve"),
            &[
                ("cookie", &admin),
                ("accept", "application/json"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}"),
        )
        .await;
    assert_eq!(approved.status, 200, "{}", approved.body);
    let commit_sha = approved.json()["cursor"].as_str().unwrap().to_owned();
    // Second approve fails with 409.
    assert_eq!(
        t.req(
            "POST",
            &format!("/reviews/{rev_pref}/approve"),
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}"),
        )
        .await
        .status,
        409
    );
    // File is now live on main and visible in /changes and /reviews/{id}/status.
    assert!(
        t.api("GET", "/fs/preferences/coffee.md", &[], "")
            .await
            .body
            .ends_with("Oat cortado\n")
    );
    let st_after = t.api("GET", &status_url, &[], "").await;
    assert_eq!(st_after.json()["status"], "approved");
    assert_eq!(st_after.json()["cursor"], commit_sha);

    // 2. profile.md write with a provider key masks the key BEFORE staging, and browser form gets 202.
    let stripe = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";
    let r = t
        .api("PUT", "/fs/profile.md", &[], format!("Bio\nkey {stripe}\n"))
        .await;
    assert_eq!(r.status, 202, "{}", r.body);
    assert_eq!(
        r.json()["masked"],
        serde_json::json!([{ "kind": "stripe-access-token", "line": 2 }])
    );
    let rev_prof = r.json()["review_id"].as_str().unwrap().to_owned();
    let prof_detail = t
        .req(
            "GET",
            &format!("/reviews/{rev_prof}"),
            &[("cookie", &admin)],
            "",
        )
        .await;
    assert!(prof_detail.body.contains("sk_live_***"));
    assert!(!prof_detail.body.contains(stripe));

    // Reject with note: main stays untouched and agent sees rejected + note.
    let rej = t
        .req(
            "POST",
            &format!("/reviews/{rev_prof}/reject"),
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}&note=keep+original+bio"),
        )
        .await;
    assert_eq!(rej.status, 303);
    let st_rej = t
        .api("GET", &format!("/reviews/{rev_prof}/status"), &[], "")
        .await;
    assert_eq!(st_rej.json()["status"], "rejected");
    assert_eq!(st_rej.json()["note"], "keep original bio");

    // Browser form editing profile.md gets 202 "Waiting for owner review", NOT a redirect to /fs/profile.md.
    let login = t
        .req(
            "POST",
            "/login",
            &[("content-type", "application/x-www-form-urlencoded")],
            "username=grok%40dev&password=correct+horse+battery+staple",
        )
        .await;
    let agent_cookie = login.cookie();
    let edit_prof = t
        .req("GET", "/edit/profile.md", &[("cookie", &agent_cookie)], "")
        .await;
    let agent_csrf = csrf_from(&edit_prof.body);
    let form_save = t
        .req(
            "POST",
            "/fs/profile.md",
            &[
                ("cookie", &agent_cookie),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("_method=PUT&content=Updated+profile%0A&if_match=&csrf={agent_csrf}"),
        )
        .await;
    assert_eq!(form_save.status, 202, "{}", form_save.body);
    assert!(
        form_save.body.contains("Waiting for peer review") && form_save.body.contains("/status"),
        "{}",
        form_save.body
    );

    // 3. Batch threshold: 25 brand-new files land directly; 20 existing edits land directly;
    //    20 existing edits + 5 no-ops land directly; 21 existing edits wait for review.
    let new_25: Vec<_> = (0..25)
        .map(|i| serde_json::json!({ "path": format!("sources/import/f{i:02}.md"), "content": format!("v1 {i}\n") }))
        .collect();
    assert_eq!(
        t.api(
            "POST",
            "/batch",
            &[],
            serde_json::json!({ "writes": new_25 }).to_string()
        )
        .await
        .status,
        200
    );
    let edit_20: Vec<_> = (0..20)
        .map(|i| serde_json::json!({ "path": format!("sources/import/f{i:02}.md"), "content": format!("v2 {i}\n") }))
        .collect();
    assert_eq!(
        t.api(
            "POST",
            "/batch",
            &[],
            serde_json::json!({ "writes": edit_20 }).to_string()
        )
        .await
        .status,
        200
    );
    // 20 actual edits + 5 unchanged no-ops → still only 20 effective changes → lands directly.
    let mut edit_20_plus_noops: Vec<_> = (0..20)
        .map(|i| serde_json::json!({ "path": format!("sources/import/f{i:02}.md"), "content": format!("v3 {i}\n") }))
        .collect();
    for i in 20..25 {
        edit_20_plus_noops.push(
            serde_json::json!({ "path": format!("sources/import/f{i:02}.md"), "content": format!("v1 {i}\n") }),
        );
    }
    assert_eq!(
        t.api(
            "POST",
            "/batch",
            &[],
            serde_json::json!({ "writes": edit_20_plus_noops }).to_string()
        )
        .await
        .status,
        200
    );
    // 21 actual existing edits → held for review!
    let edit_21: Vec<_> = (0..21)
        .map(|i| serde_json::json!({ "path": format!("sources/import/f{i:02}.md"), "content": format!("v4 {i}\n") }))
        .collect();
    let r21 = t
        .api(
            "POST",
            "/batch",
            &[],
            serde_json::json!({ "writes": edit_21 }).to_string(),
        )
        .await;
    assert_eq!(r21.status, 202, "{}", r21.body);
    assert!(r21.body.contains("over 20"), "{}", r21.body);

    // 4. Stale base_sha conflict on approval, expired blob (410), and revoked agent (409).
    let r_stale = t
        .api("PUT", "/fs/preferences/coffee.md", &[], "Cold brew\n")
        .await;
    assert_eq!(r_stale.status, 202);
    let rev_stale = r_stale.json()["review_id"].as_str().unwrap().to_owned();
    // Owner edits preferences/coffee.md directly while review is pending.
    let owner_edit = t
        .req(
            "POST",
            "/fs/preferences/coffee.md",
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("_method=PUT&content=Matcha%0A&if_match=&csrf={csrf}"),
        )
        .await;
    assert_eq!(owner_edit.status, 303);
    assert_eq!(
        t.req(
            "POST",
            &format!("/reviews/{rev_stale}/approve"),
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}"),
        )
        .await
        .status,
        409
    );
    assert_eq!(
        t.api("GET", "/fs/preferences/coffee.md", &[], "")
            .await
            .body,
        "Matcha\n"
    );

    // Expired staged blob → 410 Gone.
    let r_exp = t
        .api("PUT", "/fs/preferences/tea.md", &[], "Sencha\n")
        .await;
    assert_eq!(r_exp.status, 202);
    let rev_exp = r_exp.json()["review_id"].as_str().unwrap().to_owned();
    let exp_sha = r_exp.json()["sha"].as_str().unwrap().to_owned();
    t.mem.drop_staged_blob(1, &exp_sha);
    assert_eq!(
        t.req(
            "POST",
            &format!("/reviews/{rev_exp}/approve"),
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}"),
        )
        .await
        .status,
        410
    );

    // Revoked agent → 409 Conflict on approve.
    let r_rev = t
        .api("PUT", "/fs/preferences/music.md", &[], "Jazz\n")
        .await;
    assert_eq!(r_rev.status, 202);
    let rev_revoked = r_rev.json()["review_id"].as_str().unwrap().to_owned();
    let grok =
        t.st.store
            .agent_by_name(&t.org_id, "grok")
            .await
            .unwrap()
            .unwrap();
    t.st.store.revoke_agent(&grok.id).await.unwrap();
    assert_eq!(
        t.req(
            "POST",
            &format!("/reviews/{rev_revoked}/approve"),
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}"),
        )
        .await
        .status,
        409
    );
}

#[tokio::test]
async fn selective_owner_undo_preserves_other_work() {
    use pas::repo::{Author, Change, RepoBackend};

    let t = setup(1000).await;
    let admin = t.admin_cookie().await;
    let grok =
        t.st.store
            .agent_by_name(&t.org_id, "grok")
            .await
            .unwrap()
            .unwrap();
    let muse =
        t.st.store
            .create_agent(&t.org_id, "muse", "muse", None)
            .await
            .unwrap();
    let muse_key = t.st.store.create_api_key(&muse.id, 86400).await.unwrap();
    let muse_auth = format!("Bearer {muse_key}");

    // Seed baseline files written by muse before the cutoff.
    for (p, body) in [
        ("/fs/projects/shared.md", "original shared\n"),
        ("/fs/projects/to-restore.md", "keep me\n"),
        ("/fs/projects/before-grok.md", "v0\n"),
    ] {
        assert_eq!(
            t.req("PUT", p, &[("authorization", &muse_auth)], body)
                .await
                .status,
            201
        );
    }

    // Also add an older commit by grok BEFORE the cutoff time to prove `since` excludes it.
    let old_r = t
        .api("PUT", "/fs/projects/old-grok.md", &[], "from last month\n")
        .await;
    assert_eq!(old_r.status, 201);
    let old_sha = old_r.json()["cursor"].as_str().unwrap().to_owned();
    let old_ts = pas::now() - 10 * 86400;
    t.st.store
        .set_commit_log_time(&t.org_id, &old_sha, old_ts)
        .await
        .unwrap();
    t.mem.set_commit_timestamp(1, &old_sha, old_ts);

    let cutoff = pas::now() - 60;

    // 1. grok creates g1.md, edits shared.md, creates conflict.md.
    assert_eq!(
        t.api("PUT", "/fs/projects/g1.md", &[], "grok new\n")
            .await
            .status,
        201
    );
    assert_eq!(
        t.api("PUT", "/fs/projects/shared.md", &[], "grok edit\n")
            .await
            .status,
        200
    );
    assert_eq!(
        t.api("PUT", "/fs/projects/conflict.md", &[], "grok v1\n")
            .await
            .status,
        201
    );

    // 2. muse creates unrelated m1.md, edits conflict.md AFTER grok, and edits before-grok.md BEFORE grok.
    assert_eq!(
        t.req(
            "PUT",
            "/fs/projects/m1.md",
            &[("authorization", &muse_auth)],
            "muse unrelated\n"
        )
        .await
        .status,
        201
    );
    assert_eq!(
        t.req(
            "PUT",
            "/fs/projects/conflict.md",
            &[("authorization", &muse_auth)],
            "grok v1\nmuse v2\n"
        )
        .await
        .status,
        200
    );
    assert_eq!(
        t.req(
            "PUT",
            "/fs/projects/before-grok.md",
            &[("authorization", &muse_auth)],
            "v1 by muse\n"
        )
        .await
        .status,
        200
    );

    // 3. grok edits before-grok.md AFTER muse, and deletes to-restore.md (approved by owner).
    assert_eq!(
        t.api("PUT", "/fs/projects/before-grok.md", &[], "v2 by grok\n")
            .await
            .status,
        200
    );
    let del_r = t.api("DELETE", "/fs/projects/to-restore.md", &[], "").await;
    assert_eq!(del_r.status, 202);
    let del_rev = del_r.json()["review_id"].as_str().unwrap().to_owned();
    let csrf = csrf_from(
        &t.req(
            "GET",
            &format!("/reviews/{del_rev}"),
            &[("cookie", &admin)],
            "",
        )
        .await
        .body,
    );
    assert_eq!(
        t.req(
            "POST",
            &format!("/reviews/{del_rev}/approve"),
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}"),
        )
        .await
        .status,
        303
    );

    // 4. Spoofed external commit directly in the git repo with git author "grok" (NOT in SQLite!).
    let repo_ref =
        t.st.store
            .org(&t.org_id)
            .await
            .unwrap()
            .unwrap()
            .repo()
            .unwrap();
    let h_before_spoof = t.mem.head(&repo_ref, true).await.unwrap();
    t.mem
        .commit(
            &repo_ref,
            &h_before_spoof,
            &[Change {
                path: "projects/spoofed.md".into(),
                content: Some(b"external commit\n".to_vec()),
            }],
            &Author {
                name: "grok".into(),
                email: "grok@spoof.example".into(),
            },
            "spoofed commit",
        )
        .await
        .unwrap();

    // Non-owner agent cannot access /agents/{id}/undo.
    assert_eq!(
        t.api("GET", &format!("/agents/{}/undo", grok.id), &[], "")
            .await
            .status,
        403
    );

    // Revoke grok first — owner can still open Manage and undo a revoked agent's writes!
    t.st.store.revoke_agent(&grok.id).await.unwrap();
    let manage_revoked = t
        .req(
            "GET",
            &format!("/agents/{}/manage", grok.id),
            &[("cookie", &admin)],
            "",
        )
        .await;
    assert_eq!(manage_revoked.status, 200, "{}", manage_revoked.body);
    assert!(
        manage_revoked.body.contains("Undo writes")
            && manage_revoked
                .body
                .contains(&format!("/agents/{}/undo", grok.id)),
        "{}",
        manage_revoked.body
    );

    // Preview undo as owner.
    let preview = t
        .req(
            "GET",
            &format!("/agents/{}/undo?since={cutoff}&format=json", grok.id),
            &[("cookie", &admin)],
            "",
        )
        .await;
    assert_eq!(preview.status, 200, "{}", preview.body);
    let pj = preview.json();
    assert_eq!(pj["truncated"], false);
    let expected_head = pj["head"].as_str().unwrap().to_owned();
    let action_map: std::collections::HashMap<String, String> = pj["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["path"].as_str().unwrap().to_owned(),
                a["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        action_map.get("projects/g1.md").map(String::as_str),
        Some("delete")
    );
    assert_eq!(
        action_map.get("projects/shared.md").map(String::as_str),
        Some("restore")
    );
    assert_eq!(
        action_map.get("projects/to-restore.md").map(String::as_str),
        Some("recreate")
    );
    assert_eq!(
        action_map
            .get("projects/before-grok.md")
            .map(String::as_str),
        Some("restore")
    );
    assert!(!action_map.contains_key("projects/conflict.md"));
    assert!(!action_map.contains_key("projects/m1.md"));
    assert!(!action_map.contains_key("projects/spoofed.md"));
    assert!(!action_map.contains_key("projects/old-grok.md"));

    let conflicts: Vec<&str> = pj["conflicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["path"].as_str().unwrap())
        .collect();
    assert_eq!(conflicts, vec!["projects/conflict.md"]);

    // Stale expected_head fails with 409 and changes nothing.
    let stale_apply = t
        .req(
            "POST",
            &format!("/agents/{}/undo", grok.id),
            &[
                ("cookie", &admin),
                ("accept", "application/json"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}&since={cutoff}&expected_head=deadbeef"),
        )
        .await;
    assert_eq!(stale_apply.status, 409, "{}", stale_apply.body);

    // Apply with exact expected_head succeeds as a forward commit!
    let commits_before = t.mem.commit_count(1);
    let applied = t
        .req(
            "POST",
            &format!("/agents/{}/undo", grok.id),
            &[
                ("cookie", &admin),
                ("accept", "application/json"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}&since={cutoff}&expected_head={expected_head}"),
        )
        .await;
    assert_eq!(applied.status, 200, "{}", applied.body);
    assert_eq!(
        t.mem.commit_count(1),
        commits_before + 1,
        "undo is a new forward commit, preserving history"
    );

    // Verify exact repo state after selective undo!
    assert_eq!(
        t.req(
            "GET",
            "/fs/projects/g1.md",
            &[("authorization", &muse_auth)],
            ""
        )
        .await
        .status,
        404
    );
    assert!(
        t.req(
            "GET",
            "/fs/projects/shared.md",
            &[("authorization", &muse_auth)],
            ""
        )
        .await
        .body
        .ends_with("original shared\n")
    );
    assert!(
        t.req(
            "GET",
            "/fs/projects/to-restore.md",
            &[("authorization", &muse_auth)],
            ""
        )
        .await
        .body
        .ends_with("keep me\n")
    );
    assert!(
        t.req(
            "GET",
            "/fs/projects/before-grok.md",
            &[("authorization", &muse_auth)],
            ""
        )
        .await
        .body
        .ends_with("v1 by muse\n"),
        "muse's earlier edit preserved"
    );
    assert!(
        t.req(
            "GET",
            "/fs/projects/conflict.md",
            &[("authorization", &muse_auth)],
            ""
        )
        .await
        .body
        .ends_with("grok v1\nmuse v2\n"),
        "later edit by muse not overwritten"
    );
    assert!(
        t.req(
            "GET",
            "/fs/projects/m1.md",
            &[("authorization", &muse_auth)],
            ""
        )
        .await
        .body
        .ends_with("muse unrelated\n")
    );
    assert_eq!(
        t.req(
            "GET",
            "/fs/projects/spoofed.md",
            &[("authorization", &muse_auth)],
            ""
        )
        .await
        .body,
        "external commit\n",
        "spoofed git author not undone"
    );
    assert!(
        t.req(
            "GET",
            "/fs/projects/old-grok.md",
            &[("authorization", &muse_auth)],
            ""
        )
        .await
        .body
        .ends_with("from last month\n"),
        "commit older than cutoff not undone"
    );
}

#[tokio::test]
async fn selective_undo_refuses_truncated_history() {
    use pas::repo::{Author, Change, RepoBackend};

    let t = setup(1000).await;
    let admin = t.admin_cookie().await;
    let grok =
        t.st.store
            .agent_by_name(&t.org_id, "grok")
            .await
            .unwrap()
            .unwrap();

    // One commit by grok, followed by 205 other commits so grok's commit falls past MAX_HISTORY (200).
    let r = t.api("PUT", "/fs/projects/deep.md", &[], "early\n").await;
    assert_eq!(r.status, 201);
    let repo_ref =
        t.st.store
            .org(&t.org_id)
            .await
            .unwrap()
            .unwrap()
            .repo()
            .unwrap();
    let mut h = t.mem.head(&repo_ref, true).await.unwrap();
    let author = Author {
        name: "owner".into(),
        email: "owner@agents.localhost".into(),
    };
    for i in 0..205 {
        match t
            .mem
            .commit(
                &repo_ref,
                &h,
                &[Change {
                    path: "projects/counter.md".into(),
                    content: Some(format!("{i}\n").into_bytes()),
                }],
                &author,
                &format!("step {i}"),
            )
            .await
            .unwrap()
        {
            pas::repo::CommitOutcome::Committed(s) => h = s,
            _ => panic!("expected commit"),
        }
    }

    let preview = t
        .req(
            "GET",
            &format!("/agents/{}/undo?since=0&format=json", grok.id),
            &[("cookie", &admin)],
            "",
        )
        .await;
    assert_eq!(preview.status, 200, "{}", preview.body);
    assert_eq!(preview.json()["truncated"], true);

    let csrf = csrf_from(
        &t.req("GET", "/agents", &[("cookie", &admin)], "")
            .await
            .body,
    );
    let apply = t
        .req(
            "POST",
            &format!("/agents/{}/undo", grok.id),
            &[
                ("cookie", &admin),
                ("accept", "application/json"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}&since=0&expected_head={h}"),
        )
        .await;
    assert_eq!(apply.status, 422, "{}", apply.body);
}

#[tokio::test]
async fn peer_consensus_signaling_quorum_and_timeout() {
    let t = setup(1000).await;
    let admin = t.admin_cookie().await;

    // 1. Single-agent org (P == 0): high-impact write auto-commits directly, while root README stays 403.
    let single = t.api("PUT", "/fs/preferences/solo.md", &[], "solo\n").await;
    assert_eq!(single.status, 201, "{}", single.body);
    assert_eq!(
        t.api("PUT", "/fs/README.md", &[], "nope\n").await.status,
        403
    );

    // Add a cross-provider peer agent (muse).
    let muse =
        t.st.store
            .create_agent(&t.org_id, "muse", "muse", None)
            .await
            .unwrap();
    let muse_key = t.st.store.create_api_key(&muse.id, 86400).await.unwrap();
    let muse_auth = format!("Bearer {muse_key}");

    // 2. 2-agent org (P == 1): grok proposes preferences/coffee.md with X-Reason.
    let c0 = t
        .req("GET", "/fs/", &[("authorization", &muse_auth)], "")
        .await
        .header("x-cursor");
    let prop = t
        .api(
            "PUT",
            "/fs/preferences/coffee.md",
            &[("x-reason", "user switched to cortados")],
            "Oat cortado\n",
        )
        .await;
    assert_eq!(prop.status, 202, "{}", prop.body);
    let rev1 = prop.json()["review_id"].as_str().unwrap().to_owned();
    assert_eq!(prop.json()["required_approvals"], 1);
    assert_eq!(prop.json()["require_cross_provider"], true);

    // Home dashboard does NOT nag the owner for fresh pending peer reviews.
    let home = t.req("GET", "/", &[("cookie", &admin)], "").await;
    assert!(!home.body.contains("timed out"), "{}", home.body);

    // Signaling on scheduled GET /changes: author does NOT see its own review, peer DOES (both text & JSON, cache-isolated).
    let author_changes = t.api("GET", &format!("/changes?since={c0}"), &[], "").await;
    assert!(!author_changes.body.contains("pending_reviews:"));
    assert_eq!(author_changes.header("x-pending-reviews"), "");

    let peer_changes_txt = t
        .req(
            "GET",
            &format!("/changes?since={c0}"),
            &[("authorization", &muse_auth)],
            "",
        )
        .await;
    assert!(
        peer_changes_txt
            .body
            .contains("pending_reviews: 1 (review and vote at GET /reviews/pending)"),
        "{}",
        peer_changes_txt.body
    );
    assert!(
        peer_changes_txt
            .body
            .lines()
            .last()
            .unwrap()
            .starts_with("cursor: "),
        "cursor stays the last line for parsers"
    );
    assert_eq!(peer_changes_txt.header("x-pending-reviews"), "1");

    let peer_changes_json = t
        .req(
            "GET",
            &format!("/changes?since={c0}&format=json"),
            &[("authorization", &muse_auth)],
            "",
        )
        .await;
    assert_eq!(
        peer_changes_json.json()["pending_reviews"][0]["id"],
        rev1.as_str()
    );

    // Peer fetches GET /reviews/pending and gets full diff + proposer reason.
    let pending = t
        .req(
            "GET",
            "/reviews/pending",
            &[("authorization", &muse_auth)],
            "",
        )
        .await;
    assert_eq!(pending.status, 200, "{}", pending.body);
    let pj = pending.json();
    assert_eq!(pj["pending_reviews"].as_array().unwrap().len(), 1);
    assert_eq!(
        pj["pending_reviews"][0]["proposer_reason"],
        "user switched to cortados"
    );
    assert!(
        pj["pending_reviews"][0]["items"][0]["diff"]
            .as_str()
            .unwrap()
            .contains("+Oat cortado")
    );

    // Author cannot self-vote.
    assert_eq!(
        t.api(
            "POST",
            &format!("/reviews/{rev1}/vote"),
            &[("content-type", "application/json")],
            r#"{"decision":"approve"}"#,
        )
        .await
        .status,
        403
    );

    // Peer approves -> quorum met -> auto-commits to main!
    let vote1 = t
        .req(
            "POST",
            &format!("/reviews/{rev1}/vote"),
            &[
                ("authorization", &muse_auth),
                ("content-type", "application/json"),
            ],
            r#"{"decision":"approve","reason":"looks consistent"}"#,
        )
        .await;
    assert_eq!(vote1.status, 200, "{}", vote1.body);
    assert_eq!(vote1.json()["status"], "approved");
    assert_eq!(vote1.json()["decided_by"], "agent:muse");
    assert!(
        t.api("GET", "/fs/preferences/coffee.md", &[], "")
            .await
            .body
            .ends_with("Oat cortado\n")
    );
    // Peer's next /changes no longer signals pending_reviews.
    let after_ch = t
        .req(
            "GET",
            &format!("/changes?since={c0}"),
            &[("authorization", &muse_auth)],
            "",
        )
        .await;
    assert!(!after_ch.body.contains("pending_reviews:"));
    assert_eq!(after_ch.header("x-pending-reviews"), "");

    // 3. Peer rejection returns directly to proposing agent without pinging owner.
    let del_prop = t.api("DELETE", "/fs/preferences/coffee.md", &[], "").await;
    assert_eq!(del_prop.status, 202);
    let rev_del = del_prop.json()["review_id"].as_str().unwrap().to_owned();
    let rej = t
        .req(
            "POST",
            &format!("/reviews/{rev_del}/vote"),
            &[
                ("authorization", &muse_auth),
                ("content-type", "application/json"),
            ],
            r#"{"decision":"reject","reason":"mark superseded instead of deleting"}"#,
        )
        .await;
    assert_eq!(rej.status, 200, "{}", rej.body);
    assert_eq!(rej.json()["status"], "rejected");
    assert_eq!(
        t.api("GET", "/fs/preferences/coffee.md", &[], "")
            .await
            .status,
        200
    );
    let st_del = t
        .api("GET", &format!("/reviews/{rev_del}/status"), &[], "")
        .await;
    assert_eq!(st_del.json()["status"], "rejected");
    assert_eq!(
        st_del.json()["note"],
        "muse: mark superseded instead of deleting"
    );

    // 4. 3-agent org (grok[other], grok2[other], muse[muse]):
    //    - Normal high-impact requires cross-provider approval.
    //    - Bulk destructive (>5 deletes) requires 2 approvals (at least 1 cross-provider).
    let grok2 =
        t.st.store
            .create_agent(&t.org_id, "grok2", "other", None)
            .await
            .unwrap();
    let grok2_key = t.st.store.create_api_key(&grok2.id, 86400).await.unwrap();
    let grok2_auth = format!("Bearer {grok2_key}");

    let prof_prop = t.api("PUT", "/fs/profile.md", &[], "# Updated bio\n").await;
    assert_eq!(prof_prop.status, 202);
    let rev_prof = prof_prop.json()["review_id"].as_str().unwrap().to_owned();
    // Same-provider peer votes approve -> still pending waiting for cross-provider!
    let same_v = t
        .req(
            "POST",
            &format!("/reviews/{rev_prof}/vote"),
            &[
                ("authorization", &grok2_auth),
                ("content-type", "application/json"),
            ],
            r#"{"decision":"approve"}"#,
        )
        .await;
    assert_eq!(same_v.status, 200, "{}", same_v.body);
    assert_eq!(same_v.json()["status"], "pending");
    assert_eq!(same_v.json()["needs_cross_provider"], true);
    // Duplicate vote by same peer -> 409.
    assert_eq!(
        t.req(
            "POST",
            &format!("/reviews/{rev_prof}/vote"),
            &[
                ("authorization", &grok2_auth),
                ("content-type", "application/json"),
            ],
            r#"{"decision":"approve"}"#,
        )
        .await
        .status,
        409
    );
    // Cross-provider peer (muse) approves -> commits!
    let cross_v = t
        .req(
            "POST",
            &format!("/reviews/{rev_prof}/vote"),
            &[
                ("authorization", &muse_auth),
                ("content-type", "application/json"),
            ],
            r#"{"decision":"approve"}"#,
        )
        .await;
    assert_eq!(cross_v.status, 200, "{}", cross_v.body);
    assert_eq!(cross_v.json()["status"], "approved");

    // Bulk destructive (>5 deletes): needs 2 approvals (at least 1 cross-provider).
    let six_new: Vec<_> = (0..6)
        .map(|i| serde_json::json!({ "path": format!("projects/bulk{i}.md"), "content": format!("{i}\n") }))
        .collect();
    assert_eq!(
        t.api(
            "POST",
            "/batch",
            &[],
            serde_json::json!({ "writes": six_new }).to_string()
        )
        .await
        .status,
        200
    );
    let six_del: Vec<_> = (0..6)
        .map(|i| serde_json::json!({ "path": format!("projects/bulk{i}.md") }))
        .collect();
    let bulk_prop = t
        .api(
            "POST",
            "/batch",
            &[],
            serde_json::json!({ "deletes": six_del, "message": "prune old scratch" }).to_string(),
        )
        .await;
    assert_eq!(bulk_prop.status, 202, "{}", bulk_prop.body);
    assert_eq!(bulk_prop.json()["required_approvals"], 2);
    let rev_bulk = bulk_prop.json()["review_id"].as_str().unwrap().to_owned();

    // First approval (muse): 1/2 -> still pending.
    let v_b1 = t
        .req(
            "POST",
            &format!("/reviews/{rev_bulk}/vote"),
            &[
                ("authorization", &muse_auth),
                ("content-type", "application/json"),
            ],
            r#"{"decision":"approve"}"#,
        )
        .await;
    assert_eq!(v_b1.status, 200);
    assert_eq!(v_b1.json()["status"], "pending");
    assert_eq!(v_b1.json()["approvals"], 1);
    assert_eq!(
        t.api("GET", "/fs/projects/bulk0.md", &[], "").await.status,
        200
    );

    // Second approval (grok2): 2/2 with cross-provider -> commits all 6 deletes!
    let v_b2 = t
        .req(
            "POST",
            &format!("/reviews/{rev_bulk}/vote"),
            &[
                ("authorization", &grok2_auth),
                ("content-type", "application/json"),
            ],
            r#"{"decision":"approve"}"#,
        )
        .await;
    assert_eq!(v_b2.status, 200, "{}", v_b2.body);
    assert_eq!(v_b2.json()["status"], "approved");
    assert_eq!(
        t.api("GET", "/fs/projects/bulk0.md", &[], "").await.status,
        404
    );

    // 5. 24h timeout surfaces passively on Home and /reviews.
    let slow = t
        .api("PUT", "/fs/preferences/tea.md", &[], "Sencha\n")
        .await;
    assert_eq!(slow.status, 202);
    let rev_slow = slow.json()["review_id"].as_str().unwrap().to_owned();
    t.st.store
        .set_review_created_at(&rev_slow, pas::now() - 25 * 3600)
        .await
        .unwrap();
    let st_slow = t
        .api("GET", &format!("/reviews/{rev_slow}/status"), &[], "")
        .await;
    assert_eq!(st_slow.json()["status"], "timed_out");
    let home_after = t.req("GET", "/", &[("cookie", &admin)], "").await;
    assert!(
        home_after
            .body
            .contains("1 review(s) timed out waiting for peer agents (24h+)"),
        "{}",
        home_after.body
    );

    // 6. Stale base_sha on peer approval closes review as rejected (409) without clobbering main.
    let stale_prop = t
        .api("PUT", "/fs/preferences/coffee.md", &[], "Americano\n")
        .await;
    assert_eq!(stale_prop.status, 202);
    let rev_stale = stale_prop.json()["review_id"].as_str().unwrap().to_owned();
    let csrf = csrf_from(
        &t.req("GET", "/agents", &[("cookie", &admin)], "")
            .await
            .body,
    );
    assert_eq!(
        t.req(
            "POST",
            "/fs/preferences/coffee.md",
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("_method=PUT&content=Espresso%0A&if_match=&csrf={csrf}"),
        )
        .await
        .status,
        303
    );
    assert_eq!(
        t.req(
            "POST",
            &format!("/reviews/{rev_stale}/vote"),
            &[
                ("authorization", &muse_auth),
                ("content-type", "application/json"),
            ],
            r#"{"decision":"approve"}"#,
        )
        .await
        .status,
        409
    );
    assert_eq!(
        t.api("GET", "/fs/preferences/coffee.md", &[], "")
            .await
            .body,
        "Espresso\n"
    );
    assert_eq!(
        t.api("GET", &format!("/reviews/{rev_stale}/status"), &[], "")
            .await
            .json()["status"],
        "rejected"
    );
}

#[tokio::test]
async fn canonical_layout_and_frontmatter_autofill() {
    let t = setup(1000).await;
    let admin = t.admin_cookie().await;

    // 1. Agent writes outside the canonical layout are refused with 422 naming allowed folders.
    for bad in [
        "/fs/context-sources.md",
        "/fs/career/README.md",
        "/fs/context/coverage.md",
    ] {
        let r = t.api("PUT", bad, &[], "hi\n").await;
        assert_eq!(r.status, 422, "{bad}: {}", r.body);
        assert!(r.body.contains("people/"), "{}", r.body);
    }
    let bad_batch = serde_json::json!({
        "writes": [
            { "path": "projects/good.md", "content": "ok\n" },
            { "path": "general/stray.md", "content": "bad\n" }
        ]
    });
    assert_eq!(
        t.api("POST", "/batch", &[], bad_batch.to_string())
            .await
            .status,
        422
    );
    assert_eq!(
        t.api("GET", "/fs/projects/good.md", &[], "").await.status,
        404
    );

    // 2. Owner can still write any valid MemPath, and an agent CAN delete or move FROM a legacy path.
    let csrf = csrf_from(
        &t.req("GET", "/agents", &[("cookie", &admin)], "")
            .await
            .body,
    );
    let legacy = t
        .req(
            "POST",
            "/fs/legacy/old.md",
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("_method=PUT&content=legacy+text%0A&if_match=&csrf={csrf}"),
        )
        .await;
    assert_eq!(legacy.status, 303);
    // Owner write did NOT auto-inject frontmatter.
    assert_eq!(
        t.api("GET", "/fs/legacy/old.md", &[], "").await.body,
        "legacy text\n"
    );
    // Agent can move a legacy file into a canonical folder (single-agent org auto-commits).
    let mv = t
        .api("POST", "/fs/legacy/old.md?mv=projects/migrated.md", &[], "")
        .await;
    assert_eq!(mv.status, 200, "{}", mv.body);
    assert_eq!(t.api("GET", "/fs/legacy/old.md", &[], "").await.status, 404);
    assert_eq!(
        t.api("GET", "/fs/projects/migrated.md", &[], "")
            .await
            .status,
        200
    );

    // 3. Agent .md notes outside sources/ get missing frontmatter auto-filled; sources/ stays untouched.
    let r = t
        .api("PUT", "/fs/timeline/2026-11.md", &[], "# Nov 2026\n")
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(
        r.json()["frontmatter_filled"],
        serde_json::json!(["id", "source", "as_of", "status"])
    );
    let body = t.api("GET", "/fs/timeline/2026-11.md", &[], "").await.body;
    assert!(
        body.contains("id: timeline/2026-11.md\n")
            && body.contains("source: agent:grok\n")
            && body.contains("status: current\n")
            && body.ends_with("# Nov 2026\n"),
        "{body}"
    );

    // Sources originals stay byte-exact.
    let orig = t
        .api("PUT", "/fs/sources/drive/doc.md", &[], "# Raw original\n")
        .await;
    assert_eq!(orig.status, 201);
    assert_eq!(orig.json()["frontmatter_filled"], serde_json::json!([]));
    assert_eq!(
        t.api("GET", "/fs/sources/drive/doc.md", &[], "").await.body,
        "# Raw original\n"
    );
}

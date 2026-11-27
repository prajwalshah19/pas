//! End-to-end tests of the HTTP API against the in-memory backend.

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
        .create_agent(&org.id, "grok", "other", Some(&hash), None)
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
    assert_eq!(r.body, "# Mom\n- Birthday May 3\n");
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
    assert_eq!(
        r.json()["error"]["current"]["content"],
        "# Mom\n- Birthday May 3\n"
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

    // move, then delete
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
    assert_eq!(r.status, 200);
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
    assert_eq!(t.api("PUT", "/fs/big.md", &[], big).await.status, 413);
    let big_bin = vec![0u8; 10 * 1024 * 1024 + 1];
    assert_eq!(t.api("PUT", "/fs/big.bin", &[], big_bin).await.status, 413);
    // Any type with an extension is fine now.
    assert_eq!(t.api("PUT", "/fs/notes.json", &[], "{}").await.status, 201);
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
        .api("PUT", "/fs/a.md", &[("idempotency-key", "k1")], "one\n")
        .await;
    let r2 = t
        .api("PUT", "/fs/a.md", &[("idempotency-key", "k1")], "one\n")
        .await;
    assert_eq!(r1.status, 201);
    assert_eq!(r2.status, 201, "replay returns the original status");
    assert_eq!(r1.json()["cursor"], r2.json()["cursor"]);
    assert_eq!(t.mem.commit_count(1), before + 1);
    assert_eq!(
        t.api("PUT", "/fs/b.md", &[("idempotency-key", "k1")], "x\n")
            .await
            .status,
        422
    );

    assert_eq!(t.api("PUT", "/fs/b.md", &[], "two\n").await.status, 201);
    assert_eq!(t.api("PUT", "/fs/c.md", &[], "three\n").await.status, 201);
    let r = t.api("PUT", "/fs/d.md", &[], "four\n").await;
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
async fn totp_login() {
    let t = setup(1000).await;
    let secret = pas::crypto::totp::new_secret();
    let enc = pas::crypto::encrypt(&[9u8; 32], &secret);
    let hash = pas::crypto::hash_password("pw-for-instinct-0123456789");
    t.st.store
        .create_agent(&t.org_id, "instinct", "other", Some(&hash), Some(&enc))
        .await
        .unwrap();
    let form = [("content-type", "application/x-www-form-urlencoded")];

    let r = t
        .req(
            "POST",
            "/login",
            &form,
            "username=instinct%40dev&password=pw-for-instinct-0123456789",
        )
        .await;
    assert_eq!(r.status, 401, "TOTP required");
    let code = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        Some("PAS".into()),
        "instinct@dev".into(),
    )
    .unwrap()
    .generate_current()
    .unwrap();
    let r = t
        .req(
            "POST",
            "/login",
            &form,
            format!("username=instinct%40dev&password=pw-for-instinct-0123456789&totp={code}"),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test]
async fn device_code_flow() {
    let t = setup(1000).await;
    let r = t
        .req(
            "POST",
            "/device",
            &[("content-type", "application/json")],
            r#"{"org":"dev","agent":"openclaw"}"#,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    let device_code = j["device_code"].as_str().unwrap().to_owned();
    let user_code = j["user_code"].as_str().unwrap().to_owned();
    let poll = format!(r#"{{"device_code":"{device_code}"}}"#);

    let r = t
        .req(
            "POST",
            "/device/token",
            &[("content-type", "application/json")],
            poll.clone(),
        )
        .await;
    assert_eq!(r.status, 428);
    let r = t
        .req(
            "POST",
            "/device/token",
            &[("content-type", "application/json")],
            poll.clone(),
        )
        .await;
    assert_eq!(r.status, 429, "polling faster than the interval");

    // admin approves
    let admin = t.admin_cookie().await;
    let page = t
        .req(
            "GET",
            "/device/approve",
            &[("cookie", &admin), ("accept", "text/html")],
            "",
        )
        .await;
    assert!(page.body.contains(&user_code));
    let csrf = csrf_from(&page.body);
    let r = t
        .req(
            "POST",
            "/device/approve",
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}&user_code={user_code}&action=approve"),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);

    // the store says the last poll was just now; pretend 5 s passed
    sqlx::query("update device_codes set last_poll = last_poll - 10")
        .execute(&t.st.store.pool)
        .await
        .unwrap();
    let r = t
        .req(
            "POST",
            "/device/token",
            &[("content-type", "application/json")],
            poll.clone(),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let token = r.json()["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("pdt_"));
    assert_eq!(
        t.req(
            "POST",
            "/device/token",
            &[("content-type", "application/json")],
            poll
        )
        .await
        .status,
        410,
        "one-time"
    );

    let auth = format!("Bearer {token}");
    let h = [("authorization", auth.as_str())];
    assert_eq!(t.req("GET", "/fs/README.md", &h, "").await.status, 200);
    assert_eq!(
        t.req("PUT", "/fs/notes/from-openclaw.md", &h, "hi\n")
            .await
            .status,
        201
    );
    assert_eq!(
        t.req("PUT", "/fs/notes/from-openclaw.md", &h, "overwrite\n")
            .await
            .status,
        403,
        "create only"
    );
    assert_eq!(
        t.req("DELETE", "/fs/notes/from-openclaw.md", &h, "")
            .await
            .status,
        403
    );
    assert_eq!(
        t.req("POST", "/fs/notes/from-openclaw.md?mv=notes/x.md", &h, "")
            .await
            .status,
        403
    );
}

#[tokio::test]
async fn admin_pages_and_agent_creation() {
    let t = setup(1000).await;
    let admin = t.admin_cookie().await;
    let home = t.req("GET", "/", &[("cookie", &admin)], "").await;
    assert!(home.body.contains("Memory of Dev Owner"), "{}", home.body);

    let page = t.req("GET", "/agents", &[("cookie", &admin)], "").await;
    let csrf = csrf_from(&page.body);
    let r = t
        .req(
            "POST",
            "/agents",
            &[
                ("cookie", &admin),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            format!("csrf={csrf}&name=muse&totp=on"),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("muse@dev") && r.body.contains("otpauth://totp/"));

    // agents can't use admin pages
    let auth = format!("Bearer {}", t.key);
    assert_eq!(
        t.req("GET", "/agents", &[("authorization", &auth)], "")
            .await
            .status,
        403
    );

    // L0 paste: preview, then commit as an agent
    let paste = t.req("GET", "/paste", &[("cookie", &admin)], "").await;
    let csrf = csrf_from(&paste.body);
    let agent =
        t.st.store
            .agent_by_name(&t.org_id, "grok")
            .await
            .unwrap()
            .unwrap();
    let token = "ghp_1a2B3c4D5e6F7g8H9i0JkLmNoPqRsTuVwXyZ";
    let text = urlencoding::encode(&format!(
        "=== people/dad.md\n# Dad\n- Golf on Sundays\n{token}\n"
    ))
    .into_owned();
    let form = [
        ("cookie", admin.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let r = t
        .req(
            "POST",
            "/paste",
            &form,
            format!("csrf={csrf}&step=preview&agent={}&text={text}", agent.id),
        )
        .await;
    assert!(!r.body.contains(token));
    assert!(r.body.contains("masked github-pat on line 3"));
    assert!(r.body.contains("+- Golf on Sundays"), "{}", r.body);
    let r = t
        .req(
            "POST",
            "/paste",
            &form,
            format!("csrf={csrf}&step=commit&agent={}&text={text}", agent.id),
        )
        .await;
    assert!(r.body.contains("committed as grok"), "{}", r.body);
    assert!(
        t.api("GET", "/fs/people/dad.md", &[], "")
            .await
            .body
            .contains("Golf")
    );

    // L0 bundle
    let r = t
        .req(
            "POST",
            "/bundle",
            &form,
            format!(
                "csrf={csrf}&agent={}&limit=8000&file=people/dad.md",
                agent.id
            ),
        )
        .await;
    assert!(
        r.body.contains("=== people/dad.md") && r.body.contains("Remember all of this"),
        "{}",
        r.body
    );

    let r = t.req("GET", "/audit", &[("cookie", &admin)], "").await;
    assert!(r.body.contains("paste"));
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
                &format!("/fs/shared/f{f}.md"),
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
                let path = format!("/fs/shared/f{}.md", (a + i) % 5);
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
            .api("GET", &format!("/fs/shared/f{f}.md"), &[], "")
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
        lines += body.lines().count() - 1;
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
        "/fs/notes/page.html",
        &[],
        "<script>alert(1)</script>",
    )
    .await;
    let r = t.api("GET", "/fs/notes/page.html", &[], "").await;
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
    assert_eq!(stored.body, "# GitHub\ntoken ghp_***\n");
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
    let pdf_write = t.api("PUT", "/fs/sample.pdf", &[], pdf.clone()).await;
    assert_eq!(pdf_write.json()["binary"], true);
    assert_eq!(
        t.api("GET", "/fs/sample.pdf?raw=1", &[], "").await.bytes,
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
        assert_eq!(
            t.api("GET", "/fs/accounts/plain.md", &[], "").await.body,
            text
        );
    }

    // Binaries are never inspected or changed, even if they contain a key.
    let mut bin = vec![0u8, 255, 1];
    bin.extend(token.as_bytes());
    let r = t.api("PUT", "/fs/blob.bin", &[], bin.clone()).await;
    assert_eq!(r.json()["masked"], serde_json::json!([]));
    assert_eq!(t.api("GET", "/fs/blob.bin?raw=1", &[], "").await.bytes, bin);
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
    let body = serde_json::json!({ "writes": [{ "path": "a.md", "content": format!("x\nkey {stripe}\n") }] });
    let r = t.api("POST", "/batch", &[], body.to_string()).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.json()["written"][0]["masked"],
        serde_json::json!([{ "kind": "stripe-access-token", "line": 2 }])
    );
    assert_eq!(
        t.api("GET", "/fs/a.md", &[], "").await.body,
        "x\nkey sk_live_***\n"
    );
    let retry = t.api("POST", "/batch", &[], body.to_string()).await;
    assert_eq!(retry.json()["unchanged"], true);
    assert_eq!(retry.json()["written"], r.json()["written"]);
    let body = serde_json::json!({ "writes": [{ "path": "a.md", "content": "1" }, { "path": "a.md", "content": "2" }] });
    assert_eq!(
        t.api("POST", "/batch", &[], body.to_string()).await.status,
        422
    );
    let body = serde_json::json!({ "deletes": [{ "path": "sources/drive/MANIFEST.md" }] });
    assert_eq!(
        t.api("POST", "/batch", &[], body.to_string()).await.status,
        200
    );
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

    // Import context page.
    let r = t
        .req("GET", "/import?source=my+Drive", &[("cookie", &admin)], "")
        .await;
    assert!(
        r.body
            .contains("/prompts/import?source=my%20Drive&amp;origin=my-drive"),
        "{}",
        r.body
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

//! Self-hosting: first-run GitHub App setup and seeding a newly connected repo.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use pas::config::{Allowed, BackendKind, Config};
use pas::repo::RepoBackend;
use pas::repo::RepoRef;
use pas::repo::github::GitHubSlot;
use pas::repo::memory::MemoryBackend;
use pas::state::{AppState, Shared};
use pas::store::Store;
use std::sync::Arc;
use tower::ServiceExt;

fn config(backend: BackendKind, allowed: Allowed) -> Config {
    let db = std::env::temp_dir().join(format!("pas-sh-{}.db", pas::crypto::random_token(8)));
    Config {
        base_url: "https://pas.example.org".into(),
        bind: "127.0.0.1:0".into(),
        db_url: format!("sqlite://{}?mode=rwc", db.display()),
        data_dir: std::env::temp_dir(),
        secret_key: [7u8; 32],
        backend,
        github: None,
        github_api_url: "http://127.0.0.1:9".into(),
        github_web_url: "https://github.com".into(),
        template_repo: String::new(),
        allowed,
        writes_per_hour: 60,
        dev_login: false,
    }
}

/// A GitHub-backed instance that hasn't created its App yet.
async fn pending(allowed: Allowed) -> Shared {
    let cfg = config(BackendKind::GitHub, allowed);
    let store = Store::connect(&cfg.db_url).await.unwrap();
    let slot = Arc::new(GitHubSlot::new(None));
    AppState::new(cfg, store, slot.clone(), Some(slot))
}

async fn get(st: &Shared, uri: &str, cookie: Option<&str>) -> (StatusCode, String, String) {
    let mut b = Request::builder()
        .uri(uri)
        .header(header::ACCEPT, "text/html");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let resp = pas::router(st.clone())
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let csp = resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned(), csp)
}

#[tokio::test]
async fn first_run_points_at_app_setup() {
    let st = pending(Allowed::Anyone).await;
    let (s, body, _) = get(&st, "/", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("/setup/github-app"), "{body}");
    let (_, health, _) = get(&st, "/healthz", None).await;
    assert!(health.contains("\"setup_pending\":true"), "{health}");
    // Repo calls answer "setup incomplete" until the App exists.
    let r = RepoRef {
        installation_id: 1,
        repo_id: 1,
        full_name: "o/m".into(),
        oauth_token: None,
    };
    assert!(st.backend.head(&r, true).await.is_err());
}

#[tokio::test]
async fn app_setup_needs_an_owner_list() {
    for allowed in [Allowed::Anyone, Allowed::Open] {
        let st = pending(allowed).await;
        let (s, body, _) = get(&st, "/setup/github-app", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("PAS_ALLOWED_USERS"), "{body}");
        assert!(
            !body.contains("name=\"manifest\""),
            "no manifest form without a list"
        );
    }
}

#[tokio::test]
async fn app_setup_posts_manifest_to_github() {
    let st = pending(Allowed::parse(Some("alice"))).await;
    let (s, body, csp) = get(&st, "/setup/github-app", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        body.contains("action=\"https://github.com/settings/apps/new?state="),
        "{body}"
    );
    assert!(body.contains("name=\"manifest\""));
    assert!(body.contains("https://pas.example.org/setup/github-app/callback"));
    assert!(
        body.contains("&quot;contents&quot;:&quot;write&quot;"),
        "{body}"
    );
    assert!(
        csp.contains("form-action 'self' https://github.com"),
        "{csp}"
    );

    let (_, org_body, _) = get(&st, "/setup/github-app?org=acme-inc", None).await;
    assert!(
        org_body.contains("https://github.com/organizations/acme-inc/settings/apps/new?state=")
    );
    let (s, _, _) = get(&st, "/setup/github-app?org=a%2Fb", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn app_setup_callback_checks_state() {
    let st = pending(Allowed::parse(Some("alice"))).await;
    let (s, _, _) = get(&st, "/setup/github-app/callback?code=abc&state=x", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no cookie");
    let (s, _, _) = get(
        &st,
        "/setup/github-app/callback?code=abc&state=x",
        Some("pas_app_setup=y"),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "wrong state");
    assert!(st.needs_app_setup());
}

#[tokio::test]
async fn connected_repo_gets_template_files() {
    let cfg = config(BackendKind::Memory, Allowed::Anyone);
    let store = Store::connect(&cfg.db_url).await.unwrap();
    let mem = Arc::new(MemoryBackend::new());
    let st = AppState::new(cfg, store, mem.clone(), None);
    // A repo created on GitHub with its default README, plus a file of the owner's.
    mem.seed(5, &[("README.md", "# memory\n"), ("notes.md", "mine\n")]);
    let r = RepoRef {
        installation_id: 0,
        repo_id: 5,
        full_name: "alice/memory".into(),
        oauth_token: None,
    };
    pas::admin::seed_template(&st, &r, "Alice", "alice")
        .await
        .unwrap();
    let head = mem.head(&r, true).await.unwrap();
    let paths: Vec<String> = mem
        .list_all(&r, &head)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.path)
        .collect();
    for p in ["AGENTS.md", "profile.md", "people/README.md", "notes.md"] {
        assert!(paths.iter().any(|x| x == p), "{p} missing: {paths:?}");
    }
    let readme = mem
        .read_file(&r, &head, "README.md")
        .await
        .unwrap()
        .unwrap();
    let text = readme.text().unwrap();
    assert!(
        text.len() > 200 && text.contains("https://pas.example.org"),
        "stub replaced"
    );
    let notes = mem.read_file(&r, &head, "notes.md").await.unwrap().unwrap();
    assert_eq!(notes.text(), Some("mine\n"));

    // A repo that already is a PAS memory is left alone.
    pas::admin::seed_template(&st, &r, "Alice", "alice")
        .await
        .unwrap();
    assert_eq!(mem.head(&r, true).await.unwrap(), head);
}

#[tokio::test]
async fn one_click_oauth_creates_and_seeds_private_repo() {
    use pas::config::GitHubConfig;
    use pas::repo::github::GitHub;
    use serde_json::json;
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // 1. OAuth token exchange
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "gho_user_token_123",
            "scope": "repo",
            "token_type": "bearer"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // 2. /user
    Mock::given(method("GET"))
        .and(path("/user"))
        .and(header("authorization", "Bearer gho_user_token_123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 9001,
            "login": "newuser",
            "name": "New User"
        })))
        .mount(&server)
        .await;
    // 3. Check existing pas-memory -> 404 -> create private pas-memory
    Mock::given(method("GET"))
        .and(path("/repos/newuser/pas-memory"))
        .and(header("authorization", "Bearer gho_user_token_123"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/user/repos"))
        .and(header("authorization", "Bearer gho_user_token_123"))
        .and(body_partial_json(json!({
            "name": "pas-memory",
            "private": true
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 777,
            "full_name": "newuser/pas-memory"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let gh_cfg = GitHubConfig {
        app_id: String::new(),
        app_slug: String::new(),
        private_key_pem: String::new(),
        client_id: String::new(),
        client_secret: String::new(),
        webhook_secret: String::new(),
        oauth_client_id: Some("Ov23testclient".into()),
        oauth_client_secret: Some("oauth_secret".into()),
        api_url: server.uri(),
        web_url: server.uri(),
        template_repo: String::new(),
    };
    let mut cfg = config(BackendKind::GitHub, Allowed::Open);
    cfg.github = Some(gh_cfg.clone());
    let store = Store::connect(&cfg.db_url).await.unwrap();
    let mem = Arc::new(MemoryBackend::new());
    mem.seed(777, &[("README.md", "# pas-memory\n")]);
    let gh = GitHub::new(gh_cfg).unwrap();
    let slot = Arc::new(GitHubSlot::new(Some(gh)));
    let st = AppState::new(cfg, store, mem.clone(), Some(slot));

    // Step 1: /auth/github redirects with scope=repo and sets OAuth state cookie.
    let resp = pas::router(st.clone())
        .oneshot(
            Request::builder()
                .uri("/auth/github")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp.headers().get("location").unwrap().to_str().unwrap();
    assert!(
        loc.contains("client_id=Ov23testclient") && loc.contains("scope=repo"),
        "{loc}"
    );
    let cookie = resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let state = loc
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();

    // Step 2: callback auto-creates private repo, seeds template, stores encrypted token.
    let cb = pas::router(st.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/auth/github/callback?code=ok&state={state}"))
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::OK);
    let body =
        String::from_utf8_lossy(&cb.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(body.contains("Connected newuser/pas-memory"), "{body}");

    // Org is connected, token decrypts cleanly, and starter files were seeded!
    let org = st.store.org_by_admin(9001).await.unwrap().unwrap();
    assert_eq!(org.repo_full_name.as_deref(), Some("newuser/pas-memory"));
    let repo_ref = org.repo_with_key(&st.cfg.secret_key).unwrap();
    assert_eq!(repo_ref.oauth_token.as_deref(), Some("gho_user_token_123"));
    let head = mem.head(&repo_ref, true).await.unwrap();
    assert!(
        mem.read_file(&repo_ref, &head, "AGENTS.md")
            .await
            .unwrap()
            .is_some()
    );
}

//! Self-hosting: first-run GitHub App setup and seeding a newly connected repo.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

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
    let st = pending(Allowed::Nobody).await;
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
    };
    assert!(st.backend.head(&r, true).await.is_err());
}

#[tokio::test]
async fn app_setup_needs_an_owner_list() {
    for allowed in [Allowed::Nobody, Allowed::Open] {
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
    let cfg = config(BackendKind::Memory, Allowed::Open);
    let store = Store::connect(&cfg.db_url).await.unwrap();
    let mem = Arc::new(MemoryBackend::new());
    let st = AppState::new(cfg, store, mem.clone(), None);
    // A repo created on GitHub with its default README, plus a file of the owner's.
    mem.seed(5, &[("README.md", "# memory\n"), ("notes.md", "mine\n")]);
    let r = RepoRef {
        installation_id: 0,
        repo_id: 5,
        full_name: "alice/memory".into(),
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

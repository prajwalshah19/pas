//! PAS_ALLOWED_USERS gates GitHub sign-in: a login not on the list is refused with a page,
//! and no org is created for it.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use pas::config::{Allowed, BackendKind, Config, GitHubConfig};
use pas::repo::github::{GitHub, GitHubSlot};
use pas::repo::memory::MemoryBackend;
use pas::state::{AppState, Shared};
use pas::store::Store;
use serde_json::json;
use std::sync::Arc;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn instance(server: &MockServer, allowed: Allowed) -> Shared {
    let db = std::env::temp_dir().join(format!("pas-allow-{}.db", pas::crypto::random_token(8)));
    let gh = GitHubConfig {
        app_id: "12345".into(),
        app_slug: "pas-test".into(),
        private_key_pem: include_str!("fixtures/test-app-key.pem").into(),
        client_id: "cid".into(),
        client_secret: "csecret".into(),
        webhook_secret: "whsec".into(),
        api_url: server.uri(),
        web_url: server.uri(),
    };
    let cfg = Config {
        base_url: "https://pas.example.org".into(),
        bind: "127.0.0.1:0".into(),
        db_url: format!("sqlite://{}?mode=rwc", db.display()),
        secret_key: [7u8; 32],
        backend: BackendKind::GitHub,
        github: Some(gh.clone()),
        data_dir: std::env::temp_dir(),
        github_api_url: server.uri(),
        github_web_url: server.uri(),
        allowed,
        writes_per_hour: 60,
        dev_login: false,
    };
    let store = Store::connect(&cfg.db_url).await.unwrap();
    let slot = Arc::new(GitHubSlot::new(Some(GitHub::new(gh).unwrap())));
    AppState::new(cfg, store, Arc::new(MemoryBackend::new()), Some(slot))
}

/// GitHub's side of sign-in: the code trade and `/user`, as `login` (id 42).
async fn mock_github(login: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "access_token": "ghu_x" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "id": 42, "login": login, "name": null })),
        )
        .mount(&server)
        .await;
    server
}

/// Finishes a GitHub sign-in in a browser; returns status and body.
async fn callback(st: &Shared) -> (StatusCode, String) {
    let req = Request::builder()
        .uri("/auth/github/callback?code=c&state=n0nce")
        .header(header::ACCEPT, "text/html")
        .header(header::COOKIE, "pas_oauth=n0nce.")
        .body(Body::empty())
        .unwrap();
    let resp = pas::router(st.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn unlisted_login_is_refused_without_an_org() {
    let server = mock_github("mallory").await;
    let st = instance(&server, Allowed::parse(Some("prajwalshah19"))).await;
    let (s, body) = callback(&st).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(body.contains("<h1>"), "browser gets a page: {body}");
    assert!(body.contains("mallory isn't allowed"), "{body}");
    assert!(body.contains("PAS_ALLOWED_USERS"), "{body}");
    assert!(st.store.org_by_admin(42).await.unwrap().is_none());
}

#[tokio::test]
async fn listed_login_signs_in_case_insensitively() {
    let server = mock_github("PrajwalShah19").await;
    let st = instance(&server, Allowed::parse(Some("someone, prajwalshah19"))).await;
    let (s, body) = callback(&st).await;
    assert!(
        s == StatusCode::OK && body.contains("Signed in."),
        "{s}: {body}"
    );
    assert!(st.store.org_by_admin(42).await.unwrap().is_some());
}

#[tokio::test]
async fn unset_fails_closed_and_star_keeps_sign_in_open() {
    let server = mock_github("anyone").await;
    let st_closed = instance(&server, Allowed::parse(None)).await;
    let (s, body) = callback(&st_closed).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "unset must fail closed: {body}");
    assert!(st_closed.store.org_by_admin(42).await.unwrap().is_none());

    let st_open = instance(&server, Allowed::Open).await;
    let (s, body) = callback(&st_open).await;
    assert!(
        s == StatusCode::OK && body.contains("Signed in."),
        "{s}: {body}"
    );
    assert!(st_open.store.org_by_admin(42).await.unwrap().is_some());
}

#[tokio::test]
async fn existing_org_off_the_list_cannot_sign_in() {
    let server = mock_github("former").await;
    let st = instance(&server, Allowed::parse(Some("prajwalshah19"))).await;
    st.store
        .create_org("former", 42, "former", "Former")
        .await
        .unwrap();
    let (s, body) = callback(&st).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
}

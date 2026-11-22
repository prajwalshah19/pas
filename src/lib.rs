//! PAS relay: a user-owned memory for personal agents. Files live in the admin's private
//! GitHub repo; the relay holds only identity (agents, sessions, audit).

pub mod admin;
pub mod auth;
pub mod changes;
pub mod config;
pub mod crypto;
pub mod error;
pub mod fs;
pub mod login;
pub mod repo;
pub mod state;
pub mod store;
pub mod template;
pub mod types;
pub mod views;
pub mod web;
pub mod webhooks;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::routing::{get, post};
use serde_json::json;
use state::Shared;
use std::time::Duration;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn healthz(State(st): State<Shared>) -> axum::Json<serde_json::Value> {
    axum::Json(json!({
        "ok": st.store.ping().await,
        "backend": if st.github.is_some() { "github" } else { "memory" },
        "backend_last_ok": st.backend.last_ok(),
    }))
}

pub fn router(st: Shared) -> Router {
    let fs_routes = get(fs::get).put(fs::put).delete(fs::delete).post(fs::post);
    Router::new()
        .route("/", get(admin::home))
        .route("/healthz", get(healthz))
        // agents
        .route("/fs", get(fs::get))
        .route("/fs/", get(fs::get))
        .route("/fs/{*path}", fs_routes)
        .route("/edit/{*path}", get(fs::edit))
        .route("/changes", get(changes::changes))
        .route("/whoami", get(login::whoami))
        .route("/login", get(login::login_form).post(login::login))
        .route("/logout", post(login::logout))
        .route("/device", post(login::device_start))
        .route("/device/token", post(login::device_token))
        .route(
            "/device/approve",
            get(login::device_approve_page).post(login::device_approve),
        )
        // admin
        .route("/auth/github", get(admin::github_start))
        .route("/auth/github/callback", get(admin::github_callback))
        .route("/auth/dev", get(admin::dev_login))
        .route("/setup", get(admin::setup))
        .route("/setup/installed", get(admin::setup_installed))
        .route("/agents", get(admin::agents_page).post(admin::create_agent))
        .route("/agents/{id}/key", post(admin::new_key))
        .route("/agents/{id}/reset", post(admin::reset_agent))
        .route("/agents/{id}/revoke", post(admin::revoke_agent))
        .route("/bundle", get(admin::bundle_page).post(admin::bundle))
        .route("/paste", get(admin::paste_page).post(admin::paste))
        .route("/audit", get(admin::audit))
        .route("/webhooks/github", post(webhooks::github))
        .layer(DefaultBodyLimit::max(300 * 1024))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(st)
}

/// Creates the `dev` org and an in-memory repo seeded from the template (memory backend only).
pub async fn seed_dev(st: &Shared, mem: &repo::memory::MemoryBackend) -> Result<(), String> {
    let org = match st
        .store
        .org_by_slug("dev")
        .await
        .map_err(|e| e.to_string())?
    {
        Some(o) => o,
        None => st
            .store
            .create_org("dev", 0, "dev", "Dev Owner")
            .await
            .map_err(|e| e.to_string())?,
    };
    st.store
        .set_installation(&org.id, 0, 1, "dev/memory")
        .await
        .map_err(|e| e.to_string())?;
    let files = template::rendered(&org.admin_name, &org.slug, &st.cfg.base_url);
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    mem.seed(1, &refs);
    Ok(())
}

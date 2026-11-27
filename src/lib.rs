//! PAS relay: a user-owned memory for personal agents. Files live in the admin's private
//! GitHub repo; the relay holds only identity (agents, sessions, audit).

pub(crate) const DEFAULT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

pub mod admin;
pub mod auth;
pub mod changes;
pub mod config;
pub mod crypto;
pub mod error;
pub mod fs;
pub mod login;
pub mod policy;
pub mod prompts;
pub mod repo;
pub mod review;
pub mod secrets;
pub mod state;
pub mod store;
pub mod template;
pub mod types;
pub mod undo;
pub mod views;
pub mod web;
pub mod webhooks;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, header};
use axum::routing::{get, post};
use serde_json::json;
use state::Shared;
use std::time::Duration;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::set_header::SetResponseHeaderLayer;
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
    // Writes may carry binaries up to MAX_BINARY_BYTES; everything else keeps a small limit.
    let fs_routes = get(fs::get)
        .put(fs::put)
        .delete(fs::delete)
        .post(fs::post)
        .layer(DefaultBodyLimit::max(types::MAX_BINARY_BYTES + 64 * 1024));
    Router::new()
        .route("/", get(admin::home))
        .route("/healthz", get(healthz))
        // agents
        .route("/fs", get(fs::get))
        .route("/fs/", get(fs::get))
        .route("/fs/{*path}", fs_routes)
        .route("/edit/{*path}", get(fs::edit))
        .route(
            "/batch",
            post(fs::batch).layer(DefaultBodyLimit::max(
                fs::BATCH_MAX_BYTES * 4 / 3 + 1024 * 1024,
            )),
        )
        .route("/changes", get(changes::changes))
        .route("/reviews/{id}/status", get(review::status))
        .route("/whoami", get(login::whoami))
        .route("/prompts/onboard", get(prompts::onboard_route))
        .route("/prompts/import", get(prompts::import_route))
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
        .route("/setup/readme", post(admin::upgrade_readme))
        .route("/import", get(admin::import_page))
        .route("/agents", get(admin::agents_page).post(admin::create_agent))
        .route("/agents/{id}/manage", get(admin::manage_agent))
        .route("/agents/{id}/contact", post(admin::set_contact))
        .route("/agents/{id}/key", post(admin::new_key))
        .route("/agents/{id}/reset", post(admin::reset_agent))
        .route("/agents/{id}/revoke", post(admin::revoke_agent))
        .route("/reviews", get(review::list))
        .route("/reviews/{id}", get(review::detail))
        .route("/reviews/{id}/approve", post(review::approve))
        .route("/reviews/{id}/reject", post(review::reject))
        .route("/undo", get(undo::page).post(undo::apply))
        .route("/bundle", get(admin::bundle_page).post(admin::bundle))
        .route("/paste", get(admin::paste_page).post(admin::paste))
        .route("/audit", get(admin::audit))
        .route("/webhooks/github", post(webhooks::github))
        .layer(DefaultBodyLimit::max(300 * 1024))
        // A handler panic becomes a normal 500 instead of a dropped connection.
        .layer(CatchPanicLayer::custom(
            |_: Box<dyn std::any::Any + Send>| {
                axum::response::IntoResponse::into_response(error::ApiError::internal(
                    "handler panicked",
                ))
            },
        ))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(90),
        ))
        // Outside the panic and timeout layers so their errors also become pages for browsers.
        .layer(axum::middleware::from_fn(web::html_errors))
        // Nothing PAS serves is ever sniffed or rendered as something else, framed, or
        // allowed to run script by default. Credential pages allow one pinned copy handler.
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(DEFAULT_CSP),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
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

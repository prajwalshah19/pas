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
pub mod mcp;
pub mod oauth;
pub mod policy;
pub mod prompts;
pub mod repo;
pub mod review;
pub mod runtime;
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
    runtime::Clock::now(&runtime::SystemClock)
}

async fn healthz(State(st): State<Shared>) -> axum::Json<serde_json::Value> {
    axum::Json(json!({
        "ok": st.store.ping().await,
        "backend": if st.github_slot.is_some() { "github" } else { "memory" },
        "setup_pending": st.needs_app_setup(),
        "backend_last_ok": st.backend.last_ok(),
    }))
}

fn agent_routes() -> Router<Shared> {
    // Writes may carry binaries up to MAX_BINARY_BYTES; everything else keeps a small limit.
    let fs_routes = get(fs::get)
        .put(fs::put)
        .layer(DefaultBodyLimit::max(types::MAX_BINARY_BYTES + 64 * 1024));
    Router::new()
        .route("/fs", get(fs::get))
        .route("/fs/", get(fs::get))
        .route("/fs/{*path}", fs_routes)
        .route("/edit/{*path}", get(fs::edit).post(fs::edit_post))
        .route(
            "/batch",
            post(fs::batch).layer(DefaultBodyLimit::max(
                fs::BATCH_MAX_BYTES * 4 / 3 + 1024 * 1024,
            )),
        )
        .route("/changes", get(changes::changes))
        .route("/reviews/pending", get(review::peer_pending))
        .route("/reviews/{id}/peer", get(review::peer_detail))
        .route("/reviews/{id}/vote", post(review::vote))
        .route("/reviews/{id}/status", get(review::status))
        .route("/whoami", get(login::whoami))
        .route("/prompts/onboard", get(prompts::onboard_route))
        .route("/prompts/import", get(prompts::import_route))
        .route("/login", get(login::login_form).post(login::login))
        .route("/logout", post(login::logout))
}

fn admin_routes() -> Router<Shared> {
    Router::new()
        .route("/", get(admin::home))
        .route("/healthz", get(healthz))
        .route("/auth/github", get(admin::github_start))
        .route("/auth/github/callback", get(admin::github_callback))
        .route("/auth/dev", get(admin::dev_login))
        .route("/setup", get(admin::setup))
        .route("/setup/github-app", get(admin::app_setup_page))
        .route("/setup/github-app/callback", get(admin::app_setup_callback))
        .route("/setup/installed", get(admin::setup_installed))
        .route("/setup/readme", post(admin::upgrade_readme))
        .route("/agents", get(admin::agents_page).post(admin::create_agent))
        .route("/agents/{id}/manage", get(admin::manage_agent))
        .route("/agents/{id}/contact", post(admin::set_contact))
        .route("/agents/{id}/key", post(admin::new_key))
        .route("/agents/{id}/reset", post(admin::reset_agent))
        .route("/agents/{id}/revoke", post(admin::revoke_agent))
        .route("/agents/{id}/undo", get(undo::page).post(undo::apply))
        .route("/reviews", get(review::list))
        .route("/reviews/{id}", get(review::detail))
        .route("/audit", get(admin::audit))
        .route("/webhooks/github", post(webhooks::github))
}

fn mcp_routes() -> Router<Shared> {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server_metadata),
        )
        .route(
            "/.well-known/openid-configuration",
            get(oauth::authorization_server_metadata),
        )
        .route("/oauth/register", post(oauth::register))
        .route(
            "/oauth/authorize",
            get(oauth::authorize_get).post(oauth::authorize_post),
        )
        .route("/oauth/token", post(oauth::token))
        .route(
            "/mcp",
            post(mcp::post_mcp)
                .get(mcp::get_mcp)
                .delete(mcp::delete_mcp)
                .options(mcp::options_mcp)
                .layer(DefaultBodyLimit::max(types::MAX_TEXT_BYTES + 256 * 1024)),
        )
}

pub fn router(st: Shared) -> Router {
    admin_routes()
        .merge(agent_routes())
        .merge(mcp_routes())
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

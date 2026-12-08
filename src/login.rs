//! Agent sign-in: a plain form that the agent's vault fills, so the model never sees the
//! password.

use crate::auth::{AGENT_SESSION_TTL, Principal};
use crate::crypto::verify_password;
use crate::error::ApiResult;
use crate::state::Shared;
use crate::types::{AgentName, OrgSlug};
use crate::views;
use crate::web::{SESSION_COOKIE, client_ip, refresh_to, removal, session_cookie};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use serde_json::json;

const LOGIN_MAX_FAILURES: i64 = 5;
const LOGIN_WINDOW: i64 = 15 * 60;

pub async fn login_form() -> Html<String> {
    Html(views::login(None).into_string())
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

fn login_error(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Html(views::login(Some(msg)).into_string()),
    )
        .into_response()
}

async fn fail_login(st: &Shared, user_key: &str, ip_key: &str) -> ApiResult<Response> {
    st.store.record_failure(user_key, LOGIN_WINDOW).await?;
    st.store.record_failure(ip_key, LOGIN_WINDOW).await?;
    Ok(login_error("Wrong username or password."))
}

pub async fn login(
    State(st): State<Shared>,
    headers: HeaderMap,
    jar: CookieJar,
    axum::Form(f): axum::Form<LoginForm>,
) -> ApiResult<Response> {
    let username = f.username.trim().to_ascii_lowercase();
    let user_key = format!("login:u:{username}");
    let ip_key = format!("login:ip:{}", client_ip(&headers));
    if st
        .store
        .throttled(&user_key, LOGIN_MAX_FAILURES, LOGIN_WINDOW)
        .await?
        || st
            .store
            .throttled(&ip_key, LOGIN_MAX_FAILURES * 4, LOGIN_WINDOW)
            .await?
    {
        return Ok(login_error(
            "Too many failed sign-ins. Wait 15 minutes and try again.",
        ));
    }

    let Some((name, slug)) = username.split_once('@') else {
        return fail_login(&st, &user_key, &ip_key).await;
    };
    let (Ok(name), Ok(slug)) = (AgentName::parse(name), OrgSlug::parse(slug)) else {
        return fail_login(&st, &user_key, &ip_key).await;
    };
    let Some(org) = st.store.org_by_slug(slug.as_str()).await? else {
        return fail_login(&st, &user_key, &ip_key).await;
    };
    let agent = st.store.agent_by_name(&org.id, name.as_str()).await?;
    let Some(agent) = agent.filter(|a| a.revoked_at.is_none()) else {
        // Spend the same time as a real check so timing doesn't reveal which agents exist.
        let _ = verify_password(
            &f.password,
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo",
        );
        return fail_login(&st, &user_key, &ip_key).await;
    };
    let Some(hash) = &agent.password_hash else {
        return fail_login(&st, &user_key, &ip_key).await;
    };
    if !verify_password(&f.password, hash) {
        return fail_login(&st, &user_key, &ip_key).await;
    }

    st.store.clear_failures(&user_key).await?;
    let s = st
        .store
        .create_session("agent", &agent.id, AGENT_SESSION_TTL, true)
        .await?;
    st.store
        .audit(
            &org.id,
            &format!("agent:{}", agent.name),
            "login",
            None,
            200,
            None,
        )
        .await;
    let jar = jar.add(session_cookie(
        s.token,
        AGENT_SESSION_TTL,
        st.cfg.secure_cookies(),
    ));
    Ok((jar, refresh_to("/fs/README.md", "Signed in.")).into_response())
}

pub async fn logout(State(st): State<Shared>, jar: CookieJar) -> ApiResult<Response> {
    if let Some(c) = jar.get(SESSION_COOKIE) {
        st.store.delete_session(c.value()).await?;
    }
    Ok((
        jar.remove(removal(SESSION_COOKIE, "/")),
        refresh_to("/", "Signed out."),
    )
        .into_response())
}

/// So agents can check who they're signed in as.
pub async fn whoami(p: Principal) -> Json<serde_json::Value> {
    Json(json!({
        "org": p.org.slug,
        "who": p.actor(),
        "protocol_version": crate::prompts::PROTOCOL_VERSION,
        "setup_complete": p.repo_ref.is_some(),
    }))
}

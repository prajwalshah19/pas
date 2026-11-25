//! Agent sign-in: a plain form that the agent's vault fills, so the model never sees the
//! password. Also device codes for agents without a vault.

use crate::auth::{AGENT_SESSION_TTL, Admin, DEVICE_TOKEN_TTL, Principal};
use crate::crypto::{decrypt, totp, verify_password};
use crate::error::{ApiError, ApiResult};
use crate::state::Shared;
use crate::types::{AgentName, OrgSlug};
use crate::views;
use crate::web::{SESSION_COOKIE, client_ip, refresh_to, removal, session_cookie};
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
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
    totp: Option<String>,
}

fn login_error(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Html(views::login(Some(msg)).into_string()),
    )
        .into_response()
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

    let generic = "Wrong username, password, or one-time code.";
    let fail = |st: Shared| {
        let (u, i) = (user_key.clone(), ip_key.clone());
        async move {
            st.store.record_failure(&u, LOGIN_WINDOW).await?;
            st.store.record_failure(&i, LOGIN_WINDOW).await?;
            Ok::<_, ApiError>(login_error(generic))
        }
    };

    let Some((name, slug)) = username.split_once('@') else {
        return fail(st.clone()).await;
    };
    let (Ok(name), Ok(slug)) = (AgentName::parse(name), OrgSlug::parse(slug)) else {
        return fail(st.clone()).await;
    };
    let Some(org) = st.store.org_by_slug(slug.as_str()).await? else {
        return fail(st.clone()).await;
    };
    let agent = st.store.agent_by_name(&org.id, name.as_str()).await?;
    let Some(agent) = agent.filter(|a| a.revoked_at.is_none()) else {
        // Spend the same time as a real check so timing doesn't reveal which agents exist.
        let _ = verify_password(
            &f.password,
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo",
        );
        return fail(st.clone()).await;
    };
    let Some(hash) = &agent.password_hash else {
        return fail(st.clone()).await;
    };
    if !verify_password(&f.password, hash) {
        return fail(st.clone()).await;
    }
    if let Some(enc) = &agent.totp_secret {
        let secret = decrypt(&st.cfg.secret_key, enc)
            .ok_or_else(|| ApiError::internal("TOTP secret undecryptable"))?;
        let code = f.totp.as_deref().unwrap_or("");
        if code.is_empty() || !totp::check(&secret, &username, code) {
            return fail(st.clone()).await;
        }
    }

    st.store.clear_failures(&user_key).await?;
    let s = st
        .store
        .create_session("agent", &agent.id, "full", AGENT_SESSION_TTL, true)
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

// ---- device codes ----

#[derive(Deserialize)]
pub struct DeviceStart {
    org: String,
    agent: String,
}

fn parse_body<T: serde::de::DeserializeOwned>(headers: &HeaderMap, body: &Bytes) -> ApiResult<T> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.contains("application/x-www-form-urlencoded") {
        serde_urlencoded::from_bytes(body).map_err(|e| ApiError::BadRequest(e.to_string()))
    } else {
        serde_json::from_slice(body)
            .map_err(|e| ApiError::BadRequest(format!("expected JSON: {e}")))
    }
}

pub async fn device_start(
    State(st): State<Shared>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let req: DeviceStart = parse_body(&headers, &body)?;
    let ip_key = format!("device:ip:{}", client_ip(&headers));
    if st.store.throttled(&ip_key, 10, 3600).await? {
        return Err(ApiError::RateLimited { retry_after: 3600 });
    }
    st.store.record_failure(&ip_key, 3600).await?;
    let slug = OrgSlug::parse(&req.org)?;
    let name = AgentName::parse(&req.agent)?;
    let org = st
        .store
        .org_by_slug(slug.as_str())
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(a) = st.store.agent_by_name(&org.id, name.as_str()).await?
        && a.revoked_at.is_some()
    {
        return Err(ApiError::Forbidden(
            "this agent's access was revoked".into(),
        ));
    }
    let (device_code, user_code) = st
        .store
        .create_device_code(&org.id, name.as_str(), 600)
        .await?;
    Ok(Json(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": format!("{}/device/approve", st.cfg.base_url),
        "expires_in": 600,
        "interval": 5,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct DeviceTokenReq {
    device_code: String,
}

pub async fn device_token(
    State(st): State<Shared>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let req: DeviceTokenReq = parse_body(&headers, &body)?;
    let d = st
        .store
        .device_by_code(&req.device_code)
        .await?
        .ok_or_else(|| ApiError::BadRequest("unknown device_code".into()))?;
    let now = crate::now();
    match d.status.as_str() {
        "used" => {
            return Err(ApiError::Gone(
                "this code was already used; ask for a new one".into(),
            ));
        }
        "denied" => return Err(ApiError::Forbidden("the admin denied this request".into())),
        _ if d.expires_at <= now => {
            return Err(ApiError::Gone(
                "this code expired; ask for a new one".into(),
            ));
        }
        "pending" => {
            if d.last_poll.is_some_and(|t| now - t < 5) {
                return Err(ApiError::SlowDown);
            }
            st.store.touch_device_poll(&d.device_code_hash).await?;
            return Err(ApiError::AuthorizationPending);
        }
        "approved" => {}
        other => return Err(ApiError::internal(format!("device status {other}"))),
    }
    let agent_id = d
        .agent_id
        .clone()
        .ok_or_else(|| ApiError::internal("approved without agent"))?;
    if !st.store.use_device_code(&d.device_code_hash).await? {
        return Err(ApiError::Gone(
            "this code was already used; ask for a new one".into(),
        ));
    }
    let s = st
        .store
        .create_session("agent", &agent_id, "device", DEVICE_TOKEN_TTL, false)
        .await?;
    st.store
        .audit(
            &d.org_id,
            &format!("agent:{}", d.agent_name),
            "device_token",
            None,
            200,
            None,
        )
        .await;
    Ok(Json(json!({ "token": format!("pdt_{}", s.token), "token_type": "Bearer", "expires_in": DEVICE_TOKEN_TTL, "scope": "read create" })).into_response())
}

pub async fn device_approve_page(
    State(st): State<Shared>,
    Admin(p): Admin,
) -> ApiResult<Html<String>> {
    let pending = st.store.pending_devices(&p.org.id).await?;
    Ok(Html(
        views::device_approve(&pending, p.csrf.as_deref().unwrap_or(""), None).into_string(),
    ))
}

#[derive(Deserialize)]
pub struct ApproveForm {
    csrf: String,
    user_code: String,
    action: String,
}

pub async fn device_approve(
    State(st): State<Shared>,
    Admin(p): Admin,
    axum::Form(f): axum::Form<ApproveForm>,
) -> ApiResult<Html<String>> {
    p.check_csrf(Some(&f.csrf))?;
    let code = f.user_code.trim().to_ascii_uppercase();
    let d = st
        .store
        .device_by_user_code(&p.org.id, &code)
        .await?
        .ok_or(ApiError::NotFound)?;
    if d.status != "pending" || d.expires_at <= crate::now() {
        return Err(ApiError::Gone("this code is no longer pending".into()));
    }
    let msg = if f.action == "approve" {
        let agent = match st.store.agent_by_name(&p.org.id, &d.agent_name).await? {
            Some(a) if a.revoked_at.is_some() => {
                return Err(ApiError::Forbidden("that agent was revoked".into()));
            }
            Some(a) => a,
            None => {
                st.store
                    .create_agent(&p.org.id, &d.agent_name, "other", None, None)
                    .await?
            }
        };
        st.store
            .set_device_status(&d.device_code_hash, "approved", Some(&agent.id))
            .await?;
        st.store
            .audit(
                &p.org.id,
                "owner",
                "device_approve",
                Some(&d.agent_name),
                200,
                None,
            )
            .await;
        format!(
            "Approved {}. It gets a 24-hour token that can read and create files.",
            d.agent_name
        )
    } else {
        st.store
            .set_device_status(&d.device_code_hash, "denied", None)
            .await?;
        st.store
            .audit(
                &p.org.id,
                "owner",
                "device_deny",
                Some(&d.agent_name),
                200,
                None,
            )
            .await;
        format!("Denied {}.", d.agent_name)
    };
    let pending = st.store.pending_devices(&p.org.id).await?;
    Ok(Html(
        views::device_approve(&pending, p.csrf.as_deref().unwrap_or(""), Some(&msg)).into_string(),
    ))
}

/// So agents can check who they're signed in as.
pub async fn whoami(p: Principal) -> Json<serde_json::Value> {
    Json(json!({
        "org": p.org.slug,
        "who": p.actor(),
        "scope": if p.scope == crate::types::Scope::Device { "device" } else { "full" },
        "setup_complete": p.org.repo().is_some(),
    }))
}

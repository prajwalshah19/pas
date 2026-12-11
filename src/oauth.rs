//! Built-in OAuth 2.1 Authorization Server for remote MCP clients (ChatGPT, Claude, Grok).
//!
//! Implements RFC 9728 (Protected Resource Metadata), RFC 8414 (Authorization Server Metadata),
//! RFC 7591 (Dynamic Client Registration), RFC 8707 (Resource Indicators), mandatory PKCE S256,
//! 60-second single-use authorization codes, 1-hour access tokens, and rotating refresh tokens
//! with family-wide reuse detection.

use crate::crypto::{ct_eq, sha256};
use crate::error::{ApiError, ApiResult};
use crate::state::Shared;
use crate::store::{NewOAuthCode, OAuthClient, Org};
use crate::types::{AgentName, normalize_agent_type};
use crate::views;
use crate::web::{SESSION_COOKIE, client_ip, oauth_return_cookie, refresh_to, see_other};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::CookieJar;
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};

pub const CODE_TTL_SECS: i64 = 60;
pub const ACCESS_TOKEN_TTL_SECS: i64 = 3600;
pub const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 86400;
const DCR_MAX_PER_WINDOW: i64 = 30;
const DCR_WINDOW_SECS: i64 = 15 * 60;

pub fn mcp_resource_url(base_url: &str) -> String {
    format!("{}/mcp", base_url.trim_end_matches('/'))
}

pub fn resource_metadata_url(base_url: &str) -> String {
    format!(
        "{}/.well-known/oauth-protected-resource",
        base_url.trim_end_matches('/')
    )
}

pub fn matches_mcp_resource(base_url: &str, resource: Option<&str>) -> bool {
    let Some(r) = resource.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let clean = r.trim_end_matches('/');
    let base = base_url.trim_end_matches('/');
    clean == base || clean == format!("{base}/mcp")
}

/// `GET /.well-known/oauth-protected-resource` (RFC 9728).
pub async fn protected_resource_metadata(State(st): State<Shared>) -> Json<Value> {
    let base = st.cfg.base_url.trim_end_matches('/');
    Json(json!({
        "resource": mcp_resource_url(base),
        "authorization_servers": [base],
        "scopes_supported": ["read", "write"],
        "bearer_methods_supported": ["header"],
    }))
}

/// `GET /.well-known/oauth-authorization-server` (RFC 8414).
pub async fn authorization_server_metadata(State(st): State<Shared>) -> Json<Value> {
    let base = st.cfg.base_url.trim_end_matches('/');
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "scopes_supported": ["read", "write"],
    }))
}

// ---- Dynamic Client Registration (RFC 7591) ----

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
}

fn validate_redirect_uri(raw: &str) -> Result<String, &'static str> {
    let u = raw.trim();
    if u.is_empty() || u.len() > 512 || u.contains('#') || u.chars().any(char::is_control) {
        return Err("invalid redirect_uri");
    }
    if let Some(rest) = u.strip_prefix("https://") {
        let host = rest.split(['/', '?', ':']).next().unwrap_or("");
        if host.is_empty() || !host.contains('.') {
            return Err("https redirect_uri must have a valid host");
        }
        return Ok(u.to_owned());
    }
    if let Some(rest) = u.strip_prefix("http://") {
        let host = rest.split(['/', '?']).next().unwrap_or("");
        let is_loopback = host == "localhost"
            || host.starts_with("localhost:")
            || host == "127.0.0.1"
            || host.starts_with("127.0.0.1:")
            || host == "[::1]"
            || host.starts_with("[::1]:");
        if is_loopback {
            return Ok(u.to_owned());
        }
    }
    Err("redirect_uri must use https:// or http://localhost / 127.0.0.1")
}

fn uri_origin(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    let authority = rest.split(['/', '?']).next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({ "error": error, "error_description": desc })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `POST /oauth/register`: Dynamic Client Registration (RFC 7591), rate-limited per IP.
pub async fn register(
    State(st): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<Response> {
    let ip_key = format!("oauth:dcr:{}", client_ip(&headers));
    if st
        .store
        .throttled(&ip_key, DCR_MAX_PER_WINDOW, DCR_WINDOW_SECS)
        .await?
    {
        return Ok(oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "too many client registrations; try again later",
        ));
    }
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 8 {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "provide 1 to 8 redirect_uris",
        ));
    }
    let mut uris = Vec::with_capacity(req.redirect_uris.len());
    for raw in &req.redirect_uris {
        match validate_redirect_uri(raw) {
            Ok(u) => uris.push(u),
            Err(msg) => {
                return Ok(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_redirect_uri",
                    msg,
                ));
            }
        }
    }
    let fallback = uri_origin(&uris[0]).unwrap_or_else(|| "MCP Client".into());
    let name: String = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&fallback)
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    st.store.record_failure(&ip_key, DCR_WINDOW_SECS).await?;
    let client = st.store.create_oauth_client(&name, &uris).await?;
    let body = json!({
        "client_id": client.client_id,
        "client_name": client.client_name,
        "redirect_uris": uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

// ---- Authorization Endpoint (/oauth/authorize) ----

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
    pub r: Option<String>,
}

fn valid_pkce_challenge(c: &str) -> bool {
    (43..=128).contains(&c.len())
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn validate_authorize_client(
    st: &Shared,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    resource: Option<&str>,
) -> ApiResult<OAuthClient> {
    let client = st
        .store
        .oauth_client(client_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("unknown client_id".into()))?;
    if !client.redirect_uri_list().iter().any(|u| u == redirect_uri) {
        return Err(ApiError::BadRequest(
            "redirect_uri does not match registered client".into(),
        ));
    }
    if !valid_pkce_challenge(code_challenge) {
        return Err(ApiError::BadRequest(
            "PKCE S256 code_challenge is required".into(),
        ));
    }
    if !matches_mcp_resource(&st.cfg.base_url, resource) {
        return Err(ApiError::BadRequest(
            "invalid resource indicator for this PAS server".into(),
        ));
    }
    Ok(client)
}

async fn load_admin_session(st: &Shared, jar: &CookieJar) -> ApiResult<Option<(Org, String)>> {
    let Some(c) = jar.get(SESSION_COOKIE) else {
        return Ok(None);
    };
    let Some(s) = st
        .store
        .session(c.value(), crate::auth::AGENT_SESSION_TTL)
        .await?
    else {
        return Ok(None);
    };
    if s.kind != "admin" {
        return Ok(None);
    }
    let Some(org) = st.store.org(&s.subject_id).await? else {
        return Ok(None);
    };
    Ok(Some((org, s.csrf)))
}

fn consent_response(markup: maud::Markup, redirect_uri: &str) -> Response {
    let origin = uri_origin(redirect_uri).unwrap_or_default();
    let csp = if origin.is_empty() {
        crate::DEFAULT_CSP.to_owned()
    } else {
        crate::DEFAULT_CSP.replace(
            "form-action 'self'",
            &format!("form-action 'self' {origin}"),
        )
    };
    let mut resp = Html(markup.into_string()).into_response();
    if let Ok(v) = HeaderValue::from_str(&csp) {
        resp.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn redirect_with_params(base: &str, params: &[(&str, &str)]) -> Response {
    let sep = if base.contains('?') { '&' } else { '?' };
    let qs: String = params
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let target = format!("{base}{sep}{qs}");
    let origin = uri_origin(base).unwrap_or_default();
    let mut resp = see_other(&target);
    if !origin.is_empty()
        && let Ok(v) = HeaderValue::from_str(&crate::DEFAULT_CSP.replace(
            "form-action 'self'",
            &format!("form-action 'self' {origin}"),
        ))
    {
        resp.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    resp
}

/// `GET /oauth/authorize`: validates PKCE/client, ensures admin sign-in, renders consent form.
pub async fn authorize_get(
    State(st): State<Shared>,
    uri: Uri,
    jar: CookieJar,
    Query(q): Query<AuthorizeQuery>,
) -> ApiResult<Response> {
    if q.response_type != "code" {
        return Err(ApiError::BadRequest("response_type must be code".into()));
    }
    if q.code_challenge_method.as_deref() != Some("S256") {
        return Err(ApiError::BadRequest(
            "code_challenge_method must be S256".into(),
        ));
    }
    let client = validate_authorize_client(
        &st,
        &q.client_id,
        &q.redirect_uri,
        &q.code_challenge,
        q.resource.as_deref(),
    )
    .await?;

    let admin = load_admin_session(&st, &jar).await?;
    let Some((org, csrf)) = admin else {
        let full = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/oauth/authorize".into());
        if q.r.is_none() {
            let sep = if full.contains('?') { '&' } else { '?' };
            return Ok(refresh_to(
                &format!("{full}{sep}r=1"),
                "Checking sign-in...",
            ));
        }
        let jar = jar.add(oauth_return_cookie(full, st.cfg.secure_cookies()));
        let login_url = if st.cfg.dev_login {
            "/auth/dev"
        } else {
            "/auth/github"
        };
        return Ok((jar, see_other(login_url)).into_response());
    };

    let agents: Vec<_> = st
        .store
        .agents(&org.id)
        .await?
        .into_iter()
        .filter(|a| a.revoked_at.is_none())
        .collect();
    let host = uri_origin(&q.redirect_uri).unwrap_or_else(|| q.redirect_uri.clone());
    let scope = q.scope.as_deref().unwrap_or("read write");
    let page = views::oauth_consent(views::OAuthConsentView {
        client_name: &client.client_name,
        client_id: &client.client_id,
        redirect_uri: &q.redirect_uri,
        redirect_host: &host,
        state: q.state.as_deref(),
        code_challenge: &q.code_challenge,
        resource: q.resource.as_deref(),
        requested_scope: scope,
        agents: &agents,
        csrf: &csrf,
        error: None,
    });
    Ok(consent_response(page, &q.redirect_uri))
}

#[derive(Deserialize)]
pub struct AuthorizeForm {
    pub csrf: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: Option<String>,
    pub resource: Option<String>,
    pub agent_id: Option<String>,
    pub new_agent_name: Option<String>,
    pub scope: Option<String>,
    pub deny_accounts: Option<String>,
    pub deny_sources: Option<String>,
    pub decision: String,
}

async fn resolve_consent_agent(
    st: &Shared,
    org: &Org,
    client_name: &str,
    form: &AuthorizeForm,
) -> ApiResult<crate::store::Agent> {
    if let Some(raw_name) = form
        .new_agent_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let name = AgentName::parse(raw_name)?;
        if let Some(existing) = st.store.agent_by_name(&org.id, name.as_str()).await? {
            if existing.revoked_at.is_some() {
                return Err(ApiError::Conflict("that agent was revoked".into()));
            }
            return Ok(existing);
        }
        let provider = normalize_agent_type(Some(client_name));
        let created = st
            .store
            .create_agent(&org.id, name.as_str(), &provider, None)
            .await?;
        st.store
            .audit(
                &org.id,
                "owner",
                "agent_create",
                Some(name.as_str()),
                200,
                None,
            )
            .await;
        return Ok(created);
    }
    let id = form
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::Unprocessable("choose an existing agent or enter a new agent name".into())
        })?;
    st.store
        .agent(id)
        .await?
        .filter(|a| a.org_id == org.id && a.revoked_at.is_none())
        .ok_or(ApiError::NotFound)
}

/// `POST /oauth/authorize`: processes owner approval/denial and redirects with a single-use code.
pub async fn authorize_post(
    State(st): State<Shared>,
    jar: CookieJar,
    axum::Form(form): axum::Form<AuthorizeForm>,
) -> ApiResult<Response> {
    let Some((org, expected_csrf)) = load_admin_session(&st, &jar).await? else {
        return Err(ApiError::Unauthorized);
    };
    if !ct_eq(form.csrf.as_bytes(), expected_csrf.as_bytes()) {
        return Err(ApiError::Forbidden("missing or wrong CSRF token".into()));
    }
    let client = validate_authorize_client(
        &st,
        &form.client_id,
        &form.redirect_uri,
        &form.code_challenge,
        form.resource.as_deref(),
    )
    .await?;

    if form.decision != "approve" {
        let mut params = vec![("error", "access_denied")];
        if let Some(s) = form.state.as_deref() {
            params.push(("state", s));
        }
        return Ok(redirect_with_params(&form.redirect_uri, &params));
    }

    let agent = resolve_consent_agent(&st, &org, &client.client_name, &form).await?;
    let scope = match form.scope.as_deref() {
        Some("read") => "read",
        _ => "read write",
    };
    let mut deny_prefixes = Vec::new();
    if form.deny_accounts.as_deref() == Some("1") {
        deny_prefixes.push("accounts/".to_owned());
    }
    if form.deny_sources.as_deref() == Some("1") {
        deny_prefixes.push("sources/".to_owned());
    }
    let code = st
        .store
        .create_oauth_code(NewOAuthCode {
            client_id: &client.client_id,
            redirect_uri: &form.redirect_uri,
            code_challenge: &form.code_challenge,
            resource: form.resource.as_deref(),
            org_id: &org.id,
            agent_id: &agent.id,
            scope,
            deny_prefixes: &deny_prefixes,
            ttl_secs: CODE_TTL_SECS,
        })
        .await?;
    st.store
        .audit(
            &org.id,
            "owner",
            "oauth_authorize",
            Some(&format!(
                "{} -> {} ({scope})",
                client.client_name, agent.name
            )),
            200,
            None,
        )
        .await;

    let mut params = vec![("code", code.as_str())];
    if let Some(s) = form.state.as_deref() {
        params.push(("state", s));
    }
    Ok(redirect_with_params(&form.redirect_uri, &params))
}

// ---- Token Endpoint (/oauth/token) ----

#[derive(Deserialize, Default)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub resource: Option<String>,
}

fn parse_token_request(headers: &HeaderMap, body: &Bytes) -> Result<TokenRequest, &'static str> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.contains("application/json") {
        serde_json::from_slice(body).map_err(|_| "malformed JSON")
    } else {
        serde_urlencoded::from_bytes(body).map_err(|_| "expected form-encoded token request")
    }
}

fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len()) {
        return false;
    }
    let digest = sha256(verifier.as_bytes());
    let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    ct_eq(computed.as_bytes(), challenge.as_bytes())
}

fn token_ok_response(access: String, refresh: String, scope: &str) -> Response {
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECS,
            "refresh_token": refresh,
            "scope": scope,
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

async fn is_agent_active(st: &Shared, agent_id: &str) -> ApiResult<bool> {
    Ok(st
        .store
        .agent(agent_id)
        .await?
        .is_some_and(|a| a.revoked_at.is_none()))
}

async fn exchange_authorization_code(st: &Shared, req: &TokenRequest) -> ApiResult<Response> {
    let (Some(code), Some(verifier), Some(redirect_uri)) = (
        req.code.as_deref(),
        req.code_verifier.as_deref(),
        req.redirect_uri.as_deref(),
    ) else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code, redirect_uri, and code_verifier are required",
        ));
    };
    let Some(row) = st.store.consume_oauth_code(code).await? else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "invalid, expired, or already used authorization code",
        ));
    };
    let client_ok = req
        .client_id
        .as_deref()
        .is_none_or(|cid| cid == row.client_id);
    if !client_ok
        || redirect_uri != row.redirect_uri
        || !verify_pkce_s256(verifier, &row.code_challenge)
    {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id, redirect_uri, or PKCE verification failed",
        ));
    }
    let resource = req.resource.as_deref().or(row.resource.as_deref());
    if !matches_mcp_resource(&st.cfg.base_url, resource)
        || (row.resource.is_some() && req.resource.is_some() && row.resource != req.resource)
    {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "resource mismatch",
        ));
    }
    if !is_agent_active(st, &row.agent_id).await? {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "agent was revoked",
        ));
    }
    let (access, refresh) = st
        .store
        .create_oauth_token_pair(
            None,
            &row.client_id,
            &row.org_id,
            &row.agent_id,
            &row.scope,
            &row.deny_prefixes,
            resource,
            ACCESS_TOKEN_TTL_SECS,
            REFRESH_TOKEN_TTL_SECS,
        )
        .await?;
    Ok(token_ok_response(access, refresh, &row.scope))
}

async fn exchange_refresh_token(st: &Shared, req: &TokenRequest) -> ApiResult<Response> {
    let Some(raw_refresh) = req.refresh_token.as_deref() else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "refresh_token is required",
        ));
    };
    let Some(row) = st.store.oauth_refresh_token(raw_refresh).await? else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "invalid refresh token",
        ));
    };
    if row.rotated_at.is_some() || row.revoked_at.is_some() {
        st.store.revoke_oauth_family(&row.family_id).await?;
        tracing::warn!(family_id = %row.family_id, agent_id = %row.agent_id, "OAuth refresh token reuse detected; family revoked");
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "refresh token reuse detected; session revoked",
        ));
    }
    if row.expires_at <= st.now()
        || req
            .client_id
            .as_deref()
            .is_some_and(|cid| cid != row.client_id)
    {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "refresh token expired or client mismatch",
        ));
    }
    if !is_agent_active(st, &row.agent_id).await?
        || !st.store.mark_refresh_rotated(raw_refresh).await?
    {
        st.store.revoke_oauth_family(&row.family_id).await?;
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "refresh token invalid or agent revoked",
        ));
    }
    let (access, refresh) = st
        .store
        .create_oauth_token_pair(
            Some(&row.family_id),
            &row.client_id,
            &row.org_id,
            &row.agent_id,
            &row.scope,
            &row.deny_prefixes,
            row.resource.as_deref(),
            ACCESS_TOKEN_TTL_SECS,
            REFRESH_TOKEN_TTL_SECS,
        )
        .await?;
    Ok(token_ok_response(access, refresh, &row.scope))
}

/// `POST /oauth/token`: exchanges an auth code (with PKCE S256) or rotates a refresh token.
pub async fn token(
    State(st): State<Shared>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let req = match parse_token_request(&headers, &body) {
        Ok(r) => r,
        Err(desc) => {
            return Ok(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                desc,
            ));
        }
    };
    match req.grant_type.as_str() {
        "authorization_code" => exchange_authorization_code(&st, &req).await,
        "refresh_token" => exchange_refresh_token(&st, &req).await,
        _ => Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grant_types: authorization_code, refresh_token",
        )),
    }
}

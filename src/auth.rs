//! Who is calling. Agents authenticate with a browser session from a vault-filled login or
//! an API key; admins with a session from GitHub sign-in. None of these are GitHub credentials.

use crate::crypto::{ct_eq, sha256};
use crate::error::ApiError;
use crate::repo::{Author, RepoRef};
use crate::state::Shared;
use crate::store::Org;
use crate::web::{SESSION_COOKIE, see_other, wants_html};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{Method, header};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;

pub const AGENT_SESSION_TTL: i64 = 30 * 86400;
pub const ADMIN_SESSION_TTL: i64 = 12 * 3600;
pub const API_KEY_TTL: i64 = 90 * 86400;

#[derive(Debug, Clone)]
pub enum Who {
    Owner,
    Agent {
        id: String,
        name: String,
        provider: String,
    },
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub org: Org,
    pub repo_ref: Option<RepoRef>,
    pub who: Who,
    /// Set when authenticated by cookie: state-changing requests must echo it.
    pub csrf: Option<String>,
}

impl Principal {
    pub fn actor(&self) -> String {
        match &self.who {
            Who::Owner => "owner".into(),
            Who::Agent { name, .. } => format!("agent:{name}"),
        }
    }

    pub fn display_name(&self) -> &str {
        match &self.who {
            Who::Owner => "owner",
            Who::Agent { name, .. } => name,
        }
    }

    /// Key for rate limits and idempotency.
    pub fn subject_id(&self) -> &str {
        match &self.who {
            Who::Owner => &self.org.id,
            Who::Agent { id, .. } => id,
        }
    }

    pub fn author(&self, host: &str) -> Author {
        let name = self.display_name().to_owned();
        Author {
            email: format!("{name}@agents.{host}"),
            name,
        }
    }

    pub fn repo(&self) -> Result<RepoRef, ApiError> {
        self.repo_ref.clone().ok_or(ApiError::SetupIncomplete)
    }

    /// For cookie-authenticated, state-changing requests: the CSRF token must match.
    pub fn check_csrf(&self, presented: Option<&str>) -> Result<(), ApiError> {
        match &self.csrf {
            None => Ok(()),
            Some(expected) => match presented {
                Some(p) if ct_eq(p.as_bytes(), expected.as_bytes()) => Ok(()),
                _ => Err(ApiError::Forbidden("missing or wrong CSRF token".into())),
            },
        }
    }
}

/// Rejection that sends browsers to the right sign-in page and API clients a JSON error.
pub struct AuthRejection {
    err: ApiError,
    html_redirect: Option<&'static str>,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        match (self.html_redirect, &self.err) {
            (Some(to), ApiError::Unauthorized) => see_other(to),
            _ => self.err.into_response(),
        }
    }
}

async fn authenticate(parts: &Parts, st: &Shared) -> Result<Principal, ApiError> {
    let auth = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if let Some(bearer) = auth.and_then(|a| a.strip_prefix("Bearer ")).map(str::trim) {
        if let Some(rest) = bearer.strip_prefix("pas_") {
            return api_key_principal(st, rest).await;
        }
        return Err(ApiError::Unauthorized);
    }
    let jar = CookieJar::from_headers(&parts.headers);
    match jar.get(SESSION_COOKIE) {
        Some(c) => session_principal(st, c.value(), true).await,
        None => Err(ApiError::Unauthorized),
    }
}

async fn api_key_principal(st: &Shared, rest: &str) -> Result<Principal, ApiError> {
    let (id, secret) = rest.split_once('_').ok_or(ApiError::Unauthorized)?;
    let key = st.store.api_key(id).await?.ok_or(ApiError::Unauthorized)?;
    if !ct_eq(&sha256(secret.as_bytes()), &key.secret_hash) {
        return Err(ApiError::Unauthorized);
    }
    if key.revoked_at.is_some() {
        return Err(ApiError::Forbidden("this API key was revoked".into()));
    }
    if key.expires_at <= crate::now() {
        return Err(ApiError::Unauthorized);
    }
    agent_principal(st, &key.agent_id, None).await
}

async fn session_principal(
    st: &Shared,
    token: &str,
    via_cookie: bool,
) -> Result<Principal, ApiError> {
    let s = st
        .store
        .session(token, AGENT_SESSION_TTL)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let csrf = via_cookie.then(|| s.csrf.clone());
    match s.kind.as_str() {
        "agent" if via_cookie => agent_principal(st, &s.subject_id, csrf).await,
        "admin" if via_cookie => {
            let org = st
                .store
                .org(&s.subject_id)
                .await?
                .ok_or(ApiError::Unauthorized)?;
            let repo_ref = org.repo_with_key(&st.cfg.secret_key);
            Ok(Principal {
                org,
                repo_ref,
                who: Who::Owner,
                csrf,
            })
        }
        _ => Err(ApiError::Unauthorized),
    }
}

async fn agent_principal(
    st: &Shared,
    agent_id: &str,
    csrf: Option<String>,
) -> Result<Principal, ApiError> {
    let agent = st
        .store
        .agent(agent_id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if agent.revoked_at.is_some() {
        return Err(ApiError::Forbidden(
            "this agent's access was revoked".into(),
        ));
    }
    let org = st
        .store
        .org(&agent.org_id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let repo_ref = org.repo_with_key(&st.cfg.secret_key);
    Ok(Principal {
        org,
        repo_ref,
        who: Who::Agent {
            id: agent.id,
            name: agent.name,
            provider: agent.provider,
        },
        csrf,
    })
}

impl FromRequestParts<Shared> for Principal {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, st: &Shared) -> Result<Self, Self::Rejection> {
        let browser_get = parts.method == Method::GET && wants_html(&parts.headers);
        authenticate(parts, st).await.map_err(|err| AuthRejection {
            err,
            html_redirect: browser_get.then_some("/login"),
        })
    }
}

/// The org's admin, signed in with GitHub (cookie session only).
pub struct Admin(pub Principal);

impl FromRequestParts<Shared> for Admin {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, st: &Shared) -> Result<Self, Self::Rejection> {
        let browser = wants_html(&parts.headers) || parts.method == Method::POST;
        let reject = |err| AuthRejection {
            err,
            html_redirect: browser.then_some("/"),
        };
        let p = authenticate(parts, st).await.map_err(reject)?;
        match p.who {
            Who::Owner => Ok(Admin(p)),
            Who::Agent { .. } => Err(reject(ApiError::Forbidden("admin only".into()))),
        }
    }
}

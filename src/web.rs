//! HTTP helpers: content negotiation, cookies, client IP, redirects.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, SameSite};

pub const SESSION_COOKIE: &str = "pas_session";
pub const OAUTH_COOKIE: &str = "pas_oauth";
pub const OAUTH_RETURN_COOKIE: &str = "pas_oauth_return";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fmt {
    Json,
    Html,
    Text,
}

/// `?format=json` or `Accept: application/json` → JSON; a browser's `Accept: text/html` → HTML;
/// anything else (curl's `*/*`) → plain text.
pub fn negotiate(headers: &HeaderMap, format: Option<&str>) -> Fmt {
    if format == Some("json") {
        return Fmt::Json;
    }
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if accept.contains("application/json") {
        Fmt::Json
    } else if accept.contains("text/html") {
        Fmt::Html
    } else {
        Fmt::Text
    }
}

pub fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("text/html")
}

pub fn client_ip(headers: &HeaderMap) -> String {
    let h = |k: &str| {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    h("cf-connecting-ip")
        .or_else(|| h("x-forwarded-for").and_then(|v| v.split(',').next()))
        .unwrap_or("local")
        .to_owned()
}

pub fn session_cookie(value: String, max_age_secs: i64, secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, value))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(time_duration(max_age_secs))
        .build()
}

/// The OAuth state cookie must survive GitHub's cross-site redirect back, so it's Lax.
pub fn oauth_cookie(value: String, secure: bool) -> Cookie<'static> {
    Cookie::build((OAUTH_COOKIE, value))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .path("/auth/github")
        .max_age(time_duration(600))
        .build()
}

/// Stores an internal `/oauth/authorize?...` return path across GitHub or dev admin sign-in.
pub fn oauth_return_cookie(value: String, secure: bool) -> Cookie<'static> {
    Cookie::build((OAUTH_RETURN_COOKIE, value))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(time_duration(600))
        .build()
}

/// Only allows returning to an internal `/oauth/authorize?...` path (never an open redirect).
pub fn safe_oauth_return(raw: Option<&str>) -> Option<String> {
    let s = raw?;
    if s.starts_with("/oauth/authorize?") && !s.starts_with("//") && !s.contains(['\r', '\n']) {
        Some(s.to_owned())
    } else {
        None
    }
}

pub fn removal(name: &'static str, path: &'static str) -> Cookie<'static> {
    Cookie::build((name, ""))
        .path(path)
        .max_age(time_duration(0))
        .build()
}

fn time_duration(secs: i64) -> time::Duration {
    time::Duration::seconds(secs)
}

pub fn see_other(to: &str) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

/// After a cross-site redirect (GitHub → us), SameSite=Strict cookies aren't sent on the
/// next navigation in the same redirect chain. A same-site page refresh fixes that.
pub fn refresh_to(to: &str, message: &str) -> Response {
    let page = maud::html! {
        (maud::DOCTYPE)
        html { head { meta http-equiv="refresh" content=(format!("0; url={to}")); title { "PAS" } }
        body { p { (message) " " a href=(to) { "Continue" } } } }
    };
    Html(page.into_string()).into_response()
}

pub fn with_cursor(mut resp: Response, cursor: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(cursor) {
        resp.headers_mut().insert("x-cursor", v);
    }
    resp
}

pub fn text(body: String, content_type: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

/// Parse `If-Match: "sha"` (quotes and W/ optional).
pub fn if_match(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::IF_MATCH)?.to_str().ok()?.trim();
    let v = v.trim_start_matches("W/").trim_matches('"').trim();
    (!v.is_empty() && v != "*").then(|| v.to_owned())
}

pub fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// Browsers (form posts, links) get errors as a readable page instead of raw JSON or text.
/// API clients (`Accept: application/json`, `?format=json`, curl's `*/*`) keep the body as is.
/// Covers `ApiError`s and axum's own rejections (bad form, wrong method, body too large).
pub async fn html_errors(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let browser = negotiate(req.headers(), None) == Fmt::Html
        && !req.uri().query().is_some_and(|q| q.contains("format=json"));
    let back = back_link(req.method(), req.uri().path());
    let resp = next.run(req).await;
    let status = resp.status();
    if !browser || !(status.is_client_error() || status.is_server_error()) {
        return resp;
    }
    let ctype = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ctype.starts_with("text/html") || ctype.starts_with("application/octet-stream") {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .unwrap_or_default();
    let (code, message) = match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(v) if v["error"].is_object() => (
            v["error"]["code"].as_str().unwrap_or("error").to_owned(),
            v["error"]["message"].as_str().unwrap_or("").to_owned(),
        ),
        _ => (
            "error".to_owned(),
            String::from_utf8_lossy(&bytes).trim().to_owned(),
        ),
    };
    let message = if message.is_empty() {
        status
            .canonical_reason()
            .unwrap_or("Something went wrong")
            .to_owned()
    } else {
        message
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    // A lapsed session on a form post: send them to sign in rather than back to the form.
    let back = if status == StatusCode::UNAUTHORIZED {
        "/login".to_owned()
    } else {
        back
    };
    let page = crate::views::error_page(status.as_u16(), &code, &message, &back);
    (parts, Html(page.into_string())).into_response()
}

/// Where "Back" goes after a failed request: the page whose form posted here.
fn back_link(method: &axum::http::Method, path: &str) -> String {
    if path.starts_with("/agents") {
        return "/agents".into();
    }
    if let Some(p) = path.strip_prefix("/fs/")
        && *method != axum::http::Method::GET
    {
        return format!("/edit/{p}");
    }
    match path {
        "/login" | "/audit" | "/reviews" => path.into(),
        _ => "/".into(),
    }
}

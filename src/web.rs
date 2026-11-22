//! HTTP helpers: content negotiation, cookies, client IP, redirects.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, SameSite};

pub const SESSION_COOKIE: &str = "pas_session";
pub const OAUTH_COOKIE: &str = "pas_oauth";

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

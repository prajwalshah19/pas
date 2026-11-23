//! One error type for the whole relay. Every variant maps to a status code and a
//! stable `code` string, matching the error table in the agent README.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("not signed in")]
    Unauthorized,
    #[error("{0}")]
    Forbidden(String),
    #[error("not found")]
    NotFound,
    /// The file changed since the agent read it. Carries the current version.
    #[error("file changed since you read it")]
    PreconditionFailed {
        sha: Option<String>,
        content: Option<String>,
    },
    #[error("{0}")]
    Conflict(String),
    #[error("cursor is not in this memory's history; sync again without a cursor")]
    CursorInvalid,
    #[error("too large: {0}")]
    TooLarge(String),
    #[error("invalid path: {0}")]
    BadPath(String),
    #[error("files need an extension, like .md, .tex, or .pdf")]
    BadFileType,
    /// A write that looks like it contains a credential. Never echoes the value.
    #[error(
        "refused: this looks like it contains {kind} (line {line}). Credentials never go in memory; write [redacted: <what it is> — in your vault] instead"
    )]
    SecretDetected { kind: String, line: usize },
    #[error("{0}")]
    Unprocessable(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("too many requests")]
    RateLimited { retry_after: u64 },
    #[error("server or GitHub busy")]
    Busy { retry_after: u64 },
    #[error("authorization pending")]
    AuthorizationPending,
    #[error("polling too fast")]
    SlowDown,
    #[error("{0}")]
    Gone(String),
    #[error("memory is not set up yet; the admin needs to finish setup")]
    SetupIncomplete,
    #[error("internal error")]
    Internal(String),
}

impl ApiError {
    fn status_and_code(&self) -> (StatusCode, &'static str) {
        use ApiError::*;
        match self {
            Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            NotFound => (StatusCode::NOT_FOUND, "not_found"),
            PreconditionFailed { .. } => (StatusCode::PRECONDITION_FAILED, "precondition_failed"),
            Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            CursorInvalid => (StatusCode::CONFLICT, "cursor_invalid"),
            TooLarge(_) => (StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
            BadPath(_) => (StatusCode::UNPROCESSABLE_ENTITY, "bad_path"),
            BadFileType => (StatusCode::UNPROCESSABLE_ENTITY, "bad_file_type"),
            SecretDetected { .. } => (StatusCode::UNPROCESSABLE_ENTITY, "secret_detected"),
            Unprocessable(_) => (StatusCode::UNPROCESSABLE_ENTITY, "unprocessable"),
            BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            RateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            Busy { .. } => (StatusCode::SERVICE_UNAVAILABLE, "busy"),
            AuthorizationPending => (StatusCode::PRECONDITION_REQUIRED, "authorization_pending"),
            SlowDown => (StatusCode::TOO_MANY_REQUESTS, "slow_down"),
            Gone(_) => (StatusCode::GONE, "expired_token"),
            SetupIncomplete => (StatusCode::CONFLICT, "setup_incomplete"),
            Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        }
    }

    pub fn status(&self) -> StatusCode {
        self.status_and_code().0
    }

    pub fn internal(e: impl std::fmt::Display) -> Self {
        ApiError::Internal(e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        if let ApiError::Internal(detail) = &self {
            tracing::error!(%detail, "internal error");
        }
        let mut body = json!({ "error": { "code": code, "message": self.to_string() } });
        let retry_after = match &self {
            ApiError::RateLimited { retry_after } | ApiError::Busy { retry_after } => {
                Some(*retry_after)
            }
            ApiError::SlowDown => Some(5),
            _ => None,
        };
        if let Some(s) = retry_after {
            body["error"]["retry_after"] = json!(s);
        }
        if let ApiError::PreconditionFailed { sha, content } = &self {
            body["error"]["current"] = json!({ "sha": sha, "content": content });
        }
        let mut resp = (status, axum::Json(body)).into_response();
        if let Some(s) = retry_after {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(s));
        }
        if let ApiError::PreconditionFailed { sha: Some(sha), .. } = &self
            && let Ok(v) = HeaderValue::from_str(&format!("\"{sha}\""))
        {
            resp.headers_mut().insert(header::ETAG, v);
        }
        resp
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::Internal(format!("db: {e}"))
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

//! `POST /webhooks/github`: keep cached heads fresh and notice uninstalls.

use crate::crypto::verify_github_signature;
use crate::error::{ApiError, ApiResult};
use crate::state::Shared;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use serde_json::Value;

pub async fn github(
    State(st): State<Shared>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let gh = st.github.as_ref().ok_or(ApiError::NotFound)?;
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !verify_github_signature(&gh.config().webhook_secret, &body, sig) {
        return Err(ApiError::Unauthorized);
    }
    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let v: Value =
        serde_json::from_slice(&body).map_err(|_| ApiError::BadRequest("bad JSON".into()))?;
    match event {
        "push" => {
            if let Some(id) = v["repository"]["id"].as_i64() {
                st.backend.invalidate(id);
            }
        }
        "installation" => {
            if matches!(v["action"].as_str(), Some("deleted") | Some("suspend"))
                && let Some(id) = v["installation"]["id"].as_i64()
            {
                st.store.clear_installation(id).await?;
                tracing::info!(installation = id, "installation removed");
            }
        }
        "installation_repositories" => {
            for r in v["repositories_removed"]
                .as_array()
                .map(|a| a.as_slice())
                .unwrap_or_default()
            {
                if let Some(id) = r["id"].as_i64() {
                    st.store.clear_repo(id).await?;
                }
            }
        }
        _ => {}
    }
    Ok(StatusCode::NO_CONTENT)
}

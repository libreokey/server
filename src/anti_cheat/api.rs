//! Authenticated HTTP REST endpoint for online match telemetry ingestion (`POST /api/v1/telemetry/match`).
//!
//! Security & privacy contract:
//! - Requires a valid `Authorization: Bearer <session_token>` header (`401 Unauthorized` otherwise).
//! - Validates `OnlineMatchTelemetryBatch` schema version (`TELEMETRY_SCHEMA_VERSION`), non-empty
//!   identifiers, monotonic turn windows, and finite statistical summaries (`400 Bad Request` on
//!   violation).
//! - Silently skips batches referencing a live [`TableKind::FriendTable`] so private friend rooms
//!   are never penalized.
//! - Always returns a neutral `202 Accepted` JSON body (`{ "accepted": true }`) on valid batches —
//!   never leaking trust scores, anomaly detections, or Shadow Queue pool transitions to clients.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header::AUTHORIZATION};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use libreokey_protocol::TableKind;
use libreokey_telemetry::OnlineMatchTelemetryBatch;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::anti_cheat::shadow_queue::ShadowQueueError;
use crate::app::AppState;
use crate::auth::{AccountRecord, BearerAuthError};

/// Neutral acknowledgement returned by `POST /api/v1/telemetry/match`.
///
/// Intentionally omits all trust-score and Shadow Queue fields so Shadow Queue placement remains
/// completely silent to clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryIngestResponse {
    /// Always `true` when the telemetry batch passed schema validation and was accepted.
    pub accepted: bool,
}

/// Structured JSON error body returned on invalid requests or authentication failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryApiErrorBody {
    /// Machine-readable snake_case error code.
    pub error: String,
    /// Human-readable error message.
    pub message: String,
}

/// Typed HTTP error returned by telemetry ingestion handlers.
#[derive(Debug)]
pub struct TelemetryApiError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Structured JSON error body.
    pub body: TelemetryApiErrorBody,
}

impl TelemetryApiError {
    fn new(status: StatusCode, error: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            body: TelemetryApiErrorBody {
                error: error.into(),
                message: message.into(),
            },
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    fn bad_request(error: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, error, message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }
}

impl IntoResponse for TelemetryApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

/// Builds the Axum [`Router`] exposing `POST /api/v1/telemetry/match`.
pub fn telemetry_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/telemetry/match",
        post(ingest_match_telemetry_handler),
    )
}

async fn ingest_match_telemetry_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Result<(StatusCode, Json<TelemetryIngestResponse>), TelemetryApiError> {
    let account = authenticate_bearer(&state, &headers).await?;

    let batch = OnlineMatchTelemetryBatch::from_json(&body).map_err(|err| {
        TelemetryApiError::bad_request("invalid_telemetry_batch", err.to_string())
    })?;

    // Private friend rooms are excluded from anti-cheat telemetry scoring.
    if state.matches().table_kind_of(&batch.table_id) == Some(TableKind::FriendTable) {
        return Ok((
            StatusCode::ACCEPTED,
            Json(TelemetryIngestResponse { accepted: true }),
        ));
    }

    if let Err(err) = state
        .shadow_queue()
        .ingest_telemetry_batch(account.id, &batch, Utc::now())
        .await
    {
        match err {
            ShadowQueueError::InvalidTelemetry(te) => {
                return Err(TelemetryApiError::bad_request(
                    "invalid_telemetry_batch",
                    te.to_string(),
                ));
            }
            other => {
                warn!(
                    account_id = %account.id,
                    error = %other,
                    "failed processing online match telemetry batch"
                );
                return Err(TelemetryApiError::internal(
                    "failed processing telemetry batch",
                ));
            }
        }
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(TelemetryIngestResponse { accepted: true }),
    ))
}

async fn authenticate_bearer(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AccountRecord, TelemetryApiError> {
    let raw_header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| TelemetryApiError::unauthorized("missing Authorization: Bearer token"))?;

    let token = raw_header
        .strip_prefix("Bearer ")
        .or_else(|| raw_header.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| TelemetryApiError::unauthorized("expected Authorization: Bearer <token>"))?;

    state
        .auth()
        .authenticate_bearer_token(token)
        .await
        .map(|(account, _session)| account)
        .map_err(|err| match err {
            BearerAuthError::Unauthorized => {
                TelemetryApiError::unauthorized("invalid or expired session token")
            }
            BearerAuthError::Store(store_err) => {
                warn!(error = %store_err, "failed authenticating bearer token for telemetry");
                TelemetryApiError::internal("authentication service error")
            }
        })
}

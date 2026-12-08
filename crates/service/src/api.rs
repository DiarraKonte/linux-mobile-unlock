use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use lmu_protocol::{
    b64_encode,
    wire::{ChallengeRequest, ChallengeResponse, VerificationResponse, VerifyRequest},
    PROTOCOL_VERSION,
};
use serde::Serialize;
use serde_json::json;

use crate::{AppState, ServiceError};

/// Toute requête au-delà de cette taille est refusée par Axum (413).
pub const MAX_BODY_BYTES: usize = 8 * 1024;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/challenges", post(create_challenge))
        .route("/v1/verifications", post(verify))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
    service: &'static str,
    stage: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        service: "linux-mobile-unlock",
        stage: "jalon-1",
    })
}

async fn create_challenge(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, ApiError> {
    let issued = state.issue_challenge(&request.device_id, &request.target)?;
    Ok(Json(ChallengeResponse {
        protocol_version: PROTOCOL_VERSION,
        challenge_id: issued.challenge_id,
        transcript_b64: b64_encode(&issued.transcript),
        host_id: state.host_id_hex(),
        device_id: issued.device_id,
        purpose: "unlock".to_owned(),
        target: issued.target,
        issued_at: issued.issued_at,
        expires_at: issued.expires_at,
        signature_algorithm: "ECDSA_P256_SHA256_DER".to_owned(),
    }))
}

async fn verify(
    State(state): State<Arc<AppState>>,
    Json(request): Json<VerifyRequest>,
) -> Result<Json<VerificationResponse>, ApiError> {
    let authorization = state.verify_response(&request.challenge_id, &request.signature)?;
    Ok(Json(VerificationResponse {
        authorized: true,
        authorization_id: authorization.authorization_id,
        device_id: authorization.device_id,
        target: authorization.target,
        decided_at: authorization.decided_at,
    }))
}

/// Erreur JSON stable ; les refus métier ne renvoient jamais 2xx.
struct ApiError(ServiceError);

impl From<ServiceError> for ApiError {
    fn from(error: ServiceError) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = Json(json!({
            "authorized": false,
            "error": self.0.code(),
            "message": self.0.to_string(),
        }));
        if status.is_server_error() {
            tracing::error!(error = %self.0, "erreur interne");
        }
        (status, body).into_response()
    }
}

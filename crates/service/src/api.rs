use std::{sync::Arc, time::Duration};

use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use lmu_protocol::{
    b64_encode,
    wire::{
        ChallengeRequest, ChallengeResponse, IdentityResponse, PairingProposeRequest,
        PairingStatusRequest, PairingStatusResponse, UnlockChallengeResponse, UnlockRequest,
        UnlockStatusRequest, UnlockStatusResponse, UnlockVerifyRequest, UnlockVerifyResponse,
        VerificationResponse, VerifyRequest,
    },
    PROTOCOL_VERSION, UNLOCK_VERSION,
};
use serde::Serialize;
use serde_json::json;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::{AppState, ServiceError};

/// Toute requête au-delà de cette taille est refusée par Axum (413).
pub const MAX_BODY_BYTES: usize = 8 * 1024;
/// Borne globale de requêtes simultanées, y compris en mode LAN.
pub const MAX_CONCURRENT_REQUESTS: usize = 64;
/// Une requête lente ne doit pas monopoliser une connexion TLS.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/identity", get(identity))
        .route("/v1/challenges", post(create_challenge))
        .route("/v1/verifications", post(verify))
        .route("/v1/pairing/propose", post(propose_pairing))
        .route("/v1/pairing/status", post(pairing_status))
        .route("/v1/unlock/request", post(request_unlock))
        .route("/v1/unlock/verify", post(verify_unlock))
        .route("/v1/unlock/status", post(unlock_status))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(ConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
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
        stage: "jalon-3",
    })
}

async fn identity(State(state): State<Arc<AppState>>) -> Json<IdentityResponse> {
    Json(IdentityResponse {
        protocol_version: PROTOCOL_VERSION,
        host_id: state.host_id_hex(),
        stage: "jalon-3".to_owned(),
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

async fn propose_pairing(
    State(state): State<Arc<AppState>>,
    Json(request): Json<PairingProposeRequest>,
) -> Result<Json<PairingStatusResponse>, ApiError> {
    Ok(Json(state.propose_pairing(request)?))
}

async fn pairing_status(
    State(state): State<Arc<AppState>>,
    Json(request): Json<PairingStatusRequest>,
) -> Result<Json<PairingStatusResponse>, ApiError> {
    Ok(Json(state.pairing_status_for_phone(
        &request.pairing_id,
        &request.secret,
    )?))
}

async fn request_unlock(
    State(state): State<Arc<AppState>>,
    Json(request): Json<UnlockRequest>,
) -> Result<Json<UnlockChallengeResponse>, ApiError> {
    let issued = state.request_unlock(&request.device_id)?;
    Ok(Json(UnlockChallengeResponse {
        protocol_version: UNLOCK_VERSION,
        challenge_id: issued.challenge_id,
        transcript_b64: b64_encode(&issued.transcript),
        host_id: state.host_id_hex(),
        host_name: state.host_name().to_owned(),
        device_id: issued.device_id,
        user: issued.user,
        lock_id: issued.lock_id,
        boot_id: issued.boot_id,
        issued_at: issued.issued_at,
        expires_at: issued.expires_at,
        signature_algorithm: "ECDSA_P256_SHA256_DER".to_owned(),
    }))
}

async fn verify_unlock(
    State(state): State<Arc<AppState>>,
    Json(request): Json<UnlockVerifyRequest>,
) -> Result<Json<UnlockVerifyResponse>, ApiError> {
    let authorization = state.verify_unlock(&request.challenge_id, &request.signature)?;
    Ok(Json(UnlockVerifyResponse {
        accepted: true,
        unlock_id: authorization.unlock_id,
        state: "proof_accepted_waiting_pc".to_owned(),
        confirmation_required: true,
        expires_at: authorization.expires_at,
    }))
}

async fn unlock_status(
    State(state): State<Arc<AppState>>,
    Json(request): Json<UnlockStatusRequest>,
) -> Result<Json<UnlockStatusResponse>, ApiError> {
    let status = state.unlock_status(&request.unlock_id)?;
    Ok(Json(UnlockStatusResponse {
        state: status.state.to_owned(),
        unlock_id: request.unlock_id,
        expires_at: status.expires_at,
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

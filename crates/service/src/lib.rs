//! Service local du jalon 1 : registre d'appareils, challenges à usage unique
//! et vérification ECDSA P-256. L'autorisation produite est une décision de
//! test : elle n'appelle ni PAM ni Hyprlock.

pub mod admin;
pub mod api;
pub mod app;
pub mod challenges;
pub mod config;
pub mod fsutil;
pub mod store;

pub use app::AppState;
pub use config::Config;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("appareil inconnu")]
    UnknownDevice,
    #[error("appareil révoqué")]
    RevokedDevice,
    #[error("device_id invalide")]
    InvalidDeviceId,
    #[error("target invalide")]
    InvalidTarget,
    #[error("libellé invalide")]
    InvalidLabel,
    #[error("clé publique invalide")]
    InvalidPublicKey,
    #[error("challenge inconnu ou déjà consommé")]
    UnknownChallenge,
    #[error("challenge expiré")]
    ChallengeExpired,
    #[error("signature invalide")]
    InvalidSignature,
    #[error("signature malformée")]
    MalformedSignature,
    #[error("trop de challenges en attente")]
    TooManyChallenges,
    #[error("état local corrompu : {0}")]
    CorruptState(String),
    #[error("erreur interne")]
    Internal,
    #[error("entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
}

impl ServiceError {
    /// Code stable utilisé dans les réponses JSON et la documentation.
    pub fn code(&self) -> &'static str {
        match self {
            ServiceError::UnknownDevice => "unknown_device",
            ServiceError::RevokedDevice => "revoked_device",
            ServiceError::InvalidDeviceId => "invalid_device_id",
            ServiceError::InvalidTarget => "invalid_target",
            ServiceError::InvalidLabel => "invalid_label",
            ServiceError::InvalidPublicKey => "invalid_public_key",
            ServiceError::UnknownChallenge => "unknown_challenge",
            ServiceError::ChallengeExpired => "challenge_expired",
            ServiceError::InvalidSignature => "invalid_signature",
            ServiceError::MalformedSignature => "malformed_signature",
            ServiceError::TooManyChallenges => "too_many_challenges",
            ServiceError::CorruptState(_) => "corrupt_state",
            ServiceError::Internal => "internal",
            ServiceError::Io(_) => "io_error",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            ServiceError::InvalidDeviceId
            | ServiceError::InvalidTarget
            | ServiceError::InvalidLabel
            | ServiceError::InvalidPublicKey
            | ServiceError::MalformedSignature => 400,
            ServiceError::InvalidSignature => 401,
            ServiceError::RevokedDevice => 403,
            ServiceError::UnknownDevice | ServiceError::UnknownChallenge => 404,
            ServiceError::ChallengeExpired => 410,
            ServiceError::TooManyChallenges => 429,
            ServiceError::CorruptState(_) | ServiceError::Internal | ServiceError::Io(_) => 500,
        }
    }
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

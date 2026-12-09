//! Service local du jalon 1 : registre d'appareils, challenges à usage unique
//! et vérification ECDSA P-256. L'autorisation produite est une décision de
//! test : elle n'appelle ni PAM ni Hyprlock.

pub mod admin;
pub mod api;
pub mod app;
pub mod challenges;
pub mod config;
pub mod fsutil;
pub mod pairing;
pub mod pam;
pub mod process;
pub mod store;
pub mod unlock;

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
    #[error("association indisponible : le service doit tourner en mode LAN avec TLS")]
    PairingUnavailable,
    #[error("session d'association inconnue")]
    PairingNotFound,
    #[error("session d'association expirée")]
    PairingExpired,
    #[error("secret d'association déjà utilisé")]
    PairingAlreadyUsed,
    #[error("secret d'association incorrect")]
    PairingSecretMismatch,
    #[error("aucune proposition à confirmer")]
    PairingNotPending,
    #[error("la proposition ne correspond pas à la clé confirmée")]
    PairingProposalMismatch,
    #[error("trop de sessions d'association en attente")]
    TooManyPairings,
    #[error("aucune instance de verrouillage active pour cet utilisateur")]
    NoLockInstance,
    #[error("plusieurs instances de verrouillage actives : choisir explicitement")]
    AmbiguousLockInstance,
    #[error("demande de déverrouillage inconnue")]
    UnknownUnlock,
    #[error("demande de déverrouillage expirée")]
    UnlockExpired,
    #[error("un grant est déjà en attente pour cette instance")]
    GrantAlreadyPending,
    #[error("aucun grant PAM disponible")]
    GrantNotReady,
    #[error("grant PAM expiré")]
    GrantExpired,
    #[error("grant PAM déjà consommé")]
    GrantAlreadyConsumed,
    #[error("instance de verrouillage inconnue")]
    UnknownLockInstance,
    #[error("le pair n'est pas l'instance de verrouillage enregistrée")]
    WrongLockInstance,
    #[error("l'instance de verrouillage n'existe plus")]
    LockGone,
    #[error("processus appelant illisible")]
    ProcessUnavailable,
    #[error("appareil sans utilisateur associé : réassociation requise")]
    DeviceNotPairedWithUser,
    #[error("utilisateur invalide")]
    InvalidUser,
    #[error("identifiant d'instance invalide")]
    InvalidLockId,
    #[error("boot_id invalide")]
    InvalidBootId,
    #[error("message d'association invalide")]
    InvalidPairingRequest,
    #[error("message de déverrouillage invalide")]
    InvalidUnlockRequest,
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
            ServiceError::PairingUnavailable => "pairing_unavailable",
            ServiceError::PairingNotFound => "pairing_not_found",
            ServiceError::PairingExpired => "pairing_expired",
            ServiceError::PairingAlreadyUsed => "pairing_already_used",
            ServiceError::PairingSecretMismatch => "pairing_secret_mismatch",
            ServiceError::PairingNotPending => "pairing_not_pending",
            ServiceError::PairingProposalMismatch => "pairing_proposal_mismatch",
            ServiceError::TooManyPairings => "too_many_pairings",
            ServiceError::NoLockInstance => "no_lock_instance",
            ServiceError::AmbiguousLockInstance => "ambiguous_lock_instance",
            ServiceError::UnknownUnlock => "unknown_unlock",
            ServiceError::UnlockExpired => "unlock_expired",
            ServiceError::GrantAlreadyPending => "grant_already_pending",
            ServiceError::GrantNotReady => "grant_not_ready",
            ServiceError::GrantExpired => "grant_expired",
            ServiceError::GrantAlreadyConsumed => "grant_already_consumed",
            ServiceError::UnknownLockInstance => "unknown_lock_instance",
            ServiceError::WrongLockInstance => "wrong_lock_instance",
            ServiceError::LockGone => "lock_gone",
            ServiceError::ProcessUnavailable => "process_unavailable",
            ServiceError::DeviceNotPairedWithUser => "device_not_paired_with_user",
            ServiceError::InvalidUser => "invalid_user",
            ServiceError::InvalidLockId => "invalid_lock_id",
            ServiceError::InvalidBootId => "invalid_boot_id",
            ServiceError::InvalidPairingRequest => "invalid_pairing_request",
            ServiceError::InvalidUnlockRequest => "invalid_unlock_request",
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
            | ServiceError::MalformedSignature
            | ServiceError::InvalidUser
            | ServiceError::InvalidLockId
            | ServiceError::InvalidBootId
            | ServiceError::InvalidPairingRequest
            | ServiceError::InvalidUnlockRequest => 400,
            ServiceError::InvalidSignature | ServiceError::PairingSecretMismatch => 401,
            ServiceError::RevokedDevice | ServiceError::WrongLockInstance => 403,
            ServiceError::UnknownDevice
            | ServiceError::UnknownChallenge
            | ServiceError::PairingNotFound
            | ServiceError::UnknownUnlock
            | ServiceError::UnknownLockInstance => 404,
            ServiceError::ChallengeExpired
            | ServiceError::PairingExpired
            | ServiceError::UnlockExpired
            | ServiceError::GrantExpired
            | ServiceError::LockGone => 410,
            ServiceError::PairingAlreadyUsed
            | ServiceError::PairingNotPending
            | ServiceError::PairingProposalMismatch
            | ServiceError::NoLockInstance
            | ServiceError::AmbiguousLockInstance
            | ServiceError::GrantAlreadyPending
            | ServiceError::GrantNotReady
            | ServiceError::GrantAlreadyConsumed
            | ServiceError::DeviceNotPairedWithUser => 409,
            ServiceError::TooManyChallenges | ServiceError::TooManyPairings => 429,
            ServiceError::PairingUnavailable | ServiceError::ProcessUnavailable => 503,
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

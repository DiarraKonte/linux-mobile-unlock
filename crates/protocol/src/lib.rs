//! Protocole et primitives cryptographiques du projet Linux Mobile Unlock.
//!
//! Le message signé est un transcript binaire à disposition fixe (voir
//! [`Transcript`]). JSON ne sert qu'au transport HTTP : aucun octet signé ne
//! dépend d'un ordre de champs implicite.
//!
//! Formats :
//! - clé publique : point SEC1 non compressé, 65 octets, encodé en base64url ;
//! - signature : ECDSA P-256 / SHA-256, DER, encodée en base64url ;
//! - nonce : 32 octets aléatoires.

mod crypto;
mod encoding;
pub mod pairing;
mod transcript;
pub mod unlock;
pub mod wire;

pub use crypto::{
    device_id_for, fingerprint, generate_signing_key, public_key_b64_to_verifying_key,
    random_bytes, random_host_id, random_nonce, sign_transcript, signature_from_b64,
    signature_to_b64, signing_key_from_b64, signing_key_to_b64, verify_transcript,
    verifying_key_to_b64,
};
pub use encoding::{b64_decode, b64_encode, hex_decode, hex_encode};
pub use pairing::{
    decode_pairing_id, decode_pairing_secret, pairing_secret_hash, random_pairing_id,
    random_pairing_secret, valid_device_name, valid_pairing_id, valid_pairing_secret,
    PairingTranscript, PAIRING_ID_LEN, PAIRING_SECRET_LEN, PAIRING_VERSION,
};
pub use transcript::{
    valid_device_id, valid_target, Purpose, Transcript, HOST_ID_LEN, MAX_ID_LEN,
    MAX_TRANSCRIPT_LEN, NONCE_LEN, PROTOCOL_VERSION,
};
pub use unlock::{valid_boot_id, valid_lock_id, valid_user, UnlockTranscript, UNLOCK_VERSION};

use thiserror::Error;

/// Erreurs de décodage, de validation ou de format cryptographique.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("magic de transcript invalide")]
    BadMagic,
    #[error("version de protocole non supportée : {0}")]
    UnsupportedVersion(u16),
    #[error("but non supporté : {0}")]
    UnsupportedPurpose(u8),
    #[error("transcript tronqué")]
    Truncated,
    #[error("octets en trop après le transcript")]
    TrailingBytes,
    #[error("device_id invalide (1 à 64 caractères ASCII [A-Za-z0-9._-])")]
    InvalidDeviceId,
    #[error("target invalide (1 à 64 caractères ASCII imprimables)")]
    InvalidTarget,
    #[error("validité incohérente (expires_at < issued_at)")]
    InvalidValidity,
    #[error("chaîne UTF-8 invalide")]
    InvalidUtf8,
    #[error("clé publique P-256 invalide")]
    InvalidPublicKey,
    #[error("clé privée P-256 invalide")]
    InvalidPrivateKey,
    #[error("signature DER invalide")]
    InvalidSignatureEncoding,
    #[error("base64url invalide")]
    InvalidBase64,
    #[error("hexadécimal invalide")]
    InvalidHex,
    #[error("transcript trop long")]
    TranscriptTooLong,
    #[error("nom d'appareil invalide")]
    InvalidDeviceName,
    #[error("secret d'association invalide")]
    InvalidPairingSecret,
    #[error("identifiant d'association invalide")]
    InvalidPairingId,
    #[error("nom d'utilisateur invalide")]
    InvalidUser,
    #[error("identifiant d'instance de verrouillage invalide")]
    InvalidLockId,
    #[error("boot_id invalide")]
    InvalidBootId,
}

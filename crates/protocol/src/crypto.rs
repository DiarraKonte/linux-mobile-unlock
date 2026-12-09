use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use crate::encoding::{b64_decode, b64_encode, hex_encode};
use crate::{ProtocolError, HOST_ID_LEN, NONCE_LEN};

/// Nouvelle clé privée P-256 pour le client de test.
pub fn generate_signing_key() -> SigningKey {
    SigningKey::random(&mut OsRng)
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn random_nonce() -> [u8; NONCE_LEN] {
    random_bytes()
}

pub fn random_host_id() -> [u8; HOST_ID_LEN] {
    random_bytes()
}

/// Signature ECDSA P-256 avec SHA-256 sur les octets bruts du transcript.
pub fn sign_transcript(key: &SigningKey, transcript: &[u8]) -> Signature {
    key.sign(transcript)
}

/// Vérifie une signature DER sur le transcript.
///
/// La signature est normalisée en S bas avant vérification : certains
/// producteurs (dont CryptoKit) peuvent émettre `s > n/2`. La normalisation
/// évite de rejeter une signature authentique pour cette seule raison.
pub fn verify_transcript(key: &VerifyingKey, transcript: &[u8], signature: &Signature) -> bool {
    let normalized = signature.normalize_s().unwrap_or(*signature);
    key.verify(transcript, &normalized).is_ok()
}

pub fn verifying_key_to_b64(key: &VerifyingKey) -> String {
    b64_encode(key.to_encoded_point(false).as_bytes())
}

pub fn public_key_b64_to_verifying_key(value: &str) -> Result<VerifyingKey, ProtocolError> {
    let bytes = b64_decode(value)?;
    // On impose le point SEC1 non compressé : format unique, vérifiable, et
    // compatible avec `x963Representation` de CryptoKit (65 octets).
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(ProtocolError::InvalidPublicKey);
    }
    VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| ProtocolError::InvalidPublicKey)
}

pub fn signature_to_b64(signature: &Signature) -> String {
    b64_encode(signature.to_der().as_bytes())
}

pub fn signature_from_b64(value: &str) -> Result<Signature, ProtocolError> {
    let der = b64_decode(value)?;
    Signature::from_der(&der).map_err(|_| ProtocolError::InvalidSignatureEncoding)
}

pub fn signing_key_to_b64(key: &SigningKey) -> String {
    b64_encode(&key.to_bytes())
}

pub fn signing_key_from_b64(value: &str) -> Result<SigningKey, ProtocolError> {
    let bytes = b64_decode(value)?;
    SigningKey::from_slice(&bytes).map_err(|_| ProtocolError::InvalidPrivateKey)
}

/// Identifiant public et stable d'un appareil, dérivé de sa clé publique.
pub fn device_id_for(key: &VerifyingKey) -> String {
    let digest = Sha256::digest(key.to_encoded_point(false).as_bytes());
    format!("dev_{}", hex_encode(&digest[..8]))
}

/// Empreinte lisible pour une vérification humaine (SHA-256 tronqué à 128 bits).
pub fn fingerprint(key: &VerifyingKey) -> String {
    let digest = Sha256::digest(key.to_encoded_point(false).as_bytes());
    digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::scalar::IsHigh;

    #[test]
    fn high_s_signature_is_normalized_before_verification() {
        let key = generate_signing_key();
        let transcript = b"transcript de test";
        let signature = sign_transcript(&key, transcript);
        let (r, s) = signature.split_scalars();
        let high_s = if s.is_high().into() {
            signature
        } else {
            Signature::from_scalars(r, -s).unwrap()
        };

        assert!(
            high_s.normalize_s().is_some(),
            "la signature construite doit être en S haut"
        );
        assert!(verify_transcript(
            &VerifyingKey::from(&key),
            transcript,
            &high_s
        ));
    }
}

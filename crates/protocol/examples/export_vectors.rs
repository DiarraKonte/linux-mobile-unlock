//! Régénère `vectors/protocol-v1.json` avec une clé de test fixe.
//!
//! La clé privée n'est jamais écrite dans le fichier : seuls la clé publique,
//! le transcript et la signature sont partagés avec Swift et Dart.

use lmu_protocol::{
    b64_encode, device_id_for, hex_encode, sign_transcript, signature_to_b64, Transcript,
};
use p256::ecdsa::{SigningKey, VerifyingKey};

fn main() {
    let secret = [7u8; 32];
    let signing_key = SigningKey::from_slice(&secret).expect("clé de test valide");
    let public = VerifyingKey::from(&signing_key);
    let host_id = [0x11u8; 16];
    let nonce = [0xabu8; 32];
    let device_id = device_id_for(&public);
    let transcript = Transcript::new(
        host_id,
        &device_id,
        "demo-lock-1",
        nonce,
        1_700_000_000,
        1_700_000_030,
    )
    .expect("transcript de test")
    .encode()
    .expect("encodage de test");
    let signature = sign_transcript(&signing_key, &transcript);

    let value = serde_json::json!({
        "description": "Vecteur public jalon 2. Clé de test uniquement, non utilisée par l'application.",
        "protocol_version": 1,
        "purpose": 1,
        "host_id_hex": hex_encode(&host_id),
        "device_id": device_id,
        "target": "demo-lock-1",
        "nonce_hex": hex_encode(&nonce),
        "issued_at": 1_700_000_000u64,
        "expires_at": 1_700_000_030u64,
        "transcript_hex": hex_encode(&transcript),
        "public_key_b64": b64_encode(public.to_encoded_point(false).as_bytes()),
        "signature_b64": signature_to_b64(&signature),
    });
    println!("{}", serde_json::to_string_pretty(&value).unwrap());
}

use std::{fs, path::PathBuf};

use lmu_protocol::{
    b64_decode, device_id_for, hex_decode, public_key_b64_to_verifying_key, signature_from_b64,
    verify_transcript, Transcript,
};

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/protocol-v1.json")
        .canonicalize()
        .expect("vecteur commun présent")
}

#[test]
fn shared_vector_is_valid_for_rust() {
    let document: serde_json::Value =
        serde_json::from_slice(&fs::read(vector_path()).unwrap()).unwrap();
    let transcript_bytes = hex_decode(document["transcript_hex"].as_str().unwrap()).unwrap();
    let transcript = Transcript::decode(&transcript_bytes).unwrap();

    assert_eq!(transcript.version, 1);
    assert_eq!(
        transcript.device_id,
        document["device_id"].as_str().unwrap()
    );
    assert_eq!(transcript.target, document["target"].as_str().unwrap());
    assert_eq!(
        transcript.issued_at,
        document["issued_at"].as_u64().unwrap()
    );
    assert_eq!(
        transcript.expires_at,
        document["expires_at"].as_u64().unwrap()
    );
    assert_eq!(
        lmu_protocol::hex_encode(&transcript.host_id),
        document["host_id_hex"].as_str().unwrap()
    );
    assert_eq!(
        lmu_protocol::hex_encode(&transcript.nonce),
        document["nonce_hex"].as_str().unwrap()
    );

    let key =
        public_key_b64_to_verifying_key(document["public_key_b64"].as_str().unwrap()).unwrap();
    assert_eq!(device_id_for(&key), transcript.device_id);
    let signature = signature_from_b64(document["signature_b64"].as_str().unwrap()).unwrap();
    assert!(verify_transcript(&key, &transcript_bytes, &signature));

    let mut tampered = transcript_bytes.clone();
    tampered[30] ^= 0x01;
    assert!(!verify_transcript(&key, &tampered, &signature));
    assert!(!b64_decode(document["signature_b64"].as_str().unwrap())
        .unwrap()
        .is_empty());
}

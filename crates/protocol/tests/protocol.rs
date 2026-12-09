use lmu_protocol::{
    b64_decode, b64_encode, device_id_for, generate_signing_key, hex_encode,
    public_key_b64_to_verifying_key, sign_transcript, signature_from_b64, signature_to_b64,
    signing_key_from_b64, signing_key_to_b64, verify_transcript, verifying_key_to_b64,
    ProtocolError, Purpose, Transcript,
};

fn fixed_transcript() -> Transcript {
    Transcript::new(
        [0u8; 16],
        "phone-test",
        "demo-lock-1",
        [0xab; 32],
        1_700_000_000,
        1_700_000_030,
    )
    .unwrap()
}

#[test]
fn encoding_has_the_documented_layout() {
    let encoded = fixed_transcript().encode().unwrap();
    let expected = format!(
        "4c4d5500{}{}{}{}{}{}{}{}{}",
        "0001",                             // version
        "01",                               // purpose unlock
        "00".repeat(16),                    // host_id
        "0a",                               // longueur device_id
        "70686f6e652d74657374",             // "phone-test"
        "0b",                               // longueur target
        "64656d6f2d6c6f636b2d31",           // "demo-lock-1"
        "ab".repeat(32),                    // nonce
        "000000006553f100000000006553f11e", // issued_at, expires_at
    );
    assert_eq!(hex_encode(&encoded), expected);
    assert_eq!(encoded.len(), 94);
    assert_eq!(Transcript::decode(&encoded).unwrap(), fixed_transcript());
}

#[test]
fn decode_rejects_malformed_inputs() {
    let encoded = fixed_transcript().encode().unwrap();

    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert_eq!(Transcript::decode(&bad_magic), Err(ProtocolError::BadMagic));

    let mut bad_version = encoded.clone();
    bad_version[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        Transcript::decode(&bad_version),
        Err(ProtocolError::UnsupportedVersion(2))
    );

    let mut bad_purpose = encoded.clone();
    bad_purpose[6] = 9;
    assert_eq!(
        Transcript::decode(&bad_purpose),
        Err(ProtocolError::UnsupportedPurpose(9))
    );

    assert_eq!(
        Transcript::decode(&encoded[..encoded.len() - 1]),
        Err(ProtocolError::Truncated)
    );

    let mut trailing = encoded;
    trailing.push(0);
    assert_eq!(
        Transcript::decode(&trailing),
        Err(ProtocolError::TrailingBytes)
    );
}

#[test]
fn ids_are_strictly_validated() {
    let host = [1u8; 16];
    let nonce = [2u8; 32];
    let too_long = "a".repeat(65);
    for bad in ["", too_long.as_str(), "téléphone", "bad id", "bad\nid"] {
        assert!(
            Transcript::new(host, bad, "target", nonce, 10, 20).is_err(),
            "device_id {bad:?} aurait dû être refusé"
        );
    }
    for bad in ["", too_long.as_str(), "tab\there", "fin "] {
        assert!(
            Transcript::new(host, "dev_1", bad, nonce, 10, 20).is_err(),
            "target {bad:?} aurait dû être refusé"
        );
    }
    assert!(Transcript::new(host, "dev_1", "demo", nonce, 20, 10).is_err());
}

#[test]
fn signature_covers_every_bound_field() {
    let key = generate_signing_key();
    let verifying = p256::ecdsa::VerifyingKey::from(&key);
    let transcript = fixed_transcript();
    let bytes = transcript.encode().unwrap();
    let signature = sign_transcript(&key, &bytes);

    assert!(verify_transcript(&verifying, &bytes, &signature));

    let mutations: [fn(&mut Transcript); 5] = [
        |t| t.host_id[0] ^= 1,
        |t| t.device_id.push('x'),
        |t| t.target = "autre-cible".into(),
        |t| t.nonce[0] ^= 1,
        |t| t.expires_at += 1,
    ];
    for mutate in mutations {
        let mut changed = transcript.clone();
        mutate(&mut changed);
        let changed_bytes = changed.encode().unwrap();
        assert!(
            !verify_transcript(&verifying, &changed_bytes, &signature),
            "la signature ne doit pas couvrir un transcript modifié"
        );
    }

    let mut version_changed = transcript;
    version_changed.version = 2;
    assert_eq!(
        version_changed.encode(),
        Err(ProtocolError::UnsupportedVersion(2))
    );
}

#[test]
fn signature_does_not_verify_with_another_key() {
    let signer = generate_signing_key();
    let other = generate_signing_key();
    let other_public = p256::ecdsa::VerifyingKey::from(&other);
    let bytes = fixed_transcript().encode().unwrap();
    let signature = sign_transcript(&signer, &bytes);
    assert!(!verify_transcript(&other_public, &bytes, &signature));
}

#[test]
fn key_and_signature_formats_roundtrip() {
    let key = generate_signing_key();
    let public = p256::ecdsa::VerifyingKey::from(&key);
    let public_b64 = verifying_key_to_b64(&public);
    let decoded = public_key_b64_to_verifying_key(&public_b64).unwrap();
    assert_eq!(public, decoded);

    let signature = sign_transcript(&key, b"message");
    let signature_b64 = signature_to_b64(&signature);
    let decoded = signature_from_b64(&signature_b64).unwrap();
    assert!(verify_transcript(&public, b"message", &decoded));

    let secret_b64 = signing_key_to_b64(&key);
    let restored = signing_key_from_b64(&secret_b64).unwrap();
    assert_eq!(key.to_bytes(), restored.to_bytes());

    assert!(public_key_b64_to_verifying_key("not base64!").is_err());
    assert!(signature_from_b64(&b64_encode(b"garbage")).is_err());
    assert!(signing_key_from_b64(&b64_encode(&[0u8; 3])).is_err());
    assert!(b64_decode("***").is_err());
}

#[test]
fn device_id_is_stable_and_depends_on_the_key() {
    let key = generate_signing_key();
    let public = p256::ecdsa::VerifyingKey::from(&key);
    let id = device_id_for(&public);
    assert!(id.starts_with("dev_"));
    assert_eq!(id.len(), 20);
    assert_eq!(id, device_id_for(&public));
    assert!(id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));

    let other = generate_signing_key();
    let other_public = p256::ecdsa::VerifyingKey::from(&other);
    assert_ne!(id, device_id_for(&other_public));
}

#[test]
fn purpose_name_is_stable() {
    assert_eq!(Purpose::Unlock.name(), "unlock");
    assert_eq!(Purpose::Unlock.as_u8(), 1);
}

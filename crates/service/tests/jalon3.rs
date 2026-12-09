use std::{
    fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    Router,
};
use lmu_protocol::{
    b64_decode, b64_encode, decode_pairing_id, decode_pairing_secret, fingerprint, hex_decode,
    pairing_secret_hash, sign_transcript, signature_to_b64, verifying_key_to_b64,
    PairingTranscript, UnlockTranscript,
};
use lmu_service::{api, app::AppState, config::Config};
use p256::ecdsa::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    _directory: TempDir,
    state: Arc<AppState>,
    app: Router,
    signing_key: SigningKey,
    device_id: String,
    user: String,
    lock_id: String,
    pid: u32,
    starttime: u64,
    uid: u32,
}

impl Harness {
    fn new(pairing_ttl: Duration, grant_ttl: Duration) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let state_dir = directory.path().join("state");
        let tls_dir = state_dir.join("tls");
        fs::create_dir_all(&tls_dir).unwrap();
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let certificate = params.self_signed(&key_pair).unwrap();
        let cert_path = tls_dir.join("server.crt");
        fs::write(&cert_path, certificate.pem()).unwrap();
        fs::write(tls_dir.join("server.key"), key_pair.serialize_pem()).unwrap();

        let config = Config {
            state_dir: state_dir.clone(),
            runtime_dir: directory.path().join("run"),
            bind: "127.0.0.1:7878".parse().unwrap(),
            lan: true,
            tls_cert: cert_path,
            tls_key: tls_dir.join("server.key"),
            challenge_ttl: Duration::from_secs(30),
            pairing_ttl,
            unlock_ttl: Duration::from_secs(30),
            grant_ttl,
            max_pending_challenges: 16,
            max_pending_per_device: 4,
            max_pairing_sessions: 4,
            host_name: "test-pc".to_owned(),
        };
        let state = Arc::new(AppState::load(&config).unwrap());
        let signing_key = lmu_protocol::generate_signing_key();
        let public = VerifyingKey::from(&signing_key);
        let device = state
            .enroll_for_user(
                &verifying_key_to_b64(&public),
                Some("iPhone test".to_owned()),
                "testuser".to_owned(),
            )
            .unwrap();
        let pid = std::process::id();
        let info = lmu_service::process::process_info(pid).unwrap();
        let lock = state
            .register_lock("testuser".to_owned(), info.uid, pid, info.starttime)
            .unwrap();
        let app = api::router(Arc::clone(&state));
        Self {
            _directory: directory,
            state,
            app,
            signing_key,
            device_id: device.device_id,
            user: "testuser".to_owned(),
            lock_id: lock.lock_id,
            pid,
            starttime: info.starttime,
            uid: info.uid,
        }
    }

    fn host_id(&self) -> [u8; 16] {
        let bytes = hex_decode(&self.state.host_id_hex()).unwrap();
        let mut host_id = [0u8; 16];
        host_id.copy_from_slice(&bytes);
        host_id
    }

    fn pairing_request(&self, pairing_id: &str, secret: &str) -> Value {
        let pairing_id_bytes = decode_pairing_id(pairing_id).unwrap();
        let secret_bytes = decode_pairing_secret(secret).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let public = VerifyingKey::from(&self.signing_key);
        let public_bytes = public.to_encoded_point(false);
        let transcript = PairingTranscript::new(
            self.host_id(),
            pairing_id_bytes,
            pairing_secret_hash(&secret_bytes),
            public_bytes.as_bytes().try_into().unwrap(),
            "iPhone test",
            now,
            now + 60,
        )
        .unwrap()
        .encode()
        .unwrap();
        let signature = signature_to_b64(&sign_transcript(&self.signing_key, &transcript));
        json!({
            "pairing_id": pairing_id,
            "secret": secret,
            "device_name": "iPhone test",
            "public_key": verifying_key_to_b64(&public),
            "transcript_b64": b64_encode(&transcript),
            "signature": signature,
        })
    }

    async fn pair(&self) -> (String, String) {
        let start = self.state.start_pairing().unwrap();
        let (status, body) = post_json(
            &self.app,
            "/v1/pairing/propose",
            self.pairing_request(&start.pairing_id, &start.secret),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["state"], "pending_confirmation");
        let device = self
            .state
            .confirm_pairing(
                &start.pairing_id,
                &self.device_id,
                &fingerprint(&VerifyingKey::from(&self.signing_key)),
                self.user.clone(),
            )
            .unwrap();
        assert_eq!(device.device_id, self.device_id);
        (start.pairing_id, start.secret)
    }

    async fn unlock_request(&self) -> Value {
        let (status, body) = post_json(
            &self.app,
            "/v1/unlock/request",
            json!({ "device_id": self.device_id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    fn sign_unlock(&self, challenge: &Value) -> String {
        let bytes = b64_decode(challenge["transcript_b64"].as_str().unwrap()).unwrap();
        signature_to_b64(&sign_transcript(&self.signing_key, &bytes))
    }
}

async fn post_json(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn pairing_is_local_confirmation_and_one_time() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let start = harness.state.start_pairing().unwrap();
    let request = harness.pairing_request(&start.pairing_id, &start.secret);

    let (status, body) = post_json(&harness.app, "/v1/pairing/propose", request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "pending_confirmation");
    assert_eq!(body["device_id"], harness.device_id);

    let (status, body) = post_json(&harness.app, "/v1/pairing/propose", request).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "pairing_already_used");

    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/status",
        json!({ "pairing_id": start.pairing_id, "secret": start.secret }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "pending_confirmation");

    let device = harness
        .state
        .confirm_pairing(
            &start.pairing_id,
            &harness.device_id,
            &fingerprint(&VerifyingKey::from(&harness.signing_key)),
            harness.user.clone(),
        )
        .unwrap();
    assert_eq!(device.device_id, harness.device_id);

    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/status",
        json!({ "pairing_id": start.pairing_id, "secret": start.secret }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "confirmed");
}

#[tokio::test]
async fn pairing_refuses_wrong_secret_and_revoked_device() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let start = harness.state.start_pairing().unwrap();
    let mut request = harness.pairing_request(&start.pairing_id, &start.secret);
    request["secret"] = json!(b64_encode(&[9u8; 32]));
    let (status, body) = post_json(&harness.app, "/v1/pairing/propose", request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "pairing_secret_mismatch");

    harness.state.revoke(&harness.device_id).unwrap();
    let start = harness.state.start_pairing().unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request(&start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "revoked_device");
}

#[tokio::test]
async fn pairing_refuses_invalid_possession_proof_and_local_refusal() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let start = harness.state.start_pairing().unwrap();
    let mut request = harness.pairing_request(&start.pairing_id, &start.secret);
    let transcript = b64_decode(request["transcript_b64"].as_str().unwrap()).unwrap();
    let other_key = lmu_protocol::generate_signing_key();
    request["signature"] = json!(signature_to_b64(&sign_transcript(&other_key, &transcript)));
    let (status, body) = post_json(&harness.app, "/v1/pairing/propose", request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_signature");

    let start = harness.state.start_pairing().unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request(&start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    harness.state.deny_pairing(&start.pairing_id).unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/status",
        json!({ "pairing_id": start.pairing_id, "secret": start.secret }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "refused");
}

#[tokio::test]
async fn concurrent_pairing_proposals_accept_only_one() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let start = harness.state.start_pairing().unwrap();
    let request = harness.pairing_request(&start.pairing_id, &start.secret);
    let first = post_json(&harness.app, "/v1/pairing/propose", request.clone());
    let second = post_json(&harness.app, "/v1/pairing/propose", request);
    let (first, second) = tokio::join!(first, second);
    let successes =
        usize::from(first.0 == StatusCode::OK) + usize::from(second.0 == StatusCode::OK);
    assert_eq!(successes, 1, "{first:?} / {second:?}");
}

#[tokio::test]
async fn unlock_is_bound_to_user_and_lock_instance() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    harness.pair().await;

    let challenge = harness.unlock_request().await;
    assert_eq!(challenge["protocol_version"], 2);
    assert_eq!(challenge["user"], harness.user);
    assert_eq!(challenge["lock_id"], harness.lock_id);
    assert_eq!(challenge["host_name"], "test-pc");

    let transcript = b64_decode(challenge["transcript_b64"].as_str().unwrap()).unwrap();
    let parsed = UnlockTranscript::decode(&transcript).unwrap();
    assert_eq!(parsed.user, harness.user);
    assert_eq!(parsed.lock_id, harness.lock_id);
    assert_eq!(parsed.device_id, harness.device_id);

    let signature = harness.sign_unlock(&challenge);
    let (status, body) = post_json(
        &harness.app,
        "/v1/unlock/verify",
        json!({ "challenge_id": challenge["challenge_id"], "signature": signature }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "proof_accepted_waiting_pc");
    assert_eq!(body["confirmation_required"], true);
    let unlock_id = body["unlock_id"].as_str().unwrap().to_owned();

    let (status, body) = post_json(
        &harness.app,
        "/v1/unlock/status",
        json!({ "unlock_id": unlock_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "proof_accepted_waiting_pc");

    let grant = harness
        .state
        .consume_grant(
            &harness.lock_id,
            harness.pid,
            harness.starttime,
            harness.uid,
        )
        .unwrap();
    assert_eq!(grant.device_id, harness.device_id);

    let (status, body) = post_json(
        &harness.app,
        "/v1/unlock/status",
        json!({ "unlock_id": unlock_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "grant_consumed");

    assert!(matches!(
        harness.state.consume_grant(
            &harness.lock_id,
            harness.pid,
            harness.starttime,
            harness.uid
        ),
        Err(lmu_service::ServiceError::GrantNotReady)
    ));
}

#[tokio::test]
async fn unlock_refuses_wrong_instance_and_revocation() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    harness.pair().await;
    let challenge = harness.unlock_request().await;
    let signature = harness.sign_unlock(&challenge);
    let (status, body) = post_json(
        &harness.app,
        "/v1/unlock/verify",
        json!({ "challenge_id": challenge["challenge_id"], "signature": signature }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert!(matches!(
        harness.state.consume_grant(
            &harness.lock_id,
            harness.pid + 1,
            harness.starttime,
            harness.uid
        ),
        Err(lmu_service::ServiceError::WrongLockInstance)
    ));
    assert!(matches!(
        harness.state.consume_grant(
            &harness.lock_id,
            harness.pid,
            harness.starttime,
            harness.uid + 1
        ),
        Err(lmu_service::ServiceError::WrongLockInstance)
    ));

    harness.state.revoke(&harness.device_id).unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/unlock/status",
        json!({ "unlock_id": body["unlock_id"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "revoked");
}

#[tokio::test]
async fn test_authorization_is_not_a_pam_grant() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    harness.pair().await;

    let (status, body) = post_json(
        &harness.app,
        "/v1/challenges",
        json!({ "device_id": harness.device_id, "target": "demo-lock-1" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let transcript = b64_decode(body["transcript_b64"].as_str().unwrap()).unwrap();
    let signature = signature_to_b64(&sign_transcript(&harness.signing_key, &transcript));
    let (status, body) = post_json(
        &harness.app,
        "/v1/verifications",
        json!({ "challenge_id": body["challenge_id"], "signature": signature }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["authorized"], true);

    assert!(matches!(
        harness.state.consume_grant(
            "00000000000000000000000000000000",
            harness.pid,
            harness.starttime,
            harness.uid
        ),
        Err(lmu_service::ServiceError::UnknownLockInstance)
    ));
}

#[tokio::test]
async fn expired_pairing_and_grant_are_refused() {
    let harness = Harness::new(Duration::from_secs(1), Duration::from_secs(1));
    let start = harness.state.start_pairing().unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request(&start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"], "pairing_expired");

    harness.pair().await;
    let challenge = harness.unlock_request().await;
    let signature = harness.sign_unlock(&challenge);
    let (status, body) = post_json(
        &harness.app,
        "/v1/unlock/verify",
        json!({ "challenge_id": challenge["challenge_id"], "signature": signature }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(matches!(
        harness.state.consume_grant(
            &harness.lock_id,
            harness.pid,
            harness.starttime,
            harness.uid
        ),
        Err(lmu_service::ServiceError::GrantExpired)
    ));
}

#[test]
fn config_paths_include_pam_socket() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        state_dir: directory.path().join("state"),
        runtime_dir: directory.path().join("run"),
        bind: "127.0.0.1:7878".parse().unwrap(),
        lan: false,
        tls_cert: PathBuf::from("/tmp/cert"),
        tls_key: PathBuf::from("/tmp/key"),
        challenge_ttl: Duration::from_secs(30),
        pairing_ttl: Duration::from_secs(120),
        unlock_ttl: Duration::from_secs(30),
        grant_ttl: Duration::from_secs(30),
        max_pending_challenges: 8,
        max_pending_per_device: 4,
        max_pairing_sessions: 4,
        host_name: "test-pc".to_owned(),
    };
    assert_eq!(
        config.pam_socket_path(),
        directory.path().join("run/pam.sock")
    );
}

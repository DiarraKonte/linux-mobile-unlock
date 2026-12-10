use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    Router,
};
use lmu_protocol::{
    b64_decode, b64_encode, decode_pairing_id, decode_pairing_secret, device_id_for, fingerprint,
    hex_decode, pairing_secret_hash, sign_transcript, signature_to_b64, verifying_key_to_b64,
    PairingTranscript, UnlockTranscript,
};
use lmu_service::{api, app::AppState, config::Config, ServiceError};
use p256::ecdsa::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    _directory: TempDir,
    state_dir: PathBuf,
    pam_socket: PathBuf,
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
        Self::new_with_advertise(pairing_ttl, grant_ttl, None)
    }

    fn new_with_advertise(
        pairing_ttl: Duration,
        grant_ttl: Duration,
        advertise_host: Option<IpAddr>,
    ) -> Self {
        Self::build(
            pairing_ttl,
            grant_ttl,
            advertise_host,
            "testuser".to_owned(),
            true,
        )
    }

    /// Harnais sans instance préenregistrée : un faux processus `hyprlock`
    /// s'enregistre lui-même par le socket PAM.
    fn new_for_pam_socket_peer() -> Self {
        let uid = unsafe { libc::geteuid() };
        let user = lmu_service::process::username_for_uid(uid)
            .expect("l'utilisateur courant doit exister dans /etc/passwd");
        Self::build(
            Duration::from_secs(120),
            Duration::from_secs(30),
            None,
            user,
            false,
        )
    }

    fn build(
        pairing_ttl: Duration,
        grant_ttl: Duration,
        advertise_host: Option<IpAddr>,
        user: String,
        register_lock: bool,
    ) -> Self {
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
            advertise_host,
            host_name: "test-pc".to_owned(),
        };
        let pam_socket = config.pam_socket_path();
        let state = Arc::new(AppState::load(&config).unwrap());
        let signing_key = lmu_protocol::generate_signing_key();
        let public = VerifyingKey::from(&signing_key);
        let device = state
            .enroll_for_user(
                &verifying_key_to_b64(&public),
                Some("iPhone test".to_owned()),
                user.clone(),
            )
            .unwrap();
        let (lock_id, pid, starttime, uid) = if register_lock {
            let pid = std::process::id();
            let info = lmu_service::process::process_info(pid).unwrap();
            let lock = state
                .register_lock(user.clone(), info.uid, pid, info.starttime)
                .unwrap();
            (lock.lock_id, pid, info.starttime, info.uid)
        } else {
            (String::new(), 0, 0, unsafe { libc::geteuid() })
        };
        let app = api::router(Arc::clone(&state));
        Self {
            _directory: directory,
            state_dir,
            pam_socket,
            state,
            app,
            signing_key,
            device_id: device.device_id,
            user,
            lock_id,
            pid,
            starttime,
            uid,
        }
    }

    fn host_id(&self) -> [u8; 16] {
        let bytes = hex_decode(&self.state.host_id_hex()).unwrap();
        let mut host_id = [0u8; 16];
        host_id.copy_from_slice(&bytes);
        host_id
    }

    fn pairing_request(&self, pairing_id: &str, secret: &str) -> Value {
        self.pairing_request_for(&self.signing_key, "iPhone test", pairing_id, secret)
    }

    fn pairing_request_for(
        &self,
        signing_key: &SigningKey,
        device_name: &str,
        pairing_id: &str,
        secret: &str,
    ) -> Value {
        let pairing_id_bytes = decode_pairing_id(pairing_id).unwrap();
        let secret_bytes = decode_pairing_secret(secret).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let public = VerifyingKey::from(signing_key);
        let public_bytes = public.to_encoded_point(false);
        let transcript = PairingTranscript::new(
            self.host_id(),
            pairing_id_bytes,
            pairing_secret_hash(&secret_bytes),
            public_bytes.as_bytes().try_into().unwrap(),
            device_name,
            now,
            now + 60,
        )
        .unwrap()
        .encode()
        .unwrap();
        let signature = signature_to_b64(&sign_transcript(signing_key, &transcript));
        json!({
            "pairing_id": pairing_id,
            "secret": secret,
            "device_name": device_name,
            "public_key": verifying_key_to_b64(&public),
            "transcript_b64": b64_encode(&transcript),
            "signature": signature,
        })
    }

    fn memory_contains(&self, device_id: &str) -> bool {
        self.state
            .list()
            .iter()
            .any(|device| device.device_id == device_id)
    }

    fn registry_contains(&self, device_id: &str) -> bool {
        let Ok(bytes) = fs::read(self.state_dir.join("devices.json")) else {
            return false;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            return false;
        };
        value
            .get("devices")
            .and_then(|devices| devices.get(device_id))
            .is_some()
    }

    fn registry_device_count(&self) -> usize {
        let Ok(bytes) = fs::read(self.state_dir.join("devices.json")) else {
            return 0;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            return 0;
        };
        value
            .get("devices")
            .and_then(Value::as_object)
            .map_or(0, |devices| devices.len())
    }

    fn assert_absent(&self, device_id: &str) {
        assert!(!self.memory_contains(device_id));
        assert!(!self.registry_contains(device_id));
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
    let body = body.to_string();
    post_raw(app, uri, &body).await
}

/// Envoie exactement les mêmes octets que la requête signée d'origine.
async fn post_raw(app: &Router, uri: &str, body: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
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
async fn refused_pairing_does_not_enroll_device() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let key = lmu_protocol::generate_signing_key();
    let public = VerifyingKey::from(&key);
    let unknown_id = device_id_for(&public);
    let unknown_fp = fingerprint(&public);
    let start = harness.state.start_pairing().unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request_for(&key, "Unknown iPhone", &start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    harness.state.deny_pairing(&start.pairing_id).unwrap();
    let result = harness.state.confirm_pairing(
        &start.pairing_id,
        &unknown_id,
        &unknown_fp,
        harness.user.clone(),
    );
    assert!(matches!(result, Err(ServiceError::PairingNotPending)));
    harness.assert_absent(&unknown_id);
    assert_eq!(
        harness
            .state
            .pairing_status(&start.pairing_id)
            .unwrap()
            .state
            .as_str(),
        "refused"
    );
}

#[tokio::test]
async fn expired_pairing_does_not_enroll_device() {
    let harness = Harness::new(Duration::from_secs(1), Duration::from_secs(30));
    let key = lmu_protocol::generate_signing_key();
    let public = VerifyingKey::from(&key);
    let unknown_id = device_id_for(&public);
    let unknown_fp = fingerprint(&public);
    let start = harness.state.start_pairing().unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request_for(&key, "Unknown iPhone", &start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let result = harness.state.confirm_pairing(
        &start.pairing_id,
        &unknown_id,
        &unknown_fp,
        harness.user.clone(),
    );
    assert!(matches!(result, Err(ServiceError::PairingExpired)));
    harness.assert_absent(&unknown_id);
    assert_eq!(
        harness
            .state
            .pairing_status(&start.pairing_id)
            .unwrap()
            .state
            .as_str(),
        "expired"
    );
}

#[tokio::test]
async fn double_confirmation_enrolls_device_once() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let key = lmu_protocol::generate_signing_key();
    let public = VerifyingKey::from(&key);
    let unknown_id = device_id_for(&public);
    let unknown_fp = fingerprint(&public);
    let before = harness.registry_device_count();
    let start = harness.state.start_pairing().unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request_for(&key, "Unknown iPhone", &start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let device = harness
        .state
        .confirm_pairing(
            &start.pairing_id,
            &unknown_id,
            &unknown_fp,
            harness.user.clone(),
        )
        .unwrap();
    assert_eq!(device.device_id, unknown_id);
    assert!(harness.memory_contains(&unknown_id));
    assert!(harness.registry_contains(&unknown_id));
    assert_eq!(harness.registry_device_count(), before + 1);

    let second = harness.state.confirm_pairing(
        &start.pairing_id,
        &unknown_id,
        &unknown_fp,
        harness.user.clone(),
    );
    assert!(matches!(second, Err(ServiceError::PairingNotPending)));
    assert_eq!(harness.registry_device_count(), before + 1);
}

#[tokio::test]
async fn confirmation_rejects_another_key_or_fingerprint() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let key_a = lmu_protocol::generate_signing_key();
    let key_b = lmu_protocol::generate_signing_key();
    let public_a = VerifyingKey::from(&key_a);
    let public_b = VerifyingKey::from(&key_b);
    let id_a = device_id_for(&public_a);
    let id_b = device_id_for(&public_b);
    let fp_a = fingerprint(&public_a);
    let fp_b = fingerprint(&public_b);
    let start = harness.state.start_pairing().unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request_for(&key_a, "Unknown iPhone", &start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let wrong_id =
        harness
            .state
            .confirm_pairing(&start.pairing_id, &id_b, &fp_a, harness.user.clone());
    assert!(matches!(
        wrong_id,
        Err(ServiceError::PairingProposalMismatch)
    ));
    harness.assert_absent(&id_a);
    harness.assert_absent(&id_b);

    let wrong_fp =
        harness
            .state
            .confirm_pairing(&start.pairing_id, &id_a, &fp_b, harness.user.clone());
    assert!(matches!(
        wrong_fp,
        Err(ServiceError::PairingProposalMismatch)
    ));
    harness.assert_absent(&id_a);
    harness.assert_absent(&id_b);

    let device = harness
        .state
        .confirm_pairing(&start.pairing_id, &id_a, &fp_a, harness.user.clone())
        .unwrap();
    assert_eq!(device.device_id, id_a);
    assert!(harness.memory_contains(&id_a));
    assert!(harness.registry_contains(&id_a));
}

#[tokio::test]
async fn concurrent_confirmation_and_refusal_are_coherent() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let key = lmu_protocol::generate_signing_key();
    let public = VerifyingKey::from(&key);
    let unknown_id = device_id_for(&public);
    let unknown_fp = fingerprint(&public);
    let start = harness.state.start_pairing().unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request_for(&key, "Unknown iPhone", &start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let state = Arc::clone(&harness.state);
    let confirm_state = Arc::clone(&state);
    let deny_state = Arc::clone(&state);
    let confirm_pairing_id = start.pairing_id.clone();
    let deny_pairing_id = start.pairing_id.clone();
    let confirm_device_id = unknown_id.clone();
    let confirm_fp = unknown_fp.clone();
    let user = harness.user.clone();
    let confirm = thread::spawn(move || {
        confirm_state.confirm_pairing(&confirm_pairing_id, &confirm_device_id, &confirm_fp, user)
    });
    let deny = thread::spawn(move || deny_state.deny_pairing(&deny_pairing_id));
    let confirm_result = confirm.join().unwrap();
    let deny_result = deny.join().unwrap();
    let confirm_ok = confirm_result.is_ok();
    let deny_ok = deny_result.is_ok();
    assert_eq!(usize::from(confirm_ok) + usize::from(deny_ok), 1);

    if confirm_ok {
        assert!(harness.memory_contains(&unknown_id));
        assert!(harness.registry_contains(&unknown_id));
        assert_eq!(
            harness
                .state
                .pairing_status(&start.pairing_id)
                .unwrap()
                .state
                .as_str(),
            "confirmed"
        );
    } else {
        harness.assert_absent(&unknown_id);
        assert_eq!(
            harness
                .state
                .pairing_status(&start.pairing_id)
                .unwrap()
                .state
                .as_str(),
            "refused"
        );
    }
}

#[tokio::test]
async fn save_error_does_not_confirm_pairing() {
    let harness = Harness::new(Duration::from_secs(120), Duration::from_secs(30));
    let key = lmu_protocol::generate_signing_key();
    let public = VerifyingKey::from(&key);
    let unknown_id = device_id_for(&public);
    let unknown_fp = fingerprint(&public);
    let start = harness.state.start_pairing().unwrap();
    let (status, body) = post_json(
        &harness.app,
        "/v1/pairing/propose",
        harness.pairing_request_for(&key, "Unknown iPhone", &start.pairing_id, &start.secret),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let devices_path = harness.state_dir.join("devices.json");
    fs::remove_file(&devices_path).unwrap();
    fs::create_dir(&devices_path).unwrap();
    let result = harness.state.confirm_pairing(
        &start.pairing_id,
        &unknown_id,
        &unknown_fp,
        harness.user.clone(),
    );
    assert!(matches!(result, Err(ServiceError::Io(_))));
    harness.assert_absent(&unknown_id);
    assert_eq!(
        harness
            .state
            .pairing_status(&start.pairing_id)
            .unwrap()
            .state
            .as_str(),
        "pending_confirmation"
    );

    fs::remove_dir(&devices_path).unwrap();
    let retry = harness.state.confirm_pairing(
        &start.pairing_id,
        &unknown_id,
        &unknown_fp,
        harness.user.clone(),
    );
    assert!(retry.is_ok());
    assert!(harness.memory_contains(&unknown_id));
    assert!(harness.registry_contains(&unknown_id));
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
fn pairing_advertises_the_configured_host() {
    let harness = Harness::new_with_advertise(
        Duration::from_secs(120),
        Duration::from_secs(30),
        Some("192.168.1.17".parse().unwrap()),
    );
    let start = harness.state.start_pairing().unwrap();
    assert_eq!(start.host, "192.168.1.17");
    assert_eq!(start.port, 7878);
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
        advertise_host: None,
        host_name: "test-pc".to_owned(),
    };
    assert_eq!(
        config.pam_socket_path(),
        directory.path().join("run/pam.sock")
    );
}

/// Faux pair PAM : le binaire de test est copié sous le nom `hyprlock`, puis
/// exécuté en processus séparé. Le service lit le vrai PID et le vrai nom du
/// pair via `SO_PEERCRED` et `/proc`, comme pour Hyprlock.
struct PamSocketPeer {
    _directory: TempDir,
    child: Child,
    stdin: ChildStdin,
}

impl PamSocketPeer {
    fn spawn(socket: &Path, user: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("hyprlock");
        fs::copy(std::env::current_exe().unwrap(), &binary).unwrap();
        let mut permissions = fs::metadata(&binary).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&binary, permissions).unwrap();

        let mut child = Command::new(&binary)
            .args([
                "--exact",
                "pam_socket_peer_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("LMU_TEST_PAM_SOCKET", socket)
            .env("LMU_TEST_PAM_USER", user)
            .env("LMU_TEST_PAM_OUT", directory.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("démarrage du faux pair PAM");
        let stdin = child.stdin.take().unwrap();
        Self {
            _directory: directory,
            child,
            stdin,
        }
    }

    /// Attend un fichier de résultat écrit par le processus fils. Le harnais
    /// de test capture stdout ; un fichier ne dépend pas de ce buffering.
    fn wait_for_json(&self, name: &str) -> Value {
        let path = self._directory.path().join(name);
        for _ in 0..200 {
            if let Ok(bytes) = fs::read(&path) {
                if !bytes.is_empty() {
                    return serde_json::from_slice(&bytes).unwrap();
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("le pair PAM n'a pas écrit {name}");
    }

    fn send_command(&mut self, command: &str) {
        writeln!(self.stdin, "{command}").unwrap();
        self.stdin.flush().unwrap();
    }
}

impl Drop for PamSocketPeer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replayed_signed_proof_is_refused_before_and_after_pam_consume() {
    let harness = Harness::new_for_pam_socket_peer();
    harness.pair().await;

    let server = tokio::spawn(lmu_service::pam::serve(
        Arc::clone(&harness.state),
        harness.pam_socket.clone(),
    ));
    for _ in 0..100 {
        if harness.pam_socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(harness.pam_socket.exists(), "socket PAM non créé");

    let mut peer = PamSocketPeer::spawn(&harness.pam_socket, &harness.user);
    let registered = peer.wait_for_json("registered");
    let lock_id = registered["lock_id"]
        .as_str()
        .expect("lock_id PAM absent")
        .to_owned();

    let challenge = harness.unlock_request().await;
    assert_eq!(challenge["protocol_version"], 2);
    assert_eq!(challenge["lock_id"], lock_id);
    let transcript = b64_decode(challenge["transcript_b64"].as_str().unwrap()).unwrap();
    let parsed = UnlockTranscript::decode(&transcript).unwrap();
    assert_eq!(parsed.device_id, harness.device_id);
    assert_eq!(parsed.user, harness.user);
    assert_eq!(parsed.lock_id, lock_id);

    let signature = harness.sign_unlock(&challenge);
    // La requête JSON signée est construite une seule fois et rejouée
    // octet pour octet.
    let signed_request = json!({
        "challenge_id": challenge["challenge_id"],
        "signature": signature,
    })
    .to_string();

    let (status, body) = post_raw(&harness.app, "/v1/unlock/verify", &signed_request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], true);
    let unlock_id = body["unlock_id"].as_str().unwrap().to_owned();
    assert_eq!(
        harness.state.unlock_status(&unlock_id).unwrap().state,
        "proof_accepted_waiting_pc"
    );

    // Rejeu avant la consommation PAM : refus, le grant d'origine reste intact.
    let (status, body) = post_raw(&harness.app, "/v1/unlock/verify", &signed_request).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "unknown_unlock");
    assert!(body.get("unlock_id").is_none());
    assert_eq!(
        harness.state.unlock_status(&unlock_id).unwrap().state,
        "proof_accepted_waiting_pc"
    );

    peer.send_command("consume");
    let consumed = peer.wait_for_json("consumed");
    assert_eq!(consumed["ok"], true, "{consumed}");
    assert_eq!(consumed["consumed"], true, "{consumed}");
    assert_eq!(
        harness.state.unlock_status(&unlock_id).unwrap().state,
        "grant_consumed"
    );

    // Rejeu après la consommation PAM : refus strict, aucune réactivation.
    let (status, body) = post_raw(&harness.app, "/v1/unlock/verify", &signed_request).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "unknown_unlock");
    assert!(body.get("unlock_id").is_none());
    assert_eq!(
        harness.state.unlock_status(&unlock_id).unwrap().state,
        "grant_consumed"
    );

    // Aucun nouveau grant n'existe : une seconde consommation PAM est refusée.
    peer.send_command("consume");
    let again = peer.wait_for_json("reconsumed");
    assert_eq!(again["ok"], false, "{again}");
    assert_eq!(again["error"], "grant_not_ready", "{again}");

    server.abort();
}

/// Processus fils ignoré par défaut. Le parent le lance depuis la copie
/// nommée `hyprlock` ; sans variable d'environnement, il ne fait rien.
#[test]
#[ignore]
fn pam_socket_peer_child() {
    let Ok(socket) = std::env::var("LMU_TEST_PAM_SOCKET") else {
        return;
    };
    let user = std::env::var("LMU_TEST_PAM_USER").expect("LMU_TEST_PAM_USER manquant");
    let output =
        PathBuf::from(std::env::var("LMU_TEST_PAM_OUT").expect("LMU_TEST_PAM_OUT manquant"));
    let write = |name: &str, value: &Value| {
        fs::write(
            output.join(name),
            serde_json::to_vec(value).expect("sérialisation du résultat PAM"),
        )
        .expect("écriture du résultat PAM");
    };

    let registered = pam_request(
        &socket,
        json!({ "op": "register", "user": user, "service": "hyprlock-audit" }),
    );
    let lock_id = registered["lock_id"]
        .as_str()
        .expect("lock_id PAM absent")
        .to_owned();
    write("registered", &registered);

    let mut command = String::new();
    std::io::stdin().read_line(&mut command).unwrap();
    let consumed = pam_request(&socket, json!({ "op": "consume", "lock_id": lock_id }));
    write("consumed", &consumed);

    command.clear();
    std::io::stdin().read_line(&mut command).unwrap();
    let again = pam_request(&socket, json!({ "op": "consume", "lock_id": lock_id }));
    write("reconsumed", &again);
}

fn pam_request(socket: &str, request: Value) -> Value {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).expect("connexion PAM");
    let mut payload = serde_json::to_vec(&request).unwrap();
    payload.push(b'\n');
    stream.write_all(&payload).unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

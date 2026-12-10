use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    Router,
};
use lmu_protocol::{
    b64_decode, b64_encode, generate_signing_key, sign_transcript, signature_to_b64,
    verifying_key_to_b64, Transcript,
};
use lmu_service::{admin, api, app::AppState, config::Config};
use p256::ecdsa::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

struct Harness {
    _directory: TempDir,
    state: Arc<AppState>,
    app: Router,
    device_id: String,
    signing_key: SigningKey,
}

impl Harness {
    fn new(ttl: Duration, max_total: usize, max_per_device: usize) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            state_dir: directory.path().join("state"),
            runtime_dir: directory.path().join("run"),
            bind: "127.0.0.1:0".parse().unwrap(),
            lan: false,
            tls_cert: directory.path().join("tls/server.crt"),
            tls_key: directory.path().join("tls/server.key"),
            challenge_ttl: ttl,
            pairing_ttl: Duration::from_secs(120),
            unlock_ttl: Duration::from_secs(30),
            grant_ttl: Duration::from_secs(30),
            max_pending_challenges: max_total,
            max_pending_per_device: max_per_device,
            max_pairing_sessions: 4,
            advertise_host: None,
            host_name: "test-pc".to_owned(),
        };
        let state = Arc::new(AppState::load(&config).unwrap());
        let signing_key = generate_signing_key();
        let public = VerifyingKey::from(&signing_key);
        let device = state
            .enroll(
                &verifying_key_to_b64(&public),
                Some("téléphone test".into()),
            )
            .unwrap();
        let app = api::router(Arc::clone(&state));
        Self {
            _directory: directory,
            state,
            app,
            device_id: device.device_id,
            signing_key,
        }
    }

    async fn challenge(&self, target: &str) -> Value {
        let (status, body) = self.challenge_for(&self.device_id, target).await;
        assert_eq!(status, StatusCode::OK, "challenge refusé : {body}");
        body
    }

    async fn challenge_for(&self, device_id: &str, target: &str) -> (StatusCode, Value) {
        post_json(
            &self.app,
            "/v1/challenges",
            json!({ "device_id": device_id, "target": target }),
        )
        .await
    }

    fn sign(&self, challenge: &Value) -> String {
        self.sign_with(&self.signing_key, challenge)
    }

    fn sign_with(&self, key: &SigningKey, challenge: &Value) -> String {
        let bytes = b64_decode(challenge["transcript_b64"].as_str().unwrap()).unwrap();
        signature_to_b64(&sign_transcript(key, &bytes))
    }

    async fn verify(&self, challenge_id: &str, signature: &str) -> (StatusCode, Value) {
        post_json(
            &self.app,
            "/v1/verifications",
            json!({ "challenge_id": challenge_id, "signature": signature }),
        )
        .await
    }
}

async fn post_json(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    post_bytes(app, uri, body.to_string()).await
}

async fn post_bytes(app: &Router, uri: &str, body: String) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn valid_signature_is_authorized_once() {
    let harness = Harness::new(Duration::from_secs(30), 16, 4);
    let challenge = harness.challenge("demo-lock-1").await;

    assert_eq!(challenge["protocol_version"], 1);
    assert_eq!(challenge["purpose"], "unlock");
    assert_eq!(challenge["device_id"], harness.device_id);
    assert_eq!(challenge["target"], "demo-lock-1");
    assert_eq!(challenge["signature_algorithm"], "ECDSA_P256_SHA256_DER");

    let challenge_id = challenge["challenge_id"].as_str().unwrap();
    let signature = harness.sign(&challenge);
    let (status, body) = harness.verify(challenge_id, &signature).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["authorized"], true);
    assert_eq!(body["device_id"], harness.device_id);
    assert_eq!(body["target"], "demo-lock-1");
    assert_eq!(body["authorization_id"].as_str().unwrap().len(), 32);
}

#[tokio::test]
async fn invalid_signature_is_refused_and_challenge_is_consumed() {
    let harness = Harness::new(Duration::from_secs(30), 16, 4);
    let challenge = harness.challenge("demo-lock-1").await;
    let challenge_id = challenge["challenge_id"].as_str().unwrap();

    let wrong_signature =
        signature_to_b64(&sign_transcript(&harness.signing_key, b"autre message"));
    let (status, body) = harness.verify(challenge_id, &wrong_signature).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_signature");

    // La signature invalide a consommé le challenge : rejouer la bonne
    // signature ne doit pas produire d'autorisation.
    let (status, body) = harness
        .verify(challenge_id, &harness.sign(&challenge))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "unknown_challenge");
}

#[tokio::test]
async fn expired_challenge_is_refused() {
    let harness = Harness::new(Duration::from_secs(1), 16, 4);
    let challenge = harness.challenge("demo-lock-1").await;
    let challenge_id = challenge["challenge_id"].as_str().unwrap();
    let signature = harness.sign(&challenge);

    tokio::time::sleep(Duration::from_millis(1100)).await;

    let (status, body) = harness.verify(challenge_id, &signature).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"], "challenge_expired");
}

#[tokio::test]
async fn replay_is_refused() {
    let harness = Harness::new(Duration::from_secs(30), 16, 4);
    let challenge = harness.challenge("demo-lock-1").await;
    let challenge_id = challenge["challenge_id"].as_str().unwrap();
    let signature = harness.sign(&challenge);

    let (status, _) = harness.verify(challenge_id, &signature).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = harness.verify(challenge_id, &signature).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "unknown_challenge");
}

#[tokio::test]
async fn another_device_cannot_answer_a_challenge() {
    let harness = Harness::new(Duration::from_secs(30), 16, 4);
    let challenge = harness.challenge("demo-lock-1").await;
    let challenge_id = challenge["challenge_id"].as_str().unwrap();

    let other_key = generate_signing_key();
    let signature = harness.sign_with(&other_key, &challenge);
    let (status, body) = harness.verify(challenge_id, &signature).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_signature");
}

#[tokio::test]
async fn transcript_is_bound_to_host_device_target_version_and_purpose() {
    let harness = Harness::new(Duration::from_secs(30), 16, 4);

    for mutation in 0..5 {
        let challenge = harness.challenge("demo-lock-1").await;
        let challenge_id = challenge["challenge_id"].as_str().unwrap().to_owned();
        let bytes = b64_decode(challenge["transcript_b64"].as_str().unwrap()).unwrap();

        // On part du transcript encodé par le service, on modifie un champ
        // via la structure (pas via des offsets codés en dur), puis on signe.
        let mutated = match mutation {
            0 => {
                let mut transcript = Transcript::decode(&bytes).unwrap();
                transcript.host_id[0] ^= 1;
                transcript.encode().unwrap()
            }
            1 => {
                let mut transcript = Transcript::decode(&bytes).unwrap();
                transcript.device_id = "dev_autre".to_owned();
                transcript.encode().unwrap()
            }
            2 => {
                let mut transcript = Transcript::decode(&bytes).unwrap();
                transcript.target = "autre-cible".to_owned();
                transcript.encode().unwrap()
            }
            3 => {
                let mut raw = bytes;
                raw[4..6].copy_from_slice(&2u16.to_be_bytes());
                raw
            }
            _ => {
                let mut raw = bytes;
                raw[6] = 2;
                raw
            }
        };

        let signature = signature_to_b64(&sign_transcript(&harness.signing_key, &mutated));
        let (status, body) = harness.verify(&challenge_id, &signature).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "mutation {mutation}: {body}"
        );
        assert_eq!(body["error"], "invalid_signature");
    }
}

#[tokio::test]
async fn revoked_device_is_refused_even_after_challenge_issue() {
    let harness = Harness::new(Duration::from_secs(30), 16, 4);
    let challenge = harness.challenge("demo-lock-1").await;
    let challenge_id = challenge["challenge_id"].as_str().unwrap().to_owned();
    let signature = harness.sign(&challenge);

    harness.state.revoke(&harness.device_id).unwrap();

    let (status, body) = harness.verify(&challenge_id, &signature).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "revoked_device");

    let (status, body) = harness
        .challenge_for(&harness.device_id, "demo-lock-1")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "revoked_device");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_submissions_produce_one_authorization() {
    let harness = Harness::new(Duration::from_secs(30), 16, 4);
    let challenge = harness.challenge("demo-lock-1").await;
    let challenge_id = challenge["challenge_id"].as_str().unwrap().to_owned();
    let signature = harness.sign(&challenge);

    let first = harness.verify(&challenge_id, &signature);
    let second = harness.verify(&challenge_id, &signature);
    let (first, second) = tokio::join!(first, second);

    let successes =
        usize::from(first.0 == StatusCode::OK) + usize::from(second.0 == StatusCode::OK);
    assert_eq!(
        successes, 1,
        "une seule autorisation attendue : {first:?} / {second:?}"
    );
}

#[tokio::test]
async fn malformed_messages_are_refused() {
    let harness = Harness::new(Duration::from_secs(30), 16, 4);

    let (status, _) = harness.challenge_for("dev_inconnu", "demo-lock-1").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = harness.challenge_for(&harness.device_id, "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_target");

    let (status, body) = harness.challenge_for("bad id", "demo-lock-1").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_device_id");

    let (status, _) = post_json(&harness.app, "/v1/challenges", json!({ "device_id": "x" })).await;
    assert!(status.is_client_error(), "champ manquant : {status}");

    let (status, _) = post_bytes(&harness.app, "/v1/challenges", "pas du json".to_owned()).await;
    assert!(status.is_client_error(), "JSON invalide : {status}");

    let oversized = json!({
        "device_id": harness.device_id,
        "target": "a".repeat(9000),
    });
    let (status, _) = post_bytes(&harness.app, "/v1/challenges", oversized.to_string()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let challenge = harness.challenge("demo-lock-1").await;
    let challenge_id = challenge["challenge_id"].as_str().unwrap();

    let (status, body) = harness.verify(challenge_id, "***").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "malformed_signature");

    let (status, body) = harness
        .verify(challenge_id, &b64_encode(b"pas du DER"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Les signatures malformées n'ont pas consommé le challenge.
    let (status, body) = harness
        .verify(challenge_id, &harness.sign(&challenge))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = harness.verify("inconnu", &harness.sign(&challenge)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let request = Request::builder()
        .method("POST")
        .uri("/v1/enroll")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let response = harness.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pending_challenges_are_bounded() {
    let harness = Harness::new(Duration::from_secs(30), 2, 2);
    harness.challenge("demo-lock-1").await;
    harness.challenge("demo-lock-1").await;

    let (status, body) = harness
        .challenge_for(&harness.device_id, "demo-lock-1")
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "too_many_challenges");
}

#[tokio::test]
async fn local_admin_socket_enrolls_and_revokes() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        state_dir: directory.path().join("state"),
        runtime_dir: directory.path().join("run"),
        bind: "127.0.0.1:0".parse().unwrap(),
        lan: false,
        tls_cert: directory.path().join("tls/server.crt"),
        tls_key: directory.path().join("tls/server.key"),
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
    let state = Arc::new(AppState::load(&config).unwrap());
    let app = api::router(Arc::clone(&state));
    let socket = config.admin_socket_path();
    let server = tokio::spawn(admin::serve(Arc::clone(&state), socket.clone()));

    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(socket.exists(), "socket admin non créé");
    let mode = fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "permissions du socket admin");

    let signing_key = generate_signing_key();
    let public_key = verifying_key_to_b64(&VerifyingKey::from(&signing_key));
    let reply = admin_roundtrip(
        &socket,
        json!({ "op": "enroll", "public_key": public_key.clone(), "label": "phone" }),
    )
    .await;
    assert_eq!(reply["ok"], true, "{reply}");
    let device_id = reply["device"]["device_id"].as_str().unwrap().to_owned();

    let (status, body) = post_json(
        &app,
        "/v1/challenges",
        json!({ "device_id": device_id, "target": "demo-lock-1" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let reply = admin_roundtrip(&socket, json!({ "op": "revoke", "device_id": device_id })).await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(reply["device"]["revoked_at"].is_u64());

    let (status, body) = post_json(
        &app,
        "/v1/challenges",
        json!({ "device_id": device_id, "target": "demo-lock-1" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "revoked_device");

    // Ré-enregistrer la même clé est une réactivation explicite.
    let reply = admin_roundtrip(
        &socket,
        json!({ "op": "enroll", "public_key": public_key, "label": "phone" }),
    )
    .await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(reply["device"]["revoked_at"].is_null());

    let (status, body) = post_json(
        &app,
        "/v1/challenges",
        json!({ "device_id": reply["device"]["device_id"], "target": "demo-lock-1" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let reply = admin_roundtrip(&socket, json!({ "op": "list" })).await;
    assert_eq!(reply["devices"].as_array().unwrap().len(), 1);

    let reply = admin_roundtrip(&socket, json!({ "op": "nope" })).await;
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"], "invalid_request");

    let reply = admin_raw(&socket, vec![b'a'; 5000]).await;
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"], "too_large");

    server.abort();
}

async fn admin_roundtrip(socket: &Path, request: Value) -> Value {
    let mut payload = serde_json::to_vec(&request).unwrap();
    payload.push(b'\n');
    admin_raw(socket, payload).await
}

async fn admin_raw(socket: &Path, payload: Vec<u8>) -> Value {
    let socket = socket.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        stream.write_all(&payload).unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    })
    .await
    .unwrap()
}

#[test]
fn non_loopback_bind_is_rejected() {
    let config = Config {
        state_dir: PathBuf::from("/tmp/inutil"),
        runtime_dir: PathBuf::from("/tmp/inutil"),
        bind: "0.0.0.0:7878".parse().unwrap(),
        lan: false,
        tls_cert: PathBuf::from("/tmp/inutil/server.crt"),
        tls_key: PathBuf::from("/tmp/inutil/server.key"),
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
    assert!(config.validate().is_err());

    let zero_port = Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        ..config.clone()
    };
    assert!(zero_port.validate().is_err());

    let loopback = Config {
        bind: "127.0.0.1:7878".parse().unwrap(),
        ..config
    };
    assert!(loopback.validate().is_ok());
}

#[test]
fn lan_mode_requires_tls_and_a_specific_address() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        state_dir: directory.path().join("state"),
        runtime_dir: directory.path().join("run"),
        bind: "0.0.0.0:7878".parse().unwrap(),
        lan: true,
        tls_cert: directory.path().join("state/tls/server.crt"),
        tls_key: directory.path().join("state/tls/server.key"),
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
    assert!(config.validate().is_err(), "0.0.0.0 interdit en LAN");

    let mut loopback = config.clone();
    loopback.bind = "127.0.0.1:7878".parse().unwrap();
    assert!(loopback.validate().is_err(), "TLS manquant");

    fs::create_dir_all(loopback.tls_cert.parent().unwrap()).unwrap();
    fs::write(&loopback.tls_cert, b"cert").unwrap();
    fs::write(&loopback.tls_key, b"key").unwrap();
    fs::set_permissions(&loopback.tls_key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        loopback.validate().is_err(),
        "clé TLS lisible par les autres"
    );
    fs::set_permissions(&loopback.tls_key, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(loopback.validate().is_ok());

    let mut bad_advertise = loopback.clone();
    bad_advertise.advertise_host = Some("0.0.0.0".parse().unwrap());
    assert!(
        bad_advertise.validate().is_err(),
        "adresse annoncée indéterminée"
    );
}

#[tokio::test]
async fn registry_reloads_from_disk_with_the_same_identity() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        state_dir: directory.path().join("state"),
        runtime_dir: directory.path().join("run"),
        bind: "127.0.0.1:0".parse().unwrap(),
        lan: false,
        tls_cert: directory.path().join("tls/server.crt"),
        tls_key: directory.path().join("tls/server.key"),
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

    let key = generate_signing_key();
    let public = VerifyingKey::from(&key);
    let device_id;
    let host_before;
    {
        let state = AppState::load(&config).unwrap();
        host_before = state.host_id_hex();
        device_id = state
            .enroll(&verifying_key_to_b64(&public), Some("persistant".into()))
            .unwrap()
            .device_id;
    }

    let reloaded = AppState::load(&config).unwrap();
    assert_eq!(reloaded.host_id_hex(), host_before);
    let app = api::router(Arc::new(reloaded));
    let (status, body) = post_json(
        &app,
        "/v1/challenges",
        json!({ "device_id": device_id, "target": "demo-lock-1" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

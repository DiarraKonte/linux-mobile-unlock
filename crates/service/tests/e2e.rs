//! Démarre le vrai binaire `lmu-service` sur un port libre et exécute le vrai
//! binaire `lmu-cli`, puis une course de deux vérifications TCP.
//!
//! Ce test est prévu pour `cargo test --workspace` : le binaire `lmu-cli` est
//! construit par les tests de son propre crate.

use std::{
    fs,
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Barrier, Mutex},
    thread,
    time::{Duration, Instant},
};

use lmu_protocol::{
    b64_decode, device_id_for, generate_signing_key, sign_transcript, signature_to_b64,
    signing_key_from_b64, verifying_key_to_b64, wire::ChallengeResponse,
};
use p256::ecdsa::VerifyingKey;
use serde_json::{json, Value};
use tempfile::TempDir;

static E2E_LOCK: Mutex<()> = Mutex::new(());

struct ServiceProcess {
    child: Child,
    stopped: bool,
}

impl ServiceProcess {
    fn stop(&mut self) {
        if self.stopped {
            return;
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.stopped = true;
    }
}

impl Drop for ServiceProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Sandbox {
    service: ServiceProcess,
    directory: TempDir,
    port: u16,
}

impl Sandbox {
    fn start() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let port = free_port();
        let child = Command::new(env!("CARGO_BIN_EXE_lmu-service"))
            .env("LMU_STATE_DIR", directory.path().join("state"))
            .env("LMU_RUNTIME_DIR", directory.path().join("run"))
            .env("LMU_BIND", format!("127.0.0.1:{port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut sandbox = Self {
            service: ServiceProcess {
                child,
                stopped: false,
            },
            directory,
            port,
        };
        sandbox.wait_until_ready();
        sandbox
    }

    fn state_dir(&self) -> PathBuf {
        self.directory.path().join("state")
    }

    fn runtime_dir(&self) -> PathBuf {
        self.directory.path().join("run")
    }

    fn cli_path() -> PathBuf {
        Path::new(env!("CARGO_BIN_EXE_lmu-service"))
            .parent()
            .unwrap()
            .join("lmu-cli")
    }

    fn cli(&self, args: &[&str]) -> Output {
        let cli = Self::cli_path();
        assert!(
            cli.exists(),
            "{} absent : lancer `cargo test --workspace`",
            cli.display()
        );
        Command::new(cli)
            .args(args)
            .env("LMU_STATE_DIR", self.state_dir())
            .env("LMU_RUNTIME_DIR", self.runtime_dir())
            .env("LMU_SERVICE_URL", format!("http://127.0.0.1:{}", self.port))
            .output()
            .unwrap()
    }

    fn wait_until_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", self.port)).is_ok()
                && ureq::get(&format!("http://127.0.0.1:{}/healthz", self.port))
                    .call()
                    .is_ok()
            {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let mut stderr = String::new();
        if let Some(child) = self.service.child.stderr.as_mut() {
            use std::io::Read;
            let _ = child.read_to_string(&mut stderr);
        }
        panic!("service non prêt sur le port {} : {stderr}", self.port);
    }

    fn key_path(&self) -> PathBuf {
        self.state_dir().join("clients/phone-test.key.json")
    }

    fn signing_key(&self) -> p256::ecdsa::SigningKey {
        let payload: Value = serde_json::from_slice(&fs::read(self.key_path()).unwrap()).unwrap();
        signing_key_from_b64(payload["private_key_b64"].as_str().unwrap()).unwrap()
    }
}

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    probe.local_addr().unwrap().port()
}

fn run_service_once(state: PathBuf, runtime: PathBuf, port: u16) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_lmu-service"))
        .env("LMU_STATE_DIR", state)
        .env("LMU_RUNTIME_DIR", runtime)
        .env("LMU_BIND", format!("127.0.0.1:{port}"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("le second service a démarré alors qu'un verrou devait l'en empêcher");
}

#[test]
fn second_service_cannot_share_state_or_runtime() {
    let _guard = E2E_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let sandbox = Sandbox::start();

    // Même état, autre runtime : le verrou d'état doit refuser.
    let other_runtime = sandbox.directory.path().join("run2");
    let output = run_service_once(sandbox.state_dir(), other_runtime, free_port());
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("state_dir déjà utilisé"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Même runtime, autre état : le verrou de runtime doit refuser.
    let other_state = sandbox.directory.path().join("state2");
    let output = run_service_once(other_state, sandbox.runtime_dir(), free_port());
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("runtime_dir déjà utilisé"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn real_binaries_complete_the_demo_and_refuse_replay_and_revocation() {
    let _guard = E2E_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let mut sandbox = Sandbox::start();
    let challenge = sandbox.directory.path().join("challenge.json");
    let before_revoke = sandbox.directory.path().join("avant-revocation.json");

    let keygen = sandbox.cli(&["keygen", "phone-test"]);
    assert!(
        keygen.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );

    let enroll = sandbox.cli(&["enroll", "phone-test"]);
    assert!(
        enroll.status.success(),
        "{}",
        String::from_utf8_lossy(&enroll.stdout)
    );

    let issued = sandbox.cli(&[
        "challenge",
        "phone-test",
        "demo-lock-1",
        "--out",
        challenge.to_str().unwrap(),
    ]);
    assert!(
        issued.status.success(),
        "{}",
        String::from_utf8_lossy(&issued.stderr)
    );

    let accept = sandbox.cli(&[
        "respond",
        "phone-test",
        "--challenge",
        challenge.to_str().unwrap(),
    ]);
    assert_eq!(
        accept.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&accept.stdout),
        String::from_utf8_lossy(&accept.stderr)
    );
    assert!(String::from_utf8_lossy(&accept.stdout).contains("AUTORISATION DE TEST ACCORDÉE"));

    let replay = sandbox.cli(&[
        "respond",
        "phone-test",
        "--challenge",
        challenge.to_str().unwrap(),
    ]);
    assert_eq!(replay.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&replay.stdout).contains("unknown_challenge"));

    let issued = sandbox.cli(&[
        "challenge",
        "phone-test",
        "demo-lock-1",
        "--out",
        before_revoke.to_str().unwrap(),
    ]);
    assert!(issued.status.success());
    let revoke = sandbox.cli(&["revoke", "--name", "phone-test"]);
    assert!(revoke.status.success());

    let revoked = sandbox.cli(&[
        "respond",
        "phone-test",
        "--challenge",
        before_revoke.to_str().unwrap(),
    ]);
    assert_eq!(revoked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&revoked.stdout).contains("revoked_device"));

    let new_challenge = sandbox.cli(&["challenge", "phone-test", "demo-lock-1"]);
    assert_eq!(new_challenge.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&new_challenge.stderr).contains("revoked_device"));

    assert_eq!(mode(&sandbox.state_dir()), 0o700);
    assert_eq!(mode(&sandbox.state_dir().join("clients")), 0o700);
    assert_eq!(mode(&sandbox.key_path()), 0o600);
    assert_eq!(mode(&sandbox.state_dir().join("devices.json")), 0o600);
    assert_eq!(mode(&sandbox.runtime_dir().join("admin.sock")), 0o600);

    // Service arrêté : une erreur de transport est locale (sortie 1), pas un
    // refus d'autorisation (sortie 2).
    sandbox.service.stop();
    let offline = sandbox.cli(&[
        "respond",
        "phone-test",
        "--challenge",
        challenge.to_str().unwrap(),
    ]);
    assert_eq!(
        offline.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&offline.stdout),
        String::from_utf8_lossy(&offline.stderr)
    );
    let output = String::from_utf8_lossy(&offline.stdout);
    assert!(output.contains("ERREUR"), "{output}");
    assert!(!output.contains("REFUSÉ"), "{output}");
}

#[test]
fn two_concurrent_tcp_verifications_produce_one_authorization() {
    let _guard = E2E_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let sandbox = Sandbox::start();
    let challenge_file = sandbox.directory.path().join("challenge.json");

    assert!(sandbox.cli(&["keygen", "phone-test"]).status.success());
    assert!(sandbox.cli(&["enroll", "phone-test"]).status.success());
    let issued = sandbox.cli(&[
        "challenge",
        "phone-test",
        "demo-lock-1",
        "--out",
        challenge_file.to_str().unwrap(),
    ]);
    assert!(issued.status.success());

    let signing_key = sandbox.signing_key();
    let device_id = device_id_for(&VerifyingKey::from(&signing_key));
    let challenge: ChallengeResponse =
        serde_json::from_slice(&fs::read(&challenge_file).unwrap()).unwrap();
    assert_eq!(challenge.device_id, device_id);

    let transcript = b64_decode(&challenge.transcript_b64).unwrap();
    let signature = signature_to_b64(&sign_transcript(&signing_key, &transcript));
    let body = json!({
        "challenge_id": challenge.challenge_id,
        "signature": signature,
    });
    let url = format!("http://127.0.0.1:{}/v1/verifications", sandbox.port);
    let barrier = Arc::new(Barrier::new(3));

    let handles: Vec<_> = (0..2)
        .map(|_| {
            let url = url.clone();
            let body = body.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                match ureq::post(&url).send_json(body) {
                    Ok(response) => response.status(),
                    Err(ureq::Error::Status(status, _)) => status,
                    Err(error) => panic!("transport : {error}"),
                }
            })
        })
        .collect();
    barrier.wait();
    let statuses: Vec<u16> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();

    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|status| **status == 404).count(),
        1,
        "{statuses:?}"
    );
}

#[test]
fn lan_tls_mode_accepts_only_the_pinned_certificate() {
    let _guard = E2E_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    let runtime = directory.path().join("run");
    let port = free_port();
    let cli = Sandbox::cli_path();

    let run_cli = |args: &[&str], url: &str, fingerprint: &str| {
        Command::new(&cli)
            .args(args)
            .env("LMU_STATE_DIR", &state)
            .env("LMU_RUNTIME_DIR", &runtime)
            .env("LMU_SERVICE_URL", url)
            .env("LMU_TLS_FINGERPRINT", fingerprint)
            .output()
            .unwrap()
    };

    let init = run_cli(&["tls-init"], "https://127.0.0.1:1", "");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let shown = run_cli(&["tls-show"], "https://127.0.0.1:1", "");
    assert!(shown.status.success());
    let fingerprint = String::from_utf8_lossy(&shown.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("  empreinte  : "))
        .expect("empreinte affichée")
        .to_owned();
    assert_eq!(fingerprint.len(), 95, "32 octets en hexadécimal séparés");

    let mut child = Command::new(env!("CARGO_BIN_EXE_lmu-service"))
        .env("LMU_STATE_DIR", &state)
        .env("LMU_RUNTIME_DIR", &runtime)
        .env("LMU_BIND", format!("127.0.0.1:{port}"))
        .env("LMU_LAN", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = format!("https://127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        let probe = run_cli(&["tls-probe"], &url, &fingerprint);
        if probe.status.success() && runtime.join("admin.sock").exists() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        panic!("service TLS non prêt sur {url}");
    }

    let wrong = format!("{}00", "00:".repeat(31));
    let wrong = run_cli(&["tls-probe"], &url, &wrong);
    assert!(
        !wrong.status.success(),
        "une mauvaise empreinte doit échouer"
    );
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("empreinte"),
        "stderr: {}",
        String::from_utf8_lossy(&wrong.stderr)
    );

    assert!(run_cli(&["keygen", "phone-test"], &url, &fingerprint)
        .status
        .success());
    assert!(run_cli(&["enroll", "phone-test"], &url, &fingerprint)
        .status
        .success());
    let challenge = directory.path().join("challenge.json");
    let issued = run_cli(
        &[
            "challenge",
            "phone-test",
            "demo-lock-1",
            "--out",
            challenge.to_str().unwrap(),
        ],
        &url,
        &fingerprint,
    );
    assert!(
        issued.status.success(),
        "{}",
        String::from_utf8_lossy(&issued.stderr)
    );
    let accepted = run_cli(
        &[
            "respond",
            "phone-test",
            "--challenge",
            challenge.to_str().unwrap(),
        ],
        &url,
        &fingerprint,
    );
    assert!(
        accepted.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&accepted.stdout),
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert!(String::from_utf8_lossy(&accepted.stdout).contains("AUTORISATION DE TEST"));

    let phone_key = generate_signing_key();
    let public_key = verifying_key_to_b64(&VerifyingKey::from(&phone_key));
    let enrolled = run_cli(
        &[
            "enroll-public-key",
            "--public-key",
            &public_key,
            "--label",
            "iphone-test",
        ],
        &url,
        &fingerprint,
    );
    assert!(
        enrolled.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&enrolled.stdout),
        String::from_utf8_lossy(&enrolled.stderr)
    );
    assert!(String::from_utf8_lossy(&enrolled.stdout).contains("Aucune clé privée"));

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn admin_api_over_tcp_is_absent() {
    let _guard = E2E_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let sandbox = Sandbox::start();
    let key = generate_signing_key();
    let response = ureq::post(&format!("http://127.0.0.1:{}/v1/enroll", sandbox.port))
        .send_json(json!({ "public_key": verifying_key_to_b64(&VerifyingKey::from(&key)) }))
        .unwrap_err();
    match response {
        ureq::Error::Status(status, _) => assert_eq!(status, 404),
        other => panic!("réponse inattendue : {other}"),
    }
}

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use tempfile::TempDir;

struct Sandbox {
    directory: TempDir,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            directory: tempfile::tempdir().unwrap(),
        }
    }

    fn state_dir(&self) -> PathBuf {
        self.directory.path().join("state")
    }

    fn runtime_dir(&self) -> PathBuf {
        self.directory.path().join("run")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_lmu-cli"))
            .args(args)
            .env("LMU_STATE_DIR", self.state_dir())
            .env("LMU_RUNTIME_DIR", self.runtime_dir())
            .env("LMU_SERVICE_URL", "http://127.0.0.1:1")
            .output()
            .unwrap()
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn keygen_protects_the_state_directory_and_the_key() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["keygen", "phone-test"]);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Identité de test créée"), "{stdout}");
    assert!(stdout.contains("dev_"), "{stdout}");

    let state = sandbox.state_dir();
    let clients = state.join("clients");
    let key = clients.join("phone-test.key.json");
    assert_eq!(mode(&state), 0o700, "répertoire d'état");
    assert_eq!(mode(&clients), 0o700, "répertoire des clés");
    assert_eq!(mode(&key), 0o600, "clé privée");

    let payload: serde_json::Value = serde_json::from_slice(&fs::read(&key).unwrap()).unwrap();
    assert_eq!(payload["version"], 1);
    assert_eq!(payload["name"], "phone-test");
    assert!(payload["private_key_b64"].as_str().unwrap().len() >= 40);
}

#[test]
fn keygen_refuses_to_overwrite_without_force() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["keygen", "phone-test"]).status.success());
    let key = sandbox.state_dir().join("clients/phone-test.key.json");
    let first = fs::read(&key).unwrap();

    let refused = sandbox.run(&["keygen", "phone-test"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("existe déjà"),
        "stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(fs::read(&key).unwrap(), first, "clé inchangée après refus");

    let forced = sandbox.run(&["keygen", "phone-test", "--force"]);
    assert!(
        forced.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert_ne!(fs::read(&key).unwrap(), first, "clé remplacée avec --force");
    assert_eq!(mode(&key), 0o600);
}

#[test]
fn keygen_does_not_rewrite_existing_state_permissions() {
    let sandbox = Sandbox::new();
    let state = sandbox.state_dir();
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();

    let output = sandbox.run(&["keygen", "phone-test"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(mode(&state), 0o755, "répertoire existant non re-chmodé");
    assert_eq!(mode(&state.join("clients")), 0o700);
    assert_eq!(mode(&state.join("clients/phone-test.key.json")), 0o600);
}

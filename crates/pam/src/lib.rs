//! Module PAM du jalon 3.
//!
//! Le module s'exécute dans le processus de Hyprlock, avec l'UID de
//! l'utilisateur. Il ne contient aucun secret et ne reçoit jamais la clé
//! privée du téléphone. Il demande au service local :
//! 1. d'enregistrer l'instance de verrouillage (le PID vient de SO_PEERCRED) ;
//! 2. de consommer un grant après confirmation de l'utilisateur.
//!
//! Toute erreur retourne PAM_IGNORE : la pile PAM continue vers le mot de
//! passe. Aucun chemin ne retourne PAM_SUCCESS sans grant consommé.

use std::{
    ffi::OsStr,
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;

#[cfg(not(test))]
const PAM_SUCCESS: libc::c_int = 0;
#[cfg(not(test))]
const PAM_IGNORE: libc::c_int = 25;
#[cfg(not(test))]
const PAM_PROMPT_ECHO_OFF: libc::c_int = 1;
#[cfg(not(test))]
const PAM_SERVICE: libc::c_int = 1;
#[cfg(not(test))]
const PAM_USER: libc::c_int = 2;
#[cfg(not(test))]
const PAM_AUTHTOK: libc::c_int = 6;
const DEFAULT_SERVICE: &str = "hyprlock-audit";
const MAX_RESPONSE: usize = 4096;
#[cfg(not(test))]
const MAX_PASSWORD: usize = 1024;
const IO_TIMEOUT: Duration = Duration::from_millis(200);

#[derive(Debug, Deserialize)]
struct PamResponse {
    ok: bool,
    #[serde(default)]
    lock_id: Option<String>,
    #[serde(default)]
    consumed: Option<bool>,
}

fn socket_path_for(uid: u32, xdg_runtime: Option<&OsStr>) -> PathBuf {
    if let Some(base) = xdg_runtime {
        return PathBuf::from(base).join("linux-mobile-unlock/pam.sock");
    }
    PathBuf::from(format!("/run/user/{uid}/linux-mobile-unlock/pam.sock"))
}

#[allow(dead_code)]
fn socket_path() -> PathBuf {
    let uid = unsafe { libc::geteuid() };
    socket_path_for(uid, std::env::var_os("XDG_RUNTIME_DIR").as_deref())
}

#[allow(dead_code)]
fn expected_service() -> String {
    std::env::var("LMU_PAM_SERVICE").unwrap_or_else(|_| DEFAULT_SERVICE.to_owned())
}

fn request(stream: &mut UnixStream, value: serde_json::Value) -> Option<PamResponse> {
    let mut payload = serde_json::to_vec(&value).ok()?;
    payload.push(b'\n');
    stream.write_all(&payload).ok()?;
    stream.flush().ok()?;
    let mut reader = BufReader::new(stream).take((MAX_RESPONSE + 1) as u64);
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 || line.len() > MAX_RESPONSE {
        return None;
    }
    serde_json::from_str(line.trim_end()).ok()
}

fn connect_to(path: &Path) -> Option<UnixStream> {
    let stream = UnixStream::connect(path).ok()?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
    Some(stream)
}

fn register_at(path: &Path, user: &str, service: &str) -> Option<String> {
    let mut stream = connect_to(path)?;
    let response = request(
        &mut stream,
        serde_json::json!({ "op": "register", "user": user, "service": service }),
    )?;
    if !response.ok {
        return None;
    }
    response.lock_id
}

fn consume_at(path: &Path, lock_id: &str) -> bool {
    let Some(mut stream) = connect_to(path) else {
        return false;
    };
    let Some(response) = request(
        &mut stream,
        serde_json::json!({ "op": "consume", "lock_id": lock_id }),
    ) else {
        return false;
    };
    response.ok && response.consumed == Some(true)
}

#[allow(dead_code)]
fn register(user: &str, service: &str) -> Option<String> {
    register_at(&socket_path(), user, service)
}

#[allow(dead_code)]
fn consume(lock_id: &str) -> bool {
    consume_at(&socket_path(), lock_id)
}

#[cfg(not(test))]
mod ffi {
    use std::{
        ffi::{CStr, CString},
        os::raw::{c_char, c_int, c_void},
        ptr,
    };

    use super::*;

    #[repr(C)]
    pub struct PamHandle {
        _private: [u8; 0],
    }

    extern "C" {
        fn pam_get_item(pamh: *mut PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
        fn pam_prompt(
            pamh: *mut PamHandle,
            style: c_int,
            response: *mut *mut c_char,
            fmt: *const c_char,
            ...
        ) -> c_int;
        fn pam_set_item(pamh: *mut PamHandle, item_type: c_int, item: *const c_void) -> c_int;
    }

    fn item_string(pamh: *mut PamHandle, item_type: c_int) -> Option<String> {
        let mut value: *const c_void = ptr::null();
        let code = unsafe { pam_get_item(pamh, item_type, &mut value) };
        if code != PAM_SUCCESS || value.is_null() {
            return None;
        }
        let text = unsafe { CStr::from_ptr(value as *const c_char) };
        text.to_str().ok().map(str::to_owned)
    }

    fn prompt(pamh: *mut PamHandle) -> Option<String> {
        let text = CString::new(
            "Déverrouillage par téléphone : approuvez sur l'iPhone puis appuyez sur Entrée. Sinon, tapez votre mot de passe.",
        )
        .ok()?;
        let mut response: *mut c_char = ptr::null_mut();
        let code = unsafe { pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &mut response, text.as_ptr()) };
        if code != PAM_SUCCESS || response.is_null() {
            return None;
        }
        let value = unsafe { CStr::from_ptr(response) }
            .to_string_lossy()
            .into_owned();
        unsafe { libc::free(response as *mut c_void) };
        Some(value)
    }

    fn set_authtok(pamh: *mut PamHandle, password: &str) -> bool {
        if password.len() > MAX_PASSWORD {
            return false;
        }
        let Ok(password) = CString::new(password) else {
            return false;
        };
        let code = unsafe { pam_set_item(pamh, PAM_AUTHTOK, password.as_ptr() as *const c_void) };
        code == PAM_SUCCESS
    }

    fn authenticate(pamh: *mut PamHandle) -> bool {
        if pamh.is_null() {
            return false;
        }
        let Some(user) = item_string(pamh, PAM_USER) else {
            return false;
        };
        let Some(service) = item_string(pamh, PAM_SERVICE) else {
            return false;
        };
        if service != expected_service() {
            return false;
        }
        let Some(lock_id) = register(&user, &service) else {
            return false;
        };
        // L'invite est le point de confirmation : le module ne retourne
        // jamais PAM_SUCCESS sans cette interaction utilisateur.
        let Some(input) = prompt(pamh) else {
            return false;
        };
        if consume(&lock_id) {
            return true;
        }
        if !input.is_empty() {
            // pam_unix try_first_pass réutilise ce mot de passe. Il n'est
            // jamais envoyé au service ni journalisé.
            let _ = set_authtok(pamh, &input);
        }
        false
    }

    #[no_mangle]
    pub extern "C" fn pam_sm_authenticate(
        pamh: *mut PamHandle,
        _flags: c_int,
        _argc: c_int,
        _argv: *const *const c_char,
    ) -> c_int {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| authenticate(pamh)));
        if matches!(result, Ok(true)) {
            PAM_SUCCESS
        } else {
            PAM_IGNORE
        }
    }

    #[no_mangle]
    pub extern "C" fn pam_sm_setcred(
        _pamh: *mut PamHandle,
        _flags: c_int,
        _argc: c_int,
        _argv: *const *const c_char,
    ) -> c_int {
        PAM_SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::net::UnixListener,
        sync::atomic::{AtomicUsize, Ordering},
        thread,
        time::Instant,
    };

    use super::*;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct FakeServer {
        dir: PathBuf,
        path: PathBuf,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl FakeServer {
        fn join(&mut self) {
            if let Some(handle) = self.handle.take() {
                handle.join().unwrap();
            }
        }
    }

    impl Drop for FakeServer {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn fake_server(response: Option<&'static str>, delay: Duration) -> FakeServer {
        let unique = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("lmu-pam-test-{}-{unique}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pam.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let handle = thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            thread::sleep(delay);
            if let Some(response) = response {
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        FakeServer {
            dir,
            path,
            handle: Some(handle),
        }
    }

    #[test]
    fn socket_path_uses_xdg_runtime_or_uid() {
        assert_eq!(
            socket_path_for(1000, Some(OsStr::new("/run/user/1000"))),
            PathBuf::from("/run/user/1000/linux-mobile-unlock/pam.sock")
        );
        assert_eq!(
            socket_path_for(1000, None),
            PathBuf::from("/run/user/1000/linux-mobile-unlock/pam.sock")
        );
    }

    #[test]
    fn response_requires_ok_and_consumed() {
        let response: PamResponse = serde_json::from_str(r#"{"ok":true,"consumed":true}"#).unwrap();
        assert!(response.ok);
        assert_eq!(response.consumed, Some(true));
        assert_eq!(response.lock_id, None);
        let response: PamResponse = serde_json::from_str(r#"{"ok":false}"#).unwrap();
        assert!(!response.ok);
        assert_eq!(response.consumed, None);
    }

    #[test]
    fn service_name_is_hyprlock_audit_by_default() {
        assert_eq!(DEFAULT_SERVICE, "hyprlock-audit");
    }

    #[test]
    fn register_accepts_only_a_lock_id() {
        let mut server = fake_server(
            Some("{\"ok\":true,\"lock_id\":\"0123456789abcdef0123456789abcdef\"}\n"),
            Duration::ZERO,
        );
        let lock = register_at(&server.path, "alice", "hyprlock-audit");
        assert_eq!(lock.as_deref(), Some("0123456789abcdef0123456789abcdef"));
        server.join();
    }

    #[test]
    fn register_refuses_error_and_malformed_responses() {
        let mut refused = fake_server(Some("{\"ok\":false}\n"), Duration::ZERO);
        assert_eq!(register_at(&refused.path, "alice", "hyprlock-audit"), None);
        refused.join();

        let mut malformed = fake_server(Some("pas du JSON\n"), Duration::ZERO);
        assert_eq!(
            register_at(&malformed.path, "alice", "hyprlock-audit"),
            None
        );
        malformed.join();
    }

    #[test]
    fn absent_socket_is_not_an_authorization() {
        let dir = std::env::temp_dir().join(format!("lmu-pam-absent-{}", std::process::id()));
        let path = dir.join("absent.sock");
        assert_eq!(register_at(&path, "alice", "hyprlock-audit"), None);
        assert!(!consume_at(&path, "0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn timeout_is_not_an_authorization() {
        let mut server = fake_server(
            Some("{\"ok\":true,\"lock_id\":\"0123456789abcdef0123456789abcdef\"}\n"),
            Duration::from_millis(500),
        );
        let start = Instant::now();
        assert_eq!(register_at(&server.path, "alice", "hyprlock-audit"), None);
        assert!(start.elapsed() < Duration::from_millis(450));
        server.join();
    }

    #[test]
    fn consume_requires_consumed_true() {
        let mut consumed = fake_server(Some("{\"ok\":true,\"consumed\":true}\n"), Duration::ZERO);
        assert!(consume_at(
            &consumed.path,
            "0123456789abcdef0123456789abcdef"
        ));
        consumed.join();

        let mut not_consumed =
            fake_server(Some("{\"ok\":true,\"consumed\":false}\n"), Duration::ZERO);
        assert!(!consume_at(
            &not_consumed.path,
            "0123456789abcdef0123456789abcdef"
        ));
        not_consumed.join();
    }
}

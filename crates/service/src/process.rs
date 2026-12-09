use std::{
    ffi::{CStr, CString},
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
};

use tracing::{debug, warn};

use crate::ServiceError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub uid: u32,
    pub starttime: u64,
    pub exe: String,
    pub comm: String,
}

impl ProcessInfo {
    pub fn is_hyprlock(&self) -> bool {
        let matches = |name: &str| name == "hyprlock" || name.starts_with("hyprlock-");
        if self.exe.is_empty() {
            // `exe` a été refusé par Yama : le nom court est le seul indice.
            return matches(&self.comm);
        }
        Path::new(&self.exe)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(matches)
    }
}

/// Lit l'identité d'un processus depuis le noyau. Le PID vient de
/// `SO_PEERCRED`, jamais d'un champ JSON.
pub fn process_info(pid: u32) -> Result<ProcessInfo, ServiceError> {
    process_info_from_root(Path::new("/proc"), pid)
}

pub fn process_info_from_root(proc_root: &Path, pid: u32) -> Result<ProcessInfo, ServiceError> {
    let directory = proc_root.join(pid.to_string());
    let stat = fs::read_to_string(directory.join("stat")).map_err(|error| {
        debug!(pid, error = %error, "stat du processus appelant illisible");
        ServiceError::ProcessUnavailable
    })?;
    let starttime = parse_starttime(&stat).ok_or_else(|| {
        warn!(pid, "starttime du processus appelant illisible");
        ServiceError::ProcessUnavailable
    })?;
    let comm = parse_comm(&stat).ok_or_else(|| {
        warn!(pid, "nom du processus appelant illisible");
        ServiceError::ProcessUnavailable
    })?;
    // Yama ptrace_scope=1 peut refuser la lecture de `/proc/<pid>/exe`
    // depuis un service qui n'est pas l'ancêtre du processus. Le nom
    // court (`comm`), déjà présent dans `stat`, reste lisible.
    let exe = match fs::read_link(directory.join("exe")) {
        Ok(path) => path.to_string_lossy().into_owned(),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            debug!(pid, error = %error, "exe du processus appelant illisible, repli sur comm");
            String::new()
        }
        Err(error) => {
            warn!(pid, error = %error, "exe du processus appelant illisible");
            return Err(ServiceError::ProcessUnavailable);
        }
    };
    let uid = fs::metadata(&directory)
        .map_err(|error| {
            warn!(pid, error = %error, "uid du processus appelant illisible");
            ServiceError::ProcessUnavailable
        })?
        .uid();
    Ok(ProcessInfo {
        pid,
        uid,
        starttime,
        exe,
        comm,
    })
}

/// Le champ 22 de `/proc/<pid>/stat` est le starttime. Le nom de commande
/// peut contenir des espaces et des parenthèses : on repère la dernière `)`.
fn parse_starttime(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 1..)?.trim_start();
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Le nom court est entre la première `(` et la dernière `)`.
fn parse_comm(stat: &str) -> Option<String> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    stat.get(open + 1..close).map(str::to_owned)
}

pub fn read_boot_id() -> Result<String, ServiceError> {
    read_boot_id_from(Path::new("/proc/sys/kernel/random/boot_id"))
}

pub fn read_boot_id_from(path: &Path) -> Result<String, ServiceError> {
    let value = fs::read_to_string(path)
        .map_err(|_| ServiceError::CorruptState("boot_id illisible".to_owned()))?;
    let value = value.trim().to_ascii_lowercase();
    if !lmu_protocol::valid_boot_id(&value) {
        return Err(ServiceError::CorruptState("boot_id invalide".to_owned()));
    }
    Ok(value)
}

pub fn uid_for_user(user: &str) -> Option<u32> {
    let name = CString::new(user).ok()?;
    let mut passwd = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buffer = vec![0i8; 16 * 1024];
    let code = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut passwd,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 || result.is_null() {
        None
    } else {
        Some(passwd.pw_uid)
    }
}

pub fn username_for_uid(uid: u32) -> Option<String> {
    let mut passwd = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buffer = vec![0i8; 16 * 1024];
    let code = unsafe {
        libc::getpwuid_r(
            uid,
            &mut passwd,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 || result.is_null() || passwd.pw_name.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(passwd.pw_name) };
    name.to_str().ok().map(str::to_owned)
}

/// Vérifie que le processus existe encore avec le même starttime.
pub fn process_is_alive(pid: u32, starttime: u64) -> bool {
    process_info(pid)
        .map(|info| info.starttime == starttime)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn parses_starttime_with_spaces_and_parentheses() {
        let stat = "123 (hypr lock (test)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 4242 20";
        assert_eq!(parse_starttime(stat), Some(4242));
    }

    #[test]
    fn reads_process_identity_from_a_fake_proc_tree() {
        let directory = tempfile::tempdir().unwrap();
        let proc_root = directory.path().join("proc");
        let pid_dir = proc_root.join("123");
        fs::create_dir_all(&pid_dir).unwrap();
        fs::write(
            pid_dir.join("stat"),
            "123 (hyprlock) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 4242 20",
        )
        .unwrap();
        let exe = directory.path().join("hyprlock");
        fs::write(&exe, b"fake").unwrap();
        symlink(&exe, pid_dir.join("exe")).unwrap();

        let info = process_info_from_root(&proc_root, 123).unwrap();
        assert_eq!(info.pid, 123);
        assert_eq!(info.starttime, 4242);
        assert_eq!(info.comm, "hyprlock");
        assert!(info.is_hyprlock());
        assert_eq!(info.uid, unsafe { libc::geteuid() });
    }

    #[test]
    fn rejects_a_non_hyprlock_process() {
        let info = ProcessInfo {
            pid: 1,
            uid: 1000,
            starttime: 1,
            exe: "/usr/bin/bash".to_owned(),
            comm: "bash".to_owned(),
        };
        assert!(!info.is_hyprlock());
    }

    #[test]
    fn accepts_the_kernel_comm_when_exe_is_unreadable() {
        let info = ProcessInfo {
            pid: 597,
            uid: 1000,
            starttime: 123,
            exe: String::new(),
            comm: "hyprlock".to_owned(),
        };
        assert!(info.is_hyprlock());
    }

    #[test]
    fn rejects_a_foreign_exe_even_with_a_hyprlock_comm() {
        let info = ProcessInfo {
            pid: 597,
            uid: 1000,
            starttime: 123,
            exe: "/usr/bin/bash".to_owned(),
            comm: "hyprlock".to_owned(),
        };
        assert!(!info.is_hyprlock());
    }
}

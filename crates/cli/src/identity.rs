use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use lmu_protocol::{
    device_id_for, fingerprint, generate_signing_key, signing_key_from_b64, signing_key_to_b64,
    verifying_key_to_b64,
};
use p256::ecdsa::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct KeyFile {
    version: u32,
    name: String,
    private_key_b64: String,
}

pub struct Identity {
    pub name: String,
    pub device_id: String,
    pub signing_key: SigningKey,
}

impl Identity {
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.signing_key)
    }

    pub fn public_key_b64(&self) -> String {
        verifying_key_to_b64(&self.verifying_key())
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.verifying_key())
    }
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if valid {
        Ok(())
    } else {
        Err("nom invalide : 1 à 32 caractères [A-Za-z0-9_-], sans point initial".to_owned())
    }
}

pub fn key_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("clients").join(format!("{name}.key.json"))
}

pub fn create_identity(
    state_dir: &Path,
    name: &str,
    force: bool,
) -> Result<(Identity, PathBuf), String> {
    validate_name(name)?;
    // Ne jamais re-chmoder un répertoire existant arbitraire.
    ensure_private_dir(state_dir)?;
    let directory = state_dir.join("clients");
    ensure_private_dir(&directory)?;

    let path = key_path(state_dir, name);
    let key = generate_signing_key();
    let payload = KeyFile {
        version: 1,
        name: name.to_owned(),
        private_key_b64: signing_key_to_b64(&key),
    };
    let bytes = serde_json::to_vec_pretty(&payload).map_err(|error| error.to_string())?;

    write_key_file(&path, &bytes, force)?;

    let identity = Identity {
        name: name.to_owned(),
        device_id: device_id_for(&VerifyingKey::from(&key)),
        signing_key: key,
    };
    Ok((identity, path))
}

pub(crate) fn ensure_private_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir() {
                return Err(format!("{} n'est pas un répertoire", path.display()));
            }
            if metadata.permissions().mode() & 0o022 != 0 {
                return Err(format!(
                    "{} est inscriptible par le groupe ou les autres",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|error| format!("{} : {error}", path.display()))?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|error| format!("permissions {} : {error}", path.display()))
        }
        Err(error) => Err(format!("{} : {error}", path.display())),
    }
}

pub(crate) fn write_key_file(path: &Path, bytes: &[u8], force: bool) -> Result<(), String> {
    if force {
        // Écriture dans un fichier temporaire puis `rename` : l'ancienne clé
        // reste intacte si l'écriture échoue.
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "nom de clé invalide".to_owned())?;
        let temporary = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| format!("création de {} : {error}", temporary.display()))?;
        let written = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()
        })();
        if let Err(error) = written {
            drop(file);
            let _ = fs::remove_file(&temporary);
            return Err(format!("écriture de {} : {error}", temporary.display()));
        }
        drop(file);
        fs::rename(&temporary, path).map_err(|error| {
            let _ = fs::remove_file(&temporary);
            format!("remplacement de {} : {error}", path.display())
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("permissions de {} : {error}", path.display()))?;
        Ok(())
    } else {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    format!(
                        "{} existe déjà (utiliser --force pour écraser la clé)",
                        path.display()
                    )
                } else {
                    format!("création de {} : {error}", path.display())
                }
            })?;
        let written = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()
        })();
        if let Err(error) = written {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(format!("écriture de {} : {error}", path.display()));
        }
        drop(file);
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("permissions de {} : {error}", path.display()))?;
        Ok(())
    }
}

pub fn load_identity(state_dir: &Path, name: &str) -> Result<Identity, String> {
    validate_name(name)?;
    let path = key_path(state_dir, name);
    let metadata =
        fs::symlink_metadata(&path).map_err(|_| format!("clé introuvable : {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "{} est un lien symbolique : clé refusée",
            path.display()
        ));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{} n'est pas un fichier régulier : clé refusée",
            path.display()
        ));
    }
    // O_NOFOLLOW ferme la course symlink et O_NONBLOCK évite de bloquer sur
    // un FIFO substitué entre la vérification et l'ouverture.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|error| format!("ouverture de {} : {error}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("{} : {error}", path.display()))?;
    if !opened.file_type().is_file() {
        return Err(format!(
            "{} n'est pas un fichier régulier : clé refusée",
            path.display()
        ));
    }
    if opened.permissions().mode() & 0o077 != 0 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| {
                format!(
                    "{} est accessible à d'autres utilisateurs et chmod 600 a échoué : {error}",
                    path.display()
                )
            })?;
        eprintln!(
            "permissions de {} resserrées à 0600 avant utilisation",
            path.display()
        );
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| format!("{} : {error}", path.display()))?;
    let file: KeyFile = serde_json::from_slice(&bytes)
        .map_err(|error| format!("{} illisible : {error}", path.display()))?;
    if file.version != 1 {
        return Err(format!("{} : version de clé inconnue", path.display()));
    }
    let key = signing_key_from_b64(&file.private_key_b64)
        .map_err(|error| format!("clé invalide : {error}"))?;
    Ok(Identity {
        name: file.name,
        device_id: device_id_for(&VerifyingKey::from(&key)),
        signing_key: key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    #[test]
    fn load_identity_rejects_non_regular_files() {
        let base = tempfile::tempdir().unwrap();
        let state = base.path().join("state");
        ensure_private_dir(&state).unwrap();
        let clients = state.join("clients");
        ensure_private_dir(&clients).unwrap();

        let directory = clients.join("dir.key.json");
        fs::create_dir(&directory).unwrap();
        let before = fs::metadata(&directory).unwrap().permissions().mode() & 0o777;
        let error = load_identity(&state, "dir")
            .err()
            .expect("un répertoire doit être refusé");
        assert!(error.contains("fichier régulier"), "{error}");
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            before,
            "un répertoire ne doit pas être chmodé"
        );

        let fifo = clients.join("fifo.key.json");
        let fifo_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
        let error = load_identity(&state, "fifo")
            .err()
            .expect("un FIFO doit être refusé sans blocage");
        assert!(error.contains("fichier régulier"), "{error}");
    }
}

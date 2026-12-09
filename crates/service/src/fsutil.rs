use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

/// Crée le répertoire en 0700 s'il manque ; ne modifie jamais les permissions
/// d'un répertoire existant, mais refuse qu'il soit inscriptible par le groupe
/// ou les autres.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{} n'est pas un répertoire", path.display()),
                ));
            }
            // Ne jamais modifier les permissions d'un répertoire existant
            // arbitraire (`LMU_STATE_DIR=/tmp` ne doit pas changer /tmp).
            // Un répertoire inscriptible par le groupe ou les autres est
            // refusé, car il permettrait de remplacer des fichiers d'état.
            if metadata.permissions().mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} est inscriptible par le groupe ou les autres",
                        path.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        }
        Err(error) => Err(error),
    }
}

/// Écrit via un fichier temporaire 0600 puis `rename`, pour ne jamais laisser
/// un fichier partiellement écrit ni lisible par un autre UID.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "chemin sans parent"))?;
    ensure_private_dir(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "nom de fichier invalide"))?;
    let temporary = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&temporary, path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Verrou exclusif non bloquant sur `directory/file_name`.
///
/// Le fichier est conservé ouvert par l'appelant : le noyau relâche le `flock`
/// à la fermeture ou à la mort du processus. Le service verrouille ainsi
/// `state/state.lock` (état persistant) et `runtime/runtime.lock` (socket).
pub fn lock_instance(directory: &Path, file_name: &str) -> io::Result<File> {
    ensure_private_dir(directory)?;
    let path = directory.join(file_name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_lock_is_exclusive() {
        let directory = tempfile::tempdir().unwrap();
        let first = lock_instance(directory.path(), "state.lock").unwrap();
        assert!(lock_instance(directory.path(), "state.lock").is_err());
        drop(first);
        assert!(lock_instance(directory.path(), "state.lock").is_ok());
    }

    #[test]
    fn existing_directory_permissions_are_not_rewritten() {
        let base = tempfile::tempdir().unwrap();
        let state = base.path().join("state");
        ensure_private_dir(&state).unwrap();
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o700
        );

        fs::set_permissions(&state, fs::Permissions::from_mode(0o750)).unwrap();
        ensure_private_dir(&state).unwrap();
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o750,
            "un répertoire existant ne doit pas être re-chmodé"
        );

        let shared = base.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ensure_private_dir(&shared).is_err());
    }
}

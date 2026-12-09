//! Socket Unix réservé au module PAM. Le PID et l'UID viennent de
//! `SO_PEERCRED`, jamais d'un champ JSON. Le module ne peut donc pas
//! déclarer une autre instance de Hyprlock.

use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use lmu_protocol::wire::{PamRequest, PamResponse};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};
use tracing::{info, warn};

use crate::{process, AppState};

const MAX_PAM_LINE: usize = 4096;
const PAM_TIMEOUT: Duration = Duration::from_secs(2);
const PAM_SERVICE: &str = "hyprlock-audit";

pub async fn serve(state: Arc<AppState>, path: PathBuf) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        crate::fsutil::ensure_private_dir(parent)?;
    }
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            fs::remove_file(&path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} existe et n'est pas un socket", path.display()),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    info!(
        socket = %path.display(),
        "socket PAM local prêt (même UID uniquement)"
    );

    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(error) = handle_connection(stream, state).await {
                warn!(error = %error, "connexion PAM interrompue");
            }
        });
    }
}

async fn handle_connection(mut stream: UnixStream, state: Arc<AppState>) -> io::Result<()> {
    let credentials = stream.peer_cred()?;
    let service_uid = unsafe { libc::geteuid() };
    if credentials.uid() != service_uid {
        let _ = write_response(
            &mut stream,
            &PamResponse::error("forbidden", "UID différent du service"),
        )
        .await;
        return Ok(());
    }
    let Some(pid) = credentials.pid() else {
        let _ = write_response(
            &mut stream,
            &PamResponse::error("no_peer_pid", "PID du pair indisponible"),
        )
        .await;
        return Ok(());
    };
    let Ok(pid) = u32::try_from(pid) else {
        let _ = write_response(
            &mut stream,
            &PamResponse::error("bad_peer_pid", "PID du pair invalide"),
        )
        .await;
        return Ok(());
    };

    let line = match tokio::time::timeout(PAM_TIMEOUT, read_line(&mut stream)).await {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => {
            write_response(
                &mut stream,
                &PamResponse::error("too_large", "ligne PAM incomplète ou trop longue"),
            )
            .await?;
            stream.shutdown().await?;
            return Ok(());
        }
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            write_response(
                &mut stream,
                &PamResponse::error("timeout", "requête PAM trop lente"),
            )
            .await?;
            stream.shutdown().await?;
            return Ok(());
        }
    };

    let response = match serde_json::from_str::<PamRequest>(&line) {
        Ok(request) => dispatch(&state, request, pid, credentials.uid()),
        Err(error) => PamResponse::error("invalid_request", &error.to_string()),
    };
    write_response(&mut stream, &response).await?;
    stream.shutdown().await?;
    Ok(())
}

fn dispatch(state: &AppState, request: PamRequest, pid: u32, uid: u32) -> PamResponse {
    match request {
        PamRequest::Register { user, service } => {
            if service != PAM_SERVICE {
                return PamResponse::error("wrong_service", "service PAM inattendu");
            }
            let info = match process::process_info(pid) {
                Ok(info) => info,
                Err(error) => return PamResponse::error(error.code(), &error.to_string()),
            };
            if !info.is_hyprlock() {
                return PamResponse::error("not_hyprlock", "le pair n'est pas Hyprlock");
            }
            if info.uid != uid {
                return PamResponse::error("uid_mismatch", "UID du processus incohérent");
            }
            if process::uid_for_user(&user) != Some(uid) {
                return PamResponse::error("wrong_user", "utilisateur différent du processus");
            }
            match state.register_lock(user, uid, info.pid, info.starttime) {
                Ok(lock) => PamResponse::registered(lock.lock_id),
                Err(error) => PamResponse::error(error.code(), &error.to_string()),
            }
        }
        PamRequest::Consume { lock_id } => {
            let info = match process::process_info(pid) {
                Ok(info) => info,
                Err(error) => return PamResponse::error(error.code(), &error.to_string()),
            };
            if !info.is_hyprlock() {
                return PamResponse::error("not_hyprlock", "le pair n'est pas Hyprlock");
            }
            match state.consume_grant(&lock_id, info.pid, info.starttime, uid) {
                Ok(_) => PamResponse::consumed(),
                Err(error) => PamResponse::error(error.code(), &error.to_string()),
            }
        }
    }
}

async fn read_line(stream: &mut UnixStream) -> io::Result<Option<String>> {
    let reader = BufReader::new(stream);
    let mut limited = reader.take((MAX_PAM_LINE + 1) as u64);
    let mut line = String::new();
    let read = limited.read_line(&mut line).await?;
    if read == 0 {
        return Ok(None);
    }
    if !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ligne PAM incomplète",
        ));
    }
    if line.len() - 1 > MAX_PAM_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ligne PAM trop longue",
        ));
    }
    Ok(Some(line))
}

async fn write_response(stream: &mut UnixStream, response: &PamResponse) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(response)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.flush().await
}

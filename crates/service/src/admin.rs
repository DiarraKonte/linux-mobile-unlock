//! Commandes d'administration strictement locales : socket Unix sous
//! `XDG_RUNTIME_DIR`, permissions 0600, UID du pair identique à celui du
//! service. Aucune route HTTP ne permet d'ajouter une clé de confiance.

use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use lmu_protocol::wire::{AdminRequest, AdminResponse};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};
use tracing::{info, warn};

use crate::AppState;

const MAX_ADMIN_LINE: usize = 4096;
const ADMIN_TIMEOUT: Duration = Duration::from_secs(5);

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
        "socket d'administration local prêt (même UID uniquement)"
    );

    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(error) = handle_connection(stream, state).await {
                warn!(error = %error, "connexion d'administration interrompue");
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
            &AdminResponse::error("forbidden", "UID différent du service"),
        )
        .await;
        return Ok(());
    }

    let line = match tokio::time::timeout(ADMIN_TIMEOUT, read_line(&mut stream)).await {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => {
            write_response(
                &mut stream,
                &AdminResponse::error(
                    "too_large",
                    "ligne d'administration incomplète ou supérieure à 4096 octets",
                ),
            )
            .await?;
            stream.shutdown().await?;
            return Ok(());
        }
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            write_response(
                &mut stream,
                &AdminResponse::error("timeout", "requête d'administration trop lente"),
            )
            .await?;
            stream.shutdown().await?;
            return Ok(());
        }
    };

    let user = crate::process::username_for_uid(credentials.uid());
    let response = match serde_json::from_str::<AdminRequest>(&line) {
        Ok(request) => dispatch(&state, request, user),
        Err(error) => AdminResponse::error("invalid_request", &error.to_string()),
    };
    write_response(&mut stream, &response).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn read_line(stream: &mut UnixStream) -> io::Result<Option<String>> {
    let reader = BufReader::new(stream);
    let mut limited = reader.take((MAX_ADMIN_LINE + 1) as u64);
    let mut line = String::new();
    let read = limited.read_line(&mut line).await?;
    if read == 0 {
        return Ok(None);
    }
    if !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ligne d'administration incomplète",
        ));
    }
    if line.len() - 1 > MAX_ADMIN_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ligne d'administration trop longue",
        ));
    }
    Ok(Some(line))
}

async fn write_response(stream: &mut UnixStream, response: &AdminResponse) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(response)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.flush().await
}

fn dispatch(state: &AppState, request: AdminRequest, user: Option<String>) -> AdminResponse {
    match request {
        AdminRequest::List => AdminResponse::devices(state.list()),
        AdminRequest::Enroll { public_key, label } => {
            let Some(user) = user else {
                return AdminResponse::error("unknown_user", "utilisateur local introuvable");
            };
            match state.enroll_for_user(&public_key, label, user) {
                Ok(device) => AdminResponse::device(device),
                Err(error) => AdminResponse::error(error.code(), &error.to_string()),
            }
        }
        AdminRequest::Revoke { device_id } => match state.revoke(&device_id) {
            Ok(device) => AdminResponse::device(device),
            Err(error) => AdminResponse::error(error.code(), &error.to_string()),
        },
        AdminRequest::PairingStart => match state.start_pairing() {
            Ok(pairing) => AdminResponse::pairing_start(pairing),
            Err(error) => AdminResponse::error(error.code(), &error.to_string()),
        },
        AdminRequest::PairingPoll { pairing_id } => match state.pairing_status(&pairing_id) {
            Ok(status) => AdminResponse::pairing_status(status.to_wire()),
            Err(error) => AdminResponse::error(error.code(), &error.to_string()),
        },
        AdminRequest::PairingConfirm {
            pairing_id,
            device_id,
            fingerprint,
        } => {
            let Some(user) = user else {
                return AdminResponse::error("unknown_user", "utilisateur local introuvable");
            };
            match state.confirm_pairing(&pairing_id, &device_id, &fingerprint, user) {
                Ok(device) => AdminResponse::device(device),
                Err(error) => AdminResponse::error(error.code(), &error.to_string()),
            }
        }
        AdminRequest::PairingDeny { pairing_id } => match state.deny_pairing(&pairing_id) {
            Ok(status) => AdminResponse::pairing_status(status.to_wire()),
            Err(error) => AdminResponse::error(error.code(), &error.to_string()),
        },
    }
}

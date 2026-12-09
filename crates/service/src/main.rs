use std::{sync::Arc, time::Duration};

use lmu_service::{admin, api, app::AppState, config::Config, pam};
use tokio::net::TcpListener;
use tracing::{error, info};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_max_level(tracing::Level::INFO)
        .init();

    if let Err(error) = run().await {
        eprintln!("lmu-service: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    config.validate()?;
    // L'état persistant est la ressource partagée : on le verrouille avant
    // toute lecture/écriture. Le runtime est verrouillé aussi pour empêcher
    // deux services de se disputer le socket d'administration.
    let _state_lock = lmu_service::fsutil::lock_instance(&config.state_dir, "state.lock")
        .map_err(|error| lock_error("state_dir", error))?;
    let _runtime_lock = lmu_service::fsutil::lock_instance(&config.runtime_dir, "runtime.lock")
        .map_err(|error| lock_error("runtime_dir", error))?;
    let state = Arc::new(AppState::load(&config)?);
    let admin_socket = config.admin_socket_path();
    let pam_socket = config.pam_socket_path();

    let admin_state = Arc::clone(&state);
    let pam_state = Arc::clone(&state);
    let http_state = Arc::clone(&state);
    let app = api::router(http_state);

    if config.lan {
        // Mode LAN : TLS obligatoire, aucune branche HTTP en repli.
        let tls =
            axum_server::tls_rustls::RustlsConfig::from_pem_file(&config.tls_cert, &config.tls_key)
                .await?;
        info!(
            bind = %config.bind,
            state_dir = %config.state_dir.display(),
            host_id = %state.host_id_hex(),
            "service prêt — LAN TLS uniquement, jalon 3 (PAM local)"
        );
        tokio::select! {
            result = admin::serve(admin_state, admin_socket) => {
                if let Err(error) = result {
                    error!(error = %error, "socket d'administration arrêté");
                    return Err(error.into());
                }
            }
            result = pam::serve(pam_state, pam_socket) => {
                if let Err(error) = result {
                    error!(error = %error, "socket PAM arrêté");
                    return Err(error.into());
                }
            }
            result = axum_server::bind_rustls(config.bind, tls)
                // Une connexion qui n'envoie pas sa première requête ne doit
                // pas rester ouverte indéfiniment (défense slowloris).
                .first_request_timeout(Some(Duration::from_secs(10)))
                .serve(app.into_make_service()) =>
            {
                result?;
            }
        }
    } else {
        let listener = TcpListener::bind(config.bind).await?;
        let local_addr = listener.local_addr()?;
        info!(
            bind = %local_addr,
            state_dir = %config.state_dir.display(),
            host_id = %state.host_id_hex(),
            "service prêt — loopback uniquement, jalon 3 (PAM local)"
        );
        tokio::select! {
            result = admin::serve(admin_state, admin_socket) => {
                if let Err(error) = result {
                    error!(error = %error, "socket d'administration arrêté");
                    return Err(error.into());
                }
            }
            result = pam::serve(pam_state, pam_socket) => {
                if let Err(error) = result {
                    error!(error = %error, "socket PAM arrêté");
                    return Err(error.into());
                }
            }
            result = axum::serve(listener, app) => {
                result?;
            }
        }
    }
    Ok(())
}

fn lock_error(label: &str, error: std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        format!("{label} déjà utilisé par un autre service : {error}")
    } else {
        format!("{label} inutilisable : {error}")
    }
}

use std::sync::Arc;

use lmu_service::{admin, api, app::AppState, config::Config};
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
    let listener = TcpListener::bind(config.bind).await?;
    let local_addr = listener.local_addr()?;

    info!(
        bind = %local_addr,
        state_dir = %config.state_dir.display(),
        host_id = %state.host_id_hex(),
        "service prêt — loopback uniquement, autorisation de TEST seulement"
    );

    let admin_state = Arc::clone(&state);
    let http_state = Arc::clone(&state);
    let app = api::router(http_state);

    tokio::select! {
        result = admin::serve(admin_state, admin_socket) => {
            if let Err(error) = result {
                error!(error = %error, "socket d'administration arrêté");
                return Err(error.into());
            }
        }
        result = axum::serve(listener, app) => {
            result?;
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

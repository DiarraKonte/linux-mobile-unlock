use std::{env, net::SocketAddr, path::PathBuf, time::Duration};

use thiserror::Error;

pub const DEFAULT_BIND: &str = "127.0.0.1:7878";
pub const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_PENDING_CHALLENGES: usize = 256;
pub const DEFAULT_MAX_PENDING_PER_DEVICE: usize = 8;

#[derive(Clone, Debug)]
pub struct Config {
    /// Contient `host_id` et `devices.json` (0600).
    pub state_dir: PathBuf,
    /// Contient le socket d'administration local (0600).
    pub runtime_dir: PathBuf,
    pub bind: SocketAddr,
    pub challenge_ttl: Duration,
    pub max_pending_challenges: usize,
    pub max_pending_per_device: usize,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_raw = env::var("LMU_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_owned());
        let bind = bind_raw
            .parse()
            .map_err(|_| ConfigError::InvalidBind(bind_raw.clone()))?;
        Ok(Self {
            state_dir: env::var_os("LMU_STATE_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(default_state_dir),
            runtime_dir: env::var_os("LMU_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(default_runtime_dir),
            bind,
            challenge_ttl: DEFAULT_CHALLENGE_TTL,
            max_pending_challenges: DEFAULT_MAX_PENDING_CHALLENGES,
            max_pending_per_device: DEFAULT_MAX_PENDING_PER_DEVICE,
        })
    }

    /// Refuse une écoute non-loopback : le jalon 1 ne doit être joignable que
    /// depuis la machine locale.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.bind.ip().is_loopback() {
            return Err(ConfigError::NotLoopback(self.bind));
        }
        if self.bind.port() == 0 {
            return Err(ConfigError::InvalidValue("port 0 interdit"));
        }
        if self.challenge_ttl.is_zero() {
            return Err(ConfigError::InvalidValue("challenge_ttl doit être > 0"));
        }
        if self.max_pending_challenges == 0
            || self.max_pending_per_device == 0
            || self.max_pending_per_device > self.max_pending_challenges
        {
            return Err(ConfigError::InvalidValue(
                "bornes de challenges incohérentes",
            ));
        }
        Ok(())
    }

    pub fn admin_socket_path(&self) -> PathBuf {
        self.runtime_dir.join("admin.sock")
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("LMU_BIND invalide : {0}")]
    InvalidBind(String),
    #[error("le service doit écouter sur loopback uniquement (reçu {0})")]
    NotLoopback(SocketAddr),
    #[error("configuration invalide : {0}")]
    InvalidValue(&'static str),
}

fn default_state_dir() -> PathBuf {
    if let Some(base) = env::var_os("XDG_STATE_HOME") {
        PathBuf::from(base).join("linux-mobile-unlock")
    } else if let Some(home) = env::var_os("HOME") {
        PathBuf::from(home).join(".local/state/linux-mobile-unlock")
    } else {
        PathBuf::from(".lmu-state")
    }
}

fn default_runtime_dir() -> PathBuf {
    if let Some(base) = env::var_os("XDG_RUNTIME_DIR") {
        PathBuf::from(base).join("linux-mobile-unlock")
    } else {
        env::temp_dir().join(format!("linux-mobile-unlock-{}", unsafe {
            libc::geteuid()
        }))
    }
}

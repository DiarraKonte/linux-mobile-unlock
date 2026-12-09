use std::{
    env, fs,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use thiserror::Error;

pub const DEFAULT_BIND: &str = "127.0.0.1:7878";
pub const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_PAIRING_TTL: Duration = Duration::from_secs(120);
pub const DEFAULT_UNLOCK_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_GRANT_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_PENDING_CHALLENGES: usize = 256;
pub const DEFAULT_MAX_PENDING_PER_DEVICE: usize = 8;
pub const DEFAULT_MAX_PAIRING_SESSIONS: usize = 4;

#[derive(Clone, Debug)]
pub struct Config {
    /// Contient `host_id` et `devices.json` (0600).
    pub state_dir: PathBuf,
    /// Contient le socket d'administration local (0600).
    pub runtime_dir: PathBuf,
    pub bind: SocketAddr,
    /// Adresse annoncée dans le QR quand elle diffère de l'adresse d'écoute
    /// (par exemple une VM derrière NAT avec redirection de port).
    pub advertise_host: Option<IpAddr>,
    /// Mode LAN explicite : TLS obligatoire, jamais de repli HTTP.
    pub lan: bool,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub challenge_ttl: Duration,
    pub pairing_ttl: Duration,
    pub unlock_ttl: Duration,
    pub grant_ttl: Duration,
    pub max_pending_challenges: usize,
    pub max_pending_per_device: usize,
    pub max_pairing_sessions: usize,
    pub host_name: String,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_raw = env::var("LMU_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_owned());
        let bind = bind_raw
            .parse()
            .map_err(|_| ConfigError::InvalidBind(bind_raw.clone()))?;
        let advertise_host = match env::var("LMU_ADVERTISE_HOST") {
            Ok(value) if value.trim().is_empty() => None,
            Ok(value) => Some(
                value
                    .trim()
                    .parse()
                    .map_err(|_| ConfigError::InvalidAdvertiseHost(value.clone()))?,
            ),
            Err(_) => None,
        };
        let lan = match env::var("LMU_LAN") {
            Ok(value) if matches!(value.as_str(), "1" | "true" | "yes") => true,
            Ok(value) if matches!(value.as_str(), "0" | "false" | "no" | "") => false,
            Ok(_) => return Err(ConfigError::InvalidValue("LMU_LAN doit valoir 0 ou 1")),
            Err(_) => false,
        };
        let state_dir = env::var_os("LMU_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(default_state_dir);
        let tls_cert = env::var_os("LMU_TLS_CERT")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("tls/server.crt"));
        let tls_key = env::var_os("LMU_TLS_KEY")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("tls/server.key"));
        Ok(Self {
            state_dir,
            runtime_dir: env::var_os("LMU_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(default_runtime_dir),
            bind,
            advertise_host,
            lan,
            tls_cert,
            tls_key,
            challenge_ttl: DEFAULT_CHALLENGE_TTL,
            pairing_ttl: DEFAULT_PAIRING_TTL,
            unlock_ttl: DEFAULT_UNLOCK_TTL,
            grant_ttl: DEFAULT_GRANT_TTL,
            max_pending_challenges: DEFAULT_MAX_PENDING_CHALLENGES,
            max_pending_per_device: DEFAULT_MAX_PENDING_PER_DEVICE,
            max_pairing_sessions: DEFAULT_MAX_PAIRING_SESSIONS,
            host_name: env::var("LMU_HOST_NAME")
                .or_else(|_| env::var("HOSTNAME"))
                .unwrap_or_else(|_| "PC Linux".to_owned()),
        })
    }

    /// Le mode loopback refuse toute écoute non-loopback. Le mode LAN exige
    /// TLS, refuse une adresse indéterminée (`0.0.0.0`) et ne retombe jamais
    /// sur HTTP.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.lan && !self.bind.ip().is_loopback() {
            return Err(ConfigError::NotLoopback(self.bind));
        }
        if self.lan && self.bind.ip().is_unspecified() {
            return Err(ConfigError::InvalidValue(
                "LMU_BIND doit désigner une adresse précise en mode LAN",
            ));
        }
        if self.lan
            && self
                .advertise_host
                .is_some_and(|host| host.is_unspecified())
        {
            return Err(ConfigError::InvalidValue(
                "LMU_ADVERTISE_HOST doit désigner une adresse précise",
            ));
        }
        if self.bind.port() == 0 {
            return Err(ConfigError::InvalidValue("port 0 interdit"));
        }
        if self.lan {
            for path in [&self.tls_cert, &self.tls_key] {
                if !path.is_file() {
                    return Err(ConfigError::TlsIdentityMissing(path.clone()));
                }
            }
            #[cfg(unix)]
            {
                let metadata = fs::metadata(&self.tls_key)
                    .map_err(|_| ConfigError::TlsKeyPermissions(self.tls_key.clone()))?;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(ConfigError::TlsKeyPermissions(self.tls_key.clone()));
                }
            }
        }
        if self.challenge_ttl.is_zero()
            || self.pairing_ttl.is_zero()
            || self.unlock_ttl.is_zero()
            || self.grant_ttl.is_zero()
        {
            return Err(ConfigError::InvalidValue("les délais doivent être > 0"));
        }
        if self.host_name.trim().is_empty() || self.host_name.chars().any(char::is_control) {
            return Err(ConfigError::InvalidValue("host_name invalide"));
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

    pub fn pam_socket_path(&self) -> PathBuf {
        self.runtime_dir.join("pam.sock")
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("LMU_BIND invalide : {0}")]
    InvalidBind(String),
    #[error("LMU_ADVERTISE_HOST invalide : {0}")]
    InvalidAdvertiseHost(String),
    #[error("le service doit écouter sur loopback uniquement (reçu {0})")]
    NotLoopback(SocketAddr),
    #[error("configuration invalide : {0}")]
    InvalidValue(&'static str),
    #[error("identité TLS introuvable : {0} (lancer `lmu-cli tls-init`)")]
    TlsIdentityMissing(PathBuf),
    #[error("clé TLS {0} doit être un fichier régulier en 0600")]
    TlsKeyPermissions(PathBuf),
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

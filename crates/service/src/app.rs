use std::{
    fs, io,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};

use lmu_protocol::{
    b64_encode, hex_decode, hex_encode, public_key_b64_to_verifying_key, random_bytes,
    random_host_id, random_nonce, signature_from_b64, valid_device_id, valid_target,
    verify_transcript, wire::DeviceInfo, ProtocolError, Transcript, HOST_ID_LEN,
};
use tracing::{info, warn};

use crate::{
    challenges::{ChallengeStore, PendingChallenge, TakeResult},
    config::Config,
    fsutil, now_secs,
    store::Registry,
    ServiceError,
};

pub struct AppState {
    host_id: [u8; HOST_ID_LEN],
    registry: Mutex<Registry>,
    challenges: Mutex<ChallengeStore>,
    challenge_ttl: Duration,
}

#[derive(Debug)]
pub struct IssuedChallenge {
    pub challenge_id: String,
    pub transcript: Vec<u8>,
    pub device_id: String,
    pub target: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug)]
pub struct Authorization {
    pub authorization_id: String,
    pub device_id: String,
    pub target: String,
    pub decided_at: u64,
}

impl AppState {
    pub fn load(config: &Config) -> Result<Self, ServiceError> {
        fsutil::ensure_private_dir(&config.state_dir)?;
        fsutil::ensure_private_dir(&config.runtime_dir)?;
        let host_id = load_or_create_host_id(&config.state_dir.join("host_id"))?;
        let registry = Registry::load(config.state_dir.join("devices.json"))?;
        Ok(Self {
            host_id,
            registry: Mutex::new(registry),
            challenges: Mutex::new(ChallengeStore::new(
                config.max_pending_challenges,
                config.max_pending_per_device,
            )),
            challenge_ttl: config.challenge_ttl,
        })
    }

    pub fn host_id_hex(&self) -> String {
        hex_encode(&self.host_id)
    }

    pub fn enroll(
        &self,
        public_key_b64: &str,
        label: Option<String>,
    ) -> Result<DeviceInfo, ServiceError> {
        let mut registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
        // On écrit une copie validée : un échec d'écriture ne laisse pas
        // l'état mémoire différent du disque.
        let mut candidate = registry.clone();
        let device = candidate.enroll(public_key_b64, label, now_secs())?;
        candidate.save()?;
        *registry = candidate;
        info!(device_id = %device.device_id, "clé publique enregistrée localement");
        Ok(device.view())
    }

    pub fn revoke(&self, device_id: &str) -> Result<DeviceInfo, ServiceError> {
        let mut registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
        let mut candidate = registry.clone();
        let device = candidate.revoke(device_id, now_secs())?;
        candidate.save()?;
        *registry = candidate;
        info!(device_id = %device.device_id, "appareil révoqué");
        Ok(device.view())
    }

    pub fn list(&self) -> Vec<DeviceInfo> {
        self.registry
            .lock()
            .map(|registry| registry.list())
            .unwrap_or_default()
    }

    pub fn issue_challenge(
        &self,
        device_id: &str,
        target: &str,
    ) -> Result<IssuedChallenge, ServiceError> {
        if !valid_device_id(device_id) {
            return Err(ServiceError::InvalidDeviceId);
        }
        if !valid_target(target) {
            return Err(ServiceError::InvalidTarget);
        }

        {
            let registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
            let device = registry.get(device_id).ok_or(ServiceError::UnknownDevice)?;
            if device.is_revoked() {
                return Err(ServiceError::RevokedDevice);
            }
        }

        let issued_at = now_secs();
        let expires_at = issued_at + self.challenge_ttl.as_secs();
        let monotonic_now = Instant::now();
        let deadline = monotonic_now + self.challenge_ttl;
        let nonce = random_nonce();
        let transcript = Transcript::new(
            self.host_id,
            device_id,
            target,
            nonce,
            issued_at,
            expires_at,
        )
        .map_err(map_protocol)?;
        let transcript = transcript.encode().map_err(map_protocol)?;
        let challenge_id = b64_encode(&nonce);

        let mut challenges = self.challenges.lock().map_err(|_| ServiceError::Internal)?;
        challenges.insert(
            challenge_id.clone(),
            PendingChallenge {
                transcript: transcript.clone(),
                device_id: device_id.to_owned(),
                target: target.to_owned(),
                deadline,
            },
            monotonic_now,
        )?;

        info!(
            device_id = %device_id,
            target = %target,
            challenge_id = %challenge_id,
            expires_at = expires_at,
            "challenge de test émis"
        );

        Ok(IssuedChallenge {
            challenge_id,
            transcript,
            device_id: device_id.to_owned(),
            target: target.to_owned(),
            issued_at,
            expires_at,
        })
    }

    pub fn verify_response(
        &self,
        challenge_id: &str,
        signature_b64: &str,
    ) -> Result<Authorization, ServiceError> {
        if challenge_id.is_empty() || challenge_id.len() > 128 {
            return Err(ServiceError::UnknownChallenge);
        }
        let signature =
            signature_from_b64(signature_b64).map_err(|_| ServiceError::MalformedSignature)?;

        // Consommation avant vérification : une seule soumission, même
        // concurrente, peut obtenir le challenge.
        let taken = self
            .challenges
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .take(challenge_id, Instant::now());
        let challenge = match taken {
            TakeResult::Found(challenge) => challenge,
            TakeResult::Expired => return Err(ServiceError::ChallengeExpired),
            TakeResult::Missing => return Err(ServiceError::UnknownChallenge),
        };

        // La révocation est relue maintenant, pas au moment de l'émission :
        // un appareil révoqué entre-temps est refusé.
        let device = {
            let registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
            registry
                .get(&challenge.device_id)
                .cloned()
                .ok_or(ServiceError::UnknownDevice)?
        };
        if device.is_revoked() {
            warn!(device_id = %device.device_id, "réponse refusée : appareil révoqué");
            return Err(ServiceError::RevokedDevice);
        }
        let verifying_key = public_key_b64_to_verifying_key(&device.public_key)
            .map_err(|_| ServiceError::CorruptState("clé publique du registre invalide".into()))?;

        if !verify_transcript(&verifying_key, &challenge.transcript, &signature) {
            warn!(device_id = %device.device_id, "réponse refusée : signature invalide");
            return Err(ServiceError::InvalidSignature);
        }

        let decided_at = now_secs();
        let authorization = Authorization {
            authorization_id: hex_encode(&random_bytes::<16>()),
            device_id: challenge.device_id,
            target: challenge.target,
            decided_at,
        };
        info!(
            device_id = %authorization.device_id,
            target = %authorization.target,
            authorization_id = %authorization.authorization_id,
            "autorisation de TEST accordée (aucun déverrouillage réel)"
        );
        Ok(authorization)
    }
}

fn map_protocol(error: ProtocolError) -> ServiceError {
    match error {
        ProtocolError::InvalidDeviceId => ServiceError::InvalidDeviceId,
        ProtocolError::InvalidTarget => ServiceError::InvalidTarget,
        other => ServiceError::CorruptState(other.to_string()),
    }
}

fn load_or_create_host_id(path: &Path) -> Result<[u8; HOST_ID_LEN], ServiceError> {
    match fs::read(path) {
        Ok(bytes) => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| ServiceError::CorruptState("host_id non UTF-8".into()))?;
            let raw = hex_decode(text.trim())
                .map_err(|_| ServiceError::CorruptState("host_id non hexadécimal".into()))?;
            if raw.len() != HOST_ID_LEN {
                return Err(ServiceError::CorruptState(
                    "host_id de mauvaise taille".into(),
                ));
            }
            let mut host_id = [0u8; HOST_ID_LEN];
            host_id.copy_from_slice(&raw);
            Ok(host_id)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let host_id = random_host_id();
            fsutil::write_private_atomic(path, hex_encode(&host_id).as_bytes())
                .map_err(ServiceError::Io)?;
            info!(host_id = %hex_encode(&host_id), "identité du PC créée");
            Ok(host_id)
        }
        Err(error) => Err(ServiceError::Io(error)),
    }
}

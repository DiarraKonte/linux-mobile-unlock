use std::{
    fs, io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};

use lmu_protocol::{
    b64_decode, b64_encode, device_id_for, fingerprint, hex_decode, hex_encode,
    pairing::{
        decode_pairing_id, decode_pairing_secret, pairing_secret_hash, random_pairing_id,
        random_pairing_secret,
    },
    public_key_b64_to_verifying_key, random_bytes, random_host_id, random_nonce,
    signature_from_b64, valid_device_id, valid_target, verify_transcript,
    wire::{DeviceInfo, PairingProposeRequest, PairingStartInfo, PairingStatusResponse},
    PairingTranscript, ProtocolError, Transcript, UnlockTranscript, HOST_ID_LEN,
};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::{
    challenges::{ChallengeStore, PendingChallenge, TakeResult},
    config::Config,
    fsutil, now_secs,
    pairing::{PairingProposal, PairingStatusView, PairingStore},
    process,
    store::Registry,
    unlock::{Grant, LockContext, PendingUnlock, UnlockStatus, UnlockStore},
    ServiceError,
};

pub struct AppState {
    host_id: [u8; HOST_ID_LEN],
    registry: Mutex<Registry>,
    challenges: Mutex<ChallengeStore>,
    challenge_ttl: Duration,
    bind: SocketAddr,
    advertise_host: Option<IpAddr>,
    host_name: String,
    lan: bool,
    tls_fingerprint: Option<String>,
    boot_id: String,
    pairings: Mutex<PairingStore>,
    pairing_ttl: Duration,
    unlocks: Mutex<UnlockStore>,
    unlock_ttl: Duration,
    grant_ttl: Duration,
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

#[derive(Debug)]
pub struct IssuedUnlock {
    pub challenge_id: String,
    pub transcript: Vec<u8>,
    pub device_id: String,
    pub user: String,
    pub lock_id: String,
    pub boot_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug)]
pub struct UnlockAuthorization {
    pub unlock_id: String,
    pub expires_at: u64,
}

impl AppState {
    pub fn load(config: &Config) -> Result<Self, ServiceError> {
        fsutil::ensure_private_dir(&config.state_dir)?;
        fsutil::ensure_private_dir(&config.runtime_dir)?;
        let host_id = load_or_create_host_id(&config.state_dir.join("host_id"))?;
        let registry = Registry::load(config.state_dir.join("devices.json"))?;
        let tls_fingerprint = if config.lan {
            Some(certificate_fingerprint(&config.tls_cert)?)
        } else {
            None
        };
        let boot_id = process::read_boot_id()?;
        Ok(Self {
            host_id,
            registry: Mutex::new(registry),
            challenges: Mutex::new(ChallengeStore::new(
                config.max_pending_challenges,
                config.max_pending_per_device,
            )),
            challenge_ttl: config.challenge_ttl,
            bind: config.bind,
            advertise_host: config.advertise_host,
            host_name: config.host_name.clone(),
            lan: config.lan,
            tls_fingerprint,
            boot_id,
            pairings: Mutex::new(PairingStore::new(config.max_pairing_sessions)),
            pairing_ttl: config.pairing_ttl,
            unlocks: Mutex::new(UnlockStore::new()),
            unlock_ttl: config.unlock_ttl,
            grant_ttl: config.grant_ttl,
        })
    }

    pub fn host_id_hex(&self) -> String {
        hex_encode(&self.host_id)
    }

    pub fn host_name(&self) -> &str {
        &self.host_name
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn enroll(
        &self,
        public_key_b64: &str,
        label: Option<String>,
    ) -> Result<DeviceInfo, ServiceError> {
        self.enroll_with_user(public_key_b64, label, None)
    }

    pub fn enroll_for_user(
        &self,
        public_key_b64: &str,
        label: Option<String>,
        user: String,
    ) -> Result<DeviceInfo, ServiceError> {
        self.enroll_with_user(public_key_b64, label, Some(user))
    }

    fn enroll_with_user(
        &self,
        public_key_b64: &str,
        label: Option<String>,
        user: Option<String>,
    ) -> Result<DeviceInfo, ServiceError> {
        let mut registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
        // On écrit une copie validée : un échec d'écriture ne laisse pas
        // l'état mémoire différent du disque.
        let mut candidate = registry.clone();
        let device = candidate.enroll_for_user(public_key_b64, label, user, now_secs())?;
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
        self.unlocks
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .revoke_device(device_id);
        info!(device_id = %device.device_id, "appareil révoqué");
        Ok(device.view())
    }

    pub fn list(&self) -> Vec<DeviceInfo> {
        self.registry
            .lock()
            .map(|registry| registry.list())
            .unwrap_or_default()
    }

    pub fn start_pairing(&self) -> Result<PairingStartInfo, ServiceError> {
        if !self.lan {
            return Err(ServiceError::PairingUnavailable);
        }
        let fingerprint = self
            .tls_fingerprint
            .clone()
            .ok_or(ServiceError::PairingUnavailable)?;
        let pairing_id = random_pairing_id();
        let secret = random_pairing_secret();
        let secret_hash = pairing_secret_hash(&secret);
        let now = Instant::now();
        let expires_at = now_secs() + self.pairing_ttl.as_secs();
        self.pairings
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .insert(
                b64_encode(&pairing_id),
                secret_hash,
                now + self.pairing_ttl,
                expires_at,
                now,
            )?;
        Ok(PairingStartInfo {
            pairing_id: b64_encode(&pairing_id),
            secret: b64_encode(&secret),
            host: self.advertise_host.unwrap_or(self.bind.ip()).to_string(),
            port: self.bind.port(),
            host_name: self.host_name.clone(),
            host_id: self.host_id_hex(),
            fingerprint,
            expires_at,
        })
    }

    pub fn pairing_status(&self, pairing_id: &str) -> Result<PairingStatusView, ServiceError> {
        self.pairings
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .status(pairing_id, Instant::now())
            .ok_or(ServiceError::PairingNotFound)
    }

    pub fn propose_pairing(
        &self,
        request: PairingProposeRequest,
    ) -> Result<PairingStatusResponse, ServiceError> {
        let secret = decode_pairing_secret(&request.secret)
            .map_err(|_| ServiceError::InvalidPairingRequest)?;
        let secret_hash = pairing_secret_hash(&secret);
        let pairing_id = decode_pairing_id(&request.pairing_id)
            .map_err(|_| ServiceError::InvalidPairingRequest)?;
        let transcript_bytes =
            b64_decode(&request.transcript_b64).map_err(|_| ServiceError::InvalidPairingRequest)?;
        let parsed = PairingTranscript::decode(&transcript_bytes).map_err(map_pairing_protocol)?;
        if parsed.host_id != self.host_id
            || parsed.pairing_id != pairing_id
            || parsed.secret_hash != secret_hash
        {
            return Err(ServiceError::PairingSecretMismatch);
        }
        if parsed.device_name != request.device_name {
            return Err(ServiceError::InvalidPairingRequest);
        }
        let key = public_key_b64_to_verifying_key(&request.public_key)
            .map_err(|_| ServiceError::InvalidPublicKey)?;
        if parsed.public_key != key.to_encoded_point(false).as_bytes() {
            return Err(ServiceError::InvalidPairingRequest);
        }
        let now = now_secs();
        if parsed.issued_at > now.saturating_add(60) || parsed.expires_at <= now {
            return Err(ServiceError::PairingExpired);
        }
        let signature =
            signature_from_b64(&request.signature).map_err(|_| ServiceError::MalformedSignature)?;
        if !verify_transcript(&key, &transcript_bytes, &signature) {
            return Err(ServiceError::InvalidSignature);
        }
        let device_id = device_id_for(&key);
        let fingerprint = fingerprint(&key);
        {
            let registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
            if let Some(device) = registry.get(&device_id) {
                if device.is_revoked() {
                    return Err(ServiceError::RevokedDevice);
                }
            }
        }
        let proposal = PairingProposal {
            device_id,
            device_name: request.device_name,
            fingerprint,
            public_key: request.public_key,
            expires_at: parsed.expires_at,
        };
        let view = self
            .pairings
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .propose(&request.pairing_id, &secret_hash, proposal, Instant::now())?;
        Ok(pairing_http_response(&view))
    }

    pub fn pairing_status_for_phone(
        &self,
        pairing_id: &str,
        secret: &str,
    ) -> Result<PairingStatusResponse, ServiceError> {
        let secret =
            decode_pairing_secret(secret).map_err(|_| ServiceError::InvalidPairingRequest)?;
        let secret_hash = pairing_secret_hash(&secret);
        let view = self
            .pairings
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .status_for_secret(pairing_id, &secret_hash, Instant::now())?;
        Ok(pairing_http_response(&view))
    }

    pub fn confirm_pairing(
        &self,
        pairing_id: &str,
        device_id: &str,
        fingerprint: &str,
        user: String,
    ) -> Result<DeviceInfo, ServiceError> {
        // Ordre de verrouillage : registre puis associations. `deny_pairing`
        // ne prend que les associations, donc aucun cycle n'est possible.
        // Les deux verrous restent tenus pendant l'écriture : un refus
        // concurrent ne peut pas modifier le registre après coup.
        let mut registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
        let mut pairings = self.pairings.lock().map_err(|_| ServiceError::Internal)?;
        pairings.confirm_with(
            pairing_id,
            device_id,
            fingerprint,
            Instant::now(),
            |proposal| {
                let mut candidate = registry.clone();
                let device = candidate.enroll_pairing(
                    &proposal.public_key,
                    Some(proposal.device_name.clone()),
                    user,
                    now_secs(),
                )?;
                // Le disque est écrit avant la publication en mémoire et
                // avant le passage de la session à `Confirmed`.
                candidate.save()?;
                *registry = candidate;
                Ok(device.view())
            },
        )
    }

    pub fn deny_pairing(&self, pairing_id: &str) -> Result<PairingStatusView, ServiceError> {
        self.pairings
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .deny(pairing_id, Instant::now())
    }

    pub fn register_lock(
        &self,
        user: String,
        uid: u32,
        pid: u32,
        starttime: u64,
    ) -> Result<LockContext, ServiceError> {
        if !lmu_protocol::valid_user(&user) {
            return Err(ServiceError::InvalidUser);
        }
        self.unlocks
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .register_lock(
                user,
                uid,
                pid,
                starttime,
                self.boot_id.clone(),
                Instant::now(),
            )
    }

    pub fn consume_grant(
        &self,
        lock_id: &str,
        pid: u32,
        starttime: u64,
        uid: u32,
    ) -> Result<Grant, ServiceError> {
        self.unlocks
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .consume(lock_id, pid, starttime, uid, Instant::now())
    }

    pub fn request_unlock(&self, device_id: &str) -> Result<IssuedUnlock, ServiceError> {
        if !valid_device_id(device_id) {
            return Err(ServiceError::InvalidDeviceId);
        }
        let user = {
            let registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
            let device = registry.get(device_id).ok_or(ServiceError::UnknownDevice)?;
            if device.is_revoked() {
                return Err(ServiceError::RevokedDevice);
            }
            device
                .user
                .clone()
                .ok_or(ServiceError::DeviceNotPairedWithUser)?
        };
        let now = Instant::now();
        let issued_at = now_secs();
        let expires_at = issued_at + self.unlock_ttl.as_secs();
        let nonce = random_nonce();
        let mut unlocks = self.unlocks.lock().map_err(|_| ServiceError::Internal)?;
        let lock = unlocks.lock_for_user(&user, now)?;
        let transcript = UnlockTranscript::new(
            self.host_id,
            device_id,
            user.clone(),
            lock.lock_id.clone(),
            self.boot_id.clone(),
            nonce,
            issued_at,
            expires_at,
        )
        .map_err(map_protocol)?;
        let transcript = transcript.encode().map_err(map_protocol)?;
        let challenge_id = b64_encode(&nonce);
        unlocks.insert_pending(
            challenge_id.clone(),
            PendingUnlock {
                transcript: transcript.clone(),
                device_id: device_id.to_owned(),
                user: user.clone(),
                lock_id: lock.lock_id.clone(),
                deadline: now + self.unlock_ttl,
                expires_at,
            },
            now,
        )?;
        info!(
            device_id = %device_id,
            user = %user,
            lock_id = %lock.lock_id,
            challenge_id = %challenge_id,
            "challenge de déverrouillage réel émis"
        );
        Ok(IssuedUnlock {
            challenge_id,
            transcript,
            device_id: device_id.to_owned(),
            user,
            lock_id: lock.lock_id,
            boot_id: self.boot_id.clone(),
            issued_at,
            expires_at,
        })
    }

    pub fn verify_unlock(
        &self,
        challenge_id: &str,
        signature_b64: &str,
    ) -> Result<UnlockAuthorization, ServiceError> {
        if challenge_id.is_empty() || challenge_id.len() > 128 {
            return Err(ServiceError::UnknownUnlock);
        }
        let signature =
            signature_from_b64(signature_b64).map_err(|_| ServiceError::MalformedSignature)?;
        let now = Instant::now();
        let pending = self
            .unlocks
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .take_pending(challenge_id, now)?;
        let device = {
            let registry = self.registry.lock().map_err(|_| ServiceError::Internal)?;
            registry
                .get(&pending.device_id)
                .cloned()
                .ok_or(ServiceError::UnknownDevice)?
        };
        if device.is_revoked() {
            return Err(ServiceError::RevokedDevice);
        }
        let verifying_key = public_key_b64_to_verifying_key(&device.public_key)
            .map_err(|_| ServiceError::CorruptState("clé publique du registre invalide".into()))?;
        if !verify_transcript(&verifying_key, &pending.transcript, &signature) {
            warn!(device_id = %device.device_id, "preuve de déverrouillage refusée : signature invalide");
            return Err(ServiceError::InvalidSignature);
        }
        let mut unlocks = self.unlocks.lock().map_err(|_| ServiceError::Internal)?;
        let lock = unlocks.lock_for_user(&pending.user, now)?;
        if lock.lock_id != pending.lock_id {
            return Err(ServiceError::LockGone);
        }
        let unlock_id = hex_encode(&random_bytes::<16>());
        let expires_at = now_secs() + self.grant_ttl.as_secs();
        unlocks.insert_grant(
            Grant {
                unlock_id: unlock_id.clone(),
                device_id: pending.device_id.clone(),
                user: pending.user.clone(),
                uid: lock.uid,
                lock_id: lock.lock_id.clone(),
                boot_id: lock.boot_id.clone(),
                deadline: now + self.grant_ttl,
                expires_at,
                consumed: false,
                revoked: false,
                lock_gone: false,
            },
            now,
        )?;
        info!(
            unlock_id = %unlock_id,
            device_id = %pending.device_id,
            lock_id = %lock.lock_id,
            "preuve acceptée ; confirmation PC attendue"
        );
        Ok(UnlockAuthorization {
            unlock_id,
            expires_at,
        })
    }

    pub fn unlock_status(&self, unlock_id: &str) -> Result<UnlockStatus, ServiceError> {
        self.unlocks
            .lock()
            .map_err(|_| ServiceError::Internal)?
            .status(unlock_id, Instant::now())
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

fn pairing_http_response(view: &PairingStatusView) -> PairingStatusResponse {
    let proposal = view.proposal.as_ref();
    let device = view.device.as_ref();
    PairingStatusResponse {
        state: view.state.as_str().to_owned(),
        pairing_id: view.pairing_id.clone(),
        expires_at: view.expires_at,
        device_id: proposal
            .map(|proposal| proposal.device_id.clone())
            .or_else(|| device.map(|device| device.device_id.clone())),
        device_name: proposal
            .map(|proposal| proposal.device_name.clone())
            .or_else(|| device.and_then(|device| device.label.clone())),
        fingerprint: proposal
            .map(|proposal| proposal.fingerprint.clone())
            .or_else(|| device.map(|device| device.fingerprint.clone())),
        label: device.and_then(|device| device.label.clone()),
    }
}

fn certificate_fingerprint(path: &Path) -> Result<String, ServiceError> {
    let pem = fs::read(path).map_err(ServiceError::Io)?;
    let mut reader = io::Cursor::new(pem);
    let der = rustls_pemfile::certs(&mut reader)
        .next()
        .transpose()
        .map_err(|_| ServiceError::CorruptState("certificat TLS invalide".to_owned()))?
        .ok_or_else(|| ServiceError::CorruptState("certificat TLS vide".to_owned()))?;
    let digest = Sha256::digest(der.as_ref());
    Ok(digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":"))
}

fn map_protocol(error: ProtocolError) -> ServiceError {
    match error {
        ProtocolError::InvalidDeviceId => ServiceError::InvalidDeviceId,
        ProtocolError::InvalidTarget => ServiceError::InvalidTarget,
        ProtocolError::InvalidUser => ServiceError::InvalidUser,
        ProtocolError::InvalidLockId => ServiceError::InvalidLockId,
        ProtocolError::InvalidBootId => ServiceError::InvalidBootId,
        other => ServiceError::CorruptState(other.to_string()),
    }
}

fn map_pairing_protocol(error: ProtocolError) -> ServiceError {
    match error {
        ProtocolError::InvalidDeviceName
        | ProtocolError::InvalidPairingSecret
        | ProtocolError::InvalidPairingId
        | ProtocolError::InvalidPublicKey
        | ProtocolError::InvalidValidity => ServiceError::InvalidPairingRequest,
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

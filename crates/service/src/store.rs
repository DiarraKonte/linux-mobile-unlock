use std::{collections::BTreeMap, fs, io, path::PathBuf};

use lmu_protocol::{
    device_id_for, fingerprint, public_key_b64_to_verifying_key, verifying_key_to_b64,
    wire::DeviceInfo,
};
use serde::{Deserialize, Serialize};

use crate::{fsutil, ServiceError};

const STORE_VERSION: u32 = 1;
const MAX_LABEL_LEN: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub device_id: String,
    pub public_key: String,
    #[serde(default)]
    pub label: Option<String>,
    /// Utilisateur Linux qui a confirmé l'association. Les anciens
    /// enregistrements du jalon 1 n'ont pas ce champ et ne peuvent pas
    /// déverrouiller une session réelle.
    #[serde(default)]
    pub user: Option<String>,
    pub enrolled_at: u64,
    #[serde(default)]
    pub revoked_at: Option<u64>,
}

impl Device {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    pub fn view(&self) -> DeviceInfo {
        DeviceInfo {
            device_id: self.device_id.clone(),
            public_key: self.public_key.clone(),
            label: self.label.clone(),
            fingerprint: public_key_b64_to_verifying_key(&self.public_key)
                .map(|key| fingerprint(&key))
                .unwrap_or_else(|_| "clé invalide".to_owned()),
            enrolled_at: self.enrolled_at,
            revoked_at: self.revoked_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DevicesFile {
    #[serde(default = "store_version")]
    version: u32,
    #[serde(default)]
    devices: BTreeMap<String, Device>,
}

fn store_version() -> u32 {
    STORE_VERSION
}

#[derive(Clone, Debug)]
pub struct Registry {
    path: PathBuf,
    devices: BTreeMap<String, Device>,
}

impl Registry {
    pub fn load(path: PathBuf) -> Result<Self, ServiceError> {
        let devices = match fs::read(&path) {
            Ok(bytes) => {
                let file: DevicesFile = serde_json::from_slice(&bytes).map_err(|error| {
                    ServiceError::CorruptState(format!("{}: {error}", path.display()))
                })?;
                if file.version != STORE_VERSION {
                    return Err(ServiceError::CorruptState(format!(
                        "{}: version {} inconnue",
                        path.display(),
                        file.version
                    )));
                }
                // Intégrité : l'identifiant stocké doit correspondre à la clé
                // publique, sinon le registre a été modifié ou corrompu.
                for (device_id, device) in &file.devices {
                    let key =
                        public_key_b64_to_verifying_key(&device.public_key).map_err(|_| {
                            ServiceError::CorruptState(format!(
                                "{}: clé publique invalide pour {device_id}",
                                path.display()
                            ))
                        })?;
                    if device.device_id != *device_id || device_id_for(&key) != *device_id {
                        return Err(ServiceError::CorruptState(format!(
                            "{}: identifiant incohérent pour {device_id}",
                            path.display()
                        )));
                    }
                }
                file.devices
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(ServiceError::Io(error)),
        };
        Ok(Self { path, devices })
    }

    pub fn get(&self, device_id: &str) -> Option<&Device> {
        self.devices.get(device_id)
    }

    pub fn list(&self) -> Vec<DeviceInfo> {
        self.devices.values().map(Device::view).collect()
    }

    /// Enregistrement explicite, local uniquement. Re-enregistrer une clé
    /// révoquée la réactive : c'est une action administrateur volontaire.
    pub fn enroll(
        &mut self,
        public_key_b64: &str,
        label: Option<String>,
        now: u64,
    ) -> Result<Device, ServiceError> {
        self.enroll_inner(public_key_b64, label, None, now, true)
    }

    /// Association par QR : un appareil révoqué n'est jamais réactivé
    /// silencieusement. Une réactivation manuelle reste possible avec
    /// `enroll` depuis le socket local.
    pub fn enroll_pairing(
        &mut self,
        public_key_b64: &str,
        label: Option<String>,
        user: String,
        now: u64,
    ) -> Result<Device, ServiceError> {
        self.enroll_inner(public_key_b64, label, Some(user), now, false)
    }

    /// Enregistrement local explicite avec un utilisateur. Contrairement à
    /// l'association par QR, cette commande peut réactiver un appareil révoqué.
    pub fn enroll_for_user(
        &mut self,
        public_key_b64: &str,
        label: Option<String>,
        user: Option<String>,
        now: u64,
    ) -> Result<Device, ServiceError> {
        self.enroll_inner(public_key_b64, label, user, now, true)
    }

    fn enroll_inner(
        &mut self,
        public_key_b64: &str,
        label: Option<String>,
        user: Option<String>,
        now: u64,
        allow_reactivate: bool,
    ) -> Result<Device, ServiceError> {
        let key = public_key_b64_to_verifying_key(public_key_b64)
            .map_err(|_| ServiceError::InvalidPublicKey)?;
        let label = label.and_then(|value| {
            let trimmed = value.trim().to_owned();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
        // Le libellé est un texte d'affichage, non signé : on accepte l'UTF-8
        // mais on borne la longueur et on refuse les caractères de contrôle.
        if let Some(value) = &label {
            if value.chars().count() > MAX_LABEL_LEN || value.chars().any(char::is_control) {
                return Err(ServiceError::InvalidLabel);
            }
        }
        let device_id = device_id_for(&key);
        if !allow_reactivate {
            if let Some(existing) = self.devices.get(&device_id) {
                if existing.is_revoked() {
                    return Err(ServiceError::RevokedDevice);
                }
            }
        }
        let device = Device {
            device_id: device_id.clone(),
            public_key: verifying_key_to_b64(&key),
            label,
            user,
            enrolled_at: now,
            revoked_at: None,
        };
        self.devices.insert(device_id, device.clone());
        Ok(device)
    }

    pub fn user_for(&self, device_id: &str) -> Option<String> {
        self.devices
            .get(device_id)
            .and_then(|device| device.user.clone())
    }

    pub fn revoke(&mut self, device_id: &str, now: u64) -> Result<Device, ServiceError> {
        let device = self
            .devices
            .get_mut(device_id)
            .ok_or(ServiceError::UnknownDevice)?;
        device.revoked_at.get_or_insert(now);
        Ok(device.clone())
    }

    pub fn save(&self) -> Result<(), ServiceError> {
        let file = DevicesFile {
            version: STORE_VERSION,
            devices: self.devices.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|error| ServiceError::CorruptState(error.to_string()))?;
        fsutil::write_private_atomic(&self.path, &bytes).map_err(ServiceError::Io)
    }
}

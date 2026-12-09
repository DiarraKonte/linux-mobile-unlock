//! Messages JSON échangés entre le service et la CLI.
//!
//! Ces types ne sont **jamais signés** : la signature porte uniquement sur le
//! transcript binaire. Les partager évite que les deux côtés divergent.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityResponse {
    pub protocol_version: u16,
    pub host_id: String,
    pub stage: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    pub device_id: String,
    pub target: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub protocol_version: u16,
    pub challenge_id: String,
    pub transcript_b64: String,
    pub host_id: String,
    pub device_id: String,
    pub purpose: String,
    pub target: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature_algorithm: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    pub challenge_id: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerificationResponse {
    pub authorized: bool,
    pub authorization_id: String,
    pub device_id: String,
    pub target: String,
    pub decided_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairingStartInfo {
    pub pairing_id: String,
    /// Secret à usage unique. Il ne doit jamais être journalisé.
    pub secret: String,
    pub host: String,
    pub port: u16,
    pub host_name: String,
    pub host_id: String,
    pub fingerprint: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairingProposalInfo {
    pub device_id: String,
    pub device_name: String,
    pub fingerprint: String,
    pub public_key: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairingStatusInfo {
    pub state: String,
    pub pairing_id: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<PairingProposalInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingProposeRequest {
    pub pairing_id: String,
    pub secret: String,
    pub device_name: String,
    pub public_key: String,
    pub transcript_b64: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingStatusRequest {
    pub pairing_id: String,
    pub secret: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairingStatusResponse {
    pub state: String,
    pub pairing_id: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockRequest {
    pub device_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnlockChallengeResponse {
    pub protocol_version: u16,
    pub challenge_id: String,
    pub transcript_b64: String,
    pub host_id: String,
    pub host_name: String,
    pub device_id: String,
    pub user: String,
    pub lock_id: String,
    pub boot_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature_algorithm: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockVerifyRequest {
    pub challenge_id: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnlockVerifyResponse {
    pub accepted: bool,
    pub unlock_id: String,
    pub state: String,
    pub confirmation_required: bool,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockStatusRequest {
    pub unlock_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnlockStatusResponse {
    pub state: String,
    pub unlock_id: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PamRequest {
    Register { user: String, service: String },
    Consume { lock_id: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PamResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed: Option<bool>,
}

impl PamResponse {
    pub fn error(code: &str, message: &str) -> Self {
        Self {
            ok: false,
            error: Some(code.to_owned()),
            message: Some(message.to_owned()),
            lock_id: None,
            consumed: None,
        }
    }

    pub fn registered(lock_id: String) -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            lock_id: Some(lock_id),
            consumed: None,
        }
    }

    pub fn consumed() -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            lock_id: None,
            consumed: Some(true),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub public_key: String,
    #[serde(default)]
    pub label: Option<String>,
    pub fingerprint: String,
    pub enrolled_at: u64,
    #[serde(default)]
    pub revoked_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminRequest {
    Enroll {
        public_key: String,
        #[serde(default)]
        label: Option<String>,
    },
    Revoke {
        device_id: String,
    },
    List,
    PairingStart,
    PairingPoll {
        pairing_id: String,
    },
    PairingConfirm {
        pairing_id: String,
        device_id: String,
        fingerprint: String,
    },
    PairingDeny {
        pairing_id: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<DeviceInfo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing: Option<PairingStartInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_status: Option<PairingStatusInfo>,
}

impl AdminResponse {
    pub fn error(code: &str, message: &str) -> Self {
        Self {
            ok: false,
            error: Some(code.to_owned()),
            message: Some(message.to_owned()),
            device: None,
            devices: None,
            pairing: None,
            pairing_status: None,
        }
    }

    pub fn device(device: DeviceInfo) -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            device: Some(device),
            devices: None,
            pairing: None,
            pairing_status: None,
        }
    }

    pub fn devices(devices: Vec<DeviceInfo>) -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            device: None,
            devices: Some(devices),
            pairing: None,
            pairing_status: None,
        }
    }

    pub fn pairing_start(pairing: PairingStartInfo) -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            device: None,
            devices: None,
            pairing: Some(pairing),
            pairing_status: None,
        }
    }

    pub fn pairing_status(pairing_status: PairingStatusInfo) -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            device: None,
            devices: None,
            pairing: None,
            pairing_status: Some(pairing_status),
        }
    }
}

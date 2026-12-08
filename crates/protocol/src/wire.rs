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
}

impl AdminResponse {
    pub fn error(code: &str, message: &str) -> Self {
        Self {
            ok: false,
            error: Some(code.to_owned()),
            message: Some(message.to_owned()),
            device: None,
            devices: None,
        }
    }

    pub fn device(device: DeviceInfo) -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            device: Some(device),
            devices: None,
        }
    }

    pub fn devices(devices: Vec<DeviceInfo>) -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            device: None,
            devices: Some(devices),
        }
    }
}

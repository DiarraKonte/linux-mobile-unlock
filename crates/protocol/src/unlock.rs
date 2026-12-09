use crate::{valid_device_id, ProtocolError, HOST_ID_LEN, NONCE_LEN};

/// Le message de déverrouillage réel utilise la version 2. Le message de
/// test du jalon 1 reste en version 1 et n'est jamais accepté par PAM.
pub const UNLOCK_VERSION: u16 = 2;
pub const UNLOCK_PURPOSE: u8 = 1;
pub const MAX_USER_LEN: usize = 32;
pub const LOCK_ID_LEN: usize = 32;
pub const BOOT_ID_LEN: usize = 36;
pub const MAX_UNLOCK_TRANSCRIPT_LEN: usize = 4
    + 2
    + 1
    + HOST_ID_LEN
    + 1
    + 64
    + 1
    + MAX_USER_LEN
    + 1
    + LOCK_ID_LEN
    + 1
    + BOOT_ID_LEN
    + NONCE_LEN
    + 8
    + 8;

/// Preuve liée à une instance de verrouillage précise.
///
/// `lock_id` est dérivé du PID et du starttime de Hyprlock par le service.
/// Le téléphone ne choisit ni l'utilisateur ni l'instance : il signe les
/// valeurs que le service a créées localement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockTranscript {
    pub version: u16,
    pub host_id: [u8; HOST_ID_LEN],
    pub device_id: String,
    pub user: String,
    pub lock_id: String,
    pub boot_id: String,
    pub nonce: [u8; NONCE_LEN],
    pub issued_at: u64,
    pub expires_at: u64,
}

impl UnlockTranscript {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host_id: [u8; HOST_ID_LEN],
        device_id: impl Into<String>,
        user: impl Into<String>,
        lock_id: impl Into<String>,
        boot_id: impl Into<String>,
        nonce: [u8; NONCE_LEN],
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, ProtocolError> {
        let transcript = Self {
            version: UNLOCK_VERSION,
            host_id,
            device_id: device_id.into(),
            user: user.into(),
            lock_id: lock_id.into(),
            boot_id: boot_id.into(),
            nonce,
            issued_at,
            expires_at,
        };
        transcript.validate()?;
        Ok(transcript)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != UNLOCK_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        if !valid_device_id(&self.device_id) {
            return Err(ProtocolError::InvalidDeviceId);
        }
        if !valid_user(&self.user) {
            return Err(ProtocolError::InvalidUser);
        }
        if !valid_lock_id(&self.lock_id) {
            return Err(ProtocolError::InvalidLockId);
        }
        if !valid_boot_id(&self.boot_id) {
            return Err(ProtocolError::InvalidBootId);
        }
        if self.expires_at <= self.issued_at {
            return Err(ProtocolError::InvalidValidity);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let device = self.device_id.as_bytes();
        let user = self.user.as_bytes();
        let lock = self.lock_id.as_bytes();
        let boot = self.boot_id.as_bytes();
        let mut out = Vec::with_capacity(MAX_UNLOCK_TRANSCRIPT_LEN);
        out.extend_from_slice(&crate::transcript::MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(UNLOCK_PURPOSE);
        out.extend_from_slice(&self.host_id);
        out.push(device.len() as u8);
        out.extend_from_slice(device);
        out.push(user.len() as u8);
        out.extend_from_slice(user);
        out.push(lock.len() as u8);
        out.extend_from_slice(lock);
        out.push(boot.len() as u8);
        out.extend_from_slice(boot);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_UNLOCK_TRANSCRIPT_LEN {
            return Err(ProtocolError::TranscriptTooLong);
        }
        let mut reader = Reader::new(bytes);
        if reader.take(4)? != crate::transcript::MAGIC {
            return Err(ProtocolError::BadMagic);
        }
        let version = reader.u16()?;
        if version != UNLOCK_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        if reader.u8()? != UNLOCK_PURPOSE {
            return Err(ProtocolError::UnsupportedPurpose(UNLOCK_PURPOSE));
        }
        let mut host_id = [0u8; HOST_ID_LEN];
        host_id.copy_from_slice(reader.take(HOST_ID_LEN)?);
        let device_id = reader.string()?;
        let user = reader.string()?;
        let lock_id = reader.string()?;
        let boot_id = reader.string()?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(reader.take(NONCE_LEN)?);
        let issued_at = reader.u64()?;
        let expires_at = reader.u64()?;
        if !reader.is_empty() {
            return Err(ProtocolError::TrailingBytes);
        }
        let transcript = Self {
            version,
            host_id,
            device_id,
            user,
            lock_id,
            boot_id,
            nonce,
            issued_at,
            expires_at,
        };
        transcript.validate()?;
        Ok(transcript)
    }
}

pub fn valid_user(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_USER_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub fn valid_lock_id(value: &str) -> bool {
    value.len() == LOCK_ID_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub fn valid_boot_id(value: &str) -> bool {
    if value.len() != BOOT_ID_LEN {
        return false;
    }
    value.bytes().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            byte == b'-'
        } else {
            byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
        }
    })
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ProtocolError::Truncated)?;
        if end > self.bytes.len() {
            return Err(ProtocolError::Truncated);
        }
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ProtocolError> {
        let mut bytes = [0u8; 2];
        bytes.copy_from_slice(self.take(2)?);
        Ok(u16::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, ProtocolError> {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(bytes))
    }

    fn string(&mut self) -> Result<String, ProtocolError> {
        let length = self.u8()? as usize;
        std::str::from_utf8(self.take(length)?)
            .map(str::to_owned)
            .map_err(|_| ProtocolError::InvalidUtf8)
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transcript() -> UnlockTranscript {
        UnlockTranscript::new(
            [0x11; 16],
            "dev_0123456789abcdef",
            "diarra",
            "0123456789abcdef0123456789abcdef",
            "12345678-1234-1234-1234-123456789abc",
            [0x44; 32],
            1_700_000_000,
            1_700_000_030,
        )
        .unwrap()
    }

    #[test]
    fn unlock_transcript_roundtrips() {
        let original = transcript();
        let encoded = original.encode().unwrap();
        assert_eq!(UnlockTranscript::decode(&encoded).unwrap(), original);
    }

    #[test]
    fn unlock_transcript_rejects_bad_context() {
        let mut bad = transcript();
        bad.user = "bad user".to_owned();
        assert_eq!(bad.validate(), Err(ProtocolError::InvalidUser));

        let mut bad = transcript();
        bad.lock_id = "ABC".to_owned();
        assert_eq!(bad.validate(), Err(ProtocolError::InvalidLockId));

        let mut bad = transcript();
        bad.boot_id = "not-a-boot-id".to_owned();
        assert_eq!(bad.validate(), Err(ProtocolError::InvalidBootId));
    }

    #[test]
    fn unlock_transcript_rejects_trailing_bytes() {
        let mut encoded = transcript().encode().unwrap();
        encoded.push(0);
        assert_eq!(
            UnlockTranscript::decode(&encoded),
            Err(ProtocolError::TrailingBytes)
        );
    }
}

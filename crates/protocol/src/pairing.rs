use sha2::{Digest, Sha256};

use crate::{b64_decode, ProtocolError, HOST_ID_LEN};

/// Séparation de domaine du message d'association.
pub const PAIRING_MAGIC: [u8; 4] = *b"LMUP";
pub const PAIRING_VERSION: u16 = 1;
pub const PAIRING_PURPOSE: u8 = 2;
pub const PAIRING_ID_LEN: usize = 16;
pub const PAIRING_SECRET_LEN: usize = 32;
pub const MAX_DEVICE_NAME_LEN: usize = 64;
pub const MAX_PAIRING_TRANSCRIPT_LEN: usize =
    4 + 2 + 1 + HOST_ID_LEN + PAIRING_ID_LEN + 32 + 65 + 1 + MAX_DEVICE_NAME_LEN + 8 + 8;

/// Message signé par le téléphone pendant l'association.
///
/// Le secret du QR n'est pas signé directement : son SHA-256 est inclus.
/// Le service connaît le même hash et refuse tout autre secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingTranscript {
    pub version: u16,
    pub host_id: [u8; HOST_ID_LEN],
    pub pairing_id: [u8; PAIRING_ID_LEN],
    pub secret_hash: [u8; 32],
    pub public_key: [u8; 65],
    pub device_name: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl PairingTranscript {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host_id: [u8; HOST_ID_LEN],
        pairing_id: [u8; PAIRING_ID_LEN],
        secret_hash: [u8; 32],
        public_key: [u8; 65],
        device_name: impl Into<String>,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, ProtocolError> {
        let transcript = Self {
            version: PAIRING_VERSION,
            host_id,
            pairing_id,
            secret_hash,
            public_key,
            device_name: device_name.into(),
            issued_at,
            expires_at,
        };
        transcript.validate()?;
        Ok(transcript)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != PAIRING_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        if self.public_key.len() != 65 || self.public_key[0] != 0x04 {
            return Err(ProtocolError::InvalidPublicKey);
        }
        if !valid_device_name(&self.device_name) {
            return Err(ProtocolError::InvalidDeviceName);
        }
        if self.expires_at <= self.issued_at {
            return Err(ProtocolError::InvalidValidity);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let name = self.device_name.as_bytes();
        let mut out = Vec::with_capacity(MAX_PAIRING_TRANSCRIPT_LEN);
        out.extend_from_slice(&PAIRING_MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(PAIRING_PURPOSE);
        out.extend_from_slice(&self.host_id);
        out.extend_from_slice(&self.pairing_id);
        out.extend_from_slice(&self.secret_hash);
        out.extend_from_slice(&self.public_key);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_PAIRING_TRANSCRIPT_LEN {
            return Err(ProtocolError::TranscriptTooLong);
        }
        let mut reader = Reader::new(bytes);
        if reader.take(4)? != PAIRING_MAGIC {
            return Err(ProtocolError::BadMagic);
        }
        let version = reader.u16()?;
        if version != PAIRING_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        if reader.u8()? != PAIRING_PURPOSE {
            return Err(ProtocolError::UnsupportedPurpose(PAIRING_PURPOSE));
        }
        let mut host_id = [0u8; HOST_ID_LEN];
        host_id.copy_from_slice(reader.take(HOST_ID_LEN)?);
        let mut pairing_id = [0u8; PAIRING_ID_LEN];
        pairing_id.copy_from_slice(reader.take(PAIRING_ID_LEN)?);
        let mut secret_hash = [0u8; 32];
        secret_hash.copy_from_slice(reader.take(32)?);
        let mut public_key = [0u8; 65];
        public_key.copy_from_slice(reader.take(65)?);
        let name_len = reader.u8()? as usize;
        let name = std::str::from_utf8(reader.take(name_len)?)
            .map_err(|_| ProtocolError::InvalidUtf8)?
            .to_owned();
        let issued_at = reader.u64()?;
        let expires_at = reader.u64()?;
        if !reader.is_empty() {
            return Err(ProtocolError::TrailingBytes);
        }
        let transcript = Self {
            version,
            host_id,
            pairing_id,
            secret_hash,
            public_key,
            device_name: name,
            issued_at,
            expires_at,
        };
        transcript.validate()?;
        Ok(transcript)
    }
}

pub fn pairing_secret_hash(secret: &[u8]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

pub fn decode_pairing_secret(value: &str) -> Result<[u8; PAIRING_SECRET_LEN], ProtocolError> {
    let bytes = b64_decode(value)?;
    if bytes.len() != PAIRING_SECRET_LEN {
        return Err(ProtocolError::InvalidPairingSecret);
    }
    let mut secret = [0u8; PAIRING_SECRET_LEN];
    secret.copy_from_slice(&bytes);
    Ok(secret)
}

pub fn decode_pairing_id(value: &str) -> Result<[u8; PAIRING_ID_LEN], ProtocolError> {
    let bytes = b64_decode(value)?;
    if bytes.len() != PAIRING_ID_LEN {
        return Err(ProtocolError::InvalidPairingId);
    }
    let mut id = [0u8; PAIRING_ID_LEN];
    id.copy_from_slice(&bytes);
    Ok(id)
}

pub fn valid_device_name(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_DEVICE_NAME_LEN
        && !value.chars().any(char::is_control)
}

/// Le QR contient un secret de 32 octets. Cette fonction vérifie seulement
/// la forme, pas la validité côté service.
pub fn valid_pairing_secret(value: &str) -> bool {
    decode_pairing_secret(value).is_ok()
}

pub fn valid_pairing_id(value: &str) -> bool {
    decode_pairing_id(value).is_ok()
}

/// Nonce d'association : 16 octets, encodé en base64url.
pub fn random_pairing_id() -> [u8; PAIRING_ID_LEN] {
    crate::random_bytes()
}

pub fn random_pairing_secret() -> [u8; PAIRING_SECRET_LEN] {
    crate::random_bytes()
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

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transcript() -> PairingTranscript {
        PairingTranscript::new(
            [0x11; 16],
            [0x22; 16],
            [0x33; 32],
            [0x04; 65],
            "iPhone 15",
            1_700_000_000,
            1_700_000_120,
        )
        .unwrap()
    }

    #[test]
    fn pairing_transcript_roundtrips() {
        let original = transcript();
        let encoded = original.encode().unwrap();
        assert_eq!(PairingTranscript::decode(&encoded).unwrap(), original);
    }

    #[test]
    fn pairing_transcript_rejects_trailing_bytes_and_bad_name() {
        let mut encoded = transcript().encode().unwrap();
        encoded.push(0);
        assert_eq!(
            PairingTranscript::decode(&encoded),
            Err(ProtocolError::TrailingBytes)
        );

        let mut bad = transcript();
        bad.device_name = "bad\nname".to_owned();
        assert_eq!(bad.validate(), Err(ProtocolError::InvalidDeviceName));
    }

    #[test]
    fn secret_hash_is_stable() {
        let secret = [7u8; 32];
        assert_eq!(pairing_secret_hash(&secret), pairing_secret_hash(&secret));
        assert_ne!(pairing_secret_hash(&secret), [0u8; 32]);
    }
}

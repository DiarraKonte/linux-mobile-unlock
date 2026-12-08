use crate::ProtocolError;

/// Séparation de domaine : identifie le protocole et empêche de réutiliser
/// une signature d'un autre contexte.
pub const MAGIC: [u8; 4] = *b"LMU\0";
pub const PROTOCOL_VERSION: u16 = 1;
pub const NONCE_LEN: usize = 32;
pub const HOST_ID_LEN: usize = 16;
pub const MAX_ID_LEN: usize = 64;

/// Taille maximale d'un transcript encodé (tous champs remplis au maximum).
pub const MAX_TRANSCRIPT_LEN: usize =
    4 + 2 + 1 + HOST_ID_LEN + 1 + MAX_ID_LEN + 1 + MAX_ID_LEN + NONCE_LEN + 8 + 8;

/// Opération autorisée par la preuve. Un seul but au jalon 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Unlock = 1,
}

impl Purpose {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn name(self) -> &'static str {
        match self {
            Purpose::Unlock => "unlock",
        }
    }

    fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Purpose::Unlock),
            other => Err(ProtocolError::UnsupportedPurpose(other)),
        }
    }
}

/// Données exactes couvertes par la signature.
///
/// Disposition binaire (big-endian, sans ambiguïté de longueur) :
///
/// ```text
/// offset  taille  champ
/// 0       4       magic "LMU\0"
/// 4       2       version du protocole (1)
/// 6       1       purpose (1 = unlock)
/// 7       16      host_id (identité de l'installation du PC)
/// 23      1       longueur de device_id (1..=64)
/// 24      n       device_id (ASCII)
/// 24+n    1       longueur de target (1..=64)
/// 25+n    m       target (ASCII imprimable)
/// 25+n+m  32      nonce aléatoire
/// 57+n+m  8       issued_at (secondes Unix, u64)
/// 65+n+m  8       expires_at (secondes Unix, u64)
/// ```
///
/// Aucune donnée n'est encodée en JSON avant signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
    pub version: u16,
    pub purpose: Purpose,
    pub host_id: [u8; HOST_ID_LEN],
    pub device_id: String,
    pub target: String,
    pub nonce: [u8; NONCE_LEN],
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Transcript {
    pub fn new(
        host_id: [u8; HOST_ID_LEN],
        device_id: impl Into<String>,
        target: impl Into<String>,
        nonce: [u8; NONCE_LEN],
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, ProtocolError> {
        let transcript = Self {
            version: PROTOCOL_VERSION,
            purpose: Purpose::Unlock,
            host_id,
            device_id: device_id.into(),
            target: target.into(),
            nonce,
            issued_at,
            expires_at,
        };
        transcript.validate()?;
        Ok(transcript)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        if !valid_device_id(&self.device_id) {
            return Err(ProtocolError::InvalidDeviceId);
        }
        if !valid_target(&self.target) {
            return Err(ProtocolError::InvalidTarget);
        }
        if self.expires_at < self.issued_at {
            return Err(ProtocolError::InvalidValidity);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let device = self.device_id.as_bytes();
        let target = self.target.as_bytes();
        let mut out = Vec::with_capacity(73 + device.len() + target.len());

        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.purpose.as_u8());
        out.extend_from_slice(&self.host_id);
        out.push(device.len() as u8);
        out.extend_from_slice(device);
        out.push(target.len() as u8);
        out.extend_from_slice(target);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());

        debug_assert!(out.len() <= MAX_TRANSCRIPT_LEN);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_TRANSCRIPT_LEN {
            return Err(ProtocolError::TranscriptTooLong);
        }
        let mut reader = Reader::new(bytes);

        if reader.take(4)? != MAGIC {
            return Err(ProtocolError::BadMagic);
        }
        let version = reader.u16()?;
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let purpose = Purpose::from_u8(reader.u8()?)?;
        let mut host_id = [0u8; HOST_ID_LEN];
        host_id.copy_from_slice(reader.take(HOST_ID_LEN)?);
        let device_id = reader.string()?;
        let target = reader.string()?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(reader.take(NONCE_LEN)?);
        let issued_at = reader.u64()?;
        let expires_at = reader.u64()?;

        if !reader.is_empty() {
            return Err(ProtocolError::TrailingBytes);
        }

        let transcript = Self {
            version,
            purpose,
            host_id,
            device_id,
            target,
            nonce,
            issued_at,
            expires_at,
        };
        transcript.validate()?;
        Ok(transcript)
    }
}

/// Longueur et alphabet stricts : l'identifiant est signé, donc on refuse
/// les variantes Unicode ou les caractères de contrôle.
pub fn valid_device_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Cible de test : ASCII imprimable, sans contrôle ni espace de fin.
pub fn valid_target(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_LEN
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !value.ends_with(' ')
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
        let raw = self.take(length)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| ProtocolError::InvalidUtf8)
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}

//! Identité TLS locale et épinglage de certificat.
//!
//! Le service LAN présente un certificat auto-signé. Le client ne fait pas
//! confiance à une autorité publique : il compare le SHA-256 des octets DER du
//! certificat feuille à une empreinte transférée hors bande. Le certificat est
//! épinglé en entier ; un renouvellement exige donc une nouvelle confirmation
//! de l'utilisateur.

use std::{
    env, fs,
    io::Cursor,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
};
use sha2::{Digest, Sha256};

use crate::identity::ensure_private_dir;

pub const FINGERPRINT_ALGORITHM: &str = "SHA-256(certificat DER)";

pub struct TlsIdentity {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub fingerprint: String,
}

pub fn tls_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("tls")
}

/// Les chemins personnalisés sont les mêmes que ceux du service :
/// `LMU_TLS_CERT` et `LMU_TLS_KEY` gagnent sur les valeurs par défaut.
pub fn cert_path(state_dir: &Path) -> PathBuf {
    env::var_os("LMU_TLS_CERT")
        .map(PathBuf::from)
        .unwrap_or_else(|| tls_dir(state_dir).join("server.crt"))
}

pub fn key_path(state_dir: &Path) -> PathBuf {
    env::var_os("LMU_TLS_KEY")
        .map(PathBuf::from)
        .unwrap_or_else(|| tls_dir(state_dir).join("server.key"))
}

pub fn local_ips() -> Vec<IpAddr> {
    let mut ips = vec![IpAddr::from([127, 0, 0, 1])];
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            let ip = interface.ip();
            if !ip.is_loopback() && !ip.is_unspecified() {
                ips.push(ip);
            }
        }
    }
    ips.sort();
    ips.dedup();
    ips
}

/// Génère une paire certficat/clé P-256 auto-signée, ou la réutilise.
pub fn init_identity(state_dir: &Path, force: bool) -> Result<TlsIdentity, String> {
    ensure_private_dir(state_dir)?;
    let directory = tls_dir(state_dir);
    ensure_private_dir(&directory)?;
    let cert = cert_path(state_dir);
    let key = key_path(state_dir);
    for path in [&cert, &key] {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("création de {} : {error}", parent.display()))?;
        }
    }
    if !force && (cert.exists() || key.exists()) {
        return Err(format!(
            "identité TLS déjà présente dans {} (utiliser --force pour la remplacer)",
            directory.display()
        ));
    }

    let mut params = CertificateParams::new(vec!["linux-mobile-unlock.local".to_owned()])
        .map_err(|error| format!("paramètres du certificat : {error}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "linux-mobile-unlock");
    for ip in local_ips() {
        params.subject_alt_names.push(SanType::IpAddress(ip));
    }
    if let Ok(value) = env::var("LMU_ADVERTISE_HOST") {
        let value = value.trim();
        if !value.is_empty() {
            let ip = value
                .parse::<IpAddr>()
                .map_err(|_| format!("LMU_ADVERTISE_HOST invalide : {value}"))?;
            if !params
                .subject_alt_names
                .iter()
                .any(|san| matches!(san, SanType::IpAddress(existing) if *existing == ip))
            {
                params.subject_alt_names.push(SanType::IpAddress(ip));
            }
        }
    }
    params
        .subject_alt_names
        .push(SanType::DnsName("localhost".try_into().unwrap()));

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|error| format!("génération de la clé TLS : {error}"))?;
    let certificate = params
        .self_signed(&key_pair)
        .map_err(|error| format!("signature du certificat : {error}"))?;

    // Chaque fichier est écrit en 0600 via un temporaire puis rename quand
    // `force` est vrai. Le couple n'est pas transactionnel : si la seconde
    // écriture échoue, relancer `tls-init --force` pour rétablir l'identité.
    crate::identity::write_key_file(&key, key_pair.serialize_pem().as_bytes(), force)?;
    crate::identity::write_key_file(&cert, certificate.pem().as_bytes(), force)?;
    let fingerprint = fingerprint_from_pem(certificate.pem().as_bytes())?;
    Ok(TlsIdentity {
        cert_path: cert,
        key_path: key,
        fingerprint,
    })
}

pub fn load_identity(state_dir: &Path) -> Result<TlsIdentity, String> {
    let cert = cert_path(state_dir);
    let key = key_path(state_dir);
    let pem = fs::read(&cert)
        .map_err(|error| format!("certificat TLS introuvable {} : {error}", cert.display()))?;
    if !key.is_file() {
        return Err(format!(
            "clé TLS introuvable {} (relancer `lmu-cli tls-init`)",
            key.display()
        ));
    }
    Ok(TlsIdentity {
        fingerprint: fingerprint_from_pem(&pem)?,
        cert_path: cert,
        key_path: key,
    })
}

pub fn fingerprint_from_pem(pem: &[u8]) -> Result<String, String> {
    let mut reader = Cursor::new(pem);
    let der = rustls_pemfile::certs(&mut reader)
        .next()
        .transpose()
        .map_err(|error| format!("certificat PEM invalide : {error}"))?
        .ok_or_else(|| "certificat PEM vide".to_owned())?;
    Ok(fingerprint_der(der.as_ref()))
}

pub fn fingerprint_der(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn parse_fingerprint(value: &str) -> Result<[u8; 32], String> {
    let compact: String = value
        .chars()
        .filter(|character| !matches!(character, ':' | '-' | ' '))
        .collect();
    if compact.len() != 64 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(
            "empreinte TLS invalide : attendu 64 chiffres hexadécimaux (séparateurs : autorisés)"
                .to_owned(),
        );
    }
    let mut digest = [0u8; 32];
    for index in 0..32 {
        let text = &compact[index * 2..index * 2 + 2];
        digest[index] =
            u8::from_str_radix(text, 16).map_err(|_| "empreinte TLS invalide".to_owned())?;
    }
    Ok(digest)
}

#[allow(deprecated)] // le provider ring reste celui utilisé par ureq 2.12
pub fn client_config(fingerprint: &str) -> Result<ClientConfig, String> {
    let digest = parse_fingerprint(fingerprint)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("configuration TLS : {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { digest, provider }))
        .with_no_client_auth())
}

#[derive(Clone)]
struct PinnedCertVerifier {
    digest: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for PinnedCertVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PinnedCertVerifier")
            .field("digest", &self.digest)
            .finish()
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = Sha256::digest(end_entity.as_ref());
        if constant_time_equal(actual.as_ref(), &self.digest) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(
                "certificat TLS différent de l'empreinte épinglée".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_roundtrip_and_rejection() {
        let der = b"certificat de test";
        let text = fingerprint_der(der);
        assert_eq!(text.len(), 95);
        assert!(text.contains(':'));
        assert_eq!(
            &parse_fingerprint(&text).unwrap()[..],
            &Sha256::digest(der)[..]
        );
        assert!(parse_fingerprint("pas une empreinte").is_err());
        assert!(parse_fingerprint(&"a".repeat(63)).is_err());
    }

    #[test]
    fn generated_identity_has_a_pinned_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let identity = init_identity(directory.path(), false).unwrap();
        assert!(identity.cert_path.is_file());
        assert!(identity.key_path.is_file());
        let loaded = load_identity(directory.path()).unwrap();
        assert_eq!(loaded.fingerprint, identity.fingerprint);
        assert!(init_identity(directory.path(), false).is_err());
        let replaced = init_identity(directory.path(), true).unwrap();
        assert_ne!(replaced.fingerprint, identity.fingerprint);
    }
}

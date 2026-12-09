use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use lmu_protocol::wire::{DeviceInfo, PairingProposalInfo, PairingStatusInfo};
use tracing::info;

use crate::ServiceError;

const MAX_PAIRING_SESSIONS: usize = 4;
const EXPIRED_RETENTION: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingState {
    Waiting,
    Pending,
    Confirmed,
    Refused,
    Expired,
}

impl PairingState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Pending => "pending_confirmation",
            Self::Confirmed => "confirmed",
            Self::Refused => "refused",
            Self::Expired => "expired",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PairingProposal {
    pub device_id: String,
    pub device_name: String,
    pub fingerprint: String,
    pub public_key: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug)]
pub struct PairingSession {
    pub secret_hash: [u8; 32],
    pub deadline: Instant,
    pub expires_at: u64,
    pub state: PairingState,
    pub proposal: Option<PairingProposal>,
    pub device: Option<DeviceInfo>,
}

#[derive(Clone, Debug)]
pub struct PairingStatusView {
    pub state: PairingState,
    pub pairing_id: String,
    pub expires_at: u64,
    pub proposal: Option<PairingProposalInfo>,
    pub device: Option<DeviceInfo>,
}

impl PairingStatusView {
    pub fn to_wire(&self) -> PairingStatusInfo {
        PairingStatusInfo {
            state: self.state.as_str().to_owned(),
            pairing_id: self.pairing_id.clone(),
            expires_at: self.expires_at,
            proposal: self.proposal.clone(),
            device: self.device.clone(),
        }
    }
}

/// Sessions d'association en mémoire uniquement. Un redémarrage du service
/// annule toutes les associations en cours.
#[derive(Debug)]
pub struct PairingStore {
    sessions: HashMap<String, PairingSession>,
    max_sessions: usize,
}

impl PairingStore {
    pub fn new(max_sessions: usize) -> Self {
        Self {
            sessions: HashMap::new(),
            max_sessions: max_sessions.clamp(1, MAX_PAIRING_SESSIONS),
        }
    }

    pub fn insert(
        &mut self,
        pairing_id: String,
        secret_hash: [u8; 32],
        deadline: Instant,
        expires_at: u64,
        now: Instant,
    ) -> Result<(), ServiceError> {
        self.prune(now);
        if self.sessions.len() >= self.max_sessions {
            return Err(ServiceError::TooManyPairings);
        }
        self.sessions.insert(
            pairing_id,
            PairingSession {
                secret_hash,
                deadline,
                expires_at,
                state: PairingState::Waiting,
                proposal: None,
                device: None,
            },
        );
        Ok(())
    }

    pub fn status(&mut self, pairing_id: &str, now: Instant) -> Option<PairingStatusView> {
        let session = self.sessions.get_mut(pairing_id)?;
        expire_if_needed(session, now);
        Some(view(pairing_id, session))
    }

    pub fn status_for_secret(
        &mut self,
        pairing_id: &str,
        secret_hash: &[u8; 32],
        now: Instant,
    ) -> Result<PairingStatusView, ServiceError> {
        let session = self
            .sessions
            .get_mut(pairing_id)
            .ok_or(ServiceError::PairingNotFound)?;
        if !same_secret(&session.secret_hash, secret_hash) {
            return Err(ServiceError::PairingSecretMismatch);
        }
        expire_if_needed(session, now);
        Ok(view(pairing_id, session))
    }

    pub fn propose(
        &mut self,
        pairing_id: &str,
        secret_hash: &[u8; 32],
        proposal: PairingProposal,
        now: Instant,
    ) -> Result<PairingStatusView, ServiceError> {
        let session = self
            .sessions
            .get_mut(pairing_id)
            .ok_or(ServiceError::PairingNotFound)?;
        if !same_secret(&session.secret_hash, secret_hash) {
            return Err(ServiceError::PairingSecretMismatch);
        }
        expire_if_needed(session, now);
        if session.state == PairingState::Expired {
            return Err(ServiceError::PairingExpired);
        }
        if session.state != PairingState::Waiting {
            return Err(ServiceError::PairingAlreadyUsed);
        }
        session.state = PairingState::Pending;
        session.proposal = Some(proposal);
        info!(
            pairing_id,
            "proposition d'association en attente de confirmation locale"
        );
        Ok(view(pairing_id, session))
    }

    /// Valide la proposition, puis laisse l'appelant enregistrer l'appareil.
    /// La session ne passe à `Confirmed` qu'après le succès de `enroll`.
    /// Si l'écriture du registre échoue, la session reste `Pending` et le
    /// registre n'est pas publié.
    pub fn confirm_with<F>(
        &mut self,
        pairing_id: &str,
        device_id: &str,
        fingerprint: &str,
        now: Instant,
        enroll: F,
    ) -> Result<DeviceInfo, ServiceError>
    where
        F: FnOnce(&PairingProposal) -> Result<DeviceInfo, ServiceError>,
    {
        let session = self
            .sessions
            .get_mut(pairing_id)
            .ok_or(ServiceError::PairingNotFound)?;
        expire_if_needed(session, now);
        if session.state == PairingState::Expired {
            return Err(ServiceError::PairingExpired);
        }
        if session.state != PairingState::Pending {
            return Err(ServiceError::PairingNotPending);
        }
        let proposal = session
            .proposal
            .as_ref()
            .ok_or(ServiceError::PairingNotPending)?;
        if proposal.device_id != device_id || proposal.fingerprint != fingerprint {
            return Err(ServiceError::PairingProposalMismatch);
        }
        let proposal = proposal.clone();
        let device = enroll(&proposal)?;
        session.state = PairingState::Confirmed;
        session.device = Some(device.clone());
        info!(pairing_id, device_id, "association confirmée localement");
        Ok(device)
    }

    pub fn deny(
        &mut self,
        pairing_id: &str,
        now: Instant,
    ) -> Result<PairingStatusView, ServiceError> {
        let session = self
            .sessions
            .get_mut(pairing_id)
            .ok_or(ServiceError::PairingNotFound)?;
        expire_if_needed(session, now);
        if session.state == PairingState::Expired {
            return Err(ServiceError::PairingExpired);
        }
        if session.state != PairingState::Pending {
            return Err(ServiceError::PairingNotPending);
        }
        session.state = PairingState::Refused;
        info!(pairing_id, "association refusée localement");
        Ok(view(pairing_id, session))
    }

    fn prune(&mut self, now: Instant) {
        self.sessions.retain(|_, session| {
            expire_if_needed(session, now);
            now < session.deadline + EXPIRED_RETENTION
        });
    }
}

fn expire_if_needed(session: &mut PairingSession, now: Instant) {
    if now >= session.deadline
        && matches!(session.state, PairingState::Waiting | PairingState::Pending)
    {
        session.state = PairingState::Expired;
    }
}

fn view(pairing_id: &str, session: &PairingSession) -> PairingStatusView {
    PairingStatusView {
        state: session.state.clone(),
        pairing_id: pairing_id.to_owned(),
        expires_at: session.expires_at,
        proposal: session
            .proposal
            .as_ref()
            .map(|proposal| PairingProposalInfo {
                device_id: proposal.device_id.clone(),
                device_name: proposal.device_name.clone(),
                fingerprint: proposal.fingerprint.clone(),
                public_key: proposal.public_key.clone(),
                expires_at: proposal.expires_at,
            }),
        device: session.device.clone(),
    }
}

fn same_secret(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proposal() -> PairingProposal {
        PairingProposal {
            device_id: "dev_0123456789abcdef".to_owned(),
            device_name: "iPhone 15".to_owned(),
            fingerprint: "aa:bb".to_owned(),
            public_key: "pk".to_owned(),
            expires_at: 1_700_000_120,
        }
    }

    fn device() -> DeviceInfo {
        DeviceInfo {
            device_id: "dev_0123456789abcdef".to_owned(),
            public_key: "pk".to_owned(),
            label: Some("iPhone 15".to_owned()),
            fingerprint: "aa:bb".to_owned(),
            enrolled_at: 1_700_000_000,
            revoked_at: None,
        }
    }

    fn confirm(
        store: &mut PairingStore,
        pairing_id: &str,
        device_id: &str,
        fingerprint: &str,
        device: DeviceInfo,
        now: Instant,
    ) -> Result<DeviceInfo, ServiceError> {
        store.confirm_with(pairing_id, device_id, fingerprint, now, |_| Ok(device))
    }

    #[test]
    fn pairing_requires_the_exact_secret_and_one_proposal() {
        let now = Instant::now();
        let mut store = PairingStore::new(4);
        store
            .insert(
                "pair".to_owned(),
                [7u8; 32],
                now + Duration::from_secs(30),
                100,
                now,
            )
            .unwrap();

        assert!(matches!(
            store.propose("pair", &[8u8; 32], proposal(), now),
            Err(ServiceError::PairingSecretMismatch)
        ));
        assert!(store.propose("pair", &[7u8; 32], proposal(), now).is_ok());
        assert!(matches!(
            store.propose("pair", &[7u8; 32], proposal(), now),
            Err(ServiceError::PairingAlreadyUsed)
        ));
    }

    #[test]
    fn pairing_confirmation_is_bound_to_the_proposed_key() {
        let now = Instant::now();
        let mut store = PairingStore::new(4);
        store
            .insert(
                "pair".to_owned(),
                [7u8; 32],
                now + Duration::from_secs(30),
                100,
                now,
            )
            .unwrap();
        store.propose("pair", &[7u8; 32], proposal(), now).unwrap();

        assert!(matches!(
            confirm(&mut store, "pair", "dev_other", "aa:bb", device(), now),
            Err(ServiceError::PairingProposalMismatch)
        ));
        assert!(confirm(
            &mut store,
            "pair",
            "dev_0123456789abcdef",
            "aa:bb",
            device(),
            now
        )
        .is_ok());
        assert_eq!(
            store.status("pair", now).unwrap().state,
            PairingState::Confirmed
        );
        // Une confirmation reste visible après l'échéance de la session :
        // le téléphone peut interroger le résultat un peu plus tard.
        assert_eq!(
            store
                .status("pair", now + Duration::from_secs(31))
                .unwrap()
                .state,
            PairingState::Confirmed
        );
    }

    #[test]
    fn pending_pairing_expires_and_can_be_refused() {
        let now = Instant::now();
        let mut store = PairingStore::new(4);
        store
            .insert(
                "pair".to_owned(),
                [7u8; 32],
                now + Duration::from_secs(1),
                100,
                now,
            )
            .unwrap();
        store.propose("pair", &[7u8; 32], proposal(), now).unwrap();
        assert_eq!(
            store
                .status("pair", now + Duration::from_secs(2))
                .unwrap()
                .state,
            PairingState::Expired
        );

        let mut waiting = PairingStore::new(4);
        waiting
            .insert(
                "pair".to_owned(),
                [7u8; 32],
                now + Duration::from_secs(30),
                100,
                now,
            )
            .unwrap();
        assert!(matches!(
            waiting.deny("pair", now),
            Err(ServiceError::PairingNotPending)
        ));

        let mut store = PairingStore::new(4);
        store
            .insert(
                "pair".to_owned(),
                [7u8; 32],
                now + Duration::from_secs(30),
                100,
                now,
            )
            .unwrap();
        store.propose("pair", &[7u8; 32], proposal(), now).unwrap();
        assert_eq!(
            store.deny("pair", now).unwrap().state,
            PairingState::Refused
        );
        assert!(matches!(
            confirm(
                &mut store,
                "pair",
                "dev_0123456789abcdef",
                "aa:bb",
                device(),
                now
            ),
            Err(ServiceError::PairingNotPending)
        ));
    }

    #[test]
    fn confirmation_failure_leaves_session_pending() {
        let now = Instant::now();
        let mut store = PairingStore::new(4);
        store
            .insert(
                "pair".to_owned(),
                [7u8; 32],
                now + Duration::from_secs(30),
                100,
                now,
            )
            .unwrap();
        store.propose("pair", &[7u8; 32], proposal(), now).unwrap();

        let result = store.confirm_with("pair", "dev_0123456789abcdef", "aa:bb", now, |_| {
            Err(ServiceError::Internal)
        });
        assert!(matches!(result, Err(ServiceError::Internal)));
        assert_eq!(
            store.status("pair", now).unwrap().state,
            PairingState::Pending
        );
    }

    #[test]
    fn pairing_expires_and_refuses_late_proposals() {
        let now = Instant::now();
        let mut store = PairingStore::new(4);
        store
            .insert("pair".to_owned(), [7u8; 32], now, 100, now)
            .unwrap();
        assert!(matches!(
            store.propose("pair", &[7u8; 32], proposal(), now),
            Err(ServiceError::PairingExpired)
        ));
        assert_eq!(
            store.status("pair", now).unwrap().state,
            PairingState::Expired
        );
    }
}

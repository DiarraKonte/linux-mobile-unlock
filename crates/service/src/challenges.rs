use std::{collections::HashMap, time::Instant};

use crate::ServiceError;

#[derive(Debug)]
pub struct PendingChallenge {
    /// Octets exacts que le client doit signer.
    pub transcript: Vec<u8>,
    pub device_id: String,
    pub target: String,
    /// Échéance monotone côté service. Un recul de l'horloge système ne la
    /// prolonge pas. Les dates Unix du transcript restent dans ses octets.
    pub deadline: Instant,
}

pub enum TakeResult {
    Found(PendingChallenge),
    Expired,
    Missing,
}

/// Challenges en mémoire uniquement : un redémarrage du service les invalide.
#[derive(Debug)]
pub struct ChallengeStore {
    pending: HashMap<String, PendingChallenge>,
    max_total: usize,
    max_per_device: usize,
}

impl ChallengeStore {
    pub fn new(max_total: usize, max_per_device: usize) -> Self {
        Self {
            pending: HashMap::new(),
            max_total,
            max_per_device,
        }
    }

    pub fn insert(
        &mut self,
        challenge_id: String,
        challenge: PendingChallenge,
        now: Instant,
    ) -> Result<(), ServiceError> {
        self.prune(now);
        if self.pending.len() >= self.max_total {
            return Err(ServiceError::TooManyChallenges);
        }
        let count = self
            .pending
            .values()
            .filter(|pending| pending.device_id == challenge.device_id)
            .count();
        if count >= self.max_per_device {
            return Err(ServiceError::TooManyChallenges);
        }
        self.pending.insert(challenge_id, challenge);
        Ok(())
    }

    /// Retire le challenge avant toute vérification. C'est ce `remove` sous
    /// verrou qui garantit qu'une seule réponse concurrente peut réussir.
    pub fn take(&mut self, challenge_id: &str, now: Instant) -> TakeResult {
        let Some(challenge) = self.pending.remove(challenge_id) else {
            return TakeResult::Missing;
        };
        if now >= challenge.deadline {
            TakeResult::Expired
        } else {
            TakeResult::Found(challenge)
        }
    }

    fn prune(&mut self, now: Instant) {
        let expired: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, challenge)| now >= challenge.deadline)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.pending.remove(&id);
        }
    }
}

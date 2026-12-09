use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use lmu_protocol::hex_encode;
use tracing::{info, warn};

use crate::{process, ServiceError};

const EXPIRED_RETENTION: Duration = Duration::from_secs(300);

#[derive(Clone, Debug)]
pub struct PendingUnlock {
    pub transcript: Vec<u8>,
    pub device_id: String,
    pub user: String,
    pub lock_id: String,
    pub deadline: Instant,
    pub expires_at: u64,
}

#[derive(Clone, Debug)]
pub struct LockContext {
    pub lock_id: String,
    pub user: String,
    pub uid: u32,
    pub pid: u32,
    pub starttime: u64,
    pub boot_id: String,
    pub created_at: Instant,
}

#[derive(Clone, Debug)]
pub struct Grant {
    pub unlock_id: String,
    pub device_id: String,
    pub user: String,
    pub uid: u32,
    pub lock_id: String,
    pub boot_id: String,
    pub deadline: Instant,
    pub expires_at: u64,
    pub consumed: bool,
    pub revoked: bool,
    pub lock_gone: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockStatus {
    pub state: &'static str,
    pub expires_at: u64,
}

/// État en mémoire uniquement. Un redémarrage du service annule les
/// challenges, les instances et les grants.
#[derive(Debug, Default)]
pub struct UnlockStore {
    pending: HashMap<String, PendingUnlock>,
    locks: HashMap<String, LockContext>,
    grants: HashMap<String, Grant>,
    by_lock: HashMap<String, String>,
}

impl UnlockStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_lock(
        &mut self,
        user: String,
        uid: u32,
        pid: u32,
        starttime: u64,
        boot_id: String,
        now: Instant,
    ) -> Result<LockContext, ServiceError> {
        self.prune(now);
        if let Some(existing) = self
            .locks
            .values()
            .find(|lock| lock.pid == pid && lock.starttime == starttime)
        {
            return Ok(existing.clone());
        }
        let lock = LockContext {
            lock_id: hex_encode(&lmu_protocol::random_bytes::<16>()),
            user,
            uid,
            pid,
            starttime,
            boot_id,
            created_at: now,
        };
        self.locks.insert(lock.lock_id.clone(), lock.clone());
        info!(lock_id = %lock.lock_id, pid, user = %lock.user, "instance de verrouillage enregistrée");
        Ok(lock)
    }

    pub fn lock_for_user(&mut self, user: &str, now: Instant) -> Result<LockContext, ServiceError> {
        self.prune(now);
        let locks: Vec<LockContext> = self
            .locks
            .values()
            .filter(|lock| lock.user == user)
            .cloned()
            .collect();
        match locks.len() {
            0 => Err(ServiceError::NoLockInstance),
            1 => Ok(locks[0].clone()),
            _ => Err(ServiceError::AmbiguousLockInstance),
        }
    }

    pub fn insert_pending(
        &mut self,
        challenge_id: String,
        pending: PendingUnlock,
        now: Instant,
    ) -> Result<(), ServiceError> {
        self.prune(now);
        if self.pending.len() >= 256 {
            return Err(ServiceError::TooManyChallenges);
        }
        self.pending.insert(challenge_id, pending);
        Ok(())
    }

    pub fn take_pending(
        &mut self,
        challenge_id: &str,
        now: Instant,
    ) -> Result<PendingUnlock, ServiceError> {
        let pending = self
            .pending
            .remove(challenge_id)
            .ok_or(ServiceError::UnknownUnlock)?;
        if now >= pending.deadline {
            return Err(ServiceError::UnlockExpired);
        }
        Ok(pending)
    }

    pub fn insert_grant(&mut self, grant: Grant, now: Instant) -> Result<(), ServiceError> {
        self.prune(now);
        if now >= grant.deadline {
            return Err(ServiceError::GrantExpired);
        }
        if !self.locks.contains_key(&grant.lock_id) {
            return Err(ServiceError::UnknownLockInstance);
        }
        if let Some(existing_id) = self.by_lock.get(&grant.lock_id).cloned() {
            let still_valid = self.grants.get(&existing_id).is_some_and(|existing| {
                now < existing.deadline
                    && !existing.revoked
                    && !existing.lock_gone
                    && !existing.consumed
            });
            if still_valid {
                return Err(ServiceError::GrantAlreadyPending);
            }
            // L'index pointe vers une autorisation expirée, révoquée,
            // consommée ou absente. Il ne doit pas bloquer la nouvelle.
            self.by_lock.remove(&grant.lock_id);
        }
        self.by_lock
            .insert(grant.lock_id.clone(), grant.unlock_id.clone());
        self.grants.insert(grant.unlock_id.clone(), grant);
        Ok(())
    }

    pub fn consume(
        &mut self,
        lock_id: &str,
        peer_pid: u32,
        peer_starttime: u64,
        peer_uid: u32,
        now: Instant,
    ) -> Result<Grant, ServiceError> {
        self.prune(now);
        let lock = self
            .locks
            .get(lock_id)
            .cloned()
            .ok_or(ServiceError::UnknownLockInstance)?;
        if lock.pid != peer_pid || lock.starttime != peer_starttime || lock.uid != peer_uid {
            warn!(
                lock_id,
                peer_pid, "consommation refusée : pair différent de l'instance"
            );
            return Err(ServiceError::WrongLockInstance);
        }
        if !process::process_is_alive(lock.pid, lock.starttime) {
            self.invalidate_lock(lock_id);
            return Err(ServiceError::LockGone);
        }
        let unlock_id = self
            .by_lock
            .remove(lock_id)
            .ok_or(ServiceError::GrantNotReady)?;
        let grant = self
            .grants
            .get_mut(&unlock_id)
            .ok_or(ServiceError::GrantNotReady)?;
        if now >= grant.deadline {
            // Une autorisation expirée ne devient pas « verrou disparu ».
            // L'index est déjà retiré : une nouvelle approbation est possible.
            return Err(ServiceError::GrantExpired);
        }
        if grant.revoked {
            return Err(ServiceError::RevokedDevice);
        }
        if grant.lock_gone {
            return Err(ServiceError::LockGone);
        }
        if grant.consumed {
            return Err(ServiceError::GrantAlreadyConsumed);
        }
        grant.consumed = true;
        info!(unlock_id = %grant.unlock_id, lock_id = %grant.lock_id, "grant PAM consommé une fois");
        Ok(grant.clone())
    }

    pub fn status(&mut self, unlock_id: &str, now: Instant) -> Result<UnlockStatus, ServiceError> {
        let grant = self
            .grants
            .get_mut(unlock_id)
            .ok_or(ServiceError::UnknownUnlock)?;
        let state = if grant.revoked {
            "revoked"
        } else if grant.lock_gone {
            "lock_gone"
        } else if grant.consumed {
            "grant_consumed"
        } else if now >= grant.deadline {
            "expired"
        } else {
            "proof_accepted_waiting_pc"
        };
        Ok(UnlockStatus {
            state,
            expires_at: grant.expires_at,
        })
    }

    pub fn revoke_device(&mut self, device_id: &str) {
        let unlock_ids: Vec<String> = self
            .grants
            .iter()
            .filter(|(_, grant)| grant.device_id == device_id)
            .map(|(unlock_id, _)| unlock_id.clone())
            .collect();
        for unlock_id in unlock_ids {
            let Some(grant) = self.grants.get_mut(&unlock_id) else {
                continue;
            };
            grant.revoked = true;
            let lock_id = grant.lock_id.clone();
            // Ne retirer l'index que s'il pointe encore vers ce grant :
            // une autorisation plus récente peut utiliser le même verrou.
            if self
                .by_lock
                .get(&lock_id)
                .is_some_and(|current| current == &unlock_id)
            {
                self.by_lock.remove(&lock_id);
            }
        }
    }

    pub fn invalidate_lock(&mut self, lock_id: &str) {
        self.locks.remove(lock_id);
        if let Some(unlock_id) = self.by_lock.remove(lock_id) {
            if let Some(grant) = self.grants.get_mut(&unlock_id) {
                grant.lock_gone = true;
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        let dead_locks: Vec<String> = self
            .locks
            .values()
            .filter(|lock| !process::process_is_alive(lock.pid, lock.starttime))
            .map(|lock| lock.lock_id.clone())
            .collect();
        for lock_id in dead_locks {
            self.invalidate_lock(&lock_id);
        }
        self.pending
            .retain(|_, pending| now < pending.deadline + EXPIRED_RETENTION);
        self.grants
            .retain(|_, grant| now < grant.deadline + EXPIRED_RETENTION);
        // Un index expiré reste utilisable pour répondre `GrantExpired`
        // jusqu'à la rétention. Il ne doit jamais masquer un grant plus récent.
        self.by_lock.retain(|_, unlock_id| {
            self.grants
                .get(unlock_id)
                .is_some_and(|grant| !grant.revoked && !grant.lock_gone && !grant.consumed)
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Barrier, Mutex},
        thread,
    };

    use super::*;

    fn lock(store: &mut UnlockStore, now: Instant) -> LockContext {
        store
            .register_lock(
                "diarra".to_owned(),
                unsafe { libc::geteuid() },
                std::process::id(),
                process::process_info(std::process::id()).unwrap().starttime,
                "12345678-1234-1234-1234-123456789abc".to_owned(),
                now,
            )
            .unwrap()
    }

    fn grant_with(
        lock: &LockContext,
        now: Instant,
        unlock_id: &str,
        device_id: &str,
        ttl: Duration,
    ) -> Grant {
        Grant {
            unlock_id: unlock_id.to_owned(),
            device_id: device_id.to_owned(),
            user: lock.user.clone(),
            uid: lock.uid,
            lock_id: lock.lock_id.clone(),
            boot_id: lock.boot_id.clone(),
            deadline: now + ttl,
            expires_at: 100,
            consumed: false,
            revoked: false,
            lock_gone: false,
        }
    }

    fn grant(lock: &LockContext, now: Instant) -> Grant {
        grant_with(
            lock,
            now,
            "unlock-1",
            "dev_0123456789abcdef",
            Duration::from_secs(30),
        )
    }

    fn consume(
        store: &mut UnlockStore,
        lock: &LockContext,
        now: Instant,
    ) -> Result<Grant, ServiceError> {
        let pid = std::process::id();
        let starttime = process::process_info(pid).unwrap().starttime;
        let uid = unsafe { libc::geteuid() };
        store.consume(&lock.lock_id, pid, starttime, uid, now)
    }

    #[test]
    fn grant_is_consumed_once_by_the_registered_process() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock = lock(&mut store, now);
        store.insert_grant(grant(&lock, now), now).unwrap();

        let pid = std::process::id();
        let starttime = process::process_info(pid).unwrap().starttime;
        let uid = unsafe { libc::geteuid() };
        assert!(store
            .consume(&lock.lock_id, pid, starttime, uid, now)
            .is_ok());
        assert!(matches!(
            store.consume(&lock.lock_id, pid, starttime, uid, now),
            Err(ServiceError::GrantNotReady)
        ));
        assert_eq!(
            store.status("unlock-1", now).unwrap().state,
            "grant_consumed"
        );
    }

    #[test]
    fn wrong_process_cannot_consume_a_grant() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock = lock(&mut store, now);
        store.insert_grant(grant(&lock, now), now).unwrap();
        let pid = std::process::id();
        let starttime = process::process_info(pid).unwrap().starttime;
        let uid = unsafe { libc::geteuid() };
        assert!(matches!(
            store.consume(&lock.lock_id, pid + 1, starttime, uid, now),
            Err(ServiceError::WrongLockInstance)
        ));
    }

    #[test]
    fn revocation_invalidates_a_pending_grant() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock = lock(&mut store, now);
        store.insert_grant(grant(&lock, now), now).unwrap();
        store.revoke_device("dev_0123456789abcdef");
        assert_eq!(store.status("unlock-1", now).unwrap().state, "revoked");
    }

    #[test]
    fn expired_grant_does_not_block_a_new_approval() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock = lock(&mut store, now);
        store
            .insert_grant(
                grant_with(&lock, now, "old", "dev_old", Duration::from_secs(1)),
                now,
            )
            .unwrap();

        // Un grant encore valide ne peut pas être remplacé.
        assert!(matches!(
            store.insert_grant(
                grant_with(&lock, now, "valid", "dev_new", Duration::from_secs(30)),
                now
            ),
            Err(ServiceError::GrantAlreadyPending)
        ));

        let later = now + Duration::from_secs(2);
        store
            .insert_grant(
                grant_with(&lock, later, "new", "dev_new", Duration::from_secs(30)),
                later,
            )
            .unwrap();
        assert_eq!(store.status("old", later).unwrap().state, "expired");
        assert_eq!(
            store.status("new", later).unwrap().state,
            "proof_accepted_waiting_pc"
        );
    }

    #[test]
    fn expired_grant_is_refused_and_new_grant_is_consumed_once() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock = lock(&mut store, now);
        store
            .insert_grant(
                grant_with(&lock, now, "old", "dev_old", Duration::from_secs(1)),
                now,
            )
            .unwrap();

        let later = now + Duration::from_secs(2);
        assert!(matches!(
            consume(&mut store, &lock, later),
            Err(ServiceError::GrantExpired)
        ));
        assert_eq!(store.status("old", later).unwrap().state, "expired");
        store
            .insert_grant(
                grant_with(&lock, later, "new", "dev_new", Duration::from_secs(30)),
                later,
            )
            .unwrap();
        assert!(consume(&mut store, &lock, later).is_ok());
        assert!(matches!(
            consume(&mut store, &lock, later),
            Err(ServiceError::GrantNotReady)
        ));
    }

    #[test]
    fn retention_cleanup_keeps_newer_index() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock = lock(&mut store, now);
        store
            .insert_grant(
                grant_with(&lock, now, "old", "dev_old", Duration::from_secs(1)),
                now,
            )
            .unwrap();
        let later = now + Duration::from_secs(2);
        store
            .insert_grant(
                grant_with(&lock, later, "new", "dev_new", Duration::from_secs(600)),
                later,
            )
            .unwrap();

        // L'ancien grant est hors rétention ; le nouveau index doit rester.
        let cleanup = now + Duration::from_secs(302);
        store.prune(cleanup);
        assert!(matches!(
            store.status("old", cleanup),
            Err(ServiceError::UnknownUnlock)
        ));
        assert_eq!(
            store.status("new", cleanup).unwrap().state,
            "proof_accepted_waiting_pc"
        );
        assert!(consume(&mut store, &lock, cleanup).is_ok());
    }

    #[test]
    fn concurrent_new_approvals_accept_only_one() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock = lock(&mut store, now);
        store
            .insert_grant(
                grant_with(&lock, now, "old", "dev_old", Duration::from_secs(1)),
                now,
            )
            .unwrap();
        let store = Arc::new(Mutex::new(store));
        let later = now + Duration::from_secs(2);
        let barrier = Arc::new(Barrier::new(3));
        let handles: Vec<_> = (0..2)
            .map(|index| {
                let store = Arc::clone(&store);
                let lock = lock.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    store.lock().unwrap().insert_grant(
                        grant_with(
                            &lock,
                            later,
                            &format!("new-{index}"),
                            "dev_new",
                            Duration::from_secs(30),
                        ),
                        later,
                    )
                })
            })
            .collect();
        barrier.wait();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        let mut accepted = 0;
        let mut pending = 0;
        for result in results {
            match result {
                Ok(()) => accepted += 1,
                Err(ServiceError::GrantAlreadyPending) => pending += 1,
                Err(error) => panic!("erreur inattendue : {error:?}"),
            }
        }
        assert_eq!(accepted, 1);
        assert_eq!(pending, 1);
    }

    #[test]
    fn revoking_old_grant_keeps_newer_index() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock = lock(&mut store, now);
        store
            .insert_grant(
                grant_with(&lock, now, "old", "dev_old", Duration::from_secs(1)),
                now,
            )
            .unwrap();
        let later = now + Duration::from_secs(2);
        store
            .insert_grant(
                grant_with(&lock, later, "new", "dev_new", Duration::from_secs(30)),
                later,
            )
            .unwrap();

        store.revoke_device("dev_old");
        assert_eq!(store.status("old", later).unwrap().state, "revoked");
        assert_eq!(
            store.status("new", later).unwrap().state,
            "proof_accepted_waiting_pc"
        );
        assert!(consume(&mut store, &lock, later).is_ok());
    }

    #[test]
    fn revocation_and_lock_disappearance_keep_index_coherent() {
        let now = Instant::now();
        let mut store = UnlockStore::new();
        let lock_ctx = lock(&mut store, now);
        store
            .insert_grant(
                grant_with(&lock_ctx, now, "old", "dev_old", Duration::from_secs(30)),
                now,
            )
            .unwrap();
        store.revoke_device("dev_old");
        assert_eq!(store.status("old", now).unwrap().state, "revoked");

        // La révocation de l'ancien appareil ne doit pas bloquer le verrou.
        store
            .insert_grant(
                grant_with(&lock_ctx, now, "new", "dev_new", Duration::from_secs(30)),
                now,
            )
            .unwrap();
        assert!(consume(&mut store, &lock_ctx, now).is_ok());

        store
            .insert_grant(
                grant_with(
                    &lock_ctx,
                    now,
                    "current",
                    "dev_new",
                    Duration::from_secs(30),
                ),
                now,
            )
            .unwrap();
        store.invalidate_lock(&lock_ctx.lock_id);
        assert_eq!(store.status("current", now).unwrap().state, "lock_gone");
        assert!(matches!(
            store.insert_grant(
                grant_with(&lock_ctx, now, "after", "dev_new", Duration::from_secs(30)),
                now
            ),
            Err(ServiceError::UnknownLockInstance)
        ));

        let new_lock = lock(&mut store, now);
        store
            .insert_grant(
                grant_with(&new_lock, now, "after", "dev_new", Duration::from_secs(30)),
                now,
            )
            .unwrap();
    }
}

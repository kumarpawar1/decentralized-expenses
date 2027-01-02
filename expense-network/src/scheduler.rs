// SPDX-License-Identifier: AGPL-3.0-or-later
//! Caller-driven, bounded round-robin scheduling, not a background service.
//! Own one mutable store at a time; the application must arbitrate inbound
//! and outbound attempts, connection admission, and Android lifecycle.
use super::*;
use iroh::{Endpoint, EndpointAddr};
use std::{
    collections::{hash_map::RandomState, BTreeSet},
    hash::BuildHasher,
    time::Instant,
};

pub const MAX_SCHEDULED_PEERS: usize = 64;
const DIAL_DEADLINE: Duration = Duration::from_secs(10);
const PROGRESS_DELAY: Duration = Duration::from_millis(250);
const IDLE_DELAY: Duration = Duration::from_secs(30);
const RETRY_CAP: Duration = Duration::from_secs(300);

/// Addresses and identities are trusted local configuration, not discovered
/// identity assertions. One endpoint per member in this prototype.
#[derive(Clone, Debug)]
pub struct PeerTarget {
    pub address: EndpointAddr,
    pub member: Id,
}
impl PeerTarget {
    pub fn pin(&self) -> PeerPin {
        PeerPin {
            endpoint: self.address.id,
            member: self.member,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    TooManyPeers,
    InvalidPeer,
    DuplicatePeer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    pub endpoint: EndpointId,
    pub member: Id,
    pub consecutive_failures: u32,
    pub next_due: Instant,
    pub last_result: Option<std::result::Result<SyncStep, NetworkError>>,
}

struct Entry {
    target: PeerTarget,
    status: PeerStatus,
}

/// A bounded in-memory scheduling table. Durable delivery/checkpoint progress
/// belongs exclusively to EpochStore. Recreating this table resets backoff,
/// not transaction acknowledgements. A single tick never sleeps or loops
/// through the entire peer list; caller schedules the next tick.
pub struct PeerScheduler {
    entries: Vec<Entry>,
    cursor: usize,
    jitter: RandomState,
}
impl PeerScheduler {
    pub fn new(targets: Vec<PeerTarget>) -> std::result::Result<Self, ScheduleError> {
        Self::new_at(targets, Instant::now())
    }

    fn new_at(targets: Vec<PeerTarget>, now: Instant) -> std::result::Result<Self, ScheduleError> {
        if targets.len() > MAX_SCHEDULED_PEERS {
            return Err(ScheduleError::TooManyPeers);
        }
        let mut endpoints = BTreeSet::new();
        let mut members = BTreeSet::new();
        let mut entries = Vec::with_capacity(targets.len());
        for target in targets {
            if target.member == [0; 32] {
                return Err(ScheduleError::InvalidPeer);
            }
            if !endpoints.insert(target.address.id) || !members.insert(target.member) {
                return Err(ScheduleError::DuplicatePeer);
            }
            let status = PeerStatus {
                endpoint: target.address.id,
                member: target.member,
                consecutive_failures: 0,
                next_due: now,
                last_result: None,
            };
            entries.push(Entry { target, status });
        }
        Ok(Self {
            entries,
            cursor: 0,
            jitter: RandomState::new(),
        })
    }

    pub fn statuses(&self) -> impl Iterator<Item = &PeerStatus> {
        self.entries.iter().map(|entry| &entry.status)
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.statuses().map(|status| status.next_due).min()
    }

    /// Runtime elects only the lower endpoint ID as dialer for a given pair.
    pub(crate) fn next_runtime_due(&self, local: EndpointId) -> Option<Instant> {
        self.statuses()
            .filter(|s| local < s.endpoint)
            .map(|s| s.next_due)
            .min()
    }

    /// Wake idle or deferred healthy peers when trusted local state changes.
    /// Do not bypass failure backoff (or reset the failure counter).
    pub fn notify_local_change(&mut self) {
        self.notify_change_at(Instant::now());
    }

    fn notify_change_at(&mut self, now: Instant) {
        for entry in &mut self.entries {
            let status = &mut entry.status;
            if status.consecutive_failures == 0
                && match &status.last_result {
                    Some(Ok(SyncStep::Deferred)) => true,
                    Some(Ok(SyncStep::Batch(ids))) => ids.is_empty(),
                    Some(Ok(SyncStep::Duplex { sent, received })) => {
                        sent.is_empty() && received.is_empty()
                    }
                    _ => false,
                }
            {
                status.next_due = status.next_due.min(now);
            }
        }
    }

    /// Resolve authenticated inbound endpoint identity to a provisioned member.
    pub fn pin_for(&self, endpoint: EndpointId) -> Option<PeerPin> {
        self.entries
            .iter()
            .find(|entry| entry.target.address.id == endpoint)
            .map(|entry| entry.target.pin())
    }

    /// Trusted caller supplies a fully handshaken connection. Unknown
    /// endpoint IDs are closed before any application-level handshake.
    pub async fn serve_provisioned(
        &self,
        conn: &Connection,
        store: &mut EpochStore,
        key: &SigningKey,
    ) -> Result<AutoServed> {
        let Some(pin) = self.pin_for(conn.remote_id()) else {
            conn.close(1u32.into(), b"unprovisioned peer");
            return Err(NetworkError::PeerPin);
        };
        serve_auto(conn, store, key, pin).await
    }

    fn due_index(&mut self, now: Instant) -> Option<usize> {
        self.due_index_for(now, None)
    }

    fn due_index_for(&mut self, now: Instant, local: Option<EndpointId>) -> Option<usize> {
        let len = self.entries.len();
        for offset in 0..len {
            let index = (self.cursor + offset) % len;
            if self.entries[index].status.next_due <= now
                && local.is_none_or(|id| id < self.entries[index].target.address.id)
            {
                self.cursor = (index + 1) % len;
                return Some(index);
            }
        }
        None
    }

    fn jittered(&self, base: Duration, endpoint: EndpointId, failures: u32) -> Duration {
        // Scheduling jitter, not cryptographic randomness. Seeded once per
        // process instance; independent peer identities decorrelate attempts.
        let max_ms = (base.as_millis() / 4) as u64;
        let extra = self.jitter.hash_one((endpoint, failures)) % (max_ms + 1);
        (base + Duration::from_millis(extra)).min(RETRY_CAP)
    }

    fn record(
        &mut self,
        index: usize,
        now: Instant,
        result: std::result::Result<SyncStep, NetworkError>,
    ) -> PeerStatus {
        let previous = &self.entries[index].status;
        let (failures, delay) = match &result {
            Ok(SyncStep::Batch(ids)) if ids.is_empty() => {
                (0, self.jittered(IDLE_DELAY, previous.endpoint, 0))
            }
            Ok(SyncStep::Duplex { sent, received }) if sent.is_empty() && received.is_empty() => {
                (0, self.jittered(IDLE_DELAY, previous.endpoint, 0))
            }
            Ok(SyncStep::Deferred) => (0, self.jittered(IDLE_DELAY, previous.endpoint, 0)),
            Ok(_) => (0, PROGRESS_DELAY),
            Err(_) => {
                let failures = previous.consecutive_failures.saturating_add(1);
                let base = Duration::from_secs(2u64 << (failures - 1).min(8)).min(RETRY_CAP);
                (failures, self.jittered(base, previous.endpoint, failures))
            }
        };
        let status = &mut self.entries[index].status;
        status.consecutive_failures = failures;
        status.next_due = now + delay;
        status.last_result = Some(result);
        status.clone()
    }

    /// Dial at most one due peer, selected in round-robin order. No internal
    /// retry loop; failures are scheduled with capped exponential backoff.
    /// Call again at/after next_due. Separate 10s dial and 30s transfer deadlines.
    /// Cancellation leaves durable ledger progress intact; an interrupted tick
    /// may remain due and must be rescheduled by the owning runtime.
    pub async fn run_next_due(
        &mut self,
        endpoint: &Endpoint,
        store: &mut EpochStore,
        key: &SigningKey,
    ) -> Option<PeerStatus> {
        let index = self.due_index(Instant::now())?;
        let target = self.entries[index].target.clone();
        let result = dial_and_sync(endpoint, store, key, &target, AUTO_ALPN).await;
        Some(self.record(index, Instant::now(), result))
    }

    pub(crate) async fn run_runtime_due(
        &mut self,
        endpoint: &Endpoint,
        store: &mut EpochStore,
        key: &SigningKey,
    ) -> Option<PeerStatus> {
        let index = self.due_index_for(Instant::now(), Some(endpoint.id()))?;
        let target = self.entries[index].target.clone();
        let result = dial_and_sync(endpoint, store, key, &target, DUPLEX_ALPN).await;
        Some(self.record(index, Instant::now(), result))
    }
}

async fn dial_and_sync(
    endpoint: &Endpoint,
    store: &mut EpochStore,
    key: &SigningKey,
    target: &PeerTarget,
    alpn: &[u8],
) -> Result<SyncStep> {
    let local = member_id(&key.verifying_key().to_bytes());
    // If already aware of removal or fork, don't dial this target. The
    // session still rechecks membership and durable journal status on wire.
    let current = store
        .ledger()
        .map_err(|_| NetworkError::Store)?
        .history()
        .current()
        .map_err(|_| NetworkError::Ledger)?;
    if target.address.id == endpoint.id()
        || target.member == local
        || !current.roster.contains_key(&local)
        || !current.roster.contains_key(&target.member)
    {
        return Err(NetworkError::PeerPin);
    }
    let conn = tokio::time::timeout(
        DIAL_DEADLINE,
        endpoint.connect(target.address.clone(), alpn),
    )
    .await
    .map_err(|_| NetworkError::Deadline)?
    .map_err(|_| NetworkError::Transport)?;
    let result = if alpn == DUPLEX_ALPN {
        duplex_step(&conn, store, key, target.pin()).await
    } else {
        auto_step(&conn, store, key, target.pin()).await
    };
    if result.is_ok() {
        // Initiator has received the complete response, including FIN.
        conn.close(0u32.into(), b"sync complete");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target(seed: u8, member: u8) -> PeerTarget {
        PeerTarget {
            address: EndpointAddr::new(iroh::SecretKey::from_bytes(&[seed; 32]).public()),
            member: [member; 32],
        }
    }

    #[test]
    fn bounded_table_rejects_duplicate_endpoint_member_and_zero_id() {
        assert!(matches!(
            PeerScheduler::new(vec![target(1, 0)]),
            Err(ScheduleError::InvalidPeer)
        ));
        assert!(matches!(
            PeerScheduler::new(vec![target(1, 10), target(1, 11)]),
            Err(ScheduleError::DuplicatePeer)
        ));
        assert!(matches!(
            PeerScheduler::new(vec![target(1, 10), target(2, 10)]),
            Err(ScheduleError::DuplicatePeer)
        ));
        assert!(matches!(
            PeerScheduler::new(vec![target(1, 10); MAX_SCHEDULED_PEERS + 1]),
            Err(ScheduleError::TooManyPeers)
        ));
        assert!(PeerScheduler::new(vec![]).unwrap().next_due().is_none());
    }

    #[test]
    fn failed_peer_backs_off_without_starving_others_and_success_resets() {
        let now = Instant::now();
        let mut s =
            PeerScheduler::new_at(vec![target(1, 10), target(2, 11), target(3, 12)], now).unwrap();
        assert_eq!(s.due_index(now), Some(0));
        let fail = s.record(0, now, Err(NetworkError::Transport));
        assert_eq!(fail.consecutive_failures, 1);
        assert!(
            fail.next_due >= now + Duration::from_secs(2)
                && fail.next_due <= now + Duration::from_millis(2500)
        );
        assert_eq!(s.due_index(now), Some(1));
        s.record(1, now, Ok(SyncStep::Batch(vec![])));
        assert_eq!(s.due_index(now), Some(2));
        s.record(2, now, Ok(SyncStep::Deferred));
        assert_eq!(s.due_index(now), None);
        assert_eq!(s.next_due(), Some(fail.next_due));
        s.notify_change_at(now);
        assert_eq!(s.statuses().next().unwrap().next_due, fail.next_due);
        assert_eq!(s.due_index(now), Some(1));
        assert_eq!(s.due_index(now), Some(2));
        for n in 2..20 {
            let status = s.record(0, now, Err(NetworkError::Deadline));
            assert_eq!(status.consecutive_failures, n);
            assert!(status.next_due <= now + RETRY_CAP);
            if n >= 9 {
                assert_eq!(status.next_due, now + RETRY_CAP);
            }
        }
        let success = s.record(0, now, Ok(SyncStep::Batch(vec![[5; 32]])));
        assert_eq!(success.consecutive_failures, 0);
        assert_eq!(success.next_due, now + PROGRESS_DELAY);
        let empty = s.record(0, now, Ok(SyncStep::Batch(vec![])));
        assert!(
            empty.next_due >= now + IDLE_DELAY
                && empty.next_due <= now + Duration::from_millis(37500)
        );
    }
}

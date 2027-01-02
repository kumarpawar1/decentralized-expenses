// SPDX-License-Identifier: AGPL-3.0-or-later
//! Experimental atomic epoch journal. Not a network protocol or E2EE layer.
use super::{catchup, Format, Journal, Result, StoreError};
use expense_ledger::{
    AuthenticatedPeer, DeliveryBody, DeliveryReceipt, EpochEvent, EpochLedger, FinalizeReport,
    Genesis, Id, IngestReport, LedgerError, MembershipCommit, MembershipStatus, PeerHandshake,
    PeerRole, PendingPeerProof, Status, MAX_EPOCH_EVENT_WIRE_BYTES,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
};

pub const MAX_EPOCH_JOURNAL_RECORDS: u64 = 200_000;
pub const MAX_CLOSURE_EVENTS: usize = 4096;
pub const MAX_CLOSURE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_OUTBOX_EVENTS: usize = 256;
pub const MAX_OUTBOX_BYTES: usize = 1024 * 1024;
const FORMAT: Format = Format {
    version: 2,
    tag: 3,
    // Reserve room to save one authenticated fork even at the normal cap.
    max_records: MAX_EPOCH_JOURNAL_RECORDS + 1,
    max_record_bytes: MAX_EPOCH_EVENT_WIRE_BYTES + 1,
};
const EVENT: u8 = 0;
const MEMBERSHIP: u8 = 1;
const CLOSURE: u8 = 2;
const SEALED_EVENT: u8 = 3;
const RECEIPT: u8 = 4;

#[derive(Clone)]
struct ArchivedClosure {
    commit: Id,
    events: Arc<[EpochEvent]>,
}

#[derive(Clone)]
struct State {
    group: Id,
    ledger: EpochLedger,
    observed: BTreeMap<Id, Vec<u8>>,
    quarantine: BTreeMap<Id, Vec<u8>>,
    // Accepted open-epoch events in causal activation order, not ID order.
    delivery_order: Vec<Id>,
    accepted: BTreeSet<Id>,
    delivered: BTreeMap<(Id, Id), BTreeSet<Id>>,
    // The exact finalized inventory from the existing journal, indexed by
    // its previous membership head; shared when staging a candidate state.
    closed: BTreeMap<Id, ArchivedClosure>,
}
impl State {
    fn new(genesis: &[u8], group: Id) -> Result<Self> {
        Ok(Self {
            group,
            ledger: EpochLedger::new(Genesis::from_wire(genesis)?, group)?,
            observed: BTreeMap::new(),
            quarantine: BTreeMap::new(),
            delivery_order: Vec::new(),
            accepted: BTreeSet::new(),
            delivered: BTreeMap::new(),
            closed: BTreeMap::new(),
        })
    }
    fn event(&mut self, wire: &[u8]) -> Result<IngestReport> {
        let event = EpochEvent::from_wire(wire)?;
        let id = event.id;
        let report = self.ledger.ingest(event)?;
        if report.status != Status::Duplicate {
            self.observed.insert(id, wire.to_vec());
        }
        for id in &report.activated {
            if !self.accepted.insert(*id) || !self.observed.contains_key(id) {
                return Err(StoreError::Corrupt);
            }
            self.delivery_order.push(*id);
        }
        Ok(report)
    }
    fn active_pair(
        &self,
        sender: Id,
        recipient: Id,
    ) -> Result<&expense_ledger::MembershipSnapshot> {
        let current = self.ledger.history().current()?;
        if current.head != self.ledger.applied_head() {
            return Err(LedgerError::UnfinalizedEpoch.into());
        }
        if sender == recipient
            || !current.roster.contains_key(&sender)
            || !current.roster.contains_key(&recipient)
        {
            return Err(LedgerError::Forbidden.into());
        }
        Ok(current)
    }
    fn receipt_body(&self, sender: Id, recipient: Id, event: Id) -> Result<DeliveryBody> {
        let current = self.active_pair(sender, recipient)?;
        if !self.accepted.contains(&event) {
            return Err(LedgerError::InvalidId.into());
        }
        Ok(DeliveryBody {
            group: self.group,
            membership_head: current.head,
            sender,
            recipient,
            event,
        })
    }
    fn receipt(&mut self, wire: &[u8]) -> Result<bool> {
        let receipt = DeliveryReceipt::from_wire(wire)?;
        let b = &receipt.body;
        if b.group != self.group {
            return Err(LedgerError::WrongGroup.into());
        }
        let current = self.active_pair(b.sender, b.recipient)?;
        if b.membership_head != current.head {
            return Err(LedgerError::StaleMembership.into());
        }
        receipt.verify(&current.roster[&b.recipient])?;
        self.receipt_body(b.sender, b.recipient, b.event)?;
        Ok(self
            .delivered
            .entry((b.sender, b.recipient))
            .or_default()
            .insert(b.event))
    }
    fn forked(&self) -> bool {
        matches!(
            self.ledger.history().current(),
            Err(LedgerError::MembershipFork)
        )
    }
    // A valid sibling at the history cap still freezes the ledger, even
    // though ingest returns ResourceLimit. Persist that first evidence too.
    fn membership(&mut self, wire: &[u8]) -> Result<MembershipStatus> {
        if self.forked() {
            return Err(LedgerError::MembershipFork.into());
        }
        let result = self
            .ledger
            .ingest_membership(MembershipCommit::from_wire(wire)?);
        match result {
            Err(LedgerError::ResourceLimit) if self.forked() => Ok(MembershipStatus::ForkDetected),
            other => Ok(other?),
        }
    }
    fn finalize(&mut self, id: Id, events: &[EpochEvent]) -> Result<FinalizeReport> {
        let previous = self.ledger.applied_head();
        let report = self.ledger.finalize(id, events)?;
        if self
            .closed
            .insert(
                previous,
                ArchivedClosure {
                    commit: id,
                    events: Arc::from(events),
                },
            )
            .is_some()
        {
            return Err(StoreError::Corrupt);
        }
        for omitted in &report.omitted {
            let wire = self.observed.remove(omitted).ok_or(StoreError::Corrupt)?;
            self.quarantine.insert(*omitted, wire);
        }
        self.observed.clear();
        self.delivery_order.clear();
        self.accepted.clear();
        self.delivered.clear();
        Ok(report)
    }
}

struct PendingClosure {
    id: Id,
    count: usize,
    bytes: usize,
    events: Vec<EpochEvent>,
}
struct Replay {
    state: State,
    pending: Option<PendingClosure>,
}
impl Replay {
    fn record(&mut self, record: &[u8]) -> Result<()> {
        let (&tag, wire) = record.split_first().ok_or(StoreError::Corrupt)?;
        if let Some(p) = &mut self.pending {
            if tag != SEALED_EVENT {
                return Err(StoreError::Corrupt);
            }
            p.bytes += wire.len();
            if p.bytes > MAX_CLOSURE_BYTES {
                return Err(StoreError::Corrupt);
            }
            p.events.push(EpochEvent::from_wire(wire)?);
            if p.events.len() == p.count {
                let p = self.pending.take().ok_or(StoreError::Corrupt)?;
                self.state.finalize(p.id, &p.events)?;
            }
            return Ok(());
        }
        match tag {
            EVENT if self.state.event(wire)?.status != Status::Duplicate => Ok(()),
            MEMBERSHIP if self.state.membership(wire)? != MembershipStatus::Duplicate => Ok(()),
            RECEIPT if self.state.receipt(wire)? => Ok(()),
            CLOSURE if wire.len() == 36 => {
                let id = wire[..32].try_into().map_err(|_| StoreError::Corrupt)?;
                let count =
                    u32::from_be_bytes(wire[32..].try_into().map_err(|_| StoreError::Corrupt)?)
                        as usize;
                if count > MAX_CLOSURE_EVENTS {
                    return Err(StoreError::Corrupt);
                }
                if count == 0 {
                    self.state.finalize(id, &[])?;
                } else {
                    self.pending = Some(PendingClosure {
                        id,
                        count,
                        bytes: 0,
                        events: Vec::new(),
                    });
                }
                Ok(())
            }
            _ => Err(StoreError::Corrupt),
        }
    }
}
fn tagged(tag: u8, wire: &[u8]) -> Vec<u8> {
    let mut record = vec![tag];
    record.extend_from_slice(wire);
    record
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueuedEvent {
    pub id: Id,
    pub wire: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CatchupStatus {
    Applied(FinalizeReport),
    Duplicate,
}

/// Durable membership-aware single-group ledger. No automatic migration
/// from the legacy Store. The caller supplies the device key and group pin.
pub struct EpochStore {
    journal: Journal,
    state: State,
}
impl EpochStore {
    pub fn create(path: &Path, key: &[u8; 32], group: Id, genesis: &[u8]) -> Result<Self> {
        let state = State::new(genesis, group)?;
        let journal = Journal::create(path, key, group, genesis, FORMAT)?;
        Ok(Self { journal, state })
    }
    pub fn open(path: &Path, key: &[u8; 32], group: Id) -> Result<Self> {
        let (journal, replay) = Journal::open(
            path,
            key,
            group,
            FORMAT,
            |genesis| {
                Ok(Replay {
                    state: State::new(genesis, group)?,
                    pending: None,
                })
            },
            Replay::record,
        )?;
        if replay.pending.is_some() {
            return Err(StoreError::Corrupt);
        }
        Ok(Self {
            journal,
            state: replay.state,
        })
    }
    pub fn ledger(&self) -> Result<&EpochLedger> {
        self.journal.ready()?;
        Ok(&self.state.ledger)
    }
    /// Locally observed, authenticated records excluded by an owner closure.
    /// Audit-only: never reapplied or automatically sent as current events.
    pub fn quarantine(&self) -> Result<&BTreeMap<Id, Vec<u8>>> {
        self.journal.ready()?;
        Ok(&self.state.quarantine)
    }
    /// Bind a fresh authentication attempt to the current durable journal
    /// and the caller's independently obtained secure-channel binding.
    pub fn begin_peer(
        &mut self,
        local: Id,
        remote: Id,
        role: PeerRole,
        binding: Id,
    ) -> Result<PeerHandshake> {
        self.journal.append(&[], MAX_EPOCH_JOURNAL_RECORDS)?;
        Ok(PeerHandshake::begin(
            self.state.ledger.history(),
            self.state.ledger.applied_head(),
            local,
            remote,
            role,
            binding,
        )?)
    }

    pub fn finish_peer(
        &mut self,
        pending: PendingPeerProof,
        proof: &[u8],
        binding: Id,
    ) -> Result<AuthenticatedPeer> {
        self.journal.append(&[], MAX_EPOCH_JOURNAL_RECORDS)?;
        Ok(pending.finish(
            proof,
            self.state.ledger.history(),
            self.state.ledger.applied_head(),
            binding,
        )?)
    }

    fn authorize_peer(
        &mut self,
        peer: &AuthenticatedPeer,
        binding: Id,
        aligned: bool,
    ) -> Result<()> {
        self.journal.append(&[], MAX_EPOCH_JOURNAL_RECORDS)?;
        peer.authorize(
            self.state.ledger.history(),
            self.state.ledger.applied_head(),
            binding,
        )?;
        if aligned && !peer.aligned() {
            return Err(LedgerError::UnfinalizedEpoch.into());
        }
        Ok(())
    }

    /// These wrappers are the transport-facing API. Raw local store methods
    /// remain available for trusted local calls and test fixtures.
    pub fn peer_outbox(
        &mut self,
        peer: &AuthenticatedPeer,
        binding: Id,
        limit: usize,
    ) -> Result<Vec<QueuedEvent>> {
        self.authorize_peer(peer, binding, true)?;
        self.outbox(peer.local(), peer.peer_id(), limit)
    }

    pub fn peer_ingest_event(
        &mut self,
        peer: &AuthenticatedPeer,
        binding: Id,
        wire: &[u8],
    ) -> Result<IngestReport> {
        self.authorize_peer(peer, binding, true)?;
        self.ingest_wire(wire)
    }

    pub fn peer_delivery_body(
        &mut self,
        peer: &AuthenticatedPeer,
        binding: Id,
        event: Id,
    ) -> Result<DeliveryBody> {
        self.authorize_peer(peer, binding, true)?;
        self.delivery_body(peer.peer_id(), peer.local(), event)
    }

    pub fn peer_record_receipt(
        &mut self,
        peer: &AuthenticatedPeer,
        binding: Id,
        wire: &[u8],
    ) -> Result<bool> {
        self.authorize_peer(peer, binding, true)?;
        let receipt = DeliveryReceipt::from_wire(wire)?;
        if receipt.body.sender != peer.local() || receipt.body.recipient != peer.peer_id() {
            return Err(LedgerError::Forbidden.into());
        }
        self.record_delivery_receipt(wire)
    }

    pub fn peer_export_catchup(
        &mut self,
        peer: &AuthenticatedPeer,
        binding: Id,
        previous: Id,
    ) -> Result<Option<Vec<u8>>> {
        self.authorize_peer(peer, binding, false)?;
        self.export_catchup(peer.local(), peer.peer_id(), previous)
    }

    pub fn peer_apply_catchup(
        &mut self,
        peer: &AuthenticatedPeer,
        binding: Id,
        wire: &[u8],
    ) -> Result<CatchupStatus> {
        self.authorize_peer(peer, binding, false)?;
        if !peer.remote_ready() {
            return Err(LedgerError::UnfinalizedEpoch.into());
        }
        self.apply_catchup(wire)
    }

    pub fn peer_ingest_membership(
        &mut self,
        peer: &AuthenticatedPeer,
        binding: Id,
        wire: &[u8],
    ) -> Result<MembershipStatus> {
        self.authorize_peer(peer, binding, false)?;
        self.ingest_membership_wire(wire)
    }

    /// Export exactly one successive closure for a current member pair.
    /// The caller must authorize the actual transport identities and encrypt
    /// the package. None means the requested head equals our applied head,
    /// not proof that no newer membership exists on another replica.
    pub fn export_catchup(
        &mut self,
        sender: Id,
        recipient: Id,
        previous: Id,
    ) -> Result<Option<Vec<u8>>> {
        self.journal.ready()?;
        self.state.active_pair(sender, recipient)?;
        self.journal.append(&[], MAX_EPOCH_JOURNAL_RECORDS)?;
        if previous == self.state.ledger.applied_head() {
            return Ok(None);
        }
        let archive = self
            .state
            .closed
            .get(&previous)
            .ok_or(LedgerError::MissingMembershipParent)?;
        let commit = self
            .state
            .ledger
            .history()
            .commit(archive.commit)
            .ok_or(StoreError::Corrupt)?;
        Ok(Some(catchup::encode(commit, &archive.events)?))
    }

    /// Learn the signed transition first, then validate/finalize its exact
    /// inventory. A valid commit with a bad inventory deliberately freezes
    /// the ledger until retry. Each successful closure is committed atomically.
    /// Duplicate fully applied bundles do not write additional journal rows.
    pub fn apply_catchup(&mut self, wire: &[u8]) -> Result<CatchupStatus> {
        self.journal.ready()?;
        let (commit_wire, rest) = catchup::split_commit(wire)?;
        let commit = MembershipCommit::from_wire(commit_wire)?;
        let status = self.ingest_membership_wire(commit_wire)?;
        if status == MembershipStatus::ForkDetected {
            return Err(LedgerError::MembershipFork.into());
        }
        let events = catchup::decode_events(rest)?;
        if let Some(archive) = self.state.closed.get(&commit.body.previous) {
            if archive.commit != commit.id || archive.events.as_ref() != events {
                return Err(LedgerError::InvalidId.into());
            }
            return Ok(CatchupStatus::Duplicate);
        }
        // This verifies the signed seal, all event signatures, membership,
        // dependency topology and financial invariants against the sealed base.
        Ok(CatchupStatus::Applied(self.finalize(commit.id, &events)?))
    }

    /// Read the next bounded retry batch for a current member pair.
    /// No dequeue on read: retry until a signed receipt is durably recorded.
    /// The caller must authenticate the transport endpoint before sending.
    pub fn outbox(&mut self, sender: Id, recipient: Id, limit: usize) -> Result<Vec<QueuedEvent>> {
        self.journal.ready()?;
        self.state.active_pair(sender, recipient)?;
        self.journal.append(&[], MAX_EPOCH_JOURNAL_RECORDS)?;
        let delivered = self.state.delivered.get(&(sender, recipient));
        let mut batch = Vec::new();
        let mut bytes = 0usize;
        for id in &self.state.delivery_order {
            if batch.len() >= limit.min(MAX_OUTBOX_EVENTS) {
                break;
            }
            if delivered.is_some_and(|ids| ids.contains(id)) {
                continue;
            }
            let wire = self.state.observed.get(id).ok_or(StoreError::Corrupt)?;
            if bytes + wire.len() > MAX_OUTBOX_BYTES {
                break;
            }
            bytes += wire.len();
            batch.push(QueuedEvent {
                id: *id,
                wire: wire.clone(),
            });
        }
        Ok(batch)
    }
    /// Build a receipt only for an accepted, committed open-epoch event.
    /// The recipient's signing key is supplied outside storage.
    pub fn delivery_body(&mut self, sender: Id, recipient: Id, event: Id) -> Result<DeliveryBody> {
        self.journal.ready()?;
        let body = self.state.receipt_body(sender, recipient, event)?;
        self.journal.append(&[], MAX_EPOCH_JOURNAL_RECORDS)?;
        Ok(body)
    }
    /// Verify and persist an acknowledgement for the exact sender/recipient/
    /// group/head/event tuple. Returns false for a previously stored receipt.
    pub fn record_delivery_receipt(&mut self, wire: &[u8]) -> Result<bool> {
        self.journal.ready()?;
        let mut candidate = self.state.clone();
        let added = candidate.receipt(wire)?;
        let record = tagged(RECEIPT, wire);
        let records = [record.as_slice()];
        self.journal.append(
            if added { &records } else { &[] },
            MAX_EPOCH_JOURNAL_RECORDS,
        )?;
        self.state = candidate;
        Ok(added)
    }
    pub fn ingest_wire(&mut self, wire: &[u8]) -> Result<IngestReport> {
        self.journal.ready()?;
        let mut candidate = self.state.clone();
        let report = candidate.event(wire)?;
        let record = tagged(EVENT, wire);
        let records = [record.as_slice()];
        self.journal.append(
            if report.status == Status::Duplicate {
                &[]
            } else {
                &records
            },
            MAX_EPOCH_JOURNAL_RECORDS,
        )?;
        self.state = candidate;
        Ok(report)
    }
    pub fn ingest_membership_wire(&mut self, wire: &[u8]) -> Result<MembershipStatus> {
        self.journal.ready()?;
        let mut candidate = self.state.clone();
        let report = candidate.membership(wire)?;
        let record = tagged(MEMBERSHIP, wire);
        let records = [record.as_slice()];
        let limit = if report == MembershipStatus::ForkDetected {
            FORMAT.max_records
        } else {
            MAX_EPOCH_JOURNAL_RECORDS
        };
        let result = self.journal.append(
            if report == MembershipStatus::Duplicate {
                &[]
            } else {
                &records
            },
            limit,
        );
        // Never expose an unforked projection from this handle after seeing
        // an authenticated membership change, even on a failed disk write.
        if result.is_err() && report != MembershipStatus::Duplicate {
            self.journal.usable = false;
        }
        result?;
        self.state = candidate;
        Ok(report)
    }
    /// Commit the entire exact signed inventory and its closure marker in a
    /// single SQLite transaction, or leave all prior state unchanged.
    pub fn finalize(&mut self, id: Id, events: &[EpochEvent]) -> Result<FinalizeReport> {
        self.journal.ready()?;
        if events.len() > MAX_CLOSURE_EVENTS {
            return Err(StoreError::ResourceLimit);
        }
        let mut header = tagged(CLOSURE, &id);
        header.extend_from_slice(&(events.len() as u32).to_be_bytes());
        let mut records = vec![header];
        let mut bytes = 0usize;
        for event in events {
            let wire = event.to_wire()?;
            bytes += wire.len();
            if bytes > MAX_CLOSURE_BYTES {
                return Err(StoreError::ResourceLimit);
            }
            records.push(tagged(SEALED_EVENT, &wire));
        }
        let mut candidate = self.state.clone();
        let report = candidate.finalize(id, events)?;
        let refs: Vec<_> = records.iter().map(Vec::as_slice).collect();
        self.journal.append(&refs, MAX_EPOCH_JOURNAL_RECORDS)?;
        self.state = candidate;
        Ok(report)
    }
}

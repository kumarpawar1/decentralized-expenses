// SPDX-License-Identifier: MIT OR Apache-2.0
//! In-memory epoch-aware financial ledger. Storage and network integration
//! are deliberately separate gates; no production authorization claims.
use crate::{
    model::{hash, verify_signature},
    wire::{decode_event_body, envelope, parse_envelope},
    *,
};
use ed25519_dalek::{Signer, SigningKey};
use std::collections::{BTreeMap, BTreeSet};

const DOMAIN: &[u8] = b"decentralized-expenses/epoch-event/v1\0";
const MAX_BODY: usize = MAX_EVENT_BYTES + DOMAIN.len() + 32;
pub const MAX_EPOCH_EVENT_WIRE_BYTES: usize = MAX_BODY + 100;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochEvent {
    pub membership_head: Id,
    pub body: EventBody,
    pub id: Id,
    pub signature: [u8; 64],
}
impl EpochEvent {
    fn signed_bytes(head: Id, body: &EventBody) -> Result<Vec<u8>> {
        if head == [0; 32] {
            return Err(LedgerError::InvalidId);
        }
        let mut out = DOMAIN.to_vec();
        out.extend(head);
        out.extend(body.canonical_epoch_bytes()?);
        Ok(out)
    }
    pub fn sign(membership_head: Id, body: EventBody, key: &SigningKey) -> Result<Self> {
        if member_id(&key.verifying_key().to_bytes()) != body.author {
            return Err(LedgerError::Forbidden);
        }
        let bytes = Self::signed_bytes(membership_head, &body)?;
        Ok(Self {
            membership_head,
            body,
            id: hash(&bytes),
            signature: key.sign(&bytes).to_bytes(),
        })
    }
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        envelope(
            Self::signed_bytes(self.membership_head, &self.body)?,
            self.id,
            self.signature,
            MAX_BODY,
        )
    }
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        let (original, id, signature) = parse_envelope(bytes, MAX_BODY)?;
        let rest = original
            .strip_prefix(DOMAIN)
            .ok_or(LedgerError::InvalidWire)?;
        let (head, body) = rest.split_at_checked(32).ok_or(LedgerError::InvalidWire)?;
        let membership_head = head.try_into().map_err(|_| LedgerError::InvalidWire)?;
        let body = decode_event_body(body)?;
        if Self::signed_bytes(membership_head, &body)? != original {
            return Err(LedgerError::InvalidWire);
        }
        Ok(Self {
            membership_head,
            body,
            id,
            signature,
        })
    }
    /// Confirm under the recipient's current epoch, not the proposal's epoch.
    pub fn confirm_body(&self, recipient: Id, epoch: u64) -> Result<EventBody> {
        let (_, to) = self.body.settlement_parties()?;
        if to != hex_id(&recipient) {
            return Err(LedgerError::Forbidden);
        }
        Ok(EventBody {
            group: self.body.group,
            epoch,
            author: recipient,
            expense: self.body.expense,
            kind: Kind::ConfirmSettlement,
            parents: vec![self.id],
            payload: None,
        })
    }
    fn validate(
        &self,
        group: Id,
        snapshot: &MembershipSnapshot,
        historical: &BTreeMap<Id, Member>,
    ) -> Result<()> {
        if self.body.group != group {
            return Err(LedgerError::WrongGroup);
        }
        if self.membership_head != snapshot.head || self.body.epoch != snapshot.epoch {
            return Err(LedgerError::StaleMembership);
        }
        let settlement = self.body.kind.is_settlement();
        let author = snapshot
            .roster
            .get(&self.body.author)
            .or_else(|| {
                if settlement {
                    historical.get(&self.body.author)
                } else {
                    None
                }
            })
            .filter(|m| m.role != Role::Viewer)
            .ok_or(LedgerError::Forbidden)?;
        if self.body.kind == Kind::CorrectSealed && author.role != Role::Admin {
            return Err(LedgerError::Forbidden);
        }
        let bytes = Self::signed_bytes(self.membership_head, &self.body)?;
        if hash(&bytes) != self.id || self.body.parents.contains(&self.id) {
            return Err(LedgerError::InvalidId);
        }
        verify_signature(&author.key, &bytes, &self.signature)?;
        let roster = if settlement {
            historical
                .iter()
                .filter(|(id, member)| {
                    snapshot.roster.get(*id).unwrap_or(member).role != Role::Viewer
                })
                .map(|(id, _)| hex_id(id))
                .collect()
        } else {
            snapshot.roster.keys().map(hex_id).collect()
        };
        if let Some(payload) = &self.body.payload {
            payload.validate(&roster)?;
        }
        if self.body.kind == Kind::ProposeSettlement {
            let (_, to) = self.body.settlement_parties()?;
            // At least one currently authorized writer must be involved.
            // Historical participants may propose only bilateral payments,
            // never expenses or membership changes. A proposal is not debt.
            if !snapshot.roster.iter().any(|(id, m)| {
                m.role != Role::Viewer && (*id == self.body.author || hex_id(id) == to)
            }) {
                return Err(LedgerError::Forbidden);
            }
        }
        Ok(())
    }
    fn into_internal(self) -> Event {
        Event {
            body: self.body,
            id: self.id,
            signature: self.signature,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizeReport {
    pub new_head: Id,
    /// Previously observed open-epoch IDs omitted from the signed closure.
    /// Caller must retain corresponding unadmitted records for user review.
    pub omitted: Vec<Id>,
}

/// The membership chain may advance before its exact sealed inventory is
/// available. Authoritative projection and new writes are frozen until all
/// intervening seals validate. Existing history is never modified in place.
#[derive(Clone)]
pub struct EpochLedger {
    group: Id,
    history: MembershipHistory,
    applied_head: Id,
    historical_roster: BTreeMap<Id, Member>,
    sealed_expenses: BTreeMap<Id, SelectedExpense>,
    sealed: Ledger,
    working: Ledger,
    observed: BTreeSet<Id>,
}
impl EpochLedger {
    pub fn new(genesis: Genesis, pin: Id) -> Result<Self> {
        let history = MembershipHistory::new(&genesis, pin)?;
        let historical_roster = genesis.body.roster.clone();
        let mut sealed = Ledger::new(genesis, pin)?;
        sealed.set_active_settlers(&historical_roster);
        Ok(Self {
            group: pin,
            history,
            applied_head: pin,
            historical_roster,
            sealed_expenses: BTreeMap::new(),
            working: sealed.clone(),
            sealed,
            observed: BTreeSet::new(),
        })
    }
    pub fn history(&self) -> &MembershipHistory {
        &self.history
    }
    pub fn applied_head(&self) -> Id {
        self.applied_head
    }
    fn ready(&self) -> Result<&MembershipSnapshot> {
        let current = self.history.current()?;
        if self.applied_head != current.head {
            return Err(LedgerError::UnfinalizedEpoch);
        }
        Ok(current)
    }
    pub fn projection(&self) -> Result<Projection> {
        self.ready()?;
        self.working.projection()
    }
    pub fn inventory(&self) -> Result<Vec<Id>> {
        self.ready()?;
        Ok(self.working.inventory())
    }
    pub fn ingest(&mut self, event: EpochEvent) -> Result<IngestReport> {
        event.validate(self.group, self.ready()?, &self.historical_roster)?;
        self.validate_against_sealed(&event, self.ready()?)?;
        let id = event.id;
        let report = self.working.ingest_authenticated(event.into_internal())?;
        self.observed.insert(id);
        Ok(report)
    }
    pub fn ingest_wire(&mut self, bytes: &[u8]) -> Result<IngestReport> {
        self.ingest(EpochEvent::from_wire(bytes)?)
    }

    /// Last finalized projection, separate from the open epoch's revisions.
    /// Like current projection, unavailable while membership is suspended.
    pub fn sealed_projection(&self) -> Result<Projection> {
        self.ready()?;
        self.sealed.projection()
    }

    fn validate_against_sealed(
        &self,
        event: &EpochEvent,
        snapshot: &MembershipSnapshot,
    ) -> Result<()> {
        if event.body.kind.is_settlement() {
            return Ok(());
        }
        let baseline = self.sealed_expenses.get(&event.body.expense);
        if event.body.kind != Kind::CorrectSealed {
            return if baseline.is_some() {
                Err(LedgerError::SealedExpense)
            } else {
                Ok(())
            };
        }

        // Restrict correction to an unambiguous active finalized expense.
        // Old signed records are never changed; the new revision extends
        // their causal graph. A void is a signed correction without payload.
        let baseline = baseline.ok_or(LedgerError::SealedExpense)?;
        let original = baseline
            .payload
            .as_ref()
            .ok_or(LedgerError::SealedExpense)?;
        if baseline.heads.len() != 1 || baseline.conflict {
            return Err(LedgerError::SealedExpense);
        }
        // Never allow an administrator to remove or alter a departed
        // member's historical allocation through this correction path.
        let roster: BTreeSet<_> = snapshot.roster.keys().map(hex_id).collect();
        if original
            .paid
            .keys()
            .chain(original.shares.keys())
            .any(|p| !roster.contains(p))
        {
            return Err(LedgerError::Forbidden);
        }
        if event
            .body
            .payload
            .as_ref()
            .is_some_and(|p| p.currency != original.currency)
        {
            return Err(LedgerError::InvalidPayload);
        }
        // Any historical parent has to be the exact finalized head and
        // the sole parent. Other parents can only be current-epoch
        // corrections to this object (checked by normal causal admission).
        // Unknown parents are buffered, never credited until resolved.
        for parent in &event.body.parents {
            if self.sealed.contains_event(parent)
                && (event.body.parents.len() != 1 || *parent != baseline.heads[0])
            {
                return Err(LedgerError::InvalidParents);
            }
        }
        Ok(())
    }
    /// Signed membership changes become known even before the inventory is
    /// available. Authenticated forks freeze authority immediately.
    pub fn ingest_membership(&mut self, commit: MembershipCommit) -> Result<MembershipStatus> {
        self.history.ingest(commit)
    }

    /// Finalize exactly the next known commit on the unforked chain. Supply
    /// all closing-epoch events, sorted uniquely by signed ID. Order is an
    /// inventory canonicalization, not a financial ordering.
    pub fn finalize(&mut self, commit_id: Id, events: &[EpochEvent]) -> Result<FinalizeReport> {
        self.history.current()?;
        let commit = self
            .history
            .commit(commit_id)
            .ok_or(LedgerError::MissingMembershipParent)?;
        if commit.body.previous != self.applied_head {
            return Err(LedgerError::StaleMembership);
        }
        if events.len() > MAX_EVENTS {
            return Err(LedgerError::ResourceLimit);
        }
        let ids: Vec<_> = events.iter().map(|e| e.id).collect();
        self.history.verify_seal(commit_id, &ids)?;
        let old = self
            .history
            .historical(self.applied_head)
            .ok_or(LedgerError::InvalidMembership)?;
        let new = self
            .history
            .historical(commit_id)
            .ok_or(LedgerError::InvalidMembership)?;
        let mut roster = self.historical_roster.clone();
        roster.extend(new.roster.clone());
        // Existing money engine bounds total historical identity count.
        if roster.len() > MAX_MEMBERS {
            return Err(LedgerError::ResourceLimit);
        }

        let mut candidate = self.sealed.clone();
        if candidate.inventory().len() + events.len() > MAX_EVENTS {
            return Err(LedgerError::ResourceLimit);
        }
        candidate.set_projection_roster(roster.keys().map(hex_id).collect());
        // Validate every event against the closing roster before any mutation.
        // Build a bounded dependency index and replay in deterministic
        // topological order (no pending queue starvation on shuffled seals).
        let positions: BTreeMap<_, _> = events.iter().enumerate().map(|(i, e)| (e.id, i)).collect();
        let mut indegree = vec![0usize; events.len()];
        let mut children: BTreeMap<Id, Vec<usize>> = BTreeMap::new();
        let mut ready = BTreeSet::new();
        for (i, event) in events.iter().enumerate() {
            event.validate(self.group, old, &self.historical_roster)?;
            self.validate_against_sealed(event, old)?;
            if candidate.contains_event(&event.id) {
                return Err(LedgerError::InvalidId);
            }
            for parent in &event.body.parents {
                if positions.contains_key(parent) {
                    indegree[i] += 1;
                    children.entry(*parent).or_default().push(i);
                } else if !candidate.contains_event(parent) {
                    return Err(LedgerError::InvalidParents);
                }
            }
            if indegree[i] == 0 {
                ready.insert(i);
            }
        }
        let mut processed = 0;
        while let Some(i) = ready.pop_first() {
            let report = candidate.ingest_authenticated(events[i].clone().into_internal())?;
            if report.status != Status::Accepted
                || !report.rejected.is_empty()
                || report.activated.len() != 1
            {
                return Err(LedgerError::InvalidParents);
            }
            processed += 1;
            if let Some(dependents) = children.get(&events[i].id) {
                for &j in dependents {
                    indegree[j] -= 1;
                    if indegree[j] == 0 {
                        ready.insert(j);
                    }
                }
            }
        }
        if processed != events.len() {
            return Err(LedgerError::InvalidParents);
        }
        // Verify conservation and resource limits before publishing.
        let projection = candidate.projection()?;
        let included: BTreeSet<_> = ids.into_iter().collect();
        let omitted = self.observed.difference(&included).copied().collect();
        self.sealed_expenses = projection.expenses.into_iter().map(|e| (e.id, e)).collect();
        // Replay the closing inventory with its own authority, not the
        // new roster. Only after a valid seal change the confirmation gate.
        candidate.set_active_settlers(&new.roster);
        self.applied_head = commit_id;
        self.historical_roster = roster;
        self.working = candidate.clone();
        self.sealed = candidate;
        self.observed.clear();
        Ok(FinalizeReport {
            new_head: commit_id,
            omitted,
        })
    }
}

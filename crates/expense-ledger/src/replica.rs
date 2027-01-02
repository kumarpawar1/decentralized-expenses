// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::*;
use expense_money::{project_balances, CurrencyBalances, Expense};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Accepted,
    Pending,
    Duplicate,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IngestReport {
    pub status: Status,
    pub activated: Vec<Id>,
    pub rejected: Vec<Id>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedExpense {
    pub id: Id,
    pub heads: Vec<Id>,
    pub selected: Option<Id>,
    pub conflict: bool,
    pub payload: Option<Expense>,
}
/// Immutable payment claim and optional recipient confirmation. A proposal
/// without confirmation is visible but has no monetary effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedSettlement {
    pub proposal: Id,
    pub confirmation: Option<Id>,
    pub from: String,
    pub to: String,
    pub currency: String,
    pub amount: i64,
    pub note: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Projection {
    pub expenses: Vec<SelectedExpense>,
    pub settlements: Vec<SelectedSettlement>,
    pub balances: CurrencyBalances,
}
#[derive(Clone)]
pub struct Ledger {
    genesis: Genesis,
    roster: BTreeSet<String>,
    // None for the legacy fixed-roster ledger. Epoch confirmation must
    // have an active writer on at least one side at the confirmation epoch.
    active_settlers: Option<BTreeSet<Id>>,
    events: BTreeMap<Id, Event>,
    pending: BTreeMap<Id, Event>,
    rejected: BTreeSet<Id>,
}
impl Ledger {
    pub fn new(genesis: Genesis, pinned: Id) -> Result<Self> {
        genesis.validate(pinned)?;
        let roster = genesis.body.roster.keys().map(hex_id).collect();
        Ok(Self {
            genesis,
            roster,
            active_settlers: None,
            events: BTreeMap::new(),
            pending: BTreeMap::new(),
            rejected: BTreeSet::new(),
        })
    }
    pub fn inventory(&self) -> Vec<Id> {
        self.events.keys().copied().collect()
    }
    pub(crate) fn contains_event(&self, id: &Id) -> bool {
        self.events.contains_key(id)
    }
    pub(crate) fn set_projection_roster(&mut self, roster: BTreeSet<String>) {
        self.roster = roster;
    }
    pub(crate) fn set_active_settlers(&mut self, roster: &BTreeMap<Id, Member>) {
        self.active_settlers = Some(
            roster
                .iter()
                .filter(|(_, member)| member.role != Role::Viewer)
                .map(|(id, _)| *id)
                .collect(),
        );
    }
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
    pub fn missing(&self, known: &BTreeSet<Id>, limit: usize) -> Vec<Event> {
        self.events
            .iter()
            .filter(|(id, _)| !known.contains(*id))
            .take(limit.min(256))
            .map(|(_, e)| e.clone())
            .collect()
    }
    pub fn ingest(&mut self, event: Event) -> Result<IngestReport> {
        event.validate(&self.genesis, &self.roster)?;
        self.ingest_authenticated(event)
    }
    // Only the epoch-aware adapter can use this after independent validation.
    pub(crate) fn ingest_authenticated(&mut self, event: Event) -> Result<IngestReport> {
        let id = event.id;
        let mut report = IngestReport {
            status: Status::Accepted,
            activated: vec![],
            rejected: vec![],
        };
        if self.events.contains_key(&id) || self.pending.contains_key(&id) {
            report.status = Status::Duplicate;
            return Ok(report);
        }
        if self.rejected.contains(&id)
            || event.body.parents.iter().any(|p| self.rejected.contains(p))
        {
            return Err(LedgerError::RejectedParent);
        }
        if self.events.len() + self.pending.len() + self.rejected.len() >= MAX_EVENTS {
            return Err(LedgerError::ResourceLimit);
        }
        // Reject known mismatched expense parents before buffering.
        if event.body.parents.iter().any(|p| {
            self.events.get(p).is_some_and(|parent| {
                parent.body.expense != event.body.expense
                    || parent.body.kind.is_settlement() != event.body.kind.is_settlement()
            })
        }) {
            return Err(LedgerError::CrossExpense);
        }
        if event
            .body
            .parents
            .iter()
            .any(|p| !self.events.contains_key(p))
        {
            if self.pending.len() >= MAX_PENDING {
                return Err(LedgerError::ResourceLimit);
            }
            self.pending.insert(id, event);
            report.status = Status::Pending;
            return Ok(report);
        }
        self.accept(event)?;
        report.activated.push(id);
        self.drain(&mut report);
        Ok(report)
    }
    fn ancestors(&self, id: Id) -> BTreeSet<Id> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![id];
        while let Some(x) = stack.pop() {
            if seen.insert(x) {
                if let Some(e) = self.events.get(&x) {
                    stack.extend(e.body.parents.iter().copied());
                }
            }
        }
        seen
    }
    fn accept(&mut self, event: Event) -> Result<()> {
        for p in &event.body.parents {
            let parent = self.events.get(p).ok_or(LedgerError::InvalidParents)?;
            if parent.body.expense != event.body.expense
                || parent.body.kind.is_settlement() != event.body.kind.is_settlement()
            {
                return Err(LedgerError::CrossExpense);
            }
        }
        if event.body.kind == Kind::ConfirmSettlement {
            let parent = &self.events[&event.body.parents[0]];
            if parent.body.kind != Kind::ProposeSettlement {
                return Err(LedgerError::InvalidParents);
            }
            let (_, recipient) = parent.body.settlement_parties()?;
            if recipient != hex_id(&event.body.author) {
                return Err(LedgerError::Forbidden);
            }
            // Also checked when an out-of-order confirmation drains.
            // Both parties being former members cannot alter the group.
            if self.active_settlers.as_ref().is_some_and(|active| {
                !active.contains(&event.body.author) && !active.contains(&parent.body.author)
            }) {
                return Err(LedgerError::Forbidden);
            }
        }
        if event.body.kind == Kind::Resolve
            || (event.body.kind == Kind::CorrectSealed && event.body.parents.len() > 1)
        {
            for p in &event.body.parents {
                let ancestors = self.ancestors(*p);
                if event
                    .body
                    .parents
                    .iter()
                    .any(|q| q != p && ancestors.contains(q))
                {
                    return Err(LedgerError::NonConcurrentParents);
                }
            }
        }
        self.events.insert(event.id, event);
        Ok(())
    }
    fn drain(&mut self, report: &mut IngestReport) {
        loop {
            let ready: Vec<Id> = self
                .pending
                .iter()
                .filter(|(_, e)| {
                    e.body.parents.iter().any(|p| {
                        self.rejected.contains(p)
                            || self.events.get(p).is_some_and(|parent| {
                                parent.body.expense != e.body.expense
                                    || parent.body.kind.is_settlement()
                                        != e.body.kind.is_settlement()
                            })
                    }) || e.body.parents.iter().all(|p| self.events.contains_key(p))
                })
                .map(|(id, _)| *id)
                .collect();
            if ready.is_empty() {
                break;
            }
            for id in ready {
                let Some(e) = self.pending.remove(&id) else {
                    continue;
                };
                if e.body.parents.iter().any(|p| self.rejected.contains(p))
                    || self.accept(e).is_err()
                {
                    self.rejected.insert(id);
                    report.rejected.push(id);
                } else {
                    report.activated.push(id);
                }
            }
        }
    }
    pub fn projection(&self) -> Result<Projection> {
        let mut groups: BTreeMap<Id, Vec<&Event>> = BTreeMap::new();
        let mut confirmations = BTreeMap::new();
        for event in self.events.values() {
            match event.body.kind {
                Kind::ConfirmSettlement => {
                    confirmations.insert(event.body.parents[0], event.id);
                }
                Kind::ProposeSettlement => {}
                _ => groups.entry(event.body.expense).or_default().push(event),
            }
        }
        let mut expenses = Vec::new();
        let mut active = Vec::new();
        for (id, events) in groups {
            let used: BTreeSet<_> = events
                .iter()
                .flat_map(|e| e.body.parents.iter().copied())
                .collect();
            let heads: Vec<_> = events
                .iter()
                .filter(|e| !used.contains(&e.id))
                .map(|e| e.id)
                .collect();
            let selected = if heads.len() == 1 {
                Some(heads[0])
            } else if heads.is_empty() {
                None
            } else {
                let mut common = self.ancestors(heads[0]);
                for h in &heads[1..] {
                    let ancestors = self.ancestors(*h);
                    common.retain(|p| ancestors.contains(p));
                    if common.is_empty() {
                        break;
                    }
                }
                // Competing corrections must never erase the finalized
                // amount, even when concurrent merges have multiple common
                // maxima. Until explicitly resolved, use the unique
                // pre-correction-epoch head (the sealed baseline). Epoch
                // admission guarantees this ancestor exists and is unique.
                let first = &self.events[&heads[0]].body;
                if first.kind == Kind::CorrectSealed
                    && heads.iter().all(|h| {
                        let body = &self.events[h].body;
                        body.kind == Kind::CorrectSealed && body.epoch == first.epoch
                    })
                {
                    common.retain(|p| self.events[p].body.epoch < first.epoch);
                }
                // The common set is ancestor-closed. A common node is maximal
                // iff no direct child in the common set references it.
                let nonmaximal: BTreeSet<_> = common
                    .iter()
                    .flat_map(|p| self.events[p].body.parents.iter().copied())
                    .collect();
                let mut maxima = common.difference(&nonmaximal);
                let candidate = maxima.next().copied();
                if maxima.next().is_some() {
                    None
                } else {
                    candidate
                }
            };
            let payload = selected.and_then(|s| self.events[&s].body.payload.clone());
            if let Some(p) = &payload {
                active.push(p.clone());
            }
            expenses.push(SelectedExpense {
                id,
                conflict: heads.len() > 1,
                heads,
                selected,
                payload,
            });
        }
        let mut settlements = Vec::new();
        for event in self
            .events
            .values()
            .filter(|e| e.body.kind == Kind::ProposeSettlement)
        {
            let (from, to) = event.body.settlement_parties()?;
            let payload = event
                .body
                .payload
                .as_ref()
                .ok_or(LedgerError::InvalidPayload)?;
            let confirmation = confirmations.get(&event.id).copied();
            if confirmation.is_some() {
                // A payment credits its sender and debits its recipient;
                // it is not shown as a shared expense in the projection.
                active.push(payload.clone());
            }
            settlements.push(SelectedSettlement {
                proposal: event.id,
                confirmation,
                from: from.into(),
                to: to.into(),
                currency: payload.currency.clone(),
                amount: payload.amount,
                note: payload.note.clone(),
            });
        }
        Ok(Projection {
            expenses,
            settlements,
            balances: project_balances(&active, &self.roster)?,
        })
    }
}

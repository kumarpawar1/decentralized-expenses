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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Projection {
    pub expenses: Vec<SelectedExpense>,
    pub balances: CurrencyBalances,
}
#[derive(Clone)]
pub struct Ledger {
    genesis: Genesis,
    roster: BTreeSet<String>,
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
            events: BTreeMap::new(),
            pending: BTreeMap::new(),
            rejected: BTreeSet::new(),
        })
    }
    pub fn inventory(&self) -> Vec<Id> {
        self.events.keys().copied().collect()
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
            self.events
                .get(p)
                .is_some_and(|parent| parent.body.expense != event.body.expense)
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
            if parent.body.expense != event.body.expense {
                return Err(LedgerError::CrossExpense);
            }
        }
        if event.body.kind == Kind::Resolve {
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
                            || self
                                .events
                                .get(p)
                                .is_some_and(|parent| parent.body.expense != e.body.expense)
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
        for event in self.events.values() {
            groups.entry(event.body.expense).or_default().push(event);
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
        Ok(Projection {
            expenses,
            balances: project_balances(&active, &self.roster)?,
        })
    }
}

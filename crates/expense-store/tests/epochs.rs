// SPDX-License-Identifier: AGPL-3.0-or-later
use ed25519_dalek::SigningKey;
use expense_ledger::*;
use expense_money::{Allocation, Expense};
use expense_store::{EpochStore, Store, StoreError, MAX_CLOSURE_EVENTS};
use rusqlite::Connection;
use std::{fs, path::PathBuf};

const KEY: [u8; 32] = [42; 32]; // Synthetic only.
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut random = [0; 32];
        getrandom::getrandom(&mut random).unwrap();
        let p = std::env::temp_dir().join(format!("epoch-store-{}", hex_id(&random)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn db(&self) -> PathBuf {
        self.0.join("epoch.sqlite")
    }
    fn count(&self) -> i64 {
        Connection::open(self.db())
            .unwrap()
            .query_row("SELECT count(*) FROM records", [], |r| r.get(0))
            .unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Fixture {
    owner: SigningKey,
    member: Id,
    genesis: Genesis,
}
impl Fixture {
    fn new() -> Self {
        let owner = SigningKey::from_bytes(&[1; 32]);
        let a = Member::from_key(&owner.verifying_key(), Role::Admin);
        let b = Member::from_key(
            &SigningKey::from_bytes(&[2; 32]).verifying_key(),
            Role::Member,
        );
        let member = b.id();
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [4; 32],
                owner: a.id(),
                roster: [(a.id(), a), (b.id(), b)].into(),
            },
            &owner,
        )
        .unwrap();
        Self {
            owner,
            member,
            genesis,
        }
    }
    fn create(&self, t: &Temp) -> EpochStore {
        EpochStore::create(
            &t.db(),
            &KEY,
            self.genesis.id,
            &self.genesis.to_wire().unwrap(),
        )
        .unwrap()
    }
    fn open(&self, t: &Temp) -> EpochStore {
        EpochStore::open(&t.db(), &KEY, self.genesis.id).unwrap()
    }
    fn event(&self, n: u8, parent: Option<Id>) -> EpochEvent {
        EpochEvent::sign(
            self.genesis.id,
            EventBody {
                group: self.genesis.id,
                epoch: 0,
                author: self.genesis.body.owner,
                expense: [n; 32],
                kind: if parent.is_some() {
                    Kind::Edit
                } else {
                    Kind::Create
                },
                parents: parent.into_iter().collect(),
                payload: Some(Expense {
                    amount: 100,
                    currency: "EUR".into(),
                    note: "synthetic-epoch-secret".into(),
                    paid: Allocation::from([(hex_id(&self.genesis.body.owner), 100)]),
                    shares: Allocation::from([(hex_id(&self.member), 100)]),
                }),
            },
            &self.owner,
        )
        .unwrap()
    }
    fn change(
        &self,
        head: Id,
        epoch: u64,
        events: &[EpochEvent],
        action: MembershipAction,
    ) -> MembershipCommit {
        let mut ids: Vec<_> = events.iter().map(|e| e.id).collect();
        ids.sort();
        MembershipCommit::sign(
            MembershipBody {
                group: self.genesis.id,
                previous: head,
                epoch: epoch + 1,
                sealed_events: epoch_seal(self.genesis.id, head, epoch, &ids).unwrap(),
                action,
            },
            &self.owner,
        )
        .unwrap()
    }
    fn remove(&self, events: &[EpochEvent]) -> MembershipCommit {
        self.change(
            self.genesis.id,
            0,
            events,
            MembershipAction::Remove {
                member: self.member,
            },
        )
    }
    fn viewer(&self, events: &[EpochEvent]) -> MembershipCommit {
        self.change(
            self.genesis.id,
            0,
            events,
            MembershipAction::SetRole {
                member: self.member,
                role: Role::Viewer,
            },
        )
    }
}
fn ingest(s: &mut EpochStore, e: &EpochEvent) -> IngestReport {
    s.ingest_wire(&e.to_wire().unwrap()).unwrap()
}
fn membership(s: &mut EpochStore, c: &MembershipCommit) -> MembershipStatus {
    s.ingest_membership_wire(&c.to_wire().unwrap()).unwrap()
}
fn frozen(s: &EpochStore) {
    assert_eq!(
        s.ledger().unwrap().projection(),
        Err(LedgerError::UnfinalizedEpoch)
    );
}

#[test]
fn restart_preserves_pending_closure_and_quarantines_omitted_bytes() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let included = f.event(1, None);
    let excluded = f.event(2, None);
    let pending = f.event(3, Some([9; 32]));
    ingest(&mut s, &excluded);
    assert_eq!(ingest(&mut s, &pending).status, Status::Pending);
    let c = f.remove(std::slice::from_ref(&included));
    membership(&mut s, &c);
    frozen(&s);
    drop(s);
    let mut s = f.open(&t);
    frozen(&s);
    assert_eq!(membership(&mut s, &c), MembershipStatus::Duplicate);
    assert!(s.finalize(c.id, &[]).is_err());
    assert_eq!(t.count(), 3);
    frozen(&s);
    let report = s.finalize(c.id, std::slice::from_ref(&included)).unwrap();
    assert_eq!(report.omitted.len(), 2);
    assert_eq!(
        s.quarantine().unwrap()[&excluded.id],
        excluded.to_wire().unwrap()
    );
    assert_eq!(
        s.quarantine().unwrap()[&pending.id],
        pending.to_wire().unwrap()
    );
    let projection = s.ledger().unwrap().projection().unwrap();
    assert_eq!(projection.balances["EUR"][&hex_id(&f.member)], -100);
    drop(s);
    let mut s = f.open(&t);
    assert_eq!(s.ledger().unwrap().projection().unwrap(), projection);
    assert_eq!(s.ledger().unwrap().applied_head(), c.id);
    assert_eq!(s.quarantine().unwrap().len(), 2);
    assert!(matches!(
        s.ingest_wire(&excluded.to_wire().unwrap()),
        Err(StoreError::Ledger(LedgerError::StaleMembership))
    ));
    assert_eq!(t.count(), 5);
    assert!(!fs::read(t.db())
        .unwrap()
        .windows(b"synthetic-epoch-secret".len())
        .any(|x| x == b"synthetic-epoch-secret"));
}

#[test]
fn fork_freezes_after_restart_even_after_finalization() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let a = f.remove(&[]);
    let b = f.viewer(&[]);
    membership(&mut s, &a);
    s.finalize(a.id, &[]).unwrap();
    assert_eq!(membership(&mut s, &b), MembershipStatus::ForkDetected);
    drop(s);
    let s = f.open(&t);
    assert_eq!(
        s.ledger().unwrap().projection(),
        Err(LedgerError::MembershipFork)
    );
    assert_eq!(s.ledger().unwrap().history().forks().len(), 1);
    assert_eq!(t.count(), 3);
}

#[test]
fn failed_multirecord_closure_rolls_back_every_row_and_memory() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let mut events = vec![f.event(1, None), f.event(2, None)];
    events.sort_by_key(|e| e.id);
    let c = f.remove(&events);
    membership(&mut s, &c);
    let db = Connection::open(t.db()).unwrap();
    db.execute_batch("CREATE TRIGGER fail_second BEFORE INSERT ON records WHEN NEW.seq=4 BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;").unwrap();
    assert!(matches!(
        s.finalize(c.id, &events),
        Err(StoreError::Sqlite(_))
    ));
    assert_eq!(t.count(), 1);
    frozen(&s);
    frozen(&f.open(&t));
    db.execute_batch("DROP TRIGGER fail_second").unwrap();
    s.finalize(c.id, &events).unwrap();
    assert_eq!(t.count(), 4);
    assert_eq!(
        f.open(&t).ledger().unwrap().projection().unwrap(),
        s.ledger().unwrap().projection().unwrap()
    );
}

#[test]
fn failed_membership_write_invalidates_handle_and_requires_retry() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let c = f.remove(&[]);
    let db = Connection::open(t.db()).unwrap();
    db.execute_batch("CREATE TRIGGER fail_head BEFORE UPDATE ON metadata BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;").unwrap();
    assert!(matches!(
        s.ingest_membership_wire(&c.to_wire().unwrap()),
        Err(StoreError::Sqlite(_))
    ));
    assert!(matches!(s.ledger(), Err(StoreError::ReopenRequired)));
    assert_eq!(t.count(), 0);
    db.execute_batch("DROP TRIGGER fail_head").unwrap();
    let mut s = f.open(&t);
    membership(&mut s, &c);
    frozen(&s);
}

#[test]
fn multiple_known_epochs_finalize_sequentially_after_restart() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let a = f.viewer(&[]);
    let b = f.change(a.id, 1, &[], MembershipAction::Remove { member: f.member });
    membership(&mut s, &a);
    membership(&mut s, &b);
    drop(s);
    let mut s = f.open(&t);
    assert!(s.finalize(b.id, &[]).is_err());
    s.finalize(a.id, &[]).unwrap();
    frozen(&s);
    drop(s);
    let mut s = f.open(&t);
    frozen(&s);
    s.finalize(b.id, &[]).unwrap();
    assert!(f.open(&t).ledger().unwrap().projection().is_ok());
}

#[test]
fn reject_tamper_wrong_key_group_and_cross_format_open() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let c = f.remove(&[]);
    membership(&mut s, &c);
    s.finalize(c.id, &[]).unwrap();
    drop(s);
    assert!(Store::open(&t.db(), &KEY, f.genesis.id).is_err());
    assert!(EpochStore::open(&t.db(), &[0; 32], f.genesis.id).is_err());
    assert!(EpochStore::open(&t.db(), &KEY, [0; 32]).is_err());
    let db = Connection::open(t.db()).unwrap();
    db.execute_batch("PRAGMA user_version=1;").unwrap();
    assert!(matches!(
        Store::open(&t.db(), &KEY, f.genesis.id),
        Err(StoreError::Authentication)
    ));
    db.execute_batch("PRAGMA user_version=2; DELETE FROM records WHERE seq=2;")
        .unwrap();
    assert!(matches!(
        EpochStore::open(&t.db(), &KEY, f.genesis.id),
        Err(StoreError::Corrupt)
    ));
}

#[test]
fn stale_writer_cannot_finalize_and_oversized_closure_rejected() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut a = f.create(&t);
    let c = f.remove(&[]);
    membership(&mut a, &c);
    let mut b = f.open(&t);
    let events = vec![f.event(1, None); MAX_CLOSURE_EVENTS + 1];
    assert!(matches!(
        a.finalize(c.id, &events),
        Err(StoreError::ResourceLimit)
    ));
    a.finalize(c.id, &[]).unwrap();
    assert!(matches!(
        b.finalize(c.id, &[]),
        Err(StoreError::StaleWriter)
    ));
    assert!(matches!(b.ledger(), Err(StoreError::ReopenRequired)));
}

#[test]
fn signed_correction_survives_restart_and_omitted_revision_is_quarantined() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let original = f.event(1, None);
    let first = f.viewer(std::slice::from_ref(&original));
    membership(&mut s, &first);
    s.finalize(first.id, std::slice::from_ref(&original))
        .unwrap();
    let make = |amount: i64| {
        let mut body = original.body.clone();
        body.epoch = 1;
        body.kind = Kind::CorrectSealed;
        body.parents = vec![original.id];
        let payload = body.payload.as_mut().unwrap();
        payload.amount = amount;
        payload.paid.values_mut().for_each(|n| *n = amount);
        payload.shares.values_mut().for_each(|n| *n = amount);
        EpochEvent::sign(first.id, body, &f.owner).unwrap()
    };
    let correct = make(150);
    let omitted = make(200);
    ingest(&mut s, &correct);
    drop(s);
    let mut s = f.open(&t);
    assert_eq!(
        s.ledger().unwrap().sealed_projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -100
    );
    assert_eq!(
        s.ledger().unwrap().projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -150
    );
    ingest(&mut s, &omitted);
    assert!(s.ledger().unwrap().projection().unwrap().expenses[0].conflict);
    assert_eq!(
        s.ledger().unwrap().projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -100
    );
    let second = f.change(
        first.id,
        1,
        std::slice::from_ref(&correct),
        MembershipAction::Remove { member: f.member },
    );
    membership(&mut s, &second);
    s.finalize(second.id, std::slice::from_ref(&correct))
        .unwrap();
    drop(s);
    let s = f.open(&t);
    assert_eq!(
        s.ledger().unwrap().projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -150
    );
    assert_eq!(
        s.ledger().unwrap().sealed_projection().unwrap().expenses[0].selected,
        Some(correct.id)
    );
    assert_eq!(
        s.quarantine().unwrap()[&omitted.id],
        omitted.to_wire().unwrap()
    );
    assert_eq!(s.ledger().unwrap().inventory().unwrap().len(), 2);
}

#[test]
fn former_member_settlement_replays_pending_receipt_after_restart() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let e = f.event(1, None);
    let remove = f.remove(std::slice::from_ref(&e));
    membership(&mut s, &remove);
    s.finalize(remove.id, std::slice::from_ref(&e)).unwrap();
    drop(s);
    let mut s = f.open(&t);
    let former = SigningKey::from_bytes(&[2; 32]);
    let mut body = EventBody::propose_settlement(
        f.genesis.id,
        [7; 32],
        f.member,
        f.genesis.body.owner,
        "EUR".into(),
        60,
        "synthetic".into(),
    )
    .unwrap();
    body.epoch = 1;
    let p = EpochEvent::sign(remove.id, body, &former).unwrap();
    let r = EpochEvent::sign(
        remove.id,
        p.confirm_body(f.genesis.body.owner, 1).unwrap(),
        &f.owner,
    )
    .unwrap();
    assert_eq!(ingest(&mut s, &r).status, Status::Pending);
    drop(s);
    let mut s = f.open(&t);
    assert_eq!(
        s.ledger().unwrap().projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -100
    );
    assert_eq!(ingest(&mut s, &p).activated.len(), 2);
    drop(s);
    let mut s = f.open(&t);
    assert_eq!(
        s.ledger().unwrap().projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -40
    );
    assert_eq!(ingest(&mut s, &r).status, Status::Duplicate);
    assert_eq!(ingest(&mut s, &p).status, Status::Duplicate);
    assert_eq!(
        s.ledger().unwrap().projection().unwrap().settlements.len(),
        1
    );
}

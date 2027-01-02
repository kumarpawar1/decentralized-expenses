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

#[test]
fn outbox_retries_in_causal_order_and_receipts_survive_both_restarts() {
    let a_dir = Temp::new();
    let b_dir = Temp::new();
    let f = Fixture::new();
    let sender = f.genesis.body.owner;
    let receiver = SigningKey::from_bytes(&[2; 32]);
    let mut a = f.create(&a_dir);
    let mut b = f.create(&b_dir);
    let parent = f.event(10, None);
    let child = f.event(10, Some(parent.id));
    assert_eq!(ingest(&mut a, &child).status, Status::Pending);
    assert!(a.outbox(sender, f.member, 10).unwrap().is_empty());
    assert!(a.delivery_body(sender, f.member, child.id).is_err());
    ingest(&mut a, &parent);
    drop(a);
    let mut a = f.open(&a_dir);
    let batch = a.outbox(sender, f.member, 10).unwrap();
    assert_eq!(
        batch.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![parent.id, child.id]
    );
    assert_eq!(batch, a.outbox(sender, f.member, 10).unwrap());
    assert_eq!(a.outbox(sender, f.member, 1).unwrap().len(), 1);
    assert_eq!(a.outbox(sender, f.member, 0).unwrap().len(), 0);

    // Loss of delivery/receipt: receiving the child first is not an ACK.
    assert_eq!(
        b.ingest_wire(&batch[1].wire).unwrap().status,
        Status::Pending
    );
    assert!(b.delivery_body(sender, f.member, child.id).is_err());
    drop(b);
    let mut b = f.open(&b_dir);
    b.ingest_wire(&batch[0].wire).unwrap();
    let receipt = DeliveryReceipt::sign(
        b.delivery_body(sender, f.member, parent.id).unwrap(),
        &receiver,
    )
    .unwrap();
    let wire = receipt.to_wire().unwrap();
    assert!(a.record_delivery_receipt(&wire).unwrap());
    assert!(!a.record_delivery_receipt(&wire).unwrap());
    drop(a);
    let mut a = f.open(&a_dir);
    assert_eq!(a.outbox(sender, f.member, 10).unwrap()[0].id, child.id);
    // Opposite direction is independent.
    assert_eq!(a.outbox(f.member, sender, 10).unwrap().len(), 2);
    drop(b);
    let mut b = f.open(&b_dir);
    let receipt = DeliveryReceipt::sign(
        b.delivery_body(sender, f.member, child.id).unwrap(),
        &receiver,
    )
    .unwrap();
    assert!(a
        .record_delivery_receipt(&receipt.to_wire().unwrap())
        .unwrap());
    assert!(a.outbox(sender, f.member, 10).unwrap().is_empty());
    assert_eq!(
        a.ledger().unwrap().projection().unwrap(),
        b.ledger().unwrap().projection().unwrap()
    );
    assert_eq!(a_dir.count(), 4);
}

#[test]
fn receipt_rejects_bad_signatures_scope_and_unaccepted_events() {
    let t = Temp::new();
    let f = Fixture::new();
    let sender = f.genesis.body.owner;
    let receiver = SigningKey::from_bytes(&[2; 32]);
    let mut s = f.create(&t);
    let event = f.event(1, None);
    ingest(&mut s, &event);
    let b = s.delivery_body(sender, f.member, event.id).unwrap();
    let r = DeliveryReceipt::sign(b.clone(), &receiver).unwrap();
    let wire = r.to_wire().unwrap();
    assert_eq!(DeliveryReceipt::from_wire(&wire).unwrap(), r);
    for n in 0..wire.len() {
        assert!(DeliveryReceipt::from_wire(&wire[..n]).is_err());
    }
    let mut extra = wire.clone();
    extra.push(0);
    assert!(DeliveryReceipt::from_wire(&extra).is_err());
    assert!(DeliveryReceipt::sign(b.clone(), &f.owner).is_err());
    let mut bad = wire.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(matches!(
        s.record_delivery_receipt(&bad),
        Err(StoreError::Ledger(LedgerError::InvalidSignature))
    ));
    let mut bad = b.clone();
    bad.group = [9; 32];
    assert!(matches!(
        s.record_delivery_receipt(
            &DeliveryReceipt::sign(bad, &receiver)
                .unwrap()
                .to_wire()
                .unwrap()
        ),
        Err(StoreError::Ledger(LedgerError::WrongGroup))
    ));
    let mut bad = b.clone();
    bad.membership_head = [9; 32];
    assert!(matches!(
        s.record_delivery_receipt(
            &DeliveryReceipt::sign(bad, &receiver)
                .unwrap()
                .to_wire()
                .unwrap()
        ),
        Err(StoreError::Ledger(LedgerError::StaleMembership))
    ));
    let mut bad = b.clone();
    bad.sender = [9; 32];
    assert!(s
        .record_delivery_receipt(
            &DeliveryReceipt::sign(bad, &receiver)
                .unwrap()
                .to_wire()
                .unwrap()
        )
        .is_err());
    let mut bad = b;
    bad.event = [9; 32];
    assert!(s
        .record_delivery_receipt(
            &DeliveryReceipt::sign(bad, &receiver)
                .unwrap()
                .to_wire()
                .unwrap()
        )
        .is_err());
    assert_eq!(t.count(), 1);
    assert_eq!(s.outbox(sender, f.member, 99).unwrap().len(), 1);
}

#[test]
fn outbox_freezes_at_membership_change_and_does_not_send_quarantine() {
    let t = Temp::new();
    let f = Fixture::new();
    let sender = f.genesis.body.owner;
    let receiver = SigningKey::from_bytes(&[2; 32]);
    let mut s = f.create(&t);
    let included = f.event(1, None);
    let omitted = f.event(2, None);
    ingest(&mut s, &included);
    ingest(&mut s, &omitted);
    let r = DeliveryReceipt::sign(
        s.delivery_body(sender, f.member, included.id).unwrap(),
        &receiver,
    )
    .unwrap();
    s.record_delivery_receipt(&r.to_wire().unwrap()).unwrap();
    let change = f.viewer(std::slice::from_ref(&included));
    membership(&mut s, &change);
    assert!(matches!(
        s.outbox(sender, f.member, 10),
        Err(StoreError::Ledger(LedgerError::UnfinalizedEpoch))
    ));
    drop(s);
    let mut s = f.open(&t);
    assert!(s.outbox(sender, f.member, 10).is_err());
    s.finalize(change.id, std::slice::from_ref(&included))
        .unwrap();
    assert!(s.outbox(sender, f.member, 10).unwrap().is_empty());
    assert!(s.quarantine().unwrap().contains_key(&omitted.id));
    assert!(matches!(
        s.record_delivery_receipt(&r.to_wire().unwrap()),
        Err(StoreError::Ledger(LedgerError::StaleMembership))
    ));
    let mut body = f.event(3, None).body;
    body.epoch = 1;
    let fresh = EpochEvent::sign(change.id, body, &f.owner).unwrap();
    ingest(&mut s, &fresh);
    assert_eq!(s.outbox(sender, f.member, 10).unwrap()[0].id, fresh.id);
    // Current viewers can receive and acknowledge, even though they cannot edit.
    let r2 = DeliveryReceipt::sign(
        s.delivery_body(sender, f.member, fresh.id).unwrap(),
        &receiver,
    )
    .unwrap();
    s.record_delivery_receipt(&r2.to_wire().unwrap()).unwrap();
    let remove = f.change(
        change.id,
        1,
        std::slice::from_ref(&fresh),
        MembershipAction::Remove { member: f.member },
    );
    membership(&mut s, &remove);
    s.finalize(remove.id, &[fresh]).unwrap();
    drop(s);
    let mut s = f.open(&t);
    assert!(s.outbox(sender, f.member, 10).is_err());
    assert!(s.record_delivery_receipt(&r2.to_wire().unwrap()).is_err());
}

#[test]
fn outbox_receipt_disk_failure_and_stale_handle_do_not_lose_delivery() {
    let t = Temp::new();
    let f = Fixture::new();
    let sender = f.genesis.body.owner;
    let receiver = SigningKey::from_bytes(&[2; 32]);
    let mut s = f.create(&t);
    let e = f.event(1, None);
    ingest(&mut s, &e);
    let r =
        DeliveryReceipt::sign(s.delivery_body(sender, f.member, e.id).unwrap(), &receiver).unwrap();
    let db = Connection::open(t.db()).unwrap();
    db.execute_batch("CREATE TRIGGER fail_ack BEFORE UPDATE ON metadata BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;").unwrap();
    assert!(s.record_delivery_receipt(&r.to_wire().unwrap()).is_err());
    assert_eq!(t.count(), 1);
    assert_eq!(s.outbox(sender, f.member, 10).unwrap().len(), 1);
    db.execute_batch("DROP TRIGGER fail_ack").unwrap();
    let mut stale = f.open(&t);
    assert!(s.record_delivery_receipt(&r.to_wire().unwrap()).unwrap());
    assert!(matches!(
        stale.outbox(sender, f.member, 10),
        Err(StoreError::StaleWriter)
    ));
    assert!(matches!(stale.ledger(), Err(StoreError::ReopenRequired)));
    assert!(f.open(&t).outbox(sender, f.member, 10).unwrap().is_empty());
}

#[test]
fn rejected_pending_events_are_not_forwarded_or_acknowledged() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let root = f.event(1, None);
    let invalid = f.event(2, Some(root.id));
    assert_eq!(ingest(&mut s, &invalid).status, Status::Pending);
    assert_eq!(ingest(&mut s, &root).rejected, vec![invalid.id]);
    assert_eq!(
        s.outbox(f.genesis.body.owner, f.member, 10).unwrap()[0].id,
        root.id
    );
    assert!(s
        .delivery_body(f.genesis.body.owner, f.member, invalid.id)
        .is_err());
    drop(s);
    let mut s = f.open(&t);
    assert_eq!(
        s.outbox(f.genesis.body.owner, f.member, 10).unwrap().len(),
        1
    );
}

#[test]
fn outbox_count_cap_is_enforced_even_for_unbounded_request() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    for n in 1..=expense_store::MAX_OUTBOX_EVENTS + 1 {
        let mut body = f.event(1, None).body;
        body.expense[..8].copy_from_slice(&(n as u64).to_be_bytes());
        let e = EpochEvent::sign(f.genesis.id, body, &f.owner).unwrap();
        ingest(&mut s, &e);
    }
    let batch = s
        .outbox(f.genesis.body.owner, f.member, usize::MAX)
        .unwrap();
    assert_eq!(batch.len(), expense_store::MAX_OUTBOX_EVENTS);
    assert!(batch.iter().map(|e| e.wire.len()).sum::<usize>() <= expense_store::MAX_OUTBOX_BYTES);
}

#[test]
fn historical_catchup_recovers_multiple_epochs_and_resumes_after_restart() {
    use expense_store::{CatchupStatus, ClosureBundle};
    let a_dir = Temp::new();
    let b_dir = Temp::new();
    let f = Fixture::new();
    let owner = f.genesis.body.owner;
    let mut a = f.create(&a_dir);
    let mut b = f.create(&b_dir);
    let original = f.event(1, None);
    let excluded = f.event(2, None);
    ingest(&mut a, &original);
    ingest(&mut b, &excluded);
    let c1 = f.viewer(std::slice::from_ref(&original));
    membership(&mut a, &c1);
    a.finalize(c1.id, std::slice::from_ref(&original)).unwrap();
    let mut body = original.body.clone();
    body.epoch = 1;
    body.kind = Kind::CorrectSealed;
    body.parents = vec![original.id];
    let payload = body.payload.as_mut().unwrap();
    payload.amount = 140;
    payload.paid.values_mut().for_each(|n| *n = 140);
    payload.shares.values_mut().for_each(|n| *n = 140);
    let corrected = EpochEvent::sign(c1.id, body, &f.owner).unwrap();
    let c2 = f.change(
        c1.id,
        1,
        std::slice::from_ref(&corrected),
        MembershipAction::SetRole {
            member: f.member,
            role: Role::Member,
        },
    );
    membership(&mut a, &c2);
    a.finalize(c2.id, std::slice::from_ref(&corrected)).unwrap();
    let c3 = f.change(
        c2.id,
        2,
        &[],
        MembershipAction::SetRole {
            member: f.member,
            role: Role::Viewer,
        },
    );
    membership(&mut a, &c3);
    a.finalize(c3.id, &[]).unwrap();
    // Source reconstructs every union of committed inventory from disk.
    drop(a);
    let mut a = f.open(&a_dir);
    let first = a
        .export_catchup(owner, f.member, f.genesis.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        ClosureBundle::from_wire(&first).unwrap().events,
        vec![original]
    );
    let second = a.export_catchup(owner, f.member, c1.id).unwrap().unwrap();
    let third = a.export_catchup(owner, f.member, c2.id).unwrap().unwrap();
    assert!(matches!(
        b.apply_catchup(&second),
        Err(StoreError::Ledger(LedgerError::MissingMembershipParent))
    ));
    let CatchupStatus::Applied(report) = b.apply_catchup(&first).unwrap() else {
        panic!("expected application")
    };
    assert_eq!(report.omitted, vec![excluded.id]);
    assert!(b.quarantine().unwrap().contains_key(&excluded.id));
    drop(b);
    let mut b = f.open(&b_dir);
    let count = b_dir.count();
    assert_eq!(b.apply_catchup(&first).unwrap(), CatchupStatus::Duplicate);
    assert_eq!(b_dir.count(), count);
    assert!(matches!(
        b.apply_catchup(&second).unwrap(),
        CatchupStatus::Applied(_)
    ));
    assert!(matches!(
        b.apply_catchup(&third).unwrap(),
        CatchupStatus::Applied(_)
    ));
    assert!(a.export_catchup(owner, f.member, c3.id).unwrap().is_none());
    assert_eq!(
        b.ledger().unwrap().projection().unwrap(),
        a.ledger().unwrap().projection().unwrap()
    );
    assert_eq!(
        b.ledger().unwrap().projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -140
    );
    assert!(b.outbox(owner, f.member, 9).unwrap().is_empty());
    assert_eq!(
        b.export_catchup(owner, f.member, c1.id).unwrap().unwrap(),
        second
    );
}

#[test]
fn valid_commit_with_bad_inventory_freezes_until_retry_and_never_partially_applies() {
    use expense_store::{CatchupStatus, ClosureBundle};
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let e = f.event(1, None);
    let c = f.viewer(std::slice::from_ref(&e));
    let good = ClosureBundle {
        commit: c.clone(),
        events: vec![e.clone()],
    }
    .to_wire()
    .unwrap();
    let wrong = ClosureBundle {
        commit: c,
        events: vec![],
    }
    .to_wire()
    .unwrap();
    assert!(s.apply_catchup(&wrong).is_err());
    frozen(&s);
    assert_eq!(t.count(), 1);
    drop(s);
    let mut s = f.open(&t);
    frozen(&s);
    let mut tampered = good.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(s.apply_catchup(&tampered).is_err());
    assert_eq!(t.count(), 1);
    assert!(matches!(
        s.apply_catchup(&good).unwrap(),
        CatchupStatus::Applied(_)
    ));
    assert_eq!(t.count(), 3);
    assert_eq!(
        s.ledger().unwrap().projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -100
    );
    assert!(s.apply_catchup(&tampered).is_err());
    assert_eq!(t.count(), 3);
    assert_eq!(s.apply_catchup(&good).unwrap(), CatchupStatus::Duplicate);
}

#[test]
fn historical_bundle_sibling_fork_freezes_even_if_inventory_missing() {
    use expense_store::ClosureBundle;
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let a = f.viewer(&[]);
    let b = f.remove(&[]);
    let a = ClosureBundle {
        commit: a,
        events: vec![],
    }
    .to_wire()
    .unwrap();
    let mut b = ClosureBundle {
        commit: b,
        events: vec![],
    }
    .to_wire()
    .unwrap();
    s.apply_catchup(&a).unwrap();
    b.truncate(b.len() - 4); // valid signed commit, missing count
    assert!(matches!(
        s.apply_catchup(&b),
        Err(StoreError::Ledger(LedgerError::MembershipFork))
    ));
    drop(s);
    let mut s = f.open(&t);
    assert_eq!(
        s.ledger().unwrap().projection(),
        Err(LedgerError::MembershipFork)
    );
    assert!(s
        .export_catchup(f.genesis.body.owner, f.member, f.genesis.id)
        .is_err());
    assert_eq!(t.count(), 3);
}

#[test]
fn current_member_export_policy_and_new_member_bootstrap() {
    use expense_store::ClosureBundle;
    let t = Temp::new();
    let r = Temp::new();
    let f = Fixture::new();
    let owner = f.genesis.body.owner;
    let new = SigningKey::from_bytes(&[3; 32]);
    let new_member = Member::from_key(&new.verifying_key(), Role::Member);
    let new_id = new_member.id();
    let mut s = f.create(&t);
    let e = f.event(1, None);
    let remove = f.remove(std::slice::from_ref(&e));
    membership(&mut s, &remove);
    s.finalize(remove.id, &[e]).unwrap();
    assert!(s.export_catchup(owner, f.member, f.genesis.id).is_err());
    assert!(s.export_catchup(owner, new_id, f.genesis.id).is_err());
    let history = s.ledger().unwrap().history();
    let invite = history.invite(new_member, &f.owner).unwrap();
    let action = history.accept_invitation(&invite, &new).unwrap();
    let add = f.change(remove.id, 1, &[], action);
    membership(&mut s, &add);
    assert!(s.export_catchup(owner, new_id, f.genesis.id).is_err());
    s.finalize(add.id, &[]).unwrap();
    let first = s
        .export_catchup(owner, new_id, f.genesis.id)
        .unwrap()
        .unwrap();
    let second = s.export_catchup(owner, new_id, remove.id).unwrap().unwrap();
    assert_eq!(ClosureBundle::from_wire(&second).unwrap().events.len(), 0);
    let mut recipient = f.create(&r);
    recipient.apply_catchup(&first).unwrap();
    recipient.apply_catchup(&second).unwrap();
    assert_eq!(
        recipient.ledger().unwrap().projection().unwrap(),
        s.ledger().unwrap().projection().unwrap()
    );
    assert!(recipient
        .ledger()
        .unwrap()
        .history()
        .current()
        .unwrap()
        .roster
        .contains_key(&new_id));
    assert!(s.export_catchup(owner, f.member, f.genesis.id).is_err());
    assert!(s.export_catchup(owner, new_id, [9; 32]).is_err());
}

#[test]
fn catchup_wire_bounds_canonical_order_and_wrong_group_rejection() {
    use expense_store::{ClosureBundle, MAX_CATCHUP_WIRE_BYTES};
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let mut events = vec![f.event(1, None), f.event(2, None)];
    events.sort_by_key(|e| e.id);
    let c = f.viewer(&events);
    let package = ClosureBundle {
        commit: c.clone(),
        events: events.clone(),
    };
    let wire = package.to_wire().unwrap();
    assert_eq!(ClosureBundle::from_wire(&wire).unwrap(), package);
    for n in 0..wire.len() {
        assert!(ClosureBundle::from_wire(&wire[..n]).is_err());
    }
    let mut extra = wire.clone();
    extra.push(0);
    assert!(ClosureBundle::from_wire(&extra).is_err());
    let mut reversed = events.clone();
    reversed.reverse();
    assert!(ClosureBundle {
        commit: c.clone(),
        events: reversed
    }
    .to_wire()
    .is_err());
    assert!(ClosureBundle {
        commit: c,
        events: vec![events[0].clone(), events[0].clone()]
    }
    .to_wire()
    .is_err());
    assert!(matches!(
        ClosureBundle::from_wire(&vec![0; MAX_CATCHUP_WIRE_BYTES + 1]),
        Err(StoreError::ResourceLimit)
    ));
    let mut other_body = f.genesis.body.clone();
    other_body.nonce = [8; 32];
    let other = Genesis::sign(other_body, &f.owner).unwrap();
    let mut b = package.commit.body;
    b.group = other.id;
    b.previous = other.id;
    let wrong = MembershipCommit::sign(b, &f.owner).unwrap();
    let wrong = ClosureBundle {
        commit: wrong,
        events: vec![],
    }
    .to_wire()
    .unwrap();
    assert!(matches!(
        s.apply_catchup(&wrong),
        Err(StoreError::Ledger(LedgerError::WrongGroup))
    ));
    assert_eq!(t.count(), 0);
    assert!(s.ledger().unwrap().projection().is_ok());
}

#[test]
fn failed_catchup_finalization_is_restart_retryable() {
    use expense_store::{CatchupStatus, ClosureBundle};
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let e = f.event(1, None);
    let c = f.viewer(std::slice::from_ref(&e));
    let wire = ClosureBundle {
        commit: c,
        events: vec![e],
    }
    .to_wire()
    .unwrap();
    let db = Connection::open(t.db()).unwrap();
    db.execute_batch("CREATE TRIGGER fail_inventory BEFORE INSERT ON records WHEN NEW.seq=3 BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;").unwrap();
    assert!(s.apply_catchup(&wire).is_err());
    assert_eq!(t.count(), 1);
    frozen(&s);
    drop(s);
    db.execute_batch("DROP TRIGGER fail_inventory").unwrap();
    let mut s = f.open(&t);
    frozen(&s);
    assert!(matches!(
        s.apply_catchup(&wire).unwrap(),
        CatchupStatus::Applied(_)
    ));
    assert_eq!(t.count(), 3);
    assert_eq!(
        f.open(&t).ledger().unwrap().projection().unwrap(),
        s.ledger().unwrap().projection().unwrap()
    );
}

const SESSION_BINDING: Id = [55; 32]; // Synthetic exporter only.
fn authenticate_pair(
    a: &mut EpochStore,
    b: &mut EpochStore,
    f: &Fixture,
) -> (AuthenticatedPeer, AuthenticatedPeer) {
    let owner = f.genesis.body.owner;
    let member = SigningKey::from_bytes(&[2; 32]);
    let ah = a
        .begin_peer(owner, f.member, PeerRole::Initiator, SESSION_BINDING)
        .unwrap();
    let bh = b
        .begin_peer(f.member, owner, PeerRole::Responder, SESSION_BINDING)
        .unwrap();
    let aw = ah.hello_wire().unwrap();
    let bw = bh.hello_wire().unwrap();
    let ap = ah.prove(&bw, &f.owner).unwrap();
    let bp = bh.prove(&aw, &member).unwrap();
    let aw = ap.proof_wire().to_vec();
    let bw = bp.proof_wire().to_vec();
    (
        a.finish_peer(ap, &bw, SESSION_BINDING).unwrap(),
        b.finish_peer(bp, &aw, SESSION_BINDING).unwrap(),
    )
}

#[test]
fn authenticated_peer_queue_and_receipts_are_bound_to_connection_and_direction() {
    let a_dir = Temp::new();
    let b_dir = Temp::new();
    let f = Fixture::new();
    let mut a = f.create(&a_dir);
    let mut b = f.create(&b_dir);
    let (pa, pb) = authenticate_pair(&mut a, &mut b, &f);
    let e = f.event(1, None);
    ingest(&mut a, &e);
    assert!(a.peer_outbox(&pa, [56; 32], 10).is_err());
    let batch = a.peer_outbox(&pa, SESSION_BINDING, 10).unwrap();
    assert_eq!(batch.len(), 1);
    b.peer_ingest_event(&pb, SESSION_BINDING, &batch[0].wire)
        .unwrap();
    let key = SigningKey::from_bytes(&[2; 32]);
    let receipt = DeliveryReceipt::sign(
        b.peer_delivery_body(&pb, SESSION_BINDING, e.id).unwrap(),
        &key,
    )
    .unwrap();
    let backwards = DeliveryReceipt::sign(
        a.delivery_body(f.member, f.genesis.body.owner, e.id)
            .unwrap(),
        &f.owner,
    )
    .unwrap();
    assert!(a
        .peer_record_receipt(&pa, SESSION_BINDING, &backwards.to_wire().unwrap())
        .is_err());
    assert!(a
        .peer_record_receipt(&pa, SESSION_BINDING, &receipt.to_wire().unwrap())
        .unwrap());
    assert!(a.peer_outbox(&pa, SESSION_BINDING, 10).unwrap().is_empty());
    assert_eq!(
        a.ledger().unwrap().projection().unwrap(),
        b.ledger().unwrap().projection().unwrap()
    );
}

#[test]
fn authenticated_misaligned_peers_can_catch_up_but_must_reauthenticate_before_live_sync() {
    let a_dir = Temp::new();
    let b_dir = Temp::new();
    let f = Fixture::new();
    let mut a = f.create(&a_dir);
    let mut b = f.create(&b_dir);
    let e = f.event(1, None);
    let c = f.viewer(std::slice::from_ref(&e));
    membership(&mut a, &c);
    a.finalize(c.id, &[e]).unwrap();
    let (pa, pb) = authenticate_pair(&mut a, &mut b, &f);
    assert!(!pa.aligned());
    assert!(!pb.aligned());
    assert_eq!(pb.remote_applied_head(), c.id);
    assert!(a.peer_outbox(&pa, SESSION_BINDING, 10).is_err());
    let bundle = a
        .peer_export_catchup(&pa, SESSION_BINDING, f.genesis.id)
        .unwrap()
        .unwrap();
    assert!(matches!(
        b.peer_apply_catchup(&pb, SESSION_BINDING, &bundle).unwrap(),
        expense_store::CatchupStatus::Applied(_)
    ));
    assert!(b.peer_apply_catchup(&pb, SESSION_BINDING, &bundle).is_err());
    assert!(b.peer_outbox(&pb, SESSION_BINDING, 10).is_err());
    let (pa, pb) = authenticate_pair(&mut a, &mut b, &f);
    assert!(pa.aligned());
    assert!(pb.aligned());
    let mut body = f.event(2, None).body;
    body.epoch = 1;
    let fresh = EpochEvent::sign(c.id, body, &f.owner).unwrap();
    ingest(&mut a, &fresh);
    let batch = a.peer_outbox(&pa, SESSION_BINDING, 10).unwrap();
    b.peer_ingest_event(&pb, SESSION_BINDING, &batch[0].wire)
        .unwrap();
    assert_eq!(
        a.ledger().unwrap().projection().unwrap(),
        b.ledger().unwrap().projection().unwrap()
    );
}

#[test]
fn authenticated_session_stops_on_membership_removal_and_stale_writer() {
    let a_dir = Temp::new();
    let b_dir = Temp::new();
    let f = Fixture::new();
    let mut a = f.create(&a_dir);
    let mut b = f.create(&b_dir);
    let (pa, pb) = authenticate_pair(&mut a, &mut b, &f);
    let mut stale = f.open(&a_dir);
    let remove = f.remove(&[]);
    a.peer_ingest_membership(&pa, SESSION_BINDING, &remove.to_wire().unwrap())
        .unwrap();
    assert!(a.peer_outbox(&pa, SESSION_BINDING, 10).is_err());
    assert!(matches!(
        stale.peer_outbox(&pa, SESSION_BINDING, 10),
        Err(StoreError::StaleWriter)
    ));
    b.peer_ingest_membership(&pb, SESSION_BINDING, &remove.to_wire().unwrap())
        .unwrap();
    b.finalize(remove.id, &[]).unwrap();
    assert!(b
        .begin_peer(
            f.member,
            f.genesis.body.owner,
            PeerRole::Responder,
            SESSION_BINDING
        )
        .is_err());
    a.finalize(remove.id, &[]).unwrap();
    assert!(a
        .peer_export_catchup(&pa, SESSION_BINDING, f.genesis.id)
        .is_err());
}

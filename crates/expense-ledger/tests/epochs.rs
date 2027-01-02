// SPDX-License-Identifier: MIT OR Apache-2.0
use ed25519_dalek::SigningKey;
use expense_ledger::*;
use expense_money::{Allocation, Expense};

fn id(key: &SigningKey) -> Id {
    member_id(&key.verifying_key().to_bytes())
}
struct Fixture {
    owner: SigningKey,
    member: SigningKey,
    new: SigningKey,
    genesis: Genesis,
}
impl Fixture {
    fn new() -> Self {
        let owner = SigningKey::from_bytes(&[1; 32]);
        let member = SigningKey::from_bytes(&[2; 32]);
        let new = SigningKey::from_bytes(&[3; 32]);
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [4; 32],
                owner: id(&owner),
                roster: [
                    (
                        id(&owner),
                        Member::from_key(&owner.verifying_key(), Role::Admin),
                    ),
                    (
                        id(&member),
                        Member::from_key(&member.verifying_key(), Role::Member),
                    ),
                ]
                .into(),
            },
            &owner,
        )
        .unwrap();
        Self {
            owner,
            member,
            new,
            genesis,
        }
    }
    fn ledger(&self) -> EpochLedger {
        EpochLedger::new(self.genesis.clone(), self.genesis.id).unwrap()
    }
    fn expense(
        &self,
        head: Id,
        epoch: u64,
        nonce: u8,
        n: i64,
        author: &SigningKey,
        participant: Id,
    ) -> EpochEvent {
        EpochEvent::sign(
            head,
            EventBody {
                group: self.genesis.id,
                epoch,
                author: id(author),
                expense: [nonce; 32],
                kind: Kind::Create,
                parents: vec![],
                payload: Some(Expense {
                    amount: n,
                    currency: "EUR".into(),
                    note: "synthetic expense".into(),
                    paid: Allocation::from([(hex_id(&id(&self.owner)), n)]),
                    shares: Allocation::from([(hex_id(&participant), n)]),
                }),
            },
            author,
        )
        .unwrap()
    }
    fn commit(
        &self,
        l: &EpochLedger,
        action: MembershipAction,
        events: &[EpochEvent],
    ) -> MembershipCommit {
        let c = l.history().current().unwrap();
        let mut ids: Vec<_> = events.iter().map(|e| e.id).collect();
        ids.sort();
        MembershipCommit::sign(
            MembershipBody {
                group: self.genesis.id,
                previous: c.head,
                epoch: c.epoch + 1,
                sealed_events: epoch_seal(self.genesis.id, c.head, c.epoch, &ids).unwrap(),
                action,
            },
            &self.owner,
        )
        .unwrap()
    }
    fn remove(&self, l: &EpochLedger, events: &[EpochEvent]) -> MembershipCommit {
        self.commit(
            l,
            MembershipAction::Remove {
                member: id(&self.member),
            },
            events,
        )
    }
    fn add(&self, l: &EpochLedger, events: &[EpochEvent]) -> MembershipCommit {
        let invite = l
            .history()
            .invite(
                Member::from_key(&self.new.verifying_key(), Role::Member),
                &self.owner,
            )
            .unwrap();
        let action = l.history().accept_invitation(&invite, &self.new).unwrap();
        self.commit(l, action, events)
    }
}
fn sorted(mut events: Vec<EpochEvent>) -> Vec<EpochEvent> {
    events.sort_by_key(|e| e.id);
    events
}

#[test]
fn removal_preserves_sealed_debt_and_rejects_late_or_new_events() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let old = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let late = f.expense(f.genesis.id, 0, 2, 200, &f.member, id(&f.member));
    l.ingest(old.clone()).unwrap();
    l.ingest(late.clone()).unwrap();
    let remove = f.remove(&l, std::slice::from_ref(&old));
    assert_eq!(
        l.ingest_membership(remove.clone()).unwrap(),
        MembershipStatus::Accepted
    );
    assert_eq!(l.projection(), Err(LedgerError::UnfinalizedEpoch));
    assert_eq!(l.ingest(late.clone()), Err(LedgerError::UnfinalizedEpoch));
    let report = l.finalize(remove.id, std::slice::from_ref(&old)).unwrap();
    assert_eq!(report.omitted, vec![late.id]);
    assert_eq!(
        l.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -1000
    );
    assert_eq!(l.ingest(late), Err(LedgerError::StaleMembership));
    let fresh = f.expense(remove.id, 1, 3, 200, &f.member, id(&f.member));
    assert_eq!(l.ingest(fresh), Err(LedgerError::Forbidden));
    let using_removed = f.expense(remove.id, 1, 3, 200, &f.owner, id(&f.member));
    assert!(matches!(
        l.ingest(using_removed),
        Err(LedgerError::Money(_))
    ));
}

#[test]
fn new_member_writes_only_after_validated_seal_and_old_debt_survives() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let e = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let join = f.add(&l, std::slice::from_ref(&e));
    let new = f.expense(join.id, 1, 2, 300, &f.new, id(&f.new));
    assert_eq!(l.ingest(new.clone()), Err(LedgerError::StaleMembership));
    l.ingest_membership(join.clone()).unwrap();
    assert_eq!(l.ingest(new.clone()), Err(LedgerError::UnfinalizedEpoch));
    assert_eq!(l.finalize(join.id, &[]), Err(LedgerError::InvalidId));
    assert_eq!(l.projection(), Err(LedgerError::UnfinalizedEpoch));
    l.finalize(join.id, &[e]).unwrap();
    l.ingest_wire(&new.to_wire().unwrap()).unwrap();
    let view = l.projection().unwrap();
    assert_eq!(view.balances["EUR"][&hex_id(&id(&f.member))], -1000);
    assert_eq!(view.balances["EUR"][&hex_id(&id(&f.new))], -300);
    assert_eq!(view.balances["EUR"].values().sum::<i128>(), 0);
}

#[test]
fn missing_dependency_in_signed_seal_never_publishes_partial_balance() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let root = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let mut body = root.body.clone();
    body.kind = Kind::Edit;
    body.parents = vec![root.id];
    let edit = EpochEvent::sign(f.genesis.id, body, &f.member).unwrap();
    let remove = f.remove(&l, std::slice::from_ref(&edit));
    l.ingest_membership(remove.clone()).unwrap();
    assert_eq!(
        l.finalize(remove.id, &[edit]),
        Err(LedgerError::InvalidParents)
    );
    assert_eq!(l.applied_head(), f.genesis.id);
    assert_eq!(l.projection(), Err(LedgerError::UnfinalizedEpoch));
}

#[test]
fn sorted_inventory_replays_causal_graph_even_when_received_out_of_order() {
    let f = Fixture::new();
    let mut a = f.ledger();
    let mut b = f.ledger();
    let root = f.expense(f.genesis.id, 0, 1, 100, &f.member, id(&f.member));
    let mut body = root.body.clone();
    body.kind = Kind::Edit;
    body.parents = vec![root.id];
    body.payload.as_mut().unwrap().amount = 150;
    body.payload
        .as_mut()
        .unwrap()
        .paid
        .values_mut()
        .for_each(|n| *n = 150);
    body.payload
        .as_mut()
        .unwrap()
        .shares
        .values_mut()
        .for_each(|n| *n = 150);
    let edit = EpochEvent::sign(f.genesis.id, body, &f.member).unwrap();
    assert_eq!(a.ingest(edit.clone()).unwrap().status, Status::Pending);
    a.ingest(root.clone()).unwrap();
    let events = sorted(vec![root, edit]);
    let remove = f.remove(&a, &events);
    for l in [&mut a, &mut b] {
        l.ingest_membership(remove.clone()).unwrap();
        l.finalize(remove.id, &events).unwrap();
    }
    assert_eq!(a.projection().unwrap(), b.projection().unwrap());
    assert_eq!(
        b.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -150
    );
}

#[test]
fn seal_with_unauthorized_or_tampered_event_fails_closed() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let unauthorized = f.expense(f.genesis.id, 0, 1, 200, &f.new, id(&f.member));
    let remove = f.remove(&l, std::slice::from_ref(&unauthorized));
    l.ingest_membership(remove.clone()).unwrap();
    assert_eq!(
        l.finalize(remove.id, &[unauthorized]),
        Err(LedgerError::Forbidden)
    );
    assert_eq!(l.projection(), Err(LedgerError::UnfinalizedEpoch));
    let mut l = f.ledger();
    let mut e = f.expense(f.genesis.id, 0, 1, 200, &f.member, id(&f.member));
    let remove = f.remove(&l, std::slice::from_ref(&e));
    l.ingest_membership(remove.clone()).unwrap();
    e.signature[0] ^= 1;
    assert_eq!(
        l.finalize(remove.id, &[e]),
        Err(LedgerError::InvalidSignature)
    );
    assert_eq!(l.applied_head(), f.genesis.id);
}

#[test]
fn historical_expense_cannot_be_revised_or_recreated_in_new_epoch() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let e = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let join = f.add(&l, std::slice::from_ref(&e));
    l.ingest_membership(join.clone()).unwrap();
    l.finalize(join.id, std::slice::from_ref(&e)).unwrap();
    let mut body = e.body.clone();
    body.kind = Kind::Delete;
    body.parents = vec![e.id];
    body.payload = None;
    body.epoch = 1;
    body.author = id(&f.owner);
    let delete = EpochEvent::sign(join.id, body, &f.owner).unwrap();
    assert_eq!(l.ingest(delete), Err(LedgerError::SealedExpense));
    let conflicting = f.expense(join.id, 1, 1, 200, &f.owner, id(&f.new));
    assert_eq!(l.ingest(conflicting), Err(LedgerError::SealedExpense));
}

#[test]
fn fork_freezes_even_before_inventory_and_after_finalization() {
    let f = Fixture::new();
    let mut a = f.ledger();
    let mut b = f.ledger();
    let join = f.add(&a, &[]);
    let remove = f.remove(&a, &[]);
    a.ingest_membership(join.clone()).unwrap();
    a.finalize(join.id, &[]).unwrap();
    b.ingest_membership(remove.clone()).unwrap();
    assert_eq!(
        a.ingest_membership(remove.clone()).unwrap(),
        MembershipStatus::ForkDetected
    );
    assert_eq!(
        b.ingest_membership(join.clone()).unwrap(),
        MembershipStatus::ForkDetected
    );
    for l in [&mut a, &mut b] {
        assert_eq!(l.projection(), Err(LedgerError::MembershipFork));
        assert_eq!(l.finalize(remove.id, &[]), Err(LedgerError::MembershipFork));
        assert_eq!(
            l.ingest(f.expense(join.id, 1, 1, 1, &f.new, id(&f.new))),
            Err(LedgerError::MembershipFork)
        );
    }
}

#[test]
fn multiple_received_membership_commits_finalize_sequentially() {
    let f = Fixture::new();
    let mut a = f.ledger();
    let mut b = f.ledger();
    let join = f.add(&a, &[]);
    a.ingest_membership(join.clone()).unwrap();
    a.finalize(join.id, &[]).unwrap();
    let e = f.expense(join.id, 1, 1, 100, &f.new, id(&f.new));
    let remove = f.remove(&a, std::slice::from_ref(&e));
    a.ingest_membership(remove.clone()).unwrap();
    a.finalize(remove.id, std::slice::from_ref(&e)).unwrap();
    b.ingest_membership(join.clone()).unwrap();
    b.ingest_membership(remove.clone()).unwrap();
    assert_eq!(
        b.finalize(remove.id, std::slice::from_ref(&e)),
        Err(LedgerError::StaleMembership)
    );
    b.finalize(join.id, &[]).unwrap();
    assert_eq!(b.projection(), Err(LedgerError::UnfinalizedEpoch));
    b.finalize(remove.id, &[e]).unwrap();
    assert_eq!(b.projection().unwrap(), a.projection().unwrap());
}

#[test]
fn epoch_signature_binds_head_and_legacy_wire_is_isolated() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let e = f.expense(f.genesis.id, 0, 1, 100, &f.member, id(&f.member));
    let wire = e.to_wire().unwrap();
    assert_eq!(EpochEvent::from_wire(&wire).unwrap(), e);
    assert!(Event::from_wire(&wire).is_err());
    let legacy = Event::sign(e.body.clone(), &f.member).unwrap();
    assert!(EpochEvent::from_wire(&legacy.to_wire().unwrap()).is_err());
    let mut forged = e.clone();
    forged.membership_head = [8; 32];
    assert_eq!(l.ingest(forged), Err(LedgerError::StaleMembership));
    let mut modified = e.clone();
    modified.signature[0] ^= 1;
    assert_eq!(l.ingest(modified), Err(LedgerError::InvalidSignature));
    for n in 0..wire.len() {
        assert!(EpochEvent::from_wire(&wire[..n]).is_err());
    }
    let mut extra = wire;
    extra.push(0);
    assert!(EpochEvent::from_wire(&extra).is_err());
}

#[test]
fn active_recipient_can_confirm_pre_removal_payment_once() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let e = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let proposal = EpochEvent::sign(
        f.genesis.id,
        EventBody::propose_settlement(
            f.genesis.id,
            [7; 32],
            id(&f.member),
            id(&f.owner),
            "EUR".into(),
            400,
            "synthetic payment".into(),
        )
        .unwrap(),
        &f.member,
    )
    .unwrap();
    let events = sorted(vec![e, proposal.clone()]);
    let remove = f.remove(&l, &events);
    l.ingest_membership(remove.clone()).unwrap();
    l.finalize(remove.id, &events).unwrap();
    let c = EpochEvent::sign(
        remove.id,
        proposal.confirm_body(id(&f.owner), 1).unwrap(),
        &f.owner,
    )
    .unwrap();
    l.ingest(c.clone()).unwrap();
    assert_eq!(l.ingest(c.clone()).unwrap().status, Status::Duplicate);
    let join = f.add(&l, std::slice::from_ref(&c));
    l.ingest_membership(join.clone()).unwrap();
    l.finalize(join.id, &[c]).unwrap();
    let c2 = EpochEvent::sign(
        join.id,
        proposal.confirm_body(id(&f.owner), 2).unwrap(),
        &f.owner,
    )
    .unwrap();
    l.ingest(c2).unwrap();
    let balance = l.projection().unwrap();
    assert_eq!(balance.balances["EUR"][&hex_id(&id(&f.member))], -600);
    assert_eq!(balance.settlements.len(), 1);
}

fn correction(
    f: &Fixture,
    head: Id,
    epoch: u64,
    original: &EpochEvent,
    mut parents: Vec<Id>,
    amount: Option<i64>,
    author: &SigningKey,
) -> EpochEvent {
    parents.sort();
    let mut body = original.body.clone();
    body.epoch = epoch;
    body.author = id(author);
    body.kind = Kind::CorrectSealed;
    body.parents = parents;
    body.payload = amount.map(|amount| {
        let mut payload = original.body.payload.clone().unwrap();
        payload.amount = amount;
        payload.paid = Allocation::from([(hex_id(&id(&f.owner)), amount)]);
        payload.shares = Allocation::from([(hex_id(&id(&f.member)), amount)]);
        payload
    });
    EpochEvent::sign(head, body, author).unwrap()
}

#[test]
fn explicit_correction_replaces_balance_and_legacy_wire_stays_isolated() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let e = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let join = f.add(&l, std::slice::from_ref(&e));
    l.ingest_membership(join.clone()).unwrap();
    l.finalize(join.id, std::slice::from_ref(&e)).unwrap();
    let c = correction(&f, join.id, 1, &e, vec![e.id], Some(1200), &f.owner);
    let sealed = l.sealed_projection().unwrap();
    assert_eq!(
        l.ingest_wire(&c.to_wire().unwrap()).unwrap().status,
        Status::Accepted
    );
    assert_eq!(l.ingest(c.clone()).unwrap().status, Status::Duplicate);
    assert_eq!(l.sealed_projection().unwrap(), sealed);
    assert_eq!(
        l.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -1200
    );
    assert_eq!(l.projection().unwrap().expenses[0].selected, Some(c.id));
    assert_eq!(l.inventory().unwrap().len(), 2);
    let mut legacy = c.body.clone();
    legacy.epoch = 0;
    assert!(Event::sign(legacy, &f.owner).is_err());
    let mut changed = c.clone();
    changed.signature[0] ^= 1;
    assert_eq!(l.ingest(changed), Err(LedgerError::InvalidSignature));
    let remove_new = f.commit(
        &l,
        MembershipAction::Remove { member: id(&f.new) },
        std::slice::from_ref(&c),
    );
    l.ingest_membership(remove_new.clone()).unwrap();
    l.finalize(remove_new.id, std::slice::from_ref(&c)).unwrap();
    assert_eq!(
        l.sealed_projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -1200
    );
    let stale_base = correction(&f, remove_new.id, 2, &e, vec![e.id], Some(2100), &f.owner);
    assert_eq!(l.ingest(stale_base), Err(LedgerError::InvalidParents));
    let void = correction(&f, remove_new.id, 2, &e, vec![c.id], None, &f.owner);
    l.ingest(void).unwrap();
    assert_eq!(l.projection().unwrap().expenses[0].payload, None);
    assert_eq!(
        l.projection()
            .unwrap()
            .balances
            .values()
            .flat_map(|b| b.values())
            .sum::<i128>(),
        0
    );
    assert!(l
        .projection()
        .unwrap()
        .balances
        .values()
        .flat_map(|b| b.values())
        .all(|n| *n == 0));
}

#[test]
fn competing_corrections_and_concurrent_resolutions_keep_sealed_amount() {
    let f = Fixture::new();
    let mut a = f.ledger();
    let mut b = f.ledger();
    let e = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let join = f.add(&a, std::slice::from_ref(&e));
    for l in [&mut a, &mut b] {
        l.ingest_membership(join.clone()).unwrap();
        l.finalize(join.id, std::slice::from_ref(&e)).unwrap();
    }
    let left = correction(&f, join.id, 1, &e, vec![e.id], Some(1100), &f.owner);
    let right = correction(&f, join.id, 1, &e, vec![e.id], None, &f.owner);
    let resolve_a = correction(
        &f,
        join.id,
        1,
        &e,
        vec![left.id, right.id],
        Some(1300),
        &f.owner,
    );
    let resolve_b = correction(
        &f,
        join.id,
        1,
        &e,
        vec![left.id, right.id],
        Some(1400),
        &f.owner,
    );
    for event in [&left, &right, &resolve_a, &resolve_b] {
        a.ingest(event.clone()).unwrap();
    }
    assert_eq!(b.ingest(resolve_b.clone()).unwrap().status, Status::Pending);
    for event in [&resolve_a, &right, &left] {
        b.ingest(event.clone()).unwrap();
    }
    assert_eq!(a.projection().unwrap(), b.projection().unwrap());
    assert!(a.projection().unwrap().expenses[0].conflict);
    assert_eq!(a.projection().unwrap().expenses[0].selected, Some(e.id));
    assert_eq!(
        a.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -1000
    );
    let done = correction(
        &f,
        join.id,
        1,
        &e,
        vec![resolve_a.id, resolve_b.id],
        Some(1500),
        &f.owner,
    );
    for l in [&mut a, &mut b] {
        l.ingest(done.clone()).unwrap();
        assert!(!l.projection().unwrap().expenses[0].conflict);
        assert_eq!(
            l.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
            -1500
        );
    }
    let all = sorted(vec![left, right, resolve_a, resolve_b, done]);
    let seal = f.commit(&a, MembershipAction::Remove { member: id(&f.new) }, &all);
    a.ingest_membership(seal.clone()).unwrap();
    a.finalize(seal.id, &all).unwrap();
    assert_eq!(
        a.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -1500
    );
}

#[test]
fn correction_rejects_non_admin_departed_participants_currency_and_open_expense() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let e = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    l.ingest(e.clone()).unwrap();
    let invalid = correction(&f, f.genesis.id, 0, &e, vec![e.id], None, &f.owner);
    assert_eq!(l.ingest(invalid), Err(LedgerError::SealedExpense));
    let join = f.add(&l, std::slice::from_ref(&e));
    l.ingest_membership(join.clone()).unwrap();
    l.finalize(join.id, std::slice::from_ref(&e)).unwrap();
    let non_admin = correction(&f, join.id, 1, &e, vec![e.id], Some(999), &f.member);
    assert_eq!(l.ingest(non_admin), Err(LedgerError::Forbidden));
    let c = correction(&f, join.id, 1, &e, vec![e.id], Some(999), &f.owner);
    let mut body = c.body.clone();
    body.payload.as_mut().unwrap().currency = "USD".into();
    assert_eq!(
        l.ingest(EpochEvent::sign(join.id, body, &f.owner).unwrap()),
        Err(LedgerError::InvalidPayload)
    );
    let remove = f.remove(&l, &[]);
    l.ingest_membership(remove.clone()).unwrap();
    l.finalize(remove.id, &[]).unwrap();
    let void = correction(&f, remove.id, 2, &e, vec![e.id], None, &f.owner);
    assert_eq!(l.ingest(void), Err(LedgerError::Forbidden));
    assert_eq!(
        l.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -1000
    );
}

#[test]
fn rejected_correction_parents_cannot_be_sealed() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let e = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let other = f.expense(f.genesis.id, 0, 2, 200, &f.member, id(&f.member));
    let all = sorted(vec![e.clone(), other.clone()]);
    let join = f.add(&l, &all);
    l.ingest_membership(join.clone()).unwrap();
    l.finalize(join.id, &all).unwrap();
    let bad = correction(&f, join.id, 1, &e, vec![other.id], Some(999), &f.owner);
    assert_eq!(l.ingest(bad.clone()), Err(LedgerError::InvalidParents));
    let remove = f.commit(
        &l,
        MembershipAction::Remove { member: id(&f.new) },
        std::slice::from_ref(&bad),
    );
    l.ingest_membership(remove.clone()).unwrap();
    assert_eq!(
        l.finalize(remove.id, &[bad]),
        Err(LedgerError::InvalidParents)
    );
    assert_eq!(l.applied_head(), join.id);
    assert_eq!(l.projection(), Err(LedgerError::UnfinalizedEpoch));
}

fn payment(
    f: &Fixture,
    l: &EpochLedger,
    from: &SigningKey,
    to: &SigningKey,
    nonce: u8,
    amount: i64,
) -> EpochEvent {
    let c = l.history().current().unwrap();
    let mut body = EventBody::propose_settlement(
        f.genesis.id,
        [nonce; 32],
        id(from),
        id(to),
        "EUR".into(),
        amount,
        "synthetic payment".into(),
    )
    .unwrap();
    body.epoch = c.epoch;
    EpochEvent::sign(c.head, body, from).unwrap()
}
fn receipt(l: &EpochLedger, proposal: &EpochEvent, to: &SigningKey) -> EpochEvent {
    let c = l.history().current().unwrap();
    EpochEvent::sign(c.head, proposal.confirm_body(id(to), c.epoch).unwrap(), to).unwrap()
}

#[test]
fn departed_payer_can_settle_and_cannot_write_expenses() {
    let f = Fixture::new();
    let mut a = f.ledger();
    let mut b = f.ledger();
    let expense = f.expense(f.genesis.id, 0, 1, 1000, &f.member, id(&f.member));
    let remove = f.remove(&a, std::slice::from_ref(&expense));
    for l in [&mut a, &mut b] {
        l.ingest_membership(remove.clone()).unwrap();
        l.finalize(remove.id, std::slice::from_ref(&expense))
            .unwrap();
    }
    let p = payment(&f, &a, &f.member, &f.owner, 2, 400);
    let r = receipt(&a, &p, &f.owner);
    a.ingest_wire(&p.to_wire().unwrap()).unwrap();
    assert_eq!(
        a.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -1000
    );
    a.ingest(r.clone()).unwrap();
    assert_eq!(b.ingest(r.clone()).unwrap().status, Status::Pending);
    assert_eq!(b.ingest(p.clone()).unwrap().activated.len(), 2);
    assert_eq!(a.projection().unwrap(), b.projection().unwrap());
    assert_eq!(
        a.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -600
    );
    assert_eq!(a.ingest(p.clone()).unwrap().status, Status::Duplicate);
    assert_eq!(a.ingest(r.clone()).unwrap().status, Status::Duplicate);
    assert_eq!(
        a.ingest(f.expense(remove.id, 1, 3, 10, &f.member, id(&f.owner))),
        Err(LedgerError::Forbidden)
    );
    let events = sorted(vec![p.clone(), r]);
    let join = f.add(&a, &events);
    a.ingest_membership(join.clone()).unwrap();
    a.finalize(join.id, &events).unwrap();
    a.ingest(receipt(&a, &p, &f.owner)).unwrap();
    assert_eq!(
        a.projection().unwrap().balances["EUR"][&hex_id(&id(&f.member))],
        -600
    );
    assert_eq!(a.projection().unwrap().settlements.len(), 1);
}

#[test]
fn departed_recipient_requires_same_signed_claim_and_active_payer() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let remove = f.remove(&l, &[]);
    l.ingest_membership(remove.clone()).unwrap();
    l.finalize(remove.id, &[]).unwrap();
    let p = payment(&f, &l, &f.owner, &f.member, 4, 150);
    let r = receipt(&l, &p, &f.member);
    let mut wrong = r.body.clone();
    wrong.author = id(&f.owner);
    let wrong = EpochEvent::sign(remove.id, wrong, &f.owner).unwrap();
    assert_eq!(l.ingest(r.clone()).unwrap().status, Status::Pending);
    l.ingest(p.clone()).unwrap();
    assert_eq!(l.ingest(wrong), Err(LedgerError::Forbidden));
    let view = l.projection().unwrap();
    assert_eq!(view.balances["EUR"][&hex_id(&id(&f.member))], -150);
    assert_eq!(view.balances["EUR"].values().sum::<i128>(), 0);
    let mut bad = r;
    bad.signature[0] ^= 1;
    assert_eq!(l.ingest(bad), Err(LedgerError::InvalidSignature));
    assert!(!l
        .history()
        .current()
        .unwrap()
        .roster
        .contains_key(&id(&f.member)));
}

#[test]
fn two_departed_parties_cannot_propose_or_confirm_even_with_old_valid_claim() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let add = f.add(&l, &[]);
    l.ingest_membership(add.clone()).unwrap();
    l.finalize(add.id, &[]).unwrap();
    let p = payment(&f, &l, &f.member, &f.new, 5, 100);
    let remove = f.remove(&l, std::slice::from_ref(&p));
    l.ingest_membership(remove.clone()).unwrap();
    l.finalize(remove.id, std::slice::from_ref(&p)).unwrap();
    let remove_new = f.commit(&l, MembershipAction::Remove { member: id(&f.new) }, &[]);
    l.ingest_membership(remove_new.clone()).unwrap();
    l.finalize(remove_new.id, &[]).unwrap();
    let r = receipt(&l, &p, &f.new);
    assert_eq!(l.ingest(r), Err(LedgerError::Forbidden));
    let p2 = payment(&f, &l, &f.member, &f.new, 6, 100);
    assert_eq!(l.ingest(p2), Err(LedgerError::Forbidden));
    assert!(l.projection().unwrap().settlements[0]
        .confirmation
        .is_none());
}

#[test]
fn viewer_demotion_survives_departure_and_unknown_identity_is_forbidden() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let demote = f.commit(
        &l,
        MembershipAction::SetRole {
            member: id(&f.member),
            role: Role::Viewer,
        },
        &[],
    );
    l.ingest_membership(demote.clone()).unwrap();
    l.finalize(demote.id, &[]).unwrap();
    let remove = f.remove(&l, &[]);
    l.ingest_membership(remove.clone()).unwrap();
    l.finalize(remove.id, &[]).unwrap();
    assert_eq!(
        l.ingest(payment(&f, &l, &f.member, &f.owner, 7, 100)),
        Err(LedgerError::Forbidden)
    );
    assert_eq!(
        l.ingest(payment(&f, &l, &f.new, &f.owner, 8, 100)),
        Err(LedgerError::Forbidden)
    );
    assert!(l
        .ingest(payment(&f, &l, &f.owner, &f.member, 9, 100))
        .is_err());
    assert!(l
        .ingest(payment(&f, &l, &f.owner, &f.new, 10, 100))
        .is_err());
    assert!(l.projection().unwrap().settlements.is_empty());
}

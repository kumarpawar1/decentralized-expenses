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

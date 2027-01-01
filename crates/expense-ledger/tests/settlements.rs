// SPDX-License-Identifier: MIT OR Apache-2.0
use ed25519_dalek::SigningKey;
use expense_ledger::*;
use expense_money::{Allocation, Expense};

struct Fixture {
    keys: Vec<SigningKey>,
    ids: Vec<Id>,
    genesis: Genesis,
}
impl Fixture {
    fn new() -> Self {
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let roster = keys
            .iter()
            .zip([Role::Admin, Role::Member, Role::Member, Role::Viewer])
            .map(|(key, role)| {
                let m = Member::from_key(&key.verifying_key(), role);
                (m.id(), m)
            })
            .collect();
        let ids: Vec<_> = keys
            .iter()
            .map(|k| member_id(&k.verifying_key().to_bytes()))
            .collect();
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [4; 32],
                owner: ids[0],
                roster,
            },
            &keys[0],
        )
        .unwrap();
        Self { keys, ids, genesis }
    }
    fn ledger(&self) -> Ledger {
        Ledger::new(self.genesis.clone(), self.genesis.id).unwrap()
    }
    fn expense(&self, n: i64, currency: &str) -> Event {
        Event::sign(
            EventBody {
                group: self.genesis.id,
                epoch: 0,
                author: self.ids[0],
                expense: [7; 32],
                kind: Kind::Create,
                parents: vec![],
                payload: Some(Expense {
                    currency: currency.into(),
                    amount: n,
                    note: "shared expense".into(),
                    paid: Allocation::from([(hex_id(&self.ids[0]), n)]),
                    shares: Allocation::from([(hex_id(&self.ids[1]), n)]),
                }),
            },
            &self.keys[0],
        )
        .unwrap()
    }
    fn proposal(&self, nonce: u8, amount: i64, currency: &str) -> Event {
        Event::sign(
            EventBody::propose_settlement(
                self.genesis.id,
                [nonce; 32],
                self.ids[1],
                self.ids[0],
                currency.into(),
                amount,
                "synthetic payment".into(),
            )
            .unwrap(),
            &self.keys[1],
        )
        .unwrap()
    }
    fn confirm(&self, proposal: &Event) -> Event {
        Event::sign(
            EventBody::confirm_settlement(proposal, self.ids[0]).unwrap(),
            &self.keys[0],
        )
        .unwrap()
    }
}
fn ingest(l: &mut Ledger, e: &Event) -> IngestReport {
    l.ingest_wire(&e.to_wire().unwrap()).unwrap()
}
#[test]
fn settlement_requires_both_signatures_and_does_not_count_as_expense() {
    let f = Fixture::new();
    let mut l = f.ledger();
    ingest(&mut l, &f.expense(1000, "EUR"));
    let p = f.proposal(7, 400, "EUR"); // same nonce as an expense ID: separate namespaces
    let c = f.confirm(&p);
    ingest(&mut l, &p);
    let view = l.projection().unwrap();
    assert_eq!(view.expenses.len(), 1);
    assert_eq!(view.settlements.len(), 1);
    assert_eq!(view.settlements[0].confirmation, None);
    assert_eq!(view.balances["EUR"][&hex_id(&f.ids[1])], -1000);
    ingest(&mut l, &c);
    assert_eq!(ingest(&mut l, &c).status, Status::Duplicate);
    assert_eq!(ingest(&mut l, &p).status, Status::Duplicate);
    let view = l.projection().unwrap();
    assert_eq!(view.expenses.len(), 1);
    assert_eq!(view.settlements[0].confirmation, Some(c.id));
    assert_eq!(view.balances["EUR"][&hex_id(&f.ids[0])], 600);
    assert_eq!(view.balances["EUR"][&hex_id(&f.ids[1])], -600);
    assert_eq!(view.balances["EUR"].values().sum::<i128>(), 0);
}
#[test]
fn confirmation_before_proposal_and_shuffled_delivery_converge() {
    let f = Fixture::new();
    let expense = f.expense(1000, "EUR");
    let p = f.proposal(9, 1000, "EUR");
    let c = f.confirm(&p);
    let mut l = f.ledger();
    assert_eq!(ingest(&mut l, &c).status, Status::Pending);
    assert!(l.projection().unwrap().balances.is_empty());
    assert_eq!(ingest(&mut l, &p).activated, vec![p.id, c.id]);
    ingest(&mut l, &expense);
    let expected = l.projection().unwrap();
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut other = f.ledger();
        let events = [&expense, &p, &c];
        for i in order {
            ingest(&mut other, events[i]);
        }
        assert_eq!(other.projection().unwrap(), expected);
        assert_eq!(other.pending_count(), 0);
    }
    assert!(expected.balances["EUR"].values().all(|v| *v == 0));
}
#[test]
fn unauthorized_confirmation_fails_even_if_delivered_first() {
    let f = Fixture::new();
    let p = f.proposal(9, 10, "EUR");
    for actor in [1, 2] {
        let mut forged = f.confirm(&p).body;
        forged.author = f.ids[actor];
        let bad = Event::sign(forged, &f.keys[actor]).unwrap();
        let mut l = f.ledger();
        ingest(&mut l, &p);
        assert_eq!(l.ingest(bad.clone()), Err(LedgerError::Forbidden));
        let mut l = f.ledger();
        assert_eq!(ingest(&mut l, &bad).status, Status::Pending);
        assert_eq!(ingest(&mut l, &p).rejected, vec![bad.id]);
        assert!(l.projection().unwrap().balances.is_empty());
        ingest(&mut l, &f.confirm(&p));
        assert_eq!(
            l.projection().unwrap().settlements[0].confirmation,
            Some(f.confirm(&p).id)
        );
    }
}
#[test]
fn settlement_payload_rejects_nonpositive_self_and_invalid_allocations() {
    let f = Fixture::new();
    for n in [0, -1, i64::MIN] {
        assert!(EventBody::propose_settlement(
            f.genesis.id,
            [1; 32],
            f.ids[1],
            f.ids[0],
            "EUR".into(),
            n,
            String::new()
        )
        .is_err());
    }
    assert!(EventBody::propose_settlement(
        f.genesis.id,
        [1; 32],
        f.ids[1],
        f.ids[1],
        "EUR".into(),
        1,
        String::new()
    )
    .is_err());
    let mut body = f.proposal(9, 10, "EUR").body;
    body.payload
        .as_mut()
        .unwrap()
        .paid
        .insert(hex_id(&f.ids[2]), 0);
    assert_eq!(
        Event::sign(body, &f.keys[1]),
        Err(LedgerError::InvalidPayload)
    );
    let mut body = f.proposal(9, 10, "EUR").body;
    body.payload
        .as_mut()
        .unwrap()
        .shares
        .insert(hex_id(&f.ids[0]), 9);
    assert_eq!(
        Event::sign(body, &f.keys[1]),
        Err(LedgerError::InvalidPayload)
    );
}
#[test]
fn membership_and_currency_are_enforced() {
    let f = Fixture::new();
    let mut l = f.ledger();
    for (from, to) in [(1, 3), (3, 0)] {
        let e = Event::sign(
            EventBody::propose_settlement(
                f.genesis.id,
                [8; 32],
                f.ids[from],
                f.ids[to],
                "EUR".into(),
                10,
                String::new(),
            )
            .unwrap(),
            &f.keys[from],
        )
        .unwrap();
        assert_eq!(l.ingest(e), Err(LedgerError::Forbidden));
    }
    let unknown = Event::sign(
        EventBody::propose_settlement(
            f.genesis.id,
            [8; 32],
            f.ids[1],
            [99; 32],
            "EUR".into(),
            10,
            String::new(),
        )
        .unwrap(),
        &f.keys[1],
    )
    .unwrap();
    assert!(l.ingest(unknown).is_err());
    assert!(l.ingest(f.proposal(9, 10, "ZZZ")).is_err());
    assert!(l.inventory().is_empty());
}
#[test]
fn expense_and_settlement_parents_cannot_be_crossed_or_edited() {
    let f = Fixture::new();
    let mut l = f.ledger();
    let p = f.proposal(7, 10, "EUR");
    let c = f.confirm(&p);
    let expense = f.expense(20, "EUR");
    for e in [&p, &c, &expense] {
        ingest(&mut l, e);
    }
    let mut edit = expense.body.clone();
    edit.kind = Kind::Edit;
    edit.parents = vec![p.id];
    assert_eq!(
        l.ingest(Event::sign(edit, &f.keys[0]).unwrap()),
        Err(LedgerError::CrossExpense)
    );
    let mut confirm = c.body.clone();
    confirm.parents = vec![expense.id];
    assert_eq!(
        l.ingest(Event::sign(confirm, &f.keys[0]).unwrap()),
        Err(LedgerError::CrossExpense)
    );
    let mut confirm = c.body.clone();
    confirm.parents = vec![c.id];
    assert_eq!(
        l.ingest(Event::sign(confirm, &f.keys[0]).unwrap()),
        Err(LedgerError::InvalidParents)
    );
}
#[test]
fn independent_payments_and_currencies_do_not_overflow_or_net_across_currencies() {
    let f = Fixture::new();
    let mut l = f.ledger();
    for (nonce, currency) in [(1, "EUR"), (2, "EUR"), (3, "JPY")] {
        let p = f.proposal(nonce, i64::MAX, currency);
        ingest(&mut l, &p);
        ingest(&mut l, &f.confirm(&p));
    }
    let view = l.projection().unwrap();
    assert_eq!(view.settlements.len(), 3);
    assert!(view.expenses.is_empty());
    assert_eq!(
        view.balances["EUR"][&hex_id(&f.ids[1])],
        2 * i64::MAX as i128
    );
    assert_eq!(view.balances["JPY"][&hex_id(&f.ids[1])], i64::MAX as i128);
    assert!(view
        .balances
        .values()
        .all(|currency| currency.values().sum::<i128>() == 0));
}
#[test]
fn signed_wire_binding_rejects_modified_and_cross_group_confirmation() {
    let f = Fixture::new();
    let p = f.proposal(7, 10, "EUR");
    let c = f.confirm(&p);
    for e in [&p, &c] {
        assert_eq!(Event::from_wire(&e.to_wire().unwrap()).unwrap(), *e);
    }
    let mut l = f.ledger();
    let mut wire = c.to_wire().unwrap();
    *wire.last_mut().unwrap() ^= 1;
    assert_eq!(l.ingest_wire(&wire), Err(LedgerError::InvalidSignature));
    let mut other = c.body.clone();
    other.group = [88; 32];
    assert_eq!(
        l.ingest(Event::sign(other, &f.keys[0]).unwrap()),
        Err(LedgerError::WrongGroup)
    );
    let p2 = f.proposal(7, 11, "EUR"); // same nonce, distinct signed claim
    ingest(&mut l, &p2);
    ingest(&mut l, &c);
    assert!(l.projection().unwrap().balances.is_empty());
    ingest(&mut l, &p);
    assert_eq!(
        l.projection().unwrap().balances["EUR"][&hex_id(&f.ids[1])],
        10
    );
    assert_eq!(
        l.projection()
            .unwrap()
            .settlements
            .iter()
            .filter(|s| s.confirmation.is_some())
            .count(),
        1
    );
}

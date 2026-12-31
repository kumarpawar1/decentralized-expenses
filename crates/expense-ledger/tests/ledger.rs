// SPDX-License-Identifier: MIT OR Apache-2.0
use ed25519_dalek::SigningKey;
use expense_ledger::*;
use expense_money::{Allocation, Expense};
use std::collections::BTreeSet;

struct Fixture {
    keys: Vec<SigningKey>,
    ids: Vec<Id>,
    genesis: Genesis,
}
impl Fixture {
    fn new(nonce: u8) -> Self {
        // Public synthetic test seeds only. Never reuse them as actual device keys.
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let ids: Vec<_> = keys
            .iter()
            .map(|k| member_id(&k.verifying_key().to_bytes()))
            .collect();
        let roles = [Role::Admin, Role::Member, Role::Viewer, Role::Member];
        let roster = keys
            .iter()
            .zip(roles)
            .map(|(k, r)| {
                let m = Member::from_key(&k.verifying_key(), r);
                (m.id(), m)
            })
            .collect();
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [nonce; 32],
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
    fn payload(&self, n: i64) -> Expense {
        let paid = Allocation::from([(hex_id(&self.ids[0]), n)]);
        let shares = Allocation::from([(hex_id(&self.ids[1]), n)]);
        Expense {
            currency: "EUR".into(),
            amount: n,
            note: "synthetic".into(),
            paid,
            shares,
        }
    }
    fn event(
        &self,
        actor: usize,
        expense: u8,
        kind: Kind,
        mut parents: Vec<Id>,
        payload: Option<Expense>,
    ) -> Event {
        parents.sort();
        Event::sign(
            EventBody {
                group: self.genesis.id,
                epoch: 0,
                author: self.ids[actor],
                expense: [expense; 32],
                kind,
                parents,
                payload,
            },
            &self.keys[actor],
        )
        .unwrap()
    }
    fn create(&self, n: i64) -> Event {
        self.event(0, 7, Kind::Create, vec![], Some(self.payload(n)))
    }
}
fn add(l: &mut Ledger, e: &Event) -> IngestReport {
    l.ingest(e.clone()).unwrap()
}
#[test]
fn genesis_requires_out_of_band_pin_and_signature() {
    let f = Fixture::new(1);
    assert!(matches!(
        Ledger::new(f.genesis.clone(), [0; 32]),
        Err(LedgerError::InvalidId)
    ));
    let mut g = f.genesis.clone();
    g.signature[0] ^= 1;
    assert!(matches!(
        Ledger::new(g, f.genesis.id),
        Err(LedgerError::InvalidSignature)
    ));
    let mut body = f.genesis.body.clone();
    body.roster.get_mut(&f.ids[0]).unwrap().role = Role::Member;
    assert_eq!(
        Genesis::sign(body, &f.keys[0]),
        Err(LedgerError::InvalidMembership)
    );
}
#[test]
fn valid_event_idempotent_and_zero_sum() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let e = f.create(123);
    assert_eq!(add(&mut l, &e).status, Status::Accepted);
    assert_eq!(add(&mut l, &e).status, Status::Duplicate);
    let balances = l.projection().unwrap().balances;
    assert_eq!(balances["EUR"][&hex_id(&f.ids[0])], 123);
    assert_eq!(balances["EUR"].values().sum::<i128>(), 0);
    assert_eq!(l.inventory(), vec![e.id]);
}
#[test]
fn tampering_and_signature_forgery_rejected() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let mut e = f.create(123);
    e.body.payload.as_mut().unwrap().note = "tampered".into();
    assert_eq!(l.ingest(e), Err(LedgerError::InvalidId));
    let mut e = f.create(123);
    e.signature[0] ^= 1;
    assert_eq!(l.ingest(e), Err(LedgerError::InvalidSignature));
    assert!(l.inventory().is_empty());
}
#[test]
fn authorization_and_group_binding() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let viewer = f.event(2, 7, Kind::Create, vec![], Some(f.payload(5)));
    assert_eq!(l.ingest(viewer), Err(LedgerError::Forbidden));
    let other = Fixture::new(2);
    assert_eq!(l.ingest(other.create(10)), Err(LedgerError::WrongGroup));
    let unknown = SigningKey::from_bytes(&[9; 32]);
    let mut body = f.create(1).body;
    body.author = member_id(&unknown.verifying_key().to_bytes());
    assert_eq!(
        l.ingest(Event::sign(body, &unknown).unwrap()),
        Err(LedgerError::Forbidden)
    );
}
#[test]
fn reject_invalid_signed_financial_payload() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let mut p = f.payload(10);
    *p.paid.values_mut().next().unwrap() = 9;
    let e = f.event(0, 7, Kind::Create, vec![], Some(p));
    assert!(matches!(l.ingest(e), Err(LedgerError::Money(_))));
    assert!(l.inventory().is_empty());
}
#[test]
fn out_of_order_activation_and_duplicates() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let create = f.create(10);
    let edit = f.event(1, 7, Kind::Edit, vec![create.id], Some(f.payload(20)));
    assert_eq!(add(&mut l, &edit).status, Status::Pending);
    assert_eq!(add(&mut l, &edit).status, Status::Duplicate);
    assert_eq!(l.pending_count(), 1);
    let r = add(&mut l, &create);
    assert_eq!(r.activated, vec![create.id, edit.id]);
    assert_eq!(
        l.projection().unwrap().expenses[0]
            .payload
            .as_ref()
            .unwrap()
            .amount,
        20
    );
    assert_eq!(l.pending_count(), 0);
}
#[test]
fn concurrent_edits_use_common_ancestor_and_converge() {
    let f = Fixture::new(1);
    let create = f.create(10);
    let a = f.event(0, 7, Kind::Edit, vec![create.id], Some(f.payload(20)));
    let b = f.event(1, 7, Kind::Edit, vec![create.id], Some(f.payload(30)));
    let mut l = f.ledger();
    let mut r = f.ledger();
    for e in [&create, &a, &b] {
        add(&mut l, e);
    }
    for e in [&b, &a, &create] {
        add(&mut r, e);
    }
    let p = l.projection().unwrap();
    assert_eq!(p, r.projection().unwrap());
    assert!(p.expenses[0].conflict);
    assert_eq!(p.expenses[0].selected, Some(create.id));
    assert_eq!(p.expenses[0].payload.as_ref().unwrap().amount, 10);
    let resolve = f.event(1, 7, Kind::Resolve, vec![a.id, b.id], Some(f.payload(25)));
    add(&mut l, &resolve);
    assert!(!l.projection().unwrap().expenses[0].conflict);
    assert_eq!(
        l.projection().unwrap().expenses[0]
            .payload
            .as_ref()
            .unwrap()
            .amount,
        25
    );
    let late = f.event(3, 7, Kind::Edit, vec![create.id], Some(f.payload(40)));
    add(&mut l, &late);
    assert!(l.projection().unwrap().expenses[0].conflict);
    assert_eq!(
        l.projection().unwrap().expenses[0].selected,
        Some(create.id)
    );
}
#[test]
fn edit_delete_conflict_and_delete_resolution() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let c = f.create(10);
    let e = f.event(0, 7, Kind::Edit, vec![c.id], Some(f.payload(20)));
    let d = f.event(1, 7, Kind::Delete, vec![c.id], None);
    for x in [&c, &d, &e] {
        add(&mut l, x);
    }
    assert!(l.projection().unwrap().expenses[0].conflict);
    let resolve = f.event(1, 7, Kind::Resolve, vec![e.id, d.id], None);
    add(&mut l, &resolve);
    let p = l.projection().unwrap();
    assert_eq!(p.expenses[0].selected, Some(resolve.id));
    assert!(p.expenses[0].payload.is_none());
    assert!(p.balances.is_empty());
}
#[test]
fn cross_expense_and_ancestor_resolution_rejected() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let c = f.create(10);
    let edit = f.event(0, 7, Kind::Edit, vec![c.id], Some(f.payload(20)));
    add(&mut l, &c);
    add(&mut l, &edit);
    let bad = f.event(0, 8, Kind::Edit, vec![c.id], Some(f.payload(20)));
    assert_eq!(l.ingest(bad), Err(LedgerError::CrossExpense));
    let bad = f.event(
        0,
        7,
        Kind::Resolve,
        vec![c.id, edit.id],
        Some(f.payload(20)),
    );
    assert_eq!(l.ingest(bad), Err(LedgerError::NonConcurrentParents));
}
#[test]
fn invalid_pending_parent_and_descendant_are_excluded() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let c = f.create(10);
    let bad = f.event(0, 8, Kind::Edit, vec![c.id], Some(f.payload(20)));
    let descendant = f.event(0, 8, Kind::Edit, vec![bad.id], Some(f.payload(30)));
    add(&mut l, &descendant);
    add(&mut l, &bad);
    let r = add(&mut l, &c);
    assert_eq!(
        r.rejected.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([bad.id, descendant.id])
    );
    assert_eq!(l.inventory(), vec![c.id]);
    assert_eq!(l.pending_count(), 0);
    assert_eq!(l.ingest(descendant), Err(LedgerError::RejectedParent));
}
#[test]
fn independent_roots_conflict_without_double_counting() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let a = f.create(10);
    let b = f.event(1, 7, Kind::Create, vec![], Some(f.payload(20)));
    add(&mut l, &a);
    add(&mut l, &b);
    let p = l.projection().unwrap();
    assert!(p.expenses[0].conflict);
    assert!(p.expenses[0].selected.is_none());
    assert!(p.balances.is_empty());
}
#[test]
fn same_expense_amount_different_expense_ids_are_distinct() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let a = f.create(10);
    let b = f.event(0, 8, Kind::Create, vec![], Some(f.payload(10)));
    add(&mut l, &a);
    add(&mut l, &b);
    let p = l.projection().unwrap();
    assert_eq!(p.expenses.len(), 2);
    assert_eq!(p.balances["EUR"][&hex_id(&f.ids[0])], 20);
    assert_eq!(l.missing(&BTreeSet::from([a.id]), 1), vec![b]);
}
#[test]
fn parent_order_and_epoch_are_canonical() {
    let f = Fixture::new(1);
    let mut b = f.create(10).body;
    b.epoch = 1;
    assert_eq!(Event::sign(b, &f.keys[0]), Err(LedgerError::InvalidEpoch));
    let mut b = f.create(10).body;
    b.kind = Kind::Resolve;
    b.parents = vec![[2; 32], [1; 32]];
    assert_eq!(Event::sign(b, &f.keys[0]), Err(LedgerError::InvalidParents));
    let mut b = f.create(10).body;
    b.kind = Kind::Resolve;
    b.parents = vec![[2; 32]; 2];
    assert_eq!(Event::sign(b, &f.keys[0]), Err(LedgerError::InvalidParents));
}
#[test]
fn multiple_maximal_common_ancestors_are_not_guessed() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    let c = f.create(10);
    let a = f.event(0, 7, Kind::Edit, vec![c.id], Some(f.payload(20)));
    let b = f.event(1, 7, Kind::Edit, vec![c.id], Some(f.payload(30)));
    let r1 = f.event(0, 7, Kind::Resolve, vec![a.id, b.id], Some(f.payload(40)));
    let r2 = f.event(1, 7, Kind::Resolve, vec![a.id, b.id], Some(f.payload(50)));
    for e in [&c, &a, &b, &r1, &r2] {
        add(&mut l, e);
    }
    let p = l.projection().unwrap();
    assert!(p.expenses[0].conflict);
    assert_eq!(p.expenses[0].selected, None);
    assert!(p.balances.is_empty());
}
#[test]
fn permutations_of_causal_graph_converge() {
    let f = Fixture::new(1);
    let c = f.create(10);
    let a = f.event(0, 7, Kind::Edit, vec![c.id], Some(f.payload(20)));
    let b = f.event(1, 7, Kind::Edit, vec![c.id], Some(f.payload(30)));
    let r = f.event(0, 7, Kind::Resolve, vec![a.id, b.id], Some(f.payload(25)));
    let late = f.event(3, 7, Kind::Edit, vec![c.id], Some(f.payload(40)));
    let events = [c, a, b, r, late];
    let mut ordered = f.ledger();
    for e in &events {
        add(&mut ordered, e);
    }
    let expected = ordered.projection().unwrap();
    let mut state = 1234567_u32;
    for _ in 0..50 {
        let mut order = [0, 1, 2, 3, 4];
        for i in (1..5).rev() {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            order.swap(i, state as usize % (i + 1));
        }
        let mut l = f.ledger();
        for index in order {
            add(&mut l, &events[index]);
        }
        assert_eq!(l.projection().unwrap(), expected);
        assert_eq!(l.pending_count(), 0);
    }
}
#[test]
fn bounded_pending_queue_rejects_excess_without_accepting() {
    let f = Fixture::new(1);
    let mut l = f.ledger();
    for i in 0..MAX_PENDING {
        let mut parent = [9; 32];
        parent[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let e = f.event(0, 7, Kind::Edit, vec![parent], Some(f.payload(1)));
        assert_eq!(add(&mut l, &e).status, Status::Pending);
    }
    let exceed = f.event(0, 7, Kind::Edit, vec![[8; 32]], Some(f.payload(1)));
    assert_eq!(l.ingest(exceed), Err(LedgerError::ResourceLimit));
    assert_eq!(l.pending_count(), MAX_PENDING);
    assert!(l.inventory().is_empty());
}

#[test]
fn node_and_rust_canonical_bytes_hash_and_signatures_match() {
    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        for b in bytes {
            write!(&mut out, "{b:02x}").unwrap();
        }
        out
    }
    let f = Fixture::new(1);
    let e = f.create(123);
    for line in include_str!("signed-vector.tsv").lines() {
        let c: Vec<_> = line.split('\t').collect();
        let (id, signature, body) = if c[0] == "genesis" {
            (
                f.genesis.id,
                f.genesis.signature,
                f.genesis.body.canonical_bytes().unwrap(),
            )
        } else {
            (e.id, e.signature, e.body.canonical_bytes().unwrap())
        };
        assert_eq!(hex(&id), c[1]);
        assert_eq!(hex(&signature), c[2]);
        assert_eq!(hex(&body), c[3]);
    }
}

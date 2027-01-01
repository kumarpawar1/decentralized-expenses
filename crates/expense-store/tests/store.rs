// SPDX-License-Identifier: AGPL-3.0-or-later
use ed25519_dalek::SigningKey;
use expense_ledger::*;
use expense_money::{Allocation, Expense};
use expense_store::{Store, StoreError};
use rusqlite::Connection;
use std::{fs, path::PathBuf};

const KEY: [u8; 32] = [91; 32]; // Synthetic only.
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut random = [0; 32];
        getrandom::getrandom(&mut random).unwrap();
        let p = std::env::temp_dir().join(format!("expense-store-{}", hex_id(&random)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn db(&self) -> PathBuf {
        self.0.join("ledger.sqlite")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Fixture {
    key: SigningKey,
    genesis: Genesis,
    member: Id,
}
impl Fixture {
    fn new() -> Self {
        let key = SigningKey::from_bytes(&[1; 32]);
        let owner = Member::from_key(&key.verifying_key(), Role::Admin);
        let member = Member::from_key(
            &SigningKey::from_bytes(&[2; 32]).verifying_key(),
            Role::Member,
        );
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [8; 32],
                owner: owner.id(),
                roster: [(owner.id(), owner), (member.id(), member.clone())].into(),
            },
            &key,
        )
        .unwrap();
        Self {
            key,
            genesis,
            member: member.id(),
        }
    }
    fn event(&self, parent: Option<Id>, n: i64, expense: u8) -> Event {
        let owner = self.genesis.body.owner;
        Event::sign(
            EventBody {
                group: self.genesis.id,
                epoch: 0,
                author: owner,
                expense: [expense; 32],
                kind: if parent.is_some() {
                    Kind::Edit
                } else {
                    Kind::Create
                },
                parents: parent.into_iter().collect(),
                payload: Some(Expense {
                    currency: "EUR".into(),
                    amount: n,
                    note: "synthetic-private-note-78ecb".into(),
                    paid: Allocation::from([(hex_id(&owner), n)]),
                    shares: Allocation::from([(hex_id(&self.member), n)]),
                }),
            },
            &self.key,
        )
        .unwrap()
    }
    fn create(&self, t: &Temp) -> Store {
        Store::create(
            &t.db(),
            &KEY,
            self.genesis.id,
            &self.genesis.to_wire().unwrap(),
        )
        .unwrap()
    }
    fn open(&self, t: &Temp) -> Store {
        Store::open(&t.db(), &KEY, self.genesis.id).unwrap()
    }
}
fn ingest(s: &mut Store, e: &Event) -> IngestReport {
    s.ingest_wire(&e.to_wire().unwrap()).unwrap()
}
fn count(t: &Temp) -> i64 {
    Connection::open(t.db())
        .unwrap()
        .query_row("SELECT count(*) FROM records", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn restart_restores_pending_and_conflicting_revisions() {
    let t = Temp::new();
    let f = Fixture::new();
    let root = f.event(None, 100, 4);
    let a = f.event(Some(root.id), 150, 4);
    let b = f.event(Some(root.id), 200, 4);
    let mut store = f.create(&t);
    assert_eq!(ingest(&mut store, &a).status, Status::Pending);
    drop(store);
    let mut store = f.open(&t);
    assert_eq!(store.ledger().unwrap().pending_count(), 1);
    assert_eq!(ingest(&mut store, &a).status, Status::Duplicate);
    assert_eq!(ingest(&mut store, &root).activated.len(), 2);
    ingest(&mut store, &b);
    let projection = store.ledger().unwrap().projection().unwrap();
    assert!(projection.expenses[0].conflict);
    drop(store);
    let store = f.open(&t);
    assert_eq!(projection, store.ledger().unwrap().projection().unwrap());
    assert_eq!(count(&t), 3);
}
#[test]
fn invalid_and_duplicate_messages_do_not_add_rows() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let e = f.event(None, 100, 4);
    let mut bad = e.to_wire().unwrap();
    *bad.last_mut().unwrap() ^= 1;
    assert!(matches!(
        s.ingest_wire(&bad),
        Err(StoreError::Ledger(LedgerError::InvalidSignature))
    ));
    assert_eq!(count(&t), 0);
    ingest(&mut s, &e);
    assert_eq!(ingest(&mut s, &e).status, Status::Duplicate);
    assert_eq!(count(&t), 1);
    assert!(matches!(
        Store::create(&t.db(), &KEY, f.genesis.id, &f.genesis.to_wire().unwrap()),
        Err(StoreError::Io(_))
    ));
    assert_eq!(f.open(&t).ledger().unwrap().inventory(), vec![e.id]);
}
#[test]
fn wrong_key_wrong_group_and_ciphertext_modification_fail_closed() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    ingest(&mut s, &f.event(None, 100, 4));
    drop(s);
    assert!(matches!(
        Store::open(&t.db(), &[0; 32], f.genesis.id),
        Err(StoreError::Authentication)
    ));
    assert!(matches!(
        Store::open(&t.db(), &KEY, [0; 32]),
        Err(StoreError::Authentication)
    ));
    let c = Connection::open(t.db()).unwrap();
    let mut sealed: Vec<u8> = c
        .query_row("SELECT envelope FROM records WHERE seq=1", [], |r| r.get(0))
        .unwrap();
    sealed[30] ^= 1;
    c.execute("UPDATE records SET envelope=?1 WHERE seq=1", [&sealed])
        .unwrap();
    assert!(matches!(
        Store::open(&t.db(), &KEY, f.genesis.id),
        Err(StoreError::Authentication)
    ));
}
#[test]
fn deletion_and_record_reordering_are_detected() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    ingest(&mut s, &f.event(None, 100, 4));
    ingest(&mut s, &f.event(None, 100, 5));
    drop(s);
    let c = Connection::open(t.db()).unwrap();
    c.execute("DELETE FROM records WHERE seq=2", []).unwrap();
    assert!(matches!(
        Store::open(&t.db(), &KEY, f.genesis.id),
        Err(StoreError::Corrupt)
    ));
    c.execute("UPDATE records SET seq=2", []).unwrap();
    assert!(matches!(
        Store::open(&t.db(), &KEY, f.genesis.id),
        Err(StoreError::Corrupt)
    ));
}
#[test]
fn encrypted_bytes_hide_note_and_envelopes_use_random_nonces() {
    let t = Temp::new();
    let t2 = Temp::new();
    let f = Fixture::new();
    let e = f.event(None, 100, 4);
    let mut s = f.create(&t);
    let mut second = f.create(&t2);
    ingest(&mut s, &e);
    ingest(&mut second, &e);
    drop(s);
    drop(second);
    let bytes = fs::read(t.db()).unwrap();
    assert!(!bytes
        .windows(b"synthetic-private-note-78ecb".len())
        .any(|x| x == b"synthetic-private-note-78ecb"));
    let sealed = |t: &Temp| -> Vec<u8> {
        Connection::open(t.db())
            .unwrap()
            .query_row("SELECT envelope FROM records", [], |r| r.get(0))
            .unwrap()
    };
    assert_ne!(sealed(&t)[..24], sealed(&t2)[..24]);
    let c = Connection::open(t.db()).unwrap();
    c.execute("UPDATE records SET envelope=?1", [sealed(&t2)])
        .unwrap();
    // Valid AEAD at same group and sequence, but not the committed chain.
    assert!(matches!(
        Store::open(&t.db(), &KEY, f.genesis.id),
        Err(StoreError::Corrupt)
    ));
}
#[test]
fn stale_writer_cannot_overwrite_committed_history() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut a = f.create(&t);
    let mut b = f.open(&t);
    let e = f.event(None, 100, 4);
    ingest(&mut a, &e);
    assert!(matches!(
        b.ingest_wire(&f.event(None, 100, 5).to_wire().unwrap()),
        Err(StoreError::StaleWriter)
    ));
    assert!(matches!(b.ledger(), Err(StoreError::ReopenRequired)));
    assert_eq!(f.open(&t).ledger().unwrap().inventory(), vec![e.id]);
}
#[test]
fn failed_head_update_rolls_back_record_and_memory() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let c = Connection::open(t.db()).unwrap();
    c.execute_batch("CREATE TRIGGER fail_head BEFORE UPDATE ON metadata BEGIN SELECT RAISE(ABORT, 'synthetic disk write failure'); END;").unwrap();
    let e = f.event(None, 100, 4);
    assert!(matches!(
        s.ingest_wire(&e.to_wire().unwrap()),
        Err(StoreError::Sqlite(_))
    ));
    assert_eq!(count(&t), 0);
    assert!(s.ledger().unwrap().inventory().is_empty());
    c.execute_batch("DROP TRIGGER fail_head").unwrap();
    ingest(&mut s, &e);
    assert_eq!(f.open(&t).ledger().unwrap().inventory(), vec![e.id]);
}

#[test]
fn rejected_pending_child_is_not_resurrected_after_restart() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    let root = f.event(None, 100, 4);
    let bad_child = f.event(Some(root.id), 150, 5);
    assert_eq!(ingest(&mut s, &bad_child).status, Status::Pending);
    assert_eq!(ingest(&mut s, &root).rejected, vec![bad_child.id]);
    drop(s);
    let mut s = f.open(&t);
    assert_eq!(s.ledger().unwrap().pending_count(), 0);
    assert_eq!(s.ledger().unwrap().inventory(), vec![root.id]);
    assert!(matches!(
        s.ingest_wire(&bad_child.to_wire().unwrap()),
        Err(StoreError::Ledger(LedgerError::RejectedParent))
    ));
    assert_eq!(count(&t), 2);
}

#[test]
fn swapping_rows_fails_authentication() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut s = f.create(&t);
    ingest(&mut s, &f.event(None, 100, 4));
    ingest(&mut s, &f.event(None, 100, 5));
    drop(s);
    let c = Connection::open(t.db()).unwrap();
    c.execute_batch("BEGIN; UPDATE records SET seq=3 WHERE seq=1; UPDATE records SET seq=1 WHERE seq=2; UPDATE records SET seq=2 WHERE seq=3; COMMIT;").unwrap();
    assert!(matches!(
        Store::open(&t.db(), &KEY, f.genesis.id),
        Err(StoreError::Authentication)
    ));
}

#[test]
fn abrupt_exit_child() {
    // Test harness helper; the parent runs this in a separate process.
    let Some(path) = std::env::var_os("EXPENSE_STORE_CRASH_TEST_PATH") else {
        return;
    };
    let path = PathBuf::from(path);
    let f = Fixture::new();
    if std::env::var_os("EXPENSE_STORE_CRASH_TEST_UNCOMMITTED").is_some() {
        let c = Connection::open(path).unwrap();
        c.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL; BEGIN IMMEDIATE; DELETE FROM records;").unwrap();
        // Flush dirty pages before exit without COMMIT or destructors.
        c.cache_flush().unwrap();
        std::process::exit(0);
    }
    let mut store = Store::open(&path, &KEY, f.genesis.id).unwrap();
    ingest(&mut store, &f.event(None, 100, 4));
    // No Rust destructors or explicit SQLite close.
    std::process::exit(0);
}

#[test]
fn abrupt_process_exit_preserves_committed_and_rolls_back_uncommitted() {
    let t = Temp::new();
    let f = Fixture::new();
    drop(f.create(&t));
    let run = |uncommitted: bool| {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "abrupt_exit_child"])
            .env("EXPENSE_STORE_CRASH_TEST_PATH", t.db())
            .env_remove("EXPENSE_STORE_CRASH_TEST_UNCOMMITTED");
        if uncommitted {
            cmd.env("EXPENSE_STORE_CRASH_TEST_UNCOMMITTED", "1");
        }
        let output = cmd.output().unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    run(false);
    let expected = vec![f.event(None, 100, 4).id];
    assert_eq!(f.open(&t).ledger().unwrap().inventory(), expected);
    run(true);
    assert_eq!(f.open(&t).ledger().unwrap().inventory(), expected);
}

#[test]
fn settlement_confirmation_recovers_and_credits_exactly_once() {
    let t = Temp::new();
    let f = Fixture::new();
    let mut store = f.create(&t);
    let expense = f.event(None, 1000, 4);
    ingest(&mut store, &expense);
    let payer = SigningKey::from_bytes(&[2; 32]);
    let proposal = Event::sign(
        EventBody::propose_settlement(
            f.genesis.id,
            [9; 32],
            f.member,
            f.genesis.body.owner,
            "EUR".into(),
            600,
            "synthetic transfer".into(),
        )
        .unwrap(),
        &payer,
    )
    .unwrap();
    let confirm = Event::sign(
        EventBody::confirm_settlement(&proposal, f.genesis.body.owner).unwrap(),
        &f.key,
    )
    .unwrap();
    assert_eq!(ingest(&mut store, &confirm).status, Status::Pending);
    drop(store);
    let mut store = f.open(&t);
    assert_eq!(store.ledger().unwrap().pending_count(), 1);
    assert_eq!(
        store.ledger().unwrap().projection().unwrap().balances["EUR"][&hex_id(&f.member)],
        -1000
    );
    ingest(&mut store, &proposal);
    let expected = store.ledger().unwrap().projection().unwrap();
    assert_eq!(expected.balances["EUR"][&hex_id(&f.member)], -400);
    drop(store);
    let mut store = f.open(&t);
    assert_eq!(store.ledger().unwrap().projection().unwrap(), expected);
    assert_eq!(ingest(&mut store, &confirm).status, Status::Duplicate);
    assert_eq!(count(&t), 3);
}

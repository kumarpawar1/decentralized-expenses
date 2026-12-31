// SPDX-License-Identifier: AGPL-3.0-or-later
//! Experimental local-only encrypted SQLite store. Callers must supply a
//! high-entropy device-local key and independently authenticated group pin.
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use expense_ledger::{
    Id, IngestReport, Ledger, LedgerError, Status, MAX_EVENTS, MAX_EVENT_WIRE_BYTES,
    MAX_GENESIS_WIRE_BYTES,
};
use rusqlite::{limits::Limit, params, Connection, OpenFlags, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, path::Path};

const OVERHEAD: usize = 24 + 16;
const SCHEMA: &str = "
CREATE TABLE metadata (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    genesis BLOB NOT NULL,
    head BLOB NOT NULL
) STRICT;
CREATE TABLE records (
    seq INTEGER PRIMARY KEY CHECK(seq > 0),
    envelope BLOB NOT NULL
) STRICT;
PRAGMA user_version = 1;
";
type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
    Ledger(LedgerError),
    Authentication,
    Corrupt,
    Randomness,
    StaleWriter,
    ReopenRequired,
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}
impl From<LedgerError> for StoreError {
    fn from(e: LedgerError) -> Self {
        Self::Ledger(e)
    }
}

fn connect(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    // Bound SQLite's individual values and rows, including corrupted blobs.
    c.set_limit(Limit::SQLITE_LIMIT_LENGTH, 131_072)?;
    c.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;")?;
    // The prototype uses an on-disk rollback journal, never OFF or MEMORY.
    let journal: String = c.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err(StoreError::Corrupt);
    }
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(c)
}

fn aad(group: Id, tag: u8, seq: u64) -> Vec<u8> {
    let mut a = b"decentralized-expenses/local-store/v1\0".to_vec();
    a.extend(group);
    a.push(tag);
    a.extend(seq.to_be_bytes());
    a
}

fn seal(cipher: &XChaCha20Poly1305, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut nonce).map_err(|_| StoreError::Randomness)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| StoreError::Authentication)?;
    let mut output = nonce.to_vec();
    output.extend(ciphertext);
    Ok(output)
}

fn unseal(
    cipher: &XChaCha20Poly1305,
    aad: &[u8],
    sealed: &[u8],
    max_plain: usize,
) -> Result<Vec<u8>> {
    if sealed.len() < OVERHEAD || sealed.len() > max_plain + OVERHEAD {
        return Err(StoreError::Corrupt);
    }
    cipher
        .decrypt(
            XNonce::from_slice(&sealed[..24]),
            Payload {
                msg: &sealed[24..],
                aad,
            },
        )
        .map_err(|_| StoreError::Authentication)
}

fn chain(previous: Id, sealed: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(b"decentralized-expenses/local-chain/v1\0");
    h.update(previous);
    h.update(sealed);
    h.finalize().into()
}

fn head_bytes(seq: u64, hash: Id) -> [u8; 40] {
    let mut b = [0; 40];
    b[..8].copy_from_slice(&seq.to_be_bytes());
    b[8..].copy_from_slice(&hash);
    b
}

/// Single-group database. A second handle can read, but cannot overwrite a
/// newer journal head. Reopen after StaleWriter or an uncertain commit.
pub struct Store {
    c: Connection,
    cipher: XChaCha20Poly1305,
    group: Id,
    ledger: Ledger,
    seq: u64,
    hash: Id,
    sealed_head: Vec<u8>,
    usable: bool,
}

impl Store {
    /// Exclusively creates a new file. Never overwrites an existing database.
    /// On initialization failure, an empty/incomplete file may remain.
    pub fn create(path: &Path, key: &[u8; 32], group: Id, genesis: &[u8]) -> Result<Self> {
        let ledger = Ledger::from_genesis_wire(genesis, group)?;
        let cipher = XChaCha20Poly1305::new(key.into());
        let sealed_genesis = seal(&cipher, &aad(group, 0, 0), genesis)?;
        let hash = chain([0; 32], &sealed_genesis);
        let sealed_head = seal(&cipher, &aad(group, 2, 0), &head_bytes(0, hash))?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)?;
        let mut c = connect(path)?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.execute(
            "INSERT INTO metadata VALUES (1, ?1, ?2)",
            params![sealed_genesis, sealed_head],
        )?;
        tx.commit()?;
        Ok(Self {
            c,
            cipher,
            group,
            ledger,
            seq: 0,
            hash,
            sealed_head,
            usable: true,
        })
    }

    /// Reauthenticates every signed message and the authenticated journal
    /// head before exposing state. A read transaction gives a consistent snapshot.
    pub fn open(path: &Path, key: &[u8; 32], group: Id) -> Result<Self> {
        let mut c = connect(path)?;
        let cipher = XChaCha20Poly1305::new(key.into());
        let tx = c.transaction()?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version != 1 {
            return Err(StoreError::Corrupt);
        }
        let count: i64 = tx.query_row("SELECT count(*) FROM metadata", [], |r| r.get(0))?;
        if count != 1 {
            return Err(StoreError::Corrupt);
        }
        let (sealed_genesis, sealed_head): (Vec<u8>, Vec<u8>) = tx.query_row(
            "SELECT genesis, head FROM metadata WHERE singleton = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let genesis = unseal(
            &cipher,
            &aad(group, 0, 0),
            &sealed_genesis,
            MAX_GENESIS_WIRE_BYTES,
        )?;
        let mut ledger = Ledger::from_genesis_wire(&genesis, group)?;
        let head = unseal(&cipher, &aad(group, 2, 0), &sealed_head, 40)?;
        if head.len() != 40 {
            return Err(StoreError::Corrupt);
        }
        let expected = u64::from_be_bytes(head[..8].try_into().map_err(|_| StoreError::Corrupt)?);
        if expected > MAX_EVENTS as u64 {
            return Err(StoreError::Corrupt);
        }
        let mut seq = 0u64;
        let mut hash = chain([0; 32], &sealed_genesis);
        {
            let mut statement = tx.prepare("SELECT seq, envelope FROM records ORDER BY seq")?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                seq += 1;
                if seq > expected || row.get::<_, i64>(0)? != seq as i64 {
                    return Err(StoreError::Corrupt);
                }
                let sealed: Vec<u8> = row.get(1)?;
                let wire = unseal(&cipher, &aad(group, 1, seq), &sealed, MAX_EVENT_WIRE_BYTES)?;
                if ledger.ingest_wire(&wire)?.status == Status::Duplicate {
                    return Err(StoreError::Corrupt);
                }
                hash = chain(hash, &sealed);
            }
        }
        if seq != expected || head != head_bytes(seq, hash) {
            return Err(StoreError::Corrupt);
        }
        tx.commit()?;
        Ok(Self {
            c,
            cipher,
            group,
            ledger,
            seq,
            hash,
            sealed_head,
            usable: true,
        })
    }

    /// No mutable ledger access: all writes must pass through the journal.
    pub fn ledger(&self) -> Result<&Ledger> {
        if !self.usable {
            return Err(StoreError::ReopenRequired);
        }
        Ok(&self.ledger)
    }

    /// Stage ledger mutation before writing. Publish memory state only after
    /// the SQLite transaction commits both the event and authenticated head.
    pub fn ingest_wire(&mut self, wire: &[u8]) -> Result<IngestReport> {
        if !self.usable {
            return Err(StoreError::ReopenRequired);
        }
        let mut candidate = self.ledger.clone();
        let report = candidate.ingest_wire(wire)?;
        let tx = self
            .c
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Vec<u8> =
            tx.query_row("SELECT head FROM metadata WHERE singleton = 1", [], |r| {
                r.get(0)
            })?;
        if current != self.sealed_head {
            self.usable = false;
            return Err(StoreError::StaleWriter);
        }
        if report.status == Status::Duplicate {
            return Ok(report);
        }
        let seq = self.seq + 1;
        if seq > MAX_EVENTS as u64 {
            return Err(StoreError::Corrupt);
        }
        let sealed = seal(&self.cipher, &aad(self.group, 1, seq), wire)?;
        let hash = chain(self.hash, &sealed);
        let sealed_head = seal(&self.cipher, &aad(self.group, 2, 0), &head_bytes(seq, hash))?;
        tx.execute(
            "INSERT INTO records VALUES (?1, ?2)",
            params![seq as i64, sealed],
        )?;
        if tx.execute(
            "UPDATE metadata SET head = ?1 WHERE singleton = 1",
            [&sealed_head],
        )? != 1
        {
            return Err(StoreError::Corrupt);
        }
        self.usable = false; // Any uncertain commit requires reopening.
        tx.commit()?;
        self.ledger = candidate;
        self.seq = seq;
        self.hash = hash;
        self.sealed_head = sealed_head;
        self.usable = true;
        Ok(report)
    }
}

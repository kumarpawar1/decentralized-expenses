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
";
type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug)]
pub enum StoreError {
    ResourceLimit,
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

mod catchup;
mod epoch_store;
pub use catchup::{ClosureBundle, MAX_CATCHUP_WIRE_BYTES};
pub use epoch_store::*;

#[derive(Clone, Copy)]
struct Format {
    version: i64,
    tag: u8,
    max_records: u64,
    max_record_bytes: usize,
}

const LEGACY: Format = Format {
    version: 1,
    tag: 0,
    max_records: MAX_EVENTS as u64,
    max_record_bytes: MAX_EVENT_WIRE_BYTES,
};

/// Shared authenticated append-only journal. Distinct format tags prevent
/// cross-format substitution even when the group pin and key are identical.
struct Journal {
    c: Connection,
    cipher: XChaCha20Poly1305,
    group: Id,
    format: Format,
    seq: u64,
    hash: Id,
    sealed_head: Vec<u8>,
    usable: bool,
}
impl Journal {
    fn create(
        path: &Path,
        key: &[u8; 32],
        group: Id,
        genesis: &[u8],
        format: Format,
    ) -> Result<Self> {
        let cipher = XChaCha20Poly1305::new(key.into());
        let sealed_genesis = seal(&cipher, &aad(group, format.tag, 0), genesis)?;
        let hash = chain([0; 32], &sealed_genesis);
        let sealed_head = seal(
            &cipher,
            &aad(group, format.tag + 2, 0),
            &head_bytes(0, hash),
        )?;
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
        tx.pragma_update(None, "user_version", format.version)?;
        tx.execute(
            "INSERT INTO metadata VALUES (1, ?1, ?2)",
            params![sealed_genesis, sealed_head],
        )?;
        tx.commit()?;
        Ok(Self {
            c,
            cipher,
            group,
            format,
            seq: 0,
            hash,
            sealed_head,
            usable: true,
        })
    }

    fn open<S>(
        path: &Path,
        key: &[u8; 32],
        group: Id,
        format: Format,
        init: impl FnOnce(&[u8]) -> Result<S>,
        mut replay: impl FnMut(&mut S, &[u8]) -> Result<()>,
    ) -> Result<(Self, S)> {
        let mut c = connect(path)?;
        let cipher = XChaCha20Poly1305::new(key.into());
        let tx = c.transaction()?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version != format.version {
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
            &aad(group, format.tag, 0),
            &sealed_genesis,
            MAX_GENESIS_WIRE_BYTES,
        )?;
        let mut state = init(&genesis)?;
        let head = unseal(&cipher, &aad(group, format.tag + 2, 0), &sealed_head, 40)?;
        if head.len() != 40 {
            return Err(StoreError::Corrupt);
        }
        let expected = u64::from_be_bytes(head[..8].try_into().map_err(|_| StoreError::Corrupt)?);
        if expected > format.max_records {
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
                let wire = unseal(
                    &cipher,
                    &aad(group, format.tag + 1, seq),
                    &sealed,
                    format.max_record_bytes,
                )?;
                replay(&mut state, &wire)?;
                hash = chain(hash, &sealed);
            }
        }
        if seq != expected || head != head_bytes(seq, hash) {
            return Err(StoreError::Corrupt);
        }
        tx.commit()?;
        Ok((
            Self {
                c,
                cipher,
                group,
                format,
                seq,
                hash,
                sealed_head,
                usable: true,
            },
            state,
        ))
    }

    fn ready(&self) -> Result<()> {
        if self.usable {
            Ok(())
        } else {
            Err(StoreError::ReopenRequired)
        }
    }

    /// The records and authenticated head are committed in one transaction.
    /// Empty batches still check for a stale writer (idempotent operations).
    fn append(&mut self, records: &[&[u8]], limit: u64) -> Result<()> {
        self.ready()?;
        let last = self
            .seq
            .checked_add(records.len() as u64)
            .ok_or(StoreError::ResourceLimit)?;
        if last > limit
            || last > self.format.max_records
            || records
                .iter()
                .any(|r| r.len() > self.format.max_record_bytes)
        {
            return Err(StoreError::ResourceLimit);
        }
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
        if records.is_empty() {
            return Ok(());
        }
        let mut seq = self.seq;
        let mut hash = self.hash;
        for wire in records {
            seq += 1;
            let sealed = seal(
                &self.cipher,
                &aad(self.group, self.format.tag + 1, seq),
                wire,
            )?;
            hash = chain(hash, &sealed);
            tx.execute(
                "INSERT INTO records VALUES (?1, ?2)",
                params![seq as i64, sealed],
            )?;
        }
        let sealed_head = seal(
            &self.cipher,
            &aad(self.group, self.format.tag + 2, 0),
            &head_bytes(seq, hash),
        )?;
        if tx.execute(
            "UPDATE metadata SET head = ?1 WHERE singleton = 1",
            [&sealed_head],
        )? != 1
        {
            return Err(StoreError::Corrupt);
        }
        self.usable = false;
        tx.commit()?;
        self.seq = seq;
        self.hash = hash;
        self.sealed_head = sealed_head;
        self.usable = true;
        Ok(())
    }
}

/// Single-group legacy fixed-roster database.
pub struct Store {
    journal: Journal,
    ledger: Ledger,
}
impl Store {
    pub fn create(path: &Path, key: &[u8; 32], group: Id, genesis: &[u8]) -> Result<Self> {
        let ledger = Ledger::from_genesis_wire(genesis, group)?;
        let journal = Journal::create(path, key, group, genesis, LEGACY)?;
        Ok(Self { journal, ledger })
    }
    pub fn open(path: &Path, key: &[u8; 32], group: Id) -> Result<Self> {
        let (journal, ledger) = Journal::open(
            path,
            key,
            group,
            LEGACY,
            |genesis| Ok(Ledger::from_genesis_wire(genesis, group)?),
            |ledger, wire| {
                if ledger.ingest_wire(wire)?.status == Status::Duplicate {
                    return Err(StoreError::Corrupt);
                }
                Ok(())
            },
        )?;
        Ok(Self { journal, ledger })
    }
    pub fn ledger(&self) -> Result<&Ledger> {
        self.journal.ready()?;
        Ok(&self.ledger)
    }
    pub fn ingest_wire(&mut self, wire: &[u8]) -> Result<IngestReport> {
        self.journal.ready()?;
        let mut candidate = self.ledger.clone();
        let report = candidate.ingest_wire(wire)?;
        let records = [wire];
        self.journal.append(
            if report.status == Status::Duplicate {
                &[]
            } else {
                &records
            },
            LEGACY.max_records,
        )?;
        self.ledger = candidate;
        Ok(report)
    }
}

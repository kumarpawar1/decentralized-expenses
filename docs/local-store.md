# Encrypted local journal (Phase 2 prototype)

The AGPL-3.0-or-later `expense-store` crate is a device-local, one-group SQLite
adapter for the portable signed ledger. It needs no server, accounts or paid
service. It is not a production database or a release security claim.

## Format v1 and acceptance

- One encrypted canonical signed genesis and authenticated head in metadata;
  one encrypted wire envelope per unique accepted or pending arrival, in
  sequence order. Duplicate and directly invalid messages do not add records.
  Pending events later rejected remain in the journal so replay preserves
  rejected IDs and the same projection.
- Bundled SQLite 3.53.2 via rusqlite 0.40.2 (tested with Rust 1.85.1).
- XChaCha20-Poly1305 (RustCrypto) uses fresh 192-bit OS-random nonces for each
  encryption; associated data binds the format version, externally pinned
  group ID, record type and sequence. A device-local high-entropy 256-bit key
  is supplied by the caller; never use a password, fixed key or signing key.
- The encrypted head commits to the row count and SHA-256 chain over the
  encrypted genesis and ordered ciphertexts. Missing/reordered records,
  substitution with a different valid ciphertext, wrong keys and tampering
  fail closed when opening. SQLite row lengths and ledger event counts are
  bounded. SQLite pages/headers, sequence numbers, sizes, file sizes and timing
  are not encrypted; this is **record encryption, not SQLCipher**.
- A candidate ledger is staged in memory. An IMMEDIATE transaction appends
  its encrypted record and replaces the encrypted head as a unit, using
  DELETE rollback journal and synchronous FULL. In-memory changes become
  visible only after a successful commit. On uncertain commit the handle is
  invalid until reopened. A stale writer is refused if the head has changed.
  Open uses a consistent SQLite read transaction and revalidates the signed
  genesis, every envelope, and the authenticated head before exposing state.
- A file is exclusively created; creation refuses to overwrite an existing
  path. A failed initialization may leave an incomplete file; do not silently
  recreate or overwrite it. Unix creation permissions are 0600. The runtime
  must use an application-private directory and handle all errors, including
  disk full and key loss. An existing handle is a snapshot of its own last
  commit; reopen to observe other writers.

## Format v2: membership-aware epoch journal

`EpochStore` uses the same internal authenticated append-only journal but a
separate SQLite schema version and separate AEAD record tags. Neither format
opens the other, even if an attacker changes the SQLite version integer.
There is no automatic conversion from v1.

- Signed open-epoch events, including pending arrivals, and signed membership
  commits are individually encrypted and replayed in arrival order. Known
  commits without validated inventories freeze authoritative projection
  across restarts. Authenticated membership forks remain frozen across
  restarts; the first fork evidence is journaled even if the membership
  history cap prevents retaining its full snapshot. A failed membership
  write invalidates the current handle; the caller must retain and retry
  the message on reopen before trusting the projection.
- An epoch finalization is one transaction with an encrypted closure header
  (commit ID and exact event count), followed by every signed envelope in
  the closing inventory, followed by replacement of the authenticated head.
  The inventory is verified against the signed digest and causal projection
  before the write; replay revalidates it. An incomplete closure is not
  readable as a valid state. A failed closure leaves the previous pending
  epoch untouched.
- Previously observed signed envelopes omitted from the closure, including
  pending or subsequently rejected arrivals, are retained as audit-only
  quarantine. They are never automatically credited or republished, and the
  same quarantine is derived from encrypted records after restart. A late
  event first received after closure is still rejected, not quarantined.
  Export, explicit corrections and review UX are future work.
- Prototype caps: 200,000 journal records per group, one reserved additional
  record for the first authenticated fork, and 4,096 events / 16 MiB encoded
  envelope bytes per closure. Storage limits can stop progress; no automatic
  compaction, chunked closure or recovery from a closure exceeding the cap.
  Cloning and full replay are not a large-group production design.
- Encryption is local at-rest only. Membership changes do not rotate a group
  content key, and formerly authorized members may retain old data.

## Durable open-epoch outbox (experimental)

The epoch journal now derives the pending delivery queue directly from
accepted records. There is no separate event write followed by a queue write.
Pending events remain in the journal but cannot be sent/acknowledged until
their causal dependencies activate; rejected events are never queued.

- `outbox(sender, recipient, limit)` returns accepted open-epoch envelopes in
  causal activation order, skipping receipts recorded for that exact pair.
  Reading does not remove events; repeat until acknowledged. Requests are
  bounded to 256 events and 1 MiB of envelope bytes. The local scheduler
  must transmit/retry and handle backoff; there is no network loop yet.
- After committing and accepting an event, a receiving store can produce
  `delivery_body(sender, recipient, event)`. The receiving identity signs
  that exact group, membership head, sender, recipient and event ID with
  Ed25519 over a separate domain. The fixed-size signed receipt is parsed
  and verified before `record_delivery_receipt` appends an authenticated
  encrypted journal record. Duplicate receipts are idempotent. A signed
  receipt is a peer's assertion of durability, not proof of disk storage.
- Delivery status is per member-key pair, not per independently registered
  physical device. Receiving and acknowledging require both parties to be
  current members; viewers may receive and acknowledge but cannot edit.
  The transport must authenticate the endpoint, authorize the requested
  pair, supply the caller's own identity, and encrypt messages. Do not send
  the group inventory to former members. Forks, unknown membership or
  unfinalized epochs block queue access. Outbox and receipt creation check
  the persisted journal head for stale handles. The application still
  needs one serialized writer and must discard unsent batches on membership
  changes; no guarantee is possible against revocation unknown offline.
- When a validated closure finalizes, delivery bookkeeping for the closed
  epoch is cleared. Included envelopes remain in the authenticated closure
  and omitted arrivals remain quarantined. Old receipts cannot acknowledge
  new epochs. Use the historical catch-up protocol below for finalized
  inventories; the open-epoch outbox alone cannot synchronize a newly
  joined or out-of-date peer.
- Receipts count toward the existing 200,000-record quota; no compaction
  or receipt batching yet. The receipt tag extends the experimental v2
  journal. Old binaries fail closed on encountering it; no downgrade or
  wire capability negotiation is implemented. No new dependencies.

## Historical catch-up (experimental)

The existing v2 journal already stores each exact finalized inventory.
The store reconstructs a read-only archive indexed by the previous membership
head during authenticated journal replay. No new schema or separate copy on
disk is needed. Staged states share immutable archives via reference counts;
the in-memory typed event archive adds memory overhead.

- An up-to-date replica calls `export_catchup(sender, recipient, previous)`
  for one successive closure. Both identities must be distinct current
  members on an unforked, ready source, and the persisted head is checked
  for stale writers. A requested unknown head is rejected, not substituted
  with a snapshot. Returning no bundle only means the requested head equals
  the source's applied head, not proof it is globally latest.
- The prototype's history-sharing policy is full finalized history for
  current members, **including newly admitted members**. A new member
  must be informed before joining; future per-history access policies would
  require a different financial/bootstrap design. Former members never
  qualify on an up-to-date source. A source unaware of removal cannot
  enforce that revocation. No actual endpoint authentication, historical
  confidentiality or key distribution is implemented yet. Do not send
  bundles over an unencrypted or unauthenticated transport.
- Each bounded bundle carries the canonical signed membership commit and
  the full sorted unique signed event inventory; counts/lengths and
  trailing bytes are checked. Maximum 4,096 events and 16 MiB of envelope
  bytes per closure, plus bounded framing (see MAX_CATCHUP_WIRE_BYTES).
  Structural decoding is not signature verification.
- `apply_catchup(wire)` learns and persists the authenticated membership
  transition first. It then verifies and atomically finalizes the exact
  supplied inventory using the existing ledger: signed seal digest, group,
  epoch, historical roles, event signatures, causal dependencies and
  conserved projection. A valid commit with missing or corrupted inventory
  leaves the receiving ledger frozen across restart. A valid sibling
  freezes the fork even if its inventory is missing. Unknown parents are
  retryable; already finalized identical bundles are idempotent and do not
  add journal rows. Locally observed omitted events remain in quarantine.
- Receiving stores require an independently pinned authenticated genesis;
  the catch-up API never trusts a peer's purported balance snapshot.
  Multiple missed closures are applied one at a time in chain order; after
  restart the persisted applied head is the cursor. The caller must acquire
  the latest authenticated membership commitment and compare the resulting
  head before publishing a caught-up state. A peer can withhold newer
  commits; global freshness and end-to-end session authentication are not
  solved by signed individual packages.
- The complete package must fit in memory; partial downloads are not
  persisted. Chunking, resumable transfer, connection scheduling, fork
  gossip and capability negotiation are still future transport work.
  Sender/recipient identities are an API gate, not a remote access control
  service. Never export raw SQLite files to peers.

## Verification and limitations

Synthetic tests cover restart/replay, pending activation and rejection,
conflict projection, invalid/duplicate arrivals, wrong key/group, ciphertext
modification, deleted and reordered rows, valid ciphertext substitution,
stale writer rejection, transaction failure and abrupt process exit with
committed and deliberately uncommitted database changes. Process exit is
not a physical power-loss or storage hardware test.

A malicious replacement of the *entire* database with a valid earlier
snapshot (or another authentic fork) is not detected without an independent
trusted checkpoint. The store does not defend against an active attacker
with write access to the open database/schema, OS compromise, arbitrary
malicious SQLite binaries, or an attacker who can obtain the storage key.
Never open SQLite files supplied by untrusted peers; ingest bounded signed
wire envelopes instead. The decrypted state lives in process memory;
no claim is made about zeroizing all decrypted application data or OS
swap/crash dumps. The caller owns key lifecycle and clearing its key copies.
No backup/export/import, key wrapping/recovery, multi-group indexing, encrypted
attachments, or group end-to-end encryption is implemented. Format v2
implements experimental dynamic membership persistence, not key management.

Cloning the whole ledger on each ingest and replaying the complete journal
on open favor correctness over performance; this is not yet a production
large-group design. Receipt batching, indexed incremental projection,
authenticated checkpoint strategy, storage quotas, migrations and profiling
are remaining work. Android integration requires a Keystore-wrapped random
key, app-private no-backup directory policy and tests of lifecycle and
process death, FFI and device builds. The CI Android target check compiles
the bundled SQLite C source with Android NDK API 24; it does not link an APK
or exercise runtime behavior. The final protocol and storage version may
change before beta; never use real financial data in these prototypes.

Transport-facing session wrappers are documented in [peer sessions](peer-sessions.md).

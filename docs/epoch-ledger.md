# Epoch-aware financial ledger prototype

This is an experimental integration of the signed membership history with
the financial ledger, with a separate encrypted epoch-aware SQLite adapter
(see [local store](local-store.md)). It does not replace the legacy
epoch-zero ledger or its adapter. No real data, WAN synchronization or
group encryption is authorized.

## Event authorization

The new EpochEvent signs a domain-separated byte representation containing
the exact membership head and canonical event fields (group, epoch, author,
object ID, operation, parents and full payload). The content hash identifies
the event; the bounded wire envelope contains body length, body, SHA-256 ID
and Ed25519 signature. The old Event and Genesis formats are unchanged; old
Event parsing and signing still reject nonzero epochs. EpochEvent uses the
new format **even in epoch zero**; old event IDs and signatures are not
interchangeable, and there is no silent migration.

Before live acceptance the ledger must know an unforked membership history
whose current head equals its applied head. Signature, membership head,
epoch, group, non-viewer author and payload participants are checked against
that epoch's roster. The existing causal parent validation, pending queue,
conflict projection and settlement confirmation rules are reused. Unknown
future or stale epochs are rejected (and should be retained by the transport
or user-facing quarantine layer as appropriate). Removal takes effect upon
learning and validating the new signed membership commit, not across
offline peers that have not yet received it.

## Closing an epoch

The membership owner signs the closing epoch's exact sorted unique financial
event inventory digest. On learning an authenticated membership commit,
the ledger stops publishing authoritative balances or accepting new live
events until the corresponding inventory is verified. Fork detection freezes
both regardless of whether an inventory has been received or finalized.

For each next transition the caller supplies the **full closing-epoch
inventory**, sorted by signed ID. Finalization checks the digest and
every record's signature, group, epoch head and historical membership.
It checks that all parents occur in the sealed base or the submitted
inventory, and replays events in deterministic topological order into a
staged copy of the previous closed ledger. Invalid causal relationships,
missing records and inconsistent financial projections prevent publication.
Both the new applied head and staged history are installed only after
validation. If the membership chain is already further advanced, balances
remain unavailable until all intervening inventories validate.
A caller can retry an incomplete or invalid submission with the proper
inventory; a malicious owner signing an invalid inventory can deny service.

The owner may omit transactions even if another replica accepted them while
offline. Local observations omitted by the signed inventory are reported as
IDs; the application **must preserve their envelope bytes** for review and
possible resubmission as new events where allowed. A stale event arriving
subsequently is rejected without changing balances. This implementation
has a durable quarantine for observed omitted events in the epoch store.
It does not imply
immediate revocation on disconnected replicas.

## Conservative financial rules

- Ordinary edits, deletes and creates cannot modify a sealed expense.
  Explicit signed `CorrectSealed` (kind 6) revisions can replace or void an
  active, single-head finalized expense without altering any earlier
  signed record or inventory. Only a current administrator can correct.
  The first correction must reference the exact sealed head; subsequent
  corrections may reference current-epoch corrections to the same object,
  including multiple concurrent parents for explicit resolution. Legacy
  fixed-roster events refuse this operation, and older epoch implementations
  do not recognize it: feature negotiation is still required before use.
- Correction payloads use the same validated allocations as ordinary
  expenses and must retain the sealed currency. Every prior payer and
  beneficiary must still be a current member; new allocations must also
  use current members. This is intentionally conservative: no correction
  of departed-member allocations, sealed tombstones or already-conflicted
  sealed objects. No multi-party consent or correction reason workflow is
  implemented; current administrators are trusted to make the revision.
- Concurrent correction heads project the exact pre-correction-epoch
  finalized amount until explicitly resolved, even when concurrent merges
  have multiple common ancestors. A signed void is a correction with no
  payload; it removes the expense from current balances but retains the
  historical record. The last finalized projection is separately available
  via `sealed_projection()` when membership is ready. Sealing an unresolved
  conflict retains its fallback but prevents another correction in later
  epochs; the UI must require resolution before closure in a future release.
- Historical participant identities and balances remain in the projection
  after removal. Expense allocations still reference only current members.
  The epoch ledger supports narrowly scoped bilateral settlement signatures
  by a departed writer (last finalized role Admin or Member). Former
  Viewers, unknown identities and currently demoted Viewers cannot sign new
  settlements. The current roster overrides historical roles if present;
  the historical key/role map is derived only from finalized membership
  transitions, never from a fork or unfinalized membership.
- A proposal must name an eligible payer and recipient, with at least one
  currently active writer. The payer signs the exact group, current
  membership head/epoch, unique payment nonce, parties, currency, amount
  and note. A proposal alone has no financial effect. The recipient signs
  a confirmation referencing the exact proposal ID. At confirmation,
  at least one party must still be a current writer, including when a
  pending receipt activates or a closure inventory replays. Repeated
  confirmations of one proposal count only once, including across epochs.
  A stale signed message cannot be silently reinterpreted at a new head.
- This is a payment-recording protocol, not a transfer mechanism or proof
  of bank payment. It deliberately does not cap a payment by a replica's
  transient outstanding balance (which may differ offline); the parties
  must verify the payment itself before signing. Different signed proposals
  representing the same real-world payment are not recognized as duplicates.
  A fresh random payment nonce and UI-level duplicate review remain necessary.
- Former-member settlement authorization does **not** restore membership,
  access to private expense records, or permission to write expenses.
  The network is not implemented: private exchange of only the proposal,
  receipt and authenticated current membership context, authentication,
  abuse/rate limits, key revocation/recovery, and capability negotiation
  with old epoch implementations are still required. Do not send the full
  group inventory or group content keys to former members. The prototype
  retains historical public keys; a compromised former signing key cannot
  be revoked independently yet (recipient confirmation/active counterpart
  remain necessary, but are not a substitute for revocation).
- To preserve the existing financial-engine bounds, at most 100 distinct
  historical participant identities (including removed members), 100,000
  accepted plus pending/rejected financial events in a working ledger, and
  the existing membership/event size constraints are supported. A membership
  transition exceeding the historical identity bound leaves the ledger
  suspended. A production design must expand/compact quota policy with care.
  Staging copies and full inventory replay are not yet profiled on mobile.

## Remaining integration

Epoch events, signed membership changes, exact closure inventories, fork
evidence and quarantine are persisted in the separate epoch-aware journal.
Remaining: rollback/checkpoint and recovery policies, private former-member
settlement exchange and revocation, correction consent/review, wire negotiation,
bounded synchronization and retransmission, group encryption/key rotation,
owner succession, and Android Keystore/FFI remain open. No installable APK
or production security claim.

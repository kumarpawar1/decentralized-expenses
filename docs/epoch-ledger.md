# Epoch-aware financial ledger prototype

This is an experimental **in-memory** integration of the signed membership
history with the financial ledger. It does not replace the legacy epoch-zero
ledger or its SQLite adapter yet. No real data, WAN synchronization or group
encryption is authorized.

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
does not yet persist or expose a durable quarantine. It does not imply
immediate revocation on disconnected replicas.

## Conservative financial rules

- Sealed expenses and tombstones cannot be edited, deleted or recreated at
  the same object ID in later epochs. This deliberately conservative
  first policy avoids a newly admitted writer silently changing historical
  balances. An explicit cross-epoch correction protocol is future work.
- Historical participant identities and balances remain in the projection
  after removal. New expense allocations and new payment proposals may
  reference only current members. A removed participant cannot record a new
  payment without rejoining; a still-authorized recipient may confirm a
  previously sealed payment proposal even after the payer is removed.
  Confirmation remains bound to that exact proposal; repeated confirmations
  across epochs never credit the amount twice. Payments remain external
  claims rather than actual bank transfers.
- To preserve the existing financial-engine bounds, at most 100 distinct
  historical participant identities (including removed members), 100,000
  accepted plus pending/rejected financial events in a working ledger, and
  the existing membership/event size constraints are supported. A membership
  transition exceeding the historical identity bound leaves the ledger
  suspended. A production design must expand/compact quota policy with care.
  Staging copies and full inventory replay are not yet profiled on mobile.

## Remaining integration

Persist epoch events, signed membership changes, exact closure inventories,
fork evidence, missing-data state and quarantine atomically in encrypted
SQLite; provide rollback/checkpoint and recovery policies. The existing
SQLite adapter continues to accept legacy events only. Wire negotiation,
bounded synchronization and retransmission, group encryption/key rotation,
owner succession, and Android Keystore/FFI remain open. No installable APK
or production security claim.

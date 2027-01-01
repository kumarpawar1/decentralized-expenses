# Experimental membership control plane

The Rust `expense-ledger::MembershipHistory` is a separately testable
prototype of signed group-administration history. A separate in-memory epoch-aware financial adapter now integrates it; see [epoch-aware ledger](epoch-ledger.md). It is not yet attached to the SQLite journal. Do not use it to authorize actual
expense synchronization or claim encryption/key revocation.

## Trust assumptions and transitions

The manually authenticated genesis pin remains the group identity. Its
immutable owner key is the sole sequencer for membership changes; ordinary
admins cannot issue membership commits. This is a per-group authority on a
user device, not a central backend or a distributed consensus protocol.
The owner must durably serialize transitions and never sign two different
children of one head. Losing the owner key requires a future recovery or
ownership-transfer protocol. An offline owner cannot finalize invitations.
A compromised owner can deny membership service, authorize an unwanted
join or equivocate; it cannot forge the prospective member's acceptance.

An invitation binds group, exact previous membership head, next epoch,
prospective Ed25519 key and role. The owner signs it, the invitee verifies it
against their independently pinned membership history and signs explicit
acceptance, and the owner signs the final change. The acceptance binds the
invitation bytes *and* owner signature. There is no bearer invitation token
or automatic enrollment; key exchange/QR transport and the consent UI are
future work. The old invitation is invalid after any epoch advance. A
removed key may be re-added with a fresh invitation and acceptance; keys
suspected compromised should not be re-used.

A commit increments the epoch by exactly one, links its parent hash,
commits to a closing-epoch inventory digest, and records one Add, Remove
or SetRole operation. Owner signature, group, ID, parent, epoch, role,
capacity, and admission proofs are verified before mutation. The owner
cannot be removed or demoted. A viewer cannot write; a removed member
cannot pass the current-epoch authorization API. Historical branch
snapshots are retained for audit only, not for fresh writes.

Valid siblings at the same membership parent are evidence of owner
equivocation. Once discovered, both replicas freeze current authorization
and invitations, regardless of arrival order or a previously accepted
descendant. No arbitrary hash tie-break or silent rollback. All valid
known branches and fork evidence are retained subject to bounds. A valid
sibling detected after the history bound still freezes authority, although
its proof cannot be retained in this instance. Missing-parent messages are
retryable and not buffered internally. Before peers learn of a fork they
can have differing views; this protocol cannot prevent temporary
partitions or guarantee progress. Recovery from a fork and durable
fork evidence are future requirements. Do not rebuild from an incomplete
history after a fork.

## Wire and resource limits

Domain-separated canonical fixed-width binary invitation, acceptance,
transition and seal encodings use the existing Ed25519/SHA-256 primitives.
Invitation and commit decoding is bounded to 512 bytes, checks exact length,
tags, valid public keys and canonical re-encoding; commit IDs are verified.
Decode alone is not authentication. Max 100 active members and 1,024
membership commits (all branches combined). Snapshot storage is bounded but
not benchmarked on Android. There is no new dependency.

The closing-epoch seal is SHA-256 over a distinct domain, group ID,
previous membership head, closing epoch, u32 count, and sorted unique
nonzero accepted event IDs (up to 100,000). The owner-signed digest can
detect inventory omission, substitution or reordering. This implementation
only constructs and verifies the digest; it does not validate the inventory
against financial events or make the inventory available.

## Integration gates

The legacy financial ledger still rejects nonzero epochs and uses the
genesis roster. A separate experimental epoch-aware ledger now implements the first fail-closed integration: event
signatures must bind the membership head; closing epochs admit **only**
events in the owner-signed, validated and causally closed inventory, even
if an offline writer had signed a legitimate unsynchronized event earlier.
Unsealed late arrivals must be quarantined and clearly surfaced, not silently
incorporated or deleted. Before accepting a seal, verify every named event,
dependency, historical roster and authorization; missing data must suspend
authoritative balances. A successor epoch may need to reference earlier
expense/settlement events, and removed participants' historical balances
must remain visible without granting new write access. Open balances,
settlement confirmations after removal, and the distinction between identity
and device key require policy and tests.

Persist membership commits, authenticated seals, fork evidence, and
quarantined records atomically with the financial ledger. Add rollback
detection/checkpoint policy, protocol version gating, and per-epoch group
encryption (evaluate audited MLS/OpenMLS) with key distribution and recovery.
Removal cannot erase old data on another device or imply immediate
revocation for isolated peers. No group encryption, transport integration,
Android UI or production security claim is made by this slice.

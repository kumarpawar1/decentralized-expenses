# Experimental Rust signed ledger

This is a fixed-roster, in-memory causal model, not a production security or synchronization protocol.

## Identity and authentication
A caller supplies an Ed25519 signing key. Membership IDs are SHA-256 of a domain label and a raw 32-byte verification key. A group genesis contains a nonce, creator/admin ID and sorted roster with Admin/Member/Viewer roles; the creator signs it and a recipient must pin its expected SHA-256 ID out of band. Keys are checked for weak points and signatures verified strictly using ed25519-dalek. A member can write or resolve any expense in the static group; viewers cannot. No joining, removal, key rotation, recovery or transport encryption is implemented.

## Canonical representation
A temporary versioned binary representation (not final deterministic CBOR) uses distinct ASCII domain labels, fixed-size IDs, signed i64 big-endian amounts, u64 epoch and u16 lengths for UTF-8 strings and sorted collections. Role/kind/payload tags are explicit. SHA-256 of the entire canonical body is the event ID; Ed25519 signs the same bytes. Genesis and event domains are distinct. All signed fields are verified, including notes, allocation maps and parents. Node independently reproduces one genesis, one expense creation, and one settlement proposal and confirmation encoding, digest and deterministic Ed25519 signature. This format is deliberately incompatible with the earlier JSON laboratory. A bounded v1 envelope parser is described below; final wire encoding and migration rules must be reviewed before networking.

## Causality and conflicts
Create has no parents, edit and delete one, resolve at least two pairwise concurrent parents. Parents must be sorted, unique and in the same expense. Unknown parents buffer after authentication; duplicate IDs are idempotent. Ready invalid buffered events and their buffered descendants are excluded. Invalid direct arrivals are not persisted in a rejection map; pending descendants may need retry/eviction policy. When multiple heads exist, project the unique maximal common ancestor, if any, and expose every conflicting head. No unique ancestor means no active amount, not double counting. After an explicit resolution a late competing edit can reopen conflict. Balances are projected from selected active revisions and remain separate by currency.

## Bounds and unresolved risks
100 roster members, 32 parents, 32 KiB canonical event, 16 KiB genesis, 100,000 accepted/pending/rejected IDs, 1,000 pending, 256 events per missing query. These are engineering bounds, not a measured WAN or mobile throughput claim. The naive ancestor walks and pending scan can be expensive in hostile or large graphs; resource exhaustion, durable rejection/eviction, admission fairness, quotas and anti-entropy need more work. Limit exhaustion can prevent convergence until recovery policies are defined. No production network protocol, production persistence/key management, revocation, E2EE, or app UI. A separate experimental encrypted storage adapter and signed settlement records are now implemented. A compromised authorized key can sign malicious but valid expenses. Signatures provide authenticity, not confidentiality or proof of a real purchase. No real financial data.

## Experimental bounded envelope parser
An envelope is a big-endian u32 body length, canonical body, 32-byte ID and 64-byte signature. Decode limits the complete input before allocation, string and item lengths before copying, requires valid UTF-8 and ordered unique maps, exact lowercase hex participant IDs, recognized tags/domain, matching body hash and no trailing data. It requires exact canonical re-encoding. Crucially, structural decoding alone does not authenticate a signature; use Ledger::from_genesis_wire (with a trusted pin) and Ledger::ingest_wire to authenticate before mutating state. The original expense/genesis signed bytes stay unchanged. New settlement tags below extend the experimental format; older readers reject those tags. No network framing or transport service is provided, and this is not yet a final protocol specification or a comprehensive fuzz/security audit.

## Two-party signed settlements

A settlement records a payment already made outside the app; the app does not
move money or verify bank receipts. A payer signs a proposal (kind tag 4, no
parents), and the recipient confirms the exact proposal event ID (kind tag 5,
one parent, no payload). Both must be non-viewer members of the pinned group.
The sender must match the signing author. Exactly one distinct recipient,
positive bounded integer amount, matching allocation totals and supported
currency are required. The proposal's signed payload binds payer, recipient,
amount, currency, note and an application-generated random nonzero payment
nonce in the existing object-ID slot. A proposal alone has no monetary effect.

The signature and canonical shape use the existing bounded envelope. A
confirmation referencing a missing proposal is buffered, then authorized when
the proposal arrives; a different sender, a third party or an expense parent
cannot confirm it. Expense revisions cannot edit or delete settlements, even
if the object IDs collide. A valid confirmation is deterministic for the
proposal and recipient, so duplicates cannot apply the same payment twice.
The proposal content hash, not the nonce alone, identifies the claim.
The projection exposes settlement history separately from expense history;
confirmed payments credit the payer and debit the recipient in their currency,
using the same exact i128 accumulation and conservation checks as expenses.
No local balance-dependent rejection: overpayment can legitimately reverse a
balance and replica arrival order must not decide validity.

No pending proposal cancellation or in-place modification of confirmed
payments is implemented. Both parties can record a new opposite-direction
payment for an actual refund, but this is not a general correction workflow.
The protocol cannot detect two separately signed and confirmed claims for
the same physical payment, prevent colluding members, or prove that money
was transferred. The UI must display proposal details and obtain explicit
recipient approval; a caller must authenticate a proposal before asking
for confirmation. No auto-confirmation. No dynamic membership or key
rotation yet. Old readers cannot merge new settlement events safely; a
version/capability negotiation gate is required before mixed-version sync.

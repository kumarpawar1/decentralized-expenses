# Implementation roadmap
- [x] Phase 1: original reference arithmetic, static membership signed event model, synthetic local transport and actual loopback Iroh proof of concept.
- [ ] Phase 2: Rust workspace; fixed cross-language vectors; exact arithmetic and deterministic projection; property tests and fuzzing; CI gate. Specify canonical wire encoding and limits. Verify toolchain and dependency licenses.
- [ ] Phase 3: native Android Compose and Rust FFI; offline storage and migration; exact/percentage/share/adjustment splits, expense history, settlement events. Emulator build and tests.
- [ ] Phase 4: secure group invitations, authenticated membership and revocation, standardized E2EE candidate, device identity and recovery. Threat-model review and crash/replay tests.
- [ ] Phase 5: Iroh Android binding proof, two-device Wi-Fi and cellular CGNAT tests, relay-off and independent relay fallback; background constraints and battery measurements.
- [ ] Phase 6: optional async mailbox, bounded anti-entropy, attachments, non-English locales, CSV import/export, multi-currency UX and larger workload benchmarks.
- [ ] Phase 7: dependency SBOM, independent security review, reproducible release signing, public beta with explicit safety gates, optional F-Droid distribution.

No real expenses until security and data durability gates pass. No recurring paid infrastructure or billing activation.

Phase 2 first slice: dependency-free Rust minor-unit parsing, exact allocation validation and settlement suggestions plus Node-generated decimal parity vectors. Weighted rounding, canonical protocol serialization, signing and causal projection are separate remaining work; no Android FFI yet.

Phase 2 second slice: all five Rust split methods, exact multi-payer/refund validation, static-roster multi-currency balance projection with i128 accumulator, cross-language tests and minimum-supported-toolchain CI. Remaining: canonical event encoding, signed ledger and causal revision projection, settlement events, currency table expansion, dynamic membership, durable persistence, FFI and fuzzing. Wide single-currency settlement suggestions also preserve i128 balances; recording large suggestions requires separate bounded settlement events.

Phase 2 third slice: Rust fixed-roster signed genesis and event DAG; typed expense revisions, tombstones, explicit conflict resolution, bounded pending queue, deterministic projection and separate currency balances. Original versioned canonical binary bytes have a Node/Rust signature parity fixture. This is not the final interoperable wire encoding and has no decoder or durable outbox. Remaining: final encoding and strict decode, performance and fuzz review, settlement records, dynamic membership, encryption, durability and mobile integration.

Phase 2 fourth slice: bounded experimental binary envelope decoding with explicit authenticated ingest, strict canonical round-trips, truncation/mutation and duplicate field rejection tests. Final wire protocol, persistence, actual transport synchronization and group rekeying remain open.

Phase 2 fifth slice: encrypted SQLite local journal prototype with authenticated
head, atomic acceptance and deterministic replay of signed arrivals, including
pending events. Caller-supplied key and independent group pin; no production
Android Keystore wrapping, backup, rollback-proof trusted checkpoint, migration,
durable outbox, group E2EE or runtime FFI yet. See [local store](local-store.md).

Phase 2 sixth slice: immutable two-party signed settlement proposal and
recipient confirmation, separate history projection, exact per-currency
balance updates, cross-language golden signatures, out-of-order delivery,
replay and encrypted restart coverage. Correction/cancellation UX, version
negotiation, membership and group encryption remain open.

Phase 2 seventh slice: standalone signed membership control plane; owner
serialized epochs, invitation/acceptance/commit signatures, role changes,
removal, historical rosters, fork quarantine and closing-epoch inventory
commitment. Financial event authorization, validation and storage of sealed
inventories, durable fork evidence, key recovery and group encryption remain
separate integration gates. See [membership](membership.md).

Phase 2 eighth slice: in-memory epoch-aware ledger, distinct signed wire
format bound to membership head, validated closure inventory and causal
replay, fail-closed missing-data/fork behavior, stale member rejection,
historical balance preservation and immutable sealed expenses. Next:
encrypted persistence of epoch/membership state and quarantine, correction
and departed-member settlement policies, key rotation and transport.
See [epoch-aware ledger](epoch-ledger.md).

Phase 2 ninth slice: reusable authenticated SQLite journal plus separate
epoch-aware format, atomic multi-record inventory finalization, durable
membership freeze and fork evidence, and encrypted audit-only quarantine of
previously observed omitted records. Explicit resource caps and no v1
migration. Next: correction and departed-member settlement policies, durable
outbox and checkpoint/backup strategy, key rotation and transport. See
[local store](local-store.md).

Phase 2 tenth slice: explicit signed cross-epoch corrections/voids for active,
unambiguous finalized expenses; administrator-only with current participants
and immutable currency, causal resolution with finalized balance fallback,
legacy-kind isolation and encrypted restart coverage. Departed-member
corrections and settlement authorization, consent/review, capability
negotiation, durable outbox and checkpoint/backup remain open.

Phase 2 eleventh slice: bilateral departed-writer settlement authorization,
historical finalized role/key tracking, active-counterparty constraint
including pending receipt activation and sealed replay, and encrypted restart
coverage. No restoration of general write authority. Private settlement
exchange, former-key revocation, duplicate real-world payment review, version
negotiation, durable synchronization queue and key recovery remain open.

Phase 2 twelfth slice: durable open-epoch delivery queue derived from the
encrypted event journal, bounded causal retry batches, recipient-signed
group/head/sender/recipient/event receipts, pair-specific acknowledgement
replay, membership freeze and stale-handle checks. Actual connection
scheduling, backoff, control/closure synchronization, multi-device
identity, private network authorization, E2EE and recovery remain open.

Phase 2 thirteenth slice: historical catch-up from exact finalized journal
inventories; bounded canonical closure packages, signed membership-first
admission, atomic replay, duplicate/resume handling, fork freeze, current
member export authorization and new-member bootstrap. Full history sharing
for current members is the prototype policy. Remaining: authenticated
head exchange, chunked/resumable transport, encrypted peer sessions,
network scheduler, group key management and recovery.

Phase 2 fourteenth slice: transport-neutral mutual membership authentication
using OS-random nonces, role-separated signed transcripts with externally
provided secure-channel binding, authenticated known/applied head claims,
and guarded store operations for membership, catch-up, outbox and receipts.
Reauthentication after membership/checkpoint changes; stale writers and
removed peers blocked. Remaining: actual TLS/QUIC exporter integration,
invitation/bootstrap and version negotiation over transport, chunking,
connection scheduling, E2EE, key recovery and Android runtime.
See [peer sessions](peer-sessions.md).

Phase 2 fifteenth slice: independent Rust Iroh 1.2 QUIC adapter with actual
TLS exporter binding, trusted endpoint/member pins, strict versioned
one-event request/receipt framing, bounded receives, timeout/cancellation
connection close and real relay-disabled loopback tests over encrypted
SQLite journals. No Internet/Android runtime claims. Next: bounded multi-event
replication with resumable historical catch-up, actual interrupted transfer,
invitation and peer address policy, relay/CGNAT experiments and mobile build.
See [Iroh transport](iroh-transport.md).

Phase 2 sixteenth slice: versioned Rust Iroh batch push (32 events/1 MiB)
and authenticated one-closure pull, exact response framing, durable
event/closure-boundary resume with fresh sessions, real disconnect and
truncated-frame tests, and current-member historical access checks. Existing
v1 remains supported. Remaining: automatic scheduling and head/direction
selection, byte-offset chunking, invitation/bootstrap and peer address policy,
WAN/CGNAT and relay testing, Android transport runtime, dependency audit.
See [Iroh transport](iroh-transport.md).

Phase 2 seventeenth slice: isolated v3 automatic head-based selection
(push batch, offer/pull closure, defer) over the existing authenticated
transport, plus caller-driven bounded peer scheduler with local pins,
round-robin dialing, 10s dial deadline, per-peer exponential backoff and
jitter, idle wakeup and status snapshots. No new dependencies. Real
relay-disabled loopback tests cover both catch-up directions and a
three-member delivery plus unreachable peer. Remaining: runtime arbitration
of inbound/outbound work and concurrency, persistent identity/address
configuration and retry policy, byte-offset chunking, invitation/bootstrap,
WAN/CGNAT relay testing, Android runtime and production review.
See [Iroh transport](iroh-transport.md).

Phase 2 eighteenth slice: v4 duplex live batches under one authenticated
connection (individually signed receipts, bounded completion marker),
serialized foreground runtime with deterministic per-pair dialer election,
shutdown cancellation and bounded inbound/outbound attempts; real
three-runtime convergence tests. Local trusted peer pin/address
configuration is encrypted and atomically replaced using existing locked
crypto/tempfile dependencies, separately keyed and bound to local group
and identity. Remaining: application command queue and responsive
local edits while networking, endpoint secret/Android Keystore lifecycle,
invitation bootstrap, relay and WAN/CGNAT verification, offline mailbox,
byte-offset resume, production anti-entropy, admission rate limits,
Android FFI/runtime and UI. See [Iroh transport](iroh-transport.md).

Phase 3 first slice: bounded trusted local application command mailbox for
the foreground actor, including current-group snapshots, signed expense
creation/editing, stale-head and revision guards, exact retry deduplication
and propagation to another live runtime. Full network library Android
ARM64 build gate in CI. Remaining: responsive cancellation/latency policy,
settlement/delete/conflict/membership commands, JNI/Kotlin API and lifecycle,
Android UI, secure endpoint/key storage, invitation and WAN relay testing.
See [Iroh transport](iroh-transport.md).

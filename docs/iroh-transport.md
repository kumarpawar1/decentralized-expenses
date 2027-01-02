# Experimental Rust Iroh transport

The independent `expense-network` Cargo workspace binds the existing signed
membership session and encrypted SQLite journal to real Iroh 1.2.0 QUIC
connections. Iroh's [connection API](https://docs.rs/iroh/1.2.0/iroh/endpoint/struct.Connection.html)
provides the TLS exporter and authenticated remote endpoint ID; the adapter
requires a fully handshaken connection, checks its side and exact versioned
ALPN, and independently derives 32 bytes with label
`EXPORTER-decentralized-expenses-peer-v1` and context equal to the ALPN.
Neither the peer nor the API caller supplies those bytes.

## Scope and trust boundary

The trusted local runtime supplies the expected peer endpoint public key and
member ID mapping (already validated through the pinned membership chain),
the local member signing key, and the store. A discovered address is not a
trusted mapping. Endpoint key provisioning, invitation and device rekeying
are still absent. The application session signs both group/member IDs,
membership heads, fresh nonces and exporter as before. No financial record
is sent until the initiator verifies the responder's proof, which is not
sent until the responder verifies the initiator's. The channel is encrypted
between the two endpoints; this does not implement group encryption or an
offline mailbox.

## Wire v1 (retained for compatibility): a single unidirectional push

- ALPN: `decentralized-expenses/epoch-push/v1`. No 0-RTT.
- Client hello, server hello, client proof, server proof; fixed sizes from the
  ledger crate. Responder verifies client before sending its own proof.
- Client sends big-endian unsigned 32-bit event length, followed by precisely
  that many canonical bytes and stream FIN. Zero length means an empty queue;
  nonzero lengths are capped by the ledger's MAX_EPOCH_EVENT_WIRE_BYTES
  **before** allocation. Receiver rejects incomplete or extra bytes.
- Server validates the event through the session-guarded store and commits
  it before generating its event-specific signed receipt. If the event is
  pending or ineligible for a receipt, this attempt fails without claiming
  successful delivery. Otherwise the server sends exactly one canonical
  receipt and FIN (only FIN for an empty queue).
- Client checks the receipt's event ID and applies it through the guarded
  store (including signature, direction, group/head and stale-writer checks).
  No dequeue until receipt persistence. Duplicate deliveries are safe.
- Each operation has a 30-second async deadline; failure or cancellation
  closes the connection. The deadline bounds network awaits, not synchronous
  SQLite work. Successful connections are owned by the caller, which must
  keep them alive until both ends finish and close them gracefully.

## Wire v2: bounded batch push or one-closure pull

ALPN: `decentralized-expenses/epoch-sync/v2`. The exporter context is this
ALPN, rather than v1's ALPN, so a connection negotiated for one protocol
cannot be used for the other. The same fixed-size mutual authentication
exchange precedes all requests. A caller chooses one operation per
freshly authenticated connection; no automatic role/direction selection.

- **Batch (0x01):** client sends one operation byte, a u32 big-endian event
  count (0–32), and that many u32-length-prefixed nonempty canonical events,
  followed by FIN. Aggregate event bytes are capped at 1 MiB, individual
  events retain their existing wire cap, and repeated event IDs within a batch
  are rejected. The receiver checks the whole bounded frame, including EOF,
  before ingestion. Structural rejection does not mutate the ledger.
  The store admits each event independently (not an atomic batch transaction);
  semantic rejection can leave previously admitted events durable. All
  events must be accepted, not pending, before any receipt is issued.
  Server sends a u32 count and exactly that many fixed-size signed receipts
  in request order, followed by FIN. The sender checks count, IDs and EOF
  before storing receipts; a later invalid signature can leave earlier
  valid receipts durable. An empty batch still requires aligned signed heads.
- **Closure (0x02):** lagging client sends only the operation byte and FIN.
  The ready source selects the single successor of the authenticated
  client's applied head; the request cannot specify some other head.
  Current membership authorization and source readiness are enforced by the
  store. The response is a nonempty u32-length-prefixed closure bundle
  (bounded by MAX_CATCHUP_WIRE_BYTES, roughly 16 MiB plus envelope overhead)
  and FIN. Client requires a complete structurally valid bundle with the
  expected predecessor; the store independently authenticates the
  owner-signed transition and exactly committed event inventory. A valid
  transition with an invalid seal can freeze writes pending a valid retry.
  No receipt is used for a closure: the server's return value means only
  that it served a bundle, not that the recipient saved it.
- Reconnect and authenticate again for each subsequent batch/closure.
  Interrupted batches retry unacknowledged events from the durable queue
  (duplicates do not double count). Interrupted historical transfer restarts
  the whole closure from the last durable applied head. This is
  event/closure-boundary recovery, **not byte-offset resumption**. After
  the heads align, live batches may resume. A removed member cannot request
  further history from an informed source.

The same deadlines and error/cancellation close behavior apply to v2.
Timeouts bound async network awaits, not local synchronous storage work.
The v2 caller still owns connection dialing and graceful shutdown. V3
and the scheduler below add automatic operation selection and bounded dialing.

## Wire v3: automatic operation selection

ALPN: `decentralized-expenses/epoch-auto/v3`. V1 and v2 remain distinct
and unchanged on their own ALPNs. V3 reuses the authenticated v2 BATCH and
CLOSURE framing, including all event, receipt, byte and membership limits.
After each fresh session, the client chooses:

- **Batch:** both authenticated heads are aligned and finalized. Send one
  bounded live batch (even if empty).
- **Offer closure (0x03):** local replica is finalized and the other
  replica's signed applied head is a locally known ancestor. Client sends
  one length-prefixed closure and FIN. Server requires a ready source and
  the exact locally applied predecessor, verifies and durably applies the
  bundle through the store, then sends its new 32-byte applied head and
  FIN. Client checks this head against the offered commit. This is only
  a channel-authenticated progress hint, not a durable signed delivery
  receipt or proof of the other replica's disk; the next signed handshake
  selects whether to retry or advance.
- **Pull closure (0x02):** remote claims a finalized head different from
  local applied head, and the head is unknown locally or known to be
  later in the validated chain. Request its next closure using v2 framing.
  A claim is not proof of freshness or a valid successor; the store must
  verify the owner-signed closure and may reject an incompatible history.
- **Defer (0x04):** neither aligned nor an applicable source can be selected.
  Send operation byte + FIN, receive FIN. No mutation; caller retries later.

Each operation is one authenticated connection and one bounded exchange.
Fresh session mandatory after a membership change. Both sides must be
current known members; unknown and removed member bootstrap is not
implemented. A peer can withhold or lie about its head; no global freshness
or fork resolution is inferred. Live events push from initiator to responder;
both devices must run outbound scheduling to deliver each side's live queue.
No automatic downgrade from v3 to a previous protocol.

## Caller-driven peer scheduler

`PeerScheduler` manages up to 64 explicitly provisioned endpoint/member
pairs; one endpoint per member, no public discovery, duplicate endpoints or
duplicate member IDs. Addresses are routing hints, not identity proofs.
The owning runtime supplies the correct endpoint, signing key and group
store. The scheduler checks local membership before dialing; inbound
`serve_provisioned` rejects unknown transport identities before application
handshake and still requires full membership authentication.

One `run_next_due` call selects at most one due peer using round-robin order,
dials via Iroh (10-second async deadline), runs one v3 operation (30-second
async deadline), and closes after success. No unbounded retry loop. The
caller uses `next_due` to decide when to call again. Each peer has its own
monotonic next-due time, consecutive failure count and last result.
Progress schedules another attempt after 250 ms; empty or deferred
attempts wait 30 seconds plus up to 25% per-peer jitter. Failure uses
2-second exponential backoff with up to 25% noncryptographic per-peer jitter
and a hard 300-second cap. Success resets the failure count.
`notify_local_change` wakes healthy idle/deferred peers without bypassing
failure backoff. Backoff and status are in memory; restart resets them,
not durable acknowledgements or applied heads.

The caller-driven v3 interface remains available. V4 and the foreground
runtime below add symmetric transfer and serialized inbound/outbound
arbitration, while preserving v3 behavior for explicit v3 callers.

## Wire v4: duplex transfer

ALPN: `decentralized-expenses/epoch-duplex/v4`. A new ALPN changes the TLS
exporter context, not the membership or event format. V4 reuses v3
head-based closure offer/pull and defer; these operations terminate after
one exchange. Aligned peers instead exchange up to one bounded batch
(32 events and 1 MiB) in each direction under the same authenticated session:

1. Client opens the first bidirectional stream, performs the existing
   membership handshake and sends a BATCH request. Server durably accepts
   eligible events and returns the exact ordered signed receipts.
2. After serving that batch, server opens a second bidirectional stream
   and sends BATCH (identical count, length and FIN framing). Client checks
   the operation and verifies/admits the events and returns signed receipts.
   No membership changes occur within live batch operations. Each store
   operation still checks the connection-bound authorization, durable head
   and current pair.
3. After durably recording the reverse receipts, server opens one
   unidirectional stream with the fixed completion marker
   `expense-duplex/v4/done` and FIN. Client requires exact marker and EOF
   before reporting successful duplex completion and closing the connection.
   The marker is an authenticated channel signal, not proof of remote disk
   persistence. Signed transaction receipts remain authoritative.

The 30-second operation deadline covers both directions. Retries still
operate at event/closure boundaries. The reverse batch may include a
redundant copy of an event just received in the first batch; duplicates and
pair-specific signed acknowledgements prevent double-counting and eventually
drain the queues. V4 is a distinct protocol, with no automatic downgrade.
Unrecognized operations, invalid frames or interruption abort the session.

## Foreground runtime

`run_foreground` owns exclusive mutable access to the initialized group
store and scheduler for its lifetime. Each provisioned endpoint pair
elects the lexicographically smaller endpoint ID as the initiator;
the other side accepts. An inbound initiator with an ID not strictly
smaller than the local ID is rejected, as are unprovisioned endpoint IDs
and non-v4 ALPN. This imposes a strict order on dial dependencies, avoiding
cycles among cooperating runtimes without a shared server or election
service. Both sides can nevertheless send live expenses in v4.

The runtime selects due outgoing work or incoming connections using async
selection, drives exactly one attempt at a time, and uses the scheduler's
existing per-peer backoff. No unbounded spawned task queue. Inbound QUIC
handshake is bounded at 10 seconds; the session at 30 seconds; after
success, the responder waits up to five seconds for the client to close
the connection, keeping buffered responses alive. Runtime events report
completed inbound/outbound results. Inbound or outbound received progress
wakes healthy idle targets to propagate changes, never bypassing failure
backoff. A supplied shutdown future takes priority over new work and
cancels an in-flight attempt; durable receipt/head state remains. Endpoint
closure stops an idle listener. The host owns endpoint shutdown.

This is a **foreground prototype**, not an Android background service or a
production-ready concurrent networking daemon. An elected initiator has
to be online, with a usable address, and run its schedule; changes on a
listen-only peer wait for its counterpart to dial. With multiple peers,
a busy responder can still cause bounded timeouts (no wait-for cycle is
claimed, not zero contention). Scheduler reconfiguration still requires stopping/restarting the run.
One group store per runtime, no multi-device identities.
No public listener admission/rate-limiting policy, NAT/CGNAT/relay tests,
byte-offset chunking, offline mailbox, global rollback recovery, invitation
bootstrap, anti-entropy inventory reconciliation, Android runtime or
production threat-model audit. Do not expose a public listener or use real
financial data yet.

## Trusted local application commands

`application_commands()` supplies a cloneable client and a single inbox for
`run_with_commands`. The bounded 16-slot queue rejects excess requests
immediately. A snapshot returns the projected balances and expense history,
local identity, applied membership head and peer statuses. Create and edit
commands accept bounded unsigned drafts; the runtime determines the group,
epoch and author, signs and durably ingests through the existing ledger.
The caller supplies a unique stable expense ID, expected membership head and
(for edits) the exact visible parent. Stale membership or ambiguous/stale
revisions are rejected. An identical signed event retried within the same
membership head is idempotent. Dropping a reply before execution cancels the
command; once execution starts it may commit despite cancellation.

Commands are processed between bounded network attempts, not concurrently
with store writes. A response may wait through an active attempt (up to 45
seconds plus synchronous work); this is not yet a responsive Android service.
The host must drop the inbox after permanent shutdown. No delete, settlement,
conflict-resolution or membership command, pagination, FFI or Android UI yet.
The Android ARM64 CI job builds the full Rust network library at API 24;
it is not a JNI link or a device execution test.

## Encrypted trusted peer configuration

The original `peer_config` module saves/loads an independent local file with
XChaCha20-Poly1305 and a fresh OS-random 24-byte nonce per replacement.
The caller supplies a dedicated high-entropy key (not the ledger key) and
independently trusted group ID, local member ID and local endpoint ID as
associated-data context. The encrypted file includes only provisioned
endpoint/member mappings and bounded routing hints, not private keys or
replicated financial data. Successful loading does not make a removed
member authorized; every runtime session verifies current membership.

Configuration accepts up to 64 distinct members/endpoints, at most eight
addresses per endpoint, bounded canonical direct IP addresses, and
credential-free HTTPS relay URL hints. No custom routes, insecure HTTP
relay URLs, duplicate members/endpoints, or self/zero member pins. Files
are at most 512 KiB; wrong keys/context, tamper, oversized or truncated
files fail closed. Save explicitly replaces the file via a same-directory
private temporary file, file sync, atomic rename and Unix directory sync.
Trusted application-private directory and one writer are required. No
rollback prevention, backup/restore protocol, key lifecycle, Android
Keystore wrapping, endpoint secret persistence, or automatic route
provisioning. An error after atomic rename can mean replacement happened.
Adding a relay URL hint does not deploy or activate a relay.

## Verification

Run `cargo +stable test --manifest-path expense-network/Cargo.toml --locked`.
Tests use real relay-disabled, direct-IP loopback endpoints and synthetic
separate encrypted SQLite databases. Tests exercise fresh v1 event transfer, restart, duplicate retry, empty
queues, endpoint/member pin mismatch, exporter separation across two
connections, and authenticated oversized frame rejection. V2 additionally
exercises the batch count limit and causal order across restarts, actual
connection closure after receiver commit but before the sender records
receipts, truncated/oversized/duplicate/trailing frames, reordered valid
receipts, sequential two-epoch catch-up with restart and subsequent live
batch, truncated closure retry, and removal denial. V3 covers automatic
offer/pull/defer followed by live transfer, real scheduled delivery to
two provisioned peers, unreachable-peer backoff with progress to another
peer, and rejection of unprovisioned or removed peers. V4 adds both-direction
live transfer, closure then fresh-session duplex, simultaneous three-member
foreground convergence, idle stop/endpoint closure, and cancellation of a
stalled session without dequeue. Scheduler unit tests cover caps,
duplicate/invalid targets, round-robin selection, bounded backoff, idle
wakeup and success reset. Encrypted peer configuration tests verify
round-trip, nonce freshness, private file permissions on Unix, wrong key/
context and tamper rejection, resource limits and invalid-update preservation. No paid relay or
external account is used. Physical phones and WAN/CGNAT are not tested.

The separate lockfile retains Iroh's Rust 1.91 minimum without changing the
portable Rust 1.85 workspace or its existing Android compilation gate.
Network CI uses stable Rust; the exact lower bound of the complete network
dependency tree has not been tested. Iroh is MIT OR Apache-2.0; this original
adapter is AGPL-3.0-or-later. Full transitive license, vulnerability, and
dependency provenance audit remains a release gate.

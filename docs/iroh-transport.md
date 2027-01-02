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
The caller still owns connection dialing and graceful shutdown. This is
not a complete synchronization protocol: there is no automatic scheduling
or head discovery, byte-offset chunking, rollback recovery, invitation
bootstrap, general-purpose anti-entropy, bandwidth or public listener
admission policy, NAT/relay testing, multi-device routing, Android runtime,
or production threat-model audit. Do not expose a public listener or use
real financial data yet.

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
batch, truncated closure retry, and removal denial. No paid relay or
external account is used. Physical phones and WAN/CGNAT are not tested.

The separate lockfile retains Iroh's Rust 1.91 minimum without changing the
portable Rust 1.85 workspace or its existing Android compilation gate.
Network CI uses stable Rust; the exact lower bound of the complete network
dependency tree has not been tested. Iroh is MIT OR Apache-2.0; this original
adapter is AGPL-3.0-or-later. Full transitive license, vulnerability, and
dependency provenance audit remains a release gate.

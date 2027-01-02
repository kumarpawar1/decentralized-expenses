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

## Wire v1: a single unidirectional push on one bidirectional stream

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

This deliberately small slice is **not** a complete synchronization
protocol. One event per connection is inefficient; mismatched membership
heads refuse live sync rather than automatically exchanging historical
closures. No background scheduling, automatic dialing, bandwidth policy,
discovery, NAT or relay testing, connection admission rate limits, multi-device
routing, Android runtime, storage migration or production threat-model audit.
Do not expose a public listener or use real financial data yet.

## Verification

Run `cargo +stable test --manifest-path expense-network/Cargo.toml --locked`.
Tests use real relay-disabled, direct-IP loopback endpoints and synthetic
separate encrypted SQLite databases. Tests exercise fresh event transfer,
restart, duplicate retry (receiver pre-populated to model a lost receipt),
empty queues, endpoint/member pin mismatch, exporter separation across two
connections, and authenticated oversized frame rejection. No paid relay or
external account is used. Physical phones and WAN/CGNAT are not tested.

The separate lockfile retains Iroh's Rust 1.91 minimum without changing the
portable Rust 1.85 workspace or its existing Android compilation gate.
Network CI uses stable Rust; the exact lower bound of the complete network
dependency tree has not been tested. Iroh is MIT OR Apache-2.0; this original
adapter is AGPL-3.0-or-later. Full transitive license, vulnerability, and
dependency provenance audit remains a release gate.

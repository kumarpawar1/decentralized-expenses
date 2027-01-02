# Application-level peer authentication (experimental)

The Rust prototype now has a transport-neutral session authorization
layer. It is **not a secure channel implementation**. The runtime must first
establish an encrypted connection and independently obtain a 32-byte
connection-specific binding (for example from a TLS exporter, using a
protocol-specific label/context). Do not use a constant, peer-supplied
nonce, endpoint ID or static shared value as the binding. No actual Iroh,
TLS exporter, Android connection or network scheduler is wired here.

## Handshake

1. Each endpoint starts a PeerHandshake from its independently pinned group
   and locally verified membership history. It identifies the intended
   peer, local known and applied heads, initiator/responder role and
   local connection binding. Fresh 256-bit OS-random nonces are generated
   internally; failure aborts the attempt. Both identities must be distinct
   current members of the local unforked history (viewers may receive).
2. Exchange bounded fixed-length hello records. Each side checks the
   expected group, identities, opposite role, its own binding and
   distinct nonce. The transcript is domain-separated, ordered by the two
   roles and hashed with SHA-256. Each endpoint signs the exact transcript
   digest and its own role under another explicit domain with Ed25519.
3. Exchange bounded proof records. Each endpoint verifies the expected
   opposite-role proof against the locally validated peer public key.
   Fresh nonces and transcript binding reject reflected, transplanted and
   previous-attempt proofs. The pending attempt is consumed on completion.
   A connection-specific binding is essential to prevent a relay from
   transplanting the proof between unrelated encrypted connections.
4. The returned process-local AuthenticatedPeer cannot be directly
   constructed or serialized. It is valid only on that connection and
   for the local known/applied heads captured at authentication. Discard
   capabilities on disconnect; reauthenticate after ANY local membership
   or applied head change. No expiry timers, persistent replay cache or
   secure channel implementation are present.

## Store integration

The EpochStore begin/finish APIs check the durable journal head before
issuing an attempt or completing authorization. The peer_* wrappers
recheck the binding, local membership, applied head and stale-writer
status on every call, and derive sender/recipient from the capability
rather than remote-supplied parameters. The raw local store APIs are
trusted-local primitives, not unauthenticated remote handlers.

- When both signed head claims match the local finalized head, open-epoch
  batches, signed events and direction-specific receipts can be exchanged.
  A valid signature authenticates a claim about the peer's state, **not**
  proof of its disk contents or global freshness.
- If heads differ, live event/receipt APIs refuse service. A ready source
  may export one historical closure; a receiver may apply it from a peer
  claiming a ready head. Each closure is still independently verified
  against the pinned ledger. A verified membership commit can also be
  submitted through the session. Changes invalidate the local session;
  reauthenticate and continue sequentially. If an authentic update removes
  either identity, the next authentication fails.
- Both endpoints must already know each other's authorized public keys
  from validated membership history. In particular, an invitation/new
  member bootstrap must exchange the signed membership chain before
  mutual authentication; that bootstrap over a live network is not yet
  implemented. No historical data is offered to an unknown or former
  member. Offline replicas cannot enforce a removal they have not learned.
- The core does not negotiate versions, encrypt messages, authenticate a
  physical device separately from its member key, resolve withheld heads,
  gossip forks on the network, or schedule connection retries. Membership
  signatures and key possession are not protection against compromised
  current signing keys. Channel binding is supplied by the trusted runtime,
  not derived from the hello. Never use this protocol over a cleartext
  connection or treat it as a substitute for TLS/QUIC or group E2EE.

Tests use artificial channel bindings, not real encrypted connections.
No additional dependency package was introduced: the existing getrandom
version is now directly used by the portable ledger to generate challenges.

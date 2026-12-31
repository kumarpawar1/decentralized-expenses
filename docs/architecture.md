# Architecture direction (decision record)
Status: proposed production design; only reference experiments currently implemented.

- Kotlin + Jetpack Compose native UI; Rust portable financial and protocol core with a narrow versioned FFI. Reference Node/Python model remains a regression oracle.
- Exact checked integer minor units with an explicit currency exponent table; immutable signed group-scoped events; causal revisions; deterministic projection and explicit conflicting edits, never silent last-writer-wins for money.
- Local encrypted SQLite, platform-protected device secrets, durable outbox and transactional acceptance. Never accept balances as remotely authoritative.
- Replaceable transport interface: direct Iroh candidate, LAN/file fallback; optional independently operated forwarding and ciphertext store-and-forward. libp2p fallback if Android integration or operations fail. No unconditional public relay dependency.
- Authenticated invitations, distinct device keys, ordered membership epochs, revocation and evaluated standard group encryption (MLS/OpenMLS candidate). Recovery and history access policies are unresolved acceptance gates.
- Relay-off operation is the baseline. If no peers can reach each other and no mailbox is available, synchronization waits. Guaranteed asynchronous delivery requires some reachable storage; zero recurring operator cost is a goal, not a network-wide availability guarantee.
- Scope threat model: untrusted network and relay, replay, tampering, malformed events, member misuse, device loss, offline concurrency and resource abuse. A compromised authorized device can disclose accessible data; removal cannot erase old copies. Metadata privacy, recovery and availability require explicit tests.

No production cryptography, deployment, service signup or payment integration is authorized by this decision record.

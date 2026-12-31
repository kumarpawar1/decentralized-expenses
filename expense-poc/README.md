# Expense protocol prototype — Phase 1 (research checkpoint)
This is a research prototype for a new original local-first multi-user expense-sharing Android application. It contains no production app or APK. Use synthetic data only. No upstream expense-app code is copied. The planned production stack remains Kotlin/Compose + Rust; Node and Python are reference test harnesses.

## Reproduce
From the extracted archive parent directory:
- `cd expense-poc && node --test test/*.test.mjs` (Node 22+; tested 24.24.0)
- `python3 fixtures/verify_arithmetic.py` (Python 3; 2,500 independent allocation vectors)
- `node fixtures/stress.mjs` (100-member / 1,000-event memory-only stress)
- `cd ../expense-iroh-lab && npm ci --ignore-scripts --no-audit --no-fund && npm test` (requires access to npm and supported native binary; verified Linux x64; official Iroh binding 1.2.0 pinned). Both endpoints bind loopback, use minimal preset and disable relays; no external service. No secrets or real expense data required.

The archive excludes node_modules, upstream code archives, and private keys. Keys generated in memory per run. Test results are included. The npm lockfile records package integrity and version. See ../LICENSING.md for open-source license allocation; npm packages remain private to prevent accidental npm publication. Iroh dependencies are identified in its lockfile; native package transitive provenance and vulnerability scans remain outstanding.

## Deliberate limitations
- Node reference, not Rust or Kotlin implementation. No mobile build, SQLite durability or Android Keystore.
- Fixed signed group genesis and static roster, member/viewer gating only. No invitations, revocation, per-device certificates, membership commits, MLS, historical key handling, or key distribution.
- AES-GCM with an ephemeral pre-shared test key: test envelope only, NOT a production security protocol.
- Canonical JSON subset is experimental; production target deterministic CBOR after specification/test review. No canonical format interoperability beyond current test.
- Entire event inventories, in-memory projections, simple pending queue, no production replay storage, no durable outbox, incomplete handling of invalid pending data and storage resource abuse. Snapshot has atomic rename but no fsync crash guarantees. The current 256 KiB batch size requires future chunking; the 1,000-event stress swaps in-memory lists, not network batches.
- No real WAN, NAT traversal, CGNAT, public relay, async mailbox, background execution, battery or recovery end-to-end testing.
- Exact arithmetic supports a small explicit currency subset, not complete ISO currency table. Settlement planning is greedy, not guaranteed mathematically minimal, and settlement recording not yet modeled as a dedicated event.
- Prototype must not store real personal or financial data; do not deploy/run exposed.

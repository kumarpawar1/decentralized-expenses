# Decentralized Expenses
An original open-source, local-first expense-sharing project for families, friends, travel groups and housemates, starting with Android.

**Status: research prototype only. No Android APK or production security. Use synthetic data only.**

## Goals
- Offline creation and editing of shared expenses, exact rounding and balance calculation, flexible splits, settlements and multiple currencies.
- No mandatory accounts, central financial database, paid service or cryptocurrency.
- Direct peer-to-peer sync where possible; optional independently operated encrypted relays/mailboxes for restrictive networks and asynchronous delivery.
- Transparent conflict handling, authenticated group membership and durable local backups.
- Native Android UI; portable financial/protocol core for other platforms later.

## Current implementation
- Rust financial core: exact 64-bit minor units, five split methods, multiple payers, refunds, independent currency balances and wide settlement suggestions.
- Experimental Rust signed ledger: authenticated fixed roster, causal expense revisions, explicit conflicts, bounded pending queue and binary envelope parser with authenticated ingest.
- Signed settlement claims: recipient confirmation required before balances change; separate from expenses.
- Experimental membership control plane: signed invitations, membership epochs, role changes, revocation rules and fork detection.
- Experimental epoch-aware financial ledger: membership-bound events, authenticated epoch seals, stale-member rejection and preserved historical balances; in-memory only.
- Experimental encrypted SQLite journal: transactional local writes, authenticated replay, pending-event recovery and tamper detection.
- Node/Python reference arithmetic and loopback Iroh experiments remain independent regression oracles.

Neither the native application nor production-grade storage/key management, persistent dynamic membership, group encryption or WAN sync are implemented yet.

## Build and test the Rust core
From the repository root with Rust 1.85.1 or later:
- `cargo test --workspace --locked`
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
- `rustup target add aarch64-linux-android && cargo check -p expense-money -p expense-ledger --locked --target aarch64-linux-android` (pure Rust compile check; the SQLite crate additionally requires the Android NDK; see CI)

See [financial core](docs/financial-core.md) and [signed ledger](docs/signed-ledger.md) and [encrypted local store](docs/local-store.md), and [membership control plane](docs/membership.md), and [epoch-aware ledger](docs/epoch-ledger.md).

## Reproduce the baseline
- `cd expense-poc && npm test` (Node 22+)
- From expense-poc: `python3 fixtures/verify_arithmetic.py`; `node fixtures/stress.mjs`
- From expense-iroh-lab: `npm ci --ignore-scripts --no-audit --no-fund && npm test` (Linux x64 tested; loopback, relays disabled)

See [prototype details](expense-poc/README.md), [historical verification](docs/phase-1-verification.md), [architecture](docs/architecture.md), [roadmap](docs/roadmap.md) and [security](SECURITY.md).

## License
Open source: AGPL-3.0-or-later by default, dual MIT/Apache-2.0 for the designated portable financial and protocol reference files, CC BY 4.0 for project documentation. See [LICENSING.md](LICENSING.md). Third-party licenses remain intact.

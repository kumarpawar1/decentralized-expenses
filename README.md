# Decentralized Expenses
An original open-source, local-first expense-sharing project for families, friends, travel groups and housemates, starting with Android.

**Status: research prototype only. No Android APK or production security. Use synthetic data only.**

## Goals
- Offline creation and editing of shared expenses, exact rounding and balance calculation, flexible splits, settlements and multiple currencies.
- No mandatory accounts, central financial database, paid service or cryptocurrency.
- Direct peer-to-peer sync where possible; optional independently operated encrypted relays/mailboxes for restrictive networks and asynchronous delivery.
- Transparent conflict handling, authenticated group membership and durable local backups.
- Native Android UI; portable financial/protocol core for other platforms later.

## Reproduce the baseline
- `cd expense-poc && npm test` (Node 22+)
- From expense-poc: `python3 fixtures/verify_arithmetic.py`; `node fixtures/stress.mjs`
- From expense-iroh-lab: `npm ci --ignore-scripts --no-audit --no-fund && npm test` (Linux x64 tested; loopback, relays disabled)

See [prototype details](expense-poc/README.md), [historical verification](docs/phase-1-verification.md), [architecture](docs/architecture.md), [roadmap](docs/roadmap.md) and [security](SECURITY.md).

## License
Open source: AGPL-3.0-or-later by default, dual MIT/Apache-2.0 for the designated portable financial and protocol reference files, CC BY 4.0 for project documentation. See [LICENSING.md](LICENSING.md). Third-party licenses remain intact.

# Licensing
Project-authored material is licensed as follows:
- Default software license: GNU AGPL-3.0-or-later (LICENSE). This includes application, experimental transport, test harnesses, workflows and future relay software unless specifically marked otherwise.
- The portable protocol and arithmetic reference files `expense-poc/src/money.mjs` and `expense-poc/src/ledger.mjs`: MIT OR Apache-2.0, at the recipient's choice (LICENSES/).
- Project-authored documentation in docs/ and README.md: CC BY 4.0 (LICENSES/). The verification report is a historical record predating the repository.
- Third-party dependencies retain their own licenses. The Iroh lab pins @number0/iroh 1.2.0 (MIT OR Apache-2.0 per npm metadata); platform dependencies are listed in package-lock.json. No dependency binaries or upstream expense-app source are distributed here. A full transitive license and vulnerability review is still required before release.

Future contributions must preserve the applicable license. No trademark license is implied.

The original Rust financial crate in crates/expense-money/ is also MIT OR Apache-2.0, including its synthetic test vectors.

Rust financial-core dependency snapshot: sha2 0.10.9 (MIT OR Apache-2.0) is used for the deterministic tie-break. Its locked transitive packages declare MIT, MIT OR Apache-2.0, or the legacy MIT/Apache-2.0 dual-license notation (Cargo package metadata reviewed). See Cargo.lock; no third-party source is bundled. Full vulnerability and provenance review remains a release gate.

The original Rust protocol crate in crates/expense-ledger/ and its synthetic test vectors are MIT OR Apache-2.0. It uses ed25519-dalek 2.2.0 for Ed25519 signing and strict verification. Its dependencies retain their own licenses; see Cargo.lock. Full transitive security and licensing review remains necessary before release.

The original local storage adapter in `crates/expense-store/` is AGPL-3.0-or-later.
Its direct dependencies are rusqlite 0.40.2 (MIT, bundled SQLite 3.53.2 is public domain
per its upstream source notice), chacha20poly1305 0.10.1 (Apache-2.0 OR MIT),
getrandom 0.2.17 (MIT OR Apache-2.0) and sha2 0.10.9 (MIT OR Apache-2.0).
Locked Cargo metadata inspected for all packages: new dependencies declare
permissive alternatives (MIT, Apache-2.0, BSD; Unicode-3.0 where combined,
and optional platform license alternatives). This is metadata inspection, not
a comprehensive license-text, vulnerability, or release SBOM review.

The original `expense-network/` Rust adapter and tests are AGPL-3.0-or-later.
The independent lockfile pins Iroh 1.2.0 (MIT OR Apache-2.0); dependencies
retain their licenses. This introduces a larger transitive dependency tree;
a comprehensive license-text, security, and SBOM review is still required
before redistribution of a production binary.

The original network runtime and peer configuration adapter remain
AGPL-3.0-or-later. The configuration adapter directly uses packages already
present in the network lockfile: chacha20poly1305 0.10.1 (Apache-2.0 OR MIT),
getrandom 0.2.17 (MIT OR Apache-2.0), and tempfile (MIT OR Apache-2.0).
No new locked third-party packages were introduced by this slice.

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

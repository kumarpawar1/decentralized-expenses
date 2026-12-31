# Licensing
Project-authored material is licensed as follows:
- Default software license: GNU AGPL-3.0-or-later (LICENSE). This includes application, experimental transport, test harnesses, workflows and future relay software unless specifically marked otherwise.
- The portable protocol and arithmetic reference files `expense-poc/src/money.mjs` and `expense-poc/src/ledger.mjs`: MIT OR Apache-2.0, at the recipient's choice (LICENSES/).
- Project-authored documentation in docs/ and README.md: CC BY 4.0 (LICENSES/). The verification report is a historical record predating the repository.
- Third-party dependencies retain their own licenses. The Iroh lab pins @number0/iroh 1.2.0 (MIT OR Apache-2.0 per npm metadata); platform dependencies are listed in package-lock.json. No dependency binaries or upstream expense-app source are distributed here. A full transitive license and vulnerability review is still required before release.

Future contributions must preserve the applicable license. No trademark license is implied.

The original Rust financial crate in crates/expense-money/ is also MIT OR Apache-2.0, including its synthetic test vectors.

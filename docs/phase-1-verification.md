# Decentralized expense project — Phase 1 initiation and verification
**Status: local proof of concept completed; Android and security gates remain open.**

## Scope and decisions
User authorized initiation following the read-only audit. Development was intentionally confined to a private, isolated architecture lab, not a full app or public release. The prior audit recommended a Kotlin/Compose Android UI and Rust core, Iroh with replaceable transport, exact arithmetic, signed causal event history, explicit financial conflicts and optional mailboxes. The lab uses Node.js 24.24.0 and Python 3.12.16 because Rust compiler/Cargo, Android SDK/NDK, Gradle and Kotlin tools were not available. This is a reference implementation, not a change to the intended production stack.

Original reference code implements canonical integer minor-unit accounting (limited currency list), five split modes, greedy settlement plan, signed fixed-epoch event ledger, immutable revision conflict projection, encrypted experimental snapshot and local connection transfer. It is not production-ready or suitable for real data. No third-party expense source was copied. The Iroh native dependency is pinned at @number0/iroh 1.2.0; its npm metadata and lockfile identify MIT/Apache-2.0 and platform package licenses. Full dependency provenance/security/licensing assessment remains required. Proposed open-source licence structure has not been applied to a public release.

## Results
| Test | Result | Scope |
|---|---|---|
| Node automated test cases | 25 passed, zero failed/skipped | Reference model |
| Seeded allocation trials | 10,000 passed | Included in one of 25 tests; exact sum and participant ordering |
| Independent Python vs Node arithmetic oracle | 2,500 matched | Integer allocation, positive/negative totals, up to 64-bit bounds |
| Out-of-order/duplicate/invalid events | Passed | Signed group-scoped events; static roster |
| Concurrent edits, late competing revision, edit/delete, 25 permutations | Passed | Explicit common ancestor / resolution in reference |
| Invalid membership, viewer write, context mismatch | Passed | Static membership only, no dynamic revocation |
| Encrypted snapshot restore / wrong key | Passed | Ephemeral synthetic key; not full identity recovery |
| Three peers via encrypted TCP loopback | Passed | Same host |
| Iroh QUIC direct IP, relays disabled | Passed | Official N-API 1.2.0 native package; two local endpoints authenticated; signed ciphertext delivered and resulting projection equal |
| 100 members, 1,000 signed expense events, 2 replicas | Passed | In-memory synthetic replay; zero-sum per currency and identical projection |
| Native Android build and real two-device WAN tests | Not run | Required |
| MLS/OpenMLS and dynamic membership ordering | Not run | Required |

Stress result on this environment: 994,945 canonical signed-envelope bytes, creation+verification 733 ms, reverse replay 334 ms, projection comparison 182 ms. These are one synthetic run, not Android or network throughput benchmarks. First stress attempt exposed a 16 KiB event limit that rejected a valid 100-member genesis; corrected to a separate bounded 64 KiB genesis limit, then reran tests successfully.

## Iroh networking evidence
Official documentation:
- https://docs.iroh.computer/languages/javascript
- https://docs.iroh.computer/languages/kotlin
- https://docs.iroh.computer/about/faq

The lab installs the pinned package with install scripts disabled in a separate directory; both endpoints use the minimal preset, explicit RelayMode.disabled(), explicit 127.0.0.1 bind addresses, authenticated endpoint identities and the experiment's ALPN. The script asserts the selected path is IP and not relay. No public Iroh relay used, no subscription or service credentials. This validates real local QUIC, not CGNAT or a multi-device Android deployment.

The current official Kotlin guide documents Android arm64/armv7 but indicates that Android bindings must be built from source; the published JVM Maven artifact is not a drop-in Android AAR. That increases Android build-integration effort and must be solved before committing to the production binding. The official npm/native package is used only as a test vehicle.

## Production design remains provisional
- Exact integer ledger: use checked Rust arithmetic, an explicit currency table, canonical ordering, signed full payload and authorization policy.
- Network: direct Iroh first, LAN and encrypted file fallback, independent optional relay/mailbox. No central financial server or paid default. Preserve transport abstraction; libp2p fallback.
- Security: audited MLS candidate, real invitations and device certifications, ordered admin epoch commits, rekeying/revocation, backward/forward history policy, key backup, authenticated genesis and durable deduplication. No claim current AES test envelope or fixed roster satisfies these.
- Storage: encrypted SQLite and Android Keystore, durable outbox, atomic acceptance and bounded anti-entropy. JSON, file snapshots and full inventory comparison are experimental only.
- Scalability: current 100-member stress baseline is not proof of 100,000-event operation or million-user scale.

## Go/no-go
GO for continued isolated technical development and Rust port, not for Android public release or use with actual expenses. Gates: provision compatible Rust + Android NDK/SDK + build system; build iroh-ffi from source for ARM; run two Android emulators then two actual smartphones on Wi-Fi and distinct cellular CGNAT; test relay-off and independent relay fallback; validate Doze/process kill and power; implement and validate MLS group epoch authorization and recovery; cross-check Rust and reference fixtures; verify database crash recovery and fuzz untrusted input. No production service, GitHub repo, paid infrastructure, external synchronization endpoint, or user account created. No APK produced.

## Delivered source
The source archive contains expense-poc (Node and Python reference implementation, tests, stress results) and expense-iroh-lab (pinned N-API lab + package lock + live test output), excluding dependencies and secrets. See expense-poc/README.md for reproduction.

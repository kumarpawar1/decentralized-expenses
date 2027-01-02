// SPDX-License-Identifier: AGPL-3.0-or-later
use ed25519_dalek::SigningKey;
use expense_ledger::*;
use expense_money::{Allocation, Expense};
use expense_network::{
    auto_step, duplex_step, pull_next_closure, push_batch, push_once, receive_once, run_foreground,
    serve_auto, serve_duplex, serve_sync, AutoServed, NetworkError, PeerPin, PeerScheduler,
    PeerTarget, RuntimeEvent, RuntimeStop, Served, SyncStep, ALPN, AUTO_ALPN, DUPLEX_ALPN,
    MAX_BATCH_EVENTS, SYNC_ALPN,
};
use expense_store::EpochStore;
use iroh::{
    endpoint::{presets, Connection},
    Endpoint, EndpointAddr, RelayMode,
};
use tempfile::TempDir;

struct Fixture {
    _dir: TempDir,
    owner: SigningKey,
    member: SigningKey,
    a: EpochStore,
    b: EpochStore,
    group: Id,
    genesis_wire: Vec<u8>,
    event: Id,
}
impl Fixture {
    fn new() -> Self {
        Self::with_extra(None)
    }
    fn with_extra(extra: Option<&SigningKey>) -> Self {
        let dir = TempDir::new().unwrap();
        let owner = SigningKey::from_bytes(&[1; 32]);
        let member = SigningKey::from_bytes(&[2; 32]);
        let a = Member::from_key(&owner.verifying_key(), Role::Admin);
        let b = Member::from_key(&member.verifying_key(), Role::Member);
        let mut roster =
            std::collections::BTreeMap::from([(a.id(), a.clone()), (b.id(), b.clone())]);
        if let Some(key) = extra {
            let c = Member::from_key(&key.verifying_key(), Role::Member);
            roster.insert(c.id(), c);
        }
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [4; 32],
                owner: a.id(),
                roster,
            },
            &owner,
        )
        .unwrap();
        let group = genesis.id;
        let wire = genesis.to_wire().unwrap();
        let mut left =
            EpochStore::create(&dir.path().join("a.db"), &[41; 32], group, &wire).unwrap();
        let right = EpochStore::create(&dir.path().join("b.db"), &[42; 32], group, &wire).unwrap();
        let event = EpochEvent::sign(
            group,
            EventBody {
                group,
                epoch: 0,
                author: a.id(),
                expense: [9; 32],
                kind: Kind::Create,
                parents: vec![],
                payload: Some(Expense {
                    amount: 125,
                    currency: "EUR".into(),
                    note: "synthetic".into(),
                    paid: Allocation::from([(hex_id(&a.id()), 125)]),
                    shares: Allocation::from([(hex_id(&b.id()), 125)]),
                }),
            },
            &owner,
        )
        .unwrap();
        left.ingest_wire(&event.to_wire().unwrap()).unwrap();
        Self {
            _dir: dir,
            owner,
            member,
            a: left,
            b: right,
            group,
            genesis_wire: wire,
            event: event.id,
        }
    }
}
async fn endpoint() -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .alpns(vec![
            ALPN.to_vec(),
            SYNC_ALPN.to_vec(),
            AUTO_ALPN.to_vec(),
            DUPLEX_ALPN.to_vec(),
        ])
        .bind()
        .await
        .unwrap()
}
async fn pair(a: &Endpoint, b: &Endpoint) -> (Connection, Connection) {
    pair_for(a, b, ALPN).await
}
async fn pair_for(a: &Endpoint, b: &Endpoint, alpn: &[u8]) -> (Connection, Connection) {
    let addr = b
        .bound_sockets()
        .into_iter()
        .find(|x| x.ip().is_loopback())
        .unwrap();
    let target = EndpointAddr::new(b.id()).with_ip_addr(addr);
    let (left, right) = tokio::join!(a.connect(target, alpn), async {
        b.accept().await.unwrap().await.unwrap()
    });
    let left = left.unwrap();
    assert!(left.paths().iter().any(|p| p.is_ip() && p.is_selected()));
    (left, right)
}
fn pin(ep: &Endpoint, key: &SigningKey) -> PeerPin {
    PeerPin {
        endpoint: ep.id(),
        member: member_id(&key.verifying_key().to_bytes()),
    }
}

#[tokio::test]
async fn real_quic_delivery_duplicate_retry_and_empty_queue() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    // Simulate an interrupted delivery: receiver has committed the event, but
    // sender has no receipt. Actual next QUIC session must safely repeat it.
    let queued =
        f.a.outbox(
            member_id(&f.owner.verifying_key().to_bytes()),
            member_id(&f.member.verifying_key().to_bytes()),
            1,
        )
        .unwrap();
    f.b.ingest_wire(&queued[0].wire).unwrap();
    for expected in [Some(f.event), None] {
        let (left, right) = pair(&a, &b).await;
        let (sent, received) = tokio::join!(
            push_once(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
            receive_once(&right, &mut f.b, &f.member, pin(&a, &f.owner)),
        );
        assert_eq!(sent.unwrap(), expected);
        assert_eq!(received.unwrap(), expected);
        left.close(0u32.into(), b"complete");
    }
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    // Restart sender: acknowledgement must still suppress retransmission.
    let mut reopened = EpochStore::open(&f._dir.path().join("a.db"), &[41; 32], f.group).unwrap();
    assert!(reopened
        .outbox(
            member_id(&f.owner.verifying_key().to_bytes()),
            member_id(&f.member.verifying_key().to_bytes()),
            1
        )
        .unwrap()
        .is_empty());
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn endpoint_pin_rejection_and_wrong_member_do_not_deliver() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let wrong = PeerPin {
        endpoint: a.id(),
        member: member_id(&f.member.verifying_key().to_bytes()),
    };
    let (left, right) = pair(&a, &b).await;
    assert_eq!(
        push_once(&left, &mut f.a, &f.owner, wrong).await,
        Err(NetworkError::PeerPin)
    );
    drop(right);
    let (left, right) = pair(&a, &b).await;
    let impostor = SigningKey::from_bytes(&[3; 32]);
    let (sent, received) = tokio::join!(
        push_once(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
        receive_once(&right, &mut f.b, &impostor, pin(&a, &f.owner)),
    );
    assert!(sent.is_err());
    assert!(received.is_err());
    assert_ne!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn tls_exporter_is_shared_only_within_the_same_connection() {
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let (left, right) = pair(&a, &b).await;
    let (next, next_right) = pair(&a, &b).await;
    fn export(c: &Connection) -> [u8; 32] {
        let mut bytes = [0; 32];
        c.export_keying_material(&mut bytes, b"EXPORTER-decentralized-expenses-peer-v1", ALPN)
            .unwrap();
        bytes
    }
    assert_eq!(export(&left), export(&right));
    assert_eq!(export(&next), export(&next_right));
    assert_ne!(export(&left), export(&next));
    left.close(0u32.into(), b"done");
    next.close(0u32.into(), b"done");
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn fresh_event_is_replicated_and_persists_on_receiver_restart() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    assert_ne!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    let (left, right) = pair(&a, &b).await;
    let (sent, received) = tokio::join!(
        push_once(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
        receive_once(&right, &mut f.b, &f.member, pin(&a, &f.owner)),
    );
    assert_eq!(sent.unwrap(), Some(f.event));
    assert_eq!(received.unwrap(), Some(f.event));
    let reopened = EpochStore::open(&f._dir.path().join("b.db"), &[42; 32], f.group).unwrap();
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        reopened.ledger().unwrap().projection().unwrap()
    );
    left.close(0u32.into(), b"done");
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn authenticated_oversized_frame_fails_before_store_mutation() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let (left, right) = pair(&a, &b).await;
    let mut binding = [0; 32];
    left.export_keying_material(
        &mut binding,
        b"EXPORTER-decentralized-expenses-peer-v1",
        ALPN,
    )
    .unwrap();
    let send_bad = async {
        let (mut send, mut recv) = left.open_bi().await.unwrap();
        let h =
            f.a.begin_peer(
                member_id(&f.owner.verifying_key().to_bytes()),
                member_id(&f.member.verifying_key().to_bytes()),
                PeerRole::Initiator,
                binding,
            )
            .unwrap();
        send.write_all(&h.hello_wire().unwrap()).await.unwrap();
        let mut hello = [0; PEER_HELLO_BYTES];
        recv.read_exact(&mut hello).await.unwrap();
        let p = h.prove(&hello, &f.owner).unwrap();
        send.write_all(p.proof_wire()).await.unwrap();
        let mut proof = [0; PEER_PROOF_BYTES];
        recv.read_exact(&mut proof).await.unwrap();
        f.a.finish_peer(p, &proof, binding).unwrap();
        send.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        send.finish().unwrap();
    };
    let (_, received) = tokio::join!(
        send_bad,
        receive_once(&right, &mut f.b, &f.member, pin(&a, &f.owner)),
    );
    assert_eq!(received, Err(NetworkError::Protocol));
    assert_ne!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    tokio::join!(a.close(), b.close());
}

fn append(f: &mut Fixture, head: Id, epoch: u64, expense: Id, parent: Option<Id>) -> EpochEvent {
    let a = member_id(&f.owner.verifying_key().to_bytes());
    let b = member_id(&f.member.verifying_key().to_bytes());
    let event = EpochEvent::sign(
        head,
        EventBody {
            group: f.group,
            epoch,
            author: a,
            expense,
            kind: if parent.is_some() {
                Kind::Edit
            } else {
                Kind::Create
            },
            parents: parent.into_iter().collect(),
            payload: Some(Expense {
                amount: 180,
                currency: "EUR".into(),
                note: "synthetic batch".into(),
                paid: Allocation::from([(hex_id(&a), 180)]),
                shares: Allocation::from([(hex_id(&b), 180)]),
            }),
        },
        &f.owner,
    )
    .unwrap();
    f.a.ingest_wire(&event.to_wire().unwrap()).unwrap();
    event
}

fn queued(f: &mut Fixture) -> Vec<expense_store::QueuedEvent> {
    f.a.outbox(
        member_id(&f.owner.verifying_key().to_bytes()),
        member_id(&f.member.verifying_key().to_bytes()),
        MAX_BATCH_EVENTS,
    )
    .unwrap()
}

async fn batch_pair(f: &mut Fixture, a: &Endpoint, b: &Endpoint) -> Vec<Id> {
    let (left, right) = pair_for(a, b, SYNC_ALPN).await;
    let (sent, received) = tokio::join!(
        push_batch(&left, &mut f.a, &f.owner, pin(b, &f.member)),
        serve_sync(&right, &mut f.b, &f.member, pin(a, &f.owner)),
    );
    let sent = sent.unwrap();
    assert_eq!(received.unwrap(), Served::Batch(sent.clone()));
    left.close(0u32.into(), b"done");
    sent
}

#[tokio::test]
async fn v2_bounded_batch_causal_order_and_restart() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    let parent = f.event;
    let edit = append(&mut f, group, 0, [9; 32], Some(parent));
    // Total 34 events, exceeding one batch's 32-event limit.
    for n in 10..42 {
        append(&mut f, group, 0, [n; 32], None);
    }
    let first = batch_pair(&mut f, &a, &b).await;
    assert_eq!(first.len(), MAX_BATCH_EVENTS);
    assert_eq!(&first[..2], &[parent, edit.id]);
    // Replace both opened stores with persisted journal replays.
    f.a = EpochStore::open(&f._dir.path().join("a.db"), &[41; 32], group).unwrap();
    f.b = EpochStore::open(&f._dir.path().join("b.db"), &[42; 32], group).unwrap();
    let last = batch_pair(&mut f, &a, &b).await;
    assert_eq!(last.len(), 2);
    assert!(batch_pair(&mut f, &a, &b).await.is_empty());
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    tokio::join!(a.close(), b.close());
}

// Manual authenticated client to exercise actual QUIC disconnects and
// malformed requests instead of adding fault injection to production APIs.
async fn raw_client(
    conn: &Connection,
    store: &mut EpochStore,
    owner: &SigningKey,
    member: &SigningKey,
) -> (iroh::endpoint::SendStream, iroh::endpoint::RecvStream) {
    let mut binding = [0; 32];
    conn.export_keying_material(
        &mut binding,
        b"EXPORTER-decentralized-expenses-peer-v1",
        SYNC_ALPN,
    )
    .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let h = store
        .begin_peer(
            member_id(&owner.verifying_key().to_bytes()),
            member_id(&member.verifying_key().to_bytes()),
            PeerRole::Initiator,
            binding,
        )
        .unwrap();
    send.write_all(&h.hello_wire().unwrap()).await.unwrap();
    let mut hello = [0; PEER_HELLO_BYTES];
    recv.read_exact(&mut hello).await.unwrap();
    let p = h.prove(&hello, owner).unwrap();
    send.write_all(p.proof_wire()).await.unwrap();
    let mut proof = [0; PEER_PROOF_BYTES];
    recv.read_exact(&mut proof).await.unwrap();
    store.finish_peer(p, &proof, binding).unwrap();
    (send, recv)
}

#[tokio::test]
async fn v2_disconnect_after_receiver_commit_retries_without_double_counting() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    append(&mut f, group, 0, [10; 32], None);
    let events = queued(&mut f);
    let (left, right) = pair_for(&a, &b, SYNC_ALPN).await;
    let interrupted = async {
        let (mut send, mut recv) = raw_client(&left, &mut f.a, &f.owner, &f.member).await;
        send.write_all(&[1]).await.unwrap();
        send.write_all(&(events.len() as u32).to_be_bytes())
            .await
            .unwrap();
        for e in &events {
            send.write_all(&(e.wire.len() as u32).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&e.wire).await.unwrap();
        }
        send.finish().unwrap();
        let mut count = [0; 4];
        recv.read_exact(&mut count).await.unwrap();
        assert_eq!(u32::from_be_bytes(count), 2);
        // Receiver has committed both, but sender consumes no signed receipt.
        left.close(9u32.into(), b"synthetic disconnect");
    };
    let (_, _) = tokio::join!(
        interrupted,
        serve_sync(&right, &mut f.b, &f.member, pin(&a, &f.owner))
    );
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    f.a = EpochStore::open(&f._dir.path().join("a.db"), &[41; 32], group).unwrap();
    f.b = EpochStore::open(&f._dir.path().join("b.db"), &[42; 32], group).unwrap();
    assert_eq!(queued(&mut f).len(), 2);
    assert_eq!(batch_pair(&mut f, &a, &b).await.len(), 2);
    assert!(batch_pair(&mut f, &a, &b).await.is_empty());
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn v2_malformed_and_truncated_batches_do_not_mutate_receiver() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let events = queued(&mut f);
    for mode in 0..4 {
        let (left, right) = pair_for(&a, &b, SYNC_ALPN).await;
        let malformed = async {
            let (mut send, _recv) = raw_client(&left, &mut f.a, &f.owner, &f.member).await;
            send.write_all(&[1]).await.unwrap();
            match mode {
                0 => send.write_all(&u32::MAX.to_be_bytes()).await.unwrap(),
                1 => {
                    // One valid event but a second frame is missing.
                    send.write_all(&2u32.to_be_bytes()).await.unwrap();
                    send.write_all(&(events[0].wire.len() as u32).to_be_bytes())
                        .await
                        .unwrap();
                    send.write_all(&events[0].wire).await.unwrap();
                }
                2 => {
                    // Duplicated event ID in a single batch.
                    send.write_all(&2u32.to_be_bytes()).await.unwrap();
                    for _ in 0..2 {
                        send.write_all(&(events[0].wire.len() as u32).to_be_bytes())
                            .await
                            .unwrap();
                        send.write_all(&events[0].wire).await.unwrap();
                    }
                }
                _ => {
                    // Extra trailing byte after an empty batch.
                    send.write_all(&0u32.to_be_bytes()).await.unwrap();
                    send.write_all(&[7]).await.unwrap();
                }
            }
            send.finish().unwrap();
        };
        let (_, received) = tokio::join!(
            malformed,
            serve_sync(&right, &mut f.b, &f.member, pin(&a, &f.owner))
        );
        assert!(received.is_err(), "mode {mode}");
        assert_ne!(
            f.a.ledger().unwrap().projection().unwrap(),
            f.b.ledger().unwrap().projection().unwrap()
        );
    }
    assert_eq!(batch_pair(&mut f, &a, &b).await.len(), 1);
    tokio::join!(a.close(), b.close());
}

fn close_epoch(
    f: &mut Fixture,
    previous: Id,
    epoch: u64,
    events: &[EpochEvent],
    action: MembershipAction,
) -> Id {
    let mut ids: Vec<_> = events.iter().map(|e| e.id).collect();
    ids.sort();
    let c = MembershipCommit::sign(
        MembershipBody {
            group: f.group,
            previous,
            epoch: epoch + 1,
            sealed_events: epoch_seal(f.group, previous, epoch, &ids).unwrap(),
            action,
        },
        &f.owner,
    )
    .unwrap();
    let mut sorted = events.to_vec();
    sorted.sort_by_key(|e| e.id);
    f.a.ingest_membership_wire(&c.to_wire().unwrap()).unwrap();
    f.a.finalize(c.id, &sorted).unwrap();
    c.id
}

#[tokio::test]
async fn v2_historical_pull_resumes_from_durable_checkpoint_then_live_batch() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    let member = member_id(&f.member.verifying_key().to_bytes());
    let event = EpochEvent::from_wire(&queued(&mut f)[0].wire).unwrap();
    let first = close_epoch(
        &mut f,
        group,
        0,
        &[event],
        MembershipAction::SetRole {
            member,
            role: Role::Viewer,
        },
    );
    let second = close_epoch(
        &mut f,
        first,
        1,
        &[],
        MembershipAction::SetRole {
            member,
            role: Role::Member,
        },
    );
    let fresh = append(&mut f, second, 2, [10; 32], None);
    // Live transfer refuses mismatched signed heads.
    let (left, right) = pair_for(&a, &b, SYNC_ALPN).await;
    let (sent, received) = tokio::join!(
        push_batch(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
        serve_sync(&right, &mut f.b, &f.member, pin(&a, &f.owner))
    );
    assert!(sent.is_err() && received.is_err());
    // Lagging replica dials the source; one closure per freshly authenticated session.
    for (previous, next) in [(group, first), (first, second)] {
        let (left, right) = pair_for(&b, &a, SYNC_ALPN).await;
        let (pulled, served) = tokio::join!(
            pull_next_closure(&left, &mut f.b, &f.member, pin(&a, &f.owner)),
            serve_sync(&right, &mut f.a, &f.owner, pin(&b, &f.member))
        );
        assert_eq!(pulled.unwrap(), next);
        assert_eq!(served.unwrap(), Served::Closure { previous });
        left.close(0u32.into(), b"done");
        f.b = EpochStore::open(&f._dir.path().join("b.db"), &[42; 32], group).unwrap();
        assert_eq!(f.b.ledger().unwrap().applied_head(), next);
    }
    assert_eq!(batch_pair(&mut f, &a, &b).await, vec![fresh.id]);
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn v2_removed_peer_cannot_pull_history() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    let member = member_id(&f.member.verifying_key().to_bytes());
    let event = EpochEvent::from_wire(&queued(&mut f)[0].wire).unwrap();
    close_epoch(
        &mut f,
        group,
        0,
        &[event],
        MembershipAction::Remove { member },
    );
    let (left, right) = pair_for(&b, &a, SYNC_ALPN).await;
    let (pulled, served) = tokio::join!(
        pull_next_closure(&left, &mut f.b, &f.member, pin(&a, &f.owner)),
        serve_sync(&right, &mut f.a, &f.owner, pin(&b, &f.member))
    );
    assert!(pulled.is_err() && served.is_err());
    assert_eq!(f.b.ledger().unwrap().applied_head(), group);
    tokio::join!(a.close(), b.close());
}

async fn raw_server(
    conn: &Connection,
    store: &mut EpochStore,
    local: &SigningKey,
    remote: &SigningKey,
) -> (
    iroh::endpoint::SendStream,
    iroh::endpoint::RecvStream,
    AuthenticatedPeer,
    Id,
) {
    let mut binding = [0; 32];
    conn.export_keying_material(
        &mut binding,
        b"EXPORTER-decentralized-expenses-peer-v1",
        SYNC_ALPN,
    )
    .unwrap();
    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
    let h = store
        .begin_peer(
            member_id(&local.verifying_key().to_bytes()),
            member_id(&remote.verifying_key().to_bytes()),
            PeerRole::Responder,
            binding,
        )
        .unwrap();
    let mut hello = [0; PEER_HELLO_BYTES];
    recv.read_exact(&mut hello).await.unwrap();
    send.write_all(&h.hello_wire().unwrap()).await.unwrap();
    let p = h.prove(&hello, local).unwrap();
    let mut proof = [0; PEER_PROOF_BYTES];
    recv.read_exact(&mut proof).await.unwrap();
    let own = p.proof_wire().to_vec();
    let peer = store.finish_peer(p, &proof, binding).unwrap();
    send.write_all(&own).await.unwrap();
    (send, recv, peer, binding)
}

#[tokio::test]
async fn v2_interrupted_closure_retries_same_head_without_partial_application() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    let member = member_id(&f.member.verifying_key().to_bytes());
    let event = EpochEvent::from_wire(&queued(&mut f)[0].wire).unwrap();
    let head = close_epoch(
        &mut f,
        group,
        0,
        &[event],
        MembershipAction::SetRole {
            member,
            role: Role::Viewer,
        },
    );
    let (left, right) = pair_for(&b, &a, SYNC_ALPN).await;
    let truncated = async {
        let (mut send, mut recv, peer, binding) =
            raw_server(&right, &mut f.a, &f.owner, &f.member).await;
        assert_eq!(recv.read_to_end(1).await.unwrap(), vec![2]);
        let wire =
            f.a.peer_export_catchup(&peer, binding, peer.remote_applied_head())
                .unwrap()
                .unwrap();
        send.write_all(&(wire.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&wire[..wire.len() / 2]).await.unwrap();
        send.finish().unwrap();
    };
    let (pulled, ()) = tokio::join!(
        pull_next_closure(&left, &mut f.b, &f.member, pin(&a, &f.owner)),
        truncated
    );
    assert!(pulled.is_err());
    f.b = EpochStore::open(&f._dir.path().join("b.db"), &[42; 32], group).unwrap();
    assert_eq!(f.b.ledger().unwrap().applied_head(), group);
    assert_eq!(
        f.b.ledger().unwrap().history().current().unwrap().head,
        group
    );
    let (left, right) = pair_for(&b, &a, SYNC_ALPN).await;
    let (pulled, served) = tokio::join!(
        pull_next_closure(&left, &mut f.b, &f.member, pin(&a, &f.owner)),
        serve_sync(&right, &mut f.a, &f.owner, pin(&b, &f.member))
    );
    assert_eq!(pulled.unwrap(), head);
    assert_eq!(served.unwrap(), Served::Closure { previous: group });
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    left.close(0u32.into(), b"done");
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn v2_reordered_valid_receipts_cannot_dequeue_batch() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    append(&mut f, group, 0, [10; 32], None);
    let (left, right) = pair_for(&a, &b, SYNC_ALPN).await;
    let wrong_order = async {
        let (mut send, mut recv, peer, binding) =
            raw_server(&right, &mut f.b, &f.member, &f.owner).await;
        let mut op = [0; 1];
        recv.read_exact(&mut op).await.unwrap();
        assert_eq!(op, [1]);
        let mut count = [0; 4];
        recv.read_exact(&mut count).await.unwrap();
        assert_eq!(u32::from_be_bytes(count), 2);
        let mut ids = Vec::new();
        for _ in 0..2 {
            let mut size = [0; 4];
            recv.read_exact(&mut size).await.unwrap();
            let mut wire = vec![0; u32::from_be_bytes(size) as usize];
            recv.read_exact(&mut wire).await.unwrap();
            ids.push(EpochEvent::from_wire(&wire).unwrap().id);
            f.b.peer_ingest_event(&peer, binding, &wire).unwrap();
        }
        assert!(recv.read_to_end(0).await.unwrap().is_empty());
        send.write_all(&count).await.unwrap();
        // Both are valid signed receipts, but the wrong positional order.
        for id in ids.into_iter().rev() {
            let body = f.b.peer_delivery_body(&peer, binding, id).unwrap();
            let receipt = DeliveryReceipt::sign(body, &f.member).unwrap();
            send.write_all(&receipt.to_wire().unwrap()).await.unwrap();
        }
        send.finish().unwrap();
    };
    let (sent, ()) = tokio::join!(
        push_batch(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
        wrong_order
    );
    assert_eq!(sent, Err(NetworkError::Protocol));
    assert_eq!(queued(&mut f).len(), 2);
    assert_eq!(batch_pair(&mut f, &a, &b).await.len(), 2);
    assert!(queued(&mut f).is_empty());
    tokio::join!(a.close(), b.close());
}

async fn auto_pair(
    f: &mut Fixture,
    a: &Endpoint,
    b: &Endpoint,
    reverse: bool,
) -> (SyncStep, AutoServed) {
    let (left, right) = if reverse {
        pair_for(b, a, AUTO_ALPN).await
    } else {
        pair_for(a, b, AUTO_ALPN).await
    };
    let (sent, received) = if reverse {
        tokio::join!(
            auto_step(&left, &mut f.b, &f.member, pin(a, &f.owner)),
            serve_auto(&right, &mut f.a, &f.owner, pin(b, &f.member))
        )
    } else {
        tokio::join!(
            auto_step(&left, &mut f.a, &f.owner, pin(b, &f.member)),
            serve_auto(&right, &mut f.b, &f.member, pin(a, &f.owner))
        )
    };
    left.close(0u32.into(), b"done");
    (sent.unwrap(), received.unwrap())
}

#[tokio::test]
async fn v3_ahead_peer_automatically_offers_history_then_pushes_live() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    let member = member_id(&f.member.verifying_key().to_bytes());
    let event = EpochEvent::from_wire(&queued(&mut f)[0].wire).unwrap();
    let first = close_epoch(
        &mut f,
        group,
        0,
        &[event],
        MembershipAction::SetRole {
            member,
            role: Role::Viewer,
        },
    );
    let second = close_epoch(
        &mut f,
        first,
        1,
        &[],
        MembershipAction::SetRole {
            member,
            role: Role::Member,
        },
    );
    let fresh = append(&mut f, second, 2, [10; 32], None);
    for expected in [first, second] {
        assert_eq!(
            auto_pair(&mut f, &a, &b, false).await,
            (
                SyncStep::OfferedClosure(expected),
                AutoServed::ReceivedClosure(expected)
            )
        );
        f.b = EpochStore::open(&f._dir.path().join("b.db"), &[42; 32], group).unwrap();
    }
    assert_eq!(
        auto_pair(&mut f, &a, &b, false).await,
        (
            SyncStep::Batch(vec![fresh.id]),
            AutoServed::Existing(Served::Batch(vec![fresh.id]))
        )
    );
    assert_eq!(
        auto_pair(&mut f, &a, &b, false).await,
        (
            SyncStep::Batch(vec![]),
            AutoServed::Existing(Served::Batch(vec![]))
        )
    );
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn v3_behind_peer_pulls_then_defers_if_remote_is_unfinalized() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    let member = member_id(&f.member.verifying_key().to_bytes());
    let event = EpochEvent::from_wire(&queued(&mut f)[0].wire).unwrap();
    let first = close_epoch(
        &mut f,
        group,
        0,
        &[event],
        MembershipAction::SetRole {
            member,
            role: Role::Viewer,
        },
    );
    assert_eq!(
        auto_pair(&mut f, &a, &b, true).await,
        (
            SyncStep::PulledClosure(first),
            AutoServed::Existing(Served::Closure { previous: group })
        )
    );
    // A knows the next commit but hasn't finalized its inventory.
    let pending = MembershipCommit::sign(
        MembershipBody {
            group,
            previous: first,
            epoch: 2,
            sealed_events: epoch_seal(group, first, 1, &[]).unwrap(),
            action: MembershipAction::SetRole {
                member,
                role: Role::Member,
            },
        },
        &f.owner,
    )
    .unwrap();
    f.a.ingest_membership_wire(&pending.to_wire().unwrap())
        .unwrap();
    assert_eq!(
        auto_pair(&mut f, &a, &b, true).await,
        (SyncStep::Deferred, AutoServed::Deferred)
    );
    assert_eq!(f.b.ledger().unwrap().applied_head(), first);
    f.a.finalize(pending.id, &[]).unwrap();
    assert_eq!(
        auto_pair(&mut f, &a, &b, true).await,
        (
            SyncStep::PulledClosure(pending.id),
            AutoServed::Existing(Served::Closure { previous: first })
        )
    );
    tokio::join!(a.close(), b.close());
}

fn target(ep: &Endpoint, key: &SigningKey) -> PeerTarget {
    let addr = ep
        .bound_sockets()
        .into_iter()
        .find(|x| x.ip().is_loopback())
        .unwrap();
    PeerTarget {
        address: EndpointAddr::new(ep.id()).with_ip_addr(addr),
        member: member_id(&key.verifying_key().to_bytes()),
    }
}

#[tokio::test]
async fn scheduler_dials_two_provisioned_peers_and_tracks_durable_receipts() {
    let third_key = SigningKey::from_bytes(&[3; 32]);
    let mut f = Fixture::with_extra(Some(&third_key));
    let mut third = EpochStore::create(
        &f._dir.path().join("c.db"),
        &[43; 32],
        f.group,
        &f.genesis_wire,
    )
    .unwrap();
    let (a, b, c) = tokio::join!(endpoint(), endpoint(), endpoint());
    let mut driver =
        PeerScheduler::new(vec![target(&b, &f.member), target(&c, &third_key)]).unwrap();
    let responder_b = PeerScheduler::new(vec![target(&a, &f.owner)]).unwrap();
    let responder_c = PeerScheduler::new(vec![target(&a, &f.owner)]).unwrap();
    let (status, received) = tokio::join!(driver.run_next_due(&a, &mut f.a, &f.owner), async {
        let conn = b.accept().await.unwrap().await.unwrap();
        let result = responder_b
            .serve_provisioned(&conn, &mut f.b, &f.member)
            .await;
        conn.closed().await;
        result
    });
    let status = status.unwrap();
    assert_eq!(status.endpoint, b.id());
    assert_eq!(status.last_result, Some(Ok(SyncStep::Batch(vec![f.event]))));
    assert_eq!(
        received.unwrap(),
        AutoServed::Existing(Served::Batch(vec![f.event]))
    );
    let (status, received) = tokio::join!(driver.run_next_due(&a, &mut f.a, &f.owner), async {
        let conn = c.accept().await.unwrap().await.unwrap();
        let result = responder_c
            .serve_provisioned(&conn, &mut third, &third_key)
            .await;
        conn.closed().await;
        result
    });
    let status = status.unwrap();
    assert_eq!(status.endpoint, c.id());
    assert_eq!(status.last_result, Some(Ok(SyncStep::Batch(vec![f.event]))));
    assert_eq!(
        received.unwrap(),
        AutoServed::Existing(Served::Batch(vec![f.event]))
    );
    assert!(driver.statuses().all(|s| s.consecutive_failures == 0));
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        third.ledger().unwrap().projection().unwrap()
    );
    assert!(queued(&mut f).is_empty());
    assert!(f
        .a
        .outbox(
            member_id(&f.owner.verifying_key().to_bytes()),
            member_id(&third_key.verifying_key().to_bytes()),
            1
        )
        .unwrap()
        .is_empty());
    tokio::join!(a.close(), b.close(), c.close());
}

#[tokio::test]
async fn scheduler_rejects_unprovisioned_inbound_and_does_not_dial_removed_member() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let (left, right) = pair_for(&a, &b, AUTO_ALPN).await;
    let responder = PeerScheduler::new(vec![]).unwrap();
    let (sent, received) = tokio::join!(
        auto_step(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
        responder.serve_provisioned(&right, &mut f.b, &f.member)
    );
    assert!(sent.is_err());
    assert_eq!(received, Err(NetworkError::PeerPin));
    let group = f.group;
    let member = member_id(&f.member.verifying_key().to_bytes());
    let event = EpochEvent::from_wire(&queued(&mut f)[0].wire).unwrap();
    close_epoch(
        &mut f,
        group,
        0,
        &[event],
        MembershipAction::Remove { member },
    );
    let mut driver = PeerScheduler::new(vec![target(&b, &f.member)]).unwrap();
    let status = driver.run_next_due(&a, &mut f.a, &f.owner).await.unwrap();
    assert_eq!(status.last_result, Some(Err(NetworkError::PeerPin)));
    assert_eq!(status.consecutive_failures, 1);
    assert!(driver.run_next_due(&a, &mut f.a, &f.owner).await.is_none());
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn scheduler_unreachable_peer_does_not_block_next_due_peer() {
    let extra = SigningKey::from_bytes(&[3; 32]);
    let mut f = Fixture::with_extra(Some(&extra));
    let (a, b) = tokio::join!(endpoint(), endpoint());
    // Known group member but no address/relay/discovery information. The
    // minimal endpoint either fails immediately or hits the bounded dial timeout.
    let unavailable = PeerTarget {
        address: EndpointAddr::new(iroh::SecretKey::from_bytes(&[71; 32]).public()),
        member: member_id(&extra.verifying_key().to_bytes()),
    };
    let offline_endpoint = unavailable.address.id;
    let mut driver = PeerScheduler::new(vec![unavailable, target(&b, &f.member)]).unwrap();
    let fail = driver.run_next_due(&a, &mut f.a, &f.owner).await.unwrap();
    assert_eq!(fail.endpoint, offline_endpoint);
    assert!(matches!(
        fail.last_result,
        Some(Err(NetworkError::Transport | NetworkError::Deadline))
    ));
    assert_eq!(fail.consecutive_failures, 1);
    let responder = PeerScheduler::new(vec![target(&a, &f.owner)]).unwrap();
    let (status, received) = tokio::join!(driver.run_next_due(&a, &mut f.a, &f.owner), async {
        let conn = b.accept().await.unwrap().await.unwrap();
        let result = responder
            .serve_provisioned(&conn, &mut f.b, &f.member)
            .await;
        conn.closed().await;
        result
    });
    assert_eq!(
        status.unwrap().last_result,
        Some(Ok(SyncStep::Batch(vec![f.event])))
    );
    assert_eq!(
        received.unwrap(),
        AutoServed::Existing(Served::Batch(vec![f.event]))
    );
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    tokio::join!(a.close(), b.close());
}

fn member_expense(
    store: &mut EpochStore,
    group: Id,
    head: Id,
    epoch: u64,
    key: &SigningKey,
    payer_share: Id,
    seed: u8,
) -> Id {
    let author = member_id(&key.verifying_key().to_bytes());
    let event = EpochEvent::sign(
        head,
        EventBody {
            group,
            epoch,
            author,
            expense: [seed; 32],
            kind: Kind::Create,
            parents: vec![],
            payload: Some(Expense {
                amount: 230,
                currency: "EUR".into(),
                note: "synthetic reverse".into(),
                paid: Allocation::from([(hex_id(&author), 230)]),
                shares: Allocation::from([(hex_id(&payer_share), 230)]),
            }),
        },
        key,
    )
    .unwrap();
    store.ingest_wire(&event.to_wire().unwrap()).unwrap();
    event.id
}

#[tokio::test]
async fn v4_duplex_transfers_both_original_expenses_on_one_connection() {
    let mut f = Fixture::new();
    let owner = member_id(&f.owner.verifying_key().to_bytes());
    let member = member_id(&f.member.verifying_key().to_bytes());
    let reverse = member_expense(&mut f.b, f.group, f.group, 0, &f.member, owner, 10);
    let (a, b) = tokio::join!(endpoint(), endpoint());
    // Reverse batch can include a harmless copy of the first direction's
    // event. Durable, pair-scoped receipts suppress retransmission afterward.
    for n in 0..3 {
        let (left, right) = pair_for(&a, &b, DUPLEX_ALPN).await;
        let (client, server) = tokio::join!(
            duplex_step(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
            serve_duplex(&right, &mut f.b, &f.member, pin(&a, &f.owner)),
        );
        let SyncStep::Duplex { sent, received } = client.unwrap() else {
            panic!("expected duplex");
        };
        assert_eq!(
            server.unwrap(),
            AutoServed::Duplex {
                sent: received.clone(),
                received: sent.clone()
            }
        );
        if n == 0 {
            assert!(sent.contains(&f.event));
            assert!(received.contains(&reverse));
            assert_eq!(
                f.a.ledger().unwrap().projection().unwrap(),
                f.b.ledger().unwrap().projection().unwrap()
            );
        }
        if n == 2 {
            assert!(sent.is_empty() && received.is_empty());
        }
        left.close(0u32.into(), b"done");
        f.a = EpochStore::open(&f._dir.path().join("a.db"), &[41; 32], f.group).unwrap();
        f.b = EpochStore::open(&f._dir.path().join("b.db"), &[42; 32], f.group).unwrap();
    }
    assert!(f.a.outbox(owner, member, 1).unwrap().is_empty());
    assert!(f.b.outbox(member, owner, 1).unwrap().is_empty());
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn v4_automatic_closure_then_duplex_does_not_reuse_stale_session() {
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let group = f.group;
    let member = member_id(&f.member.verifying_key().to_bytes());
    let event = EpochEvent::from_wire(&queued(&mut f)[0].wire).unwrap();
    let head = close_epoch(
        &mut f,
        group,
        0,
        &[event],
        MembershipAction::SetRole {
            member,
            role: Role::Admin,
        },
    );
    let fresh = append(&mut f, head, 1, [10; 32], None);
    let (left, right) = pair_for(&a, &b, DUPLEX_ALPN).await;
    let (client, server) = tokio::join!(
        duplex_step(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
        serve_duplex(&right, &mut f.b, &f.member, pin(&a, &f.owner))
    );
    assert_eq!(client.unwrap(), SyncStep::OfferedClosure(head));
    assert_eq!(server.unwrap(), AutoServed::ReceivedClosure(head));
    left.close(0u32.into(), b"done");
    let owner = member_id(&f.owner.verifying_key().to_bytes());
    let reverse = member_expense(&mut f.b, group, head, 1, &f.member, owner, 11);
    let (left, right) = pair_for(&a, &b, DUPLEX_ALPN).await;
    let (client, server) = tokio::join!(
        duplex_step(&left, &mut f.a, &f.owner, pin(&b, &f.member)),
        serve_duplex(&right, &mut f.b, &f.member, pin(&a, &f.owner))
    );
    let SyncStep::Duplex { sent, received } = client.unwrap() else {
        panic!("expected duplex")
    };
    assert!(sent.contains(&fresh.id) && received.contains(&reverse));
    assert_eq!(
        server.unwrap(),
        AutoServed::Duplex {
            sent: received,
            received: sent
        }
    );
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    left.close(0u32.into(), b"done");
    tokio::join!(a.close(), b.close());
}

#[tokio::test]
async fn foreground_three_running_peers_exchange_independent_expenses_without_dial_cycles() {
    use std::{cell::RefCell, collections::BTreeSet, time::Duration};
    let extra = SigningKey::from_bytes(&[3; 32]);
    let mut f = Fixture::with_extra(Some(&extra));
    let mut third = EpochStore::create(
        &f._dir.path().join("c.db"),
        &[43; 32],
        f.group,
        &f.genesis_wire,
    )
    .unwrap();
    let owner = member_id(&f.owner.verifying_key().to_bytes());
    member_expense(&mut f.b, f.group, f.group, 0, &f.member, owner, 10);
    member_expense(&mut third, f.group, f.group, 0, &extra, owner, 11);
    let (a, b, c) = tokio::join!(endpoint(), endpoint(), endpoint());
    let mut sa = PeerScheduler::new(vec![target(&b, &f.member), target(&c, &extra)]).unwrap();
    let mut sb = PeerScheduler::new(vec![target(&a, &f.owner), target(&c, &extra)]).unwrap();
    let mut sc = PeerScheduler::new(vec![target(&a, &f.owner), target(&b, &f.member)]).unwrap();
    let pairs = RefCell::new(BTreeSet::new());
    let observe = |local, event| match event {
        RuntimeEvent::Outbound(status) => {
            assert!(local < status.endpoint);
            if matches!(status.last_result, Some(Ok(SyncStep::Duplex { .. }))) {
                pairs.borrow_mut().insert((local, status.endpoint));
            }
        }
        RuntimeEvent::Inbound {
            endpoint: Some(peer),
            result: Ok(_),
        } => assert!(peer < local),
        _ => {}
    };
    let stop = || async {
        loop {
            if pairs.borrow().len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let ran = tokio::time::timeout(Duration::from_secs(25), async {
        tokio::join!(
            run_foreground(&a, &mut sa, &mut f.a, &f.owner, stop(), |e| observe(
                a.id(),
                e
            )),
            run_foreground(&b, &mut sb, &mut f.b, &f.member, stop(), |e| observe(
                b.id(),
                e
            )),
            run_foreground(&c, &mut sc, &mut third, &extra, stop(), |e| observe(
                c.id(),
                e
            )),
        )
    })
    .await
    .expect("all three elected pairs should complete");
    assert_eq!(
        ran,
        (
            RuntimeStop::Shutdown,
            RuntimeStop::Shutdown,
            RuntimeStop::Shutdown
        )
    );
    assert_eq!(pairs.borrow().len(), 3);
    let p = f.a.ledger().unwrap().projection().unwrap();
    assert_eq!(p, f.b.ledger().unwrap().projection().unwrap());
    assert_eq!(p, third.ledger().unwrap().projection().unwrap());
    tokio::join!(a.close(), b.close(), c.close());
}

#[tokio::test]
async fn foreground_shutdown_and_endpoint_close_while_idle() {
    let mut f = Fixture::new();
    let a = endpoint().await;
    let mut scheduler = PeerScheduler::new(vec![]).unwrap();
    let stopped = run_foreground(&a, &mut scheduler, &mut f.a, &f.owner, async {}, |_| {
        panic!("idle")
    })
    .await;
    assert_eq!(stopped, RuntimeStop::Shutdown);
    let (stopped, ()) = tokio::join!(
        run_foreground(
            &a,
            &mut scheduler,
            &mut f.a,
            &f.owner,
            std::future::pending(),
            |_| panic!("idle")
        ),
        a.close()
    );
    assert_eq!(stopped, RuntimeStop::EndpointClosed);
}

#[tokio::test]
async fn foreground_shutdown_cancels_stalled_authenticated_attempt_without_dequeue() {
    use std::{cell::Cell, time::Duration};
    let mut f = Fixture::new();
    let (a, b) = tokio::join!(endpoint(), endpoint());
    // Make the owner endpoint the elected dialer by swapping physical endpoints.
    let (dialer, listener) = if a.id() < b.id() { (&a, &b) } else { (&b, &a) };
    let mut scheduler = PeerScheduler::new(vec![target(listener, &f.member)]).unwrap();
    let observed = Cell::new(false);
    let stalled = async {
        let conn = listener.accept().await.unwrap().await.unwrap();
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        let mut hello = [0; PEER_HELLO_BYTES];
        recv.read_exact(&mut hello).await.unwrap();
        observed.set(true);
        // Don't send a proof or a receipt. Cancellation must close this conn.
        tokio::time::timeout(Duration::from_secs(3), conn.closed())
            .await
            .expect("shutdown closed stalled session");
    };
    let stop = async {
        while !observed.get() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let (stopped, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            run_foreground(
                dialer,
                &mut scheduler,
                &mut f.a,
                &f.owner,
                stop,
                |_| panic!("cancelled attempt is not reported as success")
            ),
            stalled
        )
    })
    .await
    .unwrap();
    assert_eq!(stopped, RuntimeStop::Shutdown);
    assert_eq!(queued(&mut f).len(), 1);
    tokio::join!(a.close(), b.close());
}

fn command_draft(f: &Fixture) -> expense_network::ExpenseDraft {
    expense_network::ExpenseDraft {
        expected_head: f.group,
        expense: [23; 32],
        parent: None,
        payload: Expense {
            amount: 250,
            currency: "EUR".into(),
            note: "local command".into(),
            paid: Allocation::from([(
                hex_id(&member_id(&f.owner.verifying_key().to_bytes())),
                250,
            )]),
            shares: Allocation::from([(
                hex_id(&member_id(&f.member.verifying_key().to_bytes())),
                250,
            )]),
        },
    }
}

#[tokio::test]
async fn application_commands_validate_retry_edit_and_cancel() {
    use expense_network::{application_commands, run_with_commands, CommandError};
    let mut f = Fixture::new();
    let draft = command_draft(&f);
    let mut canceled = draft.clone();
    canceled.expense = [24; 32];
    let a = endpoint().await;
    let mut scheduler = PeerScheduler::new(vec![]).unwrap();
    let (client, mut inbox) = application_commands();
    drop(client.save_expense(canceled).unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let driver = async {
        let initial = client.snapshot().unwrap().await.unwrap().unwrap();
        assert_eq!(initial.projection.expenses.len(), 1);
        let saved = client
            .save_expense(draft.clone())
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.report.status, Status::Accepted);
        let retry = client
            .save_expense(draft.clone())
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry.event, saved.event);
        assert_eq!(retry.report.status, Status::Duplicate);
        let mut edit = draft.clone();
        edit.parent = Some(saved.event);
        edit.payload.note = "edited".into();
        edit.payload.amount = 300;
        *edit.payload.paid.values_mut().next().unwrap() = 300;
        *edit.payload.shares.values_mut().next().unwrap() = 300;
        let revised = client
            .save_expense(edit.clone())
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(revised.report.status, Status::Accepted);
        edit.payload.note = "stale edit".into();
        assert!(matches!(
            client.save_expense(edit).unwrap().await.unwrap(),
            Err(CommandError::RevisionConflict)
        ));
        let mut stale = draft.clone();
        stale.expected_head = [0; 32];
        assert!(matches!(
            client.save_expense(stale).unwrap().await.unwrap(),
            Err(CommandError::StaleHead)
        ));
        let snapshot = client.snapshot().unwrap().await.unwrap().unwrap();
        assert_eq!(snapshot.projection.expenses.len(), 2);
        assert_eq!(
            snapshot.projection.balances["EUR"][&hex_id(&snapshot.local_member)],
            425
        );
        assert_eq!(
            snapshot.projection.balances["EUR"].values().sum::<i128>(),
            0
        );
        let selected = snapshot
            .projection
            .expenses
            .iter()
            .find(|e| e.id == draft.expense)
            .unwrap();
        assert_eq!(selected.selected, Some(revised.event));
        assert_eq!(selected.payload.as_ref().unwrap().note, "edited");
        stop.send(()).unwrap();
        snapshot.projection
    };
    let (result, projection) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            run_with_commands(
                &a,
                &mut scheduler,
                &mut f.a,
                &f.owner,
                &mut inbox,
                async {
                    let _ = stopped.await;
                },
                |_| panic!("idle")
            ),
            driver
        )
    })
    .await
    .unwrap();
    assert_eq!(result, RuntimeStop::Shutdown);
    assert_eq!(f.a.ledger().unwrap().projection().unwrap(), projection);
    a.close().await;
}

#[test]
fn application_mailbox_is_bounded_and_rejects_oversize() {
    use expense_network::{application_commands, CommandError, COMMAND_CAPACITY};
    let f = Fixture::new();
    let (client, inbox) = application_commands();
    let mut draft = command_draft(&f);
    draft.payload.note = "x".repeat(1025);
    assert!(matches!(
        client.save_expense(draft),
        Err(CommandError::TooLarge)
    ));
    let _queued: Vec<_> = (0..COMMAND_CAPACITY)
        .map(|_| client.snapshot().unwrap())
        .collect();
    assert!(matches!(client.snapshot(), Err(CommandError::QueueFull)));
    drop(inbox);
    assert!(matches!(
        client.snapshot(),
        Err(CommandError::RuntimeClosed)
    ));
}

#[tokio::test]
async fn application_save_propagates_between_live_runtimes() {
    use expense_network::{application_commands, run_with_commands};
    use std::{cell::Cell, time::Duration};
    let mut f = Fixture::new();
    let draft = command_draft(&f);
    let (a, b) = tokio::join!(endpoint(), endpoint());
    let (owner, member) = if a.id() < b.id() { (&a, &b) } else { (&b, &a) };
    let mut sa = PeerScheduler::new(vec![target(member, &f.member)]).unwrap();
    let mut sb = PeerScheduler::new(vec![target(owner, &f.owner)]).unwrap();
    let (ca, mut ia) = application_commands();
    let (cb, mut ib) = application_commands();
    let done = Cell::new(false);
    let stop = || async {
        while !done.get() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let driver = async {
        let saved = ca
            .save_expense(draft.clone())
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.report.status, Status::Accepted);
        loop {
            let other = cb.snapshot().unwrap().await.unwrap().unwrap();
            if other
                .projection
                .expenses
                .iter()
                .any(|e| e.id == draft.expense && e.selected == Some(saved.event))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        done.set(true);
    };
    let (ra, rb, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            run_with_commands(owner, &mut sa, &mut f.a, &f.owner, &mut ia, stop(), |_| {}),
            run_with_commands(
                member,
                &mut sb,
                &mut f.b,
                &f.member,
                &mut ib,
                stop(),
                |_| {}
            ),
            driver
        )
    })
    .await
    .expect("live application command replicated");
    assert_eq!((ra, rb), (RuntimeStop::Shutdown, RuntimeStop::Shutdown));
    assert_eq!(
        f.a.ledger().unwrap().projection().unwrap(),
        f.b.ledger().unwrap().projection().unwrap()
    );
    tokio::join!(a.close(), b.close());
}

// SPDX-License-Identifier: AGPL-3.0-or-later
use ed25519_dalek::SigningKey;
use expense_ledger::*;
use expense_money::{Allocation, Expense};
use expense_network::{push_once, receive_once, NetworkError, PeerPin, ALPN};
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
    event: Id,
}
impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let owner = SigningKey::from_bytes(&[1; 32]);
        let member = SigningKey::from_bytes(&[2; 32]);
        let a = Member::from_key(&owner.verifying_key(), Role::Admin);
        let b = Member::from_key(&member.verifying_key(), Role::Member);
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [4; 32],
                owner: a.id(),
                roster: [(a.id(), a.clone()), (b.id(), b.clone())].into(),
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
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}
async fn pair(a: &Endpoint, b: &Endpoint) -> (Connection, Connection) {
    let addr = b
        .bound_sockets()
        .into_iter()
        .find(|x| x.ip().is_loopback())
        .unwrap();
    let target = EndpointAddr::new(b.id()).with_ip_addr(addr);
    let (left, right) = tokio::join!(a.connect(target, ALPN), async {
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

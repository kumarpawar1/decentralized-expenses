// SPDX-License-Identifier: MIT OR Apache-2.0
use ed25519_dalek::SigningKey;
use expense_ledger::*;

const BINDING: Id = [17; 32]; // Synthetic TLS-exporter stand-in, never production.
struct Fixture {
    a: SigningKey,
    b: SigningKey,
    genesis: Genesis,
}
impl Fixture {
    fn new() -> Self {
        let a = SigningKey::from_bytes(&[1; 32]);
        let b = SigningKey::from_bytes(&[2; 32]);
        let m1 = Member::from_key(&a.verifying_key(), Role::Admin);
        let m2 = Member::from_key(&b.verifying_key(), Role::Viewer);
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [3; 32],
                owner: m1.id(),
                roster: [(m1.id(), m1), (m2.id(), m2)].into(),
            },
            &a,
        )
        .unwrap();
        Self { a, b, genesis }
    }
    fn a(&self) -> Id {
        self.genesis.body.owner
    }
    fn b(&self) -> Id {
        member_id(&self.b.verifying_key().to_bytes())
    }
    fn history(&self) -> MembershipHistory {
        MembershipHistory::new(&self.genesis, self.genesis.id).unwrap()
    }
    fn attempts(&self, h: &MembershipHistory, binding: Id) -> (PeerHandshake, PeerHandshake) {
        let a = PeerHandshake::begin(
            h,
            self.genesis.id,
            self.a(),
            self.b(),
            PeerRole::Initiator,
            binding,
        )
        .unwrap();
        let b = PeerHandshake::begin(
            h,
            self.genesis.id,
            self.b(),
            self.a(),
            PeerRole::Responder,
            binding,
        )
        .unwrap();
        (a, b)
    }
    fn proofs(&self, h: &MembershipHistory, binding: Id) -> (PendingPeerProof, PendingPeerProof) {
        let (a, b) = self.attempts(h, binding);
        let aw = a.hello_wire().unwrap();
        let bw = b.hello_wire().unwrap();
        (
            a.prove(&bw, &self.a).unwrap(),
            b.prove(&aw, &self.b).unwrap(),
        )
    }
}

#[test]
fn mutual_proof_agrees_and_binds_peer_group_and_channel() {
    let f = Fixture::new();
    let h = f.history();
    let (a, b) = f.proofs(&h, BINDING);
    let ap = a.proof_wire().to_vec();
    let bp = b.proof_wire().to_vec();
    assert_eq!(ap.len(), PEER_PROOF_BYTES);
    let a = a.finish(&bp, &h, f.genesis.id, BINDING).unwrap();
    let b = b.finish(&ap, &h, f.genesis.id, BINDING).unwrap();
    assert_eq!(a.transcript_id(), b.transcript_id());
    assert_eq!((a.local(), a.peer_id()), (f.a(), f.b()));
    assert_eq!((b.local(), b.peer_id()), (f.b(), f.a()));
    assert!(a.aligned());
    a.authorize(&h, f.genesis.id, BINDING).unwrap();
    assert!(a.authorize(&h, f.genesis.id, [18; 32]).is_err());
    assert!(a.authorize(&h, [8; 32], BINDING).is_err());
}

#[test]
fn replay_and_reflection_fail_with_fresh_nonces_even_on_same_binding() {
    let f = Fixture::new();
    let h = f.history();
    let (a, b) = f.proofs(&h, BINDING);
    let old = b.proof_wire().to_vec();
    let own = a.proof_wire().to_vec();
    assert!(a.finish(&own, &h, f.genesis.id, BINDING).is_err());
    let (a, b) = f.proofs(&h, BINDING);
    assert_ne!(old, b.proof_wire());
    assert!(a.finish(&old, &h, f.genesis.id, BINDING).is_err());
}

#[test]
fn wrong_role_key_channel_and_mutated_hello_are_rejected() {
    let f = Fixture::new();
    let h = f.history();
    let (a, b) = f.attempts(&h, BINDING);
    let bw = b.hello_wire().unwrap();
    assert_eq!(bw.len(), PEER_HELLO_BYTES);
    assert!(a.prove(&bw, &f.b).is_err());
    let (a, b) = f.attempts(&h, BINDING);
    assert!(a
        .prove(&b.hello_wire().unwrap()[..PEER_HELLO_BYTES - 1], &f.a)
        .is_err());
    let (a, _) = f.attempts(&h, BINDING);
    let (_, b) = f.attempts(&h, [19; 32]);
    assert!(a.prove(&b.hello_wire().unwrap(), &f.a).is_err());
    for offset in [
        PEER_HELLO_BYTES - 7 * 32 - 1, // role
        PEER_HELLO_BYTES - 7 * 32,     // group
        PEER_HELLO_BYTES - 6 * 32,     // peer identity
        PEER_HELLO_BYTES - 5 * 32,     // intended recipient
    ] {
        let (a, b) = f.attempts(&h, BINDING);
        let mut bad = b.hello_wire().unwrap();
        bad[offset] ^= 1;
        assert!(a.prove(&bad, &f.a).is_err());
    }
    let (a, b) = f.attempts(&h, BINDING);
    let aw = a.hello_wire().unwrap();
    let mut bw = b.hello_wire().unwrap();
    // Mutating only the remote claimed applied head changes transcript,
    // but is not proof of the claim itself. The genuine signature must fail.
    let offset = PEER_HELLO_BYTES - 3 * 32;
    bw[offset] ^= 1;
    let ap = a.prove(&bw, &f.a).unwrap();
    let bp = b.prove(&aw, &f.b).unwrap();
    assert!(ap
        .finish(bp.proof_wire(), &h, f.genesis.id, BINDING)
        .is_err());
}

#[test]
fn invalid_membership_and_revocation_invalidate_inflight_and_completed_sessions() {
    let f = Fixture::new();
    let mut h = f.history();
    assert!(PeerHandshake::begin(
        &h,
        f.genesis.id,
        f.a(),
        [8; 32],
        PeerRole::Initiator,
        BINDING
    )
    .is_err());
    assert!(
        PeerHandshake::begin(&h, f.genesis.id, f.a(), f.a(), PeerRole::Initiator, BINDING).is_err()
    );
    assert!(
        PeerHandshake::begin(&h, f.genesis.id, f.a(), f.b(), PeerRole::Initiator, [0; 32]).is_err()
    );
    let (a, b) = f.proofs(&h, BINDING);
    let peer = a.finish(b.proof_wire(), &h, f.genesis.id, BINDING).unwrap();
    let (a, b) = f.proofs(&h, BINDING);
    let remove = MembershipCommit::sign(
        MembershipBody {
            group: f.genesis.id,
            previous: f.genesis.id,
            epoch: 1,
            sealed_events: epoch_seal(f.genesis.id, f.genesis.id, 0, &[]).unwrap(),
            action: MembershipAction::Remove { member: f.b() },
        },
        &f.a,
    )
    .unwrap();
    h.ingest(remove).unwrap();
    assert!(a.finish(b.proof_wire(), &h, f.genesis.id, BINDING).is_err());
    assert!(peer.authorize(&h, f.genesis.id, BINDING).is_err());
    assert!(
        PeerHandshake::begin(&h, f.genesis.id, f.a(), f.b(), PeerRole::Initiator, BINDING).is_err()
    );
}

// SPDX-License-Identifier: MIT OR Apache-2.0
use ed25519_dalek::SigningKey;
use expense_ledger::*;

struct Fixture {
    owner: SigningKey,
    admin: SigningKey,
    joiner: SigningKey,
    genesis: Genesis,
}
fn id(key: &SigningKey) -> Id {
    member_id(&key.verifying_key().to_bytes())
}
impl Fixture {
    fn new() -> Self {
        let owner = SigningKey::from_bytes(&[1; 32]);
        let admin = SigningKey::from_bytes(&[2; 32]);
        let joiner = SigningKey::from_bytes(&[3; 32]);
        let genesis = Genesis::sign(
            GenesisBody {
                nonce: [9; 32],
                owner: id(&owner),
                roster: [
                    (
                        id(&owner),
                        Member::from_key(&owner.verifying_key(), Role::Admin),
                    ),
                    (
                        id(&admin),
                        Member::from_key(&admin.verifying_key(), Role::Admin),
                    ),
                ]
                .into(),
            },
            &owner,
        )
        .unwrap();
        Self {
            owner,
            admin,
            joiner,
            genesis,
        }
    }
    fn history(&self) -> MembershipHistory {
        MembershipHistory::new(&self.genesis, self.genesis.id).unwrap()
    }
    fn body(&self, h: &MembershipHistory, action: MembershipAction) -> MembershipBody {
        let c = h.current().unwrap();
        MembershipBody {
            group: self.genesis.id,
            previous: c.head,
            epoch: c.epoch + 1,
            sealed_events: epoch_seal(self.genesis.id, c.head, c.epoch, &[]).unwrap(),
            action,
        }
    }
    fn change(&self, h: &MembershipHistory, action: MembershipAction) -> MembershipCommit {
        MembershipCommit::sign(self.body(h, action), &self.owner).unwrap()
    }
    fn add(&self, h: &MembershipHistory, role: Role) -> (Invitation, MembershipCommit) {
        let invite = h
            .invite(
                Member::from_key(&self.joiner.verifying_key(), role),
                &self.owner,
            )
            .unwrap();
        let action = h.accept_invitation(&invite, &self.joiner).unwrap();
        (invite, self.change(h, action))
    }
}
#[test]
fn pin_and_three_signed_steps_are_required_for_join() {
    let f = Fixture::new();
    let mut h = f.history();
    assert!(matches!(
        MembershipHistory::new(&f.genesis, [9; 32]),
        Err(LedgerError::InvalidId)
    ));
    let (invite, commit) = f.add(&h, Role::Member);
    assert_eq!(
        Invitation::from_wire(&invite.to_wire().unwrap()).unwrap(),
        invite
    );
    assert_eq!(
        MembershipCommit::from_wire(&commit.to_wire().unwrap()).unwrap(),
        commit
    );
    assert_eq!(h.current().unwrap().epoch, 0);
    assert_eq!(
        h.authorize_current(f.genesis.id, 0, id(&f.joiner)),
        Err(LedgerError::Forbidden)
    );
    assert_eq!(
        h.ingest_wire(&commit.to_wire().unwrap()).unwrap(),
        MembershipStatus::Accepted
    );
    assert_eq!(h.current().unwrap().epoch, 1);
    assert_eq!(
        h.authorize_current(commit.id, 1, id(&f.joiner))
            .unwrap()
            .role,
        Role::Member
    );
    assert_eq!(
        h.ingest(commit.clone()).unwrap(),
        MembershipStatus::Duplicate
    );
    assert_eq!(h.historical(f.genesis.id).unwrap().roster.len(), 2);
    assert_eq!(h.current().unwrap().roster.len(), 3);
    assert_eq!(h.commit(commit.id), Some(&commit));
}
#[test]
fn invalid_invitation_and_acceptance_fail_without_state_change() {
    let f = Fixture::new();
    let mut h = f.history();
    let (invite, commit) = f.add(&h, Role::Member);
    assert_eq!(
        h.accept_invitation(&invite, &f.admin),
        Err(LedgerError::Forbidden)
    );
    let mut changed = invite.clone();
    changed.member.role = Role::Admin;
    assert_eq!(
        h.accept_invitation(&changed, &f.joiner),
        Err(LedgerError::InvalidSignature)
    );
    let mut forged = commit.body.clone();
    if let MembershipAction::Add {
        acceptance_signature,
        ..
    } = &mut forged.action
    {
        acceptance_signature[0] ^= 1;
    }
    assert_eq!(
        h.ingest(MembershipCommit::sign(forged, &f.owner).unwrap()),
        Err(LedgerError::InvalidSignature)
    );
    let mut forged = commit.body.clone();
    if let MembershipAction::Add {
        invitation_signature,
        ..
    } = &mut forged.action
    {
        invitation_signature[0] ^= 1;
    }
    assert_eq!(
        h.ingest(MembershipCommit::sign(forged, &f.owner).unwrap()),
        Err(LedgerError::InvalidSignature)
    );
    assert_eq!(h.current().unwrap().epoch, 0);
    assert_eq!(h.ingest(commit).unwrap(), MembershipStatus::Accepted);
    assert_eq!(
        h.accept_invitation(&invite, &f.joiner),
        Err(LedgerError::StaleMembership)
    );
}
#[test]
fn only_genesis_owner_can_commit_even_if_another_admin_exists() {
    let f = Fixture::new();
    let mut h = f.history();
    let member = Member::from_key(&f.joiner.verifying_key(), Role::Member);
    assert_eq!(h.invite(member, &f.admin), Err(LedgerError::Forbidden));
    let body = f.body(
        &h,
        MembershipAction::Remove {
            member: id(&f.admin),
        },
    );
    assert_eq!(
        h.ingest(MembershipCommit::sign(body, &f.admin).unwrap()),
        Err(LedgerError::InvalidSignature)
    );
    for action in [
        MembershipAction::Remove {
            member: id(&f.owner),
        },
        MembershipAction::SetRole {
            member: id(&f.owner),
            role: Role::Viewer,
        },
    ] {
        assert_eq!(h.ingest(f.change(&h, action)), Err(LedgerError::Forbidden));
    }
    assert_eq!(h.current().unwrap().epoch, 0);
}
#[test]
fn role_changes_and_revocations_preserve_historical_rosters() {
    let f = Fixture::new();
    let mut h = f.history();
    let (_, join) = f.add(&h, Role::Member);
    h.ingest(join.clone()).unwrap();
    let view = f.change(
        &h,
        MembershipAction::SetRole {
            member: id(&f.joiner),
            role: Role::Viewer,
        },
    );
    h.ingest(view.clone()).unwrap();
    assert_eq!(
        h.authorize_current(view.id, 2, id(&f.joiner)),
        Err(LedgerError::Forbidden)
    );
    let remove = f.change(
        &h,
        MembershipAction::Remove {
            member: id(&f.joiner),
        },
    );
    h.ingest(remove.clone()).unwrap();
    assert_eq!(
        h.authorize_current(remove.id, 3, id(&f.joiner)),
        Err(LedgerError::Forbidden)
    );
    assert_eq!(
        h.authorize_current(join.id, 1, id(&f.joiner)),
        Err(LedgerError::StaleMembership)
    );
    assert_eq!(
        h.historical(join.id).unwrap().roster[&id(&f.joiner)].role,
        Role::Member
    );
    assert!(!h.current().unwrap().roster.contains_key(&id(&f.joiner)));
    let (_, rejoin) = f.add(&h, Role::Member);
    h.ingest(rejoin.clone()).unwrap();
    assert_eq!(
        h.authorize_current(rejoin.id, 4, id(&f.joiner))
            .unwrap()
            .role,
        Role::Member
    );
}
#[test]
fn missing_parent_is_retryable_and_cross_group_is_rejected() {
    let f = Fixture::new();
    let mut a = f.history();
    let mut b = f.history();
    let (_, join) = f.add(&a, Role::Member);
    a.ingest(join.clone()).unwrap();
    let remove = f.change(
        &a,
        MembershipAction::Remove {
            member: id(&f.joiner),
        },
    );
    a.ingest(remove.clone()).unwrap();
    assert_eq!(
        b.ingest(remove.clone()),
        Err(LedgerError::MissingMembershipParent)
    );
    assert_eq!(b.current().unwrap().epoch, 0);
    let mut invalid = join.body.clone();
    invalid.group = [8; 32];
    assert_eq!(
        b.ingest(MembershipCommit::sign(invalid, &f.owner).unwrap()),
        Err(LedgerError::WrongGroup)
    );
    b.ingest(join).unwrap();
    b.ingest(remove).unwrap();
    assert_eq!(a.current().unwrap(), b.current().unwrap());
}
#[test]
fn valid_forks_freeze_both_arrival_orders_and_descendants() {
    let f = Fixture::new();
    let mut a = f.history();
    let mut b = f.history();
    let (_, join) = f.add(&a, Role::Member);
    let remove = f.change(
        &a,
        MembershipAction::Remove {
            member: id(&f.admin),
        },
    );
    a.ingest(join.clone()).unwrap();
    let child = f.change(
        &a,
        MembershipAction::SetRole {
            member: id(&f.joiner),
            role: Role::Viewer,
        },
    );
    a.ingest(child.clone()).unwrap();
    // A forged sibling is not proof of equivocation.
    let mut forged = remove.clone();
    forged.signature[0] ^= 1;
    assert_eq!(a.ingest(forged), Err(LedgerError::InvalidSignature));
    assert_eq!(a.current().unwrap().head, child.id);
    assert_eq!(
        a.ingest(remove.clone()).unwrap(),
        MembershipStatus::ForkDetected
    );
    b.ingest(remove).unwrap();
    assert_eq!(b.ingest(join).unwrap(), MembershipStatus::ForkDetected);
    assert_eq!(
        b.ingest(child.clone()).unwrap(),
        MembershipStatus::ForkDetected
    );
    assert_eq!(a.forks(), b.forks());
    for h in [&a, &b] {
        assert_eq!(h.current(), Err(LedgerError::MembershipFork));
        assert_eq!(
            h.authorize_current(child.id, 2, id(&f.owner)),
            Err(LedgerError::MembershipFork)
        );
        assert!(h.historical(child.id).is_some());
        assert_eq!(
            h.invite(
                Member::from_key(&f.joiner.verifying_key(), Role::Admin),
                &f.owner
            ),
            Err(LedgerError::MembershipFork)
        );
    }
}
#[test]
fn signed_epoch_seal_detects_omitted_reordered_or_replayed_ids() {
    let f = Fixture::new();
    let mut h = f.history();
    let mut body = f.body(
        &h,
        MembershipAction::Remove {
            member: id(&f.admin),
        },
    );
    let ids = [[1; 32], [2; 32]];
    body.sealed_events = epoch_seal(body.group, body.previous, 0, &ids).unwrap();
    let commit = MembershipCommit::sign(body, &f.owner).unwrap();
    h.ingest(commit.clone()).unwrap();
    assert_eq!(h.verify_seal(commit.id, &ids), Ok(()));
    assert_eq!(
        h.verify_seal(commit.id, &ids[..1]),
        Err(LedgerError::InvalidId)
    );
    assert!(h.verify_seal(commit.id, &[ids[1], ids[0]]).is_err());
    assert!(h.verify_seal(commit.id, &[ids[0], ids[0]]).is_err());
    assert_ne!(
        epoch_seal(f.genesis.id, f.genesis.id, 0, &ids).unwrap(),
        epoch_seal(f.genesis.id, commit.id, 1, &ids).unwrap()
    );
}
#[test]
fn bounded_wire_parser_rejects_truncation_trailing_unknown_and_tampering() {
    let f = Fixture::new();
    let h = f.history();
    let (invite, commit) = f.add(&h, Role::Member);
    let wire = commit.to_wire().unwrap();
    for n in 0..wire.len() {
        assert!(MembershipCommit::from_wire(&wire[..n]).is_err());
    }
    let mut extra = wire.clone();
    extra.push(0);
    assert!(MembershipCommit::from_wire(&extra).is_err());
    let mut tag = wire.clone();
    tag[b"decentralized-expenses/membership/v1\0".len() + 32 + 32 + 8 + 32] = 255;
    assert!(MembershipCommit::from_wire(&tag).is_err());
    let mut wrong = wire;
    *wrong.last_mut().unwrap() ^= 1;
    let mut h = f.history();
    assert_eq!(h.ingest_wire(&wrong), Err(LedgerError::InvalidSignature));
    assert_eq!(
        MembershipCommit::from_wire(&vec![0; MAX_MEMBERSHIP_WIRE_BYTES + 1]),
        Err(LedgerError::ResourceLimit)
    );
    let inv = invite.to_wire().unwrap();
    for n in 0..inv.len() {
        assert!(Invitation::from_wire(&inv[..n]).is_err());
    }
}
#[test]
fn invitation_cannot_be_replayed_in_later_epoch() {
    let f = Fixture::new();
    let mut h = f.history();
    let (_, join) = f.add(&h, Role::Member);
    let change = f.change(
        &h,
        MembershipAction::Remove {
            member: id(&f.admin),
        },
    );
    h.ingest(change).unwrap();
    let replay = f.change(&h, join.body.action);
    assert_eq!(h.ingest(replay), Err(LedgerError::InvalidSignature));
    assert!(!h.current().unwrap().roster.contains_key(&id(&f.joiner)));
}

#[test]
fn roster_limit_and_weak_keys_fail_closed() {
    let owner = SigningKey::from_bytes(&[1; 32]);
    let mut roster = std::collections::BTreeMap::new();
    for n in 1..=MAX_MEMBERS {
        let k = SigningKey::from_bytes(&[n as u8; 32]);
        let m = Member::from_key(
            &k.verifying_key(),
            if n == 1 { Role::Admin } else { Role::Member },
        );
        roster.insert(m.id(), m);
    }
    let g = Genesis::sign(
        GenesisBody {
            nonce: [7; 32],
            owner: id(&owner),
            roster,
        },
        &owner,
    )
    .unwrap();
    let h = MembershipHistory::new(&g, g.id).unwrap();
    let new = Member::from_key(
        &SigningKey::from_bytes(&[101; 32]).verifying_key(),
        Role::Viewer,
    );
    assert_eq!(h.invite(new, &owner), Err(LedgerError::InvalidMembership));
    let f = Fixture::new();
    let h = f.history();
    let weak = Member {
        key: [0; 32],
        role: Role::Member,
    };
    assert_eq!(
        h.invite(weak, &f.owner),
        Err(LedgerError::InvalidMembership)
    );
}

#[test]
fn replay_of_serialized_fork_proofs_keeps_authorization_frozen() {
    let f = Fixture::new();
    let h = f.history();
    let (_, join) = f.add(&h, Role::Member);
    let remove = f.change(
        &h,
        MembershipAction::Remove {
            member: id(&f.admin),
        },
    );
    let wires = [join.to_wire().unwrap(), remove.to_wire().unwrap()];
    for order in [[0, 1], [1, 0]] {
        let mut recovered = f.history();
        recovered.ingest_wire(&wires[order[0]]).unwrap();
        recovered.ingest_wire(&wires[order[1]]).unwrap();
        assert_eq!(recovered.current(), Err(LedgerError::MembershipFork));
        assert_eq!(recovered.forks().len(), 1);
    }
}

#[test]
fn epoch_number_and_noop_mutations_are_rejected() {
    let f = Fixture::new();
    let mut h = f.history();
    let mut body = f.body(
        &h,
        MembershipAction::Remove {
            member: id(&f.admin),
        },
    );
    body.epoch = 2;
    assert_eq!(
        h.ingest(MembershipCommit::sign(body, &f.owner).unwrap()),
        Err(LedgerError::InvalidEpoch)
    );
    assert_eq!(
        h.ingest(f.change(
            &h,
            MembershipAction::SetRole {
                member: id(&f.admin),
                role: Role::Admin
            }
        )),
        Err(LedgerError::InvalidMembership)
    );
    assert_eq!(
        h.ingest(f.change(
            &h,
            MembershipAction::Remove {
                member: id(&f.joiner)
            }
        )),
        Err(LedgerError::InvalidMembership)
    );
    assert_eq!(h.current().unwrap().head, f.genesis.id);
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! Experimental owner-serialized membership control plane. Deliberately
//! separate from the epoch-zero financial ledger until epoch closure,
//! persistence and encryption integration are verified.
use crate::{
    model::{hash, verify_key, verify_signature},
    *,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_MEMBERSHIP_COMMITS: usize = 1024;
const INVITE_DOMAIN: &[u8] = b"decentralized-expenses/invitation/v1\0";
const ACCEPT_DOMAIN: &[u8] = b"decentralized-expenses/invite-accept/v1\0";
const COMMIT_DOMAIN: &[u8] = b"decentralized-expenses/membership/v1\0";
const SEAL_DOMAIN: &[u8] = b"decentralized-expenses/epoch-seal/v1\0";
pub const MAX_MEMBERSHIP_WIRE_BYTES: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Invitation {
    pub group: Id,
    pub previous: Id,
    pub epoch: u64,
    pub member: Member,
    pub owner_signature: [u8; 64],
}

fn member_bytes(out: &mut Vec<u8>, member: &Member) -> Result<()> {
    verify_key(&member.key)?;
    out.extend(member.key);
    out.push(member.role.code());
    Ok(())
}

impl Invitation {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.epoch == 0 || self.epoch > MAX_MEMBERSHIP_COMMITS as u64 {
            return Err(LedgerError::InvalidEpoch);
        }
        let mut out = INVITE_DOMAIN.to_vec();
        out.extend(self.group);
        out.extend(self.previous);
        out.extend(self.epoch.to_be_bytes());
        member_bytes(&mut out, &self.member)?;
        Ok(out)
    }
    fn acceptance_bytes(&self) -> Result<Vec<u8>> {
        let mut out = ACCEPT_DOMAIN.to_vec();
        out.extend(self.canonical_bytes()?);
        out.extend(self.owner_signature);
        Ok(out)
    }
    /// Structural decode; verify against a pinned MembershipHistory before
    /// displaying or signing an invitation.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MEMBERSHIP_WIRE_BYTES {
            return Err(LedgerError::ResourceLimit);
        }
        let mut input = Input(bytes);
        input.domain(INVITE_DOMAIN)?;
        let invite = Self {
            group: input.array()?,
            previous: input.array()?,
            epoch: u64::from_be_bytes(input.array()?),
            member: input.member()?,
            owner_signature: input.array()?,
        };
        input.finish()?;
        if invite.to_wire()? != bytes {
            return Err(LedgerError::InvalidWire);
        }
        Ok(invite)
    }
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let mut out = self.canonical_bytes()?;
        out.extend(self.owner_signature);
        Ok(out)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MembershipAction {
    Add {
        member: Member,
        invitation_signature: [u8; 64],
        acceptance_signature: [u8; 64],
    },
    Remove {
        member: Id,
    },
    SetRole {
        member: Id,
        role: Role,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembershipBody {
    pub group: Id,
    pub previous: Id,
    /// New epoch. The previous epoch is closed by the signed seal digest.
    pub epoch: u64,
    pub sealed_events: Id,
    pub action: MembershipAction,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembershipCommit {
    pub id: Id,
    pub body: MembershipBody,
    pub signature: [u8; 64],
}

/// Commits to the exact sorted, unique list of admitted financial-event IDs
/// in the closing epoch. This helper does NOT validate those events, causal
/// closure or availability. Integration must perform those checks.
pub fn epoch_seal(group: Id, previous: Id, closing_epoch: u64, ids: &[Id]) -> Result<Id> {
    if ids.len() > MAX_EVENTS {
        return Err(LedgerError::ResourceLimit);
    }
    if ids.windows(2).any(|p| p[0] >= p[1]) || ids.contains(&[0; 32]) {
        return Err(LedgerError::InvalidId);
    }
    let mut h = Sha256::new();
    h.update(SEAL_DOMAIN);
    h.update(group);
    h.update(previous);
    h.update(closing_epoch.to_be_bytes());
    h.update((ids.len() as u32).to_be_bytes());
    for id in ids {
        h.update(id);
    }
    Ok(h.finalize().into())
}

impl MembershipBody {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.epoch == 0 || self.epoch > MAX_MEMBERSHIP_COMMITS as u64 {
            return Err(LedgerError::InvalidEpoch);
        }
        if self.sealed_events == [0; 32] {
            return Err(LedgerError::InvalidId);
        }
        let mut out = COMMIT_DOMAIN.to_vec();
        out.extend(self.group);
        out.extend(self.previous);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.sealed_events);
        match &self.action {
            MembershipAction::Add {
                member,
                invitation_signature,
                acceptance_signature,
            } => {
                out.push(0);
                member_bytes(&mut out, member)?;
                out.extend(invitation_signature);
                out.extend(acceptance_signature);
            }
            MembershipAction::Remove { member } => {
                out.push(1);
                out.extend(member);
            }
            MembershipAction::SetRole { member, role } => {
                out.push(2);
                out.extend(member);
                out.push(role.code());
            }
        }
        Ok(out)
    }
}

impl MembershipCommit {
    pub fn sign(body: MembershipBody, owner: &SigningKey) -> Result<Self> {
        let bytes = body.canonical_bytes()?;
        Ok(Self {
            id: hash(&bytes),
            signature: owner.sign(&bytes).to_bytes(),
            body,
        })
    }
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let mut out = self.body.canonical_bytes()?;
        if hash(&out) != self.id {
            return Err(LedgerError::InvalidId);
        }
        out.extend(self.id);
        out.extend(self.signature);
        Ok(out)
    }
    /// Bounded structural decode. Authentication and state-transition
    /// validation are performed by MembershipHistory::ingest.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MEMBERSHIP_WIRE_BYTES {
            return Err(LedgerError::ResourceLimit);
        }
        let mut input = Input(bytes);
        input.domain(COMMIT_DOMAIN)?;
        let group = input.array()?;
        let previous = input.array()?;
        let epoch = u64::from_be_bytes(input.array()?);
        let sealed_events = input.array()?;
        let action = match input.array::<1>()?[0] {
            0 => MembershipAction::Add {
                member: input.member()?,
                invitation_signature: input.array()?,
                acceptance_signature: input.array()?,
            },
            1 => MembershipAction::Remove {
                member: input.array()?,
            },
            2 => MembershipAction::SetRole {
                member: input.array()?,
                role: input.role()?,
            },
            _ => return Err(LedgerError::InvalidWire),
        };
        let commit = Self {
            body: MembershipBody {
                group,
                previous,
                epoch,
                sealed_events,
                action,
            },
            id: input.array()?,
            signature: input.array()?,
        };
        input.finish()?;
        if commit.to_wire()? != bytes {
            return Err(LedgerError::InvalidWire);
        }
        Ok(commit)
    }
}

struct Input<'a>(&'a [u8]);
impl Input<'_> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.0.split_at_checked(N).ok_or(LedgerError::InvalidWire)?;
        self.0 = rest;
        head.try_into().map_err(|_| LedgerError::InvalidWire)
    }
    fn domain(&mut self, domain: &[u8]) -> Result<()> {
        self.0 = self
            .0
            .strip_prefix(domain)
            .ok_or(LedgerError::InvalidWire)?;
        Ok(())
    }
    fn role(&mut self) -> Result<Role> {
        match self.array::<1>()?[0] {
            0 => Ok(Role::Admin),
            1 => Ok(Role::Member),
            2 => Ok(Role::Viewer),
            _ => Err(LedgerError::InvalidWire),
        }
    }
    fn member(&mut self) -> Result<Member> {
        Ok(Member {
            key: self.array()?,
            role: self.role()?,
        })
    }
    fn finish(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(LedgerError::InvalidWire)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembershipSnapshot {
    pub epoch: u64,
    pub head: Id,
    pub roster: BTreeMap<Id, Member>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipStatus {
    Accepted,
    Duplicate,
    ForkDetected,
}

/// The genesis owner alone serializes transitions; no network server is
/// involved. Any valid sibling commits permanently freeze current authorization.
/// Historic branch snapshots remain available for audit only.
#[derive(Clone)]
pub struct MembershipHistory {
    group: Id,
    owner: Id,
    owner_key: [u8; 32],
    head: Id,
    snapshots: BTreeMap<Id, MembershipSnapshot>,
    commits: BTreeMap<Id, MembershipCommit>,
    children: BTreeMap<Id, BTreeSet<Id>>,
    forked: bool,
}
impl MembershipHistory {
    pub fn new(genesis: &Genesis, pin: Id) -> Result<Self> {
        genesis.validate(pin)?;
        let owner = genesis.body.owner;
        let snapshot = MembershipSnapshot {
            epoch: 0,
            head: pin,
            roster: genesis.body.roster.clone(),
        };
        Ok(Self {
            group: pin,
            owner,
            owner_key: genesis.body.roster[&owner].key,
            head: pin,
            snapshots: [(pin, snapshot)].into(),
            commits: BTreeMap::new(),
            children: BTreeMap::new(),
            forked: false,
        })
    }
    pub fn group(&self) -> Id {
        self.group
    }
    pub fn current(&self) -> Result<&MembershipSnapshot> {
        if self.forked {
            return Err(LedgerError::MembershipFork);
        }
        self.snapshots
            .get(&self.head)
            .ok_or(LedgerError::InvalidMembership)
    }
    /// Audit-only snapshot; not authority to write in an old or forked epoch.
    pub fn historical(&self, head: Id) -> Option<&MembershipSnapshot> {
        self.snapshots.get(&head)
    }
    pub fn forks(&self) -> Vec<(Id, Vec<Id>)> {
        self.children
            .iter()
            .filter(|(_, c)| c.len() > 1)
            .map(|(p, c)| (*p, c.iter().copied().collect()))
            .collect()
    }
    pub fn commit(&self, id: Id) -> Option<&MembershipCommit> {
        self.commits.get(&id)
    }
    /// Verify a supplied exact closing-epoch inventory against a known
    /// signed transition. This is a digest check only, not event admission.
    pub fn verify_seal(&self, commit_id: Id, ids: &[Id]) -> Result<()> {
        let commit = self
            .commits
            .get(&commit_id)
            .ok_or(LedgerError::MissingMembershipParent)?;
        let b = &commit.body;
        if epoch_seal(b.group, b.previous, b.epoch - 1, ids)? != b.sealed_events {
            return Err(LedgerError::InvalidId);
        }
        Ok(())
    }
    pub fn authorize_current(&self, head: Id, epoch: u64, author: Id) -> Result<&Member> {
        let current = self.current()?;
        if current.head != head || current.epoch != epoch {
            return Err(LedgerError::StaleMembership);
        }
        current
            .roster
            .get(&author)
            .filter(|m| m.role != Role::Viewer)
            .ok_or(LedgerError::Forbidden)
    }
    pub fn invite(&self, member: Member, owner_key: &SigningKey) -> Result<Invitation> {
        let current = self.current()?;
        if owner_key.verifying_key().to_bytes() != self.owner_key {
            return Err(LedgerError::Forbidden);
        }
        if current.roster.contains_key(&member.id()) || current.roster.len() >= MAX_MEMBERS {
            return Err(LedgerError::InvalidMembership);
        }
        let mut inv = Invitation {
            group: self.group,
            previous: current.head,
            epoch: current.epoch + 1,
            member,
            owner_signature: [0; 64],
        };
        inv.owner_signature = owner_key.sign(&inv.canonical_bytes()?).to_bytes();
        Ok(inv)
    }
    /// Only call after user approval of the out-of-band pinned group and role.
    pub fn accept_invitation(
        &self,
        inv: &Invitation,
        invitee: &SigningKey,
    ) -> Result<MembershipAction> {
        let current = self.current()?;
        if inv.group != self.group {
            return Err(LedgerError::WrongGroup);
        }
        if inv.previous != current.head || inv.epoch != current.epoch + 1 {
            return Err(LedgerError::StaleMembership);
        }
        if invitee.verifying_key().to_bytes() != inv.member.key {
            return Err(LedgerError::Forbidden);
        }
        if current.roster.contains_key(&inv.member.id()) || current.roster.len() >= MAX_MEMBERS {
            return Err(LedgerError::InvalidMembership);
        }
        verify_signature(
            &self.owner_key,
            &inv.canonical_bytes()?,
            &inv.owner_signature,
        )?;
        Ok(MembershipAction::Add {
            member: inv.member.clone(),
            invitation_signature: inv.owner_signature,
            acceptance_signature: invitee.sign(&inv.acceptance_bytes()?).to_bytes(),
        })
    }

    /// Unknown parent is retryable; caller retains bounded untrusted messages.
    /// No state is mutated until the complete transition has been validated.
    pub fn ingest(&mut self, commit: MembershipCommit) -> Result<MembershipStatus> {
        let b = &commit.body;
        if b.group != self.group {
            return Err(LedgerError::WrongGroup);
        }
        let bytes = b.canonical_bytes()?;
        if hash(&bytes) != commit.id {
            return Err(LedgerError::InvalidId);
        }
        verify_signature(&self.owner_key, &bytes, &commit.signature)?;
        if self.commits.contains_key(&commit.id) {
            return Ok(MembershipStatus::Duplicate);
        }
        let previous = self
            .snapshots
            .get(&b.previous)
            .ok_or(LedgerError::MissingMembershipParent)?;
        if b.epoch != previous.epoch + 1 {
            return Err(LedgerError::InvalidEpoch);
        }
        let mut roster = previous.roster.clone();
        match &b.action {
            MembershipAction::Add {
                member,
                invitation_signature,
                acceptance_signature,
            } => {
                if roster.contains_key(&member.id()) || roster.len() >= MAX_MEMBERS {
                    return Err(LedgerError::InvalidMembership);
                }
                let invite = Invitation {
                    group: b.group,
                    previous: b.previous,
                    epoch: b.epoch,
                    member: member.clone(),
                    owner_signature: *invitation_signature,
                };
                verify_signature(
                    &self.owner_key,
                    &invite.canonical_bytes()?,
                    invitation_signature,
                )?;
                verify_signature(
                    &member.key,
                    &invite.acceptance_bytes()?,
                    acceptance_signature,
                )?;
                roster.insert(member.id(), member.clone());
            }
            MembershipAction::Remove { member } => {
                if *member == self.owner {
                    return Err(LedgerError::Forbidden);
                }
                roster
                    .remove(member)
                    .ok_or(LedgerError::InvalidMembership)?;
            }
            MembershipAction::SetRole { member, role } => {
                if *member == self.owner {
                    return Err(LedgerError::Forbidden);
                }
                let m = roster
                    .get_mut(member)
                    .ok_or(LedgerError::InvalidMembership)?;
                if m.role == *role {
                    return Err(LedgerError::InvalidMembership);
                }
                m.role = *role;
            }
        }
        // Even when storage is exhausted, a valid sibling is evidence of
        // equivocation. Fail closed without retaining more history.
        if self.commits.len() >= MAX_MEMBERSHIP_COMMITS {
            if self
                .children
                .get(&b.previous)
                .is_some_and(|c| !c.is_empty())
            {
                self.forked = true;
            }
            return Err(LedgerError::ResourceLimit);
        }
        let id = commit.id;
        let siblings = self.children.entry(b.previous).or_default();
        siblings.insert(id);
        if siblings.len() > 1 {
            self.forked = true;
        }
        if !self.forked {
            self.head = id;
        }
        self.snapshots.insert(
            id,
            MembershipSnapshot {
                epoch: b.epoch,
                head: id,
                roster,
            },
        );
        self.commits.insert(id, commit);
        Ok(if self.forked {
            MembershipStatus::ForkDetected
        } else {
            MembershipStatus::Accepted
        })
    }
    pub fn ingest_wire(&mut self, bytes: &[u8]) -> Result<MembershipStatus> {
        self.ingest(MembershipCommit::from_wire(bytes)?)
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use expense_money::{Expense, MoneyError};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Id = [u8; 32];
pub const MAX_MEMBERS: usize = 100;
pub const MAX_PARENTS: usize = 32;
pub const MAX_EVENT_BYTES: usize = 32_768;
pub const MAX_GENESIS_BYTES: usize = 16_384;
pub const MAX_EVENTS: usize = 100_000;
pub const MAX_PENDING: usize = 1_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerError {
    WrongGroup,
    InvalidEpoch,
    InvalidId,
    InvalidWire,
    InvalidSignature,
    InvalidMembership,
    MissingMembershipParent,
    StaleMembership,
    MembershipFork,
    UnfinalizedEpoch,
    SealedExpense,
    Forbidden,
    InvalidParents,
    InvalidPayload,
    CrossExpense,
    NonConcurrentParents,
    RejectedParent,
    ResourceLimit,
    Randomness,
    Money(MoneyError),
}
impl From<MoneyError> for LedgerError {
    fn from(e: MoneyError) -> Self {
        Self::Money(e)
    }
}
pub type Result<T> = std::result::Result<T, LedgerError>;

pub fn hex_id(id: &Id) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in id {
        write!(&mut out, "{b:02x}").expect("String formatting");
    }
    out
}
pub(crate) fn hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

pub fn member_id(key: &[u8; 32]) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(b"decentralized-expenses/member/v1\0");
    hasher.update(key);
    hasher.finalize().into()
}
pub(crate) fn verify_key(key: &[u8; 32]) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| LedgerError::InvalidMembership)?;
    if key.is_weak() {
        return Err(LedgerError::InvalidMembership);
    }
    Ok(key)
}
pub(crate) fn verify_signature(key: &[u8; 32], bytes: &[u8], signature: &[u8; 64]) -> Result<()> {
    verify_key(key)?
        .verify_strict(bytes, &Signature::from_bytes(signature))
        .map_err(|_| LedgerError::InvalidSignature)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Admin,
    Member,
    Viewer,
}
impl Role {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Admin => 0,
            Self::Member => 1,
            Self::Viewer => 2,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Member {
    pub key: [u8; 32],
    pub role: Role,
}
impl Member {
    pub fn from_key(key: &VerifyingKey, role: Role) -> Self {
        Self {
            key: key.to_bytes(),
            role,
        }
    }
    pub fn id(&self) -> Id {
        member_id(&self.key)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisBody {
    pub nonce: Id,
    pub owner: Id,
    pub roster: BTreeMap<Id, Member>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Genesis {
    pub id: Id,
    pub body: GenesisBody,
    pub signature: [u8; 64],
}

// Experimental fixed, domain-separated canonical bytes. This is intentionally
// not the final interoperable CBOR wire format.
impl GenesisBody {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.roster.is_empty() || self.roster.len() > MAX_MEMBERS || self.nonce == [0; 32] {
            return Err(LedgerError::InvalidMembership);
        }
        let owner = self
            .roster
            .get(&self.owner)
            .ok_or(LedgerError::InvalidMembership)?;
        if owner.role != Role::Admin {
            return Err(LedgerError::InvalidMembership);
        }
        let mut out = b"decentralized-expenses/genesis/v1\0".to_vec();
        out.extend(self.nonce);
        out.extend(self.owner);
        out.extend((self.roster.len() as u16).to_be_bytes());
        for (id, m) in &self.roster {
            if m.id() != *id {
                return Err(LedgerError::InvalidMembership);
            }
            verify_key(&m.key)?;
            out.extend(id);
            out.extend(m.key);
            out.push(m.role.code());
        }
        if out.len() > MAX_GENESIS_BYTES {
            return Err(LedgerError::ResourceLimit);
        }
        Ok(out)
    }
}
impl Genesis {
    /// Signing key supplied by caller: key generation and secure storage are
    /// separate application responsibilities. Pin the returned ID out of band.
    pub fn sign(body: GenesisBody, key: &SigningKey) -> Result<Self> {
        if member_id(&key.verifying_key().to_bytes()) != body.owner {
            return Err(LedgerError::Forbidden);
        }
        let bytes = body.canonical_bytes()?;
        Ok(Self {
            id: hash(&bytes),
            signature: key.sign(&bytes).to_bytes(),
            body,
        })
    }
    pub(crate) fn validate(&self, pinned: Id) -> Result<()> {
        let bytes = self.body.canonical_bytes()?;
        if self.id != pinned || hash(&bytes) != self.id {
            return Err(LedgerError::InvalidId);
        }
        verify_signature(
            &self.body.roster[&self.body.owner].key,
            &bytes,
            &self.signature,
        )
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Create,
    Edit,
    Delete,
    Resolve,
    ProposeSettlement,
    ConfirmSettlement,
    /// Explicit epoch-aware revision or void of a previously sealed expense.
    CorrectSealed,
}
impl Kind {
    pub(crate) fn is_settlement(self) -> bool {
        matches!(self, Self::ProposeSettlement | Self::ConfirmSettlement)
    }
    fn code(self) -> u8 {
        match self {
            Self::Create => 0,
            Self::Edit => 1,
            Self::Delete => 2,
            Self::Resolve => 3,
            Self::ProposeSettlement => 4,
            Self::ConfirmSettlement => 5,
            Self::CorrectSealed => 6,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventBody {
    pub group: Id,
    pub epoch: u64,
    pub author: Id,
    pub expense: Id,
    pub kind: Kind,
    pub parents: Vec<Id>,
    pub payload: Option<Expense>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub id: Id,
    pub body: EventBody,
    pub signature: [u8; 64],
}

fn string(out: &mut Vec<u8>, s: &str, max: usize) -> Result<()> {
    if s.len() > max {
        return Err(LedgerError::ResourceLimit);
    }
    out.extend((s.len() as u16).to_be_bytes());
    out.extend(s.as_bytes());
    Ok(())
}
fn allocation(out: &mut Vec<u8>, map: &expense_money::Allocation) -> Result<()> {
    if map.is_empty() || map.len() > MAX_MEMBERS {
        return Err(LedgerError::InvalidPayload);
    }
    out.extend((map.len() as u16).to_be_bytes());
    for (id, amount) in map {
        string(out, id, 64)?;
        out.extend(amount.to_be_bytes());
    }
    Ok(())
}
impl EventBody {
    /// Record a claim that the sender paid the recipient outside the app.
    /// The caller must generate a fresh random nonce for each distinct payment.
    /// A signed proposal alone has no effect on balances.
    pub fn propose_settlement(
        group: Id,
        nonce: Id,
        from: Id,
        to: Id,
        currency: String,
        amount: i64,
        note: String,
    ) -> Result<Self> {
        let body = Self {
            group,
            epoch: 0,
            author: from,
            expense: nonce,
            kind: Kind::ProposeSettlement,
            parents: vec![],
            payload: Some(Expense {
                currency,
                amount,
                note,
                paid: [(hex_id(&from), amount)].into(),
                shares: [(hex_id(&to), amount)].into(),
            }),
        };
        body.canonical_bytes()?;
        Ok(body)
    }

    /// The recipient signs this exact proposal ID after independently
    /// checking that payment was received. Ledger authentication remains required.
    pub fn confirm_settlement(proposal: &Event, recipient: Id) -> Result<Self> {
        let (_, to) = proposal.body.settlement_parties()?;
        if to != hex_id(&recipient) {
            return Err(LedgerError::Forbidden);
        }
        Ok(Self {
            group: proposal.body.group,
            epoch: proposal.body.epoch,
            author: recipient,
            expense: proposal.body.expense,
            kind: Kind::ConfirmSettlement,
            parents: vec![proposal.id],
            payload: None,
        })
    }

    pub(crate) fn settlement_parties(&self) -> Result<(&str, &str)> {
        if self.kind != Kind::ProposeSettlement {
            return Err(LedgerError::InvalidPayload);
        }
        let p = self.payload.as_ref().ok_or(LedgerError::InvalidPayload)?;
        let (from, paid) = p
            .paid
            .first_key_value()
            .ok_or(LedgerError::InvalidPayload)?;
        let (to, share) = p
            .shares
            .first_key_value()
            .ok_or(LedgerError::InvalidPayload)?;
        if p.amount <= 0
            || p.paid.len() != 1
            || p.shares.len() != 1
            || *paid != p.amount
            || *share != p.amount
            || from == to
            || *from != hex_id(&self.author)
        {
            return Err(LedgerError::InvalidPayload);
        }
        Ok((from, to))
    }
    fn validate_shape(&self) -> Result<()> {
        if self.expense == [0; 32] {
            return Err(LedgerError::InvalidId);
        }
        if self.parents.len() > MAX_PARENTS || self.parents.windows(2).any(|p| p[0] >= p[1]) {
            return Err(LedgerError::InvalidParents);
        }
        match (self.kind, self.parents.len(), self.payload.is_some()) {
            (Kind::Create, 0, true) | (Kind::Edit, 1, true) | (Kind::Delete, 1, false) => Ok(()),
            (Kind::Resolve, n, _) if n >= 2 => Ok(()),
            (Kind::CorrectSealed, n, _) if n >= 1 => Ok(()),
            (Kind::ProposeSettlement, 0, true) => self.settlement_parties().map(|_| ()),
            (Kind::ConfirmSettlement, 1, false) => Ok(()),
            _ => Err(LedgerError::InvalidParents),
        }
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.epoch != 0 {
            return Err(LedgerError::InvalidEpoch);
        }
        if self.kind == Kind::CorrectSealed {
            return Err(LedgerError::InvalidPayload);
        }
        self.canonical_epoch_bytes()
    }
    pub(crate) fn canonical_epoch_bytes(&self) -> Result<Vec<u8>> {
        if self.epoch > crate::MAX_MEMBERSHIP_COMMITS as u64 {
            return Err(LedgerError::InvalidEpoch);
        }
        self.validate_shape()?;
        let mut out = b"decentralized-expenses/event/v1\0".to_vec();
        out.extend(self.group);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.author);
        out.extend(self.expense);
        out.push(self.kind.code());
        out.extend((self.parents.len() as u16).to_be_bytes());
        for p in &self.parents {
            out.extend(p);
        }
        match &self.payload {
            None => out.push(0),
            Some(p) => {
                out.push(1);
                string(&mut out, &p.currency, 3)?;
                out.extend(p.amount.to_be_bytes());
                string(&mut out, &p.note, 1024)?;
                allocation(&mut out, &p.paid)?;
                allocation(&mut out, &p.shares)?;
            }
        }
        if out.len() > MAX_EVENT_BYTES {
            return Err(LedgerError::ResourceLimit);
        }
        Ok(out)
    }
}
impl Event {
    pub fn sign(body: EventBody, key: &SigningKey) -> Result<Self> {
        if member_id(&key.verifying_key().to_bytes()) != body.author {
            return Err(LedgerError::Forbidden);
        }
        let bytes = body.canonical_bytes()?;
        Ok(Self {
            id: hash(&bytes),
            signature: key.sign(&bytes).to_bytes(),
            body,
        })
    }
    pub(crate) fn validate(&self, g: &Genesis, roster: &BTreeSet<String>) -> Result<()> {
        if self.body.group != g.id {
            return Err(LedgerError::WrongGroup);
        }
        let member = g
            .body
            .roster
            .get(&self.body.author)
            .ok_or(LedgerError::Forbidden)?;
        if member.role == Role::Viewer {
            return Err(LedgerError::Forbidden);
        }
        let bytes = self.body.canonical_bytes()?;
        if hash(&bytes) != self.id || self.body.parents.contains(&self.id) {
            return Err(LedgerError::InvalidId);
        }
        verify_signature(&member.key, &bytes, &self.signature)?;
        if let Some(payload) = &self.body.payload {
            payload.validate(roster)?;
        }
        if self.body.kind == Kind::ProposeSettlement {
            let (_, to) = self.body.settlement_parties()?;
            if !g
                .body
                .roster
                .iter()
                .any(|(id, member)| hex_id(id) == to && member.role != Role::Viewer)
            {
                return Err(LedgerError::Forbidden);
            }
        }
        Ok(())
    }
}

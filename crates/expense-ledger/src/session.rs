// SPDX-License-Identifier: MIT OR Apache-2.0
//! Experimental application authentication over an externally established
//! encrypted channel. Never derive the channel binding from remote input.
use crate::{
    model::{hash, verify_signature},
    *,
};
use ed25519_dalek::{Signer, SigningKey};

const HELLO_DOMAIN: &[u8] = b"decentralized-expenses/peer-hello/v1\0";
const TRANSCRIPT_DOMAIN: &[u8] = b"decentralized-expenses/peer-transcript/v1\0";
const PROOF_DOMAIN: &[u8] = b"decentralized-expenses/peer-proof/v1\0";
pub const PEER_HELLO_BYTES: usize = HELLO_DOMAIN.len() + 1 + 7 * 32;
pub const PEER_PROOF_BYTES: usize = PROOF_DOMAIN.len() + 1 + 32 + 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerRole {
    Initiator,
    Responder,
}
impl PeerRole {
    fn code(self) -> u8 {
        match self {
            Self::Initiator => 0,
            Self::Responder => 1,
        }
    }
    fn parse(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Initiator),
            1 => Ok(Self::Responder),
            _ => Err(LedgerError::InvalidWire),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Hello {
    role: PeerRole,
    group: Id,
    local: Id,
    remote: Id,
    known: Id,
    applied: Id,
    binding: Id,
    nonce: Id,
}
impl Hello {
    fn fields(&self) -> [Id; 7] {
        [
            self.group,
            self.local,
            self.remote,
            self.known,
            self.applied,
            self.binding,
            self.nonce,
        ]
    }
    fn wire(&self) -> Result<Vec<u8>> {
        if self.local == self.remote || self.fields().contains(&[0; 32]) {
            return Err(LedgerError::InvalidId);
        }
        let mut out = HELLO_DOMAIN.to_vec();
        out.push(self.role.code());
        for field in self.fields() {
            out.extend(field);
        }
        Ok(out)
    }
    fn parse(wire: &[u8]) -> Result<Self> {
        if wire.len() != PEER_HELLO_BYTES || !wire.starts_with(HELLO_DOMAIN) {
            return Err(LedgerError::InvalidWire);
        }
        let fields = &wire[HELLO_DOMAIN.len() + 1..];
        let get = |i: usize| -> Result<Id> {
            fields[i * 32..(i + 1) * 32]
                .try_into()
                .map_err(|_| LedgerError::InvalidWire)
        };
        let hello = Self {
            role: PeerRole::parse(wire[HELLO_DOMAIN.len()])?,
            group: get(0)?,
            local: get(1)?,
            remote: get(2)?,
            known: get(3)?,
            applied: get(4)?,
            binding: get(5)?,
            nonce: get(6)?,
        };
        hello.wire()?;
        Ok(hello)
    }
    fn check_local(&self, history: &MembershipHistory, applied: Id, binding: Id) -> Result<()> {
        if self.binding != binding {
            return Err(LedgerError::Forbidden);
        }
        if history.group() != self.group {
            return Err(LedgerError::WrongGroup);
        }
        let current = history.current()?;
        if current.head != self.known || applied != self.applied {
            return Err(LedgerError::StaleMembership);
        }
        if history.historical(applied).is_none()
            || !current.roster.contains_key(&self.local)
            || !current.roster.contains_key(&self.remote)
        {
            return Err(LedgerError::Forbidden);
        }
        Ok(())
    }
}

fn proof_bytes(role: PeerRole, transcript: Id) -> Vec<u8> {
    let mut out = PROOF_DOMAIN.to_vec();
    out.push(role.code());
    out.extend(transcript);
    out
}

/// A single fresh handshake attempt. Consumed on producing a proof.
/// No public constructor with a caller-chosen nonce.
pub struct PeerHandshake {
    local: Hello,
}
impl PeerHandshake {
    pub fn begin(
        history: &MembershipHistory,
        applied: Id,
        local: Id,
        remote: Id,
        role: PeerRole,
        binding: Id,
    ) -> Result<Self> {
        let mut nonce = [0; 32];
        getrandom::getrandom(&mut nonce).map_err(|_| LedgerError::Randomness)?;
        let hello = Hello {
            role,
            group: history.group(),
            local,
            remote,
            known: history.current()?.head,
            applied,
            binding,
            nonce,
        };
        hello.wire()?;
        hello.check_local(history, applied, binding)?;
        Ok(Self { local: hello })
    }
    pub fn hello_wire(&self) -> Result<Vec<u8>> {
        self.local.wire()
    }

    /// Validate counterpart context and commit to both nonces, identities,
    /// roles, claimed membership heads and the local transport binding.
    pub fn prove(self, remote_wire: &[u8], key: &SigningKey) -> Result<PendingPeerProof> {
        let remote = Hello::parse(remote_wire)?;
        let local = self.local;
        if member_id(&key.verifying_key().to_bytes()) != local.local
            || remote.role == local.role
            || remote.group != local.group
            || remote.local != local.remote
            || remote.remote != local.local
            || remote.binding != local.binding
            || remote.nonce == local.nonce
        {
            return Err(LedgerError::Forbidden);
        }
        let mut bytes = TRANSCRIPT_DOMAIN.to_vec();
        if local.role == PeerRole::Initiator {
            bytes.extend(local.wire()?);
            bytes.extend(remote.wire()?);
        } else {
            bytes.extend(remote.wire()?);
            bytes.extend(local.wire()?);
        }
        let transcript = hash(&bytes);
        let mut proof = proof_bytes(local.role, transcript);
        proof.extend(key.sign(&proof).to_bytes());
        Ok(PendingPeerProof {
            local,
            remote,
            transcript,
            proof,
        })
    }
}

/// A proof may be sent more than once, but completing the handshake consumes
/// the attempt. A new attempt always requires fresh OS-random nonces.
pub struct PendingPeerProof {
    local: Hello,
    remote: Hello,
    transcript: Id,
    proof: Vec<u8>,
}
impl PendingPeerProof {
    pub fn proof_wire(&self) -> &[u8] {
        &self.proof
    }

    pub fn finish(
        self,
        peer_proof: &[u8],
        history: &MembershipHistory,
        applied: Id,
        binding: Id,
    ) -> Result<AuthenticatedPeer> {
        self.local.check_local(history, applied, binding)?;
        let expected = proof_bytes(self.remote.role, self.transcript);
        if peer_proof.len() != PEER_PROOF_BYTES || !peer_proof.starts_with(&expected) {
            return Err(LedgerError::InvalidSignature);
        }
        let signature = peer_proof[expected.len()..]
            .try_into()
            .map_err(|_| LedgerError::InvalidWire)?;
        let member = history
            .current()?
            .roster
            .get(&self.remote.local)
            .ok_or(LedgerError::Forbidden)?;
        verify_signature(&member.key, &expected, &signature)?;
        Ok(AuthenticatedPeer {
            local: self.local,
            remote: self.remote,
            transcript: self.transcript,
        })
    }
}

/// Process-local capability, not serializable. Recheck on every operation.
/// Remote membership heads are authenticated claims, not proof of freshness.
pub struct AuthenticatedPeer {
    local: Hello,
    remote: Hello,
    transcript: Id,
}
impl AuthenticatedPeer {
    pub fn local(&self) -> Id {
        self.local.local
    }
    pub fn peer_id(&self) -> Id {
        self.remote.local
    }
    pub fn remote_known_head(&self) -> Id {
        self.remote.known
    }
    pub fn remote_applied_head(&self) -> Id {
        self.remote.applied
    }
    pub fn transcript_id(&self) -> Id {
        self.transcript
    }
    pub fn authorize(&self, history: &MembershipHistory, applied: Id, binding: Id) -> Result<()> {
        self.local.check_local(history, applied, binding)
    }
    pub fn remote_ready(&self) -> bool {
        self.remote.known == self.remote.applied
    }
    pub fn aligned(&self) -> bool {
        self.remote_ready()
            && self.local.known == self.local.applied
            && self.local.known == self.remote.known
    }
}

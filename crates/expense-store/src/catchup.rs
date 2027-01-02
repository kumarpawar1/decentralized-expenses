// SPDX-License-Identifier: AGPL-3.0-or-later
//! Experimental bounded transport-neutral closure package; not encrypted
//! on the wire. Authenticity is established by EpochStore, not decoding.
use super::{Result, StoreError, MAX_CLOSURE_BYTES, MAX_CLOSURE_EVENTS};
use expense_ledger::{
    EpochEvent, MembershipCommit, MAX_EPOCH_EVENT_WIRE_BYTES, MAX_MEMBERSHIP_WIRE_BYTES,
};

const DOMAIN: &[u8] = b"decentralized-expenses/closure-bundle/v1\0";
pub const MAX_CATCHUP_WIRE_BYTES: usize =
    DOMAIN.len() + 8 + MAX_MEMBERSHIP_WIRE_BYTES + 4 * MAX_CLOSURE_EVENTS + MAX_CLOSURE_BYTES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosureBundle {
    pub commit: MembershipCommit,
    pub events: Vec<EpochEvent>,
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = input.split_at_checked(n).ok_or(StoreError::Corrupt)?;
    *input = b;
    Ok(a)
}
fn u32_len(input: &mut &[u8]) -> Result<usize> {
    Ok(u32::from_be_bytes(
        take(input, 4)?
            .try_into()
            .map_err(|_| StoreError::Corrupt)?,
    ) as usize)
}

impl ClosureBundle {
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        encode(&self.commit, &self.events)
    }

    /// Structural decoding only. Use EpochStore::apply_catchup to authenticate
    /// the owner commit and exact inventory against the pinned ledger.
    pub fn from_wire(wire: &[u8]) -> Result<Self> {
        let (commit_wire, rest) = split_commit(wire)?;
        Ok(Self {
            commit: MembershipCommit::from_wire(commit_wire)?,
            events: decode_events(rest)?,
        })
    }
}

/// Split the bounded outer frame first, so a valid membership transition
/// can be learned and durably freeze writes even if its inventory is corrupt.
pub(crate) fn split_commit(wire: &[u8]) -> Result<(&[u8], &[u8])> {
    if wire.len() > MAX_CATCHUP_WIRE_BYTES {
        return Err(StoreError::ResourceLimit);
    }
    let mut input = wire.strip_prefix(DOMAIN).ok_or(StoreError::Corrupt)?;
    let len = u32_len(&mut input)?;
    if len > MAX_MEMBERSHIP_WIRE_BYTES {
        return Err(StoreError::ResourceLimit);
    }
    let commit = take(&mut input, len)?;
    Ok((commit, input))
}

pub(crate) fn decode_events(mut wire: &[u8]) -> Result<Vec<EpochEvent>> {
    let count = u32_len(&mut wire)?;
    if count > MAX_CLOSURE_EVENTS {
        return Err(StoreError::ResourceLimit);
    }
    let mut events = Vec::with_capacity(count);
    let mut bytes = 0;
    for _ in 0..count {
        let len = u32_len(&mut wire)?;
        if len > MAX_EPOCH_EVENT_WIRE_BYTES {
            return Err(StoreError::ResourceLimit);
        }
        bytes += len;
        if bytes > MAX_CLOSURE_BYTES {
            return Err(StoreError::ResourceLimit);
        }
        let event = EpochEvent::from_wire(take(&mut wire, len)?)?;
        if events
            .last()
            .is_some_and(|prev: &EpochEvent| prev.id >= event.id)
        {
            return Err(StoreError::Corrupt);
        }
        events.push(event);
    }
    if !wire.is_empty() {
        return Err(StoreError::Corrupt);
    }
    Ok(events)
}

pub(crate) fn encode(commit: &MembershipCommit, events: &[EpochEvent]) -> Result<Vec<u8>> {
    if events.len() > MAX_CLOSURE_EVENTS {
        return Err(StoreError::ResourceLimit);
    }
    if events.windows(2).any(|p| p[0].id >= p[1].id) {
        return Err(StoreError::Corrupt);
    }
    let commit = commit.to_wire()?;
    let mut out = DOMAIN.to_vec();
    out.extend((commit.len() as u32).to_be_bytes());
    out.extend(commit);
    out.extend((events.len() as u32).to_be_bytes());
    let mut bytes = 0;
    for event in events {
        let wire = event.to_wire()?;
        bytes += wire.len();
        if bytes > MAX_CLOSURE_BYTES {
            return Err(StoreError::ResourceLimit);
        }
        out.extend((wire.len() as u32).to_be_bytes());
        out.extend(wire);
    }
    Ok(out)
}

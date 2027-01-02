// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded parser for the experimental v1 binary envelope. Authentication
//! still occurs at Ledger::new / ingest; decoding alone is not trust.
use crate::*;
use expense_money::{Allocation, Expense};
use std::collections::BTreeMap;

const GENESIS_DOMAIN: &[u8] = b"decentralized-expenses/genesis/v1\0";
const EVENT_DOMAIN: &[u8] = b"decentralized-expenses/event/v1\0";
const OVERHEAD: usize = 4 + 32 + 64;
pub const MAX_EVENT_WIRE_BYTES: usize = MAX_EVENT_BYTES + OVERHEAD;
pub const MAX_GENESIS_WIRE_BYTES: usize = MAX_GENESIS_BYTES + OVERHEAD;

struct Reader<'a> {
    remaining: &'a [u8],
}
impl<'a> Reader<'a> {
    fn new(remaining: &'a [u8]) -> Self {
        Self { remaining }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining.len() {
            return Err(LedgerError::InvalidWire);
        }
        let (head, rest) = self.remaining.split_at(n);
        self.remaining = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| LedgerError::InvalidWire)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<usize> {
        Ok(u16::from_be_bytes(self.array()?) as usize)
    }
    fn u32(&mut self) -> Result<usize> {
        usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| LedgerError::ResourceLimit)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.array()?))
    }
    fn string(&mut self, max: usize) -> Result<String> {
        let n = self.u16()?;
        if n > max {
            return Err(LedgerError::ResourceLimit);
        }
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| LedgerError::InvalidWire)?;
        Ok(s.to_owned())
    }
    fn count(&mut self, max: usize) -> Result<usize> {
        let n = self.u16()?;
        if n > max {
            return Err(LedgerError::ResourceLimit);
        }
        Ok(n)
    }
    fn domain(&mut self, expected: &[u8]) -> Result<()> {
        if self.take(expected.len())? != expected {
            return Err(LedgerError::InvalidWire);
        }
        Ok(())
    }
    fn finish(self) -> Result<()> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(LedgerError::InvalidWire)
        }
    }
}
pub(crate) fn envelope(body: Vec<u8>, id: Id, signature: [u8; 64], max: usize) -> Result<Vec<u8>> {
    if body.len() > max {
        return Err(LedgerError::ResourceLimit);
    }
    if crate::model::hash(&body) != id {
        return Err(LedgerError::InvalidId);
    }
    let mut out = Vec::with_capacity(body.len() + OVERHEAD);
    out.extend((body.len() as u32).to_be_bytes());
    out.extend(body);
    out.extend(id);
    out.extend(signature);
    Ok(out)
}
pub(crate) fn parse_envelope(bytes: &[u8], max: usize) -> Result<(&[u8], Id, [u8; 64])> {
    if bytes.len() > max + OVERHEAD {
        return Err(LedgerError::ResourceLimit);
    }
    let mut r = Reader::new(bytes);
    let len = r.u32()?;
    if len > max {
        return Err(LedgerError::ResourceLimit);
    }
    let body = r.take(len)?;
    let id = r.array()?;
    let signature = r.array()?;
    r.finish()?;
    if crate::model::hash(body) != id {
        return Err(LedgerError::InvalidId);
    }
    Ok((body, id, signature))
}
fn allocation(r: &mut Reader<'_>) -> Result<Allocation> {
    let n = r.count(MAX_MEMBERS)?;
    if n == 0 {
        return Err(LedgerError::InvalidPayload);
    }
    let mut values = Allocation::new();
    for _ in 0..n {
        let id = r.string(64)?;
        // Serialized protocol participant IDs are lowercase SHA-256 hex.
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(LedgerError::InvalidWire);
        }
        if values
            .last_key_value()
            .is_some_and(|(previous, _)| previous >= &id)
        {
            return Err(LedgerError::InvalidWire);
        }
        values.insert(id, r.i64()?);
    }
    Ok(values)
}
impl Genesis {
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        envelope(
            self.body.canonical_bytes()?,
            self.id,
            self.signature,
            MAX_GENESIS_BYTES,
        )
    }
    /// Structural decoding only. A trusted out-of-band pin remains mandatory
    /// when constructing the ledger.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        let (original, id, signature) = parse_envelope(bytes, MAX_GENESIS_BYTES)?;
        let mut r = Reader::new(original);
        r.domain(GENESIS_DOMAIN)?;
        let nonce = r.array()?;
        let owner = r.array()?;
        let n = r.count(MAX_MEMBERS)?;
        if n == 0 {
            return Err(LedgerError::InvalidMembership);
        }
        let mut roster = BTreeMap::new();
        for _ in 0..n {
            let member_id = r.array()?;
            let key = r.array()?;
            let role = match r.byte()? {
                0 => Role::Admin,
                1 => Role::Member,
                2 => Role::Viewer,
                _ => return Err(LedgerError::InvalidWire),
            };
            if roster
                .last_key_value()
                .is_some_and(|(id, _)| id >= &member_id)
            {
                return Err(LedgerError::InvalidWire);
            }
            roster.insert(member_id, Member { key, role });
        }
        r.finish()?;
        let body = GenesisBody {
            nonce,
            owner,
            roster,
        };
        if body.canonical_bytes()? != original {
            return Err(LedgerError::InvalidWire);
        }
        Ok(Self {
            id,
            body,
            signature,
        })
    }
}
impl Event {
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        envelope(
            self.body.canonical_bytes()?,
            self.id,
            self.signature,
            MAX_EVENT_BYTES,
        )
    }
    /// Structural decoding only. Signature, membership and financial payload
    /// validation must be performed by the receiving ledger before acceptance.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        let (original, id, signature) = parse_envelope(bytes, MAX_EVENT_BYTES)?;
        let body = decode_event_body(original)?;
        if body.canonical_bytes()? != original {
            return Err(LedgerError::InvalidWire);
        }
        Ok(Self {
            id,
            body,
            signature,
        })
    }
}
pub(crate) fn decode_event_body(original: &[u8]) -> Result<EventBody> {
    let mut r = Reader::new(original);
    r.domain(EVENT_DOMAIN)?;
    let group = r.array()?;
    let epoch = r.u64()?;
    let author = r.array()?;
    let expense = r.array()?;
    let kind = match r.byte()? {
        0 => Kind::Create,
        1 => Kind::Edit,
        2 => Kind::Delete,
        3 => Kind::Resolve,
        4 => Kind::ProposeSettlement,
        5 => Kind::ConfirmSettlement,
        6 => Kind::CorrectSealed,
        _ => return Err(LedgerError::InvalidWire),
    };
    let n = r.count(MAX_PARENTS)?;
    let mut parents = Vec::with_capacity(n);
    for _ in 0..n {
        parents.push(r.array()?);
    }
    let payload = match r.byte()? {
        0 => None,
        1 => Some(Expense {
            currency: r.string(3)?,
            amount: r.i64()?,
            note: r.string(1024)?,
            paid: allocation(&mut r)?,
            shares: allocation(&mut r)?,
        }),
        _ => return Err(LedgerError::InvalidWire),
    };
    r.finish()?;
    let body = EventBody {
        group,
        epoch,
        author,
        expense,
        kind,
        parents,
        payload,
    };
    Ok(body)
}
impl Ledger {
    pub fn from_genesis_wire(bytes: &[u8], pinned: Id) -> Result<Self> {
        Self::new(Genesis::from_wire(bytes)?, pinned)
    }
    pub fn ingest_wire(&mut self, bytes: &[u8]) -> Result<IngestReport> {
        self.ingest(Event::from_wire(bytes)?)
    }
}

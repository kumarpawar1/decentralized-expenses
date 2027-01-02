// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded signed delivery acknowledgement, not proof of remote disk durability.
use crate::{model::verify_signature, *};
use ed25519_dalek::{Signer, SigningKey};

const DOMAIN: &[u8] = b"decentralized-expenses/delivery-receipt/v1\0";
pub const DELIVERY_RECEIPT_BYTES: usize = DOMAIN.len() + 5 * 32 + 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryBody {
    pub group: Id,
    pub membership_head: Id,
    pub sender: Id,
    pub recipient: Id,
    pub event: Id,
}
impl DeliveryBody {
    fn bytes(&self) -> Result<Vec<u8>> {
        if [
            self.group,
            self.membership_head,
            self.sender,
            self.recipient,
            self.event,
        ]
        .contains(&[0; 32])
            || self.sender == self.recipient
        {
            return Err(LedgerError::InvalidId);
        }
        let mut bytes = DOMAIN.to_vec();
        for field in [
            self.group,
            self.membership_head,
            self.sender,
            self.recipient,
            self.event,
        ] {
            bytes.extend(field);
        }
        Ok(bytes)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryReceipt {
    pub body: DeliveryBody,
    pub signature: [u8; 64],
}
impl DeliveryReceipt {
    pub fn sign(body: DeliveryBody, key: &SigningKey) -> Result<Self> {
        if member_id(&key.verifying_key().to_bytes()) != body.recipient {
            return Err(LedgerError::Forbidden);
        }
        let signature = key.sign(&body.bytes()?).to_bytes();
        Ok(Self { body, signature })
    }
    /// Authenticity alone does not establish that the receiver really
    /// persisted the event. The caller must enforce current group authority.
    pub fn verify(&self, recipient: &Member) -> Result<()> {
        if recipient.id() != self.body.recipient {
            return Err(LedgerError::Forbidden);
        }
        verify_signature(&recipient.key, &self.body.bytes()?, &self.signature)
    }
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let mut out = self.body.bytes()?;
        out.extend(self.signature);
        Ok(out)
    }
    pub fn from_wire(wire: &[u8]) -> Result<Self> {
        if wire.len() != DELIVERY_RECEIPT_BYTES || !wire.starts_with(DOMAIN) {
            return Err(LedgerError::InvalidWire);
        }
        let wire = &wire[DOMAIN.len()..];
        let field = |i: usize| -> Result<Id> {
            wire[i * 32..(i + 1) * 32]
                .try_into()
                .map_err(|_| LedgerError::InvalidWire)
        };
        let body = DeliveryBody {
            group: field(0)?,
            membership_head: field(1)?,
            sender: field(2)?,
            recipient: field(3)?,
            event: field(4)?,
        };
        body.bytes()?;
        Ok(Self {
            body,
            signature: wire[160..]
                .try_into()
                .map_err(|_| LedgerError::InvalidWire)?,
        })
    }
}

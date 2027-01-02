// SPDX-License-Identifier: AGPL-3.0-or-later
//! Experimental bounded Iroh transport. Do not expose this
//! API to untrusted callers: peer endpoint/member pins must be provisioned locally.
use ed25519_dalek::SigningKey;
use expense_ledger::{
    member_id, AuthenticatedPeer, DeliveryReceipt, EpochEvent, Id, PeerRole,
    DELIVERY_RECEIPT_BYTES, MAX_EPOCH_EVENT_WIRE_BYTES, PEER_HELLO_BYTES, PEER_PROOF_BYTES,
};
use expense_store::EpochStore;
use iroh::{
    endpoint::{Connection, RecvStream, SendStream, Side},
    EndpointId,
};
use std::time::Duration;

mod sync;
pub use sync::*;
mod scheduler;
pub use scheduler::*;
mod runtime;
pub use runtime::*;
mod commands;
pub use commands::*;
mod peer_config;
pub use peer_config::*;

pub const ALPN: &[u8] = b"decentralized-expenses/epoch-push/v1";
const EXPORTER: &[u8] = b"EXPORTER-decentralized-expenses-peer-v1";
const DEADLINE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkError {
    PeerPin,
    Transport,
    Deadline,
    Protocol,
    Ledger,
    Store,
}
type Result<T> = std::result::Result<T, NetworkError>;

/// Bind a provisioned transport identity to an independently known member.
/// The mapping is trusted local configuration, NOT a discovery result.
#[derive(Clone, Copy)]
pub struct PeerPin {
    pub endpoint: EndpointId,
    pub member: Id,
}

/// Close on protocol failure, timeout OR cancellation. Success leaves graceful
/// connection shutdown to the owning runtime after the other side has finished.
struct Attempt<'a> {
    conn: &'a Connection,
    success: bool,
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.success {
            self.conn.close(1u32.into(), b"sync aborted");
        }
    }
}

fn binding(conn: &Connection, pin: PeerPin, side: Side, alpn: &[u8]) -> Result<Id> {
    if conn.remote_id() != pin.endpoint || conn.side() != side || conn.alpn() != alpn {
        return Err(NetworkError::PeerPin);
    }
    let mut bytes = [0; 32];
    conn.export_keying_material(&mut bytes, EXPORTER, alpn)
        .map_err(|_| NetworkError::Transport)?;
    Ok(bytes)
}

async fn write(send: &mut SendStream, data: &[u8]) -> Result<()> {
    send.write_all(data)
        .await
        .map_err(|_| NetworkError::Transport)
}

async fn read(recv: &mut RecvStream, data: &mut [u8]) -> Result<()> {
    recv.read_exact(data)
        .await
        .map_err(|_| NetworkError::Transport)
}

async fn eof(recv: &mut RecvStream) -> Result<()> {
    let extra = recv
        .read_to_end(0)
        .await
        .map_err(|_| NetworkError::Protocol)?;
    if !extra.is_empty() {
        return Err(NetworkError::Protocol);
    }
    Ok(())
}

async fn handshake(
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
    role: PeerRole,
    channel: Id,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<AuthenticatedPeer> {
    let local = member_id(&key.verifying_key().to_bytes());
    let attempt = store
        .begin_peer(local, pin.member, role, channel)
        .map_err(|_| NetworkError::Store)?;
    let hello = attempt.hello_wire().map_err(|_| NetworkError::Ledger)?;
    let mut peer_hello = [0; PEER_HELLO_BYTES];
    if role == PeerRole::Initiator {
        write(send, &hello).await?;
        read(recv, &mut peer_hello).await?;
    } else {
        read(recv, &mut peer_hello).await?;
        write(send, &hello).await?;
    }
    let pending = attempt
        .prove(&peer_hello, key)
        .map_err(|_| NetworkError::Ledger)?;
    let mut proof = [0; PEER_PROOF_BYTES];
    let own_proof = pending.proof_wire().to_vec();
    if role == PeerRole::Initiator {
        write(send, &own_proof).await?;
        read(recv, &mut proof).await?;
        store
            .finish_peer(pending, &proof, channel)
            .map_err(|_| NetworkError::Store)
    } else {
        read(recv, &mut proof).await?;
        let peer = store
            .finish_peer(pending, &proof, channel)
            .map_err(|_| NetworkError::Store)?;
        write(send, &own_proof).await?;
        Ok(peer)
    }
}

/// Push at most one queued open-epoch event, then persist its matching signed
/// receipt. Empty means the current local queue for this member has no event.
/// Call with a fully handshaken client connection; never use 0-RTT.
pub async fn push_once(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<Option<Id>> {
    let mut guard = Attempt {
        conn,
        success: false,
    };
    let result = tokio::time::timeout(DEADLINE, async {
        let channel = binding(conn, pin, Side::Client, ALPN)?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|_| NetworkError::Transport)?;
        let peer = handshake(
            store,
            key,
            pin,
            PeerRole::Initiator,
            channel,
            &mut send,
            &mut recv,
        )
        .await?;
        let mut batch = store
            .peer_outbox(&peer, channel, 1)
            .map_err(|_| NetworkError::Store)?;
        let event = batch.pop();
        let data = event.as_ref().map_or(&[][..], |e| e.wire.as_slice());
        if data.len() > MAX_EPOCH_EVENT_WIRE_BYTES {
            return Err(NetworkError::Protocol);
        }
        write(&mut send, &(data.len() as u32).to_be_bytes()).await?;
        write(&mut send, data).await?;
        send.finish().map_err(|_| NetworkError::Transport)?;
        let Some(event) = event else {
            eof(&mut recv).await?;
            return Ok(None);
        };
        let mut wire = [0; DELIVERY_RECEIPT_BYTES];
        read(&mut recv, &mut wire).await?;
        eof(&mut recv).await?;
        let receipt = DeliveryReceipt::from_wire(&wire).map_err(|_| NetworkError::Ledger)?;
        if receipt.body.event != event.id {
            return Err(NetworkError::Protocol);
        }
        store
            .peer_record_receipt(&peer, channel, &wire)
            .map_err(|_| NetworkError::Store)?;
        Ok(Some(event.id))
    })
    .await
    .map_err(|_| NetworkError::Deadline)?;
    guard.success = result.is_ok();
    result
}

/// Receive one event only after both authenticated membership proofs. Enforce
/// canonical bounds and EOF before mutating the store. A receipt is generated
/// only after the store confirms durable acceptance, never merely on wire receipt.
pub async fn receive_once(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<Option<Id>> {
    let mut guard = Attempt {
        conn,
        success: false,
    };
    let result = tokio::time::timeout(DEADLINE, async {
        let channel = binding(conn, pin, Side::Server, ALPN)?;
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|_| NetworkError::Transport)?;
        let peer = handshake(
            store,
            key,
            pin,
            PeerRole::Responder,
            channel,
            &mut send,
            &mut recv,
        )
        .await?;
        let mut len = [0; 4];
        read(&mut recv, &mut len).await?;
        let len = u32::from_be_bytes(len) as usize;
        if len > MAX_EPOCH_EVENT_WIRE_BYTES {
            return Err(NetworkError::Protocol);
        }
        let mut wire = vec![0; len];
        read(&mut recv, &mut wire).await?;
        eof(&mut recv).await?;
        if wire.is_empty() {
            // Validate aligned heads even for empty polls.
            store
                .peer_outbox(&peer, channel, 0)
                .map_err(|_| NetworkError::Store)?;
            send.finish().map_err(|_| NetworkError::Transport)?;
            return Ok(None);
        }
        let event = EpochEvent::from_wire(&wire).map_err(|_| NetworkError::Ledger)?;
        store
            .peer_ingest_event(&peer, channel, &wire)
            .map_err(|_| NetworkError::Store)?;
        let body = store
            .peer_delivery_body(&peer, channel, event.id)
            .map_err(|_| NetworkError::Store)?;
        let receipt = DeliveryReceipt::sign(body, key).map_err(|_| NetworkError::Ledger)?;
        write(
            &mut send,
            &receipt.to_wire().map_err(|_| NetworkError::Ledger)?,
        )
        .await?;
        send.finish().map_err(|_| NetworkError::Transport)?;
        Ok(Some(event.id))
    })
    .await
    .map_err(|_| NetworkError::Deadline)?;
    guard.success = result.is_ok();
    result
}

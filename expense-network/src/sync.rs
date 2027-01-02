// SPDX-License-Identifier: AGPL-3.0-or-later
//! Version 2: bounded batch push or one historical closure pull. Each session
//! starts from newly authenticated heads; never reuse an old authorization.
use super::*;
use expense_store::{ClosureBundle, MAX_CATCHUP_WIRE_BYTES, MAX_OUTBOX_BYTES};
use std::collections::BTreeSet;

pub const SYNC_ALPN: &[u8] = b"decentralized-expenses/epoch-sync/v2";
pub const MAX_BATCH_EVENTS: usize = 32;
pub const MAX_BATCH_BYTES: usize = MAX_OUTBOX_BYTES;
const BATCH: u8 = 1;
const CLOSURE: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Served {
    Batch(Vec<Id>),
    Closure { previous: Id },
}

async fn write_u32(send: &mut SendStream, value: usize) -> Result<()> {
    let n = u32::try_from(value).map_err(|_| NetworkError::Protocol)?;
    write(send, &n.to_be_bytes()).await
}

async fn read_u32(recv: &mut RecvStream) -> Result<usize> {
    let mut bytes = [0; 4];
    read(recv, &mut bytes).await?;
    Ok(u32::from_be_bytes(bytes) as usize)
}

fn finish(send: &mut SendStream) -> Result<()> {
    send.finish().map_err(|_| NetworkError::Transport)
}

async fn send_frame(send: &mut SendStream, wire: &[u8], max: usize) -> Result<()> {
    if wire.is_empty() || wire.len() > max {
        return Err(NetworkError::Protocol);
    }
    write_u32(send, wire.len()).await?;
    write(send, wire).await
}

async fn read_frame(recv: &mut RecvStream, max: usize) -> Result<Vec<u8>> {
    let len = read_u32(recv).await?;
    if len == 0 || len > max {
        return Err(NetworkError::Protocol);
    }
    let mut wire = vec![0; len];
    read(recv, &mut wire).await?;
    Ok(wire)
}

/// Push at most 32 events and 1 MiB of canonical event bytes. The entire
/// ordered receipt list must arrive and match before any receipt is applied.
/// A lost response leaves the durable queue available for a fresh attempt.
pub async fn push_batch(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<Vec<Id>> {
    let mut guard = Attempt {
        conn,
        success: false,
    };
    let result = tokio::time::timeout(DEADLINE, async {
        let channel = binding(conn, pin, Side::Client, SYNC_ALPN)?;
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
        let batch = store
            .peer_outbox(&peer, channel, MAX_BATCH_EVENTS)
            .map_err(|_| NetworkError::Store)?;
        write(&mut send, &[BATCH]).await?;
        write_u32(&mut send, batch.len()).await?;
        for event in &batch {
            send_frame(&mut send, &event.wire, MAX_EPOCH_EVENT_WIRE_BYTES).await?;
        }
        finish(&mut send)?;
        let count = read_u32(&mut recv).await?;
        if count != batch.len() {
            return Err(NetworkError::Protocol);
        }
        let mut receipts = Vec::with_capacity(count);
        for event in &batch {
            let mut wire = [0; DELIVERY_RECEIPT_BYTES];
            read(&mut recv, &mut wire).await?;
            let receipt = DeliveryReceipt::from_wire(&wire).map_err(|_| NetworkError::Ledger)?;
            if receipt.body.event != event.id {
                return Err(NetworkError::Protocol);
            }
            receipts.push(wire);
        }
        eof(&mut recv).await?;
        // Individually verified and committed. If a later signature fails, a
        // valid earlier receipt stays durable and only the remainder retries.
        for wire in receipts {
            store
                .peer_record_receipt(&peer, channel, &wire)
                .map_err(|_| NetworkError::Store)?;
        }
        Ok(batch.into_iter().map(|event| event.id).collect())
    })
    .await
    .map_err(|_| NetworkError::Deadline)?;
    guard.success = result.is_ok();
    result
}

/// Obtain exactly one successor of the local applied membership head.
/// The source must be ready, and learns the requested head directly from the
/// signed session hello, not from an arbitrary request parameter.
pub async fn pull_next_closure(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<Id> {
    let mut guard = Attempt {
        conn,
        success: false,
    };
    let result = tokio::time::timeout(DEADLINE, async {
        let channel = binding(conn, pin, Side::Client, SYNC_ALPN)?;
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
        let previous = store
            .ledger()
            .map_err(|_| NetworkError::Store)?
            .applied_head();
        if !peer.remote_ready() || peer.remote_applied_head() == previous {
            return Err(NetworkError::Protocol);
        }
        write(&mut send, &[CLOSURE]).await?;
        finish(&mut send)?;
        let wire = read_frame(&mut recv, MAX_CATCHUP_WIRE_BYTES).await?;
        eof(&mut recv).await?;
        // Validate the requested predecessor before admitting a transition.
        // Store still independently verifies owner signature, committed seal,
        // event membership, financial invariants and all causal dependencies.
        let bundle = ClosureBundle::from_wire(&wire).map_err(|_| NetworkError::Store)?;
        if bundle.commit.body.previous != previous {
            return Err(NetworkError::Protocol);
        }
        let head = bundle.commit.id;
        drop(bundle);
        store
            .peer_apply_catchup(&peer, channel, &wire)
            .map_err(|_| NetworkError::Store)?;
        if store
            .ledger()
            .map_err(|_| NetworkError::Store)?
            .applied_head()
            != head
        {
            return Err(NetworkError::Store);
        }
        Ok(head)
    })
    .await
    .map_err(|_| NetworkError::Deadline)?;
    guard.success = result.is_ok();
    result
}

/// Accept exactly one request on v2. No remote endpoint or member selection,
/// unrestricted history query, or follow-on request on a stale capability.
pub async fn serve_sync(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<Served> {
    let mut guard = Attempt {
        conn,
        success: false,
    };
    let result = tokio::time::timeout(DEADLINE, async {
        let channel = binding(conn, pin, Side::Server, SYNC_ALPN)?;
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
        let mut op = [0; 1];
        read(&mut recv, &mut op).await?;
        match op[0] {
            BATCH => {
                // Check alignment even for an empty batch.
                store
                    .peer_outbox(&peer, channel, 0)
                    .map_err(|_| NetworkError::Store)?;
                let count = read_u32(&mut recv).await?;
                if count > MAX_BATCH_EVENTS {
                    return Err(NetworkError::Protocol);
                }
                let mut events = Vec::with_capacity(count);
                let mut ids = BTreeSet::new();
                let mut remaining = MAX_BATCH_BYTES;
                for _ in 0..count {
                    let wire =
                        read_frame(&mut recv, remaining.min(MAX_EPOCH_EVENT_WIRE_BYTES)).await?;
                    remaining -= wire.len();
                    let event = EpochEvent::from_wire(&wire).map_err(|_| NetworkError::Ledger)?;
                    if !ids.insert(event.id) {
                        return Err(NetworkError::Protocol);
                    }
                    events.push((event.id, wire));
                }
                // A truncated, oversized, duplicate-ID, malformed or trailing
                // frame does not mutate the ledger. Semantic rejection after
                // admission can leave individually accepted events durable.
                eof(&mut recv).await?;
                for (_, wire) in &events {
                    store
                        .peer_ingest_event(&peer, channel, wire)
                        .map_err(|_| NetworkError::Store)?;
                }
                // Check all are accepted (not just pending) before sending any
                // signed receipt. Parents in the same batch can activate children.
                let mut receipts = Vec::with_capacity(count);
                for (id, _) in &events {
                    let body = store
                        .peer_delivery_body(&peer, channel, *id)
                        .map_err(|_| NetworkError::Store)?;
                    let receipt =
                        DeliveryReceipt::sign(body, key).map_err(|_| NetworkError::Ledger)?;
                    receipts.push(receipt.to_wire().map_err(|_| NetworkError::Ledger)?);
                }
                write_u32(&mut send, count).await?;
                for wire in receipts {
                    write(&mut send, &wire).await?;
                }
                finish(&mut send)?;
                Ok(Served::Batch(
                    events.into_iter().map(|(id, _)| id).collect(),
                ))
            }
            CLOSURE => {
                eof(&mut recv).await?;
                let previous = peer.remote_applied_head();
                let wire = store
                    .peer_export_catchup(&peer, channel, previous)
                    .map_err(|_| NetworkError::Store)?
                    .ok_or(NetworkError::Protocol)?;
                send_frame(&mut send, &wire, MAX_CATCHUP_WIRE_BYTES).await?;
                finish(&mut send)?;
                // This only means that a closure was served, NOT that the
                // recipient applied or saved it. Receiver's next signed head
                // selects the next closure (or retries the same one).
                Ok(Served::Closure { previous })
            }
            _ => Err(NetworkError::Protocol),
        }
    })
    .await
    .map_err(|_| NetworkError::Deadline)?;
    guard.success = result.is_ok();
    result
}

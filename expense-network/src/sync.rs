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
        send_batch(store, &peer, channel, &mut send, &mut recv).await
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
        pull_closure(store, &peer, channel, &mut send, &mut recv).await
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
            BATCH => receive_batch(store, key, &peer, channel, &mut send, &mut recv).await,
            CLOSURE => serve_closure(store, &peer, channel, &mut send, &mut recv).await,
            _ => Err(NetworkError::Protocol),
        }
    })
    .await
    .map_err(|_| NetworkError::Deadline)?;
    guard.success = result.is_ok();
    result
}

async fn send_batch(
    store: &mut EpochStore,
    peer: &AuthenticatedPeer,
    channel: Id,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<Vec<Id>> {
    let batch = store
        .peer_outbox(peer, channel, MAX_BATCH_EVENTS)
        .map_err(|_| NetworkError::Store)?;
    write(send, &[BATCH]).await?;
    write_u32(send, batch.len()).await?;
    for event in &batch {
        send_frame(send, &event.wire, MAX_EPOCH_EVENT_WIRE_BYTES).await?;
    }
    finish(send)?;
    let count = read_u32(recv).await?;
    if count != batch.len() {
        return Err(NetworkError::Protocol);
    }
    let mut receipts = Vec::with_capacity(count);
    for event in &batch {
        let mut wire = [0; DELIVERY_RECEIPT_BYTES];
        read(recv, &mut wire).await?;
        let receipt = DeliveryReceipt::from_wire(&wire).map_err(|_| NetworkError::Ledger)?;
        if receipt.body.event != event.id {
            return Err(NetworkError::Protocol);
        }
        receipts.push(wire);
    }
    eof(recv).await?;
    // Individually verified and committed. If a later signature fails, a
    // valid earlier receipt stays durable and only the remainder retries.
    for wire in receipts {
        store
            .peer_record_receipt(peer, channel, &wire)
            .map_err(|_| NetworkError::Store)?;
    }
    Ok(batch.into_iter().map(|event| event.id).collect())
}

async fn pull_closure(
    store: &mut EpochStore,
    peer: &AuthenticatedPeer,
    channel: Id,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<Id> {
    let previous = store
        .ledger()
        .map_err(|_| NetworkError::Store)?
        .applied_head();
    if !peer.remote_ready() || peer.remote_applied_head() == previous {
        return Err(NetworkError::Protocol);
    }
    write(send, &[CLOSURE]).await?;
    finish(send)?;
    receive_closure(store, peer, channel, previous, recv).await
}

async fn receive_closure(
    store: &mut EpochStore,
    peer: &AuthenticatedPeer,
    channel: Id,
    previous: Id,
    recv: &mut RecvStream,
) -> Result<Id> {
    let wire = read_frame(recv, MAX_CATCHUP_WIRE_BYTES).await?;
    eof(recv).await?;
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
        .peer_apply_catchup(peer, channel, &wire)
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
}

async fn receive_batch(
    store: &mut EpochStore,
    key: &SigningKey,
    peer: &AuthenticatedPeer,
    channel: Id,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<Served> {
    // Check alignment even for an empty batch.
    store
        .peer_outbox(peer, channel, 0)
        .map_err(|_| NetworkError::Store)?;
    let count = read_u32(recv).await?;
    if count > MAX_BATCH_EVENTS {
        return Err(NetworkError::Protocol);
    }
    let mut events = Vec::with_capacity(count);
    let mut ids = BTreeSet::new();
    let mut remaining = MAX_BATCH_BYTES;
    for _ in 0..count {
        let wire = read_frame(recv, remaining.min(MAX_EPOCH_EVENT_WIRE_BYTES)).await?;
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
    eof(recv).await?;
    for (_, wire) in &events {
        store
            .peer_ingest_event(peer, channel, wire)
            .map_err(|_| NetworkError::Store)?;
    }
    // Check all are accepted (not just pending) before sending any
    // signed receipt. Parents in the same batch can activate children.
    let mut receipts = Vec::with_capacity(count);
    for (id, _) in &events {
        let body = store
            .peer_delivery_body(peer, channel, *id)
            .map_err(|_| NetworkError::Store)?;
        let receipt = DeliveryReceipt::sign(body, key).map_err(|_| NetworkError::Ledger)?;
        receipts.push(receipt.to_wire().map_err(|_| NetworkError::Ledger)?);
    }
    write_u32(send, count).await?;
    for wire in receipts {
        write(send, &wire).await?;
    }
    finish(send)?;
    Ok(Served::Batch(
        events.into_iter().map(|(id, _)| id).collect(),
    ))
}

async fn serve_closure(
    store: &mut EpochStore,
    peer: &AuthenticatedPeer,
    channel: Id,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<Served> {
    eof(recv).await?;
    let previous = peer.remote_applied_head();
    let wire = store
        .peer_export_catchup(peer, channel, previous)
        .map_err(|_| NetworkError::Store)?
        .ok_or(NetworkError::Protocol)?;
    send_frame(send, &wire, MAX_CATCHUP_WIRE_BYTES).await?;
    finish(send)?;
    // This only means that a closure was served, NOT that the
    // recipient applied or saved it. Receiver's next signed head
    // selects the next closure (or retries the same one).
    Ok(Served::Closure { previous })
}

/// V3 adds automatic head-based selection and an offered historical closure.
/// V2 remains unchanged on its own ALPN.
pub const AUTO_ALPN: &[u8] = b"decentralized-expenses/epoch-auto/v3";
/// V4 exchanges bounded live batches in both directions on one connection.
pub const DUPLEX_ALPN: &[u8] = b"decentralized-expenses/epoch-duplex/v4";
const DUPLEX_DONE: &[u8] = b"expense-duplex/v4/done";
const OFFER: u8 = 3;
const DEFER: u8 = 4;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncStep {
    Batch(Vec<Id>),
    Duplex { sent: Vec<Id>, received: Vec<Id> },
    PulledClosure(Id),
    OfferedClosure(Id),
    Deferred,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AutoServed {
    Existing(Served),
    Duplex { sent: Vec<Id>, received: Vec<Id> },
    ReceivedClosure(Id),
    Deferred,
}

#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Batch,
    Pull,
    Offer,
    Defer,
}

/// A head claim is not proof of global freshness. Only a locally known
/// predecessor may be offered; an unknown remote ready head can be tried as
/// a source, but the owner-signed closure still must validate locally.
fn plan(store: &EpochStore, peer: &AuthenticatedPeer) -> Result<Plan> {
    let ledger = store.ledger().map_err(|_| NetworkError::Store)?;
    let applied = ledger.applied_head();
    let known = ledger
        .history()
        .current()
        .map_err(|_| NetworkError::Ledger)?
        .head;
    let remote = peer.remote_applied_head();
    let local_epoch = ledger
        .history()
        .historical(applied)
        .ok_or(NetworkError::Ledger)?
        .epoch;
    let remote_epoch = ledger.history().historical(remote).map(|h| h.epoch);
    if peer.aligned() {
        Ok(Plan::Batch)
    } else if known == applied
        && remote != applied
        && remote_epoch.is_some_and(|epoch| epoch < local_epoch)
    {
        Ok(Plan::Offer)
    } else if peer.remote_ready()
        && remote != applied
        && remote_epoch.is_none_or(|epoch| epoch > local_epoch)
    {
        Ok(Plan::Pull)
    } else {
        Ok(Plan::Defer)
    }
}

/// One automatic transfer on a fully handshaken V3 client connection.
/// A subsequent step must authenticate again, including after a closure.
pub async fn auto_step(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<SyncStep> {
    auto_step_for(conn, store, key, pin, AUTO_ALPN).await
}

/// V4 uses the same closure/defer logic, but aligned peers exchange one
/// bounded batch each. The connection owner closes only after completion.
pub async fn duplex_step(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<SyncStep> {
    auto_step_for(conn, store, key, pin, DUPLEX_ALPN).await
}

async fn auto_step_for(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
    alpn: &[u8],
) -> Result<SyncStep> {
    let mut guard = Attempt {
        conn,
        success: false,
    };
    let result = tokio::time::timeout(DEADLINE, async {
        let channel = binding(conn, pin, Side::Client, alpn)?;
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
        match plan(store, &peer)? {
            Plan::Batch => {
                let sent = send_batch(store, &peer, channel, &mut send, &mut recv).await?;
                if alpn != DUPLEX_ALPN {
                    return Ok(SyncStep::Batch(sent));
                }
                // The same authenticated QUIC connection carries a second
                // stream in the opposite direction. No membership mutation
                // is permitted by live batch admission.
                let (mut send, mut recv) = conn
                    .accept_bi()
                    .await
                    .map_err(|_| NetworkError::Transport)?;
                let mut op = [0; 1];
                read(&mut recv, &mut op).await?;
                if op[0] != BATCH {
                    return Err(NetworkError::Protocol);
                }
                let Served::Batch(received) =
                    receive_batch(store, key, &peer, channel, &mut send, &mut recv).await?
                else {
                    return Err(NetworkError::Protocol);
                };
                // Do not close QUIC until the responder confirms it has
                // processed the signed reverse receipts and finished.
                let mut done_stream = conn
                    .accept_uni()
                    .await
                    .map_err(|_| NetworkError::Transport)?;
                let mut done = [0; DUPLEX_DONE.len()];
                read(&mut done_stream, &mut done).await?;
                eof(&mut done_stream).await?;
                if done != DUPLEX_DONE {
                    return Err(NetworkError::Protocol);
                }
                Ok(SyncStep::Duplex { sent, received })
            }
            Plan::Pull => Ok(SyncStep::PulledClosure(
                pull_closure(store, &peer, channel, &mut send, &mut recv).await?,
            )),
            Plan::Offer => {
                let wire = store
                    .peer_export_catchup(&peer, channel, peer.remote_applied_head())
                    .map_err(|_| NetworkError::Store)?
                    .ok_or(NetworkError::Protocol)?;
                let head = ClosureBundle::from_wire(&wire)
                    .map_err(|_| NetworkError::Store)?
                    .commit
                    .id;
                write(&mut send, &[OFFER]).await?;
                send_frame(&mut send, &wire, MAX_CATCHUP_WIRE_BYTES).await?;
                finish(&mut send)?;
                let mut ack = [0; 32];
                read(&mut recv, &mut ack).await?;
                eof(&mut recv).await?;
                if ack != head {
                    return Err(NetworkError::Protocol);
                }
                // Channel-authenticated progress hint only. The next signed
                // session head determines the next offer; no queue is deleted.
                Ok(SyncStep::OfferedClosure(head))
            }
            Plan::Defer => {
                write(&mut send, &[DEFER]).await?;
                finish(&mut send)?;
                eof(&mut recv).await?;
                Ok(SyncStep::Deferred)
            }
        }
    })
    .await
    .map_err(|_| NetworkError::Deadline)?;
    guard.success = result.is_ok();
    result
}

/// Trusted runtime must select pin from the provisioned endpoint map. No
/// remote-supplied member mapping. Exactly one request per invocation.
pub async fn serve_auto(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<AutoServed> {
    serve_auto_for(conn, store, key, pin, AUTO_ALPN).await
}

pub async fn serve_duplex(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
) -> Result<AutoServed> {
    serve_auto_for(conn, store, key, pin, DUPLEX_ALPN).await
}

async fn serve_auto_for(
    conn: &Connection,
    store: &mut EpochStore,
    key: &SigningKey,
    pin: PeerPin,
    alpn: &[u8],
) -> Result<AutoServed> {
    let mut guard = Attempt {
        conn,
        success: false,
    };
    let result = tokio::time::timeout(DEADLINE, async {
        let channel = binding(conn, pin, Side::Server, alpn)?;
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
                let first = receive_batch(store, key, &peer, channel, &mut send, &mut recv).await?;
                if alpn != DUPLEX_ALPN {
                    return Ok(AutoServed::Existing(first));
                }
                let Served::Batch(received) = first else {
                    return Err(NetworkError::Protocol);
                };
                let (mut send, mut recv) =
                    conn.open_bi().await.map_err(|_| NetworkError::Transport)?;
                let sent = send_batch(store, &peer, channel, &mut send, &mut recv).await?;
                let mut done = conn.open_uni().await.map_err(|_| NetworkError::Transport)?;
                write(&mut done, DUPLEX_DONE).await?;
                finish(&mut done)?;
                Ok(AutoServed::Duplex { sent, received })
            }
            CLOSURE => Ok(AutoServed::Existing(
                serve_closure(store, &peer, channel, &mut send, &mut recv).await?,
            )),
            OFFER => {
                let previous = store
                    .ledger()
                    .map_err(|_| NetworkError::Store)?
                    .applied_head();
                if !peer.remote_ready() || peer.remote_applied_head() == previous {
                    return Err(NetworkError::Protocol);
                }
                let head = receive_closure(store, &peer, channel, previous, &mut recv).await?;
                // This head was applied durably, but the initiator must not
                // treat this unsigned application acknowledgement as evidence
                // beyond the authenticated connection.
                write(&mut send, &head).await?;
                finish(&mut send)?;
                Ok(AutoServed::ReceivedClosure(head))
            }
            DEFER => {
                eof(&mut recv).await?;
                finish(&mut send)?;
                Ok(AutoServed::Deferred)
            }
            _ => Err(NetworkError::Protocol),
        }
    })
    .await
    .map_err(|_| NetworkError::Deadline)?;
    guard.success = result.is_ok();
    result
}

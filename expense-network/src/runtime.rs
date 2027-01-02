// SPDX-License-Identifier: AGPL-3.0-or-later
//! Foreground, single-store runtime. One elected dialer per pair and one
//! session at a time. The hosting application owns the endpoint and lifecycle.
use super::*;
use iroh::{endpoint::Incoming, Endpoint};
use std::future::{pending, Future};
use std::time::Instant;

const INBOUND_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
const CLOSE_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeStop {
    Shutdown,
    EndpointClosed,
}

#[derive(Debug)]
pub enum RuntimeEvent {
    Outbound(PeerStatus),
    Inbound {
        endpoint: Option<EndpointId>,
        result: Result<AutoServed>,
    },
}

enum Work {
    Incoming(Option<Box<Incoming>>),
    Due,
    Command(Option<Box<crate::commands::Command>>),
}

async fn wait_due(due: Option<Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await,
        None => pending::<()>().await,
    }
}

async fn inbound(
    incoming: Incoming,
    endpoint: &Endpoint,
    scheduler: &PeerScheduler,
    store: &mut EpochStore,
    key: &SigningKey,
) -> RuntimeEvent {
    let conn = match tokio::time::timeout(INBOUND_HANDSHAKE_DEADLINE, incoming).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(_)) => {
            return RuntimeEvent::Inbound {
                endpoint: None,
                result: Err(NetworkError::Transport),
            }
        }
        Err(_) => {
            return RuntimeEvent::Inbound {
                endpoint: None,
                result: Err(NetworkError::Deadline),
            }
        }
    };
    let remote = conn.remote_id();
    let mut guard = Attempt {
        conn: &conn,
        success: false,
    };
    // Only lower endpoint IDs may initiate. This rule is symmetric on both
    // replicas and gives the wait-for graph a strict order (no dial cycles).
    let result = if remote >= endpoint.id() || conn.alpn() != DUPLEX_ALPN {
        Err(NetworkError::PeerPin)
    } else if let Some(pin) = scheduler.pin_for(remote) {
        match serve_duplex(&conn, store, key, pin).await {
            Ok(served) => {
                // Keep the connection alive while the initiator consumes
                // the last response and closes. Dropping the last handle too
                // early can abandon buffered QUIC data.
                match tokio::time::timeout(CLOSE_DEADLINE, conn.closed()).await {
                    Ok(_) => Ok(served),
                    Err(_) => Err(NetworkError::Deadline),
                }
            }
            Err(error) => Err(error),
        }
    } else {
        Err(NetworkError::PeerPin)
    };
    guard.success = result.is_ok();
    RuntimeEvent::Inbound {
        endpoint: Some(remote),
        result,
    }
}

fn changed(event: &RuntimeEvent) -> bool {
    match event {
        RuntimeEvent::Outbound(status) => match &status.last_result {
            Some(Ok(SyncStep::Duplex { received, .. })) => !received.is_empty(),
            Some(Ok(SyncStep::PulledClosure(_))) => true,
            _ => false,
        },
        RuntimeEvent::Inbound { result, .. } => match result {
            Ok(AutoServed::Duplex { received, .. }) => !received.is_empty(),
            Ok(AutoServed::ReceivedClosure(_)) => true,
            _ => false,
        },
    }
}

async fn wait_command(
    inbox: &mut Option<&mut CommandInbox>,
) -> Option<Box<crate::commands::Command>> {
    match inbox {
        Some(inbox) => inbox.receiver.recv().await.map(Box::new),
        None => pending().await,
    }
}

/// Run until the supplied shutdown future resolves or the endpoint closes.
/// Both peers must run this same election policy and provision each other's
/// endpoint/member pins. The endpoint must listen on DUPLEX_ALPN.
///
/// This function exclusively borrows the store. Incoming sessions and due
/// outgoing sessions are selected without concurrently borrowing it. Only
/// one active attempt is driven, with bounded deadlines and no spawned task
/// queue. Shutdown cancels an in-flight attempt; its already committed
/// events/receipts stay durable. The host must close the endpoint, and may
/// edit the store or reconfigure the scheduler between runs.
///
/// Election prevents cycles among cooperating runtimes, not all contention
/// or timeouts (a higher peer may still be busy with another connection).
/// There is no public-listener rate limiter or Android service here.
pub async fn run_foreground<S, F>(
    endpoint: &Endpoint,
    scheduler: &mut PeerScheduler,
    store: &mut EpochStore,
    key: &SigningKey,
    shutdown: S,
    on_event: F,
) -> RuntimeStop
where
    S: Future<Output = ()>,
    F: FnMut(RuntimeEvent),
{
    run_loop(endpoint, scheduler, store, key, None, shutdown, on_event).await
}

/// Like run_foreground, but processes trusted local commands between bounded
/// network attempts. No concurrent mutable store access or mid-session edits.
/// The host owns the inbox; on return drop it to reject remaining requests.
pub async fn run_with_commands<S, F>(
    endpoint: &Endpoint,
    scheduler: &mut PeerScheduler,
    store: &mut EpochStore,
    key: &SigningKey,
    inbox: &mut CommandInbox,
    shutdown: S,
    on_event: F,
) -> RuntimeStop
where
    S: Future<Output = ()>,
    F: FnMut(RuntimeEvent),
{
    run_loop(
        endpoint,
        scheduler,
        store,
        key,
        Some(inbox),
        shutdown,
        on_event,
    )
    .await
}

async fn run_loop<S, F>(
    endpoint: &Endpoint,
    scheduler: &mut PeerScheduler,
    store: &mut EpochStore,
    key: &SigningKey,
    mut inbox: Option<&mut CommandInbox>,
    shutdown: S,
    mut on_event: F,
) -> RuntimeStop
where
    S: Future<Output = ()>,
    F: FnMut(RuntimeEvent),
{
    tokio::pin!(shutdown);
    loop {
        let due = scheduler.next_runtime_due(endpoint.id());
        // Unbiased selection between ready inbound and outbound work; shutdown
        // takes priority over starting/continuing a session.
        let choose = async {
            tokio::select! {
                incoming = endpoint.accept() => Work::Incoming(incoming.map(Box::new)),
                _ = wait_due(due) => Work::Due,
                command = wait_command(&mut inbox) => Work::Command(command),
            }
        };
        let work = tokio::select! {
            biased;
            _ = &mut shutdown => return RuntimeStop::Shutdown,
            work = choose => work,
        };
        if matches!(&work, Work::Incoming(None)) {
            return RuntimeStop::EndpointClosed;
        }
        let work = match work {
            Work::Command(Some(command)) => {
                crate::commands::execute(*command, store, key, scheduler);
                continue;
            }
            Work::Command(None) => {
                inbox = None;
                continue;
            }
            work => work,
        };
        let attempt = async {
            match work {
                Work::Incoming(Some(incoming)) => {
                    Some(inbound(*incoming, endpoint, scheduler, store, key).await)
                }
                Work::Due => scheduler
                    .run_runtime_due(endpoint, store, key)
                    .await
                    .map(RuntimeEvent::Outbound),
                Work::Incoming(None) | Work::Command(_) => None,
            }
        };
        let event = tokio::select! {
            biased;
            _ = &mut shutdown => return RuntimeStop::Shutdown,
            event = attempt => event,
        };
        if let Some(event) = event {
            if changed(&event) {
                scheduler.notify_local_change();
            }
            on_event(event);
        }
    }
}

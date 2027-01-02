// SPDX-License-Identifier: AGPL-3.0-or-later
//! Trusted local application interface; not a network API or an FFI ABI.
use super::*;
use expense_ledger::{EventBody, IngestReport, Kind, LedgerError, Projection, MAX_MEMBERS};
use expense_money::Expense;
use tokio::sync::{mpsc, oneshot};

pub const COMMAND_CAPACITY: usize = 16;

#[derive(Clone, Debug)]
pub struct ExpenseDraft {
    /// Pin the finalized membership head seen by the editor.
    pub expected_head: Id,
    /// Caller-generated unique, stable expense ID; reuse for retry.
    pub expense: Id,
    /// None creates; Some(existing revision) edits exactly that revision.
    pub parent: Option<Id>,
    pub payload: Expense,
}

#[derive(Debug)]
pub struct AppSnapshot {
    pub group: Id,
    pub head: Id,
    pub local_member: Id,
    pub projection: Projection,
    pub peers: Vec<PeerStatus>,
}

#[derive(Debug)]
pub struct SavedExpense {
    pub event: Id,
    pub report: IngestReport,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CommandError {
    QueueFull,
    RuntimeClosed,
    TooLarge,
    StaleHead,
    RevisionConflict,
    Ledger(LedgerError),
    Store,
}

pub type CommandReply<T> = oneshot::Receiver<std::result::Result<T, CommandError>>;

#[derive(Clone)]
pub struct CommandClient {
    sender: mpsc::Sender<Command>,
}

/// Only the owning runtime can drain commands.
pub struct CommandInbox {
    pub(crate) receiver: mpsc::Receiver<Command>,
}

pub(crate) enum Command {
    Snapshot(oneshot::Sender<std::result::Result<AppSnapshot, CommandError>>),
    Save(
        Box<ExpenseDraft>,
        oneshot::Sender<std::result::Result<SavedExpense, CommandError>>,
    ),
}

pub fn application_commands() -> (CommandClient, CommandInbox) {
    let (sender, receiver) = mpsc::channel(COMMAND_CAPACITY);
    (CommandClient { sender }, CommandInbox { receiver })
}

impl CommandClient {
    fn enqueue(&self, command: Command) -> std::result::Result<(), CommandError> {
        self.sender.try_send(command).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => CommandError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => CommandError::RuntimeClosed,
        })
    }

    /// Enqueue a read without blocking the caller. Await the reply separately.
    pub fn snapshot(&self) -> std::result::Result<CommandReply<AppSnapshot>, CommandError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue(Command::Snapshot(tx))?;
        Ok(rx)
    }

    /// Queue a bounded draft, not a pre-signed event. The actor supplies the
    /// authoritative group, epoch and author and signs only at execution time.
    pub fn save_expense(
        &self,
        draft: ExpenseDraft,
    ) -> std::result::Result<CommandReply<SavedExpense>, CommandError> {
        let p = &draft.payload;
        if p.currency.len() > 3
            || p.note.len() > 1024
            || p.paid.len() > MAX_MEMBERS
            || p.shares.len() > MAX_MEMBERS
            || p.paid.keys().chain(p.shares.keys()).any(|id| id.len() > 64)
        {
            return Err(CommandError::TooLarge);
        }
        let (tx, rx) = oneshot::channel();
        self.enqueue(Command::Save(Box::new(draft), tx))?;
        Ok(rx)
    }
}

fn save(
    store: &mut EpochStore,
    key: &SigningKey,
    draft: ExpenseDraft,
) -> std::result::Result<SavedExpense, CommandError> {
    let ledger = store.ledger().map_err(|_| CommandError::Store)?;
    let snapshot = ledger.history().current().map_err(CommandError::Ledger)?;
    if snapshot.head != ledger.applied_head() || draft.expected_head != snapshot.head {
        return Err(CommandError::StaleHead);
    }
    let body = EventBody {
        group: ledger.history().group(),
        epoch: snapshot.epoch,
        author: member_id(&key.verifying_key().to_bytes()),
        expense: draft.expense,
        kind: if draft.parent.is_some() {
            Kind::Edit
        } else {
            Kind::Create
        },
        parents: draft.parent.into_iter().collect(),
        payload: Some(draft.payload),
    };
    let event = EpochEvent::sign(snapshot.head, body, key).map_err(CommandError::Ledger)?;
    // An exact retry is idempotent. Otherwise require the currently visible
    // unconflicted revision; never silently overwrite an intervening edit.
    if !ledger
        .inventory()
        .map_err(CommandError::Ledger)?
        .contains(&event.id)
    {
        let projection = ledger.projection().map_err(CommandError::Ledger)?;
        let existing = projection.expenses.iter().find(|e| e.id == draft.expense);
        match (draft.parent, existing) {
            (None, None) => {}
            (Some(parent), Some(e))
                if !e.conflict
                    && e.payload.is_some()
                    && e.heads == [parent]
                    && e.selected == Some(parent) => {}
            _ => return Err(CommandError::RevisionConflict),
        }
    }
    let wire = event.to_wire().map_err(CommandError::Ledger)?;
    let report = store.ingest_wire(&wire).map_err(|e| match e {
        expense_store::StoreError::Ledger(error) => CommandError::Ledger(error),
        _ => CommandError::Store,
    })?;
    Ok(SavedExpense {
        event: event.id,
        report,
    })
}

pub(crate) fn execute(
    command: Command,
    store: &mut EpochStore,
    key: &SigningKey,
    scheduler: &mut PeerScheduler,
) {
    match command {
        Command::Snapshot(reply) => {
            if reply.is_closed() {
                return;
            }
            let result = (|| {
                let ledger = store.ledger().map_err(|_| CommandError::Store)?;
                Ok(AppSnapshot {
                    group: ledger.history().group(),
                    head: ledger.applied_head(),
                    local_member: member_id(&key.verifying_key().to_bytes()),
                    projection: ledger.projection().map_err(CommandError::Ledger)?,
                    peers: scheduler.statuses().cloned().collect(),
                })
            })();
            let _ = reply.send(result);
        }
        Command::Save(draft, reply) => {
            // Dropping a reply before execution cancels the queued request.
            // After execution starts, the durable commit may succeed even
            // if the caller drops the reply. Retry the same draft or query.
            if reply.is_closed() {
                return;
            }
            let result = save(store, key, *draft);
            if result.is_ok() {
                scheduler.notify_local_change();
            }
            let _ = reply.send(result);
        }
    }
}

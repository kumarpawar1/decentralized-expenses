// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::splits::valid_token;
use crate::{exponent, validate_exact, Allocation, MoneyError};
use std::collections::{BTreeMap, BTreeSet};

/// One selected, active expense. Exactly one currency per expense; no implicit FX.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Expense {
    pub currency: String,
    pub amount: i64,
    pub note: String,
    pub paid: Allocation,
    pub shares: Allocation,
}

/// Accumulated balances need more bits than any single expense. Positive is owed
/// money, negative owes money. Currency maps remain completely independent.
pub type CurrencyBalances = BTreeMap<String, BTreeMap<String, i128>>;

impl Expense {
    pub fn validate(&self, roster: &BTreeSet<String>) -> Result<(), MoneyError> {
        exponent(&self.currency)?;
        if self.note.encode_utf16().count() > 256 {
            return Err(MoneyError::InvalidNote);
        }
        validate_exact(self.amount, &self.paid)?;
        validate_exact(self.amount, &self.shares)?;
        for id in self.paid.keys().chain(self.shares.keys()) {
            if !valid_token(id, false) {
                return Err(MoneyError::InvalidIdentifier);
            }
            if !roster.contains(id) {
                return Err(MoneyError::UnknownParticipant);
            }
        }
        Ok(())
    }
}

/// Pure projection from active expense payloads selected by the ledger.
/// No event IDs, deduplication, conflict resolution or membership history here:
/// caller must supply exactly one active revision per expense and its authorized roster.
/// This first slice supports a single static group, matching the reference model.
pub fn project_balances(
    expenses: &[Expense],
    roster: &BTreeSet<String>,
) -> Result<CurrencyBalances, MoneyError> {
    if roster.is_empty() || roster.len() > 100 {
        return Err(MoneyError::ParticipantCount);
    }
    if roster.iter().any(|id| !valid_token(id, false)) {
        return Err(MoneyError::InvalidIdentifier);
    }
    if expenses.len() > 100_000 {
        return Err(MoneyError::EventLimit);
    }
    let mut result = CurrencyBalances::new();
    for expense in expenses {
        expense.validate(roster)?;
        let currency = result.entry(expense.currency.clone()).or_default();
        for (id, &paid) in &expense.paid {
            *currency.entry(id.clone()).or_default() += paid as i128;
        }
        for (id, &share) in &expense.shares {
            *currency.entry(id.clone()).or_default() -= share as i128;
        }
    }
    // With at most 100,000 bounded expenses, neither accumulation nor sum can
    // overflow i128. Fail closed if financial conservation ever regresses.
    if result
        .values()
        .any(|balances| balances.values().sum::<i128>() != 0)
    {
        return Err(MoneyError::Unbalanced);
    }
    Ok(result)
}

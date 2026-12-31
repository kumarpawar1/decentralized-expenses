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

/// Aggregate suggestion, potentially larger than the maximum individual expense.
/// Recording it requires separately bounded, authorized settlement events.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WideTransfer {
    pub from: String,
    pub to: String,
    pub amount: i128,
}

/// Deterministic greedy settlement suggestions for a projected single currency.
/// This does not transfer money or change the balance.
pub fn settlement_plan_wide(
    balances: &BTreeMap<String, i128>,
) -> Result<Vec<WideTransfer>, MoneyError> {
    if balances.len() > 100 {
        return Err(MoneyError::ParticipantCount);
    }
    const LIMIT: i128 = (crate::MAX_MINOR as i128) * 100_000;
    let (mut debtors, mut creditors) = (Vec::new(), Vec::new());
    let mut total = 0_i128;
    for (id, &balance) in balances {
        if !valid_token(id, false) {
            return Err(MoneyError::InvalidIdentifier);
        }
        if !(-LIMIT..=LIMIT).contains(&balance) {
            return Err(MoneyError::OutOfRange);
        }
        total += balance;
        match balance.cmp(&0) {
            std::cmp::Ordering::Less => debtors.push((id.clone(), -balance)),
            std::cmp::Ordering::Greater => creditors.push((id.clone(), balance)),
            std::cmp::Ordering::Equal => {}
        }
    }
    if total != 0 {
        return Err(MoneyError::Unbalanced);
    }
    let order = |a: &(String, i128), b: &(String, i128)| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0));
    debtors.sort_by(order);
    creditors.sort_by(order);
    let (mut d, mut c) = (0, 0);
    let mut result = Vec::new();
    while d < debtors.len() && c < creditors.len() {
        let amount = debtors[d].1.min(creditors[c].1);
        result.push(WideTransfer {
            from: debtors[d].0.clone(),
            to: creditors[c].0.clone(),
            amount,
        });
        debtors[d].1 -= amount;
        creditors[c].1 -= amount;
        if debtors[d].1 == 0 {
            d += 1;
        }
        if creditors[c].1 == 0 {
            c += 1;
        }
    }
    Ok(result)
}

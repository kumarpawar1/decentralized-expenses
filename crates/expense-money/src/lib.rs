// SPDX-License-Identifier: MIT OR Apache-2.0
//! Initial Rust port of exact financial primitives. Not a complete ledger.
use std::collections::BTreeMap;

mod projection;
mod splits;
pub use projection::{
    project_balances, settlement_plan_wide, CurrencyBalances, Expense, WideTransfer,
};
pub use splits::{allocate, split, Allocation, SplitMethod};

pub const MAX_MINOR: i64 = i64::MAX;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoneyError {
    InvalidFormat,
    UnknownCurrency,
    ExcessPrecision,
    OutOfRange,
    ParticipantCount,
    InvalidSign,
    Unbalanced,
    InvalidIdentifier,
    InvalidWeight,
    InvalidPercentage,
    UnknownParticipant,
    EventLimit,
    InvalidNote,
}

pub fn exponent(currency: &str) -> Result<u32, MoneyError> {
    match currency {
        "EUR" | "USD" | "GBP" | "INR" | "CHF" => Ok(2),
        "JPY" => Ok(0),
        "KWD" => Ok(3),
        _ => Err(MoneyError::UnknownCurrency),
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
fn canonical_whole(s: &str) -> bool {
    digits(s) && s.len() <= 19 && (s == "0" || !s.starts_with('0'))
}
fn bounded(n: i128) -> Result<i64, MoneyError> {
    if n < -(MAX_MINOR as i128) || n > MAX_MINOR as i128 {
        Err(MoneyError::OutOfRange)
    } else {
        Ok(n as i64)
    }
}

/// Canonical signed ASCII integer, with symmetric 64-bit bounds.
pub fn parse_minor(s: &str) -> Result<i64, MoneyError> {
    let (neg, magnitude) = match s.strip_prefix('-') {
        Some(x) => (true, x),
        None => (false, s),
    };
    if !canonical_whole(magnitude) || (neg && magnitude == "0") {
        return Err(MoneyError::InvalidFormat);
    }
    let n: i128 = magnitude.parse().map_err(|_| MoneyError::OutOfRange)?;
    bounded(if neg { -n } else { n })
}

/// Convert a decimal amount exactly; no rounding or floating point.
pub fn parse_money(s: &str, currency: &str) -> Result<i64, MoneyError> {
    let e = exponent(currency)?;
    let (neg, unsigned) = match s.strip_prefix('-') {
        Some(x) => (true, x),
        None => (false, s),
    };
    let (whole, frac) = match unsigned.split_once('.') {
        Some((a, b)) if digits(b) && b.len() <= 3 => (a, b),
        Some(_) => return Err(MoneyError::InvalidFormat),
        None => (unsigned, ""),
    };
    if !canonical_whole(whole) {
        return Err(MoneyError::InvalidFormat);
    }
    if frac.len() > e as usize {
        return Err(MoneyError::ExcessPrecision);
    }
    let whole: i128 = whole.parse().map_err(|_| MoneyError::OutOfRange)?;
    let fraction: i128 = if frac.is_empty() {
        0
    } else {
        frac.parse().map_err(|_| MoneyError::InvalidFormat)?
    };
    let n = whole * 10_i128.pow(e) + fraction * 10_i128.pow(e - frac.len() as u32);
    bounded(if neg { -n } else { n })
}

/// An exact split must conserve amount and each share must have the proper sign.
pub fn validate_exact(amount: i64, shares: &BTreeMap<String, i64>) -> Result<(), MoneyError> {
    bounded(amount as i128)?;
    if shares.is_empty() || shares.len() > 100 {
        return Err(MoneyError::ParticipantCount);
    }
    let mut sum = 0_i128;
    for &value in shares.values() {
        bounded(value as i128)?;
        if (amount < 0 && value > 0) || (amount >= 0 && value < 0) {
            return Err(MoneyError::InvalidSign);
        }
        sum += value as i128;
    }
    if sum != amount as i128 {
        return Err(MoneyError::Unbalanced);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transfer {
    pub from: String,
    pub to: String,
    pub amount: i64,
}

/// Deterministic greedy settlement plan for a single currency.
/// This is a suggestion, not a financial event or a minimum-transfer proof.
/// Caller supplies canonical ASCII participant IDs (protocol identity validation is separate).
pub fn settlement_plan(balances: &BTreeMap<String, i64>) -> Result<Vec<Transfer>, MoneyError> {
    let mut sum = 0_i128;
    let (mut debtors, mut creditors) = (Vec::new(), Vec::new());
    for (id, &value) in balances {
        bounded(value as i128)?;
        sum += value as i128;
        if value < 0 {
            debtors.push((id.clone(), -value));
        }
        if value > 0 {
            creditors.push((id.clone(), value));
        }
    }
    if sum != 0 {
        return Err(MoneyError::Unbalanced);
    }
    let order = |a: &(String, i64), b: &(String, i64)| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0));
    debtors.sort_by(order);
    creditors.sort_by(order);
    let (mut d, mut c) = (0, 0);
    let mut result = Vec::new();
    while d < debtors.len() && c < creditors.len() {
        let n = debtors[d].1.min(creditors[c].1);
        result.push(Transfer {
            from: debtors[d].0.clone(),
            to: creditors[c].0.clone(),
            amount: n,
        });
        debtors[d].1 -= n;
        creditors[c].1 -= n;
        if debtors[d].1 == 0 {
            d += 1;
        }
        if creditors[c].1 == 0 {
            c += 1;
        }
    }
    Ok(result)
}

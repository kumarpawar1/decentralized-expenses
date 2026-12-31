// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::{bounded, validate_exact, MoneyError};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub type Allocation = BTreeMap<String, i64>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SplitMethod {
    Equal,
    Shares,
    Percentage,
    Exact,
    Adjustment,
}

// A bounded ASCII token alphabet is sufficient for protocol hex IDs and
// synthetic identifiers. Restricting it avoids JSON escaping and ordering
// differences across implementations. Empty seeds are allowed.
pub(crate) fn valid_token(s: &str, allow_empty: bool) -> bool {
    (allow_empty || !s.is_empty())
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn check_inputs(values: &Allocation, seed: &str) -> Result<(), MoneyError> {
    if values.is_empty() || values.len() > 100 {
        return Err(MoneyError::ParticipantCount);
    }
    if !valid_token(seed, true) || values.keys().any(|id| !valid_token(id, false)) {
        return Err(MoneyError::InvalidIdentifier);
    }
    Ok(())
}

#[derive(Debug)]
struct Row<'a> {
    id: &'a str,
    units: i128,
    remainder: i128,
    tie: [u8; 32],
}

/// Largest-remainder proportional allocation with the reference SHA-256 tie-break.
/// Products and sums use i128, so 100 symmetric-i64 inputs cannot overflow.
/// All inputs and outputs are minor-unit integers, never floating point.
pub fn allocate(amount: i64, weights: &Allocation, seed: &str) -> Result<Allocation, MoneyError> {
    bounded(amount as i128)?;
    check_inputs(weights, seed)?;
    if weights.values().any(|&v| v < 0) {
        return Err(MoneyError::InvalidWeight);
    }
    let sum: i128 = weights.values().map(|&v| v as i128).sum();
    if sum == 0 {
        return Err(MoneyError::InvalidWeight);
    }
    let sign = if amount < 0 { -1_i128 } else { 1 };
    let magnitude = amount as i128 * sign;
    let mut rows: Vec<_> = weights
        .iter()
        .map(|(id, &weight)| {
            let product = magnitude * weight as i128;
            // Exact bytes of JSON.stringify([seed,id]) for the permitted alphabet.
            let tie = Sha256::digest(format!("[\"{seed}\",\"{id}\"]").as_bytes()).into();
            Row {
                id,
                units: product / sum,
                remainder: product % sum,
                tie,
            }
        })
        .collect();
    rows.sort_unstable_by(|a, b| {
        b.remainder
            .cmp(&a.remainder)
            .then_with(|| a.tie.cmp(&b.tie))
            .then_with(|| a.id.cmp(b.id))
    });
    let leftover = magnitude - rows.iter().map(|r| r.units).sum::<i128>();
    // Mathematical invariant: floor allocation leaves fewer cents than rows.
    // Validate before casting/indexing, so failures cannot panic.
    if leftover < 0 || leftover >= rows.len() as i128 {
        return Err(MoneyError::Unbalanced);
    }
    for row in rows.iter_mut().take(leftover as usize) {
        row.units += 1;
    }
    let result: Allocation = rows
        .into_iter()
        .map(|r| bounded(r.units * sign).map(|v| (r.id.to_string(), v)))
        .collect::<Result<_, _>>()?;
    validate_exact(amount, &result)?;
    Ok(result)
}

/// Split all expense methods supported by the reference implementation.
/// Percentage input is in basis points (100.00% = 10,000).
/// Adjustment input is a signed minor-unit offset applied to a residual equal split.
pub fn split(
    amount: i64,
    method: SplitMethod,
    values: &Allocation,
    seed: &str,
) -> Result<Allocation, MoneyError> {
    bounded(amount as i128)?;
    check_inputs(values, seed)?;
    let equal_weights = || {
        values
            .keys()
            .map(|id| (id.clone(), 1))
            .collect::<Allocation>()
    };
    match method {
        SplitMethod::Equal => allocate(amount, &equal_weights(), seed),
        SplitMethod::Shares => allocate(amount, values, seed),
        SplitMethod::Percentage => {
            if values.values().any(|&v| v < 0)
                || values.values().map(|&v| v as i128).sum::<i128>() != 10_000
            {
                return Err(MoneyError::InvalidPercentage);
            }
            allocate(amount, values, seed)
        }
        SplitMethod::Exact => {
            validate_exact(amount, values)?;
            Ok(values.clone())
        }
        SplitMethod::Adjustment => {
            for &v in values.values() {
                bounded(v as i128)?;
            }
            let remaining =
                bounded(amount as i128 - values.values().map(|&v| v as i128).sum::<i128>())?;
            let base = allocate(remaining, &equal_weights(), seed)?;
            let result: Allocation = values
                .iter()
                .map(|(id, &offset)| {
                    bounded(base[id] as i128 + offset as i128).map(|v| (id.clone(), v))
                })
                .collect::<Result<_, _>>()?;
            validate_exact(amount, &result)?;
            Ok(result)
        }
    }
}

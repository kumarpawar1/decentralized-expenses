// SPDX-License-Identifier: MIT OR Apache-2.0
use expense_money::{
    parse_minor, parse_money, settlement_plan, validate_exact, MoneyError, MAX_MINOR,
};
use std::collections::BTreeMap;

#[test]
fn decimal_vectors_match_node_reference() {
    for line in include_str!("decimal-vectors.tsv").lines() {
        let columns: Vec<_> = line.split('\t').collect();
        let actual = parse_money(columns[1], columns[0]);
        if columns[2] == "ERR" {
            assert!(actual.is_err(), "{line}");
        } else {
            assert_eq!(actual, Ok(columns[2].parse().unwrap()), "{line}");
        }
    }
}
#[test]
fn canonical_minor_bounds() {
    assert_eq!(parse_minor("9223372036854775807"), Ok(MAX_MINOR));
    assert_eq!(parse_minor("-9223372036854775807"), Ok(-MAX_MINOR));
    for raw in [
        "",
        "-0",
        "00",
        "+1",
        "1.0",
        " 1",
        "9223372036854775808",
        "-9223372036854775808",
        "１２",
    ] {
        assert!(parse_minor(raw).is_err(), "{raw}");
    }
}
fn balances(values: &[(&str, i64)]) -> BTreeMap<String, i64> {
    values.iter().map(|(id, v)| (id.to_string(), *v)).collect()
}
#[test]
fn exact_split_preserves_sign_and_sum() {
    assert_eq!(
        validate_exact(2, &balances(&[("a", 1), ("b", 1), ("c", 0)])),
        Ok(())
    );
    assert_eq!(
        validate_exact(-2, &balances(&[("a", -1), ("b", -1)])),
        Ok(())
    );
    assert_eq!(
        validate_exact(2, &balances(&[("a", 3), ("b", -1)])),
        Err(MoneyError::InvalidSign)
    );
    assert_eq!(
        validate_exact(2, &balances(&[("a", 1)])),
        Err(MoneyError::Unbalanced)
    );
    assert_eq!(
        validate_exact(0, &BTreeMap::new()),
        Err(MoneyError::ParticipantCount)
    );
    assert_eq!(
        validate_exact(MAX_MINOR, &balances(&[("a", MAX_MINOR), ("b", MAX_MINOR)])),
        Err(MoneyError::Unbalanced)
    );
}
#[test]
fn settlement_is_deterministic_and_conserves_debt() {
    let mut original = balances(&[("a", -12), ("b", -8), ("c", 10), ("d", 10)]);
    let plan = settlement_plan(&original).unwrap();
    assert_eq!(plan[0].from, "a");
    assert_eq!(plan[0].to, "c");
    assert_eq!(plan[0].amount, 10);
    for payment in plan {
        *original.get_mut(&payment.from).unwrap() += payment.amount;
        *original.get_mut(&payment.to).unwrap() -= payment.amount;
    }
    assert!(original.values().all(|&n| n == 0));
    assert_eq!(
        settlement_plan(&balances(&[("a", 1)])),
        Err(MoneyError::Unbalanced)
    );
    assert_eq!(
        settlement_plan(&balances(&[("a", i64::MIN)])),
        Err(MoneyError::OutOfRange)
    );
}
#[test]
fn large_balances_do_not_overflow_sum() {
    let b = balances(&[
        ("a", MAX_MINOR),
        ("b", MAX_MINOR),
        ("c", -MAX_MINOR),
        ("d", -MAX_MINOR),
    ]);
    let plan = settlement_plan(&b).unwrap();
    assert_eq!(plan.len(), 2);
    assert!(plan.iter().all(|p| p.amount == MAX_MINOR));
}

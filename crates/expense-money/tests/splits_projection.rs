// SPDX-License-Identifier: MIT OR Apache-2.0
use expense_money::{
    allocate, project_balances, split, Allocation, Expense, MoneyError, SplitMethod, MAX_MINOR,
};
use std::collections::BTreeSet;

fn map(raw: &str) -> Allocation {
    raw.split(',')
        .map(|pair| {
            let (id, value) = pair.split_once(':').unwrap();
            (id.to_owned(), value.parse().unwrap())
        })
        .collect()
}
fn method(raw: &str) -> SplitMethod {
    match raw {
        "equal" => SplitMethod::Equal,
        "shares" => SplitMethod::Shares,
        "percentage" => SplitMethod::Percentage,
        "exact" => SplitMethod::Exact,
        "adjustment" => SplitMethod::Adjustment,
        _ => panic!("invalid fixture method"),
    }
}

#[test]
fn independent_python_and_node_allocation_vectors() {
    for line in include_str!("allocation-vectors.tsv").lines() {
        let cols: Vec<_> = line.split('\t').collect();
        let amount = cols[0].parse().unwrap();
        let result = allocate(amount, &map(cols[2]), cols[1]).unwrap();
        assert_eq!(result, map(cols[3]), "{line}");
        assert_eq!(
            result.values().map(|&x| x as i128).sum::<i128>(),
            amount as i128
        );
    }
}
#[test]
fn all_split_methods_match_reference() {
    for line in include_str!("split-vectors.tsv").lines() {
        let cols: Vec<_> = line.split('\t').collect();
        let result = split(
            cols[1].parse().unwrap(),
            method(cols[0]),
            &map(cols[3]),
            cols[2],
        );
        if cols[4] == "ERR" {
            assert!(result.is_err(), "{line}");
        } else {
            assert_eq!(result.unwrap(), map(cols[4]), "{line}");
        }
    }
}
#[test]
fn bounds_zero_weights_and_tie_breaks() {
    let weights: Allocation = (0..100).map(|i| (format!("p{i:02}"), MAX_MINOR)).collect();
    for amount in [0, 1, -1, MAX_MINOR, -MAX_MINOR] {
        let a = allocate(amount, &weights, "edge").unwrap();
        assert_eq!(a.values().map(|&x| x as i128).sum::<i128>(), amount as i128);
        assert!(a
            .values()
            .all(|&x| if amount < 0 { x <= 0 } else { x >= 0 }));
        assert_eq!(a, allocate(amount, &weights, "edge").unwrap());
    }
    assert_eq!(
        allocate(1, &map("a:0,b:0"), ""),
        Err(MoneyError::InvalidWeight)
    );
    assert_eq!(allocate(1, &map("a:0,b:1"), "").unwrap(), map("a:0,b:1"));
    assert_eq!(
        allocate(i64::MIN, &map("a:1"), ""),
        Err(MoneyError::OutOfRange)
    );
    assert_eq!(
        allocate(1, &map("a:1"), "quote\""),
        Err(MoneyError::InvalidIdentifier)
    );
    let too_many = (0..101).map(|i| (format!("p{i}"), 1)).collect();
    assert_eq!(
        allocate(1, &too_many, ""),
        Err(MoneyError::ParticipantCount)
    );
}
fn expense(currency: &str, amount: i64, paid: &str, shares: &str) -> Expense {
    Expense {
        currency: currency.into(),
        amount,
        note: String::new(),
        paid: map(paid),
        shares: map(shares),
    }
}
fn roster() -> BTreeSet<String> {
    ["a", "b", "c"].into_iter().map(str::to_owned).collect()
}

#[test]
fn separate_currency_balances_multiple_payers_and_refunds() {
    let e = vec![
        expense("EUR", 100, "a:60,b:40", "a:20,b:30,c:50"),
        expense("EUR", -10, "a:-10", "c:-10"),
        expense("JPY", 500, "b:500", "a:500"),
    ];
    let p = project_balances(&e, &roster()).unwrap();
    assert_eq!(p["EUR"]["a"], 30);
    assert_eq!(p["EUR"]["b"], 10);
    assert_eq!(p["EUR"]["c"], -40);
    assert_eq!(p["JPY"]["a"], -500);
    assert_eq!(p["JPY"]["b"], 500);
    let mut reversed = e.clone();
    reversed.reverse();
    assert_eq!(p, project_balances(&reversed, &roster()).unwrap());
}
#[test]
fn cumulative_projection_handles_values_beyond_single_expense_limit() {
    let e = expense(
        "EUR",
        MAX_MINOR,
        &format!("a:{MAX_MINOR}"),
        &format!("b:{MAX_MINOR}"),
    );
    let p = project_balances(&[e.clone(), e], &roster()).unwrap();
    assert_eq!(p["EUR"]["a"], 2 * MAX_MINOR as i128);
    assert_eq!(p["EUR"]["b"], -2 * MAX_MINOR as i128);
}
#[test]
fn invalid_payloads_fail_closed() {
    assert_eq!(
        project_balances(&[expense("EUR", 10, "a:10", "d:10")], &roster()),
        Err(MoneyError::UnknownParticipant)
    );
    assert_eq!(
        project_balances(&[expense("EUR", 10, "a:9", "b:10")], &roster()),
        Err(MoneyError::Unbalanced)
    );
    assert_eq!(
        project_balances(&[expense("XXX", 10, "a:10", "b:10")], &roster()),
        Err(MoneyError::UnknownCurrency)
    );
    let mut e = expense("EUR", 10, "a:10", "b:10");
    e.note = "😀".repeat(129);
    assert_eq!(
        project_balances(&[e], &roster()),
        Err(MoneyError::InvalidNote)
    );
}

#[test]
fn wide_settlement_suggestions_conserve_projected_balances() {
    use expense_money::settlement_plan_wide;
    use std::collections::BTreeMap;
    let amount = MAX_MINOR as i128 * 5;
    let balances = BTreeMap::from([
        ("a".to_string(), -amount),
        ("b".to_string(), amount - 1),
        ("c".to_string(), 1),
    ]);
    let plan = settlement_plan_wide(&balances).unwrap();
    let mut remaining = balances.clone();
    assert_eq!(plan[0].amount, amount - 1);
    for payment in plan {
        *remaining.get_mut(&payment.from).unwrap() += payment.amount;
        *remaining.get_mut(&payment.to).unwrap() -= payment.amount;
    }
    assert!(remaining.values().all(|&x| x == 0));
    assert_eq!(
        settlement_plan_wide(&BTreeMap::from([("a".to_string(), i128::MIN)])),
        Err(MoneyError::OutOfRange)
    );
    assert_eq!(
        settlement_plan_wide(&BTreeMap::from([("a".to_string(), 1)])),
        Err(MoneyError::Unbalanced)
    );
}

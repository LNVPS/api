use crate::{PaymentMethod, PaymentStatus, SubscriptionPayment};
use chrono::{DateTime, Duration, Utc};

#[derive(Clone, Copy, Debug, Default)]
pub struct SettleOptions {
    pub max_prepay_days: Option<u16>,
    pub received: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    Applied,
    Credited(u64),
    AlreadySettled,
}

#[derive(Clone, Debug)]
pub enum SettlementPlan {
    Apply(Box<SubscriptionPayment>),
    CreditCash(u64),
}

impl SubscriptionPayment {
    pub fn is_closed(&self) -> bool {
        self.is_paid || self.status == PaymentStatus::Credited
    }
}

pub fn collected_cash(payment: &SubscriptionPayment, held: u64) -> u64 {
    let fee = match payment.payment_method {
        PaymentMethod::OnChain | PaymentMethod::Lightning => 0,
        _ => payment.processing_fee,
    };
    let cash = (payment.amount + payment.tax + fee).saturating_sub(held);
    if payment.currency == "BTC" {
        cash.div_ceil(1000) * 1000
    } else {
        cash
    }
}

pub fn exceeds_prepay_limit(
    time_value: Option<u64>,
    expires: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    max_prepay_days: Option<u16>,
) -> bool {
    let (Some(time), Some(days)) = (time_value, max_prepay_days) else {
        return false;
    };
    if time == 0 || days == 0 {
        return false;
    }
    let ahead = (expires.unwrap_or(now).max(now) - now).num_seconds() as u64;
    ahead.saturating_add(time) > Duration::days(days.into()).num_seconds() as u64
}

pub fn plan_settlement(
    payment: &SubscriptionPayment,
    held: u64,
    spent: u64,
    expires: Option<DateTime<Utc>>,
    options: SettleOptions,
) -> SettlementPlan {
    let credit_cash = || {
        SettlementPlan::CreditCash(
            options
                .received
                .unwrap_or_else(|| collected_cash(payment, held)),
        )
    };
    let Some(settled) = shrink_by(payment, held.saturating_sub(spent)) else {
        return credit_cash();
    };
    if exceeds_prepay_limit(
        settled.time_value,
        expires,
        Utc::now(),
        options.max_prepay_days,
    ) {
        return credit_cash();
    }
    SettlementPlan::Apply(Box::new(settled))
}

fn shrink_by(payment: &SubscriptionPayment, short: u64) -> Option<SubscriptionPayment> {
    let mut settled = payment.clone();
    if short == 0 {
        return Some(settled);
    }
    let bill = payment.amount + payment.tax;
    let time = payment.time_value.filter(|t| *t > 0)?;
    let covered = bill.checked_sub(short).filter(|c| *c > 0)?;
    let scale = |v: u64| (v as u128 * covered as u128 / bill as u128) as u64;
    settled.tax = scale(payment.tax);
    settled.amount = covered - settled.tax;
    settled.time_value = Some(scale(time));
    if let Some(lines) = settled
        .tax_breakdown
        .as_mut()
        .and_then(|b| b.as_array_mut())
    {
        for key in ["net", "tax"] {
            let (before, after) = match key {
                "net" => (payment.amount, settled.amount),
                _ => (payment.tax, settled.tax),
            };
            let (mut seen, mut given) = (0u64, 0u64);
            for line in lines.iter_mut() {
                let Some(value) = line[key].as_u64() else {
                    continue;
                };
                seen += value;
                let upto = if before == 0 {
                    0
                } else {
                    (seen as u128 * after as u128 / before as u128) as u64
                };
                line[key] = (upto - given).into();
                given = upto;
            }
        }
    }
    Some(settled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepay_limit_counts_from_the_current_expiry() {
        let now = Utc::now();
        let day = 86_400;
        let at = |d| Some(now + Duration::days(d));
        assert!(!exceeds_prepay_limit(Some(30 * day), None, now, Some(30)));
        assert!(!exceeds_prepay_limit(Some(30 * day), at(-9), now, Some(30)));
        assert!(!exceeds_prepay_limit(
            Some(30 * day),
            at(335),
            now,
            Some(365)
        ));
        assert!(exceeds_prepay_limit(
            Some(30 * day),
            at(336),
            now,
            Some(365)
        ));
        assert!(!exceeds_prepay_limit(Some(30 * day), at(336), now, None));
        assert!(!exceeds_prepay_limit(Some(0), at(900), now, Some(365)));
        assert!(!exceeds_prepay_limit(None, at(900), now, Some(365)));
    }
}

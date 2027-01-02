use crate::{PaymentMethod, SubscriptionPayment};

#[derive(Clone, Debug, PartialEq)]
pub enum SettlementPlan {
    Apply {
        amount: u64,
        tax: u64,
        time_value: Option<u64>,
    },
    CreditCash(u64),
}

pub fn collected_cash(payment: &SubscriptionPayment, held: u64) -> u64 {
    let fee = match payment.payment_method {
        PaymentMethod::OnChain | PaymentMethod::Lightning => 0,
        _ => payment.processing_fee,
    };
    (payment.amount + payment.tax + fee).saturating_sub(held)
}

pub fn plan_settlement(payment: &SubscriptionPayment, held: u64, spent: u64) -> SettlementPlan {
    let short = held.saturating_sub(spent);
    if short == 0 {
        return SettlementPlan::Apply {
            amount: payment.amount,
            tax: payment.tax,
            time_value: payment.time_value,
        };
    }
    let bill = payment.amount + payment.tax;
    let time = payment.time_value.unwrap_or(0);
    if time == 0 || short >= bill {
        return SettlementPlan::CreditCash(collected_cash(payment, held));
    }
    let covered = bill - short;
    let scale = |v: u64| (v as u128 * covered as u128 / bill as u128) as u64;
    let tax = scale(payment.tax);
    SettlementPlan::Apply {
        amount: covered - tax,
        tax,
        time_value: Some(scale(time)),
    }
}

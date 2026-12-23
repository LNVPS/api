//! Automated VM refunds: pay the customer over Lightning, then book it
//! (issue #193).
//!
//! The money and the ledger are two separate systems, and only one of them can
//! be rolled back. Everything that can refuse does so before the invoice is
//! paid — the quote, the invoice amount, and whether the VM's payments can
//! absorb the refund at all. After the payment there is nothing left but
//! writing rows, and a failure there is reported loudly with the preimage so
//! the refund can be recorded by hand rather than lost.
//!
//! A redelivered job cannot pay twice: the invoice is the customer's and a
//! BOLT11 settles once, so the second attempt fails at the node before
//! anything is written.

use anyhow::{Result, anyhow, bail, ensure};
use chrono::{DateTime, Utc};
use lightning_invoice::Bolt11Invoice;
use lnvps_api_common::{
    PaymentGateway, PricingEngine, RefundEvidence, VmHistoryLogger, build_refund_row,
    refundable_remaining, value_in_billing_currency,
};
use lnvps_db::{LNVpsDb, PaymentMethod, SubscriptionPayment};
use log::{error, info};
use payments_rs::currency::{Currency, CurrencyAmount};
use payments_rs::lightning::{LightningNode, PayInvoiceRequest};
use std::str::FromStr;
use std::sync::Arc;

mod gateway;

/// How long to wait for the payout to settle before giving up on it.
const PAYOUT_TIMEOUT_SECONDS: u32 = 60;

/// What an automated refund did, for job feedback and notifications.
#[derive(Debug)]
pub struct RefundOutcome {
    /// Millisatoshis actually sent to the customer.
    pub amount_msat: u64,
    /// Routing fee we paid on top, which is ours to absorb.
    pub fee_msat: u64,
    /// Proof of payment, hex, when the node returned one.
    pub preimage: Option<String>,
    /// Refunded magnitude booked against the VM's payments, in `currency`.
    pub booked_amount: u64,
    /// The currency the VM was charged in.
    pub currency: String,
    /// How many refund rows were written.
    pub refund_rows: u64,
    /// Account credit returned for the share of the reversed payments that
    /// credit paid for, as (currency, minor units) of the balance it went back to.
    pub credit_returned: Vec<(String, u64)>,
}

pub fn describe_credit(credits: &[(String, u64)]) -> String {
    credits
        .iter()
        .map(|(currency, amount)| match Currency::from_str(currency) {
            Ok(Currency::BTC) => format!("{} sats", amount / 1000),
            Ok(c) => CurrencyAmount::from_u64(c, *amount).to_string(),
            Err(_) => format!("{amount} {currency}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn add_credit(totals: &mut Vec<(String, u64)>, currency: &str, amount: u64) {
    if amount == 0 {
        return;
    }
    match totals.iter_mut().find(|(c, _)| c == currency) {
        Some((_, total)) => *total += amount,
        None => totals.push((currency.to_string(), amount)),
    }
}

/// One payment a refund reverses: `amount` is booked against it, `cash` of
/// that goes out over Lightning and `credit` (balance currency) goes back to
/// the customer's account credit.
#[derive(Debug, Clone)]
pub struct RefundShare {
    pub payment: SubscriptionPayment,
    pub amount: u64,
    pub cash: u64,
    pub credit: u64,
    pub credit_currency: String,
}

/// A payment that can absorb a refund: what is still refundable on it and
/// the credit that paid for part of it.
pub struct RefundCandidate {
    pub payment: SubscriptionPayment,
    pub remaining: u64,
    pub debit: Option<lnvps_db::AccountCreditDebit>,
}

/// Split a cash refund of `cash_total` across `candidates`, newest first. A
/// payment that credit partly paid for is reversed in proportion: the cash
/// returned never exceeds the cash it collected, and the credit share is
/// returned as credit.
pub fn allocate_cash_refund(
    candidates: &[RefundCandidate],
    cash_total: u64,
) -> Result<Vec<RefundShare>> {
    let mut left = cash_total;
    let mut out = Vec::new();
    for c in candidates {
        if left == 0 {
            break;
        }
        let billable = (c.payment.amount + c.payment.tax) as u128;
        let credit_paid = c
            .debit
            .as_ref()
            .filter(|d| d.settled)
            .map(|d| (d.payment_amount as u128).min(billable))
            .unwrap_or(0);
        let cash_paid = billable - credit_paid;
        if billable == 0 || cash_paid == 0 {
            continue;
        }
        let cash_capacity = (c.remaining as u128 * cash_paid / billable) as u64;
        let cash = cash_capacity.min(left);
        if cash == 0 {
            continue;
        }
        let amount = if cash == cash_capacity {
            c.remaining
        } else {
            ((cash as u128 * billable).div_ceil(cash_paid) as u64).min(c.remaining)
        };
        let credit = match &c.debit {
            Some(d) if d.payment_amount > 0 => {
                ((amount - cash) as u128 * d.amount as u128 / d.payment_amount as u128) as u64
            }
            _ => 0,
        };
        left -= cash;
        out.push(RefundShare {
            payment: c.payment.clone(),
            amount,
            cash,
            credit,
            credit_currency: c
                .debit
                .as_ref()
                .map(|d| d.currency.clone())
                .unwrap_or_default(),
        });
    }
    ensure!(
        left == 0,
        "refund of {cash_total} exceeds the {} still refundable in cash on this VM's payments",
        cash_total - left
    );
    Ok(out)
}

#[derive(Clone)]
pub struct VmRefundHandler {
    db: Arc<dyn LNVpsDb>,
    node: Arc<dyn LightningNode>,
    pricing: PricingEngine,
    history: VmHistoryLogger,
    gateway: Option<Arc<dyn PaymentGateway>>,
    directory: Option<lnvps_api_common::GatewayDirectory>,
}

impl VmRefundHandler {
    pub fn new(db: Arc<dyn LNVpsDb>, node: Arc<dyn LightningNode>, pricing: PricingEngine) -> Self {
        let history = VmHistoryLogger::new(db.clone());
        Self {
            db,
            node,
            pricing,
            history,
            gateway: None,
            directory: None,
        }
    }

    /// Pay `lightning_invoice` out of the node and record it against the VM's
    /// payments.
    ///
    /// The invoice is the customer's, so it carries the amount: we refuse to
    /// pay more than the pro-rated refund the VM is owed, but paying less is
    /// the operator's call and is booked for what actually went out.
    pub async fn process(
        &self,
        vm_id: u64,
        admin_user_id: u64,
        refund_from_date: Option<DateTime<Utc>>,
        reason: Option<&str>,
        payment_method: &str,
        lightning_invoice: Option<&str>,
    ) -> Result<RefundOutcome> {
        ensure!(
            payment_method == "lightning",
            "only lightning refunds are automated; issue a {} refund in the provider's dashboard \
             and record it against the payment it reverses",
            payment_method
        );

        let invoice = lightning_invoice
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("a lightning refund needs an invoice to pay"))?;
        let parsed = Bolt11Invoice::from_str(invoice)
            .map_err(|e| anyhow!("invalid lightning invoice: {}", e))?;
        ensure!(!parsed.is_expired(), "lightning invoice has expired");
        let pay_msat = parsed
            .amount_milli_satoshis()
            .ok_or_else(|| anyhow!("lightning invoice must specify an amount"))?;

        let vm = self.db.get_vm(vm_id).await?;
        ensure!(!vm.deleted, "VM {} is already deleted", vm_id);

        // The quote is the ceiling, not the amount: it is what the unused time
        // is worth today, and paying beyond it would refund time the customer
        // never bought.
        let from_date = refund_from_date.unwrap_or_else(Utc::now);
        let quote = self
            .pricing
            .calculate_vm_refund_amount_from_date(vm_id, PaymentMethod::Lightning, from_date)
            .await?;
        let owed_msat = quote.amount.value();
        ensure!(
            pay_msat <= owed_msat,
            "invoice asks for {} msat but VM {} is only owed {} msat from {}",
            pay_msat,
            vm_id,
            owed_msat,
            from_date
        );

        // Booked in the currency the customer was charged in, converted at the
        // same rate the quote used, so the amount on the ledger and the amount
        // that left the node describe one event.
        let booked = quote.rate.convert(CurrencyAmount::millisats(pay_msat))?;
        let currency = booked.currency().to_string();
        // Conversion rounds to the nearest minor unit, so a small enough
        // invoice is worth nothing in the charged currency. Paying it would
        // move money that no refund row could account for.
        ensure!(
            booked.value() > 0,
            "invoice of {} msat rounds to zero {}, too small to refund",
            pay_msat,
            currency
        );

        let plan = self
            .allocation(vm_id, &currency, booked.value())
            .await
            .map_err(|e| anyhow!("VM {} refund cannot be booked, nothing paid: {}", vm_id, e))?;
        let planned: u64 = plan.iter().map(|s| s.amount).sum();
        let owed = quote.rate.convert(CurrencyAmount::millisats(owed_msat))?;
        ensure!(
            planned <= owed.value(),
            "invoice of {} msat reverses {} {} including credit, but VM {} is only owed {} {}",
            pay_msat,
            planned,
            currency,
            vm_id,
            owed.value(),
            currency
        );

        let paid = self
            .node
            .pay_invoice(PayInvoiceRequest {
                invoice: invoice.to_string(),
                timeout_seconds: Some(PAYOUT_TIMEOUT_SECONDS),
            })
            .await?;
        let preimage = paid.payment_preimage.map(|p| p.trim().to_string());
        info!(
            "Refunded {} msat to VM {}'s owner (fee {} msat, preimage {:?})",
            pay_msat, vm_id, paid.fee_msat, preimage
        );

        // Past this line the money is gone. Every remaining failure is written
        // to the log with the preimage and returned, because the refund still
        // has to be recorded — by hand through the manual endpoint if these
        // writes cannot do it.
        let refunded_at = Utc::now();
        let mut refund_rows = 0;
        let mut booked_amount = 0;
        let mut credit_returned = Vec::new();
        let mut failures = Vec::new();
        for RefundShare {
            payment: original,
            amount,
            credit,
            credit_currency,
            ..
        } in plan
        {
            let row = build_refund_row(
                &original,
                amount,
                refunded_at,
                admin_user_id,
                RefundEvidence {
                    reason,
                    external_ref: preimage.as_deref(),
                    instrument: Some(invoice),
                },
            );
            if let Err(e) = self.db.insert_subscription_payment(&row).await {
                error!(
                    "PAID BUT UNRECORDED: refund of {} {} against payment {} for VM {} (preimage \
                     {:?}) could not be written: {}",
                    amount,
                    row.currency,
                    hex::encode(&original.id),
                    vm_id,
                    preimage,
                    e
                );
                failures.push(format!("{}: {}", hex::encode(&original.id), e));
                continue;
            }
            booked_amount += amount;
            refund_rows += 1;

            if credit > 0 {
                match self
                    .db
                    .adjust_account_credit(
                        original.user_id,
                        &credit_currency,
                        credit as i64,
                        "refund",
                        Some(&format!(
                            "VM {} refund of payment {}",
                            vm_id,
                            hex::encode(&original.id)
                        )),
                    )
                    .await
                {
                    Ok(_) => add_credit(&mut credit_returned, &credit_currency, credit),
                    Err(e) => {
                        error!(
                            "Refund of payment {} for VM {} owes {} account credit that could not be returned: {}",
                            hex::encode(&original.id),
                            vm_id,
                            credit,
                            e
                        );
                        failures.push(format!("credit {}: {}", hex::encode(&original.id), e));
                    }
                }
            }

            if let Err(e) = self
                .history
                .log_vm_refunded(
                    vm_id,
                    Some(admin_user_id),
                    &original.id,
                    &row.id,
                    amount,
                    &row.currency,
                    reason,
                    None,
                )
                .await
            {
                // The accounting row is committed; losing its audit line must
                // not fail the refund on top of it.
                error!("Refund recorded but VM history entry failed for VM {vm_id}: {e}");
            }
        }

        if !failures.is_empty() {
            bail!(
                "VM {} was paid {} msat (preimage {:?}) but {} of the refund could not be \
                 recorded — record it by hand against: {}",
                vm_id,
                pay_msat,
                preimage,
                planned - booked_amount,
                failures.join(", ")
            );
        }

        Ok(RefundOutcome {
            amount_msat: pay_msat,
            fee_msat: paid.fee_msat,
            preimage,
            booked_amount,
            currency,
            refund_rows,
            credit_returned,
        })
    }

    /// Return the unused time on a VM's subscription to the owner's account
    /// credit, as the owner deletes it.
    ///
    /// `expires` is the subscription's expiry and `at` the moment billing
    /// stopped. The unused seconds are walked back through the subscription's
    /// paid, time-buying payments, newest first, and each gives up the share of
    /// what it charged that those seconds represent (`gross * unused /
    /// time_value`), so tax, discounts and rounding are the customer's own,
    /// never a re-quote at today's price.
    ///
    /// On a subscription that also bills other products (an IP range, an app),
    /// only the VM's share of each payment comes back: the VM line plus its
    /// add-ons (`parent_line_item_id`), over the sum of all line amounts.
    ///
    /// Every share returns as account credit, whatever paid for it:
    /// - the part credit paid comes back as exactly the credit it took, to the
    ///   balance it was taken from;
    /// - the part paid in cash (Lightning, card, on-chain) comes back in the
    ///   currency the subscription is billed in, valued at the payment's own
    ///   stored rate (never today's).
    ///
    /// Each share is one refund row and one `refund` ledger event, written in a
    /// single transaction. The row id is derived from the payment, amount and
    /// `at`, so a repeat with the same `at` is refused rather than refunding
    /// twice. Returns the credit returned per balance currency.
    pub async fn refund_unused_to_credit(
        &self,
        vm_id: u64,
        owner_id: u64,
        expires: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Vec<(String, u64)>> {
        let mut unused = (expires - at).num_seconds().max(0) as u64;
        if unused == 0 {
            return Ok(Vec::new());
        }
        let vm = self.db.get_vm(vm_id).await?;
        let vm_line = self
            .db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let billing_currency = self
            .db
            .get_subscription(vm_line.subscription_id)
            .await?
            .currency;
        // The VM's share of what each renewal charged: its own line plus its
        // add-ons (e.g. paid snapshots), which stop with it. Read every line
        // item, deactivated or not: the payments being refunded were priced
        // while they were all active.
        let items = self
            .db
            .list_subscription_line_items(vm_line.subscription_id)
            .await?;
        let owned = lnvps_db::SubscriptionLineItem::with_addons(&items, vm_line.id);
        let lines_total: u64 = items.iter().map(|li| li.amount).sum();
        let vm_total: u64 = items
            .iter()
            .filter(|li| owned.contains(&li.id))
            .map(|li| li.amount)
            .sum();
        let (share_num, share_den) = if lines_total == 0 || vm_total >= lines_total {
            (1u128, 1u128)
        } else {
            (vm_total as u128, lines_total as u128)
        };

        let mut payments: Vec<SubscriptionPayment> = self
            .db
            .list_subscription_payments(vm_line.subscription_id)
            .await?
            .into_iter()
            .filter(|p| p.is_paid && !p.payment_type.is_refund() && p.time_value.unwrap_or(0) > 0)
            .collect();
        payments.sort_by_key(|p| std::cmp::Reverse(p.created));

        let paid_through = paid_through(&payments);
        if let Some(paid_through) = paid_through {
            unused = unused.min((paid_through - at).num_seconds().max(0) as u64);
        }

        let mut returned = Vec::new();
        for payment in payments {
            if unused == 0 {
                break;
            }
            let time_value = payment.time_value.unwrap_or(0);
            let take = unused.min(time_value);
            unused -= take;

            let billable = payment.amount + payment.tax;
            if billable == 0 {
                continue;
            }
            let existing = self.db.list_refunds_for_payment(&payment.id).await?;
            let gross = (billable as u128 * take as u128 / time_value as u128 * share_num
                / share_den) as u64;
            let gross = gross.min(refundable_remaining(&payment, &existing));
            if gross == 0 {
                continue;
            }

            // Split the share between what credit paid and what cash paid, in
            // proportion to how the payment was funded.
            let debits: Vec<_> = self
                .db
                .list_account_credit_debits_by_payment(&payment.id)
                .await?
                .into_iter()
                .filter(|d| d.settled && d.payment_amount > 0)
                .collect();
            let total_debited: u128 = debits.iter().map(|d| d.payment_amount as u128).sum();
            let credit_paid = total_debited.min(billable as u128) as u64;
            let gross_from_credit = (gross as u128 * credit_paid as u128 / billable as u128) as u64;
            let gross_from_cash = gross - gross_from_credit;
            let mut credits = Vec::new();
            let mut from_debits = Vec::new();
            for d in &debits {
                let den = d.payment_amount as u128;
                let earlier_gross_from_credit: u128 = existing
                    .iter()
                    .map(|r| {
                        (r.amount + r.tax) as u128 * credit_paid as u128 / billable as u128
                            * d.payment_amount as u128
                            / total_debited
                    })
                    .sum();
                let earlier_credit: u128 = existing
                    .iter()
                    .filter_map(|r| r.metadata.as_ref())
                    .filter_map(|m| {
                        m["refund"]["returned_from_debits"][&d.currency]
                            .as_u64()
                            .or_else(|| m["refund"]["returned_as_credit"][&d.currency].as_u64())
                    })
                    .map(|v| v as u128)
                    .sum();
                let this_gross =
                    gross_from_credit as u128 * d.payment_amount as u128 / total_debited;
                let cumulative = (d.amount as u128 * (earlier_gross_from_credit + this_gross))
                    .div_ceil(den)
                    .min(d.amount as u128);
                let back = cumulative.saturating_sub(earlier_credit) as u64;
                add_credit(&mut credits, &d.currency, back);
                add_credit(&mut from_debits, &d.currency, back);
            }
            let converting = payment.currency != billing_currency;
            let (cash_credit, cash_credit_currency) = if gross_from_cash == 0 {
                (0, billing_currency.clone())
            } else {
                let earlier = |key: &str| -> u64 {
                    existing
                        .iter()
                        .filter_map(|r| r.metadata.as_ref())
                        .filter(|m| m["refund"]["billing_currency"].is_string())
                        .filter_map(|m| m["refund"][key].as_u64())
                        .sum()
                };
                match value_in_billing_currency(
                    earlier("returned_from_cash") + gross_from_cash,
                    &payment.currency,
                    &billing_currency,
                    payment.rate,
                ) {
                    Some(cumulative) => (
                        cumulative.saturating_sub(earlier("returned_from_cash_billing")),
                        billing_currency.clone(),
                    ),
                    None => (gross_from_cash, payment.currency.clone()),
                }
            };
            add_credit(&mut credits, &cash_credit_currency, cash_credit);

            let no_credit_reason = credits
                .is_empty()
                .then_some("credit share of the refund is below one unit of the balance currency");
            let mut row = build_refund_row(
                &payment,
                gross,
                at,
                owner_id,
                RefundEvidence {
                    reason: Some("VM deleted by its owner"),
                    external_ref: None,
                    instrument: None,
                },
            );
            // The credit goes to the VM's owner, who is the one deleting it and
            // losing the time. `build_refund_row` copies the payer from the
            // original payment, and `insert_refund_to_credit` credits the row's
            // user, so a payment recorded against someone else (e.g. one filed
            // under the wrong subscription by the pre-#152 LNURL-pay bug) would
            // otherwise hand the owner's refund to that other account.
            row.user_id = owner_id;
            // `build_refund_row` records who issued the refund as an admin. This
            // one was the customer's own, so say so rather than name a user as
            // an administrator.
            if let Some(refund) = row.metadata.as_mut().and_then(|m| m.get_mut("refund")) {
                refund["recorded_by_admin_user_id"] = serde_json::Value::Null;
                refund["by_owner_user_id"] = serde_json::json!(owner_id);
                refund["returned_as_credit"] = serde_json::json!(
                    credits
                        .iter()
                        .cloned()
                        .collect::<std::collections::BTreeMap<_, _>>()
                );
                refund["returned_from_debits"] = serde_json::json!(
                    from_debits
                        .iter()
                        .cloned()
                        .collect::<std::collections::BTreeMap<_, _>>()
                );
                refund["returned_from_cash"] = serde_json::json!(gross_from_cash);
                refund["returned_from_cash_billing"] = serde_json::json!(cash_credit);
                refund["billing_currency"] = serde_json::json!(cash_credit_currency);
                if converting {
                    refund["original_currency"] = serde_json::json!(payment.currency);
                    refund["original_amount"] = serde_json::json!(billable);
                    refund["rate"] = serde_json::json!(payment.rate);
                }
                if let Some(reason) = no_credit_reason {
                    refund["no_credit_reason"] = serde_json::json!(reason);
                }
            }
            let note = format!(
                "VM {} deleted, unused time of payment {}",
                vm_id,
                hex::encode(&payment.id)
            );
            if !self
                .db
                .insert_refund_to_credit(&row, &credits, Some(&note))
                .await?
            {
                info!(
                    "Refund {} for VM {vm_id} already booked, skipping",
                    hex::encode(&row.id)
                );
                continue;
            }
            for (currency, amount) in &credits {
                add_credit(&mut returned, currency, *amount);
            }
            if let Err(e) = self
                .history
                .log_vm_refunded(
                    vm_id,
                    Some(owner_id),
                    &payment.id,
                    &row.id,
                    gross,
                    &row.currency,
                    Some("VM deleted by its owner"),
                    Some(serde_json::json!({ "admin_action": false })),
                )
                .await
            {
                error!("Refund recorded but VM history entry failed for VM {vm_id}: {e}");
            }
        }
        Ok(returned)
    }

    /// Which of the VM's payments the refund comes off, newest first.
    ///
    /// Newest first because a refund of unused time reverses the period that
    /// was most recently bought; unwinding an older payment would return VAT
    /// from a period that is more likely already declared.
    async fn allocation(
        &self,
        vm_id: u64,
        currency: &str,
        amount: u64,
    ) -> Result<Vec<RefundShare>> {
        let mut payments: Vec<SubscriptionPayment> = self
            .db
            .list_vm_subscription_payments(vm_id)
            .await?
            .into_iter()
            // A refund reverses money we actually took, in the currency it was
            // taken in. Unpaid rows are not revenue and refunds are not
            // refundable.
            .filter(|p| p.is_paid && !p.payment_type.is_refund() && p.currency == currency)
            .collect();
        payments.sort_by_key(|p| std::cmp::Reverse(p.created));

        let mut candidates = Vec::with_capacity(payments.len());
        for payment in payments {
            let existing = self.db.list_refunds_for_payment(&payment.id).await?;
            let remaining = refundable_remaining(&payment, &existing);
            if remaining > 0 {
                let debit = self
                    .db
                    .get_account_credit_debit_by_payment(&payment.id)
                    .await?;
                candidates.push(RefundCandidate {
                    payment,
                    remaining,
                    debit,
                });
            }
        }
        allocate_cash_refund(&candidates, amount)
    }
}

pub fn paid_through(payments: &[SubscriptionPayment]) -> Option<DateTime<Utc>> {
    let mut ordered: Vec<&SubscriptionPayment> = payments.iter().collect();
    ordered.sort_by_key(|p| p.paid_at.unwrap_or(p.created));
    let mut through: Option<DateTime<Utc>> = None;
    for p in ordered {
        let paid = p.paid_at.unwrap_or(p.created);
        let start = through.map_or(paid, |t| t.max(paid));
        through = Some(start + chrono::Duration::seconds(p.time_value.unwrap_or(0) as i64));
    }
    through
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use anyhow::anyhow;
    use async_trait::async_trait;
    use futures::Stream;
    use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
    use lnvps_api_common::{ExchangeRateService, MockDb, MockExchangeRate, VatClient};
    use lnvps_db::{LNVpsDbBase, SubscriptionPaymentType, Vm};
    use payments_rs::lightning::{
        AddInvoiceRequest, AddInvoiceResponse, InvoiceUpdate, PayInvoiceResponse,
    };
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// A node that records what it was asked to pay and can be told to fail,
    /// so a test can tell "refused before paying" from "paid then failed".
    #[derive(Default)]
    pub(super) struct PayNode {
        pub(super) paid: Mutex<Vec<String>>,
        fail: bool,
    }

    #[async_trait]
    impl LightningNode for PayNode {
        async fn add_invoice(&self, _req: AddInvoiceRequest) -> anyhow::Result<AddInvoiceResponse> {
            unimplemented!()
        }

        async fn cancel_invoice(&self, _id: &[u8]) -> anyhow::Result<()> {
            unimplemented!()
        }

        async fn pay_invoice(&self, req: PayInvoiceRequest) -> anyhow::Result<PayInvoiceResponse> {
            if self.fail {
                bail!("no route");
            }
            let invoice = Bolt11Invoice::from_str(&req.invoice)
                .map_err(|e| anyhow!("invalid invoice: {}", e))?;
            self.paid.lock().unwrap().push(req.invoice.clone());
            Ok(PayInvoiceResponse {
                payment_hash: hex::encode(invoice.payment_hash().to_byte_array()),
                payment_preimage: Some("aa".repeat(32)),
                amount_msat: invoice.amount_milli_satoshis().unwrap_or(0),
                fee_msat: 1_000,
            })
        }

        async fn subscribe_invoices(
            &self,
            _from_payment_hash: Option<Vec<u8>>,
        ) -> anyhow::Result<Pin<Box<dyn Stream<Item = InvoiceUpdate> + Send>>> {
            unimplemented!()
        }
    }

    use bitcoin::hashes::Hash;

    /// A signed regtest invoice for `msat`, so the amount and expiry checks
    /// run against a real BOLT11 rather than a fixture string.
    pub(super) fn invoice_for(msat: u64) -> String {
        const NODE_KEY: [u8; 32] = [0xcd; 32];
        let secret: [u8; 32] = [7u8; 32];
        InvoiceBuilder::new(Currency::Regtest)
            .description("refund".to_string())
            .payment_hash(bitcoin::hashes::sha256::Hash::from_slice(&secret).unwrap())
            .payment_secret(PaymentSecret(secret))
            .duration_since_epoch(SystemTime::now().duration_since(UNIX_EPOCH).unwrap())
            .expiry_time(Duration::from_secs(3600))
            .min_final_cltv_expiry_delta(144)
            .amount_milli_satoshis(msat)
            .build_signed(|s| {
                let sk = bitcoin::secp256k1::SecretKey::from_slice(&NODE_KEY).unwrap();
                bitcoin::secp256k1::Secp256k1::signing_only().sign_ecdsa_recoverable(s, &sk)
            })
            .unwrap()
            .to_string()
    }

    /// A handler at a fixed 100,000 EUR/BTC, so €1 is exactly 1,000,000 msat.
    pub(super) async fn handler(db: Arc<dyn LNVpsDb>, node: Arc<PayNode>) -> VmRefundHandler {
        let rates = Arc::new(MockExchangeRate::new());
        rates
            .set_rate(
                lnvps_api_common::Ticker(
                    payments_rs::currency::Currency::BTC,
                    payments_rs::currency::Currency::EUR,
                ),
                100_000.0,
            )
            .await;
        let pricing = PricingEngine::new(db.clone(), rates, VatClient::new());
        VmRefundHandler::new(db, node, pricing)
    }

    /// A VM with 15 days left on its subscription and one paid renewal of
    /// `amount` cents behind it.
    pub(super) async fn vm_with_payment(
        db: &MockDb,
        amount: u64,
        tax: u64,
    ) -> (Vm, SubscriptionPayment) {
        let user_id = db.upsert_user(&[0u8; 32]).await.unwrap();
        db.user_ssh_keys.lock().await.insert(
            1,
            lnvps_db::UserSshKey {
                id: 1,
                user_id,
                name: "test".to_string(),
                key_data: "ssh-rsa AAA".into(),
                created: Utc::now(),
            },
        );

        let expires = Utc::now() + chrono::Duration::days(15);
        let (sub_id, line_items) = db
            .insert_subscription_with_line_items(
                &lnvps_db::Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "vm".to_string(),
                    description: None,
                    created: Utc::now() - chrono::Duration::days(15),
                    expires: Some(expires),
                    is_active: true,
                    is_setup: true,
                    currency: "EUR".to_string(),
                    interval_amount: 1,
                    interval_type: lnvps_db::IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![lnvps_db::SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: lnvps_db::LineItemType::Vps,
                    name: "vm".to_string(),
                    description: None,
                    amount: 100,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();

        let vm_id = db
            .insert_vm(&Vm {
                host_id: 1,
                user_id,
                image_id: 1,
                template_id: Some(1),
                ssh_key_id: Some(1),
                disk_id: 1,
                subscription_line_item_id: line_items[0],
                mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        let vm = db.get_vm(vm_id).await.unwrap();

        let payment = SubscriptionPayment {
            id: vec![4u8; 32],
            subscription_id: sub_id,
            user_id: vm.user_id,
            created: Utc::now() - chrono::Duration::days(15),
            expires,
            amount,
            currency: "EUR".to_string(),
            payment_method: PaymentMethod::Lightning,
            payment_type: SubscriptionPaymentType::Renewal,
            external_data: "".into(),
            external_id: None,
            is_paid: true,
            rate: 100_000.0,
            time_value: Some(2_592_000),
            metadata: None,
            tax,
            processing_fee: 0,
            paid_at: Some(Utc::now() - chrono::Duration::days(15)),
            tax_rate: Some(23.0),
            tax_country_code: Some("IRL".to_string()),
            tax_treatment: None,
            tax_evidence: None,
            tax_breakdown: None,
            refunded_payment_id: None,
            status: Default::default(),
            renewal_source: None,
        };
        db.insert_subscription_payment(&payment).await.unwrap();
        (vm, payment)
    }

    /// The happy path: the invoice is paid once and the refund lands on the
    /// payment it reverses, at that payment's own currency and VAT rate.
    #[tokio::test]
    async fn pays_the_invoice_and_books_it_against_the_payment() {
        let mock = MockDb::default();
        let (_vm, payment) = vm_with_payment(&mock, 1230, 230).await;
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let node = Arc::new(PayNode::default());
        let handler = handler(db.clone(), node.clone()).await;

        // €0.50 at the mock rate of 100,000 EUR/BTC is 500,000 msat.
        let invoice = invoice_for(500_000);
        let outcome = handler
            .process(1, 9, None, Some("e2e"), "lightning", Some(&invoice))
            .await
            .expect("refund");

        assert_eq!(node.paid.lock().unwrap().len(), 1, "paid exactly once");
        assert_eq!(outcome.amount_msat, 500_000);
        assert_eq!(outcome.currency, "EUR");
        assert_eq!(outcome.booked_amount, 50, "€0.50 booked in cents");
        assert_eq!(outcome.refund_rows, 1);

        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        assert_eq!(refunds.len(), 1);
        let refund = &refunds[0];
        assert_eq!(refund.amount + refund.tax, 50, "gross returned");
        assert!(refund.tax > 0, "the VAT inside the refund is reversed");
        assert_eq!(refund.currency, "EUR");
        assert_eq!(refund.rate, payment.rate, "frozen at the charged rate");
        assert!(refund.payment_type.is_refund());
        assert_eq!(refund.time_value, None, "a refund buys no time");
        assert_eq!(
            refund.metadata.as_ref().unwrap()["refund"]["external_ref"],
            "aa".repeat(32),
            "the preimage is the proof the money moved"
        );
        assert_eq!(
            refund.external_data.as_str(),
            invoice,
            "the invoice that was paid out"
        );
    }

    /// An invoice for more than the VM is owed is refused, and nothing is
    /// paid: the customer's invoice is not allowed to set the amount.
    #[tokio::test]
    async fn refuses_an_invoice_larger_than_the_refund_owed() {
        let mock = MockDb::default();
        vm_with_payment(&mock, 1230, 230).await;
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let node = Arc::new(PayNode::default());
        let handler = handler(db, node.clone()).await;

        let err = handler
            .process(
                1,
                9,
                None,
                None,
                "lightning",
                Some(&invoice_for(500_000_000)),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("only owed"), "{err}");
        assert!(node.paid.lock().unwrap().is_empty(), "nothing was paid");
    }

    /// With no payment to book against, the refund is refused before the node
    /// is touched — money must never leave with nowhere to record it.
    #[tokio::test]
    async fn refuses_before_paying_when_there_is_nothing_to_book_against() {
        let mock = MockDb::default();
        let (_vm, payment) = vm_with_payment(&mock, 1230, 230).await;
        {
            // Everything on that payment has already been refunded.
            let mut payments = mock.subscription_payments.lock().await;
            let mut spent = payment.clone();
            spent.id = vec![5u8; 32];
            spent.payment_type = SubscriptionPaymentType::Refund;
            spent.refunded_payment_id = Some(payment.id.clone());
            payments.push(spent);
        }
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let node = Arc::new(PayNode::default());
        let handler = handler(db, node.clone()).await;

        let err = handler
            .process(1, 9, None, None, "lightning", Some(&invoice_for(500_000)))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("nothing paid"), "{err}");
        assert!(node.paid.lock().unwrap().is_empty(), "nothing was paid");
    }

    /// An invoice worth less than one minor unit of the charged currency is
    /// refused before paying: it would send money that rounds to nothing on
    /// the ledger, leaving a paid-out refund with no row behind it.
    #[tokio::test]
    async fn refuses_an_invoice_that_rounds_to_zero_in_the_charged_currency() {
        let mock = MockDb::default();
        vm_with_payment(&mock, 1230, 230).await;
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let node = Arc::new(PayNode::default());
        let handler = handler(db, node.clone()).await;

        // At 100,000 EUR/BTC one cent is 10,000 msat, so 4,000 msat is worth
        // less than the smallest amount that can be booked.
        let err = handler
            .process(1, 9, None, None, "lightning", Some(&invoice_for(4_000)))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("rounds to zero"), "{err}");
        assert!(node.paid.lock().unwrap().is_empty(), "nothing was paid");

        // One cent exactly is still refundable.
        let outcome = handler
            .process(1, 9, None, None, "lightning", Some(&invoice_for(10_000)))
            .await
            .expect("one cent refund");
        assert_eq!(outcome.booked_amount, 1);
        assert_eq!(outcome.refund_rows, 1);
    }

    /// Non-Lightning methods are not automated, and say where to record them.
    #[tokio::test]
    async fn refuses_methods_it_cannot_pay() {
        let mock = MockDb::default();
        vm_with_payment(&mock, 1230, 230).await;
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let node = Arc::new(PayNode::default());
        let handler = handler(db, node.clone()).await;

        let err = handler
            .process(1, 9, None, None, "revolut", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("only lightning"), "{err}");
        assert!(node.paid.lock().unwrap().is_empty());
    }

    /// A refund is split across payments, newest first, when one cannot absorb
    /// it alone.
    #[tokio::test]
    async fn splits_across_payments_newest_first() {
        let mock = MockDb::default();
        let (_vm, newest) = vm_with_payment(&mock, 1230, 230).await;
        let older = {
            let mut older = newest.clone();
            older.id = vec![6u8; 32];
            older.amount = 60;
            older.tax = 0;
            older.created = newest.created - chrono::Duration::days(30);
            let mut payments = mock.subscription_payments.lock().await;
            payments.push(older.clone());
            older
        };
        // Only 20 cents left on the newest payment.
        {
            let mut partial = newest.clone();
            partial.id = vec![7u8; 32];
            partial.amount = 1210;
            partial.payment_type = SubscriptionPaymentType::Refund;
            partial.refunded_payment_id = Some(newest.id.clone());
            mock.subscription_payments.lock().await.push(partial);
        }
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let node = Arc::new(PayNode::default());
        let handler = handler(db.clone(), node.clone()).await;

        // €0.50 = 50 cents: 20 comes off the newest, the remaining 30 off the
        // older payment.
        let outcome = handler
            .process(1, 9, None, None, "lightning", Some(&invoice_for(500_000)))
            .await
            .expect("refund");
        assert_eq!(outcome.booked_amount, 50);
        assert_eq!(outcome.refund_rows, 2);
        assert_eq!(
            db.list_refunds_for_payment(&newest.id)
                .await
                .unwrap()
                .iter()
                .filter(|r| r.amount + r.tax == 20)
                .count(),
            1
        );
        let older_refunds = db.list_refunds_for_payment(&older.id).await.unwrap();
        assert_eq!(older_refunds.len(), 1);
        assert_eq!(older_refunds[0].amount + older_refunds[0].tax, 30);
    }

    fn amount_in(credits: &[(String, u64)], currency: &str) -> u64 {
        credits
            .iter()
            .filter(|(c, _)| c == currency)
            .map(|(_, a)| a)
            .sum()
    }

    fn debit(
        payment: &SubscriptionPayment,
        payment_amount: u64,
        amount: u64,
    ) -> lnvps_db::AccountCreditDebit {
        lnvps_db::AccountCreditDebit {
            user_id: payment.user_id,
            subscription_payment_id: Some(payment.id.clone()),
            amount,
            currency: "BTC".to_string(),
            payment_amount,
            settled: true,
            ..Default::default()
        }
    }

    fn sale(amount: u64) -> SubscriptionPayment {
        SubscriptionPayment {
            id: vec![1u8; 32],
            subscription_id: 1,
            user_id: 1,
            created: Utc::now(),
            expires: Utc::now(),
            amount,
            currency: "EUR".to_string(),
            payment_method: PaymentMethod::Lightning,
            payment_type: SubscriptionPaymentType::Renewal,
            external_data: "".into(),
            external_id: None,
            is_paid: true,
            rate: 1.0,
            time_value: None,
            metadata: None,
            tax: 0,
            processing_fee: 0,
            paid_at: None,
            tax_rate: None,
            tax_country_code: None,
            tax_treatment: None,
            tax_evidence: None,
            tax_breakdown: None,
            refunded_payment_id: None,
            status: Default::default(),
            renewal_source: None,
        }
    }

    fn candidate(amount: u64, debit: Option<lnvps_db::AccountCreditDebit>) -> RefundCandidate {
        RefundCandidate {
            payment: sale(amount),
            remaining: amount,
            debit,
        }
    }

    #[test]
    fn cash_refund_returns_the_credit_share_as_credit() {
        let p = sale(1000);
        let plan =
            allocate_cash_refund(&[candidate(1000, Some(debit(&p, 500, 5_000_000)))], 200).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(
            (plan[0].amount, plan[0].cash, plan[0].credit),
            (400, 200, 2_000_000)
        );

        let plan = allocate_cash_refund(&[candidate(1000, None)], 200).unwrap();
        assert_eq!(
            (plan[0].amount, plan[0].cash, plan[0].credit),
            (200, 200, 0)
        );
    }

    #[test]
    fn cash_refund_cannot_take_more_cash_than_was_paid() {
        let p = sale(1000);
        let half = [candidate(1000, Some(debit(&p, 500, 5_000_000)))];
        let plan = allocate_cash_refund(&half, 500).unwrap();
        assert_eq!(
            (plan[0].amount, plan[0].cash, plan[0].credit),
            (1000, 500, 5_000_000)
        );
        assert!(allocate_cash_refund(&half, 501).is_err());

        let all_credit = [candidate(1000, Some(debit(&p, 1000, 10_000_000)))];
        assert!(allocate_cash_refund(&all_credit, 1).is_err());
        assert!(allocate_cash_refund(&all_credit, 0).unwrap().is_empty());

        let mut unsettled = debit(&p, 1000, 10_000_000);
        unsettled.settled = false;
        let plan = allocate_cash_refund(&[candidate(1000, Some(unsettled))], 300).unwrap();
        assert_eq!((plan[0].amount, plan[0].credit), (300, 0));
    }

    #[tokio::test]
    async fn a_refund_of_a_credit_funded_payment_returns_credit() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1230, 230).await;
        mock.account_credit_debits
            .lock()
            .await
            .push(debit(&payment, 730, 7_300_000));
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let node = Arc::new(PayNode::default());
        let handler = handler(db.clone(), node.clone()).await;

        let err = handler
            .process(1, 9, None, None, "lightning", Some(&invoice_for(500_000)))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("including credit"), "{err}");
        assert!(node.paid.lock().unwrap().is_empty());

        let outcome = handler
            .process(1, 9, None, None, "lightning", Some(&invoice_for(300_000)))
            .await
            .expect("refund");
        assert_eq!(
            outcome.amount_msat, 300_000,
            "only the cash share is paid out"
        );
        assert_eq!(outcome.booked_amount, 60);
        assert_eq!(outcome.credit_returned, vec![("BTC".to_string(), 300_000)]);
        assert_eq!(
            db.get_account_credit(vm.user_id, "BTC")
                .await
                .unwrap()
                .balance,
            300_000
        );
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        assert_eq!(refunds[0].amount + refunds[0].tax, 60);
        let (events, _) = db
            .list_account_credit_events(vm.user_id, 10, 0)
            .await
            .unwrap();
        assert_eq!(
            (events[0].kind.as_str(), events[0].amount),
            ("refund", 300_000)
        );
    }

    /// Deleting a VM that credit paid for returns the unused share of the
    /// payment as credit: 15 of 30 days left on 1230 gross is 615, and the same
    /// fraction of the 12.3M msat the balance was debited.
    #[tokio::test]
    async fn the_unused_time_of_a_credit_paid_vm_returns_as_credit() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1000, 230).await;
        mock.account_credit_debits
            .lock()
            .await
            .push(debit(&payment, 1230, 12_300_000));
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let sub = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .unwrap();

        let returned = handler
            .refund_unused_to_credit(vm.id, vm.user_id, sub.expires.unwrap(), Utc::now())
            .await
            .unwrap();
        let returned = amount_in(&returned, "BTC");
        assert!(
            (6_140_000..=6_150_000).contains(&returned),
            "unexpected credit returned"
        );
        assert_eq!(
            db.get_account_credit(vm.user_id, "BTC")
                .await
                .unwrap()
                .balance,
            returned
        );
        assert_eq!(
            db.get_account_credit(vm.user_id, "EUR")
                .await
                .unwrap()
                .balance,
            0
        );
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        assert_eq!(refunds.len(), 1);
        assert_eq!(refunds[0].payment_type, SubscriptionPaymentType::Refund);
        assert_eq!(refunds[0].time_value, None, "a refund buys no time");
        assert!((614..=616).contains(&(refunds[0].amount + refunds[0].tax)));
        let meta = refunds[0].metadata.as_ref().unwrap();
        assert_eq!(meta["refund"]["by_owner_user_id"], vm.user_id);
        assert!(meta["refund"]["recorded_by_admin_user_id"].is_null());
        let (events, _) = db
            .list_account_credit_events(vm.user_id, 10, 0)
            .await
            .unwrap();
        assert_eq!(
            (events[0].kind.as_str(), events[0].amount),
            ("refund", returned as i64)
        );
    }

    /// The refund for deleting a VM goes to the VM's owner even when the payment
    /// it reverses is recorded against another user (the pre-#152 LNURL-pay bug
    /// filed payments under the wrong subscription): the owner is the one
    /// deleting it and losing the time, and nothing is credited to the payer.
    #[tokio::test]
    async fn the_owner_gets_the_credit_when_the_payment_names_another_payer() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1000, 230).await;
        let other = mock.upsert_user(&[9u8; 32]).await.unwrap();
        assert_ne!(other, vm.user_id);
        mock.subscription_payments
            .lock()
            .await
            .iter_mut()
            .filter(|p| p.id == payment.id)
            .for_each(|p| p.user_id = other);
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let sub = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .unwrap();

        let returned = handler
            .refund_unused_to_credit(vm.id, vm.user_id, sub.expires.unwrap(), Utc::now())
            .await
            .unwrap();
        let returned = amount_in(&returned, "EUR");
        assert!(returned > 0);
        assert_eq!(
            db.get_account_credit(vm.user_id, "EUR")
                .await
                .unwrap()
                .balance,
            returned,
            "the owner is credited"
        );
        assert_eq!(
            db.get_account_credit(other, "EUR").await.unwrap().balance,
            0,
            "the recorded payer is not"
        );
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        assert_eq!(
            refunds[0].user_id, vm.user_id,
            "the refund row names the owner"
        );
        let (events, _) = db
            .list_account_credit_events(vm.user_id, 10, 0)
            .await
            .unwrap();
        assert_eq!(
            (events[0].kind.as_str(), events[0].amount),
            ("refund", returned as i64)
        );
    }

    /// Time paid for in cash comes back as credit in the currency it was
    /// charged in: 615 of 1230 EUR cents is 615 EUR cents of credit, not sats.
    #[tokio::test]
    async fn cash_paid_unused_time_returns_as_credit() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1000, 230).await;
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let sub = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .unwrap();

        let returned = handler
            .refund_unused_to_credit(vm.id, vm.user_id, sub.expires.unwrap(), Utc::now())
            .await
            .unwrap();
        assert!(returned.iter().all(|(c, _)| c == "EUR"), "{returned:?}");
        let returned = amount_in(&returned, "EUR");
        assert!(
            (614..=615).contains(&returned),
            "unexpected credit {returned}"
        );
        assert_eq!(
            db.get_account_credit(vm.user_id, "EUR")
                .await
                .unwrap()
                .balance,
            returned
        );
        assert_eq!(
            db.get_account_credit(vm.user_id, "BTC")
                .await
                .unwrap()
                .balance,
            0
        );
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        assert_eq!(refunds.len(), 1);
        let meta = refunds[0].metadata.as_ref().unwrap();
        assert_eq!(meta["refund"]["returned_from_cash"], returned);
        assert_eq!(meta["refund"]["returned_as_credit"]["EUR"], returned);
        // The ledger event points at the refund row it pays out.
        let (events, _) = db
            .list_account_credit_events(vm.user_id, 10, 0)
            .await
            .unwrap();
        assert_eq!(
            events[0].subscription_payment_id.as_ref(),
            Some(&refunds[0].id)
        );
    }

    async fn lightning_paid_eur_vm(
        rate: f32,
    ) -> (Arc<dyn LNVpsDb>, VmRefundHandler, Vm, SubscriptionPayment) {
        let mock = MockDb::default();
        let (vm, mut payment) = vm_with_payment(&mock, 12_500_000, 2_875_000).await;
        payment.currency = "BTC".to_string();
        payment.rate = rate;
        {
            let mut all = mock.subscription_payments.lock().await;
            let row = all.iter_mut().find(|p| p.id == payment.id).unwrap();
            row.currency = payment.currency.clone();
            row.rate = rate;
        }
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        (db, handler, vm, payment)
    }

    #[tokio::test]
    async fn a_lightning_paid_eur_vm_is_refunded_in_eur_at_the_payment_rate() {
        let (db, handler, vm, payment) = lightning_paid_eur_vm(80_000.0).await;
        let returned = handler
            .refund_unused_to_credit(vm.id, vm.user_id, payment.expires, Utc::now())
            .await
            .unwrap();
        assert!(returned.iter().all(|(c, _)| c == "EUR"), "{returned:?}");
        let eur = amount_in(&returned, "EUR");
        assert!((614..=616).contains(&eur), "unexpected credit {eur}");
        assert_eq!(
            db.get_account_credit(vm.user_id, "BTC")
                .await
                .unwrap()
                .balance,
            0
        );
        assert_eq!(
            db.get_account_credit(vm.user_id, "EUR")
                .await
                .unwrap()
                .balance,
            eur
        );
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        let meta = &refunds[0].metadata.as_ref().unwrap()["refund"];
        assert_eq!(meta["original_currency"], "BTC");
        assert_eq!(meta["billing_currency"], "EUR");
        assert_eq!(meta["rate"], 80_000.0);
        assert!(meta["original_amount"].as_u64().unwrap() > 7_000_000);
    }

    #[tokio::test]
    async fn an_onchain_paid_eur_vm_is_refunded_in_eur_at_the_payment_rate() {
        let (db, handler, vm, payment) = lightning_paid_eur_vm(80_000.0).await;
        let onchain = {
            let mut p = payment.clone();
            p.payment_method = PaymentMethod::OnChain;
            p
        };
        db.update_subscription_payment(&onchain).await.unwrap();

        let returned = handler
            .refund_unused_to_credit(vm.id, vm.user_id, payment.expires, Utc::now())
            .await
            .unwrap();
        assert!(returned.iter().all(|(c, _)| c == "EUR"), "{returned:?}");
        let eur = amount_in(&returned, "EUR");
        assert!((614..=616).contains(&eur), "unexpected credit {eur}");
        assert_eq!(
            db.get_account_credit(vm.user_id, "BTC")
                .await
                .unwrap()
                .balance,
            0
        );
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        assert_eq!(refunds[0].payment_method, PaymentMethod::OnChain);
        assert_eq!(
            refunds[0].metadata.as_ref().unwrap()["refund"]["billing_currency"],
            "EUR"
        );
    }

    #[tokio::test]
    async fn partial_lightning_refunds_of_a_eur_vm_convert_cumulatively_without_losing_cents() {
        let (_db, handler, vm, payment) = lightning_paid_eur_vm(80_000.0).await;
        let expires = payment.expires;
        let first = handler
            .refund_unused_to_credit(
                vm.id,
                vm.user_id,
                expires,
                expires - chrono::Duration::days(3),
            )
            .await
            .unwrap();
        let rest = handler
            .refund_unused_to_credit(
                vm.id,
                vm.user_id,
                expires,
                expires - chrono::Duration::days(15),
            )
            .await
            .unwrap();
        let total = amount_in(&first, "EUR") + amount_in(&rest, "EUR");
        assert!((737..=739).contains(&total), "total {total}");
    }

    /// Repeating the refund for the same moment books nothing new: the derived
    /// row id already exists, so the customer is not paid twice.
    #[tokio::test]
    async fn a_repeated_refund_is_not_paid_twice() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1000, 230).await;
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let expires = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .unwrap()
            .expires
            .unwrap();
        // Refund a small slice so the payment's refundable cap does not mask a
        // second payout.
        let at = expires - chrono::Duration::days(1);

        let first = handler
            .refund_unused_to_credit(vm.id, vm.user_id, expires, at)
            .await
            .unwrap();
        assert!(!first.is_empty());
        let second = handler
            .refund_unused_to_credit(vm.id, vm.user_id, expires, at)
            .await
            .unwrap();
        assert!(second.is_empty(), "the repeat returns nothing");
        assert_eq!(
            db.list_refunds_for_payment(&payment.id)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            db.get_account_credit(vm.user_id, "EUR")
                .await
                .unwrap()
                .balance,
            amount_in(&first, "EUR")
        );
    }

    async fn refund_with_payments(
        periods: &[(i64, Option<u64>)],
        free_days: i64,
        delete_day: i64,
    ) -> Vec<(String, u64)> {
        let mock = MockDb::default();
        let (vm, base) = vm_with_payment(&mock, 3100, 0).await;
        let start = Utc::now() - chrono::Duration::days(300);
        let day = |d: i64| start + chrono::Duration::days(d);
        let mut expires = day(periods[0].0);
        {
            let mut all = mock.subscription_payments.lock().await;
            all.clear();
            for (i, (at_day, days)) in periods.iter().enumerate() {
                let mut p = base.clone();
                p.id = vec![10 + i as u8; 32];
                p.created = day(*at_day);
                p.paid_at = Some(day(*at_day));
                p.time_value = days.map(|d| d * 86_400);
                p.amount = days.unwrap_or(0) * 100;
                expires =
                    expires.max(day(*at_day)) + chrono::Duration::days(days.unwrap_or(0) as i64);
                all.push(p);
            }
        }
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let expires = expires + chrono::Duration::days(free_days);
        handler
            .refund_unused_to_credit(vm.id, vm.user_id, expires, day(delete_day))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn admin_granted_days_are_not_refunded() {
        let returned = refund_with_payments(&[(0, Some(31))], 365, 20).await;
        assert_eq!(amount_in(&returned, "EUR"), 1100);
    }

    #[tokio::test]
    async fn contiguous_payments_refund_the_unused_part_of_the_second() {
        let returned = refund_with_payments(&[(0, Some(31)), (31, Some(31))], 0, 40).await;
        assert_eq!(amount_in(&returned, "EUR"), 2200);
    }

    #[tokio::test]
    async fn a_gap_between_payments_does_not_shrink_the_refund() {
        let returned = refund_with_payments(&[(0, Some(31)), (91, Some(31))], 0, 100).await;
        assert_eq!(amount_in(&returned, "EUR"), 2200);
    }

    #[tokio::test]
    async fn an_early_renewal_keeps_the_time_it_stacked_on() {
        let returned = refund_with_payments(&[(0, Some(31)), (20, Some(31))], 0, 30).await;
        assert_eq!(amount_in(&returned, "EUR"), 3200);
    }

    #[tokio::test]
    async fn payments_without_time_are_ignored() {
        let returned =
            refund_with_payments(&[(0, Some(31)), (10, None), (15, Some(0))], 0, 20).await;
        assert_eq!(amount_in(&returned, "EUR"), 1100);
    }

    #[tokio::test]
    async fn nothing_is_refunded_after_the_paid_through_date() {
        let returned = refund_with_payments(&[(0, Some(31))], 365, 40).await;
        assert!(returned.is_empty(), "{returned:?}");
    }

    #[tokio::test]
    async fn a_sub_cent_credit_share_is_carried_not_lost() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 25_000, 0).await;
        mock.account_credit_debits
            .lock()
            .await
            .push(debit(&payment, 25_000, 1));
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let expires = payment.expires;
        let first_at = expires - chrono::Duration::seconds(9_819 * 30 * 86_400 / 25_000);
        let first = handler
            .refund_unused_to_credit(vm.id, vm.user_id, expires, first_at)
            .await
            .unwrap();
        assert_eq!(amount_in(&first, "BTC"), 1, "{first:?}");
        let rows = db.list_refunds_for_payment(&payment.id).await.unwrap();
        assert_eq!(rows.len(), 1);
        let rest = handler
            .refund_unused_to_credit(
                vm.id,
                vm.user_id,
                expires,
                payment.expires - chrono::Duration::days(15),
            )
            .await
            .unwrap();
        assert_eq!(amount_in(&first, "BTC") + amount_in(&rest, "BTC"), 1);
    }

    #[tokio::test]
    async fn production_sub_cent_credit_refund_returns_one_cent() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 25_000, 0).await;
        let mut d = debit(&payment, 25_000, 1);
        d.currency = "EUR".to_string();
        mock.account_credit_debits.lock().await.push(d);
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let expires = payment.expires;
        let at = expires - chrono::Duration::seconds(9_819 * 30 * 86_400 / 25_000);

        let returned = handler
            .refund_unused_to_credit(vm.id, vm.user_id, expires, at)
            .await
            .unwrap();
        assert_eq!(amount_in(&returned, "EUR"), 1, "{returned:?}");
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        assert_eq!(refunds.len(), 1);
        let (events, _) = db
            .list_account_credit_events(vm.user_id, 10, 0)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].amount, 1);
    }

    #[test]
    fn paid_through_of_nothing_is_none() {
        assert!(paid_through(&[]).is_none());
    }

    /// On a subscription that also bills an IP range, only the VM line item's
    /// share comes back: the VM line is 100 of 400, so a quarter of half.
    #[tokio::test]
    async fn only_the_vm_share_of_a_shared_subscription_is_returned() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1000, 230).await;
        mock.insert_subscription_line_item(&lnvps_db::SubscriptionLineItem {
            id: 0,
            subscription_id: payment.subscription_id,
            subscription_type: lnvps_db::LineItemType::IpRange,
            name: "ip range".to_string(),
            description: None,
            amount: 300,
            setup_amount: 0,
            configuration: None,
            deactivated_at: None,
            parent_line_item_id: None,
        })
        .await
        .unwrap();
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let expires = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .unwrap()
            .expires
            .unwrap();

        handler
            .refund_unused_to_credit(vm.id, vm.user_id, expires, Utc::now())
            .await
            .unwrap();
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        let gross = refunds[0].amount + refunds[0].tax;
        // 1230 * 1/2 * 1/4 = 153.75
        assert!((152..=154).contains(&gross), "gross {gross}");
    }

    /// A VM's add-ons are refunded with it: VM line 100 plus a 100 add-on, of
    /// 400 in total (the other 200 an independent IP range), is half of half.
    #[tokio::test]
    async fn the_vm_share_includes_its_addons() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1000, 230).await;
        for (amount, parent) in [(100, Some(vm.subscription_line_item_id)), (200, None)] {
            mock.insert_subscription_line_item(&lnvps_db::SubscriptionLineItem {
                id: 0,
                subscription_id: payment.subscription_id,
                subscription_type: lnvps_db::LineItemType::IpRange,
                name: "line".to_string(),
                description: None,
                amount,
                setup_amount: 0,
                configuration: None,
                deactivated_at: None,
                parent_line_item_id: parent,
            })
            .await
            .unwrap();
        }
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let expires = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .unwrap()
            .expires
            .unwrap();

        handler
            .refund_unused_to_credit(vm.id, vm.user_id, expires, Utc::now())
            .await
            .unwrap();
        let refunds = db.list_refunds_for_payment(&payment.id).await.unwrap();
        let gross = refunds[0].amount + refunds[0].tax;
        // 1230 * 1/2 * 200/400 = 307.5
        assert!((306..=308).contains(&gross), "gross {gross}");
    }

    /// A payment split between credit and cash returns each part its own way:
    /// the credit part as the credit it took, the cash part at today's rate.
    #[tokio::test]
    async fn a_partly_credit_paid_vm_returns_both_parts_as_credit() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1000, 230).await;
        // Credit paid 600 cents of the 1230, debiting 9M msat (a worse rate
        // than today's, so the two parts are distinguishable).
        mock.account_credit_debits
            .lock()
            .await
            .push(debit(&payment, 600, 9_000_000));
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;
        let expires = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .unwrap()
            .expires
            .unwrap();

        let returned = handler
            .refund_unused_to_credit(vm.id, vm.user_id, expires, Utc::now())
            .await
            .unwrap();
        // Half of each part: 300 cents of credit comes back as the 4.5M msat
        // debited, and ~315 cents of cash comes back as EUR cents.
        assert!(
            (4_480_000..=4_500_000).contains(&amount_in(&returned, "BTC")),
            "unexpected credit {returned:?}"
        );
        assert!(
            (314..=316).contains(&amount_in(&returned, "EUR")),
            "unexpected credit {returned:?}"
        );
        assert_eq!(
            db.get_account_credit(vm.user_id, "EUR")
                .await
                .unwrap()
                .balance,
            amount_in(&returned, "EUR")
        );
    }

    /// Nothing is unused once the subscription has run out.
    #[tokio::test]
    async fn an_expired_subscription_returns_nothing() {
        let mock = MockDb::default();
        let (vm, payment) = vm_with_payment(&mock, 1000, 230).await;
        mock.account_credit_debits
            .lock()
            .await
            .push(debit(&payment, 1230, 12_300_000));
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let handler = handler(db.clone(), Arc::new(PayNode::default())).await;

        let past = Utc::now() - chrono::Duration::hours(1);
        let returned = handler
            .refund_unused_to_credit(vm.id, vm.user_id, past, Utc::now())
            .await
            .unwrap();
        assert!(returned.is_empty());
        assert!(
            db.list_refunds_for_payment(&payment.id)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A failed payment writes no refund row: the ledger only ever records
    /// money that actually moved.
    #[tokio::test]
    async fn a_failed_payment_books_nothing() {
        let mock = MockDb::default();
        let (_vm, payment) = vm_with_payment(&mock, 1230, 230).await;
        let db: Arc<dyn LNVpsDb> = Arc::new(mock);
        let node = Arc::new(PayNode {
            fail: true,
            ..Default::default()
        });
        let handler = handler(db.clone(), node).await;

        assert!(
            handler
                .process(1, 9, None, None, "lightning", Some(&invoice_for(500_000)))
                .await
                .is_err()
        );
        assert!(
            db.list_refunds_for_payment(&payment.id)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

use super::SubscriptionHandler;
use super::gateway_card::{CARD_EXPIRE_SECS, GATEWAY_CARD_EXTERNAL_DATA};
use anyhow::{Error, Result, bail};
use chrono::Utc;
use lnvps_api_common::ChargeRejected;
use lnvps_db::{
    OptionalRow, PaymentMethod, PaymentStatus, SubscriptionPayment, SubscriptionPaymentType,
    UserPaymentMethod,
};
use log::warn;
use payments_rs::currency::CurrencyAmount;

const COLLECTING_REPLAY_SECS: i64 = 24 * 3600;

pub(crate) enum ChargeKind {
    Gateway(UserPaymentMethod),
    Revolut {
        customer_id: String,
        payment_method_id: String,
        order_amount: CurrencyAmount,
    },
}

pub(crate) struct PendingCharge {
    pub kind: ChargeKind,
    pub company_id: u64,
    pub method: PaymentMethod,
    pub subscription_id: u64,
    pub user_id: u64,
    pub payment_type: SubscriptionPaymentType,
    pub amount: u64,
    pub tax: u64,
    pub currency: String,
    pub description: String,
}

pub(crate) struct Collecting {
    pub payment: SubscriptionPayment,
    pub replayed: bool,
}

pub(crate) fn stale_collecting(
    payments: &[SubscriptionPayment],
    horizon: chrono::DateTime<Utc>,
) -> Vec<&SubscriptionPayment> {
    payments
        .iter()
        .filter(|p| p.is_collecting() && p.created <= horizon)
        .collect()
}

pub(crate) fn charge_definitely_rejected(err: &Error) -> bool {
    if err.chain().any(|e| e.is::<ChargeRejected>()) {
        return true;
    }
    err.to_string().split(": ").any(|part| {
        part.split_whitespace()
            .next()
            .and_then(|code| code.parse::<u16>().ok())
            .is_some_and(|code| (400..500).contains(&code) && ![408, 409, 429].contains(&code))
    })
}

impl SubscriptionHandler {
    pub(crate) async fn persist_and_charge(
        &self,
        built: Result<SubscriptionPayment>,
        pending: Option<PendingCharge>,
        reservation: Vec<u64>,
    ) -> Result<SubscriptionPayment> {
        let persisted = async {
            let payment = built?;
            self.attach_credit(&reservation, &payment).await?;
            match pending {
                None => {
                    self.db().insert_subscription_payment(&payment).await?;
                    Ok((
                        Collecting {
                            payment,
                            replayed: false,
                        },
                        None,
                    ))
                }
                Some(charge) => Ok((self.begin_collecting(payment).await?, Some(charge))),
            }
        }
        .await;
        let (collecting, charge) = match persisted {
            Ok(p) => p,
            Err(e) => {
                self.release_credit(reservation).await;
                return Err(e);
            }
        };
        let Some(mut charge) = charge else {
            return Ok(collecting.payment);
        };
        if collecting.replayed {
            self.release_credit(reservation).await;
            let held = self
                .db()
                .list_account_credit_debits_by_payment(&collecting.payment.id)
                .await?
                .iter()
                .map(|d| d.payment_amount)
                .sum();
            charge.amount = lnvps_db::collected_cash(&collecting.payment, held);
        }
        let id = collecting.payment.id.clone();
        let charged = self
            .run_pending_charge(collecting.payment, charge, collecting.replayed)
            .await;
        if charged.is_err()
            && self
                .db()
                .get_subscription_payment(&id)
                .await
                .optional_row()?
                .is_none()
        {
            let held = self.db().list_account_credit_debits_by_payment(&id).await?;
            self.release_credit(held.iter().map(|d| d.id).collect())
                .await;
        }
        charged
    }

    pub(crate) async fn begin_collecting(
        &self,
        mut payment: SubscriptionPayment,
    ) -> Result<Collecting> {
        let horizon = Utc::now() - chrono::Duration::seconds(COLLECTING_REPLAY_SECS);
        let all = self
            .db()
            .list_subscription_payments(payment.subscription_id)
            .await?;
        for stale in stale_collecting(&all, horizon) {
            warn!(
                "Subscription {} has a collecting payment {} older than {}s that was never settled; check the provider before charging again",
                stale.subscription_id,
                hex::encode(&stale.id),
                COLLECTING_REPLAY_SECS
            );
        }
        let unfinished = all.into_iter().find(|p| {
            p.is_collecting()
                && p.created > horizon
                && p.payment_method == payment.payment_method
                && p.payment_type == payment.payment_type
                && p.amount == payment.amount
                && p.tax == payment.tax
                && p.currency == payment.currency
                && p.time_value == payment.time_value
                && p.metadata == payment.metadata
        });
        if let Some(prior) = unfinished {
            return Ok(Collecting {
                payment: prior,
                replayed: true,
            });
        }
        payment.status = PaymentStatus::Collecting;
        self.db().insert_subscription_payment(&payment).await?;
        Ok(Collecting {
            payment,
            replayed: false,
        })
    }

    pub(crate) async fn run_pending_charge(
        &self,
        mut payment: SubscriptionPayment,
        charge: PendingCharge,
        replayed: bool,
    ) -> Result<SubscriptionPayment> {
        let (external_id, external_data) = match &charge.kind {
            ChargeKind::Gateway(saved) => {
                let result = self
                    .charge_gateway_saved_method(
                        payment.id.clone(),
                        charge.company_id,
                        charge.method,
                        saved,
                        charge.subscription_id,
                        charge.user_id,
                        charge.payment_type,
                        charge.amount,
                        charge.tax,
                        &charge.currency,
                        charge.description.clone(),
                    )
                    .await;
                match result {
                    Ok(c) => (c.external_id, GATEWAY_CARD_EXTERNAL_DATA.to_string()),
                    Err(e) => return Err(self.abandon_collecting(&payment, e).await),
                }
            }
            ChargeKind::Revolut {
                customer_id,
                payment_method_id,
                order_amount,
            } => {
                if replayed {
                    bail!(
                        "An earlier card charge for this payment was sent but never confirmed, so it was not repeated. Check the payment provider before trying again."
                    );
                }
                let Some(rev) = &self.revolut else {
                    bail!("Revolut not configured");
                };
                match rev
                    .charge_subscription(
                        customer_id,
                        payment_method_id,
                        *order_amount,
                        &charge.description,
                    )
                    .await
                {
                    Ok(info) => (info.external_id, info.raw_data),
                    Err(e) => return Err(self.abandon_collecting(&payment, e).await),
                }
            }
        };
        payment.external_id = Some(external_id);
        payment.external_data = external_data.into();
        payment.expires = Utc::now() + chrono::Duration::seconds(CARD_EXPIRE_SECS.into());
        payment.status = PaymentStatus::Pending;
        self.db().update_subscription_payment(&payment).await?;
        Ok(payment)
    }

    async fn abandon_collecting(&self, payment: &SubscriptionPayment, err: Error) -> Error {
        if charge_definitely_rejected(&err)
            && let Err(e) = self
                .db()
                .delete_collecting_subscription_payment(&payment.id)
                .await
        {
            warn!("Failed to drop rejected charge attempt: {e}");
        }
        err
    }
}

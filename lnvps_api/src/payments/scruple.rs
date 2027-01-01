use crate::payments::onchain::OnChainPaymentHandler;
use crate::subscription::SubscriptionHandler;
use anyhow::{Context, Result, bail};
use chrono::{TimeDelta, Utc};
use futures::StreamExt;
use lnvps_api_common::{
    WorkJob, deposit_price_msat, format_grains, grains_from_milligrains, grains_to_msat,
    scruple_client_config, scruple_config,
};
use lnvps_db::{
    LNVpsDb, PaymentMethod, ScrupleDeposit, ScrupleDepositStatus, ScrupleProviderConfig,
};
use log::{error, info, warn};
use payments_rs::onchain::{ChainPaymentUpdate, OnChainProvider, ScrupleConfig};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::sleep;

const CONFIG_CHECK_PERIOD: Duration = Duration::from_secs(30);
const CREDIT_UNAPPLIED_AFTER: TimeDelta = TimeDelta::hours(1);

pub(crate) struct ScruplePaymentHandler {
    db: Arc<dyn LNVpsDb>,
    sub_handler: SubscriptionHandler,
    settlement: OnChainPaymentHandler,
    company_id: u64,
}

struct Running {
    config: ScrupleConfig,
    task: JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Keep one listener per configured company, restarting it when an admin
/// changes the server settings. A disabled method is still watched, because
/// the addresses it handed out can still be paid.
pub(crate) async fn supervise(db: Arc<dyn LNVpsDb>, sub_handler: SubscriptionHandler) {
    let mut running: HashMap<u64, Running> = HashMap::new();
    loop {
        match db.list_payment_method_configs().await {
            Ok(rows) => {
                let wanted: HashMap<u64, ScrupleProviderConfig> = rows
                    .iter()
                    .filter_map(|r| Some((r.company_id, scruple_config(r)?)))
                    .collect();
                running.retain(|id, _| wanted.contains_key(id));
                for (company_id, config) in wanted {
                    let client = match scruple_client_config(&config) {
                        Ok(c) => c,
                        Err(e) => {
                            error!("Scruple config of company {company_id} is invalid: {e}");
                            running.remove(&company_id);
                            continue;
                        }
                    };
                    if running
                        .get(&company_id)
                        .is_some_and(|r| r.config == client && !r.task.is_finished())
                    {
                        continue;
                    }
                    info!(
                        "Watching Scruple payments of company {company_id} on {} ({})",
                        client.url, client.network
                    );
                    let handler =
                        ScruplePaymentHandler::new(db.clone(), sub_handler.clone(), company_id);
                    running.insert(
                        company_id,
                        Running {
                            config: client,
                            task: tokio::spawn(async move {
                                if let Err(e) = handler.listen(&config).await {
                                    error!("scruple-error: {e:#}");
                                }
                            }),
                        },
                    );
                }
            }
            Err(e) => error!("Cannot load Scruple configs: {e}"),
        }
        sleep(CONFIG_CHECK_PERIOD).await;
    }
}

impl ScruplePaymentHandler {
    pub(crate) fn new(
        db: Arc<dyn LNVpsDb>,
        sub_handler: SubscriptionHandler,
        company_id: u64,
    ) -> Self {
        Self {
            settlement: OnChainPaymentHandler::for_settlement(db.clone(), sub_handler.clone()),
            db,
            sub_handler,
            company_id,
        }
    }

    pub(crate) async fn listen(&self, config: &ScrupleProviderConfig) -> Result<()> {
        let provider = self
            .sub_handler
            .scruple()
            .provider(self.company_id, config)?;
        let mut updates = provider.subscribe_payments(None).await?;
        while let Some(update) = updates.next().await {
            if let Err(e) = self.handle(&update).await {
                error!("Scruple update {update:?} failed: {e:#}");
            }
        }
        bail!("Scruple update stream ended")
    }

    pub(crate) async fn handle(&self, update: &ChainPaymentUpdate) -> Result<()> {
        match update {
            ChainPaymentUpdate::Detected {
                address,
                txid,
                vout,
                amount_msat,
                ..
            } => {
                let grains = grains_from_milligrains(*amount_msat);
                let d = self.record(address, txid, *vout, grains).await?;
                if d.status == ScrupleDepositStatus::Detected {
                    self.settlement
                        .handle_detected(address, txid, *vout, d.value_msat)
                        .await?;
                }
            }
            ChainPaymentUpdate::Confirmed {
                address,
                txid,
                vout,
                amount_msat,
                ..
            } => {
                let grains = grains_from_milligrains(*amount_msat);
                let d = self.record(address, txid, *vout, grains).await?;
                if d.status == ScrupleDepositStatus::Detected {
                    self.settle(&d).await?;
                }
            }
            ChainPaymentUpdate::Reverted { txid, vout, .. } => self.revert(txid, *vout).await?,
            ChainPaymentUpdate::Error(e) => bail!("{e}"),
        }
        Ok(())
    }

    async fn current_price(&self) -> Option<u64> {
        let row = self
            .db
            .get_payment_method_config_for_company(self.company_id, PaymentMethod::Scruple)
            .await
            .ok()?;
        scruple_config(&row)?.price_msat
    }

    async fn record(
        &self,
        address: &str,
        txid: &str,
        vout: u32,
        grains: u64,
    ) -> Result<ScrupleDeposit> {
        if let Some(mut d) = self.db.get_scruple_deposit(txid, vout).await? {
            if d.status == ScrupleDepositStatus::Reverted {
                d.status = if d.settled.is_some() {
                    ScrupleDepositStatus::Settled
                } else {
                    ScrupleDepositStatus::Detected
                };
                warn!("Scruple deposit {} is back on the chain", d.outpoint());
                self.db.set_scruple_deposit_status(d.id, d.status).await?;
            }
            return Ok(d);
        }
        let row = self
            .db
            .get_scruple_address(address)
            .await?
            .with_context(|| format!("{address} is not one of our Scruple addresses"))?;
        let price = deposit_price_msat(&row, self.current_price().await, Utc::now())
            .context("there is no Scruple price to value the deposit at")?;
        let value_msat = grains_to_msat(grains, price)?;
        let status = if value_msat == 0 {
            ScrupleDepositStatus::Ignored
        } else {
            ScrupleDepositStatus::Detected
        };
        let d = self
            .db
            .insert_scruple_deposit(&ScrupleDeposit {
                scruple_address_id: row.id,
                txid: txid.to_string(),
                vout,
                grains,
                value_msat,
                status,
                ..Default::default()
            })
            .await?;
        info!(
            "Scruple deposit {} of {} XSL to {} is worth {} msat at {} msat per XSL (quoted {:?} grains)",
            d.outpoint(),
            format_grains(grains),
            address,
            value_msat,
            price,
            row.quoted_grains
        );
        Ok(d)
    }

    async fn is_booked(&self, outpoint: &str) -> Result<bool> {
        let paid = self
            .db
            .get_subscription_payment_by_ext_id(outpoint)
            .await
            .is_ok_and(|p| p.is_paid);
        let credited = self
            .db
            .get_account_credit_topup_by_ext_id(outpoint)
            .await?
            .is_some_and(|t| t.is_paid);
        Ok(paid || credited)
    }

    async fn settle(&self, d: &ScrupleDeposit) -> Result<()> {
        let outpoint = d.outpoint();
        let applied = self
            .settlement
            .handle_deposit(&d.address, &d.txid, d.vout, d.value_msat)
            .await;
        if let Err(e) = applied {
            if Utc::now() - d.created < CREDIT_UNAPPLIED_AFTER {
                return Err(e);
            }
            warn!("Scruple deposit {outpoint} cannot be applied to its order, crediting it: {e:#}");
            self.settlement.handle_reverted(&d.txid, d.vout).await?;
        }
        if !self.is_booked(&outpoint).await? {
            let user_id = d
                .user_id
                .with_context(|| format!("deposit {outpoint} has no order and no owner"))?;
            self.settlement
                .credit_unclaimed_deposit(user_id, PaymentMethod::Scruple, &outpoint, d.value_msat)
                .await?;
        }
        self.db
            .set_scruple_deposit_status(d.id, ScrupleDepositStatus::Settled)
            .await?;
        info!("Scruple deposit {outpoint} settled");
        Ok(())
    }

    async fn revert(&self, txid: &str, vout: u32) -> Result<()> {
        let Some(d) = self.db.get_scruple_deposit(txid, vout).await? else {
            return Ok(());
        };
        if d.status == ScrupleDepositStatus::Reverted {
            return Ok(());
        }
        let outpoint = d.outpoint();
        warn!(
            "Scruple deposit {outpoint} left the chain (was {:?})",
            d.status
        );
        self.settlement.handle_reverted(txid, vout).await?;
        if d.status == ScrupleDepositStatus::Settled {
            self.sub_handler
                .work_commander()
                .send(WorkJob::SendAdminNotification {
                    title: Some("Settled Scruple payment left the chain".to_string()),
                    message: format!(
                        "Deposit {outpoint} of {} XSL ({} sats) from user {} was settled and has since \
                         been reorganised out of the chain. Nothing was taken back: check the \
                         transaction and correct the account by hand if it does not return.",
                        format_grains(d.grains),
                        d.value_msat / 1000,
                        d.user_id
                            .map(|u| u.to_string())
                            .unwrap_or_else(|| "unknown".into()),
                    ),
                })
                .await?;
        }
        self.db
            .set_scruple_deposit_status(d.id, ScrupleDepositStatus::Reverted)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
